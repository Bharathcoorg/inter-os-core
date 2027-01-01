#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
InterOS Core — General-Purpose Live QEMU Guest Acceptance for Real Android APKs

Provisions a real signed APK onto a throwaway data disk, boots the
`acceptance-dev` x86_64 image, stages the APK from VFS into
`CANDIDATE_ARTIFACT_STORE` via `APK_STAGE_VFS`, adopts its signing certificate
with `APK_TRUST`, commits it to `acrd` (`APK_STAGE_COMMIT`), and verifies real
guest DEX execution, isolated child spawn, `ActivityResumed`, `SurfaceCreate`,
compositor pixel presentation, and profile-specific input/UI assertions —
failing closed (exit 2) if the APK fixture is absent.

The `scope` parameter selects how far the journey is judged: `full` (the
default) verifies the whole chain above; `entry` — the fossify lane's
re-scoped gate (owner decision, 2027-01-01) — stops at child-runtime entry
(the lifecycle STATE walk through `ResourcesReady`), because the 6.3 MB
`classes.dex` parse does not complete under TCG (recorded 2026-12-23,
commit c2ad5672). The full-app `ActivityResumed` gate is one parameter away
and unchanged for anyone who asks for it.
"""

import argparse
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROFILES = ("generic", "fossify", "editor", "calculator", "tuner")

# WHY scopes: run_acceptance judges the journey at one of two depths, and the
# choice is explicit so no gate can be narrowed silently. "full" (the default,
# semantics unchanged for every existing caller) verifies the whole chain:
# provision -> stage -> trust -> commit -> register -> spawn -> child runtime
# -> ActivityResumed -> SurfaceCreate -> pixels -> profile UI assertions.
# "entry" is the fossify lane's RE-SCOPED gate (owner decision, 2027-01-01):
# it stops at child-runtime entry -- the lifecycle STATE walk through
# ResourcesReady -- because the 6.3 MB classes.dex parse does not complete
# within ~21 minutes of guest CPU time under TCG (recorded 2026-12-23, commit
# c2ad5672: "the lifecycle sits at DexParsing"; raising the wait cannot fix a
# parse that does not complete). The full-app ActivityResumed gate is MOVED to
# the opt-in "full" scope, not deleted: scope="full" restores it unchanged.
SCOPES = ("full", "entry")

# WHY the entry-scope ceiling is 600 s and not the observed value: a ceiling
# is a bound, not a speed target. The 2027-01-01 lane debut reached
# ResourcesReady at 214.38 s of guest time (inside a 337.5 s run whose tail
# was a dead 300 s ActivityResumed wait); the re-scope proof run the same
# day, under concurrent host QEMU load, reached it at 325.4 s host-elapsed.
# TCG progress stretches with load, so the bound must clear the CONTENDED
# value, not the idle one: 600 s is ~2.8x the idle guest-clock value and
# ~1.8x the contended one, and it held on the proof run. The pre-ceiling
# phases are bounded (~40 s observed to spawn), so the worst-case journey
# stays inside the lane's 900 s budget for this entry (manifest timeout_s,
# which this change deliberately does not touch). If a contended run times
# out here, the ceiling is too tight and must be raised with a documented
# reason -- never the gate weakened to fit it.
ENTRY_SCOPE_CEILING_S = 600.0

# The proven-green child-runtime STATE walk the entry-scope gate verifies, in
# the order userspace/system-service/src/lib.rs logs them. The walk STOPS at
# ResourcesReady on purpose: the admission seams (charge_dex_files, the
# admit_child_dex bytecode audit) and component dispatch live at/after the
# DexParsing line, and the parse they gate does not complete under TCG --
# DexParsing is the documented ceiling, not a regression this gate may wait
# past. Verifying every earlier state (not just the ceiling) keeps the gate
# fail-closed if the runtime's state order ever changes.
ENTRY_SCOPE_STATE_WALK = (
    "LaunchReceived",
    "ArtifactOpened",
    "ArtifactDigestVerified",
    "ApkParsed",
    "ResourcesPreparing",
    "ResourcesReady",
)


def analyze_scanout_frame(
    pixels: bytes,
    width: int,
    height: int,
    stride: int = 8,
) -> tuple[int, int]:
    """Samples the RGB24 scanout buffer and returns (non_black_samples, distinct_color_buckets)."""
    non_black = 0
    buckets: set[tuple[int, int, int]] = set()
    for y in range(0, height, stride):
        row = y * width * 3
        for x in range(0, width, stride):
            idx = row + x * 3
            r, g, b = pixels[idx], pixels[idx + 1], pixels[idx + 2]
            if r + g + b > 30:
                non_black += 1
            buckets.add((r >> 4, g >> 4, b >> 4))
    return non_black, len(buckets)


def count_changed_pixels(before: bytes, after: bytes, stride: int = 8) -> int:
    """Counts sampled pixels that differ between two RGB24 scanout frames."""
    changed = 0
    limit = min(len(before), len(after))
    step = 3 * stride
    for idx in range(0, limit - 2, step):
        if (
            before[idx] != after[idx]
            or before[idx + 1] != after[idx + 1]
            or before[idx + 2] != after[idx + 2]
        ):
            changed += 1
    return changed


def _verify_general_scanout(px: bytes, w: int, h: int, label: str) -> None:
    assert (w, h) == (720, 1440), f"Unexpected scanout geometry {w}x{h}"
    non_black, distinct_colors = analyze_scanout_frame(px, w, h)
    assert non_black > 50, (
        f"Expected non-blank {label} scanout frame, found only {non_black} non-black samples"
    )
    assert distinct_colors >= 2, (
        f"Expected multi-color {label} scanout frame, found {distinct_colors} color buckets"
    )
    print(
        f"[OK] {label} guest scanout verified: {w}x{h}, "
        f"{non_black} non-black samples, {distinct_colors} color buckets"
    )


def _send_key_text(reader, text: str, kw: list[str], require_motion_event: bool = True) -> None:
    for ch in text:
        codepoint = ord(ch)
        reader.send(f"INPUT_KEY {codepoint}\n")
        if require_motion_event:
            assert reader.wait_for(
                f"MotionEvent dispatched: InputEvent(kind=11) at ({codepoint}, 0)",
                timeout=15.0,
                print_keywords=kw,
            ), f"Timeout waiting for InputEvent(kind=11) for key '{ch}' ({codepoint})"
        else:
            time.sleep(0.15)


def run_acceptance(apk: Path, package: str, publisher: str, profile: str = "generic",
                   scope: str = "full") -> int:
    if profile not in PROFILES:
        print(f"[ERROR] Unknown profile '{profile}'. Expected one of {PROFILES}.", file=sys.stderr)
        return 1
    if scope not in SCOPES:
        print(f"[ERROR] Unknown scope '{scope}'. Expected one of {SCOPES}.", file=sys.stderr)
        return 1

    apk_path = apk if apk.is_absolute() else (ROOT / apk)

    print("============================================================")
    print(f"  InterOS Core — Real APK Guest QEMU Acceptance ({apk_path.name})")
    print(f"  Package: {package} | Publisher: {publisher} | Profile: {profile} | Scope: {scope}")
    print("============================================================")
    if not apk_path.is_file():
        print(f"SKIPPED (NOT PASSED): real APK fixture missing at {apk_path}")
        return 2

    sys.path.insert(0, str(ROOT / "tests"))
    from test_interactive_lifecycle import SerialReader, find_qemu, get_free_port, qemu_x86_audio_args
    from verify_acr_x86 import capture_monitor_screendump, count_bright_pixels
    from verify_x86_boot import kill_proc_on_port

    qemu_exe = find_qemu("qemu-system-x86_64.exe")
    if not qemu_exe or not os.path.exists(qemu_exe):
        print("[ERROR] qemu-system-x86_64 executable not found.", file=sys.stderr)
        return 1

    dev_kernel_img = ROOT / "target" / "verify" / "e2e_acceptance" / "inter-os-bios-tls-dev.img"
    kernel_src = ROOT / "kernel" / "src"
    acr_src = ROOT / "crates" / "interos-acr" / "src"
    userspace_src = ROOT / "userspace"
    rebuild = not dev_kernel_img.exists()
    if dev_kernel_img.exists():
        img_mtime = dev_kernel_img.stat().st_mtime
        for src_dir in (kernel_src, acr_src, userspace_src):
            if any(p.stat().st_mtime > img_mtime for p in src_dir.rglob("*.rs")):
                rebuild = True
                break
    if rebuild:
        print("[*] Building fresh acceptance-dev image...")
        subprocess.run([sys.executable, "tools/interos.py", "build", "acceptance-dev"], cwd=ROOT, check=True)
    assert dev_kernel_img.exists(), f"Missing {dev_kernel_img}"

    with tempfile.TemporaryDirectory(prefix="interos_apk_qemu_") as tmpdir:
        tmp_path = Path(tmpdir)
        data_disk = tmp_path / "apk-data.img"
        vfs_name = apk_path.name
        vfs_path = f"/data/models/{vfs_name}"
        print(f"[*] Provisioning {vfs_name} ({apk_path.stat().st_size:,} bytes) onto {data_disk.name}...")
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "model_provisioning.py"),
                "provision",
                "--model", str(apk_path),
                "--vfs-path", vfs_path,
                "--output", str(data_disk),
                "--total-sectors", "262144",
                "--allow-any-payload",
                "--allow-any-location",
                "--overwrite",
            ],
            cwd=ROOT,
            check=True,
        )

        ser_port = get_free_port()
        mon_port = get_free_port()
        kill_proc_on_port(ser_port)
        kill_proc_on_port(mon_port)
        time.sleep(0.3)

        cmd = [
            qemu_exe,
            "-machine", "q35",
            "-cpu", "qemu64,+rdrand",
            "-device", "piix3-ide,id=ide",
            "-drive", f"file={dev_kernel_img},format=raw,if=none,id=bootd,snapshot=on",
            "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
            "-drive", f"file={data_disk},format=raw,if=none,id=datad,snapshot=on",
            "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
            "-m", "1024M",
            "-display", "none",
            "-chardev", f"socket,id=ser0,host=127.0.0.1,port={ser_port},server=on,wait=off",
            "-serial", "chardev:ser0",
            "-chardev", f"socket,id=mon0,host=127.0.0.1,port={mon_port},server=on,wait=off",
            "-mon", "chardev=mon0,mode=readline",
            "-no-reboot",
        ]
        cmd.extend(qemu_x86_audio_args(qemu_exe))

        print(f"[*] Launching QEMU on serial port {ser_port}...")
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        serial_sock = None
        try:
            deadline = time.time() + 15.0
            while time.time() < deadline:
                try:
                    serial_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    serial_sock.settimeout(2.0)
                    serial_sock.connect(("127.0.0.1", ser_port))
                    break
                except (ConnectionRefusedError, OSError):
                    time.sleep(0.2)
            assert serial_sock is not None, "Failed to connect to QEMU serial socket"
            reader = SerialReader(serial_sock)

            assert reader.wait_for("userspace Android Compatibility Runtime daemon online", timeout=60.0), \
                "Timeout waiting for acrd online"
            _ = reader.wait_for("Initial presentation complete", timeout=45.0)
            assert reader.wait_for(f"[VFS PROVISION] Added provisioned file: {vfs_path}", timeout=30.0), \
                f"Provisioned APK did not appear in VFS: {vfs_path}"

            kw = ["[acrd]", "[acr-app-runtime]", "[APK_HOST]", "[ACR]", "[PACKAGE]", "[SYNC]", "[COM1 INPUT]"]
            print(f"[*] Staging {package} from VFS into CANDIDATE_ARTIFACT_STORE...")
            reader.send(f"APK_STAGE_VFS {package} {vfs_path}\n")
            assert reader.wait_for(f"[APK_HOST] READY package={package}", timeout=45.0, print_keywords=kw), \
                "Timeout waiting for APK_STAGE_VFS READY"

            ready_line = [l for l in reader.captured_logs if f"[APK_HOST] READY package={package}" in l][-1]
            m = re.search(r"handle=(\d+)", ready_line)
            assert m, f"Missing handle in READY line: {ready_line}"
            handle = int(m.group(1))

            print(f"[*] Adopting publisher signer '{publisher}' for handle={handle}...")
            reader.send(f"APK_TRUST {handle} {publisher}\n")
            assert reader.wait_for("[APK_HOST]", timeout=30.0, print_keywords=kw), \
                "Timeout waiting for an APK_TRUST result"
            trust_result = next(
                (line for line in reversed(reader.captured_logs) if "[APK_HOST]" in line),
                "missing APK_HOST result",
            )
            assert f"[APK_HOST] TRUSTED publisher={publisher}" in trust_result, (
                f"APK_TRUST was refused: {trust_result}"
            )

            print(f"[*] Committing {package} handle={handle} to acrd...")
            reader.send(f"APK_STAGE_COMMIT {handle}\n")
            assert reader.wait_for("[APK_HOST] COMMITTED handle=", timeout=20.0, print_keywords=kw), \
                "Timeout waiting for APK_STAGE_COMMIT"
            assert reader.wait_for("[acrd] verified and registered Android package with stable UID", timeout=180.0, print_keywords=kw), \
                "Timeout waiting for acrd verification & registration"
            assert reader.wait_for(f"[ACR] Spawned Android process: pkg='{package}'", timeout=30.0, print_keywords=kw), \
                f"Timeout waiting for {package} process spawn"

            if scope == "entry":
                # RE-SCOPED GATE (owner decision, 2027-01-01): the fossify
                # lane's mandatory verdict is the proven-green half --
                # provision accepted -> staged -> publisher adopted ->
                # registered with stable UID -> spawned -> child-runtime
                # ENTRY. The walk below is the proven-green child-runtime
                # STATE progression; the ceiling is a bound, not a speed
                # target (see ENTRY_SCOPE_CEILING_S). DexParsing is entered
                # immediately after ResourcesReady (observed 214.39 s guest
                # time on the 2027-01-01 lane run) and is the documented
                # known limit: the 6.3 MB classes.dex parse does not complete
                # within ~21 minutes of guest CPU time under TCG (c2ad5672,
                # 2026-12-23), so this gate deliberately does not wait past
                # ResourcesReady and never claims the full app ran. The
                # full-app ActivityResumed gate below is MOVED, not deleted:
                # scope="full" restores it unchanged. The early return keeps
                # this branch's verdict next to its own evidence; the shared
                # finally still tears the guest down.
                print(f"[*] Child-runtime entry: waiting for the lifecycle STATE walk "
                      f"through ResourcesReady (ceiling {ENTRY_SCOPE_CEILING_S:.0f}s)...")
                assert reader.wait_for("[acr-app-runtime] STATE: ResourcesReady",
                                       timeout=ENTRY_SCOPE_CEILING_S, print_keywords=kw), (
                    f"Timeout waiting for {package} child-runtime entry (ResourcesReady) "
                    f"within the {ENTRY_SCOPE_CEILING_S:.0f}s ceiling. The guest tail below "
                    f"shows how far the lifecycle walked; a timeout here means the ceiling "
                    f"is too tight for the current host load and must be raised with a "
                    f"documented reason -- the gate is never weakened to fit it.")
                missing = [
                    state for state in ENTRY_SCOPE_STATE_WALK
                    if not any(f"[acr-app-runtime] STATE: {state}" in line
                               for line in reader.captured_logs)
                ]
                assert not missing, (
                    f"The child-runtime STATE walk did not complete; missing "
                    f"state(s): {missing}")
                # Fail-closed over the observed window: any lifecycle failure
                # state (the runtime's Failed(...) arms) means entry was
                # refused, not merely slow -- the same philosophy as the
                # full-scope ACR-12 diagnostic gate below.
                reader.drain_for(2.0)
                failure_hits = [
                    line for line in reader.captured_logs
                    if "[acr-app-runtime] STATE: Failed" in line
                ]
                assert not failure_hits, (
                    "The child runtime logged a lifecycle failure state inside "
                    "the entry window; serial evidence:\n"
                    + "\n".join(f"  [GUEST] {line}" for line in failure_hits))
                ready_idx = next(
                    (i for i, line in enumerate(reader.captured_logs)
                     if "[acr-app-runtime] STATE: ResourcesReady" in line),
                    None,
                )
                observed_s = reader.log_times[ready_idx] if ready_idx is not None else None
                observed_txt = f"{observed_s:.1f}s" if observed_s is not None else "n/a"
                walk_txt = " -> ".join(ENTRY_SCOPE_STATE_WALK)
                print(f"[OK] {package} child runtime entered: STATE walk {walk_txt} "
                      f"observed; ResourcesReady at {observed_txt} host-elapsed "
                      f"(ceiling {ENTRY_SCOPE_CEILING_S:.0f}s); no lifecycle "
                      f"failure state in the window")
                print(f"\n[SUCCESS] Real APK Guest QEMU Acceptance PASSED "
                      f"({package}, profile={profile}, scope=entry).")
                print("[SUCCESS] Proven: provision accepted -> APK staged -> publisher "
                      "adopted -> registered with stable UID -> spawned -> child-runtime "
                      "entry (lifecycle STATE walk through ResourcesReady).")
                print("[NOTE] Re-scoped gate (owner decision, 2027-01-01): this journey "
                      "stops at child-runtime entry. The 6.3 MB classes.dex parse does not "
                      "complete within ~21 minutes of guest CPU time under TCG (recorded "
                      "2026-12-23, commit c2ad5672); DexParsing is the documented ceiling, "
                      "not a regression. The full-app ActivityResumed gate is unchanged and "
                      "opt-in via scope='full'; it returns to the lane when a parse-once/"
                      "cached or streaming parse makes the full journey feasible.")
                return 0

            # The debug acceptance image executes the APK/resource preparation
            # path under software emulation. A cold 10 MiB APK can spend several
            # minutes inflating and parsing its resource set before the first
            # lifecycle state is emitted, so allow enough wall time to observe
            # the actual result rather than killing a still-progressing child.
            assert reader.wait_for("[acr-app-runtime] STATE: ActivityResumed", timeout=300.0, print_keywords=kw), \
                f"Timeout waiting for {package} ActivityResumed"
            assert reader.wait_for("[acr-app-runtime] created app-owned surface via SurfaceCreate capability", timeout=30.0, print_keywords=kw), \
                f"Timeout waiting for {package} SurfaceCreate"
            assert reader.wait_for("[acr-app-runtime] rendered View hierarchy and presented pixels to compositor", timeout=30.0, print_keywords=kw), \
                f"Timeout waiting for {package} pixel presentation"

            time.sleep(0.5)
            w, h, px = capture_monitor_screendump(mon_port, tmp_path / f"{profile}_guest_before.ppm")
            assert (w, h) == (720, 1440), f"Unexpected scanout geometry {w}x{h}"

            if profile == "fossify":
                lit, _ = count_bright_pixels(px, w, 4, 0, 240, 32)
                assert lit > 10, f"Expected lit Fossify UI pixels in scanout, found {lit}"
                print(f"[OK] Fossify File Manager guest scanout verified: {w}x{h}, {lit} bright glyph pixels")

                reader.send("TAP 360 720\n")
                assert reader.wait_for("MotionEvent dispatched: touch at (360, 720)", timeout=15.0, print_keywords=kw), \
                    "Timeout waiting for Fossify touch MotionEvent dispatch"
                print("[OK] Fossify File Manager touch input dispatched and frame updated")

                # ACR-12: fail-closed unsupported-framework-API gate over the
                # whole observed lifecycle window (spawn -> resume -> surface
                # -> render -> touch).
                #
                # WHY this exists: every assertion above also holds for the
                # platform's placeholder view -- ActivityResumed, surface
                # creation, rendered-hierarchy log lines, lit pixels and a
                # dispatched touch are all printed when the app's own UI never
                # rendered. The VM records every UnsupportedFrameworkApi hit
                # (crates/interos-acr/src/runtime.rs:
                # DalvikVmState::last_unsupported_api, set in
                # dispatch_framework_method_with_host), and the only surfacing
                # paths today are serial log lines: the failed-lifecycle arm of
                # userspace/system-service/src/lib.rs prints
                # "STATE: Failed(OnCreateFailed) - ... unsupported=<class>.<method>(<proto>)
                # from <caller>..." (the sole reader of last_unsupported_api),
                # the looper arm prints "a guest looper callback was refused",
                # the input arm prints "input dispatch failed", and the
                # placeholder fallback prints "STATE: NoContentView" instead of
                # "STATE: AppContentView(dex)". The Ok-lifecycle arm logs no
                # diagnostic at all, so this gate fails on ANY of those markers
                # anywhere in the window -- an app that hit an unsupported API
                # and was silently swallowed, or that fell back to the
                # placeholder, fails here loudly instead of passing.
                acr_diag_markers = (
                    "unsupported=",                         # failed-lifecycle API diagnostic
                    "STATE: Failed",                        # any lifecycle failure
                    "a guest looper callback was refused",  # looper-path refusal
                    "input dispatch failed",                # input/touch-path refusal
                    "STATE: NoContentView",                 # placeholder fallback
                )
                # Let late async diagnostics (the frame-loop looper pump) land
                # before scanning, so the window is truly the whole window.
                reader.drain_for(2.0)
                acr_diag_hits = [
                    line for line in reader.captured_logs
                    if "[acr-app-runtime]" in line
                    and any(marker in line for marker in acr_diag_markers)
                ]
                assert not acr_diag_hits, (
                    "Fossify hit an unsupported framework API or fell back to the "
                    "placeholder view during the lifecycle window; serial evidence:\n"
                    + "\n".join(f"  [GUEST] {line}" for line in acr_diag_hits)
                )
                assert any(
                    "STATE: AppContentView(dex)" in line for line in reader.captured_logs
                ), (
                    "The app's own DEX never built a content view in the lifecycle "
                    "window (no 'STATE: AppContentView(dex)' line); the UI on screen "
                    "is the platform's placeholder, not Fossify's"
                )
                print("[OK] Fossify lifecycle window free of unsupported-framework-API "
                      "diagnostics; the app's DEX built its own content view")

            elif profile == "editor":
                _verify_general_scanout(px, w, h, f"Editor ({package})")

                reader.send("TAP 360 480\n")
                assert reader.wait_for("MotionEvent dispatched: touch at (360, 480)", timeout=15.0, print_keywords=kw), \
                    "Timeout waiting for Editor touch MotionEvent dispatch"

                _send_key_text(reader, "Hi", kw, require_motion_event=True)
                reader.send("INPUT_KEYCODE ENTER\n")
                assert reader.wait_for("[COM1 INPUT] KEYCODE Enter", timeout=10.0, print_keywords=kw), \
                    "Timeout waiting for Editor Enter keycode"

                time.sleep(0.3)
                w2, h2, px_after = capture_monitor_screendump(mon_port, tmp_path / f"{profile}_guest_after.ppm")
                _verify_general_scanout(px_after, w2, h2, f"Editor post-input ({package})")
                delta = count_changed_pixels(px, px_after)
                print(f"[OK] Editor keyboard input dispatched; scanout delta={delta} sampled pixels")

                reader.send("SYNC\n")
                assert reader.wait_for("[SYNC] status=OK", timeout=15.0, print_keywords=kw), \
                    "Timeout or failure on VFS SYNC persistence flush"
                reader.send("PROC_LIST\n")
                assert reader.wait_for("[PROC_LIST] END", timeout=10.0), \
                    "Timeout waiting for PROC_LIST after Editor input"
                print("[OK] Editor persistence sync ([SYNC] status=OK) and live process state verified")

            elif profile == "calculator":
                _verify_general_scanout(px, w, h, f"Calculator ({package})")

                reader.send("TAP 360 720\n")
                assert reader.wait_for("MotionEvent dispatched: touch at (360, 720)", timeout=15.0, print_keywords=kw), \
                    "Timeout waiting for Calculator touch MotionEvent dispatch"

                _send_key_text(reader, "2+3", kw, require_motion_event=False)
                reader.send("INPUT_KEYCODE ENTER\n")
                assert reader.wait_for("[COM1 INPUT] KEYCODE Enter", timeout=10.0, print_keywords=kw), \
                    "Timeout waiting for Calculator Enter keycode"

                time.sleep(0.3)
                w2, h2, px_after = capture_monitor_screendump(mon_port, tmp_path / f"{profile}_guest_after.ppm")
                _verify_general_scanout(px_after, w2, h2, f"Calculator post-input ({package})")
                disp_lit, _ = count_bright_pixels(px_after, w2, 40, 100, 680, 420)
                non_black_disp, _ = analyze_scanout_frame(px_after, w2, h2)
                assert disp_lit > 10 or non_black_disp > 50, (
                    f"Expected numerical/display UI pixels in calculator scanout, got lit={disp_lit}, non_black={non_black_disp}"
                )
                delta = count_changed_pixels(px, px_after)
                print(
                    f"[OK] Calculator touch/key input and numerical display verified: "
                    f"display_bright={disp_lit}, delta={delta} sampled pixels"
                )

            else:
                # generic / tuner
                label = f"{profile} ({package})"
                _verify_general_scanout(px, w, h, label)

                reader.send("TAP 360 720\n")
                assert reader.wait_for("MotionEvent dispatched: touch at (360, 720)", timeout=15.0, print_keywords=kw), \
                    f"Timeout waiting for {label} touch MotionEvent dispatch"

                time.sleep(0.3)
                w2, h2, px_after = capture_monitor_screendump(mon_port, tmp_path / f"{profile}_guest_after.ppm")
                _verify_general_scanout(px_after, w2, h2, f"{label} post-tap")
                delta = count_changed_pixels(px, px_after)
                print(f"[OK] {label} touch input dispatched and frame verified (delta={delta} sampled pixels)")
        except Exception:
            if "reader" in locals():
                try:
                    reader.send("PROC_LIST\n")
                    reader.wait_for("[PROC_LIST] END", timeout=5.0)
                except Exception:
                    pass
                print("\n--- Recent Guest Serial Output ---", file=sys.stderr)
                for line in reader.captured_logs[-35:]:
                    print(f"  [GUEST] {line}", file=sys.stderr)
            raise
        finally:
            if serial_sock:
                try:
                    serial_sock.close()
                except Exception:
                    pass
            proc.kill()
            proc.wait()

    print(f"\n[SUCCESS] Real APK Guest QEMU Acceptance PASSED ({package}, profile={profile}).")
    return 0


def main() -> int:
    # WHY bare-run defaults: the acceptance lane invokes this suite with no
    # arguments (the catalogue's invocation template is the fixed
    # ["{python}", "-u", script]), and a required-argument parser dies in
    # argparse with a usage error -- which the lane's exit-2 convention then
    # misreads as a missing prerequisite. The defaults mirror the fossify
    # wrapper (tests/qemu/test_fossify_guest_apk.py:17,22-24) so a bare run IS
    # the fossify journey; every explicit invocation behaves exactly as before,
    # and exit 2 stays reserved for the genuine missing-APK fail-closed
    # (run_acceptance's `SKIPPED (NOT PASSED)` guard).
    parser = argparse.ArgumentParser(description="Live QEMU Guest Acceptance for Real Android APKs")
    parser.add_argument("--apk", type=Path,
                        default=ROOT / "emulator" / "data" / "apps" / "fossify_file_manager.apk",
                        help="Path to real signed APK (bare-run default: the fossify fixture)")
    parser.add_argument("--package", default="org.fossify.filemanager",
                        help="Expected Android package name (bare-run default: "
                             "org.fossify.filemanager)")
    parser.add_argument(
        "--publisher",
        default="dev.acceptance",
        help="Non-system publisher trust label bound to the APK's verified signer",
    )
    parser.add_argument(
        "--profile",
        choices=PROFILES,
        default="fossify",
        help="Verification profile (generic, fossify, editor, calculator, tuner); "
             "a bare run means the fossify profile",
    )
    cli = parser.parse_args()
    # WHY the fossify profile inherits the re-scoped lane gate: the owner
    # decision (2027-01-01) scoped the fossify acceptance gate to the
    # proven-green child-runtime entry — the 6.3 MB classes.dex parse does not
    # complete within ~21 minutes of guest CPU time under TCG (recorded
    # 2026-12-23, c2ad5672; DexParsing is the documented ceiling, not a
    # regression). A bare CLI run IS the fossify journey (the defaults above),
    # and the acceptance lane invokes this script argless — so the fossify
    # profile's default scope is the re-scoped "entry" gate. Every other
    # profile keeps the unchanged "full" semantics, and the opt-in full gate
    # remains reachable via the wrapper's --scope full and via
    # run_acceptance(scope="full"). This resolution applies to explicit
    # --profile fossify invocations too: the re-scope is a property of the
    # fossify acceptance path, not of the argument shapes.
    scope = "entry" if cli.profile == "fossify" else "full"
    return run_acceptance(cli.apk, cli.package, cli.publisher, cli.profile,
                          scope=scope)


if __name__ == "__main__":
    sys.exit(main())
