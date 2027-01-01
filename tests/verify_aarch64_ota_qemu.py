#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Live QEMU verification of the AArch64 ring-3 OTA path (parity increment #1b).

WHAT THIS IS FOR: the AArch64 kernel now answers the device's OTA questions
through the architecture-neutral `interos-ota` crate — the same state machine,
slot store and package format the x86 kernel and the host tool run — over the
qemu-virt OTA region of the virtio-blk data disk. This test proves that path on
a real guest and on real media, in both directions: what the device admits, and
what it refuses.

WHAT IS OBSERVED, on the device and not on a model of it:

  * PHASE A (host tool): a signed package is staged into the qemu-virt OTA
    region of a scratch data disk with `ota-qemu-tool stage --board 2 --arch 2`
    and read back with `status`; the region geometry follows the board
    identifier, and the x86 region on the same disk is provably untouched.
  * PHASE B (guest journey): a fresh AArch64 guest — the boot self-test's
    ring-3 section — restores the journal-persisted trust registry (absent on
    a fresh device), commits the self-test key durably, reloads the record and
    re-validates it (the persistence proof inside one boot), answers the
    read-only admission query for a package it builds and signs itself, checks
    publisher trust both ways, stages the package into the inactive slot,
    refuses a second stage while the trial is open, confirms the trial,
    refuses a rollback the anti-rollback floor forbids, stages and rolls back
    again, refuses a classical-only package once it holds a post-quantum
    update root, and withdraws its own registry entries durably at the end.
    The journal on the same device is intact through the journey (its boot
    signals are still on the console), because the OTA region is
    non-overlapping with the journal tail.
  * PHASE B (host read-back): after the guest shuts down, the host reads the
    same scratch disk and finds exactly the durable state the guest reported —
    active slot B v2 valid, slot A v3 unverified — at generation 4, proving
    the two read-only queries committed nothing.

WHAT IS NOT OBSERVED, and this test does not pretend to: the credentialed
syscall arm from a userspace task. The update-service daemon embedding (a task
holding `OtaUpdateManagement` with a user buffer to copy from) is follow-up
work; what is observed here is the arm's fail-closed denial from the boot
self-test (no credentialed caller -> refused) plus the ring-3 backend the arm
dispatches into, exercised against the real device. Hybrid (Ed25519 + ML-DSA)
package ACCEPTANCE on AArch64 is also not observed: this build fails closed on
post-quantum claims instead of verifying them, because the ML-DSA verifier's
stack needs exceed a kernel task's 16 KiB stack; the negative-path guarantee —
a classical-only package is refused on a device holding a PQ root — is the
x86 hybrid test's core guarantee and IS observed here.

The shared data disk (`target/inter-os-data-master.img`) is NEVER written: the
journey runs on its own fresh zero-filled 64 MiB scratch disk. The guest's
writes land on that scratch disk, which the host then reads.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import ota_qemu  # noqa: E402

WORK = ROOT / "target" / "ota_aarch64_verify"
IMAGE = Path(os.environ.get("INTEROS_AARCH64_IMAGE", str(ROOT / "target" / "kernel-aarch64.img")))

# A deterministic test publisher seed — the same throwaway seed the x86 OTA
# journeys use. It is test material and never a production signing key.
PUBLISHER_SEED = "0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0"

# The boot facts the journey stands on: the kernel is up, and the journal —
# on the SAME device the OTA journey writes — bound and committed.
REQUIRED_BOOT_SIGNALS = [
    "Inter OS",
    "AArch64 Sovereign Smartphone Microkernel",
    "[OK] kernel-core journal: virtio-blk bound",
    "[OK] kernel-core journal selftest: commit generation",
]

# The ring-3 journey, in order, on a fresh device. Each line is what the real
# device did to the real media in this boot. The geometry numbers are pinned
# here on purpose: if the crate's named region ever moves, this test must fire
# and force a conscious update, the same way `tests/test_ota_durable_ab.py`
# pins the x86 geometry.
#
# WHY THE REGISTRY SIGNALS ARE HERE TOO: the AArch64 trust registry is
# journal-persisted (increment O2). On a fresh device the boot restores an
# absent registry, the self-test commits its own key durably, reloads the
# record and re-validates it (the persistence proof inside one boot — a reload
# of the durable record, not a power cycle, and the console says so), runs the
# media journey, and withdraws its own entries durably at the end. The
# owner-provisioned entries (none on a scratch disk) are left untouched.
OTA3_JOURNEY = [
    "[OTA3] ring3 path present: board=2 arch=2 layout=qemu_virt base_lba=40960 slot_sectors=32768",
    "[OTA3] registry absent from journal (fresh device or never provisioned)",
    "[OTA3] registry record committed (self-test key, durable)",
    "[OTA3] registry re-validation after reload: self-test key present (simulated reboot)",
    "[OTA3] state=uncommitted",
    "[OTA3] admitted version=2 publisher=",
    "[OTA3] publisher_check trusted=1 key=",
    "[OTA3] publisher_check trusted=0 key=",
    "[OTA3] staged slot=B version=2",
    "[OTA3] stage_refused version=0 reason=no_trial_slot",
    "[OTA3] confirmed slot=B version=2 status=valid",
    "[OTA3] rollback_refused reason=no_rollback_target",
    "[OTA3] staged slot=A version=3",
    "[OTA3] rolled_back to_slot=B",
    "[OTA3] refused_with_pq_root version=0 reason=pq_verification_unavailable",
    "[OTA3] self-test entries withdrawn (durable); owner registry untouched",
    "[OTA3] syscall_arm OtaPackageAdmitted refused_uncredentialed_caller verified",
]

# The last signal of the journey: once it is on the console, every media write
# the journey makes is already done.
OTA3_FINAL = OTA3_JOURNEY[-1]


def log(message: str) -> None:
    print(message, flush=True)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def find_qemu_aarch64() -> str:
    candidates = [
        os.environ.get("QEMU_AARCH64"),
        shutil.which("qemu-system-aarch64"),
        shutil.which("qemu-system-aarch64.exe"),
        r"C:\Program Files\qemu\qemu-system-aarch64.exe",
        os.path.expanduser(r"~\qemu\qemu-system-aarch64.exe"),
        "/usr/bin/qemu-system-aarch64",
        "/usr/local/bin/qemu-system-aarch64",
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate).resolve())
    raise ota_qemu.OtaError("qemu-system-aarch64 executable not found on this host")


def phase_a_tool_staging(work: Path) -> None:
    """The host tool stages and reads back on the qemu-virt region."""
    log("\n--- [PHASE A] Host tool: stage + read-back on the qemu-virt region ---")
    disk = work / "data_tool.img"
    if disk.exists():
        disk.unlink()
    disk = ota_qemu.create_raw_disk(disk, size_mb=64)

    payload = work / "phase_a_payload.bin"
    payload.write_bytes(b"INTEROS_AARCH64_PHASE_A_PAYLOAD_" * 128)

    staged = ota_qemu.stage_image(
        disk,
        payload,
        2,
        PUBLISHER_SEED,
        board=ota_qemu.QEMU_VIRT_AARCH64_BOARD,
        arch=ota_qemu.QEMU_VIRT_AARCH64_ARCH,
    )
    values = ota_qemu.parse_tool_output(staged.stdout)
    require(values.get("staged_slot") == "B", f"the tool did not stage into slot B: {staged.stdout!r}")
    package_digest = values.get("package_digest", "")
    require(package_digest != "", "the tool did not report the staged package digest")

    reference = ota_qemu.read_reference_state(
        disk,
        board=ota_qemu.QEMU_VIRT_AARCH64_BOARD,
        arch=ota_qemu.QEMU_VIRT_AARCH64_ARCH,
    )
    require(reference.generation > 0, "the staged record is not committed on the qemu-virt region")
    slot_b = reference.slot("B")
    require(slot_b is not None, "slot B is not readable on the qemu-virt region")
    require(slot_b.version == 2, f"slot B does not hold version 2: {slot_b}")
    require(slot_b.status == "testing", f"the staged slot is not in a trial: {slot_b}")
    require(
        slot_b.digest == package_digest,
        f"the bytes read back are not the bytes staged: {slot_b.digest} != {package_digest}",
    )
    log(
        f"  [OK] staged slot=B version=2 status=testing digest={slot_b.digest[:16]}... "
        f"on the qemu-virt region (base 40960)"
    )

    # The board chose the region: the x86 geometry on the same disk is
    # untouched, so the derivation is not a no-op that happens to read back.
    x86_reference = ota_qemu.read_reference_state(disk)
    require(
        x86_reference.generation == 0,
        f"the x86 region was written; the board identifier did not choose the region: {x86_reference.raw}",
    )
    log("  [OK] the x86 region on the same disk is untouched (generation=0)")


def phase_b_guest_journey(work: Path) -> None:
    """The guest runs the ring-3 journey; the host reads the media after."""
    log("\n--- [PHASE B] Guest: ring-3 OTA journey on a fresh device ---")

    # WHY A FRESH SCRATCH DISK AND NEVER THE MASTER: other sessions use the
    # shared data disk, and this journey writes the OTA region. The pinned
    # sequence is the fresh-device sequence, so the most faithful disk is a
    # zero-filled 64 MiB scratch image of our own. A zeroed 64 MiB file is
    # written whole rather than truncated: a sparse image makes QEMU's first
    # writes to newly allocated host blocks slower, which the kernel's
    # completion poll must absorb (and does, see
    # `kernel-aarch64/kernel-core/src/storage/virtio_blk.rs` `POLL_LIMIT`).
    data_disk = work / "data_journey.img"
    if data_disk.exists():
        data_disk.unlink()
    with open(data_disk, "wb") as handle:
        handle.write(b"\0" * (64 * 1024 * 1024))
    log("  [OK] scratch disk: fresh zero-filled 64 MiB (the shared master is never written)")

    qemu_bin = find_qemu_aarch64()
    cmd = [
        qemu_bin,
        "-M", "virt",
        "-cpu", "cortex-a53",
        "-m", "1024M",
        "-kernel", str(IMAGE),
        # WHY writable and not snapshot=on: the guest's OTA writes must reach
        # the scratch file so the host can read the durable state back. The
        # file is a scratch copy; nothing shared is written.
        "-drive", f"file={data_disk},format=raw,if=none,id=datad",
        "-device", "virtio-blk-device,drive=datad",
        "-display", "none",
        "-serial", "stdio",
    ]
    log(f"  [..] launching: {' '.join(cmd)}")
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", bufsize=1
    )

    lines: list[str] = []
    done = threading.Event()

    def reader() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            lines.append(line.rstrip("\n"))
            if OTA3_FINAL in line:
                done.set()
        done.set()

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()

    deadline = time.time() + 180.0
    while time.time() < deadline and not done.is_set():
        time.sleep(0.25)
    # Let the console drain behind the final signal before the guest is cut.
    time.sleep(2.0)
    try:
        proc.terminate()
        proc.wait(timeout=10)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    thread.join(timeout=5)

    serial_log = "\n".join(lines)
    missing = [signal for signal in REQUIRED_BOOT_SIGNALS if signal not in serial_log]
    require(not missing, f"the boot signals are missing (the journey did not run on a booted device): {missing}")
    log("  [OK] boot signals present; the journal on the same device bound and committed")

    cursor = 0
    for signal in OTA3_JOURNEY:
        index = serial_log.find(signal, cursor)
        require(index != -1, f"the journey signal is missing: {signal!r}\nconsole tail:\n{serial_log[-2500:]}")
        cursor = index + len(signal)
    log(f"  [OK] all {len(OTA3_JOURNEY)} ring-3 journey signals observed, in order")

    require(
        "[WARN] kernel-core journal selftest FAILED" not in serial_log,
        "the journal selftest failed; the OTA journey wrote somewhere it must not",
    )
    log("  [OK] the journal selftest held through the journey")

    # The host reads the same scratch disk: the durable state the guest
    # reported is the state the media holds.
    reference = ota_qemu.read_reference_state(
        data_disk,
        board=ota_qemu.QEMU_VIRT_AARCH64_BOARD,
        arch=ota_qemu.QEMU_VIRT_AARCH64_ARCH,
    )
    require(reference.active_slot == "B", f"the media's active slot is not B: {reference.raw}")
    slot_b = reference.slot("B")
    slot_a = reference.slot("A")
    require(slot_b is not None and slot_b.version == 2, f"slot B does not hold version 2: {slot_b}")
    require(slot_b.status == "valid", f"the confirmed slot is not valid: {slot_b}")
    require(slot_a is not None and slot_a.version == 3, f"slot A does not hold version 3: {slot_a}")
    require(
        slot_a.status == "unverified",
        f"the rolled-back slot is not unverified: {slot_a}",
    )
    # The journey's only durable commits are the four state transitions (stage
    # v2, confirm, stage v3, rollback). The admission and publisher queries read
    # the media and never write it, so the generation is exactly 4: anything
    # higher means a query committed something.
    require(
        reference.generation == 4,
        f"the commit count is not the journey's four state transitions "
        f"(the admission query may have written): {reference.raw}",
    )
    log(
        f"  [OK] host read-back: active_slot=B slot_B version=2 status=valid "
        f"slot_A version=3 status=unverified generation={reference.generation} "
        f"(queries wrote nothing)"
    )


def main() -> int:
    log("=" * 72)
    log("  InterOS Core — Live QEMU AArch64 Ring-3 OTA Verification (parity #1b)")
    log("=" * 72)

    if not ota_qemu.TOOL.exists():
        log(f"[FAIL] the OTA tool is missing: {ota_qemu.TOOL}")
        log("       build it with cargo build -p ota-qemu-tool")
        return 1
    if not IMAGE.exists():
        log("[*] Kernel image not found, building via interos.py build --target aarch64...")
        res = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "interos.py"), "build", "--target", "aarch64"],
            cwd=str(ROOT),
        )
        if res.returncode != 0 or not IMAGE.exists():
            log("[FAIL] Failed to build the AArch64 image.", file=sys.stderr)
            return 1

    try:
        find_qemu_aarch64()
    except ota_qemu.OtaError as exc:
        log(f"[BLOCKED] {exc}")
        return 2

    log(f"QEMU:       {find_qemu_aarch64()}")
    log(f"Kernel image: {IMAGE}")
    log(f"Scratch area: {WORK}")

    WORK.mkdir(parents=True, exist_ok=True)
    phase_a_tool_staging(WORK)
    phase_b_guest_journey(WORK)

    log("\n" + "=" * 72)
    log("  Live QEMU AArch64 Ring-3 OTA Verification: ALL PASS")
    log("=" * 72)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AssertionError, ota_qemu.OtaError) as exc:
        log(f"\n[FAIL] {exc}")
        sys.exit(1)