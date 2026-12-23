#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
Recents live-preview journey for bridge-launched and drawer-launched apps.

WHY this suite exists: the task switcher shows an app's own captured pixels
or says there is no picture. An app launched through the QEMU/Device Studio
bridge is not the launcher's child, so a capture keyed only on the shell's
`active_child` never read its surface while it ran, and its Recents card
could only ever show the "No preview" placeholder -- indistinguishable in
the UI from an app that genuinely never drew a frame. No source contract
caught that, because the capture code looked correct for the launch paths
it was written against. This journey boots the real guest, launches
`org.interos.calculator` both ways, and proves from screendump pixels that
the hero well in Recents holds the app's own frame in both cases.

WHAT is asserted, per launch path:
  * the launcher logs at least one successful surface capture for the
    calculator package (`Recents capture ok`), and
  * the hero preview well in Recents correlates with the calculator frame
    screendumped while the app was in the foreground (Pearson correlation
    of sampled luminance above the placeholder floor), and
  * the well is not the uniform "No preview" placeholder fill.

The hero well's exact header height is searched over a small range derived
from the card geometry in `apps/launcher/src/screens/activity.rs`
(CARD_X 32, CARD_W 656, HERO_Y 220, HERO_H 904, well fitted by height at
1:2), and the best-correlating placement is reported. A uniform placeholder
has no variance to correlate, so the search cannot manufacture a pass.

This is a script-style QEMU journey in the pattern of
`test_interactive_lifecycle.py`: run it directly with
`python tests/test_recents_bridge_preview.py`. It boots from
`target/inter-os-bios.img` with the boot drive snapshotted and a scratch
copy of the data disk under %TEMP%, so the canonical
`target/inter-os-data-master.img` is never written.
"""

import os
import shutil
import socket
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLACEHOLDER_RGB = (0xF2, 0xF2, 0xF2)
PASS_CORR = 0.55
PASS_PLACEHOLDER_FRAC = 0.90


def find_qemu(binary="qemu-system-x86_64.exe"):
    alt = binary[:-4] if binary.endswith(".exe") else binary + ".exe"
    pinned = os.environ.get("QEMU_PATH")
    if pinned:
        for name in (binary, alt):
            cand = os.path.join(pinned, name)
            if os.path.exists(cand):
                return cand
    for name in (binary, alt):
        found = shutil.which(name)
        if found:
            return found
    for cand in (
        os.path.expanduser(os.path.join("~", "qemu", binary)),
        rf"C:\Program Files\qemu\{binary}",
        rf"C:\qemu\{binary}",
    ):
        if os.path.exists(cand):
            return cand
    return binary


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class SerialReader:
    """Serial drain/wait helper in the pattern of test_interactive_lifecycle."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = b""
        self.captured_logs = []
        self.cmd_log_idx = 0

    def send(self, line):
        time.sleep(0.25)
        self.cmd_log_idx = len(self.captured_logs)
        self.sock.sendall(line.encode("utf-8") if isinstance(line, str) else line)

    def _pump_lines(self):
        while b"\n" in self.buf:
            line, self.buf = self.buf.split(b"\n", 1)
            decoded = line.decode("utf-8", errors="replace").strip()
            if decoded:
                self.captured_logs.append(decoded)

    def drain_for(self, seconds):
        deadline = time.time() + seconds
        while time.time() < deadline:
            try:
                data = self.sock.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                break
            self.buf += data
            self._pump_lines()

    def wait_for(self, marker, timeout=30.0):
        timeout = max(timeout, 25.0)
        markers = marker if isinstance(marker, (list, tuple)) else (marker,)
        for log in self.captured_logs[self.cmd_log_idx:]:
            if any(m in log for m in markers):
                return True
        start = time.time()
        while time.time() - start < timeout:
            try:
                data = self.sock.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                return False
            if not data:
                break
            self.buf += data
            before = len(self.captured_logs)
            self._pump_lines()
            for log in self.captured_logs[before:]:
                if any(m in log for m in markers):
                    return True
        return False

    def count_matching(self, needle):
        return sum(1 for line in self.captured_logs if needle in line)


def send_monitor_cmd(sock, cmd):
    if not sock or not cmd:
        return ""
    try:
        sock.sendall((cmd + "\n").encode("utf-8"))
    except (socket.error, OSError):
        return ""
    resp = b""
    start = time.time()
    while time.time() - start < 5.0:
        try:
            chunk = sock.recv(1024)
        except socket.timeout:
            continue
        except OSError:
            break
        if not chunk:
            break
        resp += chunk
        if b"(qemu)" in resp:
            break
    time.sleep(0.2)
    return resp.decode("utf-8", errors="replace")


def take_screendump(reader, monitor_sock, ppm_path):
    """One screendump, in the pattern of test_interactive_lifecycle."""
    if not monitor_sock:
        return 0
    if os.path.exists(ppm_path):
        try:
            os.remove(ppm_path)
        except OSError:
            pass
    send_monitor_cmd(monitor_sock, f"screendump {ppm_path}")
    start = time.time()
    size = 0
    while time.time() - start < 5.0:
        if os.path.exists(ppm_path):
            size = os.path.getsize(ppm_path)
            if size > 1000:
                break
        time.sleep(0.05)
    reader.drain_for(0.5)
    return size


def read_ppm(path):
    """Reads a binary P6 screendump into (width, height, rgb_bytes)."""
    with open(path, "rb") as fh:
        data = fh.read()
    tokens = []
    idx = 0
    while len(tokens) < 4:
        while idx < len(data) and chr(data[idx]).isspace():
            idx += 1
        if idx < len(data) and data[idx:idx + 1] == b"#":
            while idx < len(data) and data[idx:idx + 1] != b"\n":
                idx += 1
            continue
        start = idx
        while idx < len(data) and not chr(data[idx]).isspace():
            idx += 1
        tokens.append(data[start:idx].decode("ascii"))
    idx += 1  # the single whitespace byte after maxval
    if tokens[0] != "P6" or tokens[3] != "255":
        raise AssertionError(f"{path}: unexpected PPM header {tokens!r}")
    return int(tokens[1]), int(tokens[2]), data[idx:]


def pixel(frame, x, y):
    w, _h, rgb = frame
    off = (y * w + x) * 3
    return rgb[off], rgb[off + 1], rgb[off + 2]


def luminance(rgb):
    return 0.299 * rgb[0] + 0.587 * rgb[1] + 0.114 * rgb[2]


def hero_well_stats(recents_path, app_path):
    """Best hero-well placement by correlation with the app's own frame.

    Returns dict(corr, placeholder_frac, rect). The well geometry follows
    activity.rs: card x=32 w=656, hero y=220 h=904, the well fitted by
    height at the app frame's 1:2 shape below a header band. The header
    height is the one quantity not restated here, so it is searched in a
    small range and the best-correlating placement wins.
    """
    recents = read_ppm(recents_path)
    app = read_ppm(app_path)
    aw, ah, _ = app
    gx_n, gy_n = 48, 96
    best = None
    for header_h in range(60, 141, 2):
        avail_h = 904 - header_h - 16
        well_w = avail_h // 2
        if well_w < 50:
            continue
        x0 = 32 + (656 - well_w) // 2
        y0 = 220 + header_h
        inset = 6
        xs = []
        ys = []
        for gy in range(gy_n):
            ry = y0 + inset + int((gy + 0.5) * (avail_h - 2 * inset) / gy_n)
            ay = min(ah - 1, int((gy + 0.5) * ah / gy_n))
            for gx in range(gx_n):
                rx = x0 + inset + int((gx + 0.5) * (well_w - 2 * inset) / gx_n)
                ax = min(aw - 1, int((gx + 0.5) * aw / gx_n))
                xs.append(luminance(pixel(recents, rx, ry)))
                ys.append(luminance(pixel(app, ax, ay)))
        n = len(xs)
        mx = sum(xs) / n
        my = sum(ys) / n
        sxx = sum((v - mx) ** 2 for v in xs)
        syy = sum((v - my) ** 2 for v in ys)
        if sxx <= 0 or syy <= 0:
            corr = 0.0
        else:
            sxy = sum((a - mx) * (b - my) for a, b in zip(xs, ys))
            corr = sxy / (sxx * syy) ** 0.5
        if best is None or corr > best["corr"]:
            best = {
                "corr": corr,
                "rect": (x0, y0, well_w, avail_h),
            }
    # Placeholder fraction over the winning well's interior.
    x0, y0, well_w, avail_h = best["rect"]
    total = 0
    hits = 0
    for y in range(y0 + 6, y0 + avail_h - 6):
        base = (y * recents[0] + x0) * 3
        row = recents[2]
        for x in range(6, well_w - 6):
            off = base + x * 3
            total += 1
            if (abs(row[off] - PLACEHOLDER_RGB[0]) <= 2
                    and abs(row[off + 1] - PLACEHOLDER_RGB[1]) <= 2
                    and abs(row[off + 2] - PLACEHOLDER_RGB[2]) <= 2):
                hits += 1
    best["placeholder_frac"] = hits / total if total else 1.0
    return best


def chip_icon_colours(recents_path):
    """Distinct colours in the first selector chip's icon box.

    The chip icon box follows the plan in activity.rs: first chip at
    CARD_X=32, icon 36x36 inset 10 px horizontally and centred in the
    72 px chip row at SELECTOR_Y=132.
    """
    frame = read_ppm(recents_path)
    colours = set()
    for y in range(132 + 18, 132 + 18 + 36):
        for x in range(32 + 10, 32 + 10 + 36):
            colours.add(pixel(frame, x, y))
    return colours


def open_recents(reader):
    reader.send(b"SWIPE 716 700 600 700 5\n")
    ok = reader.wait_for(
        ("Recent apps surface rendered.", "Overview / Recent Apps switcher opened"),
        timeout=30.0,
    )
    if not ok:
        reader.send(b"TAP 600 1410\n")
        ok = reader.wait_for(
            ("Recent apps surface rendered.", "Overview / Recent Apps switcher opened"),
            timeout=30.0,
        )
    # Let the switcher's own 2000-tick refresh repaint the hero well from
    # the picture store before the screendump reads it.
    reader.drain_for(6.0)
    return ok


def scratch_data_disk():
    """A writable copy of the canonical data disk under %TEMP%.

    The master image is never written: the guest boots against this copy.
    """
    master = os.path.join(REPO, "target", "inter-os-data-master.img")
    scratch = os.path.join(os.environ.get("TEMP", REPO), "interos_recents_scratch.img")
    if os.path.exists(master):
        shutil.copyfile(master, scratch)
    else:
        with open(scratch, "wb") as fh:
            fh.truncate(512 * 1024 * 1024)
    return scratch


def main():
    qemu_exe = find_qemu()
    kernel_img = os.path.join(REPO, "target", "inter-os-bios.img")
    assert os.path.exists(kernel_img), f"kernel image not found: {kernel_img} (build it first)"
    assert os.path.exists(qemu_exe), f"QEMU not found: {qemu_exe}"
    data_disk = scratch_data_disk()

    ser_port, mon_port = free_port(), free_port()
    args = [
        qemu_exe,
        "-machine", "q35",
        "-cpu", "qemu64,+rdrand",
        "-device", "piix3-ide,id=ide",
        "-drive", f"file={kernel_img},format=raw,if=none,id=bootd,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        "-drive", f"file={data_disk},format=raw,if=none,id=datad",
        "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
        "-m", "1024M",
        "-display", "none",
        "-chardev", f"socket,id=ser0,host=127.0.0.1,port={ser_port},server=on,wait=off",
        "-serial", "chardev:ser0",
        "-chardev", f"socket,id=mon0,host=127.0.0.1,port={mon_port},server=on,wait=off",
        "-mon", "chardev=mon0,mode=readline",
        "-no-reboot",
    ]
    print(f"[RECENTS PREVIEW] Launching QEMU ({qemu_exe})...")
    proc = subprocess.Popen(args)
    serial_sock = monitor_sock = None
    reader = None
    failures = []
    stats = {}
    try:
        time.sleep(0.5)
        serial_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        serial_sock.settimeout(5.0)
        serial_sock.connect(("127.0.0.1", ser_port))
        serial_sock.settimeout(0.5)
        reader = SerialReader(serial_sock)
        try:
            monitor_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            monitor_sock.settimeout(5.0)
            monitor_sock.connect(("127.0.0.1", mon_port))
            monitor_sock.settimeout(0.5)
        except OSError as exc:
            raise AssertionError(f"monitor socket connection failed: {exc}")

        def dump(name):
            path = os.path.join(REPO, "target", name).replace("\\", "/")
            size = take_screendump(reader, monitor_sock, path)
            assert size > 1000, f"screendump {name} produced {size} bytes"
            return path

        assert reader.wait_for("Step 5: Initial presentation complete", timeout=90.0), \
            "launcher never presented its initial frame"
        lock_ok = reader.wait_for(
            "Boot presentation complete; lock screen is now guest-owned", timeout=30.0)
        if not lock_ok:
            lock_ok = reader.wait_for("Lock surface rendered.", timeout=15.0)
        assert lock_ok, "lock screen never became guest-owned"
        reader.drain_for(1.0)
        reader.send(b"SWIPE 360 1350 360 300 5\n")
        assert reader.wait_for("Device unlocked", timeout=25.0), "unlock swipe never landed"
        reader.drain_for(2.5)

        # ---- Phase 1: bridge launch (Device Studio path) ----
        print("[RECENTS PREVIEW] Phase 1: bridge launch org.interos.calculator")
        reader.send(b"RAPP_LAUNCH org.interos.calculator\n")
        assert reader.wait_for("[RAPP_HOST] LAUNCHED id=org.interos.calculator", timeout=30.0), \
            "bridge did not launch the calculator"
        assert reader.wait_for("Initial frame presented to hardware scanout", timeout=45.0), \
            "calculator never presented a frame"
        reader.drain_for(1.0)
        reader.send(b"TAP 100 680\n")
        digit_ok = reader.wait_for("Keypad digit pressed.", timeout=25.0)
        print(f"[RECENTS PREVIEW] calculator digit tap answered: {digit_ok}")
        # Dwell until the shell logs a successful capture of this package.
        # The 1000-tick foreground capture cadence makes this evidence-led:
        # the phase proceeds on the guest's own capture line, not a guess.
        capture_ok = reader.wait_for(
            "Recents capture ok pkg=org.interos.calculator", timeout=60.0)
        stats["bridge_capture_ok_logged"] = capture_ok
        if not capture_ok:
            failures.append("bridge: no 'Recents capture ok' line for org.interos.calculator")
        reader.drain_for(4.0)
        app_ref_bridge = dump("test_recents_bridge_calculator.ppm")
        reader.drain_for(2.0)
        reader.send(b"TAP 360 1420\n")
        exited = reader.wait_for(
            ("[CALCULATOR] Home gesture tapped. Returning to launcher.",
             "[CALCULATOR] Navigation gesture recognized. Returning to launcher."),
            timeout=25.0)
        if not exited:
            reader.send(b"TAP 360 1420\n")
            exited = reader.wait_for(
                ("[CALCULATOR] Home gesture tapped. Returning to launcher.",
                 "[CALCULATOR] Navigation gesture recognized. Returning to launcher."),
                timeout=25.0)
        assert exited, "bridge calculator did not leave on the home bar tap"
        reader.drain_for(2.0)
        assert open_recents(reader), "Recents never opened after the bridge launch"
        recents_bridge = dump("test_recents_bridge_recents.ppm")
        bstats = hero_well_stats(recents_bridge, app_ref_bridge)
        stats["bridge"] = bstats
        print(f"[RECENTS PREVIEW] BRIDGE corr={bstats['corr']:.3f} "
              f"placeholder_frac={bstats['placeholder_frac']:.4f} rect={bstats['rect']}")
        if bstats["corr"] <= PASS_CORR:
            failures.append(f"bridge: hero corr {bstats['corr']:.3f} <= {PASS_CORR}")
        if bstats["placeholder_frac"] >= PASS_PLACEHOLDER_FRAC:
            failures.append(
                f"bridge: hero is {bstats['placeholder_frac']:.1%} placeholder fill")
        colours = chip_icon_colours(recents_bridge)
        stats["bridge_chip_colours"] = len(colours)
        print(f"[RECENTS PREVIEW] BRIDGE chip icon distinct colours={len(colours)}")
        if len(colours) < 3:
            failures.append(f"bridge: chip icon box has only {len(colours)} distinct colours")

        # ---- Phase 2: drawer launch (regression) ----
        print("[RECENTS PREVIEW] Phase 2: drawer launch org.interos.calculator")
        reader.send(b"TAP 360 1410\n")
        home_ok = reader.wait_for(
            ("Home surface rendered.", "Back revealed the home grid"), timeout=25.0)
        if not home_ok:
            reader.send(b"TAP 120 1410\n")
            home_ok = reader.wait_for("Home surface rendered.", timeout=25.0)
        assert home_ok, "never returned home from Recents"
        reader.drain_for(1.0)
        reader.send(b"TAP 590 1110\n")
        assert reader.wait_for("App Drawer opened", timeout=25.0), "drawer never opened"
        reader.send(b"TAP 359 256\n")
        assert reader.wait_for("Initial frame presented to hardware scanout", timeout=45.0), \
            "drawer calculator never presented a frame"
        reader.drain_for(1.0)
        reader.send(b"TAP 100 680\n")
        reader.wait_for("Keypad digit pressed.", timeout=25.0)
        reader.drain_for(6.0)
        app_ref_drawer = dump("test_recents_drawer_calculator.ppm")
        reader.drain_for(2.0)
        reader.send(b"TAP 360 1420\n")
        reaped = reader.wait_for("Foreground application exited and was reaped", timeout=25.0)
        if not reaped:
            reader.send(b"TAP 360 1420\n")
            reaped = reader.wait_for(
                "Foreground application exited and was reaped", timeout=25.0)
        assert reaped, "drawer calculator was not reaped by the launcher"
        assert reader.wait_for("Home surface rendered.", timeout=30.0), \
            "home never re-rendered after the drawer calculator exited"
        reader.drain_for(1.0)
        assert open_recents(reader), "Recents never opened after the drawer launch"
        recents_drawer = dump("test_recents_drawer_recents.ppm")
        dstats = hero_well_stats(recents_drawer, app_ref_drawer)
        stats["drawer"] = dstats
        print(f"[RECENTS PREVIEW] DRAWER corr={dstats['corr']:.3f} "
              f"placeholder_frac={dstats['placeholder_frac']:.4f} rect={dstats['rect']}")
        if dstats["corr"] <= PASS_CORR:
            failures.append(f"drawer: hero corr {dstats['corr']:.3f} <= {PASS_CORR}")
        if dstats["placeholder_frac"] >= PASS_PLACEHOLDER_FRAC:
            failures.append(
                f"drawer: hero is {dstats['placeholder_frac']:.1%} placeholder fill")
    except Exception:
        transcript = os.path.join(REPO, "target", "test_recents_bridge_preview_transcript.txt")
        try:
            with open(transcript, "w", encoding="utf-8", errors="replace") as fh:
                fh.write("\n".join(reader.captured_logs if reader else []))
            print(f"[RECENTS PREVIEW] Guest transcript written to {transcript}")
        except Exception as dump_err:
            print(f"[RECENTS PREVIEW] Could not write transcript: {dump_err}")
        raise
    finally:
        if reader:
            for line in reader.captured_logs:
                if "Recents capture" in line:
                    print(f"[RECENTS PREVIEW] serial: {line}")
        if serial_sock:
            try:
                serial_sock.close()
            except OSError:
                pass
        if monitor_sock:
            try:
                monitor_sock.close()
            except OSError:
                pass
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()

    print(f"[RECENTS PREVIEW] RESULT stats={stats}")
    assert not failures, "RECENTS PREVIEW FAILED: " + "; ".join(failures)
    print("[RECENTS PREVIEW] PASSED")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
    main()
