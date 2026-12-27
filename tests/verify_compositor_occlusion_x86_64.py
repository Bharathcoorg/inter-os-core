# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Occlusion regression: a foreground app must own every scanout row it paints.

WHY this test exists: the interactive-journey glyph analysis (documented in
tests/verify_aarch64_interactive.py's real-frame mode) found the platform
compositing launcher-surface pixels into an app's scanout in the upper panel
band (y 90..216: the launcher's greeting, date widget and the top of the Today
card) while an app held the foreground -- the band's dark-row counts stayed
byte-identical across the app's evaluation. Launcher pixels surviving inside
the app's rectangle are a compositing correctness defect and an
occlusion/information-leak issue: the surface underneath stays readable
through the foreground app.

WHERE the defect lives, as measured on this repository's own images:

  * AArch64/RISC-V: real and reproducible. Their compositor
    (kernel-aarch64/src/display.rs SurfaceManager::flip) blends every visible
    surface on every flip with no focus filter and no occlusion culling, so
    the launcher's surface composites into the app's scanout. The aarch64
    journey works around it with baseline-relative glyph checks.
  * x86_64: the launch path was measured correct on the pre-fix image only
    after the focus re-anchor in `DrmKmsController::composite` (see the
    `WHY focus is re-anchored here` block) and in `sys_surface_flip`, which
    claims focus for the shell's own surface on every shell flip. Before that
    re-anchor the shell's background band flip stole focus back to the shell
    (z=0) while the foreground app held the scanout; the shell then composited
    under the app and, for any app whose pixels carry alpha < 255 anywhere
    (rounded corners, translucent cards), committed no occlusion tiles, so the
    launcher stayed readable through the foreground app -- the leak this test
    pins. With a fully opaque app the tile-occlusion pass still culled the
    shell, which is why the pre-fix failure here showed as a whole-frame
    stale launcher (the app's first presentation did not win the focus the
    shell flips had already handed back). The pre-fix image fails this test
    with 0 px of difference in the upper band; the fixed image passes with
    the app owning every band sub-region.

This test pins the x86 journey behaviour end to end, so a regression that
reintroduces launcher bleed (or a dropped band repaint) on the path the
interactive journey walks fails here.

The test drives the real guest exactly the way the interactive journey does:
unlock with a swipe, open the app drawer with a tap, launch the Calculator with
a tap, wait for the app's own "presented to scanout" marker, then compare the
screendump against the launcher-only baseline:

  * the app frame must differ from the baseline across the screen (the app drew),
  * inside the upper panel band the app paints (the Calculator display card
    starts at y=110, `chrome::DISPLAY_Y0`), the app frame must NOT be the
    baseline's bytes: every sampled sub-region of the band must differ by more
    than a tolerance, so a band that is byte-identical to the launcher frame
    (the defect) fails the test.

It then walks the journey's evaluation sequence ('7', '+', '5', '=') and
asserts every keypress's band repaint reaches the scanout inside the display
card band (y 90..420): a dropped band repaint shows up as an unchanged band
(diff ~0) and fails the test.

Usage:
    python tests/verify_compositor_occlusion_x86_64.py
    python tests/verify_compositor_occlusion_x86_64.py --long   # also wait out a
                                                                # wall-clock minute
                                                                # boundary, when the
                                                                # shell's per-minute
                                                                # status-band repaint
                                                                # flip has occurred
"""

import argparse
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
IMAGE = os.path.join(ROOT, "target", "inter-os-bios.img")
# WHY the canonical master data disk: a bare unprovisioned disk makes the
# kernel fail closed on hardware entropy at boot (crypto/rng.rs panics with
# HardwareUnavailable before any surface exists), so the occlusion journey
# never reaches a launcher. tests/verify_x86_boot.py boots the same disk,
# always with snapshot=on so the shared base file is never written.
DATA_DISK = os.path.join(ROOT, "target", "inter-os-data-master.img")

# Distinct ports from tests/qemu/interaction_x86.py so parallel suites do not collide.
MONITOR_PORT = 44553
SERIAL_PORT = 43553

FRAMEBUFFER_W, FRAMEBUFFER_H = 720, 1440

BOOT_TIMEOUT = 240.0
SETTLE = 2.5

# The upper panel band the journey's glyph analysis measured: the launcher's
# greeting (y 56..196), date widget (y 56..206) and the top of the Today card
# (y 215+). The Calculator's own display card starts at y=110
# (apps/calculator/src/chrome.rs DISPLAY_Y0) and its tape/value rows run to
# y=420 (KEYPAD_TOP), so rows 90..216 are app-owned pixels once it is up.
BAND_Y0, BAND_Y1 = 90, 216

# The Calculator's whole display card (tape + result value), above the keypad.
# Every keypress re-inks inside this band, so a band repaint that never reaches
# the scanout shows up as an unchanged band here.
CARD_Y0, CARD_Y1 = 90, 420

# Sub-regions of the band, sampled independently so a leak in any one of them
# fails even if another region happens to differ. Each is a region where the
# launcher draws text/widgets and the Calculator draws its display card.
BAND_SUBREGIONS = [
    (30, 90, 470, 196),    # launcher greeting text block
    (470, 90, 690, 206),   # launcher date widget
    (30, 196, 690, 216),   # top edge of the launcher's Today card
    (40, 110, 680, 216),   # the Calculator's own display-card rows
]

# A sub-region must differ from the launcher baseline by at least this many
# pixels to count as "the app replaced it". Measured margins (see the test's
# own report): the defect leaves the region byte-identical (diff == 0), while a
# correctly composited Calculator card differs from the launcher's greeting by
# thousands of pixels. The tolerance sits far above noise and far below signal.
MIN_DIFF_PIXELS = 400

# Whole-screen sanity: the app frame must differ from the baseline somewhere.
MIN_FULLDIFF_PIXELS = 20_000

# A keypress repaint must move at least this many pixels inside the display
# card band (y 90..420). A digit press re-inks the result value and the pressed
# key's plate; the value alone spans thousands of pixels.
MIN_KEYPRESS_CARD_DIFF = 300

# The journey's Calculator interactions (tests/test_interactive_lifecycle.py):
# drawer card, then '7', '+', '5', '=' with their markers.
JOURNEY_KEYS = [
    ("7", (100, 680), r"Keypad digit pressed"),
    ("+", (598, 1130), r"Keypad operator selected"),
    ("5", (266, 850), r"Keypad digit pressed"),
    ("=", (598, 1290), r"Evaluation completed"),
]


class QemuMonitor:
    def __init__(self, port=MONITOR_PORT):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.sock.settimeout(4.0)
        self._drain()

    def _drain(self):
        try:
            while self.sock.recv(65536):
                pass
        except socket.timeout:
            pass
        except OSError:
            pass

    def cmd(self, text, settle=0.6):
        self._drain()
        self.sock.sendall(text.encode() + b"\n")
        time.sleep(settle)
        return self._drain()

    def screendump(self, ppm_path):
        self.cmd("screendump " + ppm_path.replace("\\", "/"), settle=1.2)
        for _ in range(40):
            if os.path.exists(ppm_path):
                return True
            time.sleep(0.25)
        return False


class GuestSerial:
    """Single long-lived COM1 connection drained by a background thread."""

    def __init__(self, port=SERIAL_PORT, wait=60.0):
        deadline = time.time() + wait
        self.sock = None
        while time.time() < deadline:
            try:
                self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
                break
            except OSError:
                time.sleep(0.4)
        if self.sock is None:
            raise RuntimeError("guest serial port never accepted a connection")

        self.log = []
        self._lock = threading.Lock()
        self._running = True
        self._thread = threading.Thread(target=self._reader, daemon=True)
        self._thread.start()

    def _reader(self):
        while self._running:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            if not chunk:
                break
            with self._lock:
                self.log.append(chunk.decode(errors="replace"))

    def text(self):
        with self._lock:
            return "".join(self.log)

    def wait_for(self, pattern, timeout=60.0, from_index=0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if re.search(pattern, self.text()[from_index:]):
                return True
            time.sleep(0.3)
        return False

    def send(self, command, settle=0.4):
        self.sock.sendall(command.encode() + b"\n")
        time.sleep(settle)

    def swipe_up(self, steps=10):
        x, y0, y1 = 360, 1300, 640
        self.send(f"INPUT_TOUCH DOWN {x} {y0} 0", settle=0.15)
        for i in range(1, steps):
            y = y0 + (y1 - y0) * i // steps
            self.send(f"INPUT_TOUCH MOVE {x} {y} 0", settle=0.05)
        self.send(f"INPUT_TOUCH UP {x} {y1} 0", settle=SETTLE)

    def tap(self, x, y):
        self.send(f"INPUT_TOUCH DOWN {x} {y} 0", settle=0.15)
        self.send(f"INPUT_TOUCH UP {x} {y} 0", settle=SETTLE)

    def close(self):
        self._running = False
        try:
            self.sock.close()
        except OSError:
            pass


def start_qemu(image=IMAGE, data_disk=DATA_DISK):
    if not os.path.exists(image):
        raise SystemExit(f"[SKIP] boot image missing: {image}")
    if not os.path.exists(data_disk):
        raise SystemExit(f"[SKIP] canonical data disk missing: {data_disk}")
    exe = None
    for cand in ("qemu-system-x86_64", "qemu-system-x86_64.exe"):
        try:
            subprocess.run([cand, "--version"], capture_output=True, check=True, timeout=30)
            exe = cand
            break
        except (OSError, subprocess.SubprocessError):
            continue
    if not exe:
        raise SystemExit("[SKIP] qemu-system-x86_64 not available on PATH")

    # WHY these exact machine flags: they mirror tests/verify_x86_boot.py.
    # `+rdrand` is not optional -- without hardware entropy the kernel fails
    # closed in crypto/rng.rs and panics during boot before any surface
    # exists, and q35/piix3-ide is the IDE layout the guest's storage driver
    # expects for the boot and data disks.
    cmd = [
        exe,
        "-machine", "q35",
        "-cpu", "qemu64,+rdrand",
        "-device", "piix3-ide,id=ide",
        "-drive", f"file={image},format=raw,if=none,id=bootd,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        # snapshot=on: the shared master disk is only ever read from.
        "-drive", f"file={data_disk},format=raw,if=none,id=datad,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
        "-m", "1024M",
        "-display", "none",
        "-monitor", f"tcp:127.0.0.1:{MONITOR_PORT},server,nowait",
        "-serial", f"tcp:127.0.0.1:{SERIAL_PORT},server,nowait",
        "-no-reboot",
    ]
    return subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def ppm_size(path):
    with open(path, "rb") as handle:
        header = handle.read(64)
    match = re.match(rb"P\d\s+(\d+)\s+(\d+)", header)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def wait_for_graphical_framebuffer(monitor, workdir):
    deadline = time.time() + BOOT_TIMEOUT
    probe = os.path.join(workdir, "probe.ppm")
    while time.time() < deadline:
        if os.path.exists(probe):
            os.remove(probe)
        if monitor.screendump(probe):
            size = ppm_size(probe)
            if size and size == (FRAMEBUFFER_W, FRAMEBUFFER_H):
                return True
        time.sleep(3.0)
    return False


def capture(monitor, workdir, name, outdir):
    """Screendump and return the frame as flat RGB bytes (3 bytes per pixel)."""
    ppm = os.path.join(workdir, name + ".ppm")
    if os.path.exists(ppm):
        os.remove(ppm)
    if not monitor.screendump(ppm):
        raise RuntimeError(f"screendump failed for {name}")
    try:
        from PIL import Image
    except ImportError:
        raise SystemExit("[SKIP] Pillow is required to decode screendumps")
    with Image.open(ppm) as img:
        img = img.convert("RGB")
        if outdir:
            img.save(os.path.join(outdir, name + ".png"))
        return img.tobytes()


def region_diff(frame_a, frame_b, x0, y0, x1, y1, width=FRAMEBUFFER_W):
    """Count pixels in [x0,x1) x [y0,y1) where the two frames differ."""
    diff = 0
    for y in range(y0, y1):
        base = y * width
        for x in range(x0, x1):
            i = (base + x) * 3
            if frame_a[i] != frame_b[i] or frame_a[i + 1] != frame_b[i + 1] or frame_a[i + 2] != frame_b[i + 2]:
                diff += 1
    return diff


def full_diff(frame_a, frame_b):
    return region_diff(frame_a, frame_b, 0, 0, FRAMEBUFFER_W, FRAMEBUFFER_H)


def dark_count(frame, x0, y0, x1, y1, width=FRAMEBUFFER_W):
    """Count pixels darker than mid-grey in the region (the journey's glyph metric)."""
    dark = 0
    for y in range(y0, y1):
        base = y * width
        for x in range(x0, x1):
            i = (base + x) * 3
            if (frame[i] + frame[i + 1] + frame[i + 2]) // 3 < 128:
                dark += 1
    return dark


class Results:
    def __init__(self):
        self.passed = 0
        self.failed = 0

    def check(self, ok, label, detail=""):
        if ok:
            self.passed += 1
            print(f"PASS: {label}{(' -> ' + detail) if detail else ''}")
        else:
            self.failed += 1
            print(f"FAIL: {label}{(' -> ' + detail) if detail else ''}")
        return ok


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=os.path.join(ROOT, "target", "compositor_occlusion"))
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--data-disk", default=DATA_DISK)
    parser.add_argument("--keep", action="store_true", help="leave QEMU running")
    parser.add_argument("--long", action="store_true",
                        help="also verify after a wall-clock minute boundary (shell clock repaint)")
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)
    proc = start_qemu(args.image, args.data_disk)
    results = Results()

    try:
        monitor = None
        for _ in range(40):
            try:
                monitor = QemuMonitor()
                break
            except OSError:
                time.sleep(0.5)
        if monitor is None:
            raise RuntimeError("QEMU monitor did not accept a connection")

        serial = GuestSerial()

        with tempfile.TemporaryDirectory() as workdir:
            if not results.check(
                wait_for_graphical_framebuffer(monitor, workdir),
                "guest reaches a graphical framebuffer",
                f"{FRAMEBUFFER_W}x{FRAMEBUFFER_H}",
            ):
                raise SystemExit(1)

            results.check(
                serial.wait_for(r"name=launcher", timeout=120.0),
                "userspace launcher task is running",
            )

            # Unlock to the home screen exactly as the journey does.
            serial.wait_for(r"Boot presentation complete; lock screen is now guest-owned|Lock surface rendered", timeout=90.0)
            serial.swipe_up()
            if not serial.wait_for(r"Device unlocked", timeout=30.0):
                serial.swipe_up()
                serial.wait_for(r"Device unlocked", timeout=30.0)
            time.sleep(2.5)

            # Baseline: launcher home only, no app.
            baseline = capture(monitor, workdir, "baseline_launcher", args.out)

            # Launch the Calculator over the launcher via the drawer, the way the
            # interactive journey does (drawer at (590,1110), Calculator card at
            # (359,256) inside the drawer).
            serial.tap(590, 1110)
            time.sleep(1.5)
            serial.tap(359, 256)
            launched = serial.wait_for(
                r"Launched application from real touch input|Launched registered application",
                timeout=30.0,
            )
            results.check(launched, "launcher recorded the app launch")
            presented = serial.wait_for(r"\[CALCULATOR\] Initial frame presented to hardware scanout", timeout=60.0)
            results.check(presented, "Calculator presented its first frame")
            time.sleep(SETTLE)

            app_frame = capture(monitor, workdir, "app_calculator", args.out)

            # --- The occlusion assertions -------------------------------------
            whole = full_diff(baseline, app_frame)
            results.check(
                whole >= MIN_FULLDIFF_PIXELS,
                "the launched app repainted the scanout (whole-frame diff)",
                f"{whole} px differ vs launcher baseline",
            )

            band_diff = region_diff(baseline, app_frame, 0, BAND_Y0, FRAMEBUFFER_W, BAND_Y1)
            band_px = FRAMEBUFFER_W * (BAND_Y1 - BAND_Y0)
            base_dark = dark_count(baseline, 0, BAND_Y0, FRAMEBUFFER_W, BAND_Y1)
            app_dark = dark_count(app_frame, 0, BAND_Y0, FRAMEBUFFER_W, BAND_Y1)
            print(f"INFO: upper band y{BAND_Y0}..{BAND_Y1}: diff={band_diff}/{band_px} px, "
                  f"dark baseline={base_dark} app={app_dark}")

            for (x0, y0, x1, y1) in BAND_SUBREGIONS:
                d = region_diff(baseline, app_frame, x0, y0, x1, y1)
                print(f"INFO: subregion ({x0},{y0})-({x1},{y1}): diff={d} px")
                results.check(
                    d >= MIN_DIFF_PIXELS,
                    f"app owns the scanout in subregion ({x0},{y0})-({x1},{y1})",
                    f"{d} px differ (need >= {MIN_DIFF_PIXELS}); 0 means launcher pixels persisted",
                )

            # --- The eval band-repaint sequence -------------------------------
            # WHY this is here: the journey's glyph analysis measured the dark
            # rows of the Calculator's tape band (y 90..216, TAPE_Y0=110) and
            # found them unchanged across the app's evaluation -- the app's
            # band repaints were not reaching the scanout. Each keypress below
            # re-inks the display card; the scanout must move with every one.
            prev_frame = app_frame
            for label, (tx, ty), marker in JOURNEY_KEYS:
                mark = len(serial.text())
                serial.tap(tx, ty)
                ok = serial.wait_for(marker, timeout=20.0, from_index=mark)
                results.check(ok, f"Calculator answered the '{label}' press")
                time.sleep(1.5)
                frame = capture(monitor, workdir, f"app_after_{label.replace('+', 'plus')}", args.out)
                card_diff = region_diff(prev_frame, frame, 0, CARD_Y0, FRAMEBUFFER_W, CARD_Y1)
                print(f"INFO: after '{label}': display-card band diff={card_diff} px")
                results.check(
                    card_diff >= MIN_KEYPRESS_CARD_DIFF,
                    f"the '{label}' repaint reached the scanout (card band y{CARD_Y0}..{CARD_Y1})",
                    f"{card_diff} px moved (need >= {MIN_KEYPRESS_CARD_DIFF}); 0 means the band repaint was dropped",
                )
                # The app must still own the upper band after every repaint.
                upper_diff = region_diff(baseline, frame, 0, BAND_Y0, FRAMEBUFFER_W, BAND_Y1)
                results.check(
                    upper_diff >= MIN_DIFF_PIXELS,
                    f"app still owns the upper band after '{label}'",
                    f"{upper_diff} px differ from the launcher baseline",
                )
                prev_frame = frame
            app_frame = prev_frame

            if args.long:
                # Wait out a wall-clock minute boundary: the shell repaints its
                # status band and flips once a minute even while an app holds the
                # foreground, and that flip is the leak's trigger in the field.
                print("[*] --long: waiting 70 s for a wall-clock minute boundary + shell repaint...")
                time.sleep(70.0)
                app_frame_late = capture(monitor, workdir, "app_calculator_after_minute", args.out)
                for (x0, y0, x1, y1) in BAND_SUBREGIONS:
                    d = region_diff(baseline, app_frame_late, x0, y0, x1, y1)
                    print(f"INFO(long): subregion ({x0},{y0})-({x1},{y1}): diff={d} px")
                    results.check(
                        d >= MIN_DIFF_PIXELS,
                        f"app still owns the scanout after a shell repaint ({x0},{y0})-({x1},{y1})",
                        f"{d} px differ (need >= {MIN_DIFF_PIXELS})",
                    )

            Path = __import__("pathlib").Path
            Path(args.out, "serial_tail.txt").write_text(serial.text(), encoding="utf-8", errors="replace")
            results.check(
                "KERNEL PANIC" not in serial.text(),
                "guest reported no kernel panic during interaction",
            )
            serial.close()
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 - report any harness failure as a failure
        results.failed += 1
        print(f"FAIL: occlusion harness -> {exc}")
    finally:
        if not args.keep and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()

    print(f"\n{results.passed} passed, {results.failed} failed")
    return 1 if results.failed else 0


if __name__ == "__main__":
    sys.exit(main())