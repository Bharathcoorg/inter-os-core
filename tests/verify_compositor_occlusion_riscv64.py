#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""H-01 occlusion regression for RISC-V 64: a foreground app must own every
scanout row it paints; the launcher must not bleed through it.

STATUS: RUN on real QEMU. The first run against the committed H-01 fix FAILED
every pixel assertion (0 px of app frame vs the launcher baseline, whole
frame) and exposed the same real defect the aarch64 journey found: the arch
SurfaceWrite syscall handler copies pixels straight into Surface.pixels
without latching has_frame (only the SurfaceManager::write_surface helper
latches, and the guest's apps draw through the syscall), so the post-fix flip
gated EVERY drawn surface out of the focus anchor, the occlusion pass and the
blend pass, and the scanout froze at the platform clear. On this arch the
Bochs VBE display is the ONLY scanout (the kernel has no virtio-gpu), so the
bochs screendump is the platform's scanout observation point, not a
convenience. The fix -- a frame-latch repair at the top of flip() in
kernel-riscv64/src/display.rs -- is pinned by
tests/test_compositor_focus_occlusion_arch_contract.py and by the kernel unit
suite. With the fix this journey passes AS WRITTEN: 25/25 checks, exit 0, on
two independent runs; no band threshold, tap coordinate or tolerance was
tuned -- every sub-region clears its margin by more than 30x. The host-side
gates that accompany the fix are the source contracts in
tests/test_compositor_focus_occlusion_arch_contract.py and the
kernel-riscv64 unit pins in kernel-riscv64/src/display.rs (the crate cannot
be built for the host toolchain -- its sbi.rs inline asm uses RISC-V
registers -- so the pins are verified by the bare-metal target check plus the
source contracts). Do not read this file's existence as a runtime pass; read
its verdict lines.

WHY this test exists (mirrors tests/verify_compositor_occlusion_x86_64.py and
tests/verify_compositor_occlusion_aarch64.py): finding H-01 measured a
HIGH-severity background-surface pixel leak on aarch64/riscv64. Their
compositor (kernel-riscv64/src/display.rs SurfaceManager::flip) used to blend
EVERY visible surface in z-order with alpha != 0 on every flip, with no focus
filter and no occlusion cull, the full-cover clear was decided by the FIRST
pixel's alpha, and -- unlike aarch64 -- the blit ignored each surface's x/y
offset entirely and always composited at (0, 0). A translucent foreground app
therefore composited over -- and revealed -- whatever was beneath (e.g. a
backgrounded Vault/sensitive app), readable on scanout AND in screendumps/
Recents captures. The riscv64 interactive journey
(tests/verify_riscv_interactive.py) documented the leak as pre-existing
platform behaviour and worked around it with baseline-relative glyph checks:
"the scanout composites the launcher surface's pixels into the app frame
(pre-existing platform behaviour, boot-varying content)".

The fix ports x86's discipline: a per-flip focus anchor, the focus filter
(lower-z, different-owner surfaces skipped in BOTH the occlusion pass and
blending), 64x64 tile occlusion where ONLY fully opaque surfaces commit
tiles, no-frame surfaces never blended, the full-cover clear skipped only when
a fully opaque origin surface provably replaces every scanout pixel, and the
blit moved to the surface's real (x, y) offset, clipped to the framebuffer.

The journey's foreground (Calculator) carries pixels with alpha < 255 -- that
is precisely why the launcher used to show through it -- so it exercises the
translucent path the focus filter must cull:

  * Pre-fix: the launcher's surface composites under the app's translucent
    pixels; in the upper panel band (y 90..216: the launcher's greeting, date
    widget and the top of the Today card) the scanout keeps launcher ink, and
    a band sub-region that the app paints only translucently stays close to
    the launcher baseline (the defect the x86 journey measured as diff == 0).
  * Post-fix: the launcher is background (lower z, different owner than the
    focused app) and is skipped in both passes; the band shows the platform
    background plus the app's own pixels, so every sampled sub-region differs
    from the launcher baseline by more than the tolerance.

It then walks the journey's evaluation sequence ('7', '+', '5', '=') and
asserts every keypress's band repaint reaches the scanout inside the display
card band (y 90..420): a dropped band repaint shows up as an unchanged band
(diff ~0) and fails the test.

The launch path is the riscv64 interactive journey's own (do NOT "fix" it to
a drawer-icon tap): the arch package registries have no first-party seed, so
the App Drawer is legitimately EMPTY on a fresh arch image; the Calculator is
launched from the Live Widgets dashboard whose widget arm calls
`std::app_launch("org.interos.calculator")` directly. Tap boxes are derived
from the launcher layout source (same source builds for every arch) exactly
as tests/verify_riscv_interactive.py derives them.

Usage (on a RISC-V 64 QEMU host):
    python tests/verify_compositor_occlusion_riscv64.py
    python tests/verify_compositor_occlusion_riscv64.py --long   # also wait
                                                                  # out a
                                                                  # wall-clock
                                                                  # minute
                                                                  # boundary
"""

import argparse
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

ROOT = Path(__file__).resolve().parents[1]
KERNEL_ELF = ROOT / "kernel-riscv64" / "target" / "riscv64gc-unknown-none-elf" / "debug" / "kernel-riscv64"

FRAMEBUFFER_W, FRAMEBUFFER_H = 720, 1440

# The upper panel band the x86 journey's glyph analysis measured; the launcher
# and Calculator sources are shared across arches, so the same bands apply:
# the launcher's greeting (y 56..196), date widget (y 56..206) and the top of
# the Today card (y 215+); the Calculator's display card starts at y=110
# (apps/calculator/src/chrome.rs DISPLAY_Y0) and its tape/value rows run to
# y=420 (KEYPAD_TOP), so rows 90..216 are app-owned pixels once it is up.
BAND_Y0, BAND_Y1 = 90, 216

# The Calculator's whole display card (tape + result value), above the keypad.
CARD_Y0, CARD_Y1 = 90, 420

# Sub-regions of the band, sampled independently so a leak in any one of them
# fails even if another region happens to differ (same regions as the x86
# journey: each is a region where the launcher draws text/widgets and the
# Calculator draws its display card).
BAND_SUBREGIONS = [
    (30, 90, 470, 196),    # launcher greeting text block
    (470, 90, 690, 206),   # launcher date widget
    (30, 196, 690, 216),   # top edge of the launcher's Today card
    (40, 110, 680, 216),   # the Calculator's own display-card rows
]

# A sub-region must differ from the launcher baseline by at least this many
# pixels to count as "the app replaced it". The defect leaves launcher ink in
# the region (the band stays close to the launcher frame); a correctly
# composited Calculator card over the platform background differs by
# hundreds-to-thousands of pixels.
MIN_DIFF_PIXELS = 400

# Whole-screen sanity: the app frame must differ from the baseline somewhere.
MIN_FULLDIFF_PIXELS = 20_000

# A keypress repaint must move at least this many pixels inside the display
# card band (y 90..420).
MIN_KEYPRESS_CARD_DIFF = 300

SETTLE = 2.5

# The journey's tap boxes, derived exactly as tests/verify_riscv_interactive.py
# derives them from the launcher layout source:
#   App Drawer      (590, 1110)
#   Nav-bar Home    (360, 1420)  (nav.rs BAND_TOP 1380..1440, centre third)
#   Weather card    (570, 150)   (home.rs date_widget Rect(470, 56, 220, 150))
#   Calculator widget (527, 225) (live_widgets.rs row-1 card x=375 w=305,
#                                 main.rs LiveWidgets arm y 135..315 x 375..680)
DRAWER_TAP = (590, 1110)
HOME_TAP = (360, 1420)
WEATHER_TAP = (570, 150)
CALC_WIDGET_TAP = (527, 225)

# The journey's Calculator interactions with the arch guest's serial markers
# (tests/verify_riscv_interactive.py Operation 5):
# '7' (100,680), '+' (598,1120), '5' (266,800), '=' (598,1280).
JOURNEY_KEYS = [
    ("7", (100, 680), ["Keypad digit pressed.", "Post-input frame presented."]),
    ("+", (598, 1120), ["Keypad operator selected.", "Post-input frame presented."]),
    ("5", (266, 800), ["Keypad digit pressed.", "Post-input frame presented."]),
    ("=", (598, 1280), ["Evaluation completed.", "Post-input frame presented."]),
]


def find_qemu(binary="qemu-system-riscv64.exe"):
    if "QEMU_RISCV64" in os.environ and os.path.exists(os.environ["QEMU_RISCV64"]):
        return os.environ["QEMU_RISCV64"]
    found = shutil.which(binary)
    if found:
        return found
    candidates = [
        os.path.expanduser(f"~/qemu/{binary}"),
        r"C:\Program Files\qemu\qemu-system-riscv64.exe",
        r"C:\qemu\qemu-system-riscv64.exe",
        r"C:\Users\bhara\qemu\qemu-system-riscv64.exe",
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    return binary


def get_free_ports(count=2):
    socks = []
    ports = []
    for _ in range(count):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        ports.append(s.getsockname()[1])
        socks.append(s)
    for s in socks:
        s.close()
    return ports


def send_monitor_cmd(sock, cmd):
    if not sock:
        return ""
    if cmd:
        try:
            sock.sendall((cmd + "\n").encode("utf-8"))
        except (socket.error, OSError):
            return ""
    resp = b""
    start_t = time.time()
    while time.time() - start_t < 5.0:
        try:
            chunk = sock.recv(4096)
            if not chunk:
                break
            resp += chunk
            if b"(qemu)" in resp:
                break
        except socket.timeout:
            continue
        except OSError:
            break
    time.sleep(0.2)
    return resp.decode("utf-8", errors="replace")


def wait_for_screendump(ppm_path, timeout=10.0):
    start = time.time()
    while time.time() - start < timeout:
        if os.path.exists(ppm_path) and os.path.getsize(ppm_path) > 1000:
            return True
        time.sleep(0.05)
    return os.path.exists(ppm_path)


class SerialReader:
    """Line-buffered guest serial reader (mirrors tests/verify_riscv_interactive.py)."""

    def __init__(self, sock, log_path=None):
        self.sock = sock
        try:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        self.buf = b""
        self.captured_logs = []
        self.log_path = log_path

    def has_seen(self, pattern):
        return any(pattern in line for line in self.captured_logs)

    def text(self):
        return "\n".join(self.captured_logs)

    def send(self, line):
        time.sleep(0.25)
        cmd_bytes = line.encode("utf-8") if isinstance(line, str) else line
        self.sock.sendall(cmd_bytes)

    def swipe_up(self):
        self.send("SWIPE 360 1350 360 300 5\n")

    def tap(self, x, y):
        self.send(f"TAP {x} {y}\n")

    def wait_for(self, marker, timeout=25.0):
        start_t = time.time()
        while time.time() - start_t < timeout:
            try:
                data = self.sock.recv(4096)
                if not data:
                    break
                self.buf += data
                while b"\n" in self.buf:
                    line, self.buf = self.buf.split(b"\n", 1)
                    decoded = line.decode("utf-8", errors="replace").strip()
                    if decoded:
                        self.captured_logs.append(decoded)
                        if self.log_path:
                            try:
                                with open(self.log_path, "a", encoding="utf-8") as f:
                                    f.write(decoded + "\n")
                            except OSError:
                                pass
                        if isinstance(marker, (list, tuple)):
                            if any(m in decoded for m in marker):
                                return True
                        elif marker in decoded:
                            return True
            except socket.timeout:
                continue
            except ConnectionResetError:
                time.sleep(0.1)
                continue
        return False


def ppm_size(path):
    with open(path, "rb") as handle:
        header = handle.read(64)
    match = re.match(rb"P\d\s+(\d+)\s+(\d+)", header)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def wait_for_graphical_framebuffer(monitor, workdir):
    deadline = time.time() + 240.0
    probe = os.path.join(workdir, "probe.ppm")
    while time.time() < deadline:
        if os.path.exists(probe):
            os.remove(probe)
        send_monitor_cmd(monitor, f"screendump {probe}")
        if wait_for_screendump(probe):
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
    send_monitor_cmd(monitor, f"screendump {ppm}")
    if not wait_for_screendump(ppm):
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
            if (
                frame_a[i] != frame_b[i]
                or frame_a[i + 1] != frame_b[i + 1]
                or frame_a[i + 2] != frame_b[i + 2]
            ):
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
    parser = argparse.ArgumentParser(description="InterOS RISC-V 64 compositor occlusion journey (H-01)")
    parser.add_argument("--out", default=str(ROOT / "target" / "compositor_occlusion_riscv64"))
    parser.add_argument("--kernel", default=str(KERNEL_ELF))
    parser.add_argument("--keep", action="store_true", help="leave QEMU running")
    parser.add_argument(
        "--long",
        action="store_true",
        help="also verify after a wall-clock minute boundary (launcher clock repaint)",
    )
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)
    if not os.path.exists(args.kernel):
        print("[*] Building RISC-V 64 kernel image...")
        subprocess.run(
            [sys.executable, str(ROOT / "tools" / "interos.py"), "build", "--target", "riscv64"],
            check=True,
        )
    if not os.path.exists(args.kernel):
        raise SystemExit(f"[SKIP] kernel image missing: {args.kernel}")

    qemu_exe = find_qemu("qemu-system-riscv64.exe")
    ser_port, mon_port = get_free_ports(2)
    cmd = [
        qemu_exe,
        "-M", "virt",
        "-cpu", "rv64",
        "-m", "1024M",
        "-bios", "default",
        "-kernel", args.kernel,
        "-display", "none",
        "-chardev", f"socket,id=ser0,host=127.0.0.1,port={ser_port},server=on,wait=on",
        "-serial", "chardev:ser0",
        "-chardev", f"socket,id=mon0,host=127.0.0.1,port={mon_port},server=on,wait=off",
        "-mon", "chardev=mon0,mode=readline",
        "-device", "bochs-display",
        "-no-reboot",
    ]
    print(f"[*] Launching QEMU RISC-V 64 on isolated ports ser={ser_port}, mon={mon_port}...")
    proc = subprocess.Popen(cmd, cwd=str(ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    results = Results()
    reader = None
    try:
        serial_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        serial_sock.settimeout(5.0)
        deadline = time.time() + 30.0
        while True:
            try:
                serial_sock.connect(("127.0.0.1", ser_port))
                break
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.5)
        serial_sock.settimeout(0.5)
        reader = SerialReader(serial_sock, log_path=str(ROOT / "target" / "riscv64_occlusion_serial.log"))

        monitor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        monitor.settimeout(5.0)
        deadline = time.time() + 30.0
        while True:
            try:
                monitor.connect(("127.0.0.1", mon_port))
                break
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.5)
        monitor.settimeout(0.5)

        with tempfile.TemporaryDirectory() as workdir:
            if not results.check(
                wait_for_graphical_framebuffer(monitor, workdir),
                "guest reaches a graphical framebuffer",
                f"{FRAMEBUFFER_W}x{FRAMEBUFFER_H}",
            ):
                raise SystemExit(1)

            lock_ready = reader.wait_for(
                ["Boot presentation complete; lock screen is now guest-owned", "Lock surface rendered."],
                timeout=90.0,
            )
            results.check(lock_ready, "lock screen is guest-owned")
            if not lock_ready:
                raise SystemExit(1)

            # Unlock to the home screen exactly as the interactive journey does.
            reader.swipe_up()
            unlocked = reader.wait_for(
                "Device unlocked via swipe/slide gesture. Home surface rendered.", timeout=30.0
            )
            if not unlocked:
                reader.swipe_up()
                unlocked = reader.wait_for(
                    "Device unlocked via swipe/slide gesture. Home surface rendered.", timeout=30.0
                )
            results.check(unlocked, "device unlocked to HomeScreen")
            time.sleep(SETTLE)

            # Baseline: launcher home only, no app.
            baseline = capture(monitor, workdir, "baseline_launcher", args.out)

            # Launch the Calculator over the launcher via the widget dashboard,
            # the way the interactive journey does (the arch drawer catalogue is
            # legitimately empty -- see the module docstring).
            reader.tap(*DRAWER_TAP)
            drawer = reader.wait_for("App Drawer opened", timeout=15.0)
            if not drawer:
                reader.tap(*DRAWER_TAP)
                drawer = reader.wait_for("App Drawer opened", timeout=15.0)
            results.check(drawer, "App Drawer opened")
            reader.tap(*HOME_TAP)
            back_home = reader.wait_for("Returned to Home from App Drawer.", timeout=15.0)
            if not back_home:
                reader.tap(*HOME_TAP)
                back_home = reader.wait_for("Returned to Home from App Drawer.", timeout=15.0)
            results.check(back_home, "returned Home from App Drawer")
            reader.tap(*WEATHER_TAP)
            widgets = reader.wait_for("Live Widgets opened via top weather card tap.", timeout=15.0)
            if not widgets:
                reader.tap(*WEATHER_TAP)
                widgets = reader.wait_for("Live Widgets opened via top weather card tap.", timeout=15.0)
            results.check(widgets, "Live Widgets dashboard opened")
            reader.tap(*CALC_WIDGET_TAP)
            presented = reader.wait_for("Initial frame presented to hardware scanout", timeout=60.0)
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
            print(
                f"INFO: upper band y{BAND_Y0}..{BAND_Y1}: diff={band_diff}/{band_px} px, "
                f"dark baseline={base_dark} app={app_dark}"
            )

            for (x0, y0, x1, y1) in BAND_SUBREGIONS:
                d = region_diff(baseline, app_frame, x0, y0, x1, y1)
                print(f"INFO: subregion ({x0},{y0})-({x1},{y1}): diff={d} px")
                results.check(
                    d >= MIN_DIFF_PIXELS,
                    f"app owns the scanout in subregion ({x0},{y0})-({x1},{y1})",
                    f"{d} px differ (need >= {MIN_DIFF_PIXELS}); a small diff means launcher "
                    "pixels persisted through the app's translucent pixels (H-01 leak)",
                )

            # --- The eval band-repaint sequence --------------------------------
            # Each keypress re-inks the display card; the scanout must move with
            # every one, and the app must still own the upper band afterwards.
            prev_frame = app_frame
            for label, (tx, ty), markers in JOURNEY_KEYS:
                reader.tap(tx, ty)
                ok = reader.wait_for(markers, timeout=20.0)
                results.check(ok, f"Calculator answered the '{label}' press")
                time.sleep(1.5)
                frame = capture(monitor, workdir, f"app_after_{label.replace('+', 'plus')}", args.out)
                card_diff = region_diff(prev_frame, frame, 0, CARD_Y0, FRAMEBUFFER_W, CARD_Y1)
                print(f"INFO: after '{label}': display-card band diff={card_diff} px")
                results.check(
                    card_diff >= MIN_KEYPRESS_CARD_DIFF,
                    f"the '{label}' repaint reached the scanout (card band y{CARD_Y0}..{CARD_Y1})",
                    f"{card_diff} px moved (need >= {MIN_KEYPRESS_CARD_DIFF}); 0 means the band "
                    "repaint was dropped",
                )
                upper_diff = region_diff(baseline, frame, 0, BAND_Y0, FRAMEBUFFER_W, BAND_Y1)
                results.check(
                    upper_diff >= MIN_DIFF_PIXELS,
                    f"app still owns the upper band after '{label}'",
                    f"{upper_diff} px differ from the launcher baseline",
                )
                prev_frame = frame
            app_frame = prev_frame

            if args.long:
                # Wait out a wall-clock minute boundary: the launcher repaints
                # its clock band once a minute even while an app holds the
                # foreground, and that repaint's flip is a leak trigger in the
                # field (the x86 journey's --long arm).
                print("[*] --long: waiting 70 s for a wall-clock minute boundary + launcher repaint...")
                time.sleep(70.0)
                app_frame_late = capture(monitor, workdir, "app_calculator_after_minute", args.out)
                for (x0, y0, x1, y1) in BAND_SUBREGIONS:
                    d = region_diff(baseline, app_frame_late, x0, y0, x1, y1)
                    print(f"INFO(long): subregion ({x0},{y0})-({x1},{y1}): diff={d} px")
                    results.check(
                        d >= MIN_DIFF_PIXELS,
                        f"app still owns the scanout after a launcher repaint ({x0},{y0})-({x1},{y1})",
                        f"{d} px differ (need >= {MIN_DIFF_PIXELS})",
                    )

            serial_text = reader.text()
            (Path(args.out) / "serial_tail.txt").write_text(serial_text, encoding="utf-8", errors="replace")
            results.check(
                "KERNEL PANIC" not in serial_text,
                "guest reported no kernel panic during interaction",
            )
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 - report any harness failure as a failure
        results.failed += 1
        print(f"FAIL: occlusion harness -> {exc}")
    finally:
        if reader is not None:
            try:
                reader.sock.close()
            except OSError:
                pass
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