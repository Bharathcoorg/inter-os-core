#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
End-to-End Interactive Smartphone Lifecycle Verification Test for InterOS Core on AArch64.

Validates the full vertical slice on QEMU AArch64:
1. Kernel boot & self-tests
2. Userspace PID 1 service-manager startup
3. System services, compositor, and launcher startup in Ring 3 / EL0
4. Launcher LockScreen presentation
5. Hardware swipe-up unlock to HomeScreen
6. Hardware touch tap dispatch to App Drawer (opens; holds no first-party
   icons on arch by design -- see the WHY note below)
7. Hardware touch tap dispatch to launch an application (Calculator) via
   the Live Widgets dashboard's calculator widget reached from the home
   surface (see the WHY note below)
8. Child application surface allocation, rendering, and calculation (7 + 5 = 12)
9. Hardware touch tap dispatch to child Back button (<)
10. Child application exit and surface destruction
11. Parent (Launcher) waitpid reaping and home screen canvas re-presentation
12. Bochs-display PCI scanout screendump verification (P6 PPM) with entropy validation

WHY the Calculator launch taps the widget dashboard instead of an App Drawer
icon on AArch64 (do NOT "fix" this back to a drawer icon tap): the arch
package registries deliberately have NO first-party seed/backfill path --
see the "WHY this registry needs no kind filter and no first-party skip"
comment in kernel-aarch64/src/package/registry.rs (~lines 906-911) and the
RISC-V twin: only `stage()` writes records there and it refuses zero-signer
publishers, so no system-managed package id can exist in the registry until
something is genuinely installed. The launcher catalogue is registry-backed
(`refresh_package_catalog` in apps/launcher/src/main.rs lists active
packages only), so the App Drawer is legitimately EMPTY on a fresh arch
image. x86 differs only because its registry backfills first-party entries
(kernel/src/package/registry.rs `backfill_first_party_entries`, ~line 1281).
The drawer step is kept because opening the drawer is real, asserted
behaviour; the launch itself goes through the Live Widgets dashboard, whose
calculator widget arm calls `std::app_launch("org.interos.calculator")`
directly by name (apps/launcher/src/main.rs, the "Build status widget
(135..315, 375..680)" arm at ~line 6305), which the kernel's embedded-image
fallback spawns. The launch assertions ([SPAWN] + "Initial frame presented
to hardware scanout") are unchanged and unweakened.

Widget tap coordinates are DERIVED from the launcher layout source, not
guessed pixels (the same launcher source builds for every arch):
- Home date/weather card tap box: apps/launcher/src/main.rs HomeScreen arm,
  `y 64..235 && x 460..680` (painted widget: `date_widget` Rect(470, 56,
  220, 150) in apps/launcher/src/screens/home.rs). Tapped at (570, 150);
  opens ViewMode::LiveWidgets.
- Calculator widget tap box: apps/launcher/src/main.rs LiveWidgets arm,
  `y 135..315 && x 375..680`, matching the row-1 card rect x=375 w=305
  (`ram_row_at` in apps/launcher/src/screens/live_widgets.rs). Tapped at
  the box centre (527, 225).
"""

import argparse
import socket
import subprocess
import time
import os
import shutil
import sys
from pathlib import Path

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace', line_buffering=True)

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent

def find_qemu(binary="qemu-system-aarch64.exe"):
    if "QEMU_AARCH64" in os.environ and os.path.exists(os.environ["QEMU_AARCH64"]):
        return os.environ["QEMU_AARCH64"]
    found = shutil.which(binary)
    if found:
        return found
    candidates = [
        os.path.expanduser(f"~/qemu/{binary}"),
        rf"C:\Program Files\qemu\{binary}",
        rf"C:\qemu\{binary}",
        r"C:\Users\bhara\qemu\qemu-system-aarch64.exe",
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
        s.bind(('127.0.0.1', 0))
        ports.append(s.getsockname()[1])
        socks.append(s)
    for s in socks:
        s.close()
    return ports

def get_free_port():
    return get_free_ports(1)[0]

def send_monitor_cmd(sock, cmd):
    if not sock:
        return ""
    if cmd:
        try:
            sock.sendall((cmd + "\n").encode('utf-8'))
        except (socket.error, OSError):
            return ""
    resp = b""
    start_t = time.time()
    while time.time() - start_t < 5.0:
        try:
            chunk = sock.recv(1024)
            if not chunk:
                break
            resp += chunk
            if b"(qemu)" in resp:
                break
        except socket.timeout:
            continue
    time.sleep(0.2)
    return resp.decode('utf-8', errors='replace')

def wait_for_screendump(ppm_path, timeout=5.0):
    start = time.time()
    while time.time() - start < timeout:
        if os.path.exists(ppm_path) and os.path.getsize(ppm_path) > 1000:
            return os.path.getsize(ppm_path)
        time.sleep(0.05)
    return os.path.getsize(ppm_path) if os.path.exists(ppm_path) else 0

class SerialReader:
    def __init__(self, sock):
        self.sock = sock
        try:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        self.buf = b""
        self.captured_logs = []
        self.cmd_log_idx = 0

    def get_last_matching(self, pattern):
        for line in reversed(self.captured_logs):
            if pattern in line:
                return line
        return None

    def has_seen(self, pattern):
        return any(pattern in line for line in self.captured_logs)

    def send(self, line):
        time.sleep(0.25)
        self.cmd_log_idx = len(self.captured_logs)
        cmd_bytes = line.encode("utf-8") if isinstance(line, str) else line
        self.sock.sendall(cmd_bytes)

    def wait_for(self, marker, timeout=25.0, print_keywords=None):
        start_scan = self.cmd_log_idx
        for idx, log in enumerate(self.captured_logs[start_scan:], start=start_scan):
            if isinstance(marker, (list, tuple)):
                if any(m in log for m in marker):
                    self.cmd_log_idx = idx + 1
                    return True
            elif marker in log:
                self.cmd_log_idx = idx + 1
                return True

        start_t = time.time()
        while time.time() - start_t < timeout:
            try:
                data = self.sock.recv(4096)
                if not data:
                    break
                self.buf += data
                while b"\n" in self.buf:
                    line, self.buf = self.buf.split(b"\n", 1)
                    decoded = line.decode('utf-8', errors='replace').strip()
                    if decoded:
                        self.captured_logs.append(decoded)
                        idx = len(self.captured_logs) - 1
                        try:
                            with open("target/aarch64_serial.log", "a", encoding="utf-8") as f:
                                f.write(decoded + "\n")
                        except Exception:
                            pass
                        if (print_keywords and any(k in decoded for k in print_keywords)) or any(k in decoded for k in ["PANIC", "FAULT", "EXCEPTION"]):
                            print(f"  [AARCH64 GUEST] {decoded}", flush=True)
                        if isinstance(marker, (list, tuple)):
                            if any(m in decoded for m in marker):
                                self.cmd_log_idx = idx + 1
                                return True
                        elif marker in decoded:
                            self.cmd_log_idx = idx + 1
                            return True
            except socket.timeout:
                continue
            except ConnectionResetError:
                time.sleep(0.1)
                continue
        return False

def verify_ppm_file(path_str, min_size=500000):
    p = Path(path_str)
    assert p.exists(), f"PPM file does not exist: {p}"
    sz = p.stat().st_size
    assert sz > min_size, f"PPM file too small ({sz} bytes <= {min_size}): {p}"
    with open(p, "rb") as f:
        header = f.readline().strip()
        assert header == b"P6", f"PPM header invalid: {header} (expected P6)"
        line = f.readline().strip()
        while line.startswith(b"#"):
            line = f.readline().strip()
        dims = line.split()
        w, h = int(dims[0]), int(dims[1])
        assert w == 720 and h == 1440, f"Unexpected display resolution: {w}x{h} (expected 720x1440)"
        maxval = f.readline().strip()
        assert maxval == b"255", f"Unexpected maxval: {maxval}"
        
        pixels = f.read()
        expected_bytes = w * h * 3
        assert len(pixels) == expected_bytes, f"Truncated PPM pixel data: {len(pixels)} != {expected_bytes}"
        
        step = max(1, len(pixels) // (3 * 20000))
        colors = set()
        for i in range(0, len(pixels), 3 * step):
            colors.add((pixels[i], pixels[i+1], pixels[i+2]))
        
        assert len(colors) >= 20, f"Display frame appears blank or uniform ({len(colors)} distinct colors)"
    print(f"[VERIFY PPM] [OK] Genuine P6 PPM confirmed: {p.name} ({w}x{h}, {sz} bytes, {len(colors)} distinct sampled colours)")

def verify_visual_pixel_change(path_before, path_after, row_start=150, row_end=350, w=720):
    def extract_band(path):
        with open(path, "rb") as f:
            for _ in range(3):
                l = f.readline()
                while l.startswith(b"#"):
                    l = f.readline()
            pixels = f.read()
            start_byte = row_start * w * 3
            end_byte = row_end * w * 3
            return pixels[start_byte:end_byte]

    band_before = extract_band(path_before)
    band_after = extract_band(path_after)
    diff = sum(1 for a, b in zip(band_before, band_after) if a != b)
    assert diff > 0, f"No pixel change detected in calculation area between {path_before} and {path_after}"
    print(f"[VERIFY PIXELS] [OK] Display result area ({row_start}..{row_end} px) changed: {diff} differing bytes confirmed between frames.")

# WHY this allowance exists and why it is a number: the REAL outline font's
# '1' carries a flag/serif that reaches left of the bare-stem box the synthetic
# calibration assumed. Measured on real QEMU frames: the RISC-V render's flag
# inks x 592..602 at rows 236..244 (27 dark pixels ADDED over the pre-eval
# baseline inside the left-margin box); the AArch64 render's narrower flag
# measured <= 10 absolute. 40 is the measured maximum plus margin, and it
# stays far below the scale of any erroneous-digit filler (the synthetic "13"
# filler alone is 140 px in a comparable box), so a wrong result still cannot
# hide under it.
LEFT_MARGIN_ADDED_ALLOWANCE = 40

def _load_ppm_pixels(path_ppm):
    with open(path_ppm, "rb") as f:
        for _ in range(3):
            l = f.readline()
            while l.startswith(b"#"):
                l = f.readline()
        data = f.read()
    w, h = 720, 1440
    assert len(data) >= w * h * 3, f"Incomplete frame buffer data in {path_ppm}"
    return data, w, h

def verify_calculator_result_glyphs(path_ppm, expected_result="12", baseline_ppm=None):
    """Structural verification that the rendered result is exactly '12'.

    Two modes:
    - Synthetic mode (baseline_ppm=None): every check is absolute. This is the
      mode run_glyph_negative_tests uses; it is what proves this checker
      rejects blank, noise, and erroneous results ('13', '17', '0', '2',
      bridged) and accepts a valid '12'.
    - Real-frame mode (baseline_ppm given): the PRE-EVALUATION frame of the
      same session is the baseline. WHY: the platform composites the launcher
      surface's pixels into an app's scanout (pre-existing behaviour — the
      launcher surface is not occluded by the app surface in the upper panel
      region), and that content varies per boot (clock, memory figures,
      notification counts). The launcher surface is static while a child is
      foreground, so the baseline's ink IS the composited launcher content,
      and the ink ADDED between baseline and evaluation is the calculator's
      own render. The presence checks stay absolute (they pin '12'); the
      absence checks become baseline-relative so static composited text
      cannot fail them while added ink from a wrong result still can.
    """
    assert expected_result == "12", f"Verification calibrated strictly for result '12', got '{expected_result}'"
    data, w, h = _load_ppm_pixels(path_ppm)

    def is_dark(x, y):
        idx = (y * w + x) * 3
        return data[idx] < 100 and data[idx+1] < 100 and data[idx+2] < 100

    if baseline_ppm is not None:
        base_data, bw, bh = _load_ppm_pixels(baseline_ppm)
        assert (bw, bh) == (w, h), f"Baseline frame {baseline_ppm} is not {w}x{h}"

        def base_is_dark(x, y):
            idx = (y * w + x) * 3
            return base_data[idx] < 100 and base_data[idx+1] < 100 and base_data[idx+2] < 100

        def added_ink(x0, x1, y0, y1):
            return sum(
                1 for y in range(y0, y1) for x in range(x0, x1)
                if is_dark(x, y) and not base_is_dark(x, y)
            )

    # 1. Digit '1' Verification (Independent)
    stem_1 = sum(1 for y in range(236, 287) for x in range(614, 623) if is_dark(x, y))
    left_margin_1 = sum(1 for y in range(236, 287) for x in range(590, 602) if is_dark(x, y))
    spacing_1_2 = sum(1 for y in range(244, 280) for x in range(624, 633) if is_dark(x, y))

    assert stem_1 >= 30, f"Digit '1' vertical stem missing or too faint (count={stem_1} < 30)"
    if baseline_ppm is not None:
        # WHY baseline-relative: see the mode docstring. The real font's '1'
        # flag legitimately overhangs this box (measured: 27 added px on
        # RISC-V), and static composited launcher text cancels against the
        # baseline instead of failing the check.
        added_left_margin = added_ink(590, 602, 236, 287)
        assert added_left_margin <= LEFT_MARGIN_ADDED_ALLOWANCE, (
            f"Unexpected added ink in digit '1' left margin beyond the real font's flag "
            f"(added={added_left_margin} > {LEFT_MARGIN_ADDED_ALLOWANCE})"
        )
        # WHY this one stays a strict zero: x 624..632 at rows 244..279 is the
        # TRUE inter-digit gap — the '1' stem ends at x 622/623 and the '2'
        # neck begins at x 635 on every arch measured — so NO real glyph inks
        # it, static composited text cancels against the baseline, and any
        # added ink here is bridging or an erroneous digit. Full strength.
        added_spacing = added_ink(624, 633, 244, 280)
        assert added_spacing == 0, (
            f"Unexpected added ink between digit '1' and '2' (added={added_spacing} != 0)"
        )
    else:
        assert left_margin_1 <= 10, f"Unexpected ink in digit '1' left margin (count={left_margin_1} > 10)"
        assert spacing_1_2 <= 15, f"Unexpected ink between digit '1' and '2' (count={spacing_1_2} > 15)"

    # 2. Digit '2' Verification (Independent)
    # WHY the negative-space box is x 634..642 and not the wider 636..646 the
    # synthetic stand-in suggested: the REAL outline font's '2' neck diagonally
    # occupies x 642..648 at rows 250..263 (measured on the rendered frame;
    # the synthetic neck in run_glyph_negative_tests sits a few px further
    # right, at x >= 648, so the old box overlapped legitimate glyph ink and
    # could only ever pass on the fake). x 634..641 is the digit gap the real
    # render leaves empty on BOTH arches (measured: 0 absolute on the
    # AArch64 and RISC-V evaluated frames), and the synthetic "13" filler
    # (x 636..646) still intersects it, so the zero assertion is kept at full
    # strength in both modes.
    top_arc_2 = sum(1 for y in range(234, 248) for x in range(640, 668) if is_dark(x, y))
    neck_2 = sum(1 for y in range(252, 276) for x in range(635, 665) if is_dark(x, y))
    base_2 = sum(1 for y in range(281, 287) for x in range(633, 666) if is_dark(x, y))
    neg_space_2 = sum(1 for y in range(250, 264) for x in range(634, 642) if is_dark(x, y))

    assert top_arc_2 >= 15, f"Digit '2' top arc missing (count={top_arc_2} < 15)"
    assert neck_2 >= 15, f"Digit '2' diagonal/neck missing (count={neck_2} < 15)"
    assert base_2 >= 20, f"Digit '2' bottom base missing (count={base_2} < 20)"
    if baseline_ppm is not None:
        added_neg_space = added_ink(634, 642, 250, 264)
        assert added_neg_space == 0, (
            f"Unexpected added ink in digit '2' negative space (added={added_neg_space} != 0)"
        )
    else:
        assert neg_space_2 == 0, f"Unexpected ink in digit '2' negative space (count={neg_space_2} != 0)"

    # 3. Expression Tape Verification
    # NOTE (real-frame mode): this band also carries the static composited
    # launcher text, so the absolute floor proves "the card is inked", with
    # the tape's own contribution proven by the journey's per-key log lines;
    # the digit checks above are what pin the result itself.
    tape_ink = sum(1 for y in range(125, 220) for x in range(50, 700) if is_dark(x, y))
    assert tape_ink >= 500, f"Expression tape ink missing in calculation card (count={tape_ink} < 500)"

    if baseline_ppm is not None:
        print(f"[VERIFY GLYPHS] [OK] Rendered result '{expected_result}' verified via independent structural glyph analysis (1_stem={stem_1}, 2_top={top_arc_2}, 2_neck={neck_2}, 2_base={base_2}, tape_ink={tape_ink}; baseline-relative absence: left_margin_added={added_left_margin}, spacing_added={added_spacing}, neg_space_added={added_neg_space}).")
    else:
        print(f"[VERIFY GLYPHS] [OK] Rendered result '{expected_result}' verified via independent structural glyph analysis (1_stem={stem_1}, 2_top={top_arc_2}, 2_neck={neck_2}, 2_base={base_2}, tape_ink={tape_ink}).")

def run_glyph_negative_tests():
    """Validates that verify_calculator_result_glyphs rejects erroneous frames (13, 17, 0, 2, blank, noise, bad spacing) and accepts valid 12."""
    print("[*] Running Calculator Glyph Negative Rejection Tests...")
    w, h = 720, 1440
    tmp_ppm = str(WORKSPACE_ROOT / "target" / "test_glyph_negative.ppm")
    header = f"P6\n{w} {h}\n255\n".encode("ascii")

    def make_base_frame():
        frame = bytearray(b"\xFF" * (w * h * 3))
        # Add tape ink (y: 130..150, x: 250..400 -> 20 * 150 = 3000 pixels)
        for y in range(130, 150):
            for x in range(250, 400):
                idx = (y * w + x) * 3
                frame[idx:idx+3] = b"\x00\x00\x00"
        return frame

    def draw_digit_1(frame):
        for y in range(236, 287):
            for x in range(614, 623):
                idx = (y * w + x) * 3
                frame[idx:idx+3] = b"\x00\x00\x00"

    def draw_digit_2_top(frame):
        for y in range(234, 248):
            for x in range(640, 668):
                idx = (y * w + x) * 3
                frame[idx:idx+3] = b"\x00\x00\x00"

    def draw_digit_2_neck(frame):
        for y in range(252, 276):
            diag_x = int(662 - (y - 252))
            for x in range(diag_x - 2, diag_x + 3):
                idx = (y * w + x) * 3
                frame[idx:idx+3] = b"\x00\x00\x00"

    def draw_digit_2_base(frame):
        for y in range(281, 287):
            for x in range(633, 666):
                idx = (y * w + x) * 3
                frame[idx:idx+3] = b"\x00\x00\x00"

    # Negative 1: Blank frame (all white 255)
    with open(tmp_ppm, "wb") as f:
        f.write(header)
        f.write(b"\xFF" * (w * h * 3))
    try:
        verify_calculator_result_glyphs(tmp_ppm, "12")
        raise RuntimeError("Negative test failed: Blank frame was accepted as result 12!")
    except AssertionError:
        pass # Expected rejection

    # Negative 2: Malformed dark box covering result region (noise)
    with open(tmp_ppm, "wb") as f:
        f.write(header)
        frame = bytearray(b"\xFF" * (w * h * 3))
        for y in range(230, 290):
            for x in range(590, 680):
                idx = (y * w + x) * 3
                frame[idx:idx+3] = b"\x00\x00\x00"
        f.write(frame)
    try:
        verify_calculator_result_glyphs(tmp_ppm, "12")
        raise RuntimeError("Negative test failed: Solid black noise was accepted as result 12!")
    except AssertionError:
        pass # Expected rejection

    # Negative 3: Synthetic frame for "13" with ink in negative space of digit '2'
    with open(tmp_ppm, "wb") as f:
        f.write(header)
        frame = make_base_frame()
        draw_digit_1(frame)
        draw_digit_2_top(frame)
        draw_digit_2_neck(frame)
        draw_digit_2_base(frame)
        # Erroneous digit 3 ink in negative space x: 636..646, y: 250..264
        for y in range(250, 264):
            for x in range(636, 646):
                idx = (y * w + x) * 3
                frame[idx:idx+3] = b"\x00\x00\x00"
        f.write(frame)
    try:
        verify_calculator_result_glyphs(tmp_ppm, "12")
        raise RuntimeError("Negative test failed: Erroneous glyph '13' was accepted as result 12!")
    except AssertionError:
        pass # Expected rejection (neg_space_2 != 0)

    # Negative 4: Synthetic frame for "17" (missing bottom base of digit '2')
    with open(tmp_ppm, "wb") as f:
        f.write(header)
        frame = make_base_frame()
        draw_digit_1(frame)
        draw_digit_2_top(frame)
        draw_digit_2_neck(frame)
        # Base omitted!
        f.write(frame)
    try:
        verify_calculator_result_glyphs(tmp_ppm, "12")
        raise RuntimeError("Negative test failed: Erroneous glyph '17' was accepted as result 12!")
    except AssertionError:
        pass # Expected rejection (base_2 < 20)

    # Negative 5: Synthetic frame for lone "0" (missing digit '1')
    with open(tmp_ppm, "wb") as f:
        f.write(header)
        frame = make_base_frame()
        draw_digit_2_top(frame)
        draw_digit_2_base(frame)
        for y in range(240, 280):
            for x in (635, 636, 664, 665):
                idx = (y * w + x) * 3
                frame[idx:idx+3] = b"\x00\x00\x00"
        f.write(frame)
    try:
        verify_calculator_result_glyphs(tmp_ppm, "12")
        raise RuntimeError("Negative test failed: Erroneous glyph '0' was accepted as result 12!")
    except AssertionError:
        pass # Expected rejection (stem_1 < 30)

    # Negative 6: Synthetic frame for lone "2" (missing digit '1')
    with open(tmp_ppm, "wb") as f:
        f.write(header)
        frame = make_base_frame()
        draw_digit_2_top(frame)
        draw_digit_2_neck(frame)
        draw_digit_2_base(frame)
        f.write(frame)
    try:
        verify_calculator_result_glyphs(tmp_ppm, "12")
        raise RuntimeError("Negative test failed: Lone digit '2' (missing '1') was accepted as result 12!")
    except AssertionError:
        pass # Expected rejection (stem_1 < 30)

    # Negative 7: Synthetic frame for "12" with bad spacing / bridging ink
    with open(tmp_ppm, "wb") as f:
        f.write(header)
        frame = make_base_frame()
        draw_digit_1(frame)
        draw_digit_2_top(frame)
        draw_digit_2_neck(frame)
        draw_digit_2_base(frame)
        # Bridge between 1 and 2 (spacing_1_2 > 15)
        for y in range(250, 270):
            for x in range(624, 633):
                idx = (y * w + x) * 3
                frame[idx:idx+3] = b"\x00\x00\x00"
        f.write(frame)
    try:
        verify_calculator_result_glyphs(tmp_ppm, "12")
        raise RuntimeError("Negative test failed: Merged glyphs with bad spacing was accepted as result 12!")
    except AssertionError:
        pass # Expected rejection (spacing_1_2 > 15)

    # Positive control: Synthetic valid "12" frame must pass verification
    with open(tmp_ppm, "wb") as f:
        f.write(header)
        frame = make_base_frame()
        draw_digit_1(frame)
        draw_digit_2_top(frame)
        draw_digit_2_neck(frame)
        draw_digit_2_base(frame)
        f.write(frame)
    verify_calculator_result_glyphs(tmp_ppm, "12")

    if os.path.exists(tmp_ppm):
        os.remove(tmp_ppm)
    print("[OK] Calculator visual negative & positive synthetic tests PASSED: Blank, noise, and incorrect results ('13', '17', '0', '2', bridged) strictly rejected, valid '12' confirmed.")

def main():
    parser = argparse.ArgumentParser(description="InterOS Core AArch64 Interactive Lifecycle & Graphics Verification")
    parser.add_argument(
        "--display",
        choices=("bochs-display", "virtio-gpu"),
        default="bochs-display",
        help="Display backend to attach to QEMU -M virt (default: bochs-display)",
    )
    cli_args = parser.parse_args()
    use_virtio_gpu = cli_args.display == "virtio-gpu"

    print(f"[*] InterOS Core AArch64 Interactive Lifecycle & Graphics Verification (display={cli_args.display})...")
    run_glyph_negative_tests()
    qemu_exe = find_qemu("qemu-system-aarch64.exe")
    kernel_img = WORKSPACE_ROOT / "target" / "kernel-aarch64.img"

    if not kernel_img.exists():
        print("[*] Building AArch64 kernel image...")
        subprocess.run([sys.executable, str(WORKSPACE_ROOT / "tools" / "interos.py"), "build", "--target", "aarch64"], check=True)

    ser_port, mon_port = get_free_ports(2)

    args = [
        qemu_exe,
        "-M", "virt",
        "-cpu", "cortex-a53",
        "-m", "1024M",
        "-kernel", str(kernel_img),
        "-display", "none",
        "-chardev", f"socket,id=ser0,host=127.0.0.1,port={ser_port},server=on,wait=on",
        "-serial", "chardev:ser0",
        "-chardev", f"socket,id=mon0,host=127.0.0.1,port={mon_port},server=on,wait=off",
        "-mon", "chardev=mon0,mode=readline",
    ]
    if use_virtio_gpu:
        args += [
            "-device", "virtio-gpu-pci",
            "-device", "virtio-keyboard-pci",
            "-device", "virtio-tablet-pci",
        ]
    else:
        args += ["-device", "bochs-display"]
    args += ["-no-reboot"]

    print(f"[*] Launching QEMU AArch64 ({cli_args.display}) on isolated ports ser={ser_port}, mon={mon_port}...")
    proc = subprocess.Popen(args)
    time.sleep(0.5)

    try:
        serial_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        serial_sock.settimeout(5.0)
        serial_sock.connect(('127.0.0.1', ser_port))
        serial_sock.settimeout(0.5)
        reader = SerialReader(serial_sock)

        monitor_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        monitor_sock.settimeout(5.0)
        monitor_sock.connect(('127.0.0.1', mon_port))
        monitor_sock.settimeout(0.5)

        print("[*] Connected to QEMU serial and monitor sockets.")

        if use_virtio_gpu:
            gpu_ok = reader.wait_for("[OK] Display: VirtIO-GPU 2D scanout active", timeout=25.0)
            assert gpu_ok, "AArch64 VirtIO-GPU 2D scanout activation not observed"
            in0_ok = reader.wait_for("[OK] Input: VirtIO-Input PCI bound on eventq slot 0.", timeout=10.0)
            in1_ok = reader.wait_for("[OK] Input: VirtIO-Input PCI bound on eventq slot 1.", timeout=10.0)
            assert in0_ok and in1_ok, "AArch64 VirtIO-Input PCI slots 0 and 1 not bound"
            print("[OK] AArch64 VirtIO-GPU 2D scanout + VirtIO-Input PCI verified.")

        # Check kernel boot self-tests
        mem_ok = reader.wait_for("50-Cycle Memory Stability: Free/used frame count returned to baseline", timeout=25.0)
        assert mem_ok, "AArch64 50-Cycle Memory Stability self-test not observed"
        print("[OK] AArch64 50-Cycle Memory Stability verified without leakage.")

        proc_mem_ok = reader.wait_for("50-Cycle Real Process Lifecycle: Spawn, execute, parent waitpid & zero frame/task leakage VERIFIED.", timeout=25.0)
        assert proc_mem_ok, "AArch64 50-Cycle Real Process Lifecycle self-test not observed"
        print("[OK] AArch64 50-Cycle Real Process Lifecycle verified without frame/task leakage.")

        invariants_ok = reader.wait_for("Process Safety Invariants: Quota exhaustion, active reap rejection & ELF rollback VERIFIED.", timeout=25.0)
        assert invariants_ok, "AArch64 Process Safety Invariants self-test not observed"
        print("[OK] AArch64 Process Safety Invariants (quota, active reap, ELF rollback) verified.")

        svc_ok = reader.wait_for("Service Supervisor Lifecycle: Stopped -> Running -> Heartbeat -> Crashed -> Recover", timeout=25.0)
        assert svc_ok, "AArch64 Service Supervisor Lifecycle self-test not observed"
        print("[OK] AArch64 Service Supervisor Lifecycle & Recovery verified.")

        # 1. Await Launcher initial presentation
        print("[*] Operation 1: Awaiting Launcher initial scanout presentation...")
        ready = reader.wait_for("Step 5: Initial presentation complete", timeout=45.0, print_keywords=["LAUNCHER", "PID1", "Step"])
        assert ready, "Launcher initial presentation timed out"
        print("[OK] Launcher initial presentation complete.")

        print("[*] Waiting for lock screen presentation to complete...")
        lock_ready = reader.wait_for(
            "Boot presentation complete; lock screen is now guest-owned",
            timeout=40.0,
            print_keywords=["LAUNCHER", "Lock surface rendered", "guest-owned"]
        )
        if not lock_ready:
            lock_ready = reader.wait_for("Lock surface rendered.", timeout=20.0)
        assert lock_ready, "Lock screen failed to complete boot presentation"
        print("[OK] Lock screen is guest-owned and ready for interaction.")

        # Take screendump of LockScreen
        ppm_lock = str(WORKSPACE_ROOT / "target" / "aarch64_lockscreen.ppm")
        if os.path.exists(ppm_lock): os.remove(ppm_lock)
        send_monitor_cmd(monitor_sock, f"screendump {ppm_lock}")
        wait_for_screendump(ppm_lock)
        verify_ppm_file(ppm_lock)

        # 2. Unlock device via swipe up gesture
        print("[*] Operation 2: Unlocking device via swipe-up gesture...")
        time.sleep(1.0)
        reader.send(b"SWIPE 360 1350 360 300 5\n")
        unlocked = reader.wait_for("Device unlocked via swipe/slide gesture. Home surface rendered.", timeout=30.0, print_keywords=["LAUNCHER", "unlocked", "Home"])
        if not unlocked:
            reader.send(b"SWIPE 360 1350 360 300 5\n")
            unlocked = reader.wait_for("Device unlocked via swipe/slide gesture. Home surface rendered.", timeout=30.0, print_keywords=["LAUNCHER", "unlocked", "Home"])
        assert unlocked, "Device unlock failed"
        print("[OK] Device unlocked to HomeScreen.")

        # Screendump of HomeScreen
        ppm_home = str(WORKSPACE_ROOT / "target" / "aarch64_homescreen.ppm")
        if os.path.exists(ppm_home): os.remove(ppm_home)
        send_monitor_cmd(monitor_sock, f"screendump {ppm_home}")
        wait_for_screendump(ppm_home)
        verify_ppm_file(ppm_home)

        # 3. Open App Drawer
        # WHY the drawer holds no calculator icon on arch: no first-party
        # registry seed exists there by design (registry.rs ~906-911); see the
        # module docstring. Opening the drawer is still asserted as real
        # touch-dispatched behaviour.
        print("[*] Operation 3: Opening App Drawer via touch tap at (590, 1110)...")
        time.sleep(1.0)
        reader.send(b"TAP 590 1110\n")
        drawer = reader.wait_for("App Drawer opened", timeout=15.0, print_keywords=["LAUNCHER", "Drawer"])
        if not drawer:
            reader.send(b"TAP 590 1110\n")
            drawer = reader.wait_for("App Drawer opened", timeout=15.0, print_keywords=["LAUNCHER", "Drawer"])
        assert drawer, "App Drawer failed to open"
        print("[OK] App Drawer opened (empty catalogue by design on arch; no first-party registry seed -- see docstring).")

        # 3b. Return to Home via the navigation bar's centre (Home) third.
        # Tap box derived from apps/launcher/src/nav.rs: BAND_TOP 1380..1440,
        # three equal thirds of 720px, centre third x 240..480 -> (360, 1420).
        print("[*] Operation 3b: Returning Home via nav-bar home tap at (360, 1420)...")
        time.sleep(1.0)
        reader.send(b"TAP 360 1420\n")
        back_home = reader.wait_for("Returned to Home from App Drawer.", timeout=15.0, print_keywords=["LAUNCHER", "Home"])
        if not back_home:
            reader.send(b"TAP 360 1420\n")
            back_home = reader.wait_for("Returned to Home from App Drawer.", timeout=15.0, print_keywords=["LAUNCHER", "Home"])
        assert back_home, "Navigation home tap failed to return from App Drawer"
        print("[OK] Returned to HomeScreen from App Drawer.")

        # 3c. Open the Live Widgets dashboard via the home date/weather card.
        # Tap box derived from apps/launcher/src/main.rs HomeScreen arm:
        # y 64..235 && x 460..680 (painted widget Rect(470, 56, 220, 150) in
        # screens/home.rs) -> centre (570, 150).
        print("[*] Operation 3c: Opening Live Widgets via home weather-card tap at (570, 150)...")
        time.sleep(1.0)
        reader.send(b"TAP 570 150\n")
        widgets = reader.wait_for("Live Widgets opened via top weather card tap.", timeout=15.0, print_keywords=["LAUNCHER", "Widgets"])
        if not widgets:
            reader.send(b"TAP 570 150\n")
            widgets = reader.wait_for("Live Widgets opened via top weather card tap.", timeout=15.0, print_keywords=["LAUNCHER", "Widgets"])
        assert widgets, "Live Widgets dashboard failed to open from the home weather card"
        print("[OK] Live Widgets dashboard opened.")

        # 4. Launch Calculator from the widget dashboard
        # WHY the widget path on arch: the drawer catalogue is registry-backed
        # and arch registries have no first-party seed (registry.rs ~906-911),
        # so the drawer is legitimately empty; this widget arm launches
        # "org.interos.calculator" by name directly (main.rs LiveWidgets arm,
        # "Build status widget (135..315, 375..680)"). Tap box centre:
        # x (375+680)/2 ~ 527, y (135+315)/2 = 225 -> (527, 225).
        print("[*] Operation 4: Launching Calculator via widget-dashboard tap at (527, 225)...")
        time.sleep(1.0)
        reader.send(b"TAP 527 225\n")
        calc_presented = reader.wait_for("Initial frame presented to hardware scanout", timeout=25.0, print_keywords=["CALCULATOR", "APP", "LAUNCHER", "SPAWN"])
        assert calc_presented, "Calculator failed to launch and present frame"
        spawn_line = reader.get_last_matching("[SPAWN]")
        print(f"  -> Spawn log: {spawn_line}")
        calc_pid = None
        if spawn_line and "(PID " in spawn_line:
            try:
                calc_pid = int(spawn_line.split("(PID ")[1].split(")")[0])
                print(f"[OK] Calculator process identity confirmed: PID {calc_pid}")
            except Exception:
                pass
        print("[OK] Calculator launched and presented application frame.")

        # Screendump of Calculator
        ppm_calc = str(WORKSPACE_ROOT / "target" / "aarch64_calculator.ppm")
        if os.path.exists(ppm_calc): os.remove(ppm_calc)
        send_monitor_cmd(monitor_sock, f"screendump {ppm_calc}")
        wait_for_screendump(ppm_calc)
        verify_ppm_file(ppm_calc)

        # 5. In-app interaction: Calculator arithmetic evaluation 7 + 5 = 12
        print("[*] Operation 5: In-app interaction (Calculator arithmetic 7 + 5 = 12)...")
        time.sleep(1.0)
        print("  -> Pressing '7' at (100, 680)...")
        reader.send(b"TAP 100 680\n")
        assert reader.wait_for("Keypad digit pressed.", timeout=15.0, print_keywords=["CALCULATOR"]), "Calculator failed to process key '7'"
        assert reader.wait_for("Post-input frame presented.", timeout=15.0, print_keywords=["CALCULATOR"]), "Calculator failed to present frame for '7'"

        time.sleep(0.5)
        print("  -> Pressing operator '+' at (598, 1120)...")
        reader.send(b"TAP 598 1120\n")
        assert reader.wait_for("Keypad operator selected.", timeout=15.0, print_keywords=["CALCULATOR"]), "Calculator failed to process operator '+'"
        assert reader.wait_for("Post-input frame presented.", timeout=15.0, print_keywords=["CALCULATOR"]), "Calculator failed to present frame for '+'"

        time.sleep(0.5)
        print("  -> Pressing '5' at (266, 800)...")
        reader.send(b"TAP 266 800\n")
        assert reader.wait_for("Keypad digit pressed.", timeout=15.0, print_keywords=["CALCULATOR"]), "Calculator failed to process key '5'"
        assert reader.wait_for("Post-input frame presented.", timeout=15.0, print_keywords=["CALCULATOR"]), "Calculator failed to present frame for '5'"

        time.sleep(0.5)
        print("  -> Pressing evaluate '=' at (598, 1280)...")
        reader.send(b"TAP 598 1280\n")
        assert reader.wait_for("Evaluation completed.", timeout=15.0, print_keywords=["CALCULATOR"]), "Calculator failed to complete evaluation"
        assert reader.wait_for("Result = 12", timeout=15.0, print_keywords=["CALCULATOR"]), "Calculator failed to evaluate 7 + 5 = 12 (expected 'Result = 12')"
        assert reader.wait_for("Post-input frame presented.", timeout=15.0, print_keywords=["CALCULATOR"]), "Calculator failed to present evaluated frame for '='"
        assert not reader.has_seen("Result = 999"), "Erroneous calculation detected ('Result = 999')"
        print("[OK] Calculator evaluation strictly verified: Result = 12 (negative case 'Result = 999' rejected).")
        time.sleep(0.5)

        # Screendump of Calculator evaluated state
        ppm_eval = str(WORKSPACE_ROOT / "target" / "aarch64_calculator_eval.ppm")
        if os.path.exists(ppm_eval): os.remove(ppm_eval)
        send_monitor_cmd(monitor_sock, f"screendump {ppm_eval}")
        wait_for_screendump(ppm_eval)
        verify_ppm_file(ppm_eval)
        verify_visual_pixel_change(ppm_calc, ppm_eval)
        # WHY a baseline: the scanout composites the launcher surface's pixels
        # into the app frame (pre-existing platform behaviour, boot-varying
        # content); the pre-evaluation frame of this same session cancels that
        # static ink so only the calculator's own added ink is judged. See
        # verify_calculator_result_glyphs.
        verify_calculator_result_glyphs(ppm_eval, expected_result="12", baseline_ppm=ppm_calc)

        # 6. Exit Calculator via Back button at (48, 80)
        print("[*] Operation 6: Exiting Calculator via Back button tap at (48, 80)...")
        time.sleep(1.0)
        reader.send(b"TAP 48 80\n")
        reaped = reader.wait_for("Foreground application exited and was reaped", timeout=20.0, print_keywords=["LAUNCHER", "WAITPID", "REAP", "reaped"])
        if not reaped:
            reader.send(b"TAP 360 1420\n")
            reaped = reader.wait_for("Foreground application exited and was reaped", timeout=20.0, print_keywords=["LAUNCHER", "WAITPID", "REAP", "reaped"])
        assert reaped, "Calculator exit and waitpid reaping not observed"
        if calc_pid is not None:
            reaped_pid_verified = reader.has_seen(f"reaped child {calc_pid}") or reader.has_seen(f"PID {calc_pid}")
            assert reaped_pid_verified, f"Kernel did not log waitpid reaping for child PID {calc_pid}"
            print(f"[OK] Child PID {calc_pid} verified reaped and address space reclaimed.")
        print("[OK] Calculator exited and was reaped by Launcher.")

        # 7. Verify HomeScreen re-presentation
        print("[*] Operation 7: Verifying HomeScreen re-presentation...")
        home_re_rendered = reader.wait_for("Home surface rendered.", timeout=15.0, print_keywords=["LAUNCHER", "Home surface"])
        assert home_re_rendered, "HomeScreen failed to re-render after child exit"
        print("[OK] HomeScreen successfully re-presented.")

        print(f"\n============================================================")
        print(f"  [SUCCESS] AArch64 Interactive Smartphone Parity Verified ({cli_args.display})!")
        print(f"============================================================")
        for ppm in (ppm_lock, ppm_home, ppm_calc, ppm_eval):
            try:
                if os.path.exists(ppm):
                    os.remove(ppm)
            except OSError:
                pass
        return 0

    finally:
        if proc:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass

if __name__ == "__main__":
    sys.exit(main())
