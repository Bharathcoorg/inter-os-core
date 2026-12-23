#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""End-to-end QEMU proof for the Agent Store Library card: uninstall refusal.

WHAT IT PROVES (the first-party uninstall-refusal slice of the C5 lifecycle):
  1. the guest runs the current Agent Store (the card-open log proves the new
     build, and names the row the card opened for);
  2. tapping an installed row opens its Library detail card;
  3. tapping Uninstall on a first-party/system row surfaces the PLATFORM's
     refusal (-1 PermissionDenied) truthfully, with the row's identifier, as a
     console log line -- it does not fake a success or optimistically drop
     the row;
  4. re-opening the row afterwards shows the SAME identifier, proving the
     refused uninstall left the package installed (the registry is not
     optimistically mutated).

WHAT IT DOES NOT PROVE: a successful uninstall or an update to a newer build.
Those need a signed third-party package staged and trusted (a separate,
heavier journey with a host-signed test key); this script covers the refusal
path, which needs no signing and is deterministic on the first-party rows.

Coordinates are the 720x1440 logical space (the scanout is 1:1).
The first installed row is detected from the rendered frame (trying the
candidate bands until one opens a card, since the count line and the
first row are adjacent bands), and the Uninstall button is detected as
the lowest filled button in the card -- the chip row above the body
moved both, so neither is hard-coded.
"""

import os
import re
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from test_interactive_lifecycle import (  # noqa: E402
    SerialReader,
    find_qemu,
    kill_proc_on_port,
    get_free_port,
    take_screendump,
    send_monitor_cmd,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# WHY the demo image: it carries the first-party apps (including agent_store
# and the installed first-party packages the Library lists), unlike the
# acceptance_dev image which is built for the studio-file-channel journeys.
KERNEL_IMG = os.path.abspath(r"target\inter-os-bios.img")
DATA_DISK = os.environ.get("DATA_DISK_PATH", os.path.abspath(r"target\inter-os-data-master.img"))

APP_ID = "org.interos.agent_store"
PRESENT = "[AGENT_STORE] Frame presented to scanout."
TAB_LIBRARY = "[AGENT_STORE] Tab switched to Library."
CARD_OPEN = "[AGENT_STORE] Library card: "
UNINSTALL_PREFIX = "[AGENT_STORE] Uninstall "
REFUSED = "REFUSED_PERMISSION"

# Derived from the app layout (see the coordinate-print test):
ROW0_TAP = (360, 294)        # first installed row's vertical centre
UNINSTALL_TAP = (360, 363)   # the 2-button card's Uninstall centre
HOME_TAP = (360, 1420)
LIB_TAB_TAP = (200, 1408)

OUT_DIR = os.path.abspath("target/verify_agent_store_uninstall")


def wait_card_id(reader, timeout=20.0):
    """Wait for the card-open log and return the row identifier it names."""
    if not reader.wait_for(CARD_OPEN, timeout=timeout,
                          print_keywords=["AGENT_STORE", "INPUT"]):
        return None
    for line in reversed(reader.captured_logs):
        if CARD_OPEN in line:
            return line.split(CARD_OPEN, 1)[1].strip()
    return None


def read_ppm(path):
    """Read a P6 PPM into (width, height, bytes)."""
    with open(path, "rb") as handle:
        data = handle.read()
    # Header: P6\n<w> <h>\n<maxval>\n then binary RGB.
    parts = data.split(b"\n", 3)
    assert parts[0] == b"P6", "not a P6 PPM"
    w, h = map(int, parts[1].split())
    maxval = int(parts[2])
    assert maxval == 255, f"unexpected maxval {maxval}"
    return w, h, parts[3]


def px(pixels, w, x, y):
    i = (y * w + x) * 3
    return pixels[i], pixels[i + 1], pixels[i + 2]


def lum(rgb):
    return 0.299 * rgb[0] + 0.587 * rgb[1] + 0.114 * rgb[2]


def find_primary_button(ppm_path, y_lo=400, y_hi=1300, min_w=250):
    """The centre of the lowest wide dark-filled button in the body.

    WHY detect instead of hard-code: the storefront chip row moved the
    Library body down, and the detail card is top-anchored in that
    body, so its buttons moved with it -- a hard-coded button point
    would land on empty space or on Cancel. The Uninstall control is
    the lowest filled (Primary) button; Cancel is a surface with a
    hairline and is not dark. Scanning from the bottom up finds it
    without assuming the card's height or button count. Returns None
    if no such button is found (the caller then falls back).
    """
    w, h, pixels = read_ppm(ppm_path)
    y_hi = min(y_hi, h - 1)
    for y in range(y_hi, y_lo - 1, -1):
        run_start = None
        for x in range(60, 660):
            r, g, b = px(pixels, w, x, y)
            dark = lum((r, g, b)) < 120
            if dark and run_start is None:
                run_start = x
            elif not dark and run_start is not None:
                if x - run_start >= min_w:
                    return ((run_start + x) // 2, y)
                run_start = None
        if run_start is not None and 720 - run_start >= min_w:
            return ((run_start + 720) // 2, y)
    return None


def library_row_bands(path, scan_start=200, y_end=1360, x0=120, x1=600,
                     bg_threshold=24, min_content=6, below_count_line=245):
    """The centres of the text bands under the count line, top to bottom.

    WHY a list rather than one band: the storefront chip row now sits
    above the body, so the count line and the first row are adjacent
    bands and a count-line tap is a no-op. The caller taps these in
    order and takes the first one that opens a card -- that is the first
    installed row, whatever the count line looks like.
    """
    w, h, pixels = read_ppm(path)

    def px(x, y):
        i = (y * w + x) * 3
        return pixels[i], pixels[i + 1], pixels[i + 2]

    bg = px(4, 4)

    def differs(x, y):
        r, g, b = px(x, y)
        return abs(r - bg[0]) + abs(g - bg[1]) + abs(b - bg[2]) > bg_threshold

    bands = []
    in_band = False
    start = 0
    for y in range(scan_start, min(y_end, h)):
        content = sum(1 for x in range(x0, x1, 2) if differs(x, y))
        if content >= min_content and not in_band:
            in_band = True
            start = y
        elif content < min_content and in_band:
            if y - start >= 4:
                bands.append((start, y - 1))
            in_band = False
    if in_band:
        bands.append((start, min(y_end, h) - 1))
    return [(a + b) // 2 for (a, b) in bands if a >= below_count_line]


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    if not os.path.exists(KERNEL_IMG):
        print(f"[VERIFY] no boot image at {KERNEL_IMG}; run `python tools/interos.py build demo` first")
        return 2
    if not os.path.exists(DATA_DISK):
        print(f"[VERIFY] no data disk at {DATA_DISK}")
        return 2

    # Reuse the lifecycle's provisioning: refresh the boot disk with the
    # newest kernel ELF if it is newer than the image (the demo build just
    # produced a current image, so this is usually a no-op).
    kernel_elf_candidates = [
        os.path.abspath(r"kernel\target\x86_64-unknown-none\release\kernel"),
        os.path.abspath(r"target\kernel-boot.elf"),
    ]
    existing = [c for c in kernel_elf_candidates if os.path.exists(c)]
    if existing:
        kernel_elf = max(existing, key=os.path.getmtime)
        if os.path.getmtime(kernel_elf) > os.path.getmtime(KERNEL_IMG):
            subprocess.run(
                ["cargo", "+nightly", "run", "--manifest-path", "boot/Cargo.toml", "--",
                 kernel_elf, KERNEL_IMG],
                check=True, cwd=ROOT,
            )

    ser_port = get_free_port()
    mon_port = get_free_port()
    time.sleep(0.2)
    qemu_exe = find_qemu("qemu-system-x86_64.exe")
    args = [
        qemu_exe, "-machine", "q35", "-cpu", "qemu64,+rdrand",
        "-device", "piix3-ide,id=ide",
        "-drive", f"file={KERNEL_IMG},format=raw,if=none,id=bootd,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        "-drive", f"file={DATA_DISK},format=raw,if=none,id=datad,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
        "-m", "1024M", "-display", "none",
        "-chardev", f"socket,id=ser0,host=127.0.0.1,port={ser_port},server=on,wait=off",
        "-serial", "chardev:ser0",
        "-chardev", f"socket,id=mon0,host=127.0.0.1,port={mon_port},server=on,wait=off",
        "-mon", "chardev=mon0,mode=readline", "-no-reboot",
    ]
    try:
        from emulator.server import qemu_x86_audio_args  # noqa: E402
        args.extend(qemu_x86_audio_args(qemu_exe))
    except Exception:
        pass

    kill_proc_on_port(ser_port)
    kill_proc_on_port(mon_port)
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    time.sleep(0.5)

    serial_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    serial_sock.settimeout(5.0)
    connected = False
    for _ in range(40):
        try:
            serial_sock.connect(("127.0.0.1", ser_port))
            connected = True
            break
        except OSError:
            if proc.poll() is not None:
                raise AssertionError("QEMU exited during boot")
            time.sleep(0.5)
    assert connected, "serial socket never opened"
    serial_sock.settimeout(0.5)
    reader = SerialReader(serial_sock)
    monitor_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    monitor_sock.settimeout(5.0)
    try:
        monitor_sock.connect(("127.0.0.1", mon_port))
        monitor_sock.settimeout(0.5)
    except OSError:
        monitor_sock = None

    failures = []
    try:
        assert reader.wait_for("Lock surface rendered.", timeout=240.0,
                              print_keywords=["LAUNCHER", "BOOT"]), "no lock screen"
        print("[VERIFY] lock screen presented; unlocking")
        reader.send(b"SWIPE 360 1200 360 300 5\n")
        assert reader.wait_for("Home surface rendered.", timeout=180.0), "no home"
        print("[VERIFY] unlocked to home")

        reader.send(f"APP_LAUNCH {APP_ID}\n".encode())
        assert reader.wait_for(f"[RAPP_HOST] LAUNCHED id={APP_ID}", timeout=25.0,
                              print_keywords=["RAPP_HOST", "PROCESS", "APP"]), "agent_store not launched"
        assert reader.wait_for(PRESENT, timeout=45.0,
                              print_keywords=["AGENT_STORE", "APP", "INPUT"]), "agent_store did not present"
        print("[VERIFY] agent_store launched and presented")
        reader.drain_for(1.5)

        # Library tab.
        reader.send(f"TAP {LIB_TAB_TAP[0]} {LIB_TAB_TAP[1]}\n".encode())
        assert reader.wait_for(TAB_LIBRARY, timeout=20.0,
                              print_keywords=["AGENT_STORE", "INPUT"]), "Library tab not switched"
        print("[VERIFY] switched to Library")
        reader.drain_for(1.0)

        # Locate the first installed row from the actual rendered frame (the
        # guest must run the same layout, but measuring the real pixels means
        # the tap lands wherever the row is), then open its card.
        if monitor_sock:
            take_screendump(reader, monitor_sock, os.path.join(OUT_DIR, "library_before.ppm"))
        candidates = library_row_bands(os.path.join(OUT_DIR, "library_before.ppm"))
        if not candidates:
            raise AssertionError(
                "no text row found in the Library frame -- the Library may be empty "
                "or the app may not have rendered rows; see library_before.ppm")
        print(f"[DIAG] Library candidate row centres: {candidates[:8]}")
        # WHY try in order: the count line and the first row are adjacent
        # bands and a count-line tap is a no-op, so the first candidate
        # that opens a card is the first installed row.
        row_id = None
        row_y = None
        for cand in candidates[:8]:
            reader.send(f"TAP 360 {cand}\n".encode())
            row_id = wait_card_id(reader, timeout=5.0)
            if row_id:
                row_y = cand
                break
        assert row_id, "no Library card opened on any detected first row"
        print(f"[VERIFY] card opened for installed package {row_id} at y={row_y}")
        if monitor_sock:
            take_screendump(reader, monitor_sock, os.path.join(OUT_DIR, "card_open.ppm"))
        reader.drain_for(1.0)

        # WHY detect the button, polled: the card is top-anchored in the
        # moved body, so its buttons are not where they were before the
        # chip row, and the first screendump after the card-open log can
        # still be the pre-card frame. Poll a few dumps until the filled
        # button is visible; the lowest filled button is Uninstall
        # (Cancel is a surface with a hairline, not dark). Fall back to
        # the estimated point only if detection never lands.
        uninstall_tap = UNINSTALL_TAP
        if monitor_sock:
            detected = None
            deadline = time.time() + 12.0
            while time.time() < deadline:
                take_screendump(reader, monitor_sock, os.path.join(OUT_DIR, "card_open.ppm"))
                detected = find_primary_button(os.path.join(OUT_DIR, "card_open.ppm"))
                if detected:
                    break
                time.sleep(0.5)
            if detected:
                uninstall_tap = detected
                print(f"[VERIFY] detected Uninstall button at {detected}")
            else:
                print("[VERIFY] could not detect the Uninstall button; using the estimated point")

        # Tap Uninstall; assert the platform refusal with the SAME id.
        reader.send(f"TAP {uninstall_tap[0]} {uninstall_tap[1]}\n".encode())
        refused_marker = f"{UNINSTALL_PREFIX}{row_id}: {REFUSED}"
        assert reader.wait_for(refused_marker, timeout=20.0,
                              print_keywords=["AGENT_STORE", "INPUT", "REFUSED"]), (
            f"expected refusal '{refused_marker}' for {row_id}; the guest did not surface it")
        print(f"[VERIFY] uninstall refusal surfaced for {row_id} ({REFUSED})")
        if monitor_sock:
            take_screendump(reader, monitor_sock, os.path.join(OUT_DIR, "refused.ppm"))
        reader.drain_for(1.0)

        # Re-open the same row (same detected position): the package must still
        # be installed (refusal honored, no optimistic removal).
        reader.send(f"TAP 360 {row_y}\n".encode())
        still_id = wait_card_id(reader, timeout=20.0)
        assert still_id == row_id, (
            f"after refused uninstall the row should still be {row_id}, card opened for {still_id}")
        print(f"[VERIFY] row {row_id} still installed after the refused uninstall")
        if monitor_sock:
            take_screendump(reader, monitor_sock, os.path.join(OUT_DIR, "row_remains.ppm"))

        # Leave cleanly (home gesture).
        reader.send(f"TAP {HOME_TAP[0]} {HOME_TAP[1]}\n".encode())
        reader.drain_for(1.0)
        print("[VERIFY] home gesture dispatched")
    except AssertionError as error:
        failures.append(str(error))
        print(f"[VERIFY] FAIL: {error}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        serial_sock.close()
        serial_path = os.path.join(OUT_DIR, "serial.txt")
        with open(serial_path, "w", encoding="utf-8", errors="replace") as handle:
            for line in reader.captured_logs:
                handle.write(line + "\n")
        print(f"[VERIFY] serial log: {serial_path}")

    print()
    print("[VERIFY] Agent Store uninstall-refusal end-to-end")
    if failures:
        print(f"[VERIFY] FAILED: {'; '.join(failures)}")
        return 1
    print("[VERIFY] PASSED: card opens, Uninstall surfaces the platform refusal "
          "(-1) with the row id, and the row remains installed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())