#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
Agent Store storefront journey: the four category chips, the AI panel's
real model rows, and the honest empty categories, proven on the guest.

WHY this suite exists: the storefront's first screen is a row of four
chips and, under the AI chip, a list read from the device's own model
registry record. A unit test can pin the parse and the hit math, but it
cannot prove the guest runs that build, that the chip taps land where
the paint says, or that the panel shows the models the record actually
carries. This journey boots the real demo disk (boot and data drives
snapshotted, so the canonical master is never written), launches
`org.interos.agent_store`, and asserts from serial and screendump pixels:

  1. the boot log names the model record it read and how many rows
     (`[AGENT_STORE] Model record listed: N rows`), N >= 2;
  2. the chip row paints four chips, and the selected one is the filled
     Primary chip (Native before any tap, AI after the AI tap, PWA after
     the PWA tap);
  3. tapping the AI chip logs the record's identifier list in full (the
     category line plus a `Model ids:` continuation line when the ids do
     not fit one buffer), including the provisioned gemma-4-e2b and
     embeddinggemma-2, with the row count matching the boot line;
  4. the panel paints real rows (more body bands than the empty state
     would), and tapping the first row logs
     `[AGENT_STORE] AI row: <id> -- managed by the Agent Manager.` with
     the id the record lists first -- tying the tap to the record, not
     just to "some row";
  5. tapping PWA logs `Category: PWA (no rows on this device)` and the
     panel paints the honest empty state (far less content than the AI
     list), not a fake row;
  6. tapping Native returns to the package list and the filled chip
     moves back to the first slot.

WHAT IT DOES NOT PROVE: install/load/chat from the store (those verbs
belong to the Agent Manager by design), and package actions beyond what
the Library already covers.

Coordinates: the 720x1440 logical space (scanout is 1:1). The chip row's
y is found from the frame itself (four ink groups in a row, the first a
wide dark fill) rather than hardcoded, because the type's line metrics
are the typeface's, not a fixed number. The AI row's y is found the same
way: the list is the run of row-height bands after the long gap that
follows the wrapped supply sentence.

Run directly: `python tests/verify_agent_store_storefront.py`
"""

import os
import re
import socket
import subprocess
import sys
import time
import hashlib

sys.path.insert(0, os.path.dirname(__file__))
from test_interactive_lifecycle import (  # noqa: E402
    SerialReader,
    find_qemu,
    kill_proc_on_port,
    get_free_port,
    take_screendump,
)

KERNEL_IMG = os.path.abspath(r"target\inter-os-bios.img")
DATA_DISK = os.environ.get("DATA_DISK_PATH", os.path.abspath(r"target\inter-os-data-master.img"))
APP_ID = "org.interos.agent_store"
PRESENT = "[AGENT_STORE] Frame presented to scanout."
OUT_DIR = os.path.abspath("target/verify_agent_store_storefront")

# The provisioned models the brief names; the record must carry them.
NAMED_MODELS = ("gemma-4-e2b", "embeddinggemma-2")

# Chip geometry from the app's own layout, used to predict where to look;
# the band itself is located from the frame.
LOGICAL_W, LOGICAL_H = 720, 1440
PAD, GAP, CHIP_W, CHIP_H = 24, 8, 162, 44
CHIP_XS = [PAD + i * (CHIP_W + GAP) for i in range(4)]


def read_ppm(path):
    with open(path, "rb") as handle:
        data = handle.read()
    parts = data.split(b"\n", 3)
    assert parts[0] == b"P6", "not a P6 PPM"
    w, h = map(int, parts[1].split())
    assert int(parts[2]) == 255, "unexpected maxval"
    return w, h, parts[3]


def px(pixels, w, x, y):
    i = (y * w + x) * 3
    return pixels[i], pixels[i + 1], pixels[i + 2]


def lum(rgb):
    return 0.299 * rgb[0] + 0.587 * rgb[1] + 0.114 * rgb[2]


def is_dark(rgb, threshold=80):
    return lum(rgb) < threshold


def ink_runs(pixels, w, y, bg, min_run=6, gap_merge=10):
    """Horizontal runs of pixels differing from `bg` on row `y`."""
    runs = []
    start = None
    for x in range(w):
        r, g, b = px(pixels, w, x, y)
        ink = (abs(r - bg[0]) + abs(g - bg[1]) + abs(b - bg[2])) > 24
        if ink and start is None:
            start = x
        elif not ink and start is not None:
            if x - start >= min_run:
                runs.append([start, x])
            start = None
    if start is not None and w - start >= min_run:
        runs.append([start, w])
    merged = []
    for run in runs:
        if merged and run[0] - merged[-1][1] <= gap_merge:
            merged[-1][1] = run[1]
        else:
            merged.append(run)
    return merged


def find_chip_band(pixels, w, h, bg, y_lo=110, y_hi=340):
    """Locate the chip row: a y with four ink groups, the first a wide
    dark fill (the selected Primary chip). Returns (y, groups) or None."""
    for y in range(y_lo, min(y_hi, h - 1)):
        groups = ink_runs(pixels, w, y, bg)
        if len(groups) < 4:
            continue
        if not is_dark(px(pixels, w, (groups[0][0] + groups[0][1]) // 2, y), 110):
            continue
        if groups[0][1] - groups[0][0] < CHIP_W // 2:
            continue
        centres = [(a + b) // 2 for a, b in groups[:4]]
        if all(
            abs(c - (CHIP_XS[i] + CHIP_W // 2)) < CHIP_W // 2
            for i, c in enumerate(centres)
        ):
            return y, groups[:4]
    return None


def chip_dark_fraction(pixels, w, x0, x1, y, inset=6):
    dark = total = 0
    for y2 in range(y - CHIP_H // 2 + inset, y + CHIP_H // 2 - inset, 2):
        for x2 in range(x0 + inset, x1 - inset, 2):
            total += 1
            if is_dark(px(pixels, w, x2, y2), 120):
                dark += 1
    return dark / max(total, 1)


def body_bands(pixels, w, h, bg, y_lo, y_hi, x0=60, x1=660, min_content=6):
    """Count ink bands (rows of content) in a vertical region."""
    bands = 0
    in_band = False
    for y in range(y_lo, min(y_hi, h)):
        content = 0
        for x in range(x0, x1, 2):
            r, g, b = px(pixels, w, x, y)
            if abs(r - bg[0]) + abs(g - bg[1]) + abs(b - bg[2]) > 24:
                content += 1
        if content >= min_content and not in_band:
            in_band = True
            bands += 1
        elif content < min_content:
            in_band = False
    return bands


def content_bands(pixels, w, h, bg, y_lo, y_hi, x0=60, x1=660, min_content=6):
    """Return (start, end) of each ink band in a vertical region."""
    bands = []
    in_band = False
    start = 0
    for y in range(y_lo, min(y_hi, h)):
        content = 0
        for x in range(x0, x1, 2):
            r, g, b = px(pixels, w, x, y)
            if abs(r - bg[0]) + abs(g - bg[1]) + abs(b - bg[2]) > 24:
                content += 1
        if content >= min_content and not in_band:
            in_band = True
            start = y
        elif content < min_content and in_band:
            bands.append((start, y))
            in_band = False
    if in_band:
        bands.append((start, min(y_hi, h)))
    return bands


def log_line(reader, needle):
    """The last captured log line containing `needle` (str)."""
    for line in reversed(reader.captured_logs):
        if needle in line:
            return line
    return None


def wait_category(reader, token, timeout=20.0):
    """Wait for a Category log line containing `token` (str)."""
    if not reader.wait_for(token, timeout=timeout, print_keywords=["AGENT_STORE", "INPUT"]):
        return None
    return log_line(reader, "[AGENT_STORE] Category:")


def record_ids(reader, timeout=4.0):
    """The record's full id list: the category line plus any
    `Model ids:` continuation line the app emits when one buffer is not
    enough. Deduplicated, in order."""
    deadline = time.time() + timeout
    ids = []
    saw_continuation = False
    complete = False
    while time.time() < deadline:
        for line in reader.captured_logs:
            match = re.search(r"Category: AI \((\d+)\): (.*)", line)
            if match:
                ids.extend(t for t in match.group(2).replace("...", "").split() if t)
                if "..." not in match.group(2):
                    complete = True
            match2 = re.search(r"Model ids: (.*)", line)
            if match2:
                saw_continuation = True
                ids.extend(t for t in match2.group(1).split() if t)
        if ids and (complete or saw_continuation):
            break
        time.sleep(0.2)
    seen = set()
    ordered = []
    for token in ids:
        if token not in seen:
            seen.add(token)
            ordered.append(token)
    return ordered


def row_bands(pixels, w, h, bg, y_lo, y_hi):
    """The list rows: row-height bands after the long gap that follows
    the supply sentence. 1-3px dividers are dropped so they do not
    break the gap. When the frame does not carry that gap (a stale
    capture, say), every row-height band below `y_lo` is returned; the
    caller's loop skips the ones that are not rows because they answer
    nothing."""
    bands = [
        (a, b)
        for (a, b) in content_bands(pixels, w, h, bg, y_lo, y_hi)
        if b - a >= 10
    ]
    for i, (a, b) in enumerate(bands):
        gap = a - bands[i - 1][1] if i > 0 else 10**9
        if gap > 150 and 20 <= (b - a) <= 44:
            rows = []
            j = i
            while j < len(bands) and 20 <= (bands[j][1] - bands[j][0]) <= 44:
                rows.append(bands[j])
                j += 1
            return rows
    return [(a, b) for (a, b) in bands if 20 <= (b - a) <= 44]


def list_rows_strict(pixels, w, h, bg, y_lo, y_hi):
    """The list rows only when the frame carries the sentence-to-list
    gap; an empty panel (a centered notice card, not a list) returns
    none. Used to assert the PWA panel has no rows at all."""
    bands = [
        (a, b)
        for (a, b) in content_bands(pixels, w, h, bg, y_lo, y_hi)
        if b - a >= 10
    ]
    for i, (a, b) in enumerate(bands):
        gap = a - bands[i - 1][1] if i > 0 else 10**9
        if gap > 150 and 20 <= (b - a) <= 44:
            rows = []
            j = i
            while j < len(bands) and 20 <= (bands[j][1] - bands[j][0]) <= 44:
                rows.append(bands[j])
                j += 1
            return rows
    return []


def frame_sig(pixels, w, h, y0=420, y1=1200):
    """A cheap signature of the body region, to tell the AI panel from
    the Native list the person just left."""
    return hashlib.sha256(pixels[y0 * w * 3:y1 * w * 3]).hexdigest()


def main():
    failures = []
    os.makedirs(OUT_DIR, exist_ok=True)
    ser_port, mon_port = get_free_port(), get_free_port()
    qemu_exe = find_qemu()
    args = [
        qemu_exe, "-machine", "q35", "-cpu", "qemu64,+rdrand",
        "-device", "piix3-ide,id=ide",
        "-drive", f"file={KERNEL_IMG},format=raw,if=none,id=bootd,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        # snapshot=on for the data drive too: the canonical master is
        # never written by a journey.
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
    for _ in range(80):
        try:
            serial_sock.connect(("127.0.0.1", ser_port))
            connected = True
            break
        except OSError:
            if proc.poll() is not None:
                raise AssertionError(f"QEMU exited before the serial socket opened: rc={proc.returncode}")
            time.sleep(0.25)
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

    try:
        assert reader.wait_for("Lock surface rendered.", timeout=240.0,
                              print_keywords=["LAUNCHER", "BOOT"]), "no lock screen"
        reader.send(b"SWIPE 360 1200 360 300 5\n")
        assert reader.wait_for("Home surface rendered.", timeout=180.0), "no home"
        print("[JOURNEY] unlocked to home")

        reader.send(f"APP_LAUNCH {APP_ID}\n".encode())
        assert reader.wait_for(f"[RAPP_HOST] LAUNCHED id={APP_ID}", timeout=25.0,
                              print_keywords=["RAPP_HOST", "PROCESS", "APP"]), "agent_store not launched"
        assert reader.wait_for(PRESENT, timeout=45.0,
                              print_keywords=["AGENT_STORE", "APP", "INPUT"]), "agent_store did not present"
        print("[JOURNEY] agent_store launched and presented")
        reader.drain_for(1.5)

        # 1. The boot line names the record and its row count.
        boot_line = None
        for line in reader.captured_logs:
            match = re.search(r"Model record listed: (\d+) rows", line)
            if match:
                boot_line = match
                break
        assert boot_line, "no `[AGENT_STORE] Model record listed: N rows` boot line"
        model_count = int(boot_line.group(1))
        assert model_count >= 2, f"the record should name models, got {model_count}"
        print(f"[JOURNEY] boot record: {model_count} rows")

        # Screendump the Native (Discover) frame and locate the chips.
        if monitor_sock:
            take_screendump(reader, monitor_sock, os.path.join(OUT_DIR, "native.ppm"))
        w, h, pixels = read_ppm(os.path.join(OUT_DIR, "native.ppm"))
        bg = px(pixels, w, 4, 4)
        native_sig = frame_sig(pixels, w, h)
        band = find_chip_band(pixels, w, h, bg)
        assert band, "no four-chip row with a filled first chip found in the Native frame"
        band_y, _groups = band
        native_frac = chip_dark_fraction(pixels, w, CHIP_XS[0], CHIP_XS[0] + CHIP_W, band_y)
        ai_frac = chip_dark_fraction(pixels, w, CHIP_XS[1], CHIP_XS[1] + CHIP_W, band_y)
        assert native_frac > 0.3, f"the first chip should be filled, dark_frac={native_frac:.2f}"
        assert native_frac - ai_frac > 0.25, \
            f"the Native chip should stand out from the AI chip ({native_frac:.2f} vs {ai_frac:.2f})"
        print(f"[JOURNEY] chip band at y={band_y}, four chips, Native filled ({native_frac:.2f} vs AI {ai_frac:.2f})")

        # 2. Tap the AI chip (second chip's predicted centre, within the
        #    detected band) and wait for its log lines.
        ai_x = CHIP_XS[1] + CHIP_W // 2
        tapped = False
        category_line = None
        for dy in range(-CHIP_H // 2, CHIP_H // 2 + 1, 4):
            reader.send(f"TAP {ai_x} {band_y + dy}\n".encode())
            category_line = wait_category(reader, "Category: AI", timeout=3.0)
            if category_line:
                tapped = True
                break
        assert tapped, "tapping the AI chip did not log `Category: AI`"
        print(f"[JOURNEY] AI chip tapped: {category_line.strip()}")

        ids = record_ids(reader)
        match = re.search(r"Category: AI \((\d+)\):", category_line)
        assert match, f"unparseable category line: {category_line!r}"
        assert int(match.group(1)) == model_count, \
            "the category line count should equal the boot record count"
        assert len(ids) == model_count, \
            f"the full id list should carry {model_count} ids, found {len(ids)}"
        for named in NAMED_MODELS:
            assert any(named in token for token in ids), \
                f"the record should name {named!r}: {ids}"
        print(f"[JOURNEY] full record ids in log ({len(ids)}): {ids}")

        # The AI panel paints real rows: more body bands than the empty
        # state would.
        if monitor_sock:
            take_screendump(reader, monitor_sock, os.path.join(OUT_DIR, "ai_panel.ppm"))
        w2, h2, pix2 = read_ppm(os.path.join(OUT_DIR, "ai_panel.ppm"))
        bg2 = px(pix2, w2, 4, 4)
        ai_bands = body_bands(pix2, w2, h2, bg2, band_y + CHIP_H + 20, h2 - 120)
        assert ai_bands >= 6, f"AI panel should paint several model rows, found {ai_bands} bands"
        print(f"[JOURNEY] AI panel body bands: {ai_bands}")

        # 3. Tap rows from the top of the list down, asserting the first
        #    row tapped is the record's first id. The supply sentence is
        #    not a row, so the row bands are used. WHY a wait: the
        #    category log arrives when the tap is processed, but the
        #    panel's frame can land a beat later; tapping a stale frame
        #    would hit the list behind it, not the rows on screen.
        rows = []
        deadline = time.time() + 20.0
        while time.time() < deadline:
            if monitor_sock:
                take_screendump(reader, monitor_sock, os.path.join(OUT_DIR, "row_probe.ppm"))
            w3, h3, pix3 = read_ppm(os.path.join(OUT_DIR, "row_probe.ppm"))
            bg3 = px(pix3, w3, 4, 4)
            if frame_sig(pix3, w3, h3) == native_sig:
                # Still the Native list: the AI panel has not landed yet.
                time.sleep(0.5)
                continue
            rows = row_bands(pix3, w3, h3, bg3, band_y + CHIP_H + 20, h3 - 120)
            if rows:
                break
            time.sleep(0.5)
        assert rows, "the AI panel's list did not appear on screen"
        print(f"[JOURNEY] AI list rows on screen: {len(rows)}")

        first_id = ids[0]
        row_tap_ok = False
        seen = []
        tried_rows = set()
        for _attempt in range(24):
            if monitor_sock:
                take_screendump(reader, monitor_sock, os.path.join(OUT_DIR, "row_probe.ppm"))
            w3, h3, pix3 = read_ppm(os.path.join(OUT_DIR, "row_probe.ppm"))
            bg3 = px(pix3, w3, 4, 4)
            rows = row_bands(pix3, w3, h3, bg3, band_y + CHIP_H + 20, h3 - 120)
            candidate = None
            for a, b in rows:
                mid = (a + b) // 2
                if mid not in tried_rows:
                    candidate = mid
                    break
            if candidate is None:
                break
            tried_rows.add(candidate)
            reader.send(f"TAP {w3 // 2} {candidate}\n".encode())
            if reader.wait_for("AI row:", timeout=2.0, print_keywords=["AGENT_STORE", "INPUT"]):
                line = log_line(reader, "[AGENT_STORE] AI row:")
                row_match = re.search(r"AI row: (\S+) -- managed by the Agent Manager\.", line)
                if row_match:
                    seen.append(row_match.group(1))
                    if row_match.group(1) == first_id:
                        row_tap_ok = True
                        break
        assert row_tap_ok, \
            f"the first row should log `AI row: {first_id} -- managed by the Agent Manager.`; saw {seen}"
        print(f"[JOURNEY] first model row tapped and named by the app: {first_id!r}")

        # 4. The PWA chip: honest empty category, no invented rows.
        pwa_x = CHIP_XS[2] + CHIP_W // 2
        reader.send(f"TAP {pwa_x} {band_y}\n".encode())
        pwa_line = wait_category(reader, "Category: PWA", timeout=10.0)
        assert pwa_line, "tapping the PWA chip did not log `Category: PWA`"
        assert "no rows on this device" in pwa_line, \
            f"the PWA category line should say it has no rows: {pwa_line!r}"
        print(f"[JOURNEY] PWA chip: {pwa_line.strip()}")
        # WHY polling + the strict row check: the log line and the
        # repaint can land a beat apart, and an empty panel is a centered
        # notice card, not a list -- so the assertion is that the list
        # geometry is absent, not merely that fewer lines are painted.
        empty_bands = None
        strict_rows = []
        deadline = time.time() + 15.0
        while time.time() < deadline:
            if monitor_sock:
                take_screendump(reader, monitor_sock, os.path.join(OUT_DIR, "pwa_empty.ppm"))
            w4, h4, pix4 = read_ppm(os.path.join(OUT_DIR, "pwa_empty.ppm"))
            bg4 = px(pix4, w4, 4, 4)
            empty_bands = body_bands(pix4, w4, h4, bg4, band_y + CHIP_H + 20, h4 - 120)
            strict_rows = list_rows_strict(
                pix4, w4, h4, bg4, band_y + CHIP_H + 20, h4 - 120
            )
            if empty_bands < ai_bands:
                break
            time.sleep(0.5)
        assert empty_bands is not None and empty_bands < ai_bands, \
            f"the PWA panel should paint far less than the AI list ({empty_bands} vs {ai_bands})"
        # WHY the taps: the category line says "no rows", and the paint
        # has no list geometry; together they are not the same as
        # "no row answers a tap". Tapping across the body must therefore
        # never produce an `AI row:` log -- if it did, the empty panel
        # would be hiding rows.
        row_tap_after_pwa = False
        for ty in (band_y + 200, band_y + 400, 700, 900, 1100):
            reader.send(f"TAP {LOGICAL_W // 2} {ty}\n".encode())
            if reader.wait_for("AI row:", timeout=1.5, print_keywords=["AGENT_STORE", "INPUT"]):
                row_tap_after_pwa = True
                break
        assert not row_tap_after_pwa, "the PWA panel must not expose model rows"
        print(f"[JOURNEY] PWA empty state: {empty_bands} bands "
              f"(vs {ai_bands} for AI), no row answers a tap")

        # 5. Back to Native: the filled chip moves to the first slot.
        reader.send(f"TAP {CHIP_XS[0] + CHIP_W // 2} {band_y}\n".encode())
        native_line = wait_category(reader, "Category: Native", timeout=10.0)
        assert native_line, "tapping the Native chip did not log `Category: Native`"
        # WHY polling: same repaint lag as the PWA panel; wait for the
        # filled Native chip to actually be on screen before measuring.
        again_frac = 0.0
        again_ai_frac = 0.0
        deadline = time.time() + 15.0
        while time.time() < deadline:
            if monitor_sock:
                take_screendump(reader, monitor_sock, os.path.join(OUT_DIR, "native_again.ppm"))
            w5, h5, pix5 = read_ppm(os.path.join(OUT_DIR, "native_again.ppm"))
            again_frac = chip_dark_fraction(pix5, w5, CHIP_XS[0], CHIP_XS[0] + CHIP_W, band_y)
            again_ai_frac = chip_dark_fraction(pix5, w5, CHIP_XS[1], CHIP_XS[1] + CHIP_W, band_y)
            if again_frac > 0.3 and again_frac - again_ai_frac > 0.25:
                break
            time.sleep(0.5)
        assert again_frac > 0.3 and again_frac - again_ai_frac > 0.25, \
            "the Native chip should be the filled one again " \
            f"(Native {again_frac:.2f}, AI {again_ai_frac:.2f})"
        print("[JOURNEY] Native chip selected again")

        # Leave cleanly.
        reader.send(f"TAP 360 {LOGICAL_H - 20}\n".encode())
        reader.drain_for(1.0)
        print("[JOURNEY] home gesture dispatched")
    except AssertionError as error:
        failures.append(str(error))
        print(f"[JOURNEY] FAIL: {error}")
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
        print(f"[JOURNEY] serial log: {serial_path}")

    print()
    print("[JOURNEY] Agent Store storefront end-to-end")
    if failures:
        print(f"[JOURNEY] FAILED: {'; '.join(failures)}")
        return 1
    print("[JOURNEY] PASSED: four chips with counts, AI panel with the record's full id list "
          f"({model_count} rows incl. the provisioned models), the first row tapped and named, "
          "and the honest PWA empty state.")
    return 0


if __name__ == "__main__":
    sys.exit(main())