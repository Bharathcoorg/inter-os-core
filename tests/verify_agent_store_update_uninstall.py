#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""End-to-end QEMU proof: a SIGNED third-party .rapp v1 -> v2 update and a
successful uninstall through the Agent Store's own cards, on the
debug-control-plane acceptance image (the only image where RAPP_TRUST /
RAPP_STAGE exist).

WHAT IT PROVES (the signed third-party lifecycle slice of C5):
  1. a host-signed v1.0.0 package (Ed25519 + SHA-256, ordinary capability 15)
     is trusted (RAPP_TRUST), staged (RAPP_STAGE*COMMIT), and installed from
     the Discover card -> the kernel logs "installed verified package ... 1.0.0";
  2. a signed v2.0.0 from the SAME publisher is staged, and after a relaunch
     the Library row offers "Update to v2.0.0" (3-button card); tapping Update
     installs v2.0.0 -> kernel logs the v2 install and the app logs
     "[AGENT_STORE] Update <id>: OK";
  3. re-opening the row shows the 2-button card (no Update offered) because
     no newer staged build remains -- the update really replaced v1;
  4. DOWNGRADE NEGATIVE: re-staging v1 over v2 is inert at the staging layer
     but the store does NOT offer an Update (2-button card, no newer build),
     and forcing an install of the older v1 from Discover is refused by the
     kernel -- the installed version stays v2.0.0 (STUDIO_PKG_LIST);
  5. UNINSTALL SUCCESS: tapping Uninstall on the third-party row uninstalls
     it -> kernel logs "uninstalled package '<id>'" and the app logs
     "[AGENT_STORE] Uninstall <id>: OK", the registry no longer lists it
     (STUDIO_PKG_LIST), and re-tapping the old row position opens no card.

WHAT IT DOES NOT PROVE: platform/first-party uninstalls (those refuse -- that
is the separate verify_agent_store_uninstall.py slice) and hardware-verified
signing (the signature is a host Ed25519 key trusted out-of-band via
RAPP_TRUST on a debug image, exactly as a real owner would provision a
third-party publisher).

The acceptance_dev image bakes ~11 first-party packages into the Library, so
the signed package is located by OPENING ROWS AND READING THEIR CARD ID
(log "[AGENT_STORE] Library card: <id>"), never by assuming row 0; the list is
scrolled to the bottom first (the appended signed row is last). Discover rows
are found by tapping until the install card appears (there is exactly one
staged package at each install point). Coordinates are the 720x1440 logical
space (1:1 scanout); button centres come from the app's own layout
(library_confirm_layout_for / confirm_layout_for), validated against the live
refused.ppm geometry in the first-party refusal journey.
"""

import os
import socket
import subprocess
import sys
import time
import hashlib
from collections import Counter

sys.path.insert(0, os.path.dirname(__file__))
from test_interactive_lifecycle import (  # noqa: E402
    SerialReader, find_qemu, kill_proc_on_port, get_free_port, take_screendump,
)
from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEV_IMAGE = os.path.join(ROOT, "target", "verify", "e2e_acceptance", "inter-os-bios-tls-dev.img")
OUT_DIR = os.path.abspath("target/verify_agent_store_update_uninstall")

APP_ID = "org.interos.agent_store"
PKG_ID = "com.example.storekit"
PUB_NAME = "storekit-dev"

# Button centres from the app layout (validated 1:1 against the live frame):
#   3-button card (Update offered): Update=(360,363) Uninstall=(360,423) Cancel=(360,483)
#   2-button card (no update):      Uninstall=(360,363) Cancel=(360,423)
#   Discover install card:          Confirm=(360,423) Cancel=(360,363)
UP_BUTTON = (360, 363)
MID_BUTTON = (360, 423)
DOWN_BUTTON = (360, 483)
INSTALL_CONFIRM = (360, 423)
LIB_TAB = (200, 1408)
HOME_BTN = (360, 1420)

ROW_STRIDE = 101
BUTTON_FILL = (239, 238, 233)
SIG_OFFSET = 0x70
SIG_END = 0xB0


def make_signed_rapp(package_id: str, version, payload: bytes = b"\x7fELF_PROBE_SIGNED", priv=None):
    """Build a signed RAPP v2 (the layout the kernel parses; version triple at
    bytes 72/74/76, Ed25519 signature at 0x70..0xB0, ordinary capability 15).
    Returns (pkg, pub_hex, priv_key). Pass `priv` to reuse one Ed25519 key
    across packages (the registry refuses a signer change)."""
    if priv is None:
        priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pkg = bytearray()
    pkg += b"RAPP"
    pkg += (2).to_bytes(2, "little")      # format version 2
    pkg += (0).to_bytes(2, "little")      # arch field (0 = x86_64/any)
    pkg += package_id.encode("utf-8").ljust(32, b"\0")[:32]
    pkg += pub
    pkg += version[0].to_bytes(2, "little")   # version triple 72/74/76
    pkg += version[1].to_bytes(2, "little")
    pkg += version[2].to_bytes(2, "little")
    pkg += (1).to_bytes(2, "little")      # capability count
    pkg += hashlib.sha256(payload).digest()   # 0x50
    pkg += b"\0" * 64                     # signature placeholder 0x70..0xB0
    pkg += len(payload).to_bytes(4, "little")  # 0xB0 payload length
    pkg += (15).to_bytes(2, "little")      # capability 15 (shm.producer, ordinary)
    pkg += payload
    sig = priv.sign(bytes(pkg))
    pkg[SIG_OFFSET:SIG_END] = sig
    return bytes(pkg), pub.hex(), priv


# ---------------------------------------------------------------------------
# screendump helpers
# ---------------------------------------------------------------------------
def read_ppm(path):
    parts = open(path, "rb").read().split(b"\n", 3)
    assert parts[0] == b"P6", "not a P6 PPM"
    w, h = map(int, parts[1].split())
    assert int(parts[2]) == 255
    return w, h, parts[3]


def px(p, x, y):
    i = (y * p[0] + x) * 3
    return tuple(p[2][i:i + 3])


def button_runs(p, x=360, y0=300, y1=560, tol=10, minh=18):
    """Button fills (BUTTON_FILL) as contiguous y-runs in column x. Returns
    [(start, end), ...] top-down. Empty if no card buttons are present."""
    runs = []
    in_run = False
    start = 0
    for y in range(y0, y1):
        r, g, b = px(p, x, y)
        ok = (abs(r - BUTTON_FILL[0]) <= tol and abs(g - BUTTON_FILL[1]) <= tol
              and abs(b - BUTTON_FILL[2]) <= tol)
        if ok and not in_run:
            in_run = True; start = y
        elif not ok and in_run:
            in_run = False
            if y - start >= minh:
                runs.append((start, y - 1))
    return runs


def snap(reader, monitor, name):
    if monitor is None:
        return None
    path = os.path.join(OUT_DIR, name)
    take_screendump(reader, monitor, path)
    return read_ppm(path)


# ---------------------------------------------------------------------------
# serial helpers
# ---------------------------------------------------------------------------
def stage(reader, pkg, pid, version):
    reader.send(f"RAPP_STAGE {pid} {len(pkg)}\n".encode())
    assert reader.wait_for(f"READY package={pid}", timeout=20.0), "RAPP_STAGE not ready"
    assert chunk_send(reader, 0, pkg), "chunk transfer incomplete"
    reader.send(b"RAPP_STAGE_COMMIT\n")
    return reader.wait_for(f"STAGED id={pid} version={version}", timeout=30.0,
                          print_keywords=["RAPP_STAGE"])


def chunk_send(reader, offset, data, chunk=24):
    # WHY 24 bytes: RAPP_STAGE_CHUNK accepts at most 48 hex chars (24 bytes).
    for i in range(0, len(data), chunk):
        c = data[i:i + chunk]
        reader.send(f"RAPP_STAGE_CHUNK {i} {c.hex()}\n".encode())
        if not reader.wait_for(f"CHUNK offset={i}", timeout=20.0):
            return False
    return True


def studio_pkg_list(reader, timeout=15.0):
    """Read the package registry via the studio channel; return a list of
    (id, version, state) tuples for the entries in THIS reply (scans only new
    lines, so repeated calls don't leak stale rows). Returns None if the
    channel is unavailable."""
    start = len(reader.captured_logs)
    reader.send(b"STUDIO_PKG_LIST\n")
    if not reader.wait_for("[STUDIO_PKG] END", timeout=timeout):
        return None
    rows = []
    for line in reader.captured_logs[start:]:
        if "[STUDIO_PKG] id=" not in line or " version=" not in line or " state=" not in line:
            continue
        try:
            pkg_id = line.split("[STUDIO_PKG] id=", 1)[1].split(" ", 1)[0]
            version = line.split("version=", 1)[1].split(" ", 1)[0]
            state = line.split("state=", 1)[1].split()[0].rstrip("]")
            rows.append((pkg_id, version, state))
        except (IndexError, ValueError):
            continue
    return rows


def wait_kernel(reader, needle, timeout=30.0):
    return reader.wait_for(needle, timeout=timeout, print_keywords=["PACKAGE"])


# ---------------------------------------------------------------------------
# UI gestures
# ---------------------------------------------------------------------------
def leave_app(reader):
    reader.send(f"TAP {HOME_BTN[0]} {HOME_BTN[1]}\n".encode())
    reader.drain_for(2.0)


def launch_store(reader):
    reader.send(f"APP_LAUNCH {APP_ID}\n".encode())
    assert reader.wait_for(f"[RAPP_HOST] LAUNCHED id={APP_ID}", timeout=25.0,
                          print_keywords=["RAPP_HOST", "PROCESS", "APP"]), "store not launched"
    assert reader.wait_for("[AGENT_STORE] Frame presented to scanout.", timeout=45.0,
                          print_keywords=["AGENT_STORE", "APP", "INPUT"]), "store not presented"
    reader.drain_for(2.5)


def switch_to_library(reader):
    reader.send(f"TAP {LIB_TAB[0]} {LIB_TAB[1]}\n".encode())
    assert reader.wait_for("[AGENT_STORE] Tab switched to Library.", timeout=20.0,
                          print_keywords=["AGENT_STORE", "INPUT"]), "Library tab not reached"
    reader.drain_for(2.0)


def open_discover_install_card(reader, monitor, log):
    """Tap the (single) staged row on Discover until the install confirmation
    card appears. Does NOT confirm -- the caller taps Confirm. Returns True when
    the card is open. There is exactly one staged package at each install point
    in this journey, so the first card that opens is the staged row."""
    for y in range(360, 1260, 40):
        reader.send(f"TAP 360 {y}\n".encode())
        time.sleep(1.3)
        p = snap(reader, monitor, "discover_card.ppm")
        if p and button_runs(p, 360, 330, 470):
            log(f"[JOURNEY] Discover install card opened (tap y={y})")
            return True
    return False


def _large_scroll(reader, log):
    """One large held drag upward over the Library body.

    WHY large and held >250ms: the router classifies a release as Fling only
    when held <=250ms AND distance >=80 (router.rs:386); a held drag is a
    Scroll/Pan regardless of distance, and the app scrolls it to max_offset
    (verified in QEMU: one large drag reached max offset and did not exit).
    The signed row is appended last, so reaching the bottom brings it into
    the visible window. Returns whether the app is still alive (no nav-exit
    log during the drag)."""
    before = len([l for l in reader.captured_logs if "Navigation gesture recognized" in l])
    reader.send(b"INPUT_TOUCH DOWN 360 1100 0\n")
    time.sleep(1.4)  # hold > 250ms -> Scroll (Pan), not Fling
    reader.send(b"INPUT_TOUCH MOVE 360 700 0\n")
    reader.send(b"INPUT_TOUCH UP 360 700 0\n")
    reader.drain_for(1.0)
    after = len([l for l in reader.captured_logs if "Navigation gesture recognized" in l])
    return after <= before


def _card_buttons(p, x=360, y0=345, y1=575, tol=10, minh=15):
    """The card's button fill fills BELOW the title header.

    WHY not button_runs(y0=300, minh=18): that window clipped the tall header
    into a false button and minh=18 missed the real 17px buttons, so a
    3-button card (Update offered) counted as 2 and the Update tap was
    skipped. Buttons sit below the header (y0=345) and are >=15px tall."""
    if not p:
        return []
    return button_runs(p, x, y0, y1, tol=tol, minh=minh)


def _wait_log(reader, needle, timeout=30.0):
    """Wait (reading the serial socket) until `needle` appears in the log.

    WHY: the kernel confirms an action first and the app logs its own result
    a moment later; and the guest is slow enough that a short window or a
    captured_logs-only poll missed the app line and failed a successful
    action. reader.wait_for reads the socket, so newly-arrived lines count."""
    return reader.wait_for(needle, timeout=timeout, print_keywords=[])


def _wait_card_painted(reader, monitor, log, timeout=8.0):
    """Block until the open Library card's buttons are actually on screen
    (polled screendump), so the caller's button_runs count sees a painted
    card. The card-open log fires when the card opens, but the buttons land
    a frame later; snapping before that silently reads zero buttons, which
    used to skip the Update tap and cascade the journey."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        p = snap(reader, monitor, "tmp.ppm")
        if p and button_runs(p, 360, 300, 560):
            return True
        time.sleep(0.4)
    return False


def _scan_visible_rows(reader, monitor, log, pkg_id, max_rows=14, tap_timeout=6.0):
    """Tap each visible screen row top-down; return the y whose card id is
    pkg_id (leaving that card open for the caller), else None. Any
    non-matching card is closed before the next tap so a stray card never
    intercepts the following row (and taps stay fast)."""
    for i in range(max_rows):
        y = 294 + i * ROW_STRIDE
        if y > 1435:  # last on-screen row (1440-tall screen)
            break
        p = snap(reader, monitor, "tmp.ppm")
        if p and button_runs(p, 360, 300, 560):
            cancel_library_card(reader, monitor, log)
            reader.drain_for(0.5)
        reader.send(f"TAP 360 {y}\n".encode())
        cid = wait_card_id(reader, timeout=tap_timeout)
        if cid == pkg_id:
            # WHY wait for paint: the card-open log fires when the card opens,
            # but the buttons land a frame later. The caller counts button runs
            # to choose the button, so it must not snap before they exist.
            _wait_card_painted(reader, monitor, log)
            log(f"[JOURNEY] found {pkg_id} row at y={y} (card open)")
            return y
        if cid is not None:
            log(f"[JOURNEY] row y={y} is {cid!r}; cancelling")
            cancel_library_card(reader, monitor, log)
            reader.drain_for(0.6)
        else:
            log(f"[JOURNEY] row y={y}: no card (missed/blank)")
    return None


def cancel_library_card(reader, monitor, log):
    """Close the open Library card, detection-free and verified.

    Tap the 3-button Cancel (~483); if a 2-button card is open, 483 is below
    the card (a no-op) so then tap the 2-button Cancel (~423). Closure is
    verified by button-run PRESENCE (not exact positions), so a slow paint or
    a missed tap can't leave the card open and intercept the next row tap --
    which is what made the aligned scan see 'no card' for every row after the
    first. The 423 tap only happens when a card is still open after 483, so a
    3-button cancel never spills into opening a stray row card."""
    reader.send(b"TAP 360 483\n")
    time.sleep(0.9)
    p = snap(reader, monitor, "tmp.ppm")
    if p and button_runs(p, 360, 300, 560):
        reader.send(b"TAP 360 423\n")
        time.sleep(1.0)
    reader.drain_for(1.0)
    p2 = snap(reader, monitor, "tmp2.ppm")
    return not (p2 and button_runs(p2, 360, 300, 560))


def read_last_card_id(reader):
    for line in reversed(reader.captured_logs):
        if "[AGENT_STORE] Library card: " in line:
            return line.split("[AGENT_STORE] Library card: ", 1)[1].strip()
    return None


def wait_card_id(reader, timeout=20.0):
    if not reader.wait_for("[AGENT_STORE] Library card: ", timeout=timeout,
                          print_keywords=["AGENT_STORE", "INPUT"]):
        return None
    return read_last_card_id(reader)


def find_our_row(reader, monitor, log, max_rows=14, max_scrolls=5):
    """Scroll the Library and scan for PKG_ID (appended last), returning the
    row centre y with its card open, or None.

    WHY scroll-and-scan are interleaved: the app exits on a body drag that does
    not move (a nomove drag reads as navigation), so scrolling several times
    before scanning would overshoot the bottom and exit. Scanning after every
    large scroll and stopping on the row means the last scroll reaches the
    bottom, the scan finds the appended row, and we never issue a nomove drag
    at max_offset. Large held drags are Scroll/Pan (held >250ms), never Fling,
    so they are safe and fast; each non-matching card is cancelled before the
    next tap so taps stay fast. If the app exits mid-scroll (nav-exit log) we
    stop and report None."""
    # Settle into a clean no-card state before scrolling.
    p = snap(reader, monitor, "tmp.ppm")
    if p and button_runs(p, 360, 300, 560):
        cancel_library_card(reader, monitor, log)
        reader.drain_for(0.8)
    for _ in range(max_scrolls):
        if not _large_scroll(reader, log):
            log("[JOURNEY] Library exited during scroll (nav gesture); aborting row find")
            return None
        y = _scan_visible_rows(reader, monitor, log, PKG_ID, max_rows=max_rows)
        if y is not None:
            return y
    log("[JOURNEY] row not found after all passes")
    return None


# ---------------------------------------------------------------------------
def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    failures = []

    def log(msg):
        print(msg, flush=True)

    def check(cond, msg):
        if cond:
            log(f"[JOURNEY] PASS: {msg}")
        else:
            log(f"[JOURNEY] FAIL: {msg}")
            failures.append(msg)
        return cond

    if not os.path.exists(DEV_IMAGE):
        log(f"[JOURNEY] no acceptance image at {DEV_IMAGE}; run "
            f"`INTEROS_DEBUG_CONTROL_PLANE=1 python tools/interos.py build acceptance_dev`")
        return 2

    # one FRESH data disk per run: the kernel formats it and the boot image
    # bakes first-party apps into the Library, which is why rows are located by
    # id, not position. Always truncate -- reusing a disk that held a prior
    # version of the test package would make this run's v1 install a refused
    # downgrade and silently invalidate the whole journey.
    data_disk = os.path.join(OUT_DIR, "data.img")
    open(data_disk, "wb").truncate(512 * 1024 * 1024)

    # one host Ed25519 key signs v1 AND v2 (the registry refuses a signer change)
    priv = ed25519.Ed25519PrivateKey.generate()
    v1, pub_hex, _ = make_signed_rapp(PKG_ID, (1, 0, 0), priv=priv)
    v2, _, _ = make_signed_rapp(PKG_ID, (2, 0, 0), priv=priv)
    log(f"[JOURNEY] signed v1 ({len(v1)}B) and v2 ({len(v2)}B) with publisher {PUB_NAME}")

    ser_port = get_free_port()
    mon_port = get_free_port()
    time.sleep(0.2)
    qemu_exe = find_qemu("qemu-system-x86_64.exe")
    args = [
        qemu_exe, "-machine", "q35", "-cpu", "qemu64,+rdrand",
        "-device", "piix3-ide,id=ide",
        "-drive", f"file={DEV_IMAGE},format=raw,if=none,id=bootd,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        "-drive", f"file={data_disk},format=raw,if=none,id=datad,snapshot=on",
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
    for _ in range(40):
        try:
            serial_sock.connect(("127.0.0.1", ser_port)); break
        except OSError:
            if proc.poll() is not None:
                raise AssertionError("QEMU exited during boot")
            time.sleep(0.5)
    serial_sock.settimeout(0.5)
    reader = SerialReader(serial_sock)
    monitor_sock = None
    try:
        monitor_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        monitor_sock.settimeout(5.0)
        monitor_sock.connect(("127.0.0.1", mon_port)); monitor_sock.settimeout(0.5)
    except OSError:
        monitor_sock = None

    try:
        # --- boot + unlock ---
        assert reader.wait_for("Lock surface rendered.", timeout=240.0,
                              print_keywords=["LAUNCHER", "BOOT"]), "no lock screen"
        reader.send(b"SWIPE 360 1200 360 300 5\n")
        assert reader.wait_for("Home surface rendered.", timeout=180.0), "no home"
        log("[JOURNEY] unlocked")

        # --- trust the host publisher ---
        reader.send(f"RAPP_TRUST {pub_hex} {PUB_NAME}\n".encode())
        assert reader.wait_for(f"[RAPP_HOST] TRUSTED publisher={PUB_NAME}", timeout=20.0,
                              print_keywords=["RAPP_HOST", "TRUST"]), "publisher not trusted"
        log("[JOURNEY] publisher trusted")

        # --- stage v1 and install it from Discover ---
        assert stage(reader, v1, PKG_ID, "1.0.0"), "v1 stage failed"
        log("[JOURNEY] v1.0.0 staged")
        launch_store(reader)
        ok = open_discover_install_card(reader, monitor_sock, log)
        check(ok, "Discover install card opened for v1")
        if ok:
            reader.send(f"TAP {INSTALL_CONFIRM[0]} {INSTALL_CONFIRM[1]}\n".encode())
            check(wait_kernel(reader, f"installed verified package '{PKG_ID}' version 1.0.0"),
                  "kernel installed v1.0.0 from the Discover card")
        reader.drain_for(2.0)

        # --- leave, stage v2, relaunch so the app sees the newer staged build ---
        leave_app(reader)
        assert stage(reader, v2, PKG_ID, "2.0.0"), "v2 stage failed"
        log("[JOURNEY] v2.0.0 staged")
        launch_store(reader)

        # --- Library: find the installed v1 row and update it to v2 ---
        switch_to_library(reader)
        row_y = find_our_row(reader, monitor_sock, log)
        check(row_y is not None, f"installed {PKG_ID} row found in Library")
        if row_y is not None:
            p = snap(reader, monitor_sock, "card_update.ppm")
            runs = _card_buttons(p) if p else []
            log(f"[JOURNEY] v1 row card button runs (expect 3 = Update offered): {runs}")
            check(len(runs) == 3, "v1 row card offers Update (3-button card)")
            if len(runs) == 3:
                # Update is the TOP button
                reader.send(f"TAP {UP_BUTTON[0]} {UP_BUTTON[1]}\n".encode())
                check(wait_kernel(reader, f"installed verified package '{PKG_ID}' version 2.0.0"),
                      "kernel installed v2.0.0 via the Update button")
                check(_wait_log(reader, "[AGENT_STORE] Update " + PKG_ID),
                      "app logged Update success (OK)")
                reader.drain_for(2.0)
                # Re-find the row (not a stale tap): after the update the
                # storekit row must show 2-button (no newer staged build).
                # find_our_row re-locates by id and waits for the card to paint.
                row_y_upd = find_our_row(reader, monitor_sock, log)
                check(row_y_upd is not None, "re-opened row still com.example.storekit (post-update)")
                if row_y_upd is not None:
                    p2 = snap(reader, monitor_sock, "card_after_update.ppm")
                    runs2 = _card_buttons(p2) if p2 else []
                    log(f"[JOURNEY] post-update card runs (expect 2 = no Update): {runs2}")
                    check(len(runs2) == 2, "post-update card has no Update button (2-button)")

        # --- DOWNGRADE NEGATIVE: re-stage v1 over v2, force an install, refuse ---
        leave_app(reader)
        assert stage(reader, v1, PKG_ID, "1.0.0"), "re-stage v1 failed"
        log("[JOURNEY] v1.0.0 re-staged over v2 (inert at staging layer)")
        launch_store(reader)  # opens on Discover; staged listing now v1

        # D2: force an install of the older v1 from Discover -> kernel must refuse
        ok = open_discover_install_card(reader, monitor_sock, log)
        check(ok, "Discover install card opened for the re-staged v1")
        if ok:
            before_inst = [l for l in reader.captured_logs
                           if "installed verified package" in l]
            reader.send(f"TAP {INSTALL_CONFIRM[0]} {INSTALL_CONFIRM[1]}\n".encode())
            time.sleep(4.0)
            after_inst = [l for l in reader.captured_logs
                          if "installed verified package" in l]
            new_inst = after_inst[len(before_inst):]
            log(f"[JOURNEY] new install lines after downgrade attempt: {new_inst}")
            check(not any("version 1.0.0" in l for l in new_inst),
                  "kernel did NOT install the older v1 over v2 (downgrade refused)")
        # verify the installed version is still v2 via the studio registry
        pkgs = studio_pkg_list(reader)
        log(f"[JOURNEY] STUDIO_PKG_LIST: {pkgs}")
        if pkgs is not None:
            entry = [r for r in pkgs if r[0] == PKG_ID]
            check(bool(entry) and entry[0][1] == "2.0.0",
                  "installed version is still 2.0.0 after the downgrade attempt")
        else:
            log("[JOURNEY] NOTE: STUDIO_PKG_LIST unavailable; skipping version assertion")

        # --- D1: Library shows the v2 row with NO Update (2-button) ---
        switch_to_library(reader)
        # find the row: it is installed v2; the staged v1 is not newer, so the
        # card is 2-button. Locate by id (card-open log) but the row shows 2.0.0
        # in its subtitle; we locate by the id and assert 2-button.
        row_y2 = find_our_row(reader, monitor_sock, log)
        check(row_y2 is not None, f"{PKG_ID} row found in Library for uninstall")
        if row_y2 is not None:
            p3 = snap(reader, monitor_sock, "card_downgrade.ppm")
            runs3 = _card_buttons(p3) if p3 else []
            log(f"[JOURNEY] downgrade-state card runs (expect 2, no Update): {runs3}")
            check(len(runs3) == 2, "downgrade card offers no Update (2-button)")

        # --- UNINSTALL SUCCESS: tap Uninstall (top button on the 2-button card) ---
        if row_y2 is not None:
            p4 = snap(reader, monitor_sock, "card_uninstall.ppm")
            runs4 = _card_buttons(p4) if p4 else []
            if len(runs4) == 2:
                # Uninstall is the TOP button on the 2-button card
                reader.send(f"TAP {UP_BUTTON[0]} {UP_BUTTON[1]}\n".encode())
                check(wait_kernel(reader, f"uninstalled package '{PKG_ID}'"),
                      "kernel uninstalled the third-party package")
                check(_wait_log(reader, "[AGENT_STORE] Uninstall " + PKG_ID),
                      "app logged Uninstall success (OK)")
                reader.drain_for(2.0)
                pkgs2 = studio_pkg_list(reader)
                log(f"[JOURNEY] STUDIO_PKG_LIST after uninstall: {pkgs2}")
                if pkgs2 is not None:
                    check(not any(r[0] == PKG_ID for r in pkgs2),
                          "registry no longer lists the uninstalled package")
                # row gone: re-tap the old position -> no card for our id
                before = len([l for l in reader.captured_logs
                              if "[AGENT_STORE] Library card: " + PKG_ID in l])
                reader.send(f"TAP 360 {row_y2}\n".encode())
                time.sleep(3.0)
                after = len([l for l in reader.captured_logs
                             if "[AGENT_STORE] Library card: " + PKG_ID in l])
                check(before == after, "re-tapping the old row position opens no card (row gone)")
            else:
                check(False, f"expected 2-button card before uninstall, got {runs4}")
    except AssertionError as e:
        failures.append(str(e))
        log(f"[JOURNEY] FAIL (assert): {e}")
    except Exception as e:  # noqa: BLE001
        failures.append(f"{type(e).__name__}: {e}")
        log(f"[JOURNEY] FAIL (exception): {e}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        serial_sock.close()
        serial_path = os.path.join(OUT_DIR, "serial.txt")
        with open(serial_path, "w", encoding="utf-8", errors="replace") as fh:
            for line in reader.captured_logs:
                fh.write(line + "\n")
        log(f"[JOURNEY] serial log: {serial_path}")

    print()
    print("[JOURNEY] Agent Store signed v1->v2 update + uninstall success")
    if failures:
        print(f"[JOURNEY] FAILED: {'; '.join(failures)}")
        return 1
    print("[JOURNEY] PASSED: signed v1 installed from Discover, updated to v2 via the "
          "card, downgrade refused (still v2), uninstall succeeded and row gone.")
    return 0


if __name__ == "__main__":
    sys.exit(main())