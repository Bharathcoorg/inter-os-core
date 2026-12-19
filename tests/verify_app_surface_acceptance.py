#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Launches every installed first-party application on the QEMU guest and
records what each one actually put on the screen.

WHY this exists: the contract suite reads the source, and a source read proves
an application is written. It does not prove the application presents a surface
when a person taps it, and the two have come apart before -- an application that
compiles, allocates a surface, and then paints nothing is indistinguishable from
a working one in a source tree.

WHAT IT MEASURES, per application:
  1. the dev bridge accepted the id (`[PROCESS] Guest application launched id=`)
  2. the application's own first-frame log line appeared
  3. the framebuffer the compositor put out differs from the home screen it
     replaced -- a log line is a claim, a different set of pixels is a surface

WHAT IT DOES NOT MEASURE: whether the surface is correct, legible, complete, or
interactive. A pixel difference proves the application drew *something* over the
desktop and nothing more. Nothing here is a claim about feature completeness.

An application that drew nothing is reported as what it did -- the refusal line
it printed, when it printed one -- and the run fails. A refusal is a finding to
fix, not a test to pass.

WHAT IT FOUND, and why it is kept: the first honest run of this harness reported
ten of fifteen, and the cause was a kernel wedge rather than eleven broken
applications. `sys_surface_create`'s jetsam path took the scheduler twice in one
`if let`/`else if` chain -- a guard created in an `if let` condition lives to the
end of the chain on this crate's edition, and `crate::sync::Mutex` wraps a
`spin::Mutex`, which is not reentrant -- so under surface-memory pressure the
device retired a background task, posted its notice, and then spun on a lock it
already held. The guest emitted nothing but kernel tick heartbeats for the rest of
the run. Two further findings came from the same evidence: Gallery released no
surface on the way out, and Agent Manager painted its first frame without ever
saying so, while all fourteen of its siblings did.
"""

import os
import socket
import subprocess
import sys
import time
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
from test_interactive_lifecycle import (  # noqa: E402
    SerialReader,
    find_qemu,
    kill_proc_on_port,
    send_monitor_cmd,
)

# Each application's own first-frame log line. These are read out of
# `apps/<name>/src/main.rs` and are the sentence the application prints when it
# has handed a frame to scanout -- so a marker here means the application
# believes it presented, which is exactly the claim under test.
APPS = [
    ("settings", "[SETTINGS APP] Settings UI presented to scanout buffer."),
    ("dialer", "[DIALER APP] Step 3: Initial frame presented to hardware scanout."),
    ("vault", "[VAULT APP] Step 3: Initial frame presented to hardware scanout."),
    ("camera", "[CAMERA APP] Step 3: Initial frame presented to hardware scanout."),
    ("calculator", "[CALCULATOR] Initial frame presented to hardware scanout."),
    ("browser", "[BROWSER APP] Browser canvas presented to scanout buffer."),
    ("messages", "[MESSAGES APP] Messages canvas presented to scanout buffer."),
    ("calendar", "[CALENDAR APP] Calendar canvas presented to scanout buffer."),
    ("music", "[MUSIC APP] Music canvas presented to scanout buffer."),
    ("file_manager", "[FILE_MANAGER] Files UI presented to scanout buffer."),
    ("gallery", "[GALLERY] Gallery UI presented to scanout buffer."),
    ("agent_manager", "[AGENT_MGR] Frame presented to scanout."),
    ("agent_store", "[AGENT_STORE] Frame presented to scanout."),
    ("notes", "[NOTES] Initial frame presented via hardware scanout."),
    ("video_player", "[VIDEO PLAYER] Video canvas presented to scanout buffer."),
    ("webview_demo", "[WEBVIEW DEMO] Initial frame presented to hardware scanout."),
]

# What an application prints when it got as far as deciding it cannot draw. A
# run that reports "absent" with one of these in the log has told us the truth;
# a run that reports "absent" with none of them has told us nothing.
REFUSALS = [
    "Surface allocation unavailable",
    "Display surface unavailable",
    "No surface could be created; refusing to draw",
    "Headless AppMCP",
]

HOME = "Home surface rendered."
LOCK = "Lock surface rendered."
LAUNCH_ACK = "[PROCESS] Guest application launched id="

# The screen is 720x1440 BGRA in the compositor and 3 bytes per pixel in the
# screendump, so one dump is a few MiB and sixteen of them are compared in
# memory. That is why the comparison counts a stride over the file rather than
# building a list of differing offsets.
SAMPLE_STRIDE = 16

# WHY a verbose switch: a keyword-filtered log answers "what did this
# application say" and cannot answer "what did the platform say while it was
# saying nothing". An application that stops between two of its own lines leaves
# the interesting line on the platform's side of the filter, so the gate needs a
# mode that keeps everything.
VERBOSE = os.environ.get("INTEROS_APP_VERBOSE") == "1"


def keywords(words):
    """The keyword list a wait is filtered by, or None when everything is kept."""
    return words if not VERBOSE else None


def read_ppm(path):
    """The raw RGB bytes of a P6 PPM, or None when the file is not one."""
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError:
        return None
    if not data.startswith(b"P6"):
        return None
    fields = []
    index = 0
    while len(fields) < 4:
        while data[index:index + 1].isspace():
            index += 1
        if data[index:index + 1] == b"#":
            while data[index:index + 1] not in (b"\n", b""):
                index += 1
            continue
        start = index
        while not data[index:index + 1].isspace():
            index += 1
        fields.append(data[start:index])
    index += 1
    # fields are the magic, the width, the height and the maxval, in that order.
    width, height = int(fields[1]), int(fields[2])
    return data[index:index + width * height * 3]


def differing_fraction(a, b):
    """(sampled fraction, compared pairs) for two framebuffers.

    A stride keeps sixteen 3 MiB dumps from costing sixteen 3 MiB scans, and a
    stride over a framebuffer cannot miss a surface that covers any part of it:
    an application's canvas is far wider than the stride.
    """
    if a is None or b is None:
        return None, 0
    count = min(len(a), len(b))
    if count == 0:
        return None, 0
    sampled = 0
    differing = 0
    for offset in range(0, count, SAMPLE_STRIDE):
        sampled += 1
        if a[offset] != b[offset]:
            differing += 1
    return differing / sampled, sampled


def ppm_to_png(src, dst, max_width=540):
    """Minimal P6 -> PNG writer, so a review can look at what was measured."""
    payload = read_ppm(src)
    if payload is None:
        return
    with open(src, "rb") as handle:
        data = handle.read()
    fields = []
    index = 0
    while len(fields) < 4:
        while data[index:index + 1].isspace():
            index += 1
        if data[index:index + 1] == b"#":
            while data[index:index + 1] not in (b"\n", b""):
                index += 1
            continue
        start = index
        while not data[index:index + 1].isspace():
            index += 1
        fields.append(data[start:index])
    index += 1
    width, height, _ = int(fields[1]), int(fields[2]), int(fields[3])
    pixels = data[index:index + width * height * 3]
    step = 1
    if width > max_width:
        step = width // max_width
    out_w, out_h = width // step, height // step
    raw = bytearray()
    for y in range(0, height, step):
        raw.append(0)
        row = y * width * 3
        for x in range(0, width, step):
            at = row + x * 3
            raw.extend(pixels[at:at + 3])

    def chunk(tag, body):
        return (len(body).to_bytes(4, "big") + tag + body
                + (zlib.crc32(tag + body) & 0xFFFFFFFF).to_bytes(4, "big"))

    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", out_w.to_bytes(4, "big") + out_h.to_bytes(4, "big")
                 + bytes([8, 2, 0, 0, 0]))
    png += chunk(b"IDAT", zlib.compress(bytes(raw), 6))
    png += chunk(b"IEND", b"")
    with open(dst, "wb") as handle:
        handle.write(png)


def newest_refusal(logs, since):
    """The last refusal line printed after index `since`, or None."""
    for line in reversed(logs[since:]):
        if any(marker in line for marker in REFUSALS):
            return line
    return None


def main():
    only = None
    if len(sys.argv) > 1:
        only = sys.argv[1]

    out_dir = os.path.abspath("target/verify_apps")
    os.makedirs(out_dir, exist_ok=True)

    qemu_exe = find_qemu("qemu-system-x86_64.exe")
    kernel_img = os.path.abspath(
        os.environ.get("INTEROS_KERNEL_IMAGE", r"target\inter-os-bios.img"))
    assert os.path.exists(kernel_img), f"no boot image at {kernel_img}"
    data_disk = os.path.abspath(r"target\inter-os-data-master.img")
    if not os.path.exists(data_disk):
        with open(data_disk, "wb") as handle:
            handle.truncate(512 * 1024 * 1024)

    ser_port, mon_port = 5581, 5582
    kill_proc_on_port(ser_port)
    kill_proc_on_port(mon_port)
    time.sleep(0.5)
    args = [
        qemu_exe, "-machine", "q35", "-cpu", "qemu64,+rdrand",
        "-device", "piix3-ide,id=ide",
        "-drive", f"file={kernel_img},format=raw,if=none,id=bootd,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        # WHY the snapshot: the run launches sixteen applications against the
        # shared master data disk, and an application that writes during the run
        # used to leave its marks on the image every device starts from.
        "-drive", f"file={data_disk},format=raw,if=none,id=datad,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
        "-m", "1024M", "-display", "none",
        "-chardev", f"socket,id=ser0,host=127.0.0.1,port={ser_port},server=on,wait=off",
        "-serial", "chardev:ser0",
        "-chardev", f"socket,id=mon0,host=127.0.0.1,port={mon_port},server=on,wait=off",
        "-mon", "chardev=mon0,mode=readline", "-no-reboot",
    ]
    print(f"[VERIFY] qemu: {qemu_exe}")
    print(f"[VERIFY] kernel image: {kernel_img}")
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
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
                out = proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else ""
                raise AssertionError(f"QEMU exited with {proc.returncode}: {out[:800]}")
            time.sleep(0.5)
    assert connected, "the guest's serial socket never opened"
    serial_sock.settimeout(0.5)
    reader = SerialReader(serial_sock)
    monitor_sock = None
    try:
        monitor_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        monitor_sock.settimeout(5.0)
        monitor_sock.connect(("127.0.0.1", mon_port))
        monitor_sock.settimeout(0.5)
    except OSError:
        monitor_sock = None

    results = []
    try:
        assert reader.wait_for(LOCK, timeout=240.0,
                               print_keywords=keywords(["LAUNCHER", "BOOT"])), "no lock screen"
        print("[VERIFY] Lock screen presented.")
        time.sleep(2.0)
        reader.send(b"SWIPE 360 1200 360 300 5\n")
        assert reader.wait_for(HOME, timeout=180.0), "no home screen"
        print("[VERIFY] Unlocked to the home surface.")
        time.sleep(3.0)

        home_ppm = os.path.join(out_dir, "home.ppm").replace("\\", "/")
        send_monitor_cmd(monitor_sock, f"screendump {home_ppm}")
        time.sleep(2.0)
        baseline = read_ppm(home_ppm)
        if baseline is None:
            raise AssertionError("the home-surface screendump could not be read; "
                                 "no pixel comparison is possible")
        print(f"[VERIFY] baseline home frame: {len(baseline)} bytes")

        for app_id, marker in APPS:
            if only and app_id != only:
                continue
            logs_at = len(reader.captured_logs)
            print(f"[VERIFY] launching {app_id} ...")
            reader.send(f"APP_LAUNCH {app_id}\n".encode())
            launched = reader.wait_for(f"id={app_id} ", timeout=180.0,
                                       print_keywords=["APP", "PROCESS", "RAPP"])
            if not launched:
                results.append((app_id, "not-launched", 0.0,
                                newest_refusal(reader.captured_logs, logs_at) or ""))
                continue
            # WHY this drains instead of sleeps: the guest blocks when the serial buffer
            # between the two ends fills, and it only empties when this side reads.
            # A wait that does not read therefore wedges a guest that is busy
            # writing -- which is what happened to the eleventh application of a
            # full run, and to every one after it, while each application on its
            # own passed. `SerialReader::drain_for` is the reader that keeps the
            # buffer moving; a bare sleep is not.
            reader.drain_for(12.0)
            presented = reader.wait_for(marker, timeout=90.0,
                                        print_keywords=keywords([app_id.upper(), "APP"]))

            frame_ppm = os.path.join(out_dir, f"{app_id}.ppm").replace("\\", "/")
            send_monitor_cmd(monitor_sock, f"screendump {frame_ppm}")
            time.sleep(2.0)
            frame = read_ppm(frame_ppm)
            fraction, sampled = differing_fraction(baseline, frame)
            ppm_to_png(frame_ppm, os.path.join(out_dir, f"{app_id}.png"))

            if presented and fraction is not None and fraction > 0.01:
                verdict = "presented"
            elif presented:
                verdict = "presented-not-drawn"
            else:
                verdict = "absent"
            note = newest_refusal(reader.captured_logs, logs_at) or ""
            # WHY this is written per application and not once at the end: the
            # keyword filter and `drain_for` both swallow lines without printing
            # them, so an application that said nothing leaves the interesting
            # line in `captured_logs` and nowhere else. A dump that only exists
            # after a run that hung on the same application is a dump nobody
            # reads.
            with open(os.path.join(out_dir, f"{app_id}.serial.txt"), "w",
                      encoding="utf-8", errors="replace") as handle:
                handle.write("\n".join(reader.captured_logs[logs_at:]))
            results.append((app_id, verdict, fraction or 0.0, note))

            # The way back is the platform's own home gesture, not the
            # application's: the point is that every application returns the
            # desktop to the person, and an application that only answers its
            # own back control has trapped them.
            reader.send(b"NAV HOME\n")
            back = reader.wait_for(HOME, timeout=90.0)
            if not back:
                print(f"[VERIFY]   {app_id} did not return to the home surface")
                reader.send(b"NAV HOME\n")
                reader.wait_for(HOME, timeout=90.0)
            time.sleep(3.0)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        if monitor_sock:
            monitor_sock.close()
        serial_sock.close()

    print()
    # WHY the whole stream is written out and not only the filtered lines: the
    # keyword filter answers "what did this application say", and the line that
    # explains an application that said nothing is usually the platform's --
    # `[SURFACE_CREATE REFUSED]` names neither the application nor "APP", so a
    # filtered run cannot see the refusal that stopped it.
    serial_path = os.path.join(out_dir, "serial.txt")
    with open(serial_path, "w", encoding="utf-8", errors="replace") as handle:
        for line in reader.captured_logs:
            handle.write(line + "\n")
    print(f"[VERIFY] full guest serial log: {serial_path} ({len(reader.captured_logs)} lines)")

    print("[VERIFY] application surface acceptance")
    print(f"[VERIFY] {'application':<16} {'outcome':<22} {'pixels changed':<16} note")
    for app_id, verdict, fraction, note in results:
        print(f"[VERIFY] {app_id:<16} {verdict:<22} {fraction * 100:>6.2f}%        {note}")
    print(f"[VERIFY] dumps: {out_dir}")

    failures = [app_id for app_id, verdict, _, _ in results if verdict != "presented"]
    if failures:
        print(f"[VERIFY] FAILED: {', '.join(failures)} put no surface on the screen")
        return 1
    print(f"[VERIFY] all {len(results)} applications presented a surface")
    return 0


if __name__ == "__main__":
    sys.exit(main())