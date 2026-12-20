#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Plays an AVI with embedded PCM audio on the QEMU guest and records what the
player did with the audio.

WHY this exists: the media matrix says the player decodes the uncompressed PCM
stream inside an AVI and writes it to the audio device. The unit suite proves
the demux and the conversion; it cannot prove that the *guest* runs that path,
that the player reaches it on a real file, and that the device accepts the
bytes. A claim about a device that only a host test ever exercised is a claim
about the source, not about the platform.

WHAT IT MEASURES, in order:
  1. the fixture was delivered to the guest's own storage (`WRITE_OK`)
  2. the player opened it and reported the PCM audio it found
  3. playback started and the player either wrote the audio to the device or
     said that the device refused it

WHAT IT DOES NOT MEASURE: what the audio sounded like. The guest has no
microphone and no speaker in this run, and a sample buffer that was accepted
by the driver is not evidence that a person heard anything. The last step
therefore distinguishes "written to the audio device" from "the audio device
refused the write", and both outcomes are reported as they are.

THE ENVIRONMENT IS PART OF THE RESULT: the AC'97 card is attached only when
the host has an audio backend QEMU can use, exactly as the Device Studio
decides it. A host without a backend boots a guest with no audio device, and
the player then reports the refusal -- which is the honest answer for that
guest, and the reason this script reports the device state instead of
asserting one outcome.

The guest's data disk is opened as a snapshot, so the uploaded file lands in
this run's copy of the image and not in the image every other run starts from.
"""

import os
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
from test_interactive_lifecycle import (  # noqa: E402
    SerialReader,
    find_qemu,
    kill_proc_on_port,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The image the run boots.
#
# WHY it is the development image and not the production one: the guest's
# studio file channel -- the verb that puts the fixture into the guest's own
# storage -- is compiled out unless the kernel carries the `debug-control-plane`
# feature. A production image therefore cannot be told to take a file, and the
# run would fail on the upload with the guest saying nothing at all.
#
# WHY it is built here rather than reused: an image left over from an earlier
# commit is an image whose player is not the player this tree contains, and the
# run would report a result for bytes that are not the ones under test.
DEV_IMAGE = os.path.join(
    ROOT, "target", "verify", "e2e_acceptance", "inter-os-bios-tls-dev.img")

# The fixture the media matrix names: an AVI with one mono, 8-bit, 2000 Hz PCM
# stream beside ten MJPEG frames.
FIXTURE = os.path.join(
    ROOT, "apps", "video_player", "tests", "fixtures", "mjpeg_5fps_audio.avi")
GUEST_PATH = "/storage/videos/audio_tone.avi"
APP_ID = "org.interos.video_player"

HOME = "Home surface rendered."
LOCK = "Lock surface rendered."
LAUNCH_ACK = f"id={APP_ID} "
DECODED = "[VIDEO PLAYER] AVI has PCM audio stream; software audio decode active."
WRITTEN = "[VIDEO PLAYER] AVI PCM audio written to the audio device."
REFUSED = ("[VIDEO PLAYER] AVI PCM audio was decoded, but the audio device "
           "refused the write.")
# The refusal the player prints for an audio format it cannot decode. It must
# NOT appear: this fixture carries PCM, and a guest that prints it is a guest
# that did not read the audio stream the file actually has.
UNSUPPORTED = ("[VIDEO PLAYER] AVI has an audio stream; audio playback is "
               "unavailable and is not claimed.")

# WHY these coordinates: the player's portrait transport row puts the play
# control at the centre of its disc, `PLAY_CX = 360` and
# `TRANSPORT_CY = 740` in `apps/video_player/src/main.rs`. The tap is a guest
# input event at the screen's own coordinates.
PLAY_TAP = (360, 740)

# WHY the hex chunk is 192 bytes: the guest's studio file channel accepts at
# most 512 hex characters, and a chunk is two characters per byte.
CHUNK_BYTES = 192

SERIAL_PORT = 5591
MONITOR_PORT = 5592


def qemu_audio_args(exe):
    """The AC'97 device arguments for this host, or [] when it has no backend.

    WHY the probe is the Studio's own: the Device Studio attaches the card
    only when QEMU lists a usable backend, so a guest booted by this script
    should carry the same device the Studio's guest carries. The rule is
    imported rather than copied so the two cannot disagree.
    """
    emulator_dir = os.path.join(ROOT, "emulator")
    if emulator_dir not in sys.path:
        sys.path.insert(0, emulator_dir)
    try:
        from server import qemu_x86_audio_args  # noqa: E402
    except Exception as error:  # pragma: no cover - a host without the Studio
        print(f"[VERIFY] the Studio's audio probe could not be imported ({error}); "
              "booting without an audio device")
        return []
    return qemu_x86_audio_args(exe)


def upload(reader, path, data):
    """Writes `data` into the guest's storage over the studio file channel."""
    reader.send(f"STUDIO_FS_BEGIN {path} {len(data)}\n".encode())
    if not reader.wait_for(f"WRITE_READY path={path}", timeout=20.0):
        return False, "the guest did not open the write"
    for offset in range(0, len(data), CHUNK_BYTES):
        chunk = data[offset:offset + CHUNK_BYTES]
        reader.send(f"STUDIO_FS_CHUNK {offset} {chunk.hex()}\n".encode())
        if not reader.wait_for(f"CHUNK_OK offset={offset}", timeout=20.0):
            return False, f"the guest refused the chunk at {offset}"
    reader.send(b"STUDIO_FS_COMMIT\n")
    if not reader.wait_for("WRITE_OK", timeout=30.0):
        return False, "the guest did not commit the file"
    return True, ""


def studio_fs_list(reader, path, timeout=25.0):
    """Asks the guest's own studio channel what its filesystem holds at `path`.

    WHY this probe exists: the player reports an empty playlist, and the only
    place the failure can be is between the commit and the application's own
    listing. The studio channel reads the kernel's directory table directly,
    so a file it names while the playlist is empty puts the fault in the
    application's path, and a file it does not name puts the fault in the
    commit itself. Neither reading is a guess, and neither is claimed until
    the guest has answered.
    """
    reader.send(f"STUDIO_FS_LIST {path}\n".encode())
    listed = reader.wait_for("LIST_OK", timeout=timeout)
    reader.drain_for(2.0)
    entries = []
    failed = False
    for line in reader.captured_logs[reader.cmd_log_idx:]:
        if "[STUDIO_FS_ENTRY]" in line:
            entries.append(line.split("[STUDIO_FS_ENTRY] path=", 1)[-1])
        elif "[STUDIO_FS] ERROR" in line:
            failed = True
    return listed and not failed, entries


def ensure_image():
    """Builds the development image the run will boot.

    WHY the image is rebuilt: the guest prints a build banner, and an image
    left over from an earlier commit would answer for a player that is not the
    one in this tree. Building first is the cheaper way to fail.

    WHY `INTEROS_AVI_KEEP_IMAGE` exists: a run that only wants to re-drive a
    guest that is already up can ask for the image to be left alone.
    """
    if os.environ.get("INTEROS_AVI_KEEP_IMAGE", "") not in ("", "0"):
        if os.path.exists(DEV_IMAGE):
            print("[VERIFY] keeping the development image that is already there")
            return
    env = dict(os.environ)
    env["INTEROS_DEBUG_CONTROL_PLANE"] = "1"
    print("[VERIFY] building the development image (the studio file channel is "
          "compiled out of production images)")
    subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "interos.py"), "build", "acceptance_dev"],
        cwd=ROOT, env=env, check=True, timeout=3600,
    )


def main():
    out_dir = os.path.abspath("target/verify_avi_audio")
    os.makedirs(out_dir, exist_ok=True)

    with open(FIXTURE, "rb") as handle:
        payload = handle.read()
    print(f"[VERIFY] fixture: {FIXTURE} ({len(payload)} bytes)")

    ensure_image()

    qemu_exe = find_qemu("qemu-system-x86_64.exe")
    kernel_img = os.path.abspath(DEV_IMAGE)
    if not os.path.exists(kernel_img):
        raise AssertionError(f"no boot image at {kernel_img}")
    data_disk = os.path.abspath(os.path.join("target", "inter-os-data-master.img"))
    if not os.path.exists(data_disk):
        with open(data_disk, "wb") as handle:
            handle.truncate(512 * 1024 * 1024)

    kill_proc_on_port(SERIAL_PORT)
    kill_proc_on_port(MONITOR_PORT)
    time.sleep(0.5)

    audio_args = qemu_audio_args(qemu_exe)
    print(f"[VERIFY] audio device: {'AC97 attached' if audio_args else 'none on this host'}")

    args = [
        qemu_exe, "-machine", "q35", "-cpu", "qemu64,+rdrand",
        "-device", "piix3-ide,id=ide",
        "-drive", f"file={kernel_img},format=raw,if=none,id=bootd,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        # WHY the snapshot: this run writes the fixture into the guest's
        # storage, and a file left in the shared data image would be a file
        # every later run inherits without knowing why it is there.
        "-drive", f"file={data_disk},format=raw,if=none,id=datad,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
        "-m", "1024M", "-display", "none",
        "-chardev", f"socket,id=ser0,host=127.0.0.1,port={SERIAL_PORT},server=on,wait=off",
        "-serial", "chardev:ser0",
        "-chardev", f"socket,id=mon0,host=127.0.0.1,port={MONITOR_PORT},server=on,wait=off",
        "-mon", "chardev=mon0,mode=readline", "-no-reboot",
    ] + audio_args

    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    serial_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    serial_sock.settimeout(5.0)
    connected = False
    for _ in range(40):
        try:
            serial_sock.connect(("127.0.0.1", SERIAL_PORT))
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

    decoded = False
    written = False
    refused = False
    unsupported = False
    delivered = False
    note = ""
    try:
        assert reader.wait_for(LOCK, timeout=240.0,
                               print_keywords=["LAUNCHER", "BOOT"]), "no lock screen"
        print("[VERIFY] Lock screen presented.")
        time.sleep(2.0)
        reader.send(b"SWIPE 360 1200 360 300 5\n")
        assert reader.wait_for(HOME, timeout=180.0), "no home screen"
        print("[VERIFY] Unlocked to the home surface.")
        time.sleep(3.0)

        delivered, note = upload(reader, GUEST_PATH, payload)
        if not delivered:
            raise AssertionError(f"the fixture did not reach the guest: {note}")
        print(f"[VERIFY] fixture delivered to {GUEST_PATH}.")

        # The guest is asked what its own filesystem holds before the player is
        # started, so the run can say which of the two the failure is in.
        listed, entries = studio_fs_list(reader, "/storage/videos/")
        print(f"[VERIFY] the guest's own listing of /storage/videos: {entries}")
        if not listed:
            print("[VERIFY] the guest could not list /storage/videos at all.")
        if not any(entry.startswith("audio_tone.avi|") for entry in entries):
            print("[VERIFY] the fixture is NOT in the guest's directory listing.")

        reader.send(f"APP_LAUNCH {APP_ID}\n".encode())
        launched = reader.wait_for(LAUNCH_ACK, timeout=180.0,
                                   print_keywords=["APP", "PROCESS", "RAPP"])
        assert launched, f"the guest did not launch {APP_ID}"
        print(f"[VERIFY] {APP_ID} launched.")

        decoded = reader.wait_for(DECODED, timeout=120.0,
                                  print_keywords=["VIDEO PLAYER", "AVI"])
        reader.drain_for(6.0)
        unsupported = any(UNSUPPORTED in line for line in reader.captured_logs)
        print(f"[VERIFY] PCM audio reported by the player: {decoded}")
        if unsupported:
            print("[VERIFY] the player refused the audio stream it was given.")

        if decoded:
            # The play control is the disc in the player's transport row.
            reader.send(f"TAP {PLAY_TAP[0]} {PLAY_TAP[1]}\n".encode())
            written = reader.wait_for(WRITTEN, timeout=120.0,
                                      print_keywords=["VIDEO PLAYER", "AUDIO"])
            reader.drain_for(6.0)
            refused = any(REFUSED in line for line in reader.captured_logs)
            if not written and not refused:
                note = "playback started but the player said nothing about the audio"
            print(f"[VERIFY] audio written to the device: {written}")
            if refused:
                print("[VERIFY] the audio device refused the write (no audio device on this host).")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        serial_sock.close()

    serial_path = os.path.join(out_dir, "serial.txt")
    with open(serial_path, "w", encoding="utf-8", errors="replace") as handle:
        for line in reader.captured_logs:
            handle.write(line + "\n")
    print(f"[VERIFY] full guest serial log: {serial_path} ({len(reader.captured_logs)} lines)")

    print()
    print("[VERIFY] AVI embedded-audio acceptance")
    print(f"[VERIFY] delivered to the guest : {delivered}")
    print(f"[VERIFY] PCM audio decoded      : {decoded}")
    print(f"[VERIFY] audio written to device: {written}")
    print(f"[VERIFY] device refused the write: {refused}")
    print(f"[VERIFY] unsupported-audio notice: {unsupported}")
    if note:
        print(f"[VERIFY] note: {note}")

    if not delivered:
        print("[VERIFY] FAILED: the fixture never reached the guest")
        return 1
    if not decoded:
        print("[VERIFY] FAILED: the player did not report the file's PCM audio")
        return 1
    if unsupported:
        print("[VERIFY] FAILED: the player refused the PCM audio it was given")
        return 1
    if not written and not refused:
        print("[VERIFY] FAILED: playback said nothing about the audio")
        return 1
    print("[VERIFY] the guest decoded the AVI's PCM audio and the player reported "
          "what the device did with it")
    return 0


if __name__ == "__main__":
    sys.exit(main())
