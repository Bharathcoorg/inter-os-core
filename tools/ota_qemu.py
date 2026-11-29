#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""The QEMU boot path for an A/B OTA device.

WHAT THIS MODULE IS: the part of the device that turns the durable A/B state
into a running guest. It asks the repository's own OTA subsystem which slot may
be booted, reads that slot's bytes back from the real disk and verifies them
against the digest the media names, and boots QEMU with exactly those bytes.

WHERE THE SELECTION HAPPENS, stated plainly: the selection is made by the boot
path, using `crates/interos-ota`'s durable store and its boot policy. The x86
BIOS image is produced by the `bootloader` crate, which owns the MBR stage and
does not read an A/B region, so the slot choice happens here rather than inside
the guest kernel. The guest that runs is the real image that was selected, and
the bytes it was given were verified against the digest on the media.

WHAT IS PROVEN HERE, and what is not: the slot state is durable on a real
virtual disk, an interrupted update leaves the previous generation selected, a
failed trial boot rolls back to the previous slot, and the image that boots is
the image the metadata names. The running guest reads the same media itself
and reports what it holds (see `kernel/src/ota.rs`). What is NOT proven here
is a guest kernel that *chooses* the slot: that decision happens before the
kernel exists, and the guest's own console line says so on every boot.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "target" / "debug" / "ota-qemu-tool.exe"
if not TOOL.exists():
    TOOL = ROOT / "target" / "debug" / "ota-qemu-tool"

BOOT_MARKER = "[BOOT] Serial COM1 online"
LAUNCHER_MARKER = "[LAUNCHER] Step 5"


class OtaError(RuntimeError):
    """An OTA operation failed."""


@dataclass
class SlotSelection:
    """What the durable state says the device must boot."""

    slot: str
    version: int
    status: str
    digest: str
    image_path: Path
    image_len: int
    state: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "slot": self.slot,
            "version": self.version,
            "status": self.status,
            "digest": self.digest,
            "image_path": str(self.image_path),
            "image_len": self.image_len,
            "state": self.state,
        }


def find_qemu(binary: str = "qemu-system-x86_64.exe") -> str:
    """The QEMU binary this host runs, or an honest failure."""
    env = os.environ.get("QEMU_PATH")
    if env and os.path.exists(os.path.join(env, binary)):
        return os.path.join(env, binary)
    found = shutil.which(binary)
    if found:
        return found
    for candidate in (
        os.path.expanduser(f"~/qemu/{binary}"),
        rf"C:\Program Files\qemu\{binary}",
        rf"C:\qemu\{binary}",
    ):
        if os.path.exists(candidate):
            return candidate
    raise OtaError(f"QEMU binary {binary!r} was not found on this host")


def _free_port() -> int:
    """A TCP port nothing is listening on."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _connect_serial(port: int, attempts: int = 60) -> socket.socket | None:
    """Connects to the guest's COM1 chardev, waiting for QEMU to open it."""
    for _ in range(attempts):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.connect(("127.0.0.1", port))
            return sock
        except (ConnectionRefusedError, OSError):
            time.sleep(0.25)
    return None


def _drain_console(sock: socket.socket, lines: list) -> None:
    """Reads the guest's console into the line list until the socket closes."""
    buffer = b""
    while True:
        try:
            chunk = sock.recv(4096)
        except OSError:
            return
        if not chunk:
            return
        buffer += chunk
        while b"\n" in buffer:
            raw, _, buffer = buffer.partition(b"\n")
            lines.append(raw.rstrip(b"\r").decode("utf-8", errors="replace"))


def run_tool(*args: str, expect_success: bool = True) -> subprocess.CompletedProcess:
    """Runs the OTA tool and returns its result."""
    if not TOOL.exists():
        raise OtaError(
            f"the OTA tool is not built at {TOOL}; run `cargo build -p ota-qemu-tool`")
    result = subprocess.run(
        [str(TOOL), *args],
        capture_output=True,
        text=True,
        timeout=600,
    )
    if expect_success and result.returncode != 0:
        raise OtaError(
            f"ota-qemu-tool {' '.join(args)} failed ({result.returncode}): "
            f"{result.stderr.strip() or result.stdout.strip()}")
    return result


def parse_tool_output(text: str) -> dict:
    """The tool's `key=value` lines as a dictionary."""
    values: dict = {}
    for line in text.splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    return values


# The platform's OTA geometry.
#
# WHY THESE NUMBERS ARE RESTATED HERE: this helper cannot import the Rust
# crate, and a second literal in a second language is a second chance to
# disagree about where a slot lives. `tests/test_ota_durable_ab.py` pins these
# two values to `interos_ota::store::X86_PHONE_OTA_BASE_LBA` and
# `X86_PHONE_OTA_SLOT_SECTORS`, which are the numbers the host tool and the
# kernel read.
OTA_BASE_LBA = 2048
OTA_SLOT_SECTORS = 32 * 1024


def select_boot_slot(disk: Path, extract_to: Path, base_lba: int = OTA_BASE_LBA,
                     slot_sectors: int = OTA_SLOT_SECTORS,
                     publisher_key: str | None = None) -> SlotSelection:
    """The slot the device must boot, with its verified bytes on disk."""
    args = [
        "select", "--disk", str(disk), str(extract_to),
        "--base", str(base_lba), "--slot-sectors", str(slot_sectors),
    ]
    if publisher_key is not None:
        args.extend(["--publisher-key", publisher_key])
    result = run_tool(*args)
    values = parse_tool_output(result.stdout)
    if "boot_slot" not in values:
        raise OtaError(f"the OTA tool did not name a boot slot: {result.stdout!r}")
    selection = SlotSelection(
        slot=values["boot_slot"],
        version=int(values.get("version", "0")),
        status=values.get("status", "unknown"),
        digest=values.get("digest", ""),
        image_path=Path(values.get("extracted", str(extract_to))),
        image_len=int(values.get("extracted_len", "0")),
    )
    for key in ("generation", "active_slot"):
        if key in values:
            selection.state[key] = values[key]
    for slot in ("slot_A", "slot_B"):
        if slot in values:
            selection.state[slot] = values[slot]
    return selection


def stage_image(disk: Path, image: Path, version: int, seed_hex: str,
                base_lba: int = OTA_BASE_LBA,
                slot_sectors: int = OTA_SLOT_SECTORS) -> dict:
    """Stages a signed update package into the device's update media.

    WHY A SIGNATURE IS REQUIRED: the slot holds a package whose manifest names
    the publisher that signed it. An image on the update media with nothing
    that says who published it is an image anyone may have written, so the
    tool refuses to stage one.
    """
    result = run_tool(
        "stage", "--disk", str(disk), str(image), str(version),
        "--sign-seed", seed_hex,
        "--base", str(base_lba), "--slot-sectors", str(slot_sectors))
    return parse_tool_output(result.stdout)


@dataclass
class BootEvidence:
    """What the booted guest actually did."""

    serial_log: str
    booted: bool
    launcher: bool
    probe_answer: str
    qemu_log: str = ""
    trust_answer: str = ""

    def as_dict(self) -> dict:
        return {
            "booted": self.booted,
            "launcher": self.launcher,
            "probe_answer": self.probe_answer,
            "trust_answer": self.trust_answer,
            "serial_tail": self.serial_log[-2000:],
        }


def boot_slot_image(image_path: Path, data_disk: Path | None = None,
                    ota_disk: Path | None = None, timeout: float = 240.0,
                    probe: str = "REBOOT", data_writable: bool = False,
                    trust_update_key: str | None = None) -> BootEvidence:
    """Boots `image_path` in QEMU and asks the guest one question.

    WHY THE PROBE: the two images this path ships differ in a way the guest
    itself reports. The production image compiles the console power verbs out
    and refuses them by name; the development image carries them and answers.
    So the answer to one line on the console says which image is really
    running, read from the guest and not from the host's bookkeeping.

    WHY `data_writable`: the device's owner installs an update publisher key
    over the console, and that record is journalled on the device's own data
    disk. The provisioning boot is the one boot that may write it; every other
    boot reads the disk as a snapshot, so a verification run cannot change the
    bytes on the medium.
    """
    qemu = find_qemu()
    # WHY A SOCKET CHANDEV AND NOT STDIO: the console the probe uses has to be
    # the same console the rest of the repository drives. Every other suite
    # and the Device Studio talk to COM1 over a TCP chardev, and a stdio
    # chardev loses the bytes of a command line written in one go -- the
    # guest then answers a garbled line and the probe cannot tell which image
    # it is talking to.
    serial_port = _free_port()
    cmd = [
        qemu,
        "-machine", "q35",
        "-cpu", "qemu64,+rdrand",
        "-m", "1024M",
        "-device", "piix3-ide,id=ide",
        # WHY THE SNAPSHOT ON THE BOOT IMAGE: the bytes that boot are the bytes
        # that were read back from the A/B slot and verified against the digest
        # the media names. A guest that wrote to them would make the second
        # boot of the same slot a boot of something else, so the run reads them
        # and never writes them.
        "-drive", f"format=raw,file={image_path},if=none,id=bootd,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        # The guest's display is the phone's scanout, not QEMU's text console:
        # the same wiring the acceptance battery uses.
        "-vga", "none",
        "-device", "VGA,edid=on,xres=720,yres=1440,vgamem_mb=32",
        "-display", "none",
        # WHY NO REBOOT: the probe asks the guest to reboot. QEMU must not turn
        # that into another boot of the same image -- the run is about what the
        # device boots once, and a silent restart would blur that.
        "-no-reboot",
        "-chardev", f"socket,id=ser0,host=127.0.0.1,port={serial_port},server=on,wait=off",
        "-serial", "chardev:ser0",
    ]
    if data_disk is not None and Path(data_disk).exists():
        # The device's own data disk is attached as a snapshot: the guest may
        # read it, and the copy on disk is not touched by a verification run.
        # The one exception is the provisioning boot, which writes the owner's
        # update publisher key into the journal on that disk.
        drive = f"format=raw,file={data_disk},if=none,id=datad"
        if not data_writable:
            drive += ",snapshot=on"
        cmd.extend([
            "-drive", drive,
            "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
        ])
    if ota_disk is not None and Path(ota_disk).exists():
        # The disk that holds the A/B state sits on the secondary channel, the
        # only place a third disk fits on this transport: the primary channel
        # already holds the boot image (unit 0) and the data disk (unit 1), and
        # the guest's ATA driver is a legacy PIO driver on the primary channel
        # ports. It is attached as a snapshot for the same reason as the data
        # disk: the authoritative bytes are the ones the tool wrote and
        # verified, and a guest write must not change them.
        cmd.extend([
            "-drive", f"format=raw,file={ota_disk},if=none,id=otad,snapshot=on",
            "-device", "ide-hd,bus=ide.1,unit=0,drive=otad",
        ])

    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    lines: list[str] = []

    serial_sock = _connect_serial(serial_port)
    if serial_sock is None:
        proc.terminate()
        raise OtaError(f"the guest's console on port {serial_port} never answered")

    def reader():
        assert proc.stdout is not None
        for line in proc.stdout:
            lines.append(line.rstrip("\n"))

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()

    console = threading.Thread(target=_drain_console, args=(serial_sock, lines), daemon=True)
    console.start()

    deadline = time.time() + timeout
    booted = False
    launcher = False
    answer = ""
    probe_sent = False
    probe_deadline = 0.0
    trust_answer = ""

    def find_answer() -> str:
        for line in lines:
            if "err=REFUSED" in line or "System reboot requested" in line:
                return line.strip()
        return ""

    def find_trust_answer() -> str:
        for line in lines:
            if "[OTA_HOST] TRUSTED" in line or "[OTA_HOST] TRUST_FAILED" in line:
                return line.strip()
        return ""

    try:
        while time.time() < deadline:
            text = "\n".join(lines)
            if not booted and BOOT_MARKER in text:
                booted = True
            if not launcher and LAUNCHER_MARKER in text:
                launcher = True
            # The owner installs the update publisher key first: the device
            # decides whether an update package is acceptable, and that
            # decision is against a root the owner installed.
            if launcher and trust_update_key is not None and not trust_answer:
                try:
                    serial_sock.sendall(f"OTA_TRUST {trust_update_key}\n".encode())
                except Exception:
                    pass
                trust_deadline = time.time() + 20.0
                while time.time() < trust_deadline and not trust_answer:
                    trust_answer = find_trust_answer()
                    if trust_answer:
                        break
                    time.sleep(0.25)
                continue
            if launcher and not probe_sent:
                # The guest is up: ask it the one question that says which
                # image is running.
                try:
                    serial_sock.sendall((probe + "\n").encode())
                except Exception:
                    pass
                probe_sent = True
                probe_deadline = time.time() + 20.0
            if probe_sent and not answer:
                answer = find_answer()
                if answer:
                    break
                if time.time() > probe_deadline:
                    break
            if launcher and probe_sent and answer:
                break
            # A guest that reboots (the development image answers the probe by
            # rebooting) ends the QEMU process. There is nothing left to wait
            # for, and the answer may already be in the lines the reader
            # thread collected.
            if proc.poll() is not None:
                break
            time.sleep(0.5)
    finally:
        try:
            serial_sock.sendall(b"SHUTDOWN\n")
        except Exception:
            pass
        time.sleep(1.0)
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        thread.join(timeout=5)
        console.join(timeout=5)
        try:
            serial_sock.close()
        except Exception:
            pass

    if not answer:
        # The guest's last words may have arrived with the process closing.
        answer = find_answer()
    if not booted:
        booted = BOOT_MARKER in "\n".join(lines)
    if not launcher:
        launcher = LAUNCHER_MARKER in "\n".join(lines)

    return BootEvidence(
        serial_log="\n".join(lines),
        booted=booted,
        launcher=launcher,
        probe_answer=answer,
        trust_answer=trust_answer,
    )


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: ota_qemu.py select <disk> <extract-to> | boot <image>", file=sys.stderr)
        return 2
    command = sys.argv[1]
    if command == "select":
        selection = select_boot_slot(Path(sys.argv[2]), Path(sys.argv[3]))
        print(f"slot={selection.slot} version={selection.version} "
              f"status={selection.status} digest={selection.digest}")
        return 0
    if command == "boot":
        evidence = boot_slot_image(Path(sys.argv[2]))
        print(evidence.as_dict())
        return 0 if evidence.launcher else 1
    print(f"unknown command: {command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
