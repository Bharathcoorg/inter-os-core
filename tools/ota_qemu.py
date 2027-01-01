#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Host-side reference and media-writer helper for QEMU A/B OTA journeys.

WHAT THIS MODULE IS:
  * A **media writer**: stages signed update packages onto a raw virtual OTA
    disk (`stage_image`, optionally with `--crash-after-writes` to simulate
    power loss mid-write) and creates raw virtual disks for OTA and user data.
  * A **host reference**: inspects the durable A/B metadata on the virtual OTA
    disk (`read_reference_state` via `ota-qemu-tool status`) so test assertions
    can compare the guest's reported decisions against the on-disk state.
  * A **QEMU launcher**: boots the guest image with the OTA disk (`ide.1,0`)
    and data disk (`ide.0,1`) attached writable so the **guest** performs slot
    selection, verification, attempt accounting, trial confirmation, and
    automatic rollback.

WHAT THIS MODULE NEVER DOES:
  * It NEVER decides which slot boots.
  * It NEVER extracts a slot image to override the boot medium.
  * It NEVER mutates trial/confirmation/rollback state on behalf of a running
    or rebooting guest.

WHAT THE UNDERLYING TOOL REQUIRES (increment O2):
  * `ota-qemu-tool package` requires an explicit publisher anchor: either
    `--publisher-key <hex>` (the publisher the package is attributed to,
    cross-checked against `--sign-seed`) or `--developer-anchor` (the
    explicit opt-in for a developer/test-signed package). No anchor, no
    package. The anchor is an attribution, not a trust grant — the device
    decides trust, and only a key the owner installed in the device's update
    trust registry can admit a package.
  * `ota-qemu-tool status` reports `record_auth=<sealed|unsealed|none>`: the
    publication format of the committed metadata record. The host holds no
    device key and verifies no seal — `sealed` means the media says so.
  * The tool's write paths (`stage`, `select`, `boot-ok`, `boot-fail`) refuse
    on media the device has sealed (version-2 records): the tool writes
    unsealed version-1 records, and a tool write there would replace the
    device's authenticated history with records the device refuses.
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "target" / "debug" / ("ota-qemu-tool.exe" if sys.platform == "win32" else "ota-qemu-tool")
if not TOOL.exists():
    alt_tool = ROOT / "target" / "debug" / "ota-qemu-tool"
    if alt_tool.exists():
        TOOL = alt_tool

BOOT_MARKER = "[BOOT] Serial COM1 online"
LAUNCHER_MARKER = "[LAUNCHER] Step 5"

# The platform's OTA geometry.
#
# WHY THESE NUMBERS ARE RESTATED HERE: this helper cannot import the Rust
# crate, and `tests/test_ota_durable_ab.py` pins these two values to
# `interos_ota::store::X86_PHONE_OTA_BASE_LBA` and `X86_PHONE_OTA_SLOT_SECTORS`.
OTA_BASE_LBA = 2048
OTA_SLOT_SECTORS = 48 * 1024

# The wire identifiers of the qemu-virt AArch64 board and architecture
# (`crates/interos-ota/src/package.rs`: `BOARD_QEMU_VIRT_AARCH64 = 2`,
# `ARCH_AARCH64 = 2`; `crates/interos-ota/src/tests.rs` pins both values).
#
# WHY THE GEOMETRY IS *NOT* RESTATED HERE: `ota-qemu-tool` derives the region
# geometry from the board identifier (the crate's named `qemu_virt_ota_region`),
# so a caller that names the board never carries base/slot literals of its own.
# A second copy of the geometry in Python would be a second chance to stage a
# slot somewhere the kernel does not look.
QEMU_VIRT_AARCH64_BOARD = 2
QEMU_VIRT_AARCH64_ARCH = 2


class OtaError(RuntimeError):
    """An OTA host helper operation failed."""


@dataclass
class ReferenceSlotState:
    """Host reference view of one A/B slot from `ota-qemu-tool status`."""

    slot: str
    version: int
    status: str
    boot_tries_left: int
    content_len: int
    digest: str


@dataclass
class ReferenceOtaState:
    """Read-only host reference view of the durable A/B metadata on disk."""

    generation: int
    active_slot: str
    slot_a: ReferenceSlotState | None = None
    slot_b: ReferenceSlotState | None = None
    raw: dict[str, str] = field(default_factory=dict)

    def slot(self, name: str) -> ReferenceSlotState | None:
        return self.slot_a if name.upper() == "A" else self.slot_b


@dataclass
class GuestOtaObservation:
    """Guest-side OTA decisions parsed from the QEMU serial console."""

    selected_slot: str | None = None
    version: int | None = None
    digest: str | None = None
    status: str | None = None
    attempts_left: int | None = None
    confirmed: bool = False
    confirmed_slot: str | None = None
    rolled_back: bool = False
    rollback_from: str | None = None
    rollback_to: str | None = None
    rollback_reason: str | None = None
    running_image_matches: str | None = None
    refused_reasons: list[str] = field(default_factory=list)
    raw_lines: list[str] = field(default_factory=list)


@dataclass
class BootEvidence:
    """What the booted guest actually did in QEMU."""

    serial_log: str
    booted: bool
    launcher: bool
    ota: GuestOtaObservation = field(default_factory=GuestOtaObservation)
    probe_answer: str = ""
    trust_answer: str = ""
    qemu_log: str = ""

    def as_dict(self) -> dict:
        return {
            "booted": self.booted,
            "launcher": self.launcher,
            "selected_slot": self.ota.selected_slot,
            "version": self.ota.version,
            "digest": self.ota.digest,
            "status": self.ota.status,
            "confirmed": self.ota.confirmed,
            "rolled_back": self.ota.rolled_back,
            "refused_reasons": self.ota.refused_reasons,
            "probe_answer": self.probe_answer,
            "trust_answer": self.trust_answer,
            "serial_tail": self.serial_log[-2000:],
        }


def find_qemu(binary: str | None = None) -> str:
    """Finds the QEMU x86_64 executable on this host, or raises OtaError."""
    if binary is None:
        binary = "qemu-system-x86_64.exe" if sys.platform == "win32" else "qemu-system-x86_64"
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


_ACCEL_CACHE: dict[str, list[str]] = {}


def _qemu_accel_args(qemu: str) -> list[str]:
    """Selects the fastest working QEMU accelerator (`INTEROS_QEMU_ACCEL`, WHPX/KVM, or TCG)."""
    override = os.environ.get("INTEROS_QEMU_ACCEL", "").strip()
    if override:
        return ["-accel", override]
    if qemu in _ACCEL_CACHE:
        return list(_ACCEL_CACHE[qemu])

    try:
        help_res = subprocess.run(
            [qemu, "-accel", "help"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        supported = {
            line.strip().lower()
            for line in (help_res.stdout or "").splitlines()
            if line.strip()
        }
    except Exception:
        supported = set()

    chosen = ["-accel", "tcg"]
    if sys.platform == "win32" and "whpx" in supported:
        try:
            probe = subprocess.Popen(
                [qemu, "-machine", "q35", "-accel", "whpx,kernel-irqchip=off", "-display", "none", "-S"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(0.35)
            if probe.poll() is None:
                probe.terminate()
                try:
                    probe.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    probe.kill()
                chosen = ["-accel", "whpx,kernel-irqchip=off"]
        except Exception:
            pass
    elif sys.platform.startswith("linux") and "kvm" in supported and os.access("/dev/kvm", os.R_OK | os.W_OK):
        chosen = ["-accel", "kvm"]

    _ACCEL_CACHE[qemu] = chosen
    return list(chosen)


def _free_port() -> int:
    """Returns an ephemeral TCP port nothing is listening on."""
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


def _drain_console(sock: socket.socket, lines: list[str]) -> None:
    """Reads the guest's console into `lines` until the socket closes."""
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
    """Runs `ota-qemu-tool` and returns its CompletedProcess."""
    if not TOOL.exists():
        raise OtaError(
            f"the OTA tool is not built at {TOOL}; run `cargo build -p ota-qemu-tool`"
        )
    result = subprocess.run(
        [str(TOOL), *args],
        capture_output=True,
        text=True,
        timeout=600,
    )
    if expect_success and result.returncode != 0:
        raise OtaError(
            f"ota-qemu-tool {' '.join(args)} failed ({result.returncode}): "
            f"{result.stderr.strip() or result.stdout.strip()}"
        )
    return result


def parse_tool_output(text: str) -> dict[str, str]:
    """Parses `key=value` lines from `ota-qemu-tool` into a dictionary."""
    values: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    return values


def _parse_slot_line(slot_name: str, line: str) -> ReferenceSlotState | None:
    if not line:
        return None
    kv: dict[str, str] = {}
    for token in line.split():
        if "=" in token:
            k, _, v = token.partition("=")
            kv[k] = v
    return ReferenceSlotState(
        slot=slot_name,
        version=int(kv.get("version", "0")),
        status=kv.get("status", "unknown"),
        boot_tries_left=int(kv.get("boot_tries_left", "0")),
        content_len=int(kv.get("content_len", "0")),
        digest=kv.get("digest", ""),
    )


def _reference_state_from_output(result: subprocess.CompletedProcess) -> ReferenceOtaState:
    """Parses `ota-qemu-tool status` output into a reference state."""
    values = parse_tool_output(result.stdout)
    slot_a_line = ""
    slot_b_line = ""
    for line in result.stdout.splitlines():
        if line.startswith("slot_A "):
            slot_a_line = line[len("slot_A "):]
        elif line.startswith("slot_B "):
            slot_b_line = line[len("slot_B "):]
    return ReferenceOtaState(
        generation=int(values.get("generation", "0")),
        active_slot=values.get("active_slot", "?"),
        slot_a=_parse_slot_line("A", slot_a_line),
        slot_b=_parse_slot_line("B", slot_b_line),
        raw=values,
    )


def read_reference_state(
    disk: Path,
    base_lba: int = OTA_BASE_LBA,
    slot_sectors: int = OTA_SLOT_SECTORS,
    board: int | None = None,
    arch: int | None = None,
) -> ReferenceOtaState:
    """Host reference: reads durable A/B metadata without making any boot decision.

    WHEN BOTH `board` AND `arch` ARE GIVEN the tool derives the region geometry
    from them (the qemu-virt boards name their own geometry in the crate), and
    no `--base`/`--slot-sectors` is passed; otherwise the x86 geometry defaults
    are passed as before.
    """
    args = ["status", "--disk", str(disk)]
    if board is not None and arch is not None:
        args += ["--board", str(board), "--arch", str(arch)]
    else:
        args += ["--base", str(base_lba), "--slot-sectors", str(slot_sectors)]
    result = run_tool(*args)
    return _reference_state_from_output(result)


def publisher_key(seed_hex: str) -> str:
    """Returns the Ed25519 public key (hex) for a publisher seed."""
    result = run_tool("pubkey", "--sign-seed", seed_hex)
    values = parse_tool_output(result.stdout)
    key = values.get("publisher_key", "")
    if not key:
        raise OtaError(f"ota-qemu-tool pubkey did not emit publisher_key: {result.stdout!r}")
    return key


def stage_image(
    disk: Path,
    image: Path,
    version: int,
    seed_hex: str,
    base_lba: int = OTA_BASE_LBA,
    slot_sectors: int = OTA_SLOT_SECTORS,
    crash_after_writes: int | None = None,
    board: int | None = None,
    arch: int | None = None,
) -> subprocess.CompletedProcess:
    """Media writer: stages a signed update package into the inactive OTA slot.

    Never selects which slot boots; writes the signed package and updates
    durable A/B metadata on `disk` via `ota-qemu-tool stage`.

    WHEN BOTH `board` AND `arch` ARE GIVEN the tool derives the region geometry
    from them (the qemu-virt boards name their own geometry in the crate), and
    the x86 geometry defaults are deliberately NOT passed — passing them
    alongside the board would defeat the derivation and stage the package at
    the wrong sectors. Without a board, the x86 geometry defaults are passed as
    before.
    """
    args = [
        "stage",
        "--disk", str(disk),
        str(image),
        str(version),
        "--sign-seed", seed_hex,
    ]
    if crash_after_writes is not None:
        args.extend(["--crash-after-writes", str(crash_after_writes)])
    if board is not None and arch is not None:
        args.extend(["--board", str(board), "--arch", str(arch)])
    else:
        args.extend(["--base", str(base_lba), "--slot-sectors", str(slot_sectors)])
        if board is not None:
            args.extend(["--board", str(board)])
        if arch is not None:
            args.extend(["--arch", str(arch)])
    return run_tool(*args, expect_success=crash_after_writes is None)


def create_raw_disk(path: Path, size_mb: int = 64) -> Path:
    """Creates a zero-filled raw disk image of `size_mb` MiB."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as handle:
        handle.seek(size_mb * 1024 * 1024 - 1)
        handle.write(b"\0")
    return path


def parse_guest_ota_log(serial_log: str) -> GuestOtaObservation:
    """Extracts guest-owned OTA selection, attestation, and refusal events from COM1 logs."""
    obs = GuestOtaObservation()
    for line in serial_log.splitlines():
        if "[OTA]" not in line and "[ATA]" not in line:
            continue
        obs.raw_lines.append(line)

        m_slot = re.search(r"selected_slot=([AB]|none)\b", line)
        if m_slot:
            val = m_slot.group(1)
            obs.selected_slot = None if val == "none" else val

            m_ver = re.search(r"\bversion=(\d+)", line)
            if m_ver:
                obs.version = int(m_ver.group(1))

            m_dig = re.search(r"\bdigest=([0-9a-fA-F]+|none)\b", line)
            if m_dig:
                dval = m_dig.group(1).lower()
                obs.digest = None if dval == "none" else dval

            m_status = re.search(r"\bstatus=([a-zA-Z0-9_]+)", line)
            if m_status:
                obs.status = m_status.group(1).lower()

            m_tries = re.search(r"\b(?:tries_left|attempts_left|boot_tries_left)=(\d+)", line)
            if m_tries:
                obs.attempts_left = int(m_tries.group(1))

        m_conf = re.search(r"confirmed_slot=([AB])\b", line)
        if m_conf:
            obs.confirmed = True
            obs.confirmed_slot = m_conf.group(1)
            obs.status = "valid"
            if obs.version is None:
                m_ver = re.search(r"\bversion=(\d+)", line)
                if m_ver:
                    obs.version = int(m_ver.group(1))
            if obs.digest is None:
                m_dig = re.search(r"\bdigest=([0-9a-fA-F]+|none)\b", line)
                if m_dig and m_dig.group(1).lower() != "none":
                    obs.digest = m_dig.group(1).lower()

        m_rb = re.search(
            r"rollback\s+from_slot=([AB])\s+to_slot=([AB])\s+reason=([a-zA-Z0-9_]+)",
            line,
        )
        if m_rb:
            obs.rolled_back = True
            obs.rollback_from = m_rb.group(1)
            obs.rollback_to = m_rb.group(2)
            obs.rollback_reason = m_rb.group(3)

        m_ref = re.search(r"refused_slot=([AB])\s+refusal=(.+)$", line)
        if m_ref:
            obs.refused_reasons.append(f"slot {m_ref.group(1)}: {m_ref.group(2).strip()}")
        elif "refused" in line.lower() or "anti-rollback" in line.lower():
            obs.refused_reasons.append(line.strip())

        m_match = re.search(r"running_image_matches=([a-zA-Z0-9_]+)", line)
        if m_match:
            obs.running_image_matches = m_match.group(1).lower()
    return obs


def qemu_command(
    qemu: str,
    boot_image: Path,
    ota_disk: Path | None,
    data_disk: Path | None,
    serial_port: int,
    ota_writable: bool = True,
    data_writable: bool = True,
) -> list[str]:
    """The QEMU argv a guest boot is launched with.

    WHY IT IS ONE FUNCTION: the host never chooses a boot slot -- `boot_image` is
    the platform BIOS image on `ide.0,0` (`snapshot=on`), while `ota_disk`
    (`ide.1,0`) and `data_disk` (`ide.0,1`) are attached writable by default so
    the guest kernel performs slot selection, attempt accounting, trial
    confirmation, rollback, and user-data persistence directly. Two launch paths
    that disagree about which disk is which would be two different devices.
    """
    cmd = [
        qemu,
        "-machine", "q35",
        *_qemu_accel_args(qemu),
        "-cpu", "qemu64,+rdrand",
        "-m", "1024M",
        "-device", "piix3-ide,id=ide",
        "-drive", f"format=raw,file={boot_image},if=none,id=bootd,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        "-vga", "none",
        "-device", "VGA,edid=on,xres=720,yres=1440,vgamem_mb=32",
        "-display", "none",
        "-no-reboot",
        "-chardev", f"socket,id=ser0,host=127.0.0.1,port={serial_port},server=on,wait=off",
        "-serial", "chardev:ser0",
    ]
    if data_disk is not None and Path(data_disk).exists():
        drive = f"format=raw,file={data_disk},if=none,id=datad"
        if not data_writable:
            drive += ",snapshot=on"
        cmd.extend([
            "-drive", drive,
            "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
        ])
    if ota_disk is not None and Path(ota_disk).exists():
        drive = f"format=raw,file={ota_disk},if=none,id=otad"
        if not ota_writable:
            drive += ",snapshot=on"
        cmd.extend([
            "-drive", drive,
            "-device", "ide-hd,bus=ide.1,unit=0,drive=otad",
        ])
    return cmd


class GuestSession:
    """A running guest whose COM1 console the host drives command by command.

    WHY THIS EXISTS beside `boot_guest`: the boot helper sends a fixed list of
    lines at one point in the boot and then reads what came back. Driving the
    update service is the opposite shape -- the console writes a console line,
    the service answers, and the next line depends on what it answered. A file
    is written in chunks, a trust root is provisioned in chunks, and a command
    is only sent once the previous answer has been seen, because a guest that
    is still busy cannot be distinguished from one that is not.
    """

    def __init__(
        self,
        boot_image: Path,
        ota_disk: Path | None = None,
        data_disk: Path | None = None,
        ota_writable: bool = True,
        data_writable: bool = True,
    ) -> None:
        self.serial_port = _free_port()
        cmd = qemu_command(
            find_qemu(),
            boot_image,
            ota_disk,
            data_disk,
            self.serial_port,
            ota_writable=ota_writable,
            data_writable=data_writable,
        )
        self.proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1
        )
        self.lines: list[str] = []
        self._buffer = b""

        self.sock = _connect_serial(self.serial_port)
        if self.sock is None:
            self.close()
            raise OtaError(f"the guest's console on port {self.serial_port} never answered")

        def reader() -> None:
            assert self.proc.stdout is not None
            for line in self.proc.stdout:
                self.lines.append(line.rstrip("\n"))

        self._stdout_thread = threading.Thread(target=reader, daemon=True)
        self._stdout_thread.start()
        self._console_thread = threading.Thread(
            target=_drain_console, args=(self.sock, self.lines), daemon=True
        )
        self._console_thread.start()

        self._serial_buffer = b""

    def wait_for(self, pattern: str, timeout: float = 90.0, after: int = 0) -> str:
        """Waits until a console line at or after index `after` has `pattern`."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            for line in self.lines[after:]:
                if pattern in line:
                    return line.strip()
            time.sleep(0.05)
        raise OtaError(
            f"the guest never printed {pattern!r}; console tail: "
            + " | ".join(self.lines[-6:])
        )

    def send(self, command: str) -> None:
        try:
            self.sock.sendall((command.rstrip("\n") + "\n").encode())
        except Exception as exc:  # noqa: BLE001 - the caller reads what happened
            raise OtaError(f"the console line {command!r} could not be sent: {exc}") from exc

    def ask(self, command: str, expect: str, timeout: float = 90.0) -> str:
        """Sends one console line and waits for the guest's answer to it."""
        start = len(self.lines)
        self.send(command)
        return self.wait_for(expect, timeout, after=start)

    def observe(self, command: str, timeout: float = 90.0) -> list[str]:
        """Sends a console line and returns the console lines it produced.

        The caller knows what the answer looks like; this just stops reading
        once the guest has gone quiet for a moment, so the caller can parse
        several lines instead of one.
        """
        start = len(self.lines)
        self.send(command)
        deadline = time.time() + timeout
        quiet_since = time.time()
        while time.time() < deadline:
            if len(self.lines) > start:
                quiet_since = time.time()
            if time.time() - quiet_since > 1.5:
                break
            time.sleep(0.1)
        return list(self.lines[start:])

    def log(self) -> str:
        return "\n".join(self.lines)

    def close(self) -> None:
        try:
            self.sock.sendall(b"SHUTDOWN\n")
        except Exception:
            pass
        time.sleep(1.0)
        if self.proc.poll() is None:
            self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        for thread in (
            getattr(self, "_stdout_thread", None),
            getattr(self, "_console_thread", None),
        ):
            if thread is not None:
                thread.join(timeout=5)
        try:
            self.sock.close()
        except Exception:
            pass


def boot_guest(
    boot_image: Path,
    ota_disk: Path | None = None,
    data_disk: Path | None = None,
    timeout: float = 300.0,
    ota_writable: bool = True,
    data_writable: bool = True,
    trust_update_key: str | None = None,
    serial_commands: list[str] | None = None,
    wait_for_launcher: bool = True,
) -> BootEvidence:
    """Boots `boot_image` in QEMU with `ota_disk` and `data_disk` attached.

    The host never chooses a boot slot here: `boot_image` is the platform BIOS
    image on `ide.0,0` (snapshot=on), while `ota_disk` (`ide.1,0`) and
    `data_disk` (`ide.0,1`) are attached writable by default so the guest kernel
    performs slot selection, attempt accounting, trial confirmation, rollback,
    and user-data persistence directly.
    """
    qemu = find_qemu()
    serial_port = _free_port()
    cmd = qemu_command(
        qemu, boot_image, ota_disk, data_disk, serial_port,
        ota_writable=ota_writable, data_writable=data_writable,
    )

    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1
    )
    lines: list[str] = []

    serial_sock = _connect_serial(serial_port)
    if serial_sock is None:
        proc.terminate()
        raise OtaError(f"the guest's console on port {serial_port} never answered")

    def reader() -> None:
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
    trust_answer = ""
    cmds_sent = False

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

            if (launcher or (not wait_for_launcher and booted)) and trust_update_key is not None and not trust_answer:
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

            ready_for_cmds = launcher if wait_for_launcher else (booted and "[OTA] selected_slot=" in text)
            if ready_for_cmds and not cmds_sent:
                if serial_commands:
                    for cmd_line in serial_commands:
                        try:
                            serial_sock.sendall((cmd_line.rstrip("\n") + "\n").encode())
                        except Exception:
                            pass
                        time.sleep(0.3)
                cmds_sent = True
                # Give guest a brief window to emit confirmation/command output
                time.sleep(1.5)
                break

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

    serial_log = "\n".join(lines)
    if not booted:
        booted = BOOT_MARKER in serial_log
    if not launcher:
        launcher = LAUNCHER_MARKER in serial_log
    ota_obs = parse_guest_ota_log(serial_log)

    return BootEvidence(
        serial_log=serial_log,
        booted=booted,
        launcher=launcher,
        ota=ota_obs,
        trust_answer=trust_answer,
    )


def _extract_board_arch(argv: list[str]) -> tuple[int | None, int | None, list[str]]:
    """Pulls optional --board/--arch flags out of a command's arguments."""
    board: int | None = None
    arch: int | None = None
    rest: list[str] = []
    it = iter(argv)
    for arg in it:
        if arg == "--board":
            board = int(next(it))
        elif arg == "--arch":
            arch = int(next(it))
        else:
            rest.append(arg)
    return board, arch, rest


def main() -> int:
    if len(sys.argv) < 3:
        print(
            "usage:\n"
            "  ota_qemu.py status <ota_disk> [--board <n> --arch <n>]\n"
            "  ota_qemu.py stage <ota_disk> <image> <version> <seed_hex> [--board <n> --arch <n>]\n"
            "  ota_qemu.py boot <boot_image> [--ota-disk <disk>] [--data-disk <disk>]\n"
            "\n"
            "  --board 2 --arch 2 names the qemu-virt AArch64 device; the region\n"
            "  geometry is then derived by ota-qemu-tool from the crate's named\n"
            "  qemu_virt_ota_region, and no geometry argument is passed.",
            file=sys.stderr,
        )
        return 2
    command = sys.argv[1]
    if command == "status":
        board, arch, rest = _extract_board_arch(sys.argv[2:])
        if not rest:
            print("usage: ota_qemu.py status <ota_disk> [--board <n> --arch <n>]", file=sys.stderr)
            return 2
        state = read_reference_state(Path(rest[0]), board=board, arch=arch)
        print(f"generation={state.generation} active_slot={state.active_slot}")
        if state.slot_a:
            print(f"slot_A={state.slot_a}")
        if state.slot_b:
            print(f"slot_B={state.slot_b}")
        return 0
    if command == "stage":
        board, arch, rest = _extract_board_arch(sys.argv[2:])
        if len(rest) < 4:
            print(
                "usage: ota_qemu.py stage <ota_disk> <image> <version> <seed_hex> [--board <n> --arch <n>]",
                file=sys.stderr,
            )
            return 2
        res = stage_image(
            Path(rest[0]), Path(rest[1]), int(rest[2]), rest[3], board=board, arch=arch
        )
        print(res.stdout.strip())
        return res.returncode
    if command == "boot":
        boot_img = Path(sys.argv[2])
        ota_disk = None
        data_disk = None
        it = iter(sys.argv[3:])
        for arg in it:
            if arg == "--ota-disk":
                ota_disk = Path(next(it))
            elif arg == "--data-disk":
                data_disk = Path(next(it))
        evidence = boot_guest(boot_img, ota_disk=ota_disk, data_disk=data_disk)
        print(evidence.as_dict())
        return 0 if evidence.launcher else 1
    print(f"unknown command: {command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
