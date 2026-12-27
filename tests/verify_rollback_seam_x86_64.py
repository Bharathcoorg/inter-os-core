#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Deterministic INTERRUPTED-ROLLBACK journey on x86_64 (storage-attack
Vector 6): pin a power cut inside `rollback_install` -- between the in-RAM
rollback and the registry journal commit -- with the debug-control-plane
rollback fault seam, on the x86_64 kernel.

WHY THE TRIGGER IS THE ACTIVATION DEPENDENCY CHECK (the x86 one, proven
from source and different from the aarch64/riscv64 record-capacity trick):
  * On AArch64/RISC-V the trigger is the blob-store RECORD capacity: an
    oversized generation overflows the PKG1/PKG2 journal record and the
    block-backed fallback is refused because those kernels have no InterFS
    mount, so `put` fails and the put-failure arm calls
    `rollback_install` (see the aarch64 sibling docstring). That trick does
    NOT transfer to x86: x86 HAS an InterFS mount, so a block-backed put
    SUCCEEDS and the install commits (verified: 512 MB disk, alpha 50000 +
    beta 20000 -> "[RAPP_FAULT] INSTALL COMMITTED", no halt).
  * On x86 the deterministic trigger is the ACTIVATION dependency check.
    `PackageRegistry::stage_verified` (registry.rs:1653) NEVER calls
    `dependencies_satisfied`; it checks policy validity, trust, arch,
    protection, revocation, the floor and the monotonic version rules, then
    persists the Staged record. `activate_version_with_policy`
    (registry.rs:1639-1642) is the FIRST call that checks
    `dependencies_satisfied` (registry.rs:1631-1636), and it is reached
    AFTER the payload put succeeds in `commit_verified_rapp_install`
    (syscall/mod.rs:5557-5574). So a genuinely signed, trusted package
    that DECLARES A DEPENDENCY ON A NON-EXISTENT PACKAGE:
        - passes stage (Staged persisted, kind 1),
        - passes the payload put (small inline blob, kind 5),
        - FAILS activate with DependencyUnsatisfied,
      and the activate-failure arm (syscall/mod.rs:5572) calls
        `PACKAGE_REGISTRY.lock().rollback_install(pkg_id, previous)`
      which hits `maybe_halt_at_rollback` (fault.rs:146-178) between the
      in-RAM restore and the rollback's `persist` -- the documented
      interrupted-rollback window.
  * The package is installed through `RAPP_FAULT_INSTALL` (the console
    drive of the SAME stage-first transaction the syscall-27 path runs), so
    the window the seam pins is the production one, not a special console
    shortcut. The dependency is declared in the signed v4 container, so the
    trigger is a real signed artifact, not a fabricated one.

DETERMINISM: stage and activate are pure in-memory gates over the registry;
nothing in the failing install depends on timing, disk state, or the blob
size beyond "it is small enough to put". A small (< 60000) inline payload
keeps the put on the inline arm and avoids any block-backed path entirely.

JOURNEY (one scenario, two boots, one fresh scratch disk):
  BOOT1  trust the publisher; (optionally install a small control package
         to prove the device is healthy); transfer the dependency-carrying
         package; `RAPP_FAULT_ROLLBACK arm`; `RAPP_FAULT_INSTALL` -> expect
         `[RAPP_FAULT] HALT_AT_ROLLBACK id=<pkg>` and NOTHING else from the
         install (no stage-seam marker, no INSTALL COMMITTED/FAILED); the
         guest is frozen (QEMU alive, silent, not a panic, not an exit);
         hard kill (the simulated power loss lands mid-rollback).
  LANDING (guest OFF, host-side): parse the journal the kernel published --
         newest kind-1 PRA1 holds the dependency package STAGED (the
         interrupted rollback's in-RAM removal was never committed) and no
         pre-existing Active record was replaced (empty snapshot section);
         newest kind-5 holds only the pre-existing packages (the dependency
         package's put DID commit before the failed activation -- so its
         blob IS present on kind 5; this is the honest asymmetry of the
         activate-failure trigger, documented below).
  BOOT2  the registry restores; reconcile demotes the dependency package
         (its activation never completed); STUDIO_PKG_LIST shows the control
         package Active and the dependency package rolledback -- nothing
         Staged; launching it fails closed with FileNotFound; BOTH seam
         statuses DISARMED (RAM-only); no panic markers; a fresh good
         install (gamma, no dependency) converges to INSTALLED + Active.
  AFTER  host re-parse: newest kind-1 holds the control Active, the
         dependency RolledBack, gamma Active; no snapshot section.

WHAT THIS DOES NOT PROVE (platform truth -- read before citing)
  * QEMU-verified with a SIMULATED abrupt termination (process kill of a
    frozen guest). NOT a hardware power-cut proof: the host page cache
    outlives the killed QEMU process (cache=directsync mitigates but does
    not eliminate this), and the halt is a software freeze, not a voltage
    loss.
  * The halt lands with the PACKAGE_REGISTRY mutex HELD by the caller chain
    (`PACKAGE_REGISTRY.lock().rollback_install(..)` at the activate-failure
    arm). The frozen guest holds that lock forever by design; the hard kill
    is the only exit. This proves the seam's halt discipline under
    lock-held conditions, not any lock-recovery behaviour (there is none).
  * It does NOT prove the rollback WOULD have succeeded uninterrupted -- the
    halt precedes the rollback's `persist`.
  * Unlike the aarch64 trigger, the failing install's PUT SUCCEEDED (the
    payload is on kind 5) before the activation failed. So the landing is
    "Staged record, payload present, activation never completed" -- the
    boot reconciles it to RolledBack. This is a real, distinct failure
    point of the same transaction (the activate step) and is exactly the
    window the rollback seam documents; it is not the put-failure window.
  * Boot 2's recovery is the DOCUMENTED reconcile demotion (a Staged record
    whose activation never completed becomes RolledBack), not a completed
    rollback: the device converges fail-closed, which is the honest
    guarantee for an interrupted rollback.

IMAGE POLICY
    Consumes the debug-control-plane acceptance image AS BUILT at
    target/verify/e2e_acceptance/inter-os-bios-tls-dev.img (x86_64); its
    SHA-256 is recorded at start and in the summary. This journey never
    rebuilds (a rebuild could mix uncommitted work in). The data drive is a
    FRESH scratch file under OUT_DIR (cache=directsync, writable, no
    snapshot); the canonical master data disk is never attached.

RUN
    python tests/verify_rollback_seam_x86_64.py
    Exit codes: 0 = passed, 1 = failed, 2 = blocked (missing image/QEMU).
"""

import hashlib
import os
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(__file__))

from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

import verify_staged_rapp_crash_window as xwin  # noqa: E402
from verify_staged_rapp_crash_window import (  # noqa: E402
    Battery,
    Guest,
    legacy_install,
    no_panics,
    row_for,
    sign_rapp,
    studio_rows,
    upload,
)
from storage_attack_lib import (  # noqa: E402
    KIND_PACKAGE_PAYLOAD,
    KIND_PACKAGE_REGISTRY,
    PRA1_STATE_ACTIVE,
    PRA1_STATE_ROLLED_BACK,
    PRA1_STATE_STAGED,
    JournalDisk,
    LayoutMismatchError,
    parse_pkg_record,
    sha256_file,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.abspath(os.path.join("target", "verify_rollback_seam_x86_64"))

#: The debug-control-plane acceptance image, consumed AS BUILT (never rebuilt).
DEBUG_IMG = os.path.join(ROOT, "target", "verify", "e2e_acceptance",
                        "inter-os-bios-tls-dev.img")
DEBUG_REBUILD = "set INTEROS_DEBUG_CONTROL_PLANE=1 && python tools/interos.py build acceptance_dev"

TAG = "RBX86"
DISK_BYTES = 512 * 1024 * 1024  # fresh scratch per run; master never attached

#: The trigger package declares a dependency on a package that is NOT
#: installed and NOT floor-recorded, so `dependencies_satisfied` is false at
#: activation while `stage_verified` never looks at it.
ID_DEPEND = "com.example.rbs.dep-target"
ID_PKG = "com.example.rbs.withdep"      # declares a dependency on ID_DEPEND, absent
ID_CONTROL = "com.example.rbs.control"   # small good package, installs cleanly
ID_GAMMA = "com.example.rbs.gamma"       # fresh good install after recovery
PUB = "rollback-seam-x86-dev"

#: Small payloads: the failing package is deliberately small so the put takes
#: the inline arm and no block-backed/disk-full path is involved (the put
#: succeeds; the failure is the activate dependency check).
PAYLOAD_DEPEND = b"\x7fELF_PROBE_RBS_WITHDEP_X86"
PAYLOAD_CONTROL = b"\x7fELF_PROBE_RBS_CONTROL_X86"
PAYLOAD_GAMMA = b"\x7fELF_PROBE_RBS_GAMMA_X86"

# Seam reply markers (verbatim from kernel/src/serial.rs + fault.rs).
R_HALT_AT_ROLLBACK = "[RAPP_FAULT] HALT_AT_ROLLBACK"
R_ROLLBACK_ARMED = "[RAPP_FAULT] ROLLBACK SEAM ARMED"
R_ROLLBACK_DISARMED = "[RAPP_FAULT] ROLLBACK SEAM DISARMED"
R_SEAM_DISARMED = "[RAPP_FAULT] SEAM DISARMED"
R_FAULT_COMMITTED = "[RAPP_FAULT] INSTALL COMMITTED"
R_FAULT_FAILED = "[RAPP_FAULT] INSTALL FAILED"
R_HALT_AT_STAGE = "[RAPP_FAULT] HALT_AT_STAGE_COMMIT"
R_HOST_INSTALLED = "[RAPP_HOST] INSTALLED"
R_LAUNCH_FAILED = "[RAPP_HOST] LAUNCH_FAILED"
R_LAUNCHED = "[RAPP_HOST] LAUNCHED"
R_RECONCILED_STAGED = "Reconciled a staged NativeRapp record for"

PANIC_MARKERS = ("PANIC", "Origin:", "Details:", "double fault", "Triple fault")


# ---------------------------------------------------------------------------
# A RAPP v4 container with a signed dependency table.
#
# The kernel's v4 parser (kernel/src/package/rapp.rs:355-365) reads a signed
# section of [dep_len u32][intent_len u32][dep_table][intent_table], and
# parse_dependency_table (rapp.rs:293-325) reads [count u16][id_len u8][id]
# [req_kind u8][major u16][minor u16][patch u16] per entry (kind 0=Exact,
# 1=Minimum, 2=Major). The host tool's v4 encoder (tools/interos.py
# _rapp_v4_encode) hardcodes an empty dep_table; this builder mirrors that
# layout with a REAL dependency so the signed artifact the kernel accepts
# carries one. The signature covers everything from the signature field to
# the end of the section (rapp.rs:427 verify over the canonical bytes), so
# the dependency is genuinely signed, not a graft.
# ---------------------------------------------------------------------------
SIG_OFFSET = 0x70
SIG_END = 0xB0


def _dep_entry(package_id, major, minor, patch, kind=0):
    raw = package_id.encode("utf-8")
    return bytes([len(raw)]) + raw + bytes([kind]) + (
        major.to_bytes(2, "little") + minor.to_bytes(2, "little") + patch.to_bytes(2, "little")
    )


def sign_rapp_v4_dep(package_id, version, priv, payload, dependencies,
                     arch_field=0, caps=(15,)):
    """A genuinely signed RAPP v4 container carrying `dependencies`.

    dependencies: iterable of (package_id, (major, minor, patch), kind).
    The dependency table is inside the signed section, so the signature
    covers it (the same canonical-message rule as the v2 helper above).
    """
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    entries = b"".join(
        _dep_entry(dep_id, req[0], req[1], req[2], kind) for dep_id, req, kind in dependencies
    )
    # parse_dependency_table (rapp.rs:293) reads [count u16][entry]*; the
    # entries alone are not a table, so the count prefixes them.
    dep_table = len(dependencies).to_bytes(2, "little") + entries
    intent_table = b"\0\0"  # no intent declarations
    section = (
        len(dep_table).to_bytes(4, "little")
        + len(intent_table).to_bytes(4, "little")
        + dep_table
        + intent_table
    )
    pkg = bytearray()
    pkg += b"RAPP"
    pkg += (4).to_bytes(2, "little")            # format version 4
    pkg += arch_field.to_bytes(2, "little")      # x86_64
    pkg += package_id.encode("utf-8").ljust(32, b"\0")[:32]
    pkg += pub
    for part in version:
        pkg += part.to_bytes(2, "little")
    pkg += len(caps).to_bytes(2, "little")
    pkg += hashlib.sha256(payload).digest()
    pkg += b"\0" * 64                            # inline signature field (zeroed)
    pkg += len(payload).to_bytes(4, "little")
    pkg += len(section).to_bytes(4, "little")     # v4 section_len at 0xB4 (header 0xB8)
    # v4 header is RAPP_V3_HEADER_SIZE (0xB8): caps start AFTER the section_len
    # field, so pad to 0xB8 before the capability table (the v2 helper omits
    # this field, which is why it is 0xB4 and why the kernel reads v4's caps
    # at a different offset).
    while len(pkg) < 0xB8:
        pkg += b"\0"
    for c in caps:
        pkg += c.to_bytes(2, "little")
    pkg += section
    pkg += payload
    pkg[SIG_OFFSET:SIG_END] = priv.sign(bytes(pkg))
    return bytes(pkg)


def entry_state(pra, pkg_id):
    for e in pra["entries"]:
        if e["id"] == pkg_id:
            return e["state"]
    return None


# ---------------------------------------------------------------------------
# PRG6 registry image parser (x86_64).
#
# The x86_64 kernel persists the registry as PRG6 (kernel/src/package/
# registry.rs:553-917), NOT the PRA1 the aarch64/riscv64 kernels use, so the
# shared storage_attack_lib.parse_pra1 cannot read an x86 landing image. This
# mirrors the kernel's encode()/read_entry_record() exactly:
#   header 18: "PRG6" | count u8@4 | next_uid u32@5 | next_principal u64@9
#              | min_protection u8@17
#   entry (variable): id[32] | generation u64 | state u8 | version u16x3 |
#     kind u8 | app_uid u32 | code_digest[32] | version_code u64 | min_sdk u32 |
#     target_sdk u32 | signer[32] | principal_id u64 | protection u8 |
#     cap_mask u64 | intent_count u8 | intents (kind u8, len u8, value)*
#   then optional "F2" <count u8> <entry records...> (previous-active
#   snapshot), then optional "F1" <count u8> <id[32] version u16x3>... (floors).
# State: 0=Staged 1=Active 2=RolledBack (registry.rs:586-590).
# ---------------------------------------------------------------------------
PRG6_HEADER_SIZE = 18
PRG6_FLOOR_TAG = 0xF1
PRG6_SNAPSHOT_TAG = 0xF2
PRG6_STATE_STAGED = 0
PRG6_STATE_ACTIVE = 1
PRG6_STATE_ROLLED_BACK = 2


def parse_prg6(payload):
    if len(payload) < PRG6_HEADER_SIZE or payload[:4] != b"PRG6":
        raise LayoutMismatchError(
            f"PRG6 payload does not open with b'PRG6': {payload[:8]!r}")
    count = payload[4]
    pos = PRG6_HEADER_SIZE
    entries = []
    for _ in range(count):
        if pos + 32 > len(payload):
            raise LayoutMismatchError("PRG6 entry id runs past the payload")
        raw_id = payload[pos:pos + 32]
        end = raw_id.index(0) if 0 in raw_id else 32
        pkg_id = raw_id[:end].decode("utf-8")
        pos += 32
        generation = int.from_bytes(payload[pos:pos + 8], "little"); pos += 8
        state = payload[pos]; pos += 1
        version = (
            int.from_bytes(payload[pos:pos + 2], "little"),
            int.from_bytes(payload[pos + 2:pos + 4], "little"),
            int.from_bytes(payload[pos + 4:pos + 6], "little"),
        )
        pos += 6
        kind = payload[pos]; pos += 1
        app_uid = int.from_bytes(payload[pos:pos + 4], "little"); pos += 4
        pos += 32  # code_digest
        pos += 8   # version_code
        pos += 4   # min_sdk
        pos += 4   # target_sdk
        pos += 32  # signer_identity
        pos += 8   # principal_id
        pos += 1   # protection
        pos += 8   # capability mask
        intent_count = payload[pos]; pos += 1
        for _ in range(intent_count):
            if pos + 2 > len(payload):
                raise LayoutMismatchError("PRG6 intent runs past the payload")
            vlen = payload[pos + 1]
            pos += 2 + vlen
        entries.append({"id": pkg_id, "state": state, "version": version,
                        "kind": kind, "generation": generation})
    # Optional sections, in order: snapshot (F2), then floors (F1).
    snapshot = []
    floors = []
    if pos < len(payload) and payload[pos] == PRG6_SNAPSHOT_TAG:
        snap_count = payload[pos + 1]
        pos += 2
        for _ in range(snap_count):
            if pos + 32 > len(payload):
                raise LayoutMismatchError("PRG6 snapshot entry runs past the payload")
            raw_id = payload[pos:pos + 32]
            end = raw_id.index(0) if 0 in raw_id else 32
            pkg_id = raw_id[:end].decode("utf-8")
            pos += 32
            pos += 8; state = payload[pos]; pos += 1
            version = (int.from_bytes(payload[pos:pos + 2], "little"),
                       int.from_bytes(payload[pos + 2:pos + 4], "little"),
                       int.from_bytes(payload[pos + 4:pos + 6], "little"))
            pos += 6
            pos += 1  # kind
            pos += 4  # app_uid
            pos += 32  # code_digest
            pos += 8  # version_code
            pos += 4  # min_sdk
            pos += 4  # target_sdk
            pos += 32  # signer
            pos += 8  # principal_id
            pos += 1  # protection
            pos += 8  # cap mask
            intent_count = payload[pos]; pos += 1
            for _ in range(intent_count):
                pos += 2 + payload[pos + 1]
            snapshot.append({"id": pkg_id, "state": state, "version": version})
    if pos < len(payload) and payload[pos] == PRG6_FLOOR_TAG:
        floor_count = payload[pos + 1]
        pos += 2
        for _ in range(floor_count):
            if pos + 38 > len(payload):
                raise LayoutMismatchError("PRG6 floor record runs past the payload")
            raw_id = payload[pos:pos + 32]
            end = raw_id.index(0) if 0 in raw_id else 32
            floors.append({"id": raw_id[:end].decode("utf-8"),
                           "version": (int.from_bytes(payload[pos + 32:pos + 34], "little"),
                                       int.from_bytes(payload[pos + 34:pos + 36], "little"),
                                       int.from_bytes(payload[pos + 36:pos + 38], "little"))})
            pos += 38
    return {"entry_count": count, "entries": entries, "snapshot": snapshot,
            "floors": floors, "trailing": payload[pos:]}


def trigger_note():
    """The source-verified trigger, printed before spending a QEMU boot."""
    return (
        "trigger: RAPP v4 signed package declares a dependency on '"
        f"{ID_DEPEND}' which is absent -> stage_verified (registry.rs:1653, "
        "no dependency check) passes -> put (small inline, syscall/mod.rs:5548) "
        "succeeds -> activate_version_with_policy (registry.rs:1639) -> "
        "dependencies_satisfied false -> DependencyUnsatisfied -> activate-failure "
        "arm calls rollback_install (syscall/mod.rs:5572) -> "
        "maybe_halt_at_rollback (fault.rs:146) halts between the in-RAM restore "
        "and the rollback persist"
    )


class Guest(xwin.Guest):
    """x86 guest of THIS journey; serial logs land in THIS OUT_DIR."""

    def save_log(self):
        path = os.path.join(OUT_DIR, self.log_name)
        with open(path, "w", encoding="utf-8", errors="replace") as fh:
            fh.write("\n".join(self.reader.captured_logs) + "\n")
        print(f"[{TAG}] serial log: {path}")

    def full_log_text(self):
        """Full QEMU-captured serial for this boot (the chardev logfile holds
        every byte the guest emitted, including early-boot lines the live socket
        reader joined late)."""
        path = os.path.join(OUT_DIR, "serial_full_" + self.log_name)
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            return ""

    def start(self, boot_timeout=240.0, wait_for_marker=True):
        """One boot with a serial logfile, so full_log_text() sees the whole
        boot (the crash_window Guest's start() builds the chardev without a
        logfile and its parent replay.Guest has no full_log_text)."""
        import shutil as _shutil
        import subprocess as _subprocess
        from test_interactive_lifecycle import get_free_port, kill_proc_on_port
        qemu = _shutil.which("qemu-system-x86_64") or _shutil.which(
            "qemu-system-x86_64.exe") or r"C:\Program Files\qemu\qemu-system-x86_64.exe"
        if not os.path.exists(qemu):
            print(f"[{TAG}] BLOCKED: qemu-system-x86_64 not found.")
            raise SystemExit(2)
        ser = get_free_port()
        mon = get_free_port()
        logfile = os.path.join(OUT_DIR, "serial_full_" + self.log_name)
        args = [
            qemu, "-machine", "q35", "-cpu", "qemu64,+rdrand",
            "-device", "piix3-ide,id=ide",
            "-drive", f"file={DEBUG_IMG},format=raw,if=none,id=bootd,snapshot=on",
            "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
            "-drive", f"file={self.data_disk},format=raw,if=none,id=datad",
            "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
            "-m", "1024M", "-display", "none",
            "-chardev", f"socket,id=ser0,host=127.0.0.1,port={ser},server=on,wait=off,logfile={logfile}",
            "-serial", "chardev:ser0",
            "-chardev", f"socket,id=mon0,host=127.0.0.1,port={mon},server=on,wait=off",
            "-mon", "chardev=mon0,mode=readline", "-no-reboot",
        ]
        kill_proc_on_port(ser)
        kill_proc_on_port(mon)
        import time as _time
        _time.sleep(0.5)
        self.proc = _subprocess.Popen(args, stdout=_subprocess.PIPE, stderr=_subprocess.STDOUT)
        _time.sleep(0.5)
        import socket as _socket
        self.ser = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        self.ser.settimeout(5.0)
        for _ in range(60):
            try:
                self.ser.connect(("127.0.0.1", ser))
                break
            except OSError:
                if self.proc.poll() is not None:
                    raise AssertionError("QEMU exited during boot")
                _time.sleep(0.5)
        else:
            raise AssertionError("could not connect to the guest serial socket")
        self.ser.settimeout(0.5)
        from test_interactive_lifecycle import SerialReader
        self.reader = SerialReader(self.ser)
        if wait_for_marker:
            if not self.reader.wait_for("[LAUNCHER USERSPACE] Live launcher online", timeout=boot_timeout):
                self.reader.drain_for(3.0)
                raise AssertionError("guest did not reach the live-launcher prompt")
        self.reader.drain_for(2.0)
        return self


class Battery(xwin.Battery):
    """The sibling battery with this journey's reply tag and a tag-aware
    __init__ (the crash_window Battery uses a fixed tag; this journey prints
    its own per-assertion tag)."""
    def __init__(self, tag=TAG):
        self.tag = tag
        self.failures = []

    def check(self, cond, msg):
        if cond:
            print(f"[{self.tag}] PASS: {msg}", flush=True)
        else:
            print(f"[{self.tag}] FAIL: {msg}", flush=True)
            self.failures.append(msg)
        return cond


def fault_install(bat, guest, pid, timeout=120.0):
    """RAPP_FAULT_INSTALL over the prepared transfer; returns whether the
    rollback seam halted."""
    guest.send("RAPP_FAULT_INSTALL")
    return guest.reader.wait_for(f"{R_HALT_AT_ROLLBACK} id={pid}", timeout=timeout)


def guest_halted_not_running(bat, guest, msg, quiet_seconds=2.0):
    bat.check(guest.proc is not None and guest.proc.poll() is None,
              f"{msg}: QEMU still alive after the halt (a halt, not an exit)")
    guest.reader.drain_for(quiet_seconds)
    n1 = len(guest.reader.captured_logs)
    guest.reader.drain_for(quiet_seconds)
    n2 = len(guest.reader.captured_logs)
    bat.check(n1 == n2, f"{msg}: guest silent for {quiet_seconds}s at the halt "
                       f"({n2 - n1} new lines)")


def run_scenario(bat, ctx, out_dir):
    disk = os.path.join(out_dir, f"data-{os.getpid()}.img")
    open(disk, "wb").truncate(DISK_BYTES)

    guest = Guest(disk, "boot1.txt").start()
    try:
        guest.send(f"RAPP_TRUST {ctx['pub_hex']} {PUB}")
        bat.expect(guest.reader, f"[RAPP_HOST] TRUSTED publisher={PUB}",
                   "publisher root installed (boot 1)")

        # Both seams start DISARMED (RAM-only, every boot).
        guest.send("RAPP_FAULT_ROLLBACK status")
        bat.expect(guest.reader, R_ROLLBACK_DISARMED,
                   "rollback seam DISARMED before arming (boot 1)")
        guest.send("RAPP_FAULT_SEAM status")
        bat.expect(guest.reader, R_SEAM_DISARMED,
                   "stage seam DISARMED before arming (boot 1)")

        # Control install proves the device is healthy and gives a durable
        # Active record to compare the rollback against (small, no dependency).
        if not legacy_install(bat, guest, ID_CONTROL, ctx["pkg_control"]):
            return "FAIL", "control package transfer never completed"
        bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={ID_CONTROL} version=1.0.0",
                   "control package installed cleanly (boot 1)", timeout=120.0)

        # The dependency-carrying package: upload, arm ONLY the rollback seam
        # (the stage seam stays disarmed so a stage-window halt cannot mask
        # the activate-failure rollback), then drive the install.
        if not upload(bat, guest, ID_PKG, ctx["pkg_dep"]):
            return "FAIL", "dependency package transfer never completed"
        guest.send("RAPP_FAULT_ROLLBACK arm")
        bat.expect(guest.reader, R_ROLLBACK_ARMED, "rollback seam armed (boot 1)")
        guest.send("RAPP_FAULT_ROLLBACK status")
        bat.expect(guest.reader, R_ROLLBACK_ARMED,
                   "rollback seam status confirms ARMED while armed")

        reached = fault_install(bat, guest, ID_PKG)
        bat.check(reached, f"the guest halted INSIDE rollback_install for {ID_PKG} "
                           f"(HALT_AT_ROLLBACK; in-RAM rollback applied, journal "
                           "commit not started)")
        logs = guest.reader.captured_logs
        bat.expect_absent_lines(logs, R_HALT_AT_STAGE,
                               "the stage seam did NOT fire (the wrong window was "
                               "not pinned)")
        bat.expect_absent_lines(logs, R_FAULT_COMMITTED,
                               "no INSTALL COMMITTED: the halted install never "
                               "completed")
        # The activate-failure path prints INSTALL FAILED only if it RETURNED;
        # the halt precedes that reply, so it must be absent too.
        bat.expect_absent_lines(logs, R_FAULT_FAILED,
                               "no INSTALL FAILED: the halt precedes the "
                               "install's own failure reply")

        guest_halted_not_running(bat, guest, f"rollback halt ({ID_PKG})")
        no_panics(bat, guest, f"no panic markers at the rollback halt ({ID_PKG})")
        bat.check(guest.proc is not None and guest.proc.poll() is None,
                  "QEMU alive at the halt (the journey's kill, not a crash, ends it)")
        guest.save_log()
        guest.hard_kill()
    except Exception:
        try:
            guest.save_log()
        finally:
            guest.hard_kill()
        raise
    time.sleep(1.0)

    # ---- LANDING (guest OFF): the kernel's own journal. The dependency
    # package is STAGED (in-RAM rollback never committed) and the control
    # package is Active. Its put DID commit (activate failed after the put),
    # so the dep blob is on kind 5 -- documented asymmetry of this trigger.
    jd = JournalDisk(disk, log=lambda m: print(f"[{TAG}] {m}", flush=True))
    try:
        reg_new, _older = jd.locate_newest(
            KIND_PACKAGE_REGISTRY, payload_magic=b"PRG6",
            must_contain=[ID_CONTROL.encode(), ID_PKG.encode()], min_payload_len=64)
        pra = parse_prg6(reg_new.payload)
        bat.check(entry_state(pra, ID_CONTROL) == PRA1_STATE_ACTIVE,
                  f"LANDING: control Active in the newest kind-1 PRG6 image "
                  f"(state={entry_state(pra, ID_CONTROL)})")
        bat.check(entry_state(pra, ID_PKG) == PRA1_STATE_STAGED,
                  f"LANDING: {ID_PKG} is STAGED in the newest kind-1 PRG6 image "
                  f"(state={entry_state(pra, ID_PKG)}) -- the interrupted "
                  "rollback's in-RAM removal was never committed; this is the "
                  "pinned window")
        # The dep is a NEW id, so it replaced no Active record: there is no
        # previous-active snapshot section (no F2 tag) and no floor section
        # (both ids have live entries). Assert the documented absence.
        bat.check(pra["snapshot"] == [],
                  f"LANDING: no previous-active snapshot section (the staged "
                  f"candidate replaced no Active record; snapshot={pra['snapshot']})")
        bat.check(pra["floors"] == [],
                  f"LANDING: no persisted floor section (both ids still have live "
                  f"entries): {pra['floors']}")

        # The dep PUT committed before the failed activation: its blob is in
        # the kind-5 pair (observed in the older generation, with control).
        # Assert that honestly (the documented asymmetry of the
        # activate-failure trigger) rather than pretending the put failed.
        present = set()
        for slot, hdr in jd.scan_pair(KIND_PACKAGE_PAYLOAD):
            if hdr is None:
                continue
            payload = jd.read_payload(hdr.base, hdr.length)
            if payload.startswith(b"PKG1") or payload.startswith(b"PKG2"):
                present.update(b["id"] for b in parse_pkg_record(payload)["blobs"])
        bat.check(ID_CONTROL in present,
                  f"LANDING: control's blob is in the kind-5 pair (blobs={sorted(present)})")
        bat.check(ID_PKG in present,
                  f"LANDING: {ID_PKG}'s PUT committed before the activation "
                  f"failed (blob present in kind 5: {ID_PKG} in {sorted(present)}) "
                  f"-- the activate-failure trigger leaves a stored payload "
                  f"behind, which boot 2 reconciles to RolledBack")
    finally:
        jd.close()

    # ---- BOOT2: fail-closed atomicity after the simulated power loss.
    guest2 = Guest(disk, "boot2.txt")
    try:
        guest2.start()
        full = guest2.full_log_text()
        bat.check("[PACKAGE] persistent registry restored from disk" in full,
                  "BOOT2 RECOVERY: the registry restored its records from disk")
        bat.check(f"{R_RECONCILED_STAGED} '{ID_PKG}'" in full,
                  f"BOOT2 RECOVERY: reconcile demoted {ID_PKG} -- its activation "
                  "never completed")
        no_panics(bat, guest2, "BOOT2 RECOVERY: no panic markers in the boot-2 log")

        rows = studio_rows(bat, guest2)
        row_c = row_for(rows, ID_CONTROL) if rows else None
        row_d = row_for(rows, ID_PKG) if rows else None
        bat.check(row_c is not None and row_c[1] == "1.0.0"
                  and row_c[2] not in ("rolledback", "staged"),
                  f"BOOT2 ATOMICITY: control's v1.0.0 record is INTACT and not "
                  f"demoted (got {row_c}) -- the interrupted rollback lost "
                  f"nothing durable")
        bat.check(row_d is not None and row_d[2] == "rolledback",
                  f"BOOT2 ATOMICITY: {ID_PKG} is NOT half-applied -- it lists "
                  f"rolledback after the documented demotion (got {row_d})")
        bat.check(rows is not None and not any(r[2] == "staged" for r in rows),
                  "BOOT2 ATOMICITY: no reply anywhere shows a Staged record")
        bat.check(rows is not None and len(rows) >= 2
                  and row_for(rows, ID_CONTROL) is not None
                  and row_for(rows, ID_PKG) is not None,
                  f"BOOT2 ATOMICITY: the registry lists the control and the "
                  f"dependency package plus the built-in platform set (rows="
                  f"{[(r[0].split('.')[-1], r[2]) for r in rows] if rows else None}")

        guest2.send(f"RAPP_LAUNCH {ID_PKG}")
        bat.expect(guest2.reader, f"{R_LAUNCH_FAILED} id={ID_PKG} error=FileNotFound",
                   "BOOT2 FAIL CLOSED: launching the interrupted-rollback package "
                   "is refused (not Active)")
        bat.expect_absent_lines(guest2.reader.captured_logs, f"{R_LAUNCHED} id={ID_PKG}",
                               "BOOT2: the dependency package never launched")

        # The seams are RAM-only: the kill reset both; boot 2 starts clean.
        guest2.send("RAPP_FAULT_ROLLBACK status")
        bat.expect(guest2.reader, R_ROLLBACK_DISARMED,
                   "BOOT2: rollback seam DISARMED after the kill (RAM-only)")
        guest2.send("RAPP_FAULT_SEAM status")
        bat.expect(guest2.reader, R_SEAM_DISARMED,
                   "BOOT2: stage seam DISARMED after the kill (RAM-only)")

        # Convergence: a fresh good install (gamma, NO dependency) completes.
        if not legacy_install(bat, guest2, ID_GAMMA, ctx["pkg_gamma"]):
            return "FAIL", "gamma transfer never completed"
        bat.expect(guest2.reader, f"{R_HOST_INSTALLED} id={ID_GAMMA} version=1.0.0",
                   "BOOT2 CONVERGENCE: a fresh install after the interrupted "
                   "rollback commits cleanly", timeout=120.0)
        rows = studio_rows(bat, guest2)
        row_g = row_for(rows, ID_GAMMA) if rows else None
        bat.check(row_g is not None and row_g[1] == "1.0.0"
                  and row_g[2] not in ("rolledback", "staged"),
                  f"BOOT2 CONVERGENCE: gamma lists a run state after the fresh "
                  f"install (got {row_g})")
        no_panics(bat, guest2, "BOOT2 RECOVERY: no panic markers after the boot-2 battery")
        guest2.save_log()
        guest2.stop()  # journal commits are synchronous; state is durable
    except Exception:
        try:
            guest2.save_log()
        finally:
            guest2.hard_kill()
        raise

    # ---- AFTER (guest OFF): the recovered registry image holds the post-
    # ---- reconciliation states (x86 persists PRG6, not PRA1).
    jd = JournalDisk(disk, log=lambda m: print(f"[{TAG}] {m}", flush=True))
    try:
        reg_new, _ = jd.locate_newest(
            KIND_PACKAGE_REGISTRY, payload_magic=b"PRG6",
            must_contain=[ID_CONTROL.encode(), ID_PKG.encode(), ID_GAMMA.encode()],
            min_payload_len=64)
        pra = parse_prg6(reg_new.payload)
        bat.check(entry_state(pra, ID_CONTROL) == PRA1_STATE_ACTIVE
                  and entry_state(pra, ID_PKG) == PRA1_STATE_ROLLED_BACK
                  and entry_state(pra, ID_GAMMA) == PRA1_STATE_ACTIVE,
                  f"AFTER: the recovered image holds control Active, "
                  f"{ID_PKG} RolledBack, gamma Active "
                  f"(C={entry_state(pra, ID_CONTROL)} "
                  f"D={entry_state(pra, ID_PKG)} G={entry_state(pra, ID_GAMMA)})")
        bat.check(pra["snapshot"] == [],
                  f"AFTER: still no previous-active snapshot section "
                  f"(snapshot={pra['snapshot']}) -- no orphan snapshot was ever "
                  "created or left behind")
        bat.check(pra["floors"] == [],
                  f"AFTER: still no floor section for a live id "
                  f"(floors={pra['floors']})")
    finally:
        jd.close()

    return "PASS", ("interrupted rollback pinned at HALT_AT_ROLLBACK via the "
                    "activate-dependency failure (control Active intact, "
                    "dependency package demoted not half-applied, seams disarmed "
                    "after reboot, gamma converged); no orphan snapshot")


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    print(f"[{TAG}] === deterministic interrupted-rollback journey (x86_64) ===", flush=True)

    # IMAGE POLICY: consume the debug-cp image AS BUILT; never rebuild.
    if not os.path.isfile(DEBUG_IMG):
        print(f"[{TAG}] BLOCKED: debug image missing: {DEBUG_IMG}")
        print(f"[{TAG}] Build it with: {DEBUG_REBUILD}")
        return 2
    img_mtime = os.path.getmtime(DEBUG_IMG)
    sources = [
        os.path.join(ROOT, "kernel", "src", "package", "rapp.rs"),
        os.path.join(ROOT, "kernel", "src", "package", "registry.rs"),
        os.path.join(ROOT, "kernel", "src", "package", "fault.rs"),
        os.path.join(ROOT, "kernel", "src", "package", "store.rs"),
        os.path.join(ROOT, "kernel", "src", "serial.rs"),
        os.path.join(ROOT, "kernel", "src", "syscall", "mod.rs"),
    ]
    newer = sorted((os.path.getmtime(s), s) for s in sources if os.path.isfile(s))
    stale = [p for m, p in newer if m > img_mtime]
    if stale:
        print(f"[{TAG}] BLOCKED: {os.path.relpath(DEBUG_IMG, ROOT)} is older than "
              f"{len(stale)} kernel sources under test (newest: {max(newer)[1]}).")
        print(f"[{TAG}] This gate never rebuilds; rebuild deliberately with:")
        print(f"[{TAG}]   {DEBUG_REBUILD}")
        return 2
    img_sha = sha256_file(DEBUG_IMG)
    img_size = os.path.getsize(DEBUG_IMG)
    print(f"[{TAG}] image: {os.path.relpath(DEBUG_IMG, ROOT)} size={img_size} "
          f"sha256={img_sha}", flush=True)

    key = ed25519.Ed25519PrivateKey.generate()
    pub_hex = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    ctx = {
        "key": key,
        "pub_hex": pub_hex,
        # control: small good package, no dependencies
        "pkg_control": sign_rapp(ID_CONTROL, (1, 0, 0), key, payload=PAYLOAD_CONTROL),
        # the failing package: signed v4 with a dependency on an absent id
        "pkg_dep": sign_rapp_v4_dep(ID_PKG, (1, 0, 0), key, PAYLOAD_DEPEND,
                                   [(ID_DEPEND, (1, 0, 0), 0)]),
        # gamma: small good package, no dependencies (convergence)
        "pkg_gamma": sign_rapp(ID_GAMMA, (1, 0, 0), key, payload=PAYLOAD_GAMMA),
    }
    print(f"[{TAG}] {trigger_note()}", flush=True)

    bat = Battery(TAG)
    status, note = "FAIL", "not run"
    try:
        status, note = run_scenario(bat, ctx, OUT_DIR)
        if bat.failures:
            status = "FAIL"
    except (AssertionError, LayoutMismatchError) as exc:
        status, note = "FAIL", str(exc)
        bat.failures.append(str(exc))
    except SystemExit as exc:  # Guest.start() exits 2 when QEMU is missing
        status, note = "BLOCKED", f"QEMU/image unavailable: {exc}"
    except Exception:
        status, note = "FAIL", "unexpected error:\n" + traceback.format_exc()
        bat.failures.append(note)

    print(f"\n[{TAG}] ================= SUMMARY =================", flush=True)
    print(f"[{TAG}] {status:8s} interrupted-rollback seam journey (x86_64)", flush=True)
    print(f"[{TAG}]          {note}", flush=True)
    for f in bat.failures:
        print(f"[{TAG}]          failure: {f}", flush=True)
    print(f"[{TAG}] image sha256 at run start: {img_sha}", flush=True)
    print(
        f"[{TAG}] COVERAGE NOTES (honest):\n"
        f"[{TAG}]   Proven: the rollback seam pins the interrupted-rollback window\n"
        f"[{TAG}]   deterministically via the ACTIVATION dependency failure\n"
        f"[{TAG}]   (stage passes, put succeeds, activate refuses a dependency on\n"
        f"[{TAG}]   an absent package -> rollback_install -> halt); the frozen\n"
        f"[{TAG}]   guest survives the hard kill, boot 2 recovers fail-closed\n"
        f"[{TAG}]   (control Active, dependency rolledback not half-applied, no\n"
        f"[{TAG}]   orphan snapshot, seams disarmed after reboot), and a fresh\n"
        f"[{TAG}]   install converges.\n"
        f"[{TAG}]   NOT proven: hardware power-cut (simulated kill + host page\n"
        f"[{TAG}]   cache); lock-recovery (the halt holds the registry mutex\n"
        f"[{TAG}]   forever by design; hard kill is the only exit); the rollback's\n"
        f"[{TAG}]   own persist path (the halt precedes it); concurrency (single\n"
        f"[{TAG}]   CPU, single queue). This x86 trigger's PUT SUCCEEDED before\n"
        f"[{TAG}]   the activate failure (documented asymmetry; the aarch64\n"
        f"[{TAG}]   record-capacity trick does not transfer -- x86 has InterFS).",
        flush=True)
    if status == "FAIL":
        print(f"[{TAG}] FAILED", flush=True)
        return 1
    if status == "BLOCKED":
        print(f"[{TAG}] BLOCKED", flush=True)
        return 2
    print(f"[{TAG}] PASSED", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
