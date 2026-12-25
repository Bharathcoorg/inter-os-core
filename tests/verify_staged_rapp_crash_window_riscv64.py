#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Deterministic crash-window journey on RISC-V 64: the NativeRapp install
transaction's stage -> put gap, a simulated power loss inside it, and the next
boot's recovery on the riscv64 signed-package path (debug-control-plane image).

WHAT THIS IS
    The RISC-V sibling of tests/verify_staged_rapp_crash_window.py (x86) and
    tests/verify_staged_rapp_crash_window_aarch64.py. It drives the REAL
    riscv64 kernel over its NS16550 UART on a booted QEMU virt guest and pins
    ONE landing point exactly -- the window the boot reconcile
    (PackageRegistry::reconcile_staged_native_rapp_records) exists to recover
    -- by using the kernel's debug-only fault seam:

      RAPP_FAULT_SEAM arm   arms a RAM-only halt point inside the stage-first
                            install transaction (install_package_candidate, the
                            transaction the syscall-27 arm on this architecture
                            runs) between its stage record commit (journal kind
                            1) and its payload put (journal kind 5);
      RAPP_FAULT_INSTALL    drives that same transaction over a console
                            transfer, so the guest halts AFTER the stage record
                            is durable and BEFORE the payload exists.

    The seam is an explicit halt, not a panic: the guest clears sstatus.SIE
    (`csrci sstatus, 2`) and parks in a `wfi` loop after draining the UART
    transmit path (NS16550 LSR bit 6, TEMT, polled at the DTB-discovered UART
    base + 5). The guest is frozen at the window, the journey verifies the
    QEMU process is alive and the guest is silent, then hard-kills it -- the
    simulated power loss lands exactly in the window. `sbi::shutdown` is
    deliberately NOT used by the kernel seam: it would exit QEMU and skip the
    recovery half of the journey.

    The debug seam is compiled into a SEPARATE ELF built with
    --features debug-control-plane into target/kernel-riscv64-debugcp. RISC-V
    has no flat-image pack step: QEMU boots the ELF directly with `-bios
    default` (OpenSBI), which is how the riscv64 boot gate
    (tests/verify_riscv_boot.py) boots too. This journey does not rebuild and
    does not edit tools/interos.py; the build command is recorded in
    DEBUG_REBUILD for the operator/main agent.

    BOOT 1 -- first-install crash. Trust the publisher, arm the seam, install a
      signed v1.0.0 through the fault-injection transaction; the guest halts at
      HALT_AT_STAGE_COMMIT with the stage record committed and no payload.
      Hard kill.
    BOOT 2 -- recovery of the Staged ghost:
        * the boot log names the demotion ("Reconciled a staged NativeRapp
          record for '<id>'");
        * STUDIO_PKG_LIST shows the id at 1.0.0 with state=rolledback (the
          verb normalizes the registry's rolled-back spelling), and no reply
          anywhere in the journey ever shows the id state=staged;
        * RAPP_LAUNCH for the id fails closed (error=FileNotFound: a
          RolledBack record is not launchable);
        * a BELOW-VERSION re-install (0.9.0) is refused by the kernel's actual
          marker for that state ("[RAPP_HOST] REJECT registry activation
          failed") and NOT by the below-floor marker (the no-record path);
        * re-installing the SAME v1.0.0 converges to INSTALLED (the floor is
          not a ban).
    BOOT 3 -- idempotent healthy boot: a clean reboot changes nothing (the id
      stays 1.0.0 active) and emits no spurious reconcile line. Then the UPDATE
      setup: a second id installs v1.0.0 cleanly, the seam is armed, and a
      signed v2.0.0 update is injected through the same window (stage of v2
      commits over the Active v1, with the v1 record snapshotted as
      previous-active; the guest halts before the v2 payload put). Hard kill.
    BOOT 4 -- recovery of the crashed update:
        * the previous Active last-known-good is PRESERVED (the id lists 1.0.0
          in a run state -- never staged, never rolledback; the boot seed
          restored the snapshotted Active record before the reconcile pass);
        * the staged v2.0.0 candidate was NOT activated (the version stands at
          1.0.0);
        * the seam flag did not survive the crash (RAPP_FAULT_SEAM status reads
          DISARMED -- the flag is RAM-only);
        * a fresh v2.0.0 install converges to INSTALLED 2.0.0.

WHAT THIS DOES NOT PROVE (platform truth)
    * QEMU-verified journey with a SIMULATED abrupt termination
      (qemu-system-riscv64 process kill). It is NOT a hardware power-cut proof:
      the host page cache outlives the killed QEMU process, so the disk state
      the next boot sees is whatever QEMU had written through the host, not
      necessarily what non-volatile media would hold after a real power loss.
      The journal's commit-generation design is what this journey exercises;
      the hardware claim remains open.
    * The landing point is deterministic BECAUSE of the debug fault seam: the
      journey proves the recovery for the seam-armed halt, which sits inside
      the same transaction function the syscall path runs -- stage first, then
      put, then activate, with the same rollback. What is NOT pinned: that a
      real power loss on a production device lands in this window with this
      frequency, and that the seam itself is present on a production device
      (it is not, by design).
    * The below-version refusal in BOOT 2 is asserted by the marker the kernel
      actually emits for a refusal against an existing RolledBack record
      ("[RAPP_HOST] REJECT registry activation failed"; the registry's
      VersionRejected branch prints no marker of its own) plus the ABSENCE of
      the below-floor marker, which belongs to the no-record path.
    * Launch is asserted to FAIL CLOSED on the RolledBack record (the state gate
      refuses before any payload is read), via the RAPP_LAUNCH verb, which is
      debug-control-plane-gated like the other fault verbs on this architecture.

IMAGE POLICY
    The debug-control-plane acceptance ELF is consumed AS BUILT; this gate
    never rebuilds (a rebuild could mix uncommitted work into the image). A
    missing or stale ELF is BLOCKED (exit 2) with the rebuild command. The data
    drive is a FRESH scratch file under target/ created per run and
    deliberately WRITABLE (cache=directsync, no snapshot) -- persistence across
    the four boots is the subject of the journey. The canonical master data
    disk is never attached, let alone written.

RUN
    python tests/verify_staged_rapp_crash_window_riscv64.py

    Exit codes: 0 = every case passed, 1 = at least one case failed,
    2 = blocked (missing/stale ELF, missing QEMU).
"""

import os
import shutil
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

from test_interactive_lifecycle import (  # noqa: E402
    SerialReader,
    get_free_port,
    kill_proc_on_port,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEBUG_ELF = os.path.join(
    ROOT, "target", "kernel-riscv64-debugcp", "riscv64gc-unknown-none-elf",
    "debug", "kernel-riscv64",
)
OUT_DIR = os.path.abspath(os.path.join("target", "verify_staged_rapp_crash_window_riscv64"))

# WHY this exact command: the debug ELF is built into a SEPARATE target dir
# (target/kernel-riscv64-debugcp) so a production build never clobbers it.
# RISC-V needs no pack step -- QEMU `-bios default -kernel <elf>` boots OpenSBI
# which jumps into the ELF's entry. This journey consumes the ELF as built; the
# command below is what the operator/main agent runs to (re)build it.
DEBUG_REBUILD = (
    "CARGO_TARGET_DIR=target/kernel-riscv64-debugcp "
    "cargo build --manifest-path kernel-riscv64/Cargo.toml "
    "--target riscv64gc-unknown-none-elf --features debug-control-plane"
)

# The freshness gate watches every source the seam and the transaction it pins
# are made of -- including the seam module itself, the package wiring, the
# console verbs, the SBI console the marker prints through, the DTB walker the
# UART base comes from, and the trap path the console verbs run under.
SOURCES = [
    os.path.join(ROOT, "kernel-riscv64", "src", "package", "rapp.rs"),
    os.path.join(ROOT, "kernel-riscv64", "src", "package", "registry.rs"),
    os.path.join(ROOT, "kernel-riscv64", "src", "package.rs"),
    os.path.join(ROOT, "kernel-riscv64", "src", "package", "fault.rs"),
    os.path.join(ROOT, "kernel-riscv64", "src", "package", "lifecycle.rs"),
    os.path.join(ROOT, "kernel-riscv64", "src", "package", "launch.rs"),
    os.path.join(ROOT, "kernel-riscv64", "src", "input_queue.rs"),
    os.path.join(ROOT, "kernel-riscv64", "src", "sbi.rs"),
    os.path.join(ROOT, "kernel-riscv64", "src", "fdt.rs"),
    os.path.join(ROOT, "kernel-riscv64", "src", "trap.rs"),
    os.path.join(ROOT, "kernel-riscv64", "src", "main.rs"),
    os.path.join(ROOT, "kernel-riscv64", "Cargo.toml"),
]

ID_A = "com.example.crashwin.alpha"   # first-install crash case
ID_B = "com.example.crashwin.beta"    # crashed-update case
PUB = "crashwin-dev"

PAYLOAD_1 = b"\x7fELF_PROBE_CRASHWIN_1"
PAYLOAD_2 = b"\x7fELF_PROBE_CRASHWIN_2_DIFFERENT"
PAYLOAD_3 = b"\x7fELF_PROBE_CRASHWIN_3"

# RISC-V containers: the manifest's arch field must be 2 (Riscv64) or the arch
# gate refuses with "architecture does not match" before the transaction
# starts. The x86 helper hard-codes 0 and the aarch64 sibling 1; this helper
# sets the riscv64 enum value (verified against
# kernel-riscv64/src/package/rapp.rs: RappArch::Riscv64 = 2). The container
# layout and the signature offset are identical to the aarch64 sibling:
# RAPP_SIGNATURE_OFFSET 0x70, 64 signature bytes ending at 0xB0.
SIG_OFFSET = 0x70
SIG_END = 0xB0

R_HOST_INSTALLED = "[RAPP_HOST] INSTALLED"
R_HOST_ACTIVATION_REJECT = "[RAPP_HOST] REJECT registry activation failed"
R_FLOOR_REJECT = "is below uninstalled floor for"
R_RECONCILED_STAGED = "Reconciled a staged NativeRapp record for"
R_SEAM_ARMED = "[RAPP_FAULT] SEAM ARMED"
R_SEAM_DISARMED = "[RAPP_FAULT] SEAM DISARMED"
R_SEAM_PRODUCTION_REJECT = "[RAPP_FAULT] REJECT production fault seam"
R_HALT_AT_STAGE = "[RAPP_FAULT] HALT_AT_STAGE_COMMIT"
R_FAULT_COMMITTED = "[RAPP_FAULT] INSTALL COMMITTED"
R_FAULT_FAILED = "[RAPP_FAULT] INSTALL FAILED"
R_LAUNCH_FAILED = "[RAPP_HOST] LAUNCH_FAILED"
R_LAUNCHED = "[RAPP_HOST] LAUNCHED"

# RISC-V boot marker. The riscv64 kernel prints this after PID1 and the
# userspace lifecycle loop is up (pinned by tests/verify_riscv_boot.py). It is
# the reliable "userspace is serving console commands" point on this
# architecture, same as the aarch64 sibling's marker.
R_BOOT_MARKER = "[PID1] Service registry observed; userspace lifecycle loop active."

PANIC_MARKERS = ("PANIC", "Origin:", "Details:", "double fault", "Triple fault")

# A run-state token: what STUDIO_PKG_LIST reports for an Active record that is
# not a transaction fact. "staged"/"rolledback" are the transaction states this
# journey must never see for a recovered record.
RUN_STATES = ("active", "backgrounded", "not-running", "exited")


def find_qemu():
    for candidate in (
        os.environ.get("QEMU_RISCV64"),
        shutil.which("qemu-system-riscv64"),
        shutil.which("qemu-system-riscv64.exe"),
        r"C:\Program Files\qemu\qemu-system-riscv64.exe",
        os.path.expanduser(r"~\qemu\qemu-system-riscv64.exe"),
        "/usr/bin/qemu-system-riscv64",
        "/usr/local/bin/qemu-system-riscv64",
    ):
        if candidate and os.path.exists(candidate):
            return candidate
    return None


def pub_of(priv):
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def sign_rapp(package_id, version, priv, *, caps=(15,), payload=PAYLOAD_1):
    """A genuinely signed riscv64 RAPP v2 container (canonical message =
    container with the signature field zeroed, exactly as production signs)."""
    pub = pub_of(priv)
    pkg = bytearray()
    pkg += b"RAPP"
    pkg += (2).to_bytes(2, "little")
    pkg += (2).to_bytes(2, "little")            # arch riscv64 (RappArch::Riscv64)
    pkg += package_id.encode("utf-8").ljust(32, b"\0")[:32]
    pkg += pub
    for part in version:
        pkg += part.to_bytes(2, "little")
    pkg += len(caps).to_bytes(2, "little")
    pkg += __import__("hashlib").sha256(payload).digest()
    pkg += b"\0" * 64
    pkg += len(payload).to_bytes(4, "little")
    for c in caps:
        pkg += c.to_bytes(2, "little")
    pkg += payload
    pkg[SIG_OFFSET:SIG_END] = priv.sign(bytes(pkg))
    return bytes(pkg)


def require_image():
    if not os.path.isfile(DEBUG_ELF):
        print(f"[CRASHWINRV] BLOCKED: debug ELF missing: {DEBUG_ELF}")
        print(f"[CRASHWINRV]        build it with: {DEBUG_REBUILD}")
        sys.exit(2)
    elf_mtime = os.path.getmtime(DEBUG_ELF)
    newer = sorted((os.path.getmtime(s), s) for s in SOURCES if os.path.isfile(s))
    stale = [p for m, p in newer if m > elf_mtime]
    if stale:
        print(f"[CRASHWINRV] BLOCKED: {os.path.relpath(DEBUG_ELF, ROOT)} is older than "
              f"{len(stale)} kernel sources under test (newest: {max(newer)[1]}).")
        print("[CRASHWINRV]        This gate never rebuilds; rebuild deliberately with:")
        print(f"[CRASHWINRV]        {DEBUG_REBUILD}")
        sys.exit(2)
    print(f"[CRASHWINRV] ELF freshness OK: {os.path.relpath(DEBUG_ELF, ROOT)}")


class Guest:
    """One boot of the debug-cp ELF on QEMU virt; serial logs land in THIS
    journey's OUT_DIR, not the sibling journeys'."""

    def __init__(self, data_disk, log_name):
        self.data_disk = data_disk
        self.log_name = log_name
        self.ser_port = get_free_port()
        self.mon_port = get_free_port()
        self.proc = None
        self.ser = None
        self.reader = None

    def start(self, boot_timeout=120.0):
        qemu = find_qemu()
        if qemu is None:
            print("[CRASHWINRV] BLOCKED: qemu-system-riscv64 not found.")
            sys.exit(2)
        # The ELF boots directly under OpenSBI (-bios default), exactly like the
        # riscv64 boot gate. The data drive is the run's OWN fresh scratch
        # file, writable (cache=directsync, no snapshot) so the journey's
        # reboots share durable state. The canonical master image is not
        # attached.
        args = [
            qemu, "-M", "virt", "-cpu", "rv64", "-m", "1024M", "-smp", "1",
            "-bios", "default",
            "-kernel", DEBUG_ELF,
            "-drive", f"file={self.data_disk},format=raw,if=none,id=datad,cache=directsync",
            "-device", "virtio-blk-device,drive=datad",
            "-display", "none",
            "-chardev", f"socket,id=ser0,host=127.0.0.1,port={self.ser_port},server=on,wait=off,logfile={os.path.join(OUT_DIR, 'serial_full_' + self.log_name)}",
            "-serial", "chardev:ser0",
            "-chardev", f"socket,id=mon0,host=127.0.0.1,port={self.mon_port},server=on,wait=off",
            "-mon", "chardev=mon0,mode=readline", "-no-reboot",
        ]
        kill_proc_on_port(self.ser_port)
        kill_proc_on_port(self.mon_port)
        time.sleep(0.5)
        self.proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        time.sleep(0.5)
        self.ser = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.ser.settimeout(5.0)
        for _ in range(60):
            try:
                self.ser.connect(("127.0.0.1", self.ser_port))
                break
            except OSError:
                if self.proc.poll() is not None:
                    raise AssertionError("QEMU exited during boot")
                time.sleep(0.5)
        else:
            raise AssertionError("could not connect to the guest serial socket")
        self.ser.settimeout(0.5)
        self.reader = SerialReader(self.ser)
        if not self.reader.wait_for(R_BOOT_MARKER, timeout=boot_timeout):
            self.reader.drain_for(3.0)
            raise AssertionError("guest did not reach the riscv64 userspace lifecycle loop")
        self.reader.drain_for(2.0)
        return self

    def send(self, line):
        """Sends one console command. A guest that died mid-journey surfaces
        here as a dead QEMU process or a reset socket: the kernel's panic
        handler ends with an SBI shutdown, so a panic exits QEMU and closes
        the serial chardev. Characterize that instead of leaking a raw
        traceback -- the subject of the journey is the crash WINDOW, and a
        kernel panic anywhere else is a distinct (and reportable) failure."""
        verb = line.split()[0] if line.split() else line
        if self.proc is not None and self.proc.poll() is not None:
            raise AssertionError(
                f"guest QEMU process is already dead before sending {verb!r} "
                f"(exit code {self.proc.returncode}) -- the kernel likely panicked "
                "mid-journey; see the serial_full log in OUT_DIR"
            )
        try:
            self.reader.send(line + "\n")
        except ConnectionError as exc:
            raise AssertionError(
                f"guest serial socket died while sending {verb!r} ({exc!r}) -- the "
                "kernel likely panicked mid-journey (the panic handler exits QEMU); "
                "see the serial_full log in OUT_DIR"
            ) from exc

    def stop(self):
        """Normal phase transition: terminate the guest and release the sockets.
        The journal commits are synchronous at commit time, so a terminated
        guest after an observed INSTALLED line leaves the committed state on
        the scratch disk."""
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except Exception:
            pass
        try:
            self.ser.close()
        except Exception:
            pass

    def hard_kill(self):
        """Simulated abrupt termination: kill the QEMU process, no handshake.
        Used ONLY where the journey's subject is the interruption itself."""
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
        try:
            self.proc.wait(timeout=10)
        except Exception:
            pass
        try:
            self.ser.close()
        except Exception:
            pass

    def save_log(self):
        path = os.path.join(OUT_DIR, self.log_name)
        with open(path, "w", encoding="utf-8", errors="replace") as fh:
            fh.write("\n".join(self.reader.captured_logs) + "\n")
        print(f"[CRASHWINRV] serial log: {path}")


def full_log_text(guest):
    """Full QEMU-captured serial for this boot (serial_full_<name>.log). QEMU logs
    every serial byte the chardev sees, including early-boot output the live socket
    reader may have joined mid-stream, so the boot-time reconcile/recovery lines that
    precede the marker are present here even when the live reader missed them.
    Returns '' when the logfile is absent (e.g. a build without the logfile option)."""
    path = os.path.join(OUT_DIR, "serial_full_" + guest.log_name)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


class Battery:
    def __init__(self):
        self.failures = []

    def check(self, cond, msg):
        if cond:
            print(f"[CRASHWINRV] PASS: {msg}", flush=True)
        else:
            print(f"[CRASHWINRV] FAIL: {msg}", flush=True)
            self.failures.append(msg)
        return cond

    def expect(self, reader, needle, msg, timeout=45.0):
        return self.check(reader.wait_for(needle, timeout=timeout),
                          msg + f" (expected {needle!r})")

    def expect_absent_lines(self, logs, needle, msg):
        hits = [l for l in logs if needle in l]
        return self.check(not hits, f"{msg} (found {hits[:2]})")


def upload(bat, guest, pid, pkg):
    """RAPP_BEGIN / RAPP_CHUNK* only -- the transfer half of a legacy install.
    The commit and fault-injection installs consume the same RAM buffer."""
    reader = guest.reader
    guest.send(f"RAPP_BEGIN {pid} {len(pkg)}")
    if not reader.wait_for(f"READY package={pid}", timeout=45.0):
        bat.check(False, f"transfer of {pid} never became READY")
        return False
    for off in range(0, len(pkg), 24):
        c = pkg[off:off + 24]
        guest.send(f"RAPP_CHUNK {off} {c.hex()}")
        if not reader.wait_for(f"CHUNK offset={off}", timeout=45.0):
            bat.check(False, f"chunk {off} of {pid} not acked")
            return False
    return True


def legacy_install(bat, guest, pid, pkg):
    """RAPP_BEGIN / RAPP_CHUNK* / RAPP_COMMIT through the console commit path."""
    if not upload(bat, guest, pid, pkg):
        return False
    guest.send("RAPP_COMMIT")
    return True


def fault_install(bat, guest, pid):
    """RAPP_FAULT_INSTALL: the stage-first transaction over the transfer.
    Returns the wait result for the HALT marker -- the proof the guest reached
    the window (stage record committed, payload put not started)."""
    reader = guest.reader
    guest.send("RAPP_FAULT_INSTALL")
    reached = reader.wait_for(f"{R_HALT_AT_STAGE} id={pid}", timeout=60.0)
    bat.check(reached,
              f"FAULT INSTALL {pid}: guest reached the crash window "
              f"(stage committed, put not started)")
    return reached


def guest_halted_not_running(bat, guest, msg, quiet_seconds=2.0):
    """The seam halts; it does not exit and it does not keep running. The QEMU
    process must still be alive (the journey's hard kill is the simulated power
    loss) and the guest must be silent (frozen at the window, not progressing
    toward the payload put)."""
    bat.check(guest.proc is not None and guest.proc.poll() is None,
              f"{msg}: QEMU process still alive after the halt (a halt, not an exit)")
    guest.reader.drain_for(quiet_seconds)
    n1 = len(guest.reader.captured_logs)
    guest.reader.drain_for(quiet_seconds)
    n2 = len(guest.reader.captured_logs)
    bat.check(n1 == n2,
              f"{msg}: guest produced no output for {quiet_seconds}s "
              f"(frozen at the window; {n2 - n1} new lines)")


def row_never_staged(bat, guest, pid, msg):
    """No STUDIO_PKG_LIST reply in this boot's log may ever show the id
    state=staged -- the demoted ghost must read rolledback, and a recovered
    update must read a run state, never the pending-install token."""
    hits = [l for l in guest.reader.captured_logs
            if f"id={pid}" in l and "state=staged" in l]
    return bat.check(not hits, f"{msg} (found {hits[:2]})")


def studio_rows(bat, guest, timeout=45.0):
    reader = guest.reader
    start = len(reader.captured_logs)
    guest.send("STUDIO_PKG_LIST")
    if not reader.wait_for("[STUDIO_PKG] END", timeout=timeout):
        bat.check(False, "STUDIO_PKG_LIST did not answer")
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


def row_for(rows, pid):
    return next((r for r in rows if r[0] == pid), None)


def no_panics(bat, guest, msg):
    hits = [l for l in guest.reader.captured_logs if any(m in l for m in PANIC_MARKERS)]
    return bat.check(not hits, f"{msg} ({hits[:2]})")


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    require_image()
    bat = Battery()

    key = ed25519.Ed25519PrivateKey.generate()

    v1 = sign_rapp(ID_A, (1, 0, 0), key, payload=PAYLOAD_1)
    v09 = sign_rapp(ID_A, (0, 9, 0), key, payload=PAYLOAD_3)  # below-version replay
    b1 = sign_rapp(ID_B, (1, 0, 0), key, payload=PAYLOAD_1)
    b2 = sign_rapp(ID_B, (2, 0, 0), key, payload=PAYLOAD_2)   # update candidate, same caps

    # Per-run scratch disk: another journey instance started on the same host
    # must never truncate the image this run boots from (a shared fixed path
    # lets a sibling run zero the file under a live guest, which surfaces as
    # wild faults mid-boot).
    data_disk = os.path.join(OUT_DIR, f"data-{os.getpid()}.img")
    open(data_disk, "wb").truncate(512 * 1024 * 1024)  # fresh scratch; master never attached

    guest = None
    try:
        # ------------------------------------------------------------------
        # BOOT 1: first-install crash -- halt inside the stage -> put window
        # ------------------------------------------------------------------
        print("\n=== [CRASHWINRV] BOOT 1: first-install crash window injection ===", flush=True)
        guest = Guest(data_disk, "serial_boot1.txt").start()
        guest.send(f"RAPP_TRUST {pub_of(key).hex()} {PUB}")
        bat.expect(guest.reader, f"[RAPP_HOST] TRUSTED publisher={PUB}",
                   "publisher root installed (boot 1)")

        # Feature-build assertion: the status verb answers from the RAM-only
        # flag (DISARMED on every fresh boot), and the production REJECT string
        # never appears -- a production build refuses the verb by name and
        # carries no fault module at all.
        guest.send("RAPP_FAULT_SEAM status")
        bat.expect(guest.reader, R_SEAM_DISARMED,
                   "feature-build assertion: SEAM status answers DISARMED "
                   "(the debug-control-plane verb is live, not the production REJECT)")

        guest.send("RAPP_FAULT_SEAM arm")
        bat.expect(guest.reader, R_SEAM_ARMED, "fault seam armed (boot 1)")

        bat.expect_absent_lines(guest.reader.captured_logs, R_SEAM_PRODUCTION_REJECT,
                                "BOOT 1: the image answers the seam verbs, so it is the "
                                "debug-control-plane build (production would reject by name)")

        if upload(bat, guest, ID_A, v1):
            fault_install(bat, guest, ID_A)
            bat.expect_absent_lines(guest.reader.captured_logs, R_FAULT_COMMITTED,
                                    "the halted install never reached its commit reply")
            bat.expect_absent_lines(guest.reader.captured_logs, R_FAULT_FAILED,
                                    "the halted install never reached a failure reply either "
                                    "(it is parked at the window, not unwound)")
            guest_halted_not_running(bat, guest, f"BOOT 1 halt ({ID_A})")
        guest.save_log()
        guest.hard_kill()  # simulated power loss: exactly inside the window
        guest = None
        time.sleep(1.0)

        # ------------------------------------------------------------------
        # BOOT 2: recovery of the Staged ghost + the replay battery
        # ------------------------------------------------------------------
        print("\n=== [CRASHWINRV] BOOT 2: Staged-ghost recovery, floor, convergence ===", flush=True)
        guest = Guest(data_disk, "serial_boot2.txt").start()
        _reconciled = f"{R_RECONCILED_STAGED} '{ID_A}'"
        _full = full_log_text(guest)
        bat.check(_reconciled in _full or any(_reconciled in l for l in guest.reader.captured_logs),
                  "RECOVERY: the boot demoted the unbindable Staged ghost to RolledBack "
                  f"(expected {_reconciled!r})")
        no_panics(bat, guest, "no panic markers in the boot-2 log")

        rows = studio_rows(bat, guest)
        row_a = row_for(rows, ID_A) if rows else None
        bat.check(row_a is not None and row_a[1] == "1.0.0" and row_a[2] == "rolledback",
                  f"RECOVERY: {ID_A} lists 1.0.0 state=rolledback after the crash "
                  f"(got {row_a})")
        row_never_staged(bat, guest, ID_A, "RECOVERY: no reply ever shows the ghost staged")

        # FAIL CLOSED: a RolledBack record is not launchable. The state gate
        # refuses before any payload is read, so the refusal is deterministic.
        guest.send(f"RAPP_LAUNCH {ID_A}")
        bat.expect(guest.reader, f"{R_LAUNCH_FAILED} id={ID_A} error=FileNotFound",
                   "FAIL CLOSED: RAPP_LAUNCH of the demoted ghost is refused")
        bat.expect_absent_lines(guest.reader.captured_logs, f"{R_LAUNCHED} id={ID_A}",
                                "the demoted ghost never launched")

        # BELOW-VERSION REPLAY against the RolledBack record. The kernel's
        # actual marker for this state is the generic activation refusal (the
        # registry's VersionRejected branch prints no marker of its own); the
        # below-floor marker belongs to the NO-RECORD path and must NOT appear.
        legacy_install(bat, guest, ID_A, v09)
        bat.expect(guest.reader, R_HOST_ACTIVATION_REJECT,
                   "BELOW-VERSION: the 0.9.0 replay against the RolledBack record is refused")
        bat.expect_absent_lines(guest.reader.captured_logs, R_FLOOR_REJECT,
                                "BELOW-VERSION: the refusal is NOT the below-floor marker "
                                "(that is the no-record path; a record exists here)")
        rows = studio_rows(bat, guest)
        row_a = row_for(rows, ID_A) if rows else None
        bat.check(row_a is not None and row_a[1] == "1.0.0" and row_a[2] == "rolledback",
                  f"BELOW-VERSION: the record stands at rolledback 1.0.0 (got {row_a})")
        row_never_staged(bat, guest, ID_A, "BELOW-VERSION: no reply ever shows the record staged")

        # CONVERGENCE: the same v1.0.0 re-installs (the floor bounds, it does
        # not ban): the demoted record re-stages and activates.
        legacy_install(bat, guest, ID_A, v1)
        bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={ID_A} version=1.0.0",
                   "CONVERGENCE: re-installing the same package reaches INSTALLED")
        rows = studio_rows(bat, guest)
        row_a = row_for(rows, ID_A) if rows else None
        bat.check(row_a is not None and row_a[1] == "1.0.0" and row_a[2] in RUN_STATES,
                  f"CONVERGENCE: {ID_A} lists 1.0.0 in a run state (got {row_a})")
        row_never_staged(bat, guest, ID_A, "CONVERGENCE: no reply ever shows the record staged")
        no_panics(bat, guest, "no panic markers after the boot-2 battery")
        guest.save_log()
        guest.stop()  # clean phase transition; the next boot reopens the scratch disk
        guest = None
        time.sleep(1.0)

        # ------------------------------------------------------------------
        # BOOT 3: idempotent healthy boot + the crashed-update injection
        # ------------------------------------------------------------------
        print("\n=== [CRASHWINRV] BOOT 3: idempotent healthy boot, update crash ===", flush=True)
        guest = Guest(data_disk, "serial_boot3.txt").start()
        bat.expect_absent_lines(guest.reader.captured_logs, R_RECONCILED_STAGED,
                                "IDEMPOTENT BOOT: no spurious staged-ghost reconcile line "
                                "on a healthy boot")
        rows = studio_rows(bat, guest)
        row_a = row_for(rows, ID_A) if rows else None
        bat.check(row_a is not None and row_a[1] == "1.0.0" and row_a[2] in RUN_STATES,
                  f"IDEMPOTENT BOOT: the clean reboot changed nothing ({ID_A} stands "
                  f"at 1.0.0 in a run state; got {row_a})")
        row_never_staged(bat, guest, ID_A, "IDEMPOTENT BOOT: no reply ever shows the id staged")
        no_panics(bat, guest, "no panic markers in the boot-3 log")

        # Update setup: v1.0.0 of a second id installs cleanly (the seam is
        # disarmed on every boot -- the flag is RAM-only).
        legacy_install(bat, guest, ID_B, b1)
        bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={ID_B} version=1.0.0",
                   "UPDATE SETUP: v1.0.0 installed cleanly (boot 3)")

        guest.send("RAPP_FAULT_SEAM arm")
        bat.expect(guest.reader, R_SEAM_ARMED, "fault seam armed for the update crash (boot 3)")
        if upload(bat, guest, ID_B, b2):
            fault_install(bat, guest, ID_B)
            bat.expect_absent_lines(guest.reader.captured_logs, R_FAULT_COMMITTED,
                                    "the halted update never reached its commit reply")
            guest_halted_not_running(bat, guest, f"BOOT 3 halt ({ID_B})")
        guest.save_log()
        guest.hard_kill()  # simulated power loss inside the update's window
        guest = None
        time.sleep(1.0)

        # ------------------------------------------------------------------
        # BOOT 4: recovery of the crashed update
        # ------------------------------------------------------------------
        print("\n=== [CRASHWINRV] BOOT 4: crashed-update recovery ===", flush=True)
        guest = Guest(data_disk, "serial_boot4.txt").start()
        bat.expect_absent_lines(guest.reader.captured_logs,
                                f"{R_RECONCILED_STAGED} '{ID_B}'",
                                "UPDATE RECOVERY: the seed restored the snapshotted Active "
                                "last-known-good before the reconcile pass, so no demotion "
                                "line is emitted for the crashed update")
        no_panics(bat, guest, "no panic markers in the boot-4 log")

        # The seam flag is RAM-only: it did not survive the crash. The status
        # verb answers DISARMED (never the production REJECT line -- the same
        # feature-build assertion as BOOT 1, re-proven after the crash).
        guest.send("RAPP_FAULT_SEAM status")
        bat.expect(guest.reader, R_SEAM_DISARMED,
                   "UPDATE RECOVERY: the fault seam did not survive the crash (RAM-only)")
        bat.expect_absent_lines(guest.reader.captured_logs, R_SEAM_PRODUCTION_REJECT,
                                "UPDATE RECOVERY: the status verb still answers in this "
                                "debug build (no production REJECT line)")

        rows = studio_rows(bat, guest)
        row_b = row_for(rows, ID_B) if rows else None
        bat.check(row_b is not None and row_b[1] == "1.0.0" and row_b[2] in RUN_STATES,
                  f"UPDATE RECOVERY: the Active last-known-good is PRESERVED at 1.0.0 in a "
                  f"run state and the staged v2.0.0 candidate was NOT activated (got {row_b})")
        row_never_staged(bat, guest, ID_B,
                         "UPDATE RECOVERY: no reply ever shows the crashed candidate staged")
        row_a = row_for(rows, ID_A) if rows else None
        bat.check(row_a is not None and row_a[1] == "1.0.0" and row_a[2] in RUN_STATES,
                  f"UPDATE RECOVERY: the first-install id is unaffected (got {row_a})")

        # CONVERGENCE: a fresh v2.0.0 install completes the update.
        legacy_install(bat, guest, ID_B, b2)
        bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={ID_B} version=2.0.0",
                   "UPDATE CONVERGENCE: the fresh v2.0.0 install reaches INSTALLED")
        rows = studio_rows(bat, guest)
        row_b = row_for(rows, ID_B) if rows else None
        bat.check(row_b is not None and row_b[1] == "2.0.0" and row_b[2] in RUN_STATES,
                  f"UPDATE CONVERGENCE: {ID_B} lists 2.0.0 in a run state (got {row_b})")
        no_panics(bat, guest, "no panic markers after the boot-4 battery")
        guest.save_log()
    except AssertionError as exc:
        bat.check(False, f"journey aborted: {exc}")
    finally:
        if guest is not None:
            try:
                guest.save_log()
            except Exception:
                pass
            guest.hard_kill()

    print()
    if bat.failures:
        print(f"[CRASHWINRV] FAILED ({len(bat.failures)}): " + "; ".join(bat.failures))
        return 1
    print("[CRASHWINRV] PASSED: a deterministic halt inside the stage -> put window of the "
          "stage-first install transaction on riscv64, followed by a simulated power loss, "
          "left the next boot recovering exactly as designed: the unbindable Staged ghost "
          "was demoted to RolledBack (never reported staged), failed closed at launch, "
          "refused a below-version replay by the kernel's actual marker for that state "
          "(not the no-record floor marker), and converged to INSTALLED on re-install; a "
          "clean reboot changed nothing and emitted no reconcile line; a crashed update "
          "preserved the Active last-known-good, never activated the staged candidate, and "
          "converged on a fresh install. QEMU-verified with a simulated process kill -- "
          "not a hardware power-cut proof.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
