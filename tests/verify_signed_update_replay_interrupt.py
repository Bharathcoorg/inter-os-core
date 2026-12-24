#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Workstream A adversarial QEMU journey: replay resistance and interrupted
updates on the x86_64 signed-package path (debug-control-plane image).

WHAT THIS IS
    The replay/interruption half of the Workstream A adversarial scope (the
    admission-boundary half is tests/verify_signed_package_adversarial.py).
    It drives the REAL kernel over COM1 on a booted x86_64 guest and pins the
    registry's update semantics with genuinely signed RAPP v2 containers:

    BOOT 1 -- install v1.0.0 through the legacy console commit path.
    BOOT 2 -- the same scratch data disk, after a clean reboot:
        * persistence: the installed record survives the reboot;
        * DOWNGRADE: an older signed version is refused at the kernel
          (REJECT registry activation failed; the installed version stands);
        * SAME-VERSION CONFLICT: the same version with a DIFFERENT payload is
          refused (a replay cannot swap content under a stable version);
        * IDEMPOTENT REPLAY: the same version with the SAME payload is accepted
          as an ordinary re-install -- pinned so a future change to this
          designed behaviour is visible, not silent;
        * AUTHORITY EXPANSION: a newer version that widens the capability set
          is refused (new version: "(1 -> 2)"; same version: "(same version)");
        * SIGNER CHANGE: a newer version signed by a DIFFERENT trusted key is
          refused -- the id stays bound to its signer;
        * UNINSTALL + FLOOR: uninstalling removes the record, then a version
          BELOW the uninstalled floor is refused by name ("below uninstalled
          floor"), while a version EQUAL to the floor reinstalls (the floor is
          a lower bound, not a ban).
    BOOT 3 -- INTERRUPTED TRANSFER: a package transfer is started, half the
      chunks are sent, and QEMU is killed. After the next boot: the guest is
      healthy, the interrupted id is absent, the installed record is intact,
      and the SAME package then installs cleanly (resurrection).
    BOOT 4 -- INTERRUPTED COMMIT: a complete transfer's RAPP_COMMIT is sent
      and QEMU is killed while the kernel may be mid-verify/mid-write. After
      the next boot: the guest is healthy, the id's record is either absent or
      exactly the committed version (never torn or mixed), the other records
      are intact, and a fresh commit converges to a consistent installed
      record whatever the kill landed on.

WHAT THIS DOES NOT PROVE (platform truth)
    * This is a QEMU-verified journey with a SIMULATED abrupt termination
      (qemu-system-x86_64 process kill). It is NOT a hardware power-cut proof:
      the host page cache outlives the killed QEMU process, so the disk state
      the next boot sees is whatever QEMU had written through the host, not
      necessarily what non-volatile media would hold after a real power loss.
      The journal's commit-generation design is what this journey exercises;
      the hardware claim remains open.
    * The kill landing point in BOOT 4 is nondeterministic by design (before
      processing, mid-verify, mid-write, or after commit). The test asserts
      the INVARIANTS that must hold at every landing point -- boot health,
      record consistency, convergence on retry -- not one specific outcome.
      A kernel that tears a record, fails to boot, or leaves the registry
      unreadable after an interrupted commit FAILS this journey, which is the
      point.
    * Ghost-record reconciliation (reconcile_installed_records_with_store)
      currently covers Active ANDROID APK records only (registry.rs skips
      non-Android kinds); a NativeRapp Staged record whose payload never
      landed is not launchable and is not covered by that reconcile pass. This
      journey does not claim otherwise; the observation is reported.

IMAGE POLICY
    The debug-control-plane acceptance image is consumed AS BUILT; this gate
    never rebuilds (a rebuild could mix uncommitted work into the image).
    A missing or stale image is BLOCKED (exit 2) with the rebuild command.
    The boot drive is snapshotted (snapshot=on). The data drive is a FRESH
    scratch file under target/ created per run and deliberately WRITABLE
    (snapshot=off) -- persistence across the four boots is the subject of the
    journey. target/inter-os-data-master.img is never attached, let alone
    written.

RUN
    python tests/verify_signed_update_replay_interrupt.py

    Exit codes: 0 = every case passed, 1 = at least one case failed,
    2 = blocked (missing/stale image, missing QEMU).
"""

import hashlib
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
    find_qemu,
    get_free_port,
    kill_proc_on_port,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEBUG_IMG = os.path.join(ROOT, "target", "verify", "e2e_acceptance", "inter-os-bios-tls-dev.img")
OUT_DIR = os.path.abspath(os.path.join("target", "verify_signed_update_replay_interrupt"))
DEBUG_REBUILD = "set INTEROS_DEBUG_CONTROL_PLANE=1 && python tools/interos.py build acceptance_dev"

SOURCES = [
    os.path.join(ROOT, "kernel", "src", "package", "rapp.rs"),
    os.path.join(ROOT, "kernel", "src", "package", "registry.rs"),
    os.path.join(ROOT, "kernel", "src", "package", "mod.rs"),
    os.path.join(ROOT, "kernel", "src", "package", "revocation.rs"),
    os.path.join(ROOT, "kernel", "src", "package", "store.rs"),
    os.path.join(ROOT, "kernel", "src", "package", "transaction.rs"),
    os.path.join(ROOT, "kernel", "src", "package", "dependency.rs"),
    os.path.join(ROOT, "kernel", "src", "serial.rs"),
    os.path.join(ROOT, "kernel", "src", "syscall", "mod.rs"),
    os.path.join(ROOT, "kernel", "src", "fs", "vfs.rs"),
    os.path.join(ROOT, "kernel", "src", "main.rs"),
    os.path.join(ROOT, "kernel", "Cargo.toml"),
]

SIG_OFFSET = 0x70
SIG_END = 0xB0

ID_A = "com.example.replay.alpha"
ID_B = "com.example.replay.beta"
ID_C = "com.example.replay.gamma"
PUB1 = "replay-dev"
PUB2 = "replay-dev2"

PAYLOAD_1 = b"\x7fELF_PROBE_REPLAY_1"
PAYLOAD_2 = b"\x7fELF_PROBE_REPLAY_2_DIFFERENT"
PAYLOAD_3 = b"\x7fELF_PROBE_REPLAY_3"

R_HOST_INSTALLED = "[RAPP_HOST] INSTALLED"
R_HOST_ACTIVATION_REJECT = "[RAPP_HOST] REJECT registry activation failed"
R_HOST_UNINSTALLED = "[RAPP_HOST] UNINSTALLED"
R_FLOOR_REJECT = "is below uninstalled floor for"
R_AUTH_EXPANSION = "[PACKAGE] update rejected: authority expansion for"
R_TRUSTED = "[RAPP_HOST] TRUSTED publisher="
PANIC_MARKERS = ("PANIC", "Origin:", "Details:", "double fault", "Triple fault")


def pub_of(priv):
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def sign_rapp(package_id, version, priv, *, caps=(15,), payload=PAYLOAD_1):
    """A genuinely signed RAPP v2 container (canonical message = container
    with the signature field zeroed, exactly as production signs)."""
    pub = pub_of(priv)
    pkg = bytearray()
    pkg += b"RAPP"
    pkg += (2).to_bytes(2, "little")
    pkg += (0).to_bytes(2, "little")            # arch x86_64
    pkg += package_id.encode("utf-8").ljust(32, b"\0")[:32]
    pkg += pub
    for part in version:
        pkg += part.to_bytes(2, "little")
    pkg += len(caps).to_bytes(2, "little")
    pkg += hashlib.sha256(payload).digest()
    pkg += b"\0" * 64
    pkg += len(payload).to_bytes(4, "little")
    for c in caps:
        pkg += c.to_bytes(2, "little")
    pkg += payload
    pkg[SIG_OFFSET:SIG_END] = priv.sign(bytes(pkg))
    return bytes(pkg)


def require_image():
    if not os.path.isfile(DEBUG_IMG):
        print(f"[REPLAY] BLOCKED: debug image missing: {DEBUG_IMG}")
        print(f"[REPLAY]        build it with: {DEBUG_REBUILD}")
        sys.exit(2)
    img_mtime = os.path.getmtime(DEBUG_IMG)
    newer = sorted((os.path.getmtime(s), s) for s in SOURCES if os.path.isfile(s))
    stale = [p for m, p in newer if m > img_mtime]
    if stale:
        print(f"[REPLAY] BLOCKED: {os.path.relpath(DEBUG_IMG, ROOT)} is older than "
              f"{len(stale)} kernel sources under test (newest: {max(newer)[1]}).")
        print("[REPLAY]        This gate never rebuilds; rebuild deliberately with:")
        print(f"[REPLAY]        {DEBUG_REBUILD}")
        sys.exit(2)
    print(f"[REPLAY] image freshness OK: {os.path.relpath(DEBUG_IMG, ROOT)}")


class Guest:
    """One boot of the debug image on the shared scratch data disk."""

    def __init__(self, data_disk, log_name):
        self.data_disk = data_disk
        self.log_name = log_name
        self.ser_port = get_free_port()
        self.mon_port = get_free_port()
        self.proc = None
        self.ser = None
        self.reader = None

    def start(self, boot_timeout=240.0):
        qemu = find_qemu("qemu-system-x86_64.exe")
        if not os.path.exists(qemu) and not shutil.which(qemu):
            print("[REPLAY] BLOCKED: qemu-system-x86_64 not found.")
            sys.exit(2)
        args = [
            qemu, "-machine", "q35", "-cpu", "qemu64,+rdrand",
            "-device", "piix3-ide,id=ide",
            # Boot drive: snapshotted, never written.
            "-drive", f"file={DEBUG_IMG},format=raw,if=none,id=bootd,snapshot=on",
            "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
            # Data drive: the run's OWN scratch file, deliberately writable so
            # the journey's reboots share durable state. The canonical master
            # image is not attached.
            "-drive", f"file={self.data_disk},format=raw,if=none,id=datad",
            "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
            "-m", "1024M", "-display", "none",
            "-chardev", f"socket,id=ser0,host=127.0.0.1,port={self.ser_port},server=on,wait=off",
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
        if not self.reader.wait_for("[LAUNCHER USERSPACE] Live launcher online", timeout=boot_timeout):
            self.reader.drain_for(3.0)
            raise AssertionError("guest did not reach the live-launcher prompt")
        self.reader.drain_for(2.0)
        return self

    def send(self, line):
        self.reader.send(line + "\n")

    def stop(self):
        """Normal phase transition: terminate the guest (the same shutdown the
        sibling journeys use) and release the sockets. The journal commits are
        synchronous at commit time, so a terminated guest after an observed
        INSTALLED line leaves the committed state on the scratch disk."""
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
        print(f"[REPLAY] serial log: {path}")


class Battery:
    def __init__(self):
        self.failures = []

    def check(self, cond, msg):
        if cond:
            print(f"[REPLAY] PASS: {msg}", flush=True)
        else:
            print(f"[REPLAY] FAIL: {msg}", flush=True)
            self.failures.append(msg)
        return cond

    def expect(self, reader, needle, msg, timeout=25.0):
        return self.check(reader.wait_for(needle, timeout=timeout),
                          msg + f" (expected {needle!r})")

    def expect_absent_lines(self, logs, needle, msg):
        hits = [l for l in logs if needle in l]
        return self.check(not hits, f"{msg} (found {hits[:2]})")


def legacy_install(bat, guest, pid, pkg, expect_installed=True):
    """RAPP_BEGIN / RAPP_CHUNK* / RAPP_COMMIT; returns the COMMIT response
    wait result. Used for the install and replay cases on the debug image."""
    reader = guest.reader
    guest.send(f"RAPP_BEGIN {pid} {len(pkg)}")
    if not reader.wait_for(f"READY package={pid}", timeout=25.0):
        bat.check(False, f"legacy transfer of {pid} never became READY")
        return False
    for off in range(0, len(pkg), 24):
        c = pkg[off:off + 24]
        guest.send(f"RAPP_CHUNK {off} {c.hex()}")
        if not reader.wait_for(f"CHUNK offset={off}", timeout=25.0):
            bat.check(False, f"legacy chunk {off} of {pid} not acked")
            return False
    guest.send("RAPP_COMMIT")
    return True


def studio_rows(bat, guest, timeout=25.0):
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

    key1 = ed25519.Ed25519PrivateKey.generate()
    key2 = ed25519.Ed25519PrivateKey.generate()  # trusted later; signer-change case

    v1 = sign_rapp(ID_A, (1, 0, 0), key1, payload=PAYLOAD_1)
    v1_conflict = sign_rapp(ID_A, (1, 0, 0), key1, payload=PAYLOAD_2)  # same version, different content
    v09 = sign_rapp(ID_A, (0, 9, 0), key1, payload=PAYLOAD_3)
    v2_expand = sign_rapp(ID_A, (2, 0, 0), key1, caps=(15, 16), payload=PAYLOAD_3)
    v1_expand = sign_rapp(ID_A, (1, 0, 0), key1, caps=(15, 16), payload=PAYLOAD_1)
    v2_signer2 = sign_rapp(ID_A, (2, 0, 0), key2, payload=PAYLOAD_3)
    b_pkg = sign_rapp(ID_B, (1, 0, 0), key1, payload=PAYLOAD_1)
    c_pkg = sign_rapp(ID_C, (1, 0, 0), key1, payload=PAYLOAD_1)

    data_disk = os.path.join(OUT_DIR, "data.img")
    open(data_disk, "wb").truncate(512 * 1024 * 1024)  # fresh scratch; master never attached

    guest = None
    try:
        # ------------------------------------------------------------------
        # BOOT 1: trust + install v1.0.0
        # ------------------------------------------------------------------
        print("\n=== [REPLAY] BOOT 1: install v1.0.0 ===", flush=True)
        guest = Guest(data_disk, "serial_boot1.txt").start()
        guest.send(f"RAPP_TRUST {pub_of(key1).hex()} {PUB1}")
        bat.expect(guest.reader, R_TRUSTED + PUB1, "publisher root installed (boot 1)")
        guest.send(f"RAPP_TRUST {pub_of(key2).hex()} {PUB2}")
        bat.expect(guest.reader, R_TRUSTED + PUB2, "second publisher root installed (boot 1)")

        legacy_install(bat, guest, ID_A, v1)
        bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={ID_A} version=1.0.0",
                   "v1.0.0 installed through the console commit path")
        rows = studio_rows(bat, guest)
        bat.check(rows is not None and row_for(rows, ID_A) is not None
                  and row_for(rows, ID_A)[1] == "1.0.0",
                  f"registry lists {ID_A} 1.0.0 after install (got {row_for(rows, ID_A) if rows else None})")
        guest.save_log()
        guest.stop()  # phase transition; the next boot reopens the scratch disk
        guest = None
        time.sleep(1.0)

        # ------------------------------------------------------------------
        # BOOT 2: persistence + the replay/signer/authority/floor battery
        # ------------------------------------------------------------------
        print("\n=== [REPLAY] BOOT 2: persistence, replay, signer, authority, floor ===", flush=True)
        guest = Guest(data_disk, "serial_boot2.txt").start()
        rows = studio_rows(bat, guest)
        bat.check(rows is not None and row_for(rows, ID_A) is not None
                  and row_for(rows, ID_A)[1] == "1.0.0",
                  f"REBOOT PERSISTENCE: {ID_A} 1.0.0 survives the reboot (got {row_for(rows, ID_A) if rows else None})")

        # Trust roots survived too (they are journalled); a refusal below that
        # is NOT a trust loss -- the positive control proves it.
        legacy_install(bat, guest, ID_A, v1)  # idempotent re-install of the exact bytes
        bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={ID_A} version=1.0.0",
                   "IDEMPOTENT REPLAY: the same version with the same payload re-installs "
                   "(designed behaviour; pinned so a change is visible)")

        # DOWNGRADE at the kernel: older version, same signer, genuinely signed.
        legacy_install(bat, guest, ID_A, v09)
        bat.expect(guest.reader, R_HOST_ACTIVATION_REJECT,
                   "DOWNGRADE: an older signed version is refused at the kernel")
        bat.expect_absent_lines(guest.reader.captured_logs,
                                f"{R_HOST_INSTALLED} id={ID_A} version=0.9.0",
                                "the downgrade never installed")
        rows = studio_rows(bat, guest)
        bat.check(row_for(rows, ID_A) is not None and row_for(rows, ID_A)[1] == "1.0.0",
                  f"installed version stands at 1.0.0 after the downgrade attempt "
                  f"(got {row_for(rows, ID_A) if rows else None})")

        # SAME-VERSION CONFLICT: identical version, different payload bytes.
        legacy_install(bat, guest, ID_A, v1_conflict)
        bat.expect(guest.reader, R_HOST_ACTIVATION_REJECT,
                   "SAME-VERSION CONFLICT: a replay cannot swap content under a stable version")
        rows = studio_rows(bat, guest)
        bat.check(row_for(rows, ID_A) is not None and row_for(rows, ID_A)[1] == "1.0.0",
                  "installed record unchanged after the same-version conflict")

        # AUTHORITY EXPANSION, new version: caps {15} -> {15,16}.
        legacy_install(bat, guest, ID_A, v2_expand)
        bat.expect(guest.reader, R_AUTH_EXPANSION,
                   "AUTHORITY EXPANSION (new version): a wider capability set is refused")
        bat.expect(guest.reader, "(1 -> 2)", "the refusal names the version transition")
        rows = studio_rows(bat, guest)
        bat.check(row_for(rows, ID_A) is not None and row_for(rows, ID_A)[1] == "1.0.0",
                  "installed record unchanged after the authority-expansion attempt")

        # AUTHORITY EXPANSION, same version.
        legacy_install(bat, guest, ID_A, v1_expand)
        bat.expect(guest.reader, R_AUTH_EXPANSION,
                   "AUTHORITY EXPANSION (same version): widening under a stable version is refused")
        bat.expect(guest.reader, "(same version)", "the refusal names the same-version case")

        # SIGNER CHANGE: newer version signed by a DIFFERENT trusted key.
        legacy_install(bat, guest, ID_A, v2_signer2)
        bat.expect(guest.reader, R_HOST_ACTIVATION_REJECT,
                   "SIGNER CHANGE: a newer version from another trusted key is refused")
        bat.expect_absent_lines(guest.reader.captured_logs,
                                f"{R_HOST_INSTALLED} id={ID_A} version=2.0.0",
                                "the signer-change package never installed")
        rows = studio_rows(bat, guest)
        bat.check(row_for(rows, ID_A) is not None and row_for(rows, ID_A)[1] == "1.0.0",
                  "installed record unchanged after the signer-change attempt")

        # UNINSTALL + FLOOR semantics.
        guest.send(f"RAPP_UNINSTALL {ID_A}")
        bat.expect(guest.reader, f"{R_HOST_UNINSTALLED} id={ID_A}",
                   "uninstall succeeded (debug console control)")
        rows = studio_rows(bat, guest)
        bat.check(row_for(rows, ID_A) is None,
                  "registry no longer lists the uninstalled id")

        legacy_install(bat, guest, ID_A, v09)  # 0.9.0 < floor 1.0.0
        bat.expect(guest.reader, R_FLOOR_REJECT,
                   "FLOOR: a version below the uninstalled floor is refused by name")
        bat.expect(guest.reader, R_HOST_ACTIVATION_REJECT,
                   "FLOOR: the refusal also fails the activation")
        rows = studio_rows(bat, guest)
        bat.check(row_for(rows, ID_A) is None,
                  "the below-floor replay did not resurrect the id")

        legacy_install(bat, guest, ID_A, v1)  # equal to the floor: ordinary reinstall
        bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={ID_A} version=1.0.0",
                   "FLOOR: a version equal to the floor reinstalls (the floor bounds, "
                   "it does not ban)")
        no_panics(bat, guest, "no panic markers in the boot-2 log")
        guest.save_log()
        guest.hard_kill()
        guest = None
        time.sleep(1.0)

        # ------------------------------------------------------------------
        # BOOT 3: interrupted transfer -> resurrection
        # ------------------------------------------------------------------
        print("\n=== [REPLAY] BOOT 3: interrupted transfer (kill mid-chunk) ===", flush=True)
        guest = Guest(data_disk, "serial_boot3.txt").start()
        reader = guest.reader
        guest.send(f"RAPP_BEGIN {ID_B} {len(b_pkg)}")
        if not reader.wait_for(f"READY package={ID_B}", timeout=25.0):
            bat.check(False, "interrupted-transfer case: RAPP_BEGIN never became READY")
        else:
            half = len(b_pkg) // 2
            for off in range(0, half, 24):
                c = b_pkg[off:off + 24]
                guest.send(f"RAPP_CHUNK {off} {c.hex()}")
                if not reader.wait_for(f"CHUNK offset={off}", timeout=25.0):
                    break
            # Simulated abrupt termination mid-transfer. The transfer buffer is
            # RAM-only, so nothing may reach the disk from this state.
            guest.hard_kill()
            guest = None
            time.sleep(1.0)

            guest = Guest(data_disk, "serial_boot3b.txt").start()
            rows = studio_rows(bat, guest)
            bat.check(row_for(rows, ID_B) is None,
                       f"INTERRUPTED TRANSFER: {ID_B} is absent after the kill "
                       f"(got {row_for(rows, ID_B) if rows else None})")
            bat.check(row_for(rows, ID_A) is not None and row_for(rows, ID_A)[1] == "1.0.0",
                       "INTERRUPTED TRANSFER: the installed record is intact")
            no_panics(bat, guest, "no panic markers after the interrupted transfer")

            # RESURRECTION: the same package, freshly supplied, installs.
            legacy_install(bat, guest, ID_B, b_pkg)
            bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={ID_B} version=1.0.0",
                       "RESURRECTION: the interrupted package installs cleanly on retry")
            rows = studio_rows(bat, guest)
            bat.check(row_for(rows, ID_B) is not None and row_for(rows, ID_B)[1] == "1.0.0",
                      f"registry lists {ID_B} 1.0.0 after resurrection")
            guest.save_log()
            guest.hard_kill()
            guest = None
            time.sleep(1.0)

        # ------------------------------------------------------------------
        # BOOT 4: interrupted commit -> invariants at every landing point
        # ------------------------------------------------------------------
        print("\n=== [REPLAY] BOOT 4: interrupted commit (kill racing RAPP_COMMIT) ===", flush=True)
        guest = Guest(data_disk, "serial_boot4.txt").start()
        reader = guest.reader
        guest.send(f"RAPP_BEGIN {ID_C} {len(c_pkg)}")
        if not reader.wait_for(f"READY package={ID_C}", timeout=25.0):
            bat.check(False, "interrupted-commit case: RAPP_BEGIN never became READY")
        else:
            for off in range(0, len(c_pkg), 24):
                c = c_pkg[off:off + 24]
                guest.send(f"RAPP_CHUNK {off} {c.hex()}")
                if not reader.wait_for(f"CHUNK offset={off}", timeout=25.0):
                    break
            # Send the commit and kill while the kernel may be verifying or
            # writing. The landing point is nondeterministic by design; the
            # invariants below must hold wherever it lands.
            guest.reader.send(b"RAPP_COMMIT\n")
            time.sleep(0.3)
            guest.hard_kill()
            guest = None
            time.sleep(1.0)

            guest = Guest(data_disk, "serial_boot4b.txt").start()
            rows = studio_rows(bat, guest)
            bat.check(rows is not None, "INTERRUPTED COMMIT: the registry is readable after the kill")
            if rows is not None:
                c_row = row_for(rows, ID_C)
                bat.check(
                    c_row is None or (c_row[1] == "1.0.0"),
                    f"INTERRUPTED COMMIT: {ID_C} is absent or exactly 1.0.0, never torn "
                    f"(got {c_row})")
                bat.check(row_for(rows, ID_A) is not None and row_for(rows, ID_A)[1] == "1.0.0",
                          "INTERRUPTED COMMIT: the other installed record is intact")
                bat.check(row_for(rows, ID_B) is not None and row_for(rows, ID_B)[1] == "1.0.0",
                          "INTERRUPTED COMMIT: the resurrected record is intact")
            no_panics(bat, guest, "no panic markers after the interrupted commit")

            # CONVERGENCE: whatever the kill landed on, a fresh commit of the
            # same bytes leaves one consistent installed record.
            legacy_install(bat, guest, ID_C, c_pkg)
            bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={ID_C} version=1.0.0",
                       "CONVERGENCE: a fresh commit installs {ID_C} 1.0.0 after the interruption")
            rows = studio_rows(bat, guest)
            bat.check(row_for(rows, ID_C) is not None and row_for(rows, ID_C)[1] == "1.0.0",
                      f"registry lists {ID_C} 1.0.0 after convergence")
            no_panics(bat, guest, "no panic markers in the boot-4 log")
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
        print(f"[REPLAY] FAILED ({len(bat.failures)}): " + "; ".join(bat.failures))
        return 1
    print("[REPLAY] PASSED: v1 persisted across reboots; downgrade, same-version content "
          "swap, authority expansion and signer change were all refused at the kernel; "
          "identical replay re-installed idempotently; the uninstalled floor refused an "
          "older version and allowed an equal one; an interrupted transfer and an "
          "interrupted commit each left a healthy, consistent registry that a fresh "
          "supply resurrected. QEMU-verified with a simulated process kill -- not a "
          "hardware power-cut proof.")
    return 0


if __name__ == "__main__":
    sys.exit(main())