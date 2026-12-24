#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Deterministic crash-window journey: the NativeRapp install transaction's
stage -> put gap, a simulated power loss inside it, and the next boot's
recovery on the x86_64 signed-package path (debug-control-plane image).

WHAT THIS IS
    The sibling of tests/verify_signed_update_replay_interrupt.py's BOOT 4
    (interrupted commit), made deterministic. That journey kills QEMU while a
    RAPP_COMMIT may land anywhere before/during/mid/after the commit, and
    asserts the invariants at every landing point. This journey pins ONE
    landing point exactly -- the window the boot reconcile
    (PackageRegistry::reconcile_staged_native_rapp_records, commit 7e283f6b)
    exists to recover -- by using the kernel's debug-only fault seam:

      RAPP_FAULT_SEAM arm   arms a RAM-only halt point inside the stage-first
                            install transaction (commit_verified_rapp_install,
                            the syscall-27 transaction) between its stage
                            record commit (journal kind 1) and its payload put
                            (journal kind 5);
      RAPP_FAULT_INSTALL    drives that same transaction over a console
                            transfer, running the RAPP_COMMIT verification
                            chain first, so the guest halts AFTER the stage
                            record is durable and BEFORE the payload exists.

    The halt is not a panic (no panic marker, no panic policy): the guest is
    frozen at the window, the journey verifies the QEMU process is alive and
    the guest is silent, then hard-kills it -- the simulated power loss lands
    exactly in the window. The next boot must then recover:

    BOOT 1 -- first-install crash. Trust the publisher, arm the seam, install
      a signed v1.0.0 through the fault-injection transaction; the guest
      halts at HALT_AT_STAGE_COMMIT with the stage record committed and no
      payload. Hard kill.
    BOOT 2 -- recovery of the Staged ghost:
        * the boot log names the demotion ("Reconciled a staged NativeRapp
          record for '<id>'");
        * STUDIO_PKG_LIST shows the id at 1.0.0 with state=rolledback, and
          no STUDIO_PKG_LIST reply anywhere in the journey ever shows the id
          state=staged;
        * RAPP_LAUNCH for the id fails closed (error=FileNotFound: a
          RolledBack record is not launchable);
        * a BELOW-VERSION re-install (0.9.0) is refused by the kernel's
          actual marker for this state -- "[RAPP_HOST] REJECT registry
          activation failed" -- and NOT by the below-floor marker, which is
          the no-record path's marker and must not appear while the
          RolledBack record exists; the record stands at rolledback 1.0.0;
        * re-installing the SAME v1.0.0 converges to INSTALLED (the demoted
          record re-stages and activates; the floor is not a ban);
    BOOT 3 -- idempotent healthy boot: a clean reboot changes nothing (the id
      stays 1.0.0 active) and emits no spurious "Reconciled a staged
      NativeRapp" line. Then the UPDATE setup: a second id installs v1.0.0
      cleanly, the seam is armed, and a signed v2.0.0 update is injected
      through the same window (stage of v2 commits over the Active v1, with
      the v1 record snapshotted as previous-active; the guest halts before
      the v2 payload put). Hard kill.
    BOOT 4 -- recovery of the crashed update:
        * the previous Active last-known-good is PRESERVED: the id lists
          1.0.0 in a run state -- never staged, never rolledback (the boot
          seed restored the snapshotted Active record before the reconcile
          pass ran, so no demotion line is emitted for it either);
        * the staged v2.0.0 candidate was NOT activated (the version stands
          at 1.0.0);
        * the seam flag did not survive the crash (RAPP_FAULT_SEAM status
          reads DISARMED -- the flag is RAM-only);
        * a fresh v2.0.0 install converges to INSTALLED 2.0.0.

WHAT THIS DOES NOT PROVE (platform truth)
    * Same as the sibling journey: this is a QEMU-verified journey with a
      SIMULATED abrupt termination (qemu-system-x86_64 process kill). It is
      NOT a hardware power-cut proof: the host page cache outlives the killed
      QEMU process, so the disk state the next boot sees is whatever QEMU had
      written through the host, not necessarily what non-volatile media would
      hold after a real power loss. The journal's commit-generation design is
      what this journey exercises; the hardware claim remains open.
    * The landing point is deterministic BECAUSE of the debug fault seam:
      the journey proves the recovery for the seam-armed halt, which sits
      inside the same transaction function (commit_verified_rapp_install) the
      syscall-27 path runs -- stage first, then put, then activate, with the
      same rollback. What is NOT pinned: that a real power loss on a
      production device lands in this window with this frequency (it lands
      wherever the hardware stops; the window is one of its possible
      locations), and that the seam itself -- a debug-control-plane-only
      halt point, compiled out of production images -- is present on a
      production device (it is not, by design).
    * The below-version refusal in BOOT 2 is asserted by the marker the
      kernel actually emits for a refusal against an existing RolledBack
      record ("[RAPP_HOST] REJECT registry activation failed"; the registry's
      VersionRejected branch prints no marker of its own) plus the ABSENCE of
      the below-floor marker, which belongs to the no-record path. The
      journey does not claim a RolledBack-specific registry marker exists --
      none does.
    * Launch is asserted to FAIL CLOSED on the RolledBack record (the state
      gate refuses before any payload is read). The update case (BOOT 4)
      asserts the last-known-good RECORD is preserved and the candidate is
      not activated; it does not assert the restored v1 launches, because
      the journey's probe payload is not a loadable ELF and a launch would
      fail at the ELF loader for a reason unrelated to the recovery.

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
    python tests/verify_staged_rapp_crash_window.py

    Exit codes: 0 = every case passed, 1 = at least one case failed,
    2 = blocked (missing/stale image, missing QEMU).
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

# The sibling journey owns the helpers this journey reuses verbatim: the
# signed-container builder, the Guest/Battery harness (subclassed below only
# to re-point the log directory and the reply tag -- Guest is the
# test_interactive_lifecycle SerialReader/find_qemu/get_free_port/
# kill_proc_on_port harness), the console transfer + commit driver, and the
# registry-row parsers.
import verify_signed_update_replay_interrupt as replay  # noqa: E402
from verify_signed_update_replay_interrupt import (  # noqa: E402
    legacy_install,
    no_panics,
    row_for,
    sign_rapp,
    studio_rows,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEBUG_IMG = os.path.join(ROOT, "target", "verify", "e2e_acceptance", "inter-os-bios-tls-dev.img")
OUT_DIR = os.path.abspath(os.path.join("target", "verify_staged_rapp_crash_window"))
DEBUG_REBUILD = "set INTEROS_DEBUG_CONTROL_PLANE=1 && python tools/interos.py build acceptance_dev"

# The freshness gate watches every source the fault seam and the transaction
# it pins are made of -- including the seam module itself.
SOURCES = [
    os.path.join(ROOT, "kernel", "src", "package", "rapp.rs"),
    os.path.join(ROOT, "kernel", "src", "package", "registry.rs"),
    os.path.join(ROOT, "kernel", "src", "package", "mod.rs"),
    os.path.join(ROOT, "kernel", "src", "package", "fault.rs"),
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

ID_A = "com.example.crashwin.alpha"   # first-install crash case
ID_B = "com.example.crashwin.beta"    # crashed-update case
PUB = "crashwin-dev"

PAYLOAD_1 = b"\x7fELF_PROBE_CRASHWIN_1"
PAYLOAD_2 = b"\x7fELF_PROBE_CRASHWIN_2_DIFFERENT"
PAYLOAD_3 = b"\x7fELF_PROBE_CRASHWIN_3"

R_HOST_INSTALLED = "[RAPP_HOST] INSTALLED"
R_HOST_ACTIVATION_REJECT = "[RAPP_HOST] REJECT registry activation failed"
R_FLOOR_REJECT = "is below uninstalled floor for"
R_RECONCILED_STAGED = "Reconciled a staged NativeRapp record for"
R_APK_GHOST = "Reconciled a ghost package record for"
R_SEAM_ARMED = "[RAPP_FAULT] SEAM ARMED"
R_SEAM_DISARMED = "[RAPP_FAULT] SEAM DISARMED"
R_HALT_AT_STAGE = "[RAPP_FAULT] HALT_AT_STAGE_COMMIT"
R_FAULT_COMMITTED = "[RAPP_FAULT] INSTALL COMMITTED"
R_LAUNCH_FAILED = "[RAPP_HOST] LAUNCH_FAILED"
R_LAUNCHED = "[RAPP_HOST] LAUNCHED"

# A run-state token: what STUDIO_PKG_LIST reports for an Active record that
# is not a transaction fact. "staged"/"rolledback" are the transaction states
# this journey must never see for a recovered record.
RUN_STATES = ("active", "backgrounded", "not-running", "exited")


def pub_of(priv):
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def require_image():
    if not os.path.isfile(DEBUG_IMG):
        print(f"[CRASHWIN] BLOCKED: debug image missing: {DEBUG_IMG}")
        print(f"[CRASHWIN]        build it with: {DEBUG_REBUILD}")
        sys.exit(2)
    img_mtime = os.path.getmtime(DEBUG_IMG)
    newer = sorted((os.path.getmtime(s), s) for s in SOURCES if os.path.isfile(s))
    stale = [p for m, p in newer if m > img_mtime]
    if stale:
        print(f"[CRASHWIN] BLOCKED: {os.path.relpath(DEBUG_IMG, ROOT)} is older than "
              f"{len(stale)} kernel sources under test (newest: {max(newer)[1]}).")
        print("[CRASHWIN]        This gate never rebuilds; rebuild deliberately with:")
        print(f"[CRASHWIN]        {DEBUG_REBUILD}")
        sys.exit(2)
    print(f"[CRASHWIN] image freshness OK: {os.path.relpath(DEBUG_IMG, ROOT)}")


class Guest(replay.Guest):
    """One boot of the debug image; serial logs land in THIS journey's
    OUT_DIR, not the sibling journey's (save_log resolves OUT_DIR at call
    time, so the override is the whole difference)."""

    def save_log(self):
        path = os.path.join(OUT_DIR, self.log_name)
        with open(path, "w", encoding="utf-8", errors="replace") as fh:
            fh.write("\n".join(self.reader.captured_logs) + "\n")
        print(f"[CRASHWIN] serial log: {path}")


class Battery(replay.Battery):
    """The sibling battery with this journey's reply tag."""

    def check(self, cond, msg):
        if cond:
            print(f"[CRASHWIN] PASS: {msg}", flush=True)
        else:
            print(f"[CRASHWIN] FAIL: {msg}", flush=True)
            self.failures.append(msg)
        return cond


def upload(bat, guest, pid, pkg):
    """RAPP_BEGIN / RAPP_CHUNK* only -- the transfer half of legacy_install.
    The fault-injection install commits from the same RAM transfer buffer."""
    reader = guest.reader
    guest.send(f"RAPP_BEGIN {pid} {len(pkg)}")
    if not reader.wait_for(f"READY package={pid}", timeout=25.0):
        bat.check(False, f"transfer of {pid} never became READY")
        return False
    for off in range(0, len(pkg), 24):
        c = pkg[off:off + 24]
        guest.send(f"RAPP_CHUNK {off} {c.hex()}")
        if not reader.wait_for(f"CHUNK offset={off}", timeout=25.0):
            bat.check(False, f"chunk {off} of {pid} not acked")
            return False
    return True


def fault_install(bat, guest, pid):
    """RAPP_FAULT_INSTALL: the stage-first transaction over the transfer.
    Returns the wait result for the HALT marker -- the proof the guest
    reached the window (stage record committed, payload put not started)."""
    reader = guest.reader
    guest.send("RAPP_FAULT_INSTALL")
    reached = reader.wait_for(f"{R_HALT_AT_STAGE} id={pid}", timeout=60.0)
    bat.check(reached,
              f"FAULT INSTALL {pid}: guest reached the crash window "
              f"(stage committed, put not started)")
    return reached


def guest_halted_not_running(bat, guest, msg, quiet_seconds=2.0):
    """The seam halts; it does not exit and it does not keep running. The
    QEMU process must still be alive (the journey's hard kill is the
    simulated power loss) and the guest must be silent (frozen at the
    window, not progressing toward the payload put)."""
    bat.check(guest.proc is not None and guest.proc.poll() is None,
              f"{msg}: QEMU process still alive after the halt "
              "(a halt, not an exit)")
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


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    require_image()
    bat = Battery()

    key = ed25519.Ed25519PrivateKey.generate()

    v1 = sign_rapp(ID_A, (1, 0, 0), key, payload=PAYLOAD_1)
    v09 = sign_rapp(ID_A, (0, 9, 0), key, payload=PAYLOAD_3)  # below-version replay
    b1 = sign_rapp(ID_B, (1, 0, 0), key, payload=PAYLOAD_1)
    b2 = sign_rapp(ID_B, (2, 0, 0), key, payload=PAYLOAD_2)   # update candidate, same caps

    data_disk = os.path.join(OUT_DIR, "data.img")
    open(data_disk, "wb").truncate(512 * 1024 * 1024)  # fresh scratch; master never attached

    guest = None
    try:
        # ------------------------------------------------------------------
        # BOOT 1: first-install crash -- halt inside the stage -> put window
        # ------------------------------------------------------------------
        print("\n=== [CRASHWIN] BOOT 1: first-install crash window injection ===", flush=True)
        guest = Guest(data_disk, "serial_boot1.txt").start()
        guest.send(f"RAPP_TRUST {pub_of(key).hex()} {PUB}")
        bat.expect(guest.reader, f"[RAPP_HOST] TRUSTED publisher={PUB}",
                   "publisher root installed (boot 1)")

        guest.send("RAPP_FAULT_SEAM arm")
        bat.expect(guest.reader, R_SEAM_ARMED, "fault seam armed (boot 1)")

        if upload(bat, guest, ID_A, v1):
            fault_install(bat, guest, ID_A)
            bat.expect_absent_lines(guest.reader.captured_logs, R_FAULT_COMMITTED,
                                    "the halted install never reached its commit reply")
            guest_halted_not_running(bat, guest, f"BOOT 1 halt ({ID_A})")
        guest.save_log()
        guest.hard_kill()  # simulated power loss: exactly inside the window
        guest = None
        time.sleep(1.0)

        # ------------------------------------------------------------------
        # BOOT 2: recovery of the Staged ghost + the replay battery
        # ------------------------------------------------------------------
        print("\n=== [CRASHWIN] BOOT 2: Staged-ghost recovery, floor, convergence ===", flush=True)
        guest = Guest(data_disk, "serial_boot2.txt").start()
        bat.expect(guest.reader, f"{R_RECONCILED_STAGED} '{ID_A}'",
                   "RECOVERY: the boot demoted the unbindable Staged ghost to RolledBack")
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
        # below-floor marker belongs to the NO-RECORD path and must NOT
        # appear while the RolledBack record exists.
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
        print("\n=== [CRASHWIN] BOOT 3: idempotent healthy boot, update crash ===", flush=True)
        guest = Guest(data_disk, "serial_boot3.txt").start()
        bat.expect_absent_lines(guest.reader.captured_logs, R_RECONCILED_STAGED,
                                "IDEMPOTENT BOOT: no spurious staged-ghost reconcile line "
                                "on a healthy boot")
        bat.expect_absent_lines(guest.reader.captured_logs,
                                f"{R_APK_GHOST} '{ID_A}'",
                                "IDEMPOTENT BOOT: no ghost reconcile line for the recovered id")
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
        print("\n=== [CRASHWIN] BOOT 4: crashed-update recovery ===", flush=True)
        guest = Guest(data_disk, "serial_boot4.txt").start()
        bat.expect_absent_lines(guest.reader.captured_logs,
                                f"{R_RECONCILED_STAGED} '{ID_B}'",
                                "UPDATE RECOVERY: the seed restored the snapshotted Active "
                                "last-known-good before the reconcile pass, so no demotion "
                                "line is emitted for the crashed update")
        no_panics(bat, guest, "no panic markers in the boot-4 log")

        # The seam flag is RAM-only: it did not survive the crash.
        guest.send("RAPP_FAULT_SEAM status")
        bat.expect(guest.reader, R_SEAM_DISARMED,
                   "UPDATE RECOVERY: the fault seam did not survive the crash (RAM-only)")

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
        print(f"[CRASHWIN] FAILED ({len(bat.failures)}): " + "; ".join(bat.failures))
        return 1
    print("[CRASHWIN] PASSED: a deterministic halt inside the stage -> put window of the "
          "stage-first install transaction, followed by a simulated power loss, left the "
          "next boot recovering exactly as designed: the unbindable Staged ghost was "
          "demoted to RolledBack (never reported staged), failed closed at launch, "
          "refused a below-version replay by the kernel's actual marker for that state "
          "(not the no-record floor marker), and converged to INSTALLED on re-install; a "
          "clean reboot changed nothing and emitted no reconcile line; a crashed update "
          "preserved the Active last-known-good, never activated the staged candidate, "
          "and converged on a fresh install. QEMU-verified with a simulated process kill "
          "-- not a hardware power-cut proof.")
    return 0


if __name__ == "__main__":
    sys.exit(main())