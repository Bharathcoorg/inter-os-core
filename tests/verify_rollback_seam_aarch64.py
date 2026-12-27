#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Deterministic INTERRUPTED-ROLLBACK journey on AArch64 (storage-attack
Vector 6, now exercisable): pin a power cut inside `rollback_install` --
between the in-RAM rollback and the registry journal commit -- with the
debug-control-plane rollback fault seam, and prove the next boot recovers
fail-closed.

WHAT THIS IS
    The companion to tests/verify_staged_rapp_crash_window_aarch64.py, which
    pins the stage -> put window with `RAPP_FAULT_SEAM`. The E investigation
    proved no observable kill point existed inside the rollback path; this
    journey uses the SECOND seam (`RAPP_FAULT_ROLLBACK`, a RAM-only flag
    independent of the stage seam) that pins `rollback_install` exactly
    between `apply_rollback` (in-RAM restore/candidate removal + snapshot
    prune) and `persist` (the rollback's journal commit).

    DETERMINISTIC TRIGGER (the arithmetic, from source):
      * The blob store's inline record (kernel-core package/store.rs
        `persist`) is PKG1: 5 header bytes + per blob (1 + id_len + 6 + 4 +
        len). The journal slot payload capacity is 65024 bytes
        ((SLOT_SECTORS-1) * 512 = 127 * 512; persistent.rs PAYLOAD_CAPACITY,
        mirrored by storage_attack_lib.PAYLOAD_CAPACITY).
      * Container sizes here: alpha = 50000 bytes (id 21 chars), beta =
        20000 bytes (id 20 chars). Both are inside the MAX_BLOB_SIZE=60000
        transfer/install bound, so both pass the pre-stage gates.
      * alpha alone: 5 + (1+21+6+4+50000) = 50037 <= 65024 -> PKG1 fits ->
        the first install commits and activates cleanly.
      * alpha+beta:   5 + 50032 + (1+20+6+4+20000) = 70068 > 65024 -> PKG1
        refuses. The PKG2 fallback then tries beta's inline arm:
        50038 + (1+20+6+1+4+20000) = 70070 > 65024 -> the inline guard
        fails -> the block-backed arm runs `write_backing_file` ->
        `fs_reserve` -> AArch64 has NO InterFS mount, so the backend answers
        `Unavailable` (kernel-aarch64/src/package.rs) -> persist Err ->
        put Err (the in-RAM beta blob is popped) -> the lifecycle put-failure
        arm calls `PACKAGE_REGISTRY.lock().rollback_install(beta, None)` ->
        the armed seam halts.
      * Why the failure lands in rollback_install and not earlier: stage
        runs first and its checks (registry capacity MAX_ENTRIES=32, trust,
        floors, record continuity) all pass for a fresh, genuinely signed,
        trusted beta; the registry image is tiny; the ONLY gate beta hits is
        the blob-store record capacity, which is exactly the put-failure arm
        that rolls back. (The blob-COUNT capacity MAX_BLOBS=32 is NOT the
        trigger and cannot be: the registry's MAX_ENTRIES=32 gates stage
        first with the same count, so a count-filled store refuses at stage
        before any rollback exists.)
      * Why activate-failure cannot be engineered instead: `activate`
        re-checks only what `stage` already checked (trust, revocation,
        floor, version) plus state the put never changes, so no single
        crafted container can pass stage and fail activate.

    JOURNEY (one scenario, two boots, one fresh scratch disk):
      BOOT1  trust the publisher; install alpha v1.0.0 (the 50000-byte
             container) cleanly; assert both seams read DISARMED; transfer
             beta; `RAPP_FAULT_ROLLBACK arm`; `RAPP_FAULT_INSTALL` beta ->
             expect `[RAPP_FAULT] HALT_AT_ROLLBACK id=<beta>` and NOTHING
             else from the install (no stage-seam marker, no INSTALL
             COMMITTED/FAILED); assert the guest is frozen (QEMU alive,
             silent, not a panic, not an exit); hard kill (the simulated
             power loss lands mid-rollback).
      LANDING (guest OFF, host-side): parse the journal the kernel itself
             published -- newest kind-1 PRA1 must hold alpha Active AND
             beta Staged (the interrupted rollback's in-RAM removal was
             never committed) with an EMPTY snapshot section (no orphan
             snapshot); newest kind-5 must hold alpha's PKG1 record and NOT
             beta (the put never committed). This is the exact interrupted-
             rollback landing, proven at its byte offsets.
      BOOT2  registry restores 2 records; reconcile demotes beta (its
             payload never bound); STUDIO_PKG_LIST must show alpha Active
             1.0.0 and beta rolledback -- nothing Staged, nothing else;
             launching beta fails closed with FileNotFound; BOTH seam
             statuses read DISARMED (RAM-only, the kill reset them); no
             panic markers; a fresh small install (gamma) converges to
             INSTALLED + Active.
      AFTER  host re-parse: newest kind-1 holds alpha Active, beta
             RolledBack, gamma Active; the snapshot section is still empty
             (no orphan snapshot); no floor section (no uninstalled ids).

WHAT THIS DOES NOT PROVE (platform truth -- read before citing)
    * QEMU-verified with a SIMULATED abrupt termination (process kill of a
      frozen guest). It is NOT a hardware power-cut proof: the host page
      cache outlives the killed QEMU process (cache=directsync mitigates but
      does not eliminate this), and the halt is a software freeze, not a
      voltage loss.
    * The halt lands with the PACKAGE_REGISTRY mutex HELD by the caller
      chain (`PACKAGE_REGISTRY.lock().rollback_install(..)` at every call
      site -- lifecycle put/activate failure arms on this architecture).
      The frozen guest holds that lock forever by design; the journey's
      hard kill is the only exit. This proves the seam's halt discipline
      under lock-held conditions, not any lock-recovery behaviour (there is
      none: a halted guest does not resume).
    * It does not prove the rollback WOULD have succeeded if uninterrupted
      -- the halt precedes the rollback's `persist`, so that commit path is
      not exercised here (it is covered by the normal failed-install
      behaviour and the registry unit tests).
    * It does not prove concurrency behaviour: single CPU, single-threaded
      console queue.
    * Boot 2's recovery is the DOCUMENTED reconcile demotion (a Staged
      record whose payload never bound becomes RolledBack), not a completed
      rollback: the device converges to a fail-closed state (no half-applied
      or launchable record), which is the honest guarantee for an
      interrupted rollback.

IMAGE POLICY
    Consumes the debug-control-plane flat image AS BUILT at
    target/verify_rollback_seam_aarch64/kernel-aarch64-debugcp.img (this
    journey's own OUT_DIR copy -- the canonical e2e_acceptance image is
    never touched); its SHA-256 is recorded at start and in the summary.
    Build (repo root, PowerShell):
      $env:CARGO_TARGET_DIR = "$PWD\\target\\kernel-aarch64-debugcp"
      cargo build --locked --manifest-path kernel-aarch64/Cargo.toml --target aarch64-unknown-none --features debug-control-plane
      python -c "import sys; sys.path.insert(0,'tools'); import interos; from pathlib import Path; interos.pack_aarch64_flat_image(Path('target/kernel-aarch64-debugcp/aarch64-unknown-none/debug/kernel-aarch64'), Path('target/verify_rollback_seam_aarch64/kernel-aarch64-debugcp.img'))"
    The data drive is a FRESH scratch file under OUT_DIR (cache=directsync,
    no snapshot); the canonical master data disk is never attached.

RUN
    python tests/verify_rollback_seam_aarch64.py
    Exit codes: 0 = passed, 1 = failed, 2 = blocked (missing image/QEMU).
"""

import os
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(__file__))

from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402

from storage_attack_lib import (  # noqa: E402
    AARCH64_PROFILE,
    Battery,
    Guest,
    GuestProfile,
    JournalDisk,
    KIND_PACKAGE_PAYLOAD,
    KIND_PACKAGE_REGISTRY,
    LayoutMismatchError,
    PRA1_STATE_ACTIVE,
    PRA1_STATE_ROLLED_BACK,
    PRA1_STATE_STAGED,
    R_HALT_AT_STAGE,
    R_HOST_INSTALLED,
    R_LAUNCH_FAILED,
    R_LAUNCHED,
    R_RECONCILED_STAGED,
    R_REGISTRY_RESTORED,
    fresh_scratch_disk,
    guest_halted_not_running,
    legacy_install,
    no_panics,
    parse_pkg_record,
    parse_pra1,
    pub_of,
    row_for,
    sha256_file,
    sign_rapp,
    studio_rows,
    upload,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.abspath(os.path.join("target", "verify_rollback_seam_aarch64"))

#: This journey's own image copy (never the canonical e2e_acceptance one).
PROFILE = GuestProfile(
    name="aarch64",
    arch_field=AARCH64_PROFILE.arch_field,
    kernel_relpath=os.path.join("target", "verify_rollback_seam_aarch64",
                                "kernel-aarch64-debugcp.img"),
    qemu_env=AARCH64_PROFILE.qemu_env,
    qemu_names=AARCH64_PROFILE.qemu_names,
    machine_args=AARCH64_PROFILE.machine_args,
    tag="RBSEAM64",
)
TAG = PROFILE.tag

DISK_BYTES = 512 * 1024 * 1024  # same reference size as the storage-attack journeys

ID_A = "com.example.rbs.alpha"
ID_B = "com.example.rbs.beta"
ID_C = "com.example.rbs.gamma"
PUB = "rollback-seam-dev"

# Container sizes chosen by the trigger arithmetic in the module docstring:
# alpha (50000) commits alone inside the 65024-byte PKG1 capacity; alpha +
# beta (70068 encoded) overflow it, and beta's PKG2 inline arm (70070)
# overflows too, forcing the block-backed fallback that this architecture's
# fail-closed filesystem answers with Unavailable. The sign_rapp header adds
# 182 bytes (caps=(15,) -> one 2-byte entry), so the payloads are
# container_size - 182.
PAYLOAD_A = (bytes(range(256)) * 200)[:49818]
PAYLOAD_B = (bytes((i * 7 + 3) % 256 for i in range(256)) * 80)[:19818]
PAYLOAD_C = (bytes(reversed(range(256))) * 4)[:1000]

# Seam reply markers (verbatim from the kernel's gated handlers).
R_HALT_AT_ROLLBACK = "[RAPP_FAULT] HALT_AT_ROLLBACK"
R_ROLLBACK_ARMED = "[RAPP_FAULT] ROLLBACK SEAM ARMED"
R_ROLLBACK_DISARMED = "[RAPP_FAULT] ROLLBACK SEAM DISARMED"
R_SEAM_DISARMED = "[RAPP_FAULT] SEAM DISARMED"
R_FAULT_COMMITTED = "[RAPP_FAULT] INSTALL COMMITTED"
R_FAULT_FAILED = "[RAPP_FAULT] INSTALL FAILED"


def entry_state(pra, pkg_id):
    for e in pra["entries"]:
        if e["id"] == pkg_id:
            return e["state"]
    return None


#: The journal slot payload capacity the trigger arithmetic is pinned to
#: (storage_attack_lib.PAYLOAD_CAPACITY; the kernel derives the same number
#: from its slot geometry).
RECORD_CAP = 65024
#: The per-container transfer/install bound (kernel-core MAX_BLOB_SIZE).
CONTAINER_CAP = 60000


def trigger_arithmetic(ctx):
    """Host-side self-check of the trigger arithmetic BEFORE spending a QEMU
    boot: every container must respect the transfer bound, alpha alone must
    fit the PKG1 record, and alpha+beta must overflow both the PKG1 record
    and beta's PKG2 inline arm (forcing the block-backed fallback that this
    architecture's fail-closed filesystem refuses). Returns (ok, note)."""
    a_enc = 5 + (1 + len(ID_A) + 6 + 4 + len(ctx["pkg_a"]))
    ab_enc = a_enc + (1 + len(ID_B) + 6 + 4 + len(ctx["pkg_b"]))
    a_pkg2 = 5 + (1 + len(ID_A) + 6 + 1 + 4 + len(ctx["pkg_a"]))
    b_pkg2 = a_pkg2 + (1 + len(ID_B) + 6 + 1 + 4 + len(ctx["pkg_b"]))
    ok = (len(ctx["pkg_a"]) <= CONTAINER_CAP and len(ctx["pkg_b"]) <= CONTAINER_CAP
          and a_enc <= RECORD_CAP and a_pkg2 <= RECORD_CAP  # alpha commits, inline in PKG2 too
          and RECORD_CAP < ab_enc and b_pkg2 > RECORD_CAP)  # beta overflows both arms
    note = (f"trigger arithmetic: alpha container={len(ctx['pkg_a'])} "
            f"beta container={len(ctx['pkg_b'])}; PKG1(alpha)={a_enc} <= {RECORD_CAP} < "
            f"PKG1(alpha+beta)={ab_enc}; PKG2 inline beta ends at {b_pkg2} > {RECORD_CAP} "
            f"-> block-backed fallback -> Unavailable -> put failure -> rollback")
    return ok, note


def run_scenario(bat, ctx, profile, out_dir):
    """The full two-boot interrupted-rollback journey. Parameterized by
    profile/out_dir so the riscv64 sibling drives the identical scenario."""
    tag = profile.tag
    disk = fresh_scratch_disk(out_dir, "rs", DISK_BYTES, os.getpid())
    guest = Guest(profile, out_dir, disk, "rs_boot1.txt")
    try:
        guest.start()
        guest.send(f"RAPP_TRUST {pub_of(ctx['key']).hex()} {PUB}")
        bat.expect(guest.reader, f"[RAPP_HOST] TRUSTED publisher={PUB}",
                   "publisher root installed (boot 1)")

        # 1. The fill step: alpha's 50000-byte container commits alone inside
        #    the PKG1 capacity (50037 <= 65024) and activates cleanly.
        legacy_install(bat, guest, ID_A, ctx["pkg_a"])
        bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={ID_A} version=1.0.0",
                   "alpha v1.0.0 installed cleanly (boot 1)", timeout=120.0)

        # 2. Both seams start disarmed on every boot (RAM-only).
        guest.send("RAPP_FAULT_SEAM status")
        bat.expect(guest.reader, R_SEAM_DISARMED,
                   "the stage seam reads DISARMED before the journey arms anything")
        guest.send("RAPP_FAULT_ROLLBACK status")
        bat.expect(guest.reader, R_ROLLBACK_DISARMED,
                   "the rollback seam reads DISARMED before the journey arms anything")

        # 3. Transfer beta, then arm ONLY the rollback seam. The stage seam
        #    stays disarmed, so the ONLY halt this install can reach is the
        #    rollback one (asserted below).
        if not upload(bat, guest, ID_B, ctx["pkg_b"]):
            return "FAIL", "beta transfer never completed"
        guest.send("RAPP_FAULT_ROLLBACK arm")
        bat.expect(guest.reader, R_ROLLBACK_ARMED, "rollback seam armed (boot 1)")
        guest.send("RAPP_FAULT_ROLLBACK status")
        bat.expect(guest.reader, R_ROLLBACK_ARMED,
                   "rollback seam status confirms ARMED while armed")

        # 4. Drive the failing install: stage passes, the put overflows the
        #    PKG1/PKG2 record capacity, the block-backed fallback is refused
        #    (no InterFS), and rollback_install halts at the seam.
        guest.send("RAPP_FAULT_INSTALL")
        reached = guest.reader.wait_for(f"{R_HALT_AT_ROLLBACK} id={ID_B}", timeout=180.0)
        bat.check(reached, "the guest halted INSIDE rollback_install for beta "
                           "(HALT_AT_ROLLBACK marker, in-RAM rollback applied, journal commit not started)")
        logs = guest.reader.captured_logs
        bat.expect_absent_lines(logs, R_HALT_AT_STAGE,
                                "the stage seam did NOT fire (the wrong window was not pinned)")
        bat.expect_absent_lines(logs, R_FAULT_COMMITTED,
                                "no INSTALL COMMITTED: the halted install never completed")
        bat.expect_absent_lines(logs, R_FAULT_FAILED,
                                "no INSTALL FAILED: the halt precedes the install's own failure reply")

        # 5. Frozen-guest assertions: QEMU alive, guest silent, not a panic,
        #    not an exit. The hard kill is the simulated power loss.
        guest_halted_not_running(bat, guest, "rollback halt", quiet_seconds=2.0)
        no_panics(bat, guest, "no panic markers at the rollback halt (a halt, not a panic)")
        bat.check(guest.proc is not None and guest.proc.poll() is None,
                  "QEMU process still alive at the halt (the journey's kill, not a crash, ends it)")
        guest.save_log()
        guest.hard_kill()
    except Exception:
        try:
            guest.save_log()
        finally:
            guest.hard_kill()
        raise
    time.sleep(1.0)

    # ---- LANDING proof (guest OFF): the journal must show the interrupted
    # ---- rollback exactly: beta Staged on kind-1 (the in-RAM removal never
    # ---- committed), alpha's payload on kind-5 and beta's absent (the put
    # ---- never committed), and NO snapshot section anywhere.
    jd = JournalDisk(disk, log=lambda m: print(f"[{tag}] {m}", flush=True))
    try:
        reg_new, _older = jd.locate_newest(
            KIND_PACKAGE_REGISTRY, payload_magic=b"PRA1",
            must_contain=[ID_A.encode(), ID_B.encode()], min_payload_len=64)
        pra = parse_pra1(reg_new.payload)
        bat.check(entry_state(pra, ID_A) == PRA1_STATE_ACTIVE,
                  f"LANDING: alpha is Active in the newest kind-1 image "
                  f"(state={entry_state(pra, ID_A)}) -- the fill install survived")
        bat.check(entry_state(pra, ID_B) == PRA1_STATE_STAGED,
                  f"LANDING: beta is STAGED in the newest kind-1 image "
                  f"(state={entry_state(pra, ID_B)}) -- the interrupted rollback's "
                  "in-RAM removal was never committed; this is the pinned window")
        bat.check(pra["trailing"] == b"",
                  f"LANDING: no previous-active snapshot section in the image "
                  f"(trailing={pra['trailing'][:16]!r}) -- beta replaced no Active "
                  "record, so no snapshot exists to orphan")
        bat.check(pra["floors"] == [],
                  f"LANDING: no persisted floor section (both ids still have live "
                  f"entries; floors persist only for uninstalled ids): {pra['floors']}")

        pay_new, _ = jd.locate_newest(
            KIND_PACKAGE_PAYLOAD, payload_magic=b"PKG1",
            must_contain=[ID_A.encode()], must_not_contain=[ID_B.encode()],
            min_payload_len=1024)
        pkg = parse_pkg_record(pay_new.payload)
        bat.check(pkg["magic"] == b"PKG1" and pkg["count"] == 1,
                  f"LANDING: the newest kind-5 record is alpha-only PKG1 "
                  f"(magic={pkg['magic']!r}, count={pkg['count']}) -- beta's put "
                  "never committed a generation")
        bat.check(any(b["id"] == ID_A and b["version"] == (1, 0, 0) and not b["block_backed"]
                      for b in pkg["blobs"]),
                  "LANDING: alpha's inline container at 1.0.0 is the stored payload")
    finally:
        jd.close()

    # ---- BOOT 2: fail-closed atomicity after the simulated power loss.
    guest2 = Guest(profile, out_dir, disk, "rs_boot2.txt")
    try:
        guest2.start()
        full = guest2.full_log_text()
        bat.check(f"{R_REGISTRY_RESTORED} 2 record(s)" in full,
                  "BOOT2 RECOVERY: the registry restored 2 records (alpha Active + "
                  "beta Staged, the landing image)")
        bat.check(f"{R_RECONCILED_STAGED} '{ID_B}'" in full,
                  "BOOT2 RECOVERY: reconcile demoted beta -- its payload never bound "
                  "(the put never committed)")
        no_panics(bat, guest2, "BOOT2 RECOVERY: no panic markers in the boot-2 log")

        rows = studio_rows(bat, guest2)
        row_a = row_for(rows, ID_A) if rows else None
        row_b = row_for(rows, ID_B) if rows else None
        bat.check(row_a is not None and row_a[1] == "1.0.0" and row_a[2] == "active",
                  f"BOOT2 ATOMICITY: alpha's v1.0.0 Active record is INTACT "
                  f"(got {row_a}) -- the interrupted rollback lost nothing durable")
        bat.check(row_b is not None and row_b[2] == "rolledback",
                  f"BOOT2 ATOMICITY: beta is NOT half-applied -- it lists rolledback "
                  f"after the documented demotion (got {row_b})")
        bat.check(rows is not None and not any(r[2] in ("staged", "active") and r[0] == ID_B
                                               for r in rows),
                  "BOOT2 ATOMICITY: no reply anywhere shows beta Staged or Active")
        bat.check(rows is not None and len(rows) == 2,
                  f"BOOT2 ATOMICITY: the registry holds exactly the two expected "
                  f"records, no third-party leftovers (rows: {rows})")

        guest2.send(f"RAPP_LAUNCH {ID_B}")
        bat.expect(guest2.reader, f"{R_LAUNCH_FAILED} id={ID_B} error=FileNotFound",
                   "BOOT2 FAIL CLOSED: launching the interrupted-rollback candidate "
                   "is refused (not Active)")
        bat.expect_absent_lines(guest2.reader.captured_logs, f"{R_LAUNCHED} id={ID_B}",
                                "BOOT2: beta never launched")

        # The seams are RAM-only: the kill reset both, and boot 2 starts clean.
        guest2.send("RAPP_FAULT_ROLLBACK status")
        bat.expect(guest2.reader, R_ROLLBACK_DISARMED,
                   "BOOT2: the rollback seam reads DISARMED after the kill (RAM-only)")
        guest2.send("RAPP_FAULT_SEAM status")
        bat.expect(guest2.reader, R_SEAM_DISARMED,
                   "BOOT2: the stage seam reads DISARMED after the kill (RAM-only)")

        # Convergence: a fresh, small install (gamma) completes end-to-end on
        # the recovered device. gamma's container (1182) keeps the combined
        # PKG1 image (51251) inside the 65024 capacity.
        legacy_install(bat, guest2, ID_C, ctx["pkg_c"])
        bat.expect(guest2.reader, f"{R_HOST_INSTALLED} id={ID_C} version=1.0.0",
                   "BOOT2 CONVERGENCE: a fresh install after the interrupted rollback "
                   "commits cleanly", timeout=120.0)
        rows = studio_rows(bat, guest2)
        row_c = row_for(rows, ID_C) if rows else None
        bat.check(row_c is not None and row_c[2] == "active",
                  f"BOOT2 CONVERGENCE: gamma lists Active after the fresh install "
                  f"(got {row_c})")
        no_panics(bat, guest2, "BOOT2 RECOVERY: no panic markers after the boot-2 battery")
        guest2.save_log()
        guest2.stop()  # journal commits are synchronous; state is durable
    except Exception:
        try:
            guest2.save_log()
        finally:
            guest2.hard_kill()
        raise

    # ---- AFTER (guest OFF): the recovered journal must show alpha Active,
    # ---- beta RolledBack, gamma Active; still no snapshot section (nothing
    # ---- ever replaced an Active record) and no floor section.
    jd = JournalDisk(disk, log=lambda m: print(f"[{tag}] {m}", flush=True))
    try:
        reg_new, _ = jd.locate_newest(
            KIND_PACKAGE_REGISTRY, payload_magic=b"PRA1",
            must_contain=[ID_A.encode(), ID_B.encode(), ID_C.encode()],
            min_payload_len=64)
        pra = parse_pra1(reg_new.payload)
        bat.check(entry_state(pra, ID_A) == PRA1_STATE_ACTIVE
                  and entry_state(pra, ID_B) == PRA1_STATE_ROLLED_BACK
                  and entry_state(pra, ID_C) == PRA1_STATE_ACTIVE,
                  f"AFTER: the recovered image holds alpha Active, beta RolledBack, "
                  f"gamma Active (states A={entry_state(pra, ID_A)} "
                  f"B={entry_state(pra, ID_B)} C={entry_state(pra, ID_C)})")
        bat.check(pra["trailing"] == b"",
                  f"AFTER: still no previous-active snapshot section "
                  f"(trailing={pra['trailing'][:16]!r}) -- no orphan snapshot "
                  "was ever created or left behind by the interrupted rollback")
    finally:
        jd.close()
    return "PASS", ("interrupted rollback pinned at HALT_AT_ROLLBACK (alpha-only kind-5, "
                    "beta Staged kind-1, no snapshot section); boot 2 recovered fail-closed "
                    "(alpha intact, beta rolledback, seams disarmed, gamma converged)")


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    print(f"[{TAG}] === deterministic interrupted-rollback journey (aarch64) ===", flush=True)

    # IMAGE POLICY: consume this journey's own debug-cp image copy AS BUILT.
    if not os.path.isfile(PROFILE.kernel_path):
        print(f"[{TAG}] BLOCKED: debug image missing: {PROFILE.kernel_path}")
        print(f"[{TAG}] Build it with the documented command in the module docstring.")
        return 2
    img_sha = sha256_file(PROFILE.kernel_path)
    img_size = os.path.getsize(PROFILE.kernel_path)
    print(f"[{TAG}] image: {os.path.relpath(PROFILE.kernel_path, ROOT)} "
          f"size={img_size} sha256={img_sha}", flush=True)

    key = ed25519.Ed25519PrivateKey.generate()
    ctx = {
        "key": key,
        "pkg_a": sign_rapp(ID_A, (1, 0, 0), key, PROFILE, payload=PAYLOAD_A),
        "pkg_b": sign_rapp(ID_B, (1, 0, 0), key, PROFILE, payload=PAYLOAD_B),
        "pkg_c": sign_rapp(ID_C, (1, 0, 0), key, PROFILE, payload=PAYLOAD_C),
    }
    # Self-check the trigger arithmetic host-side before spending a QEMU boot.
    ok_arith, arith_note = trigger_arithmetic(ctx)
    print(f"[{TAG}] {arith_note}", flush=True)

    bat = Battery(TAG)
    status, note = "FAIL", "not run"
    try:
        if not ok_arith:
            status, note = "BLOCKED", f"host-side trigger arithmetic self-check failed ({arith_note})"
        else:
            status, note = run_scenario(bat, ctx, PROFILE, OUT_DIR)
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
    print(f"[{TAG}] {status:8s} interrupted-rollback seam journey", flush=True)
    print(f"[{TAG}]          {note}", flush=True)
    for f in bat.failures:
        print(f"[{TAG}]          failure: {f}", flush=True)
    print(f"[{TAG}] image sha256 at run start: {img_sha}", flush=True)
    print(
        f"[{TAG}] COVERAGE NOTES (honest):\n"
        f"[{TAG}]   Proven: the rollback seam pins the interrupted-rollback landing\n"
        f"[{TAG}]   deterministically (HALT_AT_ROLLBACK, host-parsed journal geometry),\n"
        f"[{TAG}]   the frozen guest survives the hard kill, boot 2 recovers fail-closed\n"
        f"[{TAG}]   (alpha intact, beta demoted not half-applied, no orphan snapshot,\n"
        f"[{TAG}]   seams disarmed after reboot), and a fresh install converges.\n"
        f"[{TAG}]   NOT proven: hardware power-cut (simulated kill + host page cache);\n"
        f"[{TAG}]   lock-recovery behaviour (the halt holds the registry mutex forever\n"
        f"[{TAG}]   by design; hard kill is the only exit); the rollback's own persist\n"
        f"[{TAG}]   path (the halt precedes it); concurrency (single CPU, single queue).",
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