#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Host-side storage-transaction ATTACK journeys on AArch64: corrupt the data
disk while the guest is OFF, reboot, and prove the journal recovers
fail-closed with the last valid committed state preserved.

WHAT THIS IS
    The adversarial companion to tests/verify_staged_rapp_crash_window_aarch64.py
    (which pins crash WINDOWS with a debug fault seam). This journey attacks the
    storage transaction from OUTSIDE: a clean console install runs on a fresh
    scratch disk, the guest is powered off, the host surgically corrupts the
    journal records the kernel just committed (parsed and proven at their
    computed offsets FIRST -- see storage_attack_lib's self-validation
    contract), and the next boot must recover fail-closed.

    Scenarios (each on its own fresh scratch disk):

      S1  Vector 3 -- torn registry header. Two clean installs (alpha, beta)
          leave the kind-1 pair holding the stage-beta image (older generation)
          and the activate-beta image (newest). The newest header sector is
          zeroed. Boot 2 must recover the OLDER generation: alpha stays Active,
          beta is NOT Active (staged-with-bound-payload, or demoted), a launch
          of beta fails closed with FileNotFound, and nothing panics. The host
          parses both PRA1 images and proves the state-byte geometry
          (newest: beta=Active; older: beta=Staged) BEFORE corrupting.
      S2  Vectors 1/2 -- corrupted payload record. One clean install (alpha)
          leaves kind-5 holding a PKG1 record whose payload spans several
          sectors. Payload sectors past the historical 512-byte tag window are
          scribbled (header untouched); the keyed tag covers the FULL payload,
          so the record must be discarded. Boot 2: the Active registry record
          survives (STUDIO lists alpha Active), but RAPP_LAUNCH fails closed
          with IntegrityViolation ("Active but no payload is stored") and the
          package is NEVER launched.
      S3  Vectors 1/2, Staged variant. alpha installs cleanly; the debug fault
          seam halts a gamma install between its stage commit and its payload
          put (gamma is Staged on disk, its payload never committed); the host
          then corrupts the kind-5 payload record (proving gamma's id is NOT
          in it). Boot 2 must emit the reconcile demotion line for gamma, list
          gamma rolledback (never staged), and fail alpha's launch closed on
          the corrupted payload.
      S4  Vector 4 family -- unusable published headers. Both kind-1 header
          length fields are rewritten to impossible values (0 and
          PAYLOAD_CAPACITY+1), magic/version/kind/tag bytes preserved. The
          read path checks the length BEFORE the tag, so both slots answer
          Err(Corrupt): the registry restore must latch media-unreadable
          (the "could not be read" WARN), the lifecycle self-test must skip,
          the registry must list empty, a fresh install must be refused, and a
          post-boot host re-parse must prove the corrupt headers were NEVER
          silently overwritten. NOTE: the decode-level CorruptRecord latch
          (a tag-valid image whose snapshot section carries trailing junk) is
          NOT reachable by host-side corruption -- the keyed tag rejects any
          scribbled payload before decode runs, and forging a tag-valid record
          would require the keystore-derived key, which these journeys refuse
          to do. What is reachable without the key is proven here.
      S5  Vector 9 attempt -- undersized scratch disks. A 3000-sector disk
          (below the journal's 3328-sector reservation) makes every commit
          Unavailable; a 8192-sector disk makes the journal fit. Observational:
          boot reachability, install verdict and studio state are recorded
          honestly; a disk too small to boot is reported BLOCKED, not faked.
      S6  Vector 7 attempt -- crash during recovery. The S2 corruption is
          re-created, then boot 2 is HARD-KILLED ~2 s into boot (mid-recovery,
          before the userspace marker); boot 3 must show the identical
          recovered state (alpha Active, launch fails closed). The phase boot 2
          actually reached before the kill is reported from its serial log.

WHAT THIS DOES NOT PROVE (platform truth -- read before citing)
    * QEMU-verified with SIMULATED abrupt termination (process kill) and
      host-side file corruption. It is NOT a hardware power-cut proof: the
      host page cache outlives the killed QEMU process, so the disk state the
      next boot sees is whatever QEMU had written through the host
      (cache=directsync mitigates but does not eliminate this).
    * Vector 6 (interrupted ROLLBACK, i.e. a power cut between the registry
      rollback and the blob restore of an uninstall) is UNVERIFIED: the aarch64
      kernel has no fault seam inside the rollback path, and this journey does
      not fabricate one.
    * Vector 8 (true concurrency: two committers interleaving on the journal)
      is UNVERIFIED: the console is a single-threaded command queue and the
      journal serializes on its device lock; no realistic console interleave
      exists to pin. Not exercised.
    * Vector 10 (dangling content-addressed backing file) is BLOCKED on this
      surface: the console install path commits inline payloads only
      (RAPP_BEGIN refuses > MAX_BLOB_SIZE = 60000 and the transaction's put is
      the inline put), so a host journey cannot create the >60000-byte
      block-backed payload whose backing file would dangle.
    * D2 (orphan block-backed files across a crash between backing-file write
      and journal commit) is a KNOWN GAP, documented in storage_attack_lib and
      NOT fixed here: pending_reclaim_digests is RAM-only and no cross-boot
      sweep exists; closing it needs an InterFS listing API.
    * The corruption targets are records the kernel itself published; the
      keyed journal tag (HMAC over header fields + full payload, key derived
      from the device keystore seed) means every injection here DESTROYS
      validity. None forges a record, so none can prove anything about an
      attacker who holds the device key.

IMAGE POLICY
    The debug-control-plane acceptance image is consumed AS BUILT
    (target/verify/e2e_acceptance/kernel-aarch64-debugcp.img); its SHA-256 is
    recorded at start and in the final summary. This journey never rebuilds
    and never edits tools/interos.py. The data drive is a FRESH scratch file
    per scenario under target/ (cache=directsync, no snapshot); the canonical
    master data disk is never attached, let alone written.

RUN
    python tests/verify_storage_attack_aarch64.py
    python tests/verify_storage_attack_aarch64.py S1,S2   # selected scenarios only

    Exit codes: 0 = every executed scenario passed (BLOCKED scenarios are
    reported explicitly and do not fail the run), 1 = at least one scenario
    failed, 2 = blocked before any scenario could run (missing image/QEMU).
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
    JournalDisk,
    KIND_PACKAGE_PAYLOAD,
    KIND_PACKAGE_REGISTRY,
    LayoutMismatchError,
    PAYLOAD_CAPACITY,
    PRA1_STATE_ACTIVE,
    PRA1_STATE_ROLLED_BACK,
    PRA1_STATE_STAGED,
    R_HALT_AT_STAGE,
    R_HOST_INSTALLED,
    R_HOST_REJECT_ACTIVATION,
    R_LIFECYCLE_LATCHED_SKIP,
    R_LAUNCH_FAILED,
    R_LAUNCHED,
    R_LAUNCH_INTEGRITY,
    R_RECONCILED_STAGED,
    R_REGISTRY_RESTORED,
    R_REGISTRY_UNREADABLE,
    R_SEAM_ARMED,
    fresh_scratch_disk,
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
OUT_DIR = os.path.abspath(os.path.join("target", "verify_storage_attack_aarch64"))
PROFILE = AARCH64_PROFILE
TAG = PROFILE.tag

DISK_BYTES = 512 * 1024 * 1024  # same reference size as the crash-window journeys

ID_A = "com.example.atk.alpha"
ID_B = "com.example.atk.beta"
ID_C = "com.example.atk.gamma"
ID_D = "com.example.atk.delta"
PUB = "storage-attack-dev"

# Deterministic >1 KiB payloads so the kind-5 records span several payload
# sectors and the scribble provably lands past the historical 512-byte tag
# window (the keyed tag covers the FULL payload; the window is history).
PAYLOAD_A = b"STORAGE-ATTACK-ALPHA::" + bytes(range(256)) * 8
PAYLOAD_B = b"STORAGE-ATTACK-BETA:::" + bytes((i * 7 + 1) % 256 for i in range(256)) * 8
PAYLOAD_C = b"STORAGE-ATTACK-GAMMA::" + bytes((i * 11 + 7) % 256 for i in range(256)) * 8
PAYLOAD_D = b"STORAGE-ATTACK-DELTA::" + bytes(reversed(range(256))) * 8


def entry_state(pra, pkg_id):
    for e in pra["entries"]:
        if e["id"] == pkg_id:
            return e["state"]
    return None


def s1_torn_registry_header(bat, ctx):
    """Vector 3: destroy the newest kind-1 header; the older generation must
    recover and the half-applied newest transition must never read Active."""
    disk = fresh_scratch_disk(OUT_DIR, "s1", DISK_BYTES)
    guest = Guest(PROFILE, OUT_DIR, disk, "s1_boot1.txt")
    try:
        guest.start()
        guest.send(f"RAPP_TRUST {pub_of(ctx['key']).hex()} {PUB}")
        bat.expect(guest.reader, f"[RAPP_HOST] TRUSTED publisher={PUB}",
                   "publisher root installed (boot 1)")
        legacy_install(bat, guest, ID_A, ctx["pkg_a"])
        bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={ID_A} version=1.0.0",
                   "alpha v1.0.0 installed cleanly (boot 1)")
        legacy_install(bat, guest, ID_B, ctx["pkg_b"])
        bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={ID_B} version=1.0.0",
                   "beta v1.0.0 installed cleanly (boot 1)")
        no_panics(bat, guest, "no panic markers in boot 1")
        guest.save_log()
        guest.stop()  # journal commits are synchronous; state is durable
    except Exception:
        guest.save_log()
        guest.hard_kill()
        raise

    # ---- host-side layout proof + corruption (guest OFF) ----
    jd = JournalDisk(disk, log=lambda m: print(f"[{TAG}] {m}", flush=True))
    try:
        newest, older = jd.locate_newest(
            KIND_PACKAGE_REGISTRY, payload_magic=b"PRA1",
            must_contain=[ID_A.encode(), ID_B.encode()], min_payload_len=64)
        if older is None:
            raise LayoutMismatchError(
                "S1: the kind-1 pair holds no older generation; the fallback "
                "this scenario must prove has no target")
        pra_new = parse_pra1(newest.payload)
        pra_old = parse_pra1(older.payload)
        bat.check(newest.header.generation > older.header.generation,
                  f"S1: newest kind-1 generation {newest.header.generation} > older "
                  f"{older.header.generation} (alternating pair ordered as expected)")
        bat.check(entry_state(pra_new, ID_A) == PRA1_STATE_ACTIVE
                  and entry_state(pra_new, ID_B) == PRA1_STATE_ACTIVE,
                  f"S1: NEWEST image (gen {newest.header.generation}) has alpha AND beta Active "
                  f"(states A={entry_state(pra_new, ID_A)} B={entry_state(pra_new, ID_B)})")
        bat.check(entry_state(pra_old, ID_A) == PRA1_STATE_ACTIVE
                  and entry_state(pra_old, ID_B) == PRA1_STATE_STAGED,
                  f"S1: OLDER image (gen {older.header.generation}) has alpha Active and beta "
                  f"Staged (states A={entry_state(pra_old, ID_A)} B={entry_state(pra_old, ID_B)}) -- "
                  "this is the last fully-committed generation recovery must fall back to")
        ev = jd.corrupt_header_sector(
            newest.header.slot, KIND_PACKAGE_REGISTRY, payload_magic=b"PRA1",
            must_contain=[ID_A.encode(), ID_B.encode()])
        bat.check(ev["lba"] == newest.header.base and ev["generation"] == newest.header.generation,
                  "S1: corruption evidence matches the parsed target record")
    finally:
        jd.close()

    # ---- boot 2: recovery ----
    guest2 = Guest(PROFILE, OUT_DIR, disk, "s1_boot2.txt")
    try:
        guest2.start()
        full = guest2.full_log_text()
        bat.check(f"{R_REGISTRY_RESTORED} 2 record(s)" in full,
                  "S1 RECOVERY: the boot log reports the registry restored 2 records "
                  "(the older, pre-corruption-generation image)")
        no_panics(bat, guest2, "S1 RECOVERY: no panic markers in the boot-2 log")
        rows = studio_rows(bat, guest2)
        row_a = row_for(rows, ID_A) if rows else None
        row_b = row_for(rows, ID_B) if rows else None
        bat.check(row_a is not None and row_a[1] == "1.0.0" and row_a[2] == "active",
                  f"S1 RECOVERY: alpha's last valid state is PRESERVED (got {row_a})")
        bat.check(row_b is not None and row_b[2] in ("staged", "rolledback"),
                  f"S1 RECOVERY: beta is NOT Active -- the destroyed generation was discarded "
                  f"(got {row_b}; staged = payload binds and reconcile leaves the pending install, "
                  f"rolledback = demoted)")
        bat.check(row_b is None or row_b[2] != "active",
                  "S1 RECOVERY: no reply can show beta Active after its activate generation died")
        guest2.send(f"RAPP_LAUNCH {ID_B}")
        bat.expect(guest2.reader, f"{R_LAUNCH_FAILED} id={ID_B} error=FileNotFound",
                   "S1 FAIL CLOSED: launching beta (not Active) is refused")
        bat.expect_absent_lines(guest2.reader.captured_logs, f"{R_LAUNCHED} id={ID_B}",
                                "S1: beta never launched")
        no_panics(bat, guest2, "S1 RECOVERY: no panic markers after the boot-2 battery")
        guest2.save_log()
    finally:
        guest2.save_log()
        guest2.hard_kill()
    return "PASS", f"torn newest kind-1 header @LBA proven; recovery to older generation verified"


def s2_corrupted_payload_record(bat, ctx):
    """Vectors 1/2: scribble the newest kind-5 payload; the Active registry
    record must survive while the launch fails closed."""
    disk = fresh_scratch_disk(OUT_DIR, "s2", DISK_BYTES)
    guest = Guest(PROFILE, OUT_DIR, disk, "s2_boot1.txt")
    try:
        guest.start()
        guest.send(f"RAPP_TRUST {pub_of(ctx['key']).hex()} {PUB}")
        bat.expect(guest.reader, f"[RAPP_HOST] TRUSTED publisher={PUB}",
                   "publisher root installed (boot 1)")
        legacy_install(bat, guest, ID_A, ctx["pkg_a"])
        bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={ID_A} version=1.0.0",
                   "alpha v1.0.0 installed cleanly (boot 1)")
        no_panics(bat, guest, "no panic markers in boot 1")
        guest.save_log()
        guest.stop()
    except Exception:
        guest.save_log()
        guest.hard_kill()
        raise

    jd = JournalDisk(disk, log=lambda m: print(f"[{TAG}] {m}", flush=True))
    try:
        newest, _older = jd.locate_newest(
            KIND_PACKAGE_PAYLOAD, payload_magic=b"PKG1",
            must_contain=[ID_A.encode()], must_not_contain=[ID_B.encode(), ID_C.encode()],
            min_payload_len=1024)
        pkg = parse_pkg_record(newest.payload)
        bat.check(pkg["magic"] == b"PKG1" and pkg["count"] == 1,
                  f"S2: newest kind-5 record is a PKG1 image with 1 blob (got {pkg['magic']!r}, {pkg['count']})")
        bat.check(any(b["id"] == ID_A and b["version"] == (1, 0, 0) and not b["block_backed"]
                      for b in pkg["blobs"]),
                  "S2: the record carries alpha's inline container at version 1.0.0")
        ev = jd.scribble_payload_sectors(
            newest.header.slot, KIND_PACKAGE_PAYLOAD, payload_magic=b"PKG1",
            must_contain=[ID_A.encode()], fill=0xA5, sector_indices=(2, 3))
        bat.check(all(1 <= t < ev["used_payload_sectors"] for t in ev["scribbled_sectors"]),
                  f"S2: scribbled sectors {ev['scribbled_sectors']} lie inside the record's "
                  f"{ev['used_payload_sectors']} used payload sectors (past the historical 512-byte "
                  "tag window; the keyed tag covers the FULL payload)")
    finally:
        jd.close()

    guest2 = Guest(PROFILE, OUT_DIR, disk, "s2_boot2.txt")
    try:
        guest2.start()
        full = guest2.full_log_text()
        bat.check(f"{R_REGISTRY_RESTORED} 1 record(s)" in full,
                  "S2 RECOVERY: the kind-1 registry record survived intact (restored 1 record)")
        no_panics(bat, guest2, "S2 RECOVERY: no panic markers in the boot-2 log")
        rows = studio_rows(bat, guest2)
        row_a = row_for(rows, ID_A) if rows else None
        bat.check(row_a is not None and row_a[1] == "1.0.0" and row_a[2] == "active",
                  f"S2 RECOVERY: alpha's Active registry record is INTACT in STUDIO_PKG_LIST (got {row_a})")
        guest2.send(f"RAPP_LAUNCH {ID_A}")
        bat.expect(guest2.reader, f"{R_LAUNCH_FAILED} id={ID_A} error=IntegrityViolation",
                   "S2 FAIL CLOSED: launch of the payload-less Active record is refused with IntegrityViolation")
        bat.check(R_LAUNCH_INTEGRITY in full or any(
                       "Active but no payload is stored" in l for l in guest2.reader.captured_logs),
                   "S2: the kernel names the contradiction (Active record, no stored payload)")
        bat.expect_absent_lines(guest2.reader.captured_logs, f"{R_LAUNCHED} id={ID_A}",
                                "S2: alpha never launched")
        no_panics(bat, guest2, "S2 RECOVERY: no panic markers after the boot-2 battery")
        guest2.save_log()
        return "PASS", "corrupted kind-5 payload discarded by the keyed tag; launch failed closed"
    finally:
        guest2.save_log()
        guest2.hard_kill()


def s3_staged_variant(bat, ctx):
    """Vectors 1/2 Staged variant: a seam-halted Staged ghost plus a corrupted
    kind-5 payload; boot 2 must demote the ghost AND fail the launch closed."""
    disk = fresh_scratch_disk(OUT_DIR, "s3", DISK_BYTES)
    guest = Guest(PROFILE, OUT_DIR, disk, "s3_boot1.txt")
    try:
        guest.start()
        guest.send(f"RAPP_TRUST {pub_of(ctx['key']).hex()} {PUB}")
        bat.expect(guest.reader, f"[RAPP_HOST] TRUSTED publisher={PUB}",
                   "publisher root installed (boot 1)")
        legacy_install(bat, guest, ID_A, ctx["pkg_a"])
        bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={ID_A} version=1.0.0",
                   "alpha v1.0.0 installed cleanly (boot 1)")
        guest.send("RAPP_FAULT_SEAM arm")
        bat.expect(guest.reader, R_SEAM_ARMED, "fault seam armed (boot 1)")
        if upload(bat, guest, ID_C, ctx["pkg_c"]):
            guest.send("RAPP_FAULT_INSTALL")
            reached = guest.reader.wait_for(f"{R_HALT_AT_STAGE} id={ID_C}", timeout=60.0)
            bat.check(reached, "S3: guest halted inside the stage -> put window for gamma")
        from storage_attack_lib import guest_halted_not_running
        guest_halted_not_running(bat, guest, "S3 halt (gamma)")
        guest.save_log()
        guest.hard_kill()  # power loss inside the window: gamma Staged, payload never put
    except Exception:
        try:
            guest.save_log()
        finally:
            guest.hard_kill()
        raise
    time.sleep(1.0)

    jd = JournalDisk(disk, log=lambda m: print(f"[{TAG}] {m}", flush=True))
    try:
        # The kind-1 newest image must carry gamma as STAGED (the halt point).
        reg_new, _ = jd.locate_newest(
            KIND_PACKAGE_REGISTRY, payload_magic=b"PRA1",
            must_contain=[ID_A.encode(), ID_C.encode()], min_payload_len=64)
        pra = parse_pra1(reg_new.payload)
        bat.check(entry_state(pra, ID_C) == PRA1_STATE_STAGED
                  and entry_state(pra, ID_A) == PRA1_STATE_ACTIVE,
                  f"S3: newest kind-1 image has gamma Staged and alpha Active "
                  f"(states A={entry_state(pra, ID_A)} C={entry_state(pra, ID_C)})")
        # The kind-5 newest record must carry alpha but NOT gamma (its put never ran).
        newest, _ = jd.locate_newest(
            KIND_PACKAGE_PAYLOAD, payload_magic=b"PKG1",
            must_contain=[ID_A.encode()], must_not_contain=[ID_C.encode()],
            min_payload_len=1024)
        jd.scribble_payload_sectors(
            newest.header.slot, KIND_PACKAGE_PAYLOAD, payload_magic=b"PKG1",
            must_contain=[ID_A.encode()], fill=0xA5, sector_indices=(2, 3))
    finally:
        jd.close()

    guest2 = Guest(PROFILE, OUT_DIR, disk, "s3_boot2.txt")
    try:
        guest2.start()
        full = guest2.full_log_text()
        bat.check(f"{R_RECONCILED_STAGED} '{ID_C}'" in full,
                  "S3 RECOVERY: the boot demoted the unbindable Staged ghost (reconcile line for gamma)")
        no_panics(bat, guest2, "S3 RECOVERY: no panic markers in the boot-2 log")
        rows = studio_rows(bat, guest2)
        row_a = row_for(rows, ID_A) if rows else None
        row_c = row_for(rows, ID_C) if rows else None
        bat.check(row_a is not None and row_a[2] == "active",
                  f"S3 RECOVERY: alpha's Active record survived the payload corruption (got {row_a})")
        bat.check(row_c is not None and row_c[2] == "rolledback",
                  f"S3 RECOVERY: gamma lists rolledback after the demotion (got {row_c})")
        bat.expect_absent_lines(guest2.reader.captured_logs, "state=staged",
                                "S3 RECOVERY: no reply anywhere shows a record staged")
        guest2.send(f"RAPP_LAUNCH {ID_A}")
        bat.expect(guest2.reader, f"{R_LAUNCH_FAILED} id={ID_A} error=IntegrityViolation",
                   "S3 FAIL CLOSED: alpha launch fails on the corrupted payload record")
        guest2.send(f"RAPP_LAUNCH {ID_C}")
        bat.expect(guest2.reader, f"{R_LAUNCH_FAILED} id={ID_C} error=FileNotFound",
                   "S3 FAIL CLOSED: the demoted gamma is not launchable")
        bat.expect_absent_lines(guest2.reader.captured_logs, R_LAUNCHED,
                                "S3: nothing launched")
        no_panics(bat, guest2, "S3 RECOVERY: no panic markers after the boot-2 battery")
        guest2.save_log()
        return "PASS", "staged ghost demoted AND payload corruption failed launch closed in one boot"
    finally:
        guest2.save_log()
        guest2.hard_kill()


def s4_unusable_headers_latch(bat, ctx):
    """Vector 4 family: both kind-1 header lengths rewritten to impossible
    values; the registry must latch media-unreadable and refuse mutations, and
    the corrupt images must never be silently overwritten."""
    disk = fresh_scratch_disk(OUT_DIR, "s4", DISK_BYTES)
    guest = Guest(PROFILE, OUT_DIR, disk, "s4_boot1.txt")
    try:
        guest.start()
        guest.send(f"RAPP_TRUST {pub_of(ctx['key']).hex()} {PUB}")
        bat.expect(guest.reader, f"[RAPP_HOST] TRUSTED publisher={PUB}",
                   "publisher root installed (boot 1)")
        legacy_install(bat, guest, ID_A, ctx["pkg_a"])
        bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={ID_A} version=1.0.0",
                   "alpha v1.0.0 installed cleanly (boot 1)")
        guest.save_log()
        guest.stop()
    except Exception:
        guest.save_log()
        guest.hard_kill()
        raise

    jd = JournalDisk(disk, log=lambda m: print(f"[{TAG}] {m}", flush=True))
    try:
        newest, older = jd.locate_newest(
            KIND_PACKAGE_REGISTRY, payload_magic=b"PRA1",
            must_contain=[ID_A.encode()], min_payload_len=64)
        if older is None:
            raise LayoutMismatchError(
                "S4: the kind-1 pair holds no older generation to corrupt alongside the newest")
        jd.rewrite_header_length(newest.header.slot, KIND_PACKAGE_REGISTRY,
                                 PAYLOAD_CAPACITY + 1, payload_magic=b"PRA1",
                                 must_contain=[ID_A.encode()])
        jd.rewrite_header_length(older.header.slot, KIND_PACKAGE_REGISTRY,
                                 0, payload_magic=b"PRA1", must_contain=[ID_A.encode()])
    finally:
        jd.close()

    guest2 = Guest(PROFILE, OUT_DIR, disk, "s4_boot2.txt")
    try:
        guest2.start()
        full = guest2.full_log_text()
        bat.check(R_REGISTRY_UNREADABLE in full,
                  "S4 RECOVERY: the registry reports the kind-1 image could not be read "
                  "(media-unreadable latch)")
        bat.check(R_LIFECYCLE_LATCHED_SKIP in full,
                  "S4 RECOVERY: the lifecycle self-test skipped on the latched registry "
                  "(no durable write attempted against unreadable media)")
        no_panics(bat, guest2, "S4 RECOVERY: no panic markers in the boot-2 log")
        rows = studio_rows(bat, guest2)
        bat.check(rows is not None and not any(r[0] in (ID_A, ID_B, ID_C, ID_D) for r in rows),
                  f"S4 RECOVERY: the registry starts EMPTY -- the corrupt image was never "
                  f"silently replaced by live state (rows: {rows})")
        guest2.send(f"RAPP_LAUNCH {ID_A}")
        bat.expect(guest2.reader, f"{R_LAUNCH_FAILED} id={ID_A} error=FileNotFound",
                   "S4 FAIL CLOSED: with the registry latched empty, nothing is launchable")
        # A fresh install must be refused while the latch holds.
        if upload(bat, guest2, ID_D, ctx["pkg_d"]):
            guest2.send("RAPP_COMMIT")
            bat.expect(guest2.reader, R_HOST_REJECT_ACTIVATION,
                       "S4: a fresh install is REFUSED while the registry is latched "
                       "(durable mutations refused until reboot)")
        rows = studio_rows(bat, guest2)
        bat.check(row_for(rows, ID_D) is None,
                  "S4: the refused install left no record behind")
        no_panics(bat, guest2, "S4 RECOVERY: no panic markers after the boot-2 battery")
        guest2.save_log()
        guest2.stop()
    finally:
        try:
            guest2.save_log()
        finally:
            guest2.hard_kill()

    # Host re-parse: the corrupted headers must still be there, un-overwritten.
    jd = JournalDisk(disk, log=lambda m: print(f"[{TAG}] {m}", flush=True))
    try:
        states = jd.scan_pair(KIND_PACKAGE_REGISTRY)
        lens = {s: (h.length if h else None) for s, h in states}
        bat.check(all(h is not None for _, h in states),
                  "S4 POST-BOOT: both kind-1 headers still carry their (impossible) published "
                  f"lengths -- the corrupt image was never silently overwritten: {lens}")
        bat.check(sorted(lens.values()) == [0, PAYLOAD_CAPACITY + 1],
                  f"S4 POST-BOOT: the impossible lengths survived the boot untouched: {lens}")
    finally:
        jd.close()
    return "PASS", "unusable published headers latch the registry fail-closed and survive"


def s5_undersized_disk(bat, ctx):
    """Vector 9 attempt: undersized scratch disks. Observational -- a disk too
    small to boot is reported BLOCKED honestly, never faked as a pass."""
    notes = []
    results = []
    for size_label, size_bytes in (("3000-sector (1.5 MiB, below the journal reservation)", 3000 * 512),
                                   ("8192-sector (4 MiB, journal fits at the tail)", 8192 * 512)):
        disk = fresh_scratch_disk(OUT_DIR, f"s5_{size_bytes}", size_bytes)
        guest = Guest(PROFILE, OUT_DIR, disk, f"s5_boot_{size_bytes}.txt")
        try:
            guest.start(boot_timeout=150.0)
        except AssertionError as exc:
            note = f"S5[{size_label}]: BLOCKED -- guest did not boot on this disk ({exc})"
            print(f"[{TAG}] {note}", flush=True)
            try:
                tail = guest.full_log_text()[-2000:]
                print(f"[{TAG}] S5[{size_label}] serial tail:\n{tail}", flush=True)
            except Exception:
                pass
            results.append("BLOCKED")
            notes.append(note)
            guest.hard_kill()
            continue
        try:
            guest.send(f"RAPP_TRUST {pub_of(ctx['key']).hex()} {PUB}")
            trusted = guest.reader.wait_for(f"[RAPP_HOST] TRUSTED publisher={PUB}", timeout=45.0)
            legacy_install(bat, guest, ID_A, ctx["pkg_a"])
            installed = guest.reader.wait_for(
                f"{R_HOST_INSTALLED} id={ID_A} version=1.0.0", timeout=60.0)
            rows = studio_rows(bat, guest)
            row_a = row_for(rows, ID_A) if rows else None
            no_panics(bat, guest, f"S5[{size_label}]: no panic markers")
            note = (f"S5[{size_label}]: booted; trust={'OK' if trusted else 'REFUSED'}; "
                    f"install={'OK' if installed else 'REFUSED'}; studio alpha={row_a}")
            print(f"[{TAG}] {note}", flush=True)
            # The consistency contract: the studio state may only show alpha
            # when the kernel actually answered INSTALLED for it.
            bat.check(installed or row_a is None,
                      f"S5[{size_label}]: no record without an INSTALLED verdict (rows: {rows})")
            notes.append(note)
            results.append("PASS")
            guest.save_log()
        except Exception:
            guest.save_log()
            results.append("FAIL")
            raise
        finally:
            guest.hard_kill()
    status = "FAIL" if "FAIL" in results else ("BLOCKED" if results and all(r == "BLOCKED" for r in results) else "PASS")
    return status, "; ".join(notes)


def s6_crash_during_recovery(bat, ctx):
    """Vector 7 attempt: hard-kill boot 2 early (mid-recovery), then boot 3
    must show the identical recovered state."""
    disk = fresh_scratch_disk(OUT_DIR, "s6", DISK_BYTES)
    guest = Guest(PROFILE, OUT_DIR, disk, "s6_boot1.txt")
    try:
        guest.start()
        guest.send(f"RAPP_TRUST {pub_of(ctx['key']).hex()} {PUB}")
        bat.expect(guest.reader, f"[RAPP_HOST] TRUSTED publisher={PUB}",
                   "publisher root installed (boot 1)")
        legacy_install(bat, guest, ID_A, ctx["pkg_a"])
        bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={ID_A} version=1.0.0",
                   "alpha v1.0.0 installed cleanly (boot 1)")
        guest.save_log()
        guest.stop()
    except Exception:
        guest.save_log()
        guest.hard_kill()
        raise

    jd = JournalDisk(disk, log=lambda m: print(f"[{TAG}] {m}", flush=True))
    try:
        newest, _ = jd.locate_newest(
            KIND_PACKAGE_PAYLOAD, payload_magic=b"PKG1",
            must_contain=[ID_A.encode()], min_payload_len=1024)
        jd.scribble_payload_sectors(
            newest.header.slot, KIND_PACKAGE_PAYLOAD, payload_magic=b"PKG1",
            must_contain=[ID_A.encode()], fill=0xA5, sector_indices=(2, 3))
    finally:
        jd.close()

    # Boot 2: kill it ~2 s in -- wherever recovery happens to be at that point.
    crash_guest = Guest(PROFILE, OUT_DIR, disk, "s6_boot2_crash.txt")
    try:
        crash_guest.start(wait_for_marker=False)
        time.sleep(2.0)
        crashed_log = crash_guest.full_log_text()
        reached_marker = "userspace lifecycle loop active" in crashed_log
    finally:
        crash_guest.hard_kill()
    phase = ("reached the userspace marker before the kill (late kill -- weaker claim)"
             if reached_marker else "killed before the userspace marker (mid-boot/mid-recovery)")
    print(f"[{TAG}] S6: boot 2 was hard-killed ~2 s in; the guest {phase}", flush=True)
    time.sleep(1.0)

    guest3 = Guest(PROFILE, OUT_DIR, disk, "s6_boot3.txt")
    try:
        guest3.start()
        full = guest3.full_log_text()
        bat.check(f"{R_REGISTRY_RESTORED} 1 record(s)" in full,
                  "S6 RECOVERY (boot 3): the registry record restored identically after the "
                  "crash-during-recovery kill")
        no_panics(bat, guest3, "S6 RECOVERY: no panic markers in the boot-3 log")
        rows = studio_rows(bat, guest3)
        row_a = row_for(rows, ID_A) if rows else None
        bat.check(row_a is not None and row_a[2] == "active",
                  f"S6 RECOVERY: alpha Active -- identical recovered state (got {row_a})")
        guest3.send(f"RAPP_LAUNCH {ID_A}")
        bat.expect(guest3.reader, f"{R_LAUNCH_FAILED} id={ID_A} error=IntegrityViolation",
                   "S6 RECOVERY: the corrupted payload still fails the launch closed (identical state)")
        bat.expect_absent_lines(guest3.reader.captured_logs, f"{R_LAUNCHED} id={ID_A}",
                                "S6: alpha never launched")
        no_panics(bat, guest3, "S6 RECOVERY: no panic markers after the boot-3 battery")
        guest3.save_log()
        return "PASS", f"crash-during-recovery kill ({phase}); boot 3 recovered identically"
    finally:
        guest3.save_log()
        guest3.hard_kill()


SCENARIOS = [
    ("S1 vector3 torn registry header", s1_torn_registry_header, True),
    ("S2 vectors1/2 corrupted payload record", s2_corrupted_payload_record, True),
    ("S3 vectors1/2 staged variant", s3_staged_variant, True),
    ("S4 vector4-family unusable headers latch", s4_unusable_headers_latch, False),
    ("S5 vector9 undersized disk attempt", s5_undersized_disk, False),
    ("S6 vector7 crash-during-recovery attempt", s6_crash_during_recovery, False),
]


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    only = None
    if argv:
        only = tuple(part.strip().upper() for part in argv[0].split(",") if part.strip())
    scenarios = [s for s in SCENARIOS if only is None or s[0].split()[0].upper() in only]
    if only is not None and not scenarios:
        print(f"[{TAG}] BLOCKED: no scenario matches --only {argv[0]!r}; "
              f"known: {[s[0].split()[0] for s in SCENARIOS]}")
        return 2

    os.makedirs(OUT_DIR, exist_ok=True)
    print(f"[{TAG}] === storage-transaction attack journeys (aarch64) ===", flush=True)

    # IMAGE POLICY: consume the debug-cp image AS BUILT; record its SHA-256.
    if not os.path.isfile(PROFILE.kernel_path):
        print(f"[{TAG}] BLOCKED: debug image missing: {PROFILE.kernel_path}")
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
        "pkg_d": sign_rapp(ID_D, (1, 0, 0), key, PROFILE, payload=PAYLOAD_D),
    }

    results = []
    for name, fn, required in scenarios:
        print(f"\n=== [{TAG}] {name} ===", flush=True)
        bat = Battery(TAG)
        try:
            status, note = fn(bat, ctx)
            if bat.failures:
                status = "FAIL"
        except (AssertionError, LayoutMismatchError) as exc:
            status, note = "FAIL", str(exc)
            bat.failures.append(str(exc))
        except Exception:
            status, note = "FAIL", "unexpected error:\n" + traceback.format_exc()
            bat.failures.append(note)
        results.append((name, status, note, list(bat.failures), required))
        print(f"[{TAG}] {name}: {status}", flush=True)

    print(f"\n[{TAG}] ================= SUMMARY =================", flush=True)
    fails = 0
    for name, status, note, failures, required in results:
        print(f"[{TAG}] {status:8s} {name}", flush=True)
        if note:
            print(f"[{TAG}]          {note}", flush=True)
        for f in failures:
            print(f"[{TAG}]          failure: {f}", flush=True)
        if status == "FAIL":
            fails += 1
    print(f"[{TAG}] image sha256 at run start: {img_sha}", flush=True)
    print(
        f"[{TAG}] COVERAGE NOTES (honest):\n"
        f"[{TAG}]   Vector 6 (interrupted rollback): UNVERIFIED -- no fault seam exists inside\n"
        f"[{TAG}]   the aarch64 rollback path; not fabricated, not exercised.\n"
        f"[{TAG}]   Vector 8 (true concurrency): UNVERIFIED -- the console is a single-threaded\n"
        f"[{TAG}]   command queue and the journal serializes on its device lock; no realistic\n"
        f"[{TAG}]   interleave exists to pin.\n"
        f"[{TAG}]   Vector 10 (dangling block-backed digest): BLOCKED on this surface -- the\n"
        f"[{TAG}]   console install commits inline payloads only (transfer bound\n"
        f"[{TAG}]   MAX_BLOB_SIZE=60000), so a >60000-byte block-backed payload cannot be\n"
        f"[{TAG}]   created from a host journey.\n"
        f"[{TAG}]   D2 (orphan block-backed files across a crash): KNOWN GAP, documented in\n"
        f"[{TAG}]   storage_attack_lib.py; not fixed (needs an InterFS listing API).\n"
        f"[{TAG}]   Simulated termination + host-side file corruption on QEMU -- NOT a hardware\n"
        f"[{TAG}]   power-cut proof. All injections destroy validity; none forges a keyed record.",
        flush=True)
    if fails:
        print(f"[{TAG}] FAILED ({fails} scenario(s) with failures)", flush=True)
        return 1
    print(f"[{TAG}] PASSED: every executed scenario held; blocked/observational results are "
          "reported above as-is.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())