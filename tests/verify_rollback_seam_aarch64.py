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
        `fs_reserve` -> the boot-time InterFS gate is CLOSED (the primary disk's
        superblock at LBA 4096 is pre-poisoned, so the mount returns
        CorruptMetadata before any write -- ENGINEERED REFUSAL below), so the
        backend answers `Unavailable` exactly as the pre-D2 stubs did
        (kernel-aarch64/src/package.rs) -> persist Err ->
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

    ENGINEERED REFUSAL (why the small disk is not used; the full proof is
    beside the constants):
      D2-put (commit 1a42754c) mounted the real InterFS on both arch kernels, so
      on a 512 MiB disk the same overflow commits block-backed and never reaches
      rollback_install. The preferred small-disk trigger is provably impossible
      on this image: InterFS refuses only below 7459 sectors (4096 base +
      3328 journal + 35 minimum region), but the boot's OTA3 ring3 self-test
      uses the FIXED qemu_virt region base 40960 + 32768 sectors (73728 total,
      36 MiB) and crash-loops when that region is out of range (73728 > 7459).
      The console also has no fill-until-NoSpace primitive (package ingestion
      caps at 60000 and stays journal-inline; the registry/store cap blobs at
      32; BOOT_META writes fixed small paths). So the primary uses a 512 MiB
      disk -- the same size as the clean control -- with the InterFS superblock
      at LBA 4096 pre-poisoned with a non-blank invalid sector. The mount then
      returns CorruptMetadata BEFORE any format/write (Superblock::decode rejects
      the magic; region_is_blank is false), closes BLOCK_BACKING_READY, and the
      six fs_* answer Unavailable exactly as the stubs did. The poison is
      disjoint from the journal region [total-3328, total) and the OTA3 region
      [40960, 73728); the mount refuses before writing, so neither is touched,
      and the journal binds and commits normally. The control uses the same 512
      MiB disk unpoisoned: it mounts and the same overflow commits block-backed,
      proving the poison (not the disk size) is the trigger.

    JOURNEY (one scenario, two boots, one fresh 512 MiB scratch disk):
      BOOT1  (512 MiB disk with the InterFS superblock at LBA 4096 pre-poisoned:
             the journal binds, the InterFS mount is refused with CorruptMetadata
             before any write, so the block-backed gate is closed -- the boot log
             shows `[OK] kernel-core journal: block device bound, ... sectors`,
             `[WARN] package store: InterFS data filesystem mount refused
             (CorruptMetadata)`, and the boot selftest's fail-closed line; OTA3
             works because the disk is large enough for its fixed region). Trust
             the publisher; install alpha v1.0.0 (the 50000-byte container)
             cleanly; assert both seams read DISARMED; transfer beta;
             `RAPP_FAULT_ROLLBACK arm`; `RAPP_FAULT_INSTALL` beta ->
             expect `[RAPP_FAULT] HALT_AT_ROLLBACK id=<beta>` and NOTHING
             else from the install (no stage-seam marker, no INSTALL
             COMMITTED/FAILED); assert the guest is frozen (QEMU alive,
             silent, not a panic, not an exit); hard kill (the simulated
             power loss lands mid-rollback).
      LEG 2 (negative control / positive leg, SAME 512 MiB disk, unpoisoned):
             the same alpha+beta overflow with the rollback seam ARMED but the
             InterFS mount LIVE. Expect `[RAPP_FAULT] INSTALL COMMITTED
             id=<beta>`, no HALT_AT_ROLLBACK, and a host-parsed newest kind-5
             PKG2 record with alpha and beta where beta is block_backed. This
             proves the poison (not the disk size) is the trigger and that
             D2-put's happy path still works.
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
    * The trigger is a source-proven ENGINEERED REFUSAL, not a small disk: the
      primary 512 MiB disk's InterFS superblock at LBA 4096 is pre-poisoned with
      a non-blank invalid sector, so the mount returns CorruptMetadata before
      any format/write and closes the gate. The small-disk alternative is
      provably impossible on this image (InterFS refusal needs < 7459 sectors,
      OTA3 needs the fixed 73728-sector region and crash-loops below it), and
      the console has no fill-until-NoSpace primitive (see the constants proof).
      Leg 2 uses the SAME 512 MiB disk unpoisoned: it mounts and the same
      overflow commits block-backed, so the poison (not the disk size) is the
      trigger. The poison is disjoint from the journal [total-3328, total) and
      OTA3 [40960, 73728) regions, and the mount refuses before writing, so
      neither is touched; the journal bind is asserted in the boot log, and the
      journal geometry is derived from the file's own sector count, so the host
      parser and the kernel agree on every slot offset.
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
    Isolated verification build (this working tree, canonical target untouched):
      $env:CARGO_TARGET_DIR = "$PWD\\target\\verify_rbseam_aarch64\\build"
      cargo build --locked --manifest-path kernel-aarch64/Cargo.toml --target aarch64-unknown-none --features debug-control-plane
      python -c "import sys; sys.path.insert(0,'tools'); import interos; from pathlib import Path; interos.pack_aarch64_flat_image(Path('target/verify_rbseam_aarch64/build/aarch64-unknown-none/debug/kernel-aarch64'), Path('target/verify_rbseam_aarch64/kernel-aarch64-debugcp.img'))"
    RBSEAM_KERNEL_IMAGE=<path> (default: the canonical OUT_DIR image above)
    points the journey at an isolated copy; unset in CI. The override never
    rewrites the canonical artifact.
    The primary data drive is a FRESH 512 MiB scratch file under OUT_DIR
    (cache=directsync, no snapshot) with its InterFS superblock at LBA 4096
    pre-poisoned; the canonical master data disk is never attached. Leg 2 uses
    a fresh 512 MiB scratch file on the same OUT_DIR, unpoisoned (clean
    control).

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
    journal_reserved,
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

#: IMAGE PATH OVERRIDE (verification-only; defaults to canonical).
#: RBSEAM_KERNEL_IMAGE=<path> boots an isolated debug-cp copy instead of this
#: journey's own OUT_DIR copy. It defaults to the canonical path built by the
#: documented command below, so CI and a clean checkout are unchanged; a local
#: runner may point it at a build made with
#: CARGO_TARGET_DIR=target/verify_rbseam_aarch64/build (see the build note in
#: the header). The override never rewrites the canonical artifact.
_IMAGE_OVERRIDE = os.environ.get("RBSEAM_KERNEL_IMAGE")
_KERNEL_IMAGE = _IMAGE_OVERRIDE or os.path.join(
    "target", "verify_rollback_seam_aarch64", "kernel-aarch64-debugcp.img")

#: This journey's own image copy (never the canonical e2e_acceptance one).
PROFILE = GuestProfile(
    name="aarch64",
    arch_field=AARCH64_PROFILE.arch_field,
    kernel_relpath=_KERNEL_IMAGE,
    qemu_env=AARCH64_PROFILE.qemu_env,
    qemu_names=AARCH64_PROFILE.qemu_names,
    machine_args=AARCH64_PROFILE.machine_args,
    tag="RBSEAM64",
)
TAG = PROFILE.tag

#: The primary scratch disk is 512 MiB -- the SAME size as the clean control --
#: with its InterFS superblock (LBA BLOCK_FS_BASE_LBA = 4096) pre-poisoned, so
#: the boot's InterFS mount refuses with CorruptMetadata before any format or
#: write, closes BLOCK_BACKING_READY, and the six fs_* answer Unavailable
#: exactly as the pre-D2 stubs did. The control uses the SAME 512 MiB disk,
#: unpoisoned, so the only difference between the primary and the control is
#: the poison: the control mounts and the same overflow commits block-backed.
#:
#: WHY NOT THE SMALL DISK (the preferred approach is provably impossible here):
#:   * InterFS refuses when total - journal_reserved - BLOCK_FS_BASE_LBA
#:     < MIN_INTERFS_REGION_SECTORS, i.e. total < 4096 + 3328 + 35 = 7459
#:     sectors (3.6 MiB) (storage/filesystem.rs region_for_layout;
#:     storage/interfs.rs MIN_REGION_SECTORS = 35).
#:   * But the AArch64 boot's OTA3 ring3 self-test uses the FIXED qemu_virt
#:     region base_lba=40960, slot_sectors=32768
#:     (interos_ota::store::QEMU_VIRT_OTA_BASE_LBA / _SLOT_SECTORS; printed
#:     as "[OTA3] ring3 path present ... base_lba=40960 slot_sectors=32768"
#:     at kernel-aarch64/src/main.rs:2094). On a disk below
#:     40960 + 32768 = 73728 sectors (36 MiB) that region is out of range,
#:     OTA3's persistence fails, and the lifecycle crash-loops the failed
#:     service (observed on the 2 MiB disk: "[OTA3] ... persistence_failed"
#:     then repeated "Recovered a failed service" with no install progress).
#:     73728 > 7459, so no disk size is both below the InterFS refusal
#:     threshold and large enough for OTA3. The small disk is therefore
#:     impossible without a kernel change (out of scope).
#:   * The sanctioned fill-until-NoSpace alternative is not reachable from the
#:     journey console: ingestion caps a container at MAX_BLOB_SIZE=60000 and
#:     such a payload is journal-inline (it never touches InterFS), the
#:     registry/store cap blobs at 32 (32 * 60000 ~ 1.9 MiB, far below even a
#:     36 MiB InterFS region), and the BOOT_META writer uses fixed small
#:     record/envelope paths, not an arbitrary /data file. There is no
#:     console primitive to fill InterFS deterministically.
#: So the trigger is a source-proven ENGINEERED REFUSAL instead: the host
#: pre-poisons LBA 4096 (the InterFS superblock) with a non-blank sector that
#: is not a valid superblock. `init_block_filesystem_with_layout` ->
#: `mount_region` -> `Superblock::decode` returns InvalidFormat, and
#: `region_is_blank` is false (the poison is non-uniform), so it returns
#: CorruptMetadata WITHOUT formatting; the boot logs WARN and leaves
#: BLOCK_BACKING_READY closed. The poison is at LBA 4096, disjoint from the
#: journal region [total-3328, total) and from the OTA3 region
#: [40960, 73728); the mount refuses before writing, so neither is touched.
#: The journal binds and commits normally; the clean control disk mounts and
#: commits block-backed, proving the poison (not the disk size) is the
#: trigger.
INTERFS_SUPERBLOCK_LBA = 4096  # storage/filesystem.rs BLOCK_FS_BASE_LBA
PRIMARY_DISK_BYTES = 512 * 1024 * 1024  # poisoned: mount refused, gate closed
FULL_DISK_BYTES = 512 * 1024 * 1024     # clean control: mount OK, block-backed


def poison_interfs_superblock(disk_path):
    """Pre-write a non-blank, non-superblock sector at LBA 4096.

    Deterministic from source: the InterFS mount reads this sector as its
    superblock, `Superblock::decode` rejects the magic (InvalidFormat), and
    `region_is_blank` is false (the 0xA5 byte makes the sector non-uniform),
    so the mount returns CorruptMetadata instead of formatting. The journal
    and OTA3 regions are disjoint from LBA 4096 and are not written.
    """
    with open(disk_path, "r+b") as fh:
        fh.seek(INTERFS_SUPERBLOCK_LBA * 512)
        sector = bytearray(512)
        sector[0] = 0xA5  # non-blank, not "IOFS"
        fh.write(sector)
        fh.flush()
        os.fsync(fh.fileno())

ID_A = "com.example.rbs.alpha"
ID_B = "com.example.rbs.beta"
ID_C = "com.example.rbs.gamma"
PUB = "rollback-seam-dev"

# Container sizes chosen by the trigger arithmetic in the module docstring:
# alpha (50000) commits alone inside the 65024-byte PKG1 capacity; alpha +
# beta (70068 encoded) overflow it, and beta's PKG2 inline arm (70070)
# overflows too, forcing the block-backed fallback, which the boot-time
# InterFS gate refuses (the primary disk's superblock is pre-poisoned, so the
# mount returns CorruptMetadata and the gate stays closed) with Unavailable.
# The sign_rapp header adds 182 bytes (caps=(15,) -> one 2-byte entry), so
# the payloads are container_size - 182.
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
    and beta's PKG2 inline arm (forcing the block-backed fallback, which the
    boot-time InterFS gate refuses on the journey's undersized disk -- see
    DISK-SIZING PROOF in the module docstring). Returns (ok, note)."""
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
            f"-> block-backed fallback -> boot-time InterFS mount refused "
            f"(LBA 4096 superblock pre-poisoned -> CorruptMetadata, gate closed) "
            f"-> fs_reserve Unavailable -> put failure -> rollback")
    return ok, note


def run_full_disk_control(bat, ctx, profile, out_dir):
    """LEG 2 (negative control / positive leg): the same alpha+beta overflow on
    the SAME 512 MiB disk, UNPOISONED, where the InterFS mount succeeds and
    the block-backed put commits. This is the control that proves the
    poisoned-mount halt is the boot-time gate (InterFS refused -> Unavailable)
    and not an overflow the store cannot commit at all; it also proves
    D2-put's happy path is intact. The only difference from the primary is the
    superblock poison, so this leg isolates it.

    Expected: `[RAPP_FAULT] INSTALL COMMITTED id=<beta>`, no HALT_AT_ROLLBACK,
    the boot log shows the InterFS mount OK, and the host-parsed newest kind-5
    is PKG2 with alpha+beta where beta is block_backed.
    """
    tag = profile.tag
    print(f"[{tag}] LEG 2 (negative control): SAME 512 MiB disk, unpoisoned, "
          f"same overflow, InterFS mount live", flush=True)
    disk = fresh_scratch_disk(out_dir, "rsfull", FULL_DISK_BYTES, os.getpid())
    guest = Guest(profile, out_dir, disk, "rs_full_boot1.txt")
    try:
        guest.start()
        guest.send(f"RAPP_TRUST {pub_of(ctx['key']).hex()} {PUB}")
        bat.expect(guest.reader, f"[RAPP_HOST] TRUSTED publisher={PUB}",
                   "control: publisher root installed (clean disk)")

        # Positive precondition: the clean disk mounts InterFS and opens the
        # block-backed gate. If this fails, the control is void, not a pass.
        full_log = guest.reader.captured_logs
        bat.check(any("[OK] package store: InterFS data filesystem mounted" in line
                      for line in full_log),
                   "control: the clean-disk boot mounted InterFS and opened the "
                   "block-backed gate (positive precondition)")

        legacy_install(bat, guest, ID_A, ctx["pkg_a"])
        bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={ID_A} version=1.0.0",
                   "control: alpha v1.0.0 installed cleanly on the clean disk",
                   timeout=120.0)

        guest.send("RAPP_FAULT_ROLLBACK status")
        bat.expect(guest.reader, R_ROLLBACK_DISARMED,
                   "control: rollback seam DISARMED before arming")
        if not upload(bat, guest, ID_B, ctx["pkg_b"]):
            return False, "control: beta transfer never completed"
        guest.send("RAPP_FAULT_ROLLBACK arm")
        bat.expect(guest.reader, R_ROLLBACK_ARMED,
                   "control: rollback seam armed (clean disk)")
        guest.send("RAPP_FAULT_ROLLBACK status")
        bat.expect(guest.reader, R_ROLLBACK_ARMED,
                   "control: rollback seam status confirms ARMED while armed")

        # The install must COMMIT block-backed: no rollback, no halt.
        guest.send("RAPP_FAULT_INSTALL")
        committed = guest.reader.wait_for(f"{R_FAULT_COMMITTED} id={ID_B}", timeout=180.0)
        bat.check(committed,
                  "control: the same alpha+beta overflow COMMITTED block-backed "
                  "on the clean disk (no rollback, no halt)")
        bat.expect_absent_lines(guest.reader.captured_logs, R_HALT_AT_ROLLBACK,
                                "control: no HALT_AT_ROLLBACK on the clean disk "
                                "(the overflow commits; the rollback leg is the "
                                "poisoned-mount one)")
        bat.expect_absent_lines(guest.reader.captured_logs, R_FAULT_FAILED,
                                "control: no INSTALL FAILED on the clean disk")

        guest.save_log()
        guest.stop()  # journal commits are synchronous; state is durable

        # Host-side proof that the block-backed record really committed: the
        # newest kind-5 is PKG2 with alpha+beta, and beta's entry is
        # block_backed (its inline arm overflowed the 65024 record).
        jd = JournalDisk(disk, log=lambda m: print(f"[{tag}] {m}", flush=True))
        try:
            pay_new, _older = jd.locate_newest(
                KIND_PACKAGE_PAYLOAD, payload_magic=b"PKG2",
                must_contain=[ID_A.encode(), ID_B.encode()],
                min_payload_len=1024)
            pkg = parse_pkg_record(pay_new.payload)
            bat.check(pkg["magic"] == b"PKG2" and pkg["count"] == 2,
                      f"control: the newest kind-5 record is PKG2 with alpha+beta "
                      f"(magic={pkg['magic']!r}, count={pkg['count']})")
            beta = next((b for b in pkg["blobs"] if b["id"] == ID_B), None)
            bat.check(beta is not None and beta["block_backed"],
                      "control: beta is stored block-backed in that record "
                      "(the D2-put happy path on the clean disk)")
            alpha = next((b for b in pkg["blobs"] if b["id"] == ID_A), None)
            bat.check(alpha is not None and not alpha["block_backed"],
                      "control: alpha remains inline in the same PKG2 record")
        finally:
            jd.close()
        return True, ("clean-disk control: the same alpha+beta overflow commits "
                     "PKG2 block-backed (beta block_backed, alpha inline), "
                     "no halt, InterFS mounted and gate open")
    except Exception:
        try:
            guest.save_log()
        finally:
            guest.hard_kill()
        raise


def run_scenario(bat, ctx, profile, out_dir):
    """The full two-boot interrupted-rollback journey. Parameterized by
    profile/out_dir so the riscv64 sibling drives the identical scenario."""
    tag = profile.tag
    disk = fresh_scratch_disk(out_dir, "rs", PRIMARY_DISK_BYTES, os.getpid())
    # Engineered refusal: poison the InterFS superblock at LBA 4096 so the
    # boot mount returns CorruptMetadata before any write and closes the
    # block-backed gate. Same 512 MiB size as the clean control disk; the
    # poison (not the size) is the trigger. See the DISK-SIZING / engineered
    # refusal proof above the constants.
    poison_interfs_superblock(disk)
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
        #    by the boot-time InterFS gate (the primary disk's superblock at
        #    LBA 4096 is pre-poisoned, so the mount returns CorruptMetadata
        #    before any write and the gate is closed), and rollback_install
        #    halts at the seam.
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

    # ---- LEG 2 (negative control / positive leg): the same overflow on the
    # ---- SAME 512 MiB disk, unpoisoned, where InterFS mounts and the
    # ---- block-backed put commits. Proves the poisoned-mount halt is the
    # ---- boot gate, not an uncommittable overflow, and that D2-put's happy
    # ---- path is intact.
    control_ok, control_note = run_full_disk_control(bat, ctx, profile, out_dir)
    if not control_ok:
        return "FAIL", ("interrupted rollback pinned at HALT_AT_ROLLBACK (alpha-only "
                        "kind-5, beta Staged kind-1, no snapshot section); boot 2 "
                        "recovered fail-closed (alpha intact, beta rolledback, seams "
                        f"disarmed, gamma converged) BUT the full-disk control FAILED: "
                        + control_note)
    return "PASS", ("interrupted rollback pinned at HALT_AT_ROLLBACK (alpha-only kind-5, "
                    "beta Staged kind-1, no snapshot section); boot 2 recovered fail-closed "
                    "(alpha intact, beta rolledback, seams disarmed, gamma converged); "
                    "LEG 2 full-disk control: " + control_note)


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
        f"[{TAG}]   Trigger after D2-put: the primary 512 MiB disk's InterFS superblock\n"
        f"[{TAG}]   at LBA 4096 is pre-poisoned, so the boot refuses the mount with\n"
        f"[{TAG}]   CorruptMetadata before any write and closes the block-backed gate\n"
        f"[{TAG}]   (the small-disk alternative is impossible: OTA3 needs the fixed\n"
        f"[{TAG}]   73728-sector region and crash-loops below the 7459-sector InterFS\n"
        f"[{TAG}]   refusal threshold; the console has no fill primitive). LEG 2 uses\n"
        f"[{TAG}]   the SAME 512 MiB disk unpoisoned and proves the same overflow\n"
        f"[{TAG}]   commits PKG2 block-backed with no halt, so the poison -- not the\n"
        f"[{TAG}]   disk size -- is the trigger.\n"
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