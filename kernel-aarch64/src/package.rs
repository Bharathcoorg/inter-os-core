// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! AArch64 glue for the shared kernel core's package blob store.
//!
//! The core (`interos_kernel_core::package::store`) owns the PKG1/PKG2 record
//! format, the rollback/reclaim logic and the quotas; it reaches the machine
//! through exactly one seam: a `PackageStoreBackend` function table installed
//! once at boot. With no backend installed every store operation fails closed,
//! so installing this module's table is the whole cost of giving AArch64
//! durable package payloads.
//!
//! WHAT THIS GLUE MAPS:
//! * `commit_record` / `load_record` route to the core journal
//!   (`storage::persistent::commit_kind` / `load_latest_kind`) on journal kind
//!   5, the package-blob kind. The journal's two-slot alternating pair,
//!   payload-before-header publish order, keyed record tag and boot-device
//!   guard are all the core journal's, not reimplemented here.
//! * The six content-addressed filesystem operations route to the shared
//!   kernel-core InterFS APIs on the journal-bound device, the device lent
//!   per operation through the core's `with_exclusive_block_device` — the
//!   same lending primitive the D2 lister uses. They are gated by a
//!   boot-time mount ([`init_pkg_backing_filesystem`], run after the journal
//!   bind and before the restore): with the data filesystem mounted they
//!   serve the store's block-backed put path (checked reservation, chunked
//!   write, transactional truncate publish, extent-freeing remove — the x86
//!   facade's semantics, mirrored onto the core's `_with_device` APIs); with
//!   the mount refused (no device, corrupt or foreign superblock,
//!   boot-device protection, too-small region) every operation answers
//!   `Unavailable` exactly as the stubs did, and the boot log says so loudly.
//!   The inline lifecycle (payloads up to `MAX_BLOB_SIZE`) needs only the
//!   journal record and is fully served either way; a block-backed put fails
//!   closed inside the store instead of committing a digest that points
//!   nowhere when the gate is down.
//! * `record_capacity` is derived from the journal's own slot geometry, so the
//!   bound this backend advertises is the bound `commit_kind` enforces.

// The RAPP package parser and classical Ed25519 verifier (Step 3 of the
// cross-arch parity plan). It lives beside the store glue because both are
// AArch64 sides of the same package subsystem: this file persists verified
// payloads, `rapp` decides which payloads are authentic enough to persist.
pub mod rapp;
// The durable package registry (Step 4): the authoritative record of what
// this device launches, on journal kind 1 (the x86 registry's kind, free on
// this architecture). `registry` owns the record and its transitions;
// `lifecycle` owns the capability-41-gated install/uninstall transactions and
// their boot self-test.
pub mod registry;
pub mod lifecycle;
// The launch integration (Step 5): resolves an Active registry record into a
// running task — verified blob re-read, manifest bound to the record by
// signer and digest, real AArch64 ELF load, task named after the package id so
// the lifecycle's live-task uninstall check binds — plus its boot self-test.
pub mod launch;
// The test-only fault seam (debug-control-plane): a deterministic halt point
// inside the install transaction's stage -> put window. Compiled out of
// production, where the install keeps its real ordering and the console has no
// verb that can pin a crash.
#[cfg(feature = "debug-control-plane")]
pub mod fault;

use core::sync::atomic::{AtomicBool, Ordering};

use interos_kernel_core::package::store::{
    install_package_store_backend, package_store_backend, PackageStoreBackend, PackageStoreError,
    MAX_BLOB_SIZE,
};
use interos_kernel_core::storage::block::BlockDevice;
use interos_kernel_core::storage::interfs::FsBackendError;
use interos_kernel_core::storage::persistent::{self, PersistentError};
use interos_kernel_core::storage::{SECTOR_SIZE, SLOT_SECTORS};

/// The journal record kind the package blob store commits to on this architecture.
///
/// WHY kind 5: the x86 package engine uses kind 5 for its PKG records, and on
/// AArch64 kind 5 has no other user — kind 4 is the VFS DTA1 snapshot
/// (`src/vfs.rs`) and kind 9 is the verified-boot rollback-floor selftest
/// (`src/storage.rs`), the two kinds that collide with the x86 table if reused
/// here. The core journal pins every kind to its own slot pair, so kind 5 gets
/// addresses no other AArch64 record can touch. The package *registry* takes
/// kind 1 — the x86 registry's kind, also free on this architecture — see
/// [`registry::JOURNAL_KIND_PACKAGE_REGISTRY`].
pub const JOURNAL_KIND_PACKAGE_BLOB: u8 = 5;

/// The payload capacity this backend advertises to the store.
///
/// WHY derived and not a literal: one journal slot holds `SLOT_SECTORS - 1`
/// payload sectors (the header owns sector 0), and that expression *is* the
/// journal's `PAYLOAD_CAPACITY`. Deriving it here means the capacity the store
/// sizes its PKG1/PKG2 records to can never drift from the capacity the journal
/// enforces — the exact drift (65472 vs 65024) that made the x86 engine promise
/// a band it could never commit. The core's installer refuses any capacity
/// above the journal's, so a wrong value here fails at install, not at first
/// use.
pub const PACKAGE_RECORD_CAPACITY: usize = ((SLOT_SECTORS - 1) as usize) * SECTOR_SIZE;

/// Maps a journal verdict onto the store's error vocabulary.
///
/// WHY the variants are enumerated and not a wildcard: `Unavailable` means
/// "the platform cannot serve the operation", which is precisely what the
/// journal answers when no block device is bound. Every other journal verdict
/// — a corrupt record, an oversized payload, an I/O failure, a boot-device
/// write refusal — is a refusal by a backend that *could* serve, and the store
/// must hear `Failed`. Enumerating the variants makes a new `PersistentError`
/// variant fail this match at compile time instead of being silently folded
/// into one bucket or the other.
fn map_journal_error(err: PersistentError) -> PackageStoreError {
    match err {
        PersistentError::Unavailable => PackageStoreError::Unavailable,
        PersistentError::Corrupt
        | PersistentError::TooLarge
        | PersistentError::Io
        | PersistentError::BootDeviceProtected => PackageStoreError::Failed,
    }
}

/// Commits one PKG1/PKG2 record to journal kind 5.
fn commit_record(payload: &[u8]) -> Result<(), PackageStoreError> {
    persistent::commit_kind(payload, JOURNAL_KIND_PACKAGE_BLOB)
        .map(|_generation| ())
        .map_err(map_journal_error)
}

/// Loads the newest digest-valid PKG1/PKG2 record from journal kind 5.
fn load_record(buf: &mut [u8]) -> Result<Option<(u64, usize)>, PackageStoreError> {
    persistent::load_latest_kind(buf, JOURNAL_KIND_PACKAGE_BLOB).map_err(map_journal_error)
}

// ---- The six content-addressed filesystem operations -----------------------
//
// WHAT THESE MAP TO (the x86 mirror): the x86 store's `write_backing_file`
// composes reserve -> chunked write-range -> truncate-publish, its blob read
// walks `load_data_file_range`, and its delete goes through
// `remove_data_file` — every one of them an x86-facade call over the same
// kernel-core `_with_device` APIs this glue calls, with the device reached
// the same way. The three semantics the store relies on are therefore
// identical here by construction:
//
// * SPACE REFUSAL BEFORE WRITES: `fs_reserve` is the checked reservation
//   (`reserve_data_file_checked_with_device`), which measures the data
//   region's allocation bitmap and refuses with measured console numbers
//   before a single payload sector is written. (The x86 store's facade
//   composes the unchecked twin; the checked one is this glue's choice
//   because the store copies the payload in only after the reservation
//   succeeds, and a refusal halfway through would strand a partial file —
//   the checked API exists precisely to refuse before the copy, and the
//   wiring contract for this glue names it. The store maps both refusals to
//   the same `put_verified` failure, so the put path's behaviour is
//   unchanged; only the refusal's loudness differs.)
// * TRANSACTIONAL PUBLISH: `fs_write_range` ->
//   `store_data_file_range_with_device` and `fs_truncate` ->
//   `truncate_data_file_with_device` are the same core calls the x86 path
//   composes; the final truncate publishes the streamed length, the file's
//   commit point, and the chunk writes carry the transaction that makes an
//   interrupted stream recoverable.
// * REMOVE FREES THE EXTENT: `fs_remove` -> `remove_data_file_with_device`,
//   the transactional delete that hands the sectors back (`FileNotFound`
//   maps to `Ok` inside the core — the delete's idempotence, which the
//   sweep's retry-after-crash relies on).
//
// WHY the device is lent per operation and not held: the core holds the
// bound device behind its one-slot binding, and the journal commits through
// that same slot. `with_exclusive_block_device` takes the device out for the
// duration of one operation and re-arms the slot unconditionally afterwards
// (every path, including a closure early-return), so a filesystem operation
// never shares the device with a concurrent journal commit and never leaves
// the journal without one. This is the D2 lister's lending pattern, applied
// to the six operations.
//
// WHY `vault_base` is `None`: the same reason the lister gives — the core
// derives the region from the device size when the caller supplies no vault
// base, and AArch64 mounts no explicit vault. The region therefore ends
// exactly at the journal's tail reservation, which is the canonical layout
// disjointness the journal and InterFS share the device by: every call below
// reuses the core's region policy rather than naming a sector, so no glue
// code can hand-roll an overlap.
//
// WHY `Unavailable` while the gate is closed: it is the stubs' answer and
// still the honest one — the platform cannot serve an operation on a
// filesystem this boot did not mount (or could not prove). `Failed` would
// claim a filesystem that exists refused the work. The gate opens only on a
// successful [`init_pkg_backing_filesystem`], so a mount failure leaves
// every operation refusing exactly as before, with the boot log saying so.
//
// THE INGESTION BOUNDARY (do not raise from this file): `MAX_BLOB_SIZE`
// (60000) still caps what package *ingestion* accepts — the console
// `RAPP_BEGIN` transfer (`src/input_queue.rs`) and the lifecycle candidate
// check (`package/lifecycle.rs`) both refuse a container above it, and
// deliberately so: enabling the store's block-backed put is what this glue
// does, and making >60000-byte *packages* ingestible is a separate product
// decision (the future candidate-store path), not a side effect of wiring
// the filesystem. The boot self-test below proves the store path directly
// (`put_verified` with a >`MAX_BLOB_SIZE` payload), which bypasses the
// ingestion caps by design and proves nothing about them.

/// Whether the block-backed data filesystem is usable this boot.
///
/// WHY a boot-time gate and not a per-call probe: the six operations must
/// agree with each other and with the store about whether the medium can
/// serve them, and the one fact that decides it — the boot mount succeeded —
/// is established exactly once, before the first operation can run. A
/// closed gate reproduces the stubs' `Unavailable` answer verbatim.
static BLOCK_BACKING_READY: AtomicBool = AtomicBool::new(false);

/// Whether the block-backed data filesystem was mounted this boot.
pub fn block_backing_ready() -> bool {
    BLOCK_BACKING_READY.load(Ordering::Acquire)
}

/// Mounts (or formats a blank) the InterFS data filesystem on the
/// journal-bound device, and opens the six filesystem operations' gate only
/// on success.
///
/// WHY this runs at boot and not lazily at the first put: the store's put
/// path writes the backing file *before* the journal commit, so the
/// filesystem must exist — or be provably formattable — before the first
/// block-backed put is attempted; a lazy mount that failed halfway would
/// strand exactly the orphan the boot sweep exists to clean. The x86 kernel
/// mounts in `fs::init` for the same reason; this is the arch boot path's
/// equivalent, run after [`crate::storage::bind_journal_device`] and before
/// [`restore_durable_state`] (whose sweep enumerates the very region this
/// mounts).
///
/// WHY the mount is guarded by the lending primitive: mounting is a device
/// operation — a blank region is formatted (superblock, bitmap and inode
/// table written), and a mounted region's interrupted transaction is
/// recovered through a guarded republish — so the journal must not be
/// committing through the binding slot while it runs. The primitive empties
/// the slot for the mount's duration and re-arms it unconditionally; boot is
/// single-CPU at this point, so the window costs nothing.
///
/// WHAT THE MOUNT NEVER TOUCHES: the region ends at the journal's tail
/// reservation by construction (the core's canonical layout policy,
/// `vault_base = None`), the boot-area guard refuses any write that would
/// overlap the running image, and a corrupt or foreign superblock is
/// refused, never reformatted. The journal region is disjoint from the
/// filesystem region by the same policy the journal's tail reservation
/// feeds into — no glue code computes a sector.
///
/// Fail-closed contract: every refusal path (no device bound, mount
/// refused, binding vanished) leaves [`BLOCK_BACKING_READY`] closed, the six
/// operations answering `Unavailable` exactly as the stubs did, and the boot
/// log stating the refusal loudly. Never half-enabled.
pub fn init_pkg_backing_filesystem() {
    if !persistent::is_block_device_bound() {
        crate::kprintln!(
            "[WARN] package store: no block device is bound; the InterFS data filesystem cannot be mounted and block-backed payload put stays disabled this boot (fail closed — the six filesystem operations answer Unavailable; inline payloads up to {} bytes remain durable on the journal).",
            MAX_BLOB_SIZE
        );
        return;
    }
    let outcome = persistent::with_exclusive_block_device(|device| {
        interos_kernel_core::storage::filesystem::init_block_filesystem_with_device(device, None)
    });
    match outcome {
        Some(Ok(())) => {
            BLOCK_BACKING_READY.store(true, Ordering::Release);
            crate::kprintln!(
                "[OK] package store: InterFS data filesystem mounted on the journal-bound device; block-backed payload put enabled (PKG2 payloads above {} bytes reach the block filesystem; the journal tail region is disjoint by the core's canonical layout).",
                MAX_BLOB_SIZE
            );
        }
        Some(Err(err)) => {
            crate::kprintln!(
                "[WARN] package store: InterFS data filesystem mount refused ({:?}); block-backed payload put stays disabled this boot (fail closed — the six filesystem operations answer Unavailable; inline payloads up to {} bytes remain durable on the journal).",
                err,
                MAX_BLOB_SIZE
            );
        }
        None => {
            crate::kprintln!(
                "[WARN] package store: the journal's device binding went away between the check and the mount; block-backed payload put stays disabled this boot (fail closed)."
            );
        }
    }
}

/// Maps a filesystem verdict onto the store's error vocabulary.
///
/// WHY everything is `Failed`: `Unavailable` means "the platform cannot
/// serve", and this glue has already answered that for the two situations
/// that mean it — the gate closed, or the device gone from the binding slot
/// (see [`with_pkg_backing_device`]). Every `FsBackendError` verdict — no
/// space, file too large, too many files, corrupt metadata, boot-device
/// protection, read-only, integrity violation, I/O — is a refusal by a
/// filesystem that exists and was reached, and the store must hear `Failed`.
/// Enumerating the variants makes a new one fail this match at compile time
/// instead of being silently folded into a bucket.
fn map_fs_error(err: FsBackendError) -> PackageStoreError {
    match err {
        FsBackendError::Io(_)
        | FsBackendError::InvalidFormat
        | FsBackendError::NoSpace
        | FsBackendError::TooManyFiles
        | FsBackendError::FileNotFound
        | FsBackendError::InvalidPath
        | FsBackendError::FileTooLarge
        | FsBackendError::CorruptMetadata
        | FsBackendError::UnsupportedVersion
        | FsBackendError::BootDeviceProtected
        | FsBackendError::ReadOnly
        | FsBackendError::IntegrityViolation => PackageStoreError::Failed,
    }
}

/// Runs one filesystem operation against the journal-bound device, behind
/// the boot mount gate.
///
/// WHY the gate is checked before the loan: a closed gate must not touch the
/// device at all — the journal keeps the slot for itself, and the operation
/// answers the stubs' `Unavailable` without a sector read or write.
fn with_pkg_backing_device<R>(
    operation: impl FnOnce(&mut (dyn BlockDevice + Send)) -> Result<R, FsBackendError>,
) -> Result<R, PackageStoreError> {
    if !BLOCK_BACKING_READY.load(Ordering::Acquire) {
        return Err(PackageStoreError::Unavailable);
    }
    match persistent::with_exclusive_block_device(|device| operation(device)) {
        Some(result) => result.map_err(map_fs_error),
        // WHY None is Unavailable and not Failed: the gate says the mount
        // succeeded, but the binding slot is empty — only an unbind could do
        // that, and an operation that cannot reach the device cannot be
        // served. The journal answers the same situation the same way.
        None => Err(PackageStoreError::Unavailable),
    }
}

fn fs_reserve(path: &str, capacity: u64) -> Result<(), PackageStoreError> {
    with_pkg_backing_device(|device| {
        interos_kernel_core::storage::filesystem::reserve_data_file_checked_with_device(
            device, path, capacity, None,
        )
        .map(|_report| ())
    })
}

fn fs_write_range(
    path: &str,
    offset: u64,
    data: &[u8],
) -> Result<usize, PackageStoreError> {
    with_pkg_backing_device(|device| {
        interos_kernel_core::storage::filesystem::store_data_file_range_with_device(
            device, path, offset, data, None,
        )
    })
}

fn fs_truncate(path: &str, new_size: u64) -> Result<(), PackageStoreError> {
    with_pkg_backing_device(|device| {
        interos_kernel_core::storage::filesystem::truncate_data_file_with_device(
            device, path, new_size, None,
        )
    })
}

fn fs_load_range(
    path: &str,
    offset: u64,
    out: &mut [u8],
) -> Result<usize, PackageStoreError> {
    with_pkg_backing_device(|device| {
        interos_kernel_core::storage::filesystem::load_data_file_range_with_device(
            device, path, offset, out, None,
        )
    })
}

fn fs_len(path: &str) -> Result<u64, PackageStoreError> {
    with_pkg_backing_device(|device| {
        interos_kernel_core::storage::filesystem::data_file_len_with_device(device, path, None)
    })
}

fn fs_remove(path: &str) -> Result<(), PackageStoreError> {
    with_pkg_backing_device(|device| {
        interos_kernel_core::storage::filesystem::remove_data_file_with_device(device, path, None)
    })
}

/// The AArch64 function table for the core blob store's seam.
///
/// Plain `fn` pointers and a `usize`: the table is `Copy`, holds no device,
/// lock or architecture state, and can be installed into the core's static
/// exactly once.
pub fn aarch64_package_store_backend() -> PackageStoreBackend {
    PackageStoreBackend {
        commit_record,
        load_record,
        fs_reserve,
        fs_write_range,
        fs_truncate,
        fs_load_range,
        fs_len,
        fs_remove,
        record_capacity: PACKAGE_RECORD_CAPACITY,
    }
}

// ---- D2 arch glue: the block-backed lister -------------------------------
//
// The store's orphan sweep enumerates the medium's content-addressed backing
// namespace before deleting what no restored blob references. The D2 primitive
// that does the enumeration is
// `storage::filesystem::for_each_pkg_backing_file_with_device`, the same one
// `kernel/src/storage/filesystem.rs::list_pkg_backing_files` uses on x86. This
// glue installs that primitive as the store's lister, so the sweep's deletion
// and the enumeration are the D2 code path and not a per-architecture
// re-implementation.
//
// WHY a `fn` pointer and not a closure: the store's lister seam is a bare
// function pointer (`PkgBackingLister`), and the core deliberately holds no
// device, lock or architecture state. The bound device is reached inside the
// call through the core's own `with_exclusive_block_device`, the same lending
// primitive the journal and the OTA staging path use, so the sweep never holds
// a device reference the journal could also be holding.
//
// WHY `vault_base` is `None`: the core's filesystem layer derives the vault
// base from the device size when the caller does not supply one, and the
// AArch64 glue has no vault placement to state (the journal-bound device is the
// one the store writes to). The x86 path passes its vault base because x86
// mounts an explicit vault; AArch64 does not, so it leaves the derived base.
//
// WHAT THE LISTER DOES AND DOES NOT DO: the lister only enumerates, and the
// store only deletes what the reference check gates. The put path it makes
// meaningful is the six `fs_*` operations above, which now serve the
// block-backed write whenever the boot mount gate is open — so with put live,
// a crash-orphaned backing file is creatable on this architecture, and this
// lister is what reclaims it at the next boot's restore. The enumeration stays
// read-only (the core primitive mounts read-only) and the deletions stay the
// store's gated decision, exactly as before.

/// Enumerates the medium's package backing files through the D2 primitive.
///
/// The visitor receives every name under `/data/.pkg.` in the bound device's
/// data region, bounded by `MAX_INODES` visits (the inode table is the only
/// place such names exist) and read-only: the scan must not write, because it
/// runs while the device is lent exclusively and a write would re-enter the
/// journal's binding. Deletion is the store's decision, after the enumeration
/// returns, and goes through the backend's `fs_remove`.
fn aarch64_list_pkg_backing_files(visit: &mut dyn FnMut(&str) -> bool) {
    // WHY the device is lent for the whole enumeration and returned
    // unconditionally: the core's lending primitive re-arms the binding slot on
    // every path, including an early return, so the journal stays usable.
    let _ = interos_kernel_core::storage::persistent::with_exclusive_block_device(|device| {
        // WHY the error is dropped: the lister contract is best-effort, and the
        // sweep treats a short enumeration as "nothing swept, retry next boot"
        // (see `sweep_orphan_backing_files`'s truncation handling). A scan that
        // could not read the table must not abort the boot.
        let _ = interos_kernel_core::storage::filesystem::for_each_pkg_backing_file_with_device(
            device,
            None,
            visit,
        );
    });
}

/// Installs the AArch64 backend onto the core blob store's seam.
///
/// Called once during boot, after the journal's block device is bound
/// (`storage::bind_journal_device`). The core refuses a second install and
/// refuses an invalid capacity, so a boot path cannot silently redirect the
/// store to another device; this function reports the refusal rather than
/// pretending success.
///
/// Returns whether the backend is now installed.
pub fn install() -> bool {
    match install_package_store_backend(aarch64_package_store_backend()) {
        Ok(()) => {
            crate::kprintln!(
                "[OK] package store: AArch64 backend installed (journal kind {}, record capacity {} bytes).",
                JOURNAL_KIND_PACKAGE_BLOB,
                PACKAGE_RECORD_CAPACITY
            );
            true
        }
        Err(()) => {
            crate::kprintln!(
                "[WARN] package store: backend install refused (a backend is already installed, or the advertised capacity is outside the journal's band)."
            );
            false
        }
    }
}

/// Installs the AArch64 block-backed lister onto the core store's sweep seam.
///
/// Called once during boot, after the journal's block device is bound
/// (`storage::bind_journal_device`) and after the store backend is installed
/// (`install()`), and **before** [`restore_durable_state`] so the cross-boot
/// orphan sweep runs with a working enumeration. The sweep itself fires inside
/// the core's `restore`, which this pass calls after the registry restore.
///
/// WHY after the bind and before the restore: the lister enumerates the very
/// device the journal commits on, so it must exist before the first restore can
/// sweep, and installing it after the restore would sweep one boot late.
///
/// WHY fail closed when no device is bound: if the journal has no device, the
/// core's lending primitive answers `None` and the lister visits nothing, so
/// the sweep is a silent no-op. That is the honest answer for a device that
/// does not exist, and it keeps the boot from refusing over a capability the
/// platform never claimed.
///
/// Returns whether the lister is installed. The core refuses a second install,
/// so a boot path that calls this twice gets `false` and the first install
/// still stands.
pub fn install_pkg_backing_lister() -> bool {
    match interos_kernel_core::package::store::install_pkg_backing_lister(
        aarch64_list_pkg_backing_files,
    ) {
        Ok(()) => {
            crate::kprintln!(
                "[OK] package store: AArch64 backing-file lister installed (orphan sweep enumerates the journal-bound device through the D2 primitive)."
            );
            true
        }
        Err(()) => {
            crate::kprintln!(
                "[WARN] package store: backing-file lister install refused (a lister is already installed, or the platform has no bound device); the orphan sweep stays a no-op this boot."
            );
            false
        }
    }
}

/// Restores the durable package state at boot: the blob-store payloads from
/// the newest kind-5 record and the registry from the newest kind-1 image,
/// then reconciles the restored Staged NativeRapp records against the restored
/// payload store (see
/// [`registry::PackageRegistry::reconcile_staged_native_rapp_records`]).
///
/// Called once during boot after [`install`] (so the store's backend seam is
/// in place) and before any package-lifecycle surface is exercised. Both
/// restores are fail-closed and independent: a missing record restores empty
/// (the shipped state), and a corrupt or unreadable registry image leaves the
/// registry empty and latches durable writes off inside
/// [`registry::PackageRegistry::restore`] rather than letting a later mutation
/// silently overwrite media this boot could not read. The reconcile pass runs
/// after both restores and before any lifecycle or launch surface, so no
/// surface observes a Staged record the store cannot bind.
///
/// The publisher trust roots and CRL (journal kinds 3 and 2) are restored by
/// [`restore_trust_state`], which runs **before** this pass: no registry or
/// lifecycle surface observes a trust state that is not yet final. The
/// registry restore itself never consults trust.
pub fn restore_durable_state() {
    // Payloads: the core store reads the newest kind-5 record through the
    // installed backend. An absent or unreadable record restores empty; the
    // store does not distinguish the two outwardly, so the line below states
    // the pass, not a fabricated count.
    interos_kernel_core::package::store::PACKAGE_BLOB_STORE.lock().restore();
    crate::kprintln!(
        "[OK] package store: durable payload restore pass complete over journal kind {} (an absent or unreadable record restores empty).",
        JOURNAL_KIND_PACKAGE_BLOB
    );

    // Registry: the newest kind-1 image, with the fail-closed rules the
    // registry module documents.
    use registry::RegistryRestoreStatus;
    let (status, entries, floors) = {
        let mut registry = crate::package::registry::PACKAGE_REGISTRY.lock();
        let status = registry.restore();
        (status, registry.entry_count(), registry.floor_count())
    };
    match status {
        RegistryRestoreStatus::Restored => crate::kprintln!(
            "[OK] package registry: restored {} record(s) and {} version floor(s) from journal kind {}.",
            entries,
            floors,
            registry::JOURNAL_KIND_PACKAGE_REGISTRY
        ),
        RegistryRestoreStatus::Absent => crate::kprintln!(
            "[OK] package registry: no registry image committed on this device yet; starting empty (fail-closed: nothing is installed or launchable until a verified package is installed)."
        ),
        RegistryRestoreStatus::CorruptRecord => crate::kprintln!(
            "[WARN] package registry: the kind-{} image is corrupt; the registry starts empty and durable package writes are refused until reboot (a corrupt image is never silently overwritten).",
            registry::JOURNAL_KIND_PACKAGE_REGISTRY
        ),
        RegistryRestoreStatus::StorageError => crate::kprintln!(
            "[WARN] package registry: the kind-{} image could not be read; the registry starts empty and durable package writes are refused until reboot.",
            registry::JOURNAL_KIND_PACKAGE_REGISTRY
        ),
    }

    // Staged NativeRapp ghost reconciliation: the capability-41 install
    // transaction commits the Staged registry record (journal kind 1) BEFORE
    // the payload is put to the blob store (journal kind 5), so a power loss
    // in that window leaves a Staged record whose payload the store cannot
    // bind. Demote those to RolledBack now — after the restore pass above and
    // before any lifecycle or launch surface runs — under the same
    // registry-then-store lock order the x86 boot pass uses. A Staged record
    // whose payload binds is left pending for explicit activation; the boot
    // never promotes.
    {
        let mut registry = crate::package::registry::PACKAGE_REGISTRY.lock();
        let store = interos_kernel_core::package::store::PACKAGE_BLOB_STORE.lock();
        registry.reconcile_staged_native_rapp_records(&store);
    }
}

/// Restores the durable publisher trust state at boot: the owner-installed
/// publisher trust roots from the newest kind-3 image and the revocation list
/// from the newest kind-2 image.
///
/// Called once during boot **before** [`restore_durable_state`] and any
/// lifecycle or registry surface runs, so the registry restore, the lifecycle
/// self-test and every install path see the restored trust decisions — the
/// x86 order, where `REVOCATION_REGISTRY.seed()` precedes the package
/// registry restore. Both restores are independent
/// and fail-closed with the registry's rules: an absent image leaves the store
/// empty (the shipped state — an empty store trusts nobody), and a corrupt or
/// unreadable image restores nothing and latches durable trust mutations off
/// inside [`rapp::PublisherTrustStore`] rather than letting a later mutation
/// silently overwrite media this boot could not read.
///
/// WHY the restore runs after the RAPP parser self-test rather than before it:
/// the parser self-test's first case proves the fail-closed default ("no trust
/// root installed, so an authentic signed container is refused") against an
/// empty store. Restoring trust first would make that proof depend on no
/// device ever having a root for the parser's fixed test key; running the
/// parser self-test on the pristine store keeps the proof unconditional.
pub fn restore_trust_state() {
    use alloc::string::ToString;
    use rapp::{publisher_fingerprint, TrustRestoreStatus, PACKAGE_TRUST};
    let (trust_status, crl_status, roots, crl_entries) = {
        let mut trust = PACKAGE_TRUST.lock();
        let trust_status = trust.restore_trust_roots();
        let crl_status = trust.restore_crl();
        // The reporting data is gathered under the same lock that performed the
        // restores: a trust decision printed from a later lock acquisition
        // could describe a store that moved on in between.
        let mut roots = alloc::vec::Vec::new();
        trust.for_each_trusted_root(|key, publisher| {
            roots.push((key, publisher.to_string(), trust.is_key_trusted(&key)));
        });
        let mut crl_entries = alloc::vec::Vec::new();
        trust.for_each_revoked_key(|key, record| {
            crl_entries.push((
                Some(publisher_fingerprint(&key)),
                None,
                record.reason,
                record.issuer.clone(),
            ));
        });
        trust.for_each_revoked_package(|id, record| {
            crl_entries.push((
                None,
                Some(id.to_string()),
                record.reason,
                record.issuer.clone(),
            ));
        });
        (trust_status, crl_status, roots, crl_entries)
    };

    match trust_status {
        TrustRestoreStatus::Restored => {
            crate::kprintln!(
                "[TRUST] {} operator-installed publisher trust root(s) restored from journal kind {}.",
                roots.len(),
                rapp::JOURNAL_KIND_PUBLISHER_TRUST
            );
            for (key, publisher, trusted) in roots.iter() {
                if *trusted {
                    crate::kprintln!(
                        "[TRUST]   root: publisher={} key={} trusted=yes",
                        publisher,
                        publisher_fingerprint(key)
                    );
                } else {
                    crate::kprintln!(
                        "[TRUST]   root: publisher={} key={} trusted=no (revoked)",
                        publisher,
                        publisher_fingerprint(key)
                    );
                }
            }
        }
        TrustRestoreStatus::Absent => crate::kprintln!(
            "[TRUST] No publisher trust root is installed on this device; every publisher is untrusted until the owner installs one."
        ),
        TrustRestoreStatus::CorruptRecord => crate::kprintln!(
            "[WARN] package trust: the kind-{} publisher trust-root image is corrupt; trust starts empty (nobody is trusted) and durable trust mutations are refused until reboot (a corrupt image is never silently overwritten).",
            rapp::JOURNAL_KIND_PUBLISHER_TRUST
        ),
        TrustRestoreStatus::StorageError => crate::kprintln!(
            "[WARN] package trust: the kind-{} publisher trust-root image could not be read; trust starts empty (nobody is trusted) and durable trust mutations are refused until reboot.",
            rapp::JOURNAL_KIND_PUBLISHER_TRUST
        ),
    }

    // WHY the CRL reports nothing when absent (the x86 shape): an empty
    // revocation list is the shipped state and states nothing, exactly as the
    // x86 `seed()` reports — only a restored list, or a failed one, earns a
    // line.
    match crl_status {
        TrustRestoreStatus::Restored => {
            crate::kprintln!(
                "[REVOCATION] persistent CRL restored from journal kind {}: {} record(s).",
                rapp::JOURNAL_KIND_PUBLISHER_CRL,
                crl_entries.len()
            );
            for (key_fp, package_id, reason, issuer) in crl_entries.iter() {
                match (key_fp, package_id) {
                    (Some(key_fp), None) => crate::kprintln!(
                        "[REVOCATION]   entry: key={} reason={:?} issuer={}",
                        key_fp,
                        reason,
                        issuer
                    ),
                    (None, Some(package_id)) => crate::kprintln!(
                        "[REVOCATION]   entry: package={} reason={:?} issuer={}",
                        package_id,
                        reason,
                        issuer
                    ),
                    (None, None) | (Some(_), Some(_)) => {}
                }
            }
        }
        TrustRestoreStatus::Absent => {}
        TrustRestoreStatus::CorruptRecord => crate::kprintln!(
            "[WARN] package trust: the kind-{} revocation-list image is corrupt; revocations start empty and durable trust mutations are refused until reboot (a corrupt image is never silently overwritten).",
            rapp::JOURNAL_KIND_PUBLISHER_CRL
        ),
        TrustRestoreStatus::StorageError => crate::kprintln!(
            "[WARN] package trust: the kind-{} revocation-list image could not be read; revocations start empty and durable trust mutations are refused until reboot.",
            rapp::JOURNAL_KIND_PUBLISHER_CRL
        ),
    }
}

/// Boot selftest signal lines for the installed backend.
///
/// WHAT THIS PROVES: the backend is installed; its advertised capacity matches
/// the journal's; the kind-5 read path runs through the bound block device and
/// reports exactly what is committed there (or that nothing is); and the
/// content-addressed filesystem operations answer exactly what the boot mount
/// gate says they should — `Unavailable` while the data filesystem is not
/// mounted, the real filesystem's not-found refusal when it is. The
/// block-backed write path itself is proven by
/// [`boot_block_backed_selftest`], which runs after the durable restore.
///
/// WHAT IT DELIBERATELY DOES NOT DO: it does not commit a record. A selftest
/// commit on kind 5 would publish a generation whose magic is not PKG1/PKG2,
/// and `PackageBlobStore::restore()` reads the *newest* generation — a
/// selftest record would hide the real one at the next boot. The commit path
/// through the same journal and the same device is proven every boot by
/// `storage::journal_selftest()` on kind 9, and the kind-5 slot pair is pinned
/// by the core journal's own tests. The read path is probed here because it is
/// the half that is kind-specific.
pub fn boot_selftest() {
    let Some(backend) = package_store_backend() else {
        crate::kprintln!(
            "[WARN] package store: no backend is installed; package payload persistence is unavailable."
        );
        return;
    };
    if backend.record_capacity != PACKAGE_RECORD_CAPACITY {
        crate::kprintln!(
            "[WARN] package store: installed record capacity {} disagrees with the journal's {}.",
            backend.record_capacity,
            PACKAGE_RECORD_CAPACITY
        );
    }

    // Read-only probe of the kind-5 record through the installed backend: no
    // sector is written, so the journal is left exactly as this boot found it.
    let mut buf = alloc::vec![0u8; backend.record_capacity];
    match backend.load_record(&mut buf) {
        Ok(Some((generation, len))) => crate::kprintln!(
            "[OK] package store: kind-5 blob record recovered through the installed backend (generation {}, {} bytes).",
            generation,
            len
        ),
        Ok(None) => crate::kprintln!(
            "[OK] package store: backend installed; no package blob record committed on this device yet."
        ),
        Err(err) => crate::kprintln!(
            "[WARN] package store: backend installed, but the kind-5 read was refused ({:?}).",
            err
        ),
    }

    // The filesystem contract, mount-aware. With the data filesystem not
    // mounted this boot (no device, or the mount refused), the probe must be
    // refused with `Unavailable` — the platform genuinely cannot serve, and
    // the store's block-backed put fails closed instead of committing a
    // digest that points nowhere. With the mount live, the probe reaches the
    // real filesystem: the probe path was never written by anything, so the
    // honest live answer is the not-found refusal (`Failed`), and a success
    // here would mean something wrote the probe name — nothing does.
    if block_backing_ready() {
        match backend.fs_len("/data/.pkg.selftest-probe") {
            Err(PackageStoreError::Failed) => crate::kprintln!(
                "[OK] package store: block-backed filesystem is live (mounted this boot); the probe path is absent, as expected on a device that has never written it."
            ),
            Err(err) => crate::kprintln!(
                "[WARN] package store: filesystem probe returned an unexpected refusal with the mount live ({:?}).",
                err
            ),
            Ok(len) => crate::kprintln!(
                "[WARN] package store: filesystem probe unexpectedly succeeded ({} bytes) with the mount live; the probe name should never exist.",
                len
            ),
        }
    } else {
        match backend.fs_len("/data/.pkg.selftest-probe") {
            Err(PackageStoreError::Unavailable) => crate::kprintln!(
                "[OK] package store: block-backed filesystem operations fail closed (Unavailable) — the InterFS data filesystem is not mounted this boot."
            ),
            Err(err) => crate::kprintln!(
                "[WARN] package store: filesystem probe returned an unexpected refusal ({:?}).",
                err
            ),
            Ok(len) => crate::kprintln!(
                "[WARN] package store: filesystem probe unexpectedly succeeded ({} bytes) with no mount; the fail-closed contract regressed.",
                len
            ),
        }
    }

    // The parser/verifier half of the package subsystem: prove the classical
    // RAPP path (v2 accept, tamper refusal, arch gate, explicit v5 hybrid
    // refusal, revocation) against the installed crypto seam. Runs after the
    // store probe so the two halves report in dependency order.
    rapp::boot_selftest();
}

// ---- The block-backed put-path boot self-test ([D2PUT]) ---------------------
//
// WHAT THIS PROVES, end to end on the real device: the store's block-backed
// write path — `put_verified` with a payload above `MAX_BLOB_SIZE` — writes a
// content-addressed backing file through the six wired filesystem operations,
// commits the PKG2 journal record that references it, verifies the payload
// back through the store's verified read, survives the orphan sweep with the
// referenced file intact while deleting a planted crash-orphan, and frees the
// extent on remove.
//
// WHY store-direct: this calls `put_verified` itself, bypassing the package
// ingestion caps (console `RAPP_BEGIN`, lifecycle candidate refusal) that
// still refuse containers above `MAX_BLOB_SIZE`. That is deliberate — the
// deliverable is the STORE path, and making >60000-byte packages ingestible
// is a separate product decision (the future candidate-store path), not a
// side effect of this wiring. The caps are not raised and this self-test does
// not pretend they were.
//
// WHY the crash-orphan is planted through the same `fs_*` path: a real orphan
// is a backing file written by `put_verified` whose journal commit never
// landed (power loss in the write-before-commit window). Writing a backing
// file through `fs_reserve`/`fs_write_range`/`fs_truncate` and committing no
// record reproduces exactly that medium state through the production code
// path — no hand-rolled sectors, no synthetic inode surgery.
//
// State-neutrality follows the lifecycle self-test's discipline: the kind-5
// record is snapshotted before the test and re-committed after it, and the
// in-memory store is re-restored from the re-committed image, so the device
// is left exactly as this boot found it. A failure on any path is reported as
// it is and then cleaned; a residue that cannot be cleaned (a refused remove)
// is stated, not hidden — and an uncleanable residue is inert anyway (no
// registry record, never launchable; its backing file is reclaimed by the
// next boot's sweep if it becomes unreferenced).

/// The package id the block-backed self-test commits under. A self-test-scoped
/// identifier: unmistakably a test id, so a record that survived a failed
/// proof could never be mistaken for an installed package (and no registry
/// exists to mistake it for anyway).
const BLOCKED_SELFTEST_ID: &str = "org.interos.selftest.blockbacked";

/// The content-addressed backing-file name the store's naming rule gives a
/// digest: the reserved prefix, then the digest's first eight bytes,
/// big-endian, as 16 lowercase hex digits.
///
/// WHY the glue re-derives it: the store's own name function is `pub(crate)`
/// to the core, and the self-test needs to probe the file the store wrote —
/// present before the remove, gone after. This is the store's documented rule
/// (`pkg_data_file_name_for_digest`), and the core keeps its writer, its
/// sweep's name parser and the prefix constant in agreement with its own
/// tests; the glue never asks the store for names at runtime, so there is no
/// second source of truth in production.
fn pkg_backing_file_name(digest: &[u8; 32]) -> alloc::string::String {
    let tag = u64::from_be_bytes([
        digest[0],
        digest[1],
        digest[2],
        digest[3],
        digest[4],
        digest[5],
        digest[6],
        digest[7],
    ]);
    alloc::format!(
        "{}{:016x}",
        interos_kernel_core::storage::filesystem::PKG_BACKING_FILE_PREFIX,
        tag
    )
}

/// Reads the newest kind-5 record for the snapshot/restore that makes the
/// self-test state-neutral on a device that already holds blob state. The
/// lifecycle self-test's [`snapshot_registry_image`] is the same discipline
/// over the registry's kind.
fn snapshot_blob_record(backend: PackageStoreBackend) -> Option<alloc::vec::Vec<u8>> {
    let mut buf = alloc::vec![0u8; backend.record_capacity];
    match backend.load_record(&mut buf) {
        Ok(Some((_generation, len))) => Some(buf[..len].to_vec()),
        _ => None,
    }
}

/// Writes a crash-orphan through the very filesystem operations the put path
/// uses: reserve, chunk-write, truncate-publish — and no journal record.
fn plant_crash_orphan(
    backend: PackageStoreBackend,
    fname: &str,
    bytes: &[u8],
) -> Result<(), PackageStoreError> {
    backend.fs_reserve(fname, bytes.len() as u64)?;
    let written = backend.fs_write_range(fname, 0, bytes)?;
    if written != bytes.len() {
        return Err(PackageStoreError::Failed);
    }
    backend.fs_truncate(fname, bytes.len() as u64)
}

/// Boot self-test of the block-backed put path. Runs after
/// [`restore_durable_state`] (the restored blob set is the state the proof
/// stands on) and before any lifecycle or launch surface that could observe
/// the test's commits. See the section comment above for what it proves and
/// why it is store-direct.
pub fn boot_block_backed_selftest() {
    let Some(backend) = package_store_backend() else {
        crate::kprintln!(
            "[WARN] package store: block-backed put selftest skipped — no backend is installed; no durable write attempted."
        );
        return;
    };
    if !interos_kernel_core::storage::persistent::is_block_device_bound() {
        crate::kprintln!(
            "[WARN] package store: block-backed put selftest skipped — no block device is bound; no durable write attempted."
        );
        return;
    }
    if !block_backing_ready() {
        crate::kprintln!(
            "[WARN] package store: block-backed put selftest skipped — the InterFS data filesystem is not mounted this boot (fail closed); no durable write attempted."
        );
        return;
    }

    // The payload: above MAX_BLOB_SIZE so the store takes the block-backed
    // arm, and above one 64 KiB chunk so the write walks the store's chunk
    // loop more than once (the reservation, the chunked writes and the
    // truncate publish are all exercised, not just the single-chunk case).
    // A deterministic pattern: reproducible on every boot, every machine.
    let payload_len = MAX_BLOB_SIZE + 65536 + 777;
    let mut payload = alloc::vec![0u8; payload_len];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31).wrapping_add(7);
    }
    let digest = interos_kernel_core::crypto::Sha256::digest(&payload);
    let fname = pkg_backing_file_name(&digest);

    // Snapshot the kind-5 record so the proof can leave the device exactly as
    // this boot found it (the journal only appends generations; the only way
    // to un-write the test's records is to publish the image that replaces
    // them — the lifecycle self-test's registry discipline, over kind 5).
    let previous_record = snapshot_blob_record(backend);

    // Case 1: the put. `put_verified` writes the backing file FIRST, then
    // commits the PKG2 record — the write-before-commit order the orphan sweep
    // exists for. A refusal here is the honest answer about the write path on
    // this boot; nothing has been committed, so there is nothing to clean up.
    let put_ok = {
        let mut store = interos_kernel_core::package::store::PACKAGE_BLOB_STORE.lock();
        store
            .put_verified(BLOCKED_SELFTEST_ID, (1, 0, 0), digest, &payload)
            .is_ok()
    };
    if !put_ok {
        crate::kprintln!(
            "[WARN] [D2PUT] block-backed put selftest: put_verified was refused on journal kind {}; the store path is unproven on this boot (nothing was committed; the device keeps its pre-test state).",
            JOURNAL_KIND_PACKAGE_BLOB
        );
        return;
    }
    crate::kprintln!(
        "[OK] [D2PUT] put_verified committed a {}-byte block-backed blob on journal kind {} (above the {}-byte inline cap: the payload went to the block filesystem and the PKG2 record references it by digest).",
        payload_len,
        JOURNAL_KIND_PACKAGE_BLOB,
        MAX_BLOB_SIZE
    );

    // From here the test blob is committed; the cleanup at the end removes it
    // again and re-commits the pre-test kind-5 image, so every refusal below
    // is reported and then cleaned, never left.

    // Case 2: the store holds it as a block-backed blob bound to the digest —
    // the record's reference and the backing file's name come from one digest.
    let block_backed_ok = {
        let store = interos_kernel_core::package::store::PACKAGE_BLOB_STORE.lock();
        match store.get(BLOCKED_SELFTEST_ID) {
            Some(blob) => {
                blob.is_block_backed()
                    && blob.backing_digest() == Some(digest)
                    && blob.len() == payload_len
            }
            None => false,
        }
    };
    if !block_backed_ok {
        crate::kprintln!(
            "[WARN] [D2PUT] block-backed put selftest: the committed blob is not in the store as a block-backed payload bound to the digest; the store path regressed."
        );
    }

    // Case 3: the verified read-back — the seam the launch path will use.
    // `read_all_verified` recomputes the SHA-256 over the bytes the block
    // filesystem returns, so this proves the written extents carry the payload
    // and the digest the record publishes.
    let verified_read_ok = {
        let store = interos_kernel_core::package::store::PACKAGE_BLOB_STORE.lock();
        match store.read_all_verified(BLOCKED_SELFTEST_ID) {
            Ok(bytes) if bytes == payload => {
                crate::kprintln!(
                    "[OK] [D2PUT] read-back verified: the {}-byte payload came back through the store's verified read with the matching SHA-256 digest.",
                    payload_len
                );
                true
            }
            Ok(_) => {
                crate::kprintln!(
                    "[WARN] [D2PUT] read-back verified: the store's verified read returned different bytes than the committed payload."
                );
                false
            }
            Err(()) => {
                crate::kprintln!(
                    "[WARN] [D2PUT] read-back verified: the store's verified read refused the committed block-backed blob."
                );
                false
            }
        }
    };

    // Case 4: the backing file is present at the content-addressed name, at
    // the payload's length — the file the PKG2 record points at exists on the
    // medium, not only in the journal.
    let backing_present_ok = match backend.fs_len(&fname) {
        Ok(len) if len == payload_len as u64 => {
            crate::kprintln!(
                "[OK] [D2PUT] backing file present: the medium holds {} bytes at the content-addressed name the digest's tag produces.",
                len
            );
            true
        }
        other => {
            crate::kprintln!(
                "[WARN] [D2PUT] backing file present: the content-addressed file probe answered {:?}; the block-filesystem write path regressed.",
                other.err()
            );
            false
        }
    };

    // Case 5: the sweep, proven against a real orphan. Plant a backing file
    // with no journal reference (the crash-orphan state, through the same fs_*
    // path), then re-restore: the restore reads the journal — which now
    // references the test blob — rebuilds the blob set and runs the orphan
    // sweep. The referenced file must survive; the orphan must be deleted.
    let orphan_digest =
        interos_kernel_core::crypto::Sha256::digest(b"interos-d2put-selftest-crash-orphan");
    let orphan_fname = pkg_backing_file_name(&orphan_digest);
    let orphan_bytes = alloc::vec![0x5Au8; 2048];
    let planted = plant_crash_orphan(backend, &orphan_fname, &orphan_bytes).is_ok();
    if planted {
        crate::kprintln!(
            "[OK] [D2PUT] crash-orphan planted: a backing file exists on the medium with no journal record referencing it — the exact state a power loss in the put window leaves."
        );
    } else {
        crate::kprintln!(
            "[WARN] [D2PUT] crash-orphan plant refused; the orphan-deletion case is skipped on this boot (the referenced-file survival below still proves the gate does not over-delete)."
        );
    }
    // The re-restore runs the sweep over the settled blob set. WHY this is
    // safe here and not at boot only: the sweep is idempotent by design, the
    // journal at this moment references every file this proof needs, and the
    // store lock is held for the whole pass exactly as the boot restore holds
    // it (the same lock order: store, then the device lending inside each
    // filesystem operation).
    interos_kernel_core::package::store::PACKAGE_BLOB_STORE.lock().restore();
    let referenced_survived = {
        let store = interos_kernel_core::package::store::PACKAGE_BLOB_STORE.lock();
        store.get(BLOCKED_SELFTEST_ID).is_some()
            && matches!(backend.fs_len(&fname), Ok(len) if len == payload_len as u64)
    };
    let orphan_gone = if planted {
        backend.fs_len(&orphan_fname).is_err()
    } else {
        true
    };
    let sweep_ok = referenced_survived && orphan_gone;
    if sweep_ok {
        crate::kprintln!(
            "[OK] [D2PUT] sweep-safe: the re-restore's orphan sweep {} the planted crash-orphan and left the referenced backing file intact ({} bytes).",
            if planted { "removed" } else { "had nothing to remove beyond" },
            payload_len
        );
    } else {
        crate::kprintln!(
            "[WARN] [D2PUT] sweep-safe: the orphan sweep regressed (referenced file survived={}, orphan gone={}).",
            referenced_survived,
            orphan_gone
        );
    }

    // Case 6: the remove. The store's delete path re-commits the post-removal
    // image and reclaims the unreferenced backing file — the extent is freed,
    // not merely unlinked from the record.
    let removed_ok = {
        let mut store = interos_kernel_core::package::store::PACKAGE_BLOB_STORE.lock();
        match store.remove(BLOCKED_SELFTEST_ID) {
            Ok(true) => true,
            Ok(false) => {
                crate::kprintln!(
                    "[WARN] [D2PUT] remove: no test blob was in the store to remove; the store and the device disagree."
                );
                false
            }
            Err(()) => {
                crate::kprintln!(
                    "[WARN] [D2PUT] remove: the post-removal image could not be committed; the test blob remains on kind {} until a later boot.",
                    JOURNAL_KIND_PACKAGE_BLOB
                );
                false
            }
        }
    };
    let backing_gone_ok = match backend.fs_len(&fname) {
        Err(_) => {
            crate::kprintln!(
                "[OK] [D2PUT] remove cleaned the backing file: the content-addressed file is gone from the medium after the store's remove (the extent was freed)."
            );
            true
        }
        Ok(len) => {
            crate::kprintln!(
                "[WARN] [D2PUT] remove cleaned the backing file: the content-addressed file survived the remove ({} bytes); the delete path regressed.",
                len
            );
            false
        }
    };

    // Leave the device exactly as this boot found it: the pre-test kind-5
    // image replaces the test's generations, and the in-memory store is
    // re-restored from it, so durable and RAM agree with the state this boot
    // started with. WHY re-commit and not "leave it": the journal only
    // appends generations; the only way to un-write the test's records is to
    // publish the image that replaces them.
    match previous_record.as_deref() {
        Some(bytes) => match backend.commit_record(bytes) {
            Ok(()) => {
                interos_kernel_core::package::store::PACKAGE_BLOB_STORE.lock().restore();
                crate::kprintln!(
                    "[OK] [D2PUT] cleanup: the pre-self-test kind-5 image is re-committed and the store re-restored from it; the proof leaves no durable trace on the device."
                );
            }
            Err(err) => crate::kprintln!(
                "[WARN] [D2PUT] cleanup: the pre-self-test kind-5 image could not be re-committed ({:?}); the device keeps the self-test's final image (any uncleaned test residue is inert — no registry record, never launchable — and an unreferenced backing file is reclaimed by the next boot's sweep).",
                err
            ),
        },
        None => {
            // A device that shipped without a kind-5 record: the post-remove
            // persist left an empty image, which the next boot's restore reads
            // as an empty store — the shipped state (the RISC-V round-trip
            // self-test's documented shape). If the remove was refused, the
            // test blob's record survives; say so rather than claim neutrality.
            if removed_ok {
                crate::kprintln!(
                    "[OK] [D2PUT] cleanup: the device shipped without a kind-5 record and the post-remove image is empty; the next boot restores an empty store, the shipped state."
                );
            } else {
                crate::kprintln!(
                    "[WARN] [D2PUT] cleanup: the device shipped without a kind-5 record and the test blob's removal was refused; the test blob's record survives on kind {} (inert — no registry record, never launchable) until a later boot removes it.",
                    JOURNAL_KIND_PACKAGE_BLOB
                );
            }
        }
    }

    if block_backed_ok
        && verified_read_ok
        && backing_present_ok
        && sweep_ok
        && removed_ok
        && backing_gone_ok
    {
        crate::kprintln!(
            "[OK] [D2PUT] block-backed put path proven end-to-end on journal kind {} (put -> block filesystem -> verified read-back -> sweep-safe -> remove frees the extent); the device is left as this boot found it.",
            JOURNAL_KIND_PACKAGE_BLOB
        );
    }
}