// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! RISC-V glue for the shared kernel core's package blob store.
//!
//! The core (`interos_kernel_core::package::store`) owns the PKG1/PKG2 record
//! format, the rollback/reclaim logic and the quotas; it reaches the machine
//! through exactly one seam: a `PackageStoreBackend` function table installed
//! once at boot. With no backend installed every store operation fails closed,
//! so installing this module's table is the whole cost of giving RISC-V
//! durable package payloads.
//!
//! WHAT THIS GLUE MAPS:
//! * `commit_record` / `load_record` route to the core journal
//!   (`storage::persistent::commit_kind` / `load_latest_kind`) on journal kind
//!   5, the package-blob kind. The journal's two-slot alternating pair,
//!   payload-before-header publish order, keyed record tag and boot-device
//!   guard are all the core journal's, not reimplemented here.
//! * The six content-addressed filesystem operations fail closed with
//!   `Unavailable`: PKG2 block-backed payloads need an InterFS mount on the
//!   journal-bound device, and RISC-V does not have one yet (its VFS is
//!   in-RAM with a DTA1 snapshot on kind 4). The inline lifecycle (payloads up
//!   to `MAX_BLOB_SIZE`) needs only the journal record and is fully served; a
//!   block-backed put fails closed inside the store instead of committing a
//!   digest that points nowhere.
//! * `record_capacity` is derived from the journal's own slot geometry, so the
//!   bound this backend advertises is the bound `commit_kind` enforces.
//!
//! THE STEP 4 PIECES BESIDE THIS GLUE: the durable package registry
//! ([`registry`], journal kind 1 — the x86 registry's kind, free on this
//! architecture) owns the record of what this device holds, and the
//! capability-41 install/uninstall lifecycle ([`lifecycle`]) owns the gated
//! transactions over the verifier (`rapp`), the blob store (kind 5, here) and
//! the registry (kind 1). The Step 5 launch integration ([`launch`]) resolves
//! an Active record into a running task: verified blob read, container
//! re-verification, real ELF load and a parent-bound spawn named after the
//! package id. The publisher trust roots and CRL are durable (Step 5a: journal
//! kinds 3/2, restored by [`restore_trust_state`] before this pass), so a
//! restored Active record whose root the owner installed is launchable again
//! after a reboot; a vanished root makes packages untrusted, never trusted (the
//! fail-safe direction — see [`launch`]'s module documentation).

extern crate alloc;

// The RAPP package parser and classical Ed25519 verifier (the RISC-V port of
// the AArch64 Step 3 wrapper). It lives beside the store glue because both are
// RISC-V sides of the same package subsystem: this file persists verified
// payloads, `rapp` decides which payloads are authentic enough to persist.
pub mod rapp;
// The durable package registry (Step 4): the authoritative record of what
// this device launches, on journal kind 1 (the x86 registry's kind, free on
// this architecture). `registry` owns the record and its transitions;
// `lifecycle` owns the capability-41-gated install/uninstall transactions and
// their boot self-test.
pub mod registry;
pub mod lifecycle;
// The Step 5 launch integration: an Active registry record resolved into a
// running task — verified blob read, container re-verification, real RISC-V
// ELF load and a parent-bound spawn named exactly the package id (the name
// binds the lifecycle's uninstall live-task check).
pub mod launch;
// The debug-control-plane-only fault seam for the install transaction.
// Compiled out of every production image: without the feature the module --
// and the halt point the journey pins -- does not exist in the binary.
#[cfg(feature = "debug-control-plane")]
pub mod fault;

use interos_kernel_core::package::store::{
    install_package_store_backend, package_store_backend, PackageStoreBackend, PackageStoreError,
};
use interos_kernel_core::storage::persistent::{self, PersistentError};
use interos_kernel_core::storage::{SECTOR_SIZE, SLOT_SECTORS};

/// The journal record kind the package blob store commits to on this architecture.
///
/// WHY kind 5: the x86 package engine uses kind 5 for its PKG records, and on
/// RISC-V kind 5 has no other user — kind 4 is the VFS DTA1 snapshot
/// (`src/vfs.rs`) and kind 9 is the verified-boot rollback-floor selftest
/// (`src/storage.rs`), the two kinds that collide with the x86 table if reused
/// here. The core journal pins every kind to its own slot pair (kinds 1..=13
/// are legal, `persistent::JOURNAL_MIN_KIND`/`JOURNAL_MAX_KIND`), so kind 5
/// gets addresses no other RISC-V record can touch. The package *registry* takes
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

// The six content-addressed filesystem operations, all failing closed.
//
// WHY `Unavailable` and not `Failed`: RISC-V has no persistent block
// filesystem mounted on the journal-bound device, so the platform genuinely
// cannot serve these operations — `Unavailable` is that answer, and it is the
// same answer the journal gives with no device bound. `Failed` would claim a
// backend that exists refused the work. The store treats both as a refusal;
// what matters here is that no operation ever *succeeds* against a filesystem
// that does not exist. These become real when the RISC-V InterFS mount lands.

fn fs_reserve(_path: &str, _capacity: u64) -> Result<(), PackageStoreError> {
    Err(PackageStoreError::Unavailable)
}

fn fs_write_range(
    _path: &str,
    _offset: u64,
    _data: &[u8],
) -> Result<usize, PackageStoreError> {
    Err(PackageStoreError::Unavailable)
}

fn fs_truncate(_path: &str, _new_size: u64) -> Result<(), PackageStoreError> {
    Err(PackageStoreError::Unavailable)
}

fn fs_load_range(
    _path: &str,
    _offset: u64,
    _out: &mut [u8],
) -> Result<usize, PackageStoreError> {
    Err(PackageStoreError::Unavailable)
}

fn fs_len(_path: &str) -> Result<u64, PackageStoreError> {
    Err(PackageStoreError::Unavailable)
}

fn fs_remove(_path: &str) -> Result<(), PackageStoreError> {
    Err(PackageStoreError::Unavailable)
}

/// The RISC-V function table for the core blob store's seam.
///
/// Plain `fn` pointers and a `usize`: the table is `Copy`, holds no device,
/// lock or architecture state, and can be installed into the core's static
/// exactly once.
pub fn riscv64_package_store_backend() -> PackageStoreBackend {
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

/// Installs the RISC-V backend onto the core blob store's seam.
///
/// Called once during boot, after the journal's block device is bound
/// (`storage::bind_journal_device`). The core refuses a second install and
/// refuses an invalid capacity, so a boot path cannot silently redirect the
/// store to another device; this function reports the refusal rather than
/// pretending success.
///
/// Returns whether the backend is now installed.
pub fn install() -> bool {
    match install_package_store_backend(riscv64_package_store_backend()) {
        Ok(()) => {
            crate::println!(
                "[OK] package store: RISC-V backend installed (journal kind {}, record capacity {} bytes).",
                JOURNAL_KIND_PACKAGE_BLOB,
                PACKAGE_RECORD_CAPACITY
            );
            true
        }
        Err(()) => {
            crate::println!(
                "[WARN] package store: backend install refused (a backend is already installed, or the advertised capacity is outside the journal's band)."
            );
            false
        }
    }
}

/// Restores the durable publisher trust state at boot: the owner-installed
/// publisher trust roots from the newest kind-3 image and the revocation list
/// from the newest kind-2 image.
///
/// Called once during boot **before** [`restore_durable_state`] and any
/// lifecycle or registry surface runs, so the registry restore, the lifecycle
/// self-test and every install path see the restored trust decisions — the
/// x86 order, where the revocation registry's seed precedes the package
/// registry restore. Both restores are independent and fail-closed with the
/// registry's rules: an absent image leaves the store empty (the shipped state
/// — an empty store trusts nobody), and a corrupt or unreadable image restores
/// nothing and latches durable trust mutations off inside
/// [`rapp::PublisherTrustStore`] rather than letting a later mutation silently
/// overwrite media this boot could not read.
///
/// WHY the restore runs after the RAPP parser self-test rather than before it:
/// the parser self-test's first case proves the fail-closed default ("no trust
/// root installed, so an authentic signed container is refused") against an
/// empty store. Restoring trust first would make that proof depend on no
/// device ever having a root for the parser's fixed test key; running the
/// parser self-test on the pristine store keeps the proof unconditional.
pub fn restore_trust_state() {
    use alloc::string::ToString;
    use alloc::vec::Vec;
    use rapp::{publisher_fingerprint, TrustRestoreStatus, PACKAGE_TRUST};
    let (trust_status, crl_status, roots, crl_entries) = {
        let mut trust = PACKAGE_TRUST.lock();
        let trust_status = trust.restore_trust_roots();
        let crl_status = trust.restore_crl();
        // The reporting data is gathered under the same lock that performed the
        // restores: a trust decision printed from a later lock acquisition
        // could describe a store that moved on in between.
        let mut roots = Vec::new();
        trust.for_each_trusted_root(|key, publisher| {
            roots.push((key, publisher.to_string(), trust.is_key_trusted(&key)));
        });
        let mut crl_entries = Vec::new();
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
            crate::println!(
                "[TRUST] {} operator-installed publisher trust root(s) restored from journal kind {}.",
                roots.len(),
                rapp::JOURNAL_KIND_PUBLISHER_TRUST
            );
            for (key, publisher, trusted) in roots.iter() {
                if *trusted {
                    crate::println!(
                        "[TRUST]   root: publisher={} key={} trusted=yes",
                        publisher,
                        publisher_fingerprint(key)
                    );
                } else {
                    crate::println!(
                        "[TRUST]   root: publisher={} key={} trusted=no (revoked)",
                        publisher,
                        publisher_fingerprint(key)
                    );
                }
            }
        }
        TrustRestoreStatus::Absent => crate::println!(
            "[TRUST] No publisher trust root is installed on this device; every publisher is untrusted until the owner installs one."
        ),
        TrustRestoreStatus::CorruptRecord => crate::println!(
            "[WARN] package trust: the kind-{} publisher trust-root image is corrupt; trust starts empty (nobody is trusted) and durable trust mutations are refused until reboot (a corrupt image is never silently overwritten).",
            rapp::JOURNAL_KIND_PUBLISHER_TRUST
        ),
        TrustRestoreStatus::StorageError => crate::println!(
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
            crate::println!(
                "[REVOCATION] persistent CRL restored from journal kind {}: {} record(s).",
                rapp::JOURNAL_KIND_PUBLISHER_CRL,
                crl_entries.len()
            );
            for (key_fp, package_id, reason, issuer) in crl_entries.iter() {
                match (key_fp, package_id) {
                    (Some(key_fp), None) => crate::println!(
                        "[REVOCATION]   entry: key={} reason={:?} issuer={}",
                        key_fp,
                        reason,
                        issuer
                    ),
                    (None, Some(package_id)) => crate::println!(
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
        TrustRestoreStatus::CorruptRecord => crate::println!(
            "[WARN] package trust: the kind-{} revocation-list image is corrupt; revocations start empty and durable trust mutations are refused until reboot (a corrupt image is never silently overwritten).",
            rapp::JOURNAL_KIND_PUBLISHER_CRL
        ),
        TrustRestoreStatus::StorageError => crate::println!(
            "[WARN] package trust: the kind-{} revocation-list image could not be read; revocations start empty and durable trust mutations are refused until reboot.",
            rapp::JOURNAL_KIND_PUBLISHER_CRL
        ),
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
/// registry restore itself never consults trust. With trust restored first,
/// the Step 5 launch integration ([`launch`]) re-verifies a restored Active
/// record against the owner's restored roots — a restored record whose root
/// the owner installed is launchable again after a reboot, and a vanished root
/// makes packages untrusted, never trusted.
pub fn restore_durable_state() {
    // Payloads: the core store reads the newest kind-5 record through the
    // installed backend. An absent or unreadable record restores empty; the
    // store does not distinguish the two outwardly, so the line below states
    // the pass, not a fabricated count.
    interos_kernel_core::package::store::PACKAGE_BLOB_STORE.lock().restore();
    crate::println!(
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
        RegistryRestoreStatus::Restored => crate::println!(
            "[OK] package registry: restored {} record(s) and {} version floor(s) from journal kind {}.",
            entries,
            floors,
            registry::JOURNAL_KIND_PACKAGE_REGISTRY
        ),
        RegistryRestoreStatus::Absent => crate::println!(
            "[OK] package registry: no registry image committed on this device yet; starting empty (fail-closed: nothing is installed or launchable until a verified package is installed)."
        ),
        RegistryRestoreStatus::CorruptRecord => crate::println!(
            "[WARN] package registry: the kind-{} image is corrupt; the registry starts empty and durable package writes are refused until reboot (a corrupt image is never silently overwritten).",
            registry::JOURNAL_KIND_PACKAGE_REGISTRY
        ),
        RegistryRestoreStatus::StorageError => crate::println!(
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

/// Boot selftest signal lines for the installed backend.
///
/// WHAT THIS PROVES: the backend is installed; its advertised capacity matches
/// the journal's; the kind-5 read path runs through the bound block device and
/// reports exactly what is committed there (or that nothing is); and the
/// content-addressed filesystem operations fail closed.
///
/// WHAT IT DELIBERATELY DOES NOT DO: it does not commit a record. A selftest
/// commit on kind 5 would publish a generation whose magic is not PKG1/PKG2,
/// and `PackageBlobStore::restore()` reads the *newest* generation — a
/// selftest record would hide the real one at the next boot. The commit path
/// through the same journal and the same device is proven every boot by
/// `storage::journal_selftest()` on kind 9, and the kind-5 slot pair is pinned
/// by the core journal's own tests. The read path is probed here because it is
/// the half that is kind-specific.
///
/// The write path *is* proven on RISC-V, but as a separate, state-neutral
/// phase ([`boot_store_roundtrip_selftest`]) that runs after
/// [`restore_durable_state`]: a store-level put/read-back/remove on top of the
/// restored state, which is the discipline the AArch64 lifecycle self-test
/// uses, so the whole-image persist of a removal can never clobber a restored
/// blob.
pub fn boot_selftest() {
    let Some(backend) = package_store_backend() else {
        crate::println!(
            "[WARN] package store: no backend is installed; package payload persistence is unavailable."
        );
        return;
    };
    if backend.record_capacity != PACKAGE_RECORD_CAPACITY {
        crate::println!(
            "[WARN] package store: installed record capacity {} disagrees with the journal's {}.",
            backend.record_capacity,
            PACKAGE_RECORD_CAPACITY
        );
    }

    // Read-only probe of the kind-5 record through the installed backend: no
    // sector is written, so the journal is left exactly as this boot found it.
    let mut buf = alloc::vec![0u8; backend.record_capacity];
    match backend.load_record(&mut buf) {
        Ok(Some((generation, len))) => crate::println!(
            "[OK] package store: kind-5 blob record recovered through the installed backend (generation {}, {} bytes).",
            generation,
            len
        ),
        Ok(None) => crate::println!(
            "[OK] package store: backend installed; no package blob record committed on this device yet."
        ),
        Err(err) => crate::println!(
            "[WARN] package store: backend installed, but the kind-5 read was refused ({:?}).",
            err
        ),
    }

    // The fail-closed contract: with no InterFS mount, a filesystem probe must
    // be refused, not answered. This is the guarantee a future block-backed
    // put relies on — a payload that cannot be persisted durably fails closed
    // instead of committing a digest that points nowhere.
    match backend.fs_len("/data/.pkg.selftest-probe") {
        Err(PackageStoreError::Unavailable) => crate::println!(
            "[OK] package store: block-backed filesystem operations fail closed (Unavailable) until a RISC-V InterFS mount exists."
        ),
        Err(err) => crate::println!(
            "[WARN] package store: filesystem probe returned an unexpected refusal ({:?}).",
            err
        ),
        Ok(len) => crate::println!(
            "[WARN] package store: filesystem probe unexpectedly succeeded ({} bytes); the fail-closed contract regressed.",
            len
        ),
    }

    // The parser/verifier half of the package subsystem: prove the classical
    // RAPP path (v2 accept, tamper refusal, arch gate, explicit v5 hybrid
    // refusal, revocation) against the installed crypto seam. Runs after the
    // store probe so the two halves report in dependency order.
    rapp::boot_selftest();
}

/// The package id the write-path self-test commits under. Namespaced under
/// the first-party namespace and unmistakably a self-test id, so a record that
/// survives a failed proof can never be mistaken for an installed package
/// (and no registry exists to mistake it for anyway).
const ROUNDTRIP_SELFTEST_ID: &str = "org.interos.selftest.roundtrip";

/// Walks a PKG1 image and returns `(blob count, payload of `wanted` if present)`.
///
/// The entry grammar is the one `PackageBlobStore::persist` writes and
/// `restore` reads: per entry a one-byte id length, the id, six version bytes,
/// a four-byte payload length and the payload. The walk consumes the image
/// exactly — trailing bytes are a refusal, not a tolerance — because a record
/// this self-test cannot parse deterministically is a record it must not
/// claim to have verified.
fn walk_pkg1_image<'a>(rec: &'a [u8], wanted: &str) -> Result<(usize, Option<&'a [u8]>), &'static str> {
    if rec.len() < 5 {
        return Err("record shorter than the PKG1 header");
    }
    if &rec[..4] != b"PKG1" {
        return Err("record is not a PKG1 image");
    }
    let n = rec[4] as usize;
    let mut p = 5usize;
    let mut found: Option<&[u8]> = None;
    for _ in 0..n {
        if p >= rec.len() {
            return Err("truncated entry header");
        }
        let id_len = rec[p] as usize;
        p += 1;
        if id_len == 0 || id_len > interos_kernel_core::package::rapp::RAPP_MAX_PACKAGE_ID_LEN {
            return Err("invalid entry id length");
        }
        if p.checked_add(id_len + 10).map(|end| end > rec.len()).unwrap_or(true) {
            return Err("truncated entry header");
        }
        let id = core::str::from_utf8(&rec[p..p + id_len]).map_err(|_| "non-UTF8 entry id")?;
        p += id_len;
        let payload_len =
            u32::from_le_bytes([rec[p + 6], rec[p + 7], rec[p + 8], rec[p + 9]]) as usize;
        p += 10;
        if p.checked_add(payload_len).map(|end| end > rec.len()).unwrap_or(true) {
            return Err("truncated entry payload");
        }
        if id == wanted {
            found = Some(&rec[p..p + payload_len]);
        }
        p += payload_len;
    }
    if p != rec.len() {
        return Err("trailing bytes after the last entry");
    }
    Ok((n, found))
}

/// Boot self-test of the package store's WRITE path: one state-neutral
/// put / read-back / digest-verify / remove round-trip through the installed
/// backend onto the real journal device.
///
/// WHY this exists beside the read-only [`boot_selftest`]: the read-only probe
/// proves the kind-5 read path, and `storage::journal_selftest()` on kind 9
/// proves the journal's commit path — but nothing else on this architecture
/// proves that a *store-level* payload survives the trip through the installed
/// backend onto the device and back. This is the fallback proof for the
/// dispatch that landed the backend before the VFS-backed candidate staging
/// the AArch64 lifecycle self-test eventually used: the RISC-V VFS exposes no
/// content-addressed filesystem primitives (its filesystem operations fail
/// closed, exactly as documented above), so the round-trip is proven directly
/// at the store seam instead.
///
/// WHY it is state-neutral: the test blob is removed again, and `remove`
/// re-commits the whole store image — which, because this runs AFTER
/// [`restore_durable_state`], is the image this boot restored plus the test
/// blob minus the test blob, i.e. exactly the image this boot found. On a
/// device with nothing committed (the QEMU acceptance disk), the post-removal
/// image is an empty PKG1 record. Every failure path after the commit attempts
/// the same removal and reports the cleanup honestly; a refusal is stated, not
/// hidden.
///
/// WHAT IT DELIBERATELY DOES NOT DO: it does not stage a candidate artifact,
/// it does not touch the (nonexistent) RISC-V registry, and it does not walk a
/// PKG2 image — a block-backed record can only exist once an InterFS mount
/// exists, and until then the self-test says so instead of guessing.
pub fn boot_store_roundtrip_selftest() {
    let Some(backend) = package_store_backend() else {
        crate::println!(
            "[WARN] package store: round-trip selftest skipped — no backend is installed."
        );
        return;
    };
    if !interos_kernel_core::storage::persistent::is_block_device_bound() {
        crate::println!(
            "[WARN] package store: round-trip selftest skipped — no block device is bound; the write path cannot reach media."
        );
        return;
    }

    // A small RISC-V ELF-marker payload: ELF magic plus an explicit RISC-V
    // self-test marker, far below MAX_BLOB_SIZE so the commit is always the
    // inline PKG1 path.
    let payload: &[u8] = b"\x7fELF_RISCV64_PACKAGE_BLOB_ROUNDTRIP_SELFTEST";
    let expected_digest = interos_kernel_core::crypto::Sha256::digest(payload);

    // 1. PUT: the store commits a PKG1 image containing the test blob through
    //    the installed backend — the real journal, the real device. A refusal
    //    here is the honest answer about the write path on this boot; nothing
    //    has been committed, so there is nothing to clean up.
    let put_ok = {
        let mut store = interos_kernel_core::package::store::PACKAGE_BLOB_STORE.lock();
        store.put(ROUNDTRIP_SELFTEST_ID, (1, 0, 0), payload).is_ok()
    };
    if !put_ok {
        crate::println!(
            "[WARN] package store: round-trip selftest: the kind-{} commit was refused; the write path is unproven on this boot.",
            JOURNAL_KIND_PACKAGE_BLOB
        );
        return;
    }

    // From here on the test blob is committed; step 4 removes it again, and
    // every refusal below is reported as it is — the store rolls its own
    // in-RAM state back on a refused persist, so RAM and device stay
    // consistent even on the failure paths.

    // 2. READ BACK: the newest kind-5 record through the installed backend,
    //    walked with the store's own PKG1 grammar. The payload bytes must come
    //    back byte-for-byte, and the digest the store recorded for the blob
    //    must be the digest of the bytes that are actually on the device.
    let readback_ok = {
        let mut buf = alloc::vec![0u8; backend.record_capacity];
        match backend.load_record(&mut buf) {
            Ok(Some((generation, len))) => match walk_pkg1_image(&buf[..len], ROUNDTRIP_SELFTEST_ID)
            {
                Ok((blob_count, Some(device_payload))) => {
                    if device_payload != payload {
                        crate::println!(
                            "[WARN] package store: round-trip selftest: the device read-back disagrees with the committed payload; durable round-trip regressed."
                        );
                        false
                    } else {
                        // Digest verification through the store's own record of
                        // the blob: what the store says it committed must be
                        // the digest of what the device holds.
                        let store_digest = interos_kernel_core::package::store::PACKAGE_BLOB_STORE
                            .lock()
                            .get(ROUNDTRIP_SELFTEST_ID)
                            .map(|blob| blob.code_digest);
                        match store_digest {
                            Some(digest) if digest == expected_digest => {
                                crate::println!(
                                    "[OK] package store: round-trip selftest: put committed {} bytes under '{}' to journal kind {} (generation {}).",
                                    payload.len(),
                                    ROUNDTRIP_SELFTEST_ID,
                                    JOURNAL_KIND_PACKAGE_BLOB,
                                    generation
                                );
                                crate::println!(
                                    "[OK] package store: round-trip selftest: the kind-{} record read back from the device carries the committed payload byte-for-byte ({} bytes; {} blob(s) in the image; SHA-256 matches the store digest).",
                                    JOURNAL_KIND_PACKAGE_BLOB,
                                    device_payload.len(),
                                    blob_count
                                );
                                true
                            }
                            Some(_) => {
                                crate::println!(
                                    "[WARN] package store: round-trip selftest: the store digest disagrees with the digest of the payload the device holds."
                                );
                                false
                            }
                            None => {
                                crate::println!(
                                    "[WARN] package store: round-trip selftest: the committed blob is not in the store after the commit."
                                );
                                false
                            }
                        }
                    }
                }
                Ok((_, None)) => {
                    crate::println!(
                        "[WARN] package store: round-trip selftest: the kind-{} record read back does not carry the committed test blob.",
                        JOURNAL_KIND_PACKAGE_BLOB
                    );
                    false
                }
                Err(reason) => {
                    crate::println!(
                        "[WARN] package store: round-trip selftest: the kind-{} record could not be walked ({}); the read-back is unproven.",
                        JOURNAL_KIND_PACKAGE_BLOB,
                        reason
                    );
                    false
                }
            },
            Ok(None) => {
                crate::println!(
                    "[WARN] package store: round-trip selftest: the record vanished after the commit."
                );
                false
            }
            Err(err) => {
                crate::println!(
                    "[WARN] package store: round-trip selftest: the kind-{} read-back was refused ({:?}).",
                    JOURNAL_KIND_PACKAGE_BLOB,
                    err
                );
                false
            }
        }
    };

    // 3. STORE-LEVEL GET + VERIFIED READ: the seam the future launch path will
    //    use. `read_all_verified` recomputes the payload digest through the
    //    store's own verification, so this is the digest check the installer
    //    will rely on, exercised here against the just-committed blob.
    let verified_read_ok = {
        let store = interos_kernel_core::package::store::PACKAGE_BLOB_STORE.lock();
        match store.read_all_verified(ROUNDTRIP_SELFTEST_ID) {
            Ok(bytes) if bytes == payload => {
                crate::println!(
                    "[OK] package store: round-trip selftest: store get + read_all_verified returned the payload with the matching SHA-256 digest."
                );
                true
            }
            Ok(_) => {
                crate::println!(
                    "[WARN] package store: round-trip selftest: read_all_verified returned different bytes than the committed payload."
                );
                false
            }
            Err(()) => {
                crate::println!(
                    "[WARN] package store: round-trip selftest: read_all_verified refused the committed blob."
                );
                false
            }
        }
    };

    // 4. REMOVE: the cleanup that makes the proof state-neutral. The removal
    //    re-commits the whole image; because this runs after the restore, that
    //    image is the one this boot started with.
    let removed_ok = {
        let mut store = interos_kernel_core::package::store::PACKAGE_BLOB_STORE.lock();
        match store.remove(ROUNDTRIP_SELFTEST_ID) {
            Ok(true) => {
                // Confirm against the device that the test blob is gone from
                // the committed image, and report what the image holds now.
                let mut buf = alloc::vec![0u8; backend.record_capacity];
                match backend.load_record(&mut buf) {
                    Ok(Some((generation, len))) => match walk_pkg1_image(&buf[..len], ROUNDTRIP_SELFTEST_ID)
                    {
                        Ok((blob_count, None)) => {
                            crate::println!(
                                "[OK] package store: round-trip selftest: remove committed the post-removal image (generation {}); the test blob is gone and {} restored blob(s) remain committed.",
                                generation,
                                blob_count
                            );
                            true
                        }
                        Ok((_, Some(_))) => {
                            crate::println!(
                                "[WARN] package store: round-trip selftest: the test blob is still in the committed image after remove."
                            );
                            false
                        }
                        Err(reason) => {
                            crate::println!(
                                "[WARN] package store: round-trip selftest: the post-removal image could not be walked ({}).",
                                reason
                            );
                            false
                        }
                    },
                    other => {
                        crate::println!(
                            "[WARN] package store: round-trip selftest: the post-removal record could not be read ({:?}).",
                            other.err()
                        );
                        false
                    }
                }
            }
            Ok(false) => {
                crate::println!(
                    "[WARN] package store: round-trip selftest: remove found no test blob to remove; the store and the device disagree."
                );
                false
            }
            Err(()) => {
                crate::println!(
                    "[WARN] package store: round-trip selftest: remove was refused; the test blob remains committed on kind {} until a later boot.",
                    JOURNAL_KIND_PACKAGE_BLOB
                );
                false
            }
        }
    };

    if readback_ok && verified_read_ok && removed_ok {
        crate::println!(
            "[OK] package store: round-trip selftest: the write path is proven end-to-end on journal kind {} (put -> device -> read-back -> digest -> remove).",
            JOURNAL_KIND_PACKAGE_BLOB
        );
    }
}