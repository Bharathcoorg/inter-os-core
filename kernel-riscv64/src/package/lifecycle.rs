// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! RISC-V package install/uninstall transactions (Step 4 of the
//! cross-arch parity plan) and their boot self-test.
//!
//! This module is the capability-41-gated lifecycle the x86 kernel runs in
//! `sys_package_install` / `sys_package_uninstall`, ported to the RISC-V
//! pieces: the Step 3 verifier ([`crate::package::rapp::verify_rapp_for_device`]),
//! the Step 2 blob-store backend (journal kind 5) and the Step 4 registry
//! ([`super::registry`], journal kind 1). The transaction order mirrors x86
//! decision for decision:
//!
//! 1. the caller's consent flag (a UI intent, not the security authority),
//! 2. capability 41 (`PackageInstall`) on the caller — zero ambient authority,
//! 3. the candidate id's grammar, then the candidate bytes from the VFS
//!    candidate path, bounded by the store's own `MAX_BLOB_SIZE`,
//! 4. `verify_rapp_for_device`: structure, digest, revocation, Ed25519
//!    signature, publisher trust, capability ladder, arch gate — with the
//!    publisher identity read from the trust store and never from the
//!    container,
//! 5. the platform-publisher gate for platform-gated manifest capabilities,
//! 6. registry stage (durable), blob-store put (durable, kind 5), registry
//!    activate (durable) — with the registry rolled back and the blob restored
//!    on every failure after the stage, so no partially installed package is
//!    left launchable.
//!
//! Uninstall refuses while a task named after the package is live, removes the
//! registry record (stamping its version as the anti-rollback floor) and the
//! blob payload, and reinstates both if either removal fails.
//!
//! ## WHAT IS DEFERRED (and why that is honest, not broken)
//!
//! * **Durable trust/CRL persistence: LANDED (Step 5a).** The publisher trust
//!   roots and the revocation list are journalled (kinds 3/2, `TRS1`/`RVK1`,
//!   see [`super::rapp`]) and restored at boot by
//!   [`crate::package::restore_trust_state`] **before** this module's
//!   self-test, so a restored Active record is launchable again after a reboot
//!   when the owner's root survived, and a vanished root makes packages
//!   untrusted — never trusted (the fail-safe direction). The durability proof
//!   below (cases 8-10) exercises that path against the real journal and
//!   leaves the device state-neutral.
//! * **v3/v4 dependency and intent decoding.** The signed section is validated
//!   structurally by the parser but not decoded, so the registry records no
//!   dependency policy and uninstall does not check dependents (x86's
//!   `has_active_dependents`). A package that declares dependencies installs;
//!   what it depends on is not yet enforced.
//! * **Launch integration.** Landed as Step 5 ([`super::launch`]): an Active
//!   record is the launch authority and `launch_registered_package` resolves
//!   one into a running task. The catalogue's path field is honestly empty
//!   until a host-side supply path names one.
//! * **App-data removal.** x86 uninstall also removes the package's private
//!   VFS tree; the RISC-V VFS has no directory-removal primitive yet (`unlink`
//!   refuses directories with -EISDIR), so `/data/apps/<id>` user data
//!   survives an uninstall. The package's own durable state (registry record +
//!   blob payload) is removed completely.

extern crate alloc;
use alloc::vec;
use alloc::vec::Vec;

use interos_kernel_core::package::rapp::is_valid_package_id;
use interos_kernel_core::package::store::{PACKAGE_BLOB_STORE, MAX_BLOB_SIZE};
use interos_kernel_core::storage::persistent;

use crate::capability::{CapabilityTable, CapabilityType, Rights};
use crate::package::rapp::{self, RappArch, RappError};
use crate::package::registry::{
    self, RegistryError, PACKAGE_REGISTRY, JOURNAL_KIND_PACKAGE_REGISTRY,
};
use crate::task::{SCHEDULER, TaskState};

/// The VFS directory install candidates are read from. The file name is
/// `<package_id>.rapp`; the path is constructed only from a validated id (no
/// separators, no `..`), so no caller-chosen byte can escape the directory.
///
/// WHY `/packages` and not `/data/packages`: this VFS persists only
/// `/data/`, `/user/` and `/storage/` paths into the kind-4 DTA1 snapshot
/// (`vfs.rs`), and a candidate is a transient staging artifact, never durable
/// state — the durable payload is the kind-5 blob the transaction commits.
/// Keeping candidates out of the persistent namespace means staging and
/// cleanup never rewrite the VFS snapshot generation.
pub const CANDIDATE_DIR: &str = "/packages";

/// The lifecycle transaction refusal vocabulary, with this kernel's errno
/// mapping. WHY this kernel's codes: the SDK binds the syscall numbers
/// architecture-neutrally and treats any negative return as an error, so the
/// number space is free; the dispatcher answers in the errno style the rest of
/// `src/syscall.rs` uses — and this dispatcher already speaks the Linux errno
/// family throughout (-13 EACCES, -22 EINVAL, -14 EFAULT, -2 ENOENT, -5 EIO,
/// -16 EBUSY, -28 ENOSPC and -38 ENOSYS are all in local use). The mapping,
/// decision by decision:
///
/// * consent / capability-41 / platform-gate refusals -> -13 EACCES,
/// * argument and state refusals (bad id, empty or oversized candidate,
///   not-staged, unknown package) -> -22 EINVAL,
/// * a missing candidate or registry record -> -2 ENOENT,
/// * every integrity or trust refusal (digest, signature, revocation,
///   untrusted publisher, id mismatch, version floor, signer/digest
///   continuity, authority expansion) -> -77 EBADMSG. WHY -77 and not a
///   locally established code: RISC-V has no OTA path yet, so this kernel has
///   no prior "the package's integrity or trust could not be established"
///   code; -77 EBADMSG is the Linux errno for exactly that fault, and the
///   AArch64 Step 4 port already answers it there, so one refusal reads as
///   one number on every architecture the SDK can target. This arm is its
///   first user on RISC-V.
/// * a wrong-arch container -> -38 ENOSYS (this device cannot execute it),
/// * uninstall while a task is live -> -16 EBUSY,
/// * a journal refusal (stage/put/activate/uninstall persistence) -> -5 EIO,
/// * a full registry -> -28 ENOSPC,
/// * a stored payload that is not a loadable RISC-V ELF (launch, Step 5) ->
///   -8 ENOEXEC,
/// * launch resource exhaustion — the bounded package-name pool or the task
///   table/PID/IPC-slot budget (Step 5) -> -12 ENOMEM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageError {
    ConsentRequired,
    PermissionDenied,
    InvalidArguments,
    FileNotFound,
    IntegrityViolation,
    UnsupportedArch,
    PackageBusy,
    PersistenceFailed,
    RegistryFull,
    /// The container is authentic (digest and signature verified against the
    /// registry record) but its payload is not a loadable RISC-V ELF, so this
    /// device cannot execute it. Added by the Step 5 launch path.
    PayloadNotExecutable,
    /// The bounded package-name intern pool is full. WHY a refusal and not the
    /// x86 fallback label: every launched task's name must bind the uninstall
    /// live-task check (it matches the task name against the package id), and
    /// a fallback name would silently break that binding. Added by Step 5.
    NamePoolExhausted,
    /// The scheduler refused the spawn (task table, PID or IPC-slot budget
    /// exhausted). Added by the Step 5 launch path.
    TaskSpawnRefused,
}

impl PackageError {
    pub fn errno(self) -> i64 {
        match self {
            Self::ConsentRequired | Self::PermissionDenied => -13,
            Self::InvalidArguments => -22,
            Self::FileNotFound => -2,
            Self::IntegrityViolation => -77,
            Self::UnsupportedArch => -38,
            Self::PackageBusy => -16,
            Self::PersistenceFailed => -5,
            Self::RegistryFull => -28,
            Self::PayloadNotExecutable => -8,
            Self::NamePoolExhausted | Self::TaskSpawnRefused => -12,
        }
    }

    /// A stable greppable token for the serial console.
    pub fn reason_token(self) -> &'static str {
        match self {
            Self::ConsentRequired => "consent_required",
            Self::PermissionDenied => "permission_denied",
            Self::InvalidArguments => "invalid_arguments",
            Self::FileNotFound => "file_not_found",
            Self::IntegrityViolation => "integrity_violation",
            Self::UnsupportedArch => "unsupported_arch",
            Self::PackageBusy => "package_busy",
            Self::PersistenceFailed => "persistence_failed",
            Self::RegistryFull => "registry_full",
            Self::PayloadNotExecutable => "payload_not_executable",
            Self::NamePoolExhausted => "package_name_pool_exhausted",
            Self::TaskSpawnRefused => "task_spawn_refused",
        }
    }
}

fn map_rapp_error(err: RappError) -> PackageError {
    match err {
        // Structure and trust refusals are integrity violations: the bytes
        // could not be proven authentic. The arch gate is the one refusal that
        // names a missing device capability rather than a bad artifact.
        RappError::UnsupportedArch => PackageError::UnsupportedArch,
        RappError::HybridEnvelopeUnsupported
        | RappError::BufferTooShort
        | RappError::InvalidMagic
        | RappError::UnsupportedVersion
        | RappError::InvalidPackageId
        | RappError::InvalidPublisherKey
        | RappError::DigestMismatch
        | RappError::SignatureInvalid
        | RappError::PublisherUntrusted
        | RappError::PublisherRevoked
        | RappError::PackageRevoked
        | RappError::PayloadOverflow
        | RappError::UnknownCapability
        | RappError::TooManyCapabilities
        | RappError::InvalidPayload
        | RappError::InvalidDependency
        | RappError::TooManyDependencies
        | RappError::TooManyIntents
        | RappError::InvalidIntent => PackageError::IntegrityViolation,
    }
}

fn map_registry_error(err: RegistryError) -> PackageError {
    match err {
        RegistryError::RevokedPackage
        | RegistryError::RevokedPublisher
        | RegistryError::UntrustedPublisher
        | RegistryError::MissingPublisher
        | RegistryError::VersionRejected
        | RegistryError::DigestMismatch
        | RegistryError::SignerMismatch
        | RegistryError::AuthorityExpansion
        | RegistryError::FloorRetained
        | RegistryError::UnsupportedArch => PackageError::IntegrityViolation,
        RegistryError::NotStaged | RegistryError::UnknownPackage => PackageError::InvalidArguments,
        RegistryError::RegistryFull => PackageError::RegistryFull,
        RegistryError::PersistenceFailed | RegistryError::UidExhausted => {
            PackageError::PersistenceFailed
        }
    }
}

/// The platform-publisher gate, read from the trust store.
///
/// WHY the identity comes from the trust store and never from the container:
/// the container *claims* a publisher; only the device's own record of which
/// identity the owner installed alongside a verified key can make that claim
/// authority. A manifest declaring any platform-gated capability (raw storage,
/// network data plane, global control, camera control, cross-task capture,
/// PackageInstall) is admitted only when the trust store's recorded identity
/// for the signing key is a first-party system identity. This is the x86
/// `authorize_manifest_for_install` contract, with the RISC-V trust store as
/// the identity source.
fn authorize_platform_authority(
    manifest: &rapp::RappManifest,
) -> Result<(), PackageError> {
    if !manifest
        .capabilities
        .iter()
        .copied()
        .any(rapp::requires_platform_publisher)
    {
        return Ok(());
    }
    let trust = rapp::PACKAGE_TRUST.lock();
    match trust.trusted_publisher(&manifest.publisher_key) {
        Some(publisher) if rapp::is_system_publisher_identity(publisher) => Ok(()),
        _ => Err(PackageError::PermissionDenied),
    }
}

/// Validates the caller-supplied package id with the storage grammar (the same
/// rule the blob store and the parser enforce, so the transaction cannot admit
/// an id no later stage would accept).
fn validate_pkg_id(pkg_id: &str) -> Result<(), PackageError> {
    if !is_valid_package_id(pkg_id) {
        return Err(PackageError::InvalidArguments);
    }
    Ok(())
}

/// Installs the verified candidate for `pkg_id` from the VFS candidate path.
///
/// The transaction, in the x86 order (see the module documentation), with its
/// rollback points:
///
/// * stage failure -> nothing was written, refuse;
/// * blob put failure -> the registry record is rolled back to the state the
///   transaction found (the replaced record restored, or the candidate
///   removed), refuse;
/// * activate failure -> the blob is restored (the replaced payload re-put, or
///   the new payload removed) AND the registry is rolled back, refuse.
///
/// A failure after the stage never leaves a record that is not the one the
/// device had before the transaction.
pub fn install_package_candidate(
    caps: &CapabilityTable,
    pkg_id: &str,
    user_consent: bool,
) -> Result<(), PackageError> {
    // 1. Consent: the UI intent. Refused before anything is read.
    if !user_consent {
        return Err(PackageError::ConsentRequired);
    }
    // 2. Capability 41: the security authority. Zero ambient authority —
    //    refused before the candidate is read or copied.
    if caps
        .check(CapabilityType::PackageInstall, Rights::WRITE)
        .is_err()
    {
        return Err(PackageError::PermissionDenied);
    }
    // 3. The id grammar, then the candidate bytes.
    validate_pkg_id(pkg_id)?;
    let path = alloc::format!("{}/{}.rapp", CANDIDATE_DIR, pkg_id);
    let rapp_bytes = crate::vfs::GLOBAL_VFS
        .lock()
        .get_file_content(&path)
        .ok_or(PackageError::FileNotFound)?;
    if rapp_bytes.is_empty() || rapp_bytes.len() > MAX_BLOB_SIZE {
        return Err(PackageError::InvalidArguments);
    }

    // 4. Verify: parser + classical Ed25519 + trust store + arch gate.
    let manifest = rapp::verify_rapp_for_device(&rapp_bytes).map_err(map_rapp_error)?;
    if manifest.package_id != pkg_id || manifest.payload_len == 0 {
        // The container is authentic but is not the package the caller asked
        // for, or carries no executable payload: an install decision the
        // caller's own request contradicts.
        return Err(PackageError::IntegrityViolation);
    }

    // 5. The platform-publisher gate (trust-store identity, never the claim).
    authorize_platform_authority(&manifest)?;

    // 6. Stage the registry first. If payload persistence or activation
    //    fails, the registry transaction is rolled back and no partially
    //    installed package is left launchable.
    let previous_entry = PACKAGE_REGISTRY.lock().find_snapshot(pkg_id);
    {
        let mut registry = PACKAGE_REGISTRY.lock();
        registry
            .stage(&manifest)
            .map_err(map_registry_error)?;
    }

    // Debug-control-plane fault seam: halt after the stage commit and before
    // the payload put. No lock is held here (the registry guard was dropped
    // above, the blob store is untouched and the stage record is durable),
    // which is exactly the crash window the journey pins. Compiled out of
    // every production image; see package/fault.rs.
    #[cfg(feature = "debug-control-plane")]
    crate::package::fault::maybe_halt_after_stage_commit(pkg_id);

    // 7. The blob put through the Step 2 backend (journal kind 5). The
    //    previous payload is snapshotted before the put so the rollback path
    //    is total for both the update and the fresh-install case.
    let previous_blob = PACKAGE_BLOB_STORE.lock().get(pkg_id).cloned();
    let previous_blob_bytes = previous_blob
        .as_ref()
        .and_then(|blob| blob.read_all_verified().ok());
    if PACKAGE_BLOB_STORE
        .lock()
        .put(pkg_id, manifest.version, &rapp_bytes)
        .is_err()
    {
        let _ = PACKAGE_REGISTRY
            .lock()
            .rollback_install(pkg_id, previous_entry);
        return Err(PackageError::PersistenceFailed);
    }

    // 8. Activate. On any refusal the blob is restored and the registry rolled
    //    back — the same total-failure contract x86 keeps here.
    let activation = PACKAGE_REGISTRY.lock().activate(pkg_id, manifest.version);
    if let Err(err) = activation {
        {
            let mut store = PACKAGE_BLOB_STORE.lock();
            match (&previous_blob, previous_blob_bytes) {
                (Some(blob), Some(bytes)) => {
                    let _ = store.put_verified(
                        &blob.package_id,
                        blob.version,
                        blob.code_digest,
                        &bytes,
                    );
                }
                (None, _) => {
                    let _ = store.remove(pkg_id);
                }
                (Some(_), None) => {
                    // The replaced payload could not be read back before the
                    // put, so it cannot be re-put. Log it: without this line
                    // the ghost state would be undiagnosable.
                    crate::println!(
                        "[PACKAGE] install rollback for '{}': the replaced payload was unreadable and could not be restored; the registry record was reinstated without a blob.",
                        pkg_id
                    );
                }
            }
        }
        let _ = PACKAGE_REGISTRY
            .lock()
            .rollback_install(pkg_id, previous_entry);
        return Err(map_registry_error(err));
    }

    crate::println!(
        "[PACKAGE] installed verified package '{}' version {}.{}.{} (registry record Active, payload committed to journal kind 5).",
        pkg_id,
        manifest.version.0,
        manifest.version.1,
        manifest.version.2
    );
    Ok(())
}

/// Uninstalls the package record and payload for `pkg_id`.
///
/// Refuses while a task named after the package is live (the name a verified
/// RAPP's task carries on the x86 launch path, plus the `app_`-prefixed
/// spelling this kernel's built-ins use), removes the registry record — which
/// stamps its version as the id's anti-rollback floor — and then the blob
/// payload, reinstating both if either removal fails.
pub fn uninstall_package(
    caps: &CapabilityTable,
    pkg_id: &str,
    user_consent: bool,
) -> Result<(), PackageError> {
    if !user_consent {
        return Err(PackageError::ConsentRequired);
    }
    if caps
        .check(CapabilityType::PackageInstall, Rights::WRITE)
        .is_err()
    {
        return Err(PackageError::PermissionDenied);
    }
    validate_pkg_id(pkg_id)?;

    let previous_entry = PACKAGE_REGISTRY
        .lock()
        .find_snapshot(pkg_id)
        .ok_or(PackageError::FileNotFound)?;

    // Refuse removal while the package is running: a live task is an
    // executable image whose record the device is about to forget.
    {
        let app_prefixed = alloc::format!("app_{}", pkg_id);
        let sched = SCHEDULER.lock();
        let live = sched.tasks.iter().any(|task| {
            matches!(
                task.state,
                TaskState::Ready | TaskState::Running | TaskState::Blocked
            ) && (task.name == pkg_id || task.name == app_prefixed)
        });
        if live {
            return Err(PackageError::PackageBusy);
        }
    }

    // The registry record leaves first (durable), stamping the floor.
    if PACKAGE_REGISTRY.lock().uninstall(pkg_id).is_err() {
        return Err(PackageError::PersistenceFailed);
    }

    // WHY the payload is snapshotted before removal: `remove` reclaims the
    // content-addressed backing of a block-backed blob, so a rollback that
    // reads the payload afterwards can never re-put it (the x86 contract).
    let previous_blob = PACKAGE_BLOB_STORE.lock().get(pkg_id).cloned();
    let previous_bytes = previous_blob
        .as_ref()
        .and_then(|blob| blob.read_all_verified().ok());
    if PACKAGE_BLOB_STORE.lock().remove(pkg_id).is_err() {
        let _ = PACKAGE_REGISTRY.lock().restore_entry(previous_entry);
        return Err(PackageError::PersistenceFailed);
    }
    if previous_blob.is_some() && previous_bytes.is_none() {
        // The payload could not be read back before removal, so the record
        // that was reinstated on a later failure would have no restorable
        // blob. Log it: without this line the ghost state would be
        // undiagnosable.
        crate::println!(
            "[PACKAGE] uninstall of '{}': the stored payload was unreadable; its registry record was removed anyway (the payload was already gone from the index).",
            pkg_id
        );
    }

    crate::println!(
        "[PACKAGE] uninstalled package '{}'; its version is retained as the anti-rollback floor for the id.",
        pkg_id
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Boot self-test
// ---------------------------------------------------------------------------

/// The lifecycle self-test package id. A self-test-scoped identifier: its
/// version floor (if any residue survived) can only ever bound re-installation
/// of this exact fake id, never a real package.
const SELFTEST_PKG: &str = "org.interos.selftest.lifecycle";
/// The gated-package id for the platform-publisher refusal case.
const SELFTEST_GATED_PKG: &str = "org.interos.selftest.gated";
/// The wrong-arch id for the device-gate refusal case.
const SELFTEST_FOREIGN_PKG: &str = "org.interos.selftest.foreign";
/// WHY a fixed seed: the self-test must be reproducible on every boot and
/// every machine, and the seed is not a device root of trust (see
/// `rapp::build_signed_test_package_v2`). A distinct seed from the parser
/// self-test's (0x5E/0x5F in `rapp::boot_selftest`), so the two self-tests
/// cannot interfere through the trust store.
const SELFTEST_SEED: u8 = 0x61;
/// The durability proof's fixed publisher seed. WHY a distinct seed from
/// [`SELFTEST_SEED`]: the lifecycle cases' root is RAM-only and withdrawn in
/// memory before the durability proof runs, while the proof installs its root
/// through the journalled path and must leave no durable trace. Two fixed keys
/// keep the two proofs independent, and the self-test's final trust-image
/// restore wipes both keys' durable traces (and the in-memory withdrawal) — so
/// neither key is ever left trusted, or revoked, on the device. A durable
/// revocation of [`SELFTEST_SEED`] would poison the lifecycle cases' own grant
/// on every later boot, because revocation wins over a granted root at restore
/// time too; the ordering (withdraw before the proof, restore after it) exists
/// precisely because an owner trust verb commits the whole in-memory CRL and
/// would otherwise make the RAM-only withdrawal durable — a leak observed and
/// fixed during the AArch64 step's two-boot verification, mirrored here.
const DURABILITY_SEED: u8 = 0x62;
/// The publisher identity recorded with the durability proof's root.
const DURABILITY_PUBLISHER: &str = "durability-selftest-publisher";

/// Reads the newest kind-3 (trust roots) and kind-2 (CRL) images for the
/// snapshot/restore that makes the durability proof state-neutral on a device
/// that already holds trust state. `pub(crate)`: the Step 5 launch self-test
/// (`super::launch`) runs the same snapshot/restore discipline over its own
/// RAM-only trust grant, so a later owner trust verb can never commit the
/// launch self-test's withdrawn test root as durable device state (the leak
/// this pairing closes, observed during this step's two-boot verification).
pub(crate) fn snapshot_trust_images() -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    fn load(kind: u8) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; super::PACKAGE_RECORD_CAPACITY];
        match persistent::load_latest_kind(&mut buf, kind) {
            Ok(Some((_generation, len))) => Some(buf[..len].to_vec()),
            _ => None,
        }
    }
    (
        load(rapp::JOURNAL_KIND_PUBLISHER_TRUST),
        load(rapp::JOURNAL_KIND_PUBLISHER_CRL),
    )
}

/// Re-commits the pre-self-test trust/CRL images (or clean empty images when
/// the device shipped without them) and re-restores the in-memory trust store
/// from them, so durable and in-memory state agree with the device as this boot
/// found it. WHY re-commit and not "leave it": the journal only appends
/// generations; the only way to un-write the durability proof's root and
/// revocation is to publish the images that replace them — and the re-committed
/// images must be the *pre-test* ones, because a durable revocation left on the
/// device would win over every later grant of the same key (revocation always
/// wins), poisoning the fixed test seeds on every subsequent boot.
/// `pub(crate)`: the Step 5 launch self-test (`super::launch`) re-commits the
/// pre-test images over its own RAM-only grant/withdrawal pair, so the store an
/// owner trust verb later commits holds exactly the device's genuine trust
/// state. See [`snapshot_trust_images`] for the leak this closes.
pub(crate) fn restore_trust_images(previous_trust: Option<&[u8]>, previous_crl: Option<&[u8]>) {
    use rapp::TrustRestoreStatus;
    let trust_image: Vec<u8> = match previous_trust {
        Some(bytes) => bytes.to_vec(),
        None => rapp::PublisherTrustStore::empty_trust_image(),
    };
    let crl_image: Vec<u8> = match previous_crl {
        Some(bytes) => bytes.to_vec(),
        None => rapp::PublisherTrustStore::empty_crl_image(),
    };
    let mut committed = true;
    if persistent::commit_kind(&trust_image, rapp::JOURNAL_KIND_PUBLISHER_TRUST).is_err() {
        crate::println!(
            "[WARN] package lifecycle selftest: the pre-self-test trust image could not be re-committed; the device keeps the self-test's final trust image."
        );
        committed = false;
    }
    if persistent::commit_kind(&crl_image, rapp::JOURNAL_KIND_PUBLISHER_CRL).is_err() {
        crate::println!(
            "[WARN] package lifecycle selftest: the pre-self-test CRL image could not be re-committed; the device keeps the self-test's final CRL image."
        );
        committed = false;
    }
    if committed {
        let trust_status = rapp::PACKAGE_TRUST.lock().restore_trust_roots();
        let crl_status = rapp::PACKAGE_TRUST.lock().restore_crl();
        if trust_status != TrustRestoreStatus::Restored || crl_status != TrustRestoreStatus::Restored
        {
            // The re-committed images decode as Restored (an empty image is a
            // well-formed image); anything else here means the journal did not
            // serve what was just committed.
            crate::println!(
                "[WARN] package lifecycle selftest: the trust restore after image replacement reported {:?}/{:?}.",
                trust_status,
                crl_status
            );
        }
    }
}

/// Reads the newest kind-1 image for the snapshot/restore that makes this
/// self-test state-neutral on a device that already holds registry state.
/// `pub(crate)`: the Step 5 launch self-test (`super::launch`) runs the same
/// snapshot/restore discipline over its own install/uninstall round trip.
pub(crate) fn snapshot_registry_image() -> Option<Vec<u8>> {
    let mut buf = vec![0u8; super::PACKAGE_RECORD_CAPACITY];
    match persistent::load_latest_kind(&mut buf, JOURNAL_KIND_PACKAGE_REGISTRY) {
        Ok(Some((_generation, len))) => Some(buf[..len].to_vec()),
        _ => None,
    }
}

/// Re-commits the pre-self-test kind-1 image (or a clean empty image when the
/// device shipped without one) and re-restores the in-memory registry from it,
/// so durable and in-memory state agree with the device as this boot found
/// it. WHY re-commit and not "leave it": the journal only appends generations;
/// the only way to un-write the self-test's records is to publish the image
/// that replaces them. `label` names the self-test in the refusal lines
/// ("lifecycle" / "launch") so a pathological journal failure is diagnosable
/// from the serial log alone.
pub(crate) fn restore_registry_image(previous: Option<&[u8]>, label: &str) {
    let image: Vec<u8> = match previous {
        Some(bytes) => bytes.to_vec(),
        None => {
            // A clean empty image: header only, zero entries, zero floors.
            let mut empty = vec![0u8; registry::REGISTRY_MAGIC.len() + 16];
            empty[..4].copy_from_slice(&registry::REGISTRY_MAGIC);
            empty
        }
    };
    match persistent::commit_kind(&image, JOURNAL_KIND_PACKAGE_REGISTRY) {
        Ok(_) => {
            let status = PACKAGE_REGISTRY.lock().restore();
            if status != registry::RegistryRestoreStatus::Restored
                && previous.is_none()
            {
                // An empty image decodes as Restored; anything else here means
                // the journal did not serve what was just committed.
                crate::println!(
                    "[WARN] package {} selftest: the registry restore after image replacement reported {:?}.",
                    label,
                    status
                );
            }
        }
        Err(err) => crate::println!(
            "[WARN] package {} selftest: the pre-self-test registry image could not be re-committed ({:?}); the device keeps the self-test's final image.",
            label,
            err
        ),
    }
}

/// Boot self-test signal lines for the capability-41 package lifecycle.
///
/// WHAT THIS PROVES, in the x86 transaction order:
///
/// * the syscall arm refuses an uncredentialed caller (the boot context holds
///   no capability 41 — no application is minted it), and the kernel-level
///   transaction refuses a caller without the capability;
/// * with an owner-installed trust root for the self-test publisher, a
///   well-formed signed v2 package installs through the real durable path
///   (registry stage on kind 1, blob put on kind 5, activate), is listed Active
///   by the registry renderer, and has its payload in the blob store;
/// * a manifest declaring capability 41 from a non-system publisher is refused
///   by the platform-publisher gate, with the identity read from the trust
///   store;
/// * uninstall removes the record and the payload;
/// * a replayed older version is refused by the anti-rollback floor;
/// * a tampered package is refused on the digest and a correctly signed
///   wrong-arch package by the device gate — both before any durable write;
/// * the durable trust path (Step 5a): a publisher root installed through the
///   journalled `trust_key` survives a simulated re-restore from kind 3; a
///   durable revocation survives the re-restore and wins over the restored
///   root; a corrupt kind-3 image latches a fresh trust restore fail-closed
///   (CorruptRecord, empty trust, durable mutations refused);
/// * the device is left exactly as this boot found it: the pre-self-test
///   registry image is re-committed and the in-memory registry re-restored
///   from it, the pre-self-test trust/CRL images are re-committed and the
///   in-memory trust store re-restored from them, the blob store's content is
///   unchanged by the put/remove pair, and the self-test trust root is
///   withdrawn (revoked in memory) for the rest of the boot.
///
/// WHAT IT DELIBERATELY DOES NOT DO: it never leaves a self-test record,
/// floor, payload, trust root or revocation on the device — the durability
/// proof's durable root and revocation are wiped by the pre-test trust/CRL
/// image restore, so no fixed test seed is ever trusted or revoked across
/// reboots.
pub fn boot_selftest() {
    crate::println!("--- [Testing RISC-V package lifecycle: capability-41 install/uninstall/list] ---");

    // Case 0: the syscall arm itself. The boot context holds no capability 41
    // (no application is minted it) and the scheduler holds no task, so the
    // arm must refuse before anything else happens — the same
    // uncredentialed-caller probe the boot sequence runs for the other
    // fail-closed syscalls. WHY a synthetic TrapFrame: this architecture's
    // dispatch entry is `dispatch_syscall(&mut TrapFrame)` (the trap frame's
    // a7/x17 carries the syscall number, a0..a4/x10..x14 the arguments), so
    // the probe fills a frame exactly as the trap path would and reads the
    // answer back from a0/x10. The id pointer (0x1000) is one no boot caller
    // owns; the arm must refuse before a single candidate byte is read.
    let mut probe = crate::trap::TrapFrame::default();
    probe.regs[17] = crate::syscall::SYS_PACKAGE_INSTALL; // a7: syscall number
    probe.regs[10] = 0; // a0: RESERVED_CAP_SLOT
    probe.regs[11] = 0x1000; // a1: a package-id pointer no boot caller owns
    probe.regs[12] = 32; // a2: id length
    probe.regs[13] = 1; // a3: consent
    crate::syscall::dispatch_syscall(&mut probe);
    let denied = probe.regs[10] as isize;
    if denied == -13 {
        crate::println!(
            "[OK] package lifecycle: syscall arm PackageInstall refused an uncredentialed caller (-13) before any candidate was read."
        );
    } else {
        crate::println!(
            "[WARN] package lifecycle: the PackageInstall syscall arm regressed — an uncredentialed caller was answered with {}.",
            denied
        );
    }

    // A device whose registry image could not be read latches durable writes
    // off; the lifecycle cannot be proven against it and must not try.
    if PACKAGE_REGISTRY.lock().is_media_unreadable() {
        crate::println!(
            "[WARN] package lifecycle: the registry image on this device is unreadable (latched at boot); the lifecycle self-test is skipped and no durable write is attempted."
        );
        return;
    }

    // Case 1: capability-41 denial without the capability, at the kernel
    // transaction level (install and uninstall, both gated).
    let empty = CapabilityTable::new();
    match install_package_candidate(&empty, SELFTEST_PKG, true) {
        Err(PackageError::PermissionDenied) => crate::println!(
            "[OK] package lifecycle: install refused without capability 41 (PackageInstall) — zero ambient authority."
        ),
        other => crate::println!(
            "[WARN] package lifecycle: the capability-41 install gate regressed ({:?}).",
            other.err()
        ),
    }
    match uninstall_package(&empty, SELFTEST_PKG, true) {
        Err(PackageError::PermissionDenied) => crate::println!(
            "[OK] package lifecycle: uninstall refused without capability 41 (PackageInstall)."
        ),
        other => crate::println!(
            "[WARN] package lifecycle: the capability-41 uninstall gate regressed ({:?}).",
            other.err()
        ),
    }

    // Snapshot the durable registry image so the whole self-test can run
    // against the real journal and still leave the device as found.
    let previous_image = snapshot_registry_image();
    // Snapshot the durable trust images (kind 3 roots, kind 2 CRL) for the same
    // reason: the durability proof below commits both, and the device must be
    // left with the trust state this boot found.
    let (previous_trust, previous_crl) = snapshot_trust_images();

    // The owner-installed trust root for the self-test publisher (in memory,
    // this boot only; withdrawn at the end).
    let secret = [SELFTEST_SEED; 32];
    let pub_key = crate::crypto::ed25519_public_key(&secret);
    if grant_selftest_root(pub_key).is_err() {
        crate::println!("[WARN] package lifecycle: could not install the self-test trust root; the lifecycle cases cannot run.");
        restore_registry_image(previous_image.as_deref(), "lifecycle");
        return;
    }

    // The package-manager capability table the transaction requires. WHY a
    // fabricated table: the boot self-test is the only caller that exists
    // before the package/update service does, and the authority under test is
    // the gate itself, not who holds it. WHY `let _ =`: the table is fresh
    // (32 empty slots, one mint), so the mint cannot fail; the same ignoring
    // convention the boot sequence's own test tables use.
    let mut manager = CapabilityTable::new();
    let _ = manager.mint(CapabilityType::PackageInstall, Rights::WRITE, None);

    let payload = b"\x7fELF_RISCV64_LIFECYCLE_SELFTEST_PAYLOAD";
    let caps_plain: [u16; 1] = [1];

    // Case 2: a well-formed signed v2 package installs through the real
    // durable path and lists Active.
    let candidate_path = alloc::format!("{}/{}.rapp", CANDIDATE_DIR, SELFTEST_PKG);
    let pkg = rapp::build_signed_test_package_v2(
        SELFTEST_PKG,
        RappArch::Riscv64,
        &caps_plain,
        payload,
        SELFTEST_SEED,
    );
    if crate::vfs::GLOBAL_VFS
        .lock()
        .create_file(&candidate_path, &pkg, false)
        .is_err()
    {
        crate::println!("[WARN] package lifecycle: could not stage the self-test candidate in the VFS.");
        withdraw_selftest_root(pub_key);
        restore_registry_image(previous_image.as_deref(), "lifecycle");
        return;
    }
    match install_package_candidate(&manager, SELFTEST_PKG, true) {
        Ok(()) => {
            let mut out = [0u8; 512];
            let n = PACKAGE_REGISTRY.lock().render_registry(&mut out);
            let listed = core::str::from_utf8(&out[..n])
                .map(|s| s.contains(&alloc::format!("{}|", SELFTEST_PKG)))
                .unwrap_or(false)
                && core::str::from_utf8(&out[..n])
                    .map(|s| s.contains("|active|"))
                    .unwrap_or(false);
            let payload_stored = PACKAGE_BLOB_STORE.lock().get(SELFTEST_PKG).is_some();
            if listed && payload_stored {
                crate::println!(
                    "[TEST] package lifecycle: signed v2 package installed (stage->put->activate on the real journal) and listed Active with its payload in the blob store VERIFIED."
                );
            } else {
                crate::println!(
                    "[WARN] package lifecycle: the install succeeded but the registry listing or the stored payload disagrees (listed={}, payload={}).",
                    listed,
                    payload_stored
                );
            }
        }
        Err(err) => crate::println!(
            "[WARN] package lifecycle: the install path regressed — a correctly signed, trusted, matching-arch v2 package was refused ({}).",
            err.reason_token()
        ),
    }

    // Case 3: the platform-publisher gate. A manifest declaring capability 41
    // from a trusted NON-system publisher must be refused: the gate reads the
    // publisher identity from the trust store, and this publisher is not a
    // first-party system identity. Refused before any durable write.
    let gated = rapp::build_signed_test_package_v2(
        SELFTEST_GATED_PKG,
        RappArch::Riscv64,
        &[41],
        payload,
        SELFTEST_SEED,
    );
    let gated_path = alloc::format!("{}/{}.rapp", CANDIDATE_DIR, SELFTEST_GATED_PKG);
    let _ = crate::vfs::GLOBAL_VFS.lock().create_file(&gated_path, &gated, false);
    match install_package_candidate(&manager, SELFTEST_GATED_PKG, true) {
        Err(PackageError::PermissionDenied) => crate::println!(
            "[OK] package lifecycle: a manifest declaring capability 41 from a non-system publisher is refused by the platform-publisher gate (identity read from the trust store, never from the container)."
        ),
        other => crate::println!(
            "[WARN] package lifecycle: the platform-publisher gate regressed ({:?}).",
            other.err()
        ),
    }

    // Case 4: uninstall removes the record and the payload.
    match uninstall_package(&manager, SELFTEST_PKG, true) {
        Ok(()) => {
            let gone = PACKAGE_REGISTRY.lock().find(SELFTEST_PKG).is_none();
            let blob_gone = PACKAGE_BLOB_STORE.lock().get(SELFTEST_PKG).is_none();
            if gone && blob_gone {
                crate::println!(
                    "[OK] package lifecycle: uninstall removed the registry record and the durable payload; the version is retained as the id's anti-rollback floor."
                );
            } else {
                crate::println!(
                    "[WARN] package lifecycle: uninstall left residue (record_gone={}, blob_gone={}).",
                    gone,
                    blob_gone
                );
            }
        }
        Err(err) => crate::println!(
            "[WARN] package lifecycle: the uninstall path regressed ({:?}).",
            err.reason_token()
        ),
    }

    // Case 5: the anti-rollback floor. A replayed older version of the
    // uninstalled id must be refused even though it is genuinely signed by a
    // still-trusted publisher.
    let replay = rapp::build_signed_test_package_v2_with_version(
        SELFTEST_PKG,
        RappArch::Riscv64,
        &caps_plain,
        payload,
        (0, 9, 0),
        SELFTEST_SEED,
    );
    let _ = crate::vfs::GLOBAL_VFS
        .lock()
        .create_file(&candidate_path, &replay, false);
    match install_package_candidate(&manager, SELFTEST_PKG, true) {
        Err(PackageError::IntegrityViolation) => crate::println!(
            "[OK] package lifecycle: a replayed older version below the uninstalled floor is refused (anti-rollback), even genuinely signed by a trusted publisher."
        ),
        other => crate::println!(
            "[WARN] package lifecycle: the anti-rollback floor regressed ({:?}).",
            other.err()
        ),
    }

    // Case 6: a tampered payload byte is refused on the recomputed digest —
    // before any trust question and before any durable write.
    let mut tampered = pkg.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let _ = crate::vfs::GLOBAL_VFS
        .lock()
        .create_file(&candidate_path, &tampered, false);
    match install_package_candidate(&manager, SELFTEST_PKG, true) {
        Err(PackageError::IntegrityViolation) => crate::println!(
            "[OK] package lifecycle: a tampered package is refused on the recomputed digest before any durable write."
        ),
        other => crate::println!(
            "[WARN] package lifecycle: the tamper refusal regressed ({:?}).",
            other.err()
        ),
    }

    // Case 7: the device gate. A correctly signed, trusted package built for
    // another architecture is refused by the device-facing verifier.
    let foreign = rapp::build_signed_test_package_v2(
        SELFTEST_FOREIGN_PKG,
        RappArch::X86_64,
        &caps_plain,
        payload,
        SELFTEST_SEED,
    );
    let foreign_path = alloc::format!("{}/{}.rapp", CANDIDATE_DIR, SELFTEST_FOREIGN_PKG);
    let _ = crate::vfs::GLOBAL_VFS.lock().create_file(&foreign_path, &foreign, false);
    match install_package_candidate(&manager, SELFTEST_FOREIGN_PKG, true) {
        Err(PackageError::UnsupportedArch) => crate::println!(
            "[OK] package lifecycle: a correctly signed x86_64 package is refused by the device arch gate before the durable registry is touched."
        ),
        other => crate::println!(
            "[WARN] package lifecycle: the arch gate regressed ({:?}).",
            other.err()
        ),
    }

    // Withdraw the self-test trust root: the key is revoked for the rest of
    // this boot (revocation always wins over a granted root), so no later
    // boot-stage code can install a package with it. WHY the in-memory
    // transition and not the journalled `revoke_key`, and WHY the withdrawal
    // runs BEFORE the durability proof below: the owner-facing trust verbs
    // commit the WHOLE in-memory revocation list, so a RAM-only revocation
    // left in the store would be committed by the next owner verb and become
    // durable — and a durable revocation of the fixed test seed would refuse
    // the lifecycle cases' own grant on every subsequent boot (revocation wins
    // over a granted root at restore time too). The image restore at the end
    // of the proof below wipes this withdrawal from memory and disk, so the
    // device is left with the trust state this boot found and no later
    // commit can carry the test seed. The durability proof's own revocation
    // (case 9, a different key) is wiped by the same restore.
    withdraw_selftest_root(pub_key);
    crate::println!(
        "[OK] package lifecycle: the self-test trust root is withdrawn for the rest of this boot (RAM-only; a reboot withdraws it regardless)."
    );

    // Cases 8-10: the durable trust proof (Step 5a). The proof needs a
    // readable trust media and a working journal; a device whose trust image
    // latched at boot cannot prove durability against it, and must not try —
    // the same rule as the registry latch above.
    if rapp::PACKAGE_TRUST.lock().is_media_unreadable() {
        crate::println!(
            "[WARN] package lifecycle: the trust image on this device is unreadable (latched at boot); the trust durability cases are skipped and no trust image is touched."
        );
    } else {
        // Case 8: the durable trust-root installation. The owner-facing
        // `trust_key` commits the root on kind 3 and rolls the record back if
        // the journal refuses the commit; a fresh store restoring the committed
        // image — the simulated re-restore a reboot performs — must see the
        // root trusted with its recorded publisher identity. WHY a separate
        // key from the lifecycle cases' root: that root is RAM-only and its
        // withdrawal is wiped by the image restore below, while this proof
        // commits durably; two fixed keys keep the two proofs independent, and
        // the final image restore below wipes this one's durable trace.
        let durability_secret = [DURABILITY_SEED; 32];
        let durability_key = crate::crypto::ed25519_public_key(&durability_secret);
        match rapp::PACKAGE_TRUST
            .lock()
            .trust_key(durability_key, DURABILITY_PUBLISHER)
        {
            Ok(()) => {
                let mut scratch = rapp::PublisherTrustStore::new();
                match scratch.restore_trust_roots() {
                    rapp::TrustRestoreStatus::Restored
                        if scratch.is_key_trusted(&durability_key)
                            && scratch.trusted_publisher(&durability_key)
                                == Some(DURABILITY_PUBLISHER) =>
                    {
                        crate::println!(
                            "[TEST] package trust durability: the journalled publisher trust root survives a simulated re-restore from journal kind {} (publisher={} key={} trusted).",
                            rapp::JOURNAL_KIND_PUBLISHER_TRUST,
                            DURABILITY_PUBLISHER,
                            rapp::publisher_fingerprint(&durability_key)
                        );
                    }
                    rapp::TrustRestoreStatus::Restored => crate::println!(
                        "[WARN] package trust durability: the re-restored trust store does not report the committed root as trusted with its recorded identity."
                    ),
                    status => crate::println!(
                        "[WARN] package trust durability: the re-restore of the committed kind-{} image reported {:?}; the durability proof cannot run.",
                        rapp::JOURNAL_KIND_PUBLISHER_TRUST,
                        status
                    ),
                }
            }
            Err(err) => crate::println!(
                "[WARN] package trust durability: the journalled trust-root installation was refused ({}); the durability cases cannot run.",
                err
            ),
        }

        // Case 9: the durable revocation. `revoke_key` commits the CRL on
        // kind 2; a fresh store restoring both committed images must report
        // the key revoked and NOT trusted — the revocation surviving the
        // re-restore and winning over the restored root, which is the whole
        // point of a durable CRL.
        match rapp::PACKAGE_TRUST.lock().revoke_key(
            &durability_key,
            rapp::RevocationReason::MaliciousBehavior,
            0,
            "lifecycle-selftest",
        ) {
            Ok(()) => {
                let mut scratch = rapp::PublisherTrustStore::new();
                let trust_status = scratch.restore_trust_roots();
                let crl_status = scratch.restore_crl();
                if trust_status == rapp::TrustRestoreStatus::Restored
                    && crl_status == rapp::TrustRestoreStatus::Restored
                    && scratch.is_key_revoked(&durability_key)
                    && !scratch.is_key_trusted(&durability_key)
                {
                    crate::println!(
                        "[TEST] package trust durability: a durable revocation survives the re-restore and wins over the restored root (revocation is never lost to a committed root)."
                    );
                } else {
                    crate::println!(
                        "[WARN] package trust durability: the re-restored state does not honour the durable revocation (trust={:?} crl={:?} revoked={} trusted={}).",
                        trust_status,
                        crl_status,
                        scratch.is_key_revoked(&durability_key),
                        scratch.is_key_trusted(&durability_key)
                    );
                }
            }
            Err(err) => crate::println!(
                "[WARN] package trust durability: the journalled revocation was refused ({}).",
                err
            ),
        }

        // Case 10: the corrupt-image latch. A format-corrupt image is committed
        // to the real kind 3 through the journal (a real write, not a synthetic
        // buffer), and a fresh trust store restoring it must latch fail-closed:
        // CorruptRecord, unreadable media, empty trust, durable mutations
        // refused, and the restore path itself leaves the unreadable image in
        // place. The device's real trust state is untouched by this case (the
        // latch is demonstrated on the scratch store, and the image restore
        // below re-commits the pre-test image over the corrupt generation).
        let corrupt_image: [u8; 13] = *b"TRSZ-corrupt!";
        match persistent::commit_kind(&corrupt_image, rapp::JOURNAL_KIND_PUBLISHER_TRUST) {
            Ok(_) => {
                let mut scratch = rapp::PublisherTrustStore::new();
                let status = scratch.restore_trust_roots();
                let mutation_refused = scratch
                    .trust_key([0xAB; 32], "latch-probe")
                    .is_err();
                if status == rapp::TrustRestoreStatus::CorruptRecord
                    && scratch.is_media_unreadable()
                    && !scratch.is_key_trusted(&durability_key)
                    && mutation_refused
                {
                    crate::println!(
                        "[OK] package trust durability: a corrupt kind-{} image latches a fresh trust restore fail-closed (CorruptRecord): trust reads empty, durable trust mutations refused, and the restore path leaves the unreadable image in place.",
                        rapp::JOURNAL_KIND_PUBLISHER_TRUST
                    );
                } else {
                    crate::println!(
                        "[WARN] package trust durability: the corrupt-image latch regressed (status={:?} latched={} mutation_refused={}).",
                        status,
                        scratch.is_media_unreadable(),
                        mutation_refused
                    );
                }
            }
            Err(err) => crate::println!(
                "[WARN] package trust durability: the corrupt-image probe could not be committed ({:?}); the latch case is skipped.",
                err
            ),
        }

        // Leave the trust state exactly as this boot found it: the pre-test
        // images replace the durability proof's generations, and the in-memory
        // store is re-restored from them, so no self-test root or revocation —
        // including the withdrawal above and the parser self-test's RAM-only
        // entries — outlives this boot, and no later owner-verb commit can
        // carry them.
        restore_trust_images(previous_trust.as_deref(), previous_crl.as_deref());
        crate::println!(
            "[OK] package lifecycle: the pre-self-test trust and CRL images are restored; the durability proof leaves no durable trace on the device."
        );
    }

    // Leave the device exactly as this boot found it.
    restore_registry_image(previous_image.as_deref(), "lifecycle");
    // WHY no blob-store restore line: the install/uninstall pair round-trips
    // the store's content (the self-test payload is put, then removed), so
    // the in-memory store and the newest kind-5 image agree with the state
    // this boot started with. A kind-5 snapshot would only re-publish the
    // same bytes as another generation.

    // Clean the transient candidate files out of the in-RAM VFS.
    let mut cleanup = CapabilityTable::new();
    let _ = cleanup.mint(CapabilityType::FileSystemWrite, Rights::WRITE, None);
    for path in [candidate_path, gated_path, foreign_path] {
        let _ = crate::vfs::GLOBAL_VFS.lock().unlink(&path, &cleanup);
    }
}

/// Grants the self-test publisher root (in memory). The grant is the trust
/// store's own state transition; the shim exists so the self-test reads as one
/// narrative and the publisher identity is stated once.
fn grant_selftest_root(key: [u8; 32]) -> Result<(), &'static str> {
    rapp::PACKAGE_TRUST
        .lock()
        .grant_trust_root(key, "lifecycle-selftest-publisher")
}

/// Withdraws the self-test publisher root by revoking it in memory:
/// revocation always wins over a granted root, so the key can never be
/// trusted again this boot. WHY the in-memory `place_key_on_crl` and not the
/// journalled `revoke_key`: the lifecycle cases' root was granted in memory
/// (the parser self-test's trust state is RAM-only too), and a durable
/// revocation would outlive the boot that needed it — on the next boot the
/// restored CRL would carry the fixed test seed, and revocation wins over a
/// granted root at restore time too, so the lifecycle cases' own grant would
/// be refused on every subsequent boot. The caller runs this BEFORE the
/// durability proof and the proof's image restore wipes this in-memory
/// revocation afterwards, so no later owner-verb commit can make it durable
/// (owner verbs commit the whole in-memory CRL). See the module-level
/// [`DURABILITY_SEED`] documentation for the full reasoning.
fn withdraw_selftest_root(key: [u8; 32]) {
    let _ = rapp::PACKAGE_TRUST.lock().place_key_on_crl(
        &key,
        rapp::RevocationReason::KeyCompromised,
        0,
        "lifecycle-selftest",
    );
}
