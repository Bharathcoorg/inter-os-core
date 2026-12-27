// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Verified Storage Layer & Boot Integrity Profile
//!
//! WHAT this module enforces in production: every protected read of a
//! read-only system object is checked against the provisioned system-
//! inventory digest and its authenticated metadata manifest
//! ([`verify_protected_read`]), and the object's bytes must re-hash to the
//! digest the manifest attests -- a per-object SHA-256 digest comparison
//! ([`MerkleVerifier::verify_block`]). There is NO system partition and NO
//! block-level dm-verity: no partition is walked, no Merkle tree is stored
//! or traversed at read time, and the VFS refuses block-backed read-only
//! system inodes outright. The Merkle branch-proof block-reader types this
//! module used to carry (an authenticated block reader, a system-image
//! geometry and a protected system image reader) had no production consumer
//! -- the provisioned-inventory gate superseded them, and their root
//! encoding was never compared against the production digest -- and were
//! removed; the SHA-256 comparator primitive is what production calls.
//!
//! WHY this module also owns the boot integrity profile: the kernel-created
//! system inventory is a SOFTWARE-TRUSTED prototype boundary -- the anchor is
//! the kernel image, not a ROM, a secure element or a measured-boot register.
//! A profile that says "verified" therefore has to mean exactly one thing:
//! every required protected object authenticated against that anchor, or the
//! boot refused. The profile is what makes that promise enforceable, so the
//! policy, the activation and the refusal live together here.

use crate::crypto::{Sha256, SHA256_DIGEST_LENGTH};
use crate::storage::block::BlockDevice;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use spin::Mutex;

/// Verification and storage error states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageError {
    IntegrityViolation,
    BlockOutOfRange,
    DeviceError,
    TamperedData,
    GeometryMismatch,
    UnauthenticatedRoot,
}

/// SHA-256 digest comparator anchored to a trusted root digest.
///
/// WHAT the production use is: [`MerkleVerifier::verify_block`] is the
/// comparator the provisioned-inventory gate calls --
/// [`verify_protected_read`] re-hashes every protected object's bytes and
/// compares them to the manifest-attested digest -- and the kernel's boot
/// self-test exercises the same comparator on a synthetic block. No fixed
/// Merkle root is provisioned and no Merkle tree is walked at read time.
///
/// WHY the name still says "Merkle": the type predates the
/// provisioned-inventory gate and keeps its historical name. The Merkle
/// branch-proof machinery it used to carry (`combine_hashes`,
/// `verify_branch_proof`, `verify_authenticated_read`) had no production
/// consumer -- the block readers that called it were dead code superseded by
/// the inventory gate -- and was removed.
pub struct MerkleVerifier {
    root_digest: [u8; SHA256_DIGEST_LENGTH],
}

impl MerkleVerifier {
    /// Creates a new comparator anchored by a trusted root digest.
    pub const fn new(root_digest: [u8; SHA256_DIGEST_LENGTH]) -> Self {
        Self { root_digest }
    }

    /// Verifies a data block against its expected SHA-256 digest.
    pub fn verify_block(data: &[u8], expected_digest: &[u8; SHA256_DIGEST_LENGTH]) -> Result<(), StorageError> {
        let actual_digest = Sha256::digest(data);
        if &actual_digest == expected_digest {
            Ok(())
        } else {
            Err(StorageError::IntegrityViolation)
        }
    }

    /// Returns the active anchor digest.
    pub fn root_digest(&self) -> &[u8; SHA256_DIGEST_LENGTH] {
        &self.root_digest
    }
}

// ---------------------------------------------------------------------------
// Boot integrity profile
// ---------------------------------------------------------------------------

/// The profile a boot runs under.
///
/// WHY two profiles and not one: this device has no hardware trust anchor, so
/// a single profile would have to say "verified" while meaning "the kernel
/// image says so". Two profiles let the kernel say exactly what happened:
/// `Verified` refuses to bring the protected objects up when one of them fails
/// to authenticate, and `UnverifiedDevelopment` comes up anyway and reports the
/// failure. Neither profile is hardware secure boot, and the development
/// profile must never be reported as verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootPolicy {
    /// Protected system objects must authenticate; a failure refuses activation.
    Verified,
    /// Protected system objects are best effort; failures are reported and the
    /// boot continues.
    UnverifiedDevelopment,
}

/// The token that names the `Verified` profile in the build and on the device.
pub const BOOT_POLICY_VERIFIED_TOKEN: &str = "verified";

/// The token that names the `UnverifiedDevelopment` profile.
pub const BOOT_POLICY_UNVERIFIED_DEVELOPMENT_TOKEN: &str = "unverified-development";

/// The profile this kernel image was built to run under.
///
/// WHY it is a compile-time constant: an image that ships the verified profile
/// must not be talked out of it by anything the device can write. The build
/// script rejects every other value before the kernel is compiled, so this
/// token is always one of the two profiles.
pub const BUILD_DEFAULT_BOOT_POLICY_TOKEN: &str = env!("INTEROS_BOOT_POLICY");

impl BootPolicy {
    /// The token this profile is named by.
    pub const fn token(self) -> &'static str {
        match self {
            BootPolicy::Verified => BOOT_POLICY_VERIFIED_TOKEN,
            BootPolicy::UnverifiedDevelopment => BOOT_POLICY_UNVERIFIED_DEVELOPMENT_TOKEN,
        }
    }

    /// Whether this profile refuses activation when authentication fails.
    pub const fn refuses_activation_on_failure(self) -> bool {
        matches!(self, BootPolicy::Verified)
    }

    /// Whether this profile is the verified one.
    ///
    /// WHY the name says "profile": the profile being the verified one says
    /// what the boot is allowed to require, not what this boot achieved. What
    /// this boot achieved is [`BootActivation::verified`].
    pub const fn is_verified_profile(self) -> bool {
        matches!(self, BootPolicy::Verified)
    }

    /// Parses a profile token, accepting nothing but the token itself.
    ///
    /// WHY an unrecognised token is `None` and not a default: a request the
    /// kernel cannot name must never be rounded to the profile that happens to
    /// be convenient. The caller reports it and keeps the build default.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let token = core::str::from_utf8(bytes).ok()?;
        let token = token.trim();
        if token.eq_ignore_ascii_case(BOOT_POLICY_VERIFIED_TOKEN) {
            Some(BootPolicy::Verified)
        } else if token.eq_ignore_ascii_case(BOOT_POLICY_UNVERIFIED_DEVELOPMENT_TOKEN) {
            Some(BootPolicy::UnverifiedDevelopment)
        } else {
            None
        }
    }
}

/// The profile this kernel image was built to run under.
///
/// WHY the fallback is the strict profile: the build script refuses to emit an
/// unknown token, so the fallback is unreachable, and if it ever were reached
/// the safe direction is the profile that refuses rather than the one that
/// continues.
pub fn build_default_boot_policy() -> BootPolicy {
    BootPolicy::parse(BUILD_DEFAULT_BOOT_POLICY_TOKEN.as_bytes()).unwrap_or(BootPolicy::Verified)
}

/// The profile this boot runs under, once the boot path has resolved it.
static ACTIVE_BOOT_POLICY: AtomicU8 = AtomicU8::new(0);

const POLICY_CODE_VERIFIED: u8 = 1;
const POLICY_CODE_UNVERIFIED_DEVELOPMENT: u8 = 2;

/// The profile this boot runs under.
///
/// WHY an unset state resolves to the build default rather than to a guess:
/// the boot path resolves the profile before anything reads it, and a caller
/// that asks before the boot path did gets the profile the image was built for.
pub fn boot_policy() -> BootPolicy {
    match ACTIVE_BOOT_POLICY.load(Ordering::Acquire) {
        POLICY_CODE_VERIFIED => BootPolicy::Verified,
        POLICY_CODE_UNVERIFIED_DEVELOPMENT => BootPolicy::UnverifiedDevelopment,
        _ => build_default_boot_policy(),
    }
}

/// Records the profile this boot runs under. Only the boot path calls this.
pub fn set_boot_policy(policy: BootPolicy) {
    let code = match policy {
        BootPolicy::Verified => POLICY_CODE_VERIFIED,
        BootPolicy::UnverifiedDevelopment => POLICY_CODE_UNVERIFIED_DEVELOPMENT,
    };
    ACTIVE_BOOT_POLICY.store(code, Ordering::Release);
}

/// How the profile for one boot was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicySelection {
    /// The profile this boot runs under.
    pub policy: BootPolicy,
    /// The profile the kernel image was built with.
    pub build_default: BootPolicy,
    /// The profile the device asked for, when it asked for one.
    pub requested: Option<BootPolicy>,
    /// Whether a request to leave the verified profile was refused.
    pub refused_downgrade: bool,
}

/// Resolves the profile for this boot.
///
/// WHY the downgrade rule lives here and not in the boot path: "a verified
/// build cannot be talked out of the verified profile" is the whole point of
/// the profile, and a boot path that resolved the profile itself could get
/// that rule wrong with no test failing.
pub fn select_boot_policy(build_default: BootPolicy, requested: Option<BootPolicy>) -> PolicySelection {
    let (policy, refused_downgrade) = match requested {
        None => (build_default, false),
        Some(BootPolicy::Verified) => (BootPolicy::Verified, false),
        Some(BootPolicy::UnverifiedDevelopment) => match build_default {
            // A verified build stays verified: the request comes from the
            // device, and the device is what the profile exists to protect.
            BootPolicy::Verified => (BootPolicy::Verified, true),
            BootPolicy::UnverifiedDevelopment => (BootPolicy::UnverifiedDevelopment, false),
        },
    };
    PolicySelection { policy, build_default, requested, refused_downgrade }
}

/// Where a provisioning tool leaves the boot integrity profile request.
///
/// WHY a device-side file and not another build flag: the profile decides what
/// the boot is allowed to do, and the device is the thing that has to be able
/// to say "no". The request lives in the same `/provision/` namespace as the
/// boot profile token, because it is the same kind of record: a device-side
/// choice read off the data disk before the services start.
pub const BOOT_POLICY_REQUEST_PATH: &str = "/provision/boot.policy";

/// The most request bytes the kernel reads.
///
/// WHY `pub(crate)`: the debug-console upload verbs bound the `policy` slot
/// by the same window, so a request file the boot would not read can never
/// be uploaded.
pub(crate) const BOOT_POLICY_REQUEST_WINDOW: usize = 64;

const _: () = assert!(
    BOOT_POLICY_REQUEST_PATH.len() <= crate::storage::interfs::MAX_PATH,
    "the boot policy request path must fit one InterFS inode record"
);

/// Reads the profile the device asks for, if it asks for one at all.
///
/// WHY an unreadable request is no request: the ordinary device carries no
/// request file, and a missing file must not cost the device the profile its
/// image was built for.
pub fn load_boot_policy_request_from_device() -> Option<BootPolicy> {
    let mut bytes = [0u8; BOOT_POLICY_REQUEST_WINDOW];
    let Ok(read) = crate::storage::filesystem::load_data_file(BOOT_POLICY_REQUEST_PATH, &mut bytes)
    else {
        return None;
    };
    BootPolicy::parse(&bytes[..read])
}

/// The signed profile nomination the boot's metadata load published.
///
/// WHY a published value and not a parameter of [`resolve_boot_policy`]:
/// the resolver's zero-argument shape is the boot contract `tests/test_platform_reality.py`
/// pins -- the profile must be resolved in one place, before the VFS seeds
/// the policy file, from "build default plus one request". The metadata
/// loader is the only producer of a signed nomination, so it publishes one
/// here and the resolver consumes it; a boot that never loaded metadata (or
/// loaded absent/refused metadata) publishes `None`, and the resolver falls
/// back to the unsigned device request exactly as it always did.
///
/// WHY the codes and not an `Option<BootPolicy>` in a `Mutex`: the boot path
/// is single-threaded at this point and the value is one byte, and an atomic
/// keeps the publish/consume seam free of a lock the panic handler would
/// have to reason about.
static SIGNED_POLICY_NOMINATION: AtomicU8 = AtomicU8::new(0);

const NOMINATION_CODE_NONE: u8 = 0;
const NOMINATION_CODE_VERIFIED: u8 = 1;
const NOMINATION_CODE_UNVERIFIED_DEVELOPMENT: u8 = 2;

/// Publishes the nomination a metadata load produced, for the resolver.
///
/// WHY every load publishes, including an absent or refused one: a stale
/// nomination from an earlier load must never outrank the current load's
/// outcome. Publishing `None` here is what makes the resolver see "no signed
/// nomination" on a device whose metadata is absent, half-present or invalid.
fn publish_signed_policy_nomination(nomination: Option<BootPolicy>) {
    let code = match nomination {
        None => NOMINATION_CODE_NONE,
        Some(BootPolicy::Verified) => NOMINATION_CODE_VERIFIED,
        Some(BootPolicy::UnverifiedDevelopment) => NOMINATION_CODE_UNVERIFIED_DEVELOPMENT,
    };
    SIGNED_POLICY_NOMINATION.store(code, Ordering::Release);
}

/// The nomination the last metadata load published, when it carried one.
fn stashed_signed_policy_nomination() -> Option<BootPolicy> {
    match SIGNED_POLICY_NOMINATION.load(Ordering::Acquire) {
        NOMINATION_CODE_VERIFIED => Some(BootPolicy::Verified),
        NOMINATION_CODE_UNVERIFIED_DEVELOPMENT => Some(BootPolicy::UnverifiedDevelopment),
        _ => None,
    }
}

/// Resolves the profile for this boot from the build default, the nomination
/// a verified signed boot-integrity record published (when the device holds
/// one), and the unsigned device request file, records the result, and says
/// so on the console.
///
/// WHY the signed nomination outranks the device request file: the signed
/// record is the owner's attestation that travelled inside a hybrid signature
/// envelope verified against the device's own update trust roots; the request
/// file is an unsigned byte string that anything with access to the data disk
/// can write. When a verified nomination exists it is authoritative for this
/// boot, and the unsigned file is not consulted at all.
///
/// WHY the downgrade rule still lives in [`select_boot_policy`]: a signed
/// nomination is a request like any other as far as that rule is concerned.
/// A verified build cannot be talked out of the verified profile by anything
/// -- signed or not -- and an owner-signed token may nominate either profile
/// on a development build.
pub fn resolve_boot_policy() -> PolicySelection {
    resolve_boot_policy_with_nomination(stashed_signed_policy_nomination())
}

/// The resolver body, with the nomination as an explicit argument.
///
/// WHY this exists beside [`resolve_boot_policy`]: the boot entry point is
/// the zero-argument contract shape, and the nomination it acts on is
/// published by the metadata loader; this seam keeps the resolution rule
/// itself callable with an explicit nomination (tests and any future
/// producer) without a second policy implementation to drift.
fn resolve_boot_policy_with_nomination(signed_nomination: Option<BootPolicy>) -> PolicySelection {
    let build_default = build_default_boot_policy();
    let (requested, from_signed_metadata) = match signed_nomination {
        Some(policy) => (Some(policy), true),
        None => (load_boot_policy_request_from_device(), false),
    };
    let selection = select_boot_policy(build_default, requested);
    set_boot_policy(selection.policy);
    if from_signed_metadata {
        // The signed branch always carries a request: a nomination exists
        // only when a signed record verified, and a verified record always
        // names one of the two profiles. The `None` arm below is therefore
        // unreachable for a signed nomination and kept only so the match is
        // exhaustive -- it reports the build default rather than guessing.
        match selection.requested {
            Some(requested) if selection.refused_downgrade => crate::serial_println!(
                "[BOOT] Boot integrity profile: {} (REFUSED the signed boot-metadata nomination for '{}': a verified build cannot be talked out of the verified profile).",
                selection.policy.token(),
                requested.token()
            ),
            Some(requested) => crate::serial_println!(
                "[BOOT] Boot integrity profile: {} (signed boot-metadata nomination '{}' from {} is authoritative for this boot; the unsigned device request file is not consulted).",
                selection.policy.token(),
                requested.token(),
                BOOT_METADATA_RECORD_PATH
            ),
            None => crate::serial_println!(
                "[BOOT] Boot integrity profile: {} (build-time default).",
                selection.policy.token()
            ),
        }
    } else {
        match selection.requested {
            None => crate::serial_println!(
                "[BOOT] Boot integrity profile: {} (build-time default; no device request at {}).",
                selection.policy.token(),
                BOOT_POLICY_REQUEST_PATH
            ),
            Some(requested) if selection.refused_downgrade => crate::serial_println!(
                "[BOOT] Boot integrity profile: {} (REFUSED the device request for '{}' at {}: a verified build cannot be talked out of the verified profile).",
                selection.policy.token(),
                requested.token(),
                BOOT_POLICY_REQUEST_PATH
            ),
            Some(requested) => crate::serial_println!(
                "[BOOT] Boot integrity profile: {} (device request '{}' read from {}).",
                selection.policy.token(),
                requested.token(),
                BOOT_POLICY_REQUEST_PATH
            ),
        }
    }
    crate::serial_println!(
        "[BOOT] Boot integrity scope: software-trusted prototype boundary -- the trust anchor is the kernel image; this is NOT hardware secure boot (no secure element, no measured-boot register and no ROM trust anchor is bound to this device)."
    );
    selection
}

// ---------------------------------------------------------------------------
// Signed boot-integrity metadata (x86 boot integration)
// ---------------------------------------------------------------------------
//
// WHY this section exists: the boot integrity profile says what the boot is
// allowed to require. The signed metadata pair is the owner's attestation
// that travels with the device: a canonical record (the shared-core
// `BootMetadata` primitives) whose digest is bound by a hybrid Ed25519 +
// ML-DSA-65 signature envelope, verified against the device's OWN update
// trust roots under `ArtifactClass::BootImage` -- never the application
// package domain. A verified record nominates the boot profile (subject to
// the build-default downgrade rule in [`select_boot_policy`]) and attests
// the system inventory digest the device arms.
//
// THE cross-boot generation floor IS anchored here, on journal kind 12.
// Refusing a replayed record requires the highest generation ever accepted
// to survive somewhere a metadata rollback cannot reach; the journal is that
// place, and kind 12 is its home. WHY kind 12 and not a new kind: every
// journal kind is already claimed in the geometry (kinds 1..=13 own all 26
// slots), `JOURNAL_MAX_KIND = 13` and `EXTENSION_SLOT_COUNT = 10` are pinned
// by tests/test_storage_contract.py, and growing the geometry would move the
// storage vault (its base is derived from `TOTAL_SLOT_COUNT`), orphaning
// every sealed envelope -- a data-loss migration, not a fix. Kind 12's only
// other claimant is the `kernel/src/update.rs` `VerifiedBootPolicy` reference
// seam, which is entirely `#[cfg(test)]`-gated and has NO production
// enforcement (docs/CRYPTOGRAPHY_ARCHITECTURE.md 5.4 and the update-record
// row of its section 6 table both say so), so kind 12 carries no production
// record today and this floor is its only production writer. The two facts
// cannot clobber each other in a production build, and the IOBG record format
// (shared core) plus the fail-closed decoder below are the head-on guard
// against the kind-9 disaster: a future second writer on the kind produces a
// LOUD refusal here, never a silently lost floor. The floor is anchored and
// enforced by [`check_boot_generation_floor`] / [`ratchet_boot_generation_floor`]
// on the boot path; the semantics are the shared core's
// `compare_boot_generation` / `ratcheted_boot_generation`.
//
// WHAT is deliberately NOT claimed: hardware trust of any kind. The anchor
// is the kernel image plus the owner-installed update trust roots -- the
// same software-trusted prototype boundary every other line in this module
// states. The generation floor is a keyed-MAC journal record, so it is
// software-trusted replay refusal against rollback and tampering of the
// metadata pair; nothing here is hardware secure boot or measured boot.

use interos_kernel_core::storage::verified::{BootMetadata, BootMetadataPolicyToken};
use interos_pqc::{ProtectionLevel, SignatureEnvelope};

use crate::crypto::signature_envelope::{verify_envelope, ArtifactClass};
use crate::storage::interfs::FsBackendError;

/// The device-side file the canonical boot-integrity record lives at.
///
/// WHY the `/provision/` namespace: it is the namespace the VFS never
/// creates, the same one the boot policy request and the provisioning model
/// manifest live in -- device-side records read off the data disk before the
/// services start, and reachable by the block filesystem alone.
pub const BOOT_METADATA_RECORD_PATH: &str = "/provision/boot.metadata";

/// The device-side file the signature envelope over the record lives at.
pub const BOOT_METADATA_ENVELOPE_PATH: &str = "/provision/boot.metadata.env";

/// The most record bytes the kernel reads.
///
/// WHY a window and not the file's length: the record is 52 or 66 bytes by
/// format; the window leaves room for a slightly larger record without
/// turning a boot-time read into an unbounded one. A file past the window is
/// refused by the read path (`FileTooLarge`), not truncated.
///
/// WHY `pub(crate)`: the debug-console upload verbs bound their transfers by
/// the same window, so a file the boot would refuse can never be uploaded.
pub(crate) const BOOT_METADATA_RECORD_WINDOW: usize = 256;

/// The most envelope bytes the kernel reads.
///
/// WHY 8192: the device policy for the boot-image class requires Ed25519 +
/// ML-DSA-65, and that hybrid envelope measures 3485 bytes; the bound also
/// covers an Ed25519 + ML-DSA-87 hybrid (4803 bytes) with room, and stays
/// far under the format's own ceiling.
///
/// WHY `pub(crate)`: the debug-console upload verbs bound their transfers by
/// the same window, so a file the boot would refuse can never be uploaded.
pub(crate) const BOOT_METADATA_ENVELOPE_WINDOW: usize = 8192;

const _: () = assert!(
    BOOT_METADATA_RECORD_PATH.len() <= crate::storage::interfs::MAX_PATH,
    "the boot metadata record path must fit one InterFS inode record"
);
const _: () = assert!(
    BOOT_METADATA_ENVELOPE_PATH.len() <= crate::storage::interfs::MAX_PATH,
    "the boot metadata envelope path must fit one InterFS inode record"
);

/// Why the device holds no verifiable signed boot-integrity metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMetadataAbsentReason {
    /// Both files are absent: the device was never provisioned with signed
    /// metadata, and the kernel's own self-provisioning stands.
    FilesAbsent,
    /// The storage layer cannot answer at all (no device bound, region not
    /// mounted, or an I/O fault on both sides). WHY this is absence and not
    /// a refusal: the device is in the same state as one that was never
    /// provisioned, and refusing here would brick a device that simply has
    /// no readable data disk -- missing metadata must never brick.
    StorageUnavailable,
}

impl BootMetadataAbsentReason {
    /// A stable description for the console.
    pub fn describe(self) -> &'static str {
        match self {
            BootMetadataAbsentReason::FilesAbsent => "both files are absent",
            BootMetadataAbsentReason::StorageUnavailable => {
                "the data storage could not be read"
            }
        }
    }
}

/// Why present signed boot-integrity metadata was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMetadataLoadRefusal {
    /// The record file is absent while the envelope file is present.
    RecordFileAbsent,
    /// The envelope file is absent while the record file is present.
    EnvelopeFileAbsent,
    /// The record file could not be read; the detail names why.
    RecordUnreadable(&'static str),
    /// The envelope file could not be read; the detail names why.
    EnvelopeUnreadable(&'static str),
    /// The record bytes are not a canonical record; the detail names why.
    RecordMalformed(&'static str),
    /// The envelope bytes are not a signature envelope; the detail names why.
    EnvelopeMalformed(&'static str),
    /// The envelope did not verify against the device's update trust roots;
    /// the detail names why.
    SignatureRefused(&'static str),
}

impl BootMetadataLoadRefusal {
    /// A stable description for the console.
    pub fn describe(self) -> &'static str {
        match self {
            BootMetadataLoadRefusal::RecordFileAbsent => {
                "the record file is absent while the envelope file is present"
            }
            BootMetadataLoadRefusal::EnvelopeFileAbsent => {
                "the envelope file is absent while the record file is present"
            }
            BootMetadataLoadRefusal::RecordUnreadable(_) => "the record file could not be read",
            BootMetadataLoadRefusal::EnvelopeUnreadable(_) => {
                "the envelope file could not be read"
            }
            BootMetadataLoadRefusal::RecordMalformed(_) => {
                "the record bytes are not a canonical boot-integrity record"
            }
            BootMetadataLoadRefusal::EnvelopeMalformed(_) => {
                "the envelope bytes are not a signature envelope"
            }
            BootMetadataLoadRefusal::SignatureRefused(_) => {
                "the envelope did not verify against the device's update trust roots"
            }
        }
    }

    /// The specific reason inside a refusal that carries one, when it has one.
    pub fn detail(self) -> Option<&'static str> {
        match self {
            BootMetadataLoadRefusal::RecordUnreadable(detail)
            | BootMetadataLoadRefusal::EnvelopeUnreadable(detail)
            | BootMetadataLoadRefusal::RecordMalformed(detail)
            | BootMetadataLoadRefusal::EnvelopeMalformed(detail)
            | BootMetadataLoadRefusal::SignatureRefused(detail) => Some(detail),
            BootMetadataLoadRefusal::RecordFileAbsent
            | BootMetadataLoadRefusal::EnvelopeFileAbsent => None,
        }
    }

    /// The description and the specific reason as one console-ready string.
    ///
    /// WHY this renders to a `String`: the refusal's detail is a reason
    /// string chosen at refusal time, and the console line that reports the
    /// refusal should carry both halves without every caller re-assembling
    /// them.
    pub fn describe_with_detail(self) -> alloc::string::String {
        match self.detail() {
            Some(detail) => alloc::format!("{} ({})", self.describe(), detail),
            None => alloc::string::String::from(self.describe()),
        }
    }
}

/// A signed boot-integrity record that verified on this boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedBootMetadata {
    /// The canonical record the envelope covers.
    pub record: BootMetadata,
    /// The profile the signed token nominates.
    ///
    /// WHY the token maps to a profile here: the record's token is the
    /// owner's nomination; whether this boot RUNS under that profile is
    /// [`select_boot_policy`]'s decision (a verified build cannot be talked
    /// out of the verified profile), and [`resolve_boot_policy`] feeds this
    /// value in as the authoritative request.
    pub policy: BootPolicy,
    /// The protection the verified envelope established (hybrid classical
    /// and post-quantum under the device-owned boot-image policy).
    pub protection: ProtectionLevel,
}

/// What the signed boot-integrity metadata pair did on this boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMetadataOutcome {
    /// The device holds no verifiable signed metadata; the kernel's own
    /// self-provisioning stands.
    Absent(BootMetadataAbsentReason),
    /// The pair verified: the envelope's signatures checked against the
    /// device's update trust roots and the record parsed.
    Verified(SignedBootMetadata),
    /// The pair is present but could not be verified; the boot path decides
    /// what that means under the resolved profile.
    Refused(BootMetadataLoadRefusal),
}

impl BootMetadataOutcome {
    /// The profile nomination a verified signed record carries, when it
    /// carries one.
    ///
    /// WHY this is the only outcome that nominates: an absent or refused
    /// record has no signed token, and an unsigned request must not inherit
    /// the authority of a signature that never verified.
    pub fn signed_policy_nomination(&self) -> Option<BootPolicy> {
        match self {
            BootMetadataOutcome::Verified(metadata) => Some(metadata.policy),
            BootMetadataOutcome::Absent(_) | BootMetadataOutcome::Refused(_) => None,
        }
    }
}

/// A stable name for a data-file read failure, for the console.
fn fs_error_name(err: &FsBackendError) -> &'static str {
    match err {
        FsBackendError::Io(_) => "the block device reported an I/O fault",
        FsBackendError::InvalidFormat => "the data region holds no readable InterFS filesystem",
        FsBackendError::NoSpace => "no data device is bound",
        FsBackendError::TooManyFiles => "the data region holds no free inode for the path",
        FsBackendError::FileNotFound => "the file is absent",
        FsBackendError::InvalidPath => "the path is not a valid data-file path",
        FsBackendError::FileTooLarge => "the file is larger than the read window",
        FsBackendError::CorruptMetadata => "the file's inode metadata is corrupt",
        FsBackendError::UnsupportedVersion => {
            "the data region names a filesystem version this build cannot read"
        }
        FsBackendError::BootDeviceProtected => {
            "the data region is inside the bootable region of the device the kernel is executing from"
        }
        FsBackendError::ReadOnly => "the data region is mounted read-only",
        FsBackendError::IntegrityViolation => {
            "the medium does not hold what its inode says it holds"
        }
    }
}

/// Reads and verifies the signed boot-integrity metadata pair on the device
/// the kernel booted from.
///
/// WHY the outcome publishes its nomination here: the profile resolver is
/// the zero-argument boot contract (see [`resolve_boot_policy`]), and this
/// load is the only producer of a signed nomination. Publishing on every
/// load -- including the absent and refused outcomes, which publish `None`
/// -- is what keeps a stale nomination from outranking the current load.
pub fn load_signed_boot_metadata() -> BootMetadataOutcome {
    let outcome = {
        let mut guard = crate::drivers::ATA_PRIMARY.lock();
        match guard.as_mut() {
            None => classify_boot_metadata_reads(
                Err(FsBackendError::NoSpace),
                Err(FsBackendError::NoSpace),
                &[],
                &[],
            ),
            Some(device) => load_signed_boot_metadata_with_device(&mut *device),
        }
    };
    publish_signed_policy_nomination(outcome.signed_policy_nomination());
    outcome
}

/// Reads and verifies the pair on an explicit device.
///
/// WHY this exists beside the production entry point: the file-presence
/// decision (both absent / one present / unreadable) is part of the boot
/// contract, and a host test must be able to exercise it over a mock device
/// exactly as the production path exercises it over the boot device. It
/// publishes the nomination exactly as the production entry point does.
pub fn load_signed_boot_metadata_with_device(device: &mut dyn BlockDevice) -> BootMetadataOutcome {
    let mut record_window = [0u8; BOOT_METADATA_RECORD_WINDOW];
    let mut envelope_window = [0u8; BOOT_METADATA_ENVELOPE_WINDOW];
    let record = crate::storage::filesystem::load_data_file_with_device(
        device,
        BOOT_METADATA_RECORD_PATH,
        &mut record_window,
    );
    let envelope = crate::storage::filesystem::load_data_file_with_device(
        device,
        BOOT_METADATA_ENVELOPE_PATH,
        &mut envelope_window,
    );
    let outcome = classify_boot_metadata_reads(record, envelope, &record_window, &envelope_window);
    publish_signed_policy_nomination(outcome.signed_policy_nomination());
    outcome
}

/// Turns the two file reads into the boot outcome.
///
/// WHY the arms are shaped this way: absence is the only state that stands
/// down to self-provisioning, and it stands down only when the device
/// genuinely holds no metadata (both files absent) or cannot answer at all
/// (no device / no readable region) -- the no-bricking rule. A pair that is
/// half-present, or present but unreadable for any reason other than total
/// storage absence, is present-but-not-verifiable, and that is a refusal.
fn classify_boot_metadata_reads(
    record: Result<usize, FsBackendError>,
    envelope: Result<usize, FsBackendError>,
    record_window: &[u8],
    envelope_window: &[u8],
) -> BootMetadataOutcome {
    match (record, envelope) {
        (Ok(record_len), Ok(envelope_len)) => verify_signed_boot_metadata_bytes(
            &record_window[..record_len],
            &envelope_window[..envelope_len],
        ),
        (Err(FsBackendError::FileNotFound), Err(FsBackendError::FileNotFound)) => {
            BootMetadataOutcome::Absent(BootMetadataAbsentReason::FilesAbsent)
        }
        // The record is the absent half: the envelope alone attests nothing.
        (Err(FsBackendError::FileNotFound), Ok(_)) => {
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::RecordFileAbsent)
        }
        // The envelope is the absent half: a record without its signatures is
        // an unsigned claim.
        (Ok(_), Err(FsBackendError::FileNotFound)) => {
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::EnvelopeFileAbsent)
        }
        (Err(_), Err(_)) => BootMetadataOutcome::Absent(BootMetadataAbsentReason::StorageUnavailable),
        (Err(record_err), Ok(_)) => BootMetadataOutcome::Refused(
            BootMetadataLoadRefusal::RecordUnreadable(fs_error_name(&record_err)),
        ),
        (Ok(_), Err(envelope_err)) => BootMetadataOutcome::Refused(
            BootMetadataLoadRefusal::EnvelopeUnreadable(fs_error_name(&envelope_err)),
        ),
    }
}

/// Verifies the signed boot-integrity metadata pair from its bytes.
///
/// WHY the record is parsed before the envelope is verified: a malformed
/// record is refused by a cheap structural check instead of spending the
/// post-quantum verification on bytes that cannot be a record anyway, and
/// the digest the envelope is checked against is the digest of the record's
/// own bytes regardless of parse order -- the two gates are independent and
/// both must pass.
///
/// WHY the verification runs under [`ArtifactClass::BootImage`]: the boot
/// metadata is boot trust, and the boot-image class routes to the UPDATE
/// trust domain (the update publisher keys and the update post-quantum
/// roots). An application package publisher is never an authority for boot
/// metadata, and the package domain is never consulted here.
pub fn verify_signed_boot_metadata_bytes(record: &[u8], envelope: &[u8]) -> BootMetadataOutcome {
    let parsed = match BootMetadata::parse(record) {
        Ok(parsed) => parsed,
        Err(refusal) => {
            return BootMetadataOutcome::Refused(BootMetadataLoadRefusal::RecordMalformed(
                refusal.name(),
            ))
        }
    };
    let envelope = match SignatureEnvelope::parse(envelope) {
        Ok(envelope) => envelope,
        Err(err) => {
            return BootMetadataOutcome::Refused(BootMetadataLoadRefusal::EnvelopeMalformed(
                err.name(),
            ))
        }
    };
    let record_digest = Sha256::digest(record);
    match verify_envelope(ArtifactClass::BootImage, &envelope, &record_digest) {
        Ok(report) => BootMetadataOutcome::Verified(SignedBootMetadata {
            record: parsed,
            policy: match parsed.policy_token {
                BootMetadataPolicyToken::Verified => BootPolicy::Verified,
                BootMetadataPolicyToken::UnverifiedDevelopment => {
                    BootPolicy::UnverifiedDevelopment
                }
            },
            protection: report.level,
        }),
        Err(err) => BootMetadataOutcome::Refused(BootMetadataLoadRefusal::SignatureRefused(
            err.name(),
        )),
    }
}

// ---------------------------------------------------------------------------
// The cross-boot generation floor (anchored on journal kind 12)
// ---------------------------------------------------------------------------
//
// WHY this section exists: the signed metadata pair carries a generation, but
// verifying the signatures says nothing about whether the record is CURRENT. A
// replayed older record -- one the device already accepted and moved past --
// verifies exactly as well as a fresh one. The floor is the highest generation
// ever accepted, anchored as a journal record so a metadata rollback cannot
// reach it, and the boot path refuses any record below it. The semantics are
// the shared core's: refuse iff `generation < floor`, accept equal (the floor
// only advances when the owner re-signs, so refusing an equal generation would
// refuse the second boot of identical legitimate metadata), accept greater, and
// ratchet upward only.
//
// WHY the floor is software-trusted: it is a keyed-MAC journal record, the same
// integrity mechanism every other journalled fact rides. It resists rollback
// and tampering of the metadata pair and corruption of the journal; it is not
// hardware-backed state and cannot protect against an attacker who can rewrite
// the entire disk (which includes the journal). Nothing here is hardware secure
// boot. See the section comment above for the kind-12 choice and the kind-9
// guard.

use interos_kernel_core::storage::verified::{
    compare_boot_generation, decode_boot_generation_floor, encode_boot_generation_floor,
    ratcheted_boot_generation, BootGenerationVerdict,
};

/// The journal kind owning the anchored cross-boot generation floor.
///
/// WHY kind 12: see the section comment above. The only other claimant is the
/// `#[cfg(test)]`-gated `VerifiedBootPolicy` reference seam in
/// `kernel/src/update.rs`, which has no production enforcement, so this floor
/// is kind 12's only production writer.
pub const BOOT_GENERATION_FLOOR_JOURNAL_KIND: u8 = 12;

/// The read window for a floor record.
///
/// WHY 64 bytes: the IOBG floor record is a fixed 14 bytes, and the bare `u64`
/// the update.rs reference seam writes is 8. A window of 64 holds every record
/// this kind can legitimately carry with room, and a record past it is not a
/// floor record -- reported as unreadable rather than truncated.
const BOOT_FLOOR_READ_WINDOW: usize = 64;

/// Why the anchored floor could not be read into a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootFloorReadFailure {
    /// The journal holds a record on the floor's kind that is not a floor
    /// record: wrong magic, wrong version, wrong length, or trailing bytes.
    /// This is the kind-9 guard -- a different fact's bytes are refused, never
    /// misread as the floor.
    NotAFloorRecord,
    /// The journal reported a published-but-unreadable record on the floor's
    /// kind (a torn header or an unusable length). This is committed state that
    /// failed to read; it is NEVER folded into "no floor", which would reset
    /// the floor and reopen exactly the replay this exists to prevent.
    Corrupt,
    /// The device reported an I/O fault on the floor read.
    Io,
    /// No journal device is bound. Unreachable on a real boot -- the metadata
    /// load already read through the same device -- so this fails closed.
    Unavailable,
}

impl BootFloorReadFailure {
    /// A stable description for the console.
    pub fn describe(self) -> &'static str {
        match self {
            BootFloorReadFailure::NotAFloorRecord => {
                "the record on the floor's journal kind is not a boot-generation floor record"
            }
            BootFloorReadFailure::Corrupt => {
                "the anchored boot-generation floor record is present but could not be read"
            }
            BootFloorReadFailure::Io => "the device reported an I/O fault reading the floor",
            BootFloorReadFailure::Unavailable => {
                "no journal device is bound to read the floor (unreachable on a real boot)"
            }
        }
    }
}

/// The cross-boot generation-floor verdict for one verified signed record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootGenerationFloorCheck {
    /// The generation is accepted. `floor` is `None` when no floor is anchored
    /// yet (this generation becomes the floor) and `Some(f)` when the generation
    /// is at or above the anchored floor `f`.
    Accepted { floor: Option<u64> },
    /// The generation is below the anchored floor: a replay of metadata the
    /// device has already moved past. The boot refuses it.
    RefusedReplay { floor: u64 },
    /// The anchored floor could not be read or is not a floor record. Fail
    /// closed: the boot cannot verify this is not a replay, so it refuses
    /// rather than accepting on an unverifiable floor.
    FloorUnreadable(BootFloorReadFailure),
}

/// Why the floor ratchet could not commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootFloorRatchetFailure {
    /// The floor could not be read into the value to ratchet from.
    Read(BootFloorReadFailure),
    /// The floor could not be committed to the journal.
    Write,
}

impl BootFloorRatchetFailure {
    /// A stable description for the console.
    pub fn describe(self) -> &'static str {
        match self {
            BootFloorRatchetFailure::Read(f) => f.describe(),
            BootFloorRatchetFailure::Write => {
                "the advanced floor could not be committed to the journal"
            }
        }
    }
}

/// What the upward-only floor ratchet did after a generation was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootGenerationFloorRatchet {
    /// The floor advanced and the new floor was committed.
    Advanced { from: Option<u64>, to: u64 },
    /// The generation is at or below the anchored floor; nothing advanced and
    /// nothing was written (the floor only moves upward).
    Unchanged { floor: u64 },
    /// The floor could not be read or committed. The boot has already verified
    /// and bound this generation, so it continues, but the floor did not
    /// advance: a replayed older generation would be re-accepted until a later
    /// ratchet succeeds. Reported, never silent, and never a refusal -- a
    /// persistence hiccup must not brick a verified boot.
    Degraded(BootFloorRatchetFailure),
}

/// The cross-boot generation-floor verdict for a verified signed record, read
/// from the anchored journal floor on the boot device.
///
/// WHY this is separate from [`verify_signed_boot_metadata_bytes`]: that
/// function is a pure byte verifier with no journal, and it verifies the
/// signatures. Freshness is a separate, boot-path concern that needs the
/// durable floor. Keeping them apart means the pure verifier stays testable
/// over arbitrary bytes and the floor check stays testable over a mock journal.
pub fn check_boot_generation_floor(generation: u64) -> BootGenerationFloorCheck {
    let mut guard = crate::drivers::ATA_PRIMARY.lock();
    match guard.as_mut() {
        None => BootGenerationFloorCheck::FloorUnreadable(BootFloorReadFailure::Unavailable),
        Some(device) => check_boot_generation_floor_on(device, generation),
    }
}

/// The floor-check body over an explicit device.
///
/// WHY this exists beside the production entry point: the production entry
/// point is bound to `ATA_PRIMARY`, which a host test cannot provide. This runs
/// the SAME read-and-compare over a caller-supplied device, so the accept /
/// refuse / fail-closed decisions are exercised over a mock journal exactly as
/// production exercises them over the boot device.
pub(crate) fn check_boot_generation_floor_on(
    device: &mut impl BlockDevice,
    generation: u64,
) -> BootGenerationFloorCheck {
    let mut buf = [0u8; BOOT_FLOOR_READ_WINDOW];
    let stored = match crate::storage::persistent::load_latest_kind_with_device(
        device,
        &mut buf,
        BOOT_GENERATION_FLOOR_JOURNAL_KIND,
    ) {
        Ok(None) => Ok(None),
        Ok(Some((_, len))) => decode_boot_generation_floor(&buf[..len])
            .map(Some)
            .map_err(|_| BootFloorReadFailure::NotAFloorRecord),
        Err(crate::storage::persistent::PersistentError::Corrupt) => {
            Err(BootFloorReadFailure::Corrupt)
        }
        Err(crate::storage::persistent::PersistentError::Io) => Err(BootFloorReadFailure::Io),
        // A record past the read window is not a 14-byte floor record.
        Err(crate::storage::persistent::PersistentError::TooLarge) => {
            Err(BootFloorReadFailure::NotAFloorRecord)
        }
        // Unreachable on a real boot (the device is bound); fail closed.
        Err(_) => Err(BootFloorReadFailure::Unavailable),
    };
    match stored {
        Ok(floor) => floor_verdict(floor, generation),
        Err(failure) => BootGenerationFloorCheck::FloorUnreadable(failure),
    }
}

/// Applies the shared-core comparison to a stored floor and an incoming
/// generation.
fn floor_verdict(floor: Option<u64>, generation: u64) -> BootGenerationFloorCheck {
    match compare_boot_generation(floor, generation) {
        BootGenerationVerdict::AcceptInitial => BootGenerationFloorCheck::Accepted { floor: None },
        BootGenerationVerdict::Accept => BootGenerationFloorCheck::Accepted { floor },
        BootGenerationVerdict::RefuseReplay => BootGenerationFloorCheck::RefusedReplay {
            // `RefuseReplay` is only returned when a floor is stored, so this
            // is `Some`; the fallback keeps the match total without a panic in
            // the boot path.
            floor: floor.unwrap_or(0),
        },
    }
}

/// Ratchets the anchored floor upward after a generation was verified AND its
/// inventory digest bound, on the boot device. Writes only when the floor
/// advances.
pub fn ratchet_boot_generation_floor(generation: u64) -> BootGenerationFloorRatchet {
    let mut guard = crate::drivers::ATA_PRIMARY.lock();
    match guard.as_mut() {
        None => BootGenerationFloorRatchet::Degraded(BootFloorRatchetFailure::Read(
            BootFloorReadFailure::Unavailable,
        )),
        Some(device) => ratchet_boot_generation_floor_on(device, generation),
    }
}

/// The ratchet body over an explicit device.
///
/// WHY the floor is re-read here rather than reused from the check: the ratchet
/// runs after the bind, at a different point in the boot, and computing the
/// new floor from the journal's actual current state is what makes the ratchet
/// monotonic even if the check and ratchet ever strided a state change. The
/// floor is stable across a single-threaded boot, so the re-read agrees with
/// the check.
pub(crate) fn ratchet_boot_generation_floor_on(
    device: &mut impl BlockDevice,
    generation: u64,
) -> BootGenerationFloorRatchet {
    let mut buf = [0u8; BOOT_FLOOR_READ_WINDOW];
    let current = match crate::storage::persistent::load_latest_kind_with_device(
        device,
        &mut buf,
        BOOT_GENERATION_FLOOR_JOURNAL_KIND,
    ) {
        Ok(None) => Ok(None),
        Ok(Some((_, len))) => decode_boot_generation_floor(&buf[..len])
            .map(Some)
            .map_err(|_| BootFloorReadFailure::NotAFloorRecord),
        Err(crate::storage::persistent::PersistentError::Corrupt) => {
            Err(BootFloorReadFailure::Corrupt)
        }
        Err(crate::storage::persistent::PersistentError::Io) => Err(BootFloorReadFailure::Io),
        Err(_) => Err(BootFloorReadFailure::NotAFloorRecord),
    };
    let current = match current {
        Ok(floor) => floor,
        Err(failure) => {
            return BootGenerationFloorRatchet::Degraded(BootFloorRatchetFailure::Read(failure));
        }
    };

    let next = ratcheted_boot_generation(current, generation);
    if current == Some(next) {
        // The generation is at or below the anchored floor: nothing advanced.
        return BootGenerationFloorRatchet::Unchanged { floor: next };
    }

    let record = encode_boot_generation_floor(next);
    match crate::storage::persistent::commit_kind_with_device(
        device,
        &record,
        BOOT_GENERATION_FLOOR_JOURNAL_KIND,
    ) {
        Ok(_) => BootGenerationFloorRatchet::Advanced { from: current, to: next },
        Err(_) => BootGenerationFloorRatchet::Degraded(BootFloorRatchetFailure::Write),
    }
}

/// Why the signed inventory digest could not be bound to the armed inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootInventoryBindRefusal {
    /// The digest the signed record carries.
    pub signed_digest: [u8; SHA256_DIGEST_LENGTH],
    /// The digest the device's armed inventory recomputes to, when it has one.
    pub armed_digest: Option<[u8; SHA256_DIGEST_LENGTH]>,
    /// How many objects the armed inventory holds.
    pub objects: usize,
    /// The storage-layer refusal.
    pub refusal: StorageError,
}

/// Binds the signed record's inventory digest to the inventory the VFS armed.
///
/// WHY this runs after the VFS seed and not at the metadata read: the armed
/// inventory only exists once `kernel::fs::init()` has seeded the read-only
/// system objects. The signed digest is fed to [`provision_root_from_boot`]
/// as the attestation, and the armed inventory's entries are the manifest it
/// is checked against: the bind succeeds only when the device's own inventory
/// recomputes to the digest the owner signed. A device whose inventory
/// differs from the signed attestation is a device running software the owner
/// did not attest, and the boot path treats that as the refusal it is.
pub fn bind_signed_inventory_digest(record: &BootMetadata) -> Result<usize, BootInventoryBindRefusal> {
    let entries = provisioned_inventory();
    if entries.is_empty() {
        // An empty inventory attests nothing: there is no manifest for the
        // signed digest to describe.
        return Err(BootInventoryBindRefusal {
            signed_digest: record.inventory_digest,
            armed_digest: provisioned_root(),
            objects: 0,
            refusal: StorageError::UnauthenticatedRoot,
        });
    }
    let refs: Vec<(&str, [u8; SHA256_DIGEST_LENGTH])> =
        entries.iter().map(|(path, digest)| (path.as_str(), *digest)).collect();
    let attestation = BootAttestation {
        inventory_manifest_digest: record.inventory_digest,
    };
    match provision_root_from_boot(&attestation, &record.inventory_digest, &refs) {
        Ok(()) => Ok(entries.len()),
        Err(refusal) => Err(BootInventoryBindRefusal {
            signed_digest: record.inventory_digest,
            armed_digest: provisioned_root(),
            objects: entries.len(),
            refusal,
        }),
    }
}

/// Renders a digest as lower-case hex for the console.
pub fn digest_hex(digest: &[u8; SHA256_DIGEST_LENGTH]) -> alloc::string::String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; SHA256_DIGEST_LENGTH * 2];
    for (index, byte) in digest.iter().enumerate() {
        out[index * 2] = HEX[(byte >> 4) as usize];
        out[index * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }
    // The buffer is filled entirely from the hex table, so it is always
    // valid UTF-8; the fallback exists only for the type system.
    alloc::string::String::from_utf8(out.to_vec())
        .unwrap_or_else(|_| alloc::string::String::from("<hex>"))
}

/// A protected object offered for boot-time activation.
#[derive(Debug, Clone, Copy)]
pub struct ProtectedObject<'a> {
    /// The object's canonical VFS path.
    pub path: &'a str,
    /// The digest the armed manifest attests for this path, if it attests one.
    pub attested_digest: Option<&'a [u8; SHA256_DIGEST_LENGTH]>,
    /// The digest the object's bytes hash to right now, if they could be read.
    pub content_digest: Option<&'a [u8; SHA256_DIGEST_LENGTH]>,
}

/// Why a boot-time activation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityRefusal {
    /// No trust data: the inventory is empty, or an object has no attested digest.
    MissingTrustData,
    /// The manifest is not a list of canonical, unique paths with digests.
    MalformedManifest,
    /// A protected object's bytes do not hash to the digest the manifest attests.
    TamperedProtectedContent,
    /// The object could not be read back, so it could not be authenticated.
    UnreadableProtectedObject,
}

/// What the boot did with the protected system objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootActivation {
    /// The profile the activation ran under.
    pub policy: BootPolicy,
    /// Whether the protected objects are authenticated and may be served.
    pub activated: bool,
    /// Whether this boot may be reported as verified.
    pub verified: bool,
    /// How many protected objects were authenticated.
    pub protected_objects: usize,
    /// The refusal, when there was one.
    pub refusal: Option<IntegrityRefusal>,
}

/// Authenticates the protected system objects and applies the profile's rule.
///
/// WHY the profile decides the shape of the answer and not only its label:
/// under `Verified` a refusal is an `Err`, and the boot path has no way to
/// turn that into a running device -- that is the point of the profile. Under
/// `UnverifiedDevelopment` the same refusal is an `Ok` with `verified = false`
/// and the reason attached, because the device is expected to come up and to
/// say exactly what it did not check.
pub fn activate_protected_objects(
    policy: BootPolicy,
    objects: &[ProtectedObject<'_>],
) -> Result<BootActivation, IntegrityRefusal> {
    match authenticate_protected_objects(objects) {
        Ok(count) => Ok(BootActivation {
            policy,
            activated: true,
            verified: policy.is_verified_profile(),
            protected_objects: count,
            refusal: None,
        }),
        Err(refusal) if policy.refuses_activation_on_failure() => Err(refusal),
        Err(refusal) => Ok(BootActivation {
            policy,
            activated: false,
            verified: false,
            protected_objects: 0,
            refusal: Some(refusal),
        }),
    }
}

/// Authenticates the protected objects against the manifest that attests them.
///
/// WHY the checks are in one place: the profile decides what a failure means,
/// and it can only do that if both profiles run exactly the same checks.
fn authenticate_protected_objects(objects: &[ProtectedObject<'_>]) -> Result<usize, IntegrityRefusal> {
    if objects.is_empty() {
        // No inventory means no trust data at all: there is nothing to
        // authenticate against, and a chain with no anchor is not a chain.
        return Err(IntegrityRefusal::MissingTrustData);
    }
    let mut seen: Vec<&str> = Vec::with_capacity(objects.len());
    for object in objects {
        if object.path.is_empty() || !object.path.starts_with('/') || object.path.contains('\\') {
            return Err(IntegrityRefusal::MalformedManifest);
        }
        if seen.iter().any(|seen_path| *seen_path == object.path) {
            return Err(IntegrityRefusal::MalformedManifest);
        }
        seen.push(object.path);
        let Some(attested) = object.attested_digest else {
            return Err(IntegrityRefusal::MissingTrustData);
        };
        let Some(content) = object.content_digest else {
            return Err(IntegrityRefusal::UnreadableProtectedObject);
        };
        if attested != content {
            return Err(IntegrityRefusal::TamperedProtectedContent);
        }
    }
    Ok(objects.len())
}

/// The provisioned system-inventory digest, or `None` until the boot path
/// installs it from authorized boot metadata. Protected reads fail closed while
/// it is `None`; the platform reports integrity as NOT IMPLEMENTED rather than
/// fabricating an anchor.
///
/// WHY the name says "inventory": the value is the digest of the RUNTIME
/// read-only system inventory (the VFS's `ReadOnlySystem` objects). It is not
/// the build-time embedded-image manifest digest, which covers different data
/// with a different encoding, and the two are never compared.
static PROVISIONED_INVENTORY_DIGEST: Mutex<Option<[u8; SHA256_DIGEST_LENGTH]>> = Mutex::new(None);

/// The authenticated metadata manifest installed with the inventory digest:
/// the set of `(name, sha256)` pairs the digest commits to. A `ReadOnlySystem`
/// inode is trusted only when its own digest appears here under the
/// provisioned digest, so an attacker who can write the inode tree cannot
/// substitute a digest the inventory never attested.
static PROVISIONED_INVENTORY_MANIFEST: Mutex<Option<Vec<(alloc::string::String, [u8; SHA256_DIGEST_LENGTH])>>> =
    Mutex::new(None);

/// Serializes every test case that touches the provisioned-root state.
///
/// WHY this exists: the digest and its manifest are one process-global slot,
/// and a case that arms, resets or verifies against it cannot run at the same
/// instant as a case doing the same to a different value -- the second writer
/// wins the slot and the first reader fails closed on a root it never saw.
/// Measured under `--test-threads=8`:
/// `same_basename_in_different_dirs_is_not_aliased` lost its root to a
/// concurrent reset between its own provision and its own verify, and died on
/// `UnauthenticatedRoot`. The lock follows the `NET_TEST_LOCK` pattern from
/// `net::`: cases that share a process-global take part in one lock, and every
/// other case still runs in parallel. A case that arms, resets or verifies the
/// root, or that reads a `ReadOnlySystem` inode through the gated VFS read
/// path, takes this guard for its whole body. Every arming case resets at the
/// end and every case resets at the start, so the root is `None` at each test
/// boundary and each case begins from a state it does not have to guess.
#[cfg(test)]
pub(crate) static PROTECTED_ROOT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Boot metadata that authorizes a system-image root. A root is trustworthy only
/// when it is the digest of a manifest the firmware/build measured, not the first
/// nonzero value a caller passes.
///
/// WHY the field says "inventory": it carries the digest of the RUNTIME
/// read-only system inventory, not the build-time embedded-image manifest
/// digest. Those are different values over different data (see
/// [`system_inventory_manifest_digest`] and `kernel/build.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootAttestation {
    pub inventory_manifest_digest: [u8; SHA256_DIGEST_LENGTH],
}

/// Computes the digest OF the runtime read-only system inventory.
///
/// WHY this encoding and not the build script's: the build-time
/// `EMBEDDED_IMAGE_MANIFEST_SHA256` hashes `name || digest` over the embedded
/// Ring-3 image names, while this hashes `u64 name_len || name || digest` over
/// the canonical VFS paths of the read-only system objects. The length prefix
/// makes an unambiguous encoding, and because the covered data and the
/// encoding both differ, the two digests are different values and are never
/// compared with each other.
fn system_inventory_manifest_digest(entries: &[(&str, [u8; SHA256_DIGEST_LENGTH])]) -> [u8; SHA256_DIGEST_LENGTH] {
    let mut buf = Vec::new();
    for (name, digest) in entries {
        buf.extend_from_slice(&(name.len() as u64).to_le_bytes());
        buf.extend_from_slice(name.as_bytes());
        buf.extend_from_slice(digest);
    }
    Sha256::digest(&buf)
}

/// Installs the trusted system-image root and its authenticated metadata manifest
/// from authorized boot metadata. The root is accepted only when it equals the
/// boot-attested inventory digest AND the supplied entries recompute to that
/// digest; a caller cannot install an arbitrary nonzero root. Duplicate canonical
/// paths are refused so one entry can never shadow another.
pub fn provision_root_from_boot(
    attestation: &BootAttestation,
    root: &[u8; SHA256_DIGEST_LENGTH],
    entries: &[(&str, [u8; SHA256_DIGEST_LENGTH])],
) -> Result<(), StorageError> {
    if root == &[0u8; SHA256_DIGEST_LENGTH] {
        return Err(StorageError::UnauthenticatedRoot);
    }
    if root != &attestation.inventory_manifest_digest {
        return Err(StorageError::UnauthenticatedRoot);
    }
    if &system_inventory_manifest_digest(entries) != root {
        return Err(StorageError::UnauthenticatedRoot);
    }
    // Reject duplicate canonical paths and empty/invalid names: an ambiguous
    // manifest could authorize one object's digest for another.
    let mut seen: Vec<&str> = Vec::with_capacity(entries.len());
    for (name, _) in entries {
        if name.is_empty() || name.contains('\\') || !name.starts_with('/') {
            return Err(StorageError::UnauthenticatedRoot);
        }
        if seen.iter().any(|n| *n == *name) {
            return Err(StorageError::UnauthenticatedRoot);
        }
        seen.push(name);
    }
    let owned: Vec<(alloc::string::String, [u8; SHA256_DIGEST_LENGTH])> =
        entries.iter().map(|(n, d)| (alloc::string::String::from(*n), *d)).collect();
    let mut slot = PROVISIONED_INVENTORY_DIGEST.lock();
    match *slot {
        None => {
            *slot = Some(*root);
            *PROVISIONED_INVENTORY_MANIFEST.lock() = Some(owned);
            Ok(())
        }
        Some(existing) if &existing == root => Ok(()),
        Some(_) => Err(StorageError::UnauthenticatedRoot),
    }
}

/// The digest OF the runtime read-only system inventory, or `None`.
///
/// WHY this is not the build-time embedded-image manifest digest: that digest
/// covers the embedded Ring-3 image names and their file digests, while this
/// one covers the canonical VFS paths of the read-only system objects with a
/// length-prefixed encoding. Different data, different encoding, different
/// value -- and nothing in the kernel compares the two.
pub fn provisioned_root() -> Option<[u8; SHA256_DIGEST_LENGTH]> {
    *PROVISIONED_INVENTORY_DIGEST.lock()
}

/// The armed inventory: the `(path, digest)` pairs the inventory digest commits to.
///
/// WHY a copy and not a borrow: the manifest lives behind a lock, and a caller
/// that held it while reading the objects it names would hold the storage lock
/// across filesystem I/O. The boot path takes a copy and drops the lock.
pub fn provisioned_inventory() -> Vec<(alloc::string::String, [u8; SHA256_DIGEST_LENGTH])> {
    PROVISIONED_INVENTORY_MANIFEST
        .lock()
        .as_ref()
        .map(|entries| entries.clone())
        .unwrap_or_default()
}

/// Provisions the protected-storage trust anchor from the kernel's own
/// authenticated `ReadOnlySystem` inventory at boot.
///
/// WHY this is an authorized source and not first-writer enrollment: the entries
/// are the VFS's read-only system inodes, which the kernel itself built from its
/// own embedded constants (the embedded ELFs are already verified against the
/// build-time `EXPECTED_IMAGE_DIGESTS` at boot). The anchor is recomputed
/// deterministically from that inventory each boot, so an attacker who can only
/// write the data partition cannot change it; the trust anchor is the kernel
/// image (software-trusted, NOT hardware secure boot).
///
/// WHY the anchor is NOT the build-time image manifest digest: that digest
/// covers the embedded Ring-3 images with the build script's own encoding
/// (`name || digest`), while this one covers the VFS's read-only objects with a
/// length-prefixed encoding (`path_len || path || digest`). They are different
/// values over different data, they are named apart, and no code compares them.
/// An empty inventory leaves the chain inert (NOT IMPLEMENTED).
pub fn provision_from_inventory(entries: &[(&str, [u8; SHA256_DIGEST_LENGTH])]) -> Result<(), StorageError> {
    if entries.is_empty() {
        return Err(StorageError::UnauthenticatedRoot);
    }
    let root = system_inventory_manifest_digest(entries);
    let attestation = BootAttestation { inventory_manifest_digest: root };
    provision_root_from_boot(&attestation, &root, entries)
}

/// Re-verifies protected metadata: the inventory must be provisioned and the
/// object's **full canonical path** and `recorded_digest` must be attested by
/// the armed manifest. Basename matching is never used for authorization, so
/// two files with the same basename in different directories are distinct
/// objects.
pub fn verify_protected_metadata(
    path: &str,
    recorded_digest: &[u8; SHA256_DIGEST_LENGTH],
) -> Result<(), StorageError> {
    provisioned_root().ok_or(StorageError::UnauthenticatedRoot)?;
    let manifest = PROVISIONED_INVENTORY_MANIFEST.lock();
    let attested = manifest
        .as_ref()
        .map(|entries| entries.iter().any(|(n, d)| n.as_str() == path && d == recorded_digest))
        .unwrap_or(false);
    if attested { Ok(()) } else { Err(StorageError::IntegrityViolation) }
}

/// Counts the protected objects the boot refused to serve.
static PROTECTED_READ_REFUSALS: AtomicUsize = AtomicUsize::new(0);

/// Whether the first protected-read refusal has already been reported.
static PROTECTED_READ_REFUSAL_REPORTED: AtomicU8 = AtomicU8::new(0);

/// Reports a refused protected read.
///
/// WHY only the first refusal is printed: the console is a shared, lossy
/// channel, and an object that fails every time it is read would otherwise
/// turn one tampered file into a console flood. The counter keeps the rest,
/// so the number of refusals is still visible to whoever asks.
fn report_protected_read_refusal(path: &str, reason: StorageError) {
    PROTECTED_READ_REFUSALS.fetch_add(1, Ordering::Relaxed);
    if PROTECTED_READ_REFUSAL_REPORTED.swap(1, Ordering::AcqRel) == 0 {
        crate::serial_println!(
            "[STORAGE] PROTECTED OBJECT REFUSED under profile '{}': path={} reason={:?} (further refusals are counted, not printed).",
            boot_policy().token(),
            path,
            reason
        );
    }
}

/// How many protected objects the boot refused to serve.
pub fn protected_read_refusal_count() -> usize {
    PROTECTED_READ_REFUSALS.load(Ordering::Relaxed)
}

/// Re-verifies a protected read against the provisioned inventory digest and
/// its authenticated metadata manifest. Fails closed with `UnauthenticatedRoot`
/// when no inventory is provisioned, `IntegrityViolation` when the inode's
/// digest is not attested by the manifest, and `IntegrityViolation` when the
/// data does not match the recorded digest. Every refusal is reported, so a
/// tampered protected object cannot be served silently.
pub fn verify_protected_read(
    path: &str,
    recorded_digest: &[u8; SHA256_DIGEST_LENGTH],
    data: &[u8],
) -> Result<(), StorageError> {
    if let Err(reason) = verify_protected_metadata(path, recorded_digest) {
        report_protected_read_refusal(path, reason);
        return Err(reason);
    }
    if let Err(reason) = MerkleVerifier::verify_block(data, recorded_digest) {
        report_protected_read_refusal(path, reason);
        return Err(reason);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn reset_root_for_test() {
    *PROVISIONED_INVENTORY_DIGEST.lock() = None;
    *PROVISIONED_INVENTORY_MANIFEST.lock() = None;
    PROTECTED_READ_REFUSALS.store(0, Ordering::Relaxed);
    PROTECTED_READ_REFUSAL_REPORTED.store(0, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drivers::SECTOR_SIZE;
    use crate::storage::block::BlockDeviceError;

    #[test]
    fn protected_read_requires_authenticated_metadata() {
        let _root_guard = PROTECTED_ROOT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_root_for_test();
        let data = b"protected system image block";
        let digest = Sha256::digest(data);
        let entries = [("/system/bin/init", digest)];
        let root = system_inventory_manifest_digest(&entries);
        let att = BootAttestation { inventory_manifest_digest: root };

        // No root: protected read fails closed (inert NOT IMPLEMENTED).
        assert_eq!(verify_protected_read("/system/bin/init", &digest, data), Err(StorageError::UnauthenticatedRoot));

        // A root that is not the boot-attested manifest digest is refused.
        let bogus = Sha256::digest(b"attacker-chosen root");
        assert_eq!(provision_root_from_boot(&att, &bogus, &entries), Err(StorageError::UnauthenticatedRoot));
        // Entries that do not recompute to the attested root are refused.
        let other = [("/system/bin/init", Sha256::digest(b"other"))];
        assert_eq!(provision_root_from_boot(&att, &root, &other), Err(StorageError::UnauthenticatedRoot));

        // Authorized provisioning arms the chain.
        assert_eq!(provision_root_from_boot(&att, &root, &entries), Ok(()));
        assert_eq!(verify_protected_read("/system/bin/init", &digest, data), Ok(()));
        // A path the manifest does not attest fails closed (full-path binding).
        assert_eq!(verify_protected_read("/system/etc/policy.json", &digest, data), Err(StorageError::IntegrityViolation));
        // A digest the manifest does not attest fails closed.
        let rogue = Sha256::digest(b"rogue");
        assert_eq!(verify_protected_read("/system/bin/init", &rogue, b"rogue"), Err(StorageError::IntegrityViolation));
        // Tampered data under an attested digest fails closed.
        assert_eq!(verify_protected_read("/system/bin/init", &digest, b"protected system image blocK"), Err(StorageError::IntegrityViolation));

        reset_root_for_test();
        assert!(provisioned_root().is_none());
    }

    #[test]
    fn same_basename_in_different_dirs_is_not_aliased() {
        let _root_guard = PROTECTED_ROOT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_root_for_test();
        let a = b"init-A";
        let b = b"init-B";
        let da = Sha256::digest(a);
        let db = Sha256::digest(b);
        // Two objects named "init" in different directories, both attested.
        let entries = [("/system/bin/init", da), ("/other/init", db)];
        let root = system_inventory_manifest_digest(&entries);
        let att = BootAttestation { inventory_manifest_digest: root };
        assert_eq!(provision_root_from_boot(&att, &root, &entries), Ok(()));
        // Each full path authorizes only its own digest.
        assert_eq!(verify_protected_read("/system/bin/init", &da, a), Ok(()));
        assert_eq!(verify_protected_read("/other/init", &db, b), Ok(()));
        assert_eq!(verify_protected_read("/system/bin/init", &db, b), Err(StorageError::IntegrityViolation));
        // A duplicate canonical path is refused.
        reset_root_for_test();
        let dup = [("/system/bin/init", da), ("/system/bin/init", db)];
        let root2 = system_inventory_manifest_digest(&dup);
        let att2 = BootAttestation { inventory_manifest_digest: root2 };
        assert_eq!(provision_root_from_boot(&att2, &root2, &dup), Err(StorageError::UnauthenticatedRoot));
        reset_root_for_test();
    }

    // -----------------------------------------------------------------------
    // Boot integrity profile: the negative cases.
    //
    // WHY these are unit tests and not a QEMU run: the profile's whole job is
    // to decide what a failed authentication means, and that decision is made
    // in this module. A guest run would show the consequence, but only these
    // cases can show that EVERY failure is refused, and that the development
    // profile reports the same failure instead of swallowing it.
    // -----------------------------------------------------------------------

    #[test]
    fn the_verified_profile_refuses_a_malformed_manifest() {
        let _root_guard = PROTECTED_ROOT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_root_for_test();
        let digest = Sha256::digest(b"protected system image block");
        // A path that is not canonical: the manifest would authorize an object
        // the VFS cannot name.
        let not_canonical = ProtectedObject {
            path: "system/bin/init",
            attested_digest: Some(&digest),
            content_digest: Some(&digest),
        };
        assert_eq!(
            activate_protected_objects(BootPolicy::Verified, &[not_canonical]),
            Err(IntegrityRefusal::MalformedManifest)
        );

        // The same path twice: one entry could shadow the other.
        let first = ProtectedObject {
            path: "/system/bin/init",
            attested_digest: Some(&digest),
            content_digest: Some(&digest),
        };
        let second = ProtectedObject {
            path: "/system/bin/init",
            attested_digest: Some(&digest),
            content_digest: Some(&digest),
        };
        assert_eq!(
            activate_protected_objects(BootPolicy::Verified, &[first, second]),
            Err(IntegrityRefusal::MalformedManifest)
        );
    }

    #[test]
    fn the_verified_profile_refuses_a_tampered_protected_object() {
        let _root_guard = PROTECTED_ROOT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_root_for_test();
        let attested = Sha256::digest(b"protected system image block");
        let tampered = Sha256::digest(b"protected system image blocK");
        let object = ProtectedObject {
            path: "/system/bin/init",
            attested_digest: Some(&attested),
            content_digest: Some(&tampered),
        };
        assert_eq!(
            activate_protected_objects(BootPolicy::Verified, &[object]),
            Err(IntegrityRefusal::TamperedProtectedContent)
        );
    }

    #[test]
    fn the_verified_profile_refuses_missing_trust_data() {
        let _root_guard = PROTECTED_ROOT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_root_for_test();
        // No inventory at all: there is nothing to authenticate against.
        assert_eq!(
            activate_protected_objects(BootPolicy::Verified, &[]),
            Err(IntegrityRefusal::MissingTrustData)
        );

        let digest = Sha256::digest(b"protected system image block");
        // An object the manifest does not attest: its bytes have no anchor.
        let unattested = ProtectedObject {
            path: "/system/bin/init",
            attested_digest: None,
            content_digest: Some(&digest),
        };
        assert_eq!(
            activate_protected_objects(BootPolicy::Verified, &[unattested]),
            Err(IntegrityRefusal::MissingTrustData)
        );

        // An object that could not be read back could not be authenticated.
        let unreadable = ProtectedObject {
            path: "/system/bin/init",
            attested_digest: Some(&digest),
            content_digest: None,
        };
        assert_eq!(
            activate_protected_objects(BootPolicy::Verified, &[unreadable]),
            Err(IntegrityRefusal::UnreadableProtectedObject)
        );
    }

    #[test]
    fn the_unverified_development_profile_boots_and_reports_the_same_failure() {
        let _root_guard = PROTECTED_ROOT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_root_for_test();
        // WHY this runs the same input as the refusal cases: the development
        // profile must not authenticate anything the verified profile would
        // have refused. It comes up, it says what failed, and it never says
        // "verified".
        let attested = Sha256::digest(b"protected system image block");
        let tampered = Sha256::digest(b"protected system image blocK");
        let object = ProtectedObject {
            path: "/system/bin/init",
            attested_digest: Some(&attested),
            content_digest: Some(&tampered),
        };

        let activation = activate_protected_objects(BootPolicy::UnverifiedDevelopment, &[object])
            .expect("the development profile comes up instead of refusing");
        assert!(!activation.activated, "a refused object is not activated");
        assert!(!activation.verified, "a development boot is never verified");
        assert_eq!(activation.refusal, Some(IntegrityRefusal::TamperedProtectedContent));
        assert_eq!(activation.policy, BootPolicy::UnverifiedDevelopment);

        // The same failure under the verified profile is an error, not a
        // record: the boot path has no way to turn it into a running device.
        assert_eq!(
            activate_protected_objects(BootPolicy::Verified, &[object]),
            Err(IntegrityRefusal::TamperedProtectedContent)
        );

        // A development boot that authenticates everything is still not
        // verified, because the profile is what the boot promised.
        let clean = ProtectedObject {
            path: "/system/bin/init",
            attested_digest: Some(&attested),
            content_digest: Some(&attested),
        };
        let activation = activate_protected_objects(BootPolicy::UnverifiedDevelopment, &[clean])
            .expect("a development boot with a clean inventory comes up");
        assert!(activation.activated);
        assert!(!activation.verified, "a development boot must never be reported as verified");
        assert_eq!(activation.protected_objects, 1);
    }

    #[test]
    fn a_verified_build_cannot_be_talked_out_of_the_verified_profile() {
        // No request: the build default stands.
        let selection = select_boot_policy(BootPolicy::Verified, None);
        assert_eq!(selection.policy, BootPolicy::Verified);
        assert!(!selection.refused_downgrade);

        // A verified build asked to run unverified refuses and says so.
        let refused = select_boot_policy(BootPolicy::Verified, Some(BootPolicy::UnverifiedDevelopment));
        assert_eq!(refused.policy, BootPolicy::Verified);
        assert!(refused.refused_downgrade);
        assert_eq!(refused.requested, Some(BootPolicy::UnverifiedDevelopment));

        // A development build may be asked for the stricter profile.
        let upgraded = select_boot_policy(BootPolicy::UnverifiedDevelopment, Some(BootPolicy::Verified));
        assert_eq!(upgraded.policy, BootPolicy::Verified);
        assert!(!upgraded.refused_downgrade);

        // A development build asked for the development profile stays there.
        let same = select_boot_policy(
            BootPolicy::UnverifiedDevelopment,
            Some(BootPolicy::UnverifiedDevelopment),
        );
        assert_eq!(same.policy, BootPolicy::UnverifiedDevelopment);
        assert!(!same.refused_downgrade);
    }

    #[test]
    fn a_boot_policy_token_is_accepted_only_when_it_names_a_profile() {
        assert_eq!(BootPolicy::parse(b"verified"), Some(BootPolicy::Verified));
        assert_eq!(BootPolicy::parse(b"  VERIFIED \n"), Some(BootPolicy::Verified));
        assert_eq!(
            BootPolicy::parse(b"unverified-development"),
            Some(BootPolicy::UnverifiedDevelopment)
        );
        assert_eq!(BootPolicy::parse(b"unverified"), None);
        assert_eq!(BootPolicy::parse(b""), None);
        assert_eq!(BootPolicy::parse(&[0xff, 0xfe]), None);
    }

    #[test]
    fn the_build_default_names_one_of_the_two_profiles() {
        // WHY this is asserted here and not only in the build script: the
        // kernel reads the token the build script wrote, and an image whose
        // token names nothing would resolve to a profile nobody chose.
        assert!(
            BUILD_DEFAULT_BOOT_POLICY_TOKEN == BOOT_POLICY_VERIFIED_TOKEN
                || BUILD_DEFAULT_BOOT_POLICY_TOKEN == BOOT_POLICY_UNVERIFIED_DEVELOPMENT_TOKEN,
            "the build-time profile token must name a profile"
        );
        assert_eq!(build_default_boot_policy().token(), BUILD_DEFAULT_BOOT_POLICY_TOKEN);
    }

    #[test]
    fn the_runtime_inventory_digest_is_not_the_build_time_image_manifest_digest() {
        // WHY this test exists: the kernel once carried a build-time manifest
        // digest and a runtime manifest digest under similar names, and a
        // reader could take the two for the same value. They cover different
        // data with different encodings, so they are different values, and
        // nothing may compare them.
        let entries = [("/system/bin/init", Sha256::digest(b"init-bytes"))];
        let runtime = system_inventory_manifest_digest(&entries);

        // The build script's own encoding over the very same pair: the name
        // bytes, then the 32 raw digest bytes, with no length prefix.
        let mut build_hasher = Sha256::new();
        for (name, digest) in entries {
            build_hasher.update(name.as_bytes());
            build_hasher.update(&digest);
        }
        let build_time: [u8; 32] = build_hasher.finalize();
        assert_ne!(
            runtime, build_time,
            "the runtime inventory digest and the build-time image manifest digest must not be one value"
        );

        // The runtime digest is over the inventory entries, in order.
        let reordered = [
            ("/system/bin/other", Sha256::digest(b"other")),
            ("/system/bin/init", Sha256::digest(b"init-bytes")),
        ];
        assert_ne!(runtime, system_inventory_manifest_digest(&reordered));
    }

    #[test]
    fn a_refused_protected_read_is_counted_and_reported() {
        let _root_guard = PROTECTED_ROOT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_root_for_test();
        let data = b"protected system image block";
        let digest = Sha256::digest(data);
        let entries = [("/system/bin/init", digest)];
        let root = system_inventory_manifest_digest(&entries);
        let att = BootAttestation { inventory_manifest_digest: root };
        assert_eq!(provision_root_from_boot(&att, &root, &entries), Ok(()));
        assert_eq!(protected_read_refusal_count(), 0);

        // Tampered bytes under an attested digest: the read is refused and the
        // refusal is visible, not silent.
        assert_eq!(
            verify_protected_read("/system/bin/init", &digest, b"protected system image blocK"),
            Err(StorageError::IntegrityViolation)
        );
        assert_eq!(protected_read_refusal_count(), 1);
        reset_root_for_test();
        assert_eq!(protected_read_refusal_count(), 0);
    }
    // -----------------------------------------------------------------------
    // Signed boot-integrity metadata: the x86 boot integration.
    //
    // WHY these tests run on the host with real signatures: the metadata pair
    // is the owner's attestation, and the whole value of the feature is that
    // a wrong, tampered, cross-domain or revoked attestation is refused while
    // the real one verifies. A mock verifier would prove nothing; these cases
    // build hybrid Ed25519 + ML-DSA-65 envelopes with the repository's own
    // signing primitives (the same ones the envelope seam's tests use) and
    // run the production verification path over them.
    //
    // WHY the update trust domain: boot-image metadata routes through
    // `ArtifactClass::BootImage`, which resolves keys only in the update
    // trust store. The package-domain cases below prove the domains do not
    // cross in the direction that matters: a package publisher is never an
    // authority for boot metadata.
    // -----------------------------------------------------------------------

    use alloc::string::String;
    use alloc::vec;

    use ed25519_dalek::{Signer, SigningKey};
    use interos_pqc::{
        mldsa::{ml_dsa_65_keygen, ml_dsa_65_sign_deterministic, SecretKey},
        ProtectionLevel, SignatureAlgorithm, SignatureEntry, DIGEST_LEN, KEY_ID_LEN,
        ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SECRET_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
    };

    use crate::crypto::ed25519::{PUBLIC_KEY_LEN, SIGNATURE_LEN};
    use crate::crypto::signature_envelope::key_id_for_ed25519_key;
    use crate::package::revocation::{pq_key_id, RevocationReason, REVOCATION_REGISTRY};
    use crate::storage::filesystem::{
        init_block_filesystem_with_device, store_data_file_with_device,
    };

    /// Decodes a hex literal produced by the host tooling.
    fn bm_hex(text: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(text.len() / 2);
        let bytes = text.as_bytes();
        assert!(bytes.len() % 2 == 0, "the hex literal has a half byte");
        for pair in bytes.chunks_exact(2) {
            let hi = (pair[0] as char).to_digit(16).expect("hex digit");
            let lo = (pair[1] as char).to_digit(16).expect("hex digit");
            out.push(((hi << 4) | lo) as u8);
        }
        out
    }

    /// An Ed25519 signing key derived deterministically from one seed byte.
    fn bm_test_signing_key(seed_byte: u8) -> (SigningKey, [u8; PUBLIC_KEY_LEN], [u8; KEY_ID_LEN]) {
        let signing_key = SigningKey::from_bytes(&[seed_byte; 32]);
        let pubkey = signing_key.verifying_key().to_bytes();
        let key_id = key_id_for_ed25519_key(&pubkey);
        (signing_key, pubkey, key_id)
    }

    /// An ML-DSA-65 key pair and the identifier the envelope names it by.
    fn bm_test_pq_key(seed_byte: u8) -> (SecretKey<ML_DSA_65_SECRET_KEY_LEN>, [u8; KEY_ID_LEN]) {
        let (public_key, secret_key) =
            ml_dsa_65_keygen(&[seed_byte; 32]).expect("ML-DSA-65 key generation succeeds");
        let key_id = pq_key_id(public_key.as_slice());
        (secret_key, key_id)
    }

    /// The ML-DSA-65 public key of a deterministic seed.
    fn bm_pq_public(seed_byte: u8) -> Vec<u8> {
        let (public_key, _) =
            ml_dsa_65_keygen(&[seed_byte; 32]).expect("ML-DSA-65 key generation succeeds");
        public_key.as_slice().to_vec()
    }

    /// A canonical boot-integrity record over the given inventory digest.
    fn bm_record(token: BootMetadataPolicyToken, generation: u64, inventory_digest: [u8; 32]) -> Vec<u8> {
        BootMetadata {
            inventory_digest,
            policy_token: token,
            generation,
        }
        .canonical_bytes()
    }

    /// Builds a hybrid envelope whose two signatures cover the final envelope.
    ///
    /// Mirrors the envelope seam's own test helper: the signature lengths are
    /// fixed first, the message is computed, and the signatures are filled in
    /// once the message is final.
    fn bm_hybrid_envelope(
        digest: [u8; DIGEST_LEN],
        ed25519: &SigningKey,
        ed25519_key_id: [u8; KEY_ID_LEN],
        pq: &SecretKey<ML_DSA_65_SECRET_KEY_LEN>,
        pq_key_id: [u8; KEY_ID_LEN],
    ) -> SignatureEnvelope {
        let mut envelope = SignatureEnvelope {
            payload_digest: digest,
            entries: vec![
                SignatureEntry {
                    algorithm: SignatureAlgorithm::Ed25519,
                    key_id: ed25519_key_id,
                    signature: vec![0u8; SIGNATURE_LEN],
                },
                SignatureEntry {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    key_id: pq_key_id,
                    signature: vec![0u8; ML_DSA_65_SIGNATURE_LEN],
                },
            ],
        };
        let message = envelope
            .signed_message()
            .expect("the envelope signs over a message it can compute");
        envelope.entries[0].signature = ed25519.sign(&message).to_bytes().to_vec();
        let pq_signature = ml_dsa_65_sign_deterministic(pq, &message, &[])
            .expect("ML-DSA-65 signing succeeds");
        envelope.entries[1].signature = pq_signature.as_slice().to_vec();
        envelope
    }

    /// Builds a classical-only envelope: the downgrade the device policy
    /// refuses.
    fn bm_classical_envelope(
        digest: [u8; DIGEST_LEN],
        ed25519: &SigningKey,
        ed25519_key_id: [u8; KEY_ID_LEN],
    ) -> SignatureEnvelope {
        let mut envelope = SignatureEnvelope {
            payload_digest: digest,
            entries: vec![SignatureEntry {
                algorithm: SignatureAlgorithm::Ed25519,
                key_id: ed25519_key_id,
                signature: vec![0u8; SIGNATURE_LEN],
            }],
        };
        let message = envelope
            .signed_message()
            .expect("the envelope signs over a message it can compute");
        envelope.entries[0].signature = ed25519.sign(&message).to_bytes().to_vec();
        envelope
    }

    /// Installs an update-domain classical key and post-quantum root, in RAM
    /// only (the test path the envelope seam's own tests use).
    fn bm_install_update_roots(ed_pub: &[u8; PUBLIC_KEY_LEN], pq_public: &[u8], publisher: &str) {
        let mut registry = REVOCATION_REGISTRY.lock();
        registry.trusted_update_keys.insert(*ed_pub, String::from(publisher));
        registry
            .grant_pq_trust_root(true, SignatureAlgorithm::MlDsa65, pq_public, publisher)
            .expect("the post-quantum trust store has room");
    }

    /// Removes what [`bm_install_update_roots`] installed.
    fn bm_remove_update_roots(ed_pub: &[u8; PUBLIC_KEY_LEN], pq_key_id: [u8; KEY_ID_LEN]) {
        let mut registry = REVOCATION_REGISTRY.lock();
        registry.trusted_update_keys.remove(ed_pub);
        registry.trusted_update_pq_keys.remove(&pq_key_id);
    }

    /// A byte-vector block device for the file-layer cases, the same shape
    /// the filesystem facade's tests use.
    struct BootMetaMockDevice {
        sectors: Vec<u8>,
        total: u32,
    }

    impl BootMetaMockDevice {
        fn blank(total: u32) -> Self {
            Self {
                sectors: vec![0u8; total as usize * SECTOR_SIZE],
                total,
            }
        }
    }

    impl BlockDevice for BootMetaMockDevice {
        fn read_sector(&mut self, lba: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
            if lba >= self.total {
                return Err(BlockDeviceError::LbaOutOfRange);
            }
            let start = lba as usize * SECTOR_SIZE;
            buf.copy_from_slice(&self.sectors[start..start + SECTOR_SIZE]);
            Ok(())
        }
        fn write_sector(&mut self, lba: u32, buf: &[u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
            if lba >= self.total {
                return Err(BlockDeviceError::LbaOutOfRange);
            }
            let start = lba as usize * SECTOR_SIZE;
            self.sectors[start..start + SECTOR_SIZE].copy_from_slice(buf);
            Ok(())
        }
        fn sector_count(&self) -> u32 {
            self.total
        }
        fn model(&self) -> &str {
            "BOOTMETA_MOCK"
        }
    }

    /// A valid hybrid pair verifies: the record parses, the envelope's two
    /// signatures check against the device's update trust roots, and the
    /// outcome carries the token's profile, the generation and the protection
    /// level.
    #[test]
    fn a_valid_hybrid_boot_metadata_record_verifies() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let (ed_key, ed_pub, ed_key_id) = bm_test_signing_key(0xF1);
        let (pq_secret, pq_key_id) = bm_test_pq_key(0xF2);
        let pq_public = bm_pq_public(0xF2);
        let inventory_digest = Sha256::digest(b"F4-1 test system inventory manifest");
        let record = bm_record(BootMetadataPolicyToken::Verified, 3, inventory_digest);
        let record_digest = Sha256::digest(&record);
        bm_install_update_roots(&ed_pub, &pq_public, "f4-1-boot-meta");

        let envelope = bm_hybrid_envelope(record_digest, &ed_key, ed_key_id, &pq_secret, pq_key_id);
        let envelope_bytes = envelope.to_bytes().expect("the envelope writes bytes the format allows");

        match verify_signed_boot_metadata_bytes(&record, &envelope_bytes) {
            BootMetadataOutcome::Verified(signed) => {
                assert_eq!(signed.policy, BootPolicy::Verified);
                assert_eq!(signed.record.generation, 3);
                assert_eq!(signed.record.inventory_digest, inventory_digest);
                assert_eq!(signed.record.policy_token, BootMetadataPolicyToken::Verified);
                assert_eq!(signed.protection, ProtectionLevel::Hybrid);
                // The nomination helper agrees with the outcome.
                let outcome = BootMetadataOutcome::Verified(signed);
                assert_eq!(outcome.signed_policy_nomination(), Some(BootPolicy::Verified));
            }
            other => panic!("the valid pair must verify, got {other:?}"),
        }

        // The development token maps to the development profile.
        let dev_record = bm_record(BootMetadataPolicyToken::UnverifiedDevelopment, 4, inventory_digest);
        let dev_digest = Sha256::digest(&dev_record);
        let dev_envelope = bm_hybrid_envelope(dev_digest, &ed_key, ed_key_id, &pq_secret, pq_key_id);
        let dev_bytes = dev_envelope.to_bytes().expect("the envelope writes bytes");
        match verify_signed_boot_metadata_bytes(&dev_record, &dev_bytes) {
            BootMetadataOutcome::Verified(signed) => {
                assert_eq!(signed.policy, BootPolicy::UnverifiedDevelopment);
                assert_eq!(signed.record.generation, 4);
            }
            other => panic!("the development-token pair must verify, got {other:?}"),
        }

        bm_remove_update_roots(&ed_pub, pq_key_id);
    }

    /// A tampered record or envelope is refused, and the refusal names which
    /// half broke and why.
    #[test]
    fn a_tampered_record_or_envelope_is_refused() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let (ed_key, ed_pub, ed_key_id) = bm_test_signing_key(0xF3);
        let (pq_secret, pq_key_id) = bm_test_pq_key(0xF4);
        let pq_public = bm_pq_public(0xF4);
        let inventory_digest = Sha256::digest(b"F4-1 tamper test inventory");
        let record = bm_record(BootMetadataPolicyToken::Verified, 1, inventory_digest);
        let record_digest = Sha256::digest(&record);
        bm_install_update_roots(&ed_pub, &pq_public, "f4-1-tamper");
        let envelope = bm_hybrid_envelope(record_digest, &ed_key, ed_key_id, &pq_secret, pq_key_id);
        let mut envelope_bytes = envelope.to_bytes().expect("the envelope writes bytes");

        // Control: the untouched pair verifies.
        assert!(matches!(
            verify_signed_boot_metadata_bytes(&record, &envelope_bytes),
            BootMetadataOutcome::Verified(_)
        ));

        // One byte of the record (inside the generation): the record still
        // parses, but the envelope now names a different payload.
        let mut tampered_record = record.clone();
        let last = tampered_record.len() - 1;
        tampered_record[last] ^= 0x01;
        assert_eq!(
            verify_signed_boot_metadata_bytes(&tampered_record, &envelope_bytes),
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::SignatureRefused(
                "the envelope names a different payload"
            )),
            "a tampered record must be refused as a payload-digest mismatch"
        );

        // One byte of the post-quantum signature: the signature is no longer
        // good, and the classical half cannot substitute for it.
        let pq_sig_last = envelope_bytes.len() - 1;
        envelope_bytes[pq_sig_last] ^= 0x01;
        assert_eq!(
            verify_signed_boot_metadata_bytes(&record, &envelope_bytes),
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::SignatureRefused(
                "a required signature did not verify"
            )),
            "a tampered signature must be refused, never substituted"
        );

        // A broken envelope header: not an envelope at all.
        let mut broken = envelope.to_bytes().expect("the envelope writes bytes");
        broken[0] = b'X';
        assert!(matches!(
            verify_signed_boot_metadata_bytes(&record, &broken),
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::EnvelopeMalformed(_))
        ));

        // A record whose token is not canonical: refused structurally, before
        // any signature work.
        let mut bad_token = record.clone();
        // The token starts at offset 36 for the "verified" token; flip its
        // first byte's case.
        bad_token[36] = b'V';
        assert_eq!(
            verify_signed_boot_metadata_bytes(&bad_token, &envelope.to_bytes().expect("the envelope writes bytes")),
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::RecordMalformed(
                "the record's policy token is not one of the two canonical tokens"
            )),
            "a non-canonical token must be refused structurally"
        );

        bm_remove_update_roots(&ed_pub, pq_key_id);
    }

    /// An envelope signed by a PACKAGE-domain publisher is refused: the
    /// boot-image class routes to the update trust domain, and the package
    /// domain is never consulted for boot metadata.
    #[test]
    fn a_package_signed_envelope_is_refused() {
        let (ed_key, ed_pub, ed_key_id) = bm_test_signing_key(0xF5);
        let (pq_secret, pq_key_id) = bm_test_pq_key(0xF6);
        let pq_public = bm_pq_public(0xF6);
        let inventory_digest = Sha256::digest(b"F4-1 package-domain test inventory");
        let record = bm_record(BootMetadataPolicyToken::Verified, 1, inventory_digest);
        let record_digest = Sha256::digest(&record);
        {
            // The package domain only: the publisher is trusted for packages
            // and for nothing else.
            let mut registry = REVOCATION_REGISTRY.lock();
            registry.trusted_keys.insert(ed_pub, String::from("f4-1-package-publisher"));
            registry
                .grant_pq_trust_root(false, SignatureAlgorithm::MlDsa65, &pq_public, "f4-1-package-publisher")
                .expect("the post-quantum trust store has room");
        }

        let envelope = bm_hybrid_envelope(record_digest, &ed_key, ed_key_id, &pq_secret, pq_key_id);
        let envelope_bytes = envelope.to_bytes().expect("the envelope writes bytes");
        assert_eq!(
            verify_signed_boot_metadata_bytes(&record, &envelope_bytes),
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::SignatureRefused(
                "a required signature did not verify"
            )),
            "a package-domain authority must never verify boot metadata"
        );

        let mut registry = REVOCATION_REGISTRY.lock();
        registry.trusted_keys.remove(&ed_pub);
        registry.trusted_pq_keys.remove(&pq_key_id);
    }

    /// A revoked update key -- classical or post-quantum -- stops working at
    /// once, exactly as the revocation list promises.
    #[test]
    fn a_revoked_update_key_is_refused() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let (ed_key, ed_pub, ed_key_id) = bm_test_signing_key(0xF7);
        let (pq_secret, pq_key_id) = bm_test_pq_key(0xF8);
        let pq_public = bm_pq_public(0xF8);
        let inventory_digest = Sha256::digest(b"F4-1 revocation test inventory");
        let record = bm_record(BootMetadataPolicyToken::Verified, 1, inventory_digest);
        let record_digest = Sha256::digest(&record);
        bm_install_update_roots(&ed_pub, &pq_public, "f4-1-revocation");
        let envelope = bm_hybrid_envelope(record_digest, &ed_key, ed_key_id, &pq_secret, pq_key_id);
        let envelope_bytes = envelope.to_bytes().expect("the envelope writes bytes");

        // Control: while trusted, the pair verifies.
        assert!(matches!(
            verify_signed_boot_metadata_bytes(&record, &envelope_bytes),
            BootMetadataOutcome::Verified(_)
        ));

        // The classical key is revoked: the envelope must stop verifying.
        {
            let mut registry = REVOCATION_REGISTRY.lock();
            registry
                .place_key_on_crl(
                    &ed_pub,
                    RevocationReason::KeyCompromised,
                    90,
                    "f4-1-test",
                )
                .expect("the CRL has room");
        }
        assert!(matches!(
            verify_signed_boot_metadata_bytes(&record, &envelope_bytes),
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::SignatureRefused(_))
        ), "a revoked classical update key must stop verifying at once");
        {
            let mut registry = REVOCATION_REGISTRY.lock();
            registry.revoked_keys.remove(&ed_pub);
        }

        // The post-quantum root is revoked: same promise.
        {
            let mut registry = REVOCATION_REGISTRY.lock();
            registry
                .place_key_on_crl(
                    &pq_key_id,
                    RevocationReason::KeyCompromised,
                    90,
                    "f4-1-test",
                )
                .expect("the CRL has room");
        }
        assert!(matches!(
            verify_signed_boot_metadata_bytes(&record, &envelope_bytes),
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::SignatureRefused(_))
        ), "a revoked post-quantum update root must stop verifying at once");

        let mut registry = REVOCATION_REGISTRY.lock();
        registry.revoked_keys.remove(&pq_key_id);
        drop(registry);
        bm_remove_update_roots(&ed_pub, pq_key_id);
    }

    /// A classical-only envelope fails closed: the device policy requires the
    /// post-quantum half, and a weaker signature is never a substitute.
    #[test]
    fn a_classical_only_envelope_fails_closed() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let (ed_key, ed_pub, ed_key_id) = bm_test_signing_key(0xF9);
        let inventory_digest = Sha256::digest(b"F4-1 classical-only test inventory");
        let record = bm_record(BootMetadataPolicyToken::Verified, 1, inventory_digest);
        let record_digest = Sha256::digest(&record);
        {
            let mut registry = REVOCATION_REGISTRY.lock();
            registry.trusted_update_keys.insert(ed_pub, String::from("f4-1-classical-only"));
        }

        let envelope = bm_classical_envelope(record_digest, &ed_key, ed_key_id);
        let envelope_bytes = envelope.to_bytes().expect("the envelope writes bytes");
        assert_eq!(
            verify_signed_boot_metadata_bytes(&record, &envelope_bytes),
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::SignatureRefused(
                "the envelope is missing a signature this device requires"
            )),
            "the classical half alone must never satisfy the hybrid boot policy"
        );

        REVOCATION_REGISTRY.lock().trusted_update_keys.remove(&ed_pub);
    }

    /// The pure record verifier is generation-agnostic by design: it verifies
    /// SIGNATURES, not freshness, so an equal OR older generation verifies
    /// identically. The cross-boot replay refusal lives in the anchored floor
    /// (`check_boot_generation_floor`, journal kind 12), a separate layer.
    ///
    /// WHY this test keeps asserting that the pure verifier accepts an older
    /// generation: that is its contract, and pinning it here is what stops a
    /// future change from smuggling a floor check into the byte verifier (which
    /// has no journal and could not perform one anyway). The F4-1 interim this
    /// test used to document -- "an older generation is accepted because no
    /// floor is anchored" -- is superseded: the floor IS now anchored, and the
    /// refusal of the older generation is proven in
    /// `the_anchored_generation_floor_refuses_replay_and_ratchets_upward_only`
    /// below and end to end in tests/verify_boot_metadata_generation_x86_64.py.
    #[test]
    fn the_pure_record_verifier_is_generation_agnostic_so_equal_and_older_records_verify() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let (ed_key, ed_pub, ed_key_id) = bm_test_signing_key(0xFA);
        let (pq_secret, pq_key_id) = bm_test_pq_key(0xFB);
        let pq_public = bm_pq_public(0xFB);
        let inventory_digest = Sha256::digest(b"F4-1 generation test inventory");
        bm_install_update_roots(&ed_pub, &pq_public, "f4-1-generation");

        let newer = bm_record(BootMetadataPolicyToken::Verified, 9, inventory_digest);
        let newer_digest = Sha256::digest(&newer);
        let newer_envelope =
            bm_hybrid_envelope(newer_digest, &ed_key, ed_key_id, &pq_secret, pq_key_id)
                .to_bytes()
                .expect("the envelope writes bytes");

        // The same record twice: the signature verifies identically on every
        // boot (freshness is the floor's job, not this verifier's).
        for attempt in 0..2 {
            match verify_signed_boot_metadata_bytes(&newer, &newer_envelope) {
                BootMetadataOutcome::Verified(signed) => {
                    assert_eq!(signed.record.generation, 9, "attempt {attempt}");
                }
                other => panic!("the identical record must verify on every boot, got {other:?}"),
            }
        }

        // An older generation: the PURE verifier accepts it, because it checks
        // signatures and carries no journal. The anchored floor refuses it --
        // proven in the dedicated floor test below.
        let older = bm_record(BootMetadataPolicyToken::Verified, 1, inventory_digest);
        let older_digest = Sha256::digest(&older);
        let older_envelope =
            bm_hybrid_envelope(older_digest, &ed_key, ed_key_id, &pq_secret, pq_key_id)
                .to_bytes()
                .expect("the envelope writes bytes");
        match verify_signed_boot_metadata_bytes(&older, &older_envelope) {
            BootMetadataOutcome::Verified(signed) => {
                assert_eq!(signed.record.generation, 1);
            }
            other => panic!(
                "the pure byte verifier is generation-agnostic and must verify the older \
                 record (the floor refusal is a separate layer), got {other:?}"
            ),
        }

        bm_remove_update_roots(&ed_pub, pq_key_id);
    }

    /// A mock journal device for the anchored-floor cases: large enough for the
    /// journal tail, blank (no boot sector) so commits are permitted, and
    /// sector-granular so the journal's two-phase commit is exercised for real.
    struct FloorMockDevice {
        sectors: Vec<u8>,
        total: u32,
    }

    impl FloorMockDevice {
        fn blank(total: u32) -> Self {
            Self { sectors: vec![0u8; total as usize * SECTOR_SIZE], total }
        }
    }

    impl BlockDevice for FloorMockDevice {
        fn read_sector(&mut self, lba: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
            if lba >= self.total {
                return Err(BlockDeviceError::LbaOutOfRange);
            }
            let start = lba as usize * SECTOR_SIZE;
            buf.copy_from_slice(&self.sectors[start..start + SECTOR_SIZE]);
            Ok(())
        }
        fn write_sector(&mut self, lba: u32, buf: &[u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
            if lba >= self.total {
                return Err(BlockDeviceError::LbaOutOfRange);
            }
            let start = lba as usize * SECTOR_SIZE;
            self.sectors[start..start + SECTOR_SIZE].copy_from_slice(buf);
            Ok(())
        }
        fn sector_count(&self) -> u32 {
            self.total
        }
        fn model(&self) -> &str {
            "FLOOR_MOCK"
        }
    }

    /// One journal slot past the whole reserved journal region, so the mock has
    /// room for every kind's pair including kind 12.
    const FLOOR_MOCK_SECTORS: u32 = crate::storage::persistent::SLOT_SECTORS
        * crate::storage::persistent::TOTAL_SLOT_COUNT
        + 1;

    /// Commits a raw record of `kind` to the mock journal, for the foreign and
    /// corrupt-record cases.
    fn floor_commit(dev: &mut FloorMockDevice, kind: u8, payload: &[u8]) -> u64 {
        crate::storage::persistent::commit_kind_with_device(dev, payload, kind)
            .expect("the mock journal accepts the record")
    }

    /// The anchored generation floor: absent accepts any generation, equal is
    /// accepted, older is refused, the ratchet is monotonic and writes only when
    /// it advances, and a torn or foreign floor record fails closed instead of
    /// resetting to zero.
    ///
    /// WHY these run over a mock journal and not the pure verifier: the floor
    /// IS durable state, so the accept/refuse/ratchet decisions are only real
    /// when they read and write the journal. These cases drive the same
    /// `check_boot_generation_floor_on` / `ratchet_boot_generation_floor_on` the
    /// boot path uses, over a device, so the persistence seam is exercised too.
    #[test]
    fn the_anchored_generation_floor_refuses_replay_and_ratchets_upward_only() {
        // -- absent floor: any generation is accepted and becomes the floor.
        let mut dev = FloorMockDevice::blank(FLOOR_MOCK_SECTORS);
        assert_eq!(
            check_boot_generation_floor_on(&mut dev, 3),
            BootGenerationFloorCheck::Accepted { floor: None },
            "with no floor anchored, any generation is accepted"
        );
        // The ratchet commits it.
        assert_eq!(
            ratchet_boot_generation_floor_on(&mut dev, 3),
            BootGenerationFloorRatchet::Advanced { from: None, to: 3 }
        );
        // The floor now reads back as 3.
        assert_eq!(
            check_boot_generation_floor_on(&mut dev, 3),
            BootGenerationFloorCheck::Accepted { floor: Some(3) },
            "the ratcheted floor is read back"
        );

        // -- equal generation: accepted, and the ratchet writes nothing.
        assert_eq!(
            check_boot_generation_floor_on(&mut dev, 3),
            BootGenerationFloorCheck::Accepted { floor: Some(3) },
            "an equal generation is accepted (the second boot of identical metadata)"
        );
        assert_eq!(
            ratchet_boot_generation_floor_on(&mut dev, 3),
            BootGenerationFloorRatchet::Unchanged { floor: 3 },
            "an equal generation does not advance the floor, so nothing is written"
        );

        // -- greater generation: accepted, and the ratchet advances.
        assert_eq!(
            check_boot_generation_floor_on(&mut dev, 5),
            BootGenerationFloorCheck::Accepted { floor: Some(3) }
        );
        assert_eq!(
            ratchet_boot_generation_floor_on(&mut dev, 5),
            BootGenerationFloorRatchet::Advanced { from: Some(3), to: 5 }
        );

        // -- older generation: REFUSED as a replay, and the ratchet never
        //    lowers the floor (the refusal is the check's; the ratchet would
        //    leave it unchanged even if reached).
        assert_eq!(
            check_boot_generation_floor_on(&mut dev, 4),
            BootGenerationFloorCheck::RefusedReplay { floor: 5 },
            "a generation below the anchored floor is refused as a replay"
        );
        assert_eq!(
            check_boot_generation_floor_on(&mut dev, 1),
            BootGenerationFloorCheck::RefusedReplay { floor: 5 }
        );
        assert_eq!(
            ratchet_boot_generation_floor_on(&mut dev, 1),
            BootGenerationFloorRatchet::Unchanged { floor: 5 },
            "an older generation never lowers the floor"
        );
        // The floor is still 5 after all of that.
        assert_eq!(
            check_boot_generation_floor_on(&mut dev, 5),
            BootGenerationFloorCheck::Accepted { floor: Some(5) }
        );

        // -- a torn floor record (published header, unusable length) fails
        //    closed: it is NEVER read as "no floor", which would reset the
        //    floor and reopen replay.
        let mut torn = FloorMockDevice::blank(FLOOR_MOCK_SECTORS);
        // Commit a valid floor first, then tear the record the journal published
        // by giving its header an unusable length.
        floor_commit(&mut torn, BOOT_GENERATION_FLOOR_JOURNAL_KIND, &encode_boot_generation_floor(7));
        crate::storage::persistent::publish_unreadable_header_on(
            &mut torn,
            BOOT_GENERATION_FLOOR_JOURNAL_KIND,
            0,
        )
        .expect("the mock journal accepts the corrupt header");
        assert!(
            matches!(
                check_boot_generation_floor_on(&mut torn, 9),
                BootGenerationFloorCheck::FloorUnreadable(BootFloorReadFailure::Corrupt)
            ),
            "a torn floor record fails closed, never resets to 'no floor'"
        );
        // The ratchet degrades on the torn floor rather than fabricating one.
        assert!(matches!(
            ratchet_boot_generation_floor_on(&mut torn, 9),
            BootGenerationFloorRatchet::Degraded(BootFloorRatchetFailure::Read(
                BootFloorReadFailure::Corrupt
            ))
        ));

        // -- a FOREIGN record on the floor's kind (the update.rs reference
        //    seam's bare u64) is refused, not misread as a floor. This is the
        //    kind-9 guard.
        let mut foreign = FloorMockDevice::blank(FLOOR_MOCK_SECTORS);
        floor_commit(&mut foreign, BOOT_GENERATION_FLOOR_JOURNAL_KIND, &9u64.to_le_bytes());
        assert!(
            matches!(
                check_boot_generation_floor_on(&mut foreign, 1),
                BootGenerationFloorCheck::FloorUnreadable(BootFloorReadFailure::NotAFloorRecord)
            ),
            "a bare u64 on the floor's kind is a different fact, refused not misread"
        );
        // And the ratchet degrades rather than writing over the foreign record
        // with a fabricated floor.
        assert!(matches!(
            ratchet_boot_generation_floor_on(&mut foreign, 1),
            BootGenerationFloorRatchet::Degraded(_)
        ));
    }

    /// The file layer: both files absent is absence (self-provisioning
    /// stands); exactly one file present is a refusal; a present-but-
    /// malformed pair is a refusal; and a valid pair stored on the device
    /// verifies through the production read path.
    #[test]
    fn the_file_layer_distinguishes_absent_half_present_and_verifiable_pairs() {
        const MOCK_SECTORS: u32 = 9154;
        let mut dev = BootMetaMockDevice::blank(MOCK_SECTORS);
        init_block_filesystem_with_device(&mut dev).expect("format the mock data device");

        // Both absent: absence, not refusal -- missing metadata never bricks.
        assert_eq!(
            load_signed_boot_metadata_with_device(&mut dev),
            BootMetadataOutcome::Absent(BootMetadataAbsentReason::FilesAbsent)
        );

        let (ed_key, ed_pub, ed_key_id) = bm_test_signing_key(0xFD);
        let (pq_secret, pq_key_id) = bm_test_pq_key(0xFE);
        let pq_public = bm_pq_public(0xFE);
        let inventory_digest = Sha256::digest(b"F4-1 file-layer inventory");
        let record = bm_record(BootMetadataPolicyToken::Verified, 1, inventory_digest);
        let record_digest = Sha256::digest(&record);
        bm_install_update_roots(&ed_pub, &pq_public, "f4-1-file-layer");
        let envelope_bytes = bm_hybrid_envelope(record_digest, &ed_key, ed_key_id, &pq_secret, pq_key_id)
            .to_bytes()
            .expect("the envelope writes bytes");

        // Record present, envelope absent: a refusal, not an absence.
        store_data_file_with_device(&mut dev, BOOT_METADATA_RECORD_PATH, &record)
            .expect("store the record");
        assert_eq!(
            load_signed_boot_metadata_with_device(&mut dev),
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::EnvelopeFileAbsent)
        );

        // Envelope present, record absent: the mirror refusal.
        let mut envelope_only = BootMetaMockDevice::blank(MOCK_SECTORS);
        init_block_filesystem_with_device(&mut envelope_only).expect("format the mock data device");
        store_data_file_with_device(&mut envelope_only, BOOT_METADATA_ENVELOPE_PATH, &envelope_bytes)
            .expect("store the envelope");
        assert_eq!(
            load_signed_boot_metadata_with_device(&mut envelope_only),
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::RecordFileAbsent)
        );

        // Both present, but the record is not a record: present-but-invalid
        // is a refusal, not an absence.
        store_data_file_with_device(&mut dev, BOOT_METADATA_RECORD_PATH, b"NOT-A-RECORD")
            .expect("store a malformed record");
        store_data_file_with_device(&mut dev, BOOT_METADATA_ENVELOPE_PATH, &envelope_bytes)
            .expect("store the envelope");
        assert!(matches!(
            load_signed_boot_metadata_with_device(&mut dev),
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::RecordMalformed(_))
        ));

        // The valid pair, stored on the device, verifies through the
        // production read path -- and publishes its nomination for the
        // profile resolver (the loader is the nomination's only producer).
        store_data_file_with_device(&mut dev, BOOT_METADATA_RECORD_PATH, &record)
            .expect("store the record");
        match load_signed_boot_metadata_with_device(&mut dev) {
            BootMetadataOutcome::Verified(signed) => {
                assert_eq!(signed.record.generation, 1);
                assert_eq!(signed.policy, BootPolicy::Verified);
            }
            other => panic!("the stored valid pair must verify, got {other:?}"),
        }
        assert_eq!(
            stashed_signed_policy_nomination(),
            Some(BootPolicy::Verified),
            "a verified load must publish its nomination for the resolver"
        );

        // One byte of the stored record tampered: the stored pair no longer
        // verifies, and a refused load publishes no nomination -- a stale
        // nomination must never outrank the current load's outcome.
        let mut tampered = record.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        store_data_file_with_device(&mut dev, BOOT_METADATA_RECORD_PATH, &tampered)
            .expect("store the tampered record");
        assert!(matches!(
            load_signed_boot_metadata_with_device(&mut dev),
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::SignatureRefused(_))
        ));
        assert_eq!(
            stashed_signed_policy_nomination(),
            None,
            "a refused load must publish no nomination"
        );

        // Leave the global nomination slot clean for whatever runs next.
        publish_signed_policy_nomination(None);
        bm_remove_update_roots(&ed_pub, pq_key_id);
    }

    /// An unreadable storage layer is absence, not refusal: a device with no
    /// readable data disk is in the same state as one that was never
    /// provisioned, and refusing there would brick it.
    #[test]
    fn an_unreadable_storage_layer_is_absence_not_refusal() {
        // No device bound at all (the host's production path shape).
        assert_eq!(
            classify_boot_metadata_reads(
                Err(FsBackendError::NoSpace),
                Err(FsBackendError::NoSpace),
                &[],
                &[],
            ),
            BootMetadataOutcome::Absent(BootMetadataAbsentReason::StorageUnavailable)
        );
        // One side present, the other failing for a reason other than
        // absence: present-but-not-verifiable, a refusal.
        assert!(matches!(
            classify_boot_metadata_reads(
                Ok(0),
                Err(FsBackendError::Io(BlockDeviceError::ReadError)),
                &[],
                &[],
            ),
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::EnvelopeUnreadable(_))
        ));
        assert!(matches!(
            classify_boot_metadata_reads(
                Err(FsBackendError::Io(BlockDeviceError::ReadError)),
                Ok(0),
                &[],
                &[],
            ),
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::RecordUnreadable(_))
        ));
        // Both sides failing, one of them with absence: the device does not
        // clearly hold metadata; absence stands down rather than bricking.
        assert_eq!(
            classify_boot_metadata_reads(
                Err(FsBackendError::Io(BlockDeviceError::ReadError)),
                Err(FsBackendError::FileNotFound),
                &[],
                &[],
            ),
            BootMetadataOutcome::Absent(BootMetadataAbsentReason::StorageUnavailable)
        );
    }

    /// The signed inventory digest binds the armed inventory: a record
    /// attesting the device's own inventory binds, and a record attesting a
    /// different inventory is refused with both digests visible.
    #[test]
    fn the_signed_inventory_digest_binds_the_armed_inventory() {
        let _root_guard = PROTECTED_ROOT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_root_for_test();
        let entries: Vec<(&str, [u8; 32])> = vec![
            ("/system/bin/init", Sha256::digest(b"F4-1 init bytes")),
            ("/system/etc/policy.json", Sha256::digest(b"F4-1 policy bytes")),
        ];
        // Arm the chain the way the VFS seed does.
        provision_from_inventory(&entries).expect("arm the inventory");
        let armed = provisioned_root().expect("the inventory is armed");

        // A record attesting the armed inventory binds.
        let record = BootMetadata {
            inventory_digest: armed,
            policy_token: BootMetadataPolicyToken::Verified,
            generation: 1,
        };
        assert_eq!(bind_signed_inventory_digest(&record), Ok(2));

        // A record attesting a different inventory is refused, and the
        // refusal carries both digests and the object count.
        let rogue_digest = Sha256::digest(b"F4-1 rogue inventory");
        let rogue = BootMetadata {
            inventory_digest: rogue_digest,
            ..record
        };
        let refusal = bind_signed_inventory_digest(&rogue).expect_err("a non-attesting digest is refused");
        assert_eq!(refusal.signed_digest, rogue_digest);
        assert_eq!(refusal.armed_digest, Some(armed));
        assert_eq!(refusal.objects, 2);

        // The hex renderer agrees with the digests themselves.
        let armed_hex = digest_hex(&armed);
        assert_eq!(armed_hex.len(), 64);
        assert!(armed_hex.chars().all(|c| c.is_ascii_hexdigit()));

        // An empty inventory attests nothing: nothing binds.
        reset_root_for_test();
        let refusal = bind_signed_inventory_digest(&record).expect_err("an empty inventory is refused");
        assert_eq!(refusal.objects, 0);
        assert_eq!(refusal.armed_digest, None);

        reset_root_for_test();
    }

    /// A signed nomination outranks the unsigned device request file, and the
    /// build-default downgrade rule survives that precedence: a Verified
    /// build cannot be talked down by a signed OR unsigned request, and an
    /// owner-signed token may nominate either profile on a development build.
    #[test]
    fn a_signed_nomination_outranks_the_unsigned_device_request() {
        let build = BootPolicy::Verified;
        let signed_verified = Some(BootPolicy::Verified);
        let device_request_down = Some(BootPolicy::UnverifiedDevelopment);

        // The trap: a device request file asking for the development profile
        // on a Verified build, with a signed nomination of verified present.
        // The signed nomination is authoritative, so the downgrade request is
        // never consulted and nothing is "refused" -- the build simply stays
        // verified.
        let selection = select_boot_policy(build, signed_verified.or(device_request_down));
        assert_eq!(selection.policy, BootPolicy::Verified);
        assert!(!selection.refused_downgrade);

        // A signed nomination CANNOT talk a verified build down either: the
        // downgrade rule applies to signed nominations exactly as it applies
        // to unsigned requests.
        let signed_down = Some(BootPolicy::UnverifiedDevelopment);
        let selection = select_boot_policy(build, signed_down.or(device_request_down));
        assert_eq!(selection.policy, BootPolicy::Verified);
        assert!(selection.refused_downgrade);

        // A development build MAY be nominated verified by an owner-signed
        // token: the stricter profile is always an acceptable request.
        let selection = select_boot_policy(BootPolicy::UnverifiedDevelopment, signed_verified);
        assert_eq!(selection.policy, BootPolicy::Verified);
        assert!(!selection.refused_downgrade);

        // And the outcomes feed the resolver correctly: only a verified
        // record nominates.
        assert_eq!(
            BootMetadataOutcome::Absent(BootMetadataAbsentReason::FilesAbsent)
                .signed_policy_nomination(),
            None
        );
        assert_eq!(
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::RecordFileAbsent)
                .signed_policy_nomination(),
            None
        );
    }

    // -----------------------------------------------------------------------
    // The host-tooling cross-check: fixed bytes signed by the python
    // `cryptography` library (the library tools/interos.py uses, and the one
    // the QEMU journey signs with) verified by this kernel's own verifier.
    //
    // WHY fixed bytes and not a live signing run: the kernel test suite must
    // not depend on python, and the journey's signing path has to be pinned
    // at unit level too -- if these two implementations ever disagreed about
    // the envelope or the signature format, this test fails here instead of
    // the journey failing in QEMU with a mystery refusal.
    //
    // The literals were generated with Ed25519 seed 0x42*32 and ML-DSA-65
    // seed 0x43*32 over the record below (inventory digest =
    // SHA-256("F4-1 cross-check system inventory manifest"), token
    // "verified", generation 42).
    // -----------------------------------------------------------------------

const CROSSCHECK_ED_PUBLIC_HEX: &str = concat!(
    "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12",
);
const CROSSCHECK_PQ_PUBLIC_HEX: &str = concat!(
    "af7665c853c786a3c1cb6c8b1e54c9c64f5dc452aef0257a8fbaf969bae2ad96cd74c2363dbb29d7c185e07bde188fbc52fe4a16628d1b60",
    "4e02b812ee1a43bfd962a624fd87f8dedb9aa308c4f2e7168b96436555d4d3d8a2a9c34326cb914ae49d1169b5172a94525b83940c1c6373",
    "641940d30c6d6b14a4087fd5ebfd98d0878efd26d531e1eaf495b38a88d5401d892068ac5f9296a10e0e85723a13b815e17239cd85b31d60",
    "86fbc61490311be170ffe7c22190e2d943524b1d47b005bfc8f6dbe6f7987ad812c5b61d63d8929b7bc90d8977819e9b83da2ff2d426e297",
    "09ca33e32554882a3ad70941279c01da9dcead682c767ca786a780e10d1b42be8269037a3de8f2634b3ee107e2dc2f72fe7d4b6280174f3f",
    "839c624029e94656dd069e626d4f4fbcbdb3d886b2623d9776f4fd1fc4ae77af4eaf8965c557db448c3621d602cce7c8c8dd9e89e4674af0",
    "bccd232f1766aa7fda03ed49c454dbd4aa1c8cad94e61b262f0c03c279cd8b7ef2590584d5bdd12254b72df37812349d9292822220fa22f8",
    "c1b5e990e68081e84f060e3274825f32fb0a125dc904d36f82ab48f3301c63a4835baa3330af5f699397293e9b38c179e5c3bfa569fc5abb",
    "28d9f48e91c036afdbcf3f52505be9a4871ae107bd8d6313b9ff1e9e6f13b96c35045c1415a8817a471683de53771c0480fb8008669012f4",
    "c5b2c4c5735bbb76f96e5c9f952a58c0f431acb08a09184c5241a274f298874018a932a6a468a8bd6f209e82ddf846e56b52b5c35649b370",
    "44352bddad38636b79cdfaf2523a9069c649fbd8b65ea0a79b2d8b0959e8911c0fba217b57e76bc97bcbb65e9aafabbe37577eb4af62fa41",
    "52f008e0fd3d3e5eb193ec1b0d78d8cb58317f4e21bcc73c6c98d02453dc8855e970b72be49c015858d86fc7ff011e3769df00ade940778f",
    "493914bd492f77f198ad04dc586d89afdca32fe9a9ba62ca25976c6d79516ea6ae652a1ac5a3cfd69fadc2bb08119b3405dc9771f3626e46",
    "b75da77f0433a0b865519ed4acbf93199ebf1aa840347f0a9b547c48d11d7a6cf6b013039860e3a7201ff335687fcfd32e2ee36969e94de0",
    "0a7cc453fefc7ec45fda459581673a869283807840653955e5287cf9066c9e63e3bdb4fc00af2688165acbbdca4e7bcfea48d16cccab887d",
    "31ee873b4576e9b0f2acee5d84c44de9792cdcb888cc9b69bb749d0a6d081da5d577facc9bc2ec8ccc11dd05b3bc724e5a4b472337ea3a43",
    "2c9991bbb885687cce134a0b2ff608f65868487acf29bb897067a5f82a392ed9d35114a75fb623af9b89007a50bb05c8d7634430b58768fb",
    "6fd6c7295f00d6fc07834b24ebb111b433a8de0c74d20690e69e7a902f1082e78190069fbb7f92cfe0d93c51a9e3aba26fb6006f1292d321",
    "36984a12397e85ca5aa40f94ca0e9fbbac6b55a375334c44526a85b83e6fead0dfe03d2d35c6d56709b5ce34561b403b47bfb062da72573c",
    "9bd2670d7c04adf8f9e84d80f400fea6b093505b7fc3fa309a3dc425fda258a9984a7b713cab82059abc588d45c15d8357258b806d0e52d6",
    "473ce45b0f5e199638cf87aa6a18351ce7d3ae6b6941b7a6b9eaeb5e78dbdd1df37fb7a44e3f76140097217acff7e48521c75b0f3117ffa9",
    "aa5a0e0dca78f953fd6d15e56ad750446c80edb4c5ac6b829e37c50d90626d23723824378643289a280cb208752f2de47045d787417b6c99",
    "c32d1071a2395c09a1b8835fa087719991b080b55f1e6df3a55f0eedd1bceb6f3fefbe341ec45f19779c7ae9ddecbb26dea8984b9e28d2a8",
    "91c3ac5e53cad03d089876bc8fd363a5b4158a1664b753b9bb2b829ae8d001c2a4de57a0eb9e8c042b9094b975bb2414b5feaf32c22051b7",
    "c6382a3915534beab0c0c2e12395715f99ab641e412b1dd6f3765ef8ff03522bf252c7607004d31bafe7e1a7b44b0a9928f6f22554db1369",
    "e05ea6e2b37ad35d1b31aaa90ed524fdeeaef0cdb34bdc02fd15571d6bfa08cbc09f211c999e0d9cd83c6560aec8ed0eca666bbcaad0028f",
    "557b99c910eccfee303e97bab320ffd6be9924362750f32c13c069395109f06592dc8d48f173b1f540d703a4f8e44575ba207242ec2332fd",
    "5a22134c52de66ed3926f360969576636c2e81d00b752df9d00036caba4806cef7db7819a9c71c1466cc7c5728f6347e1bab465845a86fb2",
    "5b16206980bfddeba7e8e98f13f236ac5c5bf3756370744ccc9ddfdfbb5fdc576e13b848cca06d313294e4c068df8534bf94d66bdb0f1643",
    "2de2663b04dded15f8c4c70af720ad5cce67e8ba61b176e4fe3f907bb5e956607dddc903d6280c81da39cbb4c67fafe12e6a8ef637fb8af2",
    "60b7dfbd6fcbe6f7ef1ff3f870ab4bd640e56c311be413d1c4c4239e51961ee48061e6bf5e53de1addcbc266cf3c58823f0f6f48d4424b17",
    "8f1ba2d1654401c160c88a3bfef9733641c1080395b719e9289fbb1da52820acba2f42862f3e1657deb6a68122267bec7d8ca286a086657a",
    "a6000bdca0499906a51184e141c709fb1d2f76fcabe2960211ac69685480f72f2a707789dd15e59c4cf1fac64479dbfdb1ff22ec1651174e",
    "9c9a81f13be76312ea8ecdce6a1288cd3a4545f4879427ca7bb2ec6daf5cbc75b555fe905aefca73b2a2ee6fd336b2bf5e7b7cb772ff29c8",
    "4f875174d05ab391597f3fec4fec54520c72106cbf9264cbd210b1a964fad48b6d0957da53413f36edd44629b7f79e7e",
);
const CROSSCHECK_RECORD_HEX: &str = concat!(
    "01000008f9c8721c2e7e8176c195a4236e97e2e0ec805df5ae18dc39a22740b7c210c2d076657269666965642a00000000000000",
);
const CROSSCHECK_ENVELOPE_HEX: &str = concat!(
    "494f5351010200006c4a7c83fb24e57fb16a820a6b46efeda0de02573d9a3a93402a8ffe18d9505a01003097e2dee2cb4a34b53840cdb705",
    "aed71067c36f68db0e0f559c3f3fa043315f4000f71b3889d38c3488e559f546c3196ec31019dec4eb2d08551394d75d8129f7935d57f1d3",
    "c76472f5f67e66cacb22f9466545a9ec3904ee72fd40edf2fbe18d090200c9b0d9b20fd7eb9762dae958d94ad98e7023d5926e61c352f32d",
    "33811c301dafed0c3c07571bd816cdd7ae352b88914f2cb02e25297a00c5607f788be41c4ee4d91a8da20d84b121467fc874ff4cc708e3ae",
    "12b131b7cc0bd029afea594160ef018f9d5d43bd6d6143f68d748756460b66bf54f100f417ead6b5e86bc618314495c30f853950e90494dc",
    "175b7be0473347dee0ce34ced6b2bd86aa384d7e9eed9e9c6ccb8076c751225f74fba9abac60c592c09494fd2f5d1048fbbfde69d5e9e6ec",
    "a5335a7a60bcb349e9efa8c2acfad98e122b6b842860e10a49022f936b6cec412ab427d8cbcc76c5e5f4d191e6413ee97f8a45324f5a2df8",
    "448de4b6f811b637664a0e9fd6515ef9376d2f4b7c30da5c7d3aaf602cea75d890b8ed1ef8b31961b9fb48e712aafd8681ddbeaaf31fcc8f",
    "a50873d060eee53d173fc9d4d18ea6edfcf5ae6585806d9c76043678a972b6f44e99fdbbbb22ca81e912aee8106e28b3b47f6a94de214137",
    "7504b36aea2e8c374df2fe48a90a38d0d477a07e778e1e3d00a5406b278d13da1fd5994479be996980a1eca5a556078a4ad15e4fe54e4dd9",
    "a80b1062ef299137db6799ee716e8e54a1be5c03119d7f843c82d94dd448a550f4cdbe50c78f3bc3b8e298285a15c15d3de72d24d06a5e83",
    "b6603146e5b6045b81871af892dcbeebe9b9d93fc457ae0a89b7893b9db3f6110f74fef5df7b382c68961fc32cd065cc92175665bfff612e",
    "8fe790d8c5a5a2e13148135af57d89b52c016da4e4f75720a8face49ceefa4a6f8380e2180312c00d03c9760a2dd84ad961cfaa5d9fb907c",
    "7dbf62a150aca8c0e50f817e2b1525f587bbf530b7c713b4a63210011594bf301c98be07fcab53900a9654dc959aab2eb4f979c1b2993812",
    "6a5ddc029b10692d835246680de9ee5afdd00179544b4e294234952c6c3f68089082d9471a9e22d0c038361a5eca519cc1c73372afba8b60",
    "85e1fe1217a21ef22dbf268a9165b44432b222d4bc8642a1b4f8255560abf08d4f678a2f87c3276e8c342dbcac1a7238462a8fac24c29256",
    "49244c7c7471ebd7d430d5c3f9d126adfc7cff29847aced49c87d389dc82865a8a3e0c82b1086a22d4725193fc157d6910370bb475eb83c0",
    "8a7dea7a510b66fbafb612ab8ac7b3939924453a011d4619305c1648538d7c2e9f1a46ca63659211b65d9899109483fe5835afb2f913de30",
    "f39e962b94a6f0f035cbcdc3018917bab30c5df65ff76e215aa4a92c50a2c75182974d057015901f447f69052115c5c77d7566c3099e96de",
    "71264704cf752ffc0f23566490c0a3797cd6fe9d307b9cb0eb46b4656089995d070dc383f81a9622af3fc9313c24aaa7aec6463da94cd1a4",
    "c12eee6041dc96d58013ccd2a543cec4c410a75fbb18abf65dd8a6364203345f38519f674f2fe116c201e5ce40b5106f7e242dc095d72dcc",
    "3e350e2e4d7c1e2cd8d20614756103e31f0cf777464c5c5dfd74bfcb916136f0e8a24e5fbdc16f7ea7cd2f0e61bdae49b30900101ad59e58",
    "715cfc20293780417330d0a81b44b40b6fd3b4be0185cbf1671298b5a83bd16b1bf7a70484eeb732aea3de1faef1735bea296ac6cbc07a6c",
    "bdf9f57e1e3fa223f2036c602f3c60227bdef7de49f41cb1003ac7a3c77c172ea98bb2d916815543848f2decafe47c71e46d62742a4c2537",
    "e063a52cf920723bc2afcc26d409fa28e698a30f483332e51468aa1f61993fe66e44bd851fffd6db890de87d5ca18b212effc11311c0dfa1",
    "8406592d16bc2c757ee0c07b07b2e19fad72f5406e1f77859532a7289e0b374653db7fc8676ee93cdabe3a9b8ed0cc1b7d7cfd1039f9355b",
    "5f676089a06e3696220218c6041af0238ad0f2daa85b4d4e44156102020a6b75e227d74451f30413ccbf62f62b839e44f3631fddd057830f",
    "c1d7b9034541a7ea4b157acccb197b3911c503bbd88e2c1d9b46b75c86e29c6e8f6dc606b7d0c8156d96d6987fe9f827e0011588accab51b",
    "e022beea327f482b322f6cadc1750354cd3d8fcc789fbbb1519f4d3c0cbca28a20ed2c7850d70453bd04782549eed3495d1028d4b28fedbc",
    "92774e9eff20300adaca3f15e2e0a6464cc1662fd65957ade7feccb60e1f1416bf64955535bf673f2fda3040f4fc7587b6c9a739c263c436",
    "99c49beb329cd79b0d4d649815b86a31415224403117113bc29e29cc6492374ced37cc43ac1a981487d4cb079de81d6ffda6c865dddd762a",
    "ce3ed1c8230f8ba4d00c9430034de55894fbe7aea88fb01140f53b4e34d0e501e1488a29ab5f2bdf7a44d59576f984edb8713ee6036a2d03",
    "5cd71c3d132aec61315f41f4ade536d30a045e8a4420ae7002865ff2ba7e1fd123bcf2256274ba8e38ebc4c97ab9250cc7b4eba92fccc9f8",
    "a6e0ef74880ac4dd0f4c0236cf2cdd975ccc5579f7a5fb62972ea530f1296e3880aa088f8be5d2875df593c4ff5bfd2606bcab2dbc992944",
    "b28f85f37c6debe881fd3ba49dbf715658396e86c5dfeda64ef70f20b1a7500eaed6322e9964209e742fd31dfdf32a345b1d1b8dd319943a",
    "1fc08e8276778a83b0a3c156211b97d1b35e5581ee454fbb580d2dd8e63e83b459bd35fbee39e92cf53153adef20b42511389b53d95eac9c",
    "d70c9f247709d098665ae9ed9b450a66e817fdde74a0f411d7843d56109560150477a9431d866d6514cf66dd1e2aa2c4193d894f746845d9",
    "56cc942d5e5b0c8bb4bd1011c3f81019434f1d7712f300ce2acd757dda97d24e0b8594ea2cbc250e0f3bd3dc6af3ebeb8c3b7a94c9d87abe",
    "9442a33fb14acf6ef29204291f3923029e72a28184e2b26ef780ec659a61ed7289c826d47dd1e6d2068d742eb031482f90211ab454e50085",
    "dbaee088be1be6c565df79ae6441be10feaae25d5ec2e52afdd1c862ef07da0865f34066cbb0ecd03608b92ab0fbe0773e4c936ddada941b",
    "db462192282be3a5d6656fd06f24fac55d66ac7bbc0c593e25dd60a988c305f4c1c2cb901d3214ca136d09f506d65d264ccae54a8dbc2f2b",
    "7749047b83d5a8806733e196c7d41f96b40047d9b20450798066ce8facab990c477fbf266798a8c7441659e6a5bc7f8b15166cead7b5d7e2",
    "02736dbe4813e68d91dd32af120e272ee568d17837df1d9a4c3347fbee1ad33bf86f0a15bd4b7b806853525d2a09b69894af56cdcf003af2",
    "c0abd84ed6df6d2f207ea90751885eff3afffe9536901ae0aa93c8984f788169cab4b47709af9fe1837f27931dfd398eb828d9443fb005ef",
    "ec25aa589f41d1a15c3f630e8ce5d6ee0a6492a71415be8a35cdc72b3d0b6c8e99b0b0f350a0c65a7926ccdc34d5906b60e9a9906fdea9eb",
    "ce1f7700717b09a3aa97787b43ad5c79b314e85ff7cb997f2026a32ea3fc727cd19226da20aa8059451b28a9eccc2c7bf5870369f7f46d38",
    "e752773e76833829a899f80d9cc486a3b5fe8c5e90fa2bdf78d68b4e6e4b6bc84fc4178d38ff1ae311fcaef059742aeada899753dd2000ee",
    "8280ea22687b098d5365047afc1c2e11f5e23fc4de04cc34b2b1592cd7d8c7d4e5b53dfd56406212f414ac1165a76ebfffc0781b5eb2f7f1",
    "68dd78921df74c78aa360e93316dee3e65a7b6c682bb1b81016a2418970a5bf4f5662269f1f08f53531e3d2f6a4da7e54988b7ef1b513a1c",
    "d6dcbc7ae88390f7ab33d57c3d8746008a3d26dac4bc04591b1e7ce981cffc018d6a262b8bcd3eff4afd8b2de568751dfdcda7b46807d9b8",
    "2554778b4938a41af495c99c9ab9407d8807a74d75d76d9f3a94878025c391a6e55a6da2128a7e68c24d8052713bfefcee66619ee20439f9",
    "430cf5372d3f5f9887de86f49e47a46a5e9f092187eb6e0b3b13f041dd2dd87ae5df297855c7e7de5695538db0913c43ba6a4aaf2bcbd433",
    "cef88562869b6708b5e1c920a03de4a034c8d9db17c983ad8819d1e75b98043fae73a4dd71f5ca4ed694c73ed4202bbe805990366762bf4a",
    "51a573d0ff62994c84f46ae3b91ffb43de1060f43f1f6a5d29b1386ad3d24ffadd2f670f9f66e81b066611e908ad719907d791a4e3c86802",
    "b86385fc470b682d7e617131ae964d0c89c9a8516473facf6fbb34567a9078f5a131401ca0d644bb6242cd5323deae185c967fe936660e4a",
    "243c2d1dde0aec25190f451f0e3150153372a2a23ae75c4bf0fdc43f6d109c6e1411589ce07e9c50bce0fbd5765f5e255ce3d592508fb35c",
    "563b6aaa123ebed1f9e95327f310b893dba7ec8bb59fdb491526bca5219cd3592f9243cf7bd8c88040b28d0cdc16b0f5676f655543fcb5de",
    "69d2faab1ad474129eda7f145c3c86e6fc73e072b78a5d0f66a97de10d679c601cb460a48d20cd7ad1c61ab85315baabfc2636c0db1d86b8",
    "5cd95fed19afa0cfafa3ed2791d923dcfec9468dfbb9a82aa2619076b766d0a70e9794db01134d0bc8e0967be7fea67aed5d714aa8a14860",
    "7b91082ff102863301abdbbdc34024f11e6349cf08017021fc752cae43ae1bd1781732e15d16301145c0d1f6313e94b45900951fd67a581a",
    "7876a31a2abaa021be6dabf7ba1a94db5e31aa0a70163bfa3d1ae1d5b450b01d27df4e8e9a36728298cf4bd900c53e807f2501a1bf69a72f",
    "0f019441a76ab3044ef802527d8793a0c4eb383e465865de16627488b8cecff2081b9da0d0f4040d2f6f74859091a0000000000000000000",
    "00000000000000020a10181e27",
);
// record_digest = 6c4a7c83fb24e57fb16a820a6b46efeda0de02573d9a3a93402a8ffe18d9505a
// ed_key_id = 3097e2dee2cb4a34b53840cdb705aed71067c36f68db0e0f559c3f3fa043315f
// pq_key_id = c9b0d9b20fd7eb9762dae958d94ad98e7023d5926e61c352f32d33811c301daf
// envelope len = 3485

    #[test]
    fn a_hybrid_envelope_signed_by_the_host_tooling_verifies() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let ed_pub_vec = bm_hex(CROSSCHECK_ED_PUBLIC_HEX);
        let pq_public = bm_hex(CROSSCHECK_PQ_PUBLIC_HEX);
        let record = bm_hex(CROSSCHECK_RECORD_HEX);
        let envelope = bm_hex(CROSSCHECK_ENVELOPE_HEX);
        assert_eq!(ed_pub_vec.len(), PUBLIC_KEY_LEN);
        assert_eq!(pq_public.len(), ML_DSA_65_PUBLIC_KEY_LEN);
        let ed_pub: [u8; PUBLIC_KEY_LEN] =
            ed_pub_vec.try_into().expect("the Ed25519 public key is 32 bytes");

        bm_install_update_roots(&ed_pub, &pq_public, "f4-1-crosscheck");
        match verify_signed_boot_metadata_bytes(&record, &envelope) {
            BootMetadataOutcome::Verified(signed) => {
                assert_eq!(signed.record.generation, 42);
                assert_eq!(signed.record.policy_token, BootMetadataPolicyToken::Verified);
                assert_eq!(signed.policy, BootPolicy::Verified);
                assert_eq!(signed.protection, ProtectionLevel::Hybrid);
            }
            other => panic!(
                "the host-tooling-signed envelope must verify under this kernel's verifier, \
                 got {other:?}",
            ),
        }
        bm_remove_update_roots(&ed_pub, pq_key_id(&pq_public));
    }

}
