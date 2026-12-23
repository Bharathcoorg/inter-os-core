// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! RISC-V RAPP package parser and classical Ed25519 verifier.
//!
//! RAPP v2/v3/v4 are the kernel execution formats: a fixed-layout binary
//! container whose canonical Ed25519 signature covers every byte from the
//! signature field to the end of the payload, with the signature field itself
//! zeroed inside the signed message. This module is the RISC-V port of
//! `kernel/src/package/rapp.rs` (the x86 canonical parser), carrying the same
//! container layout, the same check ORDER and the same fail-closed refusals
//! as the AArch64 port (`kernel-aarch64/src/package/rapp.rs`):
//!
//! 1. structure and bounds (checked arithmetic everywhere; every offset that
//!    reaches the parser originates in attacker-controlled header bytes),
//! 2. payload digest recompute (core `Sha256`) against the header digest,
//! 3. revocation list (package id, then publisher key),
//! 4. the Ed25519 signature over the canonical message,
//! 5. the publisher trust store (a key the device owner never installed is
//!    untrusted, whatever else the container happens to contain),
//! 6. the manifest capability ladder, and the v3/v4 signed-section structure.
//!
//! WHAT IS DELIBERATELY DIFFERENT FROM x86:
//!
//! * **RAPP v5 is refused, not parsed.** A v5 container carries the versioned
//!   hybrid envelope (Ed25519 + ML-DSA) as a trailer, and the ML-DSA verifier
//!   needs far more stack than a kernel task's 16 KiB provides (`task.rs`
//!   `STACK_SIZE`; the same measurement that made the AArch64 OTA path answer
//!   `PqEnvelopeUnsupported`, see `kernel-aarch64/src/ota.rs` — this
//!   architecture has no OTA path yet, and the stack budget is the same).
//!   [`RappError::HybridEnvelopeUnsupported`] is therefore a distinct,
//!   explicit refusal raised at the version dispatch, before any v5 byte is
//!   interpreted: a v5 container is never silently accepted, never admitted on
//!   its classical half alone, and never mis-parsed as an earlier format. When
//!   the deep-stack execution path for the PQ verifier lands, this refusal is
//!   replaced by the envelope path — not by a fallback.
//! * **The architecture gate is a separate device-facing entry point.** x86
//!   keeps `arch_matches_device` out of `parse_rapp` and applies it at the
//!   install/syscall call sites. This port keeps `parse_rapp` byte-faithful to
//!   that order and exposes [`verify_rapp_for_device`], which is
//!   `parse_rapp` plus the arch gate — the single call the future package-install
//!   syscall must use, so the gate cannot be forgotten at a call site.
//! * **The trust store is durable, on the x86 kinds.** x86 persists the CRL
//!   and the publisher trust roots in journal kinds 2 and 3; RISC-V pins the
//!   same split ([`JOURNAL_KIND_PUBLISHER_CRL`] = 2,
//!   [`JOURNAL_KIND_PUBLISHER_TRUST`] = 3), both free on this architecture,
//!   and reuses the x86 `RVK1`/`TRS1` record formats byte for byte, so one
//!   record shape describes a publisher root or a revocation on every
//!   architecture. The decision rules (revocation always wins over trust; no
//!   compiled-in root) are the x86 rules, and the fail-closed rules are the
//!   Step 4 registry's: a corrupt or unreadable image restores nothing, latches
//!   durable trust mutations off for the boot, and is never silently
//!   overwritten. The one deliberate deviation from x86: x86's
//!   unauthenticated-console verb falls back to an in-memory grant when the
//!   journal refuses the commit; the RISC-V owner path is strictly fail-closed
//!   (see the `input_queue` trust verbs), because this architecture has no host
//!   test harness that needs the fallback and a boot-only root reported as
//!   `TRUSTED` would mislead the owner on a device with no media.
//! * **The v3/v4 signed section is validated structurally, not decoded into
//!   registry types.** The dependency and intent tables are checked with the
//!   x86 parser's own bounds, UTF-8 and identifier rules, and their exact
//!   consumption is required, but they are not turned into `Dependency` /
//!   `IntentDeclaration` values: those types, the capability policy and the
//!   registry arrive with the RISC-V package registry (a later dispatch). A
//!   container whose section does not match the x86 grammar is refused here
//!   exactly as x86 would refuse it.
//!
//! WHAT THIS MODULE IS NOT YET: an installer. Nothing here writes the package
//! registry, the blob store or any syscall surface. [`verify_rapp_for_device`]
//! is the callable verifier the future package-install capability (41) path
//! builds on.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use spin::Mutex;

use interos_kernel_core::crypto::{Sha256, SHA256_DIGEST_LENGTH};
use interos_kernel_core::package::rapp::is_valid_package_id;
use interos_kernel_core::storage::persistent::{self, PersistentError};

/// The four bytes every RAPP container opens with.
pub const RAPP_MAGIC: &[u8; 4] = b"RAPP";
/// The classical kernel execution format this parser admits.
pub const RAPP_FORMAT_VERSION: u16 = 2;
pub const RAPP_FORMAT_VERSION_V3: u16 = 3;
pub const RAPP_FORMAT_VERSION_V4: u16 = 4;
/// The hybrid (Ed25519 + ML-DSA) format. Refused on this architecture; see the
/// module documentation.
pub const RAPP_FORMAT_VERSION_V5: u16 = 5;
/// The size of the v2 header.
pub const RAPP_HEADER_SIZE: usize = 0xB4;
/// The size of the v3/v4 header (the v2 header plus the signed-section length).
pub const RAPP_V3_HEADER_SIZE: usize = 0xB8;
/// The size of the v5 header. Named so the refusal self-test can build a
/// full-size v5 container and prove the refusal is the version dispatch and
/// not a short-buffer accident.
pub const RAPP_V5_HEADER_SIZE: usize = 0xDC;
/// The largest number of dependency entries one v3/v4 signed section may carry.
pub const RAPP_MAX_DEPENDENCIES: usize = 32;
/// The largest number of intent entries one v4 signed section may carry.
pub const RAPP_MAX_INTENTS: usize = 64;
/// The largest length of one intent's value.
pub const RAPP_MAX_INTENT_VALUE_LEN: usize = 96;
/// The offset of the signature field inside the header.
pub const RAPP_SIGNATURE_OFFSET: usize = 0x70;
/// The size of the classical Ed25519 signature field.
pub const RAPP_SIGNATURE_SIZE: usize = 64;
/// The largest id on the contiguous manifest capability ladder.
///
/// WHY the ladder has holes: ids 33..=39 and 43 are audited per-app grants,
/// consent-gated authority or authority with no consumer, so a signed manifest
/// must not be a second route to any of them. This states the same bound the
/// parser enforces as the literal `1..=32` (the security contracts read that
/// literal out of the x86 source; the RISC-V port keeps the literal for the
/// same reason and this constant names it for the code that needs the set).
pub const RAPP_CONTIGUOUS_CAPABILITY_ID_MAX: u16 = 32;
/// The manifest capability ids declared after the contiguous ladder: 40
/// (ai.resource_discovery), 41 (package.install) and 42 (surface.create). 41
/// stays platform-publisher-gated because the package registry is device-wide
/// state.
pub const RAPP_EXTENSION_CAPABILITY_IDS: [u16; 3] = [40, 41, 42];

/// Manifest authorities that cross the ordinary publisher sandbox.
///
/// WHY this list is the x86 list: raw storage (11) bypasses the VFS; global
/// control (18), camera control (22) and cross-task surface capture (27)
/// bypass their app-facing consent boundaries; NetworkSocket/Send/Receive
/// (12/13/14) are netd's data-plane authority; and PackageInstall (41) writes
/// the device-wide package registry. Enforcement arrives with the future
/// install path; the rule is stated here so the parser's manifest and the
/// future gate read one table.
pub const fn requires_platform_publisher(id: u16) -> bool {
    matches!(id, 11 | 12 | 13 | 14 | 18 | 22 | 27 | 41)
}

/// Publisher identities that may hold system platform authority.
///
/// WHY an explicit allowlist and a delimited namespace rather than a bare
/// prefix: `org.interos` as a prefix also matches `org.interos-evil`, so the
/// two fixed identities are matched exactly and the namespace test carries the
/// separating dot. Copied in enforcement from the x86 revocation module.
pub const SYSTEM_PUBLISHER_IDENTITIES: [&str; 2] = ["system", "platform"];

/// The delimited namespace reserved for first-party InterOS publishers.
pub const SYSTEM_PUBLISHER_NAMESPACE: &str = "org.interos.";

/// Returns true if `publisher` names a platform publisher.
pub fn is_system_publisher_identity(publisher: &str) -> bool {
    SYSTEM_PUBLISHER_IDENTITIES.contains(&publisher)
        || publisher.starts_with(SYSTEM_PUBLISHER_NAMESPACE)
}

/// Which instruction set a container was built for.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RappArch {
    X86_64 = 0,
    Aarch64 = 1,
    Riscv64 = 2,
    Wasm = 3,
}

impl RappArch {
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            0 => Some(Self::X86_64),
            1 => Some(Self::Aarch64),
            2 => Some(Self::Riscv64),
            3 => Some(Self::Wasm),
            _ => None,
        }
    }
}

/// Whether a manifest's architecture can execute on this kernel.
///
/// WHY Wasm always matches: it is architecture-independent and runs in the
/// browser, so it remains admissible on every native target.
pub fn arch_matches_device(arch: RappArch) -> bool {
    match arch {
        RappArch::Wasm => true,
        RappArch::X86_64 => cfg!(target_arch = "x86_64"),
        RappArch::Aarch64 => cfg!(target_arch = "aarch64"),
        RappArch::Riscv64 => cfg!(target_arch = "riscv64"),
    }
}

/// The protection this device admitted for a verified container.
///
/// WHY a local one-variant enum and not the x86 `ProtectionLevel`: the device
/// reports what it actually verified, and on RISC-V today the only verifiable
/// protection is the classical Ed25519 signature — a v5 container that would
/// report a hybrid level is refused before it reaches a manifest. The enum
/// exists so a future deep-stack PQ path widens this set without changing the
/// manifest's shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    /// One classical Ed25519 signature over the canonical message; nothing
    /// post-quantum was verified or admitted.
    ClassicalOnly,
}

/// The parser/verifier refusal vocabulary.
///
/// WHY the variants mirror the x86 set: a refusal name is a token the boot
/// self-test, the future install syscall and any cross-arch contract test read,
/// and a renamed variant would silently turn a pinned assertion into a miss.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RappError {
    BufferTooShort,
    InvalidMagic,
    UnsupportedVersion,
    UnsupportedArch,
    InvalidPackageId,
    InvalidPublisherKey,
    DigestMismatch,
    SignatureInvalid,
    PublisherUntrusted,
    PublisherRevoked,
    PackageRevoked,
    PayloadOverflow,
    UnknownCapability,
    TooManyCapabilities,
    InvalidPayload,
    InvalidDependency,
    TooManyDependencies,
    TooManyIntents,
    InvalidIntent,
    /// The container is a RAPP v5 hybrid (Ed25519 + ML-DSA) package, and this
    /// architecture cannot verify the post-quantum half: the ML-DSA verifier
    /// exceeds the 16 KiB kernel task stack (the same refusal the AArch64 OTA
    /// path gives as `PqEnvelopeUnsupported`). The classical half is never
    /// accepted as a substitute for the missing one.
    HybridEnvelopeUnsupported,
}

impl RappError {
    /// The refusal, in a stable greppable token for the serial console.
    pub fn reason_token(&self) -> &'static str {
        match self {
            RappError::BufferTooShort => "buffer_too_short",
            RappError::InvalidMagic => "invalid_magic",
            RappError::UnsupportedVersion => "unsupported_version",
            RappError::UnsupportedArch => "unsupported_arch",
            RappError::InvalidPackageId => "invalid_package_id",
            RappError::InvalidPublisherKey => "invalid_publisher_key",
            RappError::DigestMismatch => "digest_mismatch",
            RappError::SignatureInvalid => "signature_invalid",
            RappError::PublisherUntrusted => "publisher_untrusted",
            RappError::PublisherRevoked => "publisher_revoked",
            RappError::PackageRevoked => "package_revoked",
            RappError::PayloadOverflow => "payload_overflow",
            RappError::UnknownCapability => "unknown_capability",
            RappError::TooManyCapabilities => "too_many_capabilities",
            RappError::InvalidPayload => "invalid_payload",
            RappError::InvalidDependency => "invalid_dependency",
            RappError::TooManyDependencies => "too_many_dependencies",
            RappError::TooManyIntents => "too_many_intents",
            RappError::InvalidIntent => "invalid_intent",
            RappError::HybridEnvelopeUnsupported => "hybrid_envelope_unsupported",
        }
    }
}

/// The journal record kinds the device trust state commits to on this
/// architecture.
///
/// Kind 2 carries the revocation-list (`RVK1`) image and kind 3 carries the
/// publisher trust-root (`TRS1`) image — the same split and the same kinds the
/// x86 trust store uses (`kernel/src/package/revocation.rs`), and both are free
/// on RISC-V: this architecture uses kind 1 for the package registry
/// (`registry::JOURNAL_KIND_PACKAGE_REGISTRY`), kind 4 for the VFS DTA1
/// snapshot (`src/vfs.rs`), kind 5 for the package blob store
/// (`src/package.rs`) and kind 9 for the verified-boot rollback floor
/// (`src/storage.rs`). The core journal pins every kind to its own two-slot
/// pair, so a kind-2 or kind-3 image can never be overwritten by, or clobber,
/// any other RISC-V record. The kinds are declared as greppable constants so
/// the allocation is one fact, not two magic bytes.
pub const JOURNAL_KIND_PUBLISHER_CRL: u8 = 2;
/// The journal kind owning the publisher trust-root image (see above).
pub const JOURNAL_KIND_PUBLISHER_TRUST: u8 = 3;

/// The four bytes every revocation-list image opens with (the x86 magic).
pub const CRL_MAGIC: &[u8; 4] = b"RVK1";
/// The four bytes every publisher trust-root image opens with (the x86 magic).
pub const TRUST_MAGIC: &[u8; 4] = b"TRS1";

/// Largest number of records each image holds — the x86 trust store's
/// `MAX_PERSISTED_RECORDS`, so a store that fits here fits the x86-shaped
/// journal record.
const MAX_PERSISTED_RECORDS: usize = 24;
/// Fixed bytes of one `RVK1` revocation record (the x86 layout): the 32-byte
/// target slot, the reason/kind byte, the 8-byte epoch, the 32-byte issuer slot
/// and the 32 reserved bytes.
const CRL_RECORD_SIZE: usize = 32 + 1 + 8 + 32 + 32; // 105
/// Fixed bytes of one `TRS1` trust-root record (the x86 layout): the 32-byte
/// key and the 32-byte NUL-padded publisher slot.
const TRUST_RECORD_SIZE: usize = 32 + 32; // 64
/// The largest trust-root image this build commits (header + every record).
const TRUST_IMAGE_CAPACITY: usize = 5 + MAX_PERSISTED_RECORDS * TRUST_RECORD_SIZE;
/// The largest CRL image this build commits.
const CRL_IMAGE_CAPACITY: usize = 5 + MAX_PERSISTED_RECORDS * CRL_RECORD_SIZE;

/// Why a package or key was revoked. The discriminants are the wire values of
/// the `RVK1` record's reason byte, identical to the x86 enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationReason {
    KeyCompromised = 1,
    MaliciousBehavior = 2,
    SupersededByRotation = 3,
    Expired = 4,
}

impl RevocationReason {
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::KeyCompromised),
            2 => Some(Self::MaliciousBehavior),
            3 => Some(Self::SupersededByRotation),
            4 => Some(Self::Expired),
            _ => None,
        }
    }
}

/// One revocation record: the reason, the epoch and the issuer recorded
/// alongside the revoked target.
///
/// WHY there is no `target_id` field — the one deliberate record deviation from
/// x86, whose record carries a redundant `target_id` string: this store keeps
/// revocations in maps keyed by the target itself, so the target is the key and
/// a second copy of it could only ever disagree with the key. The wire format
/// still carries the target slot byte for byte (filled from the map key), so an
/// `RVK1` image is layout-identical to x86's.
#[derive(Debug, Clone)]
pub struct RevocationRecord {
    pub reason: RevocationReason,
    pub revoked_at_epoch: u64,
    pub issuer: String,
}

/// Copies `value` into a 32-byte zero-padded slot without splitting a UTF-8
/// code point (the x86 trust-image slot writer).
fn write_fixed_utf8_slot(slot: &mut [u8], value: &str) {
    slot.fill(0);
    let bytes = value.as_bytes();
    let mut n = bytes.len().min(32);
    while n > 0 && !value.is_char_boundary(n) {
        n -= 1;
    }
    slot[..n].copy_from_slice(&bytes[..n]);
}

/// A short, stable name for a publisher key (the x86 helper, same shape): the
/// first eight key bytes in hex.
///
/// WHY THE NAME IS DERIVED FROM THE KEY: a boot or console line that names a
/// key must name that key's own identity, and a full 32-byte hex string on a
/// serial line is noise the owner cannot compare by eye.
pub fn publisher_fingerprint(key: &[u8; 32]) -> String {
    let mut out = String::with_capacity(16);
    for byte in key.iter().take(8) {
        out.push_str(&format!("{:02X}", byte));
    }
    out
}

/// The outcome of the boot restore of one durable trust image.
///
/// WHY the variant names are the registry's (`super::registry::RegistryRestoreStatus`)
/// : one contract reads the same restore vocabulary on both halves of the
/// package subsystem, and `CorruptRecord`/`StorageError` are the x86 fail-closed
/// pattern this port mirrors — the image's contents restore nothing, and
/// durable trust mutations latch off for the boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustRestoreStatus {
    /// A well-formed image was committed and is now the trust state.
    Restored,
    /// No image has ever been committed on this device (or no device is bound).
    Absent,
    /// An image is committed but could not be decoded; the image's contents
    /// restore nothing and durable trust mutations are latched off.
    CorruptRecord,
    /// An image is committed but the journal could not serve the read; the
    /// image's contents restore nothing and durable trust mutations are latched
    /// off.
    StorageError,
}

/// The device's publisher trust store and revocation list.
///
/// WHY this starts empty and grants nothing by itself: a trust root that ships
/// inside the image is a root that trusts every package signed with the
/// matching private key on every device that ships it. Trust comes only from
/// an installation the device owner performed (the journalled `trust_key`
/// path), and an unknown publisher is untrusted. The decision rules are the
/// x86 rules: revocation always wins over trust, and a trusted key still has
/// to pass the digest, the signature and the capability policy.
///
/// WHY the store is durable: roots and revocations the owner installed are
/// journalled (kind 3 `TRS1`, kind 2 `RVK1`) and restored at boot before any
/// lifecycle or registry surface runs, so an update to an installed package is
/// refused by a *missing* root only when the owner never installed one — never
/// because a reboot forgot one. The restore is fail-closed: a corrupt or
/// unreadable image restores nothing, latches [`PublisherTrustStore::is_media_unreadable`]
/// and is never silently overwritten.
#[derive(Debug)]
pub struct PublisherTrustStore {
    /// Publisher public keys the owner of this device installed, each with the
    /// publisher identity recorded alongside it. The only trust root there is.
    trusted_keys: BTreeMap<[u8; 32], String>,
    /// Package ids on the revocation list, with the record the owner's
    /// revocation carried.
    revoked_packages: BTreeMap<String, RevocationRecord>,
    /// Publisher public keys on the revocation list, with the record.
    revoked_keys: BTreeMap<[u8; 32], RevocationRecord>,
    /// Latched when a boot restore found an image it could not read: every
    /// durable trust mutation is then refused, so the unreadable image is never
    /// silently replaced. Reads stay fail-closed — an empty store trusts nobody.
    trust_unreadable: bool,
}

impl PublisherTrustStore {
    pub const fn new() -> Self {
        Self {
            trusted_keys: BTreeMap::new(),
            revoked_packages: BTreeMap::new(),
            revoked_keys: BTreeMap::new(),
            trust_unreadable: false,
        }
    }

    /// True when a boot restore latched durable trust mutations off (an
    /// unreadable kind-2 or kind-3 image). The lifecycle self-test consults
    /// this before touching the trust images.
    pub fn is_media_unreadable(&self) -> bool {
        self.trust_unreadable
    }

    /// Records a publisher key in the trust store, in memory only.
    ///
    /// WHY this is the state transition and not the public entry point: the
    /// journalled, owner-facing [`PublisherTrustStore::trust_key`] (with its
    /// platform-identity refusal and its journal rollback) wraps this transition
    /// and fails closed when the journal refuses the commit. The in-memory half
    /// exists so the boot self-tests can exercise the decision rules on a store
    /// whose journal commit they must not make, exactly as the x86 registry's
    /// in-memory half serves its tests.
    pub fn grant_trust_root(&mut self, key: [u8; 32], publisher: &str) -> Result<(), &'static str> {
        if !self.trusted_keys.contains_key(&key) && self.trusted_keys.len() >= MAX_PERSISTED_RECORDS {
            return Err("publisher trust store is full");
        }
        self.trusted_keys.insert(key, publisher.to_string());
        Ok(())
    }

    /// Places a package id on the revocation list in memory (the x86
    /// `place_package_on_crl` half of the split).
    ///
    /// WHY the mutation is separate from the journalled
    /// [`PublisherTrustStore::revoke_package`]: a revocation the journal refused
    /// must leave no trace, and the boot self-tests must be able to exercise
    /// "revocation wins over trust" without committing a durable revocation
    /// they would then have to undo.
    pub(crate) fn place_package_on_crl(
        &mut self,
        package_id: &str,
        reason: RevocationReason,
        epoch: u64,
        issuer: &str,
    ) -> Result<(), &'static str> {
        if !self.revoked_packages.contains_key(package_id) && self.crl_is_full() {
            return Err("package revocation registry is full");
        }
        self.revoked_packages.insert(
            package_id.to_string(),
            RevocationRecord {
                reason,
                revoked_at_epoch: epoch,
                issuer: issuer.to_string(),
            },
        );
        Ok(())
    }

    /// Places a publisher key on the revocation list in memory (the x86
    /// `place_key_on_crl` half of the split). See [`Self::place_package_on_crl`]
    /// for why the two halves are split.
    pub(crate) fn place_key_on_crl(
        &mut self,
        key: &[u8; 32],
        reason: RevocationReason,
        epoch: u64,
        issuer: &str,
    ) -> Result<(), &'static str> {
        if !self.revoked_keys.contains_key(key) && self.crl_is_full() {
            return Err("key revocation registry is full");
        }
        self.revoked_keys.insert(
            *key,
            RevocationRecord {
                reason,
                revoked_at_epoch: epoch,
                issuer: issuer.to_string(),
            },
        );
        Ok(())
    }

    /// Whether the revocation list has no room for one more record. WHY the two
    /// kinds of record are counted together: the image holds
    /// `MAX_PERSISTED_RECORDS` records in all, packages first and keys in what
    /// is left, so a registry that filled each kind against that budget on its
    /// own would hold twice as many records as the image can carry — and a
    /// revoked publisher key that is gone at the next reboot is a publisher key
    /// that is trusted again (the x86 rule).
    fn crl_is_full(&self) -> bool {
        self.revoked_packages
            .len()
            .saturating_add(self.revoked_keys.len())
            >= MAX_PERSISTED_RECORDS
    }

    /// Installs a publisher public key into the device trust store, on behalf
    /// of the owner of the device, and journals it (the x86 `trust_key`).
    ///
    /// WHY this is the only way a publisher becomes trusted durably: the OS
    /// ships no public key of its own, so a trust root exists on a device only
    /// because the owner installed it here. The record is journalled on kind 3,
    /// so it survives a reboot, and it is rolled back when the journal refuses
    /// the commit rather than leaving behind a root the device cannot explain.
    ///
    /// WHY a platform identity is refused here: the console that reaches this
    /// function is not an authenticated provisioning channel, so it must not be
    /// able to mint device-wide administration (capability 18). Platform
    /// authority has to come from a channel that can prove it is the platform.
    ///
    /// WHY the latch is refused here and not silently retried: a device whose
    /// trust image could not be read at boot must not let a later mutation
    /// replace that image — the unreadable image is evidence, and overwriting
    /// it would destroy the only record that the device's trust state was
    /// compromised or damaged.
    ///
    /// This method intentionally has no userspace syscall wrapper: granting a
    /// publisher root is the device owner's act, not an application authority.
    pub fn trust_key(&mut self, key: [u8; 32], publisher: &str) -> Result<(), &'static str> {
        if self.trust_unreadable {
            return Err("trust image unreadable; durable trust mutations are refused");
        }
        if is_system_publisher_identity(publisher) {
            return Err("platform publisher authority requires an authenticated provisioning channel");
        }
        let previous = self.trusted_keys.get(&key).cloned();
        self.grant_trust_root(key, publisher)?;
        if self.persist_trusted_keys().is_err() {
            match previous {
                Some(old) => {
                    self.trusted_keys.insert(key, old);
                }
                None => {
                    self.trusted_keys.remove(&key);
                }
            }
            return Err("failed to persist publisher trust root");
        }
        Ok(())
    }

    /// Places a publisher key on the device's revocation list and journals the
    /// list (the x86 `revoke_key`).
    ///
    /// WHY the journal commit runs after the in-memory placement and rolls it
    /// back on refusal: a revocation the journal refused must leave no trace,
    /// and a revocation reported as done that is gone at the next reboot is a
    /// publisher key that is trusted again.
    pub fn revoke_key(
        &mut self,
        key: &[u8; 32],
        reason: RevocationReason,
        epoch: u64,
        issuer: &str,
    ) -> Result<(), &'static str> {
        if self.trust_unreadable {
            return Err("trust image unreadable; durable trust mutations are refused");
        }
        let previous = self.revoked_keys.get(key).cloned();
        self.place_key_on_crl(key, reason, epoch, issuer)?;
        if self.persist_crl().is_err() {
            match previous {
                Some(old) => {
                    self.revoked_keys.insert(*key, old);
                }
                None => {
                    self.revoked_keys.remove(key);
                }
            }
            return Err("failed to persist key revocation");
        }
        crate::println!(
            "[REVOCATION] Key 0x{:02X}{:02X}... placed on CRL (Reason: {:?}).",
            key[0],
            key[1],
            reason
        );
        Ok(())
    }

    /// Places a package id on the device's revocation list and journals the
    /// list (the x86 `revoke_package`).
    pub fn revoke_package(
        &mut self,
        package_id: &str,
        reason: RevocationReason,
        epoch: u64,
        issuer: &str,
    ) -> Result<(), &'static str> {
        if self.trust_unreadable {
            return Err("trust image unreadable; durable trust mutations are refused");
        }
        if package_id.is_empty()
            || package_id.as_bytes().len() > RAPP_MAX_PACKAGE_ID_LEN
            || package_id.as_bytes().contains(&0)
        {
            return Err("package id exceeds revocation slot capacity");
        }
        let previous = self.revoked_packages.get(package_id).cloned();
        self.place_package_on_crl(package_id, reason, epoch, issuer)?;
        if self.persist_crl().is_err() {
            match previous {
                Some(old) => {
                    self.revoked_packages.insert(package_id.to_string(), old);
                }
                None => {
                    self.revoked_packages.remove(package_id);
                }
            }
            return Err("failed to persist package revocation");
        }
        crate::println!(
            "[REVOCATION] Package '{}' placed on CRL (Reason: {:?}).",
            package_id,
            reason
        );
        Ok(())
    }

    pub fn is_package_revoked(&self, package_id: &str) -> bool {
        self.revoked_packages.contains_key(package_id)
    }

    pub fn is_key_revoked(&self, key: &[u8; 32]) -> bool {
        self.revoked_keys.contains_key(key)
    }

    /// True only for a key the owner installed and that is not revoked.
    ///
    /// WHY there is no built-in root: see the struct documentation. A key that
    /// is simultaneously trusted and revoked is refused — revocation always
    /// wins.
    pub fn is_key_trusted(&self, key: &[u8; 32]) -> bool {
        if self.is_key_revoked(key) {
            return false;
        }
        self.trusted_keys.contains_key(key)
    }

    /// The publisher identity recorded with an installed trust root.
    pub fn trusted_publisher(&self, key: &[u8; 32]) -> Option<&str> {
        if !self.is_key_trusted(key) {
            return None;
        }
        self.trusted_keys.get(key).map(|publisher| publisher.as_str())
    }

    /// The number of installed trust roots.
    pub fn trusted_key_count(&self) -> usize {
        self.trusted_keys.len()
    }

    /// The number of CRL entries (revoked packages plus revoked keys).
    pub fn crl_entry_count(&self) -> usize {
        self.revoked_packages.len().saturating_add(self.revoked_keys.len())
    }

    /// Visits every installed trust root (key, publisher), in key order — the
    /// boot reporting and the durability self-test read the store without
    /// exposing the map.
    pub fn for_each_trusted_root(&self, mut visit: impl FnMut([u8; 32], &str)) {
        for (key, publisher) in self.trusted_keys.iter() {
            visit(*key, publisher.as_str());
        }
    }

    /// Visits every revoked publisher key (key, record), in key order.
    pub fn for_each_revoked_key(&self, mut visit: impl FnMut([u8; 32], &RevocationRecord)) {
        for (key, record) in self.revoked_keys.iter() {
            visit(*key, record);
        }
    }

    /// Visits every revoked package id (id, record), in id order.
    pub fn for_each_revoked_package(&self, mut visit: impl FnMut(&str, &RevocationRecord)) {
        for (id, record) in self.revoked_packages.iter() {
            visit(id.as_str(), record);
        }
    }

    // ---------------------------------------------------------------- journal

    /// Journals the publisher trust roots to kind 3 as a `TRS1` image.
    ///
    /// WHY the image is built and refused before anything is written: a journal
    /// that holds fewer roots than the store does is a trust store whose roots
    /// are lost at the next reboot, and the owner would have to re-provision
    /// them. The refusal arrives before the commit, so the caller's rollback
    /// runs and the installation is reported as the failure it is.
    fn persist_trusted_keys(&self) -> Result<(), ()> {
        if self.trust_unreadable {
            return Err(());
        }
        if self.trusted_keys.len() > MAX_PERSISTED_RECORDS {
            return Err(());
        }
        let mut buf = [0u8; TRUST_IMAGE_CAPACITY];
        buf[0..4].copy_from_slice(TRUST_MAGIC);
        buf[4] = self.trusted_keys.len() as u8;
        let mut pos = 5usize;
        for (key, publisher) in self.trusted_keys.iter() {
            if pos + TRUST_RECORD_SIZE > buf.len() {
                return Err(());
            }
            buf[pos..pos + 32].copy_from_slice(key);
            pos += 32;
            write_fixed_utf8_slot(&mut buf[pos..pos + 32], publisher);
            pos += 32;
        }
        persistent::commit_kind(&buf[..pos], JOURNAL_KIND_PUBLISHER_TRUST)
            .map(|_| ())
            .map_err(|_| ())
    }

    /// Journals the revocation list to kind 2 as an `RVK1` image.
    ///
    /// WHY the two kinds of record share one budget and the count is compared
    /// with what was written (the x86 rule): a record that did not reach the
    /// image is a revocation that did not happen, and a revocation reported as
    /// done that is gone at the next reboot is a publisher key that is trusted
    /// again — the one outcome this list exists to prevent.
    fn persist_crl(&self) -> Result<(), ()> {
        if self.trust_unreadable {
            return Err(());
        }
        let total = self
            .revoked_packages
            .len()
            .saturating_add(self.revoked_keys.len());
        if total > MAX_PERSISTED_RECORDS {
            return Err(());
        }
        let mut buf = [0u8; CRL_IMAGE_CAPACITY];
        buf[0..4].copy_from_slice(CRL_MAGIC);
        let mut pos = 5usize;
        let mut count = 0usize;

        for (id, rec) in self
            .revoked_packages
            .iter()
            .take(MAX_PERSISTED_RECORDS)
        {
            if pos + CRL_RECORD_SIZE > buf.len() {
                break;
            }
            let idb = id.as_bytes();
            if idb.is_empty() || idb.len() > RAPP_MAX_PACKAGE_ID_LEN || idb.contains(&0) {
                return Err(());
            }
            buf[pos..pos + 32].fill(0);
            buf[pos..pos + idb.len()].copy_from_slice(idb);
            pos += 32;
            buf[pos] = rec.reason as u8;
            pos += 1;
            buf[pos..pos + 8].copy_from_slice(&rec.revoked_at_epoch.to_le_bytes());
            pos += 8;
            write_fixed_utf8_slot(&mut buf[pos..pos + 32], &rec.issuer);
            pos += 32;
            buf[pos..pos + 32].fill(0);
            pos += 32;
            count += 1;
        }

        for (key, rec) in self
            .revoked_keys
            .iter()
            .take(MAX_PERSISTED_RECORDS.saturating_sub(count))
        {
            if pos + CRL_RECORD_SIZE > buf.len() {
                break;
            }
            buf[pos..pos + 32].copy_from_slice(key);
            pos += 32;
            buf[pos] = 0x80 | rec.reason as u8;
            pos += 1;
            buf[pos..pos + 8].copy_from_slice(&rec.revoked_at_epoch.to_le_bytes());
            pos += 8;
            write_fixed_utf8_slot(&mut buf[pos..pos + 32], &rec.issuer);
            pos += 32;
            buf[pos..pos + 32].fill(0);
            pos += 32;
            count += 1;
        }

        if count != total {
            return Err(());
        }

        buf[4] = count as u8;
        persistent::commit_kind(&buf[..pos], JOURNAL_KIND_PUBLISHER_CRL)
            .map(|_| ())
            .map_err(|_| ())
    }

    // ---------------------------------------------------------------- restore

    /// Reads the newest kind-3 image and makes it the trust-root store. Called
    /// once at boot, after the journal device is bound and before any
    /// lifecycle or registry surface runs. Fail-closed: a corrupt or unreadable
    /// image restores nothing, latches durable trust mutations off, and is
    /// never silently overwritten.
    pub fn restore_trust_roots(&mut self) -> TrustRestoreStatus {
        let mut buf = vec![0u8; super::PACKAGE_RECORD_CAPACITY];
        let loaded =
            match persistent::load_latest_kind(&mut buf, JOURNAL_KIND_PUBLISHER_TRUST) {
                Ok(loaded) => loaded,
                Err(PersistentError::Unavailable) => return TrustRestoreStatus::Absent,
                Err(_) => {
                    self.trust_unreadable = true;
                    return TrustRestoreStatus::StorageError;
                }
            };
        let Some((_generation, len)) = loaded else {
            return TrustRestoreStatus::Absent;
        };
        match Self::decode_trust_image(&buf[..len]) {
            Some(restored) => {
                self.trusted_keys = restored;
                TrustRestoreStatus::Restored
            }
            None => {
                self.trust_unreadable = true;
                TrustRestoreStatus::CorruptRecord
            }
        }
    }

    /// Reads the newest kind-2 image and makes it the revocation list. Called
    /// once at boot beside [`Self::restore_trust_roots`], with the same
    /// fail-closed rules. A corrupt CRL image restores nothing: the revocations
    /// it carried are lost at the next reboot, which is why the latch refuses
    /// further durable mutations and why the journal's crash-consistent
    /// recovery (two-slot pair, keyed tag, last committed generation wins)
    /// exists to make that corruption rare.
    pub fn restore_crl(&mut self) -> TrustRestoreStatus {
        let mut buf = vec![0u8; super::PACKAGE_RECORD_CAPACITY];
        let loaded =
            match persistent::load_latest_kind(&mut buf, JOURNAL_KIND_PUBLISHER_CRL) {
                Ok(loaded) => loaded,
                Err(PersistentError::Unavailable) => return TrustRestoreStatus::Absent,
                Err(_) => {
                    self.trust_unreadable = true;
                    return TrustRestoreStatus::StorageError;
                }
            };
        let Some((_generation, len)) = loaded else {
            return TrustRestoreStatus::Absent;
        };
        match Self::decode_crl_image(&buf[..len]) {
            Some((packages, keys)) => {
                self.revoked_packages = packages;
                self.revoked_keys = keys;
                TrustRestoreStatus::Restored
            }
            None => {
                self.trust_unreadable = true;
                TrustRestoreStatus::CorruptRecord
            }
        }
    }

    /// Decodes a whole `TRS1` image with exact validation. Any deviation —
    /// length, magic, count, trailing bytes, invalid UTF-8 in a publisher slot —
    /// is a refusal, not a repair: this writer never produces such an image, so
    /// one that decodes this way did not come from a trustworthy writer.
    fn decode_trust_image(buf: &[u8]) -> Option<BTreeMap<[u8; 32], String>> {
        if buf.len() < 5 || &buf[..4] != TRUST_MAGIC {
            return None;
        }
        let count = buf[4] as usize;
        if count > MAX_PERSISTED_RECORDS {
            return None;
        }
        if buf.len() != 5 + count * TRUST_RECORD_SIZE {
            return None;
        }
        let mut restored = BTreeMap::new();
        let mut pos = 5usize;
        for _ in 0..count {
            let mut key = [0u8; 32];
            key.copy_from_slice(&buf[pos..pos + 32]);
            pos += 32;
            let raw = &buf[pos..pos + 32];
            let end = raw.iter().position(|b| *b == 0).unwrap_or(32);
            let publisher = core::str::from_utf8(&raw[..end]).ok()?.to_string();
            pos += 32;
            restored.insert(key, publisher);
        }
        debug_assert_eq!(pos, buf.len());
        Some(restored)
    }

    /// Decodes a whole `RVK1` image with exact validation (the x86 grammar:
    /// package records first, then key records flagged with `0x80`; a reason
    /// byte outside 1..=4, an empty package target, invalid UTF-8 or trailing
    /// bytes is a refusal).
    fn decode_crl_image(
        buf: &[u8],
    ) -> Option<(BTreeMap<String, RevocationRecord>, BTreeMap<[u8; 32], RevocationRecord>)> {
        if buf.len() < 5 || &buf[..4] != CRL_MAGIC {
            return None;
        }
        let count = buf[4] as usize;
        if count > MAX_PERSISTED_RECORDS {
            return None;
        }
        if buf.len() != 5 + count * CRL_RECORD_SIZE {
            return None;
        }
        let mut packages = BTreeMap::new();
        let mut keys = BTreeMap::new();
        let mut pos = 5usize;
        for _ in 0..count {
            let target = &buf[pos..pos + 32];
            let target_len = target.iter().position(|b| *b == 0).unwrap_or(32);
            pos += 32;
            let kind = buf[pos];
            pos += 1;
            let epoch = u64::from_le_bytes([
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
                buf[pos + 4],
                buf[pos + 5],
                buf[pos + 6],
                buf[pos + 7],
            ]);
            pos += 8;
            let issuer_raw = &buf[pos..pos + 32];
            let issuer_len = issuer_raw.iter().position(|b| *b == 0).unwrap_or(32);
            let issuer = core::str::from_utf8(&issuer_raw[..issuer_len])
                .ok()?
                .to_string();
            pos += 32;
            pos += 32; // reserved
            let reason = RevocationReason::from_byte(kind & 0x7F)?;
            if kind & 0x80 == 0 {
                if target_len == 0 {
                    return None;
                }
                let id = core::str::from_utf8(&target[..target_len]).ok()?.to_string();
                packages.insert(
                    id.clone(),
                    RevocationRecord {
                        reason,
                        revoked_at_epoch: epoch,
                        issuer,
                    },
                );
            } else {
                let mut key = [0u8; 32];
                key.copy_from_slice(target);
                keys.insert(
                    key,
                    RevocationRecord {
                        reason,
                        revoked_at_epoch: epoch,
                        issuer,
                    },
                );
            }
        }
        debug_assert_eq!(pos, buf.len());
        Some((packages, keys))
    }

    /// The clean empty `TRS1` image: the magic and a zero root count. WHY it
    /// exists: the boot self-test's image restore must leave a device that
    /// shipped without a trust-root image exactly as it found it, and an empty
    /// image is the committed form of "no roots" — semantically the absent
    /// state, so committing it is a no-op for every trust decision.
    pub fn empty_trust_image() -> Vec<u8> {
        let mut image = vec![0u8; 5];
        image[..4].copy_from_slice(TRUST_MAGIC);
        image
    }

    /// The clean empty `RVK1` image (see [`Self::empty_trust_image`]).
    pub fn empty_crl_image() -> Vec<u8> {
        let mut image = vec![0u8; 5];
        image[..4].copy_from_slice(CRL_MAGIC);
        image
    }
}

/// The device's publisher trust store and CRL.
pub static PACKAGE_TRUST: Mutex<PublisherTrustStore> = Mutex::new(PublisherTrustStore::new());

/// A verified RAPP container's manifest.
///
/// WHY the manifest is smaller than the x86 one: the capability policy, the
/// dependency list and the intent declarations are registry types the x86
/// kernel decodes at parse time. RISC-V has no package registry yet, so the
/// v3/v4 signed section is validated structurally (see the module
/// documentation) and the manifest carries what the container claims and what
/// the verifier proved about it — nothing more.
#[derive(Debug, Clone)]
pub struct RappManifest {
    pub format_version: u16,
    pub package_id: String,
    pub publisher_key: [u8; 32],
    pub version: (u16, u16, u16),
    pub arch: RappArch,
    pub capabilities: Vec<u16>,
    pub payload_digest: [u8; SHA256_DIGEST_LENGTH],
    pub signature: [u8; 64],
    pub payload_offset: usize,
    pub payload_len: usize,
    /// The protection this device admitted. Every manifest this parser returns
    /// carries [`Protection::ClassicalOnly`], because the only containers it
    /// returns are the ones it verified classically.
    pub protection: Protection,
}

/// Decodes the NUL-padded fixed UTF-8 slot the header carries the package id in.
fn fixed_utf8(data: &[u8]) -> Result<String, RappError> {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    core::str::from_utf8(&data[..end])
        .map(|s| s.to_string())
        .map_err(|_| RappError::InvalidPackageId)
}

/// Builds the canonical Ed25519 message with checked range arithmetic.
///
/// WHY Result: `payload_offset`/`payload_len` reach this function from
/// attacker-controlled header fields, and an unchecked `payload_offset +
/// payload_len` would panic the kernel on a malformed container — the exact
/// bug the x86 parser's checked builder exists to prevent.
fn canonical_signed_message(
    data: &[u8],
    payload_offset: usize,
    payload_len: usize,
) -> Result<Vec<u8>, RappError> {
    let sig_end = RAPP_SIGNATURE_OFFSET + RAPP_SIGNATURE_SIZE;
    let payload_end = payload_offset
        .checked_add(payload_len)
        .ok_or(RappError::PayloadOverflow)?;
    if data.len() < sig_end || payload_offset < sig_end || payload_end > data.len() {
        return Err(RappError::PayloadOverflow);
    }
    let mut msg = Vec::with_capacity(payload_end);
    msg.extend_from_slice(&data[..RAPP_SIGNATURE_OFFSET]);
    msg.extend_from_slice(&[0u8; RAPP_SIGNATURE_SIZE]);
    msg.extend_from_slice(&data[sig_end..payload_offset]);
    msg.extend_from_slice(&data[payload_offset..payload_end]);
    Ok(msg)
}

/// Verifies the classical Ed25519 signature over the canonical message.
///
/// The ranges are re-validated here rather than trusted from the caller: this
/// is a public entry point and the offsets originate in attacker-controlled
/// bytes. The cryptographic check itself goes through the RISC-V crypto seam
/// (`crate::crypto::verify_ed25519_signature_checked`), the same ed25519-dalek
/// backend the AArch64 package path verifies with, so an undecodable
/// publisher key is reported as [`RappError::InvalidPublisherKey`] and a
/// signature that does not verify as [`RappError::SignatureInvalid`].
pub fn verify_rapp_signature(
    data: &[u8],
    publisher_key: &[u8; 32],
    signature: &[u8; 64],
    payload_offset: usize,
    payload_len: usize,
) -> Result<(), RappError> {
    let sig_end = RAPP_SIGNATURE_OFFSET + RAPP_SIGNATURE_SIZE;
    let payload_end = payload_offset
        .checked_add(payload_len)
        .ok_or(RappError::PayloadOverflow)?;
    if data.len() < sig_end || payload_offset < sig_end || payload_end > data.len() {
        return Err(RappError::PayloadOverflow);
    }
    let msg = canonical_signed_message(data, payload_offset, payload_len)?;
    crate::crypto::verify_ed25519_signature_checked(&msg, publisher_key, signature).map_err(
        |err| match err {
            crate::crypto::Ed25519VerifyError::InvalidKey => RappError::InvalidPublisherKey,
            crate::crypto::Ed25519VerifyError::InvalidSignature => RappError::SignatureInvalid,
        },
    )
}

/// Validates the v3 dependency table (the whole v3 signed section) with the
/// x86 parser's own grammar: a u16 count, then per entry an id-length byte, a
/// UTF-8 package id that passes the storage identifier rules, a requirement
/// kind byte (0 exact, 1 minimum, 2 major) and six version bytes, consuming
/// the section exactly.
///
/// WHY structural validation and not decoded values: the decoded
/// `Dependency`/`VersionRequirement` types are registry vocabulary. The
/// refusal behaviour is what must match x86 today; the decoded values arrive
/// with the RISC-V package registry.
fn validate_dependency_table(section: &[u8]) -> Result<(), RappError> {
    if section.len() < 2 {
        return Err(RappError::InvalidDependency);
    }
    let dep_count = u16::from_le_bytes([section[0], section[1]]) as usize;
    if dep_count > RAPP_MAX_DEPENDENCIES {
        return Err(RappError::TooManyDependencies);
    }
    let mut cursor = 2usize;
    for _ in 0..dep_count {
        if cursor >= section.len() {
            return Err(RappError::InvalidDependency);
        }
        let id_len = section[cursor] as usize;
        cursor += 1;
        if id_len == 0 || id_len > RAPP_MAX_PACKAGE_ID_LEN {
            return Err(RappError::InvalidDependency);
        }
        if cursor
            .checked_add(id_len + 7)
            .ok_or(RappError::InvalidDependency)?
            > section.len()
        {
            return Err(RappError::InvalidDependency);
        }
        let package_id = core::str::from_utf8(&section[cursor..cursor + id_len])
            .map_err(|_| RappError::InvalidDependency)?;
        if !is_valid_package_id(package_id) {
            return Err(RappError::InvalidDependency);
        }
        cursor += id_len;
        let kind = section[cursor];
        cursor += 1;
        if kind > 2 {
            return Err(RappError::InvalidDependency);
        }
        cursor += 6;
    }
    if cursor != section.len() {
        return Err(RappError::InvalidDependency);
    }
    Ok(())
}

/// Validates the v4 intent table with the x86 parser's grammar: a u16 count,
/// then per entry a kind byte (0 mime, 1 scheme, 2 action — the wire values of
/// the x86 `IntentKind`), a value-length byte, a UTF-8 value within
/// `RAPP_MAX_INTENT_VALUE_LEN`, consuming the table exactly.
fn validate_intent_table(section: &[u8]) -> Result<(), RappError> {
    if section.len() < 2 {
        return Err(RappError::InvalidIntent);
    }
    let count = u16::from_le_bytes([section[0], section[1]]) as usize;
    if count > RAPP_MAX_INTENTS {
        return Err(RappError::TooManyIntents);
    }
    let mut cursor = 2usize;
    for _ in 0..count {
        if cursor + 2 > section.len() {
            return Err(RappError::InvalidIntent);
        }
        let kind = section[cursor];
        cursor += 1;
        if kind > 2 {
            return Err(RappError::InvalidIntent);
        }
        let value_len = section[cursor] as usize;
        cursor += 1;
        if value_len == 0 || value_len > RAPP_MAX_INTENT_VALUE_LEN {
            return Err(RappError::InvalidIntent);
        }
        if cursor
            .checked_add(value_len)
            .ok_or(RappError::InvalidIntent)?
            > section.len()
        {
            return Err(RappError::InvalidIntent);
        }
        core::str::from_utf8(&section[cursor..cursor + value_len])
            .map_err(|_| RappError::InvalidIntent)?;
        cursor += value_len;
    }
    if cursor != section.len() {
        return Err(RappError::InvalidIntent);
    }
    Ok(())
}

/// The largest accepted package identifier length in bytes.
///
/// Re-exported from the core so the parser, the storage layer and any caller
/// that bounds an id read one rule, not three copies of it.
pub const RAPP_MAX_PACKAGE_ID_LEN: usize =
    interos_kernel_core::package::rapp::RAPP_MAX_PACKAGE_ID_LEN;

/// Validates the v4/v5 signed section framing: a u32 dependency-table length
/// and a u32 intent-table length that together consume the section exactly,
/// with each table validated by its own grammar.
fn validate_v4_section(section: &[u8]) -> Result<(), RappError> {
    if section.len() < 8 {
        return Err(RappError::InvalidDependency);
    }
    let dep_len =
        u32::from_le_bytes([section[0], section[1], section[2], section[3]]) as usize;
    let intent_len =
        u32::from_le_bytes([section[4], section[5], section[6], section[7]]) as usize;
    let dep_end = 8usize.checked_add(dep_len).ok_or(RappError::PayloadOverflow)?;
    let intent_end = dep_end.checked_add(intent_len).ok_or(RappError::PayloadOverflow)?;
    if intent_end != section.len() {
        return Err(RappError::PayloadOverflow);
    }
    validate_dependency_table(&section[8..dep_end])?;
    validate_intent_table(&section[dep_end..intent_end])
}

/// Parses and verifies a RAPP v2/v3/v4 container.
///
/// The check order is the x86 parser's order, and it is a security property,
/// not a style: authentication runs before any attacker-controlled structure
/// beyond the fixed header is acted on, the digest is checked before the
/// revocation list says anything about bytes that may be forged, the
/// signature is checked before the trust store is consulted (reporting
/// "untrusted publisher" for a forged container would describe the wrong
/// fault), and the lock is never held across the Ed25519 verification — the
/// most expensive step of the function.
///
/// A v5 container is refused with [`RappError::HybridEnvelopeUnsupported`] at
/// the version dispatch; see the module documentation.
pub fn parse_rapp(data: &[u8]) -> Result<RappManifest, RappError> {
    if data.len() < 6 {
        return Err(RappError::BufferTooShort);
    }
    if &data[..4] != RAPP_MAGIC {
        return Err(RappError::InvalidMagic);
    }
    let format_version = u16::from_le_bytes([data[4], data[5]]);
    // WHY v5 IS REFUSED AT THE DISPATCH: the container carries a hybrid
    // envelope this architecture cannot verify (see the module
    // documentation), and the refusal must name that fact rather than surface
    // as a structural error from a parser that never reads v5 bytes at all.
    if format_version == RAPP_FORMAT_VERSION_V5 {
        return Err(RappError::HybridEnvelopeUnsupported);
    }
    if format_version != RAPP_FORMAT_VERSION
        && format_version != RAPP_FORMAT_VERSION_V3
        && format_version != RAPP_FORMAT_VERSION_V4
    {
        return Err(RappError::UnsupportedVersion);
    }
    if data.len() < RAPP_HEADER_SIZE {
        return Err(RappError::BufferTooShort);
    }
    let header_end = if format_version == RAPP_FORMAT_VERSION {
        RAPP_HEADER_SIZE
    } else {
        RAPP_V3_HEADER_SIZE
    };
    if data.len() < header_end {
        return Err(RappError::BufferTooShort);
    }
    let arch =
        RappArch::from_u16(u16::from_le_bytes([data[6], data[7]])).ok_or(RappError::UnsupportedArch)?;
    let package_id = fixed_utf8(&data[8..40])?;
    if !is_valid_package_id(&package_id) {
        return Err(RappError::InvalidPackageId);
    }
    let mut publisher_key = [0u8; 32];
    publisher_key.copy_from_slice(&data[40..72]);
    if publisher_key.iter().all(|&b| b == 0) {
        return Err(RappError::InvalidPublisherKey);
    }
    let version = (
        u16::from_le_bytes([data[72], data[73]]),
        u16::from_le_bytes([data[74], data[75]]),
        u16::from_le_bytes([data[76], data[77]]),
    );
    let cap_count = u16::from_le_bytes([data[78], data[79]]) as usize;
    if cap_count > 1024 {
        return Err(RappError::TooManyCapabilities);
    }
    let mut digest = [0u8; SHA256_DIGEST_LENGTH];
    digest.copy_from_slice(&data[0x50..0x70]);
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&data[0x70..0xB0]);
    let payload_len =
        u32::from_le_bytes([data[0xB0], data[0xB1], data[0xB2], data[0xB3]]) as usize;
    // WHY v2 has no section and v3's section is the dependency table: the
    // field at 0xB4 means "the length of the signed section that follows the
    // capability table", and in v3 that section happens to be only the
    // dependency table. In v4 it carries the intent table as well.
    let section_len = if format_version == RAPP_FORMAT_VERSION {
        0
    } else {
        u32::from_le_bytes([data[0xB4], data[0xB5], data[0xB6], data[0xB7]]) as usize
    };
    let caps_end = header_end
        .checked_add(
            cap_count
                .checked_mul(2)
                .ok_or(RappError::PayloadOverflow)?,
        )
        .ok_or(RappError::PayloadOverflow)?;
    if data.len() < caps_end {
        return Err(RappError::BufferTooShort);
    }
    let section_start = caps_end;
    let section_end = section_start
        .checked_add(section_len)
        .ok_or(RappError::PayloadOverflow)?;
    if data.len() < section_end {
        return Err(RappError::PayloadOverflow);
    }
    let payload_offset = section_end;
    let payload_end = payload_offset
        .checked_add(payload_len)
        .ok_or(RappError::PayloadOverflow)?;
    // WHY the container must end exactly at the payload: trailing bytes are
    // bytes no signature covers and no digest names, and a container the tool
    // and the device disagree about is a container the device refuses.
    if data.len() != payload_end {
        return Err(RappError::PayloadOverflow);
    }

    // 1. The payload digest, recomputed with the core SHA-256, before
    //    anything else is said about bytes that may be forged.
    let computed = Sha256::digest(&data[payload_offset..payload_end]);
    if computed != digest {
        return Err(RappError::DigestMismatch);
    }

    // 2. The revocation list, under a lock that is NOT held across the
    //    signature verification (the same reasoning as the x86 parser: the
    //    Ed25519 check is the most expensive step and the store lock is a
    //    spin lock).
    {
        let trust = PACKAGE_TRUST.lock();
        if trust.is_package_revoked(&package_id) {
            return Err(RappError::PackageRevoked);
        }
        if trust.is_key_revoked(&publisher_key) {
            return Err(RappError::PublisherRevoked);
        }
    }

    // 3. The signature, before the publisher is looked up: the trust store
    //    answers "does the owner of this device know this publisher", and
    //    that question only has a meaning for a package whose signature is
    //    authentic.
    verify_rapp_signature(data, &publisher_key, &signature, payload_offset, payload_len)?;

    // 4. The publisher trust store.
    {
        let trust = PACKAGE_TRUST.lock();
        if !trust.is_key_trusted(&publisher_key) {
            return Err(RappError::PublisherUntrusted);
        }
    }

    // 5. The capability ladder. WHY THE BOUND IS A LITERAL HERE: the security
    //    contracts pin the parser's admitted range, so the range the parser
    //    enforces is visible in the check itself; the named constants above
    //    state the same bound for the code that needs the set.
    let mut capabilities = Vec::with_capacity(cap_count);
    for i in 0..cap_count {
        let o = header_end + i * 2;
        let cap = u16::from_le_bytes([data[o], data[o + 1]]);
        if !(1..=32).contains(&cap) && !RAPP_EXTENSION_CAPABILITY_IDS.contains(&cap) {
            return Err(RappError::UnknownCapability);
        }
        capabilities.push(cap);
    }

    // 6. The v3/v4 signed section, structurally validated with the x86
    //    grammar once the container is authentic.
    match format_version {
        RAPP_FORMAT_VERSION_V4 => validate_v4_section(&data[section_start..section_end])?,
        RAPP_FORMAT_VERSION_V3 => validate_dependency_table(&data[section_start..section_end])?,
        _ => {
            if section_len != 0 {
                return Err(RappError::InvalidDependency);
            }
        }
    }

    Ok(RappManifest {
        format_version,
        package_id,
        publisher_key,
        version,
        arch,
        capabilities,
        payload_digest: digest,
        signature,
        payload_offset,
        payload_len,
        protection: Protection::ClassicalOnly,
    })
}

/// Parses, verifies and architecture-gates a `.rapp` container for this device.
///
/// WHY this exists beside [`parse_rapp`]: the classical parser is faithful to
/// the x86 check order, and the x86 tree applies `arch_matches_device` at its
/// install/syscall call sites. Folding the gate into this one device-facing
/// entry point means the future package-install syscall has a single verifier
/// to call and cannot admit a correctly signed package built for another
/// architecture into the durable registry — the drift the x86 gate exists to
/// prevent (a foreign package that raises a package id's version floor and
/// then refuses to launch).
pub fn verify_rapp_for_device(data: &[u8]) -> Result<RappManifest, RappError> {
    let manifest = parse_rapp(data)?;
    if !arch_matches_device(manifest.arch) {
        return Err(RappError::UnsupportedArch);
    }
    Ok(manifest)
}

/// Lays out a RAPP v2 container with the given (possibly placeholder)
/// signature.
///
/// Mirrors the x86 `build_rapp` byte for byte: magic, version, arch, the
/// NUL-padded id slot, the publisher key, the version, the capability count,
/// the payload digest, the signature field, the payload length, the
/// capabilities and the payload. The caller supplies a real Ed25519 signature
/// over the canonical message; a zero signature is intentionally rejected by
/// [`parse_rapp`].
pub fn build_rapp_v2(
    package_id: &str,
    publisher_key: &[u8; 32],
    version: (u16, u16, u16),
    arch: RappArch,
    capabilities: &[u16],
    elf_payload: &[u8],
    signature: &[u8; 64],
) -> Vec<u8> {
    let digest = Sha256::digest(elf_payload);
    let mut b = Vec::with_capacity(RAPP_HEADER_SIZE + capabilities.len() * 2 + elf_payload.len());
    b.extend_from_slice(RAPP_MAGIC);
    b.extend_from_slice(&RAPP_FORMAT_VERSION.to_le_bytes());
    b.extend_from_slice(&(arch as u16).to_le_bytes());
    let mut pkg = [0u8; 32];
    let n = package_id.as_bytes().len().min(RAPP_MAX_PACKAGE_ID_LEN);
    pkg[..n].copy_from_slice(&package_id.as_bytes()[..n]);
    b.extend_from_slice(&pkg);
    b.extend_from_slice(publisher_key);
    b.extend_from_slice(&version.0.to_le_bytes());
    b.extend_from_slice(&version.1.to_le_bytes());
    b.extend_from_slice(&version.2.to_le_bytes());
    b.extend_from_slice(&(capabilities.len() as u16).to_le_bytes());
    b.extend_from_slice(&digest);
    b.extend_from_slice(signature);
    b.extend_from_slice(&(elf_payload.len() as u32).to_le_bytes());
    for &cap in capabilities {
        b.extend_from_slice(&cap.to_le_bytes());
    }
    b.extend_from_slice(elf_payload);
    b
}

/// Builds a genuinely signed RAPP v2 container for the boot self-test.
///
/// WHY this lives in the kernel image and not behind `cfg(test)`: the
/// RISC-V boot self-test runs in the real kernel (there is no host test
/// harness for the RISC-V image), and a test that verifies a package must
/// present bytes `parse_rapp` actually accepts. The seed is a fixed test
/// vector, exactly as the AArch64 self-test's seed is: it is NOT a device
/// root of trust, and the trust root it earns is installed for the duration
/// of the self-test only.
pub fn build_signed_test_package_v2(
    package_id: &str,
    arch: RappArch,
    capabilities: &[u16],
    payload: &[u8],
    seed: u8,
) -> Vec<u8> {
    build_signed_test_package_v2_with_version(
        package_id,
        arch,
        capabilities,
        payload,
        (1, 0, 0),
        seed,
    )
}

/// Like [`build_signed_test_package_v2`], but with an explicit version.
///
/// WHY this exists: the future lifecycle self-test must build a *lower*
/// version of an already-installed id to prove the anti-rollback floor refuses
/// the replay, and the version-floor rules compare full `(major, minor,
/// patch)` triples. The version is a plain input to the builder — it sits
/// inside the signed region like every other manifest byte, so a self-test
/// package with any version is exactly as authentic as one at 1.0.0.
pub fn build_signed_test_package_v2_with_version(
    package_id: &str,
    arch: RappArch,
    capabilities: &[u16],
    payload: &[u8],
    version: (u16, u16, u16),
    seed: u8,
) -> Vec<u8> {
    let secret = [seed; 32];
    let pub_key = crate::crypto::ed25519_public_key(&secret);
    let mut pkg = build_rapp_v2(
        package_id,
        &pub_key,
        version,
        arch,
        capabilities,
        payload,
        &[0u8; 64],
    );
    let payload_offset = RAPP_HEADER_SIZE + capabilities.len() * 2;
    let msg = canonical_signed_message(&pkg, payload_offset, payload.len())
        .expect("test builder requires an in-bounds canonical payload range");
    let sig = crate::crypto::sign_ed25519_signature(&secret, &msg);
    pkg[RAPP_SIGNATURE_OFFSET..RAPP_SIGNATURE_OFFSET + RAPP_SIGNATURE_SIZE]
        .copy_from_slice(&sig);
    pkg
}

/// Boot self-test signal lines for the RAPP parser and classical verifier.
///
/// WHAT THIS PROVES, in the x86 check order:
///
/// * with no trust root installed, an authentic signed container is refused
///   (`publisher_untrusted`) — the fail-closed default;
/// * with the owner-installed root for the test key, a well-formed v2
///   container with a correct Ed25519 signature and a matching arch verifies;
/// * a tampered payload byte is refused on the digest (`digest_mismatch`) and
///   a tampered manifest byte inside the signed region is refused on the
///   signature (`signature_invalid`);
/// * a correctly signed package built for another architecture is refused by
///   the device gate (`unsupported_arch`) even though the classical parser
///   admits it — the gate is the device check, in the device-facing entry
///   point;
/// * a v5 hybrid container is refused explicitly
///   (`hybrid_envelope_unsupported`) and never mis-parsed;
/// * a revoked package id and a revoked publisher key are refused
///   (`package_revoked` / `publisher_revoked`) ahead of the signature, and
/// * the publisher-gate table (capability 41 platform-gated, the
///   first-party identity rules) matches the x86 rules.
///
/// WHAT IT DELIBERATELY DOES NOT DO: it installs no durable trust root. The
/// roots granted here live for this boot only, and the self-test runs before
/// any package-install surface exists.
pub fn boot_selftest() {
    crate::println!("--- [Testing RAPP package parser & classical Ed25519 verifier] ---");

    // A fixed test-vector publisher. WHY a fixed seed: the self-test must be
    // reproducible on every boot and every machine, and the seed is not a
    // device root of trust (see `build_signed_test_package_v2`).
    let test_seed: u8 = 0x5E;
    let test_secret = [test_seed; 32];
    let test_pub = crate::crypto::ed25519_public_key(&test_secret);
    let payload = b"\x7fELF_RISCV64_RAPP_SELFTEST_PAYLOAD";
    let caps: [u16; 1] = [1];

    // Case 1: the fail-closed default. No trust root is installed yet, so an
    // otherwise authentic container must be refused.
    let pkg = build_signed_test_package_v2("org.interos.selftest", RappArch::Riscv64, &caps, payload, test_seed);
    match verify_rapp_for_device(&pkg) {
        Err(RappError::PublisherUntrusted) => crate::println!(
            "[OK] RAPP verifier: no publisher trust root installed, so an authentic signed container is refused (publisher_untrusted)."
        ),
        other => crate::println!(
            "[WARN] RAPP verifier: the fail-closed default regressed — an untrusted publisher was answered with {:?} instead of PublisherUntrusted.",
            other.err()
        ),
    }

    // Case 2: the owner installs the root (in memory, this boot only), and the
    // well-formed v2 container with the matching arch verifies.
    let granted = PACKAGE_TRUST
        .lock()
        .grant_trust_root(test_pub, "selftest-publisher");
    if granted.is_err() {
        crate::println!("[WARN] RAPP selftest: could not install the test trust root; the remaining cases cannot run.");
        return;
    }
    match verify_rapp_for_device(&pkg) {
        Ok(manifest) => {
            let ok = manifest.format_version == RAPP_FORMAT_VERSION
                && manifest.package_id == "org.interos.selftest"
                && manifest.arch == RappArch::Riscv64
                && manifest.capabilities == caps.to_vec()
                && manifest.publisher_key == test_pub
                && manifest.protection == Protection::ClassicalOnly
                && manifest.payload_len == payload.len();
            if ok {
                crate::println!(
                    "[TEST] RAPP parser: signed v2 container (arch riscv64, Ed25519, owner-installed publisher root) verified; protection reported classical_only VERIFIED."
                );
            } else {
                crate::println!("[WARN] RAPP selftest: the verified manifest disagrees with the container that was built.");
            }
        }
        Err(err) => crate::println!(
            "[WARN] RAPP verifier: the accept path regressed — a correctly signed, trusted, matching-arch v2 container was refused ({}).",
            err.reason_token()
        ),
    }

    // Case 3a: a tampered payload byte. The digest is checked first, so the
    // refusal must name the digest, not the signature.
    let mut tampered_payload = pkg.clone();
    let last = tampered_payload.len() - 1;
    tampered_payload[last] ^= 0x01;
    match verify_rapp_for_device(&tampered_payload) {
        Err(RappError::DigestMismatch) => crate::println!(
            "[OK] RAPP verifier: tampered payload refused on the recomputed digest (digest_mismatch), before any trust question is asked."
        ),
        Err(err) => crate::println!(
            "[WARN] RAPP verifier: the tampered-payload refusal regressed ({}, expected digest_mismatch).",
            err.reason_token()
        ),
        Ok(_) => crate::println!("[WARN] RAPP verifier: the tampered-payload refusal regressed — the container was accepted."),
    }

    // Case 3b: a tampered byte inside the signed region but outside the
    // payload (the capability table). The digest still matches, so only the
    // signature can catch it.
    let mut tampered_cap = pkg.clone();
    let cap_off = RAPP_HEADER_SIZE;
    tampered_cap[cap_off] ^= 0x02;
    match verify_rapp_for_device(&tampered_cap) {
        Err(RappError::SignatureInvalid) => crate::println!(
            "[OK] RAPP verifier: tampered manifest byte inside the signed region refused on the Ed25519 signature (signature_invalid)."
        ),
        Err(err) => crate::println!(
            "[WARN] RAPP verifier: the tampered-manifest refusal regressed ({}, expected signature_invalid).",
            err.reason_token()
        ),
        Ok(_) => crate::println!("[WARN] RAPP verifier: the tampered-manifest refusal regressed — the container was accepted."),
    }

    // Case 4: the architecture gate. A correctly signed, trusted package built
    // for x86_64: the classical parser admits it (the signature is authentic),
    // and the device-facing entry point refuses it.
    let foreign = build_signed_test_package_v2("org.interos.foreign", RappArch::X86_64, &caps, payload, test_seed);
    let parsed_classical = parse_rapp(&foreign);
    match verify_rapp_for_device(&foreign) {
        Err(RappError::UnsupportedArch) if parsed_classical.is_ok() => crate::println!(
            "[OK] RAPP arch gate: a correctly signed x86_64 package is admitted by the classical parser and refused by the device gate (unsupported_arch)."
        ),
        Err(err) => crate::println!(
            "[WARN] RAPP arch gate: the wrong-arch refusal regressed ({}, expected unsupported_arch with the classical parser admitting the container).",
            err.reason_token()
        ),
        Ok(_) => crate::println!("[WARN] RAPP arch gate: the wrong-arch refusal regressed — a foreign package was admitted."),
    }

    // Case 5: the v5 hybrid refusal. A full-size v5 header (so the refusal is
    // the version dispatch and not a short buffer) must be refused explicitly,
    // never mis-parsed as an earlier format and never admitted on its
    // classical half.
    let mut v5 = alloc::vec![0u8; RAPP_V5_HEADER_SIZE];
    v5[..4].copy_from_slice(RAPP_MAGIC);
    v5[4] = RAPP_FORMAT_VERSION_V5 as u8;
    v5[5] = (RAPP_FORMAT_VERSION_V5 >> 8) as u8;
    v5[6] = 2; // arch: riscv64
    v5[7] = 0;
    match parse_rapp(&v5) {
        Err(RappError::HybridEnvelopeUnsupported) => crate::println!(
            "[OK] RAPP verifier: v5 hybrid (Ed25519 + ML-DSA) container refused explicitly at the version dispatch (hybrid_envelope_unsupported); the ML-DSA verifier exceeds the 16 KiB task stack, as on the AArch64 OTA path."
        ),
        Err(err) => crate::println!(
            "[WARN] RAPP verifier: the v5 refusal regressed ({}, expected hybrid_envelope_unsupported).",
            err.reason_token()
        ),
        Ok(_) => crate::println!("[WARN] RAPP verifier: the v5 refusal regressed — a hybrid container was accepted."),
    }

    // Case 6a: a revoked package id, refused ahead of the signature.
    let crl_seed: u8 = 0x5F;
    let crl_secret = [crl_seed; 32];
    let crl_pub = crate::crypto::ed25519_public_key(&crl_secret);
    let crl_pkg = build_signed_test_package_v2("org.interos.selftest.crl", RappArch::Riscv64, &caps, payload, crl_seed);
    // WHY the in-memory `place_*` transitions and not the journalled
    // `revoke_*`: this self-test runs before any trust image is committed, and
    // a durable revocation committed here would outlive the boot it proved
    // something with. The revocation is a RAM-only probe of the gate.
    if PACKAGE_TRUST.lock().grant_trust_root(crl_pub, "selftest-crl-publisher").is_ok() {
        let _ = PACKAGE_TRUST.lock().place_package_on_crl(
            "org.interos.selftest.crl",
            RevocationReason::MaliciousBehavior,
            0,
            "rapp-selftest",
        );
        match verify_rapp_for_device(&crl_pkg) {
            Err(RappError::PackageRevoked) => crate::println!(
                "[OK] RAPP revocation: a revoked package id is refused ahead of the signature (package_revoked)."
            ),
            Err(err) => crate::println!(
                "[WARN] RAPP revocation: the package-id refusal regressed ({}, expected package_revoked).",
                err.reason_token()
            ),
            Ok(_) => crate::println!("[WARN] RAPP revocation: the package-id refusal regressed — a revoked package was accepted."),
        }
    }

    // Case 6b: a revoked publisher key, refused ahead of the signature. This
    // runs last: it withdraws the root cases 2-4 rely on, and revocation must
    // win over trust for the rest of this boot. WHY the in-memory transition:
    // see case 6a — this revocation is a RAM-only probe, never a durable one.
    let _ = PACKAGE_TRUST.lock().place_key_on_crl(
        &test_pub,
        RevocationReason::KeyCompromised,
        0,
        "rapp-selftest",
    );
    match verify_rapp_for_device(&pkg) {
        Err(RappError::PublisherRevoked) => crate::println!(
            "[OK] RAPP revocation: a revoked publisher key is refused ahead of the signature (publisher_revoked); revocation wins over the installed trust root."
        ),
        Err(err) => crate::println!(
            "[WARN] RAPP revocation: the key refusal regressed ({}, expected publisher_revoked).",
            err.reason_token()
        ),
        Ok(_) => crate::println!("[WARN] RAPP revocation: the key refusal regressed — a revoked publisher key was accepted."),
    }

    // Case 7: the publisher-gate table and the first-party identity rules,
    // pinned against the x86 rules.
    let gate_ok = requires_platform_publisher(41)
        && requires_platform_publisher(11)
        && requires_platform_publisher(18)
        && !requires_platform_publisher(1)
        && !requires_platform_publisher(33)
        && !requires_platform_publisher(43)
        && RAPP_CONTIGUOUS_CAPABILITY_ID_MAX == 32
        && RAPP_EXTENSION_CAPABILITY_IDS == [40, 41, 42]
        && is_system_publisher_identity("system")
        && is_system_publisher_identity("platform")
        && is_system_publisher_identity("org.interos.launcher")
        && !is_system_publisher_identity("org.interos-evil")
        && !is_system_publisher_identity("org.interosX");
    if gate_ok {
        crate::println!(
            "[OK] RAPP publisher gate: capability 41 (package.install) is platform-publisher-gated, the first-party identity rules match the x86 table, and the declarable capability ladder is 1..=32 plus {{40, 41, 42}}."
        );
    } else {
        crate::println!("[WARN] RAPP publisher gate: the platform-publisher or first-party rules disagree with the x86 table.");
    }
}