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
//! * **The trust store is in-memory only for now.** x86 persists the CRL and
//!   the publisher trust roots in journal kinds 2 and 3. RISC-V gets that
//!   persistence with the package registry step (a later dispatch); until then
//!   [`PublisherTrustStore`] holds exactly the roots installed during this
//!   boot and starts empty, so every publisher is untrusted by default. The
//!   decision rules (revocation always wins over trust; no compiled-in root)
//!   are the x86 rules.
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

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use spin::Mutex;

use interos_kernel_core::crypto::{Sha256, SHA256_DIGEST_LENGTH};
use interos_kernel_core::package::rapp::is_valid_package_id;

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

/// The largest publisher trust-root store this build holds.
///
/// WHY 24: the same budget the x86 trust store persists (its
/// `MAX_PERSISTED_RECORDS`), so a root list that fits here fits the journal
/// record when persistence lands.
const MAX_TRUSTED_KEYS: usize = 24;

/// The device's publisher trust store and revocation list, in memory.
///
/// WHY this starts empty and grants nothing by itself: a trust root that ships
/// inside the image is a root that trusts every package signed with the
/// matching private key on every device that ships it. Trust comes only from
/// an installation the device owner performed (the journalled `trust_key`
/// path, a later step), and an unknown publisher is untrusted. The decision
/// rules are the x86 rules: revocation always wins over trust, and a trusted
/// key still has to pass the digest, the signature and the capability policy.
///
/// WHY in-memory only: persistence in the journal (x86 kinds 2 and 3) arrives
/// with the RISC-V package registry. Until then roots installed here survive
/// exactly one boot, which is fail-safe — a root that vanished makes every
/// package untrusted again, never the reverse.
#[derive(Debug)]
pub struct PublisherTrustStore {
    /// Publisher public keys the owner of this device installed, each with the
    /// publisher identity recorded alongside it. The only trust root there is.
    trusted_keys: BTreeMap<[u8; 32], String>,
    /// Package ids on the revocation list.
    revoked_packages: BTreeSet<String>,
    /// Publisher public keys on the revocation list.
    revoked_keys: BTreeSet<[u8; 32]>,
}

impl PublisherTrustStore {
    pub const fn new() -> Self {
        Self {
            trusted_keys: BTreeMap::new(),
            revoked_packages: BTreeSet::new(),
            revoked_keys: BTreeSet::new(),
        }
    }

    /// Records a publisher key in the trust store, in memory only.
    ///
    /// WHY this is the state transition and not the public entry point: the
    /// journalled, owner-facing `trust_key` (with its platform-identity
    /// refusal and its journal rollback) arrives with the registry step. This
    /// method is the same transition the x86 registry's in-memory half exposes
    /// to its tests, and the boot selftest below is its first user.
    pub fn grant_trust_root(&mut self, key: [u8; 32], publisher: &str) -> Result<(), &'static str> {
        if !self.trusted_keys.contains_key(&key) && self.trusted_keys.len() >= MAX_TRUSTED_KEYS {
            return Err("publisher trust store is full");
        }
        self.trusted_keys.insert(key, publisher.to_string());
        Ok(())
    }

    /// Places a package id on the revocation list (in memory).
    pub fn revoke_package(&mut self, package_id: &str) {
        self.revoked_packages.insert(package_id.to_string());
    }

    /// Places a publisher key on the revocation list (in memory).
    pub fn revoke_key(&mut self, key: &[u8; 32]) {
        self.revoked_keys.insert(*key);
    }

    pub fn is_package_revoked(&self, package_id: &str) -> bool {
        self.revoked_packages.contains(package_id)
    }

    pub fn is_key_revoked(&self, key: &[u8; 32]) -> bool {
        self.revoked_keys.contains(key)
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
    if PACKAGE_TRUST.lock().grant_trust_root(crl_pub, "selftest-crl-publisher").is_ok() {
        PACKAGE_TRUST.lock().revoke_package("org.interos.selftest.crl");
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
    // win over trust for the rest of this boot.
    PACKAGE_TRUST.lock().revoke_key(&test_pub);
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