// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Canonical RAPP binary package parser and verifier.
//!
//! RAPP v2 is the kernel execution format. ZIP/JSON bundles are tooling-only.
//!
//! WHY RAPP v5 EXISTS: the classical signature a v2/v3/v4 container carries
//! proves that the publisher signed the container, and it stops proving that
//! when a quantum computer can forge an Ed25519 signature. v5 carries the
//! versioned hybrid envelope (`crates/interos-pqc`) as a trailer, so the
//! device checks a classical signature *and* a post-quantum signature over the
//! same container, and it reports which protection it admitted. The device's
//! policy decides what must verify; the container never does.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use ed25519_dalek::{Signature, VerifyingKey};
use interos_pqc::{ProtectionLevel, SignatureEnvelope};
use crate::crypto::{Sha256, SHA256_DIGEST_LENGTH};
use crate::crypto::signature_envelope::{
    rapp_package_policy, verify_package_envelope, ArtifactClass, VerificationError,
};
use crate::package::revocation::REVOCATION_REGISTRY;
use crate::package::dependency::{Dependency, PackagePolicy, PackageVersion, VersionRequirement};
use crate::content::intent::{IntentDeclaration, IntentKind};

pub const RAPP_MAGIC: &[u8; 4] = b"RAPP";
pub const RAPP_FORMAT_VERSION: u16 = 2;
pub const RAPP_FORMAT_VERSION_V3: u16 = 3;
pub const RAPP_FORMAT_VERSION_V4: u16 = 4;
pub const RAPP_FORMAT_VERSION_V5: u16 = 5;
pub const RAPP_HEADER_SIZE: usize = 0xB4;
pub const RAPP_V3_HEADER_SIZE: usize = 0xB8;
pub const RAPP_MAX_DEPENDENCIES: usize = 32;
pub const RAPP_MAX_PACKAGE_ID_LEN: usize = 32;
pub const RAPP_SIGNATURE_OFFSET: usize = 0x70;
pub const RAPP_SIGNATURE_SIZE: usize = 64;
/// The largest number of intent declarations one package may carry.
pub const RAPP_MAX_INTENTS: usize = 64;
/// The largest length of one intent's value.
pub const RAPP_MAX_INTENT_VALUE_LEN: usize = 96;
/// The largest id on the contiguous manifest capability ladder.
///
/// WHY the ladder has holes: the contiguous ladder ends at 32 because ids
/// 33..=39 and 43 are audited per-app grants, consent-gated authority or
/// authority with no consumer. Ids 33 (agent.task) and 34 (voice.service)
/// are consent-gated at runtime, 35 (audio.capture) is the microphone itself,
/// 36 (webview.bridge) binds native callbacks into an untrusted script
/// context and 37 (webview.service) has no enforcement site at all, 38
/// (crypto.entropy) and 39 (tls.trust.read) are minted per audited built-in
/// client, and 43 (ota.management) has no guest consumer. A manifest must not
/// be a second route to any of them, so the ladder stops at 32.
pub const RAPP_CONTIGUOUS_CAPABILITY_ID_MAX: u16 = 32;
/// The manifest capability ids declared after the contiguous ladder.
///
/// WHY these three: 40 (ai.resource_discovery), 41 (package.install) and 42
/// (surface.create) name authority the kernel already enforces against a
/// named consumer, and 41 stays platform-publisher-gated because the package
/// registry is device-wide state. The ids the ladder skips are named in
/// `RAPP_CONTIGUOUS_CAPABILITY_ID_MAX`.
pub const RAPP_EXTENSION_CAPABILITY_IDS: [u16; 3] = [40, 41, 42];
/// The size of the RAPP v5 header.
///
/// WHY v5 IS LARGER THAN v4: v5 adds the length of the signature envelope
/// trailer and the digest of the covered package bytes. Both live in the
/// header because the trailer is at the end of the container and the digest
/// has to be recomputed before the envelope can be verified.
pub const RAPP_V5_HEADER_SIZE: usize = 0xDC;
/// The offset of the signature envelope's length field in the v5 header.
pub const RAPP_V5_ENVELOPE_LEN_OFFSET: usize = 0xB8;
/// The offset of the covered-package digest field in the v5 header.
pub const RAPP_V5_PACKAGE_DIGEST_OFFSET: usize = 0xBC;
/// The length of the covered-package digest field.
pub const RAPP_V5_PACKAGE_DIGEST_LEN: usize = 32;

/// Manifest authorities that cross the ordinary publisher sandbox.
pub(crate) const fn requires_platform_publisher(id: u16) -> bool {
    // Raw storage bypasses the VFS. Global control, camera control and
    // cross-task surface capture bypass their app-facing consent boundaries.
    // NetworkSocket/Send/Receive (12/13/14) are netd's data-plane authority:
    // granting them ambiently from a third-party manifest would hand any
    // installed package unscoped network send/receive, so they are
    // default-denied to non-platform publishers and reached only through netd.
    //
    // WHY the extension ids are gated the way they are: PackageInstall (41)
    // writes the device-wide package registry, so only a platform publisher
    // may ask for it. The ids that are not declarable at all (33..=39 and 43)
    // need no gate: the parser refuses them before a publisher is consulted.
    matches!(id, 11 | 12 | 13 | 14 | 18 | 22 | 27 | 41)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustState {
    Trusted,
    Untrusted,
    Revoked,
    Tampered,
}

impl TrustState {
    pub const fn as_u8(&self) -> u8 {
        match *self {
            TrustState::Trusted => 0,
            TrustState::Untrusted => 1,
            TrustState::Revoked => 2,
            TrustState::Tampered => 3,
        }
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(TrustState::Trusted),
            1 => Some(TrustState::Untrusted),
            2 => Some(TrustState::Revoked),
            3 => Some(TrustState::Tampered),
            _ => None,
        }
    }
}

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RappArch { X86_64=0, Aarch64=1, Riscv64=2, Wasm=3 }
impl RappArch { pub fn from_u16(v:u16)->Option<Self>{match v{0=>Some(Self::X86_64),1=>Some(Self::Aarch64),2=>Some(Self::Riscv64),3=>Some(Self::Wasm),_=>None}} }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RappError {
    BufferTooShort, InvalidMagic, UnsupportedVersion, UnsupportedArch,
    InvalidPackageId, InvalidPublisherKey, DigestMismatch, SignatureInvalid,
    PublisherUntrusted, PublisherRevoked, PackageRevoked, PayloadOverflow, UnknownCapability,
    TooManyCapabilities, InvalidPayload, InvalidDependency, TooManyDependencies, TooManyIntents,
    InvalidIntent,
    /// The digest of the covered package bytes is not the digest the header
    /// claims, so a byte of the header, the capability table, the signed
    /// section or the payload was edited.
    PackageDigestMismatch,
    /// The package's signature envelope was refused by the device's own
    /// policy, so the container carries no protection this device admits.
    EnvelopeRejected(VerificationError),
}

#[derive(Debug, Clone)]
pub struct RappManifest {
    pub format_version:u16,
    pub package_id:String,
    pub publisher_key:[u8;32],
    pub version:(u16,u16,u16),
    pub arch:RappArch,
    pub capabilities:Vec<u16>,
    pub payload_digest:[u8;SHA256_DIGEST_LENGTH],
    pub signature:[u8;64],
    pub payload_offset:usize,
    pub payload_len:usize,
    pub policy: PackagePolicy,
    pub dependencies:Vec<Dependency>,
    /// What this package declares it can handle.
    ///
    /// WHY the declarations travel in the signed manifest: "this package
    /// handles image/png" is a claim the device acts on, and a claim that
    /// could be edited after signing would be no claim at all.
    pub intents: Vec<IntentDeclaration>,
    /// The discrete cryptographic trust state of this container.
    pub trust_state: TrustState,
    /// The protection the device admitted for this container.
    ///
    /// WHY THE DEVICE REPORTS IT AND THE ARTIFACT DOES NOT: a container that
    /// carried its own protection claim would be a container that chose how
    /// carefully it was checked. The device reports what it actually
    /// verified -- a v2/v3/v4 container carries one classical signature and is
    /// admitted as classical only, and a v5 container is admitted with the
    /// protection its envelope's required set established.
    pub protection: ProtectionLevel,
}

/// Validates a package identifier for kernel storage, parsing, and path safety.
///
/// Enforces non-empty UTF-8 within `1..=RAPP_MAX_PACKAGE_ID_LEN` bytes,
/// rejecting path separators (`/`, `\`), parent traversal (`..`), and
/// embedded NUL bytes (`\0`).
pub fn is_valid_package_id(package_id: &str) -> bool {
    let bytes = package_id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= RAPP_MAX_PACKAGE_ID_LEN
        && !bytes.contains(&0)
        && !package_id.contains('/')
        && !package_id.contains('\\')
        && !package_id.contains("..")
}

/// Whether a manifest's architecture can execute on the kernel this binary
/// is built for.
///
/// WHY this is not only a launch-time check: a package signed by a trusted
/// publisher but built for another architecture would otherwise be accepted
/// into the durable registry, advance that package id's version floor, and
/// then refuse to launch. The device should refuse it where the decision is
/// made, before a record is committed. Wasm is architecture-independent and
/// runs in the browser, so it remains installable on every native target.
pub(crate) fn arch_matches_device(arch: RappArch) -> bool {
    match arch {
        RappArch::Wasm => true,
        RappArch::X86_64 => cfg!(target_arch = "x86_64"),
        RappArch::Aarch64 => cfg!(target_arch = "aarch64"),
        RappArch::Riscv64 => cfg!(target_arch = "riscv64"),
    }
}

fn fixed_utf8(data:&[u8])->Result<String,RappError>{
    let end=data.iter().position(|&b|b==0).unwrap_or(data.len());
    core::str::from_utf8(&data[..end]).map(|s|s.to_string()).map_err(|_|RappError::InvalidPackageId)
}

/// Builds the canonical Ed25519 message with checked range arithmetic.
/// WHY Result: `payload_offset`/`payload_len` reach this function from
/// attacker-controlled header fields, and an unchecked `payload_offset +
/// payload_len` used to panic the kernel on a malformed container.
fn canonical_signed_message(data:&[u8], payload_offset:usize, payload_len:usize)->Result<Vec<u8>,RappError>{
    let sig_end = RAPP_SIGNATURE_OFFSET + RAPP_SIGNATURE_SIZE;
    let payload_end = payload_offset.checked_add(payload_len).ok_or(RappError::PayloadOverflow)?;
    if data.len() < sig_end || payload_offset < sig_end || payload_end > data.len() {
        return Err(RappError::PayloadOverflow);
    }
    let mut msg=Vec::with_capacity(payload_end);
    msg.extend_from_slice(&data[..RAPP_SIGNATURE_OFFSET]);
    msg.extend_from_slice(&[0u8;RAPP_SIGNATURE_SIZE]);
    msg.extend_from_slice(&data[sig_end..payload_offset]);
    msg.extend_from_slice(&data[payload_offset..payload_end]);
    Ok(msg)
}

/// Test/build-side wrapper over the checked canonical builder. Production
/// verification goes through `canonical_signed_message` and propagates errors.
pub(crate) fn signed_message(data:&[u8], payload_offset:usize, payload_len:usize)->Vec<u8>{
    canonical_signed_message(data, payload_offset, payload_len)
        .expect("signed_message requires an in-bounds canonical payload range")
}

/// Builds a genuinely signed RAPP for tests.
///
/// WHY this is shared rather than duplicated per test module: a test that
/// verifies a package must present bytes `parse_rapp` actually accepts, and a
/// hand-rolled copy in each module drifts from the real signing rule.
#[cfg(test)]
pub(crate) fn build_signed_test_package(
    package_id: &str,
    capabilities: &[u16],
    payload: &[u8],
    seed: u8,
) -> (Vec<u8>, [u8; 32]) {
    use ed25519_dalek::{Signer, SigningKey};
    let signing_key = SigningKey::from_bytes(&[seed; 32]);
    let pub_key = signing_key.verifying_key().to_bytes();

    let mut pkg = build_rapp(
        package_id,
        &pub_key,
        (1, 0, 0),
        RappArch::X86_64,
        capabilities,
        payload,
        &[0u8; 64],
    );

    let payload_offset = RAPP_HEADER_SIZE + capabilities.len() * 2;
    let msg = signed_message(&pkg, payload_offset, payload.len());
    let sig = signing_key.sign(&msg);
    pkg[RAPP_SIGNATURE_OFFSET..RAPP_SIGNATURE_OFFSET + RAPP_SIGNATURE_SIZE]
        .copy_from_slice(&sig.to_bytes());

    (pkg, pub_key)
}

pub fn verify_rapp_signature(data:&[u8], publisher_key:&[u8;32], signature:&[u8;64], payload_offset:usize, payload_len:usize)->Result<(),RappError>{
    // Re-validate the ranges here rather than trusting the caller: this is a
    // public entry point and the offsets originate in attacker-controlled bytes.
    let sig_end = RAPP_SIGNATURE_OFFSET + RAPP_SIGNATURE_SIZE;
    let payload_end = payload_offset.checked_add(payload_len).ok_or(RappError::PayloadOverflow)?;
    if data.len() < sig_end || payload_offset < sig_end || payload_end > data.len() {
        return Err(RappError::PayloadOverflow);
    }
    let key=VerifyingKey::from_bytes(publisher_key).map_err(|_|RappError::InvalidPublisherKey)?;
    let sig=Signature::from_bytes(signature);
    let msg=canonical_signed_message(data,payload_offset,payload_len)?;
    key.verify_strict(&msg,&sig).map_err(|_|RappError::SignatureInvalid)
}

/// Parses the RAPP v3 dependency table.
///
/// WHY the table is parsed from a slice and not from the whole package: the
/// v4 format carries the dependency table and the intent table in one signed
/// section, and both are read the same way.
fn parse_dependency_table(section:&[u8])->Result<Vec<Dependency>,RappError>{
    if section.len()<2{return Err(RappError::InvalidDependency)}
    let dep_count=u16::from_le_bytes([section[0],section[1]]) as usize;
    if dep_count>RAPP_MAX_DEPENDENCIES{return Err(RappError::TooManyDependencies)}
    let mut cursor=2usize;
    let mut dependencies=Vec::with_capacity(dep_count);
    for _ in 0..dep_count {
        if cursor>=section.len(){return Err(RappError::InvalidDependency)}
        let id_len=section[cursor] as usize; cursor+=1;
        if id_len==0 || id_len>RAPP_MAX_PACKAGE_ID_LEN || cursor.checked_add(id_len+7).ok_or(RappError::InvalidDependency)?>section.len() {
            return Err(RappError::InvalidDependency);
        }
        let package_id=core::str::from_utf8(&section[cursor..cursor+id_len]).map_err(|_|RappError::InvalidDependency)?.to_string();
        if !is_valid_package_id(&package_id) {
            return Err(RappError::InvalidDependency);
        }
        cursor+=id_len;
        let kind=section[cursor]; cursor+=1;
        let major=u16::from_le_bytes([section[cursor],section[cursor+1]]);
        let minor=u16::from_le_bytes([section[cursor+2],section[cursor+3]]);
        let patch=u16::from_le_bytes([section[cursor+4],section[cursor+5]]);
        cursor+=6;
        let requirement=match kind {
            0=>VersionRequirement::Exact(PackageVersion::new(major,minor,patch)),
            1=>VersionRequirement::Minimum(PackageVersion::new(major,minor,patch)),
            2=>VersionRequirement::Major(major),
            _=>return Err(RappError::InvalidDependency),
        };
        dependencies.push(Dependency{package_id,requirement});
    }
    if cursor!=section.len(){return Err(RappError::InvalidDependency)}
    Ok(dependencies)
}

/// Parses the RAPP v4 intent table.
///
/// WHY the kind is a byte and not a string: the table is inside a signed
/// binary structure, and a fixed-width kind keeps the parser total -- an
/// unknown kind is a refusal rather than a guess.
fn parse_intent_table(section:&[u8])->Result<Vec<IntentDeclaration>,RappError>{
    if section.len()<2{return Err(RappError::InvalidIntent)}
    let count=u16::from_le_bytes([section[0],section[1]]) as usize;
    if count>RAPP_MAX_INTENTS{return Err(RappError::TooManyIntents)}
    let mut cursor=2usize;
    let mut intents=Vec::with_capacity(count);
    for _ in 0..count {
        if cursor+2>section.len(){return Err(RappError::InvalidIntent)}
        let kind=IntentKind::from_raw(section[cursor] as u64).ok_or(RappError::InvalidIntent)?;
        cursor+=1;
        let value_len=section[cursor] as usize; cursor+=1;
        if value_len==0 || value_len>RAPP_MAX_INTENT_VALUE_LEN || cursor.checked_add(value_len).ok_or(RappError::InvalidIntent)?>section.len() {
            return Err(RappError::InvalidIntent);
        }
        let value=core::str::from_utf8(&section[cursor..cursor+value_len]).map_err(|_|RappError::InvalidIntent)?.to_string();
        cursor+=value_len;
        intents.push(IntentDeclaration{kind,value});
    }
    if cursor!=section.len(){return Err(RappError::InvalidIntent)}
    Ok(intents)
}

/// Parses the RAPP v4 signed section: a dependency table and an intent table.
fn parse_v4_section(section:&[u8])->Result<(Vec<Dependency>,Vec<IntentDeclaration>),RappError>{
    if section.len()<8{return Err(RappError::InvalidDependency)}
    let dep_len=u32::from_le_bytes([section[0],section[1],section[2],section[3]]) as usize;
    let intent_len=u32::from_le_bytes([section[4],section[5],section[6],section[7]]) as usize;
    let dep_end=8usize.checked_add(dep_len).ok_or(RappError::PayloadOverflow)?;
    let intent_end=dep_end.checked_add(intent_len).ok_or(RappError::PayloadOverflow)?;
    if intent_end!=section.len(){return Err(RappError::PayloadOverflow)}
    let dependencies=parse_dependency_table(&section[8..dep_end])?;
    let intents=parse_intent_table(&section[dep_end..intent_end])?;
    Ok((dependencies,intents))
}

pub fn parse_rapp(data:&[u8])->Result<RappManifest,RappError>{
    if data.len()<RAPP_HEADER_SIZE{return Err(RappError::BufferTooShort)}
    if &data[..4]!=RAPP_MAGIC{return Err(RappError::InvalidMagic)}
    let format_version=u16::from_le_bytes([data[4],data[5]]);
    // WHY v5 HAS ITS OWN PARSER: v5 carries a signature envelope trailer and
    // a digest over the covered package bytes, and both change what a
    // container is. The earlier formats keep their own path untouched, so a
    // v2/v3/v4 container is read exactly as it was before v5 existed.
    if format_version==RAPP_FORMAT_VERSION_V5{return parse_rapp_v5(data)}
    if format_version!=RAPP_FORMAT_VERSION && format_version!=RAPP_FORMAT_VERSION_V3 && format_version!=RAPP_FORMAT_VERSION_V4{return Err(RappError::UnsupportedVersion)}
    let header_end=if format_version==RAPP_FORMAT_VERSION{RAPP_HEADER_SIZE}else{RAPP_V3_HEADER_SIZE};
    if data.len()<header_end{return Err(RappError::BufferTooShort)}
    let arch=RappArch::from_u16(u16::from_le_bytes([data[6],data[7]])).ok_or(RappError::UnsupportedArch)?;
    let package_id=fixed_utf8(&data[8..40])?;
    if !is_valid_package_id(&package_id){return Err(RappError::InvalidPackageId)}
    let mut publisher_key=[0u8;32]; publisher_key.copy_from_slice(&data[40..72]);
    if publisher_key.iter().all(|&b|b==0){return Err(RappError::InvalidPublisherKey)}
    let version=(u16::from_le_bytes([data[72],data[73]]),u16::from_le_bytes([data[74],data[75]]),u16::from_le_bytes([data[76],data[77]]));
    let cap_count=u16::from_le_bytes([data[78],data[79]]) as usize;
    if cap_count>1024{return Err(RappError::TooManyCapabilities)}
    let mut digest=[0u8;32]; digest.copy_from_slice(&data[0x50..0x70]);
    let mut signature=[0u8;64]; signature.copy_from_slice(&data[0x70..0xB0]);
    let payload_len=u32::from_le_bytes([data[0xB0],data[0xB1],data[0xB2],data[0xB3]]) as usize;
    // WHY v2 has no section and v3's section is the dependency table: the
    // field at 0xB4 means "the length of the signed section that follows the
    // capability table", and in v3 that section happens to be only the
    // dependency table. In v4 it carries the intent table as well.
    let section_len=if format_version==RAPP_FORMAT_VERSION { 0 } else {
        u32::from_le_bytes([data[0xB4],data[0xB5],data[0xB6],data[0xB7]]) as usize
    };
    let caps_end=header_end.checked_add(cap_count.checked_mul(2).ok_or(RappError::PayloadOverflow)?).ok_or(RappError::PayloadOverflow)?;
    if data.len()<caps_end{return Err(RappError::BufferTooShort)}
    let section_start=caps_end;
    let section_end=section_start.checked_add(section_len).ok_or(RappError::PayloadOverflow)?;
    if data.len()<section_end{return Err(RappError::PayloadOverflow)}
    let payload_offset=section_end;
    let payload_end=payload_offset.checked_add(payload_len).ok_or(RappError::PayloadOverflow)?;
    if data.len()<payload_end || data.len()!=payload_end{return Err(RappError::PayloadOverflow)}
    // WHY authentication runs before any attacker-controlled structure is
    // parsed: the capability table and the v3/v4 dependency/intent tables are
    // only meaningful once the container is authentic, and unauthenticated
    // bytes must never drive structure parsing. The order of the auth steps
    // themselves (digest, revocation, signature, trust) is unchanged.
    let computed=Sha256::digest(&data[payload_offset..payload_end]);
    if computed!=digest{return Err(RappError::DigestMismatch)}
    // WHY the registry lock is not held across the signature verification:
    // the Ed25519 check is the most expensive step of this function and the
    // registry lock is a spin lock, so holding it across the verification
    // would serialise every package parse behind it.
    {
        let reg=REVOCATION_REGISTRY.lock();
        if reg.is_package_revoked(&package_id){return Err(RappError::PackageRevoked)}
        if reg.is_key_revoked(&publisher_key){return Err(RappError::PublisherRevoked)}
    }
    // WHY the signature is verified before the publisher is looked up: the
    // trust store answers "does the owner of this device know this
    // publisher", and that question only has a meaning for a package whose
    // signature is authentic. Reporting "untrusted publisher" for a forged or
    // tampered container would describe the wrong fault, and would hide that
    // the container was never signed by anybody the device knows.
    verify_rapp_signature(data,&publisher_key,&signature,payload_offset,payload_len)?;
    if !REVOCATION_REGISTRY.lock().is_key_trusted(&publisher_key){
        return Err(RappError::PublisherUntrusted)
    }
    let mut capabilities=Vec::with_capacity(cap_count);
    for i in 0..cap_count{
        let o=header_end+i*2;
        let cap=u16::from_le_bytes([data[o],data[o+1]]);
        // WHY THE LADDER IS WRITTEN AS A LITERAL: the security contracts that
        // pin the entropy and TLS-trust refusals read this bound out of the
        // source, so the range the parser enforces has to be visible here
        // rather than hidden behind a constant. `RAPP_CONTIGUOUS_CAPABILITY_ID_MAX`
        // states the same bound for the code that needs the set, and
        // `tests/test_capability_namespace_contract.py` holds the literal and
        // the constant together.
        if !(1..=32).contains(&cap) && !RAPP_EXTENSION_CAPABILITY_IDS.contains(&cap) {
            return Err(RappError::UnknownCapability);
        }
        capabilities.push(cap);
    }
    let (dependencies,intents)=match format_version {
        RAPP_FORMAT_VERSION_V4 => parse_v4_section(&data[section_start..section_end])?,
        RAPP_FORMAT_VERSION_V3 => (parse_dependency_table(&data[section_start..section_end])?, Vec::new()),
        _ => {
            if section_len!=0 { return Err(RappError::InvalidDependency); }
            (Vec::new(), Vec::new())
        }
    };
    let mut policy=PackagePolicy::from_rapp_capabilities(&capabilities);
    policy.dependencies=dependencies.clone();
    if !policy.validate(){return Err(RappError::InvalidDependency)}
    Ok(RappManifest{format_version,package_id,publisher_key,version,arch,policy,dependencies,intents,capabilities,payload_digest:digest,signature,payload_offset,payload_len,trust_state:TrustState::Trusted,protection:ProtectionLevel::ClassicalOnly})
}

/// Computes the digest a RAPP v5 container is signed over.
///
/// WHY THE DIGEST FIELD IS LEFT OUT OF ITS OWN INPUT: the field holds the
/// digest, so hashing it as it stands would be hashing a value that is only
/// known after the hash is computed. The field is skipped and the verifier
/// recomputes the digest and compares it with the field, so an edited field is
/// a mismatch rather than a hole in the coverage.
///
/// WHY THE COVERED REGION IS EVERYTHING BEFORE THE ENVELOPE: the container's
/// capability table, its dependency and intent tables and its payload are all
/// claims the device acts on, and a signature that covered only the payload
/// would leave those claims outside the signature.
fn v5_package_digest(data:&[u8], covered_end:usize)->[u8;SHA256_DIGEST_LENGTH]{
    let mut hasher=Sha256::new();
    hasher.update(&data[..RAPP_V5_PACKAGE_DIGEST_OFFSET]);
    hasher.update(&data[RAPP_V5_PACKAGE_DIGEST_OFFSET+RAPP_V5_PACKAGE_DIGEST_LEN..covered_end]);
    hasher.finalize()
}

/// Parses and verifies a RAPP v5 container.
///
/// WHY THE ORDER IS THE SAME AS EVERY EARLIER FORMAT: the digest, then the
/// revocation list, then the signature, then the trust store. A container
/// whose bytes do not hash to what it claims says nothing about who signed
/// it, and a forged container must not be reported as an untrusted publisher.
fn parse_rapp_v5(data:&[u8])->Result<RappManifest,RappError>{
    if data.len()<RAPP_V5_HEADER_SIZE{return Err(RappError::BufferTooShort)}
    let arch=RappArch::from_u16(u16::from_le_bytes([data[6],data[7]])).ok_or(RappError::UnsupportedArch)?;
    let package_id=fixed_utf8(&data[8..40])?;
    if !is_valid_package_id(&package_id){return Err(RappError::InvalidPackageId)}
    let mut publisher_key=[0u8;32]; publisher_key.copy_from_slice(&data[40..72]);
    if publisher_key.iter().all(|&b|b==0){return Err(RappError::InvalidPublisherKey)}
    let version=(u16::from_le_bytes([data[72],data[73]]),u16::from_le_bytes([data[74],data[75]]),u16::from_le_bytes([data[76],data[77]]));
    let cap_count=u16::from_le_bytes([data[78],data[79]]) as usize;
    if cap_count>1024{return Err(RappError::TooManyCapabilities)}
    let mut digest=[0u8;32]; digest.copy_from_slice(&data[0x50..0x70]);
    let payload_len=u32::from_le_bytes([data[0xB0],data[0xB1],data[0xB2],data[0xB3]]) as usize;
    // WHY v5 KEEPS THE v4 SIGNED SECTION: the dependency table and the
    // intent table are the same declarations they were in v4, and both are
    // inside the digest the envelope signs.
    let section_len=u32::from_le_bytes([data[0xB4],data[0xB5],data[0xB6],data[0xB7]]) as usize;
    let envelope_len=u32::from_le_bytes([
        data[RAPP_V5_ENVELOPE_LEN_OFFSET],
        data[RAPP_V5_ENVELOPE_LEN_OFFSET+1],
        data[RAPP_V5_ENVELOPE_LEN_OFFSET+2],
        data[RAPP_V5_ENVELOPE_LEN_OFFSET+3],
    ]) as usize;
    let mut package_digest=[0u8;32];
    package_digest.copy_from_slice(&data[RAPP_V5_PACKAGE_DIGEST_OFFSET..RAPP_V5_PACKAGE_DIGEST_OFFSET+RAPP_V5_PACKAGE_DIGEST_LEN]);
    let caps_end=RAPP_V5_HEADER_SIZE.checked_add(cap_count.checked_mul(2).ok_or(RappError::PayloadOverflow)?).ok_or(RappError::PayloadOverflow)?;
    if data.len()<caps_end{return Err(RappError::BufferTooShort)}
    let section_start=caps_end;
    let section_end=section_start.checked_add(section_len).ok_or(RappError::PayloadOverflow)?;
    if data.len()<section_end{return Err(RappError::PayloadOverflow)}
    let payload_offset=section_end;
    let payload_end=payload_offset.checked_add(payload_len).ok_or(RappError::PayloadOverflow)?;
    if data.len()<payload_end{return Err(RappError::PayloadOverflow)}
    let envelope_start=payload_end;
    let envelope_end=envelope_start.checked_add(envelope_len).ok_or(RappError::PayloadOverflow)?;
    // WHY THE CONTAINER MUST END EXACTLY AT THE ENVELOPE: bytes after the
    // envelope are bytes no signature covers, and bytes before it that the
    // envelope does not name are bytes the device did not read. Either is a
    // container the tool and the device disagree about.
    if data.len()!=envelope_end{return Err(RappError::PayloadOverflow)}
    let computed=Sha256::digest(&data[payload_offset..payload_end]);
    if computed!=digest{return Err(RappError::DigestMismatch)}
    let computed_package=v5_package_digest(data,envelope_start);
    if computed_package!=package_digest{return Err(RappError::PackageDigestMismatch)}
    {
        let reg=REVOCATION_REGISTRY.lock();
        if reg.is_package_revoked(&package_id){return Err(RappError::PackageRevoked)}
        if reg.is_key_revoked(&publisher_key){return Err(RappError::PublisherRevoked)}
    }
    let envelope=SignatureEnvelope::parse(&data[envelope_start..envelope_end])
        .map_err(|err|RappError::EnvelopeRejected(VerificationError::Policy(err)))?;
    // WHY THE POLICY IS THE DEVICE'S: the container says which signatures it
    // carries, and the device says which of them have to verify. The policy
    // below is compiled into the kernel and asks for Ed25519 and ML-DSA-65
    // and permits nothing else, so an envelope that names a third algorithm
    // is refused rather than ignored.
    let policy=rapp_package_policy();
    let report=verify_package_envelope(
        ArtifactClass::Package,
        &policy,
        &envelope,
        &package_digest,
        &publisher_key,
    ).map_err(RappError::EnvelopeRejected)?;
    if !REVOCATION_REGISTRY.lock().is_key_trusted(&publisher_key){
        return Err(RappError::PublisherUntrusted)
    }
    let mut capabilities=Vec::with_capacity(cap_count);
    for i in 0..cap_count{
        let o=RAPP_V5_HEADER_SIZE+i*2;
        let cap=u16::from_le_bytes([data[o],data[o+1]]);
        // WHY THE LADDER IS WRITTEN AS A LITERAL: the security contracts that
        // pin the entropy and TLS-trust refusals read this bound out of the
        // source, so the range the parser enforces has to be visible here
        // rather than hidden behind a constant. `RAPP_CONTIGUOUS_CAPABILITY_ID_MAX`
        // states the same bound for the code that needs the set, and
        // `tests/test_capability_namespace_contract.py` holds the literal and
        // the constant together.
        if !(1..=32).contains(&cap) && !RAPP_EXTENSION_CAPABILITY_IDS.contains(&cap) {
            return Err(RappError::UnknownCapability);
        }
        capabilities.push(cap);
    }
    let (dependencies,intents)=parse_v4_section(&data[section_start..section_end])?;
    let mut policy=PackagePolicy::from_rapp_capabilities(&capabilities);
    policy.dependencies=dependencies.clone();
    if !policy.validate(){return Err(RappError::InvalidDependency)}
    Ok(RappManifest{
        format_version:RAPP_FORMAT_VERSION_V5,
        package_id,
        publisher_key,
        version,
        arch,
        policy,
        dependencies,
        intents,
        capabilities,
        payload_digest:digest,
        // WHY THE INLINE SIGNATURE IS EMPTY IN v5: the container's signatures
        // live in the envelope, and a second copy of a signature in the header
        // would be a second thing to keep in step with the first.
        signature:[0u8;64],
        payload_offset,
        payload_len,
        trust_state:TrustState::Trusted,
        protection:report.level,
    })
}

/// Inspects the discrete trust state of a `.rapp` container.
///
/// Returns a typed `TrustState` enum rather than a UI string:
/// - `TrustState::Trusted`: Valid structure, authentic Ed25519 signature, publisher key installed by the owner of this device, valid payload digest.
/// - `TrustState::Untrusted`: Container is structured properly and its signature is authentic, but the publisher key was never installed by the owner of this device.
/// - `TrustState::Revoked`: Package ID or publisher key is recorded on the CRL.
/// - `TrustState::Tampered`: Payload digest mismatch, invalid cryptographic signature, or corrupted container structure.
///
/// WHY the states are disjoint: a package is only ever reported as trusted
/// when its signature verified against a key the device owner installed, and
/// a container whose signature does not verify is reported as tampered rather
/// than as an untrusted publisher.
pub fn inspect_rapp_trust(data: &[u8]) -> TrustState {
    match parse_rapp(data) {
        Ok(manifest) => manifest.trust_state,
        Err(RappError::PublisherUntrusted) => TrustState::Untrusted,
        Err(RappError::PackageRevoked | RappError::PublisherRevoked) => TrustState::Revoked,
        Err(RappError::DigestMismatch | RappError::SignatureInvalid) => TrustState::Tampered,
        Err(RappError::PackageDigestMismatch | RappError::EnvelopeRejected(_)) => TrustState::Tampered,
        Err(_) => TrustState::Tampered,
    }
}

/// Encodes the signed section a v4 or v5 container carries: the dependency
/// table and the intent table, with their lengths.
///
/// WHY THE LENGTHS COME FIRST: a reader has to know where the dependency
/// table ends before it can read the intent table, and the lengths are what
/// tell it.
fn encode_signed_section(dependencies:&[Dependency],intents:&[IntentDeclaration])->Vec<u8>{
    let mut dep=Vec::new();
    dep.extend_from_slice(&(dependencies.len() as u16).to_le_bytes());
    for d in dependencies {
        let id=d.package_id.as_bytes();
        let n=id.len().min(RAPP_MAX_PACKAGE_ID_LEN);
        dep.push(n as u8);
        dep.extend_from_slice(&id[..n]);
        match d.requirement {
            VersionRequirement::Exact(v)=>{dep.push(0);dep.extend_from_slice(&v.major.to_le_bytes());dep.extend_from_slice(&v.minor.to_le_bytes());dep.extend_from_slice(&v.patch.to_le_bytes());}
            VersionRequirement::Minimum(v)=>{dep.push(1);dep.extend_from_slice(&v.major.to_le_bytes());dep.extend_from_slice(&v.minor.to_le_bytes());dep.extend_from_slice(&v.patch.to_le_bytes());}
            VersionRequirement::Major(v)=>{dep.push(2);dep.extend_from_slice(&v.to_le_bytes());dep.extend_from_slice(&0u16.to_le_bytes());dep.extend_from_slice(&0u16.to_le_bytes());}
        }
    }
    let mut intent=Vec::new();
    intent.extend_from_slice(&(intents.len() as u16).to_le_bytes());
    for i in intents {
        let value=i.value.as_bytes();
        let n=value.len().min(RAPP_MAX_INTENT_VALUE_LEN);
        intent.push(i.kind.as_raw() as u8);
        intent.push(n as u8);
        intent.extend_from_slice(&value[..n]);
    }
    let mut section=Vec::with_capacity(8+dep.len()+intent.len());
    section.extend_from_slice(&(dep.len() as u32).to_le_bytes());
    section.extend_from_slice(&(intent.len() as u32).to_le_bytes());
    section.extend_from_slice(&dep);
    section.extend_from_slice(&intent);
    section
}

/// Lays out a RAPP v5 container and returns it with the digest of the bytes
/// its envelope signs.
///
/// WHY THE BUILDER IS SPLIT FROM THE SIGNING: the container's digest covers
/// the envelope's length, and the envelope's signatures cover the container's
/// digest, so the container has to be laid out before it can be signed and
/// signed before it can be final. This function returns the laid-out
/// container with the digest field still empty, together with the digest; the
/// caller writes the digest in, signs the envelope over it, and appends the
/// envelope.
pub fn build_rapp_v5_prefix(
    package_id:&str,
    publisher_key:&[u8;32],
    version:(u16,u16,u16),
    arch:RappArch,
    capabilities:&[u16],
    dependencies:&[Dependency],
    intents:&[IntentDeclaration],
    elf_payload:&[u8],
    envelope_len:usize,
)->(Vec<u8>,[u8;32]){
    let digest=Sha256::digest(elf_payload);
    let section=encode_signed_section(dependencies,intents);
    let mut b=Vec::with_capacity(RAPP_V5_HEADER_SIZE+capabilities.len()*2+section.len()+elf_payload.len()+envelope_len);
    b.extend_from_slice(RAPP_MAGIC); b.extend_from_slice(&RAPP_FORMAT_VERSION_V5.to_le_bytes()); b.extend_from_slice(&(arch as u16).to_le_bytes());
    let mut pkg=[0u8;32]; let n=package_id.as_bytes().len().min(RAPP_MAX_PACKAGE_ID_LEN); pkg[..n].copy_from_slice(&package_id.as_bytes()[..n]); b.extend_from_slice(&pkg);
    b.extend_from_slice(publisher_key); b.extend_from_slice(&version.0.to_le_bytes()); b.extend_from_slice(&version.1.to_le_bytes()); b.extend_from_slice(&version.2.to_le_bytes()); b.extend_from_slice(&(capabilities.len() as u16).to_le_bytes());
    b.extend_from_slice(&digest); b.extend_from_slice(&[0u8;RAPP_SIGNATURE_SIZE]); b.extend_from_slice(&(elf_payload.len() as u32).to_le_bytes()); b.extend_from_slice(&(section.len() as u32).to_le_bytes());
    b.extend_from_slice(&(envelope_len as u32).to_le_bytes()); b.extend_from_slice(&[0u8;RAPP_V5_PACKAGE_DIGEST_LEN]);
    for &cap in capabilities{b.extend_from_slice(&cap.to_le_bytes())}
    b.extend_from_slice(&section); b.extend_from_slice(elf_payload);
    let covered_end=b.len();
    let package_digest=v5_package_digest(&b,covered_end);
    (b,package_digest)
}



/// Encodes a RAPP v3 package with signed dependency metadata.
///
/// The dependency table is part of the signed message because the canonical
/// signature covers every byte between the signature field and the payload.
pub fn build_rapp_v3(
    package_id:&str,
    publisher_key:&[u8;32],
    version:(u16,u16,u16),
    arch:RappArch,
    capabilities:&[u16],
    dependencies:&[Dependency],
    elf_payload:&[u8],
    signature:&[u8;64],
)->Vec<u8>{
    let digest=Sha256::digest(elf_payload);
    let mut dep=Vec::new();
    dep.extend_from_slice(&(dependencies.len() as u16).to_le_bytes());
    for d in dependencies {
        let id=d.package_id.as_bytes();
        let n=id.len().min(RAPP_MAX_PACKAGE_ID_LEN);
        dep.push(n as u8);
        dep.extend_from_slice(&id[..n]);
        match d.requirement {
            VersionRequirement::Exact(v)=>{dep.push(0);dep.extend_from_slice(&v.major.to_le_bytes());dep.extend_from_slice(&v.minor.to_le_bytes());dep.extend_from_slice(&v.patch.to_le_bytes());}
            VersionRequirement::Minimum(v)=>{dep.push(1);dep.extend_from_slice(&v.major.to_le_bytes());dep.extend_from_slice(&v.minor.to_le_bytes());dep.extend_from_slice(&v.patch.to_le_bytes());}
            VersionRequirement::Major(v)=>{dep.push(2);dep.extend_from_slice(&v.to_le_bytes());dep.extend_from_slice(&0u16.to_le_bytes());dep.extend_from_slice(&0u16.to_le_bytes());}
        }
    }
    let header_end=RAPP_V3_HEADER_SIZE;
    let mut b=Vec::with_capacity(header_end+capabilities.len()*2+dep.len()+elf_payload.len());
    b.extend_from_slice(RAPP_MAGIC); b.extend_from_slice(&RAPP_FORMAT_VERSION_V3.to_le_bytes()); b.extend_from_slice(&(arch as u16).to_le_bytes());
    let mut pkg=[0u8;32]; let n=package_id.as_bytes().len().min(32); pkg[..n].copy_from_slice(&package_id.as_bytes()[..n]); b.extend_from_slice(&pkg);
    b.extend_from_slice(publisher_key); b.extend_from_slice(&version.0.to_le_bytes()); b.extend_from_slice(&version.1.to_le_bytes()); b.extend_from_slice(&version.2.to_le_bytes()); b.extend_from_slice(&(capabilities.len() as u16).to_le_bytes());
    b.extend_from_slice(&digest); b.extend_from_slice(signature); b.extend_from_slice(&(elf_payload.len() as u32).to_le_bytes()); b.extend_from_slice(&(dep.len() as u32).to_le_bytes());
    for &cap in capabilities{b.extend_from_slice(&cap.to_le_bytes())}
    b.extend_from_slice(&dep); b.extend_from_slice(elf_payload); b
}
/// Encodes a RAPP v4 package with signed dependency and intent metadata.
///
/// WHY v4 exists rather than an extension of v3: the intent table is a
/// different kind of declaration from a dependency, and a package that
/// declares no intents must still be describable. v4 keeps the v3 header
/// layout, adds the intent table to the signed section, and leaves every
/// earlier format byte-for-byte unchanged.
pub fn build_rapp_v4(
    package_id:&str,
    publisher_key:&[u8;32],
    version:(u16,u16,u16),
    arch:RappArch,
    capabilities:&[u16],
    dependencies:&[Dependency],
    intents:&[IntentDeclaration],
    elf_payload:&[u8],
    signature:&[u8;64],
)->Vec<u8>{
    let digest=Sha256::digest(elf_payload);
    let section=encode_signed_section(dependencies,intents);
    let header_end=RAPP_V3_HEADER_SIZE;
    let mut b=Vec::with_capacity(header_end+capabilities.len()*2+section.len()+elf_payload.len());
    b.extend_from_slice(RAPP_MAGIC); b.extend_from_slice(&RAPP_FORMAT_VERSION_V4.to_le_bytes()); b.extend_from_slice(&(arch as u16).to_le_bytes());
    let mut pkg=[0u8;32]; let n=package_id.as_bytes().len().min(32); pkg[..n].copy_from_slice(&package_id.as_bytes()[..n]); b.extend_from_slice(&pkg);
    b.extend_from_slice(publisher_key); b.extend_from_slice(&version.0.to_le_bytes()); b.extend_from_slice(&version.1.to_le_bytes()); b.extend_from_slice(&version.2.to_le_bytes()); b.extend_from_slice(&(capabilities.len() as u16).to_le_bytes());
    b.extend_from_slice(&digest); b.extend_from_slice(signature); b.extend_from_slice(&(elf_payload.len() as u32).to_le_bytes()); b.extend_from_slice(&(section.len() as u32).to_le_bytes());
    for &cap in capabilities{b.extend_from_slice(&cap.to_le_bytes())}
    b.extend_from_slice(&section); b.extend_from_slice(elf_payload); b
}

/// Encodes a RAPP v2 package. The caller must supply a real Ed25519 signature
/// over the canonical message; zero signatures are intentionally rejected by parse_rapp.
pub fn build_rapp(package_id:&str,publisher_key:&[u8;32],version:(u16,u16,u16),arch:RappArch,capabilities:&[u16],elf_payload:&[u8],signature:&[u8;64])->Vec<u8>{
    let digest=Sha256::digest(elf_payload); let header_end=RAPP_HEADER_SIZE;
    let mut b=Vec::with_capacity(header_end+capabilities.len()*2+elf_payload.len());
    b.extend_from_slice(RAPP_MAGIC); b.extend_from_slice(&RAPP_FORMAT_VERSION.to_le_bytes()); b.extend_from_slice(&(arch as u16).to_le_bytes());
    let mut pkg=[0u8;32]; let n=package_id.as_bytes().len().min(32); pkg[..n].copy_from_slice(&package_id.as_bytes()[..n]); b.extend_from_slice(&pkg);
    b.extend_from_slice(publisher_key); b.extend_from_slice(&version.0.to_le_bytes()); b.extend_from_slice(&version.1.to_le_bytes()); b.extend_from_slice(&version.2.to_le_bytes()); b.extend_from_slice(&(capabilities.len() as u16).to_le_bytes());
    b.extend_from_slice(&digest); b.extend_from_slice(signature); b.extend_from_slice(&(elf_payload.len() as u32).to_le_bytes());
    for &cap in capabilities{b.extend_from_slice(&cap.to_le_bytes())} b.extend_from_slice(elf_payload); b
}

/// Builds a signed, self-contained test RAPP container with the given id,
/// version and ELF payload, returning the container and the publisher key.
///
/// WHY this exists at module level: the reconcile tests in `registry` need a
/// blob that actually parses and binds to a registry record, which the
/// container fixtures in this file's own test module cannot share across
/// modules. The construction mirrors `create_signed_test_package_with_id`
/// (same `build_rapp` plus one Ed25519 signature over the signed message) but
/// takes the id, version, payload and a per-call seed so a registry test can
/// stage and store a binding payload with an isolated key (the seed keeps
/// parallel tests from sharing one trust entry). The caller must grant the
/// returned key trust before `parse_rapp` accepts it.
#[cfg(test)]
pub(crate) fn signed_test_container(
    package_id: &str,
    version: (u16, u16, u16),
    payload: &[u8],
    seed: u8,
) -> (Vec<u8>, [u8; 32]) {
    use ed25519_dalek::{Signer, SigningKey};
    let signing_key = SigningKey::from_bytes(&[seed; 32]);
    let pub_key = signing_key.verifying_key().to_bytes();
    let caps = [1u16];
    let placeholder_sig = [0u8; 64];
    let mut pkg = build_rapp(package_id, &pub_key, version, RappArch::X86_64, &caps, payload, &placeholder_sig);
    let payload_offset = RAPP_HEADER_SIZE + caps.len() * 2;
    let msg = signed_message(&pkg, payload_offset, payload.len());
    let sig = signing_key.sign(&msg);
    pkg[RAPP_SIGNATURE_OFFSET..RAPP_SIGNATURE_OFFSET + RAPP_SIGNATURE_SIZE]
        .copy_from_slice(&sig.to_bytes());
    (pkg, pub_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use crate::package::revocation::{REVOCATION_REGISTRY, RevocationReason};

    fn create_signed_test_package(caps: &[u16], seed: u8) -> (Vec<u8>, [u8; 32], SigningKey) {
        create_signed_test_package_with_id("org.interos.clock", caps, seed)
    }

    fn create_signed_test_package_with_id(package_id: &str, caps: &[u16], seed: u8) -> (Vec<u8>, [u8; 32], SigningKey) {
        let signing_key = SigningKey::from_bytes(&[seed; 32]);
        let pub_key = signing_key.verifying_key().to_bytes();
        let payload = b"\x7fELF_USER_BINARY_SAMPLE";
        let placeholder_sig = [0u8; 64];

        let mut pkg = build_rapp(
            package_id,
            &pub_key,
            (1, 0, 0),
            RappArch::X86_64,
            caps,
            payload,
            &placeholder_sig,
        );

        let payload_offset = RAPP_HEADER_SIZE + caps.len() * 2;
        let msg = signed_message(&pkg, payload_offset, payload.len());
        let sig = signing_key.sign(&msg);
        pkg[RAPP_SIGNATURE_OFFSET..RAPP_SIGNATURE_OFFSET + RAPP_SIGNATURE_SIZE]
            .copy_from_slice(&sig.to_bytes());

        (pkg, pub_key, signing_key)
    }

    #[test]
    fn parse_rapp_accepts_realtime_clock_read_capability() {
        let (pkg, pub_key, _) = create_signed_test_package(&[1, 24], 10);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "clock_test").unwrap();

        let manifest = parse_rapp(&pkg).expect("package requesting RealtimeClockRead (24) must parse");
        assert_eq!(manifest.package_id, "org.interos.clock");
        assert_eq!(manifest.capabilities, alloc::vec![1, 24]);
    }

    #[test]
    fn parse_rapp_rejects_unknown_capability_id() {
        let (pkg, pub_key, _) = create_signed_test_package(&[999], 11);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "unknown_cap_test").unwrap();

        let res = parse_rapp(&pkg);
        assert_eq!(res.unwrap_err(), RappError::UnknownCapability);
    }

    #[test]
    fn parse_rapp_accepts_the_declarable_capability_set() {
        // WHY the set is what it is: a signed manifest may declare ids
        // 1..=32 plus 40, 41 and 42. The contiguous ladder ends at 32 and the
        // three extension ids are named separately, because ids 33..=39 and 43
        // are audited per-app grants, consent-gated authority or authority
        // with no consumer.
        let declarable: alloc::vec::Vec<u16> = (1..=RAPP_CONTIGUOUS_CAPABILITY_ID_MAX)
            .chain(RAPP_EXTENSION_CAPABILITY_IDS.iter().copied())
            .collect();
        assert_eq!(declarable.len(), 35);
        let (pkg, pub_key, _) = create_signed_test_package(&declarable, 20);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "all_caps_test").unwrap();

        let manifest = parse_rapp(&pkg).expect("a package declaring every declarable id must parse");
        assert_eq!(manifest.capabilities, declarable);
    }

    #[test]
    fn parse_rapp_rejects_out_of_bounds_capability_ids() {
        // Negative test: 0 is rejected
        let (pkg0, pub0, _) = create_signed_test_package(&[0], 21);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub0, "cap_zero").unwrap();
        assert_eq!(parse_rapp(&pkg0).unwrap_err(), RappError::UnknownCapability);

        // Negative test: 33 is the first identifier above the contiguous ladder.
        let (pkg33, pub33, _) =
            create_signed_test_package(&[RAPP_CONTIGUOUS_CAPABILITY_ID_MAX + 1], 22);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub33, "cap_33").unwrap();
        assert_eq!(parse_rapp(&pkg33).unwrap_err(), RappError::UnknownCapability);

        // Negative test: an id above the whole ladder is rejected too.
        let (pkg999, pub999, _) = create_signed_test_package(&[999], 23);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub999, "cap_999").unwrap();
        assert_eq!(parse_rapp(&pkg999).unwrap_err(), RappError::UnknownCapability);
    }

    #[test]
    fn parse_rapp_refuses_every_id_the_manifest_may_not_declare() {
        // WHY these ids: 33..=39 and 43 are audited per-app grants,
        // consent-gated authority or authority with no consumer, so a signed
        // container must not be able to declare any of them. The refusal is
        // the parser's, and it does not depend on who signed the container.
        for id in 33u16..=39 {
            let (pkg, pub_key, _) = create_signed_test_package(&[id], 24);
            REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "excluded_cap_test").unwrap();
            assert_eq!(
                parse_rapp(&pkg).unwrap_err(),
                RappError::UnknownCapability,
                "id {} must be refused by the parser",
                id
            );
            REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
        }
        let (pkg, pub_key, _) = create_signed_test_package(&[43], 25);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "excluded_ota_test").unwrap();
        assert_eq!(parse_rapp(&pkg).unwrap_err(), RappError::UnknownCapability);
        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
    }

    #[test]
    fn the_extension_ids_are_default_denied_to_non_platform_publishers() {
        // WHY this test: naming an authority in a manifest must not become a
        // second way to obtain it. Of the declarable extension ids, only 41
        // (package.install) writes device-wide state, so only it is refused
        // for an ordinary publisher; 31, 32, 40 and 42 stay requestable.
        assert!(
            requires_platform_publisher(41),
            "id 41 (package.install) writes the device-wide package registry and must require platform trust"
        );
        for id in [31u16, 32, 40, 42] {
            assert!(
                !requires_platform_publisher(id),
                "extension id {} names authority that is not device-wide and must stay requestable",
                id
            );
        }
        // The ids a manifest may not declare at all carry no gate: they are
        // refused by the parser before a publisher is consulted.
        for id in [33u16, 34, 35, 36, 37, 38, 39, 43] {
            assert!(
                !requires_platform_publisher(id),
                "id {} is not declarable, so the publisher gate must not carry it",
                id
            );
        }
    }

    #[test]
    fn a_v4_package_carries_its_declared_handlers() {
        // WHY a package that declares a handler can be installed: the
        // declaration is part of the signed manifest, so the registry can be
        // built from what was installed rather than from what an app says.
        let signing_key = SigningKey::from_bytes(&[31; 32]);
        let pub_key = signing_key.verifying_key().to_bytes();
        let payload = b"\x7fELF_USER_BINARY_SAMPLE";
        let declarations = [
            IntentDeclaration::new(IntentKind::Mime, "image/png"),
            IntentDeclaration::new(IntentKind::Action, "org.interos.action.set_wallpaper"),
        ];
        let mut pkg = build_rapp_v4(
            "org.interos.gallery",
            &pub_key,
            (1, 0, 0),
            RappArch::X86_64,
            &[1, 25, 26],
            &[],
            &declarations,
            payload,
            &[0u8; 64],
        );
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "v4_intent_test").unwrap();

        // The signature covers the intent table, so the table is read out of
        // the signed bytes and not out of a side channel.
        let section_len = u32::from_le_bytes([pkg[0xB4], pkg[0xB5], pkg[0xB6], pkg[0xB7]]) as usize;
        let section_start = RAPP_V3_HEADER_SIZE + 3 * 2;
        let payload_offset = section_start + section_len;
        let msg = signed_message(&pkg, payload_offset, payload.len());
        let sig = signing_key.sign(&msg);
        pkg[RAPP_SIGNATURE_OFFSET..RAPP_SIGNATURE_OFFSET + RAPP_SIGNATURE_SIZE]
            .copy_from_slice(&sig.to_bytes());

        let manifest = parse_rapp(&pkg).expect("a v4 package with declared handlers must parse");
        assert_eq!(manifest.format_version, RAPP_FORMAT_VERSION_V4);
        assert_eq!(manifest.intents.len(), 2);
        assert_eq!(manifest.intents[0].kind, IntentKind::Mime);
        assert_eq!(manifest.intents[0].value, "image/png");
        assert_eq!(manifest.intents[1].kind, IntentKind::Action);
        assert_eq!(manifest.intents[1].value, "org.interos.action.set_wallpaper");
    }

    #[test]
    fn a_v4_package_with_no_declarations_still_parses() {
        let signing_key = SigningKey::from_bytes(&[32; 32]);
        let pub_key = signing_key.verifying_key().to_bytes();
        let payload = b"\x7fELF_USER_BINARY_SAMPLE";
        let mut pkg = build_rapp_v4(
            "org.interos.plain",
            &pub_key,
            (1, 0, 0),
            RappArch::X86_64,
            &[1],
            &[],
            &[],
            payload,
            &[0u8; 64],
        );
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "v4_empty_test").unwrap();
        let section_len = u32::from_le_bytes([pkg[0xB4], pkg[0xB5], pkg[0xB6], pkg[0xB7]]) as usize;
        let payload_offset = RAPP_V3_HEADER_SIZE + 2 + section_len;
        let msg = signed_message(&pkg, payload_offset, payload.len());
        let sig = signing_key.sign(&msg);
        pkg[RAPP_SIGNATURE_OFFSET..RAPP_SIGNATURE_OFFSET + RAPP_SIGNATURE_SIZE]
            .copy_from_slice(&sig.to_bytes());

        let manifest = parse_rapp(&pkg).expect("a v4 package with no handlers must parse");
        assert!(manifest.intents.is_empty());
    }

    #[test]
    fn capabilities_from_rapp_least_privilege_and_scoping() {
        use crate::capability::{CapabilityType, Rights};
        use crate::services::*;

        let all_ids: alloc::vec::Vec<u16> = (1..=24).collect();
        for id in [11, 12, 13, 14, 18, 22, 27, 41] {
            assert!(crate::task::user::capabilities_from_rapp(&[id], 0x1234).is_err(),
                "ordinary publisher must not receive platform capability {id}");
            assert!(crate::task::user::capabilities_from_rapp_with_trust(&[id], 0x1234, true).is_ok(),
                "platform publisher must retain capability {id}");
        }

        // System authority requesting capabilities succeeds
        let table = crate::task::user::capabilities_from_rapp_with_trust(&all_ids, 0x1234, true)
            .expect("capabilities_from_rapp_with_trust for 1..=24 must succeed with system authority");

        // Verify ID 18 (Global SystemControl)
        let cap18 = table.get(17).expect("slot 17 for ID 18");
        assert_eq!(cap18.cap_type, CapabilityType::SystemControl);
        assert_eq!(cap18.rights, Rights::INVOKE);
        assert_eq!(cap18.object_id, 0);

        // Verify ID 19 (Power SystemControl)
        let cap19 = table.get(18).expect("slot 18 for ID 19");
        assert_eq!(cap19.cap_type, CapabilityType::SystemControl);
        assert_eq!(cap19.rights, Rights::INVOKE);
        assert_eq!(cap19.object_id, SERVICE_POWER_CONTROL_OBJECT);

        // Verify ID 20 (Telephony SystemControl)
        let cap20 = table.get(19).expect("slot 19 for ID 20");
        assert_eq!(cap20.cap_type, CapabilityType::SystemControl);
        assert_eq!(cap20.rights, Rights::INVOKE);
        assert_eq!(cap20.object_id, SERVICE_TELEPHONY_CONTROL_OBJECT);

        // Verify ID 21 (Audio SystemControl)
        let cap21 = table.get(20).expect("slot 20 for ID 21");
        assert_eq!(cap21.cap_type, CapabilityType::SystemControl);
        assert_eq!(cap21.rights, Rights::INVOKE);
        assert_eq!(cap21.object_id, SERVICE_AUDIO_CONTROL_OBJECT);

        // Verify ID 22 (Camera SystemControl)
        let cap22 = table.get(21).expect("slot 21 for ID 22");
        assert_eq!(cap22.cap_type, CapabilityType::SystemControl);
        assert_eq!(cap22.rights, Rights::INVOKE);
        assert_eq!(cap22.object_id, SERVICE_CAMERA_CONTROL_OBJECT);

        // Verify ID 23 (Sensor SystemControl)
        let cap23 = table.get(22).expect("slot 22 for ID 23");
        assert_eq!(cap23.cap_type, CapabilityType::SystemControl);
        assert_eq!(cap23.rights, Rights::INVOKE);
        assert_eq!(cap23.object_id, SERVICE_SENSOR_CONTROL_OBJECT);

        // Verify ID 24 (RealtimeClockRead)
        let cap24 = table.get(23).expect("slot 23 for ID 24");
        assert_eq!(cap24.cap_type, CapabilityType::RealtimeClockRead);
        assert_eq!(cap24.rights, Rights::READ);
        assert_eq!(cap24.object_id, 0);

        // Verify ID 28 (AudioStream): PCM output is its own grant, not a
        // SystemControl domain, so a player holds only what it needs.
        let audio_table = crate::task::user::capabilities_from_rapp(&[28], 0)
            .expect("ID 28 must map to AudioStream");
        let cap28 = audio_table.get(0).expect("slot 0 for ID 28");
        assert_eq!(cap28.cap_type, CapabilityType::AudioStream);
        assert_eq!(cap28.rights, Rights::READ | Rights::WRITE);
        assert_eq!(cap28.object_id, 0);

        // Verify ID 29 (MemoryHeap) and 30 (ProcessThreads)
        let heap_table = crate::task::user::capabilities_from_rapp(&[29], 0)
            .expect("ID 29 must map to MemoryHeap");
        let cap29 = heap_table.get(0).expect("slot 0 for ID 29");
        assert_eq!(cap29.cap_type, CapabilityType::MemoryHeap);
        assert_eq!(cap29.rights, Rights::READ | Rights::WRITE);

        let thread_table = crate::task::user::capabilities_from_rapp(&[30], 0)
            .expect("ID 30 must map to ProcessThreads");
        let cap30 = thread_table.get(0).expect("slot 0 for ID 30");
        assert_eq!(cap30.cap_type, CapabilityType::ProcessThreads);
        assert_eq!(cap30.rights, Rights::INVOKE);

        // Verify ID 31 (InferenceService): the extension names the kernel's
        // own capability type, so the projection carries the same rights the
        // inference syscall authorises.
        let inference_table = crate::task::user::capabilities_from_rapp(&[31], 0)
            .expect("ID 31 must map to InferenceService");
        let cap31 = inference_table.get(0).expect("slot 0 for ID 31");
        assert_eq!(cap31.cap_type, CapabilityType::InferenceService);
        assert_eq!(cap31.rights, Rights::READ | Rights::INVOKE);
        assert_eq!(cap31.object_id, 0);

        // Negative tests: unknown IDs fail closed. WHY 33 and not 44: id 33 is
        // the first identifier above the contiguous ladder, and 44 is above
        // the whole declarable set.
        assert!(crate::task::user::capabilities_from_rapp(&[0], 0).is_err());
        assert!(crate::task::user::capabilities_from_rapp(&[33], 0).is_err());
        assert!(crate::task::user::capabilities_from_rapp(&[44], 0).is_err());
        assert!(crate::task::user::capabilities_from_rapp(&[999], 0).is_err());

        // A platform-publisher-gated declarable id is refused for an ordinary
        // publisher, so a manifest is never a second route to device-wide
        // authority.
        assert!(
            crate::task::user::capabilities_from_rapp(&[41], 0).is_err(),
            "id 41 must be refused for a non-platform publisher"
        );

        // The ids a manifest may not declare are refused for every publisher,
        // a platform one included: a manifest is not a route to consent-gated
        // or per-app-minted authority.
        for refused in [33u16, 34, 35, 36, 37, 38, 39, 43] {
            assert!(
                crate::task::user::capabilities_from_rapp(&[refused], 0).is_err(),
                "id {} must be refused for an ordinary publisher",
                refused
            );
            assert!(
                crate::task::user::capabilities_from_rapp_with_trust(&[refused], 0, true).is_err(),
                "id {} must be refused even for a platform publisher",
                refused
            );
        }
    }

    #[test]
    fn parse_rapp_rejects_untrusted_publisher() {
        // WHY no installation happens here: this is the shape of a package
        // that arrives from somewhere the owner never trusted. The OS ships
        // no publisher root of its own, so nothing but an explicit
        // installation can make this key acceptable.
        let (pkg, pub_key, _) = create_signed_test_package(&[1], 12);
        assert!(
            !REVOCATION_REGISTRY.lock().trusted_keys.contains_key(&pub_key),
            "the test must start from a publisher the owner never installed"
        );
        let res = parse_rapp(&pkg);
        assert_eq!(res.unwrap_err(), RappError::PublisherUntrusted);
        assert_eq!(inspect_rapp_trust(&pkg), TrustState::Untrusted);
    }

    /// The publisher becomes acceptable only when the owner of the device
    /// installs its public key into the trust store.
    ///
    /// WHY this is the whole trust model: the OS carries no public key of its
    /// own, so the installation is the only thing that can turn an unknown
    /// publisher into a trusted one.
    #[test]
    fn parse_rapp_accepts_an_operator_installed_publisher() {
        let pkg_id = "org.interos.operator_installed";
        let (pkg, pub_key, _) = create_signed_test_package_with_id(pkg_id, &[1, 24], 41);

        // Before the installation the publisher is unknown and the package is
        // refused with a truthful error.
        assert_eq!(parse_rapp(&pkg).unwrap_err(), RappError::PublisherUntrusted);

        // The owner installs the publisher public key.
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "com.example.vendor").unwrap();

        let manifest = parse_rapp(&pkg).expect("a package from an installed publisher must parse");
        assert_eq!(manifest.package_id, pkg_id);
        assert_eq!(manifest.publisher_key, pub_key);
        assert_eq!(manifest.trust_state, TrustState::Trusted);
        assert_eq!(inspect_rapp_trust(&pkg), TrustState::Trusted);

        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
    }

    /// A revoked publisher is refused even though the owner installed it.
    ///
    /// WHY this is asserted here and not only in the registry test: the
    /// install record and the CRL are two different pieces of state, and the
    /// package path has to intersect them.
    #[test]
    fn parse_rapp_rejects_a_revoked_operator_installed_publisher() {
        let pkg_id = "org.interos.revoked_operator_publisher";
        let (pkg, pub_key, _) = create_signed_test_package_with_id(pkg_id, &[1], 42);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "com.example.vendor").unwrap();
        REVOCATION_REGISTRY.lock()
            .place_key_on_crl(&pub_key, RevocationReason::KeyCompromised, 7, "owner")
            .unwrap();

        assert_eq!(parse_rapp(&pkg).unwrap_err(), RappError::PublisherRevoked);
        assert_eq!(inspect_rapp_trust(&pkg), TrustState::Revoked);

        REVOCATION_REGISTRY.lock().revoked_keys.remove(&pub_key);
        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
    }

    /// A container that does not verify is reported as tampered, not as an
    /// untrusted publisher.
    ///
    /// WHY the order matters: "the publisher is unknown" is a statement about
    /// the device, and reporting it for a forged container would describe a
    /// fault that is not the one that occurred.
    #[test]
    fn parse_rapp_reports_tampering_before_an_untrusted_publisher() {
        let (mut pkg, _pub_key, _) = create_signed_test_package(&[1], 43);
        pkg[RAPP_SIGNATURE_OFFSET] ^= 0x5A;

        assert_eq!(parse_rapp(&pkg).unwrap_err(), RappError::SignatureInvalid);
        assert_eq!(inspect_rapp_trust(&pkg), TrustState::Tampered);
    }

    #[test]
    fn parse_rapp_rejects_revoked_key() {
        let pkg_id = "org.interos.revoked_key_test";
        let (pkg, pub_key, _) = create_signed_test_package_with_id(pkg_id, &[1], 13);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "revoked_pub").unwrap();
        REVOCATION_REGISTRY.lock().place_key_on_crl(&pub_key, RevocationReason::KeyCompromised, 1, "root").unwrap();

        let res = parse_rapp(&pkg);
        assert_eq!(res.unwrap_err(), RappError::PublisherRevoked);
        assert_eq!(inspect_rapp_trust(&pkg), TrustState::Revoked);

        REVOCATION_REGISTRY.lock().revoked_keys.remove(&pub_key);
        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
    }

    #[test]
    fn parse_rapp_accepts_valid_signed_package_with_trusted_key() {
        let pkg_id = "org.interos.trusted_test";
        let (pkg, pub_key, _) = create_signed_test_package_with_id(pkg_id, &[1, 24], 50);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "trusted_dev").unwrap();

        let manifest = parse_rapp(&pkg).expect("trusted package must parse successfully");
        assert_eq!(manifest.trust_state, TrustState::Trusted);
        assert_eq!(manifest.package_id, pkg_id);
        assert_eq!(inspect_rapp_trust(&pkg), TrustState::Trusted);

        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
    }

    #[test]
    fn parse_rapp_rejects_revoked_package() {
        let pkg_id = "org.interos.revoked_pkg_test";
        let (pkg, pub_key, _) = create_signed_test_package_with_id(pkg_id, &[1], 51);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "revoked_pkg_test").unwrap();
        REVOCATION_REGISTRY.lock().place_package_on_crl(pkg_id, RevocationReason::MaliciousBehavior, 1, "root").unwrap();

        let res = parse_rapp(&pkg);
        assert_eq!(res.unwrap_err(), RappError::PackageRevoked);
        assert_eq!(inspect_rapp_trust(&pkg), TrustState::Revoked);

        REVOCATION_REGISTRY.lock().revoked_packages.remove(pkg_id);
        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
    }

    #[test]
    fn parse_rapp_rejects_tampered_payload_digest_mismatch() {
        let (mut pkg, pub_key, _) = create_signed_test_package(&[1], 52);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "tamper_test").unwrap();

        // Tamper with payload byte
        let last_idx = pkg.len() - 1;
        pkg[last_idx] ^= 0xAA;

        let res = parse_rapp(&pkg);
        assert_eq!(res.unwrap_err(), RappError::DigestMismatch);
        assert_eq!(inspect_rapp_trust(&pkg), TrustState::Tampered);
        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
    }

    #[test]
    fn parse_rapp_rejects_tampered_header_signature_invalid() {
        let (mut pkg, pub_key, _) = create_signed_test_package(&[1], 53);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "sig_tamper_test").unwrap();

        // Tamper with signature
        pkg[RAPP_SIGNATURE_OFFSET] ^= 0x55;

        let res = parse_rapp(&pkg);
        assert_eq!(res.unwrap_err(), RappError::SignatureInvalid);
        assert_eq!(inspect_rapp_trust(&pkg), TrustState::Tampered);
        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
    }

    #[test]
    fn inspect_rapp_trust_reports_discrete_typed_states() {
        // Untrusted
        let (pkg_untrusted, _, _) = create_signed_test_package(&[1], 54);
        assert_eq!(inspect_rapp_trust(&pkg_untrusted), TrustState::Untrusted);

        // Corrupted container
        assert_eq!(inspect_rapp_trust(b"NOT_A_RAPP_FILE"), TrustState::Tampered);

        // State conversions as_u8 and from_u8
        assert_eq!(TrustState::from_u8(TrustState::Trusted.as_u8()), Some(TrustState::Trusted));
        assert_eq!(TrustState::from_u8(TrustState::Untrusted.as_u8()), Some(TrustState::Untrusted));
        assert_eq!(TrustState::from_u8(TrustState::Revoked.as_u8()), Some(TrustState::Revoked));
        assert_eq!(TrustState::from_u8(TrustState::Tampered.as_u8()), Some(TrustState::Tampered));
        assert_eq!(TrustState::from_u8(4), None);
    }

    // ------------------------------------------------------------------
    // Adversarial parser-bounds tests (M15): authenticate before parse.
    // ------------------------------------------------------------------

    fn signed_v4_with_dependency(seed: u8) -> (Vec<u8>, [u8; 32], usize) {
        let signing_key = SigningKey::from_bytes(&[seed; 32]);
        let pub_key = signing_key.verifying_key().to_bytes();
        let payload = b"\x7fELF_BOUNDS_PAYLOAD";
        let deps = [Dependency {
            package_id: String::from("org.interos.dep"),
            requirement: VersionRequirement::Exact(PackageVersion::new(1, 0, 0)),
        }];
        let mut pkg = build_rapp_v4(
            "org.interos.bounds",
            &pub_key,
            (1, 0, 0),
            RappArch::X86_64,
            &[1],
            &deps,
            &[],
            payload,
            &[0u8; 64],
        );
        let section_len = u32::from_le_bytes([pkg[0xB4], pkg[0xB5], pkg[0xB6], pkg[0xB7]]) as usize;
        let section_start = RAPP_V3_HEADER_SIZE + 2;
        let payload_offset = section_start + section_len;
        let msg = signed_message(&pkg, payload_offset, payload.len());
        let sig = signing_key.sign(&msg);
        pkg[RAPP_SIGNATURE_OFFSET..RAPP_SIGNATURE_OFFSET + RAPP_SIGNATURE_SIZE]
            .copy_from_slice(&sig.to_bytes());
        (pkg, pub_key, section_start)
    }

    #[test]
    fn rapp_bounds_bad_signature_refused_before_section_parse() {
        let (mut pkg, pub_key, section_start) = signed_v4_with_dependency(91);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "bounds_order_test").unwrap();
        // Corrupt the dependency table's first id_len byte (would be
        // InvalidDependency if structure were parsed before authentication)
        // and the signature. Authentication must report the forged container.
        pkg[section_start + 8 + 2] = 0;
        pkg[RAPP_SIGNATURE_OFFSET] ^= 0x5A;
        assert_eq!(parse_rapp(&pkg).unwrap_err(), RappError::SignatureInvalid);
        assert_eq!(inspect_rapp_trust(&pkg), TrustState::Tampered);
        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
    }

    #[test]
    fn rapp_bounds_authentic_container_still_gets_structure_validated() {
        let (mut pkg, pub_key, section_start) = signed_v4_with_dependency(92);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "bounds_struct_test").unwrap();
        // Declare 33 dependencies (> RAPP_MAX_DEPENDENCIES) and re-sign so the
        // container is authentic: the structure refusal must still happen,
        // now after authentication rather than instead of it.
        pkg[section_start + 8..section_start + 10].copy_from_slice(&33u16.to_le_bytes());
        let signing_key = SigningKey::from_bytes(&[92; 32]);
        let section_len = u32::from_le_bytes([pkg[0xB4], pkg[0xB5], pkg[0xB6], pkg[0xB7]]) as usize;
        let payload_offset = section_start + section_len;
        let payload_len = pkg.len() - payload_offset;
        let msg = signed_message(&pkg, payload_offset, payload_len);
        let sig = signing_key.sign(&msg);
        pkg[RAPP_SIGNATURE_OFFSET..RAPP_SIGNATURE_OFFSET + RAPP_SIGNATURE_SIZE]
            .copy_from_slice(&sig.to_bytes());
        assert_eq!(parse_rapp(&pkg).unwrap_err(), RappError::TooManyDependencies);
        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
    }

    #[test]
    fn rapp_bounds_signature_range_overflow_refused_without_panic() {
        let (pkg, pub_key, _) = signed_v4_with_dependency(93);
        let sig = [0u8; 64];
        assert_eq!(
            verify_rapp_signature(&pkg, &pub_key, &sig, usize::MAX, 1),
            Err(RappError::PayloadOverflow)
        );
        assert_eq!(
            verify_rapp_signature(&pkg, &pub_key, &sig, 0, pkg.len()),
            Err(RappError::PayloadOverflow)
        );
        assert_eq!(
            verify_rapp_signature(&pkg, &pub_key, &sig, pkg.len(), 1),
            Err(RappError::PayloadOverflow)
        );
    }

    #[test]
    fn parse_rapp_rejects_unsafe_package_ids() {
        assert!(!is_valid_package_id(""));
        assert!(!is_valid_package_id("org.interos/evil"));
        assert!(!is_valid_package_id("org.interos\\evil"));
        assert!(!is_valid_package_id("org..interos"));
        assert!(!is_valid_package_id("org.interos\0evil"));
        assert!(!is_valid_package_id("org.interos.this_package_id_is_33"));
        assert!(is_valid_package_id("org.interos.valid_32_byte_pkg_id"));

        for bad_id in ["org.interos/evil", "org.interos\\evil", "org..evil", ""] {
            let (pkg, pub_key, _) = create_signed_test_package_with_id(bad_id, &[1], 94);
            REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "bad_id_test").unwrap();
            assert_eq!(parse_rapp(&pkg).unwrap_err(), RappError::InvalidPackageId);
            REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
        }
    }

    // ------------------------------------------------------------------
    // Adversarial parser suite (Workstream C / G2): the real Rust parser
    // against truncated, oversized and malformed containers.
    //
    // WHY this suite exists: the Python fuzz contract
    // (tests/test_parser_fuzz_contract.py) exercises a Python model of the
    // v2 header parser, not `parse_rapp` itself. These tests drive the real
    // parser with genuinely signed containers and then tamper or truncate
    // them, asserting the specific `RappError` each shape must produce. A
    // panic anywhere in the parser fails these tests as loudly as a wrong
    // error code.
    // ------------------------------------------------------------------

    /// Builds and genuinely signs a v3 or v4 container. The builder lays the
    /// container out and the test signs the canonical message over the bytes
    /// the signature field and the payload length name, exactly as the
    /// production tool does; a container that is not authentic never reaches
    /// the structure checks these tests pin.
    fn sign_test_package(
        version: u16,
        package_id: &str,
        caps: &[u16],
        deps: &[Dependency],
        intents: &[IntentDeclaration],
        payload: &[u8],
        seed: u8,
    ) -> (Vec<u8>, [u8; 32]) {
        let signing_key = SigningKey::from_bytes(&[seed; 32]);
        let pub_key = signing_key.verifying_key().to_bytes();
        let mut pkg = match version {
            RAPP_FORMAT_VERSION_V3 => build_rapp_v3(
                package_id, &pub_key, (1, 0, 0), RappArch::X86_64,
                caps, deps, payload, &[0u8; 64],
            ),
            _ => build_rapp_v4(
                package_id, &pub_key, (1, 0, 0), RappArch::X86_64,
                caps, deps, intents, payload, &[0u8; 64],
            ),
        };
        let section_len = u32::from_le_bytes([pkg[0xB4], pkg[0xB5], pkg[0xB6], pkg[0xB7]]) as usize;
        let cap_count = u16::from_le_bytes([pkg[78], pkg[79]]) as usize;
        let payload_offset = RAPP_V3_HEADER_SIZE + cap_count * 2 + section_len;
        let msg = signed_message(&pkg, payload_offset, payload.len());
        let sig = signing_key.sign(&msg);
        pkg[RAPP_SIGNATURE_OFFSET..RAPP_SIGNATURE_OFFSET + RAPP_SIGNATURE_SIZE]
            .copy_from_slice(&sig.to_bytes());
        (pkg, pub_key)
    }

    /// WHY the ladder is uniform: below the capability table the parser has
    /// not read enough bytes to name the package, and every cut at or above
    /// it breaks a length field, so the refusal is `BufferTooShort` below
    /// `caps_end` and `PayloadOverflow` above it -- for every single cut
    /// length, not only the header-field boundaries. The intact container is
    /// the control that proves the truncation, not the harness, is what
    /// fails. A parser panic at any cut fails the test as loudly as a wrong
    /// error code.
    fn adversarial_truncation_ladder(pkg: &[u8], caps_end: usize, label: &str) {
        for len in 0..pkg.len() {
            let err = parse_rapp(&pkg[..len])
                .expect_err(&alloc::format!("{}: truncating to {} bytes must be refused", label, len));
            let expected = if len < caps_end {
                RappError::BufferTooShort
            } else {
                RappError::PayloadOverflow
            };
            assert_eq!(
                err, expected,
                "{}: truncating to {} bytes (caps_end={})", label, len, caps_end
            );
        }
        assert!(
            parse_rapp(pkg).is_ok(),
            "{}: the intact container must parse (the control)",
            label
        );
    }

    #[test]
    fn adversarial_v2_truncation_at_every_offset_is_refused_without_panic() {
        let (pkg, pub_key, _) = create_signed_test_package_with_id("org.interos.adv_v2", &[1, 24], 60);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "adv_v2_ladder").unwrap();
        let cap_count = u16::from_le_bytes([pkg[78], pkg[79]]) as usize;
        let caps_end = RAPP_HEADER_SIZE + cap_count * 2;
        adversarial_truncation_ladder(&pkg, caps_end, "v2");
        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
    }

    #[test]
    fn adversarial_v3_truncation_at_every_offset_is_refused_without_panic() {
        let payload = b"\x7fELF_USER_BINARY_SAMPLE";
        let (pkg, pub_key) =
            sign_test_package(RAPP_FORMAT_VERSION_V3, "org.interos.adv_v3", &[1, 24], &[], &[], payload, 61);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "adv_v3_ladder").unwrap();
        let cap_count = u16::from_le_bytes([pkg[78], pkg[79]]) as usize;
        let caps_end = RAPP_V3_HEADER_SIZE + cap_count * 2;
        adversarial_truncation_ladder(&pkg, caps_end, "v3");
        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
    }

    #[test]
    fn adversarial_v4_truncation_at_every_offset_is_refused_without_panic() {
        let payload = b"\x7fELF_USER_BINARY_SAMPLE";
        let (pkg, pub_key) =
            sign_test_package(RAPP_FORMAT_VERSION_V4, "org.interos.adv_v4", &[1, 24], &[], &[], payload, 62);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "adv_v4_ladder").unwrap();
        let cap_count = u16::from_le_bytes([pkg[78], pkg[79]]) as usize;
        let caps_end = RAPP_V3_HEADER_SIZE + cap_count * 2;
        adversarial_truncation_ladder(&pkg, caps_end, "v4");
        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
    }

    #[test]
    fn adversarial_header_field_tampering_is_refused_with_specific_errors() {
        // WHY no re-signing: the bound checks run before any signature work,
        // so a tampered container is refused by the field that lies, not by
        // the signature over the tampered bytes. That ordering is part of
        // what these assertions pin.
        let (pkg, pub_key, _) = create_signed_test_package_with_id("org.interos.adv_fields", &[1], 63);
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "adv_fields").unwrap();

        // cap_count = 0xFFFF: above the 1024 bound.
        let mut bad = pkg.clone();
        bad[78] = 0xFF;
        bad[79] = 0xFF;
        assert_eq!(parse_rapp(&bad).unwrap_err(), RappError::TooManyCapabilities);

        // payload_len = u32::MAX: the payload end is unreachable.
        let mut bad = pkg.clone();
        bad[0xB0..0xB4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse_rapp(&bad).unwrap_err(), RappError::PayloadOverflow);

        // Zero publisher key: "signed by nobody" is refused before the
        // signature is consulted.
        let mut bad = pkg.clone();
        bad[40..72].fill(0);
        assert_eq!(parse_rapp(&bad).unwrap_err(), RappError::InvalidPublisherKey);

        // Trailing garbage: the container must end exactly at the payload.
        let mut bad = pkg.clone();
        bad.push(0x00);
        assert_eq!(parse_rapp(&bad).unwrap_err(), RappError::PayloadOverflow);

        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);

        // v3/v4: the signed section length is checked too, the payload bound
        // is the same, and trailing garbage hits the same exact-end rule.
        for (version, seed) in [(RAPP_FORMAT_VERSION_V3, 64u8), (RAPP_FORMAT_VERSION_V4, 65)] {
            let (pkg, _) = sign_test_package(
                version, "org.interos.adv_section", &[1], &[], &[], b"section-payload-1234", seed,
            );

            let mut bad = pkg.clone();
            bad[0xB4..0xB8].copy_from_slice(&u32::MAX.to_le_bytes());
            assert_eq!(
                parse_rapp(&bad).unwrap_err(),
                RappError::PayloadOverflow,
                "v{} section_len = u32::MAX",
                version
            );

            let mut bad = pkg.clone();
            bad[0xB0..0xB4].copy_from_slice(&u32::MAX.to_le_bytes());
            assert_eq!(
                parse_rapp(&bad).unwrap_err(),
                RappError::PayloadOverflow,
                "v{} payload_len = u32::MAX",
                version
            );

            let mut bad = pkg.clone();
            bad.push(0x00);
            assert_eq!(
                parse_rapp(&bad).unwrap_err(),
                RappError::PayloadOverflow,
                "v{} trailing garbage",
                version
            );
        }
    }

    #[test]
    fn adversarial_package_ids_are_refused_or_truncated_by_design() {
        let signing_key = SigningKey::from_bytes(&[66u8; 32]);
        let pub_key = signing_key.verifying_key().to_bytes();
        let payload = b"\x7fELF_USER_BINARY_SAMPLE";

        // Invalid UTF-8 in the id field, with no NUL to truncate at: the
        // parser cannot name the package and refuses it. The id check runs
        // before any signature work.
        let mut pkg = build_rapp(
            "org.interos.adv_utf8", &pub_key, (1, 0, 0), RappArch::X86_64, &[1], payload, &[0u8; 64],
        );
        pkg[8..40].fill(0xFF);
        assert_eq!(parse_rapp(&pkg).unwrap_err(), RappError::InvalidPackageId);

        // A NUL that truncates the id to an invalid identifier ("..") is
        // refused by the same validator.
        let mut pkg = build_rapp(
            "org.interos.adv_nul", &pub_key, (1, 0, 0), RappArch::X86_64, &[1], payload, &[0u8; 64],
        );
        pkg[8..40].fill(0);
        pkg[8] = b'.';
        pkg[9] = b'.';
        assert_eq!(parse_rapp(&pkg).unwrap_err(), RappError::InvalidPackageId);

        // WHY the third case is pinned as accepted: the fixed-width id field
        // is NUL-terminated by design, so a NUL inside the field truncates
        // the id and the truncated id is what the device acts on. "a" is a
        // valid identifier, so a genuinely signed container over those bytes
        // parses as the truncated id -- no panic, and no ambiguity about
        // which id the manifest carries.
        let mut pkg = build_rapp(
            "a", &pub_key, (1, 0, 0), RappArch::X86_64, &[1], payload, &[0u8; 64],
        );
        let payload_offset = RAPP_HEADER_SIZE + 2;
        let msg = signed_message(&pkg, payload_offset, payload.len());
        let sig = signing_key.sign(&msg);
        pkg[RAPP_SIGNATURE_OFFSET..RAPP_SIGNATURE_OFFSET + RAPP_SIGNATURE_SIZE]
            .copy_from_slice(&sig.to_bytes());
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "adv_nul_truncated").unwrap();
        let manifest = parse_rapp(&pkg).expect("the NUL-truncated id 'a' is a valid identifier");
        assert_eq!(manifest.package_id, "a");
        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
    }

    #[test]
    fn adversarial_dependency_id_with_nul_is_refused() {
        // WHY this is a separate case: the dependency table has no NUL
        // truncation -- its ids are length-prefixed, so an embedded NUL
        // reaches `is_valid_package_id` and is refused. The refusal happens
        // after authentication, so the container must be genuinely signed.
        let dep = Dependency {
            package_id: String::from("com\0dep"),
            requirement: VersionRequirement::Exact(PackageVersion::new(1, 0, 0)),
        };
        let (pkg, pub_key) = sign_test_package(
            RAPP_FORMAT_VERSION_V3,
            "org.interos.adv_dep_nul",
            &[1],
            &[dep],
            &[],
            b"\x7fELF_USER_BINARY_SAMPLE",
            67,
        );
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "adv_dep_nul").unwrap();
        assert_eq!(parse_rapp(&pkg).unwrap_err(), RappError::InvalidDependency);
        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
    }

    #[test]
    fn adversarial_capability_ids_33_and_43_are_refused_in_v3_and_v4() {
        // WHY v3/v4: the v2 parser's refusal of these ids is already pinned
        // by `parse_rapp_refuses_every_id_the_manifest_may_not_declare`.
        // The capability check runs after authentication, so the container
        // must be genuinely signed and its publisher trusted.
        for id in [33u16, 43] {
            for (version, seed) in [(RAPP_FORMAT_VERSION_V3, 68u8), (RAPP_FORMAT_VERSION_V4, 69)] {
                let (pkg, pub_key) = sign_test_package(
                    version,
                    "org.interos.adv_cap",
                    &[id],
                    &[],
                    &[],
                    b"\x7fELF_USER_BINARY_SAMPLE",
                    seed,
                );
                REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "adv_cap").unwrap();
                assert_eq!(
                    parse_rapp(&pkg).unwrap_err(),
                    RappError::UnknownCapability,
                    "v{} must refuse capability id {}",
                    version, id
                );
                REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
            }
        }
    }

    #[test]
    fn adversarial_v5_truncated_and_oversized_envelope_are_refused() {
        let signing_key = SigningKey::from_bytes(&[70u8; 32]);
        let pub_key = signing_key.verifying_key().to_bytes();
        let payload = b"v5-payload-bytes!!!";
        const ENVELOPE_LEN: usize = 64;
        let (prefix, package_digest) = build_rapp_v5_prefix(
            "org.interos.adv_v5",
            &pub_key,
            (1, 0, 0),
            RappArch::X86_64,
            &[1],
            &[],
            &[],
            payload,
            ENVELOPE_LEN,
        );
        let mut container = prefix;
        container[RAPP_V5_PACKAGE_DIGEST_OFFSET..RAPP_V5_PACKAGE_DIGEST_OFFSET + RAPP_V5_PACKAGE_DIGEST_LEN]
            .copy_from_slice(&package_digest);
        // A placeholder envelope of the declared length: structurally the
        // container is complete and both digests agree, so the refusal must
        // come from the envelope parser, not from a length field.
        container.extend_from_slice(&[0xAAu8; ENVELOPE_LEN]);

        // The control: the intact container reaches envelope verification.
        assert!(matches!(
            parse_rapp(&container).unwrap_err(),
            RappError::EnvelopeRejected(_)
        ));

        let cap_count = u16::from_le_bytes([container[78], container[79]]) as usize;
        let caps_end = RAPP_V5_HEADER_SIZE + cap_count * 2;
        // Truncation at every offset: below the capability table the v5
        // header is short; every cut at or above it breaks a length field.
        for len in 0..container.len() {
            let err = parse_rapp(&container[..len])
                .expect_err("a truncated v5 container must be refused");
            let expected = if len < caps_end {
                RappError::BufferTooShort
            } else {
                RappError::PayloadOverflow
            };
            assert_eq!(err, expected, "truncating the v5 container to {} bytes", len);
        }

        // Oversized envelope: the declared length cannot fit, so the
        // container cannot end exactly at the envelope.
        let mut oversized = container.clone();
        oversized[RAPP_V5_ENVELOPE_LEN_OFFSET..RAPP_V5_ENVELOPE_LEN_OFFSET + 4]
            .copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse_rapp(&oversized).unwrap_err(), RappError::PayloadOverflow);
    }

    /// Builds a genuinely hybrid-signed v5 container: real Ed25519 and real
    /// ML-DSA-65 signatures over the one envelope message, the envelope's
    /// digest being the covered-package digest. Mirrors the production
    /// tool's construction (`tools/interos.py`, `build_rapp_v5_container`)
    /// and the signing order the kernel test keys follow: the signature
    /// lengths are fixed before the message is computed, and the signatures
    /// are filled in once the message is final.
    ///
    /// Returns the container, the Ed25519 publisher key, and the ML-DSA-65
    /// public key the device has to install.
    fn build_hybrid_v5_container(
        package_id: &str,
        caps: &[u16],
        payload: &[u8],
        seed: u8,
        pq_seed: u8,
    ) -> (Vec<u8>, [u8; 32], alloc::vec::Vec<u8>) {
        use ed25519_dalek::Signer;
        use interos_pqc::{
            mldsa::{ml_dsa_65_keygen, ml_dsa_65_sign_deterministic},
            SignatureAlgorithm, SignatureEntry, ENVELOPE_HEADER_LEN, ML_DSA_65_SIGNATURE_LEN,
        };
        use crate::crypto::signature_envelope::key_id_for_ed25519_key;
        use crate::package::revocation::pq_key_id;

        let signing_key = SigningKey::from_bytes(&[seed; 32]);
        let pub_key = signing_key.verifying_key().to_bytes();
        let (pq_pk, pq_sk) = ml_dsa_65_keygen(&[pq_seed; 32]).expect("ML-DSA-65 key generation");
        let ed_key_id = key_id_for_ed25519_key(&pub_key);
        let mldsa_key_id = pq_key_id(pq_pk.as_slice());

        // The envelope length is fixed before signing: the signed message
        // carries every entry's signature length, and the container header
        // declares the trailer length before the covered digest is computed.
        let envelope_len = ENVELOPE_HEADER_LEN
            + (2 + 32 + 2 + 64)
            + (2 + 32 + 2 + ML_DSA_65_SIGNATURE_LEN);
        let (mut container, package_digest) = build_rapp_v5_prefix(
            package_id,
            &pub_key,
            (1, 0, 0),
            RappArch::X86_64,
            caps,
            &[],
            &[],
            payload,
            envelope_len,
        );
        container[RAPP_V5_PACKAGE_DIGEST_OFFSET
            ..RAPP_V5_PACKAGE_DIGEST_OFFSET + RAPP_V5_PACKAGE_DIGEST_LEN]
            .copy_from_slice(&package_digest);

        let mut envelope = SignatureEnvelope {
            payload_digest: package_digest,
            entries: alloc::vec![
                SignatureEntry {
                    algorithm: SignatureAlgorithm::Ed25519,
                    key_id: ed_key_id,
                    signature: alloc::vec![0u8; 64],
                },
                SignatureEntry {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    key_id: mldsa_key_id,
                    signature: alloc::vec![0u8; ML_DSA_65_SIGNATURE_LEN],
                },
            ],
        };
        let message = envelope
            .signed_message()
            .expect("the envelope signs over a message it can compute");
        envelope.entries[0].signature = signing_key.sign(&message).to_bytes().to_vec();
        envelope.entries[1].signature = ml_dsa_65_sign_deterministic(&pq_sk, &message, &[])
            .expect("ML-DSA-65 signing")
            .as_slice()
            .to_vec();
        let envelope_bytes = envelope.to_bytes().expect("the envelope writes bytes the format allows");
        assert_eq!(
            envelope_bytes.len(),
            envelope_len,
            "the envelope is exactly the length the header declares"
        );
        container.extend_from_slice(&envelope_bytes);
        (container, pub_key, pq_pk.as_slice().to_vec())
    }

    /// Installs the v5 test's roots: the Ed25519 publisher in the package
    /// trust store and the ML-DSA-65 public key in the package post-quantum
    /// trust store. Returns nothing; the caller removes both by key.
    fn install_v5_test_roots(pub_key: &[u8; 32], pq_pk: &[u8], publisher: &str) {
        use interos_pqc::SignatureAlgorithm;
        let mut reg = REVOCATION_REGISTRY.lock();
        reg.grant_trust_root(*pub_key, publisher).expect("the trust store has room");
        reg.grant_pq_trust_root(false, SignatureAlgorithm::MlDsa65, pq_pk, publisher)
            .expect("the post-quantum trust store has room");
    }

    fn remove_v5_test_roots(pub_key: &[u8; 32], pq_pk: &[u8]) {
        use crate::package::revocation::pq_key_id;
        let mut reg = REVOCATION_REGISTRY.lock();
        reg.trusted_keys.remove(pub_key);
        reg.trusted_pq_keys.remove(&pq_key_id(pq_pk));
    }

    /// The production v5 integration, positively: a container genuinely
    /// signed with Ed25519 and ML-DSA-65 against owner-installed roots is
    /// admitted, and the device reports the hybrid protection its envelope's
    /// required set established.
    ///
    /// WHY this test exists beside the component tests: the digest-field
    /// skip, the envelope parse, the bound-classical-key verification and
    /// the trust-store lookup are each exercised in isolation elsewhere, but
    /// no kernel test drove `parse_rapp` through the whole production
    /// integration with genuinely signed bytes. A flipped capability byte --
    /// a byte the envelope covers -- must be refused as a package-digest
    /// mismatch, which is the covered-digest check doing its job on the
    /// integration path.
    #[test]
    fn parse_rapp_admits_a_genuinely_hybrid_signed_v5_container() {
        // WHY the OTA mutex: this test installs roots in the global trust
        // store, and the package-registry floor-reassert test reads the same
        // store's pq maps on both halves; without the shared guard the two
        // race under parallel scheduling.
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let payload = b"v5-hybrid-payload!!!";
        let (container, pub_key, pq_pk) =
            build_hybrid_v5_container("org.interos.v5_hybrid_ok", &[1], payload, 81, 82);

        install_v5_test_roots(&pub_key, &pq_pk, "v5-hybrid-publisher");
        let manifest = parse_rapp(&container)
            .expect("a genuinely hybrid-signed v5 container against installed roots must parse");
        // WHY the roots are removed before the assertions: a failed assertion
        // must not leave the device's trust state changed for every test that
        // runs after this one.
        remove_v5_test_roots(&pub_key, &pq_pk);

        assert_eq!(manifest.format_version, RAPP_FORMAT_VERSION_V5);
        assert_eq!(manifest.package_id, "org.interos.v5_hybrid_ok");
        assert_eq!(manifest.publisher_key, pub_key);
        assert_eq!(
            manifest.protection,
            ProtectionLevel::Hybrid,
            "the device reports the protection its envelope's required set established"
        );
        assert_eq!(
            manifest.payload_digest,
            crate::crypto::Sha256::digest(payload),
            "the payload digest the container names is the payload's digest"
        );
        assert_eq!(
            manifest.signature, [0u8; 64],
            "the v5 signatures live in the envelope, not in the header field"
        );

        // A flipped capability byte changes the covered-package digest, so
        // the container is refused before the envelope is consulted.
        let mut tampered = container.clone();
        tampered[RAPP_V5_HEADER_SIZE] ^= 0xFF;
        assert_eq!(
            parse_rapp(&tampered).unwrap_err(),
            RappError::PackageDigestMismatch,
            "an edited capability byte is an edit to the covered package"
        );
    }

    /// The v5 verification order: the revocation list is consulted before
    /// the envelope, and the envelope is verified before the trust store.
    ///
    /// WHY each half is pinned with a container that the LATER check would
    /// also refuse: a revoked package with a broken envelope must report the
    /// revocation (the envelope fault would mask it if the envelope were
    /// parsed first), and an untrusted publisher with a broken post-quantum
    /// signature must report the envelope fault (the trust fault would mask
    /// it if the trust store were consulted first).
    #[test]
    fn parse_rapp_v5_checks_revocation_before_the_envelope_and_trust_after_it() {
        // WHY the OTA mutex: same global trust store as the hybrid-admit
        // test above; the floor-reassert test reads it concurrently.
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        use interos_pqc::ML_DSA_65_SIGNATURE_LEN;
        let payload = b"v5-order-payload!!";
        let (container, pub_key, pq_pk) =
            build_hybrid_v5_container("org.interos.v5_order", &[1], payload, 83, 84);

        // Case A: a revoked package is refused before its envelope is parsed.
        // The envelope's ML-DSA-65 signature is broken here, so an envelope-
        // first order would report EnvelopeRejected instead.
        {
            let mut reg = REVOCATION_REGISTRY.lock();
            reg.grant_trust_root(pub_key, "v5-order-publisher").unwrap();
            reg.grant_pq_trust_root(false, interos_pqc::SignatureAlgorithm::MlDsa65, &pq_pk, "v5-order-publisher")
                .unwrap();
            reg.place_package_on_crl("org.interos.v5_order", RevocationReason::MaliciousBehavior, 1, "owner")
                .unwrap();
        }
        let mut broken_pq = container.clone();
        broken_pq[container.len() - ML_DSA_65_SIGNATURE_LEN + 10] ^= 0xFF;
        assert_eq!(
            parse_rapp(&broken_pq).unwrap_err(),
            RappError::PackageRevoked,
            "the revocation list must be consulted before the envelope"
        );
        {
            let mut reg = REVOCATION_REGISTRY.lock();
            reg.revoked_packages.remove("org.interos.v5_order");
        }

        // Case B: the publisher is not installed and the post-quantum
        // signature is broken -- the envelope fault must be reported, not the
        // trust fault. Case A's installation is still in place, so withdraw
        // the publisher's trust root; the post-quantum root stays.
        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pub_key);
        let mut broken_pq = container.clone();
        broken_pq[container.len() - ML_DSA_65_SIGNATURE_LEN + 10] ^= 0xFF;
        assert!(
            matches!(
                parse_rapp(&broken_pq).unwrap_err(),
                RappError::EnvelopeRejected(_)
            ),
            "the envelope must be verified before the trust store is consulted"
        );

        // Case C: the envelope is genuine and the publisher is not installed
        // -- the envelope verifies and the trust store refuses.
        assert_eq!(
            parse_rapp(&container).unwrap_err(),
            RappError::PublisherUntrusted
        );

        remove_v5_test_roots(&pub_key, &pq_pk);
    }
}
