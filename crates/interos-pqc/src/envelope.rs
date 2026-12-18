// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The versioned hybrid signature envelope.
//!
//! WHY AN ENVELOPE AND NOT A SECOND SIGNATURE FIELD: a device that has to
//! survive the arrival of a post-quantum signature scheme needs one format
//! that can carry a classical signature, a post-quantum signature, or both,
//! and that says which is which without the reader guessing from a length. It
//! also needs the *device* -- not the artifact -- to decide what must verify,
//! because an artifact that names its own protection level is an artifact that
//! can ask to be checked less strictly.
//!
//! THE FORMAT (version 1), all integers little-endian:
//!
//! ```text
//! offset  size  field
//!      0     4  magic "IOSQ"
//!      4     1  format version (1)
//!      5     1  algorithm count (1..=4)
//!      6     2  flags (must be zero)
//!      8    32  payload digest (SHA-256 of the signed payload)
//!     40   ..  one entry per signature:
//!                  2  algorithm identifier
//!                 32  key identifier (the publisher key or a key id)
//!                  2  signature length
//!              ..  ..  signature bytes
//! ```
//!
//! WHAT EACH SIGNATURE COVERS: the domain separator, the header above, and
//! the *headers* of every entry -- algorithm identifier, key identifier and
//! signature length -- but not the signature bytes themselves. That binds the
//! algorithm list and the key list into every signature, so an attacker who
//! removes a signature, swaps an algorithm identifier or redirects a signature
//! at another key invalidates every signature in the envelope.
//!
//! WHY THE POLICY IS NOT PART OF THE ENVELOPE: the envelope states what the
//! signer produced. The device states what it will accept. A policy of
//! "classical and post-quantum" that travelled inside the artifact would be a
//! policy the artifact chooses, and a downgrade would be a matter of editing
//! four bytes. Here the policy is a value the verification site constructs,
//! and an envelope that does not satisfy it is refused.

extern crate alloc;

use alloc::vec::Vec;

/// The magic that opens every envelope.
pub const ENVELOPE_MAGIC: [u8; 4] = *b"IOSQ";

/// The envelope format version this implementation reads.
pub const ENVELOPE_VERSION: u8 = 1;

/// The size of the fixed header.
pub const ENVELOPE_HEADER_LEN: usize = 40;

/// The largest number of signatures one envelope may carry.
pub const MAX_SIGNATURES: usize = 4;

/// The length of the payload digest.
pub const DIGEST_LEN: usize = 32;

/// The length of a key identifier.
pub const KEY_ID_LEN: usize = 32;

/// The largest signature this envelope will carry (a SLH-DSA signature is the
/// largest signature any current standard produces).
pub const MAX_SIGNATURE_LEN: usize = 8192;

/// The largest envelope the format allows.
///
/// WHY THIS IS A CONSTANT AND NOT AN ACCIDENT OF THE PARSER: the format bounds
/// the algorithm count and every signature length, so the largest envelope is
/// the header plus four entries of the longest signature the format allows.
/// Naming the bound lets the reader refuse an oversized envelope before it
/// walks it, and lets the writer refuse to produce one it could not read back.
pub const MAX_ENVELOPE_BYTES: usize =
    ENVELOPE_HEADER_LEN + MAX_SIGNATURES * (2 + KEY_ID_LEN + 2 + MAX_SIGNATURE_LEN);

/// The domain separator every signature in an envelope is computed over.
pub const SIGNING_DOMAIN: &[u8] = b"INTEROS-SIG-ENV-V1";

/// The signature schemes an envelope may name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SignatureAlgorithm {
    /// Ed25519 (RFC 8032): the classical scheme the repository already used.
    Ed25519 = 1,
    /// ML-DSA-65 (NIST FIPS 204): the post-quantum scheme chosen for package
    /// and update signing.
    MlDsa65 = 2,
    /// SLH-DSA-SHA2-128s (NIST FIPS 205): the hash-based post-quantum scheme
    /// considered for long-lived offline signing roots, where a signature has
    /// to stay verifiable for decades.
    SlhDsa128s = 3,
    /// ML-DSA-87 (NIST FIPS 204): the higher-security parameter set.
    MlDsa87 = 4,
    /// ECDSA over P-256 with SHA-256: the classical scheme Android APK
    /// interoperability needs.
    EcdsaP256Sha256 = 5,
}

impl SignatureAlgorithm {
    /// The identifier this algorithm carries in an envelope.
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// The algorithm an identifier names, if this implementation knows it.
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            1 => Some(SignatureAlgorithm::Ed25519),
            2 => Some(SignatureAlgorithm::MlDsa65),
            3 => Some(SignatureAlgorithm::SlhDsa128s),
            4 => Some(SignatureAlgorithm::MlDsa87),
            5 => Some(SignatureAlgorithm::EcdsaP256Sha256),
            _ => None,
        }
    }

    /// Whether the algorithm is a post-quantum one.
    pub const fn is_post_quantum(self) -> bool {
        matches!(
            self,
            SignatureAlgorithm::MlDsa65 | SignatureAlgorithm::SlhDsa128s | SignatureAlgorithm::MlDsa87
        )
    }

    /// Whether the algorithm is a classical one.
    pub const fn is_classical(self) -> bool {
        !self.is_post_quantum()
    }

    /// The name of the algorithm, for the device's own reports.
    pub const fn name(self) -> &'static str {
        match self {
            SignatureAlgorithm::Ed25519 => "Ed25519",
            SignatureAlgorithm::MlDsa65 => "ML-DSA-65",
            SignatureAlgorithm::SlhDsa128s => "SLH-DSA-SHA2-128s",
            SignatureAlgorithm::MlDsa87 => "ML-DSA-87",
            SignatureAlgorithm::EcdsaP256Sha256 => "ECDSA-P256-SHA256",
        }
    }
}

/// A set of algorithms, held as a bitmask over the algorithm identifiers.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct AlgorithmSet(u8);

impl AlgorithmSet {
    /// An empty set.
    pub const fn empty() -> Self {
        AlgorithmSet(0)
    }

    /// Adds an algorithm to the set.
    pub fn insert(&mut self, algorithm: SignatureAlgorithm) {
        self.0 |= 1u8 << (algorithm.id() - 1);
    }

    /// Whether the set holds the algorithm.
    pub const fn contains(self, algorithm: SignatureAlgorithm) -> bool {
        self.0 & (1u8 << (algorithm.id() - 1)) != 0
    }

    /// Whether the set holds nothing.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether `self` is a subset of `other`.
    pub const fn is_subset_of(self, other: AlgorithmSet) -> bool {
        (self.0 & !other.0) == 0
    }

    /// Whether the set contains at least one post-quantum algorithm.
    pub const fn has_post_quantum(self) -> bool {
        self.contains(SignatureAlgorithm::MlDsa65)
            || self.contains(SignatureAlgorithm::SlhDsa128s)
            || self.contains(SignatureAlgorithm::MlDsa87)
    }

    /// Whether the set contains at least one classical algorithm.
    pub const fn has_classical(self) -> bool {
        self.contains(SignatureAlgorithm::Ed25519)
            || self.contains(SignatureAlgorithm::EcdsaP256Sha256)
    }
}

/// What an envelope's signatures add up to, as the device reports it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProtectionLevel {
    /// Only classical signatures were required and verified.
    ClassicalOnly,
    /// Only post-quantum signatures were required and verified.
    PostQuantumOnly,
    /// A classical and a post-quantum signature were both required and verified.
    Hybrid,
}

impl ProtectionLevel {
    /// The name of the level, for the device's own reports.
    pub const fn name(self) -> &'static str {
        match self {
            ProtectionLevel::ClassicalOnly => "classical only",
            ProtectionLevel::PostQuantumOnly => "post-quantum only",
            ProtectionLevel::Hybrid => "hybrid classical and post-quantum",
        }
    }
}

/// What a successful verification established.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ProtectionReport {
    /// The protection the required set asks for and the signatures deliver.
    pub level: ProtectionLevel,
    /// The algorithms that were required and verified.
    pub verified: AlgorithmSet,
    /// The algorithms the envelope carried, verified or not.
    pub present: AlgorithmSet,
}

/// Why an envelope was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SignatureError {
    /// The bytes do not hold a whole envelope.
    TooShort,
    /// The bytes do not open with the envelope magic.
    BadMagic,
    /// The envelope names a format version this implementation does not read.
    UnsupportedVersion,
    /// The flags field carries bits this implementation does not define.
    BadFlags,
    /// The algorithm count is zero or larger than the format allows.
    BadAlgorithmCount,
    /// The envelope names an algorithm this implementation does not know.
    UnknownAlgorithm,
    /// The envelope names the same algorithm twice.
    DuplicateAlgorithm,
    /// A signature entry is empty.
    EmptySignature,
    /// A signature is larger than the format allows.
    SignatureTooLong,
    /// The envelope is larger than the format allows.
    EnvelopeTooLarge,
    /// The bytes continue past the end of the envelope.
    TrailingBytes,
    /// The device policy is empty or inconsistent.
    InvalidPolicy,
    /// The envelope carries an algorithm the device's policy does not permit.
    AlgorithmNotPermitted,
    /// The envelope does not carry an algorithm the device's policy requires.
    MissingRequiredAlgorithm,
    /// A required signature did not verify.
    SignatureInvalid,
    /// The envelope's digest is not the digest of the payload.
    PayloadDigestMismatch,
}

impl SignatureError {
    /// A short, stable name for the refusal, for the device's own reports.
    pub const fn name(self) -> &'static str {
        match self {
            SignatureError::TooShort => "the envelope is shorter than its header",
            SignatureError::BadMagic => "the envelope does not begin with its magic",
            SignatureError::UnsupportedVersion => "the envelope names an unknown format version",
            SignatureError::BadFlags => "the envelope sets a flag this implementation does not define",
            SignatureError::BadAlgorithmCount => "the envelope names no algorithm or too many",
            SignatureError::UnknownAlgorithm => "the envelope names an algorithm this device does not know",
            SignatureError::DuplicateAlgorithm => "the envelope names one algorithm twice",
            SignatureError::EmptySignature => "a signature entry is empty",
            SignatureError::SignatureTooLong => "a signature is larger than the format allows",
            SignatureError::EnvelopeTooLarge => "the envelope is larger than the format allows",
            SignatureError::TrailingBytes => "the bytes continue past the end of the envelope",
            SignatureError::InvalidPolicy => "the device policy is empty or inconsistent",
            SignatureError::AlgorithmNotPermitted => "the envelope carries an algorithm this device does not permit",
            SignatureError::MissingRequiredAlgorithm => "the envelope is missing a signature this device requires",
            SignatureError::SignatureInvalid => "a required signature did not verify",
            SignatureError::PayloadDigestMismatch => "the envelope names a different payload",
        }
    }
}

/// One signature inside an envelope.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignatureEntry {
    /// The algorithm that produced the signature.
    pub algorithm: SignatureAlgorithm,
    /// The identifier of the key that produced it.
    pub key_id: [u8; KEY_ID_LEN],
    /// The signature bytes.
    pub signature: Vec<u8>,
}

/// A parsed signature envelope.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignatureEnvelope {
    /// The digest of the payload these signatures cover.
    pub payload_digest: [u8; DIGEST_LEN],
    /// The signatures the envelope carries.
    pub entries: Vec<SignatureEntry>,
}

/// The verifier the device injects: the kernel's Ed25519 verifier today, and
/// the post-quantum verifiers as they land.
pub trait SignatureVerifier {
    /// Whether the signature is good for the message under the named key.
    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        key_id: &[u8; KEY_ID_LEN],
        message: &[u8],
        signature: &[u8],
    ) -> bool;
}

impl SignatureEnvelope {
    /// Parses an envelope from bytes.
    ///
    /// WHY THE PARSER IS TOTAL AND EXACT: an envelope is attacker-controlled
    /// input, so every field is bounds-checked, the count of signatures is
    /// bounded, and bytes after the last signature are a refusal rather than
    /// something to ignore.
    pub fn parse(bytes: &[u8]) -> Result<Self, SignatureError> {
        if bytes.len() < ENVELOPE_HEADER_LEN {
            return Err(SignatureError::TooShort);
        }
        // WHY THE SIZE IS REFUSED BEFORE THE HEADER IS READ: an envelope is
        // attacker-controlled input, and the format's own bounds already put a
        // ceiling on how large one can be. A reader that walks an oversized
        // envelope is spending time on bytes the format says cannot be there.
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(SignatureError::EnvelopeTooLarge);
        }
        if bytes[..4] != ENVELOPE_MAGIC {
            return Err(SignatureError::BadMagic);
        }
        let version = bytes[4];
        if version != ENVELOPE_VERSION {
            return Err(SignatureError::UnsupportedVersion);
        }
        let count = bytes[5] as usize;
        if count == 0 || count > MAX_SIGNATURES {
            return Err(SignatureError::BadAlgorithmCount);
        }
        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        if flags != 0 {
            return Err(SignatureError::BadFlags);
        }
        let mut payload_digest = [0u8; DIGEST_LEN];
        payload_digest.copy_from_slice(&bytes[8..40]);

        let mut entries: Vec<SignatureEntry> = Vec::new();
        let mut cursor = ENVELOPE_HEADER_LEN;
        for _ in 0..count {
            let entry_hdr_end = cursor
                .checked_add(2 + KEY_ID_LEN + 2)
                .ok_or(SignatureError::TooShort)?;
            if entry_hdr_end > bytes.len() {
                return Err(SignatureError::TooShort);
            }
            let algorithm = match SignatureAlgorithm::from_id(u16::from_le_bytes([
                bytes[cursor],
                bytes[cursor + 1],
            ])) {
                Some(algorithm) => algorithm,
                None => return Err(SignatureError::UnknownAlgorithm),
            };
            let mut key_id = [0u8; KEY_ID_LEN];
            key_id.copy_from_slice(&bytes[cursor + 2..cursor + 2 + KEY_ID_LEN]);
            cursor += 2 + KEY_ID_LEN;
            let signature_len = u16::from_le_bytes([bytes[cursor], bytes[cursor + 1]]) as usize;
            cursor += 2;
            if signature_len == 0 {
                return Err(SignatureError::EmptySignature);
            }
            if signature_len > MAX_SIGNATURE_LEN {
                return Err(SignatureError::SignatureTooLong);
            }
            let sig_end = cursor
                .checked_add(signature_len)
                .ok_or(SignatureError::TooShort)?;
            if sig_end > bytes.len() {
                return Err(SignatureError::TooShort);
            }
            let signature = bytes[cursor..sig_end].to_vec();
            cursor = sig_end;
            if entries
                .iter()
                .any(|entry| entry.algorithm == algorithm)
            {
                return Err(SignatureError::DuplicateAlgorithm);
            }
            entries.push(SignatureEntry {
                algorithm,
                key_id,
                signature,
            });
        }
        if cursor != bytes.len() {
            return Err(SignatureError::TrailingBytes);
        }
        Ok(SignatureEnvelope {
            payload_digest,
            entries,
        })
    }

    /// Writes the envelope as bytes.
    ///
    /// WHY THIS REFUSES AN INVALID ENVELOPE: the algorithm count and every
    /// signature length are written as fixed-width fields, so an envelope that
    /// carried more entries or a longer signature than the format allows
    /// would have had its lengths truncated and written out as an envelope the
    /// reader cannot read back. Refusing is the honest answer; a truncated
    /// envelope is a corrupt one.
    pub fn to_bytes(&self) -> Result<Vec<u8>, SignatureError> {
        self.validate()?;
        let count = u8::try_from(self.entries.len()).map_err(|_| SignatureError::BadAlgorithmCount)?;
        let mut out = Vec::with_capacity(ENVELOPE_HEADER_LEN + self.entries.len() * 64);
        out.extend_from_slice(&ENVELOPE_MAGIC);
        out.push(ENVELOPE_VERSION);
        out.push(count);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.payload_digest);
        for entry in &self.entries {
            let length =
                u16::try_from(entry.signature.len()).map_err(|_| SignatureError::SignatureTooLong)?;
            out.extend_from_slice(&entry.algorithm.id().to_le_bytes());
            out.extend_from_slice(&entry.key_id);
            out.extend_from_slice(&length.to_le_bytes());
            out.extend_from_slice(&entry.signature);
        }
        debug_assert!(out.len() <= MAX_ENVELOPE_BYTES);
        Ok(out)
    }

    /// The message every signature in this envelope is computed over.
    ///
    /// WHY THE SIGNATURE LENGTH IS PART OF THE MESSAGE: the length is one of
    /// the fields every signature covers, so an attacker who swaps a signature
    /// for a longer one changes the message the other signatures were made
    /// over and invalidates them.
    ///
    /// WHY A SIGNER NEEDS A PLACEHOLDER: the length is in the message, so the
    /// signer has to know it before it signs. Every scheme this format allows
    /// has a fixed signature length, so the signer writes a placeholder of that
    /// length, computes this message, and replaces the placeholder with the
    /// signature. The length does not change, so the message the signature
    /// covers is the one the verifier computes.
    pub fn signed_message(&self) -> Result<Vec<u8>, SignatureError> {
        self.validate()?;
        let count = u8::try_from(self.entries.len()).map_err(|_| SignatureError::BadAlgorithmCount)?;
        let mut message = Vec::with_capacity(SIGNING_DOMAIN.len() + ENVELOPE_HEADER_LEN + 64);
        message.extend_from_slice(SIGNING_DOMAIN);
        message.push(0u8);
        message.extend_from_slice(&ENVELOPE_MAGIC);
        message.push(ENVELOPE_VERSION);
        message.push(count);
        message.extend_from_slice(&0u16.to_le_bytes());
        message.extend_from_slice(&self.payload_digest);
        for entry in &self.entries {
            let length =
                u16::try_from(entry.signature.len()).map_err(|_| SignatureError::SignatureTooLong)?;
            message.extend_from_slice(&entry.algorithm.id().to_le_bytes());
            message.extend_from_slice(&entry.key_id);
            message.extend_from_slice(&length.to_le_bytes());
        }
        Ok(message)
    }

    /// Validates structural invariants on a `SignatureEnvelope` (including
    /// envelopes constructed in memory rather than via `parse`).
    pub fn validate(&self) -> Result<(), SignatureError> {
        if self.entries.is_empty() || self.entries.len() > MAX_SIGNATURES {
            return Err(SignatureError::BadAlgorithmCount);
        }
        let mut seen = AlgorithmSet::empty();
        for entry in &self.entries {
            if seen.contains(entry.algorithm) {
                return Err(SignatureError::DuplicateAlgorithm);
            }
            seen.insert(entry.algorithm);
            if entry.signature.is_empty() {
                return Err(SignatureError::EmptySignature);
            }
            if entry.signature.len() > MAX_SIGNATURE_LEN {
                return Err(SignatureError::SignatureTooLong);
            }
        }
        Ok(())
    }

    /// The algorithms the envelope carries.
    pub fn present_algorithms(&self) -> AlgorithmSet {
        let mut set = AlgorithmSet::empty();
        for entry in &self.entries {
            set.insert(entry.algorithm);
        }
        set
    }
}

/// What the device will accept.
///
/// WHY THE POLICY IS A VALUE AND NOT A FLAG ON THE ENVELOPE: the policy is the
/// device's answer to "what must be true of an artifact before I run it". An
/// artifact that carried its own policy would be an artifact that decides how
/// carefully it is checked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SignaturePolicy {
    required: AlgorithmSet,
    allowed: AlgorithmSet,
}

impl SignaturePolicy {
    /// Builds a policy from the algorithms that must verify and the algorithms
    /// the device is willing to see.
    pub fn new(required: &[SignatureAlgorithm], allowed: &[SignatureAlgorithm]) -> Self {
        let mut required_set = AlgorithmSet::empty();
        for algorithm in required {
            required_set.insert(*algorithm);
        }
        let mut allowed_set = AlgorithmSet::empty();
        for algorithm in allowed {
            allowed_set.insert(*algorithm);
        }
        SignaturePolicy {
            required: required_set,
            allowed: allowed_set,
        }
    }

    /// Builds a validated policy, rejecting empty or inconsistent rules
    /// (`required` empty or not a subset of `allowed`).
    pub fn try_new(
        required: &[SignatureAlgorithm],
        allowed: &[SignatureAlgorithm],
    ) -> Result<Self, SignatureError> {
        let policy = Self::new(required, allowed);
        policy.validate()?;
        Ok(policy)
    }

    /// A policy that accepts a classical Ed25519 signature and nothing else.
    pub const fn classical_only() -> Self {
        SignaturePolicy {
            required: AlgorithmSet(1u8 << 0),
            allowed: AlgorithmSet(1u8 << 0),
        }
    }

    /// A policy that requires one classical and one post-quantum signature,
    /// and permits the classical schemes the platform interoperates with.
    pub fn hybrid(classical: SignatureAlgorithm, post_quantum: SignatureAlgorithm) -> Self {
        assert!(
            classical.is_classical() && post_quantum.is_post_quantum(),
            "hybrid policy requires one classical and one post-quantum algorithm"
        );
        SignaturePolicy::new(
            &[classical, post_quantum],
            &[
                classical,
                post_quantum,
                SignatureAlgorithm::Ed25519,
                SignatureAlgorithm::EcdsaP256Sha256,
                SignatureAlgorithm::MlDsa87,
                SignatureAlgorithm::SlhDsa128s,
            ],
        )
    }

    /// Builds a validated hybrid policy, rejecting non-classical/non-PQ
    /// combinations such as two classical algorithms.
    pub fn try_hybrid(
        classical: SignatureAlgorithm,
        post_quantum: SignatureAlgorithm,
    ) -> Result<Self, SignatureError> {
        if !classical.is_classical() || !post_quantum.is_post_quantum() {
            return Err(SignatureError::InvalidPolicy);
        }
        Ok(Self::hybrid(classical, post_quantum))
    }

    /// Builds a strict hybrid policy that requires `classical` and
    /// `post_quantum` and refuses any additional algorithm in the envelope.
    pub fn strict_hybrid(
        classical: SignatureAlgorithm,
        post_quantum: SignatureAlgorithm,
    ) -> Result<Self, SignatureError> {
        if !classical.is_classical() || !post_quantum.is_post_quantum() {
            return Err(SignatureError::InvalidPolicy);
        }
        Ok(Self::new(&[classical, post_quantum], &[classical, post_quantum]))
    }

    /// Validates that the policy requires at least one algorithm and that every
    /// required algorithm is also permitted.
    pub const fn validate(&self) -> Result<(), SignatureError> {
        if self.required.is_empty() || !self.required.is_subset_of(self.allowed) {
            return Err(SignatureError::InvalidPolicy);
        }
        Ok(())
    }

    /// Whether this policy requires at least one post-quantum algorithm.
    pub const fn requires_post_quantum(&self) -> bool {
        self.required.has_post_quantum()
    }

    /// The algorithms that must verify.
    pub const fn required(&self) -> AlgorithmSet {
        self.required
    }

    /// The algorithms the device is willing to see.
    pub const fn allowed(&self) -> AlgorithmSet {
        self.allowed
    }

    /// Checks an envelope against this policy.
    ///
    /// WHY EVERY REQUIRED ALGORITHM IS CHECKED INDEPENDENTLY: a policy that
    /// asks for both a classical and a post-quantum signature has to fail when
    /// the post-quantum one is bad even if the classical one is good, because
    /// accepting the good one alone is exactly the downgrade this policy
    /// exists to refuse.
    pub fn verify(
        &self,
        envelope: &SignatureEnvelope,
        expected_digest: &[u8; DIGEST_LEN],
        verifier: &dyn SignatureVerifier,
    ) -> Result<ProtectionReport, SignatureError> {
        self.validate()?;
        envelope.validate()?;
        if !constant_time_eq_32(&envelope.payload_digest, expected_digest) {
            return Err(SignatureError::PayloadDigestMismatch);
        }
        for entry in &envelope.entries {
            if !self.allowed.contains(entry.algorithm) {
                return Err(SignatureError::AlgorithmNotPermitted);
            }
        }
        for algorithm in algorithm_list(self.required) {
            if !envelope
                .entries
                .iter()
                .any(|entry| entry.algorithm == algorithm)
            {
                return Err(SignatureError::MissingRequiredAlgorithm);
            }
        }
        let message = envelope.signed_message()?;
        for algorithm in algorithm_list(self.required) {
            let entry = envelope
                .entries
                .iter()
                .find(|entry| entry.algorithm == algorithm)
                .ok_or(SignatureError::MissingRequiredAlgorithm)?;
            if !verifier.verify(algorithm, &entry.key_id, &message, &entry.signature) {
                return Err(SignatureError::SignatureInvalid);
            }
        }
        let mut verified = AlgorithmSet::empty();
        for algorithm in algorithm_list(self.required) {
            verified.insert(algorithm);
        }
        Ok(ProtectionReport {
            level: protection_level(self.required),
            verified,
            present: envelope.present_algorithms(),
        })
    }
}

/// Constant-time 32-byte equality check for payload digests.
#[inline(never)]
fn constant_time_eq_32(left: &[u8; DIGEST_LEN], right: &[u8; DIGEST_LEN]) -> bool {
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    core::hint::black_box(diff) == 0
}

/// The algorithms in a set, in identifier order.
fn algorithm_list(set: AlgorithmSet) -> Vec<SignatureAlgorithm> {
    let mut out = Vec::new();
    for algorithm in [
        SignatureAlgorithm::Ed25519,
        SignatureAlgorithm::MlDsa65,
        SignatureAlgorithm::SlhDsa128s,
        SignatureAlgorithm::MlDsa87,
        SignatureAlgorithm::EcdsaP256Sha256,
    ] {
        if set.contains(algorithm) {
            out.push(algorithm);
        }
    }
    out
}

/// The protection level a required set asks for.
fn protection_level(required: AlgorithmSet) -> ProtectionLevel {
    let mut classical = false;
    let mut post_quantum = false;
    for algorithm in algorithm_list(required) {
        if algorithm.is_post_quantum() {
            post_quantum = true;
        } else {
            classical = true;
        }
    }
    match (classical, post_quantum) {
        (true, true) => ProtectionLevel::Hybrid,
        (false, true) => ProtectionLevel::PostQuantumOnly,
        (true, false) => ProtectionLevel::ClassicalOnly,
        (false, false) => ProtectionLevel::ClassicalOnly,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// A verifier that accepts a signature made of the message's own bytes
    /// with the algorithm's own byte appended, so a test can produce a valid
    /// signature without a signature scheme in the way.
    struct TestVerifier;

    impl SignatureVerifier for TestVerifier {
        fn verify(
            &self,
            algorithm: SignatureAlgorithm,
            key_id: &[u8; KEY_ID_LEN],
            message: &[u8],
            signature: &[u8],
        ) -> bool {
            let mut expected = Vec::with_capacity(message.len() + 1);
            expected.extend_from_slice(message);
            expected.push(algorithm.id() as u8);
            expected.extend_from_slice(key_id);
            if expected.len() != signature.len() {
                return false;
            }
            let mut difference = 0u8;
            for (left, right) in expected.iter().zip(signature.iter()) {
                difference |= left ^ right;
            }
            difference == 0
        }
    }

    /// Builds an envelope whose entries are signed over the envelope's final
    /// message.
    ///
    /// WHY THE SIGNATURES ARE COMPUTED LAST: the signed message includes the
    /// header of every entry, so an entry signed before the others were added
    /// covers a message the finished envelope does not have. The signature
    /// length is therefore fixed first -- it is a field of the signed message
    /// -- and the signatures are filled in once the message is final.
    fn envelope_with(algorithms: &[SignatureAlgorithm]) -> SignatureEnvelope {
        let message_len = SIGNING_DOMAIN.len()
            + 1
            + ENVELOPE_HEADER_LEN
            + algorithms.len() * (2 + KEY_ID_LEN + 2);
        let signature_len = message_len + 1 + KEY_ID_LEN;
        let mut envelope = SignatureEnvelope {
            payload_digest: [0x5au8; DIGEST_LEN],
            entries: Vec::new(),
        };
        for (index, algorithm) in algorithms.iter().enumerate() {
            let mut key_id = [0u8; KEY_ID_LEN];
            key_id[0] = index as u8 + 1;
            envelope.entries.push(SignatureEntry {
                algorithm: *algorithm,
                key_id,
                signature: vec![0u8; signature_len],
            });
        }
        let message = envelope
            .signed_message()
            .expect("the envelope signs over a message it can compute");
        for entry in envelope.entries.iter_mut() {
            let mut signature = message.clone();
            signature.push(entry.algorithm.id() as u8);
            signature.extend_from_slice(&entry.key_id);
            entry.signature = signature;
        }
        envelope
    }

    /// The envelope survives a round trip through its own bytes.
    #[test]
    fn an_envelope_round_trips() {
        let envelope = envelope_with(&[
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        ]);
        let bytes = envelope
            .to_bytes()
            .expect("the envelope writes bytes the format allows");
        let parsed = SignatureEnvelope::parse(&bytes).expect("the envelope parses");
        assert_eq!(parsed, envelope);
        assert_eq!(parsed.entries.len(), 2);
    }

    /// A policy that requires both algorithms refuses an envelope that carries
    /// only the classical one. This is the downgrade the envelope exists to
    /// make impossible.
    #[test]
    fn a_missing_post_quantum_signature_is_refused() {
        let policy = SignaturePolicy::hybrid(
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        );
        let envelope = envelope_with(&[SignatureAlgorithm::Ed25519]);
        let error = policy
            .verify(&envelope, &envelope.payload_digest, &TestVerifier)
            .expect_err("a classical-only envelope must not satisfy a hybrid policy");
        assert_eq!(error, SignatureError::MissingRequiredAlgorithm);
    }

    /// A policy that requires both algorithms refuses an envelope whose
    /// post-quantum signature does not verify, even though its classical
    /// signature does.
    #[test]
    fn a_bad_post_quantum_signature_is_refused_even_when_the_classical_one_is_good() {
        let policy = SignaturePolicy::hybrid(
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        );
        let mut envelope = envelope_with(&[
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        ]);
        let last = envelope.entries.len() - 1;
        envelope.entries[last].signature[0] ^= 0xff;
        let error = policy
            .verify(&envelope, &envelope.payload_digest, &TestVerifier)
            .expect_err("a bad post-quantum signature must not be substituted away");
        assert_eq!(error, SignatureError::SignatureInvalid);
    }

    #[test]
    fn a_bad_classical_signature_is_refused_even_when_the_post_quantum_one_is_good() {
        let policy = SignaturePolicy::hybrid(
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        );
        let mut envelope = envelope_with(&[
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        ]);
        envelope.entries[0].signature[0] ^= 0xff;
        assert_eq!(
            policy.verify(&envelope, &envelope.payload_digest, &TestVerifier),
            Err(SignatureError::SignatureInvalid)
        );
    }

    #[test]
    fn all_required_algorithms_are_present_before_any_signature_is_verified() {
        struct CountingVerifier<'a>(&'a core::cell::Cell<usize>);

        impl SignatureVerifier for CountingVerifier<'_> {
            fn verify(
                &self,
                _algorithm: SignatureAlgorithm,
                _key_id: &[u8; KEY_ID_LEN],
                _message: &[u8],
                _signature: &[u8],
            ) -> bool {
                self.0.set(self.0.get() + 1);
                false
            }
        }

        let policy = SignaturePolicy::hybrid(
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        );
        let envelope = envelope_with(&[SignatureAlgorithm::Ed25519]);
        let calls = core::cell::Cell::new(0);
        assert_eq!(
            policy.verify(
                &envelope,
                &envelope.payload_digest,
                &CountingVerifier(&calls),
            ),
            Err(SignatureError::MissingRequiredAlgorithm)
        );
        assert_eq!(calls.get(), 0, "a partial envelope reached the verifier");
    }

    /// The envelope's algorithm list is inside every signature, so an attacker
    /// who downgrades the list invalidates the signatures that were left.
    #[test]
    fn editing_the_algorithm_list_invalidates_the_signatures() {
        let policy = SignaturePolicy::hybrid(
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        );
        let mut envelope = envelope_with(&[
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        ]);
        // Claim the envelope is classical only, without re-signing it.
        envelope.entries.retain(|entry| entry.algorithm == SignatureAlgorithm::Ed25519);
        assert_eq!(
            policy.verify(&envelope, &envelope.payload_digest, &TestVerifier),
            Err(SignatureError::MissingRequiredAlgorithm)
        );
        assert_eq!(
            SignaturePolicy::classical_only().verify(
                &envelope,
                &envelope.payload_digest,
                &TestVerifier,
            ),
            Err(SignatureError::SignatureInvalid),
            "the classical signature no longer covers the edited algorithm list"
        );
    }

    /// The envelope names the payload it covers, and a payload that is not the
    /// one the device holds is refused.
    #[test]
    fn an_envelope_for_another_payload_is_refused() {
        let policy = SignaturePolicy::classical_only();
        let envelope = envelope_with(&[SignatureAlgorithm::Ed25519]);
        let error = policy
            .verify(&envelope, &[0x11u8; DIGEST_LEN], &TestVerifier)
            .expect_err("an envelope for another payload must not verify");
        assert_eq!(error, SignatureError::PayloadDigestMismatch);
    }

    /// An algorithm the device does not permit is refused, even when it is
    /// not one the policy requires.
    #[test]
    fn an_algorithm_outside_the_policy_is_refused() {
        let policy = SignaturePolicy::classical_only();
        let envelope = envelope_with(&[
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        ]);
        let error = policy
            .verify(&envelope, &envelope.payload_digest, &TestVerifier)
            .expect_err("an unpermitted algorithm must not be tolerated");
        assert_eq!(error, SignatureError::AlgorithmNotPermitted);
    }

    /// A successful hybrid verification reports the protection it established.
    #[test]
    fn a_hybrid_envelope_reports_hybrid_protection() {
        let policy = SignaturePolicy::hybrid(
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        );
        let envelope = envelope_with(&[
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        ]);
        let report = policy
            .verify(&envelope, &envelope.payload_digest, &TestVerifier)
            .expect("the hybrid envelope verifies");
        assert_eq!(report.level, ProtectionLevel::Hybrid);
        assert!(report.verified.contains(SignatureAlgorithm::Ed25519));
        assert!(report.verified.contains(SignatureAlgorithm::MlDsa65));
        assert!(report.present.contains(SignatureAlgorithm::Ed25519));
    }

    /// A classical-only verification reports classical protection, so the
    /// device can tell legacy compatibility from post-quantum protection.
    #[test]
    fn a_classical_envelope_reports_classical_protection() {
        let policy = SignaturePolicy::classical_only();
        let envelope = envelope_with(&[SignatureAlgorithm::Ed25519]);
        let report = policy
            .verify(&envelope, &envelope.payload_digest, &TestVerifier)
            .expect("the classical envelope verifies");
        assert_eq!(report.level, ProtectionLevel::ClassicalOnly);
    }

    /// The parser refuses the ways an envelope can be malformed.
    #[test]
    fn malformed_envelopes_are_refused() {
        let envelope = envelope_with(&[SignatureAlgorithm::Ed25519]);
        let bytes = envelope
            .to_bytes()
            .expect("the envelope writes bytes the format allows");

        assert_eq!(
            SignatureEnvelope::parse(&bytes[..bytes.len() - 1]).expect_err("a short envelope"),
            SignatureError::TooShort
        );

        let mut wrong_magic = bytes.clone();
        wrong_magic[0] = b'X';
        assert_eq!(
            SignatureEnvelope::parse(&wrong_magic).expect_err("a wrong magic"),
            SignatureError::BadMagic
        );

        let mut wrong_version = bytes.clone();
        wrong_version[4] = ENVELOPE_VERSION + 1;
        assert_eq!(
            SignatureEnvelope::parse(&wrong_version).expect_err("an unknown version"),
            SignatureError::UnsupportedVersion
        );

        let mut wrong_flags = bytes.clone();
        wrong_flags[6] = 1;
        assert_eq!(
            SignatureEnvelope::parse(&wrong_flags).expect_err("an undefined flag"),
            SignatureError::BadFlags
        );

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            SignatureEnvelope::parse(&trailing).expect_err("trailing bytes"),
            SignatureError::TrailingBytes
        );

        let mut unknown_algorithm = bytes.clone();
        unknown_algorithm[40] = 0xfe;
        unknown_algorithm[41] = 0xff;
        assert_eq!(
            SignatureEnvelope::parse(&unknown_algorithm).expect_err("an unknown algorithm"),
            SignatureError::UnknownAlgorithm
        );

        let mut no_algorithms = bytes.clone();
        no_algorithms[5] = 0;
        assert_eq!(
            SignatureEnvelope::parse(&no_algorithms).expect_err("no algorithms"),
            SignatureError::BadAlgorithmCount
        );
    }

    /// The same envelope bytes are judged by the policy the device holds, not
    /// by a policy the artifact carries: the format has no room for a policy
    /// field, and the very same bytes pass under one device policy and are
    /// refused under another.
    #[test]
    fn the_artifact_cannot_choose_its_own_policy() {
        let envelope = envelope_with(&[SignatureAlgorithm::Ed25519]);
        let bytes = envelope
            .to_bytes()
            .expect("the envelope writes bytes the format allows");
        assert_eq!(
            bytes.len(),
            ENVELOPE_HEADER_LEN + 2 + KEY_ID_LEN + 2 + envelope.entries[0].signature.len(),
            "the envelope format has no room for a policy field"
        );

        let parsed = SignatureEnvelope::parse(&bytes).expect("the envelope parses");

        let classical = SignaturePolicy::classical_only();
        assert!(
            classical
                .verify(&parsed, &parsed.payload_digest, &TestVerifier)
                .is_ok(),
            "the classical device policy accepts a classical envelope"
        );

        let hybrid = SignaturePolicy::hybrid(
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        );
        assert_eq!(
            hybrid.verify(&parsed, &parsed.payload_digest, &TestVerifier),
            Err(SignatureError::MissingRequiredAlgorithm),
            "the same bytes cannot satisfy a policy the artifact did not choose"
        );
    }

    /// The same algorithm twice is refused: an envelope that names a scheme
    /// twice has two answers to one question.
    #[test]
    fn a_duplicated_algorithm_is_refused() {
        let envelope = envelope_with(&[SignatureAlgorithm::Ed25519]);
        let mut bytes = envelope
            .to_bytes()
            .expect("the envelope writes bytes the format allows");
        bytes[5] = 2;
        let entry = envelope.entries[0].clone();
        bytes.extend_from_slice(&entry.algorithm.id().to_le_bytes());
        bytes.extend_from_slice(&entry.key_id);
        bytes.extend_from_slice(&(entry.signature.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&entry.signature);
        assert_eq!(
            SignatureEnvelope::parse(&bytes).expect_err("a duplicated algorithm"),
            SignatureError::DuplicateAlgorithm
        );
    }

    /// A signature larger than the format allows is refused before it is
    /// copied.
    #[test]
    fn an_oversized_signature_is_refused() {
        let envelope = envelope_with(&[SignatureAlgorithm::Ed25519]);
        let mut bytes = envelope
            .to_bytes()
            .expect("the envelope writes bytes the format allows");
        bytes[40 + 2 + KEY_ID_LEN] = 0xff;
        bytes[40 + 2 + KEY_ID_LEN + 1] = 0xff;
        assert_eq!(
            SignatureEnvelope::parse(&bytes).expect_err("an oversized signature"),
            SignatureError::SignatureTooLong
        );
    }

    #[test]
    fn empty_signature_and_excessive_count_and_high_flags_are_refused() {
        // Empty signature entry (signature_len = 0) must be rejected. The
        // writer refuses it first: before the writer refused, this envelope
        // was serialised with a zero length and the refusal only happened
        // when somebody read the bytes back.
        let empty_sig = SignatureEnvelope {
            payload_digest: [0x12u8; DIGEST_LEN],
            entries: vec![SignatureEntry {
                algorithm: SignatureAlgorithm::Ed25519,
                key_id: [1u8; KEY_ID_LEN],
                signature: Vec::new(),
            }],
        };
        assert_eq!(
            empty_sig.to_bytes().expect_err("empty signature must be refused"),
            SignatureError::EmptySignature
        );
        assert_eq!(
            empty_sig
                .signed_message()
                .expect_err("an empty signature has no message to sign"),
            SignatureError::EmptySignature
        );

        // High-byte flag bits must also be rejected.
        let mut high_flag = envelope_with(&[SignatureAlgorithm::Ed25519])
            .to_bytes()
            .expect("the envelope writes bytes the format allows");
        high_flag[7] = 0x80;
        assert_eq!(
            SignatureEnvelope::parse(&high_flag).expect_err("high flag bit must be refused"),
            SignatureError::BadFlags
        );

        // Algorithm count above MAX_SIGNATURES (4) must be rejected.
        let mut too_many = envelope_with(&[SignatureAlgorithm::Ed25519])
            .to_bytes()
            .expect("the envelope writes bytes the format allows");
        too_many[5] = (MAX_SIGNATURES + 1) as u8;
        assert_eq!(
            SignatureEnvelope::parse(&too_many).expect_err("count > MAX_SIGNATURES"),
            SignatureError::BadAlgorithmCount
        );
    }

    /// The writer refuses an envelope the format cannot carry, and the reader
    /// refuses an oversized one, so no envelope exists that the writer wrote
    /// and the reader would not read back.
    ///
    /// WHY THIS MATTERS: the algorithm count and every signature length are
    /// fixed-width fields. Before the writer refused, an envelope with a
    /// signature longer than the format allows had that length truncated by
    /// the cast and was written out as bytes that no longer described the
    /// envelope -- a corrupt artifact rather than a refusal.
    #[test]
    fn the_writer_refuses_what_the_format_cannot_carry() {
        // A signature one byte longer than the format allows.
        let overlong = SignatureEnvelope {
            payload_digest: [0x33u8; DIGEST_LEN],
            entries: vec![SignatureEntry {
                algorithm: SignatureAlgorithm::Ed25519,
                key_id: [2u8; KEY_ID_LEN],
                signature: vec![0u8; MAX_SIGNATURE_LEN + 1],
            }],
        };
        assert_eq!(
            overlong
                .to_bytes()
                .expect_err("a signature over the format's limit is not written"),
            SignatureError::SignatureTooLong
        );
        assert_eq!(
            overlong
                .signed_message()
                .expect_err("a signature over the format's limit has no message"),
            SignatureError::SignatureTooLong
        );

        // More entries than the format's algorithm count allows.
        let too_many = SignatureEnvelope {
            payload_digest: [0x33u8; DIGEST_LEN],
            entries: (0..=MAX_SIGNATURES)
                .map(|index| SignatureEntry {
                    algorithm: SignatureAlgorithm::Ed25519,
                    key_id: [index as u8; KEY_ID_LEN],
                    signature: vec![0u8; 8],
                })
                .collect(),
        };
        assert_eq!(
            too_many
                .to_bytes()
                .expect_err("more entries than the format allows is not written"),
            SignatureError::BadAlgorithmCount
        );

        // A reader refuses bytes past the format's own ceiling before it
        // walks them.
        let oversized = vec![0u8; MAX_ENVELOPE_BYTES + 1];
        assert_eq!(
            SignatureEnvelope::parse(&oversized).expect_err("an oversized envelope"),
            SignatureError::EnvelopeTooLarge
        );

        // And the ceiling is the one the format describes: the header plus
        // four entries of the longest signature it allows.
        assert_eq!(
            MAX_ENVELOPE_BYTES,
            ENVELOPE_HEADER_LEN + MAX_SIGNATURES * (2 + KEY_ID_LEN + 2 + MAX_SIGNATURE_LEN)
        );
    }

    #[test]
    fn malformed_policy_and_manual_malformed_envelope_are_refused() {
        let valid_env = envelope_with(&[
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        ]);

        // Empty required set must never verify anything.
        let empty_policy = SignaturePolicy::new(&[], &[SignatureAlgorithm::Ed25519]);
        assert_eq!(
            empty_policy.verify(&valid_env, &valid_env.payload_digest, &TestVerifier),
            Err(SignatureError::InvalidPolicy)
        );
        assert_eq!(
            SignaturePolicy::try_new(&[], &[SignatureAlgorithm::Ed25519]),
            Err(SignatureError::InvalidPolicy)
        );

        // Required algorithm not in allowed set is inconsistent.
        let inconsistent = SignaturePolicy::new(
            &[SignatureAlgorithm::Ed25519, SignatureAlgorithm::MlDsa65],
            &[SignatureAlgorithm::Ed25519],
        );
        assert_eq!(
            inconsistent.verify(&valid_env, &valid_env.payload_digest, &TestVerifier),
            Err(SignatureError::InvalidPolicy)
        );

        // Manually constructed envelope with duplicate algorithms or empty signature
        // cannot bypass parser invariants when passed directly to verify().
        let hybrid = SignaturePolicy::hybrid(
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        );
        let mut dup_env = valid_env.clone();
        dup_env.entries.push(valid_env.entries[0].clone());
        assert_eq!(
            hybrid.verify(&dup_env, &dup_env.payload_digest, &TestVerifier),
            Err(SignatureError::DuplicateAlgorithm)
        );

        let mut empty_entry_env = valid_env;
        empty_entry_env.entries[1].signature.clear();
        assert_eq!(
            hybrid.verify(&empty_entry_env, &empty_entry_env.payload_digest, &TestVerifier),
            Err(SignatureError::EmptySignature)
        );
    }

    #[test]
    fn try_hybrid_and_strict_hybrid_prevent_classical_fallback_and_extra_schemes() {
        // try_hybrid rejects two classical or two PQ schemes or reversed order.
        assert_eq!(
            SignaturePolicy::try_hybrid(
                SignatureAlgorithm::Ed25519,
                SignatureAlgorithm::EcdsaP256Sha256,
            ),
            Err(SignatureError::InvalidPolicy)
        );
        assert_eq!(
            SignaturePolicy::try_hybrid(
                SignatureAlgorithm::MlDsa65,
                SignatureAlgorithm::MlDsa87,
            ),
            Err(SignatureError::InvalidPolicy)
        );
        assert_eq!(
            SignaturePolicy::try_hybrid(
                SignatureAlgorithm::MlDsa65,
                SignatureAlgorithm::Ed25519,
            ),
            Err(SignatureError::InvalidPolicy)
        );

        let strict = SignaturePolicy::strict_hybrid(
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        )
        .expect("strict hybrid policy constructs");
        assert!(strict.requires_post_quantum());

        // Strict hybrid accepts exact Ed25519 + ML-DSA-65.
        let exact = envelope_with(&[
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        ]);
        assert_eq!(
            strict
                .verify(&exact, &exact.payload_digest, &TestVerifier)
                .expect("exact hybrid verifies")
                .level,
            ProtectionLevel::Hybrid
        );

        // Strict hybrid refuses an extra unverified algorithm (e.g. SLH-DSA or ML-DSA-87).
        let with_extra = envelope_with(&[
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::SlhDsa128s,
        ]);
        assert_eq!(
            strict.verify(&with_extra, &with_extra.payload_digest, &TestVerifier),
            Err(SignatureError::AlgorithmNotPermitted)
        );
    }

    #[test]
    fn slh_dsa_readiness_fails_closed_without_classical_fallback() {
        struct FailSlhDsaVerifier;
        impl SignatureVerifier for FailSlhDsaVerifier {
            fn verify(
                &self,
                algorithm: SignatureAlgorithm,
                key_id: &[u8; KEY_ID_LEN],
                message: &[u8],
                signature: &[u8],
            ) -> bool {
                if algorithm == SignatureAlgorithm::SlhDsa128s {
                    return false;
                }
                TestVerifier.verify(algorithm, key_id, message, signature)
            }
        }

        let policy = SignaturePolicy::hybrid(
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::SlhDsa128s,
        );
        let classical_only = envelope_with(&[SignatureAlgorithm::Ed25519]);
        assert_eq!(
            policy.verify(&classical_only, &classical_only.payload_digest, &FailSlhDsaVerifier),
            Err(SignatureError::MissingRequiredAlgorithm)
        );

        let with_slh = envelope_with(&[
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::SlhDsa128s,
        ]);
        assert_eq!(
            policy.verify(&with_slh, &with_slh.payload_digest, &FailSlhDsaVerifier),
            Err(SignatureError::SignatureInvalid)
        );
    }

    #[test]
    fn key_id_and_signature_length_modifications_invalidate_envelope_signatures() {
        let policy = SignaturePolicy::hybrid(
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        );
        let base = envelope_with(&[
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        ]);

        // Redirecting key_id in an entry header invalidates both signatures.
        let mut swapped_key = base.clone();
        swapped_key.entries[1].key_id[0] ^= 0x01;
        assert_eq!(
            policy.verify(&swapped_key, &swapped_key.payload_digest, &TestVerifier),
            Err(SignatureError::SignatureInvalid)
        );

        // Changing signature length of ML-DSA-65 invalidates Ed25519 too because
        // signed_message binds every entry header's length.
        let mut resized = base;
        resized.entries[1].signature.push(0x00);
        assert_eq!(
            policy.verify(&resized, &resized.payload_digest, &TestVerifier),
            Err(SignatureError::SignatureInvalid)
        );
    }
}
