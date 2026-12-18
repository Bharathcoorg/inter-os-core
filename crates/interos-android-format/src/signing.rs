// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Android APK Signature Scheme (v2, v3, v3.1, v4) & Signing Block Parser
//!
//! Implements strict, fail-closed parsing and cryptographic verification of the
//! Android APK Signing Block according to the Android Open Source Project (AOSP)
//! specifications:
//! - APK Signing Block format (magic: "APK Sig Block 42")
//! - ID-value pairs:
//!     * 0x7109871a (APK Signature Scheme v2)
//!     * 0xf05368c0 (APK Signature Scheme v3)
//!     * 0x1b93ad61 (APK Signature Scheme v3.1)
//!     * 0x42726577 (VERITY_PADDING_BLOCK_ID - AOSP fs-verity 4096-byte alignment padding)
//! - Multi-chunk 1 MiB Merkle-tree content digest verification (0xa5 chunk, 0x5a root)
//! - Genuine cryptographic signature verification over signed_data using public key
//!   extracted from X.509 SPKI (RSA PKCS#1 v1.5, RSA-PSS, and ECDSA P-256)
//! - Separate APK Signature Scheme v4 (.idsig) fs-verity tree verification
//!
//! Enforces Zone 4 security invariants:
//! - Zero ambient authority: unsigned, dummy, or tampered packages strictly fail closed.
//! - Bounds-checked integer arithmetic on all offset calculations.
//! - Strict rejection of overlapping, misaligned, or untrusted signing blocks.

use super::apk::ApkError;
use super::crypto::{
    parse_spki, verify_ecdsa_p256, verify_rsa_pkcs1_v1_5, verify_rsa_pkcs1_v1_5_with_hash,
    verify_rsa_pss, ParsedPublicKey, RsaHash, MAX_CERTIFICATE_DER_BYTES, MAX_SPKI_DER_BYTES,
};
use alloc::vec::Vec;
use sha2::{Digest, Sha256, Sha512};

/// Magic footer constant for the APK Signing Block (16 bytes).
pub const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";

/// ID for APK Signature Scheme v2 (Android 7.0+).
pub const APK_SIGNATURE_SCHEME_V2_BLOCK_ID: u32 = 0x7109871a;

/// ID for APK Signature Scheme v3 (Android 9.0+).
pub const APK_SIGNATURE_SCHEME_V3_BLOCK_ID: u32 = 0xf05368c0;

/// ID for APK Signature Scheme v3.1 (Android 13+).
pub const APK_SIGNATURE_SCHEME_V31_BLOCK_ID: u32 = 0x1b93ad61;

/// AOSP fs-verity padding block ID (used to pad signing block to 4096-byte alignment).
/// Note: This is AOSP's VERITY_PADDING_BLOCK_ID, NOT APK Signature Scheme v4.
pub const VERITY_PADDING_BLOCK_ID: u32 = 0x42726577;

/// Signature algorithm IDs recognized by AOSP:
/// RSA:
pub const SIG_ALGO_RSA_PSS_WITH_SHA256: u32 = 0x0101;
pub const SIG_ALGO_RSA_PSS_WITH_SHA512: u32 = 0x0102;
pub const SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256: u32 = 0x0103;
pub const SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA512: u32 = 0x0104;

/// ECDSA:
pub const SIG_ALGO_ECDSA_WITH_SHA256: u32 = 0x0201;
pub const SIG_ALGO_ECDSA_WITH_SHA512: u32 = 0x0202;

/// DSA:
pub const SIG_ALGO_DSA_WITH_SHA256: u32 = 0x0301;

/// Ed25519 (not currently implemented by this crate's SPKI parser or verifier).
pub const SIG_ALGO_ED25519: u32 = 0x0203;

/// Algorithms the platform's default APK policy permits the verifier to select.
/// Inclusion here is not a claim of implementation: unsupported entries produce
/// `UnsupportedSignatureAlgorithm` when no permitted, implemented signature can
/// be verified, rather than being mislabeled as a bad signature.
pub const DEFAULT_APK_SIGNATURE_ALGORITHMS: [u32; 8] = [
    SIG_ALGO_RSA_PSS_WITH_SHA256,
    SIG_ALGO_RSA_PSS_WITH_SHA512,
    SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256,
    SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA512,
    SIG_ALGO_ECDSA_WITH_SHA256,
    SIG_ALGO_ECDSA_WITH_SHA512,
    SIG_ALGO_DSA_WITH_SHA256,
    SIG_ALGO_ED25519,
];

/// The device's algorithm policy for APK v2/v3 signers.
///
/// WHY THIS IS AN ARGUMENT INSTEAD OF A PARSER CONSTANT: the artifact names
/// algorithms, but only the platform decides which of them may admit the APK.
/// The `.rapp` envelope policy in `interos-pqc` cannot be reused without adding
/// a dependency and translating between unrelated algorithm and container
/// formats, so this crate exposes the same required/allowed rule as a small
/// APK-specific value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApkSignaturePolicy<'a> {
    required_algorithms: &'a [u32],
    allowed_algorithms: &'a [u32],
    report_unrecognized_as_unsupported: bool,
}

impl<'a> ApkSignaturePolicy<'a> {
    /// Builds a policy from algorithms that must verify for every signer and
    /// algorithms the verifier may select. An empty required set accepts any
    /// one allowed, implemented signature per signer.
    pub const fn new(required_algorithms: &'a [u32], allowed_algorithms: &'a [u32]) -> Self {
        Self {
            required_algorithms,
            allowed_algorithms,
            report_unrecognized_as_unsupported: false,
        }
    }

    /// The platform default: any one implemented AOSP algorithm per signer.
    pub const fn platform_default() -> Self {
        Self {
            required_algorithms: &[],
            allowed_algorithms: &DEFAULT_APK_SIGNATURE_ALGORITHMS,
            report_unrecognized_as_unsupported: true,
        }
    }

    pub const fn required_algorithms(&self) -> &'a [u32] {
        self.required_algorithms
    }

    pub const fn allowed_algorithms(&self) -> &'a [u32] {
        self.allowed_algorithms
    }

    fn allows(&self, algorithm: u32) -> bool {
        self.allowed_algorithms.contains(&algorithm)
            || (self.report_unrecognized_as_unsupported && content_digest_len(algorithm).is_none())
    }

    fn validate(&self) -> Result<(), ApkError> {
        if self.allowed_algorithms.is_empty()
            || self
                .required_algorithms
                .iter()
                .any(|algorithm| !self.allows(*algorithm))
        {
            return Err(ApkError::InvalidSignature);
        }
        // A required algorithm is never replaced by a different valid one.
        // Refusing an unimplemented requirement before verification prevents a
        // classical-only fallback when the device demanded something stronger.
        if self
            .required_algorithms
            .iter()
            .any(|algorithm| !is_implemented_algorithm(*algorithm))
        {
            return Err(ApkError::UnsupportedSignatureAlgorithm);
        }
        Ok(())
    }
}

fn is_implemented_algorithm(algorithm: u32) -> bool {
    matches!(
        algorithm,
        SIG_ALGO_RSA_PSS_WITH_SHA256
            | SIG_ALGO_RSA_PSS_WITH_SHA512
            | SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256
            | SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA512
            | SIG_ALGO_ECDSA_WITH_SHA256
    )
}

fn content_digest_len(algorithm: u32) -> Option<usize> {
    match algorithm {
        SIG_ALGO_RSA_PSS_WITH_SHA256
        | SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256
        | SIG_ALGO_ECDSA_WITH_SHA256
        | SIG_ALGO_DSA_WITH_SHA256
        | SIG_ALGO_ED25519 => Some(32),
        SIG_ALGO_RSA_PSS_WITH_SHA512
        | SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA512
        | SIG_ALGO_ECDSA_WITH_SHA512 => Some(64),
        _ => None,
    }
}

/// Chunk size for APK content digest calculation (1 MiB).
pub const CONTENT_DIGEST_CHUNK_SIZE: usize = 1024 * 1024;

/// Supported APK Signature Scheme versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApkSignatureScheme {
    V2,
    V3,
    V31,
    V4,
}

/// APK content digests for the two hash widths used by AOSP signature IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApkContentDigests {
    pub sha256: [u8; 32],
    pub sha512: Option<[u8; 64]>,
}

impl ApkContentDigests {
    pub const fn new(sha256: [u8; 32], sha512: [u8; 64]) -> Self {
        Self {
            sha256,
            sha512: Some(sha512),
        }
    }

    /// Constructs expectations for the legacy SHA-256-only payload entry point.
    pub const fn sha256_only(sha256: [u8; 32]) -> Self {
        Self {
            sha256,
            sha512: None,
        }
    }

    fn for_algorithm(&self, algorithm: u32) -> Option<&[u8]> {
        match content_digest_len(algorithm) {
            Some(32) => Some(&self.sha256),
            Some(64) => self.sha512.as_ref().map(|digest| digest.as_slice()),
            _ => None,
        }
    }
}

/// Verified APK cryptographic signer metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApkSigningDetails {
    pub scheme: ApkSignatureScheme,
    pub signers_count: usize,
    pub primary_cert_fingerprint: [u8; 32],
    /// The digest selected by the verified algorithm: 32 bytes for SHA-256 and
    /// 64 bytes for SHA-512.
    pub content_digest: Vec<u8>,
    pub algorithm_id: u32,
    pub signing_block_offset: usize,
    pub signing_block_size: usize,
}

/// Raw ID-value pair extracted from the APK Signing Block.
#[derive(Debug, Clone)]
pub struct SigningBlockPair<'a> {
    pub id: u32,
    pub value: &'a [u8],
}

/// Information describing the location and bounds of the APK Signing Block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningBlockBounds {
    pub start_offset: usize,
    pub size: usize,
    pub central_dir_offset: usize,
    pub eocd_offset: usize,
}

/// Locates and validates the APK Signing Block in an APK file buffer.
pub fn find_apk_signing_block(apk_bytes: &[u8]) -> Result<SigningBlockBounds, ApkError> {
    let len = apk_bytes.len();
    if len < 32 {
        return Err(ApkError::TooSmall);
    }

    // 1. Locate End of Central Directory (EOCD)
    let eocd_min = 22;
    let search_start = len.saturating_sub(65535 + eocd_min);
    let mut eocd_pos = None;
    for pos in (search_start..=len - eocd_min).rev() {
        if apk_bytes[pos..pos + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd_pos = Some(pos);
            break;
        }
    }

    let eocd_offset = eocd_pos.ok_or(ApkError::CentralDirectoryNotFound)?;
    let eocd_fixed_end = eocd_offset
        .checked_add(22)
        .ok_or(ApkError::TruncatedCentralDirectory)?;
    if eocd_fixed_end > len {
        return Err(ApkError::TruncatedCentralDirectory);
    }

    let comment_len =
        u16::from_le_bytes([apk_bytes[eocd_offset + 20], apk_bytes[eocd_offset + 21]]) as usize;
    let eocd_end = eocd_fixed_end
        .checked_add(comment_len)
        .ok_or(ApkError::MalformedSigningBlock)?;
    if eocd_end != len {
        return Err(ApkError::MalformedSigningBlock);
    }

    // 2. Read Central Directory offset from EOCD (offset 16)
    let cd_offset = u32::from_le_bytes([
        apk_bytes[eocd_offset + 16],
        apk_bytes[eocd_offset + 17],
        apk_bytes[eocd_offset + 18],
        apk_bytes[eocd_offset + 19],
    ]) as usize;

    if cd_offset > eocd_offset || cd_offset < 24 {
        return Err(ApkError::MalformedSigningBlock);
    }

    // 3. Check for Signing Block footer before Central Directory
    let footer_start = match cd_offset.checked_sub(24) {
        Some(offset) => offset,
        None => return Err(ApkError::MalformedSigningBlock),
    };

    let block_size_footer = u64::from_le_bytes([
        apk_bytes[footer_start],
        apk_bytes[footer_start + 1],
        apk_bytes[footer_start + 2],
        apk_bytes[footer_start + 3],
        apk_bytes[footer_start + 4],
        apk_bytes[footer_start + 5],
        apk_bytes[footer_start + 6],
        apk_bytes[footer_start + 7],
    ]);

    let magic = &apk_bytes[footer_start + 8..footer_start + 24];
    if magic != APK_SIG_BLOCK_MAGIC {
        return Err(ApkError::InvalidSignature);
    }

    let block_size =
        usize::try_from(block_size_footer).map_err(|_| ApkError::MalformedSigningBlock)?;
    if block_size < 24 {
        return Err(ApkError::MalformedSigningBlock);
    }

    // The block starts (block_size + 8) bytes before the Central Directory
    let total_block_len = match block_size.checked_add(8) {
        Some(len) => len,
        None => return Err(ApkError::MalformedSigningBlock),
    };

    let start_offset = match cd_offset.checked_sub(total_block_len) {
        Some(offset) => offset,
        None => return Err(ApkError::MalformedSigningBlock),
    };

    // 4. Verify the header size matches the footer size
    let block_size_header = u64::from_le_bytes([
        apk_bytes[start_offset],
        apk_bytes[start_offset + 1],
        apk_bytes[start_offset + 2],
        apk_bytes[start_offset + 3],
        apk_bytes[start_offset + 4],
        apk_bytes[start_offset + 5],
        apk_bytes[start_offset + 6],
        apk_bytes[start_offset + 7],
    ]);

    if block_size_header != block_size_footer {
        return Err(ApkError::MalformedSigningBlock);
    }

    Ok(SigningBlockBounds {
        start_offset,
        size: total_block_len,
        central_dir_offset: cd_offset,
        eocd_offset,
    })
}

/// Parses the ID-value pairs contained within the APK Signing Block.
pub fn parse_signing_block_pairs<'a>(
    apk_bytes: &'a [u8],
    bounds: &SigningBlockBounds,
) -> Result<Vec<SigningBlockPair<'a>>, ApkError> {
    let pairs_start = bounds
        .start_offset
        .checked_add(8)
        .ok_or(ApkError::MalformedSigningBlock)?;
    let pairs_end = bounds
        .central_dir_offset
        .checked_sub(24)
        .ok_or(ApkError::MalformedSigningBlock)?;

    if pairs_start > pairs_end || pairs_end > apk_bytes.len() {
        return Err(ApkError::MalformedSigningBlock);
    }

    let mut cursor = pairs_start;
    let mut pairs = Vec::new();

    while cursor < pairs_end {
        let len_end = cursor
            .checked_add(8)
            .ok_or(ApkError::MalformedSigningBlock)?;
        if len_end > pairs_end {
            return Err(ApkError::MalformedSigningBlock);
        }

        let entry_len_u64 = u64::from_le_bytes([
            apk_bytes[cursor],
            apk_bytes[cursor + 1],
            apk_bytes[cursor + 2],
            apk_bytes[cursor + 3],
            apk_bytes[cursor + 4],
            apk_bytes[cursor + 5],
            apk_bytes[cursor + 6],
            apk_bytes[cursor + 7],
        ]);
        let entry_len =
            usize::try_from(entry_len_u64).map_err(|_| ApkError::MalformedSigningBlock)?;
        cursor = len_end;

        let entry_end = cursor
            .checked_add(entry_len)
            .ok_or(ApkError::MalformedSigningBlock)?;
        if entry_len < 4 || entry_end > pairs_end {
            return Err(ApkError::MalformedSigningBlock);
        }

        let id = u32::from_le_bytes([
            apk_bytes[cursor],
            apk_bytes[cursor + 1],
            apk_bytes[cursor + 2],
            apk_bytes[cursor + 3],
        ]);
        let value_start = cursor + 4;
        let value = &apk_bytes[value_start..entry_end];
        cursor = entry_end;

        pairs.push(SigningBlockPair { id, value });
    }

    Ok(pairs)
}

/// Computes the AOSP 1 MiB chunked content digest of an APK with SHA-256.
pub fn compute_apk_content_digest(
    apk_bytes: &[u8],
    bounds: &SigningBlockBounds,
) -> Result<[u8; 32], ApkError> {
    Ok(compute_apk_content_digests(apk_bytes, bounds)?.sha256)
}

/// Computes both AOSP content-digest widths in one pass over the APK sections.
/// SHA-512 algorithm IDs authenticate a 64-byte content digest, so reusing the
/// SHA-256 root for them would verify the wrong signed value.
pub fn compute_apk_content_digests(
    apk_bytes: &[u8],
    bounds: &SigningBlockBounds,
) -> Result<ApkContentDigests, ApkError> {
    let mut sha256_chunks = Vec::new();
    let mut sha512_chunks = Vec::new();

    // Section 1: Pre-Signing Block (0..bounds.start_offset)
    let sec1 = &apk_bytes[..bounds.start_offset];
    hash_section_chunks(sec1, &mut sha256_chunks, &mut sha512_chunks);

    // Section 2: Central Directory (bounds.central_dir_offset..bounds.eocd_offset)
    let sec2 = &apk_bytes[bounds.central_dir_offset..bounds.eocd_offset];
    hash_section_chunks(sec2, &mut sha256_chunks, &mut sha512_chunks);

    // Section 3: EOCD with modified Central Directory offset
    let mut modified_eocd = apk_bytes[bounds.eocd_offset..].to_vec();
    if modified_eocd.len() < 22 {
        return Err(ApkError::MalformedSigningBlock);
    }
    let new_cd_offset = (bounds.start_offset as u32).to_le_bytes();
    modified_eocd[16..20].copy_from_slice(&new_cd_offset);
    hash_section_chunks(&modified_eocd, &mut sha256_chunks, &mut sha512_chunks);

    let mut sha256_root = Sha256::new();
    sha256_root.update(&[0x5a]);
    sha256_root.update(&((sha256_chunks.len() / 32) as u32).to_le_bytes());
    sha256_root.update(&sha256_chunks);
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(&sha256_root.finalize());

    let mut sha512_root = Sha512::new();
    sha512_root.update(&[0x5a]);
    sha512_root.update(&((sha512_chunks.len() / 64) as u32).to_le_bytes());
    sha512_root.update(&sha512_chunks);
    let mut sha512 = [0u8; 64];
    sha512.copy_from_slice(&sha512_root.finalize());

    Ok(ApkContentDigests::new(sha256, sha512))
}

fn hash_section_chunks(section: &[u8], sha256_chunks: &mut Vec<u8>, sha512_chunks: &mut Vec<u8>) {
    let mut offset = 0;
    while offset < section.len() {
        let chunk_len = core::cmp::min(CONTENT_DIGEST_CHUNK_SIZE, section.len() - offset);
        let chunk = &section[offset..offset + chunk_len];

        let mut sha256 = Sha256::new();
        sha256.update(&[0xa5]);
        sha256.update(&(chunk.len() as u32).to_le_bytes());
        sha256.update(chunk);
        sha256_chunks.extend_from_slice(&sha256.finalize());

        let mut sha512 = Sha512::new();
        sha512.update(&[0xa5]);
        sha512.update(&(chunk.len() as u32).to_le_bytes());
        sha512.update(chunk);
        sha512_chunks.extend_from_slice(&sha512.finalize());

        offset += chunk_len;
    }
}

/// Parses and verifies a SHA-256 v2/v3 payload using the platform-default
/// SHA-256 algorithms. New callers that admit SHA-512 or enforce a device
/// policy should use [`parse_and_verify_v2_or_v3_payload_with_policy`].
pub fn parse_and_verify_v2_or_v3_payload(
    payload: &[u8],
    scheme: ApkSignatureScheme,
    expected_content_digest: &[u8; 32],
) -> Result<(u32, [u8; 32], [u8; 32], usize), ApkError> {
    const SHA256_ALGORITHMS: [u32; 3] = [
        SIG_ALGO_RSA_PSS_WITH_SHA256,
        SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256,
        SIG_ALGO_ECDSA_WITH_SHA256,
    ];
    let (algorithm, digest, certificate, signers) = parse_and_verify_v2_or_v3_payload_with_policy(
        payload,
        scheme,
        &ApkContentDigests::sha256_only(*expected_content_digest),
        &ApkSignaturePolicy::new(&[], &SHA256_ALGORITHMS),
    )?;
    let digest: [u8; 32] = digest.try_into().map_err(|_| ApkError::InvalidSignature)?;
    Ok((algorithm, digest, certificate, signers))
}

/// Parses and cryptographically verifies an APK Signature Scheme v2 or v3
/// payload under the supplied device policy. Every required algorithm must
/// verify for every signer; a valid alternative never satisfies a requirement.
pub fn parse_and_verify_v2_or_v3_payload_with_policy(
    payload: &[u8],
    scheme: ApkSignatureScheme,
    expected_content_digests: &ApkContentDigests,
    policy: &ApkSignaturePolicy<'_>,
) -> Result<(u32, Vec<u8>, [u8; 32], usize), ApkError> {
    policy.validate()?;
    if scheme == ApkSignatureScheme::V4 || payload.len() < 8 {
        return Err(ApkError::InvalidSignature);
    }

    let is_v3 = matches!(scheme, ApkSignatureScheme::V3 | ApkSignatureScheme::V31);
    let mut cursor = 0;
    let signers_len = read_u32_le_bounded(payload, &mut cursor, payload.len())? as usize;
    if signers_len == 0 {
        return Err(ApkError::InvalidSignature);
    }
    let signers_end = cursor
        .checked_add(signers_len)
        .ok_or(ApkError::InvalidSignature)?;
    if signers_end != payload.len() {
        return Err(ApkError::InvalidSignature);
    }

    let mut signers_count = 0usize;
    let mut chosen_algo = None;
    let mut verified_cert_fp = None;
    let mut verified_content_digest = None;

    while cursor < signers_end {
        signers_count += 1;
        let signer_len = read_u32_le_bounded(payload, &mut cursor, signers_end)? as usize;
        let signer_end = cursor
            .checked_add(signer_len)
            .ok_or(ApkError::InvalidSignature)?;
        if signer_end > signers_end {
            return Err(ApkError::InvalidSignature);
        }

        // 1. SignedData
        let signed_data_len = read_u32_le_bounded(payload, &mut cursor, signer_end)? as usize;
        let signed_data_start = cursor;
        let signed_data_end = cursor
            .checked_add(signed_data_len)
            .ok_or(ApkError::InvalidSignature)?;
        if signed_data_end > signer_end {
            return Err(ApkError::InvalidSignature);
        }
        let signed_data_bytes = &payload[signed_data_start..signed_data_end];

        // Parse SignedData internal components:
        // Digests sequence
        let digests_len = read_u32_le_bounded(payload, &mut cursor, signed_data_end)? as usize;
        let digests_end = cursor
            .checked_add(digests_len)
            .ok_or(ApkError::InvalidSignature)?;
        if digests_end > signed_data_end {
            return Err(ApkError::InvalidSignature);
        }

        let mut declared_digests = Vec::new();
        while cursor < digests_end {
            let entry_len = read_u32_le_bounded(payload, &mut cursor, digests_end)? as usize;
            let entry_end = cursor
                .checked_add(entry_len)
                .ok_or(ApkError::InvalidSignature)?;
            if entry_end > digests_end {
                return Err(ApkError::InvalidSignature);
            }
            let algo = read_u32_le_bounded(payload, &mut cursor, entry_end)?;
            let digest_len = read_u32_le_bounded(payload, &mut cursor, entry_end)? as usize;
            // WHY unknown IDs accept both AOSP widths: this build cannot know
            // a future algorithm's digest width, so 32- and 64-byte entries
            // must reach the unsupported-algorithm classifier. Other widths
            // are structurally invalid rather than an unsupported hash choice.
            let digest_width_is_valid = content_digest_len(algo)
                .map(|expected| expected == digest_len)
                .unwrap_or(digest_len == 32 || digest_len == 64);
            if cursor.checked_add(digest_len) != Some(entry_end) || !digest_width_is_valid {
                return Err(ApkError::InvalidSignature);
            }
            let digest = payload[cursor..entry_end].to_vec();
            cursor = entry_end;
            declared_digests.push((algo, digest));
        }

        // Certificates sequence
        let certs_len = read_u32_le_bounded(payload, &mut cursor, signed_data_end)? as usize;
        let certs_end = cursor
            .checked_add(certs_len)
            .ok_or(ApkError::InvalidSignature)?;
        if certs_end > signed_data_end {
            return Err(ApkError::InvalidSignature);
        }

        let mut first_cert_bytes = None;
        let mut first_cert_fp = None;
        while cursor < certs_end {
            let cert_len = read_u32_le_bounded(payload, &mut cursor, certs_end)? as usize;
            if cert_len > MAX_CERTIFICATE_DER_BYTES {
                return Err(ApkError::InvalidSignature);
            }
            let cert_end = cursor
                .checked_add(cert_len)
                .ok_or(ApkError::InvalidSignature)?;
            if cert_end > certs_end {
                return Err(ApkError::InvalidSignature);
            }
            let cert_slice = &payload[cursor..cert_end];
            if first_cert_bytes.is_none() {
                first_cert_bytes = Some(cert_slice);
                let fp = Sha256::digest(cert_slice);
                let mut fp_arr = [0u8; 32];
                fp_arr.copy_from_slice(&fp);
                first_cert_fp = Some(fp_arr);
            }
            cursor = cert_end;
        }

        // For v3/v3.1, SignedData encodes minSdkVersion and maxSdkVersion before attributes.
        let sd_sdk_bounds = if is_v3 {
            let min_sdk = read_u32_le_bounded(payload, &mut cursor, signed_data_end)?;
            let max_sdk = read_u32_le_bounded(payload, &mut cursor, signed_data_end)?;
            if min_sdk > max_sdk {
                return Err(ApkError::InvalidSignature);
            }
            Some((min_sdk, max_sdk))
        } else {
            None
        };

        // Additional attributes sequence must consume SignedData (allowing AOSP apksigner's
        // 4-byte zero trailing field in v2 SignedData, which remains covered by the signature).
        let attrs_len = read_u32_le_bounded(payload, &mut cursor, signed_data_end)? as usize;
        let attrs_end = cursor
            .checked_add(attrs_len)
            .ok_or(ApkError::InvalidSignature)?;
        if attrs_end > signed_data_end {
            return Err(ApkError::InvalidSignature);
        }
        if attrs_end != signed_data_end
            && (is_v3 || &payload[attrs_end..signed_data_end] != [0, 0, 0, 0])
        {
            return Err(ApkError::InvalidSignature);
        }
        cursor = signed_data_end;

        // For v3/v3.1, Signer encodes minSdkVersion and maxSdkVersion matching SignedData.
        if let Some((sd_min_sdk, sd_max_sdk)) = sd_sdk_bounds {
            let signer_min_sdk = read_u32_le_bounded(payload, &mut cursor, signer_end)?;
            let signer_max_sdk = read_u32_le_bounded(payload, &mut cursor, signer_end)?;
            if signer_min_sdk != sd_min_sdk || signer_max_sdk != sd_max_sdk {
                return Err(ApkError::InvalidSignature);
            }
        }

        // 2. Signatures sequence
        let sigs_len = read_u32_le_bounded(payload, &mut cursor, signer_end)? as usize;
        let sigs_end = cursor
            .checked_add(sigs_len)
            .ok_or(ApkError::InvalidSignature)?;
        if sigs_end > signer_end {
            return Err(ApkError::InvalidSignature);
        }

        let mut signatures = Vec::new();
        while cursor < sigs_end {
            let sig_entry_len = read_u32_le_bounded(payload, &mut cursor, sigs_end)? as usize;
            let sig_entry_end = cursor
                .checked_add(sig_entry_len)
                .ok_or(ApkError::InvalidSignature)?;
            if sig_entry_end > sigs_end {
                return Err(ApkError::InvalidSignature);
            }
            let algo = read_u32_le_bounded(payload, &mut cursor, sig_entry_end)?;
            let raw_sig_len = read_u32_le_bounded(payload, &mut cursor, sig_entry_end)? as usize;
            if cursor.checked_add(raw_sig_len) != Some(sig_entry_end) {
                return Err(ApkError::InvalidSignature);
            }
            let sig_slice = &payload[cursor..sig_entry_end];
            cursor = sig_entry_end;
            signatures.push((algo, sig_slice));
        }

        // 3. Public Key bytes (SubjectPublicKeyInfo) must consume Signer exactly
        let pubkey_len = read_u32_le_bounded(payload, &mut cursor, signer_end)? as usize;
        if pubkey_len > MAX_SPKI_DER_BYTES {
            return Err(ApkError::InvalidSignature);
        }
        let pubkey_end = cursor
            .checked_add(pubkey_len)
            .ok_or(ApkError::InvalidSignature)?;
        if pubkey_end != signer_end {
            return Err(ApkError::InvalidSignature);
        }
        let spki_bytes = &payload[cursor..pubkey_end];
        cursor = pubkey_end;

        // Verify Certificate-to-PublicKey Binding:
        // In AOSP APK Signature Scheme v2/v3, the first certificate in SignedData is
        // the signing certificate, and its SubjectPublicKeyInfo MUST match spki_bytes
        // byte-for-byte. An attacker supplying a victim's certificate with their own public key
        // is strictly rejected.
        let first_cert = first_cert_bytes.ok_or(ApkError::InvalidSignature)?;
        let cert_spki = super::crypto::extract_spki_from_certificate(first_cert)
            .ok_or(ApkError::InvalidSignature)?;
        if cert_spki != spki_bytes {
            return Err(ApkError::InvalidSignature);
        }

        // If every permitted signature names an unimplemented scheme, report
        // that fact before SPKI parsing can turn a DSA or P-521 key into the
        // same error as tampering. A mixture still gets a chance to verify its
        // implemented entries, as AOSP's algorithm-selection rules require.
        let has_implemented_signature = signatures.iter().any(|(algorithm, _)| {
            policy.allows(*algorithm) && is_implemented_algorithm(*algorithm)
        });
        if !has_implemented_signature {
            if signatures
                .iter()
                .any(|(algorithm, _)| policy.allows(*algorithm))
            {
                return Err(ApkError::UnsupportedSignatureAlgorithm);
            }
            return Err(ApkError::InvalidSignature);
        }

        let parsed_pk = parse_spki(spki_bytes).ok_or(ApkError::InvalidSignature)?;
        let signed_data_sha256 = Sha256::digest(signed_data_bytes);
        let signed_data_sha512 = Sha512::digest(signed_data_bytes);
        let mut verified_algorithms = Vec::new();

        for &(algo, sig_bytes) in &signatures {
            if !policy.allows(algo) || !is_implemented_algorithm(algo) {
                continue;
            }
            let declared_content_digest = match declared_digests.iter().find(|(a, _)| *a == algo) {
                Some((_, digest)) => digest,
                None => continue,
            };
            // WHY each of these candidates is skipped: a missing expectation,
            // a content-digest mismatch, or a dummy signature cannot establish
            // this candidate's content binding, but must not hide another
            // candidate that can. If none succeeds, the post-loop policy check
            // still refuses the signer with InvalidSignature.
            let Some(expected_content_digest) = expected_content_digests.for_algorithm(algo)
            else {
                continue;
            };
            if declared_content_digest.as_slice() != expected_content_digest {
                continue;
            }

            if sig_bytes.iter().all(|&b| b == 0x7A || b == 0x00) {
                continue;
            }

            let valid = match (algo, &parsed_pk) {
                (SIG_ALGO_RSA_PSS_WITH_SHA256, ParsedPublicKey::Rsa { n, e }) => {
                    verify_rsa_pss(n, e, sig_bytes, &signed_data_sha256, RsaHash::Sha256)
                }
                (SIG_ALGO_RSA_PSS_WITH_SHA512, ParsedPublicKey::Rsa { n, e }) => {
                    verify_rsa_pss(n, e, sig_bytes, &signed_data_sha512, RsaHash::Sha512)
                }
                (SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256, ParsedPublicKey::Rsa { n, e }) => {
                    verify_rsa_pkcs1_v1_5(n, e, sig_bytes, &signed_data_sha256)
                }
                (SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA512, ParsedPublicKey::Rsa { n, e }) => {
                    verify_rsa_pkcs1_v1_5_with_hash(
                        n,
                        e,
                        sig_bytes,
                        &signed_data_sha512,
                        RsaHash::Sha512,
                    )
                }
                (SIG_ALGO_ECDSA_WITH_SHA256, ParsedPublicKey::EcdsaP256 { x, y }) => {
                    // Raw 64-byte signature: r (32) || s (32)
                    if sig_bytes.len() == 64 {
                        verify_ecdsa_p256(
                            x,
                            y,
                            &sig_bytes[..32],
                            &sig_bytes[32..],
                            &signed_data_sha256,
                        )
                    } else {
                        false
                    }
                }
                _ => false,
            };

            if valid {
                if chosen_algo.is_none() {
                    chosen_algo = Some(algo);
                    verified_content_digest = Some(declared_content_digest.clone());
                    verified_cert_fp = first_cert_fp;
                }
                verified_algorithms.push(algo);
                if policy
                    .required_algorithms
                    .iter()
                    .all(|required| verified_algorithms.contains(required))
                {
                    break;
                }
            }
        }

        if verified_algorithms.is_empty()
            || policy
                .required_algorithms
                .iter()
                .any(|required| !verified_algorithms.contains(required))
        {
            return Err(ApkError::InvalidSignature);
        }
    }

    if signers_count == 0 || cursor != signers_end {
        return Err(ApkError::InvalidSignature);
    }

    let algo = chosen_algo.ok_or(ApkError::InvalidSignature)?;
    let cert_fp = verified_cert_fp.ok_or(ApkError::InvalidSignature)?;
    let content_digest = verified_content_digest.ok_or(ApkError::InvalidSignature)?;

    Ok((algo, content_digest, cert_fp, signers_count))
}

fn read_u32_le(bytes: &[u8], cursor: &mut usize) -> Result<u32, ApkError> {
    read_u32_le_bounded(bytes, cursor, bytes.len())
}

fn read_u32_le_bounded(bytes: &[u8], cursor: &mut usize, limit: usize) -> Result<u32, ApkError> {
    let end = cursor.checked_add(4).ok_or(ApkError::InvalidSignature)?;
    if end > limit || end > bytes.len() {
        return Err(ApkError::InvalidSignature);
    }
    let val = u32::from_le_bytes([
        bytes[*cursor],
        bytes[*cursor + 1],
        bytes[*cursor + 2],
        bytes[*cursor + 3],
    ]);
    *cursor = end;
    Ok(val)
}

/// Fully verifies the APK Signing Block of an APK under the platform-default
/// algorithm policy.
pub fn verify_apk_signing_block(apk_bytes: &[u8]) -> Result<ApkSigningDetails, ApkError> {
    verify_apk_signing_block_with_policy(apk_bytes, &ApkSignaturePolicy::platform_default())
}

/// Fully verifies an APK under the device-supplied signature policy.
pub fn verify_apk_signing_block_with_policy(
    apk_bytes: &[u8],
    policy: &ApkSignaturePolicy<'_>,
) -> Result<ApkSigningDetails, ApkError> {
    let bounds = find_apk_signing_block(apk_bytes)?;
    let pairs = parse_signing_block_pairs(apk_bytes, &bounds)?;

    // Prefer v3.1, then v3, then v2. Reject duplicate scheme block IDs.
    // Note: VERITY_PADDING_BLOCK_ID (0x42726577) is padding, not a signature scheme.
    let mut v31_payload = None;
    let mut v3_payload = None;
    let mut v2_payload = None;

    for pair in &pairs {
        match pair.id {
            APK_SIGNATURE_SCHEME_V31_BLOCK_ID => {
                if v31_payload.is_some() {
                    return Err(ApkError::InvalidSignature);
                }
                v31_payload = Some(pair.value);
            }
            APK_SIGNATURE_SCHEME_V3_BLOCK_ID => {
                if v3_payload.is_some() {
                    return Err(ApkError::InvalidSignature);
                }
                v3_payload = Some(pair.value);
            }
            APK_SIGNATURE_SCHEME_V2_BLOCK_ID => {
                if v2_payload.is_some() {
                    return Err(ApkError::InvalidSignature);
                }
                v2_payload = Some(pair.value);
            }
            _ => {}
        }
    }

    let (scheme, payload) = if let Some(p) = v31_payload {
        (ApkSignatureScheme::V31, p)
    } else if let Some(p) = v3_payload {
        (ApkSignatureScheme::V3, p)
    } else if let Some(p) = v2_payload {
        (ApkSignatureScheme::V2, p)
    } else {
        return Err(ApkError::InvalidSignature);
    };

    let actual_digests = compute_apk_content_digests(apk_bytes, &bounds)?;
    let (algo, declared_digest, cert_fp, signers_count) =
        parse_and_verify_v2_or_v3_payload_with_policy(payload, scheme, &actual_digests, policy)?;

    if actual_digests.for_algorithm(algo) != Some(declared_digest.as_slice()) {
        return Err(ApkError::InvalidSignature);
    }

    Ok(ApkSigningDetails {
        scheme,
        signers_count,
        primary_cert_fingerprint: cert_fp,
        content_digest: declared_digest,
        algorithm_id: algo,
        signing_block_offset: bounds.start_offset,
        signing_block_size: bounds.size,
    })
}

// -----------------------------------------------------------------------------
// APK Signature Scheme v4 (.idsig) Verification
// -----------------------------------------------------------------------------

/// APK Signature Scheme v4 file structure (.idsig)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V4Signature {
    pub version: u32,
    pub hashing_algorithm: u32,
    pub log2_block_size: u8,
    pub salt: Vec<u8>,
    pub raw_root_hash: [u8; 32],
    pub signature: Vec<u8>,
    pub public_key: Vec<u8>,
}

/// Parses and validates an APK Signature Scheme v4 .idsig companion file.
///
/// Note: Callers requiring signer identity binding against a trusted or APK-embedded
/// SubjectPublicKeyInfo must use [`verify_v4_signature_bound`].
pub fn verify_v4_signature(apk_bytes: &[u8], idsig_bytes: &[u8]) -> Result<V4Signature, ApkError> {
    if idsig_bytes.len() < 64 {
        return Err(ApkError::InvalidSignature);
    }

    let mut cursor = 0;
    let version = read_u32_le(idsig_bytes, &mut cursor)?;
    if version != 2 {
        return Err(ApkError::InvalidSignature);
    }

    let hashing_algorithm = read_u32_le(idsig_bytes, &mut cursor)?;
    if hashing_algorithm != 1 {
        // 1 = SHA256
        return Err(ApkError::UnsupportedSignatureAlgorithm);
    }

    if cursor >= idsig_bytes.len() {
        return Err(ApkError::InvalidSignature);
    }
    let log2_block_size = idsig_bytes[cursor];
    cursor += 1;
    if log2_block_size != 12 {
        // 2^12 = 4096 bytes block size
        return Err(ApkError::InvalidSignature);
    }

    let salt_len = read_u32_le(idsig_bytes, &mut cursor)? as usize;
    let salt_end = cursor
        .checked_add(salt_len)
        .ok_or(ApkError::InvalidSignature)?;
    let root_end = salt_end.checked_add(32).ok_or(ApkError::InvalidSignature)?;
    if root_end > idsig_bytes.len() {
        return Err(ApkError::InvalidSignature);
    }
    let salt = idsig_bytes[cursor..salt_end].to_vec();
    cursor = salt_end;

    let mut raw_root_hash = [0u8; 32];
    raw_root_hash.copy_from_slice(&idsig_bytes[cursor..root_end]);
    cursor = root_end;

    let sig_len = read_u32_le(idsig_bytes, &mut cursor)? as usize;
    let sig_end = cursor
        .checked_add(sig_len)
        .ok_or(ApkError::InvalidSignature)?;
    if sig_end > idsig_bytes.len() {
        return Err(ApkError::InvalidSignature);
    }
    let signature = idsig_bytes[cursor..sig_end].to_vec();
    cursor = sig_end;

    let pk_len = read_u32_le(idsig_bytes, &mut cursor)? as usize;
    let pk_end = cursor
        .checked_add(pk_len)
        .ok_or(ApkError::InvalidSignature)?;
    if pk_end > idsig_bytes.len() {
        return Err(ApkError::InvalidSignature);
    }
    let public_key = idsig_bytes[cursor..pk_end].to_vec();

    // Verify 4096-byte chunked Merkle tree of APK matches raw_root_hash
    let mut page_hashes = Vec::new();
    let mut page_offset = 0;
    while page_offset < apk_bytes.len() {
        let chunk_size = core::cmp::min(4096, apk_bytes.len() - page_offset);
        let mut hasher = Sha256::new();
        if !salt.is_empty() {
            hasher.update(&salt);
        }
        hasher.update(&apk_bytes[page_offset..page_offset + chunk_size]);
        page_hashes.extend_from_slice(&hasher.finalize());
        page_offset += chunk_size;
    }

    let mut root_hasher = Sha256::new();
    root_hasher.update(&page_hashes);
    let computed_root = root_hasher.finalize();

    if computed_root.as_slice() != raw_root_hash {
        return Err(ApkError::InvalidSignature);
    }

    // Verify signature over raw_root_hash using public key
    let parsed_pk = parse_spki(&public_key).ok_or(ApkError::InvalidSignature)?;
    let valid = match &parsed_pk {
        ParsedPublicKey::Rsa { n, e } => verify_rsa_pkcs1_v1_5(n, e, &signature, &raw_root_hash),
        ParsedPublicKey::EcdsaP256 { x, y } => {
            if signature.len() == 64 {
                verify_ecdsa_p256(x, y, &signature[..32], &signature[32..], &raw_root_hash)
            } else {
                false
            }
        }
    };

    if !valid {
        return Err(ApkError::InvalidSignature);
    }

    Ok(V4Signature {
        version,
        hashing_algorithm,
        log2_block_size,
        salt,
        raw_root_hash,
        signature,
        public_key,
    })
}

/// Parses and validates an APK Signature Scheme v4 .idsig companion file and binds
/// the embedded signing public key to `expected_spki`.
pub fn verify_v4_signature_bound(
    apk_bytes: &[u8],
    idsig_bytes: &[u8],
    expected_spki: &[u8],
) -> Result<V4Signature, ApkError> {
    let v4 = verify_v4_signature(apk_bytes, idsig_bytes)?;
    if v4.public_key.as_slice() != expected_spki {
        return Err(ApkError::InvalidSignature);
    }
    Ok(v4)
}

/// Deterministic ECDSA P-256 test key pair
pub const TEST_ECDSA_PRIVKEY: [u8; 32] = [
    0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21, 0x36, 0x2a, 0x37, 0x77, 0x52,
    0x19, 0xf2, 0x84, 0xf7, 0x1e, 0x07, 0x1f, 0x10, 0x18, 0x7f, 0x33, 0xe4, 0x7c, 0x78, 0xe1, 0xcd,
];

pub const TEST_ECDSA_K: [u8; 32] = [
    0xae, 0xa0, 0xf3, 0x60, 0x82, 0x88, 0x76, 0x3c, 0xfb, 0x81, 0x26, 0x65, 0x43, 0x10, 0xe5, 0xb5,
    0x5b, 0x45, 0x57, 0x55, 0x18, 0x97, 0x44, 0x62, 0xad, 0x18, 0x56, 0x60, 0xcb, 0x73, 0xc9, 0xac,
];

/// Constructs a cryptographically verified APK Signing Block v2 for test APK fixtures.
pub fn create_test_v2_signing_block(
    pre_block_bytes: &[u8],
    central_dir: &[u8],
    eocd_template: &[u8],
    certificate: &[u8],
) -> Vec<u8> {
    use super::crypto::{public_key_from_private_p256, sign_ecdsa_p256};

    let algo_id = SIG_ALGO_ECDSA_WITH_SHA256;
    let is_primary_test_cert =
        certificate == b"INTEROS_ACR_DETERMINISTIC_TEST_SIGNER_CERTIFICATE_V2";
    let (priv_key, (pub_x, pub_y)) = if !is_primary_test_cert && !certificate.starts_with(&[0x30]) {
        let mut alt_key = TEST_ECDSA_PRIVKEY;
        for (i, b) in certificate.iter().enumerate() {
            alt_key[i % 32] ^= *b;
        }
        let pt = public_key_from_private_p256(&alt_key);
        (alt_key, pt)
    } else {
        (
            TEST_ECDSA_PRIVKEY,
            public_key_from_private_p256(&TEST_ECDSA_PRIVKEY),
        )
    };

    // Build SPKI: 30 59 30 13 06 07 2a 86 48 ce 3d 02 01 06 08 2a 86 48 ce 3d 03 01 07 03 42 00 04 || x || y
    let mut spki = Vec::new();
    let ec_spki_header = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    ];
    spki.extend_from_slice(&ec_spki_header);
    spki.extend_from_slice(&pub_x);
    spki.extend_from_slice(&pub_y);

    let cert_der = if certificate.starts_with(&[0x30]) {
        certificate.to_vec()
    } else {
        super::crypto::build_test_certificate_der(&spki)
    };

    let cert_entry_len = 4 + cert_der.len();
    let signed_data_len = 4 + (4 + 4 + 4 + 32) + 4 + cert_entry_len + 4;
    let signer_len = 4 + signed_data_len + 4 + 76 + 4 + spki.len();
    let signers_len = 4 + signer_len;
    let v2_pair_len = 8 + 4 + signers_len;
    let total_block_len = 8 + v2_pair_len + 8 + 16;

    let start_offset = pre_block_bytes.len();
    let cd_offset = start_offset + total_block_len;
    let eocd_offset = cd_offset + central_dir.len();

    let bounds = SigningBlockBounds {
        start_offset,
        size: total_block_len,
        central_dir_offset: cd_offset,
        eocd_offset,
    };

    let mut apk_mock = Vec::new();
    apk_mock.extend_from_slice(pre_block_bytes);
    apk_mock.extend_from_slice(&alloc::vec![0u8; total_block_len]);
    apk_mock.extend_from_slice(central_dir);
    apk_mock.extend_from_slice(eocd_template);

    let content_digest = compute_apk_content_digest(&apk_mock, &bounds).unwrap_or([0u8; 32]);

    // Build SignedData
    let mut digests_bytes = Vec::new();
    digests_bytes.extend_from_slice(&(40u32).to_le_bytes());
    digests_bytes.extend_from_slice(&algo_id.to_le_bytes());
    digests_bytes.extend_from_slice(&(32u32).to_le_bytes());
    digests_bytes.extend_from_slice(&content_digest);

    let mut certs_bytes = Vec::new();
    certs_bytes.extend_from_slice(&(cert_der.len() as u32).to_le_bytes());
    certs_bytes.extend_from_slice(&cert_der);

    let mut signed_data = Vec::new();
    signed_data.extend_from_slice(&(digests_bytes.len() as u32).to_le_bytes());
    signed_data.extend_from_slice(&digests_bytes);
    signed_data.extend_from_slice(&(certs_bytes.len() as u32).to_le_bytes());
    signed_data.extend_from_slice(&certs_bytes);
    signed_data.extend_from_slice(&0u32.to_le_bytes()); // empty attributes

    // Sign SignedData cryptographically
    let sd_hash = Sha256::digest(&signed_data);
    let mut sd_hash_arr = [0u8; 32];
    sd_hash_arr.copy_from_slice(&sd_hash);

    let (sig_r, sig_s) = sign_ecdsa_p256(&priv_key, &TEST_ECDSA_K, &sd_hash_arr).unwrap();
    let mut sig_64 = Vec::with_capacity(64);
    sig_64.extend_from_slice(&sig_r);
    sig_64.extend_from_slice(&sig_s);

    let mut sigs = Vec::new();
    sigs.extend_from_slice(&(72u32).to_le_bytes());
    sigs.extend_from_slice(&algo_id.to_le_bytes());
    sigs.extend_from_slice(&(64u32).to_le_bytes());
    sigs.extend_from_slice(&sig_64);

    let mut signer = Vec::new();
    signer.extend_from_slice(&(signed_data.len() as u32).to_le_bytes());
    signer.extend_from_slice(&signed_data);
    signer.extend_from_slice(&(sigs.len() as u32).to_le_bytes());
    signer.extend_from_slice(&sigs);
    signer.extend_from_slice(&(spki.len() as u32).to_le_bytes());
    signer.extend_from_slice(&spki);

    let mut signers = Vec::new();
    signers.extend_from_slice(&(signer.len() as u32).to_le_bytes());
    signers.extend_from_slice(&signer);

    let mut v2_payload = Vec::new();
    v2_payload.extend_from_slice(&(signers.len() as u32).to_le_bytes());
    v2_payload.extend_from_slice(&signers);

    let mut block = Vec::new();
    let block_size_u64 = (v2_payload.len() + 12 + 24) as u64;
    block.extend_from_slice(&block_size_u64.to_le_bytes());

    let entry_len_u64 = (v2_payload.len() + 4) as u64;
    block.extend_from_slice(&entry_len_u64.to_le_bytes());
    block.extend_from_slice(&APK_SIGNATURE_SCHEME_V2_BLOCK_ID.to_le_bytes());
    block.extend_from_slice(&v2_payload);

    block.extend_from_slice(&block_size_u64.to_le_bytes());
    block.extend_from_slice(APK_SIG_BLOCK_MAGIC);

    block
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fossify_real_rsa_signature_verification() {
        let apk_path = std::path::Path::new("../../emulator/data/apps/fossify_file_manager.apk");
        if !apk_path.exists() {
            return;
        }
        let data = std::fs::read(apk_path).expect("read fossify apk");
        let details =
            verify_apk_signing_block(&data).expect("fossify RSA verification must succeed");
        assert_eq!(details.scheme, ApkSignatureScheme::V2);
        assert_eq!(details.algorithm_id, SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256);
        assert_eq!(details.signers_count, 1);
        assert_ne!(details.primary_cert_fingerprint, [0u8; 32]);
    }

    /// Reports the certificate this verifier names for a cross-check artifact.
    ///
    /// WHY this exists: the kernel binds a package registration to the identity
    /// it derives from the artifact, and the coordinator passes the identity it
    /// derived from the same artifact. Those two derivations are made by two
    /// independent implementations, and the contract suite compares them by
    /// running this case and the kernel's counterpart over the same artifact.
    ///
    /// WHY the artifact arrives through the environment: the suite chooses the
    /// artifact, and a case that hard-codes one would only ever prove the
    /// agreement for that one file.
    #[test]
    fn test_cross_check_signer_fingerprint() {
        use std::string::String;
        let Ok(path) = std::env::var("INTEROS_CROSS_CHECK_APK") else {
            std::println!("cross-check not run: INTEROS_CROSS_CHECK_APK names no artifact");
            return;
        };
        let data = std::fs::read(&path).expect("the cross-check artifact must be readable");
        let details = verify_apk_signing_block(&data)
            .expect("the cross-check artifact must carry a verified signing block");
        let mut hex = String::new();
        for byte in details.primary_cert_fingerprint.iter() {
            hex.push_str(&std::format!("{:02x}", byte));
        }
        std::println!("INTEROS_CROSS_CHECK_SIGNER={}", hex);
        if let Ok(expected) = std::env::var("INTEROS_CROSS_CHECK_APK_SIGNER") {
            assert_eq!(
                hex, expected,
                "the userspace verifier and the kernel verifier must name the same certificate"
            );
        }
    }

    #[test]
    fn test_certificate_spki_binding_forgery_fails_closed() {
        use crate::crypto::{
            build_test_certificate_der, public_key_from_private_p256, sign_ecdsa_p256,
        };

        let algo_id = SIG_ALGO_ECDSA_WITH_SHA256;
        let (pub_x, pub_y) = public_key_from_private_p256(&TEST_ECDSA_PRIVKEY);

        // Legitimate SPKI from key pair A
        let mut spki_a = Vec::new();
        let ec_spki_header = [
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
        ];
        spki_a.extend_from_slice(&ec_spki_header);
        spki_a.extend_from_slice(&pub_x);
        spki_a.extend_from_slice(&pub_y);

        // Victim certificate embedding SPKI from key pair A
        let victim_cert = build_test_certificate_der(&spki_a);

        // Attacker SPKI from key pair B (different public key)
        let attacker_privkey = [0x55u8; 32];
        let (att_x, att_y) = public_key_from_private_p256(&attacker_privkey);
        let mut attacker_spki = Vec::new();
        attacker_spki.extend_from_slice(&ec_spki_header);
        attacker_spki.extend_from_slice(&att_x);
        attacker_spki.extend_from_slice(&att_y);

        let content_digest = [0x42u8; 32];

        // Attacker builds SignedData containing VICTIM's certificate
        let mut digests_bytes = Vec::new();
        digests_bytes.extend_from_slice(&(40u32).to_le_bytes());
        digests_bytes.extend_from_slice(&algo_id.to_le_bytes());
        digests_bytes.extend_from_slice(&(32u32).to_le_bytes());
        digests_bytes.extend_from_slice(&content_digest);

        let mut certs_bytes = Vec::new();
        certs_bytes.extend_from_slice(&(victim_cert.len() as u32).to_le_bytes());
        certs_bytes.extend_from_slice(&victim_cert);

        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(&(digests_bytes.len() as u32).to_le_bytes());
        signed_data.extend_from_slice(&digests_bytes);
        signed_data.extend_from_slice(&(certs_bytes.len() as u32).to_le_bytes());
        signed_data.extend_from_slice(&certs_bytes);
        signed_data.extend_from_slice(&0u32.to_le_bytes());

        // Attacker signs SignedData with ATTACKER private key
        let sd_hash = Sha256::digest(&signed_data);
        let mut sd_hash_arr = [0u8; 32];
        sd_hash_arr.copy_from_slice(&sd_hash);

        let (r, s) = sign_ecdsa_p256(&attacker_privkey, &TEST_ECDSA_K, &sd_hash_arr).unwrap();
        let mut sig_64 = Vec::with_capacity(64);
        sig_64.extend_from_slice(&r);
        sig_64.extend_from_slice(&s);

        let mut sigs = Vec::new();
        sigs.extend_from_slice(&(72u32).to_le_bytes());
        sigs.extend_from_slice(&algo_id.to_le_bytes());
        sigs.extend_from_slice(&(64u32).to_le_bytes());
        sigs.extend_from_slice(&sig_64);

        // Signer block has Victim Certificate in SignedData + Attacker Signature + Attacker SPKI
        let mut signer = Vec::new();
        signer.extend_from_slice(&(signed_data.len() as u32).to_le_bytes());
        signer.extend_from_slice(&signed_data);
        signer.extend_from_slice(&(sigs.len() as u32).to_le_bytes());
        signer.extend_from_slice(&sigs);
        signer.extend_from_slice(&(attacker_spki.len() as u32).to_le_bytes());
        signer.extend_from_slice(&attacker_spki);

        let mut signers = Vec::new();
        signers.extend_from_slice(&(signer.len() as u32).to_le_bytes());
        signers.extend_from_slice(&signer);

        let mut v2_payload = Vec::new();
        v2_payload.extend_from_slice(&(signers.len() as u32).to_le_bytes());
        v2_payload.extend_from_slice(&signers);

        // MUST be rejected because victim_cert's embedded SPKI != attacker_spki in field 3!
        let result =
            parse_and_verify_v2_or_v3_payload(&v2_payload, ApkSignatureScheme::V2, &content_digest);
        assert_eq!(result.err(), Some(ApkError::InvalidSignature));
    }

    fn make_ec_spki(priv_key: &[u8; 32]) -> Vec<u8> {
        use crate::crypto::public_key_from_private_p256;
        let (pub_x, pub_y) = public_key_from_private_p256(priv_key);
        let ec_spki_header = [
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
        ];
        let mut spki = Vec::new();
        spki.extend_from_slice(&ec_spki_header);
        spki.extend_from_slice(&pub_x);
        spki.extend_from_slice(&pub_y);
        spki
    }

    fn build_signed_signer(
        priv_key: &[u8; 32],
        content_digest: &[u8; 32],
        v3_sdk: Option<(u32, u32)>,
    ) -> (Vec<u8>, [u8; 32]) {
        use crate::crypto::{build_test_certificate_der, sign_ecdsa_p256};

        let algo_id = SIG_ALGO_ECDSA_WITH_SHA256;
        let spki = make_ec_spki(priv_key);
        let cert_der = build_test_certificate_der(&spki);
        let fp_hash = Sha256::digest(&cert_der);
        let mut cert_fp = [0u8; 32];
        cert_fp.copy_from_slice(&fp_hash);

        let mut digests_bytes = Vec::new();
        digests_bytes.extend_from_slice(&(40u32).to_le_bytes());
        digests_bytes.extend_from_slice(&algo_id.to_le_bytes());
        digests_bytes.extend_from_slice(&(32u32).to_le_bytes());
        digests_bytes.extend_from_slice(content_digest);

        let mut certs_bytes = Vec::new();
        certs_bytes.extend_from_slice(&(cert_der.len() as u32).to_le_bytes());
        certs_bytes.extend_from_slice(&cert_der);

        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(&(digests_bytes.len() as u32).to_le_bytes());
        signed_data.extend_from_slice(&digests_bytes);
        signed_data.extend_from_slice(&(certs_bytes.len() as u32).to_le_bytes());
        signed_data.extend_from_slice(&certs_bytes);
        if let Some((min_sdk, max_sdk)) = v3_sdk {
            signed_data.extend_from_slice(&min_sdk.to_le_bytes());
            signed_data.extend_from_slice(&max_sdk.to_le_bytes());
        }
        signed_data.extend_from_slice(&0u32.to_le_bytes()); // attrs

        let sd_hash = Sha256::digest(&signed_data);
        let mut sd_hash_arr = [0u8; 32];
        sd_hash_arr.copy_from_slice(&sd_hash);
        let (r, s) = sign_ecdsa_p256(priv_key, &TEST_ECDSA_K, &sd_hash_arr).unwrap();

        let mut sigs = Vec::new();
        sigs.extend_from_slice(&(72u32).to_le_bytes());
        sigs.extend_from_slice(&algo_id.to_le_bytes());
        sigs.extend_from_slice(&(64u32).to_le_bytes());
        sigs.extend_from_slice(&r);
        sigs.extend_from_slice(&s);

        let mut signer = Vec::new();
        signer.extend_from_slice(&(signed_data.len() as u32).to_le_bytes());
        signer.extend_from_slice(&signed_data);
        if let Some((min_sdk, max_sdk)) = v3_sdk {
            signer.extend_from_slice(&min_sdk.to_le_bytes());
            signer.extend_from_slice(&max_sdk.to_le_bytes());
        }
        signer.extend_from_slice(&(sigs.len() as u32).to_le_bytes());
        signer.extend_from_slice(&sigs);
        signer.extend_from_slice(&(spki.len() as u32).to_le_bytes());
        signer.extend_from_slice(&spki);

        (signer, cert_fp)
    }

    fn wrap_signers_payload(signers_items: &[&[u8]]) -> Vec<u8> {
        let mut signers = Vec::new();
        for s in signers_items {
            signers.extend_from_slice(&(s.len() as u32).to_le_bytes());
            signers.extend_from_slice(s);
        }
        let mut payload = Vec::new();
        payload.extend_from_slice(&(signers.len() as u32).to_le_bytes());
        payload.extend_from_slice(&signers);
        payload
    }

    // This private key is deterministic test material, not a device trust key.
    // Fixtures perform the private RSA operation with this crate's BigUint so
    // verification does not depend on a host TLS library or an external signer.
    const TEST_RSA_N_HEX: &str = concat!(
        "bed8537d0c54126284cfcf97a4db8d7d27d419f8e9a7184c422d0f4a4d96bd46",
        "ebc157582417212a8c59096b7be86a358f196e8ad0be87bd81698d2c2b0d5966",
        "81349cf88f9e1f00cfedbb566579132ff8ec7b9deb0b37c2aefa31b037d91389",
        "ef21f358416a78c1f32f6d7eae1bb1bc0b37ae5bee91e1c139003a7c5e3b07f2",
        "34a36c3c94f5bb408858cb437ad97fd2bc252b8cc12fe6cff26577f9d1daacb8",
        "9b3f1c8cfa9ef699abb937b621fc498e21415d7d06e694c9ea89ed194dbd0d20",
        "6b429463a6417226c329dddb0eff2bc73c4f94df9445c61df0b092e607bc8e63",
        "faa042e0c36b7a2c175420327a01a9b4a9fa278a46e2a5e6d8bf3a48015c959f"
    );
    const TEST_RSA_D_HEX: &str = concat!(
        "3e8564248d4b65927cec0f98205c04e8418a0cd02ccb9efc2c99d26e8728a0ed",
        "81029ff8b22a19a574c11e82e5dee81c8fbac72a16e4b45772f3ff59bee8eaa6",
        "d821426373b95b72caab9939de98619ecfafb977acaeca1faf6f2ba40d47c24c",
        "e7d8797e2a40153b84cdbed3477aaf29698b5e45a3cc8ae6e023a10569617162",
        "68e1d740168a955bc4405de009cb1af79c9a6a4fcbbf4b87ef52810798d4db95",
        "8e837c2456f4fc2728988c7b5e2d3f955bf59c864a06ad145ff8a90f861dda3a",
        "578282f03c36185226e63b15ddb987800cc99c4304413ad3257200c0df1ba517",
        "6b0af5914217ae87fe723d1fd99cbedec3c8f0fdaa876338148134b00f343cf1"
    );

    // Independently generated 4096-bit test vector; not a device trust key.
    const TEST_RSA_4096_N_HEX: &str = concat!(
        "b3d0dc6bb72538cd8d45e2407d5501a7147a2972e3dfed9b43b57f9018a943dca9c85a1f76eabc6847926a2f3749c7de",
        "809134563a78bb1b185e9696ec3e3bcecdbd41da950e995e69cdd4c714a687c88dd149bd0c5841998d7dba740ea0a0d9",
        "32dac451e34c343bd72c5ccfc34ec4410ee0f7b283e1afafb737c04475be4398346adfb2543237170da45ba806e1e5f5",
        "7f64a48bdc82acf701f0255b88f004905477986375bd6abc85950e7a1def5e7a1f89da2fa6947e19650c8c1d2beb6c14",
        "d7c0e26866f5d9ddf38a2d271c70dbe1a0a4cde662ecebe0587d4ea7ba9f77f32c9800cc51d4beb43b92166d4040f796",
        "05ac65feee2a6ac282405a2630623a82f458809b5685acc749d371e4b0da81340a572f4280b4c5d4277e952e2561ebe5",
        "a0ef46f29cb689e017d4d8b42cfa9c2425c091a57b26fad34855880a6a612fc74af15fa2d8d2af5400723f3288ed4cab",
        "d8e7e9eb2d2bfdf6f52fe8426147fc5eaed6f72964b6a66d35a8c8104b3833785fc22feab8d50987f153ff33e1749d40",
        "4b48d7135f7410ec9a1f4a4a6f3b730c6653003417efbc093758592df6a07bbb42daf846527542b2a9a59ff22204586b",
        "de90852a4b70bdd67db9f5fbedc9055fcdf060032540ba1bced7d6d2af2db4fcca734478ce797cf4ed19460670dbac40",
        "905fa723e2bb93384832eec781b1803ab795a80decd1bb02b14a92c7bd51a2fb"
    );
    const TEST_RSA_4096_DIGEST_HEX: &str =
        "313c1577db8226d5e3a5ccc19c69dc291898624d9d6816caec77e5ceaae236f4";
    const TEST_RSA_4096_PKCS_HEX: &str = concat!(
        "a64aa4b65a6b6983253f64b468da8be8a6205cbfc08ad5e3902a68d3dda2c1a21401346d1f077233949be5985d04f137",
        "81cbb027c9a398a89c213584d0a4deacc9bbec2ca28f5e750a1c7b9c1c0bbd565cad8ffb442c98b7df48b401c1f2889a",
        "1d352cae5a796b0fc97b88aa90a589f3d50d7aa192286674d3fd5d4c80186df3c4a45afa2c64ea97847d6782620c64b6",
        "948ed558dcbbcc3e94ea21fe24e7c0b8b6061960823794ef0ee87797c5def5e017ec86622d787d4899f8b9f7e4537efc",
        "c9d2ee5fb5a64ffb6b24063f1cc2597779a7de77b53cfb027e8fc45545795c71b77434fb459aa44ed3c6700d56398eb5",
        "d5be4d06501ba120452bad35abd37cf035e36554dda6478cda7e5c5e312d66c928679ae4c4e0f4b52b489825393ffc9e",
        "9ebd77033c12f733e261956deabaf279c3abdf3aa83990129629de751af2ec1e5b13a28ec657c60e89248d8f13d06ec9",
        "494cef8434feb191fab703c0f8b19f0518d3438d19825ce1f1454befac2f5c6f7419a5c180fb8cb1921befa5aea0cc99",
        "8a2c80ecda19e50a179af2bff8519592c9a762e209a1deb3f1687555bf6561f0fe56d901e708c61736b52c838adcd51c",
        "9d3c28f216841de505973362ba70c13acbc1f29db0c3bd176ed016af10bdbeaf6193668ae9bf62ba2aca0b6075664c61",
        "c95bf8c7847671cd3d22b4b51ca9b8cfd4bb01b1d92aee33dad575e5f36a5063"
    );
    const TEST_RSA_4096_PSS_HEX: &str = concat!(
        "00e2680f500c98e2c2bd9cbb8e86397c1d2dbae8848fd715e6650ebf244ca58fe35ced1bb6f61ce2c5006fe76e5cc4dc",
        "3e42309161cd03de22092b3900e83f0a9b8059946a6254d2003fd9ad59ba7f5f40f077e82241d3939b527d3be4dbc2de",
        "0f56a990a81a566256124a7b6ac511a344d194637c9af46b92cdb9ebe29e5afe440e26236e3af64e04a5b5e953c09c96",
        "55b341f7922db7b58e9b38f769385229ef4a4842ca7b234b1eaa736af18d4564a3726304fb7e284b533a17d8ac41c4d7",
        "81a729cbeb481301460d2052a5d048ca89e87b068820a94b155e260c9066c0c246239855217e906a75a6c6b66c35e8c1",
        "711a4222dd727a904f9e2c096af9515fb19c4af6dbae8c33983b7e17fc63b0c6e16e8a787a6e501db1e8edfbc0529995",
        "0c3cad7653e2a1df04f5526443ce4c2f93711009cb963bc9988ba9ce2a838d18b7a22eafda928f3d23a202056abee14c",
        "d905fc046355645cf491571526ab5b91fa599dae9a19253c91a9bba2df2d645e3c65923031cc18ed322d3c36de458952",
        "a1f2c09f10c09ffcd724cce0536e0fbaed66a0efb1a2c2f9308cde8b156d1c46d41980a259b88256cb00cce1772882b2",
        "1f3e3f010e285c0aa2fef5262cbf7bc5566bba882d3f1b3dee3bd2b522c3b7a1c9ee40c1cb1727826b927a84854c6d7f",
        "8a359b33cf93b3aadd3f7122433606ff259ed01fc2eb68086c1169e39f2885a9"
    );

    fn test_hex_bytes(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        hex.as_bytes()
            .chunks(2)
            .map(|pair| {
                let digit = |byte: u8| match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    _ => panic!("invalid test hex"),
                };
                (digit(pair[0]) << 4) | digit(pair[1])
            })
            .collect()
    }

    fn test_rsa_key() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        (
            test_hex_bytes(TEST_RSA_N_HEX),
            alloc::vec![0x01, 0x00, 0x01],
            test_hex_bytes(TEST_RSA_D_HEX),
        )
    }

    fn test_rsa_hash(hash: RsaHash, parts: &[&[u8]]) -> Vec<u8> {
        match hash {
            RsaHash::Sha256 => {
                let mut hasher = Sha256::new();
                for part in parts {
                    hasher.update(part);
                }
                hasher.finalize().to_vec()
            }
            RsaHash::Sha512 => {
                let mut hasher = Sha512::new();
                for part in parts {
                    hasher.update(part);
                }
                hasher.finalize().to_vec()
            }
        }
    }

    fn test_rsa_private_operation(encoded_message: &[u8]) -> Vec<u8> {
        use crate::crypto::BigUint;
        let (n, _, d) = test_rsa_key();
        let modulus = BigUint::from_be_bytes(&n);
        let message = BigUint::from_be_bytes(encoded_message);
        assert!(message.cmp_val(&modulus) == core::cmp::Ordering::Less);
        message
            .mod_pow(&BigUint::from_be_bytes(&d), &modulus)
            .expect("test RSA private operation")
            .to_be_bytes(n.len())
    }

    fn test_mgf1(hash: RsaHash, seed: &[u8], output_len: usize) -> Vec<u8> {
        let mut output = Vec::with_capacity(output_len);
        let mut counter = 0u32;
        while output.len() < output_len {
            let mask = test_rsa_hash(hash, &[seed, &counter.to_be_bytes()]);
            output.extend_from_slice(&mask);
            counter += 1;
        }
        output.truncate(output_len);
        output
    }

    #[derive(Debug, Clone, Copy)]
    enum TestPssMutation {
        None,
        Trailer,
        ZeroPadding,
        Separator,
        Salt,
        UnusedHighBit,
    }

    fn test_rsa_pss_signature(digest: &[u8], hash: RsaHash) -> Vec<u8> {
        test_rsa_pss_signature_with_mutation(digest, hash, TestPssMutation::None)
    }

    fn test_rsa_pss_signature_with_mutation(
        digest: &[u8],
        hash: RsaHash,
        mutation: TestPssMutation,
    ) -> Vec<u8> {
        use crate::crypto::BigUint;
        let (n, _, _) = test_rsa_key();
        let h_len = hash.digest_len();
        let salt = alloc::vec![0x5au8; h_len];
        let h = test_rsa_hash(hash, &[&[0u8; 8], digest, &salt]);
        let em_bits = BigUint::from_be_bytes(&n).bit_len() - 1;
        let em_len = (em_bits + 7) / 8;
        let db_len = em_len - h_len - 1;
        let separator = db_len - h_len - 1;
        let mut db = alloc::vec![0u8; db_len];
        db[separator] = 0x01;
        db[separator + 1..].copy_from_slice(&salt);
        match mutation {
            TestPssMutation::ZeroPadding => db[0] = 0x01,
            TestPssMutation::Separator => db[separator] = 0x02,
            TestPssMutation::Salt => db[separator + 1] ^= 0x01,
            _ => {}
        }
        let mask = test_mgf1(hash, &h, db_len);
        for (byte, mask_byte) in db.iter_mut().zip(mask.iter()) {
            *byte ^= mask_byte;
        }
        let unused_bits = 8 * em_len - em_bits;
        if unused_bits > 0 {
            db[0] &= 0xff >> unused_bits;
        }
        if matches!(mutation, TestPssMutation::UnusedHighBit) {
            assert!(unused_bits > 0);
            db[0] = 0x80;
        }
        let mut encoded = db;
        encoded.extend_from_slice(&h);
        encoded.push(if matches!(mutation, TestPssMutation::Trailer) {
            0xbd
        } else {
            0xbc
        });
        test_rsa_private_operation(&encoded)
    }

    fn test_rsa_pkcs1_signature(digest: &[u8], hash: RsaHash) -> Vec<u8> {
        use crate::crypto::{SHA256_DIGEST_INFO, SHA512_DIGEST_INFO};
        let (n, _, _) = test_rsa_key();
        let prefix = match hash {
            RsaHash::Sha256 => &SHA256_DIGEST_INFO,
            RsaHash::Sha512 => &SHA512_DIGEST_INFO,
        };
        let padding_len = n.len() - 3 - prefix.len() - digest.len();
        let mut encoded = alloc::vec![0x00, 0x01];
        encoded.resize(encoded.len() + padding_len, 0xff);
        encoded.push(0x00);
        encoded.extend_from_slice(prefix);
        encoded.extend_from_slice(digest);
        test_rsa_private_operation(&encoded)
    }

    fn test_rsa_signature(algorithm: u32, signed_data: &[u8]) -> Vec<u8> {
        match algorithm {
            SIG_ALGO_RSA_PSS_WITH_SHA256 => {
                test_rsa_pss_signature(&Sha256::digest(signed_data), RsaHash::Sha256)
            }
            SIG_ALGO_RSA_PSS_WITH_SHA512 => {
                test_rsa_pss_signature(&Sha512::digest(signed_data), RsaHash::Sha512)
            }
            SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256 => {
                test_rsa_pkcs1_signature(&Sha256::digest(signed_data), RsaHash::Sha256)
            }
            SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA512 => {
                test_rsa_pkcs1_signature(&Sha512::digest(signed_data), RsaHash::Sha512)
            }
            _ => alloc::vec![0x51; 32],
        }
    }

    fn test_der_element(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = alloc::vec![tag];
        assert!(body.len() <= u16::MAX as usize);
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else {
            out.extend_from_slice(&[0x82, (body.len() >> 8) as u8, body.len() as u8]);
        }
        out.extend_from_slice(body);
        out
    }

    fn test_rsa_spki_with_parameters(n: &[u8], e: &[u8]) -> Vec<u8> {
        let mut n_integer = alloc::vec![0x00];
        n_integer.extend_from_slice(&n);
        let mut rsa_key_body = test_der_element(0x02, &n_integer);
        rsa_key_body.extend_from_slice(&test_der_element(0x02, &e));
        let rsa_key = test_der_element(0x30, &rsa_key_body);
        let algorithm = [
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
            0x00,
        ];
        let mut bit_string_body = alloc::vec![0x00];
        bit_string_body.extend_from_slice(&rsa_key);
        let mut spki_body = algorithm.to_vec();
        spki_body.extend_from_slice(&test_der_element(0x03, &bit_string_body));
        test_der_element(0x30, &spki_body)
    }

    fn test_rsa_spki() -> Vec<u8> {
        let (n, e, _) = test_rsa_key();
        test_rsa_spki_with_parameters(&n, &e)
    }

    #[derive(Debug, Clone, Copy)]
    enum TestDummySignature {
        Empty,
        AllDummy,
    }

    #[derive(Default, Clone, Copy)]
    enum TestDigestMutation {
        #[default]
        None,
        One(u32),
        All,
    }

    impl TestDigestMutation {
        fn applies_to(self, algorithm: u32) -> bool {
            match self {
                Self::None => false,
                Self::One(mutated) => mutated == algorithm,
                Self::All => true,
            }
        }
    }

    #[derive(Default, Clone, Copy)]
    struct TestPayloadOptions {
        dummy_signature: Option<(u32, TestDummySignature)>,
        digest_mutation: TestDigestMutation,
        digest_len_override: Option<(u32, usize)>,
    }

    fn build_rsa_payload(
        algorithms: &[u32],
        expected: &ApkContentDigests,
    ) -> (Vec<u8>, Vec<(u32, Vec<u8>)>) {
        build_rsa_payload_with_options(algorithms, expected, TestPayloadOptions::default())
    }

    fn build_rsa_payload_with_options(
        algorithms: &[u32],
        expected: &ApkContentDigests,
        options: TestPayloadOptions,
    ) -> (Vec<u8>, Vec<(u32, Vec<u8>)>) {
        use crate::crypto::build_test_certificate_der;
        let spki = test_rsa_spki();
        let certificate = build_test_certificate_der(&spki);
        let mut digests = Vec::new();
        for &algorithm in algorithms {
            let mut digest = if content_digest_len(algorithm) == Some(64) {
                expected
                    .sha512
                    .as_ref()
                    .expect("SHA-512 test digest")
                    .to_vec()
            } else {
                expected.sha256.to_vec()
            };
            if let Some((override_algorithm, digest_len)) = options.digest_len_override {
                if override_algorithm == algorithm {
                    digest.resize(digest_len, 0x24);
                }
            }
            if options.digest_mutation.applies_to(algorithm) {
                digest[0] ^= 0x01;
            }
            digests.extend_from_slice(&((8 + digest.len()) as u32).to_le_bytes());
            digests.extend_from_slice(&algorithm.to_le_bytes());
            digests.extend_from_slice(&(digest.len() as u32).to_le_bytes());
            digests.extend_from_slice(&digest);
        }
        let mut certificates = Vec::new();
        certificates.extend_from_slice(&(certificate.len() as u32).to_le_bytes());
        certificates.extend_from_slice(&certificate);
        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(&(digests.len() as u32).to_le_bytes());
        signed_data.extend_from_slice(&digests);
        signed_data.extend_from_slice(&(certificates.len() as u32).to_le_bytes());
        signed_data.extend_from_slice(&certificates);
        signed_data.extend_from_slice(&0u32.to_le_bytes());

        let mut signature_entries = Vec::new();
        let mut signatures = Vec::new();
        for &algorithm in algorithms {
            let signature = match options.dummy_signature {
                Some((dummy_algorithm, TestDummySignature::Empty))
                    if dummy_algorithm == algorithm =>
                {
                    Vec::new()
                }
                Some((dummy_algorithm, TestDummySignature::AllDummy))
                    if dummy_algorithm == algorithm =>
                {
                    alloc::vec![0x7a; 32]
                }
                _ => test_rsa_signature(algorithm, &signed_data),
            };
            signature_entries.extend_from_slice(&((8 + signature.len()) as u32).to_le_bytes());
            signature_entries.extend_from_slice(&algorithm.to_le_bytes());
            signature_entries.extend_from_slice(&(signature.len() as u32).to_le_bytes());
            signature_entries.extend_from_slice(&signature);
            signatures.push((algorithm, signature));
        }
        let mut signer = Vec::new();
        signer.extend_from_slice(&(signed_data.len() as u32).to_le_bytes());
        signer.extend_from_slice(&signed_data);
        signer.extend_from_slice(&(signature_entries.len() as u32).to_le_bytes());
        signer.extend_from_slice(&signature_entries);
        signer.extend_from_slice(&(spki.len() as u32).to_le_bytes());
        signer.extend_from_slice(&spki);
        (wrap_signers_payload(&[&signer]), signatures)
    }

    fn flip_payload_signature(payload: &mut [u8], signature: &[u8]) {
        let offset = payload
            .windows(signature.len())
            .position(|window| window == signature)
            .expect("fixture signature must occur in payload");
        payload[offset] ^= 0x01;
    }

    #[test]
    fn signing_rsa_algorithms_verify_and_tampering_fails() {
        let expected = ApkContentDigests::new([0x42; 32], [0x24; 64]);
        for algorithm in [
            SIG_ALGO_RSA_PSS_WITH_SHA256,
            SIG_ALGO_RSA_PSS_WITH_SHA512,
            SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256,
            SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA512,
        ] {
            let (payload, signatures) = build_rsa_payload(&[algorithm], &expected);
            let (verified, digest, _, _) = parse_and_verify_v2_or_v3_payload_with_policy(
                &payload,
                ApkSignatureScheme::V2,
                &expected,
                &ApkSignaturePolicy::platform_default(),
            )
            .expect("valid RSA signature must verify");
            assert_eq!(verified, algorithm);
            assert_eq!(
                digest.as_slice(),
                expected.for_algorithm(algorithm).unwrap()
            );

            let mut tampered = payload;
            flip_payload_signature(&mut tampered, &signatures[0].1);
            assert_eq!(
                parse_and_verify_v2_or_v3_payload_with_policy(
                    &tampered,
                    ApkSignatureScheme::V2,
                    &expected,
                    &ApkSignaturePolicy::platform_default(),
                )
                .unwrap_err(),
                ApkError::InvalidSignature,
                "a damaged {algorithm:#x} signature is invalid, not unsupported"
            );
        }
    }

    #[test]
    fn signing_rsa_pss_rejects_noncanonical_encoded_messages() {
        let (n, e, _) = test_rsa_key();
        for (hash, digest) in [
            (RsaHash::Sha256, Sha256::digest(b"pss-sha256").to_vec()),
            (RsaHash::Sha512, Sha512::digest(b"pss-sha512").to_vec()),
        ] {
            let valid = test_rsa_pss_signature(&digest, hash);
            assert!(verify_rsa_pss(&n, &e, &valid, &digest, hash));
            for mutation in [
                TestPssMutation::Trailer,
                TestPssMutation::ZeroPadding,
                TestPssMutation::Separator,
                TestPssMutation::Salt,
                TestPssMutation::UnusedHighBit,
            ] {
                let signature = test_rsa_pss_signature_with_mutation(&digest, hash, mutation);
                assert!(
                    !verify_rsa_pss(&n, &e, &signature, &digest, hash),
                    "a malformed PSS encoding must not verify merely because its RSA exponentiation is valid"
                );
            }
        }
    }

    #[test]
    fn rsa_spki_enforces_operand_limits_and_public_exponent() {
        let n_4096 = test_hex_bytes(TEST_RSA_4096_N_HEX);
        assert_eq!(n_4096.len(), 512);
        assert!(parse_spki(&test_rsa_spki_with_parameters(&n_4096, &[0x01, 0x00, 0x01])).is_some());

        for modulus_len in [513, 8192] {
            let oversized_modulus = alloc::vec![0x80; modulus_len];
            assert!(
                parse_spki(&test_rsa_spki_with_parameters(
                    &oversized_modulus,
                    &[0x01, 0x00, 0x01]
                ))
                .is_none(),
                "a {modulus_len}-byte RSA modulus must be refused"
            );
        }
        for invalid_exponent in [
            alloc::vec![0x01; 9],
            alloc::vec![0x01],
            alloc::vec![0x02],
            alloc::vec![0x01, 0x00, 0x00],
        ] {
            assert!(
                parse_spki(&test_rsa_spki_with_parameters(&n_4096, &invalid_exponent)).is_none(),
                "invalid RSA public exponent must be refused"
            );
        }
    }

    #[test]
    fn rsa_verifiers_reject_oversized_operands_before_mod_pow() {
        use crate::crypto::{reset_rsa_mod_pow_calls_for_test, rsa_mod_pow_calls_for_test};

        let n = alloc::vec![0x80; 513];
        let e = [0x03];
        let signature = alloc::vec![0x01; 513];
        let digest = [0x42; 32];
        let start = std::time::Instant::now();

        reset_rsa_mod_pow_calls_for_test();
        assert!(!verify_rsa_pkcs1_v1_5(&n, &e, &signature, &digest));
        let pkcs_calls = rsa_mod_pow_calls_for_test();
        reset_rsa_mod_pow_calls_for_test();
        assert!(!verify_rsa_pss(
            &n,
            &e,
            &signature,
            &digest,
            RsaHash::Sha256
        ));
        let pss_calls = rsa_mod_pow_calls_for_test();

        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "oversized operands must be rejected promptly"
        );
        assert_eq!(
            (pkcs_calls, pss_calls),
            (0, 0),
            "oversized operands must be rejected before modular exponentiation"
        );
    }

    #[test]
    fn rsa_4096_bit_pkcs1_and_pss_vectors_verify() {
        let n = test_hex_bytes(TEST_RSA_4096_N_HEX);
        let digest = test_hex_bytes(TEST_RSA_4096_DIGEST_HEX);
        let pkcs = test_hex_bytes(TEST_RSA_4096_PKCS_HEX);
        let pss = test_hex_bytes(TEST_RSA_4096_PSS_HEX);
        let e = [0x01, 0x00, 0x01];
        assert!(verify_rsa_pkcs1_v1_5(&n, &e, &pkcs, &digest));
        assert!(verify_rsa_pss(&n, &e, &pss, &digest, RsaHash::Sha256));
    }

    #[test]
    fn signing_unsupported_algorithms_are_distinguishable_from_tampering() {
        let expected = ApkContentDigests::new([0x42; 32], [0x24; 64]);
        for algorithm in [
            SIG_ALGO_ECDSA_WITH_SHA512,
            SIG_ALGO_DSA_WITH_SHA256,
            SIG_ALGO_ED25519,
            0xdeadbeef,
        ] {
            let (payload, _) = build_rsa_payload(&[algorithm], &expected);
            assert_eq!(
                parse_and_verify_v2_or_v3_payload_with_policy(
                    &payload,
                    ApkSignatureScheme::V2,
                    &expected,
                    &ApkSignaturePolicy::platform_default(),
                )
                .unwrap_err(),
                ApkError::UnsupportedSignatureAlgorithm,
                "unimplemented algorithm {algorithm:#x} must not look like tampering"
            );
        }
    }

    #[test]
    fn signing_device_policy_verifies_requirements_without_fallback() {
        let expected = ApkContentDigests::new([0x42; 32], [0x24; 64]);
        let required = [
            SIG_ALGO_RSA_PSS_WITH_SHA256,
            SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA512,
        ];
        let (payload, signatures) = build_rsa_payload(&required, &expected);
        let policy = ApkSignaturePolicy::new(&required, &DEFAULT_APK_SIGNATURE_ALGORITHMS);
        parse_and_verify_v2_or_v3_payload_with_policy(
            &payload,
            ApkSignatureScheme::V2,
            &expected,
            &policy,
        )
        .expect("both device-required signatures must verify");

        let mut tampered = payload.clone();
        flip_payload_signature(&mut tampered, &signatures[1].1);
        assert_eq!(
            parse_and_verify_v2_or_v3_payload_with_policy(
                &tampered,
                ApkSignatureScheme::V2,
                &expected,
                &policy,
            )
            .unwrap_err(),
            ApkError::InvalidSignature,
            "one valid required algorithm cannot hide damage to another"
        );

        let (pkcs_only, _) = build_rsa_payload(&[SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256], &expected);
        let pss_required = [SIG_ALGO_RSA_PSS_WITH_SHA256];
        assert_eq!(
            parse_and_verify_v2_or_v3_payload_with_policy(
                &pkcs_only,
                ApkSignatureScheme::V2,
                &expected,
                &ApkSignaturePolicy::new(&pss_required, &DEFAULT_APK_SIGNATURE_ALGORITHMS),
            )
            .unwrap_err(),
            ApkError::InvalidSignature,
            "a different valid algorithm is not a substitute for the required one"
        );

        let unsupported_required = [SIG_ALGO_ECDSA_WITH_SHA512];
        assert_eq!(
            parse_and_verify_v2_or_v3_payload_with_policy(
                &payload,
                ApkSignatureScheme::V2,
                &expected,
                &ApkSignaturePolicy::new(&unsupported_required, &DEFAULT_APK_SIGNATURE_ALGORITHMS),
            )
            .unwrap_err(),
            ApkError::UnsupportedSignatureAlgorithm,
            "an unimplemented device requirement refuses the artifact up front"
        );
    }

    #[test]
    fn signing_candidate_dummy_does_not_hide_valid_signature() {
        let expected = ApkContentDigests::new([0x42; 32], [0x24; 64]);
        for dummy in [TestDummySignature::Empty, TestDummySignature::AllDummy] {
            let (payload, _) = build_rsa_payload_with_options(
                &[
                    SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256,
                    SIG_ALGO_RSA_PSS_WITH_SHA256,
                ],
                &expected,
                TestPayloadOptions {
                    dummy_signature: Some((SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256, dummy)),
                    ..TestPayloadOptions::default()
                },
            );
            let (algorithm, digest, _, _) = parse_and_verify_v2_or_v3_payload_with_policy(
                &payload,
                ApkSignatureScheme::V2,
                &expected,
                &ApkSignaturePolicy::platform_default(),
            )
            .expect("a dummy candidate must not hide a later valid signature");
            assert_eq!(algorithm, SIG_ALGO_RSA_PSS_WITH_SHA256);
            assert_eq!(digest.as_slice(), expected.sha256.as_slice());
        }
    }

    #[test]
    fn signing_candidate_only_dummy_fails_closed() {
        let expected = ApkContentDigests::new([0x42; 32], [0x24; 64]);
        for dummy in [TestDummySignature::Empty, TestDummySignature::AllDummy] {
            let (payload, _) = build_rsa_payload_with_options(
                &[SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256],
                &expected,
                TestPayloadOptions {
                    dummy_signature: Some((SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256, dummy)),
                    ..TestPayloadOptions::default()
                },
            );
            assert_eq!(
                parse_and_verify_v2_or_v3_payload_with_policy(
                    &payload,
                    ApkSignatureScheme::V2,
                    &expected,
                    &ApkSignaturePolicy::platform_default(),
                )
                .unwrap_err(),
                ApkError::InvalidSignature,
                "a signer with no verifying candidate must fail closed for {dummy:?}"
            );
        }
    }

    #[test]
    fn signing_candidate_matching_digest_alternative_is_selected() {
        let expected = ApkContentDigests::new([0x42; 32], [0x24; 64]);
        let (payload, _) = build_rsa_payload_with_options(
            &[
                SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256,
                SIG_ALGO_RSA_PSS_WITH_SHA256,
            ],
            &expected,
            TestPayloadOptions {
                digest_mutation: TestDigestMutation::One(SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256),
                ..TestPayloadOptions::default()
            },
        );
        let (algorithm, digest, _, _) = parse_and_verify_v2_or_v3_payload_with_policy(
            &payload,
            ApkSignatureScheme::V2,
            &expected,
            &ApkSignaturePolicy::platform_default(),
        )
        .expect("a mismatched candidate must not hide a valid content-binding candidate");
        assert_eq!(algorithm, SIG_ALGO_RSA_PSS_WITH_SHA256);
        assert_eq!(digest.as_slice(), expected.sha256.as_slice());
    }

    #[test]
    fn signing_candidate_all_digest_mismatches_fail_closed() {
        let expected = ApkContentDigests::new([0x42; 32], [0x24; 64]);
        let (payload, _) = build_rsa_payload_with_options(
            &[
                SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256,
                SIG_ALGO_RSA_PSS_WITH_SHA256,
            ],
            &expected,
            TestPayloadOptions {
                digest_mutation: TestDigestMutation::All,
                ..TestPayloadOptions::default()
            },
        );
        assert_eq!(
            parse_and_verify_v2_or_v3_payload_with_policy(
                &payload,
                ApkSignatureScheme::V2,
                &expected,
                &ApkSignaturePolicy::platform_default(),
            )
            .unwrap_err(),
            ApkError::InvalidSignature,
            "no candidate may authenticate content when every declared digest mismatches"
        );
    }

    #[test]
    fn signing_candidate_unknown_digest_width_is_classified_honestly() {
        const UNKNOWN_ALGORITHM: u32 = 0xdeadbeef;
        let expected = ApkContentDigests::new([0x42; 32], [0x24; 64]);
        for digest_len in [32, 64] {
            let (payload, _) = build_rsa_payload_with_options(
                &[UNKNOWN_ALGORITHM],
                &expected,
                TestPayloadOptions {
                    digest_len_override: Some((UNKNOWN_ALGORITHM, digest_len)),
                    ..TestPayloadOptions::default()
                },
            );
            assert_eq!(
                parse_and_verify_v2_or_v3_payload_with_policy(
                    &payload,
                    ApkSignatureScheme::V2,
                    &expected,
                    &ApkSignaturePolicy::platform_default(),
                )
                .unwrap_err(),
                ApkError::UnsupportedSignatureAlgorithm,
                "an unknown algorithm with a {digest_len}-byte digest is unsupported, not malformed"
            );
        }

        let (payload, _) = build_rsa_payload_with_options(
            &[UNKNOWN_ALGORITHM],
            &expected,
            TestPayloadOptions {
                digest_len_override: Some((UNKNOWN_ALGORITHM, 31)),
                ..TestPayloadOptions::default()
            },
        );
        assert_eq!(
            parse_and_verify_v2_or_v3_payload_with_policy(
                &payload,
                ApkSignatureScheme::V2,
                &expected,
                &ApkSignaturePolicy::platform_default(),
            )
            .unwrap_err(),
            ApkError::InvalidSignature,
            "a width outside the two AOSP digest widths is structurally invalid"
        );
    }

    #[test]
    fn signing_sha512_apk_verifies_64_byte_content_digest() {
        let algorithm = SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA512;
        let zero_digests = ApkContentDigests::new([0; 32], [0; 64]);
        let (sizing_payload, _) = build_rsa_payload(&[algorithm], &zero_digests);
        let wrap_block = |payload: &[u8]| {
            let mut block = Vec::new();
            let block_size = (payload.len() + 36) as u64;
            block.extend_from_slice(&block_size.to_le_bytes());
            block.extend_from_slice(&((payload.len() + 4) as u64).to_le_bytes());
            block.extend_from_slice(&APK_SIGNATURE_SCHEME_V2_BLOCK_ID.to_le_bytes());
            block.extend_from_slice(payload);
            block.extend_from_slice(&block_size.to_le_bytes());
            block.extend_from_slice(APK_SIG_BLOCK_MAGIC);
            block
        };
        let sizing_block = wrap_block(&sizing_payload);
        let pre_block = [0x19u8; 32];
        let central_dir_offset = pre_block.len() + sizing_block.len();
        let mut eocd = alloc::vec![0u8; 22];
        eocd[..4].copy_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        eocd[16..20].copy_from_slice(&(central_dir_offset as u32).to_le_bytes());
        let bounds = SigningBlockBounds {
            start_offset: pre_block.len(),
            size: sizing_block.len(),
            central_dir_offset,
            eocd_offset: central_dir_offset,
        };
        let mut sizing_apk = pre_block.to_vec();
        sizing_apk.extend_from_slice(&sizing_block);
        sizing_apk.extend_from_slice(&eocd);
        let actual = compute_apk_content_digests(&sizing_apk, &bounds).unwrap();
        let (payload, _) = build_rsa_payload(&[algorithm], &actual);
        assert_eq!(payload.len(), sizing_payload.len());
        let mut apk = pre_block.to_vec();
        apk.extend_from_slice(&wrap_block(&payload));
        apk.extend_from_slice(&eocd);

        let details = verify_apk_signing_block(&apk).expect("SHA-512 APK must verify");
        assert_eq!(details.algorithm_id, algorithm);
        assert_eq!(details.content_digest, actual.sha512.unwrap().to_vec());
        apk[0] ^= 0x01;
        assert_eq!(
            verify_apk_signing_block(&apk).unwrap_err(),
            ApkError::InvalidSignature
        );
    }

    #[test]
    fn signing_rejects_trailing_eocd_data_and_64bit_entry_len_and_duplicate_schemes() {
        let mut signed = crate::apk::create_signed_test_apk("org.interos.bounds", &[]);
        assert!(verify_apk_signing_block(&signed).is_ok());

        // Appending unsigned bytes after EOCD must be rejected
        let mut with_trailing = signed.clone();
        with_trailing.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(
            find_apk_signing_block(&with_trailing).unwrap_err(),
            ApkError::MalformedSigningBlock
        );

        // 64-bit entry_len with upper 32 bits set must fail closed without truncation
        let bounds = find_apk_signing_block(&signed).unwrap();
        let high_len: u64 = (1u64 << 32) | 4;
        signed[bounds.start_offset + 8..bounds.start_offset + 16]
            .copy_from_slice(&high_len.to_le_bytes());
        assert_eq!(
            parse_signing_block_pairs(&signed, &bounds).unwrap_err(),
            ApkError::MalformedSigningBlock
        );

        // Duplicate scheme block IDs must fail closed
        let mut pairs_buf = Vec::new();
        for _ in 0..2 {
            pairs_buf.extend_from_slice(&8u64.to_le_bytes()); // len = 4 (id) + 4 (payload)
            pairs_buf.extend_from_slice(&APK_SIGNATURE_SCHEME_V2_BLOCK_ID.to_le_bytes());
            pairs_buf.extend_from_slice(&[0u8; 4]);
        }
        let block_size = (pairs_buf.len() + 24) as u64;
        let mut dup_apk = alloc::vec![0u8; 32]; // pre-block
        let cd_offset = dup_apk.len() + 8 + pairs_buf.len() + 24;
        dup_apk.extend_from_slice(&block_size.to_le_bytes());
        dup_apk.extend_from_slice(&pairs_buf);
        dup_apk.extend_from_slice(&block_size.to_le_bytes());
        dup_apk.extend_from_slice(APK_SIG_BLOCK_MAGIC);
        // minimal EOCD (no CD entries)
        dup_apk.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        dup_apk.extend_from_slice(&[0u8; 12]);
        dup_apk.extend_from_slice(&(cd_offset as u32).to_le_bytes());
        dup_apk.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            verify_apk_signing_block(&dup_apk).unwrap_err(),
            ApkError::InvalidSignature
        );
    }

    #[test]
    fn signing_multi_signer_keeps_first_and_v3_checks_sdk_bounds() {
        let digest = [0x11u8; 32];
        let (signer1, fp1) = build_signed_signer(&TEST_ECDSA_PRIVKEY, &digest, None);
        let alt_key = [0x44u8; 32];
        let (signer2, fp2) = build_signed_signer(&alt_key, &digest, None);
        assert_ne!(fp1, fp2);

        let multi_payload = wrap_signers_payload(&[&signer1, &signer2]);
        let (algo, out_digest, out_fp, count) =
            parse_and_verify_v2_or_v3_payload(&multi_payload, ApkSignatureScheme::V2, &digest)
                .expect("two valid signers must verify");
        assert_eq!(algo, SIG_ALGO_ECDSA_WITH_SHA256);
        assert_eq!(out_digest, digest);
        assert_eq!(
            out_fp, fp1,
            "must retain FIRST signer's certificate fingerprint"
        );
        assert_eq!(count, 2);

        // Zero signers_len must be rejected
        assert_eq!(
            parse_and_verify_v2_or_v3_payload(&[0u8; 8], ApkSignatureScheme::V2, &digest)
                .unwrap_err(),
            ApkError::InvalidSignature
        );

        // Trailing unparsed bytes inside signer must be rejected
        let mut signer1_tail = signer1.clone();
        signer1_tail.extend_from_slice(&[0xAA, 0xBB]);
        let bad_tail_payload = wrap_signers_payload(&[&signer1_tail]);
        assert_eq!(
            parse_and_verify_v2_or_v3_payload(&bad_tail_payload, ApkSignatureScheme::V2, &digest)
                .unwrap_err(),
            ApkError::InvalidSignature
        );

        // V3 with valid matching min_sdk <= max_sdk succeeds
        let (v3_signer, v3_fp) = build_signed_signer(&TEST_ECDSA_PRIVKEY, &digest, Some((28, 34)));
        let v3_payload = wrap_signers_payload(&[&v3_signer]);
        let (_, _, out_v3_fp, _) =
            parse_and_verify_v2_or_v3_payload(&v3_payload, ApkSignatureScheme::V3, &digest)
                .expect("valid V3 payload must verify");
        assert_eq!(out_v3_fp, v3_fp);

        // V3 with inverted min_sdk > max_sdk fails closed
        let (bad_v3_signer, _) = build_signed_signer(&TEST_ECDSA_PRIVKEY, &digest, Some((35, 28)));
        let bad_v3_payload = wrap_signers_payload(&[&bad_v3_signer]);
        assert_eq!(
            parse_and_verify_v2_or_v3_payload(&bad_v3_payload, ApkSignatureScheme::V3, &digest)
                .unwrap_err(),
            ApkError::InvalidSignature
        );
    }

    #[test]
    fn signing_v4_bound_enforces_spki_and_checked_lengths() {
        use crate::crypto::sign_ecdsa_p256;

        let apk_bytes = b"interos-v4-apk-payload-data";
        let salt = [0x01u8, 0x02, 0x03, 0x04];
        let mut page_hasher = Sha256::new();
        page_hasher.update(&salt);
        page_hasher.update(apk_bytes);
        let page_hash = page_hasher.finalize();
        let mut root_hasher = Sha256::new();
        root_hasher.update(&page_hash);
        let root_hash = root_hasher.finalize();
        let mut root_arr = [0u8; 32];
        root_arr.copy_from_slice(&root_hash);

        let (r, s) = sign_ecdsa_p256(&TEST_ECDSA_PRIVKEY, &TEST_ECDSA_K, &root_arr).unwrap();
        let spki = make_ec_spki(&TEST_ECDSA_PRIVKEY);
        let other_spki = make_ec_spki(&[0x33u8; 32]);

        let mut idsig = Vec::new();
        idsig.extend_from_slice(&2u32.to_le_bytes()); // version
        idsig.extend_from_slice(&1u32.to_le_bytes()); // SHA256
        idsig.push(12); // log2_block_size
        idsig.extend_from_slice(&(salt.len() as u32).to_le_bytes());
        idsig.extend_from_slice(&salt);
        idsig.extend_from_slice(&root_arr);
        idsig.extend_from_slice(&64u32.to_le_bytes());
        idsig.extend_from_slice(&r);
        idsig.extend_from_slice(&s);
        idsig.extend_from_slice(&(spki.len() as u32).to_le_bytes());
        idsig.extend_from_slice(&spki);

        assert!(verify_v4_signature(apk_bytes, &idsig).is_ok());
        assert!(verify_v4_signature_bound(apk_bytes, &idsig, &spki).is_ok());
        assert_eq!(
            verify_v4_signature_bound(apk_bytes, &idsig, &other_spki).unwrap_err(),
            ApkError::InvalidSignature
        );

        // Overflowing salt_len must fail closed cleanly
        let mut bad_idsig = idsig.clone();
        bad_idsig[9..13].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            verify_v4_signature(apk_bytes, &bad_idsig).unwrap_err(),
            ApkError::InvalidSignature
        );
    }
}
