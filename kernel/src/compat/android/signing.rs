// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Android APK Signature Scheme (v2, v3, v4) & Signing Block Parser
//!
//! Implements strict, fail-closed parsing and cryptographic verification of the
//! Android APK Signing Block according to the Android Open Source Project (AOSP)
//! specifications:
//! - APK Signing Block format (v2/v3 magic: "APK Sig Block 42")
//! - ID-value pairs:
//!     * 0x7109871a (APK Signature Scheme v2)
//!     * 0xf05368c0 (APK Signature Scheme v3)
//! - Multi-chunk 1 MiB Merkle-tree content digest verification (SHA-256)
//! - Pure-Rust `no_std` cryptographic signature verification over `SignedData`
//!   using the public key extracted from the X.509 certificate's
//!   SubjectPublicKeyInfo (RSASSA-PSS with SHA-256, RSASSA-PKCS1-v1_5 with
//!   SHA-256, and ECDSA NIST P-256 with SHA-256), with strict
//!   certificate-to-SPKI binding
//! - Distinct reporting of content-integrity failures (`ContentDigestMismatch`)
//!   versus signature-authenticity failures (`SignatureVerificationFailed`)
//!
//! Enforces Zone 4 security invariants:
//! - Zero ambient authority: unsigned, dummy, or tampered packages strictly fail closed.
//! - Bounds-checked integer arithmetic on all offset calculations.
//! - Strict rejection of overlapping or misaligned signing blocks.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

/// APK admission errors reported by the kernel signing verifier.
///
/// WHY this type lives here: it was declared by the Ring-0 APK container
/// parser (`apk.rs`), which the ACR-05 audit removed as unreachable dead
/// code. The kernel's live admission path ([`apk_signer_identity_checked`],
/// [`verify_apk_signing_block`]) reports its structural failures through
/// this enum, so the variants the signing verifier can return travel with
/// it. The live Ring-3 parsers (`crates/interos-android-format`) carry
/// their own independent copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApkError {
    TooSmall,
    InvalidZipSignature,
    EndOfCentralDirectoryNotFound,
    InvalidCentralDirectory,
    MissingManifest,
    MissingDex,
    InvalidAxmlHeader,
    InvalidStringPool,
    MalformedXmlChunk,
    AmbientAuthorityViolation,
    InvalidSignature,
    MalformedSigningBlock,
    UnsupportedCompression,
    /// A member refused against a measured output budget. `bytes` is the
    /// quantity measured (declared size, filled buffer, or produced output)
    /// and `limit` is the budget it was measured against.
    MemberTooLarge { bytes: usize, limit: usize },
}

/// Magic footer constant for the APK Signing Block (16 bytes).
pub const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";

/// ID for APK Signature Scheme v2 (Android 7.0+).
pub const APK_SIGNATURE_SCHEME_V2_BLOCK_ID: u32 = 0x7109871a;

/// ID for APK Signature Scheme v3 (Android 9.0+).
pub const APK_SIGNATURE_SCHEME_V3_BLOCK_ID: u32 = 0xf05368c0;

/// AOSP fs-verity padding block ID (used to pad signing block to 4096-byte alignment).
/// Note: In AOSP ApkSigningBlockUtils.java, 0x42726577 is VERITY_PADDING_BLOCK_ID, NOT Scheme v4.
pub const VERITY_PADDING_BLOCK_ID: u32 = 0x42726577;
pub const APK_SIGNATURE_SCHEME_V4_BLOCK_ID: u32 = VERITY_PADDING_BLOCK_ID;

/// Signature algorithm IDs recognized by AOSP.
pub const SIG_ALGO_RSA_PSS_WITH_SHA256: u32 = 0x0101;
pub const SIG_ALGO_RSA_PSS_WITH_SHA512: u32 = 0x0102;
pub const SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256: u32 = 0x0103;
pub const SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA512: u32 = 0x0104;
pub const SIG_ALGO_ECDSA_WITH_SHA256: u32 = 0x0201;
pub const SIG_ALGO_ECDSA_WITH_SHA512: u32 = 0x0202;
pub const SIG_ALGO_DSA_WITH_SHA256: u32 = 0x0301;
pub const SIG_ALGO_ED25519: u32 = 0x0203;

// WHY 1024 bytes: a DER RSA SPKI at the 4096-bit ceiling is much smaller than
// this, so ordinary keys fit while an oversized attacker-controlled DER walk is refused.
const MAX_SPKI_DER_BYTES: usize = 1024;
// WHY 64 KiB: ordinary APK signing certificates and their extensions fit, but
// certificate parsing and SPKI extraction cannot be driven over an enormous DER value.
const MAX_CERTIFICATE_DER_BYTES: usize = 64 * 1024;

/// Chunk size for APK content digest calculation (1 MiB).
pub const CONTENT_DIGEST_CHUNK_SIZE: usize = 1024 * 1024;

/// Supported APK Signature Scheme versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApkSignatureScheme {
    V2,
    V3,
    V4,
}

/// Verified APK cryptographic signer metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApkSigningDetails {
    pub scheme: ApkSignatureScheme,
    pub signers_count: usize,
    pub primary_cert_fingerprint: [u8; 32],
    pub content_digest: [u8; 32],
    pub algorithm_id: u32,
    pub signing_block_offset: usize,
    pub signing_block_size: usize,
}

/// Distinct failure reasons for kernel APK admission.
///
/// Content integrity (`ContentDigestMismatch`) and signature authenticity
/// (`SignatureVerificationFailed`) are kept strictly separate so callers and
/// audit logs can distinguish archive-byte tampering from forged or invalid
/// cryptographic signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApkAdmissionError {
    /// Archive or signing block structure is malformed or missing.
    MalformedArtifact(ApkError),
    /// Content integrity failure: the declared Merkle content digest does not
    /// match the actual APK bytes.
    ContentDigestMismatch,
    /// Signature authenticity failure: missing, dummy, or cryptographically
    /// invalid signature, or certificate-to-SPKI binding mismatch.
    SignatureVerificationFailed,
    /// Signature algorithm is not supported by the kernel verifier.
    UnsupportedSignatureAlgorithm,
}

impl From<ApkAdmissionError> for ApkError {
    fn from(err: ApkAdmissionError) -> Self {
        match err {
            ApkAdmissionError::MalformedArtifact(e) => e,
            ApkAdmissionError::ContentDigestMismatch
            | ApkAdmissionError::SignatureVerificationFailed
            | ApkAdmissionError::UnsupportedSignatureAlgorithm => ApkError::InvalidSignature,
        }
    }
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
///
/// The APK Signing Block is located immediately before the ZIP Central Directory.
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
    let eocd_offset = eocd_pos.ok_or(ApkError::EndOfCentralDirectoryNotFound)?;

    // 2. Extract Central Directory offset from EOCD (offset 16 in EOCD, 4 bytes)
    let cd_offset = u32::from_le_bytes(
        apk_bytes[eocd_offset + 16..eocd_offset + 20]
            .try_into()
            .map_err(|_| ApkError::InvalidCentralDirectory)?,
    ) as usize;

    if cd_offset > eocd_offset || cd_offset >= len {
        return Err(ApkError::InvalidCentralDirectory);
    }

    // 3. The APK Signing Block footer is immediately before the Central Directory (24 bytes)
    //    [size2: 8 bytes][magic: 16 bytes]
    if cd_offset < 24 {
        return Err(ApkError::MalformedSigningBlock);
    }

    let footer_start = cd_offset - 24;
    let magic = &apk_bytes[footer_start + 8..cd_offset];
    if magic != APK_SIG_BLOCK_MAGIC {
        // No APK signing block present
        return Err(ApkError::InvalidSignature);
    }

    let size2_u64 = u64::from_le_bytes(
        apk_bytes[footer_start..footer_start + 8]
            .try_into()
            .map_err(|_| ApkError::MalformedSigningBlock)?,
    );
    let size2 = usize::try_from(size2_u64).map_err(|_| ApkError::MalformedSigningBlock)?;

    if size2 < 24 || size2 > cd_offset {
        return Err(ApkError::MalformedSigningBlock);
    }

    let total_block_size = size2
        .checked_add(8)
        .ok_or(ApkError::MalformedSigningBlock)?;
    let start_offset = cd_offset
        .checked_sub(total_block_size)
        .ok_or(ApkError::MalformedSigningBlock)?;

    let header_end = start_offset
        .checked_add(8)
        .ok_or(ApkError::MalformedSigningBlock)?;
    if header_end > apk_bytes.len() {
        return Err(ApkError::MalformedSigningBlock);
    }

    // 4. Verify size1 at start matches size2 at end
    let size1_u64 = u64::from_le_bytes(
        apk_bytes[start_offset..header_end]
            .try_into()
            .map_err(|_| ApkError::MalformedSigningBlock)?,
    );
    let size1 = usize::try_from(size1_u64).map_err(|_| ApkError::MalformedSigningBlock)?;

    if size1 != size2 {
        return Err(ApkError::MalformedSigningBlock);
    }

    Ok(SigningBlockBounds {
        start_offset,
        size: total_block_size,
        central_dir_offset: cd_offset,
        eocd_offset,
    })
}

/// Parses ID-value pairs from the APK Signing Block.
pub fn parse_signing_block_pairs<'a>(
    apk_bytes: &'a [u8],
    bounds: &SigningBlockBounds,
) -> Result<Vec<SigningBlockPair<'a>>, ApkError> {
    let mut pairs = Vec::new();
    let data_start = bounds.start_offset + 8;
    let data_end = bounds.central_dir_offset - 24;

    if data_start > data_end || data_end > apk_bytes.len() {
        return Err(ApkError::MalformedSigningBlock);
    }

    let mut cursor = data_start;
    while cursor < data_end {
        let len_end = cursor
            .checked_add(8)
            .ok_or(ApkError::MalformedSigningBlock)?;
        if len_end > data_end {
            return Err(ApkError::MalformedSigningBlock);
        }
        let pair_len_u64 = u64::from_le_bytes(
            apk_bytes[cursor..len_end]
                .try_into()
                .map_err(|_| ApkError::MalformedSigningBlock)?,
        );
        let pair_len = usize::try_from(pair_len_u64)
            .map_err(|_| ApkError::MalformedSigningBlock)?;
        cursor = len_end;

        let pair_end = cursor
            .checked_add(pair_len)
            .ok_or(ApkError::MalformedSigningBlock)?;
        if pair_len < 4 || pair_end > data_end {
            return Err(ApkError::MalformedSigningBlock);
        }

        let id = u32::from_le_bytes(
            apk_bytes[cursor..cursor + 4]
                .try_into()
                .map_err(|_| ApkError::MalformedSigningBlock)?,
        );
        let value = &apk_bytes[cursor + 4..pair_end];
        pairs.push(SigningBlockPair { id, value });

        cursor = pair_end;
    }

    Ok(pairs)
}

/// Computes the AOSP 1 MiB chunked Merkle-tree SHA-256 content digest across the 3 APK sections.
///
/// Section 1: 0 .. bounds.start_offset
/// Section 2: bounds.central_dir_offset .. bounds.eocd_offset
/// Section 3: bounds.eocd_offset .. end, with the Central Directory offset modified to bounds.start_offset
pub fn compute_apk_content_digest(
    apk_bytes: &[u8],
    bounds: &SigningBlockBounds,
) -> Result<[u8; 32], ApkError> {
    if bounds.start_offset > apk_bytes.len()
        || bounds.central_dir_offset > apk_bytes.len()
        || bounds.eocd_offset > apk_bytes.len()
    {
        return Err(ApkError::MalformedSigningBlock);
    }

    let mut chunk_digests = Vec::new();

    // Section 1: ZIP entries before signing block
    hash_section_chunks(
        &apk_bytes[..bounds.start_offset],
        CONTENT_DIGEST_CHUNK_SIZE,
        &mut chunk_digests,
    );

    // Section 2: Central Directory
    hash_section_chunks(
        &apk_bytes[bounds.central_dir_offset..bounds.eocd_offset],
        CONTENT_DIGEST_CHUNK_SIZE,
        &mut chunk_digests,
    );

    // Section 3: Modified EOCD (with Central Directory offset updated to bounds.start_offset)
    let mut eocd_copy = apk_bytes[bounds.eocd_offset..].to_vec();
    if eocd_copy.len() < 20 {
        return Err(ApkError::EndOfCentralDirectoryNotFound);
    }
    let modified_cd_offset = (bounds.start_offset as u32).to_le_bytes();
    eocd_copy[16..20].copy_from_slice(&modified_cd_offset);

    hash_section_chunks(&eocd_copy, CONTENT_DIGEST_CHUNK_SIZE, &mut chunk_digests);

    // Top-level Merkle root: 0x5a || chunk_count (4 bytes le) || concatenated chunk hashes
    let mut top_hasher = Sha256::new();
    top_hasher.update([0x5a]);
    let chunk_count = chunk_digests.len() as u32;
    top_hasher.update(chunk_count.to_le_bytes());
    for chunk in &chunk_digests {
        top_hasher.update(chunk);
    }

    let result = top_hasher.finalize();
    let mut root_digest = [0u8; 32];
    root_digest.copy_from_slice(&result);
    Ok(root_digest)
}

fn hash_section_chunks(section_data: &[u8], chunk_size: usize, out_hashes: &mut Vec<[u8; 32]>) {
    let mut offset = 0;
    while offset < section_data.len() {
        let end = (offset + chunk_size).min(section_data.len());
        let chunk = &section_data[offset..end];
        let mut hasher = Sha256::new();
        hasher.update([0xa5]);
        let chunk_len = chunk.len() as u32;
        hasher.update(chunk_len.to_le_bytes());
        hasher.update(chunk);
        let digest = hasher.finalize();
        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(&digest);
        out_hashes.push(hash_bytes);
        offset = end;
    }
}

/// Parses an APK Signature Scheme v2 or v3 payload and extracts signer details.
pub fn parse_v2_or_v3_payload(
    payload: &[u8],
    _scheme: ApkSignatureScheme,
) -> Result<(u32, [u8; 32], [u8; 32], usize), ApkError> {
    if payload.len() < 8 {
        return Err(ApkError::MalformedSigningBlock);
    }

    // Sequence of Signers: 4-byte length prefix
    let signers_len = u32::from_le_bytes(
        payload[0..4]
            .try_into()
            .map_err(|_| ApkError::MalformedSigningBlock)?,
    ) as usize;

    let end_signers = 4usize
        .checked_add(signers_len)
        .ok_or(ApkError::MalformedSigningBlock)?;
    if signers_len == 0 || end_signers != payload.len() {
        return Err(ApkError::MalformedSigningBlock);
    }

    let mut cursor = 4usize;
    let mut signers_count = 0usize;
    let mut primary_digest = [0u8; 32];
    let mut primary_fingerprint = [0u8; 32];
    let mut primary_algo = 0u32;

    while cursor < end_signers {
        let len_end = cursor
            .checked_add(4)
            .ok_or(ApkError::MalformedSigningBlock)?;
        if len_end > end_signers {
            return Err(ApkError::MalformedSigningBlock);
        }
        let signer_len = u32::from_le_bytes(
            payload[cursor..len_end]
                .try_into()
                .map_err(|_| ApkError::MalformedSigningBlock)?,
        ) as usize;
        cursor = len_end;

        let signer_end = cursor
            .checked_add(signer_len)
            .ok_or(ApkError::MalformedSigningBlock)?;
        if signer_end > end_signers || signer_len < 4 {
            return Err(ApkError::MalformedSigningBlock);
        }

        let signer_bytes = &payload[cursor..signer_end];
        cursor = signer_end;
        signers_count += 1;

        let (algo, digest, fingerprint) = parse_signer_data(signer_bytes)?;
        if signers_count == 1 {
            primary_algo = algo;
            primary_digest = digest;
            primary_fingerprint = fingerprint;
        } else if digest != primary_digest {
            return Err(ApkError::InvalidSignature);
        }
    }

    if cursor != end_signers {
        return Err(ApkError::MalformedSigningBlock);
    }
    if signers_count == 0 {
        return Err(ApkError::InvalidSignature);
    }

    Ok((primary_algo, primary_digest, primary_fingerprint, signers_count))
}

/// Parses a single signer record and extracts algorithm, digest, and certificate fingerprint.
fn parse_signer_data(signer_bytes: &[u8]) -> Result<(u32, [u8; 32], [u8; 32]), ApkError> {
    if signer_bytes.len() < 8 {
        return Err(ApkError::MalformedSigningBlock);
    }

    // Length-prefixed signed_data
    let signed_data_len = u32::from_le_bytes(
        signer_bytes[0..4]
            .try_into()
            .map_err(|_| ApkError::MalformedSigningBlock)?,
    ) as usize;

    let signed_data_end = 4usize
        .checked_add(signed_data_len)
        .ok_or(ApkError::MalformedSigningBlock)?;
    if signed_data_end > signer_bytes.len() || signed_data_len < 4 {
        return Err(ApkError::MalformedSigningBlock);
    }

    let signed_data = &signer_bytes[4..signed_data_end];

    // Inside signed_data:
    // 1. Length-prefixed sequence of digests
    let mut cur = 0usize;
    if cur + 4 > signed_data.len() {
        return Err(ApkError::MalformedSigningBlock);
    }
    let digests_seq_len = u32::from_le_bytes(
        signed_data[cur..cur + 4]
            .try_into()
            .map_err(|_| ApkError::MalformedSigningBlock)?,
    ) as usize;
    cur += 4;

    let digests_end = cur
        .checked_add(digests_seq_len)
        .ok_or(ApkError::MalformedSigningBlock)?;
    if digests_end > signed_data.len() || digests_seq_len < 8 {
        return Err(ApkError::MalformedSigningBlock);
    }

    let mut primary_algo = 0u32;
    let mut primary_digest = [0u8; 32];
    let mut found_digest = false;

    while cur < digests_end {
        let entry_len_end = cur
            .checked_add(4)
            .ok_or(ApkError::MalformedSigningBlock)?;
        if entry_len_end > digests_end {
            return Err(ApkError::MalformedSigningBlock);
        }
        let digest_entry_len = u32::from_le_bytes(
            signed_data[cur..entry_len_end]
                .try_into()
                .map_err(|_| ApkError::MalformedSigningBlock)?,
        ) as usize;
        cur = entry_len_end;

        let entry_end = cur
            .checked_add(digest_entry_len)
            .ok_or(ApkError::MalformedSigningBlock)?;
        if entry_end > digests_end || digest_entry_len < 8 {
            return Err(ApkError::MalformedSigningBlock);
        }

        let algo_id = u32::from_le_bytes(
            signed_data[cur..cur + 4]
                .try_into()
                .map_err(|_| ApkError::MalformedSigningBlock)?,
        );
        let raw_digest_len = u32::from_le_bytes(
            signed_data[cur + 4..cur + 8]
                .try_into()
                .map_err(|_| ApkError::MalformedSigningBlock)?,
        ) as usize;

        let raw_digest_start = cur + 8;
        let raw_digest_end = raw_digest_start
            .checked_add(raw_digest_len)
            .ok_or(ApkError::MalformedSigningBlock)?;
        if raw_digest_end > entry_end {
            return Err(ApkError::MalformedSigningBlock);
        }

        let raw_digest = &signed_data[raw_digest_start..raw_digest_end];
        cur = entry_end;

        if !found_digest && raw_digest.len() == 32 {
            primary_algo = algo_id;
            primary_digest.copy_from_slice(raw_digest);
            found_digest = true;
        }
    }

    if !found_digest {
        return Err(ApkError::InvalidSignature);
    }

    // 2. Length-prefixed sequence of certificates
    let certs_seq_len_end = cur
        .checked_add(4)
        .ok_or(ApkError::MalformedSigningBlock)?;
    if certs_seq_len_end > signed_data.len() {
        return Err(ApkError::MalformedSigningBlock);
    }
    let certs_seq_len = u32::from_le_bytes(
        signed_data[cur..certs_seq_len_end]
            .try_into()
            .map_err(|_| ApkError::MalformedSigningBlock)?,
    ) as usize;
    cur = certs_seq_len_end;

    let certs_end = cur
        .checked_add(certs_seq_len)
        .ok_or(ApkError::MalformedSigningBlock)?;
    if certs_end > signed_data.len() || certs_seq_len < 4 {
        return Err(ApkError::MalformedSigningBlock);
    }

    let first_cert_len = u32::from_le_bytes(
        signed_data[cur..cur + 4]
            .try_into()
            .map_err(|_| ApkError::MalformedSigningBlock)?,
    ) as usize;
    cur += 4;

    let first_cert_end = cur
        .checked_add(first_cert_len)
        .ok_or(ApkError::MalformedSigningBlock)?;
    if first_cert_end > certs_end || first_cert_len == 0 {
        return Err(ApkError::MalformedSigningBlock);
    }

    let first_cert_bytes = &signed_data[cur..first_cert_end];
    let cert_hash = Sha256::digest(first_cert_bytes);
    let mut cert_fingerprint = [0u8; 32];
    cert_fingerprint.copy_from_slice(&cert_hash);

    Ok((primary_algo, primary_digest, cert_fingerprint))
}

fn read_u32_le_bounded(bytes: &[u8], cursor: &mut usize, limit: usize) -> Result<u32, ApkAdmissionError> {
    let end = cursor
        .checked_add(4)
        .ok_or(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock))?;
    if end > limit || end > bytes.len() {
        return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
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

fn is_implemented_signature_algorithm(algorithm: u32) -> bool {
    matches!(
        algorithm,
        SIG_ALGO_RSA_PSS_WITH_SHA256
            | SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256
            | SIG_ALGO_ECDSA_WITH_SHA256
    )
}

/// Parses and cryptographically verifies an APK Signature Scheme v2 or v3 payload.
///
/// Authenticity (certificate-to-SPKI binding and cryptographic signature over
/// `SignedData`) is verified independently from content integrity (`expected_content_digest`),
/// returning `SignatureVerificationFailed` on authenticity failure and
/// `ContentDigestMismatch` on content-digest mismatch.
fn parse_and_verify_v2_or_v3_payload_checked(
    payload: &[u8],
    scheme: ApkSignatureScheme,
    expected_content_digest: &[u8; 32],
) -> Result<(u32, [u8; 32], [u8; 32], usize), ApkAdmissionError> {
    if scheme == ApkSignatureScheme::V4 || payload.len() < 8 {
        return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
    }

    let is_v3 = scheme == ApkSignatureScheme::V3;
    let mut cursor = 0usize;
    let signers_len = read_u32_le_bounded(payload, &mut cursor, payload.len())? as usize;
    if signers_len == 0 {
        return Err(ApkAdmissionError::SignatureVerificationFailed);
    }
    let signers_end = cursor
        .checked_add(signers_len)
        .ok_or(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock))?;
    if signers_end != payload.len() {
        return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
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
            .ok_or(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock))?;
        if signer_end > signers_end {
            return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
        }

        // 1. SignedData
        let signed_data_len = read_u32_le_bounded(payload, &mut cursor, signer_end)? as usize;
        let signed_data_start = cursor;
        let signed_data_end = cursor
            .checked_add(signed_data_len)
            .ok_or(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock))?;
        if signed_data_end > signer_end {
            return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
        }
        let signed_data_bytes = &payload[signed_data_start..signed_data_end];

        // Digests sequence
        let digests_len = read_u32_le_bounded(payload, &mut cursor, signed_data_end)? as usize;
        let digests_end = cursor
            .checked_add(digests_len)
            .ok_or(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock))?;
        if digests_end > signed_data_end {
            return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
        }

        let mut declared_digests = Vec::new();
        while cursor < digests_end {
            let entry_len = read_u32_le_bounded(payload, &mut cursor, digests_end)? as usize;
            let entry_end = cursor
                .checked_add(entry_len)
                .ok_or(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock))?;
            if entry_end > digests_end {
                return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
            }
            let algo = read_u32_le_bounded(payload, &mut cursor, entry_end)?;
            let digest_len = read_u32_le_bounded(payload, &mut cursor, entry_end)? as usize;
            let digest_len_is_valid = match algo {
                SIG_ALGO_RSA_PSS_WITH_SHA512
                | SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA512
                | SIG_ALGO_ECDSA_WITH_SHA512 => digest_len == 64,
                SIG_ALGO_RSA_PSS_WITH_SHA256
                | SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256
                | SIG_ALGO_ECDSA_WITH_SHA256
                | SIG_ALGO_DSA_WITH_SHA256
                | SIG_ALGO_ED25519 => digest_len == 32,
                // WHY both AOSP digest widths are accepted for an unknown ID:
                // this build cannot know a future algorithm's width. The
                // signature classifier will report it as unsupported instead
                // of falsely calling a 32- or 64-byte entry malformed.
                _ => digest_len == 32 || digest_len == 64,
            };
            if !digest_len_is_valid || cursor.checked_add(digest_len) != Some(entry_end) {
                return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
            }
            // WHY retain only 32-byte entries: this verifier computes only the
            // SHA-256 chunked content root. A 64-byte entry is never compared
            // with, or truncated into, that root; its unsupported algorithm is
            // classified by the signature loop.
            if digest_len == 32 {
                let mut d = [0u8; 32];
                d.copy_from_slice(&payload[cursor..entry_end]);
                declared_digests.push((algo, d));
            }
            cursor = entry_end;
        }

        // Certificates sequence
        let certs_len = read_u32_le_bounded(payload, &mut cursor, signed_data_end)? as usize;
        let certs_end = cursor
            .checked_add(certs_len)
            .ok_or(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock))?;
        if certs_end > signed_data_end {
            return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
        }

        let mut first_cert_bytes = None;
        let mut first_cert_fp = None;
        while cursor < certs_end {
            let cert_len = read_u32_le_bounded(payload, &mut cursor, certs_end)? as usize;
            if cert_len > MAX_CERTIFICATE_DER_BYTES {
                return Err(ApkAdmissionError::SignatureVerificationFailed);
            }
            let cert_end = cursor
                .checked_add(cert_len)
                .ok_or(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock))?;
            if cert_end > certs_end {
                return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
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

        // For v3, SignedData encodes minSdkVersion and maxSdkVersion before attributes.
        let sd_sdk_bounds = if is_v3 {
            let min_sdk = read_u32_le_bounded(payload, &mut cursor, signed_data_end)?;
            let max_sdk = read_u32_le_bounded(payload, &mut cursor, signed_data_end)?;
            if min_sdk > max_sdk {
                return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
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
            .ok_or(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock))?;
        if attrs_end > signed_data_end {
            return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
        }
        if attrs_end != signed_data_end
            && (is_v3 || &payload[attrs_end..signed_data_end] != [0, 0, 0, 0])
        {
            return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
        }
        cursor = signed_data_end;

        // For v3, Signer encodes minSdkVersion and maxSdkVersion matching SignedData.
        if let Some((sd_min_sdk, sd_max_sdk)) = sd_sdk_bounds {
            let signer_min_sdk = read_u32_le_bounded(payload, &mut cursor, signer_end)?;
            let signer_max_sdk = read_u32_le_bounded(payload, &mut cursor, signer_end)?;
            if signer_min_sdk != sd_min_sdk || signer_max_sdk != sd_max_sdk {
                return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
            }
        }

        // 2. Signatures sequence
        let sigs_len = read_u32_le_bounded(payload, &mut cursor, signer_end)? as usize;
        let sigs_end = cursor
            .checked_add(sigs_len)
            .ok_or(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock))?;
        if sigs_end > signer_end {
            return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
        }

        let mut signatures = Vec::new();
        while cursor < sigs_end {
            let sig_entry_len = read_u32_le_bounded(payload, &mut cursor, sigs_end)? as usize;
            let sig_entry_end = cursor
                .checked_add(sig_entry_len)
                .ok_or(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock))?;
            if sig_entry_end > sigs_end {
                return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
            }
            let algo = read_u32_le_bounded(payload, &mut cursor, sig_entry_end)?;
            let raw_sig_len = read_u32_le_bounded(payload, &mut cursor, sig_entry_end)? as usize;
            if cursor.checked_add(raw_sig_len) != Some(sig_entry_end) {
                return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
            }
            let sig_slice = &payload[cursor..sig_entry_end];
            cursor = sig_entry_end;
            signatures.push((algo, sig_slice));
        }

        // 3. Public Key bytes (SubjectPublicKeyInfo) must consume Signer exactly
        let pubkey_len = read_u32_le_bounded(payload, &mut cursor, signer_end)? as usize;
        if pubkey_len > MAX_SPKI_DER_BYTES {
            return Err(ApkAdmissionError::SignatureVerificationFailed);
        }
        let pubkey_end = cursor
            .checked_add(pubkey_len)
            .ok_or(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock))?;
        if pubkey_end != signer_end {
            return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
        }
        let spki_bytes = &payload[cursor..pubkey_end];
        cursor = pubkey_end;

        // Verify Certificate-to-PublicKey Binding:
        // The first certificate in SignedData must have a SubjectPublicKeyInfo
        // matching `spki_bytes` byte-for-byte.
        let first_cert = first_cert_bytes.ok_or(ApkAdmissionError::SignatureVerificationFailed)?;
        let cert_spki = pk_verify::extract_spki_from_certificate(first_cert)
            .ok_or(ApkAdmissionError::SignatureVerificationFailed)?;
        if cert_spki != spki_bytes {
            return Err(ApkAdmissionError::SignatureVerificationFailed);
        }

        // WHY classify before verification: an unimplemented signature must not
        // prevent a later implemented signature in the same signer from being
        // verified. A non-empty set containing no implemented algorithm is
        // UnsupportedSignatureAlgorithm; an empty set, or a set in which every
        // implemented candidate fails, is SignatureVerificationFailed.
        let has_implemented_signature = signatures
            .iter()
            .any(|(algorithm, _)| is_implemented_signature_algorithm(*algorithm));
        if !has_implemented_signature {
            if signatures.is_empty() {
                return Err(ApkAdmissionError::SignatureVerificationFailed);
            }
            return Err(ApkAdmissionError::UnsupportedSignatureAlgorithm);
        }

        let parsed_pk = pk_verify::parse_spki(spki_bytes)
            .ok_or(ApkAdmissionError::SignatureVerificationFailed)?;

        // Verify cryptographic signature authenticity over SignedData before
        // trusting declared content digests inside SignedData.
        let signed_data_hash = Sha256::digest(signed_data_bytes);
        let mut verified_algo_digest: Option<(u32, [u8; 32])> = None;

        for &(algo, sig_bytes) in &signatures {
            if !is_implemented_signature_algorithm(algo) {
                continue;
            }
            let declared_content_digest = match declared_digests.iter().find(|(a, _)| *a == algo) {
                Some((_, d)) => *d,
                None => continue,
            };

            // WHY a dummy candidate is skipped: it cannot verify, but it must
            // not hide a later valid candidate. If no candidate verifies, the
            // common post-loop refusal remains SignatureVerificationFailed.
            if sig_bytes.is_empty() || sig_bytes.iter().all(|&b| b == 0x7A || b == 0x00) {
                continue;
            }

            let valid = match (algo, &parsed_pk) {
                (SIG_ALGO_RSA_PSS_WITH_SHA256, pk_verify::ParsedPublicKey::Rsa { n, e }) => {
                    pk_verify::verify_rsa_pss_sha256(n, e, sig_bytes, &signed_data_hash)
                }
                (SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256, pk_verify::ParsedPublicKey::Rsa { n, e }) => {
                    pk_verify::verify_rsa_pkcs1_v1_5(n, e, sig_bytes, &signed_data_hash)
                }
                (SIG_ALGO_ECDSA_WITH_SHA256, pk_verify::ParsedPublicKey::EcdsaP256 { x, y }) => {
                    if sig_bytes.len() == 64 {
                        pk_verify::verify_ecdsa_p256(
                            x,
                            y,
                            &sig_bytes[..32],
                            &sig_bytes[32..],
                            &signed_data_hash,
                        )
                    } else {
                        false
                    }
                }
                _ => false,
            };

            if valid {
                verified_algo_digest = Some((algo, declared_content_digest));
                break;
            }
        }

        let (algo, declared_content_digest) =
            verified_algo_digest.ok_or(ApkAdmissionError::SignatureVerificationFailed)?;

        // Content integrity check: distinct from signature authenticity above.
        if &declared_content_digest != expected_content_digest {
            return Err(ApkAdmissionError::ContentDigestMismatch);
        }

        if chosen_algo.is_none() {
            chosen_algo = Some(algo);
            verified_content_digest = Some(declared_content_digest);
            verified_cert_fp = first_cert_fp;
        }
    }

    if signers_count == 0 || cursor != signers_end {
        return Err(ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock));
    }

    let algo = chosen_algo.ok_or(ApkAdmissionError::SignatureVerificationFailed)?;
    let cert_fp = verified_cert_fp.ok_or(ApkAdmissionError::SignatureVerificationFailed)?;
    let content_digest = verified_content_digest.ok_or(ApkAdmissionError::ContentDigestMismatch)?;

    Ok((algo, content_digest, cert_fp, signers_count))
}

/// Cryptographically verifies an APK's v2/v3 signing block and content digest,
/// returning distinct authenticity vs. content-integrity refusal reasons.
pub fn verify_apk_admission(apk_bytes: &[u8]) -> Result<ApkSigningDetails, ApkAdmissionError> {
    let bounds = find_apk_signing_block(apk_bytes).map_err(ApkAdmissionError::MalformedArtifact)?;
    let pairs = parse_signing_block_pairs(apk_bytes, &bounds).map_err(ApkAdmissionError::MalformedArtifact)?;

    // Prefer v3, then v2. Never treat VERITY_PADDING_BLOCK_ID (0x42726577) as a signature scheme,
    // and reject duplicate v2 or v3 scheme blocks.
    let mut v3_payload: Option<&[u8]> = None;
    let mut v2_payload: Option<&[u8]> = None;

    for pair in &pairs {
        if pair.id == APK_SIGNATURE_SCHEME_V3_BLOCK_ID {
            if v3_payload.is_some() {
                return Err(ApkAdmissionError::SignatureVerificationFailed);
            }
            v3_payload = Some(pair.value);
        } else if pair.id == APK_SIGNATURE_SCHEME_V2_BLOCK_ID {
            if v2_payload.is_some() {
                return Err(ApkAdmissionError::SignatureVerificationFailed);
            }
            v2_payload = Some(pair.value);
        }
    }

    let (scheme, payload) = if let Some(p) = v3_payload {
        (ApkSignatureScheme::V3, p)
    } else if let Some(p) = v2_payload {
        (ApkSignatureScheme::V2, p)
    } else {
        return Err(ApkAdmissionError::SignatureVerificationFailed);
    };

    let actual_digest =
        compute_apk_content_digest(apk_bytes, &bounds).map_err(ApkAdmissionError::MalformedArtifact)?;

    let (algo, _declared_digest, cert_fp, signers_count) =
        parse_and_verify_v2_or_v3_payload_checked(payload, scheme, &actual_digest)?;

    Ok(ApkSigningDetails {
        scheme,
        signers_count,
        primary_cert_fingerprint: cert_fp,
        content_digest: actual_digest,
        algorithm_id: algo,
        signing_block_offset: bounds.start_offset,
        signing_block_size: bounds.size,
    })
}

/// Verifies whether the APK binary contains an APK Signature Scheme v2 or v3
/// signing block whose cryptographic signature and content digest both validate.
pub fn verify_apk_signing_block(apk_bytes: &[u8]) -> Result<ApkSigningDetails, ApkError> {
    verify_apk_admission(apk_bytes).map_err(ApkError::from)
}

/// Derives and cryptographically verifies the publisher identity an APK artifact carries.
///
/// Distinguishes signature authenticity failures from content-digest integrity failures.
pub fn apk_signer_identity_checked(apk_bytes: &[u8]) -> Result<[u8; 32], ApkAdmissionError> {
    let details = verify_apk_admission(apk_bytes)?;
    if details.primary_cert_fingerprint == [0u8; 32] {
        return Err(ApkAdmissionError::SignatureVerificationFailed);
    }
    Ok(details.primary_cert_fingerprint)
}

/// Derives and cryptographically verifies the publisher identity an APK artifact carries.
pub fn apk_signer_identity(apk_bytes: &[u8]) -> Result<[u8; 32], ApkError> {
    apk_signer_identity_checked(apk_bytes).map_err(ApkError::from)
}

/// Deterministic ECDSA P-256 test private key for signed APK test fixtures.
const TEST_ECDSA_PRIVKEY: [u8; 32] = [
    0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21, 0x36, 0x2a, 0x37, 0x77, 0x52,
    0x19, 0xf2, 0x84, 0xf7, 0x1e, 0x07, 0x1f, 0x10, 0x18, 0x7f, 0x33, 0xe4, 0x7c, 0x78, 0xe1, 0xcd,
];

const TEST_ECDSA_K: [u8; 32] = [
    0xae, 0xa0, 0xf3, 0x60, 0x82, 0x88, 0x76, 0x3c, 0xfb, 0x81, 0x26, 0x65, 0x43, 0x10, 0xe5, 0xb5,
    0x5b, 0x45, 0x57, 0x55, 0x18, 0x97, 0x44, 0x62, 0xad, 0x18, 0x56, 0x60, 0xcb, 0x73, 0xc9, 0xac,
];

/// Constructs a cryptographically signed APK Signing Block v2 for testing and signed APK fixtures.
pub fn create_test_v2_signing_block(
    pre_block_bytes: &[u8],
    central_dir: &[u8],
    eocd_template: &[u8],
    certificate: &[u8],
) -> Vec<u8> {
    let algo_id = SIG_ALGO_ECDSA_WITH_SHA256;
    let is_primary_test_cert = certificate == b"INTEROS_ACR_DETERMINISTIC_TEST_SIGNER_CERTIFICATE_V2";
    let (priv_key, (pub_x, pub_y)) = if !is_primary_test_cert && !certificate.starts_with(&[0x30]) {
        let mut alt_key = TEST_ECDSA_PRIVKEY;
        for (i, b) in certificate.iter().enumerate() {
            alt_key[i % 32] ^= *b;
        }
        let pt = pk_verify::public_key_from_private_p256(&alt_key);
        (alt_key, pt)
    } else {
        (
            TEST_ECDSA_PRIVKEY,
            pk_verify::public_key_from_private_p256(&TEST_ECDSA_PRIVKEY),
        )
    };

    // Build SPKI: 30 59 30 13 06 07 2a 86 48 ce 3d 02 01 06 08 2a 86 48 ce 3d 03 01 07 03 42 00 04 || x || y
    let mut spki = Vec::new();
    let ec_spki_header = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
        0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    ];
    spki.extend_from_slice(&ec_spki_header);
    spki.extend_from_slice(&pub_x);
    spki.extend_from_slice(&pub_y);

    let cert_der = if certificate.starts_with(&[0x30]) {
        certificate.to_vec()
    } else {
        pk_verify::build_test_certificate_der(&spki)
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
    signed_data.extend_from_slice(&0u32.to_le_bytes());

    let sd_hash = Sha256::digest(&signed_data);
    let mut sd_hash_arr = [0u8; 32];
    sd_hash_arr.copy_from_slice(&sd_hash);

    let (sig_r, sig_s) = pk_verify::sign_ecdsa_p256(&priv_key, &TEST_ECDSA_K, &sd_hash_arr)
        .expect("deterministic test ECDSA signature");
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

/// Pure `#![no_std]` verification-only public-key math (RSA-PSS, RSA PKCS#1
/// v1.5, ECDSA P-256, ASN.1 DER SPKI, and X.509 certificate SPKI extraction)
/// ported from `crates/interos-android-format/src/crypto.rs`.
mod pk_verify {
    use alloc::vec::Vec;
    use sha2::{Digest, Sha256};

    #[cfg(test)]
    std::thread_local! {
        static RSA_MOD_POW_CALLS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    }

    #[cfg(test)]
    pub fn reset_rsa_mod_pow_calls_for_test() {
        RSA_MOD_POW_CALLS.with(|calls| calls.set(0));
    }

    #[cfg(test)]
    pub fn rsa_mod_pow_calls_for_test() -> usize {
        RSA_MOD_POW_CALLS.with(|calls| calls.get())
    }

    // WHY 4096 bits: this is the RSA ceiling the ported module documentation
    // declares. Enforcing it bounds the bit-serial modular arithmetic instead of
    // allowing an attacker-controlled modulus to stall Ring 0 for hours.
    const MAX_RSA_MODULUS_BITS: usize = 4096;
    // WHY 64 bits: mod_pow performs one squaring per exponent bit. This ceiling
    // bounds that loop while permitting real RSA public exponents other than 65537.
    const MAX_RSA_EXPONENT_BITS: usize = 64;

    fn big_endian_bit_len(bytes: &[u8]) -> Option<usize> {
        let (first_index, first) = bytes.iter().enumerate().find(|(_, byte)| **byte != 0)?;
        let remaining_bits = 8 - first.leading_zeros() as usize;
        (bytes.len() - first_index - 1)
            .checked_mul(8)?
            .checked_add(remaining_bits)
    }

    fn exponent_is_odd_and_at_least_three(e_bytes: &[u8]) -> bool {
        let Some(first_nonzero) = e_bytes.iter().position(|&byte| byte != 0) else {
            return false;
        };
        let exponent = &e_bytes[first_nonzero..];
        exponent.last().is_some_and(|last| last & 1 == 1)
            && (exponent.len() > 1 || exponent[0] >= 3)
    }

    fn rsa_parameters_supported(n_bytes: &[u8], e_bytes: &[u8]) -> bool {
        // WHY cap encoded lengths too: leading zero octets add no bits but would
        // otherwise drive an unbounded BigUint allocation on direct verifier calls.
        if n_bytes.len() > MAX_RSA_MODULUS_BITS / 8
            || e_bytes.len() > MAX_RSA_EXPONENT_BITS / 8
        {
            return false;
        }
        let modulus_bits = big_endian_bit_len(n_bytes).unwrap_or(usize::MAX);
        let exponent_bits = big_endian_bit_len(e_bytes).unwrap_or(usize::MAX);
        modulus_bits >= 2
            && modulus_bits <= MAX_RSA_MODULUS_BITS
            && exponent_bits <= MAX_RSA_EXPONENT_BITS
            && exponent_is_odd_and_at_least_three(e_bytes)
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ParsedPublicKey {
        Rsa { n: Vec<u8>, e: Vec<u8> },
        EcdsaP256 { x: [u8; 32], y: [u8; 32] },
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct BigUint {
        limbs: Vec<u64>,
    }

    impl BigUint {
        const fn zero() -> Self {
            Self { limbs: Vec::new() }
        }

        fn from_u64(val: u64) -> Self {
            if val == 0 {
                Self::zero()
            } else {
                let mut limbs = Vec::with_capacity(1);
                limbs.push(val);
                Self { limbs }
            }
        }

        fn from_be_bytes(bytes: &[u8]) -> Self {
            let mut limbs = Vec::new();
            let mut i = bytes.len();
            while i > 0 {
                let start = i.saturating_sub(8);
                let mut limb = 0u64;
                for &b in &bytes[start..i] {
                    limb = (limb << 8) | (b as u64);
                }
                limbs.push(limb);
                i = start;
            }
            let mut res = Self { limbs };
            res.trim();
            res
        }

        fn to_be_bytes(&self, target_len: usize) -> Vec<u8> {
            let mut out = alloc::vec![0u8; target_len];
            let mut byte_idx = target_len;
            for &limb in &self.limbs {
                let mut l = limb;
                for _ in 0..8 {
                    if byte_idx == 0 {
                        break;
                    }
                    byte_idx -= 1;
                    out[byte_idx] = (l & 0xFF) as u8;
                    l >>= 8;
                }
                if byte_idx == 0 {
                    break;
                }
            }
            out
        }

        fn is_zero(&self) -> bool {
            self.limbs.is_empty() || self.limbs.iter().all(|&l| l == 0)
        }

        fn trim(&mut self) {
            while let Some(&0) = self.limbs.last() {
                self.limbs.pop();
            }
        }

        fn cmp_val(&self, other: &Self) -> core::cmp::Ordering {
            if self.limbs.len() != other.limbs.len() {
                return self.limbs.len().cmp(&other.limbs.len());
            }
            for (a, b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
                if a != b {
                    return a.cmp(b);
                }
            }
            core::cmp::Ordering::Equal
        }

        fn add_val(&self, other: &Self) -> Self {
            let max_len = core::cmp::max(self.limbs.len(), other.limbs.len());
            let mut limbs = Vec::with_capacity(max_len + 1);
            let mut carry = 0u64;
            for i in 0..max_len {
                let a = self.limbs.get(i).copied().unwrap_or(0);
                let b = other.limbs.get(i).copied().unwrap_or(0);
                let sum1 = a.wrapping_add(carry);
                let c1 = (sum1 < a) as u64;
                let sum2 = sum1.wrapping_add(b);
                let c2 = (sum2 < sum1) as u64;
                limbs.push(sum2);
                carry = c1 + c2;
            }
            if carry > 0 {
                limbs.push(carry);
            }
            let mut res = Self { limbs };
            res.trim();
            res
        }

        fn sub_val(&self, other: &Self) -> Option<Self> {
            if self.cmp_val(other) == core::cmp::Ordering::Less {
                return None;
            }
            let mut limbs = Vec::with_capacity(self.limbs.len());
            let mut borrow = 0u64;
            for i in 0..self.limbs.len() {
                let a = self.limbs[i];
                let b = other.limbs.get(i).copied().unwrap_or(0);
                let sub1 = a.wrapping_sub(borrow);
                let b1 = (sub1 > a) as u64;
                let sub2 = sub1.wrapping_sub(b);
                let b2 = (sub2 > sub1) as u64;
                limbs.push(sub2);
                borrow = b1 + b2;
            }
            let mut res = Self { limbs };
            res.trim();
            Some(res)
        }

        fn mul_val(&self, other: &Self) -> Self {
            if self.is_zero() || other.is_zero() {
                return Self::zero();
            }
            let n = self.limbs.len();
            let m = other.limbs.len();
            let mut res = alloc::vec![0u64; n + m];

            for i in 0..n {
                let mut carry = 0u128;
                let a = self.limbs[i] as u128;
                for j in 0..m {
                    let b = other.limbs[j] as u128;
                    let cur = res[i + j] as u128 + a * b + carry;
                    res[i + j] = cur as u64;
                    carry = cur >> 64;
                }
                let mut k = i + m;
                while carry > 0 && k < res.len() {
                    let cur = res[k] as u128 + carry;
                    res[k] = cur as u64;
                    carry = cur >> 64;
                    k += 1;
                }
            }
            let mut r = Self { limbs: res };
            r.trim();
            r
        }

        fn bit_len(&self) -> usize {
            if self.is_zero() {
                return 0;
            }
            let top = *self.limbs.last().unwrap();
            (self.limbs.len() - 1) * 64 + (64 - top.leading_zeros() as usize)
        }

        fn test_bit(&self, bit: usize) -> bool {
            let limb_idx = bit / 64;
            let bit_idx = bit % 64;
            if limb_idx >= self.limbs.len() {
                false
            } else {
                (self.limbs[limb_idx] & (1u64 << bit_idx)) != 0
            }
        }

        fn shl1(&mut self) {
            let mut carry = 0u64;
            for l in self.limbs.iter_mut() {
                let next_carry = *l >> 63;
                *l = (*l << 1) | carry;
                carry = next_carry;
            }
            if carry != 0 {
                self.limbs.push(carry);
            }
        }

        fn div_rem(&self, divisor: &Self) -> Option<(Self, Self)> {
            if divisor.is_zero() {
                return None;
            }
            if self.cmp_val(divisor) == core::cmp::Ordering::Less {
                return Some((Self::zero(), self.clone()));
            }

            let mut quotient = Self::zero();
            let mut remainder = Self::zero();

            for bit in (0..self.bit_len()).rev() {
                remainder.shl1();
                if self.test_bit(bit) {
                    if remainder.limbs.is_empty() {
                        remainder.limbs.push(1);
                    } else {
                        remainder.limbs[0] |= 1;
                    }
                }
                remainder.trim();

                if remainder.cmp_val(divisor) != core::cmp::Ordering::Less {
                    remainder = remainder.sub_val(divisor).unwrap();
                    let q_limb = bit / 64;
                    let q_bit = bit % 64;
                    while quotient.limbs.len() <= q_limb {
                        quotient.limbs.push(0);
                    }
                    quotient.limbs[q_limb] |= 1u64 << q_bit;
                }
            }
            quotient.trim();
            remainder.trim();
            Some((quotient, remainder))
        }

        fn rem_val(&self, divisor: &Self) -> Option<Self> {
            self.div_rem(divisor).map(|(_, r)| r)
        }

        fn mod_pow(&self, exp: &Self, modulus: &Self) -> Option<Self> {
            #[cfg(test)]
            RSA_MOD_POW_CALLS.with(|calls| calls.set(calls.get() + 1));
            if modulus.is_zero() {
                return None;
            }
            let mut base = self.rem_val(modulus)?;
            let mut res = Self::from_u64(1).rem_val(modulus)?;

            let exp_bits = exp.bit_len();
            for bit in 0..exp_bits {
                if exp.test_bit(bit) {
                    res = res.mul_val(&base).rem_val(modulus)?;
                }
                base = base.mul_val(&base).rem_val(modulus)?;
            }
            Some(res)
        }
    }

    #[cfg(test)]
    pub fn rsa_private_operation_for_test(
        n_bytes: &[u8],
        d_bytes: &[u8],
        encoded_message: &[u8],
    ) -> Option<Vec<u8>> {
        let n = BigUint::from_be_bytes(n_bytes);
        let d = BigUint::from_be_bytes(d_bytes);
        let message = BigUint::from_be_bytes(encoded_message);
        if message.cmp_val(&n) != core::cmp::Ordering::Less {
            return None;
        }
        Some(message.mod_pow(&d, &n)?.to_be_bytes(n_bytes.len()))
    }

    #[cfg(test)]
    pub fn rsa_modulus_bit_len_for_test(n_bytes: &[u8]) -> usize {
        BigUint::from_be_bytes(n_bytes).bit_len()
    }

    const SHA256_DIGEST_INFO: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];

    /// Verifies an RSASSA-PSS signature over a SHA-256 digest using MGF1 with
    /// SHA-256 and the APK-mandated 32-byte salt.
    pub fn verify_rsa_pss_sha256(
        n_bytes: &[u8],
        e_bytes: &[u8],
        sig_bytes: &[u8],
        digest: &[u8],
    ) -> bool {
        if digest.len() != 32
            || sig_bytes.is_empty()
            || n_bytes.is_empty()
            || e_bytes.is_empty()
            || sig_bytes.len() != n_bytes.len()
            || !rsa_parameters_supported(n_bytes, e_bytes)
        {
            return false;
        }

        let n = BigUint::from_be_bytes(n_bytes);
        let e = BigUint::from_be_bytes(e_bytes);
        let s = BigUint::from_be_bytes(sig_bytes);
        let mod_bits = n.bit_len();
        if mod_bits < 2 || e.is_zero() || s.cmp_val(&n) != core::cmp::Ordering::Less {
            return false;
        }

        let m = match s.mod_pow(&e, &n) {
            Some(m) => m,
            None => return false,
        };
        let full_em = m.to_be_bytes(n_bytes.len());
        verify_rsa_pss_encoded_message(&full_em, mod_bits, digest)
    }

    /// Checks a modulus-width PSS representative without repeating the RSA
    /// operation. This is private to the kernel's public-key module.
    pub fn verify_rsa_pss_encoded_message(
        full_em: &[u8],
        mod_bits: usize,
        digest: &[u8],
    ) -> bool {
        const H_LEN: usize = 32;
        const SALT_LEN: usize = 32;

        if digest.len() != H_LEN || mod_bits < 2 {
            return false;
        }

        // WHY derive the width instead of assuming k - 1: RFC 8017 uses
        // emBits = modBits - 1 and emLen = ceil(emBits / 8). For a 2048-bit
        // modulus emLen is 256 (k), with one unused high bit in maskedDB;
        // emLen is k - 1 for other alignments, such as a 2049-bit modulus.
        // The right-aligned encoding and checks on every discarded high bit
        // handle both cases without accepting non-canonical representatives.
        let em_bits = mod_bits - 1;
        let em_len = (em_bits + 7) / 8;
        if em_len < H_LEN + SALT_LEN + 2 || full_em.len() < em_len {
            return false;
        }
        let em_start = full_em.len() - em_len;
        if full_em[..em_start].iter().any(|&byte| byte != 0) {
            return false;
        }
        let em = &full_em[em_start..];
        if em[em_len - 1] != 0xbc {
            return false;
        }

        let db_len = em_len - H_LEN - 1;
        let (masked_db, rest) = em.split_at(db_len);
        let h = &rest[..H_LEN];
        let unused_bits = 8 * em_len - em_bits;
        if unused_bits > 0 && masked_db[0] >> (8 - unused_bits) != 0 {
            return false;
        }

        // MGF1(seed = H, maskLen = dbLen), with a big-endian 32-bit counter.
        let mut db = masked_db.to_vec();
        for (counter, chunk) in db.chunks_mut(H_LEN).enumerate() {
            let counter = match u32::try_from(counter) {
                Ok(counter) => counter.to_be_bytes(),
                Err(_) => return false,
            };
            let mut hasher = Sha256::new();
            hasher.update(h);
            hasher.update(counter);
            let mask = hasher.finalize();
            for (byte, mask_byte) in chunk.iter_mut().zip(mask.iter()) {
                *byte ^= mask_byte;
            }
        }
        if unused_bits > 0 {
            db[0] &= 0xff >> unused_bits;
        }

        // WHY the separator is fixed here: APK RSA-PSS-SHA256 uses
        // sLen = hLen = 32. A variable salt length would authenticate a
        // different parameter set than the signing-block algorithm ID names.
        let separator = db_len - SALT_LEN - 1;
        if db[..separator].iter().any(|&byte| byte != 0) || db[separator] != 0x01 {
            return false;
        }
        let salt = &db[separator + 1..];
        if salt.len() != SALT_LEN {
            return false;
        }

        let mut hasher = Sha256::new();
        hasher.update([0u8; 8]);
        hasher.update(digest);
        hasher.update(salt);
        let expected_h = hasher.finalize();
        expected_h.as_slice() == h
    }

    pub fn verify_rsa_pkcs1_v1_5(
        n_bytes: &[u8],
        e_bytes: &[u8],
        sig_bytes: &[u8],
        digest: &[u8],
    ) -> bool {
        if digest.len() != 32
            || sig_bytes.is_empty()
            || n_bytes.is_empty()
            || e_bytes.is_empty()
            || !rsa_parameters_supported(n_bytes, e_bytes)
        {
            return false;
        }
        let k = n_bytes.len();
        if sig_bytes.len() != k || k < 64 {
            return false;
        }

        let n = BigUint::from_be_bytes(n_bytes);
        let e = BigUint::from_be_bytes(e_bytes);
        let s = BigUint::from_be_bytes(sig_bytes);

        if s.cmp_val(&n) != core::cmp::Ordering::Less {
            return false;
        }

        let m = match s.mod_pow(&e, &n) {
            Some(m) => m,
            None => return false,
        };

        let em = m.to_be_bytes(k);
        if em[0] != 0x00 || em[1] != 0x01 {
            return false;
        }

        let t_len = SHA256_DIGEST_INFO.len() + 32;
        if k < t_len + 11 {
            return false;
        }

        let mut sep_idx = 2;
        while sep_idx < k && em[sep_idx] == 0xFF {
            sep_idx += 1;
        }
        if sep_idx < 10 || sep_idx >= k || em[sep_idx] != 0x00 {
            return false;
        }

        let t = &em[sep_idx + 1..];
        if t.len() != t_len {
            return false;
        }

        &t[..SHA256_DIGEST_INFO.len()] == &SHA256_DIGEST_INFO
            && &t[SHA256_DIGEST_INFO.len()..] == digest
    }

    const P256_P_BYTES: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];
    const P256_N_BYTES: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    ];
    const P256_GX_BYTES: [u8; 32] = [
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
        0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
    ];
    const P256_GY_BYTES: [u8; 32] = [
        0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
        0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
    ];
    const P256_B_BYTES: [u8; 32] = [
        0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98, 0x86, 0xbc,
        0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b,
    ];

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct AffinePoint {
        x: BigUint,
        y: BigUint,
        is_infinity: bool,
    }

    impl AffinePoint {
        fn infinity() -> Self {
            Self {
                x: BigUint::zero(),
                y: BigUint::zero(),
                is_infinity: true,
            }
        }
    }

    fn mod_add(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
        let sum = a.add_val(b);
        if sum.cmp_val(m) != core::cmp::Ordering::Less {
            sum.sub_val(m).unwrap()
        } else {
            sum
        }
    }

    fn mod_sub(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
        if a.cmp_val(b) != core::cmp::Ordering::Less {
            a.sub_val(b).unwrap()
        } else {
            a.add_val(m).sub_val(b).unwrap()
        }
    }

    fn mod_mul(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
        a.mul_val(b).rem_val(m).unwrap_or(BigUint::zero())
    }

    fn mod_inv(a: &BigUint, m: &BigUint) -> Option<BigUint> {
        if a.is_zero() {
            return None;
        }
        let two = BigUint::from_u64(2);
        let exp = m.sub_val(&two)?;
        a.mod_pow(&exp, m)
    }

    #[derive(Clone)]
    struct JacobianPoint {
        x: BigUint,
        y: BigUint,
        z: BigUint,
    }

    impl JacobianPoint {
        fn infinity() -> Self {
            Self {
                x: BigUint::from_u64(1),
                y: BigUint::from_u64(1),
                z: BigUint::zero(),
            }
        }

        fn from_affine(pt: &AffinePoint) -> Self {
            if pt.is_infinity {
                Self::infinity()
            } else {
                Self {
                    x: pt.x.clone(),
                    y: pt.y.clone(),
                    z: BigUint::from_u64(1),
                }
            }
        }

        fn to_affine(&self, p: &BigUint) -> AffinePoint {
            if self.z.is_zero() {
                return AffinePoint::infinity();
            }
            let z_inv = match mod_inv(&self.z, p) {
                Some(inv) => inv,
                None => return AffinePoint::infinity(),
            };
            let z2 = mod_mul(&z_inv, &z_inv, p);
            let z3 = mod_mul(&z2, &z_inv, p);
            let x = mod_mul(&self.x, &z2, p);
            let y = mod_mul(&self.y, &z3, p);
            AffinePoint {
                x,
                y,
                is_infinity: false,
            }
        }

        fn double(&self, p: &BigUint) -> Self {
            if self.z.is_zero() || self.y.is_zero() {
                return Self::infinity();
            }
            let delta = mod_mul(&self.z, &self.z, p);
            let gamma = mod_mul(&self.y, &self.y, p);
            let beta = mod_mul(&self.x, &gamma, p);

            let t1 = mod_sub(&self.x, &delta, p);
            let t2 = mod_add(&self.x, &delta, p);
            let t3 = mod_mul(&t1, &t2, p);
            let alpha = mod_mul(&BigUint::from_u64(3), &t3, p);

            let alpha_sq = mod_mul(&alpha, &alpha, p);
            let eight_beta = mod_mul(&BigUint::from_u64(8), &beta, p);
            let x3 = mod_sub(&alpha_sq, &eight_beta, p);

            let two = BigUint::from_u64(2);
            let z3 = mod_mul(&mod_mul(&two, &self.y, p), &self.z, p);

            let four_beta = mod_mul(&BigUint::from_u64(4), &beta, p);
            let diff = mod_sub(&four_beta, &x3, p);
            let y3_term1 = mod_mul(&alpha, &diff, p);
            let gamma_sq = mod_mul(&gamma, &gamma, p);
            let eight_gamma_sq = mod_mul(&BigUint::from_u64(8), &gamma_sq, p);
            let y3 = mod_sub(&y3_term1, &eight_gamma_sq, p);

            Self { x: x3, y: y3, z: z3 }
        }

        fn add_affine(&self, pt: &AffinePoint, p: &BigUint) -> Self {
            if pt.is_infinity {
                return self.clone();
            }
            if self.z.is_zero() {
                return Self::from_affine(pt);
            }
            let z1_sq = mod_mul(&self.z, &self.z, p);
            let z1_cu = mod_mul(&z1_sq, &self.z, p);
            let u2 = mod_mul(&pt.x, &z1_sq, p);
            let s2 = mod_mul(&pt.y, &z1_cu, p);

            if self.x == u2 {
                if self.y == s2 {
                    return self.double(p);
                } else {
                    return Self::infinity();
                }
            }

            let h = mod_sub(&u2, &self.x, p);
            let r = mod_sub(&s2, &self.y, p);
            let h_sq = mod_mul(&h, &h, p);
            let h_cu = mod_mul(&h_sq, &h, p);
            let u1_h_sq = mod_mul(&self.x, &h_sq, p);

            let r_sq = mod_mul(&r, &r, p);
            let two_u1_h_sq = mod_mul(&BigUint::from_u64(2), &u1_h_sq, p);
            let x3_temp = mod_sub(&r_sq, &h_cu, p);
            let x3 = mod_sub(&x3_temp, &two_u1_h_sq, p);

            let y3_diff = mod_sub(&u1_h_sq, &x3, p);
            let y3_term1 = mod_mul(&r, &y3_diff, p);
            let y3_term2 = mod_mul(&self.y, &h_cu, p);
            let y3 = mod_sub(&y3_term1, &y3_term2, p);
            let z3 = mod_mul(&self.z, &h, p);

            Self { x: x3, y: y3, z: z3 }
        }
    }

    fn point_mul(pt: &AffinePoint, scalar: &BigUint, p: &BigUint) -> AffinePoint {
        if pt.is_infinity || scalar.is_zero() {
            return AffinePoint::infinity();
        }
        let mut res = JacobianPoint::infinity();
        let bits = scalar.bit_len();
        for bit in (0..bits).rev() {
            res = res.double(p);
            if scalar.test_bit(bit) {
                res = res.add_affine(pt, p);
            }
        }
        res.to_affine(p)
    }

    fn point_add(p1: &AffinePoint, p2: &AffinePoint, p: &BigUint) -> AffinePoint {
        JacobianPoint::from_affine(p1).add_affine(p2, p).to_affine(p)
    }

    pub fn verify_ecdsa_p256(
        pub_x: &[u8],
        pub_y: &[u8],
        sig_r: &[u8],
        sig_s: &[u8],
        digest: &[u8],
    ) -> bool {
        if pub_x.len() != 32
            || pub_y.len() != 32
            || sig_r.is_empty()
            || sig_s.is_empty()
            || digest.len() != 32
        {
            return false;
        }

        let p = BigUint::from_be_bytes(&P256_P_BYTES);
        let n = BigUint::from_be_bytes(&P256_N_BYTES);

        let r = BigUint::from_be_bytes(sig_r);
        let s = BigUint::from_be_bytes(sig_s);

        if r.is_zero() || r.cmp_val(&n) != core::cmp::Ordering::Less {
            return false;
        }
        if s.is_zero() || s.cmp_val(&n) != core::cmp::Ordering::Less {
            return false;
        }

        let qx = BigUint::from_be_bytes(pub_x);
        let qy = BigUint::from_be_bytes(pub_y);

        if qx.cmp_val(&p) != core::cmp::Ordering::Less
            || qy.cmp_val(&p) != core::cmp::Ordering::Less
        {
            return false;
        }

        let y_sq = mod_mul(&qy, &qy, &p);
        let x_cu = mod_mul(&mod_mul(&qx, &qx, &p), &qx, &p);
        let three_x = mod_mul(&BigUint::from_u64(3), &qx, &p);
        let rhs_temp = mod_sub(&x_cu, &three_x, &p);
        let b = BigUint::from_be_bytes(&P256_B_BYTES);
        let rhs = mod_add(&rhs_temp, &b, &p);
        if y_sq != rhs {
            return false;
        }

        let q = AffinePoint {
            x: qx,
            y: qy,
            is_infinity: false,
        };
        let g = AffinePoint {
            x: BigUint::from_be_bytes(&P256_GX_BYTES),
            y: BigUint::from_be_bytes(&P256_GY_BYTES),
            is_infinity: false,
        };

        let w = match mod_inv(&s, &n) {
            Some(w) => w,
            None => return false,
        };

        let e = BigUint::from_be_bytes(digest);
        let u1 = mod_mul(&e, &w, &n);
        let u2 = mod_mul(&r, &w, &n);

        let pt1 = point_mul(&g, &u1, &p);
        let pt2 = point_mul(&q, &u2, &p);
        let pt_r = point_add(&pt1, &pt2, &p);

        if pt_r.is_infinity {
            return false;
        }

        let rx_mod_n = pt_r.x.rem_val(&n).unwrap_or(BigUint::zero());
        rx_mod_n == r
    }

    pub fn sign_ecdsa_p256(
        priv_d: &[u8; 32],
        k_bytes: &[u8; 32],
        digest: &[u8; 32],
    ) -> Option<([u8; 32], [u8; 32])> {
        let p = BigUint::from_be_bytes(&P256_P_BYTES);
        let n = BigUint::from_be_bytes(&P256_N_BYTES);
        let g = AffinePoint {
            x: BigUint::from_be_bytes(&P256_GX_BYTES),
            y: BigUint::from_be_bytes(&P256_GY_BYTES),
            is_infinity: false,
        };

        let d = BigUint::from_be_bytes(priv_d);
        let k = BigUint::from_be_bytes(k_bytes);
        let k_inv = mod_inv(&k, &n)?;

        let r_pt = point_mul(&g, &k, &p);
        let r = r_pt.x.rem_val(&n)?;
        if r.is_zero() {
            return None;
        }

        let e = BigUint::from_be_bytes(digest);
        let dr = mod_mul(&d, &r, &n);
        let e_plus_dr = mod_add(&e, &dr, &n);
        let s = mod_mul(&k_inv, &e_plus_dr, &n);
        if s.is_zero() {
            return None;
        }

        let mut r_out = [0u8; 32];
        let mut s_out = [0u8; 32];
        r_out.copy_from_slice(&r.to_be_bytes(32));
        s_out.copy_from_slice(&s.to_be_bytes(32));
        Some((r_out, s_out))
    }

    pub fn public_key_from_private_p256(priv_d: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        let p = BigUint::from_be_bytes(&P256_P_BYTES);
        let g = AffinePoint {
            x: BigUint::from_be_bytes(&P256_GX_BYTES),
            y: BigUint::from_be_bytes(&P256_GY_BYTES),
            is_infinity: false,
        };
        let d = BigUint::from_be_bytes(priv_d);
        let q = point_mul(&g, &d, &p);
        let mut x_out = [0u8; 32];
        let mut y_out = [0u8; 32];
        x_out.copy_from_slice(&q.x.to_be_bytes(32));
        y_out.copy_from_slice(&q.y.to_be_bytes(32));
        (x_out, y_out)
    }

    fn parse_der_len(bytes: &[u8]) -> Option<(usize, usize)> {
        if bytes.is_empty() {
            return None;
        }
        let first = bytes[0];
        if first < 0x80 {
            Some((first as usize, 1))
        } else {
            let count = (first & 0x7F) as usize;
            if count == 0 || count > 4 || bytes.len() < 1 + count {
                return None;
            }
            let mut len = 0usize;
            for i in 0..count {
                len = (len << 8) | (bytes[1 + i] as usize);
            }
            Some((len, 1 + count))
        }
    }

    fn parse_der_element(slice: &[u8]) -> Option<(u8, &[u8], usize)> {
        if slice.len() < 2 {
            return None;
        }
        let tag = slice[0];
        let (len, len_bytes) = parse_der_len(&slice[1..])?;
        let header_len = 1 + len_bytes;
        let total_len = header_len.checked_add(len)?;
        if total_len > slice.len() {
            return None;
        }
        Some((tag, &slice[header_len..total_len], total_len))
    }

    pub fn parse_spki(spki_bytes: &[u8]) -> Option<ParsedPublicKey> {
        if spki_bytes.len() > super::MAX_SPKI_DER_BYTES {
            return None;
        }
        let (spki_tag, spki_body, spki_total) = parse_der_element(spki_bytes)?;
        if spki_tag != 0x30 || spki_total != spki_bytes.len() {
            return None;
        }

        let (alg_tag, alg_body, alg_len) = parse_der_element(spki_body)?;
        if alg_tag != 0x30 {
            return None;
        }
        let (oid_tag, oid_val, oid_len) = parse_der_element(alg_body)?;
        if oid_tag != 0x06 {
            return None;
        }
        let alg_params = alg_body.get(oid_len..)?;

        let rest = spki_body.get(alg_len..)?;
        let (bs_tag, bs_val, bs_total) = parse_der_element(rest)?;
        if bs_tag != 0x03 || bs_total != rest.len() {
            return None;
        }
        if bs_val.first().copied() != Some(0x00) {
            return None;
        }
        let key_bytes = bs_val.get(1..)?;

        const RSA_OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        const EC_OID: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
        const P256_CURVE_OID: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

        if oid_val == RSA_OID {
            if !(alg_params.is_empty() || alg_params == [0x05, 0x00]) {
                return None;
            }
            let (rsa_tag, rsa_body, rsa_total) = parse_der_element(key_bytes)?;
            if rsa_tag != 0x30 || rsa_total != key_bytes.len() {
                return None;
            }

            let (mod_tag, mut mod_bytes, mod_total) = parse_der_element(rsa_body)?;
            if mod_tag != 0x02 || mod_bytes.is_empty() {
                return None;
            }
            if mod_bytes[0] == 0x00 {
                mod_bytes = mod_bytes.get(1..)?;
                if mod_bytes.is_empty() {
                    return None;
                }
            }

            let rest_rsa = rsa_body.get(mod_total..)?;
            let (exp_tag, mut exp_bytes, exp_total) = parse_der_element(rest_rsa)?;
            if exp_tag != 0x02 || exp_total != rest_rsa.len() || exp_bytes.is_empty() {
                return None;
            }
            if exp_bytes[0] == 0x00 {
                exp_bytes = exp_bytes.get(1..)?;
                if exp_bytes.is_empty() {
                    return None;
                }
            }

            if !rsa_parameters_supported(mod_bytes, exp_bytes) {
                return None;
            }
            return Some(ParsedPublicKey::Rsa {
                n: mod_bytes.to_vec(),
                e: exp_bytes.to_vec(),
            });
        }

        if oid_val == EC_OID {
            let (curve_tag, curve_oid, curve_total) = parse_der_element(alg_params)?;
            if curve_tag != 0x06 || curve_total != alg_params.len() || curve_oid != P256_CURVE_OID {
                return None;
            }
            if key_bytes.len() != 65 || key_bytes[0] != 0x04 {
                return None;
            }
            let mut x = [0u8; 32];
            let mut y = [0u8; 32];
            x.copy_from_slice(key_bytes.get(1..33)?);
            y.copy_from_slice(key_bytes.get(33..65)?);
            return Some(ParsedPublicKey::EcdsaP256 { x, y });
        }

        None
    }

    pub fn extract_spki_from_certificate(cert_der: &[u8]) -> Option<&[u8]> {
        if cert_der.len() > super::MAX_CERTIFICATE_DER_BYTES {
            return None;
        }
        let (tag, cert_body, _) = parse_der_element(cert_der)?;
        if tag != 0x30 {
            return None;
        }
        let (tbs_tag, tbs_body, _) = parse_der_element(cert_body)?;
        if tbs_tag != 0x30 {
            return None;
        }

        let mut cursor = 0;
        if cursor >= tbs_body.len() {
            return None;
        }
        if tbs_body[cursor] == 0xA0 {
            let (_, _, elem_len) = parse_der_element(&tbs_body[cursor..])?;
            cursor += elem_len;
        }
        for expected_tag in [0x02u8, 0x30, 0x30, 0x30, 0x30] {
            let (elem_tag, _, elem_len) = parse_der_element(tbs_body.get(cursor..)?)?;
            if elem_tag != expected_tag {
                return None;
            }
            cursor += elem_len;
        }
        let spki_slice = tbs_body.get(cursor..)?;
        let (spki_tag, _, spki_len) = parse_der_element(spki_slice)?;
        if spki_tag != 0x30 {
            return None;
        }
        Some(&spki_slice[..spki_len])
    }

    pub fn build_test_certificate_der(spki: &[u8]) -> Vec<u8> {
        let serial = [0x02, 0x01, 0x01];
        let sig_algo = [
            0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02,
        ];
        let name = [
            0x30, 0x0F, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x04, b'T', b'e',
            b's', b't',
        ];
        let validity = [
            0x30, 0x1E, 0x17, 0x0D, b'2', b'4', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0',
            b'0', b'0', b'Z', 0x17, 0x0D, b'3', b'4', b'0', b'1', b'0', b'1', b'0', b'0', b'0',
            b'0', b'0', b'0', b'Z',
        ];

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&serial);
        tbs_body.extend_from_slice(&sig_algo);
        tbs_body.extend_from_slice(&name);
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&name);
        tbs_body.extend_from_slice(spki);

        let mut tbs = Vec::new();
        tbs.push(0x30);
        append_der_len(&mut tbs, tbs_body.len());
        tbs.extend_from_slice(&tbs_body);

        let mut sig_val = Vec::new();
        sig_val.push(0x03);
        sig_val.push(65);
        sig_val.push(0x00);
        sig_val.resize(sig_val.len() + 64, 0xAA);

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&sig_algo);
        cert_body.extend_from_slice(&sig_val);

        let mut cert = Vec::new();
        cert.push(0x30);
        append_der_len(&mut cert, cert_body.len());
        cert.extend_from_slice(&cert_body);
        cert
    }

    fn append_der_len(buf: &mut Vec<u8>, len: usize) {
        if len < 0x80 {
            buf.push(len as u8);
        } else if len <= 0xFF {
            buf.push(0x81);
            buf.push(len as u8);
        } else if len <= 0xFFFF {
            buf.push(0x82);
            buf.push((len >> 8) as u8);
            buf.push(len as u8);
        } else {
            buf.push(0x84);
            buf.push((len >> 24) as u8);
            buf.push((len >> 16) as u8);
            buf.push((len >> 8) as u8);
            buf.push(len as u8);
        }
    }
}

/// Deterministic signed/unsigned APK fixtures for the admission tests below.
///
/// WHY these live here: they were declared by the Ring-0 `apk.rs` / `dex.rs`
/// compat submodules, which the ACR-05 audit removed as unreachable dead
/// code. The kernel's live signing verifier is exercised against
/// byte-identical fixtures moved here verbatim, so every pinned offset and
/// digest in the tests below is unchanged. `#[cfg(test)]`: nothing in this
/// module is compiled into the kernel image.
#[cfg(test)]
mod fixtures {
    use alloc::string::String;
    use alloc::vec::Vec;

    // PKZip magic signatures (were: the removed Ring-0 apk.rs constants).
    const ZIP_LOCAL_FILE_HEADER_SIG: u32 = 0x04034b50;
    const ZIP_CENTRAL_DIR_SIG: u32 = 0x02014b50;
    const ZIP_END_OF_CENTRAL_DIR_SIG: u32 = 0x06054b50;

    // Android Binary XML (AXML) chunk types (were: the removed Ring-0 apk.rs).
    const RES_XML_TYPE: u16 = 0x0003;
    const RES_STRING_POOL_TYPE: u16 = 0x0001;
    const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;

    // DEX fixture constants (were: the removed Ring-0 dex.rs).
    const DEX_MAGIC: &[u8; 8] = b"dex\n035\0";
    const DEX_HEADER_SIZE: usize = 0x70; // 112 bytes
    const ENDIAN_CONSTANT: u32 = 0x12345678;
    const OP_CONST_STRING: u8 = 0x1A;
    const OP_RETURN_VOID: u8 = 0x0E;

    /// Raw DEX file header (112 bytes). (Was: the removed Ring-0 dex.rs.)
    #[derive(Clone, Copy, Debug)]
    #[repr(C, packed)]
    struct DexHeader {
        magic: [u8; 8],
        checksum: u32,
        signature: [u8; 20],
        file_size: u32,
        header_size: u32,
        endian_tag: u32,
        link_size: u32,
        link_off: u32,
        map_off: u32,
        string_ids_size: u32,
        string_ids_off: u32,
        type_ids_size: u32,
        type_ids_off: u32,
        proto_ids_size: u32,
        proto_ids_off: u32,
        field_ids_size: u32,
        field_ids_off: u32,
        method_ids_size: u32,
        method_ids_off: u32,
        class_defs_size: u32,
        class_defs_off: u32,
        data_size: u32,
        data_off: u32,
    }

    /// Computes the standard Adler-32 checksum (modulo 65521).
    /// (Was: the removed Ring-0 dex.rs.)
    fn compute_adler32(data: &[u8]) -> u32 {
        let mut s1: u32 = 1;
        let mut s2: u32 = 0;
        for &b in data {
            s1 = (s1 + b as u32) % 65521;
            s2 = (s2 + s1) % 65521;
        }
        (s2 << 16) | s1
    }

    /// Creates a deterministic, valid test APK containing binary
    /// `AndroidManifest.xml` and bytecode markers for self-tests.
    /// (Was: the removed Ring-0 apk.rs, moved verbatim.)
    pub fn create_test_apk(package: &str, permissions: &[&str]) -> Vec<u8> {
        let mut apk = Vec::new();

        // 1. Build Binary Android XML (AXML) for AndroidManifest.xml
        let mut axml = Vec::new();
        let mut strings = Vec::new();
        strings.push(String::from("manifest"));
        strings.push(String::from("package"));
        strings.push(String::from(package));
        strings.push(String::from("uses-permission"));
        strings.push(String::from("name"));
        for p in permissions {
            strings.push(String::from(*p));
        }

        // AXML Header: Type = RES_XML_TYPE (0x0003), HdrSize = 8
        axml.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
        axml.extend_from_slice(&8u16.to_le_bytes());
        axml.extend_from_slice(&0u32.to_le_bytes()); // placeholder for total_size

        // String Pool Chunk: Type = RES_STRING_POOL_TYPE (0x0001), HdrSize = 28
        let str_pool_start = axml.len();
        axml.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
        axml.extend_from_slice(&28u16.to_le_bytes());
        axml.extend_from_slice(&0u32.to_le_bytes()); // placeholder for chunk_size
        axml.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        axml.extend_from_slice(&0u32.to_le_bytes()); // style count = 0
        axml.extend_from_slice(&(1u32 << 8).to_le_bytes()); // flags = UTF8 (bit 8)

        // Offsets start at 28 + strings.len() * 4
        let strings_data_offset = 28 + strings.len() * 4;
        axml.extend_from_slice(&(strings_data_offset as u32).to_le_bytes());
        axml.extend_from_slice(&0u32.to_le_bytes()); // styles start = 0

        // Offsets table
        let mut str_data = Vec::new();
        for s in &strings {
            let off = str_data.len() as u32;
            axml.extend_from_slice(&off.to_le_bytes());
            let s_bytes = s.as_bytes();
            str_data.push(s_bytes.len() as u8); // char len
            str_data.push(s_bytes.len() as u8); // byte len
            str_data.extend_from_slice(s_bytes);
            str_data.push(0); // null terminator
        }
        axml.extend_from_slice(&str_data);
        // Align string pool to 4 bytes
        while axml.len() % 4 != 0 {
            axml.push(0);
        }
        let str_pool_size = (axml.len() - str_pool_start) as u32;
        axml[str_pool_start + 4..str_pool_start + 8].copy_from_slice(&str_pool_size.to_le_bytes());

        // START_ELEMENT chunk: <manifest package="...">
        let _manifest_chunk_start = axml.len();
        axml.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
        axml.extend_from_slice(&16u16.to_le_bytes());
        axml.extend_from_slice(&56u32.to_le_bytes()); // chunk size: 36 header + 20 attr = 56
        axml.extend_from_slice(&1u32.to_le_bytes()); // line 1
        axml.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // comment
        axml.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // ns
        axml.extend_from_slice(&0u32.to_le_bytes()); // name_idx = 0 ("manifest")
        axml.extend_from_slice(&20u16.to_le_bytes()); // attr_start
        axml.extend_from_slice(&20u16.to_le_bytes()); // attr_size
        axml.extend_from_slice(&1u16.to_le_bytes()); // attr_count = 1
        axml.extend_from_slice(&0u16.to_le_bytes()); // id_idx
        axml.extend_from_slice(&0u16.to_le_bytes()); // class_idx
        axml.extend_from_slice(&0u16.to_le_bytes()); // style_idx
        // Attribute 0: package="com.example.app"
        axml.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // ns
        axml.extend_from_slice(&1u32.to_le_bytes()); // name_idx = 1 ("package")
        axml.extend_from_slice(&2u32.to_le_bytes()); // raw_value_idx = 2 (package name)
        axml.extend_from_slice(&0x030008u32.to_le_bytes()); // type = TYPE_STRING (0x03)
        axml.extend_from_slice(&2u32.to_le_bytes()); // data = 2

        // START_ELEMENT chunks for each permission: <uses-permission name="...">
        for (i, _) in permissions.iter().enumerate() {
            let p_str_idx = 5 + i as u32;
            axml.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
            axml.extend_from_slice(&16u16.to_le_bytes());
            axml.extend_from_slice(&56u32.to_le_bytes());
            axml.extend_from_slice(&(2 + i as u32).to_le_bytes()); // line
            axml.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            axml.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            axml.extend_from_slice(&3u32.to_le_bytes()); // name_idx = 3 ("uses-permission")
            axml.extend_from_slice(&20u16.to_le_bytes());
            axml.extend_from_slice(&20u16.to_le_bytes());
            axml.extend_from_slice(&1u16.to_le_bytes()); // attr_count = 1
            axml.extend_from_slice(&0u16.to_le_bytes());
            axml.extend_from_slice(&0u16.to_le_bytes());
            axml.extend_from_slice(&0u16.to_le_bytes());
            // Attribute: name="android.permission.X"
            axml.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            axml.extend_from_slice(&4u32.to_le_bytes()); // name_idx = 4 ("name")
            axml.extend_from_slice(&p_str_idx.to_le_bytes()); // raw_val = permission string
            axml.extend_from_slice(&0x030008u32.to_le_bytes()); // TYPE_STRING
            axml.extend_from_slice(&p_str_idx.to_le_bytes());
        }

        let total_axml_size = axml.len() as u32;
        axml[4..8].copy_from_slice(&total_axml_size.to_le_bytes());

        // 2. Synthesize real, binary classes.dex Dalvik Executable
        let test_dex = create_test_dex(
            "Lorg/whispersystems/signal/MainActivity;",
            "onCreate",
            "Hello from Signal on Inter OS!",
        );

        // This fixture deliberately has no signature material. Tests must not confuse
        // a filename or synthetic certificate-shaped bytes with cryptographic proof.
        let files: [(&str, &[u8]); 2] = [
            ("AndroidManifest.xml", &axml),
            ("classes.dex", &test_dex),
        ];

        let mut cd_entries = Vec::new();

        for (name, payload) in &files {
            let local_hdr_offset = apk.len() as u32;
            let name_bytes = name.as_bytes();
            let payload_len = payload.len() as u32;

            // Local file header (PK\x03\x04)
            apk.extend_from_slice(&ZIP_LOCAL_FILE_HEADER_SIG.to_le_bytes());
            apk.extend_from_slice(&20u16.to_le_bytes()); // version needed = 2.0
            apk.extend_from_slice(&0u16.to_le_bytes()); // flags
            apk.extend_from_slice(&0u16.to_le_bytes()); // compression = 0 (Stored)
            apk.extend_from_slice(&0u32.to_le_bytes()); // mod time
            apk.extend_from_slice(&0u32.to_le_bytes()); // crc32
            apk.extend_from_slice(&payload_len.to_le_bytes()); // comp size
            apk.extend_from_slice(&payload_len.to_le_bytes()); // uncomp size
            apk.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            apk.extend_from_slice(&0u16.to_le_bytes()); // extra len
            apk.extend_from_slice(name_bytes);
            apk.extend_from_slice(payload);

            // Save entry info for Central Directory
            cd_entries.push((name_bytes, payload_len, local_hdr_offset));
        }

        let cd_offset = apk.len() as u32;

        // Central Directory Headers (PK\x01\x02)
        for (name_bytes, payload_len, local_hdr_offset) in &cd_entries {
            apk.extend_from_slice(&ZIP_CENTRAL_DIR_SIG.to_le_bytes());
            apk.extend_from_slice(&20u16.to_le_bytes()); // version made by
            apk.extend_from_slice(&20u16.to_le_bytes()); // version needed
            apk.extend_from_slice(&0u16.to_le_bytes()); // flags
            apk.extend_from_slice(&0u16.to_le_bytes()); // comp = 0 (Stored)
            apk.extend_from_slice(&0u32.to_le_bytes()); // mod time
            apk.extend_from_slice(&0u32.to_le_bytes()); // crc32
            apk.extend_from_slice(&payload_len.to_le_bytes()); // comp size
            apk.extend_from_slice(&payload_len.to_le_bytes()); // uncomp size
            apk.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            apk.extend_from_slice(&0u16.to_le_bytes()); // extra len
            apk.extend_from_slice(&0u16.to_le_bytes()); // comment len
            apk.extend_from_slice(&0u16.to_le_bytes()); // disk start
            apk.extend_from_slice(&0u16.to_le_bytes()); // internal attr
            apk.extend_from_slice(&0u32.to_le_bytes()); // external attr
            apk.extend_from_slice(&local_hdr_offset.to_le_bytes());
            apk.extend_from_slice(name_bytes);
        }

        let cd_size = (apk.len() as u32) - cd_offset;

        // End of Central Directory Record (PK\x05\x06)
        apk.extend_from_slice(&ZIP_END_OF_CENTRAL_DIR_SIG.to_le_bytes());
        apk.extend_from_slice(&0u16.to_le_bytes()); // disk num = 0
        apk.extend_from_slice(&0u16.to_le_bytes()); // cd disk = 0
        apk.extend_from_slice(&(files.len() as u16).to_le_bytes()); // records on disk
        apk.extend_from_slice(&(files.len() as u16).to_le_bytes()); // total records
        apk.extend_from_slice(&cd_size.to_le_bytes());
        apk.extend_from_slice(&cd_offset.to_le_bytes());
        apk.extend_from_slice(&0u16.to_le_bytes()); // comment len = 0

        apk
    }

    /// Creates a deterministically signed test APK containing a valid APK
    /// Signing Block v2 and matching Merkle-tree content digest.
    /// (Was: the removed Ring-0 apk.rs, moved verbatim.)
    pub fn create_signed_test_apk(package: &str, permissions: &[&str]) -> Vec<u8> {
        let unsigned_apk = create_test_apk(package, permissions);
        let eocd_pos = unsigned_apk.len() - 22;
        let cd_offset = u32::from_le_bytes(unsigned_apk[eocd_pos + 16..eocd_pos + 20].try_into().unwrap()) as usize;
        let pre_block = &unsigned_apk[..cd_offset];
        let cd_bytes = &unsigned_apk[cd_offset..eocd_pos];
        let eocd_template = &unsigned_apk[eocd_pos..];

        let cert = b"INTEROS_ACR_DETERMINISTIC_TEST_SIGNER_CERTIFICATE_V2";
        let signing_block = super::create_test_v2_signing_block(pre_block, cd_bytes, eocd_template, cert);

        let mut signed_apk = Vec::new();
        signed_apk.extend_from_slice(pre_block);
        signed_apk.extend_from_slice(&signing_block);
        let new_cd_offset = signed_apk.len() as u32;
        signed_apk.extend_from_slice(cd_bytes);

        signed_apk.extend_from_slice(&eocd_template[..16]);
        signed_apk.extend_from_slice(&new_cd_offset.to_le_bytes());
        signed_apk.extend_from_slice(&eocd_template[20..]);

        signed_apk
    }

    /// Synthesizes a valid, fully formed Dalvik Executable (`classes.dex`)
    /// binary. (Was: the removed Ring-0 dex.rs, moved verbatim.)
    fn create_test_dex(class_name: &str, method_name: &str, log_message: &str) -> Vec<u8> {
        let mut dex = Vec::new();

        // Strings table
        let strings: [&str; 8] = [
            "V",
            "Ljava/lang/Object;",
            class_name,
            method_name,
            "(Landroid/os/Bundle;)V",
            "Landroid/util/Log;",
            "i",
            log_message,
        ];

        let string_ids_off = DEX_HEADER_SIZE;
        let string_ids_size = strings.len();

        let type_ids_off = string_ids_off + string_ids_size * 4;
        let type_ids_size = 3; // V, Object, class_name

        let proto_ids_off = type_ids_off + type_ids_size * 4;
        let proto_ids_size = 1;

        let method_ids_off = proto_ids_off + proto_ids_size * 12;
        let method_ids_size = 1; // class_name->method_name

        let class_defs_off = method_ids_off + method_ids_size * 8;
        let class_defs_size = 1;

        let data_off = class_defs_off + class_defs_size * 32;

        // Pad to data_off
        dex.resize(data_off, 0);

        // Build data section:
        // 1. Strings data
        let mut string_offsets = Vec::new();
        for s in &strings {
            let off = dex.len();
            string_offsets.push(off as u32);
            let s_bytes = s.as_bytes();
            dex.push(s_bytes.len() as u8); // uleb128 length
            dex.extend_from_slice(s_bytes);
            dex.push(0); // null terminator
        }

        // Align to 4 bytes
        while dex.len() % 4 != 0 {
            dex.push(0);
        }

        // 2. Code Item
        let code_off = dex.len() as u32;
        // registers_size = 2, ins_size = 1, outs_size = 2, tries_size = 0, debug_info_off = 0
        dex.extend_from_slice(&2u16.to_le_bytes()); // registers_size = 2
        dex.extend_from_slice(&1u16.to_le_bytes()); // ins_size = 1
        dex.extend_from_slice(&2u16.to_le_bytes()); // outs_size = 2
        dex.extend_from_slice(&0u16.to_le_bytes()); // tries_size = 0
        dex.extend_from_slice(&0u32.to_le_bytes()); // debug_info_off = 0
        dex.extend_from_slice(&4u32.to_le_bytes()); // insns_size = 4 (4 x 16-bit)
        // Instructions:
        // 0: const-string v0, string@7 (log_message) -> [0x1A, 0x00], [0x07, 0x00]
        dex.extend_from_slice(&[OP_CONST_STRING, 0x00, 0x07, 0x00]);
        // 1: return-void -> [0x0E, 0x00]
        dex.extend_from_slice(&[OP_RETURN_VOID, 0x00, 0x00, 0x00]);

        // Align to 4 bytes
        while dex.len() % 4 != 0 {
            dex.push(0);
        }

        // 3. Class Data Item
        let class_data_off = dex.len() as u32;
        dex.push(0); // static_fields_size = 0
        dex.push(0); // instance_fields_size = 0
        dex.push(1); // direct_methods_size = 1
        dex.push(0); // virtual_methods_size = 0
        // Encoded method: method_idx_diff = 0, access_flags = 1 (public), code_off
        dex.push(0); // method_idx_diff = 0
        dex.push(1); // access_flags = 1
        // Write code_off as uleb128
        let mut code_cur = code_off;
        while code_cur >= 0x80 {
            dex.push(((code_cur & 0x7F) | 0x80) as u8);
            code_cur >>= 7;
        }
        dex.push((code_cur & 0x7F) as u8);

        // Total file size
        let file_size = dex.len() as u32;
        let data_size = file_size - data_off as u32;

        // Fill in Header
        let hdr = DexHeader {
            magic: *DEX_MAGIC,
            checksum: 0,
            signature: [0u8; 20],
            file_size: file_size.to_le(),
            header_size: (DEX_HEADER_SIZE as u32).to_le(),
            endian_tag: ENDIAN_CONSTANT.to_le(),
            link_size: 0,
            link_off: 0,
            map_off: 0,
            string_ids_size: (string_ids_size as u32).to_le(),
            string_ids_off: (string_ids_off as u32).to_le(),
            type_ids_size: (type_ids_size as u32).to_le(),
            type_ids_off: (type_ids_off as u32).to_le(),
            proto_ids_size: (proto_ids_size as u32).to_le(),
            proto_ids_off: (proto_ids_off as u32).to_le(),
            field_ids_size: 0,
            field_ids_off: 0,
            method_ids_size: (method_ids_size as u32).to_le(),
            method_ids_off: (method_ids_off as u32).to_le(),
            class_defs_size: (class_defs_size as u32).to_le(),
            class_defs_off: (class_defs_off as u32).to_le(),
            data_size: data_size.to_le(),
            data_off: (data_off as u32).to_le(),
        };

        // Fill String IDs
        for (i, off) in string_offsets.iter().enumerate() {
            let pos = string_ids_off + i * 4;
            dex[pos..pos + 4].copy_from_slice(&off.to_le_bytes());
        }

        // Fill Type IDs: 0->0 ("V"), 1->1 ("Object"), 2->2 (class_name)
        let type_str_indices = [0u32, 1, 2];
        for (i, &s_idx) in type_str_indices.iter().enumerate() {
            let pos = type_ids_off + i * 4;
            dex[pos..pos + 4].copy_from_slice(&s_idx.to_le_bytes());
        }

        // Fill Proto IDs: shorty=0 ("V"), return_type=0 ("V"), parameters_off=0
        let pos = proto_ids_off;
        dex[pos..pos + 4].copy_from_slice(&0u32.to_le_bytes());
        dex[pos + 4..pos + 8].copy_from_slice(&0u32.to_le_bytes());
        dex[pos + 8..pos + 12].copy_from_slice(&0u32.to_le_bytes());

        // Fill Method IDs: class_idx=2, proto_idx=0, name_idx=3 (method_name)
        let pos = method_ids_off;
        dex[pos..pos + 2].copy_from_slice(&2u16.to_le_bytes());
        dex[pos + 2..pos + 4].copy_from_slice(&0u16.to_le_bytes());
        dex[pos + 4..pos + 8].copy_from_slice(&3u32.to_le_bytes());

        // Fill Class Defs: class_idx=2, access_flags=1, superclass=1, class_data_off
        let pos = class_defs_off;
        dex[pos..pos + 4].copy_from_slice(&2u32.to_le_bytes());
        dex[pos + 4..pos + 8].copy_from_slice(&1u32.to_le_bytes());
        dex[pos + 8..pos + 12].copy_from_slice(&1u32.to_le_bytes());
        dex[pos + 24..pos + 28].copy_from_slice(&class_data_off.to_le_bytes());

        // Write header bytes into dex[0..112]
        let hdr_bytes = unsafe {
            core::slice::from_raw_parts(
                &hdr as *const DexHeader as *const u8,
                DEX_HEADER_SIZE,
            )
        };
        dex[..DEX_HEADER_SIZE].copy_from_slice(hdr_bytes);

        // Compute and store Adler-32 Checksum
        let checksum = compute_adler32(&dex[12..]);
        dex[8..12].copy_from_slice(&checksum.to_le_bytes());

        dex
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::fixtures::{create_signed_test_apk, create_test_apk};

    #[test]
    fn test_apk_signing_block_bounds_and_pairs() {
        let signed_apk = create_signed_test_apk("org.whispersystems.signal", &["android.permission.INTERNET"]);
        let bounds = find_apk_signing_block(&signed_apk).expect("find signing block");
        assert!(bounds.start_offset > 0);
        assert!(bounds.size > 32);
        assert_eq!(bounds.central_dir_offset, bounds.start_offset + bounds.size);

        let pairs = parse_signing_block_pairs(&signed_apk, &bounds).expect("parse pairs");
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].id, APK_SIGNATURE_SCHEME_V2_BLOCK_ID);

        let details = verify_apk_signing_block(&signed_apk).expect("verify signing block");
        assert_eq!(details.scheme, ApkSignatureScheme::V2);
        assert_eq!(details.signers_count, 1);
        assert_eq!(details.algorithm_id, SIG_ALGO_ECDSA_WITH_SHA256);
    }

    #[test]
    fn test_apk_signing_block_tamper_detection() {
        let mut signed_apk = create_signed_test_apk("org.whispersystems.signal", &["android.permission.INTERNET"]);
        signed_apk[10] ^= 0xFF;
        let err = verify_apk_signing_block(&signed_apk).unwrap_err();
        assert_eq!(err, ApkError::InvalidSignature);
    }

    #[test]
    fn test_apk_signing_block_constants() {
        assert_eq!(APK_SIG_BLOCK_MAGIC, b"APK Sig Block 42");
        assert_eq!(APK_SIGNATURE_SCHEME_V2_BLOCK_ID, 0x7109871a);
        assert_eq!(APK_SIGNATURE_SCHEME_V3_BLOCK_ID, 0xf05368c0);
        assert_eq!(APK_SIGNATURE_SCHEME_V4_BLOCK_ID, 0x42726577);
    }

    /// The publisher identity the kernel binds a registration to is read out of
    /// the artifact, and it is the digest of the certificate the artifact's own
    /// signing block carries.
    ///
    /// WHY this is pinned against the certificate digest rather than against a
    /// literal: the registration path compares the identity it derived from the
    /// artifact with the identity the coordinator derived from the same
    /// artifact, so the definition has to be the digest of the DER
    /// certificate. A literal would only pin one fixture.
    ///
    /// Pinning assertions: the derived identity is the certificate digest, an
    /// artifact with no signing block yields no identity, and a tampered
    /// artifact yields no identity either.
    #[test]
    fn the_signer_identity_is_the_digest_of_the_cert_the_artifact_carries() {
        let signed_apk = create_signed_test_apk("org.whispersystems.signal", &["android.permission.INTERNET"]);

        let (pub_x, pub_y) = pk_verify::public_key_from_private_p256(&TEST_ECDSA_PRIVKEY);
        let mut spki = Vec::new();
        let ec_spki_header = [
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
        ];
        spki.extend_from_slice(&ec_spki_header);
        spki.extend_from_slice(&pub_x);
        spki.extend_from_slice(&pub_y);
        let cert_der = pk_verify::build_test_certificate_der(&spki);

        let expected = Sha256::digest(&cert_der);
        let mut expected_fp = [0u8; 32];
        expected_fp.copy_from_slice(&expected);
        assert_eq!(
            apk_signer_identity(&signed_apk).expect("a signed artifact names a signer"),
            expected_fp,
            "the identity must be the digest of the certificate the signing block carries"
        );

        let unsigned_apk = create_test_apk(
            "org.whispersystems.signal",
            &["android.permission.INTERNET"],
        );
        assert!(
            apk_signer_identity(&unsigned_apk).is_err(),
            "an artifact with no signing block must name no signer"
        );

        let mut tampered = signed_apk.clone();
        tampered[10] ^= 0xFF;
        assert!(
            apk_signer_identity(&tampered).is_err(),
            "a tampered artifact must name no signer"
        );
    }

    /// The kernel's digest-only verifier and the userspace cryptographic
    /// verifier must name the same certificate for the same artifact.
    ///
    /// WHY this compares two implementations instead of one: the registration
    /// path compares the identity the kernel derived from the artifact with
    /// the identity the coordinator derived from the same artifact, so the two
    /// implementations have to agree about which certificate an artifact
    /// carries. A kernel-only test cannot show that.
    ///
    /// WHY the artifact and the expected identity arrive through the
    /// environment: the contract suite drives this case with a real artifact
    /// and the identity the userspace verifier derived from it. When the
    /// environment names no artifact, the case does not run and says so
    /// instead of passing silently.
    #[test]
    fn the_kernel_verifier_names_the_same_certificate_as_the_userspace_verifier() {
        let Ok(path) = std::env::var("INTEROS_CROSS_CHECK_APK") else {
            std::println!("cross-check not run: INTEROS_CROSS_CHECK_APK names no artifact");
            return;
        };
        let bytes = std::fs::read(&path).expect("the cross-check artifact must be readable");
        let derived = apk_signer_identity(&bytes)
            .expect("the cross-check artifact must carry a signing block");
        let mut hex = [0u8; 64];
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for (i, byte) in derived.iter().enumerate() {
            hex[i * 2] = HEX[(byte >> 4) as usize];
            hex[i * 2 + 1] = HEX[(byte & 0x0f) as usize];
        }
        let hex = std::str::from_utf8(&hex).expect("hex is ascii");
        std::println!("INTEROS_CROSS_CHECK_SIGNER={}", hex);
        if let Ok(expected) = std::env::var("INTEROS_CROSS_CHECK_APK_SIGNER") {
            assert_eq!(
                hex, expected,
                "the kernel verifier and the userspace verifier must name the same certificate"
            );
        }
    }

    fn build_apk_with_raw_pairs(pairs: &[(u32, &[u8])]) -> Vec<u8> {
        let pre_block = b"PK\x03\x04dummy_local_entry_data";
        let central_dir = b"PK\x01\x02dummy_cd";
        let mut eocd = Vec::new();
        eocd.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        eocd.extend_from_slice(&[0u8; 12]);
        eocd.extend_from_slice(&0u32.to_le_bytes()); // cd_offset placeholder
        eocd.extend_from_slice(&0u16.to_le_bytes());

        let mut pairs_data = Vec::new();
        for (id, value) in pairs {
            let pair_len = (4 + value.len()) as u64;
            pairs_data.extend_from_slice(&pair_len.to_le_bytes());
            pairs_data.extend_from_slice(&id.to_le_bytes());
            pairs_data.extend_from_slice(value);
        }
        let block_size = pairs_data.len() + 24;
        let total_block_len = block_size + 8;
        let cd_offset = (pre_block.len() + total_block_len) as u32;
        eocd[16..20].copy_from_slice(&cd_offset.to_le_bytes());

        let mut apk = Vec::new();
        apk.extend_from_slice(pre_block);
        apk.extend_from_slice(&(block_size as u64).to_le_bytes());
        apk.extend_from_slice(&pairs_data);
        apk.extend_from_slice(&(block_size as u64).to_le_bytes());
        apk.extend_from_slice(APK_SIG_BLOCK_MAGIC);
        apk.extend_from_slice(central_dir);
        apk.extend_from_slice(&eocd);
        apk
    }

    // Deterministic test-only RSA material. Fixtures perform the private
    // operation with the kernel BigUint, so they need no host crypto library.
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

    fn test_sha256(parts: &[&[u8]]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize().into()
    }

    fn test_mgf1_sha256(seed: &[u8], output_len: usize) -> Vec<u8> {
        let mut output = Vec::with_capacity(output_len);
        let mut counter = 0u32;
        while output.len() < output_len {
            output.extend_from_slice(&test_sha256(&[seed, &counter.to_be_bytes()]));
            counter += 1;
        }
        output.truncate(output_len);
        output
    }

    #[derive(Debug, Clone, Copy)]
    enum TestPssMutation {
        None,
        BadTrailer,
        NonZeroPadding,
        WrongSeparator,
        WrongSaltLength,
        ChangedSalt,
        UnusedHighBit,
    }

    fn test_pss_encoded_message(
        digest: &[u8; 32],
        mutation: TestPssMutation,
        mod_bits: usize,
    ) -> Vec<u8> {
        let salt_len = if matches!(mutation, TestPssMutation::WrongSaltLength) {
            31
        } else {
            32
        };
        let mut salt = alloc::vec![0x5au8; salt_len];
        let h = test_sha256(&[&[0u8; 8], digest, &salt]);
        if matches!(mutation, TestPssMutation::ChangedSalt) {
            salt[0] ^= 0x01;
        }

        let em_bits = mod_bits - 1;
        let em_len = (em_bits + 7) / 8;
        let modulus_len = (mod_bits + 7) / 8;
        assert!(modulus_len >= em_len);
        let db_len = em_len - 33;
        let separator = db_len - salt_len - 1;
        let mut db = alloc::vec![0u8; db_len];
        db[separator] = 0x01;
        db[separator + 1..].copy_from_slice(&salt);
        match mutation {
            TestPssMutation::NonZeroPadding => db[0] = 0x01,
            TestPssMutation::WrongSeparator => db[separator] = 0x02,
            _ => {}
        }

        let mask = test_mgf1_sha256(&h, db_len);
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

        let mut encoded = alloc::vec![0u8; modulus_len - em_len];
        encoded.extend_from_slice(&db);
        encoded.extend_from_slice(&h);
        encoded.push(if matches!(mutation, TestPssMutation::BadTrailer) {
            0xbd
        } else {
            0xbc
        });
        encoded
    }

    fn test_rsa_pss_signature_with_mutation(
        digest: &[u8; 32],
        mutation: TestPssMutation,
    ) -> Vec<u8> {
        let (n, _, _) = test_rsa_key();
        let mod_bits = pk_verify::rsa_modulus_bit_len_for_test(&n);
        let encoded = test_pss_encoded_message(digest, mutation, mod_bits);
        pk_verify::rsa_private_operation_for_test(&n, &test_rsa_key().2, &encoded)
            .unwrap_or_else(|| panic!("test RSA private operation failed for {mutation:?}"))
    }

    fn test_rsa_pss_signature(digest: &[u8; 32]) -> Vec<u8> {
        test_rsa_pss_signature_with_mutation(digest, TestPssMutation::None)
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
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
            0x05, 0x00,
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
    struct TestPayloadOptions {
        dummy_signature: Option<(u32, TestDummySignature)>,
        digest_len_override: Option<(u32, usize)>,
    }

    fn test_algorithm_digest_len(algorithm: u32) -> usize {
        match algorithm {
            SIG_ALGO_RSA_PSS_WITH_SHA512
            | SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA512
            | SIG_ALGO_ECDSA_WITH_SHA512 => 64,
            _ => 32,
        }
    }

    fn build_rsa_payload_with_options(
        algorithms: &[u32],
        expected_digest: &[u8; 32],
        options: TestPayloadOptions,
    ) -> (Vec<u8>, Vec<(u32, Vec<u8>)>) {
        let spki = test_rsa_spki();
        let certificate = pk_verify::build_test_certificate_der(&spki);
        let mut digests = Vec::new();
        for &algorithm in algorithms {
            let digest_len = options
                .digest_len_override
                .filter(|(override_algorithm, _)| *override_algorithm == algorithm)
                .map(|(_, digest_len)| digest_len)
                .unwrap_or_else(|| test_algorithm_digest_len(algorithm));
            digests.extend_from_slice(&((8 + digest_len) as u32).to_le_bytes());
            digests.extend_from_slice(&algorithm.to_le_bytes());
            digests.extend_from_slice(&(digest_len as u32).to_le_bytes());
            if digest_len == 32 {
                digests.extend_from_slice(expected_digest);
            } else {
                digests.extend_from_slice(&alloc::vec![0x24u8; digest_len]);
            }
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

        let signed_data_digest: [u8; 32] = Sha256::digest(&signed_data).into();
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
                _ if algorithm == SIG_ALGO_RSA_PSS_WITH_SHA256 => {
                    test_rsa_pss_signature(&signed_data_digest)
                }
                _ => alloc::vec![0x51; 32],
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
        let mut signers = Vec::new();
        signers.extend_from_slice(&(signer.len() as u32).to_le_bytes());
        signers.extend_from_slice(&signer);
        let mut payload = Vec::new();
        payload.extend_from_slice(&(signers.len() as u32).to_le_bytes());
        payload.extend_from_slice(&signers);
        (payload, signatures)
    }

    fn build_rsa_signed_apk(algorithms: &[u32]) -> (Vec<u8>, Vec<(u32, Vec<u8>)>) {
        build_rsa_signed_apk_with_options(algorithms, TestPayloadOptions::default())
    }

    fn build_rsa_signed_apk_with_options(
        algorithms: &[u32],
        options: TestPayloadOptions,
    ) -> (Vec<u8>, Vec<(u32, Vec<u8>)>) {
        let (sizing_payload, _) =
            build_rsa_payload_with_options(algorithms, &[0u8; 32], options);
        let sizing_apk = build_apk_with_raw_pairs(&[(
            APK_SIGNATURE_SCHEME_V2_BLOCK_ID,
            &sizing_payload,
        )]);
        let bounds = find_apk_signing_block(&sizing_apk).expect("sizing signing block");
        let actual_digest = compute_apk_content_digest(&sizing_apk, &bounds)
            .expect("sizing APK content digest");
        let (payload, signatures) =
            build_rsa_payload_with_options(algorithms, &actual_digest, options);
        assert_eq!(payload.len(), sizing_payload.len());
        (
            build_apk_with_raw_pairs(&[(APK_SIGNATURE_SCHEME_V2_BLOCK_ID, &payload)]),
            signatures,
        )
    }

    fn build_single_signer_record(digest: &[u8; 32], cert: &[u8]) -> Vec<u8> {
        let mut digests = Vec::new();
        digests.extend_from_slice(&40u32.to_le_bytes());
        digests.extend_from_slice(&SIG_ALGO_ECDSA_WITH_SHA256.to_le_bytes());
        digests.extend_from_slice(&32u32.to_le_bytes());
        digests.extend_from_slice(digest);

        let mut certs = Vec::new();
        certs.extend_from_slice(&(cert.len() as u32).to_le_bytes());
        certs.extend_from_slice(cert);

        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(&(digests.len() as u32).to_le_bytes());
        signed_data.extend_from_slice(&digests);
        signed_data.extend_from_slice(&(certs.len() as u32).to_le_bytes());
        signed_data.extend_from_slice(&certs);
        signed_data.extend_from_slice(&0u32.to_le_bytes());

        let mut signer = Vec::new();
        signer.extend_from_slice(&(signed_data.len() as u32).to_le_bytes());
        signer.extend_from_slice(&signed_data);
        signer.extend_from_slice(&0u32.to_le_bytes()); // signatures
        signer.extend_from_slice(&0u32.to_le_bytes()); // pubkey
        signer
    }

    #[test]
    fn test_verity_padding_and_duplicate_scheme_blocks_rejected() {
        // 1. Padding-only signing block must fail closed (never treated as Scheme v4)
        let padding_only = build_apk_with_raw_pairs(&[(VERITY_PADDING_BLOCK_ID, &[0u8; 32])]);
        assert_eq!(verify_apk_signing_block(&padding_only).unwrap_err(), ApkError::InvalidSignature);

        // 2. Duplicate v2 scheme blocks must be rejected even if valid payloads
        let signed = create_signed_test_apk("org.example.dup", &["android.permission.INTERNET"]);
        let bounds = find_apk_signing_block(&signed).unwrap();
        let pairs = parse_signing_block_pairs(&signed, &bounds).unwrap();
        let v2_payload = pairs[0].value;
        let dup_v2 = build_apk_with_raw_pairs(&[
            (APK_SIGNATURE_SCHEME_V2_BLOCK_ID, v2_payload),
            (APK_SIGNATURE_SCHEME_V2_BLOCK_ID, v2_payload),
        ]);
        assert_eq!(verify_apk_signing_block(&dup_v2).unwrap_err(), ApkError::InvalidSignature);

        let dup_v3 = build_apk_with_raw_pairs(&[
            (APK_SIGNATURE_SCHEME_V3_BLOCK_ID, v2_payload),
            (APK_SIGNATURE_SCHEME_V3_BLOCK_ID, v2_payload),
        ]);
        assert_eq!(verify_apk_signing_block(&dup_v3).unwrap_err(), ApkError::InvalidSignature);
    }

    #[test]
    fn test_parse_signing_block_pairs_rejects_overflowing_pair_len() {
        let mut apk = build_apk_with_raw_pairs(&[(APK_SIGNATURE_SCHEME_V2_BLOCK_ID, &[0u8; 8])]);
        let bounds = find_apk_signing_block(&apk).unwrap();
        // Overwrite pair_len (at start_offset + 8) with u64::MAX
        let pair_len_off = bounds.start_offset + 8;
        apk[pair_len_off..pair_len_off + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            parse_signing_block_pairs(&apk, &bounds).unwrap_err(),
            ApkError::MalformedSigningBlock
        );
    }

    #[test]
    fn test_parse_v2_or_v3_payload_validates_all_signers_and_trailing_bytes() {
        let d1 = [0x11u8; 32];
        let d2 = [0x22u8; 32];
        let s1 = build_single_signer_record(&d1, b"CERT_PRIMARY");
        let s2_bad = build_single_signer_record(&d2, b"CERT_SECONDARY");
        let s2_ok = build_single_signer_record(&d1, b"CERT_SECONDARY");

        // Mismatched second signer digest must fail
        let mut signers_bad = Vec::new();
        signers_bad.extend_from_slice(&(s1.len() as u32).to_le_bytes());
        signers_bad.extend_from_slice(&s1);
        signers_bad.extend_from_slice(&(s2_bad.len() as u32).to_le_bytes());
        signers_bad.extend_from_slice(&s2_bad);
        let mut payload_bad = Vec::new();
        payload_bad.extend_from_slice(&(signers_bad.len() as u32).to_le_bytes());
        payload_bad.extend_from_slice(&signers_bad);
        assert_eq!(
            parse_v2_or_v3_payload(&payload_bad, ApkSignatureScheme::V2).unwrap_err(),
            ApkError::InvalidSignature
        );

        // Matching second signer digest succeeds and returns primary signer details
        let mut signers_ok = Vec::new();
        signers_ok.extend_from_slice(&(s1.len() as u32).to_le_bytes());
        signers_ok.extend_from_slice(&s1);
        signers_ok.extend_from_slice(&(s2_ok.len() as u32).to_le_bytes());
        signers_ok.extend_from_slice(&s2_ok);
        let mut payload_ok = Vec::new();
        payload_ok.extend_from_slice(&(signers_ok.len() as u32).to_le_bytes());
        payload_ok.extend_from_slice(&signers_ok);
        let (_, digest, fp, count) =
            parse_v2_or_v3_payload(&payload_ok, ApkSignatureScheme::V2).expect("valid multi-signer");
        assert_eq!(count, 2);
        assert_eq!(digest, d1);
        let expected_fp: [u8; 32] = Sha256::digest(b"CERT_PRIMARY").into();
        assert_eq!(fp, expected_fp);

        // Trailing bytes after signers sequence must be rejected
        payload_ok.extend_from_slice(&[0xAA, 0xBB]);
        assert_eq!(
            parse_v2_or_v3_payload(&payload_ok, ApkSignatureScheme::V2).unwrap_err(),
            ApkError::MalformedSigningBlock
        );
    }

    #[test]
    fn apk_with_valid_signature_admitted() {
        let signed_apk = create_signed_test_apk("org.whispersystems.signal", &["android.permission.INTERNET"]);
        let details = verify_apk_admission(&signed_apk).expect("validly signed APK must be admitted");
        assert_eq!(details.scheme, ApkSignatureScheme::V2);
        assert_eq!(details.signers_count, 1);
        assert_eq!(details.algorithm_id, SIG_ALGO_ECDSA_WITH_SHA256);

        let signer = apk_signer_identity_checked(&signed_apk)
            .expect("validly signed APK must yield verified signer identity");
        assert_eq!(signer, details.primary_cert_fingerprint);
    }

    #[test]
    fn apk_with_invalid_signature_refused_with_authenticity_reason() {
        let mut signed_apk = create_signed_test_apk("org.whispersystems.signal", &["android.permission.INTERNET"]);
        let bounds = find_apk_signing_block(&signed_apk).expect("signing block bounds");
        // Corrupt the ECDSA signature bytes inside the signing block without touching
        // the ZIP content or SignedData digest. The signature sits before the trailing
        // SPKI (91 bytes + 4-byte len) and block footer (24 bytes).
        let sig_byte_offset = bounds.start_offset + bounds.size - 24 - 95 - 10;
        signed_apk[sig_byte_offset] ^= 0xFF;

        let err = verify_apk_admission(&signed_apk).unwrap_err();
        assert_eq!(err, ApkAdmissionError::SignatureVerificationFailed);
        assert_eq!(
            apk_signer_identity_checked(&signed_apk).unwrap_err(),
            ApkAdmissionError::SignatureVerificationFailed
        );
    }

    #[test]
    fn apk_with_mismatched_content_digest_refused_with_integrity_reason() {
        let mut signed_apk = create_signed_test_apk("org.whispersystems.signal", &["android.permission.INTERNET"]);
        // Tamper a ZIP entry byte outside the signing block: SignedData and its
        // cryptographic signature remain valid, so authenticity passes and content
        // integrity fails with ContentDigestMismatch.
        signed_apk[10] ^= 0xFF;

        let err = verify_apk_admission(&signed_apk).unwrap_err();
        assert_eq!(err, ApkAdmissionError::ContentDigestMismatch);
        assert_eq!(
            apk_signer_identity_checked(&signed_apk).unwrap_err(),
            ApkAdmissionError::ContentDigestMismatch
        );
    }

    #[test]
    fn authenticity_and_integrity_refusal_reasons_are_distinguishable() {
        let mut bad_sig_apk = create_signed_test_apk("org.whispersystems.signal", &["android.permission.INTERNET"]);
        let bounds = find_apk_signing_block(&bad_sig_apk).expect("signing block bounds");
        let sig_byte_offset = bounds.start_offset + bounds.size - 24 - 95 - 10;
        bad_sig_apk[sig_byte_offset] ^= 0x01;

        let mut bad_digest_apk = create_signed_test_apk("org.whispersystems.signal", &["android.permission.INTERNET"]);
        bad_digest_apk[10] ^= 0x01;

        let auth_err = verify_apk_admission(&bad_sig_apk).unwrap_err();
        let integrity_err = verify_apk_admission(&bad_digest_apk).unwrap_err();

        assert_eq!(auth_err, ApkAdmissionError::SignatureVerificationFailed);
        assert_eq!(integrity_err, ApkAdmissionError::ContentDigestMismatch);
        assert_ne!(
            auth_err, integrity_err,
            "signature authenticity refusal and content-digest integrity refusal must be distinct"
        );
    }

    #[test]
    fn apk_with_rsa_pss_sha256_signature_admitted_and_tampering_refused() {
        let (apk, signatures) = build_rsa_signed_apk(&[SIG_ALGO_RSA_PSS_WITH_SHA256]);
        let details = verify_apk_admission(&apk).expect("valid RSA-PSS-SHA256 APK must verify");
        assert_eq!(details.scheme, ApkSignatureScheme::V2);
        assert_eq!(details.signers_count, 1);
        assert_eq!(details.algorithm_id, SIG_ALGO_RSA_PSS_WITH_SHA256);

        let signature = &signatures[0].1;
        let signature_offset = apk
            .windows(signature.len())
            .position(|window| window == signature)
            .expect("PSS signature must occur in the fixture");
        let mut tampered = apk;
        tampered[signature_offset] ^= 0x01;
        assert_eq!(
            verify_apk_admission(&tampered).unwrap_err(),
            ApkAdmissionError::SignatureVerificationFailed,
            "a wrong signature for an implemented algorithm is an authenticity failure"
        );
    }

    #[test]
    fn rsa_pss_sha256_rejects_each_noncanonical_signature_case() {
        let digest = test_sha256(&[b"kernel RSA-PSS negative cases"]);
        let (n, e, _) = test_rsa_key();
        let valid = test_rsa_pss_signature(&digest);
        assert!(pk_verify::verify_rsa_pss_sha256(
            &n, &e, &valid, &digest
        ));

        for (case, mutation) in [
            ("bad trailer byte", TestPssMutation::BadTrailer),
            ("non-zero padding", TestPssMutation::NonZeroPadding),
            ("wrong separator", TestPssMutation::WrongSeparator),
            ("31-byte salt", TestPssMutation::WrongSaltLength),
            ("changed salt", TestPssMutation::ChangedSalt),
            ("unused high bit set", TestPssMutation::UnusedHighBit),
        ] {
            let signature = test_rsa_pss_signature_with_mutation(&digest, mutation);
            assert!(
                !pk_verify::verify_rsa_pss_sha256(&n, &e, &signature, &digest),
                "PSS mutation must fail: {case}"
            );
        }

        let mut flipped_digest = digest;
        flipped_digest[0] ^= 0x01;
        assert!(
            !pk_verify::verify_rsa_pss_sha256(&n, &e, &valid, &flipped_digest),
            "flipped signed-data digest must fail"
        );
        assert!(
            !pk_verify::verify_rsa_pss_sha256(&n, &e, &valid[..valid.len() - 1], &digest),
            "short signature must fail"
        );
        let mut long_signature = valid.clone();
        long_signature.push(0);
        assert!(
            !pk_verify::verify_rsa_pss_sha256(&n, &e, &long_signature, &digest),
            "long signature must fail"
        );
        assert!(
            !pk_verify::verify_rsa_pss_sha256(&n, &e, &n, &digest),
            "signature representative equal to n must fail"
        );
    }

    #[test]
    fn rsa_pss_encoded_message_width_follows_em_bits_boundary() {
        let digest = test_sha256(&[b"PSS emBits boundary"]);
        for (mod_bits, modulus_len, em_len, unused_bits) in [
            (2048usize, 256usize, 256usize, 1usize),
            (2047, 256, 256, 2),
            (2049, 257, 256, 0),
        ] {
            let encoded = test_pss_encoded_message(&digest, TestPssMutation::None, mod_bits);
            assert_eq!(encoded.len(), modulus_len);
            assert_eq!((mod_bits - 1 + 7) / 8, em_len);
            assert!(encoded[..modulus_len - em_len]
                .iter()
                .all(|&byte| byte == 0));
            assert!(pk_verify::verify_rsa_pss_encoded_message(
                &encoded, mod_bits, &digest
            ));

            if unused_bits > 0 {
                let mut high_bit_set = encoded.clone();
                high_bit_set[modulus_len - em_len] |= 0x80;
                assert!(
                    !pk_verify::verify_rsa_pss_encoded_message(
                        &high_bit_set,
                        mod_bits,
                        &digest
                    ),
                    "unused high bits must be zero for modBits = {mod_bits}"
                );
            } else {
                let mut non_zero_prefix = encoded;
                non_zero_prefix[0] = 0x01;
                assert!(!pk_verify::verify_rsa_pss_encoded_message(
                    &non_zero_prefix,
                    mod_bits,
                    &digest
                ));
            }
        }
    }

    #[test]
    fn rsa_spki_enforces_operand_limits_and_public_exponent() {
        let n_4096 = test_hex_bytes(TEST_RSA_4096_N_HEX);
        assert_eq!(n_4096.len(), 512);
        assert!(pk_verify::parse_spki(&test_rsa_spki_with_parameters(
            &n_4096,
            &[0x01, 0x00, 0x01]
        ))
        .is_some());

        for modulus_len in [513, 8192] {
            let oversized_modulus = alloc::vec![0x80; modulus_len];
            assert!(
                pk_verify::parse_spki(&test_rsa_spki_with_parameters(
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
                pk_verify::parse_spki(&test_rsa_spki_with_parameters(
                    &n_4096,
                    &invalid_exponent
                ))
                .is_none(),
                "invalid RSA public exponent must be refused"
            );
        }
    }

    #[test]
    fn rsa_verifiers_reject_oversized_operands_before_mod_pow() {
        let n = alloc::vec![0x80; 513];
        let e = [0x03];
        let signature = alloc::vec![0x01; 513];
        let digest = [0x42; 32];
        let start = std::time::Instant::now();

        pk_verify::reset_rsa_mod_pow_calls_for_test();
        assert!(!pk_verify::verify_rsa_pkcs1_v1_5(
            &n, &e, &signature, &digest
        ));
        let pkcs_calls = pk_verify::rsa_mod_pow_calls_for_test();
        pk_verify::reset_rsa_mod_pow_calls_for_test();
        assert!(!pk_verify::verify_rsa_pss_sha256(
            &n, &e, &signature, &digest
        ));
        let pss_calls = pk_verify::rsa_mod_pow_calls_for_test();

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
        assert!(pk_verify::verify_rsa_pkcs1_v1_5(
            &n, &e, &pkcs, &digest
        ));
        assert!(pk_verify::verify_rsa_pss_sha256(
            &n, &e, &pss, &digest
        ));
    }

    #[test]
    fn unsupported_algorithms_are_not_reported_as_signature_tampering() {
        for algorithm in [
            SIG_ALGO_RSA_PSS_WITH_SHA512,
            SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA512,
            SIG_ALGO_ECDSA_WITH_SHA512,
            SIG_ALGO_DSA_WITH_SHA256,
            SIG_ALGO_ED25519,
            0xdeadbeef,
        ] {
            let (apk, _) = build_rsa_signed_apk(&[algorithm]);
            assert_eq!(
                verify_apk_admission(&apk).unwrap_err(),
                ApkAdmissionError::UnsupportedSignatureAlgorithm,
                "unimplemented algorithm {algorithm:#x} must not look like tampering"
            );
        }
    }

    #[test]
    fn unsupported_signature_does_not_abort_valid_supported_signature_search() {
        // The unsupported SHA-512 entry deliberately precedes the valid PSS
        // entry and carries its real 64-byte declared content-digest width.
        let (apk, _) = build_rsa_signed_apk(&[
            SIG_ALGO_RSA_PSS_WITH_SHA512,
            SIG_ALGO_RSA_PSS_WITH_SHA256,
        ]);
        let details = verify_apk_admission(&apk)
            .expect("an unsupported signature must not hide a valid supported signature");
        assert_eq!(details.algorithm_id, SIG_ALGO_RSA_PSS_WITH_SHA256);
    }

    #[test]
    fn dummy_implemented_signature_does_not_abort_valid_signature_search() {
        for dummy in [TestDummySignature::Empty, TestDummySignature::AllDummy] {
            let (apk, _) = build_rsa_signed_apk_with_options(
                &[
                    SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256,
                    SIG_ALGO_RSA_PSS_WITH_SHA256,
                ],
                TestPayloadOptions {
                    dummy_signature: Some((SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256, dummy)),
                    ..TestPayloadOptions::default()
                },
            );
            let details = verify_apk_admission(&apk)
                .expect("a dummy candidate must not hide the following valid PSS signature");
            assert_eq!(details.algorithm_id, SIG_ALGO_RSA_PSS_WITH_SHA256);
        }
    }

    #[test]
    fn only_dummy_implemented_signature_is_signature_verification_failure() {
        for dummy in [TestDummySignature::Empty, TestDummySignature::AllDummy] {
            let (apk, _) = build_rsa_signed_apk_with_options(
                &[SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256],
                TestPayloadOptions {
                    dummy_signature: Some((SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256, dummy)),
                    ..TestPayloadOptions::default()
                },
            );
            assert_eq!(
                verify_apk_admission(&apk).unwrap_err(),
                ApkAdmissionError::SignatureVerificationFailed,
                "a signer with no verifying candidate must still fail closed for {dummy:?}"
            );
        }
    }

    #[test]
    fn unknown_algorithm_with_64_byte_digest_is_unsupported() {
        const UNKNOWN_ALGORITHM: u32 = 0xdeadbeef;
        let (apk, _) = build_rsa_signed_apk_with_options(
            &[UNKNOWN_ALGORITHM],
            TestPayloadOptions {
                digest_len_override: Some((UNKNOWN_ALGORITHM, 64)),
                ..TestPayloadOptions::default()
            },
        );
        assert_eq!(
            verify_apk_admission(&apk).unwrap_err(),
            ApkAdmissionError::UnsupportedSignatureAlgorithm,
            "an unknown algorithm's 64-byte digest must not be called malformed"
        );

        let (invalid_width_apk, _) = build_rsa_signed_apk_with_options(
            &[UNKNOWN_ALGORITHM],
            TestPayloadOptions {
                digest_len_override: Some((UNKNOWN_ALGORITHM, 31)),
                ..TestPayloadOptions::default()
            },
        );
        assert_eq!(
            verify_apk_admission(&invalid_width_apk).unwrap_err(),
            ApkAdmissionError::MalformedArtifact(ApkError::MalformedSigningBlock),
            "a width outside the two AOSP digest widths remains malformed"
        );
    }
}

