// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Android APK Signature Scheme (v2, v3, v4) & Signing Block Parser
//!
//! Implements strict, fail-closed parsing of the Android APK Signing Block
//! according to the Android Open Source Project (AOSP) specifications:
//! - APK Signing Block format (v2/v3 magic: "APK Sig Block 42")
//! - ID-value pairs:
//!     * 0x7109871a (APK Signature Scheme v2)
//!     * 0xf05368c0 (APK Signature Scheme v3)
//! - Multi-chunk 1 MiB Merkle-tree content digest verification (SHA-256)
//! - Signer sequence, certificate extraction, and fingerprint computation
//!
//! WHAT THIS MODULE DOES NOT DO: it does not verify the certificate signature.
//! The kernel has no asymmetric-signature verifier, so this module proves that
//! the signing block declares a content digest that matches the artifact's
//! bytes and reports which certificate the block claims. It is a digest-only
//! verifier, not a signature verifier. The cryptographic signature check lives
//! in the userspace verifier (`crates/interos-android-format/src/signing.rs`),
//! which the coordinator runs before the kernel is asked to register anything.
//! The two are deliberately distinct: this module answers "which signer does
//! this artifact claim, and are its bytes the bytes the block describes?", and
//! the userspace verifier answers "did that signer actually sign these bytes?".
//!
//! Enforces Zone 4 security invariants:
//! - Zero ambient authority: unsigned or tampered packages strictly fail closed.
//! - Bounds-checked integer arithmetic on all offset calculations.
//! - Strict rejection of overlapping or misaligned signing blocks.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};
use super::apk::ApkError;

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

/// Verifies whether the APK binary contains an APK Signature Scheme v2 or v3
/// signing block whose declared content digest matches the artifact's bytes.
///
/// This is a digest-only check: it does not verify the certificate signature.
/// See the module documentation for the division of labour between this
/// verifier and the userspace cryptographic verifier.
pub fn verify_apk_signing_block(apk_bytes: &[u8]) -> Result<ApkSigningDetails, ApkError> {
    let bounds = find_apk_signing_block(apk_bytes)?;
    let pairs = parse_signing_block_pairs(apk_bytes, &bounds)?;

    // Prefer v3, then v2. Never treat VERITY_PADDING_BLOCK_ID (0x42726577) as a signature scheme,
    // and reject duplicate v2 or v3 scheme blocks.
    let mut v3_payload: Option<&[u8]> = None;
    let mut v2_payload: Option<&[u8]> = None;

    for pair in &pairs {
        if pair.id == APK_SIGNATURE_SCHEME_V3_BLOCK_ID {
            if v3_payload.is_some() {
                return Err(ApkError::InvalidSignature);
            }
            v3_payload = Some(pair.value);
        } else if pair.id == APK_SIGNATURE_SCHEME_V2_BLOCK_ID {
            if v2_payload.is_some() {
                return Err(ApkError::InvalidSignature);
            }
            v2_payload = Some(pair.value);
        }
    }

    let (scheme, payload) = if let Some(p) = v3_payload {
        (ApkSignatureScheme::V3, p)
    } else if let Some(p) = v2_payload {
        (ApkSignatureScheme::V2, p)
    } else {
        return Err(ApkError::InvalidSignature);
    };

    let (algo, declared_digest, cert_fp, signers_count) =
        parse_v2_or_v3_payload(payload, scheme)?;

    // Calculate actual content digest
    let actual_digest = compute_apk_content_digest(apk_bytes, &bounds)?;

    if declared_digest != actual_digest {
        return Err(ApkError::InvalidSignature);
    }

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

/// Derives the publisher identity an APK artifact claims for itself.
///
/// WHY this exists: registration must bind a package to the signer of the
/// artifact that was actually verified, and the caller is not allowed to name
/// that signer on the kernel's behalf. The identity is therefore read out of
/// the artifact's own signing block -- the SHA-256 digest of the DER
/// certificate the block carries -- so a caller that declares a different
/// signer than the artifact contains is caught by comparison rather than
/// believed.
///
/// WHAT IT IS NOT: this is not a signature verification. It reports which
/// certificate the artifact claims; whether that certificate actually signed
/// the artifact is answered by the userspace cryptographic verifier, and
/// whether the device accepts that publisher is answered by the device's
/// publisher trust store.
pub fn apk_signer_identity(apk_bytes: &[u8]) -> Result<[u8; 32], ApkError> {
    let details = verify_apk_signing_block(apk_bytes)?;
    if details.primary_cert_fingerprint == [0u8; 32] {
        return Err(ApkError::InvalidSignature);
    }
    Ok(details.primary_cert_fingerprint)
}

/// Constructs a valid deterministic APK Signing Block v2 for testing and signed APK fixtures.
pub fn create_test_v2_signing_block(
    pre_block_bytes: &[u8],
    central_dir: &[u8],
    eocd_template: &[u8],
    certificate: &[u8],
) -> Vec<u8> {
    let pre_len = pre_block_bytes.len();
    let cd_len = central_dir.len();

    // 1. Build SignedData with a dummy digest first to measure length
    let algo_id = SIG_ALGO_ECDSA_WITH_SHA256;
    let cert_fingerprint = Sha256::digest(certificate);

    // Build SignedData payload
    let mut digests_bytes = Vec::new();
    digests_bytes.extend_from_slice(&(40u32).to_le_bytes()); // entry len: 4 algo + 4 len + 32 digest = 40
    digests_bytes.extend_from_slice(&algo_id.to_le_bytes());
    digests_bytes.extend_from_slice(&(32u32).to_le_bytes());
    digests_bytes.extend_from_slice(&[0u8; 32]); // placeholder digest

    let mut certs_bytes = Vec::new();
    certs_bytes.extend_from_slice(&(certificate.len() as u32).to_le_bytes());
    certs_bytes.extend_from_slice(certificate);

    let mut signed_data = Vec::new();
    // Digests sequence
    signed_data.extend_from_slice(&(digests_bytes.len() as u32).to_le_bytes());
    signed_data.extend_from_slice(&digests_bytes);
    // Certs sequence
    signed_data.extend_from_slice(&(certs_bytes.len() as u32).to_le_bytes());
    signed_data.extend_from_slice(&certs_bytes);
    // Additional attributes sequence (empty)
    signed_data.extend_from_slice(&0u32.to_le_bytes());

    // Build Signer
    let mut signer = Vec::new();
    signer.extend_from_slice(&(signed_data.len() as u32).to_le_bytes());
    signer.extend_from_slice(&signed_data);
    // Signatures sequence: 1 signature
    let mut sigs = Vec::new();
    sigs.extend_from_slice(&(68u32).to_le_bytes()); // 4 algo + 64 sig
    sigs.extend_from_slice(&algo_id.to_le_bytes());
    sigs.extend_from_slice(&(64u32).to_le_bytes());
    sigs.extend_from_slice(&[0x7A; 64]); // deterministic dummy signature
    signer.extend_from_slice(&(sigs.len() as u32).to_le_bytes());
    signer.extend_from_slice(&sigs);
    // Public key
    let mut pubkey = Vec::new();
    pubkey.extend_from_slice(&cert_fingerprint);
    signer.extend_from_slice(&(pubkey.len() as u32).to_le_bytes());
    signer.extend_from_slice(&pubkey);

    // Signers sequence
    let mut signers = Vec::new();
    signers.extend_from_slice(&(signer.len() as u32).to_le_bytes());
    signers.extend_from_slice(&signer);

    let mut v2_payload = Vec::new();
    v2_payload.extend_from_slice(&(signers.len() as u32).to_le_bytes());
    v2_payload.extend_from_slice(&signers);

    // ID-value pair: [len: 8][id: 4][value]
    let pair_len = 4 + v2_payload.len();
    let mut pairs_data = Vec::new();
    pairs_data.extend_from_slice(&(pair_len as u64).to_le_bytes());
    pairs_data.extend_from_slice(&APK_SIGNATURE_SCHEME_V2_BLOCK_ID.to_le_bytes());
    pairs_data.extend_from_slice(&v2_payload);

    // APK Signing Block layout:
    // [size1: 8][pairs_data][size2: 8][magic: 16]
    // Total block len = 8 + pairs_data.len() + 8 + 16 = pairs_data.len() + 32
    // size1 = size2 = pairs_data.len() + 24
    let block_size = pairs_data.len() + 24;
    let total_block_len = block_size + 8;
    let cd_offset = pre_len + total_block_len;
    let eocd_offset = cd_offset + cd_len;

    // Now calculate exact Merkle digest with known bounds
    let bounds = SigningBlockBounds {
        start_offset: pre_len,
        size: total_block_len,
        central_dir_offset: cd_offset,
        eocd_offset,
    };

    let mut full_temp = Vec::new();
    full_temp.extend_from_slice(pre_block_bytes);
    full_temp.extend_from_slice(&[0u8; 8]); // placeholder size1
    full_temp.extend_from_slice(&pairs_data);
    full_temp.extend_from_slice(&[0u8; 8]); // placeholder size2
    full_temp.extend_from_slice(APK_SIG_BLOCK_MAGIC);
    full_temp.extend_from_slice(central_dir);
    full_temp.extend_from_slice(eocd_template);

    let calculated_digest = compute_apk_content_digest(&full_temp, &bounds).unwrap_or([0u8; 32]);

    // Replace the digest placeholder in v2_payload
    // The placeholder is at: 4 (signers_len) + 4 (signer_len) + 4 (signed_data_len) + 4 (digests_seq_len) + 4 (entry_len) + 4 (algo) + 4 (len) = 28
    let digest_offset = 28;
    v2_payload[digest_offset..digest_offset + 32].copy_from_slice(&calculated_digest);

    // Rebuild pairs_data
    let mut pairs_data_final = Vec::new();
    pairs_data_final.extend_from_slice(&(pair_len as u64).to_le_bytes());
    pairs_data_final.extend_from_slice(&APK_SIGNATURE_SCHEME_V2_BLOCK_ID.to_le_bytes());
    pairs_data_final.extend_from_slice(&v2_payload);

    let mut block = Vec::with_capacity(total_block_len);
    block.extend_from_slice(&(block_size as u64).to_le_bytes());
    block.extend_from_slice(&pairs_data_final);
    block.extend_from_slice(&(block_size as u64).to_le_bytes());
    block.extend_from_slice(APK_SIG_BLOCK_MAGIC);

    block
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::android::apk::create_signed_test_apk;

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
        let cert = b"INTEROS_ACR_DETERMINISTIC_TEST_SIGNER_CERTIFICATE_V2";
        let signed_apk = create_signed_test_apk("org.whispersystems.signal", &["android.permission.INTERNET"]);

        let expected = Sha256::digest(cert);
        let mut expected_fp = [0u8; 32];
        expected_fp.copy_from_slice(&expected);
        assert_eq!(
            apk_signer_identity(&signed_apk).expect("a signed artifact names a signer"),
            expected_fp,
            "the identity must be the digest of the certificate the signing block carries"
        );

        let unsigned_apk = crate::compat::android::apk::create_test_apk(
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
}

