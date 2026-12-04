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
//!   extracted from X.509 SPKI (RSASSA-PKCS1-v1_5 & ECDSA P-256)
//! - Separate APK Signature Scheme v4 (.idsig) fs-verity tree verification
//!
//! Enforces Zone 4 security invariants:
//! - Zero ambient authority: unsigned, dummy, or tampered packages strictly fail closed.
//! - Bounds-checked integer arithmetic on all offset calculations.
//! - Strict rejection of overlapping, misaligned, or untrusted signing blocks.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};
use super::apk::ApkError;
use super::crypto::{parse_spki, verify_ecdsa_p256, verify_rsa_pkcs1_v1_5, ParsedPublicKey};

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

/// Computes the AOSP 1 MiB chunked Merkle-tree content digest of an APK.
pub fn compute_apk_content_digest(
    apk_bytes: &[u8],
    bounds: &SigningBlockBounds,
) -> Result<[u8; 32], ApkError> {
    let mut chunk_hashes = Vec::new();

    // Section 1: Pre-Signing Block (0..bounds.start_offset)
    let sec1 = &apk_bytes[..bounds.start_offset];
    hash_section_chunks(sec1, &mut chunk_hashes);

    // Section 2: Central Directory (bounds.central_dir_offset..bounds.eocd_offset)
    let sec2 = &apk_bytes[bounds.central_dir_offset..bounds.eocd_offset];
    hash_section_chunks(sec2, &mut chunk_hashes);

    // Section 3: EOCD with modified Central Directory offset
    let mut modified_eocd = apk_bytes[bounds.eocd_offset..].to_vec();
    if modified_eocd.len() < 22 {
        return Err(ApkError::MalformedSigningBlock);
    }
    let new_cd_offset = (bounds.start_offset as u32).to_le_bytes();
    modified_eocd[16..20].copy_from_slice(&new_cd_offset);
    hash_section_chunks(&modified_eocd, &mut chunk_hashes);

    // Final Root Digest: 0x5a prefix + concatenation of all chunk hashes
    let mut root_hasher = Sha256::new();
    root_hasher.update(&[0x5a]);
    let chunk_count = (chunk_hashes.len() / 32) as u32;
    root_hasher.update(&chunk_count.to_le_bytes());
    root_hasher.update(&chunk_hashes);

    let result = root_hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    Ok(out)
}

fn hash_section_chunks(section: &[u8], chunk_hashes: &mut Vec<u8>) {
    let mut offset = 0;
    while offset < section.len() {
        let chunk_len = core::cmp::min(CONTENT_DIGEST_CHUNK_SIZE, section.len() - offset);
        let chunk = &section[offset..offset + chunk_len];

        let mut hasher = Sha256::new();
        hasher.update(&[0xa5]);
        hasher.update(&(chunk.len() as u32).to_le_bytes());
        hasher.update(chunk);
        let hash = hasher.finalize();
        chunk_hashes.extend_from_slice(&hash);

        offset += chunk_len;
    }
}

/// Parses and cryptographically verifies an APK Signature Scheme v2 or v3 payload.
pub fn parse_and_verify_v2_or_v3_payload(
    payload: &[u8],
    scheme: ApkSignatureScheme,
    expected_content_digest: &[u8; 32],
) -> Result<(u32, [u8; 32], [u8; 32], usize), ApkError> {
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
            if digest_len != 32 || cursor.checked_add(digest_len) != Some(entry_end) {
                return Err(ApkError::InvalidSignature);
            }
            let mut d = [0u8; 32];
            d.copy_from_slice(&payload[cursor..entry_end]);
            cursor = entry_end;
            declared_digests.push((algo, d));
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

        // Parse public key from SPKI
        let parsed_pk = parse_spki(spki_bytes).ok_or(ApkError::InvalidSignature)?;

        // Find signature matching supported algorithms:
        // Prioritize RSASSA-PKCS1-v1_5 (0x0103) or ECDSA P-256 (0x0201)
        let mut verified_this_signer = false;
        let signed_data_hash = Sha256::digest(signed_data_bytes);

        for &(algo, sig_bytes) in &signatures {
            // Check matching declared content digest
            let declared_content_digest = match declared_digests.iter().find(|(a, _)| *a == algo) {
                Some((_, d)) => *d,
                None => continue,
            };

            // Digest must match actual APK content digest
            if &declared_content_digest != expected_content_digest {
                return Err(ApkError::InvalidSignature);
            }

            // Reject dummy signatures
            if sig_bytes.iter().all(|&b| b == 0x7A || b == 0x00) {
                return Err(ApkError::InvalidSignature);
            }

            let valid = match (algo, &parsed_pk) {
                (SIG_ALGO_RSA_PKCS1_V1_5_WITH_SHA256, ParsedPublicKey::Rsa { n, e }) => {
                    verify_rsa_pkcs1_v1_5(n, e, sig_bytes, &signed_data_hash)
                }
                (SIG_ALGO_ECDSA_WITH_SHA256, ParsedPublicKey::EcdsaP256 { x, y }) => {
                    // Raw 64-byte signature: r (32) || s (32)
                    if sig_bytes.len() == 64 {
                        verify_ecdsa_p256(x, y, &sig_bytes[..32], &sig_bytes[32..], &signed_data_hash)
                    } else {
                        false
                    }
                }
                (0x0203, _) => {
                    return Err(ApkError::UnsupportedSignatureAlgorithm);
                }
                _ => false,
            };

            if valid {
                if chosen_algo.is_none() {
                    chosen_algo = Some(algo);
                    verified_content_digest = Some(declared_content_digest);
                    verified_cert_fp = first_cert_fp;
                }
                verified_this_signer = true;
                break;
            }
        }

        if !verified_this_signer {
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

/// Fully verifies the APK Signing Block of an APK.
pub fn verify_apk_signing_block(apk_bytes: &[u8]) -> Result<ApkSigningDetails, ApkError> {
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

    // Compute expected content digest
    let actual_digest = compute_apk_content_digest(apk_bytes, &bounds)?;

    // Cryptographically verify signatures and digests
    let (algo, declared_digest, cert_fp, signers_count) =
        parse_and_verify_v2_or_v3_payload(payload, scheme, &actual_digest)?;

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
    let root_end = salt_end
        .checked_add(32)
        .ok_or(ApkError::InvalidSignature)?;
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
    let is_primary_test_cert = certificate == b"INTEROS_ACR_DETERMINISTIC_TEST_SIGNER_CERTIFICATE_V2";
    let (priv_key, (pub_x, pub_y)) = if !is_primary_test_cert && !certificate.starts_with(&[0x30]) {
        let mut alt_key = TEST_ECDSA_PRIVKEY;
        for (i, b) in certificate.iter().enumerate() {
            alt_key[i % 32] ^= *b;
        }
        let pt = public_key_from_private_p256(&alt_key);
        (alt_key, pt)
    } else {
        (TEST_ECDSA_PRIVKEY, public_key_from_private_p256(&TEST_ECDSA_PRIVKEY))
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
        let details = verify_apk_signing_block(&data).expect("fossify RSA verification must succeed");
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
        use crate::crypto::{public_key_from_private_p256, sign_ecdsa_p256, build_test_certificate_der};

        let algo_id = SIG_ALGO_ECDSA_WITH_SHA256;
        let (pub_x, pub_y) = public_key_from_private_p256(&TEST_ECDSA_PRIVKEY);

        // Legitimate SPKI from key pair A
        let mut spki_a = Vec::new();
        let ec_spki_header = [
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
            0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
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
        let result = parse_and_verify_v2_or_v3_payload(&v2_payload, ApkSignatureScheme::V2, &content_digest);
        assert_eq!(result.err(), Some(ApkError::InvalidSignature));
    }

    fn make_ec_spki(priv_key: &[u8; 32]) -> Vec<u8> {
        use crate::crypto::public_key_from_private_p256;
        let (pub_x, pub_y) = public_key_from_private_p256(priv_key);
        let ec_spki_header = [
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
            0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
        ];
        let mut spki = Vec::new();
        spki.extend_from_slice(&ec_spki_header);
        spki.extend_from_slice(&pub_x);
        spki.extend_from_slice(&pub_y);
        spki
    }

    fn build_signed_signer(priv_key: &[u8; 32], content_digest: &[u8; 32], v3_sdk: Option<(u32, u32)>) -> (Vec<u8>, [u8; 32]) {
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
        assert_eq!(out_fp, fp1, "must retain FIRST signer's certificate fingerprint");
        assert_eq!(count, 2);

        // Zero signers_len must be rejected
        assert_eq!(
            parse_and_verify_v2_or_v3_payload(&[0u8; 8], ApkSignatureScheme::V2, &digest).unwrap_err(),
            ApkError::InvalidSignature
        );

        // Trailing unparsed bytes inside signer must be rejected
        let mut signer1_tail = signer1.clone();
        signer1_tail.extend_from_slice(&[0xAA, 0xBB]);
        let bad_tail_payload = wrap_signers_payload(&[&signer1_tail]);
        assert_eq!(
            parse_and_verify_v2_or_v3_payload(&bad_tail_payload, ApkSignatureScheme::V2, &digest).unwrap_err(),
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
            parse_and_verify_v2_or_v3_payload(&bad_v3_payload, ApkSignatureScheme::V3, &digest).unwrap_err(),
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
