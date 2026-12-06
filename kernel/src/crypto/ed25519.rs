// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Ed25519 package-signature verification and publisher trust root.

use ed25519_dalek::{Signature, VerifyingKey};

pub const PUBLISHER_ID: &str = "interos_official";
pub const PUBLIC_KEY_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;

fn decode_hex_key(s: &str) -> Option<[u8; PUBLIC_KEY_LEN]> {
    if s.len() != PUBLIC_KEY_LEN * 2 { return None; }
    let bytes = s.as_bytes();
    let mut out = [0u8; PUBLIC_KEY_LEN];
    let mut i = 0;
    while i < PUBLIC_KEY_LEN {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Some(out)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

pub fn trusted_public_key(publisher_id: &str) -> Option<[u8; PUBLIC_KEY_LEN]> {
    if publisher_id != PUBLISHER_ID { return None; }
    option_env!("INTEROS_TRUSTED_PUBLISHER_KEY_HEX").and_then(decode_hex_key)
}

pub fn verify_rapp_signature(data: &[u8], publisher_id: &str, signature_bytes: &[u8; SIGNATURE_LEN]) -> bool {
    let Some(public_key_bytes) = trusted_public_key(publisher_id) else { return false; };
    let Ok(public_key) = VerifyingKey::from_bytes(&public_key_bytes) else { return false; };
    let signature = Signature::from_bytes(signature_bytes);
    let mut signed = alloc::vec::Vec::with_capacity(data.len());
    signed.extend_from_slice(data);
    if signed.len() < 0xB4 { return false; }
    signed[0x70..0xB0].fill(0);
    public_key.verify_strict(&signed, &signature).is_ok()
}

pub fn is_unsigned_signature(signature: &[u8; SIGNATURE_LEN]) -> bool {
    signature.iter().all(|b| *b == 0)
}

pub fn verify_detached_signature(data: &[u8], publisher_id: &str, signature_bytes: &[u8; SIGNATURE_LEN]) -> bool {
    let Some(public_key_bytes) = trusted_public_key(publisher_id) else { return false; };
    let Ok(public_key) = VerifyingKey::from_bytes(&public_key_bytes) else { return false; };
    let signature = Signature::from_bytes(signature_bytes);
    public_key.verify_strict(data, &signature).is_ok()
}

/// Verifies a detached signature under a key the caller names.
///
/// WHY THIS EXISTS: the key an update package names is not necessarily a key
/// the image was built with, and the image must not carry a trust root of its
/// own. The caller -- the device's trust store -- decides which key may sign
/// an update; this function only answers whether the signature is good under
/// the key it was given.
pub fn verify_signature_with_key(
    public_key: &[u8; PUBLIC_KEY_LEN],
    data: &[u8],
    signature_bytes: &[u8; SIGNATURE_LEN],
) -> bool {
    let Ok(public_key) = VerifyingKey::from_bytes(public_key) else { return false; };
    let signature = Signature::from_bytes(signature_bytes);
    public_key.verify_strict(data, &signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8032_test_vector_1_verifies() {
        let public_key = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
            0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
            0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
            0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
        ];
        let signature = [
            0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72,
            0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
            0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74,
            0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
            0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac,
            0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
            0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
            0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
        ];
        assert!(verify_signature_with_key(&public_key, b"", &signature));
    }

    #[test]
    fn rfc8032_test_vector_2_verifies_and_rejects_tampering() {
        let public_key = [
            0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a,
            0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
            0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c,
            0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c,
        ];
        let mut signature = [
            0x92, 0xa0, 0x09, 0xa9, 0xf0, 0xd4, 0xca, 0xb8,
            0x72, 0x0e, 0x82, 0x0b, 0x5f, 0x64, 0x25, 0x40,
            0xa2, 0xb2, 0x7b, 0x54, 0x16, 0x50, 0x3f, 0x8f,
            0xb3, 0x76, 0x22, 0x23, 0xeb, 0xdb, 0x69, 0xda,
            0x08, 0x5a, 0xc1, 0xe4, 0x3e, 0x15, 0x99, 0x6e,
            0x45, 0x8f, 0x36, 0x13, 0xd0, 0xf1, 0x1d, 0x8c,
            0x38, 0x7b, 0x2e, 0xae, 0xb4, 0x30, 0x2a, 0xee,
            0xb0, 0x0d, 0x29, 0x16, 0x12, 0xbb, 0x0c, 0x00,
        ];
        assert!(verify_signature_with_key(&public_key, &[0x72], &signature));
        signature[0] ^= 1;
        assert!(!verify_signature_with_key(&public_key, &[0x72], &signature));
    }
}
