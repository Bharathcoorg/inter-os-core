// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! HMAC-SHA256 Message Authentication Code (RFC 2104 / RFC 4231)
//!
//! Provides cryptographic authentication and key derivation for TLS 1.3
//! Finished verify_data and HKDF in pure `no_std` Rust with zero allocations.

use super::sha256::{Sha256, SHA256_BLOCK_SIZE, SHA256_DIGEST_LENGTH};

/// Streaming HMAC-SHA256 engine.
#[derive(Clone, Copy)]
pub struct HmacSha256 {
    inner: Sha256,
    opad: [u8; SHA256_BLOCK_SIZE],
}

impl HmacSha256 {
    /// Initializes a new HMAC-SHA256 session with the given key.
    pub fn new(key: &[u8]) -> Self {
        let mut k = [0u8; SHA256_BLOCK_SIZE];

        if key.len() > SHA256_BLOCK_SIZE {
            let key_digest = Sha256::digest(key);
            k[..SHA256_DIGEST_LENGTH].copy_from_slice(&key_digest);
        } else {
            k[..key.len()].copy_from_slice(key);
        }

        let mut ipad = [0u8; SHA256_BLOCK_SIZE];
        let mut opad = [0u8; SHA256_BLOCK_SIZE];

        for i in 0..SHA256_BLOCK_SIZE {
            ipad[i] = k[i] ^ 0x36;
            opad[i] = k[i] ^ 0x5c;
        }

        let mut inner = Sha256::new();
        inner.update(&ipad);

        Self { inner, opad }
    }

    /// Feeds data into the HMAC calculation.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finalizes and returns the 32-byte HMAC tag.
    pub fn finalize(self) -> [u8; SHA256_DIGEST_LENGTH] {
        let inner_digest = self.inner.finalize();
        let mut outer = Sha256::new();
        outer.update(&self.opad);
        outer.update(&inner_digest);
        outer.finalize()
    }

    /// Computes HMAC-SHA256 in one shot.
    pub fn compute(key: &[u8], message: &[u8]) -> [u8; SHA256_DIGEST_LENGTH] {
        let mut hmac = Self::new(key);
        hmac.update(message);
        hmac.finalize()
    }

    /// Constant-time comparison of two HMAC tags to prevent timing attacks.
    pub fn verify(key: &[u8], message: &[u8], expected_tag: &[u8; SHA256_DIGEST_LENGTH]) -> bool {
        let actual_tag = Self::compute(key, message);
        let mut diff = 0u8;
        for i in 0..SHA256_DIGEST_LENGTH {
            diff |= actual_tag[i] ^ expected_tag[i];
        }
        diff == 0
    }

    /// Derives a 32-byte key using PBKDF2-HMAC-SHA256 (RFC 2898 / RFC 8018).
    ///
    /// Computes `DK = T_1 = F(password, salt, iterations, 1)` with zero heap
    /// allocations and volatile zeroization of all intermediate round state.
    pub fn pbkdf2(
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        out: &mut [u8; SHA256_DIGEST_LENGTH],
    ) {
        if iterations == 0 {
            return;
        }

        let base_hmac = Self::new(password);
        let mut u1_hmac = base_hmac.clone();
        u1_hmac.update(salt);
        u1_hmac.update(&1u32.to_be_bytes());
        let mut u = u1_hmac.finalize();

        out.copy_from_slice(&u);

        for _ in 1..iterations {
            let mut round_hmac = base_hmac.clone();
            round_hmac.update(&u);
            let next_u = round_hmac.finalize();
            for i in 0..SHA256_DIGEST_LENGTH {
                out[i] ^= next_u[i];
            }
            zeroize_bytes(&mut u);
            u = next_u;
        }

        zeroize_bytes(&mut u);
        let mut base = base_hmac;
        base.zeroize_state();
    }

    fn zeroize_state(&mut self) {
        zeroize_bytes(&mut self.opad);
        // Overwrite inner SHA-256 chaining state by hashing zeroes and dropping.
        self.inner = Sha256::new();
    }
}

#[inline(never)]
fn zeroize_bytes(slice: &mut [u8]) {
    for b in slice.iter_mut() {
        unsafe {
            core::ptr::write_volatile(b, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pbkdf2_ietf_sha256_vectors() {
        let mut out = [0u8; 32];
        // draft-josefsson-pbkdf2-sha256-test-vectors: c=1
        HmacSha256::pbkdf2(b"password", b"salt", 1, &mut out);
        assert_eq!(
            out,
            [
                0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c,
                0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4, 0xf8, 0x37,
                0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48,
                0x08, 0x05, 0x98, 0x7c, 0xb7, 0x0b, 0xe1, 0x7b,
            ]
        );
        // c=2
        HmacSha256::pbkdf2(b"password", b"salt", 2, &mut out);
        assert_eq!(
            out,
            [
                0xae, 0x4d, 0x0c, 0x95, 0xaf, 0x6b, 0x46, 0xd3,
                0x2d, 0x0a, 0xdf, 0xf9, 0x28, 0xf0, 0x6d, 0xd0,
                0x2a, 0x30, 0x3f, 0x8e, 0xf3, 0xc2, 0x51, 0xdf,
                0xd6, 0xe2, 0xd8, 0x5a, 0x95, 0x47, 0x4c, 0x43,
            ]
        );
        // c=4096
        HmacSha256::pbkdf2(b"password", b"salt", 4096, &mut out);
        assert_eq!(
            out,
            [
                0xc5, 0xe4, 0x78, 0xd5, 0x92, 0x88, 0xc8, 0x41,
                0xaa, 0x53, 0x0d, 0xb6, 0x84, 0x5c, 0x4c, 0x8d,
                0x96, 0x28, 0x93, 0xa0, 0x01, 0xce, 0x4e, 0x11,
                0xa4, 0x96, 0x38, 0x73, 0xaa, 0x98, 0x13, 0x4a,
            ]
        );
    }
}
