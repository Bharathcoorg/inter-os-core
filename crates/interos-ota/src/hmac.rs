// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/bharathcoorg>

//! Allocation-free HMAC-SHA256 (RFC 2104) over this crate's own SHA-256.
//!
//! WHY THIS EXISTS IN A DEPENDENCY-FREE CRATE: the OTA metadata records the
//! kernel commits to durable media carry a keyed commit seal — an HMAC under a
//! key derived from the device's own seed — so that a writer who can rewrite
//! the OTA media cannot re-publish the device's decision state. The seal is
//! the same construction the repository's journal already uses for its keyed
//! records (`kernel/src/storage/persistent.rs`, `record_tag`): HMAC-SHA-256
//! over a domain separator and the record bytes. This module is that
//! construction for the crate, built on the crate's own SHA-256 for the same
//! reason the crate carries its own SHA-256: the constrained core forbids
//! third-party crates, and a keyed record format needs its MAC in-tree.
//!
//! WHAT IT IS NOT: it is not a new or parallel crypto path. RFC 2104
//! HMAC-SHA256 is the construction the journal, the keystore and the x86
//! kernel already run; this module reproduces it exactly so the seal the x86
//! kernel writes and the seal a verifier checks are one construction. The
//! kernel pins the agreement with its own implementation in
//! `kernel/src/ota.rs`'s cases; the RFC 4231 vectors below pin this one.
//!
//! WHAT AN HMAC HERE BUYS, stated honestly: it raises the bar for forging a
//! committed OTA record from "recompute the unkeyed SHA-256" (free for anyone
//! who can write the disk) to "forge a keyed MAC under the device seed". It
//! is a software-backed integrity mechanism — it resists corruption and
//! selective tampering with the update media; it cannot protect against an
//! attacker who can read and consistently rewrite the device's own seeded
//! storage, because that seed derives this key. That limit is the same one
//! the journal's keyed records carry, and it is not claimed to be otherwise.

use super::sha256::{Sha256, SHA256_BLOCK_SIZE, SHA256_DIGEST_LENGTH};

/// HMAC-SHA256 state (RFC 2104): the inner and outer hash states over the
/// padded key.
#[derive(Clone)]
pub struct HmacSha256 {
    inner: Sha256,
    outer: Sha256,
}

impl HmacSha256 {
    /// Starts an HMAC-SHA256 under `key`.
    ///
    /// Keys longer than the SHA-256 block size are hashed first (RFC 2104
    /// §2.3); shorter keys are zero-padded to the block size. The key
    /// material never leaves this function in the clear beyond the two padded
    /// block states, which live inside the hashers.
    pub fn new(key: &[u8]) -> Self {
        let mut block = [0u8; SHA256_BLOCK_SIZE];
        if key.len() > SHA256_BLOCK_SIZE {
            let digest = Sha256::digest(key);
            block[..SHA256_DIGEST_LENGTH].copy_from_slice(&digest);
        } else {
            block[..key.len()].copy_from_slice(key);
        }

        let mut k_ipad = [0u8; SHA256_BLOCK_SIZE];
        let mut k_opad = [0u8; SHA256_BLOCK_SIZE];
        for i in 0..SHA256_BLOCK_SIZE {
            k_ipad[i] = block[i] ^ 0x36;
            k_opad[i] = block[i] ^ 0x5c;
        }

        let mut inner = Sha256::new();
        inner.update(&k_ipad);
        let mut outer = Sha256::new();
        outer.update(&k_opad);

        Self { inner, outer }
    }

    /// Appends data to the inner hash. Only valid before [`finalize`](Self::finalize).
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finishes the HMAC and returns the 32-byte tag.
    pub fn finalize(mut self) -> [u8; SHA256_DIGEST_LENGTH] {
        let inner_digest = self.inner.finalize();
        self.outer.update(&inner_digest);
        self.outer.finalize()
    }

    /// One-shot HMAC-SHA256 under `key` over `message`.
    pub fn compute(key: &[u8], message: &[u8]) -> [u8; SHA256_DIGEST_LENGTH] {
        let mut mac = Self::new(key);
        mac.update(message);
        mac.finalize()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4231 Test Case 1: the known-answer vector that pins this
    /// implementation to the standard construction. A MAC that disagrees with
    /// RFC 4231 is not the MAC the journal runs, and a seal computed under it
    /// would never verify against a key published by the device seed. The
    /// vectors below were produced by two independent RFC 2104 implementations
    /// (the host's OpenSSL-backed `hmac` module and a hand-rolled ipad/opad
    /// construction over the host's SHA-256) that agree byte for byte.
    #[test]
    fn rfc4231_test_case_1() {
        let key = [0x0b; 20];
        let message = b"Hi There";
        assert_eq!(
            HmacSha256::compute(&key, message),
            [
                0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf,
                0x0b, 0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9,
                0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7,
            ]
        );
    }

    /// RFC 4231 Test Case 2.
    #[test]
    fn rfc4231_test_case_2() {
        let key = b"Jefe";
        let message = b"what do ya want for nothing?";
        assert_eq!(
            HmacSha256::compute(key, message),
            [
                0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08,
                0x95, 0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec,
                0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
            ]
        );
    }

    /// A key longer than the block size is hashed first (RFC 2104 §2.3),
    /// which RFC 4231 Test Case 3 exercises with a 131-byte key.
    #[test]
    fn rfc4231_test_case_3_long_key() {
        let key = [0xaa; 131];
        let message = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            HmacSha256::compute(&key, message),
            [
                0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f, 0x0d, 0x8a, 0x26, 0xaa, 0xcb,
                0xf5, 0xb7, 0x7f, 0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14, 0x05, 0x46,
                0x04, 0x0f, 0x0e, 0xe3, 0x7f, 0x54,
            ]
        );
    }

    /// The incremental form agrees with the one-shot form: the seal path
    /// updates in chunks, the verifier computes in one shot, and a disagreement
    /// between the two would make every seal unverifiable.
    #[test]
    fn incremental_matches_one_shot() {
        let key = [0x42; 32];
        let message = b"interos ota metadata commit seal";
        let mut mac = HmacSha256::new(&key);
        mac.update(&message[..10]);
        mac.update(&message[10..20]);
        mac.update(&message[20..]);
        assert_eq!(mac.finalize(), HmacSha256::compute(&key, message));
    }
}