// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! SHA-3 and SHAKE, the sponge functions of NIST FIPS 202.
//!
//! WHY this file exists: ML-KEM (FIPS 203) hashes and samples with SHA3-256,
//! SHAKE128 and SHAKE256, and ML-DSA (FIPS 204) signs with SHAKE256. The
//! kernel had no SHA-3 at all -- only SHA-256, HMAC-SHA256 and
//! ChaCha20-Poly1305 -- so a post-quantum algorithm had nowhere to call home.
//! Implementing the sponge here keeps the constrained core free of another
//! dependency and keeps the primitive auditable against the published
//! specification and its known-answer vectors.
//!
//! WHY THIS IS NOT A "PROPRIETARY" ALGORITHM: FIPS 202 is a public standard,
//! and the implementation below is the standard's permutation and padding
//! rules transcribed. The vectors in this file's tests are the published
//! values, so a reader can check the implementation against the specification
//! without reading the code at all.
//!
//! WHAT THIS DOES NOT CLAIM: this is a straightforward implementation of the
//! standard. It has no formal-verification or third-party audit behind it, and
//! the repository does not describe it as audited. It is validated by the
//! published known-answer vectors in the tests below and by the differential
//! checks against the post-quantum algorithms that use it.

use crate::zeroize::{zeroize_bytes, zeroize_u64};

/// The round constants of the Keccak-f[1600] permutation (FIPS 202, §3.2.5).
const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// The rotation offsets of the rho step (FIPS 202, §3.2.2).
const RHO_OFFSETS: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

/// The lane permutation of the pi step (FIPS 202, §3.2.3).
const PI_LANES: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// The Keccak-f[1600] permutation (FIPS 202, §3.2).
///
/// WHY the state is little-endian lanes: FIPS 202 defines the state as an
/// array of 64-bit words; reading each word's bytes little-endian is the
/// convention every published test vector uses, so the digest of the empty
/// string comes out as the value in FIPS 202's own example.
fn keccak_f1600(state: &mut [u64; 25]) {
    for round in 0..24 {
        // Theta.
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for x in 0..5 {
            for y in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }

        // Rho and pi.
        let mut carried = state[1];
        for i in 0..24 {
            let lane = PI_LANES[i];
            let previous = state[lane];
            state[lane] = carried.rotate_left(RHO_OFFSETS[i]);
            carried = previous;
        }

        // Chi.
        for y in 0..5 {
            let mut row = [0u64; 5];
            row.copy_from_slice(&state[5 * y..5 * y + 5]);
            for x in 0..5 {
                state[5 * y + x] = row[x] ^ ((!row[(x + 1) % 5]) & row[(x + 2) % 5]);
            }
        }

        // Iota.
        state[0] ^= ROUND_CONSTANTS[round];
    }
}

/// The largest rate any function here uses (SHAKE128's 168 bytes).
const MAX_RATE: usize = 168;

/// The sponge that FIPS 202's four functions are built from.
#[derive(Clone)]
struct Sponge {
    state: [u64; 25],
    buffer: [u8; MAX_RATE],
    filled: usize,
    rate: usize,
    /// The domain-separation byte of the pad10*1 encoding.
    pad: u8,
}

impl Drop for Sponge {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.buffer);
        zeroize_u64(&mut self.state);
    }
}

impl Sponge {
    const fn new(rate: usize, pad: u8) -> Self {
        Sponge {
            state: [0u64; 25],
            buffer: [0u8; MAX_RATE],
            filled: 0,
            rate,
            pad,
        }
    }

    /// XORs the buffered block into the state.
    fn xor_block(&mut self) {
        for lane in 0..self.rate / 8 {
            let mut word = [0u8; 8];
            word.copy_from_slice(&self.buffer[lane * 8..lane * 8 + 8]);
            self.state[lane] ^= u64::from_le_bytes(word);
        }
    }

    /// Absorbs one more byte of input.
    fn absorb_byte(&mut self, byte: u8) {
        self.buffer[self.filled] = byte;
        self.filled += 1;
        if self.filled == self.rate {
            self.xor_block();
            keccak_f1600(&mut self.state);
            self.filled = 0;
        }
    }

    /// Absorbs a slice of input.
    fn absorb(&mut self, data: &[u8]) {
        for &byte in data {
            self.absorb_byte(byte);
        }
    }

    /// Applies the pad10*1 encoding and squeezes the first block.
    ///
    /// WHY the last byte is XORed rather than written: the rate's final byte
    /// carries both the domain separator's low bits and the final bit of the
    /// padding rule, and XORing is how the two coexist.
    fn pad_and_permute(&mut self) {
        self.buffer[self.filled] = self.pad;
        self.filled += 1;
        for index in self.filled..self.rate {
            self.buffer[index] = 0;
        }
        self.buffer[self.rate - 1] ^= 0x80;
        self.xor_block();
        keccak_f1600(&mut self.state);
        self.filled = 0;
    }

    /// Squeezes bytes out of the sponge.
    fn squeeze(&mut self, out: &mut [u8]) {
        let mut written = 0usize;
        while written < out.len() {
            if self.filled == self.rate {
                keccak_f1600(&mut self.state);
                self.filled = 0;
            }
            let lane = self.filled / 8;
            let offset = self.filled % 8;
            let bytes = self.state[lane].to_le_bytes();
            let take = core::cmp::min(8 - offset, out.len() - written);
            out[written..written + take].copy_from_slice(&bytes[offset..offset + take]);
            written += take;
            self.filled += take;
        }
    }
}

/// SHA3-256 (FIPS 202, §6.1): a 256-bit digest over a 136-byte rate.
#[derive(Clone)]
pub struct Sha3_256 {
    sponge: Sponge,
}

impl Sha3_256 {
    /// The digest length in bytes.
    pub const DIGEST_LEN: usize = 32;

    /// Creates an empty hasher.
    pub fn new() -> Self {
        Sha3_256 {
            sponge: Sponge::new(136, 0x06),
        }
    }

    /// Absorbs more input.
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Finalizes the hash and returns the digest.
    pub fn finalize(mut self) -> [u8; Self::DIGEST_LEN] {
        self.sponge.pad_and_permute();
        let mut digest = [0u8; Self::DIGEST_LEN];
        self.sponge.squeeze(&mut digest);
        digest
    }

    /// Hashes a slice in one call.
    pub fn digest(data: &[u8]) -> [u8; Self::DIGEST_LEN] {
        let mut hasher = Sha3_256::new();
        hasher.update(data);
        hasher.finalize()
    }
}

impl Default for Sha3_256 {
    fn default() -> Self {
        Sha3_256::new()
    }
}

/// SHAKE128 (FIPS 202, §6.2): an extendable-output function over a 168-byte rate.
#[derive(Clone)]
pub struct Shake128 {
    sponge: Sponge,
    finalized: bool,
}

impl Shake128 {
    /// Creates an empty squeezer.
    pub fn new() -> Self {
        Shake128 {
            sponge: Sponge::new(168, 0x1f),
            finalized: false,
        }
    }

    /// Absorbs more input.
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Squeezes the next bytes of the output stream.
    ///
    /// WHY this exists: ML-DSA's rejection sampling needs an unbounded output
    /// stream, and a fixed-length digest cannot promise one. The first call
    /// finalizes the sponge; every later call continues the same stream, so
    /// the bytes a caller reads after the first are the bytes the standard
    /// defines to follow them.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.finalized {
            self.sponge.pad_and_permute();
            self.finalized = true;
        }
        self.sponge.squeeze(out);
    }

    /// Finalizes the sponge and writes the requested number of output bytes.
    pub fn finalize(mut self, out: &mut [u8]) {
        self.squeeze(out);
    }

    /// Squeezes output bytes from a slice in one call.
    pub fn digest(data: &[u8], out: &mut [u8]) {
        let mut squeezer = Shake128::new();
        squeezer.update(data);
        squeezer.finalize(out);
    }
}

impl Default for Shake128 {
    fn default() -> Self {
        Shake128::new()
    }
}

/// SHAKE256 (FIPS 202, §6.3): an extendable-output function over a 136-byte rate.
#[derive(Clone)]
pub struct Shake256 {
    sponge: Sponge,
    finalized: bool,
}

impl Shake256 {
    /// Creates an empty squeezer.
    pub fn new() -> Self {
        Shake256 {
            sponge: Sponge::new(136, 0x1f),
            finalized: false,
        }
    }

    /// Absorbs more input.
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Squeezes the next bytes of the output stream.
    ///
    /// WHY this exists: ML-DSA's rejection sampling needs an unbounded output
    /// stream, and a fixed-length digest cannot promise one. The first call
    /// finalizes the sponge; every later call continues the same stream.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.finalized {
            self.sponge.pad_and_permute();
            self.finalized = true;
        }
        self.sponge.squeeze(out);
    }

    /// Finalizes the sponge and writes the requested number of output bytes.
    pub fn finalize(mut self, out: &mut [u8]) {
        self.squeeze(out);
    }

    /// Squeezes output bytes from a slice in one call.
    pub fn digest(data: &[u8], out: &mut [u8]) {
        let mut squeezer = Shake256::new();
        squeezer.update(data);
        squeezer.finalize(out);
    }
}

impl Default for Shake256 {
    fn default() -> Self {
        Shake256::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The published SHA3-256 values (FIPS 202 and its examples).
    ///
    /// WHY these vectors and not a round trip: a sponge that hashes and then
    /// hashes itself again is self-consistent and wrong, and only a value from
    /// the specification can say which.
    #[test]
    fn sha3_256_matches_the_published_vectors() {
        assert_eq!(
            Sha3_256::digest(b""),
            [
                0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66, 0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61,
                0xd6, 0x62, 0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa, 0x82, 0xd8, 0x0a, 0x4b,
                0x80, 0xf8, 0x43, 0x4a,
            ]
        );
        assert_eq!(
            Sha3_256::digest(b"abc"),
            [
                0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2, 0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3,
                0x90, 0xbd, 0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b, 0x46, 0xbf, 0xe2, 0x45,
                0x11, 0x43, 0x15, 0x32,
            ]
        );
        assert_eq!(
            Sha3_256::digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            ),
            [
                0x41, 0xc0, 0xdb, 0xa2, 0xa9, 0xd6, 0x24, 0x08, 0x49, 0x10, 0x03, 0x76, 0xa8, 0x23,
                0x5e, 0x2c, 0x82, 0xe1, 0xb9, 0x99, 0x8a, 0x99, 0x9e, 0x21, 0xdb, 0x32, 0xdd, 0x97,
                0x49, 0x6d, 0x33, 0x76,
            ]
        );
    }

    /// The published SHAKE vectors for the empty string and for "abc".
    #[test]
    fn shake_matches_the_published_vectors() {
        let mut out = [0u8; 32];

        Shake128::digest(b"", &mut out);
        assert_eq!(
            out,
            [
                0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d, 0x61, 0x60, 0x45, 0x50, 0x76, 0x05,
                0x85, 0x3e, 0xd7, 0x3b, 0x80, 0x93, 0xf6, 0xef, 0xbc, 0x88, 0xeb, 0x1a, 0x6e, 0xac,
                0xfa, 0x66, 0xef, 0x26,
            ]
        );

        Shake128::digest(b"abc", &mut out);
        assert_eq!(
            out,
            [
                0x58, 0x81, 0x09, 0x2d, 0xd8, 0x18, 0xbf, 0x5c, 0xf8, 0xa3, 0xdd, 0xb7, 0x93, 0xfb,
                0xcb, 0xa7, 0x40, 0x97, 0xd5, 0xc5, 0x26, 0xa6, 0xd3, 0x5f, 0x97, 0xb8, 0x33, 0x51,
                0x94, 0x0f, 0x2c, 0xc8,
            ]
        );

        Shake256::digest(b"", &mut out);
        assert_eq!(
            out,
            [
                0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13, 0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e,
                0xeb, 0x24, 0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8, 0x1b, 0x82, 0xb5, 0x0c, 0x27, 0x64,
                0x6e, 0xd5, 0x76, 0x2f,
            ]
        );

        Shake256::digest(b"abc", &mut out);
        assert_eq!(
            out,
            [
                0x48, 0x33, 0x66, 0x60, 0x13, 0x60, 0xa8, 0x77, 0x1c, 0x68, 0x63, 0x08, 0x0c, 0xc4,
                0x11, 0x4d, 0x8d, 0xb4, 0x45, 0x30, 0xf8, 0xf1, 0xe1, 0xee, 0x4f, 0x94, 0xea, 0x37,
                0xe7, 0x8b, 0x57, 0x39,
            ]
        );
    }

    /// A message that is exactly one rate long, and one that is one byte over
    /// it, exercise the block boundary the vectors above do not.
    #[test]
    fn absorption_survives_the_rate_boundary() {
        let mut hasher = Sha3_256::new();
        hasher.update(&[0x61u8; 136]);
        hasher.update(b"a");
        let streamed = hasher.finalize();

        let mut whole = [0x61u8; 137];
        whole[136] = b'a';
        assert_eq!(streamed, Sha3_256::digest(&whole));
    }

    /// The squeezed output of an extendable-output function is a prefix of the
    /// output of a longer squeeze, because the sponge state only advances.
    #[test]
    fn shake_output_is_a_prefix_of_a_longer_squeeze() {
        let mut short = [0u8; 16];
        let mut long = [0u8; 64];
        Shake128::digest(b"interos", &mut short);
        Shake128::digest(b"interos", &mut long);
        assert_eq!(&long[..16], &short[..]);
    }
}
