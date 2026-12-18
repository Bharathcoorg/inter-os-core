// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! ML-DSA (FIPS 204): the three signature parameter sets this repository can
//! verify.
//!
//! WHY THIS FILE EXISTS: the device owns its signature policy, and that policy
//! is allowed to require a post-quantum signature. An algorithm identifier that
//! names a scheme nobody implements is not a verifier, so the identifiers for
//! ML-DSA-65 and ML-DSA-87 were reserved for a verifier that did not exist.
//! This module is that verifier: key generation, signing and verification for
//! ML-DSA-44, ML-DSA-65 and ML-DSA-87, with no dependency outside this crate.
//!
//! WHERE THE ALGORITHMS COME FROM: FIPS 204, transcribed from the published
//! reference implementation. The number-theoretic transform, the rejection
//! samplers, the rounding, the hint encoding and the signing and verification
//! flows are the standard's, and the published NIST/Wycheproof known-answer
//! vectors in `tests/mldsa_wycheproof_kat.rs` pin the bytes against the
//! standard rather than against this implementation.
//!
//! WHAT THIS DOES NOT CLAIM: this is a first-party implementation with
//! published-vector tests behind it. It has no third-party audit and no formal
//! verification behind it, and the repository does not describe it as audited
//! or as a guarantee that the device resists a quantum attack.

use crate::sha3::{Shake128, Shake256};
use crate::zeroize::{zeroize_bytes, Zeroizing};

const N: usize = 256;
const Q: i32 = 8_380_417;
const D: u32 = 13;
const TWO_D: i32 = 1 << D;
const HALF_TWO_D: i32 = 1 << (D - 1);
const T0_B: i32 = HALF_TWO_D;
const T0_BITS: usize = 13;
const INVERSE_256: i32 = 8_347_681;
const ZETA: i64 = 1753;

/// The length of the seed the key generation takes.
pub const ML_DSA_SEED_LEN: usize = 32;
/// The length of the randomizer the signing takes.
pub const ML_DSA_RANDOMIZER_LEN: usize = 32;

pub const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;
pub const ML_DSA_44_SECRET_KEY_LEN: usize = 2560;
pub const ML_DSA_44_SIGNATURE_LEN: usize = 2420;
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
pub const ML_DSA_65_SECRET_KEY_LEN: usize = 4032;
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
pub const ML_DSA_87_SECRET_KEY_LEN: usize = 4896;
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;

/// The largest challenge length any parameter set uses (ML-DSA-87).
const CTILDE_MAX_LEN: usize = 64;
/// The largest packed `w1` any parameter set produces (ML-DSA-87).
const W1_PACKED_MAX_LEN: usize = 8 * 128;

type Poly = [i32; N];
type Vector = [[i32; N]; 8];

/// The powers of the primitive root, in the bit-reversed order the transform
/// consumes them.
const ZETAS: [i32; 256] = {
    let mut powers = [0i32; 256];
    let mut value = 1i64;
    let mut index = 0usize;
    while index < 256 {
        powers[index] = value as i32;
        value = (value * ZETA) % Q as i64;
        index += 1;
    }
    let mut zetas = [0i32; 256];
    let mut index = 1usize;
    while index < 256 {
        zetas[index] = powers[(index as u8).reverse_bits() as usize];
        index += 1;
    }
    zetas
};

/// The parameters of one ML-DSA parameter set (FIPS 204, Table 1).
#[derive(Clone, Copy)]
struct Params {
    k: usize,
    l: usize,
    eta: i32,
    tau: usize,
    beta: i32,
    gamma1: i32,
    gamma2: i32,
    two_gamma2: i32,
    w1_bits: usize,
    ctilde_bytes: usize,
    omega: usize,
    eta_bits: usize,
    z_bits: usize,
    public_key_len: usize,
    secret_key_len: usize,
    signature_len: usize,
}

const P44: Params = Params {
    k: 4,
    l: 4,
    eta: 2,
    tau: 39,
    beta: 78,
    gamma1: 1 << 17,
    gamma2: (Q - 1) / 88,
    two_gamma2: 2 * ((Q - 1) / 88),
    w1_bits: 6,
    ctilde_bytes: 32,
    omega: 80,
    eta_bits: 3,
    z_bits: 18,
    public_key_len: ML_DSA_44_PUBLIC_KEY_LEN,
    secret_key_len: ML_DSA_44_SECRET_KEY_LEN,
    signature_len: ML_DSA_44_SIGNATURE_LEN,
};

const P65: Params = Params {
    k: 6,
    l: 5,
    eta: 4,
    tau: 49,
    beta: 196,
    gamma1: 1 << 19,
    gamma2: (Q - 1) / 32,
    two_gamma2: 2 * ((Q - 1) / 32),
    w1_bits: 4,
    ctilde_bytes: 48,
    omega: 55,
    eta_bits: 4,
    z_bits: 20,
    public_key_len: ML_DSA_65_PUBLIC_KEY_LEN,
    secret_key_len: ML_DSA_65_SECRET_KEY_LEN,
    signature_len: ML_DSA_65_SIGNATURE_LEN,
};

const P87: Params = Params {
    k: 8,
    l: 7,
    eta: 2,
    tau: 60,
    beta: 120,
    gamma1: 1 << 19,
    gamma2: (Q - 1) / 32,
    two_gamma2: 2 * ((Q - 1) / 32),
    w1_bits: 4,
    ctilde_bytes: 64,
    omega: 75,
    eta_bits: 3,
    z_bits: 20,
    public_key_len: ML_DSA_87_PUBLIC_KEY_LEN,
    secret_key_len: ML_DSA_87_SECRET_KEY_LEN,
    signature_len: ML_DSA_87_SIGNATURE_LEN,
};

/// Why a signing or a verification could not be carried out.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MlDsaError {
    /// The context string is longer than the 255 bytes FIPS 204 allows.
    ContextTooLong,
    /// The secret key does not decode.
    InvalidSecretKey,
    /// The signing attempts were exhausted before a signature was produced.
    RejectionSamplingFailed,
}

impl MlDsaError {
    /// A human-readable name for the failure.
    pub const fn name(self) -> &'static str {
        match self {
            MlDsaError::ContextTooLong => "the ML-DSA context is longer than 255 bytes",
            MlDsaError::InvalidSecretKey => "the ML-DSA secret key is malformed",
            MlDsaError::RejectionSamplingFailed => "ML-DSA signing rejection sampling exhausted its attempts",
        }
    }
}

/// A public key: the bytes a verifier needs and nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey<const LEN: usize> {
    bytes: [u8; LEN],
}

impl<const LEN: usize> PublicKey<LEN> {
    /// Wraps key bytes.
    pub const fn from_bytes(bytes: [u8; LEN]) -> Self {
        PublicKey { bytes }
    }

    /// The key's bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

impl<const LEN: usize> AsRef<[u8]> for PublicKey<LEN> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// A secret key: the bytes a signer needs, wiped when the key is dropped.
///
/// WHY there is no `Clone`: a secret that can be cloned is a secret that can
/// acquire a second owner, and the second owner is one more thing that has to
/// be remembered to be wiped. Nothing in this crate clones one.
pub struct SecretKey<const LEN: usize> {
    bytes: [u8; LEN],
}

impl<const LEN: usize> SecretKey<LEN> {
    /// Wraps key bytes.
    pub const fn from_bytes(bytes: [u8; LEN]) -> Self {
        SecretKey { bytes }
    }

    /// The key's bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

impl<const LEN: usize> AsRef<[u8]> for SecretKey<LEN> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl<const LEN: usize> Drop for SecretKey<LEN> {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

/// A signature: the bytes a verifier checks and nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature<const LEN: usize> {
    bytes: [u8; LEN],
}

impl<const LEN: usize> Signature<LEN> {
    /// Wraps signature bytes.
    pub const fn from_bytes(bytes: [u8; LEN]) -> Self {
        Signature { bytes }
    }

    /// The signature's bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

impl<const LEN: usize> AsRef<[u8]> for Signature<LEN> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// Adds two coefficients and returns the standard representative.
///
/// WHY the Euclidean remainder and not `%`: the remainder keeps the sign of
/// the dividend, so a negative operand would leave the coefficient outside
/// `[0, Q)`. The reference works with centred values and canonicalises them
/// before it splits them, and a coefficient that is only congruent to the
/// reference's splits into different high bits, which changes the public key.
fn add_mod(left: i32, right: i32) -> i32 {
    (left as i64 + right as i64).rem_euclid(Q as i64) as i32
}

/// Subtracts two coefficients and returns the standard representative.
fn sub_mod(left: i32, right: i32) -> i32 {
    (left as i64 - right as i64).rem_euclid(Q as i64) as i32
}

/// Multiplies two coefficients and returns the standard representative.
fn mul_mod(left: i32, right: i32) -> i32 {
    (left as i64 * right as i64).rem_euclid(Q as i64) as i32
}

fn negate_mod(value: i32) -> i32 {
    if value == 0 {
        0
    } else {
        Q - value
    }
}

/// The signed representative of a canonical coefficient.
fn centered(value: i32) -> i32 {
    if value <= Q / 2 {
        value
    } else {
        value - Q
    }
}

/// The number-theoretic transform (FIPS 204, Algorithm 41).
fn ntt(poly: &mut Poly) {
    let mut zeta_index = 0usize;
    let mut length = 128usize;
    while length >= 1 {
        let mut start = 0usize;
        while start < N {
            zeta_index += 1;
            let zeta = ZETAS[zeta_index];
            for index in start..start + length {
                let product = mul_mod(zeta, poly[index + length]);
                poly[index + length] = sub_mod(poly[index], product);
                poly[index] = add_mod(poly[index], product);
            }
            start += 2 * length;
        }
        if length == 1 {
            break;
        }
        length /= 2;
    }
}

/// The inverse transform (FIPS 204, Algorithm 42).
fn inverse_ntt(poly: &mut Poly) {
    let mut zeta_index = 256usize;
    let mut length = 1usize;
    while length <= 128 {
        let mut start = 0usize;
        while start < N {
            zeta_index -= 1;
            let zeta = negate_mod(ZETAS[zeta_index]);
            for index in start..start + length {
                let sum = poly[index];
                let difference = sub_mod(sum, poly[index + length]);
                poly[index] = add_mod(sum, poly[index + length]);
                poly[index + length] = mul_mod(zeta, difference);
            }
            start += 2 * length;
        }
        length *= 2;
    }
    for coefficient in poly.iter_mut() {
        *coefficient = mul_mod(*coefficient, INVERSE_256);
    }
}

fn vector_ntt(vector: &mut Vector, length: usize) {
    for poly in vector.iter_mut().take(length) {
        ntt(poly);
    }
}

fn vector_inverse_ntt(vector: &mut Vector, length: usize) {
    for poly in vector.iter_mut().take(length) {
        inverse_ntt(poly);
    }
}

fn vector_add(left: &Vector, right: &Vector, length: usize) -> Vector {
    let mut result = [[0i32; N]; 8];
    for index in 0..length {
        for coefficient in 0..N {
            result[index][coefficient] = add_mod(left[index][coefficient], right[index][coefficient]);
        }
    }
    result
}

fn vector_sub(left: &Vector, right: &Vector, length: usize) -> Vector {
    let mut result = [[0i32; N]; 8];
    for index in 0..length {
        for coefficient in 0..N {
            result[index][coefficient] = sub_mod(left[index][coefficient], right[index][coefficient]);
        }
    }
    result
}

fn vector_scale(poly: &Vector, scalar: i32, length: usize) -> Vector {
    let mut result = [[0i32; N]; 8];
    for index in 0..length {
        for coefficient in 0..N {
            result[index][coefficient] = mul_mod(poly[index][coefficient], scalar);
        }
    }
    result
}

/// Multiplies one polynomial by every polynomial of a vector (FIPS 204, the
/// products `c * s1`, `c * s2`, `c * t0` and `c * (2^d * t1)`).
///
/// WHY this is not a slot-wise product: the challenge is a single polynomial,
/// and every element of the secret vector is multiplied by that one
/// polynomial. Multiplying slot by slot would leave every element but the
/// first one zero.
/// WHY the result is a `Zeroizing`: the vector holds the secret vector `s1`,
/// `s2` or `t0` scaled by the challenge, and a copy of it that outlives the
/// scope would stay in the stack frame after the signature is done. The
/// wrapper wipes it on every way out of the scope, including the error path.
fn vector_mul_by_poly(poly: &Poly, vector: &Vector, length: usize) -> Zeroizing<Vector> {
    let mut result = [[0i32; N]; 8];
    for index in 0..length {
        for coefficient in 0..N {
            result[index][coefficient] = mul_mod(poly[coefficient], vector[index][coefficient]);
        }
    }
    Zeroizing::new(result)
}

fn vector_dot(left: &Vector, right: &Vector, length: usize) -> Poly {
    let mut result = [0i32; N];
    for index in 0..length {
        for coefficient in 0..N {
            result[coefficient] = add_mod(
                result[coefficient],
                mul_mod(left[index][coefficient], right[index][coefficient]),
            );
        }
    }
    result
}

/// A SHAKE128 output stream that yields bytes on demand.
///
/// WHY a stream and not a digest: the rejection samplers need an unbounded
/// number of bytes, and a fixed-length digest cannot promise one. A stream
/// that ran out would make the sampler fail, and a signature that fails to be
/// produced because the hash ran short is a denial of service, not a
/// rejection.
struct Xof128 {
    squeezer: Shake128,
    block: [u8; 168],
    position: usize,
}

impl Xof128 {
    fn new(input: &[u8]) -> Self {
        let mut squeezer = Shake128::new();
        squeezer.update(input);
        Xof128 {
            squeezer,
            block: [0u8; 168],
            position: 168,
        }
    }

    fn next_byte(&mut self) -> u8 {
        if self.position == self.block.len() {
            self.squeezer.squeeze(&mut self.block);
            self.position = 0;
        }
        let byte = self.block[self.position];
        self.position += 1;
        byte
    }
}

impl Drop for Xof128 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.block);
    }
}

/// A SHAKE256 output stream that yields bytes on demand.
struct Xof256 {
    squeezer: Shake256,
    block: [u8; 136],
    position: usize,
}

impl Xof256 {
    fn new(input: &[u8]) -> Self {
        let mut squeezer = Shake256::new();
        squeezer.update(input);
        Xof256 {
            squeezer,
            block: [0u8; 136],
            position: 136,
        }
    }

    fn next_byte(&mut self) -> u8 {
        if self.position == self.block.len() {
            self.squeezer.squeeze(&mut self.block);
            self.position = 0;
        }
        let byte = self.block[self.position];
        self.position += 1;
        byte
    }
}

impl Drop for Xof256 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.block);
    }
}

/// Samples a polynomial with uniform coefficients in `[0, Q)` (FIPS 204,
/// Algorithm 29).
///
/// WHY the three bytes are read little-endian and masked: the reference
/// implementation packs a candidate as `b0 | b1 << 8 | b2 << 16` and keeps the
/// low twenty-three bits, so a candidate that does not fit in `Q` is refused
/// rather than reduced.
fn sample_ntt_poly(rho: &[u8; 32], row: usize, column: usize) -> Poly {
    let mut input = [0u8; 34];
    input[..32].copy_from_slice(rho);
    input[32] = column as u8;
    input[33] = row as u8;
    let mut stream = Xof128::new(&input);
    let mut poly = [0i32; N];
    let mut count = 0usize;
    while count < N {
        let candidate = (stream.next_byte() as u32)
            | ((stream.next_byte() as u32) << 8)
            | ((stream.next_byte() as u32) << 16);
        let value = candidate & 0x7F_FFFF;
        if value < Q as u32 {
            poly[count] = value as i32;
            count += 1;
        }
    }
    poly
}

/// One row of the matrix `A` (FIPS 204, Algorithm 32).
///
/// WHY a row and not the whole matrix: the matrix is the largest object in
/// the scheme, and the kernel verifies signatures on a small stack. Computing
/// one row at a time keeps the peak working set at one row.
fn matrix_row(rho: &[u8; 32], row: usize, params: &Params) -> Vector {
    let mut polynomials = [[0i32; N]; 8];
    for column in 0..params.l {
        polynomials[column] = sample_ntt_poly(rho, row, column);
    }
    polynomials
}

/// The product `A * v`.
///
/// WHY the result is a `Zeroizing`: the vector is the secret one multiplied by
/// the public matrix, and a copy of it that outlives the scope would stay in
/// the stack frame after the signature is done.
fn matrix_vector_mul(rho: &[u8; 32], vector: &Vector, params: &Params) -> Zeroizing<Vector> {
    let mut result = [[0i32; N]; 8];
    for row in 0..params.k {
        let polynomials = matrix_row(rho, row, params);
        result[row] = vector_dot(&polynomials, vector, params.l);
    }
    Zeroizing::new(result)
}

/// Samples a polynomial with coefficients in `[-eta, eta]` (FIPS 204,
/// Algorithm 8 and Algorithm 9).
///
/// WHY the nibbles are read in this order and not the bytes: the reference
/// implementation takes the low nibble of a byte before the high one, and the
/// published vectors depend on that order.
fn sample_eta_poly(seed: &[u8; 64], eta: i32, nonce: u16) -> Poly {
    let mut input = Zeroizing::new([0u8; 66]);
    input[..64].copy_from_slice(seed);
    input[64..66].copy_from_slice(&nonce.to_le_bytes());
    let mut stream = Xof256::new(input.as_slice());
    let mut poly = [0i32; N];
    let mut count = 0usize;
    while count < N {
        let byte = stream.next_byte();
        let low = byte & 0x0F;
        let high = byte >> 4;
        if eta == 2 {
            if low < 15 {
                poly[count] = 2 - (low % 5) as i32;
                count += 1;
            }
            if count < N && high < 15 {
                poly[count] = 2 - (high % 5) as i32;
                count += 1;
            }
        } else {
            if low < 9 {
                poly[count] = 4 - low as i32;
                count += 1;
            }
            if count < N && high < 9 {
                poly[count] = 4 - high as i32;
                count += 1;
            }
        }
    }
    poly
}

/// Expands a vector of short polynomials (FIPS 204, Algorithm 33).
///
/// WHY the result is a `Zeroizing`: this vector IS the secret `s1` or `s2`, and
/// it must never exist unwrapped, even for the moment between this function
/// returning and the caller owning it.
fn expand_s(seed: &[u8; 64], eta: i32, count: usize, base: u16) -> Zeroizing<Vector> {
    let mut vector = [[0i32; N]; 8];
    for index in 0..count {
        vector[index] = sample_eta_poly(seed, eta, base + index as u16);
    }
    Zeroizing::new(vector)
}

/// Samples the challenge polynomial with `tau` non-zero coefficients
/// (FIPS 204, Algorithm 30).
///
/// WHY the signs come from the first eight bytes: the reference implementation
/// reads a 64-bit little-endian sign word out of the head of the stream and
/// consumes one bit per placed coefficient, and the coefficients themselves are
/// drawn from the same stream with a rejection test.
fn sample_challenge(challenge: &[u8], tau: usize) -> Poly {
    let mut stream = Xof256::new(challenge);
    let mut signs: u64 = 0;
    for index in 0..8 {
        signs |= (stream.next_byte() as u64) << (8 * index);
    }
    let mut poly = [0i32; N];
    for index in (N - tau)..N {
        let mut byte = stream.next_byte();
        while byte as usize > index {
            byte = stream.next_byte();
        }
        let selected = byte as usize;
        poly[index] = poly[selected];
        poly[selected] = if signs & 1 == 0 { 1 } else { Q - 1 };
        signs >>= 1;
    }
    poly
}

/// Samples a polynomial with coefficients in `[-(gamma1 - 1), gamma1]`
/// (FIPS 204, Algorithm 34).
fn sample_gamma1_poly(seed: &[u8; 64], nonce: u16, params: &Params) -> Poly {
    let mut input = Zeroizing::new([0u8; 66]);
    input[..64].copy_from_slice(seed);
    input[64..66].copy_from_slice(&nonce.to_le_bytes());
    let mut stream = Xof256::new(input.as_slice());
    let byte_len = N * params.z_bits / 8;
    let mut bytes = Zeroizing::new([0u8; 640]);
    stream.squeezer.squeeze(&mut bytes[..byte_len]);
    unpack_signed_poly(&bytes[..byte_len], params.z_bits, params.gamma1)
}

/// The mask vector `y` (FIPS 204, Algorithm 35).
///
/// WHY the result is a `Zeroizing`: the mask is derived from the secret seed,
/// and the vector the signer adds to the message is the mask itself.
fn expand_mask(seed: &[u8; 64], nonce_base: u16, params: &Params) -> Zeroizing<Vector> {
    let mut vector = [[0i32; N]; 8];
    for index in 0..params.l {
        vector[index] = sample_gamma1_poly(seed, nonce_base + index as u16, params);
    }
    Zeroizing::new(vector)
}

/// Unpacks little-endian bit fields.
fn unpack_bits(bytes: &[u8], bits: usize) -> [u32; N] {
    let mut values = Zeroizing::new([0u32; N]);
    for (index, value) in values.iter_mut().enumerate() {
        let base = index * bits;
        let mut result = 0u32;
        for bit in 0..bits {
            let position = base + bit;
            if bytes[position / 8] & (1 << (position % 8)) != 0 {
                result |= 1 << bit;
            }
        }
        *value = result;
    }
    *values
}

/// Packs little-endian bit fields.
fn pack_bits(values: &[u32], bits: usize, output: &mut [u8]) {
    for byte in output.iter_mut() {
        *byte = 0;
    }
    for (index, value) in values.iter().enumerate() {
        let base = index * bits;
        for bit in 0..bits {
            if value & (1 << bit) != 0 {
                let position = base + bit;
                output[position / 8] |= 1 << (position % 8);
            }
        }
    }
}

fn pack_unsigned_poly(poly: &Poly, bits: usize, output: &mut [u8]) {
    let values: [u32; N] = core::array::from_fn(|index| poly[index] as u32);
    pack_bits(&values, bits, output);
}

fn pack_signed_poly(poly: &Poly, bits: usize, upper: i32, output: &mut [u8]) {
    // The packed output is returned to the caller as the signature or secret
    // key. This temporary representation has the same secrecy and is wiped.
    let values = Zeroizing::new(core::array::from_fn::<_, N, _>(|index| {
        (upper - poly[index]) as u32
    }));
    pack_bits(values.as_slice(), bits, output);
}

fn unpack_unsigned_poly(bytes: &[u8], bits: usize) -> Poly {
    let values = unpack_bits(bytes, bits);
    core::array::from_fn(|index| values[index] as i32)
}

fn unpack_signed_poly(bytes: &[u8], bits: usize, upper: i32) -> Poly {
    let values = unpack_bits(bytes, bits);
    core::array::from_fn(|index| upper - values[index] as i32)
}

/// Splits a coefficient into its high and low parts (FIPS 204, Algorithm 9).
///
/// WHY the ceiling and not the nearest: the reference implementation takes
/// `a1 = (a + 2^(D-1) - 1) >> D`, and the public key depends on that exact
/// rounding.
fn power2round(value: i32) -> (i32, i32) {
    let high = (value + HALF_TWO_D - 1) >> D;
    let low = value - (high << D);
    (high, low)
}

/// Splits a coefficient into its high and low parts (FIPS 204, Algorithm 36).
///
/// WHY the generic split and not the round-3 shortcut: the standard splits
/// every coefficient against `2 * gamma2`, whichever parameter set is in use.
/// The round-3 shortcut only reproduced the split for one `gamma2`, and a
/// signature whose `w1` differs in a single bit has a different challenge and
/// therefore a different signature.
fn decompose(value: i32, params: &Params) -> (i32, i32) {
    let residue = value.rem_euclid(Q);
    let mut low = residue.rem_euclid(params.two_gamma2);
    if low > params.gamma2 {
        low -= params.two_gamma2;
    }
    if residue - low == Q - 1 {
        (0, low - 1)
    } else {
        ((residue - low) / params.two_gamma2, low)
    }
}

/// The high part of a coefficient (FIPS 204, Algorithm 37).
fn high_bits(value: i32, params: &Params) -> i32 {
    decompose(value, params).0
}

/// The low part of a coefficient (FIPS 204, Algorithm 38).
fn low_bits(value: i32, params: &Params) -> i32 {
    decompose(value, params).1
}

/// Decides whether the high bits change when `correction` is added
/// (FIPS 204, Algorithm 39).
///
/// WHY the comparison and not a threshold: the standard asks whether the two
/// values have different high bits, which is the same question as "did this
/// addition carry into the high part" but expressed in terms the verifier can
/// answer from the reconstructed coefficient alone.
fn make_hint(correction: i32, value: i32, params: &Params) -> bool {
    high_bits(value, params) != high_bits(add_mod(value, correction), params)
}

/// Recovers the high bits with the help of a hint (FIPS 204, Algorithm 40).
fn use_hint(value: i32, hint: bool, params: &Params) -> i32 {
    let (mut high, low) = decompose(value, params);
    if !hint {
        return high;
    }
    let modulus = (Q - 1) / params.two_gamma2;
    if low > 0 {
        high = (high + 1).rem_euclid(modulus);
    } else {
        high = (high - 1).rem_euclid(modulus);
    }
    high
}

fn infinity_norm(poly: &Poly) -> i32 {
    let mut norm = 0i32;
    for coefficient in poly {
        let magnitude = centered(*coefficient).abs();
        if magnitude > norm {
            norm = magnitude;
        }
    }
    norm
}

fn vector_infinity_norm(vector: &Vector, length: usize) -> i32 {
    let mut norm = 0i32;
    for poly in vector.iter().take(length) {
        let value = infinity_norm(poly);
        if value > norm {
            norm = value;
        }
    }
    norm
}

/// The packed length of one `w1` polynomial.
fn w1_poly_len(params: &Params) -> usize {
    N * params.w1_bits / 8
}

fn encode_public_key(rho: &[u8; 32], t1: &Vector, params: &Params, output: &mut [u8]) {
    output[..32].copy_from_slice(rho);
    for index in 0..params.k {
        let start = 32 + index * 320;
        pack_unsigned_poly(&t1[index], 10, &mut output[start..start + 320]);
    }
}

fn decode_public_key(encoded: &[u8], params: &Params) -> ([u8; 32], Vector) {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&encoded[..32]);
    let mut t1 = [[0i32; N]; 8];
    for index in 0..params.k {
        let start = 32 + index * 320;
        t1[index] = unpack_unsigned_poly(&encoded[start..start + 320], 10);
    }
    (rho, t1)
}

fn encode_secret_key(
    rho: &[u8; 32],
    key: &[u8; 32],
    tr: &[u8; 64],
    s1: &Vector,
    s2: &Vector,
    t0: &Vector,
    params: &Params,
    output: &mut [u8],
) {
    output[..32].copy_from_slice(rho);
    output[32..64].copy_from_slice(key);
    output[64..128].copy_from_slice(tr);
    let secret_poly_len = N * params.eta_bits / 8;
    let mut offset = 128usize;
    for index in 0..params.l {
        pack_signed_poly(
            &s1[index],
            params.eta_bits,
            params.eta,
            &mut output[offset..offset + secret_poly_len],
        );
        offset += secret_poly_len;
    }
    for index in 0..params.k {
        pack_signed_poly(
            &s2[index],
            params.eta_bits,
            params.eta,
            &mut output[offset..offset + secret_poly_len],
        );
        offset += secret_poly_len;
    }
    for index in 0..params.k {
        pack_signed_poly(
            &t0[index],
            T0_BITS,
            T0_B,
            &mut output[offset..offset + 416],
        );
        offset += 416;
    }
}

struct DecodedSecretKey {
    rho: [u8; 32],
    key: Zeroizing<[u8; 32]>,
    tr: [u8; 64],
    s1: Zeroizing<Vector>,
    s2: Zeroizing<Vector>,
    t0: Zeroizing<Vector>,
}

impl DecodedSecretKey {
    fn new() -> Self {
        DecodedSecretKey {
            rho: [0u8; 32],
            key: Zeroizing::new([0u8; 32]),
            tr: [0u8; 64],
            s1: Zeroizing::new([[0i32; N]; 8]),
            s2: Zeroizing::new([[0i32; N]; 8]),
            t0: Zeroizing::new([[0i32; N]; 8]),
        }
    }
}

fn decode_secret_key(encoded: &[u8], params: &Params) -> Result<DecodedSecretKey, MlDsaError> {
    if encoded.len() != params.secret_key_len {
        return Err(MlDsaError::InvalidSecretKey);
    }
    // Construct the guards before copying any secret. A non-canonical s1/s2
    // returns an error after partial decoding, and dropping this value wipes
    // both the partially decoded polynomials and the key seed on that path.
    let mut decoded = DecodedSecretKey::new();
    decoded.rho.copy_from_slice(&encoded[..32]);
    decoded.key.copy_from_slice(&encoded[32..64]);
    decoded.tr.copy_from_slice(&encoded[64..128]);
    let secret_poly_len = N * params.eta_bits / 8;
    let mut offset = 128usize;
    for index in 0..params.l {
        decoded.s1[index] = unpack_signed_poly(
            &encoded[offset..offset + secret_poly_len],
            params.eta_bits,
            params.eta,
        );
        if decoded.s1[index].iter().any(|value| value.abs() > params.eta) {
            return Err(MlDsaError::InvalidSecretKey);
        }
        offset += secret_poly_len;
    }
    for index in 0..params.k {
        decoded.s2[index] = unpack_signed_poly(
            &encoded[offset..offset + secret_poly_len],
            params.eta_bits,
            params.eta,
        );
        if decoded.s2[index].iter().any(|value| value.abs() > params.eta) {
            return Err(MlDsaError::InvalidSecretKey);
        }
        offset += secret_poly_len;
    }
    for index in 0..params.k {
        decoded.t0[index] = unpack_signed_poly(&encoded[offset..offset + 416], T0_BITS, T0_B);
        offset += 416;
    }
    Ok(decoded)
}

fn encode_w1(w1: &Vector, params: &Params, output: &mut [u8]) {
    let poly_len = w1_poly_len(params);
    for index in 0..params.k {
        pack_unsigned_poly(
            &w1[index],
            params.w1_bits,
            &mut output[index * poly_len..(index + 1) * poly_len],
        );
    }
}

/// Encodes the signature `c || z || h` (FIPS 204, Algorithm 22).
///
/// WHY the hint counts are cumulative: the standard writes, for each
/// polynomial, the number of hint indices written so far, and a decoder that
/// read per-polynomial counts would place the indices in the wrong
/// polynomials.
fn encode_signature(
    challenge: &[u8],
    z: &Vector,
    hint: &[[bool; N]; 8],
    params: &Params,
    output: &mut [u8],
) {
    output[..params.ctilde_bytes].copy_from_slice(challenge);
    let z_poly_len = N * params.z_bits / 8;
    let mut offset = params.ctilde_bytes;
    for index in 0..params.l {
        pack_signed_poly(
            &z[index],
            params.z_bits,
            params.gamma1,
            &mut output[offset..offset + z_poly_len],
        );
        offset += z_poly_len;
    }
    for byte in output[offset..].iter_mut() {
        *byte = 0;
    }
    let mut count = 0usize;
    for index in 0..params.k {
        for coefficient in 0..N {
            if hint[index][coefficient] {
                output[offset + count] = coefficient as u8;
                count += 1;
            }
        }
        output[offset + params.omega + index] = count as u8;
    }
}

/// Decodes the signature `c || z || h` (FIPS 204, Algorithm 23).
///
/// WHY a malformed hint is refused: the standard requires the indices of one
/// polynomial to increase strictly and the unused index bytes to be zero, so
/// that two signatures cannot encode the same hint in two ways.
fn decode_signature(
    encoded: &[u8],
    params: &Params,
) -> Option<(Vector, [[bool; N]; 8])> {
    if encoded.len() != params.signature_len {
        return None;
    }
    let z_poly_len = N * params.z_bits / 8;
    let mut offset = params.ctilde_bytes;
    let mut z = [[0i32; N]; 8];
    for index in 0..params.l {
        z[index] = unpack_signed_poly(
            &encoded[offset..offset + z_poly_len],
            params.z_bits,
            params.gamma1,
        );
        offset += z_poly_len;
    }
    let hint_start = offset;
    let mut hint = [[false; N]; 8];
    let mut previous = 0usize;
    for index in 0..params.k {
        let boundary = encoded[hint_start + params.omega + index] as usize;
        if boundary < previous || boundary > params.omega {
            return None;
        }
        for position in previous..boundary {
            if position > previous && encoded[hint_start + position] <= encoded[hint_start + position - 1]
            {
                return None;
            }
            hint[index][encoded[hint_start + position] as usize] = true;
        }
        previous = boundary;
    }
    for position in previous..params.omega {
        if encoded[hint_start + position] != 0 {
            return None;
        }
    }
    Some((z, hint))
}

/// The key generation (FIPS 204, Algorithm 6).
///
/// WHY the seed is expanded with `K` and `L` appended: the standard binds the
/// parameter set into the seed, so a seed cannot be reused across parameter
/// sets to produce a key that looks like another set's key.
fn keygen_internal(
    seed: &[u8; 32],
    params: &Params,
    public_key: &mut [u8],
    secret_key: &mut [u8],
) {
    let mut seed_input = Zeroizing::new([0u8; 34]);
    seed_input[..32].copy_from_slice(seed);
    seed_input[32] = params.k as u8;
    seed_input[33] = params.l as u8;
    let mut expanded = Zeroizing::new([0u8; 128]);
    Shake256::digest(seed_input.as_slice(), expanded.as_mut_slice());
    let mut rho = [0u8; 32];
    let mut rho_prime = Zeroizing::new([0u8; 64]);
    let mut key = Zeroizing::new([0u8; 32]);
    rho.copy_from_slice(&expanded[..32]);
    rho_prime.copy_from_slice(&expanded[32..96]);
    key.copy_from_slice(&expanded[96..128]);

    let s1 = expand_s(&rho_prime, params.eta, params.l, 0);
    let s2 = expand_s(
        &rho_prime,
        params.eta,
        params.k,
        params.l as u16,
    );

    let mut s1_hat = Zeroizing::new(*s1);
    vector_ntt(&mut s1_hat, params.l);
    let mut t = matrix_vector_mul(&rho, &s1_hat, params);
    vector_inverse_ntt(&mut t, params.k);
    let t = Zeroizing::new(vector_add(&t, &s2, params.k));

    let mut t1 = [[0i32; N]; 8];
    let mut t0 = Zeroizing::new([[0i32; N]; 8]);
    for index in 0..params.k {
        for coefficient in 0..N {
            let (high, low) = power2round(t[index][coefficient]);
            t1[index][coefficient] = high;
            t0[index][coefficient] = low;
        }
    }

    encode_public_key(&rho, &t1, params, public_key);
    let mut tr = [0u8; 64];
    Shake256::digest(public_key, &mut tr);
    encode_secret_key(&rho, &key, &tr, &s1, &s2, &t0, params, secret_key);
}

/// The signing (FIPS 204, Algorithm 8).
///
/// WHY the low bits are taken after the subtraction: the standard computes
/// `r0 = LowBits(w - c*s2)`, not `LowBits(w) - c*s2`. The two differ whenever
/// the subtraction carries into the high part, and the difference changes the
/// rejection decision and therefore the signature.
fn sign_internal(
    secret_key: &[u8],
    message: &[u8],
    context: &[u8],
    randomizer: &[u8; 32],
    params: &Params,
    output: &mut [u8],
) -> Result<(), MlDsaError> {
    if context.len() > 255 {
        return Err(MlDsaError::ContextTooLong);
    }
    let DecodedSecretKey {
        rho,
        key,
        tr,
        s1,
        s2,
        t0,
    } = decode_secret_key(secret_key, params)?;

    let mut mu_hasher = Shake256::new();
    mu_hasher.update(&tr);
    mu_hasher.update(&[0u8]);
    mu_hasher.update(&[context.len() as u8]);
    mu_hasher.update(context);
    mu_hasher.update(message);
    let mut mu = Zeroizing::new([0u8; 64]);
    mu_hasher.finalize(mu.as_mut_slice());

    let mut rho_hasher = Shake256::new();
    rho_hasher.update(key.as_slice());
    rho_hasher.update(randomizer);
    rho_hasher.update(mu.as_slice());
    let mut rho_prime = Zeroizing::new([0u8; 64]);
    rho_hasher.finalize(rho_prime.as_mut_slice());

    let mut s1_hat = Zeroizing::new(*s1);
    let mut s2_hat = Zeroizing::new(*s2);
    let mut t0_hat = Zeroizing::new(*t0);
    vector_ntt(&mut s1_hat, params.l);
    vector_ntt(&mut s2_hat, params.k);
    vector_ntt(&mut t0_hat, params.k);

    let mut attempt = 0u32;
    loop {
        let nonce_base = (attempt as u16).wrapping_mul(params.l as u16);
        attempt += 1;
        if attempt > 1000 {
            return Err(MlDsaError::RejectionSamplingFailed);
        }

        let y = expand_mask(&rho_prime, nonce_base, params);
        let mut y_hat = Zeroizing::new(*y);
        vector_ntt(&mut y_hat, params.l);
        let mut w = matrix_vector_mul(&rho, &y_hat, params);
        vector_inverse_ntt(&mut w, params.k);

        let mut w1 = Zeroizing::new([[0i32; N]; 8]);
        for index in 0..params.k {
            for coefficient in 0..N {
                w1[index][coefficient] = high_bits(w[index][coefficient], params);
            }
        }

        let mut w1_packed = Zeroizing::new([0u8; W1_PACKED_MAX_LEN]);
        let w1_len = params.k * w1_poly_len(params);
        encode_w1(&w1, params, &mut w1_packed[..w1_len]);

        let mut challenge_hasher = Shake256::new();
        challenge_hasher.update(mu.as_slice());
        challenge_hasher.update(&w1_packed[..w1_len]);
        let mut challenge = Zeroizing::new([0u8; CTILDE_MAX_LEN]);
        challenge_hasher.finalize(&mut challenge[..params.ctilde_bytes]);

        let c = sample_challenge(&challenge[..params.ctilde_bytes], params.tau);
        let mut c_hat = c;
        ntt(&mut c_hat);

        let mut cs1 = vector_mul_by_poly(&c_hat, &s1_hat, params.l);
        vector_inverse_ntt(&mut cs1, params.l);
        let mut z = Zeroizing::new(vector_add(&y, &cs1, params.l));
        // WHY centre before packing: the standard encodes `z` as `gamma1 - z` on the
        // centred representative, so a canonical residue would be packed as a
        // different value than the reference produces.
        for poly in z.iter_mut().take(params.l) {
            for coefficient in poly.iter_mut() {
                *coefficient = centered(*coefficient);
            }
        }
        if vector_infinity_norm(&z, params.l) >= params.gamma1 - params.beta {
            continue;
        }

        let mut cs2 = vector_mul_by_poly(&c_hat, &s2_hat, params.k);
        vector_inverse_ntt(&mut cs2, params.k);
        let mut w_minus_cs2 = Zeroizing::new([[0i32; N]; 8]);
        let mut r0 = Zeroizing::new([[0i32; N]; 8]);
        for index in 0..params.k {
            for coefficient in 0..N {
                let difference = sub_mod(w[index][coefficient], cs2[index][coefficient]);
                w_minus_cs2[index][coefficient] = difference;
                r0[index][coefficient] = low_bits(difference, params);
            }
        }
        if vector_infinity_norm(&r0, params.k) >= params.gamma2 - params.beta {
            continue;
        }

        let mut ct0 = vector_mul_by_poly(&c_hat, &t0_hat, params.k);
        vector_inverse_ntt(&mut ct0, params.k);
        if vector_infinity_norm(&ct0, params.k) >= params.gamma2 {
            continue;
        }

        let mut hint = [[false; N]; 8];
        let mut weight = 0usize;
        for index in 0..params.k {
            for coefficient in 0..N {
                let h_r = add_mod(w_minus_cs2[index][coefficient], ct0[index][coefficient]);
                if make_hint(negate_mod(ct0[index][coefficient]), h_r, params) {
                    hint[index][coefficient] = true;
                    weight += 1;
                }
            }
        }
        if weight > params.omega {
            continue;
        }

        encode_signature(&challenge[..params.ctilde_bytes], &z, &hint, params, output);
        return Ok(());
    }
}


/// The verification (FIPS 204, Algorithm 8).
fn verify_internal(
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
    params: &Params,
) -> bool {
    if public_key.len() != params.public_key_len || signature.len() != params.signature_len {
        return false;
    }
    if context.len() > 255 {
        return false;
    }
    let (rho, t1) = decode_public_key(public_key, params);
    let Some((z, hint)) = decode_signature(signature, params) else {
        return false;
    };
    if vector_infinity_norm(&z, params.l) >= params.gamma1 - params.beta {
        return false;
    }

    let mut tr = [0u8; 64];
    Shake256::digest(public_key, &mut tr);
    let mut mu_hasher = Shake256::new();
    mu_hasher.update(&tr);
    mu_hasher.update(&[0u8]);
    mu_hasher.update(&[context.len() as u8]);
    mu_hasher.update(context);
    mu_hasher.update(message);
    let mut mu = [0u8; 64];
    mu_hasher.finalize(&mut mu);

    let mut z_hat = z;
    vector_ntt(&mut z_hat, params.l);
    let az = matrix_vector_mul(&rho, &z_hat, params);

    let mut c = sample_challenge(&signature[..params.ctilde_bytes], params.tau);
    ntt(&mut c);

    let mut t1_scaled = vector_scale(&t1, TWO_D, params.k);
    vector_ntt(&mut t1_scaled, params.k);
    let ct1 = vector_mul_by_poly(&c, &t1_scaled, params.k);
    let mut w = vector_sub(&az, &ct1, params.k);
    vector_inverse_ntt(&mut w, params.k);

    let mut w1 = [[0i32; N]; 8];
    for index in 0..params.k {
        for coefficient in 0..N {
            w1[index][coefficient] =
                use_hint(w[index][coefficient], hint[index][coefficient], params);
        }
    }

    let mut w1_packed = [0u8; W1_PACKED_MAX_LEN];
    let w1_len = params.k * w1_poly_len(params);
    encode_w1(&w1, params, &mut w1_packed[..w1_len]);

    let mut challenge_hasher = Shake256::new();
    challenge_hasher.update(&mu);
    challenge_hasher.update(&w1_packed[..w1_len]);
    let mut expected = [0u8; CTILDE_MAX_LEN];
    challenge_hasher.finalize(&mut expected[..params.ctilde_bytes]);
    expected[..params.ctilde_bytes] == signature[..params.ctilde_bytes]
}

/// Generates an ML-DSA-44 key pair from a seed.
pub fn ml_dsa_44_keygen(
    seed: &[u8; ML_DSA_SEED_LEN],
) -> Result<
    (
        PublicKey<ML_DSA_44_PUBLIC_KEY_LEN>,
        SecretKey<ML_DSA_44_SECRET_KEY_LEN>,
    ),
    MlDsaError,
> {
    let mut public_key = [0u8; ML_DSA_44_PUBLIC_KEY_LEN];
    let mut secret_key = [0u8; ML_DSA_44_SECRET_KEY_LEN];
    keygen_internal(seed, &P44, &mut public_key, &mut secret_key);
    Ok((
        PublicKey::from_bytes(public_key),
        SecretKey::from_bytes(secret_key),
    ))
}

/// Generates an ML-DSA-65 key pair from a seed.
pub fn ml_dsa_65_keygen(
    seed: &[u8; ML_DSA_SEED_LEN],
) -> Result<
    (
        PublicKey<ML_DSA_65_PUBLIC_KEY_LEN>,
        SecretKey<ML_DSA_65_SECRET_KEY_LEN>,
    ),
    MlDsaError,
> {
    let mut public_key = [0u8; ML_DSA_65_PUBLIC_KEY_LEN];
    let mut secret_key = [0u8; ML_DSA_65_SECRET_KEY_LEN];
    keygen_internal(seed, &P65, &mut public_key, &mut secret_key);
    Ok((
        PublicKey::from_bytes(public_key),
        SecretKey::from_bytes(secret_key),
    ))
}

/// Generates an ML-DSA-87 key pair from a seed.
pub fn ml_dsa_87_keygen(
    seed: &[u8; ML_DSA_SEED_LEN],
) -> Result<
    (
        PublicKey<ML_DSA_87_PUBLIC_KEY_LEN>,
        SecretKey<ML_DSA_87_SECRET_KEY_LEN>,
    ),
    MlDsaError,
> {
    let mut public_key = [0u8; ML_DSA_87_PUBLIC_KEY_LEN];
    let mut secret_key = [0u8; ML_DSA_87_SECRET_KEY_LEN];
    keygen_internal(seed, &P87, &mut public_key, &mut secret_key);
    Ok((
        PublicKey::from_bytes(public_key),
        SecretKey::from_bytes(secret_key),
    ))
}

/// Signs a message with an ML-DSA-44 secret key.
pub fn ml_dsa_44_sign(
    secret_key: &SecretKey<ML_DSA_44_SECRET_KEY_LEN>,
    message: &[u8],
    context: &[u8],
    randomizer: &[u8; ML_DSA_RANDOMIZER_LEN],
) -> Result<Signature<ML_DSA_44_SIGNATURE_LEN>, MlDsaError> {
    let mut signature = [0u8; ML_DSA_44_SIGNATURE_LEN];
    sign_internal(
        secret_key.as_slice(),
        message,
        context,
        randomizer,
        &P44,
        &mut signature,
    )?;
    Ok(Signature::from_bytes(signature))
}

/// Signs a message with an ML-DSA-65 secret key.
pub fn ml_dsa_65_sign(
    secret_key: &SecretKey<ML_DSA_65_SECRET_KEY_LEN>,
    message: &[u8],
    context: &[u8],
    randomizer: &[u8; ML_DSA_RANDOMIZER_LEN],
) -> Result<Signature<ML_DSA_65_SIGNATURE_LEN>, MlDsaError> {
    let mut signature = [0u8; ML_DSA_65_SIGNATURE_LEN];
    sign_internal(
        secret_key.as_slice(),
        message,
        context,
        randomizer,
        &P65,
        &mut signature,
    )?;
    Ok(Signature::from_bytes(signature))
}

/// Signs a message with an ML-DSA-87 secret key.
pub fn ml_dsa_87_sign(
    secret_key: &SecretKey<ML_DSA_87_SECRET_KEY_LEN>,
    message: &[u8],
    context: &[u8],
    randomizer: &[u8; ML_DSA_RANDOMIZER_LEN],
) -> Result<Signature<ML_DSA_87_SIGNATURE_LEN>, MlDsaError> {
    let mut signature = [0u8; ML_DSA_87_SIGNATURE_LEN];
    sign_internal(
        secret_key.as_slice(),
        message,
        context,
        randomizer,
        &P87,
        &mut signature,
    )?;
    Ok(Signature::from_bytes(signature))
}

/// Signs a message with the deterministic randomizer of thirty-two zero bytes.
pub fn ml_dsa_44_sign_deterministic(
    secret_key: &SecretKey<ML_DSA_44_SECRET_KEY_LEN>,
    message: &[u8],
    context: &[u8],
) -> Result<Signature<ML_DSA_44_SIGNATURE_LEN>, MlDsaError> {
    ml_dsa_44_sign(secret_key, message, context, &[0u8; ML_DSA_RANDOMIZER_LEN])
}

/// Signs a message with the deterministic randomizer of thirty-two zero bytes.
pub fn ml_dsa_65_sign_deterministic(
    secret_key: &SecretKey<ML_DSA_65_SECRET_KEY_LEN>,
    message: &[u8],
    context: &[u8],
) -> Result<Signature<ML_DSA_65_SIGNATURE_LEN>, MlDsaError> {
    ml_dsa_65_sign(secret_key, message, context, &[0u8; ML_DSA_RANDOMIZER_LEN])
}

/// Signs a message with the deterministic randomizer of thirty-two zero bytes.
pub fn ml_dsa_87_sign_deterministic(
    secret_key: &SecretKey<ML_DSA_87_SECRET_KEY_LEN>,
    message: &[u8],
    context: &[u8],
) -> Result<Signature<ML_DSA_87_SIGNATURE_LEN>, MlDsaError> {
    ml_dsa_87_sign(secret_key, message, context, &[0u8; ML_DSA_RANDOMIZER_LEN])
}

/// Verifies an ML-DSA-44 signature.
pub fn ml_dsa_44_verify(
    public_key: &PublicKey<ML_DSA_44_PUBLIC_KEY_LEN>,
    message: &[u8],
    context: &[u8],
    signature: impl AsRef<[u8]>,
) -> bool {
    verify_internal(
        public_key.as_slice(),
        message,
        context,
        signature.as_ref(),
        &P44,
    )
}

/// Verifies an ML-DSA-65 signature.
pub fn ml_dsa_65_verify(
    public_key: &PublicKey<ML_DSA_65_PUBLIC_KEY_LEN>,
    message: &[u8],
    context: &[u8],
    signature: impl AsRef<[u8]>,
) -> bool {
    verify_internal(
        public_key.as_slice(),
        message,
        context,
        signature.as_ref(),
        &P65,
    )
}

/// Verifies an ML-DSA-87 signature.
pub fn ml_dsa_87_verify(
    public_key: &PublicKey<ML_DSA_87_PUBLIC_KEY_LEN>,
    message: &[u8],
    context: &[u8],
    signature: impl AsRef<[u8]>,
) -> bool {
    verify_internal(
        public_key.as_slice(),
        message,
        context,
        signature.as_ref(),
        &P87,
    )
}

/// The envelope verifier for ML-DSA-65.
#[cfg(feature = "alloc")]
pub struct MlDsa65Verifier {
    key_id: [u8; 32],
    public_key: PublicKey<ML_DSA_65_PUBLIC_KEY_LEN>,
}

#[cfg(feature = "alloc")]
impl MlDsa65Verifier {
    /// Binds a key identifier to the public key it names.
    pub const fn new(key_id: [u8; 32], public_key: PublicKey<ML_DSA_65_PUBLIC_KEY_LEN>) -> Self {
        MlDsa65Verifier { key_id, public_key }
    }
}

#[cfg(feature = "alloc")]
impl crate::envelope::SignatureVerifier for MlDsa65Verifier {
    fn verify(
        &self,
        algorithm: crate::envelope::SignatureAlgorithm,
        key_id: &[u8; 32],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        algorithm == crate::envelope::SignatureAlgorithm::MlDsa65
            && key_id == &self.key_id
            && signature.len() == ML_DSA_65_SIGNATURE_LEN
            && ml_dsa_65_verify(&self.public_key, message, &[], signature)
    }
}

/// The envelope verifier for ML-DSA-87.
#[cfg(feature = "alloc")]
pub struct MlDsa87Verifier {
    key_id: [u8; 32],
    public_key: PublicKey<ML_DSA_87_PUBLIC_KEY_LEN>,
}

#[cfg(feature = "alloc")]
impl MlDsa87Verifier {
    /// Binds a key identifier to the public key it names.
    pub const fn new(key_id: [u8; 32], public_key: PublicKey<ML_DSA_87_PUBLIC_KEY_LEN>) -> Self {
        MlDsa87Verifier { key_id, public_key }
    }
}

#[cfg(feature = "alloc")]
impl crate::envelope::SignatureVerifier for MlDsa87Verifier {
    fn verify(
        &self,
        algorithm: crate::envelope::SignatureAlgorithm,
        key_id: &[u8; 32],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        algorithm == crate::envelope::SignatureAlgorithm::MlDsa87
            && key_id == &self.key_id
            && signature.len() == ML_DSA_87_SIGNATURE_LEN
            && ml_dsa_87_verify(&self.public_key, message, &[], signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntt_round_trips() {
        let mut poly = [0i32; N];
        for (index, coefficient) in poly.iter_mut().enumerate() {
            *coefficient = (index * 7919 + 17) as i32;
        }
        let original = poly;
        ntt(&mut poly);
        inverse_ntt(&mut poly);
        assert_eq!(poly, original);
    }

    #[test]
    fn all_parameter_sets_round_trip() {
        let seed = [0x42u8; 32];
        let (public44, secret44) = ml_dsa_44_keygen(&seed).expect("ML-DSA-44 keygen");
        let signature44 =
            ml_dsa_44_sign_deterministic(&secret44, b"interos", b"").expect("ML-DSA-44 sign");
        assert!(ml_dsa_44_verify(&public44, b"interos", b"", &signature44));
        assert!(!ml_dsa_44_verify(&public44, b"other", b"", &signature44));

        let (public65, secret65) = ml_dsa_65_keygen(&seed).expect("ML-DSA-65 keygen");
        let signature65 =
            ml_dsa_65_sign_deterministic(&secret65, b"interos", b"").expect("ML-DSA-65 sign");
        assert!(ml_dsa_65_verify(&public65, b"interos", b"", &signature65));
        assert!(!ml_dsa_65_verify(&public65, b"other", b"", &signature65));

        let (public87, secret87) = ml_dsa_87_keygen(&seed).expect("ML-DSA-87 keygen");
        let signature87 =
            ml_dsa_87_sign_deterministic(&secret87, b"interos", b"").expect("ML-DSA-87 sign");
        assert!(ml_dsa_87_verify(&public87, b"interos", b"", &signature87));
        assert!(!ml_dsa_87_verify(&public87, b"other", b"", &signature87));
    }

    #[test]
    fn context_is_bound_to_the_signature() {
        let seed = [0x24u8; 32];
        let (public_key, secret_key) = ml_dsa_65_keygen(&seed).expect("ML-DSA-65 keygen");
        let signature =
            ml_dsa_65_sign_deterministic(&secret_key, b"message", b"context").expect("sign");
        assert!(ml_dsa_65_verify(&public_key, b"message", b"context", &signature));
        assert!(!ml_dsa_65_verify(&public_key, b"message", b"other", &signature));
        assert_eq!(
            ml_dsa_65_sign_deterministic(&secret_key, b"message", &[0u8; 256]),
            Err(MlDsaError::ContextTooLong)
        );
    }

    #[test]
    fn a_modified_signature_is_refused() {
        let seed = [0x11u8; 32];
        let (public_key, secret_key) = ml_dsa_44_keygen(&seed).expect("ML-DSA-44 keygen");
        let mut signature =
            ml_dsa_44_sign_deterministic(&secret_key, b"message", b"").expect("sign");
        signature.bytes[0] ^= 1;
        assert!(!ml_dsa_44_verify(&public_key, b"message", b"", &signature));
    }

    #[test]
    fn secret_working_buffers_have_scoped_zeroization() {
        // Reading a dropped stack frame to test wipes would be undefined
        // behaviour. The guard's runtime behaviour is tested in zeroize.rs;
        // this callsite contract ensures the secret-owning paths actually use
        // it rather than merely having a correct helper that nobody calls.
        let source = include_str!("mldsa.rs");
        for required in [
            concat!("let mut expanded = ", "Zeroizing::new"),
            concat!("let mut rho_prime = ", "Zeroizing::new"),
            concat!("fn expand_s(seed: &[u8; 64], eta: i32, count: usize, base: u16)", " -> Zeroizing<Vector>"),
            concat!("fn expand_mask(seed: &[u8; 64], nonce_base: u16, params: &Params)", " -> Zeroizing<Vector>"),
            concat!("fn matrix_vector_mul(rho: &[u8; 32], vector: &Vector, params: &Params)", " -> Zeroizing<Vector>"),
            concat!("fn vector_mul_by_poly(poly: &Poly, vector: &Vector, length: usize)", " -> Zeroizing<Vector>"),
            concat!("key: ", "Zeroizing<[u8; 32]>"),
            concat!("let y = ", "expand_mask"),
        ] {
            assert!(
                source.contains(required),
                "missing scoped secret wipe: {required}"
            );
        }
    }
}
