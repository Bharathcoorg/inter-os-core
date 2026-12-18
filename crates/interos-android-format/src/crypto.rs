// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Pure `#![no_std]` Cryptographic Primitives for APK Signature Verification
//!
//! Implements:
//! - Multiprecision modular arithmetic for RSA (up to 4096-bit).
//! - RSASSA-PKCS1-v1_5 and RSASSA-PSS verification with SHA-256 or SHA-512.
//! - NIST P-256 (secp256r1) elliptic curve arithmetic and ECDSA verification with SHA-256.
//! - X.509 SubjectPublicKeyInfo (SPKI) ASN.1 DER parser.

use alloc::vec::Vec;

#[cfg(test)]
std::thread_local! {
    static RSA_MOD_POW_CALLS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_rsa_mod_pow_calls_for_test() {
    RSA_MOD_POW_CALLS.with(|calls| calls.set(0));
}

#[cfg(test)]
pub(crate) fn rsa_mod_pow_calls_for_test() -> usize {
    RSA_MOD_POW_CALLS.with(|calls| calls.get())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedPublicKey {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    EcdsaP256 { x: [u8; 32], y: [u8; 32] },
}

// -----------------------------------------------------------------------------
// Multiprecision Unsigned Integer (BigUint)
// -----------------------------------------------------------------------------

/// Little-endian limb representation (u64 limbs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BigUint {
    pub limbs: Vec<u64>,
}

impl BigUint {
    pub const fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    pub fn from_u64(val: u64) -> Self {
        if val == 0 {
            Self::zero()
        } else {
            let mut limbs = Vec::with_capacity(1);
            limbs.push(val);
            Self { limbs }
        }
    }

    pub fn from_be_bytes(bytes: &[u8]) -> Self {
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

    pub fn to_be_bytes(&self, target_len: usize) -> Vec<u8> {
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

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty() || self.limbs.iter().all(|&l| l == 0)
    }

    pub fn trim(&mut self) {
        while let Some(&0) = self.limbs.last() {
            self.limbs.pop();
        }
    }

    pub fn cmp_val(&self, other: &Self) -> core::cmp::Ordering {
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

    pub fn add_val(&self, other: &Self) -> Self {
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

    pub fn sub_val(&self, other: &Self) -> Option<Self> {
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

    pub fn mul_val(&self, other: &Self) -> Self {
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

    pub fn bit_len(&self) -> usize {
        if self.is_zero() {
            return 0;
        }
        let top = *self.limbs.last().unwrap();
        (self.limbs.len() - 1) * 64 + (64 - top.leading_zeros() as usize)
    }

    pub fn test_bit(&self, bit: usize) -> bool {
        let limb_idx = bit / 64;
        let bit_idx = bit % 64;
        if limb_idx >= self.limbs.len() {
            false
        } else {
            (self.limbs[limb_idx] & (1u64 << bit_idx)) != 0
        }
    }

    pub fn shl1(&mut self) {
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

    pub fn div_rem(&self, divisor: &Self) -> Option<(Self, Self)> {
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

    pub fn rem_val(&self, divisor: &Self) -> Option<Self> {
        self.div_rem(divisor).map(|(_, r)| r)
    }

    pub fn mod_pow(&self, exp: &Self, modulus: &Self) -> Option<Self> {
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

// -----------------------------------------------------------------------------
// RSA Verification
// -----------------------------------------------------------------------------

use sha2::{Digest, Sha256, Sha512};

// WHY 4096 bits: this is the RSA ceiling the module documentation already
// declares. Enforcing it bounds the bit-serial modular arithmetic instead of
// allowing an attacker-controlled modulus to make Ring 0 or acrd do hours of work.
pub(crate) const MAX_RSA_MODULUS_BITS: usize = 4096;
// WHY 64 bits: mod_pow performs one squaring per exponent bit. This ceiling
// bounds that loop while permitting real RSA public exponents other than 65537.
pub(crate) const MAX_RSA_EXPONENT_BITS: usize = 64;
// WHY 1024 bytes: a DER RSA SPKI at the 4096-bit ceiling is much smaller than
// this, so ordinary keys fit while an oversized attacker-controlled DER walk is refused.
pub(crate) const MAX_SPKI_DER_BYTES: usize = 1024;
// WHY 64 KiB: ordinary APK signing certificates and their extensions fit, but
// certificate parsing and SPKI extraction cannot be driven over an enormous DER value.
pub(crate) const MAX_CERTIFICATE_DER_BYTES: usize = 64 * 1024;

fn big_endian_bit_len(bytes: &[u8]) -> Option<usize> {
    let (first_index, first) = bytes.iter().enumerate().find(|(_, byte)| **byte != 0)?;
    let remaining_bits = 8 - first.leading_zeros() as usize;
    (bytes.len() - first_index - 1)
        .checked_mul(8)?
        .checked_add(remaining_bits)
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
    if modulus_bits < 2
        || modulus_bits > MAX_RSA_MODULUS_BITS
        || exponent_bits > MAX_RSA_EXPONENT_BITS
    {
        return false;
    }

    exponent_is_odd_and_at_least_three(e_bytes)
}

fn exponent_is_odd_and_at_least_three(e_bytes: &[u8]) -> bool {
    let Some(first_nonzero) = e_bytes.iter().position(|&byte| byte != 0) else {
        return false;
    };
    let exponent = &e_bytes[first_nonzero..];
    exponent.last().is_some_and(|last| last & 1 == 1)
        && (exponent.len() > 1 || exponent[0] >= 3)
}

/// Hash functions used by the RSA signature schemes in the APK signing block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaHash {
    Sha256,
    Sha512,
}

impl RsaHash {
    pub(crate) const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    fn digest_info(self) -> &'static [u8; 19] {
        match self {
            Self::Sha256 => &SHA256_DIGEST_INFO,
            Self::Sha512 => &SHA512_DIGEST_INFO,
        }
    }
}

/// SHA-256 DigestInfo prefix for PKCS#1 v1.5 signature padding.
pub const SHA256_DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// SHA-512 DigestInfo prefix for PKCS#1 v1.5 signature padding.
pub const SHA512_DIGEST_INFO: [u8; 19] = [
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

fn rsa_hash(hash: RsaHash, parts: &[&[u8]]) -> Vec<u8> {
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

/// Applies the public RSA operation and returns the modulus bit length and the
/// full, modulus-width encoded message.
fn rsa_encoded_message(
    n_bytes: &[u8],
    e_bytes: &[u8],
    sig_bytes: &[u8],
) -> Option<(usize, Vec<u8>)> {
    if sig_bytes.is_empty()
        || n_bytes.is_empty()
        || e_bytes.is_empty()
        || sig_bytes.len() != n_bytes.len()
        || !rsa_parameters_supported(n_bytes, e_bytes)
    {
        return None;
    }

    let n = BigUint::from_be_bytes(n_bytes);
    let e = BigUint::from_be_bytes(e_bytes);
    let s = BigUint::from_be_bytes(sig_bytes);
    if n.bit_len() < 2 || e.is_zero() || s.cmp_val(&n) != core::cmp::Ordering::Less {
        return None;
    }

    let m = s.mod_pow(&e, &n)?;
    Some((n.bit_len(), m.to_be_bytes(n_bytes.len())))
}

/// Verifies an RSASSA-PKCS1-v1_5 signature over an already computed digest.
pub fn verify_rsa_pkcs1_v1_5_with_hash(
    n_bytes: &[u8],
    e_bytes: &[u8],
    sig_bytes: &[u8],
    digest: &[u8],
    hash: RsaHash,
) -> bool {
    if digest.len() != hash.digest_len() {
        return false;
    }
    let (_, em) = match rsa_encoded_message(n_bytes, e_bytes, sig_bytes) {
        Some(value) => value,
        None => return false,
    };
    let k = em.len();

    // Format: 0x00 0x01 [0xFF; PS_LEN >= 8] 0x00 DigestInfo digest.
    let t_len = hash.digest_info().len() + hash.digest_len();
    if k < 64 || k < t_len + 11 || em[0] != 0x00 || em[1] != 0x01 {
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
    t.len() == t_len
        && &t[..hash.digest_info().len()] == hash.digest_info()
        && &t[hash.digest_info().len()..] == digest
}

/// Verifies an RSASSA-PKCS1-v1_5 signature with a SHA-256 digest.
pub fn verify_rsa_pkcs1_v1_5(
    n_bytes: &[u8],
    e_bytes: &[u8],
    sig_bytes: &[u8],
    digest: &[u8],
) -> bool {
    verify_rsa_pkcs1_v1_5_with_hash(n_bytes, e_bytes, sig_bytes, digest, RsaHash::Sha256)
}

/// Verifies an RSASSA-PSS signature using the APK-required salt length, which
/// equals the digest length, and MGF1 with the same hash as the signature.
pub fn verify_rsa_pss(
    n_bytes: &[u8],
    e_bytes: &[u8],
    sig_bytes: &[u8],
    digest: &[u8],
    hash: RsaHash,
) -> bool {
    let h_len = hash.digest_len();
    if digest.len() != h_len {
        return false;
    }
    let (mod_bits, full_em) = match rsa_encoded_message(n_bytes, e_bytes, sig_bytes) {
        Some(value) => value,
        None => return false,
    };

    // RFC 8017 encodes PSS with emBits = modBits - 1. In particular, the
    // unused high bits are checked rather than ignored, otherwise multiple
    // encoded messages could represent the same signature.
    let em_bits = mod_bits - 1;
    let em_len = (em_bits + 7) / 8;
    if em_len < h_len * 2 + 2 || full_em.len() < em_len {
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

    let db_len = em_len - h_len - 1;
    let (masked_db, rest) = em.split_at(db_len);
    let h = &rest[..h_len];
    let unused_bits = 8 * em_len - em_bits;
    if unused_bits > 0 && masked_db[0] >> (8 - unused_bits) != 0 {
        return false;
    }

    let mut db = masked_db.to_vec();
    for (counter, chunk) in db.chunks_mut(h_len).enumerate() {
        let counter = (counter as u32).to_be_bytes();
        let mask = rsa_hash(hash, &[h, &counter]);
        for (byte, mask_byte) in chunk.iter_mut().zip(mask.iter()) {
            *byte ^= mask_byte;
        }
    }
    if unused_bits > 0 {
        db[0] &= 0xff >> unused_bits;
    }

    // AOSP fixes sLen = hLen, leaving exactly one 0x01 separator between the
    // zero padding and the salt. Accepting a variable salt length would verify
    // a different scheme parameter set than the APK algorithm ID names.
    let separator = db_len - h_len - 1;
    if db[..separator].iter().any(|&byte| byte != 0) || db[separator] != 0x01 {
        return false;
    }
    let salt = &db[separator + 1..];
    let expected_h = rsa_hash(hash, &[&[0u8; 8], digest, salt]);
    expected_h.as_slice() == h
}

// -----------------------------------------------------------------------------
// NIST P-256 (secp256r1) ECDSA Verification
// -----------------------------------------------------------------------------

/// P-256 prime modulus: 2^256 - 2^224 + 2^192 + 2^96 - 1
const P256_P_BYTES: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// P-256 curve order n:
const P256_N_BYTES: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// P-256 base point Gx
const P256_GX_BYTES: [u8; 32] = [
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
];

/// P-256 base point Gy
const P256_GY_BYTES: [u8; 32] = [
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
];

/// P-256 parameter b:
const P256_B_BYTES: [u8; 32] = [
    0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98, 0x86, 0xbc,
    0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffinePoint {
    pub x: BigUint,
    pub y: BigUint,
    pub is_infinity: bool,
}

impl AffinePoint {
    pub fn infinity() -> Self {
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
    // By Fermat's Little Theorem for prime m: a^(m-2) mod m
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

    // Point doubling on y^2 = x^3 - 3x + b (NIST P-256)
    fn double(&self, p: &BigUint) -> Self {
        if self.z.is_zero() || self.y.is_zero() {
            return Self::infinity();
        }
        // delta = Z^2
        // gamma = Y^2
        // beta = X * gamma
        // alpha = 3 * (X - delta) * (X + delta)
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

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    // Mixed addition: Jacobian + Affine
    fn add_affine(&self, pt: &AffinePoint, p: &BigUint) -> Self {
        if pt.is_infinity {
            return self.clone();
        }
        if self.z.is_zero() {
            return Self::from_affine(pt);
        }
        // U1 = X1, S1 = Y1
        // U2 = X2 * Z1^2
        // S2 = Y2 * Z1^3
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

        // H = U2 - X1
        // R = S2 - Y1
        let h = mod_sub(&u2, &self.x, p);
        let r = mod_sub(&s2, &self.y, p);

        let h_sq = mod_mul(&h, &h, p);
        let h_cu = mod_mul(&h_sq, &h, p);
        let u1_h_sq = mod_mul(&self.x, &h_sq, p);

        // X3 = R^2 - H^3 - 2 * U1 * H^2
        let r_sq = mod_mul(&r, &r, p);
        let two_u1_h_sq = mod_mul(&BigUint::from_u64(2), &u1_h_sq, p);
        let x3_temp = mod_sub(&r_sq, &h_cu, p);
        let x3 = mod_sub(&x3_temp, &two_u1_h_sq, p);

        // Y3 = R * (U1 * H^2 - X3) - Y1 * H^3
        let y3_diff = mod_sub(&u1_h_sq, &x3, p);
        let y3_term1 = mod_mul(&r, &y3_diff, p);
        let y3_term2 = mod_mul(&self.y, &h_cu, p);
        let y3 = mod_sub(&y3_term1, &y3_term2, p);

        // Z3 = Z1 * H
        let z3 = mod_mul(&self.z, &h, p);

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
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
    JacobianPoint::from_affine(p1)
        .add_affine(p2, p)
        .to_affine(p)
}

/// Verifies an ECDSA signature (r, s) on NIST P-256 with SHA-256 digest.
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

    if qx.cmp_val(&p) != core::cmp::Ordering::Less || qy.cmp_val(&p) != core::cmp::Ordering::Less {
        return false;
    }

    // Verify Q lies on curve: y^2 = x^3 - 3x + b mod p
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

    let gx = BigUint::from_be_bytes(&P256_GX_BYTES);
    let gy = BigUint::from_be_bytes(&P256_GY_BYTES);
    let g = AffinePoint {
        x: gx,
        y: gy,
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

/// Signs a 32-byte digest using ECDSA P-256 with given private key and non-zero k. Returns (r, s).
pub fn sign_ecdsa_p256(
    priv_d: &[u8; 32],
    k_bytes: &[u8; 32],
    digest: &[u8; 32],
) -> Option<([u8; 32], [u8; 32])> {
    let p = BigUint::from_be_bytes(&P256_P_BYTES);
    let n = BigUint::from_be_bytes(&P256_N_BYTES);
    let gx = BigUint::from_be_bytes(&P256_GX_BYTES);
    let gy = BigUint::from_be_bytes(&P256_GY_BYTES);
    let g = AffinePoint {
        x: gx,
        y: gy,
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

/// Derives public key (x, y) from ECDSA P-256 private key.
pub fn public_key_from_private_p256(priv_d: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let p = BigUint::from_be_bytes(&P256_P_BYTES);
    let gx = BigUint::from_be_bytes(&P256_GX_BYTES);
    let gy = BigUint::from_be_bytes(&P256_GY_BYTES);
    let g = AffinePoint {
        x: gx,
        y: gy,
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

// -----------------------------------------------------------------------------
// SubjectPublicKeyInfo (SPKI) Parser
// -----------------------------------------------------------------------------

/// Parses ASN.1 DER length. Returns (length, bytes_consumed).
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

/// Parses an X.509 SubjectPublicKeyInfo (SPKI) structure and extracts RSA or ECDSA P-256 parameters.
pub fn parse_spki(spki_bytes: &[u8]) -> Option<ParsedPublicKey> {
    if spki_bytes.len() > MAX_SPKI_DER_BYTES {
        return None;
    }
    // SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
    let (spki_tag, spki_body, spki_total) = parse_der_element(spki_bytes)?;
    if spki_tag != 0x30 || spki_total != spki_bytes.len() {
        return None;
    }

    // AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters ANY OPTIONAL }
    let (alg_tag, alg_body, alg_len) = parse_der_element(spki_body)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (oid_tag, oid_val, oid_len) = parse_der_element(alg_body)?;
    if oid_tag != 0x06 {
        return None;
    }
    let alg_params = alg_body.get(oid_len..)?;

    // subjectPublicKey BIT STRING (must consume the rest of SPKI)
    let rest = spki_body.get(alg_len..)?;
    let (bs_tag, bs_val, bs_total) = parse_der_element(rest)?;
    if bs_tag != 0x03 || bs_total != rest.len() {
        return None;
    }
    // First byte of DER BIT STRING is unused-bits count (must be 0)
    if bs_val.first().copied() != Some(0x00) {
        return None;
    }
    let key_bytes = bs_val.get(1..)?;

    // RSA encryption OID: 1.2.840.113549.1.1.1
    const RSA_OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    // EC public key OID: 1.2.840.10045.2.1
    const EC_OID: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    // NIST P-256 (secp256r1 / prime256v1) OID: 1.2.840.10045.3.1.7 (DER: 06 08 2a 86 48 ce 3d 03 01 07)
    const P256_CURVE_OID: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

    if oid_val == RSA_OID {
        if !(alg_params.is_empty() || alg_params == [0x05, 0x00]) {
            return None;
        }
        // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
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
        // Verify namedCurve parameter in AlgorithmIdentifier is strictly NIST P-256
        let (curve_tag, curve_oid, curve_total) = parse_der_element(alg_params)?;
        if curve_tag != 0x06 || curve_total != alg_params.len() || curve_oid != P256_CURVE_OID {
            return None;
        }

        // Uncompressed EC point: 0x04 || X (32 bytes) || Y (32 bytes)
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

/// Helper to parse one ASN.1 DER TLV element from a byte slice.
/// Returns (tag, value_slice, total_element_len).
pub fn parse_der_element(slice: &[u8]) -> Option<(u8, &[u8], usize)> {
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

/// Extracts the raw SubjectPublicKeyInfo (SPKI) DER slice from an X.509 DER certificate.
/// In RFC 5280, a Certificate is a SEQUENCE of TBSCertificate, signatureAlgorithm, signatureValue.
/// Inside TBSCertificate, field 6 (or 5 if version \[0\] is absent) is SubjectPublicKeyInfo.
pub fn extract_spki_from_certificate(cert_der: &[u8]) -> Option<&[u8]> {
    if cert_der.len() > MAX_CERTIFICATE_DER_BYTES {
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

    // Version [0] is optional; if present it has tag 0xA0
    if tbs_body[cursor] == 0xA0 {
        let (_, _, elem_len) = parse_der_element(&tbs_body[cursor..])?;
        cursor += elem_len;
    }

    // serialNumber (INTEGER 0x02)
    let (tag, _, elem_len) = parse_der_element(&tbs_body[cursor..])?;
    if tag != 0x02 {
        return None;
    }
    cursor += elem_len;

    // signature (AlgorithmIdentifier SEQUENCE 0x30)
    let (tag, _, elem_len) = parse_der_element(&tbs_body[cursor..])?;
    if tag != 0x30 {
        return None;
    }
    cursor += elem_len;

    // issuer (Name SEQUENCE 0x30)
    let (tag, _, elem_len) = parse_der_element(&tbs_body[cursor..])?;
    if tag != 0x30 {
        return None;
    }
    cursor += elem_len;

    // validity (Validity SEQUENCE 0x30)
    let (tag, _, elem_len) = parse_der_element(&tbs_body[cursor..])?;
    if tag != 0x30 {
        return None;
    }
    cursor += elem_len;

    // subject (Name SEQUENCE 0x30)
    let (tag, _, elem_len) = parse_der_element(&tbs_body[cursor..])?;
    if tag != 0x30 {
        return None;
    }
    cursor += elem_len;

    // subjectPublicKeyInfo (SubjectPublicKeyInfo SEQUENCE 0x30)
    let spki_slice = &tbs_body[cursor..];
    let (tag, _, spki_len) = parse_der_element(spki_slice)?;
    if tag != 0x30 {
        return None;
    }

    Some(&spki_slice[..spki_len])
}

/// Constructs a valid minimal self-signed X.509 DER certificate enclosing the given SPKI.
/// Used for deterministic APK signing block creation in test fixtures.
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
        0x30, 0x1E, 0x17, 0x0D, b'2', b'4', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
        b'0', b'Z', 0x17, 0x0D, b'3', b'4', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
        b'0', b'Z',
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_biguint_add_mul_pow() {
        let a = BigUint::from_u64(12345);
        let b = BigUint::from_u64(6789);
        let c = a.add_val(&b);
        assert_eq!(c, BigUint::from_u64(12345 + 6789));

        let prod = a.mul_val(&b);
        assert_eq!(prod, BigUint::from_u64(12345 * 6789));

        let base = BigUint::from_u64(3);
        let exp = BigUint::from_u64(5);
        let m = BigUint::from_u64(100);
        let p = base.mod_pow(&exp, &m).unwrap();
        assert_eq!(p, BigUint::from_u64(43)); // 3^5 = 243 = 43 mod 100
    }

    #[test]
    fn test_ecdsa_p256_known_vector() {
        // NIST P-256 test vector
        let gx = P256_GX_BYTES;
        let gy = P256_GY_BYTES;
        let d_bytes = [
            0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21, 0x36, 0x2a, 0x37,
            0x77, 0x52, 0x19, 0xf2, 0x84, 0xf7, 0x1e, 0x07, 0x1f, 0x10, 0x18, 0x7f, 0x33, 0xe4,
            0x7c, 0x78, 0xe1, 0xcd,
        ];
        let p = BigUint::from_be_bytes(&P256_P_BYTES);
        let d = BigUint::from_be_bytes(&d_bytes);
        let g = AffinePoint {
            x: BigUint::from_be_bytes(&gx),
            y: BigUint::from_be_bytes(&gy),
            is_infinity: false,
        };
        let q = point_mul(&g, &d, &p);
        let qx = q.x.to_be_bytes(32);
        let qy = q.y.to_be_bytes(32);

        // Digest
        let digest = [
            0xdc, 0xbd, 0x85, 0x16, 0xf3, 0x3e, 0x36, 0x14, 0xe4, 0x40, 0xe9, 0x68, 0xa5, 0xf0,
            0x42, 0x97, 0x7f, 0x43, 0x31, 0x4a, 0x37, 0x6b, 0x9b, 0x18, 0x24, 0x43, 0x4d, 0x05,
            0x14, 0x53, 0x57, 0x34,
        ];

        // Random k for signing
        let k_bytes = [
            0xae, 0xa0, 0xf3, 0x60, 0x82, 0x88, 0x76, 0x3c, 0xfb, 0x81, 0x26, 0x65, 0x43, 0x10,
            0xe5, 0xb5, 0x5b, 0x45, 0x57, 0x55, 0x18, 0x97, 0x44, 0x62, 0xad, 0x18, 0x56, 0x60,
            0xcb, 0x73, 0xc9, 0xac,
        ];
        let k = BigUint::from_be_bytes(&k_bytes);
        let n = BigUint::from_be_bytes(&P256_N_BYTES);
        let k_inv = mod_inv(&k, &n).unwrap();

        let r_pt = point_mul(&g, &k, &p);
        let r = r_pt.x.rem_val(&n).unwrap();
        let e = BigUint::from_be_bytes(&digest);
        let dr = mod_mul(&d, &r, &n);
        let e_plus_dr = mod_add(&e, &dr, &n);
        let s = mod_mul(&k_inv, &e_plus_dr, &n);

        let r_bytes = r.to_be_bytes(32);
        let s_bytes = s.to_be_bytes(32);

        // Valid signature must verify
        assert!(verify_ecdsa_p256(&qx, &qy, &r_bytes, &s_bytes, &digest));

        // Tampered signature must fail
        let mut tampered_s = s_bytes.clone();
        tampered_s[0] ^= 0xFF;
        assert!(!verify_ecdsa_p256(&qx, &qy, &r_bytes, &tampered_s, &digest));

        // Tampered digest must fail
        let mut tampered_digest = digest;
        tampered_digest[0] ^= 0x01;
        assert!(!verify_ecdsa_p256(
            &qx,
            &qy,
            &r_bytes,
            &s_bytes,
            &tampered_digest
        ));
    }

    #[test]
    fn test_extract_spki_from_certificate_roundtrip() {
        let mut mock_spki = Vec::new();
        mock_spki.push(0x30);
        mock_spki.push(10);
        mock_spki.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);

        let cert = build_test_certificate_der(&mock_spki);
        let extracted = extract_spki_from_certificate(&cert).expect("SPKI extraction must succeed");
        assert_eq!(extracted, mock_spki.as_slice());

        assert!(extract_spki_from_certificate(&cert[..20]).is_none());
        assert!(extract_spki_from_certificate(&[0x02, 0x01, 0x01]).is_none());
    }

    #[test]
    fn parse_spki_validates_der_bounds_and_ec_curve_oid() {
        // Valid EC P-256 SPKI
        let mut valid_ec = alloc::vec![
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
            0x01, // ecPublicKey
            0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // P-256
            0x03, 0x42, 0x00, 0x04,
        ];
        valid_ec.extend_from_slice(&[0x11u8; 32]);
        valid_ec.extend_from_slice(&[0x22u8; 32]);
        assert!(matches!(
            parse_spki(&valid_ec),
            Some(ParsedPublicKey::EcdsaP256 { .. })
        ));

        // EC SPKI with P-384 curve OID (06 05 2b 81 04 00 22) must be rejected even if
        // P-256 OID bytes are appended outside the AlgorithmIdentifier
        let mut wrong_curve = alloc::vec![
            0x30, 0x56, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, // secp384r1
            0x03, 0x42, 0x00, 0x04,
        ];
        wrong_curve.extend_from_slice(&[0x11u8; 32]);
        wrong_curve.extend_from_slice(&[0x22u8; 32]);
        assert!(parse_spki(&wrong_curve).is_none());

        // Valid RSA SPKI with NULL AlgorithmIdentifier params
        let valid_rsa = [
            0x30, 0x1c, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
            0x01, 0x05, 0x00, 0x03, 0x0b, 0x00, 0x30, 0x08, 0x02, 0x02, 0x00, 0xab, 0x02, 0x02,
            0x01, 0x01,
        ];
        assert_eq!(
            parse_spki(&valid_rsa),
            Some(ParsedPublicKey::Rsa {
                n: alloc::vec![0xab],
                e: alloc::vec![0x01, 0x01],
            })
        );

        // Truncated RSA modulus length must return None without panicking
        let truncated_rsa = [
            0x30, 0x18, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
            0x01, 0x05, 0x00, 0x03, 0x07, 0x00, 0x30, 0x04, 0x02, 0x20, 0xaa, 0xbb,
        ];
        assert!(parse_spki(&truncated_rsa).is_none());
    }
}
