// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Post-quantum algorithms and the versioned hybrid signature envelope.
//!
//! WHAT THIS CRATE IS FOR: InterOS has to be able to verify a signature made
//! with a post-quantum scheme, and to do so next to the classical signature
//! it already verifies, without the artifact deciding which of the two the
//! device will accept. The crate therefore carries two things:
//!
//! * the primitives the post-quantum standards are built from -- SHA-3 and
//!   SHAKE (FIPS 202), which ML-KEM (FIPS 203) and ML-DSA (FIPS 204) both
//!   require, and
//! * the versioned envelope that carries a set of signatures, names the
//!   algorithm each one was made with, and is checked against a policy the
//!   device owns.
//!
//! WHAT THIS CRATE DOES NOT HAVE YET: ML-DSA and SLH-DSA are not
//! implemented here. ML-KEM-768 (FIPS 203) is implemented in `mlkem`. The
//! signature algorithm identifiers exist so that an envelope can name them,
//! and a policy that requires an unimplemented signature scheme will fail
//! closed until a verifier for it lands -- it will not fall back to the
//! classical signature. Nothing in this crate claims a post-quantum
//! protection that has not been implemented and tested.
//!
//! WHY IT IS FIRST-PARTY AND DEPENDENCY-FREE: the constrained kernel links
//! this crate, and a cryptographic primitive that arrives as a dependency
//! arrives with a licence, a dependency tree and an update policy the kernel
//! then has to trust. The standards are public specifications and their
//! known-answer vectors are public too, so an implementation here can be
//! checked against the specification by a reader who does not read Rust.
//!
//! HONEST STATUS: the implementations in this crate are validated by the
//! published known-answer vectors in their own tests. They have no
//! third-party audit and no formal verification behind them, and the
//! repository does not describe them as audited.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
pub mod envelope;
pub mod mlkem;
pub mod sha3;
mod zeroize;

#[cfg(feature = "alloc")]
pub use envelope::{
    AlgorithmSet, ProtectionLevel, ProtectionReport, SignatureAlgorithm, SignatureEntry,
    SignatureEnvelope, SignatureError, SignaturePolicy, SignatureVerifier, DIGEST_LEN,
    ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC, ENVELOPE_VERSION, KEY_ID_LEN, MAX_SIGNATURES,
    MAX_SIGNATURE_LEN, SIGNING_DOMAIN,
};
pub use mlkem::{
    ml_kem_768_check_dk, ml_kem_768_check_ek, ml_kem_768_decapsulate, ml_kem_768_encapsulate,
    ml_kem_768_keygen, MlKemError, Sha3_512, ML_KEM_768_CT_LEN, ML_KEM_768_DK_LEN,
    ML_KEM_768_EK_LEN, ML_KEM_768_SS_LEN,
};
pub use sha3::{Sha3_256, Shake128, Shake256};
