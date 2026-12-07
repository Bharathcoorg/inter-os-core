// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Known-answer tests for ML-DSA against the published vectors.
//!
//! WHY THESE TESTS ARE THE POINT: a signature scheme that only agrees with
//! itself proves nothing. A signing and a verifying path that round-trip each
//! other can both be wrong in the same way -- a mask that is expanded wrongly,
//! a nonce that does not depend on the message, a hint encoding that is read
//! back permissively -- and the round trip says nothing about it. Every vector
//! below was produced by the reference implementation and published by NIST
//! through C2SP/Wycheproof, so the public keys, the signatures and the
//! refusals are the standard's, not this repository's.
//!
//! WHERE THE VECTORS COME FROM: C2SP/Wycheproof, `testvectors_v1`,
//! `mldsa_{44,65,87}_sign_seed_test.json` and
//! `mldsa_{44,65,87}_verify_test.json` (Apache-2.0, NIST-supplied vectors).
//! The recipe for applying them is in `docs/CRYPTOGRAPHY_ARCHITECTURE.md` §9.1:
//! the seed goes to the key generation, the signature is the deterministic one
//! -- the random value is thirty-two zero bytes -- and the verify corpus holds
//! the signatures that have to be accepted and the ones that have to be
//! refused.

#[path = "fixtures/mldsa_wycheproof_vectors.rs"]
mod vectors;

use interos_pqc::mldsa::{
    ml_dsa_44_keygen, ml_dsa_44_sign, ml_dsa_44_verify, ml_dsa_65_keygen, ml_dsa_65_sign,
    ml_dsa_65_verify, ml_dsa_87_keygen, ml_dsa_87_sign, ml_dsa_87_verify, ML_DSA_44_SIGNATURE_LEN,
    ML_DSA_65_SIGNATURE_LEN, ML_DSA_87_SIGNATURE_LEN,
};

/// Decodes a hex string into bytes.
fn hex_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut index = 0usize;
    while index + 1 < bytes.len() {
        let high = (bytes[index] as char).to_digit(16).expect("the vector is hex") as u8;
        let low = (bytes[index + 1] as char).to_digit(16).expect("the vector is hex") as u8;
        out.push((high << 4) | low);
        index += 2;
    }
    out
}

/// Decodes a hex string into the 32-byte seed the key generation takes.
fn hex_seed(text: &str) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&hex_bytes(text));
    seed
}

/// The deterministic random value: thirty-two zero bytes.
const DETERMINISTIC_RANDOMIZER: [u8; 32] = [0u8; 32];

#[test]
fn mldsa_44_matches_the_published_vectors() {
    let keygen = &vectors::ML_DSA_44_KEYGEN;
    let sign = &vectors::ML_DSA_44_SIGN;
    let verify = &vectors::ML_DSA_44_VERIFY;

    let seed = hex_seed(keygen.seed);
    let (public_key, secret_key) = ml_dsa_44_keygen(&seed).expect("ML-DSA-44 key generation");
    assert_eq!(
        public_key.as_slice(),
        hex_bytes(keygen.public_key).as_slice(),
        "the published seed does not produce the published public key"
    );

    let message = hex_bytes(sign.message);
    let context = hex_bytes(sign.context);
    let signature = ml_dsa_44_sign(&secret_key, &message, &[], &DETERMINISTIC_RANDOMIZER)
        .expect("ML-DSA-44 signing");
    assert_eq!(
        signature.as_slice(),
        hex_bytes(sign.signature).as_slice(),
        "the deterministic signature is not the published one"
    );
    let context_signature = ml_dsa_44_sign(&secret_key, &message, &context, &DETERMINISTIC_RANDOMIZER)
        .expect("ML-DSA-44 signing with a context");
    assert_eq!(
        context_signature.as_slice(),
        hex_bytes(sign.context_signature).as_slice(),
        "the signature over the context is not the published one"
    );

    assert!(
        ml_dsa_44_verify(&public_key, &message, &[], &signature),
        "the verifier refused the published signature"
    );
    assert!(
        ml_dsa_44_verify(&public_key, &message, &context, &context_signature),
        "the verifier refused the published signature over a context"
    );
    assert!(
        !ml_dsa_44_verify(&public_key, &message, &[], &hex_array::<ML_DSA_44_SIGNATURE_LEN>(verify.modified_signature)),
        "the verifier accepted a signature with one byte changed"
    );
    assert!(
        !ml_dsa_44_verify(&public_key, &message, &context, &signature),
        "the verifier accepted a signature under a context it was not made with"
    );
    let mut altered_message = message.clone();
    altered_message.push(b'!');
    assert!(
        !ml_dsa_44_verify(&public_key, &altered_message, &[], &signature),
        "the verifier accepted a signature over another message"
    );
}

#[test]
fn mldsa_65_matches_the_published_vectors() {
    let keygen = &vectors::ML_DSA_65_KEYGEN;
    let sign = &vectors::ML_DSA_65_SIGN;
    let verify = &vectors::ML_DSA_65_VERIFY;

    let seed = hex_seed(keygen.seed);
    let (public_key, secret_key) = ml_dsa_65_keygen(&seed).expect("ML-DSA-65 key generation");
    assert_eq!(
        public_key.as_slice(),
        hex_bytes(keygen.public_key).as_slice(),
        "the published seed does not produce the published public key"
    );

    let message = hex_bytes(sign.message);
    let context = hex_bytes(sign.context);
    let signature = ml_dsa_65_sign(&secret_key, &message, &[], &DETERMINISTIC_RANDOMIZER)
        .expect("ML-DSA-65 signing");
    assert_eq!(
        signature.as_slice(),
        hex_bytes(sign.signature).as_slice(),
        "the deterministic signature is not the published one"
    );
    let context_signature = ml_dsa_65_sign(&secret_key, &message, &context, &DETERMINISTIC_RANDOMIZER)
        .expect("ML-DSA-65 signing with a context");
    assert_eq!(
        context_signature.as_slice(),
        hex_bytes(sign.context_signature).as_slice(),
        "the signature over the context is not the published one"
    );

    assert!(
        ml_dsa_65_verify(&public_key, &message, &[], &signature),
        "the verifier refused the published signature"
    );
    assert!(
        ml_dsa_65_verify(&public_key, &message, &context, &context_signature),
        "the verifier refused the published signature over a context"
    );
    assert!(
        !ml_dsa_65_verify(&public_key, &message, &[], &hex_array::<ML_DSA_65_SIGNATURE_LEN>(verify.modified_signature)),
        "the verifier accepted a signature with one byte changed"
    );
    assert!(
        !ml_dsa_65_verify(&public_key, &message, &context, &signature),
        "the verifier accepted a signature under a context it was not made with"
    );
    let mut altered_message = message.clone();
    altered_message.push(b'!');
    assert!(
        !ml_dsa_65_verify(&public_key, &altered_message, &[], &signature),
        "the verifier accepted a signature over another message"
    );
}

#[test]
fn mldsa_87_matches_the_published_vectors() {
    let keygen = &vectors::ML_DSA_87_KEYGEN;
    let sign = &vectors::ML_DSA_87_SIGN;
    let verify = &vectors::ML_DSA_87_VERIFY;

    let seed = hex_seed(keygen.seed);
    let (public_key, secret_key) = ml_dsa_87_keygen(&seed).expect("ML-DSA-87 key generation");
    assert_eq!(
        public_key.as_slice(),
        hex_bytes(keygen.public_key).as_slice(),
        "the published seed does not produce the published public key"
    );

    let message = hex_bytes(sign.message);
    let context = hex_bytes(sign.context);
    let signature = ml_dsa_87_sign(&secret_key, &message, &[], &DETERMINISTIC_RANDOMIZER)
        .expect("ML-DSA-87 signing");
    assert_eq!(
        signature.as_slice(),
        hex_bytes(sign.signature).as_slice(),
        "the deterministic signature is not the published one"
    );
    let context_signature = ml_dsa_87_sign(&secret_key, &message, &context, &DETERMINISTIC_RANDOMIZER)
        .expect("ML-DSA-87 signing with a context");
    assert_eq!(
        context_signature.as_slice(),
        hex_bytes(sign.context_signature).as_slice(),
        "the signature over the context is not the published one"
    );

    assert!(
        ml_dsa_87_verify(&public_key, &message, &[], &signature),
        "the verifier refused the published signature"
    );
    assert!(
        ml_dsa_87_verify(&public_key, &message, &context, &context_signature),
        "the verifier refused the published signature over a context"
    );
    assert!(
        !ml_dsa_87_verify(&public_key, &message, &[], &hex_array::<ML_DSA_87_SIGNATURE_LEN>(verify.modified_signature)),
        "the verifier accepted a signature with one byte changed"
    );
    assert!(
        !ml_dsa_87_verify(&public_key, &message, &context, &signature),
        "the verifier accepted a signature under a context it was not made with"
    );
    let mut altered_message = message.clone();
    altered_message.push(b'!');
    assert!(
        !ml_dsa_87_verify(&public_key, &altered_message, &[], &signature),
        "the verifier accepted a signature over another message"
    );
}

/// Decodes a hex string into the fixed-size array a verifier takes.
fn hex_array<const N: usize>(text: &str) -> [u8; N] {
    let bytes = hex_bytes(text);
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    out
}
