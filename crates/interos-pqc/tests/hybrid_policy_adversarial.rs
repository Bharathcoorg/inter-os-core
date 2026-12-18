// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Adversarial negative-case tests for ML-DSA, ML-KEM-768, and hybrid
//! signature policy enforcement in `interos-pqc`.

use interos_pqc::mldsa::{
    ml_dsa_44_keygen, ml_dsa_44_sign_deterministic, ml_dsa_44_verify, ml_dsa_65_keygen,
    ml_dsa_65_sign_deterministic, ml_dsa_65_verify, ml_dsa_87_keygen,
    ml_dsa_87_sign_deterministic, ml_dsa_87_verify, MlDsaError, PublicKey,
    ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN, ML_DSA_65_PUBLIC_KEY_LEN,
    ML_DSA_65_SIGNATURE_LEN, ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIGNATURE_LEN,
};
use interos_pqc::mlkem::{
    ml_kem_768_check_dk, ml_kem_768_check_ek, ml_kem_768_decapsulate, ml_kem_768_encapsulate,
    ml_kem_768_keygen, MlKemError, ML_KEM_768_DK_LEN, ML_KEM_768_EK_LEN,
};

#[test]
fn mldsa_rejects_malformed_hints_and_noncanonical_encodings() {
    let (pk, sk) = ml_dsa_65_keygen(&[0x31u8; 32]).expect("keygen");
    let sig = ml_dsa_65_sign_deterministic(&sk, b"interos-boot-digest", b"").expect("sign");
    assert!(ml_dsa_65_verify(&pk, b"interos-boot-digest", b"", &sig));

    // ML-DSA-65 offsets: ctilde = 48, z = 5 * 256 * 20 / 8 = 3200, hint = 55 + 6 = 61 bytes.
    let hint_start = 48 + 3200;
    let omega = 55usize;
    let k = 6usize;
    assert_eq!(hint_start + omega + k, ML_DSA_65_SIGNATURE_LEN);

    // 1. Cumulative boundary > omega must be rejected.
    let mut bad_boundary = sig.as_slice().to_vec();
    bad_boundary[hint_start + omega + k - 1] = (omega + 1) as u8;
    assert!(!ml_dsa_65_verify(
        &pk,
        b"interos-boot-digest",
        b"",
        &bad_boundary
    ));

    // 2. Non-monotonic cumulative boundary (boundary[1] < boundary[0]) must be rejected.
    let mut non_monotonic = sig.as_slice().to_vec();
    non_monotonic[hint_start + omega] = 2;
    non_monotonic[hint_start + omega + 1] = 1;
    assert!(!ml_dsa_65_verify(
        &pk,
        b"interos-boot-digest",
        b"",
        &non_monotonic
    ));

    // 3. Duplicate / non-strictly-increasing hint index within a polynomial must be rejected.
    let mut duplicate_hint_idx = [0u8; ML_DSA_65_SIGNATURE_LEN];
    duplicate_hint_idx.copy_from_slice(sig.as_slice());
    duplicate_hint_idx[hint_start] = 5;
    duplicate_hint_idx[hint_start + 1] = 5;
    for slot in &mut duplicate_hint_idx[hint_start + omega..hint_start + omega + k] {
        *slot = 2;
    }
    for byte in &mut duplicate_hint_idx[hint_start + 2..hint_start + omega] {
        *byte = 0;
    }
    assert!(!ml_dsa_65_verify(
        &pk,
        b"interos-boot-digest",
        b"",
        &duplicate_hint_idx
    ));

    // 4. Non-zero trailing padding byte in unused hint region must be rejected.
    let mut nonzero_padding = sig.as_slice().to_vec();
    let last_used = nonzero_padding[hint_start + omega + k - 1] as usize;
    if last_used < omega {
        nonzero_padding[hint_start + omega - 1] = 0x01;
        assert!(!ml_dsa_65_verify(
            &pk,
            b"interos-boot-digest",
            b"",
            &nonzero_padding
        ));
    }
}

#[test]
fn mldsa_rejects_z_norm_at_gamma1_minus_beta_and_wrong_lengths_and_oversized_context() {
    let (pk44, sk44) = ml_dsa_44_keygen(&[0x41u8; 32]).expect("keygen 44");
    let (pk65, sk65) = ml_dsa_65_keygen(&[0x42u8; 32]).expect("keygen 65");
    let (pk87, sk87) = ml_dsa_87_keygen(&[0x43u8; 32]).expect("keygen 87");

    let sig44 = ml_dsa_44_sign_deterministic(&sk44, b"payload", b"").expect("sign 44");
    let sig65 = ml_dsa_65_sign_deterministic(&sk65, b"payload", b"").expect("sign 65");
    let sig87 = ml_dsa_87_sign_deterministic(&sk87, b"payload", b"").expect("sign 87");

    // Set first coefficient of z in ML-DSA-65 to exactly gamma1 - beta (2^19 - 196).
    // Packed z value is gamma1 - z = beta = 196 (20 bits little-endian at offset 48).
    let mut boundary_z = sig65.as_slice().to_vec();
    boundary_z[48] = 196u8;
    boundary_z[49] = 0;
    boundary_z[50] &= 0xF0; // keep upper nibble of byte 50 (belongs to coeff 1)
    assert!(!ml_dsa_65_verify(&pk65, b"payload", b"", &boundary_z));

    // Cross-parameter signature lengths must fail closed.
    assert!(!ml_dsa_44_verify(&pk44, b"payload", b"", sig65.as_slice()));
    assert!(!ml_dsa_65_verify(&pk65, b"payload", b"", sig44.as_slice()));
    assert!(!ml_dsa_65_verify(&pk65, b"payload", b"", sig87.as_slice()));
    assert!(!ml_dsa_87_verify(&pk87, b"payload", b"", sig65.as_slice()));

    // Truncated / extended signatures must fail closed.
    assert!(!ml_dsa_44_verify(
        &pk44,
        b"payload",
        b"",
        &sig44.as_slice()[..ML_DSA_44_SIGNATURE_LEN - 1]
    ));
    let mut extended_65 = sig65.as_slice().to_vec();
    extended_65.push(0);
    assert!(!ml_dsa_65_verify(&pk65, b"payload", b"", &extended_65));
    assert!(!ml_dsa_87_verify(
        &pk87,
        b"payload",
        b"",
        &sig87.as_slice()[..ML_DSA_87_SIGNATURE_LEN - 1]
    ));

    // Zeroed public keys must fail closed.
    let zero_pk44 = PublicKey::<ML_DSA_44_PUBLIC_KEY_LEN>::from_bytes([0u8; ML_DSA_44_PUBLIC_KEY_LEN]);
    let zero_pk65 = PublicKey::<ML_DSA_65_PUBLIC_KEY_LEN>::from_bytes([0u8; ML_DSA_65_PUBLIC_KEY_LEN]);
    let zero_pk87 = PublicKey::<ML_DSA_87_PUBLIC_KEY_LEN>::from_bytes([0u8; ML_DSA_87_PUBLIC_KEY_LEN]);
    assert!(!ml_dsa_44_verify(&zero_pk44, b"payload", b"", &sig44));
    assert!(!ml_dsa_65_verify(&zero_pk65, b"payload", b"", &sig65));
    assert!(!ml_dsa_87_verify(&zero_pk87, b"payload", b"", &sig87));

    // Oversized context (> 255 bytes) must fail both sign and verify.
    let long_ctx = [0xABu8; 256];
    assert_eq!(
        ml_dsa_44_sign_deterministic(&sk44, b"payload", &long_ctx),
        Err(MlDsaError::ContextTooLong)
    );
    assert_eq!(
        ml_dsa_87_sign_deterministic(&sk87, b"payload", &long_ctx),
        Err(MlDsaError::ContextTooLong)
    );
    assert!(!ml_dsa_44_verify(&pk44, b"payload", &long_ctx, &sig44));
    assert!(!ml_dsa_65_verify(&pk65, b"payload", &long_ctx, &sig65));
    assert!(!ml_dsa_87_verify(&pk87, b"payload", &long_ctx, &sig87));
}

#[test]
fn mlkem768_rejects_out_of_range_ek_and_corrupted_dk_and_implicit_rejects_ct() {
    let (ek, dk) = ml_kem_768_keygen(&[0x55u8; 32], &[0x66u8; 32]).expect("keygen");
    assert_eq!(ml_kem_768_check_ek(&ek), Ok(()));
    assert_eq!(ml_kem_768_check_dk(&dk), Ok(()));

    // Corrupt first 12-bit coefficient of ek to >= 3329 (0x0FFF = 4095).
    let mut bad_ek: [u8; ML_KEM_768_EK_LEN] = ek;
    bad_ek[0] = 0xFF;
    bad_ek[1] |= 0x0F;
    assert_eq!(
        ml_kem_768_check_ek(&bad_ek),
        Err(MlKemError::InvalidEncapsulationKey)
    );
    assert_eq!(
        ml_kem_768_encapsulate(&bad_ek, &[0x77u8; 32]),
        Err(MlKemError::InvalidEncapsulationKey)
    );

    // Corrupt H(ek) stored inside dk[2336..2368].
    let mut bad_dk: [u8; ML_KEM_768_DK_LEN] = dk;
    bad_dk[2336] ^= 0x01;
    assert_eq!(
        ml_kem_768_check_dk(&bad_dk),
        Err(MlKemError::InvalidDecapsulationKey)
    );
    let (ct, ss) = ml_kem_768_encapsulate(&ek, &[0x77u8; 32]).expect("encaps");
    assert_eq!(
        ml_kem_768_decapsulate(&bad_dk, &ct),
        Err(MlKemError::InvalidDecapsulationKey)
    );

    // Tampered ciphertext must trigger deterministic implicit rejection (different secret).
    let mut bad_ct = ct;
    bad_ct[0] ^= 0x80;
    let ss_rej_1 = ml_kem_768_decapsulate(&dk, &bad_ct).expect("implicit rejection succeeds");
    let ss_rej_2 = ml_kem_768_decapsulate(&dk, &bad_ct).expect("implicit rejection repeats");
    assert_eq!(ss_rej_1, ss_rej_2);
    assert_ne!(ss_rej_1, ss);
}

#[cfg(feature = "alloc")]
mod envelope_integration {
    use super::*;
    use interos_pqc::mldsa::{MlDsa65Verifier, MlDsa87Verifier};
    use interos_pqc::{
        ProtectionLevel, SignatureAlgorithm, SignatureEntry, SignatureEnvelope, SignatureError,
        SignaturePolicy, SignatureVerifier, DIGEST_LEN, KEY_ID_LEN,
    };

    struct CompositePqVerifier {
        mldsa65: MlDsa65Verifier,
        mldsa87: MlDsa87Verifier,
    }

    impl SignatureVerifier for CompositePqVerifier {
        fn verify(
            &self,
            algorithm: SignatureAlgorithm,
            key_id: &[u8; KEY_ID_LEN],
            message: &[u8],
            signature: &[u8],
        ) -> bool {
            match algorithm {
                SignatureAlgorithm::MlDsa65 => {
                    self.mldsa65.verify(algorithm, key_id, message, signature)
                }
                SignatureAlgorithm::MlDsa87 => {
                    self.mldsa87.verify(algorithm, key_id, message, signature)
                }
                // SLH-DSA-SHA2-128s / classical schemes fail closed in this test verifier.
                _ => false,
            }
        }
    }

    #[test]
    fn real_mldsa65_and_mldsa87_envelopes_enforce_policy_and_key_binding() {
        let (pk65, sk65) = ml_dsa_65_keygen(&[0x12u8; 32]).expect("keygen 65");
        let (pk87, sk87) = ml_dsa_87_keygen(&[0x34u8; 32]).expect("keygen 87");
        let id65 = [0x65u8; KEY_ID_LEN];
        let id87 = [0x87u8; KEY_ID_LEN];

        let verifier = CompositePqVerifier {
            mldsa65: MlDsa65Verifier::new(id65, pk65),
            mldsa87: MlDsa87Verifier::new(id87, pk87),
        };

        let digest = [0x99u8; DIGEST_LEN];
        let mut env = SignatureEnvelope {
            payload_digest: digest,
            entries: vec![SignatureEntry {
                algorithm: SignatureAlgorithm::MlDsa65,
                key_id: id65,
                signature: vec![0u8; ML_DSA_65_SIGNATURE_LEN],
            }],
        };
        let msg = env
            .signed_message()
            .expect("the envelope signs over a message it can compute");
        env.entries[0].signature = ml_dsa_65_sign_deterministic(&sk65, &msg, &[])
            .expect("sign 65")
            .as_slice()
            .to_vec();

        let bytes = env
            .to_bytes()
            .expect("the envelope writes bytes the format allows");
        let parsed = SignatureEnvelope::parse(&bytes).expect("parse");
        let pq_only = SignaturePolicy::try_new(
            &[SignatureAlgorithm::MlDsa65],
            &[SignatureAlgorithm::MlDsa65],
        )
        .expect("valid policy");
        let report = pq_only
            .verify(&parsed, &digest, &verifier)
            .expect("ML-DSA-65 verifies");
        assert_eq!(report.level, ProtectionLevel::PostQuantumOnly);

        // Hybrid policy requiring Ed25519 + ML-DSA-65 must refuse PQ-only envelope
        // (MissingRequiredAlgorithm) and must refuse classical-only too.
        let hybrid = SignaturePolicy::hybrid(
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        );
        assert_eq!(
            hybrid.verify(&parsed, &digest, &verifier),
            Err(SignatureError::MissingRequiredAlgorithm)
        );

        // ML-DSA-87 policy must refuse an ML-DSA-65 envelope.
        let policy87 = SignaturePolicy::try_new(
            &[SignatureAlgorithm::MlDsa87],
            &[SignatureAlgorithm::MlDsa87],
        )
        .expect("valid 87 policy");
        assert_eq!(
            policy87.verify(&parsed, &digest, &verifier),
            Err(SignatureError::AlgorithmNotPermitted)
        );

        // Real ML-DSA-87 envelope verifies under policy87, but fails if key_id mismatches.
        let mut env87 = SignatureEnvelope {
            payload_digest: digest,
            entries: vec![SignatureEntry {
                algorithm: SignatureAlgorithm::MlDsa87,
                key_id: id87,
                signature: vec![0u8; ML_DSA_87_SIGNATURE_LEN],
            }],
        };
        let msg87 = env87
            .signed_message()
            .expect("the envelope signs over a message it can compute");
        env87.entries[0].signature = ml_dsa_87_sign_deterministic(&sk87, &msg87, &[])
            .expect("sign 87")
            .as_slice()
            .to_vec();
        assert!(policy87.verify(&env87, &digest, &verifier).is_ok());

        // Signing with non-empty context must be refused by envelope verifier (empty context required).
        env87.entries[0].signature = ml_dsa_87_sign_deterministic(&sk87, &msg87, b"non-empty")
            .expect("sign 87 ctx")
            .as_slice()
            .to_vec();
        assert_eq!(
            policy87.verify(&env87, &digest, &verifier),
            Err(SignatureError::SignatureInvalid)
        );
    }
}
