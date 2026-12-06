// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Kernel signature-envelope verification seam and device-owned policy.
//!
//! Connects [`interos_pqc`] (`SignatureEnvelope`, `SignaturePolicy`,
//! `SignatureVerifier`) to the kernel's Ed25519 verifier and separated trust
//! stores (`kernel/src/package/revocation.rs`).
//!
//! # Device-owned policy and fail-closed semantics
//!
//! The verification policy is owned by the device image ([`policy_for`]) and is
//! **never** read from the artifact or its envelope. Today this kernel build
//! can verify Ed25519 only ([`supported_algorithms`]); ML-DSA-65, ML-DSA-87,
//! SLH-DSA-SHA2-128s, and ECDSA-P256-SHA256 are not implemented in the kernel
//! envelope path and always return `false`, failing closed without falling back
//! to Ed25519.
//!
//! # Trust-domain separation
//!
//! [`KernelSignatureVerifier`] resolves `key_id` (the 32-byte SHA-256 digest of
//! the public key) strictly within the trust store for the requested
//! [`ArtifactClass`]:
//! - [`ArtifactClass::Package`] queries only the package publisher trust store
//!   (`RevocationRegistry::trusted_keys` / `is_key_trusted`).
//! - [`ArtifactClass::Update`], [`ArtifactClass::Recovery`], and
//!   [`ArtifactClass::BootImage`] query only the update trust store
//!   (`RevocationRegistry::trusted_update_keys` / `is_update_key_trusted`).

use interos_pqc::{
    AlgorithmSet, ProtectionReport, SignatureAlgorithm, SignatureEnvelope, SignatureError,
    SignaturePolicy, SignatureVerifier, DIGEST_LEN, KEY_ID_LEN,
};

use crate::crypto::constant_time_eq_32;
use crate::crypto::ed25519::{verify_signature_with_key, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use crate::crypto::sha256::Sha256;
use crate::package::revocation::REVOCATION_REGISTRY;

/// The artifact classes whose signature policies the device owns.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ArtifactClass {
    /// Native `.rapp` application package (publisher trust store).
    Package,
    /// Over-the-air OS update package or update record (update trust store).
    Update,
    /// Recovery artifact (update trust store).
    Recovery,
    /// Boot image (update trust store).
    BootImage,
}

/// Returns the set of signature algorithms this kernel build can actually verify.
///
/// Today only [`SignatureAlgorithm::Ed25519`] is implemented in the kernel
/// envelope path. Post-quantum schemes (`MlDsa65`, `MlDsa87`, `SlhDsa128s`)
/// and `EcdsaP256Sha256` are not implemented here and fail closed.
pub fn supported_algorithms() -> AlgorithmSet {
    let mut set = AlgorithmSet::empty();
    set.insert(SignatureAlgorithm::Ed25519);
    set
}

/// Returns `true` if this kernel build implements verification for `algorithm`.
pub const fn is_algorithm_supported(algorithm: SignatureAlgorithm) -> bool {
    matches!(algorithm, SignatureAlgorithm::Ed25519)
}

/// Returns the target device-owned [`SignaturePolicy`] for `class`.
///
/// The target policy for all four artifact classes requires hybrid
/// [`SignatureAlgorithm::Ed25519`] + [`SignatureAlgorithm::MlDsa65`].
///
/// The policy is device-owned and never read from the artifact or envelope.
pub fn target_policy_for(class: ArtifactClass) -> SignaturePolicy {
    match class {
        ArtifactClass::Package
        | ArtifactClass::Update
        | ArtifactClass::Recovery
        | ArtifactClass::BootImage => {
            SignaturePolicy::hybrid(SignatureAlgorithm::Ed25519, SignatureAlgorithm::MlDsa65)
        }
    }
}

/// Returns the device-owned [`SignaturePolicy`] enforced for `class`.
///
/// The policy is constructed by the device from its own compiled-in table and
/// is **never** read from the artifact, package header, or envelope.
///
/// Because [`target_policy_for`] requires [`SignatureAlgorithm::MlDsa65`] and
/// this kernel build only supports [`SignatureAlgorithm::Ed25519`], any
/// verification against this policy fails closed until an ML-DSA-65 verifier
/// is implemented — it never falls back to Ed25519 alone.
pub fn policy_for(class: ArtifactClass) -> SignaturePolicy {
    target_policy_for(class)
}

/// Returns the subset of `policy.required()` that this kernel build cannot
/// verify.
///
/// Non-empty output means the policy will fail closed in this build.
pub fn unsupported_required_algorithms(policy: &SignaturePolicy) -> AlgorithmSet {
    let required = policy.required();
    let supported = supported_algorithms();
    let mut unsupported = AlgorithmSet::empty();
    for algorithm in [
        SignatureAlgorithm::Ed25519,
        SignatureAlgorithm::MlDsa65,
        SignatureAlgorithm::SlhDsa128s,
        SignatureAlgorithm::MlDsa87,
        SignatureAlgorithm::EcdsaP256Sha256,
    ] {
        if required.contains(algorithm) && !supported.contains(algorithm) {
            unsupported.insert(algorithm);
        }
    }
    unsupported
}

/// Observable error returned by the kernel envelope verification seam.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VerificationError {
    /// The envelope or its signatures failed policy verification.
    Policy(SignatureError),
    /// A required algorithm in the policy is not implemented by this kernel
    /// build; verification failed closed with no classical fallback.
    UnsupportedRequiredAlgorithm(SignatureAlgorithm),
}

impl VerificationError {
    /// Human-readable description of why verification failed.
    pub const fn name(self) -> &'static str {
        match self {
            VerificationError::Policy(err) => err.name(),
            VerificationError::UnsupportedRequiredAlgorithm(alg) => match alg {
                SignatureAlgorithm::MlDsa65 => "required algorithm ML-DSA-65 is not implemented",
                SignatureAlgorithm::SlhDsa128s => {
                    "required algorithm SLH-DSA-SHA2-128s is not implemented"
                }
                SignatureAlgorithm::MlDsa87 => "required algorithm ML-DSA-87 is not implemented",
                SignatureAlgorithm::EcdsaP256Sha256 => {
                    "required algorithm ECDSA-P256-SHA256 is not implemented"
                }
                SignatureAlgorithm::Ed25519 => "required algorithm Ed25519 is not implemented",
            },
        }
    }
}

/// Computes the 32-byte envelope `key_id` (`SHA-256(pubkey)`) for an Ed25519
/// public key.
pub fn key_id_for_ed25519_key(pubkey: &[u8; PUBLIC_KEY_LEN]) -> [u8; KEY_ID_LEN] {
    Sha256::digest(pubkey)
}

/// Kernel implementation of [`SignatureVerifier`] with strict trust-domain
/// separation per [`ArtifactClass`].
#[derive(Clone, Copy, Debug)]
pub struct KernelSignatureVerifier {
    class: ArtifactClass,
}

impl KernelSignatureVerifier {
    /// Creates a verifier bound to the trust domain of `class`.
    pub const fn new(class: ArtifactClass) -> Self {
        Self { class }
    }

    /// Returns the artifact class this verifier is bound to.
    pub const fn artifact_class(&self) -> ArtifactClass {
        self.class
    }

    fn resolve_trusted_ed25519_key(&self, key_id: &[u8; KEY_ID_LEN]) -> Option<[u8; PUBLIC_KEY_LEN]> {
        let registry = REVOCATION_REGISTRY.lock();
        match self.class {
            ArtifactClass::Package => registry
                .trusted_keys
                .keys()
                .find(|pubkey| {
                    registry.is_key_trusted(pubkey)
                        && constant_time_eq_32(&key_id_for_ed25519_key(pubkey), key_id)
                })
                .copied(),
            ArtifactClass::Update | ArtifactClass::Recovery | ArtifactClass::BootImage => registry
                .trusted_update_keys
                .keys()
                .find(|pubkey| {
                    registry.is_update_key_trusted(pubkey)
                        && constant_time_eq_32(&key_id_for_ed25519_key(pubkey), key_id)
                })
                .copied(),
        }
    }
}

impl SignatureVerifier for KernelSignatureVerifier {
    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        key_id: &[u8; KEY_ID_LEN],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        match algorithm {
            SignatureAlgorithm::Ed25519 => {
                let Ok(sig_bytes): Result<&[u8; SIGNATURE_LEN], _> = signature.try_into() else {
                    return false;
                };
                let Some(pubkey) = self.resolve_trusted_ed25519_key(key_id) else {
                    return false;
                };
                verify_signature_with_key(&pubkey, message, sig_bytes)
            }
            // Post-quantum schemes and ECDSA-P256-SHA256 are not implemented in
            // this kernel build and must fail closed without falling back to Ed25519.
            SignatureAlgorithm::MlDsa65
            | SignatureAlgorithm::SlhDsa128s
            | SignatureAlgorithm::MlDsa87
            | SignatureAlgorithm::EcdsaP256Sha256 => false,
        }
    }
}

/// Verifies `envelope` against the device-owned policy for `class`
/// ([`policy_for`]).
pub fn verify_envelope(
    class: ArtifactClass,
    envelope: &SignatureEnvelope,
    expected_digest: &[u8; DIGEST_LEN],
) -> Result<ProtectionReport, VerificationError> {
    let policy = policy_for(class);
    verify_envelope_with_policy(class, &policy, envelope, expected_digest)
}

/// Verifies `envelope` against an explicit `policy` using the trust domain for
/// `class`.
///
/// If `policy` requires an algorithm not in [`supported_algorithms`] and the
/// envelope actually carries that algorithm (so it isn't already refused as
/// `MissingRequiredAlgorithm`), this fails closed with
/// [`VerificationError::UnsupportedRequiredAlgorithm`] rather than silently
/// treating it as a bad signature or falling back to Ed25519.
pub fn verify_envelope_with_policy(
    class: ArtifactClass,
    policy: &SignaturePolicy,
    envelope: &SignatureEnvelope,
    expected_digest: &[u8; DIGEST_LEN],
) -> Result<ProtectionReport, VerificationError> {
    let verifier = KernelSignatureVerifier::new(class);
    match policy.verify(envelope, expected_digest, &verifier) {
        Ok(report) => Ok(report),
        Err(SignatureError::SignatureInvalid) => {
            let unsupported = unsupported_required_algorithms(policy);
            for algorithm in [
                SignatureAlgorithm::MlDsa65,
                SignatureAlgorithm::SlhDsa128s,
                SignatureAlgorithm::MlDsa87,
                SignatureAlgorithm::EcdsaP256Sha256,
            ] {
                if unsupported.contains(algorithm)
                    && envelope.present_algorithms().contains(algorithm)
                {
                    return Err(VerificationError::UnsupportedRequiredAlgorithm(algorithm));
                }
            }
            Err(VerificationError::Policy(SignatureError::SignatureInvalid))
        }
        Err(err) => Err(VerificationError::Policy(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;
    use ed25519_dalek::{Signer, SigningKey};
    use interos_pqc::{ProtectionLevel, SignatureEntry};

    fn test_signing_key(seed_byte: u8) -> (SigningKey, [u8; PUBLIC_KEY_LEN], [u8; KEY_ID_LEN]) {
        let signing_key = SigningKey::from_bytes(&[seed_byte; 32]);
        let pubkey = signing_key.verifying_key().to_bytes();
        let key_id = key_id_for_ed25519_key(&pubkey);
        (signing_key, pubkey, key_id)
    }

    fn sign_envelope_ed25519(
        digest: [u8; DIGEST_LEN],
        signing_key: &SigningKey,
        key_id: [u8; KEY_ID_LEN],
        extra_entries: &[SignatureEntry],
    ) -> SignatureEnvelope {
        let mut entries = vec![SignatureEntry {
            algorithm: SignatureAlgorithm::Ed25519,
            key_id,
            signature: vec![0u8; SIGNATURE_LEN],
        }];
        entries.extend_from_slice(extra_entries);

        let mut envelope = SignatureEnvelope {
            payload_digest: digest,
            entries,
        };
        let message = envelope.signed_message();
        let sig = signing_key.sign(&message);
        envelope.entries[0].signature = sig.to_bytes().to_vec();
        envelope
    }

    #[test]
    fn policy_for_requires_mldsa65_and_refuses_ed25519_only_envelope() {
        let (signing_key, pubkey, key_id) = test_signing_key(0x21);
        let digest = [0xAAu8; DIGEST_LEN];

        REVOCATION_REGISTRY
            .lock()
            .trusted_keys
            .insert(pubkey, String::from("test-pkg-pub-1"));

        let envelope = sign_envelope_ed25519(digest, &signing_key, key_id, &[]);
        let err = verify_envelope(ArtifactClass::Package, &envelope, &digest).unwrap_err();
        assert_eq!(
            err,
            VerificationError::Policy(SignatureError::MissingRequiredAlgorithm)
        );

        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pubkey);
    }

    #[test]
    fn policy_for_requires_mldsa65_and_refuses_unimplemented_pq_even_with_valid_ed25519() {
        let (signing_key, pubkey, key_id) = test_signing_key(0x22);
        let digest = [0xBBu8; DIGEST_LEN];

        REVOCATION_REGISTRY
            .lock()
            .trusted_update_keys
            .insert(pubkey, String::from("test-upd-pub-1"));

        let pq_entry = SignatureEntry {
            algorithm: SignatureAlgorithm::MlDsa65,
            key_id,
            signature: vec![0x55u8; 32],
        };
        let envelope = sign_envelope_ed25519(digest, &signing_key, key_id, &[pq_entry]);

        // Direct SignaturePolicy::verify fails closed with SignatureInvalid.
        let policy = policy_for(ArtifactClass::Update);
        let verifier = KernelSignatureVerifier::new(ArtifactClass::Update);
        assert_eq!(
            policy.verify(&envelope, &digest, &verifier),
            Err(SignatureError::SignatureInvalid)
        );

        // Kernel seam makes the unimplemented required algorithm observable.
        assert_eq!(
            verify_envelope(ArtifactClass::Update, &envelope, &digest),
            Err(VerificationError::UnsupportedRequiredAlgorithm(
                SignatureAlgorithm::MlDsa65
            ))
        );

        REVOCATION_REGISTRY
            .lock()
            .trusted_update_keys
            .remove(&pubkey);
    }

    #[test]
    fn trust_domain_separation_blocks_cross_domain_keys() {
        let (pkg_sk, pkg_pk, pkg_key_id) = test_signing_key(0x31);
        let (upd_sk, upd_pk, upd_key_id) = test_signing_key(0x32);
        let digest = [0xCCu8; DIGEST_LEN];

        {
            let mut reg = REVOCATION_REGISTRY.lock();
            reg.trusted_keys
                .insert(pkg_pk, String::from("pkg-only-publisher"));
            reg.trusted_update_keys
                .insert(upd_pk, String::from("upd-only-publisher"));
        }

        let classical = SignaturePolicy::classical_only();

        // Package key must NOT verify Update, Recovery, or BootImage.
        let pkg_env = sign_envelope_ed25519(digest, &pkg_sk, pkg_key_id, &[]);
        assert!(verify_envelope_with_policy(ArtifactClass::Package, &classical, &pkg_env, &digest).is_ok());
        for update_class in [
            ArtifactClass::Update,
            ArtifactClass::Recovery,
            ArtifactClass::BootImage,
        ] {
            assert_eq!(
                verify_envelope_with_policy(update_class, &classical, &pkg_env, &digest),
                Err(VerificationError::Policy(SignatureError::SignatureInvalid))
            );
        }

        // Update key must NOT verify Package.
        let upd_env = sign_envelope_ed25519(digest, &upd_sk, upd_key_id, &[]);
        assert!(verify_envelope_with_policy(ArtifactClass::Update, &classical, &upd_env, &digest).is_ok());
        assert_eq!(
            verify_envelope_with_policy(ArtifactClass::Package, &classical, &upd_env, &digest),
            Err(VerificationError::Policy(SignatureError::SignatureInvalid))
        );

        {
            let mut reg = REVOCATION_REGISTRY.lock();
            reg.trusted_keys.remove(&pkg_pk);
            reg.trusted_update_keys.remove(&upd_pk);
        }
    }

    #[test]
    fn the_artifact_cannot_widen_or_narrow_the_device_policy() {
        let (signing_key, pubkey, key_id) = test_signing_key(0x61);
        let digest = [0xABu8; DIGEST_LEN];

        REVOCATION_REGISTRY
            .lock()
            .trusted_keys
            .insert(pubkey, String::from("test-policy-pub"));

        let envelope = sign_envelope_ed25519(digest, &signing_key, key_id, &[]);
        let bytes = envelope.to_bytes();
        assert_eq!(
            bytes.len(),
            interos_pqc::ENVELOPE_HEADER_LEN + 2 + KEY_ID_LEN + 2 + SIGNATURE_LEN,
            "the envelope format has no room for a policy field"
        );

        let parsed = SignatureEnvelope::parse(&bytes).expect("the envelope parses");

        let classical = SignaturePolicy::classical_only();
        assert!(
            verify_envelope_with_policy(ArtifactClass::Package, &classical, &parsed, &digest).is_ok(),
            "the classical device policy accepts a trusted classical envelope"
        );
        assert_eq!(
            verify_envelope(ArtifactClass::Package, &parsed, &digest),
            Err(VerificationError::Policy(SignatureError::MissingRequiredAlgorithm)),
            "the device policy, not the artifact, decides what must verify"
        );

        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pubkey);
    }

    #[test]
    fn unknown_key_id_is_refused() {
        let (signing_key, _pubkey, key_id) = test_signing_key(0x41);
        let digest = [0xDDu8; DIGEST_LEN];

        let envelope = sign_envelope_ed25519(digest, &signing_key, key_id, &[]);
        let classical = SignaturePolicy::classical_only();

        assert_eq!(
            verify_envelope_with_policy(ArtifactClass::Package, &classical, &envelope, &digest),
            Err(VerificationError::Policy(SignatureError::SignatureInvalid))
        );
        assert_eq!(
            verify_envelope_with_policy(ArtifactClass::Update, &classical, &envelope, &digest),
            Err(VerificationError::Policy(SignatureError::SignatureInvalid))
        );
    }

    #[test]
    fn classical_only_policy_verifies_trusted_ed25519_envelope() {
        let (signing_key, pubkey, key_id) = test_signing_key(0x51);
        let digest = [0xEEu8; DIGEST_LEN];

        REVOCATION_REGISTRY
            .lock()
            .trusted_keys
            .insert(pubkey, String::from("test-classical-pub"));

        let envelope = sign_envelope_ed25519(digest, &signing_key, key_id, &[]);
        let classical = SignaturePolicy::classical_only();
        let report = verify_envelope_with_policy(
            ArtifactClass::Package,
            &classical,
            &envelope,
            &digest,
        )
        .expect("trusted Ed25519 key should verify under ClassicalOnly");

        assert_eq!(report.level, ProtectionLevel::ClassicalOnly);
        assert!(report.verified.contains(SignatureAlgorithm::Ed25519));
        assert!(report.present.contains(SignatureAlgorithm::Ed25519));

        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pubkey);
    }
}
