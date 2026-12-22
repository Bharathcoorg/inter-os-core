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
//! **never** read from the artifact or its envelope. This kernel build verifies
//! Ed25519, ML-DSA-65 and ML-DSA-87 ([`supported_algorithms`]); SLH-DSA-SHA2-128s
//! and ECDSA-P256-SHA256 are not implemented in the kernel envelope path and
//! always return `false`, failing closed without falling back to Ed25519.
//!
//! # Stack cost of the post-quantum branch
//!
//! The first-party ML-DSA verifier is not a small function: its peak stack was
//! measured on the host release build at just under 65 KiB for all three
//! parameter sets (44, 65 and 87), and it has not been measured on the
//! constrained target. A kernel task's stack is 128 KiB
//! (`crate::task::TASK_STACK_SIZE`), so the verification fits a task stack with
//! headroom, but it does not fit a 16 KiB stack: a caller that reaches this
//! seam from a small stack has to run the verification somewhere else, and the
//! figures here are a host measurement, not a device measurement.
//!
//! # Trust-domain separation
//!
//! [`KernelSignatureVerifier`] resolves `key_id` (the 32-byte SHA-256 digest of
//! the public key) strictly within the trust store for the requested
//! [`ArtifactClass`]:
//! - [`ArtifactClass::Package`] queries only the package publisher trust store
//!   (`RevocationRegistry::trusted_keys` / `is_key_trusted`, and the
//!   post-quantum roots in `RevocationRegistry::trusted_pq_keys`).
//! - [`ArtifactClass::Update`], [`ArtifactClass::Recovery`], and
//!   [`ArtifactClass::BootImage`] query only the update trust store
//!   (`RevocationRegistry::trusted_update_keys` / `is_update_key_trusted`, and
//!   the post-quantum roots in `RevocationRegistry::trusted_update_pq_keys`).

use interos_pqc::{
    mldsa::{ml_dsa_65_verify, ml_dsa_87_verify, PublicKey},
    AlgorithmSet, ProtectionReport, SignatureAlgorithm, SignatureEnvelope, SignatureError,
    SignaturePolicy, SignatureVerifier, DIGEST_LEN, KEY_ID_LEN, ML_DSA_65_PUBLIC_KEY_LEN,
    ML_DSA_87_PUBLIC_KEY_LEN,
};

use crate::crypto::constant_time_eq_32;
use crate::crypto::ed25519::{verify_signature_with_key, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use crate::crypto::sha256::Sha256;
use crate::package::revocation::{pq_key_id, REVOCATION_REGISTRY};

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
/// This build verifies Ed25519 and the two ML-DSA parameter sets the
/// post-quantum crate implements (ML-DSA-65 and ML-DSA-87). SLH-DSA-SHA2-128s
/// and `EcdsaP256Sha256` are not implemented here and fail closed.
pub fn supported_algorithms() -> AlgorithmSet {
    let mut set = AlgorithmSet::empty();
    set.insert(SignatureAlgorithm::Ed25519);
    set.insert(SignatureAlgorithm::MlDsa65);
    set.insert(SignatureAlgorithm::MlDsa87);
    set
}

/// Returns `true` if this kernel build implements verification for `algorithm`.
pub const fn is_algorithm_supported(algorithm: SignatureAlgorithm) -> bool {
    matches!(
        algorithm,
        SignatureAlgorithm::Ed25519 | SignatureAlgorithm::MlDsa65 | SignatureAlgorithm::MlDsa87
    )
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
/// The policy requires both a classical and a post-quantum signature, and this
/// build implements both of them. It still fails closed on a device that has
/// no post-quantum trust root installed: the signature then has no key the
/// device trusts, and the envelope is refused rather than accepted on its
/// classical signature alone.
///
/// WHY THIS POLICY IS STRICT WHERE [`target_policy_for`] IS TOLERANT: the
/// enforced policy permits exactly the algorithms it requires, so an envelope
/// that smuggles in an extra scheme is refused (`AlgorithmNotPermitted`)
/// rather than ignored. An ignored entry is an entry whose signature was never
/// verified and whose key was never resolved, and tolerating one would let an
/// artifact carry an unverified scheme past a check that claims to be hybrid.
/// The generic hybrid policy deliberately permits several algorithms so that
/// an envelope naming one of them is not refused merely for naming it; that
/// tolerance exists for host tooling that has to read artifacts signed under
/// the platform's wider interop set ([`target_policy_for`]), and the
/// enforcement seam never inherits it.
pub fn policy_for(class: ArtifactClass) -> SignaturePolicy {
    match class {
        ArtifactClass::Package
        | ArtifactClass::Update
        | ArtifactClass::Recovery
        | ArtifactClass::BootImage => SignaturePolicy::new(
            &[SignatureAlgorithm::Ed25519, SignatureAlgorithm::MlDsa65],
            &[SignatureAlgorithm::Ed25519, SignatureAlgorithm::MlDsa65],
        ),
    }
}

/// Returns the device-owned [`SignaturePolicy`] enforced for a native `.rapp`
/// package envelope.
///
/// WHY THIS POLICY IS STRICTER THAN THE GENERIC HYBRID POLICY: the generic
/// hybrid policy deliberately permits several algorithms so that an envelope
/// naming one of them is not refused merely for naming it. A package envelope
/// has no such tolerance: a package that carries an algorithm the device did
/// not ask for is refused rather than ignored, because an ignored entry is an
/// entry whose signature was never verified and whose key was never resolved.
///
/// The required set is Ed25519 plus ML-DSA-65, and both are verified
/// independently. A weaker signature is never accepted as a substitute for the
/// one that is missing.
pub fn rapp_package_policy() -> SignaturePolicy {
    SignaturePolicy::new(
        &[SignatureAlgorithm::Ed25519, SignatureAlgorithm::MlDsa65],
        &[SignatureAlgorithm::Ed25519, SignatureAlgorithm::MlDsa65],
    )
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
    bound_classical_key: Option<[u8; 32]>,
}

impl KernelSignatureVerifier {
    /// Creates a verifier bound to the trust domain of `class`.
    pub const fn new(class: ArtifactClass) -> Self {
        Self {
            class,
            bound_classical_key: None,
        }
    }

    /// Creates a verifier whose classical signature is checked against one
    /// named publisher key.
    ///
    /// WHY the key is bound rather than looked up: an artifact states which
    /// publisher signed it, and the envelope's classical signature has to be
    /// that publisher's signature. Resolving the key from the trust store
    /// instead would admit an envelope signed by a *different* trusted
    /// publisher, and the header's publisher field would then be a claim
    /// nobody checked.
    pub const fn with_classical_key(class: ArtifactClass, publisher_key: [u8; 32]) -> Self {
        Self {
            class,
            bound_classical_key: Some(publisher_key),
        }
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

    /// Resolves the post-quantum public key the envelope names, within the
    /// trust domain of this verifier.
    ///
    /// WHY the key is copied out of the registry: the verification itself is
    /// thousands of modular multiplications, and holding the registry lock
    /// across it would keep every other trust decision waiting for it.
    ///
    /// WHY the algorithm has to match the stored root: a root stored for
    /// ML-DSA-65 is not a root for ML-DSA-87, and a signature that names one
    /// algorithm must not be checked against a key installed for the other.
    fn resolve_trusted_pq_key(
        &self,
        key_id: &[u8; KEY_ID_LEN],
        algorithm: SignatureAlgorithm,
    ) -> Option<alloc::vec::Vec<u8>> {
        let registry = REVOCATION_REGISTRY.lock();
        let root = match self.class {
            ArtifactClass::Package => registry.pq_trust_root(key_id)?,
            ArtifactClass::Update | ArtifactClass::Recovery | ArtifactClass::BootImage => {
                registry.update_pq_trust_root(key_id)?
            }
        };
        if root.algorithm != algorithm {
            return None;
        }
        // WHY the identifier is checked again here: the store is keyed by the
        // identifier, but a root whose bytes do not hash to the identifier it
        // is filed under is a record that cannot be trusted to name itself.
        if !constant_time_eq_32(&pq_key_id(&root.public_key), key_id) {
            return None;
        }
        Some(root.public_key.clone())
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
                match self.bound_classical_key {
                    Some(publisher_key) => {
                        // WHY the identifier is checked as well as the key: the
                        // envelope names the key it was signed with, and an
                        // envelope whose name does not match the key the
                        // artifact names is an envelope about a different
                        // publisher.
                        if !constant_time_eq_32(&key_id_for_ed25519_key(&publisher_key), key_id) {
                            return false;
                        }
                        verify_signature_with_key(&publisher_key, message, sig_bytes)
                    }
                    None => {
                        let Some(pubkey) = self.resolve_trusted_ed25519_key(key_id) else {
                            return false;
                        };
                        verify_signature_with_key(&pubkey, message, sig_bytes)
                    }
                }
            }
            SignatureAlgorithm::MlDsa65 => {
                let Some(key) = self.resolve_trusted_pq_key(key_id, SignatureAlgorithm::MlDsa65)
                else {
                    return false;
                };
                let Ok(bytes): Result<[u8; ML_DSA_65_PUBLIC_KEY_LEN], _> = key.as_slice().try_into()
                else {
                    return false;
                };
                let public_key = PublicKey::<ML_DSA_65_PUBLIC_KEY_LEN>::from_bytes(bytes);
                ml_dsa_65_verify(&public_key, message, &[], signature)
            }
            SignatureAlgorithm::MlDsa87 => {
                let Some(key) = self.resolve_trusted_pq_key(key_id, SignatureAlgorithm::MlDsa87)
                else {
                    return false;
                };
                let Ok(bytes): Result<[u8; ML_DSA_87_PUBLIC_KEY_LEN], _> = key.as_slice().try_into()
                else {
                    return false;
                };
                let public_key = PublicKey::<ML_DSA_87_PUBLIC_KEY_LEN>::from_bytes(bytes);
                ml_dsa_87_verify(&public_key, message, &[], signature)
            }
            // SLH-DSA-SHA2-128s and ECDSA-P256-SHA256 are not implemented in
            // this kernel build and must fail closed without falling back to Ed25519.
            SignatureAlgorithm::SlhDsa128s | SignatureAlgorithm::EcdsaP256Sha256 => false,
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
        Err(err) => Err(classify_policy_error(policy, envelope, err)),
    }
}

/// Verifies a package envelope whose classical signature must be the
/// publisher key the artifact names.
///
/// WHY this is a separate entry point: the package header states which
/// publisher signed the container, and the envelope's classical signature is
/// checked against that key instead of against any trusted key the envelope
/// happens to name. The post-quantum half is still resolved from the device's
/// own post-quantum trust store, so the artifact never chooses the root its
/// post-quantum signature is checked against.
pub fn verify_package_envelope(
    class: ArtifactClass,
    policy: &SignaturePolicy,
    envelope: &SignatureEnvelope,
    expected_digest: &[u8; DIGEST_LEN],
    publisher_key: &[u8; 32],
) -> Result<ProtectionReport, VerificationError> {
    let verifier = KernelSignatureVerifier::with_classical_key(class, *publisher_key);
    match policy.verify(envelope, expected_digest, &verifier) {
        Ok(report) => Ok(report),
        Err(err) => Err(classify_policy_error(policy, envelope, err)),
    }
}

/// Turns a policy refusal into the seam's own error.
///
/// WHY the unimplemented-algorithm case is separated: a signature that does not
/// verify because this build cannot verify that scheme is a different fault
/// from a signature that does not verify because it is wrong, and a caller
/// that is told the wrong one is told the wrong thing about what to fix.
fn classify_policy_error(
    policy: &SignaturePolicy,
    envelope: &SignatureEnvelope,
    err: SignatureError,
) -> VerificationError {
    if err == SignatureError::SignatureInvalid {
        let unsupported = unsupported_required_algorithms(policy);
        for algorithm in [
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::SlhDsa128s,
            SignatureAlgorithm::MlDsa87,
            SignatureAlgorithm::EcdsaP256Sha256,
        ] {
            if unsupported.contains(algorithm) && envelope.present_algorithms().contains(algorithm) {
                return VerificationError::UnsupportedRequiredAlgorithm(algorithm);
            }
        }
    }
    VerificationError::Policy(err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;
    use ed25519_dalek::{Signer, SigningKey};
    use interos_pqc::{
        mldsa::{ml_dsa_65_keygen, ml_dsa_65_sign_deterministic, SecretKey},
        ProtectionLevel, SignatureEntry, ML_DSA_65_SECRET_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
    };

    fn test_signing_key(seed_byte: u8) -> (SigningKey, [u8; PUBLIC_KEY_LEN], [u8; KEY_ID_LEN]) {
        let signing_key = SigningKey::from_bytes(&[seed_byte; 32]);
        let pubkey = signing_key.verifying_key().to_bytes();
        let key_id = key_id_for_ed25519_key(&pubkey);
        (signing_key, pubkey, key_id)
    }

    /// An ML-DSA-65 key pair and the identifier the envelope names it by.
    fn test_pq_key(seed_byte: u8) -> (SecretKey<ML_DSA_65_SECRET_KEY_LEN>, [u8; KEY_ID_LEN]) {
        let (public_key, secret_key) =
            ml_dsa_65_keygen(&[seed_byte; 32]).expect("ML-DSA-65 key generation succeeds");
        let key_id = pq_key_id(public_key.as_slice());
        (secret_key, key_id)
    }

    /// Builds a hybrid envelope whose two signatures cover the final envelope.
    ///
    /// WHY the signature lengths are fixed first: the signed message carries
    /// the length of every signature, so the entries have to carry the real
    /// lengths before the message is computed, and the signatures are filled in
    /// once the message is final.
    fn hybrid_envelope(
        digest: [u8; DIGEST_LEN],
        ed25519: &SigningKey,
        ed25519_key_id: [u8; KEY_ID_LEN],
        pq: &SecretKey<ML_DSA_65_SECRET_KEY_LEN>,
        pq_key_id: [u8; KEY_ID_LEN],
    ) -> SignatureEnvelope {
        let mut envelope = SignatureEnvelope {
            payload_digest: digest,
            entries: vec![
                SignatureEntry {
                    algorithm: SignatureAlgorithm::Ed25519,
                    key_id: ed25519_key_id,
                    signature: vec![0u8; SIGNATURE_LEN],
                },
                SignatureEntry {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    key_id: pq_key_id,
                    signature: vec![0u8; ML_DSA_65_SIGNATURE_LEN],
                },
            ],
        };
        let message = envelope
            .signed_message()
            .expect("the envelope signs over a message it can compute");
        envelope.entries[0].signature = ed25519.sign(&message).to_bytes().to_vec();
        let pq_signature = ml_dsa_65_sign_deterministic(pq, &message, &[])
            .expect("ML-DSA-65 signing succeeds");
        envelope.entries[1].signature = pq_signature.as_slice().to_vec();
        envelope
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
        let message = envelope
            .signed_message()
            .expect("the envelope signs over a message it can compute");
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

    /// The device policy asks for a classical and a post-quantum signature, and
    /// this build implements both. An envelope whose post-quantum signature is
    /// not good is therefore refused as a bad signature -- it is no longer the
    /// "unimplemented algorithm" case, because the algorithm is implemented.
    #[test]
    fn policy_for_requires_mldsa65_and_refuses_a_bad_post_quantum_signature() {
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

        // The kernel seam reports the same refusal, and does not claim the
        // algorithm is unimplemented.
        assert_eq!(
            verify_envelope(ArtifactClass::Update, &envelope, &digest),
            Err(VerificationError::Policy(SignatureError::SignatureInvalid))
        );

        REVOCATION_REGISTRY
            .lock()
            .trusted_update_keys
            .remove(&pubkey);
    }

    /// The device verifies a hybrid envelope when the owner installed both
    /// roots, and reports the hybrid protection it established.
    ///
    /// WHY this is the case the whole path exists for: a device that verifies
    /// the classical signature alone would accept the downgrade this policy
    /// refuses, so the post-quantum half has to be checked and has to be
    /// checkable against a root the owner installed.
    #[test]
    fn a_hybrid_envelope_verifies_against_installed_roots() {
        let (signing_key, pubkey, ed_key_id) = test_signing_key(0x71);
        let (pq_secret, pq_key_id) = test_pq_key(0x72);
        let digest = [0x5Au8; DIGEST_LEN];

        {
            let mut registry = REVOCATION_REGISTRY.lock();
            registry
                .trusted_keys
                .insert(pubkey, String::from("hybrid-publisher"));
            registry
                .grant_pq_trust_root(
                    false,
                    SignatureAlgorithm::MlDsa65,
                    &{
                        let (public_key, _) = ml_dsa_65_keygen(&[0x72u8; 32])
                            .expect("ML-DSA-65 key generation succeeds");
                        public_key.as_slice().to_vec()
                    },
                    "hybrid-publisher",
                )
                .expect("the post-quantum trust store has room");
        }

        let envelope = hybrid_envelope(
            digest,
            &signing_key,
            ed_key_id,
            &pq_secret,
            pq_key_id,
        );
        let report = verify_envelope(ArtifactClass::Package, &envelope, &digest)
            .expect("a hybrid envelope with two installed roots verifies");
        assert_eq!(report.level, ProtectionLevel::Hybrid);
        assert!(report.verified.contains(SignatureAlgorithm::Ed25519));
        assert!(report.verified.contains(SignatureAlgorithm::MlDsa65));

        let mut registry = REVOCATION_REGISTRY.lock();
        registry.trusted_keys.remove(&pubkey);
        registry.trusted_pq_keys.remove(&pq_key_id);
    }

    /// An envelope that smuggles an extra scheme is refused, not ignored: the
    /// enforced policy permits exactly the algorithms it requires.
    ///
    /// WHY this is the case the strict policy exists for: the generic hybrid
    /// table tolerates an envelope that names an extra permitted algorithm,
    /// because only the *required* entries are verified. An OTA or boot
    /// envelope carrying an additional SLH-DSA entry signed by nobody would
    /// therefore have been admitted under the tolerant table -- the extra
    /// entry's signature was never checked and its key was never resolved.
    /// The enforced policy (`policy_for`) refuses it with
    /// `AlgorithmNotPermitted`; the control half pins that the tolerance now
    /// lives only in `target_policy_for`, and that the two real signatures in
    /// the smuggled envelope are genuinely good (otherwise the refusal could
    /// be passing for the wrong reason).
    #[test]
    fn an_envelope_that_smuggles_an_extra_scheme_is_refused_not_ignored() {
        let (signing_key, pubkey, ed_key_id) = test_signing_key(0x81);
        let (pq_secret, pq_key_id) = test_pq_key(0x82);
        let pq_public = {
            let (public_key, _) = ml_dsa_65_keygen(&[0x82u8; 32]).expect("ML-DSA-65 key generation succeeds");
            public_key.as_slice().to_vec()
        };
        let digest = [0x9Du8; DIGEST_LEN];

        // A hybrid envelope with both required signatures genuinely good, plus
        // a third entry naming SLH-DSA with a placeholder signature nobody
        // produced: the entry the enforced policy must refuse to ignore.
        let mut envelope = SignatureEnvelope {
            payload_digest: digest,
            entries: vec![
                SignatureEntry {
                    algorithm: SignatureAlgorithm::Ed25519,
                    key_id: ed_key_id,
                    signature: vec![0u8; SIGNATURE_LEN],
                },
                SignatureEntry {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    key_id: pq_key_id,
                    signature: vec![0u8; ML_DSA_65_SIGNATURE_LEN],
                },
                SignatureEntry {
                    algorithm: SignatureAlgorithm::SlhDsa128s,
                    key_id: [0x77u8; KEY_ID_LEN],
                    signature: vec![0x55u8; 64],
                },
            ],
        };
        let message = envelope
            .signed_message()
            .expect("the envelope signs over a message it can compute");
        envelope.entries[0].signature = signing_key.sign(&message).to_bytes().to_vec();
        let pq_signature = ml_dsa_65_sign_deterministic(&pq_secret, &message, &[])
            .expect("ML-DSA-65 signing succeeds");
        envelope.entries[1].signature = pq_signature.as_slice().to_vec();

        // The enforced policy refuses the smuggled entry for every class, and
        // refuses it before any signature work: no roots are installed here,
        // and the refusal must not depend on them.
        for class in [
            ArtifactClass::Package,
            ArtifactClass::Update,
            ArtifactClass::Recovery,
            ArtifactClass::BootImage,
        ] {
            assert_eq!(
                verify_envelope(class, &envelope, &digest),
                Err(VerificationError::Policy(SignatureError::AlgorithmNotPermitted)),
                "the enforced policy for {class:?} must refuse an unverified extra entry"
            );
        }

        // The control: under the *generic* table the same envelope is admitted
        // (the extra entry is permitted and never verified), which is exactly
        // the tolerance the enforcement seam no longer inherits. The two real
        // signatures verify, so this also proves the refusal above was about
        // the smuggled entry and not about bad signatures.
        //
        // WHY the control runs in the package domain: the update-domain maps
        // are admission-relevant state other tests read, and this control
        // only needs to show the generic table's tolerance -- the package
        // domain carries it identically and keeps this test off the update
        // state's serialization.
        {
            let mut registry = REVOCATION_REGISTRY.lock();
            registry
                .trusted_keys
                .insert(pubkey, String::from("smuggle-pkg-publisher"));
            registry
                .grant_pq_trust_root(false, SignatureAlgorithm::MlDsa65, &pq_public, "smuggle-pkg-publisher")
                .expect("the post-quantum trust store has room");
        }
        let generic = target_policy_for(ArtifactClass::Package);
        let verifier = KernelSignatureVerifier::new(ArtifactClass::Package);
        assert!(
            generic.verify(&envelope, &digest, &verifier).is_ok(),
            "the generic target table tolerates the extra entry; the enforcement seam must not"
        );

        let mut registry = REVOCATION_REGISTRY.lock();
        registry.trusted_keys.remove(&pubkey);
        registry.trusted_pq_keys.remove(&pq_key_id);
    }

    /// A post-quantum root installed for one trust domain does not serve the
    /// other.
    #[test]
    fn a_post_quantum_root_does_not_cross_the_trust_domains() {
        // WHY the OTA mutex: this test transiently installs an update-domain
        // post-quantum root in the global registry, and the update-domain
        // trust state is admission-relevant state the OTA and boot tests
        // read. The two must not overlap, or an admission test could observe
        // a root this test has not finished removing.
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let (signing_key, pubkey, ed_key_id) = test_signing_key(0x73);
        let (pq_secret, pq_key_id) = test_pq_key(0x74);
        let digest = [0x6Bu8; DIGEST_LEN];

        {
            let mut registry = REVOCATION_REGISTRY.lock();
            registry
                .trusted_update_keys
                .insert(pubkey, String::from("update-publisher"));
            registry
                .grant_pq_trust_root(
                    true,
                    SignatureAlgorithm::MlDsa65,
                    &{
                        let (public_key, _) = ml_dsa_65_keygen(&[0x74u8; 32])
                            .expect("ML-DSA-65 key generation succeeds");
                        public_key.as_slice().to_vec()
                    },
                    "update-publisher",
                )
                .expect("the post-quantum trust store has room");
        }

        let envelope = hybrid_envelope(digest, &signing_key, ed_key_id, &pq_secret, pq_key_id);

        // The update domain accepts it...
        assert!(verify_envelope(ArtifactClass::Update, &envelope, &digest).is_ok());
        // ...and the package domain does not, because the root is not in it.
        assert_eq!(
            verify_envelope(ArtifactClass::Package, &envelope, &digest),
            Err(VerificationError::Policy(SignatureError::SignatureInvalid))
        );

        let mut registry = REVOCATION_REGISTRY.lock();
        registry.trusted_update_keys.remove(&pubkey);
        registry.trusted_update_pq_keys.remove(&pq_key_id);
    }

    /// A post-quantum root the owner never installed is not trusted, and a
    /// signature that verifies against it is still refused.
    #[test]
    fn an_uninstalled_post_quantum_root_is_refused() {
        let (signing_key, pubkey, ed_key_id) = test_signing_key(0x75);
        let (pq_secret, pq_key_id) = test_pq_key(0x76);
        let digest = [0x7Cu8; DIGEST_LEN];

        REVOCATION_REGISTRY
            .lock()
            .trusted_keys
            .insert(pubkey, String::from("classical-only-publisher"));

        let envelope = hybrid_envelope(digest, &signing_key, ed_key_id, &pq_secret, pq_key_id);
        assert_eq!(
            verify_envelope(ArtifactClass::Package, &envelope, &digest),
            Err(VerificationError::Policy(SignatureError::SignatureInvalid)),
            "the classical signature alone must never satisfy the hybrid policy"
        );

        REVOCATION_REGISTRY.lock().trusted_keys.remove(&pubkey);
    }

    /// A revoked post-quantum root stops working at once.
    #[test]
    fn a_revoked_post_quantum_root_is_refused() {
        let (signing_key, pubkey, ed_key_id) = test_signing_key(0x77);
        let (pq_secret, pq_key_id) = test_pq_key(0x78);
        let digest = [0x8Du8; DIGEST_LEN];

        {
            let mut registry = REVOCATION_REGISTRY.lock();
            registry
                .trusted_keys
                .insert(pubkey, String::from("revoked-publisher"));
            registry
                .grant_pq_trust_root(
                    false,
                    SignatureAlgorithm::MlDsa65,
                    &{
                        let (public_key, _) = ml_dsa_65_keygen(&[0x78u8; 32])
                            .expect("ML-DSA-65 key generation succeeds");
                        public_key.as_slice().to_vec()
                    },
                    "revoked-publisher",
                )
                .expect("the post-quantum trust store has room");
            registry.place_key_on_crl(
                &pq_key_id,
                crate::package::revocation::RevocationReason::KeyCompromised,
                90,
                "owner",
            )
            .expect("the CRL has room");
        }

        let envelope = hybrid_envelope(digest, &signing_key, ed_key_id, &pq_secret, pq_key_id);
        assert_eq!(
            verify_envelope(ArtifactClass::Package, &envelope, &digest),
            Err(VerificationError::Policy(SignatureError::SignatureInvalid))
        );

        let mut registry = REVOCATION_REGISTRY.lock();
        registry.trusted_keys.remove(&pubkey);
        registry.trusted_pq_keys.remove(&pq_key_id);
        // WHY the revocation entry is removed too: the registry is a global, and
        // a revocation this test made would otherwise be in force for the rest
        // of the run.
        registry.revoked_keys.remove(&pq_key_id);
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
        let bytes = envelope
            .to_bytes()
            .expect("the envelope writes bytes the format allows");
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
