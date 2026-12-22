// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! RISC-V crypto seam: the classical Ed25519 verification backend.
//!
//! This is the RISC-V side of the crypto seam the AArch64 kernel carries in
//! `kernel-aarch64/src/crypto.rs`. The functions here are ported
//! function-for-function from that file's Ed25519 section, over the same
//! `ed25519-dalek` backend (the same crate family the AArch64 kernel already
//! depends on), so a signature that verifies on one architecture verifies on
//! this one for the same reason: one backend, one set of rules.
//!
//! WHAT IS DELIBERATELY NOT HERE YET:
//!
//! * The hash and MAC primitives (SHA-256, HMAC-SHA-256) live in the shared
//!   core crate (`interos_kernel_core::crypto`) and are used from there —
//!   the RAPP parser recomputes payload digests with the core `Sha256`, not
//!   with an architecture copy.
//! * The boolean `verify_ed25519_signature` wrapper the AArch64 file carries
//!   is omitted: its callers there are the OTA and killswitch paths, which
//!   this architecture does not have yet. Adding it now would be dead code
//!   in a binary crate; it returns with the first consumer (the OTA port).
//! * The random-number and keystore helpers are core-crate candidates whose
//!   entropy source needs an `rdseed`/`time` HAL; they arrive with the
//!   subsystems that need them, not before.

/// Why a typed Ed25519 verification was refused.
///
/// WHY the two reasons are distinct: a publisher key that does not decode is
/// a malformed container (or a malformed trust record), while a key that
/// decodes but does not verify over the message is a forged or tampered
/// container. Callers that report on the fault — the RAPP parser's refusal
/// vocabulary — need to tell the two apart; a boolean cannot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ed25519VerifyError {
    /// The public key bytes are not a valid Ed25519 point encoding.
    InvalidKey,
    /// The key is valid but the signature does not verify over the message.
    InvalidSignature,
}

/// Typed Ed25519 verification over the ed25519-dalek backend.
///
/// WHY this exists beside a boolean: the RAPP package parser
/// (`package::rapp`) must report an undecodable publisher key differently
/// from a signature that does not verify, and both report through the one
/// crypto seam so the verification backend stays in exactly one place.
pub fn verify_ed25519_signature_checked(
    message: &[u8],
    public_key: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), Ed25519VerifyError> {
    use ed25519_dalek::{Signature, VerifyingKey};

    let key =
        VerifyingKey::from_bytes(public_key).map_err(|_| Ed25519VerifyError::InvalidKey)?;
    let sig = Signature::from_bytes(signature);
    key.verify_strict(message, &sig)
        .map_err(|_| Ed25519VerifyError::InvalidSignature)
}

/// Signs a message with an Ed25519 private key. Only an offline publisher or
/// update-signing service holds such a key; the kernel only ever verifies.
/// The in-kernel caller is the boot self-test's fixed test-vector builder
/// (`package::rapp::build_signed_test_package_v2`), never a device root.
pub fn sign_ed25519_signature(secret_key: &[u8; 32], message: &[u8]) -> [u8; 64] {
    use ed25519_dalek::{Signer, SigningKey};

    let signing_key = SigningKey::from_bytes(secret_key);
    signing_key.sign(message).to_bytes()
}

/// Derives the Ed25519 public key matching a signing key.
pub fn ed25519_public_key(secret_key: &[u8; 32]) -> [u8; 32] {
    use ed25519_dalek::{SigningKey, VerifyingKey};

    let signing_key = SigningKey::from_bytes(secret_key);
    VerifyingKey::from(&signing_key).to_bytes()
}