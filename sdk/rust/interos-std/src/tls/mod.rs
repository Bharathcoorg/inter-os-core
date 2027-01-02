// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Pure `no_std` On-Device TLS 1.3 Client (RFC 8446)
//!
//! Provides sovereign userspace TLS 1.3 encryption and authentication:
//! - Cipher suite: `TLS_CHACHA20_POLY1305_SHA256` (0x1303)
//! - Key exchange: `x25519` (0x001d)
//! - Handshake state machine: ClientHello -> ServerHello -> EncryptedExtensions -> Certificate -> CertificateVerify -> Finished
//! - DER Certificate parser & validator
//! - Bounded record layer with AEAD encryption & decryption
//! Pure Rust, zero third-party dependencies, zero heap allocations.
//!
//! WHAT IS NOT HERE, because a list of what a client provides is read as a list
//! of what a device can do: there is no ALPN. The ClientHello writer in
//! `handshake.rs` emits five extensions -- supported_versions, supported_groups,
//! signature_algorithms, key_share and, on request, server_name -- and none of
//! them names an application protocol, so this client offers the server nothing
//! to negotiate and cannot say it speaks HTTP/1.1 and not HTTP/2. There is also
//! no TLS 1.2 or earlier: `SUPPORTED_VERSIONS` holds TLS 1.3 alone, and a server
//! that cannot do 1.3 cannot be spoken to at all. See the transport ceiling
//! note in `apps/browser/src/http.rs`.

pub mod certificate;
pub mod client;
pub mod ed25519;
pub mod handshake;
pub mod record;
pub mod trust;

#[cfg(test)]
mod tests;

pub use certificate::{
    CertificateVerifier, DefaultCertVerifier, ParsedCertificate, SIG_SCHEME_ED25519,
};
pub use client::{
    HandshakeReader, MAX_HANDSHAKE_MESSAGE_BYTES, MemoryStream, TlsClient, TlsClientSession,
    TlsConfig, TlsStream,
};
pub use handshake::{
    HandshakeClient, HandshakeState, KeyExchangePolicy, TLS_CIPHER_CHACHA20_POLY1305_SHA256,
    TLS_VERSION_1_3,
};
pub use record::{
    compute_nonce, ContentType, RecordCipher, MAX_PLAINTEXT_LEN, RECORD_HEADER_LEN,
    TLS_LEGACY_VERSION,
};
pub use trust::{
    status as trust_status, ClockValidity, CrlStatus, ReadError as TlsTrustReadError,
    TrustStatus, load as load_device_trust_anchors,
};

/// TLS 1.3 Error conditions.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TlsError {
    InvalidContentType,
    InvalidRecordVersion,
    BadRecordLength,
    RecordTooLarge,
    BufferTooSmall,
    DecryptionFailed,
    BadHandshakeMessage,
    UnexpectedMessage,
    UnsupportedCipherSuite,
    UnsupportedVersion,
    CertificateParsingError,
    CertificateVerificationFailed,
    /// The certificate's own `notAfter` instant is behind the clock the
    /// verifier was given. Reported separately from a generic failure because
    /// the fix belongs to the calendar, not to the key.
    CertificateExpired,
    /// The certificate's `notBefore` instant is ahead of that clock.
    CertificateNotYetValid,
    InvalidSignature,
    VerifyDataMismatch,
    IoError,
    KeyDerivationError,
    PostQuantumKeyExchangeRequired,
    UnsupportedSignatureScheme,
    Unavailable,
}
