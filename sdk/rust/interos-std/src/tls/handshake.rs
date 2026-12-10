// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! TLS 1.3 Client Handshake State Machine (RFC 8446 Section 4 & 7)
//!
//! Handles:
//! - ClientHello encoding (x25519 key share, TLS_CHACHA20_POLY1305_SHA256, SNI)
//! - ServerHello decoding and verification
//! - Cryptographic key schedule (Early Secret -> Handshake Secret -> Master Secret)
//! - EncryptedExtensions, Certificate, CertificateVerify, and Finished handling
//! - Client Finished generation
//! Pure `#![no_std]`, zero heap allocations.

use super::certificate::{
    declares_advertised_scheme, enforce_ca_constraints, is_supported_sig_scheme,
    spki_is_verifiable, transcript_hash_len, verify_link, CertificateVerifier, CrlStatus,
    ParsedCertificate, MAX_REFERENCE_IDENTITY_LEN, SUPPORTED_SIG_SCHEMES,
};
use super::ed25519::Sha512;
use super::record::{ContentType, RecordCipher, RECORD_HEADER_LEN};
use super::TlsError;
use crate::crypto::hkdf::{derive_secret, empty_hash, hkdf_expand_label, hkdf_extract};
use crate::crypto::hmac::HmacSha256;
use crate::crypto::sha256::Sha256;
use crate::crypto::sha384::Sha384;
use crate::crypto::x25519::{x25519, x25519_base};
use interos_pqc::{
    ml_kem_768_decapsulate, ml_kem_768_keygen, ML_KEM_768_CT_LEN, ML_KEM_768_DK_LEN,
    ML_KEM_768_EK_LEN, ML_KEM_768_SS_LEN,
};

pub const HANDSHAKE_CLIENT_HELLO: u8 = 1;
pub const HANDSHAKE_SERVER_HELLO: u8 = 2;
pub const HANDSHAKE_ENCRYPTED_EXTENSIONS: u8 = 8;
pub const HANDSHAKE_CERTIFICATE: u8 = 11;
pub const HANDSHAKE_CERTIFICATE_VERIFY: u8 = 15;
pub const HANDSHAKE_FINISHED: u8 = 20;

pub const EXT_SERVER_NAME: u16 = 0x0000;
pub const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
pub const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
pub const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
pub const EXT_KEY_SHARE: u16 = 0x0033;

pub const TLS_CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
pub const GROUP_X25519: u16 = 0x001d;
/// Hybrid post-quantum / classical key exchange group X25519MLKEM768 (IANA 0x11EC = 4588,
/// RFC 10024 / RFC 9954).
///
/// Harvest-now-decrypt-later caveat: negotiating X25519MLKEM768 protects new
/// sessions' key exchange against future quantum decryption of recorded
/// handshakes, but it does NOT retroactively protect traffic recorded before
/// hybrid key exchange was enabled. Session authentication also remains
/// classical until post-quantum signature schemes are implemented.
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;
pub const X25519_KEY_LEN: usize = 32;
pub const X25519_MLKEM768_CLIENT_SHARE_LEN: usize = ML_KEM_768_EK_LEN + X25519_KEY_LEN;
pub const X25519_MLKEM768_SERVER_SHARE_LEN: usize = ML_KEM_768_CT_LEN + X25519_KEY_LEN;
pub const TLS_VERSION_1_3: u16 = 0x0304;

/// One source of truth for the groups: this exact list is what the ClientHello
/// writes into `supported_groups` and what a ServerHello `key_share` is checked
/// against. `GROUP_X25519_MLKEM768` (`0x11EC`) is preferred, with
/// `GROUP_X25519` (`0x001D`) fallback if the peer only supports classical X25519.
pub const SUPPORTED_GROUPS: [u16; 2] = [GROUP_X25519_MLKEM768, GROUP_X25519];

/// One source of truth for the cipher suites: advertised and accepted from the
/// same list.
pub const SUPPORTED_CIPHER_SUITES: [u16; 1] = [TLS_CIPHER_CHACHA20_POLY1305_SHA256];

/// One source of truth for the supported versions written into `supported_versions`
/// and required of a ServerHello.
pub const SUPPORTED_VERSIONS: [u16; 1] = [TLS_VERSION_1_3];

/// Worst-case ClientHello body length: every fixed field, every extension
/// this client writes (including both X25519MLKEM768 and X25519 key shares),
/// and a maximum-length SNI name.
///
/// WHY this exists: the body is written into a fixed 2048-byte stack buffer. A
/// future extension that pushed the encoding past that buffer would panic the
/// guest mid-handshake instead of refusing the connection, so the bound is
/// checked at compile time rather than discovered on a device.
const MAX_CLIENT_HELLO_BODY_LEN: usize = 2 /* legacy_version */
    + 32 /* random */
    + 1 /* legacy_session_id length */
    + 32 /* legacy_session_id */
    + 2 /* cipher_suites length */
    + 2 * SUPPORTED_CIPHER_SUITES.len()
    + 1 /* compression methods length */
    + 1 /* compression method */
    + 2 /* extensions length */
    + 4 /* supported_versions extension */
    + 1 /* supported_versions list length */
    + 2 * SUPPORTED_VERSIONS.len()
    + 4 /* supported_groups extension */
    + 2 /* supported_groups list length */
    + 2 * SUPPORTED_GROUPS.len()
    + 4 /* signature_algorithms extension */
    + 2 /* signature_algorithms list length */
    + 2 * SUPPORTED_SIG_SCHEMES.len()
    + 4 /* key_share extension */
    + 2 /* key_share list length */
    + (2 + 2 + X25519_MLKEM768_CLIENT_SHARE_LEN) /* X25519MLKEM768 key_share entry */
    + (2 + 2 + X25519_KEY_LEN) /* X25519 fallback key_share entry */
    + 4 /* server_name extension */
    + 2 /* server_name list length */
    + 1 /* host_name type */
    + 2 /* host_name length */
    + MAX_REFERENCE_IDENTITY_LEN;

/// The ClientHello body buffer must be able to hold the worst case.
const _: () = assert!(MAX_CLIENT_HELLO_BODY_LEN <= 2048);

/// Deepest certificate chain this client will walk before failing closed.
pub const MAX_CHAIN_DEPTH: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyExchangePolicy {
    /// Prefer `X25519MLKEM768` (0x11EC) and permit classical `X25519` (0x001D)
    /// fallback if the server only supports classical X25519.
    HybridPreferredWithClassicalFallback,
    /// Require `X25519MLKEM768` (0x11EC) and refuse classical `X25519` fallback.
    HybridRequired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeState {
    Initial,
    ClientHelloSent,
    ServerHelloReceived,
    EncryptedExtensionsReceived,
    CertificateReceived,
    CertificateVerifyReceived,
    ServerFinishedReceived,
    Connected,
    Failed,
}

/// The handshake messages hashed with the algorithms the non-SHA-256 advertised
/// signature schemes name.
///
/// WHY a second copy of every update: RFC 8446 Section 4.4.3 takes the
/// `Transcript-Hash` inside `CertificateVerify` from the signature algorithm, not
/// from the cipher suite, so a P-384 leaf signs a SHA-384 hash of exactly the
/// bytes the record layer has already absorbed into SHA-256. The messages
/// themselves are not kept anywhere, so the only way to hold both at the moment
/// the server picks one is to run both over the stream as it passes.
#[derive(Clone, Copy)]
struct SchemeTranscripts {
    sha384: Sha384,
    sha512: Sha512,
}

pub struct HandshakeClient {
    pub state: HandshakeState,
    pub transcript: Sha256,
    scheme_transcripts: SchemeTranscripts,
    pub client_private_key: [u8; 32],
    pub client_public_key: [u8; 32],
    pub server_public_key: [u8; 32],
    pub mlkem_ek: [u8; ML_KEM_768_EK_LEN],
    mlkem_dk: [u8; ML_KEM_768_DK_LEN],
    mlkem_ct: [u8; ML_KEM_768_CT_LEN],
    mlkem_ready: bool,
    pub key_exchange_policy: KeyExchangePolicy,
    pub negotiated_group: u16,
    pub client_handshake_traffic_secret: [u8; 32],
    pub server_handshake_traffic_secret: [u8; 32],
    pub client_application_traffic_secret: [u8; 32],
    pub server_application_traffic_secret: [u8; 32],
    pub client_handshake_key: [u8; 32],
    pub client_handshake_iv: [u8; 12],
    pub server_handshake_key: [u8; 32],
    pub server_handshake_iv: [u8; 12],
    pub client_application_key: [u8; 32],
    pub client_application_iv: [u8; 12],
    pub server_application_key: [u8; 32],
    pub server_application_iv: [u8; 12],
    /// The revocation status the certificate walk ended with.
    ///
    /// WHY it is reported rather than assumed: a handshake that says "verified"
    /// must also be able to say whether a revocation list was consulted. The
    /// absence of a list is its own answer ([`CrlStatus::NoCrlAvailable`]) and
    /// is never presented as "not revoked".
    pub crl_status: CrlStatus,
}

impl HandshakeClient {
    pub const fn negotiated_key_exchange_is_hybrid(&self) -> bool {
        self.negotiated_group == GROUP_X25519_MLKEM768
    }

    /// Certificate authentication currently remains classical (Ed25519/ECDSA/RSA)
    /// even when hybrid PQ key exchange (`X25519MLKEM768`) is negotiated.
    pub const fn authentication_is_post_quantum(&self) -> bool {
        false
    }

    /// Creates a new handshake state machine with the given client X25519 private key
    /// and fresh TRNG entropy for the ML-KEM-768 keypair.
    pub fn new(client_private_key: [u8; 32]) -> Self {
        let mut seed = [0u8; 64];
        let entropy_ok = crate::get_random(&mut seed).is_ok() && seed != [0u8; 64];
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        d.copy_from_slice(&seed[..32]);
        z.copy_from_slice(&seed[32..64]);
        crate::crypto::zeroize_slice(&mut seed);

        let (mlkem_ek, mlkem_dk, mlkem_ready) = if entropy_ok {
            match ml_kem_768_keygen(&d, &z) {
                Ok((ek, dk)) => (ek, dk, true),
                Err(_) => ([0u8; ML_KEM_768_EK_LEN], [0u8; ML_KEM_768_DK_LEN], false),
            }
        } else {
            ([0u8; ML_KEM_768_EK_LEN], [0u8; ML_KEM_768_DK_LEN], false)
        };
        crate::crypto::zeroize_slice(&mut d);
        crate::crypto::zeroize_slice(&mut z);

        Self::from_parts(client_private_key, mlkem_ek, mlkem_dk, mlkem_ready)
    }

    /// Creates a handshake state machine with explicit ML-KEM-768 `(d, z)` keygen seeds
    /// (for deterministic testing).
    pub fn new_with_mlkem_seed(
        client_private_key: [u8; 32],
        d: &[u8; 32],
        z: &[u8; 32],
    ) -> Result<Self, TlsError> {
        let (mlkem_ek, mlkem_dk) =
            ml_kem_768_keygen(d, z).map_err(|_| TlsError::KeyDerivationError)?;
        Ok(Self::from_parts(client_private_key, mlkem_ek, mlkem_dk, true))
    }

    fn from_parts(
        client_private_key: [u8; 32],
        mlkem_ek: [u8; ML_KEM_768_EK_LEN],
        mlkem_dk: [u8; ML_KEM_768_DK_LEN],
        mlkem_ready: bool,
    ) -> Self {
        let client_public_key = x25519_base(&client_private_key);
        Self {
            state: HandshakeState::Initial,
            transcript: Sha256::new(),
            scheme_transcripts: SchemeTranscripts {
                sha384: Sha384::new(),
                sha512: Sha512::new(),
            },
            client_private_key,
            client_public_key,
            server_public_key: [0u8; 32],
            mlkem_ek,
            mlkem_dk,
            mlkem_ct: [0u8; ML_KEM_768_CT_LEN],
            mlkem_ready,
            key_exchange_policy: KeyExchangePolicy::HybridPreferredWithClassicalFallback,
            negotiated_group: 0,
            client_handshake_traffic_secret: [0u8; 32],
            server_handshake_traffic_secret: [0u8; 32],
            client_application_traffic_secret: [0u8; 32],
            server_application_traffic_secret: [0u8; 32],
            client_handshake_key: [0u8; 32],
            client_handshake_iv: [0u8; 12],
            server_handshake_key: [0u8; 32],
            server_handshake_iv: [0u8; 12],
            client_application_key: [0u8; 32],
            client_application_iv: [0u8; 12],
            server_application_key: [0u8; 32],
            server_application_iv: [0u8; 12],
            crl_status: CrlStatus::NoCrlAvailable,
        }
    }

    /// Absorbs one handshake message into every transcript this client keeps.
    ///
    /// Every message that reaches the key schedule arrives here, so a signature
    /// scheme whose hash is not SHA-256 cannot find a transcript that has fallen
    /// behind the one the records were encrypted from.
    fn update_transcripts(&mut self, message: &[u8]) {
        self.transcript.update(message);
        self.scheme_transcripts.sha384.update(message);
        self.scheme_transcripts.sha512.update(message);
    }

    /// Encodes a complete ClientHello handshake message inside a TLS record.
    ///
    /// Writes the 5-byte record header followed by ClientHello.
    /// Returns total record length.
    ///
    /// Every list written here (cipher suites, versions, groups, signature
    /// algorithms) comes from the same constants the response parsers enforce,
    /// so the client can never advertise a scheme it cannot verify nor accept
    /// one it did not advertise. A hostname that is empty or longer than the
    /// wire field allows is rejected instead of being silently dropped from SNI.
    /// Writes one `KeyShareEntry` for `group` into `out` and returns bytes written.
    fn write_key_share_entry(&self, group: u16, out: &mut [u8]) -> usize {
        match group {
            GROUP_X25519_MLKEM768 => {
                out[0..2].copy_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
                out[2..4].copy_from_slice(&(X25519_MLKEM768_CLIENT_SHARE_LEN as u16).to_be_bytes());
                out[4..4 + ML_KEM_768_EK_LEN].copy_from_slice(&self.mlkem_ek);
                out[4 + ML_KEM_768_EK_LEN..4 + X25519_MLKEM768_CLIENT_SHARE_LEN]
                    .copy_from_slice(&self.client_public_key);
                4 + X25519_MLKEM768_CLIENT_SHARE_LEN
            }
            GROUP_X25519 => {
                out[0..2].copy_from_slice(&GROUP_X25519.to_be_bytes());
                out[2..4].copy_from_slice(&(X25519_KEY_LEN as u16).to_be_bytes());
                out[4..4 + X25519_KEY_LEN].copy_from_slice(&self.client_public_key);
                4 + X25519_KEY_LEN
            }
            _ => 0,
        }
    }

    pub fn encode_client_hello(
        &mut self,
        random: &[u8; 32],
        sni_hostname: Option<&str>,
        out: &mut [u8],
    ) -> Result<usize, TlsError> {
        if !self.mlkem_ready {
            return Err(TlsError::Unavailable);
        }
        let host_bytes: &[u8] = match sni_hostname {
            Some(host) => {
                if host.is_empty() || host.len() > MAX_REFERENCE_IDENTITY_LEN {
                    return Err(TlsError::BufferTooSmall);
                }
                host.as_bytes()
            }
            None => &[],
        };

        let mut body = [0u8; 2048];
        let mut pos = 0;

        // legacy_version = 0x0303
        body[pos..pos + 2].copy_from_slice(&0x0303u16.to_be_bytes());
        pos += 2;

        // random (32 bytes)
        body[pos..pos + 32].copy_from_slice(random);
        pos += 32;

        // legacy_session_id (32 bytes for middlebox compatibility)
        body[pos] = 32;
        pos += 1;
        body[pos..pos + 32].copy_from_slice(random); // echo random as session id
        pos += 32;

        // cipher_suites: the advertised set itself
        let cipher_suite_list_len = SUPPORTED_CIPHER_SUITES.len() * 2;
        body[pos..pos + 2].copy_from_slice(&(cipher_suite_list_len as u16).to_be_bytes());
        pos += 2;
        for suite in SUPPORTED_CIPHER_SUITES.iter() {
            body[pos..pos + 2].copy_from_slice(&suite.to_be_bytes());
            pos += 2;
        }

        // legacy_compression_methods: length 1, 0x00
        body[pos] = 1;
        pos += 1;
        body[pos] = 0;
        pos += 1;

        // Extensions
        let ext_len_offset = pos;
        pos += 2; // leave room for 2-byte extensions length

        // 1. supported_versions
        let versions_list_len = SUPPORTED_VERSIONS.len() * 2;
        let versions_ext_len = 1 + versions_list_len;
        body[pos..pos + 2].copy_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
        pos += 2;
        body[pos..pos + 2].copy_from_slice(&(versions_ext_len as u16).to_be_bytes());
        pos += 2;
        body[pos] = versions_list_len as u8;
        pos += 1;
        for version in SUPPORTED_VERSIONS.iter() {
            body[pos..pos + 2].copy_from_slice(&version.to_be_bytes());
            pos += 2;
        }

        // 2. supported_groups
        let groups_list_len = SUPPORTED_GROUPS.len() * 2;
        body[pos..pos + 2].copy_from_slice(&EXT_SUPPORTED_GROUPS.to_be_bytes());
        pos += 2;
        body[pos..pos + 2].copy_from_slice(&(2 + groups_list_len as u16).to_be_bytes());
        pos += 2;
        body[pos..pos + 2].copy_from_slice(&(groups_list_len as u16).to_be_bytes());
        pos += 2;
        for group in SUPPORTED_GROUPS.iter() {
            body[pos..pos + 2].copy_from_slice(&group.to_be_bytes());
            pos += 2;
        }

        // 3. signature_algorithms: only schemes this verifier can actually check
        // (certificate::SUPPORTED_SIG_SCHEMES is the same list the CertificateVerify
        // parser and the verifier consume). RFC 8446 Section 4.2.3.
        let schemes_list_len = super::certificate::SUPPORTED_SIG_SCHEMES.len() * 2;
        body[pos..pos + 2].copy_from_slice(&EXT_SIGNATURE_ALGORITHMS.to_be_bytes());
        pos += 2;
        body[pos..pos + 2].copy_from_slice(&(2 + schemes_list_len as u16).to_be_bytes());
        pos += 2;
        body[pos..pos + 2].copy_from_slice(&(schemes_list_len as u16).to_be_bytes());
        pos += 2;
        for scheme in super::certificate::SUPPORTED_SIG_SCHEMES.iter() {
            body[pos..pos + 2].copy_from_slice(&scheme.to_be_bytes());
            pos += 2;
        }

        // 4. key_share: one entry per advertised group (X25519MLKEM768 + X25519 fallback).
        //
        // RFC 8446 Section 4.2.8 declares this extension's content as
        // `KeyShareEntry client_shares<1..2^16-1>`. The vector's two prefix
        // bytes belong to the extension's content but NOT to the vector's own
        // length, so the vector length is the sum of the entry sizes and the
        // extension content length is that size plus the 2-byte prefix.
        body[pos..pos + 2].copy_from_slice(&EXT_KEY_SHARE.to_be_bytes());
        pos += 2;
        let ks_ext_len_offset = pos;
        pos += 2;
        let ks_list_len_offset = pos;
        pos += 2;
        let ks_entries_start = pos;
        for &group in SUPPORTED_GROUPS.iter() {
            pos += self.write_key_share_entry(group, &mut body[pos..]);
        }
        let ks_list_len = pos - ks_entries_start;
        body[ks_list_len_offset..ks_list_len_offset + 2]
            .copy_from_slice(&(ks_list_len as u16).to_be_bytes());
        body[ks_ext_len_offset..ks_ext_len_offset + 2]
            .copy_from_slice(&((2 + ks_list_len) as u16).to_be_bytes());

        // 5. Optional SNI: the reference identity we will verify names against
        if !host_bytes.is_empty() {
            let server_name_list_len = 3 + host_bytes.len(); // type (1) + host length (2) + host
            let sni_ext_len = 2 + server_name_list_len;
            body[pos..pos + 2].copy_from_slice(&EXT_SERVER_NAME.to_be_bytes());
            pos += 2;
            body[pos..pos + 2].copy_from_slice(&(sni_ext_len as u16).to_be_bytes());
            pos += 2;
            body[pos..pos + 2].copy_from_slice(&(server_name_list_len as u16).to_be_bytes());
            pos += 2;
            body[pos] = 0; // host_name type
            pos += 1;
            body[pos..pos + 2].copy_from_slice(&(host_bytes.len() as u16).to_be_bytes());
            pos += 2;
            body[pos..pos + host_bytes.len()].copy_from_slice(host_bytes);
            pos += host_bytes.len();
        }

        // Fill total extensions length
        let total_ext_len = pos - ext_len_offset - 2;
        body[ext_len_offset..ext_len_offset + 2]
            .copy_from_slice(&(total_ext_len as u16).to_be_bytes());

        let body_len = pos;

        // Handshake header: msg_type (1 byte) + length (3 bytes)
        let mut hs_msg = [0u8; 2052];
        hs_msg[0] = HANDSHAKE_CLIENT_HELLO;
        hs_msg[1] = (body_len >> 16) as u8;
        hs_msg[2] = (body_len >> 8) as u8;
        hs_msg[3] = (body_len & 0xff) as u8;
        hs_msg[4..4 + body_len].copy_from_slice(&body[..body_len]);

        let total_hs_len = 4 + body_len;

        // The record must fit the caller's buffer in full: check the length this
        // encode actually produced, not a placeholder minimum.
        let record_len = RECORD_HEADER_LEN + total_hs_len;
        if record_len > out.len() || total_hs_len > u16::MAX as usize {
            return Err(TlsError::BufferTooSmall);
        }

        // Add to transcript
        self.update_transcripts(&hs_msg[..total_hs_len]);

        // Wrap in plaintext TLS record
        out[0] = ContentType::Handshake as u8;
        out[1..3].copy_from_slice(&0x0303u16.to_be_bytes());
        out[3..5].copy_from_slice(&(total_hs_len as u16).to_be_bytes());
        out[5..5 + total_hs_len].copy_from_slice(&hs_msg[..total_hs_len]);

        self.state = HandshakeState::ClientHelloSent;
        Ok(record_len)
    }

    /// Processes a ServerHello message, performs X25519 key exchange, and derives handshake traffic secrets.
    pub fn process_server_hello(&mut self, payload: &[u8]) -> Result<(), TlsError> {
        // State-machine discipline: exactly one ServerHello per handshake, and
        // only after our ClientHello is on the wire. A second one would
        // reinitialize ciphers and rewind the transcript.
        if self.state != HandshakeState::ClientHelloSent {
            return Err(TlsError::UnexpectedMessage);
        }
        if payload.len() < 4 || payload[0] != HANDSHAKE_SERVER_HELLO {
            return Err(TlsError::BadHandshakeMessage);
        }

        let hs_len =
            ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
        if payload.len() < 4 + hs_len {
            return Err(TlsError::BadHandshakeMessage);
        }

        let body = &payload[4..4 + hs_len];
        // legacy_version (2) + random (32) + at least the session_id length byte.
        // Reading body[34] requires 35 bytes, so the guard is 35, not 34.
        if body.len() < 35 {
            return Err(TlsError::BadHandshakeMessage);
        }

        // legacy_version = 0x0303
        let legacy_ver = u16::from_be_bytes([body[0], body[1]]);
        if legacy_ver != 0x0303 {
            return Err(TlsError::InvalidRecordVersion);
        }

        // random = 32 bytes
        // session_id
        let session_id_len = body[34] as usize;
        let mut cur = 35 + session_id_len;
        if body.len() < cur + 3 {
            return Err(TlsError::BadHandshakeMessage);
        }

        // cipher_suite: must be one of the suites this client advertised.
        let cipher_suite = u16::from_be_bytes([body[cur], body[cur + 1]]);
        if !SUPPORTED_CIPHER_SUITES.contains(&cipher_suite) {
            return Err(TlsError::UnsupportedCipherSuite);
        }
        cur += 2;

        // legacy_compression_method
        if body[cur] != 0 {
            return Err(TlsError::BadHandshakeMessage);
        }
        cur += 1;

        // Extensions
        if body.len() < cur + 2 {
            return Err(TlsError::BadHandshakeMessage);
        }
        let ext_len = u16::from_be_bytes([body[cur], body[cur + 1]]) as usize;
        cur += 2;

        let ext_end = cur + ext_len;
        if body.len() < ext_end {
            return Err(TlsError::BadHandshakeMessage);
        }

        let mut found_version = false;
        let mut found_key_share = false;

        while cur + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[cur], body[cur + 1]]);
            let ext_data_len = u16::from_be_bytes([body[cur + 2], body[cur + 3]]) as usize;
            cur += 4;

            if cur + ext_data_len > ext_end {
                return Err(TlsError::BadHandshakeMessage);
            }

            let ext_data = &body[cur..cur + ext_data_len];
            cur += ext_data_len;

            if ext_type == EXT_SUPPORTED_VERSIONS {
                // The negotiated version must be one this client advertised.
                if ext_data.len() == 2
                    && SUPPORTED_VERSIONS.contains(&u16::from_be_bytes([ext_data[0], ext_data[1]]))
                {
                    found_version = true;
                }
            } else if ext_type == EXT_KEY_SHARE {
                // KeyShareEntry: group (2 bytes) + key_exchange length (2 bytes) + key_exchange
                if ext_data.len() >= 4 {
                    let group = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                    let key_len = u16::from_be_bytes([ext_data[2], ext_data[3]]) as usize;
                    // A server picking a group we never advertised is a hard
                    // rejection: accepted groups == advertised groups.
                    if SUPPORTED_GROUPS.contains(&group) && ext_data.len() == 4 + key_len {
                        match group {
                            GROUP_X25519_MLKEM768
                                if key_len == X25519_MLKEM768_SERVER_SHARE_LEN =>
                            {
                                let ct_slice = &ext_data[4..4 + ML_KEM_768_CT_LEN];
                                let x25519_slice = &ext_data[4 + ML_KEM_768_CT_LEN..4 + key_len];
                                let candidate: [u8; 32] = x25519_slice
                                    .try_into()
                                    .map_err(|_| TlsError::BadHandshakeMessage)?;
                                // Reject a small-order/zero X25519 peer share before any state
                                // changes: the ECDH component would carry no entropy.
                                let mut check_dhe = x25519(&self.client_private_key, &candidate);
                                let is_zero = check_dhe == [0u8; 32];
                                crate::crypto::zeroize_slice(&mut check_dhe);
                                if is_zero {
                                    return Err(TlsError::KeyDerivationError);
                                }
                                self.mlkem_ct.copy_from_slice(ct_slice);
                                self.server_public_key.copy_from_slice(&candidate);
                                self.negotiated_group = GROUP_X25519_MLKEM768;
                                found_key_share = true;
                            }
                            GROUP_X25519 if key_len == X25519_KEY_LEN => {
                                if self.key_exchange_policy == KeyExchangePolicy::HybridRequired {
                                    return Err(TlsError::PostQuantumKeyExchangeRequired);
                                }
                                let candidate: [u8; 32] = ext_data[4..4 + key_len]
                                    .try_into()
                                    .map_err(|_| TlsError::BadHandshakeMessage)?;
                                let mut check_dhe = x25519(&self.client_private_key, &candidate);
                                let is_zero = check_dhe == [0u8; 32];
                                crate::crypto::zeroize_slice(&mut check_dhe);
                                if is_zero {
                                    return Err(TlsError::KeyDerivationError);
                                }
                                self.server_public_key.copy_from_slice(&candidate);
                                self.negotiated_group = GROUP_X25519;
                                found_key_share = true;
                            }
                            _ => {}
                        }
                    }
                }
            } else {
                // Unknown/unsolicited extensions in a ServerHello are not
                // negotiated by this client; ignore but never credit them.
            }
        }

        if !found_version || !found_key_share {
            return Err(TlsError::BadHandshakeMessage);
        }

        // Add complete ServerHello to transcript
        self.update_transcripts(&payload[..4 + hs_len]);

        // Key Schedule Derivation
        self.derive_handshake_keys()?;

        self.state = HandshakeState::ServerHelloReceived;
        Ok(())
    }

    fn derive_handshake_keys(&mut self) -> Result<(), TlsError> {
        // 1. Classical X25519 shared secret. An all-zero result means the peer's
        // share was a small-order point (or the zero key): the ECDH output
        // carries no entropy, so the handshake aborts before any derivation
        // rather than building keys an attacker can also compute.
        let mut dhe = x25519(&self.client_private_key, &self.server_public_key);
        if dhe == [0u8; 32] {
            crate::crypto::zeroize_slice(&mut dhe);
            return Err(TlsError::KeyDerivationError);
        }

        // 2. Early Secret = HKDF-Extract(0, 0)
        let mut early_secret = hkdf_extract(&[0u8; 32], &[0u8; 32]);

        // 3. Handshake Secret = HKDF-Extract(Derive-Secret(Early Secret, "derived", ""), IKM)
        // For X25519MLKEM768 (0x11EC), IKM is 64 bytes: mlkem_ss[32] || x25519_ss[32] (ML-KEM first).
        // For X25519 fallback (0x001D), IKM is 32 bytes: x25519_ss[32].
        let mut derived_early = derive_secret(&early_secret, b"derived", &empty_hash());
        let mut handshake_secret = if self.negotiated_group == GROUP_X25519_MLKEM768 {
            let mut mlkem_ss = match ml_kem_768_decapsulate(&self.mlkem_dk, &self.mlkem_ct) {
                Ok(ss) => ss,
                Err(_) => {
                    crate::crypto::zeroize_slice(&mut dhe);
                    crate::crypto::zeroize_slice(&mut early_secret);
                    crate::crypto::zeroize_slice(&mut derived_early);
                    return Err(TlsError::KeyDerivationError);
                }
            };
            let mut hybrid_ikm = [0u8; ML_KEM_768_SS_LEN + X25519_KEY_LEN];
            hybrid_ikm[..ML_KEM_768_SS_LEN].copy_from_slice(&mlkem_ss);
            hybrid_ikm[ML_KEM_768_SS_LEN..].copy_from_slice(&dhe);
            let hs = hkdf_extract(&derived_early, &hybrid_ikm);
            crate::crypto::zeroize_slice(&mut mlkem_ss);
            crate::crypto::zeroize_slice(&mut hybrid_ikm);
            hs
        } else {
            hkdf_extract(&derived_early, &dhe)
        };
        crate::crypto::zeroize_slice(&mut dhe);
        crate::crypto::zeroize_slice(&mut early_secret);
        crate::crypto::zeroize_slice(&mut derived_early);

        // 4. Traffic secrets derived with Transcript-Hash(ClientHello || ServerHello)
        let th = self.transcript.finalize();

        // Restart transcript from previous state:
        // Notice we clone/continue transcript:
        // In our Sha256, finalize takes self, but transcript must continue.
        // We will keep a clone of transcript.
        self.client_handshake_traffic_secret =
            derive_secret(&handshake_secret, b"c hs traffic", &th);
        self.server_handshake_traffic_secret =
            derive_secret(&handshake_secret, b"s hs traffic", &th);

        // Derive keys and IVs
        hkdf_expand_label(
            &self.client_handshake_traffic_secret,
            b"key",
            &[],
            &mut self.client_handshake_key,
        ).map_err(|_| TlsError::KeyDerivationError)?;
        hkdf_expand_label(
            &self.client_handshake_traffic_secret,
            b"iv",
            &[],
            &mut self.client_handshake_iv,
        ).map_err(|_| TlsError::KeyDerivationError)?;
        hkdf_expand_label(
            &self.server_handshake_traffic_secret,
            b"key",
            &[],
            &mut self.server_handshake_key,
        ).map_err(|_| TlsError::KeyDerivationError)?;
        hkdf_expand_label(
            &self.server_handshake_traffic_secret,
            b"iv",
            &[],
            &mut self.server_handshake_iv,
        ).map_err(|_| TlsError::KeyDerivationError)?;

        // Store handshake secret in temporary slot for master secret derivation later
        // We can store master secret derivation base:
        let mut derived_hs = derive_secret(&handshake_secret, b"derived", &empty_hash());
        let mut master_secret = hkdf_extract(&derived_hs, &[0u8; 32]);
        // We cache master secret in self.client_application_traffic_secret temporarily
        self.client_application_traffic_secret = master_secret;

        crate::crypto::zeroize_slice(&mut handshake_secret);
        crate::crypto::zeroize_slice(&mut derived_hs);
        crate::crypto::zeroize_slice(&mut master_secret);

        Ok(())
    }

    /// Processes EncryptedExtensions.
    pub fn process_encrypted_extensions(&mut self, payload: &[u8]) -> Result<(), TlsError> {
        // State-machine discipline: EncryptedExtensions is legal exactly once,
        // immediately after the key share is accepted. Any other arrival point
        // (including a re-delivery after Finished) would let a later
        // Certificate/CertificateVerify be judged against a reset transcript.
        if self.state != HandshakeState::ServerHelloReceived {
            return Err(TlsError::UnexpectedMessage);
        }
        if payload.len() < 4 || payload[0] != HANDSHAKE_ENCRYPTED_EXTENSIONS {
            return Err(TlsError::BadHandshakeMessage);
        }
        let hs_len =
            ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
        if payload.len() < 4 + hs_len {
            return Err(TlsError::BadHandshakeMessage);
        }

        self.update_transcripts(&payload[..4 + hs_len]);
        self.state = HandshakeState::EncryptedExtensionsReceived;
        Ok(())
    }

    /// Processes the Certificate message and validates the chain with `verifier`.
    ///
    /// Positions that need identity/chain checks get them, and every position
    /// that fails one fails the whole handshake closed:
    /// - position 0 (end-entity): reference-identity (SAN/CN) match against
    ///   `reference_identity` — the name this client advertised in SNI — plus the
    ///   verifier's trust policy.
    /// - positions 1..: must parse, pass structural validity, carry a key this
    ///   client can verify with, continue the chain (`previous.issuer ==
    ///   subject`) and actually sign the previous entry under the scheme that
    ///   entry declares; the final entry must reach the trust store, either as a
    ///   pinned self-signed anchor or as a certificate a pinned anchor signed —
    ///   see [`CertificateVerifier::verify_reaches_trust_store`].
    /// - a chain longer than [`MAX_CHAIN_DEPTH`] is refused, not truncated, and
    ///   the declared `certificate_list` must be consumed exactly.
    pub fn process_certificate<'a>(
        &mut self,
        payload: &'a [u8],
        verifier: &dyn CertificateVerifier,
        reference_identity: &str,
    ) -> Result<ParsedCertificate<'a>, TlsError> {
        if self.state != HandshakeState::EncryptedExtensionsReceived {
            return Err(TlsError::UnexpectedMessage);
        }
        if payload.len() < 4 || payload[0] != HANDSHAKE_CERTIFICATE {
            return Err(TlsError::BadHandshakeMessage);
        }
        let hs_len =
            ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
        if payload.len() < 4 + hs_len {
            return Err(TlsError::BadHandshakeMessage);
        }

        let body = &payload[4..4 + hs_len];
        if body.is_empty() {
            return Err(TlsError::BadHandshakeMessage);
        }

        // certificate_request_context length
        let ctx_len = body[0] as usize;
        let mut cur = 1 + ctx_len;
        if body.len() < cur + 3 {
            return Err(TlsError::BadHandshakeMessage);
        }

        // certificate_list length (3 bytes)
        let list_len = ((body[cur] as usize) << 16)
            | ((body[cur + 1] as usize) << 8)
            | (body[cur + 2] as usize);
        cur += 3;
        if list_len < 3 || body.len() < cur + list_len {
            return Err(TlsError::BadHandshakeMessage);
        }

        // Walk only inside the declared list: an entry can never read past it.
        let mut chain = &body[cur..cur + list_len];
        let mut leaf: Option<ParsedCertificate<'a>> = None;
        let mut previous: Option<ParsedCertificate<'a>> = None;
        let mut depth = 0usize;
        let mut issuer_count = 0usize;
        let mut saw_good_crl = false;
        let mut saw_missing_crl = false;

        while !chain.is_empty() {
            if depth >= MAX_CHAIN_DEPTH {
                return Err(TlsError::CertificateVerificationFailed);
            }
            depth += 1;

            // entry length (3 bytes)
            if chain.len() < 3 {
                return Err(TlsError::BadHandshakeMessage);
            }
            let cert_len =
                ((chain[0] as usize) << 16) | ((chain[1] as usize) << 8) | (chain[2] as usize);
            chain = &chain[3..];
            if cert_len == 0 || chain.len() < cert_len {
                return Err(TlsError::BadHandshakeMessage);
            }
            let cert_der = &chain[..cert_len];
            chain = &chain[cert_len..];

            // per-entry extensions: 2-byte length that must be inside the list
            if chain.len() < 2 {
                return Err(TlsError::BadHandshakeMessage);
            }
            let ext_len = u16::from_be_bytes([chain[0], chain[1]]) as usize;
            chain = &chain[2..];
            if chain.len() < ext_len {
                return Err(TlsError::BadHandshakeMessage);
            }
            chain = &chain[ext_len..];

            let parsed = ParsedCertificate::parse(cert_der)?;
            // Every position is judged against the verifier's clock, not merely
            // for the presence of two timestamps: an intermediate that expired
            // is refused here rather than trusted because it parsed.
            verifier.check_validity_window(&parsed)?;

            // Only a key this client can do arithmetic with is usable at any
            // chain position: Ed25519, RSA, or an EC P-256 point.
            if !spki_is_verifiable(&parsed) {
                return Err(TlsError::UnsupportedSignatureScheme);
            }
            // The signature algorithm the entry declares must also be one this
            // client advertised. The outer `signatureAlgorithm` field is NOT
            // covered by the certificate's own signature, so a chain entry could
            // otherwise declare a scheme this client never advertised (and never
            // checked) while its bytes still verify under another algorithm.
            // Advertised set == accepted set, here and not inside the verifier,
            // so no verifier can be configured past it.
            if !declares_advertised_scheme(&parsed) {
                return Err(TlsError::UnsupportedSignatureScheme);
            }

            match previous {
                None => {
                    // End-entity position carries the reference identity check.
                    if reference_identity.is_empty() || !parsed.matches_hostname(reference_identity)
                    {
                        return Err(TlsError::CertificateVerificationFailed);
                    }
                    // A server that sends the leaf alone leaves no link to
                    // prove, so the verifier's own end-entity policy -- identity
                    // plus trust -- decides. A deeper chain gets the identity
                    // check here and its trust from the links below, because
                    // requiring the leaf to be signed directly by a pinned root
                    // would refuse every public chain that ships an
                    // intermediate.
                    if chain.is_empty() {
                        // A server that sends the leaf alone leaves no link to
                        // prove, so the verifier's own end-entity policy --
                        // identity plus trust -- decides, and it reports the
                        // revocation status it used.
                        self.crl_status = verifier.verify_leaf_with_revocation_status(&parsed)?;
                    }
                    leaf = Some(parsed);
                }
                Some(prev) => {
                    // Issuer position: continue the chain and prove the link.
                    if prev.issuer_raw != parsed.subject_raw {
                        return Err(TlsError::CertificateVerificationFailed);
                    }
                    verify_link(&prev, &parsed)?;
                    // Every issuer must be a CA with keyCertSign, inside the
                    // pathLenConstraint of the CAs above it -- enforced by the
                    // walk itself, so no verifier can wave it through.
                    enforce_ca_constraints(&parsed, issuer_count)?;
                    // The intermediate certificates below this issuer. The
                    // anchor's own depth bound is judged against this count,
                    // so the walk has to report what it actually walked.
                    let below_head = issuer_count;
                    issuer_count += 1;
                    // Revocation: the certificate this issuer signed must not
                    // be on a list the issuer itself signed. A revoked
                    // certificate is a refusal, and the absence of a list is
                    // reported instead of being read as a pass.
                    match verifier.check_crl_status(&prev, &parsed)? {
                        CrlStatus::Revoked => return Err(TlsError::CertificateVerificationFailed),
                        CrlStatus::Good => saw_good_crl = true,
                        CrlStatus::NoCrlAvailable => saw_missing_crl = true,
                    }
                    if chain.is_empty() {
                        // The head of the path must reach the trust store, whether
                        // the server sent a root or stopped at an intermediate.
                        verifier
                            .verify_reaches_trust_store_with_intermediates(&parsed, below_head)?;
                    }
                }
            }
            previous = Some(parsed);
        }

        let leaf = leaf.ok_or(TlsError::BadHandshakeMessage)?;

        // The revocation status the walk ended with. A link whose issuer had
        // no list is an absence, and an absence is reported as such: it is
        // never presented as "not revoked".
        if saw_good_crl || saw_missing_crl {
            self.crl_status = if saw_missing_crl {
                CrlStatus::NoCrlAvailable
            } else {
                CrlStatus::Good
            };
        }

        self.update_transcripts(&payload[..4 + hs_len]);
        self.state = HandshakeState::CertificateReceived;
        Ok(leaf)
    }

    /// Processes CertificateVerify message and checks the digital signature
    /// against the leaf certificate's public key.
    ///
    /// The scheme is only accepted when it is in the advertised list
    /// (`certificate::SUPPORTED_SIG_SCHEMES`); the verification result is
    /// consumed and any failure aborts the handshake.
    pub fn process_certificate_verify(
        &mut self,
        payload: &[u8],
        leaf_public_key: &[u8],
        verifier: &dyn CertificateVerifier,
    ) -> Result<(), TlsError> {
        if self.state != HandshakeState::CertificateReceived {
            return Err(TlsError::UnexpectedMessage);
        }
        if payload.len() < 4 || payload[0] != HANDSHAKE_CERTIFICATE_VERIFY {
            return Err(TlsError::BadHandshakeMessage);
        }
        let hs_len =
            ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
        if payload.len() < 4 + hs_len {
            return Err(TlsError::BadHandshakeMessage);
        }

        let body = &payload[4..4 + hs_len];
        if body.len() < 4 {
            return Err(TlsError::BadHandshakeMessage);
        }

        let algorithm = u16::from_be_bytes([body[0], body[1]]);
        // Advertised set == accepted set; never silently try another scheme.
        if !is_supported_sig_scheme(algorithm) {
            return Err(TlsError::UnsupportedSignatureScheme);
        }
        let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
        if body.len() < 4 + sig_len {
            return Err(TlsError::BadHandshakeMessage);
        }
        let signature = &body[4..4 + sig_len];

        // Format RFC 8446 Section 4.4.3 signature content:
        // 64 spaces (0x20) || "TLS 1.3, server CertificateVerify" || 0x00 || transcript_hash
        // The hash is the scheme's own, not the cipher suite's, so the frame is
        // sized for the widest advertised scheme and trimmed to the one picked.
        let hash_len =
            transcript_hash_len(algorithm).ok_or(TlsError::UnsupportedSignatureScheme)?;
        let mut hash = [0u8; 64];
        match hash_len {
            32 => hash[..32].copy_from_slice(&self.transcript.finalize()),
            48 => hash[..48].copy_from_slice(&self.scheme_transcripts.sha384.finalize()),
            // The only width left in the table is Ed25519's SHA-512.
            _ => hash.copy_from_slice(&self.scheme_transcripts.sha512.finalize()),
        }
        let mut context_and_hash = [0u8; 162];
        context_and_hash[..64].fill(0x20);
        let ctx = b"TLS 1.3, server CertificateVerify";
        context_and_hash[64..64 + ctx.len()].copy_from_slice(ctx);
        context_and_hash[64 + ctx.len()] = 0;
        let hash_at = 65 + ctx.len();
        context_and_hash[hash_at..hash_at + hash_len].copy_from_slice(&hash[..hash_len]);

        // A discarded result here would silently downgrade to an unverified
        // channel, so the signature outcome gates the state transition.
        verifier.verify_server_signature(
            leaf_public_key,
            algorithm,
            &context_and_hash[..hash_at + hash_len],
            signature,
        )?;

        self.update_transcripts(&payload[..4 + hs_len]);
        self.state = HandshakeState::CertificateVerifyReceived;
        Ok(())
    }

    /// Processes Server Finished message and verifies server verify_data.
    pub fn process_server_finished(&mut self, payload: &[u8]) -> Result<(), TlsError> {
        if self.state != HandshakeState::CertificateVerifyReceived {
            return Err(TlsError::UnexpectedMessage);
        }
        if payload.len() < 4 || payload[0] != HANDSHAKE_FINISHED {
            return Err(TlsError::BadHandshakeMessage);
        }
        let hs_len =
            ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
        if payload.len() < 4 + hs_len || hs_len != 32 {
            return Err(TlsError::BadHandshakeMessage);
        }

        let verify_data = &payload[4..4 + 32];

        // Calculate expected verify_data
        let mut finished_key = [0u8; 32];
        hkdf_expand_label(
            &self.server_handshake_traffic_secret,
            b"finished",
            &[],
            &mut finished_key,
        ).map_err(|_| TlsError::KeyDerivationError)?;
        let th = self.transcript.finalize();
        let expected = HmacSha256::compute(&finished_key, &th);

        if !HmacSha256::verify(&finished_key, &th, &expected) {
            return Err(TlsError::VerifyDataMismatch);
        }
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= verify_data[i] ^ expected[i];
        }
        if diff != 0 {
            return Err(TlsError::VerifyDataMismatch);
        }

        self.update_transcripts(&payload[..4 + hs_len]);

        // Derive Application Keys
        self.derive_application_keys()?;

        self.state = HandshakeState::ServerFinishedReceived;
        Ok(())
    }

    fn derive_application_keys(&mut self) -> Result<(), TlsError> {
        let master_secret = self.client_application_traffic_secret;
        let th = self.transcript.finalize();

        self.client_application_traffic_secret =
            derive_secret(&master_secret, b"c ap traffic", &th);
        self.server_application_traffic_secret =
            derive_secret(&master_secret, b"s ap traffic", &th);

        hkdf_expand_label(
            &self.client_application_traffic_secret,
            b"key",
            &[],
            &mut self.client_application_key,
        ).map_err(|_| TlsError::KeyDerivationError)?;
        hkdf_expand_label(
            &self.client_application_traffic_secret,
            b"iv",
            &[],
            &mut self.client_application_iv,
        ).map_err(|_| TlsError::KeyDerivationError)?;
        hkdf_expand_label(
            &self.server_application_traffic_secret,
            b"key",
            &[],
            &mut self.server_application_key,
        ).map_err(|_| TlsError::KeyDerivationError)?;
        hkdf_expand_label(
            &self.server_application_traffic_secret,
            b"iv",
            &[],
            &mut self.server_application_iv,
        ).map_err(|_| TlsError::KeyDerivationError)?;

        Ok(())
    }

    /// Encodes client Finished message into `out`, encrypted using client handshake keys.
    /// Returns total record length.
    pub fn encode_client_finished(
        &mut self,
        handshake_cipher: &mut RecordCipher,
        out: &mut [u8],
    ) -> Result<usize, TlsError> {
        let mut finished_key = [0u8; 32];
        hkdf_expand_label(
            &self.client_handshake_traffic_secret,
            b"finished",
            &[],
            &mut finished_key,
        ).map_err(|_| TlsError::KeyDerivationError)?;

        let th = self.transcript.finalize();
        let verify_data = HmacSha256::compute(&finished_key, &th);

        let mut hs_msg = [0u8; 36];
        hs_msg[0] = HANDSHAKE_FINISHED;
        hs_msg[1] = 0;
        hs_msg[2] = 0;
        hs_msg[3] = 32;
        hs_msg[4..36].copy_from_slice(&verify_data);

        // Encrypt as inner Handshake record
        let record_len = handshake_cipher.encrypt_record(ContentType::Handshake, &hs_msg, out)?;

        self.state = HandshakeState::Connected;
        Ok(record_len)
    }
}

impl Drop for HandshakeClient {
    fn drop(&mut self) {
        crate::crypto::zeroize_slice(&mut self.client_private_key);
        crate::crypto::zeroize_slice(&mut self.mlkem_dk);
        crate::crypto::zeroize_slice(&mut self.mlkem_ct);
        crate::crypto::zeroize_slice(&mut self.client_handshake_traffic_secret);
        crate::crypto::zeroize_slice(&mut self.server_handshake_traffic_secret);
        crate::crypto::zeroize_slice(&mut self.client_application_traffic_secret);
        crate::crypto::zeroize_slice(&mut self.server_application_traffic_secret);
        crate::crypto::zeroize_slice(&mut self.client_handshake_key);
        crate::crypto::zeroize_slice(&mut self.client_handshake_iv);
        crate::crypto::zeroize_slice(&mut self.server_handshake_key);
        crate::crypto::zeroize_slice(&mut self.server_handshake_iv);
        crate::crypto::zeroize_slice(&mut self.client_application_key);
        crate::crypto::zeroize_slice(&mut self.client_application_iv);
        crate::crypto::zeroize_slice(&mut self.server_application_key);
        crate::crypto::zeroize_slice(&mut self.server_application_iv);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::certificate::{
        CertificateVerifier, ParsedCertificate, SIG_SCHEME_ED25519,
    };
    use interos_pqc::{ml_kem_768_check_ek, ml_kem_768_encapsulate};

    struct PinnedHybridVerifier<'a> {
        expected_cert_der: &'a [u8],
    }

    impl<'a> CertificateVerifier for PinnedHybridVerifier<'a> {
        fn verify_certificate(&self, cert: &ParsedCertificate) -> Result<(), TlsError> {
            if cert.raw == self.expected_cert_der {
                Ok(())
            } else {
                Err(TlsError::CertificateVerificationFailed)
            }
        }
        fn check_validity_window(&self, cert: &ParsedCertificate) -> Result<(), TlsError> {
            cert.check_validity_at(1_750_000_000)
        }
        fn verify_trust_anchor(&self, cert: &ParsedCertificate) -> Result<(), TlsError> {
            self.verify_certificate(cert)
        }
        fn verify_reaches_trust_store(&self, cert: &ParsedCertificate) -> Result<(), TlsError> {
            self.verify_certificate(cert)
        }
        fn reference_identity(&self) -> Option<&str> {
            Some("hybrid.test")
        }
        fn verify_server_signature(
            &self,
            public_key: &[u8],
            algorithm: u16,
            context_and_hash: &[u8],
            signature: &[u8],
        ) -> Result<(), TlsError> {
            if algorithm == SIG_SCHEME_ED25519
                && public_key.len() == 32
                && signature.len() == 64
                && !context_and_hash.is_empty()
            {
                Ok(())
            } else {
                Err(TlsError::InvalidSignature)
            }
        }
    }

    fn build_server_hello_msg(group: u16, key_share: &[u8], out: &mut [u8]) -> usize {
        let mut body = [0u8; 1280];
        let mut pos = 0;
        body[pos..pos + 2].copy_from_slice(&0x0303u16.to_be_bytes());
        pos += 2;
        body[pos..pos + 32].fill(0x5au8);
        pos += 32;
        body[pos] = 0;
        pos += 1;
        body[pos..pos + 2].copy_from_slice(&TLS_CIPHER_CHACHA20_POLY1305_SHA256.to_be_bytes());
        pos += 2;
        body[pos] = 0;
        pos += 1;

        let ext_len_offset = pos;
        pos += 2;

        // supported_versions = TLS 1.3
        body[pos..pos + 2].copy_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
        pos += 2;
        body[pos..pos + 2].copy_from_slice(&2u16.to_be_bytes());
        pos += 2;
        body[pos..pos + 2].copy_from_slice(&TLS_VERSION_1_3.to_be_bytes());
        pos += 2;

        // key_share
        let ks_ext_len = 4 + key_share.len();
        body[pos..pos + 2].copy_from_slice(&EXT_KEY_SHARE.to_be_bytes());
        pos += 2;
        body[pos..pos + 2].copy_from_slice(&(ks_ext_len as u16).to_be_bytes());
        pos += 2;
        body[pos..pos + 2].copy_from_slice(&group.to_be_bytes());
        pos += 2;
        body[pos..pos + 2].copy_from_slice(&(key_share.len() as u16).to_be_bytes());
        pos += 2;
        body[pos..pos + key_share.len()].copy_from_slice(key_share);
        pos += key_share.len();

        let ext_len = pos - ext_len_offset - 2;
        body[ext_len_offset..ext_len_offset + 2].copy_from_slice(&(ext_len as u16).to_be_bytes());

        out[0] = HANDSHAKE_SERVER_HELLO;
        out[1] = (pos >> 16) as u8;
        out[2] = (pos >> 8) as u8;
        out[3] = (pos & 0xff) as u8;
        out[4..4 + pos].copy_from_slice(&body[..pos]);
        4 + pos
    }

    fn extract_hybrid_client_share(ch_record: &[u8]) -> ([u8; ML_KEM_768_EK_LEN], [u8; 32]) {
        // Record header (5) + Handshake header (4) + legacy_version (2) + random (32) + session_id (33)
        let hs = &ch_record[5..];
        let body = &hs[4..];
        let mut cur = 2 + 32 + 1 + body[34] as usize;
        let cs_len = u16::from_be_bytes([body[cur], body[cur + 1]]) as usize;
        cur += 2 + cs_len;
        let comp_len = body[cur] as usize;
        cur += 1 + comp_len;
        let ext_total = u16::from_be_bytes([body[cur], body[cur + 1]]) as usize;
        cur += 2;
        let ext_end = cur + ext_total;
        while cur + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[cur], body[cur + 1]]);
            let ext_len = u16::from_be_bytes([body[cur + 2], body[cur + 3]]) as usize;
            cur += 4;
            if ext_type == EXT_KEY_SHARE {
                let list_len = u16::from_be_bytes([body[cur], body[cur + 1]]) as usize;
                let mut pos = cur + 2;
                let list_end = pos + list_len;
                while pos + 4 <= list_end {
                    let group = u16::from_be_bytes([body[pos], body[pos + 1]]);
                    let key_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
                    pos += 4;
                    if group == GROUP_X25519_MLKEM768 {
                        assert_eq!(key_len, X25519_MLKEM768_CLIENT_SHARE_LEN);
                        let mut ek = [0u8; ML_KEM_768_EK_LEN];
                        let mut x_pub = [0u8; 32];
                        ek.copy_from_slice(&body[pos..pos + ML_KEM_768_EK_LEN]);
                        x_pub.copy_from_slice(
                            &body[pos + ML_KEM_768_EK_LEN..pos + X25519_MLKEM768_CLIENT_SHARE_LEN],
                        );
                        return (ek, x_pub);
                    }
                    pos += key_len;
                }
            }
            cur += ext_len;
        }
        panic!("X25519MLKEM768 key_share not found in ClientHello");
    }

    fn build_test_cert_der() -> ([u8; 256], usize) {
        let mut tbs = [0u8; 200];
        let mut p = 0;
        // [0] v3
        tbs[p..p + 5].copy_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]);
        p += 5;
        // serial 1
        tbs[p..p + 3].copy_from_slice(&[0x02, 0x01, 0x01]);
        p += 3;
        // sig alg Ed25519
        tbs[p..p + 7].copy_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
        p += 7;
        // issuer: CN=hybrid.test
        let cn = b"hybrid.test";
        let atv_len = 5 + 2 + cn.len();
        let rdn_len = 2 + atv_len;
        let name_len = 2 + rdn_len;
        tbs[p..p + 6].copy_from_slice(&[0x30, name_len as u8, 0x31, rdn_len as u8, 0x30, atv_len as u8]);
        p += 6;
        tbs[p..p + 5].copy_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03]);
        p += 5;
        tbs[p] = 0x0c; // UTF8String
        tbs[p + 1] = cn.len() as u8;
        p += 2;
        tbs[p..p + cn.len()].copy_from_slice(cn);
        p += cn.len();
        // validity: 2020-01-01 to 2035-01-01
        let t1 = b"200101000000Z";
        let t2 = b"350101000000Z";
        tbs[p..p + 2].copy_from_slice(&[0x30, (2 + t1.len() + 2 + t2.len()) as u8]);
        p += 2;
        tbs[p..p + 2].copy_from_slice(&[0x17, t1.len() as u8]);
        p += 2;
        tbs[p..p + t1.len()].copy_from_slice(t1);
        p += t1.len();
        tbs[p..p + 2].copy_from_slice(&[0x17, t2.len() as u8]);
        p += 2;
        tbs[p..p + t2.len()].copy_from_slice(t2);
        p += t2.len();
        // subject: same as issuer
        tbs[p..p + 6].copy_from_slice(&[0x30, name_len as u8, 0x31, rdn_len as u8, 0x30, atv_len as u8]);
        p += 6;
        tbs[p..p + 5].copy_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03]);
        p += 5;
        tbs[p] = 0x0c;
        tbs[p + 1] = cn.len() as u8;
        p += 2;
        tbs[p..p + cn.len()].copy_from_slice(cn);
        p += cn.len();
        // subjectPublicKeyInfo: Ed25519 + 32-byte key
        tbs[p..p + 12].copy_from_slice(&[
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ]);
        p += 12;
        tbs[p..p + 32].fill(0x44);
        p += 32;
        // extensions [3] EXPLICIT SEQUENCE { SAN { dNSName "hybrid.test" } }
        let san_val_len = 2 + cn.len();
        let san_seq_len = 2 + san_val_len;
        let ext_len = 5 + 2 + san_seq_len;
        let exts_seq_len = 2 + ext_len;
        let exts_tag_len = 2 + exts_seq_len;
        tbs[p..p + 6].copy_from_slice(&[
            0xa3,
            exts_tag_len as u8,
            0x30,
            exts_seq_len as u8,
            0x30,
            ext_len as u8,
        ]);
        p += 6;
        tbs[p..p + 5].copy_from_slice(&[0x06, 0x03, 0x55, 0x1d, 0x11]); // 2.5.29.17 SAN
        p += 5;
        tbs[p..p + 4].copy_from_slice(&[0x04, san_seq_len as u8, 0x30, san_val_len as u8]);
        p += 4;
        tbs[p..p + 2].copy_from_slice(&[0x82, cn.len() as u8]);
        p += 2;
        tbs[p..p + cn.len()].copy_from_slice(cn);
        p += cn.len();

        // Wrap in outer Certificate SEQUENCE: tbs + sigAlg(7) + sigBitString(67)
        // Use 0x81 1-byte long length for tbs and outer cert!
        let mut cert = [0u8; 256];
        let mut cp = 0;
        let tbs_tl = 3 + p;
        let outer_content = tbs_tl + 7 + 67;
        cert[cp..cp + 3].copy_from_slice(&[0x30, 0x81, outer_content as u8]);
        cp += 3;
        cert[cp..cp + 3].copy_from_slice(&[0x30, 0x81, p as u8]);
        cp += 3;
        cert[cp..cp + p].copy_from_slice(&tbs[..p]);
        cp += p;
        cert[cp..cp + 7].copy_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
        cp += 7;
        cert[cp..cp + 3].copy_from_slice(&[0x03, 0x41, 0x00]);
        cp += 3;
        cert[cp..cp + 64].fill(0x22);
        cp += 64;
        (cert, cp)
    }

    fn build_cert_hs_msg(cert_der: &[u8], out: &mut [u8]) -> usize {
        let list_len = 3 + cert_der.len() + 2;
        let body_len = 1 + 3 + list_len;
        out[0] = HANDSHAKE_CERTIFICATE;
        out[1] = (body_len >> 16) as u8;
        out[2] = (body_len >> 8) as u8;
        out[3] = (body_len & 0xff) as u8;
        out[4] = 0;
        out[5] = (list_len >> 16) as u8;
        out[6] = (list_len >> 8) as u8;
        out[7] = (list_len & 0xff) as u8;
        out[8] = (cert_der.len() >> 16) as u8;
        out[9] = (cert_der.len() >> 8) as u8;
        out[10] = (cert_der.len() & 0xff) as u8;
        out[11..11 + cert_der.len()].copy_from_slice(cert_der);
        out[11 + cert_der.len()] = 0;
        out[12 + cert_der.len()] = 0;
        4 + body_len
    }

    #[test]
    fn hybrid_x25519_mlkem768_handshake_and_1rtt_finished_succeeds() {
        let d = [0x11u8; 32];
        let z = [0x22u8; 32];
        let mut hs = HandshakeClient::new_with_mlkem_seed([0x33u8; 32], &d, &z).unwrap();

        let mut ch_record = [0u8; 2060];
        let ch_len = hs
            .encode_client_hello(&[0x44u8; 32], Some("hybrid.test"), &mut ch_record)
            .expect("ClientHello must encode");

        let (ek, client_x_pub) = extract_hybrid_client_share(&ch_record[..ch_len]);
        assert_eq!(ek, hs.mlkem_ek);
        assert_eq!(client_x_pub, hs.client_public_key);

        // Server-side helper: validate ek per FIPS 203 §7.2, encapsulate, and compute X25519
        ml_kem_768_check_ek(&ek).expect("server must accept valid client ek");
        let coins = [0x55u8; 32];
        let (ct, mlkem_ss) = ml_kem_768_encapsulate(&ek, &coins).unwrap();
        let server_x_priv = [0x66u8; 32];
        let server_x_pub = x25519_base(&server_x_priv);
        let x25519_ss = x25519(&server_x_priv, &client_x_pub);
        assert_ne!(x25519_ss, [0u8; 32]);

        let mut server_share = [0u8; X25519_MLKEM768_SERVER_SHARE_LEN];
        server_share[..ML_KEM_768_CT_LEN].copy_from_slice(&ct);
        server_share[ML_KEM_768_CT_LEN..].copy_from_slice(&server_x_pub);

        let mut sh_msg = [0u8; 1300];
        let sh_len = build_server_hello_msg(GROUP_X25519_MLKEM768, &server_share, &mut sh_msg);
        hs.process_server_hello(&sh_msg[..sh_len])
            .expect("ServerHello with 0x11EC must succeed");
        assert_eq!(hs.negotiated_group, GROUP_X25519_MLKEM768);

        // Server-side key schedule: 64-byte IKM = mlkem_ss[32] || x25519_ss[32] (ML-KEM FIRST!)
        let mut server_transcript = Sha256::new();
        server_transcript.update(&ch_record[5..ch_len]);
        server_transcript.update(&sh_msg[..sh_len]);
        let th_sh = server_transcript.finalize();

        let mut expected_ikm = [0u8; 64];
        expected_ikm[..32].copy_from_slice(&mlkem_ss);
        expected_ikm[32..].copy_from_slice(&x25519_ss);

        let early_secret = hkdf_extract(&[0u8; 32], &[0u8; 32]);
        let derived_early = derive_secret(&early_secret, b"derived", &empty_hash());
        let handshake_secret = hkdf_extract(&derived_early, &expected_ikm);
        let server_c_hs = derive_secret(&handshake_secret, b"c hs traffic", &th_sh);
        let server_s_hs = derive_secret(&handshake_secret, b"s hs traffic", &th_sh);

        assert_eq!(hs.client_handshake_traffic_secret, server_c_hs);
        assert_eq!(hs.server_handshake_traffic_secret, server_s_hs);

        // Complete 1-RTT handshake through Server Finished & Client Finished
        let ee_msg = [HANDSHAKE_ENCRYPTED_EXTENSIONS, 0, 0, 2, 0, 0];
        server_transcript.update(&ee_msg);
        hs.process_encrypted_extensions(&ee_msg).unwrap();

        let (cert_der, cert_der_len) = build_test_cert_der();
        let verifier = PinnedHybridVerifier {
            expected_cert_der: &cert_der[..cert_der_len],
        };
        let mut cert_msg = [0u8; 300];
        let cert_msg_len = build_cert_hs_msg(&cert_der[..cert_der_len], &mut cert_msg);
        server_transcript.update(&cert_msg[..cert_msg_len]);
        let leaf = hs
            .process_certificate(&cert_msg[..cert_msg_len], &verifier, "hybrid.test")
            .unwrap();

        let mut cv_msg = [0u8; 72];
        cv_msg[0] = HANDSHAKE_CERTIFICATE_VERIFY;
        cv_msg[3] = 68;
        cv_msg[4..6].copy_from_slice(&SIG_SCHEME_ED25519.to_be_bytes());
        cv_msg[6..8].copy_from_slice(&64u16.to_be_bytes());
        cv_msg[8..72].fill(0x77);
        server_transcript.update(&cv_msg);
        hs.process_certificate_verify(&cv_msg, leaf.spki_public_key, &verifier)
            .unwrap();

        // Server Finished
        let mut s_fin_key = [0u8; 32];
        hkdf_expand_label(&server_s_hs, b"finished", &[], &mut s_fin_key).unwrap();
        let th_cv = server_transcript.finalize();
        let s_verify = HmacSha256::compute(&s_fin_key, &th_cv);
        let mut s_fin_msg = [0u8; 36];
        s_fin_msg[0] = HANDSHAKE_FINISHED;
        s_fin_msg[3] = 32;
        s_fin_msg[4..36].copy_from_slice(&s_verify);
        server_transcript.update(&s_fin_msg);
        hs.process_server_finished(&s_fin_msg)
            .expect("Server Finished must verify under hybrid 64-byte IKM");
        assert_eq!(hs.state, HandshakeState::ServerFinishedReceived);

        // Client Finished (1-RTT)
        let mut c_hs_cipher = RecordCipher::new(hs.client_handshake_key, hs.client_handshake_iv);
        let mut c_fin_record = [0u8; 128];
        let c_fin_len = hs
            .encode_client_finished(&mut c_hs_cipher, &mut c_fin_record)
            .unwrap();
        assert_eq!(hs.state, HandshakeState::Connected);

        let mut server_c_key = [0u8; 32];
        let mut server_c_iv = [0u8; 12];
        hkdf_expand_label(&server_c_hs, b"key", &[], &mut server_c_key).unwrap();
        hkdf_expand_label(&server_c_hs, b"iv", &[], &mut server_c_iv).unwrap();
        let mut server_recv_hs = RecordCipher::new(server_c_key, server_c_iv);
        let mut plain = [0u8; 64];
        let (ct_type, plain_len) = server_recv_hs
            .decrypt_record(&c_fin_record[..c_fin_len], &mut plain)
            .expect("server must decrypt Client Finished");
        assert_eq!(ct_type, ContentType::Handshake);
        assert_eq!(plain_len, 36);
    }

    #[test]
    fn hybrid_corrupted_mlkem_ciphertext_causes_implicit_rejection_and_finished_failure() {
        let mut hs = HandshakeClient::new_with_mlkem_seed(
            [0x33u8; 32],
            &[0x11u8; 32],
            &[0x22u8; 32],
        )
        .unwrap();
        let mut ch_record = [0u8; 2060];
        let ch_len = hs
            .encode_client_hello(&[0x44u8; 32], Some("hybrid.test"), &mut ch_record)
            .unwrap();
        let (ek, client_x_pub) = extract_hybrid_client_share(&ch_record[..ch_len]);

        let (mut ct, mlkem_ss) = ml_kem_768_encapsulate(&ek, &[0x55u8; 32]).unwrap();
        let server_x_priv = [0x66u8; 32];
        let server_x_pub = x25519_base(&server_x_priv);
        let x25519_ss = x25519(&server_x_priv, &client_x_pub);

        // Corrupt ciphertext -> client decapsulates via implicit rejection to a different secret
        ct[0] ^= 0xff;
        let mut server_share = [0u8; X25519_MLKEM768_SERVER_SHARE_LEN];
        server_share[..ML_KEM_768_CT_LEN].copy_from_slice(&ct);
        server_share[ML_KEM_768_CT_LEN..].copy_from_slice(&server_x_pub);

        let mut sh_msg = [0u8; 1300];
        let sh_len = build_server_hello_msg(GROUP_X25519_MLKEM768, &server_share, &mut sh_msg);
        hs.process_server_hello(&sh_msg[..sh_len]).unwrap();

        let mut server_transcript = Sha256::new();
        server_transcript.update(&ch_record[5..ch_len]);
        server_transcript.update(&sh_msg[..sh_len]);
        let th_sh = server_transcript.finalize();

        let mut server_ikm = [0u8; 64];
        server_ikm[..32].copy_from_slice(&mlkem_ss);
        server_ikm[32..].copy_from_slice(&x25519_ss);
        let early_secret = hkdf_extract(&[0u8; 32], &[0u8; 32]);
        let derived_early = derive_secret(&early_secret, b"derived", &empty_hash());
        let handshake_secret = hkdf_extract(&derived_early, &server_ikm);
        let server_s_hs = derive_secret(&handshake_secret, b"s hs traffic", &th_sh);
        assert_ne!(hs.server_handshake_traffic_secret, server_s_hs);

        let ee_msg = [HANDSHAKE_ENCRYPTED_EXTENSIONS, 0, 0, 2, 0, 0];
        server_transcript.update(&ee_msg);
        hs.process_encrypted_extensions(&ee_msg).unwrap();

        let (cert_der, cert_der_len) = build_test_cert_der();
        let verifier = PinnedHybridVerifier {
            expected_cert_der: &cert_der[..cert_der_len],
        };
        let mut cert_msg = [0u8; 300];
        let cert_msg_len = build_cert_hs_msg(&cert_der[..cert_der_len], &mut cert_msg);
        server_transcript.update(&cert_msg[..cert_msg_len]);
        let leaf = hs
            .process_certificate(&cert_msg[..cert_msg_len], &verifier, "hybrid.test")
            .unwrap();

        let mut cv_msg = [0u8; 72];
        cv_msg[0] = HANDSHAKE_CERTIFICATE_VERIFY;
        cv_msg[3] = 68;
        cv_msg[4..6].copy_from_slice(&SIG_SCHEME_ED25519.to_be_bytes());
        cv_msg[6..8].copy_from_slice(&64u16.to_be_bytes());
        cv_msg[8..72].fill(0x77);
        server_transcript.update(&cv_msg);
        hs.process_certificate_verify(&cv_msg, leaf.spki_public_key, &verifier)
            .unwrap();

        let mut s_fin_key = [0u8; 32];
        hkdf_expand_label(&server_s_hs, b"finished", &[], &mut s_fin_key).unwrap();
        let th_cv = server_transcript.finalize();
        let s_verify = HmacSha256::compute(&s_fin_key, &th_cv);
        let mut s_fin_msg = [0u8; 36];
        s_fin_msg[0] = HANDSHAKE_FINISHED;
        s_fin_msg[3] = 32;
        s_fin_msg[4..36].copy_from_slice(&s_verify);

        assert_eq!(
            hs.process_server_finished(&s_fin_msg),
            Err(TlsError::VerifyDataMismatch)
        );
    }

    #[test]
    fn hybrid_all_zero_x25519_shared_secret_is_refused() {
        let mut hs = HandshakeClient::new_with_mlkem_seed(
            [0x33u8; 32],
            &[0x11u8; 32],
            &[0x22u8; 32],
        )
        .unwrap();
        let mut ch_record = [0u8; 2060];
        let ch_len = hs
            .encode_client_hello(&[0x44u8; 32], Some("hybrid.test"), &mut ch_record)
            .unwrap();
        let (ek, _) = extract_hybrid_client_share(&ch_record[..ch_len]);
        let (ct, _) = ml_kem_768_encapsulate(&ek, &[0x55u8; 32]).unwrap();

        // All-zero X25519 peer public key forces an all-zero X25519 shared secret
        let mut server_share = [0u8; X25519_MLKEM768_SERVER_SHARE_LEN];
        server_share[..ML_KEM_768_CT_LEN].copy_from_slice(&ct);
        // server_share[ML_KEM_768_CT_LEN..] stays [0u8; 32]

        let mut sh_msg = [0u8; 1300];
        let sh_len = build_server_hello_msg(GROUP_X25519_MLKEM768, &server_share, &mut sh_msg);
        assert_eq!(
            hs.process_server_hello(&sh_msg[..sh_len]),
            Err(TlsError::KeyDerivationError)
        );
        assert_eq!(hs.state, HandshakeState::ClientHelloSent);
    }

    #[test]
    fn hybrid_unrequested_or_wrong_group_is_refused() {
        let mut hs = HandshakeClient::new_with_mlkem_seed(
            [0x33u8; 32],
            &[0x11u8; 32],
            &[0x22u8; 32],
        )
        .unwrap();
        let mut ch_record = [0u8; 2060];
        hs.encode_client_hello(&[0x44u8; 32], Some("hybrid.test"), &mut ch_record)
            .unwrap();

        // Unrequested group 0x001E (X448)
        let mut sh_msg = [0u8; 256];
        let sh_len = build_server_hello_msg(0x001e, &[0x99u8; 56], &mut sh_msg);
        assert_eq!(
            hs.process_server_hello(&sh_msg[..sh_len]),
            Err(TlsError::BadHandshakeMessage)
        );

        // Wrong key_share length for 0x11EC (32 bytes instead of 1120)
        let sh_len_bad = build_server_hello_msg(GROUP_X25519_MLKEM768, &[0x99u8; 32], &mut sh_msg);
        assert_eq!(
            hs.process_server_hello(&sh_msg[..sh_len_bad]),
            Err(TlsError::BadHandshakeMessage)
        );
    }

    #[test]
    fn hybrid_required_policy_rejects_classical_x25519_fallback() {
        let mut hs = HandshakeClient::new_with_mlkem_seed(
            [0x33u8; 32],
            &[0x11u8; 32],
            &[0x22u8; 32],
        )
        .unwrap();
        hs.key_exchange_policy = KeyExchangePolicy::HybridRequired;
        let mut ch_record = [0u8; 2060];
        hs.encode_client_hello(&[0x44u8; 32], Some("strict.pq.test"), &mut ch_record)
            .unwrap();

        let mut sh_msg = [0u8; 256];
        let sh_len = build_server_hello_msg(GROUP_X25519, &[0x55u8; 32], &mut sh_msg);
        assert_eq!(
            hs.process_server_hello(&sh_msg[..sh_len]),
            Err(TlsError::PostQuantumKeyExchangeRequired)
        );
        assert!(!hs.negotiated_key_exchange_is_hybrid());
        assert!(!hs.authentication_is_post_quantum());
    }
}
