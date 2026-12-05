// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Pure `no_std` X.509 DER Certificate Parser and Validator (RFC 5280)
//!
//! Provides zero-allocation ASN.1 DER decoding, SubjectPublicKeyInfo extraction,
//! validity time checking, and TLS 1.3 server signature verification (RFC 8446 Section 4.4.3).

use super::TlsError;

pub const SIG_SCHEME_ED25519: u16 = 0x0807;
pub const SIG_SCHEME_ECDSA_SECP256R1_SHA256: u16 = 0x0403;
/// `ecdsa_secp384r1_sha384` — the scheme an ECDSA chain link carries when the
/// certificate below it sits on P-384 and its issuer hashed with SHA-384.
pub const SIG_SCHEME_ECDSA_SECP384R1_SHA384: u16 = 0x0503;
pub const SIG_SCHEME_RSA_PSS_RSAE_SHA256: u16 = 0x0804;
/// `rsa_pkcs1_sha256` — what a CA certificate signed with
/// `sha256WithRSAEncryption` is verified as, and the scheme a legacy RSA server
/// falls back to when it will not do PSS.
pub const SIG_SCHEME_RSA_PKCS1_SHA256: u16 = 0x0401;

/// Ed25519 `SubjectPublicKeyInfo` algorithm OID (`1.3.101.112`) body bytes.
pub const ED25519_SPKI_OID: [u8; 3] = [0x2b, 0x65, 0x70];
/// `rsaEncryption` (`1.2.840.113549.1.1.1`) — the algorithm a certificate names
/// when its key is an RSA public key.
pub const RSA_ENCRYPTION_OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// `sha256WithRSAEncryption` (`1.2.840.113549.1.1.11`) — the name almost every
/// public CA signs with, including every link of the ISRG chain.
pub const SHA256_WITH_RSA_OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
/// `ecPublicKey` (`1.2.840.10045.2.1`).
pub const EC_PUBLIC_KEY_OID: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// `prime256v1` (`1.2.840.10045.3.1.7`) — the curve an EC `AlgorithmIdentifier`
/// names in its parameters.
pub const PRIME256V1_OID: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// `secp384r1` (`1.3.132.0.34`) — the other curve name an EC certificate's
/// parameters may carry, and the one the P-384 arithmetic below is keyed to.
pub const SECP384R1_OID: [u8; 5] = [0x2b, 0x81, 0x04, 0x00, 0x22];
/// `ecdsa-with-SHA256` (`1.2.840.10045.4.3.2`).
pub const ECDSA_WITH_SHA256_OID: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
/// `ecdsa-with-SHA384` (`1.2.840.10045.4.3.3`) — the name a P-384 chain link
/// declares, and the reason the hash width travels with the scheme.
pub const ECDSA_WITH_SHA384_OID: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

/// The largest leaf public key a client has to hold for `CertificateVerify`.
///
/// An RSA-4096 `RSAPublicKey` is the widest of the shapes this client can verify
/// — a 512-byte modulus that DER pads to 513, its INTEGER headers, and the
/// `65537` exponent — which measures 526 bytes. The 97-byte uncompressed P-384
/// point, the 65-byte P-256 point and the 32-byte Ed25519 key fit inside it with
/// room to spare.
pub const MAX_LEAF_PUBLIC_KEY_BYTES: usize = 528;

/// The ONLY signature schemes this client advertises in its ClientHello and the
/// only ones the verifier can actually check. Advertised set and accepted set
/// are this single list; nothing else may add or drop a code point.
///
/// The order is the client's preference: ECDSA P-256 first because it is what
/// the public web signs with most and what the verifier reaches fastest, then
/// P-384 for the chains whose issuer sits on the larger curve, then Ed25519,
/// then the two RSA readings a legacy endpoint may pick.
pub const SUPPORTED_SIG_SCHEMES: [u16; 5] = [
    SIG_SCHEME_ECDSA_SECP256R1_SHA256,
    SIG_SCHEME_ECDSA_SECP384R1_SHA384,
    SIG_SCHEME_ED25519,
    SIG_SCHEME_RSA_PSS_RSAE_SHA256,
    SIG_SCHEME_RSA_PKCS1_SHA256,
];

/// True when `scheme` is in [`SUPPORTED_SIG_SCHEMES`].
pub const fn is_supported_sig_scheme(scheme: u16) -> bool {
    let mut i = 0;
    while i < SUPPORTED_SIG_SCHEMES.len() {
        if SUPPORTED_SIG_SCHEMES[i] == scheme {
            return true;
        }
        i += 1;
    }
    false
}

/// The code point a certificate's own `signatureAlgorithm` OID is verified as.
///
/// WHY a mapping rather than a free choice: a chain entry declares the algorithm
/// that signed it, and the client must check it under exactly that declaration.
/// Reading an RSA signature as PSS, or a PSS one as PKCS#1 v1.5, turns a
/// verification failure into a coincidence — so an OID with no entry here is
/// refused rather than guessed at. `id-RSASSA-PSS` (`...1.1.10`) is deliberately
/// absent: it carries its parameters inside the AlgorithmIdentifier and no
/// certificate on the paths this client walks is signed that way.
pub fn scheme_for_sig_oid(oid: &[u8]) -> Option<u16> {
    if oid == ED25519_SPKI_OID {
        // Ed25519 certificates name the same OID for the key and for the
        // signature, because the algorithm IS the key's whole specification.
        Some(SIG_SCHEME_ED25519)
    } else if oid == SHA256_WITH_RSA_OID {
        Some(SIG_SCHEME_RSA_PKCS1_SHA256)
    } else if oid == ECDSA_WITH_SHA256_OID {
        Some(SIG_SCHEME_ECDSA_SECP256R1_SHA256)
    } else if oid == ECDSA_WITH_SHA384_OID {
        Some(SIG_SCHEME_ECDSA_SECP384R1_SHA384)
    } else {
        None
    }
}

/// How many bytes the `Transcript-Hash` a `CertificateVerify` carries is wide
/// under `scheme`, or `None` for a scheme this client did not advertise.
///
/// WHY the scheme rather than the cipher suite decides this: RFC 8446 Section
/// 4.4.3 defines the handshake hash as the one "appropriate to the signature
/// algorithm", so a P-384 leaf hashes the transcript with SHA-384 even while the
/// record layer underneath runs on SHA-256. Advertising a scheme therefore
/// obliges the client to hold that hash of the transcript, which is what keeps
/// this predicate and [`SUPPORTED_SIG_SCHEMES`] from drifting apart.
pub const fn transcript_hash_len(scheme: u16) -> Option<usize> {
    match scheme {
        SIG_SCHEME_ECDSA_SECP256R1_SHA256
        | SIG_SCHEME_RSA_PSS_RSAE_SHA256
        | SIG_SCHEME_RSA_PKCS1_SHA256 => Some(32),
        SIG_SCHEME_ECDSA_SECP384R1_SHA384 => Some(48),
        SIG_SCHEME_ED25519 => Some(64),
        _ => None,
    }
}

/// True when a certificate's own `signatureAlgorithm` names a scheme this client
/// advertised.
///
/// WHY this is asked of the chain rather than of the verifier: the field is not
/// covered by the certificate's signature, so it is the one part of a chain entry
/// a peer can rewrite at will. Checking it inside a verifier would let a
/// permissive verifier accept an entry that declares an algorithm no code here
/// implements.
pub fn declares_advertised_scheme(cert: &ParsedCertificate<'_>) -> bool {
    scheme_for_sig_oid(cert.sig_alg_oid).is_some_and(|scheme| is_supported_sig_scheme(scheme))
}

/// True when `cert` carries a public key this client can verify a signature with.
///
/// The EC case checks the curve parameter as well as the key algorithm: the
/// scalar width, the point encoding and the arithmetic all follow the curve, so
/// accepting `ecPublicKey` while ignoring which curve it names would refuse the
/// key later, in a place that says nothing about why. The listed curves are the
/// ones with an implementation behind them, not the ones ASN.1 can spell.
pub fn spki_is_verifiable(cert: &ParsedCertificate<'_>) -> bool {
    if cert.spki_algorithm_oid == ED25519_SPKI_OID || cert.spki_algorithm_oid == RSA_ENCRYPTION_OID
    {
        return true;
    }
    cert.spki_algorithm_oid == EC_PUBLIC_KEY_OID
        && (cert.spki_params == PRIME256V1_OID || cert.spki_params == SECP384R1_OID)
}

/// The key algorithm each advertised scheme requires its signer to carry.
fn scheme_key_algorithm(scheme: u16) -> &'static [u8] {
    match scheme {
        SIG_SCHEME_ED25519 => &ED25519_SPKI_OID,
        SIG_SCHEME_ECDSA_SECP256R1_SHA256 | SIG_SCHEME_ECDSA_SECP384R1_SHA384 => &EC_PUBLIC_KEY_OID,
        SIG_SCHEME_RSA_PSS_RSAE_SHA256 | SIG_SCHEME_RSA_PKCS1_SHA256 => &RSA_ENCRYPTION_OID,
        _ => &[],
    }
}

/// The curve each ECDSA scheme is keyed to, so a scheme cannot be pointed at the
/// other curve's arithmetic and land on a signature that happens to fit.
const fn scheme_curve_oid(scheme: u16) -> &'static [u8] {
    match scheme {
        SIG_SCHEME_ECDSA_SECP256R1_SHA256 => &PRIME256V1_OID,
        SIG_SCHEME_ECDSA_SECP384R1_SHA384 => &SECP384R1_OID,
        _ => &[],
    }
}

/// Checks `signature` over `message` against the public key `bytes`, under
/// `scheme`.
///
/// This is the one place the accepted schemes are turned into arithmetic, so a
/// chain link and a `CertificateVerify` cannot drift apart in what they accept.
///
/// `algorithm_oid` and `curve_oid` are what the signer's certificate actually
/// names, or empty when the caller holds only key bytes — which is the
/// `CertificateVerify` case, where the chain walk has already refused every key
/// algorithm this client cannot verify. What is never skipped is the key's
/// *shape*: a scheme paired with a key of another type is the one downgrade this
/// layer can still catch on its own, and each advertised scheme needs a width and
/// a leading byte no other key can be made to look like.
pub fn verify_signed_by(
    bytes: &[u8],
    algorithm_oid: &[u8],
    curve_oid: &[u8],
    scheme: u16,
    message: &[u8],
    signature: &[u8],
) -> Result<(), TlsError> {
    if !key_shape_matches(bytes, scheme) {
        return Err(TlsError::UnsupportedSignatureScheme);
    }
    if !algorithm_oid.is_empty() && algorithm_oid != scheme_key_algorithm(scheme) {
        return Err(TlsError::UnsupportedSignatureScheme);
    }
    match scheme {
        SIG_SCHEME_ED25519 => super::ed25519::verify_ed25519(bytes, message, signature),
        SIG_SCHEME_ECDSA_SECP256R1_SHA256 | SIG_SCHEME_ECDSA_SECP384R1_SHA384 => {
            if !curve_oid.is_empty() && curve_oid != scheme_curve_oid(scheme) {
                return Err(TlsError::UnsupportedSignatureScheme);
            }
            // Each curve gets the scalar width its own order needs, and no other
            // curve's: a 48-byte `r` is not a P-256 scalar wearing a hat.
            let verified = if scheme == SIG_SCHEME_ECDSA_SECP384R1_SHA384 {
                crate::crypto::p384::verify(
                    bytes,
                    message,
                    &decode_ecdsa_signature::<96>(signature)?,
                )
            } else {
                crate::crypto::p256::verify(
                    bytes,
                    message,
                    &decode_ecdsa_signature::<64>(signature)?,
                )
            };
            if verified {
                Ok(())
            } else {
                Err(TlsError::CertificateVerificationFailed)
            }
        }
        SIG_SCHEME_RSA_PSS_RSAE_SHA256 | SIG_SCHEME_RSA_PKCS1_SHA256 => {
            let key = parse_rsa_public_key(bytes)?;
            let verified = if scheme == SIG_SCHEME_RSA_PSS_RSAE_SHA256 {
                crate::crypto::rsa::verify_pss_sha256(key.modulus, key.exponent, signature, message)
            } else {
                crate::crypto::rsa::verify_pkcs1_sha256(
                    key.modulus,
                    key.exponent,
                    signature,
                    message,
                )
            };
            if verified {
                Ok(())
            } else {
                Err(TlsError::CertificateVerificationFailed)
            }
        }
        _ => Err(TlsError::UnsupportedSignatureScheme),
    }
}

/// The key each advertised scheme is able to sign with, read from its shape.
fn key_shape_matches(bytes: &[u8], scheme: u16) -> bool {
    match scheme {
        SIG_SCHEME_ED25519 => bytes.len() == 32,
        SIG_SCHEME_ECDSA_SECP256R1_SHA256 => bytes.len() == 65 && bytes[0] == 0x04,
        SIG_SCHEME_ECDSA_SECP384R1_SHA384 => bytes.len() == 97 && bytes[0] == 0x04,
        SIG_SCHEME_RSA_PSS_RSAE_SHA256 | SIG_SCHEME_RSA_PKCS1_SHA256 => {
            !bytes.is_empty() && bytes[0] == TAG_SEQUENCE
        }
        _ => false,
    }
}

/// Checks the signature one chain entry carries against the key of the entry
/// that issued it.
///
/// The scheme comes from `subject`'s own `signatureAlgorithm` field, which names
/// the algorithm its issuer signed with — the issuer certificate's own field
/// names whoever signed *it*, and reading the two as one would check a link with
/// the wrong arithmetic.
pub fn verify_link(
    subject: &ParsedCertificate<'_>,
    issuer: &ParsedCertificate<'_>,
) -> Result<(), TlsError> {
    let scheme = scheme_for_sig_oid(subject.sig_alg_oid)
        .filter(|s| is_supported_sig_scheme(*s))
        .ok_or(TlsError::UnsupportedSignatureScheme)?;
    verify_signed_by(
        issuer.spki_public_key,
        issuer.spki_algorithm_oid,
        issuer.spki_params,
        scheme,
        subject.tbs_raw,
        subject.signature_value,
    )
}

/// ASN.1 DER Tag constants
pub const TAG_BOOLEAN: u8 = 0x01;
pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_BIT_STRING: u8 = 0x03;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_UTF8_STRING: u8 = 0x0c;
pub const TAG_PRINTABLE_STRING: u8 = 0x13;
pub const TAG_IA5_STRING: u8 = 0x16;
pub const TAG_UTC_TIME: u8 = 0x17;
pub const TAG_GENERALIZED_TIME: u8 = 0x18;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_SET: u8 = 0x31;

/// basicConstraints (RFC 5280 §4.2.1.9), OID 2.5.29.19.
pub const BASIC_CONSTRAINTS_OID: [u8; 3] = [0x55, 0x1d, 0x13];
/// keyUsage (RFC 5280 §4.2.1.3), OID 2.5.29.15.
pub const KEY_USAGE_OID: [u8; 3] = [0x55, 0x1d, 0x0f];
/// subjectAltName (RFC 5280 §4.2.1.6), OID 2.5.29.17. Decoded by the
/// reference-identity reader; listed here so a critical SAN is honoured
/// rather than rejected.
pub const SUBJECT_ALT_NAME_OID: [u8; 3] = [0x55, 0x1d, 0x11];
/// keyCertSign is bit 5 of the keyUsage BIT STRING, numbered from the MSB of
/// the first content octet (bit 0 = digitalSignature). The bits are stored
/// MSB-first in a `u16`, so bit n is `bits & (0x8000 >> n)` and keyCertSign is
/// `0x0400`.
pub const KEY_USAGE_KEY_CERT_SIGN: u16 = 0x8000 >> 5;

/// The basicConstraints extension value (RFC 5280 §4.2.1.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasicConstraints {
    /// cA: whether this certificate's subject may act as a certification
    /// authority. The DER BOOLEAN defaults to FALSE when the field is omitted,
    /// so an empty SEQUENCE (`30 00`) reads as CA:FALSE.
    pub ca: bool,
    /// pathLenConstraint: the maximum number of non-self-issued intermediate
    /// certificates that may follow this one in a certification path. The
    /// end-entity certificate at the bottom of the path is not counted.
    pub path_len: Option<u32>,
}

/// Reads `BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE,
/// pathLenConstraint INTEGER OPTIONAL }` from an extension's extnValue.
///
/// Every shape this parser cannot read is a parse error, never a silent
/// default: a truncated or malformed constraint must not degrade into "no
/// constraint recorded".
fn parse_basic_constraints(der: &[u8]) -> Result<BasicConstraints, TlsError> {
    let (content, rest) = read_sequence(der)?;
    if !rest.is_empty() {
        return Err(TlsError::CertificateParsingError);
    }
    let mut ca = false;
    let mut path_len = None;
    if !content.is_empty() {
        let (tag, val, rem) = read_tlv(content)?;
        if tag != TAG_BOOLEAN {
            // cA omitted while pathLenConstraint is present: RFC 5280 makes
            // pathLen meaningful only with cA TRUE, so this shape is refused
            // rather than quietly read as a CA.
            return Err(TlsError::CertificateParsingError);
        }
        if val.len() != 1 {
            return Err(TlsError::CertificateParsingError);
        }
        match val[0] {
            0x00 => ca = false,
            0xff => ca = true,
            _ => return Err(TlsError::CertificateParsingError),
        }
        if !rem.is_empty() {
            let (tag2, val2, rest2) = read_tlv(rem)?;
            if tag2 != TAG_INTEGER || !rest2.is_empty() {
                return Err(TlsError::CertificateParsingError);
            }
            path_len = Some(parse_path_len(val2)?);
        }
    }
    if path_len.is_some() && !ca {
        return Err(TlsError::CertificateParsingError);
    }
    Ok(BasicConstraints { ca, path_len })
}

/// A pathLenConstraint is a non-negative INTEGER; anything wider than a `u32`
/// cannot be a chain bound this walk could ever honour.
fn parse_path_len(val: &[u8]) -> Result<u32, TlsError> {
    if val.is_empty() || val[0] & 0x80 != 0 {
        return Err(TlsError::CertificateParsingError);
    }
    let v = unsigned_integer(val);
    if v.len() > 4 {
        return Err(TlsError::CertificateParsingError);
    }
    let mut n = 0u32;
    for b in v {
        n = (n << 8) | *b as u32;
    }
    Ok(n)
}

/// Reads `KeyUsage ::= BIT STRING` from an extension's extnValue into the
/// first two content octets, MSB-first (bit n = `bits & (0x8000 >> n)`).
///
/// The leading octet of a DER BIT STRING is the count of unused trailing bits,
/// not a key-usage bit; it is consumed here. keyUsage names nine bits (0..8),
/// so the content is one octet, or two with exactly seven unused bits.
fn parse_key_usage(der: &[u8]) -> Result<u16, TlsError> {
    let (tag, content, rest) = read_tlv(der)?;
    if tag != TAG_BIT_STRING || !rest.is_empty() || content.is_empty() {
        return Err(TlsError::CertificateParsingError);
    }
    let unused = content[0];
    let bytes = &content[1..];
    if bytes.is_empty() || bytes.len() > 2 || unused > 7 {
        return Err(TlsError::CertificateParsingError);
    }
    if bytes.len() == 2 && unused != 7 {
        return Err(TlsError::CertificateParsingError);
    }
    // DER requires the unused trailing bits to be zero.
    if unused > 0 && bytes[bytes.len() - 1] & ((1u8 << unused) - 1) != 0 {
        return Err(TlsError::CertificateParsingError);
    }
    let mut bits = (bytes[0] as u16) << 8;
    if bytes.len() == 2 {
        bits |= bytes[1] as u16;
    }
    Ok(bits)
}

/// Walks `Extensions ::= SEQUENCE OF Extension` from the `[3]` field, strictly.
///
/// `Extension ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE,
/// extnValue OCTET STRING }`. Framing is validated for every extension;
/// basicConstraints and keyUsage are decoded, duplicates of either are refused,
/// and any malformed or truncated extension is a parse error. Other extensions
/// keep their content for the readers that own them (e.g. `SubjectAltNames`).
/// Per RFC 5280 §4.2 an extension marked critical that this implementation
/// does not decode (basicConstraints, keyUsage, subjectAltName) is a
/// verification failure, never an ignore.
fn parse_extensions(
    mut cur: &[u8],
    basic_constraints: &mut Option<BasicConstraints>,
    key_usage: &mut Option<u16>,
) -> Result<(), TlsError> {
    while !cur.is_empty() {
        let (tag, ext, rem) = read_tlv(cur)?;
        cur = rem;
        if tag != TAG_SEQUENCE {
            return Err(TlsError::CertificateParsingError);
        }
        let (oid_tag, oid, after_oid) = read_tlv(ext)?;
        if oid_tag != TAG_OID || oid.is_empty() {
            return Err(TlsError::CertificateParsingError);
        }
        let (tag1, val1, after1) = read_tlv(after_oid)?;
        let octets = if tag1 == TAG_BOOLEAN {
            if val1.len() != 1 || (val1[0] != 0x00 && val1[0] != 0xff) {
                return Err(TlsError::CertificateParsingError);
            }
            let (tag2, val2, rest2) = read_tlv(after1)?;
            if tag2 != TAG_OCTET_STRING || !rest2.is_empty() {
                return Err(TlsError::CertificateParsingError);
            }
            val2
        } else if tag1 == TAG_OCTET_STRING {
            if !after1.is_empty() {
                return Err(TlsError::CertificateParsingError);
            }
            val1
        } else {
            return Err(TlsError::CertificateParsingError);
        };
        // RFC 5280 §4.2: "A certificate MUST be rejected if it contains a
        // critical extension that is not recognised." Fail closed: only the
        // extensions this implementation decodes may be marked critical.
        let critical = tag1 == TAG_BOOLEAN && val1[0] == 0xff;
        if critical
            && oid != BASIC_CONSTRAINTS_OID
            && oid != KEY_USAGE_OID
            && oid != SUBJECT_ALT_NAME_OID
        {
            return Err(TlsError::CertificateVerificationFailed);
        }
        if oid == BASIC_CONSTRAINTS_OID {
            if basic_constraints.is_some() {
                return Err(TlsError::CertificateParsingError);
            }
            *basic_constraints = Some(parse_basic_constraints(octets)?);
        } else if oid == KEY_USAGE_OID {
            if key_usage.is_some() {
                return Err(TlsError::CertificateParsingError);
            }
            *key_usage = Some(parse_key_usage(octets)?);
        }
    }
    Ok(())
}

/// Decides whether `issuer` is authorized to sign the certificates below it in
/// a certification path (RFC 5280 §4.2.1.9 and §4.2.1.3). Called for EVERY
/// issuer-position certificate the handshake walk accepts.
///
/// Fail closed:
/// - basicConstraints must be present and cA TRUE. An absent extension is a
///   refusal, never a default: a CA:FALSE end-entity certificate signed by a
///   pinned anchor must not be usable as an issuer — that is a MITM path.
/// - When keyUsage is present, keyCertSign (bit 5) must be set.
/// - pathLenConstraint bounds `intermediates_below`, the number of
///   non-self-issued intermediate certificates already walked between this
///   issuer and the leaf. The end-entity leaf is never counted.
///
/// A self-issued or self-signed root PRESENTED on the wire is judged by these
/// same rules. The pinned trust-store copy is trusted by its pin (see
/// `DefaultCertVerifier::verify_reaches_trust_store`), not by this walk, so a
/// cross-signed root copy still has to carry CA:TRUE like any other issuer.
pub fn enforce_ca_constraints(
    issuer: &ParsedCertificate<'_>,
    intermediates_below: usize,
) -> Result<(), TlsError> {
    let bc = issuer
        .basic_constraints
        .ok_or(TlsError::CertificateVerificationFailed)?;
    if !bc.ca {
        return Err(TlsError::CertificateVerificationFailed);
    }
    if let Some(ku) = issuer.key_usage {
        if ku & KEY_USAGE_KEY_CERT_SIGN == 0 {
            return Err(TlsError::CertificateVerificationFailed);
        }
    }
    if let Some(limit) = bc.path_len {
        if intermediates_below > limit as usize {
            return Err(TlsError::CertificateVerificationFailed);
        }
    }
    Ok(())
}

/// Enforces the constraints a PINNED trust anchor states.
///
/// WHY this is not [`enforce_ca_constraints`]: a trust anchor is trusted by the
/// pin the operator installed, not by the extensions of the copy the server
/// sends. RFC 5280 §6.1.4 keeps the anchor's information outside the path
/// validation proper, so a pinned certificate that carries no basicConstraints
/// at all is still a legal anchor — refusing it would reject every anchor older
/// than the extension.
///
/// WHAT it does enforce: the depth bound the pinned copy states. The copy on
/// the wire is judged by the walk as well, and a server may present a
/// rewritten copy that omits the pathLenConstraint, so without this check a
/// path deeper than the anchor allows would be accepted whenever the anchor
/// was presented in a form that drops the bound.
///
/// The anchor is also refused when it states CA:FALSE while the path puts
/// intermediate certificates below it: such an anchor says it issues no
/// certificates, so a path with certificates under it contradicts the pin.
pub fn enforce_anchor_constraints(
    anchor: &ParsedCertificate<'_>,
    intermediates_below: usize,
) -> Result<(), TlsError> {
    if let Some(bc) = anchor.basic_constraints {
        if !bc.ca && intermediates_below > 0 {
            return Err(TlsError::CertificateVerificationFailed);
        }
        if let Some(limit) = bc.path_len {
            if intermediates_below > limit as usize {
                return Err(TlsError::CertificateVerificationFailed);
            }
        }
    }
    Ok(())
}

/// Decodes a single ASN.1 DER TLV (Tag, Length, Value) from `input`.
/// Returns `(tag, value, remainder)`.
pub fn read_tlv<'a>(input: &'a [u8]) -> Result<(u8, &'a [u8], &'a [u8]), TlsError> {
    if input.is_empty() {
        return Err(TlsError::CertificateParsingError);
    }
    let tag = input[0];
    if input.len() < 2 {
        return Err(TlsError::CertificateParsingError);
    }

    let len_byte = input[1];
    let (length, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err(TlsError::CertificateParsingError);
        }
        let mut len = 0usize;
        for i in 0..num_octets {
            len = (len << 8) | (input[2 + i] as usize);
        }
        (len, 2 + num_octets)
    };

    if input.len() < header_len + length {
        return Err(TlsError::CertificateParsingError);
    }

    let value = &input[header_len..header_len + length];
    let remainder = &input[header_len + length..];
    Ok((tag, value, remainder))
}

/// Helper to read a DER SEQUENCE. Returns `(sequence_content, remainder)`.
pub fn read_sequence<'a>(input: &'a [u8]) -> Result<(&'a [u8], &'a [u8]), TlsError> {
    let (tag, value, rem) = read_tlv(input)?;
    if tag != TAG_SEQUENCE {
        return Err(TlsError::CertificateParsingError);
    }
    Ok((value, rem))
}

/// An RSA key's two integers, as slices of the `RSAPublicKey` DER a certificate
/// stores inside its `subjectPublicKey` bit string.
#[derive(Clone, Copy, Debug)]
pub struct RsaPublicKey<'a> {
    pub modulus: &'a [u8],
    pub exponent: &'a [u8],
}

/// Drops the leading zero byte DER puts on an `INTEGER` whose top bit is set,
/// which marks it positive and is not part of the value.
fn unsigned_integer(value: &[u8]) -> &[u8] {
    if value.len() > 1 && value[0] == 0 {
        &value[1..]
    } else {
        value
    }
}

/// Reads `SEQUENCE { INTEGER modulus, INTEGER exponent }`.
///
/// WHY here rather than in `crypto::rsa`: the primitive takes plain integers and
/// stays independent of any encoding; this layer already owns DER.
pub fn parse_rsa_public_key(der: &[u8]) -> Result<RsaPublicKey<'_>, TlsError> {
    let (content, _) = read_sequence(der)?;
    let (tag, modulus, rem) = read_tlv(content)?;
    if tag != TAG_INTEGER {
        return Err(TlsError::CertificateParsingError);
    }
    let (tag, exponent, _) = read_tlv(rem)?;
    if tag != TAG_INTEGER {
        return Err(TlsError::CertificateParsingError);
    }
    Ok(RsaPublicKey {
        modulus: unsigned_integer(modulus),
        exponent: unsigned_integer(exponent),
    })
}

/// Decodes an ECDSA signature — `SEQUENCE { INTEGER r, INTEGER s }` — into the
/// fixed `r || s` pair a curve's verifier takes: 64 bytes for P-256, 96 for P-384.
///
/// WHY a fixed frame: an integer DER wrote short is left-padded here, which is
/// where a peer could hide a value that is not the one it signed, so anything
/// wider than this curve's scalar is refused. The width travels with the caller
/// because both curves use the same DER shape, and reading a P-384 pair through
/// the P-256 frame would quietly drop the top of `r`.
pub fn decode_ecdsa_signature<const PAIR_LEN: usize>(
    der: &[u8],
) -> Result<[u8; PAIR_LEN], TlsError> {
    let scalar_len = PAIR_LEN / 2;
    let (content, _) = read_sequence(der)?;
    let (tag, r, rem) = read_tlv(content)?;
    if tag != TAG_INTEGER {
        return Err(TlsError::CertificateParsingError);
    }
    let (tag, s, _) = read_tlv(rem)?;
    if tag != TAG_INTEGER {
        return Err(TlsError::CertificateParsingError);
    }
    let mut pair = [0u8; PAIR_LEN];
    let r = unsigned_integer(r);
    let s = unsigned_integer(s);
    if r.len() > scalar_len || s.len() > scalar_len {
        return Err(TlsError::CertificateParsingError);
    }
    pair[scalar_len - r.len()..scalar_len].copy_from_slice(r);
    pair[PAIR_LEN - s.len()..].copy_from_slice(s);
    Ok(pair)
}

/// Days between 1970-01-01 and a proleptic-Gregorian civil date, negative for
/// dates before the epoch.
///
/// WHY the era arithmetic instead of a month table: it needs no lookup array and
/// no mutable state, which keeps the whole time path allocation-free.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let year_of_era = y - era * 400;
    let month_of_year = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_of_year + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// `count` ASCII decimal digits starting at `at`, or `None` if the slice is
/// short or any byte is not a digit.
fn decimal(raw: &[u8], at: usize, count: usize) -> Option<i64> {
    let mut value = 0;
    let mut i = 0;
    while i < count {
        let byte = *raw.get(at + i)?;
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + (byte - b'0') as i64;
        i += 1;
    }
    Some(value)
}

/// Turns one ASN.1 time value into seconds since 1970-01-01T00:00:00Z, or `None`
/// when the value is not a form that can be read as an instant.
///
/// Accepts exactly the two profiles RFC 5280 §4.1.2.5 mandates: UTCTime
/// `YYMMDDHHMMSSZ` (the century window puts `YY` >= 50 in the 1900s and the rest
/// in the 2000s) and GeneralizedTime `YYYYMMDDHHMMSSZ`. Everything else is
/// refused, including a numeric UTC offset: offsets are illegal in a certificate
/// but would otherwise shift the instant by hours without any way to notice.
pub fn asn1_time_to_unix(raw: &[u8]) -> Option<i64> {
    let (year, month, day, time_at) = match raw.len() {
        13 => {
            let yy = decimal(raw, 0, 2)?;
            let century = if yy >= 50 { 1900 } else { 2000 };
            (century + yy, decimal(raw, 2, 2)?, decimal(raw, 4, 2)?, 6)
        }
        15 => (
            decimal(raw, 0, 4)?,
            decimal(raw, 4, 2)?,
            decimal(raw, 6, 2)?,
            8,
        ),
        _ => return None,
    };
    if *raw.last()? != b'Z' {
        return None;
    }
    if month < 1 || month > 12 || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    let hour = decimal(raw, time_at, 2)?;
    let minute = decimal(raw, time_at + 2, 2)?;
    let second = decimal(raw, time_at + 4, 2)?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Parsed X.509 Certificate referencing slices within the raw DER input.
#[derive(Clone, Copy, Debug)]
pub struct ParsedCertificate<'a> {
    pub raw: &'a [u8],
    pub tbs_raw: &'a [u8],
    pub version: u32,
    pub serial_number: &'a [u8],
    pub issuer_raw: &'a [u8],
    pub not_before: &'a [u8],
    pub not_after: &'a [u8],
    pub subject_raw: &'a [u8],
    pub spki_algorithm_oid: &'a [u8],
    /// The `AlgorithmIdentifier` parameters, when they are an OID. That is how
    /// an EC certificate names its curve; RSA carries `NULL` and Ed25519 carries
    /// nothing, and both read as empty here.
    pub spki_params: &'a [u8],
    pub spki_public_key: &'a [u8],
    pub sig_alg_oid: &'a [u8],
    pub signature_value: &'a [u8],
    /// basicConstraints (RFC 5280 §4.2.1.9) when the extension is present.
    /// `None` means absent; an issuer-position certificate without it is
    /// refused by [`enforce_ca_constraints`], never treated as a CA.
    pub basic_constraints: Option<BasicConstraints>,
    /// keyUsage (RFC 5280 §4.2.1.3) when present, as the first two BIT STRING
    /// content octets stored MSB-first: bit n is `bits & (0x8000 >> n)`.
    pub key_usage: Option<u16>,
}

impl<'a> ParsedCertificate<'a> {
    /// Parses an X.509 Certificate from DER-encoded bytes.
    pub fn parse(raw: &'a [u8]) -> Result<Self, TlsError> {
        let (cert_content, _) = read_sequence(raw)?;

        // 1. TBSCertificate
        let tbs_start = 0; // relative to cert_content
        let (tbs_tag, tbs_value, rem1) = read_tlv(cert_content)?;
        if tbs_tag != TAG_SEQUENCE {
            return Err(TlsError::CertificateParsingError);
        }
        let tbs_len = cert_content.len() - rem1.len() - tbs_start;
        let tbs_raw = &cert_content[tbs_start..tbs_start + tbs_len];

        // 2. SignatureAlgorithm
        let (sig_alg_tag, sig_alg_val, rem2) = read_tlv(rem1)?;
        if sig_alg_tag != TAG_SEQUENCE {
            return Err(TlsError::CertificateParsingError);
        }
        let (oid_tag, sig_alg_oid, _) = read_tlv(sig_alg_val)?;
        if oid_tag != TAG_OID {
            return Err(TlsError::CertificateParsingError);
        }

        // 3. SignatureValue (BIT STRING)
        let (sig_val_tag, sig_val_raw, _) = read_tlv(rem2)?;
        if sig_val_tag != TAG_BIT_STRING || sig_val_raw.is_empty() {
            return Err(TlsError::CertificateParsingError);
        }
        let signature_value = &sig_val_raw[1..]; // skip unused bits octet

        // Parse inside TBSCertificate:
        let mut cur = tbs_value;

        // Optional [0] EXPLICIT Version
        let mut version = 1u32;
        if let Ok((tag, ver_content, rem_ver)) = read_tlv(cur) {
            if tag == 0xa0 {
                // [0] EXPLICIT
                let (int_tag, int_val, _) = read_tlv(ver_content)?;
                if int_tag == TAG_INTEGER && !int_val.is_empty() {
                    version = (int_val[0] as u32) + 1; // 0 = v1, 1 = v2, 2 = v3
                }
                cur = rem_ver;
            }
        }

        // Serial Number
        let (tag, serial_number, cur_rem) = read_tlv(cur)?;
        if tag != TAG_INTEGER {
            return Err(TlsError::CertificateParsingError);
        }
        cur = cur_rem;

        // Signature Algorithm inside TBS
        let (tag, _, cur_rem) = read_tlv(cur)?;
        if tag != TAG_SEQUENCE {
            return Err(TlsError::CertificateParsingError);
        }
        cur = cur_rem;

        // Issuer
        let (tag, issuer_raw, cur_rem) = read_tlv(cur)?;
        if tag != TAG_SEQUENCE {
            return Err(TlsError::CertificateParsingError);
        }
        cur = cur_rem;

        // Validity: SEQUENCE { notBefore Time, notAfter Time }
        let (tag, validity_val, cur_rem) = read_tlv(cur)?;
        if tag != TAG_SEQUENCE {
            return Err(TlsError::CertificateParsingError);
        }
        let (_, not_before, val_rem) = read_tlv(validity_val)?;
        let (_, not_after, _) = read_tlv(val_rem)?;
        cur = cur_rem;

        // Subject
        let (tag, subject_raw, cur_rem) = read_tlv(cur)?;
        if tag != TAG_SEQUENCE {
            return Err(TlsError::CertificateParsingError);
        }
        cur = cur_rem;

        // SubjectPublicKeyInfo: SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
        let (tag, spki_val, mut tail) = read_tlv(cur)?;
        if tag != TAG_SEQUENCE {
            return Err(TlsError::CertificateParsingError);
        }

        let (_, spki_alg_val, spki_rem) = read_tlv(spki_val)?;
        let (oid_tag, spki_algorithm_oid, spki_alg_rem) = read_tlv(spki_alg_val)?;
        if oid_tag != TAG_OID {
            return Err(TlsError::CertificateParsingError);
        }
        // The curve an EC key belongs to is the parameters of its own
        // AlgorithmIdentifier; RSA's NULL and Ed25519's absence are both read
        // as no parameters at all.
        let mut spki_params: &[u8] = &[];
        if let Ok((tag, params, _)) = read_tlv(spki_alg_rem) {
            if tag == TAG_OID {
                spki_params = params;
            }
        }

        let (bit_tag, bit_val, _) = read_tlv(spki_rem)?;
        if bit_tag != TAG_BIT_STRING || bit_val.is_empty() {
            return Err(TlsError::CertificateParsingError);
        }
        let spki_public_key = &bit_val[1..]; // skip unused bits octet

        // Optional trailing TBSCertificate fields: [1] issuerUniqueID,
        // [2] subjectUniqueID (v2/v3), [3] EXPLICIT extensions (v3 only).
        // Anything else in this position is not a certificate this parser
        // speaks for, and a malformed extension is a parse error — never a
        // silent "no constraints recorded".
        let mut basic_constraints = None;
        let mut key_usage = None;
        let mut saw_extensions = false;
        while !tail.is_empty() {
            let (tag, val, rem) = read_tlv(tail)?;
            tail = rem;
            match tag {
                0x81 | 0x82 => {
                    // UniqueIDs are BIT STRINGs; the unused-bits octet must exist.
                    if val.is_empty() {
                        return Err(TlsError::CertificateParsingError);
                    }
                }
                0xa3 => {
                    if saw_extensions {
                        return Err(TlsError::CertificateParsingError);
                    }
                    saw_extensions = true;
                    let (exts, rest) = read_sequence(val)?;
                    if !rest.is_empty() {
                        return Err(TlsError::CertificateParsingError);
                    }
                    parse_extensions(exts, &mut basic_constraints, &mut key_usage)?;
                }
                _ => return Err(TlsError::CertificateParsingError),
            }
        }
        // Extensions exist only in v3 certificates (RFC 5280 §4.1.2.1).
        if saw_extensions && version != 3 {
            return Err(TlsError::CertificateParsingError);
        }

        Ok(Self {
            raw,
            tbs_raw,
            version,
            serial_number,
            issuer_raw,
            not_before,
            not_after,
            subject_raw,
            spki_algorithm_oid,
            spki_params,
            spki_public_key,
            sig_alg_oid,
            signature_value,
            basic_constraints,
            key_usage,
        })
    }

    /// Structural checks only: every field a certificate has to carry is
    /// present and non-empty.
    ///
    /// WHY this is not enough to trust a certificate: it never asks whether the
    /// instant now falls inside `notBefore`/`notAfter`, so a certificate that
    /// expired last week passed exactly like one issued this morning. Use
    /// [`Self::check_validity_at`] wherever the platform has a clock.
    pub fn check_validity(&self) -> Result<(), TlsError> {
        if self.serial_number.is_empty() {
            return Err(TlsError::CertificateVerificationFailed);
        }
        if self.issuer_raw.is_empty() || self.subject_raw.is_empty() {
            return Err(TlsError::CertificateVerificationFailed);
        }
        if self.not_before.is_empty() || self.not_after.is_empty() {
            return Err(TlsError::CertificateVerificationFailed);
        }
        if self.spki_public_key.is_empty() {
            return Err(TlsError::CertificateVerificationFailed);
        }
        Ok(())
    }

    /// The structural checks plus the certificate's own validity window. Both
    /// endpoints are inside the window, as RFC 5280 defines the valid period.
    ///
    /// A window that cannot be read is refused rather than waved through: the
    /// two time formats X.509 allows are UTCTime and GeneralizedTime, and
    /// anything else is either a profile this parser does not claim to speak or
    /// a deliberately malformed certificate.
    pub fn check_validity_at(&self, now_unix: i64) -> Result<(), TlsError> {
        self.check_validity()?;
        let not_before =
            asn1_time_to_unix(self.not_before).ok_or(TlsError::CertificateVerificationFailed)?;
        let not_after =
            asn1_time_to_unix(self.not_after).ok_or(TlsError::CertificateVerificationFailed)?;
        if now_unix < not_before {
            return Err(TlsError::CertificateNotYetValid);
        }
        if now_unix > not_after {
            return Err(TlsError::CertificateExpired);
        }
        Ok(())
    }

    /// Returns true if this certificate is self-signed (issuer == subject).
    pub fn is_self_signed(&self) -> bool {
        self.issuer_raw == self.subject_raw
    }

    /// Extracts Common Name (CN) attribute string from subject.
    pub fn extract_common_name(&self) -> Option<&'a str> {
        extract_cn(self.subject_raw)
    }

    /// Matches the certificate's SAN (or, failing that, its CN) against
    /// `expected_hostname`.
    ///
    /// Following RFC 6125 / RFC 5280:
    /// - A subjectAltName extension of any type disables the Common Name fallback:
    ///   once a SAN extension is present, only its own entries can authorize
    ///   identity. A SAN whose only entry is an iPAddress is therefore a rejection
    ///   for a DNS identity, never an invitation to read the CN.
    /// - The reference identity is exactly one kind, and is compared only against
    ///   the matching name type (see [`SubjectAltNames::scan`]): an IPv4 literal
    ///   against `iPAddress` entries only, a DNS name against `dNSName` entries
    ///   only. A `dNSName` spelled "10.0.2.2" cannot authorize the address.
    /// - Only when the certificate carries no SAN extension at all does the CN
    ///   become the identifier.
    /// - Exact and single-label wildcard (`*.example.com`) matching, case-insensitive.
    /// - An empty reference identity never matches; this fails closed.
    pub fn matches_hostname(&self, expected_hostname: &str) -> bool {
        if expected_hostname.is_empty() {
            return false;
        }

        let san = SubjectAltNames::scan(self.tbs_raw, expected_hostname);
        if san.extension_present {
            // SAN dominates: a non-matching SAN — whatever name types it
            // carries, and whether or not any of them is the type this
            // reference identity is allowed to compare — is a rejection,
            // never a reason to consult the Common Name.
            return san.matched;
        }

        match self.extract_common_name() {
            Some(cn) => hostname_matches(cn, expected_hostname),
            None => false,
        }
    }
}

/// Matches a reference hostname against a certificate hostname pattern (RFC 6125).
///
/// Rejects: empty names on either side, wildcards outside the leftmost label,
/// a wildcard whose suffix is empty or a bare top-level label (so `*.com` can
/// never authorize `evil.com`), and any prefix/truncated acceptance.
pub fn hostname_matches(pattern: &str, hostname: &str) -> bool {
    if pattern.is_empty() || hostname.is_empty() {
        return false;
    }

    // A reference identity that itself carries a wildcard is not a name to
    // match: it can only ever arrive from a malformed SNI/URL, so it is
    // refused before any comparison (including exact equality).
    if hostname.bytes().any(|b| b == b'*') {
        return false;
    }

    if pattern.eq_ignore_ascii_case(hostname) {
        // An exact match must be the whole name; this is byte-for-byte equality
        // modulo case, so no prefix of either side can be accepted here.
        return true;
    }

    // RFC 6125 wildcard form: "*." followed by a multi-label suffix. A pattern
    // that embeds '*' anywhere else is not a wildcard we are allowed to apply.
    let suffix = match pattern.strip_prefix("*.") {
        Some(s) => s,
        None => return false,
    };
    if suffix.is_empty() || suffix.bytes().any(|b| b == b'*') {
        return false;
    }
    // The wildcard may cover exactly one label of the reference identity.
    let (prefix, host_suffix) = match split_first_label(hostname) {
        Some(pair) => pair,
        None => return false,
    };
    if prefix.is_empty() || host_suffix.is_empty() {
        return false;
    }
    // The remaining suffix must itself be a fully qualified name (at least one
    // dot), otherwise "*.com" would authorize any registrable ".com" host.
    if !host_suffix.contains('.') {
        return false;
    }
    host_suffix.eq_ignore_ascii_case(suffix)
}

/// Splits `hostname` into its first label and the remainder after the first dot.
fn split_first_label(hostname: &str) -> Option<(&str, &str)> {
    let dot_idx = hostname.find('.')?;
    Some((&hostname[..dot_idx], &hostname[dot_idx + 1..]))
}

/// Extracts Common Name (CN) string from a DER-encoded Subject Name.
pub fn extract_cn<'a>(subject: &'a [u8]) -> Option<&'a str> {
    fn search<'a>(mut cur: &'a [u8], depth: usize) -> Option<&'a str> {
        if depth > 5 {
            return None;
        }
        while !cur.is_empty() {
            let (tag, val, rem) = read_tlv(cur).ok()?;
            cur = rem;
            if tag == TAG_OID && val == [0x55, 0x04, 0x03] {
                let (_, str_val, _) = read_tlv(cur).ok()?;
                return core::str::from_utf8(str_val).ok();
            } else if tag == TAG_SET || tag == TAG_SEQUENCE {
                if let Some(res) = search(val, depth + 1) {
                    return Some(res);
                }
            }
        }
        None
    }
    search(subject, 0)
}

/// Upper bound for a reference identity this client may advertise (SNI) and
/// verify. Both the ClientHello ServerName length field and the DER dNSName
/// length are bounded by this, so a longer name is rejected outright rather
/// than silently truncated or dropped from the ClientHello.
pub const MAX_REFERENCE_IDENTITY_LEN: usize = 255;

/// Parses one decimal IPv4 octet: 1 to 3 ASCII digits, value 0..=255, and no
/// leading zero (so `010` is refused rather than silently read as octal).
fn parse_ipv4_octet(part: &str) -> Option<u8> {
    let bytes = part.as_bytes();
    if bytes.is_empty() || bytes.len() > 3 {
        return None;
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return None;
    }
    let mut value: u32 = 0;
    for b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value * 10 + (b - b'0') as u32;
    }
    if value > 255 {
        return None;
    }
    Some(value as u8)
}

/// Parses a dotted-quad IPv4 reference identity into its four octets.
///
/// WHY this narrow grammar: the reference identity arrives as the same `&str`
/// the hostname/SNI policy already uses, and a zero-alloc build cannot carry a
/// general address parser. What is accepted is exactly RFC 3986's
/// `IPv4-address` — four decimal octets, each 0..=255, no leading zeros — and
/// anything else returns `None`, so it is treated as a DNS name and never
/// coerced into an address.
///
/// DELIBERATELY NOT SUPPORTED (returns `None`, recorded here rather than
/// hidden): IPv6 in any form (compressed `::`, bracketed, zone-indexed), and
/// the short resolver shorthands like `10.1` or the single-number
/// `3232236166`. A peer dialled by an IPv6 literal therefore cannot match an
/// `iPAddress` SAN on this client today.
///
/// Rejected as malformed: empty and whitespace, a wrong octet count
/// (`1.2.3`, `1.2.3.4.5`), empty segments and the leading/trailing/double
/// dots they imply (`..`, `.1.2.3`, `1.2.3.`), any non-digit, a leading zero
/// (`010`), and any octet over 255 (`256`, `999`).
pub fn parse_ipv4(identity: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in identity.split('.') {
        if count >= 4 {
            return None;
        }
        octets[count] = parse_ipv4_octet(part)?;
        count += 1;
    }
    if count != 4 {
        return None;
    }
    Some(octets)
}

/// True when a reference identity is an IPv4 literal this client recognises.
///
/// RFC 6125 (§6) and RFC 6066 both key off this single decision: an address
/// identity is verified only against `iPAddress` SAN entries and is never
/// advertised in the ClientHello's `server_name`, while a DNS name is the
/// mirror image.
pub fn is_ip_reference(identity: &str) -> bool {
    parse_ipv4(identity).is_some()
}

/// Result of the single shared pass over a TBSCertificate's subjectAltName
/// extensions. One walk feeds both the "is a SAN present" decision and the
/// name match, so no two callers can disagree about the SAN's meaning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubjectAltNames {
    /// A subjectAltName extension was found, whatever name types it carries.
    pub extension_present: bool,
    /// Number of decodable dNSNames found.
    pub dns_name_count: usize,
    /// Number of iPAddress general names found, whichever address family they
    /// encode. Their presence suppresses the Common Name fallback exactly like
    /// a dNSName does; only an IPv4 one can ever match, because that is the
    /// only reference-identity grammar this client parses.
    pub ip_address_count: usize,
    /// At least one entry of the type the reference identity is authorises it.
    pub matched: bool,
}

impl SubjectAltNames {
    /// Scans TBSCertificate extensions for `id-ce-subjectAltName` (OID 2.5.29.17)
    /// and matches each general name against `reference_identity`.
    ///
    /// RFC 6125 gates the comparison by the type of the reference identity: an
    /// IPv4 literal is compared only to `iPAddress` entries, a DNS name only to
    /// `dNSName` entries. The two never cross, so a `dNSName` spelling
    /// "10.0.2.2" cannot authorise the address `10.0.2.2` and an `iPAddress`
    /// cannot authorise a name.
    pub fn scan(tbs_raw: &[u8], reference_identity: &str) -> Self {
        let mut out = Self {
            extension_present: false,
            dns_name_count: 0,
            ip_address_count: 0,
            matched: false,
        };
        if reference_identity.is_empty() || reference_identity.len() > MAX_REFERENCE_IDENTITY_LEN {
            return out;
        }

        // The identity is exactly one kind, and that single decision gates both
        // name branches below.
        let reference_ip = parse_ipv4(reference_identity);
        let Ok((tbs_tag, tbs_content, _)) = read_tlv(tbs_raw) else {
            return out;
        };
        if tbs_tag != TAG_SEQUENCE {
            return out;
        }

        let mut cur = tbs_content;
        while !cur.is_empty() {
            let Ok((tag, content, rem)) = read_tlv(cur) else {
                break;
            };
            cur = rem;

            // [3] EXPLICIT Extensions
            if tag != 0xa3 {
                continue;
            }
            let Ok((tag_exts, exts_content, _)) = read_tlv(content) else {
                break;
            };
            if tag_exts != TAG_SEQUENCE {
                break;
            }

            let mut cur_ext = exts_content;
            while !cur_ext.is_empty() {
                let Ok((tag_ext, ext_content, rem_ext)) = read_tlv(cur_ext) else {
                    break;
                };
                cur_ext = rem_ext;
                if tag_ext != TAG_SEQUENCE {
                    continue;
                }

                let Ok((tag_oid, oid_val, after_oid)) = read_tlv(ext_content) else {
                    continue;
                };
                if tag_oid != TAG_OID {
                    continue;
                }

                // OID 2.5.29.17 = id-ce-subjectAltName: [0x55, 0x1d, 0x11]
                if oid_val != [0x55, 0x1d, 0x11] {
                    continue;
                }
                out.extension_present = true;

                let Ok((tag1, val1, rem1)) = read_tlv(after_oid) else {
                    continue;
                };
                let octet_bytes = if tag1 == TAG_BOOLEAN {
                    let Ok((tag2, val2, _)) = read_tlv(rem1) else {
                        continue;
                    };
                    if tag2 != TAG_OCTET_STRING {
                        continue;
                    }
                    val2
                } else if tag1 == TAG_OCTET_STRING {
                    val1
                } else {
                    continue;
                };

                let Ok((tag_gn, gn_content, _)) = read_tlv(octet_bytes) else {
                    continue;
                };
                if tag_gn != TAG_SEQUENCE {
                    continue;
                }

                let mut cur_name = gn_content;
                while !cur_name.is_empty() {
                    let Ok((tag_name, name_val, rem_name)) = read_tlv(cur_name) else {
                        break;
                    };
                    cur_name = rem_name;
                    match tag_name {
                        // [2] IMPLICIT = dNSName: tag 0x82.
                        0x82 => {
                            // An undecodable or over-long dNSName still counts as
                            // a SAN entry (it suppresses the CN fallback) but can
                            // never match. And it can never match an address
                            // identity either: a name is not an address.
                            out.dns_name_count += 1;
                            if reference_ip.is_none() {
                                if let Ok(dns_str) = core::str::from_utf8(name_val) {
                                    if hostname_matches(dns_str, reference_identity) {
                                        out.matched = true;
                                        return out;
                                    }
                                }
                            }
                        }
                        // [7] IMPLICIT = iPAddress: tag 0x87.
                        0x87 => {
                            // `read_tlv` has already bounded `name_val`, so a
                            // 16-byte IPv6 entry advances the walk cleanly and
                            // simply has no IPv4 octets to compare: it counts as
                            // a SAN entry, and can never match, because this
                            // client parses no IPv6 reference identity.
                            out.ip_address_count += 1;
                            if let Some(octets) = reference_ip {
                                if name_val.len() == 4 && name_val == &octets[..] {
                                    out.matched = true;
                                    return out;
                                }
                            }
                        }
                        // Any other general-name choice (rfc822Name [1],
                        // directoryName [4], uniformResourceIdentifier [6], ...)
                        // is not an identity this client compares, so it is
                        // skipped. It still lives inside the SAN extension, so
                        // `extension_present` keeps the CN fallback disabled.
                        _ => {}
                    }
                }
            }
        }
        out
    }
}

/// Pluggable Certificate and Signature Verifier trait for TLS 1.3 clients.
pub trait CertificateVerifier {
    /// Validates the certificate structure, chain, and validity period.
    fn verify_certificate(&self, cert: &ParsedCertificate) -> Result<(), TlsError>;

    /// Judges one chain entry against this verifier's clock.
    ///
    /// WHY this is a required method rather than a call to
    /// [`ParsedCertificate::check_validity`] inside the walk: the walk visits
    /// every entry of the chain, but only the end-entity and the anchor get a
    /// `verify_*` call, so an intermediate that expired last month was checked
    /// for presence alone. Asking the verifier keeps one clock decision for all
    /// three positions, and a new verifier cannot implement this trait without
    /// saying what it does with a clock.
    fn check_validity_window(&self, cert: &ParsedCertificate) -> Result<(), TlsError>;

    /// Validates a chain entry occupying the trust-anchor position: it must be
    /// self-signed and a member of this verifier's trust store. No hostname
    /// policy applies at this position — only the end-entity certificate carries
    /// a reference identity.
    fn verify_trust_anchor(&self, cert: &ParsedCertificate) -> Result<(), TlsError>;

    /// Judges the entry a chain ends on: it must reach this verifier's trust
    /// store, either by being a pinned self-signed anchor, by carrying the
    /// signature of one, or by being the cross-signed copy of one.
    ///
    /// WHY the chain head needs its own question: a TLS 1.3 server usually sends
    /// the leaf and its intermediates and stops there, because the root is
    /// expected to already be in the client's store. Asking only "is this entry
    /// self-signed and pinned?" would refuse every public chain for omitting the
    /// certificate the client already holds, so the head is judged on whether the
    /// path reaches an anchor, not on whether the server handed one over.
    ///
    /// WHY a cross-signed copy is a separate case: a root is often published
    /// twice -- once self-signed, once signed by another CA so it can already
    /// anchor chains while its own issuer is still deployed. Servers send the
    /// second copy. Its bytes therefore differ from the anchor the operator
    /// installed while its name and key are identical, and insisting that the
    /// anchor signed it refuses the path at the last step.
    fn verify_reaches_trust_store(&self, cert: &ParsedCertificate) -> Result<(), TlsError>;

    /// Judges the chain head with the number of intermediate certificates the
    /// walk actually found below it.
    ///
    /// WHY the count is an argument: the trust anchor's pathLenConstraint
    /// bounds every non-self-issued intermediate below it, not merely whether
    /// the head happens to be a CA. A walk that reports the count it used keeps
    /// the anchor's own depth bound enforceable.
    ///
    /// WHAT the count means: the number of intermediate CA certificates that
    /// lie strictly between the end-entity leaf and this head — the head
    /// itself and the leaf are not counted. The verifier turns it into the
    /// anchor's own bound, because only the verifier knows whether the head is
    /// the anchor (a self-signed or cross-signed copy) or an intermediate that
    /// sits below one.
    fn verify_reaches_trust_store_with_intermediates(
        &self,
        cert: &ParsedCertificate,
        intermediates_below_head: usize,
    ) -> Result<(), TlsError> {
        let _ = intermediates_below_head;
        self.verify_reaches_trust_store(cert)
    }

    /// Validates a trust-anchor position with the number of intermediate
    /// certificates the walk found below the anchor.
    ///
    /// `intermediates_below` counts the intermediate CA certificates between
    /// the end-entity leaf and the anchor itself; the leaf is never counted.
    fn verify_trust_anchor_with_intermediates(
        &self,
        cert: &ParsedCertificate,
        intermediates_below: usize,
    ) -> Result<(), TlsError> {
        let _ = intermediates_below;
        self.verify_trust_anchor(cert)
    }

    /// Checks one certificate below its issuer against the configured CRLs.
    ///
    /// WHY this has a default answer: a verifier without revocation data must
    /// report that absence, not manufacture a "good" result.
    fn check_crl_status(
        &self,
        _cert: &ParsedCertificate,
        _issuer: &ParsedCertificate,
    ) -> Result<CrlStatus, TlsError> {
        Ok(CrlStatus::NoCrlAvailable)
    }

    /// Verifies a lone leaf and reports the revocation status it used.
    ///
    /// WHY the name does not begin with the leaf verifier's own name: the
    /// transport contract reads the source between the trait's clock hook and
    /// the leaf verifier to prove which arms the clock decision has. A method
    /// whose name merely begins with that string would sit inside that window
    /// and cut the proof in half.
    fn verify_leaf_with_revocation_status(
        &self,
        cert: &ParsedCertificate,
    ) -> Result<CrlStatus, TlsError> {
        self.verify_certificate(cert)?;
        Ok(CrlStatus::NoCrlAvailable)
    }

    /// Verifies the chain head and reports the revocation status it used.
    fn verify_chain_head_with_revocation_status(
        &self,
        cert: &ParsedCertificate,
        intermediates_below_head: usize,
    ) -> Result<CrlStatus, TlsError> {
        self.verify_reaches_trust_store_with_intermediates(cert, intermediates_below_head)?;
        Ok(CrlStatus::NoCrlAvailable)
    }

    /// The reference identity (RFC 6125) this verifier pins names against.
    ///
    /// `None` means the verifier declares no identity, so it can never drive a
    /// live handshake: the client refuses to emit a ClientHello whose advertised
    /// SNI has no pinned counterpart.
    fn reference_identity(&self) -> Option<&str>;

    /// Verifies the TLS 1.3 `CertificateVerify` signature against the leaf
    /// certificate's public key.
    ///
    /// `public_key` is the leaf `subjectPublicKey` bytes, taken from the
    /// certificate the client actually validated — never a caller-supplied
    /// substitute.
    ///
    /// `context_and_hash` is the exact message specified in RFC 8446 Section 4.4.3:
    ///   64 spaces (0x20) || "TLS 1.3, server CertificateVerify" || 0x00 || transcript_hash
    /// where `transcript_hash` is the hash [`transcript_hash_len`] gives for
    /// `algorithm` — SHA-384 under P-384, SHA-512 under Ed25519 — not the cipher
    /// suite's hash.
    fn verify_server_signature(
        &self,
        public_key: &[u8],
        algorithm: u16,
        context_and_hash: &[u8],
        signature: &[u8],
    ) -> Result<(), TlsError>;
}

/// Synthetic bootstrap InterOS root CA certificate (RFC 5280 DER format).
///
/// **TEST FIXTURE ONLY — NOT A TRUST ANCHOR.**
///
/// This certificate carries placeholder material: its `SubjectPublicKeyInfo`
/// public key is 32 bytes of `0x09` and its signature is 64 bytes of `0x55`.
/// It cannot sign anything and no private key for it exists, so it is a
/// *shape* fixture for the parser, not a credential.
///
/// It is therefore compiled out of every non-test build (`#[cfg(test)]`), so
/// no shipped image exports a mock CA and no production handshake can ever
/// treat this blob as "verified". A platform that wants a trust anchor must
/// install real root DER through [`DefaultCertVerifier::with_roots`].
#[cfg(test)]
pub const INTEROS_ROOT_CA_DER: &[u8] = &[
    0x30, 0x81, 0xc6, 0x30, 0x7a, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30,
    0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x07, 0x49, 0x6e, 0x74, 0x65, 0x72, 0x4f,
    0x53, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x5a, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x33, 0x31, 0x32, 0x33, 0x35, 0x39, 0x35, 0x39,
    0x5a, 0x30, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x07, 0x49, 0x6e, 0x74, 0x65,
    0x72, 0x4f, 0x53, 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x09,
    0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
    0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x30,
    0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
];

/// The trust store a shipped client starts with: **empty**.
///
/// WHY this is empty and not a bundled CA: a trust anchor is a claim that a
/// key holder is allowed to vouch for the world. The InterOS tree has no
/// public root CA, so bundling one would be a fabricated credential that a
/// server could present and have "verified".
///
/// Consequences, stated plainly:
/// - A default [`DefaultCertVerifier`] validates **nothing**. Every handshake
///   against it fails closed with [`TlsError::CertificateVerificationFailed`].
/// - A platform that installs real roots must do so explicitly with
///   [`DefaultCertVerifier::with_roots`]; there is no implicit fallback.
pub const DEFAULT_TRUSTED_ROOTS: &[&[u8]] = &[];

/// Default certificate verifier: enforces DER structure, SubjectPublicKeyInfo
/// presence, reference hostname match, and standard handshake signatures.
///
/// It enforces the validity *window* only when the caller supplies a clock with
/// [`DefaultCertVerifier::with_clock`]; without one it can confirm that both
/// timestamps exist but cannot tell an expired certificate from a fresh one.
///
/// The trust store it starts with is [`DEFAULT_TRUSTED_ROOTS`], which is
/// **empty**: a default verifier therefore trusts no certificate at all until
/// a platform installs real roots with [`DefaultCertVerifier::with_roots`].
#[derive(Clone, Copy, Debug)]
pub struct DefaultCertVerifier<'a> {
    pub expected_hostname: Option<&'a str>,
    pub trusted_roots: &'a [&'a [u8]],
    /// The instant validity windows are judged against, or `None` when the
    /// caller has not supplied one.
    pub now_unix: Option<i64>,
    /// The DER-encoded revocation lists this verifier consults.
    ///
    /// WHY the list lives here and not only in the caller: revocation that is
    /// checked somewhere other than the handshake is revocation that is not
    /// checked at all. The live walk asks this verifier about every link it
    /// proves, so a CRL the platform loaded is a CRL the handshake sees.
    pub crls: &'a [&'a [u8]],
}

impl<'a> DefaultCertVerifier<'a> {
    pub const fn new() -> Self {
        Self {
            expected_hostname: None,
            trusted_roots: DEFAULT_TRUSTED_ROOTS,
            now_unix: None,
            crls: &[],
        }
    }

    /// Creates a default certificate verifier configured for a specific peer hostname.
    pub const fn for_host(hostname: &'a str) -> Self {
        Self {
            expected_hostname: Some(hostname),
            trusted_roots: DEFAULT_TRUSTED_ROOTS,
            now_unix: None,
            crls: &[],
        }
    }

    pub const fn with_hostname(mut self, hostname: &'a str) -> Self {
        self.expected_hostname = Some(hostname);
        self
    }

    pub const fn with_roots(mut self, roots: &'a [&'a [u8]]) -> Self {
        self.trusted_roots = roots;
        self
    }

    /// Sets the instant the certificate's validity window is compared against.
    ///
    /// WHY the caller has to supply it: this SDK has no clock of its own — reading
    /// the RTC is a capability-gated syscall the apps hold, not the TLS library —
    /// so the guest passes the civil date it already has. A verifier built without
    /// this keeps only the structural check, which accepts an expired certificate.
    pub const fn with_clock(mut self, now_unix: i64) -> Self {
        self.now_unix = Some(now_unix);
        self
    }

    /// Installs the DER-encoded revocation lists this verifier consults.
    ///
    /// WHY the caller supplies them: a CRL is signed by the issuer of the
    /// certificates it lists, so only the platform that holds the issuer's key
    /// can decide which lists are authentic. The verifier checks the
    /// signature, the freshness window and the serial — it never trusts a
    /// list because it was handed over.
    pub const fn with_crls(mut self, crls: &'a [&'a [u8]]) -> Self {
        self.crls = crls;
        self
    }
}

impl<'a> Default for DefaultCertVerifier<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> CertificateVerifier for DefaultCertVerifier<'a> {
    /// With a clock the window is compared; without one it is not, and the
    /// absence is reported rather than papered over with a guessed date.
    fn check_validity_window(&self, cert: &ParsedCertificate) -> Result<(), TlsError> {
        match self.now_unix {
            Some(now) => cert.check_validity_at(now),
            None => cert.check_validity(),
        }
    }

    fn verify_certificate(&self, cert: &ParsedCertificate) -> Result<(), TlsError> {
        self.check_validity_window(cert)?;

        // Only a key this client can do arithmetic with is accepted at any
        // position: Ed25519, RSA, or an EC point on a curve with an
        // implementation behind it.
        if !spki_is_verifiable(cert) {
            return Err(TlsError::UnsupportedSignatureScheme);
        }

        // Hostname validation against reference identifier (SNI).
        // Must fail closed if expected_hostname is missing or fails to match;
        // no silent skipping via an unverified Option path.
        let expected_host = self
            .expected_hostname
            .ok_or(TlsError::CertificateVerificationFailed)?;
        if !cert.matches_hostname(expected_host) {
            return Err(TlsError::CertificateVerificationFailed);
        }

        // The end-entity position: nothing lies between the leaf and the
        // anchor, so the anchor's depth bound has nothing to count.
        self.verify_reaches_trust_store_with_intermediates(cert, 0)
    }

    /// Trust, without any identity policy attached.
    ///
    /// A self-issued certificate is only trusted when its exact DER (or its
    /// subject + SPKI) is pinned in the store — there is no signature to check,
    /// so the pin IS the proof. An issued certificate must be *actually* signed
    /// by a pinned self-signed anchor, verified under the scheme its own
    /// `signatureAlgorithm` declares. That verification is never skipped for an
    /// inconvenient algorithm and its result is never discarded: any failure
    /// aborts here.
    ///
    /// This entry point is the one for a caller that does not say how many
    /// intermediates the walk found.
    ///
    /// WHY the conservative assumption: a caller that cannot count the path
    /// cannot prove the anchor's depth bound either, so this entry point
    /// assumes the head is the only certificate between the leaf and the
    /// anchor. The live walk counts for real and calls
    /// [`CertificateVerifier::verify_reaches_trust_store_with_intermediates`].
    fn verify_reaches_trust_store(&self, cert: &ParsedCertificate) -> Result<(), TlsError> {
        self.verify_reaches_trust_store_with_intermediates(cert, 0)
    }

    fn verify_reaches_trust_store_with_intermediates(
        &self,
        cert: &ParsedCertificate,
        intermediates_below_head: usize,
    ) -> Result<(), TlsError> {
        self.check_validity_window(cert)?;
        if !spki_is_verifiable(cert) {
            return Err(TlsError::UnsupportedSignatureScheme);
        }
        if cert.is_self_signed() {
            // The head IS the anchor, so the certificates the walk found below
            // it are the ones the anchor's depth bound has to cover.
            return self.verify_trust_anchor_with_intermediates(cert, intermediates_below_head);
        }

        // The cross-signed copy of a pinned root: same name and same key, but
        // signed by a CA the operator has no reason to have installed.
        //
        // WHY matching on name *and* key adds no key to what the person trusts:
        // this branch never checks a signature, so what it relies on is that the
        // bytes it is comparing are the anchor's own. A copy carrying a different
        // key falls through and is refused. And the walk that got here has either
        // already verified the entry below this one under this key, or this entry
        // is the leaf -- whose key the server then had to sign the handshake
        // transcript with. Either way the pinned key did work; only the
        // certificate that carries it was re-issued by somebody else.
        for root_der in self.trusted_roots {
            let Ok(root_cert) = ParsedCertificate::parse(root_der) else {
                continue;
            };
            if !root_cert.is_self_signed() {
                continue;
            }
            if root_cert.subject_raw == cert.subject_raw
                && root_cert.spki_public_key == cert.spki_public_key
            {
                // The cross-signed copy occupies the anchor position, so the
                // PINNED copy's depth bound is the one that governs the path
                // below it -- not the bound the copy on the wire happens to
                // state.
                enforce_anchor_constraints(&root_cert, intermediates_below_head)?;
                return Ok(());
            }
        }

        for root_der in self.trusted_roots {
            let Ok(root_cert) = ParsedCertificate::parse(root_der) else {
                continue;
            };
            if !root_cert.is_self_signed() || !spki_is_verifiable(&root_cert) {
                continue;
            }
            if root_cert.subject_raw != cert.issuer_raw {
                continue;
            }
            verify_link(cert, &root_cert)?;
            // The anchor sits below this head, so the head is one more
            // intermediate under it than the walk reported. The end-entity
            // leaf is not an intermediate and is never counted.
            let intermediates_below_anchor = intermediates_below_head
                + usize::from(cert.basic_constraints.is_some_and(|bc| bc.ca));
            enforce_ca_constraints(&root_cert, intermediates_below_anchor)?;
            // Revocation: the certificate this anchor issued must not be on a
            // list the anchor itself signed.
            if self.check_crl_status(cert, &root_cert)? == CrlStatus::Revoked {
                return Err(TlsError::CertificateVerificationFailed);
            }
            return Ok(());
        }

        Err(TlsError::CertificateVerificationFailed)
    }

    fn reference_identity(&self) -> Option<&str> {
        self.expected_hostname.filter(|host| !host.is_empty())
    }

    fn verify_trust_anchor(&self, cert: &ParsedCertificate) -> Result<(), TlsError> {
        self.verify_trust_anchor_with_intermediates(cert, 0)
    }

    fn verify_trust_anchor_with_intermediates(
        &self,
        cert: &ParsedCertificate,
        intermediates_below: usize,
    ) -> Result<(), TlsError> {
        self.check_validity_window(cert)?;
        if !cert.is_self_signed() {
            return Err(TlsError::CertificateVerificationFailed);
        }
        if !spki_is_verifiable(cert) {
            return Err(TlsError::UnsupportedSignatureScheme);
        }
        for root_der in self.trusted_roots {
            if *root_der == cert.raw {
                // The exact pinned bytes: the pin IS the proof.
                let Ok(root_cert) = ParsedCertificate::parse(root_der) else {
                    continue;
                };
                enforce_anchor_constraints(&root_cert, intermediates_below)?;
                return Ok(());
            }
            if let Ok(root_cert) = ParsedCertificate::parse(root_der) {
                if root_cert.subject_raw == cert.subject_raw
                    && root_cert.spki_public_key == cert.spki_public_key
                {
                    // A re-issued copy of the pinned key. The pin still speaks
                    // for the key, and the PINNED copy's depth bound is the one
                    // that governs the path below it: the copy the server sent
                    // may state no bound at all, and that must not widen what
                    // the operator pinned.
                    enforce_anchor_constraints(&root_cert, intermediates_below)?;
                    return Ok(());
                }
            }
        }
        Err(TlsError::CertificateVerificationFailed)
    }

    /// Checks one certificate below its issuer against the configured CRLs.
    ///
    /// WHY the signature is verified here: a list is only evidence about the
    /// certificates of the issuer that signed it, so a list that does not
    /// verify under the issuer's key says nothing about this certificate.
    fn check_crl_status(
        &self,
        cert: &ParsedCertificate,
        issuer: &ParsedCertificate,
    ) -> Result<CrlStatus, TlsError> {
        check_certificate_crl_status(cert, issuer, self.crls, self.now_unix)
    }

    /// Verifies a lone leaf and reports the revocation status it used.
    fn verify_leaf_with_revocation_status(
        &self,
        cert: &ParsedCertificate,
    ) -> Result<CrlStatus, TlsError> {
        self.verify_certificate(cert)?;
        // The trust decision above already refused a revoked leaf, so the
        // status reported here is the one the lists actually gave.
        match self.pinned_issuer_of(cert) {
            Some(issuer) => self.check_crl_status(cert, &issuer),
            None => Ok(CrlStatus::NoCrlAvailable),
        }
    }

    /// Verifies the chain head and reports the revocation status it used.
    fn verify_chain_head_with_revocation_status(
        &self,
        cert: &ParsedCertificate,
        intermediates_below_head: usize,
    ) -> Result<CrlStatus, TlsError> {
        self.verify_reaches_trust_store_with_intermediates(cert, intermediates_below_head)?;
        Ok(CrlStatus::NoCrlAvailable)
    }

    fn verify_server_signature(
        &self,
        public_key: &[u8],
        algorithm: u16,
        context_and_hash: &[u8],
        signature: &[u8],
    ) -> Result<(), TlsError> {
        // Accepted set is the advertised set: nothing outside
        // SUPPORTED_SIG_SCHEMES can be verified here, and nothing advertised
        // falls through unverified.
        if !is_supported_sig_scheme(algorithm) {
            return Err(TlsError::UnsupportedSignatureScheme);
        }
        // The scheme names its own key type, and `verify_signed_by` requires the
        // leaf key to have that shape before any arithmetic runs: a 32-byte
        // Ed25519 key, a 65- or 97-byte uncompressed EC point on the curve that
        // scheme names, or a DER `RSAPublicKey`. No other key can be made to look
        // like one, so a server cannot present an RSA leaf and then sign the
        // transcript as if it were ECDSA. The algorithm OID is left to the chain
        // walk, which read it from the certificate this key came from.
        verify_signed_by(public_key, &[], &[], algorithm, context_and_hash, signature)
    }
}

#[cfg(test)]
mod extension_critical_tests {
    use super::*;

    /// One `Extension`: unknown OID 2.5.29.99, marked critical.
    const UNKNOWN_CRITICAL: &[u8] = &[
        0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x63, 0x01, 0x01, 0xff, 0x04, 0x02, 0x12, 0x34,
    ];
    /// The same unknown extension, not marked critical: must stay acceptable.
    const UNKNOWN_NON_CRITICAL: &[u8] = &[
        0x30, 0x09, 0x06, 0x03, 0x55, 0x1d, 0x63, 0x04, 0x02, 0x12, 0x34,
    ];
    /// subjectAltName marked critical: a decoded extension may be critical.
    const SAN_CRITICAL: &[u8] = &[
        0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x01, 0x01, 0xff, 0x04, 0x02, 0x12, 0x34,
    ];

    fn walk(der: &[u8]) -> Result<(), TlsError> {
        parse_extensions(der, &mut None, &mut None)
    }

    #[test]
    fn unknown_critical_extension_is_rejected() {
        assert_eq!(
            walk(UNKNOWN_CRITICAL),
            Err(TlsError::CertificateVerificationFailed)
        );
    }

    #[test]
    fn unknown_non_critical_extension_is_ignored() {
        assert_eq!(walk(UNKNOWN_NON_CRITICAL), Ok(()));
    }

    #[test]
    fn critical_subject_alt_name_is_accepted() {
        assert_eq!(walk(SAN_CRITICAL), Ok(()));
    }
}

/// Validity-window status reported separately from generic verification errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockStatus {
    /// The certificate validity window was checked against the supplied clock and passed.
    Valid,
    /// No clock was supplied, so the validity window could not be evaluated.
    NoClockAvailable,
    /// The certificate's `notAfter` instant is behind the supplied clock.
    Expired,
    /// The certificate's `notBefore` instant is ahead of the supplied clock.
    NotYetValid,
}

impl ClockStatus {
    pub const fn message(self) -> &'static str {
        match self {
            ClockStatus::Valid => "valid",
            ClockStatus::NoClockAvailable => "No clock available",
            ClockStatus::Expired => "expired",
            ClockStatus::NotYetValid => "not yet valid",
        }
    }
}

/// Revocation status from DER-encoded X.509 CRLs.
///
/// NOTE: OCSP (Online Certificate Status Protocol) is explicitly OUT OF SCOPE;
/// revocation checking uses DER-encoded CRLs only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrlStatus {
    /// A matching, valid CRL was checked and the certificate serial is not listed.
    Good,
    /// A matching, valid CRL lists the certificate serial as revoked.
    Revoked,
    /// No CRL was available for the certificate's issuer.
    NoCrlAvailable,
}

impl CrlStatus {
    pub const fn message(self) -> &'static str {
        match self {
            CrlStatus::Good => "not revoked",
            CrlStatus::Revoked => "revoked",
            CrlStatus::NoCrlAvailable => "No CRL available",
        }
    }
}

/// Combined clock and CRL status produced by [`DefaultCertVerifier::verify_chain_with_crls`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainCheckOutcome {
    pub clock_status: ClockStatus,
    pub crl_status: CrlStatus,
}

/// Zero-allocation DER-encoded X.509 Certificate Revocation List (RFC 5280 §5.1).
///
/// NOTE: OCSP is out of scope; only DER CRLs are parsed and checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedCrl<'a> {
    pub raw: &'a [u8],
    pub tbs_raw: &'a [u8],
    pub version: u32,
    pub sig_alg_oid: &'a [u8],
    pub issuer_raw: &'a [u8],
    pub this_update: &'a [u8],
    pub next_update: Option<&'a [u8]>,
    pub revoked_certs_raw: &'a [u8],
    pub signature_value: &'a [u8],
}

impl<'a> ParsedCrl<'a> {
    /// Parses a DER-encoded X.509 `CertificateList`.
    pub fn parse(raw: &'a [u8]) -> Result<Self, TlsError> {
        let (list_content, outer_rem) = read_sequence(raw)?;
        if !outer_rem.is_empty() {
            return Err(TlsError::CertificateParsingError);
        }

        // 1. tbsCertList SEQUENCE
        let (tbs_tag, tbs_value, rem1) = read_tlv(list_content)?;
        if tbs_tag != TAG_SEQUENCE {
            return Err(TlsError::CertificateParsingError);
        }
        let tbs_len = list_content.len() - rem1.len();
        let tbs_raw = &list_content[..tbs_len];

        // 2. signatureAlgorithm AlgorithmIdentifier
        let (alg_tag, alg_val, rem2) = read_tlv(rem1)?;
        if alg_tag != TAG_SEQUENCE {
            return Err(TlsError::CertificateParsingError);
        }
        let (oid_tag, sig_alg_oid, _) = read_tlv(alg_val)?;
        if oid_tag != TAG_OID || sig_alg_oid.is_empty() {
            return Err(TlsError::CertificateParsingError);
        }

        // 3. signatureValue BIT STRING
        let (sig_tag, sig_val_raw, rem3) = read_tlv(rem2)?;
        if sig_tag != TAG_BIT_STRING || sig_val_raw.is_empty() || !rem3.is_empty() {
            return Err(TlsError::CertificateParsingError);
        }
        if sig_val_raw[0] != 0 {
            return Err(TlsError::CertificateParsingError);
        }
        let signature_value = &sig_val_raw[1..];

        // Inside TBSCertList:
        let mut cur = tbs_value;

        // Optional version INTEGER (v2 = 1; absent = v1).
        let mut version = 1u32;
        if let Ok((tag, ver_val, rem)) = read_tlv(cur) {
            if tag == TAG_INTEGER {
                if ver_val.len() != 1 || ver_val[0] > 1 {
                    return Err(TlsError::CertificateParsingError);
                }
                version = (ver_val[0] as u32) + 1;
                cur = rem;
            }
        }

        // signature AlgorithmIdentifier
        let (tag, _, rem) = read_tlv(cur)?;
        if tag != TAG_SEQUENCE {
            return Err(TlsError::CertificateParsingError);
        }
        cur = rem;

        // issuer Name
        let (tag, issuer_raw, rem) = read_tlv(cur)?;
        if tag != TAG_SEQUENCE {
            return Err(TlsError::CertificateParsingError);
        }
        cur = rem;

        // thisUpdate Time
        let (tag, this_update, rem) = read_tlv(cur)?;
        if (tag != TAG_UTC_TIME && tag != TAG_GENERALIZED_TIME)
            || asn1_time_to_unix(this_update).is_none()
        {
            return Err(TlsError::CertificateParsingError);
        }
        cur = rem;

        // Optional nextUpdate Time
        let mut next_update = None;
        if let Ok((tag, val, rem)) = read_tlv(cur) {
            if tag == TAG_UTC_TIME || tag == TAG_GENERALIZED_TIME {
                if asn1_time_to_unix(val).is_none() {
                    return Err(TlsError::CertificateParsingError);
                }
                next_update = Some(val);
                cur = rem;
            }
        }

        // Optional revokedCertificates SEQUENCE OF SEQUENCE
        let mut revoked_certs_raw: &'a [u8] = &[];
        if let Ok((tag, val, rem)) = read_tlv(cur) {
            if tag == TAG_SEQUENCE {
                let mut entries = val;
                while !entries.is_empty() {
                    let (etag, eval, erem) = read_tlv(entries)?;
                    if etag != TAG_SEQUENCE {
                        return Err(TlsError::CertificateParsingError);
                    }
                    entries = erem;

                    let (stag, sval, srem) = read_tlv(eval)?;
                    if stag != TAG_INTEGER || sval.is_empty() {
                        return Err(TlsError::CertificateParsingError);
                    }
                    let (dtag, dval, drem) = read_tlv(srem)?;
                    if (dtag != TAG_UTC_TIME && dtag != TAG_GENERALIZED_TIME)
                        || asn1_time_to_unix(dval).is_none()
                    {
                        return Err(TlsError::CertificateParsingError);
                    }
                    if !drem.is_empty() {
                        let (xtag, _, xrem) = read_tlv(drem)?;
                        if xtag != TAG_SEQUENCE || !xrem.is_empty() {
                            return Err(TlsError::CertificateParsingError);
                        }
                    }
                }
                revoked_certs_raw = val;
                cur = rem;
            }
        }

        // Optional [0] EXPLICIT crlExtensions
        if !cur.is_empty() {
            let (tag, val, rem) = read_tlv(cur)?;
            if tag != 0xa0 || !rem.is_empty() {
                return Err(TlsError::CertificateParsingError);
            }
            let (_, ext_rem) = read_sequence(val)?;
            if !ext_rem.is_empty() {
                return Err(TlsError::CertificateParsingError);
            }
        }

        Ok(Self {
            raw,
            tbs_raw,
            version,
            sig_alg_oid,
            issuer_raw,
            this_update,
            next_update,
            revoked_certs_raw,
            signature_value,
        })
    }

    /// Verifies this CRL's signature against its `issuer` certificate.
    pub fn verify_signature(&self, issuer: &ParsedCertificate<'_>) -> Result<(), TlsError> {
        let scheme = scheme_for_sig_oid(self.sig_alg_oid)
            .filter(|s| is_supported_sig_scheme(*s))
            .ok_or(TlsError::UnsupportedSignatureScheme)?;
        verify_signed_by(
            issuer.spki_public_key,
            issuer.spki_algorithm_oid,
            issuer.spki_params,
            scheme,
            self.tbs_raw,
            self.signature_value,
        )
    }

    /// Returns `true` if `serial_number` appears in `revokedCertificates`.
    pub fn contains_serial(&self, serial_number: &[u8]) -> bool {
        let target = unsigned_integer(serial_number);
        let mut entries = self.revoked_certs_raw;
        while !entries.is_empty() {
            let Ok((etag, eval, erem)) = read_tlv(entries) else {
                return false;
            };
            entries = erem;
            if etag != TAG_SEQUENCE {
                return false;
            }
            let Ok((stag, sval, _)) = read_tlv(eval) else {
                return false;
            };
            if stag == TAG_INTEGER && unsigned_integer(sval) == target {
                return true;
            }
        }
        false
    }

    /// Checks `thisUpdate` and optional `nextUpdate` against `now_unix`.
    pub fn check_freshness(&self, now_unix: i64) -> Result<(), TlsError> {
        let this_update =
            asn1_time_to_unix(self.this_update).ok_or(TlsError::CertificateVerificationFailed)?;
        if now_unix < this_update {
            return Err(TlsError::CertificateNotYetValid);
        }
        if let Some(nu) = self.next_update {
            let next_update =
                asn1_time_to_unix(nu).ok_or(TlsError::CertificateVerificationFailed)?;
            if now_unix > next_update {
                return Err(TlsError::CertificateExpired);
            }
        }
        Ok(())
    }
}

/// Checks `cert` against `crls` using `issuer` to verify any matching CRL signature.
///
/// Returns `Ok(CrlStatus::NoCrlAvailable)` when no CRL for `cert.issuer_raw` is loaded,
/// rather than silently passing or silently failing.
pub fn check_certificate_crl_status(
    cert: &ParsedCertificate<'_>,
    issuer: &ParsedCertificate<'_>,
    crls: &[&[u8]],
    now_unix: Option<i64>,
) -> Result<CrlStatus, TlsError> {
    for crl_der in crls {
        let crl = ParsedCrl::parse(crl_der)?;
        if crl.issuer_raw != cert.issuer_raw {
            continue;
        }
        crl.verify_signature(issuer)?;
        if let Some(now) = now_unix {
            crl.check_freshness(now)?;
        }
        if crl.contains_serial(cert.serial_number) {
            return Ok(CrlStatus::Revoked);
        }
        return Ok(CrlStatus::Good);
    }
    Ok(CrlStatus::NoCrlAvailable)
}

impl<'a> DefaultCertVerifier<'a> {
    /// The pinned anchor that issued `cert`, when the store holds one.
    ///
    /// WHY this exists: the revocation status of a certificate is only
    /// meaningful against the issuer that signed the list, and the issuer is
    /// the anchor this verifier matched. Reporting a status without naming
    /// that issuer would report a number nobody can check.
    fn pinned_issuer_of(&self, cert: &ParsedCertificate<'_>) -> Option<ParsedCertificate<'a>> {
        for root_der in self.trusted_roots {
            let Ok(root_cert) = ParsedCertificate::parse(root_der) else {
                continue;
            };
            if !root_cert.is_self_signed() || !spki_is_verifiable(&root_cert) {
                continue;
            }
            if root_cert.subject_raw == cert.issuer_raw {
                return Some(root_cert);
            }
        }
        None
    }

    /// Evaluates `cert`'s validity window and returns a named [`ClockStatus`].
    ///
    /// Keeps `"No clock available"` distinct from `"expired"`, `"not yet valid"`,
    /// and `"valid"`.
    pub fn check_validity_status(&self, cert: &ParsedCertificate<'_>) -> Result<ClockStatus, TlsError> {
        cert.check_validity()?;
        let _ =
            asn1_time_to_unix(cert.not_before).ok_or(TlsError::CertificateVerificationFailed)?;
        let _ =
            asn1_time_to_unix(cert.not_after).ok_or(TlsError::CertificateVerificationFailed)?;
        match self.now_unix {
            None => Ok(ClockStatus::NoClockAvailable),
            Some(now) => match cert.check_validity_at(now) {
                Ok(()) => Ok(ClockStatus::Valid),
                Err(TlsError::CertificateExpired) => Ok(ClockStatus::Expired),
                Err(TlsError::CertificateNotYetValid) => Ok(ClockStatus::NotYetValid),
                Err(err) => Err(err),
            },
        }
    }

    /// Validates an ordered DER certificate chain (`[leaf, intermediate..., (optional root)]`)
    /// against `trusted_roots`, `expected_hostname`, `now_unix`, and `crls`.
    ///
    /// Enforces `pathLenConstraint` for every issuer including the trust anchor,
    /// checks DER CRLs, and reports [`ClockStatus::NoClockAvailable`] /
    /// [`CrlStatus::NoCrlAvailable`] explicitly when absent.
    pub fn verify_chain_with_crls(
        &self,
        chain_der: &[&[u8]],
        crls: &[&[u8]],
    ) -> Result<ChainCheckOutcome, TlsError> {
        if chain_der.is_empty() {
            return Err(TlsError::CertificateVerificationFailed);
        }

        let leaf = ParsedCertificate::parse(chain_der[0])?;
        if !spki_is_verifiable(&leaf) || !declares_advertised_scheme(&leaf) {
            return Err(TlsError::UnsupportedSignatureScheme);
        }
        let expected_host = self
            .expected_hostname
            .filter(|h| !h.is_empty())
            .ok_or(TlsError::CertificateVerificationFailed)?;
        if !leaf.matches_hostname(expected_host) {
            return Err(TlsError::CertificateVerificationFailed);
        }

        let mut clock_status = match self.check_validity_status(&leaf)? {
            ClockStatus::Expired => return Err(TlsError::CertificateExpired),
            ClockStatus::NotYetValid => return Err(TlsError::CertificateNotYetValid),
            other => other,
        };

        let mut saw_good_crl = false;
        let mut saw_missing_crl = false;
        // The intermediate certificates between the leaf and the certificate
        // being judged; the end-entity leaf is never counted.
        let mut intermediates_below: usize = 0;
        // The same count for the head of the path, which is what the anchor's
        // own depth bound has to cover.
        let mut below_head: usize = 0;
        let mut prev = leaf;

        for cert_der in &chain_der[1..] {
            let issuer = ParsedCertificate::parse(cert_der)?;
            if !spki_is_verifiable(&issuer) || !declares_advertised_scheme(&issuer) {
                return Err(TlsError::UnsupportedSignatureScheme);
            }
            match self.check_validity_status(&issuer)? {
                ClockStatus::Expired => return Err(TlsError::CertificateExpired),
                ClockStatus::NotYetValid => return Err(TlsError::CertificateNotYetValid),
                ClockStatus::NoClockAvailable => clock_status = ClockStatus::NoClockAvailable,
                ClockStatus::Valid => {}
            }
            if prev.issuer_raw != issuer.subject_raw {
                return Err(TlsError::CertificateVerificationFailed);
            }
            verify_link(&prev, &issuer)?;
            enforce_ca_constraints(&issuer, intermediates_below)?;
            match check_certificate_crl_status(&prev, &issuer, crls, self.now_unix)? {
                CrlStatus::Revoked => return Err(TlsError::CertificateVerificationFailed),
                CrlStatus::Good => saw_good_crl = true,
                CrlStatus::NoCrlAvailable => saw_missing_crl = true,
            }
            below_head = intermediates_below;
            if !issuer.is_self_signed() {
                intermediates_below += 1;
            }
            prev = issuer;
        }

        if prev.is_self_signed() {
            // The head is the anchor: the certificates below it are the ones
            // the walk found between the leaf and the anchor.
            self.verify_trust_anchor_with_intermediates(&prev, below_head)?;
        } else {
            let mut matched = false;
            for root_der in self.trusted_roots {
                let Ok(root_cert) = ParsedCertificate::parse(root_der) else {
                    continue;
                };
                if !root_cert.is_self_signed() || !spki_is_verifiable(&root_cert) {
                    continue;
                }
                if root_cert.subject_raw == prev.subject_raw
                    && root_cert.spki_public_key == prev.spki_public_key
                {
                    // A re-issued copy of the anchor: the pinned copy's depth
                    // bound governs the path below it.
                    enforce_anchor_constraints(&root_cert, below_head)?;
                    matched = true;
                    break;
                }
                if root_cert.subject_raw == prev.issuer_raw {
                    verify_link(&prev, &root_cert)?;
                    // The anchor sits below the head, so a head that is itself
                    // an intermediate counts once more; the end-entity leaf
                    // never does.
                    let head_is_intermediate =
                        usize::from(prev.basic_constraints.is_some_and(|bc| bc.ca));
                    enforce_ca_constraints(&root_cert, below_head + head_is_intermediate)?;
                    match check_certificate_crl_status(&prev, &root_cert, crls, self.now_unix)? {
                        CrlStatus::Revoked => return Err(TlsError::CertificateVerificationFailed),
                        CrlStatus::Good => saw_good_crl = true,
                        CrlStatus::NoCrlAvailable => saw_missing_crl = true,
                    }
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Err(TlsError::CertificateVerificationFailed);
            }
        }

        let crl_status = if saw_missing_crl || !saw_good_crl {
            CrlStatus::NoCrlAvailable
        } else {
            CrlStatus::Good
        };

        Ok(ChainCheckOutcome {
            clock_status,
            crl_status,
        })
    }
}

#[cfg(test)]
mod trust_crl_clock_tests {
    use super::*;
    use crate::crypto::x25519::Fe;
    use crate::tls::ed25519::{Point, Sha512};
    extern crate alloc;
    use alloc::vec::Vec;

    fn fe_invert(z: &Fe) -> Fe {
        // Compute z^(p - 2) = z^(2^255 - 21) via standard square-and-multiply.
        let mut t0 = z.sq(); // 2
        let mut t1 = t0.sq().sq(); // 8
        t1 = t1.mul(z); // 9
        t0 = t0.mul(&t1); // 11
        let mut t2 = t0.sq(); // 22
        t1 = t1.mul(&t2); // 31 = 2^5 - 1
        t2 = t1;
        for _ in 0..5 { t2 = t2.sq(); }
        t1 = t2.mul(&t1); // 2^10 - 1
        t2 = t1;
        for _ in 0..10 { t2 = t2.sq(); }
        t2 = t2.mul(&t1); // 2^20 - 1
        let mut t3 = t2;
        for _ in 0..20 { t3 = t3.sq(); }
        t2 = t3.mul(&t2); // 2^40 - 1
        t3 = t2;
        for _ in 0..10 { t3 = t3.sq(); }
        t1 = t3.mul(&t1); // 2^50 - 1
        t2 = t1;
        for _ in 0..50 { t2 = t2.sq(); }
        t2 = t2.mul(&t1); // 2^100 - 1
        t3 = t2;
        for _ in 0..100 { t3 = t3.sq(); }
        t2 = t3.mul(&t2); // 2^200 - 1
        for _ in 0..50 { t2 = t2.sq(); }
        t1 = t2.mul(&t1); // 2^250 - 1
        for _ in 0..5 { t1 = t1.sq(); }
        t1.mul(&t0) // 2^255 - 21
    }

    fn encode_point(p: &Point) -> [u8; 32] {
        let z_inv = fe_invert(&p.z);
        let x = p.x.mul(&z_inv).to_bytes();
        let mut y = p.y.mul(&z_inv).to_bytes();
        y[31] |= (x[0] & 1) << 7;
        y
    }

    const ED25519_L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];

    fn reduce_mod_l(in64: &[u8; 64]) -> [u8; 32] {
        // Long division of little-endian 512-bit integer by L.
        let mut rem = [0u8; 33];
        for bit in (0..512).rev() {
            // rem <<= 1
            let mut carry = (in64[bit / 8] >> (bit % 8)) & 1;
            for b in rem.iter_mut() {
                let next = (*b >> 7) & 1;
                *b = (*b << 1) | carry;
                carry = next;
            }
            // if rem >= L { rem -= L }
            let mut ge = rem[32] != 0;
            if !ge {
                ge = true;
                for i in (0..32).rev() {
                    if rem[i] != ED25519_L[i] {
                        ge = rem[i] > ED25519_L[i];
                        break;
                    }
                }
            }
            if ge {
                let mut borrow = 0u16;
                for i in 0..32 {
                    let sub = (ED25519_L[i] as u16) + borrow;
                    if (rem[i] as u16) >= sub {
                        rem[i] = ((rem[i] as u16) - sub) as u8;
                        borrow = 0;
                    } else {
                        rem[i] = ((rem[i] as u16) + 256 - sub) as u8;
                        borrow = 1;
                    }
                }
                rem[32] = rem[32].wrapping_sub(borrow as u8);
            }
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&rem[..32]);
        out
    }

    fn ed25519_keypair(seed: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 32]) {
        let h = Sha512::digest(seed);
        let mut a = [0u8; 32];
        a.copy_from_slice(&h[..32]);
        a[0] &= 248;
        a[31] &= 63;
        a[31] |= 64;
        let mut prefix = [0u8; 32];
        prefix.copy_from_slice(&h[32..64]);
        let pk = encode_point(&Point::base().scalar_mul(&a));
        (a, prefix, pk)
    }

    fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
        let (a, prefix, pk) = ed25519_keypair(seed);
        let mut h_r = Sha512::new();
        h_r.update(&prefix);
        h_r.update(msg);
        let r = reduce_mod_l(&h_r.finalize());
        let r_enc = encode_point(&Point::base().scalar_mul(&r));

        let mut h_k = Sha512::new();
        h_k.update(&r_enc);
        h_k.update(&pk);
        h_k.update(msg);
        let k = reduce_mod_l(&h_k.finalize());

        // s = (r + k * a) mod L
        let mut ka = [0u8; 64];
        for i in 0..32 {
            let mut carry = 0u16;
            for j in 0..32 {
                let prod = (k[i] as u16) * (a[j] as u16) + (ka[i + j] as u16) + carry;
                ka[i + j] = (prod & 0xff) as u8;
                carry = prod >> 8;
            }
            ka[i + 32] = ka[i + 32].wrapping_add(carry as u8);
        }
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = (ka[i] as u16) + (r[i] as u16) + carry;
            ka[i] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        for i in 32..64 {
            if carry == 0 {
                break;
            }
            let sum = (ka[i] as u16) + carry;
            ka[i] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        let s = reduce_mod_l(&ka);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r_enc);
        sig[32..].copy_from_slice(&s);
        sig
    }

    fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(tag);
        if val.len() < 0x80 {
            out.push(val.len() as u8);
        } else if val.len() <= 0xff {
            out.push(0x81);
            out.push(val.len() as u8);
        } else {
            out.push(0x82);
            out.push((val.len() >> 8) as u8);
            out.push((val.len() & 0xff) as u8);
        }
        out.extend_from_slice(val);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut inner = Vec::new();
        for p in parts {
            inner.extend_from_slice(p);
        }
        tlv(0x30, &inner)
    }

    fn cn_name(cn: &str) -> Vec<u8> {
        let attr = der_seq(&[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, cn.as_bytes())]);
        der_seq(&[tlv(0x31, &attr)])
    }

    fn ed25519_alg_id() -> Vec<u8> {
        der_seq(&[tlv(0x06, &[0x2b, 0x65, 0x70])])
    }

    fn basic_constraints_ext(ca: bool, path_len: Option<u32>) -> Vec<u8> {
        let mut bc = Vec::new();
        bc.extend_from_slice(&tlv(0x01, &[if ca { 0xff } else { 0x00 }]));
        if let Some(n) = path_len {
            let bytes = n.to_be_bytes();
            let start = bytes.iter().position(|&b| b != 0).unwrap_or(3);
            let mut int_val = Vec::new();
            if bytes[start] & 0x80 != 0 {
                int_val.push(0x00);
            }
            int_val.extend_from_slice(&bytes[start..]);
            bc.extend_from_slice(&tlv(0x02, &int_val));
        }
        let inner = tlv(0x30, &bc);
        der_seq(&[
            tlv(0x06, &BASIC_CONSTRAINTS_OID),
            tlv(0x01, &[0xff]),
            tlv(0x04, &inner),
        ])
    }

    fn san_dns_ext(dns: &str) -> Vec<u8> {
        let gn = der_seq(&[tlv(0x82, dns.as_bytes())]);
        der_seq(&[tlv(0x06, &[0x55, 0x1d, 0x11]), tlv(0x04, &gn)])
    }

    fn build_signed_cert(
        serial: u8,
        issuer_cn: &str,
        subject_cn: &str,
        subject_seed: &[u8; 32],
        issuer_seed: &[u8; 32],
        exts: Vec<Vec<u8>>,
    ) -> Vec<u8> {
        let (_, _, pk) = ed25519_keypair(subject_seed);
        let mut spki_bs = Vec::with_capacity(33);
        spki_bs.push(0x00);
        spki_bs.extend_from_slice(&pk);

        let validity = der_seq(&[
            tlv(0x17, b"260101000000Z"),
            tlv(0x17, b"351231235959Z"),
        ]);
        let spki = der_seq(&[ed25519_alg_id(), tlv(0x03, &spki_bs)]);
        let mut tbs_fields = Vec::new();
        tbs_fields.push(tlv(0xa0, &tlv(0x02, &[0x02]))); // v3
        tbs_fields.push(tlv(0x02, &[serial]));
        tbs_fields.push(ed25519_alg_id());
        tbs_fields.push(cn_name(issuer_cn));
        tbs_fields.push(validity);
        tbs_fields.push(cn_name(subject_cn));
        tbs_fields.push(spki);
        if !exts.is_empty() {
            tbs_fields.push(tlv(0xa3, &der_seq(&exts)));
        }
        let tbs = der_seq(&tbs_fields);
        let sig = ed25519_sign(issuer_seed, &tbs);
        let mut sig_bs = Vec::with_capacity(65);
        sig_bs.push(0x00);
        sig_bs.extend_from_slice(&sig);
        der_seq(&[tbs, ed25519_alg_id(), tlv(0x03, &sig_bs)])
    }

    fn build_signed_crl(
        issuer_cn: &str,
        issuer_seed: &[u8; 32],
        revoked_serials: &[u8],
    ) -> Vec<u8> {
        let mut tbs_fields = Vec::new();
        tbs_fields.push(tlv(0x02, &[0x01])); // v2
        tbs_fields.push(ed25519_alg_id());
        tbs_fields.push(cn_name(issuer_cn));
        tbs_fields.push(tlv(0x17, b"260101000000Z")); // thisUpdate
        tbs_fields.push(tlv(0x17, b"351231235959Z")); // nextUpdate
        if !revoked_serials.is_empty() {
            let mut entries = Vec::new();
            for &s in revoked_serials {
                entries.push(der_seq(&[
                    tlv(0x02, &[s]),
                    tlv(0x17, b"260601000000Z"),
                ]));
            }
            tbs_fields.push(der_seq(&entries));
        }
        let tbs = der_seq(&tbs_fields);
        let sig = ed25519_sign(issuer_seed, &tbs);
        let mut sig_bs = Vec::with_capacity(65);
        sig_bs.push(0x00);
        sig_bs.extend_from_slice(&sig);
        der_seq(&[tbs, ed25519_alg_id(), tlv(0x03, &sig_bs)])
    }

    const ROOT_SEED: [u8; 32] = [0x11; 32];
    const INTER_SEED: [u8; 32] = [0x22; 32];
    const LEAF_SEED: [u8; 32] = [0x33; 32];
    const VALID_NOW: i64 = 1_800_000_000; // 2027-01-15

    #[test]
    fn ca_with_path_len_zero_refused_when_certifying_intermediate() {
        let root_p0 = build_signed_cert(
            1,
            "Root CA",
            "Root CA",
            &ROOT_SEED,
            &ROOT_SEED,
            alloc::vec![basic_constraints_ext(true, Some(0))],
        );
        let inter = build_signed_cert(
            2,
            "Root CA",
            "Inter CA",
            &INTER_SEED,
            &ROOT_SEED,
            alloc::vec![basic_constraints_ext(true, None)],
        );
        let leaf = build_signed_cert(
            3,
            "Inter CA",
            "docs.interos.dev",
            &LEAF_SEED,
            &INTER_SEED,
            alloc::vec![
                basic_constraints_ext(false, None),
                san_dns_ext("docs.interos.dev"),
            ],
        );

        let roots: [&[u8]; 1] = [&root_p0];
        let verifier = DefaultCertVerifier::for_host("docs.interos.dev")
            .with_roots(&roots)
            .with_clock(VALID_NOW);

        // Chain walk refuses root with pathLenConstraint=0 certifying an intermediate.
        assert_eq!(
            verifier.verify_chain_with_crls(&[&leaf, &inter], &[]),
            Err(TlsError::CertificateVerificationFailed)
        );
        // Direct verify_reaches_trust_store on the intermediate also refuses it.
        let parsed_inter = ParsedCertificate::parse(&inter).unwrap();
        assert_eq!(
            verifier.verify_reaches_trust_store(&parsed_inter),
            Err(TlsError::CertificateVerificationFailed)
        );
    }

    #[test]
    fn ca_with_sufficient_path_len_accepted() {
        let root_p1 = build_signed_cert(
            1,
            "Root CA",
            "Root CA",
            &ROOT_SEED,
            &ROOT_SEED,
            alloc::vec![basic_constraints_ext(true, Some(1))],
        );
        let inter = build_signed_cert(
            2,
            "Root CA",
            "Inter CA",
            &INTER_SEED,
            &ROOT_SEED,
            alloc::vec![basic_constraints_ext(true, Some(0))],
        );
        let leaf = build_signed_cert(
            3,
            "Inter CA",
            "docs.interos.dev",
            &LEAF_SEED,
            &INTER_SEED,
            alloc::vec![
                basic_constraints_ext(false, None),
                san_dns_ext("docs.interos.dev"),
            ],
        );

        let roots: [&[u8]; 1] = [&root_p1];
        let verifier = DefaultCertVerifier::for_host("docs.interos.dev")
            .with_roots(&roots)
            .with_clock(VALID_NOW);

        assert_eq!(
            verifier.verify_chain_with_crls(&[&leaf, &inter], &[]),
            Ok(ChainCheckOutcome {
                clock_status: ClockStatus::Valid,
                crl_status: CrlStatus::NoCrlAvailable,
            })
        );

        // pathLenConstraint=0 still accepts a leaf directly under the root.
        let root_p0 = build_signed_cert(
            1,
            "Root CA",
            "Root CA",
            &ROOT_SEED,
            &ROOT_SEED,
            alloc::vec![basic_constraints_ext(true, Some(0))],
        );
        let direct_leaf = build_signed_cert(
            4,
            "Root CA",
            "docs.interos.dev",
            &LEAF_SEED,
            &ROOT_SEED,
            alloc::vec![
                basic_constraints_ext(false, None),
                san_dns_ext("docs.interos.dev"),
            ],
        );
        let roots_p0: [&[u8]; 1] = [&root_p0];
        let verifier_p0 = DefaultCertVerifier::for_host("docs.interos.dev")
            .with_roots(&roots_p0)
            .with_clock(VALID_NOW);
        assert_eq!(
            verifier_p0.verify_chain_with_crls(&[&direct_leaf], &[]),
            Ok(ChainCheckOutcome {
                clock_status: ClockStatus::Valid,
                crl_status: CrlStatus::NoCrlAvailable,
            })
        );
    }

    #[test]
    fn certificate_listed_in_crl_refused() {
        let root = build_signed_cert(
            1,
            "Root CA",
            "Root CA",
            &ROOT_SEED,
            &ROOT_SEED,
            alloc::vec![basic_constraints_ext(true, None)],
        );
        let leaf = build_signed_cert(
            42,
            "Root CA",
            "docs.interos.dev",
            &LEAF_SEED,
            &ROOT_SEED,
            alloc::vec![
                basic_constraints_ext(false, None),
                san_dns_ext("docs.interos.dev"),
            ],
        );
        let crl = build_signed_crl("Root CA", &ROOT_SEED, &[42]);

        let parsed_root = ParsedCertificate::parse(&root).unwrap();
        let parsed_leaf = ParsedCertificate::parse(&leaf).unwrap();
        assert_eq!(
            check_certificate_crl_status(&parsed_leaf, &parsed_root, &[&crl], Some(VALID_NOW)),
            Ok(CrlStatus::Revoked)
        );

        let roots: [&[u8]; 1] = [&root];
        let verifier = DefaultCertVerifier::for_host("docs.interos.dev")
            .with_roots(&roots)
            .with_clock(VALID_NOW);
        assert_eq!(
            verifier.verify_chain_with_crls(&[&leaf], &[&crl]),
            Err(TlsError::CertificateVerificationFailed)
        );
    }

    #[test]
    fn certificate_absent_from_loaded_crl_accepted() {
        let root = build_signed_cert(
            1,
            "Root CA",
            "Root CA",
            &ROOT_SEED,
            &ROOT_SEED,
            alloc::vec![basic_constraints_ext(true, None)],
        );
        let leaf = build_signed_cert(
            42,
            "Root CA",
            "docs.interos.dev",
            &LEAF_SEED,
            &ROOT_SEED,
            alloc::vec![
                basic_constraints_ext(false, None),
                san_dns_ext("docs.interos.dev"),
            ],
        );
        let crl = build_signed_crl("Root CA", &ROOT_SEED, &[99]);

        let roots: [&[u8]; 1] = [&root];
        let verifier = DefaultCertVerifier::for_host("docs.interos.dev")
            .with_roots(&roots)
            .with_clock(VALID_NOW);
        assert_eq!(
            verifier.verify_chain_with_crls(&[&leaf], &[&crl]),
            Ok(ChainCheckOutcome {
                clock_status: ClockStatus::Valid,
                crl_status: CrlStatus::Good,
            })
        );
    }

    #[test]
    fn no_crl_available_reported_as_itself() {
        let root = build_signed_cert(
            1,
            "Root CA",
            "Root CA",
            &ROOT_SEED,
            &ROOT_SEED,
            alloc::vec![basic_constraints_ext(true, None)],
        );
        let leaf = build_signed_cert(
            42,
            "Root CA",
            "docs.interos.dev",
            &LEAF_SEED,
            &ROOT_SEED,
            alloc::vec![
                basic_constraints_ext(false, None),
                san_dns_ext("docs.interos.dev"),
            ],
        );

        let parsed_root = ParsedCertificate::parse(&root).unwrap();
        let parsed_leaf = ParsedCertificate::parse(&leaf).unwrap();
        let status =
            check_certificate_crl_status(&parsed_leaf, &parsed_root, &[], Some(VALID_NOW)).unwrap();
        assert_eq!(status, CrlStatus::NoCrlAvailable);
        assert_eq!(status.message(), "No CRL available");
        assert_ne!(status, CrlStatus::Good);
        assert_ne!(status, CrlStatus::Revoked);

        let roots: [&[u8]; 1] = [&root];
        let verifier = DefaultCertVerifier::for_host("docs.interos.dev")
            .with_roots(&roots)
            .with_clock(VALID_NOW);
        let outcome = verifier.verify_chain_with_crls(&[&leaf], &[]).unwrap();
        assert_eq!(outcome.crl_status, CrlStatus::NoCrlAvailable);
        assert_eq!(outcome.crl_status.message(), "No CRL available");
    }

    #[test]
    fn no_clock_reported_as_itself_not_as_valid() {
        let root = build_signed_cert(
            1,
            "Root CA",
            "Root CA",
            &ROOT_SEED,
            &ROOT_SEED,
            alloc::vec![basic_constraints_ext(true, None)],
        );
        let leaf = build_signed_cert(
            42,
            "Root CA",
            "docs.interos.dev",
            &LEAF_SEED,
            &ROOT_SEED,
            alloc::vec![
                basic_constraints_ext(false, None),
                san_dns_ext("docs.interos.dev"),
            ],
        );
        let parsed_leaf = ParsedCertificate::parse(&leaf).unwrap();

        let no_clock = DefaultCertVerifier::for_host("docs.interos.dev");
        let status = no_clock.check_validity_status(&parsed_leaf).unwrap();
        assert_eq!(status, ClockStatus::NoClockAvailable);
        assert_eq!(status.message(), "No clock available");
        assert_ne!(status, ClockStatus::Valid);

        let expired = DefaultCertVerifier::for_host("docs.interos.dev").with_clock(2_200_000_000);
        let exp_status = expired.check_validity_status(&parsed_leaf).unwrap();
        assert_eq!(exp_status, ClockStatus::Expired);
        assert_eq!(exp_status.message(), "expired");

        let early = DefaultCertVerifier::for_host("docs.interos.dev").with_clock(1_700_000_000);
        let early_status = early.check_validity_status(&parsed_leaf).unwrap();
        assert_eq!(early_status, ClockStatus::NotYetValid);
        assert_eq!(early_status.message(), "not yet valid");

        let roots: [&[u8]; 1] = [&root];
        let outcome = DefaultCertVerifier::for_host("docs.interos.dev")
            .with_roots(&roots)
            .verify_chain_with_crls(&[&leaf], &[])
            .unwrap();
        assert_eq!(outcome.clock_status, ClockStatus::NoClockAvailable);
        assert_eq!(outcome.clock_status.message(), "No clock available");
    }

    /// Builds a TLS 1.3 Certificate handshake message from raw DER entries.
    fn certificate_message(entries: &[&[u8]], out: &mut [u8]) -> usize {
        let mut list_len = 0usize;
        for entry in entries {
            list_len += 3 + entry.len() + 2;
        }
        let body_len = 1 + 3 + list_len;
        let mut pos = 0;
        out[pos] = crate::tls::handshake::HANDSHAKE_CERTIFICATE;
        pos += 1;
        out[1] = (body_len >> 16) as u8;
        out[2] = (body_len >> 8) as u8;
        out[3] = (body_len & 0xff) as u8;
        pos += 3;
        out[pos] = 0;
        pos += 1;
        out[pos] = (list_len >> 16) as u8;
        out[pos + 1] = (list_len >> 8) as u8;
        out[pos + 2] = (list_len & 0xff) as u8;
        pos += 3;
        for entry in entries {
            let n = entry.len();
            out[pos] = (n >> 16) as u8;
            out[pos + 1] = (n >> 8) as u8;
            out[pos + 2] = (n & 0xff) as u8;
            pos += 3;
            out[pos..pos + n].copy_from_slice(entry);
            pos += n;
            out[pos] = 0;
            out[pos + 1] = 0;
            pos += 2;
        }
        pos
    }

    fn walk_handshake() -> crate::tls::handshake::HandshakeClient {
        let mut hs = crate::tls::handshake::HandshakeClient::new([0x11u8; 32]);
        hs.state = crate::tls::handshake::HandshakeState::EncryptedExtensionsReceived;
        hs
    }

    /// The pinned anchor's own depth bound governs the path below it.
    ///
    /// WHY this matters: the copy of the anchor the server sends can state no
    /// depth bound at all, and the walk judges that copy. Without the pinned
    /// copy's bound being enforced here, an anchor that allows no
    /// intermediate at all would accept a path that puts one underneath it.
    #[test]
    fn the_pinned_anchors_depth_bound_governs_the_path_below_it() {
        // The pinned anchor: CA:TRUE with pathLenConstraint 0.
        let root_pinned = build_signed_cert(
            1,
            "Root CA",
            "Root CA",
            &ROOT_SEED,
            &ROOT_SEED,
            alloc::vec![basic_constraints_ext(true, Some(0))],
        );
        // The same name and the same key, re-issued without the depth bound.
        let root_rewritten = build_signed_cert(
            1,
            "Root CA",
            "Root CA",
            &ROOT_SEED,
            &ROOT_SEED,
            alloc::vec![basic_constraints_ext(true, None)],
        );
        let inter = build_signed_cert(
            2,
            "Root CA",
            "Inter CA",
            &INTER_SEED,
            &ROOT_SEED,
            alloc::vec![basic_constraints_ext(true, None)],
        );
        let leaf = build_signed_cert(
            3,
            "Inter CA",
            "docs.interos.dev",
            &LEAF_SEED,
            &INTER_SEED,
            alloc::vec![
                basic_constraints_ext(false, None),
                san_dns_ext("docs.interos.dev"),
            ],
        );

        let roots: [&[u8]; 1] = [&root_pinned];
        let verifier = DefaultCertVerifier::for_host("docs.interos.dev")
            .with_roots(&roots)
            .with_clock(VALID_NOW);

        let mut msg = [0u8; 4096];
        // The rewritten anchor drops the bound on the wire; the pinned copy
        // still states it, so the path with one intermediate under the anchor
        // is refused.
        let len = certificate_message(&[&leaf, &inter, &root_rewritten], &mut msg);
        let mut hs = walk_handshake();
        assert_eq!(
            hs.process_certificate(&msg[..len], &verifier, "docs.interos.dev")
                .err(),
            Some(TlsError::CertificateVerificationFailed)
        );

        // The pinned anchor itself presented on the wire states the same
        // bound, so it is refused for the same reason.
        let len = certificate_message(&[&leaf, &inter, &root_pinned], &mut msg);
        let mut hs = walk_handshake();
        assert_eq!(
            hs.process_certificate(&msg[..len], &verifier, "docs.interos.dev")
                .err(),
            Some(TlsError::CertificateVerificationFailed)
        );

        // An anchor that allows one intermediate accepts the same path.
        let root_p1 = build_signed_cert(
            1,
            "Root CA",
            "Root CA",
            &ROOT_SEED,
            &ROOT_SEED,
            alloc::vec![basic_constraints_ext(true, Some(1))],
        );
        let roots_p1: [&[u8]; 1] = [&root_p1];
        let verifier_p1 = DefaultCertVerifier::for_host("docs.interos.dev")
            .with_roots(&roots_p1)
            .with_clock(VALID_NOW);
        let len = certificate_message(&[&leaf, &inter, &root_p1], &mut msg);
        let mut hs = walk_handshake();
        assert!(hs
            .process_certificate(&msg[..len], &verifier_p1, "docs.interos.dev")
            .is_ok());
    }

    /// The count the walk reports is the count it walked.
    ///
    /// WHY this matters: the anchor's depth bound covers every intermediate
    /// below it, not just the one nearest the leaf. A verifier that assumed
    /// "one intermediate" accepted a path two levels deeper than the anchor
    /// allows.
    #[test]
    fn the_anchor_depth_bound_counts_every_intermediate_below_it() {
        let root_p1 = build_signed_cert(
            1,
            "Root CA",
            "Root CA",
            &ROOT_SEED,
            &ROOT_SEED,
            alloc::vec![basic_constraints_ext(true, Some(1))],
        );
        let root_p2 = build_signed_cert(
            1,
            "Root CA",
            "Root CA",
            &ROOT_SEED,
            &ROOT_SEED,
            alloc::vec![basic_constraints_ext(true, Some(2))],
        );
        let mid = build_signed_cert(
            2,
            "Root CA",
            "Mid CA",
            &INTER_SEED,
            &ROOT_SEED,
            alloc::vec![basic_constraints_ext(true, None)],
        );
        let low = build_signed_cert(
            3,
            "Mid CA",
            "Low CA",
            &[0x44u8; 32],
            &INTER_SEED,
            alloc::vec![basic_constraints_ext(true, None)],
        );
        let leaf = build_signed_cert(
            4,
            "Low CA",
            "docs.interos.dev",
            &LEAF_SEED,
            &[0x44u8; 32],
            alloc::vec![
                basic_constraints_ext(false, None),
                san_dns_ext("docs.interos.dev"),
            ],
        );

        let mut msg = [0u8; 4096];
        // Two intermediates sit below the anchor, so an anchor bounded to one
        // has to refuse this path.
        let roots_p1: [&[u8]; 1] = [&root_p1];
        let verifier_p1 = DefaultCertVerifier::for_host("docs.interos.dev")
            .with_roots(&roots_p1)
            .with_clock(VALID_NOW);
        let len = certificate_message(&[&leaf, &low, &mid, &root_p1], &mut msg);
        let mut hs = walk_handshake();
        assert_eq!(
            hs.process_certificate(&msg[..len], &verifier_p1, "docs.interos.dev")
                .err(),
            Some(TlsError::CertificateVerificationFailed)
        );

        // The same path under an anchor bounded to two is accepted.
        let roots_p2: [&[u8]; 1] = [&root_p2];
        let verifier_p2 = DefaultCertVerifier::for_host("docs.interos.dev")
            .with_roots(&roots_p2)
            .with_clock(VALID_NOW);
        let len = certificate_message(&[&leaf, &low, &mid, &root_p2], &mut msg);
        let mut hs = walk_handshake();
        assert!(hs
            .process_certificate(&msg[..len], &verifier_p2, "docs.interos.dev")
            .is_ok());
    }

    /// A revoked certificate is refused on the live path, and the status the
    /// handshake used is reported.
    #[test]
    fn a_revoked_certificate_is_refused_by_the_live_walk() {
        let root = build_signed_cert(
            1,
            "Root CA",
            "Root CA",
            &ROOT_SEED,
            &ROOT_SEED,
            alloc::vec![basic_constraints_ext(true, None)],
        );
        let leaf = build_signed_cert(
            42,
            "Root CA",
            "docs.interos.dev",
            &LEAF_SEED,
            &ROOT_SEED,
            alloc::vec![
                basic_constraints_ext(false, None),
                san_dns_ext("docs.interos.dev"),
            ],
        );
        let revoked = build_signed_crl("Root CA", &ROOT_SEED, &[42]);
        let clean = build_signed_crl("Root CA", &ROOT_SEED, &[]);

        let roots: [&[u8]; 1] = [&root];
        let crls: [&[u8]; 1] = [&revoked];
        let verifier = DefaultCertVerifier::for_host("docs.interos.dev")
            .with_roots(&roots)
            .with_clock(VALID_NOW)
            .with_crls(&crls);

        let mut msg = [0u8; 4096];
        // The server sends the leaf and the anchor: the link is checked, and
        // the list that anchor signed names the leaf.
        let len = certificate_message(&[&leaf, &root], &mut msg);
        let mut hs = walk_handshake();
        assert_eq!(
            hs.process_certificate(&msg[..len], &verifier, "docs.interos.dev")
                .err(),
            Some(TlsError::CertificateVerificationFailed)
        );

        // A leaf on its own is refused for the same reason.
        let len = certificate_message(&[&leaf], &mut msg);
        let mut hs = walk_handshake();
        assert_eq!(
            hs.process_certificate(&msg[..len], &verifier, "docs.interos.dev")
                .err(),
            Some(TlsError::CertificateVerificationFailed)
        );

        // With a list that does not name the leaf, the path is accepted and
        // the status the walk used is reported as a check that happened.
        let clean_crls: [&[u8]; 1] = [&clean];
        let verifier_clean = DefaultCertVerifier::for_host("docs.interos.dev")
            .with_roots(&roots)
            .with_clock(VALID_NOW)
            .with_crls(&clean_crls);
        let len = certificate_message(&[&leaf, &root], &mut msg);
        let mut hs = walk_handshake();
        assert!(hs
            .process_certificate(&msg[..len], &verifier_clean, "docs.interos.dev")
            .is_ok());
        assert_eq!(hs.crl_status, CrlStatus::Good);

        // Without any list the path is accepted, and the absence is reported
        // as an absence rather than as "not revoked".
        let verifier_none = DefaultCertVerifier::for_host("docs.interos.dev")
            .with_roots(&roots)
            .with_clock(VALID_NOW);
        let len = certificate_message(&[&leaf, &root], &mut msg);
        let mut hs = walk_handshake();
        assert!(hs
            .process_certificate(&msg[..len], &verifier_none, "docs.interos.dev")
            .is_ok());
        assert_eq!(hs.crl_status, CrlStatus::NoCrlAvailable);
    }
}
