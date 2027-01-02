// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! TLS trust anchors installed on this device by its operator.
//!
//! # Trust model
//!
//! A certificate chain verifies only against an anchor that the owner of this
//! device put here. The OS ships none, and no application can add one: the
//! store is reachable from the serial console, which is the operator's channel,
//! and from nowhere else. This is the same decision the `.rapp` publisher store
//! makes (see `package::revocation`), and for the same reason -- a root compiled
//! into the image trusts every certificate signed by the matching private key on
//! every device that image ever boots, and that private key is exactly what an
//! attacker wants.
//!
//! WHY the store is durable, and what that reasoning went through: this decision
//! was rewritten twice, and both versions are worth knowing. The first said every
//! journal kind from 1 to 10 was already allocated and that claiming an eleventh
//! would move the on-disk slot layout. That stopped being true. The second said
//! persistence was a cost question that fell the safe way -- a reboot withdraws
//! the anchor, the browser returns to refusing every chain, and one console line
//! puts it back -- so the store lived in RAM. The repository owner has now
//! approved the reversal: an anchor the operator installs is part of what this
//! device is, and a trust decision that evaporates on every power cycle makes the
//! console the only place the device's trust can live and makes every reboot a
//! silent withdrawal. Persistence is the intended behavior, documented as such.
//!
//! HOW it persists: the whole anchor set rides the x86 metadata journal under
//! journal kind [`TLS_ANCHOR_JOURNAL_KIND`], as one keyed, integrity-checked
//! record (the journal's own record tag covers the header fields and the full
//! payload under the device-seed-derived key), mirroring the restore discipline
//! of the AArch64 OTA trust registry (`kernel-aarch64/src/ota.rs`): on restore
//! every entry re-passes the exact door a fresh install passes -- DER shape, key
//! prefilter, basicConstraints CA, keyUsage keyCertSign, pathLenConstraint
//! re-derived from the bytes, duplicate and full-slot invariants -- and ANY
//! malformed entry refuses the ENTIRE set. A registry that half-loaded is a
//! registry whose missing half is silently untrusted, and one whose present half
//! is attacker-shaped is worse than an empty one.
//!
//! WHAT a single-disk boot does, stated honestly: on a device whose journal
//! commits land on the boot device, the boot guard refuses the commit
//! (`storage::persistent`'s guard, the same refusal the vault takes after its
//! boot-guard fix). The store then takes the graceful path and stays RAM-only
//! for that boot: installs and revocations still take effect now, and the boot
//! log says so at the moment they happen, but a reboot withdraws them. The
//! failure mode is the documented one -- the browser returns to refusing every
//! chain, which is the state it boots in anyway.
//!
//! WHAT persistence does NOT claim: the record is authenticated by a software
//! keyed MAC under the device seed, not by hardware. An attacker who can write
//! the whole data disk can replace the committed anchor set -- the same limit
//! every other journal record in this tree states, and the reason the read side
//! stays capability-gated regardless. And the OS still ships no anchor: what
//! persists is only what the device's own operator installed.
//!
//! WHY installing an anchor grants nothing by itself: the anchor only takes part
//! in the checks the client already performs -- the signature over each chain
//! link under the scheme that link declares, the reference identity at the leaf
//! position, and the validity window against the device clock. An anchor whose
//! subject never appears as an issuer is inert.

use alloc::vec::Vec;
use crate::serial_println;
use spin::Mutex;

/// How many anchors one device holds. Four is enough for the operator's own CA
/// plus a rotation or two, and small enough that the table costs the kernel
/// nothing to keep.
pub const MAX_TRUSTED_ANCHORS: usize = 4;

/// The largest anchor accepted.
///
/// WHY 2048 rather than the 512 that fit a local CA: a public root has to fit.
/// ISRG Root X1 -- the anchor behind Let's Encrypt chains, and the one a browser
/// needs to reach any ordinary HTTPS site -- measures 1391 bytes, and a 4096-bit
/// RSA root carries roughly 700 bytes more than an Ed25519 one of the same
/// subject and extensions. The previous ceiling could not hold a real root at
/// all, so the store was only ever usable for keys made here.
///
/// WHY not larger: the store is four anchors of static space, the console has to
/// type the whole thing, and every root in the popular trust stores is under this
/// ceiling. A `MAX_ANCHOR_DER_BYTES` anchor costs the kernel 2 KiB of `.bss`.
pub const MAX_ANCHOR_DER_BYTES: usize = 2048;

/// The label the operator attaches to an anchor, so a listing can say which key
/// is which instead of printing four identical blobs.
pub const ANCHOR_LABEL_BYTES: usize = 32;

/// The DER encoding of the Ed25519 `AlgorithmIdentifier` (`OID 1.3.101.112`).
const ED25519_ALGORITHM_OID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
/// `rsaEncryption` (`1.2.840.113549.1.1.1`), the algorithm an RSA root names.
const RSA_ENCRYPTION_OID: &[u8] =
    &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// `ecPublicKey` (`1.2.840.10045.2.1`), which names a curve rather than a key.
const EC_PUBLIC_KEY_OID: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// `prime256v1` (`1.2.840.10045.3.1.7`), one of the two curves an EC certificate
/// can name that this client does arithmetic on.
const PRIME256V1_OID: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// `secp384r1` (`1.3.132.0.34`), the curve a public chain sits on when its
/// issuer signs with `ecdsa_secp384r1_sha384`.
const SECP384R1_OID: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

/// basicConstraints (RFC 5280 §4.2.1.9), OID 2.5.29.19.
const BASIC_CONSTRAINTS_OID: &[u8] = &[0x55, 0x1d, 0x13];
/// keyUsage (RFC 5280 §4.2.1.3), OID 2.5.29.15.
const KEY_USAGE_OID: &[u8] = &[0x55, 0x1d, 0x0f];
/// keyCertSign is bit 5 of the keyUsage BIT STRING, numbered from the MSB of the
/// first content octet (bit 0 = digitalSignature). Stored MSB-first in a `u16`,
/// bit n is `bits & (0x8000 >> n)`, so keyCertSign is `0x0400`. This is the same
/// numbering the Ring-3 reader uses (`interos-std`'s `KEY_USAGE_KEY_CERT_SIGN`).
const KEY_USAGE_KEY_CERT_SIGN: u16 = 0x8000 >> 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustError {
    /// Nothing was offered.
    EmptyAnchor,
    /// The anchor is larger than [`MAX_ANCHOR_DER_BYTES`].
    AnchorTooLarge,
    /// The bytes are not one DER `SEQUENCE` whose declared length covers them.
    NotDerSequence,
    /// The certificate names no key this client can verify with, so it could
    /// never vouch for a chain this device would accept.
    NoVerifiableKey,
    /// All [`MAX_TRUSTED_ANCHORS`] slots are taken.
    StoreFull,
    /// The same anchor is already installed.
    DuplicateAnchor,
    /// No anchor at that position.
    NoAnchorAtIndex,
    /// The caller's buffer cannot hold the anchor it asked for.
    BufferTooSmall,
    /// The bytes pass the outer shape and key prefilter but do not descend as a
    /// well-formed X.509 `Certificate` / `TBSCertificate`.
    MalformedCertificate,
    /// An extension is malformed, truncated, or duplicated, so its constraint
    /// cannot be read. Never degraded into "no constraint recorded".
    MalformedExtensions,
    /// The certificate carries no basicConstraints extension. An absent
    /// extension is a refusal, never a default: only an explicit CA may anchor.
    NoBasicConstraints,
    /// basicConstraints says CA:FALSE, so this end-entity certificate cannot
    /// vouch for a chain. Installing it would be a MITM path.
    NotCaCertificate,
    /// keyUsage is present but does not include keyCertSign, so this certificate
    /// is not permitted to sign other certificates.
    KeyUsageWithoutCertSign,
}

impl TrustError {
    pub const fn message(self) -> &'static str {
        match self {
            TrustError::EmptyAnchor => "no certificate bytes were offered",
            TrustError::AnchorTooLarge => "certificate is larger than the anchor limit",
            TrustError::NotDerSequence => "certificate is not one complete DER sequence",
            TrustError::NoVerifiableKey => "certificate names no key this client can verify",
            TrustError::StoreFull => "the trust store is full",
            TrustError::DuplicateAnchor => "that anchor is already installed",
            TrustError::NoAnchorAtIndex => "no trust anchor at that position",
            TrustError::BufferTooSmall => "the caller's buffer is smaller than the anchor",
            TrustError::MalformedCertificate => "certificate structure is not a parseable X.509 certificate",
            TrustError::MalformedExtensions => "certificate extensions are malformed, truncated, or duplicated",
            TrustError::NoBasicConstraints => "certificate has no basicConstraints extension, so it cannot be a CA anchor",
            TrustError::NotCaCertificate => "certificate says CA:FALSE, so it cannot anchor a chain",
            TrustError::KeyUsageWithoutCertSign => "certificate's keyUsage does not permit signing certificates",
        }
    }
}

/// One installed anchor.
#[derive(Clone, Copy)]
struct Anchor {
    der: [u8; MAX_ANCHOR_DER_BYTES],
    len: usize,
    label: [u8; ANCHOR_LABEL_BYTES],
    label_len: usize,
    /// `basicConstraints.pathLenConstraint` recorded at install time (`None` when
    /// unconstrained).
    path_len_constraint: Option<u32>,
}

impl Anchor {
    const fn empty() -> Self {
        Self {
            der: [0u8; MAX_ANCHOR_DER_BYTES],
            len: 0,
            label: [0u8; ANCHOR_LABEL_BYTES],
            label_len: 0,
            path_len_constraint: None,
        }
    }

    fn der(&self) -> &[u8] {
        &self.der[..self.len]
    }

    fn label(&self) -> &str {
        core::str::from_utf8(&self.label[..self.label_len]).unwrap_or("")
    }
}

/// Rejects bytes that could not be an anchor this client verifies through.
///
/// WHY a structural check at the door: the console takes hex typed or pasted by
/// a person, and a copy that lost its tail is a real and common mistake. A
/// truncated DER stored as an anchor would simply never verify anything, and the
/// operator would have no way to tell a wrong key from an unused one.
///
/// WHY the key test is a byte search rather than a parse: it is a cheap prefilter
/// answering "could this client ever verify a chain through this certificate?" --
/// whether one of the algorithm identifiers the client does arithmetic on appears
/// in the bytes. It runs before the CA walk so an unsupported key is named as such
/// rather than as a structural failure.
///
/// WHY a CA walk follows the prefilter: shape plus a key OID is not enough to
/// trust an anchor. The Ring-3 handshake enforces CA constraints on every issuer
/// presented on the wire, but trusts the pinned store copy by its pin, so an
/// anchor that never appears on the wire is never CA-checked by the client. A
/// CA:FALSE end-entity blob installed as an anchor could sign a leaf for any
/// hostname and be trusted -- a MITM path. [`enforce_anchor_is_ca`] therefore
/// descends the DER to the extensions and refuses anything that is not an explicit
/// CA with keyCertSign. The structural guarantees above (complete DER sequence, no
/// trailing garbage, BER refused, size bound) are unchanged; this ADDS enforcement.
pub fn check_anchor_shape(der: &[u8]) -> Result<(), TrustError> {
    check_anchor_shape_with_path_len(der).map(|_| ())
}

/// Validates an anchor's DER shape and CA constraints and returns its recorded
/// `pathLenConstraint` (`None` when `basicConstraints` omits `pathLenConstraint`).
fn check_anchor_shape_with_path_len(der: &[u8]) -> Result<Option<u32>, TrustError> {
    if der.is_empty() {
        return Err(TrustError::EmptyAnchor);
    }
    if der.len() > MAX_ANCHOR_DER_BYTES {
        return Err(TrustError::AnchorTooLarge);
    }
    if der[0] != 0x30 {
        return Err(TrustError::NotDerSequence);
    }
    // DER lengths are definite and the smallest possible encoding: short form
    // below 0x80, then one or two length bytes above it. Anything else -- an
    // indefinite form, or three length bytes for a 2 KiB blob -- is not the
    // certificate this store was offered.
    let (header, declared) = if der.len() < 2 {
        return Err(TrustError::NotDerSequence);
    } else if der[1] < 0x80 {
        (2usize, der[1] as usize)
    } else if der[1] == 0x81 {
        if der.len() < 3 {
            return Err(TrustError::NotDerSequence);
        }
        (3usize, der[2] as usize)
    } else if der[1] == 0x82 {
        if der.len() < 4 {
            return Err(TrustError::NotDerSequence);
        }
        (4usize, ((der[2] as usize) << 8) | der[3] as usize)
    } else {
        return Err(TrustError::NotDerSequence);
    };
    // A long-form length must be the shortest form that can carry the value, or
    // the bytes are BER rather than DER.
    if declared < 0x80 && der[1] >= 0x80 {
        return Err(TrustError::NotDerSequence);
    }
    if declared > u8::MAX as usize && der[1] == 0x81 {
        return Err(TrustError::NotDerSequence);
    }
    if header + declared != der.len() {
        return Err(TrustError::NotDerSequence);
    }
    if !names_verifiable_key(der) {
        return Err(TrustError::NoVerifiableKey);
    }
    enforce_anchor_is_ca(der)
}

/// Whether this certificate names a key the client can check a signature with:
/// Ed25519, RSA, or EC on a curve it has arithmetic for. An EC identifier carries
/// no meaning without its curve parameter, so a certificate that names
/// `ecPublicKey` but neither `prime256v1` nor `secp384r1` -- a P-521 root -- is
/// refused here rather than installed and then silently unable to vouch for
/// anything.
///
/// WHY the curve list lives twice: the store sees only the bytes someone typed,
/// while the verifier sees a parsed certificate. These two still have to agree,
/// because a door naming fewer curves than the arithmetic covers refuses an anchor
/// the device could use.
fn names_verifiable_key(der: &[u8]) -> bool {
    contains_subsequence(der, ED25519_ALGORITHM_OID)
        || contains_subsequence(der, RSA_ENCRYPTION_OID)
        || (contains_subsequence(der, EC_PUBLIC_KEY_OID)
            && (contains_subsequence(der, PRIME256V1_OID)
                || contains_subsequence(der, SECP384R1_OID)))
}

fn contains_subsequence(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Reads one DER TLV: `(tag, value, remainder)`.
///
/// WHY this mirrors the Ring-3 reader (`interos-std`'s `read_tlv`) rather than
/// calling it: the kernel is `no_std` and must not depend on the SDK. The two
/// readers agree on definite lengths of up to four octets, so a certificate the
/// client parses on the wire is framed the same way at the door. The outer
/// shortest-form rule is enforced by [`check_anchor_shape`]; inner reads accept
/// the same definite forms the client does.
fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), TrustError> {
    if input.len() < 2 {
        return Err(TrustError::MalformedCertificate);
    }
    let tag = input[0];
    let len_byte = input[1];
    let (length, header) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let octets = (len_byte & 0x7f) as usize;
        if octets == 0 || octets > 4 || input.len() < 2 + octets {
            return Err(TrustError::MalformedCertificate);
        }
        let mut len = 0usize;
        for i in 0..octets {
            len = (len << 8) | input[2 + i] as usize;
        }
        (len, 2 + octets)
    };
    if input.len() < header + length {
        return Err(TrustError::MalformedCertificate);
    }
    Ok((
        tag,
        &input[header..header + length],
        &input[header + length..],
    ))
}

fn read_sequence(input: &[u8]) -> Result<(&[u8], &[u8]), TrustError> {
    let (tag, value, rem) = read_tlv(input)?;
    if tag != 0x30 {
        return Err(TrustError::MalformedCertificate);
    }
    Ok((value, rem))
}

/// `BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE,
/// pathLenConstraint INTEGER OPTIONAL }`.
///
/// An empty SEQUENCE (`30 00`) is CA:FALSE -- the DER BOOLEAN default. Only
/// `0x00`/`0xff` are canonical BOOLEAN values. pathLenConstraint present while
/// cA is FALSE is malformed. Every unreadable shape is a refusal, never a silent
/// "no constraint recorded". Mirrors the Ring-3 `parse_basic_constraints`.
fn parse_basic_constraints(der: &[u8]) -> Result<(bool, Option<u32>), TrustError> {
    let (content, rest) = read_sequence(der).map_err(|_| TrustError::MalformedExtensions)?;
    if !rest.is_empty() {
        return Err(TrustError::MalformedExtensions);
    }
    let mut ca = false;
    let mut path_len = None;
    if !content.is_empty() {
        let (tag, val, rem) = read_tlv(content).map_err(|_| TrustError::MalformedExtensions)?;
        if tag != 0x01 || val.len() != 1 {
            return Err(TrustError::MalformedExtensions);
        }
        match val[0] {
            0x00 => ca = false,
            0xff => ca = true,
            _ => return Err(TrustError::MalformedExtensions),
        }
        if !rem.is_empty() {
            let (tag2, val2, rest2) =
                read_tlv(rem).map_err(|_| TrustError::MalformedExtensions)?;
            if tag2 != 0x02 || !rest2.is_empty() {
                return Err(TrustError::MalformedExtensions);
            }
            path_len = Some(parse_path_len(val2)?);
        }
    }
    if path_len.is_some() && !ca {
        return Err(TrustError::MalformedExtensions);
    }
    Ok((ca, path_len))
}

/// A pathLenConstraint is a non-negative INTEGER no wider than a `u32`; anything
/// wider cannot be a chain bound the Ring-3 walk could ever honour.
fn parse_path_len(val: &[u8]) -> Result<u32, TrustError> {
    if val.is_empty() || val[0] & 0x80 != 0 {
        return Err(TrustError::MalformedExtensions);
    }
    let v = if val.len() > 1 && val[0] == 0 {
        &val[1..]
    } else {
        val
    };
    if v.len() > 4 {
        return Err(TrustError::MalformedExtensions);
    }
    let mut n = 0u32;
    for b in v {
        n = (n << 8) | *b as u32;
    }
    Ok(n)
}

/// `KeyUsage ::= BIT STRING`, read MSB-first into a `u16`.
///
/// The first content octet is the count of unused trailing bits, not a usage bit;
/// it is consumed. Nine bits (0..8) means one octet, or two with exactly seven
/// unused bits. DER requires the unused trailing bits to be zero. Mirrors the
/// Ring-3 `parse_key_usage`.
fn parse_key_usage(der: &[u8]) -> Result<u16, TrustError> {
    let (tag, content, rest) = read_tlv(der).map_err(|_| TrustError::MalformedExtensions)?;
    if tag != 0x03 || !rest.is_empty() || content.is_empty() {
        return Err(TrustError::MalformedExtensions);
    }
    let unused = content[0];
    let bytes = &content[1..];
    if bytes.is_empty() || bytes.len() > 2 || unused > 7 {
        return Err(TrustError::MalformedExtensions);
    }
    if bytes.len() == 2 && unused != 7 {
        return Err(TrustError::MalformedExtensions);
    }
    if unused > 0 && bytes[bytes.len() - 1] & ((1u8 << unused) - 1) != 0 {
        return Err(TrustError::MalformedExtensions);
    }
    let mut bits = (bytes[0] as u16) << 8;
    if bytes.len() == 2 {
        bits |= bytes[1] as u16;
    }
    Ok(bits)
}

/// Walks `Extensions ::= SEQUENCE OF Extension` strictly.
///
/// `Extension ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE,
/// extnValue OCTET STRING }`. Every extension's framing is validated;
/// basicConstraints and keyUsage are decoded and duplicates of either refused;
/// any malformed or truncated extension is a refusal. Other extensions are
/// skipped -- the door only needs the two CA constraints. The loop consumes at
/// least two bytes per iteration from a slice bounded by [`MAX_ANCHOR_DER_BYTES`],
/// so it terminates without recursion or allocation.
fn walk_extensions(
    mut cur: &[u8],
    basic_constraints: &mut Option<(bool, Option<u32>)>,
    key_usage: &mut Option<u16>,
) -> Result<(), TrustError> {
    while !cur.is_empty() {
        let (tag, ext, rem) = read_tlv(cur).map_err(|_| TrustError::MalformedExtensions)?;
        cur = rem;
        if tag != 0x30 {
            return Err(TrustError::MalformedExtensions);
        }
        let (oid_tag, oid, after_oid) =
            read_tlv(ext).map_err(|_| TrustError::MalformedExtensions)?;
        if oid_tag != 0x06 || oid.is_empty() {
            return Err(TrustError::MalformedExtensions);
        }
        let (tag1, val1, after1) =
            read_tlv(after_oid).map_err(|_| TrustError::MalformedExtensions)?;
        let octets = if tag1 == 0x01 {
            if val1.len() != 1 || (val1[0] != 0x00 && val1[0] != 0xff) {
                return Err(TrustError::MalformedExtensions);
            }
            let (tag2, val2, rest2) =
                read_tlv(after1).map_err(|_| TrustError::MalformedExtensions)?;
            if tag2 != 0x04 || !rest2.is_empty() {
                return Err(TrustError::MalformedExtensions);
            }
            val2
        } else if tag1 == 0x04 {
            if !after1.is_empty() {
                return Err(TrustError::MalformedExtensions);
            }
            val1
        } else {
            return Err(TrustError::MalformedExtensions);
        };
        if oid == BASIC_CONSTRAINTS_OID {
            if basic_constraints.is_some() {
                return Err(TrustError::MalformedExtensions);
            }
            *basic_constraints = Some(parse_basic_constraints(octets)?);
        } else if oid == KEY_USAGE_OID {
            if key_usage.is_some() {
                return Err(TrustError::MalformedExtensions);
            }
            *key_usage = Some(parse_key_usage(octets)?);
        }
    }
    Ok(())
}

/// The CA gate: an anchor must be a certificate that may sign other certificates.
///
/// WHY this exists at install time: the Ring-3 handshake enforces CA constraints
/// on every issuer PRESENTED ON THE WIRE, but it trusts the pinned trust-store
/// copy by its pin (`verify_reaches_trust_store`). An anchor that never appears on
/// the wire -- a lone leaf verified directly against it -- is therefore never
/// CA-checked by the client. If a CA:FALSE end-entity blob could be installed as
/// an anchor, it could sign a leaf for any hostname and the client would trust it:
/// a MITM path. The kernel must refuse a non-CA anchor at the door.
///
/// Fail closed: basicConstraints must be PRESENT with cA TRUE (an absent extension
/// is a refusal, never a default); when keyUsage is present it must include
/// keyCertSign. The walk is a bounded, allocation-free DER descent --
/// `Certificate -> TBSCertificate -> [3] extensions` -- with no recursion; every
/// loop consumes bytes from a slice no larger than [`MAX_ANCHOR_DER_BYTES`].
///
/// `pathLenConstraint` is parsed, validated (non-negative, <= 4 bytes,
/// meaningless without cA TRUE), and recorded on the installed [`Anchor`] so
/// the store preserves the anchor's depth bound alongside its DER bytes.
///
/// NOTE: OCSP is out of scope; revocation checking uses DER-encoded CRLs in Ring 3.
fn enforce_anchor_is_ca(der: &[u8]) -> Result<Option<u32>, TrustError> {
    let (content, rest) = read_sequence(der)?;
    if !rest.is_empty() {
        return Err(TrustError::MalformedCertificate);
    }
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (tbs_tag, tbs, rem1) = read_tlv(content)?;
    if tbs_tag != 0x30 {
        return Err(TrustError::MalformedCertificate);
    }
    let (alg_tag, _alg, rem2) = read_tlv(rem1)?;
    if alg_tag != 0x30 {
        return Err(TrustError::MalformedCertificate);
    }
    let (sig_tag, sig, rem3) = read_tlv(rem2)?;
    if sig_tag != 0x03 || sig.is_empty() || !rem3.is_empty() {
        return Err(TrustError::MalformedCertificate);
    }

    // TBSCertificate fields, in order.
    let mut cur = tbs;
    let mut version = 1u32;
    if let Ok((tag, ver, rem)) = read_tlv(cur) {
        if tag == 0xa0 {
            let (int_tag, int_val, _) = read_tlv(ver)?;
            if int_tag != 0x02 || int_val.is_empty() {
                return Err(TrustError::MalformedCertificate);
            }
            version = int_val[0] as u32 + 1;
            cur = rem;
        }
    }
    // serialNumber INTEGER
    let (tag, _, rem) = read_tlv(cur)?;
    if tag != 0x02 {
        return Err(TrustError::MalformedCertificate);
    }
    cur = rem;
    // signature AlgorithmIdentifier SEQUENCE
    let (tag, _, rem) = read_tlv(cur)?;
    if tag != 0x30 {
        return Err(TrustError::MalformedCertificate);
    }
    cur = rem;
    // issuer Name SEQUENCE
    let (tag, _, rem) = read_tlv(cur)?;
    if tag != 0x30 {
        return Err(TrustError::MalformedCertificate);
    }
    cur = rem;
    // validity SEQUENCE { notBefore Time, notAfter Time }
    let (tag, validity, rem) = read_tlv(cur)?;
    if tag != 0x30 {
        return Err(TrustError::MalformedCertificate);
    }
    let (_, _, vrem) = read_tlv(validity)?;
    let (_, _, vrem2) = read_tlv(vrem)?;
    if !vrem2.is_empty() {
        return Err(TrustError::MalformedCertificate);
    }
    cur = rem;
    // subject Name SEQUENCE
    let (tag, _, rem) = read_tlv(cur)?;
    if tag != 0x30 {
        return Err(TrustError::MalformedCertificate);
    }
    cur = rem;
    // subjectPublicKeyInfo SEQUENCE
    let (tag, _spki, rem) = read_tlv(cur)?;
    if tag != 0x30 {
        return Err(TrustError::MalformedCertificate);
    }

    // Optional trailing fields: [1] issuerUniqueID, [2] subjectUniqueID,
    // [3] EXPLICIT extensions. Anything else is not a certificate this door speaks
    // for, and a malformed extension is a refusal -- never "no constraints".
    let mut tail = rem;
    let mut basic_constraints: Option<(bool, Option<u32>)> = None;
    let mut key_usage: Option<u16> = None;
    let mut saw_extensions = false;
    while !tail.is_empty() {
        let (tag, val, rem) = read_tlv(tail)?;
        tail = rem;
        match tag {
            0x81 | 0x82 => {
                if val.is_empty() {
                    return Err(TrustError::MalformedCertificate);
                }
            }
            0xa3 => {
                if saw_extensions {
                    return Err(TrustError::MalformedCertificate);
                }
                saw_extensions = true;
                let (exts, rest) =
                    read_sequence(val).map_err(|_| TrustError::MalformedExtensions)?;
                if !rest.is_empty() {
                    return Err(TrustError::MalformedExtensions);
                }
                walk_extensions(exts, &mut basic_constraints, &mut key_usage)?;
            }
            _ => return Err(TrustError::MalformedCertificate),
        }
    }
    // Extensions exist only in v3 certificates (RFC 5280 §4.1.2.1).
    if saw_extensions && version != 3 {
        return Err(TrustError::MalformedCertificate);
    }

    let (ca, path_len) = basic_constraints.ok_or(TrustError::NoBasicConstraints)?;
    if !ca {
        return Err(TrustError::NotCaCertificate);
    }
    if let Some(bits) = key_usage {
        if bits & KEY_USAGE_KEY_CERT_SIGN == 0 {
            return Err(TrustError::KeyUsageWithoutCertSign);
        }
    }
    Ok(path_len)
}

/// The anchors this device's operator installed.
pub struct TlsTrustStore {
    anchors: [Anchor; MAX_TRUSTED_ANCHORS],
    count: usize,
}

impl TlsTrustStore {
    pub const fn new() -> Self {
        Self {
            anchors: [Anchor::empty(); MAX_TRUSTED_ANCHORS],
            count: 0,
        }
    }

    /// Installs an anchor and returns its position.
    ///
    /// WHY positions are dense: a client enumerates the store by position, so a
    /// hole would read as the end of the store and the anchors behind it would go
    /// unused. Revoking therefore closes the gap rather than leaving a tombstone.
    pub fn install(&mut self, der: &[u8], label: &str) -> Result<usize, TrustError> {
        let path_len = check_anchor_shape_with_path_len(der)?;
        if self.count >= MAX_TRUSTED_ANCHORS {
            return Err(TrustError::StoreFull);
        }
        if self.anchors[..self.count].iter().any(|a| a.der() == der) {
            return Err(TrustError::DuplicateAnchor);
        }
        let mut slot = Anchor::empty();
        slot.der[..der.len()].copy_from_slice(der);
        slot.len = der.len();
        let bytes = label.as_bytes();
        let n = bytes.len().min(ANCHOR_LABEL_BYTES);
        slot.label[..n].copy_from_slice(&bytes[..n]);
        slot.label_len = n;
        slot.path_len_constraint = path_len;
        self.anchors[self.count] = slot;
        self.count += 1;
        Ok(self.count - 1)
    }

    /// Removes the anchor at `position`, shifting later anchors down.
    pub fn revoke(&mut self, position: usize) -> Result<(), TrustError> {
        if position >= self.count {
            return Err(TrustError::NoAnchorAtIndex);
        }
        for i in position..self.count - 1 {
            self.anchors[i] = self.anchors[i + 1];
        }
        self.anchors[self.count - 1] = Anchor::empty();
        self.count -= 1;
        Ok(())
    }

    pub const fn len(&self) -> usize {
        self.count
    }

    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The anchor at `position`, or `None` past the end of the store.
    pub fn anchor_der(&self, position: usize) -> Option<&[u8]> {
        if position >= self.count {
            return None;
        }
        Some(self.anchors[position].der())
    }

    pub fn anchor_label(&self, position: usize) -> Option<&str> {
        if position >= self.count {
            return None;
        }
        Some(self.anchors[position].label())
    }

    /// Returns the recorded `pathLenConstraint` for the anchor at `position`,
    /// or `None` if `position` is out of bounds.
    pub fn anchor_path_len(&self, position: usize) -> Option<Option<u32>> {
        if position >= self.count {
            return None;
        }
        Some(self.anchors[position].path_len_constraint)
    }

    /// Removes every anchor from RAM. This is the state a test restores
    /// afterwards so one case cannot decide another.
    ///
    /// WHY `clear` is a RAM act and not a journal act: it is the teardown the
    /// unit tests use, and the operator's withdrawal path is `revoke` (through
    /// the console verbs or the capability-gated provisioning syscalls), which
    /// commits the withdrawal to the journal in the same act. A `clear` that
    /// silently left the committed set on the journal would be re-installed by
    /// the next boot's restore, so no production path calls it.
    pub fn clear(&mut self) {
        self.anchors = [Anchor::empty(); MAX_TRUSTED_ANCHORS];
        self.count = 0;
    }
}

/// The journal kind carrying this device's committed TLS trust-anchor set.
///
/// WHY kind 14: the x86 kind space was fully allocated through kind 13 (the
/// kernel wrap key), so the anchor store's kind required the kind-space audit
/// and the honest extension recorded in `storage::persistent` -- a new pair of
/// slots (26 and 27) below every existing pair, at fixed distances from the top
/// of the journal, so no record committed before this kind existed moves. The
/// kind space is per journal: on the qemu-virt data device kind 13 carries the
/// AArch64 OTA trust registry and the two journals never meet.
pub const TLS_ANCHOR_JOURNAL_KIND: u8 = 14;

/// Magic opening the committed anchor record: "ITTA" (InterOS TLS Trust
/// Anchors).
const TLS_ANCHOR_MAGIC: [u8; 4] = *b"ITTA";

/// Format version of the committed anchor record.
const TLS_ANCHOR_VERSION: u8 = 1;

/// The fixed header of the record: magic (4), version (1), anchor count (1),
/// reserved byte (1) -- seven bytes, and the first entry starts at this offset.
const TLS_ANCHOR_HEADER: usize = 7;

/// What a boot-time restore from the journal found.
///
/// WHY THE OUTCOMES ARE NAMED AND NOT A BOOL: "nothing was committed" and
/// "something was committed and I refuse it" are different facts for the
/// console and for the operator, and both leave the store as the boot found it
/// -- a record the device cannot vouch for is never inherited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorRestore {
    /// A record was present, every entry re-passed the door a fresh install
    /// passes, and it replaced the store. Carries the number of anchors.
    Restored(usize),
    /// No committed record is present (a device that has never provisioned,
    /// media the journal has not seen, or no journal device at all): the store
    /// stays empty. Fail closed -- nothing is inherited.
    Absent,
    /// A record was present but could not be verified: bad magic, unknown
    /// version, an impossible count or length, trailing bytes, a journal record
    /// tag that does not verify, or an entry that fails the install door. The
    /// whole set was refused -- never a partial restore. Carries the reason the
    /// console prints.
    Refused(&'static str),
}

impl TlsTrustStore {
    /// The journal image of the whole anchor set.
    ///
    /// Layout: magic, version, the anchor count, one reserved byte, then one
    /// entry per anchor in position order -- DER length (u16 LE), label length
    /// (u8), the DER bytes and the label bytes. The record carries no digest of
    /// its own: the journal's record tag covers the header fields and the full
    /// payload (kind, generation, length, payload) under the device-seed-derived
    /// key, so an altered record fails the journal's own check before this
    /// module ever parses it -- the same division of labour the x86 trust
    /// store's other journal records run under. The `pathLenConstraint` is
    /// deliberately NOT carried: the restore re-derives it from the DER bytes
    /// through the same door a fresh install walks, so a restored anchor earns
    /// its constraint again instead of inheriting a recorded one.
    fn journal_image(&self) -> Vec<u8> {
        let mut image = Vec::with_capacity(
            TLS_ANCHOR_HEADER + self.count * (3 + MAX_ANCHOR_DER_BYTES + ANCHOR_LABEL_BYTES),
        );
        image.extend_from_slice(&TLS_ANCHOR_MAGIC);
        image.push(TLS_ANCHOR_VERSION);
        image.push(self.count as u8);
        image.push(0); // reserved
        for position in 0..self.count {
            let anchor = &self.anchors[position];
            let der = anchor.der();
            let label = &anchor.label[..anchor.label_len];
            image.push((der.len() & 0xff) as u8);
            image.push((der.len() >> 8) as u8);
            image.push(label.len() as u8);
            image.extend_from_slice(der);
            image.extend_from_slice(label);
        }
        image
    }

    /// Parses a journal image and replaces the store only when every entry
    /// re-passes the checks a fresh install passes.
    ///
    /// WHY THE RE-VALIDATION IS THIS STRICT: a restored anchor set is trust the
    /// device will act on, and the rule for restored state -- the one the
    /// AArch64 OTA trust registry runs under -- is that it earns its place
    /// again. Every entry is framed exactly (no trailing bytes, no impossible
    /// length), re-walked through [`check_anchor_shape_with_path_len`] so the
    /// DER shape, key prefilter, basicConstraints CA, keyUsage keyCertSign and
    /// pathLenConstraint are re-derived from the bytes, and the duplicate and
    /// full-slot invariants hold. A record that fails any of it is refused
    /// whole: the store keeps whatever it held, which at boot is empty.
    fn restore_from_image(&mut self, buf: &[u8]) -> Result<usize, &'static str> {
        if buf.len() < TLS_ANCHOR_HEADER {
            return Err("the committed record is shorter than its header");
        }
        if buf[..4] != TLS_ANCHOR_MAGIC {
            return Err("the committed record does not open with the TLS anchor registry magic");
        }
        if buf[4] != TLS_ANCHOR_VERSION {
            return Err("the committed record names a format version this build does not read");
        }
        let count = buf[5] as usize;
        if count > MAX_TRUSTED_ANCHORS {
            return Err("the committed record declares more anchors than the store holds");
        }
        if buf[6] != 0 {
            return Err("the committed record's reserved header byte is not zero");
        }

        // Parse the framing first, into a local set, so a malformed entry never
        // touches the live store: the whole set lands or nothing does.
        let mut restored = TlsTrustStore::new();
        let mut pos = TLS_ANCHOR_HEADER;
        for _ in 0..count {
            if buf.len() - pos < 3 {
                return Err("the committed record is truncated inside an anchor entry");
            }
            let der_len = u16::from_le_bytes([buf[pos], buf[pos + 1]]) as usize;
            let label_len = buf[pos + 2] as usize;
            pos += 3;
            if der_len == 0 {
                return Err("the committed record carries a zero-length anchor");
            }
            if der_len > MAX_ANCHOR_DER_BYTES {
                return Err("the committed record declares an anchor larger than the store holds");
            }
            if label_len > ANCHOR_LABEL_BYTES {
                return Err("the committed record declares a label larger than the store holds");
            }
            if buf.len() - pos < der_len + label_len {
                return Err("the committed record is truncated inside an anchor entry");
            }
            let der = &buf[pos..pos + der_len];
            pos += der_len;
            let label = &buf[pos..pos + label_len];
            pos += label_len;
            // The label is text by the install invariant (the console path takes
            // it from a console line and the provisioning path refuses a label
            // that is not text); a record whose label is not text is refused.
            let label = core::str::from_utf8(label).map_err(|_| {
                "the committed record carries a label that is not text"
            })?;
            // The same door a fresh install walks: shape, key prefilter, CA
            // walk, basicConstraints, keyUsage, and the pathLenConstraint
            // re-derived from these bytes. Plus the duplicate invariant; the
            // full-slot invariant cannot fire (count is bounded above).
            restored
                .install(der, label)
                .map_err(|err| err.message())?;
        }
        if pos != buf.len() {
            return Err("the committed record has trailing bytes after its last anchor");
        }
        *self = restored;
        Ok(count)
    }
}

/// Commits the store's current contents to the journal as one record.
///
/// WHY the store is passed in rather than locked here: every caller mutates the
/// store under its own held guard (the console verbs, the provisioning
/// syscalls), and re-acquiring the lock here would deadlock the caller. The
/// image is built from the store the caller is holding, so what is committed is
/// exactly what the caller just made true in RAM.
///
/// WHY a refused commit is reported and not rolled back: the graceful path is
/// the documented behavior of a boot device whose journal commits the boot
/// guard refuses -- the change stays in RAM for this boot and the console says
/// so at the moment it happens. The caller prints the consequence; this function
/// only reports what the journal did.
pub fn persist_store(store: &TlsTrustStore) -> PersistOutcome {
    let image = store.journal_image();
    match crate::storage::persistent::commit_kind(&image, TLS_ANCHOR_JOURNAL_KIND) {
        Ok(generation) => PersistOutcome::Durable(generation),
        Err(err) => PersistOutcome::Degraded(persistence_failure_reason(err)),
    }
}

/// What a journal commit did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistOutcome {
    /// The record landed on the journal at this generation. The change survives
    /// a reboot on this device.
    Durable(u64),
    /// The commit was refused or the journal is unavailable, carrying the
    /// console-ready reason. The change is RAM-only for this boot.
    Degraded(&'static str),
}

impl PersistOutcome {
    /// Whether the change is durable on this device.
    pub const fn is_durable(self) -> bool {
        matches!(self, PersistOutcome::Durable(_))
    }
}

/// The console-ready reason a journal commit was refused.
fn persistence_failure_reason(err: crate::storage::persistent::PersistentError) -> &'static str {
    use crate::storage::persistent::PersistentError;
    match err {
        PersistentError::BootDeviceProtected => {
            "the boot guard refused the commit: the journal lands on the boot device"
        }
        PersistentError::Unavailable => "no journal device is bound",
        PersistentError::Io => "the journal device failed the write",
        PersistentError::Corrupt | PersistentError::TooLarge => "the journal refused the record",
    }
}

/// Restores the committed anchor set from the journal, once per boot.
///
/// WHY the outcome is cached and not just flagged: the restore replaces the
/// live store, so a second call in the same boot must not clobber anchors
/// installed after the boot report -- but a caller asking again is owed the
/// same honest answer, not a different one. The first call performs the restore
/// and remembers what the journal said; every later call reports the same
/// outcome without touching the store again.
pub fn restore_committed_anchors() -> Option<AnchorRestore> {
    static RESTORE_OUTCOME: spin::Mutex<Option<AnchorRestore>> = spin::Mutex::new(None);
    let mut cached = RESTORE_OUTCOME.lock();
    if let Some(outcome) = *cached {
        return Some(outcome);
    }
    let outcome = do_restore();
    *cached = Some(outcome);
    Some(outcome)
}

fn do_restore() -> AnchorRestore {
    // The largest image this store can produce: the header plus the four
    // anchors at their bounds. A fixed buffer because the restore runs on a
    // kernel task's stack during boot and the bound is known at compile time.
    const RESTORE_BUF_LEN: usize =
        TLS_ANCHOR_HEADER + MAX_TRUSTED_ANCHORS * (3 + MAX_ANCHOR_DER_BYTES + ANCHOR_LABEL_BYTES);
    let mut buf = [0u8; RESTORE_BUF_LEN];
    let loaded = match crate::storage::persistent::load_latest_kind(&mut buf, TLS_ANCHOR_JOURNAL_KIND)
    {
        Ok(Some((_generation, len))) => {
            // `load_latest_kind` refuses a record longer than the buffer, so
            // `len` is within bounds; the image parser checks the rest.
            let mut store = TlsTrustStore::new();
            match store.restore_from_image(&buf[..len]) {
                Ok(n) => {
                    *TLS_TRUST_STORE.lock() = store;
                    AnchorRestore::Restored(n)
                }
                Err(reason) => AnchorRestore::Refused(reason),
            }
        }
        // No record, or no journal device at all: both leave the store as the
        // boot found it, and the console's store report says what it holds.
        Ok(None) | Err(crate::storage::persistent::PersistentError::Unavailable) => {
            AnchorRestore::Absent
        }
        // A published record with an unusable length, or a read that failed:
        // something was committed here and cannot be vouched for. Fail closed.
        Err(_) => AnchorRestore::Refused("the committed record could not be read or verified"),
    };
    loaded
}

/// Installs an anchor into `store` and commits the result to the journal.
///
/// WHY the store is a parameter: the RAM act and its commit are one decision,
/// but the device's binding of that store to the global is a separate concern.
/// The capability-gated provisioning path and the console verbs both reach this
/// through the global; the unit tests reach it through a store of their own, so
/// one case cannot decide another.
///
/// The anchor stays installed even when the commit is refused -- the graceful
/// RAM-only path a single-disk boot takes -- and the outcome says which of the
/// two happened, so the caller reports the truth either way.
pub fn install_and_persist(
    store: &mut TlsTrustStore,
    der: &[u8],
    label: &str,
) -> Result<(usize, PersistOutcome), TrustError> {
    let position = store.install(der, label)?;
    let outcome = persist_store(store);
    Ok((position, outcome))
}

/// Withdraws the anchor at `position` from `store` and commits the withdrawal.
///
/// WHY the withdrawal is committed in the same act: a withdrawal that survives
/// only in RAM would be re-installed by the next boot's restore -- the device
/// would trust again the key the operator just withdrew. When the commit is
/// refused the withdrawal still takes effect now, and the outcome reports that
/// the journal still holds the record, so the caller says what the next boot
/// would do.
pub fn revoke_and_persist(
    store: &mut TlsTrustStore,
    position: usize,
) -> Result<PersistOutcome, TrustError> {
    store.revoke(position)?;
    let outcome = persist_store(store);
    Ok(outcome)
}

/// Installs an anchor through the capability-gated provisioning path and
/// commits the result to the journal.
///
/// WHY this lives here and not in the syscall layer: the store's mutation
/// methods and their commit are one decision taken in one place, the same place
/// the console verbs reach them from. The syscall layer authorises the caller
/// and forwards the bytes; it never touches the store directly.
pub fn provision_install(der: &[u8], label: &str) -> Result<(usize, PersistOutcome), TrustError> {
    let mut store = TLS_TRUST_STORE.lock();
    install_and_persist(&mut store, der, label)
}

/// Withdraws the anchor at `position` through the capability-gated
/// provisioning path and commits the withdrawal to the journal.
pub fn provision_revoke(position: usize) -> Result<PersistOutcome, TrustError> {
    let mut store = TLS_TRUST_STORE.lock();
    revoke_and_persist(&mut store, position)
}

/// The device's TLS trust anchors.
pub static TLS_TRUST_STORE: Mutex<TlsTrustStore> = Mutex::new(TlsTrustStore::new());

/// Restores the committed anchor set and says what the device holds, in the
/// console's own words.
///
/// WHY the restore runs here and not somewhere else: this is the boot hook the
/// platform already calls once the storage stack is up -- the ATA drives are
/// bound, the keystore has published the journal key the record's tag is keyed
/// under, and the boot is still single-threaded. The restore is whole-set
/// fail-closed (see [`AnchorRestore`]), and the report below describes what the
/// device ACTUALLY holds afterwards, which is the fact an operator who installed
/// an anchor yesterday needs from the console today -- whether it survived or
/// not.
///
/// WHY the name stayed `report_at_boot`: the call site in `kernel/src/main.rs`
/// predates the persistence increment, and the restore is part of what making
/// the boot report true means. The report is not a claim about persistence --
/// the restore line above it says what the journal did, and the install-time
/// lines say what each commit did.
pub fn report_at_boot() {
    match restore_committed_anchors() {
        Some(AnchorRestore::Restored(count)) => serial_println!(
            "[TLS_TRUST] RESTORED {} operator-installed anchor(s) from the persistent journal (kind {}); the device's committed trust survived this reboot.",
            count,
            TLS_ANCHOR_JOURNAL_KIND
        ),
        // Nothing was committed, or the journal said nothing it could vouch
        // for: the store report below says what the device holds, which is the
        // whole fact. A refused record prints its refusal here.
        Some(AnchorRestore::Refused(reason)) => serial_println!(
            "[TLS_TRUST] REFUSED the committed anchor record: {}; the whole set was refused (fail-closed, never partial) and the store is empty for this boot.",
            reason
        ),
        Some(AnchorRestore::Absent) | None => {}
    }
    let store = TLS_TRUST_STORE.lock();
    if store.is_empty() {
        serial_println!(
            "[TLS_TRUST] No trust anchor is installed on this device; every HTTPS certificate is untrusted until the operator installs one."
        );
        return;
    }
    serial_println!(
        "[TLS_TRUST] {} operator-installed anchor(s) on this device.",
        store.len()
    );
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    // ---------------------------------------------------------------------
    // Genuine minimal DER CA fixtures.
    //
    // The door now descends to the extensions and requires basicConstraints
    // CA:TRUE (and keyCertSign when keyUsage is present), so a synthetic
    // "outer SEQUENCE + OID + padding" blob is no longer an installable anchor.
    // These helpers build real X.509 structures byte-by-byte: a v3
    // TBSCertificate with serial, signature algorithm, empty issuer/subject
    // Names, a validity window, a SubjectPublicKeyInfo carrying a REAL public
    // key, and a [3] extensions block. The signatureValue is a placeholder BIT
    // STRING: the store pins an anchor by its bytes and never verifies the
    // anchor's self-signature at install, so the fixture's signature is not a
    // claim about any real signing key. Public keys only -- no private key is
    // read, copied or embedded here.
    // ---------------------------------------------------------------------

    /// Real Ed25519 public key (host-generated, public half only).
    const ED25519_PUB: &[u8] = &[
        0x8a, 0x7a, 0x0e, 0x2b, 0x60, 0x85, 0x30, 0x0e, 0x5b, 0x78, 0xdd, 0x6a, 0x05, 0x82, 0xb6,
        0x2c, 0xfa, 0x14, 0xc4, 0x6b, 0x9b, 0x1b, 0xca, 0xe0, 0x22, 0x39, 0xb0, 0x74, 0xa6, 0x8e,
        0x19, 0xbb,
    ];
    /// Real Ed448 public key -- a curve the client has no arithmetic for.
    const ED448_PUB: &[u8] = &[
        0x2a, 0xcb, 0xc9, 0x9e, 0x8e, 0x3b, 0xc6, 0xad, 0xee, 0xb9, 0x95, 0xd0, 0x3f, 0x74, 0xb6,
        0x66, 0x9d, 0xd7, 0x84, 0xd5, 0xcc, 0x00, 0x0f, 0x6c, 0x52, 0x88, 0x06, 0xe8, 0xea, 0xd4,
        0x84, 0xbd, 0xe1, 0x57, 0x37, 0x5f, 0x3b, 0xd5, 0xbf, 0x30, 0xce, 0xfd, 0xd7, 0xb3, 0xad,
        0xa9, 0x6f, 0xbd, 0xb4, 0xf5, 0x25, 0x86, 0x81, 0xc8, 0x09, 0xc6, 0x80,
    ];
    /// Real uncompressed P-256 point.
    const P256_PUB: &[u8] = &[
        0x04, 0x37, 0x76, 0x2f, 0xc3, 0xad, 0xeb, 0xbf, 0x85, 0xac, 0xae, 0x49, 0xc6, 0x61, 0xe8,
        0xe8, 0xd5, 0x55, 0xc1, 0x8b, 0x0f, 0x74, 0x50, 0x30, 0xda, 0xc1, 0x04, 0xb3, 0x6e, 0x57,
        0x2a, 0x5b, 0xc8, 0xcc, 0x75, 0xee, 0xc3, 0x3f, 0x9d, 0x46, 0xb6, 0x21, 0xe9, 0x30, 0xe1,
        0x0d, 0xa7, 0xd8, 0xf9, 0x2d, 0x95, 0xf9, 0xbe, 0xc8, 0x57, 0xf0, 0x6e, 0xf0, 0xd5, 0x33,
        0x22, 0x24, 0x37, 0x78, 0x92,
    ];
    /// Real uncompressed P-384 point.
    const P384_PUB: &[u8] = &[
        0x04, 0xec, 0x55, 0x16, 0xdf, 0x06, 0x1a, 0xd5, 0x47, 0xe2, 0x80, 0xa1, 0x71, 0x4e, 0x67,
        0x8d, 0x35, 0x84, 0xb3, 0xa8, 0x1c, 0xae, 0xe6, 0x65, 0x70, 0xc8, 0xeb, 0xa6, 0x31, 0x94,
        0x32, 0x52, 0xd1, 0x25, 0x57, 0x01, 0x4b, 0x99, 0xc5, 0x56, 0xf3, 0xeb, 0xdf, 0xaa, 0x35,
        0x2a, 0xab, 0xe6, 0xab, 0x1f, 0x2d, 0x44, 0x4e, 0xcb, 0x48, 0x35, 0x5f, 0x68, 0xa9, 0x5d,
        0x27, 0xfb, 0x9b, 0x22, 0xf9, 0xcc, 0x00, 0xbf, 0xa5, 0x8e, 0xc8, 0xca, 0xd4, 0x94, 0xa1,
        0x19, 0x61, 0x05, 0x12, 0x77, 0x99, 0x42, 0x8c, 0xb5, 0xa8, 0xb2, 0xfd, 0xb3, 0x1d, 0xc2,
        0x2d, 0x9c, 0x5c, 0x07, 0xc4, 0xd2, 0xdf,
    ];
    /// Real uncompressed P-521 point -- a curve the client has no arithmetic for.
    const P521_PUB: &[u8] = &[
        0x04, 0x01, 0x2c, 0xf8, 0xd1, 0x70, 0x0a, 0x05, 0xe3, 0x63, 0x52, 0xd9, 0xbf, 0x02, 0x10,
        0xdb, 0x69, 0xef, 0xfa, 0x74, 0x18, 0xbe, 0x43, 0xca, 0x3b, 0x02, 0xd1, 0xf4, 0xb5, 0xb4,
        0xfc, 0x0b, 0x90, 0x51, 0xf5, 0xb3, 0xbc, 0x40, 0x8e, 0xf0, 0xc4, 0xde, 0xac, 0x05, 0x78,
        0x84, 0xb2, 0x82, 0x86, 0xdb, 0x25, 0xb2, 0xfc, 0x30, 0xec, 0xe0, 0xf3, 0xcc, 0x50, 0x8c,
        0xa8, 0xc3, 0xb0, 0xdc, 0xb0, 0x7a, 0x47, 0x01, 0x3e, 0xff, 0x8e, 0x01, 0x90, 0x1f, 0x0d,
        0x5b, 0x95, 0x03, 0xb3, 0xd7, 0x63, 0x25, 0x5a, 0x7c, 0x19, 0xba, 0x6d, 0x57, 0x1d, 0xe0,
        0x70, 0xd3, 0x68, 0x83, 0xae, 0x9b, 0x78, 0xb3, 0xd0, 0x83, 0x56, 0xaa, 0xb4, 0xaf, 0xc5,
        0x00, 0xa8, 0xbf, 0xaf, 0x56, 0x77, 0xc3, 0x3a, 0xf3, 0xaf, 0xb0, 0xe2, 0xdc, 0xd1, 0xe3,
        0x3b, 0xea, 0x2f, 0x75, 0x29, 0x47, 0x52, 0x78, 0x32, 0x6c, 0xb4, 0x48, 0x59,
    ];
    /// Real RSA-2048 `RSAPublicKey` DER (modulus + exponent), the inner bytes a
    /// certificate stores inside its subjectPublicKey BIT STRING.
    const RSA2048_INNER: &[u8] = &[
        0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xa9, 0xf0, 0xce, 0xf2, 0x6b, 0xea,
        0x7c, 0x8f, 0xb3, 0x61, 0x04, 0xa5, 0x04, 0x8d, 0xea, 0x9a, 0xd0, 0x42, 0x45, 0x2f, 0x0a,
        0x73, 0xf4, 0x06, 0x7c, 0x9c, 0xfb, 0xba, 0x6d, 0x7d, 0xae, 0xaf, 0x31, 0xd7, 0x29, 0xa5,
        0xd3, 0x48, 0x1c, 0xcb, 0x07, 0x9e, 0x83, 0xb6, 0x78, 0x18, 0x9c, 0x3f, 0xc8, 0x09, 0xf4,
        0x74, 0x82, 0xe2, 0xa0, 0xb5, 0x9a, 0x59, 0x74, 0x58, 0x3b, 0x43, 0xe9, 0x27, 0x4d, 0xe6,
        0x43, 0x5c, 0xb4, 0x59, 0x04, 0xe1, 0x43, 0x48, 0x0f, 0xdb, 0xe9, 0xb1, 0xc7, 0xf1, 0xa8,
        0xd4, 0xce, 0x92, 0xa9, 0xac, 0x20, 0xbd, 0x28, 0x61, 0x12, 0x93, 0x73, 0x70, 0xfb, 0x53,
        0x25, 0xd4, 0x20, 0xbe, 0xd4, 0x3c, 0x71, 0xba, 0xc0, 0x50, 0x70, 0x15, 0xc5, 0xba, 0x81,
        0x41, 0x53, 0xb5, 0x9b, 0x7c, 0xe0, 0xd0, 0xac, 0x64, 0xad, 0x70, 0x9a, 0xee, 0x2a, 0xdc,
        0x6a, 0x94, 0x84, 0x95, 0xdb, 0xf8, 0xf1, 0xec, 0xd8, 0x4b, 0x3a, 0x57, 0xed, 0x3a, 0x5b,
        0xc6, 0x1a, 0x65, 0xa2, 0x64, 0xc0, 0x54, 0x9d, 0x24, 0x2e, 0x8d, 0xbe, 0x98, 0xbb, 0x1e,
        0x99, 0x1f, 0x0f, 0xdf, 0x1b, 0xfb, 0xbb, 0x34, 0x6a, 0xb1, 0x8b, 0x3a, 0x1b, 0xbe, 0x7a,
        0x89, 0x9b, 0x3a, 0x2e, 0xe4, 0x5d, 0xd0, 0x99, 0xb8, 0xe1, 0x63, 0x54, 0xbf, 0xcd, 0xde,
        0xfa, 0x3f, 0x96, 0xf9, 0x54, 0x69, 0x7f, 0xbe, 0xa4, 0x80, 0x34, 0x9b, 0x0b, 0x49, 0x4d,
        0x02, 0x0b, 0x4f, 0xb3, 0xf5, 0x4c, 0x38, 0x06, 0xe9, 0x31, 0xdb, 0xa6, 0xc1, 0x6c, 0xe5,
        0x26, 0x85, 0x61, 0xc5, 0x6e, 0xae, 0x39, 0x32, 0x2a, 0xc2, 0x6c, 0xcb, 0x15, 0x0b, 0x26,
        0x26, 0x24, 0xae, 0xf0, 0x4e, 0xc4, 0xf0, 0x5f, 0x6e, 0x28, 0x0c, 0x40, 0xcf, 0x86, 0x71,
        0xfe, 0x7e, 0xf3, 0x31, 0xea, 0x4f, 0x6b, 0xad, 0x46, 0x2f, 0x02, 0x03, 0x01, 0x00, 0x01,
    ];

    const ED448_OID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x71];
    const SECP521R1_OID: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
    const ECDSA_WITH_SHA256_OID: &[u8] =
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    const ECDSA_WITH_SHA384_OID: &[u8] =
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
    const SHA256_WITH_RSA_OID: &[u8] =
        &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    /// An OID the door does not interpret, used only to pad a fixture to a size.
    const PAD_OID: &[u8] = &[0x06, 0x03, 0x2a, 0x03, 0x04];

    /// One DER TLV with the shortest definite length form for `content`.
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let n = content.len();
        let mut out = vec![tag];
        if n < 0x80 {
            out.push(n as u8);
        } else if n <= 0xff {
            out.push(0x81);
            out.push(n as u8);
        } else if n <= 0xffff {
            out.push(0x82);
            out.push((n >> 8) as u8);
            out.push(n as u8);
        } else {
            out.push(0x83);
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
            out.push(n as u8);
        }
        out.extend_from_slice(content);
        out
    }

    /// A non-negative INTEGER in its shortest DER form.
    fn uint_der(n: u32) -> Vec<u8> {
        let be = n.to_be_bytes();
        let mut i = 0;
        while i < 3 && be[i] == 0 {
            i += 1;
        }
        let v = &be[i..];
        if v[0] & 0x80 != 0 {
            let mut c = vec![0u8];
            c.extend_from_slice(v);
            tlv(0x02, &c)
        } else {
            tlv(0x02, v)
        }
    }

    /// `Extension ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE,
    /// extnValue OCTET STRING }`. `oid` is the full OID TLV; `value` is the
    /// already-DER-encoded extension value placed inside the OCTET STRING.
    fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
        let mut content = oid.to_vec();
        if critical {
            content.extend_from_slice(&[0x01, 0x01, 0xff]);
        }
        content.extend_from_slice(&tlv(0x04, value));
        tlv(0x30, &content)
    }

    /// A basicConstraints extension. `ca` TRUE writes `01 01 ff`; FALSE writes
    /// an explicit `01 01 00`. `path_len` adds the INTEGER when present.
    fn basic_constraints_ext(ca: bool, path_len: Option<u32>, critical: bool) -> Vec<u8> {
        let mut bc = Vec::new();
        bc.extend_from_slice(&[0x01, 0x01, if ca { 0xff } else { 0x00 }]);
        if let Some(n) = path_len {
            bc.extend_from_slice(&uint_der(n));
        }
        extension(&[0x06, 0x03, 0x55, 0x1d, 0x13], critical, &tlv(0x30, &bc))
    }

    /// A keyUsage extension from raw BIT STRING content (leading unused-bits
    /// octet included), e.g. `&[0x02, 0x04]` for keyCertSign-only.
    fn key_usage_ext(bits_content: &[u8], critical: bool) -> Vec<u8> {
        extension(&[0x06, 0x03, 0x55, 0x1d, 0x0f], critical, &tlv(0x03, bits_content))
    }

    struct Fixture {
        spki_alg: Vec<u8>,
        key: Vec<u8>,
        sig_alg: Vec<u8>,
        exts: Vec<Vec<u8>>,
        version: Option<u8>,
        serial: u8,
    }

    /// Assembles a complete `Certificate` DER from the fixture parts.
    fn certificate(f: &Fixture) -> Vec<u8> {
        let mut tbs = Vec::new();
        if let Some(v) = f.version {
            tbs.extend_from_slice(&tlv(0xa0, &tlv(0x02, &[v])));
        }
        tbs.extend_from_slice(&tlv(0x02, &[f.serial]));
        tbs.extend_from_slice(&f.sig_alg);
        tbs.extend_from_slice(&tlv(0x30, &[])); // issuer Name (empty)
        let mut validity = tlv(0x17, b"250101000000Z");
        validity.extend_from_slice(&tlv(0x17, b"350101000000Z"));
        tbs.extend_from_slice(&tlv(0x30, &validity));
        tbs.extend_from_slice(&tlv(0x30, &[])); // subject Name (empty)
        let mut spki = f.spki_alg.clone();
        let mut keybits = vec![0x00u8]; // unused-bits octet
        keybits.extend_from_slice(&f.key);
        spki.extend_from_slice(&tlv(0x03, &keybits));
        tbs.extend_from_slice(&tlv(0x30, &spki));
        if !f.exts.is_empty() {
            let mut extseq = Vec::new();
            for e in &f.exts {
                extseq.extend_from_slice(e);
            }
            tbs.extend_from_slice(&tlv(0xa3, &tlv(0x30, &extseq)));
        }
        let mut cert = tlv(0x30, &tbs);
        cert.extend_from_slice(&f.sig_alg);
        // Placeholder signatureValue: install pins by bytes, never verifies it.
        cert.extend_from_slice(&tlv(0x03, &[0x00; 9]));
        tlv(0x30, &cert)
    }

    fn ed25519_fixture(serial: u8, exts: Vec<Vec<u8>>) -> Fixture {
        Fixture {
            spki_alg: tlv(0x30, ED25519_ALGORITHM_OID),
            key: ED25519_PUB.to_vec(),
            sig_alg: tlv(0x30, ED25519_ALGORITHM_OID),
            exts,
            version: Some(2),
            serial,
        }
    }

    /// A genuine Ed25519 CA anchor (basicConstraints CA:TRUE, critical).
    pub(crate) fn ca_anchor(serial: u8) -> Vec<u8> {
        certificate(&ed25519_fixture(serial, vec![basic_constraints_ext(true, None, true)]))
    }

    fn rsa_ca(serial: u8) -> Vec<u8> {
        let mut alg = RSA_ENCRYPTION_OID.to_vec();
        alg.extend_from_slice(&[0x05, 0x00]); // NULL parameters
        certificate(&Fixture {
            spki_alg: tlv(0x30, &alg),
            key: RSA2048_INNER.to_vec(),
            sig_alg: tlv(0x30, SHA256_WITH_RSA_OID),
            exts: vec![basic_constraints_ext(true, None, true)],
            version: Some(2),
            serial,
        })
    }

    fn ec_ca(serial: u8, curve_oid: &[u8], key: &[u8], sig_oid: &[u8]) -> Vec<u8> {
        let mut alg = EC_PUBLIC_KEY_OID.to_vec();
        alg.extend_from_slice(curve_oid);
        certificate(&Fixture {
            spki_alg: tlv(0x30, &alg),
            key: key.to_vec(),
            sig_alg: tlv(0x30, sig_oid),
            exts: vec![basic_constraints_ext(true, None, true)],
            version: Some(2),
            serial,
        })
    }

    /// A genuine CA certificate padded with an unrecognized extension to exactly
    /// `target` bytes, so the size-bound tests exercise a real certificate rather
    /// than a synthetic shape. Converges by adjusting the padding content length.
    fn sized_ca(target: usize) -> Vec<u8> {
        let mut guess = target as isize - 200;
        if guess < 0 {
            guess = 0;
        }
        for _ in 0..32 {
            let pad = extension(PAD_OID, false, &vec![0x41u8; guess as usize]);
            let der = certificate(&ed25519_fixture(
                7,
                vec![basic_constraints_ext(true, None, true), pad],
            ));
            if der.len() == target {
                return der;
            }
            guess += target as isize - der.len() as isize;
            if guess < 0 {
                guess = 0;
            }
        }
        panic!("could not pad a genuine CA fixture to {target} bytes");
    }

    #[test]
    fn an_empty_store_trusts_nothing() {
        let store = TlsTrustStore::new();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        assert_eq!(store.anchor_der(0), None);
    }

    #[test]
    fn a_complete_ed25519_anchor_is_accepted_and_reads_back() {
        let der = ca_anchor(1);
        let mut store = TlsTrustStore::new();
        assert_eq!(store.install(&der, "demo CA"), Ok(0));
        assert_eq!(store.len(), 1);
        assert_eq!(store.anchor_der(0), Some(der.as_slice()));
        assert_eq!(store.anchor_label(0), Some("demo CA"));
    }

    #[test]
    fn a_byte_that_is_not_a_sequence_is_refused() {
        let mut store = TlsTrustStore::new();
        assert_eq!(store.install(&[0x02, 0x01, 0x00], "not a cert"), Err(TrustError::NotDerSequence));
        assert_eq!(store.install(&[], "nothing"), Err(TrustError::EmptyAnchor));
        assert!(store.is_empty(), "a refused install must not occupy a slot");
    }

    #[test]
    fn a_truncated_or_extended_anchor_is_refused() {
        let der = ca_anchor(1);
        let mut short = der.clone();
        short.pop();
        let mut long = der.clone();
        long.push(0x00);
        let mut store = TlsTrustStore::new();
        assert_eq!(store.install(&short, "cut"), Err(TrustError::NotDerSequence));
        assert_eq!(store.install(&long, "padded"), Err(TrustError::NotDerSequence));
    }

    #[test]
    fn a_key_this_client_cannot_verify_is_refused_at_the_door() {
        // Genuine certificates that name a key the client has no arithmetic for,
        // so the algorithm is the only thing the door can object to (the key
        // prefilter runs before the CA walk): Ed448, and EC on a curve with no
        // implementation behind it.
        let ed448 = certificate(&Fixture {
            spki_alg: tlv(0x30, ED448_OID),
            key: ED448_PUB.to_vec(),
            sig_alg: tlv(0x30, ED448_OID),
            exts: vec![basic_constraints_ext(true, None, true)],
            version: Some(2),
            serial: 1,
        });
        // `secp521r1` (1.3.132.0.35) beside `ecPublicKey`. The neighbour code
        // point, `secp384r1`, is a curve the client does have arithmetic for and
        // belongs in the accepting test below.
        let mut p521_alg = EC_PUBLIC_KEY_OID.to_vec();
        p521_alg.extend_from_slice(SECP521R1_OID);
        let p521 = certificate(&Fixture {
            spki_alg: tlv(0x30, &p521_alg),
            key: P521_PUB.to_vec(),
            sig_alg: tlv(0x30, ECDSA_WITH_SHA384_OID),
            exts: vec![basic_constraints_ext(true, None, true)],
            version: Some(2),
            serial: 2,
        });
        let mut store = TlsTrustStore::new();
        assert_eq!(store.install(&ed448, "ed448 root"), Err(TrustError::NoVerifiableKey));
        assert_eq!(store.install(&p521, "p521 root"), Err(TrustError::NoVerifiableKey));
        assert!(store.is_empty(), "a refused install must not occupy a slot");
    }

    #[test]
    fn an_rsa_or_ec_root_is_accepted_at_the_door() {
        // The shapes a public HTTPS chain ends on: an RSA root names
        // `rsaEncryption`, and an EC root names `ecPublicKey` with a curve the
        // verifier has arithmetic for -- both P-256 and P-384, since the client
        // advertises `ecdsa_secp384r1_sha384` and a root on that curve is the
        // issuer of most of the chains a browser is asked to accept.
        let rsa = rsa_ca(1);
        let ec = ec_ca(2, PRIME256V1_OID, P256_PUB, ECDSA_WITH_SHA256_OID);
        let ec384 = ec_ca(3, SECP384R1_OID, P384_PUB, ECDSA_WITH_SHA384_OID);
        let mut store = TlsTrustStore::new();
        assert_eq!(store.install(&rsa, "rsa root"), Ok(0));
        assert_eq!(store.install(&ec, "ec root"), Ok(1));
        assert_eq!(store.install(&ec384, "ec p384 root"), Ok(2));
        assert_eq!(store.anchor_der(0), Some(rsa.as_slice()));
    }

    #[test]
    fn a_real_public_root_of_1391_bytes_fits_the_store() {
        // ISRG Root X1 measures 1391 bytes, and the ceiling that used to hold 512
        // could not contain it at all. This is the size the store now has to
        // carry, framed the way that certificate is: a two-byte length header.
        let der = sized_ca(1391);
        assert_eq!(der.len(), 1391);
        let mut store = TlsTrustStore::new();
        assert_eq!(store.install(&der, "isrg-shaped root"), Ok(0));
        assert_eq!(store.anchor_der(0).unwrap().len(), 1391);
    }

    #[test]
    fn a_length_header_that_is_not_the_shortest_form_is_refused() {
        // 0x81 carrying a length below 0x80 is BER rather than DER. The same
        // bytes with a correct header are accepted, so the header is the only
        // thing this case can be objecting to.
        let mut der: Vec<u8> = vec![0x30, 0x81, 0x07];
        der.extend_from_slice(ED25519_ALGORITHM_OID);
        der.resize(10, 0x41);
        let mut store = TlsTrustStore::new();
        assert_eq!(store.install(&der, "ber"), Err(TrustError::NotDerSequence));
        assert_eq!(store.install(&ca_anchor(1), "der"), Ok(0));
    }

    #[test]
    fn an_oversized_anchor_is_refused() {
        // Shape-valid at one byte past what the store can hold, so the size is
        // the only thing the door can be objecting to.
        let der = sized_ca(MAX_ANCHOR_DER_BYTES + 1);
        let mut store = TlsTrustStore::new();
        assert_eq!(store.install(&der, "huge"), Err(TrustError::AnchorTooLarge));
        assert_eq!(check_anchor_shape(&sized_ca(MAX_ANCHOR_DER_BYTES)), Ok(()));
    }

    #[test]
    fn the_store_is_bounded_and_refuses_a_second_copy_of_the_same_key() {
        let mut store = TlsTrustStore::new();
        let first = ca_anchor(1);
        assert_eq!(store.install(&first, "anchor"), Ok(0));
        assert_eq!(
            store.install(&first, "again"),
            Err(TrustError::DuplicateAnchor),
            "installing the same key twice must be named, not silently deduped"
        );
        for i in 1..MAX_TRUSTED_ANCHORS {
            assert_eq!(store.install(&ca_anchor(1 + i as u8), "anchor"), Ok(i));
        }
        assert_eq!(store.len(), MAX_TRUSTED_ANCHORS);
        assert_eq!(store.install(&ca_anchor(9), "one more"), Err(TrustError::StoreFull));
    }

    #[test]
    fn revoking_closes_the_gap_so_a_client_never_stops_early() {
        let mut store = TlsTrustStore::new();
        store.install(&ca_anchor(10), "first").unwrap();
        store.install(&ca_anchor(20), "second").unwrap();
        store.install(&ca_anchor(30), "third").unwrap();
        assert_eq!(store.revoke(0), Ok(()));
        assert_eq!(store.len(), 2);
        assert_eq!(store.anchor_label(0), Some("second"));
        assert_eq!(store.anchor_label(1), Some("third"));
        assert_eq!(store.anchor_label(2), None);
        assert_eq!(store.revoke(2), Err(TrustError::NoAnchorAtIndex));
    }

    #[test]
    fn clearing_returns_the_device_to_trusting_nothing() {
        let mut store = TlsTrustStore::new();
        store.install(&ca_anchor(10), "only").unwrap();
        store.clear();
        assert!(store.is_empty());
        assert_eq!(store.anchor_der(0), None);
    }

    // ---------------------------------------------------------------------
    // New CA-constraint enforcement, driven through the production install path.
    // ---------------------------------------------------------------------

    #[test]
    fn a_ca_false_certificate_is_refused_by_install() {
        let mut store = TlsTrustStore::new();
        // Explicit CA:FALSE end-entity certificate, real key and structure.
        let leaf = certificate(&ed25519_fixture(1, vec![basic_constraints_ext(false, None, true)]));
        assert_eq!(store.install(&leaf, "leaf"), Err(TrustError::NotCaCertificate));
        // An empty basicConstraints SEQUENCE (`30 00`) is CA:FALSE by the DER
        // BOOLEAN default -- also refused, never read as a CA.
        let empty_bc = extension(&[0x06, 0x03, 0x55, 0x1d, 0x13], true, &[0x30, 0x00]);
        let empty = certificate(&ed25519_fixture(2, vec![empty_bc]));
        assert_eq!(store.install(&empty, "empty bc"), Err(TrustError::NotCaCertificate));
        assert!(store.is_empty(), "a refused install must not occupy a slot");

        // Prove the refusal is the CONSTRAINT, not a broken fixture: the same
        // certificate names a verifiable key, and flipping cA to TRUE makes the
        // very same door accept it.
        assert!(names_verifiable_key(&leaf));
        assert_eq!(check_anchor_shape(&leaf), Err(TrustError::NotCaCertificate));
        let ca = certificate(&ed25519_fixture(1, vec![basic_constraints_ext(true, None, true)]));
        assert_eq!(check_anchor_shape(&ca), Ok(()));
        assert_eq!(store.install(&ca, "same key as CA"), Ok(0));
    }

    #[test]
    fn a_certificate_without_basic_constraints_is_refused() {
        let mut store = TlsTrustStore::new();
        // v3 certificate carrying keyUsage but NO basicConstraints: absent is a
        // refusal, never a default.
        let no_bc = certificate(&ed25519_fixture(
            1,
            vec![key_usage_ext(&[0x02, 0x04], true)],
        ));
        assert_eq!(store.install(&no_bc, "no bc"), Err(TrustError::NoBasicConstraints));
        // A v1 certificate with no extensions block at all.
        let v1 = certificate(&Fixture {
            spki_alg: tlv(0x30, ED25519_ALGORITHM_OID),
            key: ED25519_PUB.to_vec(),
            sig_alg: tlv(0x30, ED25519_ALGORITHM_OID),
            exts: vec![],
            version: None,
            serial: 2,
        });
        assert_eq!(store.install(&v1, "v1"), Err(TrustError::NoBasicConstraints));
        assert!(store.is_empty());
        // Control: adding basicConstraints CA:TRUE to the same shape is accepted.
        assert!(names_verifiable_key(&no_bc));
        let with_bc = certificate(&ed25519_fixture(
            1,
            vec![key_usage_ext(&[0x02, 0x04], true), basic_constraints_ext(true, None, true)],
        ));
        assert_eq!(store.install(&with_bc, "with bc"), Ok(0));
    }

    #[test]
    fn key_usage_without_key_cert_sign_is_refused_and_with_it_accepted() {
        let mut store = TlsTrustStore::new();
        // CA:TRUE but keyUsage = digitalSignature only (bit 0): unused=7, 0x80.
        let no_sign = certificate(&ed25519_fixture(
            1,
            vec![basic_constraints_ext(true, None, true), key_usage_ext(&[0x07, 0x80], true)],
        ));
        assert_eq!(store.install(&no_sign, "no certSign"), Err(TrustError::KeyUsageWithoutCertSign));
        // Positive control: keyCertSign set (unused=2, 0x04) is accepted.
        let sign = certificate(&ed25519_fixture(
            2,
            vec![basic_constraints_ext(true, None, true), key_usage_ext(&[0x02, 0x04], true)],
        ));
        assert_eq!(store.install(&sign, "certSign"), Ok(0));
        // A CA with no keyUsage extension at all is accepted (keyUsage optional).
        let no_ku = certificate(&ed25519_fixture(3, vec![basic_constraints_ext(true, None, true)]));
        assert_eq!(store.install(&no_ku, "no ku"), Ok(1));
    }

    #[test]
    fn key_usage_bit_numbering_is_msb_first() {
        let mut store = TlsTrustStore::new();
        // The DER `03 02 02 04` must read as keyCertSign-ONLY and install end to
        // end: content octet 0x02 is the unused-bits count, 0x04 is bit 5.
        let ku_only = certificate(&ed25519_fixture(
            1,
            vec![basic_constraints_ext(true, None, true), key_usage_ext(&[0x02, 0x04], true)],
        ));
        assert_eq!(store.install(&ku_only, "keyCertSign only"), Ok(0));
        // `03 03 07 00 80` is bit 8 (encipherOnly) across two octets, NOT
        // keyCertSign: a set low bit must not be misread as bit 5. Refused.
        let bit8 = certificate(&ed25519_fixture(
            2,
            vec![basic_constraints_ext(true, None, true), key_usage_ext(&[0x07, 0x00, 0x80], true)],
        ));
        assert_eq!(store.install(&bit8, "bit8"), Err(TrustError::KeyUsageWithoutCertSign));
        // Two content octets with exactly seven unused bits: `03 03 07 04 80`
        // carries keyCertSign (bit 5) and encipherOnly (bit 8) -- accepted.
        let two = certificate(&ed25519_fixture(
            3,
            vec![basic_constraints_ext(true, None, true), key_usage_ext(&[0x07, 0x04, 0x80], true)],
        ));
        assert_eq!(store.install(&two, "two octet"), Ok(1));
    }

    #[test]
    fn a_ca_with_path_len_constraint_installs() {
        let mut store = TlsTrustStore::new();
        // Valid pathLenConstraint with CA:TRUE is accepted and recorded on the anchor.
        for (i, n) in [0u32, 1, 3, 256].iter().enumerate() {
            let der = certificate(&ed25519_fixture(
                i as u8 + 1,
                vec![basic_constraints_ext(true, Some(*n), true)],
            ));
            assert_eq!(store.install(&der, "pathLen CA"), Ok(i));
            assert_eq!(store.anchor_path_len(i), Some(Some(*n)));
        }
        assert_eq!(store.anchor_path_len(4), None);

        let mut unconstrained_store = TlsTrustStore::new();
        let unconstrained = certificate(&ed25519_fixture(
            9,
            vec![basic_constraints_ext(true, None, true)],
        ));
        assert_eq!(unconstrained_store.install(&unconstrained, "unconstrained"), Ok(0));
        assert_eq!(unconstrained_store.anchor_path_len(0), Some(None));
    }

    #[test]
    fn malformed_or_duplicate_extensions_are_refused() {
        let mut store = TlsTrustStore::new();
        let bc_oid: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x13];
        let good_bc = basic_constraints_ext(true, None, true);
        let good_ku = key_usage_ext(&[0x02, 0x04], true);

        // Duplicate basicConstraints.
        let dup_bc = certificate(&ed25519_fixture(1, vec![good_bc.clone(), good_bc.clone()]));
        assert_eq!(store.install(&dup_bc, "dup bc"), Err(TrustError::MalformedExtensions));
        // Duplicate keyUsage.
        let dup_ku = certificate(&ed25519_fixture(2, vec![good_bc.clone(), good_ku.clone(), good_ku.clone()]));
        assert_eq!(store.install(&dup_ku, "dup ku"), Err(TrustError::MalformedExtensions));
        // Non-canonical BOOLEAN (0x01) inside basicConstraints.
        let bad_bool = extension(bc_oid, true, &[0x30, 0x03, 0x01, 0x01, 0x01]);
        let bb = certificate(&ed25519_fixture(3, vec![bad_bool]));
        assert_eq!(store.install(&bb, "bad bool"), Err(TrustError::MalformedExtensions));
        // pathLenConstraint present while cA is FALSE.
        let pl_false = extension(bc_oid, true, &[0x30, 0x06, 0x01, 0x01, 0x00, 0x02, 0x01, 0x00]);
        let pf = certificate(&ed25519_fixture(4, vec![pl_false]));
        assert_eq!(store.install(&pf, "pathLen on FALSE"), Err(TrustError::MalformedExtensions));
        // Negative pathLenConstraint (top bit set) with cA TRUE.
        let neg = extension(bc_oid, true, &[0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0xff]);
        let ng = certificate(&ed25519_fixture(5, vec![neg]));
        assert_eq!(store.install(&ng, "negative pathLen"), Err(TrustError::MalformedExtensions));
        // pathLenConstraint wider than four bytes.
        let wide = extension(bc_oid, true, &[0x30, 0x0a, 0x01, 0x01, 0xff, 0x02, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00]);
        let wd = certificate(&ed25519_fixture(6, vec![wide]));
        assert_eq!(store.install(&wd, "wide pathLen"), Err(TrustError::MalformedExtensions));
        // keyUsage with non-zero unused trailing bits (unused=2 but low bits set).
        let dirty = certificate(&ed25519_fixture(7, vec![good_bc.clone(), key_usage_ext(&[0x02, 0x05], true)]));
        assert_eq!(store.install(&dirty, "dirty unused bits"), Err(TrustError::MalformedExtensions));
        // keyUsage with two content octets but unused != 7.
        let two_bad = certificate(&ed25519_fixture(8, vec![good_bc.clone(), key_usage_ext(&[0x00, 0x04, 0x00], true)]));
        assert_eq!(store.install(&two_bad, "two octet unused0"), Err(TrustError::MalformedExtensions));
        // Truncated extnValue: OCTET STRING declares 8 bytes but carries 3.
        let trunc = extension(bc_oid, true, &[0x04, 0x08, 0x30, 0x03, 0x01]);
        let tr = certificate(&ed25519_fixture(9, vec![trunc]));
        assert_eq!(store.install(&tr, "truncated extnValue"), Err(TrustError::MalformedExtensions));
        // An extension that is not a SEQUENCE.
        let not_seq = certificate(&ed25519_fixture(10, vec![tlv(0x04, &[0x01, 0x02, 0x03])]));
        assert_eq!(store.install(&not_seq, "not a sequence"), Err(TrustError::MalformedExtensions));
        assert!(store.is_empty(), "every malformed install must be refused without a slot");

        // Control: the well-formed extensions these surgeries corrupt do install.
        let good = certificate(&ed25519_fixture(11, vec![good_bc, good_ku]));
        assert_eq!(store.install(&good, "well formed"), Ok(0));
    }

    #[test]
    fn a_genuine_ca_anchor_installs_reports_and_revokes() {
        // Positive control on the production global store the console uses. All
        // state assertions are made under one held lock so a sibling test cannot
        // mutate the store mid-check; report_at_boot re-acquires the lock, so it
        // is called with the guard dropped.
        let der = ca_anchor(42);
        let der2 = ca_anchor(43);
        {
            let mut store = TLS_TRUST_STORE.lock();
            store.clear();
            assert_eq!(store.install(&der, "boot CA"), Ok(0));
            assert_eq!(store.len(), 1);
            assert_eq!(store.anchor_der(0), Some(der.as_slice()));
            assert_eq!(store.anchor_label(0), Some("boot CA"));
            assert_eq!(store.install(&der2, "second CA"), Ok(1));
            assert_eq!(store.revoke(0), Ok(()));
            assert_eq!(store.len(), 1);
            assert_eq!(store.anchor_label(0), Some("second CA"));
            assert_eq!(store.anchor_der(0), Some(der2.as_slice()));
            store.clear();
        }
        report_at_boot(); // empty-store branch
        {
            let mut store = TLS_TRUST_STORE.lock();
            store.clear();
            assert_eq!(store.install(&der, "boot CA"), Ok(0));
        }
        report_at_boot(); // populated-store branch
        TLS_TRUST_STORE.lock().clear();
    }

    // ---------------------------------------------------------------------
    // The durable anchor store: the journal record, the whole-set restore
    // discipline, and what the provisioning acts report about persistence.
    // ---------------------------------------------------------------------

    /// Builds a committed-record image by hand, so a test can carry an entry
    /// the install door would itself refuse (a CA:FALSE anchor, a duplicate, a
    /// label that is not text) and prove the restore refuses the whole set.
    fn record_of(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut image = vec![0u8; TLS_ANCHOR_HEADER];
        image[..4].copy_from_slice(&TLS_ANCHOR_MAGIC);
        image[4] = TLS_ANCHOR_VERSION;
        image[5] = entries.len() as u8;
        image[6] = 0;
        for (der, label) in entries {
            image.push((der.len() & 0xff) as u8);
            image.push((der.len() >> 8) as u8);
            image.push(label.len() as u8);
            image.extend_from_slice(der);
            image.extend_from_slice(label);
        }
        image
    }

    #[test]
    fn the_committed_record_round_trips_the_whole_set() {
        let mut store = TlsTrustStore::new();
        let first = ca_anchor(11);
        let second = certificate(&ed25519_fixture(
            12,
            vec![basic_constraints_ext(true, Some(2), true)],
        ));
        assert_eq!(store.install(&first, "first CA"), Ok(0));
        assert_eq!(store.install(&second, "second CA"), Ok(1));

        let image = store.journal_image();
        // The header is honest about what it carries.
        assert_eq!(&image[..4], &TLS_ANCHOR_MAGIC);
        assert_eq!(image[4], TLS_ANCHOR_VERSION);
        assert_eq!(image[5] as usize, 2);
        assert_eq!(image[6], 0);

        let mut restored = TlsTrustStore::new();
        assert_eq!(restored.restore_from_image(&image), Ok(2));
        assert_eq!(restored.len(), 2);
        assert_eq!(restored.anchor_der(0), Some(first.as_slice()));
        assert_eq!(restored.anchor_label(0), Some("first CA"));
        assert_eq!(restored.anchor_der(1), Some(second.as_slice()));
        assert_eq!(restored.anchor_label(1), Some("second CA"));
        // The pathLenConstraint was NOT carried in the record; it was
        // re-derived from the DER bytes by the same door a fresh install walks.
        assert_eq!(restored.anchor_path_len(0), Some(None));
        assert_eq!(restored.anchor_path_len(1), Some(Some(2)));
    }

    #[test]
    fn a_malformed_committed_record_refuses_the_whole_set() {
        let good_a = ca_anchor(21);
        let good_b = ca_anchor(22);
        let image = record_of(&[(&good_a, b"a"), (&good_b, b"b")]);
        assert_eq!(image.len(), TLS_ANCHOR_HEADER + 2 * (3 + good_a.len() + 1));

        let mut truncated_header = image.clone();
        truncated_header.truncate(4);
        let mut bad_magic = image.clone();
        bad_magic[0] = b'X';
        let mut bad_version = image.clone();
        bad_version[4] = 2;
        let mut too_many = image.clone();
        too_many[5] = (MAX_TRUSTED_ANCHORS + 1) as u8;
        let mut dirty_reserved = image.clone();
        dirty_reserved[6] = 1;
        let mut truncated_entry = image.clone();
        truncated_entry.truncate(image.len() - 4);
        let mut trailing = image.clone();
        trailing.push(0x00);
        // The first entry starts at offset TLS_ANCHOR_HEADER (7): its der_len
        // is the u16 at offsets 7..9, its label_len byte at offset 9. Zero the
        // der_len, and set an oversized value past the store's bound.
        let mut zero_der = image.clone();
        zero_der[7] = 0;
        zero_der[8] = 0;
        let mut oversized_der = image.clone();
        oversized_der[7] = 0x09;
        oversized_der[8] = 0x09; // 2313 > MAX_ANCHOR_DER_BYTES
        // The first entry's label_len byte sits at offset 9.
        let mut oversized_label = image.clone();
        oversized_label[9] = (ANCHOR_LABEL_BYTES + 1) as u8;

        for (name, bad) in [
            ("truncated header", truncated_header),
            ("bad magic", bad_magic),
            ("bad version", bad_version),
            ("count past the store", too_many),
            ("dirty reserved byte", dirty_reserved),
            ("truncated entry", truncated_entry),
            ("trailing bytes", trailing),
            ("zero-length anchor", zero_der),
            ("oversized anchor", oversized_der),
            ("oversized label", oversized_label),
        ] {
            // A store that already holds something must keep it on refusal:
            // the whole set is refused, never a partial restore over live state.
            let mut store = TlsTrustStore::new();
            store.install(&ca_anchor(99), "keep me").unwrap();
            assert!(
                store.restore_from_image(&bad).is_err(),
                "a record with {name} must be refused"
            );
            assert_eq!(store.len(), 1, "a refused record must not touch the store ({name})");
            assert_eq!(store.anchor_label(0), Some("keep me"));
        }
    }

    #[test]
    fn an_entry_that_fails_the_install_door_refuses_the_whole_set() {
        // A genuine CA followed by a CA:FALSE leaf: the leaf could never anchor
        // a chain, and a registry that half-loaded would carry the leaf's
        // absence as silence. The whole record is refused.
        let good = ca_anchor(41);
        let leaf = certificate(&ed25519_fixture(5, vec![basic_constraints_ext(false, None, true)]));
        let mut store = TlsTrustStore::new();
        assert!(store.restore_from_image(&record_of(&[(&good, b"g"), (&leaf, b"l")])).is_err());
        assert!(store.is_empty(), "a door-failing entry must not land beside good ones");

        // The same anchor twice: the duplicate invariant a fresh install runs.
        let mut dup = TlsTrustStore::new();
        assert!(dup.restore_from_image(&record_of(&[(&good, b"g"), (&good, b"again")])).is_err());
        assert!(dup.is_empty());

        // A label that is not text: the install path takes labels from console
        // lines and refuses a provisioning label that is not text, so a record
        // carrying raw non-UTF-8 label bytes is refused, not laundered.
        let mut bad_label = record_of(&[(&good, b"g")]);
        let label_at = TLS_ANCHOR_HEADER + 3 + good.len();
        bad_label[label_at] = 0xff;
        let mut laundered = TlsTrustStore::new();
        assert!(laundered.restore_from_image(&bad_label).is_err());
        assert!(laundered.is_empty());

        // Control: the very same record without the bad entry restores.
        let mut clean = TlsTrustStore::new();
        assert_eq!(clean.restore_from_image(&record_of(&[(&good, b"g")])), Ok(1));
    }

    #[test]
    fn the_largest_possible_record_fits_the_journal_slot() {
        // Four anchors at the size bound, plus their labels and framing: the
        // record this store can produce must fit what a journal slot holds, or
        // `commit_kind` would refuse the very store it exists to protect.
        let largest = TLS_ANCHOR_HEADER
            + MAX_TRUSTED_ANCHORS * (3 + MAX_ANCHOR_DER_BYTES + ANCHOR_LABEL_BYTES);
        assert!(
            largest <= crate::storage::persistent::PAYLOAD_CAPACITY,
            "the largest anchor record ({largest} bytes) does not fit a journal slot"
        );
    }

    #[test]
    fn provisioning_reports_the_persistence_it_got() {
        // The host-test world binds no journal device, so the commit is refused
        // and the outcome says so -- while the RAM act still took effect. This
        // is the graceful single-disk path, exercised without a disk.
        let mut store = TlsTrustStore::new();
        let der = ca_anchor(31);
        let (position, outcome) = install_and_persist(&mut store, &der, "prov CA").unwrap();
        assert_eq!(position, 0);
        assert!(
            !outcome.is_durable(),
            "no journal device is bound in a host test, so nothing is durable"
        );
        assert_eq!(store.len(), 1, "a refused commit must not withdraw the RAM install");

        let outcome = revoke_and_persist(&mut store, 0).unwrap();
        assert!(!outcome.is_durable());
        assert!(store.is_empty(), "the withdrawal takes effect in RAM now");
    }

    #[test]
    fn persistence_failure_reasons_name_their_causes() {
        use crate::storage::persistent::PersistentError;
        let boot = persistence_failure_reason(PersistentError::BootDeviceProtected);
        assert!(
            boot.contains("boot guard"),
            "the boot-device refusal must name the boot guard: {boot}"
        );
        let unavailable = persistence_failure_reason(PersistentError::Unavailable);
        assert!(unavailable.contains("no journal device"), "{unavailable}");
        let io = persistence_failure_reason(PersistentError::Io);
        assert!(io.contains("failed the write"), "{io}");
    }

    #[test]
    fn the_boot_restore_reports_the_same_outcome_twice() {
        // The restore is once per boot and idempotent: a second call reports
        // the same outcome and does not touch the store again. In the host
        // test no journal device is bound, so the outcome is Absent either way
        // -- the assertion is the stability, not the variant.
        let first = restore_committed_anchors();
        let second = restore_committed_anchors();
        assert!(first.is_some() && second.is_some());
        assert_eq!(first, second, "the restore is once per boot; the outcome is stable");
    }
}
