// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Boot-image trust resolution (shared core): the update trust roots, the
//! signed boot-integrity metadata pair and the cross-boot generation floor.
//!
//! # WHAT THIS MODULE IS
//!
//! The architecture-neutral half of the x86 boot-integrity integration
//! (`kernel/src/crypto/signature_envelope.rs` + `kernel/src/package/revocation.rs`
//! + `kernel/src/storage/verified.rs`), reduced to what the BootImage
//! artifact class needs and re-homed on the VFS snapshot carrier:
//!
//! * the **update trust store** -- the Ed25519 update publisher keys (the
//!   `UTK1` record image), the post-quantum update roots (the `PQT2`/`PQT1`
//!   record image) and the revocation view taken from the `RVK1` CRL image
//!   the device already journals on kind 2;
//! * the **device-owned boot-image policy** -- a strict hybrid
//!   Ed25519 + ML-DSA-65 requirement that mirrors the x86
//!   `policy_for(ArtifactClass::BootImage)` enforcement seam exactly: both
//!   signatures must verify, an envelope smuggling any other scheme is
//!   refused (`AlgorithmNotPermitted`), and a missing post-quantum root is
//!   a refusal, never a classical fallback;
//! * the **signed boot-integrity metadata pair** load/verify over bytes the
//!   consuming architecture reads from its own carrier, using the shared
//!   core's `BootMetadata` record format;
//! * the **cross-boot generation floor** anchored on journal kind 12 with
//!   the shared core's `IOBG` record and the same accept-equal / refuse-older
//!   / ratchet-upward-only semantics as x86.
//!
//! # WHY THE CARRIER IS THE VFS SNAPSHOT AND NOT JOURNAL KINDS 9/11
//!
//! On x86 the update trust store lives on journal kind 9 and the
//! post-quantum roots on kind 11. On AArch64 kind 9 is NOT free: the kernel's
//! own journal selftest (`kernel-aarch64/src/storage.rs`) commits an
//! 8-byte generation counter to kind 9 on EVERY boot, so a `UTK1` record
//! written there is shadowed by the next boot's selftest record before any
//! consumer can read it -- `load_latest_kind` returns only the newest record
//! of a kind. The record BYTES are unchanged (the `UTK1`/`PQT2` grammars are
//! byte-identical to x86's, and the host unit tests decode the same fixtures
//! the x86 tests use); only the carrier moves: the images persist as VFS
//! snapshot nodes (journal kind 4, DTA1) under `/data/provision/`, written
//! through the same `create_file` path every other durable VFS node uses.
//! Revocation needs no new carrier at all: the `RVK1` CRL on journal kind 2
//! is layout-identical to x86's and already has a production writer, so the
//! seed reads it read-only.
//!
//! # WHAT IS NOT CLAIMED
//!
//! No hardware trust of any kind. The anchor is the kernel image plus the
//! owner-installed update trust roots -- the same software-trusted prototype
//! boundary every other line in this module's x86 sibling states. The
//! generation floor is a keyed-MAC journal record: software-trusted replay
//! refusal against rollback and tampering of the metadata pair. Nothing here
//! is hardware secure boot or measured boot.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::{vec, vec::Vec};
use spin::Mutex;

use interos_pqc::{
    mldsa::{ml_dsa_65_verify, PublicKey},
    ProtectionLevel, ProtectionReport, SignatureEnvelope, SignatureError, SignaturePolicy,
    SignatureVerifier, DIGEST_LEN, KEY_ID_LEN,
};

use crate::crypto::{Sha256, SHA256_DIGEST_LENGTH};
use crate::storage::persistent::{self, PersistentError};

// WHY these are re-exported: the consuming kernels reach the post-quantum
// types through the core (one dependency, not two) -- the console verbs name
// an algorithm and a key length when they open a trust-root transfer, and
// this module's own signatures name them throughout.
pub use interos_pqc::{ML_DSA_65_PUBLIC_KEY_LEN, SignatureAlgorithm};
use crate::storage::verified::{
    compare_boot_generation, decode_boot_generation_floor, encode_boot_generation_floor,
    ratcheted_boot_generation, BootGenerationVerdict, BootMetadata, BootMetadataPolicyToken,
    BootMetadataRefusal,
};

// ---------------------------------------------------------------------------
// Carrier paths and read windows
// ---------------------------------------------------------------------------

/// The VFS path of the update publisher trust image (the `UTK1` record bytes).
pub const UPDATE_TRUST_PATH: &str = "/data/provision/update.trust";

/// The VFS path of the post-quantum trust-root image (the `PQT2`/`PQT1` record bytes).
pub const PQ_ROOTS_PATH: &str = "/data/provision/update.pqroots";

/// The VFS path of the canonical signed boot-integrity record.
pub const BOOT_METADATA_RECORD_PATH: &str = "/data/provision/boot.metadata";

/// The VFS path of the signature envelope over the record.
pub const BOOT_METADATA_ENVELOPE_PATH: &str = "/data/provision/boot.metadata.env";

/// The most record bytes the boot path reads. Mirrors x86's window: the
/// record is 52 or 66 bytes by format; the window leaves room without making
/// the read unbounded. A file past the window is refused, not truncated.
pub const BOOT_METADATA_RECORD_WINDOW: usize = 256;

/// The most envelope bytes the boot path reads. Mirrors x86's 8192: the
/// device policy for the boot-image class requires Ed25519 + ML-DSA-65, and
/// that hybrid envelope measures 3485 bytes.
pub const BOOT_METADATA_ENVELOPE_WINDOW: usize = 8192;

// ---------------------------------------------------------------------------
// Record grammars (byte-identical to the x86 encoders/decoders)
// ---------------------------------------------------------------------------

const MAX_PERSISTED_RECORDS: usize = 24;
const TRUST_RECORD_SIZE: usize = 64;
const UPDATE_TRUST_MAGIC: &[u8; 4] = b"UTK1";
const PQ_TRUST_MAGIC: &[u8; 4] = b"PQT1";
const PQ_TRUST_MAGIC_V2: &[u8; 4] = b"PQT2";
const CRL_MAGIC: &[u8; 4] = b"RVK1";
const CRL_RECORD_SIZE: usize = 105;

/// How many post-quantum roots one trust domain may hold (x86's budget).
const MAX_PQ_TRUST_ROOTS: usize = 8;

/// The fixed part of a post-quantum trust-root record: algorithm (2) +
/// key identifier (32) + publisher label (32). The public key follows.
const PQ_TRUST_RECORD_HEADER: usize = 2 + 32 + 32;

/// The largest post-quantum trust-root image this build accepts (x86's bound).
const PQ_TRUST_IMAGE_CAPACITY: usize =
    8 + 2 * MAX_PQ_TRUST_ROOTS * (PQ_TRUST_RECORD_HEADER + 2592);

/// The identifier a post-quantum trust root is stored under: the SHA-256
/// digest of its public key (x86's `pq_key_id`, byte-identical).
pub fn pq_key_id(public_key: &[u8]) -> [u8; SHA256_DIGEST_LENGTH] {
    Sha256::digest(public_key)
}

/// The 32-byte envelope `key_id` (`SHA-256(pubkey)`) for an Ed25519 key.
pub fn key_id_for_ed25519_key(pubkey: &[u8; 32]) -> [u8; SHA256_DIGEST_LENGTH] {
    Sha256::digest(pubkey)
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// A short, stable name for a publisher key (x86's `publisher_fingerprint`:
/// the first 8 key bytes, upper-case hex). WHY the name is derived from the
/// key: the console line that installs an update publisher key names the key,
/// and the identity recorded beside it has to be that key's own.
pub fn publisher_fingerprint(key: &[u8; 32]) -> String {
    let mut out = String::with_capacity(16);
    for byte in key.iter().take(8) {
        push_hex_byte(&mut out, *byte);
    }
    out
}

/// A post-quantum trust root: an ML-DSA public key the owner installed, with
/// the publisher identity recorded alongside it (x86's `PqTrustRoot`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PqTrustRoot {
    /// The algorithm the key belongs to.
    pub algorithm: SignatureAlgorithm,
    /// The public key, exactly as long as the algorithm requires.
    pub public_key: Vec<u8>,
    /// The publisher identity recorded with the key.
    pub publisher: String,
}

/// The durable floor on update-domain admission (x86's `PqAdmissionFloor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PqAdmissionFloor {
    /// No floor record has ever been committed.
    #[default]
    Absent,
    /// A floor record exists and names the minimum protection.
    Set(ProtectionLevel),
    /// A floor record exists but could not be read or decoded: fail closed.
    Corrupt,
}

impl PqAdmissionFloor {
    /// The stable token for the console (x86's `pq_admission_floor_token`).
    pub fn token(self) -> &'static str {
        match self {
            PqAdmissionFloor::Absent => "absent",
            PqAdmissionFloor::Corrupt => "corrupt",
            PqAdmissionFloor::Set(ProtectionLevel::ClassicalOnly) => "classical",
            PqAdmissionFloor::Set(_) => "hybrid",
        }
    }

    /// The floor byte a trust-root image carries (x86's encoder).
    const fn encode(self) -> u8 {
        match self {
            PqAdmissionFloor::Absent
            | PqAdmissionFloor::Set(ProtectionLevel::ClassicalOnly) => 0,
            PqAdmissionFloor::Set(_) | PqAdmissionFloor::Corrupt => 2,
        }
    }

    /// Decodes the floor byte a trust-root image carries (x86's decoder).
    const fn decode(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(PqAdmissionFloor::Set(ProtectionLevel::ClassicalOnly)),
            1 | 2 => Some(PqAdmissionFloor::Set(ProtectionLevel::Hybrid)),
            _ => None,
        }
    }
}

/// Copies `value` into a 32-byte zero-padded slot without splitting a UTF-8
/// code point (x86's `write_fixed_utf8_slot`).
fn write_fixed_utf8_slot(slot: &mut [u8], value: &str) {
    slot.fill(0);
    let bytes = value.as_bytes();
    let mut n = bytes.len().min(32);
    while n > 0 && !value.is_char_boundary(n) {
        n -= 1;
    }
    slot[..n].copy_from_slice(&bytes[..n]);
}

fn push_hex_byte(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push(HEX[(byte >> 4) as usize] as char);
    out.push(HEX[(byte & 0x0f) as usize] as char);
}

/// Renders a digest as lower-case hex for the console (x86's `digest_hex`).
pub fn digest_hex(digest: &[u8; SHA256_DIGEST_LENGTH]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(SHA256_DIGEST_LENGTH * 2);
    for byte in digest.iter() {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// The update trust store
// ---------------------------------------------------------------------------

/// The device's update trust state: the classical update publisher keys, the
/// post-quantum roots of both domains, the revocation view and the admission
/// floor. One process-global instance, seeded once at boot before any
/// verification runs, then read-only for the boot.
#[derive(Debug)]
pub struct UpdateTrustStore {
    /// Update publisher keys the owner installed (x86's `trusted_update_keys`).
    pub trusted_update_keys: BTreeMap<[u8; 32], String>,
    /// Post-quantum roots for application packages (x86's `trusted_pq_keys`).
    pub trusted_pq_keys: BTreeMap<[u8; 32], PqTrustRoot>,
    /// Post-quantum roots for update artifacts (x86's `trusted_update_pq_keys`).
    pub trusted_update_pq_keys: BTreeMap<[u8; 32], PqTrustRoot>,
    /// Key identifiers withdrawn on the CRL (the `RVK1` key records). WHY a
    /// set and not x86's full record map: this seam consumes revocation, it
    /// does not mint it -- the CRL's production writer is the kernel's
    /// publisher trust store on journal kind 2, which this module reads.
    revoked_keys: BTreeMap<[u8; 32], ()>,
    /// The durable admission floor the PQ trust record carries.
    pub pq_admission_floor: PqAdmissionFloor,
}

static UPDATE_TRUST: Mutex<UpdateTrustStore> = Mutex::new(UpdateTrustStore::new_const());

impl UpdateTrustStore {
    /// A const-constructible empty store.
    pub const fn new_const() -> Self {
        Self {
            trusted_update_keys: BTreeMap::new(),
            trusted_pq_keys: BTreeMap::new(),
            trusted_update_pq_keys: BTreeMap::new(),
            revoked_keys: BTreeMap::new(),
            pq_admission_floor: PqAdmissionFloor::Absent,
        }
    }

    /// Whether the device trusts this key to sign an update (x86's
    /// `is_update_key_trusted`: in the store AND not revoked).
    pub fn is_update_key_trusted(&self, key: &[u8; 32]) -> bool {
        self.trusted_update_keys.contains_key(key) && !self.revoked_keys.contains_key(key)
    }

    /// The post-quantum root an update-artifact signature names, only while
    /// it is not revoked (x86's `update_pq_trust_root`).
    pub fn update_pq_trust_root(&self, key_id: &[u8; 32]) -> Option<&PqTrustRoot> {
        if self.revoked_keys.contains_key(key_id) {
            return None;
        }
        self.trusted_update_pq_keys.get(key_id)
    }

    /// Installs an update publisher key and persists the `UTK1` image through
    /// the caller's carrier write. WHY the carrier write is the caller's: the
    /// core owns the record grammar and the trust state; the carrier (a VFS
    /// node on this architecture) is the consuming kernel's to write. The
    /// mutation rolls back when the write refuses, exactly as x86's
    /// `trust_update_key` rolls back on a journal refusal.
    pub fn trust_update_key_with(
        &mut self,
        key: [u8; 32],
        publisher: &str,
        persist: impl FnOnce(&[u8]) -> Result<(), ()>,
    ) -> Result<(), &'static str> {
        if !self.trusted_update_keys.contains_key(&key)
            && self.trusted_update_keys.len() >= MAX_PERSISTED_RECORDS
        {
            return Err("update publisher trust store is full");
        }
        let previous = self.trusted_update_keys.get(&key).cloned();
        self.trusted_update_keys.insert(key, publisher.to_string());
        let image = match encode_update_trust_image(&self.trusted_update_keys) {
            Ok(image) => image,
            Err(()) => {
                self.rollback_update_key(key, previous);
                return Err("the update trust image does not fit its record budget");
            }
        };
        if persist(&image).is_err() {
            self.rollback_update_key(key, previous);
            return Err("failed to persist update publisher trust root");
        }
        Ok(())
    }

    fn rollback_update_key(&mut self, key: [u8; 32], previous: Option<String>) {
        match previous {
            Some(old) => {
                self.trusted_update_keys.insert(key, old);
            }
            None => {
                self.trusted_update_keys.remove(&key);
            }
        }
    }

    /// Installs a post-quantum root in a trust domain, ratchets the admission
    /// floor and persists the `PQT2` image through the caller's carrier write
    /// (x86's `install_pq_trust_root`, carrier-swapped).
    pub fn trust_pq_key_with(
        &mut self,
        update_domain: bool,
        algorithm: SignatureAlgorithm,
        public_key: &[u8],
        publisher: &str,
        persist: impl FnOnce(&[u8]) -> Result<(), ()>,
    ) -> Result<(), &'static str> {
        let expected = match algorithm {
            SignatureAlgorithm::MlDsa65 => ML_DSA_65_PUBLIC_KEY_LEN,
            // WHY 2592 spelled here: the x86 store accepts ML-DSA-87 roots
            // (its verifier implements them); this architecture's boot-image
            // policy requires ML-DSA-65, but a root installed for the other
            // parameter set must still STORE (the envelope that names it is
            // refused at verification, never at provisioning).
            SignatureAlgorithm::MlDsa87 => 2592,
            _ => return Err("only ML-DSA trust roots are supported"),
        };
        if public_key.len() != expected {
            return Err("post-quantum public key has the wrong length");
        }
        if publisher.is_empty() || publisher.len() > 32 {
            return Err("publisher identity exceeds the trust-record slot");
        }
        let key_id = pq_key_id(public_key);
        let previous = if update_domain {
            self.trusted_update_pq_keys.get(&key_id).cloned()
        } else {
            self.trusted_pq_keys.get(&key_id).cloned()
        };
        let previous_floor = self.pq_admission_floor;
        let store = if update_domain {
            &mut self.trusted_update_pq_keys
        } else {
            &mut self.trusted_pq_keys
        };
        if !store.contains_key(&key_id) && store.len() >= MAX_PQ_TRUST_ROOTS {
            return Err("post-quantum trust store is full");
        }
        store.insert(
            key_id,
            PqTrustRoot {
                algorithm,
                public_key: public_key.to_vec(),
                publisher: publisher.to_string(),
            },
        );
        // WHY the floor ratchets with the root: provisioning a
        // post-quantum root is the owner's act that moves this device to
        // hybrid admission, and the ratchet is upward-only (x86 semantics).
        if !matches!(
            self.pq_admission_floor,
            PqAdmissionFloor::Corrupt
                | PqAdmissionFloor::Set(ProtectionLevel::Hybrid)
                | PqAdmissionFloor::Set(ProtectionLevel::PostQuantumOnly)
        ) {
            self.pq_admission_floor = PqAdmissionFloor::Set(ProtectionLevel::Hybrid);
        }
        let image = match encode_pq_trust_image(
            &self.trusted_pq_keys,
            &self.trusted_update_pq_keys,
            self.pq_admission_floor,
        ) {
            Ok(image) => image,
            Err(()) => {
                if update_domain {
                    match previous {
                        Some(old) => {
                            self.trusted_update_pq_keys.insert(key_id, old);
                        }
                        None => {
                            self.trusted_update_pq_keys.remove(&key_id);
                        }
                    }
                } else {
                    match previous {
                        Some(old) => {
                            self.trusted_pq_keys.insert(key_id, old);
                        }
                        None => {
                            self.trusted_pq_keys.remove(&key_id);
                        }
                    }
                }
                self.pq_admission_floor = previous_floor;
                return Err("the post-quantum trust image does not fit its record budget");
            }
        };
        if persist(&image).is_err() {
            if update_domain {
                match previous {
                    Some(old) => {
                        self.trusted_update_pq_keys.insert(key_id, old);
                    }
                    None => {
                        self.trusted_update_pq_keys.remove(&key_id);
                    }
                }
            } else {
                match previous {
                    Some(old) => {
                        self.trusted_pq_keys.insert(key_id, old);
                    }
                    None => {
                        self.trusted_pq_keys.remove(&key_id);
                    }
                }
            }
            self.pq_admission_floor = previous_floor;
            return Err("failed to persist post-quantum trust root");
        }
        Ok(())
    }

    /// Installs restored state from decoded images (the boot seed path).
    fn install_seeded(
        &mut self,
        update_keys: Option<BTreeMap<[u8; 32], String>>,
        pq_package: Option<BTreeMap<[u8; 32], PqTrustRoot>>,
        pq_update: Option<BTreeMap<[u8; 32], PqTrustRoot>>,
        floor: Option<PqAdmissionFloor>,
        revoked: Option<Vec<[u8; 32]>>,
    ) {
        if let Some(keys) = update_keys {
            self.trusted_update_keys = keys;
        }
        if let Some(keys) = pq_package {
            self.trusted_pq_keys = keys;
        }
        if let Some(keys) = pq_update {
            self.trusted_update_pq_keys = keys;
        }
        if let Some(floor) = floor {
            self.pq_admission_floor = floor;
        }
        if let Some(revoked) = revoked {
            self.revoked_keys = revoked.into_iter().map(|key| (key, ())).collect();
        }
    }
}

/// Encodes the `UTK1` update-trust image (x86's `persist_trusted_update_keys`
/// layout: magic, count, then 32-byte key + 32-byte zero-padded publisher).
pub fn encode_update_trust_image(
    keys: &BTreeMap<[u8; 32], String>,
) -> Result<Vec<u8>, ()> {
    if keys.len() > MAX_PERSISTED_RECORDS {
        return Err(());
    }
    let mut buf = vec![0u8; 5 + MAX_PERSISTED_RECORDS * TRUST_RECORD_SIZE];
    buf[0..4].copy_from_slice(UPDATE_TRUST_MAGIC);
    buf[4] = keys.len() as u8;
    let mut pos = 5usize;
    for (key, publisher) in keys.iter() {
        buf[pos..pos + 32].copy_from_slice(key);
        pos += 32;
        write_fixed_utf8_slot(&mut buf[pos..pos + 32], publisher);
        pos += 32;
    }
    buf.truncate(pos);
    Ok(buf)
}

/// Decodes a `UTK1` image with x86's exact grammar (magic, count bound,
/// exact record size, UTF-8 publisher slot, no trailing bytes).
pub fn decode_update_trust_image(bytes: &[u8]) -> Result<BTreeMap<[u8; 32], String>, ()> {
    if bytes.len() < 5 || &bytes[..4] != UPDATE_TRUST_MAGIC {
        return Err(());
    }
    let count = bytes[4] as usize;
    if count > MAX_PERSISTED_RECORDS {
        return Err(());
    }
    let mut restored = BTreeMap::new();
    let mut pos = 5usize;
    for _ in 0..count {
        if pos + TRUST_RECORD_SIZE > bytes.len() {
            return Err(());
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes[pos..pos + 32]);
        pos += 32;
        let raw = &bytes[pos..pos + 32];
        let end = raw.iter().position(|b| *b == 0).unwrap_or(32);
        let publisher = core::str::from_utf8(&raw[..end])
            .map_err(|_| ())?
            .to_string();
        pos += 32;
        restored.insert(key, publisher);
    }
    if pos != bytes.len() {
        return Err(());
    }
    Ok(restored)
}

/// Encodes the `PQT2` post-quantum trust image (x86's `pq_trust_image`:
/// magic, both domain counts, the floor byte, a reserved byte, then the
/// package-domain records followed by the update-domain records).
pub fn encode_pq_trust_image(
    package: &BTreeMap<[u8; 32], PqTrustRoot>,
    update: &BTreeMap<[u8; 32], PqTrustRoot>,
    floor: PqAdmissionFloor,
) -> Result<Vec<u8>, ()> {
    if package.len() > MAX_PQ_TRUST_ROOTS || update.len() > MAX_PQ_TRUST_ROOTS {
        return Err(());
    }
    let mut image = Vec::with_capacity(PQ_TRUST_IMAGE_CAPACITY);
    image.extend_from_slice(PQ_TRUST_MAGIC_V2);
    image.push(package.len() as u8);
    image.push(update.len() as u8);
    image.push(floor.encode());
    image.push(0); // reserved
    write_pq_trust_records(&mut image, package)?;
    write_pq_trust_records(&mut image, update)?;
    Ok(image)
}

fn write_pq_trust_records(
    image: &mut Vec<u8>,
    roots: &BTreeMap<[u8; 32], PqTrustRoot>,
) -> Result<(), ()> {
    for (key_id, root) in roots.iter() {
        let alg_id = root.algorithm.id();
        if image.len() + PQ_TRUST_RECORD_HEADER + root.public_key.len() > PQ_TRUST_IMAGE_CAPACITY {
            return Err(());
        }
        image.extend_from_slice(&alg_id.to_le_bytes());
        image.extend_from_slice(key_id);
        write_fixed_utf8_slot(&mut vec_slot(image, 32), &root.publisher);
        image.extend_from_slice(&root.public_key);
    }
    Ok(())
}

// A borrow-free way to write the fixed 32-byte publisher slot: reserve the
// space, fill it in place, and hand the writer a mutable slice.
fn vec_slot(image: &mut Vec<u8>, len: usize) -> &mut [u8] {
    let start = image.len();
    image.resize(start + len, 0);
    &mut image[start..start + len]
}

/// Decodes a post-quantum trust-root image, legacy (`PQT1`) or current
/// (`PQT2`), with x86's exact semantics: a legacy image synthesizes a Hybrid
/// floor from the roots it holds, a `PQT2` image carries the floor byte, and
/// every record is bounds-checked with no trailing bytes.
pub fn decode_pq_trust_image(
    bytes: &[u8],
) -> Result<(BTreeMap<[u8; 32], PqTrustRoot>, BTreeMap<[u8; 32], PqTrustRoot>, PqAdmissionFloor), ()> {
    let (header_len, legacy) = if bytes.len() >= 8 && &bytes[..4] == PQ_TRUST_MAGIC_V2 {
        (8usize, false)
    } else if bytes.len() >= 6 && &bytes[..4] == PQ_TRUST_MAGIC {
        (6usize, true)
    } else {
        return Err(());
    };
    let package_count = bytes[4] as usize;
    let update_count = bytes[5] as usize;
    if package_count > MAX_PQ_TRUST_ROOTS || update_count > MAX_PQ_TRUST_ROOTS {
        return Err(());
    }
    let floor = if legacy {
        if package_count + update_count > 0 {
            PqAdmissionFloor::Set(ProtectionLevel::Hybrid)
        } else {
            PqAdmissionFloor::Absent
        }
    } else {
        PqAdmissionFloor::decode(bytes[6]).ok_or(())?
    };
    let mut package = BTreeMap::new();
    let mut update = BTreeMap::new();
    let mut pos = header_len;
    for (count, target) in [(package_count, &mut package), (update_count, &mut update)] {
        for _ in 0..count {
            let Some((key_id, root, consumed)) = decode_pq_trust_record(&bytes[pos..]) else {
                return Err(());
            };
            pos += consumed;
            target.insert(key_id, root);
        }
    }
    if pos != bytes.len() {
        return Err(());
    }
    Ok((package, update, floor))
}

fn decode_pq_trust_record(bytes: &[u8]) -> Option<([u8; 32], PqTrustRoot, usize)> {
    if bytes.len() < PQ_TRUST_RECORD_HEADER {
        return None;
    }
    let algorithm = SignatureAlgorithm::from_id(u16::from_le_bytes([bytes[0], bytes[1]]))?;
    let expected = match algorithm {
        SignatureAlgorithm::MlDsa65 => ML_DSA_65_PUBLIC_KEY_LEN,
        SignatureAlgorithm::MlDsa87 => 2592,
        _ => return None,
    };
    let mut key_id = [0u8; 32];
    key_id.copy_from_slice(&bytes[2..34]);
    let raw = &bytes[34..66];
    let end = raw.iter().position(|b| *b == 0).unwrap_or(32);
    let publisher = core::str::from_utf8(&raw[..end]).ok()?.to_string();
    let public_key = bytes.get(66..66 + expected)?;
    if public_key.len() != expected {
        return None;
    }
    // WHY the identifier is rechecked here: a root whose bytes do not hash to
    // the identifier it is filed under cannot be trusted to name itself.
    if !constant_time_eq_32(&pq_key_id(public_key), &key_id) {
        return None;
    }
    Some((
        key_id,
        PqTrustRoot {
            algorithm,
            public_key: public_key.to_vec(),
            publisher,
        },
        PQ_TRUST_RECORD_HEADER + expected,
    ))
}

/// Decodes the revoked KEY identifiers from an `RVK1` CRL image with x86's
/// exact grammar (magic, count bound, 105-byte records, exact length). WHY
/// read-only: this seam consumes revocation; the CRL's production writer is
/// the kernel's publisher trust store on journal kind 2, layout-identical to
/// x86's, and a revocation this decoder cannot read leaves the store with no
/// revocation view -- reported, never silent.
pub fn decode_crl_revoked_keys(bytes: &[u8]) -> Result<Vec<[u8; 32]>, ()> {
    if bytes.len() < 5 || &bytes[..4] != CRL_MAGIC {
        return Err(());
    }
    let count = bytes[4] as usize;
    if count > MAX_PERSISTED_RECORDS {
        return Err(());
    }
    let mut keys = Vec::new();
    let mut pos = 5usize;
    for _ in 0..count {
        if pos + CRL_RECORD_SIZE > bytes.len() {
            return Err(());
        }
        let target = &bytes[pos..pos + 32];
        pos += 32;
        let kind = bytes[pos];
        pos += 1;
        pos += 8; // revoked_at_epoch
        pos += 32; // issuer
        pos += 32; // reserved
        if kind & 0x80 != 0 {
            let mut key = [0u8; 32];
            key.copy_from_slice(target);
            keys.push(key);
        }
    }
    if pos != bytes.len() {
        return Err(());
    }
    Ok(keys)
}

// ---------------------------------------------------------------------------
// The device-owned boot-image policy and the envelope verifier
// ---------------------------------------------------------------------------

/// The device-owned enforcement policy for the boot-image class: EXACTLY
/// Ed25519 + ML-DSA-65, required and permitted (the x86
/// `policy_for(ArtifactClass::BootImage)` seam). An envelope that smuggles
/// in any other scheme is refused (`AlgorithmNotPermitted`), and the
/// policy fails closed when no post-quantum root is installed -- a weaker
/// signature is never accepted as a substitute.
pub fn boot_image_policy() -> SignaturePolicy {
    SignaturePolicy::new(
        &[SignatureAlgorithm::Ed25519, SignatureAlgorithm::MlDsa65],
        &[SignatureAlgorithm::Ed25519, SignatureAlgorithm::MlDsa65],
    )
}

/// Why a boot-image envelope was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootImageVerifyError {
    /// The envelope or its signatures failed the device policy.
    Policy(SignatureError),
}

impl BootImageVerifyError {
    /// A short, stable name for the refusal, for the console.
    pub fn name(self) -> &'static str {
        match self {
            BootImageVerifyError::Policy(err) => err.name(),
        }
    }
}

/// The BootImage-class verifier over the core update trust store: strict
/// trust-domain separation (the update domain only), the `key_id` =
/// SHA-256(pubkey) recheck on both domains, and the algorithm-match rule for
/// post-quantum roots (x86's `KernelSignatureVerifier`, BootImage arms).
#[derive(Debug)]
struct BootImageVerifier;

impl SignatureVerifier for BootImageVerifier {
    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        key_id: &[u8; KEY_ID_LEN],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        let store = UPDATE_TRUST.lock();
        match algorithm {
            SignatureAlgorithm::Ed25519 => {
                // WHY the length is checked here: an Ed25519 signature is
                // exactly 64 bytes; anything else is not a signature of this
                // scheme and is refused before the key lookup runs.
                if signature.len() != 64 {
                    return false;
                }
                // WHY the key is looked up by identifier and rehashed: the
                // envelope names the key it was signed with, and a stored key
                // whose bytes do not hash to the named identifier is a record
                // that cannot be trusted to name itself.
                let Some(pubkey) = store
                    .trusted_update_keys
                    .keys()
                    .find(|pubkey| {
                        store.is_update_key_trusted(pubkey)
                            && constant_time_eq_32(&key_id_for_ed25519_key(pubkey), key_id)
                    })
                    .copied()
                else {
                    return false;
                };
                let Ok(verifying_key) =
                    ed25519_dalek::VerifyingKey::from_bytes(&pubkey)
                else {
                    return false;
                };
                let Ok(sig) = ed25519_dalek::Signature::from_slice(signature) else {
                    return false;
                };
                verifying_key.verify_strict(message, &sig).is_ok()
            }
            SignatureAlgorithm::MlDsa65 => {
                let Some(root) = store.update_pq_trust_root(key_id) else {
                    return false;
                };
                if root.algorithm != SignatureAlgorithm::MlDsa65 {
                    return false;
                }
                // WHY the identifier is checked again here: the store is keyed
                // by the identifier, but a root whose bytes do not hash to the
                // identifier it is filed under cannot be trusted to name
                // itself (x86's recheck).
                if !constant_time_eq_32(&pq_key_id(&root.public_key), key_id) {
                    return false;
                }
                let Ok(bytes): Result<[u8; ML_DSA_65_PUBLIC_KEY_LEN], _> =
                    root.public_key.as_slice().try_into()
                else {
                    return false;
                };
                let public_key = PublicKey::<ML_DSA_65_PUBLIC_KEY_LEN>::from_bytes(bytes);
                ml_dsa_65_verify(&public_key, message, &[], signature)
            }
            // SLH-DSA and ECDSA are not implemented in this kernel build and
            // must fail closed without falling back to Ed25519 (x86 semantics;
            // the strict policy refuses them at the permitted-set gate anyway).
            SignatureAlgorithm::SlhDsa128s | SignatureAlgorithm::EcdsaP256Sha256 => false,
            SignatureAlgorithm::MlDsa87 => {
                // WHY this arm exists even though the boot-image policy does
                // not permit ML-DSA-87: the verifier must answer EVERY
                // algorithm an envelope names with the truth about this
                // build. A root installed for ML-DSA-87 verifies here exactly
                // as x86's does; the boot-image POLICY is what refuses an
                // ML-DSA-87 envelope (AlgorithmNotPermitted), never this arm.
                let Some(root) = store.update_pq_trust_root(key_id) else {
                    return false;
                };
                if root.algorithm != SignatureAlgorithm::MlDsa87 {
                    return false;
                }
                if !constant_time_eq_32(&pq_key_id(&root.public_key), key_id) {
                    return false;
                }
                if root.public_key.len() != 2592 {
                    return false;
                }
                interos_pqc::mldsa::ml_dsa_87_verify(
                    &PublicKey::<2592>::from_bytes(
                        root.public_key
                            .as_slice()
                            .try_into()
                            .unwrap_or([0u8; 2592]),
                    ),
                    message,
                    &[],
                    signature,
                )
            }
        }
    }
}

/// Verifies `envelope` against the device-owned boot-image policy over
/// SHA-256 `expected_digest` of the payload (x86's
/// `verify_envelope(ArtifactClass::BootImage, ...)` semantics).
pub fn verify_boot_image_envelope(
    envelope: &SignatureEnvelope,
    expected_digest: &[u8; DIGEST_LEN],
) -> Result<ProtectionReport, BootImageVerifyError> {
    let policy = boot_image_policy();
    policy
        .verify(envelope, expected_digest, &BootImageVerifier)
        .map_err(BootImageVerifyError::Policy)
}

// ---------------------------------------------------------------------------
// The signed boot-integrity metadata pair: load, classify, verify
// ---------------------------------------------------------------------------

/// Why the device holds no verifiable signed boot-integrity metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMetadataAbsentReason {
    /// Both files are absent: the device was never provisioned with signed
    /// metadata, and the kernel's own self-provisioning stands.
    FilesAbsent,
    /// The storage layer cannot answer at all. WHY this is absence and not a
    /// refusal: refusing here would brick a device that simply has no
    /// readable storage -- missing metadata must never brick.
    StorageUnavailable,
}

impl BootMetadataAbsentReason {
    /// A stable description for the console.
    pub fn describe(self) -> &'static str {
        match self {
            BootMetadataAbsentReason::FilesAbsent => "both files are absent",
            BootMetadataAbsentReason::StorageUnavailable => {
                "the data storage could not be read"
            }
        }
    }
}

/// Why present signed boot-integrity metadata was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMetadataLoadRefusal {
    /// The record file is absent while the envelope file is present.
    RecordFileAbsent,
    /// The envelope file is absent while the record file is present.
    EnvelopeFileAbsent,
    /// The record file could not be read; the detail names why.
    RecordUnreadable(&'static str),
    /// The envelope file could not be read; the detail names why.
    EnvelopeUnreadable(&'static str),
    /// The record bytes are not a canonical record; the detail names why.
    RecordMalformed(&'static str),
    /// The envelope bytes are not a signature envelope; the detail names why.
    EnvelopeMalformed(&'static str),
    /// The envelope did not verify against the device's update trust roots;
    /// the detail names why.
    SignatureRefused(&'static str),
}

impl BootMetadataLoadRefusal {
    /// A stable description for the console.
    pub fn describe(self) -> &'static str {
        match self {
            BootMetadataLoadRefusal::RecordFileAbsent => {
                "the record file is absent while the envelope file is present"
            }
            BootMetadataLoadRefusal::EnvelopeFileAbsent => {
                "the envelope file is absent while the record file is present"
            }
            BootMetadataLoadRefusal::RecordUnreadable(_) => "the record file could not be read",
            BootMetadataLoadRefusal::EnvelopeUnreadable(_) => {
                "the envelope file could not be read"
            }
            BootMetadataLoadRefusal::RecordMalformed(_) => {
                "the record bytes are not a canonical boot-integrity record"
            }
            BootMetadataLoadRefusal::EnvelopeMalformed(_) => {
                "the envelope bytes are not a signature envelope"
            }
            BootMetadataLoadRefusal::SignatureRefused(_) => {
                "the envelope did not verify against the device's update trust roots"
            }
        }
    }

    /// The description and the specific reason as one console-ready string.
    pub fn describe_with_detail(self) -> String {
        match self {
            BootMetadataLoadRefusal::RecordUnreadable(detail)
            | BootMetadataLoadRefusal::EnvelopeUnreadable(detail)
            | BootMetadataLoadRefusal::RecordMalformed(detail)
            | BootMetadataLoadRefusal::EnvelopeMalformed(detail)
            | BootMetadataLoadRefusal::SignatureRefused(detail) => {
                format!("{} ({})", self.describe(), detail)
            }
            BootMetadataLoadRefusal::RecordFileAbsent
            | BootMetadataLoadRefusal::EnvelopeFileAbsent => self.describe().to_string(),
        }
    }
}

/// A signed boot-integrity record that verified on this boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedBootMetadata {
    /// The canonical record the envelope covers.
    pub record: BootMetadata,
    /// The protection the verified envelope established (hybrid classical
    /// and post-quantum under the device-owned boot-image policy).
    pub protection: ProtectionLevel,
}

/// What the signed boot-integrity metadata pair did on this boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMetadataOutcome {
    /// The device holds no verifiable signed metadata; the kernel's own
    /// self-provisioning stands.
    Absent(BootMetadataAbsentReason),
    /// The pair verified: the envelope's signatures checked against the
    /// device's update trust roots and the record parsed.
    Verified(SignedBootMetadata),
    /// The pair is present but could not be verified; the boot path decides
    /// what that means.
    Refused(BootMetadataLoadRefusal),
}

/// Verifies the signed boot-integrity metadata pair from its bytes (x86's
/// `verify_signed_boot_metadata_bytes`: the record is parsed before the
/// envelope is verified -- a cheap structural check refuses bytes that cannot
/// be a record before the post-quantum verification runs -- and the digest
/// the envelope is checked against is the digest of the record's own bytes).
pub fn verify_signed_boot_metadata_bytes(record: &[u8], envelope: &[u8]) -> BootMetadataOutcome {
    let parsed = match BootMetadata::parse(record) {
        Ok(parsed) => parsed,
        Err(refusal) => {
            return BootMetadataOutcome::Refused(BootMetadataLoadRefusal::RecordMalformed(
                refusal.name(),
            ))
        }
    };
    let envelope = match SignatureEnvelope::parse(envelope) {
        Ok(envelope) => envelope,
        Err(err) => {
            return BootMetadataOutcome::Refused(BootMetadataLoadRefusal::EnvelopeMalformed(
                err.name(),
            ))
        }
    };
    let record_digest = Sha256::digest(record);
    match verify_boot_image_envelope(&envelope, &record_digest) {
        Ok(report) => BootMetadataOutcome::Verified(SignedBootMetadata {
            record: parsed,
            protection: report.level,
        }),
        Err(err) => BootMetadataOutcome::Refused(BootMetadataLoadRefusal::SignatureRefused(
            err.name(),
        )),
    }
}

/// Turns the two carrier reads into the boot outcome.
///
/// WHY the arms are shaped this way: absence is the only state that stands
/// down to self-provisioning, and it stands down only when the device
/// genuinely holds no metadata (both files absent). The VFS carrier reports
/// a read as present-or-absent with no error channel of its own, so a
/// half-present pair, an oversized file and malformed bytes are all
/// present-but-not-verifiable refusals -- the same fail-closed shape x86's
/// `classify_boot_metadata_reads` takes over an error-carrying carrier.
pub fn classify_boot_metadata_reads(
    record: Option<&[u8]>,
    envelope: Option<&[u8]>,
) -> BootMetadataOutcome {
    match (record, envelope) {
        (Some(record), Some(envelope)) => {
            if record.len() > BOOT_METADATA_RECORD_WINDOW {
                return BootMetadataOutcome::Refused(BootMetadataLoadRefusal::RecordUnreadable(
                    "the file is larger than the read window",
                ));
            }
            if envelope.len() > BOOT_METADATA_ENVELOPE_WINDOW {
                return BootMetadataOutcome::Refused(BootMetadataLoadRefusal::EnvelopeUnreadable(
                    "the file is larger than the read window",
                ));
            }
            verify_signed_boot_metadata_bytes(record, envelope)
        }
        (None, None) => BootMetadataOutcome::Absent(BootMetadataAbsentReason::FilesAbsent),
        (None, Some(_)) => {
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::RecordFileAbsent)
        }
        (Some(_), None) => {
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::EnvelopeFileAbsent)
        }
    }
}

// ---------------------------------------------------------------------------
// The cross-boot generation floor (journal kind 12, IOBG record)
// ---------------------------------------------------------------------------

/// The journal kind owning the anchored cross-boot generation floor: the
/// same kind x86 anchors on, and free of any other AArch64 production writer
/// (the AArch64 journal selftest writes kind 9; the publisher trust store
/// writes kinds 2 and 3; the VFS snapshot writes kind 4; the package store
/// writes kinds 1 and 5).
pub const BOOT_GENERATION_FLOOR_JOURNAL_KIND: u8 = 12;

/// The read window for a floor record (x86's 64: the IOBG record is a fixed
/// 14 bytes; a record past the window is not a floor record).
const BOOT_FLOOR_READ_WINDOW: usize = 64;

/// Why the anchored floor could not be read into a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootFloorReadFailure {
    /// The journal holds a record on the floor's kind that is not a floor
    /// record: wrong magic, wrong version, wrong length, or trailing bytes.
    NotAFloorRecord,
    /// A published-but-unreadable record: NEVER folded into "no floor".
    Corrupt,
    /// The device reported an I/O fault on the floor read.
    Io,
    /// No journal device is bound: fails closed.
    Unavailable,
}

impl BootFloorReadFailure {
    /// A stable description for the console.
    pub fn describe(self) -> &'static str {
        match self {
            BootFloorReadFailure::NotAFloorRecord => {
                "the record on the floor's journal kind is not a boot-generation floor record"
            }
            BootFloorReadFailure::Corrupt => {
                "the anchored boot-generation floor record is present but could not be read"
            }
            BootFloorReadFailure::Io => "the device reported an I/O fault reading the floor",
            BootFloorReadFailure::Unavailable => {
                "no journal device is bound to read the floor"
            }
        }
    }
}

/// The cross-boot generation-floor verdict for one verified signed record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootGenerationFloorCheck {
    /// The generation is accepted. `floor` is `None` when no floor is anchored
    /// yet and `Some(f)` when the generation is at or above the anchored floor.
    Accepted { floor: Option<u64> },
    /// The generation is below the anchored floor: a replay. The boot refuses.
    RefusedReplay { floor: u64 },
    /// The anchored floor could not be read. Fail closed.
    FloorUnreadable(BootFloorReadFailure),
}

/// Why the floor ratchet could not commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootFloorRatchetFailure {
    /// The floor could not be read into the value to ratchet from.
    Read(BootFloorReadFailure),
    /// The floor could not be committed to the journal.
    Write,
}

impl BootFloorRatchetFailure {
    /// A stable description for the console.
    pub fn describe(self) -> &'static str {
        match self {
            BootFloorRatchetFailure::Read(f) => f.describe(),
            BootFloorRatchetFailure::Write => {
                "the advanced floor could not be committed to the journal"
            }
        }
    }
}

/// What the upward-only floor ratchet did after a generation was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootGenerationFloorRatchet {
    /// The floor advanced and the new floor was committed.
    Advanced { from: Option<u64>, to: u64 },
    /// Nothing advanced and nothing was written (the floor only moves up).
    Unchanged { floor: u64 },
    /// The floor did not advance: reported, never silent, never a refusal.
    Degraded(BootFloorRatchetFailure),
}

/// Reads the anchored floor and applies the shared-core comparison
/// (accept-initial, accept-equal, accept-greater, refuse-older).
pub fn check_boot_generation_floor(generation: u64) -> BootGenerationFloorCheck {
    let mut buf = [0u8; BOOT_FLOOR_READ_WINDOW];
    match persistent::load_latest_kind(&mut buf, BOOT_GENERATION_FLOOR_JOURNAL_KIND) {
        Ok(None) => floor_verdict(None, generation),
        Ok(Some((_gen, len))) => match decode_boot_generation_floor(&buf[..len]) {
            Ok(floor) => floor_verdict(Some(floor), generation),
            Err(_) => BootGenerationFloorCheck::FloorUnreadable(
                BootFloorReadFailure::NotAFloorRecord,
            ),
        },
        Err(PersistentError::Corrupt) => {
            BootGenerationFloorCheck::FloorUnreadable(BootFloorReadFailure::Corrupt)
        }
        Err(PersistentError::Io) => {
            BootGenerationFloorCheck::FloorUnreadable(BootFloorReadFailure::Io)
        }
        // A record past the read window is not a 14-byte floor record.
        Err(PersistentError::TooLarge) => {
            BootGenerationFloorCheck::FloorUnreadable(BootFloorReadFailure::NotAFloorRecord)
        }
        Err(_) => {
            BootGenerationFloorCheck::FloorUnreadable(BootFloorReadFailure::Unavailable)
        }
    }
}

fn floor_verdict(floor: Option<u64>, generation: u64) -> BootGenerationFloorCheck {
    match compare_boot_generation(floor, generation) {
        BootGenerationVerdict::AcceptInitial => BootGenerationFloorCheck::Accepted { floor: None },
        BootGenerationVerdict::Accept => BootGenerationFloorCheck::Accepted { floor },
        BootGenerationVerdict::RefuseReplay => BootGenerationFloorCheck::RefusedReplay {
            floor: floor.unwrap_or(0),
        },
    }
}

/// Ratchets the anchored floor upward after a generation was verified AND
/// its inventory digest bound. Writes only when the floor advances, and
/// re-reads the journal here rather than reusing the check's value so the
/// ratchet is monotonic even if the two ever strided a state change (x86's
/// `ratchet_boot_generation_floor`).
pub fn ratchet_boot_generation_floor(generation: u64) -> BootGenerationFloorRatchet {
    let mut buf = [0u8; BOOT_FLOOR_READ_WINDOW];
    let current = match persistent::load_latest_kind(&mut buf, BOOT_GENERATION_FLOOR_JOURNAL_KIND)
    {
        Ok(None) => Ok(None),
        Ok(Some((_gen, len))) => decode_boot_generation_floor(&buf[..len])
            .map(Some)
            .map_err(|_| BootFloorReadFailure::NotAFloorRecord),
        Err(PersistentError::Corrupt) => Err(BootFloorReadFailure::Corrupt),
        Err(PersistentError::Io) => Err(BootFloorReadFailure::Io),
        Err(_) => Err(BootFloorReadFailure::NotAFloorRecord),
    };
    let current = match current {
        Ok(floor) => floor,
        Err(failure) => {
            return BootGenerationFloorRatchet::Degraded(BootFloorRatchetFailure::Read(failure))
        }
    };
    let next = ratcheted_boot_generation(current, generation);
    if current == Some(next) {
        return BootGenerationFloorRatchet::Unchanged { floor: next };
    }
    let record = encode_boot_generation_floor(next);
    match persistent::commit_kind(&record, BOOT_GENERATION_FLOOR_JOURNAL_KIND) {
        Ok(_) => BootGenerationFloorRatchet::Advanced { from: current, to: next },
        Err(_) => {
            BootGenerationFloorRatchet::Degraded(BootFloorRatchetFailure::Write)
        }
    }
}

// ---------------------------------------------------------------------------
// The boot gate: seed, load, verify, floor, bind, ratchet
// ---------------------------------------------------------------------------

/// What the boot path should do after the gate ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootGateAction {
    /// Continue the boot (the absent fallback, or a verified/refused record
    /// under a development nomination that reports instead of refusing).
    Continue,
    /// Refuse the boot: the carrying kernel halts with this reason. The
    /// string is the console-ready refusal the kernel prints before halting.
    RefuseBoot(String),
}

/// The inventory-bind outcome the gate reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootInventoryBind {
    /// How many objects the armed inventory holds.
    pub objects: usize,
    /// The storage-layer refusal, when the bind failed.
    pub refusal: Option<crate::storage::verified::StorageError>,
}

/// Seeds the update trust store from the carrier and the journal, exactly
/// once per boot, and reports what it found on the console.
///
/// `read_carrier` answers a VFS path with its bytes, or `None` when the node
/// is absent. The revocation view is read from journal kind 2 (the `RVK1`
/// CRL the kernel's publisher trust store already writes); an unreadable or
/// foreign image there leaves the store with no revocation view and says so.
pub fn seed_update_trust_from_carrier(read_carrier: &impl Fn(&str) -> Option<Vec<u8>>) {
    let update_image = read_carrier(UPDATE_TRUST_PATH);
    let pq_image = read_carrier(PQ_ROOTS_PATH);

    let update_keys = match update_image.as_deref() {
        Some(bytes) => match decode_update_trust_image(bytes) {
            Ok(keys) => Some(keys),
            Err(()) => {
                crate::console::print_line(
                    "[OTA] A committed update trust image could not be decoded; the update trust store restores empty (fail closed: no key is trusted on an unreadable image).",
                );
                Some(BTreeMap::new())
            }
        },
        None => None,
    };

    let (pq_package, pq_update, pq_floor) = match pq_image.as_deref() {
        Some(bytes) => match decode_pq_trust_image(bytes) {
            Ok(decoded) => (Some(decoded.0), Some(decoded.1), Some(decoded.2)),
            Err(()) => {
                crate::console::print_line(
                    "[PQ] ADMISSION_FLOOR corrupt: a committed post-quantum trust image could not be decoded; boot admission fails closed (hybrid required) until the owner re-provisions.",
                );
                (
                    Some(BTreeMap::new()),
                    Some(BTreeMap::new()),
                    Some(PqAdmissionFloor::Corrupt),
                )
            }
        },
        None => (None, None, None),
    };

    // WHY kind 2 is read here: the CRL is the one revocation carrier that
    // needs no new writer on this architecture -- the kernel's publisher
    // trust store journals an RVK1 image layout-identical to x86's, and this
    // decoder consumes its key records read-only.
    let mut crl_buf = [0u8; 4096];
    let revoked = match persistent::load_latest_kind(&mut crl_buf, 2) {
        Ok(Some((_gen, len))) => match decode_crl_revoked_keys(&crl_buf[..len]) {
            Ok(keys) => Some(keys),
            Err(()) => {
                crate::console::print_line(
                    "[REVOCATION] The kind-2 CRL image could not be decoded by the boot-trust seam; the update trust store runs with NO revocation view this boot (reported, never silent).",
                );
                None
            }
        },
        Ok(None) => None,
        Err(_) => None,
    };

    let restored_update_key_count = update_keys.as_ref().map(|keys| keys.len());
    UPDATE_TRUST.lock().install_seeded(
        update_keys,
        pq_package,
        pq_update,
        pq_floor,
        revoked,
    );

    let store = UPDATE_TRUST.lock();
    match restored_update_key_count {
        Some(count) => crate::console::print_line(&format!(
            "[OTA] {} operator-installed update publisher key(s) restored.",
            count
        )),
        None => crate::console::print_line(
            "[OTA] No update publisher key is installed on this device; every update package is untrusted until the owner installs one.",
        ),
    }
    if pq_image.is_some() {
        crate::console::print_line(&format!(
            "[PQ] {} post-quantum publisher root(s) restored ({} for updates).",
            store.trusted_pq_keys.len() + store.trusted_update_pq_keys.len(),
            store.trusted_update_pq_keys.len()
        ));
        crate::console::print_line(&format!(
            "[PQ] admission_policy_floor={}",
            store.pq_admission_floor.token()
        ));
    } else {
        crate::console::print_line(
            "[PQ] No post-quantum publisher root is installed on this device; a hybrid signature cannot be verified until the owner installs one.",
        );
        crate::console::print_line(
            "[PQ] admission_policy_floor=absent admission_defers=classical_staged",
        );
    }
    drop(store);
}

/// Runs the full boot-integrity gate: seeds the trust state, loads and
/// verifies the metadata pair, applies the generation floor, binds the
/// inventory digest and ratchets the floor. The carrying kernel prints the
/// verdict lines through the core console seam and halts on
/// [`BootGateAction::RefuseBoot`].
///
/// `read_carrier` answers a VFS path with its bytes, or `None` when absent.
/// `inventory` is the armed read-only system inventory as
/// `(path, digest)` pairs in canonical order.
pub fn run_boot_integrity_gate(
    read_carrier: &impl Fn(&str) -> Option<Vec<u8>>,
    inventory: &[(&str, [u8; SHA256_DIGEST_LENGTH])],
) -> BootGateAction {
    seed_update_trust_from_carrier(read_carrier);

    let record = read_carrier(BOOT_METADATA_RECORD_PATH);
    let envelope = read_carrier(BOOT_METADATA_ENVELOPE_PATH);
    let outcome = classify_boot_metadata_reads(record.as_deref(), envelope.as_deref());

    match outcome {
        BootMetadataOutcome::Absent(reason) => {
            crate::console::print_line(&format!(
                "[BOOT] No signed boot-integrity metadata ({} at {} + {}); the kernel's own self-provisioning stands. This boot is NOT attested by owner-signed metadata; NOT hardware secure boot.",
                reason.describe(),
                BOOT_METADATA_RECORD_PATH,
                BOOT_METADATA_ENVELOPE_PATH
            ));
            BootGateAction::Continue
        }
        BootMetadataOutcome::Verified(signed) => {
            crate::console::print_line(&format!(
                "[BOOT] Signed boot-integrity metadata VERIFIED: nomination='{}' generation={} protection={} -- Ed25519 + ML-DSA-65 over SHA-256 of the record, against the device's update trust roots (boot-image class). Files: {} + {}. Software-trusted verification: the anchor is the kernel image and the owner-installed roots; this is NOT hardware secure boot. Cross-boot generation floor: anchored in the persistent journal (kind {}, software-trusted); the floor verdict for this generation follows.",
                signed.record.policy_token.token(),
                signed.record.generation,
                signed.protection.name(),
                BOOT_METADATA_RECORD_PATH,
                BOOT_METADATA_ENVELOPE_PATH,
                BOOT_GENERATION_FLOOR_JOURNAL_KIND
            ));
            let nominated_verified =
                signed.record.policy_token == BootMetadataPolicyToken::Verified;
            match check_boot_generation_floor(signed.record.generation) {
                BootGenerationFloorCheck::Accepted { floor } => {
                    match floor {
                        None => crate::console::print_line(&format!(
                            "[BOOT] Boot-integrity generation floor: no floor was anchored yet; generation {} is accepted against an empty floor (journal kind {}, software-trusted). It becomes the floor when the ratchet below commits it after the inventory binds.",
                            signed.record.generation,
                            BOOT_GENERATION_FLOOR_JOURNAL_KIND
                        )),
                        Some(stored) => crate::console::print_line(&format!(
                            "[BOOT] Boot-integrity generation floor: generation {} accepted against the anchored floor {} (journal kind {}, software-trusted); equal or greater generations are accepted, older ones are refused.",
                            signed.record.generation,
                            stored,
                            BOOT_GENERATION_FLOOR_JOURNAL_KIND
                        )),
                    }
                    // Bind the signed digest to the armed inventory, then
                    // ratchet the floor upward only after the bind confirms
                    // the record attests this device's inventory.
                    match bind_signed_inventory_digest(&signed.record, inventory) {
                        Ok(objects) => {
                            crate::console::print_line(&format!(
                                "[BOOT] Signed boot-integrity inventory digest matches armed inventory ({} system object(s) authenticated); generation {} binds.",
                                objects, signed.record.generation
                            ));
                            match ratchet_boot_generation_floor(signed.record.generation) {
                                BootGenerationFloorRatchet::Advanced { from, to } => {
                                    crate::console::print_line(&format!(
                                        "[BOOT] Boot-integrity generation floor ratcheted {} -> {} (journal kind {}).",
                                        from.map(|f| f.to_string()).unwrap_or_else(|| "none".to_string()),
                                        to,
                                        BOOT_GENERATION_FLOOR_JOURNAL_KIND
                                    ));
                                }
                                BootGenerationFloorRatchet::Unchanged { floor } => {
                                    crate::console::print_line(&format!(
                                        "[BOOT] Boot-integrity generation floor unchanged at {} (generation {} is at or below the anchored floor; the floor only moves upward).",
                                        floor, signed.record.generation
                                    ));
                                }
                                BootGenerationFloorRatchet::Degraded(failure) => {
                                    crate::console::print_line(&format!(
                                        "[BOOT] Boot-integrity generation floor ratchet DEGRADED: {}; this boot verified and bound, but the floor did not advance -- a replayed older generation would be re-accepted until a later ratchet succeeds.",
                                        failure.describe()
                                    ));
                                }
                            }
                            BootGateAction::Continue
                        }
                        Err(bind) => {
                            let detail = format!(
                                "the signed digest {} does not match the armed inventory digest {} ({} object(s)); refusal={:?}",
                                digest_hex(&bind.signed_digest),
                                bind.armed_digest
                                    .map(|d| digest_hex(&d))
                                    .unwrap_or_else(|| "none".to_string()),
                                bind.objects,
                                bind.refusal
                            );
                            if nominated_verified {
                                crate::console::print_line(&format!(
                                    "[BOOT] REFUSED: the signed boot-integrity inventory digest does not match the armed inventory: {}. The verified nomination will not boot on an unattested inventory. This boot stops here; the device is NOT verified. Software-trusted check: the anchor is the kernel image and the owner-installed roots; this is NOT hardware secure boot.",
                                    detail
                                ));
                                return BootGateAction::RefuseBoot(format!(
                                    "signed boot-integrity inventory digest bind refused: {}",
                                    detail
                                ));
                            }
                            crate::console::print_line(&format!(
                                "[BOOT] Boot-integrity inventory bind REFUSED under nomination '{}': {}. This boot is NOT verified; the kernel's own self-provisioning stands.",
                                signed.record.policy_token.token(),
                                detail
                            ));
                            BootGateAction::Continue
                        }
                    }
                }
                BootGenerationFloorCheck::RefusedReplay { floor } => {
                    let refusal = BootMetadataRefusal::GenerationRollback.name();
                    if nominated_verified {
                        crate::console::print_line(&format!(
                            "[BOOT] REFUSED: the signed boot-integrity metadata generation {} is below the anchored boot-integrity generation floor {} -- {}. The verified nomination will not boot on replayed metadata. This boot stops here; the device is NOT verified. Software-trusted check: the anchor is the kernel image and the owner-installed roots; this is NOT hardware secure boot.",
                            signed.record.generation,
                            floor,
                            refusal
                        ));
                        return BootGateAction::RefuseBoot(format!(
                            "boot refused replayed signed boot metadata: generation {} is below the anchored boot-generation floor {} ({})",
                            signed.record.generation, floor, refusal
                        ));
                    }
                    crate::console::print_line(&format!(
                        "[BOOT] Boot integrity metadata REFUSED under nomination '{}': generation {} is below the anchored boot-integrity generation floor {} -- {}. This boot is NOT verified; the replayed metadata is ignored and the kernel's own self-provisioning stands.",
                        signed.record.policy_token.token(),
                        signed.record.generation,
                        floor,
                        refusal
                    ));
                    BootGateAction::Continue
                }
                BootGenerationFloorCheck::FloorUnreadable(failure) => {
                    if nominated_verified {
                        crate::console::print_line(&format!(
                            "[BOOT] REFUSED: the anchored boot-integrity generation floor could not be read ({}); the verified nomination will not boot on an unverifiable floor. This boot stops here; the device is NOT verified. Software-trusted check: the anchor is the kernel image and the owner-installed roots; this is NOT hardware secure boot.",
                            failure.describe()
                        ));
                        return BootGateAction::RefuseBoot(format!(
                            "boot refused: the anchored boot-integrity generation floor could not be read ({})",
                            failure.describe()
                        ));
                    }
                    crate::console::print_line(&format!(
                        "[BOOT] Boot-integrity generation floor UNREADABLE under nomination '{}': {}; this boot is NOT verified and the anchored floor is not enforced for it. The kernel's own self-provisioning stands.",
                        signed.record.policy_token.token(),
                        failure.describe()
                    ));
                    BootGateAction::Continue
                }
            }
        }
        BootMetadataOutcome::Refused(refusal) => {
            // WHY this always refuses the boot: a pair that is present but
            // does not verify is an unauthenticated statement about this
            // device's boot integrity, and there is no record to read a
            // development nomination from -- the token IS the payload that
            // failed to verify. The x86 kernel splits this decision over its
            // build-default profile; this architecture has no build-profile
            // resolver, so the fail-closed answer is the honest one: halt.
            // A device that was never provisioned takes the absent path
            // above and never bricks.
            crate::console::print_line(&format!(
                "[BOOT] REFUSED: the signed boot-integrity metadata at {} + {} is present but invalid: {}. This boot stops here; the device is NOT verified. Software-trusted check: the anchor is the kernel image and the owner-installed roots; this is NOT hardware secure boot.",
                BOOT_METADATA_RECORD_PATH,
                BOOT_METADATA_ENVELOPE_PATH,
                refusal.describe_with_detail()
            ));
            BootGateAction::RefuseBoot(format!(
                "boot refused invalid signed boot metadata: {}",
                refusal.describe_with_detail()
            ))
        }
    }
}

/// Why the signed inventory digest could not be bound to the armed inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootInventoryBindRefusal {
    /// The digest the signed record carries.
    pub signed_digest: [u8; SHA256_DIGEST_LENGTH],
    /// The digest the device's armed inventory recomputes to, when it has one.
    pub armed_digest: Option<[u8; SHA256_DIGEST_LENGTH]>,
    /// How many objects the armed inventory holds.
    pub objects: usize,
    /// The storage-layer refusal.
    pub refusal: crate::storage::verified::StorageError,
}

/// Binds the signed record's inventory digest to the armed inventory (x86's
/// `bind_signed_inventory_digest` over a caller-supplied inventory): the bind
/// succeeds only when the device's own inventory recomputes to the digest the
/// owner signed.
pub fn bind_signed_inventory_digest(
    record: &BootMetadata,
    inventory: &[(&str, [u8; SHA256_DIGEST_LENGTH])],
) -> Result<usize, BootInventoryBindRefusal> {
    if inventory.is_empty() {
        return Err(BootInventoryBindRefusal {
            signed_digest: record.inventory_digest,
            armed_digest: crate::storage::verified::provisioned_root(),
            objects: 0,
            refusal: crate::storage::verified::StorageError::UnauthenticatedRoot,
        });
    }
    let attestation = crate::storage::verified::BootAttestation {
        inventory_manifest_digest: record.inventory_digest,
    };
    match crate::storage::verified::provision_root_from_boot(
        &attestation,
        &record.inventory_digest,
        inventory,
    ) {
        Ok(()) => Ok(inventory.len()),
        Err(refusal) => Err(BootInventoryBindRefusal {
            signed_digest: record.inventory_digest,
            armed_digest: crate::storage::verified::provisioned_root(),
            objects: inventory.len(),
            refusal,
        }),
    }
}

/// The update trust store, for the console verbs and tests.
pub fn update_trust() -> &'static Mutex<UpdateTrustStore> {
    &UPDATE_TRUST
}
#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Serializes the cases that touch the process-global update trust
    /// store (same pattern as the verified module's protected-root lock).
    static TRUST_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn reset_store() {
        *UPDATE_TRUST.lock() = UpdateTrustStore::new_const();
    }

    // -----------------------------------------------------------------------
    // UTK1: byte-compat with the x86 encoder/decoder.
    // -----------------------------------------------------------------------

    #[test]
    fn a_utk1_image_round_trips_and_decodes_the_x86_grammar() {
        let mut keys = BTreeMap::new();
        let key = [0xABu8; 32];
        // The publisher slot is 32 bytes; the label must fit it.
        keys.insert(key, "update-pub-0123456789ABCDEF".to_string());
        let image = encode_update_trust_image(&keys).expect("the image fits");
        // The x86 layout: magic, count, then key(32) + zero-padded publisher(32).
        assert_eq!(&image[..4], b"UTK1");
        assert_eq!(image[4], 1);
        assert_eq!(image.len(), 5 + 64);
        assert_eq!(&image[5..37], &key);
        let decoded = decode_update_trust_image(&image).expect("decodes");
        assert_eq!(decoded.get(&key).map(String::as_str), Some("update-pub-0123456789ABCDEF"));
        // Trailing bytes are a refusal, not something to ignore.
        let mut forged = image.clone();
        forged.push(0);
        assert!(decode_update_trust_image(&forged).is_err());
        // A foreign magic is a refusal.
        assert!(decode_update_trust_image(b"TRS1\x01").is_err());
    }

    #[test]
    fn the_update_trust_store_grants_and_refuses_exactly_as_x86_decides() {
        let _guard = TRUST_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_store();
        let key = [0x11u8; 32];
        UPDATE_TRUST
            .lock()
            .trust_update_key_with(key, "update-publisher-X", |_| Ok(()))
            .expect("the install persists");
        assert!(UPDATE_TRUST.lock().is_update_key_trusted(&key));
        // A carrier refusal rolls the mutation back (x86's rollback rule).
        let key2 = [0x22u8; 32];
        assert!(UPDATE_TRUST
            .lock()
            .trust_update_key_with(key2, "p", |_| Err(()))
            .is_err());
        assert!(!UPDATE_TRUST.lock().trusted_update_keys.contains_key(&key2));
        reset_store();
    }

    // -----------------------------------------------------------------------
    // PQT2/PQT1: byte-compat with the x86 encoder/decoder.
    // -----------------------------------------------------------------------

    #[test]
    fn a_pqt2_image_round_trips_and_a_legacy_pqt1_synthesizes_the_floor() {
        let (public_key, _secret) =
            interos_pqc::mldsa::ml_dsa_65_keygen(&[0x52; 32]).expect("keygen");
        let key_id = pq_key_id(public_key.as_slice());
        let mut update = BTreeMap::new();
        update.insert(
            key_id,
            PqTrustRoot {
                algorithm: SignatureAlgorithm::MlDsa65,
                public_key: public_key.as_slice().to_vec(),
                publisher: "pq-owner".to_string(),
            },
        );
        let package = BTreeMap::new();
        let image =
            encode_pq_trust_image(&package, &update, PqAdmissionFloor::Set(ProtectionLevel::Hybrid))
                .expect("the image fits");
        assert_eq!(&image[..4], b"PQT2");
        let (decoded_package, decoded_update, floor) =
            decode_pq_trust_image(&image).expect("decodes");
        assert!(decoded_package.is_empty());
        assert_eq!(decoded_update.len(), 1);
        assert_eq!(floor, PqAdmissionFloor::Set(ProtectionLevel::Hybrid));
        // WHY a hand-built legacy image: the v1 grammar (magic, two counts,
        // no floor byte) is what pre-floor devices carry; the decoder must
        // synthesize a Hybrid floor from the roots it holds.
        let mut legacy = vec![0u8; 0];
        legacy.extend_from_slice(b"PQT1");
        legacy.push(0);
        legacy.push(1);
        legacy.extend_from_slice(&SignatureAlgorithm::MlDsa65.id().to_le_bytes());
        legacy.extend_from_slice(&key_id);
        legacy.extend_from_slice(b"pq-owner");
        // The record is header-relative: alg(2)+key_id(32)+publisher slot(32)
        // = 66 bytes before the public key, and the 6-byte PQT1 header shifts
        // every absolute offset by 6.
        legacy.resize(6 + 66, 0);
        legacy.extend_from_slice(public_key.as_slice());
        let (lp, lu, lf) = decode_pq_trust_image(&legacy).expect("legacy decodes");
        assert!(lp.is_empty());
        assert_eq!(lu.len(), 1);
        assert_eq!(lf, PqAdmissionFloor::Set(ProtectionLevel::Hybrid));
        // A root filed under an identifier its key does not hash to is
        // refused at the door (x86's decode-time recheck).
        let mut misfiled = image.clone();
        misfiled[10] ^= 0xFF;
        assert!(decode_pq_trust_image(&misfiled).is_err());
    }

    // -----------------------------------------------------------------------
    // RVK1: the revocation view over the existing kind-2 CRL.
    // -----------------------------------------------------------------------

    #[test]
    fn the_crl_decoder_extracts_key_revocations_and_refuses_foreign_grammars() {
        // A hand-built RVK1 image in the x86 grammar: one package record
        // (kind bit clear) and one key record (kind bit 0x80 set).
        let mut image = vec![0u8; 0];
        image.extend_from_slice(b"RVK1");
        image.push(2);
        // package record: target id slot, reason byte, epoch, issuer, reserved
        image.extend_from_slice(b"com.example.pkg");
        image.resize(5 + 32, 0);
        image.push(1); // reason KeyCompromised, package kind
        image.extend_from_slice(&0u64.to_le_bytes());
        image.extend_from_slice(&[0u8; 32]); // issuer
        image.extend_from_slice(&[0u8; 32]); // reserved
        // key record: the 32-byte key, 0x80|reason, epoch, issuer, reserved
        let revoked = [0xCDu8; 32];
        image.extend_from_slice(&revoked);
        image.push(0x80 | 2);
        image.extend_from_slice(&0u64.to_le_bytes());
        image.extend_from_slice(&[0u8; 32]);
        image.extend_from_slice(&[0u8; 32]);
        let keys = decode_crl_revoked_keys(&image).expect("decodes");
        assert_eq!(keys, vec![revoked]);
        // An empty CRL is the never-revoked state.
        assert!(decode_crl_revoked_keys(b"RVK1\x00").unwrap().is_empty());
        // Truncation and foreign magic are refusals.
        assert!(decode_crl_revoked_keys(&image[..image.len() - 1]).is_err());
        assert!(decode_crl_revoked_keys(b"UTK1\x00").is_err());
    }

    // -----------------------------------------------------------------------
    // The device-owned boot-image policy over real signatures.
    // -----------------------------------------------------------------------

    /// Builds a hybrid envelope over `record` signed with deterministic test
    /// keys, and returns it with both public keys (the same construction the
    /// x86 signature-envelope tests use).
    fn host_signed_hybrid_envelope(
        record: &[u8],
        ed_seed: u8,
        pq_seed: u8,
    ) -> (SignatureEnvelope, [u8; 32], Vec<u8>) {
        use ed25519_dalek::{Signer, SigningKey};
        use interos_pqc::{
            mldsa::ml_dsa_65_sign_deterministic, SignatureEntry,
        };

        let ed_signing = SigningKey::from_bytes(&[ed_seed; 32]);
        let ed_pub = ed_signing.verifying_key().to_bytes();
        let ed_key_id = key_id_for_ed25519_key(&ed_pub);
        let (pq_pub, pq_secret) =
            interos_pqc::mldsa::ml_dsa_65_keygen(&[pq_seed; 32]).expect("keygen");
        let pq_key_id = pq_key_id(pq_pub.as_slice());

        let mut envelope = SignatureEnvelope {
            payload_digest: Sha256::digest(record),
            entries: vec![
                SignatureEntry {
                    algorithm: SignatureAlgorithm::Ed25519,
                    key_id: ed_key_id,
                    signature: vec![0u8; 64],
                },
                SignatureEntry {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    key_id: pq_key_id,
                    signature: vec![0u8; interos_pqc::ML_DSA_65_SIGNATURE_LEN],
                },
            ],
        };
        let message = envelope.signed_message().expect("message");
        envelope.entries[0].signature = ed_signing.sign(&message).to_bytes().to_vec();
        envelope.entries[1].signature = ml_dsa_65_sign_deterministic(&pq_secret, &message, &[])
            .expect("pq sign")
            .as_slice()
            .to_vec();
        (envelope, ed_pub, pq_pub.as_slice().to_vec())
    }

    #[test]
    fn the_hybrid_policy_verifies_a_host_signed_envelope_and_refuses_weaker_ones() {
        let _guard = TRUST_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_store();
        let record = b"canonical boot metadata record bytes".to_vec();
        let (envelope, ed_pub, pq_pub_full) = host_signed_hybrid_envelope(&record, 0x51, 0x52);
        // WHY the raw pubkey and not its digest: the store is keyed by the
        // 32-byte public key (x86's `trusted_update_keys`); resolution hashes
        // each stored key to compare against the envelope's key_id.
        UPDATE_TRUST
            .lock()
            .trust_update_key_with(ed_pub, "up", |_| Ok(()))
            .expect("ed key installs");
        // No PQ root yet: the hybrid policy fails closed (no classical fallback).
        let digest = Sha256::digest(&record);
        assert!(verify_boot_image_envelope(&envelope, &digest).is_err());
        UPDATE_TRUST
            .lock()
            .trust_pq_key_with(true, SignatureAlgorithm::MlDsa65, &pq_pub_full, "pq", |_| Ok(()))
            .expect("pq root installs");
        let report = verify_boot_image_envelope(&envelope, &digest).expect("verifies");
        assert_eq!(report.level, ProtectionLevel::Hybrid);
        // A tampered digest is refused: the envelope names the payload.
        let other = Sha256::digest(b"a different record");
        assert!(verify_boot_image_envelope(&envelope, &other).is_err());
        // A revoked update key withdraws the classical half at once. WHY the
        // raw key: the CRL's key records carry the 32-byte key itself (x86's
        // `revoked_keys` is keyed by the key, not by its digest).
        {
            let mut store = UPDATE_TRUST.lock();
            store.revoked_keys.insert(ed_pub, ());
        }
        assert!(verify_boot_image_envelope(&envelope, &digest).is_err());
        reset_store();
    }

    #[test]
    fn an_ed25519_only_envelope_is_refused_by_the_strict_policy() {
        let _guard = TRUST_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_store();
        use ed25519_dalek::{Signer, SigningKey};
        use interos_pqc::SignatureEntry;
        let record = b"record".to_vec();
        let ed_signing = SigningKey::from_bytes(&[0x51; 32]);
        let ed_pub = ed_signing.verifying_key().to_bytes();
        UPDATE_TRUST
            .lock()
            .trust_update_key_with(ed_pub, "up", |_| Ok(()))
            .expect("ed key installs");
        let mut envelope = SignatureEnvelope {
            payload_digest: Sha256::digest(&record),
            entries: vec![SignatureEntry {
                algorithm: SignatureAlgorithm::Ed25519,
                key_id: key_id_for_ed25519_key(&ed_pub),
                signature: vec![0u8; 64],
            }],
        };
        let message = envelope.signed_message().expect("message");
        envelope.entries[0].signature = ed_signing.sign(&message).to_bytes().to_vec();
        // WHY this is refused even though the classical signature is valid:
        // the device policy requires BOTH halves; a weaker signature is never
        // accepted as a substitute (the x86 enforcement seam's rule).
        assert!(verify_boot_image_envelope(&envelope, &Sha256::digest(&record)).is_err());
        reset_store();
    }

    // -----------------------------------------------------------------------
    // Boot metadata classification and the floor verdicts.
    // -----------------------------------------------------------------------

    #[test]
    fn absence_is_the_only_state_that_stands_down() {
        assert_eq!(
            classify_boot_metadata_reads(None, None),
            BootMetadataOutcome::Absent(BootMetadataAbsentReason::FilesAbsent)
        );
        // Half-present pairs are refusals, never absence.
        assert!(matches!(
            classify_boot_metadata_reads(None, Some(b"x")),
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::RecordFileAbsent)
        ));
        assert!(matches!(
            classify_boot_metadata_reads(Some(b"x"), None),
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::EnvelopeFileAbsent)
        ));
        // Oversized files are refused by the read window, not truncated.
        let big = vec![0u8; BOOT_METADATA_RECORD_WINDOW + 1];
        assert!(matches!(
            classify_boot_metadata_reads(Some(&big), Some(b"e")),
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::RecordUnreadable(_))
        ));
    }

    #[test]
    fn a_malformed_record_is_refused_before_the_envelope_is_parsed() {
        let outcome =
            classify_boot_metadata_reads(Some(b"NOT-A-RECORD"), Some(b"ALSO-NOT-AN-ENVELOPE"));
        assert!(matches!(
            outcome,
            BootMetadataOutcome::Refused(BootMetadataLoadRefusal::RecordMalformed(_))
        ));
    }

    #[test]
    fn the_floor_check_fails_closed_without_a_bound_device() {
        // On a host with no journal device bound the floor is UNREADABLE and
        // the verdict fails closed -- never "no floor".
        assert!(matches!(
            check_boot_generation_floor(7),
            BootGenerationFloorCheck::FloorUnreadable(BootFloorReadFailure::Unavailable)
        ));
    }

    #[test]
    fn the_generation_semantics_accept_equal_and_refuse_older() {
        // The shared-core semantics the gate delegates to (pinned here so a
        // change in either place is loud).
        assert_eq!(
            compare_boot_generation(None, 3),
            BootGenerationVerdict::AcceptInitial
        );
        assert_eq!(
            compare_boot_generation(Some(3), 3),
            BootGenerationVerdict::Accept
        );
        assert_eq!(
            compare_boot_generation(Some(3), 4),
            BootGenerationVerdict::Accept
        );
        assert_eq!(
            compare_boot_generation(Some(3), 2),
            BootGenerationVerdict::RefuseReplay
        );
        assert_eq!(ratcheted_boot_generation(Some(5), 3), 5);
        assert_eq!(ratcheted_boot_generation(Some(3), 5), 5);
        assert_eq!(ratcheted_boot_generation(None, 5), 5);
    }

    #[test]
    fn the_iobg_floor_record_round_trips() {
        let record = encode_boot_generation_floor(9);
        assert_eq!(record.len(), 14);
        assert_eq!(&record[..4], b"IOBG");
        assert_eq!(decode_boot_generation_floor(&record), Ok(9));
    }

    #[test]
    fn the_publisher_fingerprint_is_the_keys_own_uppercase_hex() {
        let mut key = [0u8; 32];
        key[..8].copy_from_slice(&[0x2D, 0xF0, 0x41, 0x25, 0xF0, 0x01, 0x5A, 0xFB]);
        assert_eq!(publisher_fingerprint(&key), "2DF04125F0015AFB");
    }
}
