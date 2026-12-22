// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Persistent package/key revocation and publisher key-rotation policy.
//!
//! # Publisher trust model
//!
//! A `.rapp` publisher is trusted **only** when the owner of the device
//! installed its Ed25519 public key into the publisher trust store held here
//! ([`RevocationRegistry::trusted_keys`], persisted in the storage journal
//! under kind `3`). The store is empty on a device whose owner never
//! installed a root, and the OS grants itself none.
//!
//! The same rule governs the post-quantum roots ([`RevocationRegistry::trusted_pq_keys`]
//! and [`RevocationRegistry::trusted_update_pq_keys`], persisted together under
//! journal kind `11`): an ML-DSA root becomes trusted when the owner installs
//! it, and not before.
//!
//! WHY no public key is compiled into the OS: a trust root that ships inside
//! the image is a root that trusts every package signed with the matching
//! private key, on every device that ships it, and that private key is
//! exactly the material an attacker wants. Trust has to come from an
//! installation the device owner performed, and from nowhere else.
//!
//! WHY the store is not a grant of authority: a trusted publisher key still
//! has to pass the Ed25519 signature check, the payload digest check, the
//! capability policy and the revocation list. The trust store answers "does
//! the owner of this device know this publisher", not "is this package
//! acceptable".

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use spin::Mutex;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use interos_pqc::{ProtectionLevel, SignatureAlgorithm, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_87_PUBLIC_KEY_LEN};
use crate::serial_println;

const MAX_PERSISTED_RECORDS: usize = 24;
const RECORD_SIZE: usize = 105;
const REVOCATION_MAGIC: &[u8; 4] = b"RVK1";
const TRUST_MAGIC: &[u8; 4] = b"TRS1";
const UPDATE_TRUST_MAGIC: &[u8; 4] = b"UTK1";
const TRUST_RECORD_SIZE: usize = 64;

/// Journal kind owning the post-quantum trust roots.
///
/// WHY a kind of its own: the classical publisher roots are 32-byte Ed25519
/// keys, and an ML-DSA root is a 1952- or 2592-byte public key. They cannot
/// share a record format, and a format that carried both would have to be
/// rewritten on every device that installed a root of the other kind.
const PQ_TRUST_JOURNAL_KIND: u8 = 11;

/// The magic that opens a post-quantum trust-root image (legacy, read-only).
///
/// WHY this magic is still read: the v1 record format (magic, two domain
/// counts, records) is what devices that provisioned before the admission
/// floor existed carry on disk. It restores exactly as it always did, and the
/// floor its provisioning implies is synthesized from the roots it holds (see
/// [`RevocationRegistry::restore_pq_trust_roots_from_image`]).
const PQ_TRUST_MAGIC: &[u8; 4] = b"PQT1";

/// The magic that opens a post-quantum trust-root image carrying the
/// admission-policy floor.
///
/// WHY a second magic: the floor is a new field in a record that already has
/// a format on disk. A distinct magic lets the reader tell the two apart
/// instead of guessing from a length, and the floor rides in the same journal
/// record as the roots it was raised by, so the two can never disagree about
/// whether the device was provisioned. One producer writes this record
/// ([`RevocationRegistry::persist_pq_trust_roots`]), so the record cannot
/// hide one fact behind another.
const PQ_TRUST_MAGIC_V2: &[u8; 4] = b"PQT2";

/// The device's durable floor on update-domain admission: the minimum
/// protection OTA and boot admission require, ratcheted upward when the owner
/// provisions a post-quantum trust root.
///
/// WHY the floor is durable state and not root presence: enforcement keyed to
/// the accidental presence of PQ roots in RAM has no switch. A revoked root
/// keeps a presence-keyed gate engaged (refusing everything) while an absent
/// root disengages it (admitting classical), and a restore failure is
/// indistinguishable from never provisioned. The floor is the switch: it is
/// set when a root is provisioned, it survives the revocation of that root,
/// and OTA and boot consult it unconditionally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqAdmissionFloor {
    /// No floor record has ever been committed: a device that was never
    /// provisioned. Admission defers to the legacy triggers (a trusted
    /// update PQ root, a trailing envelope) and says so.
    Absent,
    /// A floor record exists and names the minimum protection.
    Set(ProtectionLevel),
    /// A floor record exists but could not be read or decoded. OTA and boot
    /// admission fail closed (hybrid required) until the owner re-provisions.
    Corrupt,
}

/// The outcome of restoring the post-quantum trust record at seed time.
///
/// WHY Corrupt is distinguished from Absent: `Absent` is the never-
/// provisioned state and defers to classical admission (staged); `Corrupt`
/// is committed state that failed to read, and failing open on it would let
/// a corrupted trust record silently downgrade the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqTrustRestore {
    /// A well-formed record was restored.
    Restored,
    /// No record exists (or no device is bound to consult): the device is in
    /// the never-provisioned state as far as this boot knows.
    Absent,
    /// A record exists but could not be read or decoded. Fail closed.
    Corrupt,
}

/// How many post-quantum roots one trust domain may hold.
///
/// WHY the budget is small: an ML-DSA-87 public key is 2592 bytes, so a store
/// of them is measured in kilobytes rather than in bytes, and the image has to
/// fit in one journal record.
const MAX_PQ_TRUST_ROOTS: usize = 8;

/// The fixed part of a post-quantum trust-root record: the algorithm, the key
/// identifier and the publisher label. The public key follows it.
const PQ_TRUST_RECORD_HEADER: usize = 2 + 32 + 32;

/// The largest post-quantum trust-root image this build accepts.
///
/// WHY it is bounded: it is the size of the buffer the journal is read into,
/// and a record larger than the buffer is reported as unreadable rather than
/// truncated. The header is the magic and the two domain counts, so it is six
/// bytes, not two.
const PQ_TRUST_IMAGE_CAPACITY: usize =
    6 + 2 * MAX_PQ_TRUST_ROOTS * (PQ_TRUST_RECORD_HEADER + ML_DSA_87_PUBLIC_KEY_LEN);

/// The identifier a post-quantum trust root is stored under: the SHA-256 digest
/// of its public key.
///
/// WHY the digest and not the key: an ML-DSA public key is thousands of bytes,
/// and the envelope names the key it was signed with by a 32-byte identifier.
/// Hashing the public key is what makes the two the same name.
pub fn pq_key_id(public_key: &[u8]) -> [u8; 32] {
    crate::crypto::sha256::Sha256::digest(public_key)
}

/// The public-key length an algorithm requires, if it is one this build stores.
fn pq_public_key_len(algorithm: SignatureAlgorithm) -> Option<usize> {
    match algorithm {
        SignatureAlgorithm::MlDsa65 => Some(ML_DSA_65_PUBLIC_KEY_LEN),
        SignatureAlgorithm::MlDsa87 => Some(ML_DSA_87_PUBLIC_KEY_LEN),
        _ => None,
    }
}

/// A post-quantum trust root: an ML-DSA public key the owner of the device
/// installed, with the publisher identity recorded alongside it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PqTrustRoot {
    /// The algorithm the key belongs to.
    pub algorithm: SignatureAlgorithm,
    /// The public key, exactly as long as the algorithm requires.
    pub public_key: Vec<u8>,
    /// The publisher identity recorded with the key.
    pub publisher: String,
}

/// Copies `value` into a 32-byte zero-padded slot without splitting a UTF-8 code point.
fn write_fixed_utf8_slot(slot: &mut [u8], value: &str) {
    slot.fill(0);
    let bytes = value.as_bytes();
    let mut n = bytes.len().min(32);
    while n > 0 && !value.is_char_boundary(n) {
        n -= 1;
    }
    slot[..n].copy_from_slice(&bytes[..n]);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationReason {
    KeyCompromised = 1,
    MaliciousBehavior = 2,
    SupersededByRotation = 3,
    Expired = 4,
}

#[derive(Debug, Clone)]
pub struct RevocationRecord {
    pub target_id: String,
    pub reason: RevocationReason,
    pub revoked_at_epoch: u64,
    pub issuer: String,
}

#[derive(Debug, Clone)]
pub struct KeyRotationProof {
    pub publisher: String,
    pub old_key: [u8; 32],
    pub new_key: [u8; 32],
    pub epoch: u64,
    pub proof_signature: [u8; 64],
}

impl KeyRotationProof {
    fn message(&self) -> [u8; 40] {
        let mut msg = [0u8; 40];
        msg[..32].copy_from_slice(&self.new_key);
        msg[32..40].copy_from_slice(&self.epoch.to_le_bytes());
        msg
    }

    /// Verifies a rotation authorization signed by the old publisher private key.
    pub fn verify(&self) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.old_key) else { return false; };
        let signature = Signature::from_bytes(&self.proof_signature);
        key.verify(&self.message(), &signature).is_ok()
    }
}

pub struct RevocationRegistry {
    pub revoked_packages: BTreeMap<String, RevocationRecord>,
    pub revoked_keys: BTreeMap<[u8; 32], RevocationRecord>,
    pub rotated_keys: BTreeMap<String, [u8; 32]>,
    /// Publisher public keys the owner of this device installed, each with the
    /// publisher identity recorded alongside it.
    ///
    /// WHY this map is the only trust root: a key that is not in it is not
    /// trusted, whatever else the image happens to contain. There is no
    /// compiled-in public key and no built-in publisher.
    pub trusted_keys: BTreeMap<[u8; 32], String>,
    /// Publisher public keys the owner installed for *updates*: the keys whose
    /// signatures make an update package acceptable to this device.
    ///
    /// WHY THIS IS A SEPARATE MAP AND NOT A FLAG ON THE OTHER ONE: a
    /// publisher the owner trusts to install an application is not thereby
    /// trusted to replace the operating system image. One map would make every
    /// application publisher an operating-system publisher, which is a
    /// privilege the owner never granted. The update trust root is installed
    /// by the same owner's act, on the same channel, and it says only one
    /// thing: this key may sign an image for this device.
    pub trusted_update_keys: BTreeMap<[u8; 32], String>,
    /// Post-quantum publisher roots the owner installed for *application*
    /// packages, each with the publisher identity recorded alongside it.
    ///
    /// WHY A SEPARATE MAP FROM THE CLASSICAL ONE: an ML-DSA root is thousands
    /// of bytes and an Ed25519 root is 32, so they cannot be one map of one
    /// key type. Keeping them apart also keeps the identifier spaces apart: a
    /// classical root is named by its own bytes and a post-quantum root by the
    /// SHA-256 digest of its public key, which is the name the envelope uses.
    pub trusted_pq_keys: BTreeMap<[u8; 32], PqTrustRoot>,
    /// Post-quantum publisher roots the owner installed for *update* artifacts.
    ///
    /// WHY THE TRUST DOMAINS STAY SEPARATE: a publisher the owner trusts to
    /// install an application is not thereby trusted to replace the operating
    /// system image. The same rule the classical roots follow applies to the
    /// post-quantum ones.
    pub trusted_update_pq_keys: BTreeMap<[u8; 32], PqTrustRoot>,
    /// The durable floor on update-domain admission, restored from the
    /// post-quantum trust record at seed time.
    ///
    /// WHY this is registry state and not a per-call journal read: the floor
    /// is consulted on every OTA admission and boot verification, and the
    /// restored state is the device's truth for the whole boot. The record
    /// that carries it is the same record that carries the roots, written by
    /// the same producer, so the floor and the provisioning act commit
    /// together.
    pub pq_admission_floor: PqAdmissionFloor,
    /// Test-only per-instance persist overrides (0=real device, 1=succeed, 2=fail, 3=succeed once then fail).
    #[cfg(test)]
    persist_crl_mode: core::cell::Cell<u8>,
    #[cfg(test)]
    persist_trust_mode: core::cell::Cell<u8>,
}

impl RevocationRegistry {
    pub const fn new() -> Self {
        Self {
            revoked_packages: BTreeMap::new(),
            revoked_keys: BTreeMap::new(),
            rotated_keys: BTreeMap::new(),
            trusted_keys: BTreeMap::new(),
            trusted_update_keys: BTreeMap::new(),
            trusted_pq_keys: BTreeMap::new(),
            trusted_update_pq_keys: BTreeMap::new(),
            pq_admission_floor: PqAdmissionFloor::Absent,
            #[cfg(test)]
            persist_crl_mode: core::cell::Cell::new(0),
            #[cfg(test)]
            persist_trust_mode: core::cell::Cell::new(0),
        }
    }

    /// Journals the revocation list.
    ///
    /// WHY the image is built first and refused before anything is written: a
    /// journal that holds fewer records than the registry does is a registry
    /// whose revocations are lost at the next reboot, and a lost revocation is
    /// a publisher key that is trusted again -- which is the one outcome this
    /// list exists to prevent. The refusal has to arrive before the commit, so
    /// the caller's rollback runs and the revocation is reported as the failure
    /// it is.
    fn persist(&self) -> Result<(), ()> {
        let mut buf = [0u8; 4096];
        let len = self.journal_image(&mut buf)?;
        #[cfg(test)]
        match self.persist_crl_mode.get() {
            1 => return Ok(()),
            2 => return Err(()),
            3 => {
                self.persist_crl_mode.set(2);
                return Ok(());
            }
            _ => {}
        }
        crate::storage::persistent::commit_kind(&buf[..len], 2).map(|_| ()).map_err(|_| ())
    }

    /// The journal image of the revocation list, or the refusal that keeps a
    /// revocation from being dropped on the way to the journal.
    ///
    /// WHY the two kinds of record share one budget: the journal holds
    /// `MAX_PERSISTED_RECORDS` records in all, packages first and keys in
    /// what is left. A registry that counted each kind against that budget
    /// separately would hold twice as many records as the journal can carry,
    /// and the ones past the journal's end would be reported as persisted and
    /// then be gone at the next reboot.
    ///
    /// WHY the count is compared with what was written and not only against
    /// the budget: a record that did not reach the journal is a revocation that
    /// did not happen, whatever the budget said.
    fn journal_image(&self, buf: &mut [u8; 4096]) -> Result<usize, ()> {
        let total = self
            .revoked_packages
            .len()
            .saturating_add(self.revoked_keys.len());
        if total > MAX_PERSISTED_RECORDS {
            return Err(());
        }
        buf[0..4].copy_from_slice(REVOCATION_MAGIC);
        let mut pos = 5usize;
        let mut count = 0usize;

        for (id, rec) in self.revoked_packages.iter().take(MAX_PERSISTED_RECORDS) {
            if pos + RECORD_SIZE > buf.len() { break; }
            let idb = id.as_bytes();
            if idb.is_empty() || idb.len() > 32 || idb.contains(&0) {
                return Err(());
            }
            buf[pos..pos + 32].fill(0);
            buf[pos..pos + idb.len()].copy_from_slice(idb);
            pos += 32;
            buf[pos] = rec.reason as u8; pos += 1;
            buf[pos..pos + 8].copy_from_slice(&rec.revoked_at_epoch.to_le_bytes()); pos += 8;
            write_fixed_utf8_slot(&mut buf[pos..pos + 32], &rec.issuer);
            pos += 32;
            buf[pos..pos + 32].fill(0); pos += 32;
            count += 1;
        }

        for (key, rec) in self.revoked_keys.iter().take(MAX_PERSISTED_RECORDS.saturating_sub(count)) {
            if pos + RECORD_SIZE > buf.len() { break; }
            buf[pos..pos + 32].copy_from_slice(key);
            pos += 32;
            buf[pos] = 0x80 | rec.reason as u8; pos += 1;
            buf[pos..pos + 8].copy_from_slice(&rec.revoked_at_epoch.to_le_bytes()); pos += 8;
            write_fixed_utf8_slot(&mut buf[pos..pos + 32], &rec.issuer);
            pos += 32;
            buf[pos..pos + 32].fill(0); pos += 32;
            count += 1;
        }

        if count != total {
            // WHY this is a refusal and not a shorter journal: a record that did
            // not reach the journal is a revocation that did not happen, and a
            // revocation that is reported as done and is gone at the next reboot
            // is a publisher key that is trusted again.
            return Err(());
        }

        buf[4] = count as u8;
        Ok(pos)
    }

    pub fn restore(&mut self) -> bool {
        let mut buf = [0u8; 4096];
        let Ok(Some((_generation, len))) =
            crate::storage::persistent::load_latest_kind(&mut buf, 2) else { return false; };
        self.restore_from_image(&buf[..len])
    }

    fn restore_from_image(&mut self, buf: &[u8]) -> bool {
        if buf.len() < 5 || &buf[..4] != REVOCATION_MAGIC { return false; }

        let count = buf[4] as usize;
        if count > MAX_PERSISTED_RECORDS { return false; }
        let mut packages = BTreeMap::new();
        let mut keys = BTreeMap::new();
        let mut pos = 5usize;
        for _ in 0..count {
            if pos + RECORD_SIZE > buf.len() { return false; }
            let target = &buf[pos..pos + 32];
            let target_len = target.iter().position(|b| *b == 0).unwrap_or(32);
            pos += 32;
            let kind = buf[pos]; pos += 1;
            let epoch = u64::from_le_bytes([
                buf[pos],buf[pos+1],buf[pos+2],buf[pos+3],
                buf[pos+4],buf[pos+5],buf[pos+6],buf[pos+7],
            ]); pos += 8;
            let issuer_raw = &buf[pos..pos + 32];
            let issuer_len = issuer_raw.iter().position(|b| *b == 0).unwrap_or(32);
            let issuer = match core::str::from_utf8(&issuer_raw[..issuer_len]) {
                Ok(v) => v.to_string(), Err(_) => return false
            };
            pos += 32;
            pos += 32;
            let reason = match kind & 0x7F {
                1 => RevocationReason::KeyCompromised,
                2 => RevocationReason::MaliciousBehavior,
                3 => RevocationReason::SupersededByRotation,
                4 => RevocationReason::Expired,
                _ => return false,
            };

            if kind & 0x80 == 0 {
                if target_len == 0 { return false; }
                let id = match core::str::from_utf8(&target[..target_len]) {
                    Ok(v) => v.to_string(), Err(_) => return false
                };
                packages.insert(id.clone(), RevocationRecord {
                    target_id: id, reason, revoked_at_epoch: epoch, issuer,
                });
            } else {
                let mut key = [0u8; 32];
                key.copy_from_slice(target);
                keys.insert(key, RevocationRecord {
                    target_id: String::from("KEY_REVOCATION"),
                    reason, revoked_at_epoch: epoch, issuer,
                });
            }
        }
        if pos != buf.len() { return false; }
        self.revoked_packages = packages;
        self.revoked_keys = keys;
        true
    }

    fn persist_trusted_keys(&self) -> Result<(), ()> {
        if self.trusted_keys.len() > MAX_PERSISTED_RECORDS {
            return Err(());
        }
        let mut buf = [0u8; 4096];
        buf[0..4].copy_from_slice(TRUST_MAGIC);
        let count = self.trusted_keys.len();
        buf[4] = count as u8;
        let mut pos = 5usize;
        for (key, publisher) in self.trusted_keys.iter() {
            if pos + TRUST_RECORD_SIZE > buf.len() { return Err(()); }
            buf[pos..pos + 32].copy_from_slice(key);
            pos += 32;
            write_fixed_utf8_slot(&mut buf[pos..pos + 32], publisher);
            pos += 32;
        }
        #[cfg(test)]
        match self.persist_trust_mode.get() {
            1 => return Ok(()),
            2 => return Err(()),
            _ => {}
        }
        crate::storage::persistent::commit_kind(&buf[..pos], 3).map(|_| ()).map_err(|_| ())
    }

    fn restore_trusted_keys(&mut self) -> bool {
        let mut buf = [0u8; 4096];
        let Ok(Some((_generation, len))) =
            crate::storage::persistent::load_latest_kind(&mut buf, 3) else { return false; };
        self.restore_trusted_keys_from_image(&buf[..len])
    }

    fn restore_trusted_keys_from_image(&mut self, buf: &[u8]) -> bool {
        if buf.len() < 5 || &buf[..4] != TRUST_MAGIC { return false; }
        let count = buf[4] as usize;
        if count > MAX_PERSISTED_RECORDS { return false; }
        let mut restored = BTreeMap::new();
        let mut pos = 5usize;
        for _ in 0..count {
            if pos + TRUST_RECORD_SIZE > buf.len() { return false; }
            let mut key = [0u8; 32];
            key.copy_from_slice(&buf[pos..pos + 32]);
            pos += 32;
            let raw = &buf[pos..pos + 32];
            let end = raw.iter().position(|b| *b == 0).unwrap_or(32);
            let publisher = match core::str::from_utf8(&raw[..end]) {
                Ok(v) => v.to_string(),
                Err(_) => return false,
            };
            pos += 32;
            restored.insert(key, publisher);
        }
        if pos != buf.len() { return false; }
        self.trusted_keys = restored;
        true
    }

    /// Restores the device's persisted revocation list and publisher trust
    /// store.
    ///
    /// WHY this grants nothing: a root the OS installs for itself is a root
    /// that trusts every package signed with it, on every device. The store
    /// therefore holds exactly the roots the owner of the device installed,
    /// and a device that never had one installed trusts no publisher at all.
    pub fn seed(&mut self) {
        if self.restore() {
            serial_println!("[REVOCATION] persistent CRL restored.");
        }
        if self.restore_trusted_keys() {
            serial_println!(
                "[TRUST] {} operator-installed publisher trust root(s) restored.",
                self.trusted_keys.len()
            );
        } else {
            serial_println!(
                "[TRUST] No publisher trust root is installed on this device; every publisher is untrusted until the owner installs one."
            );
        }
        if self.restore_trusted_update_keys() {
            serial_println!(
                "[OTA] {} operator-installed update publisher key(s) restored.",
                self.trusted_update_keys.len()
            );
        } else {
            serial_println!(
                "[OTA] No update publisher key is installed on this device; every update package is untrusted until the owner installs one."
            );
        }
        match self.restore_pq_trust_roots() {
            PqTrustRestore::Restored => {
                serial_println!(
                    "[PQ] {} post-quantum publisher root(s) restored ({} for updates).",
                    self.trusted_pq_keys.len(),
                    self.trusted_update_pq_keys.len()
                );
                serial_println!(
                    "[PQ] admission_policy_floor={}",
                    self.pq_admission_floor_token()
                );
            }
            PqTrustRestore::Absent => {
                serial_println!(
                    "[PQ] No post-quantum publisher root is installed on this device; a hybrid signature cannot be verified until the owner installs one."
                );
                serial_println!(
                    "[PQ] admission_policy_floor=absent admission_defers=classical_staged"
                );
            }
            PqTrustRestore::Corrupt => {
                serial_println!(
                    "[PQ] ADMISSION_FLOOR corrupt: the post-quantum trust record could not be read; OTA and boot admission fail closed (hybrid required) until the owner re-provisions."
                );
                serial_println!(
                    "[PQ] admission_policy_floor=corrupt admission=fail_closed"
                );
            }
        }
    }

    /// Journals the update publisher keys the owner installed.
    ///
    /// WHY A SEPARATE RECORD AND A SEPARATE KIND: the record for application
    /// publishers and the record for update publishers say different things,
    /// and a device that restored one of them as the other would trust a
    /// publisher for the wrong thing. The kind is 9; kinds 1 to 8 are taken.
    fn persist_trusted_update_keys(&self) -> Result<(), ()> {
        if self.trusted_update_keys.len() > MAX_PERSISTED_RECORDS {
            return Err(());
        }
        let mut buf = [0u8; 4096];
        buf[0..4].copy_from_slice(UPDATE_TRUST_MAGIC);
        let count = self.trusted_update_keys.len();
        buf[4] = count as u8;
        let mut pos = 5usize;
        for (key, publisher) in self.trusted_update_keys.iter() {
            if pos + TRUST_RECORD_SIZE > buf.len() { return Err(()); }
            buf[pos..pos + 32].copy_from_slice(key);
            pos += 32;
            write_fixed_utf8_slot(&mut buf[pos..pos + 32], publisher);
            pos += 32;
        }
        crate::storage::persistent::commit_kind(&buf[..pos], 9).map(|_| ()).map_err(|_| ())
    }

    /// Restores the update publisher keys the owner installed.
    fn restore_trusted_update_keys(&mut self) -> bool {
        let mut buf = [0u8; 4096];
        let Ok(Some((_generation, len))) =
            crate::storage::persistent::load_latest_kind(&mut buf, 9) else { return false; };
        self.restore_trusted_update_keys_from_image(&buf[..len])
    }

    fn restore_trusted_update_keys_from_image(&mut self, buf: &[u8]) -> bool {
        if buf.len() < 5 || &buf[..4] != UPDATE_TRUST_MAGIC { return false; }
        let count = buf[4] as usize;
        if count > MAX_PERSISTED_RECORDS { return false; }
        let mut restored = BTreeMap::new();
        let mut pos = 5usize;
        for _ in 0..count {
            if pos + TRUST_RECORD_SIZE > buf.len() { return false; }
            let mut key = [0u8; 32];
            key.copy_from_slice(&buf[pos..pos + 32]);
            pos += 32;
            let raw = &buf[pos..pos + 32];
            let end = raw.iter().position(|b| *b == 0).unwrap_or(32);
            let publisher = match core::str::from_utf8(&raw[..end]) {
                Ok(v) => v.to_string(),
                Err(_) => return false,
            };
            pos += 32;
            restored.insert(key, publisher);
        }
        if pos != buf.len() { return false; }
        self.trusted_update_keys = restored;
        true
    }

    /// Installs an update publisher key, on behalf of the owner of the device.
    ///
    /// WHY THIS IS NOT `trust_key`: an update publisher may replace the
    /// operating system image, and an application publisher may not. The two
    /// trust roots are installed by the same owner through the same channel,
    /// and they are recorded in different places, so granting one never grants
    /// the other.
    pub fn trust_update_key(&mut self, key: [u8; 32], publisher: &str) -> Result<(), &'static str> {
        if is_system_publisher_identity(publisher) {
            return Err("platform publisher authority requires an authenticated provisioning channel");
        }
        if !self.trusted_update_keys.contains_key(&key)
            && self.trusted_update_keys.len() >= MAX_PERSISTED_RECORDS
        {
            return Err("update publisher trust store is full");
        }
        let previous = self.trusted_update_keys.get(&key).cloned();
        self.trusted_update_keys.insert(key, publisher.to_string());
        if self.persist_trusted_update_keys().is_err() {
            match previous {
                Some(old) => { self.trusted_update_keys.insert(key, old); }
                None => { self.trusted_update_keys.remove(&key); }
            }
            return Err("failed to persist update publisher trust root");
        }
        Ok(())
    }

    /// Whether the device trusts this key to sign an update package.
    ///
    /// WHY A REVOKED KEY IS NOT TRUSTED EVEN WHEN IT IS IN THE STORE: the
    /// revocation list is the owner's way of withdrawing a root, and a
    /// withdrawn root must stop working at once.
    pub fn is_update_key_trusted(&self, key: &[u8; 32]) -> bool {
        self.trusted_update_keys.contains_key(key) && !self.revoked_keys.contains_key(key)
    }

    /// The journal image of the post-quantum trust roots of both trust
    /// domains: the v2 record that carries both domains and the
    /// admission-policy floor in one commit.
    ///
    /// WHY ONE RECORD FOR BOTH DOMAINS: the two stores have the same shape and
    /// the same owner, and a record that carried one without the other would
    /// make a device's trust state depend on which kind was written last.
    /// WHY THE FLOOR RIDES IN THIS RECORD: the floor is raised by the same
    /// owner act that installs the root, so committing them together is what
    /// makes "provisioned" and "floor raised" one fact that cannot half-land.
    fn pq_trust_image(&self) -> Result<Vec<u8>, ()> {
        let mut image = Vec::with_capacity(PQ_TRUST_IMAGE_CAPACITY);
        image.extend_from_slice(PQ_TRUST_MAGIC_V2);
        image.push(self.trusted_pq_keys.len() as u8);
        image.push(self.trusted_update_pq_keys.len() as u8);
        image.push(Self::encode_pq_admission_floor(self.pq_admission_floor));
        image.push(0); // reserved
        write_pq_trust_records(&mut image, &self.trusted_pq_keys)?;
        write_pq_trust_records(&mut image, &self.trusted_update_pq_keys)?;
        Ok(image)
    }

    /// Journals the post-quantum trust roots of both trust domains, together
    /// with the admission floor.
    fn persist_pq_trust_roots(&self) -> Result<(), ()> {
        let image = self.pq_trust_image()?;
        crate::storage::persistent::commit_kind(&image, PQ_TRUST_JOURNAL_KIND)
            .map(|_| ())
            .map_err(|_| ())
    }

    /// Restores the post-quantum trust roots of both trust domains, and with
    /// them the admission floor the record carries.
    fn restore_pq_trust_roots(&mut self) -> PqTrustRestore {
        let mut buf = alloc::vec![0u8; PQ_TRUST_IMAGE_CAPACITY];
        match crate::storage::persistent::load_latest_kind(&mut buf, PQ_TRUST_JOURNAL_KIND) {
            Ok(Some((_generation, len))) => match self.restore_pq_trust_roots_from_image(&buf[..len]) {
                Ok(()) => PqTrustRestore::Restored,
                Err(()) => {
                    // WHY Corrupt and not Absent: the journal published a
                    // record here and this decoder cannot read it. That is
                    // committed state that failed, and reading it as
                    // "never provisioned" would fail open.
                    self.pq_admission_floor = PqAdmissionFloor::Corrupt;
                    PqTrustRestore::Corrupt
                }
            },
            // WHY `Unavailable` maps to Absent: no device is bound to consult
            // (a host harness, or a machine whose data disk never came
            // online). The roots themselves could not have been restored
            // either, so the device is in the never-provisioned state as far
            // as this boot knows, and admission defers to the legacy
            // triggers exactly as it always did.
            Ok(None) | Err(crate::storage::persistent::PersistentError::Unavailable) => {
                PqTrustRestore::Absent
            }
            Err(_) => {
                self.pq_admission_floor = PqAdmissionFloor::Corrupt;
                PqTrustRestore::Corrupt
            }
        }
    }

    /// Decodes one post-quantum trust-root image, legacy (`PQT1`) or current
    /// (`PQT2`), and installs the roots and the admission floor.
    ///
    /// WHY a legacy image synthesizes the floor: a device whose durable
    /// record holds roots was provisioned, and the ratchet that record
    /// implies must not be lost just because the record predates the field.
    /// A legacy image with roots in either domain restores with a Hybrid
    /// floor; a legacy image with no roots restores with no floor claim.
    fn restore_pq_trust_roots_from_image(&mut self, buf: &[u8]) -> Result<(), ()> {
        let (header_len, legacy) = if buf.len() >= 8 && &buf[..4] == PQ_TRUST_MAGIC_V2 {
            (8usize, false)
        } else if buf.len() >= 6 && &buf[..4] == PQ_TRUST_MAGIC {
            (6usize, true)
        } else {
            return Err(());
        };
        let package_count = buf[4] as usize;
        let update_count = buf[5] as usize;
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
            Self::decode_pq_admission_floor(buf[6]).ok_or(())?
        };
        let mut package = BTreeMap::new();
        let mut update = BTreeMap::new();
        let mut pos = header_len;
        for (count, target) in [(package_count, &mut package), (update_count, &mut update)] {
            for _ in 0..count {
                let Some((key_id, root, consumed)) = decode_pq_trust_record(&buf[pos..]) else {
                    return Err(());
                };
                pos += consumed;
                target.insert(key_id, root);
            }
        }
        if pos != buf.len() { return Err(()); }
        self.trusted_pq_keys = package;
        self.trusted_update_pq_keys = update;
        self.pq_admission_floor = floor;
        Ok(())
    }

    /// Installs a post-quantum publisher root for application packages.
    ///
    /// WHY THIS IS NOT `trust_key`: an Ed25519 root is 32 bytes and an ML-DSA
    /// root is not, and the two trust domains are still kept apart.
    pub fn trust_pq_key(
        &mut self,
        algorithm: SignatureAlgorithm,
        public_key: &[u8],
        publisher: &str,
    ) -> Result<(), &'static str> {
        if is_system_publisher_identity(publisher) {
            return Err("platform publisher authority requires an authenticated provisioning channel");
        }
        self.install_pq_trust_root(false, algorithm, public_key, publisher)
    }

    /// Installs a post-quantum publisher root for update artifacts.
    pub fn trust_update_pq_key(
        &mut self,
        algorithm: SignatureAlgorithm,
        public_key: &[u8],
        publisher: &str,
    ) -> Result<(), &'static str> {
        if is_system_publisher_identity(publisher) {
            return Err("platform publisher authority requires an authenticated provisioning channel");
        }
        self.install_pq_trust_root(true, algorithm, public_key, publisher)
    }

    /// Records a post-quantum root in a trust domain, in memory only.
    ///
    /// WHY this exists beside the journalled entry points: the journalled ones
    /// are fail-closed and roll the record back when the journal refuses the
    /// commit, so on a machine with no block device bound the trust decision
    /// itself cannot be observed. The state transition lives here, where the
    /// invariant tests can reach it.
    pub(crate) fn grant_pq_trust_root(
        &mut self,
        update_domain: bool,
        algorithm: SignatureAlgorithm,
        public_key: &[u8],
        publisher: &str,
    ) -> Result<(), &'static str> {
        let expected = pq_public_key_len(algorithm)
            .ok_or("only ML-DSA trust roots are supported")?;
        if public_key.len() != expected {
            return Err("post-quantum public key has the wrong length");
        }
        if publisher.is_empty() || publisher.len() > 32 {
            return Err("publisher identity exceeds the trust-record slot");
        }
        let key_id = pq_key_id(public_key);
        let root = PqTrustRoot {
            algorithm,
            public_key: public_key.to_vec(),
            publisher: publisher.to_string(),
        };
        let store = if update_domain {
            &mut self.trusted_update_pq_keys
        } else {
            &mut self.trusted_pq_keys
        };
        if !store.contains_key(&key_id) && store.len() >= MAX_PQ_TRUST_ROOTS {
            return Err("post-quantum trust store is full");
        }
        store.insert(key_id, root);
        Ok(())
    }

    /// The state transition the journalled installation performs, with the
    /// journal commit and its rollback around it.
    fn install_pq_trust_root(
        &mut self,
        update_domain: bool,
        algorithm: SignatureAlgorithm,
        public_key: &[u8],
        publisher: &str,
    ) -> Result<(), &'static str> {
        let key_id = pq_key_id(public_key);
        let previous = if update_domain {
            self.trusted_update_pq_keys.get(&key_id).cloned()
        } else {
            self.trusted_pq_keys.get(&key_id).cloned()
        };
        let previous_floor = self.pq_admission_floor;
        self.grant_pq_trust_root(update_domain, algorithm, public_key, publisher)?;
        // WHY the floor ratchets with the root: provisioning a post-quantum
        // root is the owner's act that moves this device to hybrid admission.
        // The ratchet is unconditional in the trust domain -- the floor is a
        // statement about the device, not about one key -- and it commits in
        // the same journal record as the roots, so the record can never say
        // "provisioned" while the floor says "classical".
        self.ratchet_admission_floor();
        if self.persist_pq_trust_roots().is_err() {
            let store = if update_domain {
                &mut self.trusted_update_pq_keys
            } else {
                &mut self.trusted_pq_keys
            };
            match previous {
                Some(old) => { store.insert(key_id, old); }
                None => { store.remove(&key_id); }
            }
            self.pq_admission_floor = previous_floor;
            return Err("failed to persist post-quantum trust root");
        }
        Ok(())
    }

    /// The post-quantum root an application-package signature names.
    ///
    /// WHY the revocation list is consulted here: this is the only place the
    /// kernel asks for a root by name, and a root the owner withdrew has to
    /// stop working at once.
    pub fn pq_trust_root(&self, key_id: &[u8; 32]) -> Option<&PqTrustRoot> {
        if self.revoked_keys.contains_key(key_id) { return None; }
        self.trusted_pq_keys.get(key_id)
    }

    /// The post-quantum root an update-artifact signature names.
    pub fn update_pq_trust_root(&self, key_id: &[u8; 32]) -> Option<&PqTrustRoot> {
        if self.revoked_keys.contains_key(key_id) { return None; }
        self.trusted_update_pq_keys.get(key_id)
    }

    /// Whether the device trusts this post-quantum root for an application
    /// package, and only while it is not revoked.
    pub fn is_pq_key_trusted(&self, key_id: &[u8; 32]) -> bool {
        self.trusted_pq_keys.contains_key(key_id) && !self.revoked_keys.contains_key(key_id)
    }

    /// Whether the device trusts this post-quantum root for an update artifact.
    pub fn is_update_pq_key_trusted(&self, key_id: &[u8; 32]) -> bool {
        self.trusted_update_pq_keys.contains_key(key_id) && !self.revoked_keys.contains_key(key_id)
    }

    /// Whether any post-quantum root in the update trust domain is still
    /// trusted.
    ///
    /// WHY trusted and not merely present: a root the owner revoked must not
    /// keep the legacy root-presence trigger engaged. A presence-keyed gate
    /// on the raw map refuses every update when the only root is revoked
    /// (fail-closed on everything) while an absent root admits classical
    /// (fail-open) -- the two states of one map, two opposite policies. The
    /// durable floor ([`Self::pq_admission_floor`]) is the switch that
    /// decides; this trigger only carries devices whose provisioning predates
    /// the floor.
    pub fn has_trusted_update_pq_root(&self) -> bool {
        self.trusted_update_pq_keys
            .keys()
            .any(|key_id| !self.revoked_keys.contains_key(key_id))
    }

    /// Whether update-domain admission (OTA, boot) must require a hybrid
    /// envelope.
    ///
    /// The decision, in order of authority:
    /// - a `Corrupt` floor fails closed: hybrid is required, because the
    ///   device cannot prove its floor is low;
    /// - a floor at or above Hybrid requires hybrid unconditionally, even
    ///   when no update PQ root is currently trusted (the ratchet outlives
    ///   the revocation of the root that raised it);
    /// - otherwise the legacy triggers decide: a trusted (non-revoked) update
    ///   PQ root, or the caller's own observation that the artifact carries a
    ///   trailing envelope.
    pub fn requires_hybrid_update_admission(&self) -> bool {
        let floor_requires = match self.pq_admission_floor {
            PqAdmissionFloor::Corrupt => true,
            PqAdmissionFloor::Set(level) => matches!(
                level,
                ProtectionLevel::Hybrid | ProtectionLevel::PostQuantumOnly
            ),
            PqAdmissionFloor::Absent => false,
        };
        floor_requires || self.has_trusted_update_pq_root()
    }

    /// The stable token for the admission floor, for serial reports.
    pub fn pq_admission_floor_token(&self) -> &'static str {
        match self.pq_admission_floor {
            PqAdmissionFloor::Absent => "absent",
            PqAdmissionFloor::Corrupt => "corrupt",
            PqAdmissionFloor::Set(ProtectionLevel::ClassicalOnly) => "classical",
            PqAdmissionFloor::Set(_) => "hybrid",
        }
    }

    /// The floor byte a trust-root image carries.
    ///
    /// WHY Corrupt encodes as Hybrid: the ratchet treats a Corrupt floor as
    /// the highest state (admission already fails closed on it), so the
    /// commit that repairs the record commits the floor the device has
    /// been enforcing, never a weaker one.
    fn encode_pq_admission_floor(floor: PqAdmissionFloor) -> u8 {
        match floor {
            PqAdmissionFloor::Absent
            | PqAdmissionFloor::Set(ProtectionLevel::ClassicalOnly) => 0,
            PqAdmissionFloor::Set(_) | PqAdmissionFloor::Corrupt => 2,
        }
    }

    /// Decodes the floor byte a trust-root image carries.
    ///
    /// WHY byte 1 clamps upward: this writer never commits
    /// PostQuantumOnly, so a byte it did not produce is either corruption or
    /// a stranger. Clamping to the highest floor the device enforces fails
    /// closed; any other unknown byte refuses the whole record.
    fn decode_pq_admission_floor(byte: u8) -> Option<PqAdmissionFloor> {
        match byte {
            0 => Some(PqAdmissionFloor::Set(ProtectionLevel::ClassicalOnly)),
            1 | 2 => Some(PqAdmissionFloor::Set(ProtectionLevel::Hybrid)),
            _ => None,
        }
    }

    /// Ratchets the admission floor to Hybrid.
    ///
    /// WHY the ratchet only moves up: provisioning a post-quantum root is the
    /// owner's act that moves this device to hybrid admission, and nothing
    /// about that act is reversible by a later artifact, a later revocation,
    /// or a restored image. Lowering the floor would require an owner act on
    /// the provisioning channel itself; no such act exists yet, and until one
    /// does the floor is monotonic.
    fn ratchet_admission_floor(&mut self) {
        let already_at_least_hybrid = matches!(
            self.pq_admission_floor,
            PqAdmissionFloor::Corrupt
                | PqAdmissionFloor::Set(ProtectionLevel::Hybrid)
                | PqAdmissionFloor::Set(ProtectionLevel::PostQuantumOnly)
        );
        if !already_at_least_hybrid {
            self.pq_admission_floor = PqAdmissionFloor::Set(ProtectionLevel::Hybrid);
        }
    }

    pub fn revoke_package(&mut self, package_id: &str, reason: RevocationReason, epoch: u64, issuer: &str) -> Result<(), &'static str> {
        if package_id.is_empty() || package_id.as_bytes().len() > 32 || package_id.as_bytes().contains(&0) {
            return Err("package id exceeds revocation slot capacity");
        }
        let previous = self.revoked_packages.get(package_id).cloned();
        self.place_package_on_crl(package_id, reason, epoch, issuer)?;
        if self.persist().is_err() {
            match previous {
                Some(old) => { self.revoked_packages.insert(package_id.to_string(), old); }
                None => { self.revoked_packages.remove(package_id); }
            }
            return Err("failed to persist package revocation");
        }
        serial_println!("[REVOCATION] Package '{}' placed on CRL (Reason: {:?}).", package_id, reason);
        Ok(())
    }

    /// Places a package on the CRL in memory.
    ///
    /// WHY the budget is shared with the key revocations and not counted per
    /// kind: the journal carries `MAX_PERSISTED_RECORDS` records in all, so a
    /// registry that counted each kind against that budget separately could
    /// hold twice as many as the journal can carry, and the ones past its end
    /// would be reported as persisted and be gone at the next reboot.
    pub(crate) fn place_package_on_crl(&mut self, package_id: &str, reason: RevocationReason, epoch: u64, issuer: &str) -> Result<(), &'static str> {
        if !self.revoked_packages.contains_key(package_id) && self.crl_is_full() {
            return Err("package revocation registry is full");
        }
        self.revoked_packages.insert(package_id.to_string(), RevocationRecord {
            target_id: package_id.to_string(),
            reason,
            revoked_at_epoch: epoch,
            issuer: issuer.to_string(),
        });
        Ok(())
    }

    pub fn revoke_key(&mut self, key: &[u8; 32], reason: RevocationReason, epoch: u64, issuer: &str) -> Result<(), &'static str> {
        let previous = self.revoked_keys.get(key).cloned();
        self.place_key_on_crl(key, reason, epoch, issuer)?;
        if self.persist().is_err() {
            match previous {
                Some(old) => { self.revoked_keys.insert(*key, old); }
                None => { self.revoked_keys.remove(key); }
            }
            return Err("failed to persist key revocation");
        }
        serial_println!("[REVOCATION] Key 0x{:02X}{:02X}... placed on CRL (Reason: {:?}).", key[0], key[1], reason);
        Ok(())
    }

    /// Places a key on the CRL in memory.
    ///
    /// WHY the mutation is separate from the journal commit above: a revocation
    /// the journal refused must leave no trace, and that compensation is only
    /// observable when the commit can fail — which is every machine that has no
    /// block device bound, including every host unit test. Keeping the state
    /// transition here lets the decision rule in `is_key_trusted` be checked
    /// directly instead of only through an unreachable durability path.
    pub(crate) fn place_key_on_crl(&mut self, key: &[u8; 32], reason: RevocationReason, epoch: u64, issuer: &str) -> Result<(), &'static str> {
        if !self.revoked_keys.contains_key(key) && self.crl_is_full() {
            return Err("key revocation registry is full");
        }
        self.revoked_keys.insert(*key, RevocationRecord {
            target_id: String::from("KEY_REVOCATION"), reason,
            revoked_at_epoch: epoch, issuer: issuer.to_string(),
        });
        Ok(())
    }

    /// Whether the revocation list has no room for one more record.
    ///
    /// WHY the two kinds of record are counted together: the journal holds
    /// `MAX_PERSISTED_RECORDS` records in all, packages first and keys in
    /// what is left, so a registry that filled each kind against that budget
    /// on its own would hold twice as many records as the journal can carry.
    /// The ones past the journal's end would be reported as persisted and be
    /// gone at the next reboot -- and a revoked publisher key that is gone at
    /// the next reboot is a publisher key that is trusted again.
    fn crl_is_full(&self) -> bool {
        self.revoked_packages
            .len()
            .saturating_add(self.revoked_keys.len())
            >= MAX_PERSISTED_RECORDS
    }

    pub fn is_package_revoked(&self, package_id: &str) -> bool {
        self.revoked_packages.contains_key(package_id)
    }

    pub fn is_key_revoked(&self, key: &[u8; 32]) -> bool {
        self.revoked_keys.contains_key(key)
    }

    /// Installs a publisher public key into the device trust store, on behalf
    /// of the owner of the device.
    ///
    /// WHY this is the only way a publisher becomes trusted: the OS ships no
    /// public key of its own, so a trust root exists on a device only because
    /// the owner installed it here. The record is journalled, so it survives a
    /// reboot, and it is rolled back when the journal refuses the commit
    /// rather than leaving behind a root the device cannot explain.
    ///
    /// WHY a platform identity is refused here: the console that reaches this
    /// function is not an authenticated provisioning channel, so it must not
    /// be able to mint device-wide administration (capability 18). Platform
    /// authority has to come from a channel that can prove it is the
    /// platform.
    ///
    /// This method intentionally has no userspace syscall wrapper: granting a
    /// publisher root is the device owner's act, not an application authority.
    pub fn trust_key(&mut self, key: [u8; 32], publisher: &str) -> Result<(), &'static str> {
        if is_system_publisher_identity(publisher) {
            return Err("platform publisher authority requires an authenticated provisioning channel");
        }
        self.install_root(key, publisher)
    }

    /// Journals a publisher public key into the device trust store.
    ///
    /// WHY this is separate from `trust_key`: `trust_key` is the entry point
    /// an unprivileged console can reach, so it refuses platform identities,
    /// while a key rotation has to be able to carry an identity that was
    /// already authenticated when it was first installed. The state transition
    /// and the journal commit are the same in both cases.
    fn install_root(&mut self, key: [u8; 32], publisher: &str) -> Result<(), &'static str> {
        let previous = self.trusted_keys.get(&key).cloned();
        self.grant_trust_root(key, publisher)?;
        if self.persist_trusted_keys().is_err() {
            match previous {
                Some(old) => { self.trusted_keys.insert(key, old); }
                None => { self.trusted_keys.remove(&key); }
            }
            return Err("failed to persist publisher trust root");
        }
        Ok(())
    }

    /// Records a publisher key in the device trust store, in memory only.
    ///
    /// WHY this exists beside `trust_key`: a trust root that only ever reaches
    /// RAM disappears at the next reboot, leaving the publisher silently
    /// untrusted, so `trust_key` is deliberately fail-closed and rolls the
    /// record back whenever the journal refuses the commit. That is correct,
    /// but it also means the trust decision itself cannot be observed on a
    /// machine with no block device bound. The state transition therefore lives
    /// here, where the invariant test can reach it.
    ///
    /// WHY this is not a second kind of trust root: it writes into the same
    /// store `trust_key` writes into, so a key recorded here is trusted only
    /// while the record survives, and it is withdrawn by the same CRL.
    pub(crate) fn grant_trust_root(&mut self, key: [u8; 32], publisher: &str) -> Result<(), &'static str> {
        if !self.trusted_keys.contains_key(&key) && self.trusted_keys.len() >= MAX_PERSISTED_RECORDS {
            return Err("publisher trust store is full");
        }
        self.trusted_keys.insert(key, publisher.to_string());
        Ok(())
    }

    /// Returns true only for a publisher public key the owner of this device
    /// installed, and only while that key is not revoked.
    ///
    /// WHY there is no built-in root: a public key compiled into the OS is
    /// shipped to every device and to everyone who reads the image, so any
    /// package signed with the matching private key would be trusted
    /// everywhere. Trust therefore comes only from the owner's own
    /// installation record, and an unknown publisher is untrusted.
    pub fn is_key_trusted(&self, key: &[u8; 32]) -> bool {
        if self.is_key_revoked(key) {
            return false;
        }
        self.trusted_keys.contains_key(key)
    }

    /// Returns the publisher identity recorded with an installed trust root.
    ///
    /// WHY this exists: a caller that reports on a package needs to name the
    /// publisher it actually verified against, and "the key was in the trust
    /// store" is not that name. A key the owner never installed has no
    /// publisher identity, and this returns `None` for it rather than a
    /// placeholder.
    pub fn trusted_publisher(&self, key: &[u8; 32]) -> Option<&str> {
        if !self.is_key_trusted(key) {
            return None;
        }
        self.trusted_keys.get(key).map(|publisher| publisher.as_str())
    }

    /// Returns true if the key is trusted and belongs to an authorized system/platform publisher.
    ///
    /// WHY the publisher identity is read from the trust store and not from
    /// the image: platform authority is a claim about the device, so it can
    /// only be carried by a root the owner of the device installed under a
    /// platform identity. There is no built-in platform publisher.
    pub fn is_system_publisher(&self, key: &[u8; 32]) -> bool {
        if !self.is_key_trusted(key) {
            return false;
        }
        match self.trusted_keys.get(key) {
            Some(publisher) => is_system_publisher_identity(publisher),
            None => false,
        }
    }

    /// Resolves the publisher identity a key rotation must carry forward.
    ///
    /// WHY the identity comes from the trust store and not from the proof:
    /// the rotation proof signs the new key and the epoch, and it does not
    /// sign the publisher name. A name taken from the proof would therefore
    /// let any trusted publisher rename itself into the platform namespace
    /// and mint capability 18 for its own successor key.
    fn rotation_publisher(&self, old_key: &[u8; 32]) -> Result<String, &'static str> {
        self.trusted_keys
            .get(old_key)
            .cloned()
            .ok_or("Old key has no recorded publisher identity")
    }

    /// Applies a publisher key rotation.
    ///
    /// WHY the new key inherits the identity recorded for the old key: the
    /// rotation proof signs the new key and the epoch, and it does not sign
    /// the publisher name. A label taken from the proof would therefore let
    /// any trusted publisher rename itself into the platform namespace and
    /// mint capability 18 for its own successor key.
    pub fn apply_key_rotation(&mut self, proof: &KeyRotationProof) -> Result<(), &'static str> {
        if !proof.verify() { return Err("Invalid key rotation cryptographic proof"); }
        if !self.is_key_trusted(&proof.old_key) { return Err("Old key is not a trusted publisher root"); }
        if self.is_key_revoked(&proof.old_key) { return Err("Old key is revoked; cannot be rotated"); }
        if proof.old_key == proof.new_key { return Err("New key must differ from old key"); }
        let publisher = self.rotation_publisher(&proof.old_key)?;
        if !self.trusted_keys.contains_key(&proof.new_key) && self.trusted_keys.len() >= MAX_PERSISTED_RECORDS {
            return Err("publisher trust store is full");
        }

        let previous_rotated = self.rotated_keys.get(&publisher).copied();
        let previous_old_revocation = self.revoked_keys.get(&proof.old_key).cloned();

        self.rotated_keys.insert(publisher.clone(), proof.new_key);
        if self.revoke_key(&proof.old_key, RevocationReason::SupersededByRotation, proof.epoch, &publisher).is_err() {
            match previous_rotated {
                Some(old) => { self.rotated_keys.insert(publisher.clone(), old); }
                None => { self.rotated_keys.remove(&publisher); }
            }
            return Err("failed to persist key rotation");
        }

        if self.install_root(proof.new_key, &publisher).is_err() {
            let persisted_revocation = self.revoked_keys.get(&proof.old_key).cloned();
            match previous_old_revocation {
                Some(old) => { self.revoked_keys.insert(proof.old_key, old); }
                None => { self.revoked_keys.remove(&proof.old_key); }
            }
            if self.persist().is_err() {
                // Rollback to disk failed: keep RAM aligned with the persisted CRL on disk.
                match persisted_revocation {
                    Some(persisted) => { self.revoked_keys.insert(proof.old_key, persisted); }
                    None => { self.revoked_keys.remove(&proof.old_key); }
                }
                match previous_rotated {
                    Some(old) => { self.rotated_keys.insert(publisher.clone(), old); }
                    None => { self.rotated_keys.remove(&publisher); }
                }
                serial_println!("[KEY ROTATION] Rollback persistence failed for '{}'; keeping fail-closed revocation state.", publisher);
                return Err("failed to persist key rotation rollback");
            }
            match previous_rotated {
                Some(old) => { self.rotated_keys.insert(publisher.clone(), old); }
                None => { self.rotated_keys.remove(&publisher); }
            }
            return Err("failed to persist key rotation");
        }

        serial_println!("[KEY ROTATION] Publisher '{}' rotated key successfully to epoch {}.", publisher, proof.epoch);
        Ok(())
    }
}

pub static REVOCATION_REGISTRY: Mutex<RevocationRegistry> = Mutex::new(RevocationRegistry::new());

/// Writes the post-quantum roots of one trust domain into an image.
fn write_pq_trust_records(
    image: &mut Vec<u8>,
    roots: &BTreeMap<[u8; 32], PqTrustRoot>,
) -> Result<(), ()> {
    for (key_id, root) in roots.iter() {
        let expected = pq_public_key_len(root.algorithm).ok_or(())?;
        if root.public_key.len() != expected { return Err(()); }
        image.extend_from_slice(&root.algorithm.id().to_le_bytes());
        image.extend_from_slice(key_id);
        let label_start = image.len();
        image.resize(label_start + 32, 0);
        write_fixed_utf8_slot(&mut image[label_start..], &root.publisher);
        image.extend_from_slice(&root.public_key);
    }
    Ok(())
}

/// Reads one post-quantum trust-root record: the key it is stored under, the
/// root itself, and how many bytes it occupied.
fn decode_pq_trust_record(
    buf: &[u8],
) -> Option<([u8; 32], PqTrustRoot, usize)> {
    if buf.len() < PQ_TRUST_RECORD_HEADER { return None; }
    let algorithm = SignatureAlgorithm::from_id(u16::from_le_bytes([buf[0], buf[1]]))?;
    let expected = pq_public_key_len(algorithm)?;
    let mut key_id = [0u8; 32];
    key_id.copy_from_slice(&buf[2..34]);
    let raw = &buf[34..66];
    let end = raw.iter().position(|b| *b == 0).unwrap_or(32);
    let publisher = core::str::from_utf8(&raw[..end]).ok()?.to_string();
    let key_end = PQ_TRUST_RECORD_HEADER + expected;
    if buf.len() < key_end { return None; }
    let public_key = &buf[PQ_TRUST_RECORD_HEADER..key_end];
    // WHY the identifier is recomputed here: a record filed under an
    // identifier its own public key does not hash to is a record that cannot
    // name itself. The resolve-time recheck in the verification seam makes
    // such a root unusable, but restoring it under the wrong name is a
    // misfiled record the kernel must refuse at the door, not carry into the
    // trust store and refuse again at every use.
    if !crate::crypto::constant_time_eq_32(&pq_key_id(public_key), &key_id) {
        return None;
    }
    Some((
        key_id,
        PqTrustRoot {
            algorithm,
            public_key: public_key.to_vec(),
            publisher,
        },
        key_end,
    ))
}

/// Publisher identities that may hold system platform authority.
///
/// WHY an explicit allowlist and a delimited namespace rather than a bare
/// prefix: `org.interos` as a prefix also matches `org.interos-evil` and
/// `org.interosX`, so a publisher record naming itself after the namespace
/// without belonging to it would have been granted platform authority. The two
/// fixed identities are matched exactly and the namespace test carries the
/// separating dot.
///
/// These strings are written when a trust root is provisioned. They are never
/// supplied by a package, so this list cannot be widened by anyone who merely
/// installs software.
pub const SYSTEM_PUBLISHER_IDENTITIES: [&str; 2] = ["system", "platform"];

/// The delimited namespace reserved for first-party InterOS publishers.
pub const SYSTEM_PUBLISHER_NAMESPACE: &str = "org.interos.";

/// Returns true if `publisher` names a platform publisher.
pub fn is_system_publisher_identity(publisher: &str) -> bool {
    SYSTEM_PUBLISHER_IDENTITIES.contains(&publisher)
        || publisher.starts_with(SYSTEM_PUBLISHER_NAMESPACE)
}

/// A short, stable name for a publisher key.
///
/// WHY THE NAME IS DERIVED FROM THE KEY: the console line that installs an
/// update publisher key names the key, and the identity recorded beside it
/// has to be that key's own -- a line that could name any publisher would be
/// a line that could claim a publisher the key does not belong to.
pub fn publisher_fingerprint(key: &[u8; 32]) -> String {
    let mut out = String::with_capacity(16);
    for byte in key.iter().take(8) {
        out.push_str(&format!("{:02X}", byte));
    }
    out
}


#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Trust is granted by exactly one thing — a provisioned trust root — and
    /// revoked by exactly one thing — an entry on the CRL. Revocation must
    /// always win, and nothing else may make a key trusted.
    ///
    /// WHY this drives `grant_trust_root`/`place_key_on_crl` and not the public
    /// `trust_key`/`revoke_key`: those are journal-backed and fail closed, so on
    /// a host with no block device bound they refuse every mutation and the
    /// decision rule is unreachable. `durable_trust_state_agrees_with_the_
    /// reported_outcome` pins the public half.
    ///
    /// Pinning assertion: the third one, `!is_key_trusted` after the key is on
    /// the CRL — a key that is simultaneously trusted and revoked is the
    /// over-revocation/under-revocation confusion this invariant exists to
    /// forbid.
    #[test]
    fn trust_and_revocation_invariants() {
        let key = [7u8; 32];
        let mut r = RevocationRegistry::new();
        assert!(!r.is_key_trusted(&key), "an unknown key must never be trusted");
        r.grant_trust_root(key, "test-publisher").expect("the trust store has room");
        assert!(r.is_key_trusted(&key), "a provisioned trust root must be trusted");
        r.place_key_on_crl(&key, RevocationReason::KeyCompromised, 10, "root").expect("the CRL has room");
        assert!(r.is_key_revoked(&key));
        assert!(!r.is_key_trusted(&key), "revocation must always win over trust");
    }

    /// The public, journal-backed entry points must never leave in-memory state
    /// that disagrees with the outcome they reported to the caller.
    ///
    /// WHY this is asserted in both directions rather than as a fixed `Ok`/`Err`:
    /// a trust root or CRL entry that is only in RAM disappears at the next
    /// reboot, so `trust_key` rolls the record back when the journal refuses and
    /// `revoke_key` does the same. The invariant holds whichever side of the
    /// durability boundary the machine is on, so it is asserted that way.
    ///
    /// Pinning assertion: the two `assert_eq!`s comparing the returned outcome
    /// with the resulting trust state. If either entry point ever diverged —
    /// reporting success for a rolled-back record, or leaving a record behind
    /// after reporting refusal — one of them fires.
    #[test]
    fn durable_trust_state_agrees_with_the_reported_outcome() {
        let key = [11u8; 32];
        let mut r = RevocationRegistry::new();

        let provisioned = r.trust_key(key, "test-publisher");
        assert_eq!(provisioned.is_ok(), r.is_key_trusted(&key),
            "the trust store must agree with what trust_key reported");
        if let Err(reason) = provisioned {
            assert_eq!(reason, "failed to persist publisher trust root");
            assert!(r.trusted_keys.is_empty(), "a rolled-back trust root must not linger in memory");
        }

        let revoked = r.revoke_key(&key, RevocationReason::MaliciousBehavior, 12, "root");
        assert_eq!(revoked.is_ok(), r.is_key_revoked(&key),
            "the CRL must agree with what revoke_key reported");
        if let Err(reason) = revoked {
            assert_eq!(reason, "failed to persist key revocation");
            assert!(!r.is_key_revoked(&key), "a rolled-back revocation must not be reported as in force");
        }
    }

    /// A revoked key stays untrusted no matter how it is re-provisioned, and an
    /// untrusted key can never be promoted by rotation.
    ///
    /// Pinning assertion: `is_key_trusted` stays false after re-granting trust to
    /// an already-revoked key. `is_key_trusted` intersects the trust store with the
    /// CRL precisely so that a stale trust record cannot resurrect a compromised
    /// publisher.
    #[test]
    fn a_revoked_key_cannot_be_resurrected_by_reprovisioning() {
        let key = [13u8; 32];
        let mut r = RevocationRegistry::new();
        r.grant_trust_root(key, "test-publisher").expect("the trust store has room");
        r.place_key_on_crl(&key, RevocationReason::KeyCompromised, 20, "root").expect("the CRL has room");
        assert!(!r.is_key_trusted(&key));
        r.grant_trust_root(key, "test-publisher").expect("re-granting an existing key must not need a free slot");
        assert!(!r.is_key_trusted(&key),
            "a CRL entry must outrank a trust record written after it");
    }

    /// The exact set of publisher identities that may hold platform authority,
    /// and the lookalikes that must not.
    ///
    /// Pinning assertion: `org.interos-evil` is rejected. The previous check was
    /// `starts_with("org.interos")`, which accepted it along with
    /// `org.interosX`, so any publisher record naming itself after the namespace
    /// without belonging to it would have been granted platform authority --
    /// and platform authority is what gates capability 18.
    #[test]
    fn system_publisher_identity_accepts_only_delimited_namespace_members() {
        // Accepted: the two fixed identities and the delimited namespace.
        for accepted in [
            "system",
            "platform",
            "org.interos.",
            "org.interos.settings",
            "org.interos.compositor",
            "org.interos.service.powerd",
            "org.interos.a",
        ] {
            assert!(
                is_system_publisher_identity(accepted),
                "{:?} is a platform publisher identity", accepted
            );
        }

        // Rejected: lookalikes that a bare prefix test would have accepted.
        for rejected in [
            "org.interos-evil",
            "org.interosX",
            "org.interosomething",
            "org.interos",
            "org.Interos.settings",
            "ORG.INTEROS.settings",
            "system2",
            "platformx",
            " system",
            "system ",
            "System",
            "com.example.system",
            "not-system",
            "",
        ] {
            assert!(
                !is_system_publisher_identity(rejected),
                "{:?} must not be a platform publisher identity", rejected
            );
        }
    }

    /// `is_system_publisher` is the gate capability 18 depends on, and with no
    /// provisioning path reachable it must fail closed for every key.
    ///
    /// Pinning assertions: an unprovisioned key is never a system publisher, a
    /// trusted non-platform publisher is still refused, a revoked key is refused
    /// even when its publisher record is a platform identity, and only a trusted,
    /// unrevoked key recorded under a platform identity passes.
    #[test]
    fn capability_18_fails_closed_without_a_platform_trust_root() {
        let mut r = RevocationRegistry::new();

        let unprovisioned = [21u8; 32];
        assert!(!r.is_system_publisher(&unprovisioned),
            "an unprovisioned key must never be a system publisher");

        // A trusted publisher outside the platform namespace.
        let third_party = [22u8; 32];
        r.grant_trust_root(third_party, "com.example.vendor").expect("trust store has room");
        assert!(r.is_key_trusted(&third_party), "the key itself is trusted");
        assert!(!r.is_system_publisher(&third_party),
            "a trusted third-party publisher must not gain platform authority");

        // A trusted publisher that only looks like it is in the namespace.
        let lookalike = [23u8; 32];
        r.grant_trust_root(lookalike, "org.interos-evil").expect("trust store has room");
        assert!(!r.is_system_publisher(&lookalike),
            "a lookalike publisher must not gain platform authority");

        // A genuine platform publisher passes.
        let platform = [24u8; 32];
        r.grant_trust_root(platform, "org.interos.platform").expect("trust store has room");
        assert!(r.is_system_publisher(&platform),
            "a provisioned platform publisher must be recognised");

        // Revocation outranks the publisher record.
        r.place_key_on_crl(&platform, RevocationReason::KeyCompromised, 30, "root").expect("the CRL has room");
        assert!(!r.is_system_publisher(&platform),
            "a revoked key must not remain a system publisher");
    }

    /// The OS ships no publisher trust root of its own: a key the owner never
    /// installed is untrusted, and only the owner's installation record can
    /// make one trusted.
    ///
    /// WHY this replaces a built-in root: a public key compiled into the image
    /// is trusted by every device that ships it, and the matching private key
    /// is exactly what an attacker would want. Trust has to be an act of the
    /// device owner, not a property of the build.
    ///
    /// Pinning assertions: a fresh registry trusts nothing, `seed()` installs
    /// nothing of its own, a key becomes trusted only after an explicit
    /// installation, and revocation outranks that installation.
    #[test]
    fn no_publisher_key_is_trusted_until_the_owner_installs_it() {
        let mut r = RevocationRegistry::new();

        // 1. A device with no installed root trusts no publisher at all.
        assert!(r.trusted_keys.is_empty(), "the trust store starts empty");
        let unknown = [41u8; 32];
        assert!(!r.is_key_trusted(&unknown),
            "a key the owner never installed must not be trusted");
        assert!(!r.is_system_publisher(&unknown),
            "a key the owner never installed must not be a system publisher");
        assert_eq!(r.trusted_publisher(&unknown), None,
            "an uninstalled key must have no publisher identity");

        // 2. Restoring the device state installs nothing by itself.
        r.seed();
        assert!(r.trusted_keys.is_empty(),
            "seeding the registry must not install a trust root of its own");
        assert!(!r.is_key_trusted(&unknown),
            "seeding the registry must not make an unknown key trusted");

        // 3. The owner's installation is what makes a publisher trusted.
        r.grant_trust_root(unknown, "com.example.vendor").expect("the trust store has room");
        assert!(r.is_key_trusted(&unknown));
        assert_eq!(r.trusted_publisher(&unknown), Some("com.example.vendor"));
        assert!(!r.is_system_publisher(&unknown),
            "an ordinary publisher identity carries no platform authority");

        // 4. Revocation strictly outranks the installation record.
        r.place_key_on_crl(&unknown, RevocationReason::KeyCompromised, 40, "root")
            .expect("CRL has room");
        assert!(r.is_key_revoked(&unknown));
        assert!(!r.is_key_trusted(&unknown),
            "a revoked publisher key must be untrusted");
        assert_eq!(r.trusted_publisher(&unknown), None,
            "a revoked publisher key must report no trusted identity");
    }

    /// A publisher key the owner installed under a platform identity is the
    /// only thing that can carry device-wide administration, and the
    /// installation itself is what the owner did.
    ///
    /// Pinning assertions: the platform identity alone confers nothing, the
    /// installed key does, and revocation removes it again.
    #[test]
    fn platform_authority_comes_only_from_an_installed_root() {
        let mut r = RevocationRegistry::new();
        let platform = [42u8; 32];

        assert!(!r.is_system_publisher(&platform),
            "a platform identity that was never installed grants nothing");

        r.grant_trust_root(platform, "org.interos.platform").expect("the trust store has room");
        assert!(r.is_system_publisher(&platform),
            "an installed platform publisher must be recognised");

        r.place_key_on_crl(&platform, RevocationReason::KeyCompromised, 41, "root")
            .expect("CRL has room");
        assert!(!r.is_system_publisher(&platform),
            "a revoked key must not remain a system publisher");
    }

    /// The console that installs publisher roots is not an authenticated
    /// provisioning channel, so it must not be able to mint device-wide
    /// administration.
    ///
    /// Pinning assertion: the refusal names the policy rather than a storage
    /// failure, and the refused installation leaves no trust record behind.
    /// The post-quantum trust store follows the same rule as the classical one:
    /// nothing is trusted until the owner installs it, the two trust domains
    /// stay apart, and a revocation outranks the installation.
    ///
    /// Pinning assertions: a fresh registry trusts no post-quantum root, an
    /// installed root is trusted in its own domain only, and a revoked root is
    /// no longer handed out by either domain.
    #[test]
    fn a_post_quantum_root_is_trusted_only_where_the_owner_installed_it() {
        let mut r = RevocationRegistry::new();
        let key = vec![0x5Au8; ML_DSA_65_PUBLIC_KEY_LEN];
        let key_id = pq_key_id(&key);

        assert!(r.trusted_pq_keys.is_empty(), "the store starts empty");
        assert!(!r.is_pq_key_trusted(&key_id),
            "a root the owner never installed must not be trusted");

        r.grant_pq_trust_root(false, SignatureAlgorithm::MlDsa65, &key, "com.example.vendor")
            .expect("the post-quantum trust store has room");
        assert!(r.is_pq_key_trusted(&key_id));
        assert!(!r.is_update_pq_key_trusted(&key_id),
            "an application root must not serve the update domain");
        assert_eq!(r.pq_trust_root(&key_id).map(|root| root.algorithm),
                   Some(SignatureAlgorithm::MlDsa65));

        r.place_key_on_crl(&key_id, RevocationReason::KeyCompromised, 50, "root")
            .expect("the CRL has room");
        assert!(r.pq_trust_root(&key_id).is_none(),
            "a revoked root must not be handed out");
        assert!(!r.is_pq_key_trusted(&key_id));
    }

    /// The post-quantum trust image survives a round trip through its own
    /// bytes, with both trust domains and every public key intact.
    ///
    /// WHY this matters: the image is what survives a reboot. A root that is
    /// lost there is a publisher the device stops trusting, and a root that
    /// changes place is a root that verifies against the wrong key.
    #[test]
    fn the_post_quantum_trust_image_round_trips() {
        let mut r = RevocationRegistry::new();
        let package_key = vec![0x11u8; ML_DSA_65_PUBLIC_KEY_LEN];
        let update_key = vec![0x22u8; ML_DSA_87_PUBLIC_KEY_LEN];
        r.grant_pq_trust_root(false, SignatureAlgorithm::MlDsa65, &package_key, "pkg-publisher")
            .expect("the store has room");
        r.grant_pq_trust_root(true, SignatureAlgorithm::MlDsa87, &update_key, "update-publisher")
            .expect("the store has room");

        let mut image = Vec::new();
        image.extend_from_slice(PQ_TRUST_MAGIC);
        image.push(r.trusted_pq_keys.len() as u8);
        image.push(r.trusted_update_pq_keys.len() as u8);
        write_pq_trust_records(&mut image, &r.trusted_pq_keys).expect("the image is writable");
        write_pq_trust_records(&mut image, &r.trusted_update_pq_keys).expect("the image is writable");

        let mut restored = RevocationRegistry::new();
        assert!(restored.restore_pq_trust_roots_from_image(&image).is_ok(),
            "a well-formed image must restore");
        assert_eq!(restored.trusted_pq_keys.len(), 1);
        assert_eq!(restored.trusted_update_pq_keys.len(), 1);
        let package = restored.pq_trust_root(&pq_key_id(&package_key))
            .expect("the package root is restored");
        assert_eq!(package.algorithm, SignatureAlgorithm::MlDsa65);
        assert_eq!(package.public_key, package_key);
        assert_eq!(package.publisher, "pkg-publisher");
        let update = restored.update_pq_trust_root(&pq_key_id(&update_key))
            .expect("the update root is restored");
        assert_eq!(update.algorithm, SignatureAlgorithm::MlDsa87);
        assert_eq!(update.public_key, update_key);
        assert_eq!(update.publisher, "update-publisher");
    }

    /// A post-quantum trust image that does not parse is refused rather than
    /// half-applied.
    #[test]
    fn a_malformed_post_quantum_trust_image_is_refused() {
        let mut r = RevocationRegistry::new();
        // A foreign magic.
        assert!(r.restore_pq_trust_roots_from_image(b"XXXX\x00\x00").is_err());
        // A count larger than the store holds.
        let mut image = Vec::new();
        image.extend_from_slice(PQ_TRUST_MAGIC);
        image.push((MAX_PQ_TRUST_ROOTS + 1) as u8);
        image.push(0);
        assert!(r.restore_pq_trust_roots_from_image(&image).is_err());
        // A record that claims an algorithm this build does not store.
        let mut image = Vec::new();
        image.extend_from_slice(PQ_TRUST_MAGIC);
        image.push(1);
        image.push(0);
        image.extend_from_slice(&SignatureAlgorithm::Ed25519.id().to_le_bytes());
        image.extend_from_slice(&[0u8; 32]);
        image.extend_from_slice(&[0u8; 32]);
        image.extend_from_slice(&[0u8; 32]);
        assert!(r.restore_pq_trust_roots_from_image(&image).is_err());
        // A record whose key is shorter than the algorithm requires.
        let mut image = Vec::new();
        image.extend_from_slice(PQ_TRUST_MAGIC);
        image.push(1);
        image.push(0);
        image.extend_from_slice(&SignatureAlgorithm::MlDsa65.id().to_le_bytes());
        image.extend_from_slice(&[0u8; 32]);
        image.extend_from_slice(&[0u8; 32]);
        image.extend_from_slice(&[0u8; 16]);
        assert!(r.restore_pq_trust_roots_from_image(&image).is_err());
        assert!(r.trusted_pq_keys.is_empty(),
            "a refused image must leave no root behind");
    }

    /// A trust record filed under an identifier its own public key does not
    /// hash to is refused at decode time: the kernel re-checks before
    /// trusting.
    ///
    /// WHY this matters: the store is keyed by identifier. A misfiled record
    /// restored under the wrong name becomes a root under a name the key does
    /// not own -- a DoS-only defect today, because the resolve-time recheck in
    /// the verification seam makes it unusable, but the documented promise is
    /// that the kernel re-checks *before* trusting. A record that fails its
    /// own name check is refused at restore and never enters the store.
    #[test]
    fn a_trust_record_filed_under_the_wrong_identifier_is_refused_at_restore() {
        let public_key = vec![0x33u8; ML_DSA_65_PUBLIC_KEY_LEN];
        let correct_id = pq_key_id(&public_key);
        let wrong_id = [0xEEu8; 32];

        let build = |key_id: [u8; 32]| {
            let mut image = Vec::new();
            image.extend_from_slice(PQ_TRUST_MAGIC);
            image.push(1); // one record in the package domain
            image.push(0);
            image.extend_from_slice(&SignatureAlgorithm::MlDsa65.id().to_le_bytes());
            image.extend_from_slice(&key_id);
            image.extend_from_slice(&[0u8; 32]); // publisher slot (empty)
            image.extend_from_slice(&public_key);
            image
        };

        // The control: a record filed under its own identifier restores.
        let mut control = RevocationRegistry::new();
        assert!(control.restore_pq_trust_roots_from_image(&build(correct_id)).is_ok(),
            "a record that hashes to its filed identifier must restore");
        assert!(control.pq_trust_root(&correct_id).is_some());

        // The record whose bytes do not hash to its filed identifier is
        // refused, and no root is left behind under either name.
        let mut misfiled = RevocationRegistry::new();
        assert!(misfiled.restore_pq_trust_roots_from_image(&build(wrong_id)).is_err(),
            "a record that fails its own name check must be refused at decode time");
        assert!(misfiled.trusted_pq_keys.is_empty(),
            "a refused record must not enter the trust store");
        assert!(misfiled.pq_trust_root(&wrong_id).is_none());
    }

    /// The admission floor round-trips through the v2 trust-root image with
    /// the roots it was raised by, and a legacy (`PQT1`) image synthesizes
    /// the floor its provisioning implies.
    ///
    /// WHY this is the durability test for the floor: the floor is only a
    /// switch if it survives the reboot. The image is what survives, and the
    /// floor rides in the same record as the roots, so one commit carries
    /// both and the two can never disagree.
    #[test]
    fn the_admission_floor_round_trips_through_the_pq_trust_image() {
        let package_key = vec![0x11u8; ML_DSA_65_PUBLIC_KEY_LEN];
        let update_key = vec![0x22u8; ML_DSA_65_PUBLIC_KEY_LEN];

        // A provisioned device: roots installed, floor ratcheted, image built.
        let mut provisioned = RevocationRegistry::new();
        provisioned
            .grant_pq_trust_root(false, SignatureAlgorithm::MlDsa65, &package_key, "pkg-publisher")
            .expect("the store has room");
        provisioned
            .grant_pq_trust_root(true, SignatureAlgorithm::MlDsa65, &update_key, "update-publisher")
            .expect("the store has room");
        provisioned.ratchet_admission_floor();
        assert_eq!(provisioned.pq_admission_floor, PqAdmissionFloor::Set(ProtectionLevel::Hybrid));
        let image = provisioned.pq_trust_image().expect("the image is writable");
        assert_eq!(&image[..4], PQ_TRUST_MAGIC_V2, "the writer commits the v2 record");

        // The reboot: a fresh registry restores roots and floor from the image.
        let mut restored = RevocationRegistry::new();
        assert!(restored.restore_pq_trust_roots_from_image(&image).is_ok(),
            "the provisioned image must restore");
        assert_eq!(restored.pq_admission_floor, PqAdmissionFloor::Set(ProtectionLevel::Hybrid),
            "the floor must come back with the roots");
        assert_eq!(restored.trusted_update_pq_keys.len(), 1);
        assert!(restored.requires_hybrid_update_admission(),
            "a restored Hybrid floor requires hybrid admission");

        // A legacy image with roots synthesizes the Hybrid floor: the device
        // was provisioned, and the ratchet must not be lost to the field's
        // absence.
        let mut legacy = Vec::new();
        legacy.extend_from_slice(PQ_TRUST_MAGIC);
        legacy.push(0);
        legacy.push(1); // one update-domain record
        legacy.extend_from_slice(&SignatureAlgorithm::MlDsa65.id().to_le_bytes());
        legacy.extend_from_slice(&pq_key_id(&update_key));
        legacy.extend_from_slice(&[0u8; 32]);
        legacy.extend_from_slice(&update_key);
        let mut legacy_restored = RevocationRegistry::new();
        assert!(legacy_restored.restore_pq_trust_roots_from_image(&legacy).is_ok(),
            "a well-formed legacy image must restore");
        assert_eq!(legacy_restored.pq_admission_floor, PqAdmissionFloor::Set(ProtectionLevel::Hybrid),
            "a legacy image that holds roots was provisioned; its floor is Hybrid");

        // A legacy image with no roots makes no floor claim.
        let mut legacy_empty = Vec::new();
        legacy_empty.extend_from_slice(PQ_TRUST_MAGIC);
        legacy_empty.push(0);
        legacy_empty.push(0);
        let mut empty_restored = RevocationRegistry::new();
        assert!(empty_restored.restore_pq_trust_roots_from_image(&legacy_empty).is_ok());
        assert_eq!(empty_restored.pq_admission_floor, PqAdmissionFloor::Absent);

        // A v2 image whose floor byte this writer never produces is corrupt,
        // and the corruption is reported as corruption.
        let mut bad_floor = image.clone();
        let floor_offset = 6;
        bad_floor[floor_offset] = 7;
        let mut corrupt = RevocationRegistry::new();
        assert!(corrupt.restore_pq_trust_roots_from_image(&bad_floor).is_err(),
            "an unreadable floor byte must refuse the whole record");
        assert!(corrupt.trusted_pq_keys.is_empty(),
            "a refused image must leave no root behind");
    }

    /// The admission floor ratchets upward and never down.
    #[test]
    fn the_admission_floor_ratchets_up_and_never_down() {
        let mut r = RevocationRegistry::new();
        assert_eq!(r.pq_admission_floor, PqAdmissionFloor::Absent);
        r.ratchet_admission_floor();
        assert_eq!(r.pq_admission_floor, PqAdmissionFloor::Set(ProtectionLevel::Hybrid));
        // Ratcheting again is a no-op, and a restored image that claims a
        // lower level is raised again by the next ratchet.
        r.pq_admission_floor = PqAdmissionFloor::Set(ProtectionLevel::ClassicalOnly);
        r.ratchet_admission_floor();
        assert_eq!(r.pq_admission_floor, PqAdmissionFloor::Set(ProtectionLevel::Hybrid),
            "the floor must never be lowered by a ratchet");
        // A Corrupt floor is already the highest state for admission; the
        // ratchet leaves it for the repair commit to replace.
        r.pq_admission_floor = PqAdmissionFloor::Corrupt;
        r.ratchet_admission_floor();
        assert_eq!(r.pq_admission_floor, PqAdmissionFloor::Corrupt);
    }

    /// Update-domain admission follows the floor, not the raw root map: a
    /// revoked-only root set neither wrongly engages nor wrongly disengages
    /// the gate, and a ratcheted floor engages it even with no trusted root.
    #[test]
    fn update_admission_follows_the_floor_not_the_raw_root_map() {
        let mut r = RevocationRegistry::new();
        let update_key = vec![0x44u8; ML_DSA_65_PUBLIC_KEY_LEN];
        let key_id = pq_key_id(&update_key);

        // A fresh device: no floor, no roots -- classical admission defers.
        assert!(!r.requires_hybrid_update_admission());
        assert!(!r.has_trusted_update_pq_root());

        // A trusted update root engages the legacy trigger.
        r.grant_pq_trust_root(true, SignatureAlgorithm::MlDsa65, &update_key, "vendor")
            .expect("the store has room");
        assert!(r.has_trusted_update_pq_root());
        assert!(r.requires_hybrid_update_admission());

        // The owner revokes the only root: the raw map still holds it, but
        // the presence trigger must NOT stay engaged on a revoked root.
        r.place_key_on_crl(&key_id, RevocationReason::KeyCompromised, 60, "owner")
            .expect("the CRL has room");
        assert!(!r.has_trusted_update_pq_root(),
            "a revoked-only root set is not a trusted root");
        assert!(!r.requires_hybrid_update_admission(),
            "with no floor and no trusted root, admission defers (staged)");

        // The ratcheted floor engages the gate even with no trusted root:
        // the device moved to hybrid admission and stays there.
        r.ratchet_admission_floor();
        assert!(r.requires_hybrid_update_admission(),
            "a Hybrid floor requires hybrid admission even after the root that raised it was revoked");

        // A Corrupt floor fails closed.
        r.pq_admission_floor = PqAdmissionFloor::Corrupt;
        assert!(r.requires_hybrid_update_admission());
    }

    /// An installation the journal refuses rolls the floor back with the
    /// root: a failed provisioning act leaves the device exactly as it was.
    #[test]
    fn an_install_the_journal_refuses_rolls_the_floor_back() {
        // WHY this is reachable on a host: the journal-backed entry point is
        // fail-closed wherever no block device is bound, which is every host
        // unit test -- the same discipline the classical trust store follows.
        let mut r = RevocationRegistry::new();
        let key = vec![0x55u8; ML_DSA_65_PUBLIC_KEY_LEN];
        let err = r.trust_pq_key(SignatureAlgorithm::MlDsa65, &key, "com.example.vendor");
        assert_eq!(err.is_ok(), r.trusted_pq_keys.contains_key(&pq_key_id(&key)),
            "the trust store must agree with what trust_pq_key reported");
        if let Err(reason) = err {
            assert_eq!(reason, "failed to persist post-quantum trust root");
            assert!(r.trusted_pq_keys.is_empty(),
                "a rolled-back root must not linger in memory");
            assert_eq!(r.pq_admission_floor, PqAdmissionFloor::Absent,
                "a rolled-back installation must not leave the floor raised");
        }
    }

    /// A root whose public key is not the length its algorithm requires is
    /// refused at the point of installation.
    #[test]
    fn a_post_quantum_root_of_the_wrong_length_is_refused() {
        let mut r = RevocationRegistry::new();
        assert_eq!(
            r.grant_pq_trust_root(false, SignatureAlgorithm::MlDsa65, &[0u8; 16], "vendor")
                .unwrap_err(),
            "post-quantum public key has the wrong length"
        );
        assert_eq!(
            r.grant_pq_trust_root(false, SignatureAlgorithm::Ed25519, &[0u8; 32], "vendor")
                .unwrap_err(),
            "only ML-DSA trust roots are supported"
        );
        assert!(r.trusted_pq_keys.is_empty(),
            "a refused root must leave no record behind");
    }

    #[test]
    fn a_console_installation_cannot_mint_platform_authority() {
        let mut r = RevocationRegistry::new();
        let key = [51u8; 32];

        let err = r.trust_key(key, "org.interos.platform").unwrap_err();
        assert_eq!(err, "platform publisher authority requires an authenticated provisioning channel",
            "the refusal must name the policy, not a storage failure");
        assert!(r.trusted_keys.is_empty(), "a refused installation must leave no trust record");
        assert!(!r.is_key_trusted(&key));
        assert!(!r.is_system_publisher(&key));

        // An ordinary publisher identity is still installable this way.
        let ordinary = [52u8; 32];
        r.grant_trust_root(ordinary, "com.example.vendor").expect("the trust store has room");
        assert!(r.is_key_trusted(&ordinary));
    }

    /// A key rotation carries the identity recorded for the key it replaces,
    /// and cannot rename a publisher into the platform namespace.
    ///
    /// WHY the rotation proof cannot supply the name: it signs the new key
    /// and the epoch, so the publisher name inside it is not authenticated.
    ///
    /// Pinning assertion: the identity resolved for the rotation is the one
    /// the trust store recorded, whatever the proof claims.
    #[test]
    fn a_rotation_carries_the_recorded_identity_forward() {
        let mut r = RevocationRegistry::new();
        let old_key = [53u8; 32];
        let new_key = [54u8; 32];
        r.grant_trust_root(old_key, "com.example.vendor").expect("the trust store has room");

        let proof = KeyRotationProof {
            publisher: String::from("org.interos.platform"),
            old_key,
            new_key,
            epoch: 9,
            proof_signature: [0u8; 64],
        };

        assert_eq!(r.rotation_publisher(&proof.old_key).unwrap(), "com.example.vendor",
            "a rotation must inherit the recorded identity, not the name in the proof");
        assert_eq!(r.rotation_publisher(&[55u8; 32]).unwrap_err(),
            "Old key has no recorded publisher identity",
            "a key that was never installed has no identity to carry forward");
    }

    /// The revocation list and the journal that carries it hold the same
    /// number of records.
    ///
    /// WHY this matters: the journal holds `MAX_PERSISTED_RECORDS` records in
    /// all -- packages first, keys in what is left -- while a registry that
    /// counted each kind against that budget on its own would hold twice as
    /// many. The records past the journal's end were reported as persisted and
    /// were gone at the next reboot, and a revoked publisher key that is gone
    /// at the next reboot is a publisher key that is trusted again.
    ///
    /// Pinning assertion: the key revocation is refused once the packages have
    /// filled the journal, and the refused key is not on the list.
    #[test]
    fn the_crl_budget_is_shared_between_packages_and_keys() {
        let mut r = RevocationRegistry::new();
        for i in 0..MAX_PERSISTED_RECORDS {
            r.place_package_on_crl(
                &format!("com.example.app{i}"),
                RevocationReason::MaliciousBehavior,
                100,
                "root",
            )
            .expect("the list has room");
        }

        let key = [61u8; 32];
        let err = r
            .place_key_on_crl(&key, RevocationReason::KeyCompromised, 100, "root")
            .unwrap_err();
        assert_eq!(err, "key revocation registry is full",
            "the refusal must name the list that is full");
        assert!(!r.is_key_revoked(&key),
            "a refused revocation must not be on the list");

        // A record that is already on the list can still be re-revoked: that
        // changes the record, not the number of records.
        let mut roomy = RevocationRegistry::new();
        roomy
            .place_key_on_crl(&key, RevocationReason::KeyCompromised, 100, "root")
            .expect("the list has room");
        roomy
            .place_key_on_crl(&key, RevocationReason::Expired, 101, "root")
            .expect("a record that is already on the list changes, and the count does not");
        assert_eq!(roomy.revoked_keys.len(), 1,
            "re-revoking a key must not add a second record for it");

        // And the other order is the same rule: keys fill the list, and the
        // packages are then refused.
        let mut other = RevocationRegistry::new();
        for i in 0..MAX_PERSISTED_RECORDS {
            other
                .place_key_on_crl(&[62u8; 32].map(|b| b.wrapping_add(i as u8)), RevocationReason::KeyCompromised, 100, "root")
                .expect("the list has room");
        }
        assert_eq!(
            other
                .place_package_on_crl("com.example.app", RevocationReason::MaliciousBehavior, 100, "root")
                .unwrap_err(),
            "package revocation registry is full",
            "the packages are refused once the keys have filled the journal"
        );
    }

    /// A registry that holds more records than the journal can carry is
    /// refused by the journal, not written in part.
    ///
    /// WHY the registry is filled past the budget here rather than through the
    /// placement path: the placement path refuses to make that state, and this
    /// test is about the second line of defence -- the journal itself must not
    /// drop a record and report that it persisted the list.
    ///
    /// Pinning assertion: the image is refused, so the commit never happens
    /// and the caller's rollback runs.
    #[test]
    fn a_registry_past_the_journals_budget_is_refused_by_the_journal() {
        let mut r = RevocationRegistry::new();
        for i in 0..MAX_PERSISTED_RECORDS {
            r.revoked_packages.insert(
                format!("com.example.app{i}"),
                RevocationRecord {
                    target_id: format!("com.example.app{i}"),
                    reason: RevocationReason::MaliciousBehavior,
                    revoked_at_epoch: 100,
                    issuer: String::from("root"),
                },
            );
        }
        r.revoked_keys.insert(
            [63u8; 32],
            RevocationRecord {
                target_id: String::from("KEY_REVOCATION"),
                reason: RevocationReason::KeyCompromised,
                revoked_at_epoch: 100,
                issuer: String::from("root"),
            },
        );

        assert!(r.journal_image(&mut [0u8; 4096]).is_err(),
            "a journal that cannot carry every record must be refused, not truncated");
    }

    /// A list that fits the journal is written whole, and the image says how
    /// many records it carries.
    ///
    /// Pinning assertion: the count in the image is the number of records on
    /// the list, so `restore` reads back what was written.
    #[test]
    fn a_list_that_fits_the_journal_is_written_whole() {
        let mut r = RevocationRegistry::new();
        for i in 0..(MAX_PERSISTED_RECORDS - 1) {
            r.place_package_on_crl(
                &format!("com.example.app{i}"),
                RevocationReason::MaliciousBehavior,
                100,
                "root",
            )
            .expect("the list has room");
        }
        r.place_key_on_crl(&[64u8; 32], RevocationReason::KeyCompromised, 100, "root")
            .expect("the list has room");

        let mut buf = [0u8; 4096];
        let len = r
            .journal_image(&mut buf)
            .expect("the list fits the journal");
        assert_eq!(buf[4] as usize, MAX_PERSISTED_RECORDS,
            "the image must count every record on the list");
        assert_eq!(len, 5 + MAX_PERSISTED_RECORDS * RECORD_SIZE,
            "the image must hold every record on the list");
    }

    #[test]
    fn revoke_package_and_journal_reject_oversized_package_id_and_keep_utf8_boundaries() {
        let mut r = RevocationRegistry::new();
        let over_id = "org.interos.this_package_id_is_33";
        assert_eq!(over_id.len(), 33);
        assert_eq!(
            r.revoke_package(over_id, RevocationReason::MaliciousBehavior, 1, "root").unwrap_err(),
            "package id exceeds revocation slot capacity"
        );

        // Even if placed in memory directly, journal_image refuses silent truncation.
        r.place_package_on_crl(over_id, RevocationReason::MaliciousBehavior, 1, "root").unwrap();
        assert!(r.journal_image(&mut [0u8; 4096]).is_err());

        // Multi-byte UTF-8 issuer > 32 bytes truncates on a char boundary so restore succeeds.
        let mut r2 = RevocationRegistry::new();
        let utf8_issuer = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\u{00E9}\u{00E9}"; // 31 ASCII + 2x2-byte UTF-8
        r2.place_package_on_crl("com.example.utf8", RevocationReason::Expired, 7, utf8_issuer).unwrap();
        let mut buf = [0u8; 4096];
        let len = r2.journal_image(&mut buf).expect("valid package_id with long UTF-8 issuer serializes");
        let mut restored = RevocationRegistry::new();
        assert!(restored.restore_from_image(&buf[..len]));
        assert!(restored.is_package_revoked("com.example.utf8"));
        assert_eq!(restored.revoked_packages["com.example.utf8"].issuer, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    }

    #[test]
    fn corrupt_journal_restore_preserves_existing_ram_state() {
        let mut r = RevocationRegistry::new();
        let key = [0x91u8; 32];
        r.place_package_on_crl("com.example.keep", RevocationReason::MaliciousBehavior, 1, "root").unwrap();
        r.grant_trust_root(key, "keep-publisher").unwrap();
        r.trusted_update_keys.insert(key, String::from("keep-updater"));

        // Corrupt CRL image (claims 2 records, only 1 present)
        let mut crl_buf = [0u8; 5 + RECORD_SIZE];
        crl_buf[..4].copy_from_slice(REVOCATION_MAGIC);
        crl_buf[4] = 2;
        assert!(!r.restore_from_image(&crl_buf));
        assert!(r.is_package_revoked("com.example.keep"), "corrupt CRL must not wipe RAM");

        // Corrupt trust store image (invalid UTF-8 in publisher)
        let mut trust_buf = [0u8; 5 + TRUST_RECORD_SIZE];
        trust_buf[..4].copy_from_slice(TRUST_MAGIC);
        trust_buf[4] = 1;
        trust_buf[5..37].copy_from_slice(&[0x92u8; 32]);
        trust_buf[37] = 0xFF;
        assert!(!r.restore_trusted_keys_from_image(&trust_buf));
        assert!(r.is_key_trusted(&key), "corrupt trust store must not wipe RAM");

        // Corrupt update trust store image (truncated)
        let mut upd_buf = [0u8; 5 + 10];
        upd_buf[..4].copy_from_slice(UPDATE_TRUST_MAGIC);
        upd_buf[4] = 1;
        assert!(!r.restore_trusted_update_keys_from_image(&upd_buf));
        assert!(r.is_update_key_trusted(&key), "corrupt update trust store must not wipe RAM");
    }

    #[test]
    fn apply_key_rotation_reports_and_reconciles_rollback_persistence_failure() {
        use ed25519_dalek::{Signer, SigningKey};

        let old_signing = SigningKey::from_bytes(&[0x5Au8; 32]);
        let old_key = old_signing.verifying_key().to_bytes();
        let new_key = [0x5Bu8; 32];
        let mut proof = KeyRotationProof {
            publisher: String::from("com.example.vendor"),
            old_key,
            new_key,
            epoch: 42,
            proof_signature: [0u8; 64],
        };
        let sig = old_signing.sign(&proof.message());
        proof.proof_signature = sig.to_bytes();

        // Case 1: revoke_key succeeds, install_root fails, rollback persist succeeds -> restored cleanly
        let mut r1 = RevocationRegistry::new();
        r1.grant_trust_root(old_key, "com.example.vendor").unwrap();
        r1.persist_crl_mode.set(1);
        r1.persist_trust_mode.set(2);
        assert_eq!(r1.apply_key_rotation(&proof).unwrap_err(), "failed to persist key rotation");
        assert!(r1.is_key_trusted(&old_key));
        assert!(!r1.is_key_revoked(&old_key));
        assert!(!r1.is_key_trusted(&new_key));

        // Case 2: revoke_key succeeds on disk, install_root fails, rollback persist ALSO fails ->
        // RAM must retain the persisted revocation (fail-closed) and report rollback failure.
        let mut r2 = RevocationRegistry::new();
        r2.grant_trust_root(old_key, "com.example.vendor").unwrap();
        r2.persist_crl_mode.set(3); // first persist (revoke) succeeds, second persist (rollback) fails
        r2.persist_trust_mode.set(2);
        assert_eq!(r2.apply_key_rotation(&proof).unwrap_err(), "failed to persist key rotation rollback");
        assert!(r2.is_key_revoked(&old_key), "RAM must stay aligned with persisted CRL when rollback fails");
        assert!(!r2.is_key_trusted(&old_key));
        assert!(!r2.is_key_trusted(&new_key));
    }
}
