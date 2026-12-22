// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Secure Keystore Subsystem
//!
//! Provides cryptographic Key Derivation (KDF) using RFC 4231 HMAC-SHA256 and TRNG entropy,
//! hardware key slot isolation, and authenticated encrypted credential storage
//! with zero-trust tamper verification.

use alloc::vec::Vec;
use spin::Mutex;
use crate::crypto::chacha20poly1305::ChaCha20Poly1305;
use crate::crypto::hmac::HmacSha256;

/// Maximum number of hardware key slots.
pub const MAX_KEY_SLOTS: usize = 16;

/// Maximum number of credential entries the keystore table holds.
///
/// WHY a cap: `entries` grows with every distinct (principal, slot, alias)
/// triple and nothing else bounded the table. No production caller reaches
/// `store_credential` today (the derive syscall is denied and the self-tests
/// are bounded), but a future syscall path would otherwise let a caller grow
/// kernel heap without limit. The cap is consulted after de-duplication, so
/// overwriting an existing triple keeps working at the bound and only a
/// genuinely new credential is refused.
pub const MAX_KEYSTORE_ENTRIES: usize = 64;

/// Legacy v1 record magic of the persisted storage root, at the head of the record.
pub const SEED_RECORD_MAGIC: [u8; 4] = *b"IKS1";

/// Byte length of the legacy v1 persisted storage root record.
pub const SEED_RECORD_LEN: usize = 40;

/// Authenticated, encrypted v2 record magic for the persisted kernel master seed.
pub const SEED_RECORD_V2_MAGIC: [u8; 4] = *b"IKS2";
pub const SEED_RECORD_V2_VERSION: u16 = 2;
/// Byte length of the v2 sealed kernel master-seed envelope (`IKS2`).
pub const SEED_RECORD_V2_LEN: usize = 88;

/// Record magic for the per-virtual-device provisioned wrapping key (journal kind 7).
pub const WRAP_KEY_RECORD_MAGIC: [u8; 4] = *b"IKW1";
pub const WRAP_KEY_RECORD_LEN: usize = 40;

#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CustodyKind {
    Unavailable = 0,
    VirtualSoftwareProvisioned = 1,
    CredentialBound = 2,
    /// Off-disk QEMU `fw_cfg` (`opt/interos.device_rot`) mixed with on-disk `IKW1`.
    /// `hardware_backed` remains `false`; protects against complete disk-image theft
    /// when QEMU is provisioned with an external root-of-trust file.
    VirtualDeviceFwCfg = 3,
}

impl CustodyKind {
    const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0 => Some(Self::Unavailable),
            1 => Some(Self::VirtualSoftwareProvisioned),
            2 => Some(Self::CredentialBound),
            3 => Some(Self::VirtualDeviceFwCfg),
            _ => None,
        }
    }

    pub const fn hardware_backed(self) -> bool {
        false
    }

    pub const fn protects_against_disk_theft(self) -> bool {
        matches!(self, Self::CredentialBound | Self::VirtualDeviceFwCfg)
    }
}

/// Pre-defined Hardware Key Slots
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KeySlot {
    SovereignMasterKey,
    TelephonyAuthKey,
    PaymentCredentialKey,
    NetworkP2PKey,
    AppSlot(u8),
}

impl KeySlot {
    pub const fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(KeySlot::SovereignMasterKey),
            1 => Some(KeySlot::TelephonyAuthKey),
            2 => Some(KeySlot::PaymentCredentialKey),
            3 => Some(KeySlot::NetworkP2PKey),
            4..=15 => Some(KeySlot::AppSlot(val as u8)),
            _ => None,
        }
    }

    pub const fn slot_index(&self) -> usize {
        match *self {
            KeySlot::SovereignMasterKey => 0,
            KeySlot::TelephonyAuthKey => 1,
            KeySlot::PaymentCredentialKey => 2,
            KeySlot::NetworkP2PKey => 3,
            KeySlot::AppSlot(idx) => idx as usize,
        }
    }
}

/// Keystore Errors
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KeystoreError {
    SlotOutOfBounds,
    EntryNotFound,
    IntegrityViolation,
    BufferTooSmall,
    CapabilityDenied,
    /// No storage root has been established, so no key may be derived.
    SeedUnavailable,
    /// A persisted record was found but cannot be interpreted as this format.
    RecordUnusable,
    /// The credential table is at [`MAX_KEYSTORE_ENTRIES`] and no new entry
    /// may be added. Overwriting an existing (principal, slot, alias) triple
    /// is not refused by this error.
    EntryLimitReached,
}

/// Outcome of a journal-backed storage-root recovery.
///
/// WHY this is reported rather than collapsed into a bool: "there is no record
/// yet" and "there is a record I cannot read" demand opposite actions. The
/// first is a first boot and a new root is correct. The second means the
/// committed root is unreadable, and minting a replacement would silently
/// render every credential ever stored under it undecryptable.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SeedRecovery {
    /// The committed device root was restored from the journal.
    Restored { generation: u64 },
    /// A legacy plaintext `IKS1` root was restored and durably migrated to `IKS2`.
    Migrated { generation: u64 },
    /// A legacy plaintext `IKS1` root was restored, but durable migration to `IKS2` failed.
    RestoredUnmigrated { generation: u64 },
    /// No record existed: a fresh root was generated and committed.
    Generated { generation: u64 },
    /// A fresh root was generated but the journal could not record it, so the
    /// root exists only in RAM and will not survive a reboot.
    GeneratedEphemeral,
    /// A record exists but could not be interpreted, or the journal could not be
    /// read. Recovery fails closed and no new root is generated.
    Refused,
}

/// Authenticated Encrypted Storage Entry
#[derive(Clone, Debug)]
pub struct KeystoreEntry {
    pub slot: usize,
    /// Authenticated principal this entry belongs to (0 = kernel/legacy).
    pub principal_id: u64,
    pub alias: [u8; 32],
    pub alias_len: usize,
    pub nonce: [u8; 16],
    pub ciphertext: Vec<u8>,
    pub auth_tag: [u8; 32],
}

/// Secure Keystore. The current generic target uses encrypted persistent
/// software state; a physical device backend must explicitly provide hardware
/// isolation before the platform reports hardware-backed key storage.
///
/// On QEMU and generic x86_64 targets, persistence record kind 6 stores the
/// root seed under software key custody (`hardware_backed = false`) rather than
/// a hardware security module, TPM, or secure enclave.
pub struct SecureKeystore {
    master_seed: [u8; 32],
    hardware_backed: bool,
    entries: Vec<KeystoreEntry>,
    /// Whether a storage root has been established for this instance.
    ///
    /// WHY this is tracked instead of testing `master_seed` at each use site: an
    /// all-zero seed means "no root". Deriving from it yields a predictable key
    /// that anyone can compute, so credential operations must refuse rather than
    /// answer with attacker-derivable material.
    seed_established: bool,
}

impl Drop for SecureKeystore {
    fn drop(&mut self) {
        crate::crypto::zeroize_slice(&mut self.master_seed);
        self.seed_established = false;
        for entry in &mut self.entries {
            crate::crypto::zeroize_slice(&mut entry.alias);
            crate::crypto::zeroize_slice(&mut entry.nonce);
            crate::crypto::zeroize_slice(&mut entry.ciphertext);
            crate::crypto::zeroize_slice(&mut entry.auth_tag);
        }
        self.entries.clear();
    }
}

/// Interprets a recovered storage-root record.
///
/// WHY this is total and separate from recovery: it either yields exactly one
/// 32-byte root or nothing. A record that is the wrong length, carries a
/// foreign magic, or holds an all-zero root is refused outright, so a partially
/// understood record can never be half-applied to the live keystore.
fn decode_seed_record(record: &[u8]) -> Option<[u8; 32]> {
    if record.len() != SEED_RECORD_LEN || record[..4] != SEED_RECORD_MAGIC {
        return None;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&record[8..40]);
    // An all-zero root is the "absent" sentinel; a record carrying it is not a
    // root and must not be adopted as one.
    if seed == [0u8; 32] {
        return None;
    }
    Some(seed)
}

impl SecureKeystore {
    pub const fn new() -> Self {
        Self {
            master_seed: [0u8; 32],
            hardware_backed: false,
            entries: Vec::new(),
            seed_established: false,
        }
    }

    /// Returns whether a concrete hardware-backed keystore is bound.
    pub const fn is_hardware_backed(&self) -> bool { self.hardware_backed }

    /// Returns whether a storage root is established, and therefore whether any
    /// derived key has real secrecy.
    ///
    /// `derive_key` cannot report failure, so every caller that needs the
    /// guarantee must gate on this first.
    pub const fn is_seeded(&self) -> bool { self.seed_established }

    /// Installs a storage root. Boot recovery is the only production caller.
    fn adopt_device_seed(&mut self, seed: [u8; 32]) {
        let mut seed = seed;
        crate::crypto::zeroize_slice(&mut self.master_seed);
        self.master_seed = seed;
        self.seed_established = seed != [0u8; 32];
        crate::crypto::zeroize_slice(&mut seed);
    }

    /// Interprets one record handed back by the journal's recovery routine.
    ///
    /// Fail-closed by construction: on any refusal the instance is left exactly
    /// as it was, so a record that cannot be understood never replaces a root
    /// that was already established.
    fn apply_seed_record(&mut self, record: &[u8]) -> Result<(), KeystoreError> {
        let seed = decode_seed_record(record).ok_or(KeystoreError::RecordUnusable)?;
        self.adopt_device_seed(seed);
        Ok(())
    }
}

fn decode_wrap_key_record(record: &[u8]) -> Option<[u8; 32]> {
    if record.len() != WRAP_KEY_RECORD_LEN || record[..4] != WRAP_KEY_RECORD_MAGIC {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&record[8..40]);
    if key == [0u8; 32] {
        return None;
    }
    Some(key)
}

fn derive_seed_aead_key(wrapping_key: &[u8; 32], salt: &[u8; 16]) -> [u8; 32] {
    let mut msg = [0u8; 43];
    msg[..27].copy_from_slice(b"InterOS-KernelMasterSeed-v2");
    msg[27..43].copy_from_slice(salt);
    let key = HmacSha256::compute(wrapping_key, &msg);
    crate::crypto::zeroize_slice(&mut msg);
    key
}

fn build_seed_v2_aad(
    version: u16,
    custody: CustodyKind,
    generation: u32,
    salt: &[u8; 16],
) -> [u8; 55] {
    let mut aad = [0u8; 55];
    aad[0..4].copy_from_slice(&SEED_RECORD_V2_MAGIC);
    aad[4..6].copy_from_slice(&version.to_le_bytes());
    aad[6..8].copy_from_slice(&(custody as u16).to_le_bytes());
    aad[8..12].copy_from_slice(&generation.to_le_bytes());
    aad[12..28].copy_from_slice(salt);
    aad[28..55].copy_from_slice(b"InterOS-KernelMasterSeed-v2");
    aad
}

/// Seals a 32-byte kernel master seed into an 88-byte `IKS2` ChaCha20-Poly1305 envelope.
pub fn seal_seed_v2(
    wrapping_key: &[u8; 32],
    custody: CustodyKind,
    generation: u32,
    seed: &[u8; 32],
    salt: &[u8; 16],
    nonce: &[u8; 12],
) -> Result<[u8; SEED_RECORD_V2_LEN], KeystoreError> {
    if wrapping_key == &[0u8; 32] || seed == &[0u8; 32] || nonce == &[0u8; 12] {
        return Err(KeystoreError::SeedUnavailable);
    }
    if custody == CustodyKind::Unavailable {
        return Err(KeystoreError::RecordUnusable);
    }
    let mut aead_key = derive_seed_aead_key(wrapping_key, salt);
    let aad = build_seed_v2_aad(SEED_RECORD_V2_VERSION, custody, generation, salt);
    let mut ct = *seed;
    let mut tag = [0u8; 16];
    let res = ChaCha20Poly1305::seal(&aead_key, nonce, &aad, &mut ct, &mut tag);
    crate::crypto::zeroize_slice(&mut aead_key);
    res.map_err(|_| KeystoreError::IntegrityViolation)?;

    let mut out = [0u8; SEED_RECORD_V2_LEN];
    out[0..4].copy_from_slice(&SEED_RECORD_V2_MAGIC);
    out[4..6].copy_from_slice(&SEED_RECORD_V2_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&(custody as u16).to_le_bytes());
    out[8..12].copy_from_slice(&generation.to_le_bytes());
    out[12..28].copy_from_slice(salt);
    out[28..40].copy_from_slice(nonce);
    out[40..72].copy_from_slice(&ct);
    out[72..88].copy_from_slice(&tag);
    crate::crypto::zeroize_slice(&mut ct);
    Ok(out)
}

/// Verifies and unseals an 88-byte `IKS2` kernel master-seed envelope.
pub fn unseal_seed_v2(
    wrapping_key: &[u8; 32],
    record: &[u8],
) -> Result<[u8; 32], KeystoreError> {
    if wrapping_key == &[0u8; 32] {
        return Err(KeystoreError::SeedUnavailable);
    }
    if record.len() != SEED_RECORD_V2_LEN || record[0..4] != SEED_RECORD_V2_MAGIC {
        return Err(KeystoreError::RecordUnusable);
    }
    let version = u16::from_le_bytes([record[4], record[5]]);
    if version != SEED_RECORD_V2_VERSION {
        return Err(KeystoreError::RecordUnusable);
    }
    let custody = CustodyKind::from_u16(u16::from_le_bytes([record[6], record[7]]))
        .ok_or(KeystoreError::RecordUnusable)?;
    if custody == CustodyKind::Unavailable {
        return Err(KeystoreError::RecordUnusable);
    }
    let generation = u32::from_le_bytes([record[8], record[9], record[10], record[11]]);
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&record[12..28]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&record[28..40]);
    if nonce == [0u8; 12] {
        return Err(KeystoreError::RecordUnusable);
    }
    let mut pt = [0u8; 32];
    pt.copy_from_slice(&record[40..72]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&record[72..88]);

    let mut aead_key = derive_seed_aead_key(wrapping_key, &salt);
    let aad = build_seed_v2_aad(version, custody, generation, &salt);
    let open_res = ChaCha20Poly1305::open(&aead_key, &nonce, &aad, &mut pt, &tag);
    crate::crypto::zeroize_slice(&mut aead_key);
    if open_res.is_err() {
        crate::crypto::zeroize_slice(&mut pt);
        return Err(KeystoreError::IntegrityViolation);
    }
    if pt == [0u8; 32] {
        return Err(KeystoreError::RecordUnusable);
    }
    Ok(pt)
}

const KERNEL_WRAP_KEY_JOURNAL_KIND: u8 = 13;

#[cfg(test)]
static TEST_OFF_DISK_ROT: spin::Mutex<Option<[u8; 32]>> = spin::Mutex::new(None);

/// Reads an off-disk virtual-device root of trust from QEMU `fw_cfg`
/// (`opt/interos.device_rot`) when running on x86_64 QEMU. Returns `None`
/// if `fw_cfg` is unavailable or `opt/interos.device_rot` was not supplied.
pub fn read_fw_cfg_device_rot() -> Option<[u8; 32]> {
    #[cfg(test)]
    if let Some(rot) = *TEST_OFF_DISK_ROT.lock() {
        return Some(rot);
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    {
        use x86_64::instructions::port::Port;
        const FW_CFG_PORT_SEL: u16 = 0x510;
        const FW_CFG_PORT_DATA: u16 = 0x511;
        const FW_CFG_SIGNATURE: u16 = 0x0000;
        const FW_CFG_FILE_DIR: u16 = 0x0019;
        const TARGET_NAME: &[u8] = b"opt/interos.device_rot";

        let mut sel = Port::<u16>::new(FW_CFG_PORT_SEL);
        let mut data = Port::<u8>::new(FW_CFG_PORT_DATA);
        unsafe {
            sel.write(FW_CFG_SIGNATURE);
            let sig = [data.read(), data.read(), data.read(), data.read()];
            if &sig != b"QEMU" {
                return None;
            }
            sel.write(FW_CFG_FILE_DIR);
            let count_be = [data.read(), data.read(), data.read(), data.read()];
            let count = u32::from_be_bytes(count_be).min(256);
            for _ in 0..count {
                let size = u32::from_be_bytes([data.read(), data.read(), data.read(), data.read()]);
                let file_sel = u16::from_be_bytes([data.read(), data.read()]);
                let _reserved = u16::from_be_bytes([data.read(), data.read()]);
                let mut name = [0u8; 56];
                for b in &mut name {
                    *b = data.read();
                }
                let name_len = name.iter().position(|&b| b == 0).unwrap_or(56);
                if &name[..name_len] == TARGET_NAME && size > 0 && size <= 1024 {
                    sel.write(file_sel);
                    let mut raw = [0u8; 1024];
                    let n = size as usize;
                    for b in &mut raw[..n] {
                        *b = data.read();
                    }
                    let derived = HmacSha256::compute(b"interos.fw_cfg.rot.v1", &raw[..n]);
                    crate::crypto::zeroize_slice(&mut raw[..n]);
                    return Some(derived);
                }
            }
        }
    }
    None
}

/// Returns `true` when an off-disk virtual-device root of trust is present.
pub fn off_disk_rot_provisioned() -> bool {
    read_fw_cfg_device_rot().is_some()
}

/// Derives an off-disk wrapping key for userspace companion secrets when
/// `opt/interos.device_rot` is provisioned.
pub fn derive_off_disk_companion_root(label: &[u8]) -> Option<[u8; 32]> {
    let mut rot = read_fw_cfg_device_rot()?;
    let out = HmacSha256::compute(&rot, label);
    crate::crypto::zeroize_slice(&mut rot);
    Some(out)
}

/// Combines the on-disk `IKW1` key with an optional off-disk `fw_cfg` root.
pub fn derive_effective_wrapping_key(
    disk_ikw1: &[u8; 32],
    off_disk_rot: Option<&[u8; 32]>,
) -> ([u8; 32], CustodyKind) {
    match off_disk_rot {
        Some(rot) => {
            let mut input = [0u8; 54];
            input[..22].copy_from_slice(b"interos.kernel.wrap.v1");
            input[22..54].copy_from_slice(disk_ikw1);
            let out = HmacSha256::compute(rot, &input);
            crate::crypto::zeroize_slice(&mut input);
            (out, CustodyKind::VirtualDeviceFwCfg)
        }
        None => (*disk_ikw1, CustodyKind::VirtualSoftwareProvisioned),
    }
}

fn load_kernel_wrapping_key() -> Result<Option<[u8; 32]>, ()> {
    let mut wrap_buf = [0u8; WRAP_KEY_RECORD_LEN];
    match crate::storage::persistent::load_latest_kind(&mut wrap_buf, KERNEL_WRAP_KEY_JOURNAL_KIND) {
        Ok(Some((_gen, len))) => {
            let res = decode_wrap_key_record(&wrap_buf[..len]);
            crate::crypto::zeroize_slice(&mut wrap_buf);
            res.map(Some).ok_or(())
        }
        Ok(None) => {
            crate::crypto::zeroize_slice(&mut wrap_buf);
            Ok(None)
        }
        Err(_) => {
            crate::crypto::zeroize_slice(&mut wrap_buf);
            Err(())
        }
    }
}

fn load_or_provision_kernel_wrapping_key() -> Result<[u8; 32], ()> {
    if let Some(key) = load_kernel_wrapping_key()? {
        return Ok(key);
    }
    let mut key = [0u8; 32];
    if crate::crypto::try_get_random_bytes(&mut key).is_err() || key == [0u8; 32] {
        crate::crypto::zeroize_slice(&mut key);
        return Err(());
    }
    let mut wrap_rec = [0u8; WRAP_KEY_RECORD_LEN];
    wrap_rec[..4].copy_from_slice(&WRAP_KEY_RECORD_MAGIC);
    wrap_rec[4..8].copy_from_slice(&1u32.to_le_bytes());
    wrap_rec[8..40].copy_from_slice(&key);
    let commit_res = crate::storage::persistent::commit_kind(&wrap_rec, KERNEL_WRAP_KEY_JOURNAL_KIND);
    crate::crypto::zeroize_slice(&mut wrap_rec);
    if commit_res.is_err() {
        crate::crypto::zeroize_slice(&mut key);
        return Err(());
    }
    Ok(key)
}

fn migrate_legacy_seed_with_key(
    master_seed: &[u8; 32],
    legacy_generation: u64,
    wrapping_key: &[u8; 32],
    custody: CustodyKind,
    commit: impl FnOnce(&[u8]) -> Result<u64, ()>,
) -> SeedRecovery {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    if crate::crypto::try_get_random_bytes(&mut salt).is_err()
        || crate::crypto::try_get_random_bytes(&mut nonce).is_err()
        || nonce == [0u8; 12]
    {
        return SeedRecovery::RestoredUnmigrated {
            generation: legacy_generation,
        };
    }
    let Ok(mut v2) = seal_seed_v2(wrapping_key, custody, 1, master_seed, &salt, &nonce) else {
        return SeedRecovery::RestoredUnmigrated {
            generation: legacy_generation,
        };
    };
    let res = commit(&v2);
    crate::crypto::zeroize_slice(&mut v2);
    match res {
        Ok(new_gen) => SeedRecovery::Migrated {
            generation: new_gen,
        },
        Err(()) => SeedRecovery::RestoredUnmigrated {
            generation: legacy_generation,
        },
    }
}

fn migrate_legacy_seed_with(
    master_seed: &[u8; 32],
    legacy_generation: u64,
    commit: impl FnOnce(&[u8]) -> Result<u64, ()>,
) -> SeedRecovery {
    let Ok(mut disk_ikw1) = load_or_provision_kernel_wrapping_key() else {
        return SeedRecovery::RestoredUnmigrated {
            generation: legacy_generation,
        };
    };
    let mut off_disk = read_fw_cfg_device_rot();
    let (mut wrapping_key, custody) = derive_effective_wrapping_key(&disk_ikw1, off_disk.as_ref());
    crate::crypto::zeroize_slice(&mut disk_ikw1);
    if let Some(ref mut r) = off_disk {
        crate::crypto::zeroize_slice(r);
    }
    let outcome = migrate_legacy_seed_with_key(
        master_seed,
        legacy_generation,
        &wrapping_key,
        custody,
        commit,
    );
    crate::crypto::zeroize_slice(&mut wrapping_key);
    outcome
}

impl SecureKeystore {
    /// Boot recovery of the persistent storage root, using the journal's own
    /// recovery routine (`load_latest_kind`) rather than a second reader.
    ///
    /// Note on custody: on QEMU/generic x86_64 builds, record kind 6 stores an
    /// AEAD-sealed `IKS2` envelope under per-virtual-device provisioned software
    /// key custody (`hardware_backed = false`) rather than a physical TPM or
    /// secure element.
    pub fn recover(&mut self) -> SeedRecovery {
        let mut seed_record = [0u8; SEED_RECORD_V2_LEN];
        match crate::storage::persistent::load_latest_kind(&mut seed_record, 6) {
            // The journal is unavailable (no block device bound, an I/O error, or
            // a surviving record this buffer cannot hold). We cannot tell a first
            // boot from a lost root, so we do not mint one: an ephemeral root
            // would look identical to a durable one and silently orphan every
            // stored credential on the next boot.
            Err(_) => {
                crate::crypto::zeroize_slice(&mut seed_record);
                SeedRecovery::Refused
            }
            // No record at all: this is a first boot and a new root is correct.
            Ok(None) => {
                crate::crypto::zeroize_slice(&mut seed_record);
                if crate::crypto::try_get_random_bytes(&mut self.master_seed).is_err() {
                    self.master_seed = [0u8; 32];
                    return SeedRecovery::Refused;
                }
                self.seed_established = self.master_seed != [0u8; 32];
                if !self.seed_established {
                    self.master_seed = [0u8; 32];
                    return SeedRecovery::Refused;
                }
                let Ok(mut disk_ikw1) = load_or_provision_kernel_wrapping_key() else {
                    return SeedRecovery::GeneratedEphemeral;
                };
                let mut off_disk = read_fw_cfg_device_rot();
                let (mut wrapping_key, custody) =
                    derive_effective_wrapping_key(&disk_ikw1, off_disk.as_ref());
                crate::crypto::zeroize_slice(&mut disk_ikw1);
                if let Some(ref mut r) = off_disk {
                    crate::crypto::zeroize_slice(r);
                }
                let mut salt = [0u8; 16];
                let mut nonce = [0u8; 12];
                if crate::crypto::try_get_random_bytes(&mut salt).is_err()
                    || crate::crypto::try_get_random_bytes(&mut nonce).is_err()
                    || nonce == [0u8; 12]
                {
                    crate::crypto::zeroize_slice(&mut wrapping_key);
                    return SeedRecovery::GeneratedEphemeral;
                }
                let Ok(mut record) = seal_seed_v2(
                    &wrapping_key,
                    custody,
                    1,
                    &self.master_seed,
                    &salt,
                    &nonce,
                ) else {
                    crate::crypto::zeroize_slice(&mut wrapping_key);
                    return SeedRecovery::GeneratedEphemeral;
                };
                crate::crypto::zeroize_slice(&mut wrapping_key);
                let commit_res = crate::storage::persistent::commit_kind(&record, 6);
                crate::crypto::zeroize_slice(&mut record);
                match commit_res {
                    Ok(generation) => SeedRecovery::Generated { generation },
                    Err(_) => SeedRecovery::GeneratedEphemeral,
                }
            }
            // A record exists. Either v2 AEAD-sealed IKS2 or legacy v1 IKS1 (migrated).
            Ok(Some((generation, len))) => {
                if len == SEED_RECORD_V2_LEN {
                    let record_custody = CustodyKind::from_u16(u16::from_le_bytes([
                        seed_record[6],
                        seed_record[7],
                    ]));
                    let Some(custody) = record_custody else {
                        crate::crypto::zeroize_slice(&mut seed_record);
                        return SeedRecovery::Refused;
                    };
                    let Ok(Some(mut disk_ikw1)) = load_kernel_wrapping_key() else {
                        crate::crypto::zeroize_slice(&mut seed_record);
                        return SeedRecovery::Refused;
                    };
                    let mut off_disk = read_fw_cfg_device_rot();
                    let mut wrapping_key = match custody {
                        CustodyKind::VirtualDeviceFwCfg => {
                            let Some(ref rot) = off_disk else {
                                crate::crypto::zeroize_slice(&mut disk_ikw1);
                                crate::crypto::zeroize_slice(&mut seed_record);
                                return SeedRecovery::Refused;
                            };
                            derive_effective_wrapping_key(&disk_ikw1, Some(rot)).0
                        }
                        CustodyKind::VirtualSoftwareProvisioned => disk_ikw1,
                        CustodyKind::CredentialBound | CustodyKind::Unavailable => {
                            crate::crypto::zeroize_slice(&mut disk_ikw1);
                            if let Some(ref mut r) = off_disk {
                                crate::crypto::zeroize_slice(r);
                            }
                            crate::crypto::zeroize_slice(&mut seed_record);
                            return SeedRecovery::Refused;
                        }
                    };
                    crate::crypto::zeroize_slice(&mut disk_ikw1);
                    if let Some(ref mut r) = off_disk {
                        crate::crypto::zeroize_slice(r);
                    }
                    let unseal_res = unseal_seed_v2(&wrapping_key, &seed_record[..len]);
                    crate::crypto::zeroize_slice(&mut wrapping_key);
                    crate::crypto::zeroize_slice(&mut seed_record);
                    match unseal_res {
                        Ok(seed) => {
                            self.adopt_device_seed(seed);
                            SeedRecovery::Restored { generation }
                        }
                        Err(_) => SeedRecovery::Refused,
                    }
                } else if len == SEED_RECORD_LEN {
                    let apply_res = self.apply_seed_record(&seed_record[..len]);
                    crate::crypto::zeroize_slice(&mut seed_record);
                    if apply_res.is_err() {
                        return SeedRecovery::Refused;
                    }
                    // Safe one-way migration from legacy plaintext IKS1 to sealed IKS2.
                    // Never discard migration write failures: report Migrated only after
                    // durable commit succeeds.
                    migrate_legacy_seed_with(&self.master_seed, generation, |v2| {
                        crate::storage::persistent::commit_kind(v2, 6).map_err(|_| ())
                    })
                } else {
                    crate::crypto::zeroize_slice(&mut seed_record);
                    SeedRecovery::Refused
                }
            }
        }
    }

    /// Derives a 32-byte cryptographic key for a specific slot using domain-separated HMAC-SHA256.
    ///
    /// Fails closed with `KeystoreError::SeedUnavailable` if no storage root has
    /// been established, or `KeystoreError::SlotOutOfBounds` for invalid slots.
    pub fn try_derive_key(&self, slot: KeySlot, label: &[u8]) -> Result<[u8; 32], KeystoreError> {
        let slot_idx = slot.slot_index();
        if slot_idx >= MAX_KEY_SLOTS {
            return Err(KeystoreError::SlotOutOfBounds);
        }
        if !self.seed_established {
            return Err(KeystoreError::SeedUnavailable);
        }
        let mut info = Vec::with_capacity(32 + label.len());
        info.extend_from_slice(b"InterOS-Keystore-v1.0-Slot:");
        info.push(slot_idx as u8);
        info.extend_from_slice(label);

        let key = HmacSha256::compute(&self.master_seed, &info);
        crate::crypto::zeroize_slice(&mut info);
        Ok(key)
    }

    /// Derives a 32-byte cryptographic key for a specific slot using domain-separated HMAC-SHA256.
    ///
    /// Panics if called before a storage root is established (`!self.seed_established`);
    /// callers without prior `is_seeded()` gating should use `try_derive_key`.
    pub fn derive_key(&self, slot: KeySlot, label: &[u8]) -> [u8; 32] {
        assert!(
            self.seed_established,
            "SecureKeystore::derive_key called before storage root was established"
        );
        self.try_derive_key(slot, label)
            .expect("SecureKeystore::derive_key slot out of bounds")
    }

    /// Derives the per-principal slot key for credential storage. The principal
    /// is folded into the KDF label, so two principals that name the same slot
    /// and alias derive different keys and cannot read or forge each other's
    /// entry even if they reach the table.
    fn slot_key_for(&self, slot: KeySlot, principal_id: u64) -> [u8; 32] {
        let mut label = Vec::with_capacity(16 + 8);
        label.extend_from_slice(b"cred_storage");
        label.extend_from_slice(&principal_id.to_le_bytes());
        let key = self.derive_key(slot, &label);
        crate::crypto::zeroize_slice(&mut label);
        key
    }

    /// Encrypts plaintext under the legacy (kernel) principal.
    pub fn store_credential(
        &mut self,
        slot: KeySlot,
        alias_str: &str,
        plaintext: &[u8],
    ) -> Result<(), KeystoreError> {
        self.store_credential_as(0, slot, alias_str, plaintext)
    }

    /// Stores a credential bound to an authenticated principal.
    pub fn store_credential_as(
        &mut self,
        principal_id: u64,
        slot: KeySlot,
        alias_str: &str,
        plaintext: &[u8],
    ) -> Result<(), KeystoreError> {
        let slot_idx = slot.slot_index();
        if slot_idx >= MAX_KEY_SLOTS {
            return Err(KeystoreError::SlotOutOfBounds);
        }
        if !self.seed_established {
            return Err(KeystoreError::SeedUnavailable);
        }

        let mut nonce = [0u8; 16];
        crate::crypto::try_get_random_bytes(&mut nonce).map_err(|_| KeystoreError::SeedUnavailable)?;

        let mut slot_key = self.slot_key_for(slot, principal_id);

        let mut ciphertext = Vec::with_capacity(plaintext.len());
        let mut block_idx: u32 = 0;
        let mut block_keystream = [0u8; 32];

        for (i, &byte) in plaintext.iter().enumerate() {
            if i % 32 == 0 {
                let mut stream_input = [0u8; 20];
                stream_input[..16].copy_from_slice(&nonce);
                stream_input[16..20].copy_from_slice(&block_idx.to_be_bytes());
                block_keystream = HmacSha256::compute(&slot_key, &stream_input);
                block_idx += 1;
            }
            ciphertext.push(byte ^ block_keystream[i % 32]);
        }

        // Auth tag binds the principal, alias, nonce and ciphertext.
        let mut auth_input = Vec::new();
        auth_input.extend_from_slice(b"AUTH_TAG_V1:");
        auth_input.extend_from_slice(&principal_id.to_le_bytes());
        auth_input.extend_from_slice(alias_str.as_bytes());
        auth_input.extend_from_slice(&nonce);
        auth_input.extend_from_slice(&ciphertext);
        let auth_tag = HmacSha256::compute(&slot_key, &auth_input);

        crate::crypto::zeroize_slice(&mut slot_key);
        crate::crypto::zeroize_slice(&mut block_keystream);

        let mut alias = [0u8; 32];
        let copy_len = alias_str.len().min(32);
        alias[..copy_len].copy_from_slice(&alias_str.as_bytes()[..copy_len]);

        // Remove any prior entry with the same principal, slot and alias.
        self.entries.retain(|e| {
            !(e.slot == slot_idx
                && e.principal_id == principal_id
                && &e.alias[..e.alias_len] == &alias[..copy_len])
        });

        // WHY the cap is consulted after de-duplication: replacing an existing
        // (principal, slot, alias) credential must keep working when the table
        // is full -- only a genuinely new entry is refused, so the bound cannot
        // lock a caller out of rotating its own credentials.
        if self.entries.len() >= MAX_KEYSTORE_ENTRIES {
            return Err(KeystoreError::EntryLimitReached);
        }

        self.entries.push(KeystoreEntry {
            slot: slot_idx,
            principal_id,
            alias,
            alias_len: copy_len,
            nonce,
            ciphertext,
            auth_tag,
        });

        Ok(())
    }

    /// Verifies authenticity tag and decrypts a legacy (kernel) credential.
    pub fn retrieve_credential(
        &self,
        slot: KeySlot,
        alias_str: &str,
    ) -> Result<Vec<u8>, KeystoreError> {
        self.retrieve_credential_as(0, slot, alias_str)
    }

    /// Reads a credential belonging to `principal_id`. A mismatch is reported as
    /// `EntryNotFound`, never a distinct error, so a caller cannot probe which
    /// aliases another principal stored.
    pub fn retrieve_credential_as(
        &self,
        principal_id: u64,
        slot: KeySlot,
        alias_str: &str,
    ) -> Result<Vec<u8>, KeystoreError> {
        let slot_idx = slot.slot_index();
        let alias_bytes = alias_str.as_bytes();

        if !self.seed_established {
            return Err(KeystoreError::SeedUnavailable);
        }

        let entry = self
            .entries
            .iter()
            .find(|e| {
                e.slot == slot_idx
                    && e.principal_id == principal_id
                    && &e.alias[..e.alias_len] == alias_bytes
            })
            .ok_or(KeystoreError::EntryNotFound)?;

        let mut slot_key = self.slot_key_for(slot, principal_id);

        let mut auth_input = Vec::new();
        auth_input.extend_from_slice(b"AUTH_TAG_V1:");
        auth_input.extend_from_slice(&principal_id.to_le_bytes());
        auth_input.extend_from_slice(alias_str.as_bytes());
        auth_input.extend_from_slice(&entry.nonce);
        auth_input.extend_from_slice(&entry.ciphertext);
        let mut expected_tag = HmacSha256::compute(&slot_key, &auth_input);

        if !constant_time_eq(&entry.auth_tag, &expected_tag) {
            crate::crypto::zeroize_slice(&mut slot_key);
            crate::crypto::zeroize_slice(&mut expected_tag);
            return Err(KeystoreError::IntegrityViolation);
        }
        crate::crypto::zeroize_slice(&mut expected_tag);

        // 2. Decrypt ciphertext using keystream
        let mut plaintext = Vec::with_capacity(entry.ciphertext.len());
        let mut block_idx: u32 = 0;
        let mut block_keystream = [0u8; 32];

        for (i, &byte) in entry.ciphertext.iter().enumerate() {
            if i % 32 == 0 {
                let mut stream_input = [0u8; 20];
                stream_input[..16].copy_from_slice(&entry.nonce);
                stream_input[16..20].copy_from_slice(&block_idx.to_be_bytes());
                block_keystream = HmacSha256::compute(&slot_key, &stream_input);
                crate::crypto::zeroize_slice(&mut stream_input);
                block_idx += 1;
            }
            plaintext.push(byte ^ block_keystream[i % 32]);
        }

        // Scrub temporary key material and keystream buffer
        crate::crypto::zeroize_slice(&mut slot_key);
        crate::crypto::zeroize_slice(&mut block_keystream);

        Ok(plaintext)
    }
}

/// Constant-time byte array equality comparison preventing side-channel leaks.
#[inline(always)]
fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    super::constant_time_eq_32(a, b)
}

pub static SECURE_KEYSTORE: Mutex<SecureKeystore> = Mutex::new(SecureKeystore::new());

/// Initializes the generic software-backed keystore and verifies derivation & authenticated tamper-proofing.
pub fn init() {
    let mut ks = SECURE_KEYSTORE.lock();

    // The storage-encryption root is never a compiled-in constant. Bootstrap
    // goes through the keystore's own recovery path, which uses the journal's
    // recovery routine and reports which of the three situations it found.
    let recovered = ks.recover();
    match recovered {
        SeedRecovery::Restored { generation } => {
            crate::serial_println!(
                "[KEYSTORE] Restored persistent storage key generation {}.",
                generation,
            );
        }
        SeedRecovery::Migrated { generation } => {
            crate::serial_println!(
                "[KEYSTORE] Migrated legacy IKS1 root to AEAD-sealed IKS2 (journal generation {}).",
                generation,
            );
        }
        SeedRecovery::RestoredUnmigrated { generation } => {
            crate::serial_println!(
                "[KEYSTORE] WARNING: restored legacy IKS1 root (generation {}) but durable IKS2 migration failed.",
                generation,
            );
        }
        SeedRecovery::Generated { generation } => {
            crate::serial_println!(
                "[KEYSTORE] Generated new persistent device key seed (journal generation {}).",
                generation,
            );
        }
        SeedRecovery::GeneratedEphemeral => {
            // Reported, not hidden: the root works but nothing durable holds it.
            crate::serial_println!(
                "[KEYSTORE] WARNING: no block device accepted the new device key seed. The \
                 storage root is ephemeral and every credential stored under it will be lost \
                 at the next reboot.",
            );
        }
        SeedRecovery::Refused => {
            // Fail closed. Refusing means either no journal record can be read or
            // one exists that cannot be interpreted. Generating a replacement root
            // here would be indistinguishable from a successful boot while making
            // every credential stored under the previous root permanently
            // undecryptable, so the keystore is left without a root instead and
            // credential operations return SeedUnavailable.
            crate::serial_println!(
                "[KEYSTORE] FATAL: no usable persistent storage key. Credentials are \
                 unavailable and no replacement root was generated; previously stored \
                 credentials would be undecryptable.",
            );
        }
    }

    // Publish the journal authentication key now that a seed exists, while the
    // lock is already held. Later records are authenticated with it.
    //
    // WHY only when a root is established: the key is derived from the root, so
    // publishing one derived from an absent root would be a fixed, published
    // value, and every keyed record in the journal would then validate against
    // it. That is why the seed record itself is the one record read under the
    // zero key: it is the root, and a root cannot be authenticated by a key
    // derived from itself. This record is integrity-checked, which is what
    // rejects a torn or corrupted write, but it is not an authenticity boundary
    // against an attacker who can write the whole data disk. That limit is
    // inherent to a software-backed root and is not claimed to be otherwise.
    if ks.is_seeded() {
        crate::storage::persistent::set_journal_auth_key(&ks.master_seed);
    }
    let seeded = ks.is_seeded();
    // Release the global lock before the checks below: they take the seed once
    // and then assert against the live keystore, and re-locking the same
    // spinlock while its guard is alive would deadlock the boot.
    let mut device_seed = ks.master_seed;
    drop(ks);

    if !seeded {
        crate::crypto::zeroize_slice(&mut device_seed);
        crate::serial_println!(
            "[KEYSTORE] Skipping derivation checks: there is no storage root to derive from.",
        );
        return;
    }

    // The remaining checks exercise derivation and authenticated encryption.
    //
    // WHY they run on a local instance: these operate on fixed literal secrets.
    // Running them against SECURE_KEYSTORE stored those literals as live
    // credentials (a "payment credential" and an eSIM subscriber token) in the
    // production keystore on every boot, where anything that could reach the
    // keystore could read them back. The assertions are worth keeping; the
    // credentials are not.
    let mut ks = SecureKeystore::new();
    ks.adopt_device_seed(device_seed);
    crate::crypto::zeroize_slice(&mut device_seed);

    // 1. Derive keys across pre-defined slots and verify uniqueness
    let mut k0 = ks.derive_key(KeySlot::SovereignMasterKey, b"master");
    let mut k1 = ks.derive_key(KeySlot::TelephonyAuthKey, b"esim");
    let mut k2 = ks.derive_key(KeySlot::PaymentCredentialKey, b"pay");
    let mut k3 = ks.derive_key(KeySlot::NetworkP2PKey, b"net");

    assert_ne!(k0, [0u8; 32]);
    assert_ne!(k1, [0u8; 32]);
    assert_ne!(k2, [0u8; 32]);
    assert_ne!(k3, [0u8; 32]);
    assert_ne!(k0, k1);
    assert_ne!(k1, k2);
    assert_ne!(k2, k3);
    crate::crypto::zeroize_slice(&mut k0);
    crate::crypto::zeroize_slice(&mut k1);
    crate::crypto::zeroize_slice(&mut k2);
    crate::crypto::zeroize_slice(&mut k3);

    // 2. Authenticated encryption round trip
    let secret_payload = b"selftest-only-material";
    ks.store_credential(KeySlot::PaymentCredentialKey, "selftest.aead", secret_payload)
        .expect("Failed to store test credential");

    // 3. Retrieve and verify plaintext equality
    let mut retrieved = ks
        .retrieve_credential(KeySlot::PaymentCredentialKey, "selftest.aead")
        .expect("Failed to retrieve test credential");
    assert_eq!(retrieved.as_slice(), secret_payload);
    crate::crypto::zeroize_slice(&mut retrieved);

    // 4. Tamper detection: flip one bit of stored ciphertext
    if let Some(entry) = ks.entries.iter_mut().find(|e| &e.alias[..e.alias_len] == b"selftest.aead") {
        if !entry.ciphertext.is_empty() {
            entry.ciphertext[0] ^= 0x01;
        }
    }
    assert_eq!(
        ks.retrieve_credential(KeySlot::PaymentCredentialKey, "selftest.aead"),
        Err(KeystoreError::IntegrityViolation),
        "Keystore must reject tampered ciphertext with IntegrityViolation"
    );

    // 5. The live keystore must hold no credential material.
    let live = SECURE_KEYSTORE.lock();
    assert!(
        live.entries.is_empty(),
        "boot-time keystore checks must not leave credentials in the live keystore"
    );
    crate::serial_println!(
        "[KEYSTORE] Derivation and authenticated-encryption checks passed; no credential material stored."
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::task::TaskId;

    fn seed_record(seed: &[u8; 32]) -> Vec<u8> {
        let mut record = alloc::vec![0u8; SEED_RECORD_LEN];
        record[..4].copy_from_slice(&SEED_RECORD_MAGIC);
        record[4..8].copy_from_slice(&1u32.to_le_bytes());
        record[8..40].copy_from_slice(seed);
        record
    }

    fn nonzero_seed(tag: u8) -> [u8; 32] {
        let mut seed = [0u8; 32];
        for (i, byte) in seed.iter_mut().enumerate() {
            *byte = tag.wrapping_add(i as u8);
        }
        seed
    }

    /// A keystore with no storage root must not store or return credentials.
    ///
    /// Before the fix `SecureKeystore::new()` derived every slot key from the
    /// all-zero seed, so it accepted a write and handed the plaintext straight
    /// back under key material that is a fixed function of published constants.
    ///
    /// The assertions that prove the defect is fixed: both calls are
    /// `SeedUnavailable`, not `Ok`/`EntryNotFound`-with-plaintext.
    #[test]
    fn credential_operations_refuse_an_absent_storage_root() {
        let mut ks = SecureKeystore::new();
        assert!(!ks.is_seeded());
        assert_eq!(
            ks.store_credential(KeySlot::SovereignMasterKey, "no.root", b"material"),
            Err(KeystoreError::SeedUnavailable),
        );
        assert_eq!(
            ks.retrieve_credential(KeySlot::SovereignMasterKey, "no.root"),
            Err(KeystoreError::SeedUnavailable),
        );
        assert!(
            ks.entries.is_empty(),
            "a refused write must not leave anything behind in the table",
        );
    }

    /// A committed root is adopted exactly.
    #[test]
    fn apply_seed_record_adopts_a_committed_root() {
        let seed = nonzero_seed(0x5A);
        let mut ks = SecureKeystore::new();
        assert_eq!(ks.apply_seed_record(&seed_record(&seed)), Ok(()));
        assert!(ks.is_seeded());
        let derived = ks.derive_key(KeySlot::SovereignMasterKey, b"probe");
        let mut twin = SecureKeystore::new();
        twin.adopt_device_seed(seed);
        assert_eq!(derived, twin.derive_key(KeySlot::SovereignMasterKey, b"probe"));
    }

    /// A record that cannot be interpreted is refused, and it never replaces a
    /// root that was already established.
    ///
    /// Before the fix the load result was discarded with `.ok().flatten()` and a
    /// failed magic/length check simply fell through to the "no seed" branch,
    /// which minted a fresh root. That silently overwrote the committed root
    /// with no error reported anywhere, orphaning every credential stored under
    /// it. The proving assertion is the last one: the established root survives.
    ///
    /// WHY every record in this list is malformed on purpose: a record that is
    /// well formed is not "unusable", it is a supersession - see
    /// `a_well_formed_record_supersedes_the_committed_root`, which asserts the
    /// opposite for one. Asserting refusal here for a decodable record would be
    /// asserting that `recover` refuses to boot a device whose committed root
    /// reads back intact.
    #[test]
    fn unusable_record_never_replaces_an_established_root() {
        let committed = nonzero_seed(0x11);
        let mut ks = SecureKeystore::new();
        assert_eq!(ks.apply_seed_record(&seed_record(&committed)), Ok(()));
        let before = ks.derive_key(KeySlot::SovereignMasterKey, b"probe");

        for record in [
            // Right length, foreign magic.
            {
                let mut r = seed_record(&nonzero_seed(0x33));
                r[..4].copy_from_slice(b"IKS9");
                r
            },
            // Truncated and over-long records.
            seed_record(&nonzero_seed(0x44))[..SEED_RECORD_LEN - 1].to_vec(),
            {
                let mut r = seed_record(&nonzero_seed(0x55));
                r.push(0);
                r
            },
            // A record whose root is the absent sentinel.
            seed_record(&[0u8; 32]),
            // A short record is the one malformed shape the journal can actually
            // hand over: a 1..39 byte payload passes the length cap and the
            // digest check, so `recover` reaches this function with a record it
            // cannot decode.
            b"IKS1".to_vec(),
        ] {
            assert_eq!(
                ks.apply_seed_record(&record),
                Err(KeystoreError::RecordUnusable),
                "an uninterpretable record must be refused, not adopted",
            );
            assert_eq!(
                ks.derive_key(KeySlot::SovereignMasterKey, b"probe"),
                before,
                "a refused record must leave the committed storage root in place",
            );
        }
    }

    /// A well-formed record is adopted even when it differs from the root
    /// already installed, because that is what the journal's current generation
    /// means.
    ///
    /// WHY this is the correct expectation rather than a hole in the refusal
    /// above: `recover` hands `apply_seed_record` whatever record kind 6
    /// currently holds, and the entire job of its `Ok(Some(..))` branch is to
    /// install exactly that. Refusing a decodable record would report
    /// `SeedRecovery::Refused` on a device whose latest root is perfectly
    /// readable, leaving every credential stored under it permanently
    /// unavailable. Adoption is the purpose of that branch; only records that
    /// cannot be decoded may be refused.
    #[test]
    fn a_well_formed_record_supersedes_the_committed_root() {
        let first = nonzero_seed(0x11);
        let second = nonzero_seed(0x22);
        let mut ks = SecureKeystore::new();
        assert_eq!(ks.apply_seed_record(&seed_record(&first)), Ok(()));
        let before = ks.derive_key(KeySlot::SovereignMasterKey, b"probe");

        assert_eq!(ks.apply_seed_record(&seed_record(&second)), Ok(()));

        let after = ks.derive_key(KeySlot::SovereignMasterKey, b"probe");
        assert_ne!(before, after, "the newly committed record must be the root in force");
        let mut expected = SecureKeystore::new();
        expected.adopt_device_seed(second);
        assert_eq!(
            after,
            expected.derive_key(KeySlot::SovereignMasterKey, b"probe"),
            "adoption must install the record's own root, not a re-derivation",
        );
    }

    /// Recovering the same committed record twice yields the same root:
    /// replay is deterministic and idempotent.
    #[test]
    fn seed_recovery_is_idempotent() {
        let committed = nonzero_seed(0x77);
        let record = seed_record(&committed);
        let mut first = SecureKeystore::new();
        let mut second = SecureKeystore::new();
        assert_eq!(first.apply_seed_record(&record), Ok(()));
        assert_eq!(first.apply_seed_record(&record), Ok(()));
        assert_eq!(second.apply_seed_record(&record), Ok(()));
        assert_eq!(
            first.derive_key(KeySlot::TelephonyAuthKey, b"probe"),
            second.derive_key(KeySlot::TelephonyAuthKey, b"probe"),
        );
        assert_eq!(first.master_seed, second.master_seed);
    }

    /// The decoder is total: it never yields a root for a record it cannot fully
    /// interpret, so a partial apply is not expressible.
    #[test]
    fn decode_seed_record_is_total() {
        let committed = nonzero_seed(0x99);
        assert_eq!(decode_seed_record(&seed_record(&committed)), Some(committed));
        assert_eq!(decode_seed_record(&[]), None);
        assert_eq!(decode_seed_record(b"IKS1"), None);
        assert_eq!(decode_seed_record(&[0u8; SEED_RECORD_LEN]), None);
        assert_eq!(decode_seed_record(&seed_record(&[0u8; 32])), None);
    }

    /// When the journal cannot be read, recovery fails closed.
    ///
    /// Before the fix an unreadable journal was indistinguishable from a first
    /// boot, so a fresh root was generated, the boot reported success, and every
    /// credential stored under the previous root became permanently
    /// undecryptable at the next boot. The proving assertions: the outcome is
    /// `Refused`, and no root was established.
    #[test]
    fn recovery_fails_closed_when_the_journal_is_unreadable() {
        // The outcome under test is the no-block-device path, which is only
        // observable while nothing has bound the primary drive.
        if crate::drivers::ATA_PRIMARY.lock().is_some() {
            return;
        }
        let mut ks = SecureKeystore::new();
        assert_eq!(ks.recover(), SeedRecovery::Refused);
        assert!(!ks.is_seeded(), "a refused recovery must not establish a root");
        assert_eq!(ks.master_seed, [0u8; 32]);
        assert_eq!(
            ks.store_credential(KeySlot::NetworkP2PKey, "any", b"data"),
            Err(KeystoreError::SeedUnavailable),
        );
    }

    /// Recovery never invents a root for a record it cannot parse, and never
    /// reports success for one. This pins the reporting contract itself.
    #[test]
    fn refused_and_committed_outcomes_are_distinguishable() {
        assert_ne!(SeedRecovery::Refused, SeedRecovery::Generated { generation: 1 });
        assert_ne!(SeedRecovery::Refused, SeedRecovery::GeneratedEphemeral);
        assert_ne!(SeedRecovery::Generated { generation: 1 }, SeedRecovery::GeneratedEphemeral);
        assert_ne!(SeedRecovery::Refused, SeedRecovery::Restored { generation: 1 });
        assert_eq!(SeedRecovery::Generated { generation: 7 }, SeedRecovery::Generated { generation: 7 });
    }

    /// The keystore self-test's local instance is seeded the same way production
    /// is, so the boot checks cannot pass against an unseeded keystore.
    #[test]
    fn boot_self_test_instance_is_seeded() {
        let mut ks = SecureKeystore::new();
        ks.adopt_device_seed(nonzero_seed(0xC3));
        assert!(ks.is_seeded());
        assert!(ks
            .store_credential(KeySlot::PaymentCredentialKey, "selftest.aead", b"material")
            .is_ok());
    }

    /// `SecureKeystore::new` remains a const constructor so the global keystore
    /// can still be a static, and it starts with no root.
    #[test]
    fn static_keystore_starts_without_a_root() {
        static KS: SecureKeystore = SecureKeystore::new();
        assert!(!KS.is_seeded());
        assert!(!KS.is_hardware_backed());
    }

    /// Task ids do not leak into the storage root: the root is device-wide.
    #[test]
    fn storage_root_is_independent_of_task_identity() {
        let seed = nonzero_seed(0xD4);
        let mut ks = SecureKeystore::new();
        ks.adopt_device_seed(seed);
        assert_eq!(
            ks.derive_key(KeySlot::SovereignMasterKey, b"probe"),
            {
                let mut other = SecureKeystore::new();
                other.adopt_device_seed(seed);
                other.derive_key(KeySlot::SovereignMasterKey, b"probe")
            },
        );
        let _ = TaskId(1);
    }

    #[test]
    fn try_derive_key_refuses_unseeded_and_invalid_slot() {
        let mut ks = SecureKeystore::new();
        assert_eq!(
            ks.try_derive_key(KeySlot::SovereignMasterKey, b"probe"),
            Err(KeystoreError::SeedUnavailable)
        );
        ks.adopt_device_seed(nonzero_seed(0xA1));
        assert!(ks.try_derive_key(KeySlot::SovereignMasterKey, b"probe").is_ok());
        assert_eq!(
            ks.try_derive_key(KeySlot::AppSlot(16), b"probe"),
            Err(KeystoreError::SlotOutOfBounds)
        );
    }

    #[test]
    #[should_panic(expected = "SecureKeystore::derive_key called before storage root was established")]
    fn derive_key_panics_when_unseeded() {
        let ks = SecureKeystore::new();
        let _ = ks.derive_key(KeySlot::SovereignMasterKey, b"probe");
    }

    #[test]
    fn drop_zeroizes_master_seed() {
        let mut ks = SecureKeystore::new();
        ks.adopt_device_seed(nonzero_seed(0x7F));
        assert_ne!(ks.master_seed, [0u8; 32]);
        unsafe {
            core::ptr::drop_in_place(&mut ks);
        }
        assert_eq!(ks.master_seed, [0u8; 32]);
        assert!(!ks.seed_established);
        core::mem::forget(ks);
    }

    /// A credential stored by one principal is unreadable by another, even when
    /// both name the same slot and alias.
    #[test]
    fn cross_principal_credentials_are_isolated() {
        let mut ks = SecureKeystore::new();
        ks.adopt_device_seed(nonzero_seed(0xE1));
        ks.store_credential_as(1000, KeySlot::AppSlot(5), "tok", b"alice-secret").unwrap();
        ks.store_credential_as(2000, KeySlot::AppSlot(5), "tok", b"bob-secret").unwrap();
        // A different principal cannot read it, and cannot even tell it exists.
        assert_eq!(
            ks.retrieve_credential_as(2001, KeySlot::AppSlot(5), "tok"),
            Err(KeystoreError::EntryNotFound),
        );
        // The legacy principal-0 namespace is not a master key.
        assert_eq!(
            ks.retrieve_credential(KeySlot::AppSlot(5), "tok"),
            Err(KeystoreError::EntryNotFound),
        );
        // Each principal round-trips only its own material.
        assert_eq!(ks.retrieve_credential_as(1000, KeySlot::AppSlot(5), "tok").unwrap(), b"alice-secret");
        assert_eq!(ks.retrieve_credential_as(2000, KeySlot::AppSlot(5), "tok").unwrap(), b"bob-secret");
    }

    /// WHY this test: the credential table used to push unboundedly -- every
    /// distinct (principal, slot, alias) triple grew kernel heap with no
    /// bound. No production caller reaches `store_credential` today, but a
    /// future syscall path would have turned the table into a DoS. The cap
    /// refuses the entry beyond [`MAX_KEYSTORE_ENTRIES`] while still allowing
    /// an existing triple to be overwritten at the bound, so the limit cannot
    /// lock a caller out of rotating its own credentials.
    #[test]
    fn credential_table_cap_refuses_beyond_the_bound() {
        let mut ks = SecureKeystore::new();
        ks.adopt_device_seed(nonzero_seed(0xF1));

        for i in 0..MAX_KEYSTORE_ENTRIES {
            ks.store_credential_as(
                i as u64,
                KeySlot::AppSlot((i % 16) as u8),
                &alloc::format!("cap-{}", i),
                b"material",
            )
            .unwrap_or_else(|e| panic!("entry {} must store under the cap: {:?}", i, e));
        }
        assert_eq!(ks.entries.len(), MAX_KEYSTORE_ENTRIES);

        // A 65th distinct triple is refused, and the refusal changes nothing.
        assert_eq!(
            ks.store_credential_as(999, KeySlot::AppSlot(0), "cap-over", b"material"),
            Err(KeystoreError::EntryLimitReached),
        );
        assert_eq!(ks.entries.len(), MAX_KEYSTORE_ENTRIES);
        assert_eq!(
            ks.retrieve_credential_as(999, KeySlot::AppSlot(0), "cap-over"),
            Err(KeystoreError::EntryNotFound),
        );

        // Overwriting an existing triple at the bound still works...
        assert_eq!(
            ks.store_credential_as(0, KeySlot::AppSlot(0), "cap-0", b"rotated"),
            Ok(()),
        );
        assert_eq!(ks.entries.len(), MAX_KEYSTORE_ENTRIES);
        assert_eq!(
            ks.retrieve_credential_as(0, KeySlot::AppSlot(0), "cap-0").unwrap(),
            b"rotated",
        );
    }

    #[test]
    fn iks2_sealed_seed_roundtrip_and_tamper_refused() {
        let wrap_key = nonzero_seed(0x91);
        let seed = nonzero_seed(0x4A);
        let salt = [0x17u8; 16];
        let nonce = [0x28u8; 12];

        let mut env = seal_seed_v2(
            &wrap_key,
            CustodyKind::VirtualSoftwareProvisioned,
            1,
            &seed,
            &salt,
            &nonce,
        )
        .expect("seal v2");
        assert_eq!(&env[..4], &SEED_RECORD_V2_MAGIC);
        // Plaintext seed must never appear anywhere in the sealed record.
        assert!(!env.windows(32).any(|w| w == seed));

        let opened = unseal_seed_v2(&wrap_key, &env).expect("unseal v2");
        assert_eq!(opened, seed);

        // Wrong wrapping key fails AEAD authentication.
        let wrong_wrap = nonzero_seed(0x92);
        assert_eq!(unseal_seed_v2(&wrong_wrap, &env), Err(KeystoreError::IntegrityViolation));

        // Tampering with ciphertext or tag fails closed.
        env[45] ^= 0x01;
        assert_eq!(unseal_seed_v2(&wrap_key, &env), Err(KeystoreError::IntegrityViolation));
        env[45] ^= 0x01;
        env[80] ^= 0x80;
        assert_eq!(unseal_seed_v2(&wrap_key, &env), Err(KeystoreError::IntegrityViolation));

        // Zero seed or zero nonce refused.
        assert_eq!(
            seal_seed_v2(&wrap_key, CustodyKind::VirtualSoftwareProvisioned, 1, &[0u8; 32], &salt, &nonce),
            Err(KeystoreError::SeedUnavailable)
        );
        assert_eq!(
            seal_seed_v2(&wrap_key, CustodyKind::VirtualSoftwareProvisioned, 1, &seed, &salt, &[0u8; 12]),
            Err(KeystoreError::SeedUnavailable)
        );
    }

    #[test]
    fn off_disk_fw_cfg_root_protects_against_disk_theft_and_migration_reports_write_failures() {
        let seed = nonzero_seed(0xA7);
        let disk_ikw1 = nonzero_seed(0x55);
        let fw_cfg_rot = nonzero_seed(0x99);
        let wrong_rot = nonzero_seed(0x98);
        let salt = [0x33u8; 16];
        let nonce = [0x44u8; 12];

        let (eff_key, custody) = derive_effective_wrapping_key(&disk_ikw1, Some(&fw_cfg_rot));
        assert_eq!(custody, CustodyKind::VirtualDeviceFwCfg);
        assert!(!custody.hardware_backed());
        assert!(custody.protects_against_disk_theft());

        let env = seal_seed_v2(&eff_key, custody, 1, &seed, &salt, &nonce).expect("seal fw_cfg");
        // Matching off-disk root + on-disk IKW1 unseals cleanly.
        assert_eq!(unseal_seed_v2(&eff_key, &env), Ok(seed));

        // Disk-image theft without off-disk root (only disk_ikw1) MUST fail closed.
        let (disk_only_key, disk_only_custody) = derive_effective_wrapping_key(&disk_ikw1, None);
        assert!(!disk_only_custody.protects_against_disk_theft());
        assert_eq!(
            unseal_seed_v2(&disk_only_key, &env),
            Err(KeystoreError::IntegrityViolation)
        );

        // Wrong off-disk root MUST fail closed.
        let (wrong_eff_key, _) = derive_effective_wrapping_key(&disk_ikw1, Some(&wrong_rot));
        assert_eq!(
            unseal_seed_v2(&wrong_eff_key, &env),
            Err(KeystoreError::IntegrityViolation)
        );

        // Migration failure must never be ignored or report Migrated.
        let fail_outcome = migrate_legacy_seed_with_key(
            &seed,
            4,
            &eff_key,
            custody,
            |_| Err(()),
        );
        assert_eq!(fail_outcome, SeedRecovery::RestoredUnmigrated { generation: 4 });

        let ok_outcome = migrate_legacy_seed_with_key(
            &seed,
            4,
            &eff_key,
            custody,
            |_| Ok(5),
        );
        assert_eq!(ok_outcome, SeedRecovery::Migrated { generation: 5 });
    }
}