// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

use alloc::vec::Vec;
use alloc::string::{String, ToString};
use crate::package::dependency::{PackagePolicy, PackageVersion};
use crate::package::transaction::{InstallStage, InstallTransaction};
use spin::Mutex;

const MAX_ENTRIES: usize = 32;
const RECORD_SIZE_V1: usize = 48;
const RECORD_SIZE_V2: usize = 84;
const RECORD_SIZE_V3: usize = 140;
const RECORD_SIZE_V4: usize = 141;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageState { Staged, Active, RolledBack }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageKind {
    NativeRapp = 0,
    AndroidApk = 1,
}

/// Why the registry refused to move a package forward.
///
/// WHY a named refusal and not the unit error: the registry is the
/// authoritative record of what this device will launch, and "the publisher's
/// key was revoked" and "the journal refused the write" are different faults
/// with different remedies. A caller that cannot tell them apart can only
/// answer "install failed", which is the answer the platform truth contract
/// forbids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryRefusal {
    /// The package's own identifier is on the device's revocation list.
    RevokedPackage,
    /// The publisher key that signed the package is on the device's
    /// revocation list.
    RevokedPublisher,
    /// The manifest carries no publisher key at all.
    MissingPublisher,
    /// The manifest's declared policy is not internally consistent.
    InvalidPolicy,
    /// The registry holds no record of the named package.
    UnknownPackage,
    /// The version the caller asked for is not the version the registry
    /// holds, or is older than the one it holds.
    VersionRejected,
    /// The record is not in a state that may become Active.
    NotStaged,
    /// A dependency of the manifest is not satisfied by an active package.
    DependencyUnsatisfied,
    /// The registry already holds the maximum number of records.
    RegistryFull,
    /// The journal refused the durable commit.
    PersistenceFailed,
    /// The publisher key that signed the package is one the owner of the
    /// device never installed.
    UntrustedPublisher,
    /// The package identifier belongs to a first-party system package, which
    /// an Android application may not take over.
    FirstPartyConflict,
    /// The record being replaced is of a different package kind.
    KindMismatch,
    /// The same version code was already registered with a different code
    /// digest.
    DigestMismatch,
    /// The update was signed by a different publisher key than the existing
    /// installed record.
    SignerMismatch,
    /// No Android application UID is available.
    UidExhausted,
    /// The manifest's architecture cannot execute on this kernel.
    UnsupportedArch,
    /// The package provides weaker signature protection than the device policy
    /// or the previously installed package requires (e.g. classical-only downgrade
    /// of a hybrid post-quantum package).
    ProtectionDowngrade,
}

fn protection_satisfies(
    offered: interos_pqc::ProtectionLevel,
    required: interos_pqc::ProtectionLevel,
) -> bool {
    match required {
        interos_pqc::ProtectionLevel::ClassicalOnly => true,
        interos_pqc::ProtectionLevel::PostQuantumOnly => matches!(
            offered,
            interos_pqc::ProtectionLevel::PostQuantumOnly | interos_pqc::ProtectionLevel::Hybrid
        ),
        interos_pqc::ProtectionLevel::Hybrid => {
            matches!(offered, interos_pqc::ProtectionLevel::Hybrid)
        }
    }
}

fn encode_protection_level(level: interos_pqc::ProtectionLevel) -> u8 {
    match level {
        interos_pqc::ProtectionLevel::ClassicalOnly => 0,
        interos_pqc::ProtectionLevel::PostQuantumOnly => 1,
        interos_pqc::ProtectionLevel::Hybrid => 2,
    }
}

fn decode_protection_level(byte: u8) -> Option<interos_pqc::ProtectionLevel> {
    match byte {
        0 => Some(interos_pqc::ProtectionLevel::ClassicalOnly),
        1 => Some(interos_pqc::ProtectionLevel::PostQuantumOnly),
        2 => Some(interos_pqc::ProtectionLevel::Hybrid),
        _ => None,
    }
}

/// Answers whether the publisher key that signed a registry record is still
/// acceptable to the device.
///
/// WHY the registry re-reads the CRL instead of trusting the verdict it was
/// given when the container was parsed: a staged record outlives the moment
/// it was written. The registry journal restores staged records across a
/// reboot, and a publisher key can be revoked at any time after the package
/// was verified. The question "may this package become Active" therefore has
/// to be answered at the moment of the transition and not at the moment of the
/// staging.
///
/// WHY the zero key is exempt: a zero-valued signer identity is how the
/// registry records an entry that has no publisher key at all -- the
/// first-party records the image seeds -- and not the identity of a publisher
/// whose key happens to be zero. The CRL only ever holds real publisher keys.
fn signer_is_revoked(signer: &[u8; 32]) -> bool {
    if *signer == [0u8; 32] {
        return false;
    }
    crate::package::REVOCATION_REGISTRY.lock().is_key_revoked(signer)
}

#[derive(Debug, Clone)]
pub struct PackageEntry {
    pub package_id: String,
    pub generation: u64,
    pub state: PackageState,
    pub version: (u16, u16, u16),
    pub kind: PackageKind,
    pub app_uid: u32,
    pub code_digest: [u8; 32],
    pub version_code: u64,
    pub min_sdk: u32,
    pub target_sdk: u32,
    pub signer_identity: [u8; 32],
    pub principal_id: u64,
    pub protection: interos_pqc::ProtectionLevel,
}

pub struct PackageRegistry {
    entries: Vec<PackageEntry>,
    generation: u64,
    next_android_uid: u32,
    next_principal_id: u64,
    restored: bool,
    minimum_protection: interos_pqc::ProtectionLevel,
    #[cfg(test)]
    persist_mode: core::cell::Cell<u8>,
    #[cfg(test)]
    test_journal: Option<alloc::sync::Arc<Mutex<tests::TestRegistryJournal>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryRestoreStatus {
    Restored,
    Absent,
    CorruptRecord,
    StorageError,
}

impl PackageRegistry {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            generation: 0,
            next_android_uid: 10000,
            next_principal_id: 10000,
            restored: false,
            minimum_protection: interos_pqc::ProtectionLevel::ClassicalOnly,
            #[cfg(test)]
            persist_mode: core::cell::Cell::new(0),
            #[cfg(test)]
            test_journal: None,
        }
    }

    pub fn set_minimum_protection(&mut self, level: interos_pqc::ProtectionLevel) {
        if protection_satisfies(level, self.minimum_protection) {
            self.minimum_protection = level;
        }
    }

    pub const fn minimum_protection(&self) -> interos_pqc::ProtectionLevel {
        self.minimum_protection
    }

    /// Allocates a durable, collision-free Android application UID in range 10000..19999.
    /// UID unique among active/installed principals.
    /// UID may eventually be recycled only after package removal according to policy upon wraparound.
    /// Principal identity prevents cryptographic identity inheritance.
    pub fn allocate_android_uid(&mut self) -> Result<u32, ()> {
        let mut candidate = self.next_android_uid.max(10000);
        for _ in 0..10000 {
            if candidate > 19999 {
                candidate = 10000;
            }
            if !self.entries.iter().any(|e| e.app_uid == candidate) {
                self.next_android_uid = candidate.saturating_add(1);
                if self.next_android_uid > 19999 {
                    self.next_android_uid = 10000;
                }
                return Ok(candidate);
            }
            candidate = candidate.saturating_add(1);
        }
        Err(())
    }

    /// Allocates a non-colliding native RAPP application UID in range 2001..=9999.
    fn allocate_native_uid(&self) -> Result<u32, RegistryRefusal> {
        let max_uid = self
            .entries
            .iter()
            .map(|e| e.app_uid)
            .filter(|&uid| (2001..10000).contains(&uid))
            .max()
            .unwrap_or(2000);
        let mut candidate = if max_uid >= 9999 { 2001 } else { max_uid + 1 };
        for _ in 2001..=9999 {
            if !self.entries.iter().any(|e| e.app_uid == candidate) {
                return Ok(candidate);
            }
            candidate = if candidate >= 9999 { 2001 } else { candidate + 1 };
        }
        Err(RegistryRefusal::UidExhausted)
    }

    /// Allocates a stable principal identifier across application lifecycles.
    pub fn allocate_principal_id(&mut self) -> u64 {
        let mut candidate = self.next_principal_id.max(10000);
        for _ in 0..=self.entries.len() {
            if !self.entries.iter().any(|e| e.principal_id == candidate) {
                self.next_principal_id = candidate.checked_add(1).unwrap_or(10000);
                return candidate;
            }
            candidate = candidate.checked_add(1).unwrap_or(10000);
        }
        candidate
    }

    fn encode(&self, out: &mut [u8]) -> usize {
        let count = self.entries.len().min(MAX_ENTRIES);
        out[0..4].copy_from_slice(b"PRG5");
        out[4] = count as u8;
        out[5..9].copy_from_slice(&self.next_android_uid.to_le_bytes());
        out[9..17].copy_from_slice(&self.next_principal_id.to_le_bytes());
        out[17] = encode_protection_level(self.minimum_protection);
        let mut pos = 18usize;
        for e in self.entries.iter().take(count) {
            let id = e.package_id.as_bytes();
            let take = id.len().min(32);
            out[pos..pos + 32].fill(0);
            out[pos..pos + take].copy_from_slice(&id[..take]);
            pos += 32;
            out[pos..pos + 8].copy_from_slice(&e.generation.to_le_bytes());
            pos += 8;
            out[pos] = match e.state {
                PackageState::Staged => 0,
                PackageState::Active => 1,
                PackageState::RolledBack => 2,
            };
            pos += 1;
            out[pos..pos + 2].copy_from_slice(&e.version.0.to_le_bytes()); pos += 2;
            out[pos..pos + 2].copy_from_slice(&e.version.1.to_le_bytes()); pos += 2;
            out[pos..pos + 2].copy_from_slice(&e.version.2.to_le_bytes()); pos += 2;
            out[pos] = match e.kind {
                PackageKind::NativeRapp => 0,
                PackageKind::AndroidApk => 1,
            };
            pos += 1;
            out[pos..pos + 4].copy_from_slice(&e.app_uid.to_le_bytes());
            pos += 4;
            out[pos..pos + 32].copy_from_slice(&e.code_digest);
            pos += 32;
            out[pos..pos + 8].copy_from_slice(&e.version_code.to_le_bytes());
            pos += 8;
            out[pos..pos + 4].copy_from_slice(&e.min_sdk.to_le_bytes());
            pos += 4;
            out[pos..pos + 4].copy_from_slice(&e.target_sdk.to_le_bytes());
            pos += 4;
            out[pos..pos + 32].copy_from_slice(&e.signer_identity);
            pos += 32;
            out[pos..pos + 8].copy_from_slice(&e.principal_id.to_le_bytes());
            pos += 8;
            out[pos] = encode_protection_level(e.protection);
            pos += 1;
        }
        pos
    }

    fn restore(&mut self) -> RegistryRestoreStatus {
        let mut buf = [0u8; 8192];
        #[cfg(test)]
        if let Some(ref journal) = self.test_journal {
            let loaded = journal.lock().load_latest(&mut buf);
            return match loaded {
                Ok(Some((_generation, len))) => {
                    if self.restore_from_image(&buf[..len]) {
                        RegistryRestoreStatus::Restored
                    } else {
                        RegistryRestoreStatus::CorruptRecord
                    }
                }
                Ok(None) => RegistryRestoreStatus::Absent,
                Err(_) => RegistryRestoreStatus::StorageError,
            };
        }
        let loaded = crate::storage::persistent::load_latest_kind(&mut buf, 1);
        match loaded {
            Ok(Some((_generation, len))) => {
                if self.restore_from_image(&buf[..len]) {
                    RegistryRestoreStatus::Restored
                } else {
                    RegistryRestoreStatus::CorruptRecord
                }
            }
            Ok(None) => RegistryRestoreStatus::Absent,
            Err(_) => RegistryRestoreStatus::StorageError,
        }
    }

    fn restore_from_image(&mut self, buf: &[u8]) -> bool {
        let len = buf.len();
        if len < 5 { return false; }
        let is_v5 = len >= 18 && &buf[..4] == b"PRG5";
        let is_v4 = len >= 17 && &buf[..4] == b"PRG4";
        let is_v3 = len >= 17 && &buf[..4] == b"PRG3";
        let is_v2 = &buf[..4] == b"PRG2";
        let is_v1 = &buf[..4] == b"PRG1";
        if !is_v1 && !is_v2 && !is_v3 && !is_v4 && !is_v5 { return false; }

        let count = buf[4] as usize;
        if count == 0 || count > MAX_ENTRIES { return false; }
        let (mut next_android_uid, mut next_principal_id, restored_min_protection, mut pos) = if is_v5 {
            let min_prot = match decode_protection_level(buf[17]) {
                Some(p) => p,
                None => return false,
            };
            (
                u32::from_le_bytes([buf[5], buf[6], buf[7], buf[8]]),
                u64::from_le_bytes([
                    buf[9], buf[10], buf[11], buf[12],
                    buf[13], buf[14], buf[15], buf[16],
                ]),
                Some(min_prot),
                18usize,
            )
        } else if is_v3 || is_v4 {
            (
                u32::from_le_bytes([buf[5], buf[6], buf[7], buf[8]]),
                u64::from_le_bytes([
                    buf[9], buf[10], buf[11], buf[12],
                    buf[13], buf[14], buf[15], buf[16],
                ]),
                None,
                17usize,
            )
        } else {
            (10000u32, 10000u64, None, 5usize)
        };

        let record_size = if is_v4 || is_v5 {
            RECORD_SIZE_V4
        } else if is_v3 {
            RECORD_SIZE_V3
        } else if is_v2 {
            RECORD_SIZE_V2
        } else {
            RECORD_SIZE_V1
        };

        let mut entries: Vec<PackageEntry> = Vec::with_capacity(count);
        let mut max_generation = 0u64;

        for i in 0..count {
            if pos + record_size > len { return false; }
            let raw_id = &buf[pos..pos + 32];
            let end = raw_id.iter().position(|b| *b == 0).unwrap_or(32);
            let id = match core::str::from_utf8(&raw_id[..end]).ok() {
                Some(v) if crate::package::rapp::is_valid_package_id(v) => v,
                _ => return false,
            };
            if entries.iter().any(|entry| entry.package_id == id) {
                return false;
            }
            pos += 32;
            let generation = u64::from_le_bytes([
                buf[pos],buf[pos+1],buf[pos+2],buf[pos+3],
                buf[pos+4],buf[pos+5],buf[pos+6],buf[pos+7],
            ]);
            pos += 8;
            let state = match buf[pos] {
                0 => PackageState::Staged,
                1 => PackageState::Active,
                2 => PackageState::RolledBack,
                _ => return false,
            };
            pos += 1;
            let major = u16::from_le_bytes([buf[pos],buf[pos+1]]); pos += 2;
            let minor = u16::from_le_bytes([buf[pos],buf[pos+1]]); pos += 2;
            let patch = u16::from_le_bytes([buf[pos],buf[pos+1]]); pos += 2;

            let (kind, app_uid, code_digest, version_code, min_sdk, target_sdk, signer_identity, principal_id, protection) = if is_v3 || is_v4 || is_v5 {
                let k = match buf[pos] {
                    1 => PackageKind::AndroidApk,
                    _ => PackageKind::NativeRapp,
                };
                pos += 1;
                let uid = u32::from_le_bytes([buf[pos], buf[pos+1], buf[pos+2], buf[pos+3]]);
                pos += 4;
                let mut cd = [0u8; 32];
                cd.copy_from_slice(&buf[pos..pos+32]);
                pos += 32;
                let vc = u64::from_le_bytes([
                    buf[pos], buf[pos+1], buf[pos+2], buf[pos+3],
                    buf[pos+4], buf[pos+5], buf[pos+6], buf[pos+7],
                ]);
                pos += 8;
                let msdk = u32::from_le_bytes([buf[pos], buf[pos+1], buf[pos+2], buf[pos+3]]);
                pos += 4;
                let tsdk = u32::from_le_bytes([buf[pos], buf[pos+1], buf[pos+2], buf[pos+3]]);
                pos += 4;
                let mut signer = [0u8; 32];
                signer.copy_from_slice(&buf[pos..pos+32]);
                pos += 32;
                let pid = u64::from_le_bytes([
                    buf[pos], buf[pos+1], buf[pos+2], buf[pos+3],
                    buf[pos+4], buf[pos+5], buf[pos+6], buf[pos+7],
                ]);
                pos += 8;
                let prot = if is_v4 || is_v5 {
                    let p = match decode_protection_level(buf[pos]) {
                        Some(p) => p,
                        None => return false,
                    };
                    pos += 1;
                    p
                } else {
                    interos_pqc::ProtectionLevel::ClassicalOnly
                };
                (k, uid, cd, vc, msdk, tsdk, signer, pid, prot)
            } else if is_v2 {
                let k = match buf[pos] {
                    1 => PackageKind::AndroidApk,
                    _ => PackageKind::NativeRapp,
                };
                pos += 1;
                let uid = u32::from_le_bytes([buf[pos], buf[pos+1], buf[pos+2], buf[pos+3]]);
                pos += 4;
                let mut cd = [0u8; 32];
                cd.copy_from_slice(&buf[pos..pos+32]);
                pos += 32;
                (k, uid, cd, 1u64, 21u32, 34u32, cd, uid as u64, interos_pqc::ProtectionLevel::ClassicalOnly)
            } else {
                (
                    PackageKind::NativeRapp,
                    1000 + (i as u32),
                    crate::crypto::Sha256::digest(id.as_bytes()),
                    1u64,
                    0u32,
                    0u32,
                    crate::crypto::Sha256::digest(id.as_bytes()),
                    1000 + (i as u64),
                    interos_pqc::ProtectionLevel::ClassicalOnly,
                )
            };

            max_generation = max_generation.max(generation);
            if app_uid >= 10000 && app_uid < 20000 {
                next_android_uid = next_android_uid.max(app_uid.saturating_add(1));
            }
            next_principal_id = next_principal_id.max(principal_id.saturating_add(1));
            entries.push(PackageEntry {
                package_id: id.to_string(),
                generation,
                state,
                version: (major, minor, patch),
                kind,
                app_uid,
                code_digest,
                version_code,
                min_sdk,
                target_sdk,
                signer_identity,
                principal_id,
                protection,
            });
        }
        if pos != len {
            return false;
        }
        self.entries = entries;
        self.generation = max_generation;
        self.next_android_uid = next_android_uid;
        self.next_principal_id = next_principal_id;
        if let Some(level) = restored_min_protection {
            self.set_minimum_protection(level);
        }
        true
    }

    fn persist(&self) -> Result<(), ()> {
        #[cfg(test)]
        match self.persist_mode.get() {
            1 => return Ok(()),
            2 => return Err(()),
            _ => {}
        }
        let mut buf = [0u8; 8192];
        let len = self.encode(&mut buf);
        #[cfg(test)]
        if let Some(ref journal) = self.test_journal {
            return journal.lock().commit(&buf[..len]);
        }
        crate::storage::persistent::commit_kind(&buf[..len], 1).map(|_| ()).map_err(|_| ())
    }

    fn backfill_first_party_entries(&mut self) -> bool {
        let mut added = false;
        for (idx, pkg) in crate::package::FIRST_PARTY_PACKAGES.iter().enumerate() {
            if !self.entries.iter().any(|e| e.package_id == pkg.package_id) {
                if self.entries.len() >= MAX_ENTRIES {
                    break;
                }
                let uid = 1000 + (idx as u32);
                self.entries.push(PackageEntry {
                    package_id: String::from(pkg.package_id),
                    generation: 0,
                    state: PackageState::Active,
                    version: (1, 0, 0),
                    kind: PackageKind::NativeRapp,
                    app_uid: uid,
                    code_digest: crate::crypto::Sha256::digest(pkg.package_id.as_bytes()),
                    version_code: 1,
                    min_sdk: 0,
                    target_sdk: 0,
                    signer_identity: [0u8; 32],
                    principal_id: uid as u64,
                    protection: interos_pqc::ProtectionLevel::Hybrid,
                });
                added = true;
            }
        }
        added
    }

    pub fn seed(&mut self) {
        if self.restored { return; }
        self.restored = true;
        let status = self.restore();
        self.seed_with_status(status);
    }

    pub fn seed_with_status(&mut self, status: RegistryRestoreStatus) {
        match status {
            RegistryRestoreStatus::Restored => {
                let mut migrated = false;
                for entry in self.entries.iter_mut() {
                    if entry.generation == 0
                        && matches!(entry.state, PackageState::Staged)
                        && crate::package::first_party_package(&entry.package_id).is_some()
                    {
                        entry.state = PackageState::Active;
                        migrated = true;
                    }
                }
                if self.backfill_first_party_entries() {
                    migrated = true;
                }
                if migrated {
                    let _ = self.persist();
                    crate::serial_println!("[PACKAGE] migrated first-party registry entries to active state.");
                }
                crate::serial_println!("[PACKAGE] persistent registry restored from disk.");
            }
            RegistryRestoreStatus::Absent => {
                if !self.entries.is_empty() { return; }

                let _ = self.backfill_first_party_entries();

                if self.persist().is_err() {
                    crate::serial_println!("[PACKAGE] registry persistence unavailable; runtime registry remains active.");
                } else {
                    crate::serial_println!("[PACKAGE] persistent registry initialized.");
                }
            }
            RegistryRestoreStatus::CorruptRecord | RegistryRestoreStatus::StorageError => {
                // Fail closed: never overwrite an existing/corrupted persistent registry
                // with a fresh ClassicalOnly registry.
                self.set_minimum_protection(interos_pqc::ProtectionLevel::Hybrid);
                crate::serial_println!(
                    "[PACKAGE] persistent registry restoration failed ({:?}); refusing to initialize fresh registry or weaken policy.",
                    status
                );
            }
        }
    }

    pub fn dependencies_satisfied(&self, policy: &PackagePolicy) -> bool {
        policy.validate() && policy.dependencies.iter().all(|dep| {
            self.entries.iter().find(|entry| entry.package_id == dep.package_id)
                .map(|entry| dep.requirement.matches(PackageVersion::new(entry.version.0, entry.version.1, entry.version.2)) && matches!(entry.state, PackageState::Active))
                .unwrap_or(false)
        })
    }

    pub fn activate_version_with_policy(&mut self, package_id: &str, version: (u16,u16,u16), policy: &PackagePolicy) -> Result<(), RegistryRefusal> {
        if !self.dependencies_satisfied(policy) { return Err(RegistryRefusal::DependencyUnsatisfied); }
        self.activate_version(package_id, version)
    }


    /// Stages a verified package for later activation. Registration is bounded and
    /// independent of the built-in package catalog so downstream forks can ship
    /// their own signed applications without modifying kernel source.
    /// Atomically records a verified package as the next install candidate.
    ///
    /// A package ID has one authoritative registry record. Replacing an existing
    /// record prevents an older active entry from shadowing a newly staged version
    /// and keeps launch/rollback decisions deterministic across reboots.
    pub fn stage_verified(&mut self, manifest: &crate::package::RappManifest) -> Result<(), RegistryRefusal> {
        if !manifest.policy.validate() { return Err(RegistryRefusal::InvalidPolicy); }
        // WHY a manifest with no publisher key is refused here and not only at
        // parse time: the registry is a public entry point, and a record with
        // no signer is a record nobody can be held to. "Signed by nobody" is
        // not a publisher.
        if manifest.publisher_key == [0u8; 32] {
            return Err(RegistryRefusal::MissingPublisher);
        }
        if !crate::package::rapp::arch_matches_device(manifest.arch) {
            return Err(RegistryRefusal::UnsupportedArch);
        }
        if crate::package::first_party_package(&manifest.package_id).is_some() {
            return Err(RegistryRefusal::FirstPartyConflict);
        }
        if !protection_satisfies(manifest.protection, self.minimum_protection) {
            return Err(RegistryRefusal::ProtectionDowngrade);
        }
        {
            let crl = crate::package::REVOCATION_REGISTRY.lock();
            if crl.is_package_revoked(&manifest.package_id) {
                return Err(RegistryRefusal::RevokedPackage);
            }
            // WHY the publisher key is consulted here as well as at parse time:
            // the container was verified a moment ago, and the key that signed
            // it can have been revoked in between. A revoked publisher must not
            // leave a staged record behind that a later activation would
            // promote.
            if crl.is_key_revoked(&manifest.publisher_key) {
                return Err(RegistryRefusal::RevokedPublisher);
            }
        }

        let old = self.entries.clone();
        let old_gen = self.generation;
        let old_pid = self.next_principal_id;
        let existing = self.entries.iter().position(|entry| entry.package_id == manifest.package_id);
        if existing.is_none() && self.entries.len() >= MAX_ENTRIES { return Err(RegistryRefusal::RegistryFull); }

        if let Some(idx) = existing {
            let previous = self.entries[idx].clone();
            if crate::package::first_party_package(&manifest.package_id).is_some() {
                return Err(RegistryRefusal::FirstPartyConflict);
            }
            if previous.kind != PackageKind::NativeRapp {
                return Err(RegistryRefusal::KindMismatch);
            }
            if previous.signer_identity != [0u8; 32] && previous.signer_identity != manifest.publisher_key {
                return Err(RegistryRefusal::SignerMismatch);
            }
            if !protection_satisfies(manifest.protection, previous.protection) {
                return Err(RegistryRefusal::ProtectionDowngrade);
            }
            if manifest.version < previous.version {
                return Err(RegistryRefusal::VersionRejected); // Strict monotonic anti-rollback invariant
            }
            if manifest.version == previous.version {
                if previous.code_digest != manifest.payload_digest {
                    return Err(RegistryRefusal::DigestMismatch);
                }
                if matches!(previous.state, PackageState::Staged | PackageState::Active) {
                    return Ok(());
                }
            }
            self.generation = self.generation.saturating_add(1);
            let uid = self.entries[idx].app_uid;
            let pid = self.entries[idx].principal_id;
            let ver_code = ((manifest.version.0 as u64) << 32) | ((manifest.version.1 as u64) << 16) | (manifest.version.2 as u64);
            self.entries[idx] = PackageEntry {
                package_id: manifest.package_id.clone(),
                generation: self.generation,
                state: PackageState::Staged,
                version: manifest.version,
                kind: PackageKind::NativeRapp,
                app_uid: uid,
                code_digest: manifest.payload_digest,
                version_code: ver_code,
                min_sdk: 0,
                target_sdk: 0,
                signer_identity: manifest.publisher_key,
                principal_id: pid,
                protection: manifest.protection,
            };
        } else {
            let uid = self.allocate_native_uid()?;
            let pid = self.allocate_principal_id();
            self.generation = self.generation.saturating_add(1);
            let ver_code = ((manifest.version.0 as u64) << 32) | ((manifest.version.1 as u64) << 16) | (manifest.version.2 as u64);
            self.entries.push(PackageEntry {
                package_id: manifest.package_id.clone(),
                generation: self.generation,
                state: PackageState::Staged,
                version: manifest.version,
                kind: PackageKind::NativeRapp,
                app_uid: uid,
                code_digest: manifest.payload_digest,
                version_code: ver_code,
                min_sdk: 0,
                target_sdk: 0,
                signer_identity: manifest.publisher_key,
                principal_id: pid,
                protection: manifest.protection,
            });
        }

        if self.persist().is_err() {
            self.entries = old;
            self.generation = old_gen;
            self.next_principal_id = old_pid;
            return Err(RegistryRefusal::PersistenceFailed);
        }
        Ok(())
    }

    /// Commits the staged version through an explicit install transaction.
    ///
    /// The transaction is kept in-memory because the registry snapshot itself is
    /// the durable commit point: either the new Active record is persisted, or the
    /// previous snapshot is restored before returning an error.
    pub fn activate_version(&mut self, package_id: &str, version: (u16,u16,u16)) -> Result<(), RegistryRefusal> {
        {
            let crl = crate::package::REVOCATION_REGISTRY.lock();
            if crl.is_package_revoked(package_id) {
                return Err(RegistryRefusal::RevokedPackage);
            }
        }
        let idx = self.entries.iter().position(|entry| entry.package_id == package_id).ok_or(RegistryRefusal::UnknownPackage)?;
        let previous = self.entries[idx].clone();
        // WHY the signer's standing is re-read at this transition: this is the
        // step that makes the package launchable, and it can happen long after
        // the container was verified -- after a reboot that restored the staged
        // record, and after the publisher's key was revoked. A transition that
        // does not re-read the CRL can promote a package whose publisher the
        // device has already stopped trusting, and the registry would then
        // report the package as Active and launchable while the launch path
        // refuses it.
        if signer_is_revoked(&previous.signer_identity) {
            return Err(RegistryRefusal::RevokedPublisher);
        }
        if version < previous.version {
            return Err(RegistryRefusal::VersionRejected);
        }
        if version != previous.version {
            return Err(RegistryRefusal::VersionRejected);
        }
        if !matches!(previous.state, PackageState::Staged | PackageState::Active) {
            return Err(RegistryRefusal::NotStaged);
        }
        if !protection_satisfies(previous.protection, self.minimum_protection) {
            return Err(RegistryRefusal::ProtectionDowngrade);
        }

        let old = self.entries.clone();
        let next_generation = self.generation.saturating_add(1);
        let mut transaction = InstallTransaction::new(idx as u32, previous.state, next_generation);
        transaction.stage();
        if !matches!(transaction.stage, InstallStage::Staged) {
            return Err(RegistryRefusal::NotStaged);
        }

        self.generation = next_generation;
        self.entries[idx].generation = next_generation;
        self.entries[idx].state = PackageState::Active;
        transaction.activate();

        if !transaction.committed() || self.persist().is_err() {
            transaction.rollback();
            self.entries = old;
            self.generation = self.entries.iter().map(|entry| entry.generation).max().unwrap_or(0);
            return Err(RegistryRefusal::PersistenceFailed);
        }
        Ok(())
    }

    pub fn activate(&mut self, package_id: &str) -> Result<(), RegistryRefusal> {
        let version=self.entries.iter().find(|e| e.package_id==package_id).map(|e| e.version).ok_or(RegistryRefusal::UnknownPackage)?;
        self.activate_version(package_id, version)
    }

    /// Restores the exact registry record that existed before an install attempt.
    /// If there was no previous record, the failed candidate is removed entirely.
    pub fn rollback_install(&mut self, package_id: &str, previous: Option<PackageEntry>) -> Result<(), ()> {
        let old = self.entries.clone();
        let old_generation = self.generation;
        match previous {
            Some(previous) => {
                let idx = self.entries.iter().position(|e| e.package_id == package_id).ok_or(())?;
                self.entries[idx] = previous;
            }
            None => {
                let idx = self.entries.iter().position(|e| e.package_id == package_id).ok_or(())?;
                self.entries.remove(idx);
            }
        }
        if self.persist().is_err() {
            self.entries = old;
            self.generation = old_generation;
            return Err(());
        }
        self.generation = self.entries.iter().map(|e| e.generation).max().unwrap_or(0);
        Ok(())
    }

    /// Explicitly disables the currently active package without deleting its
    /// payload. This is the public rollback/quarantine operation; install
    /// transaction failures use rollback_install() instead.
    pub fn rollback(&mut self, package_id: &str) -> Result<(), ()> {
        let idx = self.entries.iter().position(|e| e.package_id == package_id).ok_or(())?;
        let old = self.entries.clone();
        let old_generation = self.generation;
        let next_generation = self.generation.saturating_add(1);
        self.generation = next_generation;
        self.entries[idx].generation = next_generation;
        self.entries[idx].state = PackageState::RolledBack;
        if self.persist().is_err() {
            self.entries = old;
            self.generation = old_generation;
            return Err(());
        }
        Ok(())
    }


    /// Restores an installed package record transactionally.
    pub fn restore_entry(&mut self, entry: PackageEntry) -> Result<(), ()> {
        let existing_idx = self.entries.iter().position(|e| e.package_id == entry.package_id);
        if existing_idx.is_none() && self.entries.len() >= MAX_ENTRIES {
            return Err(());
        }
        let old = self.entries.clone();
        let old_gen = self.generation;
        if let Some(idx) = existing_idx {
            self.entries[idx] = entry;
        } else {
            self.entries.push(entry);
        }
        if self.persist().is_err() {
            self.entries = old;
            self.generation = old_gen;
            return Err(());
        }
        self.generation = self.entries.iter().map(|e| e.generation).max().unwrap_or(0);
        Ok(())
    }

    /// Refuses removal of a package that is still required by an active package.
    /// Dependency checks are evaluated against the authoritative registry snapshot,
    /// so uninstall cannot silently invalidate another active package's policy.
    pub fn has_active_dependents(&self, package_id: &str) -> bool {
        self.entries.iter().any(|entry| {
            if !matches!(entry.state, PackageState::Active) || entry.package_id == package_id {
                return false;
            }
            let Some(blob) = crate::package::PACKAGE_BLOB_STORE.lock().get(&entry.package_id).cloned() else {
                return false;
            };
            let Ok(blob_bytes) = blob.read_all_verified() else {
                return false;
            };
            let Ok(manifest) = crate::package::parse_rapp(&blob_bytes) else {
                return false;
            };
            manifest.policy.dependencies.iter().any(|dep| dep.package_id == package_id)
        })
    }

    pub fn uninstall(&mut self, package_id: &str) -> Result<(), ()> {
        let idx = self.entries.iter().position(|entry| entry.package_id == package_id).ok_or(())?;
        if crate::package::first_party_package(package_id).is_some() {
            return Err(());
        }
        if self.has_active_dependents(package_id) {
            return Err(());
        }
        let old = self.entries.clone();
        let old_generation = self.generation;
        self.entries.remove(idx);
        if self.persist().is_err() {
            self.entries = old;
            self.generation = old_generation;
            return Err(());
        }
        self.generation = self.entries.iter().map(|entry| entry.generation).max().unwrap_or(0);
        Ok(())
    }

    /// Decides whether a package may be launched right now.
    ///
    /// WHY the publisher state is consulted here and not only at registration:
    /// a registration record is written once and lives on, while the device's
    /// trust store and revocation list can change after it. A publisher that
    /// was revoked after the install must block the next launch, so the
    /// question "may this package still run?" is answered against the current
    /// trust state every time it is asked.
    pub fn launch_allowed(&self, package_id:&str, version:(u16,u16,u16))->bool {
        // WHY the package identity is consulted here and not only the
        // publisher: the revocation list holds package identifiers as well as
        // publisher keys, and a package the owner of this device withdrew
        // stays withdrawn whatever publisher signs it.
        //
        // WHY the lock is taken in its own statement: `publisher_may_launch`
        // below reads the same registry, and holding its lock across that
        // call would deadlock on a lock that is not reentrant.
        let package_revoked = {
            let crl = crate::package::REVOCATION_REGISTRY.lock();
            crl.is_package_revoked(package_id)
        };
        self.entries.iter()
            .find(|e| e.package_id == package_id)
            .map(|e| {
                let publisher_allowed = match e.kind {
                    PackageKind::NativeRapp => crate::package::publisher_may_launch(&e.signer_identity),
                    PackageKind::AndroidApk => {
                        if e.signer_identity == [0u8; 32] {
                            false
                        } else {
                            crate::package::REVOCATION_REGISTRY.lock().is_key_trusted(&e.signer_identity)
                        }
                    }
                };
                matches!(e.state, PackageState::Active)
                    && version == e.version
                    && !package_revoked
                    && publisher_allowed
                    && protection_satisfies(e.protection, self.minimum_protection)
            })
            .unwrap_or(false)
    }

    /// Atomically registers a verified Android application package into the registry.
    /// Allocates and preserves a stable Android application UID in range 10000..19999.
    /// Stores the cryptographic code digest bound to the actual verified installed APK artifact.
    /// Enforces signer continuity, monotonic version progression, and transactional persistence.
    pub fn register_verified_apk(
        &mut self,
        package_id: &str,
        version: (u16, u16, u16),
        version_code: u64,
        min_sdk: u32,
        target_sdk: u32,
        code_digest: [u8; 32],
        signer_identity: [u8; 32],
    ) -> Result<u32, RegistryRefusal> {
        // Zero-valued signer identities are strictly rejected (Zero Ambient Authority)
        if signer_identity == [0u8; 32] {
            crate::serial_println!("[PACKAGE] registration rejected: zero-valued signer identity for '{}'", package_id);
            return Err(RegistryRefusal::MissingPublisher);
        }
        if !protection_satisfies(interos_pqc::ProtectionLevel::ClassicalOnly, self.minimum_protection) {
            return Err(RegistryRefusal::ProtectionDowngrade);
        }

        // WHY the registry answers the trust question itself: the registry is a
        // public entry point that any holder of the PackageInstall capability
        // can reach, and a gate that lives only inside one caller is a gate a
        // second caller walks around. The registry therefore asks the same
        // question against the same trust store and revocation list before it
        // records anything, and the native RAPP path already refuses the same
        // way at staging and activation.
        {
            let crl = crate::package::REVOCATION_REGISTRY.lock();
            if crl.is_package_revoked(package_id) {
                crate::serial_println!("[PACKAGE] registration rejected: revoked package id for '{}'", package_id);
                return Err(RegistryRefusal::RevokedPackage);
            }
            if crl.is_key_revoked(&signer_identity) {
                crate::serial_println!("[PACKAGE] registration rejected: revoked publisher for '{}'", package_id);
                return Err(RegistryRefusal::RevokedPublisher);
            }
            if !crl.is_key_trusted(&signer_identity) {
                crate::serial_println!("[PACKAGE] registration rejected: untrusted publisher for '{}'", package_id);
                return Err(RegistryRefusal::UntrustedPublisher);
            }
        }

        // Prevent Android APK from impersonating first-party system packages
        if crate::package::first_party_package(package_id).is_some() {
            crate::serial_println!("[PACKAGE] registration rejected: cannot overwrite first-party system package '{}'", package_id);
            return Err(RegistryRefusal::FirstPartyConflict);
        }

        let old_entries = self.entries.clone();
        let old_gen = self.generation;
        let old_uid = self.next_android_uid;
        let old_pid = self.next_principal_id;

        let existing = self.entries.iter().position(|e| e.package_id == package_id);
        let (app_uid, principal_id) = if let Some(idx) = existing {
            let prev = &self.entries[idx];
            // Cannot overwrite a non-Android package with an Android APK
            if prev.kind != PackageKind::AndroidApk {
                crate::serial_println!("[PACKAGE] update rejected: package kind mismatch for '{}'", package_id);
                return Err(RegistryRefusal::KindMismatch);
            }
            // Signer continuity check: unrelated signers cannot overwrite existing packages
            if prev.signer_identity != signer_identity {
                crate::serial_println!("[PACKAGE] update rejected: signer identity mismatch for '{}'", package_id);
                return Err(RegistryRefusal::SignerMismatch);
            }
            // Anti-rollback check: monotonic version progression
            if version_code < prev.version_code {
                crate::serial_println!("[PACKAGE] update rejected: version downgrade ({} < {}) for '{}'", version_code, prev.version_code, package_id);
                return Err(RegistryRefusal::VersionRejected);
            }
            // Anti-tamper check: cannot overwrite exact same version code with differing code digest
            if version_code == prev.version_code && code_digest != prev.code_digest {
                crate::serial_println!("[PACKAGE] update rejected: conflicting code digest for version {} in '{}'", version_code, package_id);
                return Err(RegistryRefusal::DigestMismatch);
            }
            (prev.app_uid, prev.principal_id)
        } else {
            if self.entries.len() >= MAX_ENTRIES {
                return Err(RegistryRefusal::RegistryFull);
            }
            // Durable stable UID allocator replacing the legacy heuristic 10000 + (self.entries.len() as u32) + 1
            let uid = self.allocate_android_uid().map_err(|_| RegistryRefusal::UidExhausted)?;
            let pid = self.allocate_principal_id();
            (uid, pid)
        };

        self.generation = self.generation.saturating_add(1);
        let new_entry = PackageEntry {
            package_id: package_id.to_string(),
            generation: self.generation,
            state: PackageState::Active,
            version,
            kind: PackageKind::AndroidApk,
            app_uid,
            code_digest,
            version_code,
            min_sdk,
            target_sdk,
            signer_identity,
            principal_id,
            protection: interos_pqc::ProtectionLevel::ClassicalOnly,
        };

        if let Some(idx) = existing {
            self.entries[idx] = new_entry;
        } else {
            self.entries.push(new_entry);
        }

        if self.persist().is_err() {
            // Restore snapshot on persistence error (transactional rollback)
            self.entries = old_entries;
            self.generation = old_gen;
            self.next_android_uid = old_uid;
            self.next_principal_id = old_pid;
            return Err(RegistryRefusal::PersistenceFailed);
        }
        Ok(app_uid)
    }

    /// Convenience wrapper for 3-argument legacy callers.
    pub fn register_verified_apk_simple(
        &mut self,
        package_id: &str,
        version: (u16, u16, u16),
        code_digest: [u8; 32],
    ) -> Result<u32, RegistryRefusal> {
        let ver_code = ((version.0 as u64) << 32) | ((version.1 as u64) << 16) | (version.2 as u64);
        self.register_verified_apk(package_id, version, ver_code, 21, 34, code_digest, code_digest)
    }

    pub fn entries(&self) -> &[PackageEntry] { &self.entries }

    pub fn active_entries(&self) -> Vec<PackageEntry> {
        self.entries
            .iter()
            .filter(|entry| matches!(entry.state, PackageState::Active))
            .cloned()
            .collect()
    }
    #[cfg(test)]
    pub fn insert_active_for_test(&mut self, package_id: &str, version: (u16, u16, u16)) {
        self.entries.retain(|e| e.package_id != package_id);
        let uid = 1000 + (self.entries.len() as u32);
        self.entries.push(PackageEntry {
            package_id: package_id.to_string(),
            generation: 1,
            state: PackageState::Active,
            version,
            kind: PackageKind::NativeRapp,
            app_uid: uid,
            code_digest: crate::crypto::Sha256::digest(package_id.as_bytes()),
            version_code: 1,
            min_sdk: 0,
            target_sdk: 0,
            signer_identity: [0u8; 32],
            principal_id: uid as u64,
            protection: interos_pqc::ProtectionLevel::ClassicalOnly,
        });
    }

    /// Inserts a *staged* record bound to a chosen publisher key.
    ///
    /// WHY this exists: the journal is not bound on a host test machine, so the
    /// public staging path cannot leave a record behind for a test to inspect.
    /// The invariant this record has to carry is the signer's identity, because
    /// that is what the activation transition re-reads.
    #[cfg(test)]
    pub fn insert_staged_for_test(&mut self, package_id: &str, version: (u16, u16, u16), signer_identity: [u8; 32]) {
        self.entries.retain(|e| e.package_id != package_id);
        let uid = 1000 + (self.entries.len() as u32);
        self.entries.push(PackageEntry {
            package_id: package_id.to_string(),
            generation: 1,
            state: PackageState::Staged,
            version,
            kind: PackageKind::NativeRapp,
            app_uid: uid,
            code_digest: crate::crypto::Sha256::digest(package_id.as_bytes()),
            version_code: 1,
            min_sdk: 0,
            target_sdk: 0,
            signer_identity,
            principal_id: uid as u64,
            protection: interos_pqc::ProtectionLevel::ClassicalOnly,
        });
    }

    /// Inserts an *active* record bound to a chosen publisher key.
    ///
    /// WHY this exists beside the staged helper: activation cannot complete on
    /// a host test machine, because the registry journal is not bound there and
    /// the durable commit is what fails. The invariant under test is the
    /// launch gate, and that gate reads the signer of an active record, so the
    /// record has to be active for the test to reach it.
    #[cfg(test)]
    pub fn insert_active_with_signer_for_test(&mut self, package_id: &str, version: (u16, u16, u16), signer_identity: [u8; 32]) {
        self.entries.retain(|e| e.package_id != package_id);
        let uid = 1000 + (self.entries.len() as u32);
        self.entries.push(PackageEntry {
            package_id: package_id.to_string(),
            generation: 1,
            state: PackageState::Active,
            version,
            kind: PackageKind::AndroidApk,
            app_uid: uid,
            code_digest: crate::crypto::Sha256::digest(package_id.as_bytes()),
            version_code: 1,
            min_sdk: 0,
            target_sdk: 0,
            signer_identity,
            principal_id: uid as u64,
            protection: interos_pqc::ProtectionLevel::ClassicalOnly,
        });
    }

    /// Inserts an *active* Android record bound to a chosen publisher key.
    ///
    /// WHY the trust root is provisioned here: the registry now refuses a
    /// registration whose publisher the device does not trust, and a test that
    /// exercises the rest of the registry needs a publisher the device does
    /// trust. The record is granted in memory only; it is not a trust root the
    /// OS ships.
    #[cfg(test)]
    pub fn insert_active_apk_for_test(&mut self, package_id: &str, version: (u16, u16, u16), code_digest: [u8; 32]) -> u32 {
        crate::package::REVOCATION_REGISTRY
            .lock()
            .grant_trust_root(code_digest, "test-publisher")
            .expect("the trust store has room");
        self.register_verified_apk_simple(package_id, version, code_digest).unwrap_or(10000)
    }

    #[cfg(test)]
    pub fn remove_for_test(&mut self, package_id: &str) {
        self.entries.retain(|e| e.package_id != package_id);
    }
}
pub static PACKAGE_REGISTRY: Mutex<PackageRegistry> = Mutex::new(PackageRegistry::new());

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::rapp::{RappArch, TrustState};
    use crate::package::revocation::RevocationReason;
    use alloc::string::String;
    use alloc::vec::Vec;

    /// Builds the manifest the registry is asked about, without going through
    /// the container parser.
    ///
    /// WHY a hand-built manifest and not a signed container: the invariant under
    /// test is the registry's trust decision, and a signed container would add
    /// the signature check to the failure path without adding anything to the
    /// decision being pinned.
    fn manifest_for(package_id: &str, publisher_key: [u8; 32]) -> crate::package::RappManifest {
        crate::package::RappManifest {
            format_version: crate::package::rapp::RAPP_FORMAT_VERSION,
            package_id: String::from(package_id),
            publisher_key,
            version: (1, 0, 0),
            arch: RappArch::X86_64,
            capabilities: Vec::new(),
            payload_digest: [0u8; 32],
            signature: [0u8; 64],
            payload_offset: 0,
            payload_len: 0,
            policy: PackagePolicy { dependencies: Vec::new(), permissions: Vec::new() },
            dependencies: Vec::new(),
            intents: Vec::new(),
            trust_state: TrustState::Trusted,
            protection: interos_pqc::ProtectionLevel::ClassicalOnly,
        }
    }

    /// A package whose publisher key is on the CRL must not be staged.
    ///
    /// WHY the staging path is a trust decision and not a bookkeeping step: the
    /// container parser checks the CRL at parse time, and the key that signed
    /// the container can be revoked between that check and the staging. A
    /// staged record is a record a later activation will promote.
    ///
    /// Pinning assertion: the refusal names the publisher, and no record for
    /// the package is left behind.
    #[test]
    fn a_revoked_publisher_key_cannot_be_staged() {
        let key = [0x71u8; 32];
        let package_id = "org.interos.registry_revoked_stage_test";
        crate::package::REVOCATION_REGISTRY
            .lock()
            .place_key_on_crl(&key, RevocationReason::KeyCompromised, 1, "registry-test")
            .expect("the CRL has room");

        let mut registry = PackageRegistry::new();
        let refusal = registry
            .stage_verified(&manifest_for(package_id, key))
            .expect_err("a package signed by a revoked publisher must not be staged");
        assert_eq!(refusal, RegistryRefusal::RevokedPublisher);
        assert!(
            registry.entries().iter().all(|e| e.package_id != package_id),
            "a refused staging must leave no record behind"
        );

        crate::package::REVOCATION_REGISTRY.lock().revoked_keys.remove(&key);
    }

    /// A record staged while its publisher was still trusted must not become
    /// Active after that publisher's key is revoked.
    ///
    /// WHY this is the transition that matters: activation is the step that
    /// makes a package launchable, and it can happen long after the container
    /// was verified -- after a reboot that restored the staged record from the
    /// registry journal, and after the publisher's key was revoked. The
    /// registry's answer about the package has to agree with the launch path's
    /// answer, and the launch path re-reads the CRL.
    ///
    /// Pinning assertions: the refusal names the publisher, the record stays
    /// staged, and the package stays unlaunchable.
    #[test]
    fn a_staged_package_whose_publisher_was_revoked_cannot_be_activated() {
        let key = [0x72u8; 32];
        let package_id = "org.interos.registry_revoked_activate_test";
        let mut registry = PackageRegistry::new();
        registry.insert_staged_for_test(package_id, (1, 0, 0), key);
        assert!(
            !registry.launch_allowed(package_id, (1, 0, 0)),
            "a staged record must not be launchable"
        );

        crate::package::REVOCATION_REGISTRY
            .lock()
            .place_key_on_crl(&key, RevocationReason::KeyCompromised, 2, "registry-test")
            .expect("the CRL has room");

        let refusal = registry
            .activate_version(package_id, (1, 0, 0))
            .expect_err("a revoked publisher must not be promoted to Active");
        assert_eq!(refusal, RegistryRefusal::RevokedPublisher);
        let entry = registry
            .entries()
            .iter()
            .find(|e| e.package_id == package_id)
            .expect("the staged record survives a refused activation");
        assert_eq!(
            entry.state,
            PackageState::Staged,
            "a refused activation must leave the record staged"
        );
        assert!(
            !registry.launch_allowed(package_id, (1, 0, 0)),
            "a refused activation must not make the package launchable"
        );

        crate::package::REVOCATION_REGISTRY.lock().revoked_keys.remove(&key);
    }

    /// The revocation gate must not refuse a publisher that is still trusted.
    ///
    /// WHY this control exists: a gate that refuses everything is not a gate,
    /// it is an outage. On a host with no journal bound the durable commit is
    /// what fails, and the refusal has to name that fault instead of the
    /// publisher.
    #[test]
    fn an_unrevoked_publisher_is_not_refused_for_revocation() {
        let key = [0x73u8; 32];
        let package_id = "org.interos.registry_unrevoked_test";
        let mut registry = PackageRegistry::new();
        registry.insert_staged_for_test(package_id, (1, 0, 0), key);

        if let Err(refusal) = registry.activate_version(package_id, (1, 0, 0)) {
            assert_ne!(
                refusal,
                RegistryRefusal::RevokedPublisher,
                "a publisher that is not on the CRL must not be refused as revoked"
            );
        }
    }

    /// A manifest with no publisher key names no publisher at all, and the
    /// registry may not hold a record for it.
    ///
    /// WHY this is refused: "signed by nobody" is not a publisher, and a
    /// record with no signer is a record nobody can be held to.
    #[test]
    fn a_manifest_without_a_publisher_key_is_refused() {
        let mut registry = PackageRegistry::new();
        let refusal = registry
            .stage_verified(&manifest_for("org.interos.registry_no_publisher_test", [0u8; 32]))
            .expect_err("a package signed by nobody must not be staged");
        assert_eq!(refusal, RegistryRefusal::MissingPublisher);
    }

    /// An Android package signed by a publisher the owner of the device never
    /// installed is refused by the registry itself.
    ///
    /// WHY the registry answers this and not only the syscall: the registry is
    /// a public entry point that any holder of the PackageInstall capability
    /// can reach, and a gate that lives only inside one caller is a gate a
    /// second caller walks around.
    ///
    /// Pinning assertion: the refusal names the untrusted publisher, and no
    /// record for the package is left behind.
    #[test]
    fn an_apk_from_an_untrusted_publisher_is_not_registered() {
        let signer = [0x81u8; 32];
        let package_id = "org.interos.registry_untrusted_apk_test";
        let digest = crate::crypto::Sha256::digest(package_id.as_bytes());

        let mut registry = PackageRegistry::new();
        let refusal = registry
            .register_verified_apk(package_id, (1, 0, 0), 1, 21, 34, digest, signer)
            .expect_err("a package signed by an unknown publisher must not be registered");
        assert_eq!(refusal, RegistryRefusal::UntrustedPublisher);
        assert!(
            registry.entries().iter().all(|e| e.package_id != package_id),
            "a refused registration must leave no record behind"
        );
    }

    /// A publisher key on the revocation list is refused even when the owner
    /// of the device had installed it.
    ///
    /// Pinning assertion: the refusal names the revoked publisher rather than
    /// the untrusted one, and no record is left behind.
    #[test]
    fn an_apk_from_a_revoked_publisher_is_not_registered() {
        let signer = [0x82u8; 32];
        let package_id = "org.interos.registry_revoked_apk_test";
        let digest = crate::crypto::Sha256::digest(package_id.as_bytes());

        crate::package::REVOCATION_REGISTRY
            .lock()
            .grant_trust_root(signer, "com.example.registry_test")
            .expect("the trust store has room");
        crate::package::REVOCATION_REGISTRY
            .lock()
            .place_key_on_crl(&signer, RevocationReason::KeyCompromised, 50, "registry-test")
            .expect("the CRL has room");

        let mut registry = PackageRegistry::new();
        let refusal = registry
            .register_verified_apk(package_id, (1, 0, 0), 1, 21, 34, digest, signer)
            .expect_err("a package signed by a revoked publisher must not be registered");
        assert_eq!(refusal, RegistryRefusal::RevokedPublisher);
        assert!(
            registry.entries().iter().all(|e| e.package_id != package_id),
            "a refused registration must leave no record behind"
        );

        crate::package::REVOCATION_REGISTRY.lock().revoked_keys.remove(&signer);
        crate::package::REVOCATION_REGISTRY.lock().trusted_keys.remove(&signer);
    }

    /// A package identifier the owner of this device withdrew stays withdrawn
    /// whatever publisher signs it.
    ///
    /// WHY this matters for the Android path specifically: the native RAPP
    /// path consults the package list at parse, staging and activation, and an
    /// APK that skipped it would be a way to re-install a withdrawn package
    /// under a publisher the device does trust.
    ///
    /// Pinning assertion: the refusal names the revoked package, and no
    /// record is left behind.
    #[test]
    fn a_revoked_package_id_is_not_registered() {
        let signer = [0x83u8; 32];
        let package_id = "org.interos.registry_revoked_package_apk_test";
        let digest = crate::crypto::Sha256::digest(package_id.as_bytes());

        crate::package::REVOCATION_REGISTRY
            .lock()
            .grant_trust_root(signer, "com.example.registry_test")
            .expect("the trust store has room");
        crate::package::REVOCATION_REGISTRY
            .lock()
            .place_package_on_crl(package_id, RevocationReason::MaliciousBehavior, 51, "registry-test")
            .expect("the CRL has room");

        let mut registry = PackageRegistry::new();
        let refusal = registry
            .register_verified_apk(package_id, (1, 0, 0), 1, 21, 34, digest, signer)
            .expect_err("a withdrawn package must not be registered again");
        assert_eq!(refusal, RegistryRefusal::RevokedPackage);
        assert!(
            registry.entries().iter().all(|e| e.package_id != package_id),
            "a refused registration must leave no record behind"
        );

        crate::package::REVOCATION_REGISTRY.lock().revoked_packages.remove(package_id);
        crate::package::REVOCATION_REGISTRY.lock().trusted_keys.remove(&signer);
    }

    /// A publisher the device trusts reaches the registry's own durability
    /// decision rather than a trust refusal.
    ///
    /// WHY this control exists: a gate that refuses everything is not a gate,
    /// it is an outage. On a host with no journal bound the durable commit is
    /// what fails, and the refusal has to name that fault instead of the
    /// publisher.
    #[test]
    fn a_trusted_publisher_reaches_the_persistence_decision() {
        let signer = [0x84u8; 32];
        let package_id = "org.interos.registry_trusted_apk_test";
        let digest = crate::crypto::Sha256::digest(package_id.as_bytes());

        crate::package::REVOCATION_REGISTRY
            .lock()
            .grant_trust_root(signer, "com.example.registry_test")
            .expect("the trust store has room");

        let mut registry = PackageRegistry::new();
        if let Err(refusal) = registry.register_verified_apk(package_id, (1, 0, 0), 1, 21, 34, digest, signer) {
            assert_ne!(refusal, RegistryRefusal::UntrustedPublisher,
                "a trusted publisher must not be refused as untrusted");
            assert_ne!(refusal, RegistryRefusal::RevokedPublisher,
                "a publisher that is not on the CRL must not be refused as revoked");
            assert_ne!(refusal, RegistryRefusal::RevokedPackage,
                "a package that is not on the CRL must not be refused as revoked");
        }

        crate::package::REVOCATION_REGISTRY.lock().trusted_keys.remove(&signer);
    }

    /// A package identifier withdrawn after the installation blocks the next
    /// launch.
    ///
    /// WHY the launch gate has to consult the package list and not only the
    /// publisher: the record outlives the moment it was written, and the
    /// withdrawal can arrive long after the registration.
    ///
    /// Pinning assertions: the package is launchable while it is not
    /// withdrawn, and it stops being launchable the moment it is.
    #[test]
    fn a_revoked_package_id_blocks_the_next_launch() {
        let signer = [0x85u8; 32];
        let package_id = "org.interos.registry_revoked_package_launch_test";

        crate::package::REVOCATION_REGISTRY
            .lock()
            .grant_trust_root(signer, "com.example.registry_test")
            .expect("the trust store has room");

        let mut registry = PackageRegistry::new();
        registry.insert_active_with_signer_for_test(package_id, (1, 0, 0), signer);
        assert!(
            registry.launch_allowed(package_id, (1, 0, 0)),
            "a package that is not withdrawn must be launchable"
        );

        crate::package::REVOCATION_REGISTRY
            .lock()
            .place_package_on_crl(package_id, RevocationReason::MaliciousBehavior, 52, "registry-test")
            .expect("the CRL has room");
        assert!(
            !registry.launch_allowed(package_id, (1, 0, 0)),
            "a withdrawn package must not stay launchable"
        );

        crate::package::REVOCATION_REGISTRY.lock().revoked_packages.remove(package_id);
        crate::package::REVOCATION_REGISTRY.lock().trusted_keys.remove(&signer);
    }

    #[test]
    fn a_trusted_unrevoked_apk_registers_and_launches() {
        let signer = [0x86u8; 32];
        let package_id = "org.interos.registry_trusted_apk_launch_test";
        let digest = crate::crypto::Sha256::digest(package_id.as_bytes());

        crate::package::REVOCATION_REGISTRY
            .lock()
            .trusted_keys
            .insert(signer, "com.example.registry_test".to_string());

        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);
        let uid = registry
            .register_verified_apk(package_id, (1, 0, 0), 1, 21, 34, digest, signer)
            .expect("a trusted, unrevoked APK must register");
        assert!((10000..20000).contains(&uid));
        assert!(
            registry.launch_allowed(package_id, (1, 0, 0)),
            "a trusted, unrevoked APK must be launchable"
        );

        crate::package::REVOCATION_REGISTRY.lock().trusted_keys.remove(&signer);
    }

    #[test]
    fn a_revocation_after_apk_registration_blocks_the_next_launch() {
        let signer = [0x87u8; 32];
        let package_id = "org.interos.registry_late_revoked_apk_launch_test";
        let digest = crate::crypto::Sha256::digest(package_id.as_bytes());

        crate::package::REVOCATION_REGISTRY
            .lock()
            .trusted_keys
            .insert(signer, "com.example.registry_test".to_string());

        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);
        registry
            .register_verified_apk(package_id, (1, 0, 0), 1, 21, 34, digest, signer)
            .expect("a trusted, unrevoked APK must register");
        assert!(
            registry.launch_allowed(package_id, (1, 0, 0)),
            "an APK must be launchable before its publisher is revoked"
        );

        crate::package::REVOCATION_REGISTRY
            .lock()
            .place_key_on_crl(&signer, RevocationReason::MaliciousBehavior, 53, "registry-test")
            .expect("the CRL has room");
        assert!(
            !registry.launch_allowed(package_id, (1, 0, 0)),
            "a publisher revoked after registration must block the next launch"
        );

        crate::package::REVOCATION_REGISTRY.lock().revoked_keys.remove(&signer);
        crate::package::REVOCATION_REGISTRY.lock().trusted_keys.remove(&signer);
    }

    #[test]
    fn an_apk_without_a_publisher_identity_is_refused() {
        let package_id = "org.interos.registry_missing_publisher_apk_test";
        let digest = crate::crypto::Sha256::digest(package_id.as_bytes());
        let mut registry = PackageRegistry::new();

        let refusal = registry
            .register_verified_apk(package_id, (1, 0, 0), 1, 21, 34, digest, [0u8; 32])
            .expect_err("an APK with no publisher identity must not register");
        assert_eq!(refusal, RegistryRefusal::MissingPublisher);
        assert!(
            registry.entries().iter().all(|e| e.package_id != package_id),
            "a refused registration must leave no record behind"
        );

        registry.insert_active_with_signer_for_test(package_id, (1, 0, 0), [0u8; 32]);
        assert!(
            !registry.launch_allowed(package_id, (1, 0, 0)),
            "an APK with no publisher identity must never be launchable"
        );
    }

    #[test]
    fn native_rapp_launch_policy_is_unchanged() {
        let signer = [0x88u8; 32];
        let package_id = "com.example.registry_native_launch_test";

        crate::package::REVOCATION_REGISTRY
            .lock()
            .trusted_keys
            .insert(signer, "com.example.registry_test".to_string());

        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);
        registry
            .stage_verified(&manifest_for(package_id, signer))
            .expect("a trusted native RAPP must stage");
        registry
            .activate_version(package_id, (1, 0, 0))
            .expect("a trusted native RAPP must activate");
        assert!(
            registry.launch_allowed(package_id, (1, 0, 0)),
            "a trusted native RAPP must remain launchable"
        );

        registry.insert_active_for_test("org.interos.settings", (1, 0, 0));
        assert!(
            registry.launch_allowed("org.interos.settings", (1, 0, 0)),
            "the seeded first-party native RAPP policy must remain unchanged"
        );

        crate::package::REVOCATION_REGISTRY.lock().trusted_keys.remove(&signer);
    }

    #[test]
    fn stage_verified_refuses_another_arch_but_accepts_wasm() {
        let signer = [0x94u8; 32];
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);

        // WHY the host arch is read at runtime: the registry is a kernel
        // concept, and this test must not assume the host it is built and
        // run on. The "good" package uses the actual target; the "wrong"
        // package uses a different native arch.
        let host_arch = if cfg!(target_arch = "x86_64") {
            crate::package::RappArch::X86_64
        } else if cfg!(target_arch = "aarch64") {
            crate::package::RappArch::Aarch64
        } else {
            crate::package::RappArch::Riscv64
        };
        let other_arch = match host_arch {
            crate::package::RappArch::X86_64 => crate::package::RappArch::Aarch64,
            crate::package::RappArch::Aarch64 => crate::package::RappArch::Riscv64,
            crate::package::RappArch::Riscv64 => crate::package::RappArch::X86_64,
            crate::package::RappArch::Wasm => crate::package::RappArch::X86_64,
        };

        let mut good = manifest_for("com.example.goodarch", signer);
        good.arch = host_arch;
        assert!(
            registry.stage_verified(&good).is_ok(),
            "the kernel's own architecture must remain installable"
        );

        let mut wrong_arch = manifest_for("com.example.wrongarch", signer);
        wrong_arch.arch = other_arch;
        assert_eq!(
            registry.stage_verified(&wrong_arch).unwrap_err(),
            RegistryRefusal::UnsupportedArch
        );
        assert!(
            registry.entries().iter().all(|e| e.package_id != "com.example.wrongarch"),
            "a wrong-architecture package must not enter the durable registry"
        );

        let mut wasm = manifest_for("com.example.wasm", signer);
        wasm.arch = crate::package::RappArch::Wasm;
        assert!(
            registry.stage_verified(&wasm).is_ok(),
            "Wasm is architecture-independent and must remain installable"
        );
    }

    #[test]
    fn stage_verified_enforces_first_party_kind_signer_and_digest_continuity() {
        let signer_a = [0x91u8; 32];
        let signer_b = [0x92u8; 32];
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);

        // 1. First-party package cannot be overwritten by a third-party RAPP install.
        let mut fp = manifest_for("org.interos.settings", signer_a);
        fp.version = (2, 0, 0);
        assert_eq!(registry.stage_verified(&fp).unwrap_err(), RegistryRefusal::FirstPartyConflict);

        // 2. AndroidApk entry cannot be overwritten by a RAPP.
        registry.insert_active_with_signer_for_test("com.example.apk", (1, 0, 0), signer_a);
        let mut apk_overwrite = manifest_for("com.example.apk", signer_a);
        apk_overwrite.version = (2, 0, 0);
        assert_eq!(registry.stage_verified(&apk_overwrite).unwrap_err(), RegistryRefusal::KindMismatch);

        // 3. Install a RAPP, then verify signer continuity and same-version digest continuity.
        let mut rapp_v1 = manifest_for("com.example.rapp", signer_a);
        rapp_v1.payload_digest = [0x11u8; 32];
        assert!(registry.stage_verified(&rapp_v1).is_ok());

        // Same version + same digest is idempotent Ok(())
        assert!(registry.stage_verified(&rapp_v1).is_ok());

        // Same version + different digest -> DigestMismatch
        let mut rapp_v1_tamper = rapp_v1.clone();
        rapp_v1_tamper.payload_digest = [0x22u8; 32];
        assert_eq!(registry.stage_verified(&rapp_v1_tamper).unwrap_err(), RegistryRefusal::DigestMismatch);

        // Higher version + different signer -> SignerMismatch
        let mut rapp_v2_other_signer = manifest_for("com.example.rapp", signer_b);
        rapp_v2_other_signer.version = (2, 0, 0);
        rapp_v2_other_signer.payload_digest = [0x33u8; 32];
        assert_eq!(registry.stage_verified(&rapp_v2_other_signer).unwrap_err(), RegistryRefusal::SignerMismatch);
    }

    #[test]
    fn stage_verified_allocates_non_colliding_uid_after_uninstall() {
        let signer = [0x93u8; 32];
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);

        registry.stage_verified(&manifest_for("com.example.one", signer)).unwrap();
        registry.stage_verified(&manifest_for("com.example.two", signer)).unwrap();
        let uid_two = registry.entries().iter().find(|e| e.package_id == "com.example.two").unwrap().app_uid;

        assert!(registry.uninstall("com.example.one").is_ok());
        registry.stage_verified(&manifest_for("com.example.three", signer)).unwrap();
        let uid_three = registry.entries().iter().find(|e| e.package_id == "com.example.three").unwrap().app_uid;

        assert_ne!(uid_three, uid_two, "uninstalling an earlier package must not cause UID collision");
        assert!((2001..10000).contains(&uid_three));
    }

    #[test]
    fn restore_entry_rolls_back_entries_and_generation_on_persist_failure() {
        let mut registry = PackageRegistry::new();
        registry.insert_active_for_test("com.example.keep", (1, 0, 0));
        registry.generation = 7;
        registry.persist_mode.set(2);

        let replacement = PackageEntry {
            package_id: String::from("com.example.keep"),
            generation: 99,
            state: PackageState::Staged,
            version: (9, 0, 0),
            kind: PackageKind::NativeRapp,
            app_uid: 2050,
            code_digest: [0x44u8; 32],
            version_code: 9,
            min_sdk: 0,
            target_sdk: 0,
            signer_identity: [0x55u8; 32],
            principal_id: 2050,
            protection: interos_pqc::ProtectionLevel::ClassicalOnly,
        };
        assert!(registry.restore_entry(replacement).is_err());
        assert_eq!(registry.generation, 7);
        assert_eq!(registry.entries()[0].version, (1, 0, 0));

        let new_entry = PackageEntry {
            package_id: String::from("com.example.added"),
            generation: 100,
            state: PackageState::Active,
            version: (1, 0, 0),
            kind: PackageKind::NativeRapp,
            app_uid: 2051,
            code_digest: [0x66u8; 32],
            version_code: 1,
            min_sdk: 0,
            target_sdk: 0,
            signer_identity: [0x55u8; 32],
            principal_id: 2051,
            protection: interos_pqc::ProtectionLevel::ClassicalOnly,
        };
        assert!(registry.restore_entry(new_entry).is_err());
        assert!(registry.entries().iter().all(|e| e.package_id != "com.example.added"));
    }

    #[test]
    fn allocate_principal_id_and_restore_handle_u64_max_without_panic_or_hang() {
        let mut registry = PackageRegistry::new();
        registry.entries.push(PackageEntry {
            package_id: String::from("com.example.maxpid"),
            generation: 1,
            state: PackageState::Active,
            version: (1, 0, 0),
            kind: PackageKind::NativeRapp,
            app_uid: 2001,
            code_digest: [0x77u8; 32],
            version_code: 1,
            min_sdk: 0,
            target_sdk: 0,
            signer_identity: [0x77u8; 32],
            principal_id: u64::MAX,
            protection: interos_pqc::ProtectionLevel::Hybrid,
        });
        registry.next_principal_id = u64::MAX;

        // Encode to PRG4 and restore: must not panic on u64::MAX + 1.
        let mut buf = [0u8; 8192];
        let len = registry.encode(&mut buf);
        let mut restored = PackageRegistry::new();
        assert!(restored.restore_from_image(&buf[..len]));
        assert_eq!(restored.entries()[0].principal_id, u64::MAX);
        assert_eq!(restored.entries()[0].protection, interos_pqc::ProtectionLevel::Hybrid);

        // Allocation must not hang or collide when u64::MAX is already present.
        let pid = restored.allocate_principal_id();
        assert_ne!(pid, u64::MAX);
        assert!(pid >= 10000);
    }

    #[test]
    fn seed_respects_max_entries_bound() {
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);
        for i in 0..MAX_ENTRIES {
            registry.insert_active_for_test(&alloc::format!("com.example.full{i}"), (1, 0, 0));
        }
        assert_eq!(registry.entries().len(), MAX_ENTRIES);

        // Simulate restored=false with full entries; backfill must not exceed MAX_ENTRIES.
        registry.restored = false;
        let mut buf = [0u8; 8192];
        let len = registry.encode(&mut buf);
        let mut target = PackageRegistry::new();
        assert!(target.restore_from_image(&buf[..len]));
        assert_eq!(target.entries().len(), MAX_ENTRIES);
        assert!(!target.backfill_first_party_entries());
        assert_eq!(target.entries().len(), MAX_ENTRIES);
    }

    #[test]
    fn stage_verified_rejects_classical_downgrade_of_hybrid_package() {
        let signer = [0xA4u8; 32];
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);

        let mut hybrid = manifest_for("com.example.pqcapp", signer);
        hybrid.protection = interos_pqc::ProtectionLevel::Hybrid;
        registry.stage_verified(&hybrid).expect("hybrid v1 must stage");

        // Attempting to update the hybrid-protected package with a higher-version
        // classical-only manifest must be refused as a protection downgrade.
        let mut classical_update = manifest_for("com.example.pqcapp", signer);
        classical_update.version = (2, 0, 0);
        classical_update.protection = interos_pqc::ProtectionLevel::ClassicalOnly;
        assert_eq!(
            registry.stage_verified(&classical_update).unwrap_err(),
            RegistryRefusal::ProtectionDowngrade
        );
        assert_eq!(registry.entries()[0].version, (1, 0, 0));
        assert_eq!(registry.entries()[0].protection, interos_pqc::ProtectionLevel::Hybrid);
    }

    #[test]
    fn stage_verified_enforces_device_minimum_protection_policy() {
        let signer = [0xA5u8; 32];
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);
        registry.set_minimum_protection(interos_pqc::ProtectionLevel::Hybrid);

        let classical = manifest_for("com.example.legacy", signer);
        assert_eq!(
            registry.stage_verified(&classical).unwrap_err(),
            RegistryRefusal::ProtectionDowngrade
        );

        let mut hybrid = manifest_for("com.example.modern", signer);
        hybrid.protection = interos_pqc::ProtectionLevel::Hybrid;
        registry.stage_verified(&hybrid).expect("hybrid package must satisfy hybrid policy");
    }

    #[test]
    fn minimum_protection_policy_persists_across_reboot_and_resists_downgrade() {
        let signer = [0xA6u8; 32];
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);

        // Stage a classical-only package before minimum_protection is raised.
        let classical = manifest_for("com.example.staged_classical", signer);
        registry.stage_verified(&classical).expect("classical stages under ClassicalOnly");

        // Raise minimum_protection to Hybrid and attempt to downgrade it back.
        registry.set_minimum_protection(interos_pqc::ProtectionLevel::Hybrid);
        assert_eq!(registry.minimum_protection(), interos_pqc::ProtectionLevel::Hybrid);
        registry.set_minimum_protection(interos_pqc::ProtectionLevel::ClassicalOnly);
        assert_eq!(
            registry.minimum_protection(),
            interos_pqc::ProtectionLevel::Hybrid,
            "minimum_protection must not downgrade once raised"
        );

        // Previously staged classical-only package must be refused at activation.
        assert_eq!(
            registry.activate("com.example.staged_classical").unwrap_err(),
            RegistryRefusal::ProtectionDowngrade
        );

        // Classical-only APK registration must also be refused under Hybrid policy.
        assert_eq!(
            registry
                .register_verified_apk(
                    "com.example.apk_classical",
                    (1, 0, 0),
                    1,
                    21,
                    34,
                    [0x11u8; 32],
                    signer,
                )
                .unwrap_err(),
            RegistryRefusal::ProtectionDowngrade
        );

        // Persist (PRG5) and restore into a fresh registry: Hybrid policy must survive.
        let mut buf = [0u8; 8192];
        let len = registry.encode(&mut buf);
        assert_eq!(&buf[..4], b"PRG5");

        let mut restored = PackageRegistry::new();
        restored.persist_mode.set(1);
        assert!(restored.restore_from_image(&buf[..len]));
        assert_eq!(restored.minimum_protection(), interos_pqc::ProtectionLevel::Hybrid);
        assert_eq!(
            restored.stage_verified(&manifest_for("com.example.after_reboot", signer)).unwrap_err(),
            RegistryRefusal::ProtectionDowngrade
        );

        // Even if a classical-only entry was marked Active in-memory or in legacy PRG4,
        // launch_allowed refuses it once minimum_protection is Hybrid.
        restored.insert_active_for_test("com.example.legacy_active", (1, 0, 0));
        assert!(!restored.launch_allowed("com.example.legacy_active", (1, 0, 0)));

        // Corrupted/unknown protection byte in PRG5 header or entry record must fail closed,
        // never silently weakening the policy to ClassicalOnly.
        let mut bad_hdr = buf[..len].to_vec();
        bad_hdr[17] = 99;
        let mut bad_reg = PackageRegistry::new();
        bad_reg.set_minimum_protection(interos_pqc::ProtectionLevel::Hybrid);
        assert!(!bad_reg.restore_from_image(&bad_hdr));
        assert_eq!(bad_reg.minimum_protection(), interos_pqc::ProtectionLevel::Hybrid);

        let mut bad_entry = buf[..len].to_vec();
        // First record starts at offset 18; protection byte is the last byte of RECORD_SIZE_V4.
        bad_entry[18 + RECORD_SIZE_V4 - 1] = 0xFF;
        let mut bad_reg2 = PackageRegistry::new();
        assert!(!bad_reg2.restore_from_image(&bad_entry));
        assert_eq!(bad_reg2.entries.len(), 0);
    }

    #[test]
    fn seed_with_status_refuses_to_overwrite_corrupt_registry_or_weaken_policy() {
        for status in [RegistryRestoreStatus::CorruptRecord, RegistryRestoreStatus::StorageError] {
            let mut reg = PackageRegistry::new();
            reg.seed_with_status(status);
            assert_eq!(
                reg.minimum_protection(),
                interos_pqc::ProtectionLevel::Hybrid,
                "corrupt/unavailable restore ({:?}) must fail closed to Hybrid, never ClassicalOnly",
                status
            );
            assert!(
                reg.entries.is_empty(),
                "corrupt/unavailable restore ({:?}) must not silently backfill a fresh registry",
                status
            );
            assert_eq!(
                reg.stage_verified(&manifest_for("com.example.classical", [0x55u8; 32])).unwrap_err(),
                RegistryRefusal::ProtectionDowngrade
            );
        }

        // Genuine first boot (Absent) still initializes first-party entries.
        let mut first_boot = PackageRegistry::new();
        first_boot.seed_with_status(RegistryRestoreStatus::Absent);
        assert!(!first_boot.entries.is_empty());
    }

    /// Dual-slot authenticated journal test double matching `storage::persistent`'s
    /// two-phase payload-then-header commit and HMAC-SHA256 authentication rules.
    #[derive(Clone)]
    pub(super) struct TestRegistrySlot {
        magic: [u8; 4],
        version: u32,
        generation: u64,
        len: u32,
        kind: u8,
        tag: [u8; 32],
        payload: Vec<u8>,
    }

    impl TestRegistrySlot {
        const fn empty() -> Self {
            Self {
                magic: [0u8; 4],
                version: 0,
                generation: 0,
                len: 0,
                kind: 0,
                tag: [0u8; 32],
                payload: Vec::new(),
            }
        }
    }

    pub(super) struct TestRegistryJournal {
        auth_key: [u8; 32],
        slots: [TestRegistrySlot; 2],
        fail_next_commit: bool,
        interrupt_next_write_after_payload: bool,
        unavailable: bool,
        commit_count: usize,
    }

    impl TestRegistryJournal {
        fn new(seed: [u8; 32]) -> Self {
            let auth_key = crate::crypto::hmac::HmacSha256::compute(&seed, b"interos.journal.v1");
            Self {
                auth_key,
                slots: [TestRegistrySlot::empty(), TestRegistrySlot::empty()],
                fail_next_commit: false,
                interrupt_next_write_after_payload: false,
                unavailable: false,
                commit_count: 0,
            }
        }

        fn compute_tag(&self, kind: u8, generation: u64, payload: &[u8]) -> [u8; 32] {
            let mut header = [0u8; 21];
            header[0] = 1;
            header[1] = kind;
            header[2..10].copy_from_slice(&generation.to_le_bytes());
            header[10..14].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            header[14..18].copy_from_slice(b"IOSJ");

            let mut msg = Vec::with_capacity(header.len() + payload.len());
            msg.extend_from_slice(&header);
            msg.extend_from_slice(payload);
            crate::crypto::hmac::HmacSha256::compute(&self.auth_key, &msg)
        }

        fn read_slot(&self, idx: usize) -> Result<Option<(u64, &[u8])>, ()> {
            let slot = &self.slots[idx];
            if slot.magic != *b"IOSJ" || slot.version != 1 || slot.kind != 1 {
                return Ok(None);
            }
            let len = slot.len as usize;
            if len == 0 || len > 8192 {
                return Err(());
            }
            if slot.payload.len() < len {
                return Ok(None);
            }
            let expected = self.compute_tag(slot.kind, slot.generation, &slot.payload[..len]);
            if expected != slot.tag {
                return Ok(None);
            }
            Ok(Some((slot.generation, &slot.payload[..len])))
        }

        pub(super) fn load_latest(&self, out: &mut [u8]) -> Result<Option<(u64, usize)>, ()> {
            if self.unavailable {
                return Err(());
            }
            let mut best: Option<(u64, &[u8])> = None;
            for idx in 0..2 {
                if let Some((gen, bytes)) = self.read_slot(idx)? {
                    if best.map(|(g, _)| gen > g).unwrap_or(true) {
                        best = Some((gen, bytes));
                    }
                }
            }
            match best {
                Some((gen, bytes)) => {
                    if bytes.len() > out.len() {
                        return Err(());
                    }
                    out[..bytes.len()].copy_from_slice(bytes);
                    Ok(Some((gen, bytes.len())))
                }
                None => Ok(None),
            }
        }

        pub(super) fn commit(&mut self, payload: &[u8]) -> Result<(), ()> {
            if payload.is_empty() || payload.len() > 8192 || self.unavailable {
                return Err(());
            }
            if self.fail_next_commit {
                self.fail_next_commit = false;
                return Err(());
            }
            let gen_a = match self.read_slot(0) {
                Ok(Some((g, _))) => g,
                Ok(None) | Err(()) => 0,
            };
            let gen_b = match self.read_slot(1) {
                Ok(Some((g, _))) => g,
                Ok(None) | Err(()) => 0,
            };
            let target = if gen_a <= gen_b { 0 } else { 1 };
            let next_gen = gen_a.max(gen_b).saturating_add(1);

            // Phase 1: write payload before header/tag.
            self.slots[target].payload = payload.to_vec();
            if self.interrupt_next_write_after_payload {
                self.interrupt_next_write_after_payload = false;
                return Err(());
            }

            // Phase 2: publish header and HMAC tag.
            self.slots[target].magic = *b"IOSJ";
            self.slots[target].version = 1;
            self.slots[target].kind = 1;
            self.slots[target].generation = next_gen;
            self.slots[target].len = payload.len() as u32;
            self.slots[target].tag = self.compute_tag(1, next_gen, payload);
            self.commit_count += 1;
            Ok(())
        }

        fn latest_slot_idx(&self) -> usize {
            let gen_a = self.read_slot(0).ok().flatten().map(|(g, _)| g).unwrap_or(0);
            let gen_b = self.read_slot(1).ok().flatten().map(|(g, _)| g).unwrap_or(0);
            if gen_b > gen_a { 1 } else { 0 }
        }

        fn tamper_latest_payload(&mut self, offset: usize, xor: u8) {
            let idx = self.latest_slot_idx();
            self.slots[idx].payload[offset] ^= xor;
        }

        fn corrupt_latest_header_len(&mut self, bad_len: u32) {
            let idx = self.latest_slot_idx();
            self.slots[idx].len = bad_len;
        }
    }

    struct TrustedKeyGuard {
        key: [u8; 32],
    }

    impl TrustedKeyGuard {
        fn new(key: [u8; 32], name: &str) -> Self {
            crate::package::REVOCATION_REGISTRY
                .lock()
                .trusted_keys
                .insert(key, name.to_string());
            Self { key }
        }
    }

    impl Drop for TrustedKeyGuard {
        fn drop(&mut self) {
            let mut reg = crate::package::REVOCATION_REGISTRY.lock();
            reg.trusted_keys.remove(&self.key);
            reg.revoked_keys.remove(&self.key);
        }
    }

    fn registry_with_journal(
        journal: &alloc::sync::Arc<Mutex<TestRegistryJournal>>,
    ) -> PackageRegistry {
        let mut reg = PackageRegistry::new();
        reg.test_journal = Some(journal.clone());
        reg
    }

    #[test]
    fn prg5_end_to_end_persistence_and_simulated_reboots_preserve_hybrid_policy() {
        let signer = [0xB1u8; 32];
        let _trust = TrustedKeyGuard::new(signer, "com.example.reboot_hybrid");
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x31u8; 32])));

        // Boot 1: fresh media (Absent) initializes first-party packages and persists PRG5.
        let (hybrid_uid, hybrid_pid) = {
            let mut boot1 = registry_with_journal(&journal);
            boot1.seed();
            assert!(!boot1.entries().is_empty());
            assert_eq!(boot1.minimum_protection(), interos_pqc::ProtectionLevel::ClassicalOnly);

            // Stage a classical package before Hybrid policy is enabled.
            let classical_staged = manifest_for("com.example.reboot_classic", signer);
            boot1.stage_verified(&classical_staged).expect("classical stages before Hybrid");

            // Raise policy to Hybrid, attempt downgrade (must be ignored), and install Hybrid app.
            boot1.set_minimum_protection(interos_pqc::ProtectionLevel::Hybrid);
            boot1.set_minimum_protection(interos_pqc::ProtectionLevel::ClassicalOnly);
            assert_eq!(boot1.minimum_protection(), interos_pqc::ProtectionLevel::Hybrid);

            let mut hybrid_v1 = manifest_for("com.example.reboot_hybrid", signer);
            hybrid_v1.protection = interos_pqc::ProtectionLevel::Hybrid;
            hybrid_v1.payload_digest = [0x41u8; 32];
            boot1.stage_verified(&hybrid_v1).expect("hybrid v1 stages");
            boot1.activate("com.example.reboot_hybrid").expect("hybrid v1 activates");
            assert!(boot1.launch_allowed("com.example.reboot_hybrid", (1, 0, 0)));

            let entry = boot1
                .entries()
                .iter()
                .find(|e| e.package_id == "com.example.reboot_hybrid")
                .unwrap();
            (entry.app_uid, entry.principal_id)
        };

        // Simulated Reboot 1: brand-new PackageRegistry instance reading only the persistent journal.
        {
            let mut boot2 = registry_with_journal(&journal);
            boot2.seed();
            assert_eq!(
                boot2.minimum_protection(),
                interos_pqc::ProtectionLevel::Hybrid,
                "Hybrid minimum_protection must survive simulated reboot"
            );
            // Monotonicity survives reboot too.
            boot2.set_minimum_protection(interos_pqc::ProtectionLevel::ClassicalOnly);
            assert_eq!(boot2.minimum_protection(), interos_pqc::ProtectionLevel::Hybrid);

            // Previously staged ClassicalOnly package is refused at activation under Hybrid policy.
            assert_eq!(
                boot2.activate("com.example.reboot_classic").unwrap_err(),
                RegistryRefusal::ProtectionDowngrade
            );
            // New ClassicalOnly RAPP and APK registrations are refused.
            assert_eq!(
                boot2.stage_verified(&manifest_for("com.example.new_classical_rapp", signer)).unwrap_err(),
                RegistryRefusal::ProtectionDowngrade
            );
            assert_eq!(
                boot2
                    .register_verified_apk(
                        "com.example.new_classical_apk",
                        (1, 0, 0),
                        1,
                        21,
                        34,
                        [0x51u8; 32],
                        signer,
                    )
                    .unwrap_err(),
                RegistryRefusal::ProtectionDowngrade
            );

            // Active Hybrid app survived reboot with identical UID, principal ID, and launchability.
            let entry = boot2
                .entries()
                .iter()
                .find(|e| e.package_id == "com.example.reboot_hybrid")
                .expect("hybrid app must survive reboot");
            assert_eq!(entry.app_uid, hybrid_uid);
            assert_eq!(entry.principal_id, hybrid_pid);
            assert_eq!(entry.state, PackageState::Active);
            assert_eq!(entry.protection, interos_pqc::ProtectionLevel::Hybrid);
            assert!(boot2.launch_allowed("com.example.reboot_hybrid", (1, 0, 0)));

            // Upgrade to v2.0.0 Hybrid and verify UID/principal continuity across a second reboot.
            let mut hybrid_v2 = manifest_for("com.example.reboot_hybrid", signer);
            hybrid_v2.version = (2, 0, 0);
            hybrid_v2.protection = interos_pqc::ProtectionLevel::Hybrid;
            hybrid_v2.payload_digest = [0x42u8; 32];
            boot2.stage_verified(&hybrid_v2).expect("hybrid v2 stages");
            boot2.activate("com.example.reboot_hybrid").expect("hybrid v2 activates");
        }

        // Simulated Reboot 2: upgraded version and anti-rollback state persist.
        {
            let mut boot3 = registry_with_journal(&journal);
            boot3.seed();
            assert_eq!(boot3.minimum_protection(), interos_pqc::ProtectionLevel::Hybrid);
            let entry = boot3
                .entries()
                .iter()
                .find(|e| e.package_id == "com.example.reboot_hybrid")
                .unwrap();
            assert_eq!(entry.version, (2, 0, 0));
            assert_eq!(entry.app_uid, hybrid_uid);
            assert_eq!(entry.principal_id, hybrid_pid);
            assert!(boot3.launch_allowed("com.example.reboot_hybrid", (2, 0, 0)));

            let mut downgrade = manifest_for("com.example.reboot_hybrid", signer);
            downgrade.version = (1, 5, 0);
            downgrade.protection = interos_pqc::ProtectionLevel::Hybrid;
            assert_eq!(
                boot3.stage_verified(&downgrade).unwrap_err(),
                RegistryRefusal::VersionRejected
            );
        }
    }

    #[test]
    fn prg5_interrupted_writes_preserve_last_committed_state_and_hybrid_policy_across_reboot() {
        let signer = [0xB2u8; 32];
        let _trust = TrustedKeyGuard::new(signer, "com.example.interrupted_write");
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x32u8; 32])));

        {
            let mut boot1 = registry_with_journal(&journal);
            boot1.seed();
            boot1.set_minimum_protection(interos_pqc::ProtectionLevel::Hybrid);

            let mut v1 = manifest_for("com.example.interrupted_app", signer);
            v1.protection = interos_pqc::ProtectionLevel::Hybrid;
            v1.payload_digest = [0x11u8; 32];
            boot1.stage_verified(&v1).expect("v1 stages");
            boot1.activate("com.example.interrupted_app").expect("v1 activates");

            // 1. Synchronous persist failure rolls back in-memory state cleanly.
            journal.lock().fail_next_commit = true;
            let mut v2 = manifest_for("com.example.interrupted_app", signer);
            v2.version = (2, 0, 0);
            v2.protection = interos_pqc::ProtectionLevel::Hybrid;
            v2.payload_digest = [0x22u8; 32];
            assert_eq!(boot1.stage_verified(&v2).unwrap_err(), RegistryRefusal::PersistenceFailed);
            let current = boot1
                .entries()
                .iter()
                .find(|e| e.package_id == "com.example.interrupted_app")
                .unwrap();
            assert_eq!(current.version, (1, 0, 0));
            assert_eq!(current.state, PackageState::Active);

            // 2. Power cut mid-commit: payload reaches alternating slot, header/MAC never lands.
            journal.lock().interrupt_next_write_after_payload = true;
            assert_eq!(boot1.stage_verified(&v2).unwrap_err(), RegistryRefusal::PersistenceFailed);
        }

        // Simulated reboot recovers the intact sibling generation (v1 Active + Hybrid policy).
        let mut rebooted = registry_with_journal(&journal);
        rebooted.seed();
        assert_eq!(rebooted.minimum_protection(), interos_pqc::ProtectionLevel::Hybrid);
        let recovered = rebooted
            .entries()
            .iter()
            .find(|e| e.package_id == "com.example.interrupted_app")
            .expect("v1 must survive mid-write power cut");
        assert_eq!(recovered.version, (1, 0, 0));
        assert_eq!(recovered.state, PackageState::Active);
        assert!(rebooted.launch_allowed("com.example.interrupted_app", (1, 0, 0)));
    }

    #[test]
    fn prg5_authenticated_and_unauthenticated_corruption_fail_closed_across_reboot() {
        let signer = [0xB3u8; 32];
        let _trust = TrustedKeyGuard::new(signer, "com.example.corruption");
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x33u8; 32])));

        let valid_prg5_bytes = {
            let mut boot1 = registry_with_journal(&journal);
            boot1.seed();
            boot1.set_minimum_protection(interos_pqc::ProtectionLevel::Hybrid);
            let mut v1 = manifest_for("com.example.corrupt_guard", signer);
            v1.protection = interos_pqc::ProtectionLevel::Hybrid;
            boot1.stage_verified(&v1).expect("v1 stages");
            boot1.activate("com.example.corrupt_guard").expect("v1 activates");

            let mut v2 = manifest_for("com.example.corrupt_guard", signer);
            v2.version = (2, 0, 0);
            v2.protection = interos_pqc::ProtectionLevel::Hybrid;
            boot1.stage_verified(&v2).expect("v2 stages");

            let mut buf = [0u8; 8192];
            let len = boot1.encode(&mut buf);
            buf[..len].to_vec()
        };

        // 1. Unauthenticated media corruption in the newest slot: HMAC fails on newest slot,
        //    recovery falls back to the older intact generation (v1 Active, Hybrid).
        {
            let mut j = journal.clone();
            let mut clone_journal = TestRegistryJournal::new([0x33u8; 32]);
            clone_journal.slots = j.lock().slots.clone();
            clone_journal.commit_count = j.lock().commit_count;
            clone_journal.tamper_latest_payload(18, 0xFF);
            let clone_arc = alloc::sync::Arc::new(Mutex::new(clone_journal));

            let mut rebooted = registry_with_journal(&clone_arc);
            rebooted.seed();
            assert_eq!(rebooted.minimum_protection(), interos_pqc::ProtectionLevel::Hybrid);
            let recovered = rebooted
                .entries()
                .iter()
                .find(|e| e.package_id == "com.example.corrupt_guard")
                .expect("older slot must survive tampered newer slot");
            assert_eq!(recovered.version, (1, 0, 0));
            assert_eq!(recovered.state, PackageState::Active);
            let _ = &mut j;
        }

        // 2. Authenticated corruption: journal HMAC verifies, but PRG5 payload itself is malformed.
        //    Every variant must fail closed to Hybrid, leave entries empty, and never overwrite disk.
        let mut corrupt_variants: Vec<Vec<u8>> = Vec::new();
        // (a) Invalid header minimum_protection byte
        let mut bad_header_prot = valid_prg5_bytes.clone();
        bad_header_prot[17] = 99;
        corrupt_variants.push(bad_header_prot);
        // (b) Invalid entry protection byte
        let mut bad_entry_prot = valid_prg5_bytes.clone();
        bad_entry_prot[18 + RECORD_SIZE_V4 - 1] = 0xFE;
        corrupt_variants.push(bad_entry_prot);
        // (c) Truncated entry
        let mut truncated = valid_prg5_bytes.clone();
        truncated.pop();
        corrupt_variants.push(truncated);
        // (d) Trailing unparsed byte
        let mut trailing = valid_prg5_bytes.clone();
        trailing.push(0xAA);
        corrupt_variants.push(trailing);
        // (e) Zero entry count in PRG5 header
        let mut zero_count = valid_prg5_bytes[..18].to_vec();
        zero_count[4] = 0;
        corrupt_variants.push(zero_count);
        // (f) Invalid PackageState byte
        let mut bad_state = valid_prg5_bytes.clone();
        bad_state[18 + 32 + 8] = 9;
        corrupt_variants.push(bad_state);

        for bad_prg5 in corrupt_variants {
            let mut j = TestRegistryJournal::new([0x34u8; 32]);
            j.commit(&bad_prg5).expect("authenticated commit of corrupt image");
            let commits_before = j.commit_count;
            let j_arc = alloc::sync::Arc::new(Mutex::new(j));

            let mut rebooted = registry_with_journal(&j_arc);
            rebooted.seed();
            assert_eq!(
                rebooted.minimum_protection(),
                interos_pqc::ProtectionLevel::Hybrid,
                "authenticated PRG5 corruption must fail closed to Hybrid"
            );
            assert!(rebooted.entries().is_empty());
            assert_eq!(
                j_arc.lock().commit_count,
                commits_before,
                "corrupt record must not be overwritten on boot"
            );
            assert_eq!(
                rebooted.stage_verified(&manifest_for("com.example.blocked", signer)).unwrap_err(),
                RegistryRefusal::ProtectionDowngrade
            );
        }

        // 3. Journal header length corruption (StorageError) also fails closed to Hybrid.
        {
            let mut j = TestRegistryJournal::new([0x35u8; 32]);
            j.commit(&valid_prg5_bytes).unwrap();
            j.corrupt_latest_header_len(0);
            let commits_before = j.commit_count;
            let j_arc = alloc::sync::Arc::new(Mutex::new(j));

            let mut rebooted = registry_with_journal(&j_arc);
            rebooted.seed();
            assert_eq!(rebooted.minimum_protection(), interos_pqc::ProtectionLevel::Hybrid);
            assert!(rebooted.entries().is_empty());
            assert_eq!(j_arc.lock().commit_count, commits_before);
        }
    }

    #[test]
    fn restore_from_image_is_atomic_and_preserves_monotonic_hybrid_policy() {
        let signer = [0xB4u8; 32];
        let _trust = TrustedKeyGuard::new(signer, "com.example.atomic_restore");

        let mut hybrid_reg = PackageRegistry::new();
        hybrid_reg.persist_mode.set(1);
        hybrid_reg.set_minimum_protection(interos_pqc::ProtectionLevel::Hybrid);
        let mut app = manifest_for("com.example.keep_hybrid", signer);
        app.protection = interos_pqc::ProtectionLevel::Hybrid;
        hybrid_reg.stage_verified(&app).unwrap();
        hybrid_reg.activate("com.example.keep_hybrid").unwrap();

        // Failing restore_from_image (including count == 0) must not wipe entries or policy.
        let mut zero_prg5 = [0u8; 18];
        zero_prg5[..4].copy_from_slice(b"PRG5");
        zero_prg5[4] = 0;
        zero_prg5[17] = encode_protection_level(interos_pqc::ProtectionLevel::ClassicalOnly);
        assert!(!hybrid_reg.restore_from_image(&zero_prg5));
        assert_eq!(hybrid_reg.entries().len(), 1);
        assert_eq!(hybrid_reg.entries()[0].package_id, "com.example.keep_hybrid");
        assert_eq!(hybrid_reg.minimum_protection(), interos_pqc::ProtectionLevel::Hybrid);

        // Even if a valid PRG5 image declaring ClassicalOnly is restored into a Hybrid registry,
        // minimum_protection stays Hybrid and ClassicalOnly entries cannot launch.
        let mut classical_reg = PackageRegistry::new();
        classical_reg.persist_mode.set(1);
        classical_reg
            .stage_verified(&manifest_for("com.example.weak_app", signer))
            .unwrap();
        classical_reg.activate("com.example.weak_app").unwrap();
        let mut buf = [0u8; 8192];
        let len = classical_reg.encode(&mut buf);

        assert!(hybrid_reg.restore_from_image(&buf[..len]));
        assert_eq!(hybrid_reg.minimum_protection(), interos_pqc::ProtectionLevel::Hybrid);
        assert!(!hybrid_reg.launch_allowed("com.example.weak_app", (1, 0, 0)));
    }

    #[test]
    fn seed_with_status_restored_migrates_legacy_staged_first_party_and_preserves_hybrid() {
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x36u8; 32])));
        let mut reg = registry_with_journal(&journal);
        reg.entries.push(PackageEntry {
            package_id: String::from("org.interos.settings"),
            generation: 0,
            state: PackageState::Staged,
            version: (1, 0, 0),
            kind: PackageKind::NativeRapp,
            app_uid: 1002,
            code_digest: crate::crypto::Sha256::digest(b"org.interos.settings"),
            version_code: 1,
            min_sdk: 0,
            target_sdk: 0,
            signer_identity: [0u8; 32],
            principal_id: 1002,
            protection: interos_pqc::ProtectionLevel::Hybrid,
        });
        reg.set_minimum_protection(interos_pqc::ProtectionLevel::Hybrid);

        reg.seed_with_status(RegistryRestoreStatus::Restored);

        // First-party staged generation-0 entry was promoted to Active and persisted,
        // missing first-party entries were backfilled, and Hybrid policy remained intact.
        let settings = reg
            .entries()
            .iter()
            .find(|e| e.package_id == "org.interos.settings")
            .unwrap();
        assert_eq!(settings.state, PackageState::Active);
        assert_eq!(reg.entries().len(), crate::package::FIRST_PARTY_PACKAGES.len());
        assert_eq!(reg.minimum_protection(), interos_pqc::ProtectionLevel::Hybrid);
        assert_eq!(journal.lock().commit_count, 1);

        // Simulated reboot confirms migrated state + Hybrid policy persisted to PRG5.
        let mut rebooted = registry_with_journal(&journal);
        rebooted.seed();
        assert_eq!(rebooted.minimum_protection(), interos_pqc::ProtectionLevel::Hybrid);
        assert_eq!(rebooted.entries().len(), crate::package::FIRST_PARTY_PACKAGES.len());
    }
}
