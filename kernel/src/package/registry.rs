// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

use alloc::vec::Vec;
use alloc::string::{String, ToString};
use crate::content::intent::{IntentDeclaration, IntentKind};
use crate::package::dependency::{PackagePolicy, PackageVersion};
use crate::package::transaction::{InstallStage, InstallTransaction};
use spin::Mutex;

const MAX_ENTRIES: usize = 32;
/// Upper bound on the uninstalled-package version floors that can be persisted
/// and restored. Every install re-stamps a package's floor, so the bound can
/// only fill with distinct identifiers; when it is full a new floor drops the
/// oldest rather than growing the journal image without bound.
const MAX_FLOORS: usize = 64;
/// Fixed bytes of a PRG6 floor record after the `package_id[32]`: version
/// (`u16` x 3).
const FLOOR_RECORD_SIZE: usize = 32 + 6;
/// Bytes of a PRG6 header before the entries: `PRG6` + count + next uid +
/// next principal + protection.
///
/// WHY the header stays the same 18 bytes as PRG5: the PRG6 entry layout is
/// published by the authority-tracking format (records still begin at offset
/// 18), so the floor count is written after the entry section, in the 1-byte
/// `FLOOR_SECTION_TAG` placed between the last entry and the floor records,
/// not inside the header. A PRG6 image that ends right after its entries has
/// no floor section and restores with zero floors.
const PRG6_HEADER_SIZE: usize = 18;
/// Marks the presence of the floor section that follows the PRG6 entries.
const FLOOR_SECTION_TAG: u8 = 0xF1;
/// Marks the presence of the previous-active snapshot section that follows the
/// PRG6 entries and precedes the floor section.
///
/// WHY this exists: staging an update replaces the single per-id record, so a
/// power cut between the stage commit and the activation commit would otherwise
/// leave a staged candidate with no record of the version it replaced, and the
/// device could not roll back to the last known-good install at boot. The
/// snapshot preserves that replaced Active record so `seed()` can restore it.
/// It is written only when a staged candidate has a replaced Active record, and
/// a PRG6 image without this section restores with no snapshot (backward
/// compatible).
const PREVIOUS_ACTIVE_SECTION_TAG: u8 = 0xF2;
const RECORD_SIZE_V1: usize = 48;
const RECORD_SIZE_V2: usize = 84;
const RECORD_SIZE_V3: usize = 140;
const RECORD_SIZE_V4: usize = 141;
/// Fixed bytes of a PRG6 entry after the V4 record: capability mask (8) plus
/// intent count (1).
const RECORD_AUTHORITY_HEADER: usize = 8 + 1;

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
    /// The package identifier was previously installed at a higher (or
    /// different) version and uninstalled; reinstalling below the recorded
    /// anti-rollback floor is refused so a replayed older signed `.rapp`
    /// cannot be accepted after uninstall.
    ///
    /// WHY a floor and not the live record: uninstall removes the active
    /// record so the app stops being launchable, and a registry that forgot
    /// the uninstalled version would accept any signed version for the now
    /// unknown identifier -- including an old one replayed from storage.
    FloorRetained,
    /// An update would grant the package capabilities or intent handlers that
    /// the currently installed record did not hold.
    ///
    /// WHY this is refused rather than accepted: an update signed by the same
    /// publisher is a new artifact, and a new artifact that silently widens
    /// what the package may reach turns every routine "update" tap into an
    /// unreviewed privilege and intent-resolution expansion. Authority may
    /// shrink or stay equal on update; gaining authority requires a fresh
    /// install decision, not an overwrite.
    AuthorityExpansion,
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

/// Answers whether an identifier is a disguised spelling of a first-party
/// system package id or process name.
///
/// WHY the conflict identity is normalized while the stored identifier is not:
/// without this, `Org.Interos.Settings` or `org.interos.settings ` would pass
/// the exact-match check and install beside `org.interos.settings` as a
/// separate, visually confusable app. `is_valid_package_id` does not reject
/// surrounding whitespace, so it must be folded into the conflict identity
/// together with ASCII case. The identifier actually recorded, looked up in
/// the blob store, and checked against the CRL remains the exact verified
/// string: only the "is this a system package name?" question is normalized.
///
/// WHY the process name is checked too: a verified RAPP's task is named after
/// its package id, and uninstall refuses while a task of that name is alive.
/// A third-party package that installed under a first-party process name such
/// as `app_agent_store` or `launcher` would collide with the built-in task that
/// name belongs to — the Agent Store's own uninstaller runs as `app_agent_store`,
/// so such a squatter could never be uninstalled, and launching the built-in
/// would resolve to the squatter while it lived. Refusing the name at this
/// single install chokepoint (reached by `stage_verified`, `register_verified_apk`
/// and the dev-bridge commit) closes that for every install path.
///
/// WHY the kernel-resident task names are checked as well: the always-running
/// kernel services (`init`, `acrd`, `storaged`, `displayd`, `keystored`, ...)
/// and the embedded app images are the task names the kernel itself spawns,
/// enumerated in exactly one place — `crate::task::images::ALL_USER_IMAGES`,
/// the spawn-site table. A third-party package installed under one of those
/// names would be permanently un-uninstallable while its task is resident:
/// the uninstall path refuses removal of a package whose id names a live
/// task, and a supervised service task is always live. The guard therefore
/// DERIVES the reserved names from that table instead of carrying a second
/// list that could drift from the spawn site, and fails closed on any name
/// the kernel could ever spawn a task under.
///
/// WHY PID 1's name gets its own check: the primordial userspace task
/// (`user_init`) is spawned directly by `crate::task::user::spawn_user_init`
/// from the `USER_INIT_TASK_NAME` constant, not from an image entry, so it is
/// not in ALL_USER_IMAGES. It is the always-live task par excellence — PID 1
/// never exits — so a package squatted under that name would be permanently
/// un-uninstallable by the same live-task refusal the table check exists for.
/// The guard references the spawn site's own constant, so the two cannot
/// drift apart.
fn is_first_party_conflict(package_id: &str) -> bool {
    let candidate = package_id.trim();
    if crate::package::FIRST_PARTY_PACKAGES
        .iter()
        .any(|pkg| {
            pkg.package_id.eq_ignore_ascii_case(candidate)
                || pkg.process_name.eq_ignore_ascii_case(candidate)
        })
    {
        return true;
    }
    if crate::task::user::USER_INIT_TASK_NAME.eq_ignore_ascii_case(candidate) {
        return true;
    }
    crate::task::images::ALL_USER_IMAGES
        .iter()
        .any(|image| image.name.eq_ignore_ascii_case(candidate))
}

/// Canonical (sorted, de-duplicated) capability ids of a verified manifest.
fn canonical_capabilities(capabilities: &[u16]) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    for &cap in capabilities {
        if !out.contains(&cap) {
            out.push(cap);
        }
    }
    out.sort_unstable();
    out
}

/// Canonical intent declarations of a verified manifest.
///
/// WHY empty values are dropped: `IntentRegistry::register` ignores a
/// declaration with an empty value, so an empty declaration is not authority
/// the package can exercise and must not count as one in the subset check.
fn canonical_intents(intents: &[IntentDeclaration]) -> Vec<IntentDeclaration> {
    let mut out: Vec<IntentDeclaration> = Vec::new();
    for decl in intents {
        if decl.value.is_empty() {
            continue;
        }
        if !out
            .iter()
            .any(|existing| existing.kind == decl.kind && existing.value == decl.value)
        {
            out.push(decl.clone());
        }
    }
    out.sort_by(|a, b| {
        a.kind
            .as_raw()
            .cmp(&b.kind.as_raw())
            .then_with(|| a.value.cmp(&b.value))
    });
    out
}

/// An update's recorded authority must be a subset of the installed record's.
fn authority_within_installed(
    capabilities: &[u16],
    intents: &[IntentDeclaration],
    installed_capabilities: &[u16],
    installed_intents: &[IntentDeclaration],
) -> bool {
    capabilities
        .iter()
        .all(|cap| installed_capabilities.contains(cap))
        && intents.iter().all(|decl| {
            installed_intents
                .iter()
                .any(|installed| installed.kind == decl.kind && installed.value == decl.value)
        })
}

/// Packs child capability ids into the durable 64-bit authority mask.
///
/// WHY 64 bits is exact for verified manifests: `parse_rapp` admits only ids
/// `1..=32` and the extension ids `40`, `41`, `42`, all below 64. An id
/// outside that range has no bit and makes the encode fail closed rather than
/// silently dropping recorded authority.
fn capability_mask(capabilities: &[u16]) -> Option<u64> {
    let mut mask = 0u64;
    for &cap in capabilities {
        if cap >= 64 {
            return None;
        }
        mask |= 1u64 << cap;
    }
    Some(mask)
}

fn capabilities_from_mask(mask: u64) -> Vec<u16> {
    let mut out = Vec::new();
    for cap in 0..64u16 {
        if mask & (1u64 << cap) != 0 {
            out.push(cap);
        }
    }
    out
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
    /// Capability ids the currently installed verified manifest declared.
    ///
    /// WHY recorded on the entry: the registry only keeps one record per id,
    /// so the staged candidate replaces the record of the version it would
    /// replace; the authority of the installed version has to be captured
    /// before that overwrite so an update cannot silently widen it, including
    /// after the registry has been restored from the journal.
    pub capabilities: Vec<u16>,
    /// Intent handlers the currently installed verified manifest declared.
    pub intents: Vec<IntentDeclaration>,
}

/// A per-package-id anti-rollback high-water mark that outlives uninstall.
///
/// WHY the floor is keyed only by package_id and not by kind or signer: the
/// identifier is the install identity the registry resolves (one authoritative
/// record per id), so the floor is the highest version ever accepted for that
/// id, whatever the state it was removed from. It carries only the version:
/// the floor is an anti-rollback bound, not an install record, and it never
/// makes an uninstalled package launchable.
#[derive(Debug, Clone)]
pub struct VersionFloor {
    pub package_id: String,
    pub version: (u16, u16, u16),
}

pub struct PackageRegistry {
    entries: Vec<PackageEntry>,
    /// The Active record each currently staged candidate replaced, keyed by the
    /// candidate's package id. Kept so a staged candidate whose activation never
    /// committed can be rolled back to the last known-good install at boot. It
    /// is persisted in the PRG6 previous-active snapshot section and cleared as
    /// soon as the candidate is activated, rolled back, uninstalled, or restored.
    previous_active: Vec<PackageEntry>,
    /// Uninstalled-package anti-rollback floors, ordered oldest first (insertion).
    floors: Vec<VersionFloor>,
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
            previous_active: Vec::new(),
            floors: Vec::new(),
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

    /// Raises the device's minimum-protection floor, ratcheting it upward
    /// and persisting the result.
    ///
    /// Returns `true` when the floor actually moved. A level the current
    /// floor already satisfies is refused by the ratchet (the floor never
    /// lowers — only an owner act on the provisioning channel could, and no
    /// such act exists yet), and the return reports that too.
    ///
    /// WHY a failed persist keeps the RAM ratchet: the caller raises this
    /// floor because the owner's provisioning act already committed a
    /// post-quantum trust root durably (journal kind 11), and a journal
    /// failure here must not make the device enforce less than that act
    /// signalled. The floor is re-asserted from the provisioned root at the
    /// next boot ([`Self::reassert_provisioned_floor`]), so the window in
    /// which the floor lives only in RAM is bounded by one boot.
    pub fn raise_minimum_protection(&mut self, level: interos_pqc::ProtectionLevel) -> bool {
        let previous = self.minimum_protection;
        self.set_minimum_protection(level);
        if self.minimum_protection == previous {
            return false;
        }
        if self.persist().is_err() {
            crate::serial_println!(
                "[PACKAGE] minimum protection floor raised in memory but the journal commit failed; the floor is re-asserted from the provisioned root at the next boot."
            );
        }
        true
    }

    pub const fn minimum_protection(&self) -> interos_pqc::ProtectionLevel {
        self.minimum_protection
    }

    /// Re-asserts the Hybrid floor on a device that holds a provisioned
    /// post-quantum root. Called once per boot from the kernel's boot
    /// sequence, after the revocation registry and this registry have both
    /// been seeded -- never from [`Self::seed`] itself, so the seed path
    /// stays a pure restore.
    ///
    /// WHY this runs at boot: the floor is raised by the same owner act that
    /// provisions the root, but the two are committed to different journal
    /// records (the root to kind 11, the floor to this registry's record),
    /// and a power loss between the two commits would leave a provisioned
    /// device with a classical floor. A device provisioned before the floor
    /// existed is in the same state: its durable roots say "provisioned"
    /// while its registry record still reads ClassicalOnly. The durable root
    /// is the evidence that the owner's act happened, so the boot re-raises
    /// the floor from it. The ratchet makes this idempotent: a device whose
    /// floor already reads Hybrid changes nothing.
    ///
    /// WHY the raw maps are consulted here and not [`Self::has_trusted_update_pq_root`]:
    /// the question is "was this device provisioned", and a root the owner
    /// later revoked was still provisioned. The floor is a ratchet; a
    /// revocation does not lower it.
    pub fn reassert_provisioned_floor(&mut self) {
        let provisioned = {
            let crl = crate::package::REVOCATION_REGISTRY.lock();
            !crl.trusted_pq_keys.is_empty() || !crl.trusted_update_pq_keys.is_empty()
        };
        if !provisioned {
            return;
        }
        if self.raise_minimum_protection(interos_pqc::ProtectionLevel::Hybrid) {
            crate::serial_println!(
                "[PACKAGE] minimum protection floor raised to Hybrid: a post-quantum trust root is provisioned on this device."
            );
        }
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

    /// Encodes the registry as a PRG6 image, returning the byte length written.
    ///
    /// WHY PRG6 and not PRG5: PRG5 records no authority, so after a reboot an
    /// update could not be told apart from a first install and the subset rule
    /// would have to be abandoned or guessed. PRG6 keeps the V4 fixed record
    /// layout (so the protection byte keeps its offset) and appends the
    /// recorded capability mask and intent declarations next to each record. A
    /// record whose authority cannot fit the image is refused (`None`) rather
    /// than written truncated, because a truncated authority set would
    /// misdescribe the installed package and silently re-open expansion.
    ///
    /// WHY the uninstalled-package floors follow the entries: a floor has to
    /// survive the reboot that follows an uninstall, so it cannot live only in
    /// the in-memory `floors` vector. They sit behind a tagged section after
    /// the last entry; a PRG6 image without that section is still accepted as
    /// a v6.0 image with zero floors (backward compatible with the format
    /// that PRG6 published before floors existed), and PRG1..PRG5 restore the
    /// same way they always did.
    /// Writes one PRG6 entry record at `pos`, returning the next offset or
    /// `None` if it does not fit. This is the single source of the entry layout
    /// used by both the main entry section and the previous-active snapshot
    /// section, so the two cannot drift apart.
    fn write_entry_record(e: &PackageEntry, out: &mut [u8], mut pos: usize) -> Option<usize> {
        let id = e.package_id.as_bytes();
        let take = id.len().min(32);
        if pos + 32 > out.len() { return None; }
        out[pos..pos + 32].fill(0);
        out[pos..pos + take].copy_from_slice(&id[..take]);
        pos += 32;
        if pos + 8 > out.len() { return None; }
        out[pos..pos + 8].copy_from_slice(&e.generation.to_le_bytes());
        pos += 8;
        if pos + 1 > out.len() { return None; }
        out[pos] = match e.state {
            PackageState::Staged => 0,
            PackageState::Active => 1,
            PackageState::RolledBack => 2,
        };
        pos += 1;
        if pos + 6 > out.len() { return None; }
        out[pos..pos + 2].copy_from_slice(&e.version.0.to_le_bytes()); pos += 2;
        out[pos..pos + 2].copy_from_slice(&e.version.1.to_le_bytes()); pos += 2;
        out[pos..pos + 2].copy_from_slice(&e.version.2.to_le_bytes()); pos += 2;
        if pos + 1 > out.len() { return None; }
        out[pos] = match e.kind {
            PackageKind::NativeRapp => 0,
            PackageKind::AndroidApk => 1,
        };
        pos += 1;
        if pos + 4 > out.len() { return None; }
        out[pos..pos + 4].copy_from_slice(&e.app_uid.to_le_bytes());
        pos += 4;
        if pos + 32 > out.len() { return None; }
        out[pos..pos + 32].copy_from_slice(&e.code_digest);
        pos += 32;
        if pos + 8 > out.len() { return None; }
        out[pos..pos + 8].copy_from_slice(&e.version_code.to_le_bytes());
        pos += 8;
        if pos + 8 > out.len() { return None; }
        out[pos..pos + 4].copy_from_slice(&e.min_sdk.to_le_bytes());
        out[pos + 4..pos + 8].copy_from_slice(&e.target_sdk.to_le_bytes());
        pos += 8;
        if pos + 32 > out.len() { return None; }
        out[pos..pos + 32].copy_from_slice(&e.signer_identity);
        pos += 32;
        if pos + 8 > out.len() { return None; }
        out[pos..pos + 8].copy_from_slice(&e.principal_id.to_le_bytes());
        pos += 8;
        if pos + 1 > out.len() { return None; }
        out[pos] = encode_protection_level(e.protection);
        pos += 1;
        let mask = capability_mask(&e.capabilities)?;
        if pos + 8 > out.len() { return None; }
        out[pos..pos + 8].copy_from_slice(&mask.to_le_bytes());
        pos += 8;
        let mut intent_count = 0usize;
        for decl in e.intents.iter().filter(|decl| !decl.value.is_empty()) {
            intent_count += 1;
        }
        if intent_count > crate::package::rapp::RAPP_MAX_INTENTS { return None; }
        if pos + 1 > out.len() { return None; }
        out[pos] = intent_count as u8;
        pos += 1;
        for decl in e.intents.iter().filter(|decl| !decl.value.is_empty()) {
            let value = decl.value.as_bytes();
            if value.len() > crate::package::rapp::RAPP_MAX_INTENT_VALUE_LEN { return None; }
            if pos + 2 + value.len() > out.len() { return None; }
            out[pos] = match decl.kind {
                IntentKind::Mime => 0,
                IntentKind::Scheme => 1,
                IntentKind::Action => 2,
            };
            out[pos + 1] = value.len() as u8;
            out[pos + 2..pos + 2 + value.len()].copy_from_slice(value);
            pos += 2 + value.len();
        }
        Some(pos)
    }

    /// Reads one PRG6 entry record at `pos`, returning the entry and the next
    /// offset, or `None` if the bytes are malformed or run past the buffer.
    fn read_entry_record(buf: &[u8], mut pos: usize, len: usize) -> Option<(PackageEntry, usize)> {
        if pos + 32 > len { return None; }
        let raw_id = &buf[pos..pos + 32];
        let end = raw_id.iter().position(|b| *b == 0).unwrap_or(32);
        let id = match core::str::from_utf8(&raw_id[..end]).ok() {
            Some(v) if crate::package::rapp::is_valid_package_id(v) => v,
            _ => return None,
        };
        pos += 32;
        if pos + 8 > len { return None; }
        let generation = u64::from_le_bytes([
            buf[pos], buf[pos+1], buf[pos+2], buf[pos+3],
            buf[pos+4], buf[pos+5], buf[pos+6], buf[pos+7],
        ]);
        pos += 8;
        if pos + 1 > len { return None; }
        let state = match buf[pos] {
            0 => PackageState::Staged,
            1 => PackageState::Active,
            2 => PackageState::RolledBack,
            _ => return None,
        };
        pos += 1;
        if pos + 6 > len { return None; }
        let major = u16::from_le_bytes([buf[pos], buf[pos+1]]); pos += 2;
        let minor = u16::from_le_bytes([buf[pos], buf[pos+1]]); pos += 2;
        let patch = u16::from_le_bytes([buf[pos], buf[pos+1]]); pos += 2;
        if pos + 1 > len { return None; }
        let kind = match buf[pos] {
            1 => PackageKind::AndroidApk,
            _ => PackageKind::NativeRapp,
        };
        pos += 1;
        if pos + 4 > len { return None; }
        let app_uid = u32::from_le_bytes([buf[pos], buf[pos+1], buf[pos+2], buf[pos+3]]); pos += 4;
        if pos + 32 > len { return None; }
        let mut code_digest = [0u8; 32];
        code_digest.copy_from_slice(&buf[pos..pos+32]); pos += 32;
        if pos + 8 > len { return None; }
        let version_code = u64::from_le_bytes([
            buf[pos], buf[pos+1], buf[pos+2], buf[pos+3],
            buf[pos+4], buf[pos+5], buf[pos+6], buf[pos+7],
        ]);
        pos += 8;
        if pos + 8 > len { return None; }
        let min_sdk = u32::from_le_bytes([buf[pos], buf[pos+1], buf[pos+2], buf[pos+3]]); pos += 4;
        let target_sdk = u32::from_le_bytes([buf[pos+4], buf[pos+5], buf[pos+6], buf[pos+7]]); pos += 4;
        if pos + 32 > len { return None; }
        let mut signer_identity = [0u8; 32];
        signer_identity.copy_from_slice(&buf[pos..pos+32]); pos += 32;
        if pos + 8 > len { return None; }
        let principal_id = u64::from_le_bytes([
            buf[pos], buf[pos+1], buf[pos+2], buf[pos+3],
            buf[pos+4], buf[pos+5], buf[pos+6], buf[pos+7],
        ]);
        pos += 8;
        if pos + 1 > len { return None; }
        let protection = match decode_protection_level(buf[pos]) {
            Some(p) => p,
            None => return None,
        };
        pos += 1;
        if pos + 8 > len { return None; }
        let mask = u64::from_le_bytes([
            buf[pos], buf[pos+1], buf[pos+2], buf[pos+3],
            buf[pos+4], buf[pos+5], buf[pos+6], buf[pos+7],
        ]);
        pos += 8;
        if pos + 1 > len { return None; }
        let intent_count = buf[pos] as usize;
        pos += 1;
        if intent_count > crate::package::rapp::RAPP_MAX_INTENTS { return None; }
        let mut intents: Vec<IntentDeclaration> = Vec::with_capacity(intent_count);
        for _ in 0..intent_count {
            if pos + 2 > len { return None; }
            let ikind = match IntentKind::from_raw(buf[pos] as u64) {
                Some(k) => k,
                None => return None,
            };
            let value_len = buf[pos + 1] as usize;
            pos += 2;
            if value_len == 0
                || value_len > crate::package::rapp::RAPP_MAX_INTENT_VALUE_LEN
                || pos + value_len > len
            {
                return None;
            }
            let value = match core::str::from_utf8(&buf[pos..pos + value_len]) {
                Ok(v) => v.to_string(),
                Err(_) => return None,
            };
            pos += value_len;
            intents.push(IntentDeclaration { kind: ikind, value });
        }
        Some((PackageEntry {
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
            capabilities: capabilities_from_mask(mask),
            intents,
        }, pos))
    }

    fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let count = self.entries.len().min(MAX_ENTRIES);
        if out.len() < PRG6_HEADER_SIZE {
            return None;
        }
        if self.floors.len() > MAX_FLOORS {
            return None;
        }
        out[0..4].copy_from_slice(b"PRG6");
        out[4] = count as u8;
        out[5..9].copy_from_slice(&self.next_android_uid.to_le_bytes());
        out[9..17].copy_from_slice(&self.next_principal_id.to_le_bytes());
        out[17] = encode_protection_level(self.minimum_protection);
        let mut pos = PRG6_HEADER_SIZE;
        for e in self.entries.iter().take(count) {
            if pos + RECORD_SIZE_V4 + RECORD_AUTHORITY_HEADER > out.len() {
                return None;
            }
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

            let mask = capability_mask(&e.capabilities)?;
            out[pos..pos + 8].copy_from_slice(&mask.to_le_bytes());
            pos += 8;

            let mut intent_count = 0usize;
            for decl in e.intents.iter().filter(|decl| !decl.value.is_empty()) {
                intent_count += 1;
            }
            if intent_count > crate::package::rapp::RAPP_MAX_INTENTS {
                return None;
            }
            out[pos] = intent_count as u8;
            pos += 1;
            for decl in e.intents.iter().filter(|decl| !decl.value.is_empty()) {
                let value = decl.value.as_bytes();
                if value.len() > crate::package::rapp::RAPP_MAX_INTENT_VALUE_LEN {
                    return None;
                }
                if pos + 2 + value.len() > out.len() {
                    return None;
                }
                out[pos] = match decl.kind {
                    IntentKind::Mime => 0,
                    IntentKind::Scheme => 1,
                    IntentKind::Action => 2,
                };
                out[pos + 1] = value.len() as u8;
                out[pos + 2..pos + 2 + value.len()].copy_from_slice(value);
                pos += 2 + value.len();
            }
        }
        // The previous-active snapshot section, before the floor section so the
        // floors remain the last bytes. It preserves the Active record each
        // currently staged candidate replaced, so a candidate whose activation
        // never committed can be rolled back at boot. A PRG6 image without this
        // section restores with no snapshot.
        let previous_snapshot: Vec<&PackageEntry> = self
            .previous_active
            .iter()
            .filter(|p| {
                self.entries.iter().any(|e| {
                    e.package_id == p.package_id && matches!(e.state, PackageState::Staged)
                })
            })
            .collect();
        if !previous_snapshot.is_empty() {
            if pos + 2 > out.len() {
                return None;
            }
            out[pos] = PREVIOUS_ACTIVE_SECTION_TAG;
            out[pos + 1] = previous_snapshot.len() as u8;
            pos += 2;
            for entry in previous_snapshot.iter() {
                pos = Self::write_entry_record(entry, out, pos)?;
            }
        }
        // The uninstalled-package anti-rollback floors, oldest first, after a
        // 1-byte tag and a 1-byte count. WHY the section is tagged rather
        // than always present: a PRG6 image written before floor tracking
        // ends right after the entries (trailing == 0) and restores with zero
        // floors; an image with a section must account for every byte after
        // the tag exactly, or it is corrupt and fails closed.
        // Only uninstalled ids are persisted as floors: a live record is
        // itself the anti-rollback bound, and the restore path rejects a
        // floor for an id that also has a live record. Persisting the in-memory
        // floor stamped at install time for a live id would make the image it
        // just wrote unsatisfiable on restore.
        let uninstalled_floors: Vec<&VersionFloor> = self
            .floors
            .iter()
            .filter(|floor| self.entries.iter().all(|entry| entry.package_id != floor.package_id))
            .collect();
        if !uninstalled_floors.is_empty() {
            if pos + 2 > out.len() {
                return None;
            }
            out[pos] = FLOOR_SECTION_TAG;
            out[pos + 1] = uninstalled_floors.len() as u8;
            pos += 2;
            for floor in uninstalled_floors.iter() {
                if pos + FLOOR_RECORD_SIZE > out.len() {
                    return None;
                }
                let id = floor.package_id.as_bytes();
                let take = id.len().min(32);
                out[pos..pos + 32].fill(0);
                out[pos..pos + take].copy_from_slice(&id[..take]);
                pos += 32;
                out[pos..pos + 2].copy_from_slice(&floor.version.0.to_le_bytes()); pos += 2;
                out[pos..pos + 2].copy_from_slice(&floor.version.1.to_le_bytes()); pos += 2;
                out[pos..pos + 2].copy_from_slice(&floor.version.2.to_le_bytes()); pos += 2;
            }
        }
        Some(pos)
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
        let is_v6 = len >= PRG6_HEADER_SIZE && &buf[..4] == b"PRG6";
        let is_v5 = len >= 18 && &buf[..4] == b"PRG5";
        let is_v4 = len >= 17 && &buf[..4] == b"PRG4";
        let is_v3 = len >= 17 && &buf[..4] == b"PRG3";
        let is_v2 = &buf[..4] == b"PRG2";
        let is_v1 = &buf[..4] == b"PRG1";
        if !is_v1 && !is_v2 && !is_v3 && !is_v4 && !is_v5 && !is_v6 { return false; }

        let count = buf[4] as usize;
        if count == 0 || count > MAX_ENTRIES { return false; }
        let (mut next_android_uid, mut next_principal_id, restored_min_protection, mut pos) = if is_v6 || is_v5 {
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
            if is_v6 {
                if pos + RECORD_SIZE_V4 + RECORD_AUTHORITY_HEADER > len { return false; }
            } else if pos + record_size > len {
                return false;
            }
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

            let (kind, app_uid, code_digest, version_code, min_sdk, target_sdk, signer_identity, principal_id, protection) = if is_v3 || is_v4 || is_v5 || is_v6 {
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
                let prot = if is_v4 || is_v5 || is_v6 {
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

            // PRG6 appends the recorded authority. Legacy PRG1..PRG5 records
            // carry none: an update to such an entry is treated as requesting
            // authority the device never recorded, and is refused until the
            // package is reinstalled through a path that records it.
            let (capabilities, intents) = if is_v6 {
                let mask = u64::from_le_bytes([
                    buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3],
                    buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7],
                ]);
                pos += 8;
                let intent_count = buf[pos] as usize;
                pos += 1;
                if intent_count > crate::package::rapp::RAPP_MAX_INTENTS {
                    return false;
                }
                let mut intents: Vec<IntentDeclaration> = Vec::with_capacity(intent_count);
                for _ in 0..intent_count {
                    if pos + 2 > len { return false; }
                    let kind = match IntentKind::from_raw(buf[pos] as u64) {
                        Some(k) => k,
                        None => return false,
                    };
                    let value_len = buf[pos + 1] as usize;
                    pos += 2;
                    if value_len == 0
                        || value_len > crate::package::rapp::RAPP_MAX_INTENT_VALUE_LEN
                        || pos + value_len > len
                    {
                        return false;
                    }
                    let value = match core::str::from_utf8(&buf[pos..pos + value_len]) {
                        Ok(v) => v.to_string(),
                        Err(_) => return false,
                    };
                    pos += value_len;
                    intents.push(IntentDeclaration { kind, value });
                }
                (capabilities_from_mask(mask), intents)
            } else {
                (Vec::new(), Vec::new())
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
                capabilities,
                intents,
            });
        }

        // PRG6 previous-active snapshot section, read before the floor section.
        // An image without it restores with no snapshot. A snapshot record that
        // duplicates another snapshot id is corrupt.
        let mut previous_active: Vec<PackageEntry> = Vec::new();
        if is_v6 && pos < len && buf[pos] == PREVIOUS_ACTIVE_SECTION_TAG {
            // WHY the bound: the section is a tag byte plus a count byte. A
            // corrupted image whose tag is the final byte would otherwise index
            // `buf[pos + 1]` past the end and panic on the boot path; a section
            // that cannot hold its count is corrupt, exactly as the floor section
            // below refuses a truncated tag.
            if pos + 2 > len {
                return false;
            }
            let prev_count = buf[pos + 1] as usize;
            pos += 2;
            if prev_count > MAX_ENTRIES {
                return false;
            }
            for _ in 0..prev_count {
                let (entry, new_pos) = match Self::read_entry_record(buf, pos, len) {
                    Some(v) => v,
                    None => return false,
                };
                if previous_active.iter().any(|p| p.package_id == entry.package_id) {
                    return false;
                }
                pos = new_pos;
                previous_active.push(entry);
            }
        }

        // PRG6 floor section. An image that ends right after the entries has
        // no floor section (the PRG6 layout that preceded floor tracking): it
        // restores with zero floors. An image that carries one must begin
        // with the tag, carry a count that agrees with the trailing bytes,
        // and account for every remaining byte exactly, or it is refused as
        // corrupt.
        let mut floors: Vec<VersionFloor> = Vec::new();
        if is_v6 && pos < len {
            if pos + 2 > len || buf[pos] != FLOOR_SECTION_TAG {
                return false;
            }
            let floor_count = buf[pos + 1] as usize;
            pos += 2;
            if floor_count == 0 || floor_count > MAX_FLOORS {
                return false;
            }
            if len - pos != floor_count * FLOOR_RECORD_SIZE {
                return false;
            }
            for _ in 0..floor_count {
                if pos + FLOOR_RECORD_SIZE > len {
                    return false;
                }
                let raw_id = &buf[pos..pos + 32];
                let end = raw_id.iter().position(|b| *b == 0).unwrap_or(32);
                let id = match core::str::from_utf8(&raw_id[..end]).ok() {
                    Some(v) if crate::package::rapp::is_valid_package_id(v) => v,
                    _ => return false,
                };
                pos += 32;
                let major = u16::from_le_bytes([buf[pos], buf[pos + 1]]); pos += 2;
                let minor = u16::from_le_bytes([buf[pos], buf[pos + 1]]); pos += 2;
                let patch = u16::from_le_bytes([buf[pos], buf[pos + 1]]); pos += 2;
                let version = (major, minor, patch);
                // One floor per id: a duplicate id in the floor section is a
                // malformed image, not a "take the last one" instruction.
                if floors.iter().any(|f| f.package_id == id) {
                    return false;
                }
                // There is no uninstalled floor for a package that currently
                // has a live record: its own record is the anti-rollback bound.
                if entries.iter().any(|entry| entry.package_id == id) {
                    return false;
                }
                floors.push(VersionFloor {
                    package_id: id.to_string(),
                    version,
                });
            }
        }
        if pos != len {
            return false;
        }
        self.entries = entries;
        self.previous_active = previous_active;
        self.floors = floors;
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
        let Some(len) = self.encode(&mut buf) else {
            return Err(());
        };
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
                    // First-party records are seeded from the image, not
                    // staged from a manifest, and no manifest may take a
                    // first-party id over, so they hold no updateable authority.
                    capabilities: Vec::new(),
                    intents: Vec::new(),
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
                // A restored image must not carry a floor for an id that also
                // has a live record (the record is the stronger bound). Drop
                // such a floor rather than let a later uninstall overwrite a
                // higher floor. The check is after the mutation so the common
                // case stays cheap.
                self.floors.retain(|floor| {
                    self.entries.iter().all(|entry| entry.package_id != floor.package_id)
                });
                for entry in self.entries.iter_mut() {
                    if entry.generation == 0
                        && matches!(entry.state, PackageState::Staged)
                        && crate::package::first_party_package(&entry.package_id).is_some()
                    {
                        entry.state = PackageState::Active;
                        migrated = true;
                    }
                }
                // A staged candidate whose activation never committed must not
                // strand the device without a launchable record: restore the
                // Active record it replaced. This is the recovery the stage-time
                // replacement would otherwise destroy across a reboot.
                for entry in self.entries.iter_mut() {
                    if matches!(entry.state, PackageState::Staged)
                        && crate::package::first_party_package(&entry.package_id).is_none()
                    {
                        if let Some(previous) = self
                            .previous_active
                            .iter()
                            .find(|p| p.package_id == entry.package_id)
                            .cloned()
                        {
                            *entry = previous;
                            migrated = true;
                        }
                    }
                }
                // Drop snapshots with no live staged candidate.
                self.previous_active.retain(|p| {
                    self.entries.iter().any(|e| {
                        e.package_id == p.package_id && matches!(e.state, PackageState::Staged)
                    })
                });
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

    /// Reconcile persisted Active APK records against the payload store at boot.
    ///
    /// WHY this exists: an APK update commits the new Active registry record
    /// (journal kind 1) before the caller stores the new payload (kind 5), so a
    /// power loss in that window leaves an Active record whose `code_digest`
    /// the store cannot match -- either the payload was never written (a first
    /// install) or the store still holds the previous generation (an update).
    /// Launch already fails closed on such a record (the stored-blob digest
    /// comparison refuses it), but the record misleads: it reads as installed
    /// and launchable while being neither.
    ///
    /// WHAT this does: demotes each such ghost to `RolledBack` -- never deletes,
    /// so the version floor survives and re-install stays bounded -- leaving the
    /// device's package state truthful (a demoted record is not launchable and
    /// is reported as such) instead of a misleading Active record. The store
    /// payload is left intact (bounded by the store quota) for the re-install.
    ///
    /// WHY demote and not restore the previous version: the previous Active
    /// snapshot of an APK update is not persisted to the journal -- the PRG6
    /// previous-active section records snapshots only for `Staged` candidates,
    /// and an APK record is already `Active` at its kind-1 commit -- so after a
    /// real power loss there is no durable prior record to restore. Persisting
    /// Active-APK snapshots would compete with entries and floors for the fixed
    /// 8 KiB registry image and can fail `persist()` on a full registry,
    /// refusing legitimate updates; that is a separate format decision. Demote
    /// is the safe, durable truth today.
    ///
    /// WHY scoped to `AndroidApk` and not `NativeRapp`: a RAPP record only
    /// turns Active *after* its payload is stored (stage -> put -> activate),
    /// so an Active RAPP record always has a matching payload, and the RAPP
    /// launch path verifies its blob by parsing it rather than by a bare digest
    /// comparison. A record whose stored blob already carries the same
    /// `code_digest` is left untouched, so this is idempotent and persists only
    /// when it actually changed something.
    pub fn reconcile_installed_records_with_store(&mut self, store: &super::store::PackageBlobStore) {
        let mut demoted: Vec<String> = Vec::new();
        for entry in self.entries.iter_mut() {
            if !matches!(entry.state, PackageState::Active) {
                continue;
            }
            if !matches!(entry.kind, PackageKind::AndroidApk) {
                continue;
            }
            if crate::package::first_party_package(&entry.package_id).is_some() {
                continue;
            }
            let payload_matches = match store.get(&entry.package_id) {
                Some(blob) => blob.code_digest == entry.code_digest,
                None => false,
            };
            if !payload_matches {
                entry.state = PackageState::RolledBack;
                demoted.push(entry.package_id.clone());
            }
        }
        for id in &demoted {
            crate::serial_println!(
                "[PACKAGE] Reconciled a ghost package record for '{}': the store holds no matching payload; demoted to RolledBack. Re-install to restore.",
                id
            );
        }
        if !demoted.is_empty() {
            let _ = self.persist();
        }
    }

    /// Decides whether the store blob for a Staged NativeRapp record parses and
    /// binds to that record, the same way the launch path binds a blob.
    ///
    /// WHY this is parse-based and not a digest comparison: the two `code_digest`
    /// fields live in different namespaces. The registry record's `code_digest`
    /// is the manifest's *inner payload* digest (`stage_verified` stores
    /// `manifest.payload_digest`), while the blob store's `code_digest` is the
    /// SHA-256 of the whole `.rapp` container (the store put path). Comparing
    /// them directly would demote every healthy NativeRapp record on every boot,
    /// so the blob is read, parsed, and bound field by field exactly as
    /// `rapp_blob_matches_registry` does at launch: package id, version,
    /// publisher key == record signer, inner payload digest == record digest,
    /// and a nonzero payload. `parse_rapp` also re-runs the signature/trust and
    /// revocation checks, so a blob that binds is genuinely verified, not just
    /// present.
    fn staged_rapp_blob_binds(entry: &PackageEntry, store: &super::store::PackageBlobStore) -> bool {
        let blob = match store.get(&entry.package_id) {
            Some(blob) => blob,
            None => return false,
        };
        let Ok(bytes) = blob.read_all_verified() else {
            return false;
        };
        let Ok(manifest) = crate::package::parse_rapp(&bytes) else {
            return false;
        };
        manifest.package_id == entry.package_id
            && manifest.version == entry.version
            && manifest.publisher_key == entry.signer_identity
            && manifest.payload_digest == entry.code_digest
            && manifest.payload_len > 0
    }

    /// Reconcile persisted Staged NativeRapp records against the payload store at boot.
    ///
    /// WHY this exists: the NativeRapp install transaction is stage -> put ->
    /// activate, and `stage_verified` commits the Staged registry record (journal
    /// kind 1, the same commit as the APK path) before the payload is written to
    /// the blob store. A power loss in that window leaves a Staged record whose
    /// payload the store cannot bind -- the payload never landed (a first
    /// install) or the store still holds an older generation (an update that
    /// crashed before its put). The Active-APK pass in
    /// `reconcile_installed_records_with_store` is scoped to Active records
    /// because a RAPP only turns Active *after* its payload is stored; the Staged
    /// record has no such guarantee and was previously left in place, where it
    /// reads as a pending install that can never activate and accumulates across
    /// reboots. The P0 backlog item for NativeRapp staged-record recovery names
    /// exactly this gap.
    ///
    /// WHAT this does: demotes each Staged NativeRapp ghost whose stored payload
    /// does not parse and bind to the record to `RolledBack` -- never deletes,
    /// so the version floor stamped on the stage commit survives and a reinstall
    /// stays bounded -- and persists when it changed something. A Staged record
    /// whose payload binds is left exactly as it is: it is a complete pending
    /// install, not launchable (activation is an explicit transaction that
    /// re-reads the revocation list), and the boot must not promote it -- the
    /// same philosophy that keeps an activation which never committed from
    /// replacing the last known-good Active record.
    ///
    /// WHY demote and not restore: for a staged update the restore path in
    /// `restore_from_image` already replaces the Staged entry with the snapshotted
    /// previous Active when one exists, so a complete update candidate is rolled
    /// back to last known-good before this pass runs; the cases reaching here are
    /// first installs (no snapshot to restore) and corrupted staging. Demotion
    /// keeps the record truthful and the floor intact in both. The demotion does
    /// not bump the generation, matching the existing APK demote, because the
    /// record's version/digest still bound the re-staging attempt.
    ///
    /// WHY scoped to Staged NativeRapp and not Active: an Active RAPP record is
    /// only reachable through `activate_version`, which runs after the payload
    /// put, and its launch path verifies the blob by parsing it. Leaving Active
    /// records untouched is deliberate: in the update crash between put and
    /// activate, the boot restore can replace the Staged candidate with the
    /// snapshotted previous Active while the store has already moved to the new
    /// generation, and demoting that restored Active would discard a
    /// last-known-good record whose payload the store no longer holds -- exactly
    /// what the "do not lose the last known-good" requirement forbids. Active
    /// ghosts that fail closed at launch (such as the uninstall-rollback
    /// reinstatement without a blob) are a separate truthfulness follow-up, not
    /// part of this boot pass. First-party ids are skipped because the system
    /// manages their records directly.
    ///
    /// WHY this runs only at boot: the launch path also reads a VFS `/packages`
    /// fallback that is not persistent, so a mid-session reconcile would need
    /// that source too; at boot the restored blob store is the complete
    /// launchability picture. The pass therefore runs once, after `seed()`'s
    /// previous-active recovery and before any launch, under the same
    /// registry-then-store lock order as the APK pass.
    pub fn reconcile_staged_native_rapp_records(&mut self, store: &super::store::PackageBlobStore) {
        let mut demoted: Vec<String> = Vec::new();
        for entry in self.entries.iter_mut() {
            if !matches!(entry.state, PackageState::Staged) {
                continue;
            }
            if !matches!(entry.kind, PackageKind::NativeRapp) {
                continue;
            }
            if crate::package::first_party_package(&entry.package_id).is_some() {
                continue;
            }
            if !Self::staged_rapp_blob_binds(entry, store) {
                entry.state = PackageState::RolledBack;
                demoted.push(entry.package_id.clone());
            }
        }
        for id in &demoted {
            crate::serial_println!(
                "[PACKAGE] Reconciled a staged NativeRapp record for '{}': the store holds no payload that binds to it; demoted to RolledBack. Re-stage or re-install to restore.",
                id
            );
        }
        if !demoted.is_empty() {
            let _ = self.persist();
        }
    }

    /// The persisted anti-rollback floor for an uninstalled package identifier.
    fn floor_version(&self, package_id: &str) -> Option<(u16, u16, u16)> {
        self.floors
            .iter()
            .find(|floor| floor.package_id == package_id)
            .map(|floor| floor.version)
    }

    /// Raises the floor for `package_id` to at least `version`.
    ///
    /// WHY every accepted version raises the floor and not only `uninstall`:
    /// a crash between a durable `stage_verified`/`register_verified_apk` and
    /// a later `uninstall` must not leave a journal image whose floor is lower
    /// than a version the registry already accepted. Updating the floor at
    /// every acceptance keeps the bound monotonic: `uninstall` drops the live
    /// record, and the floor that remains is already the highest accepted
    /// version. An uninstalled id therefore cannot be reinstalled below the
    /// version it reached.
    fn record_version_floor(&mut self, package_id: &str, version: (u16, u16, u16)) {
        if let Some(floor) = self.floors.iter_mut().find(|f| f.package_id == package_id) {
            if version > floor.version {
                floor.version = version;
            }
            return;
        }
        if self.floors.len() >= MAX_FLOORS {
            // Bounded state: drop the oldest floor. The floor for a package
            // the user recently installed or uninstalled stays; an ancient
            // id past the bound loses its replay bound rather than the
            // journal image growing without limit. WHY the eviction is
            // logged: the tradeoff is silent otherwise -- an evicted id can
            // be re-staged at any version, and an operator diagnosing a
            // replay acceptance needs the journal to name the id whose bound
            // was dropped.
            if let Some(dropped) = self.floors.first() {
                crate::serial_println!(
                    "[PACKAGE] Anti-rollback floor table is full ({} entries): evicted the oldest floor for '{}'. That id has no replay bound until it is staged again.",
                    self.floors.len(),
                    dropped.package_id
                );
            }
            self.floors.remove(0);
        }
        self.floors.push(VersionFloor {
            package_id: package_id.to_string(),
            version,
        });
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
        if is_first_party_conflict(&manifest.package_id) {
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

        let new_capabilities = canonical_capabilities(&manifest.capabilities);
        let new_intents = canonical_intents(&manifest.intents);

        let old = self.entries.clone();
        let old_floors = self.floors.clone();
        let old_gen = self.generation;
        let old_pid = self.next_principal_id;
        let old_previous = self.previous_active.clone();
        let existing = self.entries.iter().position(|entry| entry.package_id == manifest.package_id);
        if existing.is_none() && self.entries.len() >= MAX_ENTRIES { return Err(RegistryRefusal::RegistryFull); }

        // WHY the uninstalled floor is checked before any state is touched: an
        // uninstalled package id has no live record, so the version it reached
        // is known only from the persisted floor. A manifest below that floor
        // is the replay case the floor exists for; equal or newer versions are
        // ordinary reinstalls (the equal-version case still goes through signer
        // and digest rules, but the old record's digest is gone, so the floor
        // allows exactly the version the device already accepted).
        if existing.is_none() {
            if let Some(floor) = self.floor_version(&manifest.package_id) {
                if manifest.version < floor {
                    crate::serial_println!(
                        "[PACKAGE] staging rejected: version {}.{}.{} is below uninstalled floor for '{}'",
                        manifest.version.0, manifest.version.1, manifest.version.2,
                        manifest.package_id
                    );
                    return Err(RegistryRefusal::FloorRetained);
                }
            }
        }

        if let Some(idx) = existing {
            let previous = self.entries[idx].clone();
            if is_first_party_conflict(&manifest.package_id) {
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
                if !authority_within_installed(
                    &new_capabilities,
                    &new_intents,
                    &previous.capabilities,
                    &previous.intents,
                ) {
                    crate::serial_println!(
                        "[PACKAGE] update rejected: authority expansion for '{}' (same version)",
                        manifest.package_id
                    );
                    return Err(RegistryRefusal::AuthorityExpansion);
                }
                if matches!(previous.state, PackageState::Staged | PackageState::Active) {
                    return Ok(());
                }
            } else if !authority_within_installed(
                &new_capabilities,
                &new_intents,
                &previous.capabilities,
                &previous.intents,
            ) {
                // WHY only a subset: staging an update overwrites the record of
                // the installed version, and the installed version's recorded
                // authority is what the person granted when they installed it.
                // A signed update that adds a capability or an intent handler
                // would widen what the package may reach without any new
                // install decision, so it is refused here and must be installed
                // as a fresh authority grant instead.
                crate::serial_println!(
                    "[PACKAGE] update rejected: authority expansion for '{}' ({} -> {})",
                    manifest.package_id,
                    previous.version.0,
                    manifest.version.0
                );
                return Err(RegistryRefusal::AuthorityExpansion);
            }
            // Preserve the Active record this candidate replaces so a crash
            // between the stage commit and the activation commit can roll the
            // device back to the last known-good install at boot. A candidate
            // staged over another candidate keeps the older snapshot.
            if matches!(previous.state, PackageState::Active) {
                self.previous_active.retain(|p| p.package_id != previous.package_id);
                self.previous_active.push(previous.clone());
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
                capabilities: new_capabilities,
                intents: new_intents,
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
                capabilities: new_capabilities,
                intents: new_intents,
            });
        }

        // The highest accepted version is the floor that survives uninstall;
        // keep it stamped on the same commit as the record itself.
        self.record_version_floor(&manifest.package_id, manifest.version);

        if self.persist().is_err() {
            self.entries = old;
            self.floors = old_floors;
            self.generation = old_gen;
            self.next_principal_id = old_pid;
            self.previous_active = old_previous;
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
        // The uninstalled floor guards activation too: a record can be present
        // (staged, restored from an older image) at a version below the id's
        // recorded high-water mark, and promoting it would be the same
        // rollback the staging path refuses.
        if let Some(floor) = self.floor_version(package_id) {
            if previous.version < floor {
                return Err(RegistryRefusal::FloorRetained);
            }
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
        let old_floors = self.floors.clone();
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
            self.floors = old_floors;
            self.generation = self.entries.iter().map(|entry| entry.generation).max().unwrap_or(0);
            return Err(RegistryRefusal::PersistenceFailed);
        }
        // The candidate is now Active; the replaced-record snapshot for this id
        // is no longer needed and must not be written into a future image.
        self.previous_active.retain(|p| p.package_id != package_id);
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
        // The rollback fault seam (debug-control-plane only), pinned exactly in
        // the interrupted-rollback window: the in-RAM record restore is applied
        // and the rollback's journal commit has NOT started. (The arch twins
        // pin the same window after `apply_rollback`, which also prunes the
        // orphaned snapshot; on x86 the snapshot prune and the generation
        // recompute happen after the commit below, so the seam sits at the
        // earliest point where the durable state still disagrees with the
        // rolled-back in-RAM state.) Armed, this never returns -- the guest
        // freezes with the registry mutex held by the caller chain
        // (`PACKAGE_REGISTRY.lock().rollback_install(..)` at every call site),
        // and the journey's hard kill is the only exit. Disarmed -- the normal
        // case, and always after a reboot -- this is one relaxed load, and in
        // a production build the whole call is compiled out. The rollback
        // semantics above and below are untouched by it.
        #[cfg(feature = "debug-control-plane")]
        crate::package::fault::maybe_halt_at_rollback(package_id);
        if self.persist().is_err() {
            self.entries = old;
            self.generation = old_generation;
            return Err(());
        }
        // The candidate is no longer present (restored or removed); its replaced
        // -record snapshot is obsolete.
        self.previous_active.retain(|p| p.package_id != package_id);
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
        let restored_id = entry.package_id.clone();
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
        // The restored record supersedes any staged candidate for this id.
        self.previous_active.retain(|p| p.package_id != restored_id);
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
        let old_floors = self.floors.clone();
        let old_generation = self.generation;
        // The record leaves the active/launchable set, but its version stays as
        // the anti-rollback floor for the id: without it a replayed older
        // signed package would be accepted as a fresh id right after uninstall.
        let removed_version = self.entries[idx].version;
        self.record_version_floor(package_id, removed_version);
        self.entries.remove(idx);
        if self.persist().is_err() {
            self.entries = old;
            self.floors = old_floors;
            self.generation = old_generation;
            return Err(());
        }
        // The record is gone; any replaced-record snapshot for it is obsolete.
        self.previous_active.retain(|p| p.package_id != package_id);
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
                    PackageKind::NativeRapp => {
                        // WHY a zero signer is only launchable for a
                        // first-party id: the zero signer is how the image
                        // seeds first-party records (no publisher key at
                        // all), and `publisher_may_launch` exempts it for
                        // that reason. A NativeRapp record with a zero
                        // signer whose id is not first-party is a corrupt,
                        // legacy, or forged record -- without this gate its
                        // zero signer would be treated as trusted and the
                        // record would launch. A real publisher's key is
                        // never the all-zero key (`stage_verified` refuses
                        // it as MissingPublisher).
                        crate::package::publisher_may_launch(&e.signer_identity)
                            && (e.signer_identity != [0u8; 32]
                                || crate::package::first_party_package(&e.package_id).is_some())
                    }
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
        if is_first_party_conflict(package_id) {
            crate::serial_println!("[PACKAGE] registration rejected: cannot overwrite first-party system package '{}'", package_id);
            return Err(RegistryRefusal::FirstPartyConflict);
        }

        let old_entries = self.entries.clone();
        let old_floors = self.floors.clone();
        let old_gen = self.generation;
        let old_uid = self.next_android_uid;
        let old_pid = self.next_principal_id;

        let existing = self.entries.iter().position(|e| e.package_id == package_id);
        // An identifier that was uninstalled keeps its version floor: an APK
        // registered for that id may not go below it either.
        if existing.is_none() {
            if let Some(floor) = self.floor_version(package_id) {
                if version < floor {
                    crate::serial_println!(
                        "[PACKAGE] registration rejected: version {}.{}.{} is below uninstalled floor for '{}'",
                        version.0, version.1, version.2, package_id
                    );
                    return Err(RegistryRefusal::FloorRetained);
                }
            }
        }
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
            // Android APK records carry no RAPP manifest authority; the APK
            // path enforces its permissions through the Android runtime, not
            // through the RAPP capability/intent tables.
            capabilities: Vec::new(),
            intents: Vec::new(),
        };

        if let Some(idx) = existing {
            self.entries[idx] = new_entry;
        } else {
            self.entries.push(new_entry);
        }
        self.record_version_floor(package_id, version);

        if self.persist().is_err() {
            // Restore snapshot on persistence error (transactional rollback)
            self.entries = old_entries;
            self.floors = old_floors;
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
            capabilities: Vec::new(),
            intents: Vec::new(),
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
            capabilities: Vec::new(),
            intents: Vec::new(),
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
            capabilities: Vec::new(),
            intents: Vec::new(),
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

    /// A third-party package must not install under any name the kernel
    /// itself spawns a task under.
    ///
    /// WHY the reserved set is derived from the spawn-site table: the
    /// uninstall path refuses to remove a package whose id names a live task,
    /// and the always-running kernel services (`init`, `acrd`, and the
    /// supervised system daemons) are always live, so a squatter installed
    /// under one of those names could never be uninstalled. The guard in
    /// `is_first_party_conflict` reads `ALL_USER_IMAGES` directly, so this
    /// test iterates the same table: a name added to the spawn site is
    /// covered by the guard and by this test without anyone having to
    /// remember a second list.
    #[test]
    fn stage_verified_refuses_every_kernel_resident_task_name() {
        let signer = [0x94u8; 32];
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);

        for image in crate::task::images::ALL_USER_IMAGES {
            assert_eq!(
                registry
                    .stage_verified(&manifest_for(image.name, signer))
                    .unwrap_err(),
                RegistryRefusal::FirstPartyConflict,
                "a third-party package may not install under the kernel-resident task name '{}'",
                image.name
            );
        }

        // Near-miss third-party ids still install: the guard is exact
        // (case-folded, trimmed) identity, not a prefix or substring match.
        for id in ["storagedx", "xinit", "launcherX", "acrd2", "com.example.storaged"] {
            registry
                .stage_verified(&manifest_for(id, signer))
                .unwrap_or_else(|err| {
                    panic!("'{id}' is not a kernel-resident name and must install: {err:?}")
                });
        }
    }

    /// WHY this case: PID 1's task name (`user_init`) is spawned directly by
    /// `crate::task::user::spawn_user_init` from the `USER_INIT_TASK_NAME`
    /// constant, not from an image entry, so the ALL_USER_IMAGES iteration
    /// above does not cover it. PID 1 never exits, so a squatter under this
    /// name would be permanently un-uninstallable by the same live-task
    /// refusal the guard exists for.
    #[test]
    fn stage_verified_refuses_the_primordial_task_name() {
        let signer = [0x96u8; 32];
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);
        assert_eq!(
            registry
                .stage_verified(&manifest_for(crate::task::user::USER_INIT_TASK_NAME, signer))
                .unwrap_err(),
            RegistryRefusal::FirstPartyConflict,
            "a third-party package may not install under PID 1's task name"
        );
        // The constant is the single source (task/user.rs) and the spawn site
        // uses it; this pins that the guard and the spawn site agree on the
        // historical name, so a rename is a conscious act, not a silent
        // widening of the collision surface.
        assert_eq!(crate::task::user::USER_INIT_TASK_NAME, "user_init");

        // Near-miss third-party ids still install: the guard is exact
        // (case-folded, trimmed) identity, not a prefix or substring match.
        for id in ["user_initx", "xuser_init", "user.init"] {
            registry
                .stage_verified(&manifest_for(id, signer))
                .unwrap_or_else(|err| {
                    panic!("'{id}' is not a kernel-resident name and must install: {err:?}")
                });
        }
    }

    /// The APK registration chokepoint refuses the same reserved names.
    #[test]
    fn register_verified_apk_refuses_kernel_resident_task_names() {
        let signer = [0x95u8; 32];
        crate::package::REVOCATION_REGISTRY
            .lock()
            .grant_trust_root(signer, "apk-squatter-test")
            .expect("the trust store has room");

        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);
        assert_eq!(
            registry
                .register_verified_apk("storaged", (1, 0, 0), 1, 0, 0, [0x44u8; 32], signer)
                .unwrap_err(),
            RegistryRefusal::FirstPartyConflict
        );

        crate::package::REVOCATION_REGISTRY.lock().trusted_keys.remove(&signer);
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
            capabilities: Vec::new(),
            intents: Vec::new(),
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
            capabilities: Vec::new(),
            intents: Vec::new(),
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
            capabilities: Vec::new(),
            intents: Vec::new(),
        });
        registry.next_principal_id = u64::MAX;

        // Encode to PRG6 and restore: must not panic on u64::MAX + 1.
        let mut buf = [0u8; 8192];
        let len = registry.encode(&mut buf).expect("test registry must encode");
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
        let len = registry.encode(&mut buf).expect("test registry must encode");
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

        // Persist (PRG6) and restore into a fresh registry: Hybrid policy must survive.
        let mut buf = [0u8; 8192];
        let len = registry.encode(&mut buf).expect("test registry must encode");
        assert_eq!(&buf[..4], b"PRG6");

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

    /// The staged-fleet story end to end: a device with no floor admits a
    /// classical v2 first install, provisioning raises the floor, and the
    /// same first install is then refused -- and the floor cannot be walked
    /// back down.
    ///
    /// WHY this is the test the floor exists for: the per-package downgrade
    /// checks have always been in place, but nothing in production ever
    /// raised the floor they compare against, so a fully PQ-provisioned
    /// device still first-installed classical-only packages for any new id.
    #[test]
    fn a_raised_floor_refuses_a_classical_v2_first_install_and_cannot_be_lowered() {
        let signer = [0xA7u8; 32];
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);
        assert_eq!(
            registry.minimum_protection(),
            interos_pqc::ProtectionLevel::ClassicalOnly,
            "an un-provisioned device starts at the classical floor"
        );

        // Pre-provisioning: a classical v2 first install is admitted (staged).
        registry
            .stage_verified(&manifest_for("com.example.staged_fleet", signer))
            .expect("classical stages under the ClassicalOnly floor");

        // Provisioning: the floor ratchets to Hybrid.
        assert!(
            registry.raise_minimum_protection(interos_pqc::ProtectionLevel::Hybrid),
            "raising the floor from ClassicalOnly must report the move"
        );
        assert_eq!(registry.minimum_protection(), interos_pqc::ProtectionLevel::Hybrid);

        // Post-provisioning: the same kind of first install is refused.
        assert_eq!(
            registry
                .stage_verified(&manifest_for("com.example.classical_first_install", signer))
                .unwrap_err(),
            RegistryRefusal::ProtectionDowngrade
        );
        // A hybrid package still installs.
        let mut hybrid = manifest_for("com.example.hybrid_first_install", signer);
        hybrid.protection = interos_pqc::ProtectionLevel::Hybrid;
        registry.stage_verified(&hybrid).expect("hybrid satisfies the raised floor");

        // The floor is a ratchet: a lower level is refused, and re-raising
        // to the level already in force reports no move.
        registry.set_minimum_protection(interos_pqc::ProtectionLevel::ClassicalOnly);
        assert_eq!(
            registry.minimum_protection(),
            interos_pqc::ProtectionLevel::Hybrid,
            "the floor must not lower once raised"
        );
        assert!(!registry.raise_minimum_protection(interos_pqc::ProtectionLevel::Hybrid));
    }

    /// The floor raised by [`PackageRegistry::raise_minimum_protection`]
    /// survives the registry image round trip, and the restored registry
    /// still refuses the classical first install.
    #[test]
    fn the_raised_floor_survives_a_registry_image_round_trip() {
        let signer = [0xA8u8; 32];
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);
        registry
            .stage_verified(&manifest_for("com.example.floor_holder", signer))
            .expect("the record that makes the image restorable stages");
        assert!(registry.raise_minimum_protection(interos_pqc::ProtectionLevel::Hybrid));

        let mut buf = [0u8; 8192];
        let len = registry.encode(&mut buf).expect("the registry must encode");
        let mut rebooted = PackageRegistry::new();
        rebooted.persist_mode.set(1);
        assert!(rebooted.restore_from_image(&buf[..len]), "the image must restore");
        assert_eq!(
            rebooted.minimum_protection(),
            interos_pqc::ProtectionLevel::Hybrid,
            "the floor must come back from the image"
        );
        assert_eq!(
            rebooted
                .stage_verified(&manifest_for("com.example.classical_after_reboot", signer))
                .unwrap_err(),
            RegistryRefusal::ProtectionDowngrade
        );
    }

    /// A journal failure while raising the floor keeps the ratchet in memory:
    /// the owner's provisioning act already committed the root durably, and
    /// the device must not enforce less than that act signalled. The floor is
    /// re-asserted from the provisioned root at the next boot.
    #[test]
    fn a_failed_floor_persist_keeps_the_ratchet_in_memory() {
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(2); // every persist fails
        assert!(registry.raise_minimum_protection(interos_pqc::ProtectionLevel::Hybrid));
        assert_eq!(
            registry.minimum_protection(),
            interos_pqc::ProtectionLevel::Hybrid,
            "a failed journal commit must not roll the ratchet back out of memory"
        );
    }

    /// The boot-time re-assert raises the Hybrid floor on a device whose
    /// trust store holds a provisioned post-quantum root: the crash window
    /// between the kind-11 root commit and the registry floor commit closes
    /// at the next boot, and a device provisioned before the floor existed
    /// converges on the same boot, because the durable root is the evidence
    /// the owner's act happened.
    #[test]
    fn the_boot_reassert_raises_the_floor_from_a_provisioned_pq_root() {
        // WHY the OTA mutex: the test reads and writes the global trust
        // store, and the OTA admission tests read the same state. The grant
        // is temporary and the cleanup runs before the assertions that could
        // fail, so a failure here cannot poison later tests.
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        use interos_pqc::{mldsa::ml_dsa_65_keygen, SignatureAlgorithm};
        let (pq_pk, _) = ml_dsa_65_keygen(&[0xA9u8; 32]).expect("ML-DSA-65 key generation");
        let pq_key_id = {
            use crate::package::revocation::pq_key_id;
            pq_key_id(pq_pk.as_slice())
        };

        {
            let mut reg = crate::package::revocation::REVOCATION_REGISTRY.lock();
            reg.grant_pq_trust_root(true, SignatureAlgorithm::MlDsa65, pq_pk.as_slice(), "floor-reassert-test")
                .expect("the post-quantum trust store has room");
        }

        let mut registry = PackageRegistry::new();
        registry.seed_with_status(RegistryRestoreStatus::Absent);
        // WHY the re-assert is called explicitly: the boot sequence calls it
        // after seeding (see `kernel/src/main.rs`); `seed` itself stays a
        // pure restore.
        registry.reassert_provisioned_floor();
        let floor = registry.minimum_protection();

        {
            let mut reg = crate::package::revocation::REVOCATION_REGISTRY.lock();
            reg.trusted_update_pq_keys.remove(&pq_key_id);
        }

        assert_eq!(
            floor,
            interos_pqc::ProtectionLevel::Hybrid,
            "a device with a provisioned post-quantum root must not boot with a classical floor"
        );

        // And the control: a device with no provisioned root keeps its
        // classical floor -- the re-assert grants nothing on its own.
        let mut unprovisioned = PackageRegistry::new();
        unprovisioned.seed_with_status(RegistryRestoreStatus::Absent);
        unprovisioned.reassert_provisioned_floor();
        assert_eq!(
            unprovisioned.minimum_protection(),
            interos_pqc::ProtectionLevel::ClassicalOnly,
            "an un-provisioned device must keep the classical floor"
        );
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

    /// A crash between the stage commit and the activation commit must not
    /// destroy the last known-good install. Staging replaces the single per-id
    /// record, so without a preserved snapshot the device would reboot onto a
    /// stranded candidate with no launchable record. The previous-active
    /// snapshot lets `seed()` restore the replaced Active record.
    #[test]
    fn a_crash_between_stage_and_activation_restores_the_last_known_good_install() {
        let signer = [0xC1u8; 32];
        let _trust = TrustedKeyGuard::new(signer, "com.example.crash_window");
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x37u8; 32])));

        // Boot 1: install v1 and leave it Active.
        {
            let mut boot1 = registry_with_journal(&journal);
            boot1.seed();
            let mut v1 = manifest_for("com.example.crash_window", signer);
            v1.payload_digest = [0xA1u8; 32];
            boot1.stage_verified(&v1).expect("v1 stages");
            boot1.activate("com.example.crash_window").expect("v1 activates");
            assert!(boot1.launch_allowed("com.example.crash_window", (1, 0, 0)));
        }

        // Boot 2: stage v2 but crash before activation. The stage commit is the
        // last durable write; v1's Active record is replaced by the candidate.
        {
            let mut boot2 = registry_with_journal(&journal);
            boot2.seed();
            let mut v2 = manifest_for("com.example.crash_window", signer);
            v2.version = (2, 0, 0);
            v2.payload_digest = [0xB2u8; 32];
            boot2.stage_verified(&v2).expect("v2 stages");
            assert!(
                boot2.entries().iter().any(|e| e.package_id == "com.example.crash_window"
                    && matches!(e.state, PackageState::Staged)),
                "v2 must be the staged candidate before the crash"
            );
            // No activation: this is the crash window.
        }

        // Boot 3: the device reboots onto the journal written by the stage
        // commit. The candidate never activated, so the last known-good v1
        // Active record must be restored, not lost.
        {
            let mut boot3 = registry_with_journal(&journal);
            boot3.seed();
            let entry = boot3
                .entries()
                .iter()
                .find(|e| e.package_id == "com.example.crash_window")
                .expect("the package id must still have a record after the crash");
            assert_eq!(entry.version, (1, 0, 0), "the last known-good version must survive");
            assert_eq!(
                entry.state,
                PackageState::Active,
                "the restored record must be Active, not a stranded candidate"
            );
            assert_eq!(entry.code_digest, [0xA1u8; 32]);
            assert!(boot3.launch_allowed("com.example.crash_window", (1, 0, 0)));
        }
    }

    /// WHY these four exist together: the APK update path commits the registry
    /// record before the payload, so a power loss in that window leaves an
    /// Active record the store cannot match. The boot reconcile must turn each
    /// such ghost into a truthful RolledBack state without ever touching a
    /// record that is already consistent, and without reaching for the RAPP
    /// records that use a different launch verification.
    ///
    /// An APK update ghost -- the record references a new digest while the store
    /// still holds the previous generation's payload -- is demoted, so the
    /// device does not boot onto a record that reads as installed but cannot run.
    #[test]
    fn apk_update_ghost_is_demoted_to_rolled_back() {
        let signer = [0xE5u8; 32];
        let _trust = TrustedKeyGuard::new(signer, "com.example.apk_ghost_update");
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x39u8; 32])));
        let mut registry = registry_with_journal(&journal);
        registry.seed();

        let id = "com.example.apk_ghost_update";
        let old_bytes = b"apk-old-payload".to_vec();
        let old_digest = crate::crypto::Sha256::digest(&old_bytes);
        let new_bytes = b"apk-new-payload".to_vec();
        let new_digest = crate::crypto::Sha256::digest(&new_bytes);

        // A successful v1 install: the record is Active and the payload is stored.
        registry
            .register_verified_apk(id, (1, 0, 0), 1, 21, 34, old_digest, signer)
            .expect("v1 registers");
        let mut store = crate::package::store::PackageBlobStore::new();
        store.set_persist_for_test(1);
        store.put_verified(id, (1, 0, 0), old_digest, &old_bytes).expect("v1 payload stored");

        // The update to v2 commits the Active record for the new digest but
        // crashes before the v2 payload is stored, so the store still holds v1.
        registry
            .register_verified_apk(id, (2, 0, 0), 2, 21, 34, new_digest, signer)
            .expect("v2 registers");
        assert!(
            registry
                .entries()
                .iter()
                .any(|e| e.package_id == id && e.code_digest == new_digest && matches!(e.state, PackageState::Active)),
            "the v2 record is Active and references the unstored payload before reconcile"
        );

        registry.reconcile_installed_records_with_store(&store);

        let entry = registry.entries().iter().find(|e| e.package_id == id).expect("record present");
        assert!(matches!(entry.state, PackageState::RolledBack), "the update ghost is demoted, not left as a misleading Active record");
        assert_eq!(entry.version, (2, 0, 0), "the demoted record keeps its version so the floor is intact");
        assert!(!registry.launch_allowed(id, (2, 0, 0)), "a demoted record is not launchable");
    }

    /// A first-install ghost -- the record committed Active but the payload
    /// never landed -- is demoted to RolledBack, never deleted, so the version
    /// floor survives and re-install stays bounded.
    #[test]
    fn apk_first_install_ghost_is_demoted_to_rolled_back() {
        let signer = [0xE6u8; 32];
        let _trust = TrustedKeyGuard::new(signer, "com.example.apk_ghost_first");
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x40u8; 32])));
        let mut registry = registry_with_journal(&journal);
        registry.seed();

        let id = "com.example.apk_ghost_first";
        let new_bytes = b"apk-new-payload".to_vec();
        let new_digest = crate::crypto::Sha256::digest(&new_bytes);
        registry
            .register_verified_apk(id, (1, 0, 0), 1, 21, 34, new_digest, signer)
            .expect("registers");
        // The payload is never stored: the store holds nothing for this id.
        let store = crate::package::store::PackageBlobStore::new();

        registry.reconcile_installed_records_with_store(&store);

        let entry = registry.entries().iter().find(|e| e.package_id == id).expect("record present");
        assert!(matches!(entry.state, PackageState::RolledBack), "a ghost with no payload is demoted, not deleted");
        assert_eq!(entry.version, (1, 0, 0), "the version survives the demotion so the floor is intact");
        assert!(!registry.launch_allowed(id, (1, 0, 0)), "a demoted record is not launchable");
    }

    /// A record whose stored payload matches is left exactly as it is, and a
    /// second reconcile changes nothing (idempotent) -- the common case on every
    /// healthy boot must be a no-op.
    #[test]
    fn reconcile_leaves_a_matching_apk_record_untouched_and_is_idempotent() {
        let signer = [0xE7u8; 32];
        let _trust = TrustedKeyGuard::new(signer, "com.example.apk_valid");
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x41u8; 32])));
        let mut registry = registry_with_journal(&journal);
        registry.seed();

        let id = "com.example.apk_valid";
        let bytes = b"apk-payload".to_vec();
        let digest = crate::crypto::Sha256::digest(&bytes);
        registry
            .register_verified_apk(id, (1, 0, 0), 1, 21, 34, digest, signer)
            .expect("registers");
        let mut store = crate::package::store::PackageBlobStore::new();
        store.set_persist_for_test(1);
        store.put_verified(id, (1, 0, 0), digest, &bytes).expect("payload stored");

        registry.reconcile_installed_records_with_store(&store);
        registry.reconcile_installed_records_with_store(&store);

        let entry = registry.entries().iter().find(|e| e.package_id == id).expect("record present");
        assert!(matches!(entry.state, PackageState::Active), "a record whose payload matches stays Active");
        assert_eq!(entry.code_digest, digest, "a healthy record is never rewritten");
        assert!(registry.launch_allowed(id, (1, 0, 0)), "a healthy record stays launchable");
    }

    /// The APK pass is scoped to Active AndroidApk records: a NativeRapp record
    /// with no matching payload is left alone by *that* pass, because a RAPP
    /// record only turns Active after its payload is stored and its launch path
    /// verifies the blob by parsing it, not by a bare digest comparison. The
    /// Staged NativeRapp crash window is covered by the separate boot pass
    /// `reconcile_staged_native_rapp_records`, tested below.
    #[test]
    fn reconcile_ignores_native_rapp_records() {
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x42u8; 32])));
        let mut registry = registry_with_journal(&journal);
        registry.seed();
        registry.insert_active_for_test("com.example.rapp_untouched", (1, 0, 0));
        // The store holds nothing for this id, but the record is a NativeRapp
        // and is Active, so the APK pass must not demote it.
        let store = crate::package::store::PackageBlobStore::new();

        registry.reconcile_installed_records_with_store(&store);

        let entry = registry
            .entries()
            .iter()
            .find(|e| e.package_id == "com.example.rapp_untouched")
            .expect("record present");
        assert!(matches!(entry.state, PackageState::Active), "a NativeRapp record is never demoted by the APK reconcile");
    }

    impl PackageRegistry {
        /// Test-only helper: inserts a NativeRapp record in the given state with
        /// an explicit code digest and signer, so a reconcile test can build a
        /// record whose digest binds a specific stored blob without depending on
        /// the journal-bound staging path on a host machine.
        fn insert_rapp_record_for_test(
            &mut self,
            package_id: &str,
            version: (u16, u16, u16),
            state: PackageState,
            code_digest: [u8; 32],
            signer: [u8; 32],
        ) {
            self.entries.retain(|e| e.package_id != package_id);
            let uid = 1000 + (self.entries.len() as u32);
            self.entries.push(PackageEntry {
                package_id: package_id.to_string(),
                generation: 1,
                state,
                version,
                kind: PackageKind::NativeRapp,
                app_uid: uid,
                code_digest,
                version_code: 1,
                min_sdk: 0,
                target_sdk: 0,
                signer_identity: signer,
                principal_id: uid as u64,
                protection: interos_pqc::ProtectionLevel::ClassicalOnly,
                capabilities: alloc::vec::Vec::new(),
                intents: alloc::vec::Vec::new(),
            });
        }
    }

    /// A Staged NativeRapp ghost with no binding payload in the store is demoted
    /// to RolledBack by the boot pass, never deleted: the version floor stamped
    /// on the stage survives the demotion and the record is not launchable.
    #[test]
    fn staged_native_rapp_ghost_without_payload_is_demoted() {
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x43u8; 32])));
        let mut registry = registry_with_journal(&journal);
        registry.seed();
        let id = "com.example.rapp_staged_ghost";
        let signer = [0xE8u8; 32];
        let digest = crate::crypto::Sha256::digest(b"ghost-payload");
        registry.insert_rapp_record_for_test(id, (1, 0, 0), PackageState::Staged, digest, signer);
        // The stage commit stamps the floor in production; seed it here so the
        // test also asserts the floor survives the demotion.
        registry.record_version_floor(id, (1, 0, 0));
        let store = crate::package::store::PackageBlobStore::new();

        registry.reconcile_staged_native_rapp_records(&store);

        let entry = registry.entries().iter().find(|e| e.package_id == id).expect("record present");
        assert!(matches!(entry.state, PackageState::RolledBack), "a staged RAPP with no binding payload is demoted, not left as a pending install");
        assert_eq!(entry.version, (1, 0, 0), "the demoted record keeps its version");
        assert_eq!(registry.floor_version(id), Some((1, 0, 0)), "the version floor stamped by the stage survives the demotion");
        assert!(!registry.launch_allowed(id, (1, 0, 0)), "a demoted record is not launchable");
    }

    /// A Staged NativeRapp whose stored payload parses and binds to the record
    /// (same id, version, publisher and inner payload digest) is left pending:
    /// not demoted, not promoted. It stays unlaunchable until an explicit
    /// activation, which re-reads the revocation list.
    #[test]
    fn staged_native_rapp_with_binding_payload_is_left_pending() {
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x44u8; 32])));
        let mut registry = registry_with_journal(&journal);
        registry.seed();
        let id = "com.example.rapp_staged_complete";
        let payload = b"\x7fELF_USER_BINARY_SAMPLE";
        let (container, publisher) = crate::package::rapp::signed_test_container(id, (1, 0, 0), payload, 0x5A);
        let _trusted = TrustedKeyGuard::new(publisher, "rapp_reconcile_pending");
        let manifest = crate::package::parse_rapp(&container).expect("test container parses");
        registry.insert_rapp_record_for_test(id, (1, 0, 0), PackageState::Staged, manifest.payload_digest, manifest.publisher_key);
        let mut store = crate::package::store::PackageBlobStore::new();
        store.insert_for_test(id, (1, 0, 0), &container);

        registry.reconcile_staged_native_rapp_records(&store);

        let entry = registry.entries().iter().find(|e| e.package_id == id).expect("record present");
        assert!(matches!(entry.state, PackageState::Staged), "a binding staged candidate stays pending, not Active and not demoted");
        assert_eq!(entry.code_digest, manifest.payload_digest, "the pending record is never rewritten");
        assert!(!registry.launch_allowed(id, (1, 0, 0)), "a pending candidate is not launchable until explicitly activated");
    }

    /// An update staged at v2 after a crash before its put leaves the store
    /// holding a container for a different payload: it does not bind to the
    /// staged record, so the Staged v2 ghost is demoted while the stored
    /// container stays intact for the reinstall.
    #[test]
    fn staged_native_rapp_with_stale_payload_is_demoted() {
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x45u8; 32])));
        let mut registry = registry_with_journal(&journal);
        registry.seed();
        let id = "com.example.rapp_staged_update";
        // Both containers share the fixed test publisher, so the only difference
        // is the payload digest: the record is v2, the store holds v1.
        let (stale_container, stale_publisher) = crate::package::rapp::signed_test_container(id, (1, 0, 0), b"\x7fELF_STALE_V1_PAYLOAD", 0x5B);
        let (staged_container, staged_publisher) = crate::package::rapp::signed_test_container(id, (2, 0, 0), b"\x7fELF_STAGED_V2_PAYLOAD", 0x5B);
        let _trusted_stale = TrustedKeyGuard::new(stale_publisher, "rapp_reconcile_stale");
        let _trusted_staged = TrustedKeyGuard::new(staged_publisher, "rapp_reconcile_staged");
        let staged_manifest = crate::package::parse_rapp(&staged_container).expect("staged container parses");
        registry.insert_rapp_record_for_test(id, (2, 0, 0), PackageState::Staged, staged_manifest.payload_digest, staged_manifest.publisher_key);
        let mut store = crate::package::store::PackageBlobStore::new();
        store.insert_for_test(id, (1, 0, 0), &stale_container);

        registry.reconcile_staged_native_rapp_records(&store);

        let entry = registry.entries().iter().find(|e| e.package_id == id).expect("record present");
        assert!(matches!(entry.state, PackageState::RolledBack), "a staged v2 ghost against a non-binding stale payload is demoted");
        assert_eq!(entry.version, (2, 0, 0), "the demoted candidate keeps its version and floor");
        let stored = store.get(id).expect("the stale container stays in the store for the reinstall");
        assert!(stored.read_all_verified().is_ok(), "the stored payload is left intact");
    }

    /// The pending path is idempotent and does not bump the generation: a second
    /// run over a binding record changes nothing, mirroring the APK idempotency
    /// test for the RAPP pass.
    #[test]
    fn staged_rapp_reconcile_is_idempotent_and_keeps_generation() {
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x46u8; 32])));
        let mut registry = registry_with_journal(&journal);
        registry.seed();
        let id = "com.example.rapp_idempotent";
        let payload = b"\x7fELF_IDEMPOTENT_PAYLOAD";
        let (container, publisher) = crate::package::rapp::signed_test_container(id, (1, 0, 0), payload, 0x5C);
        let _trusted = TrustedKeyGuard::new(publisher, "rapp_idempotent");
        let manifest = crate::package::parse_rapp(&container).expect("container parses");
        registry.insert_rapp_record_for_test(id, (1, 0, 0), PackageState::Staged, manifest.payload_digest, manifest.publisher_key);
        registry.record_version_floor(id, (1, 0, 0));
        let mut store = crate::package::store::PackageBlobStore::new();
        store.insert_for_test(id, (1, 0, 0), &container);
        let generation_before = {
            registry
                .entries()
                .iter()
                .find(|e| e.package_id == id)
                .expect("record present")
                .generation
        };

        registry.reconcile_staged_native_rapp_records(&store);
        registry.reconcile_staged_native_rapp_records(&store);

        let entry = registry.entries().iter().find(|e| e.package_id == id).expect("record present");
        assert!(matches!(entry.state, PackageState::Staged), "a binding record stays pending across repeated reconciles");
        assert_eq!(entry.generation, generation_before, "reconciliation does not bump the generation");
        assert_eq!(registry.floor_version(id), Some((1, 0, 0)), "the floor is intact");
        assert!(!registry.launch_allowed(id, (1, 0, 0)), "still not launchable while pending");
    }

    /// A store blob that is well-formed and trusted but signed by a DIFFERENT
    /// publisher than the record binds to the same id/version/payload is still
    /// rejected: the publisher conjunct is isolated (digest and version match,
    /// only the publisher differs).
    #[test]
    fn staged_rapp_publisher_mismatch_is_demoted() {
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x47u8; 32])));
        let mut registry = registry_with_journal(&journal);
        registry.seed();
        let id = "com.example.rapp_publisher_mismatch";
        let payload = b"\x7fELF_SAME_PAYLOAD_DIFFERENT_SIGNER";
        // Record signed by publisher P (seed 0x5D)...
        let (record_container, publisher_p) = crate::package::rapp::signed_test_container(id, (1, 0, 0), payload, 0x5D);
        // ...while the store holds the same id/version/payload signed by publisher
        // Q (seed 0x5E): same digest, different signer.
        let (store_container, publisher_q) = crate::package::rapp::signed_test_container(id, (1, 0, 0), payload, 0x5E);
        // Grant both before parsing the record container (parse_rapp requires the
        // publisher to be trusted at parse time).
        let _trusted_p = TrustedKeyGuard::new(publisher_p, "rapp_publisher_p");
        let _trusted_q = TrustedKeyGuard::new(publisher_q, "rapp_publisher_q");
        let record_manifest = crate::package::parse_rapp(&record_container).expect("record container parses");
        registry.insert_rapp_record_for_test(
            id,
            (1, 0, 0),
            PackageState::Staged,
            record_manifest.payload_digest,
            record_manifest.publisher_key,
        );
        let mut store = crate::package::store::PackageBlobStore::new();
        store.insert_for_test(id, (1, 0, 0), &store_container);

        registry.reconcile_staged_native_rapp_records(&store);

        let entry = registry.entries().iter().find(|e| e.package_id == id).expect("record present");
        assert!(matches!(entry.state, PackageState::RolledBack), "a blob from a different publisher does not bind and is demoted");
    }

    /// A digest mismatch at the SAME version is isolated: the record and the
    /// stored container share id, version and publisher, so only the payload
    /// digest differs and that alone drives the demotion.
    #[test]
    fn staged_rapp_digest_mismatch_at_equal_version_is_demoted() {
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x48u8; 32])));
        let mut registry = registry_with_journal(&journal);
        registry.seed();
        let id = "com.example.rapp_digest_equal_version";
        let publisher_seed = 0x5F;
        // Record holds payload A, store holds payload B, both version 2.0.0 and
        // the same publisher, so the only difference is the payload digest.
        let (record_container, publisher) = crate::package::rapp::signed_test_container(id, (2, 0, 0), b"\x7fELF_PAYLOAD_A", publisher_seed);
        let _trusted = TrustedKeyGuard::new(publisher, "rapp_digest_equal_version");
        let record_manifest = crate::package::parse_rapp(&record_container).expect("record container parses");
        registry.insert_rapp_record_for_test(
            id,
            (2, 0, 0),
            PackageState::Staged,
            record_manifest.payload_digest,
            record_manifest.publisher_key,
        );
        let (store_container, _) = crate::package::rapp::signed_test_container(id, (2, 0, 0), b"\x7fELF_PAYLOAD_B", publisher_seed);
        let mut store = crate::package::store::PackageBlobStore::new();
        store.insert_for_test(id, (2, 0, 0), &store_container);

        registry.reconcile_staged_native_rapp_records(&store);

        let entry = registry.entries().iter().find(|e| e.package_id == id).expect("record present");
        assert!(matches!(entry.state, PackageState::RolledBack), "a digest mismatch at equal version is demoted");
    }

    /// A stored blob that is readable but not a parseable RAPP container is
    /// unbound and demoted; no trust is required because parsing fails first.
    #[test]
    fn staged_rapp_unparseable_blob_is_demoted() {
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x49u8; 32])));
        let mut registry = registry_with_journal(&journal);
        registry.seed();
        let id = "com.example.rapp_unparseable";
        registry.insert_rapp_record_for_test(id, (1, 0, 0), PackageState::Staged, crate::crypto::Sha256::digest(b"record-payload"), [0xEEu8; 32]);
        let mut store = crate::package::store::PackageBlobStore::new();
        store.insert_for_test(id, (1, 0, 0), b"this is not a rapp container");

        registry.reconcile_staged_native_rapp_records(&store);

        let entry = registry.entries().iter().find(|e| e.package_id == id).expect("record present");
        assert!(matches!(entry.state, PackageState::RolledBack), "an unparseable stored blob is demoted");
    }

    /// The new pass is Staged-only: an Active NativeRapp record is left exactly
    /// as it is, pinning the intentional scope that complements the APK-pass
    /// test (which likewise leaves Active RAPPs alone).
    #[test]
    fn active_rapp_is_untouched_by_staged_pass() {
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x4Au8; 32])));
        let mut registry = registry_with_journal(&journal);
        registry.seed();
        let id = "com.example.rapp_active_untouched";
        registry.insert_rapp_record_for_test(id, (1, 0, 0), PackageState::Active, crate::crypto::Sha256::digest(b"active-payload"), [0xEDu8; 32]);
        let store = crate::package::store::PackageBlobStore::new();

        registry.reconcile_staged_native_rapp_records(&store);

        let entry = registry.entries().iter().find(|e| e.package_id == id).expect("record present");
        assert!(matches!(entry.state, PackageState::Active), "the Staged-only pass never demotes an Active record");
    }

    /// The demotion is durable: after demoting a Staged ghost, encoding the
    /// registry and restoring it into a fresh registry (the boot restore
    /// mechanism) still shows the record RolledBack and unlaunchable. This is
    /// the persistence half of the boot-recovery guarantee that the in-memory
    /// demotion tests do not cover.
    #[test]
    fn demoted_staged_rapp_survives_restore_round_trip() {
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x4Bu8; 32])));
        let mut registry = registry_with_journal(&journal);
        registry.seed();
        let id = "com.example.rapp_durable_ghost";
        registry.insert_rapp_record_for_test(id, (1, 0, 0), PackageState::Staged, crate::crypto::Sha256::digest(b"durable-payload"), [0xECu8; 32]);
        registry.record_version_floor(id, (1, 0, 0));
        let store = crate::package::store::PackageBlobStore::new();

        registry.reconcile_staged_native_rapp_records(&store);
        assert!(
            matches!(
                registry.entries().iter().find(|e| e.package_id == id).expect("record present").state,
                PackageState::RolledBack
            ),
            "precondition: the ghost is demoted before the round-trip"
        );

        let mut buf = [0u8; 8192];
        let len = registry.encode(&mut buf).expect("registry encodes");
        let mut restored = PackageRegistry::new();
        assert!(restored.restore_from_image(&buf[..len]), "the encoded registry restores");

        let entry = restored.entries().iter().find(|e| e.package_id == id).expect("record present after restore");
        assert!(matches!(entry.state, PackageState::RolledBack), "the demotion survives the restore round-trip");
        assert_eq!(entry.version, (1, 0, 0), "the demoted record keeps its version across restore");
        assert!(!restored.launch_allowed(id, (1, 0, 0)), "the restored demoted record is not launchable");
    }

    /// A corrupted image whose previous-active tag is the final byte must be
    /// refused, not panic. The section is a tag byte plus a count byte; a tag
    /// with no count byte after it is truncated, and reading that count would
    /// index past the buffer on the boot path. The restore must fail closed.
    #[test]
    fn restore_refuses_a_truncated_previous_active_section_without_panicking() {
        let mut reg = PackageRegistry::new();
        reg.insert_active_for_test("com.example.trunc_probe", (1, 0, 0));
        let mut buf = [0u8; 8192];
        let len = reg.encode(&mut buf).expect("test registry must encode");
        // Append the previous-active tag as the very last byte: the section is
        // present but its count byte is missing.
        let mut truncated = buf[..len].to_vec();
        truncated.push(PREVIOUS_ACTIVE_SECTION_TAG);
        let mut restored = PackageRegistry::new();
        assert!(
            !restored.restore_from_image(&truncated),
            "a truncated previous-active section must be refused as corrupt"
        );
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
            let len = boot1.encode(&mut buf).expect("test registry must encode");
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
        let len = classical_reg.encode(&mut buf).expect("test registry must encode");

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
            capabilities: Vec::new(),
            intents: Vec::new(),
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

    /// An update may keep or shrink the installed capability set, never add to it.
    ///
    /// WHY the refusal must leave the installed record untouched: staging an
    /// update overwrites the single record for the id, so a refused expansion
    /// that had already replaced the record would leave the device running a
    /// description of the refused version while the old one is still what was
    /// granted. The old version, digest, state and authority must all survive.
    #[test]
    fn update_refuses_added_capability_and_preserves_installed_state() {
        let signer = [0xC1u8; 32];
        let _trust = TrustedKeyGuard::new(signer, "com.example.caps");
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);

        let mut v1 = manifest_for("com.example.caps", signer);
        v1.capabilities = alloc::vec![9, 15];
        v1.payload_digest = [0x10u8; 32];
        registry.stage_verified(&v1).expect("v1 with capabilities stages");
        registry.activate("com.example.caps").expect("v1 activates");
        let installed = registry
            .entries()
            .iter()
            .find(|e| e.package_id == "com.example.caps")
            .unwrap();
        assert_eq!(installed.capabilities, alloc::vec![9, 15]);
        assert_eq!(installed.state, PackageState::Active);
        assert!(registry.launch_allowed("com.example.caps", (1, 0, 0)));

        // Adding a capability the installed version did not declare is refused.
        let mut v2_expand = manifest_for("com.example.caps", signer);
        v2_expand.version = (2, 0, 0);
        v2_expand.capabilities = alloc::vec![9, 15, 10];
        v2_expand.payload_digest = [0x20u8; 32];
        assert_eq!(
            registry.stage_verified(&v2_expand).unwrap_err(),
            RegistryRefusal::AuthorityExpansion
        );
        // The refused update leaves the old entry, its active state, its digest
        // and its recorded authority exactly as they were.
        let after_refusal = registry
            .entries()
            .iter()
            .find(|e| e.package_id == "com.example.caps")
            .unwrap();
        assert_eq!(after_refusal.version, (1, 0, 0));
        assert_eq!(after_refusal.state, PackageState::Active);
        assert_eq!(after_refusal.code_digest, [0x10u8; 32]);
        assert_eq!(after_refusal.capabilities, alloc::vec![9, 15]);
        assert!(registry.launch_allowed("com.example.caps", (1, 0, 0)));

        // An equal set (order and duplicates are not authority) still stages.
        let mut v2_equal = manifest_for("com.example.caps", signer);
        v2_equal.version = (2, 0, 0);
        v2_equal.capabilities = alloc::vec![15, 9, 9];
        v2_equal.payload_digest = [0x20u8; 32];
        registry.stage_verified(&v2_equal).expect("equal capability set stages");
        registry.activate("com.example.caps").expect("v2 activates");
        assert_eq!(registry.entries()[0].capabilities, alloc::vec![9, 15]);

        // A strict subset is allowed and becomes the new recorded authority.
        let mut v3_subset = manifest_for("com.example.caps", signer);
        v3_subset.version = (3, 0, 0);
        v3_subset.capabilities = alloc::vec![9];
        v3_subset.payload_digest = [0x30u8; 32];
        registry.stage_verified(&v3_subset).expect("strict subset stages");
        registry.activate("com.example.caps").expect("v3 activates");
        assert_eq!(registry.entries()[0].capabilities, alloc::vec![9]);
    }

    /// Re-staging the exact same version and digest stays an idempotent no-op,
    /// while a same-version manifest that widens authority is refused.
    #[test]
    fn same_version_same_digest_restage_is_idempotent_but_widening_is_refused() {
        let signer = [0xC2u8; 32];
        let _trust = TrustedKeyGuard::new(signer, "com.example.idempotent");
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);

        let mut v1 = manifest_for("com.example.idempotent", signer);
        v1.capabilities = alloc::vec![9];
        v1.intents = alloc::vec![IntentDeclaration::new(IntentKind::Mime, "image/png")];
        v1.payload_digest = [0x41u8; 32];
        assert!(registry.stage_verified(&v1).is_ok());
        assert!(registry.stage_verified(&v1).is_ok(), "same version + digest re-stage is idempotent");
        registry.activate("com.example.idempotent").unwrap();
        assert!(registry.stage_verified(&v1).is_ok(), "same version + digest over Active is idempotent");
        assert!(registry.launch_allowed("com.example.idempotent", (1, 0, 0)));

        let mut widened = v1.clone();
        widened.capabilities = alloc::vec![9, 10];
        assert_eq!(
            registry.stage_verified(&widened).unwrap_err(),
            RegistryRefusal::AuthorityExpansion
        );
        let entry = registry
            .entries()
            .iter()
            .find(|e| e.package_id == "com.example.idempotent")
            .unwrap();
        assert_eq!(entry.capabilities, alloc::vec![9]);
        assert_eq!(entry.state, PackageState::Active);
    }

    /// Intent handlers follow the same subset rule as capabilities: adding a
    /// handler or retargeting a kind to a value not installed before is refused.
    #[test]
    fn update_refuses_added_or_retargeted_intent_and_accepts_equal_or_subset_intents() {
        let signer = [0xC3u8; 32];
        let _trust = TrustedKeyGuard::new(signer, "com.example.intents");
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);

        let png = IntentDeclaration::new(IntentKind::Mime, "image/png");
        let https = IntentDeclaration::new(IntentKind::Scheme, "https");
        let wallpaper = IntentDeclaration::new(IntentKind::Action, "org.interos.action.set_wallpaper");

        let mut v1 = manifest_for("com.example.intents", signer);
        v1.intents = alloc::vec![png.clone(), https.clone()];
        v1.payload_digest = [0x51u8; 32];
        registry.stage_verified(&v1).expect("v1 intents stage");
        registry.activate("com.example.intents").expect("v1 activates");
        assert_eq!(
            registry.entries()[0].intents,
            alloc::vec![png.clone(), https.clone()]
        );

        // Adding a handler that was not installed before is refused.
        let mut v2_add = manifest_for("com.example.intents", signer);
        v2_add.version = (2, 0, 0);
        v2_add.intents = alloc::vec![png.clone(), https.clone(), wallpaper.clone()];
        v2_add.payload_digest = [0x52u8; 32];
        assert_eq!(
            registry.stage_verified(&v2_add).unwrap_err(),
            RegistryRefusal::AuthorityExpansion
        );
        let entry = registry
            .entries()
            .iter()
            .find(|e| e.package_id == "com.example.intents")
            .unwrap();
        assert_eq!(entry.version, (1, 0, 0));
        assert_eq!(entry.state, PackageState::Active);
        assert_eq!(entry.intents, alloc::vec![png.clone(), https.clone()]);

        // Changing what an existing kind resolves to is also an expansion.
        let mut v2_retarget = manifest_for("com.example.intents", signer);
        v2_retarget.version = (2, 0, 0);
        v2_retarget.intents = alloc::vec![
            png.clone(),
            IntentDeclaration::new(IntentKind::Scheme, "http"),
        ];
        v2_retarget.payload_digest = [0x52u8; 32];
        assert_eq!(
            registry.stage_verified(&v2_retarget).unwrap_err(),
            RegistryRefusal::AuthorityExpansion
        );

        // An equal set (in another order, with a duplicate) still stages.
        let mut v2_equal = manifest_for("com.example.intents", signer);
        v2_equal.version = (2, 0, 0);
        v2_equal.intents = alloc::vec![https.clone(), png.clone(), https.clone()];
        v2_equal.payload_digest = [0x53u8; 32];
        registry.stage_verified(&v2_equal).expect("equal intent set stages");
        registry.activate("com.example.intents").expect("v2 activates");
        assert_eq!(
            registry.entries()[0].intents,
            alloc::vec![png.clone(), https.clone()]
        );

        // A strict subset is allowed.
        let mut v3_subset = manifest_for("com.example.intents", signer);
        v3_subset.version = (3, 0, 0);
        v3_subset.intents = alloc::vec![png.clone()];
        v3_subset.payload_digest = [0x54u8; 32];
        registry.stage_verified(&v3_subset).expect("intent subset stages");
        registry.activate("com.example.intents").expect("v3 activates");
        assert_eq!(registry.entries()[0].intents, alloc::vec![png]);
    }

    /// The anti-rollback downgrade refusal is unchanged by the authority rule,
    /// even when the older manifest also shrinks the capability set.
    #[test]
    fn downgrade_is_still_refused_even_with_smaller_authority() {
        let signer = [0xC4u8; 32];
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);

        let mut v2 = manifest_for("com.example.downgrade", signer);
        v2.version = (2, 0, 0);
        v2.capabilities = alloc::vec![9, 15];
        v2.payload_digest = [0x61u8; 32];
        registry.stage_verified(&v2).expect("v2 stages");
        registry.activate("com.example.downgrade").expect("v2 activates");

        let mut v1 = manifest_for("com.example.downgrade", signer);
        v1.version = (1, 9, 0);
        v1.capabilities = alloc::vec![9];
        v1.payload_digest = [0x60u8; 32];
        assert_eq!(
            registry.stage_verified(&v1).unwrap_err(),
            RegistryRefusal::VersionRejected
        );
        assert_eq!(registry.entries()[0].version, (2, 0, 0));
        assert_eq!(registry.entries()[0].capabilities, alloc::vec![9, 15]);
    }

    /// The recorded authority survives a registry image round trip, so the
    /// subset rule is not skipped or guessed after a reboot.
    #[test]
    fn recorded_authority_survives_restore_and_still_refuses_expansion() {
        let signer = [0xC5u8; 32];
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);
        let png = IntentDeclaration::new(IntentKind::Mime, "image/png");

        let mut v1 = manifest_for("com.example.persisted_authority", signer);
        v1.capabilities = alloc::vec![9];
        v1.intents = alloc::vec![png.clone()];
        v1.payload_digest = [0x71u8; 32];
        registry.stage_verified(&v1).expect("v1 stages");
        registry.activate("com.example.persisted_authority").expect("v1 activates");

        let mut buf = [0u8; 8192];
        let len = registry.encode(&mut buf).expect("registry must encode");
        assert_eq!(&buf[..4], b"PRG6");
        let mut restored = PackageRegistry::new();
        restored.persist_mode.set(1);
        assert!(restored.restore_from_image(&buf[..len]));
        let entry = restored
            .entries()
            .iter()
            .find(|e| e.package_id == "com.example.persisted_authority")
            .unwrap();
        assert_eq!(entry.capabilities, alloc::vec![9]);
        assert_eq!(entry.intents, alloc::vec![png.clone()]);

        let mut v2_expand = manifest_for("com.example.persisted_authority", signer);
        v2_expand.version = (2, 0, 0);
        v2_expand.capabilities = alloc::vec![9, 10];
        v2_expand.intents = alloc::vec![png];
        v2_expand.payload_digest = [0x72u8; 32];
        assert_eq!(
            restored.stage_verified(&v2_expand).unwrap_err(),
            RegistryRefusal::AuthorityExpansion
        );

        let mut v2_subset = manifest_for("com.example.persisted_authority", signer);
        v2_subset.version = (2, 0, 0);
        v2_subset.capabilities = alloc::vec![9];
        v2_subset.payload_digest = [0x72u8; 32];
        restored.stage_verified(&v2_subset).expect("subset update after restore stages");
    }

    /// First-party conflict identity is case- and surrounding-whitespace-insensitive.
    ///
    /// WHY: `Org.Interos.Settings` and `org.interos.settings ` are distinct
    /// valid identifiers by `is_valid_package_id`, but they read as the system
    /// package to a person. They must be refused with the existing first-party
    /// conflict error and leave no record behind.
    #[test]
    fn case_and_whitespace_variants_of_first_party_ids_are_refused() {
        let signer = [0xC6u8; 32];
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);

        for spelling in [
            "org.interos.settings",
            "Org.Interos.Settings",
            "ORG.INTEROS.SETTINGS",
            "org.interos.settings ",
            " org.interos.settings",
            " Org.Interos.Settings ",
        ] {
            assert!(
                crate::package::rapp::is_valid_package_id(spelling),
                "test precondition: {:?} must be a valid package id shape",
                spelling
            );
            let manifest = manifest_for(spelling, signer);
            assert_eq!(
                registry.stage_verified(&manifest).unwrap_err(),
                RegistryRefusal::FirstPartyConflict,
                "spelling {:?} must be refused as a first-party conflict",
                spelling
            );
        }
        assert!(
            registry.entries().is_empty(),
            "a refused first-party spelling must leave no record behind"
        );

        // The Android APK path applies the same conflict identity.
        let _trust = TrustedKeyGuard::new(signer, "com.example.first_party_case_apk");
        let digest = crate::crypto::Sha256::digest(b"first-party-case-apk");
        for spelling in ["Org.Interos.Settings", "org.interos.settings "] {
            assert_eq!(
                registry
                    .register_verified_apk(spelling, (1, 0, 0), 1, 21, 34, digest, signer)
                    .unwrap_err(),
                RegistryRefusal::FirstPartyConflict,
                "APK spelling {:?} must be refused as a first-party conflict",
                spelling
            );
        }
        assert!(registry.entries().is_empty());
    }

    /// A first-party process name is as refused as the package id at install.
    ///
    /// WHY: a verified RAPP's task is named after its package id, and uninstall
    /// refuses while a task of that name is alive. A third-party package that
    /// installed under a built-in process name (`app_agent_store`, `launcher`,
    /// `compositor`) would be un-uninstallable — the Agent Store's own uninstaller
    /// runs as `app_agent_store` — and could hijack the built-in's launches while
    /// it lived. The install chokepoint must refuse these names exactly as it
    /// refuses the `org.interos.*` ids, without over-refusing near-miss
    /// third-party ids.
    #[test]
    fn first_party_process_names_are_refused_at_install() {
        let signer = [0xC7u8; 32];
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);

        // Every first-party process name is refused, with the same normalized
        // identity as the package id.
        for pkg in crate::package::FIRST_PARTY_PACKAGES.iter() {
            assert!(
                crate::package::rapp::is_valid_package_id(pkg.process_name),
                "test precondition: process name {:?} must be a valid id shape",
                pkg.process_name
            );
            let manifest = manifest_for(pkg.process_name, signer);
            assert_eq!(
                registry.stage_verified(&manifest).unwrap_err(),
                RegistryRefusal::FirstPartyConflict,
                "process name {:?} must be refused as a first-party conflict",
                pkg.process_name
            );
        }

        // The normalized case/whitespace identity applies to process names too.
        for spelling in ["App_Agent_Store", " APP_AGENT_STORE ", "LAUNCHER"] {
            let manifest = manifest_for(spelling, signer);
            assert_eq!(
                registry.stage_verified(&manifest).unwrap_err(),
                RegistryRefusal::FirstPartyConflict,
                "spelling {:?} must be refused as a first-party conflict",
                spelling
            );
        }
        assert!(
            registry.entries().is_empty(),
            "a refused process name must leave no record behind"
        );

        // A near-miss third-party id is not over-refused: it still installs.
        let control = manifest_for("app_storefront", signer);
        assert!(
            registry.stage_verified(&control).is_ok(),
            "a non-first-party id must still install"
        );

        // The Android APK path applies the same conflict identity.
        let _trust = TrustedKeyGuard::new(signer, "com.example.first_party_process_apk");
        let digest = crate::crypto::Sha256::digest(b"first-party-process-apk");
        assert_eq!(
            registry
                .register_verified_apk("app_agent_store", (1, 0, 0), 1, 21, 34, digest, signer)
                .unwrap_err(),
            RegistryRefusal::FirstPartyConflict,
            "APK under a first-party process name must be refused"
        );
    }

    /// Only the conflict identity is normalized: a non-first-party id that
    /// differs by case from another third-party id still installs as itself,
    /// and the stored identifier keeps its exact casing.
    #[test]
    fn non_first_party_case_variants_still_install_with_exact_ids() {
        let signer = [0xC7u8; 32];
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);

        let mut lower = manifest_for("com.example.caseapp", signer);
        lower.payload_digest = [0x81u8; 32];
        let mut upper = manifest_for("Com.Example.CaseApp", signer);
        upper.payload_digest = [0x82u8; 32];
        let mut spaced = manifest_for("com.example.caseapp ", signer);
        spaced.payload_digest = [0x83u8; 32];

        registry.stage_verified(&lower).expect("lower-case id installs");
        registry.stage_verified(&upper).expect("case-variant non-first-party id installs");
        registry.stage_verified(&spaced).expect("trailing-space non-first-party id installs");

        let ids: Vec<&str> = registry.entries().iter().map(|e| e.package_id.as_str()).collect();
        assert!(ids.contains(&"com.example.caseapp"));
        assert!(ids.contains(&"Com.Example.CaseApp"), "the stored id must keep its exact casing");
        assert!(ids.contains(&"com.example.caseapp "), "the stored id must keep its exact spacing");
    }

    // ---------------------------------------------------------------
    // F4: uninstall must not erase the anti-rollback floor
    // ---------------------------------------------------------------

    /// Builds a signed native RAPP manifest at a chosen version.
    fn versioned_manifest(package_id: &str, publisher_key: [u8; 32], version: (u16, u16, u16)) -> crate::package::RappManifest {
        let mut m = manifest_for(package_id, publisher_key);
        m.version = version;
        m.payload_digest = crate::crypto::Sha256::digest(package_id.as_bytes());
        m
    }

    /// v2 install -> uninstall -> v1 replay is refused with the floor refusal,
    /// the uninstalled app stays out of the active set, and no record or blob
    /// path is left for v1.
    ///
    /// WHY: uninstall removes the live record so the app is no longer
    /// launchable. A registry that forgot the version would then accept any
    /// signed version for the now-unknown identifier, including an old one
    /// replayed from storage. The floor is what turns "unknown id" into
    /// "this id has already been at v2".
    #[test]
    fn uninstall_retains_floor_and_refuses_replayed_older_version() {
        let signer = [0xD1u8; 32];
        let package_id = "com.example.floor_replay";
        let _trust = TrustedKeyGuard::new(signer, "com.example.floor_reuse");
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);

        let v2 = versioned_manifest(package_id, signer, (2, 0, 0));
        let v1 = versioned_manifest(package_id, signer, (1, 0, 0));

        registry.stage_verified(&v2).expect("v2 stages");
        registry.activate(package_id).expect("v2 activates");
        assert!(registry.launch_allowed(package_id, (2, 0, 0)));

        registry.uninstall(package_id).expect("v2 uninstalls");
        assert!(
            registry.entries().iter().all(|e| e.package_id != package_id),
            "uninstall must remove the app from the active/launchable set"
        );
        assert!(
            !registry.launch_allowed(package_id, (2, 0, 0)),
            "an uninstalled package must not remain launchable"
        );

        // The replayed older signed package must be refused, not installed.
        assert_eq!(
            registry.stage_verified(&v1).unwrap_err(),
            RegistryRefusal::FloorRetained,
            "a replayed version below the uninstalled floor must be refused"
        );
        // The refused replay must leave the old state intact: still uninstalled,
        // still nothing launchable.
        assert!(
            registry.entries().iter().all(|e| e.package_id != package_id),
            "a refused replay must leave no record behind"
        );
        assert!(
            !registry.launch_allowed(package_id, (1, 0, 0)),
            "a refused replay must not make the old version launchable"
        );
    }

    /// Uninstalling pushes the floor to the removed version; a newer install
    /// above the floor still works and is launchable.
    #[test]
    fn uninstall_floor_allows_reinstall_above_the_removed_version() {
        let signer = [0xD2u8; 32];
        let package_id = "com.example.floor_higher";
        let _trust = TrustedKeyGuard::new(signer, "com.example.floor_higher");
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);

        let v2 = versioned_manifest(package_id, signer, (2, 0, 0));
        let v3 = versioned_manifest(package_id, signer, (3, 0, 0));
        registry.stage_verified(&v2).expect("v2 stages");
        registry.activate(package_id).expect("v2 activates");
        registry.uninstall(package_id).expect("v2 uninstalls");

        registry.stage_verified(&v3).expect("v3 above the floor must install");
        registry.activate(package_id).expect("v3 activates");
        assert!(registry.launch_allowed(package_id, (3, 0, 0)));
        assert!(
            registry.entries().iter().any(|e| e.package_id == package_id && e.version == (3, 0, 0)),
            "the higher reinstall must record v3"
        );
    }

    /// Decided behavior, pinned: reinstalling the SAME version that was
    /// uninstalled is allowed (equal to the floor), because the floor is a
    /// lower bound, not a strict "must be greater" rule. The reinstall must
    /// pass the ordinary signer/digest rules and become active again.
    #[test]
    fn uninstall_floor_allows_reinstall_of_the_same_version() {
        let signer = [0xD3u8; 32];
        let package_id = "com.example.floor_same";
        let _trust = TrustedKeyGuard::new(signer, "com.example.floor_same");
        let mut registry = PackageRegistry::new();
        registry.persist_mode.set(1);

        let v2 = versioned_manifest(package_id, signer, (2, 0, 0));
        registry.stage_verified(&v2).expect("v2 stages");
        registry.activate(package_id).expect("v2 activates");
        registry.uninstall(package_id).expect("v2 uninstalls");

        registry
            .stage_verified(&v2)
            .expect("reinstalling the same version equals the floor and is allowed");
        registry.activate(package_id).expect("same-version reinstall activates");
        assert!(registry.launch_allowed(package_id, (2, 0, 0)));
    }

    /// The floor is durable: it survives a restart from the journal, so a
    /// reboot between uninstall and replay does not drop the bound.
    #[test]
    fn uninstall_floor_survives_restart_and_still_refuses_replay() {
        let signer = [0xD4u8; 32];
        let package_id = "com.example.floor_reboot";
        let _trust = TrustedKeyGuard::new(signer, "com.example.floor_reboot");
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x41u8; 32])));
        let v2 = versioned_manifest(package_id, signer, (2, 0, 0));
        let v1 = versioned_manifest(package_id, signer, (1, 0, 0));

        {
            let mut boot1 = registry_with_journal(&journal);
            boot1.seed();
            boot1.stage_verified(&v2).expect("v2 stages");
            boot1.activate(package_id).expect("v2 activates");
            boot1.uninstall(package_id).expect("v2 uninstalls");
        }

        let mut boot2 = registry_with_journal(&journal);
        boot2.seed();
        assert!(
            boot2.entries().iter().all(|e| e.package_id != package_id),
            "uninstalled package must not resurrect from the journal"
        );
        assert_eq!(
            boot2.stage_verified(&v1).unwrap_err(),
            RegistryRefusal::FloorRetained,
            "the uninstalled floor must survive a restart and refuse replay"
        );
    }

    // ---------------------------------------------------------------
    // F4b: the floor table is bounded, and its eviction is observable
    // ---------------------------------------------------------------

    /// WHY this test: the floor table is capped at `MAX_FLOORS`, and a full
    /// table drops the oldest replay floor to keep the journal image bounded.
    /// That tradeoff was neither tested nor observable. The test pins it: 64
    /// install->activate->uninstall cycles each leave one floor; the 65th
    /// staging finds the table full and evicts the oldest floor. The journal
    /// image stays inside the record bound and restores exactly the capped
    /// floor set, and re-staging the evicted id's old version is then accepted
    /// -- its replay bound is gone. The eviction policy itself is not changed
    /// here; its consequence is pinned.
    #[test]
    fn floor_table_bound_evicts_oldest_and_keeps_the_journal_image_bounded() {
        let signer = [0xD5u8; 32];
        let _trust = TrustedKeyGuard::new(signer, "com.example.floor_bound");
        let journal = alloc::sync::Arc::new(Mutex::new(TestRegistryJournal::new([0x42u8; 32])));
        let mut registry = registry_with_journal(&journal);
        // WHY the boot seed: a PRG6 image with zero entries is refused as
        // corrupt on restore, so the journal always carries the first-party
        // records; the floor bound is what this test measures, not the
        // entry count.
        registry.seed();

        let id_at = |i: usize| alloc::format!("com.example.floor_bound.{:02}", i);

        // 64 cycles fill the table; the 65th staging (i == MAX_FLOORS) finds
        // it full and evicts the oldest floor (id 00).
        for i in 0..(MAX_FLOORS + 1) {
            let id = id_at(i);
            let v1 = versioned_manifest(&id, signer, (1, 0, 0));
            registry
                .stage_verified(&v1)
                .unwrap_or_else(|e| panic!("id {} must stage: {:?}", id, e));
            registry
                .activate(&id)
                .unwrap_or_else(|e| panic!("id {} must activate: {:?}", id, e));
            registry
                .uninstall(&id)
                .expect("an installed, dependency-free package uninstalls");
        }

        assert_eq!(
            registry.floors.len(),
            MAX_FLOORS,
            "the floor table stays at its bound instead of growing"
        );
        assert!(
            registry.floor_version(&id_at(0)).is_none(),
            "the oldest floor must have been evicted when the table was full"
        );
        assert!(
            registry.floor_version(&id_at(MAX_FLOORS)).is_some(),
            "the newest floor is kept"
        );

        // The journal image stays bounded: every commit above fit the
        // journal's record limit, and the committed image is far inside it.
        let image_len = {
            let j = journal.lock();
            j.slots[j.latest_slot_idx()].payload.len()
        };
        assert!(
            image_len <= 8192,
            "the journal image must stay within the record bound, got {} bytes",
            image_len
        );

        // A restart restores exactly the capped floor set; the evicted id's
        // floor did not survive.
        let mut rebooted = registry_with_journal(&journal);
        rebooted.seed();
        assert_eq!(
            rebooted.floors.len(),
            MAX_FLOORS,
            "the restored floor set is the capped bound"
        );
        assert!(
            rebooted.floor_version(&id_at(0)).is_none(),
            "the evicted id's floor must not resurrect from the journal"
        );

        // The documented tradeoff, pinned: the evicted id has no replay
        // bound left, so re-staging its old version is accepted.
        let evicted_old = versioned_manifest(&id_at(0), signer, (1, 0, 0));
        rebooted
            .stage_verified(&evicted_old)
            .expect("an evicted id has no floor left to refuse its old version");
    }

    // ---------------------------------------------------------------
    // F7: zero signer is launchable only for first-party NativeRapp
    // ---------------------------------------------------------------

    /// A non-first-party NativeRapp record with a zero signer (corrupt,
    /// legacy, or forged) must not launch: the zero signer is trusted only
    /// because the image seeds first-party records with it.
    #[test]
    fn zero_signer_native_rapp_non_first_party_is_not_launchable() {
        let package_id = "com.example.zero_signer_forged";
        let mut registry = PackageRegistry::new();
        registry.insert_active_for_test(package_id, (1, 0, 0));
        assert_eq!(
            registry.entries()[0].signer_identity,
            [0u8; 32],
            "test precondition: insert_active_for_test seeds a zero signer"
        );
        assert!(
            !registry.launch_allowed(package_id, (1, 0, 0)),
            "a non-first-party NativeRapp record with a zero signer must not launch"
        );
    }

    /// The first-party zero-signer record keeps launching per the existing
    /// rule, matching the seeded `org.interos.settings` behavior.
    #[test]
    fn zero_signer_native_rapp_first_party_still_launches() {
        let package_id = "org.interos.settings";
        let mut registry = PackageRegistry::new();
        registry.insert_active_for_test(package_id, (1, 0, 0));
        assert_eq!(registry.entries()[0].signer_identity, [0u8; 32]);
        assert!(
            registry.launch_allowed(package_id, (1, 0, 0)),
            "the first-party zero-signer record must remain launchable"
        );
    }
}
