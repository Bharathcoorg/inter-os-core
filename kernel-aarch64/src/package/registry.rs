// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! AArch64 durable package registry (Step 4 of the cross-arch parity plan).
//!
//! The registry is the authoritative record of what this device will launch:
//! one record per package id, with the install states, the signed payload
//! digest, the signer identity, the allocated app uid / principal id and the
//! per-id anti-rollback version floor that outlives uninstall. It is the
//! AArch64 port of the *minimal* half of `kernel/src/package/registry.rs`
//! (x86 PRG6): the x86 registry additionally carries the Android APK kind,
//! dependency/intent authority, protection-level policy and the previous-active
//! crash snapshot; those remain deferred beyond the Step 5 launch integration
//! (which launches the native kind only) and arrive with the v3/v4
//! signed-section decoding, not here. What must match x86 today is the
//! lifecycle contract: stage -> activate with rollback, version floors, signer
//! and digest continuity, authority that may shrink but never widen on update,
//! and a journal that is the only durable state. The x86 boot reconcile of
//! Staged NativeRapp ghosts has its counterpart here too:
//! [`PackageRegistry::reconcile_staged_native_rapp_records`] demotes a Staged
//! record the payload store cannot bind, at boot.
//!
//! ## Journal kind allocation (decided and pinned here)
//!
//! The registry commits to **journal kind 1**, the same kind the x86 package
//! engine pins for its registry (`registry.rs` commits to kind 1), and kind 1
//! is free on AArch64: this architecture uses kind 4 for the VFS DTA1 snapshot
//! (`src/vfs.rs`), kind 5 for the package blob store (`src/package.rs`, Step
//! 2) and kind 9 for the verified-boot rollback floor (`src/storage.rs`). The
//! core journal pins every kind to its own two-slot pair, so a kind-1 image
//! can never be overwritten by, or clobber, any other AArch64 record. The kind
//! is declared as [`JOURNAL_KIND_PACKAGE_REGISTRY`] so the allocation is one
//! greppable fact, not a magic byte.
//!
//! ## Record format: `PRA1`
//!
//! A fixed-layout image, all integers little-endian:
//!
//! ```text
//! header (20 bytes):  "PRA1" | entry_count u16 | next_app_uid u32 |
//!                     next_principal_id u64 | floor_count u16
//! entries (127 each): package_id[32] NUL-padded | state u8 | kind u8 |
//!                     version 3 x u16 | code_digest[32] | signer_identity[32] |
//!                     app_uid u32 | principal_id u64 | capability_mask u64 |
//!                     format_version u16 | protection u8
//! floors (38 each):   package_id[32] | version 3 x u16   (uninstalled ids only)
//! ```
//!
//! The image is committed whole on every mutation, through the core journal's
//! two-slot alternating pair with payload-before-header publish, so a power
//! cut recovers the last fully committed generation — the same crash-consistency
//! model the x86 registry and the Step 2 blob backend rely on. The worst-case
//! image (32 entries + 64 floors) is 6516 bytes, far inside the journal's
//! 65024-byte payload capacity.
//!
//! WHY a whole-image commit and not per-record journals: the registry is small
//! and every mutation is a lifecycle transition (stage/activate/rollback/
//! uninstall) that must land atomically with the state it describes. A torn
//! transition is the failure mode this format exists to prevent.
//!
//! ## Fail-closed rules
//!
//! * A corrupt or unreadable kind-1 image restores **nothing** and latches the
//!   registry: every later durable mutation is refused, so a corrupt image is
//!   never silently overwritten by an empty one (the x86 `CorruptRecord`
//!   contract).
//! * Only floors of *uninstalled* ids are persisted; a well-formed image never
//!   carries a floor for an id that also has a live record, and an image that
//!   does is refused as corrupt rather than repaired.
//! * The publisher trust store consulted at every transition is the one in
//!   `super::rapp`, which is durable since Step 5a: the owner-installed roots
//!   and CRL are journalled (kinds 3 and 2) and restored at boot before any
//!   lifecycle or registry surface runs. An empty store — no image committed,
//!   or a corrupt one that latched the restore — trusts nobody, which is the
//!   safe direction. The registry's own durability is independent of the trust
//!   latch (the two kinds are separate): a device with a corrupt trust image
//!   still restores its records and can activate already-staged ones (the
//!   activation gate re-reads revocation, which the empty store reports as
//!   empty), while new stages are refused as untrusted-publisher and durable
//!   trust mutations are refused until reboot.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use spin::Mutex;

use interos_kernel_core::package::rapp::{is_valid_package_id, RAPP_MAX_PACKAGE_ID_LEN};
use interos_kernel_core::package::store::PackageBlobStore;
use interos_kernel_core::storage::persistent::{self, PersistentError};

use super::rapp::{self, Protection, RappManifest};
use super::PACKAGE_RECORD_CAPACITY;

/// The journal record kind the package registry commits to on this architecture.
///
/// Kind 1, matching the x86 registry's kind, and free on AArch64 (see the
/// module documentation for the full allocation).
pub const JOURNAL_KIND_PACKAGE_REGISTRY: u8 = 1;

/// The four bytes every registry image opens with.
pub const REGISTRY_MAGIC: [u8; 4] = *b"PRA1";

/// Largest number of package records this registry holds.
pub const MAX_ENTRIES: usize = 32;
/// Upper bound on persisted version floors (x86's bound, for parity).
pub const MAX_FLOORS: usize = 64;

/// Fixed bytes of the image header.
const HEADER_SIZE: usize = 4 + 2 + 4 + 8 + 2;
/// Fixed bytes of one entry record.
const ENTRY_SIZE: usize =
    RAPP_MAX_PACKAGE_ID_LEN + 1 + 1 + 6 + 32 + 32 + 4 + 8 + 8 + 2 + 1; // 127
/// Fixed bytes of one version-floor record.
const FLOOR_SIZE: usize = RAPP_MAX_PACKAGE_ID_LEN + 6; // 38

const STATE_STAGED: u8 = 0;
const STATE_ACTIVE: u8 = 1;
const STATE_ROLLED_BACK: u8 = 2;

/// The only package kind this registry admits today (native `.rapp`). The byte
/// exists so a future kind (the x86 Android APK) widens the format without
/// moving any offset.
const KIND_NATIVE_RAPP: u8 = 0;
/// The only protection level AArch64 can verify (classical Ed25519); a v5
/// hybrid container is refused at parse time and never reaches the registry.
const PROTECTION_CLASSICAL_ONLY: u8 = 0;

/// First app uid / principal id allocated after a cold start (x86's base).
const DEFAULT_APP_UID: u32 = 10_000;
const DEFAULT_PRINCIPAL_ID: u64 = 10_000;

/// The install states of a package record. The wire bytes are pinned above.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageState {
    Staged,
    Active,
    RolledBack,
}

impl PackageState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Active => "active",
            Self::RolledBack => "rolled-back",
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            STATE_STAGED => Some(Self::Staged),
            STATE_ACTIVE => Some(Self::Active),
            STATE_ROLLED_BACK => Some(Self::RolledBack),
            _ => None,
        }
    }

    fn as_byte(self) -> u8 {
        match self {
            Self::Staged => STATE_STAGED,
            Self::Active => STATE_ACTIVE,
            Self::RolledBack => STATE_ROLLED_BACK,
        }
    }
}

/// The package kinds the record format can name. Only the native RAPP kind is
/// produced by this registry today; see [`KIND_NATIVE_RAPP`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageKind {
    NativeRapp,
}

/// Why the registry refused a transition.
///
/// WHY a named refusal and not a unit error: the registry is the authoritative
/// record of what this device launches, and "the publisher's key was revoked"
/// and "the journal refused the write" are different faults with different
/// remedies (the x86 `RegistryRefusal` contract, trimmed to what this registry
/// enforces).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryError {
    /// The package id is on the device's revocation list.
    RevokedPackage,
    /// The signing publisher key is on the revocation list.
    RevokedPublisher,
    /// The signing publisher key was never installed by the device owner.
    UntrustedPublisher,
    /// The manifest carries no publisher key at all.
    MissingPublisher,
    /// The registry holds no record of the named package.
    UnknownPackage,
    /// The offered version is older than the record the registry holds.
    VersionRejected,
    /// The record is not in a state that may become Active.
    NotStaged,
    /// The registry already holds the maximum number of records.
    RegistryFull,
    /// The journal refused the durable commit (in-memory state was restored).
    PersistenceFailed,
    /// The same version was already registered with a different payload digest.
    DigestMismatch,
    /// An update was signed by a different publisher key than the record holds.
    SignerMismatch,
    /// An update would grant capabilities the installed record did not hold.
    AuthorityExpansion,
    /// The offered version is below the id's anti-rollback floor (a replayed
    /// older signed package after uninstall, or a record restored below its
    /// floor).
    FloorRetained,
    /// The manifest's architecture cannot execute on this kernel.
    UnsupportedArch,
    /// No app uid or principal id is available.
    UidExhausted,
}

/// The outcome of the boot restore of the kind-1 image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryRestoreStatus {
    /// A well-formed image was committed and is now the registry.
    Restored,
    /// No image has ever been committed on this device (or no device is bound).
    Absent,
    /// An image is committed but could not be decoded; the registry is empty
    /// and durable writes are latched off.
    CorruptRecord,
    /// An image is committed but the journal could not serve the read; the
    /// registry is empty and durable writes are latched off.
    StorageError,
}

/// One durable package record.
#[derive(Debug, Clone)]
pub struct PackageEntry {
    pub package_id: String,
    pub state: PackageState,
    pub version: (u16, u16, u16),
    pub kind: PackageKind,
    pub app_uid: u32,
    pub principal_id: u64,
    /// The SHA-256 digest of the *signed payload* the manifest names — the
    /// security-relevant digest the signature covers. (The blob store keeps its
    /// own digest of the whole stored container; the two answer different
    /// questions and neither substitutes for the other.)
    pub code_digest: [u8; 32],
    /// The publisher public key that signed the package, as verified — never a
    /// claim copied from an unverified container.
    pub signer_identity: [u8; 32],
    /// The declared manifest capabilities packed into the exact 64-bit mask
    /// (admissible ids are 1..=32 plus {40, 41, 42}, all below 64), so an
    /// update's authority can be proven a subset of the installed record's.
    pub capability_mask: u64,
    pub format_version: u16,
    pub protection: Protection,
}

/// A per-package-id anti-rollback high-water mark that outlives uninstall.
///
/// WHY the floor and not the live record: uninstall removes the record so the
/// package stops being launchable, and a registry that forgot the uninstalled
/// version would accept any signed version for the now-unknown id — including
/// an old one replayed from storage. Every accepted version raises the floor;
/// a manifest below the floor is refused (x86's `FloorRetained` contract).
#[derive(Debug, Clone)]
pub struct VersionFloor {
    pub package_id: String,
    pub version: (u16, u16, u16),
}

/// The AArch64 package registry.
pub struct PackageRegistry {
    entries: Vec<PackageEntry>,
    /// Uninstalled-package anti-rollback floors, oldest first (insertion).
    floors: Vec<VersionFloor>,
    next_app_uid: u32,
    next_principal_id: u64,
    /// Latched when the boot restore found an image it could not read: every
    /// durable mutation is then refused, so the unreadable image is never
    /// silently replaced.
    media_unreadable: bool,
}

/// The device's package registry.
pub static PACKAGE_REGISTRY: Mutex<PackageRegistry> = Mutex::new(PackageRegistry::new());

impl PackageRegistry {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            floors: Vec::new(),
            next_app_uid: DEFAULT_APP_UID,
            next_principal_id: DEFAULT_PRINCIPAL_ID,
            media_unreadable: false,
        }
    }

    /// True when the boot restore latched durable writes off (an unreadable
    /// kind-1 image). The lifecycle self-test consults this before touching
    /// the journal.
    pub fn is_media_unreadable(&self) -> bool {
        self.media_unreadable
    }

    pub fn entries(&self) -> &[PackageEntry] {
        &self.entries
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub fn floor_count(&self) -> usize {
        self.floors.len()
    }

    pub fn find(&self, package_id: &str) -> Option<&PackageEntry> {
        self.entries.iter().find(|e| e.package_id == package_id)
    }

    /// A clone of the record for `package_id`, for transaction rollback
    /// snapshots taken before a mutation.
    pub fn find_snapshot(&self, package_id: &str) -> Option<PackageEntry> {
        self.find(package_id).cloned()
    }

    // ---------------------------------------------------------------- encoding

    /// Encodes the whole image into `out`, returning its exact length. WHY an
    /// explicit length and not "everything written": a valid image can end in
    /// zero bytes (a NUL-padded id slot, a zero version field), so a length
    /// derived from the last non-zero byte would truncate real records.
    fn encode_image(&self, out: &mut Vec<u8>) -> Result<usize, ()> {
        // Only uninstalled ids are persisted as floors: a floor stamped at
        // install time for a live id would make the image it describes
        // self-inconsistent (the restore refuses exactly that).
        let uninstalled_floors: Vec<&VersionFloor> = self
            .floors
            .iter()
            .filter(|floor| self.entries.iter().all(|e| e.package_id != floor.package_id))
            .collect();
        let entries_bytes = self.entries.len().checked_mul(ENTRY_SIZE).ok_or(())?;
        let floors_bytes = uninstalled_floors.len().checked_mul(FLOOR_SIZE).ok_or(())?;
        let total = HEADER_SIZE
            .checked_add(entries_bytes)
            .and_then(|n| n.checked_add(floors_bytes))
            .ok_or(())?;
        if self.entries.len() > MAX_ENTRIES || uninstalled_floors.len() > MAX_FLOORS {
            return Err(());
        }
        out.clear();
        out.reserve(total);
        out.resize(total, 0);
        out[..4].copy_from_slice(&REGISTRY_MAGIC);
        out[4..6].copy_from_slice(&(self.entries.len() as u16).to_le_bytes());
        out[6..10].copy_from_slice(&self.next_app_uid.to_le_bytes());
        out[10..18].copy_from_slice(&self.next_principal_id.to_le_bytes());
        out[18..20].copy_from_slice(&(uninstalled_floors.len() as u16).to_le_bytes());
        let mut pos = HEADER_SIZE;
        for entry in &self.entries {
            let id = entry.package_id.as_bytes();
            if id.is_empty() || id.len() > RAPP_MAX_PACKAGE_ID_LEN {
                return Err(());
            }
            out[pos..pos + RAPP_MAX_PACKAGE_ID_LEN].copy_from_slice(&Self::pad_id(id));
            pos += RAPP_MAX_PACKAGE_ID_LEN;
            out[pos] = entry.state.as_byte();
            pos += 1;
            out[pos] = KIND_NATIVE_RAPP;
            pos += 1;
            out[pos..pos + 2].copy_from_slice(&entry.version.0.to_le_bytes());
            out[pos + 2..pos + 4].copy_from_slice(&entry.version.1.to_le_bytes());
            out[pos + 4..pos + 6].copy_from_slice(&entry.version.2.to_le_bytes());
            pos += 6;
            out[pos..pos + 32].copy_from_slice(&entry.code_digest);
            pos += 32;
            out[pos..pos + 32].copy_from_slice(&entry.signer_identity);
            pos += 32;
            out[pos..pos + 4].copy_from_slice(&entry.app_uid.to_le_bytes());
            pos += 4;
            out[pos..pos + 8].copy_from_slice(&entry.principal_id.to_le_bytes());
            pos += 8;
            out[pos..pos + 8].copy_from_slice(&entry.capability_mask.to_le_bytes());
            pos += 8;
            out[pos..pos + 2].copy_from_slice(&entry.format_version.to_le_bytes());
            pos += 2;
            out[pos] = match entry.protection {
                Protection::ClassicalOnly => PROTECTION_CLASSICAL_ONLY,
            };
            pos += 1;
        }
        for floor in uninstalled_floors {
            let id = floor.package_id.as_bytes();
            if id.is_empty() || id.len() > RAPP_MAX_PACKAGE_ID_LEN {
                return Err(());
            }
            out[pos..pos + RAPP_MAX_PACKAGE_ID_LEN].copy_from_slice(&Self::pad_id(id));
            pos += RAPP_MAX_PACKAGE_ID_LEN;
            out[pos..pos + 2].copy_from_slice(&floor.version.0.to_le_bytes());
            out[pos + 2..pos + 4].copy_from_slice(&floor.version.1.to_le_bytes());
            out[pos + 4..pos + 6].copy_from_slice(&floor.version.2.to_le_bytes());
            pos += 6;
        }
        debug_assert_eq!(pos, total);
        Ok(total)
    }

    fn pad_id(id: &[u8]) -> [u8; RAPP_MAX_PACKAGE_ID_LEN] {
        let mut slot = [0u8; RAPP_MAX_PACKAGE_ID_LEN];
        slot[..id.len()].copy_from_slice(id);
        slot
    }

    /// Commits the whole registry image to journal kind 1.
    fn persist(&self) -> Result<(), ()> {
        if self.media_unreadable {
            return Err(());
        }
        let mut image = vec![0u8; HEADER_SIZE + MAX_ENTRIES * ENTRY_SIZE + MAX_FLOORS * FLOOR_SIZE];
        let len = self.encode_image(&mut image)?;
        persistent::commit_kind(&image[..len], JOURNAL_KIND_PACKAGE_REGISTRY)
            .map(|_generation| ())
            .map_err(|_| ())
    }

    // ---------------------------------------------------------------- restore

    /// Reads the newest kind-1 image and makes it the registry. Called once at
    /// boot, after the journal device is bound. Fail-closed: a corrupt or
    /// unreadable image leaves the registry empty and latches durable writes
    /// off; it is never silently overwritten.
    pub fn restore(&mut self) -> RegistryRestoreStatus {
        let mut buf = vec![0u8; PACKAGE_RECORD_CAPACITY];
        let loaded = match persistent::load_latest_kind(&mut buf, JOURNAL_KIND_PACKAGE_REGISTRY) {
            Ok(loaded) => loaded,
            Err(PersistentError::Unavailable) => return RegistryRestoreStatus::Absent,
            Err(_) => {
                self.media_unreadable = true;
                return RegistryRestoreStatus::StorageError;
            }
        };
        let Some((_generation, len)) = loaded else {
            return RegistryRestoreStatus::Absent;
        };
        match Self::decode_image(&buf[..len]) {
            Some((entries, floors, next_app_uid, next_principal_id)) => {
                self.entries = entries;
                self.floors = floors;
                self.next_app_uid = next_app_uid;
                self.next_principal_id = next_principal_id;
                RegistryRestoreStatus::Restored
            }
            None => {
                self.media_unreadable = true;
                RegistryRestoreStatus::CorruptRecord
            }
        }
    }

    /// Decodes a whole image with exact validation. Any deviation — length,
    /// magic, bounds, duplicate id, invalid state/kind/protection byte, an
    /// out-of-ladder capability bit, a floor for a live id — is a refusal, not
    /// a repair: this writer never produces such an image, so one that decodes
    /// this way did not come from a trustworthy writer.
    fn decode_image(
        buf: &[u8],
    ) -> Option<(Vec<PackageEntry>, Vec<VersionFloor>, u32, u64)> {
        if buf.len() < HEADER_SIZE || buf[..4] != REGISTRY_MAGIC {
            return None;
        }
        let entry_count = u16::from_le_bytes([buf[4], buf[5]]) as usize;
        let next_app_uid = u32::from_le_bytes([buf[6], buf[7], buf[8], buf[9]]);
        let next_principal_id = u64::from_le_bytes([
            buf[10], buf[11], buf[12], buf[13], buf[14], buf[15], buf[16], buf[17],
        ]);
        let floor_count = u16::from_le_bytes([buf[18], buf[19]]) as usize;
        if entry_count > MAX_ENTRIES || floor_count > MAX_FLOORS {
            return None;
        }
        if buf.len() != HEADER_SIZE + entry_count * ENTRY_SIZE + floor_count * FLOOR_SIZE {
            return None;
        }
        let mut entries = Vec::with_capacity(entry_count);
        let mut pos = HEADER_SIZE;
        for _ in 0..entry_count {
            let id_slot = &buf[pos..pos + RAPP_MAX_PACKAGE_ID_LEN];
            pos += RAPP_MAX_PACKAGE_ID_LEN;
            let id = Self::unpad_id(id_slot)?;
            if !is_valid_package_id(&id) || entries.iter().any(|e: &PackageEntry| e.package_id == id) {
                return None;
            }
            let state = PackageState::from_byte(buf[pos])?;
            pos += 1;
            if buf[pos] != KIND_NATIVE_RAPP {
                return None;
            }
            pos += 1;
            let version = (
                u16::from_le_bytes([buf[pos], buf[pos + 1]]),
                u16::from_le_bytes([buf[pos + 2], buf[pos + 3]]),
                u16::from_le_bytes([buf[pos + 4], buf[pos + 5]]),
            );
            pos += 6;
            let mut code_digest = [0u8; 32];
            code_digest.copy_from_slice(&buf[pos..pos + 32]);
            pos += 32;
            let mut signer_identity = [0u8; 32];
            signer_identity.copy_from_slice(&buf[pos..pos + 32]);
            pos += 32;
            let app_uid = u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
            pos += 4;
            let mut principal = [0u8; 8];
            principal.copy_from_slice(&buf[pos..pos + 8]);
            let principal_id = u64::from_le_bytes(principal);
            pos += 8;
            let mut mask_bytes = [0u8; 8];
            mask_bytes.copy_from_slice(&buf[pos..pos + 8]);
            let capability_mask = u64::from_le_bytes(mask_bytes);
            pos += 8;
            // Every set bit must be an id the manifest ladder admits; a stray
            // bit is an image this parser's vocabulary cannot explain.
            for bit in 0..64u16 {
                if capability_mask & (1u64 << bit) != 0
                    && !(RAPP_LADDER.contains(&bit) )
                {
                    return None;
                }
            }
            let format_version = u16::from_le_bytes([buf[pos], buf[pos + 1]]);
            pos += 2;
            if buf[pos] != PROTECTION_CLASSICAL_ONLY {
                return None;
            }
            pos += 1;
            entries.push(PackageEntry {
                package_id: id,
                state,
                version,
                kind: PackageKind::NativeRapp,
                app_uid,
                principal_id,
                code_digest,
                signer_identity,
                capability_mask,
                format_version,
                protection: Protection::ClassicalOnly,
            });
        }
        let mut floors = Vec::with_capacity(floor_count);
        for _ in 0..floor_count {
            let id_slot = &buf[pos..pos + RAPP_MAX_PACKAGE_ID_LEN];
            pos += RAPP_MAX_PACKAGE_ID_LEN;
            let id = Self::unpad_id(id_slot)?;
            if !is_valid_package_id(&id) || floors.iter().any(|f: &VersionFloor| f.package_id == id) {
                return None;
            }
            // A well-formed image never carries a floor for a live id; one
            // that does was not written by this format's rules.
            if entries.iter().any(|e| e.package_id == id) {
                return None;
            }
            let version = (
                u16::from_le_bytes([buf[pos], buf[pos + 1]]),
                u16::from_le_bytes([buf[pos + 2], buf[pos + 3]]),
                u16::from_le_bytes([buf[pos + 4], buf[pos + 5]]),
            );
            pos += 6;
            floors.push(VersionFloor { package_id: id, version });
        }
        debug_assert_eq!(pos, buf.len());
        Some((entries, floors, next_app_uid, next_principal_id))
    }

    /// Decodes the NUL-padded fixed id slot; an empty id, a second NUL before
    /// the slot ends (or non-UTF-8) is a refusal.
    fn unpad_id(slot: &[u8]) -> Option<String> {
        if slot.len() != RAPP_MAX_PACKAGE_ID_LEN {
            return None;
        }
        let end = slot.iter().position(|&b| b == 0)?;
        if end == 0 {
            return None;
        }
        if slot[end..].iter().any(|&b| b != 0) {
            return None;
        }
        let s = core::str::from_utf8(&slot[..end]).ok()?;
        Some(s.to_string())
    }

    // ---------------------------------------------------------------- floors

    fn floor_version(&self, package_id: &str) -> Option<(u16, u16, u16)> {
        self.floors
            .iter()
            .find(|floor| floor.package_id == package_id)
            .map(|floor| floor.version)
    }

    /// Raises the floor for `package_id` to at least `version`. WHY every
    /// accepted version raises the floor and not only `uninstall`: a crash
    /// between a durable stage and a later uninstall must not leave an image
    /// whose floor is lower than a version the registry already accepted.
    fn record_version_floor(&mut self, package_id: &str, version: (u16, u16, u16)) {
        if let Some(floor) = self.floors.iter_mut().find(|f| f.package_id == package_id) {
            if version > floor.version {
                floor.version = version;
            }
            return;
        }
        if self.floors.len() >= MAX_FLOORS {
            // Bounded state: drop the oldest floor (the x86 bound's rule).
            self.floors.remove(0);
        }
        self.floors.push(VersionFloor {
            package_id: package_id.to_string(),
            version,
        });
    }

    // ---------------------------------------------------------------- boot reconciliation

    /// Whether the store blob for a Staged NativeRapp record parses and binds
    /// to that record, the same way the launch path binds a blob (the Step 5
    /// launch integration binds the re-parsed manifest to the record by id,
    /// version, signer and payload digest).
    ///
    /// WHY this is parse-based and not a digest comparison: the two
    /// `code_digest` fields live in different namespaces. The registry record's
    /// `code_digest` is the manifest's *inner payload* digest (`stage` stores
    /// `manifest.payload_digest`), while the core blob store's `code_digest` is
    /// the SHA-256 of the whole stored container (the store's `put` path).
    /// Comparing them directly would demote every healthy NativeRapp record on
    /// every boot, so the blob is read through the store's verified read,
    /// parsed with the Step 3 verifier, and bound field by field exactly as
    /// the launch path does: package id, version, publisher key == record
    /// signer, inner payload digest == record digest, and a nonzero payload.
    /// `parse_rapp` also re-runs the signature/trust and revocation checks, so
    /// a blob that binds is genuinely verified, not just present.
    fn staged_rapp_blob_binds(entry: &PackageEntry, store: &PackageBlobStore) -> bool {
        let blob = match store.get(&entry.package_id) {
            Some(blob) => blob,
            None => return false,
        };
        let Ok(bytes) = blob.read_all_verified() else {
            return false;
        };
        let Ok(manifest) = rapp::parse_rapp(&bytes) else {
            return false;
        };
        manifest.package_id == entry.package_id
            && manifest.version == entry.version
            && manifest.publisher_key == entry.signer_identity
            && manifest.payload_digest == entry.code_digest
            && manifest.payload_len > 0
    }

    /// Reconcile persisted Staged NativeRapp records against the payload store
    /// at boot.
    ///
    /// WHY this exists: the capability-41 install transaction stages the
    /// registry record (journal kind 1) BEFORE the payload is put to the blob
    /// store (journal kind 5) — see `lifecycle::install_package_candidate` —
    /// so a power loss in that window leaves a Staged record whose payload the
    /// store cannot bind: the payload never landed (a first install) or the
    /// store still holds an older generation (an update that crashed before
    /// its put). Left in place, such a record reads as a pending install that
    /// can never activate and accumulates across reboots.
    ///
    /// WHAT this does: demotes each Staged record whose stored payload does not
    /// parse and bind to `RolledBack` — never deletes, so the version floor
    /// stamped on the stage commit survives and a reinstall stays bounded —
    /// and persists when it changed something. A Staged record whose payload
    /// binds is left exactly as it is: it is a complete pending install, not
    /// launchable (activation is an explicit transaction that re-reads the
    /// revocation list), and the boot must not promote it.
    ///
    /// WHY this registry needs no kind filter and no first-party skip (the x86
    /// pass has both): this registry admits only the native RAPP kind — its
    /// decoder refuses any other kind byte — so every record is a NativeRapp,
    /// and it carries no built-in catalog: every record it holds came through
    /// the capability-41 stage path, so no id is system-managed.
    ///
    /// WHY scoped to Staged and not Active: an Active record is only reachable
    /// through `activate`, which runs after the payload put, and the launch
    /// path verifies its blob by parsing it. Demoting an Active record here
    /// would discard a last-known-good record whose payload the store no
    /// longer holds — exactly what the "do not lose the last known-good"
    /// requirement forbids. Active ghosts that fail closed at launch are a
    /// separate truthfulness follow-up.
    ///
    /// WHY this runs only at boot: at boot the restored blob store is the
    /// complete launchability picture. The pass runs once per boot, after the
    /// registry restore in `package::restore_durable_state`, under the same
    /// registry-then-store lock order the x86 boot pass uses.
    pub fn reconcile_staged_native_rapp_records(&mut self, store: &PackageBlobStore) {
        let mut demoted: Vec<String> = Vec::new();
        for entry in self.entries.iter_mut() {
            if !matches!(entry.state, PackageState::Staged) {
                continue;
            }
            if !Self::staged_rapp_blob_binds(entry, store) {
                entry.state = PackageState::RolledBack;
                demoted.push(entry.package_id.clone());
            }
        }
        for id in &demoted {
            crate::kprintln!(
                "[PACKAGE] Reconciled a staged NativeRapp record for '{}': the store holds no payload that binds to it; demoted to RolledBack. Re-stage or re-install to restore.",
                id
            );
        }
        if !demoted.is_empty() {
            let _ = self.persist();
        }
    }

    // ---------------------------------------------------------------- lifecycle

    /// Stages a verified manifest: the candidate becomes the registry's record
    /// for its id in [`PackageState::Staged`], durably.
    ///
    /// The check order is the x86 `stage_verified` contract, trimmed to what
    /// this registry enforces: publisher key real, arch admissible, revocation
    /// and trust re-read at the transition (a staged record outlives the moment
    /// it was parsed), the uninstalled floor, then record continuity — version
    /// monotonic, signer stable, digest stable at equal version, authority a
    /// subset on update. Every mutation is snapshotted and restored if the
    /// journal refuses the commit.
    pub fn stage(&mut self, manifest: &RappManifest) -> Result<(), RegistryError> {
        if self.media_unreadable {
            return Err(RegistryError::PersistenceFailed);
        }
        if manifest.publisher_key == [0u8; 32] {
            return Err(RegistryError::MissingPublisher);
        }
        if !rapp::arch_matches_device(manifest.arch) {
            return Err(RegistryError::UnsupportedArch);
        }
        {
            let trust = rapp::PACKAGE_TRUST.lock();
            if trust.is_package_revoked(&manifest.package_id) {
                return Err(RegistryError::RevokedPackage);
            }
            if trust.is_key_revoked(&manifest.publisher_key) {
                return Err(RegistryError::RevokedPublisher);
            }
            if !trust.is_key_trusted(&manifest.publisher_key) {
                return Err(RegistryError::UntrustedPublisher);
            }
        }
        if let Some(floor) = self.floor_version(&manifest.package_id) {
            if manifest.version < floor {
                return Err(RegistryError::FloorRetained);
            }
        }
        let new_mask = capability_mask(&manifest.capabilities).ok_or(RegistryError::AuthorityExpansion)?;

        let existing_idx = self
            .entries
            .iter()
            .position(|e| e.package_id == manifest.package_id);
        if let Some(idx) = existing_idx {
            let existing = &self.entries[idx];
            if manifest.version < existing.version {
                return Err(RegistryError::VersionRejected);
            }
            if existing.signer_identity != manifest.publisher_key {
                return Err(RegistryError::SignerMismatch);
            }
            if manifest.version == existing.version {
                if existing.code_digest != manifest.payload_digest {
                    return Err(RegistryError::DigestMismatch);
                }
                // Same version, same digest, same signer: an idempotent re-stage
                // of the same verified artifact. A Staged/Active record needs no
                // change; a RolledBack one returns to Staged for a fresh
                // activate decision. Even here the capability ladder is checked:
                // the digest names the payload, not the manifest header, so a
                // re-stage may carry widened capabilities, and authority may
                // never widen on a re-stage of the same version.
                if new_mask & !existing.capability_mask != 0 {
                    return Err(RegistryError::AuthorityExpansion);
                }
                if !matches!(existing.state, PackageState::RolledBack) {
                    return Ok(());
                }
            } else if new_mask & !existing.capability_mask != 0 {
                // Authority may shrink or stay equal on update; gaining it
                // requires a fresh install decision (the x86 `AuthorityExpansion`
                // contract).
                return Err(RegistryError::AuthorityExpansion);
            }
        } else if self.entries.len() >= MAX_ENTRIES {
            return Err(RegistryError::RegistryFull);
        }

        // Snapshot for the journal-failure rollback.
        let old_entries = self.entries.clone();
        let old_floors = self.floors.clone();
        let old_uid = self.next_app_uid;
        let old_principal = self.next_principal_id;

        match existing_idx {
            Some(idx) => {
                let entry = &mut self.entries[idx];
                entry.state = PackageState::Staged;
                entry.version = manifest.version;
                entry.code_digest = manifest.payload_digest;
                entry.signer_identity = manifest.publisher_key;
                entry.capability_mask = new_mask;
                entry.format_version = manifest.format_version;
                entry.protection = manifest.protection;
            }
            None => {
                if self.next_app_uid == u32::MAX || self.next_principal_id == u64::MAX {
                    self.entries = old_entries;
                    self.floors = old_floors;
                    self.next_app_uid = old_uid;
                    self.next_principal_id = old_principal;
                    return Err(RegistryError::UidExhausted);
                }
                let app_uid = self.next_app_uid;
                let principal_id = self.next_principal_id;
                self.next_app_uid += 1;
                self.next_principal_id += 1;
                self.entries.push(PackageEntry {
                    package_id: manifest.package_id.clone(),
                    state: PackageState::Staged,
                    version: manifest.version,
                    kind: PackageKind::NativeRapp,
                    app_uid,
                    principal_id,
                    code_digest: manifest.payload_digest,
                    signer_identity: manifest.publisher_key,
                    capability_mask: new_mask,
                    format_version: manifest.format_version,
                    protection: manifest.protection,
                });
            }
        }
        self.record_version_floor(&manifest.package_id, manifest.version);
        if self.persist().is_err() {
            self.entries = old_entries;
            self.floors = old_floors;
            self.next_app_uid = old_uid;
            self.next_principal_id = old_principal;
            return Err(RegistryError::PersistenceFailed);
        }
        Ok(())
    }

    /// Activates a staged record at exactly the version it was staged at.
    ///
    /// The revocation list is re-read at the transition (a publisher revoked
    /// after staging must not become Active), and the floor guards activation
    /// too. An already-Active record at the same version is an idempotent Ok.
    pub fn activate(
        &mut self,
        package_id: &str,
        version: (u16, u16, u16),
    ) -> Result<(), RegistryError> {
        if self.media_unreadable {
            return Err(RegistryError::PersistenceFailed);
        }
        let idx = self
            .entries
            .iter()
            .position(|e| e.package_id == package_id)
            .ok_or(RegistryError::UnknownPackage)?;
        let signer = self.entries[idx].signer_identity;
        {
            let trust = rapp::PACKAGE_TRUST.lock();
            if trust.is_package_revoked(package_id) {
                return Err(RegistryError::RevokedPackage);
            }
            if signer != [0u8; 32] && trust.is_key_revoked(&signer) {
                return Err(RegistryError::RevokedPublisher);
            }
        }
        if let Some(floor) = self.floor_version(package_id) {
            if self.entries[idx].version < floor {
                return Err(RegistryError::FloorRetained);
            }
        }
        if self.entries[idx].version != version {
            return Err(RegistryError::NotStaged);
        }
        if self.entries[idx].state == PackageState::Active {
            return Ok(());
        }
        if self.entries[idx].state != PackageState::Staged {
            return Err(RegistryError::NotStaged);
        }
        let old_entries = self.entries.clone();
        self.entries[idx].state = PackageState::Active;
        if self.persist().is_err() {
            self.entries = old_entries;
            return Err(RegistryError::PersistenceFailed);
        }
        Ok(())
    }

    /// Undoes a failed install transaction: restores the record the candidate
    /// replaced, or removes the staged candidate when there was none. Floors
    /// are left alone — they only ever rise, and a failed transaction's version
    /// was never launched.
    pub fn rollback_install(
        &mut self,
        package_id: &str,
        previous: Option<PackageEntry>,
    ) -> Result<(), ()> {
        let old = self.entries.clone();
        match previous {
            Some(previous) => {
                let idx = self
                    .entries
                    .iter()
                    .position(|e| e.package_id == package_id)
                    .ok_or(())?;
                self.entries[idx] = previous;
            }
            None => {
                let idx = self
                    .entries
                    .iter()
                    .position(|e| e.package_id == package_id)
                    .ok_or(())?;
                self.entries.remove(idx);
            }
        }
        if self.persist().is_err() {
            self.entries = old;
            return Err(());
        }
        Ok(())
    }

    /// Reinstates a removed record transactionally (the uninstall rollback
    /// path). The version floor stamped by the removed uninstall stays: floors
    /// only rise.
    pub fn restore_entry(&mut self, entry: PackageEntry) -> Result<(), ()> {
        let existing_idx = self
            .entries
            .iter()
            .position(|e| e.package_id == entry.package_id);
        if existing_idx.is_none() && self.entries.len() >= MAX_ENTRIES {
            return Err(());
        }
        let old = self.entries.clone();
        match existing_idx {
            Some(idx) => self.entries[idx] = entry,
            None => self.entries.push(entry),
        }
        if self.persist().is_err() {
            self.entries = old;
            return Err(());
        }
        Ok(())
    }

    /// Removes the record for `package_id` and stamps its version as the
    /// id's anti-rollback floor. WHY the floor at removal: without it a
    /// replayed older signed package would be accepted as a fresh id right
    /// after uninstall.
    pub fn uninstall(&mut self, package_id: &str) -> Result<(), ()> {
        if self.media_unreadable {
            return Err(());
        }
        let idx = self
            .entries
            .iter()
            .position(|e| e.package_id == package_id)
            .ok_or(())?;
        let removed_version = self.entries[idx].version;
        let old_entries = self.entries.clone();
        let old_floors = self.floors.clone();
        self.record_version_floor(package_id, removed_version);
        self.entries.remove(idx);
        if self.persist().is_err() {
            self.entries = old_entries;
            self.floors = old_floors;
            return Err(());
        }
        Ok(())
    }

    // ---------------------------------------------------------------- rendering

    /// Renders the launchable catalogue for the `PackageList` syscall (75):
    /// one `package_id|process|path` line per Active record.
    ///
    /// WHY the path field is empty: an installed package's payload lives in
    /// the blob store, not in a filesystem path — the Step 5 launch path
    /// (`super::launch`) resolves the record and reads the payload from the
    /// store directly, so there is no path to render. The field stays in the
    /// line because the SDK's catalogue parser reads three fields, and an
    /// honest empty path beats a fabricated one.
    pub fn render_catalog(&self, out: &mut [u8]) -> usize {
        let capacity = out.len();
        let mut w = SliceWriter { b: out, n: 0 };
        for entry in self.entries.iter().filter(|e| e.state == PackageState::Active) {
            let _ = core::fmt::Write::write_str(
                &mut w,
                &alloc::format!("{}|{}|\n", entry.package_id, entry.package_id),
            );
            if w.n >= capacity {
                break;
            }
        }
        w.n
    }

    /// Renders the lifecycle registry for the `PackageRegistry` syscall (76):
    /// one line per record in the x86 registry's eight-field shape
    /// `package_id|process|version|state|path|display_name|icon|category`, so
    /// one parser reads both architectures. The display name is derived from
    /// the id's last segment exactly as the x86 fallback does for packages
    /// without a first-party descriptor; the path stays empty — the Step 5
    /// launch path reads the payload from the blob store, so no filesystem
    /// path exists to render.
    pub fn render_registry(&self, out: &mut [u8]) -> usize {
        let capacity = out.len();
        let mut w = SliceWriter { b: out, n: 0 };
        for entry in self.entries.iter() {
            let display = match entry.package_id.rfind('.') {
                Some(pos) => &entry.package_id[pos + 1..],
                None => entry.package_id.as_str(),
            };
            let _ = core::fmt::Write::write_str(
                &mut w,
                &alloc::format!(
                    "{}|{}|{}.{}.{}|{}||{}|APP|Tools\n",
                    entry.package_id,
                    entry.package_id,
                    entry.version.0,
                    entry.version.1,
                    entry.version.2,
                    entry.state.as_str(),
                    display,
                ),
            );
            if w.n >= capacity {
                break;
            }
        }
        w.n
    }
}

/// The manifest capability ladder the durable mask must stay within (the same
/// set `rapp.rs` declares declarable).
const RAPP_LADDER: [u16; 35] = {
    let mut ladder = [0u16; 35];
    let mut i = 0;
    while i < 32 {
        ladder[i] = (i + 1) as u16;
        i += 1;
    }
    ladder[32] = 40;
    ladder[33] = 41;
    ladder[34] = 42;
    ladder
};

/// Packs child capability ids into the durable 64-bit authority mask. WHY a
/// mask is exact for verified manifests: the parser admits only ids `1..=32`
/// and the extension ids 40, 41, 42, all below 64; an id outside the ladder
/// makes the encode fail closed rather than silently drop recorded authority.
fn capability_mask(capabilities: &[u16]) -> Option<u64> {
    let mut mask = 0u64;
    for &cap in capabilities {
        if !RAPP_LADDER.contains(&cap) {
            return None;
        }
        mask |= 1u64 << cap;
    }
    Some(mask)
}

struct SliceWriter<'a> {
    b: &'a mut [u8],
    n: usize,
}

impl core::fmt::Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let k = s.len().min(self.b.len().saturating_sub(self.n));
        self.b[self.n..self.n + k].copy_from_slice(&s.as_bytes()[..k]);
        self.n += k;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // WHY these tests run through a host harness and not `cargo test` on this
    // crate: this crate is a `#![no_main]` binary whose `asm!` blocks do not
    // assemble for the host target, so the crate itself has no test target.
    // The `tests/rust/pkg-reconcile` harness includes these exact sources by
    // path and runs every test below on the host against the production code
    // (the same discipline `tests/rust/fdt` uses for the shipped FDT parser).
    // The real kernel additionally exercises the lifecycle end to end in
    // `package::lifecycle::boot_selftest` over the real journal.

    fn entry(id: &str, version: (u16, u16, u16), state: PackageState) -> PackageEntry {
        PackageEntry {
            package_id: id.to_string(),
            state,
            version,
            kind: PackageKind::NativeRapp,
            app_uid: DEFAULT_APP_UID,
            principal_id: DEFAULT_PRINCIPAL_ID,
            code_digest: [0xAA; 32],
            signer_identity: [0xBB; 32],
            capability_mask: 1u64 << 1,
            format_version: 2,
            protection: Protection::ClassicalOnly,
        }
    }

    #[test]
    fn image_round_trips_entries_and_uninstalled_floors() {
        let mut reg = PackageRegistry::new();
        reg.entries.push(entry("com.example.one", (1, 2, 3), PackageState::Active));
        reg.entries.push(entry("com.example.two", (4, 5, 6), PackageState::Staged));
        reg.floors.push(VersionFloor { package_id: "com.example.gone".to_string(), version: (7, 8, 9) });
        // A floor for a live id must NOT be persisted (the image would be
        // self-inconsistent and the decoder refuses it).
        reg.floors.push(VersionFloor { package_id: "com.example.one".to_string(), version: (0, 0, 1) });
        reg.next_app_uid = DEFAULT_APP_UID + 2;
        reg.next_principal_id = DEFAULT_PRINCIPAL_ID + 2;
        let mut image = vec![0u8; HEADER_SIZE + MAX_ENTRIES * ENTRY_SIZE + MAX_FLOORS * FLOOR_SIZE];
        let len = reg.encode_image(&mut image).expect("encode");
        let (entries, floors, uid, principal) =
            PackageRegistry::decode_image(&image[..len]).expect("decode");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].package_id, "com.example.one");
        assert_eq!(entries[0].version, (1, 2, 3));
        assert_eq!(entries[0].state, PackageState::Active);
        assert_eq!(entries[1].package_id, "com.example.two");
        assert_eq!(entries[1].state, PackageState::Staged);
        assert_eq!(floors.len(), 1, "only the uninstalled floor persists");
        assert_eq!(floors[0].package_id, "com.example.gone");
        assert_eq!(floors[0].version, (7, 8, 9));
        assert_eq!(uid, DEFAULT_APP_UID + 2);
        assert_eq!(principal, DEFAULT_PRINCIPAL_ID + 2);
    }

    #[test]
    fn decode_refuses_truncated_and_tampered_images() {
        let mut reg = PackageRegistry::new();
        reg.entries.push(entry("com.example.one", (1, 0, 0), PackageState::Active));
        let mut image = vec![0u8; HEADER_SIZE + ENTRY_SIZE];
        let len = reg.encode_image(&mut image).expect("encode");
        assert!(PackageRegistry::decode_image(&image[..len - 1]).is_none(), "truncated");
        let mut bad = image[..len].to_vec();
        bad[4] ^= 0xFF; // entry count lies (1 -> 255, past MAX_ENTRIES)
        assert!(PackageRegistry::decode_image(&bad).is_none());
        // The state byte sits after the 32-byte id slot; 7 is off the ladder.
        let mut bad2 = image[..len].to_vec();
        bad2[HEADER_SIZE + RAPP_MAX_PACKAGE_ID_LEN] = 7;
        assert!(PackageRegistry::decode_image(&bad2).is_none());
        // A floor for a live id makes the image self-inconsistent. This
        // writer never produces one (encode persists only uninstalled
        // floors), so build it by hand: one entry and one floor naming that
        // same live id.
        let mut hand = vec![0u8; HEADER_SIZE + ENTRY_SIZE + FLOOR_SIZE];
        hand[..4].copy_from_slice(&REGISTRY_MAGIC);
        hand[4] = 1; // one entry
        hand[18] = 1; // one floor
        hand[HEADER_SIZE..HEADER_SIZE + RAPP_MAX_PACKAGE_ID_LEN]
            .copy_from_slice(&PackageRegistry::pad_id(b"com.example.one"));
        let floor_id_at = HEADER_SIZE + ENTRY_SIZE;
        hand[floor_id_at..floor_id_at + RAPP_MAX_PACKAGE_ID_LEN]
            .copy_from_slice(&PackageRegistry::pad_id(b"com.example.one"));
        assert!(
            PackageRegistry::decode_image(&hand).is_none(),
            "a floor for a live id must be refused"
        );
    }

    // ------------------------------------------------- staged NativeRapp boot reconciliation

    use interos_kernel_core::package::store::{
        install_package_store_backend, PackageBlobStore, PackageStoreBackend, PackageStoreError,
    };

    // Host stand-ins for the platform journal seam. WHY a stub and not the
    // real journal: the host has no block device, and the store fails closed
    // without a backend, so `put` could never land a blob. The stub accepts
    // the commit (the record bytes are dropped — no test in this module reads
    // one back) and answers the content-addressed filesystem operations with
    // the same `Unavailable` the architecture backend gives until an InterFS
    // mount exists.
    fn host_commit_record(_payload: &[u8]) -> Result<(), PackageStoreError> {
        Ok(())
    }

    fn host_load_record(_buf: &mut [u8]) -> Result<Option<(u64, usize)>, PackageStoreError> {
        Ok(None)
    }

    fn host_fs_reserve(_path: &str, _capacity: u64) -> Result<(), PackageStoreError> {
        Err(PackageStoreError::Unavailable)
    }

    fn host_fs_write_range(
        _path: &str,
        _offset: u64,
        _data: &[u8],
    ) -> Result<usize, PackageStoreError> {
        Err(PackageStoreError::Unavailable)
    }

    fn host_fs_truncate(_path: &str, _new_size: u64) -> Result<(), PackageStoreError> {
        Err(PackageStoreError::Unavailable)
    }

    fn host_fs_load_range(
        _path: &str,
        _offset: u64,
        _out: &mut [u8],
    ) -> Result<usize, PackageStoreError> {
        Err(PackageStoreError::Unavailable)
    }

    fn host_fs_len(_path: &str) -> Result<u64, PackageStoreError> {
        Err(PackageStoreError::Unavailable)
    }

    fn host_fs_remove(_path: &str) -> Result<(), PackageStoreError> {
        Err(PackageStoreError::Unavailable)
    }

    /// Installs the host journal stand-in once for the whole test run. The
    /// core refuses a second install, so parallel tests share the first one,
    /// exactly like the process-global seam in production.
    fn ensure_host_backend() {
        let _ = install_package_store_backend(PackageStoreBackend {
            commit_record: host_commit_record,
            load_record: host_load_record,
            fs_reserve: host_fs_reserve,
            fs_write_range: host_fs_write_range,
            fs_truncate: host_fs_truncate,
            fs_load_range: host_fs_load_range,
            fs_len: host_fs_len,
            fs_remove: host_fs_remove,
            record_capacity: ((interos_kernel_core::storage::SLOT_SECTORS - 1) as usize)
                * interos_kernel_core::storage::SECTOR_SIZE,
        });
    }

    /// A Staged record fixture binding the given inner payload digest and
    /// signer, as `stage` would leave it after a verified manifest.
    fn staged_record(
        id: &str,
        version: (u16, u16, u16),
        payload_digest: [u8; 32],
        signer: [u8; 32],
    ) -> PackageEntry {
        PackageEntry {
            package_id: id.to_string(),
            state: PackageState::Staged,
            version,
            kind: PackageKind::NativeRapp,
            app_uid: DEFAULT_APP_UID,
            principal_id: DEFAULT_PRINCIPAL_ID,
            code_digest: payload_digest,
            signer_identity: signer,
            capability_mask: 1u64 << 1,
            format_version: 2,
            protection: Protection::ClassicalOnly,
        }
    }

    /// Builds a signed v2 container for `id` at `version` over `payload`,
    /// grants its publisher trust root in memory (this process only) and
    /// returns the container with the manifest `parse_rapp` proves about it.
    fn signed_trusted_container(
        id: &str,
        version: (u16, u16, u16),
        payload: &[u8],
        seed: u8,
    ) -> (Vec<u8>, RappManifest) {
        let secret = [seed; 32];
        let pub_key = crate::crypto::ed25519_public_key(&secret);
        let caps = [1u16];
        let container = rapp::build_signed_test_package_v2_with_version(
            id,
            rapp::RappArch::Aarch64,
            &caps,
            payload,
            version,
            seed,
        );
        rapp::PACKAGE_TRUST
            .lock()
            .grant_trust_root(pub_key, "reconcile-hosttest")
            .expect("the trust store has room for the host-test root");
        let manifest = rapp::parse_rapp(&container).expect("the signed container parses");
        (container, manifest)
    }

    /// A Staged NativeRapp ghost with no payload in the store is demoted to
    /// RolledBack, never deleted: the record keeps its version, the version
    /// floor stamped at stage survives, and the record stays unlaunchable.
    #[test]
    fn staged_rapp_ghost_without_payload_is_demoted_with_floor_intact() {
        ensure_host_backend();
        let mut reg = PackageRegistry::new();
        let id = "com.example.reconcile.ghost";
        reg.entries.push(staged_record(id, (1, 0, 0), [0xAA; 32], [0xBB; 32]));
        // The stage commit stamps the floor in production; seed it here so the
        // test also asserts the floor survives the demotion.
        reg.record_version_floor(id, (1, 0, 0));
        let store = PackageBlobStore::new();

        reg.reconcile_staged_native_rapp_records(&store);

        let entry = reg.find(id).expect("the record is demoted, not deleted");
        assert_eq!(
            entry.state,
            PackageState::RolledBack,
            "a staged record with no binding payload is demoted, not left as a pending install"
        );
        assert_eq!(
            entry.version, (1, 0, 0),
            "the demoted record keeps its version"
        );
        assert_eq!(
            reg.floor_version(id),
            Some((1, 0, 0)),
            "the version floor stamped by the stage survives the demotion"
        );
    }

    /// A Staged NativeRapp whose stored payload parses and binds to the record
    /// (same id, version, publisher and inner payload digest) is left pending:
    /// not demoted, not promoted. It stays unlaunchable until an explicit
    /// activation, which re-reads the revocation list.
    #[test]
    fn staged_rapp_with_binding_payload_is_left_pending() {
        ensure_host_backend();
        let id = "com.example.reconcile.binding";
        let (container, manifest) = signed_trusted_container(
            id,
            (1, 0, 0),
            b"\x7fELF_RECONCILE_BINDING_PAYLOAD",
            0x71,
        );
        let mut reg = PackageRegistry::new();
        reg.entries.push(staged_record(
            id,
            manifest.version,
            manifest.payload_digest,
            manifest.publisher_key,
        ));
        let mut store = PackageBlobStore::new();
        store
            .put(id, manifest.version, &container)
            .expect("the payload lands in the store");

        reg.reconcile_staged_native_rapp_records(&store);

        let entry = reg.find(id).expect("record present");
        assert_eq!(
            entry.state,
            PackageState::Staged,
            "a binding staged candidate stays pending, not Active and not demoted"
        );
        assert_eq!(
            entry.code_digest, manifest.payload_digest,
            "the pending record is never rewritten"
        );
    }

    /// The pass is idempotent: a second run over a binding record changes
    /// nothing, and a second run over a demoted ghost leaves the demotion and
    /// the floor intact.
    #[test]
    fn staged_rapp_reconcile_is_idempotent() {
        ensure_host_backend();
        let id = "com.example.reconcile.idempotent";
        let (container, manifest) = signed_trusted_container(
            id,
            (1, 0, 0),
            b"\x7fELF_RECONCILE_IDEMPOTENT_PAYLOAD",
            0x72,
        );
        let mut reg = PackageRegistry::new();
        reg.entries.push(staged_record(
            id,
            manifest.version,
            manifest.payload_digest,
            manifest.publisher_key,
        ));
        reg.record_version_floor(id, manifest.version);
        let mut store = PackageBlobStore::new();
        store
            .put(id, manifest.version, &container)
            .expect("the payload lands in the store");

        reg.reconcile_staged_native_rapp_records(&store);
        reg.reconcile_staged_native_rapp_records(&store);

        let entry = reg.find(id).expect("record present");
        assert_eq!(
            entry.state,
            PackageState::Staged,
            "a binding record stays pending across repeated reconciles"
        );
        assert_eq!(
            reg.floor_version(id),
            Some(manifest.version),
            "the floor is intact"
        );

        // The demotion half of idempotency: a ghost demoted by the first run
        // is not re-touched (and not promoted) by the second.
        let ghost = "com.example.reconcile.idempotent.ghost";
        reg.entries
            .push(staged_record(ghost, (2, 0, 0), [0xAA; 32], [0xBB; 32]));
        reg.record_version_floor(ghost, (2, 0, 0));
        reg.reconcile_staged_native_rapp_records(&store);
        reg.reconcile_staged_native_rapp_records(&store);
        let entry = reg.find(ghost).expect("record present");
        assert_eq!(entry.state, PackageState::RolledBack);
        assert_eq!(reg.floor_version(ghost), Some((2, 0, 0)));
    }

    /// An update staged at v2 after a crash before its put leaves the store
    /// holding a container for the previous payload: it does not bind to the
    /// staged v2 record, so the ghost is demoted while the stored container
    /// stays intact for the reinstall.
    #[test]
    fn staged_rapp_with_stale_payload_is_demoted_and_store_left_intact() {
        ensure_host_backend();
        let id = "com.example.reconcile.stale";
        // Both containers share the fixed test publisher seed, so the only
        // difference is the payload: the record is v2, the store holds v1.
        let (stale_container, _) =
            signed_trusted_container(id, (1, 0, 0), b"\x7fELF_RECONCILE_STALE_V1", 0x73);
        let (_, staged_manifest) =
            signed_trusted_container(id, (2, 0, 0), b"\x7fELF_RECONCILE_STAGED_V2", 0x73);
        let mut reg = PackageRegistry::new();
        reg.entries.push(staged_record(
            id,
            staged_manifest.version,
            staged_manifest.payload_digest,
            staged_manifest.publisher_key,
        ));
        reg.record_version_floor(id, (2, 0, 0));
        let mut store = PackageBlobStore::new();
        store
            .put(id, (1, 0, 0), &stale_container)
            .expect("the stale payload lands in the store");

        reg.reconcile_staged_native_rapp_records(&store);

        let entry = reg.find(id).expect("record present");
        assert_eq!(
            entry.state,
            PackageState::RolledBack,
            "a staged v2 ghost against a non-binding stale payload is demoted"
        );
        assert_eq!(
            entry.version, (2, 0, 0),
            "the demoted candidate keeps its version and floor"
        );
        let stored = store.get(id).expect("the stale container stays in the store");
        assert!(
            stored.read_all_verified().is_ok(),
            "the stored payload is left intact for the reinstall"
        );
    }

    /// A store blob that is well-formed and trusted but signed by a DIFFERENT
    /// publisher than the record is still rejected: the publisher conjunct is
    /// isolated (id, version and payload digest all match, only the signer
    /// differs).
    #[test]
    fn staged_rapp_publisher_mismatch_is_demoted() {
        ensure_host_backend();
        let id = "com.example.reconcile.signer";
        let payload = b"\x7fELF_RECONCILE_SAME_PAYLOAD_DIFFERENT_SIGNER";
        // Record signed by publisher P (seed 0x74)...
        let (_, record_manifest) = signed_trusted_container(id, (1, 0, 0), payload, 0x74);
        // ...while the store holds the same id/version/payload signed by
        // publisher Q (seed 0x75): same digest, different signer.
        let (store_container, _) = signed_trusted_container(id, (1, 0, 0), payload, 0x75);
        let mut reg = PackageRegistry::new();
        reg.entries.push(staged_record(
            id,
            record_manifest.version,
            record_manifest.payload_digest,
            record_manifest.publisher_key,
        ));
        let mut store = PackageBlobStore::new();
        store
            .put(id, record_manifest.version, &store_container)
            .expect("the payload lands in the store");

        reg.reconcile_staged_native_rapp_records(&store);

        let entry = reg.find(id).expect("record present");
        assert_eq!(
            entry.state,
            PackageState::RolledBack,
            "a blob from a different publisher does not bind and is demoted"
        );
    }

    /// A stored blob that is readable but not a parseable RAPP container is
    /// unbound and demoted; no trust is required because parsing fails first.
    #[test]
    fn staged_rapp_unparseable_blob_is_demoted() {
        ensure_host_backend();
        let id = "com.example.reconcile.unparseable";
        let mut reg = PackageRegistry::new();
        reg.entries.push(staged_record(
            id,
            (1, 0, 0),
            interos_kernel_core::crypto::Sha256::digest(b"record-payload"),
            [0xEE; 32],
        ));
        let mut store = PackageBlobStore::new();
        store
            .put(id, (1, 0, 0), b"this is not a rapp container")
            .expect("the junk payload lands in the store");

        reg.reconcile_staged_native_rapp_records(&store);

        let entry = reg.find(id).expect("record present");
        assert_eq!(
            entry.state,
            PackageState::RolledBack,
            "an unparseable stored blob is demoted"
        );
    }

    /// The pass is Staged-only: an Active record is left exactly as it is,
    /// even with no payload in the store — demoting it would discard a
    /// last-known-good record the launch path fails closed on by parsing.
    #[test]
    fn active_rapp_is_untouched_by_staged_pass() {
        ensure_host_backend();
        let id = "com.example.reconcile.active";
        let mut reg = PackageRegistry::new();
        let mut active = staged_record(id, (1, 0, 0), [0xAA; 32], [0xBB; 32]);
        active.state = PackageState::Active;
        reg.entries.push(active);
        let store = PackageBlobStore::new();

        reg.reconcile_staged_native_rapp_records(&store);

        let entry = reg.find(id).expect("record present");
        assert_eq!(
            entry.state,
            PackageState::Active,
            "the Staged-only pass never demotes an Active record"
        );
    }

    /// The demotion is durable: after demoting a Staged ghost, encoding the
    /// registry image and decoding it back (the boot restore mechanism) still
    /// shows the record RolledBack at its version. This is the persistence
    /// half of the guarantee the in-memory demotion tests do not cover.
    #[test]
    fn demoted_staged_rapp_survives_image_round_trip() {
        ensure_host_backend();
        let mut reg = PackageRegistry::new();
        let id = "com.example.reconcile.durable";
        reg.entries.push(staged_record(id, (1, 0, 0), [0xAA; 32], [0xBB; 32]));
        let store = PackageBlobStore::new();

        reg.reconcile_staged_native_rapp_records(&store);
        assert!(
            matches!(
                reg.find(id).expect("record present").state,
                PackageState::RolledBack
            ),
            "precondition: the ghost is demoted before the round-trip"
        );

        let mut image =
            vec![0u8; HEADER_SIZE + MAX_ENTRIES * ENTRY_SIZE + MAX_FLOORS * FLOOR_SIZE];
        let len = reg.encode_image(&mut image).expect("encode");
        let (entries, _floors, _uid, _principal) =
            PackageRegistry::decode_image(&image[..len]).expect("decode");
        let entry = entries
            .iter()
            .find(|e| e.package_id == id)
            .expect("record present after decode");
        assert_eq!(
            entry.state,
            PackageState::RolledBack,
            "the demotion survives the image round-trip"
        );
        assert_eq!(
            entry.version, (1, 0, 0),
            "the demoted record keeps its version"
        );
    }
}