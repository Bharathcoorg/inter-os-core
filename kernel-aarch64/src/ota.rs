// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Inter OS — AArch64 Sovereign OTA Microkernel Updates & A/B Partition Rollback Engine
//!
//! Non-Negotiable Principle #1: User owns the machine.
//! Non-Negotiable Principle #17: Private state remains protected; public assertions use cryptographic proofs.
//!
//! Provides bare-metal A/B dual partition slot management, cryptographic update verification,
//! anti-rollback monotonic version enforcement, and watchdog boot counter rollback protection.

extern crate alloc;
use crate::capability::{CapabilityTable, CapabilityType, Rights};
use crate::crypto::{constant_time_eq_32, sha256, verify_ed25519_signature};
use alloc::vec::Vec;

// Imports for the ring-3 OTA layer at the bottom of this file (the
// `interos-ota`-backed path). They are kept apart from the `INTR_OTA` engine's
// imports above so a reader can tell the two layers apart at a glance; the
// names that collide with the engine's own (`OtaStore`, `SlotStatus`) are not
// imported bare here and are written fully qualified inside the ring-3 code.
use interos_ota::package::{PackageManifest, PACKAGE_IMAGE_OFFSET};
use interos_ota::state::{MetadataRecord, OtaState, Slot};
use interos_ota::store::{
    BlockDevice as OtaBlockDevice, BlockDeviceOtaStore, BlockError, Layout,
    // WHY aliased: this file's own `INTR_OTA` engine declares a trait of the
    // same name. The alias only names the import; the trait's methods resolve
    // on the store either way.
    OtaStore as InterosOtaStore,
};

/// OTA Package Header Magic: "INTR_OTA"
pub const OTA_MAGIC: [u8; 8] = *b"INTR_OTA";

/// Architecture identifier for AArch64.
pub const ARCH_AARCH64: u16 = 0xAA64;

/// A/B Partition Slot.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PartitionSlot {
    SlotA,
    SlotB,
}

impl PartitionSlot {
    pub fn alternate(self) -> Self {
        match self {
            PartitionSlot::SlotA => PartitionSlot::SlotB,
            PartitionSlot::SlotB => PartitionSlot::SlotA,
        }
    }
}

/// Slot integrity and validation state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SlotStatus {
    Valid,
    Testing,
    Corrupted,
}

/// Metadata recorded for each partition slot.
#[derive(Clone, Debug)]
pub struct SlotMetadata {
    pub slot: PartitionSlot,
    pub version: u32,
    pub status: SlotStatus,
    pub boot_tries_left: u8,
    pub digest: [u8; 32],
}

/// Errors returned by the OTA management engine.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OtaError {
    CapabilityDenied,
    InvalidMagic,
    TargetArchitectureMismatch,
    TargetHardwareMismatch,
    AntiRollbackDowngrade,
    DigestMismatch,
    InvalidSignature,
    PayloadLengthMismatch,
    WatchdogExpired,
    /// On-media slot content did not match the digest recorded at staging.
    AttestationFailed,
    /// The backend holds no slot content, so re-attestation is impossible.
    AttestationUnavailable,
    /// The selected backend has no slot-content store; a staged image cannot be
    /// durably written.
    SlotContentUnsupported,
    /// The slot-content backend failed while writing.
    SlotWriteFailed,
    /// The slot-content backend failed while reading.
    SlotReadFailed,
}

/// OTA update package header.
#[repr(C)]
#[derive(Clone, Debug)]
pub struct OtaPackageHeader {
    pub magic: [u8; 8],
    pub target_arch: u16,
    pub target_board: [u8; 16],
    pub version: u32,
    pub payload_len: u32,
    pub payload_sha256: [u8; 32],
    pub signature: [u8; 64],
}

impl OtaPackageHeader {
    /// Constructs the canonical metadata preimage covered by the publisher Ed25519 signature.
    pub fn compute_signature_preimage(&self) -> Vec<u8> {
        let mut preimage = Vec::new();
        preimage.extend_from_slice(&self.magic);
        preimage.extend_from_slice(&self.target_arch.to_be_bytes());
        preimage.extend_from_slice(&self.target_board);
        preimage.extend_from_slice(&self.version.to_be_bytes());
        preimage.extend_from_slice(&self.payload_len.to_be_bytes());
        preimage.extend_from_slice(&self.payload_sha256);
        preimage
    }
}

/// Durable snapshot of the A/B slot table written to non-volatile storage.
///
/// This is the on-media image of the manager's volatile metadata. It is a plain
/// `Clone` value (no heap) so a backing store can persist and reload it without
/// allocation in the boot path.
#[derive(Clone, Debug)]
pub struct PersistedOtaState {
    pub active_slot: PartitionSlot,
    pub slot_a: SlotMetadata,
    pub slot_b: SlotMetadata,
}

/// Persistent backend for OTA slot metadata and boot-tries counters.
///
/// The AArch64 kernel runs in QEMU without a real block device bound in this
/// crate's context, so the physical backend (eMMC/UFS A/B partition) is
/// board-gated: a board bring-up binds a concrete store (for example one backed
/// by `interos_kernel_core::storage::block::BlockDevice`). Until then the
/// default [`NoopStore`] keeps the engine RAM-only, and tests inject an
/// in-memory [`MemStore`](self) to prove durability across reconstruction.
pub trait OtaStore {
    /// Returns the last committed snapshot, or `Ok(None)` if nothing has been
    /// persisted yet (fresh device / first boot).
    fn load(&mut self) -> Result<Option<PersistedOtaState>, OtaError>;

    /// Commits a snapshot to durable media. Implementations must `flush`
    /// volatile caches before returning `Ok`.
    fn save(&mut self, state: &PersistedOtaState) -> Result<(), OtaError>;

    /// Whether this backend holds slot image bytes (enables mandatory kernel-side
    /// re-attestation). Metadata-only / RAM-only backends return `false`.
    fn holds_slot_content(&self) -> bool { false }

    /// Writes a slot image to durable media.
    ///
    /// The default fails closed: a backend that does not override this cannot
    /// silently claim a staged image was stored.
    fn write_slot(&mut self, _slot: PartitionSlot, _image: &[u8]) -> Result<(), OtaError> {
        Err(OtaError::SlotContentUnsupported)
    }

    /// Reads a slot image back for re-attestation. `Ok(None)` = no content.
    fn read_slot(&mut self, _slot: PartitionSlot) -> Result<Option<Vec<u8>>, OtaError> { Ok(None) }
}

/// Default store used by [`OtaManager::new`]: performs no persistence, keeping
/// the legacy RAM-only behavior for QEMU and callers that do not bind a device.
#[derive(Default)]
pub struct NoopStore;

impl OtaStore for NoopStore {
    fn load(&mut self) -> Result<Option<PersistedOtaState>, OtaError> {
        Ok(None)
    }

    fn save(&mut self, _state: &PersistedOtaState) -> Result<(), OtaError> {
        Ok(())
    }
}

/// RAM-only slot-content backend for QEMU and the boot self-test.
///
/// Holds both the metadata snapshot and the slot image bytes in memory so the
/// full stage -> boot -> commit flow (including mandatory re-attestation) runs
/// without a block device. It is explicitly NOT persistent across power loss and
/// must never be described as on-device flash.
#[derive(Default)]
pub struct MemoryOtaStore {
    state: Option<PersistedOtaState>,
    slot_a: Vec<u8>,
    slot_b: Vec<u8>,
}

impl OtaStore for MemoryOtaStore {
    fn load(&mut self) -> Result<Option<PersistedOtaState>, OtaError> { Ok(self.state.clone()) }
    fn save(&mut self, state: &PersistedOtaState) -> Result<(), OtaError> {
        self.state = Some(state.clone());
        Ok(())
    }
    fn holds_slot_content(&self) -> bool { true }
    fn write_slot(&mut self, slot: PartitionSlot, image: &[u8]) -> Result<(), OtaError> {
        let dst = match slot {
            PartitionSlot::SlotA => &mut self.slot_a,
            PartitionSlot::SlotB => &mut self.slot_b,
        };
        *dst = image.to_vec();
        Ok(())
    }
    fn read_slot(&mut self, slot: PartitionSlot) -> Result<Option<Vec<u8>>, OtaError> {
        let bytes = match slot {
            PartitionSlot::SlotA => &self.slot_a,
            PartitionSlot::SlotB => &self.slot_b,
        };
        if bytes.is_empty() { Ok(None) } else { Ok(Some(bytes.clone())) }
    }
}

/// Dual Partition A/B OTA & Autonomous Rollback Manager.
pub struct OtaManager<S: OtaStore = NoopStore> {
    pub active_slot: PartitionSlot,
    pub slot_a: SlotMetadata,
    pub slot_b: SlotMetadata,
    pub publisher_pubkey: [u8; 32],
    pub device_board_id: [u8; 16],
    store: S,
}

impl OtaManager<NoopStore> {
    /// Creates a new OTA manager with Slot A as initially active and valid.
    ///
    /// Uses the default [`NoopStore`], preserving the legacy RAM-only behavior
    /// for QEMU. Bind a durable backend with [`OtaManager::with_store`].
    pub fn new(current_version: u32, publisher_key: [u8; 32], board_id: [u8; 16]) -> Self {
        Self::from_parts(NoopStore, current_version, publisher_key, board_id)
    }
}

impl<S: OtaStore> OtaManager<S> {
    fn from_parts(
        store: S,
        current_version: u32,
        publisher_key: [u8; 32],
        board_id: [u8; 16],
    ) -> Self {
        Self {
            active_slot: PartitionSlot::SlotA,
            slot_a: SlotMetadata {
                slot: PartitionSlot::SlotA,
                version: current_version,
                status: SlotStatus::Valid,
                boot_tries_left: 3,
                digest: [0u8; 32],
            },
            slot_b: SlotMetadata {
                slot: PartitionSlot::SlotB,
                version: 0,
                status: SlotStatus::Corrupted,
                boot_tries_left: 0,
                digest: [0u8; 32],
            },
            publisher_pubkey: publisher_key,
            device_board_id: board_id,
            store,
        }
    }

    /// Creates a manager backed by `store`, restoring the persisted slot table
    /// when one exists. A fresh store (`Ok(None)`) yields the default layout.
    pub fn with_store(
        store: S,
        current_version: u32,
        publisher_key: [u8; 32],
        board_id: [u8; 16],
    ) -> Result<Self, OtaError> {
        let mut mgr = Self::from_parts(store, current_version, publisher_key, board_id);
        if let Some(state) = mgr.store.load()? {
            mgr.active_slot = state.active_slot;
            mgr.slot_a = state.slot_a;
            mgr.slot_b = state.slot_b;
            mgr.reattest_active_slot_on_load()?;
        }
        Ok(mgr)
    }

    /// Re-attests a restored Testing slot against its on-media content. Fails
    /// closed: a content-backed store that cannot produce the staged bytes, or
    /// whose bytes no longer match the recorded digest, marks the slot Corrupted
    /// and refuses the load. Metadata-only stores are unaffected.
    fn reattest_active_slot_on_load(&mut self) -> Result<(), OtaError> {
        if self.active_slot_meta().status != SlotStatus::Testing || !self.store.holds_slot_content() {
            return Ok(());
        }
        let (slot, expected) = {
            let meta = self.active_slot_meta();
            (meta.slot, meta.digest)
        };
        match self.store.read_slot(slot)? {
            Some(image) if constant_time_eq_32(&sha256(&image), &expected) => Ok(()),
            Some(_) => {
                self.active_slot_meta_mut().status = SlotStatus::Corrupted;
                let _ = self.persist();
                Err(OtaError::AttestationFailed)
            }
            None => Err(OtaError::AttestationUnavailable),
        }
    }

    /// Writes the current slot table + boot-tries to the persistent backend.
    fn persist(&mut self) -> Result<(), OtaError> {
        let state = PersistedOtaState {
            active_slot: self.active_slot,
            slot_a: self.slot_a.clone(),
            slot_b: self.slot_b.clone(),
        };
        self.store.save(&state)
    }

    /// Returns the currently inactive slot targeted for staging updates.
    pub fn inactive_slot(&self) -> PartitionSlot {
        self.active_slot.alternate()
    }

    /// Returns a reference to the active slot metadata.
    pub fn active_slot_meta(&self) -> &SlotMetadata {
        match self.active_slot {
            PartitionSlot::SlotA => &self.slot_a,
            PartitionSlot::SlotB => &self.slot_b,
        }
    }

    /// Returns a mutable reference to the active slot metadata.
    pub fn active_slot_meta_mut(&mut self) -> &mut SlotMetadata {
        match self.active_slot {
            PartitionSlot::SlotA => &mut self.slot_a,
            PartitionSlot::SlotB => &mut self.slot_b,
        }
    }

    /// Returns a mutable reference to the inactive slot metadata.
    pub fn inactive_slot_meta_mut(&mut self) -> &mut SlotMetadata {
        match self.active_slot {
            PartitionSlot::SlotA => &mut self.slot_b,
            PartitionSlot::SlotB => &mut self.slot_a,
        }
    }

    /// Returns a reference to a specific slot's metadata.
    fn slot_meta(&self, slot: PartitionSlot) -> &SlotMetadata {
        match slot {
            PartitionSlot::SlotA => &self.slot_a,
            PartitionSlot::SlotB => &self.slot_b,
        }
    }

    /// Returns a mutable reference to a specific slot's metadata.
    fn slot_meta_mut(&mut self, slot: PartitionSlot) -> &mut SlotMetadata {
        match slot {
            PartitionSlot::SlotA => &mut self.slot_a,
            PartitionSlot::SlotB => &mut self.slot_b,
        }
    }

    /// Cryptographically verifies an OTA package and stages it into the inactive partition slot.
    pub fn verify_and_stage_update(
        &mut self,
        header: &OtaPackageHeader,
        payload: &[u8],
        cap_table: &CapabilityTable,
    ) -> Result<PartitionSlot, OtaError> {
        // Enforce Zero Ambient Authority: require CapabilityType::OtaUpdateManagement with Rights::WRITE
        cap_table
            .check(CapabilityType::OtaUpdateManagement, Rights::WRITE)
            .map_err(|_| OtaError::CapabilityDenied)?;

        // 1. Verify Magic
        if header.magic != OTA_MAGIC {
            return Err(OtaError::InvalidMagic);
        }

        // 2. Verify Architecture
        if header.target_arch != ARCH_AARCH64 {
            return Err(OtaError::TargetArchitectureMismatch);
        }

        // 3. Verify Hardware Target Device ID
        if header.target_board != self.device_board_id {
            return Err(OtaError::TargetHardwareMismatch);
        }

        // 4. Anti-Rollback Protection: version must be strictly greater than active valid version
        if header.version <= self.active_slot_meta().version {
            return Err(OtaError::AntiRollbackDowngrade);
        }

        // 5. Payload length validation
        if payload.len() != header.payload_len as usize {
            return Err(OtaError::PayloadLengthMismatch);
        }

        // 6. Cryptographic digest validation
        let computed_digest = sha256(payload);
        if !constant_time_eq_32(&computed_digest, &header.payload_sha256) {
            return Err(OtaError::DigestMismatch);
        }

        // 7. Cryptographic publisher signature validation
        let preimage = header.compute_signature_preimage();
        if !verify_ed25519_signature(&preimage, &self.publisher_pubkey, &header.signature) {
            return Err(OtaError::InvalidSignature);
        }

        // 8. Transactional stage: durably write the image bytes FIRST, then
        //    publish metadata, then flip active_slot, then commit. Any failure
        //    rolls the volatile manager back so a failed/partial write can never
        //    leave active_slot pointing at a slot whose content was not stored.
        let target_slot = self.inactive_slot();
        let prev_target_meta = self.slot_meta(target_slot).clone();
        let prev_active = self.active_slot;

        // 8a. Durably store the image. A content-less or failing backend aborts
        //     here with no metadata or active_slot mutation.
        self.store.write_slot(target_slot, payload)?;

        // 8b. Publish the staged slot metadata and select it for test boot.
        {
            let meta = self.slot_meta_mut(target_slot);
            meta.version = header.version;
            meta.status = SlotStatus::Testing;
            meta.boot_tries_left = 3;
            meta.digest = header.payload_sha256;
        }
        self.active_slot = target_slot;

        // 8c. Durable metadata commit. On failure restore the previous active slot
        //     and the target slot's prior metadata. A half-written image left in
        //     the (still inactive) target slot is inert: committed metadata does
        //     not reference it and the next stage overwrites it.
        if let Err(err) = self.persist() {
            *self.slot_meta_mut(target_slot) = prev_target_meta;
            self.active_slot = prev_active;
            return Err(err);
        }

        Ok(target_slot)
    }

    /// Marks the active slot as Valid after userland successfully reaches online status.
    pub fn commit_successful_boot(&mut self, cap_table: &CapabilityTable) -> Result<(), OtaError> {
        cap_table
            .check(CapabilityType::OtaUpdateManagement, Rights::WRITE)
            .map_err(|_| OtaError::CapabilityDenied)?;

        // Nothing to promote unless the active slot is still in Testing.
        if self.active_slot_meta().status != SlotStatus::Testing {
            return self.persist();
        }
        // Promotion requires authenticated stored content. A metadata-only or
        // RAM-only backend cannot produce the staged bytes, so it can never
        // promote a Testing slot to Valid -- there is no nonzero-digest shortcut.
        if !self.store.holds_slot_content() {
            return Err(OtaError::AttestationUnavailable);
        }
        // Kernel-side re-attestation: re-hash the on-media content and compare it
        // in constant time to the digest recorded at staging.
        let (slot, expected) = {
            let meta = self.active_slot_meta();
            (meta.slot, meta.digest)
        };
        match self.store.read_slot(slot)? {
            Some(image) => {
                if !constant_time_eq_32(&sha256(&image), &expected) {
                    self.active_slot_meta_mut().status = SlotStatus::Corrupted;
                    let _ = self.persist();
                    return Err(OtaError::AttestationFailed);
                }
            }
            None => return Err(OtaError::AttestationUnavailable),
        }
        let meta = self.active_slot_meta_mut();
        meta.status = SlotStatus::Valid;
        meta.boot_tries_left = 3;
        self.persist()?;
        Ok(())
    }

    /// Handles a boot failure or watchdog crash during slot verification.
    /// Decrements tries counter and autonomously triggers rollback if tries reach 0.
    pub fn handle_boot_failure(&mut self) -> PartitionSlot {
        let meta = self.active_slot_meta_mut();
        meta.boot_tries_left = meta.boot_tries_left.saturating_sub(1);

        if meta.boot_tries_left == 0 {
            meta.status = SlotStatus::Corrupted;
            // Autonomous Rollback to previous working slot!
            self.active_slot = self.active_slot.alternate();
        }

        // Persist the decremented boot-tries (and any rollback) so the watchdog
        // state survives a hard power cycle. Best-effort: the in-RAM rollback
        // decision above still stands if the store is unavailable.
        let _ = self.persist();

        self.active_slot
    }
}

// ============================================================================
// RING-3 OTA PATH — the `interos-ota`-backed layer (parity increment #1b)
// ============================================================================
//
// WHAT THIS LAYER IS: the AArch64 half of the ring-3 OTA surface the x86 kernel
// exposes (`kernel/src/ota.rs`): the durable A/B state read, the read-only
// admission query, the staging / trial-confirmation / rollback path, and the
// publisher trust query, all built on the architecture-neutral
// `interos_ota` crate — the same state machine, slot store, package format and
// policy the x86 kernel and the host tool (`crates/ota-qemu-tool`) run. A
// package the host stages and a package this kernel admits are therefore checked
// by one set of rules, not two that can drift.
//
// WHAT THIS LAYER IS NOT: it is not the `INTR_OTA` `OtaManager` engine above.
// The two are separate: the engine keeps its own header format, its own slot
// table and its own boot self-test (`main.rs` section 26, which pins the
// anti-rollback and watchdog behaviour over a `MemoryOtaStore`), and retiring
// it in favour of this layer is a deliberate later change, not this one. This
// layer touches the durable qemu-virt OTA region on the virtio-blk data device
// the kernel-core journal is bound to — a region proven non-overlapping with
// the journal tail (`crates/interos-ota/src/store.rs`,
// `QEMU_VIRT_OTA_BASE_LBA`), so an OTA write can never reach a journal record.
//
// THE HONEST BOUNDARY, stated once: a kernel that starts after the boot
// decision cannot own it. This layer reports and shapes what the media holds
// and answers the device's admission questions; the guest boot-stage slot
// selection that would make a staged slot actually boot on AArch64 is
// follow-up work, and nothing here may be described as boot selection.

/// The device's own OTA board identity (not caller-configurable).
///
/// The qemu-virt AArch64 board: one virtio-blk data disk carrying the
/// kernel-core journal and this kernel's OTA region. A package for this device
/// names this board together with [`DEVICE_ARCH_ID`].
pub const DEVICE_BOARD_ID: u32 = interos_ota::package::BOARD_QEMU_VIRT_AARCH64;

/// The device's own OTA target architecture identity (not caller-configurable).
pub const DEVICE_ARCH_ID: u32 = interos_ota::package::ARCH_AARCH64;

/// The largest package the ring-3 syscalls accept, in bytes.
///
/// WHY THE SAME BOUND AS x86: the SDK binds the OTA syscall numbers
/// architecture-neutrally, and a caller should not have to know which kernel it
/// is on to pass the same maximum. The bound is a syscall-argument bound, not a
/// media bound: the slot store refuses a package that does not fit the slot
/// (`SlotContentTooLarge`), which on this board is 16 MiB.
pub const MAX_RING3_OTA_PACKAGE_BYTES: usize = 16 * 1024 * 1024 + 512;

/// Narrow error returned by kernel-mediated Ring-3 OTA operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ring3OtaError {
    /// No block device is bound, so the media cannot be read or written.
    NoDevice,
    /// The media holds no committed A/B state (a fresh device).
    NotCommitted,
    /// The package is not a package this device can attribute or accept.
    InvalidPackage,
    /// The package's publisher signature verifies, but this device does not
    /// trust that publisher for updates.
    UntrustedPublisher,
    /// The package's version is below the anti-rollback floor the durable
    /// state records, or is not newer than every version the device accepted.
    VersionTooOld,
    /// The active slot is on a trial; staging another candidate would retire
    /// the only rollback slot until the trial is resolved.
    NoTrialSlot,
    /// No alternate slot meets the version floor, so there is nothing to roll
    /// back to.
    NoRollbackTarget,
    /// A durable read or write did not reach the media.
    PersistenceFailed,
    /// The package presents a post-quantum claim — a trailing signature
    /// envelope, or the device holds a post-quantum update root — and this
    /// kernel build cannot verify the post-quantum half on the constrained
    /// calling stack.
    ///
    /// WHY THIS IS A DISTINCT REFUSAL AND NOT A FALLBACK: the ML-DSA verifier
    /// needs far more stack than a kernel task's 16 KiB stack provides (the x86
    /// kernel's own measurement of the verifier's peak stack is documented in
    /// `kernel/src/crypto/signature_envelope.rs`), so running it from a syscall
    /// would overflow the stack. The device therefore fails closed: a package
    /// whose acceptance depends on a post-quantum signature is refused, and the
    /// classical signature is never accepted as a substitute for the half that
    /// is missing. Accepting hybrid packages on AArch64 needs the verifier to
    /// run on a deep stack; that execution path is follow-up work.
    PqEnvelopeUnsupported,
}

impl Ring3OtaError {
    /// The refusal, in a stable greppable token.
    ///
    /// WHY THE TOKENS ARE STABLE: the boot self-test and the QEMU verifiers
    /// read these off the serial console; a token that changes with a rename
    /// would silently turn a pinned assertion into a miss.
    pub fn reason_token(&self) -> &'static str {
        match self {
            Ring3OtaError::NoDevice => "no_device",
            Ring3OtaError::NotCommitted => "not_committed",
            Ring3OtaError::InvalidPackage => "invalid_package",
            Ring3OtaError::UntrustedPublisher => "untrusted_publisher",
            Ring3OtaError::VersionTooOld => "version_too_old",
            Ring3OtaError::NoTrialSlot => "no_trial_slot",
            Ring3OtaError::NoRollbackTarget => "no_rollback_target",
            Ring3OtaError::PersistenceFailed => "persistence_failed",
            Ring3OtaError::PqEnvelopeUnsupported => "pq_verification_unavailable",
        }
    }
}

/// The number of Ed25519 update publisher keys this registry holds.
pub const MAX_UPDATE_KEYS: usize = 4;

/// The number of post-quantum update trust roots this registry holds.
pub const MAX_UPDATE_PQ_ROOTS: usize = 4;

/// One post-quantum update trust root: the key identifier it is filed under and
/// the signature-scheme identifier it was installed for.
///
/// WHY THE PUBLIC KEY BYTES ARE NOT STORED HERE: the only decision this registry
/// feeds on AArch64 today is "does this device hold a post-quantum update
/// root" — the fail-closed branch of [`admit_package`]. The root's bytes are
/// needed only to verify a post-quantum signature, and this build does not run
/// that verification (see [`Ring3OtaError::PqEnvelopeUnsupported`]); when hybrid
/// acceptance lands, the root store grows the public key with it.
#[derive(Debug, Clone, Copy)]
pub struct PqUpdateRootRef {
    /// The key identifier the root is filed under (`SHA-256` of the public key,
    /// the same identifier a hybrid envelope names).
    pub key_id: [u8; 32],
    /// The signature-scheme identifier the root was installed for, in the
    /// envelope's algorithm identifier space (2 = ML-DSA-65).
    pub algorithm_id: u16,
}

/// The journal kind carrying the AArch64/qemu-virt OTA update trust registry.
///
/// WHY kind 13: the kind space is per journal (per device), and on the
/// qemu-virt data device kind 13 is free — its alternating pair already
/// exists in the journal's declared layout, so the registry gets a kind of
/// its own without widening the range or moving any existing record. See the
/// kind note in `kernel-aarch64/kernel-core/src/storage/persistent.rs`.
pub const OTA_TRUST_JOURNAL_KIND: u8 = 13;

/// Magic opening the persisted registry record: "IOTR" (Inter OS OTA Trust
/// Registry).
pub const OTA_TRUST_MAGIC: [u8; 4] = *b"IOTR";

/// Format version of the persisted registry record.
pub const OTA_TRUST_VERSION: u8 = 1;

/// Bytes of one persisted post-quantum root record: the key identifier and
/// the scheme identifier.
const PQ_ROOT_RECORD_LEN: usize = 34;

/// What a restore from the journal found.
///
/// WHY THE OUTCOMES ARE NAMED AND NOT A BOOL: "nothing was there" and
/// "something was there and I refuse it" are different facts for the console
/// and for the operator, and both must fail closed — the registry is empty
/// either way, and a record the device cannot vouch for is never inherited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustRestore {
    /// A record was present, every entry re-passed the checks a fresh grant
    /// passes, and it replaced the registry. Carries the number of Ed25519
    /// keys restored.
    Restored(usize),
    /// No record is present (a device that has never provisioned, or media
    /// the journal has not seen): the registry stays empty. Fail closed —
    /// nothing is inherited.
    Absent,
    /// A record was present but could not be verified: bad magic, unknown
    /// version, wrong length, a zero or duplicate key, an out-of-range count,
    /// trailing bytes, or a journal record tag that does not verify. The
    /// registry stays empty — fail closed, never inherited.
    Corrupt,
}

/// The device's update trust registry: the Ed25519 publisher keys this device
/// trusts for updates, and the post-quantum update roots it holds.
///
/// WHY THIS IS JOURNAL-BACKED: the x86 registry is journal-backed
/// (`kernel/src/package/revocation.rs`), and an AArch64 registry that lives
/// only in RAM withdraws everything at every reboot — provisioning a device
/// for updates would have to be repeated on every power cycle, and no claim
/// could be made that a trust root survives. This registry is therefore
/// persisted through the kernel-core journal (`commit_kind`/`load_latest_kind`
/// on [`OTA_TRUST_JOURNAL_KIND`]), the same mechanism the x86 registry rides,
/// and every restore re-validates: each restored entry passes the same checks
/// a fresh grant passes, and a record that is altered, missing or unverifiable
/// is refused fail-closed — never inherited.
///
/// WHAT THIS REGISTRY STILL DOES NOT CARRY, stated precisely: revocation
/// state (x86's kind-2 record) and the post-quantum public keys (the AArch64
/// build holds root *references* only, because the ML-DSA verification the
/// keys would gate does not run on this architecture — see
/// [`Ring3OtaError::PqEnvelopeUnsupported`]). And the journal's record tag on
/// AArch64 is computed under the zero key until a keystore publishes the
/// journal auth key on this architecture — a stated limitation of the journal
/// here, inherited by this record, recorded in
/// `docs/RECOVERY_AND_UPDATES.md` and not claimed to be otherwise.
///
/// WHY `Clone`/`Copy`: the durable provision and withdraw methods snapshot the
/// registry before touching it, so a refused journal commit can roll the
/// snapshot back. The registry is small (four keys, four root references) and
/// every field is plain data — copying it is the cheapest correct snapshot.
#[derive(Debug, Clone, Copy)]
pub struct OtaUpdateTrust {
    update_keys: [Option<[u8; 32]>; MAX_UPDATE_KEYS],
    pq_roots: [Option<PqUpdateRootRef>; MAX_UPDATE_PQ_ROOTS],
}

impl OtaUpdateTrust {
    /// An empty registry: no publisher trusted, no post-quantum root held.
    pub const fn new() -> Self {
        Self {
            update_keys: [None, None, None, None],
            pq_roots: [None, None, None, None],
        }
    }

    /// Whether `key` is a trusted Ed25519 update publisher.
    pub fn is_update_key_trusted(&self, key: &[u8; 32]) -> bool {
        self.update_keys
            .iter()
            .flatten()
            .any(|trusted| constant_time_eq_32(trusted, key))
    }

    /// Whether the device holds at least one post-quantum update root.
    pub fn has_update_pq_roots(&self) -> bool {
        self.pq_roots.iter().flatten().next().is_some()
    }

    /// The number of post-quantum update roots held.
    pub fn update_pq_root_count(&self) -> usize {
        self.pq_roots.iter().flatten().count()
    }

    /// Installs an Ed25519 update publisher key. Returns `false` when the
    /// registry is full or the key is already installed.
    pub fn provision_update_key(&mut self, key: &[u8; 32]) -> bool {
        if self.is_update_key_trusted(key) {
            return false;
        }
        for slot in self.update_keys.iter_mut() {
            if slot.is_none() {
                *slot = Some(*key);
                return true;
            }
        }
        false
    }

    /// Installs a post-quantum update trust root. Returns `false` when the
    /// registry is full or a root with the same identifier is already installed.
    pub fn provision_update_pq_root(
        &mut self,
        key_id: &[u8; 32],
        algorithm_id: u16,
    ) -> bool {
        for root in self.pq_roots.iter().flatten() {
            if constant_time_eq_32(&root.key_id, key_id) {
                return false;
            }
        }
        for slot in self.pq_roots.iter_mut() {
            if slot.is_none() {
                *slot = Some(PqUpdateRootRef {
                    key_id: *key_id,
                    algorithm_id,
                });
                return true;
            }
        }
        false
    }

    /// Installs a post-quantum update trust root AND commits the registry to
    /// the journal — the durable counterpart of
    /// [`provision_update_pq_root`](Self::provision_update_pq_root).
    ///
    /// `Ok(false)` means the root was already installed or the registry is
    /// full (nothing changed). `Ok(true)` means the root is installed and the
    /// registry is on the journal. `Err(())` means the insert was rolled
    /// back: the journal refused the commit, or the entry is one this registry
    /// cannot represent (a zero identifier, or a scheme it does not know — 2
    /// is ML-DSA-65, the only scheme this registry files).
    pub fn provision_update_pq_root_durable(
        &mut self,
        key_id: &[u8; 32],
        algorithm_id: u16,
    ) -> Result<bool, ()> {
        if *key_id == [0u8; 32] || algorithm_id != 2 {
            return Err(());
        }
        for root in self.pq_roots.iter().flatten() {
            if constant_time_eq_32(&root.key_id, key_id) {
                return Ok(false);
            }
        }
        let slot = self.pq_roots.iter().position(|s| s.is_none());
        let Some(slot) = slot else {
            return Ok(false); // full: nothing changed, nothing to commit
        };
        let previous = *self;
        self.pq_roots[slot] = Some(PqUpdateRootRef {
            key_id: *key_id,
            algorithm_id,
        });
        if self.persist_to_journal().is_err() {
            *self = previous;
            return Err(());
        }
        Ok(true)
    }

    /// Withdraws every key and root. Used by tests so the registry's state is
    /// a known quantity within one boot.
    pub fn clear(&mut self) {
        self.update_keys = [None, None, None, None];
        self.pq_roots = [None, None, None, None];
    }

    // -----------------------------------------------------------------------
    // Journal persistence: commit, restore, and the re-validation rule.
    // -----------------------------------------------------------------------

    /// The journal image of the registry.
    ///
    /// Layout: magic, version, the two counts, one reserved byte, then the
    /// Ed25519 keys and the post-quantum root references. The record carries
    /// no digest of its own: the journal's record tag covers the header fields
    /// and the full payload (kind, generation, length, payload), so an
    /// altered record fails the journal's own check before this registry ever
    /// parses it — the same division of labour the x86 trust store's journal
    /// records run under.
    fn journal_image(&self) -> Vec<u8> {
        let n_ed = self.update_keys.iter().flatten().count();
        let n_pq = self.pq_roots.iter().flatten().count();
        let mut image = Vec::with_capacity(8 + n_ed * 32 + n_pq * PQ_ROOT_RECORD_LEN);
        image.extend_from_slice(&OTA_TRUST_MAGIC);
        image.push(OTA_TRUST_VERSION);
        image.push(n_ed as u8);
        image.push(n_pq as u8);
        image.push(0); // reserved
        for key in self.update_keys.iter().flatten() {
            image.extend_from_slice(key);
        }
        for root in self.pq_roots.iter().flatten() {
            image.extend_from_slice(&root.key_id);
            image.extend_from_slice(&root.algorithm_id.to_le_bytes());
        }
        image
    }

    /// Parses a journal image and replaces the registry only when every entry
    /// re-passes the checks a fresh grant passes.
    ///
    /// WHY THE RE-VALIDATION IS THIS STRICT: a restored registry is trust the
    /// device will act on, and the campaign's rule for restored state is that
    /// it earns its place again — every key non-zero and unique, every count
    /// in range, the layout exact to the byte, nothing trailing. A record
    /// that fails any of it is refused whole: a registry that half-loaded is
    /// a registry whose missing half is silently untrusted, and a registry
    /// whose present half is attacker-shaped is worse than an empty one.
    fn restore_from_journal_image(&mut self, buf: &[u8]) -> Result<usize, ()> {
        if buf.len() < 8 || buf[..4] != OTA_TRUST_MAGIC {
            return Err(());
        }
        if buf[4] != OTA_TRUST_VERSION {
            return Err(());
        }
        let n_ed = buf[5] as usize;
        let n_pq = buf[6] as usize;
        if n_ed > MAX_UPDATE_KEYS || n_pq > MAX_UPDATE_PQ_ROOTS {
            return Err(());
        }
        if buf[7] != 0 {
            return Err(());
        }
        let expected_len = 8 + n_ed * 32 + n_pq * PQ_ROOT_RECORD_LEN;
        if buf.len() != expected_len {
            return Err(());
        }

        let mut keys: [Option<[u8; 32]>; MAX_UPDATE_KEYS] = [None, None, None, None];
        let mut key_count = 0usize;
        let mut pos = 8usize;
        for _ in 0..n_ed {
            let mut key = [0u8; 32];
            key.copy_from_slice(&buf[pos..pos + 32]);
            pos += 32;
            // A fresh grant refuses a zero key and a duplicate; so does a
            // restore.
            if key == [0u8; 32] {
                return Err(());
            }
            if keys.iter().flatten().any(|existing| constant_time_eq_32(existing, &key)) {
                return Err(());
            }
            keys[key_count] = Some(key);
            key_count += 1;
        }

        let mut roots: [Option<PqUpdateRootRef>; MAX_UPDATE_PQ_ROOTS] = [None, None, None, None];
        let mut root_count = 0usize;
        for _ in 0..n_pq {
            let mut key_id = [0u8; 32];
            key_id.copy_from_slice(&buf[pos..pos + 32]);
            pos += 32;
            let algorithm_id =
                u16::from_le_bytes([buf[pos], buf[pos + 1]]) as u16;
            pos += 2;
            // A fresh grant files a root under a non-zero identifier and a
            // scheme this registry knows (2 = ML-DSA-65); a restore holds the
            // same line.
            if key_id == [0u8; 32] {
                return Err(());
            }
            if algorithm_id != 2 {
                return Err(());
            }
            if roots
                .iter()
                .flatten()
                .any(|existing| constant_time_eq_32(&existing.key_id, &key_id))
            {
                return Err(());
            }
            roots[root_count] = Some(PqUpdateRootRef {
                key_id,
                algorithm_id,
            });
            root_count += 1;
        }
        if pos != buf.len() {
            return Err(());
        }

        self.update_keys = keys;
        self.pq_roots = roots;
        Ok(key_count)
    }

    /// Commits the registry to the journal.
    ///
    /// WHY THE COMMIT IS ALL-OR-NOTHING: a key trusted in RAM but absent from
    /// the journal is a key the next reboot does not have — and this registry
    /// exists precisely so that provisioning survives. The caller rolls the
    /// in-memory change back on failure ([`provision_update_key_durable`] and
    /// the withdraw methods do), so a failed commit never leaves a phantom
    /// trust root behind.
    fn persist_to_journal(&self) -> Result<(), ()> {
        let image = self.journal_image();
        interos_kernel_core::storage::persistent::commit_kind(&image, OTA_TRUST_JOURNAL_KIND)
            .map(|_| ())
            .map_err(|_| ())
    }

    /// Restores the registry from the journal, re-validating every entry.
    ///
    /// The registry is replaced only when the record verifies whole; an
    /// absent, altered or unverifiable record leaves the registry empty and
    /// reports which — fail closed, never inherited.
    pub fn restore_from_journal(&mut self) -> TrustRestore {
        // The largest image this registry can produce: a fixed stack buffer,
        // because the restore runs on a kernel task's stack and the bound is
        // known at compile time.
        const RESTORE_BUF_LEN: usize =
            8 + MAX_UPDATE_KEYS * 32 + MAX_UPDATE_PQ_ROOTS * PQ_ROOT_RECORD_LEN;
        let mut buf = [0u8; RESTORE_BUF_LEN];
        match interos_kernel_core::storage::persistent::load_latest_kind(&mut buf, OTA_TRUST_JOURNAL_KIND)
        {
            Ok(Some((_generation, len))) => {
                // `load_latest_kind` refuses a record longer than the buffer,
                // so `len` is within bounds; the image parser checks the rest.
                let mut registry = OtaUpdateTrust::new();
                match registry.restore_from_journal_image(&buf[..len]) {
                    Ok(n) => {
                        *self = registry;
                        TrustRestore::Restored(n)
                    }
                    Err(()) => TrustRestore::Corrupt,
                }
            }
            // No record, or the record could not be read (an altered record
            // fails the journal's own tag check before this code sees it):
            // both leave the registry empty, and the console distinguishes
            // them.
            Ok(None) => TrustRestore::Absent,
            Err(_) => TrustRestore::Corrupt,
        }
    }

    /// Installs an Ed25519 update publisher key AND commits the registry to
    /// the journal.
    ///
    /// `Ok(false)` means the key was already installed or the registry is
    /// full (nothing changed). `Ok(true)` means the key is installed and the
    /// registry is on the journal. `Err(())` means the insert was rolled back
    /// because the journal refused the commit: the device does not keep a key
    /// it cannot make durable.
    pub fn provision_update_key_durable(&mut self, key: &[u8; 32]) -> Result<bool, ()> {
        if self.is_update_key_trusted(key) {
            return Ok(false);
        }
        let slot = self.update_keys.iter().position(|s| s.is_none());
        let Some(slot) = slot else {
            return Ok(false); // full: nothing changed, nothing to commit
        };
        let previous = *self;
        self.update_keys[slot] = Some(*key);
        if self.persist_to_journal().is_err() {
            *self = previous;
            return Err(());
        }
        Ok(true)
    }

    /// Withdraws an Ed25519 update publisher key and commits the withdrawal.
    ///
    /// The key is removed from RAM and from the journal in one act: a
    /// withdrawal that survives only in RAM would be re-installed by the next
    /// boot's restore, and a withdrawal that survives only on the journal
    /// would leave this boot trusting a key the owner withdrew. `Ok(false)`
    /// means the key was not installed (nothing changed).
    pub fn withdraw_update_key_durable(&mut self, key: &[u8; 32]) -> Result<bool, ()> {
        let Some(slot) = self
            .update_keys
            .iter()
            .position(|s| s.as_ref().is_some_and(|k| constant_time_eq_32(k, key)))
        else {
            return Ok(false);
        };
        let previous = *self;
        self.update_keys[slot] = None;
        if self.persist_to_journal().is_err() {
            *self = previous;
            return Err(());
        }
        Ok(true)
    }

    /// Withdraws a post-quantum update root (by identifier) and commits the
    /// withdrawal. Same all-or-nothing contract as
    /// [`withdraw_update_key_durable`](Self::withdraw_update_key_durable).
    pub fn withdraw_update_pq_root_durable(&mut self, key_id: &[u8; 32]) -> Result<bool, ()> {
        let Some(slot) = self
            .pq_roots
            .iter()
            .position(|s| s.as_ref().is_some_and(|r| constant_time_eq_32(&r.key_id, key_id)))
        else {
            return Ok(false);
        };
        let previous = *self;
        self.pq_roots[slot] = None;
        if self.persist_to_journal().is_err() {
            *self = previous;
            return Err(());
        }
        Ok(true)
    }
}

/// The device's update trust registry.
pub static OTA_UPDATE_TRUST: spin::Mutex<OtaUpdateTrust> =
    spin::Mutex::new(OtaUpdateTrust::new());

/// The journal-bound block device, presented to the OTA store through the
/// crate's narrow block contract.
///
/// WHY AN ADAPTER AND NOT THE CRATE'S TRAIT DIRECTLY: `interos_ota` is
/// `no_std` and dependency-free on purpose, so it declares its own four sector
/// operations rather than depending on the kernel-core storage tree. The
/// kernel-core `BlockDevice` and the crate's `BlockDevice` are the same shape
/// over the same 512-byte sectors; this adapter is where the two meet, and it
/// maps the error vocabularies so a journal-side `DeviceFault` never reaches
/// the store wearing a different name.
struct Ring3Device<'a> {
    inner: &'a mut (dyn interos_kernel_core::storage::BlockDevice + Send),
}

fn map_ring3_block_error(
    err: interos_kernel_core::storage::BlockDeviceError,
) -> BlockError {
    match err {
        interos_kernel_core::storage::BlockDeviceError::DeviceNotFound => {
            BlockError::DeviceNotFound
        }
        interos_kernel_core::storage::BlockDeviceError::LbaOutOfRange => {
            BlockError::LbaOutOfRange
        }
        interos_kernel_core::storage::BlockDeviceError::WriteError => {
            BlockError::WriteError
        }
        _ => BlockError::ReadError,
    }
}

impl OtaBlockDevice for Ring3Device<'_> {
    fn read_sector(
        &mut self,
        lba: u32,
        buf: &mut [u8; interos_ota::state::SECTOR_SIZE],
    ) -> Result<(), BlockError> {
        self.inner.read_sector(lba, buf).map_err(map_ring3_block_error)
    }

    fn write_sector(
        &mut self,
        lba: u32,
        buf: &[u8; interos_ota::state::SECTOR_SIZE],
    ) -> Result<(), BlockError> {
        self.inner
            .write_sector(lba, buf)
            .map_err(map_ring3_block_error)
    }

    fn sector_count(&self) -> u32 {
        self.inner.sector_count()
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        // WHY the default is carried through: the virtio-blk transport this
        // device binds completes a write in the command's status, exactly as
        // the SDHCI binding documents (`storage.rs`), and reports no separate
        // cache flush. Inventing one here would tell the store its bytes
        // reached media through a step that never ran.
        self.inner.flush().map_err(map_ring3_block_error)
    }
}

/// Maps a store-level error onto the ring-3 vocabulary.
///
/// WHY `DeviceNotFound` IS ITS OWN ANSWER: "no device is bound" and "the device
/// failed mid-operation" are different facts for a caller — the first says the
/// path does not exist on this device, the second says it exists and did not
/// work — and folding them together would let a missing device look like I/O
/// trouble worth retrying.
fn map_ring3_store_error(err: interos_ota::state::OtaError) -> Ring3OtaError {
    match err {
        interos_ota::state::OtaError::DeviceNotFound => Ring3OtaError::NoDevice,
        _ => Ring3OtaError::PersistenceFailed,
    }
}

/// Runs `f` against the journal-bound device over the qemu-virt OTA region.
///
/// WHY THE DEVICE IS TAKEN OUT AND PUT BACK: the same shape as the x86
/// staging path (`kernel/src/ota.rs`, `with_staging_device`) — the binding is
/// emptied for the duration of one operation so no journal commit can interleave
/// a write with the OTA operation, and restored unconditionally afterwards.
fn with_ring3_device<T>(
    f: impl FnOnce(Ring3Device<'_>, Layout) -> Result<T, Ring3OtaError>,
) -> Result<T, Ring3OtaError> {
    let layout = Layout::qemu_virt_ota_region();
    match interos_kernel_core::storage::persistent::with_exclusive_block_device(|drive| {
        f(Ring3Device { inner: drive }, layout)
    }) {
        Some(result) => result,
        None => Err(Ring3OtaError::NoDevice),
    }
}

/// Reads the current durable `MetadataRecord` from an OTA block device.
pub fn read_ota_state_on_device<D: OtaBlockDevice>(
    device: D,
    layout: Layout,
) -> Result<MetadataRecord, Ring3OtaError> {
    let mut store = BlockDeviceOtaStore::new(device, layout);
    let state = store
        .load()
        .map_err(map_ring3_store_error)?
        .ok_or(Ring3OtaError::NotCommitted)?;
    Ok(MetadataRecord {
        generation: store.next_generation(),
        state,
    })
}

/// The device's own answer to "would this device admit this package?".
///
/// WHY THE DECISION IS MADE ONCE AND ASKED TWICE: as on x86, the staging path
/// and the read-only query must not be able to disagree about what the device
/// admits, so both go through this one function. The anti-rollback floor is
/// derived from the durable state here, never passed in by a caller: there is
/// one state and one floor.
fn admit_package(
    current: &OtaState,
    package: &[u8],
    expected_board: u32,
    expected_arch: u32,
    is_trusted: impl Fn(&[u8; 32]) -> bool,
) -> Result<PackageManifest, Ring3OtaError> {
    let min_version = current.version_floor.max(1);
    let manifest = interos_ota::package::verify_package(
        package,
        expected_board,
        expected_arch,
        min_version,
        |key, signature, signed| {
            // WHY the argument order differs from x86's seam: this kernel's
            // verifier takes (message, key, signature).
            verify_ed25519_signature(signed, key, signature) && is_trusted(key)
        },
    )
    .map_err(|err| match err {
        interos_ota::package::PackageError::VersionTooOld { .. } => {
            Ring3OtaError::VersionTooOld
        }
        interos_ota::package::PackageError::SignatureInvalid => {
            // WHY the distinction is drawn here: a signature that does not
            // verify says nothing about who the publisher is, but a signature
            // that does verify under an untrusted key is a different refusal
            // than garbage bytes, and a caller that is told the wrong one is
            // told the wrong thing about what to fix.
            if let Ok(m) = PackageManifest::decode(package) {
                if verify_ed25519_signature(
                    &m.signed_bytes(),
                    &m.publisher_key,
                    &m.signature,
                ) && !is_trusted(&m.publisher_key)
                {
                    return Ring3OtaError::UntrustedPublisher;
                }
            }
            Ring3OtaError::InvalidPackage
        }
        _ => Ring3OtaError::InvalidPackage,
    })?;

    if !interos_ota::policy::accepts_version(current, manifest.version) {
        return Err(Ring3OtaError::VersionTooOld);
    }

    // The post-quantum branch, fail-closed on this architecture. A package that
    // carries a trailing signature envelope, or a device that holds a
    // post-quantum update root, requires both a classical and a post-quantum
    // signature under the device's own policy; this build cannot run the
    // post-quantum verification on the constrained calling stack (see
    // `Ring3OtaError::PqEnvelopeUnsupported`), so the package is refused and
    // the classical signature is never accepted as a substitute. This is the
    // same guarantee the x86 hybrid path gives — a classical-only package on a
    // device holding a PQ root is refused — reached by failing closed instead
    // of by verifying the missing half.
    let image_end = PACKAGE_IMAGE_OFFSET
        .checked_add(manifest.image_len as usize)
        .ok_or(Ring3OtaError::InvalidPackage)?;
    let trailing = package.get(image_end..).unwrap_or(&[]);
    if OTA_UPDATE_TRUST.lock().has_update_pq_roots() || !trailing.is_empty() {
        return Err(Ring3OtaError::PqEnvelopeUnsupported);
    }

    Ok(manifest)
}

/// SHA-256 of a package or of any other byte string.
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    sha256(data)
}

/// Asks whether the device would admit this package, without staging it.
///
/// WHY THE STAGING PATH IS NOT USED FOR THE ANSWER: staging writes to the
/// media, and a question must not change what is on the media.
pub fn package_admitted_on_device<D: OtaBlockDevice>(
    device: D,
    layout: Layout,
    package: &[u8],
    is_trusted: impl Fn(&[u8; 32]) -> bool,
) -> Result<u32, Ring3OtaError> {
    let mut store = BlockDeviceOtaStore::new(device, layout);
    let current = store
        .load()
        .map_err(map_ring3_store_error)?
        .unwrap_or_else(|| OtaState::initial(1));
    let manifest =
        admit_package(&current, package, DEVICE_BOARD_ID, DEVICE_ARCH_ID, is_trusted)?;
    Ok(manifest.version)
}

/// Verifies a signed OTA package and writes it ONLY to the inactive slot on
/// `device`, then promotes that slot to `Testing` with trial attempts armed.
pub fn stage_verified_package_on_device<D: OtaBlockDevice>(
    device: D,
    layout: Layout,
    package: &[u8],
    expected_board: u32,
    expected_arch: u32,
    is_trusted: impl Fn(&[u8; 32]) -> bool,
) -> Result<(Slot, u32), Ring3OtaError> {
    let mut store = BlockDeviceOtaStore::new(device, layout);
    let current = store
        .load()
        .map_err(map_ring3_store_error)?
        .unwrap_or_else(|| OtaState::initial(1));

    let manifest = admit_package(
        &current,
        package,
        expected_board,
        expected_arch,
        is_trusted,
    )?;

    // WHY THE PACKAGE IS WRITTEN WHOLE: the media is re-read and verified as a
    // package — header, image and any envelope attached after the image — so
    // the staged-slot bytes and the bytes a later verification pass checks are
    // one thing or nothing. A slot that held only the raw image would be
    // refused as "not a package" by every reader that follows the format.
    if current.active().status == interos_ota::state::SlotStatus::Testing {
        // The active slot is on a trial. Staging another candidate would
        // retire the only rollback slot until the trial is resolved, so the
        // kernel refuses the write rather than blindside the rollback path.
        return Err(Ring3OtaError::NoTrialSlot);
    }
    let target_slot = match current.active_slot {
        Slot::SlotA => Slot::SlotB,
        Slot::SlotB => Slot::SlotA,
    };

    store
        .write_slot(target_slot, package)
        .map_err(|_| Ring3OtaError::PersistenceFailed)?;

    let staged = interos_ota::policy::stage_candidate(
        &current,
        target_slot,
        manifest.version,
        package.len() as u32,
        sha256_bytes(package),
    );
    let testing = interos_ota::policy::promote_to_testing(&staged, target_slot);
    store
        .save(&testing)
        .map_err(|_| Ring3OtaError::PersistenceFailed)?;

    Ok((target_slot, manifest.version))
}

/// Confirms a `Testing` trial slot on `device`, returning `true` if a trial was
/// promoted to `Valid`.
///
/// WHY THE PAYLOAD IS RE-HASHED BEFORE PROMOTION: a record alone never marks a
/// slot valid (store invariant I4). The bytes on the media are re-read and
/// compared against the digest the metadata names; a slot whose bytes do not
/// match is marked `Corrupted` and the confirmation refused. A confirmation
/// whose durable save fails poisons the slot to `Unverified` first, so a failed
/// confirmation can only ever stop a boot, never start one.
pub fn confirm_trial_boot_on_device<D: OtaBlockDevice>(
    device: D,
    layout: Layout,
) -> Result<bool, Ring3OtaError> {
    let mut store = BlockDeviceOtaStore::new(device, layout);
    let Some(state) = store.load().map_err(map_ring3_store_error)? else {
        return Ok(false);
    };
    let active = state.active_slot;
    let meta = *state.slot(active);
    if meta.status != interos_ota::state::SlotStatus::Testing {
        return Ok(false);
    }
    if meta.content_len == 0 {
        let corrupted = interos_ota::policy::mark_corrupted(&state, active);
        let _ = store.save(&corrupted);
        return Err(Ring3OtaError::PersistenceFailed);
    }
    match interos_ota::store::verify_slot_against(
        store.device_mut(),
        &layout,
        active,
        meta.content_len,
        &meta.content_digest,
    ) {
        Ok(Some(_)) => {}
        _ => {
            let corrupted = interos_ota::policy::mark_corrupted(&state, active);
            let _ = store.save(&corrupted);
            return Err(Ring3OtaError::PersistenceFailed);
        }
    }
    let valid = interos_ota::policy::promote_to_valid(&state, active);
    match store.save(&valid) {
        Ok(()) => Ok(true),
        Err(_) => {
            let poison = interos_ota::policy::mark_unverified(&state, active);
            let _ = store.save(&poison);
            Err(Ring3OtaError::PersistenceFailed)
        }
    }
}

/// Rolls back from the current active slot to the alternate `Valid` slot when
/// permitted by the anti-rollback version floor.
pub fn rollback_slot_on_device<D: OtaBlockDevice>(
    device: D,
    layout: Layout,
) -> Result<Slot, Ring3OtaError> {
    let mut store = BlockDeviceOtaStore::new(device, layout);
    let current = store
        .load()
        .map_err(map_ring3_store_error)?
        .ok_or(Ring3OtaError::NotCommitted)?;
    let fallback = match current.active_slot {
        Slot::SlotA => Slot::SlotB,
        Slot::SlotB => Slot::SlotA,
    };
    if !interos_ota::policy::is_bootable_against_floor(&current, fallback) {
        return Err(Ring3OtaError::NoRollbackTarget);
    }
    let demoted = interos_ota::policy::mark_unverified(&current, current.active_slot);
    let mut rolled = interos_ota::policy::promote_to_valid(&demoted, fallback);
    rolled.active_slot = fallback;
    store
        .save(&rolled)
        .map_err(|_| Ring3OtaError::PersistenceFailed)?;
    Ok(fallback)
}

/// Ring-3 syscall backend: reads durable OTA metadata from the journal-bound
/// device's qemu-virt OTA region.
pub fn ring3_read_ota_state() -> Result<MetadataRecord, Ring3OtaError> {
    with_ring3_device(|device, layout| read_ota_state_on_device(device, layout))
}

/// Ring-3 syscall backend: asks whether the device would admit this package.
///
/// WHY THE STAGING PATH IS NOT USED FOR THE ANSWER: staging writes to the
/// media, and a question must not change what is on the media.
pub fn ring3_package_admitted(package: &[u8]) -> Result<u32, Ring3OtaError> {
    with_ring3_device(|device, layout| {
        package_admitted_on_device(device, layout, package, |key| {
            OTA_UPDATE_TRUST.lock().is_update_key_trusted(key)
        })
    })
}

/// Ring-3 syscall backend: verifies and stages a signed OTA package into the
/// inactive slot strictly against the device-owned board, architecture,
/// publisher trust registry, and anti-rollback floor.
pub fn ring3_stage_verified_package(package: &[u8]) -> Result<(Slot, u32), Ring3OtaError> {
    with_ring3_device(|device, layout| {
        stage_verified_package_on_device(
            device,
            layout,
            package,
            DEVICE_BOARD_ID,
            DEVICE_ARCH_ID,
            |key| OTA_UPDATE_TRUST.lock().is_update_key_trusted(key),
        )
    })
}

/// Ring-3 syscall backend: confirms a `Testing` trial boot durably.
pub fn ring3_confirm_trial_boot() -> Result<bool, Ring3OtaError> {
    with_ring3_device(|device, layout| confirm_trial_boot_on_device(device, layout))
}

/// Ring-3 syscall backend: rolls back to the alternate `Valid` slot.
pub fn ring3_rollback_slot() -> Result<Slot, Ring3OtaError> {
    with_ring3_device(|device, layout| rollback_slot_on_device(device, layout))
}

/// Ring-3 syscall backend: queries the publisher trust registry.
pub fn ring3_check_publisher(key: &[u8; 32]) -> bool {
    OTA_UPDATE_TRUST.lock().is_update_key_trusted(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto;
    use alloc::rc::Rc;
    use core::cell::RefCell;

    /// In-memory persistent backend used only by tests. The shared `Rc` handle
    /// lets a test drop the manager (simulating a reboot) and reconstruct a new
    /// manager over the same backing, proving state actually persisted.
    #[derive(Clone, Default)]
    struct MemStore {
        backing: Rc<RefCell<Option<PersistedOtaState>>>,
        slot_a: Rc<RefCell<Vec<u8>>>,
        slot_b: Rc<RefCell<Vec<u8>>>,
    }

    impl MemStore {
        fn handle(&self) -> Rc<RefCell<Option<PersistedOtaState>>> {
            self.backing.clone()
        }
        fn slot(&self, slot: PartitionSlot) -> Rc<RefCell<Vec<u8>>> {
            match slot {
                PartitionSlot::SlotA => self.slot_a.clone(),
                PartitionSlot::SlotB => self.slot_b.clone(),
            }
        }
    }

    impl OtaStore for MemStore {
        fn load(&mut self) -> Result<Option<PersistedOtaState>, OtaError> {
            Ok(self.backing.borrow().clone())
        }

        fn save(&mut self, state: &PersistedOtaState) -> Result<(), OtaError> {
            *self.backing.borrow_mut() = Some(state.clone());
            Ok(())
        }

        fn holds_slot_content(&self) -> bool { true }

        fn write_slot(&mut self, slot: PartitionSlot, image: &[u8]) -> Result<(), OtaError> {
            *self.slot(slot).borrow_mut() = image.to_vec();
            Ok(())
        }

        fn read_slot(&mut self, slot: PartitionSlot) -> Result<Option<Vec<u8>>, OtaError> {
            let b = self.slot(slot).borrow().clone();
            if b.is_empty() { Ok(None) } else { Ok(Some(b)) }
        }
    }

    const TEST_BOARD: [u8; 16] = *b"PINEPHONE_A64\0\0\0";
    const TEST_SEED: [u8; 32] = [
        0x0D, 0x0E, 0x0A, 0x0D, 0x00, 0x0D, 0x0E, 0x0A, 0x0D, 0x00, 0x0D, 0x0E, 0x0A, 0x0D, 0x00,
        0x0D, 0x0E, 0x0A, 0x0D, 0x00, 0x0D, 0x0E, 0x0A, 0x0D, 0x00, 0x0D, 0x0E, 0x0A, 0x0D, 0x00,
        0x0D, 0x0E,
    ];

    fn signed_header(version: u32, payload: &[u8], pubkey: &[u8; 32]) -> OtaPackageHeader {
        let digest = crypto::sha256(payload);
        let mut hdr = OtaPackageHeader {
            magic: OTA_MAGIC,
            target_arch: ARCH_AARCH64,
            target_board: TEST_BOARD,
            version,
            payload_len: payload.len() as u32,
            payload_sha256: digest,
            signature: [0u8; 64],
        };
        let preimage = hdr.compute_signature_preimage();
        hdr.signature = crypto::sign_ed25519_signature(&TEST_SEED, &preimage);
        let _ = pubkey;
        hdr
    }

    fn write_caps() -> CapabilityTable {
        let mut caps = CapabilityTable::new();
        // Fresh one-grant table: far below MAX_CAPS, so a refusal is a bug.
        caps.mint(CapabilityType::OtaUpdateManagement, Rights::WRITE, None)
            .expect("fresh table cannot reach MAX_CAPS");
        caps
    }

    #[test]
    fn stage_persists_across_reconstruction() {
        let pubkey = crypto::ed25519_public_key(&TEST_SEED);
        let payload = b"Inter OS AArch64 OTA v5.5.0 durable staging payload";

        let store = MemStore::default();
        let handle = store.handle();
        let mut mgr =
            OtaManager::with_store(store, 540, pubkey, TEST_BOARD).expect("fresh store init");
        assert_eq!(mgr.active_slot, PartitionSlot::SlotA);

        let hdr = signed_header(550, payload, &pubkey);
        let staged = mgr
            .verify_and_stage_update(&hdr, payload, &write_caps())
            .expect("staging must succeed");
        assert_eq!(staged, PartitionSlot::SlotB);

        // Simulate reboot: drop the manager, reconstruct over the same backing.
        drop(mgr);
        let mgr2 =
            OtaManager::with_store(MemStore { backing: handle, ..Default::default() }, 0, pubkey, TEST_BOARD)
                .expect("reload must succeed");

        assert_eq!(mgr2.active_slot, PartitionSlot::SlotB);
        assert_eq!(mgr2.slot_b.version, 550);
        assert_eq!(mgr2.slot_b.status, SlotStatus::Testing);
        assert_eq!(mgr2.slot_b.boot_tries_left, 3);
        assert_eq!(mgr2.slot_b.digest, hdr.payload_sha256);
    }

    #[test]
    fn boot_failure_decrement_persists() {
        let pubkey = crypto::ed25519_public_key(&TEST_SEED);
        let payload = b"Inter OS AArch64 OTA v5.5.0 watchdog persistence payload";

        let store = MemStore::default();
        let handle = store.handle();
        let mut mgr = OtaManager::with_store(store, 540, pubkey, TEST_BOARD).expect("init");

        let hdr = signed_header(550, payload, &pubkey);
        mgr.verify_and_stage_update(&hdr, payload, &write_caps())
            .expect("staging must succeed");
        assert_eq!(mgr.slot_b.boot_tries_left, 3);

        // One failed boot decrements to 2 and stays on the staged slot.
        assert_eq!(mgr.handle_boot_failure(), PartitionSlot::SlotB);
        assert_eq!(mgr.slot_b.boot_tries_left, 2);

        // Reboot: the decremented counter must be read back from the store.
        drop(mgr);
        let mgr2 =
            OtaManager::with_store(MemStore { backing: handle, ..Default::default() }, 0, pubkey, TEST_BOARD)
                .expect("reload must succeed");

        assert_eq!(mgr2.active_slot, PartitionSlot::SlotB);
        assert_eq!(mgr2.slot_b.boot_tries_left, 2);
        assert_eq!(mgr2.slot_b.status, SlotStatus::Testing);
    }
}

#[cfg(test)]
mod ring3_tests {
    //! Cases for the ring-3 OTA layer. They run the same layer the syscalls
    //! dispatch into, over an in-memory block device, with the compact layout
    //! the crate's own host tests use; the qemu-virt geometry itself is pinned
    //! separately by `ring3_layer_names_the_qemu_virt_geometry`.
    //!
    //! WHY ONE MUTEX GUARDS THEM ALL: the post-quantum branch of the admission
    //! decision reads the process-wide trust registry, so a case that
    //! provisions a root there changes what every other case would be answered.
    //! Serialising the cases is what makes each one's answer about its own
    //! arrangement and not about a sibling's.

    use super::*;
    use alloc::vec;
    use interos_ota::package::{build_package, ARCH_AARCH64, BOARD_QEMU_VIRT_AARCH64};
    use interos_ota::state::SlotStatus as DurableSlotStatus;

    struct MemBlockDev {
        sectors: Vec<[u8; 512]>,
    }

    impl MemBlockDev {
        fn new(count: usize) -> Self {
            Self {
                sectors: vec![[0u8; 512]; count],
            }
        }
    }

    impl OtaBlockDevice for &mut MemBlockDev {
        fn read_sector(
            &mut self,
            lba: u32,
            buf: &mut [u8; 512],
        ) -> Result<(), BlockError> {
            let s = self.sectors.get(lba as usize).ok_or(BlockError::LbaOutOfRange)?;
            buf.copy_from_slice(s);
            Ok(())
        }

        fn write_sector(
            &mut self,
            lba: u32,
            buf: &[u8; 512],
        ) -> Result<(), BlockError> {
            let s = self
                .sectors
                .get_mut(lba as usize)
                .ok_or(BlockError::LbaOutOfRange)?;
            s.copy_from_slice(buf);
            Ok(())
        }

        fn sector_count(&self) -> u32 {
            self.sectors.len() as u32
        }

        fn flush(&mut self) -> Result<(), BlockError> {
            Ok(())
        }
    }

    static RING3_TEST_MUTEX: spin::Mutex<()> = spin::Mutex::new(());

    fn compact_layout() -> Layout {
        Layout {
            meta_a_lba: 2,
            meta_b_lba: 3,
            slot_a_lba: 4,
            slot_b_lba: 24,
            slot_payload_sectors: 16,
        }
    }

    fn signed_pkg(seed: &[u8; 32], version: u32, image: &[u8]) -> (Vec<u8>, [u8; 32]) {
        let sk = ed25519_dalek::SigningKey::from_bytes(seed);
        let pk: [u8; 32] = sk.verifying_key().to_bytes();
        let mut manifest = PackageManifest::for_image(
            image,
            BOARD_QEMU_VIRT_AARCH64,
            ARCH_AARCH64,
            version,
            pk,
        );
        use ed25519_dalek::Signer;
        let sig = sk.sign(&manifest.signed_bytes());
        manifest = manifest.with_signature(sig.to_bytes());
        (build_package(&manifest, image), pk)
    }

    #[test]
    fn ring3_layer_names_the_qemu_virt_geometry() {
        // The device identity and the geometry are the crate's, not literals
        // this file could drift with.
        assert_eq!(DEVICE_BOARD_ID, BOARD_QEMU_VIRT_AARCH64);
        assert_eq!(DEVICE_ARCH_ID, ARCH_AARCH64);
        let layout = Layout::qemu_virt_ota_region();
        assert_eq!(layout.meta_a_lba, interos_ota::store::QEMU_VIRT_OTA_BASE_LBA);
        assert_eq!(
            layout.slot_payload_sectors,
            interos_ota::store::QEMU_VIRT_OTA_SLOT_SECTORS
        );
        // The region stays clear of the journal's tail-anchored footprint on
        // the 64 MiB reference data device: journal start = total - 2560.
        let reference_total: u32 = (64 * 1024 * 1024) / 512;
        let journal_start = reference_total - 2560;
        assert!(
            layout.total_sectors() <= journal_start,
            "the OTA region end {} reaches the journal start {}",
            layout.total_sectors(),
            journal_start
        );
    }

    #[test]
    fn ring3_stage_confirm_and_rollback_cycle_works_and_refuses_untrusted() {
        let _guard = RING3_TEST_MUTEX.lock();
        OTA_UPDATE_TRUST.lock().clear();
        let layout = compact_layout();
        let mut dev = MemBlockDev::new(64);
        assert_eq!(
            read_ota_state_on_device(&mut dev, layout),
            Err(Ring3OtaError::NotCommitted)
        );

        let seed = [0x42u8; 32];
        let (pkg_v2, pk) = signed_pkg(&seed, 2, b"interos-v2-kernel");

        // Untrusted publisher must be refused before writing slot B.
        assert_eq!(
            stage_verified_package_on_device(
                &mut dev,
                layout,
                &pkg_v2,
                DEVICE_BOARD_ID,
                DEVICE_ARCH_ID,
                |_| false
            ),
            Err(Ring3OtaError::UntrustedPublisher)
        );

        // Trusted publisher stages slot B as Testing v2.
        let (slot, ver) = stage_verified_package_on_device(
            &mut dev,
            layout,
            &pkg_v2,
            DEVICE_BOARD_ID,
            DEVICE_ARCH_ID,
            |k| *k == pk,
        )
        .expect("trusted v2 package must stage");
        assert_eq!(slot, Slot::SlotB);
        assert_eq!(ver, 2);

        let rec = read_ota_state_on_device(&mut dev, layout).expect("state committed");
        assert_eq!(rec.state.active_slot, Slot::SlotB);
        assert_eq!(rec.state.slot_b.status, DurableSlotStatus::Testing);
        assert_eq!(rec.state.slot_b.version, 2);

        // Rollback from Testing B returns to Valid A.
        let rolled = rollback_slot_on_device(&mut dev, layout).expect("rollback to A");
        assert_eq!(rolled, Slot::SlotA);
        let rec_after_rb =
            read_ota_state_on_device(&mut dev, layout).expect("state after rb");
        assert_eq!(rec_after_rb.state.active_slot, Slot::SlotA);
        assert_eq!(rec_after_rb.state.slot_b.status, DurableSlotStatus::Unverified);

        // No valid alternate slot remains after B is Unverified -> rollback refuses.
        assert_eq!(
            rollback_slot_on_device(&mut dev, layout),
            Err(Ring3OtaError::NoRollbackTarget)
        );

        // Stage v3 into slot B and confirm trial boot -> Valid B.
        let (pkg_v3, _) = signed_pkg(&seed, 3, b"interos-v3-kernel");
        let (slot3, ver3) = stage_verified_package_on_device(
            &mut dev,
            layout,
            &pkg_v3,
            DEVICE_BOARD_ID,
            DEVICE_ARCH_ID,
            |k| *k == pk,
        )
        .expect("v3 stage");
        assert_eq!(slot3, Slot::SlotB);
        assert_eq!(ver3, 3);
        assert_eq!(confirm_trial_boot_on_device(&mut dev, layout), Ok(true));
        let rec_confirmed =
            read_ota_state_on_device(&mut dev, layout).expect("confirmed");
        assert_eq!(rec_confirmed.state.slot_b.status, DurableSlotStatus::Valid);
    }

    /// The staged slot holds the package itself, not just the image bytes.
    #[test]
    fn ring3_staging_writes_the_package_at_the_slot_payload() {
        let _guard = RING3_TEST_MUTEX.lock();
        OTA_UPDATE_TRUST.lock().clear();
        let layout = compact_layout();
        let mut dev = MemBlockDev::new(64);
        let seed = [0x9Au8; 32];
        let (pkg, pk) = signed_pkg(&seed, 2, b"interos-staged-package");

        let (slot, ver) = stage_verified_package_on_device(
            &mut dev,
            layout,
            &pkg,
            DEVICE_BOARD_ID,
            DEVICE_ARCH_ID,
            |k| *k == pk,
        )
        .expect("trusted v2 package must stage");
        assert_eq!(slot, Slot::SlotB);
        assert_eq!(ver, 2);

        // The slot payload is the package itself: a later verification pass
        // decodes the package from those bytes.
        let mut reopened = MemBlockDev {
            sectors: dev.sectors.clone(),
        };
        {
            let mut store2 = BlockDeviceOtaStore::new(&mut reopened, layout);
            let staged = store2
                .read_slot(slot)
                .expect("slot readable")
                .expect("slot holds content");
            assert_eq!(staged, pkg, "the slot payload is the package itself");
        }

        let record =
            read_ota_state_on_device(&mut reopened, layout).expect("state committed");
        assert_eq!(record.state.slot(slot).content_len, pkg.len() as u32);
        assert_eq!(
            record.state.slot(slot).content_digest,
            sha256_bytes(&pkg)
        );
    }

    /// The admission query answers the question and changes nothing on the
    /// media: a question must not change what is on the media.
    #[test]
    fn ring3_admission_query_never_writes_the_media() {
        let _guard = RING3_TEST_MUTEX.lock();
        OTA_UPDATE_TRUST.lock().clear();
        let layout = compact_layout();
        let mut dev = MemBlockDev::new(64);
        let seed = [0x7Cu8; 32];
        let (pkg, pk) = signed_pkg(&seed, 2, b"interos-admitted-package");

        // Stage first so the device has committed state to answer against.
        stage_verified_package_on_device(
            &mut dev,
            layout,
            &pkg,
            DEVICE_BOARD_ID,
            DEVICE_ARCH_ID,
            |k| *k == pk,
        )
        .expect("stage for the query");

        let before = dev.sectors.clone();

        // Admitted: the trusted publisher's package, newer than the floor.
        let (pkg_v3, _) = signed_pkg(&seed, 3, b"interos-admitted-package-v3");
        assert_eq!(
            package_admitted_on_device(&mut dev, layout, &pkg_v3, |k| *k == pk),
            Ok(3)
        );
        // Refused: an untrusted publisher, and a package that is not a package.
        assert_eq!(
            package_admitted_on_device(&mut dev, layout, &pkg_v3, |_| false),
            Err(Ring3OtaError::UntrustedPublisher)
        );
        assert_eq!(
            package_admitted_on_device(&mut dev, layout, b"not a package", |k| *k == pk),
            Err(Ring3OtaError::InvalidPackage)
        );

        assert_eq!(dev.sectors, before, "the query wrote to the media");
    }

    /// A post-quantum update root makes every classical package fail closed,
    /// and a trailing envelope is refused even with no root installed. The
    /// classical signature is never accepted as a substitute for the missing
    /// post-quantum half.
    #[test]
    fn ring3_pq_root_makes_classical_packages_fail_closed() {
        let _guard = RING3_TEST_MUTEX.lock();
        OTA_UPDATE_TRUST.lock().clear();
        let layout = compact_layout();
        let mut dev = MemBlockDev::new(64);
        let seed = [0x5Bu8; 32];
        let (pkg, pk) = signed_pkg(&seed, 2, b"interos-classical-package");

        // With no PQ root and a trusted publisher, the classical package is
        // admitted: the refusal below is the policy and not a broken path.
        assert_eq!(
            package_admitted_on_device(&mut dev, layout, &pkg, |k| *k == pk),
            Ok(2)
        );

        // Provision a post-quantum update root (the identifier space is the
        // envelope's; the bytes only matter for hybrid verification, which
        // this build does not run).
        let pq_key_id = sha256_bytes(&[0x6Cu8; 32]);
        assert!(OTA_UPDATE_TRUST
            .lock()
            .provision_update_pq_root(&pq_key_id, 2));

        // The same classical package is now refused: the device holds a PQ
        // root, so acceptance would require the post-quantum half.
        assert_eq!(
            package_admitted_on_device(&mut dev, layout, &pkg, |k| *k == pk),
            Err(Ring3OtaError::PqEnvelopeUnsupported)
        );
        // And staging it is refused the same way, before any write.
        assert_eq!(
            stage_verified_package_on_device(
                &mut dev,
                layout,
                &pkg,
                DEVICE_BOARD_ID,
                DEVICE_ARCH_ID,
                |k| *k == pk,
            ),
            Err(Ring3OtaError::PqEnvelopeUnsupported)
        );

        // A package carrying a trailing envelope is refused even with no root
        // installed: the envelope is a post-quantum claim this build cannot
        // verify.
        OTA_UPDATE_TRUST.lock().clear();
        let mut with_envelope = pkg.clone();
        with_envelope.extend_from_slice(b"IOSQ-fake-trailing-bytes");
        assert_eq!(
            package_admitted_on_device(&mut dev, layout, &with_envelope, |k| *k == pk),
            Err(Ring3OtaError::PqEnvelopeUnsupported)
        );
    }

    #[test]
    fn update_trust_registry_provisions_and_withdraws() {
        let _guard = RING3_TEST_MUTEX.lock();
        let mut trust = OtaUpdateTrust::new();
        let key = [0x11u8; 32];
        assert!(!trust.is_update_key_trusted(&key));
        assert!(trust.provision_update_key(&key));
        assert!(trust.is_update_key_trusted(&key));
        // The same key twice is not a second grant.
        assert!(!trust.provision_update_key(&key));

        let pq_id = [0x22u8; 32];
        assert!(!trust.has_update_pq_roots());
        assert!(trust.provision_update_pq_root(&pq_id, 2));
        assert!(trust.has_update_pq_roots());
        assert_eq!(trust.update_pq_root_count(), 1);
        assert!(!trust.provision_update_pq_root(&pq_id, 2));

        trust.clear();
        assert!(!trust.is_update_key_trusted(&key));
        assert!(!trust.has_update_pq_roots());
    }

    // -----------------------------------------------------------------------
    // Registry journal persistence: the commit image, restore-time
    // re-validation, and the fail-closed rule for records the device cannot
    // vouch for.
    // -----------------------------------------------------------------------

    /// The registry image round-trips: a registry published through the
    /// journal image and restored from it comes back entry for entry.
    #[test]
    fn the_registry_image_round_trips_through_restore() {
        let mut trust = OtaUpdateTrust::new();
        let key_a = [0x11u8; 32];
        let key_b = [0x33u8; 32];
        assert!(trust.provision_update_key(&key_a));
        assert!(trust.provision_update_key(&key_b));
        let pq_id = [0x22u8; 32];
        assert!(trust.provision_update_pq_root(&pq_id, 2));

        let image = trust.journal_image();
        let mut restored = OtaUpdateTrust::new();
        let n = restored
            .restore_from_journal_image(&image)
            .expect("the image must re-validate");
        assert_eq!(n, 2);
        assert!(restored.is_update_key_trusted(&key_a));
        assert!(restored.is_update_key_trusted(&key_b));
        assert!(restored.has_update_pq_roots());
        assert_eq!(restored.update_pq_root_count(), 1);
    }

    /// A record the device cannot vouch for is refused whole: bad magic,
    /// unknown version, counts past the registry's bounds, trailing bytes, a
    /// truncated image, a zero key, a duplicate key, a zero root identifier,
    /// an unknown scheme. Every one of these leaves the registry empty —
    /// fail closed, never inherited.
    #[test]
    fn restore_refuses_every_image_the_device_cannot_vouch_for() {
        let mut good = OtaUpdateTrust::new();
        let key = [0x11u8; 32];
        assert!(good.provision_update_key(&key));
        let pq_id = [0x22u8; 32];
        assert!(good.provision_update_pq_root(&pq_id, 2));
        let image = good.journal_image();

        let mut cases: Vec<Vec<u8>> = Vec::new();
        // Bad magic.
        let mut bad = image.clone();
        bad[0] ^= 0xFF;
        cases.push(bad);
        // Unknown version.
        let mut bad = image.clone();
        bad[4] = 9;
        cases.push(bad);
        // A count past the registry's bounds.
        let mut bad = image.clone();
        bad[5] = (MAX_UPDATE_KEYS + 1) as u8;
        cases.push(bad);
        // Trailing bytes.
        let mut bad = image.clone();
        bad.push(0);
        cases.push(bad);
        // A truncated image.
        cases.push(image[..image.len() - 1].to_vec());
        // A zero key.
        let mut bad = image.clone();
        bad[8..40].fill(0);
        cases.push(bad);
        // A zero root identifier.
        let mut bad = image.clone();
        bad[40..72].fill(0);
        cases.push(bad);
        // An unknown scheme (the root's algorithm byte).
        let mut bad = image.clone();
        bad[72] = 9;
        cases.push(bad);
        // A duplicate key: two records claiming the same key.
        let mut hand = Vec::new();
        hand.extend_from_slice(&OTA_TRUST_MAGIC);
        hand.push(OTA_TRUST_VERSION);
        hand.push(2); // two keys
        hand.push(0); // no pq roots
        hand.push(0); // reserved
        hand.extend_from_slice(&key);
        hand.extend_from_slice(&key);
        cases.push(hand);

        for (i, case) in cases.iter().enumerate() {
            let mut registry = OtaUpdateTrust::new();
            assert!(
                registry.restore_from_journal_image(case).is_err(),
                "case {i} must be refused",
            );
            assert!(!registry.is_update_key_trusted(&key));
            assert!(!registry.has_update_pq_roots());
        }
    }

    /// A durable provision rolls the registry back when the journal refuses
    /// the commit: the device does not keep a key it cannot make durable.
    /// (With no journal device bound — the host-test position — every commit
    /// fails, which is exactly the refusal this pins.)
    #[test]
    fn a_durable_provision_rolls_back_when_the_journal_refuses() {
        let _guard = RING3_TEST_MUTEX.lock();
        let mut trust = OtaUpdateTrust::new();
        let key = [0x44u8; 32];
        assert!(
            trust.provision_update_key_durable(&key).is_err(),
            "with no journal bound, the commit must fail",
        );
        assert!(
            !trust.is_update_key_trusted(&key),
            "a refused commit must not leave a phantom trust root in RAM",
        );
    }
}
