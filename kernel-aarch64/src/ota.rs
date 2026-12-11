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
        caps.mint(CapabilityType::OtaUpdateManagement, Rights::WRITE, None);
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
