// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The A/B update engine: the ordering rules that make an update durable.
//!
//! THE ONE RULE EVERY METHOD HERE IS BUILT ON: the durable state is changed
//! first and the in-memory state second. A method computes the state it wants
//! to publish, writes it to the device, and adopts it in memory only after the
//! write has succeeded and been read back. When a write fails, the in-memory
//! state is re-read from the device, so the two can never disagree: the
//! engine reports exactly what the media holds, and the caller is told the
//! operation failed.
//!
//! WHAT THAT BUYS, IN THE WORDS OF THE FAILURE CASES THIS SUBSYSTEM HAS TO
//! SURVIVE:
//!
//! * A promotion whose commit fails leaves the slot exactly as it was. The
//!   slot is not marked valid, so it cannot be booted as a confirmed image.
//!   The engine then tries to record the slot as unverified, which is the
//!   fail-safe direction: it can only stop a boot, never start one.
//! * A boot failure whose commit fails does not silently decrement a counter
//!   that was never written. The error is returned, and the in-memory state
//!   is re-read from the device.
//! * An interrupted stage leaves an unverified candidate on the media that the
//!   boot policy refuses to select, and the slot that was running keeps
//!   running.
//! * A rollback is part of the same commit as the boot attempt it spent, so
//!   the device can never record "this slot is abandoned" while still
//!   pointing at it.

use alloc::vec::Vec;

use crate::package::{verify_package, PackageError, PACKAGE_IMAGE_OFFSET};
use crate::policy::{
    account_boot_failure, accepts_version, is_bootable_against_floor, mark_corrupted, mark_unverified, promote_to_testing,
    promote_to_valid, select_boot_slot, stage_candidate,
};
use crate::sha256::{constant_time_eq_32, sha256};
use crate::state::{OtaError, OtaState, Slot, SlotStatus};
use crate::store::OtaStore;

/// The A/B update engine over a durable store.
pub struct OtaEngine<S: OtaStore> {
    store: S,
    state: OtaState,
    fresh: bool,
}

impl<S: OtaStore> OtaEngine<S> {
    /// Opens the engine over `store`.
    ///
    /// The store is read here and nothing is written: opening must be safe to
    /// repeat on every boot, and a device that cannot be written must not be
    /// confused with a device that has nothing committed. Use
    /// [`OtaEngine::reconcile`] to perform the boot-time repair pass.
    pub fn open(store: S, current_version: u32) -> Result<OtaEngine<S>, OtaError> {
        let mut engine = OtaEngine {
            store,
            state: OtaState::initial(current_version),
            fresh: true,
        };
        if let Some(state) = engine.store.load()? {
            engine.state = state;
            engine.fresh = false;
        }
        Ok(engine)
    }

    /// The state the engine currently holds in memory.
    pub fn state(&self) -> &OtaState {
        &self.state
    }

    /// The store the engine writes through.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// The store the engine writes through, mutably.
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Whether the device has a committed state yet.
    pub fn is_fresh(&self) -> bool {
        self.fresh
    }

    /// The slot the device should boot, if any.
    pub fn boot_slot(&self) -> Option<Slot> {
        select_boot_slot(&self.state)
    }

    /// The slot an update would be staged into.
    pub fn inactive_slot(&self) -> Slot {
        self.state.active_slot.alternate()
    }

    /// Whether a candidate version may be installed.
    pub fn accepts_version(&self, version: u32) -> bool {
        accepts_version(&self.state, version)
    }

    /// Re-reads the durable state and adopts it.
    ///
    /// WHY THIS EXISTS: after a failed write the engine must not keep a state
    /// that the media does not hold. The device is the authority; re-reading
    /// it turns an uncertain outcome into a known one. If the re-read also
    /// fails, the in-memory state is left untouched and the caller is told the
    /// device could not be read.
    pub fn resync(&mut self) -> Result<(), OtaError> {
        match self.store.load()? {
            Some(state) => {
                self.state = state;
                self.fresh = false;
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// Writes `candidate` to the device and adopts it only on success.
    fn commit(&mut self, candidate: OtaState) -> Result<(), OtaError> {
        match self.store.save(&candidate) {
            Ok(()) => {
                self.state = candidate;
                Ok(())
            }
            Err(err) => {
                // The write did not succeed. Adopt whatever the device
                // actually holds so the in-memory state never claims more
                // than the media does, and report the failure.
                let _ = self.resync();
                Err(err)
            }
        }
    }

    /// Records that a slot's content failed verification.
    fn record_corruption(&mut self, slot: Slot) -> Result<(), OtaError> {
        let candidate = mark_corrupted(&self.state, slot);
        self.commit(candidate)
    }

    /// Verifies a slot's stored bytes against the digest the metadata names.
    ///
    /// `Ok(true)` means the bytes are present and match. `Ok(false)` means they
    /// are present and do NOT match, or are missing entirely. A slot whose
    /// metadata records no stored image (the factory image, which lives in the
    /// boot area and not in the OTA region) has nothing to verify and is
    /// reported as matching: the metadata record's own digest protects the
    /// recorded length, so this cannot be used to skip a check.
    fn verify_slot(&mut self, slot: Slot) -> Result<bool, OtaError> {
        let meta = self.state.slot(slot);
        let expected = meta.content_digest;
        let expected_len = meta.content_len as usize;
        if expected_len == 0 {
            // Only the factory baseline can be stored outside the OTA region.
            return Ok(slot == Slot::SlotA && meta.status == SlotStatus::Valid && expected == [0; 32]);
        }
        match self.store.read_slot(slot) {
            Ok(Some(bytes)) => Ok(bytes.len() == expected_len && constant_time_eq_32(&sha256(&bytes), &expected)),
            Ok(None) => Ok(false),
            // The bytes are there and they are not what the header says, or the
            // header itself is torn/invalid. That is a mismatch to be acted on,
            // not a device failure.
            Err(
                OtaError::SlotDigestMismatch
                | OtaError::SlotHeaderCorrupt
                | OtaError::SlotContentTooLarge,
            ) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Publishes an explicit state.
    ///
    /// The candidate is written to the device first and adopted in memory only
    /// after the write succeeded, exactly like every other transition here.
    pub fn commit_state(&mut self, candidate: OtaState) -> Result<(), OtaError> {
        self.commit(candidate)
    }

    /// The boot-time repair pass.
    ///
    /// It does three things, in this order:
    ///
    /// 1. On a device that has never been updated, it records the factory
    ///    baseline, so the device has a durable state from the first boot.
    /// 2. It re-verifies a slot that is on a trial boot. A trial slot whose
    ///    bytes no longer match is marked corrupted, so it is never booted.
    /// 3. It makes sure the active slot may be booted at all. If it may not,
    ///    and the other slot may, the pointer moves to the other slot and the
    ///    move is committed — a durable rollback, not an in-memory one.
    pub fn reconcile(&mut self) -> Result<(), OtaError> {
        if self.fresh {
            let candidate = self.state;
            self.commit(candidate)?;
            self.fresh = false;
            return Ok(());
        }

        // Verify both a trial and any previously confirmed candidate that
        // may become the boot target. A valid status is not a media check.
        for _ in 0..2 {
            let Some(slot) = select_boot_slot(&self.state) else { break; };
            if self.verify_slot(slot)? { break; }
            self.record_corruption(slot)?;
        }

        if let Some(boot) = select_boot_slot(&self.state) {
            if boot != self.state.active_slot {
                let mut candidate = self.state;
                candidate.active_slot = boot;
                self.commit(candidate)?;
            }
        }
        Ok(())
    }

    /// Writes an image into the inactive slot and selects it for a trial boot.
    ///
    /// THE ORDER OF THE STEPS, and why each one is where it is:
    ///
    /// 1. The bytes are written to the inactive slot and flushed.
    /// 2. The bytes are read back and re-hashed. A write that did not land is
    ///    caught here, before any metadata names the slot.
    /// 3. The candidate is committed with the status `Unverified`. The durable
    ///    record now knows the candidate's version and digest, and the boot
    ///    policy still refuses to select it.
    /// 4. The bytes are read back and re-hashed a second time, immediately
    ///    before the candidate is selected.
    /// 5. The candidate is committed with the status `Testing` and the active
    ///    pointer moves to it.
    ///
    /// A crash between steps 3 and 5 leaves an unverified candidate on the
    /// media and the previously active slot still selected: the device keeps
    /// booting what it was booting, and the candidate is not booted.
    pub fn stage_image(
        &mut self,
        version: u32,
        image: &[u8],
        expected_digest: &[u8; 32],
    ) -> Result<Slot, OtaError> {
        if !self.accepts_version(version) {
            return Err(OtaError::AntiRollback);
        }
        if image.is_empty() { return Err(OtaError::SlotContentMissing); }
        if image.len() > u32::MAX as usize { return Err(OtaError::SlotContentTooLarge); }
        if !constant_time_eq_32(&sha256(image), expected_digest) {
            return Err(OtaError::SlotDigestMismatch);
        }
        if self.state.active().status == SlotStatus::Testing {
            // Preserve the only rollback slot until the trial is resolved.
            return Err(OtaError::SlotNotBootable);
        }
        let target = self.inactive_slot();
        if self.state.slot(target).status.is_bootable() {
            // Retire the old metadata before overwriting its bytes. A power
            // loss during the write must not leave a valid-looking old slot.
            self.commit(mark_unverified(&self.state, target))?;
        }

        self.store.write_slot(target, image)?;

        let observed = match self.store.read_slot(target)? {
            Some(bytes) => sha256(&bytes),
            None => return Err(OtaError::SlotContentMissing),
        };
        if !constant_time_eq_32(&observed, expected_digest) {
            return Err(OtaError::SlotDigestMismatch);
        }

        let candidate = stage_candidate(
            &self.state,
            target,
            version,
            image.len() as u32,
            *expected_digest,
        );
        self.commit(candidate)?;

        let observed = match self.store.read_slot(target)? {
            Some(bytes) => sha256(&bytes),
            None => return Err(OtaError::SlotContentMissing),
        };
        if !constant_time_eq_32(&observed, expected_digest) {
            // The candidate stays durably `Unverified`. It is not selected,
            // and the boot policy will not select it.
            return Err(OtaError::SlotDigestMismatch);
        }

        let testing = promote_to_testing(&self.state, target);
        self.commit(testing)?;
        Ok(target)
    }

    /// Verifies a signed update package and stages its image into the inactive
    /// slot for a trial boot.
    ///
    /// Signature, board, architecture, anti-rollback version floor, and payload
    /// digest are all verified before any sector is written to the device.
    pub fn stage_package(
        &mut self,
        package: &[u8],
        expected_board: u32,
        expected_architecture: u32,
        signature_is_valid: impl Fn(&[u8; 32], &[u8; 64], &[u8]) -> bool,
    ) -> Result<Slot, OtaError> {
        let minimum_version = self.state.highest_version().saturating_add(1);
        let manifest = verify_package(
            package,
            expected_board,
            expected_architecture,
            minimum_version,
            signature_is_valid,
        )
        .map_err(map_package_error)?;
        let image_end = PACKAGE_IMAGE_OFFSET
            .checked_add(manifest.image_len as usize)
            .ok_or(OtaError::SlotContentMissing)?;
        let image = &package[PACKAGE_IMAGE_OFFSET..image_end];
        self.stage_image(manifest.version, image, &manifest.image_digest)
    }

    /// Records that the active slot's boot succeeded.
    ///
    /// THE PROMOTION IS A THREE-PART OPERATION, and the order is the whole
    /// point of this method:
    ///
    /// 1. The slot's bytes are read back from the device and re-hashed
    ///    against the digest the metadata recorded when the slot was staged.
    ///    A slot whose bytes do not match is never promoted.
    /// 2. The `Valid` state is written to the device.
    /// 3. Only after that write has succeeded and been read back does the
    ///    in-memory state become `Valid`.
    ///
    /// If step 2 fails, the in-memory state is re-read from the device, so
    /// the engine never claims a promotion the media does not hold, and the
    /// failure is returned. The engine then tries to record the slot as
    /// `Unverified`: that is the fail-safe direction, because it can only stop
    /// the slot from being booted, never start it.
    pub fn commit_successful_boot(&mut self) -> Result<(), OtaError> {
        let active = self.state.active_slot;
        if !is_bootable_against_floor(&self.state, active) {
            return Err(OtaError::SlotNotBootable);
        }
        match self.state.slot(active).status {
            SlotStatus::Valid => {
                if self.verify_slot(active)? { return Ok(()); }
                self.record_corruption(active)?;
                return Err(OtaError::SlotDigestMismatch);
            }
            SlotStatus::Testing => {}
            _ => return Err(OtaError::SlotNotBootable),
        }

        if !self.store.holds_slot_content() {
            return Err(OtaError::SlotContentUnsupported);
        }

        let expected = self.state.slot(active).content_digest;
        let expected_len = self.state.slot(active).content_len as usize;
        let observed = match self.store.read_slot(active) {
            Ok(Some(bytes)) if expected_len != 0 && bytes.len() == expected_len => sha256(&bytes),
            Ok(Some(_)) => {
                self.record_corruption(active)?;
                return Err(OtaError::SlotDigestMismatch);
            }
            Ok(None) => return Err(OtaError::SlotContentMissing),
            Err(
                err @ (OtaError::SlotDigestMismatch
                | OtaError::SlotHeaderCorrupt
                | OtaError::SlotContentTooLarge),
            ) => {
                self.record_corruption(active)?;
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        if !constant_time_eq_32(&observed, &expected) {
            self.record_corruption(active)?;
            return Err(OtaError::SlotDigestMismatch);
        }

        let candidate = promote_to_valid(&self.state, active);
        match self.store.save(&candidate) {
            Ok(()) => {
                self.state = candidate;
                Ok(())
            }
            Err(_) => {
                // The promotion did not reach the device. Re-read what the
                // device holds, then record the slot as unverified so it
                // cannot be booted as a confirmed image. The store's own
                // reason is deliberately not what the caller is told: the
                // contract of this call is that the *commit* failed, and
                // `PersistenceFailed` is the one answer that stays true
                // whatever the lower layer said.
                let _ = self.resync();
                let poison = mark_unverified(&self.state, active);
                match self.store.save(&poison) {
                    Ok(()) => {
                        self.state = poison;
                        Err(OtaError::PersistenceFailed)
                    }
                    Err(_) => {
                        let _ = self.resync();
                        Err(OtaError::PersistenceFailed)
                    }
                }
            }
        }
    }

    /// Records that the active slot failed to boot, and rolls back when the
    /// boot attempts are exhausted.
    ///
    /// The persistence error is returned, never swallowed: a counter that was
    /// never written must not look like a counter that was. The rollback is
    /// part of the same commit as the spent attempt, so the device can never
    /// hold "this slot is abandoned" while its pointer still names it.
    pub fn handle_boot_failure(&mut self) -> Result<Slot, OtaError> {
        let active = self.state.active_slot;
        let mut candidate = account_boot_failure(&self.state);
        if candidate.active_slot != active {
            let alternate = candidate.active_slot;
            // Automatic rollback must verify the fallback just as explicit
            // rollback does. Persist both corrupted states together if no
            // verified fallback remains.
            match self.verify_slot(alternate) {
                Ok(true) => {}
                Ok(false) => {
                    candidate = mark_corrupted(&candidate, alternate);
                    self.commit(candidate)?;
                    return Err(OtaError::NoBootableSlot);
                }
                Err(error) => {
                    // Do not publish a corrupted active slot with an
                    // apparently bootable alternate: boot_slot would then
                    // select an image whose read failed. Leave the previous
                    // durable trial state intact and retry verification.
                    return Err(error);
                }
            }
        }
        self.commit(candidate)?;
        if select_boot_slot(&self.state).is_none() {
            return Err(OtaError::NoBootableSlot);
        }
        Ok(self.state.active_slot)
    }

    /// Immediately rolls back from the active slot to the alternate bootable
    /// slot, marking the abandoned slot `Corrupted` in the same commit.
    pub fn rollback(&mut self) -> Result<Slot, OtaError> {
        let active = self.state.active_slot;
        let alternate = active.alternate();
        if !is_bootable_against_floor(&self.state, alternate) {
            return Err(OtaError::NoBootableSlot);
        }
        if !self.verify_slot(alternate)? {
            self.record_corruption(alternate)?;
            return Err(OtaError::NoBootableSlot);
        }
        let mut candidate = mark_corrupted(&self.state, active);
        candidate.active_slot = alternate;
        self.commit(candidate)?;
        Ok(alternate)
    }

    /// The bytes the given slot holds, read back and verified.
    pub fn read_slot(&mut self, slot: Slot) -> Result<Option<Vec<u8>>, OtaError> {
        self.store.read_slot(slot)
    }
}

/// Maps package verification failures to the OTA store/engine error vocabulary.
fn map_package_error(err: PackageError) -> OtaError {
    match err {
        PackageError::VersionTooOld { .. } => OtaError::AntiRollback,
        PackageError::DigestMismatch => OtaError::SlotDigestMismatch,
        PackageError::ImageTruncated => OtaError::SlotContentMissing,
        PackageError::TooShort
        | PackageError::BadMagic
        | PackageError::BadFormatVersion
        | PackageError::BadHeaderLength
        | PackageError::BadSignedLength
        | PackageError::WrongBoard { .. }
        | PackageError::WrongArchitecture { .. }
        | PackageError::SignatureInvalid => OtaError::SlotHeaderCorrupt,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake_device::FakeDevice;
    use crate::package::{
        build_package, PackageManifest, ARCH_AARCH64, ARCH_X86_64, BOARD_X86_QEMU_PHONE,
    };
    use crate::state::SECTOR_SIZE;
    use crate::store::{BlockDeviceOtaStore, Layout};
    use alloc::vec;

    const TEST_SECTORS: u32 = 4096;
    const BASE_VERSION: u32 = 100;

    fn test_layout() -> Layout {
        Layout::default_ota_region()
    }

    fn open_reconciled(device: FakeDevice) -> OtaEngine<BlockDeviceOtaStore<FakeDevice>> {
        let mut engine =
            OtaEngine::open(BlockDeviceOtaStore::new(device, test_layout()), BASE_VERSION)
                .expect("open");
        engine.reconcile().expect("reconcile");
        engine
    }

    fn signed_pkg(version: u32, fill: u8, sectors: usize) -> (Vec<u8>, Vec<u8>) {
        let image = vec![fill; sectors * SECTOR_SIZE];
        let manifest = PackageManifest::for_image(
            &image,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            version,
            [0x11u8; 32],
        )
        .with_signature([0x22u8; 64]);
        let pkg = build_package(&manifest, &image);
        (pkg, image)
    }

    #[test]
    fn stage_package_verifies_signature_and_promotes_to_testing() {
        let mut engine = open_reconciled(FakeDevice::new(TEST_SECTORS));
        let (pkg, image) = signed_pkg(BASE_VERSION + 1, 0xAB, 3);

        let slot = engine
            .stage_package(&pkg, BOARD_X86_QEMU_PHONE, ARCH_X86_64, |_, _, _| true)
            .expect("stage_package");
        assert_eq!(slot, Slot::SlotB);
        assert_eq!(engine.boot_slot(), Some(Slot::SlotB));
        assert_eq!(engine.state().slot(Slot::SlotB).status, SlotStatus::Testing);

        engine.commit_successful_boot().expect("confirm");
        assert_eq!(engine.state().slot(Slot::SlotB).status, SlotStatus::Valid);

        let mut reopened = open_reconciled(engine.store().device().clone_media());
        assert_eq!(reopened.boot_slot(), Some(Slot::SlotB));
        assert_eq!(reopened.read_slot(Slot::SlotB).expect("read"), Some(image));
    }

    #[test]
    fn stage_package_rejects_bad_signature_board_arch_and_rollback_without_touching_media() {
        let mut engine = open_reconciled(FakeDevice::new(TEST_SECTORS));
        let writes_before = engine.store().device().writes;
        let (pkg, _) = signed_pkg(BASE_VERSION + 1, 0xCD, 2);

        assert_eq!(
            engine
                .stage_package(&pkg, BOARD_X86_QEMU_PHONE, ARCH_X86_64, |_, _, _| false)
                .err(),
            Some(OtaError::SlotHeaderCorrupt)
        );
        assert_eq!(
            engine
                .stage_package(&pkg, BOARD_X86_QEMU_PHONE + 1, ARCH_X86_64, |_, _, _| true)
                .err(),
            Some(OtaError::SlotHeaderCorrupt)
        );
        assert_eq!(
            engine
                .stage_package(&pkg, BOARD_X86_QEMU_PHONE, ARCH_AARCH64, |_, _, _| true)
                .err(),
            Some(OtaError::SlotHeaderCorrupt)
        );

        let (old_pkg, _) = signed_pkg(BASE_VERSION, 0xEE, 2);
        assert_eq!(
            engine
                .stage_package(&old_pkg, BOARD_X86_QEMU_PHONE, ARCH_X86_64, |_, _, _| true)
                .err(),
            Some(OtaError::AntiRollback)
        );

        assert_eq!(engine.store().device().writes, writes_before);
        assert_eq!(engine.boot_slot(), Some(Slot::SlotA));
    }

    #[test]
    fn interrupted_stage_package_mid_payload_mid_header_and_mid_metadata_leaves_previous_slot_bootable() {
        let layout = test_layout();
        let base_engine = open_reconciled(FakeDevice::new(TEST_SECTORS));
        let (pkg, _) = signed_pkg(BASE_VERSION + 1, 0x77, 3);

        // Mid-payload power cut: fail on 2nd sector write.
        let mut dev_payload = base_engine.store().device().clone_media();
        dev_payload.fail_nth_write = Some(2);
        let mut eng_payload = open_reconciled(dev_payload);
        assert!(eng_payload
            .stage_package(&pkg, BOARD_X86_QEMU_PHONE, ARCH_X86_64, |_, _, _| true)
            .is_err());
        let recovered = open_reconciled(eng_payload.store().device().clone_media());
        assert_eq!(recovered.boot_slot(), Some(Slot::SlotA));
        assert_eq!(recovered.state().slot(Slot::SlotA).status, SlotStatus::Valid);

        // Mid-header power cut: partial write on Slot B header.
        let mut dev_header = base_engine.store().device().clone_media();
        dev_header.partial_write = Some((layout.slot_base(Slot::SlotB), 24));
        let mut eng_header = open_reconciled(dev_header);
        assert!(eng_header
            .stage_package(&pkg, BOARD_X86_QEMU_PHONE, ARCH_X86_64, |_, _, _| true)
            .is_err());
        let recovered = open_reconciled(eng_header.store().device().clone_media());
        assert_eq!(recovered.boot_slot(), Some(Slot::SlotA));
        assert_eq!(recovered.state().slot(Slot::SlotA).status, SlotStatus::Valid);

        // Mid-metadata power cut during Unverified commit (targets meta_b_lba after initial reconcile wrote meta_a_lba).
        let mut dev_meta_unverified = base_engine.store().device().clone_media();
        dev_meta_unverified.partial_write = Some((layout.meta_b_lba, 40));
        let mut eng_meta1 = open_reconciled(dev_meta_unverified);
        assert!(eng_meta1
            .stage_package(&pkg, BOARD_X86_QEMU_PHONE, ARCH_X86_64, |_, _, _| true)
            .is_err());
        let recovered = open_reconciled(eng_meta1.store().device().clone_media());
        assert_eq!(recovered.boot_slot(), Some(Slot::SlotA));
        assert_eq!(recovered.state().slot(Slot::SlotA).status, SlotStatus::Valid);

        // Mid-metadata power cut during Testing commit (targets meta_a_lba after Unverified wrote meta_b_lba).
        let mut dev_meta_testing = base_engine.store().device().clone_media();
        dev_meta_testing.partial_write = Some((layout.meta_a_lba, 40));
        let mut eng_meta2 = open_reconciled(dev_meta_testing);
        assert!(eng_meta2
            .stage_package(&pkg, BOARD_X86_QEMU_PHONE, ARCH_X86_64, |_, _, _| true)
            .is_err());
        let recovered = open_reconciled(eng_meta2.store().device().clone_media());
        assert_eq!(recovered.boot_slot(), Some(Slot::SlotA));
        assert_eq!(recovered.state().slot(Slot::SlotB).status, SlotStatus::Unverified);
    }

    #[test]
    fn rollback_and_reconcile_recover_from_corrupt_trial_slot_and_exhausted_tries() {
        let layout = test_layout();
        let mut engine = open_reconciled(FakeDevice::new(TEST_SECTORS));

        // 1. Explicit rollback from a Testing slot.
        let (pkg1, _) = signed_pkg(BASE_VERSION + 1, 0x12, 2);
        engine
            .stage_package(&pkg1, BOARD_X86_QEMU_PHONE, ARCH_X86_64, |_, _, _| true)
            .expect("stage 1");
        assert_eq!(engine.rollback().expect("rollback"), Slot::SlotA);
        assert_eq!(engine.boot_slot(), Some(Slot::SlotA));
        assert_eq!(engine.state().slot(Slot::SlotB).status, SlotStatus::Corrupted);

        // 2. Corrupt header on a Testing slot -> reconcile marks Corrupted and rolls back to SlotA.
        let (pkg2, _) = signed_pkg(BASE_VERSION + 2, 0x34, 2);
        engine
            .stage_package(&pkg2, BOARD_X86_QEMU_PHONE, ARCH_X86_64, |_, _, _| true)
            .expect("stage 2");
        let mut dev = engine.store().device().clone_media();
        dev.corrupt(layout.slot_base(Slot::SlotB), 28, 0xFF);
        let recovered = open_reconciled(dev);
        assert_eq!(recovered.boot_slot(), Some(Slot::SlotA));
        assert_eq!(recovered.state().slot(Slot::SlotB).status, SlotStatus::Corrupted);

        // 3. Exhausting boot tries rolls back to SlotA.
        let mut engine = recovered;
        let (pkg3, _) = signed_pkg(BASE_VERSION + 3, 0x56, 2);
        engine
            .stage_package(&pkg3, BOARD_X86_QEMU_PHONE, ARCH_X86_64, |_, _, _| true)
            .expect("stage 3");
        assert_eq!(engine.handle_boot_failure().expect("fail 1"), Slot::SlotB);
        assert_eq!(engine.handle_boot_failure().expect("fail 2"), Slot::SlotB);
        assert_eq!(engine.handle_boot_failure().expect("fail 3"), Slot::SlotA);
        let after_reboot = open_reconciled(engine.store().device().clone_media());
        assert_eq!(after_reboot.boot_slot(), Some(Slot::SlotA));
    }

    #[test]
    fn engine_never_touches_userdata_partition_across_full_lifecycle() {
        let layout = test_layout();
        let mut device = FakeDevice::new(TEST_SECTORS);
        let sentinel = [0x5Au8; SECTOR_SIZE];
        for lba in 1..layout.meta_a_lba {
            device.poke(lba, 0, &sentinel);
        }
        for lba in layout.total_sectors()..TEST_SECTORS {
            device.poke(lba, 0, &sentinel);
        }

        let mut engine = open_reconciled(device);
        let (pkg1, _) = signed_pkg(BASE_VERSION + 1, 0xAA, 2);
        engine
            .stage_package(&pkg1, BOARD_X86_QEMU_PHONE, ARCH_X86_64, |_, _, _| true)
            .expect("stage B");
        engine.commit_successful_boot().expect("confirm B");

        let (pkg2, _) = signed_pkg(BASE_VERSION + 2, 0xBB, 2);
        engine
            .stage_package(&pkg2, BOARD_X86_QEMU_PHONE, ARCH_X86_64, |_, _, _| true)
            .expect("stage A");
        engine.rollback().expect("rollback to B");

        let reopened = open_reconciled(engine.store().device().clone_media());
        assert_eq!(reopened.boot_slot(), Some(Slot::SlotB));
        for lba in 1..layout.meta_a_lba {
            assert_eq!(
                reopened.store().device().sector(lba),
                &sentinel,
                "user-data before OTA LBA {lba} modified"
            );
        }
        for lba in layout.total_sectors()..TEST_SECTORS {
            assert_eq!(
                reopened.store().device().sector(lba),
                &sentinel,
                "user-data after OTA LBA {lba} modified"
            );
        }
    }
}
