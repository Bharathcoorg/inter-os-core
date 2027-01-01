// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Host-runnable tests for the A/B OTA state machine and its durable store.
//!
//! EVERY TEST HERE RUNS ON AN x86_64 HOST with no emulator and no target
//! toolchain, because the whole point of splitting the architecture-neutral
//! logic into its own crate is that the failure cases can be tested cheaply
//! and exhaustively. The fault-injecting fake block device in `fake_device.rs`
//! is the instrument: it can fail a write at any sector, land a sector
//! half-written, fail a flush, refuse a read, shrink the device or corrupt
//! the media under the store's feet.

use std::prelude::v1::*;

use crate::engine::OtaEngine;
use crate::fake_device::FakeDevice;
use crate::policy::{account_boot_failure, select_boot_slot};
use crate::sha256::sha256;
use crate::state::{MetadataRecord, OtaError, OtaState, Slot, SlotStatus};
use crate::store::{BlockDeviceOtaStore, Layout, OtaStore};

const DEVICE_SECTORS: u32 = 4096;
const CURRENT_VERSION: u32 = 540;

fn layout() -> Layout {
    Layout::default_ota_region()
}

fn fresh_device() -> FakeDevice {
    FakeDevice::new(DEVICE_SECTORS)
}

fn engine(device: FakeDevice) -> OtaEngine<BlockDeviceOtaStore<FakeDevice>> {
    let mut engine = OtaEngine::open(BlockDeviceOtaStore::new(device, layout()), CURRENT_VERSION)
        .expect("the engine must open");
    engine.reconcile().expect("the first reconcile must succeed");
    engine
}

/// A payload and the digest the metadata will name.
fn payload(version: u32) -> (Vec<u8>, [u8; 32]) {
    let bytes = format!("inter-os aarch64 ota payload version {version}").into_bytes();
    let digest = sha256(&bytes);
    (bytes, digest)
}

/// Stages a candidate and returns the slot it landed in.
fn stage(engine: &mut OtaEngine<BlockDeviceOtaStore<FakeDevice>>, version: u32) -> Slot {
    let (bytes, digest) = payload(version);
    engine
        .stage_image(version, &bytes, &digest)
        .expect("the stage must succeed")
}

// ---------------------------------------------------------------------------
// The hash the whole subsystem trusts.
// ---------------------------------------------------------------------------

/// The SHA-256 this crate trusts is the standard one. A state machine that
/// hashes differently from the kernel would compare a payload against a
/// digest the kernel never produced, and every promotion would fail.
#[test]
fn sha256_matches_the_fips_test_vectors() {
    assert_eq!(
        sha256(b""),
        [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
            0x78, 0x52, 0xb8, 0x55,
        ]
    );
    assert_eq!(
        sha256(b"abc"),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ]
    );
}

// ---------------------------------------------------------------------------
// The metadata record.
// ---------------------------------------------------------------------------

/// A record survives the trip through the media and comes back byte for byte.
#[test]
fn a_metadata_record_round_trips() {
    let state = OtaState::initial(CURRENT_VERSION);
    let record = MetadataRecord {
        generation: 7,
        state,
    };
    let bytes = record.encode();
    let (decoded, auth) = MetadataRecord::decode_with_auth(&bytes).expect("must decode");
    assert_eq!(decoded, record);
    // An encoded-by-the-writer record is unsealed unless the writer sealed
    // it; the plain encoder publishes version 1.
    assert_eq!(auth, crate::state::RecordAuth::Unsealed);
}

/// A single flipped byte in a record makes it not a record at all. This is
/// what makes a torn write harmless rather than merely unlikely.
#[test]
fn a_tampered_metadata_record_is_refused() {
    let record = MetadataRecord {
        generation: 7,
        state: OtaState::initial(CURRENT_VERSION),
    };
    let mut bytes = record.encode();
    bytes[70] ^= 0x01;
    assert_eq!(
        MetadataRecord::decode(&bytes).err(),
        Some(OtaError::MetadataCorrupt),
        "a record whose digest does not verify must not be believed",
    );
}

/// A record that was never written is not an error, it is an absence.
#[test]
fn an_empty_sector_holds_no_record() {
    assert_eq!(
        MetadataRecord::decode(&[0u8; 512]).err(),
        Some(OtaError::MetadataCorrupt)
    );
}

// ---------------------------------------------------------------------------
// The store.
// ---------------------------------------------------------------------------

/// A fresh device has no committed state, and the engine's baseline is the
/// factory image.
#[test]
fn a_fresh_device_has_no_committed_state() {
    let device = fresh_device();
    let mut store = BlockDeviceOtaStore::new(device, layout());
    assert_eq!(store.load().expect("the load must succeed"), None);
}

/// A committed state is on the device and comes back after a power cycle.
#[test]
fn a_committed_state_survives_a_power_cycle() {
    let device = fresh_device();
    let mut store = BlockDeviceOtaStore::new(device, layout());
    let state = OtaState::initial(CURRENT_VERSION);
    store.save(&state).expect("the commit must succeed");

    // The power cycle: the media is kept, the engine is not.
    let mut reopened = BlockDeviceOtaStore::new(store.device().clone_media(), layout());
    assert_eq!(reopened.load().expect("the load must succeed"), Some(state));
}

/// The commit is confirmed by reading the record back off the device, so the
/// generation the device holds is the generation that was committed.
#[test]
fn a_commit_is_confirmed_by_a_read_back() {
    let device = fresh_device();
    let mut store = BlockDeviceOtaStore::new(device, layout());
    store.save(&OtaState::initial(CURRENT_VERSION)).expect("commit");
    assert_eq!(store.next_generation(), 1);
}

/// The second commit goes to the other metadata copy, so the newest record is
/// never the one being overwritten.
#[test]
fn a_commit_writes_to_the_copy_that_is_not_the_newest() {
    let device = fresh_device();
    let mut store = BlockDeviceOtaStore::new(device, layout());
    store.save(&OtaState::initial(CURRENT_VERSION)).expect("commit 1");
    assert_eq!(store.device().write_log.last().copied(), Some(layout().meta_a_lba));
    store.save(&OtaState::initial(CURRENT_VERSION)).expect("commit 2");
    assert_eq!(store.device().write_log.last().copied(), Some(layout().meta_b_lba));
    store.save(&OtaState::initial(CURRENT_VERSION)).expect("commit 3");
    assert_eq!(store.device().write_log.last().copied(), Some(layout().meta_a_lba));
}

/// A torn newest copy is discarded and the older one is selected. This is the
/// "a crash between the two metadata copies leaves the previous generation
/// selected" invariant, seen from the reader's side.
#[test]
fn a_corrupted_newest_metadata_copy_falls_back_to_the_older_one() {
    let device = fresh_device();
    let mut store = BlockDeviceOtaStore::new(device, layout());
    store.save(&OtaState::initial(CURRENT_VERSION)).expect("commit 1");
    let mut second = OtaState::initial(CURRENT_VERSION);
    second.slot_b.version = 550;
    store.save(&second).expect("commit 2");

    // The newest copy (B) is garbled.
    let mut device = store.device().clone_media();
    device.corrupt(layout().meta_b_lba, 30, 0xFF);

    let mut reopened = BlockDeviceOtaStore::new(device, layout());
    let recovered = reopened.load().expect("the load must succeed").expect("a state");
    assert_eq!(
        recovered.slot_b.version, 0,
        "the corrupted copy must not be selected"
    );
}

/// A commit that never lands leaves the previous generation selected.
#[test]
fn an_interrupted_commit_leaves_the_previous_generation_selected() {
    let device = fresh_device();
    let mut store = BlockDeviceOtaStore::new(device, layout());
    store.save(&OtaState::initial(CURRENT_VERSION)).expect("commit 1");
    let mut second = OtaState::initial(CURRENT_VERSION);
    second.slot_b.version = 550;

    // The write of the second record fails.
    let mut failing = store.device().clone_media();
    failing.fail_next_write = true;
    let mut failing_store = BlockDeviceOtaStore::new(failing, layout());
    assert!(failing_store.save(&second).is_err());

    // The device still holds the first generation.
    let mut reopened = BlockDeviceOtaStore::new(store.device().clone_media(), layout());
    let recovered = reopened.load().expect("the load must succeed").expect("a state");
    assert_eq!(recovered.slot_b.version, 0);
    assert_eq!(reopened.next_generation(), 1);
}

/// A sector that lands half-written is not a record: its digest does not
/// verify, so the reader falls back to the other copy.
#[test]
fn a_half_written_metadata_copy_is_discarded() {
    let device = fresh_device();
    let mut store = BlockDeviceOtaStore::new(device, layout());
    store.save(&OtaState::initial(CURRENT_VERSION)).expect("commit 1");
    let mut second = OtaState::initial(CURRENT_VERSION);
    second.slot_b.version = 550;

    let mut failing = store.device().clone_media();
    failing.partial_write = Some((layout().meta_b_lba, 40));
    let mut failing_store = BlockDeviceOtaStore::new(failing, layout());
    assert!(failing_store.save(&second).is_err());

    let mut reopened = BlockDeviceOtaStore::new(store.device().clone_media(), layout());
    let recovered = reopened.load().expect("the load must succeed").expect("a state");
    assert_eq!(recovered.slot_b.version, 0);
}

/// Two copies at the same generation with different contents cannot be
/// resolved, and the store refuses rather than guessing which image to boot.
#[test]
fn two_copies_at_the_same_generation_with_different_contents_are_refused() {
    let device = fresh_device();
    let mut store = BlockDeviceOtaStore::new(device, layout());
    let mut first = OtaState::initial(CURRENT_VERSION);
    first.slot_b.version = 550;
    store.save(&first).expect("commit");

    // A foreign writer publishes a different record at the same generation.
    let mut other = first;
    other.slot_b.version = 551;
    let bytes = MetadataRecord {
        generation: 1,
        state: other,
    }
    .encode();
    let mut device = store.device().clone_media();
    device.poke(layout().meta_b_lba, 0, &bytes);

    let mut reopened = BlockDeviceOtaStore::new(device, layout());
    assert_eq!(
        reopened.load().err(),
        Some(OtaError::MetadataAmbiguous),
        "an ambiguous generation must be refused, not guessed",
    );
}

/// The store writes only inside its own region. A user-data sector next to the
/// OTA region is never touched.
#[test]
fn the_store_never_writes_outside_its_region() {
    let mut device = fresh_device();
    device.poke(100, 0, b"USER DATA");
    let before = device.sector(100).to_vec();

    let mut engine = engine(device);
    let (bytes, digest) = payload(550);
    engine.stage_image(550, &bytes, &digest).expect("stage");
    engine.commit_successful_boot().expect("promote");
    engine.handle_boot_failure().expect("failure");

    let device = engine.store().device();
    assert_eq!(device.sector(100), before.as_slice(), "user data must survive");
    let region_start = layout().meta_a_lba;
    let region_end = layout().total_sectors();
    for lba in &device.write_log {
        assert!(
            *lba >= region_start && *lba < region_end,
            "a write to LBA {lba} is outside the OTA region",
        );
    }
}

/// A device that still has to boot something is refused: the OTA region must
/// not be written over a boot area.
#[test]
fn a_bootable_device_is_refused() {
    let mut device = fresh_device();
    device.install_boot_signature();
    let mut store = BlockDeviceOtaStore::new(device, layout());
    assert_eq!(
        store.save(&OtaState::initial(CURRENT_VERSION)).err(),
        Some(OtaError::BootDeviceProtected),
    );
}

/// A device smaller than the OTA region is refused rather than written past
/// its end.
#[test]
fn a_device_too_small_for_the_region_is_refused() {
    let device = FakeDevice::new(16);
    let mut store = BlockDeviceOtaStore::new(device, layout());
    assert_eq!(store.load().err(), Some(OtaError::LayoutOutOfRange));
}

// ---------------------------------------------------------------------------
// Slot content.
// ---------------------------------------------------------------------------

/// A staged slot's bytes are read back from the device and re-hashed.
#[test]
fn a_staged_slot_is_read_back_and_verified() {
    let mut engine = engine(fresh_device());
    let (bytes, digest) = payload(550);
    let slot = engine.stage_image(550, &bytes, &digest).expect("stage");
    let read_back = engine.read_slot(slot).expect("read").expect("content");
    assert_eq!(read_back, bytes);
    assert_eq!(sha256(&read_back), digest);
}

/// A payload byte that changed on the media is detected when the slot is read
/// back, and the slot is never promoted.
#[test]
fn a_corrupted_payload_is_detected_and_never_promoted() {
    let mut engine = engine(fresh_device());
    let (bytes, digest) = payload(550);
    let slot = engine.stage_image(550, &bytes, &digest).expect("stage");

    // The media is altered behind the engine's back.
    let payload_lba = layout().slot_payload_base(slot);
    engine.store_mut().device_mut().corrupt(payload_lba, 3, 0xFF);

    assert_eq!(
        engine.read_slot(slot).err(),
        Some(OtaError::SlotDigestMismatch),
        "a changed payload must not read back as the staged image",
    );
    assert_eq!(
        engine.commit_successful_boot().err(),
        Some(OtaError::SlotDigestMismatch),
        "a slot whose bytes changed must never be promoted",
    );
}

/// A slot whose header is gone holds no image.
#[test]
fn a_slot_without_a_header_holds_no_image() {
    let mut engine = engine(fresh_device());
    let (bytes, digest) = payload(550);
    let slot = engine.stage_image(550, &bytes, &digest).expect("stage");
    engine
        .store_mut()
        .device_mut()
        .poke(layout().slot_base(slot), 0, &[0u8; 8]);
    assert_eq!(engine.read_slot(slot).expect("read"), None);
}

/// A slot whose header was garbled is corrupt, not missing.
#[test]
fn a_slot_with_a_corrupt_header_is_reported_as_corrupt() {
    let mut engine = engine(fresh_device());
    let (bytes, digest) = payload(550);
    let slot = engine.stage_image(550, &bytes, &digest).expect("stage");
    engine
        .store_mut()
        .device_mut()
        .corrupt(layout().slot_base(slot), 30, 0x5A);
    assert_eq!(
        engine.read_slot(slot).err(),
        Some(OtaError::SlotHeaderCorrupt)
    );
}

/// An image larger than the slot cannot be written, and the attempt leaves
/// the metadata alone.
#[test]
fn an_image_too_large_for_the_slot_is_refused() {
    let mut engine = engine(fresh_device());
    let oversized = vec![0x41u8; layout().slot_capacity_bytes() + 1];
    let digest = sha256(&oversized);
    assert_eq!(
        engine.stage_image(550, &oversized, &digest).err(),
        Some(OtaError::SlotContentTooLarge),
    );
    assert_eq!(engine.state().active_slot, Slot::SlotA);
}

// ---------------------------------------------------------------------------
// Staging.
// ---------------------------------------------------------------------------

/// A staged candidate is on trial, and the device now boots it.
#[test]
fn a_staged_candidate_is_on_trial_and_is_selected() {
    let mut engine = engine(fresh_device());
    let slot = stage(&mut engine, 550);
    assert_eq!(slot, Slot::SlotB);
    assert_eq!(engine.state().active_slot, Slot::SlotB);
    assert_eq!(engine.state().slot_b.status, SlotStatus::Testing);
    assert_eq!(engine.state().slot_b.version, 550);
    assert_eq!(engine.state().slot_b.boot_tries_left, 3);
    assert_eq!(engine.boot_slot(), Some(Slot::SlotB));
}

/// The stage survives a power cycle with its version, its digest and its
/// boot-attempt count intact.
#[test]
fn a_staged_candidate_survives_a_power_cycle() {
    let mut engine = engine(fresh_device());
    let (bytes, digest) = payload(550);
    engine.stage_image(550, &bytes, &digest).expect("stage");

    let device = engine.store().device().clone_media();
    let mut reopened = engine_over(device);
    assert_eq!(reopened.state().active_slot, Slot::SlotB);
    assert_eq!(reopened.state().slot_b.version, 550);
    assert_eq!(reopened.state().slot_b.status, SlotStatus::Testing);
    assert_eq!(reopened.state().slot_b.boot_tries_left, 3);
    assert_eq!(reopened.state().slot_b.content_digest, digest);
}

/// A version that is not newer than every version the device has accepted is
/// refused.
#[test]
fn anti_rollback_refuses_an_older_version() {
    let mut engine = engine(fresh_device());
    let (bytes, digest) = payload(550);
    engine.stage_image(550, &bytes, &digest).expect("stage");

    let (older, older_digest) = payload(530);
    assert_eq!(
        engine.stage_image(530, &older, &older_digest).err(),
        Some(OtaError::AntiRollback),
    );
}

/// The anti-rollback floor is the newest version the device ever accepted, not
/// the version of the slot that happens to be active. After a rollback to the
/// older slot the floor stays where it was.
#[test]
fn the_anti_rollback_floor_survives_a_rollback() {
    let mut engine = engine(fresh_device());
    let (bytes, digest) = payload(550);
    engine.stage_image(550, &bytes, &digest).expect("stage");
    for _ in 0..3 {
        engine.handle_boot_failure().expect("failure");
    }
    assert_eq!(engine.state().active_slot, Slot::SlotA);
    let (older, older_digest) = payload(545);
    assert_eq!(
        engine.stage_image(545, &older, &older_digest).err(),
        Some(OtaError::AntiRollback),
        "a rollback must not re-open the downgrade it was performed to stop",
    );
}

/// A stage whose metadata commit fails leaves the candidate unverified and the
/// previously active slot still selected.
#[test]
fn an_interrupted_stage_leaves_the_candidate_unverified_and_not_bootable() {
    let mut engine = engine(fresh_device());
    let (bytes, digest) = payload(550);

    // Fail the commit that would move the candidate from `Unverified` to
    // `Testing`. The first commit (the `Unverified` record) succeeds.
    let mut engine = engine;
    let target = layout().meta_a_lba;
    engine.store_mut().device_mut().fail_write_at_lba = Some(target);
    assert!(engine.stage_image(550, &bytes, &digest).is_err());
    engine.store_mut().device_mut().fail_write_at_lba = None;

    assert_eq!(
        engine.state().active_slot,
        Slot::SlotA,
        "the candidate must not have been selected",
    );
    assert_eq!(
        engine.state().slot_b.status,
        SlotStatus::Unverified,
        "the candidate must be durably unverified",
    );
    assert_eq!(
        engine.boot_slot(),
        Some(Slot::SlotA),
        "an unverified candidate must never be booted",
    );
}

/// A stage whose image write fails leaves the metadata exactly as it was.
#[test]
fn a_failed_slot_write_leaves_the_state_untouched() {
    let mut engine = engine(fresh_device());
    let (bytes, digest) = payload(550);
    engine.store_mut().device_mut().fail_next_write = true;
    assert!(engine.stage_image(550, &bytes, &digest).is_err());
    assert_eq!(engine.state().active_slot, Slot::SlotA);
    assert_eq!(engine.state().slot_b.status, SlotStatus::Corrupted);
    assert_eq!(engine.boot_slot(), Some(Slot::SlotA));
}

/// A half-written image is caught by the read-back: the stage fails and the
/// candidate is never selected.
#[test]
fn a_partially_written_image_is_detected() {
    let mut engine = engine(fresh_device());
    let (bytes, digest) = payload(550);
    let payload_lba = layout().slot_payload_base(Slot::SlotB);
    engine.store_mut().device_mut().partial_write = Some((payload_lba, 8));
    assert!(engine.stage_image(550, &bytes, &digest).is_err());
    assert_eq!(engine.state().active_slot, Slot::SlotA);
    assert_eq!(engine.boot_slot(), Some(Slot::SlotA));
}

// ---------------------------------------------------------------------------
// Promotion.
// ---------------------------------------------------------------------------

/// A successful boot promotes the trial slot, and the promotion is durable.
#[test]
fn a_successful_boot_promotes_the_slot_durably() {
    let mut engine = engine(fresh_device());
    stage(&mut engine, 550);
    engine.commit_successful_boot().expect("promote");
    assert_eq!(engine.state().slot_b.status, SlotStatus::Valid);

    let device = engine.store().device().clone_media();
    let reopened = engine_over(device);
    assert_eq!(reopened.state().slot_b.status, SlotStatus::Valid);
    assert_eq!(reopened.state().active_slot, Slot::SlotB);
}

/// A promotion whose commit fails does not mark the slot valid, and the slot
/// is recorded as unverified so it cannot be booted.
#[test]
fn a_failed_promotion_commit_does_not_mark_the_slot_valid() {
    let mut engine = engine(fresh_device());
    stage(&mut engine, 550);

    // The promotion's record write fails. The fail-safe write that follows
    // it succeeds, so the slot ends up durably unverified.
    engine.store_mut().device_mut().fail_next_write = true;
    assert_eq!(
        engine.commit_successful_boot().err(),
        Some(OtaError::PersistenceFailed),
        "the failure must be reported, not swallowed",
    );
    assert_eq!(
        engine.state().slot_b.status,
        SlotStatus::Unverified,
        "a promotion that was not committed must leave the slot unverified",
    );
    assert_ne!(
        engine.boot_slot(),
        Some(Slot::SlotB),
        "a slot whose promotion was not committed must not be booted",
    );
}

/// When the promotion commit fails and the fail-safe write fails too, the
/// in-memory state is re-read from the device, so the two agree.
#[test]
fn a_failed_promotion_commit_leaves_memory_and_media_agreeing() {
    let mut engine = engine(fresh_device());
    stage(&mut engine, 550);
    let before = *engine.state();

    engine.store_mut().device_mut().fail_write_at_lba = Some(layout().meta_b_lba);
    assert!(engine.commit_successful_boot().is_err());
    engine.store_mut().device_mut().fail_write_at_lba = None;

    let device = engine.store().device().clone_media();
    let mut reopened = BlockDeviceOtaStore::new(device, layout());
    let durable = reopened.load().expect("load").expect("a state");
    assert_eq!(
        engine.state(),
        &durable,
        "the in-memory state must never claim more than the device holds",
    );
    assert_eq!(
        engine.state(),
        &before,
        "a promotion that was never committed must leave the state as it was",
    );
}

/// A promotion is refused when the slot's bytes no longer match what the
/// metadata recorded, and the slot is recorded as corrupted.
#[test]
fn a_promotion_of_a_changed_slot_is_refused_and_recorded() {
    let mut engine = engine(fresh_device());
    let (bytes, digest) = payload(550);
    let slot = engine.stage_image(550, &bytes, &digest).expect("stage");
    engine
        .store_mut()
        .device_mut()
        .corrupt(layout().slot_payload_base(slot), 1, 0x01);

    assert!(engine.commit_successful_boot().is_err());
    assert_eq!(
        engine.state().slot_b.status,
        SlotStatus::Corrupted,
        "a slot whose bytes changed must be recorded as corrupted",
    );
    assert_eq!(engine.boot_slot(), Some(Slot::SlotA));
}

// ---------------------------------------------------------------------------
// Boot attempts and rollback.
// ---------------------------------------------------------------------------

/// A failed boot spends an attempt, and the count survives a power cycle.
#[test]
fn a_failed_boot_spends_an_attempt_that_survives_a_power_cycle() {
    let mut engine = engine(fresh_device());
    stage(&mut engine, 550);
    assert_eq!(engine.handle_boot_failure().expect("failure"), Slot::SlotB);
    assert_eq!(engine.state().slot_b.boot_tries_left, 2);

    let device = engine.store().device().clone_media();
    let reopened = engine_over(device);
    assert_eq!(reopened.state().slot_b.boot_tries_left, 2);
    assert_eq!(reopened.state().active_slot, Slot::SlotB);
}

/// A boot-failure whose commit fails is reported, and the counter is not
/// decremented in a way the device does not know about.
#[test]
fn a_failed_boot_failure_commit_is_reported() {
    let mut engine = engine(fresh_device());
    stage(&mut engine, 550);
    let before = *engine.state();

    engine.store_mut().device_mut().fail_next_write = true;
    assert_eq!(
        engine.handle_boot_failure().err(),
        Some(OtaError::DeviceWriteFailed),
        "the persistence error must be propagated, never swallowed",
    );
    assert_eq!(
        engine.state(),
        &before,
        "a counter that was never written must not look written",
    );
}

/// The rollback is durable: after the attempts are exhausted the device
/// points at the old slot, and that is what the next boot sees.
#[test]
fn the_rollback_is_durable() {
    let mut engine = engine(fresh_device());
    stage(&mut engine, 550);
    for _ in 0..2 {
        assert_eq!(engine.handle_boot_failure().expect("failure"), Slot::SlotB);
    }
    assert_eq!(engine.handle_boot_failure().expect("failure"), Slot::SlotA);
    assert_eq!(engine.state().active_slot, Slot::SlotA);
    assert_eq!(engine.state().slot_b.status, SlotStatus::Corrupted);

    let device = engine.store().device().clone_media();
    let reopened = engine_over(device);
    assert_eq!(
        reopened.state().active_slot,
        Slot::SlotA,
        "the rollback must survive the power cycle",
    );
    assert_eq!(reopened.state().slot_b.status, SlotStatus::Corrupted);
    assert_eq!(reopened.boot_slot(), Some(Slot::SlotA));
}

/// A rollback commit that never lands leaves the previous generation selected,
/// so the device still knows which slot it was on.
#[test]
fn automatic_rollback_refuses_a_damaged_fallback_image() {
    let mut engine = engine(fresh_device());
    // Use a genuine stored fallback, rather than the factory image which
    // lives outside the OTA payload region.
    let (old, old_digest) = payload(550);
    let old_slot = engine.stage_image(550, &old, &old_digest).unwrap();
    // Build a metadata state permitting rollback to this verified image.
    // The floor is retained; the newer image is still only a trial.
    engine.commit_successful_boot().unwrap();
    let (new, new_digest) = payload(551);
    let new_slot = engine.stage_image(551, &new, &new_digest).unwrap();
    assert_ne!(old_slot, new_slot);
    engine.store_mut().device_mut().corrupt(layout().slot_payload_base(old_slot), 4, 0x7e);
    engine.handle_boot_failure().unwrap();
    engine.handle_boot_failure().unwrap();
    assert_eq!(engine.handle_boot_failure(), Err(OtaError::NoBootableSlot));
    assert_eq!(engine.boot_slot(), None);
    assert_eq!(engine.state().slot(old_slot).status, SlotStatus::Corrupted);
    assert_eq!(engine.state().slot(new_slot).status, SlotStatus::Corrupted);
}

#[test]
fn an_interrupted_rollback_leaves_the_previous_generation_selected() {
    let mut engine = engine(fresh_device());
    stage(&mut engine, 550);
    engine.handle_boot_failure().expect("failure 1");
    engine.handle_boot_failure().expect("failure 2");

    // The third failure would roll back. Its write fails.
    engine.store_mut().device_mut().fail_next_write = true;
    assert!(engine.handle_boot_failure().is_err());

    let device = engine.store().device().clone_media();
    let reopened = engine_over(device);
    assert_eq!(
        reopened.state().active_slot,
        Slot::SlotB,
        "an interrupted rollback must leave the previous generation selected",
    );
    assert_eq!(reopened.state().slot_b.boot_tries_left, 1);
}

// ---------------------------------------------------------------------------
// Recovery.
// ---------------------------------------------------------------------------

/// A trial slot whose bytes were damaged while the device was off is
/// abandoned at the next boot, and the other slot is selected and committed.
#[test]
fn recovery_from_a_corrupt_slot_selects_and_commits_the_other_slot() {
    let mut engine = engine(fresh_device());
    let (bytes, digest) = payload(550);
    let slot = engine.stage_image(550, &bytes, &digest).expect("stage");

    let mut device = engine.store().device().clone_media();
    device.corrupt(layout().slot_payload_base(slot), 4, 0x7E);

    let mut reopened = engine_over(device);
    reopened.reconcile().expect("reconcile");
    assert_eq!(
        reopened.state().slot_b.status,
        SlotStatus::Corrupted,
        "a trial slot that no longer matches must be abandoned",
    );
    assert_eq!(reopened.state().active_slot, Slot::SlotA);
    assert_eq!(reopened.boot_slot(), Some(Slot::SlotA));

    // The repair is durable.
    let device = reopened.store().device().clone_media();
    let again = engine_over(device);
    assert_eq!(again.state().active_slot, Slot::SlotA);
    assert_eq!(again.state().slot_b.status, SlotStatus::Corrupted);
}

/// A device whose two slots are both unusable reports that it has no
/// bootable slot rather than booting one anyway.
#[test]
fn a_device_with_no_bootable_slot_reports_it() {
    let mut engine = engine(fresh_device());
    let (bytes, digest) = payload(550);
    engine.stage_image(550, &bytes, &digest).expect("stage");
    engine.handle_boot_failure().expect("failure");
    engine.handle_boot_failure().expect("failure");
    engine.handle_boot_failure().expect("failure");
    // Slot A is the factory image (no stored bytes to verify), so it is still
    // bootable; make it unusable too.
    let mut state = *engine.state();
    state.slot_a.status = SlotStatus::Corrupted;
    engine.commit_state(state);
    assert_eq!(engine.boot_slot(), None);
}

/// The pure boot policy refuses an unverified or corrupted slot even when it
/// is the active one.
#[test]
fn the_boot_policy_refuses_an_unverified_or_corrupted_active_slot() {
    let mut state = OtaState::initial(CURRENT_VERSION);
    state.active_slot = Slot::SlotB;
    state.slot_b.status = SlotStatus::Unverified;
    assert_eq!(select_boot_slot(&state), Some(Slot::SlotA));

    state.slot_a.status = SlotStatus::Corrupted;
    assert_eq!(select_boot_slot(&state), None);

    state.slot_b.status = SlotStatus::Testing;
    state.slot_b.version = CURRENT_VERSION + 1;
    assert_eq!(select_boot_slot(&state), Some(Slot::SlotB));
}

/// The pure failure accounting decrements once and rolls back exactly when
/// the attempts are exhausted.
#[test]
fn the_failure_accounting_rolls_back_on_the_last_attempt() {
    let mut state = OtaState::initial(CURRENT_VERSION);
    state.active_slot = Slot::SlotB;
    state.slot_b.status = SlotStatus::Testing;
    state.slot_b.boot_tries_left = 2;

    let first = account_boot_failure(&state);
    assert_eq!(first.slot_b.boot_tries_left, 1);
    assert_eq!(first.active_slot, Slot::SlotB);

    let second = account_boot_failure(&first);
    assert_eq!(second.slot_b.boot_tries_left, 0);
    assert_eq!(second.slot_b.status, SlotStatus::Corrupted);
    assert_eq!(
        second.active_slot,
        Slot::SlotA,
        "the exhausted slot must be abandoned",
    );
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

/// Opens an engine over a device and runs the boot-time repair pass.
fn engine_over(device: FakeDevice) -> OtaEngine<BlockDeviceOtaStore<FakeDevice>> {
    let mut engine = OtaEngine::open(BlockDeviceOtaStore::new(device, layout()), CURRENT_VERSION)
        .expect("the engine must open");
    engine.reconcile().expect("the reconcile must succeed");
    engine
}

#[test]
fn boot_selection_cannot_bypass_the_version_floor() {
    let mut state = OtaState::initial(CURRENT_VERSION);
    state.version_floor = CURRENT_VERSION + 1;
    assert_eq!(select_boot_slot(&state), None);
}

#[test]
fn a_new_update_cannot_overwrite_a_trial_rollback_slot() {
    let mut engine = engine(fresh_device());
    stage(&mut engine, 550);
    let before = *engine.state();
    let (bytes, digest) = payload(551);
    assert_eq!(engine.stage_image(551, &bytes, &digest), Err(OtaError::SlotNotBootable));
    assert_eq!(*engine.state(), before);
}

fn signed_ota_package(version: u32, key: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
    use crate::package::{build_package, PackageManifest, ARCH_X86_64, BOARD_X86_QEMU_PHONE};

    let (image, _) = payload(version);
    let mut sig = [0u8; 64];
    sig[..4].copy_from_slice(&version.to_le_bytes());
    let manifest =
        PackageManifest::for_image(&image, BOARD_X86_QEMU_PHONE, ARCH_X86_64, version, key)
            .with_signature(sig);
    (build_package(&manifest, &image), image)
}

fn test_sig_valid(key: &[u8; 32], sig: &[u8; 64], signed: &[u8]) -> bool {
    // Check key non-zero and signature matches the signed version prefix.
    *key == [0x44u8; 32] && signed.len() >= 28 && sig[..4] == signed[24..28]
}

#[test]
fn multi_generation_upgrade_confirm_rollback_and_downgrade_rejection_across_reboots() {
    use crate::package::{ARCH_X86_64, BOARD_X86_QEMU_PHONE};
    use crate::state::TrialAttestation;

    let key = [0x44u8; 32];
    let mut engine = engine(fresh_device());

    // 1. Upgrade factory v540 (Slot A) -> v550 (Slot B) and confirm durably.
    let (pkg_550, img_550) = signed_ota_package(550, key);
    let slot_b = engine
        .stage_package(&pkg_550, BOARD_X86_QEMU_PHONE, ARCH_X86_64, test_sig_valid)
        .expect("v550 stages into Slot B");
    assert_eq!(slot_b, Slot::SlotB);
    engine.commit_successful_boot().expect("v550 confirms");

    // Simulated reboot 1: Slot B v550 is Valid, version_floor == 550, attestation matches.
    let mut engine = engine_over(engine.store().device().clone_media());
    assert_eq!(engine.boot_slot(), Some(Slot::SlotB));
    assert_eq!(engine.state().version_floor, 550);
    assert_eq!(
        engine.state().confirmed_attestation,
        Some(TrialAttestation {
            slot: Slot::SlotB,
            version: 550,
            digest: sha256(&img_550),
        })
    );

    // 2. Stage v560 into Slot A, fail all 3 trial boots -> rolls back to Slot B (v550).
    let (pkg_560, _) = signed_ota_package(560, key);
    let slot_a = engine
        .stage_package(&pkg_560, BOARD_X86_QEMU_PHONE, ARCH_X86_64, test_sig_valid)
        .expect("v560 stages into Slot A");
    assert_eq!(slot_a, Slot::SlotA);
    assert_eq!(engine.handle_boot_failure().expect("fail 1"), Slot::SlotA);
    assert_eq!(engine.handle_boot_failure().expect("fail 2"), Slot::SlotA);
    assert_eq!(engine.handle_boot_failure().expect("fail 3"), Slot::SlotB);

    // Simulated reboot 2: Slot B v550 remains active, floor is 550, highest_version is 560.
    let mut engine = engine_over(engine.store().device().clone_media());
    assert_eq!(engine.boot_slot(), Some(Slot::SlotB));
    assert_eq!(engine.state().slot_b.version, 550);
    assert_eq!(engine.state().version_floor, 550);
    assert_eq!(engine.state().highest_version(), 560);

    // 3. Reject downgrades below floor, equal to active, between floor and abandoned v560,
    //    and replay of abandoned v560 without touching media.
    let writes_before = engine.store().device().writes;
    let log_before = engine.store().device().write_log.clone();
    for rejected in [549u32, 550, 555, 560] {
        let (pkg, _) = signed_ota_package(rejected, key);
        assert_eq!(
            engine
                .stage_package(&pkg, BOARD_X86_QEMU_PHONE, ARCH_X86_64, test_sig_valid)
                .err(),
            Some(OtaError::AntiRollback),
            "version {rejected} must be rejected after v550 confirm and v560 rollback"
        );
        let (bytes, digest) = payload(rejected);
        assert_eq!(
            engine.stage_image(rejected, &bytes, &digest).err(),
            Some(OtaError::AntiRollback),
            "stage_image for version {rejected} must also be rejected"
        );
    }
    assert_eq!(engine.store().device().writes, writes_before);
    assert_eq!(engine.store().device().write_log, log_before);

    // 4. Only strictly newer v561 succeeds and raises version_floor to 561 across reboot.
    let (pkg_561, img_561) = signed_ota_package(561, key);
    assert_eq!(
        engine
            .stage_package(&pkg_561, BOARD_X86_QEMU_PHONE, ARCH_X86_64, test_sig_valid)
            .expect("v561 must stage"),
        Slot::SlotA
    );
    engine.commit_successful_boot().expect("v561 confirms");
    let rebooted = engine_over(engine.store().device().clone_media());
    assert_eq!(rebooted.boot_slot(), Some(Slot::SlotA));
    assert_eq!(rebooted.state().version_floor, 561);
    assert_eq!(
        rebooted.state().confirmed_attestation,
        Some(TrialAttestation {
            slot: Slot::SlotA,
            version: 561,
            digest: sha256(&img_561),
        })
    );
}

#[test]
fn version_floor_blocks_fallback_to_older_valid_slot_across_reboots() {
    use crate::policy::select_boot_slot_enforced;

    let mut engine = engine(fresh_device());
    stage(&mut engine, 550);
    engine.commit_successful_boot().expect("v550 confirms");
    assert_eq!(engine.state().version_floor, 550);

    // Simulate a state where Slot A still holds v540 Valid while version_floor is 550,
    // and Slot B's payload becomes corrupted on media before reboot.
    let mut state = *engine.state();
    state.slot_a.status = SlotStatus::Valid;
    state.slot_a.version = 540;
    engine.commit_state(state).expect("commit state");
    engine
        .store_mut()
        .device_mut()
        .corrupt(layout().slot_payload_base(Slot::SlotB), 0, 0xFF);

    let rebooted = engine_over(engine.store().device().clone_media());
    assert_eq!(rebooted.state().slot_b.status, SlotStatus::Corrupted);
    assert_eq!(
        select_boot_slot_enforced(rebooted.state()),
        None,
        "must not fall back to Slot A (v540) below version_floor (550)"
    );
    assert_eq!(rebooted.boot_slot(), None);
}

#[test]
fn stale_metadata_copy_cannot_downgrade_version_floor_across_reboot() {
    use crate::package::{ARCH_X86_64, BOARD_X86_QEMU_PHONE};

    let key = [0x44u8; 32];
    let mut engine = engine(fresh_device());
    let (pkg_550, _) = signed_ota_package(550, key);
    engine
        .stage_package(&pkg_550, BOARD_X86_QEMU_PHONE, ARCH_X86_64, test_sig_valid)
        .expect("stage 550");
    engine.commit_successful_boot().expect("confirm 550");

    // Determine which metadata LBA holds the older generation and overwrite it with a
    // valid-digest stale record at generation 1 claiming version_floor = 540.
    let mut device = engine.store().device().clone_media();
    let rec_a = MetadataRecord::decode_with_auth(&device.sector(layout().meta_a_lba)).ok().map(|(r, _)| r);
    let rec_b = MetadataRecord::decode_with_auth(&device.sector(layout().meta_b_lba)).ok().map(|(r, _)| r);
    let (stale_lba, newest_gen) = match (rec_a, rec_b) {
        (Some(a), Some(b)) if a.generation > b.generation => (layout().meta_b_lba, a.generation),
        (Some(_a), Some(b)) => (layout().meta_a_lba, b.generation),
        _ => std::panic!("expected both metadata copies to be populated"),
    };
    let stale_bytes = MetadataRecord {
        generation: 1,
        state: OtaState::initial(540),
    }
    .encode();
    device.poke(stale_lba, 0, &stale_bytes);

    // Reboot must select the higher-generation copy with version_floor == 550.
    let mut rebooted = engine_over(device);
    assert_eq!(rebooted.state().version_floor, 550);
    assert_eq!(rebooted.boot_slot(), Some(Slot::SlotB));
    let (pkg_545, _) = signed_ota_package(545, key);
    assert_eq!(
        rebooted
            .stage_package(&pkg_545, BOARD_X86_QEMU_PHONE, ARCH_X86_64, test_sig_valid)
            .err(),
        Some(OtaError::AntiRollback)
    );

    // Conflicting version_floor at the SAME generation is refused as MetadataAmbiguous.
    let mut conflicting_device = rebooted.store().device().clone_media();
    let mut downgraded_state = *rebooted.state();
    downgraded_state.version_floor = 540;
    let conflict_bytes = MetadataRecord {
        generation: newest_gen,
        state: downgraded_state,
    }
    .encode();
    conflicting_device.poke(stale_lba, 0, &conflict_bytes);
    let mut store = BlockDeviceOtaStore::new(conflicting_device, layout());
    assert_eq!(store.load().err(), Some(OtaError::MetadataAmbiguous));
}

#[test]
fn tampered_package_version_and_untrusted_key_are_rejected_without_touching_media() {
    use crate::package::{verify_signed_package, PackageError, ARCH_X86_64, BOARD_X86_QEMU_PHONE};

    let key = [0x44u8; 32];
    let mut engine = engine(fresh_device());
    let (mut pkg, _) = signed_ota_package(550, key);
    // Patch the signed version field (offset 24..28) from 550 to 560 without re-signing.
    pkg[24..28].copy_from_slice(&560u32.to_le_bytes());

    let writes_before = engine.store().device().writes;
    assert_eq!(
        engine
            .stage_package(&pkg, BOARD_X86_QEMU_PHONE, ARCH_X86_64, test_sig_valid)
            .err(),
        Some(OtaError::SlotHeaderCorrupt)
    );
    assert_eq!(engine.store().device().writes, writes_before);

    // Untrusted publisher key is rejected even when the signature callback itself returns true.
    let (valid_550, _) = signed_ota_package(550, key);
    let other_trusted = [[0x99u8; 32]];
    assert_eq!(
        verify_signed_package(
            &valid_550,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            550,
            &other_trusted,
            test_sig_valid,
        ),
        Err(PackageError::SignatureInvalid)
    );
}

// ---------------------------------------------------------------------------
// The qemu-virt OTA region (parity increment #1a).
//
// The extents these tests assert against are the ones the qemu-virt kernels
// actually allocate on the one virtio-blk data device they attach:
//
// * the kernel-core journal, anchored to the device tail — 20 slots of 128
//   sectors (kernel-aarch64/kernel-core/src/storage/persistent.rs:41,
//   :90-104, :137-168), bound to the first virtio-mmio block device
//   (kernel-aarch64/src/storage.rs:413-478, kernel-riscv64/src/storage.rs:101-128);
// * the VFS data, which on qemu-virt is not a separate extent at all: it is
//   persisted as journal kind-4 records (kernel-aarch64/src/vfs.rs:688,709),
//   models and package blobs included (kernel-aarch64/src/vfs.rs:147,160-176);
// * the canonical data-disk reservations the region also avoids: the boot
//   area [0, 4096) and the documented InterFS extent from LBA 4096,
//   historically capped at 32809 sectors ending at 36905
//   (kernel/src/storage/filesystem.rs:15, persistent.rs:21-24).
// ---------------------------------------------------------------------------

/// The 64 MiB reference data image the qemu-virt boot verifiers create
/// (tests/verify_aarch64_boot.py:85-89, tests/verify_riscv_boot.py:85-89;
/// the journal's own tests name the same size "the 64 MiB reference image",
/// persistent.rs:803).
const REFERENCE_DATA_SECTORS: u32 = 131_072;

/// The journal's first sector on the reference image: the tail anchor minus
/// 20 slots × 128 sectors. On every larger device the journal starts even
/// later, so this is the earliest the journal can ever begin.
const JOURNAL_BASE_LBA: u32 = REFERENCE_DATA_SECTORS - 2_560;

/// The documented InterFS extent of the canonical data disk: it starts at
/// LBA 4096 and was historically capped at 32809 sectors, ending at 36905.
const INTERFS_BASE_LBA: u32 = 4096;
const INTERFS_END_LBA: u32 = 36905;

/// The qemu-virt region answers `contains_lba` true exactly on its own
/// contiguous span, sector by sector, across the whole reference device.
#[test]
fn qemu_virt_region_answers_true_only_inside_its_own_sectors() {
    use crate::store::{QEMU_VIRT_OTA_BASE_LBA, QEMU_VIRT_OTA_SLOT_SECTORS};

    let layout = Layout::qemu_virt_ota_region();

    // The named geometry, stated independently of `Layout::at`.
    assert_eq!(layout.meta_a_lba, QEMU_VIRT_OTA_BASE_LBA);
    assert_eq!(layout.meta_b_lba, QEMU_VIRT_OTA_BASE_LBA + 1);
    assert_eq!(layout.slot_a_lba, QEMU_VIRT_OTA_BASE_LBA + 2);
    assert_eq!(layout.slot_payload_sectors, QEMU_VIRT_OTA_SLOT_SECTORS);
    // 2 metadata + 2 headers + 2 payloads: the region is 65540 sectors.
    assert_eq!(
        layout.total_sectors(),
        QEMU_VIRT_OTA_BASE_LBA + 4 + 2 * QEMU_VIRT_OTA_SLOT_SECTORS
    );

    // Exhaustive walk: the four ranges `contains_lba` unions are contiguous
    // here, so true must hold exactly on [base, total_sectors) and nowhere
    // else — every sector of the reference device is checked.
    for lba in 0..REFERENCE_DATA_SECTORS {
        let expected = lba >= QEMU_VIRT_OTA_BASE_LBA && lba < layout.total_sectors();
        assert_eq!(layout.contains_lba(lba), expected, "LBA {lba}");
    }
}

/// The verified extents that belong to someone else on the qemu-virt data
/// device — the journal tail, the documented InterFS extent, the boot area —
/// are all answered false, and the region ends far below the journal.
#[test]
fn qemu_virt_region_never_claims_the_journal_or_the_filesystem_extent() {
    let layout = Layout::qemu_virt_ota_region();

    // The region ends below the journal's earliest possible start; on larger
    // devices the journal only moves further away.
    assert!(layout.total_sectors() < JOURNAL_BASE_LBA);

    // Every sector of the journal tail on the reference image: false.
    for lba in JOURNAL_BASE_LBA..REFERENCE_DATA_SECTORS {
        assert!(!layout.contains_lba(lba), "journal LBA {lba} claimed");
    }
    // Every sector of the documented InterFS extent: false.
    for lba in INTERFS_BASE_LBA..INTERFS_END_LBA {
        assert!(!layout.contains_lba(lba), "InterFS LBA {lba} claimed");
    }
    // The boot area in front of it: false.
    for lba in 0..INTERFS_BASE_LBA {
        assert!(!layout.contains_lba(lba), "boot-area LBA {lba} claimed");
    }
    // The x86 phone's metadata locations are not qemu-virt sectors, and the
    // first sector past the region is not claimed.
    assert!(!layout.contains_lba(2048));
    assert!(!layout.contains_lba(2049));
    assert!(!layout.contains_lba(layout.total_sectors()));
}

/// The qemu-virt addition is additive: the x86 phone's geometry, constants
/// and board identifier are byte-for-byte what they were before.
#[test]
fn the_x86_geometry_is_byte_identical_after_the_qemu_virt_addition() {
    use crate::package::{BOARD_QEMU_VIRT_AARCH64, BOARD_QEMU_VIRT_RISCV64, BOARD_X86_QEMU_PHONE};
    use crate::store::{X86_PHONE_OTA_BASE_LBA, X86_PHONE_OTA_SLOT_SECTORS};

    // The literals the platform, the host tool and the guest all read.
    assert_eq!(X86_PHONE_OTA_BASE_LBA, 2048);
    assert_eq!(X86_PHONE_OTA_SLOT_SECTORS, 48 * 1024);
    let layout = Layout::x86_phone_ota_region();
    assert_eq!(layout.meta_a_lba, 2048);
    assert_eq!(layout.meta_b_lba, 2049);
    assert_eq!(layout.slot_a_lba, 2050);
    assert_eq!(layout.slot_b_lba, 51203); // 2050 + 1 + 49152
    assert_eq!(layout.slot_payload_sectors, 49152);
    assert_eq!(layout.total_sectors(), 100356); // 51203 + 1 + 49152
    assert_eq!(layout.slot_capacity_bytes(), 49152 * 512);

    // The region's own answers, at its boundaries.
    assert!(!layout.contains_lba(2047));
    assert!(layout.contains_lba(2048));
    assert!(layout.contains_lba(2049));
    assert!(layout.contains_lba(2050));
    assert!(layout.contains_lba(51202)); // last sector of slot A's payload
    assert!(layout.contains_lba(51203)); // slot B header
    assert!(layout.contains_lba(100355)); // last sector of slot B's payload
    assert!(!layout.contains_lba(100356));

    // The board namespace is additive too: the x86 phone keeps 1, and the
    // qemu-virt boards take the next free identifiers.
    assert_eq!(BOARD_X86_QEMU_PHONE, 1);
    assert_eq!(BOARD_QEMU_VIRT_AARCH64, 2);
    assert_eq!(BOARD_QEMU_VIRT_RISCV64, 3);
}

/// A full store run on the qemu-virt geometry over a simulated 64 MiB
/// reference device: every write lands inside the region, and the journal
/// tail and the documented filesystem extent come back byte-identical.
#[test]
fn a_qemu_virt_store_run_never_touches_the_journal_tail_or_the_filesystem_extent() {
    use crate::state::{META_MAGIC, SECTOR_SIZE};
    use crate::store::QEMU_VIRT_OTA_BASE_LBA;

    let layout = Layout::qemu_virt_ota_region();
    let mut device = FakeDevice::new(REFERENCE_DATA_SECTORS);

    // Mark the extents that belong to someone else on this device: the
    // journal's twenty slot headers on the reference image, and the first
    // and last sectors of the documented InterFS extent. Sentinels, not
    // zeroes, so "unchanged" is not vacuously true.
    let sentinel = [0xC3u8; SECTOR_SIZE];
    for slot in 0..20u32 {
        device.poke(JOURNAL_BASE_LBA + slot * 128, 0, &sentinel);
    }
    device.poke(INTERFS_BASE_LBA, 0, &sentinel);
    device.poke(INTERFS_END_LBA - 1, 0, &sentinel);

    let journal_before = {
        let bytes = device.bytes();
        bytes[(JOURNAL_BASE_LBA as usize) * SECTOR_SIZE..].to_vec()
    };
    let interfs_before = {
        let bytes = device.bytes();
        bytes[(INTERFS_BASE_LBA as usize) * SECTOR_SIZE
            ..(INTERFS_END_LBA as usize) * SECTOR_SIZE]
            .to_vec()
    };

    // A full store run on the qemu-virt geometry: two commits, two slot
    // images with headers, and a read-back of each slot.
    let mut store = BlockDeviceOtaStore::new(device, layout);
    store.save(&OtaState::initial(540)).expect("commit 1");
    let image = vec![0x5Au8; SECTOR_SIZE * 2048]; // 1 MiB
    store.write_slot(Slot::SlotA, &image).expect("slot A");
    store.write_slot(Slot::SlotB, &image).expect("slot B");
    assert_eq!(
        store.read_slot(Slot::SlotA).expect("read A").as_deref(),
        Some(image.as_slice())
    );
    assert_eq!(
        store.read_slot(Slot::SlotB).expect("read B").as_deref(),
        Some(image.as_slice())
    );
    store.save(&OtaState::initial(541)).expect("commit 2");

    let device = store.device();
    // Every write the store made landed inside its own region, and the run
    // really wrote (the test is not vacuous).
    assert!(!device.write_log.is_empty());
    for lba in &device.write_log {
        assert!(
            layout.contains_lba(*lba),
            "write to LBA {lba} is outside the qemu-virt region"
        );
    }

    // The extents that belong to someone else are byte-identical.
    let bytes = device.bytes();
    assert_eq!(
        &bytes[(JOURNAL_BASE_LBA as usize) * SECTOR_SIZE..],
        &journal_before[..],
        "the journal tail must survive an OTA run"
    );
    assert_eq!(
        &bytes[(INTERFS_BASE_LBA as usize) * SECTOR_SIZE
            ..(INTERFS_END_LBA as usize) * SECTOR_SIZE],
        &interfs_before[..],
        "the filesystem extent must survive an OTA run"
    );

    // And the region itself carries what the run committed: a metadata
    // record at the base, and the staged image at slot A's payload.
    assert_eq!(
        &bytes[(QEMU_VIRT_OTA_BASE_LBA as usize) * SECTOR_SIZE..][..META_MAGIC.len()],
        &META_MAGIC[..]
    );
    let payload_a = (QEMU_VIRT_OTA_BASE_LBA + 3) as usize * SECTOR_SIZE;
    assert_eq!(&bytes[payload_a..payload_a + 64], &image[..64]);
}

// ---------------------------------------------------------------------------
// The commit seal: sealed records, tamper refusal, and the forward-only read.
// ---------------------------------------------------------------------------

use crate::state::{
    metadata_commit_tag, verify_record_seal, RecordAuth, META_TAG_OFFSET, META_VERSION_SEALED,
    SECTOR_SIZE,
};
use crate::store::SelectedRecordTrust;

const SEAL_KEY: [u8; 32] = [0x7Bu8; 32];
const OTHER_KEY: [u8; 32] = [0x9Cu8; 32];

/// The fixed 156-byte body a seal covers, lifted out of an encoded record.
fn sealed_body(bytes: &[u8]) -> [u8; crate::state::META_BODY_LEN] {
    let mut body = [0u8; crate::state::META_BODY_LEN];
    body.copy_from_slice(&bytes[..crate::state::META_BODY_LEN]);
    body
}

/// A sealed record round-trips, and its seal verifies under the key that
/// computed it — and under no other key.
///
/// WHY THE SEAL IS COMPUTED OVER THE SEALED FORMAT'S BODY: the version bytes
/// are inside the covered body, so the seal covers the record exactly as it
/// will sit on the media — the sealed format's own encoding, not the legacy
/// one. This is the convention the store follows; a seal computed over the
/// legacy body would not verify the sealed record written around it.
#[test]
fn a_sealed_record_round_trips_and_its_seal_is_key_bound() {
    let record = MetadataRecord {
        generation: 9,
        state: OtaState::initial(CURRENT_VERSION),
    };
    let sealed_format = record.encode_as_version(META_VERSION_SEALED, None);
    let body = sealed_body(&sealed_format);
    let tag = metadata_commit_tag(&SEAL_KEY, record.generation, &body);
    let bytes = record.encode_sealed(&tag);

    let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    assert_eq!(version, META_VERSION_SEALED, "the sealed record is version 2");
    let (decoded, auth) = MetadataRecord::decode_with_auth(&bytes).expect("must decode");
    assert_eq!(decoded, record);
    assert_eq!(auth, RecordAuth::Sealed(tag));
    assert!(verify_record_seal(&SEAL_KEY, record.generation, &body, &tag));
    assert!(
        !verify_record_seal(&OTHER_KEY, record.generation, &body, &tag),
        "a seal under one key must not verify under another: the seal is the device's, not anybody's",
    );
}

/// The seal covers the generation: a valid seal on an old body cannot be
/// re-played at a newer generation, which is the downgrade wearing a good
/// seal that the generation binding exists to prevent.
#[test]
fn a_seal_does_not_replay_across_generations() {
    let state = OtaState::initial(CURRENT_VERSION);
    let old = MetadataRecord { generation: 4, state };
    let old_sealed_format = old.encode_as_version(META_VERSION_SEALED, None);
    let body_at_4 = sealed_body(&old_sealed_format);
    let tag = metadata_commit_tag(&SEAL_KEY, old.generation, &body_at_4);

    // The same state at a newer generation, re-stamped with the old seal.
    let replayed = MetadataRecord { generation: 5, state };
    let forged = replayed.encode_sealed(&tag);
    // The body differs only in the generation field, which the seal covers:
    // recompute what the seal at generation 5 would have to be and show it
    // is not the old tag.
    let honest = metadata_commit_tag(&SEAL_KEY, 5, &sealed_body(&forged));
    assert_ne!(honest, tag, "the generation is inside the seal; generations never share a tag");
    assert!(
        !verify_record_seal(&SEAL_KEY, 5, &body_at_4, &tag),
        "the old seal must not verify the replayed record at generation 5",
    );
}

/// A keyed store seals every commit, and its own load reports the commit as
/// authenticated.
#[test]
fn a_keyed_store_seals_its_commits_and_reads_them_back_as_authenticated() {
    let mut store = BlockDeviceOtaStore::with_commit_auth_key(fresh_device(), layout(), SEAL_KEY);
    let state = OtaState::initial(CURRENT_VERSION);
    store.save(&state).expect("sealed commit");

    let bytes = store.device().sector(layout().meta_a_lba);
    let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    assert_eq!(version, META_VERSION_SEALED, "the keyed store commits version-2 records");

    let mut reopened = BlockDeviceOtaStore::with_commit_auth_key(
        store.device().clone_media(),
        layout(),
        SEAL_KEY,
    );
    let loaded = reopened.load_with_auth().expect("load").expect("committed");
    assert_eq!(loaded.trust, SelectedRecordTrust::Authenticated);
    assert!(!loaded.tamper_detected);
    assert_eq!(loaded.state, state);
}

/// A keyed store refuses a sealed copy whose seal does not verify: the copy
/// is a forged commit, the tamper is reported, and the load falls back to the
/// copy that did verify (or to nothing).
#[test]
fn a_keyed_store_refuses_a_sealed_copy_whose_seal_does_not_verify() {
    let mut store = BlockDeviceOtaStore::with_commit_auth_key(fresh_device(), layout(), SEAL_KEY);
    let state_a = OtaState::initial(CURRENT_VERSION);
    store.save(&state_a).expect("commit 1");
    let state_b = {
        let mut s = state_a;
        s.version_floor = CURRENT_VERSION + 1;
        s
    };
    store.save(&state_b).expect("commit 2");

    // Tamper with the NEWEST copy's seal bytes on the media: the body still
    // verifies its digest (the tamper is in the seal, not the body), so only
    // the seal check can catch it. Commit 2 landed on copy B (the store
    // writes the copy that does not hold the newest generation).
    let mut device = store.device().clone_media();
    device.poke(layout().meta_b_lba, META_TAG_OFFSET, &[0xFFu8; 32]);

    let mut keyed = BlockDeviceOtaStore::with_commit_auth_key(device, layout(), SEAL_KEY);
    let loaded = keyed.load_with_auth().expect("load").expect("a copy still verifies");
    assert!(
        keyed.tamper_detected(),
        "a sealed copy with a broken seal must be reported as tamper, not believed",
    );
    assert_eq!(
        loaded.state.version_floor, CURRENT_VERSION,
        "the tampered newest commit must lose to the older verifying copy",
    );

    // The same media read by a store holding a DIFFERENT key: every sealed
    // copy fails its seal, so nothing verifies — and the store still reports
    // the tamper instead of letting the refusal look like a fresh device.
    let mut wrong_key = BlockDeviceOtaStore::with_commit_auth_key(
        store.device().clone_media(),
        layout(),
        OTHER_KEY,
    );
    let loaded = wrong_key.load_with_auth().expect("load");
    assert!(
        loaded.is_none(),
        "a store without the sealing key verifies no copy of a sealed history",
    );
    assert!(
        wrong_key.tamper_detected(),
        "a total seal refusal must be reported, not mistaken for absence",
    );
}

/// A keyless store (the host tool's position, and the AArch64 kernel's for
/// now) reads sealed records without claiming to verify them, and reads
/// unsealed records as unsealed.
#[test]
fn a_keyless_store_reports_sealed_records_as_sealed_unverified() {
    let mut keyed = BlockDeviceOtaStore::with_commit_auth_key(fresh_device(), layout(), SEAL_KEY);
    let state = OtaState::initial(CURRENT_VERSION);
    keyed.save(&state).expect("sealed commit");

    let mut keyless = BlockDeviceOtaStore::new(keyed.device().clone_media(), layout());
    let loaded = keyless.load_with_auth().expect("load").expect("committed");
    assert_eq!(loaded.trust, SelectedRecordTrust::SealedUnverified);
    assert!(!loaded.tamper_detected, "a keyless store checks nothing and claims nothing");
    // The trait-level load still answers the state: the reference reader's
    // question is "what does the media hold", and the media holds it.
    let plain = keyless.load().expect("load").expect("committed");
    assert_eq!(plain, state);
}

/// A keyed store reads a legacy unsealed record as unsealed: the forward-only
/// rule starts at the reader, and the record keeps its honest status.
#[test]
fn a_keyed_store_reads_a_legacy_unsealed_record_as_unsealed() {
    let mut legacy = BlockDeviceOtaStore::new(fresh_device(), layout());
    let state = OtaState::initial(CURRENT_VERSION);
    legacy.save(&state).expect("unsealed commit");
    let bytes = legacy.device().sector(layout().meta_a_lba);
    let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    assert_eq!(version, crate::state::META_VERSION);

    let mut keyed = BlockDeviceOtaStore::with_commit_auth_key(
        legacy.device().clone_media(),
        layout(),
        SEAL_KEY,
    );
    let loaded = keyed.load_with_auth().expect("load").expect("committed");
    assert_eq!(loaded.trust, SelectedRecordTrust::Unsealed);
    assert!(!loaded.tamper_detected, "an unsealed record is not tamper; it is unkeyed");
}

/// A keyed store's commit supersedes a legacy unsealed history by generation:
/// the device migrates by committing sealed records over the old ones, and
/// the newest sealed commit is what a reboot selects.
#[test]
fn a_sealed_commit_supersedes_a_legacy_unsealed_history() {
    let mut legacy = BlockDeviceOtaStore::new(fresh_device(), layout());
    let state = OtaState::initial(CURRENT_VERSION);
    legacy.save(&state).expect("unsealed commit 1");
    legacy.save(&state).expect("unsealed commit 2");

    let mut keyed = BlockDeviceOtaStore::with_commit_auth_key(
        legacy.device().clone_media(),
        layout(),
        SEAL_KEY,
    );
    let mut raised = state;
    raised.version_floor = CURRENT_VERSION + 1;
    keyed.save(&raised).expect("sealed commit 3");

    let mut rebooted = BlockDeviceOtaStore::with_commit_auth_key(
        keyed.device().clone_media(),
        layout(),
        SEAL_KEY,
    );
    let loaded = rebooted.load_with_auth().expect("load").expect("committed");
    assert_eq!(loaded.trust, SelectedRecordTrust::Authenticated);
    assert_eq!(loaded.state.version_floor, CURRENT_VERSION + 1);
    assert_eq!(rebooted.next_generation(), 3);
}

/// A keyed store seals the slot header it writes, and a keyless reader reads
/// the same slot by digest; the header seal is the domain-separated HMAC the
/// kernel computes under the device key.
#[test]
fn a_keyed_store_seals_the_slot_header_it_publishes() {
    let mut keyed = BlockDeviceOtaStore::with_commit_auth_key(fresh_device(), layout(), SEAL_KEY);
    let image = vec![0x5Au8; SECTOR_SIZE * 2 + 7];
    keyed.write_slot(Slot::SlotA, &image).expect("sealed slot write");

    let header = keyed.device().sector(layout().slot_base(Slot::SlotA));
    let version = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    assert_eq!(
        version,
        crate::store::SLOT_HEADER_VERSION_SEALED,
        "the keyed store publishes version-2 slot headers",
    );
    // The image reads back through the digest path (the keyless read).
    let read_back = keyed.read_slot(Slot::SlotA).expect("read").expect("holds content");
    assert_eq!(read_back, image);

    // A keyless reader reads the same slot: the digest verifies, and the
    // seal is checked here by hand under the key the kernel would hold.
    let mut keyless = BlockDeviceOtaStore::new(keyed.device().clone_media(), layout());
    let read_back = keyless.read_slot(Slot::SlotA).expect("read").expect("holds content");
    assert_eq!(read_back, image);
    let header = keyless.device().sector(layout().slot_base(Slot::SlotA));
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&header[88..120]);
    let mut covered = [0u8; 88];
    covered.copy_from_slice(&header[..88]);
    let expected = crate::hmac::HmacSha256::compute(&SEAL_KEY, &{
        let mut m = Vec::new();
        m.extend_from_slice(b"INTEROS-OTA-SLOT-V1");
        m.extend_from_slice(&covered);
        m
    });
    assert_eq!(tag, expected, "the header seal is the domain-separated HMAC the kernel computes");
}

/// A slot header whose seal does not verify under the device key is not a
/// header the device published: the rewritten seal is detectable by anyone
/// holding the key, which is what makes a re-published header refuseable.
#[test]
fn a_rewritten_slot_header_seal_is_detectable_under_the_device_key() {
    let mut keyed = BlockDeviceOtaStore::with_commit_auth_key(fresh_device(), layout(), SEAL_KEY);
    let image = vec![0x6Bu8; SECTOR_SIZE];
    keyed.write_slot(Slot::SlotB, &image).expect("slot write");

    // Rewrite the header's seal on the media. The body and digest still
    // verify; only the seal check catches the rewrite.
    let mut device = keyed.device().clone_media();
    device.poke(layout().slot_base(Slot::SlotB), 88, &[0xEEu8; 32]);
    let header = device.sector(layout().slot_base(Slot::SlotB));
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&header[88..120]);
    let mut covered = [0u8; 88];
    covered.copy_from_slice(&header[..88]);
    let expected = crate::hmac::HmacSha256::compute(&SEAL_KEY, &{
        let mut m = Vec::new();
        m.extend_from_slice(b"INTEROS-OTA-SLOT-V1");
        m.extend_from_slice(&covered);
        m
    });
    assert_ne!(tag, expected, "the rewritten seal must not match the device's seal");
}
