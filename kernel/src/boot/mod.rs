// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Guest-owned durable A/B boot selection, verification, attempt accounting,
//! and trial confirmation.
//!
//! # Architecture: BIOS MBR Stage vs. Guest Boot Stage
//!
//! `boot/src/main.rs` uses `bootloader` 0.11 (`BiosBoot`) to package a single
//! kernel ELF into the BIOS/MBR boot disk. Because `bootloader` 0.11 does not
//! read `interos-ota` A/B metadata or chainload a separate kernel ELF from the
//! staging disk before `kernel_main`, the pre-kernel BIOS MBR stage only loads
//! the packaged kernel binary.
//!
//! This module implements the **guest boot stage** inside the kernel:
//! 1. Reads durable A/B metadata from the OTA block device (`Layout::x86_phone_ota_region()`).
//! 2. Selects the boot slot via `interos_ota::policy::select_boot_slot`.
//! 3. Verifies the selected slot's header and payload SHA-256 against the
//!    metadata's `content_digest` and `content_len`, decodes the `PackageManifest`,
//!    and enforces board, architecture, anti-rollback version floor, Ed25519
//!    signature, and trusted-publisher checks.
//! 4. If a selected slot fails verification, marks it `Corrupted` durably and
//!    falls back to the alternate slot.
//! 5. If the selected slot is `Testing`, decrements `boot_tries_left` durably
//!    via `interos_ota::policy::account_boot_failure`. When attempts reach 0,
//!    `account_boot_failure` marks the slot `Corrupted` and rolls `active_slot`
//!    back to the alternate valid slot in the same atomic metadata commit.
//! 6. Exposes [`confirm_trial_boot`] to durably promote a `Testing` slot to
//!    `Valid` only after the real success milestone (Launcher `Running`).

use core::sync::atomic::{AtomicBool, Ordering};

use interos_ota::package::{
    PackageManifest, ARCH_X86_64, BOARD_X86_QEMU_PHONE, PACKAGE_HEADER_LEN,
};
use interos_ota::policy::{
    account_boot_failure, mark_corrupted, mark_unverified, promote_to_valid,
    select_boot_slot_enforced,
};
use interos_ota::sha256::{constant_time_eq_32, Sha256};
use interos_ota::state::{OtaError, OtaState, Slot, SlotStatus};
use interos_ota::store::{
    verify_slot_from, verify_slot_header_seal, BlockDevice as OtaBlockDevice,
    BlockDeviceOtaStore, Layout, OtaStore, SelectedRecordTrust, SLOT_HEADER_MAGIC,
    SLOT_HEADER_TAG_OFFSET, SLOT_HEADER_VERSION, SLOT_HEADER_VERSION_SEALED,
};

/// Outcome of the guest-owned boot selection and verification stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootStageOutcome {
    /// No committed A/B metadata exists on the OTA device yet.
    NoCommittedState,
    /// Neither slot is bootable or passed verification.
    NoBootableSlot,
    /// A bootable, verified slot was selected.
    Selected(SelectedBootSlot),
}

/// Why a trial confirmation was refused before it could be committed.
///
/// WHY THESE ARE NOT `OtaError` VARIANTS: the forward-only refusals are the
/// kernel's policy, not the crate's vocabulary. The crate describes the media
/// ("this record does not verify"); the kernel decides what an
/// unauthenticated record may not do ("no confirmation on unkeyed state").
/// Keeping the two vocabularies apart is what stops the clamp from leaking
/// into the architecture-neutral state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmRefusal {
    /// The committed record is not the device's own authenticated commit.
    UnauthenticatedState,
    /// The device's commit-auth key is not published, so a sealed commit
    /// cannot be made.
    CommitAuthUnavailable,
    /// The media refused the confirmation for one of the store's reasons.
    Media(OtaError),
}

/// Reason a slot was rolled back during boot selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackReason {
    /// Trial boot attempts were exhausted (`boot_tries_left` reached 0).
    AttemptsExhausted,
    /// Slot payload, manifest, signature, trust, or version floor check failed.
    VerificationFailed(SlotRefusal),
}

impl RollbackReason {
    /// Stable greppable token for serial logs.
    pub fn as_str(&self) -> &'static str {
        match self {
            RollbackReason::AttemptsExhausted => "attempts_exhausted",
            RollbackReason::VerificationFailed(_) => "verification_failed",
        }
    }
}

/// Why a slot failed verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotRefusal {
    /// Slot header or payload digest did not match metadata.
    PayloadDigestMismatch,
    /// Slot length did not match metadata `content_len`.
    PayloadLengthMismatch,
    /// Slot payload does not start with a valid `PackageManifest`.
    NotAPackage,
    /// Package board ID does not match `BOARD_X86_QEMU_PHONE`.
    WrongBoard,
    /// Package architecture ID does not match `ARCH_X86_64`.
    WrongArchitecture,
    /// Package version violates the anti-rollback version floor.
    AntiRollbackFloor,
    /// Package version disagrees with the slot metadata version.
    VersionMismatch,
    /// Ed25519 signature over the package manifest failed.
    SignatureInvalid,
    /// Package publisher key is not in the device's trusted update key store.
    PublisherNotTrusted,
    /// Image bytes inside the package do not match `manifest.image_digest`.
    ImageDigestMismatch,
    /// The slot header's commit seal did not verify under the device's key,
    /// or the header was sealed and the device holds no key to verify it with.
    ///
    /// WHY THIS IS ITS OWN REFUSAL: a header whose seal does not verify is a
    /// header the device did not publish. Reporting it as a digest mismatch
    /// would describe the symptom and hide the cause — the cause is that the
    /// slot's publication record is not the device's own.
    HeaderSealMismatch,
}

impl SlotRefusal {
    /// Human-readable reason for serial diagnostics.
    pub fn reason(&self) -> &'static str {
        match self {
            SlotRefusal::PayloadDigestMismatch => "slot payload digest mismatch",
            SlotRefusal::PayloadLengthMismatch => "slot payload length mismatch",
            SlotRefusal::NotAPackage => "slot does not hold a valid signed package",
            SlotRefusal::WrongBoard => "package is for another board",
            SlotRefusal::WrongArchitecture => "package is for another architecture",
            SlotRefusal::AntiRollbackFloor => "package version is below the anti-rollback floor",
            SlotRefusal::VersionMismatch => "package version disagrees with slot metadata",
            SlotRefusal::SignatureInvalid => "package Ed25519 signature is invalid",
            SlotRefusal::PublisherNotTrusted => "package publisher key is not trusted",
            SlotRefusal::ImageDigestMismatch => "package image bytes do not match signed digest",
            SlotRefusal::HeaderSealMismatch => "slot header commit seal does not verify under the device key",
        }
    }
}

/// Verified slot selected by the guest boot stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedBootSlot {
    /// Selected slot (`SlotA` or `SlotB`).
    pub slot: Slot,
    /// Version recorded in the slot metadata and verified package.
    pub version: u32,
    /// Status of the slot after boot-time attempt accounting (`Valid` or `Testing`).
    pub status: SlotStatus,
    /// Remaining trial boot attempts (`boot_tries_left`).
    pub tries_left: u8,
    /// Slot content digest (all zeroes if factory baseline with `content_len == 0`).
    pub content_digest: [u8; 32],
    /// Signed inner image length in bytes, when the slot holds a package.
    pub image_len: Option<u32>,
    /// Signed inner image digest, when the slot holds a package (`content_len > 0`).
    pub image_digest: Option<[u8; 32]>,
    /// Publisher Ed25519 public key, when the slot holds a package.
    pub publisher_key: Option<[u8; 32]>,
    /// Whether this boot rolled back from the other slot.
    pub rolled_back_from: Option<(Slot, RollbackReason)>,
    /// Whether the committed record this selection was read from is the
    /// device's own authenticated commit.
    ///
    /// WHY THIS RIDES ALONG WITH THE SELECTION: the boot stage answers two
    /// questions and must not blur them — "what does the media hold, and does
    /// it verify?" (the selection, asked in both modes) and "is this state the
    /// device's own?" (the provenance, answered only by a sealed record). A
    /// selection read from an unkeyed record is a read-back attestation and
    /// nothing more; the flag is what lets the console say so.
    pub record_authenticated: bool,
}

/// Whether the launcher milestone has already been processed on this boot.
static LAUNCHER_MILESTONE_PROCESSED: AtomicBool = AtomicBool::new(false);

/// Checks if `LAUNCHER_MILESTONE_PROCESSED` is already set.
pub fn is_milestone_processed() -> bool {
    LAUNCHER_MILESTONE_PROCESSED.load(Ordering::Acquire)
}

/// Marks the launcher milestone as processed.
pub fn mark_milestone_processed() {
    LAUNCHER_MILESTONE_PROCESSED.store(true, Ordering::Release);
}

/// Resets the milestone flag (for unit tests only).
#[cfg(test)]
pub fn reset_milestone_for_test() {
    LAUNCHER_MILESTONE_PROCESSED.store(false, Ordering::Release);
}

/// Enforces the anti-rollback version floor for booting `slot`.
///
/// Rules:
/// - Version 0 is never bootable.
/// - `package_version` must equal `state.slot(slot).version`.
/// - `package_version` must be `>= min_floor`.
/// - If `slot` is `Testing` and the alternate slot is `Valid`, `package_version`
///   must be strictly greater than the alternate valid slot's version (a trial
///   update may never downgrade or replay an older/equal version).
/// - A `Valid` rollback target remains bootable as long as `package_version >= min_floor`.
pub fn check_boot_version_floor(
    state: &OtaState,
    slot: Slot,
    package_version: u32,
    min_floor: u32,
) -> Result<(), SlotRefusal> {
    let meta = state.slot(slot);
    if package_version == 0 || meta.version == 0 {
        return Err(SlotRefusal::AntiRollbackFloor);
    }
    if package_version != meta.version {
        return Err(SlotRefusal::VersionMismatch);
    }
    let effective_floor = min_floor.max(state.version_floor).max(1);
    if package_version < effective_floor {
        return Err(SlotRefusal::AntiRollbackFloor);
    }
    if meta.status == SlotStatus::Testing {
        let alt = state.slot(slot.alternate());
        if alt.status == SlotStatus::Valid && package_version <= alt.version {
            return Err(SlotRefusal::AntiRollbackFloor);
        }
    }
    Ok(())
}

/// Executes the guest-owned boot selection, verification, and attempt accounting
/// over `device` and `layout`.
///
/// `verify_sig` checks an Ed25519 signature `(pubkey, signed_bytes, signature)`.
/// `is_trusted` checks whether `pubkey` is in the device's trusted update keys.
/// `commit_auth` is the device's OTA commit-auth key, when the keystore has
/// published one.
///
/// # The two modes, and why there are two
///
/// WHEN THE COMMITTED RECORD IS THE DEVICE'S OWN (sealed, seal verified), this
/// is the full stage: selection, verification, attempt accounting, rollback,
/// and every state change committed — each commit sealed under the device key,
/// so the next boot reads back the device's own authenticated history.
///
/// WHEN THE COMMITTED RECORD IS NOT (unsealed legacy record, or a seal that
/// does not verify), the stage runs in READ-BACK mode: it selects, verifies
/// and reports exactly as before — the package-level checks are keyed by the
/// publisher, not by the record, and they stay honest — but it commits
/// NOTHING. No attempt accounting, no corruption marks, no active-slot moves:
/// a state change derived from an unauthenticated record would launder
/// unkeyed bytes into the device's authenticated history the moment it was
/// committed. The record's version floor is clamped out of the decision (the
/// effective floor is the device's own minimum), and the selection is reported
/// with `record_authenticated = false` so the console can say what it is.
///
/// WHY READ-BACK AND NOT TOTAL REFUSAL: the boot stage's stated purpose is to
/// report what the media holds and attest the update decision — including on
/// media written before the commit seal existed (the host tool's staged
/// journeys) and on media an attacker may have rewritten. Refusing to look at
/// such media would hide the tamper; reading it back and committing nothing
/// reports the tamper and keeps the device's state clean. The decision paths
/// (admission, staging, confirmation, rollback) refuse unauthenticated state
/// outright — see `kernel/src/ota.rs`; the boot stage is the attestation eye,
/// not a second decision-maker.
pub fn select_and_account_boot<D, S, T>(
    device: D,
    layout: Layout,
    min_floor: u32,
    commit_auth: Option<[u8; 32]>,
    verify_sig: S,
    is_trusted: T,
) -> Result<BootStageOutcome, OtaError>
where
    D: OtaBlockDevice,
    S: Fn(&[u8; 32], &[u8], &[u8; 64]) -> bool,
    T: Fn(&[u8; 32]) -> bool,
{
    let mut store = match commit_auth {
        Some(key) => BlockDeviceOtaStore::with_commit_auth_key(device, layout, key),
        None => BlockDeviceOtaStore::new(device, layout),
    };
    let Some(mut loaded) = store.load_with_auth()? else {
        return Ok(BootStageOutcome::NoCommittedState);
    };
    if store.tamper_detected() {
        crate::serial_println!("[OTA] tamper_detected=1 reason=commit_seal_mismatch");
    }
    let record_authenticated = loaded.trust == SelectedRecordTrust::Authenticated;
    let mut state = loaded.state;
    if !record_authenticated {
        // The forward-only clamp: an unkeyed record's version floor is not
        // the device's floor. Zeroing it leaves the effective floor at the
        // device's own minimum (`min_floor`), so a floor an attacker wrote
        // can neither lower the device's nor raise it into a decision.
        state.version_floor = 0;
    }

    let mut rolled_back_from: Option<(Slot, RollbackReason)> = None;

    // At most two slots can be evaluated (active, then alternate on rollback).
    for _ in 0..2 {
        let Some(slot) = select_boot_slot_enforced(&state) else {
            return Ok(BootStageOutcome::NoBootableSlot);
        };

        // Persist active_slot if select_boot_slot_enforced fell back to the alternate slot.
        // In read-back mode the fallback is reported, not committed: the
        // device's active slot moves only on its own authenticated commits.
        if slot != state.active_slot {
            let skipped = state.active_slot;
            if rolled_back_from.is_none() && state.slot(skipped).status.is_bootable() {
                rolled_back_from = Some((
                    skipped,
                    RollbackReason::VerificationFailed(SlotRefusal::AntiRollbackFloor),
                ));
            }
            state.active_slot = slot;
            if record_authenticated {
                store.save(&state)?;
            }
        }

        let meta = *state.slot(slot);
        let verification = if meta.content_len == 0 {
            // Factory baseline slot (image lives on boot disk, not in OTA staging).
            // A Testing (trial) slot must always carry a signed package; never
            // permit content_len == 0 to bypass signature verification on a trial.
            if meta.status != SlotStatus::Valid {
                Err(SlotRefusal::NotAPackage)
            } else if !constant_time_eq_32(&meta.content_digest, &[0u8; 32]) {
                Err(SlotRefusal::PayloadLengthMismatch)
            } else if meta.version == 0
                || meta.version < min_floor.max(state.version_floor).max(1)
            {
                Err(SlotRefusal::AntiRollbackFloor)
            } else {
                Ok(None)
            }
        } else {
            verify_slot_full(
                store.device_mut(),
                &layout,
                &state,
                slot,
                min_floor,
                commit_auth,
                &verify_sig,
                &is_trusted,
            )
            .map(Some)
        };

        let verified_pkg = match verification {
            Ok(pkg) => pkg,
            Err(refusal) => {
                // Corrupt/untrusted/downgraded slot: mark Corrupted durably and
                // fall back to the alternate slot if available. In read-back
                // mode the refusal is reported and the fallback evaluated in
                // memory — the media is not touched, because a mark written
                // from an unauthenticated record would be the device's
                // state carrying a stranger's facts.
                let mut next = mark_corrupted(&state, slot);
                next.active_slot = slot.alternate();
                if record_authenticated {
                    store.save(&next)?;
                }
                state = next;
                if rolled_back_from.is_none() {
                    rolled_back_from = Some((slot, RollbackReason::VerificationFailed(refusal)));
                }
                continue;
            }
        };

        // Slot is verified. If it is on a trial boot (`Testing`), decrement
        // attempts durably before proceeding. When attempts reach 0,
        // `account_boot_failure` marks it `Corrupted` and switches `active_slot`
        // to the alternate slot in the same commit. In read-back mode the
        // accounting is not committed: the attempts the media records stand,
        // and the report says so.
        if meta.status == SlotStatus::Testing && record_authenticated {
            let next = account_boot_failure(&state);
            store.save(&next)?;
            state = next;
            if state.slot(slot).status == SlotStatus::Corrupted {
                if rolled_back_from.is_none() {
                    rolled_back_from = Some((slot, RollbackReason::AttemptsExhausted));
                }
                continue;
            }
        }

        let final_meta = *state.slot(slot);
        let (image_len, image_digest, publisher_key) = match verified_pkg {
            Some(pkg) => (Some(pkg.image_len), Some(pkg.image_digest), Some(pkg.publisher_key)),
            None => (None, None, None),
        };

        return Ok(BootStageOutcome::Selected(SelectedBootSlot {
            slot,
            version: final_meta.version,
            status: final_meta.status,
            tries_left: final_meta.boot_tries_left,
            content_digest: final_meta.content_digest,
            image_len,
            image_digest,
            publisher_key,
            rolled_back_from,
            record_authenticated,
        }));
    }

    Ok(BootStageOutcome::NoBootableSlot)
}

/// Confirms a trial (`Testing`) boot slot durably after the launcher milestone
/// is reached.
///
/// Re-verifies the active slot's payload digest against `metadata.content_digest`
/// before promoting to `Valid`. If the durable save fails, attempts to mark
/// the slot `Unverified` (fail-safe) and returns `Err(ConfirmRefusal::Media(...))`.
///
/// # The forward-only rule on confirmation
///
/// A confirmation is the strongest commit the device makes: it promotes a
/// slot, raises the anti-rollback floor, and writes the durable trial
/// attestation. On this increment it is therefore made only on the device's
/// own authenticated state — a sealed record whose seal verified under the
/// device key. An unsealed record (or one whose seal does not verify) is
/// refused: promoting a slot on unkeyed facts, and sealing that promotion as
/// the device's own, is exactly the laundering the forward-only rule exists
/// to stop. The attestation's write-only semantics are preserved — the kernel
/// writes it only here, on authenticated state, and no read path inherits it
/// from an unkeyed record.
pub fn confirm_trial_boot<D: OtaBlockDevice>(
    device: D,
    layout: Layout,
    commit_auth: Option<[u8; 32]>,
) -> Result<Option<SelectedBootSlot>, ConfirmRefusal> {
    let commit_auth = commit_auth.ok_or(ConfirmRefusal::CommitAuthUnavailable)?;
    let mut store = BlockDeviceOtaStore::with_commit_auth_key(device, layout, commit_auth);
    let Some(loaded) = store.load_with_auth().map_err(ConfirmRefusal::Media)? else {
        return Ok(None);
    };
    if store.tamper_detected() {
        crate::serial_println!("[OTA] tamper_detected=1 reason=commit_seal_mismatch");
    }
    if loaded.trust != SelectedRecordTrust::Authenticated {
        return Err(ConfirmRefusal::UnauthenticatedState);
    }
    let state = loaded.state;
    let active = state.active_slot;
    let meta = *state.slot(active);
    match meta.status {
        SlotStatus::Valid => return Ok(None),
        SlotStatus::Testing => {}
        _ => return Err(ConfirmRefusal::Media(OtaError::SlotNotBootable)),
    }

    if meta.content_len == 0 {
        let corrupted = mark_corrupted(&state, active);
        let _ = store.save(&corrupted);
        return Err(ConfirmRefusal::Media(OtaError::SlotContentMissing));
    }

    let alt = state.slot(active.alternate());
    if meta.version == 0
        || meta.version < state.version_floor.max(1)
        || (alt.status == SlotStatus::Valid && meta.version <= alt.version)
    {
        let corrupted = mark_corrupted(&state, active);
        let _ = store.save(&corrupted);
        return Err(ConfirmRefusal::Media(OtaError::AntiRollback));
    }

    if verify_slot_payload_against_metadata(
        store.device_mut(),
        &layout,
        active,
        &meta,
        Some(commit_auth),
    )
    .is_err()
    {
        let corrupted = mark_corrupted(&state, active);
        let _ = store.save(&corrupted);
        return Err(ConfirmRefusal::Media(OtaError::SlotDigestMismatch));
    }

    let valid_state = promote_to_valid(&state, active);
    match store.save(&valid_state) {
        Ok(()) => {
            let final_meta = *valid_state.slot(active);
            Ok(Some(SelectedBootSlot {
                slot: active,
                version: final_meta.version,
                status: final_meta.status,
                tries_left: final_meta.boot_tries_left,
                content_digest: final_meta.content_digest,
                image_len: None,
                image_digest: None,
                publisher_key: None,
                rolled_back_from: None,
                record_authenticated: true,
            }))
        }
        Err(_) => {
            let poison = mark_unverified(&state, active);
            let _ = store.save(&poison);
            Err(ConfirmRefusal::Media(OtaError::PersistenceFailed))
        }
    }
}

struct VerifiedPackageInfo {
    image_len: u32,
    image_digest: [u8; 32],
    publisher_key: [u8; 32],
}

fn verify_slot_payload_against_metadata<D: OtaBlockDevice>(
    device: &mut D,
    layout: &Layout,
    slot: Slot,
    meta: &interos_ota::state::SlotMetadata,
    commit_auth: Option<[u8; 32]>,
) -> Result<(), SlotRefusal> {
    let mut slot_header = [0u8; 512];
    if device
        .read_sector(layout.slot_base(slot), &mut slot_header)
        .is_err()
    {
        return Err(SlotRefusal::PayloadDigestMismatch);
    }
    if slot_header[0..8] != SLOT_HEADER_MAGIC {
        return Err(SlotRefusal::PayloadDigestMismatch);
    }
    verify_slot_header_against_metadata(&slot_header, meta, commit_auth)?;

    match verify_slot_from(device, layout, slot) {
        Ok(Some(len)) if len == meta.content_len => Ok(()),
        Ok(Some(_)) => Err(SlotRefusal::PayloadLengthMismatch),
        Ok(None) | Err(_) => Err(SlotRefusal::PayloadDigestMismatch),
    }
}

/// Checks a slot header against the metadata it must agree with, and — when
/// the header is sealed — against the device's commit-auth key.
///
/// WHY THE SEAL CHECK LIVES HERE: the header is the record that publishes the
/// slot's bytes. A header whose seal does not verify under the device key is
/// a header the device did not publish, whether the digest agrees or not; and
/// a header sealed by a device that holds no key to verify it with is a seal
/// this device cannot place, which fails closed for the same reason an
/// unverifiable record does. An unsealed (version-1) header passes the digest
/// checks alone: it makes no claim of authorship, and it is checked for none.
fn verify_slot_header_against_metadata(
    slot_header: &[u8; 512],
    meta: &interos_ota::state::SlotMetadata,
    commit_auth: Option<[u8; 32]>,
) -> Result<(), SlotRefusal> {
    let header_len = u32::from_le_bytes([
        slot_header[20],
        slot_header[21],
        slot_header[22],
        slot_header[23],
    ]);
    if header_len != meta.content_len {
        return Err(SlotRefusal::PayloadLengthMismatch);
    }
    let mut header_digest = [0u8; 32];
    header_digest.copy_from_slice(&slot_header[24..56]);
    if !constant_time_eq_32(&header_digest, &meta.content_digest) {
        return Err(SlotRefusal::PayloadDigestMismatch);
    }
    let version =
        u32::from_le_bytes([slot_header[8], slot_header[9], slot_header[10], slot_header[11]]);
    if version == SLOT_HEADER_VERSION_SEALED {
        let key = commit_auth.ok_or(SlotRefusal::HeaderSealMismatch)?;
        let mut tag = [0u8; 32];
        tag.copy_from_slice(
            &slot_header[SLOT_HEADER_TAG_OFFSET..SLOT_HEADER_TAG_OFFSET + 32],
        );
        if !verify_slot_header_seal(&key, slot_header, &tag) {
            return Err(SlotRefusal::HeaderSealMismatch);
        }
    } else if version != SLOT_HEADER_VERSION {
        // A format version this build cannot place is not a header it may
        // believe.
        return Err(SlotRefusal::PayloadDigestMismatch);
    }
    Ok(())
}

fn verify_slot_full<D, S, T>(
    device: &mut D,
    layout: &Layout,
    state: &OtaState,
    slot: Slot,
    min_floor: u32,
    commit_auth: Option<[u8; 32]>,
    verify_sig: &S,
    is_trusted: &T,
) -> Result<VerifiedPackageInfo, SlotRefusal>
where
    D: OtaBlockDevice,
    S: Fn(&[u8; 32], &[u8], &[u8; 64]) -> bool,
    T: Fn(&[u8; 32]) -> bool,
{
    let meta = state.slot(slot);

    // 1. Verify slot header matches metadata length and digest, and — when
    //    the header is sealed — that its commit seal verifies under the
    //    device key.
    let mut slot_header = [0u8; 512];
    if device
        .read_sector(layout.slot_base(slot), &mut slot_header)
        .is_err()
    {
        return Err(SlotRefusal::PayloadDigestMismatch);
    }
    if slot_header[0..8] != SLOT_HEADER_MAGIC {
        return Err(SlotRefusal::PayloadDigestMismatch);
    }
    verify_slot_header_against_metadata(&slot_header, meta, commit_auth)?;

    // 2. Decode package manifest and fail fast on board/arch/floor/signature/trust
    //    before streaming the full ~15 MiB payload.
    let mut first_sector = [0u8; 512];
    if device
        .read_sector(layout.slot_payload_base(slot), &mut first_sector)
        .is_err()
    {
        return Err(SlotRefusal::NotAPackage);
    }
    let manifest =
        PackageManifest::decode(&first_sector).map_err(|_| SlotRefusal::NotAPackage)?;

    if manifest.board != BOARD_X86_QEMU_PHONE {
        return Err(SlotRefusal::WrongBoard);
    }
    if manifest.architecture != ARCH_X86_64 {
        return Err(SlotRefusal::WrongArchitecture);
    }
    check_boot_version_floor(state, slot, manifest.version, min_floor)?;

    if !verify_sig(
        &manifest.publisher_key,
        &manifest.signed_bytes(),
        &manifest.signature,
    ) {
        return Err(SlotRefusal::SignatureInvalid);
    }
    if !is_trusted(&manifest.publisher_key) {
        return Err(SlotRefusal::PublisherNotTrusted);
    }

    let img_end = PACKAGE_HEADER_LEN
        .checked_add(manifest.image_len as usize)
        .ok_or(SlotRefusal::PayloadLengthMismatch)?;
    if img_end > meta.content_len as usize || meta.content_len as usize > layout.slot_capacity_bytes() {
        return Err(SlotRefusal::PayloadLengthMismatch);
    }

    // 3. Single-pass streaming SHA-256 over both the full slot package
    //    (against `meta.content_digest`) and the inner image bytes (against
    //    `manifest.image_digest`), while capturing any trailing IOSQ envelope.
    let mut pkg_hasher = Sha256::new();
    let mut img_hasher = Sha256::new();
    let payload_base = layout.slot_payload_base(slot);
    let total_pkg = meta.content_len as usize;
    let trailing_len = total_pkg.saturating_sub(img_end);
    const MAX_BOOT_ENVELOPE_BYTES: usize = 16 * 1024;
    if trailing_len > MAX_BOOT_ENVELOPE_BYTES {
        return Err(SlotRefusal::SignatureInvalid);
    }
    let mut trailing = alloc::vec::Vec::with_capacity(trailing_len);
    let mut offset = 0usize;
    let mut sector_idx = 0u32;
    let mut sector = [0u8; 512];

    while offset < total_pkg {
        let buf = if sector_idx == 0 {
            &first_sector
        } else {
            if device.read_sector(payload_base + sector_idx, &mut sector).is_err() {
                return Err(SlotRefusal::PayloadDigestMismatch);
            }
            &sector
        };
        let take = (total_pkg - offset).min(512);
        pkg_hasher.update(&buf[..take]);

        let sec_start = offset;
        let sec_end = offset + take;
        if sec_end > PACKAGE_HEADER_LEN && sec_start < img_end {
            let img_s = PACKAGE_HEADER_LEN.saturating_sub(sec_start);
            let img_e = img_end.min(sec_end) - sec_start;
            if img_e > img_s {
                img_hasher.update(&buf[img_s..img_e]);
            }
        }
        if sec_end > img_end {
            let trail_s = img_end.saturating_sub(sec_start);
            if take > trail_s {
                trailing.extend_from_slice(&buf[trail_s..take]);
            }
        }

        offset += take;
        sector_idx += 1;
    }

    if !constant_time_eq_32(&pkg_hasher.finalize(), &meta.content_digest) {
        return Err(SlotRefusal::PayloadDigestMismatch);
    }
    if !constant_time_eq_32(&img_hasher.finalize(), &manifest.image_digest) {
        return Err(SlotRefusal::ImageDigestMismatch);
    }

    // 4. Post-quantum hybrid boot verification: the device's durable
    //    admission floor is consulted unconditionally -- a ratcheted floor
    //    (or one that could not be read) requires a hybrid envelope even
    //    when no update PQ root is currently trusted -- while trusted
    //    (non-revoked) update PQ roots and a trailing IOSQ envelope engage
    //    the same check as the legacy triggers. The device-owned
    //    `ArtifactClass::BootImage` policy decides what must verify.
    let require_hybrid_envelope = {
        let registry = crate::package::revocation::REVOCATION_REGISTRY.lock();
        registry.requires_hybrid_update_admission() || !trailing.is_empty()
    };
    if require_hybrid_envelope {
        let envelope = interos_pqc::SignatureEnvelope::parse(&trailing)
            .map_err(|_| SlotRefusal::SignatureInvalid)?;
        let signed_digest = crate::crypto::sha256::Sha256::digest(&manifest.signed_bytes());
        let policy = crate::crypto::signature_envelope::policy_for(
            crate::crypto::signature_envelope::ArtifactClass::BootImage,
        );
        let report = crate::crypto::signature_envelope::verify_package_envelope(
            crate::crypto::signature_envelope::ArtifactClass::BootImage,
            &policy,
            &envelope,
            &signed_digest,
            &manifest.publisher_key,
        )
        .map_err(|_| SlotRefusal::SignatureInvalid)?;
        if report.level != interos_pqc::ProtectionLevel::Hybrid {
            return Err(SlotRefusal::SignatureInvalid);
        }
    }

    Ok(VerifiedPackageInfo {
        image_len: manifest.image_len,
        image_digest: manifest.image_digest,
        publisher_key: manifest.publisher_key,
    })
}

/// Streams and hashes the inner image bytes from a slot's package payload.
pub fn hash_slot_image_streaming<D: OtaBlockDevice>(
    device: &mut D,
    layout: &Layout,
    slot: Slot,
    image_len: u32,
) -> Option<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut sector = [0u8; 512];
    let mut lba = layout.slot_payload_base(slot);
    let mut remaining = image_len as usize;
    let mut skip = PACKAGE_HEADER_LEN;
    while remaining > 0 {
        if device.read_sector(lba, &mut sector).is_err() {
            return None;
        }
        if skip >= 512 {
            skip -= 512;
            lba += 1;
            continue;
        }
        let start = skip;
        skip = 0;
        let take = remaining.min(512 - start);
        hasher.update(&sector[start..start + take]);
        remaining -= take;
        lba += 1;
    }
    Some(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;
    use ed25519_dalek::{Signer, SigningKey};
    use interos_ota::package::build_package;
    use interos_ota::policy::{promote_to_testing, stage_candidate};
    use interos_ota::sha256::sha256;
    use interos_ota::store::BlockError;
    /// The commit-auth key these tests seal under: the device's own key in
    /// production, a fixed test key here (the keystore is not initialized in
    /// host tests, and a sealed commit needs its key).
    const TEST_COMMIT_KEY: [u8; 32] = [0x7Bu8; 32];

    struct MemBlockDevice {
        sectors: Vec<[u8; 512]>,
    }

    impl MemBlockDevice {
        fn new(count: usize) -> Self {
            Self {
                sectors: vec![[0u8; 512]; count],
            }
        }
    }

    impl OtaBlockDevice for MemBlockDevice {
        fn read_sector(&mut self, lba: u32, buf: &mut [u8; 512]) -> Result<(), BlockError> {
            let idx = lba as usize;
            if idx >= self.sectors.len() {
                return Err(BlockError::LbaOutOfRange);
            }
            buf.copy_from_slice(&self.sectors[idx]);
            Ok(())
        }

        fn write_sector(&mut self, lba: u32, buf: &[u8; 512]) -> Result<(), BlockError> {
            let idx = lba as usize;
            if idx >= self.sectors.len() {
                return Err(BlockError::LbaOutOfRange);
            }
            self.sectors[idx].copy_from_slice(buf);
            Ok(())
        }

        fn sector_count(&self) -> u32 {
            self.sectors.len() as u32
        }
    }

    fn test_layout() -> Layout {
        Layout::at(16, 16)
    }

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn sign_package(key: &SigningKey, image: &[u8], version: u32) -> Vec<u8> {
        let pubkey = key.verifying_key().to_bytes();
        let unsigned =
            PackageManifest::for_image(image, BOARD_X86_QEMU_PHONE, ARCH_X86_64, version, pubkey);
        let sig = key.sign(&unsigned.signed_bytes()).to_bytes();
        build_package(&unsigned.with_signature(sig), image)
    }

    fn verify_ed25519(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
        crate::crypto::ed25519::verify_signature_with_key(pubkey, msg, sig)
    }

    fn setup_initial_v1(key: &SigningKey) -> MemBlockDevice {
        let layout = test_layout();
        let dev = MemBlockDevice::new(layout.total_sectors() as usize + 8);
        let mut store = BlockDeviceOtaStore::with_commit_auth_key(dev, layout, TEST_COMMIT_KEY);
        let pkg_v1 = sign_package(key, b"interos-image-v1", 1);
        store.write_slot(Slot::SlotA, &pkg_v1).unwrap();
        let mut state = OtaState::initial(1);
        state.slot_a.content_len = pkg_v1.len() as u32;
        state.slot_a.content_digest = sha256(&pkg_v1);
        store.save(&state).unwrap();
        MemBlockDevice {
            sectors: store.device().sectors.clone(),
        }
    }

    #[test]
    fn trial_boot_decrements_attempts_and_confirms_on_milestone() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let key = signing_key(7);
        let pubkey = key.verifying_key().to_bytes();
        let layout = test_layout();
        let dev = setup_initial_v1(&key);

        let mut store = BlockDeviceOtaStore::with_commit_auth_key(dev, layout, TEST_COMMIT_KEY);
        let mut state = store.load().unwrap().unwrap();
        let pkg_v2 = sign_package(&key, b"interos-image-v2", 2);
        store.write_slot(Slot::SlotB, &pkg_v2).unwrap();
        state = stage_candidate(&state, Slot::SlotB, 2, pkg_v2.len() as u32, sha256(&pkg_v2));
        state = promote_to_testing(&state, Slot::SlotB);
        store.save(&state).unwrap();

        let dev = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        let outcome = select_and_account_boot(dev, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey)
            .expect("boot selection");
        match outcome {
            BootStageOutcome::Selected(sel) => {
                assert_eq!(sel.slot, Slot::SlotB);
                assert_eq!(sel.version, 2);
                assert_eq!(sel.status, SlotStatus::Testing);
                assert_eq!(sel.tries_left, 2);
                assert!(sel.rolled_back_from.is_none());
            }
            other => panic!("unexpected outcome: {:?}", other),
        }

        // Confirm on launcher milestone.
        let dev_after_boot = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        // Re-run select_and_account_boot on a fresh clone to get mutated device,
        // then confirm on that mutated device.
        let mut store2 = BlockDeviceOtaStore::with_commit_auth_key(dev_after_boot, layout, TEST_COMMIT_KEY);
        let mut s2 = store2.load().unwrap().unwrap();
        s2 = account_boot_failure(&s2);
        store2.save(&s2).unwrap();
        let dev_for_confirm = MemBlockDevice {
            sectors: store2.device().sectors.clone(),
        };
        let confirmed = confirm_trial_boot(dev_for_confirm, layout, Some(TEST_COMMIT_KEY))
            .expect("confirm")
            .expect("promoted");
        assert_eq!(confirmed.slot, Slot::SlotB);
        assert_eq!(confirmed.status, SlotStatus::Valid);
        assert_eq!(confirmed.version, 2);
    }

    #[test]
    fn unconfirmed_trial_exhausts_attempts_and_rolls_back_to_valid_slot() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let key = signing_key(9);
        let pubkey = key.verifying_key().to_bytes();
        let layout = test_layout();
        let dev = setup_initial_v1(&key);

        let mut store = BlockDeviceOtaStore::with_commit_auth_key(dev, layout, TEST_COMMIT_KEY);
        let mut state = store.load().unwrap().unwrap();
        let pkg_v2 = sign_package(&key, b"interos-image-v2-bad", 2);
        store.write_slot(Slot::SlotB, &pkg_v2).unwrap();
        state = stage_candidate(&state, Slot::SlotB, 2, pkg_v2.len() as u32, sha256(&pkg_v2));
        state = promote_to_testing(&state, Slot::SlotB);
        // Set boot_tries_left = 1 so the next unconfirmed reboot exhausts it.
        state.slot_b.boot_tries_left = 1;
        store.save(&state).unwrap();

        let dev = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        let outcome = select_and_account_boot(dev, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey)
            .expect("boot selection");
        match outcome {
            BootStageOutcome::Selected(sel) => {
                assert_eq!(sel.slot, Slot::SlotA);
                assert_eq!(sel.version, 1);
                assert_eq!(sel.status, SlotStatus::Valid);
                assert_eq!(
                    sel.rolled_back_from,
                    Some((Slot::SlotB, RollbackReason::AttemptsExhausted))
                );
            }
            other => panic!("unexpected outcome: {:?}", other),
        }
    }

    #[test]
    fn untrusted_publisher_or_anti_rollback_refuses_trial_and_rolls_back() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let key = signing_key(11);
        let untrusted_key = signing_key(99);
        let pubkey = key.verifying_key().to_bytes();
        let layout = test_layout();
        let dev = setup_initial_v1(&key);

        let mut store = BlockDeviceOtaStore::with_commit_auth_key(dev, layout, TEST_COMMIT_KEY);
        let mut state = store.load().unwrap().unwrap();
        let pkg_v2 = sign_package(&untrusted_key, b"interos-image-v2-untrusted", 2);
        store.write_slot(Slot::SlotB, &pkg_v2).unwrap();
        state = stage_candidate(&state, Slot::SlotB, 2, pkg_v2.len() as u32, sha256(&pkg_v2));
        state = promote_to_testing(&state, Slot::SlotB);
        store.save(&state).unwrap();

        let dev = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        let outcome = select_and_account_boot(dev, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey)
            .expect("boot selection");
        match outcome {
            BootStageOutcome::Selected(sel) => {
                assert_eq!(sel.slot, Slot::SlotA);
                assert_eq!(sel.version, 1);
                assert_eq!(
                    sel.rolled_back_from,
                    Some((
                        Slot::SlotB,
                        RollbackReason::VerificationFailed(SlotRefusal::PublisherNotTrusted)
                    ))
                );
            }
            other => panic!("unexpected outcome: {:?}", other),
        }
    }

    #[test]
    fn anti_rollback_floor_rejects_downgrade_trial_slot() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let key = signing_key(15);
        let pubkey = key.verifying_key().to_bytes();
        let layout = test_layout();

        // Slot A is Valid at version 3.
        let mut store = BlockDeviceOtaStore::with_commit_auth_key(
            MemBlockDevice::new(layout.total_sectors() as usize + 8),
            layout,
            TEST_COMMIT_KEY
        );
        let pkg_v3 = sign_package(&key, b"interos-image-v3", 3);
        store.write_slot(Slot::SlotA, &pkg_v3).unwrap();
        let mut state = OtaState::initial(3);
        state.slot_a.content_len = pkg_v3.len() as u32;
        state.slot_a.content_digest = sha256(&pkg_v3);

        // Attacker stages version 2 (downgrade) into Slot B as Testing.
        let pkg_v2 = sign_package(&key, b"interos-image-v2-downgrade", 2);
        store.write_slot(Slot::SlotB, &pkg_v2).unwrap();
        state = stage_candidate(&state, Slot::SlotB, 2, pkg_v2.len() as u32, sha256(&pkg_v2));
        state = promote_to_testing(&state, Slot::SlotB);
        store.save(&state).unwrap();

        let dev = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        let outcome = select_and_account_boot(dev, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey)
            .expect("boot selection");
        match outcome {
            BootStageOutcome::Selected(sel) => {
                assert_eq!(sel.slot, Slot::SlotA);
                assert_eq!(sel.version, 3);
                assert_eq!(
                    sel.rolled_back_from,
                    Some((
                        Slot::SlotB,
                        RollbackReason::VerificationFailed(SlotRefusal::AntiRollbackFloor)
                    ))
                );
            }
            other => panic!("unexpected outcome: {:?}", other),
        }
    }

    #[test]
    fn boot_slot_enforces_hybrid_ed25519_plus_mldsa65_and_rolls_back_tampered_pq() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        use interos_pqc::{
            mldsa::{ml_dsa_65_keygen, ml_dsa_65_sign_deterministic},
            SignatureAlgorithm, SignatureEnvelope, SignatureEntry,
        };
        use crate::crypto::signature_envelope::key_id_for_ed25519_key;
        use crate::package::revocation::{pq_key_id, REVOCATION_REGISTRY};

        let layout = test_layout();
        let mut store = BlockDeviceOtaStore::with_commit_auth_key(MemBlockDevice::new(layout.total_sectors() as usize), layout, TEST_COMMIT_KEY);

        let key = SigningKey::from_bytes(&[0x51u8; 32]);
        let pubkey = key.verifying_key().to_bytes();
        let ed_key_id = key_id_for_ed25519_key(&pubkey);
        let (pq_pk, pq_sk) = ml_dsa_65_keygen(&[0x61u8; 32]).expect("keygen");
        let pq_id = pq_key_id(pq_pk.as_slice());

        {
            let mut reg = REVOCATION_REGISTRY.lock();
            reg.trusted_update_keys.insert(pubkey, alloc::string::String::from("boot-ed-test"));
            reg.trusted_update_pq_keys.insert(
                pq_id,
                crate::package::revocation::PqTrustRoot {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    public_key: pq_pk.as_slice().to_vec(),
                    publisher: alloc::string::String::from("boot-pq-test"),
                },
            );
        }

        let attach_hybrid = |mut pkg: alloc::vec::Vec<u8>, tamper_pq: bool| -> alloc::vec::Vec<u8> {
            let manifest = PackageManifest::decode(&pkg).unwrap();
            let digest = crate::crypto::sha256::Sha256::digest(&manifest.signed_bytes());
            let mut env = SignatureEnvelope {
                payload_digest: digest,
                entries: alloc::vec![
                    SignatureEntry {
                        algorithm: SignatureAlgorithm::Ed25519,
                        key_id: ed_key_id,
                        signature: alloc::vec![0u8; 64],
                    },
                    SignatureEntry {
                        algorithm: SignatureAlgorithm::MlDsa65,
                        key_id: pq_id,
                        signature: alloc::vec![0u8; interos_pqc::ML_DSA_65_SIGNATURE_LEN],
                    },
                ],
            };
            let msg = env
                .signed_message()
                .expect("the envelope signs over a message it can compute");
            env.entries[0].signature = key.sign(&msg).to_bytes().to_vec();
            env.entries[1].signature = ml_dsa_65_sign_deterministic(&pq_sk, &msg, &[])
                .expect("mldsa65 sign")
                .as_slice()
                .to_vec();
            if tamper_pq {
                env.entries[1].signature[0] ^= 0xFF;
            }
            pkg.extend_from_slice(
                &env.to_bytes()
                    .expect("the envelope writes bytes the format allows"),
            );
            pkg
        };

        // Slot A: valid hybrid v1 (last-good fallback).
        let hybrid_v1 = attach_hybrid(sign_package(&key, b"interos-hybrid-v1", 1), false);
        store.write_slot(Slot::SlotA, &hybrid_v1).unwrap();
        let mut state = OtaState::initial(1);
        state.active_slot = Slot::SlotA;
        state.slot_a.status = SlotStatus::Valid;
        state.slot_a.version = 1;
        state.slot_a.content_len = hybrid_v1.len() as u32;
        state.slot_a.content_digest = sha256(&hybrid_v1);

        // Slot B: tampered ML-DSA-65 signature (Ed25519 intact) in Testing -> must roll back to Slot A.
        let tampered_v2 = attach_hybrid(sign_package(&key, b"interos-hybrid-v2-bad-pq", 2), true);
        store.write_slot(Slot::SlotB, &tampered_v2).unwrap();
        state = stage_candidate(&state, Slot::SlotB, 2, tampered_v2.len() as u32, sha256(&tampered_v2));
        state = promote_to_testing(&state, Slot::SlotB);
        store.save(&state).unwrap();

        let dev = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        let outcome = select_and_account_boot(dev, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey)
            .expect("boot selection");

        {
            let mut reg = REVOCATION_REGISTRY.lock();
            reg.trusted_update_keys.remove(&pubkey);
            reg.trusted_update_pq_keys.remove(&pq_id);
        }

        match outcome {
            BootStageOutcome::Selected(sel) => {
                assert_eq!(sel.slot, Slot::SlotA);
                assert_eq!(sel.version, 1);
                assert_eq!(
                    sel.rolled_back_from,
                    Some((
                        Slot::SlotB,
                        RollbackReason::VerificationFailed(SlotRefusal::SignatureInvalid)
                    ))
                );
            }
            other => panic!("unexpected outcome: {:?}", other),
        }
    }

    #[test]
    fn version_floor_prevents_rollback_to_older_valid_slot_across_reboots() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let key = signing_key(17);
        let pubkey = key.verifying_key().to_bytes();
        let layout = test_layout();
        let dev = setup_initial_v1(&key);

        let mut store = BlockDeviceOtaStore::with_commit_auth_key(dev, layout, TEST_COMMIT_KEY);
        let mut state = store.load().unwrap().unwrap();
        // Stage and promote v2, but raise version_floor to 2 (v1 is now below the floor).
        let pkg_v2 = sign_package(&key, b"interos-image-v2-floor", 2);
        store.write_slot(Slot::SlotB, &pkg_v2).unwrap();
        state = stage_candidate(&state, Slot::SlotB, 2, pkg_v2.len() as u32, sha256(&pkg_v2));
        state = promote_to_testing(&state, Slot::SlotB);
        state.slot_b.boot_tries_left = 1;
        state.version_floor = 2;
        store.save(&state).unwrap();

        let dev = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        let outcome = select_and_account_boot(dev, layout, 2, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey)
            .expect("boot selection");
        assert_eq!(
            outcome,
            BootStageOutcome::NoBootableSlot,
            "must refuse to roll back to Slot A (v1) when version_floor is 2"
        );
    }

    #[test]
    fn boot_rejects_testing_slot_equal_version_replay_and_manifest_version_mismatch() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let key = signing_key(19);
        let pubkey = key.verifying_key().to_bytes();
        let layout = test_layout();

        // 1. Equal-version replay: Slot A Valid v2, Slot B Testing v2 -> must roll back to Slot A.
        let mut store = BlockDeviceOtaStore::with_commit_auth_key(
            MemBlockDevice::new(layout.total_sectors() as usize + 8),
            layout,
            TEST_COMMIT_KEY
        );
        let pkg_v2_a = sign_package(&key, b"interos-image-v2-a", 2);
        store.write_slot(Slot::SlotA, &pkg_v2_a).unwrap();
        let mut state = OtaState::initial(2);
        state.slot_a.content_len = pkg_v2_a.len() as u32;
        state.slot_a.content_digest = sha256(&pkg_v2_a);

        let pkg_v2_b = sign_package(&key, b"interos-image-v2-b", 2);
        store.write_slot(Slot::SlotB, &pkg_v2_b).unwrap();
        state = stage_candidate(&state, Slot::SlotB, 2, pkg_v2_b.len() as u32, sha256(&pkg_v2_b));
        state = promote_to_testing(&state, Slot::SlotB);
        store.save(&state).unwrap();

        let dev = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        match select_and_account_boot(dev, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey)
            .expect("boot selection")
        {
            BootStageOutcome::Selected(sel) => {
                assert_eq!(sel.slot, Slot::SlotA);
                assert_eq!(sel.version, 2);
                assert_eq!(
                    sel.rolled_back_from,
                    Some((
                        Slot::SlotB,
                        RollbackReason::VerificationFailed(SlotRefusal::AntiRollbackFloor)
                    ))
                );
            }
            other => panic!("unexpected outcome: {:?}", other),
        }

        // 2. Manifest version mismatch: metadata claims v3, signed package inside Slot B is v2.
        let pkg_v2_mismatch = sign_package(&key, b"interos-image-v2-mismatch", 2);
        store.write_slot(Slot::SlotB, &pkg_v2_mismatch).unwrap();
        state = stage_candidate(
            &state,
            Slot::SlotB,
            3,
            pkg_v2_mismatch.len() as u32,
            sha256(&pkg_v2_mismatch),
        );
        state = promote_to_testing(&state, Slot::SlotB);
        store.save(&state).unwrap();

        let dev2 = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        match select_and_account_boot(dev2, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey)
            .expect("boot selection")
        {
            BootStageOutcome::Selected(sel) => {
                assert_eq!(sel.slot, Slot::SlotA);
                assert_eq!(sel.version, 2);
                assert_eq!(
                    sel.rolled_back_from,
                    Some((
                        Slot::SlotB,
                        RollbackReason::VerificationFailed(SlotRefusal::VersionMismatch)
                    ))
                );
            }
            other => panic!("unexpected outcome: {:?}", other),
        }
    }

    struct BootTrustGuard {
        ed_keys: alloc::vec::Vec<[u8; 32]>,
        pq_keys: alloc::vec::Vec<[u8; 32]>,
        revoked: alloc::vec::Vec<[u8; 32]>,
    }

    impl Drop for BootTrustGuard {
        fn drop(&mut self) {
            let mut reg = crate::package::revocation::REVOCATION_REGISTRY.lock();
            for k in &self.ed_keys {
                reg.trusted_update_keys.remove(k);
            }
            for k in &self.pq_keys {
                reg.trusted_update_pq_keys.remove(k);
            }
            for k in &self.revoked {
                reg.revoked_keys.remove(k);
            }
        }
    }

    fn build_hybrid_boot_package(
        ed_key: &SigningKey,
        pq_sk: &interos_pqc::SecretKey<{ interos_pqc::ML_DSA_65_SECRET_KEY_LEN }>,
        pq_id: [u8; 32],
        image: &[u8],
        version: u32,
    ) -> alloc::vec::Vec<u8> {
        use interos_pqc::{
            mldsa::ml_dsa_65_sign_deterministic, SignatureAlgorithm, SignatureEntry,
            SignatureEnvelope,
        };
        let mut pkg = sign_package(ed_key, image, version);
        let pubkey = ed_key.verifying_key().to_bytes();
        let ed_key_id = crate::crypto::signature_envelope::key_id_for_ed25519_key(&pubkey);
        let manifest = PackageManifest::decode(&pkg).unwrap();
        let digest = crate::crypto::sha256::Sha256::digest(&manifest.signed_bytes());
        let mut env = SignatureEnvelope {
            payload_digest: digest,
            entries: alloc::vec![
                SignatureEntry {
                    algorithm: SignatureAlgorithm::Ed25519,
                    key_id: ed_key_id,
                    signature: alloc::vec![0u8; 64],
                },
                SignatureEntry {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    key_id: pq_id,
                    signature: alloc::vec![0u8; interos_pqc::ML_DSA_65_SIGNATURE_LEN],
                },
            ],
        };
        let msg = env
            .signed_message()
            .expect("the envelope signs over a message it can compute");
        env.entries[0].signature = ed_key.sign(&msg).to_bytes().to_vec();
        env.entries[1].signature = ml_dsa_65_sign_deterministic(pq_sk, &msg, &[])
            .expect("mldsa65 sign")
            .as_slice()
            .to_vec();
        pkg.extend_from_slice(
            &env.to_bytes()
                .expect("the envelope writes bytes the format allows"),
        );
        pkg
    }

    #[test]
    fn boot_rejects_classical_only_slot_when_update_pq_root_is_provisioned() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        use interos_pqc::{mldsa::ml_dsa_65_keygen, SignatureAlgorithm};
        use crate::package::revocation::{pq_key_id, PqTrustRoot, REVOCATION_REGISTRY};

        let layout = test_layout();
        let mut store =
            BlockDeviceOtaStore::with_commit_auth_key(MemBlockDevice::new(layout.total_sectors() as usize), layout, TEST_COMMIT_KEY);

        let key = SigningKey::from_bytes(&[0xA1u8; 32]);
        let pubkey = key.verifying_key().to_bytes();
        let (pq_pk, pq_sk) = ml_dsa_65_keygen(&[0xA2u8; 32]).expect("keygen");
        let pq_id = pq_key_id(pq_pk.as_slice());

        let _trust_guard = BootTrustGuard {
            ed_keys: alloc::vec![pubkey],
            pq_keys: alloc::vec![pq_id],
            revoked: alloc::vec![],
        };
        {
            let mut reg = REVOCATION_REGISTRY.lock();
            reg.trusted_update_keys
                .insert(pubkey, alloc::string::String::from("boot-ed-fallback"));
            reg.trusted_update_pq_keys.insert(
                pq_id,
                PqTrustRoot {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    public_key: pq_pk.as_slice().to_vec(),
                    publisher: alloc::string::String::from("boot-pq-fallback"),
                },
            );
        }

        // Slot A: valid hybrid v1.
        let hybrid_v1 = build_hybrid_boot_package(&key, &pq_sk, pq_id, b"hybrid-v1", 1);
        store.write_slot(Slot::SlotA, &hybrid_v1).unwrap();
        let mut state = OtaState::initial(1);
        state.slot_a.content_len = hybrid_v1.len() as u32;
        state.slot_a.content_digest = sha256(&hybrid_v1);

        // Slot B: classical-only v2 (no IOSQ envelope) -> must fail closed and roll back.
        let classical_v2 = sign_package(&key, b"classical-only-v2", 2);
        store.write_slot(Slot::SlotB, &classical_v2).unwrap();
        state = stage_candidate(
            &state,
            Slot::SlotB,
            2,
            classical_v2.len() as u32,
            sha256(&classical_v2),
        );
        state = promote_to_testing(&state, Slot::SlotB);
        store.save(&state).unwrap();

        let dev = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        match select_and_account_boot(dev, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey)
            .expect("boot selection")
        {
            BootStageOutcome::Selected(sel) => {
                assert_eq!(sel.slot, Slot::SlotA);
                assert_eq!(sel.version, 1);
                assert_eq!(
                    sel.rolled_back_from,
                    Some((
                        Slot::SlotB,
                        RollbackReason::VerificationFailed(SlotRefusal::SignatureInvalid)
                    ))
                );
            }
            other => panic!("unexpected outcome: {:?}", other),
        }
    }

    #[test]
    fn boot_rejects_malformed_trailing_and_mismatched_boot_envelopes() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        use interos_pqc::{
            mldsa::{ml_dsa_65_keygen, ml_dsa_65_sign_deterministic},
            SignatureAlgorithm, SignatureEntry, SignatureEnvelope,
        };
        use crate::crypto::signature_envelope::key_id_for_ed25519_key;
        use crate::package::revocation::{pq_key_id, PqTrustRoot, REVOCATION_REGISTRY};

        let layout = test_layout();
        let mut store =
            BlockDeviceOtaStore::with_commit_auth_key(MemBlockDevice::new(layout.total_sectors() as usize), layout, TEST_COMMIT_KEY);

        let key = SigningKey::from_bytes(&[0xB1u8; 32]);
        let other_key = SigningKey::from_bytes(&[0xB2u8; 32]);
        let pubkey = key.verifying_key().to_bytes();
        let other_pubkey = other_key.verifying_key().to_bytes();
        let (pq_pk, pq_sk) = ml_dsa_65_keygen(&[0xB3u8; 32]).expect("keygen");
        let pq_id = pq_key_id(pq_pk.as_slice());

        let _trust_guard = BootTrustGuard {
            ed_keys: alloc::vec![pubkey, other_pubkey],
            pq_keys: alloc::vec![pq_id],
            revoked: alloc::vec![],
        };
        {
            let mut reg = REVOCATION_REGISTRY.lock();
            reg.trusted_update_keys
                .insert(pubkey, alloc::string::String::from("boot-ed-1"));
            reg.trusted_update_keys
                .insert(other_pubkey, alloc::string::String::from("boot-ed-2"));
            reg.trusted_update_pq_keys.insert(
                pq_id,
                PqTrustRoot {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    public_key: pq_pk.as_slice().to_vec(),
                    publisher: alloc::string::String::from("boot-pq-1"),
                },
            );
        }

        let hybrid_v1 = build_hybrid_boot_package(&key, &pq_sk, pq_id, b"hybrid-v1", 1);
        store.write_slot(Slot::SlotA, &hybrid_v1).unwrap();
        let mut base_state = OtaState::initial(1);
        base_state.slot_a.content_len = hybrid_v1.len() as u32;
        base_state.slot_a.content_digest = sha256(&hybrid_v1);

        // Case 1: Trailing garbage bytes appended after a valid hybrid IOSQ envelope.
        let mut trailing_garbage =
            build_hybrid_boot_package(&key, &pq_sk, pq_id, b"hybrid-v2-trail", 2);
        trailing_garbage.extend_from_slice(&[0xDE, 0xAD]);
        store.write_slot(Slot::SlotB, &trailing_garbage).unwrap();
        let s1 = promote_to_testing(
            &stage_candidate(
                &base_state,
                Slot::SlotB,
                2,
                trailing_garbage.len() as u32,
                sha256(&trailing_garbage),
            ),
            Slot::SlotB,
        );
        store.save(&s1).unwrap();
        let dev1 = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        match select_and_account_boot(dev1, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| {
            *k == pubkey || *k == other_pubkey
        })
        .unwrap()
        {
            BootStageOutcome::Selected(sel) => {
                assert_eq!(sel.slot, Slot::SlotA);
                assert_eq!(
                    sel.rolled_back_from,
                    Some((
                        Slot::SlotB,
                        RollbackReason::VerificationFailed(SlotRefusal::SignatureInvalid)
                    ))
                );
            }
            other => panic!("unexpected outcome: {:?}", other),
        }

        // Case 2: Classical-only IOSQ envelope (only Ed25519, missing ML-DSA-65).
        let mut classical_env_pkg = sign_package(&key, b"hybrid-v2-cl-env", 2);
        let manifest = PackageManifest::decode(&classical_env_pkg).unwrap();
        let digest = crate::crypto::sha256::Sha256::digest(&manifest.signed_bytes());
        let mut cl_env = SignatureEnvelope {
            payload_digest: digest,
            entries: alloc::vec![SignatureEntry {
                algorithm: SignatureAlgorithm::Ed25519,
                key_id: key_id_for_ed25519_key(&pubkey),
                signature: alloc::vec![0u8; 64],
            }],
        };
        let msg = cl_env
            .signed_message()
            .expect("the envelope signs over a message it can compute");
        cl_env.entries[0].signature = key.sign(&msg).to_bytes().to_vec();
        classical_env_pkg.extend_from_slice(
            &cl_env
                .to_bytes()
                .expect("the envelope writes bytes the format allows"),
        );
        store.write_slot(Slot::SlotB, &classical_env_pkg).unwrap();
        let s2 = promote_to_testing(
            &stage_candidate(
                &base_state,
                Slot::SlotB,
                2,
                classical_env_pkg.len() as u32,
                sha256(&classical_env_pkg),
            ),
            Slot::SlotB,
        );
        store.save(&s2).unwrap();
        let dev2 = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        match select_and_account_boot(dev2, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| {
            *k == pubkey || *k == other_pubkey
        })
        .unwrap()
        {
            BootStageOutcome::Selected(sel) => {
                assert_eq!(sel.slot, Slot::SlotA);
                assert_eq!(
                    sel.rolled_back_from,
                    Some((
                        Slot::SlotB,
                        RollbackReason::VerificationFailed(SlotRefusal::SignatureInvalid)
                    ))
                );
            }
            other => panic!("unexpected outcome: {:?}", other),
        }

        // Case 3: Envelope Ed25519 entry signed by a DIFFERENT trusted key (mismatching manifest.publisher_key).
        let mut mismatched_pkg = sign_package(&key, b"hybrid-v2-wrong-ed", 2);
        let manifest3 = PackageManifest::decode(&mismatched_pkg).unwrap();
        let digest3 = crate::crypto::sha256::Sha256::digest(&manifest3.signed_bytes());
        let mut mm_env = SignatureEnvelope {
            payload_digest: digest3,
            entries: alloc::vec![
                SignatureEntry {
                    algorithm: SignatureAlgorithm::Ed25519,
                    key_id: key_id_for_ed25519_key(&other_pubkey),
                    signature: alloc::vec![0u8; 64],
                },
                SignatureEntry {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    key_id: pq_id,
                    signature: alloc::vec![0u8; interos_pqc::ML_DSA_65_SIGNATURE_LEN],
                },
            ],
        };
        let msg3 = mm_env
            .signed_message()
            .expect("the envelope signs over a message it can compute");
        mm_env.entries[0].signature = other_key.sign(&msg3).to_bytes().to_vec();
        mm_env.entries[1].signature = ml_dsa_65_sign_deterministic(&pq_sk, &msg3, &[])
            .unwrap()
            .as_slice()
            .to_vec();
        mismatched_pkg.extend_from_slice(
            &mm_env
                .to_bytes()
                .expect("the envelope writes bytes the format allows"),
        );
        store.write_slot(Slot::SlotB, &mismatched_pkg).unwrap();
        let s3 = promote_to_testing(
            &stage_candidate(
                &base_state,
                Slot::SlotB,
                2,
                mismatched_pkg.len() as u32,
                sha256(&mismatched_pkg),
            ),
            Slot::SlotB,
        );
        store.save(&s3).unwrap();
        let dev3 = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        match select_and_account_boot(dev3, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| {
            *k == pubkey || *k == other_pubkey
        })
        .unwrap()
        {
            BootStageOutcome::Selected(sel) => {
                assert_eq!(sel.slot, Slot::SlotA);
                assert_eq!(
                    sel.rolled_back_from,
                    Some((
                        Slot::SlotB,
                        RollbackReason::VerificationFailed(SlotRefusal::SignatureInvalid)
                    ))
                );
            }
            other => panic!("unexpected outcome: {:?}", other),
        }
    }

    #[test]
    fn boot_rejects_testing_slot_zero_len_bypass_and_baseline_nonzero_digest() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let key = signing_key(23);
        let pubkey = key.verifying_key().to_bytes();
        let layout = test_layout();
        let dev = setup_initial_v1(&key);

        let mut store = BlockDeviceOtaStore::with_commit_auth_key(dev, layout, TEST_COMMIT_KEY);
        let mut state = store.load().unwrap().unwrap();
        // Stage a Testing slot claiming content_len == 0 (bypass attempt).
        state = stage_candidate(&state, Slot::SlotB, 2, 0, [0u8; 32]);
        state = promote_to_testing(&state, Slot::SlotB);
        store.save(&state).unwrap();

        let dev1 = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        match select_and_account_boot(dev1, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey).unwrap() {
            BootStageOutcome::Selected(sel) => {
                assert_eq!(sel.slot, Slot::SlotA);
                assert_eq!(
                    sel.rolled_back_from,
                    Some((
                        Slot::SlotB,
                        RollbackReason::VerificationFailed(SlotRefusal::NotAPackage)
                    ))
                );
            }
            other => panic!("unexpected outcome: {:?}", other),
        }

        // Valid factory baseline slot with content_len == 0 but non-zero content_digest must be refused.
        let mut bad_baseline = OtaState::initial(1);
        bad_baseline.slot_a.content_digest = [0xAAu8; 32];
        store.save(&bad_baseline).unwrap();
        let dev2 = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        assert_eq!(
            select_and_account_boot(dev2, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey).unwrap(),
            BootStageOutcome::NoBootableSlot
        );
    }

    #[test]
    fn confirm_trial_boot_rejects_empty_content_and_anti_rollback_violation() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let key = signing_key(29);
        let layout = test_layout();
        let dev = setup_initial_v1(&key);

        // 1. Testing slot with content_len == 0 must fail with SlotContentMissing.
        let mut store = BlockDeviceOtaStore::with_commit_auth_key(dev, layout, TEST_COMMIT_KEY);
        let mut state = store.load().unwrap().unwrap();
        state = stage_candidate(&state, Slot::SlotB, 2, 0, [0u8; 32]);
        state = promote_to_testing(&state, Slot::SlotB);
        store.save(&state).unwrap();

        let dev1 = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        assert_eq!(
            confirm_trial_boot(dev1, layout, Some(TEST_COMMIT_KEY)),
            Err(ConfirmRefusal::Media(OtaError::SlotContentMissing))
        );

        // 2. Testing slot with version <= valid alternate slot (or < version_floor) must fail with AntiRollback.
        let pkg_v1_b = sign_package(&key, b"interos-v1-replay", 1);
        store.write_slot(Slot::SlotB, &pkg_v1_b).unwrap();
        let mut s2 = OtaState::initial(1);
        s2.slot_a.content_len = state.slot_a.content_len;
        s2.slot_a.content_digest = state.slot_a.content_digest;
        s2 = stage_candidate(
            &s2,
            Slot::SlotB,
            1,
            pkg_v1_b.len() as u32,
            sha256(&pkg_v1_b),
        );
        s2 = promote_to_testing(&s2, Slot::SlotB);
        store.save(&s2).unwrap();

        let dev2 = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        assert_eq!(confirm_trial_boot(dev2, layout, Some(TEST_COMMIT_KEY)), Err(ConfirmRefusal::Media(OtaError::AntiRollback)));
    }

    #[test]
    fn boot_rejects_wrong_board_arch_and_tampered_inner_image() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let key = signing_key(31);
        let pubkey = key.verifying_key().to_bytes();
        let layout = test_layout();
        let dev = setup_initial_v1(&key);

        let mut store = BlockDeviceOtaStore::with_commit_auth_key(dev, layout, TEST_COMMIT_KEY);
        let base_state = store.load().unwrap().unwrap();

        // 1. Wrong board.
        let unsigned_board =
            PackageManifest::for_image(b"img", BOARD_X86_QEMU_PHONE + 1, ARCH_X86_64, 2, pubkey);
        let sig_board = key.sign(&unsigned_board.signed_bytes()).to_bytes();
        let pkg_board = build_package(&unsigned_board.with_signature(sig_board), b"img");
        store.write_slot(Slot::SlotB, &pkg_board).unwrap();
        let s1 = promote_to_testing(
            &stage_candidate(
                &base_state,
                Slot::SlotB,
                2,
                pkg_board.len() as u32,
                sha256(&pkg_board),
            ),
            Slot::SlotB,
        );
        store.save(&s1).unwrap();
        let dev1 = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        match select_and_account_boot(dev1, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey).unwrap() {
            BootStageOutcome::Selected(sel) => assert_eq!(
                sel.rolled_back_from,
                Some((
                    Slot::SlotB,
                    RollbackReason::VerificationFailed(SlotRefusal::WrongBoard)
                ))
            ),
            other => panic!("unexpected: {:?}", other),
        }

        // 2. Wrong architecture.
        let unsigned_arch =
            PackageManifest::for_image(b"img", BOARD_X86_QEMU_PHONE, ARCH_X86_64 + 1, 2, pubkey);
        let sig_arch = key.sign(&unsigned_arch.signed_bytes()).to_bytes();
        let pkg_arch = build_package(&unsigned_arch.with_signature(sig_arch), b"img");
        store.write_slot(Slot::SlotB, &pkg_arch).unwrap();
        let s2 = promote_to_testing(
            &stage_candidate(
                &base_state,
                Slot::SlotB,
                2,
                pkg_arch.len() as u32,
                sha256(&pkg_arch),
            ),
            Slot::SlotB,
        );
        store.save(&s2).unwrap();
        let dev2 = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        match select_and_account_boot(dev2, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey).unwrap() {
            BootStageOutcome::Selected(sel) => assert_eq!(
                sel.rolled_back_from,
                Some((
                    Slot::SlotB,
                    RollbackReason::VerificationFailed(SlotRefusal::WrongArchitecture)
                ))
            ),
            other => panic!("unexpected: {:?}", other),
        }

        // 3. Corrupted inner image bytes (content_digest matches outer wrapper, inner image flipped).
        let mut pkg_bad_img = sign_package(&key, b"interos-good-img", 2);
        pkg_bad_img[PACKAGE_HEADER_LEN] ^= 0xFF;
        store.write_slot(Slot::SlotB, &pkg_bad_img).unwrap();
        let s3 = promote_to_testing(
            &stage_candidate(
                &base_state,
                Slot::SlotB,
                2,
                pkg_bad_img.len() as u32,
                sha256(&pkg_bad_img),
            ),
            Slot::SlotB,
        );
        store.save(&s3).unwrap();
        let dev3 = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        match select_and_account_boot(dev3, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey).unwrap() {
            BootStageOutcome::Selected(sel) => assert_eq!(
                sel.rolled_back_from,
                Some((
                    Slot::SlotB,
                    RollbackReason::VerificationFailed(SlotRefusal::ImageDigestMismatch)
                ))
            ),
            other => panic!("unexpected: {:?}", other),
        }
    }

    /// The durable admission floor decides boot admission unconditionally:
    /// an absent floor on a never-provisioned device stages the classical
    /// trial, while a corrupt floor fails closed and a ratcheted Hybrid
    /// floor refuses classical even with no trusted root.
    ///
    /// WHY no PQ root is installed anywhere in this test: the floor is the
    /// only switch under test, and the legacy root-presence trigger must
    /// stay disengaged so the three runs differ only in the floor. The
    /// device under test is the factory baseline (slot A, no package) plus a
    /// classical v2 trial in slot B; each run boots a fresh clone of the
    /// committed state.
    #[test]
    fn the_durable_admission_floor_decides_boot_admission() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        use interos_pqc::ProtectionLevel;
        use crate::package::revocation::{PqAdmissionFloor, REVOCATION_REGISTRY};

        let key = signing_key(37);
        let pubkey = key.verifying_key().to_bytes();
        let layout = test_layout();

        let mut store = BlockDeviceOtaStore::with_commit_auth_key(
            MemBlockDevice::new(layout.total_sectors() as usize),
            layout,
            TEST_COMMIT_KEY
        );
        let mut state = OtaState::initial(1);
        let classical_v2 = sign_package(&key, b"classical-floor-v2", 2);
        store.write_slot(Slot::SlotB, &classical_v2).unwrap();
        state = stage_candidate(
            &state,
            Slot::SlotB,
            2,
            classical_v2.len() as u32,
            sha256(&classical_v2),
        );
        state = promote_to_testing(&state, Slot::SlotB);
        store.save(&state).unwrap();
        let base_sectors = store.device().sectors.clone();

        let set_floor = |floor: PqAdmissionFloor| {
            let mut reg = REVOCATION_REGISTRY.lock();
            reg.pq_admission_floor = floor;
        };

        // WHY the runs happen before the assertions and the cleanup before
        // the match: a failed assertion must not leave the global floor set
        // for every test that runs after this one.
        set_floor(PqAdmissionFloor::Absent);
        let dev1 = MemBlockDevice { sectors: base_sectors.clone() };
        let run1 = select_and_account_boot(dev1, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey);

        set_floor(PqAdmissionFloor::Corrupt);
        let dev2 = MemBlockDevice { sectors: base_sectors.clone() };
        let run2 = select_and_account_boot(dev2, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey);

        set_floor(PqAdmissionFloor::Set(ProtectionLevel::Hybrid));
        let dev3 = MemBlockDevice { sectors: base_sectors.clone() };
        let run3 = select_and_account_boot(dev3, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey);

        set_floor(PqAdmissionFloor::Absent);

        match run1.expect("boot selection") {
            BootStageOutcome::Selected(sel) => {
                assert_eq!(sel.slot, Slot::SlotB);
                assert_eq!(sel.version, 2);
                assert_eq!(sel.status, SlotStatus::Testing);
                assert!(sel.rolled_back_from.is_none());
            }
            other => panic!("unexpected outcome: {:?}", other),
        }
        for run in [run2, run3] {
            match run.expect("boot selection") {
                BootStageOutcome::Selected(sel) => {
                    assert_eq!(sel.slot, Slot::SlotA);
                    assert_eq!(
                        sel.rolled_back_from,
                        Some((
                            Slot::SlotB,
                            RollbackReason::VerificationFailed(SlotRefusal::SignatureInvalid)
                        ))
                    );
                }
                other => panic!("unexpected outcome: {:?}", other),
            }
        }
    }

    /// An OTA/boot envelope that smuggles an extra, unverified scheme is
    /// refused on the boot path too: the two genuinely good signatures do
    /// not admit the container while a third entry names a scheme the
    /// enforced policy does not permit.
    #[test]
    fn a_smuggled_extra_signature_entry_is_refused_on_the_boot_path() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        use interos_pqc::{
            mldsa::{ml_dsa_65_keygen, ml_dsa_65_sign_deterministic},
            SignatureAlgorithm, SignatureEntry, SignatureEnvelope,
        };
        use crate::crypto::signature_envelope::key_id_for_ed25519_key;
        use crate::package::revocation::{pq_key_id, PqTrustRoot, REVOCATION_REGISTRY};

        let layout = test_layout();
        let mut store = BlockDeviceOtaStore::with_commit_auth_key(
            MemBlockDevice::new(layout.total_sectors() as usize),
            layout,
            TEST_COMMIT_KEY
        );

        let key = signing_key(41);
        let pubkey = key.verifying_key().to_bytes();
        let ed_key_id = key_id_for_ed25519_key(&pubkey);
        let (pq_pk, pq_sk) = ml_dsa_65_keygen(&[0xC2u8; 32]).expect("keygen");
        let pq_id = pq_key_id(pq_pk.as_slice());

        let _trust_guard = BootTrustGuard {
            ed_keys: alloc::vec![pubkey],
            pq_keys: alloc::vec![pq_id],
            revoked: alloc::vec![],
        };
        {
            let mut reg = REVOCATION_REGISTRY.lock();
            reg.trusted_update_keys
                .insert(pubkey, alloc::string::String::from("smuggle-boot-ed"));
            reg.trusted_update_pq_keys.insert(
                pq_id,
                PqTrustRoot {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    public_key: pq_pk.as_slice().to_vec(),
                    publisher: alloc::string::String::from("smuggle-boot-pq"),
                },
            );
        }

        // Slot A: valid hybrid v1 (the last-good fallback).
        let hybrid_v1 = build_hybrid_boot_package(&key, &pq_sk, pq_id, b"smuggle-hybrid-v1", 1);
        store.write_slot(Slot::SlotA, &hybrid_v1).unwrap();
        let mut state = OtaState::initial(1);
        state.active_slot = Slot::SlotA;
        state.slot_a.status = SlotStatus::Valid;
        state.slot_a.version = 1;
        state.slot_a.content_len = hybrid_v1.len() as u32;
        state.slot_a.content_digest = sha256(&hybrid_v1);

        // Slot B: v2 whose envelope carries a third, unverified SLH-DSA entry
        // alongside two genuinely good signatures.
        let mut pkg_b = sign_package(&key, b"smuggle-v2", 2);
        let manifest = PackageManifest::decode(&pkg_b).unwrap();
        let digest = crate::crypto::sha256::Sha256::digest(&manifest.signed_bytes());
        let mut env = SignatureEnvelope {
            payload_digest: digest,
            entries: alloc::vec![
                SignatureEntry {
                    algorithm: SignatureAlgorithm::Ed25519,
                    key_id: ed_key_id,
                    signature: alloc::vec![0u8; 64],
                },
                SignatureEntry {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    key_id: pq_id,
                    signature: alloc::vec![0u8; interos_pqc::ML_DSA_65_SIGNATURE_LEN],
                },
                SignatureEntry {
                    algorithm: SignatureAlgorithm::SlhDsa128s,
                    key_id: [0x63u8; 32],
                    signature: alloc::vec![0x5Au8; 64],
                },
            ],
        };
        let msg = env
            .signed_message()
            .expect("the envelope signs over a message it can compute");
        env.entries[0].signature = key.sign(&msg).to_bytes().to_vec();
        env.entries[1].signature = ml_dsa_65_sign_deterministic(&pq_sk, &msg, &[])
            .expect("mldsa65 sign")
            .as_slice()
            .to_vec();
        pkg_b.extend_from_slice(
            &env.to_bytes()
                .expect("the envelope writes bytes the format allows"),
        );
        store.write_slot(Slot::SlotB, &pkg_b).unwrap();
        state = stage_candidate(&state, Slot::SlotB, 2, pkg_b.len() as u32, sha256(&pkg_b));
        state = promote_to_testing(&state, Slot::SlotB);
        store.save(&state).unwrap();

        let dev = MemBlockDevice {
            sectors: store.device().sectors.clone(),
        };
        let outcome =
            select_and_account_boot(dev, layout, 1, Some(TEST_COMMIT_KEY), verify_ed25519, |k| *k == pubkey).unwrap();

        match outcome {
            BootStageOutcome::Selected(sel) => {
                assert_eq!(sel.slot, Slot::SlotA);
                assert_eq!(
                    sel.rolled_back_from,
                    Some((
                        Slot::SlotB,
                        RollbackReason::VerificationFailed(SlotRefusal::SignatureInvalid)
                    ))
                );
            }
            other => panic!("unexpected outcome: {:?}", other),
        }
    }

    // -----------------------------------------------------------------------
    // The forward-only clamp on the boot stage: read-back, not commit.
    // -----------------------------------------------------------------------

    /// A block device whose sectors are shared through an `Rc`, so a test can
    /// hand the boot stage a device and still read the media afterwards.
    ///
    /// WHY THIS EXISTS: "read-back mode commits nothing" is a claim about the
    /// media after the stage ran, and `select_and_account_boot` takes its
    /// device by value. A shared handle is what lets the test ask the media
    /// what happened to it.
    struct SharedMemDevice {
        sectors: std::rc::Rc<std::cell::RefCell<Vec<[u8; 512]>>>,
    }

    impl SharedMemDevice {
        fn new(sectors: std::rc::Rc<std::cell::RefCell<Vec<[u8; 512]>>>) -> Self {
            Self { sectors }
        }
    }

    impl OtaBlockDevice for SharedMemDevice {
        fn read_sector(&mut self, lba: u32, buf: &mut [u8; 512]) -> Result<(), BlockError> {
            let sectors = self.sectors.borrow();
            let idx = lba as usize;
            if idx >= sectors.len() {
                return Err(BlockError::LbaOutOfRange);
            }
            buf.copy_from_slice(&sectors[idx]);
            Ok(())
        }

        fn write_sector(&mut self, lba: u32, buf: &[u8; 512]) -> Result<(), BlockError> {
            let mut sectors = self.sectors.borrow_mut();
            let idx = lba as usize;
            if idx >= sectors.len() {
                return Err(BlockError::LbaOutOfRange);
            }
            sectors[idx].copy_from_slice(buf);
            Ok(())
        }

        fn sector_count(&self) -> u32 {
            self.sectors.borrow().len() as u32
        }
    }

    /// The forward-only read-back rule: a boot stage against an unsealed
    /// (version-1) committed record selects, verifies and reports — with
    /// `record_authenticated = false` — and commits NOTHING. No attempt
    /// accounting, no corruption mark, no active-slot move: a state change
    /// derived from an unauthenticated record would launder unkeyed bytes
    /// into the device's authenticated history the moment it was committed.
    #[test]
    fn boot_stage_on_unsealed_record_reports_and_commits_nothing() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let layout = test_layout();
        let key = signing_key(61);
        let pubkey = key.verifying_key().to_bytes();

        // Seed an UNSEALED committed state with a keyless store: the host
        // tool's staged media, or a device that never sealed. Slot B holds a
        // trusted package and is on a trial (Testing, 3 attempts).
        let sectors = std::rc::Rc::new(std::cell::RefCell::new(vec![
            [0u8; 512];
            layout.total_sectors() as usize + 8
        ]));
        {
            let mut store = BlockDeviceOtaStore::new(
                SharedMemDevice::new(sectors.clone()),
                layout,
            );
            let pkg = sign_package(&key, b"interos-unsealed-trial", 2);
            store.write_slot(Slot::SlotB, &pkg).unwrap();
            let mut state = OtaState::initial(1);
            state = stage_candidate(&state, Slot::SlotB, 2, pkg.len() as u32, sha256(&pkg));
            state = promote_to_testing(&state, Slot::SlotB);
            store.save(&state).unwrap();
        }
        let meta_version = u32::from_le_bytes([
            sectors.borrow()[layout.meta_a_lba as usize][8],
            sectors.borrow()[layout.meta_a_lba as usize][9],
            sectors.borrow()[layout.meta_a_lba as usize][10],
            sectors.borrow()[layout.meta_a_lba as usize][11],
        ]);
        assert_eq!(meta_version, interos_ota::state::META_VERSION);

        // The boot stage runs with the device key: read-back mode.
        let outcome = select_and_account_boot(
            SharedMemDevice::new(sectors.clone()),
            layout,
            1,
            Some(TEST_COMMIT_KEY),
            verify_ed25519,
            |k| *k == pubkey,
        )
        .unwrap();
        match outcome {
            BootStageOutcome::Selected(sel) => {
                assert_eq!(sel.slot, Slot::SlotB);
                assert_eq!(sel.version, 2);
                assert!(
                    !sel.record_authenticated,
                    "an unsealed record is not the device's own commit",
                );
                assert_eq!(
                    sel.tries_left, 3,
                    "read-back mode reports the attempts the media records; it does not spend them",
                );
            }
            other => panic!("unexpected outcome: {:?}", other),
        }

        // The media is untouched: still version 1, trial intact, attempts full.
        {
            let mut store =
                BlockDeviceOtaStore::new(SharedMemDevice::new(sectors.clone()), layout);
            let state = store.load().unwrap().expect("state still committed");
            assert_eq!(state.active_slot, Slot::SlotB);
            assert_eq!(state.slot_b.status, SlotStatus::Testing);
            assert_eq!(state.slot_b.boot_tries_left, 3, "read-back mode commits nothing");
        }
        assert_eq!(
            u32::from_le_bytes([
                sectors.borrow()[layout.meta_a_lba as usize][8],
                sectors.borrow()[layout.meta_a_lba as usize][9],
                sectors.borrow()[layout.meta_a_lba as usize][10],
                sectors.borrow()[layout.meta_a_lba as usize][11],
            ]),
            interos_ota::state::META_VERSION,
            "read-back mode does not seal a commit over an unkeyed record",
        );
    }

    /// The forward-only floor clamp: an unkeyed record's version floor is not
    /// the device's floor. Clamped out, the v2 package (above the device's
    /// own minimum) is selected and verified; with the attacker's floor
    /// honored it would have been refused as below the floor.
    #[test]
    fn boot_stage_clamps_an_unsealed_version_floor_out_of_the_decision() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let layout = test_layout();
        let key = signing_key(62);
        let pubkey = key.verifying_key().to_bytes();

        let sectors = std::rc::Rc::new(std::cell::RefCell::new(vec![
            [0u8; 512];
            layout.total_sectors() as usize + 8
        ]));
        {
            let mut store =
                BlockDeviceOtaStore::new(SharedMemDevice::new(sectors.clone()), layout);
            let pkg = sign_package(&key, b"interos-clamp-trial", 2);
            store.write_slot(Slot::SlotB, &pkg).unwrap();
            let mut state = OtaState::initial(1);
            state = stage_candidate(&state, Slot::SlotB, 2, pkg.len() as u32, sha256(&pkg));
            state = promote_to_testing(&state, Slot::SlotB);
            // An attacker-written floor: honored nowhere, believed nowhere.
            state.version_floor = 99;
            store.save(&state).unwrap();
        }

        let outcome = select_and_account_boot(
            SharedMemDevice::new(sectors.clone()),
            layout,
            1,
            Some(TEST_COMMIT_KEY),
            verify_ed25519,
            |k| *k == pubkey,
        )
        .unwrap();
        match outcome {
            BootStageOutcome::Selected(sel) => {
                assert_eq!(sel.slot, Slot::SlotB);
                assert_eq!(sel.version, 2);
                assert!(!sel.record_authenticated);
            }
            other => panic!(
                "unexpected outcome {:?}: the clamped floor must let the v2 package be selected",
                other
            ),
        }
    }

    /// An untrusted package on unsealed media is refused in the read-back
    /// report, and the media holds neither a corruption mark nor a moved
    /// active slot: the refusal is attested, not committed.
    #[test]
    fn boot_stage_reports_an_untrusted_package_on_unsealed_media_without_committing() {
        let _guard = crate::ota::tests::OTA_TEST_MUTEX.lock();
        let layout = test_layout();
        let key = signing_key(63);
        let untrusted = signing_key(99);
        let pubkey = key.verifying_key().to_bytes();

        let sectors = std::rc::Rc::new(std::cell::RefCell::new(vec![
            [0u8; 512];
            layout.total_sectors() as usize + 8
        ]));
        {
            let mut store =
                BlockDeviceOtaStore::new(SharedMemDevice::new(sectors.clone()), layout);
            // Slot A: the trusted factory image; Slot B: an UNTRUSTED trial.
            let pkg_a = sign_package(&key, b"interos-factory", 1);
            store.write_slot(Slot::SlotA, &pkg_a).unwrap();
            let pkg_b = sign_package(&untrusted, b"interos-untrusted-trial", 2);
            store.write_slot(Slot::SlotB, &pkg_b).unwrap();
            let mut state = OtaState::initial(1);
            state = stage_candidate(&state, Slot::SlotB, 2, pkg_b.len() as u32, sha256(&pkg_b));
            state = promote_to_testing(&state, Slot::SlotB);
            store.save(&state).unwrap();
        }

        let outcome = select_and_account_boot(
            SharedMemDevice::new(sectors.clone()),
            layout,
            1,
            Some(TEST_COMMIT_KEY),
            verify_ed25519,
            |k| *k == pubkey,
        )
        .unwrap();
        // The untrusted trial is refused and the trusted factory slot is
        // selected for the read-back report ...
        match outcome {
            BootStageOutcome::Selected(sel) => {
                assert_eq!(sel.slot, Slot::SlotA);
                assert_eq!(sel.version, 1);
                assert!(!sel.record_authenticated);
                assert!(matches!(
                    sel.rolled_back_from,
                    Some((
                        Slot::SlotB,
                        RollbackReason::VerificationFailed(SlotRefusal::PublisherNotTrusted)
                    ))
                ));
            }
            other => panic!("unexpected outcome: {:?}", other),
        }
        // ... and the media is untouched: no corruption mark, no moved active
        // slot. The refusal is attested on the console, not written to media
        // that nobody authenticated.
        {
            let mut store =
                BlockDeviceOtaStore::new(SharedMemDevice::new(sectors.clone()), layout);
            let state = store.load().unwrap().unwrap();
            assert_eq!(state.active_slot, Slot::SlotB, "read-back mode does not move the active slot");
            assert_eq!(
                state.slot_b.status,
                SlotStatus::Testing,
                "read-back mode does not mark the refusal onto the media",
            );
        }
    }

}
