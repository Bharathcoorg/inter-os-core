// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The pure decisions of the A/B update engine.
//!
//! WHY THESE ARE FUNCTIONS AND NOT METHODS ON A STRUCT: every one of them is a
//! pure mapping from one durable state to the next one. Keeping them free of
//! device access is what lets a host test prove the *policy* — when a slot may
//! be promoted, when a boot attempt is spent, when a rollback happens —
//! without a disk, an emulator or a target-specific register.
//!
//! THE INVARIANT EVERY FUNCTION HERE upholds: none of them mutates anything.
//! They return a candidate state. The caller writes that candidate to the
//! device first and adopts it in memory only after the write succeeded. That
//! ordering is the whole point: an in-memory state that claims something the
//! disk does not is how a failed update turns into a booted unverified image.

use crate::state::{OtaState, Slot, SlotStatus, TrialAttestation};

/// Boot attempts a freshly staged slot starts with.
pub const DEFAULT_BOOT_TRIES: u8 = 3;

/// The slot the device should boot, if any.
///
/// WHY THE ACTIVE SLOT IS CHECKED FIRST: the active slot is the one the last
/// commit selected. The fallback to the other slot exists for the recovery
/// case — the active slot was found corrupt or unverified on load, and the
/// other slot holds the last image that did boot.
///
/// WHY `Unverified` AND `Corrupted` ARE NEVER RETURNED: an unverified slot is
/// what an interrupted update leaves behind, and a corrupted slot failed its
/// own integrity check. Booting either is exactly the failure this subsystem
/// exists to prevent.
pub fn select_boot_slot(state: &OtaState) -> Option<Slot> {
    // There must not be a second, weaker boot selection policy.
    select_boot_slot_enforced(state)
}

/// Whether `slot` is bootable and meets the anti-rollback version floor.
pub fn is_bootable_against_floor(state: &OtaState, slot: Slot) -> bool {
    let meta = state.slot(slot);
    meta.status.is_bootable() && meta.version >= state.version_floor
}

/// The slot the device should boot, enforcing both status and version floor.
pub fn select_boot_slot_enforced(state: &OtaState) -> Option<Slot> {
    let active = state.active_slot;
    if is_bootable_against_floor(state, active) {
        return Some(active);
    }
    let alternate = active.alternate();
    if is_bootable_against_floor(state, alternate) {
        return Some(alternate);
    }
    None
}

/// Whether a candidate version may be installed.
///
/// Candidates below the durable `version_floor`, below or equal to the active
/// slot's version, or below or equal to the highest version ever staged are
/// rejected.
pub fn accepts_version(state: &OtaState, version: u32) -> bool {
    version >= state.version_floor
        && version > state.active().version
        && version > state.highest_version()
}

/// The state after one failed boot of the active slot.
///
/// THE RULES, in order:
/// * One boot attempt is spent. The counter saturates at zero, so a
///   pathological caller cannot underflow it.
/// * When the counter reaches zero the slot is abandoned: it is marked
///   `Corrupted` and the active pointer moves to the other slot. The rollback
///   is part of this same candidate state, so it becomes durable in the same
///   commit as the spent attempt — there is no window in which the counter
///   says "abandoned" but the pointer still names the bad slot.
pub fn account_boot_failure(state: &OtaState) -> OtaState {
    let mut next = *state;
    let active = next.active_slot;
    {
        let meta = next.slot_mut(active);
        meta.boot_tries_left = meta.boot_tries_left.saturating_sub(1);
        if meta.boot_tries_left == 0 {
            meta.status = SlotStatus::Corrupted;
        }
    }
    if next.slot(active).status == SlotStatus::Corrupted
        && is_bootable_against_floor(&next, active.alternate())
    {
        next.active_slot = active.alternate();
    }
    next
}

/// Accounts for starting an unconfirmed trial boot of the active slot.
///
/// If the active slot is `Testing` and still has attempts left, one attempt is
/// spent. If its attempts were already exhausted (`boot_tries_left == 0`), the
/// slot is marked `Corrupted` and the active pointer rolls back to the
/// alternate slot when that alternate meets the version floor.
pub fn consume_trial_boot_attempt(state: &OtaState) -> OtaState {
    let mut next = *state;
    let active = next.active_slot;
    if next.slot(active).status != SlotStatus::Testing {
        return next;
    }
    if next.slot(active).boot_tries_left > 0 {
        next.slot_mut(active).boot_tries_left -= 1;
        return next;
    }
    next.slot_mut(active).status = SlotStatus::Corrupted;
    if is_bootable_against_floor(&next, active.alternate()) {
        next.active_slot = active.alternate();
    }
    next
}

/// The state after a candidate slot's image has been written and verified on
/// the device but before it is selected for a trial boot.
///
/// WHY THE CANDIDATE IS `Unverified` HERE: this is the durable statement "an
/// image is on the media, and this is the digest it must have". It is written
/// BEFORE the slot is selected, so a crash between the two commits leaves an
/// unverified candidate on the media that the boot policy refuses to touch.
pub fn stage_candidate(
    state: &OtaState,
    slot: Slot,
    version: u32,
    content_len: u32,
    content_digest: [u8; 32],
) -> OtaState {
    let mut next = *state;
    {
        let meta = next.slot_mut(slot);
        meta.version = version;
        meta.status = SlotStatus::Unverified;
        meta.boot_tries_left = 0;
        meta.content_len = content_len;
        meta.content_digest = content_digest;
    }
    next
}

/// The state after a candidate's bytes were re-read from the device and their
/// digest matched the expected one: the slot is now on a trial boot.
pub fn promote_to_testing(state: &OtaState, slot: Slot) -> OtaState {
    let mut next = *state;
    {
        let meta = next.slot_mut(slot);
        meta.status = SlotStatus::Testing;
        meta.boot_tries_left = DEFAULT_BOOT_TRIES;
    }
    next.active_slot = slot;
    next
}

/// The state after a slot's bytes failed verification.
pub fn mark_corrupted(state: &OtaState, slot: Slot) -> OtaState {
    let mut next = *state;
    let meta = next.slot_mut(slot);
    meta.status = SlotStatus::Corrupted;
    meta.boot_tries_left = 0;
    next
}

/// The state after a slot must not be booted any more, but the reason is not
/// that its content is known bad.
///
/// WHY THIS EXISTS: when the promotion of a verified slot cannot be recorded
/// on the device, the device cannot say "this image booted successfully". The
/// honest durable statement is then "this image is not confirmed", and the
/// boot policy refuses to boot it. Writing this state is the fail-safe
/// direction: it can only ever stop a boot, never start one.
pub fn mark_unverified(state: &OtaState, slot: Slot) -> OtaState {
    let mut next = *state;
    let meta = next.slot_mut(slot);
    meta.status = SlotStatus::Unverified;
    meta.boot_tries_left = 0;
    next
}

/// Raises the monotonic anti-rollback version floor.
pub fn raise_version_floor(state: &OtaState, floor: u32) -> OtaState {
    let mut next = *state;
    next.version_floor = next.version_floor.max(floor);
    next
}

/// The state after a slot's boot succeeded: the slot is confirmed good,
/// the anti-rollback floor advances to at least its version, and the
/// durable trial attestation records the confirmed slot, version, and digest.
pub fn promote_to_valid(state: &OtaState, slot: Slot) -> OtaState {
    let mut next = *state;
    let (version, digest) = {
        let meta = next.slot_mut(slot);
        meta.status = SlotStatus::Valid;
        meta.boot_tries_left = DEFAULT_BOOT_TRIES;
        (meta.version, meta.content_digest)
    };
    next.version_floor = next.version_floor.max(version);
    next.confirmed_attestation = Some(TrialAttestation {
        slot,
        version,
        digest,
    });
    next
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::MetadataRecord;

    #[test]
    fn anti_rollback_rejects_candidates_below_floor_or_active_version() {
        let state = OtaState::initial(10);
        assert!(!accepts_version(&state, 9));
        assert!(!accepts_version(&state, 10));
        assert!(accepts_version(&state, 11));

        let raised = raise_version_floor(&state, 15);
        assert!(!accepts_version(&raised, 14));
        assert!(!accepts_version(&raised, 15));
        assert!(accepts_version(&raised, 16));
    }

    #[test]
    fn rollback_target_is_valid_only_if_at_or_above_floor() {
        let base = OtaState::initial(10);
        let staged = stage_candidate(&base, Slot::SlotB, 12, 64, [0xAA; 32]);
        let testing = promote_to_testing(&staged, Slot::SlotB);

        // Slot A (v10) >= floor (10), so exhaustion rolls back to Slot A.
        let mut s = testing;
        for _ in 0..DEFAULT_BOOT_TRIES {
            s = account_boot_failure(&s);
        }
        assert_eq!(s.slot_b.status, SlotStatus::Corrupted);
        assert_eq!(s.active_slot, Slot::SlotA);
        assert_eq!(select_boot_slot_enforced(&s), Some(Slot::SlotA));

        // If floor was raised to 11, Slot A (v10) is no longer a valid rollback target.
        let raised = raise_version_floor(&testing, 11);
        let mut s2 = raised;
        for _ in 0..DEFAULT_BOOT_TRIES {
            s2 = account_boot_failure(&s2);
        }
        assert_eq!(s2.slot_b.status, SlotStatus::Corrupted);
        assert_eq!(select_boot_slot_enforced(&s2), None);
    }

    #[test]
    fn trial_attestation_records_slot_version_and_digest_durably() {
        let digest = [0x5Au8; 32];
        let base = OtaState::initial(10);
        let staged = stage_candidate(&base, Slot::SlotB, 11, 1024, digest);
        let testing = promote_to_testing(&staged, Slot::SlotB);
        let valid = promote_to_valid(&testing, Slot::SlotB);

        assert_eq!(valid.version_floor, 11);
        assert_eq!(
            valid.confirmed_attestation,
            Some(TrialAttestation {
                slot: Slot::SlotB,
                version: 11,
                digest,
            })
        );

        let record = MetadataRecord {
            generation: 4,
            state: valid,
        };
        let encoded = record.encode();
        let (decoded, auth) =
            MetadataRecord::decode_with_auth(&encoded).expect("metadata must decode");
        assert_eq!(decoded.state.version_floor, 11);
        assert_eq!(decoded.state.confirmed_attestation, valid.confirmed_attestation);
        // The record the policy layer writes is unsealed (version 1): policy
        // never seals, and a reader must be able to see that it did not.
        assert_eq!(auth, crate::state::RecordAuth::Unsealed);
    }

    #[test]
    fn unconfirmed_trial_boots_decrement_attempts_and_roll_back_at_zero() {
        let base = OtaState::initial(10);
        let staged = stage_candidate(&base, Slot::SlotB, 11, 512, [0x33; 32]);
        let mut state = promote_to_testing(&staged, Slot::SlotB);
        assert_eq!(state.slot_b.boot_tries_left, 3);

        state = consume_trial_boot_attempt(&state);
        assert_eq!(state.slot_b.boot_tries_left, 2);
        assert_eq!(state.active_slot, Slot::SlotB);

        state = consume_trial_boot_attempt(&state);
        assert_eq!(state.slot_b.boot_tries_left, 1);
        assert_eq!(state.active_slot, Slot::SlotB);

        state = consume_trial_boot_attempt(&state);
        assert_eq!(state.slot_b.boot_tries_left, 0);
        assert_eq!(state.active_slot, Slot::SlotB);

        // Next boot after 0 attempts remaining without confirmation triggers rollback.
        state = consume_trial_boot_attempt(&state);
        assert_eq!(state.slot_b.status, SlotStatus::Corrupted);
        assert_eq!(state.active_slot, Slot::SlotA);
        assert_eq!(select_boot_slot_enforced(&state), Some(Slot::SlotA));
    }
}
