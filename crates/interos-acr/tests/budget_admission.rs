// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Integration contract for the ACR resource budget, exercised from outside
//! the crate through the public API only: reservation handles, exact release,
//! double-release detection, and the `system_used == sum(per_app_used)`
//! invariant that makes the system limit trustworthy.

use interos_acr::budget::{
    AcrResourceBudget, AdmissionDecision, BudgetCategory, BudgetRefusalReason, PerAppLimits,
    ReleaseOutcome, SystemLimits,
};

/// WHY: the drift scenario from the resource-budget review. Two scopes retain
/// 100 each (system 200); scope A over-releases 200. Independent saturation
/// used to drop the system counter to 0 while scope B's 100 persisted, letting
/// later admissions pass the system check against 0. The public contract now
/// clamps to what A retains, keeps the system counter at B's true 100, flags
/// the mismatch, and preserves the invariant.
#[test]
fn over_release_by_one_scope_cannot_weaken_the_system_limit() {
    let mut budget = AcrResourceBudget::new();
    assert!(budget.reserve(1, BudgetCategory::RuntimeHeap, 100).is_granted());
    assert!(budget.reserve(2, BudgetCategory::RuntimeHeap, 100).is_granted());
    assert_eq!(budget.system_used(BudgetCategory::RuntimeHeap), 200);
    assert!(budget.invariant_holds());

    let outcome = budget.release(1, BudgetCategory::RuntimeHeap, 200);
    assert_eq!(
        outcome,
        ReleaseOutcome::ClampedToRetained {
            requested: 200,
            released: 100,
        }
    );
    assert_eq!(budget.used(1, BudgetCategory::RuntimeHeap), 0);
    assert_eq!(budget.used(2, BudgetCategory::RuntimeHeap), 100);
    assert_eq!(budget.system_used(BudgetCategory::RuntimeHeap), 100);
    assert_eq!(budget.over_release_total(), 1);
    assert!(budget.invariant_holds());
}

/// WHY: a tracked reservation is released exactly once; a second release of
/// the same handle is a detected mismatch that moves no counter.
#[test]
fn reservation_handles_release_exactly_once() {
    let mut budget = AcrResourceBudget::new();
    let token = budget
        .reserve_tracked(7, BudgetCategory::ThreadStacks, 12)
        .expect("admission within limits must grant");
    assert_eq!(token.scope(), 7);
    assert_eq!(token.category(), BudgetCategory::ThreadStacks);
    assert_eq!(token.amount(), 12);
    assert_eq!(budget.used(7, BudgetCategory::ThreadStacks), 12);
    assert_eq!(budget.system_used(BudgetCategory::ThreadStacks), 12);

    assert_eq!(
        budget.release_reservation(token),
        ReleaseOutcome::Released(12)
    );
    assert_eq!(budget.used(7, BudgetCategory::ThreadStacks), 0);
    assert_eq!(budget.system_used(BudgetCategory::ThreadStacks), 0);
    assert_eq!(budget.release_mismatch_total(), 0);

    // Double release: detected, nothing changes, no underflow.
    assert_eq!(
        budget.release_reservation(token),
        ReleaseOutcome::UnknownReservation
    );
    assert_eq!(budget.used(7, BudgetCategory::ThreadStacks), 0);
    assert_eq!(budget.system_used(BudgetCategory::ThreadStacks), 0);
    assert_eq!(budget.invalid_release_total(), 1);
    assert!(budget.invariant_holds());
}

/// WHY: a refused tracked admission is the same deterministic refusal as the
/// untracked one, and mints no handle.
#[test]
fn tracked_refusal_is_deterministic_and_mints_no_handle() {
    let mut per_app = PerAppLimits::canonical();
    per_app.thread_stacks = 2;
    let mut budget = AcrResourceBudget::with_limits(per_app, SystemLimits::canonical());

    let refusal = budget
        .reserve_tracked(1, BudgetCategory::ThreadStacks, 3)
        .expect_err("3 over a per-app limit of 2 must refuse");
    assert_eq!(refusal.reason, BudgetRefusalReason::PerAppLimit);
    assert_eq!(refusal.limit, 2);
    assert_eq!(budget.used(1, BudgetCategory::ThreadStacks), 0);
    assert_eq!(budget.tracked_reservations(), 0);
    assert_eq!(budget.totals(), (0, 1));
    assert!(budget.invariant_holds());
}

/// WHY: reaping a scope consumes its live handles with it, so a teardown can
/// never leave a release path that subtracts from a counter the scope is no
/// longer part of.
#[test]
fn reaped_scope_invalidates_its_handles() {
    let mut budget = AcrResourceBudget::new();
    let token = budget
        .reserve_tracked(3, BudgetCategory::UnzipOutput, 64)
        .expect("grant");
    assert!(budget.reap_scope(3));
    assert_eq!(budget.tracked_reservations(), 0);
    assert_eq!(
        budget.release_reservation(token),
        ReleaseOutcome::UnknownReservation
    );
    assert_eq!(budget.system_used(BudgetCategory::UnzipOutput), 0);
    assert_eq!(budget.invalid_release_total(), 1);
    assert!(budget.invariant_holds());
}

/// WHY: the legacy `(scope, category, increment)` release API keeps working
/// with the hardened semantics — exact under matching releases, clamped and
/// flagged under over-release — so existing and future callers share one
/// invariant-preserving contract.
#[test]
fn legacy_release_api_preserves_the_invariant() {
    let mut budget = AcrResourceBudget::new();
    for scope in 1..=4u64 {
        assert!(budget.reserve(scope, BudgetCategory::IpcInFlight, 40).is_granted());
    }
    assert_eq!(budget.system_used(BudgetCategory::IpcInFlight), 160);

    // Exact releases drain scopes one by one.
    assert_eq!(
        budget.release(1, BudgetCategory::IpcInFlight, 40),
        ReleaseOutcome::Released(40)
    );
    assert_eq!(budget.system_used(BudgetCategory::IpcInFlight), 120);
    assert!(budget.invariant_holds());

    // An over-release on one scope clamps and flags; the other scopes'
    // retained bytes stay accounted in the system counter.
    assert_eq!(
        budget.release(2, BudgetCategory::IpcInFlight, 10_000),
        ReleaseOutcome::ClampedToRetained {
            requested: 10_000,
            released: 40,
        }
    );
    assert_eq!(budget.system_used(BudgetCategory::IpcInFlight), 80);
    assert_eq!(budget.over_release_total(), 1);
    assert!(budget.invariant_holds());

    // A zero increment is a granted no-op on both APIs.
    assert!(budget
        .reserve(1, BudgetCategory::IpcInFlight, 0)
        .is_granted());
    assert_eq!(
        budget.release(1, BudgetCategory::IpcInFlight, 0),
        ReleaseOutcome::Released(0)
    );
    assert_eq!(budget.system_used(BudgetCategory::IpcInFlight), 80);

    // AdmissionDecision still answers the old question for old callers.
    assert!(matches!(
        budget.reserve(1, BudgetCategory::IpcInFlight, 1),
        AdmissionDecision::Granted
    ));
    assert!(budget.invariant_holds());
}