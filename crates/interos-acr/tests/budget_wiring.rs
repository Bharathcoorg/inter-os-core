// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! §5.1 production-wiring contract: the ACR resource budget as the ONE
//! contract that admits ACR per-app resource extraction. These cases drive
//! the REAL extraction path and the REAL manager launch path with an
//! injected budget, and they fail if the budget is unwired (usage stays
//! zero while resources are retained), mis-wired (a refusal commits state,
//! a failure leaks a token, a double release is absorbed), or forked (the
//! measured usage disagrees with the bytes the set actually holds).

use interos_acr::budget::{
    ALL_CATEGORIES, AcrResourceBudget, BudgetCategory, BudgetRefusalReason, PerAppLimits,
    ReleaseOutcome, SystemLimits,
};
use interos_acr::manager::{
    extract_apk_runtime_resources_for_memory_quota_tracked, AcrError, AcrManager,
};
use interos_android_format::apk::{
    create_signed_test_apk_with_members, create_test_apk_with_members,
};
use interos_android_format::dex::{create_lifecycle_test_dex, create_test_dex};
use interos_android_format::resources::create_test_resources_arsc;

/// A resource-carrying APK fixture: primary DEX + a real `resources.arsc` +
/// one compiled layout XML. The retained set is exactly arsc + layout.
fn resource_fixture(package: &str) -> (Vec<u8>, usize, usize) {
    let dex = create_test_dex(
        &format!("L{}/MainActivity;", package.replace('.', "/")),
        "onCreate",
        "ok",
    );
    let arsc = create_test_resources_arsc(package, &[("app_name", "Budget")], &[]);
    let layout: &[u8] = b"budget-layout-bytes";
    let apk = create_test_apk_with_members(
        package,
        &[],
        &[
            ("classes.dex", dex.as_slice()),
            ("resources.arsc", arsc.as_slice()),
            ("res/layout/main.xml", layout),
        ],
        Some(".MainActivity"),
    );
    (apk, arsc.len(), layout.len())
}

/// WHY: an over-budget resource set through the real extraction path must
/// refuse with the established error, increment the per-category refusal
/// counter, and commit NOTHING -- the refusal is the budget's all-or-nothing
/// contract seen from the production caller.
#[test]
fn tracked_extraction_refuses_over_budget_and_commits_nothing() {
    let (apk, arsc_len, layout_len) = resource_fixture("org.interos.wiring.refuse");
    let declared = arsc_len + layout_len;

    let mut per_app = PerAppLimits::canonical();
    per_app.retained_resources = declared - 1; // one byte short of the set
    let mut budget = AcrResourceBudget::with_limits(per_app, SystemLimits::canonical());

    let refusal = extract_apk_runtime_resources_for_memory_quota_tracked(
        &mut budget,
        7,
        &apk,
        64 * 1024 * 1024,
    )
    .expect_err("a resource set over the per-app budget must refuse");
    assert_eq!(refusal, AcrError::ResourceBudgetExceeded);

    assert_eq!(
        budget.refusals_by(BudgetCategory::RetainedResources),
        1,
        "the refusal must be recorded against the retained-resources category"
    );
    for category in ALL_CATEGORIES {
        assert_eq!(
            budget.used(7, category),
            0,
            "a refused admission must commit nothing to the scope"
        );
        assert_eq!(
            budget.system_used(category),
            0,
            "a refused admission must commit nothing to the system aggregate"
        );
    }
    assert_eq!(budget.tracked_reservations(), 0, "a refusal mints no handle");
    assert!(budget.invariant_holds());
}

/// WHY: a successful tracked extraction accounts the MEASURED retained bytes
/// and file cardinality; the transient working-set charges are released at
/// their hand-off points (their high-water marks are real measurements); and
/// both teardown operations -- exact release and scope reap -- zero the
/// accounting exactly.
#[test]
fn tracked_extraction_success_accounts_measured_bytes_and_teardown_zeros() {
    let (apk, arsc_len, layout_len) = resource_fixture("org.interos.wiring.success");
    let declared = arsc_len + layout_len;

    let mut budget = AcrResourceBudget::new();
    let (resources, reservations) = extract_apk_runtime_resources_for_memory_quota_tracked(
        &mut budget,
        7,
        &apk,
        64 * 1024 * 1024,
    )
    .expect("the canonical budget admits the small fixture");

    // The extracted set is the real one, and the accounting equals its
    // measured size -- not a guessed total.
    assert!(resources.has_resource_table());
    assert_eq!(resources.layout_xml_count(), 1);
    assert_eq!(
        budget.used(7, BudgetCategory::RetainedResources),
        declared,
        "the retained admission must equal the measured declared total"
    );
    assert_eq!(
        budget.system_used(BudgetCategory::RetainedResources),
        declared
    );
    assert_eq!(
        budget.used(7, BudgetCategory::RetainedFileCount),
        2,
        "arsc + layout XML are the retained files"
    );
    // Transient charges are released at hand-off: nothing at rest, but the
    // high-water marks prove the checkpoints ran on real measurements.
    assert_eq!(
        budget.used(7, BudgetCategory::ParserWorkingSet),
        0,
        "the per-member parser working sets are released at hand-off"
    );
    assert!(
        budget.peak(BudgetCategory::ParserWorkingSet) > 0,
        "the parser working-set high-water must be a real measurement"
    );
    assert_eq!(
        budget.used(7, BudgetCategory::UnzipOutput),
        0,
        "the table unzip-output charge is released when the parse consumes it"
    );
    assert!(
        budget.peak(BudgetCategory::UnzipOutput) >= arsc_len,
        "the unzip-output high-water must cover the table's decompressed bytes"
    );
    assert_eq!(budget.tracked_reservations(), 2, "two lifetime handles are live");
    assert!(budget.invariant_holds());

    // Teardown 1: exact release of the lifetime handles.
    let outcomes = reservations.release(&mut budget);
    assert_eq!(
        outcomes,
        [
            ReleaseOutcome::Released(declared),
            ReleaseOutcome::Released(2),
            ReleaseOutcome::Released(0),
        ],
        "every release must be exact"
    );
    assert_eq!(budget.used(7, BudgetCategory::RetainedResources), 0);
    assert_eq!(budget.used(7, BudgetCategory::RetainedFileCount), 0);
    assert_eq!(budget.system_used(BudgetCategory::RetainedResources), 0);
    assert_eq!(budget.tracked_reservations(), 0);
    assert_eq!(budget.release_mismatch_total(), 0);
    assert!(budget.invariant_holds());

    // Teardown 2: scope reap. A second extraction, then reap_scope drops the
    // scope's accounting AND consumes its handles; a later release of those
    // handles is a detected no-op.
    let (_again, handles) = extract_apk_runtime_resources_for_memory_quota_tracked(
        &mut budget,
        7,
        &apk,
        64 * 1024 * 1024,
    )
    .expect("re-extraction under the same scope");
    assert_eq!(budget.used(7, BudgetCategory::RetainedResources), declared);
    assert!(budget.reap_scope(7));
    assert_eq!(budget.used(7, BudgetCategory::RetainedResources), 0);
    assert_eq!(budget.system_used(BudgetCategory::RetainedResources), 0);
    assert_eq!(budget.tracked_reservations(), 0);
    let [o1, o2, o3] = handles.release(&mut budget);
    assert_eq!(o1, ReleaseOutcome::UnknownReservation);
    assert_eq!(o2, ReleaseOutcome::UnknownReservation);
    assert_eq!(o3, ReleaseOutcome::Released(0));
    assert_eq!(
        budget.invalid_release_total(),
        2,
        "handles consumed by the reap are detected, never absorbed"
    );
    assert!(budget.invariant_holds());
}

/// WHY: double-release and stale tokens through the tracked handles are
/// DETECTED (invalid_release_total), move no counter, and leave the
/// invariant intact -- the hardened API's exactly-once semantics seen from
/// the production handles.
#[test]
fn double_release_and_stale_tokens_are_detected_through_tracked_handles() {
    let (apk, arsc_len, layout_len) = resource_fixture("org.interos.wiring.double");
    let declared = arsc_len + layout_len;

    let mut budget = AcrResourceBudget::new();
    let (_resources, handles) = extract_apk_runtime_resources_for_memory_quota_tracked(
        &mut budget,
        7,
        &apk,
        64 * 1024 * 1024,
    )
    .expect("grant");

    // First release: exact.
    let first = handles.release(&mut budget);
    assert_eq!(first[0], ReleaseOutcome::Released(declared));
    assert_eq!(first[1], ReleaseOutcome::Released(2));
    assert_eq!(first[2], ReleaseOutcome::Released(0));

    // Second release of the same (Copy) handles: detected, nothing moves.
    let second = handles.release(&mut budget);
    assert_eq!(second[0], ReleaseOutcome::UnknownReservation);
    assert_eq!(second[1], ReleaseOutcome::UnknownReservation);
    assert_eq!(second[2], ReleaseOutcome::Released(0));
    assert_eq!(budget.invalid_release_total(), 2);
    assert_eq!(budget.used(7, BudgetCategory::RetainedResources), 0);
    assert_eq!(budget.used(7, BudgetCategory::RetainedFileCount), 0);
    assert_eq!(budget.system_used(BudgetCategory::RetainedResources), 0);
    assert_eq!(budget.tracked_reservations(), 0);
    assert!(budget.invariant_holds());

    // A forged handle (serial this budget never issued) is likewise detected.
    let forged = handles; // same value; its serials are already consumed
    let _ = budget.release_reservation(forged.retained_resources);
    assert_eq!(budget.invalid_release_total(), 3);
    assert!(budget.invariant_holds());
}

/// WHY: a failure MID-extraction (a malformed resource table after the XML
/// members were inflated) rolls back exactly the tokens taken: no leaked
/// reservation, no flagged mismatch, no retained counter movement, and the
/// invariant still holds. This is the "roll back on parse failure" rule.
#[test]
fn partial_failure_mid_extraction_rolls_back_exactly() {
    let dex = create_test_dex("Lorg/interos/wiring/rollback;", "onCreate", "ok");
    let apk = create_test_apk_with_members(
        "org.interos.wiring.rollback",
        &[],
        &[
            ("classes.dex", dex.as_slice()),
            ("res/layout/main.xml", b"layout-bytes"),
            ("res/xml/prefs.xml", b"prefs-bytes"),
            // Declared size is valid, so preflight and the member inflations
            // pass; the table itself cannot parse, which fails the extraction
            // AFTER members were inflated and charged.
            ("resources.arsc", b"this-is-not-a-valid-resource-table"),
        ],
        Some(".MainActivity"),
    );

    let mut budget = AcrResourceBudget::new();
    let error = extract_apk_runtime_resources_for_memory_quota_tracked(
        &mut budget,
        7,
        &apk,
        64 * 1024 * 1024,
    )
    .expect_err("a malformed resource table must refuse the launch");
    assert_eq!(error, AcrError::ApkParseFailed);

    for category in ALL_CATEGORIES {
        assert_eq!(
            budget.used(7, category),
            0,
            "the rollback must release every token the failed extraction took"
        );
        assert_eq!(budget.system_used(category), 0);
    }
    assert_eq!(
        budget.tracked_reservations(),
        0,
        "no handle may outlive the failed extraction"
    );
    assert_eq!(
        budget.release_mismatch_total(),
        0,
        "the rollback is exact: every release matched a live handle"
    );
    assert_eq!(
        budget.refused_total(),
        0,
        "a parse failure is not an admission refusal"
    );
    assert!(budget.invariant_holds());
}

/// WHY: when the SECOND lifetime admission is refused, the FIRST token must
/// be rolled back -- a partial admission may never linger.
#[test]
fn second_admission_refusal_rolls_back_the_first_token() {
    let (apk, _arsc_len, _layout_len) = resource_fixture("org.interos.wiring.partial");

    let mut per_app = PerAppLimits::canonical();
    per_app.retained_file_count = 1; // the fixture retains 2 files
    let mut budget = AcrResourceBudget::with_limits(per_app, SystemLimits::canonical());

    let refusal = extract_apk_runtime_resources_for_memory_quota_tracked(
        &mut budget,
        7,
        &apk,
        64 * 1024 * 1024,
    )
    .expect_err("the file-count admission must refuse");
    assert_eq!(refusal, AcrError::ResourceBudgetExceeded);
    assert_eq!(budget.refusals_by(BudgetCategory::RetainedFileCount), 1);
    assert_eq!(
        budget.used(7, BudgetCategory::RetainedResources),
        0,
        "the first token must be rolled back when the second is refused"
    );
    assert_eq!(budget.used(7, BudgetCategory::RetainedFileCount), 0);
    assert_eq!(budget.tracked_reservations(), 0);
    assert_eq!(budget.release_mismatch_total(), 0);
    assert!(budget.invariant_holds());
}

/// WHY: concurrent admission cannot oversubscribe the system limit. The
/// budget's exclusive admission point is the serialization: two scopes
/// racing for the last of the system budget -- one commits, the other is
/// refused with the SystemLimit reason and commits nothing. Shown both on
/// the raw admission API and through the real extraction path.
#[test]
fn two_scopes_cannot_oversubscribe_the_system_limit() {
    let (apk, arsc_len, layout_len) = resource_fixture("org.interos.wiring.system");
    let declared = arsc_len + layout_len;

    // Raw admissions: two scopes race for a 100-byte system budget.
    let mut per_app = PerAppLimits::canonical();
    per_app.retained_resources = usize::MAX; // the system slice is the bound
    let mut system = SystemLimits::canonical();
    system.retained_resources = 100;
    let mut budget = AcrResourceBudget::with_limits(per_app, system);

    let first = budget
        .reserve_tracked(1, BudgetCategory::RetainedResources, 60)
        .expect("scope 1 takes the first share");
    match budget.reserve_tracked(2, BudgetCategory::RetainedResources, 60) {
        Err(refusal) => {
            assert_eq!(refusal.reason, BudgetRefusalReason::SystemLimit);
            assert_eq!(refusal.limit, 100);
            assert_eq!(refusal.actual, 60);
            assert_eq!(refusal.requested, 60);
        }
        Ok(_) => panic!("the system limit must refuse the second scope"),
    }
    assert_eq!(budget.used(2, BudgetCategory::RetainedResources), 0);
    assert_eq!(budget.system_used(BudgetCategory::RetainedResources), 60);
    assert!(budget.invariant_holds());

    // The refusal is deterministic: when the first scope releases, the last
    // of the budget becomes available to the second -- never before.
    assert_eq!(
        budget.release_reservation(first),
        ReleaseOutcome::Released(60)
    );
    let second = budget
        .reserve_tracked(2, BudgetCategory::RetainedResources, 60)
        .expect("scope 2 is admitted once the system budget frees");
    assert_eq!(budget.system_used(BudgetCategory::RetainedResources), 60);
    assert!(budget.invariant_holds());
    let _ = budget.release_reservation(second);

    // Through the real extraction path: scope A's extraction takes the last
    // of the system budget; scope B's extraction is refused and commits
    // nothing, leaving A's accounting intact.
    let mut system2 = SystemLimits::canonical();
    system2.retained_resources = declared;
    let mut budget2 = AcrResourceBudget::with_limits(PerAppLimits::canonical(), system2);
    let (_ra, ha) = extract_apk_runtime_resources_for_memory_quota_tracked(
        &mut budget2,
        1,
        &apk,
        64 * 1024 * 1024,
    )
    .expect("scope A is admitted with the whole system budget");
    let refusal = extract_apk_runtime_resources_for_memory_quota_tracked(
        &mut budget2,
        2,
        &apk,
        64 * 1024 * 1024,
    )
    .expect_err("scope B must be refused by the system limit");
    assert_eq!(refusal, AcrError::ResourceBudgetExceeded);
    assert_eq!(budget2.used(2, BudgetCategory::RetainedResources), 0);
    assert_eq!(
        budget2.system_used(BudgetCategory::RetainedResources),
        declared,
        "scope A's accounting must survive scope B's refusal"
    );
    ha.release(&mut budget2);
    assert_eq!(budget2.system_used(BudgetCategory::RetainedResources), 0);
    assert!(budget2.invariant_holds());
}

/// WHY: the injected-budget launch through the REAL manager path. An
/// over-budget resource set refuses the launch with the established error,
/// increments the refusal counters, commits nothing (including the DEX
/// admission taken before the extraction), and installs no instance. The
/// admitted launch accounts the measured usage, rides the lifetime handles
/// with the instance, and releases them at teardown; scope reap then zeros
/// everything.
#[test]
fn injected_budget_launch_through_real_manager_path() {
    let package = "org.interos.budgetwiring";
    let main_class = format!("L{}/MainActivity;", package.replace('.', "/"));
    let dex_bytes = create_lifecycle_test_dex(&main_class, None);
    let arsc = create_test_resources_arsc(package, &[("app_name", "Wiring")], &[]);
    let layout: &[u8] = b"budget-launch-layout";
    let apk = create_signed_test_apk_with_members(
        package,
        &[],
        &[
            ("classes.dex", dex_bytes.as_slice()),
            ("resources.arsc", arsc.as_slice()),
            ("res/layout/main.xml", layout),
        ],
        Some(".MainActivity"),
    );
    let declared = arsc.len() + layout.len();

    // (a) Over-budget: refused, nothing committed, no instance.
    let mut tight = PerAppLimits::canonical();
    tight.retained_resources = declared - 1;
    let mut budget = AcrResourceBudget::with_limits(tight, SystemLimits::canonical());
    let mut manager = AcrManager::new();
    let refusal = manager
        .install_and_launch_with_budget(&apk, 1, 64 * 1024 * 1024, None, &mut budget, 77)
        .expect_err("an over-budget resource set must refuse the launch");
    assert_eq!(refusal, AcrError::ResourceBudgetExceeded);
    assert_eq!(budget.refusals_by(BudgetCategory::RetainedResources), 1);
    assert_eq!(budget.used(77, BudgetCategory::RetainedResources), 0);
    assert_eq!(budget.used(77, BudgetCategory::RetainedFileCount), 0);
    assert_eq!(
        budget.used(77, BudgetCategory::DexClassMetadata),
        0,
        "the DEX admission taken before the extraction must roll back with the refusal"
    );
    assert_eq!(budget.system_used(BudgetCategory::RetainedResources), 0);
    assert_eq!(budget.tracked_reservations(), 0);
    assert!(manager.apps.is_empty(), "a refused launch installs no instance");
    assert!(budget.invariant_holds());

    // (b) Admitted: measured usage is accounted and the handles ride with
    // the instance.
    let mut budget = AcrResourceBudget::new();
    let mut manager = AcrManager::new();
    let pid = manager
        .install_and_launch_with_budget(&apk, 1, 64 * 1024 * 1024, None, &mut budget, 77)
        .expect("the launch under the canonical budget must succeed");
    assert_eq!(budget.used(77, BudgetCategory::RetainedResources), declared);
    assert_eq!(budget.system_used(BudgetCategory::RetainedResources), declared);
    assert_eq!(budget.used(77, BudgetCategory::RetainedFileCount), 2);
    assert_eq!(budget.used(77, BudgetCategory::DexClassMetadata), 1);
    assert_eq!(budget.used(77, BudgetCategory::ParserWorkingSet), 0);
    assert!(budget.peak(BudgetCategory::ParserWorkingSet) > 0);
    assert!(
        manager.apps.get(&pid).expect("instance").resource_reservations.is_some(),
        "the tracked launch must hand its lifetime handles to the instance"
    );
    assert!(budget.invariant_holds());

    // (c) Teardown through the manager: the instance is gone, so its
    // accounting is released with it -- exact, no mismatch.
    let terminated = manager.terminate_app_releasing_budget(pid, &mut budget);
    assert!(terminated.is_some());
    assert_eq!(budget.used(77, BudgetCategory::RetainedResources), 0);
    assert_eq!(budget.used(77, BudgetCategory::RetainedFileCount), 0);
    assert_eq!(budget.used(77, BudgetCategory::DexClassMetadata), 0);
    assert_eq!(budget.system_used(BudgetCategory::RetainedResources), 0);
    assert_eq!(budget.tracked_reservations(), 0);
    assert_eq!(budget.release_mismatch_total(), 0);
    assert!(budget.invariant_holds());

    // (d) Scope teardown: a re-launch under the same scope, then reap_scope
    // zeros the whole scope and consumes its handles.
    let _pid2 = manager
        .install_and_launch_with_budget(&apk, 1, 64 * 1024 * 1024, None, &mut budget, 77)
        .expect("relaunch under the same scope");
    assert_eq!(budget.used(77, BudgetCategory::RetainedResources), declared);
    assert!(budget.reap_scope(77));
    for category in ALL_CATEGORIES {
        assert_eq!(budget.used(77, category), 0);
        assert_eq!(budget.system_used(category), 0);
    }
    assert_eq!(budget.tracked_reservations(), 0);
    assert!(budget.invariant_holds());
}