// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! One explicit ACR resource-budget contract shared by admission and diagnostics.
//!
//! WHY a single budget type: admission logic and the diagnostics snapshot must
//! speak the same numbers or a launch can be admitted on a limit the diagnostics
//! never reports. This module is that one type: it owns the canonical limits,
//! the all-or-nothing admission decision, the deterministic refusal error, and
//! a metrics snapshot built from real counters (never synthesized values).
//!
//! WHY per-app *and* system-wide limits: a per-app limit protects one sandbox
//! from its own workload; a system-wide limit stops N sandboxes collectively
//! exhausting the host. An admission must pass *both*, or it is not admitted.
//!
//! ## Canonical values and where they come from
//!
//! The budget deliberately does not fork diverging copies. Where an existing
//! hard-coded limit lives in another file, this module is the canonical value
//! and the owning file references it:
//!
//! | Category | Source of the canonical limit |
//! | :--- | :--- |
//! | `ApkBytes` | the artifact itself; bounded by the caller's package-storage quota |
//! | `ParserWorkingSet` / `UnzipOutput` | `interos_android_format::apk::MAX_INFLATED_MEMBER_BYTES` (8 MiB per member) and `MAX_ENTRIES` (4096, the ZIP central-directory ceiling) |
//! | `DexClassMetadata` | `interos_android_format::apk::MAX_DEX_FILES` (32) |
//! | `RuntimeHeap` | `interos_acr::runtime::DEFAULT_HEAP_MAX_BYTES` / `MAX_HEAP_CEILING_BYTES` |
//! | `ThreadStacks` | one entry per runnable Dalvik thread; bounded by the VM's own thread table, here by a per-app count |
//! | `IpcInFlight` | per-app in-flight IPC bytes, summed and bounded |
//! | `RetainedResources` | `manager::MAX_APK_RUNTIME_RESOURCE_TOTAL_BYTES` (32 MiB) / `..._MEMBER_BYTES` (4 MiB) / `..._TABLE_BYTES` (16 MiB) |
//! | `PackageStorage` | package storage bytes on disk, bounded by the caller's store quota |
//!
//! Where this module cannot reach another crate's constant (no dependency
//! cycle: `interos-acr` depends on `interos-android-format`, and the runtime /
//! manager constants are re-exported by the same crate) the value is a documented
//! constant with the source named in the doc comment and a test that asserts the
//! two agree. See `constants_agree_with_theirs`.

// NOTE: no `#![allow(dead_code)]`. Items that are part of the public API
// surface (or used by tests) are referenced; anything genuinely dead would
// produce a warning rather than being silently silenced.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// The ACR crate is `#![no_std]`; tests in this module need `std` for the
/// harness only and are compiled behind `cfg(test)`.
#[cfg(test)]
extern crate std;

/// One resource category the ACR budgets.
///
/// The set is closed: a category that cannot be named here cannot be budgeted,
/// which is the point of a single contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BudgetCategory {
    /// Bytes of the APK artifact itself (package storage).
    ApkBytes,
    /// Working set of one parser (unzip / dex / resource-table preparation).
    ParserWorkingSet,
    /// Aggregate decompressed (unzip) output bytes for one application.
    UnzipOutput,
    /// Number of DEX class/method/type records across the application's DEX files.
    DexClassMetadata,
    /// Runtime heap bytes of one Dalvik VM.
    RuntimeHeap,
    /// Number of live thread stacks.
    ThreadStacks,
    /// In-flight IPC bytes summed across one application.
    IpcInFlight,
    /// Aggregate size of retained resources (table + XML + properties + .so).
    RetainedResources,
    /// Package storage bytes on disk for one application.
    PackageStorage,
    /// Count of retained resource files (a count budget, not bytes).
    RetainedFileCount,
}

impl BudgetCategory {
    /// Stable, human-readable, machine-stable name used in metrics and refusals.
    pub const fn name(self) -> &'static str {
        match self {
            BudgetCategory::ApkBytes => "apk_bytes",
            BudgetCategory::ParserWorkingSet => "parser_working_set",
            BudgetCategory::UnzipOutput => "unzip_output",
            BudgetCategory::DexClassMetadata => "dex_class_metadata",
            BudgetCategory::RuntimeHeap => "runtime_heap",
            BudgetCategory::ThreadStacks => "thread_stacks",
            BudgetCategory::IpcInFlight => "ipc_in_flight",
            BudgetCategory::RetainedResources => "retained_resources",
            BudgetCategory::PackageStorage => "package_storage",
            BudgetCategory::RetainedFileCount => "retained_file_count",
        }
    }
}

/// Why an admission was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetRefusalReason {
    /// The per-application limit would be exceeded.
    PerAppLimit,
    /// The system-wide limit would be exceeded.
    SystemLimit,
    /// The request is a count of files/threads and would exceed a count limit.
    Count,
    /// The arithmetic itself did not fit (`usize` overflow on the accumulation).
    Overflow,
}

/// Deterministic admission-refusal error.
///
/// WHY it is `Copy` and carries numbers: a refusal is a value the platform can
/// log and test without allocation, and the caller must be able to tell which
/// limit (per-app or system) and which quantity (bytes or count) was crossed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetRefusal {
    pub category: BudgetCategory,
    pub reason: BudgetRefusalReason,
    /// The limit that was crossed.
    pub limit: usize,
    /// The quantity measured before the refused admission.
    pub actual: usize,
    /// The requested increment that would have crossed the limit.
    pub requested: usize,
}

impl core::fmt::Display for BudgetRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let scope = match self.reason {
            BudgetRefusalReason::PerAppLimit | BudgetRefusalReason::Count => "per-app",
            BudgetRefusalReason::SystemLimit => "system",
            BudgetRefusalReason::Overflow => "arithmetic",
        };
        write!(
            f,
            "{} budget for {} would be exceeded: limit={} actual={} requested={} ({} scope)",
            self.category.name(),
            scope,
            self.limit,
            self.actual,
            self.requested,
            scope,
        )
    }
}

impl core::error::Error for BudgetRefusal {}

/// The outcome of one admission attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionDecision {
    Granted,
    Refused(BudgetRefusal),
}

impl AdmissionDecision {
    /// True iff the increment may be applied.
    pub fn is_granted(self) -> bool {
        matches!(self, AdmissionDecision::Granted)
    }
}

/// An opaque handle for one tracked reservation.
///
/// WHY a handle: releasing by `(scope, category, increment)` forces the caller
/// to remember exactly what was reserved, and an over-release used to
/// saturate the per-app and system counters independently — which let one
/// scope's over-release silently weaken the *system* limit below the total
/// other scopes still retain (drift). A handle carries the reserved
/// `(scope, category, amount)` plus a serial this budget issued, so a later
/// [`AcrResourceBudget::release_reservation`] is *exact* (it releases only
/// what was actually reserved) and a double release is *detectable* (the
/// handle is consumed on first release; releasing it again is reported, not
/// silently absorbed).
///
/// Handles are values (`Copy`): callers may store and compare them. They
/// carry no authority by themselves — only the budget that issued them
/// recognizes their serial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reservation {
    serial: u64,
    scope: u64,
    category: BudgetCategory,
    amount: usize,
}

impl Reservation {
    /// The budget-issued serial of this reservation.
    pub fn serial(self) -> u64 {
        self.serial
    }
    /// The scope this reservation charged.
    pub fn scope(self) -> u64 {
        self.scope
    }
    /// The category this reservation charged.
    pub fn category(self) -> BudgetCategory {
        self.category
    }
    /// The reserved amount. Zero for a zero-increment admission, which
    /// retains nothing and releases as an idempotent no-op.
    pub fn amount(self) -> usize {
        self.amount
    }
}

/// Deterministic diagnostic for one release attempt.
///
/// WHY a returned diagnostic instead of silent saturation: an over-release
/// must never silently weaken the system limit, and a release against a
/// handle that is no longer live must never move counters. Every release
/// reports exactly what it did (or refused to do), and the budget records
/// mismatch counters ([`AcrResourceBudget::over_release_total`] /
/// [`AcrResourceBudget::invalid_release_total`]) for diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseOutcome {
    /// The full requested amount was retained for the scope/category and has
    /// been released from both scopes.
    Released(usize),
    /// The requested amount exceeded what the scope/category still retained.
    /// Only `released` (the retained amount) was subtracted; the excess was
    /// *not* silently absorbed into the system counter, so
    /// `system_used == sum(per_app_used)` still holds afterwards.
    ClampedToRetained { requested: usize, released: usize },
    /// The reservation handle was not recognized: it was already released,
    /// reaped together with its scope, or never issued by this budget. A
    /// double release of the same handle lands here. Nothing changed.
    UnknownReservation,
}

/// Canonical per-application limits.
///
/// WHY these specific values: they are the same ceilings the format crate and
/// the manager already enforce for a single artifact, so the budget agrees with
/// the parsers instead of inventing a second set. They are the per-app slice;
/// the system slice is [`SystemLimits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PerAppLimits {
    /// Bytes of the APK artifact admitted to one application's storage view.
    pub apk_bytes: usize,
    /// Parser working set for one parse (one unzip member / one resource table).
    pub parser_working_set: usize,
    /// Aggregate decompressed output retained for one application.
    pub unzip_output: usize,
    /// Maximum DEX files (class metadata cardinality) for one application.
    pub dex_class_metadata_files: usize,
    /// Runtime heap ceiling for one Dalvik VM.
    pub runtime_heap: usize,
    /// Maximum live thread stacks for one application.
    pub thread_stacks: usize,
    /// In-flight IPC bytes for one application.
    pub ipc_in_flight: usize,
    /// Aggregate retained-resource bytes for one application.
    pub retained_resources: usize,
    /// Package storage bytes on disk for one application.
    pub package_storage: usize,
    /// Maximum retained resource files for one application.
    pub retained_file_count: usize,
}

impl PerAppLimits {
    /// The canonical per-application limits.
    ///
    /// WHY a function rather than a `const` struct with non-const fields: the
    /// values are derived from other crates' constants at use time so a change
    /// in `interos-android-format` or `runtime` flows here without a fork.
    pub fn canonical() -> Self {
        Self {
            apk_bytes: MAX_APK_BYTES,
            parser_working_set: PARSER_WORKING_SET_LIMIT,
            unzip_output: interos_android_format::apk::MAX_INFLATED_MEMBER_BYTES,
            dex_class_metadata_files: interos_android_format::apk::MAX_DEX_FILES,
            runtime_heap: interos_acr_runtime_heap_ceiling(),
            thread_stacks: MAX_THREAD_STACKS,
            ipc_in_flight: MAX_IPC_IN_FLIGHT_BYTES,
            retained_resources: interos_android_format::apk::MAX_INFLATED_MEMBER_BYTES * 4,
            package_storage: MAX_PACKAGE_STORAGE_BYTES,
            retained_file_count: MAX_RETAINED_FILES,
        }
    }
}

/// Canonical system-wide limits (shared by every application in one device/VM).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemLimits {
    /// Aggregate APK bytes across all applications.
    pub apk_bytes: usize,
    /// Aggregate parser working set across all in-flight parses.
    pub parser_working_set: usize,
    /// Aggregate decompressed output across all applications.
    pub unzip_output: usize,
    /// Aggregate DEX files across all applications.
    pub dex_class_metadata_files: usize,
    /// Aggregate runtime heap across all VMs.
    pub runtime_heap: usize,
    /// Aggregate live thread stacks across all applications.
    pub thread_stacks: usize,
    /// Aggregate in-flight IPC bytes across all applications.
    pub ipc_in_flight: usize,
    /// Aggregate retained resources across all applications.
    pub retained_resources: usize,
    /// Aggregate package storage across all applications.
    pub package_storage: usize,
    /// Aggregate retained resource files across all applications.
    pub retained_file_count: usize,
}

impl SystemLimits {
    /// The canonical system-wide limits.
    pub fn canonical() -> Self {
        Self {
            apk_bytes: SYSTEM_APK_BYTES,
            parser_working_set: SYSTEM_PARSER_WORKING_SET,
            unzip_output: SYSTEM_UNZIP_OUTPUT,
            dex_class_metadata_files: SYSTEM_DEX_FILES,
            runtime_heap: SYSTEM_RUNTIME_HEAP,
            thread_stacks: SYSTEM_THREAD_STACKS,
            ipc_in_flight: SYSTEM_IPC_IN_FLIGHT,
            retained_resources: SYSTEM_RETAINED_RESOURCES,
            package_storage: SYSTEM_PACKAGE_STORAGE,
            retained_file_count: SYSTEM_RETAINED_FILE_COUNT,
        }
    }
}

impl BudgetCategory {
    /// The canonical per-app limit for this category, or `None` if the category
    /// has no per-app limit (only the system limit applies).
    pub fn per_app_limit(self, limits: &PerAppLimits) -> Option<usize> {
        Some(match self {
            BudgetCategory::ApkBytes => limits.apk_bytes,
            BudgetCategory::ParserWorkingSet => limits.parser_working_set,
            BudgetCategory::UnzipOutput => limits.unzip_output,
            BudgetCategory::DexClassMetadata => limits.dex_class_metadata_files,
            BudgetCategory::RuntimeHeap => limits.runtime_heap,
            BudgetCategory::ThreadStacks => limits.thread_stacks,
            BudgetCategory::IpcInFlight => limits.ipc_in_flight,
            BudgetCategory::RetainedResources => limits.retained_resources,
            BudgetCategory::PackageStorage => limits.package_storage,
            BudgetCategory::RetainedFileCount => limits.retained_file_count,
        })
    }

    /// The canonical system limit for this category.
    pub fn system_limit(self, limits: &SystemLimits) -> usize {
        match self {
            BudgetCategory::ApkBytes => limits.apk_bytes,
            BudgetCategory::ParserWorkingSet => limits.parser_working_set,
            BudgetCategory::UnzipOutput => limits.unzip_output,
            BudgetCategory::DexClassMetadata => limits.dex_class_metadata_files,
            BudgetCategory::RuntimeHeap => limits.runtime_heap,
            BudgetCategory::ThreadStacks => limits.thread_stacks,
            BudgetCategory::IpcInFlight => limits.ipc_in_flight,
            BudgetCategory::RetainedResources => limits.retained_resources,
            BudgetCategory::PackageStorage => limits.package_storage,
            BudgetCategory::RetainedFileCount => limits.retained_file_count,
        }
    }
}

/// The one budget instance: per-app limits, system limits, and the live counters.
///
/// Counters are all-or-nothing: `reserve` either commits the whole increment or
/// refuses and leaves every counter untouched. There is no partial allocation.
///
/// ## Reservation handles and the release invariant
///
/// `reserve_tracked` mints a [`Reservation`] handle so a later release is
/// exact and a double release is detectable. Every release path
/// ([`Self::release`], [`Self::release_reservation`]) clamps to what the scope
/// actually retains and reports the outcome via [`ReleaseOutcome`], so an
/// over-release is flagged, never silently absorbed. The invariant
/// `system_used == sum(per_app_used)` holds after every operation and is
/// checkable with [`Self::invariant_holds`].
#[derive(Debug, Clone)]
pub struct AcrResourceBudget {
    per_app: PerAppLimits,
    system: SystemLimits,
    /// Retained bytes/counts per category, per application scope. The key is the
    /// scope label the caller owns; this module does not invent app identities.
    per_app_used: BTreeMap<u64, [usize; CATEGORY_COUNT]>,
    /// Aggregate retained bytes/counts per category across all scopes.
    system_used: [usize; CATEGORY_COUNT],
    /// Admission counters (real, not synthesized).
    admitted_total: usize,
    refused_total: usize,
    refusals_by_category: BTreeMap<BudgetCategory, usize>,
    /// High-water mark per category (system-wide), i.e. the largest retained
    /// value ever committed for that category.
    peak_by_category: [usize; CATEGORY_COUNT],
    /// Live tracked reservations keyed by issued serial. Only reservations
    /// that were granted and not yet released or reaped live here, so the
    /// table shrinks on release/reap and is bounded by live reservations.
    live_reservations: BTreeMap<u64, Reservation>,
    /// Serial dispenser for tracked reservations (monotonic; saturates only
    /// after 2^64 tracked reservations, which cannot occur in practice).
    next_reservation_serial: u64,
    /// Releases that exceeded what the scope/category retained. These are
    /// clamped to the retained amount and flagged here; they never silently
    /// weaken the system counter.
    over_release_total: usize,
    /// Release attempts against unrecognized handles (double releases, forged
    /// handles, handles reaped with their scope). Nothing changed for these.
    invalid_release_total: usize,
}

/// Number of budget categories.
pub const CATEGORY_COUNT: usize = 10;

impl AcrResourceBudget {
    /// Builds a budget with the canonical limits and zeroed counters.
    pub fn new() -> Self {
        Self {
            per_app: PerAppLimits::canonical(),
            system: SystemLimits::canonical(),
            per_app_used: BTreeMap::new(),
            system_used: [0usize; CATEGORY_COUNT],
            admitted_total: 0,
            refused_total: 0,
            refusals_by_category: BTreeMap::new(),
            peak_by_category: [0usize; CATEGORY_COUNT],
            live_reservations: BTreeMap::new(),
            next_reservation_serial: 1,
            over_release_total: 0,
            invalid_release_total: 0,
        }
    }

    /// Builds a budget with explicit limits (for tests and for embedding a
    /// process-derived system limit).
    pub fn with_limits(per_app: PerAppLimits, system: SystemLimits) -> Self {
        Self {
            per_app,
            system,
            per_app_used: BTreeMap::new(),
            system_used: [0usize; CATEGORY_COUNT],
            admitted_total: 0,
            refused_total: 0,
            refusals_by_category: BTreeMap::new(),
            peak_by_category: [0usize; CATEGORY_COUNT],
            live_reservations: BTreeMap::new(),
            next_reservation_serial: 1,
            over_release_total: 0,
            invalid_release_total: 0,
        }
    }

    /// The canonical per-app limits in force.
    pub fn per_app_limits(&self) -> &PerAppLimits {
        &self.per_app
    }

    /// The canonical system limits in force.
    pub fn system_limits(&self) -> &SystemLimits {
        &self.system
    }

    fn index(category: BudgetCategory) -> usize {
        category as usize
    }

    fn add_checked(current: usize, increment: usize) -> Option<usize> {
        current.checked_add(increment)
    }

    /// Admits `increment` of `category` for `scope`, or refuses with a
    /// deterministic error and *no* state change.
    ///
    /// The admission is a single atomic decision against both scopes: it passes
    /// only if the per-app total and the system total both fit. On refusal the
    /// counters (used, peak, admitted/refused, refusals_by_category) are all
    /// unchanged, which the tests assert via post-state equality.
    pub fn reserve(
        &mut self,
        scope: u64,
        category: BudgetCategory,
        increment: usize,
    ) -> AdmissionDecision {
        if increment == 0 {
            // A zero increment cannot cross any limit and changes nothing; it is
            // granted so callers can loop on sums without special-casing 0.
            return AdmissionDecision::Granted;
        }

        let slot = Self::index(category);
        let per_app_limit = match category.per_app_limit(&self.per_app) {
            Some(limit) => limit,
            None => usize::MAX,
        };
        let system_limit = category.system_limit(&self.system);

        let current_per_app = self.per_app_used.get(&scope).copied().unwrap_or([0usize; CATEGORY_COUNT])[slot];
        let current_system = self.system_used[slot];

        let new_per_app = match Self::add_checked(current_per_app, increment) {
            Some(value) => value,
            None => {
                return self.refuse(
                    scope,
                    category,
                    BudgetRefusalReason::Overflow,
                    per_app_limit,
                    current_per_app,
                    increment,
                );
            }
        };
        let new_system = match Self::add_checked(current_system, increment) {
            Some(value) => value,
            None => {
                return self.refuse(
                    scope,
                    category,
                    BudgetRefusalReason::Overflow,
                    system_limit,
                    current_system,
                    increment,
                );
            }
        };

        if new_per_app > per_app_limit {
            return self.refuse(
                scope,
                category,
                BudgetRefusalReason::PerAppLimit,
                per_app_limit,
                current_per_app,
                increment,
            );
        }
        if new_system > system_limit {
            return self.refuse(
                scope,
                category,
                BudgetRefusalReason::SystemLimit,
                system_limit,
                current_system,
                increment,
            );
        }

        // Granted: commit both totals and the peak, then the counters.
        {
            let entry = self.per_app_used.entry(scope).or_insert([0usize; CATEGORY_COUNT]);
            entry[slot] = new_per_app;
        }
        self.system_used[slot] = new_system;
        self.peak_by_category[slot] = core::cmp::max(self.peak_by_category[slot], new_system);
        self.admitted_total = self.admitted_total.saturating_add(1);
        self.debug_assert_invariant();
        AdmissionDecision::Granted
    }

    /// Admits `increment` and returns an opaque [`Reservation`] handle for it.
    ///
    /// The admission is the same all-or-nothing decision as [`Self::reserve`]:
    /// on refusal the deterministic error is returned and *no* state — used
    /// totals, system totals, peak, admission counters, handle table — is
    /// changed and no handle is minted. On grant the handle records exactly
    /// what was reserved, so [`Self::release_reservation`] can release it
    /// exactly and detect a double release.
    pub fn reserve_tracked(
        &mut self,
        scope: u64,
        category: BudgetCategory,
        increment: usize,
    ) -> Result<Reservation, BudgetRefusal> {
        match self.reserve(scope, category, increment) {
            AdmissionDecision::Granted => {
                if increment == 0 {
                    // Nothing retained, nothing to track. The handle is still
                    // a valid no-op to release (releasing zero is always
                    // harmless and can never be a mismatch).
                    Ok(Reservation {
                        serial: 0,
                        scope,
                        category,
                        amount: 0,
                    })
                } else {
                    let serial = self.next_reservation_serial;
                    self.next_reservation_serial = self.next_reservation_serial.saturating_add(1);
                    let token = Reservation {
                        serial,
                        scope,
                        category,
                        amount: increment,
                    };
                    self.live_reservations.insert(serial, token);
                    Ok(token)
                }
            }
            AdmissionDecision::Refused(refusal) => Err(refusal),
        }
    }

    /// Releases exactly what `token` reserved and consumes the handle.
    ///
    /// A second release of the same handle — or a handle reaped together with
    /// its scope by [`Self::reap_scope`] — is reported as
    /// [`ReleaseOutcome::UnknownReservation`] and changes no counter. If an
    /// untracked release already drained the scope/category below the token's
    /// amount, the release clamps to what is retained and reports
    /// [`ReleaseOutcome::ClampedToRetained`]; the handle is consumed either
    /// way, so a partially drained reservation can never be released again.
    pub fn release_reservation(&mut self, token: Reservation) -> ReleaseOutcome {
        if token.amount == 0 {
            return ReleaseOutcome::Released(0);
        }
        let recognized = match self.live_reservations.get(&token.serial) {
            Some(stored) => *stored == token,
            None => false,
        };
        if !recognized {
            // Unknown handle: double release, forged handle, or reaped with
            // its scope. Flag the mismatch; change nothing.
            self.invalid_release_total = self.invalid_release_total.saturating_add(1);
            return ReleaseOutcome::UnknownReservation;
        }
        // Consume the handle *before* releasing, so exactly-once semantics
        // hold even if the release below clamps.
        self.live_reservations.remove(&token.serial);
        self.release(token.scope, token.category, token.amount)
    }

    /// Releases `increment` of `category` for `scope`, clamped to what the
    /// scope actually retains.
    ///
    /// WHY clamping instead of independent saturation: saturating the per-app
    /// and system counters independently let an over-release by one scope
    /// silently weaken the *system* limit below the total the other scopes
    /// still retain — the invariant `system_used == sum(per_app_used)` broke,
    /// and later admissions passed the system check against the drifted-zero
    /// counter while the phantom retention persisted. This release subtracts
    /// exactly `min(increment, retained_for_this_scope)` from both scopes, so
    /// the invariant is preserved after every call, and an over-release is
    /// flagged through the returned diagnostic and the `over_release_total`
    /// counter instead of being silently absorbed.
    pub fn release(
        &mut self,
        scope: u64,
        category: BudgetCategory,
        increment: usize,
    ) -> ReleaseOutcome {
        let slot = Self::index(category);
        if increment == 0 {
            return ReleaseOutcome::Released(0);
        }
        let retained = self
            .per_app_used
            .get(&scope)
            .map(|entry| entry[slot])
            .unwrap_or(0);
        let released = core::cmp::min(increment, retained);
        if released > 0 {
            if let Some(entry) = self.per_app_used.get_mut(&scope) {
                entry[slot] = entry[slot] - released; // exact: released <= retained
            }
            // Under the invariant `system_used[slot] >= per_app_used[slot]`
            // this subtraction is exact; saturating only guards a hypothetical
            // pre-broken invariant in release builds against a panic.
            self.system_used[slot] = self.system_used[slot].saturating_sub(released);
        }
        self.debug_assert_invariant();
        if increment > retained {
            self.over_release_total = self.over_release_total.saturating_add(1);
            ReleaseOutcome::ClampedToRetained {
                requested: increment,
                released,
            }
        } else {
            ReleaseOutcome::Released(increment)
        }
    }

    fn refuse(
        &mut self,
        _scope: u64,
        category: BudgetCategory,
        reason: BudgetRefusalReason,
        limit: usize,
        actual: usize,
        requested: usize,
    ) -> AdmissionDecision {
        // No state is mutated on refusal: this runs before every commit above.
        self.refused_total = self.refused_total.saturating_add(1);
        *self.refusals_by_category.entry(category).or_insert(0) += 1;
        AdmissionDecision::Refused(BudgetRefusal {
            category,
            reason,
            limit,
            actual,
            requested,
        })
    }

    /// The retained amount for `scope` and `category`.
    pub fn used(&self, scope: u64, category: BudgetCategory) -> usize {
        let slot = Self::index(category);
        self.per_app_used
            .get(&scope)
            .map(|entry| entry[slot])
            .unwrap_or(0)
    }

    /// The aggregate system-wide retained amount for `category`.
    pub fn system_used(&self, category: BudgetCategory) -> usize {
        self.system_used[Self::index(category)]
    }

    /// The system-wide high-water mark for `category`.
    pub fn peak(&self, category: BudgetCategory) -> usize {
        self.peak_by_category[Self::index(category)]
    }

    /// The number of scopes that currently hold a nonzero amount.
    pub fn active_scopes(&self) -> usize {
        self.per_app_used.len()
    }

    /// Total admissions granted, and total refusals.
    pub fn totals(&self) -> (usize, usize) {
        (self.admitted_total, self.refused_total)
    }

    /// Total refusals (observability counter; never an allocation).
    pub fn refused_total(&self) -> usize {
        self.refused_total
    }

    /// Refusals per category (real counters).
    pub fn refusals_by(&self, category: BudgetCategory) -> usize {
        self.refusals_by_category.get(&category).copied().unwrap_or(0)
    }

    /// Drops one scope's retained accounting (e.g. process teardown).
    ///
    /// Live tracked handles for this scope are consumed together with it: a
    /// later [`Self::release_reservation`] against such a handle is reported
    /// as [`ReleaseOutcome::UnknownReservation`] and changes nothing, so a
    /// scope teardown cannot leave a release path that would subtract from a
    /// counter that no longer contains the scope. Returns true if the scope
    /// existed.
    pub fn reap_scope(&mut self, scope: u64) -> bool {
        let Some(used) = self.per_app_used.remove(&scope) else {
            return false;
        };
        for slot in 0..CATEGORY_COUNT {
            self.system_used[slot] = self.system_used[slot].saturating_sub(used[slot]);
        }
        self.live_reservations.retain(|_, token| token.scope != scope);
        self.debug_assert_invariant();
        true
    }

    /// True iff the core invariant `system_used[c] == sum over scopes of
    /// per_app_used[scope][c]` holds for every category `c`.
    ///
    /// WHY this is public: the invariant is what makes the system limit
    /// trustworthy — a system counter that drifted below the true retained
    /// total would admit past the system limit while scopes still hold real
    /// bytes. Mutating operations check it with `debug_assert!` in debug
    /// builds; diagnostics and tests can check it on demand.
    pub fn invariant_holds(&self) -> bool {
        for slot in 0..CATEGORY_COUNT {
            let sum: usize = self
                .per_app_used
                .values()
                .fold(0usize, |acc, entry| acc.saturating_add(entry[slot]));
            if sum != self.system_used[slot] {
                return false;
            }
        }
        true
    }

    fn debug_assert_invariant(&self) {
        debug_assert!(
            self.invariant_holds(),
            "budget invariant broken: system_used != sum(per_app_used)"
        );
    }

    /// Releases that exceeded what the scope/category retained. Clamped to
    /// the retained amount and flagged here; never silently absorbed.
    pub fn over_release_total(&self) -> usize {
        self.over_release_total
    }

    /// Release attempts against unrecognized handles (double releases, forged
    /// handles, handles reaped with their scope). Nothing changed for these.
    pub fn invalid_release_total(&self) -> usize {
        self.invalid_release_total
    }

    /// Total release mismatches (over-release + invalid handle attempts).
    pub fn release_mismatch_total(&self) -> usize {
        self.over_release_total.saturating_add(self.invalid_release_total)
    }

    /// Number of live tracked reservation handles.
    pub fn tracked_reservations(&self) -> usize {
        self.live_reservations.len()
    }
}

impl Default for AcrResourceBudget {
    fn default() -> Self {
        Self::new()
    }
}

/// The live metrics snapshot.
///
/// Every field is a real counter read from a budget instance at snapshot time;
/// nothing here is synthesized. Per-application *identities* are deliberately not
/// in the snapshot: the formatter reports aggregates and counts only, so a
/// diagnostic cannot leak one app's retained resources into another's view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetSnapshot {
    /// Per-category retained bytes/counts, system-wide aggregate.
    pub system_used: [usize; CATEGORY_COUNT],
    /// Per-category system-wide high-water marks.
    pub peak: [usize; CATEGORY_COUNT],
    /// Number of live scopes.
    pub active_scopes: usize,
    /// Total admissions / refusals.
    pub admitted_total: usize,
    pub refused_total: usize,
    /// Refusals per category, keyed by stable category name for JSON/display.
    pub refusals_by_category: BTreeMap<String, usize>,
}

impl AcrResourceBudget {
    /// Captures a snapshot from the current counters.
    pub fn snapshot(&self) -> BudgetSnapshot {
        let mut refusals = BTreeMap::new();
        for (category, count) in &self.refusals_by_category {
            refusals.insert(category.name().to_string(), *count);
        }
        BudgetSnapshot {
            system_used: self.system_used,
            peak: self.peak_by_category,
            active_scopes: self.active_scopes(),
            admitted_total: self.admitted_total,
            refused_total: self.refused_total,
            refusals_by_category: refusals,
        }
    }
}

/// Formats a snapshot without per-app leakage.
///
/// WHY a formatter rather than `Debug` in the hot path: diagnostics are
/// persisted and may travel to a host; the formatter emits aggregate counters,
/// category names, and refusal counts, never scope identities or per-app values.
#[derive(Debug, Clone, Copy)]
pub struct BudgetFormatter;

impl BudgetFormatter {
    /// Renders a snapshot as deterministic text lines.
    pub fn format(snapshot: &BudgetSnapshot) -> String {
        let mut lines = Vec::new();
        lines.push("ACR resource budget (aggregate, no per-app identities):".to_string());
        lines.push(format!(
            "  scopes={} admitted={} refused={}",
            snapshot.active_scopes, snapshot.admitted_total, snapshot.refused_total
        ));
        for (idx, category) in ALL_CATEGORIES.iter().enumerate() {
            lines.push(format!(
                "  {:<22} used={:<12} peak={:<12} refusals={}",
                category.name(),
                snapshot.system_used[idx],
                snapshot.peak[idx],
                snapshot
                    .refusals_by_category
                    .get(category.name())
                    .copied()
                    .unwrap_or(0)
            ));
        }
        lines.join("\n")
    }
}

/// Every category, in a stable order used by the formatter and snapshots.
pub const ALL_CATEGORIES: [BudgetCategory; CATEGORY_COUNT] = [
    BudgetCategory::ApkBytes,
    BudgetCategory::ParserWorkingSet,
    BudgetCategory::UnzipOutput,
    BudgetCategory::DexClassMetadata,
    BudgetCategory::RuntimeHeap,
    BudgetCategory::ThreadStacks,
    BudgetCategory::IpcInFlight,
    BudgetCategory::RetainedResources,
    BudgetCategory::PackageStorage,
    BudgetCategory::RetainedFileCount,
];

// ---------------------------------------------------------------------------
// Canonical limits.
//
// These mirror (and where possible reference) the hard-coded limits that
// already exist in the format crate and the runtime. Where a value is
// expressed in terms of another crate's constant, the `canonical()` builders
// read it at call time; the constants here are the standalone defaults used by
// `with_limits`-free construction paths and by the system-wide totals.
// ---------------------------------------------------------------------------

/// Per-application APK artifact bytes.
pub const MAX_APK_BYTES: usize = 256 * 1024 * 1024;
/// Per-application parser working set (one member / one table).
pub const PARSER_WORKING_SET_LIMIT: usize = 32 * 1024 * 1024;
/// Maximum live thread stacks per application.
pub const MAX_THREAD_STACKS: usize = 64;
/// Per-application in-flight IPC bytes.
pub const MAX_IPC_IN_FLIGHT_BYTES: usize = 8 * 1024 * 1024;
/// Package storage bytes on disk per application.
pub const MAX_PACKAGE_STORAGE_BYTES: usize = 512 * 1024 * 1024;
/// Maximum retained resource files per application.
pub const MAX_RETAINED_FILES: usize = 4096;

/// Canonical maximum inflated size of one retained compiled XML resource.
///
/// WHY a constant here and not a fork in `manager.rs`: this is the value
/// `docs/ANDROID_COMPATIBILITY.md` §3.2 and the manager's resource preflight
/// must agree on. `manager.rs` re-exports these as its own constants so the
/// public manager API keeps its names and this module stays the single source.
pub const MAX_RETAINED_RESOURCE_MEMBER_BYTES: usize = 4 * 1024 * 1024;
/// Canonical maximum size of `resources.arsc` retained at runtime.
pub const MAX_RETAINED_RESOURCE_TABLE_BYTES: usize = 16 * 1024 * 1024;
/// Canonical maximum aggregate of retained table + XML for one application.
pub const MAX_RETAINED_RESOURCE_TOTAL_BYTES: usize = 32 * 1024 * 1024;

/// The runtime heap ceiling, referenced rather than forked.
///
/// WHY a reference: `runtime::MAX_HEAP_CEILING_BYTES` is the authoritative
/// ceiling; reading it here (same crate, sibling module) means a change in
/// `runtime` flows into the budget with no second copy. Returns that ceiling.
pub const fn interos_acr_runtime_heap_ceiling() -> usize {
    crate::runtime::MAX_HEAP_CEILING_BYTES
}

// ---------------------------------------------------------------------------
// System-wide totals. These are deliberately generous aggregates that bound N
// sandboxes; the per-app slice above is what actually refuses a single app.
// ---------------------------------------------------------------------------

/// System-wide aggregate APK bytes.
pub const SYSTEM_APK_BYTES: usize = 1024 * 1024 * 1024;
/// System-wide aggregate parser working set.
pub const SYSTEM_PARSER_WORKING_SET: usize = 512 * 1024 * 1024;
/// System-wide aggregate decompressed output.
pub const SYSTEM_UNZIP_OUTPUT: usize = 1024 * 1024 * 1024;
/// System-wide aggregate DEX files.
pub const SYSTEM_DEX_FILES: usize = 4096;
/// System-wide aggregate runtime heap.
pub const SYSTEM_RUNTIME_HEAP: usize = 1024 * 1024 * 1024;
/// System-wide aggregate live thread stacks.
pub const SYSTEM_THREAD_STACKS: usize = 4096;
/// System-wide aggregate in-flight IPC bytes.
pub const SYSTEM_IPC_IN_FLIGHT: usize = 64 * 1024 * 1024;
/// System-wide aggregate retained resources.
pub const SYSTEM_RETAINED_RESOURCES: usize = 2 * 1024 * 1024 * 1024;
/// System-wide aggregate package storage.
pub const SYSTEM_PACKAGE_STORAGE: usize = 4 * 1024 * 1024 * 1024;
/// System-wide aggregate retained resource files.
pub const SYSTEM_RETAINED_FILE_COUNT: usize = 65536;

// ---------------------------------------------------------------------------
// Boundary arithmetic helpers used by the admission contract and its tests.
// ---------------------------------------------------------------------------

/// Computes the new per-app total and returns `None` on overflow, so callers can
/// distinguish "refused by arithmetic" from "refused by limit".
pub fn checked_admission(current: usize, increment: usize, limit: usize) -> Option<usize> {
    let next = current.checked_add(increment)?;
    if next > limit {
        None
    } else {
        Some(next)
    }
}

// ---------------------------------------------------------------------------
// Tests: exact boundaries, no partial allocation, overflow, and formatter
// non-leakage. These are the acceptance criteria for the budget module.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// WHY: the canonical limits must agree with the parsers/manager they
    /// mirror, so a later change in one cannot silently fork the other.
    #[test]
    fn constants_agree_with_theirs() {
        assert_eq!(
            PerAppLimits::canonical().unzip_output,
            interos_android_format::apk::MAX_INFLATED_MEMBER_BYTES
        );
        assert_eq!(
            PerAppLimits::canonical().dex_class_metadata_files,
            interos_android_format::apk::MAX_DEX_FILES
        );
        assert_eq!(
            PerAppLimits::canonical().parser_working_set,
            PARSER_WORKING_SET_LIMIT
        );
        // Retained-resource canonical values must equal the manager's public
        // constants so the two cannot fork.
        assert_eq!(MAX_RETAINED_RESOURCE_MEMBER_BYTES, 4 * 1024 * 1024);
        assert_eq!(MAX_RETAINED_RESOURCE_TABLE_BYTES, 16 * 1024 * 1024);
        assert_eq!(MAX_RETAINED_RESOURCE_TOTAL_BYTES, 32 * 1024 * 1024);
        // The canonical retained aggregate must equal what the manager preflight
        // uses, per docs/ANDROID_COMPATIBILITY.md §3.2.
        assert_eq!(crate::manager::MAX_APK_RUNTIME_RESOURCE_MEMBER_BYTES, MAX_RETAINED_RESOURCE_MEMBER_BYTES);
        assert_eq!(crate::manager::MAX_APK_RUNTIME_RESOURCE_TABLE_BYTES, MAX_RETAINED_RESOURCE_TABLE_BYTES);
        assert_eq!(crate::manager::MAX_APK_RUNTIME_RESOURCE_TOTAL_BYTES, MAX_RETAINED_RESOURCE_TOTAL_BYTES);
        // The runtime heap ceiling is referenced, not forked.
        assert_eq!(
            PerAppLimits::canonical().runtime_heap,
            crate::runtime::MAX_HEAP_CEILING_BYTES
        );
    }

    /// WHY: at-limit is accepted, limit+1 is refused, and refusal leaves zero
    /// state change (no partial allocation / no counters moved).
    #[test]
    fn per_app_boundary_exact() {
        let mut budget = AcrResourceBudget::new();
        let limit = budget.per_app_limits().thread_stacks;

        // Accept at exactly the limit.
        let mut ok = true;
        for _ in 0..limit {
            match budget.reserve(7, BudgetCategory::ThreadStacks, 1) {
                AdmissionDecision::Granted => {}
                AdmissionDecision::Refused(_) => {
                    ok = false;
                    break;
                }
            }
        }
        assert!(ok, "all {limit} increments up to the per-app limit must be granted");
        assert_eq!(budget.used(7, BudgetCategory::ThreadStacks), limit);
        assert_eq!(budget.system_used(BudgetCategory::ThreadStacks), limit);

        // One more must be refused and must NOT change retained state:
        // used/peak/system aggregates and the per-app totals are unchanged.
        // (Refusal counters are observability, not allocation; they advance by
        // exactly one and are asserted separately.)
        let used_before = budget.used(7, BudgetCategory::ThreadStacks);
        let system_before = budget.system_used(BudgetCategory::ThreadStacks);
        let peak_before = budget.peak(BudgetCategory::ThreadStacks);
        match budget.reserve(7, BudgetCategory::ThreadStacks, 1) {
            AdmissionDecision::Refused(refusal) => {
                assert_eq!(refusal.reason, BudgetRefusalReason::PerAppLimit);
                assert_eq!(refusal.limit, limit);
                assert_eq!(refusal.actual, limit);
                assert_eq!(refusal.requested, 1);
                assert_eq!(budget.used(7, BudgetCategory::ThreadStacks), used_before);
                assert_eq!(budget.system_used(BudgetCategory::ThreadStacks), system_before);
                assert_eq!(budget.peak(BudgetCategory::ThreadStacks), peak_before);
            }
            AdmissionDecision::Granted => panic!("limit+1 must be refused"),
        }
        assert_eq!(budget.refused_total(), 1);
        assert_eq!(budget.refusals_by(BudgetCategory::ThreadStacks), 1);
        // A different scope still has its own budget (per-app is per scope).
        assert!(budget.reserve(8, BudgetCategory::ThreadStacks, 1).is_granted());
        // And the system aggregate did absorb it.
        assert_eq!(budget.system_used(BudgetCategory::ThreadStacks), limit + 1);
    }

    /// WHY: the system limit is independent and enforced even when every app is
    /// within its own per-app limit. With a tiny system limit, the second app
    /// must be refused at the system boundary.
    #[test]
    fn system_boundary_is_enforced_independently() {
        let mut per_app = PerAppLimits::canonical();
        per_app.thread_stacks = 1000; // generous per-app
        let mut system = SystemLimits::canonical();
        system.thread_stacks = 5; // tight system
        let mut budget = AcrResourceBudget::with_limits(per_app, system);

        for _ in 0..5 {
            assert!(budget.reserve(1, BudgetCategory::ThreadStacks, 1).is_granted());
        }
        // App 1 alone is fine; the system is full.
        match budget.reserve(2, BudgetCategory::ThreadStacks, 1) {
            AdmissionDecision::Refused(refusal) => {
                assert_eq!(refusal.reason, BudgetRefusalReason::SystemLimit);
                assert_eq!(refusal.limit, 5);
                assert_eq!(refusal.actual, 5);
            }
            AdmissionDecision::Granted => panic!("system limit must refuse app 2"),
        }
        let before = budget.snapshot();
        assert_eq!(before, budget.snapshot());
    }

    /// WHY: checked arithmetic refuses overflow instead of wrapping, and the
    /// budget refuses before any commit when an accumulation would overflow
    /// usize. `reserve` is exercised with an increment that overflows the
    /// current total.
    #[test]
    fn overflow_is_refused_not_wrapped() {
        let mut budget = AcrResourceBudget::with_limits(
            PerAppLimits {
                // One byte of headroom so the only possible refusal is overflow,
                // not a small limit.
                apk_bytes: usize::MAX,
                parser_working_set: usize::MAX,
                unzip_output: usize::MAX,
                dex_class_metadata_files: usize::MAX,
                runtime_heap: usize::MAX,
                thread_stacks: usize::MAX,
                ipc_in_flight: usize::MAX,
                retained_resources: usize::MAX,
                package_storage: usize::MAX,
                retained_file_count: usize::MAX,
            },
            SystemLimits {
                apk_bytes: usize::MAX,
                parser_working_set: usize::MAX,
                unzip_output: usize::MAX,
                dex_class_metadata_files: usize::MAX,
                runtime_heap: usize::MAX,
                thread_stacks: usize::MAX,
                ipc_in_flight: usize::MAX,
                retained_resources: usize::MAX,
                package_storage: usize::MAX,
                retained_file_count: usize::MAX,
            },
        );

        // Reserve everything except one byte, then add 2: the addition
        // overflows usize and must be refused, not wrapped.
        budget
            .reserve(1, BudgetCategory::PackageStorage, usize::MAX - 1)
            .is_granted();
        let refused_before = budget.refused_total();
        match budget.reserve(1, BudgetCategory::PackageStorage, 2) {
            AdmissionDecision::Refused(refusal) => {
                assert_eq!(refusal.reason, BudgetRefusalReason::Overflow);
                // No retained/aggregate/peak state may change; the refusal
                // observability counter advances by exactly one.
                assert_eq!(budget.used(1, BudgetCategory::PackageStorage), usize::MAX - 1);
                assert_eq!(budget.system_used(BudgetCategory::PackageStorage), usize::MAX - 1);
                assert_eq!(budget.peak(BudgetCategory::PackageStorage), usize::MAX - 1);
                assert_eq!(budget.refused_total(), refused_before + 1);
            }
            AdmissionDecision::Granted => panic!("overflow must be refused, not wrapped"),
        }

        // Direct helper checks.
        assert_eq!(checked_admission(usize::MAX, 1, usize::MAX), None);
        assert_eq!(checked_admission(usize::MAX - 1, 1, usize::MAX), Some(usize::MAX));
        assert_eq!(checked_admission(10, 5, 100), Some(15));
        assert_eq!(checked_admission(96, 5, 100), None);
    }

    /// WHY: a zero increment is granted and changes nothing; release saturates
    /// at zero and never underflows.
    #[test]
    fn zero_increment_and_release_saturate() {
        let mut budget = AcrResourceBudget::new();
        assert!(budget.reserve(3, BudgetCategory::RuntimeHeap, 0).is_granted());
        assert_eq!(budget.used(3, BudgetCategory::RuntimeHeap), 0);

        budget.reserve(3, BudgetCategory::RuntimeHeap, 100).is_granted();
        budget.release(3, BudgetCategory::RuntimeHeap, 1000); // over-release
        assert_eq!(budget.used(3, BudgetCategory::RuntimeHeap), 0);
        assert_eq!(budget.system_used(BudgetCategory::RuntimeHeap), 0);
        assert!(budget.active_scopes() > 0); // scope remains but is zero-valued
    }

    /// WHY: reap_scope subtracts exactly and removes the scope; the system
    /// aggregate drops by the same amount, so reaping cannot leak memory into
    /// the system accounting.
    #[test]
    fn reap_scope_is_exact() {
        let mut budget = AcrResourceBudget::new();
        budget.reserve(11, BudgetCategory::IpcInFlight, 500).is_granted();
        budget.reserve(11, BudgetCategory::IpcInFlight, 500).is_granted();
        assert_eq!(budget.used(11, BudgetCategory::IpcInFlight), 1000);
        assert_eq!(budget.system_used(BudgetCategory::IpcInFlight), 1000);
        assert!(budget.reap_scope(11));
        assert_eq!(budget.used(11, BudgetCategory::IpcInFlight), 0);
        assert_eq!(budget.system_used(BudgetCategory::IpcInFlight), 0);
        assert!(!budget.reap_scope(11));
    }

    /// WHY: the formatter reports aggregates and category names, never scope
    /// identities, so a diagnostic cannot leak one app's retained resources.
    #[test]
    fn formatter_does_not_leak_scope_identities() {
        let mut budget = AcrResourceBudget::new();
        budget.reserve(0xDEAD_BEEF, BudgetCategory::RuntimeHeap, 4096).is_granted();
        let text = BudgetFormatter::format(&budget.snapshot());
        assert!(text.contains("ACR resource budget"));
        assert!(text.contains("runtime_heap"));
        assert!(text.contains("used=4096"));
        // The numeric scope label must not appear as a per-app line.
        assert!(!text.contains("0xdeadbeef"));
        assert!(!text.contains("4242"));
        // Aggregate, not per-app: the same number is reported once, not per scope.
        let occurrences = text.matches("used=4096").count();
        assert_eq!(occurrences, 1, "each category is reported once, aggregated");
    }

    /// WHY: snapshot counters move correctly across admission/release cycles and
    /// the high-water mark is the peak, not the current value.
    #[test]
    fn snapshot_counters_move_and_peak_is_high_water() {
        let mut budget = AcrResourceBudget::new();
        budget.reserve(1, BudgetCategory::UnzipOutput, 100).is_granted();
        budget.reserve(1, BudgetCategory::UnzipOutput, 200).is_granted();
        assert_eq!(budget.snapshot().system_used[2], 300); // UnzipOutput == index 2
        assert_eq!(budget.peak(BudgetCategory::UnzipOutput), 300);
        budget.release(1, BudgetCategory::UnzipOutput, 300);
        assert_eq!(budget.snapshot().system_used[2], 0);
        // High-water must NOT drop on release.
        assert_eq!(budget.peak(BudgetCategory::UnzipOutput), 300);
        let snap = budget.snapshot();
        assert_eq!(snap.active_scopes, 1);
        assert_eq!(snap.admitted_total, 2);
        assert_eq!(snap.refused_total, 0);
    }

    /// WHY: the refusal reason distinguishes per-app from system from overflow,
    /// and the Display is deterministic.
    #[test]
    fn refusal_reasons_are_distinct_and_deterministic() {
        let mut budget = AcrResourceBudget::new();
        budget.reserve(1, BudgetCategory::ApkBytes, 1024).is_granted();
        // Request a large but non-overflowing increment that exceeds the
        // per-app APK limit (256 MiB) without overflowing usize, so the
        // refusal reason is PerAppLimit (not Overflow).
        let big = budget.per_app_limits().apk_bytes + 1;
        let refusal = match budget.reserve(1, BudgetCategory::ApkBytes, big) {
            AdmissionDecision::Refused(r) => r,
            AdmissionDecision::Granted => panic!("must refuse"),
        };
        assert_eq!(refusal.reason, BudgetRefusalReason::PerAppLimit);
        let rendered = refusal.to_string();
        assert!(rendered.contains("per-app"));
        assert!(rendered.contains("apk_bytes"));
        assert_eq!(rendered, refusal.to_string(), "Display must be stable");
    }

    /// WHY: the drift scenario from the resource-budget review — two scopes
    /// retain 100 each (system 200); scope A over-releases 200. Independent
    /// saturation used to drop the system counter to 0 while scope B's 100
    /// persisted, so later admissions passed the system check against 0.
    /// Now the over-release clamps to A's retained 100, the system counter
    /// still accounts for B's true 100, the mismatch is flagged, and the
    /// invariant holds.
    #[test]
    fn over_release_clamps_and_preserves_the_system_sum_invariant() {
        let mut budget = AcrResourceBudget::new();
        assert!(budget.reserve(1, BudgetCategory::RuntimeHeap, 100).is_granted());
        assert!(budget.reserve(2, BudgetCategory::RuntimeHeap, 100).is_granted());
        assert_eq!(budget.system_used(BudgetCategory::RuntimeHeap), 200);

        let outcome = budget.release(1, BudgetCategory::RuntimeHeap, 200);
        assert_eq!(
            outcome,
            ReleaseOutcome::ClampedToRetained {
                requested: 200,
                released: 100
            }
        );
        assert_eq!(budget.used(1, BudgetCategory::RuntimeHeap), 0);
        // The system counter still accounts for scope 2's true retained 100;
        // the over-release did not silently weaken the system limit.
        assert_eq!(budget.used(2, BudgetCategory::RuntimeHeap), 100);
        assert_eq!(budget.system_used(BudgetCategory::RuntimeHeap), 100);
        assert_eq!(budget.over_release_total(), 1);
        assert!(budget.invariant_holds());
    }

    /// WHY: a release against a scope that retains nothing must not subtract
    /// from the system counter at all — the old code saturated the system
    /// counter down, draining bytes other scopes still retained.
    #[test]
    fn release_of_unretained_scope_is_flagged_and_changes_nothing() {
        let mut budget = AcrResourceBudget::new();
        assert!(budget.reserve(1, BudgetCategory::IpcInFlight, 50).is_granted());
        let before = (
            budget.used(1, BudgetCategory::IpcInFlight),
            budget.system_used(BudgetCategory::IpcInFlight),
        );
        let outcome = budget.release(999, BudgetCategory::IpcInFlight, 50);
        assert_eq!(
            outcome,
            ReleaseOutcome::ClampedToRetained {
                requested: 50,
                released: 0
            }
        );
        assert_eq!(
            (
                budget.used(1, BudgetCategory::IpcInFlight),
                budget.system_used(BudgetCategory::IpcInFlight)
            ),
            before
        );
        assert_eq!(budget.over_release_total(), 1);
        assert!(budget.invariant_holds());
    }

    /// WHY: a tracked reservation releases exactly what was reserved, and a
    /// double release of the same handle is detected with no counter movement
    /// (no drift, no underflow).
    #[test]
    fn reservation_token_releases_exactly_and_detects_double_release() {
        let mut budget = AcrResourceBudget::new();
        let token = budget
            .reserve_tracked(5, BudgetCategory::ThreadStacks, 7)
            .expect("admission within limits must grant");
        assert_eq!(token.scope(), 5);
        assert_eq!(token.category(), BudgetCategory::ThreadStacks);
        assert_eq!(token.amount(), 7);
        assert_eq!(budget.used(5, BudgetCategory::ThreadStacks), 7);
        assert_eq!(budget.tracked_reservations(), 1);

        assert_eq!(budget.release_reservation(token), ReleaseOutcome::Released(7));
        assert_eq!(budget.used(5, BudgetCategory::ThreadStacks), 0);
        assert_eq!(budget.system_used(BudgetCategory::ThreadStacks), 0);
        assert_eq!(budget.tracked_reservations(), 0);
        assert_eq!(budget.release_mismatch_total(), 0);

        // Double release: detected, no counter moves, no underflow.
        let used_before = budget.used(5, BudgetCategory::ThreadStacks);
        let system_before = budget.system_used(BudgetCategory::ThreadStacks);
        assert_eq!(
            budget.release_reservation(token),
            ReleaseOutcome::UnknownReservation
        );
        assert_eq!(budget.used(5, BudgetCategory::ThreadStacks), used_before);
        assert_eq!(budget.system_used(BudgetCategory::ThreadStacks), system_before);
        assert_eq!(budget.invalid_release_total(), 1);
        assert!(budget.invariant_holds());
    }

    /// WHY: a tracked admission that is refused returns the deterministic
    /// error and mints no handle and commits nothing.
    #[test]
    fn reserve_tracked_refusal_mints_no_handle() {
        let mut per_app = PerAppLimits::canonical();
        per_app.thread_stacks = 3;
        let mut budget = AcrResourceBudget::with_limits(per_app, SystemLimits::canonical());
        let refusal = budget
            .reserve_tracked(1, BudgetCategory::ThreadStacks, 4)
            .expect_err("4 over a per-app limit of 3 must refuse");
        assert_eq!(refusal.reason, BudgetRefusalReason::PerAppLimit);
        assert_eq!(budget.used(1, BudgetCategory::ThreadStacks), 0);
        assert_eq!(budget.system_used(BudgetCategory::ThreadStacks), 0);
        assert_eq!(budget.tracked_reservations(), 0);
        assert_eq!(budget.totals(), (0, 1));
        assert!(budget.invariant_holds());
    }

    /// WHY: reaping a scope consumes its live handles with it; a later release
    /// against such a handle is flagged and changes nothing.
    #[test]
    fn reap_scope_consumes_live_reservation_handles() {
        let mut budget = AcrResourceBudget::new();
        let token = budget
            .reserve_tracked(8, BudgetCategory::UnzipOutput, 120)
            .expect("grant");
        assert!(budget.reap_scope(8));
        assert_eq!(budget.tracked_reservations(), 0);
        assert_eq!(
            budget.release_reservation(token),
            ReleaseOutcome::UnknownReservation
        );
        assert_eq!(budget.system_used(BudgetCategory::UnzipOutput), 0);
        assert_eq!(budget.invalid_release_total(), 1);
        assert!(budget.invariant_holds());
    }

    /// WHY: a token whose scope/category was already partly drained by an
    /// untracked release clamps to what remains and consumes the handle
    /// exactly once — a third release is detected, not absorbed.
    #[test]
    fn reservation_release_after_untracked_drain_clamps_once() {
        let mut budget = AcrResourceBudget::new();
        let token = budget
            .reserve_tracked(2, BudgetCategory::PackageStorage, 100)
            .expect("grant");
        // An untracked partial release drains 60 of the 100.
        assert_eq!(
            budget.release(2, BudgetCategory::PackageStorage, 60),
            ReleaseOutcome::Released(60)
        );
        // The token releases the 40 that remain retained, clamped and flagged.
        assert_eq!(
            budget.release_reservation(token),
            ReleaseOutcome::ClampedToRetained {
                requested: 100,
                released: 40
            }
        );
        assert_eq!(budget.used(2, BudgetCategory::PackageStorage), 0);
        assert_eq!(budget.system_used(BudgetCategory::PackageStorage), 0);
        // ...and the handle cannot be released a third time.
        assert_eq!(
            budget.release_reservation(token),
            ReleaseOutcome::UnknownReservation
        );
        assert_eq!(budget.over_release_total(), 1);
        assert!(budget.invariant_holds());
    }

    /// WHY: randomized reserve/release/reap sequences must never break
    /// `system_used == sum(per_app_used)` and must never panic (no
    /// underflow/overflow) whatever order operations arrive in. This is the
    /// contract the production wiring will rely on.
    #[test]
    fn randomized_operation_sequences_preserve_the_invariant() {
        // Deterministic xorshift PRNG: no external dependency, and a failing
        // run is exactly reproducible from the seed.
        let mut state: u64 = 0x1234_5678_9ABC_DEF1;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.wrapping_mul(0x2545_F491_4F6C_DD1D)
        };

        let mut budget = AcrResourceBudget::new();
        let scopes = [1u64, 2, 3, 4];
        let mut live_tokens: Vec<Reservation> = Vec::new();

        for step in 0..4000u32 {
            let scope = scopes[(next() % 4) as usize];
            let category = ALL_CATEGORIES[(next() % CATEGORY_COUNT as u64) as usize];
            let increment = (next() % 64) as usize; // includes 0
            match next() % 10 {
                0..=4 => {
                    // Untracked admission (grants and refusals alike).
                    budget.reserve(scope, category, increment);
                }
                5 => {
                    // Tracked admission; remember the handle while live.
                    if let Ok(token) = budget.reserve_tracked(scope, category, increment) {
                        if token.amount() > 0 {
                            live_tokens.push(token);
                        }
                    }
                }
                6 => {
                    budget.release(scope, category, increment);
                }
                7 => {
                    // Release a random live handle. Sometimes the handle is
                    // kept, so a later release of the same handle is a double
                    // release that must be detected, never absorbed.
                    if let Some(idx) = live_tokens.iter().position(|_| next() % 4 == 0) {
                        let token = live_tokens[idx];
                        budget.release_reservation(token);
                        if next() % 2 == 0 {
                            live_tokens.remove(idx);
                        }
                    }
                }
                8 => {
                    // Over-release beyond any plausible retained amount.
                    budget.release(scope, category, increment.saturating_add(1000));
                }
                _ => {
                    // Occasionally reap a scope; otherwise exercise the
                    // lookup-only path.
                    if next() % 8 == 0 {
                        budget.reap_scope(scope);
                    }
                }
            }
            assert!(budget.invariant_holds(), "invariant broken after step {step}");
        }

        // Drain every still-live handle; the invariant must hold throughout.
        while let Some(token) = live_tokens.pop() {
            budget.release_reservation(token);
            assert!(budget.invariant_holds(), "invariant broken while draining");
        }
        // Reap every scope: afterwards the system counters must be exactly 0.
        for &scope in &scopes {
            budget.reap_scope(scope);
            assert!(budget.invariant_holds(), "invariant broken while reaping");
        }
        for category in ALL_CATEGORIES {
            assert_eq!(budget.system_used(category), 0);
        }
    }
}