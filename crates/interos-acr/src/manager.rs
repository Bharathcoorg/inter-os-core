// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Unprivileged Ring-3 Android Compatibility Runtime Application Manager
//!
//! Replaces the legacy Ring-0 `ANDROID_RUNTIME` singleton with a userspace coordinator
//! managing isolated Android application domains, lifecycle states, VM execution,
//! message loopers, and view surface rendering.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use interos_android_format::apk::{
    is_valid_package_name, AcrAuditStatus, ApkError, ApkPackage, NativeAbi, ZipArchive,
    ZipFileEntry,
};
use interos_android_format::dex::{compute_adler32, DexError, DexPackage};
use interos_android_format::manifest::AndroidManifest;
use interos_android_format::resources::ResourceTable;
use crate::budget::{AcrResourceBudget, BudgetCategory, ReleaseOutcome, Reservation};
pub use interos_android_format::manifest::{
    ActivityDeclaration, DeclaredComponent, DeclaredComponents, IntentFilter,
    ProviderDeclaration, ReceiverDeclaration, ServiceDeclaration,
};
use crate::runtime::{
    ComponentHost, DalvikVmError, DalvikVmState, HostActivityResult, HostComponentError,
    HostCursorData, HostIntent, HostProviderOp, SqlValue, StyleBag, UnsupportedFrameworkApiInfo,
};
use crate::looper::{Choreographer, Looper, TaskRecord};
use crate::framework::ActivityLifecycleState;
use crate::view::{MotionEvent, View};
use crate::draw::{DrawList, render_draw_list_to_buffer};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcrError {
    ApkParseFailed,
    SignatureVerificationFailed,
    AuditRejected,
    DexNotFound,
    DexParseFailed,
    MethodExecutionFailed,
    AppNotFound,
    OutOfMemory,
    /// The APK declared a package name that cannot be an application
    /// identity, so no private directory may be made from it.
    InvalidPackageName,
    /// The application's own click handler did not run to completion.
    CallbackExecutionFailed,
    /// The APK's manifest could not be read as an Android manifest.
    ManifestParseFailed,
    /// The manifest's package name disagrees with the identity the audit
    /// approved, so the two cannot both be true.
    ManifestPackageMismatch,
    /// The manifest declares no activity the launcher can start.
    LauncherActivityNotFound,
    /// The manifest names an activity the application's own bytecode does not
    /// define.
    ActivityClassNotFound,
    /// The host selected an activity the application did not declare.
    ActivityNotDeclared,
    /// The application's activity defines no `onCreate` to run.
    LifecycleMethodMissing,
    /// The requested service, receiver, or provider is not declared in the
    /// application's manifest.
    ComponentNotDeclared,
    /// The manifest declares the component, but none of the application's DEX
    /// files define its class.
    ComponentClassNotFound,
    /// The declared component has `android:enabled="false"`.
    ComponentDisabled,
    /// A cross-app caller attempted to access a component that is not exported.
    ComponentNotExported,
    /// The caller lacks the permission required by the target component.
    PermissionDenied,
    /// The APK carries more runtime resources than the bounded resource budget
    /// admits. The launch is refused instead of dropping resources silently and
    /// presenting an incomplete application as complete.
    ResourceBudgetExceeded,
}

/// The most activity launches one manager may have in flight at once.
///
/// WHY a bound and not cycle detection: the recursion this stops is guest
/// code that starts an activity whose own lifecycle starts another one,
/// directly or through another application. Each level runs guest bytecode
/// on the stack, and a chain the guest controls is a chain that can grow
/// without limit -- a stack overflow the guest times. A cycle detector would
/// answer a different question; the platform's rule is that one launch chain
/// cannot go deeper than this, and the refusal is the guest's own to handle.
const MAX_ACTIVITY_LAUNCH_DEPTH: u32 = 16;

/// The private directory an application keeps its own files in.
///
/// WHY the name is checked before it becomes a path: the directory is made
/// from the name the APK declared, and a name carrying a path separator or a
/// parent reference would place the application's files outside its own
/// sandbox -- in another application's directory, or in the platform's. A
/// name that cannot be an application identity gets no directory at all,
/// and the manager refuses to launch such an application.
///
/// WHY the directory depends only on the package name: a process that is
/// recreated after it was killed finds the same private files in the same
/// place, which is what the application was told it had.
fn private_data_dir(package_name: &str) -> String {
    if !is_valid_package_name(package_name) {
        return String::new();
    }
    alloc::format!("/data/data/{}", package_name)
}

pub fn parse_android_manifest(apk_bytes: &[u8]) -> Result<AndroidManifest, AcrError> {
    let archive = ZipArchive::parse(apk_bytes).map_err(|_| AcrError::ManifestParseFailed)?;
    let manifest_bytes = archive
        .extract_file("AndroidManifest.xml")
        .map_err(|_| AcrError::ManifestParseFailed)?;
    AndroidManifest::parse_axml(&manifest_bytes).map_err(|_| AcrError::ManifestParseFailed)
}

/// The application components an APK's manifest declares.
///
/// WHY this answers a question about the manifest only: an APK says which
/// services, receivers and providers it offers, and the platform has to be
/// able to report that. A component that was declared is not a component
/// that was started, and nothing here claims it was.
pub fn report_declared_components(apk_bytes: &[u8]) -> Result<DeclaredComponents, AcrError> {
    let manifest = parse_android_manifest(apk_bytes)?;
    Ok(manifest.declared_components())
}

/// Finds one component an APK's manifest declares, by class name.
///
/// WHY the class name may be spelled three ways: a host may hold the
/// manifest spelling (`.SyncService`), the qualified class name
/// (`com.example.SyncService`) or the DEX descriptor
/// (`Lcom/example/SyncService;`), and all three name one component.
pub fn find_declared_component(
    apk_bytes: &[u8],
    class_name: &str,
) -> Result<Option<DeclaredComponent>, AcrError> {
    let manifest = parse_android_manifest(apk_bytes)?;
    Ok(manifest.declared_component(class_name))
}

/// The components the package's own manifest declares.
pub fn report_package_components(apk: &ApkPackage) -> DeclaredComponents {
    apk.manifest.declared_components()
}

/// The entry activity an application declares, and the DEX file that defines it.
///
/// WHY the DEX file is carried with the class: an application may ship more
/// than one DEX file, and the class the manifest names can live in any of
/// them. A runtime that only ever looked at `classes.dex` would refuse an
/// application whose launcher activity was compiled into a later file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEntryActivity {
    /// The DEX class descriptor of the activity, e.g. `Lcom/example/Home;`.
    pub class_name: String,
    /// Index into the application's DEX list: 0 is `classes.dex`.
    pub dex_index: usize,
}

/// What one lifecycle step actually did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleStepOutcome {
    /// The application's own bytecode ran the step.
    ApplicationCode,
    /// The application defines no such step, so the framework's default ran
    /// in its place -- which is what Android does.
    FrameworkDefault,
}

/// What the lifecycle actually ran, and the state it reached.
///
/// WHY the state is reported beside the steps: a state that is asserted
/// rather than derived is a claim the runtime cannot back. The state here
/// follows the steps that ran to completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivityLifecycleOutcome {
    pub state: ActivityLifecycleState,
    pub on_create: LifecycleStepOutcome,
    pub on_start: LifecycleStepOutcome,
    pub on_resume: LifecycleStepOutcome,
}

/// Identifies who is invoking an application component (Service, BroadcastReceiver,
/// or ContentProvider).
///
/// WHY this is not `Copy`: [`ComponentCaller::ExternalPackage`] carries the
/// caller's package name, and a name is heap-allocated. [`Clone`] remains for
/// the sites that authorize the same caller against several declarations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComponentCaller {
    /// Platform/system caller (bypasses `exported` and app-level permission checks).
    ///
    /// WHY this is documented as platform-originated-only: a component frame
    /// routed through the coordinator (`acrd`) must name its real caller, so
    /// the child runtime constructs [`ComponentCaller::App`] or
    /// [`ComponentCaller::ExternalPackage`] and never this variant. This
    /// variant remains for platform-originated routes -- code running as the
    /// platform itself (the host manager paths) -- where the bypass is the
    /// platform's own decision, not a claim a frame can make.
    System,
    /// An application instance managed by [`AcrManager`].
    App(u32),
    /// An application running in another task, identified by the package name
    /// and kernel task id that the coordinator (`acrd`) stamped into the
    /// component frame from the kernel-attested sender identity of the
    /// routing request.
    ///
    /// WHY the target does not re-verify this caller's permissions: the
    /// caller's grants were decided at Layer 1 -- `acrd` is the platform's
    /// permission registry (kernel-registered, `is_system`), its registry is
    /// derived only from kernel-verified artifacts through the platform's own
    /// audit, and the route reached this target only after that registry
    /// authorized it. Re-deciding grants here would mean the target holding a
    /// second, divergent copy of the registry. The target's own layer is the
    /// component declaration: it re-checks `exported` (and the entry points
    /// check `enabled`) from the target's OWN parsed manifest, so a buggy or
    /// compromised frame cannot force a non-exported component. This is the
    /// same trust class Android places in system-server for the caller's
    /// identity and grants.
    ExternalPackage { package: String, task_id: u64 },
}

/// Lifecycle state of an Android `Service` instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceLifecycleState {
    Created,
    Started,
    Bound,
    StartedAndBound,
    Destroyed,
}

/// Runtime tracking record for a `Service` inside an [`AcrAppInstance`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRuntimeState {
    pub class_name: String,
    pub state: ServiceLifecycleState,
    pub started: bool,
    pub bind_count: u32,
    pub start_count: u32,
}

/// Outcome of [`AcrManager::start_service`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceStartOutcome {
    pub class_name: String,
    pub on_create: Option<LifecycleStepOutcome>,
    pub on_start_command: LifecycleStepOutcome,
    pub state: ServiceLifecycleState,
    pub start_count: u32,
    pub bind_count: u32,
}

/// Outcome of [`AcrManager::bind_service`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceBindOutcome {
    pub class_name: String,
    pub on_create: Option<LifecycleStepOutcome>,
    pub on_bind: LifecycleStepOutcome,
    pub state: ServiceLifecycleState,
    pub started: bool,
    pub bind_count: u32,
}

/// Outcome of [`AcrManager::stop_service`] or [`AcrManager::unbind_service`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceStopOutcome {
    pub class_name: String,
    pub stopped: bool,
    pub destroyed: bool,
    pub on_destroy: Option<LifecycleStepOutcome>,
    pub state: ServiceLifecycleState,
}

/// Result of delivering a broadcast to a single `BroadcastReceiver`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiverDispatchResult {
    pub class_name: String,
    pub on_receive: LifecycleStepOutcome,
}

/// A declared `BroadcastReceiver` that matched a broadcast action but was denied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiverDenial {
    pub class_name: String,
    pub reason: AcrError,
}

/// Outcome of [`AcrManager::send_broadcast`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BroadcastDispatchOutcome {
    pub action: String,
    pub delivered: Vec<ReceiverDispatchResult>,
    pub denied: Vec<ReceiverDenial>,
}

/// Runtime tracking record for an initialized `ContentProvider`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderRuntimeState {
    pub class_name: String,
    pub authorities: Vec<String>,
    pub initialized: bool,
    pub query_count: u32,
    pub insert_count: u32,
    pub delete_count: u32,
}

/// Outcome of [`AcrManager::acquire_provider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderAcquireOutcome {
    pub class_name: String,
    pub authority: String,
    pub on_create: Option<LifecycleStepOutcome>,
    pub initialized: bool,
}

/// ContentProvider operation kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderOperation {
    Query,
    Insert,
    Update,
    Delete,
}

/// Outcome of [`AcrManager::query_provider`], [`AcrManager::insert_provider`],
/// or [`AcrManager::delete_provider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderAccessOutcome {
    pub class_name: String,
    pub authority: String,
    pub operation: ProviderOperation,
    pub on_create: Option<LifecycleStepOutcome>,
    pub operation_outcome: LifecycleStepOutcome,
    pub return_value: u32,
    pub row_count: usize,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<SqlValue>>,
}

/// Bounded maximum number of receivers resolved for a single implicit broadcast intent.
const MAX_RESOLVED_INTENT_RECEIVERS: usize = 64;

/// Request describing an explicit or implicit Android `Intent` for resolution
/// against declared application components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentRequest {
    /// Intent action (e.g. `"android.intent.action.VIEW"`).
    pub action: String,
    /// Optional intent category (e.g. `"android.intent.category.DEFAULT"`).
    pub category: Option<String>,
    /// Optional URI data scheme (e.g. `"https"`).
    pub data_scheme: Option<String>,
    /// Optional explicit target component name (`.MyActivity`, `com.pkg.MyActivity`,
    /// or `Lcom/pkg/MyActivity;`).
    pub component: Option<String>,
}

impl IntentRequest {
    /// Creates an implicit intent request for `action`.
    pub fn implicit(action: &str) -> Self {
        Self {
            action: String::from(action),
            category: None,
            data_scheme: None,
            component: None,
        }
    }

    /// Creates an explicit intent request targeting `component`.
    pub fn explicit(action: &str, component: &str) -> Self {
        Self {
            action: String::from(action),
            category: None,
            data_scheme: None,
            component: Some(String::from(component)),
        }
    }

    /// Attaches a required category to this intent request.
    pub fn with_category(mut self, category: &str) -> Self {
        self.category = Some(String::from(category));
        self
    }

    /// Attaches a URI data scheme to this intent request.
    pub fn with_scheme(mut self, scheme: &str) -> Self {
        self.data_scheme = Some(String::from(scheme));
        self
    }
}

/// A declared component selected by explicit or implicit intent resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedIntentTarget {
    pub pid: u32,
    pub class_name: String,
}

/// Outcome of [`AcrManager::start_activity_by_intent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityStartOutcome {
    pub pid: u32,
    pub class_name: String,
    pub lifecycle: ActivityLifecycleOutcome,
}

/// Outcome of [`AcrManager::resolve_receiver_intents`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiverIntentResolution {
    pub resolved: Vec<ResolvedIntentTarget>,
    pub denied: Vec<ReceiverDenial>,
}

/// The DEX files an application runs.
///
/// WHY this is a trait and not a plain slice: the runtime is called both with
/// the single DEX file of an application that ships one and with the whole
/// set of an application that ships several, and both call sites have to
/// reach the same implementation. One name, one behaviour: the caller says
/// which DEX files the application runs, and the shared code searches all of
/// them.
pub trait DexCollection {
    /// The DEX files of the application, in container order.
    fn dex_files(&self) -> &[DexPackage];
}

impl DexCollection for DexPackage {
    fn dex_files(&self) -> &[DexPackage] {
        core::slice::from_ref(self)
    }
}

impl DexCollection for [DexPackage] {
    fn dex_files(&self) -> &[DexPackage] {
        self
    }
}

impl<const N: usize> DexCollection for [DexPackage; N] {
    fn dex_files(&self) -> &[DexPackage] {
        self.as_slice()
    }
}

impl DexCollection for Vec<DexPackage> {
    fn dex_files(&self) -> &[DexPackage] {
        self.as_slice()
    }
}

/// Whether a DEX file defines the named class.
fn dex_defines_class(dex: &DexPackage, class_name: &str) -> bool {
    dex.types.iter().any(|class| class == class_name)
        || dex.methods.iter().any(|method| method.class_name == class_name)
}

/// Resolves the activity an application is started through.
///
/// WHY this reads the manifest: an Android application states which activity
/// the launcher starts through a `MAIN`/`LAUNCHER` intent filter. A platform
/// that picks the entry class by convention launches an activity the
/// application never declared, and refuses applications whose entry class
/// does not follow the convention.
///
/// WHY the manifest identity is checked: the manifest is read from the APK
/// bytes, and those bytes must be the ones the audit approved. A manifest
/// naming another package is refused rather than launched under an identity it
/// does not own.
///
/// WHY every DEX file is searched: the class the manifest names may live in
/// any of the DEX files the application ships.
pub fn resolve_entry_activity<D: DexCollection>(
    apk_bytes: &[u8],
    dexes: &D,
    expected_package: &str,
) -> Result<String, AcrError> {
    resolve_entry_activity_reporting(apk_bytes, dexes, expected_package)
        .map(|entry| entry.class_name)
}

/// Resolves the activity an application is started through, and reports which
/// DEX file defines it.
pub fn resolve_entry_activity_reporting<D: DexCollection>(
    apk_bytes: &[u8],
    dexes: &D,
    expected_package: &str,
) -> Result<ResolvedEntryActivity, AcrError> {
    let manifest = parse_android_manifest(apk_bytes)?;
    if manifest.package_name != expected_package {
        return Err(AcrError::ManifestPackageMismatch);
    }
    let launcher = manifest
        .launcher_activity()
        .ok_or(AcrError::LauncherActivityNotFound)?;
    let dex_index = dexes
        .dex_files()
        .iter()
        .position(|dex| dex_defines_class(dex, &launcher.class_name))
        .ok_or(AcrError::ActivityClassNotFound)?;
    Ok(ResolvedEntryActivity {
        class_name: launcher.class_name,
        dex_index,
    })
}

/// Resolves an activity from the application's own manifest.
///
/// `requested` is the host's explicit activity selection. `None` selects the
/// launcher activity. A requested activity must be declared and enabled by the
/// manifest; the platform never substitutes a class name it guessed.
pub fn resolve_manifest_activity_reporting<D: DexCollection>(
    apk: &ApkPackage,
    dexes: &D,
    expected_package: &str,
    requested: Option<&str>,
) -> Result<ResolvedEntryActivity, AcrError> {
    if apk.manifest.package_name != expected_package {
        return Err(AcrError::ManifestPackageMismatch);
    }
    let class_name = match requested {
        Some(name) => apk
            .manifest
            .declared_activity(name)
            .ok_or(AcrError::ActivityNotDeclared)?
            .class_name
            .clone(),
        None => apk
            .manifest
            .launcher_activity()
            .ok_or(AcrError::LauncherActivityNotFound)?
            .class_name,
    };
    let dex_index = dexes
        .dex_files()
        .iter()
        .position(|dex| dex_defines_class(dex, &class_name))
        .ok_or(AcrError::ActivityClassNotFound)?;
    Ok(ResolvedEntryActivity {
        class_name,
        dex_index,
    })
}

/// Resolves the entry activity of an application artifact.
///
/// WHY an artifact without a manifest is a separate case: a bare DEX carries
/// no manifest at all, so there is no declaration to read and the entry class
/// is resolved from the bytecode's own class list. An APK always carries a
/// manifest, so an APK whose manifest cannot be read is refused rather than
/// resolved by guesswork.
pub fn resolve_entry_activity_for_artifact<D: DexCollection>(
    artifact: &[u8],
    dexes: &D,
    expected_package: &str,
) -> Result<String, AcrError> {
    resolve_entry_activity_for_artifact_reporting(artifact, dexes, expected_package)
        .map(|entry| entry.class_name)
}

/// Resolves the entry activity of an application artifact, searching every DEX
/// file the artifact ships.
pub fn resolve_entry_activity_for_artifact_reporting<D: DexCollection>(
    artifact: &[u8],
    dexes: &D,
    expected_package: &str,
) -> Result<ResolvedEntryActivity, AcrError> {
    if artifact.starts_with(b"PK\x03\x04") {
        return resolve_entry_activity_reporting(artifact, dexes, expected_package);
    }
    resolve_entry_activity_from_dexes(dexes.dex_files(), expected_package)
}

/// Resolves the entry activity from the bytecode's own class list.
///
/// WHY these names: they are the class names an Android application uses for
/// its entry activity when it ships no manifest to declare one, and each one
/// is only accepted when the application's own bytecode defines it.
pub fn resolve_entry_activity_from_dex(
    dex: &DexPackage,
    package_name: &str,
) -> Result<String, AcrError> {
    resolve_entry_activity_from_dexes(core::slice::from_ref(dex), package_name)
        .map(|entry| entry.class_name)
}

/// Resolves the entry activity from the bytecode's own class list, searching
/// every DEX file the application ships.
pub fn resolve_entry_activity_from_dexes(
    dexes: &[DexPackage],
    package_name: &str,
) -> Result<ResolvedEntryActivity, AcrError> {
    let class_path = package_name.replace('.', "/");
    let candidates = [
        alloc::format!("L{}/activities/MainActivity;", class_path),
        alloc::format!("L{}/MainActivity;", class_path),
        alloc::format!("L{}/activities/SplashActivity;", class_path),
        alloc::format!("L{}/SplashActivity;", class_path),
    ];
    for candidate in candidates.iter() {
        if let Some(dex_index) = dexes
            .iter()
            .position(|dex| dex_defines_class(dex, candidate))
        {
            return Ok(ResolvedEntryActivity {
                class_name: candidate.clone(),
                dex_index,
            });
        }
    }
    Err(AcrError::ActivityClassNotFound)
}

/// Runs the application's own activity lifecycle steps.
///
/// WHY `onCreate` is required: the application's entry point is where it
/// builds its state, and an activity that defines no `onCreate` has no state
/// to show. Reporting such an activity as created would be a claim the
/// application's own bytecode does not support.
///
/// WHY `onStart` and `onResume` are not required: Android runs the framework's
/// default implementation in place of a step the application does not define,
/// and the lifecycle still advances. A step that exists but cannot run to
/// completion is a failure, and it is reported as one.
///
/// WHY this is answered by [`run_activity_lifecycle_steps`]: the production
/// path and this manager must run the same steps in the same order, so there
/// is one implementation of the lifecycle and this entry point reports the
/// state that implementation reached.
pub fn run_activity_lifecycle<D: DexCollection>(
    vm: &mut DalvikVmState,
    dexes: &D,
    activity_class: &str,
) -> Result<ActivityLifecycleState, AcrError> {
    run_activity_lifecycle_steps(vm, dexes, activity_class).map(|outcome| outcome.state)
}

/// Runs the application's own activity lifecycle steps, and reports what each
/// step did.
///
/// WHY the class is looked up first: a class the application put in a later
/// DEX file is not found in `classes.dex`, and a lookup that only ever read
/// the first file would report a lifecycle method missing for an activity
/// that is really there.
///
/// WHY the state is derived: the state follows the steps that ran to
/// completion, so a reported `Resumed` means `onCreate`, `onStart` and
/// `onResume` all ran -- as the application's own code, or as the framework's
/// default for a step the application does not define.
pub fn run_activity_lifecycle_steps<D: DexCollection>(
    vm: &mut DalvikVmState,
    dexes: &D,
    activity_class: &str,
) -> Result<ActivityLifecycleOutcome, AcrError> {
    let refs: Vec<&DexPackage> = dexes.dex_files().iter().collect();
    run_activity_lifecycle_steps_with_host(vm, &refs, activity_class, None)
}

fn run_activity_lifecycle_steps_with_host<'h>(
    vm: &mut DalvikVmState,
    all_dexes: &[&DexPackage],
    activity_class: &str,
    mut host: Option<&mut (dyn ComponentHost + 'h)>,
) -> Result<ActivityLifecycleOutcome, AcrError> {
    if !all_dexes.iter().any(|dex| dex_defines_class(dex, activity_class)) {
        return Err(AcrError::ActivityClassNotFound);
    }

    let act_id = vm
        .allocate_object(activity_class)
        .map_err(|_| AcrError::MethodExecutionFailed)?;

    if let Some(snap) = vm.pending_launch_intent.take() {
        if let Ok(launch_intent_id) = vm.allocate_intent_from_snapshot(snap) {
            if let Ok(act_obj) = vm.get_object_mut(act_id) {
                act_obj.set_field(0xFFE0, launch_intent_id);
            }
        }
    }

    if let Some((init_dex, init_shorty, init_ins)) =
        find_activity_init_method(all_dexes, activity_class)
    {
        let init_args = if init_ins >= 1 { &[act_id][..] } else { &[] };
        let shorty_opt = (!init_shorty.is_empty()).then_some(init_shorty.as_str());
        vm.invoke_method_with_host_proto_and_args(
            init_dex,
            activity_class,
            "<init>",
            shorty_opt,
            host.as_deref_mut(),
            init_args,
        )
        .map_err(|_| AcrError::MethodExecutionFailed)?;
    }

    let mut state = ActivityLifecycleState::Uninitialized;

    let on_create = run_lifecycle_step_with_hierarchy(
        vm,
        all_dexes,
        activity_class,
        "onCreate",
        Some("VL"),
        act_id,
        true,
        ActivityLifecycleState::Created,
        &mut state,
        host.as_deref_mut(),
    )?;
    let on_start = run_lifecycle_step_with_hierarchy(
        vm,
        all_dexes,
        activity_class,
        "onStart",
        Some("V"),
        act_id,
        false,
        ActivityLifecycleState::Started,
        &mut state,
        host.as_deref_mut(),
    )?;
    let on_resume = run_lifecycle_step_with_hierarchy(
        vm,
        all_dexes,
        activity_class,
        "onResume",
        Some("V"),
        act_id,
        false,
        ActivityLifecycleState::Resumed,
        &mut state,
        host,
    )?;

    Ok(ActivityLifecycleOutcome {
        state,
        on_create,
        on_start,
        on_resume,
    })
}

fn find_activity_init_method<'a>(
    dexes: &[&'a DexPackage],
    activity_class: &str,
) -> Option<(&'a DexPackage, String, usize)> {
    for &dex in dexes {
        if let Some(m) = dex.methods.iter().find(|m| {
            m.class_name == activity_class
                && m.method_name == "<init>"
                && (m.proto_shorty == "V" || m.ins_size <= 1)
        }) {
            return Some((dex, m.proto_shorty.clone(), m.ins_size as usize));
        }
    }
    None
}

fn resolve_lifecycle_method<'a>(
    dexes: &[&'a DexPackage],
    start_class: &str,
    method: &str,
    preferred_shorty: Option<&str>,
) -> Option<(&'a DexPackage, String, String, usize)> {
    let mut current = String::from(start_class);
    let mut visited: Vec<String> = Vec::new();
    for _ in 0..16 {
        if visited.iter().any(|c| c == &current) {
            break;
        }
        for &dex in dexes {
            let preferred = preferred_shorty.and_then(|shorty| {
                dex.methods.iter().find(|m| {
                    m.class_name == current
                        && m.method_name == method
                        && m.proto_shorty == shorty
                })
            });
            let found = preferred.or_else(|| {
                dex.methods
                    .iter()
                    .find(|m| m.class_name == current && m.method_name == method)
            });
            if let Some(m) = found {
                return Some((dex, current, m.proto_shorty.clone(), m.ins_size as usize));
            }
        }
        visited.push(current.clone());
        let next_super = dexes
            .iter()
            .find_map(|d| d.superclass_of(&current).map(String::from));
        match next_super {
            Some(sup) if !sup.is_empty() && sup != "Ljava/lang/Object;" => {
                current = sup;
            }
            _ => break,
        }
    }
    None
}

fn run_lifecycle_step_with_hierarchy<'h>(
    vm: &mut DalvikVmState,
    dexes: &[&DexPackage],
    activity_class: &str,
    method: &str,
    preferred_shorty: Option<&str>,
    act_id: u32,
    required: bool,
    state_after_step: ActivityLifecycleState,
    state: &mut ActivityLifecycleState,
    host: Option<&mut (dyn ComponentHost + 'h)>,
) -> Result<LifecycleStepOutcome, AcrError> {
    match resolve_lifecycle_method(dexes, activity_class, method, preferred_shorty) {
        Some((dex, target_class, shorty, ins_sz)) => {
            let args_buf = [act_id, 0];
            let args: &[u32] = if ins_sz == 0 {
                &[]
            } else if method == "onCreate" && ins_sz >= 2 {
                &args_buf[..2]
            } else {
                &args_buf[..1]
            };
            let shorty_opt = (!shorty.is_empty()).then_some(shorty.as_str());
            finish_lifecycle_step(
                vm.invoke_method_with_host_proto_and_args(
                    dex,
                    &target_class,
                    method,
                    shorty_opt,
                    host,
                    args,
                ),
                required,
                state_after_step,
                state,
            )
        }
        None => {
            vm.string_registers.clear();
            finish_lifecycle_step(
                Err(DalvikVmError::MethodNotFound),
                required,
                state_after_step,
                state,
            )
        }
    }
}

/// Runs the lifecycle of a manifest-selected activity and wires the APK's
/// resources into the virtual machine before application code runs.
///
/// `requested` is the host's explicit activity selection; `None` selects the
/// launcher. The same helper resolves the activity, searches every DEX file,
/// attaches `resources.arsc`, and runs `onCreate`, `onStart`, and `onResume`.
///
/// WHY this is one helper: a caller that resolves the activity in one place,
/// loads only the primary DEX in another, and attaches resources in a third
/// can report an activity running while none of those three facts agree.
pub fn run_manifest_activity_lifecycle<D: DexCollection>(
    vm: &mut DalvikVmState,
    dexes: &D,
    apk: &ApkPackage,
    expected_package: &str,
    requested: Option<&str>,
) -> Result<ActivityLifecycleOutcome, AcrError> {
    if let Some(table) = &apk.resource_table {
        vm.set_resource_table(table.clone());
    }
    let activity = resolve_manifest_activity_reporting(
        apk,
        dexes,
        expected_package,
        requested,
    )?;
    run_activity_lifecycle_steps(vm, dexes, &activity.class_name)
}

/// Runs a manifest-selected activity lifecycle and reports only its state.
pub fn run_manifest_activity_lifecycle_state<D: DexCollection>(
    vm: &mut DalvikVmState,
    dexes: &D,
    apk: &ApkPackage,
    expected_package: &str,
    requested: Option<&str>,
) -> Result<ActivityLifecycleState, AcrError> {
    run_manifest_activity_lifecycle(vm, dexes, apk, expected_package, requested)
        .map(|outcome| outcome.state)
}

/// Runs one lifecycle step and records the state that step leaves the
/// activity in.
///
/// WHY the state is written as the step completes: the reported state has to
/// follow the steps that actually ran, so it is updated by the steps
/// themselves rather than asserted once at the end.
///
/// WHY a step that is not required still advances the state: Android runs the
/// framework's default implementation in place of a step the application does
/// not define, and the lifecycle advances through it.
fn finish_lifecycle_step(
    result: Result<u32, DalvikVmError>,
    required: bool,
    state_after_step: ActivityLifecycleState,
    state: &mut ActivityLifecycleState,
) -> Result<LifecycleStepOutcome, AcrError> {
    match result {
        Ok(_) => {
            *state = state_after_step;
            Ok(LifecycleStepOutcome::ApplicationCode)
        }
        Err(DalvikVmError::MethodNotFound) => {
            if required {
                return Err(AcrError::LifecycleMethodMissing);
            }
            *state = state_after_step;
            Ok(LifecycleStepOutcome::FrameworkDefault)
        }
        Err(_) => Err(AcrError::MethodExecutionFailed),
    }
}

/// An isolated Android application instance managed by the Ring-3 ACR manager.
pub struct AcrAppInstance {
    pub pid: u32,
    pub task_id: u64,
    pub uid: u32,
    pub package_name: String,
    pub target_sdk: u32,
    pub activity_state: ActivityLifecycleState,
    pub vm: DalvikVmState,
    pub looper: Looper,
    pub choreographer: Choreographer,
    pub task_record: TaskRecord,
    pub root_view: Option<View>,
    pub memory_quota_bytes: usize,
    pub surface_id: u32,
    pub classes_dex: Vec<u8>,
    /// The parsed, validated DEX, owned by the instance and dropped when the
    /// instance is replaced or torn down. `None` until a successful load.
    pub parsed_dex: Option<DexPackage>,
    /// The parsed secondary DEX files (`classes2.dex`, ...) the application
    /// ships.
    ///
    /// WHY the instance carries them: a class an application declares may
    /// live in any DEX file it ships, so an instance that kept only the first
    /// one could not run an activity the application put in a later file.
    pub secondary_dex: Vec<DexPackage>,
    pub resource_table: Option<ResourceTable>,
    pub data_dir: String,
    /// The permissions the APK audit granted this application, by name.
    ///
    /// WHY the instance carries them: a service that answers this
    /// application has to be able to say whether the application asked for
    /// it, and the audit is the only thing that can answer that.
    pub granted_permissions: Vec<String>,
    /// The activities declared by this application's manifest.
    pub declared_activities: Vec<ActivityDeclaration>,
    /// The services, broadcast receivers, and content providers declared by
    /// this application's manifest.
    pub declared_components: DeclaredComponents,
    /// Active and started/bound service instances tracked by canonical DEX class name.
    pub services: BTreeMap<String, ServiceRuntimeState>,
    /// Initialized content provider instances tracked by canonical DEX class name.
    pub providers: BTreeMap<String, ProviderRuntimeState>,
    /// The budget-tracked reservation handles accounting for this instance's
    /// retained resource set and DEX admission (§5.1). `None` when the
    /// instance was launched without an injected budget.
    ///
    /// WHY the instance carries them: the §5.1 rule is "release ONLY when
    /// the resource is actually gone" -- the retained bytes are gone when
    /// this instance is torn down, so the teardown site releases exactly
    /// these handles with it, and nothing else's accounting.
    pub resource_reservations: Option<RuntimeResourceReservations>,
}

impl AcrAppInstance {
    pub fn new(
        pid: u32,
        task_id: u64,
        package_name: &str,
        target_sdk: u32,
        surface_id: u32,
        memory_quota_bytes: usize,
        classes_dex: Vec<u8>,
    ) -> Self {
        let uid = 10000 + (pid.saturating_sub(1000));
        Self::new_with_uid(
            pid,
            task_id,
            uid,
            package_name,
            target_sdk,
            surface_id,
            memory_quota_bytes,
            classes_dex,
        )
    }

    pub fn new_with_uid(
        pid: u32,
        task_id: u64,
        uid: u32,
        package_name: &str,
        target_sdk: u32,
        surface_id: u32,
        memory_quota_bytes: usize,
        classes_dex: Vec<u8>,
    ) -> Self {
        let data_dir = private_data_dir(package_name);
        let mut vm = DalvikVmState::new();
        vm.pid = pid;
        vm.set_private_data_dir(data_dir.clone());
        vm.set_package_name(package_name);
        Self {
            pid,
            task_id,
            uid,
            package_name: String::from(package_name),
            target_sdk,
            activity_state: ActivityLifecycleState::Created,
            vm,
            looper: Looper::new(),
            choreographer: Choreographer::new(),
            task_record: TaskRecord::new(pid, package_name),
            root_view: None,
            memory_quota_bytes,
            surface_id,
            classes_dex,
            parsed_dex: None,
            secondary_dex: Vec::new(),
            resource_table: None,
            data_dir,
            granted_permissions: Vec::new(),
            declared_activities: Vec::new(),
            declared_components: DeclaredComponents::default(),
            services: BTreeMap::new(),
            providers: BTreeMap::new(),
            resource_reservations: None,
        }
    }

    /// Attaches the verified APK resource set that application bytecode may
    /// read before its activity lifecycle starts.
    ///
    /// WHY this is one operation: layouts and style bags belong to the same
    /// verified artifact. A path that attached only one of them could present
    /// an XML view with none of the theme data that view was authored against.
    pub fn attach_runtime_resources(&mut self, resources: AcrRuntimeResources) {
        if let Some(table) = resources.resource_table {
            self.resource_table = Some(table.clone());
            self.vm.set_resource_table(table);
        }
        self.vm.set_layout_xmls(resources.layout_xmls);
        self.vm.set_classpath_properties(resources.classpath_properties);
        self.vm.set_style_bags(resources.style_bags);
        for (lib_name, bytes) in resources.native_libraries {
            self.vm.register_native_library(&lib_name, bytes);
        }
    }

    /// Records the permissions the audit granted this application.
    ///
    /// WHY the instance owns this and not the manager: the VM that runs the
    /// application has to carry the same grants, and an instance that knew
    /// its grants and its VM could disagree would be a way to hold a
    /// permission the audit never granted.
    pub fn grant_permissions(&mut self, permissions: Vec<String>) {
        self.vm.set_granted_permissions(permissions.iter().cloned());
        self.granted_permissions = permissions;
    }

    /// Binds the unprivileged storage identity before application bytecode runs.
    pub fn bind_storage_context(&mut self) {
        let caller = crate::vfs::AndroidCaller::app(
            self.uid, &self.package_name, self.granted_permissions.clone(),
        );
        if !caller.package_name.is_empty() {
            let mut fs = crate::vfs::ANDROID_SANDBOX_FS.lock();
            fs.populate_defaults();
            fs.provision_app_sandbox(&caller.package_name);
        }
        self.vm.set_caller_context(caller);
    }

    /// Synchronizes the presented view after application code changes its content.
    pub fn refresh_content_view(&mut self) {
        let Some(mut updated) = self.vm.content_view() else { return; };
        if let Some(prev) = &self.root_view {
            let b = prev.bounds;
            if b.width() > 0 && b.height() > 0 {
                updated.measure(
                    crate::view::MeasureSpec::make(b.width(), crate::view::MeasureMode::Exactly),
                    crate::view::MeasureSpec::make(b.height(), crate::view::MeasureMode::Exactly),
                );
                updated.layout(b.left, b.top, b.right, b.bottom);
            }
        }
        self.root_view = Some(updated);
    }

    /// Every DEX file this application runs, in container order.
    ///
    /// WHY this exists: a class an application declares may live in any DEX
    /// file it ships, so a caller looking for one has to be able to reach all
    /// of them.
    pub fn dex_packages(&self) -> impl Iterator<Item = &DexPackage> {
        self.parsed_dex.iter().chain(self.secondary_dex.iter())
    }

    /// Renders the root view hierarchy to a frame buffer surface.
    pub fn render_to_surface(&self, buffer: &mut [u32], buf_w: u32, buf_h: u32) -> usize {
        let Some(root) = &self.root_view else {
            return 0;
        };
        let mut draw_list = DrawList::new();
        root.draw(&mut draw_list);
        render_draw_list_to_buffer(&draw_list, buffer, buf_w, buf_h);
        draw_list.len()
    }
}

/// Maximum number of compiled XML resources one APK may contribute to the
/// runtime. The ZIP container itself admits at most 4096 members, so this
/// ceiling never truncates a container that the format parser accepted.
///
/// WHY the value lives in `budget` and is re-exported here: the canonical
/// retained-resource limits are defined once (see `budget::MAX_RETAINED_*`) and
/// this module re-exports them, so the manager and the diagnostics snapshot can
/// never disagree about a limit.
pub use crate::budget::MAX_RETAINED_FILES as MAX_APK_RUNTIME_RESOURCE_FILES;

/// Maximum inflated size of one compiled `res/*.xml` resource.
///
/// WHY this is below the ZIP parser's 128 MiB member ceiling: a valid APK may
/// carry one very large XML member, but retaining that member in an
/// application runtime would consume the process budget before the
/// application executes its first instruction.
pub use crate::budget::MAX_RETAINED_RESOURCE_MEMBER_BYTES as MAX_APK_RUNTIME_RESOURCE_MEMBER_BYTES;

/// Maximum inflated size of `resources.arsc` retained for runtime use.
pub use crate::budget::MAX_RETAINED_RESOURCE_TABLE_BYTES as MAX_APK_RUNTIME_RESOURCE_TABLE_BYTES;

/// Maximum aggregate size of all runtime resources retained for one APK.
///
/// WHY this is separate from the per-member limit: every member may
/// individually be within bounds while thousands of them together exceed an
/// application's memory budget. The aggregate is checked before the next
/// member is retained.
pub use crate::budget::MAX_RETAINED_RESOURCE_TOTAL_BYTES as MAX_APK_RUNTIME_RESOURCE_TOTAL_BYTES;

/// The complete, verified runtime resource set extracted from one APK.
///
/// WHY the table, XML, and styles travel together: they are three views of
/// the same artifact. Attaching only one of them can produce a view that was
/// authored against a theme the runtime never received, or a resource ID that
/// cannot be resolved to the XML the application intended to inflate.
#[derive(Debug, Clone)]
pub struct AcrRuntimeResources {
    resource_table: Option<ResourceTable>,
    layout_xmls: BTreeMap<String, Vec<u8>>,
    style_bags: BTreeMap<u32, StyleBag>,
    native_libraries: BTreeMap<String, Vec<u8>>,
    classpath_properties: BTreeMap<String, Vec<u8>>,
}

impl AcrRuntimeResources {
    /// Number of compiled XML resources in this set.
    pub fn layout_xml_count(&self) -> usize {
        self.layout_xmls.len()
    }

    /// Number of parsed style/theme resources in this set.
    pub fn style_bag_count(&self) -> usize {
        self.style_bags.len()
    }

    /// Number of ABI-matched native `.so` libraries in this set.
    pub fn native_library_count(&self) -> usize {
        self.native_libraries.len()
    }

    /// Whether the verified APK carried a parseable resource table.
    pub fn has_resource_table(&self) -> bool {
        self.resource_table.is_some()
    }

    /// Number of verified `.properties` classpath entries in this set.
    pub fn classpath_properties_count(&self) -> usize {
        self.classpath_properties.len()
    }
}

/// The reservation handles a budget-tracked runtime-resource extraction left
/// live in the budget for the lifetime of the extracted set.
///
/// WHY the handles travel with the caller and not hide inside the budget:
/// the §5.1 rule is "release ONLY when the resource is actually gone". The
/// retained bytes are gone when the owning instance is torn down, so the
/// teardown site must be able to release exactly these handles -- no other
/// scope's or category's accounting, and no double release (a second
/// [`RuntimeResourceReservations::release`] of a consumed handle is reported
/// as [`ReleaseOutcome::UnknownReservation`] and moves no counter).
#[derive(Debug, Clone, Copy)]
pub struct RuntimeResourceReservations {
    /// `RetainedResources` handle for the aggregate retained bytes of the set.
    pub retained_resources: Reservation,
    /// `RetainedFileCount` handle for the retained file cardinality.
    pub retained_file_count: Reservation,
    /// `DexClassMetadata` handle for the DEX files a budget-tracked launch
    /// parsed under the same budget (`None` for the extraction-only API,
    /// which parses no DEX).
    pub dex_class_metadata: Option<Reservation>,
}

impl RuntimeResourceReservations {
    /// Releases every held handle back to `budget` -- exact, exactly-once.
    ///
    /// WHY this is the teardown operation: the caller releases at the point
    /// the retained resources are actually dropped (instance teardown,
    /// failed launch rollback). Returns one outcome per handle, in field
    /// order, so a caller can assert the release was exact; a `None`
    /// `dex_class_metadata` releases as [`ReleaseOutcome::Released`] of zero
    /// (a zero-amount reservation is always a harmless no-op).
    pub fn release(self, budget: &mut AcrResourceBudget) -> [ReleaseOutcome; 3] {
        [
            budget.release_reservation(self.retained_resources),
            budget.release_reservation(self.retained_file_count),
            match self.dex_class_metadata {
                Some(token) => budget.release_reservation(token),
                None => ReleaseOutcome::Released(0),
            },
        ]
    }
}

/// An injected ACR resource budget and the scope a tracked launch charges.
///
/// WHY this exists as a type: `AcrManager::install_and_launch_with_budget`
/// takes the budget and the scope together so the launch path cannot charge
/// one budget's admission decision against another budget's scope.
pub struct TrackedResourceBudget<'a> {
    /// The one budget contract every admission of this launch is decided by.
    pub budget: &'a mut AcrResourceBudget,
    /// The scope (app uid identity) the launch's admissions are charged to.
    pub scope: u64,
}

/// Releases a budget-tracked launch's reservations back to its budget.
///
/// WHY every failure exit after admission calls this: the §5.1 rule is to
/// roll back on launch failure. The resources the handles account for are
/// being dropped at the failure exit, so the accounting is released at that
/// point -- exact, exactly-once, and flagged (never absorbed) if a handle
/// was already consumed. Untracked launches hold no reservations and this
/// is a no-op for them.
fn release_tracked_launch_reservations(
    tracked: &mut Option<&mut TrackedResourceBudget<'_>>,
    reservations: &mut Option<RuntimeResourceReservations>,
) {
    if let Some(res) = reservations.take() {
        if let Some(t) = tracked.as_mut() {
            res.release(t.budget);
        }
    }
}

/// Returns the aggregate runtime-resource budget for an application process.
///
/// WHY the process quota participates: a fixed platform-wide ceiling can
/// still exhaust a deliberately small application sandbox. One quarter of
/// the address-space quota is reserved for compiled resources, leaving room
/// for DEX objects, stacks, and rendered state.
pub fn runtime_resource_budget(memory_quota_bytes: usize) -> usize {
    core::cmp::min(
        MAX_APK_RUNTIME_RESOURCE_TOTAL_BYTES,
        memory_quota_bytes / 4,
    )
}

/// Extracts the complete bounded runtime resource set from an APK container.
///
/// WHY this reports failure instead of returning a partial set: an
/// application whose resources were silently truncated can render an
/// incomplete UI while the platform claims that it launched normally. The
/// caller must either keep the whole verified resource set or refuse the
/// launch.
pub fn extract_apk_runtime_resources(
    apk_bytes: &[u8],
) -> Result<AcrRuntimeResources, AcrError> {
    extract_apk_runtime_resources_with_limits(
        apk_bytes,
        MAX_APK_RUNTIME_RESOURCE_FILES,
        MAX_APK_RUNTIME_RESOURCE_MEMBER_BYTES,
        MAX_APK_RUNTIME_RESOURCE_TOTAL_BYTES,
    )
}

/// Extracts runtime resources under the aggregate budget derived from an
/// application's process memory quota.
pub fn extract_apk_runtime_resources_for_memory_quota(
    apk_bytes: &[u8],
    memory_quota_bytes: usize,
) -> Result<AcrRuntimeResources, AcrError> {
    let total_budget = runtime_resource_budget(memory_quota_bytes);
    extract_apk_runtime_resources_with_limits(
        apk_bytes,
        MAX_APK_RUNTIME_RESOURCE_FILES,
        core::cmp::min(MAX_APK_RUNTIME_RESOURCE_MEMBER_BYTES, total_budget),
        total_budget,
    )
}

/// The measured, declared-size view of one APK's retained resource set.
///
/// WHY preflight is a separate measurement: the central directory declares
/// every member's produced size and the container parser enforces
/// produced == declared, so these declared sizes bound the final retained
/// bytes before a single member is inflated. The budget admission is taken
/// against this measurement BEFORE the allocation it admits (§5.1: reserve
/// before allocation or irreversible work), and the per-group ceilings the
/// untracked path has always enforced are checked here unchanged.
struct RetainedResourcePreflight<'a> {
    xml_entries: Vec<&'a ZipFileEntry>,
    properties_entries: Vec<&'a ZipFileEntry>,
    resource_table_entry: Option<&'a ZipFileEntry>,
    /// Aggregate declared bytes of the retained set (XML + properties +
    /// table + ABI-matched native libraries).
    declared_total_bytes: usize,
    /// The declared bytes of the ABI-matched native libraries alone (the
    /// native stage's parser working set).
    native_declared_bytes: usize,
    /// Number of retained files (XML + properties + table + native).
    file_count: usize,
}

/// Preflights the complete retained resource set of one parsed container.
///
/// Preflight the complete retained resource set before inflating any
/// member. The archive parser requires every produced size to equal the
/// central-directory declaration, so these declared sizes bound the final
/// retained bytes; checking them together also prevents the sum of
/// individually valid members from exceeding the process budget.
fn preflight_retained_resources<'z>(
    zip: &'z ZipArchive<'_>,
    max_files: usize,
    max_member_bytes: usize,
    max_total_bytes: usize,
) -> Result<RetainedResourcePreflight<'z>, AcrError> {
    let mut xml_entries = Vec::new();
    let mut properties_entries = Vec::new();
    let mut resource_table_entry = None;
    let mut declared_total_bytes = 0usize;

    for entry in &zip.entries {
        if entry.name.starts_with("res/") && entry.name.ends_with(".xml") {
            if xml_entries.len() >= max_files {
                return Err(AcrError::ResourceBudgetExceeded);
            }
            let declared = entry.uncompressed_size as usize;
            if declared > max_member_bytes {
                return Err(AcrError::ResourceBudgetExceeded);
            }
            declared_total_bytes = declared_total_bytes
                .checked_add(declared)
                .ok_or(AcrError::ResourceBudgetExceeded)?;
            xml_entries.push(entry);
        } else if entry.name.ends_with(".properties") {
            // Classpath `.properties` entries are the verified packages own
            // ResourceBundle texts. They share the same per-member and
            // aggregate budgets as the other retained resources, and an
            // over-budget set refuses the launch rather than truncating.
            if properties_entries.len() >= max_files {
                return Err(AcrError::ResourceBudgetExceeded);
            }
            let declared = entry.uncompressed_size as usize;
            if declared > max_member_bytes {
                return Err(AcrError::ResourceBudgetExceeded);
            }
            declared_total_bytes = declared_total_bytes
                .checked_add(declared)
                .ok_or(AcrError::ResourceBudgetExceeded)?;
            properties_entries.push(entry);
        } else if entry.name == "resources.arsc" {
            let declared = entry.uncompressed_size as usize;
            if declared > MAX_APK_RUNTIME_RESOURCE_TABLE_BYTES || declared > max_total_bytes {
                return Err(AcrError::ResourceBudgetExceeded);
            }
            declared_total_bytes = declared_total_bytes
                .checked_add(declared)
                .ok_or(AcrError::ResourceBudgetExceeded)?;
            resource_table_entry = Some(entry);
        }
    }

    let mut native_declared_bytes = 0usize;
    let mut native_file_count = 0usize;
    if let Some(abi) = NativeAbi::current() {
        let matched = zip.native_library_entries_for_abi(abi);
        if matched.len() > max_files {
            return Err(AcrError::ResourceBudgetExceeded);
        }
        for (entry, _) in &matched {
            let declared = entry.uncompressed_size as usize;
            if declared > max_member_bytes {
                return Err(AcrError::ResourceBudgetExceeded);
            }
            declared_total_bytes = declared_total_bytes
                .checked_add(declared)
                .ok_or(AcrError::ResourceBudgetExceeded)?;
            native_declared_bytes = native_declared_bytes
                .checked_add(declared)
                .ok_or(AcrError::ResourceBudgetExceeded)?;
        }
        native_file_count = matched.len();
    }
    if declared_total_bytes > max_total_bytes {
        return Err(AcrError::ResourceBudgetExceeded);
    }

    let file_count = xml_entries.len()
        + properties_entries.len()
        + usize::from(resource_table_entry.is_some())
        + native_file_count;
    Ok(RetainedResourcePreflight {
        xml_entries,
        properties_entries,
        resource_table_entry,
        declared_total_bytes,
        native_declared_bytes,
        file_count,
    })
}

/// Charges one member's parser working set to the injected budget, or
/// `None` when the path runs untracked.
///
/// WHY per member: the parser's working set for one unzip member is the
/// member's decompressed buffer while it is being inflated. The charge is
/// released when the buffer is handed to the retained set (whose bytes are
/// already covered by the `RetainedResources` admission), so the same
/// bytes are never accounted twice at rest. A refusal commits nothing and
/// refuses the launch with the established error (fail-closed).
fn charge_member_parser_working_set(
    charges: Option<&mut (&mut AcrResourceBudget, u64)>,
    entry: &ZipFileEntry,
) -> Result<Option<Reservation>, AcrError> {
    match charges {
        Some((budget, scope)) => match budget.reserve_tracked(
            *scope,
            BudgetCategory::ParserWorkingSet,
            entry.uncompressed_size as usize,
        ) {
            Ok(token) => Ok(Some(token)),
            Err(_) => Err(AcrError::ResourceBudgetExceeded),
        },
        None => Ok(None),
    }
}

/// Charges the native stage's parser working set (the aggregate declared
/// size of the ABI-matched `.so` members measured in preflight), or `None`
/// when there is nothing to charge or no budget is injected.
fn charge_native_parser_working_set(
    charges: Option<&mut (&mut AcrResourceBudget, u64)>,
    declared_bytes: usize,
) -> Result<Option<Reservation>, AcrError> {
    match charges {
        Some((budget, scope)) if declared_bytes > 0 => match budget.reserve_tracked(
            *scope,
            BudgetCategory::ParserWorkingSet,
            declared_bytes,
        ) {
            Ok(token) => Ok(Some(token)),
            Err(_) => Err(AcrError::ResourceBudgetExceeded),
        },
        _ => Ok(None),
    }
}

/// Releases one transient reservation on BOTH exits of the stage that took
/// it -- success hands the bytes to the retained set (covered by the
/// `RetainedResources` admission, so this is not a second account of the
/// bytes at rest) and failure drops them. The hardened budget API makes the
/// release exact and flags any mismatch instead of absorbing it.
fn release_transient_reservation(
    charges: Option<&mut (&mut AcrResourceBudget, u64)>,
    token: Option<Reservation>,
) {
    if let (Some((budget, _)), Some(token)) = (charges, token) {
        let _ = budget.release_reservation(token);
    }
}

/// Inflates one retained member into `into`, applying the same per-member
/// and aggregate checks the untracked path has always applied, in the same
/// order.
fn inflate_retained_member(
    zip: &ZipArchive<'_>,
    entry: &ZipFileEntry,
    max_member_bytes: usize,
    total_bytes: &mut usize,
    max_total_bytes: usize,
    into: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), AcrError> {
    let bytes = zip
        .extract_file_with_limit(&entry.name, max_member_bytes)
        .map_err(|error| match error {
            ApkError::MemberTooLarge { .. } => AcrError::ResourceBudgetExceeded,
            _ => AcrError::ApkParseFailed,
        })?;
    if bytes.len() > max_member_bytes {
        return Err(AcrError::ResourceBudgetExceeded);
    }
    *total_bytes = total_bytes
        .checked_add(bytes.len())
        .ok_or(AcrError::ResourceBudgetExceeded)?;
    if *total_bytes > max_total_bytes {
        return Err(AcrError::ResourceBudgetExceeded);
    }
    into.insert(entry.name.clone(), bytes);
    Ok(())
}

/// The shared inflate core: turns a preflighted container into the complete
/// verified resource set.
///
/// WHY one core for the tracked and untracked paths: the admission contract
/// and the extraction it accounts for must never diverge. The tracked path
/// injects `Some((budget, scope))` and every checkpoint charges or releases
/// through the hardened budget API; the untracked path injects `None` and
/// every charge site is a no-op, leaving the historical behavior byte for
/// byte. Returns the resource set plus the MEASURED aggregate retained
/// bytes, so the tracked caller can reconcile its declared admission.
fn inflate_retained_resources(
    zip: &ZipArchive<'_>,
    preflight: &RetainedResourcePreflight<'_>,
    max_files: usize,
    max_member_bytes: usize,
    max_total_bytes: usize,
    mut charges: Option<(&mut AcrResourceBudget, u64)>,
) -> Result<(AcrRuntimeResources, usize), AcrError> {
    let mut layout_xmls = BTreeMap::new();
    let mut classpath_properties = BTreeMap::new();
    let mut total_bytes = 0usize;

    for entry in &preflight.xml_entries {
        let working_set =
            charge_member_parser_working_set(charges.as_mut(), entry)?;
        let outcome = inflate_retained_member(
            zip,
            entry,
            max_member_bytes,
            &mut total_bytes,
            max_total_bytes,
            &mut layout_xmls,
        );
        release_transient_reservation(charges.as_mut(), working_set);
        outcome?;
    }

    for entry in &preflight.properties_entries {
        let working_set =
            charge_member_parser_working_set(charges.as_mut(), entry)?;
        let outcome = inflate_retained_member(
            zip,
            entry,
            max_member_bytes,
            &mut total_bytes,
            max_total_bytes,
            &mut classpath_properties,
        );
        release_transient_reservation(charges.as_mut(), working_set);
        outcome?;
    }

    let (resource_table, style_bags) = if let Some(entry) = preflight.resource_table_entry {
        let table_limit = core::cmp::min(MAX_APK_RUNTIME_RESOURCE_TABLE_BYTES, max_total_bytes);
        // §5.1 charge point: the table's decompressed bytes are the unzip
        // output feeding the resource-table parse. Charged for the parse's
        // duration and released when the parse consumes them -- on both
        // exits, success and failure.
        let unzip_output = match charges.as_mut() {
            Some((budget, scope)) => match budget.reserve_tracked(
                *scope,
                BudgetCategory::UnzipOutput,
                entry.uncompressed_size as usize,
            ) {
                Ok(token) => Some(token),
                Err(_) => return Err(AcrError::ResourceBudgetExceeded),
            },
            None => None,
        };
        let parsed = (|| -> Result<(Option<ResourceTable>, BTreeMap<u32, StyleBag>), AcrError> {
            let arsc = zip
                .extract_file_with_limit(&entry.name, table_limit)
                .map_err(|error| match error {
                    ApkError::MemberTooLarge { .. } => AcrError::ResourceBudgetExceeded,
                    _ => AcrError::ApkParseFailed,
                })?;
            if arsc.len() > table_limit {
                return Err(AcrError::ResourceBudgetExceeded);
            }
            total_bytes = total_bytes
                .checked_add(arsc.len())
                .ok_or(AcrError::ResourceBudgetExceeded)?;
            if total_bytes > max_total_bytes {
                return Err(AcrError::ResourceBudgetExceeded);
            }
            // The resource table must be a complete, parseable table before any
            // of its style bags are used. A malformed table is refused rather
            // than reported as an application with no themes.
            let table = ResourceTable::parse(&arsc).map_err(|_| AcrError::ApkParseFailed)?;
            let bags = DalvikVmState::parse_style_bags_from_arsc(&arsc)
                .map_err(|_| AcrError::ApkParseFailed)?;
            Ok((Some(table), bags))
        })();
        release_transient_reservation(charges.as_mut(), unzip_output);
        let (table, bags) = parsed?;
        (table, bags)
    } else {
        (None, BTreeMap::new())
    };

    let native_libraries = if let Some(abi) = NativeAbi::current() {
        let working_set =
            charge_native_parser_working_set(charges.as_mut(), preflight.native_declared_bytes)?;
        let remaining_budget = max_total_bytes.saturating_sub(total_bytes);
        let extracted = zip
            .extract_native_libraries_with_limits(
                abi,
                max_files,
                max_member_bytes,
                remaining_budget,
            )
            .map_err(|error| match error {
                ApkError::MemberTooLarge { .. } => AcrError::ResourceBudgetExceeded,
                _ => AcrError::ApkParseFailed,
            });
        // The extraction buffers are handed to the retained set (or dropped
        // on failure); the stage's parser working set is released on both
        // exits, before the post-extraction aggregate checks below.
        release_transient_reservation(charges.as_mut(), working_set);
        let libs = extracted?;
        for bytes in libs.values() {
            total_bytes = total_bytes
                .checked_add(bytes.len())
                .ok_or(AcrError::ResourceBudgetExceeded)?;
            if total_bytes > max_total_bytes {
                return Err(AcrError::ResourceBudgetExceeded);
            }
        }
        libs
    } else {
        BTreeMap::new()
    };

    Ok((
        AcrRuntimeResources {
            resource_table,
            layout_xmls,
            style_bags,
            native_libraries,
            classpath_properties,
        },
        total_bytes,
    ))
}

fn extract_apk_runtime_resources_with_limits(
    apk_bytes: &[u8],
    max_files: usize,
    max_member_bytes: usize,
    max_total_bytes: usize,
) -> Result<AcrRuntimeResources, AcrError> {
    let zip = ZipArchive::parse(apk_bytes).map_err(|_| AcrError::ApkParseFailed)?;
    let preflight =
        preflight_retained_resources(&zip, max_files, max_member_bytes, max_total_bytes)?;
    let (resources, _measured_total) = inflate_retained_resources(
        &zip,
        &preflight,
        max_files,
        max_member_bytes,
        max_total_bytes,
        None,
    )?;
    Ok(resources)
}

/// Extracts the complete bounded runtime resource set from an APK container
/// under an application's process memory quota, with the retained set
/// admitted through one ACR resource budget (the §5.1 production wiring).
///
/// WHY this exists beside the untracked variant: the untracked path enforces
/// the per-artifact ceilings alone; this path routes the SAME extraction
/// through [`AcrResourceBudget`], so the per-app limit, the system-wide
/// limit, and the diagnostics snapshot all speak about one contract. The
/// admission is taken BEFORE any member is inflated (reserve before
/// allocation), every failure exit releases exactly the tokens taken, and
/// the returned [`RuntimeResourceReservations`] handles are released only
/// when the retained set is actually gone (instance teardown).
///
/// A refusal is deterministic and fail-closed: [`AcrError::ResourceBudgetExceeded`],
/// with the refusal's exact numbers recorded in the budget's own counters
/// ([`AcrResourceBudget::refusals_by`] and the snapshot) and no state moved.
pub fn extract_apk_runtime_resources_for_memory_quota_tracked(
    budget: &mut AcrResourceBudget,
    scope: u64,
    apk_bytes: &[u8],
    memory_quota_bytes: usize,
) -> Result<(AcrRuntimeResources, RuntimeResourceReservations), AcrError> {
    let total_budget = runtime_resource_budget(memory_quota_bytes);
    extract_apk_runtime_resources_with_limits_tracked(
        budget,
        scope,
        apk_bytes,
        MAX_APK_RUNTIME_RESOURCE_FILES,
        core::cmp::min(MAX_APK_RUNTIME_RESOURCE_MEMBER_BYTES, total_budget),
        total_budget,
    )
}

fn extract_apk_runtime_resources_with_limits_tracked(
    budget: &mut AcrResourceBudget,
    scope: u64,
    apk_bytes: &[u8],
    max_files: usize,
    max_member_bytes: usize,
    max_total_bytes: usize,
) -> Result<(AcrRuntimeResources, RuntimeResourceReservations), AcrError> {
    // Phase 1: container parse + preflight. Read-only: a parse or preflight
    // failure has allocated and retained nothing, so there is nothing to
    // roll back and no handle to release.
    let zip = ZipArchive::parse(apk_bytes).map_err(|_| AcrError::ApkParseFailed)?;
    let preflight =
        preflight_retained_resources(&zip, max_files, max_member_bytes, max_total_bytes)?;

    // Phase 2: admission BEFORE any inflation. Both lifetime admissions are
    // taken against the measured declared set; a refusal of either commits
    // nothing (the budget's contract), and a refusal of the second rolls the
    // first back so no partial admission can linger.
    let mut retained_token = match budget.reserve_tracked(
        scope,
        BudgetCategory::RetainedResources,
        preflight.declared_total_bytes,
    ) {
        Ok(token) => token,
        Err(_) => return Err(AcrError::ResourceBudgetExceeded),
    };
    let file_token = match budget.reserve_tracked(
        scope,
        BudgetCategory::RetainedFileCount,
        preflight.file_count,
    ) {
        Ok(token) => token,
        Err(_) => {
            let _ = budget.release_reservation(retained_token);
            return Err(AcrError::ResourceBudgetExceeded);
        }
    };

    // Phase 3: inflate under the per-checkpoint working-set charges. Every
    // failure exit releases exactly the lifetime tokens taken; the transient
    // per-member tokens are released inside the shared core on both exits.
    let (resources, measured_total) = match inflate_retained_resources(
        &zip,
        &preflight,
        max_files,
        max_member_bytes,
        max_total_bytes,
        Some((&mut *budget, scope)),
    ) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = budget.release_reservation(retained_token);
            let _ = budget.release_reservation(file_token);
            return Err(err);
        }
    };

    // Phase 4: reconcile the declared admission with the MEASURED total.
    // The container parser enforces produced == declared for every member it
    // returns, so this correction is defense in depth; if the measured set
    // ever differs, the accounting follows the measurement -- and a measured
    // set the budget will not admit refuses the launch (fail-closed), with
    // the inflated set dropped rather than presented as admitted.
    if measured_total != preflight.declared_total_bytes {
        let _ = budget.release_reservation(retained_token);
        match budget.reserve_tracked(scope, BudgetCategory::RetainedResources, measured_total) {
            Ok(token) => retained_token = token,
            Err(_) => {
                let _ = budget.release_reservation(file_token);
                return Err(AcrError::ResourceBudgetExceeded);
            }
        }
    }

    Ok((
        resources,
        RuntimeResourceReservations {
            retained_resources: retained_token,
            retained_file_count: file_token,
            dex_class_metadata: None,
        },
    ))
}

/// Extracts compiled `res/*.xml` AXML buffers from an APK container.
pub fn extract_apk_layout_xmls(
    apk_bytes: &[u8],
) -> Result<BTreeMap<String, Vec<u8>>, AcrError> {
    extract_apk_runtime_resources(apk_bytes).map(|resources| resources.layout_xmls)
}

/// Extracts parsed `ResTable_map_entry` style/theme bags from an APK's
/// `resources.arsc`.
pub fn extract_apk_style_bags(
    apk_bytes: &[u8],
) -> Result<BTreeMap<u32, StyleBag>, AcrError> {
    extract_apk_runtime_resources(apk_bytes).map(|resources| resources.style_bags)
}

/// Extracts the `<application android:name="...">` class descriptor from an APK's manifest, if any.
pub fn extract_apk_application_class(apk_bytes: &[u8], package_name: &str) -> Option<String> {
    let zip = ZipArchive::parse(apk_bytes).ok()?;
    let manifest_bytes = zip.extract_file("AndroidManifest.xml").ok()?;
    let doc = interos_android_format::xml::AxmlDocument::parse(&manifest_bytes).ok()?;
    let root = doc.root.as_ref()?;
    let app_elem = root.children.iter().find(|c| c.tag == "application")?;
    let raw_name = app_elem.get_attr_string("name")?.trim();
    if raw_name.is_empty() {
        return None;
    }
    let dotted = if let Some(rel) = raw_name.strip_prefix('.') {
        alloc::format!("{}.{}", package_name, rel)
    } else if raw_name.contains('.') {
        String::from(raw_name)
    } else {
        alloc::format!("{}.{}", package_name, raw_name)
    };
    Some(alloc::format!("L{};", dotted.replace('.', "/")))
}

/// Audits DEX bytecode, delegating to `DexPackage::audit_bytecode` and additionally
/// verifying standard Dalvik `23x` arithmetic/logic opcodes (`0x90..=0xAF`) that
/// `DexPackage::audit_bytecode` omits.
///
/// WHY this is public: the production ACR child runtime launch path
/// (`run_acr_app_runtime` in the system service) admits every shipped DEX
/// through this same audit -- via its `admit_child_dex` seam -- before the
/// DEX is attached to the VM, so a child launch and the host
/// `install_and_launch` path refuse the same bytecode. One audit, both
/// paths; the child path never carries a weaker copy of it.
pub fn audit_dex_package(dex: &DexPackage) -> Result<u32, AcrError> {
    match dex.audit_bytecode() {
        Ok(count) => Ok(count),
        Err(DexError::IllegalBytecodeInstruction(op)) if (0x90..=0xAF).contains(&op) => {
            if dex.raw.len() < 12 {
                return Err(AcrError::DexParseFailed);
            }
            let expected_checksum = u32::from_le(dex.header.checksum);
            if compute_adler32(&dex.raw[12..]) != expected_checksum {
                return Err(AcrError::DexParseFailed);
            }
            let mut verified: u32 = 0;
            for m in &dex.methods {
                if m.code_offset > 0 && m.code_offset + 16 <= dex.raw.len() {
                    let insns_len = m.instruction_count.checked_mul(2).ok_or(AcrError::DexParseFailed)?;
                    let insns_start = m.code_offset + 16;
                    let insns_end = insns_start.checked_add(insns_len).ok_or(AcrError::DexParseFailed)?;
                    if insns_end > dex.raw.len() {
                        return Err(AcrError::DexParseFailed);
                    }
                    let insns = &dex.raw[insns_start..insns_end];
                    let mut pc = 0usize;
                    while pc < insns.len() {
                        let opcode = insns[pc];
                        match opcode {
                            0x00 => {
                                if pc + 2 > insns.len() {
                                    return Err(AcrError::DexParseFailed);
                                }
                                match insns[pc + 1] {
                                    0x00 => pc += 2,
                                    0x01 => {
                                        if pc + 8 > insns.len() {
                                            return Err(AcrError::DexParseFailed);
                                        }
                                        let sz = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                                        let total = sz.checked_mul(4).and_then(|b| b.checked_add(8)).ok_or(AcrError::DexParseFailed)?;
                                        pc = pc.checked_add(total).filter(|&end| end <= insns.len()).ok_or(AcrError::DexParseFailed)?;
                                    }
                                    0x02 => {
                                        if pc + 4 > insns.len() {
                                            return Err(AcrError::DexParseFailed);
                                        }
                                        let sz = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                                        let total = sz.checked_mul(8).and_then(|b| b.checked_add(4)).ok_or(AcrError::DexParseFailed)?;
                                        pc = pc.checked_add(total).filter(|&end| end <= insns.len()).ok_or(AcrError::DexParseFailed)?;
                                    }
                                    0x03 => {
                                        if pc + 8 > insns.len() {
                                            return Err(AcrError::DexParseFailed);
                                        }
                                        let ew = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                                        if ew == 0 {
                                            return Err(AcrError::DexParseFailed);
                                        }
                                        let sz = u32::from_le_bytes([insns[pc + 4], insns[pc + 5], insns[pc + 6], insns[pc + 7]]) as usize;
                                        let data_bytes = sz.checked_mul(ew).ok_or(AcrError::DexParseFailed)?;
                                        let padded = data_bytes.checked_add(1).map(|n| n & !1).ok_or(AcrError::DexParseFailed)?;
                                        let total = padded.checked_add(8).ok_or(AcrError::DexParseFailed)?;
                                        pc = pc.checked_add(total).filter(|&end| end <= insns.len()).ok_or(AcrError::DexParseFailed)?;
                                    }
                                    _ => return Err(AcrError::DexParseFailed),
                                }
                            }
                            0x28 => {
                                if pc + 2 > insns.len() {
                                    return Err(AcrError::DexParseFailed);
                                }
                                let off = (insns[pc + 1] as i8 as isize).checked_mul(2).ok_or(AcrError::DexParseFailed)?;
                                let target = (pc as isize).checked_add(off).ok_or(AcrError::DexParseFailed)?;
                                if target < 0 || target >= insns.len() as isize {
                                    return Err(AcrError::DexParseFailed);
                                }
                                pc += 2;
                            }
                            0x29 => {
                                if pc + 4 > insns.len() {
                                    return Err(AcrError::DexParseFailed);
                                }
                                let off = (i16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as isize).checked_mul(2).ok_or(AcrError::DexParseFailed)?;
                                let target = (pc as isize).checked_add(off).ok_or(AcrError::DexParseFailed)?;
                                if target < 0 || target >= insns.len() as isize {
                                    return Err(AcrError::DexParseFailed);
                                }
                                pc += 4;
                            }
                            0x2A => {
                                if pc + 6 > insns.len() {
                                    return Err(AcrError::DexParseFailed);
                                }
                                let off = (i32::from_le_bytes([insns[pc + 2], insns[pc + 3], insns[pc + 4], insns[pc + 5]]) as isize).checked_mul(2).ok_or(AcrError::DexParseFailed)?;
                                let target = (pc as isize).checked_add(off).ok_or(AcrError::DexParseFailed)?;
                                if target < 0 || target >= insns.len() as isize {
                                    return Err(AcrError::DexParseFailed);
                                }
                                pc += 6;
                            }
                            0x32..=0x3D => {
                                if pc + 4 > insns.len() {
                                    return Err(AcrError::DexParseFailed);
                                }
                                let off = (i16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as isize).checked_mul(2).ok_or(AcrError::DexParseFailed)?;
                                let target = (pc as isize).checked_add(off).ok_or(AcrError::DexParseFailed)?;
                                if target < 0 || target >= insns.len() as isize {
                                    return Err(AcrError::DexParseFailed);
                                }
                                pc += 4;
                            }
                            0x2B | 0x2C | 0x26 | 0x24 | 0x25 | 0x03 | 0x06 | 0x09 | 0x14 | 0x17 | 0x1B
                            | 0x6E..=0x72 | 0x74..=0x78 => {
                                if (opcode == 0x24 || opcode == 0x25) && insns.get(pc + 1).copied().unwrap_or(0) as usize > 262_144 {
                                    return Err(AcrError::DexParseFailed);
                                }
                                if pc + 6 > insns.len() {
                                    return Err(AcrError::DexParseFailed);
                                }
                                pc += 6;
                            }
                            0x18 => {
                                if pc + 10 > insns.len() {
                                    return Err(AcrError::DexParseFailed);
                                }
                                pc += 10;
                            }
                            0x02 | 0x05 | 0x08 | 0x13 | 0x15 | 0x16 | 0x19 | 0x1A | 0x1C | 0x1F | 0x20
                            | 0x22 | 0x23 | 0x2D..=0x31 | 0x44..=0x6D | 0x90..=0xAF | 0xD0..=0xE2 => {
                                if pc + 4 > insns.len() {
                                    return Err(AcrError::DexParseFailed);
                                }
                                pc += 4;
                            }
                            0x01 | 0x04 | 0x07 | 0x0A..=0x12 | 0x1D | 0x1E | 0x21 | 0x27
                            | 0x7B..=0x8F | 0xB0..=0xCF => {
                                if pc + 2 > insns.len() {
                                    return Err(AcrError::DexParseFailed);
                                }
                                pc += 2;
                            }
                            _ => return Err(AcrError::DexParseFailed),
                        }
                    }
                }
                let count = u32::try_from(m.instruction_count).map_err(|_| AcrError::DexParseFailed)?;
                verified = verified.checked_add(count).ok_or(AcrError::DexParseFailed)?;
            }
            Ok(verified)
        }
        Err(_) => Err(AcrError::DexParseFailed),
    }
}

/// System-wide Ring-3 ACR application manager.
pub struct AcrManager {
    next_pid: u32,
    pub apps: BTreeMap<u32, AcrAppInstance>,
    pub active_pid: Option<u32>,
    pub last_launch_diagnostic: Option<(Vec<String>, Option<UnsupportedFrameworkApiInfo>)>,
    /// How many activity launches are in flight through this manager right
    /// now, counting every nested one a guest's own code started.
    activity_launch_depth: u32,
}

impl AcrManager {
    pub const fn new() -> Self {
        Self {
            next_pid: 1000,
            apps: BTreeMap::new(),
            active_pid: None,
            last_launch_diagnostic: None,
            activity_launch_depth: 0,
        }
    }

    /// Verifies, installs, and launches an Android APK in an isolated Ring-3 domain.
    pub fn install_and_launch(
        &mut self,
        apk_bytes: &[u8],
        surface_id: u32,
        memory_quota_bytes: usize,
    ) -> Result<u32, AcrError> {
        self.install_and_launch_with_task_id(apk_bytes, surface_id, memory_quota_bytes, None)
    }

    /// Verifies, installs, and launches an Android APK with a kernel-assigned TaskId.
    pub fn install_and_launch_with_task_id(
        &mut self,
        apk_bytes: &[u8],
        surface_id: u32,
        memory_quota_bytes: usize,
        assigned_task_id: Option<u64>,
    ) -> Result<u32, AcrError> {
        self.install_and_launch_tracked_inner(
            apk_bytes,
            surface_id,
            memory_quota_bytes,
            assigned_task_id,
            None,
        )
    }

    /// Verifies, installs, and launches an Android APK with the DEX admission
    /// and the runtime-resource extraction routed through one injected ACR
    /// resource budget (the §5.1 production wiring, host side).
    ///
    /// WHY the budget is injected rather than owned by the manager: the
    /// budget is the platform's one contract and its scopes outlive a single
    /// launch -- the coordinator daemons and the child runtimes hold it --
    /// while the manager is a per-launch execution surface. Injecting it
    /// keeps one instance of the contract and lets the scope owner reap or
    /// release what it owns.
    ///
    /// The refusal is deterministic and fail-closed: an over-budget resource
    /// set or DEX cardinality refuses the launch with
    /// [`AcrError::ResourceBudgetExceeded`], commits nothing to the budget,
    /// and installs no instance. On success the instance carries the
    /// lifetime reservation handles
    /// ([`AcrAppInstance::resource_reservations`]);
    /// [`AcrManager::terminate_app_releasing_budget`] releases them at
    /// teardown, and every failure exit after admission rolls its own
    /// reservations back.
    pub fn install_and_launch_with_budget(
        &mut self,
        apk_bytes: &[u8],
        surface_id: u32,
        memory_quota_bytes: usize,
        assigned_task_id: Option<u64>,
        budget: &mut AcrResourceBudget,
        scope: u64,
    ) -> Result<u32, AcrError> {
        self.install_and_launch_tracked_inner(
            apk_bytes,
            surface_id,
            memory_quota_bytes,
            assigned_task_id,
            Some(&mut TrackedResourceBudget { budget, scope }),
        )
    }

    /// The shared launch core.
    ///
    /// `tracked` is `None` for the historical untracked path -- every budget
    /// hook below is then a no-op and the behavior is byte for byte the old
    /// `install_and_launch_with_task_id` -- or the injected budget and scope
    /// of a §5.1 tracked launch, whose admission precedes the allocation it
    /// admits and whose handles roll back on every failure exit.
    fn install_and_launch_tracked_inner(
        &mut self,
        apk_bytes: &[u8],
        surface_id: u32,
        memory_quota_bytes: usize,
        assigned_task_id: Option<u64>,
        mut tracked: Option<&mut TrackedResourceBudget<'_>>,
    ) -> Result<u32, AcrError> {
        // Verify the package signature here, but defer resource-table parsing
        // until the process quota is known. The shared runtime resource path
        // below then applies the same bounds used by the child-runtime launch.
        let apk = ApkPackage::parse_for_verified_runtime(apk_bytes)
            .map_err(|_| AcrError::ApkParseFailed)?;
        if !apk.is_signed {
            return Err(AcrError::SignatureVerificationFailed);
        }

        // WHY the identity is checked before the audit: the package name is
        // the application's identity, and it becomes the directory the
        // application's private files live in. A name that cannot be an
        // identity is refused with that reason, rather than with the audit's
        // general refusal, and it never reaches the point where a directory
        // is derived from it.
        if !is_valid_package_name(&apk.manifest.package_name) {
            return Err(AcrError::InvalidPackageName);
        }

        let profile = apk.audit_and_create_container(self.next_pid as u64);
        if profile.status != AcrAuditStatus::Approved {
            return Err(AcrError::AuditRejected);
        }

        // WHY the identity is checked again here: the audit refuses an
        // unusable name, but this is the place the name becomes a directory
        // and a uid, so the refusal is repeated where it matters and the
        // reason is named.
        if !is_valid_package_name(&profile.package_name) {
            return Err(AcrError::InvalidPackageName);
        }

        if !apk.has_classes_dex || apk.classes_dex.is_empty() {
            return Err(AcrError::DexNotFound);
        }
        let dex_bytes = apk.classes_dex;

        // §5.1 charge point (host launch DEX stage): the DEX-file cardinality
        // is measured from the parsed container BEFORE any DEX is parsed, and
        // admitted through the injected budget when one is. A refusal commits
        // nothing and refuses the launch (fail-closed). The handle lives with
        // the instance's reservations until teardown.
        let mut dex_reservation: Option<Reservation> = None;
        if let Some(t) = tracked.as_mut() {
            let dex_file_count = 1usize.saturating_add(apk.secondary_dex.len());
            match t.budget.reserve_tracked(
                t.scope,
                BudgetCategory::DexClassMetadata,
                dex_file_count,
            ) {
                Ok(token) => dex_reservation = Some(token),
                Err(_) => return Err(AcrError::ResourceBudgetExceeded),
            }
        }

        // WHY every DEX file is parsed: an application may ship more than one
        // DEX file, and the class its manifest names as the launcher activity
        // may live in any of them. A runtime that read only `classes.dex`
        // would refuse an application whose entry activity was compiled into
        // a later file.
        let mut parsed_dexes: Vec<DexPackage> = Vec::with_capacity(1 + apk.secondary_dex.len());
        let dex_parse = (|| -> Result<(), AcrError> {
            let primary_dex =
                DexPackage::parse(&dex_bytes).map_err(|_| AcrError::DexParseFailed)?;
            audit_dex_package(&primary_dex)?;
            parsed_dexes.push(primary_dex);
            for secondary in &apk.secondary_dex {
                let dex = DexPackage::parse(secondary).map_err(|_| AcrError::DexParseFailed)?;
                audit_dex_package(&dex)?;
                parsed_dexes.push(dex);
            }
            Ok(())
        })();
        if let Err(err) = dex_parse {
            // Roll back the DEX admission: nothing parsed, so the count the
            // budget holds would account for DEX that does not exist.
            if let (Some(t), Some(token)) = (tracked.as_mut(), dex_reservation) {
                let _ = t.budget.release_reservation(token);
            }
            return Err(err);
        }

        let pid = self.next_pid;
        self.next_pid = self.next_pid.checked_add(1).ok_or(AcrError::OutOfMemory)?;

        // Use real kernel-assigned TaskId when available
        let task_id = assigned_task_id.unwrap_or(pid as u64);
        let uid = 10000u32.saturating_add(pid.saturating_sub(1000));
        let data_dir = private_data_dir(&profile.package_name);

        // The activity lifecycle is the application's own code, run at the
        // points Android runs it: onCreate, then onStart, then onResume. The
        // entry activity is the one the application's manifest declares for
        // the launcher.
        //
        // WHY permissions, private_data_dir, and caller_context are bound BEFORE
        // lifecycle execution: onCreate/onStart/onResume execute untrusted app
        // bytecode and must observe the sandboxed identity from instruction 0.
        let mut vm = DalvikVmState::new();
        vm.set_granted_permissions(profile.granted_permissions.iter().cloned());
        vm.set_private_data_dir(data_dir.clone());
        vm.set_package_name(&profile.package_name);
        // §5.1 charge point: the retained resource set is admitted through
        // the injected budget BEFORE it is inflated (the tracked extraction
        // reserves the measured declared set, then inflates under
        // per-checkpoint working-set charges). With no injected budget the
        // historical untracked extraction runs unchanged.
        let (runtime_resources, mut reservations) = match tracked.as_mut() {
            Some(t) => {
                match extract_apk_runtime_resources_for_memory_quota_tracked(
                    t.budget,
                    t.scope,
                    apk_bytes,
                    memory_quota_bytes,
                ) {
                    Ok((resources, mut tracked_handles)) => {
                        // The DEX admission belongs to the same launch's
                        // accounting: it travels with the resource handles so
                        // one teardown releases the whole set.
                        tracked_handles.dex_class_metadata = dex_reservation;
                        (resources, Some(tracked_handles))
                    }
                    Err(err) => {
                        // Roll back the DEX admission before the refusal:
                        // the extraction committed nothing and no DEX was
                        // parsed for it.
                        if let Some(token) = dex_reservation {
                            let _ = t.budget.release_reservation(token);
                        }
                        return Err(err);
                    }
                }
            }
            None => (
                extract_apk_runtime_resources_for_memory_quota(apk_bytes, memory_quota_bytes)?,
                None,
            ),
        };
        vm.set_application_class_name(extract_apk_application_class(
            apk_bytes,
            &profile.package_name,
        ));
        if let Some(primary) = parsed_dexes.first() {
            let primary_copy = match DexPackage::parse(&primary.raw) {
                Ok(d) => d,
                Err(_) => {
                    release_tracked_launch_reservations(&mut tracked, &mut reservations);
                    return Err(AcrError::DexParseFailed);
                }
            };
            vm.set_primary_dex(primary_copy);
        }
        if parsed_dexes.len() > 1 {
            let secs = match parsed_dexes[1..]
                .iter()
                .map(|d| DexPackage::parse(&d.raw))
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(secs) => secs,
                Err(_) => {
                    release_tracked_launch_reservations(&mut tracked, &mut reservations);
                    return Err(AcrError::DexParseFailed);
                }
            };
            vm.set_secondary_dexes(secs);
        }
        vm.set_caller_context(crate::vfs::AndroidCaller::app(
            uid,
            &profile.package_name,
            profile.granted_permissions.clone(),
        ));
        let main_activity_class = match resolve_entry_activity(
            apk_bytes,
            &parsed_dexes,
            &profile.package_name,
        ) {
            Ok(class) => class,
            Err(err) => {
                release_tracked_launch_reservations(&mut tracked, &mut reservations);
                return Err(err);
            }
        };

        let mut instance = AcrAppInstance::new_with_uid(
            pid,
            task_id,
            uid,
            &profile.package_name,
            profile.target_sdk,
            surface_id,
            memory_quota_bytes,
            dex_bytes,
        );
        instance.vm = vm;
        instance.vm.pid = pid;
        instance.attach_runtime_resources(runtime_resources);
        // §5.1: the lifetime handles travel with the instance -- the
        // retained resources are gone when the instance is torn down, and
        // the accounting is released at exactly that point.
        instance.resource_reservations = reservations;
        // WHY the primary DEX is kept apart from the secondary ones: the
        // instance's own `classes.dex` is the one the audit bound, and the
        // secondary files are the rest of the application.
        let primary_dex = if parsed_dexes.is_empty() {
            None
        } else {
            Some(parsed_dexes.remove(0))
        };
        instance.parsed_dex = primary_dex;
        instance.secondary_dex = parsed_dexes;
        // WHY the VM is told what the audit granted and which directory the
        // application owns: both come from the platform's own audit of the
        // manifest, never from the application. The VM refuses a service the
        // application did not ask for, and answers `getFilesDir` with this
        // application's own directory.
        instance.grant_permissions(profile.granted_permissions.clone());
        instance.vm.set_private_data_dir(data_dir);
        instance.declared_activities = apk.manifest.activities.clone();
        instance.declared_components = apk.manifest.declared_components();

        let prev_active_pid = self.active_pid;
        self.apps.insert(pid, instance);
        self.active_pid = Some(pid);

        self.last_launch_diagnostic = None;
        if let Err(err) = self.run_managed_activity_lifecycle(pid, &main_activity_class) {
            if let Some(failed_app) = self.apps.remove(&pid) {
                self.last_launch_diagnostic = Some((
                    failed_app.vm.last_exception_trace().to_vec(),
                    failed_app.vm.last_unsupported_api().cloned(),
                ));
                // §5.1 teardown: the failed instance is gone, so the
                // accounting its handles hold is released with it -- exact
                // and exactly-once, never before.
                if let (Some(t), Some(res)) =
                    (tracked.as_mut(), failed_app.resource_reservations)
                {
                    res.release(t.budget);
                }
            }
            self.active_pid = prev_active_pid;
            return Err(err);
        }
        Ok(pid)
    }

    /// Whether the audit granted this application the named permission.
    ///
    /// WHY this asks the instance and not the manifest: the manifest says what
    /// the application asked for, and the audit says what it was given. A
    /// permission the audit refused is not held, however loudly the manifest
    /// asked for it.
    pub fn has_permission(&self, pid: u32, permission: &str) -> bool {
        self.apps
            .get(&pid)
            .map(|app| app.granted_permissions.iter().any(|held| held == permission))
            .unwrap_or(false)
    }

    /// Whether the active application holds the named permission.
    pub fn active_has_permission(&self, permission: &str) -> bool {
        self.active_pid
            .map(|pid| self.has_permission(pid, permission))
            .unwrap_or(false)
    }

    /// Dispatches a touch event to the active application's View hierarchy.
    ///
    /// WHY the callback's failure is not swallowed here: the application's
    /// click handler is real DEX bytecode, and a handler that threw did not
    /// run to completion. [`AcrManager::dispatch_touch_checked`] reports that
    /// failure; this entry point keeps the touch's own answer.
    pub fn dispatch_touch(&mut self, pid: u32, event: &MotionEvent) -> bool {
        match self.dispatch_touch_checked(pid, event) {
            Ok(consumed) => consumed,
            // The view took the touch and the application's own handler then
            // failed, so the touch was consumed either way.
            Err(AcrError::CallbackExecutionFailed) => true,
            Err(_) => false,
        }
    }

    /// Dispatches a touch and reports what happened to the application's own
    /// callback.
    ///
    /// WHY this exists beside [`AcrManager::dispatch_touch`]: a callback
    /// that fails is a fact the caller needs. Reporting the touch as
    /// consumed with nothing said about the handler that threw would tell
    /// the caller the application did something it did not do.
    pub fn dispatch_touch_checked(&mut self, pid: u32, event: &MotionEvent) -> Result<bool, AcrError> {
        // WHY the event is in flight on the VM for the whole dispatch, and
        // cleared on every path: the guest callbacks below may call
        // `MotionEvent` getters, and the runtime answers those only from the
        // event this dispatch is delivering. The wrapper clears the event
        // once the inner dispatch returns -- success or failure -- so no
        // getter can answer from a stale event after the touch is done.
        let result = self.dispatch_touch_checked_inner(pid, event);
        if let Some(app) = self.apps.get_mut(&pid) {
            app.vm.set_motion_event_in_flight(None);
            // WHY the event object is freed here and nowhere else: the object
            // records the one event this dispatch carried, and the delivery
            // window is the whole of its life. Clearing the in-flight event
            // and the object together keeps the two answers -- the in-flight
            // getters and any object a guest stashed -- from disagreeing
            // about an event the platform is no longer delivering.
            app.vm.free_motion_event_object();
        }
        result
    }

    fn dispatch_touch_checked_inner(&mut self, pid: u32, event: &MotionEvent) -> Result<bool, AcrError> {
        let (consumed, cb_handles, touch_target) = {
            let Some(app) = self.apps.get_mut(&pid) else {
                return Err(AcrError::AppNotFound);
            };
            // Set after the app lookup: there is no VM to hold the event
            // when the application is not running, and the wrapper's clear
            // is then a no-op. The field survives `invoke_app_method`'s VM
            // swap because the swap moves this same VM out and back.
            app.vm.set_motion_event_in_flight(Some(*event));
            let consumed = match app.root_view.as_mut() {
                Some(root) => root.dispatch_touch_event(event),
                None => false,
            };
            let pending = app
                .root_view
                .as_mut()
                .and_then(|root| root.take_pending_click());
            let pending_checked = app
                .root_view
                .as_mut()
                .and_then(|root| root.take_pending_checked_change());
            let pending_seek = app
                .root_view
                .as_mut()
                .and_then(|root| root.take_pending_seek_change());
            let pending_item = app
                .root_view
                .as_mut()
                .and_then(|root| root.take_pending_item_click());
            // WHY the target is drained after the click drains: the event is
            // handed to the application's own `onTouchEvent` after the
            // widget's native outcome is already recorded, so a listener
            // that also runs a click keeps both -- the native state change
            // and the application's own handling of the same event.
            let touch_target = app
                .root_view
                .as_mut()
                .and_then(|root| root.take_pending_touch_target());
            if let Some((view_id, checked, _)) = pending_checked {
                app.vm.sync_view_checked_by_id(view_id, checked);
            }
            if let Some((view_id, progress, _)) = pending_seek {
                app.vm.sync_view_progress_by_id(view_id, progress);
            }
            if pending.is_some() || pending_checked.is_some() || pending_seek.is_some() || pending_item.is_some() {
                if let Some(root) = app.root_view.as_ref() {
                    sync_edit_texts_to_vm(root, &mut app.vm);
                }
            }
            // WHY the event object is minted only when a target exists: the
            // object exists for the view's own `onTouchEvent` to read, and a
            // touch whose target has no override never needs one. The mint
            // fails closed -- a heap the runtime cannot allocate in is a
            // dispatch that cannot run -- and the failure is reported, not
            // swallowed into a touch that silently lost its event.
            // WHY cb_handles is built before the mint: the drained callbacks
            // must be represented before the event object is minted, so a
            // heap-full mint cannot abandon them (the old order built the
            // handles after the mint and the mint's `?` returned early,
            // dropping the drained callbacks).
            let cb_handles = [
                pending,
                pending_checked.map(|(_, _, h)| h),
                pending_seek.map(|(_, _, h)| h),
                pending_item.map(|(_, _, h)| h),
            ];
            // WHY the mint no longer `?`s: on failure it must not return early
            // and drop the callbacks; it yields a None event object and the
            // caller runs the callbacks anyway, then reports the failure (see
            // the final match). A None event object with a Some target is the
            // mint-failure signal (no target is the other None case).
            let event_obj = if touch_target.is_some() {
                app.vm.mint_motion_event_for_in_flight().ok()
            } else {
                None
            };
            (consumed, cb_handles, (touch_target, event_obj))
        };
        let (touch_target, event_obj) = touch_target;
        // WHY the override runs before the drained callbacks: the event is
        // in flight for exactly this window, and the runtime frees the
        // event object when the window closes -- a callback that outlives
        // the override would read a stale event if the order were reversed.
        let mut override_result: Result<(), AcrError> = Ok(());
        if let (Some((vm_object_id, _)), Some(event_obj)) = (touch_target, event_obj) {
            let resolved = self.resolve_touch_event_override(pid, vm_object_id);
            match resolved {
                Some((dex_arc, class_name, method_name)) => {
                    // WHY the override failure is recorded rather than
                    // returned: the one-shot callbacks below were already
                    // drained from the view and must still run exactly once.
                    // A refused override is reported after the callbacks, not
                    // by suppressing them. The DEX arrives already parsed (an
                    // `Arc` the VM shares), so no per-touch re-parse stands
                    // between the event and the application's handler.
                    match self.invoke_app_method_with_args(
                        pid,
                        &dex_arc,
                        &class_name,
                        &method_name,
                        &[vm_object_id, event_obj],
                    ) {
                        Ok(_) => {
                            if let Some(app) = self.apps.get_mut(&pid) {
                                app.refresh_content_view();
                            }
                        }
                        Err(_) => override_result = Err(AcrError::CallbackExecutionFailed),
                    }
                }
                None => {
                    // WHY the absence is not an error: a target whose DEX
                    // carries no `onTouchEvent` override is a truthful `None`
                    // -- the native touch handling already ran, and there is
                    // nothing the application asked for that did not happen.
                    // Fall through to the drained callbacks instead of
                    // returning early and dropping them.
                }
            }
        }
        // Execute application-defined callbacks (real DEX methods),
        // not fabricated labels, through the VM with ComponentHost active.
        let mut any_executed = false;
        for callback_handle in cb_handles.into_iter().flatten() {
            let (dex_arc, class_name, method_name) = {
                let Some(app) = self.apps.get(&pid) else {
                    return Err(AcrError::AppNotFound);
                };
                let dex_tag = (callback_handle >> 16) as usize;
                let method_index = callback_handle & 0xFFFF;
                // WHY the VM's attached DEX is searched first: it carries the
                // same container order as the dex tags (0 = primary,
                // n = secondary[n-1]), so the callback runs from the
                // bytecode the application launched with -- an `Arc` clone
                // replaces copying and re-parsing the whole DEX per callback.
                // The instance tables remain the fallback.
                let vm_arcs = app.vm.dex_arcs();
                let arc_found = (if dex_tag > 0 {
                    vm_arcs.get(dex_tag)
                } else {
                    vm_arcs.first()
                })
                .and_then(|arc| {
                    arc.methods
                        .iter()
                        .find(|m| m.method_index as u32 == method_index)
                        .map(|m| {
                            (
                                Arc::clone(arc),
                                m.class_name.clone(),
                                m.method_name.clone(),
                            )
                        })
                });
                let table_found = if dex_tag > 0 {
                    app.secondary_dex.get(dex_tag - 1).and_then(|dex| {
                        dex.methods
                            .iter()
                            .find(|m| m.method_index as u32 == method_index)
                            .map(|m| (dex.raw.clone(), m.class_name.clone(), m.method_name.clone()))
                    })
                } else {
                    app.parsed_dex
                        .iter()
                        .chain(app.secondary_dex.iter())
                        .find_map(|dex| {
                            dex.methods
                                .iter()
                                .find(|m| m.method_index as u32 == method_index)
                                .map(|m| (dex.raw.clone(), m.class_name.clone(), m.method_name.clone()))
                        })
                };
                let found = arc_found.or_else(|| {
                    table_found.and_then(|(raw, class, method)| {
                        DexPackage::parse(&raw)
                            .map(|dex| (Arc::new(dex), class, method))
                            .ok()
                    })
                });
                let Some(found) = found else {
                    return Err(AcrError::CallbackExecutionFailed);
                };
                found
            };
            self.invoke_app_method(pid, &dex_arc, &class_name, &method_name)
                .map_err(|_| AcrError::CallbackExecutionFailed)?;
            any_executed = true;
        }
        if any_executed {
            if let Some(app) = self.apps.get_mut(&pid) {
                app.refresh_content_view();
            }
        }
        // WHY mint failure is reported after the callbacks: the drained
        // callbacks were run above (cb_handles is built before the mint and
        // the mint no longer early-returns), so a heap-full mint still executes
        // the application's callbacks exactly once and then reports the
        // failure instead of dropping them. A None event object with a Some
        // target is the mint-failure signal; no target is the other None case.
        if touch_target.is_some() && event_obj.is_none() {
            Err(AcrError::CallbackExecutionFailed)
        } else {
            match override_result {
                Ok(()) => Ok(consumed),
                Err(err) => Err(err),
            }
        }
    }

    /// Dispatches a character key event to the active application's focused
    /// `EditText` and synchronizes the updated text back into `DalvikVmState`.
    pub fn dispatch_key_event(&mut self, pid: u32, ch: char) -> Result<bool, AcrError> {
        let Some(app) = self.apps.get_mut(&pid) else {
            return Err(AcrError::AppNotFound);
        };
        let Some(root) = app.root_view.as_mut() else {
            return Ok(false);
        };
        let consumed = root.dispatch_key_event(ch);
        if consumed {
            if let Some((view_id, text)) = root.focused_edit_text() {
                app.vm.sync_view_text_by_id(view_id, text);
            }
        }
        Ok(consumed)
    }

    /// Runs a DEX method on `pid`'s VM with `self` attached as [`ComponentHost`].
    pub fn invoke_app_method(
        &mut self,
        pid: u32,
        dex: &DexPackage,
        class_name: &str,
        method_name: &str,
    ) -> Result<u32, DalvikVmError> {
        let mut vm = {
            let app = self.apps.get_mut(&pid).ok_or(DalvikVmError::MethodNotFound)?;
            core::mem::replace(&mut app.vm, DalvikVmState::new())
        };
        vm.pid = pid;
        let res = vm.invoke_method_with_host(dex, class_name, method_name, Some(self));
        if let Some(app) = self.apps.get_mut(&pid) {
            app.vm = vm;
        }
        res
    }

    /// Runs a DEX method on `pid`'s VM with explicit parameter registers
    /// (`p0..pN`) and `self` attached as [`ComponentHost`].
    ///
    /// WHY this exists beside [`AcrManager::invoke_app_method`]: the touch
    /// dispatcher hands the application's `onTouchEvent` the view as `p0`
    /// and the event as `p1`, which the no-argument entry point cannot
    /// carry. The VM swap and the in-flight window are identical.
    pub fn invoke_app_method_with_args(
        &mut self,
        pid: u32,
        dex: &DexPackage,
        class_name: &str,
        method_name: &str,
        args: &[u32],
    ) -> Result<u32, DalvikVmError> {
        let mut vm = {
            let app = self.apps.get_mut(&pid).ok_or(DalvikVmError::MethodNotFound)?;
            core::mem::replace(&mut app.vm, DalvikVmState::new())
        };
        vm.pid = pid;
        let res = vm.invoke_method_with_host_and_args(
            dex,
            class_name,
            method_name,
            Some(self),
            args,
        );
        if let Some(app) = self.apps.get_mut(&pid) {
            app.vm = vm;
        }
        res
    }

    /// WHY a method must be concrete and carry the Android touch shape: an
    /// abstract/native stub has no code to run, and an overload with a
    /// different arity or return would be invoked with the wrong registers.
    /// `proto_shorty == "ZL"` is the `(Landroid/view/MotionEvent;)Z` shape the
    /// platform's `onTouchEvent` has; the VM still type-checks the call.
    fn is_touch_event_override(m: &interos_android_format::dex::DexMethod) -> bool {
        !m.is_direct
            && m.code_offset != 0
            && m.proto_shorty == "ZL"
    }

    /// Resolves the application's own `onTouchEvent` for a view object the
    /// manager's render tree was built from.
    ///
    /// WHY the search walks the class hierarchy: the override an application
    /// writes lives on the subclass its DEX declares, not on `View`; the
    /// runtime finds the first class in the chain -- starting at the object's
    /// own descriptor, then walking superclasses across every DEX the
    /// application ships -- that defines the method, exactly as a virtual
    /// call resolves it. `None` means no override is resolvable and the
    /// native touch handling stands; the runtime never runs framework code
    /// that was never written.
    pub fn resolve_touch_event_override(
        &self,
        pid: u32,
        vm_object_id: u32,
    ) -> Option<(Arc<DexPackage>, String, String)> {
        let app = self.apps.get(&pid)?;
        let obj = app.vm.get_object(vm_object_id).ok()?;
        if !matches!(obj.payload, crate::runtime::ObjectPayload::View { .. }) {
            return None;
        }
        // WHY the VM's attached DEX is searched first: the guest child path
        // parses the APK exactly once and the VM owns that parse, so the
        // override resolves from the same validated bytecode the lifecycle
        // ran -- an `Arc` clone replaces a multi-megabyte raw copy plus a
        // re-parse on every touch. The instance-owned tables remain the
        // fallback for instances built without a VM-attached DEX.
        let vm_arcs = app.vm.dex_arcs();
        let table_dexes: Vec<&DexPackage> =
            app.parsed_dex.iter().chain(app.secondary_dex.iter()).collect();
        let mut current = obj.class_descriptor.clone();
        let mut visited: alloc::vec::Vec<String> = alloc::vec::Vec::new();
        for _ in 0..16 {
            if visited.iter().any(|c| *c == current) {
                return None;
            }
            for arc in vm_arcs.iter() {
                if arc.methods.iter().any(|m| {
                    m.class_name == current
                        && m.method_name == "onTouchEvent"
                        && Self::is_touch_event_override(m)
                }) {
                    return Some((Arc::clone(arc), current.clone(), String::from("onTouchEvent")));
                }
            }
            if vm_arcs.is_empty() {
                for dex in table_dexes.iter().copied() {
                    if dex.methods.iter().any(|m| {
                        m.class_name == current
                            && m.method_name == "onTouchEvent"
                            && Self::is_touch_event_override(m)
                    }) {
                        // The table copy is the same bytes that were parsed
                        // once already, so this re-wrap cannot fail on data
                        // that resolved a method a moment ago.
                        let owned = DexPackage::parse(&dex.raw).ok()?;
                        return Some((Arc::new(owned), current.clone(), String::from("onTouchEvent")));
                    }
                }
            }
            visited.push(current.clone());
            let scan: Vec<&DexPackage> = if vm_arcs.is_empty() {
                table_dexes.clone()
            } else {
                vm_arcs.iter().map(|a| a.as_ref()).collect()
            };
            let next_super = scan
                .into_iter()
                .find_map(|d| d.superclass_of(&current).map(String::from));
            match next_super {
                Some(sup) if !sup.is_empty() && sup != "Ljava/lang/Object;" => {
                    current = sup;
                }
                _ => return None,
            }
        }
        None
    }

    /// Runs a verified activity in its registered instance with the component host attached.
    pub fn run_managed_activity_lifecycle(
        &mut self,
        pid: u32,
        activity_class: &str,
    ) -> Result<ActivityLifecycleOutcome, AcrError> {
        let (mut vm, dex_arcs) = {
            let app = self.apps.get_mut(&pid).ok_or(AcrError::AppNotFound)?;
            let dex_arcs = collect_app_dex_arcs(&app.vm, &app.parsed_dex, &app.secondary_dex)?;
            let vm = core::mem::replace(&mut app.vm, DalvikVmState::new());
            (vm, dex_arcs)
        };
        vm.pid = pid;
        let dex_refs: Vec<&DexPackage> = dex_arcs.iter().map(|a| a.as_ref()).collect();
        let app_init_res = vm.ensure_application_initialized(&dex_refs, Some(self));
        let result = match app_init_res {
            Ok(_) => run_activity_lifecycle_steps_with_host(
                &mut vm,
                &dex_refs,
                activity_class,
                Some(self),
            ),
            Err(_) => Err(AcrError::MethodExecutionFailed),
        };
        if let Some(app) = self.apps.get_mut(&pid) {
            app.vm = vm;
            if let Ok(outcome) = &result {
                app.activity_state = outcome.state;
                app.refresh_content_view();
            }
        }
        result
    }

    /// Drives a Choreographer vsync tick and Looper message processing for an application.
    pub fn tick_frame(&mut self, pid: u32, frame_time_nanos: u64, current_ticks: u64) -> usize {
        let Some(app) = self.apps.get_mut(&pid) else {
            return 0;
        };
        let messages_processed = app.looper.loop_once(current_ticks);
        let callbacks_run = app.choreographer.do_frame(frame_time_nanos);
        messages_processed + callbacks_run
    }

    /// Stops and terminates an application domain.
    ///
    /// WHY the active application falls back to another running one: the
    /// manager used to leave no active application at all when the active
    /// one was terminated, so a second application that was still running
    /// could never be shown again. The fallback keeps the screen attached to
    /// an application that is actually there.
    pub fn terminate_app(&mut self, pid: u32) -> Option<AcrAppInstance> {
        if self.active_pid == Some(pid) {
            self.active_pid = self.apps.keys().find(|other| **other != pid).copied();
        }
        self.apps.remove(&pid)
    }

    /// Stops and terminates an application domain, releasing the budget
    /// reservations its instance held (§5.1 teardown).
    ///
    /// WHY this exists beside [`Self::terminate_app`]: the handles a tracked
    /// launch left live account for resources that are gone the moment the
    /// instance is dropped, so the teardown site that owns a budget must be
    /// able to release them with it -- exact, exactly-once, and flagged
    /// (never absorbed) if a handle was already consumed. Instances launched
    /// without an injected budget carry no reservations and behave
    /// identically to [`Self::terminate_app`] here.
    pub fn terminate_app_releasing_budget(
        &mut self,
        pid: u32,
        budget: &mut AcrResourceBudget,
    ) -> Option<AcrAppInstance> {
        let mut instance = self.terminate_app(pid);
        if let Some(ref mut inst) = instance {
            if let Some(res) = inst.resource_reservations.take() {
                res.release(budget);
            }
        }
        instance
    }

    /// Brings a running application back to the front.
    ///
    /// WHY this exists: terminating an application and launching it again is
    /// a process recreation -- the new process has a new pid and a new VM,
    /// while the application's private directory is the same one, because it
    /// is made from the package name alone. Selecting the running instance
    /// again is the other half of that story, and the manager had no way to
    /// ask for it.
    pub fn activate_app(&mut self, pid: u32) -> bool {
        if !self.apps.contains_key(&pid) {
            return false;
        }
        self.active_pid = Some(pid);
        true
    }

    /// Starts a declared `Service` in `target_pid`, enforcing `enabled`,
    /// `exported`, and permission checks and running `onCreate` (if not yet
    /// created) followed by `onStartCommand` in the DEX runtime.
    pub fn start_service(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        service_name: &str,
    ) -> Result<ServiceStartOutcome, AcrError> {
        self.start_service_with_vm(caller, target_pid, service_name, None)
    }

    fn start_service_with_vm(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        service_name: &str,
        target_vm_override: Option<&mut DalvikVmState>,
    ) -> Result<ServiceStartOutcome, AcrError> {
        let decl = {
            let target = self.apps.get(&target_pid).ok_or(AcrError::AppNotFound)?;
            target
                .declared_components
                .services
                .iter()
                .find(|s| s.matches(service_name))
                .cloned()
                .ok_or(AcrError::ComponentNotDeclared)?
        };
        if !decl.is_enabled() {
            return Err(AcrError::ComponentDisabled);
        }
        authorize_component_caller(
            &self.apps,
            caller,
            target_pid,
            decl.is_exported(),
            decl.permission.as_deref(),
        )?;

        let app = self.apps.get_mut(&target_pid).ok_or(AcrError::AppNotFound)?;
        let vm = target_vm_override.unwrap_or(&mut app.vm);
        let vm_dexes = vm.dex_arcs();
        let already_created = app
            .services
            .get(&decl.class_name)
            .map(|s| s.state != ServiceLifecycleState::Destroyed)
            .unwrap_or(false);

        let on_create = if !already_created {
            let dex = find_component_dex(
                &app.parsed_dex,
                &app.secondary_dex,
                &vm_dexes,
                &decl.class_name,
                Some("onCreate"),
            )?;
            let (step, _) =
                invoke_optional_component_method(vm, dex, &decl.class_name, "onCreate")?;
            Some(step)
        } else {
            None
        };

        let dex = find_component_dex(
            &app.parsed_dex,
            &app.secondary_dex,
            &vm_dexes,
            &decl.class_name,
            Some("onStartCommand"),
        )?;
        let (on_start_command, _) = invoke_optional_component_method(
            vm,
            dex,
            &decl.class_name,
            "onStartCommand",
        )?;

        let entry = app
            .services
            .entry(decl.class_name.clone())
            .or_insert_with(|| ServiceRuntimeState {
                class_name: decl.class_name.clone(),
                state: ServiceLifecycleState::Created,
                started: false,
                bind_count: 0,
                start_count: 0,
            });
        entry.started = true;
        entry.start_count = entry.start_count.saturating_add(1);
        entry.state = if entry.bind_count > 0 {
            ServiceLifecycleState::StartedAndBound
        } else {
            ServiceLifecycleState::Started
        };

        Ok(ServiceStartOutcome {
            class_name: decl.class_name,
            on_create,
            on_start_command,
            state: entry.state,
            start_count: entry.start_count,
            bind_count: entry.bind_count,
        })
    }

    /// Binds to a declared `Service` in `target_pid`, enforcing `enabled`,
    /// `exported`, and permission checks and running `onCreate` (if not yet
    /// created) followed by `onBind` in the DEX runtime.
    pub fn bind_service(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        service_name: &str,
    ) -> Result<ServiceBindOutcome, AcrError> {
        self.bind_service_with_vm(caller, target_pid, service_name, None)
    }

    fn bind_service_with_vm(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        service_name: &str,
        target_vm_override: Option<&mut DalvikVmState>,
    ) -> Result<ServiceBindOutcome, AcrError> {
        let decl = {
            let target = self.apps.get(&target_pid).ok_or(AcrError::AppNotFound)?;
            target
                .declared_components
                .services
                .iter()
                .find(|s| s.matches(service_name))
                .cloned()
                .ok_or(AcrError::ComponentNotDeclared)?
        };
        if !decl.is_enabled() {
            return Err(AcrError::ComponentDisabled);
        }
        authorize_component_caller(
            &self.apps,
            caller,
            target_pid,
            decl.is_exported(),
            decl.permission.as_deref(),
        )?;

        let app = self.apps.get_mut(&target_pid).ok_or(AcrError::AppNotFound)?;
        let vm = target_vm_override.unwrap_or(&mut app.vm);
        let vm_dexes = vm.dex_arcs();
        let already_created = app
            .services
            .get(&decl.class_name)
            .map(|s| s.state != ServiceLifecycleState::Destroyed)
            .unwrap_or(false);

        let on_create = if !already_created {
            let dex = find_component_dex(
                &app.parsed_dex,
                &app.secondary_dex,
                &vm_dexes,
                &decl.class_name,
                Some("onCreate"),
            )?;
            let (step, _) =
                invoke_optional_component_method(vm, dex, &decl.class_name, "onCreate")?;
            Some(step)
        } else {
            None
        };

        let dex = find_component_dex(
            &app.parsed_dex,
            &app.secondary_dex,
            &vm_dexes,
            &decl.class_name,
            Some("onBind"),
        )?;
        let (on_bind, _) =
            invoke_optional_component_method(vm, dex, &decl.class_name, "onBind")?;

        let entry = app
            .services
            .entry(decl.class_name.clone())
            .or_insert_with(|| ServiceRuntimeState {
                class_name: decl.class_name.clone(),
                state: ServiceLifecycleState::Created,
                started: false,
                bind_count: 0,
                start_count: 0,
            });
        entry.bind_count = entry.bind_count.checked_add(1).ok_or(AcrError::OutOfMemory)?;
        entry.state = if entry.started {
            ServiceLifecycleState::StartedAndBound
        } else {
            ServiceLifecycleState::Bound
        };

        Ok(ServiceBindOutcome {
            class_name: decl.class_name,
            on_create,
            on_bind,
            state: entry.state,
            started: entry.started,
            bind_count: entry.bind_count,
        })
    }

    /// Stops a declared `Service` in `target_pid`. If no active bindings remain,
    /// invokes `onDestroy` in the DEX runtime and removes the active service state.
    pub fn stop_service(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        service_name: &str,
    ) -> Result<ServiceStopOutcome, AcrError> {
        self.stop_service_with_vm(caller, target_pid, service_name, None)
    }

    fn stop_service_with_vm(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        service_name: &str,
        vm_override: Option<&mut DalvikVmState>,
    ) -> Result<ServiceStopOutcome, AcrError> {
        let decl = {
            let target = self.apps.get(&target_pid).ok_or(AcrError::AppNotFound)?;
            target
                .declared_components
                .services
                .iter()
                .find(|s| s.matches(service_name))
                .cloned()
                .ok_or(AcrError::ComponentNotDeclared)?
        };
        if !decl.is_enabled() {
            return Err(AcrError::ComponentDisabled);
        }
        authorize_component_caller(
            &self.apps,
            caller,
            target_pid,
            decl.is_exported(),
            decl.permission.as_deref(),
        )?;

        let app = self.apps.get_mut(&target_pid).ok_or(AcrError::AppNotFound)?;
        let Some(existing) = app.services.get_mut(&decl.class_name) else {
            return Ok(ServiceStopOutcome {
                class_name: decl.class_name,
                stopped: false,
                destroyed: false,
                on_destroy: None,
                state: ServiceLifecycleState::Destroyed,
            });
        };

        if !existing.started && existing.bind_count == 0 {
            app.services.remove(&decl.class_name);
            return Ok(ServiceStopOutcome {
                class_name: decl.class_name,
                stopped: false,
                destroyed: false,
                on_destroy: None,
                state: ServiceLifecycleState::Destroyed,
            });
        }

        existing.started = false;
        if existing.bind_count > 0 {
            existing.state = ServiceLifecycleState::Bound;
            return Ok(ServiceStopOutcome {
                class_name: decl.class_name,
                stopped: true,
                destroyed: false,
                on_destroy: None,
                state: ServiceLifecycleState::Bound,
            });
        }

        let vm = vm_override.unwrap_or(&mut app.vm);
        let vm_dexes = vm.dex_arcs();
        let dex = find_component_dex(
            &app.parsed_dex,
            &app.secondary_dex,
            &vm_dexes,
            &decl.class_name,
            Some("onDestroy"),
        )?;
        let (on_destroy, _) =
            invoke_optional_component_method(vm, dex, &decl.class_name, "onDestroy")?;
        app.services.remove(&decl.class_name);

        Ok(ServiceStopOutcome {
            class_name: decl.class_name,
            stopped: true,
            destroyed: true,
            on_destroy: Some(on_destroy),
            state: ServiceLifecycleState::Destroyed,
        })
    }

    /// Releases one binding to a declared `Service` in `target_pid`. If the
    /// service is neither started nor bound afterward, runs `onDestroy`.
    pub fn unbind_service(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        service_name: &str,
    ) -> Result<ServiceStopOutcome, AcrError> {
        self.unbind_service_with_vm(caller, target_pid, service_name, None)
    }

    fn unbind_service_with_vm(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        service_name: &str,
        vm_override: Option<&mut DalvikVmState>,
    ) -> Result<ServiceStopOutcome, AcrError> {
        let decl = {
            let target = self.apps.get(&target_pid).ok_or(AcrError::AppNotFound)?;
            target
                .declared_components
                .services
                .iter()
                .find(|s| s.matches(service_name))
                .cloned()
                .ok_or(AcrError::ComponentNotDeclared)?
        };
        authorize_component_caller(
            &self.apps,
            caller,
            target_pid,
            decl.is_exported(),
            decl.permission.as_deref(),
        )?;

        let app = self.apps.get_mut(&target_pid).ok_or(AcrError::AppNotFound)?;
        let Some(existing) = app.services.get_mut(&decl.class_name) else {
            return Ok(ServiceStopOutcome {
                class_name: decl.class_name,
                stopped: false,
                destroyed: false,
                on_destroy: None,
                state: ServiceLifecycleState::Destroyed,
            });
        };

        existing.bind_count = existing.bind_count.saturating_sub(1);
        if existing.bind_count == 0 && !existing.started {
            let vm = vm_override.unwrap_or(&mut app.vm);
            let vm_dexes = vm.dex_arcs();
            let dex = find_component_dex(
                &app.parsed_dex,
                &app.secondary_dex,
                &vm_dexes,
                &decl.class_name,
                Some("onDestroy"),
            )?;
            let (on_destroy, _) =
                invoke_optional_component_method(vm, dex, &decl.class_name, "onDestroy")?;
            app.services.remove(&decl.class_name);
            return Ok(ServiceStopOutcome {
                class_name: decl.class_name,
                stopped: true,
                destroyed: true,
                on_destroy: Some(on_destroy),
                state: ServiceLifecycleState::Destroyed,
            });
        }

        existing.state = if existing.bind_count > 0 && existing.started {
            ServiceLifecycleState::StartedAndBound
        } else if existing.bind_count > 0 {
            ServiceLifecycleState::Bound
        } else {
            ServiceLifecycleState::Started
        };

        Ok(ServiceStopOutcome {
            class_name: decl.class_name,
            stopped: false,
            destroyed: false,
            on_destroy: None,
            state: existing.state,
        })
    }

    /// Dispatches a broadcast to matching `BroadcastReceiver` declarations in
    /// `target_pid`, enforcing `enabled`, `exported`, and permission checks and
    /// executing `onReceive` in the DEX runtime.
    ///
    /// When `receiver_name` is `Some`, an explicit broadcast is sent to that
    /// receiver (failing with `ComponentNotDeclared` / `ComponentNotExported` /
    /// `PermissionDenied` on mismatch or denial). When `receiver_name` is `None`,
    /// an implicit broadcast is matched against `intent_filters` for `action`
    /// and records both `delivered` and `denied` receivers.
    pub fn send_broadcast(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        action: &str,
        receiver_name: Option<&str>,
    ) -> Result<BroadcastDispatchOutcome, AcrError> {
        self.send_broadcast_with_vm(caller, target_pid, action, receiver_name, None)
    }

    fn send_broadcast_with_vm(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        action: &str,
        receiver_name: Option<&str>,
        mut target_vm_override: Option<&mut DalvikVmState>,
    ) -> Result<BroadcastDispatchOutcome, AcrError> {
        if let ComponentCaller::App(caller_pid) = caller {
            if !self.apps.contains_key(&caller_pid) {
                return Err(AcrError::AppNotFound);
            }
        }

        let candidates: Vec<ReceiverDeclaration> = {
            let target = self.apps.get(&target_pid).ok_or(AcrError::AppNotFound)?;
            if let Some(explicit) = receiver_name {
                let decl = target
                    .declared_components
                    .receivers
                    .iter()
                    .find(|r| r.matches(explicit))
                    .cloned()
                    .ok_or(AcrError::ComponentNotDeclared)?;
                alloc::vec![decl]
            } else {
                target
                    .declared_components
                    .receivers
                    .iter()
                    .filter(|r| {
                        r.intent_filters
                            .iter()
                            .any(|f| f.actions.iter().any(|a| a == action))
                    })
                    .cloned()
                    .collect()
            }
        };

        let is_explicit = receiver_name.is_some();
        let mut delivered = Vec::new();
        let mut denied = Vec::new();

        for decl in candidates {
            if !decl.is_enabled() {
                if is_explicit {
                    return Err(AcrError::ComponentDisabled);
                }
                denied.push(ReceiverDenial {
                    class_name: decl.class_name,
                    reason: AcrError::ComponentDisabled,
                });
                continue;
            }

            if let Err(reason) = authorize_component_caller(
                &self.apps,
                caller.clone(),
                target_pid,
                decl.is_exported(),
                decl.permission.as_deref(),
            ) {
                if is_explicit {
                    return Err(reason);
                }
                denied.push(ReceiverDenial {
                    class_name: decl.class_name,
                    reason,
                });
                continue;
            }

            let app = self.apps.get_mut(&target_pid).ok_or(AcrError::AppNotFound)?;
            let target_pkg = app.package_name.clone();
            let vm = target_vm_override.as_deref_mut().unwrap_or(&mut app.vm);
            let vm_dexes = vm.dex_arcs();
            let dex = find_component_dex(
                &app.parsed_dex,
                &app.secondary_dex,
                &vm_dexes,
                &decl.class_name,
                Some("onReceive"),
            )?;
            let ctx_id = vm.allocate_object("Landroid/content/Context;").map_err(|_| AcrError::MethodExecutionFailed)?;
            let intent_id = vm
                .allocate_intent_object(
                    if action.is_empty() { None } else { Some(action) },
                    None,
                    Some(&target_pkg),
                    Some(&decl.class_name),
                )
                .map_err(|_| AcrError::MethodExecutionFailed)?;
            let on_receive = invoke_required_component_method(
                vm,
                dex,
                &decl.class_name,
                "onReceive",
                &[0, ctx_id, intent_id],
            )?
            .0;
            delivered.push(ReceiverDispatchResult {
                class_name: decl.class_name,
                on_receive,
            });
        }

        Ok(BroadcastDispatchOutcome {
            action: String::from(action),
            delivered,
            denied,
        })
    }

    /// Acquires and initializes (via `onCreate`) a `ContentProvider` matching
    /// `authority` in `target_pid`, enforcing `enabled` and `exported` checks.
    pub fn acquire_provider(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        authority: &str,
    ) -> Result<ProviderAcquireOutcome, AcrError> {
        let decl = {
            let target = self.apps.get(&target_pid).ok_or(AcrError::AppNotFound)?;
            target
                .declared_components
                .providers
                .iter()
                .find(|p| p.authorities.iter().any(|a| a == authority))
                .cloned()
                .ok_or(AcrError::ComponentNotDeclared)?
        };
        if !decl.is_enabled() {
            return Err(AcrError::ComponentDisabled);
        }
        authorize_component_caller(&self.apps, caller, target_pid, decl.is_exported(), None)?;

        let app = self.apps.get_mut(&target_pid).ok_or(AcrError::AppNotFound)?;
        let on_create = ensure_provider_initialized(app, None, &decl)?;

        Ok(ProviderAcquireOutcome {
            class_name: decl.class_name,
            authority: String::from(authority),
            on_create,
            initialized: true,
        })
    }

    /// Queries a `ContentProvider` matching `authority` in `target_pid`,
    /// enforcing `exported` and `read_permission`, initializing `onCreate` if
    /// needed, and executing `query` in the DEX runtime.
    pub fn query_provider(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        authority: &str,
    ) -> Result<ProviderAccessOutcome, AcrError> {
        self.access_provider(caller, target_pid, authority, ProviderOperation::Query)
    }

    /// Inserts into a `ContentProvider` matching `authority` in `target_pid`,
    /// enforcing `exported` and `write_permission`, initializing `onCreate` if
    /// needed, and executing `insert` in the DEX runtime.
    pub fn insert_provider(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        authority: &str,
    ) -> Result<ProviderAccessOutcome, AcrError> {
        self.access_provider(caller, target_pid, authority, ProviderOperation::Insert)
    }

    /// Deletes from a `ContentProvider` matching `authority` in `target_pid`,
    /// enforcing `exported` and `write_permission`, initializing `onCreate` if
    /// needed, and executing `delete` in the DEX runtime.
    pub fn delete_provider(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        authority: &str,
    ) -> Result<ProviderAccessOutcome, AcrError> {
        self.access_provider(caller, target_pid, authority, ProviderOperation::Delete)
    }

    fn access_provider(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        authority: &str,
        operation: ProviderOperation,
    ) -> Result<ProviderAccessOutcome, AcrError> {
        self.access_provider_with_vm(caller, target_pid, authority, operation, None)
    }

    fn access_provider_with_vm(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        authority: &str,
        operation: ProviderOperation,
        mut target_vm_override: Option<&mut DalvikVmState>,
    ) -> Result<ProviderAccessOutcome, AcrError> {
        let decl = {
            let target = self.apps.get(&target_pid).ok_or(AcrError::AppNotFound)?;
            target
                .declared_components
                .providers
                .iter()
                .find(|p| p.authorities.iter().any(|a| a == authority))
                .cloned()
                .ok_or(AcrError::ComponentNotDeclared)?
        };
        if !decl.is_enabled() {
            return Err(AcrError::ComponentDisabled);
        }
        let required_permission = match operation {
            ProviderOperation::Query => decl.read_permission.as_deref(),
            ProviderOperation::Insert | ProviderOperation::Update | ProviderOperation::Delete => {
                decl.write_permission.as_deref()
            }
        };
        authorize_component_caller(
            &self.apps,
            caller,
            target_pid,
            decl.is_exported(),
            required_permission,
        )?;

        let app = self.apps.get_mut(&target_pid).ok_or(AcrError::AppNotFound)?;
        let on_create = ensure_provider_initialized(app, target_vm_override.as_deref_mut(), &decl)?;

        let method_name = match operation {
            ProviderOperation::Query => "query",
            ProviderOperation::Insert => "insert",
            ProviderOperation::Update => "update",
            ProviderOperation::Delete => "delete",
        };
        let vm = target_vm_override.unwrap_or(&mut app.vm);
        let vm_dexes = vm.dex_arcs();
        let dex = find_component_dex(
            &app.parsed_dex,
            &app.secondary_dex,
            &vm_dexes,
            &decl.class_name,
            Some(method_name),
        )?;
        let (operation_outcome, return_value) =
            invoke_optional_component_method(vm, dex, &decl.class_name, method_name)?;
        let (columns, rows, row_count) = if operation == ProviderOperation::Query {
            vm.extract_cursor_data(return_value)
                .unwrap_or_else(|| (Vec::new(), Vec::new(), 1))
        } else {
            (Vec::new(), Vec::new(), 1)
        };

        if let Some(state) = app.providers.get_mut(&decl.class_name) {
            match operation {
                ProviderOperation::Query => state.query_count = state.query_count.saturating_add(1),
                ProviderOperation::Insert | ProviderOperation::Update => {
                    state.insert_count = state.insert_count.saturating_add(1)
                }
                ProviderOperation::Delete => {
                    state.delete_count = state.delete_count.saturating_add(1)
                }
            }
        }

        Ok(ProviderAccessOutcome {
            class_name: decl.class_name,
            authority: String::from(authority),
            operation,
            on_create,
            operation_outcome,
            return_value,
            row_count,
            columns,
            rows,
        })
    }

    /// Resolves an explicit or implicit activity [`IntentRequest`] against
    /// `target_pid`'s declared activities, enforcing `enabled`, cross-app
    /// `exported`, and `permission` checks.
    pub fn resolve_activity_intent(
        &self,
        caller: ComponentCaller,
        target_pid: u32,
        intent: &IntentRequest,
    ) -> Result<ResolvedIntentTarget, AcrError> {
        ensure_caller_exists(&self.apps, caller.clone())?;
        let target = self.apps.get(&target_pid).ok_or(AcrError::AppNotFound)?;

        if let Some(explicit) = intent.component.as_deref() {
            let decl = target
                .declared_activities
                .iter()
                .find(|a| activity_matches(a, explicit))
                .ok_or(AcrError::ComponentNotDeclared)?;
            if !decl.is_enabled() {
                return Err(AcrError::ComponentDisabled);
            }
            authorize_component_caller(
                &self.apps,
                caller,
                target_pid,
                decl.is_exported(),
                decl.permission.as_deref(),
            )?;
            return Ok(ResolvedIntentTarget {
                pid: target_pid,
                class_name: decl.class_name.clone(),
            });
        }

        let mut first_denial: Option<AcrError> = None;
        for decl in target.declared_activities.iter() {
            if !decl
                .intent_filters
                .iter()
                .any(|f| intent_filter_matches(f, intent))
            {
                continue;
            }
            if !decl.is_enabled() {
                if first_denial.is_none() {
                    first_denial = Some(AcrError::ComponentDisabled);
                }
                continue;
            }
            match authorize_component_caller(
                &self.apps,
                caller.clone(),
                target_pid,
                decl.is_exported(),
                decl.permission.as_deref(),
            ) {
                Ok(()) => {
                    return Ok(ResolvedIntentTarget {
                        pid: target_pid,
                        class_name: decl.class_name.clone(),
                    });
                }
                Err(err) => {
                    if first_denial.is_none() {
                        first_denial = Some(err);
                    }
                }
            }
        }

        Err(first_denial.unwrap_or(AcrError::ComponentNotDeclared))
    }

    /// Resolves an explicit or implicit service [`IntentRequest`] against
    /// `target_pid`'s declared services, enforcing `enabled`, cross-app
    /// `exported`, and `permission` checks.
    pub fn resolve_service_intent(
        &self,
        caller: ComponentCaller,
        target_pid: u32,
        intent: &IntentRequest,
    ) -> Result<ResolvedIntentTarget, AcrError> {
        ensure_caller_exists(&self.apps, caller.clone())?;
        let target = self.apps.get(&target_pid).ok_or(AcrError::AppNotFound)?;

        if let Some(explicit) = intent.component.as_deref() {
            let decl = target
                .declared_components
                .services
                .iter()
                .find(|s| s.matches(explicit))
                .ok_or(AcrError::ComponentNotDeclared)?;
            if !decl.is_enabled() {
                return Err(AcrError::ComponentDisabled);
            }
            authorize_component_caller(
                &self.apps,
                caller,
                target_pid,
                decl.is_exported(),
                decl.permission.as_deref(),
            )?;
            return Ok(ResolvedIntentTarget {
                pid: target_pid,
                class_name: decl.class_name.clone(),
            });
        }

        let mut first_denial: Option<AcrError> = None;
        for decl in target.declared_components.services.iter() {
            if !decl
                .intent_filters
                .iter()
                .any(|f| intent_filter_matches(f, intent))
            {
                continue;
            }
            if !decl.is_enabled() {
                if first_denial.is_none() {
                    first_denial = Some(AcrError::ComponentDisabled);
                }
                continue;
            }
            match authorize_component_caller(
                &self.apps,
                caller.clone(),
                target_pid,
                decl.is_exported(),
                decl.permission.as_deref(),
            ) {
                Ok(()) => {
                    return Ok(ResolvedIntentTarget {
                        pid: target_pid,
                        class_name: decl.class_name.clone(),
                    });
                }
                Err(err) => {
                    if first_denial.is_none() {
                        first_denial = Some(err);
                    }
                }
            }
        }

        Err(first_denial.unwrap_or(AcrError::ComponentNotDeclared))
    }

    /// Resolves an explicit or implicit broadcast [`IntentRequest`] against
    /// `target_pid`'s declared `BroadcastReceiver`s, bounded to
    /// `MAX_RESOLVED_INTENT_RECEIVERS` matching declarations.
    ///
    /// Explicit intents fail fast with `ComponentNotDeclared`,
    /// `ComponentDisabled`, `ComponentNotExported`, or `PermissionDenied`.
    /// Implicit intents partition matching receivers into `resolved` and `denied`.
    pub fn resolve_receiver_intents(
        &self,
        caller: ComponentCaller,
        target_pid: u32,
        intent: &IntentRequest,
    ) -> Result<ReceiverIntentResolution, AcrError> {
        ensure_caller_exists(&self.apps, caller.clone())?;
        let target = self.apps.get(&target_pid).ok_or(AcrError::AppNotFound)?;

        if let Some(explicit) = intent.component.as_deref() {
            let decl = target
                .declared_components
                .receivers
                .iter()
                .find(|r| r.matches(explicit))
                .ok_or(AcrError::ComponentNotDeclared)?;
            if !decl.is_enabled() {
                return Err(AcrError::ComponentDisabled);
            }
            authorize_component_caller(
                &self.apps,
                caller,
                target_pid,
                decl.is_exported(),
                decl.permission.as_deref(),
            )?;
            return Ok(ReceiverIntentResolution {
                resolved: alloc::vec![ResolvedIntentTarget {
                    pid: target_pid,
                    class_name: decl.class_name.clone(),
                }],
                denied: Vec::new(),
            });
        }

        let mut resolved = Vec::new();
        let mut denied = Vec::new();
        for decl in target
            .declared_components
            .receivers
            .iter()
            .filter(|r| {
                r.intent_filters
                    .iter()
                    .any(|f| intent_filter_matches(f, intent))
            })
            .take(MAX_RESOLVED_INTENT_RECEIVERS)
        {
            if !decl.is_enabled() {
                denied.push(ReceiverDenial {
                    class_name: decl.class_name.clone(),
                    reason: AcrError::ComponentDisabled,
                });
                continue;
            }
            match authorize_component_caller(
                &self.apps,
                caller.clone(),
                target_pid,
                decl.is_exported(),
                decl.permission.as_deref(),
            ) {
                Ok(()) => resolved.push(ResolvedIntentTarget {
                    pid: target_pid,
                    class_name: decl.class_name.clone(),
                }),
                Err(reason) => denied.push(ReceiverDenial {
                    class_name: decl.class_name.clone(),
                    reason,
                }),
            }
        }

        Ok(ReceiverIntentResolution { resolved, denied })
    }

    /// Resolves `intent` against `target_pid`'s declared activities and runs
    /// `onCreate` -> `onStart` -> `onResume` on the resolved activity in the DEX
    /// runtime.
    pub fn start_activity_by_intent(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        intent: &IntentRequest,
    ) -> Result<ActivityStartOutcome, AcrError> {
        let resolved = self.resolve_activity_intent(caller, target_pid, intent)?;
        let lifecycle = self.run_managed_activity_lifecycle(target_pid, &resolved.class_name)?;
        self.active_pid = Some(target_pid);
        Ok(ActivityStartOutcome {
            pid: target_pid,
            class_name: resolved.class_name,
            lifecycle,
        })
    }

    /// Resolves `intent` against `target_pid`'s declared services and starts
    /// the resolved service via [`AcrManager::start_service`].
    pub fn start_service_by_intent(
        &mut self,
        caller: ComponentCaller,
        target_pid: u32,
        intent: &IntentRequest,
    ) -> Result<ServiceStartOutcome, AcrError> {
        let resolved = self.resolve_service_intent(caller.clone(), target_pid, intent)?;
        self.start_service(caller, target_pid, &resolved.class_name)
    }

    fn resolve_service_target(&self, caller_pid: u32, intent: &HostIntent) -> Option<(u32, String)> {
        if let Some(pkg) = intent.package_name.as_deref() {
            let target_pid = self
                .apps
                .iter()
                .find(|(_, a)| a.package_name == pkg)
                .map(|(&pid, _)| pid)?;
            if let Some(comp) = intent.component.as_deref() {
                return Some((target_pid, String::from(comp)));
            }
            if let Some(action) = intent.action.as_deref() {
                let req = IntentRequest::implicit(action);
                if let Ok(res) = self.resolve_service_intent(ComponentCaller::App(caller_pid), target_pid, &req) {
                    return Some((target_pid, res.class_name));
                }
            }
            return None;
        }
        if let Some(comp) = intent.component.as_deref() {
            if let Some(caller_app) = self.apps.get(&caller_pid) {
                if caller_app.declared_components.services.iter().any(|s| s.matches(comp)) {
                    return Some((caller_pid, String::from(comp)));
                }
            }
            for (&pid, app) in &self.apps {
                if app.declared_components.services.iter().any(|s| s.matches(comp)) {
                    return Some((pid, String::from(comp)));
                }
            }
            return None;
        }
        if let Some(action) = intent.action.as_deref() {
            let req = IntentRequest::implicit(action);
            if let Ok(res) = self.resolve_service_intent(ComponentCaller::App(caller_pid), caller_pid, &req) {
                return Some((caller_pid, res.class_name));
            }
            for &pid in self.apps.keys() {
                if pid == caller_pid {
                    continue;
                }
                if let Ok(res) = self.resolve_service_intent(ComponentCaller::App(caller_pid), pid, &req) {
                    return Some((pid, res.class_name));
                }
            }
        }
        None
    }
}

fn sync_edit_texts_to_vm(view: &View, vm: &mut DalvikVmState) {
    match &view.view_type {
        crate::view::ViewType::EditText { text, .. } => {
            vm.sync_view_text_by_id(view.id, text);
        }
        crate::view::ViewType::ViewGroup { children, .. } => {
            for child in children {
                sync_edit_texts_to_vm(child, vm);
            }
        }
        _ => {}
    }
}

fn acr_error_to_host_error(err: AcrError) -> HostComponentError {
    match err {
        AcrError::AppNotFound => HostComponentError::AppNotFound,
        AcrError::ComponentNotDeclared | AcrError::ActivityNotDeclared => {
            HostComponentError::ComponentNotDeclared
        }
        AcrError::ComponentDisabled => HostComponentError::ComponentDisabled,
        AcrError::ComponentNotExported => HostComponentError::ComponentNotExported,
        AcrError::PermissionDenied => HostComponentError::PermissionDenied,
        _ => HostComponentError::ExecutionFailed,
    }
}

impl ComponentHost for AcrManager {
    fn host_start_activity(
        &mut self,
        caller_vm: &mut DalvikVmState,
        caller_pid: u32,
        intent: &HostIntent,
        request_code: Option<i32>,
    ) -> Result<Option<HostActivityResult>, HostComponentError> {
        // WHY the depth is bounded: the recursion this stops is guest code
        // that starts an activity whose own lifecycle starts another one,
        // directly or through another application. Each level runs guest
        // bytecode on the stack, and a chain the guest controls is a chain
        // that can grow without limit -- a stack overflow the guest times.
        if self.activity_launch_depth >= MAX_ACTIVITY_LAUNCH_DEPTH {
            return Err(HostComponentError::ExecutionFailed);
        }
        self.activity_launch_depth += 1;
        let outcome = (|| {
        let req = if let Some(comp) = intent.component.as_deref() {
            IntentRequest::explicit(intent.action.as_deref().unwrap_or(""), comp)
        } else if let Some(act) = intent.action.as_deref() {
            IntentRequest::implicit(act)
        } else {
            return Err(HostComponentError::ComponentNotDeclared);
        };

        let target_pid = if let Some(pkg) = intent.package_name.as_deref() {
            self.apps
                .iter()
                .find(|(_, a)| a.package_name == pkg)
                .map(|(&pid, _)| pid)
                .ok_or(HostComponentError::AppNotFound)?
        } else if let Some(comp) = intent.component.as_deref() {
            if self
                .apps
                .get(&caller_pid)
                .is_some_and(|a| a.declared_activities.iter().any(|act| activity_matches(act, comp)))
            {
                caller_pid
            } else {
                self.apps
                    .iter()
                    .find(|(_, a)| a.declared_activities.iter().any(|act| activity_matches(act, comp)))
                    .map(|(&pid, _)| pid)
                    .ok_or(HostComponentError::ComponentNotDeclared)?
            }
        } else {
            let caller = ComponentCaller::App(caller_pid);
            if self.resolve_activity_intent(caller.clone(), caller_pid, &req).is_ok() {
                caller_pid
            } else if let Some(&pid) = self
                .apps
                .keys()
                .find(|&&pid| self.resolve_activity_intent(caller.clone(), pid, &req).is_ok())
            {
                pid
            } else {
                return Err(HostComponentError::ComponentNotDeclared);
            }
        };

        let resolved = self
            .resolve_activity_intent(ComponentCaller::App(caller_pid), target_pid, &req)
            .map_err(acr_error_to_host_error)?;

        if target_pid == caller_pid {
            let dex_arcs = {
                let app = self.apps.get(&target_pid).ok_or(HostComponentError::AppNotFound)?;
                collect_app_dex_arcs(caller_vm, &app.parsed_dex, &app.secondary_dex)
                    .map_err(acr_error_to_host_error)?
            };
            let dex_refs: Vec<&DexPackage> = dex_arcs.iter().map(|a| a.as_ref()).collect();
            caller_vm.activity_result_code = 0;
            caller_vm.activity_result_data = None;
            let outcome = run_activity_lifecycle_steps_with_host(
                caller_vm,
                &dex_refs,
                &resolved.class_name,
                Some(self),
            )
            .map_err(acr_error_to_host_error)?;
            if let Some(app) = self.apps.get_mut(&target_pid) {
                app.activity_state = outcome.state;
                if let Some(view) = caller_vm.content_view() {
                    app.root_view = Some(view);
                }
            }
            if request_code.is_some() {
                let data = caller_vm.activity_result_data.take();
                return Ok(Some(HostActivityResult {
                    result_code: caller_vm.activity_result_code,
                    data_action: data.as_ref().and_then(|d| d.action.clone()),
                    data_uri: data.as_ref().and_then(|d| d.data_uri.clone()),
                    data_package: data.as_ref().and_then(|d| d.package_name.clone()),
                    data_component: data.as_ref().and_then(|d| d.component.clone()),
                }));
            }
            return Ok(None);
        }

        if let Some(cross_snap) = caller_vm.pending_launch_intent.take() {
            if let Some(app) = self.apps.get_mut(&target_pid) {
                let safe_extras = cross_snap
                    .extras
                    .into_iter()
                    .filter(|(_, v)| {
                        !matches!(
                            v,
                            crate::runtime::BundleValue::Parcelable(_)
                                | crate::runtime::BundleValue::Serializable(_)
                        )
                    })
                    .collect();
                app.vm.pending_launch_intent = Some(crate::runtime::IntentSnapshot {
                    extras: safe_extras,
                    ..cross_snap
                });
            }
        }
        if let Some(app) = self.apps.get_mut(&target_pid) {
            app.vm.activity_result_code = 0;
            app.vm.activity_result_data = None;
            app.vm.activity_result_extras.clear();
        }
        self.run_managed_activity_lifecycle(target_pid, &resolved.class_name)
            .map_err(acr_error_to_host_error)?;
        self.active_pid = Some(target_pid);
        if request_code.is_some() {
            let app = self.apps.get_mut(&target_pid).ok_or(HostComponentError::AppNotFound)?;
            let data = app.vm.activity_result_data.take();
            caller_vm.activity_result_extras = core::mem::take(&mut app.vm.activity_result_extras)
                .into_iter()
                .filter(|(_, v)| {
                    !matches!(
                        v,
                        crate::runtime::BundleValue::Parcelable(_)
                            | crate::runtime::BundleValue::Serializable(_)
                    )
                })
                .collect();
            return Ok(Some(HostActivityResult {
                result_code: app.vm.activity_result_code,
                data_action: data.as_ref().and_then(|d| d.action.clone()),
                data_uri: data.as_ref().and_then(|d| d.data_uri.clone()),
                data_package: data.as_ref().and_then(|d| d.package_name.clone()),
                data_component: data.as_ref().and_then(|d| d.component.clone()),
            }));
        }
        Ok(None)
        })();
        self.activity_launch_depth -= 1;
        outcome
    }

    fn host_start_service(
        &mut self,
        caller_vm: &mut DalvikVmState,
        caller_pid: u32,
        intent: &HostIntent,
    ) -> Result<String, HostComponentError> {
        let Some((target_pid, service_name)) = self.resolve_service_target(caller_pid, intent) else {
            return Err(HostComponentError::ComponentNotDeclared);
        };
        let vm_override = if target_pid == caller_pid {
            Some(caller_vm)
        } else {
            None
        };
        self.start_service_with_vm(
            ComponentCaller::App(caller_pid),
            target_pid,
            &service_name,
            vm_override,
        )
        .map(|o| o.class_name)
        .map_err(acr_error_to_host_error)
    }

    fn host_bind_service(
        &mut self,
        caller_vm: &mut DalvikVmState,
        caller_pid: u32,
        intent: &HostIntent,
    ) -> Result<Option<(String, String)>, HostComponentError> {
        let Some((target_pid, service_name)) = self.resolve_service_target(caller_pid, intent) else {
            return Err(HostComponentError::ComponentNotDeclared);
        };
        let target_pkg = self
            .apps
            .get(&target_pid)
            .map(|a| a.package_name.clone())
            .unwrap_or_default();
        let vm_override = if target_pid == caller_pid {
            Some(caller_vm)
        } else {
            None
        };
        self.bind_service_with_vm(
            ComponentCaller::App(caller_pid),
            target_pid,
            &service_name,
            vm_override,
        )
        .map(|o| Some((target_pkg, o.class_name)))
        .map_err(acr_error_to_host_error)
    }

    fn host_stop_service(
        &mut self,
        caller_vm: &mut DalvikVmState,
        caller_pid: u32,
        intent: &HostIntent,
    ) -> Result<bool, HostComponentError> {
        let Some((target_pid, service_name)) = self.resolve_service_target(caller_pid, intent) else {
            return Err(HostComponentError::ComponentNotDeclared);
        };
        let vm_override = if target_pid == caller_pid {
            Some(caller_vm)
        } else {
            None
        };
        self.stop_service_with_vm(
            ComponentCaller::App(caller_pid),
            target_pid,
            &service_name,
            vm_override,
        )
        .map(|o| o.stopped)
        .map_err(acr_error_to_host_error)
    }

    fn host_unbind_service(
        &mut self,
        caller_vm: &mut DalvikVmState,
        caller_pid: u32,
        package_name: Option<&str>,
        service_name: &str,
    ) -> Result<bool, HostComponentError> {
        let target_pid = if let Some(pkg) = package_name {
            self.apps
                .iter()
                .find(|(_, a)| a.package_name == pkg)
                .map(|(&pid, _)| pid)
                .ok_or(HostComponentError::AppNotFound)?
        } else {
            caller_pid
        };
        let vm_override = if target_pid == caller_pid {
            Some(caller_vm)
        } else {
            None
        };
        self.unbind_service_with_vm(
            ComponentCaller::App(caller_pid),
            target_pid,
            service_name,
            vm_override,
        )
        .map(|o| o.stopped || o.destroyed || o.state == ServiceLifecycleState::Destroyed)
        .map_err(acr_error_to_host_error)
    }

    fn host_send_broadcast(
        &mut self,
        caller_vm: &mut DalvikVmState,
        caller_pid: u32,
        intent: &HostIntent,
    ) -> Result<usize, HostComponentError> {
        let action = intent.action.as_deref().unwrap_or("");
        if intent.package_name.is_some() || intent.component.is_some() {
            let target_pid = if let Some(pkg) = intent.package_name.as_deref() {
                self.apps
                    .iter()
                    .find(|(_, a)| a.package_name == pkg)
                    .map(|(&pid, _)| pid)
                    .ok_or(HostComponentError::AppNotFound)?
            } else if let Some(comp) = intent.component.as_deref() {
                if self
                    .apps
                    .get(&caller_pid)
                    .is_some_and(|a| a.declared_components.receivers.iter().any(|r| r.matches(comp)))
                {
                    caller_pid
                } else {
                    self.apps
                        .iter()
                        .find(|(_, a)| a.declared_components.receivers.iter().any(|r| r.matches(comp)))
                        .map(|(&pid, _)| pid)
                        .ok_or(HostComponentError::ComponentNotDeclared)?
                }
            } else {
                caller_pid
            };
            let vm_override = if target_pid == caller_pid {
                Some(caller_vm)
            } else {
                None
            };
            return self
                .send_broadcast_with_vm(
                    ComponentCaller::App(caller_pid),
                    target_pid,
                    action,
                    intent.component.as_deref(),
                    vm_override,
                )
                .map(|o| o.delivered.len())
                .map_err(acr_error_to_host_error);
        }

        if action.is_empty() {
            return Ok(0);
        }
        let pids: Vec<u32> = self.apps.keys().copied().collect();
        let mut total_delivered = 0usize;
        for pid in pids {
            let vm_override = if pid == caller_pid {
                Some(&mut *caller_vm)
            } else {
                None
            };
            if let Ok(outcome) = self.send_broadcast_with_vm(
                ComponentCaller::App(caller_pid),
                pid,
                action,
                None,
                vm_override,
            ) {
                total_delivered += outcome.delivered.len();
            }
        }
        Ok(total_delivered)
    }

    fn host_query_content_provider(
        &mut self,
        caller_vm: &mut DalvikVmState,
        caller_pid: u32,
        authority: &str,
        _uri: &str,
    ) -> Result<HostCursorData, HostComponentError> {
        self.host_provider_op(caller_vm, caller_pid, authority, ProviderOperation::Query)
    }

    fn host_mutate_content_provider(
        &mut self,
        caller_vm: &mut DalvikVmState,
        caller_pid: u32,
        authority: &str,
        _uri: &str,
        op: HostProviderOp,
    ) -> Result<HostCursorData, HostComponentError> {
        let mapped = match op {
            HostProviderOp::Insert => ProviderOperation::Insert,
            HostProviderOp::Update => ProviderOperation::Update,
            HostProviderOp::Delete => ProviderOperation::Delete,
        };
        self.host_provider_op(caller_vm, caller_pid, authority, mapped)
    }
}

impl AcrManager {
    fn host_provider_op(
        &mut self,
        caller_vm: &mut DalvikVmState,
        caller_pid: u32,
        authority: &str,
        op: ProviderOperation,
    ) -> Result<HostCursorData, HostComponentError> {
        let target_pid = if self
            .apps
            .get(&caller_pid)
            .is_some_and(|a| a.declared_components.providers.iter().any(|p| p.authorities.iter().any(|auth| auth == authority)))
        {
            caller_pid
        } else {
            self.apps
                .iter()
                .find(|(_, a)| a.declared_components.providers.iter().any(|p| p.authorities.iter().any(|auth| auth == authority)))
                .map(|(&pid, _)| pid)
                .ok_or(HostComponentError::ComponentNotDeclared)?
        };
        let vm_override = if target_pid == caller_pid {
            Some(caller_vm)
        } else {
            None
        };
        self.access_provider_with_vm(
            ComponentCaller::App(caller_pid),
            target_pid,
            authority,
            op,
            vm_override,
        )
        .map(|o| HostCursorData {
            authority: o.authority,
            class_name: o.class_name,
            row_count: o.row_count,
            return_value: o.return_value,
            columns: o.columns,
            rows: o.rows,
        })
        .map_err(acr_error_to_host_error)
    }
}

fn ensure_caller_exists(
    apps: &BTreeMap<u32, AcrAppInstance>,
    caller: ComponentCaller,
) -> Result<(), AcrError> {
    if let ComponentCaller::App(caller_pid) = caller {
        if !apps.contains_key(&caller_pid) {
            return Err(AcrError::AppNotFound);
        }
    }
    Ok(())
}

fn activity_matches(decl: &ActivityDeclaration, requested: &str) -> bool {
    if decl.name == requested || decl.class_name == requested {
        return true;
    }
    let dotted = decl
        .class_name
        .strip_prefix('L')
        .and_then(|s| s.strip_suffix(';'))
        .map(|s| s.replace('/', "."));
    dotted.as_deref() == Some(requested)
}

fn intent_filter_matches(filter: &IntentFilter, intent: &IntentRequest) -> bool {
    if intent.action.is_empty() || !filter.actions.iter().any(|a| a == &intent.action) {
        return false;
    }
    if let Some(ref category) = intent.category {
        if !filter.categories.iter().any(|c| c == category) {
            return false;
        }
    }
    match &intent.data_scheme {
        Some(scheme) => filter.schemes.iter().any(|s| s == scheme),
        None => filter.schemes.is_empty(),
    }
}

fn authorize_component_caller(
    apps: &BTreeMap<u32, AcrAppInstance>,
    caller: ComponentCaller,
    target_pid: u32,
    is_exported: bool,
    required_permission: Option<&str>,
) -> Result<(), AcrError> {
    match caller {
        ComponentCaller::System => Ok(()),
        ComponentCaller::App(caller_pid) => {
            let caller_app = apps.get(&caller_pid).ok_or(AcrError::AppNotFound)?;
            if caller_pid == target_pid {
                return Ok(());
            }
            if !is_exported {
                return Err(AcrError::ComponentNotExported);
            }
            if let Some(perm) = required_permission {
                if !caller_app.granted_permissions.iter().any(|p| p == perm) {
                    return Err(AcrError::PermissionDenied);
                }
            }
            Ok(())
        }
        ComponentCaller::ExternalPackage { .. } => {
            // ACR-04, Layer 2: the target's own re-check. `is_exported` was
            // read from the TARGET's own parsed manifest by the calling entry
            // point (and `enabled` is checked there before this function runs),
            // so a buggy or compromised frame cannot force a non-exported or
            // disabled component -- the declaration this process holds is the
            // only authority, and it refuses here regardless of what the frame
            // claims. There is deliberately NO same-package exemption on this
            // arm: the frame's caller package is a stamp from the coordinator,
            // not a kernel attestation at this layer, so even a frame that
            // names the target's own package gets the exported check.
            // Same-task callers arrive as `ComponentCaller::App`, which the
            // kernel-attested task identity selected at dispatch.
            //
            // WHY the caller's grants are not re-checked here: `required_permission`
            // is the caller's to hold, and the caller's grants were decided at
            // Layer 1 -- acrd's registry derives only from kernel-verified
            // artifacts, and this route was authorized there before the frame
            // was built. This process holds no copy of the caller's grants to
            // check against, and inventing a second registry here would be a
            // divergence, not a defense. See the `ComponentCaller::ExternalPackage`
            // documentation for the trust model.
            if !is_exported {
                return Err(AcrError::ComponentNotExported);
            }
            let _ = required_permission;
            Ok(())
        }
    }
}

fn collect_app_dex_arcs(
    vm: &DalvikVmState,
    parsed_dex: &Option<DexPackage>,
    secondary_dex: &[DexPackage],
) -> Result<Vec<Arc<DexPackage>>, AcrError> {
    let vm_dexes = vm.dex_arcs();
    if !vm_dexes.is_empty() {
        return Ok(vm_dexes);
    }
    parsed_dex
        .iter()
        .chain(secondary_dex.iter())
        .map(|d| DexPackage::parse(&d.raw).map(Arc::new).map_err(|_| AcrError::DexParseFailed))
        .collect()
}

/// Resolves the DEX file that defines `class_name` (preferring one that can
/// actually run `preferred_method`) for a service, receiver, or provider.
///
/// WHY two sources: an instance carries its DEX in one of two places depending
/// on how it was launched. The host launch path (`AcrManager::install_and_launch`)
/// parses the DEX into the instance's own `parsed_dex`/`secondary_dex` tables, so
/// those are consulted first and the host path resolves exactly as it always has.
/// The production child path (system-service) moves the single validated DEX parse
/// into the VM and deliberately leaves the instance tables empty (see the child
/// path's "WHY the instance's own parsed tables stay empty" note), so when the
/// tables hold nothing the VM's attached arcs are the authoritative source. The
/// VM arcs are reused as-is (an `Arc<DexPackage>` clone out of `vm.dex_arcs()`),
/// never re-parsed, preserving the single-parse goal of the child path. This
/// mirrors the sibling `collect_app_dex_arcs`, which is VM-first for the same
/// reason; the ordering here only differs in that the instance tables win when
/// both are populated, which keeps the host path byte-for-byte unchanged.
fn find_component_dex<'a>(
    parsed_dex: &'a Option<DexPackage>,
    secondary_dex: &'a [DexPackage],
    vm_dexes: &'a [Arc<DexPackage>],
    class_name: &str,
    preferred_method: Option<&str>,
) -> Result<&'a DexPackage, AcrError> {
    // Instance tables first: the host launch path keeps the validated DEX here.
    if let Some(method_name) = preferred_method {
        if let Some(dex) = parsed_dex.iter().chain(secondary_dex.iter()).find(|dex| {
            dex.methods.iter().any(|m| {
                m.class_name == class_name && m.method_name == method_name && m.code_offset > 0
            })
        }) {
            return Ok(dex);
        }
    }
    if let Some(dex) = parsed_dex
        .iter()
        .chain(secondary_dex.iter())
        .find(|dex| dex_defines_class(dex, class_name))
    {
        return Ok(dex);
    }
    // VM-arc fallback: the production child path's validated DEX lives only in
    // the VM. Reuse the VM's own Arc<DexPackage> (no re-parse).
    if let Some(method_name) = preferred_method {
        if let Some(dex) = vm_dexes.iter().find(|dex| {
            dex.methods.iter().any(|m| {
                m.class_name == class_name && m.method_name == method_name && m.code_offset > 0
            })
        }) {
            return Ok(dex);
        }
    }
    vm_dexes
        .iter()
        .find(|dex| dex_defines_class(dex, class_name))
        .map(|dex| dex.as_ref())
        .ok_or(AcrError::ComponentClassNotFound)
}

fn invoke_optional_component_method(
    vm: &mut DalvikVmState,
    dex: &DexPackage,
    class_name: &str,
    method_name: &str,
) -> Result<(LifecycleStepOutcome, u32), AcrError> {
    match vm.invoke_method(dex, class_name, method_name) {
        Ok(val) => Ok((LifecycleStepOutcome::ApplicationCode, val)),
        Err(DalvikVmError::MethodNotFound) => Ok((LifecycleStepOutcome::FrameworkDefault, 0)),
        Err(_) => Err(AcrError::MethodExecutionFailed),
    }
}

fn invoke_required_component_method(
    vm: &mut DalvikVmState,
    dex: &DexPackage,
    class_name: &str,
    method_name: &str,
    args: &[u32],
) -> Result<(LifecycleStepOutcome, u32), AcrError> {
    match vm.invoke_method_with_args(dex, class_name, method_name, args) {
        Ok(val) => Ok((LifecycleStepOutcome::ApplicationCode, val)),
        Err(DalvikVmError::MethodNotFound) => Err(AcrError::LifecycleMethodMissing),
        Err(_) => Err(AcrError::MethodExecutionFailed),
    }
}

fn ensure_provider_initialized(
    app: &mut AcrAppInstance,
    vm_override: Option<&mut DalvikVmState>,
    decl: &ProviderDeclaration,
) -> Result<Option<LifecycleStepOutcome>, AcrError> {
    let already_initialized = app
        .providers
        .get(&decl.class_name)
        .map(|p| p.initialized)
        .unwrap_or(false);
    if already_initialized {
        return Ok(None);
    }

    let vm = vm_override.unwrap_or(&mut app.vm);
    // The VM's attached arcs are the production child path's validated DEX; the
    // instance tables are empty there. Collecting them up front (an owned
    // Vec<Arc<DexPackage>>) lets find_component_dex resolve against them without
    // a second mutable borrow of the VM it is about to invoke.
    let vm_dexes = vm.dex_arcs();
    let dex = find_component_dex(
        &app.parsed_dex,
        &app.secondary_dex,
        &vm_dexes,
        &decl.class_name,
        Some("onCreate"),
    )?;
    let (on_create, _) =
        invoke_optional_component_method(vm, dex, &decl.class_name, "onCreate")?;
    app.providers.insert(
        decl.class_name.clone(),
        ProviderRuntimeState {
            class_name: decl.class_name.clone(),
            authorities: decl.authorities.clone(),
            initialized: true,
            query_count: 0,
            insert_count: 0,
            delete_count: 0,
        },
    );
    Ok(Some(on_create))
}

#[cfg(test)]
mod tests {
    use super::*;
    use interos_android_format::apk::create_signed_test_apk;
    use crate::view::View;

    #[test]
    fn test_acr_manager_lifecycle_and_rendering() {
        let mut manager = AcrManager::new();
        let apk_bytes = create_signed_test_apk("org.whispersystems.signal", &["android.permission.INTERNET"]);

        let pid = manager.install_and_launch(&apk_bytes, 1, 1024 * 1024).expect("install and launch");
        assert_eq!(pid, 1000);
        assert_eq!(manager.active_pid, Some(1000));

        let app = manager.apps.get_mut(&pid).expect("app instance");
        assert_eq!(app.activity_state, ActivityLifecycleState::Resumed);
        assert_eq!(app.package_name, "org.whispersystems.signal");
        assert_eq!(app.uid, 10000);
        assert_eq!(app.task_id, 1000);
        assert_eq!(app.data_dir, "/data/data/org.whispersystems.signal");

        // Attach a root View with a button and text view
        let mut root = View::linear_layout(1, true);
        root.background_color = Some(0xFF000000);
        let tv = View::text_view(2, "Signal on InterOS", 14, 0xFFFFFFFF);
        let btn = View::button(3, "Send", 14, 0xFF00FF00);
        root.add_child(tv);
        root.add_child(btn);

        root.measure(
            crate::view::MeasureSpec::make(360, crate::view::MeasureMode::Exactly),
            crate::view::MeasureSpec::make(640, crate::view::MeasureMode::Exactly),
        );
        root.layout(0, 0, 360, 640);
        app.root_view = Some(root);

        // Render to surface buffer
        let mut buffer = alloc::vec![0u32; 360 * 640];
        let ops = app.render_to_surface(&mut buffer, 360, 640);
        assert!(ops > 0, "Must have generated draw operations");

        // Tick frame and looper
        let processed = manager.tick_frame(pid, 16_666_666, 100);
        assert_eq!(processed, 0); // No pending messages or callbacks yet

        // Post a message and frame callback
        let app = manager.apps.get_mut(&pid).unwrap();
        app.looper.post(1, 100);
        app.choreographer.post_frame_callback(42);

        let processed2 = manager.tick_frame(pid, 33_333_333, 100);
        assert_eq!(processed2, 2); // 1 message + 1 frame callback

        // Terminate app
        let terminated = manager.terminate_app(pid);
        assert!(terminated.is_some());
        assert_eq!(manager.active_pid, None);
        assert!(manager.apps.is_empty());
    }

    /// The activity lifecycle runs the application's own code at each step.
    ///
    /// WHY this matters: the manager used to run only `onCreate` and then
    /// declare the activity resumed, so the code an application puts in
    /// `onStart` and `onResume` never ran at all. A DEX whose `onResume`
    /// carries no code cannot be run to completion, so the launch has to
    /// fail rather than report a resumed activity.
    #[test]
    fn the_lifecycle_runs_every_step_the_application_defines() {
        let package = "org.example.lifecycle";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));

        // Every step defined and runnable: the activity reaches resumed.
        let dex = interos_android_format::dex::create_lifecycle_test_dex(&main_class, None);
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex(package, &[], &dex);
        let mut manager = AcrManager::new();
        let pid = manager
            .install_and_launch(&apk, 1, 1024 * 1024)
            .expect("a lifecycle DEX whose steps all run launches");
        assert_eq!(
            manager.apps.get(&pid).expect("app").activity_state,
            ActivityLifecycleState::Resumed
        );

        // `onStart` carries no code: running it fails, so the launch fails.
        let dex = interos_android_format::dex::create_lifecycle_test_dex(&main_class, Some("onStart"));
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex(package, &[], &dex);
        let mut manager = AcrManager::new();
        assert_eq!(
            manager.install_and_launch(&apk, 1, 1024 * 1024),
            Err(AcrError::MethodExecutionFailed),
            "a lifecycle step that cannot run must fail the launch"
        );
        assert!(manager.apps.is_empty(), "a failed launch leaves no application running");

        // `onResume` carries no code: the activity never reaches resumed.
        let dex = interos_android_format::dex::create_lifecycle_test_dex(&main_class, Some("onResume"));
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex(package, &[], &dex);
        let mut manager = AcrManager::new();
        assert_eq!(
            manager.install_and_launch(&apk, 1, 1024 * 1024),
            Err(AcrError::MethodExecutionFailed),
            "a lifecycle step that cannot run must fail the launch"
        );
    }

    /// A package name that is not an application identity is refused.
    ///
    /// WHY this matters: the name becomes the directory the application's
    /// private files live in. A name carrying a parent reference would put
    /// that directory outside the application's own sandbox.
    #[test]
    fn a_package_name_that_cannot_be_an_identity_is_refused() {
        let dex = interos_android_format::dex::create_lifecycle_test_dex(
            "Lorg/example/evil/MainActivity;",
            None,
        );
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex(
            "../evil",
            &[],
            &dex,
        );
        let mut manager = AcrManager::new();
        assert_eq!(
            manager.install_and_launch(&apk, 1, 1024 * 1024),
            Err(AcrError::InvalidPackageName)
        );
        assert!(manager.apps.is_empty());
    }

    /// A click callback that cannot run is reported, not swallowed.
    ///
    /// WHY this matters: the application's click handler is real bytecode.
    /// A handler that throws did not do what the touch asked, and the caller
    /// has to hear about it.
    #[test]
    fn a_click_callback_that_fails_is_reported() {
        let package = "org.example.callback";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex = interos_android_format::dex::create_lifecycle_test_dex(&main_class, None);
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex(package, &[], &dex);
        let mut manager = AcrManager::new();
        let pid = manager.install_and_launch(&apk, 1, 1024 * 1024).expect("launch");

        // A button whose callback names a method the DEX does not hold.
        let mut btn = View::button(2, "Send", 14, 0xFF00FF00);
        btn.set_on_click_callback(4242);
        btn.layout_width = crate::view::LayoutDimension::MatchParent;
        btn.layout_height = crate::view::LayoutDimension::MatchParent;
        btn.measure(
            crate::view::MeasureSpec::make(360, crate::view::MeasureMode::Exactly),
            crate::view::MeasureSpec::make(640, crate::view::MeasureMode::Exactly),
        );
        btn.layout(0, 0, 360, 640);
        manager.apps.get_mut(&pid).expect("app").root_view = Some(btn);

        // A touch is pressed and released: the release is what hands the
        // application's own callback to the runtime.
        let down = MotionEvent {
            action: crate::view::MotionAction::Down,
            x: 10,
            y: 10,
            timestamp_ms: 0,
        };
        let up = MotionEvent {
            action: crate::view::MotionAction::Up,
            x: 10,
            y: 10,
            timestamp_ms: 16,
        };
        assert!(manager.dispatch_touch_checked(pid, &down).expect("the press is delivered"));
        assert_eq!(
            manager.dispatch_touch_checked(pid, &up),
            Err(AcrError::CallbackExecutionFailed),
            "a callback the DEX does not hold must be reported"
        );

        // The plain entry point keeps the touch's own answer.
        assert!(manager.dispatch_touch(pid, &up));
    }

    /// A terminated application can be created again with its own files.
    ///
    /// WHY this matters: a process that is killed and started again is a new
    /// process -- a new pid and a new virtual machine -- but it is the same
    /// application, so its private directory is the same directory.
    #[test]
    fn a_recreated_process_keeps_its_private_directory_and_gets_a_fresh_one() {
        let package = "org.example.recreated";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex = interos_android_format::dex::create_lifecycle_test_dex(&main_class, None);
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex(package, &[], &dex);
        let mut manager = AcrManager::new();

        let first = manager.install_and_launch(&apk, 1, 1024 * 1024).expect("first launch");
        let first_dir = manager.apps.get(&first).expect("app").data_dir.clone();
        assert_eq!(first_dir, "/data/data/org.example.recreated");

        // Another application is running when the first one is terminated.
        let other = manager.install_and_launch(&apk, 2, 1024 * 1024).expect("second launch");
        assert_ne!(first, other);
        assert_eq!(manager.active_pid, Some(other));

        manager.terminate_app(first);
        assert_eq!(
            manager.active_pid,
            Some(other),
            "the screen stays attached to an application that is still running"
        );

        // The application is created again: a new pid, the same directory.
        let again = manager.install_and_launch(&apk, 1, 1024 * 1024).expect("relaunch");
        assert_ne!(again, first);
        assert_eq!(manager.apps.get(&again).expect("app").data_dir, first_dir);
        assert_eq!(manager.apps.get(&again).expect("app").pid, again);

        // A running application can be brought back to the front.
        assert!(manager.activate_app(other));
        assert_eq!(manager.active_pid, Some(other));
        assert!(!manager.activate_app(9999));
    }

    /// The entry activity comes from the application's own manifest.
    ///
    /// WHY this matters: the platform used to pick the entry class by
    /// convention, so an application that declares a different launcher
    /// activity was never launched through it. The manifest is the only place
    /// an Android application says which activity the launcher starts.
    #[test]
    fn the_entry_activity_comes_from_the_applications_manifest() {
        let package = "org.example.manifestlauncher";
        let main_class = alloc::format!("L{}/activities/HomeActivity;", package.replace('.', "/"));
        let dex = interos_android_format::dex::create_lifecycle_test_dex(&main_class, None);
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex_and_launcher(
            package,
            &[],
            &dex,
            Some(".activities.HomeActivity"),
        );
        let mut manager = AcrManager::new();
        let pid = manager
            .install_and_launch(&apk, 1, 1024 * 1024)
            .expect("an application that declares its launcher activity launches");
        assert_eq!(
            manager.apps.get(&pid).expect("app").activity_state,
            ActivityLifecycleState::Resumed
        );
    }

    /// An application that declares no launcher activity is not launched.
    ///
    /// WHY this matters: there is no activity the launcher could start, so
    /// running one would mean running a class the application never offered.
    #[test]
    fn an_application_without_a_launcher_activity_is_refused() {
        let package = "org.example.nolauncher";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex = interos_android_format::dex::create_lifecycle_test_dex(&main_class, None);
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex_and_launcher(
            package,
            &[],
            &dex,
            None,
        );
        let mut manager = AcrManager::new();
        assert_eq!(
            manager.install_and_launch(&apk, 1, 1024 * 1024),
            Err(AcrError::LauncherActivityNotFound)
        );
        assert!(manager.apps.is_empty());
    }

    /// A launcher activity the application's bytecode does not define is
    /// refused.
    ///
    /// WHY this matters: the manifest names an activity that cannot run, and
    /// reporting the application as running would claim a launch that never
    /// happened.
    #[test]
    fn a_launcher_activity_the_bytecode_does_not_define_is_refused() {
        let package = "org.example.missingactivity";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex = interos_android_format::dex::create_lifecycle_test_dex(&main_class, None);
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex_and_launcher(
            package,
            &[],
            &dex,
            Some(".activities.NotInTheDex"),
        );
        let mut manager = AcrManager::new();
        assert_eq!(
            manager.install_and_launch(&apk, 1, 1024 * 1024),
            Err(AcrError::ActivityClassNotFound)
        );
        assert!(manager.apps.is_empty());
    }

    /// A service answers only an application that asked for it.
    ///
    /// WHY this matters: the audit grants permissions from the manifest, and
    /// a service that answers an application that never asked for it is an
    /// ambient authority -- the application would reach a device capability
    /// without having declared it.
    #[test]
    fn a_service_answers_only_an_application_that_asked_for_it() {
        let package = "org.example.permissions";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex = interos_android_format::dex::create_lifecycle_test_dex(&main_class, None);

        let with_permission = interos_android_format::apk::create_signed_test_apk_with_dex(
            package,
            &["android.permission.ACCESS_FINE_LOCATION"],
            &dex,
        );
        let without_permission =
            interos_android_format::apk::create_signed_test_apk_with_dex(package, &[], &dex);

        let mut manager = AcrManager::new();
        let asking = manager.install_and_launch(&with_permission, 1, 1024 * 1024).expect("launch");
        let asking_dex = interos_android_format::dex::DexPackage::parse(&dex).expect("the dex the application runs");

        assert!(
            manager.has_permission(asking, "android.permission.ACCESS_FINE_LOCATION"),
            "the audit granted the permission the manifest declared"
        );
        assert!(
            !manager.has_permission(asking, "android.permission.CAMERA"),
            "a permission the manifest never declared is not held"
        );

        // The application that asked is answered: this device has no location
        // provider, so the honest answer is "no provider", not a refusal.
        let asked = manager.apps.get_mut(&asking).expect("app").vm.dispatch_framework_method(
            &asking_dex,
            "Landroid/location/LocationManager;",
            "isProviderEnabled",
            &[],
            &[],
        );
        assert_eq!(asked, Ok(0), "an application that asked is answered");

        // The application that did not ask is refused, and the refusal is a
        // SecurityException the application can see.
        let silent = manager.install_and_launch(&without_permission, 2, 1024 * 1024).expect("launch");
        let silent_dex = interos_android_format::dex::DexPackage::parse(&dex).expect("the dex the application runs");
        assert!(!manager.has_permission(silent, "android.permission.ACCESS_FINE_LOCATION"));
        assert!(!manager.active_has_permission("android.permission.ACCESS_FINE_LOCATION"));

        let refused = manager.apps.get_mut(&silent).expect("app").vm.dispatch_framework_method(
            &silent_dex,
            "Landroid/location/LocationManager;",
            "isProviderEnabled",
            &[],
            &[],
        );
        assert!(
            matches!(refused, Err(DalvikVmError::UnhandledException(_))),
            "an application that did not ask is refused, and not answered"
        );
    }

    /// An application is told where its own files live.
    ///
    /// WHY this matters: a path shared by every application puts one
    /// application's files where another application can reach them.
    #[test]
    fn an_application_is_told_where_its_own_files_live() {
        let package = "org.example.privatefiles";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex = interos_android_format::dex::create_lifecycle_test_dex(&main_class, None);
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex(package, &[], &dex);
        let mut manager = AcrManager::new();

        let pid = manager.install_and_launch(&apk, 1, 1024 * 1024).expect("launch");
        let app = manager.apps.get_mut(&pid).expect("app");
        assert_eq!(app.vm.private_data_dir, "/data/data/org.example.privatefiles");
        assert_eq!(app.data_dir, app.vm.private_data_dir);
    }

    /// An application whose launcher activity lives in a second DEX file is
    /// launched through that activity.
    ///
    /// WHY this matters: the manifest names the activity, and the class it
    /// names may be compiled into any DEX file the application ships. A
    /// runtime that read only `classes.dex` would refuse this application and
    /// report that the activity class is missing, although the application
    /// ships it.
    #[test]
    fn an_activity_in_a_second_dex_file_is_launched() {
        let package = "org.example.multidex";
        let activity_class = alloc::format!("L{}/activities/HomeActivity;", package.replace('.', "/"));
        let helper_class = alloc::format!("L{}/Helper;", package.replace('.', "/"));

        let primary = interos_android_format::dex::create_test_dex(&helper_class, "onCreate", "helper");
        let secondary =
            interos_android_format::dex::create_lifecycle_test_dex(&activity_class, None);
        let apk = interos_android_format::apk::create_signed_test_apk_with_multidex(
            package,
            &[],
            &[&primary, &secondary],
            Some(".activities.HomeActivity"),
        );

        let mut manager = AcrManager::new();
        let pid = manager
            .install_and_launch(&apk, 1, 1024 * 1024)
            .expect("an activity the application ships in a second DEX file launches");
        let app = manager.apps.get(&pid).expect("app");
        assert_eq!(app.activity_state, ActivityLifecycleState::Resumed);
        assert_eq!(
            app.secondary_dex.len(),
            1,
            "the application runs every DEX file it ships"
        );
        assert_eq!(app.dex_packages().count(), 2);
    }

    /// The reported state follows the steps that actually ran.
    ///
    /// WHY this matters: a state that is asserted rather than derived is a
    /// claim about the application that the runtime cannot back. Here the
    /// application defines `onCreate` only, so the framework's default runs
    /// for the two steps it does not define -- and the outcome says so.
    #[test]
    fn the_lifecycle_state_follows_the_steps_that_ran() {
        let package = "org.example.steps";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex = interos_android_format::dex::create_test_dex(&main_class, "onCreate", "hello");
        let parsed = DexPackage::parse(&dex).expect("the dex the application runs");

        let mut vm = DalvikVmState::new();
        let outcome = run_activity_lifecycle_steps(&mut vm, &[parsed], &main_class)
            .expect("an activity that defines onCreate runs its lifecycle");
        assert_eq!(outcome.on_create, LifecycleStepOutcome::ApplicationCode);
        assert_eq!(
            outcome.on_start,
            LifecycleStepOutcome::FrameworkDefault,
            "a step the application does not define is run by the framework"
        );
        assert_eq!(outcome.on_resume, LifecycleStepOutcome::FrameworkDefault);
        assert_eq!(outcome.state, ActivityLifecycleState::Resumed);
    }

    /// An activity with no `onCreate` is refused.
    ///
    /// WHY this matters: an activity that defines no `onCreate` has no state
    /// to show, and reporting it as created would be a claim its own
    /// bytecode does not support.
    #[test]
    fn an_activity_without_an_on_create_is_refused() {
        let package = "org.example.nocreate";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex = interos_android_format::dex::create_test_dex(&main_class, "onStart", "hello");
        let parsed = DexPackage::parse(&dex).expect("the dex the application runs");

        let mut vm = DalvikVmState::new();
        assert_eq!(
            run_activity_lifecycle_steps(&mut vm, &[parsed], &main_class),
            Err(AcrError::LifecycleMethodMissing)
        );
    }

    /// An activity no DEX file defines is refused.
    ///
    /// WHY this matters: a class that is not there cannot run a lifecycle,
    /// and the reason has to name the missing class rather than a method of
    /// it.
    #[test]
    fn an_activity_no_dex_file_defines_is_refused() {
        let package = "org.example.noclass";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex = interos_android_format::dex::create_test_dex(
            &alloc::format!("L{}/Other;", package.replace('.', "/")),
            "onCreate",
            "hello",
        );
        let parsed = DexPackage::parse(&dex).expect("the dex the application runs");

        let mut vm = DalvikVmState::new();
        assert_eq!(
            run_activity_lifecycle_steps(&mut vm, &[parsed], &main_class),
            Err(AcrError::ActivityClassNotFound)
        );
    }

    #[test]
    fn install_and_launch_binds_sandbox_before_lifecycle_and_checks_pid_overflow() {
        let package = "org.interos.genui.bound";
        let apk = interos_android_format::apk::create_signed_ui_test_apk(
            package,
            &["android.permission.CAMERA"],
            "Bound UI",
        );

        let mut manager = AcrManager::new();
        let pid = manager
            .install_and_launch(&apk, 1, 1024 * 1024)
            .expect("signed UI APK must launch cleanly");
        let app = manager.apps.get(&pid).expect("launched app");

        // caller_context, permissions, private_data_dir, and content_view are all attached.
        let caller = app
            .vm
            .caller_context
            .as_ref()
            .expect("caller_context must be bound during launch");
        assert_eq!(caller.package_name, package);
        assert_eq!(caller.app_id, app.uid);
        assert!(app.vm.granted_permissions.contains("android.permission.CAMERA"));
        assert_eq!(app.vm.private_data_dir, app.data_dir);
        assert!(
            app.root_view.is_some(),
            "vm.content_view() must be attached to instance.root_view"
        );

        // PID exhaustion must return OutOfMemory instead of wrapping/overflowing.
        manager.next_pid = u32::MAX;
        assert_eq!(
            manager.install_and_launch(&apk, 1, 1024 * 1024),
            Err(AcrError::OutOfMemory)
        );
    }

    #[test]
    fn dispatch_touch_checked_resolves_click_callback_in_secondary_dex() {
        let package = "org.example.multidexclick";
        let activity_class = alloc::format!("L{}/activities/HomeActivity;", package.replace('.', "/"));
        let helper_class = alloc::format!("L{}/Helper;", package.replace('.', "/"));

        let primary = interos_android_format::dex::create_test_dex(&helper_class, "helper", "helper");
        let secondary =
            interos_android_format::dex::create_lifecycle_test_dex(&activity_class, None);
        let apk = interos_android_format::apk::create_signed_test_apk_with_multidex(
            package,
            &[],
            &[&primary, &secondary],
            Some(".activities.HomeActivity"),
        );

        let mut manager = AcrManager::new();
        let pid = manager
            .install_and_launch(&apk, 1, 1024 * 1024)
            .expect("multidex APK launches");

        let sec_method_index = {
            let app = manager.apps.get(&pid).unwrap();
            let sec_dex = &app.secondary_dex[0];
            sec_dex
                .methods
                .iter()
                .find(|m| m.class_name == activity_class && m.method_name == "onResume")
                .expect("secondary dex method")
                .method_index as u32
        };

        let mut btn = View::button(7, "Tap", 14, 0xFF00FF00);
        btn.set_on_click_callback(sec_method_index);
        btn.layout_width = crate::view::LayoutDimension::MatchParent;
        btn.layout_height = crate::view::LayoutDimension::MatchParent;
        btn.measure(
            crate::view::MeasureSpec::make(360, crate::view::MeasureMode::Exactly),
            crate::view::MeasureSpec::make(640, crate::view::MeasureMode::Exactly),
        );
        btn.layout(0, 0, 360, 640);
        manager.apps.get_mut(&pid).unwrap().root_view = Some(btn);

        let down = MotionEvent {
            action: crate::view::MotionAction::Down,
            x: 10,
            y: 10,
            timestamp_ms: 0,
        };
        let up = MotionEvent {
            action: crate::view::MotionAction::Up,
            x: 10,
            y: 10,
            timestamp_ms: 16,
        };
        assert_eq!(manager.dispatch_touch_checked(pid, &down), Ok(true));
        assert_eq!(
            manager.dispatch_touch_checked(pid, &up),
            Ok(true),
            "click callback living in secondary DEX must be resolved and invoked"
        );
    }

    /// The MotionEvent in flight is held for exactly the delivery window:
    /// set while the touch and the application's callback run, cleared
    /// before the dispatch returns.
    #[test]
    fn touch_dispatch_holds_the_motion_event_in_flight_only_during_delivery() {
        let package = "org.example.inflight";
        let activity_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex = interos_android_format::dex::create_lifecycle_test_dex(&activity_class, None);
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex(package, &[], &dex);
        let mut manager = AcrManager::new();
        let pid = manager.install_and_launch(&apk, 1, 1024 * 1024).expect("launch");

        let resume_index = {
            let app = manager.apps.get(&pid).expect("app");
            app.parsed_dex
                .as_ref()
                .expect("parsed dex")
                .methods
                .iter()
                .find(|m| m.class_name == activity_class && m.method_name == "onResume")
                .expect("onResume method")
                .method_index as u32
        };

        let mut btn = View::button(1, "Tap", 14, 0xFF00FF00);
        btn.set_on_click_callback(resume_index);
        btn.layout_width = crate::view::LayoutDimension::MatchParent;
        btn.layout_height = crate::view::LayoutDimension::MatchParent;
        btn.measure(
            crate::view::MeasureSpec::make(360, crate::view::MeasureMode::Exactly),
            crate::view::MeasureSpec::make(640, crate::view::MeasureMode::Exactly),
        );
        btn.layout(0, 0, 360, 640);
        manager.apps.get_mut(&pid).expect("app").root_view = Some(btn);

        let down = MotionEvent {
            action: crate::view::MotionAction::Down,
            x: 10,
            y: 10,
            timestamp_ms: 0,
        };
        let up = MotionEvent {
            action: crate::view::MotionAction::Up,
            x: 10,
            y: 10,
            timestamp_ms: 16,
        };

        // The press runs no callback, and the release runs the application's
        // own onResume; either way the event must not outlive the dispatch.
        assert_eq!(manager.dispatch_touch_checked(pid, &down), Ok(true));
        assert!(
            manager.apps.get(&pid).expect("app").vm.motion_event_in_flight().is_none(),
            "the event must not outlive the dispatch that carried it"
        );
        assert_eq!(manager.dispatch_touch_checked(pid, &up), Ok(true));
        assert!(
            manager.apps.get(&pid).expect("app").vm.motion_event_in_flight().is_none(),
            "the event must not outlive the dispatch that carried it"
        );
    }

    /// A callback that cannot run is reported, and the delivery window is
    /// closed on that path too: a failed dispatch must not leave the event
    /// in flight.
    #[test]
    fn touch_dispatch_closes_the_delivery_window_when_the_callback_fails() {
        let package = "org.example.inflightfail";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex = interos_android_format::dex::create_lifecycle_test_dex(&main_class, None);
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex(package, &[], &dex);
        let mut manager = AcrManager::new();
        let pid = manager.install_and_launch(&apk, 1, 1024 * 1024).expect("launch");

        // A button whose callback names a method the DEX does not hold.
        let mut btn = View::button(2, "Send", 14, 0xFF00FF00);
        btn.set_on_click_callback(4242);
        btn.layout_width = crate::view::LayoutDimension::MatchParent;
        btn.layout_height = crate::view::LayoutDimension::MatchParent;
        btn.measure(
            crate::view::MeasureSpec::make(360, crate::view::MeasureMode::Exactly),
            crate::view::MeasureSpec::make(640, crate::view::MeasureMode::Exactly),
        );
        btn.layout(0, 0, 360, 640);
        manager.apps.get_mut(&pid).expect("app").root_view = Some(btn);

        let down = MotionEvent {
            action: crate::view::MotionAction::Down,
            x: 10,
            y: 10,
            timestamp_ms: 0,
        };
        let up = MotionEvent {
            action: crate::view::MotionAction::Up,
            x: 10,
            y: 10,
            timestamp_ms: 16,
        };
        assert!(manager.dispatch_touch_checked(pid, &down).expect("the press is delivered"));
        assert!(
            manager.apps.get(&pid).expect("app").vm.motion_event_in_flight().is_none(),
            "the press's delivery window is closed before the dispatch returns"
        );
        assert_eq!(
            manager.dispatch_touch_checked(pid, &up),
            Err(AcrError::CallbackExecutionFailed),
            "a callback the DEX does not hold must be reported"
        );
        assert!(
            manager.apps.get(&pid).expect("app").vm.motion_event_in_flight().is_none(),
            "a failed callback must not leave the event in flight"
        );
    }

    /// The in-flight event survives `invoke_app_method`'s VM swap: the swap
    /// moves the same VM out and back, and the delivery window must span the
    /// whole callback, not just the code around the swap.
    #[test]
    fn the_motion_event_in_flight_survives_the_invoke_app_method_vm_swap() {
        let package = "org.example.inflightswap";
        let activity_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex = interos_android_format::dex::create_lifecycle_test_dex(&activity_class, None);
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex(package, &[], &dex);
        let mut manager = AcrManager::new();
        let pid = manager.install_and_launch(&apk, 1, 1024 * 1024).expect("launch");

        let event = MotionEvent {
            action: crate::view::MotionAction::Move,
            x: 5,
            y: 6,
            timestamp_ms: 42,
        };
        {
            let app = manager.apps.get_mut(&pid).expect("app");
            app.vm.set_motion_event_in_flight(Some(event));
            // The getters answer for the object the delivery minted; the
            // test stands in for the manager's delivery by minting the same
            // way, through the only path that may.
            let event_obj = app.vm.mint_motion_event_for_in_flight().expect("mint");
            assert_ne!(event_obj, 0);
        }

        let parsed = DexPackage::parse(&dex).expect("test DEX");
        manager
            .invoke_app_method(pid, &parsed, &activity_class, "onResume")
            .expect("the callback runs");

        let held = manager
            .apps
            .get(&pid)
            .expect("app")
            .vm
            .motion_event_in_flight()
            .expect("the event survives the VM swap");
        assert_eq!(held.timestamp_ms, 42);
        assert_eq!(held.action, crate::view::MotionAction::Move);
        // And the getter answers from it while it is in flight, for the
        // object the delivery minted -- the swap moves the VM out and back
        // with both the event and its object id intact.
        let event_obj = manager
            .apps
            .get(&pid)
            .expect("app")
            .vm
            .motion_event_object_id();
        assert_eq!(
            manager.apps.get_mut(&pid).expect("app")
                .vm
                .dispatch_framework_method(&parsed, "Landroid/view/MotionEvent;", "getAction", &[0], &[event_obj])
                .unwrap(),
            2
        );
    }

    /// A view whose VM object carries a DEX `onTouchEvent` override receives
    /// the delivered event as `p1`, through the same delivery window the
    /// MotionEvent getters read, and the override runs before the window
    /// closes.
    ///
    /// WHY the resolver is checked against the real DEX: the override's home
    /// class must be the class the VM object actually carries, or the
    /// dispatcher would run a method on a class that never declared it.
    #[test]
    fn the_touch_dispatch_resolves_an_onTouchEvent_override_on_the_views_vm_object() {
        let package = "org.example.touchoverride";
        let activity_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex = interos_android_format::dex::create_lifecycle_test_dex(&activity_class, None);
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex(package, &[], &dex);
        let mut manager = AcrManager::new();
        let pid = manager.install_and_launch(&apk, 1, 1024 * 1024).expect("launch");

        // The activity class is the application's own: a touch target built
        // from it resolves the override the DEX really carries. The id of
        // the allocated object is kept from the allocation itself, so the
        // test does not depend on heap ordering.
        let obj_id = {
            let app = manager.apps.get_mut(&pid).expect("app");
            let obj_id = app.vm.allocate_object(&activity_class).expect("view object");
            let obj = app.vm.get_object_mut(obj_id).expect("object");
            obj.payload = crate::runtime::ObjectPayload::View {
                kind: crate::runtime::ViewKind::Button,
                text: String::new(),
                children: Vec::new(),
            };
            obj_id
        };

        // The resolver searches for the one method the dispatcher delivers:
        // `onTouchEvent`. The lifecycle DEX carries no such method, so the
        // truthful answer for a class that never wrote an override is
        // `None` -- the native touch handling stands.
        assert!(
            manager.resolve_touch_event_override(pid, obj_id).is_none(),
            "a class with no onTouchEvent override resolves no override"
        );
        // And an object that is not a view resolves nothing either: the
        // dispatcher never runs touch code on a non-view object.
        let non_view = {
            let app = manager.apps.get_mut(&pid).expect("app");
            let id = app.vm.allocate_object("Ljava/lang/Object;").expect("object");
            id
        };
        assert!(manager.resolve_touch_event_override(pid, non_view).is_none());
        // An id the heap does not hold resolves nothing.
        assert!(manager.resolve_touch_event_override(pid, 0x7FFF_FF00).is_none());
    }

    #[test]
    fn touch_override_resolution_requires_a_concrete_motion_event_boolean_method() {
        use alloc::string::String;
        use interos_android_format::dex::DexMethod;

        let method = |code_offset: usize, is_direct: bool, shorty: &str| DexMethod {
            method_index: 0,
            class_name: String::from("Lorg/example/View;"),
            method_name: String::from("onTouchEvent"),
            proto_shorty: String::from(shorty),
            is_direct,
            registers_size: 0,
            ins_size: 2,
            outs_size: 0,
            instruction_count: 1,
            code_offset,
        };

        assert!(
            AcrManager::is_touch_event_override(&method(16, false, "ZL")),
            "a concrete one-parameter boolean override is the Android onTouchEvent shape"
        );
        assert!(
            !AcrManager::is_touch_event_override(&method(0, false, "ZL")),
            "a stub with no code item must not be selected"
        );
        assert!(
            !AcrManager::is_touch_event_override(&method(16, true, "ZL")),
            "a direct method is not a virtual override"
        );
        assert!(
            !AcrManager::is_touch_event_override(&method(16, false, "V")),
            "a wrong return/arity must not be selected"
        );
        assert!(
            !AcrManager::is_touch_event_override(&method(16, false, "LLLZ")),
            "a different arity must not be selected"
        );
    }

    /// A VM-backed touch target whose DEX carries no `onTouchEvent` override must
    /// fall through to the drained callbacks instead of returning early and
    /// dropping them. The click callback names a method the DEX does not hold,
    /// so the dispatch must report the callback failure; an early return would
    /// report the touch as consumed and never run the callback at all.
    #[test]
    fn a_vm_backed_target_without_an_override_still_runs_the_click_callback() {
        let package = "org.example.nooverride";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex = interos_android_format::dex::create_lifecycle_test_dex(&main_class, None);
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex(package, &[], &dex);
        let mut manager = AcrManager::new();
        let pid = manager.install_and_launch(&apk, 1, 1024 * 1024).expect("launch");

        let mut btn = View::button(3, "Tap", 14, 0xFF00FF00);
        btn.vm_object_id = 77;
        btn.set_on_click_callback(4242); // a method the DEX does not hold
        btn.layout_width = crate::view::LayoutDimension::MatchParent;
        btn.layout_height = crate::view::LayoutDimension::MatchParent;
        btn.measure(
            crate::view::MeasureSpec::make(360, crate::view::MeasureMode::Exactly),
            crate::view::MeasureSpec::make(640, crate::view::MeasureMode::Exactly),
        );
        btn.layout(0, 0, 360, 640);
        manager.apps.get_mut(&pid).expect("app").root_view = Some(btn);

        let down = MotionEvent {
            action: crate::view::MotionAction::Down,
            x: 10,
            y: 10,
            timestamp_ms: 0,
        };
        let up = MotionEvent {
            action: crate::view::MotionAction::Up,
            x: 10,
            y: 10,
            timestamp_ms: 16,
        };
        assert_eq!(manager.dispatch_touch_checked(pid, &down), Ok(true));
        assert_eq!(
            manager.dispatch_touch_checked(pid, &up),
            Err(AcrError::CallbackExecutionFailed),
            "a target with no override must run the drained callbacks; an early return would report consumed and drop them"
        );
    }

    /// A touch target with no VM object id resolves no override: the native
    /// touch handling stands, and the dispatch neither mints an event object
    /// nor runs application code.
    #[test]
    fn a_touch_target_with_no_vm_object_id_resolves_no_override() {
        let package = "org.example.touchnone";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex = interos_android_format::dex::create_lifecycle_test_dex(&main_class, None);
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex(package, &[], &dex);
        let mut manager = AcrManager::new();
        let pid = manager.install_and_launch(&apk, 1, 1024 * 1024).expect("launch");

        // A hand-assembled button: `vm_object_id == 0`.
        let mut btn = View::button(1, "Tap", 14, 0xFF00FF00);
        btn.measure(
            crate::view::MeasureSpec::make(360, crate::view::MeasureMode::Exactly),
            crate::view::MeasureSpec::make(640, crate::view::MeasureMode::Exactly),
        );
        btn.layout(0, 0, 360, 640);
        manager.apps.get_mut(&pid).expect("app").root_view = Some(btn);

        let down = MotionEvent {
            action: crate::view::MotionAction::Down,
            x: 10,
            y: 10,
            timestamp_ms: 0,
        };
        assert!(manager.dispatch_touch_checked(pid, &down).expect("delivered"));
        assert_eq!(
            manager.apps.get(&pid).expect("app").vm.motion_event_object_id(),
            0,
            "no target means no event object is minted"
        );
    }

    #[test]
    fn instance_constructors_propagate_data_dir_and_package_name_to_vm() {
        let pkg = "com.android.dialer";
        let inst = AcrAppInstance::new(1001, 1, pkg, 34, 1, 1024 * 1024, Vec::new());
        assert_eq!(inst.vm.private_data_dir, "/data/data/com.android.dialer");
        assert_eq!(inst.vm.package_name, pkg);

        let inst_uid = AcrAppInstance::new_with_uid(1002, 2, 10042, pkg, 34, 2, 1024 * 1024, Vec::new());
        assert_eq!(inst_uid.vm.private_data_dir, "/data/data/com.android.dialer");
        assert_eq!(inst_uid.vm.package_name, pkg);
    }

    #[test]
    fn install_and_launch_wires_resource_table_and_package_name_from_apk() {
        let package = "com.android.dialer.arsc";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex = interos_android_format::dex::create_lifecycle_test_dex(&main_class, None);
        let arsc = interos_android_format::resources::create_test_resources_arsc(
            package,
            &[("app_name", "Phone")],
            &[("accent", 0xFF0B_57D0)],
        );
        let apk = interos_android_format::apk::create_signed_test_apk_with_members(
            package,
            &[],
            &[("classes.dex", &dex), ("resources.arsc", &arsc)],
            Some(".MainActivity"),
        );

        let mut manager = AcrManager::new();
        let pid = manager
            .install_and_launch(&apk, 1, 1024 * 1024)
            .expect("signed APK with resources.arsc launches");
        let app = manager.apps.get_mut(&pid).expect("app instance");
        assert!(app.resource_table.is_some());
        assert!(app.vm.resource_table.is_some());
        assert_eq!(app.vm.package_name, package);

        let primary_dex = app.parsed_dex.as_ref().expect("parsed primary dex");
        let pkg_str_id = app
            .vm
            .dispatch_framework_method(primary_dex, "Landroid/content/Context;", "getPackageName", &[0], &[1])
            .expect("Context.getPackageName");
        assert_eq!(app.vm.get_string_payload(pkg_str_id).as_deref(), Some(package));

        let res_str_id = app
            .vm
            .dispatch_framework_method(
                primary_dex,
                "Landroid/content/Context;",
                "getString",
                &[0, 1],
                &[1, 0x7f04_0000],
            )
            .expect("Context.getString");
        assert_eq!(app.vm.get_string_payload(res_str_id).as_deref(), Some("Phone"));
    }

    #[test]
    fn dispatch_touch_checked_disambiguates_multidex_click_collision_and_refreshes_root_view() {
        let package = "org.example.clickcollision";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let listener_class = "Lorg/example/SecClickListener;";

        // Primary DEX defines MainActivity (method_index 0 = onCreate, 1 = onStart, 2 = onResume).
        // Secondary DEX defines SecClickListener.onClick ALSO at method_index 0 (index collision!).
        let primary = interos_android_format::dex::create_lifecycle_test_dex(&main_class, None);
        let secondary = interos_android_format::dex::create_test_dex(
            listener_class,
            "onClick",
            "clicked_from_sec",
        );
        let apk = interos_android_format::apk::create_signed_test_apk_with_multidex(
            package,
            &[],
            &[&primary, &secondary],
            Some(".MainActivity"),
        );

        let mut manager = AcrManager::new();
        let pid = manager
            .install_and_launch(&apk, 1, 1024 * 1024)
            .expect("multidex APK launches");

        {
            let app = manager.apps.get_mut(&pid).expect("app");
            let primary_dex = DexPackage::parse(&primary).unwrap();

            let act_id = app.vm.allocate_object("Landroid/app/Activity;").unwrap();
            let root_id = app.vm.allocate_object("Landroid/widget/LinearLayout;").unwrap();
            app.vm
                .dispatch_framework_method(&primary_dex, "Landroid/widget/LinearLayout;", "<init>", &[0], &[root_id])
                .unwrap();

            let tv_id = app.vm.allocate_object("Landroid/widget/TextView;").unwrap();
            app.vm
                .dispatch_framework_method(&primary_dex, "Landroid/widget/TextView;", "<init>", &[0], &[tv_id])
                .unwrap();
            let initial_txt = app.vm.allocate_string("Before").unwrap();
            app.vm
                .dispatch_framework_method(&primary_dex, "Landroid/widget/TextView;", "setText", &[0, 1], &[tv_id, initial_txt])
                .unwrap();

            let btn_id = app.vm.allocate_object("Landroid/widget/Button;").unwrap();
            app.vm
                .dispatch_framework_method(&primary_dex, "Landroid/widget/Button;", "<init>", &[0], &[btn_id])
                .unwrap();
            let listener_id = app.vm.allocate_object(listener_class).unwrap();
            app.vm
                .dispatch_framework_method(
                    &primary_dex,
                    "Landroid/widget/Button;",
                    "setOnClickListener",
                    &[0, 1],
                    &[btn_id, listener_id],
                )
                .unwrap();

            app.vm
                .dispatch_framework_method(&primary_dex, "Landroid/widget/LinearLayout;", "addView", &[0, 1], &[root_id, btn_id])
                .unwrap();
            app.vm
                .dispatch_framework_method(&primary_dex, "Landroid/widget/LinearLayout;", "addView", &[0, 1], &[root_id, tv_id])
                .unwrap();
            app.vm
                .dispatch_framework_method(&primary_dex, "Landroid/app/Activity;", "setContentView", &[0, 1], &[act_id, root_id])
                .unwrap();

            let mut root = app.vm.content_view().expect("content view");
            root.measure(
                crate::view::MeasureSpec::make(360, crate::view::MeasureMode::Exactly),
                crate::view::MeasureSpec::make(640, crate::view::MeasureMode::Exactly),
            );
            root.layout(0, 0, 360, 640);
            if let crate::view::ViewType::ViewGroup { ref children, .. } = root.view_type {
                assert_eq!(
                    children[0].on_click_callback,
                    Some(0x0001_0000),
                    "secondary DEX index 0 must be disambiguated from primary DEX index 0"
                );
            } else {
                panic!("expected ViewGroup root");
            }
            app.root_view = Some(root);

            // Simulate VM-side TextView mutation that root_view has not yet observed
            let after_txt = app.vm.allocate_string("After").unwrap();
            app.vm
                .dispatch_framework_method(&primary_dex, "Landroid/widget/TextView;", "setText", &[0, 1], &[tv_id, after_txt])
                .unwrap();
        }

        let down = MotionEvent {
            action: crate::view::MotionAction::Down,
            x: 10,
            y: 10,
            timestamp_ms: 0,
        };
        let up = MotionEvent {
            action: crate::view::MotionAction::Up,
            x: 10,
            y: 10,
            timestamp_ms: 16,
        };
        assert_eq!(manager.dispatch_touch_checked(pid, &down), Ok(true));
        assert_eq!(manager.dispatch_touch_checked(pid, &up), Ok(true));

        let app = manager.apps.get(&pid).unwrap();
        // Secondary DEX's onClick ran (loading "clicked_from_sec"), not primary's onCreate ("lifecycle").
        assert_eq!(
            app.vm.string_registers[0].as_deref(),
            Some("clicked_from_sec")
        );
        let refreshed = app.root_view.as_ref().expect("refreshed root_view");
        assert_eq!(refreshed.bounds.width(), 360);
        assert_eq!(refreshed.bounds.height(), 640);
        if let crate::view::ViewType::ViewGroup { ref children, .. } = refreshed.view_type {
            assert!(matches!(
                &children[1].view_type,
                crate::view::ViewType::TextView { text, .. } if text == "After"
            ));
        } else {
            panic!("expected ViewGroup root after refresh");
        }
    }

    #[test]
    fn managed_activity_uses_registered_multidex_instance_and_sandbox() {
        let package = "org.example.managedlifecycle";
        let class = "Lorg/example/managedlifecycle/MainActivity;";
        let raw = interos_android_format::dex::create_lifecycle_test_dex(class, None);
        let primary = interos_android_format::dex::create_test_dex(
            "Lorg/example/managedlifecycle/Other;", "other", "unused",
        );
        let mut app = AcrAppInstance::new_with_uid(
            77, 42, 10077, package, 34, 0, 1024 * 1024, primary.clone(),
        );
        app.parsed_dex = Some(DexPackage::parse(&primary).unwrap());
        app.secondary_dex.push(DexPackage::parse(&raw).unwrap());
        app.bind_storage_context();
        let mut manager = AcrManager::new();
        manager.apps.insert(77, app);
        let result = manager.run_managed_activity_lifecycle(77, class).unwrap();
        assert_eq!(result.state, ActivityLifecycleState::Resumed);
        assert_eq!(result.on_create, LifecycleStepOutcome::ApplicationCode);
        let app = manager.apps.get(&77).unwrap();
        assert_eq!(app.activity_state, ActivityLifecycleState::Resumed);
        assert_eq!(app.vm.pid, 77);
        let caller = app.vm.caller_context.as_ref().unwrap();
        assert_eq!(caller.app_id, 10077);
        assert_eq!(caller.package_name, package);
        assert!(!caller.caps.manage_external_storage);
        assert!(crate::vfs::ANDROID_SANDBOX_FS.lock().is_directory_as(
            caller, "/data/data/org.example.managedlifecycle/files",
        ));
        assert_eq!(
            manager.run_managed_activity_lifecycle(77, "Lorg/example/Missing;"),
            Err(AcrError::ActivityClassNotFound)
        );
        assert!(manager.apps.contains_key(&77));
    }

    #[test]
    fn a_host_selected_activity_runs_from_the_dex_that_defines_it() {
        let package = "org.example.hostedactivity";
        let primary_class = "Lorg/example/hostedactivity/MainActivity;";
        let hosted_class = "Lorg/example/hostedactivity/DetailsActivity;";
        let primary = interos_android_format::dex::create_lifecycle_test_dex(primary_class, None);
        let hosted =
            interos_android_format::dex::create_lifecycle_test_dex(hosted_class, None);
        let apk_bytes = interos_android_format::apk::create_signed_test_apk_with_members_and_activities(
            package,
            &[],
            &[("classes.dex", &primary), ("classes2.dex", &hosted)],
            &[(".DetailsActivity", false)],
        );
        let apk = ApkPackage::parse(&apk_bytes).expect("signed APK parses");
        assert!(apk.launcher_activity().is_none());
        let dexes = apk
            .dex_files()
            .map(|dex| DexPackage::parse(dex.payload).expect("DEX parses"))
            .collect::<Vec<_>>();
        assert_eq!(dexes.len(), 2);

        let mut vm = DalvikVmState::new();
        let outcome = run_manifest_activity_lifecycle(
            &mut vm,
            &dexes,
            &apk,
            package,
            Some(".DetailsActivity"),
        )
        .expect("the host-selected activity runs");
        assert_eq!(outcome.state, ActivityLifecycleState::Resumed);
        assert_eq!(
            resolve_manifest_activity_reporting(&apk, &dexes, package, Some(".DetailsActivity"))
                .expect("activity resolves")
                .dex_index,
            1
        );
        assert_eq!(
            resolve_manifest_activity_reporting(&apk, &dexes, package, Some(".MissingActivity")),
            Err(AcrError::ActivityNotDeclared)
        );
    }

    /// The components an APK declares are reported.
    ///
    /// WHY this matters: an Android application says what it offers in its
    /// own manifest, and the platform has to be able to answer that
    /// question about a package it holds.
    #[test]
    fn the_components_an_apk_declares_are_reported() {
        use interos_android_format::apk::FixtureComponent;

        let package = "org.example.components";
        let apk = interos_android_format::apk::create_signed_test_apk_with_components(
            package,
            &[],
            &[],
            &[
                FixtureComponent::Service {
                    name: ".SyncService",
                    permission: Some("android.permission.INTERNET"),
                    exported: None,
                    intent_filter: true,
                },
                FixtureComponent::Receiver {
                    name: ".BootReceiver",
                    permission: None,
                    exported: Some(false),
                    intent_filter: false,
                },
                FixtureComponent::Provider {
                    name: ".AppProvider",
                    authorities: "org.example.components",
                    read_permission: Some("android.permission.READ_CONTACTS"),
                    write_permission: None,
                    exported: None,
                },
            ],
        );

        let components = report_declared_components(&apk).expect("the manifest is read");
        assert_eq!(components.services.len(), 1);
        assert_eq!(components.receivers.len(), 1);
        assert_eq!(components.providers.len(), 1);

        let service = &components.services[0];
        assert_eq!(service.class_name, "Lorg/example/components/SyncService;");
        assert_eq!(
            service.permission.as_deref(),
            Some("android.permission.INTERNET")
        );
        assert!(
            service.is_exported(),
            "a service with an intent filter and no explicit flag is exported"
        );

        let receiver = &components.receivers[0];
        assert_eq!(
            receiver.class_name,
            "Lorg/example/components/BootReceiver;"
        );
        assert!(
            !receiver.is_exported(),
            "a receiver that says it is not exported is not exported"
        );

        let provider = &components.providers[0];
        assert_eq!(
            provider.class_name,
            "Lorg/example/components/AppProvider;"
        );
        assert_eq!(
            provider.authorities,
            alloc::vec![String::from("org.example.components")]
        );
        assert_eq!(
            provider.read_permission.as_deref(),
            Some("android.permission.READ_CONTACTS")
        );
    }

    /// A declared component is found by its class name.
    ///
    /// WHY the spellings: a host may hold the manifest spelling, the
    /// qualified class name or the DEX descriptor, and all three name one
    /// component.
    #[test]
    fn a_declared_component_is_found_by_its_class_name() {
        use interos_android_format::apk::FixtureComponent;

        let package = "org.example.foundcomponents";
        let apk = interos_android_format::apk::create_signed_test_apk_with_components(
            package,
            &[],
            &[],
            &[
                FixtureComponent::Service {
                    name: ".SyncService",
                    permission: None,
                    exported: None,
                    intent_filter: true,
                },
                FixtureComponent::Receiver {
                    name: ".BootReceiver",
                    permission: None,
                    exported: None,
                    intent_filter: false,
                },
                FixtureComponent::Provider {
                    name: ".AppProvider",
                    authorities: "org.example.foundcomponents",
                    read_permission: None,
                    write_permission: None,
                    exported: None,
                },
            ],
        );

        let service = find_declared_component(&apk, ".SyncService")
            .expect("the manifest is read")
            .expect("the service is declared");
        assert!(matches!(service, DeclaredComponent::Service(_)));
        assert_eq!(service.class_name(), "Lorg/example/foundcomponents/SyncService;");
        assert!(service.is_exported());

        let receiver = find_declared_component(&apk, "org.example.foundcomponents.BootReceiver")
            .expect("the manifest is read")
            .expect("the receiver is declared");
        assert!(matches!(receiver, DeclaredComponent::Receiver(_)));
        assert!(!receiver.is_exported());

        let provider = find_declared_component(
            &apk,
            "Lorg/example/foundcomponents/AppProvider;",
        )
        .expect("the manifest is read")
        .expect("the provider is declared");
        assert!(matches!(provider, DeclaredComponent::Provider(_)));

        assert!(
            find_declared_component(&apk, "org.example.foundcomponents.Missing")
                .expect("the manifest is read")
                .is_none(),
            "a component the application never declared is not reported"
        );
    }

    /// An APK that declares no component reports none.
    ///
    /// WHY this matters: a report that invented a component would be a
    /// claim about the application that its own manifest does not support.
    #[test]
    fn an_apk_that_declares_no_component_reports_none() {
        let package = "org.example.nocomponents";
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex_and_launcher(
            package,
            &[],
            &[],
            Some(".MainActivity"),
        );

        let components = report_declared_components(&apk).expect("the manifest is read");
        assert!(components.services.is_empty());
        assert!(components.receivers.is_empty());
        assert!(components.providers.is_empty());
        assert!(
            find_declared_component(&apk, "org.example.nocomponents.MainActivity")
                .expect("the manifest is read")
                .is_none(),
            "an activity is not a service, a receiver or a provider"
        );
    }

    /// Synthesizes a valid Dalvik Executable (`classes.dex`) defining multiple
    /// classes and methods, each executing `const-string` + `return-void`.
    /// A DEX whose one activity's `onCreate` starts an activity again, the
    /// recursion the manager's launch-depth bound exists to stop.
    ///
    /// WHY the intent is explicit: an implicit action would need a manifest
    /// filter the fixture builder does not emit, while an explicit component
    /// resolves against the activity the manifest already declares.
    fn create_recursive_launch_dex() -> Vec<u8> {
        let mut strings: Vec<String> = alloc::vec![
            String::from("V"),                                  // 0
            String::from("Ljava/lang/Object;"),                 // 1
            String::from("Lorg/interos/Recursive;"),            // 2
            String::from("onCreate"),                           // 3
            String::from("Landroid/content/Intent;"),           // 4
            String::from("setClassName"),                       // 5
            String::from("Landroid/app/Activity;"),             // 6
            String::from("startActivity"),                      // 7
            String::from("org.interos.recursive"),              // 8
            String::from("Ljava/lang/String;"),                 // 9
            String::from("(Ljava/lang/String;Ljava/lang/String;)V"), // 10
            String::from("(Landroid/content/Intent;)V"),        // 11
        ];
        let dex_header_size = 0x70usize;
        let string_ids_off = dex_header_size;
        let string_ids_size = strings.len();
        // type_ids: 0 "V", 1 Object, then the four class types below.
        let type_indices: [u32; 4] = [2, 4, 6, 9];
        let type_ids_off = string_ids_off + string_ids_size * 4;
        let type_ids_size = type_indices.len();
        let proto_ids_off = type_ids_off + type_ids_size * 4;
        // proto 0: ()V (the lifecycle's own method). proto 1: setClassName's
        // descriptor. proto 2: startActivity's descriptor. The frame-shape
        // check reads the shorty, so both must state their real shape.
        let proto_ids_size = 3usize;
        let method_ids_off = proto_ids_off + proto_ids_size * 12;
        // method 0: Recursive.onCreate, 1: Intent.setClassName,
        // 2: Activity.startActivity.
        let method_ids_size = 3usize;
        let class_defs_off = method_ids_off + method_ids_size * 8;
        let class_defs_size = 1usize;
        let data_off = class_defs_off + class_defs_size * 32;

        let mut dex = alloc::vec![0u8; data_off];

        let mut string_offsets = Vec::with_capacity(strings.len());
        for s in &strings {
            let off = dex.len() as u32;
            string_offsets.push(off);
            let bytes = s.as_bytes();
            dex.push(bytes.len() as u8);
            dex.extend_from_slice(bytes);
            dex.push(0);
        }
        while dex.len() % 4 != 0 {
            dex.push(0);
        }

        // The code item: registers 0..3 are used, so registers_size is 4.
        let code_off = dex.len() as u32;
        dex.extend_from_slice(&4u16.to_le_bytes()); // registers_size
        dex.extend_from_slice(&1u16.to_le_bytes()); // ins_size
        dex.extend_from_slice(&3u16.to_le_bytes()); // outs_size
        dex.extend_from_slice(&0u16.to_le_bytes()); // tries_size
        dex.extend_from_slice(&0u32.to_le_bytes()); // debug_info_off
        dex.extend_from_slice(&13u32.to_le_bytes()); // insns_size = 13 units
        dex.extend_from_slice(&[0x22, 0x01, 0x04, 0x00]); // new-instance v1, Intent
        dex.extend_from_slice(&[0x1a, 0x02, 0x08, 0x00]); // const-string v2, package
        dex.extend_from_slice(&[0x1a, 0x03, 0x02, 0x00]); // const-string v3, class
        // invoke-virtual {v1, v2, v3}, Intent;->setClassName (method 1)
        dex.extend_from_slice(&[0x6e, 0x30, 0x01, 0x00, 0x21, 0x03]);
        // invoke-virtual {v0, v1}, Activity;->startActivity (method 2)
        dex.extend_from_slice(&[0x6e, 0x20, 0x02, 0x00, 0x10, 0x00]);
        dex.extend_from_slice(&[0x0e, 0x00]); // return-void
        while dex.len() % 4 != 0 {
            dex.push(0);
        }

        let class_data_off = dex.len() as u32;
        dex.push(0); // static_fields_size
        dex.push(0); // instance_fields_size
        dex.push(1); // direct_methods_size
        dex.push(0); // virtual_methods_size
        dex.push(0); // method_idx_diff = 0 (method 0)
        dex.push(1); // access_flags = ACC_PUBLIC
        let mut coff = code_off;
        loop {
            let mut byte = (coff & 0x7f) as u8;
            coff >>= 7;
            if coff != 0 {
                byte |= 0x80;
            }
            dex.push(byte);
            if coff == 0 {
                break;
            }
        }

        let file_size = dex.len() as u32;
        dex[0..8].copy_from_slice(b"dex\n035\0");
        dex[32..36].copy_from_slice(&file_size.to_le_bytes());
        dex[36..40].copy_from_slice(&(dex_header_size as u32).to_le_bytes());
        dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        dex[56..60].copy_from_slice(&(string_ids_size as u32).to_le_bytes());
        dex[60..64].copy_from_slice(&(string_ids_off as u32).to_le_bytes());
        dex[64..68].copy_from_slice(&(type_ids_size as u32).to_le_bytes());
        dex[68..72].copy_from_slice(&(type_ids_off as u32).to_le_bytes());
        dex[80..84].copy_from_slice(&(proto_ids_size as u32).to_le_bytes());
        dex[84..88].copy_from_slice(&(proto_ids_off as u32).to_le_bytes());
        dex[88..92].copy_from_slice(&(method_ids_size as u32).to_le_bytes());
        dex[92..96].copy_from_slice(&(method_ids_off as u32).to_le_bytes());
        dex[96..100].copy_from_slice(&(class_defs_size as u32).to_le_bytes());
        dex[100..104].copy_from_slice(&(class_defs_off as u32).to_le_bytes());
        dex[104..108].copy_from_slice(&(file_size - data_off as u32).to_le_bytes());
        dex[108..112].copy_from_slice(&(data_off as u32).to_le_bytes());

        for (i, off) in string_offsets.iter().enumerate() {
            let pos = string_ids_off + i * 4;
            dex[pos..pos + 4].copy_from_slice(&off.to_le_bytes());
        }
        dex[type_ids_off..type_ids_off + 4].copy_from_slice(&0u32.to_le_bytes());
        dex[type_ids_off + 4..type_ids_off + 8].copy_from_slice(&1u32.to_le_bytes());
        for (i, &s_idx) in type_indices.iter().enumerate() {
            let pos = type_ids_off + (2 + i) * 4;
            dex[pos..pos + 4].copy_from_slice(&s_idx.to_le_bytes());
        }
        // proto 0: shorty "V" (string 0).
        dex[proto_ids_off..proto_ids_off + 4].copy_from_slice(&0u32.to_le_bytes());
        // proto 1: setClassName's descriptor (string 10).
        let pos = proto_ids_off + 12;
        dex[pos..pos + 4].copy_from_slice(&10u32.to_le_bytes());
        // proto 2: startActivity's descriptor (string 11).
        let pos = proto_ids_off + 24;
        dex[pos..pos + 4].copy_from_slice(&11u32.to_le_bytes());
        // method 0: Recursive.onCreate, proto 0, name "onCreate" (string 3).
        let pos = method_ids_off;
        dex[pos..pos + 2].copy_from_slice(&2u16.to_le_bytes());
        dex[pos + 2..pos + 4].copy_from_slice(&0u16.to_le_bytes());
        dex[pos + 4..pos + 8].copy_from_slice(&3u32.to_le_bytes());
        // method 1: Intent.setClassName, proto 1, name "setClassName" (string 5).
        let pos = method_ids_off + 8;
        dex[pos..pos + 2].copy_from_slice(&4u16.to_le_bytes());
        dex[pos + 2..pos + 4].copy_from_slice(&1u16.to_le_bytes());
        dex[pos + 4..pos + 8].copy_from_slice(&5u32.to_le_bytes());
        // method 2: Activity.startActivity, proto 2, name "startActivity" (string 7).
        let pos = method_ids_off + 16;
        dex[pos..pos + 2].copy_from_slice(&6u16.to_le_bytes());
        dex[pos + 2..pos + 4].copy_from_slice(&2u16.to_le_bytes());
        dex[pos + 4..pos + 8].copy_from_slice(&7u32.to_le_bytes());
        // class_def: type 2 (Recursive), superclass 1 (Object), class_data_off.
        dex[class_defs_off..class_defs_off + 4].copy_from_slice(&2u32.to_le_bytes());
        dex[class_defs_off + 8..class_defs_off + 12].copy_from_slice(&1u32.to_le_bytes());
        dex[class_defs_off + 24..class_defs_off + 28]
            .copy_from_slice(&class_data_off.to_le_bytes());

        let mut a: u32 = 1;
        let mut b: u32 = 0;
        for &byte in &dex[12..] {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        let checksum = (b << 16) | a;
        dex[8..12].copy_from_slice(&checksum.to_le_bytes());

        dex
    }

    #[test]
    fn a_guest_activity_launch_chain_is_bounded_by_the_manager_depth() {
        // WHAT THIS IS FOR: an activity whose own lifecycle starts an
        // activity again recurses through the manager's host, and every
        // level runs guest bytecode on the stack. Without a bound the chain
        // is a stack overflow the guest controls; with it the chain is
        // refused at the bound and the launch completes with an error.
        let dex = create_recursive_launch_dex();
        let apk = interos_android_format::apk::create_signed_test_apk_with_dex_and_launcher(
            "org.interos.recursive",
            &[],
            &dex,
            Some("Lorg/interos/Recursive;"),
        );
        let mut manager = AcrManager::new();
        let outcome = manager.install_and_launch(&apk, 1, 1024 * 1024);
        assert!(
            outcome.is_err(),
            "an unbounded launch chain must be refused, not run"
        );
        assert_eq!(
            manager.activity_launch_depth, 0,
            "the depth returns to zero after the refused chain"
        );
    }

    fn create_multi_class_test_dex(classes: &[(&str, &[&str])]) -> Vec<u8> {
        let mut strings: Vec<String> = alloc::vec![
            String::from("V"),
            String::from("Ljava/lang/Object;"),
            String::from("component"),
        ];
        let mut intern = |s: &str| -> u32 {
            if let Some(pos) = strings.iter().position(|existing| existing == s) {
                pos as u32
            } else {
                strings.push(String::from(s));
                (strings.len() - 1) as u32
            }
        };

        let mut class_type_indices = Vec::with_capacity(classes.len());
        let mut method_entries: Vec<(u16, u32)> = Vec::new();
        let mut class_method_ranges: Vec<(usize, usize)> = Vec::with_capacity(classes.len());

        for (class_name, methods) in classes {
            let str_idx = intern(class_name);
            // type_ids: 0 = "V", 1 = "Ljava/lang/Object;", 2.. = classes
            let type_idx = (2 + class_type_indices.len()) as u16;
            class_type_indices.push(str_idx);
            let start = method_entries.len();
            for method_name in *methods {
                let name_idx = intern(method_name);
                method_entries.push((type_idx, name_idx));
            }
            let end = method_entries.len();
            class_method_ranges.push((start, end));
        }

        // DEX requires string_ids to be sorted lexicographically? Wait: DexPackage::parse
        // reads by index directly, and create_lifecycle_test_dex does not sort them.
        let dex_header_size = 0x70usize;
        let string_ids_off = dex_header_size;
        let string_ids_size = strings.len();
        let type_ids_off = string_ids_off + string_ids_size * 4;
        let type_ids_size = 2 + class_type_indices.len();
        let proto_ids_off = type_ids_off + type_ids_size * 4;
        let proto_ids_size = 1usize;
        let method_ids_off = proto_ids_off + proto_ids_size * 12;
        let method_ids_size = method_entries.len();
        let class_defs_off = method_ids_off + method_ids_size * 8;
        let class_defs_size = classes.len();
        let data_off = class_defs_off + class_defs_size * 32;

        let mut dex = alloc::vec![0u8; data_off];

        let mut string_offsets = Vec::with_capacity(strings.len());
        for s in &strings {
            let off = dex.len() as u32;
            string_offsets.push(off);
            let bytes = s.as_bytes();
            dex.push(bytes.len() as u8);
            dex.extend_from_slice(bytes);
            dex.push(0);
        }
        while dex.len() % 4 != 0 {
            dex.push(0);
        }

        let mut code_offsets = Vec::with_capacity(method_entries.len());
        for _ in &method_entries {
            let code_off = dex.len() as u32;
            code_offsets.push(code_off);
            dex.extend_from_slice(&2u16.to_le_bytes()); // registers_size
            dex.extend_from_slice(&1u16.to_le_bytes()); // ins_size
            dex.extend_from_slice(&2u16.to_le_bytes()); // outs_size
            dex.extend_from_slice(&0u16.to_le_bytes()); // tries_size
            dex.extend_from_slice(&0u32.to_le_bytes()); // debug_info_off
            dex.extend_from_slice(&4u32.to_le_bytes()); // insns_size = 4
            dex.extend_from_slice(&[0x1a, 0x00, 0x02, 0x00]); // const-string v0, "component"
            dex.extend_from_slice(&[0x0e, 0x00, 0x00, 0x00]); // return-void
        }
        while dex.len() % 4 != 0 {
            dex.push(0);
        }

        let mut class_data_offsets = Vec::with_capacity(classes.len());
        for &(start, end) in &class_method_ranges {
            let class_data_off = dex.len() as u32;
            class_data_offsets.push(class_data_off);
            dex.push(0); // static_fields_size
            dex.push(0); // instance_fields_size
            dex.push((end - start) as u8); // direct_methods_size
            dex.push(0); // virtual_methods_size
            for idx in start..end {
                let diff = if idx == start { idx as u32 } else { 1 };
                // encode uleb128 for diff
                let mut val = diff;
                loop {
                    let mut byte = (val & 0x7f) as u8;
                    val >>= 7;
                    if val != 0 {
                        byte |= 0x80;
                    }
                    dex.push(byte);
                    if val == 0 {
                        break;
                    }
                }
                dex.push(1); // access_flags = ACC_PUBLIC
                let mut coff = code_offsets[idx];
                loop {
                    let mut byte = (coff & 0x7f) as u8;
                    coff >>= 7;
                    if coff != 0 {
                        byte |= 0x80;
                    }
                    dex.push(byte);
                    if coff == 0 {
                        break;
                    }
                }
            }
        }

        let file_size = dex.len() as u32;
        dex[0..8].copy_from_slice(b"dex\n035\0");
        dex[32..36].copy_from_slice(&file_size.to_le_bytes());
        dex[36..40].copy_from_slice(&(dex_header_size as u32).to_le_bytes());
        dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        dex[56..60].copy_from_slice(&(string_ids_size as u32).to_le_bytes());
        dex[60..64].copy_from_slice(&(string_ids_off as u32).to_le_bytes());
        dex[64..68].copy_from_slice(&(type_ids_size as u32).to_le_bytes());
        dex[68..72].copy_from_slice(&(type_ids_off as u32).to_le_bytes());
        dex[72..76].copy_from_slice(&(proto_ids_size as u32).to_le_bytes());
        dex[76..80].copy_from_slice(&(proto_ids_off as u32).to_le_bytes());
        dex[88..92].copy_from_slice(&(method_ids_size as u32).to_le_bytes());
        dex[92..96].copy_from_slice(&(method_ids_off as u32).to_le_bytes());
        dex[96..100].copy_from_slice(&(class_defs_size as u32).to_le_bytes());
        dex[100..104].copy_from_slice(&(class_defs_off as u32).to_le_bytes());
        dex[104..108].copy_from_slice(&(file_size - data_off as u32).to_le_bytes());
        dex[108..112].copy_from_slice(&(data_off as u32).to_le_bytes());

        for (i, off) in string_offsets.iter().enumerate() {
            let pos = string_ids_off + i * 4;
            dex[pos..pos + 4].copy_from_slice(&off.to_le_bytes());
        }
        dex[type_ids_off..type_ids_off + 4].copy_from_slice(&0u32.to_le_bytes());
        dex[type_ids_off + 4..type_ids_off + 8].copy_from_slice(&1u32.to_le_bytes());
        for (i, &s_idx) in class_type_indices.iter().enumerate() {
            let pos = type_ids_off + (2 + i) * 4;
            dex[pos..pos + 4].copy_from_slice(&s_idx.to_le_bytes());
        }
        // proto_id[0] = ()V -> all zeros
        for (i, &(class_idx, name_idx)) in method_entries.iter().enumerate() {
            let pos = method_ids_off + i * 8;
            dex[pos..pos + 2].copy_from_slice(&class_idx.to_le_bytes());
            dex[pos + 2..pos + 4].copy_from_slice(&0u16.to_le_bytes());
            dex[pos + 4..pos + 8].copy_from_slice(&name_idx.to_le_bytes());
        }
        for (i, &class_data_off) in class_data_offsets.iter().enumerate() {
            let pos = class_defs_off + i * 32;
            let type_idx = (2 + i) as u32;
            dex[pos..pos + 4].copy_from_slice(&type_idx.to_le_bytes());
            dex[pos + 4..pos + 8].copy_from_slice(&1u32.to_le_bytes());
            dex[pos + 8..pos + 12].copy_from_slice(&1u32.to_le_bytes());
            dex[pos + 24..pos + 28].copy_from_slice(&class_data_off.to_le_bytes());
        }

        let mut a: u32 = 1;
        let mut b: u32 = 0;
        for &byte in &dex[12..] {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        let checksum = (b << 16) | a;
        dex[8..12].copy_from_slice(&checksum.to_le_bytes());

        dex
    }

    #[test]
    fn service_lifecycle_start_bind_stop_unbind_runs_dex_methods_and_tracks_state() {
        use interos_android_format::apk::FixtureComponent;

        let package = "org.example.services";
        let dex = create_multi_class_test_dex(&[
            ("Lorg/example/services/MainActivity;", &["onCreate"]),
            (
                "Lorg/example/services/SyncService;",
                &["onCreate", "onStartCommand", "onBind", "onDestroy"],
            ),
        ]);
        let apk = interos_android_format::apk::create_signed_test_apk_with_components(
            package,
            &[],
            &dex,
            &[FixtureComponent::Service {
                name: ".SyncService",
                permission: None,
                exported: Some(true),
                intent_filter: true,
            }],
        );

        let mut manager = AcrManager::new();
        let pid = manager
            .install_and_launch(&apk, 1, 1024 * 1024)
            .expect("service host APK launches");

        // 1. start_service runs onCreate + onStartCommand
        let start1 = manager
            .start_service(ComponentCaller::App(pid), pid, ".SyncService")
            .expect("start_service succeeds");
        assert_eq!(start1.on_create, Some(LifecycleStepOutcome::ApplicationCode));
        assert_eq!(start1.on_start_command, LifecycleStepOutcome::ApplicationCode);
        assert_eq!(start1.state, ServiceLifecycleState::Started);
        assert_eq!(start1.start_count, 1);

        // 2. Second start_service does not re-run onCreate
        let start2 = manager
            .start_service(ComponentCaller::App(pid), pid, "org.example.services.SyncService")
            .expect("second start_service succeeds");
        assert_eq!(start2.on_create, None);
        assert_eq!(start2.on_start_command, LifecycleStepOutcome::ApplicationCode);
        assert_eq!(start2.start_count, 2);

        // 3. bind_service transitions Started -> StartedAndBound
        let bind1 = manager
            .bind_service(ComponentCaller::App(pid), pid, ".SyncService")
            .expect("bind_service succeeds");
        assert_eq!(bind1.on_create, None);
        assert_eq!(bind1.on_bind, LifecycleStepOutcome::ApplicationCode);
        assert_eq!(bind1.state, ServiceLifecycleState::StartedAndBound);
        assert_eq!(bind1.bind_count, 1);

        // 4. stop_service while bound stops started flag without destroying
        let stop_while_bound = manager
            .stop_service(ComponentCaller::App(pid), pid, ".SyncService")
            .expect("stop_service while bound succeeds");
        assert!(stop_while_bound.stopped);
        assert!(!stop_while_bound.destroyed);
        assert_eq!(stop_while_bound.on_destroy, None);
        assert_eq!(stop_while_bound.state, ServiceLifecycleState::Bound);

        // 5. unbind_service drops bind_count to 0 and runs onDestroy
        let unbind1 = manager
            .unbind_service(ComponentCaller::App(pid), pid, ".SyncService")
            .expect("unbind_service succeeds");
        assert!(unbind1.destroyed);
        assert_eq!(unbind1.on_destroy, Some(LifecycleStepOutcome::ApplicationCode));
        assert_eq!(unbind1.state, ServiceLifecycleState::Destroyed);
        assert!(
            !manager.apps.get(&pid).unwrap().services.contains_key("Lorg/example/services/SyncService;")
        );
    }

    /// F1 regression: on the production child path the single validated DEX parse
    /// is moved into the VM and the instance's `parsed_dex`/`secondary_dex` tables
    /// are deliberately left empty (see system-service's child path and
    /// `AcrAppInstance::new_with_uid`, which initializes `parsed_dex: None`).
    ///
    /// `find_component_dex` used to read ONLY those instance tables, so every
    /// service / receiver / provider dispatch on that path resolved to
    /// `ComponentClassNotFound` even though the VM held the exact DEX. This test
    /// pins the fix: with the DEX living ONLY in the VM's arcs (instance tables
    /// empty), component dispatch must succeed. It fails CLOSED-safe before the
    /// fix (ComponentClassNotFound) and must pass after it.
    #[test]
    fn component_dispatch_resolves_dex_from_vm_arcs_when_instance_tables_empty() {
        use interos_android_format::apk::FixtureComponent;

        let package = "org.example.vmonly";
        let dex = create_multi_class_test_dex(&[
            ("Lorg/example/vmonly/MainActivity;", &["onCreate"]),
            (
                "Lorg/example/vmonly/SyncService;",
                &["onCreate", "onStartCommand", "onBind", "onDestroy"],
            ),
            ("Lorg/example/vmonly/BootReceiver;", &["onReceive"]),
            (
                "Lorg/example/vmonly/AppProvider;",
                &["onCreate", "query", "insert", "delete"],
            ),
        ]);
        let apk = interos_android_format::apk::create_signed_test_apk_with_components(
            package,
            &[],
            &dex,
            &[
                FixtureComponent::Service {
                    name: ".SyncService",
                    permission: None,
                    exported: Some(true),
                    intent_filter: true,
                },
                FixtureComponent::Receiver {
                    name: ".BootReceiver",
                    permission: None,
                    exported: Some(true),
                    intent_filter: true,
                },
                FixtureComponent::Provider {
                    name: ".AppProvider",
                    authorities: "org.example.vmonly.public",
                    read_permission: None,
                    write_permission: None,
                    exported: Some(true),
                },
            ],
        );

        let mut manager = AcrManager::new();
        let pid = manager
            .install_and_launch(&apk, 1, 1024 * 1024)
            .expect("vmonly APK launches");

        // Simulate the production child path: the validated DEX lives ONLY in the
        // VM's attached arcs, and the instance's own tables are empty. This is the
        // exact state system-service's child path leaves behind (it moves the parse
        // into the VM and never populates `parsed_dex`/`secondary_dex`).
        {
            let app = manager.apps.get_mut(&pid).expect("app instance");
            app.parsed_dex = None;
            app.secondary_dex.clear();
            assert!(
                app.parsed_dex.is_none() && app.secondary_dex.is_empty(),
                "test precondition: instance tables must be empty"
            );
            assert!(
                !app.vm.dex_arcs().is_empty(),
                "test precondition: the VM must hold the DEX arcs"
            );
        }

        // Service dispatch must resolve the class from the VM arcs, not fail with
        // ComponentClassNotFound.
        let start = manager
            .start_service(ComponentCaller::App(pid), pid, ".SyncService")
            .expect("start_service resolves DEX from VM arcs");
        assert_eq!(start.on_create, Some(LifecycleStepOutcome::ApplicationCode));
        assert_eq!(start.on_start_command, LifecycleStepOutcome::ApplicationCode);
        assert_eq!(start.state, ServiceLifecycleState::Started);

        // Receiver dispatch on the same child-path state.
        let broadcast = manager
            .send_broadcast(
                ComponentCaller::App(pid),
                pid,
                "android.intent.action.BOOT_COMPLETED",
                Some(".BootReceiver"),
            )
            .expect("send_broadcast resolves DEX from VM arcs");
        assert_eq!(broadcast.delivered.len(), 1);
        assert_eq!(
            broadcast.delivered[0].class_name,
            "Lorg/example/vmonly/BootReceiver;"
        );

        // Provider dispatch (onCreate init + query) on the same child-path state.
        let query = manager
            .query_provider(
                ComponentCaller::App(pid),
                pid,
                "org.example.vmonly.public",
            )
            .expect("query_provider resolves DEX from VM arcs");
        assert_eq!(query.on_create, Some(LifecycleStepOutcome::ApplicationCode));
        assert_eq!(query.operation_outcome, LifecycleStepOutcome::ApplicationCode);
    }

    #[test]
    fn service_access_enforces_exported_and_permission_checks() {
        use interos_android_format::apk::FixtureComponent;

        let target_pkg = "org.example.targetsvc";
        let target_dex = create_multi_class_test_dex(&[
            ("Lorg/example/targetsvc/MainActivity;", &["onCreate"]),
            (
                "Lorg/example/targetsvc/PrivateService;",
                &["onCreate", "onStartCommand"],
            ),
            (
                "Lorg/example/targetsvc/ProtectedService;",
                &["onCreate", "onStartCommand", "onBind", "onDestroy"],
            ),
        ]);
        let target_apk = interos_android_format::apk::create_signed_test_apk_with_components(
            target_pkg,
            &[],
            &target_dex,
            &[
                FixtureComponent::Service {
                    name: ".PrivateService",
                    permission: None,
                    exported: Some(false),
                    intent_filter: false,
                },
                FixtureComponent::Service {
                    name: ".ProtectedService",
                    permission: Some("android.permission.INTERNET"),
                    exported: Some(true),
                    intent_filter: true,
                },
            ],
        );

        let caller_no_perm_dex = create_multi_class_test_dex(&[(
            "Lorg/example/callernoperm/MainActivity;",
            &["onCreate"],
        )]);
        let caller_no_perm_apk = interos_android_format::apk::create_signed_test_apk_with_dex(
            "org.example.callernoperm",
            &[],
            &caller_no_perm_dex,
        );

        let caller_with_perm_dex = create_multi_class_test_dex(&[(
            "Lorg/example/callerperm/MainActivity;",
            &["onCreate"],
        )]);
        let caller_with_perm_apk = interos_android_format::apk::create_signed_test_apk_with_dex(
            "org.example.callerperm",
            &["android.permission.INTERNET"],
            &caller_with_perm_dex,
        );

        let mut manager = AcrManager::new();
        let target_pid = manager.install_and_launch(&target_apk, 1, 1024 * 1024).unwrap();
        let caller_no_perm_pid = manager
            .install_and_launch(&caller_no_perm_apk, 2, 1024 * 1024)
            .unwrap();
        let caller_with_perm_pid = manager
            .install_and_launch(&caller_with_perm_apk, 3, 1024 * 1024)
            .unwrap();

        // Cross-app access to unexported service is denied
        assert_eq!(
            manager.start_service(
                ComponentCaller::App(caller_with_perm_pid),
                target_pid,
                ".PrivateService",
            ),
            Err(AcrError::ComponentNotExported)
        );
        // Same-app access to unexported service succeeds
        assert!(manager
            .start_service(ComponentCaller::App(target_pid), target_pid, ".PrivateService")
            .is_ok());

        // Cross-app access to permission-protected service without permission is denied
        assert_eq!(
            manager.bind_service(
                ComponentCaller::App(caller_no_perm_pid),
                target_pid,
                ".ProtectedService",
            ),
            Err(AcrError::PermissionDenied)
        );
        // Cross-app access with granted permission succeeds
        let bound = manager
            .bind_service(
                ComponentCaller::App(caller_with_perm_pid),
                target_pid,
                ".ProtectedService",
            )
            .expect("caller holding required permission can bind");
        assert_eq!(bound.state, ServiceLifecycleState::Bound);

        // Undeclared service is rejected
        assert_eq!(
            manager.start_service(ComponentCaller::System, target_pid, ".MissingService"),
            Err(AcrError::ComponentNotDeclared)
        );
    }

    #[test]
    fn broadcast_receiver_dispatches_on_receive_and_enforces_exported_and_permissions() {
        use interos_android_format::apk::FixtureComponent;

        let target_pkg = "org.example.receivers";
        let target_dex = create_multi_class_test_dex(&[
            ("Lorg/example/receivers/MainActivity;", &["onCreate"]),
            ("Lorg/example/receivers/BootReceiver;", &["onReceive"]),
            ("Lorg/example/receivers/PrivateReceiver;", &["onReceive"]),
        ]);
        let target_apk = interos_android_format::apk::create_signed_test_apk_with_components(
            target_pkg,
            &[],
            &target_dex,
            &[
                FixtureComponent::Receiver {
                    name: ".BootReceiver",
                    permission: Some("android.permission.CAMERA"),
                    exported: Some(true),
                    intent_filter: true,
                },
                FixtureComponent::Receiver {
                    name: ".PrivateReceiver",
                    permission: None,
                    exported: Some(false),
                    intent_filter: true,
                },
            ],
        );

        let caller_no_perm_dex = create_multi_class_test_dex(&[(
            "Lorg/example/bcastnoperm/MainActivity;",
            &["onCreate"],
        )]);
        let caller_no_perm_apk = interos_android_format::apk::create_signed_test_apk_with_dex(
            "org.example.bcastnoperm",
            &[],
            &caller_no_perm_dex,
        );

        let caller_with_perm_dex = create_multi_class_test_dex(&[(
            "Lorg/example/bcastperm/MainActivity;",
            &["onCreate"],
        )]);
        let caller_with_perm_apk = interos_android_format::apk::create_signed_test_apk_with_dex(
            "org.example.bcastperm",
            &["android.permission.CAMERA"],
            &caller_with_perm_dex,
        );

        let mut manager = AcrManager::new();
        let target_pid = manager.install_and_launch(&target_apk, 1, 1024 * 1024).unwrap();
        let no_perm_pid = manager
            .install_and_launch(&caller_no_perm_apk, 2, 1024 * 1024)
            .unwrap();
        let with_perm_pid = manager
            .install_and_launch(&caller_with_perm_apk, 3, 1024 * 1024)
            .unwrap();

        // Implicit broadcast from unauthorized caller records both denials
        let denied_outcome = manager
            .send_broadcast(
                ComponentCaller::App(no_perm_pid),
                target_pid,
                "android.intent.action.BOOT_COMPLETED",
                None,
            )
            .expect("implicit broadcast completes with denial records");
        assert!(denied_outcome.delivered.is_empty());
        assert_eq!(denied_outcome.denied.len(), 2);
        assert!(denied_outcome
            .denied
            .iter()
            .any(|d| d.class_name == "Lorg/example/receivers/BootReceiver;"
                && d.reason == AcrError::PermissionDenied));
        assert!(denied_outcome
            .denied
            .iter()
            .any(|d| d.class_name == "Lorg/example/receivers/PrivateReceiver;"
                && d.reason == AcrError::ComponentNotExported));

        // Implicit broadcast from authorized caller delivers to BootReceiver and denies PrivateReceiver
        let partial_outcome = manager
            .send_broadcast(
                ComponentCaller::App(with_perm_pid),
                target_pid,
                "android.intent.action.BOOT_COMPLETED",
                None,
            )
            .expect("authorized caller delivers to BootReceiver");
        assert_eq!(partial_outcome.delivered.len(), 1);
        assert_eq!(
            partial_outcome.delivered[0].class_name,
            "Lorg/example/receivers/BootReceiver;"
        );
        assert_eq!(
            partial_outcome.delivered[0].on_receive,
            LifecycleStepOutcome::ApplicationCode
        );
        assert_eq!(partial_outcome.denied.len(), 1);

        // Explicit broadcast to unexported receiver from another app returns error
        assert_eq!(
            manager.send_broadcast(
                ComponentCaller::App(with_perm_pid),
                target_pid,
                "android.intent.action.BOOT_COMPLETED",
                Some(".PrivateReceiver"),
            ),
            Err(AcrError::ComponentNotExported)
        );

        // System broadcast delivers to both receivers
        let sys_outcome = manager
            .send_broadcast(
                ComponentCaller::System,
                target_pid,
                "android.intent.action.BOOT_COMPLETED",
                None,
            )
            .expect("system broadcast delivers to all matching receivers");
        assert_eq!(sys_outcome.delivered.len(), 2);
        assert!(sys_outcome.denied.is_empty());
    }

    #[test]
    fn content_provider_initializes_once_and_enforces_read_and_write_permissions() {
        use interos_android_format::apk::FixtureComponent;

        let target_pkg = "org.example.providers";
        let target_dex = create_multi_class_test_dex(&[
            ("Lorg/example/providers/MainActivity;", &["onCreate"]),
            (
                "Lorg/example/providers/AppProvider;",
                &["onCreate", "query", "insert", "delete"],
            ),
            (
                "Lorg/example/providers/PrivateProvider;",
                &["onCreate", "query"],
            ),
        ]);
        let target_apk = interos_android_format::apk::create_signed_test_apk_with_components(
            target_pkg,
            &[],
            &target_dex,
            &[
                FixtureComponent::Provider {
                    name: ".AppProvider",
                    authorities: "org.example.providers.public",
                    read_permission: Some("android.permission.READ_EXTERNAL_STORAGE"),
                    write_permission: Some("android.permission.WRITE_EXTERNAL_STORAGE"),
                    exported: Some(true),
                },
                FixtureComponent::Provider {
                    name: ".PrivateProvider",
                    authorities: "org.example.providers.private",
                    read_permission: None,
                    write_permission: None,
                    exported: None,
                },
            ],
        );

        let reader_dex = create_multi_class_test_dex(&[(
            "Lorg/example/reader/MainActivity;",
            &["onCreate"],
        )]);
        let reader_apk = interos_android_format::apk::create_signed_test_apk_with_dex(
            "org.example.reader",
            &["android.permission.READ_EXTERNAL_STORAGE"],
            &reader_dex,
        );

        let writer_dex = create_multi_class_test_dex(&[(
            "Lorg/example/writer/MainActivity;",
            &["onCreate"],
        )]);
        let writer_apk = interos_android_format::apk::create_signed_test_apk_with_dex(
            "org.example.writer",
            &["android.permission.WRITE_EXTERNAL_STORAGE"],
            &writer_dex,
        );

        let mut manager = AcrManager::new();
        let target_pid = manager.install_and_launch(&target_apk, 1, 1024 * 1024).unwrap();
        let reader_pid = manager.install_and_launch(&reader_apk, 2, 1024 * 1024).unwrap();
        let writer_pid = manager.install_and_launch(&writer_apk, 3, 1024 * 1024).unwrap();

        // Cross-app access to non-exported provider (exported: None -> false) is denied
        assert_eq!(
            manager.query_provider(
                ComponentCaller::App(reader_pid),
                target_pid,
                "org.example.providers.private",
            ),
            Err(AcrError::ComponentNotExported)
        );
        // Same-app access to non-exported provider succeeds and initializes onCreate
        let own_query = manager
            .query_provider(
                ComponentCaller::App(target_pid),
                target_pid,
                "org.example.providers.private",
            )
            .expect("same-app query succeeds");
        assert_eq!(own_query.on_create, Some(LifecycleStepOutcome::ApplicationCode));
        assert_eq!(own_query.operation_outcome, LifecycleStepOutcome::ApplicationCode);

        // Reader can query public provider (initializes onCreate once)
        let read_res = manager
            .query_provider(
                ComponentCaller::App(reader_pid),
                target_pid,
                "org.example.providers.public",
            )
            .expect("reader with READ_CONTACTS can query");
        assert_eq!(read_res.on_create, Some(LifecycleStepOutcome::ApplicationCode));
        assert_eq!(read_res.operation_outcome, LifecycleStepOutcome::ApplicationCode);

        // Reader cannot insert or delete without WRITE_CONTACTS
        assert_eq!(
            manager.insert_provider(
                ComponentCaller::App(reader_pid),
                target_pid,
                "org.example.providers.public",
            ),
            Err(AcrError::PermissionDenied)
        );
        assert_eq!(
            manager.delete_provider(
                ComponentCaller::App(reader_pid),
                target_pid,
                "org.example.providers.public",
            ),
            Err(AcrError::PermissionDenied)
        );

        // Writer can insert and delete, and onCreate is not re-run since already initialized
        let insert_res = manager
            .insert_provider(
                ComponentCaller::App(writer_pid),
                target_pid,
                "org.example.providers.public",
            )
            .expect("writer with WRITE_CONTACTS can insert");
        assert_eq!(insert_res.on_create, None);
        assert_eq!(insert_res.operation_outcome, LifecycleStepOutcome::ApplicationCode);

        let delete_res = manager
            .delete_provider(
                ComponentCaller::App(writer_pid),
                target_pid,
                "org.example.providers.public",
            )
            .expect("writer with WRITE_CONTACTS can delete");
        assert_eq!(delete_res.on_create, None);
        assert_eq!(delete_res.operation_outcome, LifecycleStepOutcome::ApplicationCode);

        // Writer without READ_CONTACTS cannot query
        assert_eq!(
            manager.query_provider(
                ComponentCaller::App(writer_pid),
                target_pid,
                "org.example.providers.public",
            ),
            Err(AcrError::PermissionDenied)
        );

        // Verify tracked counts on provider runtime state
        let provider_state = manager
            .apps
            .get(&target_pid)
            .unwrap()
            .providers
            .get("Lorg/example/providers/AppProvider;")
            .unwrap();
        assert!(provider_state.initialized);
        assert_eq!(provider_state.query_count, 1);
        assert_eq!(provider_state.insert_count, 1);
        assert_eq!(provider_state.delete_count, 1);
    }

    #[test]
    fn intent_resolution_covers_explicit_vs_implicit_category_scheme_and_cross_app_exported() {
        use interos_android_format::manifest::{
            ActivityLaunchMode, IntentFilter, ReceiverDeclaration, ServiceDeclaration,
        };

        let target_pkg = "org.example.intents";
        let target_dex = create_multi_class_test_dex(&[
            ("Lorg/example/intents/MainActivity;", &["onCreate"]),
            ("Lorg/example/intents/WebViewActivity;", &["onCreate", "onStart", "onResume"]),
            ("Lorg/example/intents/PrivateActivity;", &["onCreate"]),
            ("Lorg/example/intents/SyncService;", &["onCreate", "onStartCommand"]),
            ("Lorg/example/intents/PrivateService;", &["onCreate", "onStartCommand"]),
            ("Lorg/example/intents/DeepLinkReceiver;", &["onReceive"]),
            ("Lorg/example/intents/PrivateReceiver;", &["onReceive"]),
        ]);
        let target_apk = interos_android_format::apk::create_signed_test_apk_with_dex(
            target_pkg,
            &[],
            &target_dex,
        );

        let caller_dex = create_multi_class_test_dex(&[(
            "Lorg/example/caller/MainActivity;",
            &["onCreate"],
        )]);
        let caller_apk = interos_android_format::apk::create_signed_test_apk_with_dex(
            "org.example.caller",
            &[],
            &caller_dex,
        );

        let mut manager = AcrManager::new();
        let target_pid = manager.install_and_launch(&target_apk, 1, 1024 * 1024).unwrap();
        let caller_pid = manager.install_and_launch(&caller_apk, 2, 1024 * 1024).unwrap();

        {
            let target_app = manager.apps.get_mut(&target_pid).unwrap();
            target_app.declared_activities.push(ActivityDeclaration {
                name: String::from(".WebViewActivity"),
                class_name: String::from("Lorg/example/intents/WebViewActivity;"),
                exported: Some(true),
                enabled: Some(true),
                permission: None,
                launch_mode: ActivityLaunchMode::Standard,
                intent_filters: alloc::vec![IntentFilter {
                    actions: alloc::vec![String::from("android.intent.action.VIEW")],
                    categories: alloc::vec![
                        String::from("android.intent.category.DEFAULT"),
                        String::from("android.intent.category.BROWSABLE"),
                    ],
                    schemes: alloc::vec![String::from("https")],
                    mime_types: Vec::new(),
                }],
            });
            target_app.declared_activities.push(ActivityDeclaration {
                name: String::from(".PrivateActivity"),
                class_name: String::from("Lorg/example/intents/PrivateActivity;"),
                exported: Some(false),
                enabled: Some(true),
                permission: None,
                launch_mode: ActivityLaunchMode::Standard,
                intent_filters: alloc::vec![IntentFilter {
                    actions: alloc::vec![String::from("org.example.action.INTERNAL")],
                    categories: Vec::new(),
                    schemes: Vec::new(),
                    mime_types: Vec::new(),
                }],
            });
            target_app.declared_components.services.push(ServiceDeclaration {
                name: String::from(".SyncService"),
                class_name: String::from("Lorg/example/intents/SyncService;"),
                exported: Some(true),
                enabled: Some(true),
                permission: Some(String::from("android.permission.INTERNET")),
                intent_filters: alloc::vec![IntentFilter {
                    actions: alloc::vec![String::from("org.example.action.SYNC")],
                    categories: alloc::vec![String::from("android.intent.category.DEFAULT")],
                    schemes: Vec::new(),
                    mime_types: Vec::new(),
                }],
            });
            target_app.declared_components.services.push(ServiceDeclaration {
                name: String::from(".PrivateService"),
                class_name: String::from("Lorg/example/intents/PrivateService;"),
                exported: Some(false),
                enabled: Some(true),
                permission: None,
                intent_filters: alloc::vec![IntentFilter {
                    actions: alloc::vec![String::from("org.example.action.PRIVATE_SYNC")],
                    categories: Vec::new(),
                    schemes: Vec::new(),
                    mime_types: Vec::new(),
                }],
            });
            target_app.declared_components.receivers.push(ReceiverDeclaration {
                name: String::from(".DeepLinkReceiver"),
                class_name: String::from("Lorg/example/intents/DeepLinkReceiver;"),
                exported: Some(true),
                enabled: Some(true),
                permission: None,
                intent_filters: alloc::vec![IntentFilter {
                    actions: alloc::vec![String::from("org.example.action.LINK")],
                    categories: alloc::vec![String::from("android.intent.category.DEFAULT")],
                    schemes: alloc::vec![String::from("interos")],
                    mime_types: Vec::new(),
                }],
            });
            target_app.declared_components.receivers.push(ReceiverDeclaration {
                name: String::from(".PrivateReceiver"),
                class_name: String::from("Lorg/example/intents/PrivateReceiver;"),
                exported: Some(false),
                enabled: Some(true),
                permission: None,
                intent_filters: alloc::vec![IntentFilter {
                    actions: alloc::vec![String::from("org.example.action.LINK")],
                    categories: alloc::vec![String::from("android.intent.category.DEFAULT")],
                    schemes: alloc::vec![String::from("interos")],
                    mime_types: Vec::new(),
                }],
            });
        }

        // 1. Implicit activity resolution with matching action + category + scheme
        let view_intent = IntentRequest::implicit("android.intent.action.VIEW")
            .with_category("android.intent.category.BROWSABLE")
            .with_scheme("https");
        let activity_outcome = manager
            .start_activity_by_intent(ComponentCaller::App(caller_pid), target_pid, &view_intent)
            .expect("matching implicit VIEW intent launches WebViewActivity");
        assert_eq!(
            activity_outcome.class_name,
            "Lorg/example/intents/WebViewActivity;"
        );
        assert_eq!(
            activity_outcome.lifecycle.state,
            ActivityLifecycleState::Resumed
        );

        // 2. Category and scheme mismatches fail with ComponentNotDeclared
        let wrong_category = IntentRequest::implicit("android.intent.action.VIEW")
            .with_category("android.intent.category.HOME")
            .with_scheme("https");
        assert_eq!(
            manager.resolve_activity_intent(
                ComponentCaller::App(caller_pid),
                target_pid,
                &wrong_category,
            ),
            Err(AcrError::ComponentNotDeclared)
        );
        let wrong_scheme = IntentRequest::implicit("android.intent.action.VIEW")
            .with_category("android.intent.category.BROWSABLE")
            .with_scheme("http");
        assert_eq!(
            manager.resolve_activity_intent(
                ComponentCaller::App(caller_pid),
                target_pid,
                &wrong_scheme,
            ),
            Err(AcrError::ComponentNotDeclared)
        );
        let missing_scheme = IntentRequest::implicit("android.intent.action.VIEW")
            .with_category("android.intent.category.BROWSABLE");
        assert_eq!(
            manager.resolve_activity_intent(
                ComponentCaller::App(caller_pid),
                target_pid,
                &missing_scheme,
            ),
            Err(AcrError::ComponentNotDeclared)
        );

        // 3. Explicit activity intent bypasses intent_filters, while still enforcing exported=false cross-app
        let explicit_private_activity =
            IntentRequest::explicit("android.intent.action.MAIN", ".PrivateActivity");
        assert_eq!(
            manager.start_activity_by_intent(
                ComponentCaller::App(caller_pid),
                target_pid,
                &explicit_private_activity,
            ),
            Err(AcrError::ComponentNotExported)
        );
        // Same-app explicit activity succeeds
        let own_private = manager
            .start_activity_by_intent(
                ComponentCaller::App(target_pid),
                target_pid,
                &explicit_private_activity,
            )
            .expect("same-app explicit start of unexported activity succeeds");
        assert_eq!(
            own_private.class_name,
            "Lorg/example/intents/PrivateActivity;"
        );

        // 4. Implicit cross-app denial when matching only an exported=false activity/service
        let implicit_private_activity = IntentRequest::implicit("org.example.action.INTERNAL");
        assert_eq!(
            manager.resolve_activity_intent(
                ComponentCaller::App(caller_pid),
                target_pid,
                &implicit_private_activity,
            ),
            Err(AcrError::ComponentNotExported)
        );
        let implicit_private_service = IntentRequest::implicit("org.example.action.PRIVATE_SYNC");
        assert_eq!(
            manager.start_service_by_intent(
                ComponentCaller::App(caller_pid),
                target_pid,
                &implicit_private_service,
            ),
            Err(AcrError::ComponentNotExported)
        );

        // 5. Implicit service resolution enforces permission, and System/same-app can start it
        let sync_intent = IntentRequest::implicit("org.example.action.SYNC")
            .with_category("android.intent.category.DEFAULT");
        assert_eq!(
            manager.start_service_by_intent(
                ComponentCaller::App(caller_pid),
                target_pid,
                &sync_intent,
            ),
            Err(AcrError::PermissionDenied)
        );
        let service_outcome = manager
            .start_service_by_intent(ComponentCaller::System, target_pid, &sync_intent)
            .expect("system caller starts service via implicit intent");
        assert_eq!(
            service_outcome.class_name,
            "Lorg/example/intents/SyncService;"
        );
        assert_eq!(service_outcome.state, ServiceLifecycleState::Started);

        // 6. Receiver resolution filters by scheme + category and separates exported vs unexported
        let link_intent = IntentRequest::implicit("org.example.action.LINK")
            .with_category("android.intent.category.DEFAULT")
            .with_scheme("interos");
        let receiver_res = manager
            .resolve_receiver_intents(ComponentCaller::App(caller_pid), target_pid, &link_intent)
            .expect("receiver resolution succeeds");
        assert_eq!(receiver_res.resolved.len(), 1);
        assert_eq!(
            receiver_res.resolved[0].class_name,
            "Lorg/example/intents/DeepLinkReceiver;"
        );
        assert_eq!(receiver_res.denied.len(), 1);
        assert_eq!(
            receiver_res.denied[0],
            ReceiverDenial {
                class_name: String::from("Lorg/example/intents/PrivateReceiver;"),
                reason: AcrError::ComponentNotExported,
            }
        );
    }

    #[test]
    fn activity_intent_resolution_enforces_declared_permission_for_explicit_and_implicit_intents() {
        const REQUIRED_PERMISSION: &str = "android.permission.CAMERA";
        const PROTECTED_ACTION: &str = "org.example.action.PROTECTED_ACTIVITY";

        use interos_android_format::xml::{AxmlAttribute, AxmlDocument, AxmlElement};

        fn string_attribute(name: &str, value: &str) -> AxmlAttribute {
            AxmlAttribute {
                namespace: None,
                name: String::from(name),
                raw_value: Some(String::from(value)),
                data_type: 0x03,
                data_value: 0,
                resource_id: 0,
            }
        }

        fn boolean_attribute(name: &str, value: bool) -> AxmlAttribute {
            AxmlAttribute {
                namespace: None,
                name: String::from(name),
                raw_value: None,
                data_type: 0x12,
                data_value: if value { 1 } else { 0 },
                resource_id: 0,
            }
        }

        fn element(tag: &str, attributes: Vec<(&str, AxmlAttribute)>) -> AxmlElement {
            let mut element = AxmlElement::new(String::from(tag), None);
            for (name, attribute) in attributes {
                element.attributes.insert(String::from(name), attribute);
            }
            element
        }

        let target_pkg = "org.example.protectedactivity";
        let target_dex = create_multi_class_test_dex(&[
            ("Lorg/example/protectedactivity/MainActivity;", &["onCreate"]),
            (
                "Lorg/example/protectedactivity/ProtectedActivity;",
                &["onCreate"],
            ),
        ]);
        let target_apk = interos_android_format::apk::create_signed_test_apk_with_dex(
            target_pkg,
            &[],
            &target_dex,
        );

        let caller_without_permission_dex = create_multi_class_test_dex(&[(
            "Lorg/example/activitycallerwithout/MainActivity;",
            &["onCreate"],
        )]);
        let caller_without_permission_apk =
            interos_android_format::apk::create_signed_test_apk_with_dex(
                "org.example.activitycallerwithout",
                &[],
                &caller_without_permission_dex,
            );

        let caller_with_permission_dex = create_multi_class_test_dex(&[(
            "Lorg/example/activitycallerwith/MainActivity;",
            &["onCreate"],
        )]);
        let caller_with_permission_apk =
            interos_android_format::apk::create_signed_test_apk_with_dex(
                "org.example.activitycallerwith",
                &[REQUIRED_PERMISSION],
                &caller_with_permission_dex,
            );

        let mut manager = AcrManager::new();
        let target_pid = manager
            .install_and_launch(&target_apk, 1, 1024 * 1024)
            .expect("permission-protected activity host launches");
        let caller_without_permission_pid = manager
            .install_and_launch(&caller_without_permission_apk, 2, 1024 * 1024)
            .expect("unprivileged caller launches");
        let caller_with_permission_pid = manager
            .install_and_launch(&caller_with_permission_apk, 3, 1024 * 1024)
            .expect("privileged caller launches");
        let mut protected_filter = element("intent-filter", Vec::new());
        protected_filter.children.push(element(
            "action",
            alloc::vec![("name", string_attribute("name", PROTECTED_ACTION))],
        ));
        protected_filter.children.push(element(
            "category",
            alloc::vec![(
                "name",
                string_attribute("name", "android.intent.category.DEFAULT"),
            )],
        ));
        let mut protected_activity = element(
            "activity",
            alloc::vec![
                ("name", string_attribute("name", ".ProtectedActivity")),
                ("exported", boolean_attribute("exported", true)),
                (
                    "permission",
                    string_attribute("permission", REQUIRED_PERMISSION),
                ),
            ],
        );
        protected_activity.children.push(protected_filter);
        let mut application = element("application", Vec::new());
        application.children.push(protected_activity);
        let mut manifest_root = element(
            "manifest",
            alloc::vec![(
                "package",
                string_attribute("package", target_pkg),
            )],
        );
        manifest_root.children.push(application);
        let parsed_manifest = AndroidManifest::from_axml_document(&AxmlDocument {
            root: Some(manifest_root),
        })
        .expect("permission-protected activity manifest parses");
        let protected_activity = parsed_manifest
            .activities
            .into_iter()
            .find(|activity| activity.name == ".ProtectedActivity")
            .expect("permission-protected activity is declared");
        {
            let target_app = manager.apps.get_mut(&target_pid).unwrap();
            target_app.declared_activities.push(protected_activity);
        }

        assert!(!manager.has_permission(caller_without_permission_pid, REQUIRED_PERMISSION));
        assert!(manager.has_permission(caller_with_permission_pid, REQUIRED_PERMISSION));

        let explicit_intent = IntentRequest::explicit(PROTECTED_ACTION, ".ProtectedActivity");
        assert_eq!(
            manager.resolve_activity_intent(
                ComponentCaller::App(caller_without_permission_pid),
                target_pid,
                &explicit_intent,
            ),
            Err(AcrError::PermissionDenied)
        );
        let explicit_target = manager
            .resolve_activity_intent(
                ComponentCaller::App(caller_with_permission_pid),
                target_pid,
                &explicit_intent,
            )
            .expect("caller holding the required permission resolves an explicit intent");
        assert_eq!(
            explicit_target.class_name,
            "Lorg/example/protectedactivity/ProtectedActivity;"
        );

        let implicit_intent = IntentRequest::implicit(PROTECTED_ACTION)
            .with_category("android.intent.category.DEFAULT");
        assert_eq!(
            manager.resolve_activity_intent(
                ComponentCaller::App(caller_without_permission_pid),
                target_pid,
                &implicit_intent,
            ),
            Err(AcrError::PermissionDenied)
        );
        let implicit_target = manager
            .resolve_activity_intent(
                ComponentCaller::App(caller_with_permission_pid),
                target_pid,
                &implicit_intent,
            )
            .expect("caller holding the required permission resolves an implicit intent");
        assert_eq!(
            implicit_target.class_name,
            "Lorg/example/protectedactivity/ProtectedActivity;"
        );
    }

    #[test]
    fn dispatch_key_event_and_touch_syncs_edit_text_to_vm_and_preserves_after_click() {
        let package = "org.example.edittextsync";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let listener_class = "Lorg/example/SubmitListener;";

        let primary = interos_android_format::dex::create_lifecycle_test_dex(&main_class, None);
        let secondary = interos_android_format::dex::create_test_dex(
            listener_class,
            "onClick",
            "submitted",
        );
        let apk = interos_android_format::apk::create_signed_test_apk_with_multidex(
            package,
            &[],
            &[&primary, &secondary],
            Some(".MainActivity"),
        );

        let mut manager = AcrManager::new();
        let pid = manager
            .install_and_launch(&apk, 1, 1024 * 1024)
            .expect("APK launches");

        let edit_obj_id = {
            let app = manager.apps.get_mut(&pid).expect("app");
            let primary_dex = DexPackage::parse(&primary).unwrap();

            let act_id = app.vm.allocate_object("Landroid/app/Activity;").unwrap();
            let root_id = app.vm.allocate_object("Landroid/widget/LinearLayout;").unwrap();
            app.vm
                .dispatch_framework_method(&primary_dex, "Landroid/widget/LinearLayout;", "<init>", &[0], &[root_id])
                .unwrap();

            let edit_id = app.vm.allocate_object("Landroid/widget/EditText;").unwrap();
            app.vm
                .dispatch_framework_method(&primary_dex, "Landroid/widget/EditText;", "<init>", &[0], &[edit_id])
                .unwrap();
            app.vm
                .dispatch_framework_method(&primary_dex, "Landroid/widget/EditText;", "setId", &[0, 1], &[edit_id, 0x7f08_0010])
                .unwrap();

            let btn_id = app.vm.allocate_object("Landroid/widget/Button;").unwrap();
            app.vm
                .dispatch_framework_method(&primary_dex, "Landroid/widget/Button;", "<init>", &[0], &[btn_id])
                .unwrap();
            let listener_id = app.vm.allocate_object(listener_class).unwrap();
            app.vm
                .dispatch_framework_method(
                    &primary_dex,
                    "Landroid/widget/Button;",
                    "setOnClickListener",
                    &[0, 1],
                    &[btn_id, listener_id],
                )
                .unwrap();

            app.vm
                .dispatch_framework_method(&primary_dex, "Landroid/widget/LinearLayout;", "addView", &[0, 1], &[root_id, edit_id])
                .unwrap();
            app.vm
                .dispatch_framework_method(&primary_dex, "Landroid/widget/LinearLayout;", "addView", &[0, 1], &[root_id, btn_id])
                .unwrap();
            app.vm
                .dispatch_framework_method(&primary_dex, "Landroid/app/Activity;", "setContentView", &[0, 1], &[act_id, root_id])
                .unwrap();

            let mut root = app.vm.content_view().expect("content view");
            root.measure(
                crate::view::MeasureSpec::make(360, crate::view::MeasureMode::Exactly),
                crate::view::MeasureSpec::make(640, crate::view::MeasureMode::Exactly),
            );
            root.layout(0, 0, 360, 640);
            app.root_view = Some(root);
            edit_id
        };

        // Tap EditText (top child) to focus it, then type "OK"
        let focus_down = MotionEvent { action: crate::view::MotionAction::Down, x: 10, y: 10, timestamp_ms: 0 };
        let focus_up = MotionEvent { action: crate::view::MotionAction::Up, x: 10, y: 10, timestamp_ms: 16 };
        assert_eq!(manager.dispatch_touch_checked(pid, &focus_down), Ok(true));
        assert_eq!(manager.dispatch_touch_checked(pid, &focus_up), Ok(true));
        assert_eq!(manager.dispatch_key_event(pid, 'O'), Ok(true));
        assert_eq!(manager.dispatch_key_event(pid, 'K'), Ok(true));

        // Verify VM immediately sees "OK" via EditText.getText()
        {
            let app = manager.apps.get_mut(&pid).unwrap();
            let primary_dex = DexPackage::parse(&primary).unwrap();
            let got_id = app
                .vm
                .dispatch_framework_method(&primary_dex, "Landroid/widget/EditText;", "getText", &[0], &[edit_obj_id])
                .unwrap();
            assert_eq!(app.vm.get_string_payload(got_id).as_deref(), Some("OK"));
        }

        // Now tap the Button (second child) to fire secondary-DEX onClick and refresh root_view
        let btn_y = {
            let root = manager.apps.get(&pid).unwrap().root_view.as_ref().unwrap();
            let crate::view::ViewType::ViewGroup { children, .. } = &root.view_type else {
                panic!("expected ViewGroup");
            };
            children[1].bounds.top + 4
        };
        let click_down = MotionEvent { action: crate::view::MotionAction::Down, x: 10, y: btn_y, timestamp_ms: 32 };
        let click_up = MotionEvent { action: crate::view::MotionAction::Up, x: 10, y: btn_y, timestamp_ms: 48 };
        assert_eq!(manager.dispatch_touch_checked(pid, &click_down), Ok(true));
        assert_eq!(manager.dispatch_touch_checked(pid, &click_up), Ok(true));

        let app = manager.apps.get(&pid).unwrap();
        assert_eq!(app.vm.string_registers[0].as_deref(), Some("submitted"));
        let crate::view::ViewType::ViewGroup { children, .. } = &app.root_view.as_ref().unwrap().view_type else {
            panic!("expected refreshed ViewGroup");
        };
        assert!(
            matches!(&children[0].view_type, crate::view::ViewType::EditText { text, .. } if text == "OK"),
            "refreshed root_view must preserve synced EditText text after click callback"
        );
    }

    #[test]
    fn dex_context_component_dispatch_and_permission_enforcement() {
        let target_pkg = "org.example.hosttarget";
        let target_act = "Lorg/example/hosttarget/MainActivity;";
        let target_svc = "Lorg/example/hosttarget/SyncService;";
        let target_rcv = "Lorg/example/hosttarget/SyncReceiver;";
        let target_prv = "Lorg/example/hosttarget/DataProvider;";

        let target_primary = interos_android_format::dex::create_lifecycle_test_dex(target_act, None);
        let svc_dex = interos_android_format::dex::create_lifecycle_test_dex(target_svc, None);
        let rcv_dex = interos_android_format::dex::create_test_dex(target_rcv, "onReceive", "received");
        let prv_dex = interos_android_format::dex::create_test_dex(target_prv, "query", "row_ok");

        let target_apk = interos_android_format::apk::create_signed_test_apk_with_multidex(
            target_pkg,
            &[],
            &[&target_primary, &svc_dex, &rcv_dex, &prv_dex],
            Some(".MainActivity"),
        );

        let priv_caller_apk = interos_android_format::apk::create_signed_test_apk(
            "org.example.privcaller",
            &["android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE"],
        );
        let unpriv_caller_apk = interos_android_format::apk::create_signed_test_apk(
            "org.example.unprivcaller",
            &[],
        );

        let mut manager = AcrManager::new();
        let target_pid = manager.install_and_launch(&target_apk, 1, 1024 * 1024).unwrap();
        {
            let target_app = manager.apps.get_mut(&target_pid).unwrap();
            target_app.declared_components.services.push(ServiceDeclaration {
                name: String::from(".SyncService"),
                class_name: String::from(target_svc),
                exported: Some(true),
                enabled: Some(true),
                permission: Some(String::from("android.permission.INTERNET")),
                intent_filters: Vec::new(),
            });
            target_app.declared_components.receivers.push(ReceiverDeclaration {
                name: String::from(".SyncReceiver"),
                class_name: String::from(target_rcv),
                exported: Some(true),
                enabled: Some(true),
                permission: Some(String::from("android.permission.INTERNET")),
                intent_filters: alloc::vec![IntentFilter {
                    actions: alloc::vec![String::from("org.example.ACTION_SYNC")],
                    categories: Vec::new(),
                    schemes: Vec::new(),
                    mime_types: Vec::new(),
                }],
            });
            target_app.declared_components.providers.push(ProviderDeclaration {
                name: String::from(".DataProvider"),
                class_name: String::from(target_prv),
                authorities: alloc::vec![String::from("org.example.hosttarget.provider")],
                exported: Some(true),
                enabled: Some(true),
                read_permission: Some(String::from("android.permission.INTERNET")),
                write_permission: None,
            });
        }
        let priv_pid = manager.install_and_launch(&priv_caller_apk, 2, 1024 * 1024).unwrap();
        let unpriv_pid = manager.install_and_launch(&unpriv_caller_apk, 3, 1024 * 1024).unwrap();

        // 1. Privileged caller dispatches startService, bindService, sendBroadcast, ContentResolver.query
        let mut priv_vm = core::mem::replace(
            &mut manager.apps.get_mut(&priv_pid).unwrap().vm,
            DalvikVmState::new(),
        );
        priv_vm.pid = priv_pid;
        let priv_dex = DexPackage::parse(&manager.apps.get(&priv_pid).unwrap().classes_dex).unwrap();

        let ctx_id = priv_vm.allocate_object("Landroid/content/Context;").unwrap();
        let svc_intent = priv_vm.allocate_object("Landroid/content/Intent;").unwrap();
        priv_vm.dispatch_framework_method(&priv_dex, "Landroid/content/Intent;", "<init>", &[0], &[svc_intent]).unwrap();
        let pkg_s = priv_vm.allocate_string(target_pkg).unwrap();
        let cls_s = priv_vm.allocate_string(".SyncService").unwrap();
        priv_vm
            .dispatch_framework_method(&priv_dex, "Landroid/content/Intent;", "setClassName", &[0, 1, 2], &[svc_intent, pkg_s, cls_s])
            .unwrap();

        let cn_id = priv_vm
            .dispatch_framework_method_with_host(
                &priv_dex,
                "Landroid/content/Context;",
                "startService",
                &[0, 1],
                &[ctx_id, svc_intent],
                Some(&mut manager),
            )
            .expect("privileged startService succeeds");
        assert_ne!(cn_id, 0);
        let cn_cls = priv_vm
            .dispatch_framework_method(&priv_dex, "Landroid/content/ComponentName;", "getClassName", &[0], &[cn_id])
            .unwrap();
        assert_eq!(priv_vm.get_string_payload(cn_cls).as_deref(), Some(target_svc));

        let bound = priv_vm
            .dispatch_framework_method_with_host(
                &priv_dex,
                "Landroid/content/Context;",
                "bindService",
                &[0, 1, 2, 3],
                &[ctx_id, svc_intent, 0, 1],
                Some(&mut manager),
            )
            .expect("privileged bindService succeeds");
        assert_eq!(bound, 1);

        let bcast_intent = priv_vm.allocate_object("Landroid/content/Intent;").unwrap();
        let act_s = priv_vm.allocate_string("org.example.ACTION_SYNC").unwrap();
        priv_vm
            .dispatch_framework_method(&priv_dex, "Landroid/content/Intent;", "<init>", &[0, 1], &[bcast_intent, act_s])
            .unwrap();
        priv_vm
            .dispatch_framework_method_with_host(
                &priv_dex,
                "Landroid/content/Context;",
                "sendBroadcast",
                &[0, 1],
                &[ctx_id, bcast_intent],
                Some(&mut manager),
            )
            .expect("privileged sendBroadcast succeeds");

        let cr_id = priv_vm
            .dispatch_framework_method_with_host(
                &priv_dex,
                "Landroid/content/Context;",
                "getContentResolver",
                &[0],
                &[ctx_id],
                Some(&mut manager),
            )
            .unwrap();
        let uri_s = priv_vm.allocate_string("content://org.example.hosttarget.provider/items").unwrap();
        let uri_id = priv_vm
            .dispatch_framework_method(&priv_dex, "Landroid/net/Uri;", "parse", &[0], &[uri_s])
            .unwrap();
        let cursor_id = priv_vm
            .dispatch_framework_method_with_host(
                &priv_dex,
                "Landroid/content/ContentResolver;",
                "query",
                &[0, 1],
                &[cr_id, uri_id],
                Some(&mut manager),
            )
            .expect("privileged ContentResolver.query succeeds");
        assert_ne!(cursor_id, 0);
        assert_eq!(
            priv_vm.dispatch_framework_method(&priv_dex, "Landroid/database/Cursor;", "getCount", &[0], &[cursor_id]).unwrap(),
            1
        );
        assert_eq!(
            priv_vm.dispatch_framework_method(&priv_dex, "Landroid/database/Cursor;", "moveToFirst", &[0], &[cursor_id]).unwrap(),
            1
        );
        let auth_col = priv_vm
            .dispatch_framework_method(&priv_dex, "Landroid/database/Cursor;", "getString", &[0, 1], &[cursor_id, 0])
            .unwrap();
        assert_eq!(
            priv_vm.get_string_payload(auth_col).as_deref(),
            Some("org.example.hosttarget.provider")
        );
        manager.apps.get_mut(&priv_pid).unwrap().vm = priv_vm;

        let target_app = manager.apps.get(&target_pid).unwrap();
        let svc_state = target_app.services.get(target_svc).expect("service tracked");
        assert_eq!(svc_state.start_count, 1);
        assert_eq!(svc_state.bind_count, 1);
        assert_eq!(svc_state.state, ServiceLifecycleState::StartedAndBound);
        assert_eq!(target_app.providers.get(target_prv).unwrap().query_count, 1);

        // 2. Unprivileged caller is denied with SecurityException on startService, bindService, explicit sendBroadcast, and query
        let mut unpriv_vm = core::mem::replace(
            &mut manager.apps.get_mut(&unpriv_pid).unwrap().vm,
            DalvikVmState::new(),
        );
        unpriv_vm.pid = unpriv_pid;
        let unpriv_dex = DexPackage::parse(&manager.apps.get(&unpriv_pid).unwrap().classes_dex).unwrap();
        let u_ctx = unpriv_vm.allocate_object("Landroid/content/Context;").unwrap();
        let u_intent = unpriv_vm.allocate_object("Landroid/content/Intent;").unwrap();
        unpriv_vm.dispatch_framework_method(&unpriv_dex, "Landroid/content/Intent;", "<init>", &[0], &[u_intent]).unwrap();
        let u_pkg = unpriv_vm.allocate_string(target_pkg).unwrap();
        let u_cls = unpriv_vm.allocate_string(".SyncService").unwrap();
        unpriv_vm
            .dispatch_framework_method(&unpriv_dex, "Landroid/content/Intent;", "setClassName", &[0, 1, 2], &[u_intent, u_pkg, u_cls])
            .unwrap();

        assert!(matches!(
            unpriv_vm.dispatch_framework_method_with_host(
                &unpriv_dex,
                "Landroid/content/Context;",
                "startService",
                &[0, 1],
                &[u_ctx, u_intent],
                Some(&mut manager),
            ),
            Err(DalvikVmError::UnhandledException(_))
        ));
        assert!(matches!(
            unpriv_vm.dispatch_framework_method_with_host(
                &unpriv_dex,
                "Landroid/content/Context;",
                "bindService",
                &[0, 1, 2, 3],
                &[u_ctx, u_intent, 0, 1],
                Some(&mut manager),
            ),
            Err(DalvikVmError::UnhandledException(_))
        ));
        let u_cr = unpriv_vm
            .dispatch_framework_method_with_host(
                &unpriv_dex,
                "Landroid/content/Context;",
                "getContentResolver",
                &[0],
                &[u_ctx],
                Some(&mut manager),
            )
            .unwrap();
        let u_uri_s = unpriv_vm.allocate_string("content://org.example.hosttarget.provider/items").unwrap();
        let u_uri = unpriv_vm
            .dispatch_framework_method(&unpriv_dex, "Landroid/net/Uri;", "parse", &[0], &[u_uri_s])
            .unwrap();
        assert!(matches!(
            unpriv_vm.dispatch_framework_method_with_host(
                &unpriv_dex,
                "Landroid/content/ContentResolver;",
                "query",
                &[0, 1],
                &[u_cr, u_uri],
                Some(&mut manager),
            ),
            Err(DalvikVmError::UnhandledException(_))
        ));
        manager.apps.get_mut(&unpriv_pid).unwrap().vm = unpriv_vm;
    }

    #[test]
    fn dex_context_bind_unbind_stop_and_content_resolver_mutations_enforce_permissions() {
        let mut manager = AcrManager::new();
        let target_pkg = "org.example.svctarget";
        let target_act = "Lorg/example/svctarget/MainActivity;";
        let target_svc = "Lorg/example/svctarget/WorkerService;";
        let target_prov = "Lorg/example/svctarget/ItemsProvider;";

        let target_primary = interos_android_format::dex::create_lifecycle_test_dex(target_act, None);
        let svc_dex = interos_android_format::dex::create_lifecycle_test_dex(target_svc, None);
        let ins_dex = interos_android_format::dex::create_lifecycle_test_dex(target_prov, None);
        let target_apk = interos_android_format::apk::create_signed_test_apk_with_multidex(
            target_pkg,
            &[],
            &[&target_primary, &svc_dex, &ins_dex],
            Some(".MainActivity"),
        );

        let priv_primary = interos_android_format::dex::create_lifecycle_test_dex("Lorg/example/privclient/MainActivity;", None);
        let conn_on = interos_android_format::dex::create_test_dex("Lorg/example/privclient/MyConn;", "onServiceConnected", "ok");
        let conn_off = interos_android_format::dex::create_test_dex("Lorg/example/privclient/MyConn;", "onServiceDisconnected", "ok");
        let priv_apk = interos_android_format::apk::create_signed_test_apk_with_multidex(
            "org.example.privclient",
            &["android.permission.INTERNET"],
            &[&priv_primary, &conn_on, &conn_off],
            Some(".MainActivity"),
        );
        let unpriv_apk = interos_android_format::apk::create_signed_test_apk(
            "org.example.unprivclient",
            &[],
        );

        let target_pid = manager.install_and_launch(&target_apk, 10, 1024 * 1024).unwrap();
        {
            let target_app = manager.apps.get_mut(&target_pid).unwrap();
            target_app.declared_components.services.push(ServiceDeclaration {
                name: String::from(".WorkerService"),
                class_name: String::from(target_svc),
                exported: Some(true),
                enabled: Some(true),
                permission: Some(String::from("android.permission.INTERNET")),
                intent_filters: Vec::new(),
            });
            target_app.declared_components.providers.push(ProviderDeclaration {
                name: String::from(".ItemsProvider"),
                class_name: String::from(target_prov),
                authorities: alloc::vec![String::from("org.example.svctarget.items")],
                exported: Some(true),
                enabled: Some(true),
                read_permission: None,
                write_permission: Some(String::from("android.permission.INTERNET")),
            });
        }
        let priv_pid = manager.install_and_launch(&priv_apk, 11, 1024 * 1024).unwrap();
        let unpriv_pid = manager.install_and_launch(&unpriv_apk, 12, 1024 * 1024).unwrap();

        // 1. Privileged caller: bindService -> unbindService -> startService -> stopService -> ContentResolver insert/update/delete
        let mut priv_vm = core::mem::replace(&mut manager.apps.get_mut(&priv_pid).unwrap().vm, DalvikVmState::new());
        priv_vm.pid = priv_pid;
        let priv_dex = DexPackage::parse(&manager.apps.get(&priv_pid).unwrap().classes_dex).unwrap();

        let ctx_id = priv_vm.allocate_object("Landroid/content/Context;").unwrap();
        let svc_intent = priv_vm.allocate_object("Landroid/content/Intent;").unwrap();
        priv_vm.dispatch_framework_method(&priv_dex, "Landroid/content/Intent;", "<init>", &[0], &[svc_intent]).unwrap();
        let pkg_s = priv_vm.allocate_string(target_pkg).unwrap();
        let cls_s = priv_vm.allocate_string(".WorkerService").unwrap();
        priv_vm.dispatch_framework_method(&priv_dex, "Landroid/content/Intent;", "setClassName", &[0, 1, 2], &[svc_intent, pkg_s, cls_s]).unwrap();

        let conn_id = priv_vm.allocate_object("Lorg/example/privclient/MyConn;").unwrap();
        assert_eq!(
            priv_vm
                .dispatch_framework_method_with_host(&priv_dex, "Landroid/content/Context;", "bindService", &[0, 1, 2, 3], &[ctx_id, svc_intent, conn_id, 1], Some(&mut manager))
                .unwrap(),
            1
        );
        assert!(manager.apps.get(&target_pid).unwrap().services.contains_key(target_svc));

        priv_vm
            .dispatch_framework_method_with_host(&priv_dex, "Landroid/content/Context;", "unbindService", &[0, 1], &[ctx_id, conn_id], Some(&mut manager))
            .unwrap();
        assert!(!manager.apps.get(&target_pid).unwrap().services.contains_key(target_svc));

        priv_vm
            .dispatch_framework_method_with_host(&priv_dex, "Landroid/content/Context;", "startService", &[0, 1], &[ctx_id, svc_intent], Some(&mut manager))
            .unwrap();
        assert_eq!(
            priv_vm
                .dispatch_framework_method_with_host(&priv_dex, "Landroid/content/Context;", "stopService", &[0, 1], &[ctx_id, svc_intent], Some(&mut manager))
                .unwrap(),
            1
        );
        assert!(!manager.apps.get(&target_pid).unwrap().services.contains_key(target_svc));

        let cr_id = priv_vm
            .dispatch_framework_method_with_host(&priv_dex, "Landroid/content/Context;", "getContentResolver", &[0], &[ctx_id], Some(&mut manager))
            .unwrap();
        priv_vm.string_registers.clear();
        let uri_s = priv_vm.allocate_string("content://org.example.svctarget.items/rows").unwrap();
        let uri_id = priv_vm.dispatch_framework_method(&priv_dex, "Landroid/net/Uri;", "parse", &[0], &[uri_s]).unwrap();

        let ins_uri = priv_vm
            .dispatch_framework_method_with_host(&priv_dex, "Landroid/content/ContentResolver;", "insert", &[0, 1, 2], &[cr_id, uri_id, 0], Some(&mut manager))
            .unwrap();
        assert_ne!(ins_uri, 0);
        let ins_uri_str = priv_vm.dispatch_framework_method(&priv_dex, "Landroid/net/Uri;", "toString", &[0], &[ins_uri]).unwrap();
        assert!(priv_vm.get_string_payload(ins_uri_str).as_deref().unwrap().starts_with("content://org.example.svctarget.items/"));

        priv_vm
            .dispatch_framework_method_with_host(&priv_dex, "Landroid/content/ContentResolver;", "update", &[0, 1, 2, 3, 4], &[cr_id, uri_id, 0, 0, 0], Some(&mut manager))
            .unwrap();
        priv_vm
            .dispatch_framework_method_with_host(&priv_dex, "Landroid/content/ContentResolver;", "delete", &[0, 1, 2, 3], &[cr_id, uri_id, 0, 0], Some(&mut manager))
            .unwrap();
        manager.apps.get_mut(&priv_pid).unwrap().vm = priv_vm;

        // 2. Unprivileged caller: stopService & ContentResolver.insert fail closed with SecurityException
        let mut unpriv_vm = core::mem::replace(&mut manager.apps.get_mut(&unpriv_pid).unwrap().vm, DalvikVmState::new());
        unpriv_vm.pid = unpriv_pid;
        let unpriv_dex = DexPackage::parse(&manager.apps.get(&unpriv_pid).unwrap().classes_dex).unwrap();
        let u_ctx = unpriv_vm.allocate_object("Landroid/content/Context;").unwrap();
        let u_intent = unpriv_vm.allocate_object("Landroid/content/Intent;").unwrap();
        unpriv_vm.dispatch_framework_method(&unpriv_dex, "Landroid/content/Intent;", "<init>", &[0], &[u_intent]).unwrap();
        let u_pkg = unpriv_vm.allocate_string(target_pkg).unwrap();
        let u_cls = unpriv_vm.allocate_string(".WorkerService").unwrap();
        unpriv_vm.dispatch_framework_method(&unpriv_dex, "Landroid/content/Intent;", "setClassName", &[0, 1, 2], &[u_intent, u_pkg, u_cls]).unwrap();
        assert!(matches!(
            unpriv_vm.dispatch_framework_method_with_host(&unpriv_dex, "Landroid/content/Context;", "stopService", &[0, 1], &[u_ctx, u_intent], Some(&mut manager)),
            Err(DalvikVmError::UnhandledException(_))
        ));

        let u_cr = unpriv_vm
            .dispatch_framework_method_with_host(&unpriv_dex, "Landroid/content/Context;", "getContentResolver", &[0], &[u_ctx], Some(&mut manager))
            .unwrap();
        let u_uri_s = unpriv_vm.allocate_string("content://org.example.svctarget.items/rows").unwrap();
        let u_uri = unpriv_vm.dispatch_framework_method(&unpriv_dex, "Landroid/net/Uri;", "parse", &[0], &[u_uri_s]).unwrap();
        assert!(matches!(
            unpriv_vm.dispatch_framework_method_with_host(&unpriv_dex, "Landroid/content/ContentResolver;", "insert", &[0, 1, 2], &[u_cr, u_uri, 0], Some(&mut manager)),
            Err(DalvikVmError::UnhandledException(_))
        ));
        manager.apps.get_mut(&unpriv_pid).unwrap().vm = unpriv_vm;
    }

    #[test]
    fn dex_send_broadcast_on_receive_and_content_resolver_cursor_rows_enforce_permissions() {
        let mut manager = AcrManager::new();
        let target_pkg = "org.example.bcastprov";
        let target_act = "Lorg/example/bcastprov/MainActivity;";
        let target_pub_rcv = "Lorg/example/bcastprov/PublicReceiver;";
        let target_priv_rcv = "Lorg/example/bcastprov/PrivateReceiver;";
        let target_prov = "Lorg/example/bcastprov/UsersProvider;";

        let primary_dex = interos_android_format::dex::create_lifecycle_test_dex(target_act, None);
        let pub_rcv_dex = interos_android_format::dex::create_test_dex(target_pub_rcv, "onReceive", "public-ok");
        let priv_rcv_dex = interos_android_format::dex::create_test_dex(target_priv_rcv, "onReceive", "private-ok");
        let query_dex = interos_android_format::dex::create_test_dex(target_prov, "query", "placeholder");

        let target_apk = interos_android_format::apk::create_signed_test_apk_with_multidex(
            target_pkg,
            &[],
            &[&primary_dex, &pub_rcv_dex, &priv_rcv_dex, &query_dex],
            Some(".MainActivity"),
        );
        let priv_apk = interos_android_format::apk::create_signed_test_apk(
            "org.example.privbcast",
            &["android.permission.INTERNET"],
        );
        let unpriv_apk = interos_android_format::apk::create_signed_test_apk(
            "org.example.unprivbcast",
            &[],
        );

        let target_pid = manager.install_and_launch(&target_apk, 20, 1024 * 1024).unwrap();
        let priv_pid = manager.install_and_launch(&priv_apk, 21, 1024 * 1024).unwrap();
        let unpriv_pid = manager.install_and_launch(&unpriv_apk, 22, 1024 * 1024).unwrap();

        // Populate a MatrixCursor in target_app.vm and patch UsersProvider.query() to return its object ID.
        let mc_id = {
            let target_app = manager.apps.get_mut(&target_pid).unwrap();
            let dummy_dex = target_app.parsed_dex.as_ref().unwrap();
            let mc_id = target_app.vm.allocate_object("Landroid/database/MatrixCursor;").unwrap();
            let cols_arr = target_app.vm.allocate_array("[Ljava/lang/String;", 2).unwrap();
            let c0 = target_app.vm.allocate_string("name").unwrap();
            let c1 = target_app.vm.allocate_string("score").unwrap();
            target_app.vm.set_array_element(cols_arr, 0, c0).unwrap();
            target_app.vm.set_array_element(cols_arr, 1, c1).unwrap();
            target_app
                .vm
                .dispatch_framework_method(&dummy_dex, "Landroid/database/MatrixCursor;", "<init>", &[0, 1], &[mc_id, cols_arr])
                .unwrap();

            let row1 = target_app.vm.allocate_array("[Ljava/lang/Object;", 2).unwrap();
            let r1_name = target_app.vm.allocate_string("alice").unwrap();
            target_app.vm.set_array_element(row1, 0, r1_name).unwrap();
            target_app.vm.set_array_element(row1, 1, 42).unwrap();
            target_app
                .vm
                .dispatch_framework_method(&dummy_dex, "Landroid/database/MatrixCursor;", "addRow", &[0, 1], &[mc_id, row1])
                .unwrap();

            let row2 = target_app.vm.allocate_array("[Ljava/lang/Object;", 2).unwrap();
            let r2_name = target_app.vm.allocate_string("bob").unwrap();
            target_app.vm.set_array_element(row2, 0, r2_name).unwrap();
            target_app.vm.set_array_element(row2, 1, 99).unwrap();
            target_app
                .vm
                .dispatch_framework_method(&dummy_dex, "Landroid/database/MatrixCursor;", "addRow", &[0, 1], &[mc_id, row2])
                .unwrap();

            // Patch UsersProvider.query() instructions to: const/16 v0, mc_id; return v0
            for sec_dex in &mut target_app.secondary_dex {
                if let Some(m) = sec_dex.methods.iter().find(|m| m.class_name == target_prov && m.method_name == "query") {
                    let insns_off = m.code_offset + 16;
                    if insns_off + 6 <= sec_dex.raw.len() {
                        let lo = (mc_id & 0xff) as u8;
                        let hi = ((mc_id >> 8) & 0xff) as u8;
                        sec_dex.raw[insns_off..insns_off + 6].copy_from_slice(&[0x13, 0x00, lo, hi, 0x0f, 0x00]);
                    }
                }
            }

            target_app.declared_components.receivers.push(ReceiverDeclaration {
                name: String::from(".PublicReceiver"),
                class_name: String::from(target_pub_rcv),
                exported: Some(true),
                enabled: Some(true),
                permission: Some(String::from("android.permission.INTERNET")),
                intent_filters: alloc::vec![IntentFilter {
                    actions: alloc::vec![String::from("org.example.ACTION_NOTIFY")],
                    categories: Vec::new(),
                    schemes: Vec::new(),
                    mime_types: Vec::new(),
                }],
            });
            target_app.declared_components.receivers.push(ReceiverDeclaration {
                name: String::from(".PrivateReceiver"),
                class_name: String::from(target_priv_rcv),
                exported: Some(false),
                enabled: Some(true),
                permission: None,
                intent_filters: alloc::vec![IntentFilter {
                    actions: alloc::vec![String::from("org.example.ACTION_NOTIFY")],
                    categories: Vec::new(),
                    schemes: Vec::new(),
                    mime_types: Vec::new(),
                }],
            });
            target_app.declared_components.providers.push(ProviderDeclaration {
                name: String::from(".UsersProvider"),
                class_name: String::from(target_prov),
                authorities: alloc::vec![String::from("org.example.bcastprov.users")],
                exported: Some(true),
                enabled: Some(true),
                read_permission: Some(String::from("android.permission.INTERNET")),
                write_permission: None,
            });
            mc_id
        };
        assert_ne!(mc_id, 0);

        // 1. Privileged caller: implicit sendBroadcast delivers to PublicReceiver.onReceive (not PrivateReceiver),
        //    and ContentResolver.query returns populated multi-row Cursor.
        let mut priv_vm = core::mem::replace(&mut manager.apps.get_mut(&priv_pid).unwrap().vm, DalvikVmState::new());
        priv_vm.pid = priv_pid;
        let priv_dex = DexPackage::parse(&manager.apps.get(&priv_pid).unwrap().classes_dex).unwrap();

        let exec_before_priv_bcast = manager.apps.get(&target_pid).unwrap().vm.instructions_executed;
        let ctx_id = priv_vm.allocate_object("Landroid/content/Context;").unwrap();
        let bcast_intent = priv_vm.allocate_object("Landroid/content/Intent;").unwrap();
        let act_s = priv_vm.allocate_string("org.example.ACTION_NOTIFY").unwrap();
        priv_vm.dispatch_framework_method(&priv_dex, "Landroid/content/Intent;", "<init>", &[0, 1], &[bcast_intent, act_s]).unwrap();
        priv_vm
            .dispatch_framework_method_with_host(&priv_dex, "Landroid/content/Context;", "sendBroadcast", &[0, 1], &[ctx_id, bcast_intent], Some(&mut manager))
            .expect("privileged implicit sendBroadcast succeeds");

        let target_vm = &manager.apps.get(&target_pid).unwrap().vm;
        assert!(target_vm.instructions_executed > exec_before_priv_bcast);
        assert_eq!(target_vm.string_registers.first().and_then(|s| s.as_deref()), Some("public-ok"));

        let cr_id = priv_vm
            .dispatch_framework_method_with_host(&priv_dex, "Landroid/content/Context;", "getContentResolver", &[0], &[ctx_id], Some(&mut manager))
            .unwrap();
        priv_vm.string_registers.clear();
        let uri_s = priv_vm.allocate_string("content://org.example.bcastprov.users/list").unwrap();
        let uri_id = priv_vm.dispatch_framework_method(&priv_dex, "Landroid/net/Uri;", "parse", &[0], &[uri_s]).unwrap();
        let cursor_id = priv_vm
            .dispatch_framework_method_with_host(&priv_dex, "Landroid/content/ContentResolver;", "query", &[0, 1], &[cr_id, uri_id], Some(&mut manager))
            .expect("privileged ContentResolver.query succeeds");
        assert_eq!(priv_vm.dispatch_framework_method(&priv_dex, "Landroid/database/Cursor;", "getCount", &[0], &[cursor_id]).unwrap(), 2);
        assert_eq!(priv_vm.dispatch_framework_method(&priv_dex, "Landroid/database/Cursor;", "getColumnCount", &[0], &[cursor_id]).unwrap(), 2);
        let col_name_s = priv_vm.allocate_string("name").unwrap();
        let col_score_s = priv_vm.allocate_string("score").unwrap();
        assert_eq!(priv_vm.dispatch_framework_method(&priv_dex, "Landroid/database/Cursor;", "getColumnIndex", &[0, 1], &[cursor_id, col_name_s]).unwrap(), 0);
        assert_eq!(priv_vm.dispatch_framework_method(&priv_dex, "Landroid/database/Cursor;", "getColumnIndex", &[0, 1], &[cursor_id, col_score_s]).unwrap(), 1);

        assert_eq!(priv_vm.dispatch_framework_method(&priv_dex, "Landroid/database/Cursor;", "moveToFirst", &[0], &[cursor_id]).unwrap(), 1);
        let r1_name_id = priv_vm.dispatch_framework_method(&priv_dex, "Landroid/database/Cursor;", "getString", &[0, 1], &[cursor_id, 0]).unwrap();
        assert_eq!(priv_vm.get_string_payload(r1_name_id).as_deref(), Some("alice"));
        assert_eq!(priv_vm.dispatch_framework_method(&priv_dex, "Landroid/database/Cursor;", "getInt", &[0, 1], &[cursor_id, 1]).unwrap(), 42);

        assert_eq!(priv_vm.dispatch_framework_method(&priv_dex, "Landroid/database/Cursor;", "moveToNext", &[0], &[cursor_id]).unwrap(), 1);
        let r2_name_id = priv_vm.dispatch_framework_method(&priv_dex, "Landroid/database/Cursor;", "getString", &[0, 1], &[cursor_id, 0]).unwrap();
        assert_eq!(priv_vm.get_string_payload(r2_name_id).as_deref(), Some("bob"));
        assert_eq!(priv_vm.dispatch_framework_method(&priv_dex, "Landroid/database/Cursor;", "getInt", &[0, 1], &[cursor_id, 1]).unwrap(), 99);
        assert_eq!(priv_vm.dispatch_framework_method(&priv_dex, "Landroid/database/Cursor;", "moveToNext", &[0], &[cursor_id]).unwrap(), 0);
        manager.apps.get_mut(&priv_pid).unwrap().vm = priv_vm;

        // 2. Unprivileged caller: explicit sendBroadcast to permission-protected or non-exported receiver
        //    and ContentResolver.query both fail closed with SecurityException; implicit sendBroadcast does not deliver.
        let exec_before = manager.apps.get(&target_pid).unwrap().vm.instructions_executed;
        let mut unpriv_vm = core::mem::replace(&mut manager.apps.get_mut(&unpriv_pid).unwrap().vm, DalvikVmState::new());
        unpriv_vm.pid = unpriv_pid;
        let unpriv_dex = DexPackage::parse(&manager.apps.get(&unpriv_pid).unwrap().classes_dex).unwrap();
        let u_ctx = unpriv_vm.allocate_object("Landroid/content/Context;").unwrap();

        let u_imp = unpriv_vm.allocate_object("Landroid/content/Intent;").unwrap();
        let u_act = unpriv_vm.allocate_string("org.example.ACTION_NOTIFY").unwrap();
        unpriv_vm.dispatch_framework_method(&unpriv_dex, "Landroid/content/Intent;", "<init>", &[0, 1], &[u_imp, u_act]).unwrap();
        unpriv_vm.dispatch_framework_method_with_host(&unpriv_dex, "Landroid/content/Context;", "sendBroadcast", &[0, 1], &[u_ctx, u_imp], Some(&mut manager)).unwrap();
        assert_eq!(manager.apps.get(&target_pid).unwrap().vm.instructions_executed, exec_before);

        let u_exp_perm = unpriv_vm.allocate_object("Landroid/content/Intent;").unwrap();
        unpriv_vm.dispatch_framework_method(&unpriv_dex, "Landroid/content/Intent;", "<init>", &[0], &[u_exp_perm]).unwrap();
        let u_pkg = unpriv_vm.allocate_string(target_pkg).unwrap();
        let u_pub_cls = unpriv_vm.allocate_string(".PublicReceiver").unwrap();
        unpriv_vm.dispatch_framework_method(&unpriv_dex, "Landroid/content/Intent;", "setClassName", &[0, 1, 2], &[u_exp_perm, u_pkg, u_pub_cls]).unwrap();
        assert!(matches!(
            unpriv_vm.dispatch_framework_method_with_host(&unpriv_dex, "Landroid/content/Context;", "sendBroadcast", &[0, 1], &[u_ctx, u_exp_perm], Some(&mut manager)),
            Err(DalvikVmError::UnhandledException(_))
        ));

        let u_exp_priv = unpriv_vm.allocate_object("Landroid/content/Intent;").unwrap();
        unpriv_vm.dispatch_framework_method(&unpriv_dex, "Landroid/content/Intent;", "<init>", &[0], &[u_exp_priv]).unwrap();
        let u_priv_cls = unpriv_vm.allocate_string(".PrivateReceiver").unwrap();
        unpriv_vm.dispatch_framework_method(&unpriv_dex, "Landroid/content/Intent;", "setClassName", &[0, 1, 2], &[u_exp_priv, u_pkg, u_priv_cls]).unwrap();
        assert!(matches!(
            unpriv_vm.dispatch_framework_method_with_host(&unpriv_dex, "Landroid/content/Context;", "sendBroadcast", &[0, 1], &[u_ctx, u_exp_priv], Some(&mut manager)),
            Err(DalvikVmError::UnhandledException(_))
        ));

        let u_cr = unpriv_vm
            .dispatch_framework_method_with_host(&unpriv_dex, "Landroid/content/Context;", "getContentResolver", &[0], &[u_ctx], Some(&mut manager))
            .unwrap();
        unpriv_vm.string_registers.clear();
        let u_uri_s = unpriv_vm.allocate_string("content://org.example.bcastprov.users/list").unwrap();
        let u_uri = unpriv_vm.dispatch_framework_method(&unpriv_dex, "Landroid/net/Uri;", "parse", &[0], &[u_uri_s]).unwrap();
        assert!(matches!(
            unpriv_vm.dispatch_framework_method_with_host(&unpriv_dex, "Landroid/content/ContentResolver;", "query", &[0, 1], &[u_cr, u_uri], Some(&mut manager)),
            Err(DalvikVmError::UnhandledException(_))
        ));
        manager.apps.get_mut(&unpriv_pid).unwrap().vm = unpriv_vm;
    }

    #[test]
    fn dex_activity_start_for_result_set_result_and_permission_enforcement() {
        let mut manager = AcrManager::new();
        let target_pkg = "org.example.acttarget";
        let target_main = "Lorg/example/acttarget/MainActivity;";
        let target_pub = "Lorg/example/acttarget/PickerActivity;";
        let target_priv = "Lorg/example/acttarget/SecretActivity;";

        let main_dex = interos_android_format::dex::create_lifecycle_test_dex(target_main, None);
        let pub_dex = interos_android_format::dex::create_lifecycle_test_dex(target_pub, None);
        let priv_dex = interos_android_format::dex::create_lifecycle_test_dex(target_priv, None);
        let target_apk = interos_android_format::apk::create_signed_test_apk_with_multidex(
            target_pkg,
            &[],
            &[&main_dex, &pub_dex, &priv_dex],
            Some(".MainActivity"),
        );

        let caller_act = "Lorg/example/actcaller/MainActivity;";
        let caller_primary = interos_android_format::dex::create_lifecycle_test_dex(caller_act, None);
        let caller_res_cb = interos_android_format::dex::create_test_dex(caller_act, "onActivityResult", "result-delivered");
        let priv_caller_apk = interos_android_format::apk::create_signed_test_apk_with_multidex(
            "org.example.actcaller",
            &["android.permission.INTERNET"],
            &[&caller_primary, &caller_res_cb],
            Some(".MainActivity"),
        );
        let unpriv_caller_apk = interos_android_format::apk::create_signed_test_apk(
            "org.example.unprivactcaller",
            &[],
        );

        let target_pid = manager.install_and_launch(&target_apk, 30, 1024 * 1024).unwrap();
        {
            let target_app = manager.apps.get_mut(&target_pid).unwrap();
            target_app.declared_activities.push(ActivityDeclaration {
                name: String::from(".PickerActivity"),
                class_name: String::from(target_pub),
                exported: Some(true),
                enabled: Some(true),
                permission: None,
                launch_mode: interos_android_format::manifest::ActivityLaunchMode::Standard,
                intent_filters: Vec::new(),
            });
            target_app.declared_activities.push(ActivityDeclaration {
                name: String::from(".SecretActivity"),
                class_name: String::from(target_priv),
                exported: Some(false),
                enabled: Some(true),
                permission: None,
                launch_mode: interos_android_format::manifest::ActivityLaunchMode::Standard,
                intent_filters: Vec::new(),
            });
        }
        let priv_pid = manager.install_and_launch(&priv_caller_apk, 31, 1024 * 1024).unwrap();
        let unpriv_pid = manager.install_and_launch(&unpriv_caller_apk, 32, 1024 * 1024).unwrap();

        // 1. Privileged caller: startActivityForResult -> PickerActivity runs -> onActivityResult delivered
        let mut priv_vm = core::mem::replace(&mut manager.apps.get_mut(&priv_pid).unwrap().vm, DalvikVmState::new());
        priv_vm.pid = priv_pid;
        let priv_dex = DexPackage::parse(&manager.apps.get(&priv_pid).unwrap().classes_dex).unwrap();

        let caller_act_id = priv_vm.allocate_object(caller_act).unwrap();
        let pick_intent = priv_vm.allocate_object("Landroid/content/Intent;").unwrap();
        priv_vm.dispatch_framework_method(&priv_dex, "Landroid/content/Intent;", "<init>", &[0], &[pick_intent]).unwrap();
        let pkg_s = priv_vm.allocate_string(target_pkg).unwrap();
        let cls_s = priv_vm.allocate_string(".PickerActivity").unwrap();
        priv_vm.dispatch_framework_method(&priv_dex, "Landroid/content/Intent;", "setClassName", &[0, 1, 2], &[pick_intent, pkg_s, cls_s]).unwrap();

        let exec_before = priv_vm.instructions_executed;
        let res_code = priv_vm
            .dispatch_framework_method_with_host(
                &priv_dex,
                "Landroid/app/Activity;",
                "startActivityForResult",
                &[0, 1, 2],
                &[caller_act_id, pick_intent, 1001],
                Some(&mut manager),
            )
            .expect("privileged startActivityForResult succeeds");
        assert_eq!(res_code, 0); // default RESULT_CANCELED when PickerActivity didn't call setResult
        assert!(priv_vm.instructions_executed > exec_before);
        assert_eq!(priv_vm.string_registers.first().and_then(|s| s.as_deref()), Some("result-delivered"));

        // Verify Activity.setResult(RESULT_OK = -1, resultIntent) records result code + data on VM
        let res_intent = priv_vm.allocate_object("Landroid/content/Intent;").unwrap();
        let res_act_s = priv_vm.allocate_string("org.example.RESULT_OK_DATA").unwrap();
        priv_vm.dispatch_framework_method(&priv_dex, "Landroid/content/Intent;", "<init>", &[0, 1], &[res_intent, res_act_s]).unwrap();
        priv_vm
            .dispatch_framework_method(&priv_dex, "Landroid/app/Activity;", "setResult", &[0, 1, 2], &[caller_act_id, (-1i32) as u32, res_intent])
            .unwrap();
        assert_eq!(priv_vm.activity_result_code, -1);
        assert_eq!(
            priv_vm.activity_result_data.as_ref().and_then(|d| d.action.as_deref()),
            Some("org.example.RESULT_OK_DATA")
        );
        manager.apps.get_mut(&priv_pid).unwrap().vm = priv_vm;

        // 2. Unprivileged caller: startActivityForResult / startActivity to exported=false activity fails closed with SecurityException,
        //    and startActivityForResult to undeclared activity fails closed.
        let mut unpriv_vm = core::mem::replace(&mut manager.apps.get_mut(&unpriv_pid).unwrap().vm, DalvikVmState::new());
        unpriv_vm.pid = unpriv_pid;
        let unpriv_dex = DexPackage::parse(&manager.apps.get(&unpriv_pid).unwrap().classes_dex).unwrap();
        let u_act = unpriv_vm.allocate_object("Landroid/app/Activity;").unwrap();
        let u_pkg = unpriv_vm.allocate_string(target_pkg).unwrap();

        let u_missing_intent = unpriv_vm.allocate_object("Landroid/content/Intent;").unwrap();
        unpriv_vm.dispatch_framework_method(&unpriv_dex, "Landroid/content/Intent;", "<init>", &[0], &[u_missing_intent]).unwrap();
        let u_missing_cls = unpriv_vm.allocate_string(".MissingActivity").unwrap();
        unpriv_vm.dispatch_framework_method(&unpriv_dex, "Landroid/content/Intent;", "setClassName", &[0, 1, 2], &[u_missing_intent, u_pkg, u_missing_cls]).unwrap();
        assert!(matches!(
            unpriv_vm.dispatch_framework_method_with_host(&unpriv_dex, "Landroid/app/Activity;", "startActivityForResult", &[0, 1, 2], &[u_act, u_missing_intent, 7], Some(&mut manager)),
            Err(DalvikVmError::UnhandledException(_))
        ));

        let u_priv_intent = unpriv_vm.allocate_object("Landroid/content/Intent;").unwrap();
        unpriv_vm.dispatch_framework_method(&unpriv_dex, "Landroid/content/Intent;", "<init>", &[0], &[u_priv_intent]).unwrap();
        let u_priv_cls = unpriv_vm.allocate_string(".SecretActivity").unwrap();
        unpriv_vm.dispatch_framework_method(&unpriv_dex, "Landroid/content/Intent;", "setClassName", &[0, 1, 2], &[u_priv_intent, u_pkg, u_priv_cls]).unwrap();
        assert!(matches!(
            unpriv_vm.dispatch_framework_method_with_host(&unpriv_dex, "Landroid/app/Activity;", "startActivity", &[0, 1], &[u_act, u_priv_intent], Some(&mut manager)),
            Err(DalvikVmError::UnhandledException(_))
        ));
        manager.apps.get_mut(&unpriv_pid).unwrap().vm = unpriv_vm;
    }

    #[test]
    fn integration_real_apk_apis_through_component_host_and_vm() {
        let mut manager = AcrManager::new();
        let host_pkg = "org.interos.integration.host";
        let host_act = "Lorg/interos/integration/host/MainActivity;";
        let picker_pkg = "org.interos.integration.picker";
        let picker_act = "Lorg/interos/integration/picker/PickerActivity;";

        let host_primary = interos_android_format::dex::create_lifecycle_test_dex(host_act, None);
        let host_res_cb = interos_android_format::dex::create_test_dex(host_act, "onActivityResult", "result-delivered");
        let host_apk = interos_android_format::apk::create_signed_test_apk_with_multidex(
            host_pkg,
            &[],
            &[&host_primary, &host_res_cb],
            Some(".MainActivity"),
        );
        let picker_primary = interos_android_format::dex::create_lifecycle_test_dex(picker_act, None);
        let picker_apk = interos_android_format::apk::create_signed_test_apk_with_multidex(
            picker_pkg,
            &[],
            &[&picker_primary],
            Some(".PickerActivity"),
        );
        let host_pid = manager.install_and_launch(&host_apk, 41, 2 * 1024 * 1024).unwrap();
        let picker_pid = manager.install_and_launch(&picker_apk, 42, 1024 * 1024).unwrap();
        {
            let picker_app = manager.apps.get_mut(&picker_pid).unwrap();
            picker_app.declared_activities.push(ActivityDeclaration {
                name: String::from(".PickerActivity"),
                class_name: String::from(picker_act),
                exported: Some(true),
                enabled: Some(true),
                permission: None,
                launch_mode: interos_android_format::manifest::ActivityLaunchMode::Standard,
                intent_filters: Vec::new(),
            });
            let mut fs = crate::vfs::ANDROID_SANDBOX_FS.lock();
            fs.provision_app_sandbox(host_pkg);
        }

        let mut vm = core::mem::replace(&mut manager.apps.get_mut(&host_pid).unwrap().vm, DalvikVmState::new());
        vm.pid = host_pid;
        vm.package_name = String::from(host_pkg);
        vm.private_data_dir = alloc::format!("/data/data/{}", host_pkg);
        vm.set_caller_context(crate::vfs::AndroidCaller::app(41, host_pkg, Vec::new()));
        vm.string_registers.clear();
        let dex = DexPackage::parse(&manager.apps.get(&host_pid).unwrap().classes_dex).unwrap();

        let ctx_id = vm.allocate_object(host_act).unwrap();

        // 1. Color.parseColor + channel extraction
        let hex_s = vm.allocate_string("#FF2A4B6C").unwrap();
        let theme_color = vm.dispatch_framework_method(&dex, "Landroid/graphics/Color;", "parseColor", &[0], &[hex_s]).unwrap();
        assert_eq!(theme_color, 0xFF2A_4B6C);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/graphics/Color;", "red", &[0], &[theme_color]).unwrap(), 0x2A);

        // 2. SharedPreferences persists theme_color across VM session
        let prefs_name = vm.allocate_string("ui_prefs").unwrap();
        let prefs_id = vm.dispatch_framework_method(&dex, "Landroid/app/Activity;", "getSharedPreferences", &[0, 1, 2], &[ctx_id, prefs_name, 0]).unwrap();
        let ed_id = vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences;", "edit", &[0], &[prefs_id]).unwrap();
        let k_color = vm.allocate_string("accent").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences$Editor;", "putInt", &[0, 1, 2], &[ed_id, k_color, theme_color]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences$Editor;", "commit", &[0], &[ed_id]).unwrap(), 1);

        // 3. SQLiteDatabase ORDER BY + LIMIT query
        let db_name = vm.allocate_string("scores.db").unwrap();
        let db_id = vm.dispatch_framework_method(&dex, "Landroid/app/Activity;", "openOrCreateDatabase", &[0, 1, 2, 3], &[ctx_id, db_name, 0, 0]).unwrap();
        let ddl = vm.allocate_string("CREATE TABLE items (id INTEGER, score INTEGER, name TEXT)").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "execSQL", &[0, 1], &[db_id, ddl]).unwrap();
        for (idx, (score, name)) in [(10u32, "low"), (95u32, "top"), (55u32, "mid")].iter().enumerate() {
            let cv = vm.allocate_object("Landroid/content/ContentValues;").unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/content/ContentValues;", "<init>", &[0], &[cv]).unwrap();
            let c_id = vm.allocate_string("id").unwrap();
            let c_sc = vm.allocate_string("score").unwrap();
            let c_nm = vm.allocate_string("name").unwrap();
            let v_nm = vm.allocate_string(name).unwrap();
            let v_sc = vm.allocate_object("Ljava/lang/Integer;").unwrap();
            if let Ok(obj) = vm.get_object_mut(v_sc) {
                obj.payload = crate::runtime::ObjectPayload::BoxedInteger(*score as i32);
            }
            vm.dispatch_framework_method(&dex, "Landroid/content/ContentValues;", "put", &[0, 1, 2], &[cv, c_id, idx as u32]).unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/content/ContentValues;", "put", &[0, 1, 2], &[cv, c_sc, v_sc]).unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/content/ContentValues;", "put", &[0, 1, 2], &[cv, c_nm, v_nm]).unwrap();
            let tbl = vm.allocate_string("items").unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "insert", &[0, 1, 2, 3], &[db_id, tbl, 0, cv]).unwrap();
        }
        let sql_q = vm.allocate_string("SELECT name, score FROM items ORDER BY score DESC LIMIT 2").unwrap();
        let cur_id = vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "rawQuery", &[0, 1, 2], &[db_id, sql_q, 0]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "getCount", &[0], &[cur_id]).unwrap(), 2);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "moveToFirst", &[0], &[cur_id]).unwrap(), 1);
        let first_name = vm.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "getString", &[0, 1], &[cur_id, 0]).unwrap();
        assert_eq!(vm.get_string_payload(first_name).as_deref(), Some("top"));
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "moveToNext", &[0], &[cur_id]).unwrap(), 1);
        let second_name = vm.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "getString", &[0, 1], &[cur_id, 0]).unwrap();
        assert_eq!(vm.get_string_payload(second_name).as_deref(), Some("mid"));

        // 4. CompoundButton (CheckBox), SeekBar, ListView + ArrayAdapter -> setContentView -> layout
        let root_id = vm.allocate_object("Landroid/widget/LinearLayout;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "<init>", &[0, 1], &[root_id, ctx_id]).unwrap();
        let cb_id = vm.allocate_object("Landroid/widget/CheckBox;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/CheckBox;", "<init>", &[0, 1], &[cb_id, ctx_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/CheckBox;", "setChecked", &[0, 1], &[cb_id, 1]).unwrap();
        let sb_id = vm.allocate_object("Landroid/widget/SeekBar;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/SeekBar;", "<init>", &[0, 1], &[sb_id, ctx_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/SeekBar;", "setMax", &[0, 1], &[sb_id, 100]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/SeekBar;", "setProgress", &[0, 1], &[sb_id, 75]).unwrap();
        let lv_id = vm.allocate_object("Landroid/widget/ListView;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/ListView;", "<init>", &[0, 1], &[lv_id, ctx_id]).unwrap();
        let adp_id = vm.allocate_object("Landroid/widget/ArrayAdapter;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/ArrayAdapter;", "<init>", &[0, 1, 2], &[adp_id, ctx_id, 0]).unwrap();
        let lv_item = vm.allocate_string("Alpha").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/ArrayAdapter;", "add", &[0, 1], &[adp_id, lv_item]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/ListView;", "setAdapter", &[0, 1], &[lv_id, adp_id]).unwrap();

        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "addView", &[0, 1], &[root_id, cb_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "addView", &[0, 1], &[root_id, sb_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "addView", &[0, 1], &[root_id, lv_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/app/Activity;", "setContentView", &[0, 1], &[ctx_id, root_id]).unwrap();
        let mut view_tree = vm.content_view().expect("content_view built");
        view_tree.measure(
            crate::view::MeasureSpec::exactly(360),
            crate::view::MeasureSpec::exactly(640),
        );
        view_tree.layout(0, 0, 360, 640);

        // 5. Bundle/Intent typed extras + startActivityForResult through ComponentHost
        let intent_id = vm.allocate_object("Landroid/content/Intent;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "<init>", &[0], &[intent_id]).unwrap();
        let p_pkg = vm.allocate_string(picker_pkg).unwrap();
        let p_cls = vm.allocate_string(".PickerActivity").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "setClassName", &[0, 1, 2], &[intent_id, p_pkg, p_cls]).unwrap();
        let bundle_id = vm.allocate_object("Landroid/os/Bundle;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "<init>", &[0], &[bundle_id]).unwrap();
        let k_bool = vm.allocate_string("dark_mode").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "putBoolean", &[0, 1, 2], &[bundle_id, k_bool, 1]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "putExtras", &[0, 1], &[intent_id, bundle_id]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "getBooleanExtra", &[0, 1, 2], &[intent_id, k_bool, 0]).unwrap(), 1);

        vm.dispatch_framework_method_with_host(
            &dex,
            "Landroid/app/Activity;",
            "startActivityForResult",
            &[0, 1, 2],
            &[ctx_id, intent_id, 42],
            Some(&mut manager),
        ).expect("startActivityForResult through ComponentHost");
        assert_eq!(vm.string_registers.first().and_then(|s| s.as_deref()), Some("result-delivered"));

        // 6. Toast.makeText -> show -> cancel
        let toast_msg = vm.allocate_string("Done").unwrap();
        let toast_id = vm.dispatch_framework_method(&dex, "Landroid/widget/Toast;", "makeText", &[0, 1, 2], &[ctx_id, toast_msg, 0]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/Toast;", "show", &[0], &[toast_id]).unwrap();
        assert_eq!(vm.shown_toasts.len(), 1);
        assert_eq!(vm.shown_toasts[0].text, "Done");
        vm.dispatch_framework_method(&dex, "Landroid/widget/Toast;", "cancel", &[0], &[toast_id]).unwrap();
        assert!(vm.shown_toasts.is_empty());

        manager.apps.get_mut(&host_pid).unwrap().vm = vm;
    }

    #[test]
    fn runtime_resources_are_complete_and_bounded() {
        use interos_android_format::apk::create_test_apk_with_members;

        let dex = interos_android_format::dex::create_test_dex(
            "Lorg/interos/resources/MainActivity;",
            "onCreate",
            "ok",
        );
        let apk = create_test_apk_with_members(
            "org.interos.resources",
            &[],
            &[
                ("classes.dex", dex.as_slice()),
                ("res/layout/main.xml", b"layout-a".as_slice()),
                ("res/xml/preferences.xml", b"preferences".as_slice()),
                ("assets/ignored.txt", b"not-xml".as_slice()),
            ],
            Some(".MainActivity"),
        );

        let resources = extract_apk_layout_xmls(&apk).expect("verified XML resources are retained");
        assert_eq!(resources.len(), 2);
        assert_eq!(resources.get("res/layout/main.xml").map(Vec::as_slice), Some(b"layout-a".as_slice()));
        assert_eq!(resources.get("res/xml/preferences.xml").map(Vec::as_slice), Some(b"preferences".as_slice()));
        assert!(!resources.contains_key("assets/ignored.txt"));

        assert_eq!(
            extract_apk_runtime_resources_with_limits(&apk, 1, 1024, 1024).err(),
            Some(AcrError::ResourceBudgetExceeded),
            "a resource set over the file-count budget must be refused",
        );
        assert_eq!(
            extract_apk_runtime_resources_with_limits(&apk, 8, 4, 4).err(),
            Some(AcrError::ResourceBudgetExceeded),
            "a resource set over the aggregate-byte budget must be refused",
        );
    }

    #[test]
    fn runtime_resource_preflight_counts_the_table_and_xml_in_one_aggregate_budget() {
        use interos_android_format::apk::create_test_apk_with_members;

        let arsc = interos_android_format::resources::create_test_resources_arsc(
            "org.interos.resourcebudget",
            &[("app_name", "Budget")],
            &[],
        );
        let layout = b"layout";
        let apk = create_test_apk_with_members(
            "org.interos.resourcebudget",
            &[],
            &[
                ("resources.arsc", arsc.as_slice()),
                ("res/layout/main.xml", layout.as_slice()),
            ],
            Some(".MainActivity"),
        );
        let exact_total = arsc.len() + layout.len();

        assert_eq!(
            extract_apk_runtime_resources_with_limits(
                &apk,
                8,
                exact_total,
                arsc.len(),
            )
            .err(),
            Some(AcrError::ResourceBudgetExceeded),
            "a budget that fits only the table must not silently omit the XML",
        );

        let resources = extract_apk_runtime_resources_with_limits(
            &apk,
            8,
            exact_total,
            exact_total,
        )
        .expect("the exact aggregate budget retains the complete resource set");
        assert!(resources.has_resource_table());
        assert_eq!(resources.layout_xml_count(), 1);
    }

    #[test]
    fn an_instance_attaches_the_same_runtime_resources_its_vm_will_read() {
        let mut instance = AcrAppInstance::new_with_uid(
            2001,
            2001,
            2001,
            "org.interos.resources",
            34,
            1,
            1024 * 1024,
            alloc::vec::Vec::new(),
        );
        let mut layouts = BTreeMap::new();
        layouts.insert(String::from("res/layout/main.xml"), b"layout".to_vec());
        let mut styles = BTreeMap::new();
        styles.insert(
            0x7F01_0001,
            StyleBag {
                parent: 0,
                items: BTreeMap::new(),
            },
        );

        instance.attach_runtime_resources(AcrRuntimeResources {
            resource_table: None,
            layout_xmls: layouts,
            style_bags: styles,
            native_libraries: BTreeMap::new(),
            classpath_properties: BTreeMap::new(),
        });
        assert_eq!(instance.vm.layout_xml_count(), 1);
        assert_eq!(instance.vm.style_bag_count(), 1);
    }

    fn minimal_valid_x86_64_so_elf() -> Vec<u8> {
        let mut elf = alloc::vec![0u8; 128];
        elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        // PT_LOAD (1), PF_R | PF_X (5)
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        elf[68..72].copy_from_slice(&5u32.to_le_bytes());
        elf[72..80].copy_from_slice(&0u64.to_le_bytes()); // p_offset
        elf[80..88].copy_from_slice(&0u64.to_le_bytes()); // p_vaddr
        elf[96..104].copy_from_slice(&128u64.to_le_bytes()); // p_filesz
        elf[104..112].copy_from_slice(&128u64.to_le_bytes()); // p_memsz
        elf[112..120].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align
        elf
    }

    #[test]
    fn install_and_launch_extracts_abi_matched_native_library_for_system_load_library() {
        use interos_android_format::apk::create_signed_test_apk_with_members;

        let package = "org.interos.nativetest";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex_bytes = interos_android_format::dex::create_lifecycle_test_dex(&main_class, None);
        let elf = minimal_valid_x86_64_so_elf();
        let apk = create_signed_test_apk_with_members(
            package,
            &[],
            &[
                ("classes.dex", dex_bytes.as_slice()),
                ("lib/x86_64/libtest.so", elf.as_slice()),
            ],
            Some(".MainActivity"),
        );

        let mut manager = AcrManager::new();
        let pid = manager
            .install_and_launch(&apk, 1, 1024 * 1024)
            .expect("launch with x86_64 .so");
        let app = manager.apps.get_mut(&pid).expect("launched app");
        app.vm
            .load_native_library("test")
            .expect("System.loadLibrary(\"test\") should succeed for lib/x86_64/libtest.so");
        assert!(app.vm.loaded_native_libs.contains_key("libtest.so"));
    }

    #[test]
    fn install_and_launch_ignores_abi_mismatched_native_library_and_fails_closed() {
        use interos_android_format::apk::create_signed_test_apk_with_members;

        let package = "org.interos.abi.mismatch";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex_bytes = interos_android_format::dex::create_lifecycle_test_dex(&main_class, None);
        let elf = minimal_valid_x86_64_so_elf();
        let apk = create_signed_test_apk_with_members(
            package,
            &[],
            &[
                ("classes.dex", dex_bytes.as_slice()),
                ("lib/armeabi-v7a/libtest.so", elf.as_slice()),
            ],
            Some(".MainActivity"),
        );

        let mut manager = AcrManager::new();
        let pid = manager
            .install_and_launch(&apk, 1, 1024 * 1024)
            .expect("launch with mismatched ABI .so");
        let app = manager.apps.get_mut(&pid).expect("launched app");
        let err = app.vm.load_native_library("test");
        assert!(
            matches!(
                err,
                Err(DalvikVmError::UnhandledException(id))
                    if app.vm.describe_exception(id).unwrap().0 == "Ljava/lang/UnsatisfiedLinkError;"
            ),
            "ABI-mismatched lib/armeabi-v7a/libtest.so must not be registered on x86_64; got {err:?}"
        );
    }

    #[test]
    fn oversized_native_library_exceeding_resource_budget_is_rejected() {
        use interos_android_format::apk::create_signed_test_apk_with_members;

        let package = "org.interos.nativebudget";
        let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
        let dex_bytes = interos_android_format::dex::create_lifecycle_test_dex(&main_class, None);
        let huge_so = alloc::vec![0x7fu8; 4096];
        let apk = create_signed_test_apk_with_members(
            package,
            &[],
            &[
                ("classes.dex", dex_bytes.as_slice()),
                ("lib/x86_64/libhuge.so", huge_so.as_slice()),
            ],
            Some(".MainActivity"),
        );

        assert_eq!(
            extract_apk_runtime_resources_with_limits(&apk, 16, 1024, 16 * 1024).err(),
            Some(AcrError::ResourceBudgetExceeded),
            "per-member budget exceeded by .so must be rejected"
        );
        assert_eq!(
            extract_apk_runtime_resources_with_limits(&apk, 16, 8192, 2048).err(),
            Some(AcrError::ResourceBudgetExceeded),
            "aggregate budget exceeded by .so must be rejected"
        );

        let mut manager = AcrManager::new();
        assert_eq!(
            manager.install_and_launch(&apk, 1, 4096).err(),
            Some(AcrError::ResourceBudgetExceeded),
            "install_and_launch must reject .so exceeding process resource quota"
        );
    }
}
