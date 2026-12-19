// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Bounded Android framework surface.
//!
//! This is intentionally a compatibility ABI, not a copied Android framework.
//! Calls are translated into InterOS services or explicit lifecycle state hooks.
//! Unsupported framework APIs fail closed instead of silently becoming host access.

use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AndroidFrameworkError {
    UnsupportedApi,
    PermissionDenied,
    InvalidArguments,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AndroidFrameworkService {
    Activity,
    Window,
    Input,
    Audio,
    Notification,
    Storage,
    Network,
    Telephony,
    Location,
    Package,
    Power,
    Camera,
    Sensor,
    TelephonyRegistry,
}

impl AndroidFrameworkService {
    pub const fn handle(self) -> u32 {
        match self {
            Self::Activity => 1,
            Self::Window => 2,
            Self::Input => 3,
            Self::Audio => 4,
            Self::Notification => 5,
            Self::Storage => 6,
            Self::Network => 7,
            Self::Telephony => 8,
            Self::Location => 9,
            Self::Package => 10,
            Self::Power => 11,
            Self::Camera => 12,
            Self::Sensor => 13,
            Self::TelephonyRegistry => 14,
        }
    }

    pub const fn service_name(self) -> &'static str {
        match self {
            Self::Activity => "activity",
            Self::Window => "window",
            Self::Input => "input",
            Self::Audio => "audio",
            Self::Notification => "notification",
            Self::Storage => "storage",
            Self::Network => "connectivity",
            Self::Telephony => "phone",
            Self::Location => "location",
            Self::Package => "package",
            Self::Power => "power",
            Self::Camera => "camera",
            Self::Sensor => "sensor",
            Self::TelephonyRegistry => "telephony.registry",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "activity" => Some(Self::Activity),
            "window" => Some(Self::Window),
            "input" => Some(Self::Input),
            "audio" => Some(Self::Audio),
            "notification" => Some(Self::Notification),
            "storage" => Some(Self::Storage),
            "connectivity" => Some(Self::Network),
            "phone" => Some(Self::Telephony),
            "location" => Some(Self::Location),
            "package" => Some(Self::Package),
            "power" => Some(Self::Power),
            "camera" => Some(Self::Camera),
            "sensor" => Some(Self::Sensor),
            "telephony.registry" => Some(Self::TelephonyRegistry),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AndroidFrameworkResult {
    Return(u32),
    ReturnString(&'static str),
    ReturnOwnedString(String),
    Service(AndroidFrameworkService),
}

/// Sovereign Android Activity Lifecycle State Machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityLifecycleState {
    Uninitialized,
    Created,
    Started,
    Resumed,
    Paused,
    Stopped,
    Destroyed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameworkLifecycleManager {
    state: ActivityLifecycleState,
    finishing: bool,
    transition_count: u32,
}

impl FrameworkLifecycleManager {
    pub const fn new() -> Self {
        Self {
            state: ActivityLifecycleState::Uninitialized,
            finishing: false,
            transition_count: 0,
        }
    }

    pub fn current_state(&self) -> ActivityLifecycleState {
        self.state
    }

    pub fn is_finishing(&self) -> bool {
        self.finishing
    }

    pub fn reset(&mut self) {
        self.state = ActivityLifecycleState::Uninitialized;
        self.finishing = false;
        self.transition_count = 0;
    }

    pub fn transition_to(&mut self, target: ActivityLifecycleState) -> Result<(), AndroidFrameworkError> {
        let valid = match target {
            ActivityLifecycleState::Created => matches!(
                self.state,
                ActivityLifecycleState::Uninitialized | ActivityLifecycleState::Destroyed
            ),
            ActivityLifecycleState::Started => matches!(
                self.state,
                ActivityLifecycleState::Created | ActivityLifecycleState::Stopped
            ),
            ActivityLifecycleState::Resumed => matches!(
                self.state,
                ActivityLifecycleState::Started | ActivityLifecycleState::Paused
            ),
            ActivityLifecycleState::Paused => matches!(self.state, ActivityLifecycleState::Resumed),
            ActivityLifecycleState::Stopped => matches!(
                self.state,
                ActivityLifecycleState::Paused | ActivityLifecycleState::Started
            ),
            ActivityLifecycleState::Destroyed => matches!(
                self.state,
                ActivityLifecycleState::Stopped
                    | ActivityLifecycleState::Created
                    | ActivityLifecycleState::Paused
            ),
            ActivityLifecycleState::Uninitialized => true,
        };

        if !valid {
            return Err(AndroidFrameworkError::InvalidArguments);
        }

        self.state = target;
        self.transition_count = self.transition_count.saturating_add(1);
        if target == ActivityLifecycleState::Destroyed {
            self.finishing = false;
        }
        Ok(())
    }

    pub fn finish(&mut self) -> Result<(), AndroidFrameworkError> {
        if matches!(
            self.state,
            ActivityLifecycleState::Uninitialized | ActivityLifecycleState::Destroyed
        ) {
            return Err(AndroidFrameworkError::InvalidArguments);
        }
        self.finishing = true;
        Ok(())
    }
}

pub static LIFECYCLE_MANAGER: Mutex<FrameworkLifecycleManager> =
    Mutex::new(FrameworkLifecycleManager::new());

fn push_bounded_log(logs: &mut Vec<String>, msg: &str) {
    const MAX_LOG_ENTRIES: usize = 64;
    const MAX_LOG_LINE_BYTES: usize = 512;
    let mut line = String::from(msg);
    if line.len() > MAX_LOG_LINE_BYTES {
        line.truncate(MAX_LOG_LINE_BYTES);
    }
    if logs.len() >= MAX_LOG_ENTRIES {
        logs.remove(0);
    }
    logs.push(line);
}

pub fn dispatch(
    class_name: &str,
    method_name: &str,
    string_args: &[Option<&str>],
    logs: &mut Vec<String>,
) -> Result<AndroidFrameworkResult, AndroidFrameworkError> {
    let class = class_name.strip_prefix('L').and_then(|s| s.strip_suffix(';')).unwrap_or(class_name);

    match class {
        // SHADOWED for guest dispatch: the VM's framework match
        // (crates/interos-acr/src/runtime.rs, `dispatch_framework_method_inner`,
        // the "android/util/Log" arm) handles android/util/Log itself; this arm
        // only serves direct callers of this pure surface.
        "android/util/Log" if matches!(method_name, "v" | "d" | "i" | "w" | "e") => {
            // Android apps are untrusted: logs must not become an unbounded kernel heap sink.
            const MAX_LOG_ENTRIES: usize = 64;
            const MAX_LOG_LINE_BYTES: usize = 512;
            let message = string_args.get(1).and_then(|value| *value).or_else(|| string_args.first().and_then(|value| *value)).unwrap_or("");
            let mut line = String::from("[ANDROID][LOG] ");
            for ch in message.chars() {
                if line.len().saturating_add(ch.len_utf8()) > MAX_LOG_LINE_BYTES { break; }
                line.push(ch);
            }
            if logs.len() >= MAX_LOG_ENTRIES { logs.remove(0); }
            logs.push(line);
            Ok(AndroidFrameworkResult::Return(0))
        }
        // UI Lifecycle: android/app/Activity
        //
        // SHADOWED for guest dispatch: the VM's framework match
        // (crates/interos-acr/src/runtime.rs, `dispatch_framework_method_inner`,
        // the "android/app/Activity" arms) records lifecycle transitions in the
        // VM's own `activity_lifecycle` state and routes the remaining methods
        // to `dispatch_context_method`. The LIFECYCLE_MANAGER static below is a
        // separate state store for direct callers of this pure surface.
        "android/app/Activity" => {
            match method_name {
                "onCreate" => {
                    let mut lm = LIFECYCLE_MANAGER.lock();
                    lm.transition_to(ActivityLifecycleState::Created)?;
                    push_bounded_log(logs, "[ANDROID][LIFECYCLE] Activity::onCreate -> Created");
                    Ok(AndroidFrameworkResult::Return(0))
                }
                "onStart" => {
                    let mut lm = LIFECYCLE_MANAGER.lock();
                    lm.transition_to(ActivityLifecycleState::Started)?;
                    push_bounded_log(logs, "[ANDROID][LIFECYCLE] Activity::onStart -> Started");
                    Ok(AndroidFrameworkResult::Return(0))
                }
                "onResume" => {
                    let mut lm = LIFECYCLE_MANAGER.lock();
                    lm.transition_to(ActivityLifecycleState::Resumed)?;
                    push_bounded_log(logs, "[ANDROID][LIFECYCLE] Activity::onResume -> Resumed");
                    Ok(AndroidFrameworkResult::Return(0))
                }
                "onPause" => {
                    let mut lm = LIFECYCLE_MANAGER.lock();
                    lm.transition_to(ActivityLifecycleState::Paused)?;
                    push_bounded_log(logs, "[ANDROID][LIFECYCLE] Activity::onPause -> Paused");
                    Ok(AndroidFrameworkResult::Return(0))
                }
                "onStop" => {
                    let mut lm = LIFECYCLE_MANAGER.lock();
                    lm.transition_to(ActivityLifecycleState::Stopped)?;
                    push_bounded_log(logs, "[ANDROID][LIFECYCLE] Activity::onStop -> Stopped");
                    Ok(AndroidFrameworkResult::Return(0))
                }
                "onDestroy" => {
                    let mut lm = LIFECYCLE_MANAGER.lock();
                    lm.transition_to(ActivityLifecycleState::Destroyed)?;
                    push_bounded_log(logs, "[ANDROID][LIFECYCLE] Activity::onDestroy -> Destroyed");
                    Ok(AndroidFrameworkResult::Return(0))
                }
                "finish" => {
                    let mut lm = LIFECYCLE_MANAGER.lock();
                    lm.finish()?;
                    push_bounded_log(logs, "[ANDROID][LIFECYCLE] Activity::finish");
                    Ok(AndroidFrameworkResult::Return(0))
                }
                "isFinishing" => {
                    let lm = LIFECYCLE_MANAGER.lock();
                    Ok(AndroidFrameworkResult::Return(if lm.is_finishing() { 1 } else { 0 }))
                }
                // Unbacked Activity methods fail closed by design
                _ => Err(AndroidFrameworkError::UnsupportedApi),
            }
        }
        // Context and Service Surface Resolution
        //
        // SHADOWED for guest dispatch: the VM routes android/content/Context
        // (and ContextWrapper/ContextThemeWrapper/Application) to its own
        // `dispatch_context_method` (crates/interos-acr/src/runtime.rs, the
        // "android/content/Context" arm of `dispatch_framework_method_inner`),
        // and that match answers getSystemService and getFilesDir itself,
        // failing closed on methods it does not implement. This arm only
        // serves direct callers of this pure surface.
        "android/content/Context" => {
            match method_name {
                // The live path (runtime.rs `dispatch_context_method`,
                // "getSystemService") allocates a service object in the VM
                // object heap and returns its object id. This arm returns a
                // fixed service-handle value instead; it must not be mistaken
                // for the object id the guest actually holds.
                "getSystemService" => {
                    let service_name = string_args.iter().flatten().copied().find(|s| !s.is_empty()).unwrap_or("");
                    if service_name.is_empty() {
                        return Err(AndroidFrameworkError::UnsupportedApi);
                    }
                    if let Some(service) = AndroidFrameworkService::from_name(service_name) {
                        Ok(AndroidFrameworkResult::Service(service))
                    } else {
                        Err(AndroidFrameworkError::UnsupportedApi)
                    }
                }
                // The live path (runtime.rs `dispatch_context_method`,
                // "getFilesDir") answers with the app's per-app
                // `private_data_dir`, falling back to "/data/data/files" only
                // while that field is empty. That field lives in VM state this
                // pure function cannot see, so the constant below is kept as
                // the VM's own empty-state fallback and marked: it is NOT the
                // live per-app answer, and inventing an app package name here
                // would fake a path the runtime never assigned.
                "getFilesDir" => Ok(AndroidFrameworkResult::ReturnString("/data/data/files")),
                // The live path has no getDataDir arm at all
                // (runtime.rs `dispatch_context_method` fails closed on it),
                // so this arm refuses too; answering a directory here would
                // fabricate one on any future reordering of the VM match.
                "getDataDir" => Err(AndroidFrameworkError::UnsupportedApi),
                _ => Err(AndroidFrameworkError::UnsupportedApi),
            }
        }
        // Service calls: NotificationManager
        //
        // SHADOWED for guest dispatch: the VM's framework match
        // (crates/interos-acr/src/runtime.rs, `dispatch_framework_method_inner`,
        // the "android/app/NotificationManager" arm) records Notification
        // objects in the VM's own object heap. This pure surface holds no
        // notification service of its own, so for its direct callers it fails
        // closed: the call used to write a log line and answer 0, which is the
        // Android shape of "the notification was posted" -- but nothing was
        // posted, so the app was told a notification existed that no person
        // could ever see, and the log line was the only trace of it.
        "android/app/NotificationManager" => {
            if matches!(method_name, "notify" | "cancel") {
                push_bounded_log(
                    logs,
                    "[ANDROID][NOTIFICATION] refused: no notification service is attached to this runtime",
                );
            }
            Err(AndroidFrameworkError::UnsupportedApi)
        }
        // Service calls: AudioManager
        //
        // WHY this fails closed: the answer used to come from a variable in
        // this file, so `getStreamVolume` reported a number that was never the
        // device's volume and `setStreamVolume` reported a change that never
        // reached the device's mixer. The kernel's Android surface reads and
        // writes the real audio manager; this runtime cannot, so it says the
        // service is unavailable rather than describing an audio device it
        // never touched.
        "android/media/AudioManager" => Err(AndroidFrameworkError::UnsupportedApi),
        // Service calls: AudioTrack
        //
        // WHY this fails closed: `<init>` used to answer with a made-up handle
        // and `play`/`write`/`getPlayState` with the state of a track that did
        // not exist, so an app was told it was playing audio the device never
        // produced. The real audio path in this crate is the AIDL binder's
        // player handles (`HANDLE_AUDIO_PLAYER_BASE`); the kernel's Android
        // surface has no AudioTrack arm at all and refuses it the same way.
        "android/media/AudioTrack" => Err(AndroidFrameworkError::UnsupportedApi),
        // Service calls: CameraManager
        //
        // LIVE arm: the VM has no native CameraManager methods, so guest calls
        // reach this surface -- but only after the VM's permission gate
        // (runtime.rs `required_permission_for` plus the `granted_permissions`
        // check in `dispatch_framework_method_inner`) has verified the
        // android.permission.CAMERA capability.
        "android/hardware/camera2/CameraManager" => {
            match method_name {
                "getCameraIdList" => Ok(AndroidFrameworkResult::Return(0)), // 0 cameras (Platform truth)
                _ => Err(AndroidFrameworkError::UnsupportedApi),
            }
        }
        // Service calls: SensorManager
        "android/hardware/SensorManager" => {
            match method_name {
                "getDefaultSensor" => Ok(AndroidFrameworkResult::Return(0)), // null sensor
                "getSensorList" => Ok(AndroidFrameworkResult::Return(0)),   // empty list
                _ => Err(AndroidFrameworkError::UnsupportedApi),
            }
        }
        // Service calls: TelephonyManager
        //
        // WHY these answers are the broker's answers and not this file's own
        // constants: this crate is unprivileged Ring-3 userspace and depends
        // only on `interos-android-format` and `spin` (crates/interos-acr/
        // Cargo.toml), so it cannot read `kernel::telephony::SOVEREIGN_SIM`
        // the way the kernel's Android surface does (kernel/src/compat/android/
        // framework.rs, TelephonyManager arm, which maps the real SimStatus --
        // NoSim -> SIM_STATE_ABSENT -- and returns the real carrier string).
        // On this platform no baseband modem is present and no SIM profile is
        // provisioned: kernel/src/telephony/mod.rs `init()` (and the reset at
        // the end of its self-test) leaves `hardware_present = false` and
        // `SimStatus::NoSim`. The only device state this crate holds is its
        // own Binder broker, and the broker answers `getSimState` with
        // SIM_STATE_UNKNOWN (0) and `getNetworkOperator` with an empty string
        // (crates/interos-acr/src/binder.rs, the HANDLE_TELEPHONY arm,
        // transactions 2 and 3). This surface used to answer SIM_STATE_READY
        // (5) and "InterOS Sovereign" from constants -- a SIM card and a
        // carrier that do not exist on this hardware, which apps gate features
        // on -- so it now answers exactly what the broker answers.
        "android/telephony/TelephonyManager" => {
            match method_name {
                // Agrees with the broker: no operator is reported.
                "getNetworkOperator" => Ok(AndroidFrameworkResult::ReturnString("")),
                // Agrees with the broker: SIM_STATE_UNKNOWN (0). This runtime
                // claims no SIM state it cannot observe -- never READY.
                "getSimState" => Ok(AndroidFrameworkResult::Return(0)),
                // Zero Ambient Authority: hardware identifiers denied
                "getDeviceId" | "getImei" | "getLine1Number" => Err(AndroidFrameworkError::PermissionDenied),
                _ => Err(AndroidFrameworkError::UnsupportedApi),
            }
        }
        // Service calls: ConnectivityManager
        //
        // SHADOWED for guest dispatch: the VM's own framework match
        // (crates/interos-acr/src/runtime.rs, `dispatch_framework_method_inner`,
        // the "android/net/ConnectivityManager" arm) answers getActiveNetwork
        // and its siblings first, and it answers 0 -- no active network is
        // reported by this runtime. This arm used to say 1, so a reordering of
        // the VM match would have silently handed the guest a network that
        // exists on neither path; it now agrees with the live answer.
        "android/net/ConnectivityManager" => {
            match method_name {
                "getActiveNetwork" => {
                    Ok(AndroidFrameworkResult::Return(0))
                }
                _ => Err(AndroidFrameworkError::UnsupportedApi),
            }
        }
        // Service calls: LocationManager
        //
        // LIVE arm: the VM has no native LocationManager methods, so guest
        // calls reach this surface -- but only after the VM's permission gate
        // (runtime.rs `required_permission_for` plus the `granted_permissions`
        // check in `dispatch_framework_method_inner`) has verified the
        // android.permission.ACCESS_FINE_LOCATION capability.
        //
        // WHY these answer "no": the device has no location provider and no
        // satellite fix. The answer used to be 1 -- provider "enabled" and a
        // non-null last-known location -- but the object it pointed at was
        // never allocated, so the guest read whatever object handle 1 happened
        // to name. This crate's own location broker (`binder.rs`, the microG
        // location handle) answers the same question with `has_location =
        // false`, and this surface now says the same thing: no provider, no
        // fix.
        "android/location/LocationManager" => {
            match method_name {
                "isProviderEnabled" => Ok(AndroidFrameworkResult::Return(0)),
                "getLastKnownLocation" => Ok(AndroidFrameworkResult::Return(0)),
                _ => Err(AndroidFrameworkError::UnsupportedApi),
            }
        }
        // Sovereign native microG shims: pure Rust, fail-closed, zero-heap
        "com/google/android/gms/common/GoogleApiAvailability" => {
            match method_name {
                // ConnectionResult.SERVICE_MISSING = 1 (Platform truth: Google Play Services is missing)
                "isGooglePlayServicesAvailable" => Ok(AndroidFrameworkResult::Return(1)),
                _ => Err(AndroidFrameworkError::UnsupportedApi),
            }
        }
        "com/google/android/gms/ads/identifier/AdvertisingIdClient$Info" => {
            match method_name {
                // Enforce limit ad tracking enabled (true = 1) and zeroed UUID to prevent cross-app tracking
                "isLimitAdTrackingEnabled" => Ok(AndroidFrameworkResult::Return(1)),
                "getId" => Ok(AndroidFrameworkResult::ReturnString("00000000-0000-0000-0000-000000000000")),
                _ => Err(AndroidFrameworkError::UnsupportedApi),
            }
        }
        "com/google/android/gms/ads/identifier/AdvertisingIdClient" => {
            match method_name {
                "getAdvertisingIdInfo" => Ok(AndroidFrameworkResult::Return(1)),
                _ => Err(AndroidFrameworkError::UnsupportedApi),
            }
        }
        // Standard Java Library APIs: java/lang/String
        //
        // SHADOWED for guest dispatch: the VM's framework match
        // (crates/interos-acr/src/runtime.rs, `dispatch_framework_method_inner`,
        // the "java/lang/String" | "java/lang/CharSequence" arm) answers string
        // methods against the guest's real strings. These stubs are dead for
        // guest dispatch and only serve direct callers of this pure surface.
        "java/lang/String" => {
            match method_name {
                "length" => {
                    let len = string_args.first().and_then(|v| *v).map(|s| s.len() as u32).unwrap_or(0);
                    Ok(AndroidFrameworkResult::Return(len))
                }
                "isEmpty" => {
                    let is_empty = string_args.first().and_then(|v| *v).map(|s| s.is_empty()).unwrap_or(true);
                    Ok(AndroidFrameworkResult::Return(if is_empty { 1 } else { 0 }))
                }
                "equals" => {
                    let s1 = string_args.first().and_then(|v| *v).unwrap_or("");
                    let s2 = string_args.get(1).and_then(|v| *v).unwrap_or("");
                    Ok(AndroidFrameworkResult::Return(if s1 == s2 { 1 } else { 0 }))
                }
                "valueOf" => {
                    let val = string_args.first().and_then(|v| *v).unwrap_or("");
                    Ok(AndroidFrameworkResult::ReturnOwnedString(String::from(val)))
                }
                "concat" => {
                    let s1 = string_args.first().and_then(|v| *v).unwrap_or("");
                    let s2 = string_args.get(1).and_then(|v| *v).unwrap_or("");
                    let mut res = String::from(s1);
                    res.push_str(s2);
                    Ok(AndroidFrameworkResult::ReturnOwnedString(res))
                }
                _ => Err(AndroidFrameworkError::UnsupportedApi),
            }
        }
        // Standard Java Library APIs: java/lang/StringBuilder
        //
        // SHADOWED for guest dispatch: the VM's framework match
        // (crates/interos-acr/src/runtime.rs, `dispatch_framework_method_inner`,
        // the "java/lang/StringBuilder" | "java/lang/StringBuffer" arm) answers
        // against the guest's real builder state. Dead for guest dispatch.
        "java/lang/StringBuilder" => {
            match method_name {
                "<init>" => Ok(AndroidFrameworkResult::Return(0)),
                "append" => {
                    let s1 = string_args.first().and_then(|v| *v).unwrap_or("");
                    let s2 = string_args.get(1).and_then(|v| *v).unwrap_or("");
                    let mut res = String::from(s1);
                    res.push_str(s2);
                    Ok(AndroidFrameworkResult::ReturnOwnedString(res))
                }
                "toString" => {
                    let val = string_args.first().and_then(|v| *v).unwrap_or("");
                    Ok(AndroidFrameworkResult::ReturnOwnedString(String::from(val)))
                }
                "length" => {
                    let len = string_args.first().and_then(|v| *v).map(|s| s.len() as u32).unwrap_or(0);
                    Ok(AndroidFrameworkResult::Return(len))
                }
                _ => Err(AndroidFrameworkError::UnsupportedApi),
            }
        }
        // Standard Java Library APIs: java/lang/Integer, Long, Boolean
        //
        // SHADOWED for guest dispatch: the VM's framework match
        // (crates/interos-acr/src/runtime.rs, `dispatch_framework_method_inner`,
        // the "java/lang/Integer", "java/lang/Long" and "java/lang/Boolean"
        // arms) boxes and unboxes the guest's real register values. Dead for
        // guest dispatch.
        "java/lang/Integer" | "java/lang/Long" => {
            match method_name {
                "valueOf" => {
                    let val = string_args.first().and_then(|v| *v).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
                    Ok(AndroidFrameworkResult::Return(val))
                }
                "intValue" | "longValue" => {
                    let val = string_args.first().and_then(|v| *v).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
                    Ok(AndroidFrameworkResult::Return(val))
                }
                "toString" => {
                    let val = string_args.first().and_then(|v| *v).unwrap_or("0");
                    Ok(AndroidFrameworkResult::ReturnOwnedString(String::from(val)))
                }
                _ => Err(AndroidFrameworkError::UnsupportedApi),
            }
        }
        "java/lang/Boolean" => {
            match method_name {
                "valueOf" => {
                    let val = string_args.first().and_then(|v| *v).map(|s| s == "true" || s == "1").unwrap_or(false);
                    Ok(AndroidFrameworkResult::Return(if val { 1 } else { 0 }))
                }
                "booleanValue" => Ok(AndroidFrameworkResult::Return(0)),
                _ => Err(AndroidFrameworkError::UnsupportedApi),
            }
        }
        // Standard Java Reflection: java/lang/Class
        //
        // SHADOWED for guest dispatch: the VM's framework match
        // (crates/interos-acr/src/runtime.rs, `dispatch_framework_method_inner`,
        // the "java/lang/Class" arm) resolves classes against the loaded DEXes
        // and its reflection machinery. Dead for guest dispatch.
        "java/lang/Class" => {
            match method_name {
                "forName" => Ok(AndroidFrameworkResult::Return(1)),
                "getName" => {
                    let name = string_args.first().and_then(|v| *v).unwrap_or("java.lang.Object");
                    Ok(AndroidFrameworkResult::ReturnOwnedString(String::from(name)))
                }
                "getSimpleName" => {
                    let name = string_args.first().and_then(|v| *v).unwrap_or("Object");
                    let simple = name.rsplit('.').next().unwrap_or(name);
                    Ok(AndroidFrameworkResult::ReturnOwnedString(String::from(simple)))
                }
                _ => Err(AndroidFrameworkError::UnsupportedApi),
            }
        }
        // Collections: java/util/ArrayList
        //
        // SHADOWED for guest dispatch: the VM's framework match
        // (crates/interos-acr/src/runtime.rs, `dispatch_framework_method_inner`,
        // the "java/util/ArrayList" arm) keeps the guest's real list state --
        // its tests add elements and read them back. These stubs (add always
        // succeeding, size always 0) are dead for guest dispatch and must never
        // be reached by a match reordering: they would erase real guest state.
        "java/util/ArrayList" => {
            match method_name {
                "<init>" => Ok(AndroidFrameworkResult::Return(0)),
                "add" => Ok(AndroidFrameworkResult::Return(1)),
                "get" => Ok(AndroidFrameworkResult::Return(0)),
                "size" => Ok(AndroidFrameworkResult::Return(0)),
                "isEmpty" => Ok(AndroidFrameworkResult::Return(1)),
                "clear" => Ok(AndroidFrameworkResult::Return(0)),
                _ => Err(AndroidFrameworkError::UnsupportedApi),
            }
        }
        // Android Intent: android/content/Intent
        //
        // SHADOWED for guest dispatch: the VM's framework match
        // (crates/interos-acr/src/runtime.rs, `dispatch_framework_method_inner`,
        // the "android/content/Intent" arm) keeps the guest's real intent
        // state -- action, categories and typed extras. Dead for guest
        // dispatch; on a match reordering these stubs would erase it.
        "android/content/Intent" => {
            match method_name {
                "<init>" => Ok(AndroidFrameworkResult::Return(0)),
                "getAction" => Ok(AndroidFrameworkResult::ReturnString("android.intent.action.MAIN")),
                "setAction" => Ok(AndroidFrameworkResult::Return(0)),
                "putExtra" => Ok(AndroidFrameworkResult::Return(0)),
                "getStringExtra" => Ok(AndroidFrameworkResult::ReturnString("")),
                "getIntExtra" => Ok(AndroidFrameworkResult::Return(0)),
                _ => Err(AndroidFrameworkError::UnsupportedApi),
            }
        }
        // Unimplemented UI widgets: FAIL CLOSED by design — they must NEVER
        // fabricate synthetic success.
        //
        // LIVE backstop: the VM's `try_dispatch_view_method`
        // (crates/interos-acr/src/runtime.rs, the view match keyed on
        // "android/view/View" | "android/widget/TextView" | ...) answers the
        // view methods it recognizes from the VM's real view state, and the
        // VM's framework match has no arm for these classes, so methods the
        // view dispatcher does not recognize fall all the way through to here.
        // android/view/SurfaceView is not in the VM's view dispatcher at all,
        // so every SurfaceView method reaches this arm. Refusing is the live
        // answer for those methods.
        "android/view/View"
        | "android/view/SurfaceView"
        | "android/widget/TextView"
        | "android/widget/Button" => Err(AndroidFrameworkError::UnsupportedApi),
        // Asynchronous message handlers and complex guest structures:
        //
        // SHADOWED for guest dispatch: the VM's framework match
        // (crates/interos-acr/src/runtime.rs, `dispatch_framework_method_inner`,
        // the "android/os/Bundle", "android/os/Looper" and "android/os/Handler"
        // arms) keeps the guest's real bundle, looper and handler state and
        // fails closed on methods it does not implement. Dead for guest
        // dispatch; they must never fabricate synthetic success either.
        "android/os/Bundle"
        | "android/os/Looper"
        | "android/os/Handler" => Err(AndroidFrameworkError::UnsupportedApi),
        _ => Err(AndroidFrameworkError::UnsupportedApi),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activity_ui_lifecycle_state_machine_contract() {
        let mut logs = Vec::new();
        LIFECYCLE_MANAGER.lock().reset();

        // 1. Initial valid sequence: onCreate -> onStart -> onResume
        assert_eq!(
            dispatch("Landroid/app/Activity;", "onCreate", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(0))
        );
        assert_eq!(LIFECYCLE_MANAGER.lock().current_state(), ActivityLifecycleState::Created);

        assert_eq!(
            dispatch("Landroid/app/Activity;", "onStart", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(0))
        );
        assert_eq!(LIFECYCLE_MANAGER.lock().current_state(), ActivityLifecycleState::Started);

        assert_eq!(
            dispatch("Landroid/app/Activity;", "onResume", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(0))
        );
        assert_eq!(LIFECYCLE_MANAGER.lock().current_state(), ActivityLifecycleState::Resumed);

        // 2. Out-of-order transition: calling onCreate while Resumed MUST fail
        assert_eq!(
            dispatch("Landroid/app/Activity;", "onCreate", &[], &mut logs),
            Err(AndroidFrameworkError::InvalidArguments)
        );

        // 3. Pause, Stop, Destroy sequence
        assert_eq!(
            dispatch("Landroid/app/Activity;", "onPause", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(0))
        );
        assert_eq!(LIFECYCLE_MANAGER.lock().current_state(), ActivityLifecycleState::Paused);

        assert_eq!(
            dispatch("Landroid/app/Activity;", "finish", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(0))
        );
        assert_eq!(
            dispatch("Landroid/app/Activity;", "isFinishing", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(1))
        );

        assert_eq!(
            dispatch("Landroid/app/Activity;", "onStop", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(0))
        );
        assert_eq!(LIFECYCLE_MANAGER.lock().current_state(), ActivityLifecycleState::Stopped);

        assert_eq!(
            dispatch("Landroid/app/Activity;", "onDestroy", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(0))
        );
        assert_eq!(LIFECYCLE_MANAGER.lock().current_state(), ActivityLifecycleState::Destroyed);
        assert_eq!(
            dispatch("Landroid/app/Activity;", "isFinishing", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(0))
        );

        // Logs contain bounded lifecycle records
        assert!(logs.iter().any(|l| l.contains("[ANDROID][LIFECYCLE] Activity::onCreate")));
        assert!(logs.iter().any(|l| l.contains("[ANDROID][LIFECYCLE] Activity::onDestroy")));
    }

    #[test]
    fn common_framework_calls_are_bounded() {
        let mut logs = Vec::new();
        assert_eq!(
            dispatch("Landroid/util/Log;", "d", &[Some("hello")], &mut logs),
            Ok(AndroidFrameworkResult::Return(0))
        );
        assert_eq!(logs.len(), 1);
        assert_eq!(
            dispatch("Landroid/content/Context;", "getSystemService", &[], &mut logs),
            Err(AndroidFrameworkError::UnsupportedApi)
        );
    }

    #[test]
    fn android_logs_are_bounded_by_entry_count_and_line_size() {
        let mut logs = Vec::new();
        let oversized = "x".repeat(4096);
        for _ in 0..80 {
            dispatch("Landroid/util/Log;", "i", &[Some(&oversized)], &mut logs).unwrap();
        }
        assert_eq!(logs.len(), 64);
        assert!(logs.iter().all(|line| line.len() <= 512));
    }

    #[test]
    fn service_surface_resolution_and_dispatch() {
        let mut logs = Vec::new();

        // 1. Context getSystemService resolution for supported services
        for (name, expected) in [
            ("window", AndroidFrameworkService::Window),
            ("activity", AndroidFrameworkService::Activity),
            ("input", AndroidFrameworkService::Input),
            ("audio", AndroidFrameworkService::Audio),
            ("notification", AndroidFrameworkService::Notification),
            ("storage", AndroidFrameworkService::Storage),
            ("connectivity", AndroidFrameworkService::Network),
            ("phone", AndroidFrameworkService::Telephony),
            ("location", AndroidFrameworkService::Location),
            ("package", AndroidFrameworkService::Package),
            ("power", AndroidFrameworkService::Power),
            ("camera", AndroidFrameworkService::Camera),
            ("sensor", AndroidFrameworkService::Sensor),
            ("telephony.registry", AndroidFrameworkService::TelephonyRegistry),
        ] {
            assert_eq!(
                dispatch("Landroid/content/Context;", "getSystemService", &[Some(name)], &mut logs),
                Ok(AndroidFrameworkResult::Service(expected)),
                "getSystemService({name}) must resolve to {expected:?}"
            );
        }

        // Unknown service must fail closed
        assert_eq!(
            dispatch("Landroid/content/Context;", "getSystemService", &[Some("unsupported_service")], &mut logs),
            Err(AndroidFrameworkError::UnsupportedApi)
        );

        // 2. NotificationManager notify and cancel -- no notification service is
        // attached to this runtime, so the call must refuse rather than report
        // a notification that was never posted.
        assert_eq!(
            dispatch("Landroid/app/NotificationManager;", "notify", &[Some("tag"), Some("Alert text")], &mut logs),
            Err(AndroidFrameworkError::UnsupportedApi)
        );
        assert_eq!(
            dispatch("Landroid/app/NotificationManager;", "cancel", &[], &mut logs),
            Err(AndroidFrameworkError::UnsupportedApi)
        );

        // 3. AudioManager getStreamVolume and setStreamVolume -- this runtime
        // holds no mixer, so it cannot report the device's volume.
        assert_eq!(
            dispatch("Landroid/media/AudioManager;", "setStreamVolume", &[Some("70")], &mut logs),
            Err(AndroidFrameworkError::UnsupportedApi)
        );
        assert_eq!(
            dispatch("Landroid/media/AudioManager;", "getStreamVolume", &[], &mut logs),
            Err(AndroidFrameworkError::UnsupportedApi)
        );

        // 4. TelephonyManager getSimState and getNetworkOperator -- this
        // runtime attaches no modem, so the surface answers what the binder's
        // telephony broker answers: SIM_STATE_UNKNOWN and no operator (see
        // the_telephony_surface_agrees_with_the_telephony_broker_and_reports_no_sim).
        assert_eq!(
            dispatch("Landroid/telephony/TelephonyManager;", "getSimState", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(0))
        );
        assert_eq!(
            dispatch("Landroid/telephony/TelephonyManager;", "getNetworkOperator", &[], &mut logs),
            Ok(AndroidFrameworkResult::ReturnString(""))
        );

        // 5. ConnectivityManager getActiveNetwork -- agrees with the live VM
        // answer (0: no active network is reported by this runtime).
        assert_eq!(
            dispatch("Landroid/net/ConnectivityManager;", "getActiveNetwork", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(0))
        );

        // 6. Context files directory
        assert_eq!(
            dispatch("Landroid/content/Context;", "getFilesDir", &[], &mut logs),
            Ok(AndroidFrameworkResult::ReturnString("/data/data/files"))
        );

        // 7. AudioTrack lifecycle -- this runtime owns no audio device, so it
        // cannot report a track as playing.
        assert_eq!(
            dispatch("Landroid/media/AudioTrack;", "<init>", &[], &mut logs),
            Err(AndroidFrameworkError::UnsupportedApi)
        );
        assert_eq!(
            dispatch("Landroid/media/AudioTrack;", "play", &[], &mut logs),
            Err(AndroidFrameworkError::UnsupportedApi)
        );
        assert_eq!(
            dispatch("Landroid/media/AudioTrack;", "write", &[Some("64")], &mut logs),
            Err(AndroidFrameworkError::UnsupportedApi)
        );
        assert_eq!(
            dispatch("Landroid/media/AudioTrack;", "getPlayState", &[], &mut logs),
            Err(AndroidFrameworkError::UnsupportedApi)
        );

        // 8. CameraManager & SensorManager platform truth
        assert_eq!(
            dispatch("Landroid/hardware/camera2/CameraManager;", "getCameraIdList", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(0))
        );
        assert_eq!(
            dispatch("Landroid/hardware/SensorManager;", "getSensorList", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(0))
        );
    }

    #[test]
    fn unimplemented_surfaces_fail_closed_and_never_fabricate_success() {
        let mut logs = Vec::new();
        for (class, method) in [
            // Widget mutations (require guest UI toolkit)
            ("Landroid/widget/TextView;", "setText"),
            ("Landroid/widget/TextView;", "setTextColor"),
            ("Landroid/widget/Button;", "<init>"),
            ("Landroid/view/View;", "invalidate"),
            ("Landroid/view/View;", "requestLayout"),
            ("Landroid/view/SurfaceView;", "<init>"),
            // Asynchronous message queues
            ("Landroid/os/Handler;", "post"),
            ("Landroid/os/Handler;", "postDelayed"),
            ("Landroid/os/Looper;", "getMainLooper"),
            // Complex guest structures
            ("Landroid/os/Bundle;", "<init>"),
            // Unimplemented activity methods
            ("Landroid/app/Activity;", "setContentView"),
            ("Landroid/app/Activity;", "startActivity"),
            // Unimplemented notification methods
            ("Landroid/app/NotificationManager;", "createNotificationChannelGroup"),
            // Ambient / unrestricted OS access
            ("Landroid/content/Context;", "sendBroadcast"),
            ("Landroid/os/Runtime;", "exec"),
        ] {
            assert_eq!(
                dispatch(class, method, &[], &mut logs),
                Err(AndroidFrameworkError::UnsupportedApi),
                "{class}->{method} must not return synthetic success"
            );
        }

        // Sensitive hardware queries fail with PermissionDenied (Zero Ambient Authority)
        for (class, method) in [
            ("Landroid/telephony/TelephonyManager;", "getDeviceId"),
            ("Landroid/telephony/TelephonyManager;", "getImei"),
            ("Landroid/telephony/TelephonyManager;", "getLine1Number"),
        ] {
            assert_eq!(
                dispatch(class, method, &[], &mut logs),
                Err(AndroidFrameworkError::PermissionDenied),
                "{class}->{method} must deny ambient hardware telemetry"
            );
        }
    }

    #[test]
    fn unsupported_framework_api_fails_closed() {
        let mut logs = Vec::new();
        assert_eq!(
            dispatch("Landroid/os/Runtime;", "exec", &[], &mut logs),
            Err(AndroidFrameworkError::UnsupportedApi)
        );
    }

    #[test]
    fn microg_native_shims_and_fail_closed_boundaries() {
        let mut logs = Vec::new();

        // 1. GoogleApiAvailability: isGooglePlayServicesAvailable returns SERVICE_MISSING (1)
        assert_eq!(
            dispatch("Lcom/google/android/gms/common/GoogleApiAvailability;", "isGooglePlayServicesAvailable", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(1))
        );

        // 2. AdvertisingIdClient$Info: isLimitAdTrackingEnabled returns true (1), getId returns zeroed UUID
        assert_eq!(
            dispatch("Lcom/google/android/gms/ads/identifier/AdvertisingIdClient$Info;", "isLimitAdTrackingEnabled", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(1))
        );
        assert_eq!(
            dispatch("Lcom/google/android/gms/ads/identifier/AdvertisingIdClient$Info;", "getId", &[], &mut logs),
            Ok(AndroidFrameworkResult::ReturnString("00000000-0000-0000-0000-000000000000"))
        );

        // 3. AdvertisingIdClient: getAdvertisingIdInfo returns instance (1)
        assert_eq!(
            dispatch("Lcom/google/android/gms/ads/identifier/AdvertisingIdClient;", "getAdvertisingIdInfo", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(1))
        );

        // 4. Unbacked methods on microG classes MUST fail closed
        assert_eq!(
            dispatch("Lcom/google/android/gms/common/GoogleApiAvailability;", "makeGooglePlayServicesAvailable", &[], &mut logs),
            Err(AndroidFrameworkError::UnsupportedApi)
        );
        assert_eq!(
            dispatch("Lcom/google/android/gms/common/GoogleApiAvailability;", "showErrorDialogFragment", &[], &mut logs),
            Err(AndroidFrameworkError::UnsupportedApi)
        );
        assert_eq!(
            dispatch("Lcom/google/android/gms/ads/identifier/AdvertisingIdClient$Info;", "unsupportedMethod", &[], &mut logs),
            Err(AndroidFrameworkError::UnsupportedApi)
        );

        // 5. Unbacked microG / Play Services classes MUST fail closed
        assert_eq!(
            dispatch("Lcom/google/android/gms/location/LocationServices;", "getFusedLocationProviderClient", &[], &mut logs),
            Err(AndroidFrameworkError::UnsupportedApi)
        );
        assert_eq!(
            dispatch("Lcom/google/android/gms/auth/api/signin/GoogleSignIn;", "getClient", &[], &mut logs),
            Err(AndroidFrameworkError::UnsupportedApi)
        );
    }

    #[test]
    fn the_location_surface_agrees_with_the_location_broker_and_claims_no_fix() {
        let mut logs = Vec::new();

        // The binder's own location broker is the device's answer to "do you
        // have a location?": no exception, no fix.
        let mut mediator = crate::binder::BinderMediator::new();
        let mut reply = [0u8; 64];
        let len = mediator
            .handle_microg_transaction(crate::binder::HANDLE_MICROG_LOCATION, 1, &[], &mut reply)
            .expect("the location broker must answer its own handle");
        let mut reader = crate::binder::ParcelReader::new(&reply[..len]);
        assert_eq!(
            reader.read_i32(),
            Some(crate::binder::EX_NONE),
            "the broker reply must carry no exception"
        );
        assert_eq!(
            reader.read_i32(),
            Some(0),
            "the broker must report no satellite fix"
        );

        // The framework surface must say the same thing: no provider enabled,
        // no last known location. A "yes" here would hand the guest a
        // location object this runtime never produced.
        assert_eq!(
            dispatch(
                "Landroid/location/LocationManager;",
                "isProviderEnabled",
                &[],
                &mut logs
            ),
            Ok(AndroidFrameworkResult::Return(0)),
            "no location provider exists on this device"
        );
        assert_eq!(
            dispatch(
                "Landroid/location/LocationManager;",
                "getLastKnownLocation",
                &[],
                &mut logs
            ),
            Ok(AndroidFrameworkResult::Return(0)),
            "no last known location exists on this device"
        );
    }

    #[test]
    fn the_telephony_surface_agrees_with_the_telephony_broker_and_reports_no_sim() {
        let mut logs = Vec::new();

        // The binder's telephony broker is this crate's own account of the
        // device. No baseband modem is attached and no SIM profile is
        // provisioned, so the broker reports no SIM state it could observe
        // and names no operator.
        let mut broker = crate::binder::AidlServiceManager::new();
        let mut caps = interos_android_format::manifest::CapabilityTable::new(8);
        caps.insert(interos_android_format::manifest::Capability {
            id: interos_android_format::manifest::CapabilityId(1),
            cap_type: interos_android_format::manifest::CapabilityType::IpcSend,
            rights: interos_android_format::manifest::Rights::WRITE,
            object_id: crate::binder::binder_service_object(crate::binder::HANDLE_TELEPHONY),
        })
        .expect("a valid capability slot");
        let mut request = [0u8; 128];
        let mut writer = crate::binder::ParcelWriter::new(&mut request);
        writer
            .write_interface_token("com.android.internal.telephony.ITelephony")
            .expect("the interface token must fit the request buffer");
        let request_len = writer.len();
        let mut reply = [0u8; 128];

        // Broker transaction 2: getSimState.
        let len = broker
            .handle_aidl_transaction(
                crate::binder::HANDLE_TELEPHONY,
                2,
                &request[..request_len],
                &mut reply,
                &caps,
            )
            .expect("the telephony broker must answer its own handle");
        let mut reader = crate::binder::ParcelReader::new(&reply[..len]);
        assert_eq!(
            reader.read_i32(),
            Some(crate::binder::EX_NONE),
            "the broker reply must carry no exception"
        );
        let broker_sim_state = reader
            .read_i32()
            .expect("the broker must answer getSimState");
        assert_ne!(
            broker_sim_state, 5,
            "the broker must not claim SIM_STATE_READY on a device with no modem"
        );

        // Broker transaction 3: getNetworkOperator.
        let len = broker
            .handle_aidl_transaction(
                crate::binder::HANDLE_TELEPHONY,
                3,
                &request[..request_len],
                &mut reply,
                &caps,
            )
            .expect("the telephony broker must answer its own handle");
        let mut reader = crate::binder::ParcelReader::new(&reply[..len]);
        assert_eq!(
            reader.read_i32(),
            Some(crate::binder::EX_NONE),
            "the broker reply must carry no exception"
        );
        let broker_operator = reader
            .read_string16()
            .expect("the operator string must parse")
            .expect("the broker must answer getNetworkOperator");
        assert!(
            broker_operator.is_empty(),
            "the broker must not name an operator on a device with no modem"
        );

        // The framework surface must say the same thing the broker says: two
        // paths into the same runtime cannot disagree about the device. The
        // old answers here -- SIM_STATE_READY (5) and "InterOS Sovereign" --
        // fabricated a SIM card and a carrier this device does not have, and
        // apps branch on SIM state.
        assert_eq!(
            dispatch("Landroid/telephony/TelephonyManager;", "getSimState", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(broker_sim_state as u32)),
            "the surface must agree with the broker instead of claiming a SIM"
        );
        match dispatch("Landroid/telephony/TelephonyManager;", "getNetworkOperator", &[], &mut logs) {
            Ok(AndroidFrameworkResult::ReturnString(operator)) => {
                assert_eq!(
                    operator,
                    broker_operator.as_str(),
                    "the surface must agree with the broker's empty operator"
                );
                assert!(
                    operator.is_empty(),
                    "the surface must not name an operator on a device with no modem"
                );
            }
            other => panic!("getNetworkOperator must answer like the broker, got {other:?}"),
        }
    }

    #[test]
    fn surfaces_without_a_backing_service_refuse_instead_of_reporting_an_effect() {
        let mut logs = Vec::new();
        for (class, method) in [
            // No notification service is attached to this runtime.
            ("Landroid/app/NotificationManager;", "notify"),
            ("Landroid/app/NotificationManager;", "cancel"),
            // No mixer: the volume this runtime reports would be its own
            // variable, never the device's.
            ("Landroid/media/AudioManager;", "getStreamVolume"),
            ("Landroid/media/AudioManager;", "setStreamVolume"),
            // No audio device: a track cannot be constructed or played.
            ("Landroid/media/AudioTrack;", "<init>"),
            ("Landroid/media/AudioTrack;", "play"),
            ("Landroid/media/AudioTrack;", "write"),
            ("Landroid/media/AudioTrack;", "getPlayState"),
        ] {
            assert_eq!(
                dispatch(class, method, &[], &mut logs),
                Err(AndroidFrameworkError::UnsupportedApi),
                "{class}->{method} must not report an effect this runtime never performed"
            );
        }
    }
}
