// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Inter OS Core "System Space" — Sovereign Settings & Telemetry App
//!
//! Ring 3 (User Mode) presentation of the design system's screen 6,
//! "System Space" (`Ui Samples/INTEROS_UI_DESIGN_SYSTEM.md`):
//! - A LIGHT semantic category surface: a 2-column grid of the seven canonical
//!   categories (Device, Network, Personal, Apps, Power, Security, System).
//! - Stack navigation: tapping a category pushes a detail screen with a
//!   48x48 back target that pops back to the landing grid.
//! - Every hardware/service line is backed by a capability-checked kernel
//!   query recorded in `SettingsApp`; anything the kernel does not answer is
//!   rendered with the design system's honest unavailable treatment and never
//!   with a fabricated value.
//! - Typography: every text run is measured against the font's advance table
//!   (`interos_std::design::font::measure*` / `advance_of`) and fitted to its
//!   box with an explicit ellipsis pass before a pixel is drawn, so no label
//!   is ever sliced mid-glyph or allowed to collide with a badge or a card
//!   edge.
//! - One token layer: every colour is a `design::color` value and every
//!   measurement is either an SDK token (spacing, radius, touch) or a named
//!   constant derived from one, so this app and the rest of the system cannot
//!   drift apart on a value.
//! - DRM/KMS Client Surface Rendering & Double-Buffered Presentation
//! - Asynchronous event reactor loop handling touch interactions and lifecycle termination

#![no_std]
#![no_main]
#![deny(unsafe_code)]

use core::panic::PanicInfo;
use interos_std as std;
use settings::theme::{spacing, THEME};
use settings::{
    UserTextScale,
    companion_next_mode, decode_companion_response, display_caption, handler_caption, json_i64,
    json_str, parse_battery_payload, parse_hardware_availability, parse_sensor_payload,
    parse_thermal_payload, stacked_height, stacked_row_rect, syscall_status_name,
    text_scale_notice_for, wipe_secret, write_refusal_status, CompanionStatus, NOTICE_INNER_W,
    BatteryTelemetry, DispatchOutcome, DocumentSlot, HardwareAvailability, OrbState, QueryOutcome,
    ScreenLockAction, ScreenLockFlow, ScreenLockMode, ScreenLockWrite, SensorTelemetry,
    SystemUpdateState, TextScaleWrite, ThermalTelemetry, UpdateBadgeTone, UpdatePhase,
    UpdateSlot, SL_ERR_LOCKOUT, SL_ERR_MISMATCH, SL_ERR_NONE, SL_ERR_NOT_CURRENT, SL_ERR_REFUSED,
    SL_ERR_SHORT,
};

use interos_std::design::accessibility::DynamicType;
use interos_std::design::components;
use interos_std::design::outline_text;
use interos_std::design::scroll::ScrollState;

const W: usize = 720;
const H: usize = 1440;

/// The hardware keystore slot this app asks about.
///
/// WHY it is named: the argument to `keystore_derive` is a *keystore* slot,
/// not a capability slot, and the two are not interchangeable. Naming it
/// keeps the difference visible at the call site.
const SETTINGS_KEY_SLOT: u32 = 0;
const CHUNK: usize = 1024;

// -----------------------------------------------------------------------------
// System Space categories (design system screen 6)
// -----------------------------------------------------------------------------

/// The seven semantic System Space categories, in landing-grid order.
///
/// WHY this is the platform's catalogue and not a copy of it: the Settings app
/// renders these sections and the launcher's search offers them as
/// destinations, and two lists would drift. Both read the one definition in
/// the SDK, so a search result labelled "Network" opens the Network page this
/// app actually has.
use interos_std::settings::Section;

/// Dynamic Voltage and Frequency Scaling (DVFS) Governor profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerProfile {
    Performance = 0,
    Balanced = 1,
    PowerSaver = 2,
}

impl PowerProfile {
    /// Index of the profile in the on-screen selector row.
    pub fn index(self) -> usize {
        self as usize
    }

    /// Wire id for `power_set_profile` (kernel: 0=PowerSave, 1=Balanced,
    /// 2=Performance, 3=Turbo).
    fn syscall_id(self) -> u32 {
        match self {
            PowerProfile::PowerSaver => 0,
            PowerProfile::Balanced => 1,
            PowerProfile::Performance => 2,
        }
    }
}

/// Honest record of the most recent DVFS profile request. The kernel gates
/// `power_set_profile` on SystemControl, so a request can be refused; the UI
/// must report the real outcome instead of assuming the change landed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileFeedback {
    /// No request has been made yet in this session.
    Unattempted,
    /// The kernel accepted the profile and reported the resulting ceiling (MHz).
    Applied(u32),
    /// The kernel refused the request; no governor state was changed.
    Refused,
}

/// Outcome of a hardware/service query, recorded so the UI can render an
/// explicit unavailable state instead of inventing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryState {
    /// The kernel refused the query or no backend is attached.
    Unavailable,
    /// The query succeeded and returned a payload.
    Reported,
}

/// Which surface a wallpaper write targets.
///
/// WHY this is data and not a string the picker formats: the store holds one key
/// per surface, so a write is one or two key/value pairs and the choice of which
/// is exactly this value. A single "both" mode exists because a device whose two
/// surfaces show different wallpapers by accident is worse than one where the
/// user never had to think about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WallpaperTarget {
    Home,
    Lock,
    Both,
}

impl WallpaperTarget {
    pub const COUNT: usize = 3;

    pub fn label(self) -> &'static [u8] {
        match self {
            WallpaperTarget::Home => b"Home",
            WallpaperTarget::Lock => b"Lock",
            WallpaperTarget::Both => b"Both",
        }
    }

    pub fn from_index(i: usize) -> WallpaperTarget {
        match i {
            1 => WallpaperTarget::Lock,
            2 => WallpaperTarget::Both,
            _ => WallpaperTarget::Home,
        }
    }

    pub fn index(self) -> usize {
        self as usize
    }
}

/// Outcome of the last wallpaper write, recorded so the picker reports what the
/// kernel actually did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WallpaperWrite {
    /// No write has been attempted since the picker was opened.
    Unattempted,
    /// The store accepted the write for every key that was targeted.
    Applied(WallpaperTarget),
    /// The store refused the write; nothing was changed.
    Refused,
}

/// Whether the store answered the wallpaper reads at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WallpaperSource {
    /// The store answered: `home` and `lock` are whatever it said, which may be
    /// nothing.
    Answered,
    /// The store refused the read, so the current wallpaper is unknown rather
    /// than default.
    Unread,
}

/// Reads one wallpaper key out of the settings store and resolves it.
///
/// WHY the two failure modes are distinguished rather than folded into `None`: a
/// store that answers "nothing is set" and a store that refuses the read are
/// different things. The first means the device is on the bundled default; the
/// second means this app cannot know what is on the screen, and the picker says
/// so instead of showing a wallpaper it never read.
fn read_stored_scene(
    key: &[u8],
) -> Result<Option<&'static std::design::walls::Scene>, ()> {
    let Ok(key) = core::str::from_utf8(key) else {
        return Err(());
    };
    let mut buf = [0u8; 24];
    // WHY 24 bytes and not the kernel's 512: the catalogue's longest key is
    // shorter than that, and the store's own key/value length check is on the
    // *key*, so a small buffer costs nothing and keeps the frame small.
    match std::settings_get(key, &mut buf) {
        Ok(n) if n > 0 => {
            let raw = &buf[..n];
            let start = raw
                .iter()
                .position(|b| *b != b' ' && *b != b'\n' && *b != b'\r');
            let Some(start) = start else {
                return Ok(None);
            };
            let end = raw[start..]
                .iter()
                .position(|b| *b == b' ' || *b == b'\n' || *b == b'\r')
                .map(|e| start + e)
                .unwrap_or(raw.len());
            if end <= start {
                return Ok(None);
            }
            Ok(std::design::walls::Scene::by_key(&raw[start..end]))
        }
        Ok(_) => Ok(None),
        Err(_) => Err(()),
    }
}

/// Reports whether `haystack` contains the exact byte sequence `needle`.
///
/// WHY: the telemetry payloads are compact JSON with no allocator, so presence
/// checks are done by scanning the raw bytes the kernel actually wrote.
fn contains_run(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    for i in 0..=(haystack.len() - needle.len()) {
        if &haystack[i..i + needle.len()] == needle {
            return true;
        }
    }
    false
}

/// Sovereign Settings application state engine.
pub struct SettingsApp {
    /// `None` = landing grid; `Some(section)` = that category's detail screen.
    pub current_section: Option<Section>,
    /// Last profile the kernel accepted.
///
/// WHY `None` and not a default: this used to be initialised to
/// `PowerProfile::Balanced` "for control highlight only", which drew a filled
/// selected segment at boot - a committed-looking DVFS state that no syscall had
/// ever reported, sitting directly above the caption "Profile not yet sent to
/// the kernel". `None` means unknown, and the renderer leaves every segment
/// unselected until a request is actually applied.
pub power_profile: Option<PowerProfile>,
    /// Honest outcome of the most recent DVFS profile request.
    pub profile_feedback: ProfileFeedback,
    /// Last DVFS governor id the kernel reported, when the query answered.
    pub governor: Option<u32>,
    /// Recorded outcome of the RTC query for the About card.
    pub rtc: TelemetryState,
    /// Raw RTC payload exactly as the platform reported it.
    /// Only meaningful when `rtc == TelemetryState::Reported`.
    pub rtc_time: [u8; 64],
    pub rtc_time_len: usize,
    /// `about.os_version` read from the settings store; length 0 when the
    /// store did not answer, so the card never shows a compile-time literal.
    pub os_version: [u8; 24],
    pub os_version_len: usize,
    /// Recorded outcome of the wireless HAL query for the last refresh.
    pub wireless: TelemetryState,
    /// Recorded outcome of the battery / power query for the last refresh.
    ///
    /// WHY the outcome is not a boolean: the state says whether a payload
    /// arrived, and the outcome says *why* one did not. The platform
    /// distinguishes a refused call, an unbound device and an empty payload,
    /// and each of those is a different sentence for the user.
    pub battery_outcome: QueryOutcome,
    /// Recorded outcome of the thermal query for the last refresh.
    ///
    /// WHY the outcome is not a boolean: see `battery_outcome`.
    pub thermal_outcome: QueryOutcome,
    /// Recorded outcome of the sensor query for the last refresh.
    ///
    /// WHY the outcome is not a boolean: see `battery_outcome`.
    pub sensor_outcome: QueryOutcome,
    /// The multi-zone thermal payload, decoded field by field.
    pub thermal_telemetry: ThermalTelemetry,
    /// The fuel-gauge payload, decoded field by field.
    pub battery_telemetry: BatteryTelemetry,
    /// Dedicated Sensors & Diagnostics sub-page state.
    pub sensors_open: bool,
    /// Parsed live sensor telemetry record (zero mock/fake values).
    pub sensor_telemetry: SensorTelemetry,
    /// Owner name read dynamically from settings store.
    pub owner_name: [u8; 32],
    pub owner_name_len: usize,
    /// User status phrase read dynamically from settings store.
    pub user_status: [u8; 48],
    pub user_status_len: usize,
    /// Active installed package count from registry.
    ///
    /// WHY this is an `Option`: `None` means the registry did not answer, and
    /// the card then says so. The count used to be floored at twelve, so a
    /// registry that held three packages was reported as twelve verified
    /// ones - a number the platform never produced.
    pub app_count: Option<usize>,
    /// Live block-device capacity in bytes from storage query.
    ///
    /// WHY this is an `Option`: `None` means the storage query did not answer.
    /// The value used to fall back to 512 MB, which the card then reported as
    /// mounted root storage.
    pub storage_bytes: Option<u64>,
    /// The platform's own answer about the sound path.
    pub sound: HardwareAvailability,
    /// The platform's own answer about the cellular controller.
    pub cellular: HardwareAvailability,
    /// The platform's own answer about the Bluetooth controller.
    pub bluetooth: HardwareAvailability,
    /// The platform's own answer about the display.
    ///
    /// WHY the row asks: the Display row used to carry the badge "ACTIVE" and
    /// the caption "Direct DRM/KMS FrameBuffer (720x1440, 60Hz)" without ever
    /// asking the platform anything. The size in that caption was this app's
    /// own logical surface, the refresh rate was never observed by anything,
    /// and the badge asserted a live state no query had produced.
    pub display: HardwareAvailability,
    /// The Display row's caption, built from the platform's own scanout
    /// constants and the platform's own answer.
    pub display_caption: [u8; 72],
    pub display_caption_len: usize,
    pub text_scale: UserTextScale,
    /// What the settings store did with the last Font Scaling choice.
    ///
    /// WHY the row keeps it: the rung is published to this session whatever the
    /// store says, but a choice the store refused is not carried into the next
    /// launch, and the row's badge has to say which of the two happened.
    pub text_scale_write: TextScaleWrite,
    /// The scroll model of the page on screen.
    ///
    /// WHY the page owns one: the section pages and the diagnostics page
    /// stack their rows from one origin, and a stack with no offset has no
    /// way to reach the rows that fall past the bottom of the screen. The
    /// model is the platform's own, so the offset and the thumb cannot
    /// disagree.
    pub scroll: ScrollState,
    /// What the platform says about the document in the wallpaper slot.
    pub wallpaper_slot: DocumentSlot,
    /// What the platform says about the document in the ringtone slot.
    pub ringtone_slot: DocumentSlot,
    /// The outcome of the last dispatch of the wallpaper document.
    pub wallpaper_dispatch: DispatchOutcome,
    /// The outcome of the last dispatch of the ringtone document.
    pub ringtone_dispatch: DispatchOutcome,
    /// Whether the wallpaper picker panel is open instead of a section detail.
    pub wallpaper_open: bool,
    /// Which surface the next write targets.
    pub wallpaper_target: WallpaperTarget,
    /// The wallpaper chosen in the gallery but not yet written.
    ///
    /// WHY it is separate from what the store holds: Apply must be a deliberate
    /// act. A tap on a thumbnail is a *preview*, and the surface the user is
    /// looking at is the previewed one, so a Back that accidentally committed it
    /// would change the device's wallpaper without the user asking.
    pub wallpaper_pending: Option<&'static std::design::walls::Scene>,
    /// The home wallpaper the store reports, read when the panel opened.
    pub wallpaper_home: Option<&'static std::design::walls::Scene>,
    /// The lock wallpaper the store reports, read when the panel opened.
    pub wallpaper_lock: Option<&'static std::design::walls::Scene>,
    /// Whether the store answered the wallpaper reads.
    pub wallpaper_source: WallpaperSource,
    /// Outcome of the last write.
    pub wallpaper_write: WallpaperWrite,
    /// The token of the last dispatched intent this app handled.
    pub last_intent_token: u64,
    /// Whether the screen-lock panel is open instead of a section detail.
    pub screen_lock_open: bool,
    /// Whether the System Update panel is open instead of a section detail.
    pub system_update_open: bool,
    /// Authoritative snapshot of the guest update service / OTA state.
    pub system_update: SystemUpdateState,
    /// True if the last `ota.command` write was refused by the settings store.
    pub system_update_command_refused: bool,
    /// Screen-lock PIN entry, confirmation, and zeroized buffer state.
    pub screen_lock: ScreenLockFlow,
    /// The lock state the account layer reported, read when the panel opened and
    /// after every write. `None` means the query was refused, which the panel
    /// says out loud rather than presenting as "no PIN set".
    pub screen_lock_reported: Option<std::UserLockState>,
    /// Whether the account layer reports that a credential exists.
    ///
    /// WHY a field and not a read at paint time: `settings_get_*`-style queries
    /// in this app are answered when a surface opens, and a syscall per pixel
    /// would be absurd. It is re-read on every open and after every write.
    pub screen_lock_has_credential: Option<bool>,
    /// Authoritative monotonic uptime ticks queried from kernel capability slot 2 (TimerTickRead).
    pub uptime_ticks: u64,
    /// Continuous frame counter driven by EVENT_TIMER_TICK for vitality orb animation.
    pub frame_count: u32,
    /// Real platform identity the HAL reports for this target (syscall 28).
    pub platform_arch: [u8; 16],
    pub platform_arch_len: usize,
    pub platform_soc: [u8; 40],
    pub platform_soc_len: usize,
    pub platform_cores: u32,
    pub platform_freq_mhz: u32,
    /// Version string the kernel reports for itself, so the About card can
    /// name the running build even when the settings journal is unavailable.
    pub platform_version: [u8; 16],
    pub platform_version_len: usize,
    pub platform_reported: bool,
    /// Real physical RAM telemetry from the kernel (syscall 135).
    pub memory_total_mb: u64,
    pub memory_used_mb: u64,
    pub memory_free_mb: u64,
    pub memory_reported: bool,
    /// Recorded result of the keystore derivation probe.
    pub keystore: KeystoreProbe,
    /// Landing subtitle lines that carry live readings, so the grid never
    /// asserts a count or a version the app did not read.
    pub landing_apps_line: [u8; 32],
    pub landing_apps_line_len: usize,
    pub landing_version_line: [u8; 48],
    pub landing_version_line_len: usize,
    /// Frame of the last orb tap, for the ripple. Zero means none.
    pub orb_tap_frame: u32,
    /// Section the orb will open once its ripple has been shown. Without the
    /// short delay the landing is replaced in the same frame as the tap, so
    /// the ripple that makes the orb feel pressable is never drawn at all.
    pub pending_section: Option<Section>,
    /// Tick at which the pending section opens. Zero opens it immediately.
    pub pending_section_at: u64,
    pub clock: [u8; 5],
    pub clock_ok: bool,
    pub agent_consent_request_id: Option<u64>,
    pub agent_consent_task_id: Option<u64>,
    pub agent_consent_state: AgentConsentState,
    pub companion_status: CompanionStatus,
}

/// Dynamic permission consent state queried from kernel Permission Manager.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AgentConsentState {
    None,
    Pending,
    Granted,
}

/// Parses format_records output from sys_consent_query:
/// `request_id|task_id|app_name|perm_val|decision\n`
fn parse_consent_records(buf: &[u8]) -> (Option<u64>, Option<u64>, AgentConsentState) {
    let mut best_req: Option<u64> = None;
    let mut best_task: Option<u64> = None;
    let mut best_state = AgentConsentState::None;

    let mut start = 0;
    while start < buf.len() {
        let mut end = start;
        while end < buf.len() && buf[end] != b'\n' {
            end += 1;
        }
        let line = &buf[start..end];
        if !line.is_empty() {
            let mut parts = [0usize; 6];
            let mut part_count = 0;
            parts[0] = 0;
            for (idx, &b) in line.iter().enumerate() {
                if b == b'|' && part_count < 5 {
                    part_count += 1;
                    parts[part_count] = idx + 1;
                }
            }
            if part_count >= 4 {
                let req_id_str = &line[parts[0]..parts[1] - 1];
                let task_id_str = &line[parts[1]..parts[2] - 1];
                let perm_str = &line[parts[3]..parts[4] - 1];
                let dec_str = &line[parts[4]..];

                if let (Some(req_id), Some(task_id), Some(perm), Some(dec)) = (
                    parse_u64_ascii(req_id_str),
                    parse_u64_ascii(task_id_str),
                    parse_u64_ascii(perm_str),
                    parse_u64_ascii(dec_str),
                ) {
                    // SensitivePermission::AgentTask = 15
                    if perm == 15 {
                        if dec == 0 {
                            return (Some(req_id), Some(task_id), AgentConsentState::Pending);
                        } else if dec == 1 || dec == 3 {
                            best_req = Some(req_id);
                            best_task = Some(task_id);
                            best_state = AgentConsentState::Granted;
                        }
                    }
                }
            }
        }
        start = end + 1;
    }

    (best_req, best_task, best_state)
}

fn parse_u64_ascii(s: &[u8]) -> Option<u64> {
    let mut val = 0u64;
    let mut has_digits = false;
    for &b in s {
        if b.is_ascii_digit() {
            val = val.checked_mul(10)?.checked_add((b - b'0') as u64)?;
            has_digits = true;
        }
    }
    if has_digits {
        Some(val)
    } else {
        None
    }
}

/// Outcome of the one keystore call this app is allowed to attempt.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KeystoreProbe {
    /// The probe has not run.
    Untested,
    /// The kernel returned a full application key.
    Derived,
    /// The kernel answered, but with an unusable short result.
    Short,
    /// The kernel refused the derivation.
    Refused,
}

impl SettingsApp {
    pub const fn new() -> Self {
        Self {
            current_section: None,
            // WHY None: nothing has been read from or written to the kernel yet,
            // so no profile may be shown as selected.
            power_profile: None,
            profile_feedback: ProfileFeedback::Unattempted,
            governor: None,
                // WHY: Unavailable/zero until the About screen's queries answer;
            // a card must never render a value that was never read.
            rtc: TelemetryState::Unavailable,
            rtc_time: [0u8; 64],
            rtc_time_len: 0,
            os_version: [0u8; 24],
            os_version_len: 0,
            // WHY: default to Unavailable so a query that never ran is never
            // rendered as if hardware had answered.
            wireless: TelemetryState::Unavailable,
            // WHY: the outcome starts as "no answer" rather than as a
            // failure, because nothing has been asked yet.
            battery_outcome: QueryOutcome::Empty,
            thermal_outcome: QueryOutcome::Empty,
            sensor_outcome: QueryOutcome::Empty,
            thermal_telemetry: ThermalTelemetry::EMPTY,
            battery_telemetry: BatteryTelemetry::EMPTY,
            sensors_open: false,
            sensor_telemetry: SensorTelemetry::EMPTY,
            owner_name: [0u8; 32],
            owner_name_len: 0,
            user_status: [0u8; 48],
            user_status_len: 0,
            app_count: None,
            storage_bytes: None,
            // WHY: the platform has not been asked yet, so the app does not
            // know what it has.
            sound: HardwareAvailability::Unknown,
            cellular: HardwareAvailability::Unknown,
            bluetooth: HardwareAvailability::Unknown,
            // WHY Unknown: the display has not been asked about yet, and
            // "not asked" is not "not there".
            display: HardwareAvailability::Unknown,
            display_caption: [0u8; 72],
            display_caption_len: 0,
            text_scale: UserTextScale::Normal,
            text_scale_write: TextScaleWrite::Unattempted,
            scroll: ScrollState::new(0, 0, 0),
            wallpaper_slot: DocumentSlot::EMPTY,
            ringtone_slot: DocumentSlot::EMPTY,
            wallpaper_dispatch: DispatchOutcome::Unattempted,
            ringtone_dispatch: DispatchOutcome::Unattempted,
            wallpaper_open: false,
            wallpaper_target: WallpaperTarget::Both,
            wallpaper_pending: None,
            wallpaper_home: None,
            wallpaper_lock: None,
            // WHY Unread rather than default: nothing has been read yet, and
            // showing the stock scene as "current" before the store has answered
            // would present an assumption as a reading.
            wallpaper_source: WallpaperSource::Unread,
            wallpaper_write: WallpaperWrite::Unattempted,
            last_intent_token: 0,
            screen_lock_open: false,
            system_update_open: false,
            system_update: SystemUpdateState::new_unavailable(),
            system_update_command_refused: false,
            screen_lock: ScreenLockFlow::new(),
            // WHY None: the account layer has not been asked yet, and "no PIN is
            // set" is a reading, not an absence of reading.
            screen_lock_reported: None,
            screen_lock_has_credential: None,
            uptime_ticks: 0,
            frame_count: 0,
            // WHY zeroed and false: no query has run, and a fabricated identity
            // or RAM figure is worse than an empty card.
            platform_arch: [0u8; 16],
            platform_arch_len: 0,
            platform_soc: [0u8; 40],
            platform_soc_len: 0,
            platform_cores: 0,
            platform_freq_mhz: 0,
            platform_version: [0u8; 16],
            platform_version_len: 0,
            platform_reported: false,
            memory_total_mb: 0,
            memory_used_mb: 0,
            memory_free_mb: 0,
            memory_reported: false,
            keystore: KeystoreProbe::Untested,
            landing_apps_line: [0u8; 32],
            landing_apps_line_len: 0,
            landing_version_line: [0u8; 48],
            landing_version_line_len: 0,
            orb_tap_frame: 0,
            pending_section: None,
            pending_section_at: 0,
            clock: [b' '; 5],
            clock_ok: false,
            agent_consent_request_id: None,
            agent_consent_task_id: None,
            agent_consent_state: AgentConsentState::None,
            companion_status: CompanionStatus::Unknown,
        }
    }

    /// Queries the kernel Permission Manager for active or pending tool consent requests.
    pub fn refresh_agent_consent(&mut self) {
        let mut buf = [0u8; 512];
        let n = std::consent_query(0, &mut buf).unwrap_or(0);
        let (req_id, task_id, state) = parse_consent_records(&buf[..n]);
        self.agent_consent_request_id = req_id;
        self.agent_consent_task_id = task_id;
        self.agent_consent_state = state;
    }

    /// Cycles companion learning mode (Off -> Explicit only -> Adaptive -> Custom) and persists over IPC.
    /// The UI state is authoritatively updated only upon receiving a `STATUS_SUCCESS` ACK from agentd.
    pub fn cycle_companion_learning_mode(&mut self) {
        let target_mode = companion_next_mode(self.companion_status);
        let prev_budget = match self.companion_status {
            CompanionStatus::Reported { budget_kb, .. } => budget_kb,
            _ => 0,
        };
        let payload = [2u8, target_mode];
        if std::ipc_send(
            interos_std::ai::SERVICE_AGENT_TASK_ID,
            interos_std::ai::MSG_TYPE_COMPANION_QUERY,
            &payload,
        )
        .is_ok()
        {
            let mut rx_buf = [0u8; 64];
            for _ in 0..10 {
                if let Ok((sender, msg_type, len)) = std::ipc::receive_any(&mut rx_buf) {
                    if let Some(status) = decode_companion_response(
                        sender,
                        msg_type,
                        &rx_buf[..len],
                        prev_budget,
                    ) {
                        self.companion_status = status;
                        if matches!(status, CompanionStatus::Reported { .. }) {
                            std::log("[SETTINGS APP] Companion learning mode updated.").ok();
                        } else {
                            std::log("[SETTINGS APP] Companion learning mode change refused by agentd.").ok();
                        }
                        return;
                    }
                    let _ = handle_appmcp_request(self, &rx_buf[..len], sender, msg_type);
                }
                std::yield_now();
            }
            self.companion_status = CompanionStatus::Unknown;
            std::log("[SETTINGS APP] Companion learning mode update timed out waiting for agentd.").ok();
        } else {
            self.companion_status = CompanionStatus::Unknown;
            std::log("[SETTINGS APP] Companion service unreachable; learning mode unchanged.").ok();
        }
    }

    /// Queries live acknowledged companion state from agentd over IPC.
    pub fn refresh_companion_state(&mut self) {
        let prev_budget = match self.companion_status {
            CompanionStatus::Reported { budget_kb, .. } => budget_kb,
            _ => 0,
        };
        let payload = [5u8];
        if std::ipc_send(
            interos_std::ai::SERVICE_AGENT_TASK_ID,
            interos_std::ai::MSG_TYPE_COMPANION_QUERY,
            &payload,
        )
        .is_ok()
        {
            let mut rx_buf = [0u8; 64];
            for _ in 0..10 {
                if let Ok((sender, msg_type, len)) = std::ipc::receive_any(&mut rx_buf) {
                    if let Some(status) = decode_companion_response(
                        sender,
                        msg_type,
                        &rx_buf[..len],
                        prev_budget,
                    ) {
                        self.companion_status = status;
                        return;
                    }
                    let _ = handle_appmcp_request(self, &rx_buf[..len], sender, msg_type);
                }
                std::yield_now();
            }
        }
        self.companion_status = CompanionStatus::Unknown;
    }

    /// Toggles or grants/revokes agent task capability based on current consent state.
    pub fn toggle_consent_or_agent_permission(&mut self) {
        self.refresh_agent_consent();
        match self.agent_consent_state {
            AgentConsentState::Pending => {
                if let Some(req_id) = self.agent_consent_request_id {
                    if std::consent_resolve(req_id, 1).is_ok() {
                        std::log("[SETTINGS APP] Consent request GRANTED by user.").ok();
                    } else {
                        std::log("[SETTINGS APP] Consent grant refused by the kernel.").ok();
                    }
                    self.refresh_agent_consent();
                }
            }
            AgentConsentState::Granted => {
                let tid = self.agent_consent_task_id.unwrap_or(0);
                if std::revoke_permission(tid, std::SensitivePermission::AgentTask).is_ok() {
                    std::log("[SETTINGS APP] Consent REVOKED by user.").ok();
                } else {
                    std::log("[SETTINGS APP] Consent revocation refused by the kernel.").ok();
                }
                self.refresh_agent_consent();
            }
            AgentConsentState::None => {}
        }
    }

    /// Reads the HAL's own platform identity and the kernel's RAM counters.
    ///
    /// WHY both are queried rather than written as literals: the About rows
    /// used to state "x86_64 Sovereign SMP" and a "RING 0" badge from
    /// compile-time strings, which is a claim about the running device that
    /// nothing had measured. The HAL query returns the target the kernel was
    /// built for and the memory syscall returns the allocator's live totals;
    /// when either refuses, the rows say so.
    pub fn refresh_platform(&mut self) {
        let mut buf = [0u8; 192];
        match std::hal_query_platform(&mut buf) {
            Ok(n) if n > 0 => {
                let body = &buf[..n];
                if let Some(k) = json_str(body, b"arch", &mut self.platform_arch) {
                    self.platform_arch_len = k;
                }
                if let Some(k) = json_str(body, b"soc", &mut self.platform_soc) {
                    self.platform_soc_len = k;
                }
                self.platform_cores = json_i64(body, b"cores").unwrap_or(0).max(0) as u32;
                self.platform_freq_mhz = json_i64(body, b"freq_mhz").unwrap_or(0).max(0) as u32;
                if let Some(k) = json_str(body, b"os_version", &mut self.platform_version) {
                    self.platform_version_len = k;
                }
                self.platform_reported = true;
                std::log("[SETTINGS APP] HAL platform identity reported.").ok();
            }
            _ => {
                self.platform_reported = false;
                std::log("[SETTINGS APP] HAL platform identity not reported.").ok();
            }
        }
        match std::memory_telemetry() {
            Ok(m) => {
                self.memory_total_mb = m.total_bytes / (1024 * 1024);
                self.memory_used_mb = m.used_bytes / (1024 * 1024);
                self.memory_free_mb = m.free_bytes / (1024 * 1024);
                self.memory_reported = true;
                std::log("[SETTINGS APP] Kernel RAM counters reported.").ok();
            }
            Err(_) => {
                self.memory_reported = false;
                std::log("[SETTINGS APP] Kernel RAM counters not reported.").ok();
            }
        }
    }

    /// Resolves the current real-time state of the Dynamic Device Vitality Orb.
    pub fn orb_state(&self) -> OrbState {
        if self.power_profile == Some(PowerProfile::Performance) || self.governor == Some(0) {
            OrbState::Ultraviolet
        } else {
            OrbState::Sapphire
        }
    }

    /// Queries and reports the real outcome of the wireless HAL query.
    pub fn refresh_wireless(&mut self) {
        let mut buf = [0u8; 128];
        // WHY: a non-empty payload was previously treated as proof that wireless
        // hardware exists. The payload carries the HAL's own station state, so
        // report what the HAL actually said instead of the presence of bytes.
        match std::wireless_query(&mut buf) {
            Ok(len) if len > 0 => {
                let body = &buf[..len];
                self.wireless = if contains_run(body, b"\"wifi_state\":\"Disabled\"") {
                    TelemetryState::Unavailable
                } else {
                    TelemetryState::Reported
                };
                std::log("[SETTINGS APP] Wireless HAL response (raw, exactly as reported by the HAL):",
                )
                .ok();
                std::log(core::str::from_utf8(body).unwrap_or("<non-utf8>")).ok();
            }
            Ok(_) => {
                self.wireless = TelemetryState::Unavailable;
                std::log("[SETTINGS APP] Wireless HAL returned an empty payload; no wireless hardware reported.",
                )
                .ok();
            }
            Err(_) => {
                // WHY: the query is gated on SystemControl, which this app does
                // not hold. Say the query was refused instead of implying a radio.
                self.wireless = TelemetryState::Unavailable;
                std::log("[SETTINGS APP] Wireless HAL query refused by the kernel; wireless state unknown.",
                )
                .ok();
            }
        }
    }

    /// Queries the battery fuel gauge and the DVFS governor and reports the
    /// real outcome of each.
    pub fn refresh_power(&mut self) {
        let mut profile = [0u8; 32];
        // WHY: this read goes through the FileSystemRead capability slot, which
        // this app holds. Report the stored value verbatim instead of echoing a
        // profile name and then asserting a DVFS governor change that never ran.
        match std::settings_get("power.profile", &mut profile) {
            Ok(n) => {
                std::log("[SETTINGS APP] Stored power.profile value:").ok();
                if let Ok(v) = core::str::from_utf8(&profile[..n]) {
                    std::log(v).ok();
                }
            }
            Err(_) => {
                std::log("[SETTINGS APP] Stored power.profile read refused by the kernel; profile unknown.",
                )
                .ok();
            }
        }

        // WHY: the observed governor must be read, not asserted. Record the id
        // the kernel actually reported so the Power detail can render it.
        match std::power_get_governor() {
            Ok(gov) => {
                self.governor = Some(gov);
                std::log(match gov {
                        0 => "[SETTINGS APP] DVFS governor as reported by the kernel: Performance.",
                        1 => "[SETTINGS APP] DVFS governor as reported by the kernel: Power Saver.",
                        2 => "[SETTINGS APP] DVFS governor as reported by the kernel: Interactive.",
                        3 => "[SETTINGS APP] DVFS governor as reported by the kernel: Schedutil.",
                        _ => "[SETTINGS APP] DVFS governor as reported by the kernel: unrecognised id.",
                    },
                )
                .ok();
            }
            Err(_) => {
                // WHY: the governor query requires SystemControl. Report the
                // refusal instead of the locally cached profile enum.
                self.governor = None;
                std::log("[SETTINGS APP] DVFS governor query refused by the kernel; governor state unknown.",
                )
                .ok();
            }
        }

        // WHY 256 bytes and not the 128 this used to pass: the kernel refuses
        // a fuel-gauge query whose buffer is shorter than `BATTERY_JSON_MAX`
        // (256, kernel/src/resource/battery.rs:37) and answers `InvalidArguments`
        // (-3) instead of the payload. So the card was showing "unavailable"
        // because the app had asked in a shape the platform would not answer,
        // and had never once seen a fuel-gauge payload at all.
        let mut buf = [0u8; 256];
        match std::battery_query(&mut buf) {
            Ok(len) if len > 0 => {
                let len = len.min(buf.len());
                let payload = &buf[..len];
                // WHY the payload is parsed instead of only logged: the fuel
                // gauge's own state of charge, voltage, temperature and capacity
                // are in here, and a card that keeps only a boolean throws away
                // the reading the platform just handed over.
                match parse_battery_payload(payload) {
                    Some(t) if t.present && t.telemetry_valid => {
                        self.battery_outcome = QueryOutcome::Reported;
                        self.battery_telemetry = t;
                    }
                    Some(_) => {
                        // The platform answered, and the answer was that no
                        // fuel gauge is bound. The zeroes in this payload are
                        // the platform's absence, not a reading.
                        self.battery_outcome = QueryOutcome::Absent;
                        self.battery_telemetry = BatteryTelemetry::EMPTY;
                    }
                    None => {
                        self.battery_outcome = QueryOutcome::Malformed;
                        self.battery_telemetry = BatteryTelemetry::EMPTY;
                    }
                }
                std::log("[SETTINGS APP] Battery fuel gauge response (raw, as reported by the service):",
                )
                .ok();
                std::log(core::str::from_utf8(payload).unwrap_or("<non-utf8>")).ok();
            }
            Ok(_) => {
                self.battery_outcome = QueryOutcome::Empty;
                self.battery_telemetry = BatteryTelemetry::EMPTY;
                std::log("[SETTINGS APP] Battery fuel gauge returned an empty payload.",
                )
                .ok();
            }
            Err(e) => {
                // WHY the status is kept: the platform says *why* it refused
                // (PermissionDenied, InvalidSlot, InvalidArguments,
                // DeviceError), and the card has to name that reason rather
                // than collapse it into "unavailable".
                self.battery_outcome = QueryOutcome::Failed(e);
                self.battery_telemetry = BatteryTelemetry::EMPTY;
                std::log("[SETTINGS APP] Battery fuel gauge query failed; the platform returned a status this app names on screen.",
                )
                .ok();
            }
        }
    }

    /// Requests a DVFS profile from the kernel and records the real outcome.
    ///
    /// WHY the result is recorded rather than assumed: `power_set_profile` is
    /// gated on the SystemControl authority this app does not hold, so the
    /// kernel can refuse. The local selection only moves on `Ok`, and the
    /// reason is rendered verbatim so the control can never claim a change
    /// that did not happen.
    pub fn apply_power_profile(&mut self, profile: PowerProfile) {
        match std::power_set_profile(profile.syscall_id()) {
            Ok(mhz) => {
                self.power_profile = Some(profile);
                self.profile_feedback = ProfileFeedback::Applied(mhz);
                std::log("[SETTINGS APP] Kernel accepted the requested DVFS profile; frequency ceiling reported.",
                )
                .ok();
            }
            Err(_) => {
                self.profile_feedback = ProfileFeedback::Refused;
                std::log("[SETTINGS APP] DVFS profile change refused by the kernel; no governor state was changed.",
                )
                .ok();
            }
        }
    }

    /// Queries multi-zone thermal sensors and IMU orientation.
    pub fn refresh_thermals_and_sensors(&mut self) {
        // WHY 256 bytes and not the 128 this used to pass: the kernel refuses
        // a thermal query whose buffer is shorter than `THERMAL_JSON_MAX`
        // (256, kernel/src/resource/thermal.rs:12) and answers `InvalidArguments`
        // (-3) instead of the payload, so the zones were never received.
        let mut t_buf = [0u8; 256];
        match std::thermal_query(&mut t_buf) {
            Ok(len) if len > 0 => {
                let len = len.min(t_buf.len());
                let payload = &t_buf[..len];
                // WHY the payload is parsed instead of only logged: the five
                // zone temperatures, the cooling state and the throttling flag
                // are in here, and a card that keeps only a boolean throws away
                // the reading the platform just handed over.
                match parse_thermal_payload(payload) {
                    Some(t) if t.present => {
                        self.thermal_outcome = QueryOutcome::Reported;
                        self.thermal_telemetry = t;
                    }
                    Some(_) => {
                        // The platform serialised an explicit absent flag:
                        // there is no zone to report.
                        self.thermal_outcome = QueryOutcome::Absent;
                        self.thermal_telemetry = ThermalTelemetry::EMPTY;
                    }
                    None => {
                        self.thermal_outcome = QueryOutcome::Malformed;
                        self.thermal_telemetry = ThermalTelemetry::EMPTY;
                    }
                }
                std::log("[SETTINGS APP] Thermal response (raw, as reported by the service):",
                )
                .ok();
                std::log(core::str::from_utf8(payload).unwrap_or("<non-utf8>")).ok();
            }
            Ok(_) => {
                self.thermal_outcome = QueryOutcome::Empty;
                self.thermal_telemetry = ThermalTelemetry::EMPTY;
                std::log("[SETTINGS APP] Thermal service returned an empty payload.",
                )
                .ok();
            }
            Err(e) => {
                // WHY the status is kept: an unbound thermal sensor reports
                // `DeviceError` (-12) and a missing authority reports
                // `PermissionDenied` (-1). Those are different facts, so the
                // card names the status the platform returned instead of
                // saying "unavailable" and leaving the user to guess.
                self.thermal_outcome = QueryOutcome::Failed(e);
                self.thermal_telemetry = ThermalTelemetry::EMPTY;
                std::log("[SETTINGS APP] Thermal service query failed; the platform returned a status this app names on screen.",
                )
                .ok();
            }
        }

        let mut s_buf = [0u8; 256];
        match std::sensor_read(&mut s_buf) {
            Ok(len) if len > 0 => {
                let len = len.min(s_buf.len());
                let payload = &s_buf[..len];
                self.sensor_telemetry = parse_sensor_payload(payload);
                // WHY: the payload says in its own `present` field whether
                // anything is bound, so the outcome follows the payload rather
                // than the mere fact that bytes arrived.
                self.sensor_outcome = if self.sensor_telemetry.is_present {
                    QueryOutcome::Reported
                } else {
                    QueryOutcome::Absent
                };
                std::log("[SETTINGS APP] Sensor response (raw, as reported by the service):",
                )
                .ok();
                std::log(core::str::from_utf8(payload).unwrap_or("<non-utf8>")).ok();
            }
            Ok(_) => {
                self.sensor_outcome = QueryOutcome::Empty;
                self.sensor_telemetry = SensorTelemetry::EMPTY;
                std::log("[SETTINGS APP] Sensor service returned an empty payload.",
                )
                .ok();
            }
            Err(e) => {
                // WHY the status is kept: the platform says *why* it refused
                // (PermissionDenied, InvalidSlot, InvalidArguments,
                // DeviceError), and the card has to name that reason.
                self.sensor_outcome = QueryOutcome::Failed(e);
                self.sensor_telemetry = SensorTelemetry::EMPTY;
                std::log("[SETTINGS APP] Sensor service query failed; the platform returned a status this app names on screen.",
                )
                .ok();
            }
        }
    }

    /// Reads dynamic owner name and status phrase from persistent settings store.
    pub fn refresh_personal(&mut self) {
        let mut buf = [0u8; 32];
        if let Ok(n) = std::settings_get("owner.name", &mut buf) {
            let n = n.min(32);
            self.owner_name[..n].copy_from_slice(&buf[..n]);
            self.owner_name_len = n;
        } else if let Ok(n) = std::settings_get("user.display_name", &mut buf) {
            let n = n.min(32);
            self.owner_name[..n].copy_from_slice(&buf[..n]);
            self.owner_name_len = n;
        } else {
            // WHY no fallback name: the store did not answer, so the app does
            // not know who the owner is. The card used to show a hard-coded
            // owner name under an "ACTIVE" badge, which asserted an identity
            // the platform never reported.
            self.owner_name_len = 0;
        }

        let mut sbuf = [0u8; 48];
        if let Ok(n) = std::settings_get("user.status", &mut sbuf) {
            let n = n.min(48);
            self.user_status[..n].copy_from_slice(&sbuf[..n]);
            self.user_status_len = n;
        } else if let Ok(n) = std::settings_get("owner.status", &mut sbuf) {
            let n = n.min(48);
            self.user_status[..n].copy_from_slice(&sbuf[..n]);
            self.user_status_len = n;
        } else {
            // WHY no fallback phrase: the store did not answer, so the app
            // does not know the account's status. The card used to show a
            // hard-coded phrase under an "ENCRYPTED" badge, which asserted
            // an encryption state no syscall had reported.
            self.user_status_len = 0;
        }
    }

    /// Queries installed application registry and VFS block storage capacity.
    pub fn refresh_apps_storage(&mut self) {
        let mut p_buf = [0u8; 4096];
        if let Ok(n) = std::package_registry(&mut p_buf) {
            let mut count = 0;
            for line in p_buf[..n].split(|b| *b == b'\n') {
                if !line.is_empty() {
                    let mut fields = line.split(|b| *b == b'|');
                    if let Some(id) = fields.next() {
                        if id == b"org.interos.launcher" || id == b"launcher"
                            || id == b"org.interos.compositor" || id == b"compositor"
                            || id == b"org.interos.init" || id == b"init" || id == b"user_init"
                            || id == b"org.interos.card_demo" || id == b"card_demo"
                        {
                            continue;
                        }
                    }
                    count += 1;
                }
            }
            // WHY the count is not floored: the registry answered, so the
            // number of packages in it is the number of packages. The count
            // used to be raised to a minimum of twelve, which reported a
            // registry of three as a registry of twelve verified packages.
            self.app_count = Some(count);
        } else {
            // WHY no fallback number: the registry did not answer, so there is
            // no count to report.
            self.app_count = None;
        }

        // Landing subtitle: the registry's own count, or the fact that it did
        // not answer. The card used to print "14 installed apps" from a literal.
        self.landing_apps_line_len = match self.app_count {
            Some(count) => {
                let n = write_decimal(count as u32, &mut self.landing_apps_line);
                push_suffix(&mut self.landing_apps_line, n, b" installed apps")
            }
            None => {
                let msg = b"App registry unavailable";
                let n = msg.len().min(self.landing_apps_line.len());
                self.landing_apps_line[..n].copy_from_slice(&msg[..n]);
                n
            }
        };

        match std::storage_query() {
            Ok(bytes) => {
                self.storage_bytes = Some(bytes);
            }
            Err(_) => {
                // WHY no fallback size: the storage query did not answer, so
                // there is no capacity to report.
                self.storage_bytes = None;
            }
        }
    }

    /// Asks the platform which hardware categories it actually has.
    ///
    /// WHY this exists: the kernel publishes one answer per category -
    /// present, emulated or absent - and a card that assumed "present" would
    /// claim hardware the platform says it does not have. The sound, cellular
    /// and Bluetooth rows used to be hard-coded claims with a green badge on
    /// them and no query behind them at all.
    pub fn refresh_display_settings(&mut self) {
        let mut buf = [0u8; 32];
        if let Ok(n) = std::settings_get("display.text_scale", &mut buf) {
            // WHY the shared parser and not this app's own chain of compares: the
            // store accepts both the digit and the word for a level, and a page
            // that understood fewer spellings than the writer produced would read
            // an existing preference as "unset" and quietly reset the rung. The
            // SDK's parser is the one the writer is defined beside.
            //
            // WHY `if let` and not `unwrap_or(Normal)`: a value this app cannot
            // read is not a level the person chose, and publishing a rung the
            // store never named would resize the page on a guess. The rung the
            // process already holds stands -- which at launch is Normal, i.e. one
            // hundred per cent, i.e. the ladder -- and the row's notice states the
            // percentage actually drawn rather than the string in the store.
            if let Some(scale) = UserTextScale::from_settings_value(&buf[..n]) {
                self.text_scale = scale;
            }
        }
        self.publish_text_scale();
    }

    /// Hands the rung the page is drawing at to the renderer, and re-stacks the
    /// page against the boxes that rung reserves.
    ///
    /// WHY a method and not a call inside the paint loop: the published cell is
    /// read once per row that derives its geometry, and a frame that asked the
    /// settings store per glyph would put a syscall inside the paint budget. The
    /// rung changes when a person changes it, which is when this is called.
    /// WHY the scroll model is refreshed here: the content height is a sum of
    /// `row_h`, and an offset clamped against the previous rung's page height
    /// would let the last row of a taller page sit below the band forever.
    fn publish_text_scale(&mut self) {
        let published = DynamicType::new(self.text_scale).publish();
        self.text_scale = published;
        self.refresh_scroll();
    }

    pub fn apply_text_scale(&mut self, scale: UserTextScale) {
        self.text_scale = scale;
        let val: &[u8] = match scale {
            UserTextScale::Compact => b"compact",
            UserTextScale::Normal => b"normal",
            UserTextScale::Large => b"large",
            UserTextScale::ExtraLarge => b"extralarge",
        };
        // WHY the outcome is kept and not dropped: the rung below is published
        // either way, so a refused write would otherwise leave the row saying
        // "APPLIED" over a choice the next launch will not have. The row's
        // badge and scope line read this field.
        self.text_scale_write = match std::settings_set("display.text_scale", val) {
            Ok(()) => TextScaleWrite::Stored,
            Err(_) => {
                std::log("[SETTINGS APP] The settings store refused the text scale write; this session keeps it.")
                    .ok();
                TextScaleWrite::Refused
            }
        };
        // WHY the publish follows the store instead of the other way round: the
        // rung is what the screen is about to draw with, and a person who picks
        // "Large" and sees nothing change has been told a lie by the control.
        // The store failing keeps the setting unpersisted for the next launch;
        // it does not keep this page at the old size.
        self.publish_text_scale();
        std::log("[SETTINGS APP] Display text scale updated.").ok();
    }

    pub fn refresh_hardware_inventory(&mut self) {
        self.sound = hardware_availability("sound");
        self.cellular = hardware_availability("cellular");
        self.bluetooth = hardware_availability("bluetooth");
        self.display = hardware_availability("display");
        self.display_caption_len = display_row_caption(&mut self.display_caption, self.display);
    }

    /// Recomputes the scroll model for the page that is on screen.
    ///
    /// WHY it is called whenever the page changes: the content height is a
    /// property of the page, and a model still carrying the previous page's
    /// height would clamp the offset against the wrong number.
    pub fn refresh_scroll(&mut self) {
        self.scroll.content_h = page_content_height(self);
        self.scroll.viewport_h = page_viewport_height();
        self.scroll.clamp();
    }

    /// Puts the page back at the top.
    ///
    /// WHY the offset is cleared and not carried over: a page the user has
    /// scrolled to the bottom of is a page they have read, and opening the
    /// same page again should start at its first row.
    pub fn reset_scroll(&mut self) {
        self.scroll.offset = 0;
        self.refresh_scroll();
    }

    /// Audits security identity and hardware keystore slots.
    pub fn audit_security(&mut self) {
        let mut key_buf = [0u8; 32];
        // WHY: raw keystore material never crosses the kernel boundary, so this
        // call is expected to be refused. Say so instead of staying silent, so a
        // missing keystore is never read as an untested one.
        match std::keystore_derive(SETTINGS_KEY_SLOT, &mut key_buf) {
            // WHY: the derivation syscall returns a byte count; any length other
            // than a full key is not a usable key, so treat it as a failure.
            Ok(32) => {
                self.keystore = KeystoreProbe::Derived;
                std::log("[SETTINGS APP] Keystore derivation succeeded for the application slot.",
                )
                .ok();
            }
            Ok(_) => {
                self.keystore = KeystoreProbe::Short;
                std::log("[SETTINGS APP] Keystore derivation returned a short result; no usable application key.",
                )
                .ok();
            }
            Err(_) => {
                self.keystore = KeystoreProbe::Refused;
                std::log("[SETTINGS APP] Keystore derivation refused by the kernel; no application key is available.",
                )
                .ok();
            }
        }
    }

    /// Reads real-time hardware clock and microkernel version metadata.
    pub fn display_about_device(&mut self) {
        let mut rtc_buf = [0u8; 64];
        // WHY: report the clock query outcome. rtc_get_time requires the
        // system-control authority, so an unlogged Err must not be read as a
        // confirmed wall-clock reading.
        match std::rtc_get_time(&mut rtc_buf) {
            Ok(len) if len > 0 => {
                // Record the reading so the System detail renders the payload
                // the platform actually returned instead of a fixed
                // "unavailable" line that ignored this successful query.
                let n = len.min(self.rtc_time.len());
                self.rtc_time[..n].copy_from_slice(&rtc_buf[..n]);
                self.rtc_time_len = n;
                self.rtc = TelemetryState::Reported;
                std::log("[SETTINGS APP] System time as reported by the platform RTC service:",
                )
                .ok();
                std::log(core::str::from_utf8(&rtc_buf[..len]).unwrap_or("<non-utf8>")).ok();
            }
            Ok(_) => {
                self.rtc_time_len = 0;
                self.rtc = TelemetryState::Unavailable;
                std::log("[SETTINGS APP] RTC service returned an empty payload; system time unknown.",
                )
                .ok();
            }
            Err(_) => {
                self.rtc_time_len = 0;
                self.rtc = TelemetryState::Unavailable;
                std::log("[SETTINGS APP] RTC query refused by the kernel; system time unknown.",
                )
                .ok();
            }
        }
        // WHY: the About card used to print a compile-time "0.8.2" literal.
        // Read the authoritative value from the settings store through
        // capability slot 3 (the FileSystemRead slot that reads power.profile);
        // when the store does not answer, the card reports that instead.
        let mut ver_buf = [0u8; 24];
        match std::settings_get("about.os_version", &mut ver_buf) {
            Ok(n) if n > 0 => {
                let n = n.min(self.os_version.len());
                self.os_version[..n].copy_from_slice(&ver_buf[..n]);
                self.os_version_len = n;
                std::log("[SETTINGS APP] about.os_version read from the settings store.").ok();
                std::log(core::str::from_utf8(&self.os_version[..n]).unwrap_or("<non-utf8>"))
                    .ok();
            }
            _ => {
                // WHY the HAL is the fallback: the settings journal lives on
                // the persistent data disk, and a boot where that disk is not
                // attached leaves the store empty. The kernel's own package
                // version is still authoritative for the running build, so the
                // card names that instead of claiming no version exists.
                if self.platform_version_len > 0 {
                    let n = self.platform_version_len.min(self.os_version.len());
                    self.os_version[..n].copy_from_slice(&self.platform_version[..n]);
                    self.os_version_len = n;
                    std::log("[SETTINGS APP] Version reported by the kernel platform query.").ok();
                } else {
                    self.os_version_len = 0;
                    std::log("[SETTINGS APP] about.os_version not reported by the settings store; version unknown.",
                    )
                    .ok();
                }
            }
        }
        // The landing card's version subtitle reads the same two sources as
        // the About row, so the grid and the detail cannot disagree.
        self.landing_version_line_len = compose_landing_version(
            &mut self.landing_version_line,
            &self.os_version[..self.os_version_len],
            &self.platform_arch[..self.platform_arch_len],
        );
        match std::cap::timer_slot().and_then(|_| std::get_ticks().ok()).ok_or(-1) {
            Ok(ticks) => {
                self.uptime_ticks = ticks;
                std::log("[SETTINGS APP] Authoritative uptime ticks read from capability slot 2.").ok();
            }
            Err(_) => {
                self.uptime_ticks = 0;
                std::log("[SETTINGS APP] Uptime ticks query refused or unavailable.").ok();
            }
        }
        std::log("[SETTINGS APP] About card refreshed from the settings store and the HAL.").ok();
        self.refresh_system_update();
    }

    /// Opens the dedicated System Update surface and refreshes OTA state.
    pub fn open_system_update(&mut self) {
        self.system_update_open = true;
        self.system_update_command_refused = false;
        self.refresh_system_update();
        std::log("[SETTINGS APP] System Update surface opened.").ok();
    }

    /// Reads the `ota.*` settings keys published by `update-agent`.
    ///
    /// When `ota.status` is absent, `SystemUpdateState` remains `Unavailable`
    /// rather than fabricating a version, slot, or progress value.
    pub fn refresh_system_update(&mut self) {
        fn read_key<'a>(key: &str, buf: &'a mut [u8; 64]) -> Option<&'a [u8]> {
            match std::settings_get(key, buf) {
                Ok(n) if n > 0 => Some(&buf[..n.min(buf.len())]),
                _ => None,
            }
        }
        let mut status_buf = [0u8; 64];
        let mut cur_buf = [0u8; 64];
        let mut active_buf = [0u8; 64];
        let mut target_buf = [0u8; 64];
        let mut avail_buf = [0u8; 64];
        let mut inst_buf = [0u8; 64];
        let mut prog_buf = [0u8; 64];
        let mut reason_buf = [0u8; 64];
        let mut rb_buf = [0u8; 64];

        let status = read_key("ota.status", &mut status_buf);
        let current_version = read_key("ota.current_version", &mut cur_buf);
        let active_slot = read_key("ota.active_slot", &mut active_buf);
        let target_slot = read_key("ota.target_slot", &mut target_buf);
        let available_version = read_key("ota.available_version", &mut avail_buf);
        let installed_version = read_key("ota.installed_version", &mut inst_buf);
        let progress = read_key("ota.progress", &mut prog_buf);
        let failure_reason = read_key("ota.failure_reason", &mut reason_buf);
        let rollback_state = read_key("ota.rollback_state", &mut rb_buf);

        self.system_update.apply_ota_settings(
            status,
            current_version,
            active_slot,
            target_slot,
            available_version,
            installed_version,
            progress,
            failure_reason,
            rollback_state,
        );
        if self.system_update.current_version_len == 0 && self.os_version_len > 0 {
            self.system_update
                .set_current_version(&self.os_version[..self.os_version_len]);
        }
    }

    /// Dispatches a `"check"` command to the guest update service.
    pub fn check_for_system_update(&mut self) {
        if !self.system_update.can_check() {
            return;
        }
        match std::settings_set("ota.command", b"check") {
            Ok(()) => {
                self.system_update_command_refused = false;
                self.refresh_system_update();
                std::log("[SETTINGS APP] Requested update check from update-agent.").ok();
            }
            Err(_) => {
                self.system_update_command_refused = true;
                self.refresh_system_update();
                std::log("[SETTINGS APP] Update check command refused by settings store.").ok();
            }
        }
    }

    /// Dispatches an `"apply"` command to install a staged/available update.
    pub fn install_system_update(&mut self) {
        if !self.system_update.can_install() {
            return;
        }
        match std::settings_set("ota.command", b"apply") {
            Ok(()) => {
                self.system_update_command_refused = false;
                self.refresh_system_update();
                std::log("[SETTINGS APP] Requested update install from update-agent.").ok();
            }
            Err(_) => {
                self.system_update_command_refused = true;
                self.refresh_system_update();
                std::log("[SETTINGS APP] Update install command refused by settings store.").ok();
            }
        }
    }

    /// Dispatches a `"confirm_trial"` command when booted into an unconfirmed trial slot.
    pub fn confirm_trial_update(&mut self) {
        if !self.system_update.can_confirm_trial() {
            return;
        }
        match std::settings_set("ota.command", b"confirm_trial") {
            Ok(()) => {
                self.system_update_command_refused = false;
                self.refresh_system_update();
                std::log("[SETTINGS APP] Requested trial confirmation from update-agent.").ok();
            }
            Err(_) => {
                self.system_update_command_refused = true;
                self.refresh_system_update();
                std::log("[SETTINGS APP] Trial confirmation command refused.").ok();
            }
        }
    }

    /// Dispatches a `"rollback"` command to revert to the alternate bootable slot.
    pub fn rollback_system_update(&mut self) {
        if !self.system_update.can_rollback() {
            return;
        }
        match std::settings_set("ota.command", b"rollback") {
            Ok(()) => {
                self.system_update_command_refused = false;
                self.refresh_system_update();
                std::log("[SETTINGS APP] Requested slot rollback from update-agent.").ok();
            }
            Err(_) => {
                self.system_update_command_refused = true;
                self.refresh_system_update();
                std::log("[SETTINGS APP] Slot rollback command refused by settings store.").ok();
            }
        }
    }


    /// Reads what the settings store holds for both surfaces.
    ///
    /// WHY this is a separate method and not part of `open_wallpapers`: the
    /// Personal detail row shows the current wallpaper, so the row has to be
    /// able to ask for the same reading the picker would. Doing it in two places
    /// would mean two readers; doing it per pixel from a painter would mean a
    /// journal read a million times a frame.
    pub fn refresh_wallpaper_values(&mut self) {
        let home = read_stored_scene(b"ui.wallpaper.home");
        let lock = read_stored_scene(b"ui.wallpaper.lock");
        match (&home, &lock) {
            (Ok(_), Ok(_)) => self.wallpaper_source = WallpaperSource::Answered,
            _ => self.wallpaper_source = WallpaperSource::Unread,
        }
        self.wallpaper_home = home.ok().flatten();
        self.wallpaper_lock = lock.ok().flatten();
        self.refresh_document_slots();
    }

    /// Asks the platform who else handles the documents in this app's slots.
    ///
    /// WHY it is a separate reading and not part of the wallpaper read: the
    /// two slots are the wallpaper and the ringtone, and the answer for one
    /// says nothing about the other.
    pub fn refresh_document_slots(&mut self) {
        self.wallpaper_slot = read_document_slot("ui.wallpaper.home.document");
        self.ringtone_slot = read_document_slot("audio.ringtone");
    }

    /// Hands the document in the wallpaper slot to the app that handles it.
    pub fn dispatch_wallpaper_document(&mut self) {
        self.wallpaper_dispatch = dispatch_document(&self.wallpaper_slot);
        match self.wallpaper_dispatch {
            DispatchOutcome::Dispatched => {
                std::log("[SETTINGS APP] The platform dispatched the wallpaper document to its handler.").ok();
            }
            DispatchOutcome::NoHandler => {
                std::log("[SETTINGS APP] No installed app declares a handler for the wallpaper document's media type; nothing was dispatched.").ok();
            }
            DispatchOutcome::Refused => {
                std::log("[SETTINGS APP] The platform refused to dispatch the wallpaper document; nothing was dispatched.").ok();
            }
            DispatchOutcome::Unattempted => {}
        }
    }

    /// Hands the document in the ringtone slot to the app that handles it.
    pub fn dispatch_ringtone_document(&mut self) {
        self.ringtone_dispatch = dispatch_document(&self.ringtone_slot);
        match self.ringtone_dispatch {
            DispatchOutcome::Dispatched => {
                std::log("[SETTINGS APP] The platform dispatched the ringtone document to its handler.").ok();
            }
            DispatchOutcome::NoHandler => {
                std::log("[SETTINGS APP] No installed app declares a handler for the ringtone document's media type; nothing was dispatched.").ok();
            }
            DispatchOutcome::Refused => {
                std::log("[SETTINGS APP] The platform refused to dispatch the ringtone document; nothing was dispatched.").ok();
            }
            DispatchOutcome::Unattempted => {}
        }
    }

    /// Opens the wallpaper picker over whatever the store currently holds.
    pub fn open_wallpapers(&mut self) {
        self.wallpaper_open = true;
        // WHY the pending selection is cleared: a preview from a previous visit
        // is not a choice the user still wants, and carrying it would make an
        // Apply write a wallpaper nobody selected this visit.
        self.wallpaper_pending = None;
        self.wallpaper_write = WallpaperWrite::Unattempted;
        self.refresh_wallpaper_values();
        std::log("[SETTINGS APP] Wallpaper picker opened; current values read from the settings store.",
        )
        .ok();
    }

    /// The scene the preview strip shows.
    ///
    /// WHY it prefers the pending selection: the preview is of what is about to
    /// be applied, so the user sees the change rather than the current state and
    /// has to infer it.
    pub fn wallpaper_preview(&self) -> &'static std::design::walls::Scene {
        self.wallpaper_pending
            .or(self.wallpaper_home)
            .or(self.wallpaper_lock)
            .unwrap_or(&std::design::walls::SCENES[0])
    }

    // --- Screen lock ---------------------------------------------------------
    //
    // Everything below drives the real account layer: `user_get_lock_state` for
    // what is set, `user_change_credential` to establish or replace a PIN, and
    // `user_clear_credential` to remove one. Nothing here writes a "PIN set" flag
    // of its own, because a flag this app keeps is not a lock the kernel enforces.

    /// Whether the account currently holds a credential.
    ///
    /// WHY this asks the account layer instead of deriving it from the lock
    /// state: `Unlocked` is what a credential-less account reports once it has
    /// been swiped past, so deriving "a PIN is set" from it would have this
    /// screen claim a lock the account never had -- on the one screen whose job
    /// is to report exactly that. `None` is a refused query, not a "no".
    pub fn screen_lock_has_pin(&self) -> bool {
        self.screen_lock_has_credential == Some(true)
    }

    /// Opens the panel and reads the account layer's answer.
    pub fn open_screen_lock(&mut self) {
        self.screen_lock_open = true;
        self.screen_lock.open();
        self.refresh_screen_lock();
    }

    /// Re-reads the lock state and the credential's existence from the account layer.
    pub fn refresh_screen_lock(&mut self) {
        let uid = std::user_get_current();
        self.screen_lock_reported = std::user_get_lock_state(uid).ok();
        self.screen_lock_has_credential = std::user_has_credential(uid).ok();
    }

    /// Clears the typed entry without erasing an active step error.
    pub fn screen_lock_reset_entry(&mut self) {
        self.screen_lock.clear_buf_preserve_error();
    }

    /// Appends one digit to the entry in progress.
    pub fn screen_lock_push(&mut self, digit: u8) {
        self.screen_lock.push(digit);
    }

    /// Deletes the last digit of the entry in progress and wipes the removed byte.
    pub fn screen_lock_pop(&mut self) {
        self.screen_lock.pop();
    }

    /// Submits the typed entry and advances the flow, calling the account layer
    /// only when a complete, confirmed credential is in hand.
    ///
    /// WHY the confirmation step exists: a PIN typed once and stored makes a slip
    /// of the finger the device's credential, and the owner then cannot unlock
    /// their own phone.
    pub fn screen_lock_submit(&mut self) {
        let uid = std::user_get_current();
        let len = self.screen_lock.len;
        if len < SL_MIN_DIGITS {
            self.screen_lock.error = SL_ERR_SHORT;
            return;
        }
        match self.screen_lock.mode {
            ScreenLockMode::EnterCurrent => {
                let mut current = self.screen_lock.buf;
                let current_len = len;
                if self.screen_lock.action == ScreenLockAction::Remove {
                    let ok = std::user_clear_credential(uid, &current[..current_len]).is_ok();
                    wipe_secret(&mut current);
                    let lockout = if ok {
                        false
                    } else {
                        std::user_get_lock_state(uid) == Ok(std::UserLockState::Lockout)
                    };
                    self.screen_lock.apply_remove_result(ok, lockout);
                    if ok {
                        std::log("[SETTINGS APP] Screen lock removed; the account layer reports it credential-less.")
                            .ok();
                    } else {
                        std::log("[SETTINGS APP:SECURITY] Credential removal refused: the current PIN did not verify.")
                            .ok();
                    }
                    self.refresh_screen_lock();
                    return;
                }
                let verified = std::user_unlock(uid, &current[..current_len]).is_ok();
                wipe_secret(&mut current);
                let lockout = if verified {
                    false
                } else {
                    std::user_get_lock_state(uid) == Ok(std::UserLockState::Lockout)
                };
                self.screen_lock.apply_current_verify_for_change(verified, lockout);
                if verified {
                    std::log("[SETTINGS APP] Current PIN verified; enter the replacement.").ok();
                } else {
                    std::log("[SETTINGS APP:SECURITY] Current PIN verification refused; enter the current PIN.")
                        .ok();
                }
                self.refresh_screen_lock();
            }
            ScreenLockMode::EnterNew => {
                self.screen_lock.stage_new_pin();
                std::log("[SETTINGS APP] New PIN recorded; confirm it.").ok();
            }
            ScreenLockMode::ConfirmNew => {
                if !self.screen_lock.check_confirm_matches() {
                    std::log("[SETTINGS APP:SECURITY] The two new-PIN entries did not match; nothing was written.")
                        .ok();
                    return;
                }
                let mut new_pin = self.screen_lock.buf;
                let mut current = self.screen_lock.current;
                let current_len = self.screen_lock.current_len;
                let old: Option<&[u8]> = if self.screen_lock.action == ScreenLockAction::Establish {
                    None
                } else {
                    Some(&current[..current_len])
                };
                let ok = std::user_change_credential(uid, &new_pin[..len], old).is_ok();
                wipe_secret(&mut new_pin);
                wipe_secret(&mut current);
                self.screen_lock.apply_change_result(ok);
                if ok {
                    std::log("[SETTINGS APP:SECURITY] Credential written and persisted by the account layer.")
                        .ok();
                } else {
                    std::log("[SETTINGS APP:SECURITY] Credential change refused by the account layer; nothing was written.")
                        .ok();
                }
                self.refresh_screen_lock();
            }
            ScreenLockMode::Idle => {
                self.screen_lock.error = SL_ERR_NONE;
            }
        }
    }

    /// Starts a flow from the overview, given the action its button represents.
    pub fn screen_lock_begin(&mut self, action: ScreenLockAction) {
        self.screen_lock.begin(action);
        std::log(match action {
            ScreenLockAction::Establish => "[SETTINGS APP] Enter a new PIN to set a screen lock.\n",
            ScreenLockAction::Change => "[SETTINGS APP] Enter the current PIN to change it.\n",
            ScreenLockAction::Remove => "[SETTINGS APP] Enter the current PIN to remove the screen lock.\n",
        })
        .ok();
    }

    /// Leaves any step in progress, returning to the overview without writing.
    pub fn screen_lock_cancel_step(&mut self) -> bool {
        if self.screen_lock.cancel_step() {
            std::log("[SETTINGS APP] Screen lock entry cancelled; nothing was written.").ok();
            true
        } else {
            false
        }
    }

    /// Writes the pending selection to the selected targets.
    ///
    /// WHY the outcome is recorded rather than assumed: `settings_set` is gated
    /// on this app's `FileSystemWrite` capability and writes through to a
    /// disk-backed journal, so a refusal is a real outcome and the picker must
    /// say so instead of showing the new wallpaper as applied.
    pub fn apply_wallpaper(&mut self) {
        let Some(scene) = self.wallpaper_pending else {
            // WHY this is refused and not defaulted: an Apply with no selection
            // has nothing to write, and writing the default instead would change
            // the user's wallpaper when they pressed a button that had no meaning.
            self.wallpaper_write = WallpaperWrite::Refused;
            std::log("[SETTINGS APP] Wallpaper Apply pressed with no pending selection; no write attempted.",
            )
            .ok();
            return;
        };
        let keys: &[&[u8]] = match self.wallpaper_target {
            WallpaperTarget::Home => &[b"ui.wallpaper.home"],
            WallpaperTarget::Lock => &[b"ui.wallpaper.lock"],
            WallpaperTarget::Both => &[b"ui.wallpaper.home", b"ui.wallpaper.lock"],
        };
        let mut ok = true;
        for key in keys {
            // WHY the value is written as the catalogue's own key: the launcher
            // resolves the stored value back through the same catalogue, so a
            // value that is not a key would make the lookup find nothing and the
            // shell would report an unknown scene.
            match std::settings_set(core::str::from_utf8(key).unwrap_or(""), scene.key) {
                Ok(()) => {}
                Err(_) => ok = false,
            }
        }
        if ok {
            self.wallpaper_write = WallpaperWrite::Applied(self.wallpaper_target);
            self.wallpaper_home = match self.wallpaper_target {
                WallpaperTarget::Lock => self.wallpaper_home,
                _ => Some(scene),
            };
            self.wallpaper_lock = match self.wallpaper_target {
                WallpaperTarget::Home => self.wallpaper_lock,
                _ => Some(scene),
            };
            self.wallpaper_pending = None;
            std::log("[SETTINGS APP] Wallpaper written to the settings store.").ok();
        } else {
            self.wallpaper_write = WallpaperWrite::Refused;
            std::log("[SETTINGS APP] The settings store refused the wallpaper write; no wallpaper was changed.",
            )
            .ok();
        }
    }

    /// Restores the bundled default wallpaper on both surfaces.
    ///
    /// WHY it writes rather than deletes: the kernel's settings store has no
    /// delete, so "reset" has to be expressed as a write of the default key. The
    /// key written is the catalogue's own default, so a fresh boot and a reset
    /// boot render the same thing.
    pub fn reset_wallpaper(&mut self) {
        let scene = &std::design::walls::SCENES[0];
        let mut ok = true;
        for key in ["ui.wallpaper.home", "ui.wallpaper.lock"] {
            if std::settings_set(key, scene.key).is_err() {
                ok = false;
            }
        }
        self.wallpaper_write = if ok {
            std::log("[SETTINGS APP] Wallpapers reset to the bundled default.")
                .ok();
            WallpaperWrite::Applied(WallpaperTarget::Both)
        } else {
            WallpaperWrite::Refused
        };
        if ok {
            self.wallpaper_home = Some(scene);
            self.wallpaper_lock = Some(scene);
            self.wallpaper_pending = None;
        }
    }

    /// Takes the intent the platform dispatched to this app, if there is one.
    ///
    /// WHY this app is the one that fills these slots: the wallpaper and the
    /// ringtone are device slots, and the package that owns a slot is the one
    /// that writes it. The gallery and the file manager ask the platform to
    /// dispatch the action; the platform finds this app because this app's
    /// manifest declares the action, and hands the document over with it.
    ///
    /// WHY the intent is polled and not pushed: a dispatch may reach an app
    /// that is already running, and the platform's answer has to be the same
    /// whether the app was just launched or has been up for a while.
    pub fn handle_pending_intent(&mut self) -> bool {
        let mut buf = [0u8; 320];
        let n = match std::content::intent_pending(&mut buf) {
            Ok(n) => n,
            Err(_) => return false,
        };
        if n == 0 {
            return false;
        }
        let Some(pending) = std::content::parse_pending(&buf[..n]) else {
            return false;
        };
        // WHY the token is remembered: the pending slot is peeked, not taken,
        // so it stays readable until another dispatch replaces it. Without
        // this the app would apply the same wallpaper or ringtone on every
        // pass for as long as the dispatch remained the newest one.
        if pending.token == self.last_intent_token {
            return false;
        }
        self.last_intent_token = pending.token;
        if pending.kind != std::content::IntentKind::Action {
            return false;
        }
        if pending.value == std::content::ACTION_SET_WALLPAPER {
            self.apply_wallpaper_intent(pending.payload, WallpaperTarget::Home);
            return true;
        }
        if pending.value == std::content::ACTION_SET_LOCK_WALLPAPER {
            self.apply_wallpaper_intent(pending.payload, WallpaperTarget::Lock);
            return true;
        }
        if pending.value == std::content::ACTION_SET_RINGTONE {
            self.apply_ringtone_intent(pending.payload);
            return true;
        }
        std::log("[SETTINGS APP] An action was dispatched that this app does not own.").ok();
        false
    }

    /// Opens the section the launcher asked for, if it asked for one.
    ///
    /// WHY this is checked on every pass and not only at startup: the platform
    /// launches an app single-instance per parent, so a launch request for an
    /// app that is already running returns the running task and the app never
    /// restarts. A section asked for by a search result would then be ignored,
    /// and the result would open the landing grid instead of the section its
    /// label names -- a destination that opens something other than what it
    /// says.
    /// Refreshes the authoritative live state backing `section` when entered.
    pub fn refresh_section(&mut self, section: Section) {
        match section {
            Section::Device => {
                self.refresh_hardware_inventory();
                self.refresh_display_settings();
                self.refresh_thermals_and_sensors();
            }
            Section::Network => {
                self.refresh_wireless();
                self.refresh_hardware_inventory();
            }
            Section::Personal => {
                self.refresh_personal();
                self.refresh_wallpaper_values();
            }
            Section::Apps => {
                self.refresh_apps_storage();
            }
            Section::Power => {
                self.refresh_power();
                self.refresh_thermals_and_sensors();
            }
            Section::Security => {
                self.refresh_screen_lock();
                self.refresh_agent_consent();
                self.refresh_companion_state();
            }
            Section::System => {
                self.refresh_platform();
                self.display_about_device();
            }
        }
    }

    pub fn open_requested_section(&mut self) -> bool {
        let Some(section) = read_section_intent() else {
            return false;
        };
        self.current_section = Some(section);
        self.refresh_section(section);
        true
    }

    /// Fills the wallpaper slot from a dispatched document.
    ///
    /// WHY the payload is looked up in the index first: the payload is either
    /// a document the platform holds or a key from the wallpaper catalogue, and
    /// the two are told apart by what the platform knows rather than by the
    /// shape of the string.
    pub fn apply_wallpaper_intent(&mut self, payload: &str, target: WallpaperTarget) {
        let mut raw = [0u8; 2048];
        let found = std::content::content_index_find_path(payload, &mut raw);
        let is_document = match found {
            Some(record) => {
                // WHY a document that is not a picture is refused: the
                // platform's decoders read still images, and a wallpaper is a
                // still picture. Writing a slot the shell cannot paint would
                // leave the user with a wallpaper that never appears.
                if !record.mime.starts_with("image/") {
                    std::log("[SETTINGS APP] The dispatched wallpaper is not an image the platform can paint; nothing was changed.")
                        .ok();
                    return;
                }
                true
            }
            None => false,
        };
        if is_document {
            if target != WallpaperTarget::Lock
                && std::settings_set("ui.wallpaper.home.document", payload.as_bytes()).is_err()
            {
                std::log("[SETTINGS APP] The settings store refused the wallpaper document write; no wallpaper was changed.")
                    .ok();
                return;
            }
            if target != WallpaperTarget::Home
                && std::settings_set("ui.wallpaper.lock.document", payload.as_bytes()).is_err()
            {
                std::log("[SETTINGS APP] The settings store refused the wallpaper document write; no wallpaper was changed.")
                    .ok();
                return;
            }
            self.wallpaper_write = WallpaperWrite::Applied(target);
            std::log("[SETTINGS APP] Wallpaper document written to the settings store.").ok();
            return;
        }
        // A catalogue key: the launcher resolves it back through the same
        // catalogue, so a key that is not in the catalogue would make the
        // shell report an unknown scene.
        let Some(scene) = std::design::walls::SCENES
            .iter()
            .find(|scene| scene.key == payload.as_bytes())
        else {
            std::log("[SETTINGS APP] The dispatched wallpaper is neither a document the platform holds nor a wallpaper key; nothing was changed.")
                .ok();
            return;
        };
        if target != WallpaperTarget::Lock
            && std::settings_set("ui.wallpaper.home", scene.key).is_err()
        {
            std::log("[SETTINGS APP] The settings store refused the wallpaper write; no wallpaper was changed.")
                .ok();
            return;
        }
        if target != WallpaperTarget::Home
            && std::settings_set("ui.wallpaper.lock", scene.key).is_err()
        {
            std::log("[SETTINGS APP] The settings store refused the wallpaper write; no wallpaper was changed.")
                .ok();
            return;
        }
        self.wallpaper_write = WallpaperWrite::Applied(target);
        self.wallpaper_home = match target {
            WallpaperTarget::Lock => self.wallpaper_home,
            _ => Some(scene),
        };
        self.wallpaper_lock = match target {
            WallpaperTarget::Home => self.wallpaper_lock,
            _ => Some(scene),
        };
        std::log("[SETTINGS APP] Wallpaper written to the settings store.").ok();
    }

    /// Fills the ringtone slot from a dispatched document.
    ///
    /// WHY the document is checked before the slot is written: a ringtone slot
    /// that names a file the platform does not hold would be a slot that
    /// points at nothing.
    pub fn apply_ringtone_intent(&mut self, payload: &str) {
        let mut raw = [0u8; 2048];
        let Some(record) = std::content::content_index_find_path(payload, &mut raw) else {
            std::log("[SETTINGS APP] The dispatched ringtone is not a document the platform holds; nothing was changed.")
                .ok();
            return;
        };
        if !record.mime.starts_with("audio/") {
            std::log("[SETTINGS APP] The dispatched ringtone is not an audio document; nothing was changed.")
                .ok();
            return;
        }
        if std::settings_set("audio.ringtone", payload.as_bytes()).is_err() {
            std::log("[SETTINGS APP] The settings store refused the ringtone write; the ringtone was not changed.")
                .ok();
            return;
        }
        std::log("[SETTINGS APP] Ringtone written to the settings store.").ok();
    }

}

// -----------------------------------------------------------------------------
// Visual Design Tokens (canonical light System Space palette)
// -----------------------------------------------------------------------------
// WHY every colour below is a `design::color` token: the design doc's palette and
// the SDK's token set are the same set of values, so an app that reaches for a
// literal has already left the system. The two inks this app used to derive for
// itself — the home-indicator grey and the wallpaper name plate's pair — are now
// either a token outright or a token with an alpha channel, so the palette is
// the only source of colour on any surface.


/// The home-indicator pill.
///
/// WHY secondary ink rather than a grey of its own: this used to be `0xFFC4C3BD`,
/// a value that existed nowhere in the design system. The reference `GestureBar`
/// component is a neutral dash, so the palette's own secondary ink is the answer
/// the system already gives.

/// Opacity of the translucent name plate over the wallpaper preview.
const PLATE_ALPHA: u32 = 0xCC;

/// Replaces a token colour's alpha channel.
///
/// WHY this exists: the name plate over a wallpaper has to be translucent, and
/// the only two inks that work on a plate whose polarity flips with the scene
/// under it are the palette's own light and dark text. Building them from
/// `design::color` keeps the plate inside the palette; the alpha belongs to the
/// plate rather than to the ink, so it is passed in instead of baked into a
/// literal pair.
#[allow(dead_code)]
#[inline]
const fn with_alpha(color: u32, alpha: u32) -> u32 {
    (color & 0x00FF_FFFF) | (alpha << 24)
}

/// Blends `fg` over `bg` with `alpha` (0..=255) and forces the result to 100% opaque (alpha = 0xFF).
#[inline]
fn blend_over(fg: u32, bg: u32, alpha: u32) -> u32 {
    let a = alpha.min(255);
    let inv_a = 255 - a;
    let r = (((fg >> 16) & 0xFF) * a + ((bg >> 16) & 0xFF) * inv_a) / 255;
    let g = (((fg >> 8) & 0xFF) * a + ((bg >> 8) & 0xFF) * inv_a) / 255;
    let b = ((fg & 0xFF) * a + (bg & 0xFF) * inv_a) / 255;
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

// -----------------------------------------------------------------------------
// Typography: the rungs this app draws with
// -----------------------------------------------------------------------------
// WHY these are rungs and not sizes: the outline face draws a run at whatever
// cap height the platform's ladder names, so a size written here is a role, and
// the role's pixels come from `font::cap_for_scale`. The bitmap face the guest
// used to fall back on rasterised a 16x24 cell at INTEGER scales only -- 24,
// 48, 72 -- and against the design document's roles that left caption, body, H1
// and H2 all recorded here as NOT EXPRESSIBLE. That is no longer true: the
// ladder's rungs are 15, 20, 26, 34, 44 and 56 pixel caps, which cover the
// document's caption, body, section, title, heading and display roles.
//
// What the doc names for a flat screen is the reason the ladder has a rung
// below the body: a title and a caption one pixel apart read as one size, so
// hierarchy is built from spacing, weight and ink as well as from the rung. A
// screen title is TYPE_DISPLAY, a row or card title is TYPE_H3 bold in primary
// ink, and the line supporting it is TYPE_CAPTION regular in secondary ink --
// a 15px cap under a 20px one, so a stacked pair reads as two ranks rather
// than as one size drawn in two weights.

/// The rung a list row's label, a category card's title and a button's label
/// are drawn at: the platform's body rung.
const TYPE_H3: usize = 2;
/// The rung a screen's own title is drawn at: the platform's section rung.
const TYPE_DISPLAY: usize = 3;
/// The rung a title's supporting line is drawn at: the platform's caption
/// rung. WHY it is a rung of its own rather than `TYPE_H3` in a lighter ink:
/// two roles at one rung are what makes a card read as a block of same-sized
/// text, and the ladder already names a caption size below body.
const TYPE_CAPTION: usize = 1;
/// One line box at the H3 rung: the face's own box at that rung, so a row can
/// never reserve less than the run drawn in it.
const LINE_H: usize = std::design::font::line_height(TYPE_H3);
/// One line box at the caption rung. WHY the pair needs two boxes rather than
/// one: a stacked title and caption advance by the title's box and are closed
/// off by the caption's, so a layout that only knows `LINE_H` either reserves
/// nine rows more than the caption can ink -- every card that carries one
/// grows by that much -- or, if the ladder ever inverts, clips it.
const CAPTION_LINE_H: usize = std::design::font::line_height(TYPE_CAPTION);

// WHY these gates: the caption only earns its name by sitting strictly below
// the label rung it supports, and both boxes are derived from `line_height`
// rather than written down, so a change to the face moves the layout with it
// instead of leaving a caption clipped by its own row.
const _: () = assert!(TYPE_CAPTION < TYPE_H3 && TYPE_H3 < TYPE_DISPLAY);
const _: () = assert!(
    std::design::font::cap_for_scale(TYPE_CAPTION) < std::design::font::cap_for_scale(TYPE_H3)
);
const _: () = assert!(CAPTION_LINE_H == std::design::font::line_height(TYPE_CAPTION));
const _: () = assert!(CAPTION_LINE_H < LINE_H);

// -----------------------------------------------------------------------------
// The row boxes, at the text-size level the person chose
// -----------------------------------------------------------------------------

// -----------------------------------------------------------------------------
// The same sums, at a written-down level: what the compile-time gates measure
// -----------------------------------------------------------------------------

/// WHY these derivations exist beside [`RowBoxes`] rather than only inside it:
/// `RowBoxes` reads the published cell at run time, and no
/// `const _: () = assert!(...)` can read a cell a person's setting writes after
/// the binary is built -- a layout gate that could only ever see the default
/// level would not be a gate on the levels the setting actually has. The
/// published helpers are this same arithmetic (`line_height_user(s)` *is*
/// `line_height_for_user_scale(s, user_text_scale())`), so each row's painted
/// box and the number a gate checks below are one function of a level rather
/// than two derivations that happen to agree today.
///
/// The platform's rung is [`PLATFORM_LEVEL`], and [`RowBoxes::platform`] answers
/// these functions at it -- which is what makes "adopting the published helpers
/// changed no pixel" a compile-time fact instead of a promise.
/// The ladder's own level: one hundred per cent, what a surface built from
/// [`RowBoxes::platform`] draws and what a person who never touched the setting
/// is left with.
const PLATFORM_LEVEL: u8 = std::design::font::TEXT_SCALE_NORMAL;
/// The largest level the setting can hold: the rung every gate below is measured
/// at too, because a row that only fits at one hundred per cent does not fit the
/// setting at all.
const EXTRA_LARGE_LEVEL: u8 = std::design::font::TEXT_SCALE_EXTRA_LARGE;

/// The line box rung `scale` reserves at `level`.
const fn line_at(scale: usize, level: u8) -> usize {
    std::design::font::line_height_for_user_scale(scale, level)
}

/// The cap height a run at `scale` is inked at on `level` -- the same arithmetic
/// [`std::design::font::cap_for_scale_user`] performs at the cached level.
const fn cap_at(scale: usize, level: u8) -> u32 {
    std::design::font::cap_for_user_scale(scale, level)
}

/// The em a run at `scale` is rasterised at on `level`.
const fn em_at(scale: usize, level: u8) -> u32 {
    std::design::font::em_for_user_scale(scale, level)
}

/// The row's title rung's line box at `level`.
const fn title_at(level: u8) -> usize {
    line_at(TYPE_H3, level)
}

/// The row's caption rung's line box at `level`.
const fn caption_at(level: u8) -> usize {
    line_at(TYPE_CAPTION, level)
}

/// A row's caption offset at `level`: the whole title box and a step below the
/// pad the title starts at -- the sum `ROW_CAP_DY` states at the platform's rung.
const fn cap_dy_at(level: u8) -> usize {
    ROW_TITLE_DY + title_at(level) + ROW_LINE_GAP
}

/// A row's second caption offset at `level`: the whole caption box and a step
/// below the first, the sum `ROW_CAP2_DY` states.
const fn cap2_dy_at(level: u8) -> usize {
    cap_dy_at(level) + caption_at(level) + ROW_LINE_GAP
}

/// A single-line row's height at `level`.
const fn row_h_at(level: u8) -> usize {
    cap_dy_at(level) + caption_at(level) + ROW_PAD_V
}

/// A two-caption-line row's height at `level`.
const fn tall_alt_at(level: u8) -> usize {
    cap2_dy_at(level) + caption_at(level) + ROW_PAD_V
}

/// A selector's offset from its row's top edge at `level`.
const fn seg_dy_at(level: u8) -> usize {
    cap_dy_at(level) + caption_at(level) + ROW_CONTROL_GAP
}

/// A selector's feedback-line offset at `level`. The segment itself is a touch
/// target, so its height is the rung's one number that does not follow.
const fn seg_feedback_dy_at(level: u8) -> usize {
    seg_dy_at(level) + SEG_H + CARD_GAP
}

/// The row carrying a selector and its feedback line, at `level`.
const fn tall_at(level: u8) -> usize {
    seg_feedback_dy_at(level) + title_at(level) + ROW_PAD_V
}

/// A badge plate's height at `level`: the grid step or the title's box, the
/// larger, which is the rule `BADGE_H` states at the platform's rung.
const fn badge_h_at(level: u8) -> usize {
    let body = title_at(level);
    if std::design::spacing::GRID_32 >= body {
        std::design::spacing::GRID_32
    } else {
        body
    }
}

/// A badge's top edge inside a row at `level`, centred on the caption's box.
const fn badge_dy_at(level: u8) -> usize {
    let plate = badge_h_at(level);
    let box_h = caption_at(level);
    if plate >= box_h {
        cap_dy_at(level) - (plate - box_h) / 2
    } else {
        cap_dy_at(level) + (box_h - plate) / 2
    }
}

/// A document-handler row's height at `level`.
const fn handler_h_at(level: u8) -> usize {
    ROW.pad * 2 + title_at(level) + caption_at(level)
}

/// A handler row's badge top edge at `level`.
const fn handler_badge_dy_at(level: u8) -> usize {
    let plate = badge_h_at(level);
    let box_h = caption_at(level);
    ROW.pad + title_at(level) - if plate >= box_h { (plate - box_h) / 2 } else { 0 }
}

// WHAT THIS BLOCK GATES, in two halves.
//
// Half one: at the platform's level every derived number equals the constant
// this app drew before the setting could be read at all. Any one of these
// failing means a page that never asked for a text size was resized by the code
// that reads one, which is the opposite of what the published helpers promise.
const _: () = assert!(line_at(TYPE_H3, PLATFORM_LEVEL) == LINE_H);
const _: () = assert!(line_at(TYPE_CAPTION, PLATFORM_LEVEL) == CAPTION_LINE_H);
const _: () = assert!(cap_dy_at(PLATFORM_LEVEL) == ROW_CAP_DY);
const _: () = assert!(cap2_dy_at(PLATFORM_LEVEL) == ROW_CAP2_DY);
const _: () = assert!(row_h_at(PLATFORM_LEVEL) == ROW_H);
const _: () = assert!(tall_alt_at(PLATFORM_LEVEL) == ROW_TALL_ALT);
const _: () = assert!(seg_dy_at(PLATFORM_LEVEL) == SEG_DY);
const _: () = assert!(seg_feedback_dy_at(PLATFORM_LEVEL) == SEG_FEEDBACK_DY);
const _: () = assert!(tall_at(PLATFORM_LEVEL) == ROW_TALL);
const _: () = assert!(badge_h_at(PLATFORM_LEVEL) == BADGE_H);
const _: () = assert!(badge_dy_at(PLATFORM_LEVEL) == BADGE_DY);
const _: () = assert!(handler_h_at(PLATFORM_LEVEL) == HANDLER_ROW_H);
const _: () = assert!(handler_badge_dy_at(PLATFORM_LEVEL) == HANDLER_BADGE_DY);
// Half two: the setting really does move the box it scales. A row whose ink grew
// while its height stayed would clip, and a row whose height grew while its ink
// stayed is a page that got taller to say nothing -- either way the notice's
// percentage would be a number the pixels do not back up.
const _: () = assert!(row_h_at(EXTRA_LARGE_LEVEL) > ROW_H);
const _: () = assert!(title_at(EXTRA_LARGE_LEVEL) > LINE_H);
const _: () = assert!(caption_at(EXTRA_LARGE_LEVEL) > CAPTION_LINE_H);
const _: () = assert!(row_h_at(std::design::font::TEXT_SCALE_LARGE) > ROW_H);

/// WHAT THIS GATES: at every level the setting can hold, no band starts inside
/// the band above it and no row stops reserving the whole of a band it paints.
///
/// WHY a loop over the four levels and not three asserts at the platform rung:
/// the asserts the constants carry can only ever see one hundred per cent, and a
/// text-size setting is precisely the case where the level changes. A caption
/// that clears its title at 100% and rides into it at 150% is the defect this
/// app has had to be asked to fix repeatedly, and the platform rung cannot show
/// it. The bands are compared against the boxes the rungs actually reserve, so a
/// rung whose line box grew and whose step did not is caught here, at compile
/// time, and not on a screen.
const fn bands_clear_at_every_level() -> bool {
    let mut level = 0u8;
    while level <= EXTRA_LARGE_LEVEL {
        // A caption starts only once the title's whole box is behind it.
        if ROW_TITLE_DY + title_at(level) > cap_dy_at(level) {
            return false;
        }
        // A second caption starts only once the first's whole box is behind it.
        if cap_dy_at(level) + caption_at(level) > cap2_dy_at(level) {
            return false;
        }
        // A row reserves the whole of every band it paints, and the pad below.
        if cap_dy_at(level) + caption_at(level) > row_h_at(level) {
            return false;
        }
        if cap2_dy_at(level) + caption_at(level) > tall_alt_at(level) {
            return false;
        }
        // A badge plate stays inside the row that carries it, and does not rise
        // into the title band it is not centred on.
        if badge_dy_at(level) + badge_h_at(level) > row_h_at(level) {
            return false;
        }
        if badge_dy_at(level) < ROW_TITLE_DY + title_at(level) {
            return false;
        }
        // A selector and its feedback line stay inside the row that carries them,
        // and the feedback line starts below the segment rather than on it.
        if seg_dy_at(level) + SEG_H > seg_feedback_dy_at(level) {
            return false;
        }
        if seg_feedback_dy_at(level) + title_at(level) > tall_at(level) {
            return false;
        }
        // A document-handler row holds its two bands and its plate.
        if ROW.pad + title_at(level) + caption_at(level) > handler_h_at(level) {
            return false;
        }
        if handler_badge_dy_at(level) + badge_h_at(level) > handler_h_at(level) {
            return false;
        }
        level += 1;
    }
    true
}
const _: () = assert!(bands_clear_at_every_level());

/// The line boxes a row lays its title, its caption and its badge out with.
///
/// WHY a value and not the two constants just above them: the constants are the
/// ladder at the platform's own level, and a layout built only from constants
/// cannot follow a setting a person changes after the binary is compiled. The
/// row heights in this app are derived -- `ROW_H` is pads, a title box, a step
/// and a caption box -- so the derivation is what has to be asked at the
/// published rung. A row that took its *ink* from the published rung and kept
/// its *box* from the constant would clip the descenders of the very run it
/// enlarged, which is the defect every rung raise in this app's history has had
/// to be followed by; this type is the one place a row asks "what box does this
/// rung reserve here" and gets the answer from the same rung the ink is drawn
/// at. Ink and box therefore move together or not at all.
///
/// WHY two constructors: `user()` is for a surface whose geometry is a stack of
/// derived row boxes -- the detail pages, which scroll, so a taller row is a
/// taller page rather than an overflow. `platform()` is for a surface whose
/// canvas is fixed by something other than its text: the landing grid, which
/// has nothing to scroll and would run off the panel, and the wallpaper,
/// screen-lock and Sensors & Diagnostics cards, whose controls sit at
/// touch-target heights a type rung must not move. A surface built from
/// `platform()` keeps the ladder's boxes and therefore, since the ink follows
/// the box, the ladder's ink.
///
/// WHY every method is one of the const derivations above, asked at
/// [`RowBoxes::level`]: the gate that proves a row still reserves the whole of
/// the band it paints has to see the same arithmetic the painter sees, and a
/// level is the only thing that differs between the two rungs.
#[derive(Clone, Copy)]
struct RowBoxes {
    /// Whether these boxes follow the published text-size level.
    u: bool,
}

impl RowBoxes {
    /// The boxes of a surface that follows the person's text-size setting.
    #[inline]
    const fn user() -> Self {
        Self { u: true }
    }

    /// The boxes of a surface that keeps the platform's ladder.
    #[inline]
    const fn platform() -> Self {
        Self { u: false }
    }

    /// The level these boxes are drawn at.
    ///
    /// WHY this is the one place the published cell is read: a surface either
    /// follows the person's setting, in which case its boxes and its ink come
    /// from the rung it published, or it keeps the platform's ladder, in which
    /// case its level is [`PLATFORM_LEVEL`] and every number below is the
    /// constant it was before this type existed. A row cannot take a scaled
    /// title and an unscaled caption, because there is only one place a level
    /// enters and one sum each box is made of.
    #[inline]
    fn level(&self) -> u8 {
        if self.u {
            std::design::font::user_text_scale()
        } else {
            PLATFORM_LEVEL
        }
    }

    /// The row's title line box (the body rung).
    ///
    /// WHY this is the rung's box and not a number the row remembers: the badge
    /// plate centres its glyph run on it and a handler row puts its caption under
    /// it, so a plate that grew with the type and a caption that did not are the
    /// same clipped-text defect the gates above are written against.
    #[inline]
    fn title(&self) -> usize {
        title_at(self.level())
    }

    /// A row's upper pad: whitespace, not type, so the rung does not move it.
    ///
    /// WHY the named offset and not the pad it is defined from: `ROW_TITLE_DY` is
    /// the number the first band of every row starts at, and the sums below are
    /// the same sums that constant is defined by -- so the row's painted bands
    /// and the offsets the gates above clear against one another are one chain,
    /// not two that happen to agree.
    #[inline]
    fn title_dy(&self) -> usize {
        ROW_TITLE_DY
    }

    /// Caption offset from a row's top edge: the same advance rule as
    /// `ROW_CAP_DY`, at this surface's rung.
    #[inline]
    fn cap_dy(&self) -> usize {
        cap_dy_at(self.level())
    }

    /// Second caption line's offset, at this surface's rung.
    #[inline]
    fn cap2_dy(&self) -> usize {
        cap2_dy_at(self.level())
    }

    /// A single-line row's height at this surface's rung.
    #[inline]
    fn h(&self) -> usize {
        row_h_at(self.level())
    }

    /// A two-caption-line row's height at this surface's rung.
    #[inline]
    fn tall_alt(&self) -> usize {
        tall_alt_at(self.level())
    }

    /// A selector's offset from its row's top edge, at this surface's rung.
    #[inline]
    fn seg_dy(&self) -> usize {
        seg_dy_at(self.level())
    }

    /// A selector's feedback line: below the segment itself, whose height is a
    /// touch target and therefore does not follow the rung.
    #[inline]
    fn seg_feedback_dy(&self) -> usize {
        seg_feedback_dy_at(self.level())
    }

    /// The row that carries a selector and its feedback line.
    #[inline]
    fn tall(&self) -> usize {
        tall_at(self.level())
    }

    /// A badge plate's height: the grid step or the title's box, whichever is
    /// larger -- the rule `BADGE_H` states at the platform's rung.
    #[inline]
    fn badge_h(&self) -> usize {
        badge_h_at(self.level())
    }

    /// A badge's top edge inside a row, centred on the caption's box.
    #[inline]
    fn badge_dy(&self) -> usize {
        badge_dy_at(self.level())
    }

    /// A document-handler row's height: the platform's list-row padding around
    /// two line boxes, at this surface's rung.
    #[inline]
    fn handler_h(&self) -> usize {
        handler_h_at(self.level())
    }

    /// A handler row's badge, centred on its caption line the same way.
    #[inline]
    fn handler_badge_dy(&self) -> usize {
        handler_badge_dy_at(self.level())
    }

    /// The advance a run takes in a row laid out with these boxes.
    #[inline]
    fn w(&self, text: &[u8], scale: usize, bold: bool) -> usize {
        run_w_at(text, scale, bold, self.level())
    }

    /// Paints a run inside the line box these boxes reserve for it.
    ///
    /// WHY the painter is a method of the boxes rather than a free function
    /// with a flag: the band a run may ink inside and the size the run is
    /// inked at are one decision, and a call site that took the box from this
    /// type and the ink from the ladder is the bug this type exists to make
    /// unrepresentable. Every run drawn in a row built from these boxes goes
    /// through here.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn ink(
        &self,
        x: usize,
        y: usize,
        x0: usize,
        y0: usize,
        scale: usize,
        text: &[u8],
        max_w: usize,
        color: u32,
        bg: u32,
        bold: bool,
    ) -> Option<u32> {
        run_ink_at(x, y, x0, y0, scale, text, max_w, color, bg, bold, self.level())
    }
}

// -----------------------------------------------------------------------------
// Layout constants (spacing, radius and touch targets from the SDK tokens)
// -----------------------------------------------------------------------------

/// Screen margin: the design doc's "typical screen margin 20-24 px", taken from
/// the SDK's own content padding so the app and the system agree on one number.
const MARGIN: usize = std::design::spacing::GRID_24;

/// Gap between stacked cards, and the gutter of a two-up action row.
const CARD_GAP: usize = std::design::spacing::GRID_16;

/// Standard card radius: the doc's "standard cards 16-20 px" rung, which is the
/// SDK's `radius::CARD` token. WHY one radius for every card on every surface: a
/// card is a component, and a component has one shape.
/// The platform's card treatment, at the elevation the app's cards sit at.
///
/// WHY the app's cards are the platform's cards: a card that invents its own
/// fill and its own hairline is a card a third-party app cannot match, and
/// the platform already says what a card looks like. The resting elevation is
/// the one a card on the settings page sits at: the surface one step above
/// the page, with a hairline around it.
const CARD: components::CardStyle =
    components::card_style(&THEME, components::Elevation::Resting);

/// The card's hairline, or the card's own fill when the card has no hairline.
const CARD_BORDER: u32 = match CARD.border {
    Some(c) => c,
    None => CARD.fill,
};

const CARD_R: usize = CARD.radius;

/// The platform's list-row treatment, at the state the document-handler rows
/// use.
///
/// WHY the app's document rows are the platform's list rows: a row that
/// invents its own fill, its own divider and its own padding is a row a
/// third-party app cannot match, and the platform already says what a list
/// row looks like.
const ROW: components::ListRowStyle = components::list_row_style(&THEME, false);

/// Height of a document-handler row: the list row's own padding above and
/// below its title's box and its caption's box.
///
/// WHY two different boxes: the row's second line is a caption, so the row
/// closes at the caption's box; the title's box is only the distance between
/// the two baselines.
const HANDLER_ROW_H: usize = ROW.pad * 2 + LINE_H + CAPTION_LINE_H;
/// A badge's top edge on a handler row's caption line: centred on that line's
/// own box, the same way `BADGE_DY` centres one inside a row card. WHY it is
/// not simply the caption's top: the plate is the grid step or the body box
/// whichever is larger and so overhangs the shorter caption box, and the row
/// clips its content -- an uncentred plate lost its bottom pixel to the
/// divider the row draws between itself and the next.
const HANDLER_BADGE_DY: usize =
    ROW.pad + LINE_H - if BADGE_H >= CAPTION_LINE_H { (BADGE_H - CAPTION_LINE_H) / 2 } else { 0 };
/// WHY the gate: the plate is taller than the caption box it is centred on, so
/// it is the row's lowest ink and the one that would reach the divider the
/// next row draws at its own top edge.
const _: () = assert!(HANDLER_BADGE_DY + BADGE_H <= HANDLER_ROW_H);

/// The resting edge of a Settings control: the outline of an inactive segment,
/// a keypad key, an empty entry dot, a gallery thumbnail, a secondary pill and
/// the hairline rule under a card header.
///
/// WHY it is not `Theme::border` / `outline_variant` (#E5E5E5): that is the
/// colour the platform uses for a card hairline, and measured with WCAG 2.1
/// relative luminance against the surfaces Settings actually paints on it is
/// 1.08:1 on `surface_container_high` (#EFEEE9), 1.21:1 on the page
/// (`surface` #FAFAFA) and 1.26:1 on a card (`surface_container` #FFFFFF). A
/// control edge is non-text UI, so the repo floor is 3:1 and a divider floor
/// is 1.3:1: neither is met, so a band that should read as an object reads as
/// flat. `Theme::muted` (#6B6B6B) is the same theme's own ink role and measures
/// 4.59:1 / 5.11:1 / 5.33:1 on those three surfaces, clearing every floor,
/// while still sitting 3.72:1 below `Theme::primary` (#0A0A0A) so a resting
/// edge stays visibly quieter than a selected one.
const VISIBLE_HAIRLINE: u32 = THEME.muted;

/// Ink for a positive-status word ("Online", "Charging", "Optimal", the green
/// availability badge).
///
/// WHY it is not `Theme::success` (#22C55E): a status word is text, so its
/// floor is 4.5:1, and #22C55E measures 1.96:1 on `surface_container_high`,
/// 2.28:1 on a card and 2.18:1 on the page - invisible as glyphs. The theme
/// already ships the readable half of that pair, `Theme::on_success_container`
/// (#15803D), which measures 5.02:1 on a card and 4.81:1 on the page.
const SUCCESS_LABEL: u32 = THEME.on_success_container;

/// Control radius: the doc's "controls/keypad 12-14 px" rung. Used by the back
/// control, every segmented-control segment, every keypad key and the inner rim
/// of the action pills.
const CONTROL_R: usize = std::design::radius::CONTROL;

/// Image radius: the doc's "small/image 8 px" rung, used by the gallery
/// thumbnails and the entry dots.
const IMAGE_R: usize = std::design::radius::SMALL;

/// The content column, shared by every screen: the landing grid, the detail rows
/// and both full-screen panels all start 24px in from each edge.
///
/// WHY one column: the detail rows, the wallpaper panel and the screen-lock panel
/// each used to declare their own 24/672 pair, so nothing forced them to agree
/// and a panel that drifted would misalign against the screen it covers.
const CONTENT_X: usize = MARGIN;
const CONTENT_W: usize = W - 2 * MARGIN;

/// Shared header geometry: a 48x48 back control at the top-left of every screen
/// with the screen's title on the same line to its right.
const BACK_X: usize = CONTENT_X;
#[allow(dead_code)]
const BACK_Y: usize = MARGIN;
const BACK_S: usize = std::design::touch::PREFERRED_TARGET;
#[allow(dead_code)]
const BACK_R: usize = CONTROL_R;
/// X of the header's text: one 16px step right of the back control.
const HEADER_X: usize = BACK_X + BACK_S + std::design::spacing::GRID_16;
/// Y of the header's title.
///
/// WHY the content boundary and not a grid step: the status band owns every
/// row above `viewport::STATUS_BAR_HEIGHT`, and the app's content boundary is
/// `viewport::HEADER_TOP`. A title authored at `GRID_32` (32) reserves a
/// scale-three box whose cap crown sits eleven rows below the box top, so the
/// crown (row 43) landed inside the band (rows under 48) and the band painted
/// over it. The platform's back control is authored at this same boundary, so
/// placing the title here both clears the band and lines the word up with its
/// own button.
const HEADER_Y: usize = std::design::viewport::HEADER_TOP;
/// WHY the gate: the title's whole scale-three box has to sit on the content
/// side of the band the shell paints over, so the box top itself clears it.
const _: () = assert!(HEADER_Y >= std::design::viewport::STATUS_BAR_HEIGHT);
/// Y of a panel header's subtitle: one 8px step below the title's line box.
const HEADER_SUB_Y: usize = HEADER_Y + std::design::font::line_height(TYPE_DISPLAY) + std::design::spacing::GRID_8;
/// The header rule: a hairline closing the header block, one 16px step below the
/// title's line box.
const DIVIDER_Y: usize = HEADER_Y + std::design::font::line_height(TYPE_DISPLAY) + std::design::spacing::GRID_16;
/// Top of the first content element on any screen: one 32px step below the rule.
/// Every surface's body begins on this line.
const DETAIL_TOP: usize = DIVIDER_Y + std::design::spacing::GRID_32;

/// Landing grid geometry: two columns of cards with a 16px gutter.
const GRID_X: usize = CONTENT_X;
/// Padding of a landing card, which is also its horizontal padding, so the icon,
/// the title and the subtitle all sit on the same 24px inset.
const CARD_PAD: usize = MARGIN;
/// Centre of a landing card's icon: one 24px line box plus a 20px step in from
/// the card's left padding.
const CARD_ICON_CX: usize = CARD_PAD + std::design::spacing::GRID_20;
/// X of a landing card's text column: half an icon-box and one 24px step right of
/// the icon's centre.
const CARD_TEXT_X: usize = CARD_ICON_CX + LINE_H / 2 + std::design::spacing::GRID_24;
/// Width available to a landing card's text.
#[allow(dead_code)]
const CARD_TEXT_W: usize = CARD_W - CARD_TEXT_X - CARD_PAD;
/// Column width of the two-up grid.
const CARD_W: usize = (CONTENT_W - GRID_GAP) / 2;
/// Y step between a card's title line and its first caption line.
const CARD_LINE_GAP: usize = std::design::spacing::GRID_16;
/// Dynamic Device Vitality Orb geometry: centered as the iconic hero beacon
const ORB_CX: usize = 360;
const ORB_CY: usize = 166;
const ORB_R: usize = 48;
const HALO_R: usize = 78;
/// Frames the tap ripple takes to travel from the core edge to the halo edge.
const ORB_RIPPLE_FRAMES: u32 = 24;
/// How long the landing stays up after an orb press so the ripple is seen.
const ORB_OPEN_DELAY_MS: u64 = 260;

/// The air the landing keeps between the orb's halo and the screen title.
const ORB_TITLE_GAP: usize = std::design::spacing::GRID_20;
/// The first row of the band the screen title owns.
///
/// WHY derived from the orb and not remembered beside it: the orb is inked
/// inside a disc of `HALO_R` about `ORB_CY`, and this used to be a literal 264
/// that nothing tied to that disc, while `landing_pixel` asked the orb before
/// it asked the title. The two bands did not meet at these numbers, but the
/// day one of them moved the orb would have painted over the title's caps --
/// the decoration answering for the word it was drawn on top of. Deriving the
/// row from the halo's own foot makes the title follow the orb it sits under,
/// and the gate after it is what refuses a halo that grows into the title.
const IDENTITY_TITLE_Y: usize = ORB_CY + HALO_R + ORB_TITLE_GAP;
/// WHY the gate: the sentence above is only a promise while the build checks
/// it. This is the property the defect broke -- the orb's band ending at the
/// row the title's band begins -- stated where both numbers are visible.
const _: () = assert!(ORB_CY + HALO_R <= IDENTITY_TITLE_Y);
/// WHY the title's own band is gated against the grid too: the landing does
/// not scroll, so the title, the halo and four card rows have to share these
/// rows by construction and not by the accident of today's rung.
const _: () = assert!(
    IDENTITY_TITLE_Y + std::design::font::line_height(TYPE_DISPLAY) <= GRID_Y
);
#[allow(dead_code)]
const IDENTITY_SUB_Y: usize = 296;

/// Landing card height: the card's own vertical rhythm — one 24px pad, the
/// title's line box, the 16px step, both caption line boxes, and the pad
/// again. WHY derived rather than a round number: the subtitle is a real
/// caption run now, and a card that reserves less than its text needs clips
/// the second line at the bottom edge; reserving the title's box for the
/// caption instead leaves nine rows of dead band above the card's lower pad.
const CARD_H: usize = CARD_PAD * 2 + LINE_H + CARD_LINE_GAP + CAPTION_LINE_H * 2;
/// WHY the gate: the pair a card stacks is its title's box, the step and two
/// caption boxes, and the card has to hold all of it inside its own padding.
/// `CARD_H` is that sum, so this only fails once a box stops being derived or
/// the card stops matching it -- which is exactly when a caption would start
/// colliding with the card's edge.
const _: () = assert!(
    CARD_PAD + LINE_H + CARD_LINE_GAP + CAPTION_LINE_H * 2 + CARD_PAD <= CARD_H
);
/// Gutter between landing cards.
///
/// WHY 14 and not a step of the platform's spacing scale: the scale steps in
/// fours, and 14 is between 12 and 16. It is used once, so a token of its own
/// would be a token of one app's.
const GRID_GAP: usize = 14;
/// Top of the landing grid: spaced comfortably below the identity hero block.
const GRID_Y: usize = 348;
/// WHY the gate: the landing is the one screen that does not scroll, so its
/// four card rows and three gutters have to end above the content band on
/// their own. Re-runging a card's subtitle moves that boundary, and this is
/// what notices.
const _: () = assert!(GRID_Y + 4 * CARD_H + 3 * GRID_GAP <= CONTENT_BOTTOM);
/// Compatibility aliases for old landing titles.
#[allow(dead_code)]
const LANDING_TITLE_Y: usize = 96;
#[allow(dead_code)]
const LANDING_HERO_Y: usize = 152;

/// Detail screen geometry: full-width stacked row cards.
const DETAIL_X: usize = CONTENT_X;
const DETAIL_W: usize = CONTENT_W;
/// Horizontal padding inside a row card.
const ROW_PAD: usize = MARGIN;
// WHY this gate exists: the notice's fit is measured in the lib against
// `NOTICE_INNER_W`, and the row that paints the notice gives its runs
// `DETAIL_W - 2 * ROW_PAD`. Two numbers for one column is two columns the
// moment a margin moves, and the measurement would then certify a width no
// painter uses. The gate is what makes the test's budget the row's budget.
const _: () = assert!(NOTICE_INNER_W == DETAIL_W - 2 * ROW_PAD);
/// Vertical padding of a row card.
///
/// WHY 32 and not the 16 a dense settings list would use: the smallest text rung
/// this face can draw is a 24px cell, so a 16px pad makes a row read as a text
/// block with a border drawn round it. The doc asks for whitespace over
/// decoration, and at a fixed type size vertical padding is the only lever there
/// is for it.
const ROW_PAD_V: usize = std::design::spacing::GRID_32;
/// Gap between a row's title and its caption.
const ROW_LINE_GAP: usize = std::design::spacing::GRID_8;
/// Title offset from a row's top edge.
const ROW_TITLE_DY: usize = ROW_PAD_V;
/// Caption offset from a row's top edge.
///
/// WHY the advance is the title's box and not the caption's: the caption has
/// to clear the label's whole descent, and it is the smaller box that would
/// let it ride up into the title if either could be used here.
const ROW_CAP_DY: usize = ROW_TITLE_DY + LINE_H + ROW_LINE_GAP;
/// A single-line row's height: the row's upper pad, the title's box, the step,
/// the caption's box and the row's lower pad.
const ROW_H: usize = ROW_CAP_DY + CAPTION_LINE_H + ROW_PAD_V;
/// WHY the gate: the row card holds exactly one title box and one caption box
/// between its pads. Restating the sum is what catches a row that stops being
/// derived from the boxes it paints, which is when a caption would start
/// colliding with the divider or the next row.
const _: () = assert!(ROW_TITLE_DY + LINE_H + ROW_LINE_GAP + CAPTION_LINE_H + ROW_PAD_V <= ROW_H);
/// Gap between stacked rows.
const ROW_GAP: usize = CARD_GAP;
/// Gap between a row's caption and the control below it.
const ROW_CONTROL_GAP: usize = std::design::spacing::GRID_24;
/// Second caption line's offset, for the row that names its store key. WHY the
/// advance is the caption's box: both lines are captions, so the second clears
/// the first by the box the first actually inks.
const ROW_CAP2_DY: usize = ROW_CAP_DY + CAPTION_LINE_H + ROW_LINE_GAP;
/// A two-caption-line row's height.
const ROW_TALL_ALT: usize = ROW_CAP2_DY + CAPTION_LINE_H + ROW_PAD_V;
/// WHY the gate: this row holds one title box and two caption boxes, and the
/// second caption is the ink closest to its bottom edge.
const _: () = assert!(
    ROW_TITLE_DY + LINE_H + ROW_LINE_GAP + CAPTION_LINE_H * 2 + ROW_LINE_GAP + ROW_PAD_V
        <= ROW_TALL_ALT
);
/// The DVFS selector's offset from its row's top edge.
const SEG_DY: usize = ROW_CAP_DY + CAPTION_LINE_H + ROW_CONTROL_GAP;
/// One selector segment's height: the preferred touch target.
const SEG_H: usize = std::design::touch::PREFERRED_TARGET;
/// Gap between segmented-control segments.
const SEG_GAP: usize = std::design::spacing::GRID_4;
/// Segment width, so three of them plus two gaps fill a row's inner width. The
/// division drops at most two pixels, which land as slack on the right rather
/// than as an off-grid gap that would make the selector asymmetric.
const SEG_W: usize = (DETAIL_W - 2 * ROW_PAD - 2 * SEG_GAP) / 3;
const FONT_SEG_GAP: usize = std::design::spacing::GRID_4;
const FONT_SEG_W: usize = (DETAIL_W - 2 * ROW_PAD - 3 * FONT_SEG_GAP) / 4;
/// The DVFS feedback line's offset: one 16px step below the selector.
const SEG_FEEDBACK_DY: usize = SEG_DY + SEG_H + CARD_GAP;
/// The DVFS row's height: it carries the selector and its feedback line. WHY
/// the feedback line still closes on `LINE_H` and not on the caption's box: it
/// is a standalone status sentence under a control, not a line supporting a
/// label, so it stays at the body rung with the row's other body runs.
const ROW_TALL: usize = SEG_FEEDBACK_DY + LINE_H + ROW_PAD_V;

/// Badge height: the grid step a pill reads as at, or the label's own line box
/// when the label needs more rows than the step gives.
///
/// WHY 32 is the floor: a pill has to read as a chip rather than as text, and 32
/// is the grid step that gives a 24px cell four pixels of air above and below.
/// WHY the line box can win: the plate frames a Body run, and a plate shorter
/// than the run it frames clips that run's descenders -- the ladder's Body rung
/// grew past the 32px step, so the pill grows with the type it carries instead
/// of cutting the type back to the old step.
const BADGE_H: usize = if std::design::spacing::GRID_32 >= LINE_H {
    std::design::spacing::GRID_32
} else {
    LINE_H
};
/// Horizontal padding inside a badge.
const BADGE_PAD: usize = std::design::spacing::GRID_24;
/// A badge's top edge inside a row: centred on the caption's line box, which
/// it overhangs when it is taller than the box and sits inside when the box has
/// grown past it. WHY both arms: the plate follows the grid step or the body
/// line box whichever is larger, while the box it is centred on is the
/// caption's own, so the two heights only coincide by accident and neither may
/// be assumed to be the taller.
const BADGE_DY: usize = if BADGE_H >= CAPTION_LINE_H {
    ROW_CAP_DY - (BADGE_H - CAPTION_LINE_H) / 2
} else {
    ROW_CAP_DY + (CAPTION_LINE_H - BADGE_H) / 2
};
/// WHY the gate: a plate centred on the caption line must still sit inside the
/// row that carries it, or its rim lands on the next row's divider.
const _: () = assert!(BADGE_DY + BADGE_H <= ROW_H);
/// Gap between a row's caption and its badge.
const BADGE_GAP: usize = std::design::spacing::GRID_16;

/// Action button height: the reference `PrimaryButton` component's 48px, which is
/// also the SDK's preferred touch target.
const BUTTON_H: usize = std::design::touch::PREFERRED_TARGET;
/// Half of a two-up action row: two buttons and one 16px gutter.
const BUTTON_HALF: usize = (CONTENT_W - CARD_GAP) / 2;
/// Inner padding of an action button's label.
const BUTTON_PAD: usize = ROW_PAD;

/// The home indicator: the pill the shell paints, and the box that answers a
/// press on it.
///
/// Both used to be authored here. The mark was a 96x4 dash of the app's own
/// invention centred on `H - 22`, and the press answered `x >= 240 && x <= 480`
/// from row 1400 -- 241 columns, asymmetric about the panel's centre, four rows
/// shallower than the touch floor and wider than anything this app drew. The SDK
/// names both, so the ink and the answer are one declaration read twice.
const HOME_PILL: std::design::primitives::Rect = std::design::home_band::PILL;
const HOME_HIT: std::design::primitives::Rect = std::design::home_band::HIT;
/// WHY checked here: the panel pages stop their content at `CONTENT_BOTTOM`, and
/// the strip the press answers starts above it, so the rows in between belong to
/// the gesture even though the page paints a background through them.
const _: () = assert!(HOME_PILL.y + HOME_PILL.h <= H);
const _: () = assert!(HOME_HIT.y <= HOME_PILL.y);
const _: () = assert!(HOME_HIT.x <= HOME_PILL.x);
const _: () = assert!(HOME_HIT.x + HOME_HIT.w >= HOME_PILL.x + HOME_PILL.w);

// -----------------------------------------------------------------------------
// Typography: measure -> fit -> draw. Nothing is ever clipped by its box.
// -----------------------------------------------------------------------------

/// Maximum bytes any single fitted run may occupy (source runs are shorter).
const RUN_CAP: usize = 96;

// -----------------------------------------------------------------------------
// Wallpaper picker layout
// -----------------------------------------------------------------------------
// The panel is laid out from the reference wallpaper screen: a preview at the
// top, a target selector, a gallery of the scenes that actually exist, and the
// two actions at the bottom. Everything the panel draws is either a scene from
// the catalogue or a string the catalogue provides, so the screen cannot show a
// wallpaper that does not exist.
//
// The preview is the panel's hero and takes the whole upper band, so the owner
// judges a wallpaper by how it fills the screen; each control below is one 32px
// step from the last.

/// Top of the preview strip: the shared content top, so the panel's body begins
/// on the same line as every other screen's.
const WP_PREVIEW_Y: usize = DETAIL_TOP;
/// What the wallpaper panel's chain below the preview costs, in rows: three 32px
/// steps and one 16px step, the target selector, the scene grid, two action
/// buttons, a card gap and the outcome line's own box.
const WP_FOOTER_H: usize = std::design::spacing::GRID_32
    + std::design::touch::PRIMARY_ACTION
    + std::design::spacing::GRID_32
    + WP_GALLERY_H
    + std::design::spacing::GRID_32
    + BUTTON_H
    + std::design::spacing::GRID_16
    + BUTTON_H
    + CARD_GAP
    + LINE_H;
/// Height of the preview strip.
///
/// WHY it is the room the panel has left and not a number written down: every
/// element under the strip is a fixed control one grid step from the last, and
/// the chain ends in the outcome line -- the row that tells the owner whether
/// the wallpaper was applied or refused. The strip is the only element on the
/// screen with room to give, and while it carried a literal the chain ran past
/// `CONTENT_BOTTOM`, which put the outcome line and the lower rows of the
/// "Choose from Gallery" button below the canvas: ink that was never painted and
/// rows a tap could not reach, while every row above them looked right. Deriving
/// it also means a control added to the chain takes its rows from the strip
/// rather than from the bottom of the screen.
const WP_PREVIEW_H: usize = CONTENT_BOTTOM - DETAIL_TOP - WP_FOOTER_H;
/// Preview radius: the doc's sheet rung, because the preview is this panel's one
/// large surface rather than a card in a list.
const WP_PREVIEW_R: usize = std::design::radius::SHEET;

/// The name plate over the preview's lower edge: the doc's control rung for its
/// radius, the preferred touch target for its height (it is a label chip that has
/// to stay legible over a scene, not a control), inset 20px from each side and
/// sitting 24px above the preview's bottom edge.
const PLATE_H: usize = std::design::touch::PREFERRED_TARGET;
const PLATE_INSET: usize = std::design::spacing::GRID_20;

/// Top of the target selector: one 32px step below the preview.
const WP_TARGET_Y: usize = WP_PREVIEW_Y + WP_PREVIEW_H + std::design::spacing::GRID_32;
/// Height of one target segment: the SDK's primary-action touch target.
const WP_TARGET_H: usize = std::design::touch::PRIMARY_ACTION;
/// Top of the gallery: one 32px step below the selector.
const WP_GALLERY_Y: usize = WP_TARGET_Y + WP_TARGET_H + std::design::spacing::GRID_32;
/// Gutter between gallery cells.
const WP_CELL_GAP: usize = std::design::spacing::GRID_24;
/// Cell width: three across with 24px gutters, which fills the content column
/// exactly (3 x 208 + 2 x 24 = 672).
const WP_CELL_W: usize = (CONTENT_W - 2 * WP_CELL_GAP) / 3;
/// Padding around a cell's thumbnail.
const WP_CELL_PAD: usize = std::design::spacing::GRID_8;
/// Gap between a cell's thumbnail and its name.
const WP_CELL_LABEL_GAP: usize = std::design::spacing::GRID_8;
/// Thumbnail height inside a cell.
const WP_THUMB_H: usize = 144;
/// Cell height: padding, thumbnail, gap, one name line box, matching padding.
const WP_CELL_H: usize = WP_CELL_PAD + WP_THUMB_H + WP_CELL_LABEL_GAP + LINE_H + WP_CELL_PAD;
const WP_ROWS: usize = (std::design::walls::SCENES.len() + 2) / 3;
const WP_GALLERY_H: usize = WP_ROWS * WP_CELL_H + (WP_ROWS.saturating_sub(1)) * WP_CELL_GAP;
/// Top of the action row: one 32px step below the gallery.
const WP_ACTION_Y: usize = WP_GALLERY_Y + WP_GALLERY_H + std::design::spacing::GRID_32;
/// Height of the action row.
const WP_ACTION_H: usize = BUTTON_H;
/// Top of the "Choose from Gallery" action button.
const WP_CHOOSE_GALLERY_Y: usize = WP_ACTION_Y + WP_ACTION_H + std::design::spacing::GRID_16;
const WP_CHOOSE_GALLERY_H: usize = BUTTON_H;
/// Top of the outcome line: one 16px step below the choose gallery button.
const WP_STATUS_Y: usize = WP_CHOOSE_GALLERY_Y + WP_CHOOSE_GALLERY_H + CARD_GAP;
/// WHY checked at compile time: this line is the end of the chain, and while the
/// preview strip above it carried a literal the chain ended with this box's top
/// 52 rows below the bottom of the canvas -- the outcome line was authored,
/// painted nowhere and untappable, and the lower half of the button above it with
/// it. The gate is the reason the strip's height is derived: it holds the whole
/// chain on the canvas whatever the strip is given, so a control added below
/// costs rows from the preview and not from the bottom of the screen.
const _: () = assert!(WP_STATUS_Y + LINE_H <= CONTENT_BOTTOM);

// Screen lock panel layout
// -----------------------------------------------------------------------------
// One panel for all three owner decisions (set, change, remove), so there is a
// single keypad and a single place the credential state is read from. The status
// card states what the account layer actually reports; the keypad appears only
// while a step is in progress, so the overview cannot look like a PIN prompt.

/// The status card: what the account layer says about this account right now.
/// It uses a detail row card's height because it is one.
const SL_STATUS_Y: usize = DETAIL_TOP;
const SL_STATUS_H: usize = ROW_H;
/// The step prompt and the typed-entry dots, present only mid-flow.
const SL_PROMPT_Y: usize = SL_STATUS_Y + SL_STATUS_H + std::design::spacing::GRID_48;
/// The complaint line's offset from the prompt.
const SL_ERROR_DY: usize = std::design::spacing::GRID_40;
/// The typed-entry dots: one 40px step below the complaint line.
const SL_DOTS_Y: usize = SL_PROMPT_Y + SL_ERROR_DY + LINE_H + std::design::spacing::GRID_40;
/// One entry dot.
const SL_DOT: usize = std::design::spacing::GRID_16;
/// Gap between dots.
const SL_DOT_GAP: usize = spacing::GRID_20;
/// Dot radius: the image rung, which for a 16px dot is a full circle.
const SL_DOT_R: usize = IMAGE_R;
/// One keypad key; the grid is three across with the last row CLR / 0 / OK.
/// WHY the width is derived from the gutter: the pad used to be 200px per key,
/// which left it 24px narrower than the panel it sits in and made the right
/// margin twice the left.
const SL_KEY_W: usize = (CONTENT_W - 2 * SL_KEY_GAP) / 3;
const SL_KEY_H: usize = 112;
const SL_KEY_GAP: usize = std::design::spacing::GRID_24;
/// Key radius: the doc's keypad rung. WHY not the lock screen's own 18: this app
/// follows the design doc's rung, and the two pads already differ in width, so a
/// shared radius is the only thing they would otherwise have had in common.
const SL_KEY_R: usize = CONTROL_R;
/// Top of the keypad: one 48px step below the dots.
const SL_KEYS_Y: usize = SL_DOTS_Y + SL_DOT + std::design::spacing::GRID_48;
/// Bottom of the keypad's four rows.
const SL_KEYS_BOTTOM: usize = SL_KEYS_Y + 4 * (SL_KEY_H + SL_KEY_GAP) - SL_KEY_GAP;
/// The action row, whose contents follow the reported lock state.
const SL_ACTION_Y: usize = SL_KEYS_BOTTOM + std::design::spacing::GRID_32;
const SL_ACTION_H: usize = BUTTON_H;
/// The outcome line under the actions.
const SL_NOTE_Y: usize = SL_ACTION_Y + SL_ACTION_H + CARD_GAP;
/// Minimum digits the account layer will accept for a PIN.
const SL_MIN_DIGITS: usize = 4;

/// The advance a run takes at `scale`, at the level `level` names.
///
/// WHY the level is a number the caller already holds and not a flag: measuring
/// and drawing have to be answered by the same rung as the box the run sits in,
/// or a run measured at the platform's size gets fitted to a box the published
/// size no longer matches. `RowBoxes::platform` answers
/// [`PLATFORM_LEVEL`], and at that level this is the ladder's own `measure` --
/// the number this app measured before the setting could be read at all -- so a
/// surface that keeps the ladder cannot drift from it by construction.
#[inline]
fn run_w_at(text: &[u8], scale: usize, bold: bool, level: u8) -> usize {
    if level == PLATFORM_LEVEL {
        if bold {
            std::design::font::measure_bold(text, scale)
        } else {
            std::design::font::measure(text, scale)
        }
    } else if bold {
        std::design::font::measure_bold_user_scale(text, scale, level)
    } else {
        std::design::font::measure_user_scale(text, scale, level)
    }
}

#[inline]
fn run_w(text: &[u8], scale: usize, bold: bool) -> usize {
    run_w_at(text, scale, bold, PLATFORM_LEVEL)
}

/// Copies `text` into `out`, appending an ellipsis when it does not fit
/// `max_w` at `scale` on the rung `level` names, in the given weight. Returns
/// the number of bytes written (0 when even the ellipsis itself cannot fit, so
/// the caller draws nothing rather than a sliced word).
///
/// WHY the cut has to follow the rung: the budget is the width of the box the
/// row reserved, and the advances are compared against it one glyph at a time.
/// Cutting a run that is being drawn at a scaled em with the platform's
/// advances keeps glyphs that no longer fit -- the ellipsis lands past the
/// card's edge, which is the overflow the fitting pass exists to prevent.
fn fit_run_at(
    text: &[u8],
    scale: usize,
    max_w: usize,
    bold: bool,
    out: &mut [u8],
    level: u8,
) -> usize {
    if run_w_at(text, scale, bold, level) <= max_w {
        let n = text.len().min(out.len());
        out[..n].copy_from_slice(&text[..n]);
        return n;
    }
    const DOTS: &[u8] = b"...";
    let dots_w = run_w_at(DOTS, scale, bold, level);
    if dots_w > max_w || out.len() < 3 {
        return 0;
    }
    let budget = max_w - dots_w;
    // WHY the typeface advance and not the bitmap cell: `run_w` measured the
    // full string with the outline metrics, so cutting it with the bitmap's
    // 16px cell divided the budget by roughly two and ellipsised captions
    // less than halfway across the space they had. A byte the face has no
    // glyph for still walks the bitmap's advance, or the cursor would never
    // reach the end of the budget.
    let em = em_at(scale, level);
    let mut used = 0usize;
    let mut fit = 0usize;
    for (i, &c) in text.iter().enumerate() {
        let mut adv = std::design::typeface::advance_px(c, em) as usize;
        if adv == 0 {
            adv = cell_advance(c, bold, scale, level);
        }
        if used + adv > budget || fit + 3 > out.len() {
            break;
        }
        used += adv;
        fit = i + 1;
    }
    out[..fit].copy_from_slice(&text[..fit]);
    out[fit..fit + 3].copy_from_slice(DOTS);
    fit + 3
}

/// The advance of a byte the outline face has no glyph for.
///
/// WHY the ratio at the rung the run is drawn at: the cell is a fixed 16px grid
/// times the scale, and a run drawn at a scaled em walks wider than that grid --
/// an unknown byte charged at the unscaled grid lets the fit pass keep glyphs
/// the painted run then pushes out of the box. Scaling the grid by the two
/// ems is the same move the ladder makes, and at the platform level the ratio
/// is one, so nothing moves.
#[inline]
fn cell_advance(c: u8, bold: bool, scale: usize, level: u8) -> usize {
    let cell = std::design::font::advance_of(c, bold) * scale;
    if level == PLATFORM_LEVEL {
        return cell;
    }
    let em = em_at(scale, level) as usize;
    let base = em_at(scale, PLATFORM_LEVEL) as usize;
    if base == 0 {
        cell
    } else {
        cell.saturating_mul(em) / base
    }
}

/// Anti-aliased text draw that (a) only tests pixels inside the run's own
/// line box, (b) fits the bytes to `max_w` with `fit_run` before touching the
/// glyph table, so a run can never paint outside the box the layout reserved
/// for it. `bg` is the surface under the text so the AA blend is correct.
///
/// WHY the outline face comes first: `TYPE_DISPLAY` is scale 2, so on the
/// bitmap face every screen title and keypad digit is a 16x24 cell magnified by
/// an integer -- a soft ramp where an edge belongs.
/// `outline_text::place_run` rasterises the real outline at the em that matches
/// the cell's cap height (17 rows at scale 1, so 17*N*2048/1456 px per em), and
/// answers for the pixel itself. When it declines -- a run wider than the
/// coverage buffer, a glyph whose ink would leave this caller's window, or a
/// weight this app draws bold -- the bitmap face below draws the run exactly as
/// it did before, so a refusal costs the edge quality and never the text.
/// Every `TYPE_DISPLAY` call site in this app passes `bold = true`, and the
/// shipped outline table is Roboto Condensed REGULAR, so today that is what
/// declines; see `outline_text`'s module header.
///
/// WHY the run answers alone when it is placed: the two faces are alternatives,
/// not layers. Falling through to the bitmap face after an outline run had
/// already inked a pixel would double-ink every partially covered edge.
#[inline(always)]
fn run_ink(
    x: usize,
    y: usize,
    x0: usize,
    y0: usize,
    scale: usize,
    text: &[u8],
    max_w: usize,
    color: u32,
    bg: u32,
    bold: bool,
) -> Option<u32> {
    run_ink_at(
        x, y, x0, y0, scale, text, max_w, color, bg, bold, PLATFORM_LEVEL,
    )
}

/// [`run_ink`] at the level `level` names, for a surface whose boxes came from
/// the same level.
///
/// WHY the band, the placement and the fallback all move together: the band is
/// the row's line box, the placement is the cap the run is rasterised at, and
/// the fallback is the size the bitmap face draws when the outline face refuses
/// the run. Moving one of the three and not the others is the clipped-text
/// class of defect -- a scaled cap inside the platform's box loses its
/// descenders, and a platform cap inside a scaled box leaves a gap where the
/// line used to be. At [`PLATFORM_LEVEL`] all three answer what [`run_ink`]
/// answers: `line_at`, `cap_at` and `em_at` are the ladder's own numbers there,
/// which is what the gates beside [`RowBoxes`] prove, and the bitmap fallback
/// below is `test_text_aa`'s own call with the cap height `cap_for_scale`
/// returns.
///
/// WHY the width band is wider at a scaled level: `16 * scale` is the bitmap
/// cell's widest byte, and a run at a scaled em walks past it, so the band would
/// have rejected pixels of the very run it enlarged. The bound is still capped by
/// `max_w`, the box the layout reserved, so a widening here cannot let a run ink
/// outside its row -- it only stops the cell grid from cutting a run that the
/// face draws wider than the grid.
#[inline(always)]
fn run_ink_at(
    x: usize,
    y: usize,
    x0: usize,
    y0: usize,
    scale: usize,
    text: &[u8],
    max_w: usize,
    color: u32,
    bg: u32,
    bold: bool,
    level: u8,
) -> Option<u32> {
    let scaled = level != PLATFORM_LEVEL;
    let h = line_at(scale, level);
    let upper_w = if scaled {
        text.len()
            .saturating_mul(em_at(scale, level) as usize + 4)
            + 2
    } else {
        text.len().saturating_mul(16 * scale) + 2
    };
    let upper_w = max_w.min(upper_w);
    if y < y0 || y >= y0 + h || x < x0 || x >= x0 + upper_w {
        return None;
    }
    let mut buf = [0u8; RUN_CAP];
    let n = fit_run_at(text, scale, max_w, bold, &mut buf, level);
    if n == 0 {
        return None;
    }
    let cap = cap_at(scale, level);
    // WHY the ladder's own entry point at the platform level: `place_run` takes
    // the size as a scale rung, which is the number every screen in this app was
    // laid out against, and it is the call the platform level has always made.
    let placed = if scaled {
        outline_text::place_run_cap(x0, y0, cap, &buf[..n], Some(max_w), bold)
    } else {
        outline_text::place_run(x0, y0, scale, &buf[..n], Some(max_w), bold)
    };
    if let Some(run) = placed {
        return run.pixel(x, y, color, bg);
    }
    std::design::monochrome::text_px(x, y, x0, y0, cap, &buf[..n], color, bg, bold)
}

// -----------------------------------------------------------------------------
// Shape primitives (rounded rectangles, pills, chevron, category icons)
// -----------------------------------------------------------------------------

/// Whether `(x, y)` is inside the rounded rectangle `(x0, y0, w, h)`.
#[inline]
fn in_round_rect(x: usize, y: usize, x0: usize, y0: usize, w: usize, h: usize, r: usize) -> bool {
    if x < x0 || y < y0 || x >= x0 + w || y >= y0 + h {
        return false;
    }
    let r = r.min(w / 2).min(h / 2);
    if r == 0 {
        return true;
    }
    let left = x0 + r;
    let right = x0 + w - r;
    let top = y0 + r;
    let bottom = y0 + h - r;
    let cx = if x < left {
        left
    } else if x >= right {
        right - 1
    } else {
        x
    };
    let cy = if y < top {
        top
    } else if y >= bottom {
        bottom - 1
    } else {
        y
    };
    let dx = x as i32 - cx as i32;
    let dy = y as i32 - cy as i32;
    (dx * dx + dy * dy) as usize <= r * r
}

/// White card with a 1px hairline border; `None` outside the rounded rect.
#[inline]
fn card_pixel(x: usize, y: usize, x0: usize, y0: usize, w: usize, h: usize, r: usize) -> Option<u32> {
    if !in_round_rect(x, y, x0, y0, w, h, r) {
        return None;
    }
    if !in_round_rect(x, y, x0 + 1, y0 + 1, w - 2, h - 2, r.saturating_sub(1)) {
        return Some(CARD_BORDER);
    }
    Some(CARD.fill)
}


/// 48x48 back control: soft pill with the chevron centred.
///
/// WHY the radius is the SDK's control token (12) and not the 14 it used to be:
/// 14 was off both of the design system's control rungs (12-14 includes it, but
/// no token expresses it), and the control, the segmented-control segments and
/// the keypad keys are all the same class of object.
fn back_button_pixel(x: usize, y: usize) -> Option<u32> {
    std::design::back_button::pixel_for_theme(x, y, &THEME)
}

// Category icon family: rounded geometric marks on a ~24px grid, 2px strokes,
// monochrome — the same coherent family the launcher's System Space uses.
#[inline]
fn icon_device(x: usize, y: usize, cx: usize, cy: usize, tint: u32) -> Option<u32> {
    let dx = (x as i32) - (cx as i32);
    let dy = (y as i32) - (cy as i32);
    if dx >= -7 && dx <= 7 && dy >= -11 && dy <= 11 {
        let is_border = dx <= -6 || dx >= 6 || dy <= -10 || dy >= 10;
        let is_speaker = dy == -8 && dx >= -2 && dx <= 2;
        let is_home = dy == 8 && dx >= -3 && dx <= 3;
        if is_border || is_speaker || is_home {
            return Some(tint);
        }
    }
    None
}

#[inline]
fn icon_network(x: usize, y: usize, cx: usize, cy: usize, tint: u32) -> Option<u32> {
    let dx = (x as i32) - (cx as i32);
    let dy = (y as i32) - (cy as i32);
    let d2 = dx * dx + dy * dy;
    if dy <= 3 {
        if d2 >= 169 && d2 <= 289 && dx.abs() <= 15 {
            return Some(tint);
        }
        if d2 >= 49 && d2 <= 100 && dx.abs() <= 9 {
            return Some(tint);
        }
    }
    if d2 <= 9 && dy >= 0 {
        return Some(tint);
    }
    None
}

#[inline]
fn icon_personal(x: usize, y: usize, cx: usize, cy: usize, tint: u32) -> Option<u32> {
    let dx = (x as i32) - (cx as i32);
    let dy = (y as i32) - (cy as i32);
    let d2 = dx * dx + dy * dy;
    if d2 >= 121 && d2 <= 169 {
        return Some(tint);
    }
    let h_dy = dy + 4;
    if dx * dx + h_dy * h_dy <= 16 {
        return Some(tint);
    }
    if dy >= 3 && dy <= 10 && d2 < 121 {
        let shoulder_w = (11 - dy) * 2;
        if dx.abs() <= shoulder_w {
            return Some(tint);
        }
    }
    None
}

#[inline]
fn icon_apps(x: usize, y: usize, cx: usize, cy: usize, tint: u32) -> Option<u32> {
    let dx = (x as i32) - (cx as i32);
    let dy = (y as i32) - (cy as i32);
    let in_col1 = dx >= -9 && dx <= -3;
    let in_col2 = dx >= 3 && dx <= 9;
    let in_row1 = dy >= -9 && dy <= -3;
    let in_row2 = dy >= 3 && dy <= 9;
    if (in_col1 || in_col2) && (in_row1 || in_row2) {
        return Some(tint);
    }
    None
}

#[inline]
fn icon_battery(x: usize, y: usize, cx: usize, cy: usize, tint: u32) -> Option<u32> {
    let dx = (x as i32) - (cx as i32);
    let dy = (y as i32) - (cy as i32);
    if dx >= -11 && dx <= 8 && dy >= -6 && dy <= 6 {
        if dx <= -10 || dx >= 7 || dy <= -5 || dy >= 5 {
            return Some(tint);
        }
        if dx <= 2 {
            return Some(tint);
        }
    }
    if dx >= 8 && dx <= 11 && dy >= -3 && dy <= 3 {
        return Some(tint);
    }
    None
}

#[inline]
fn icon_security(x: usize, y: usize, cx: usize, cy: usize, tint: u32) -> Option<u32> {
    let dx = (x as i32) - (cx as i32);
    let dy = (y as i32) - (cy as i32);
    if dy >= -10 && dy <= 11 && dx.abs() <= 9 {
        let max_dx = if dy <= 0 {
            9
        } else {
            9 - (dy * 9) / 12
        };
        if dx.abs() <= max_dx {
            let is_edge = dx.abs() >= max_dx - 2 || dy <= -8 || dy >= 9;
            let is_keyhole = (dx.abs() <= 2 && dy >= -2 && dy <= 4)
                || (dx * dx + (dy + 3) * (dy + 3) <= 9);
            if is_edge || is_keyhole {
                return Some(tint);
            }
        }
    }
    None
}

#[inline]
fn icon_gear(x: usize, y: usize, cx: usize, cy: usize, tint: u32) -> Option<u32> {
    let dx = (x as i32) - (cx as i32);
    let dy = (y as i32) - (cy as i32);
    let d2 = dx * dx + dy * dy;
    if d2 <= 144 && d2 >= 25 {
        let is_spoke = dx.abs() <= 3
            || dy.abs() <= 3
            || (dx - dy).abs() <= 3
            || (dx + dy).abs() <= 3;
        let in_ring = d2 >= 25 && d2 <= 81;
        if in_ring || (is_spoke && d2 <= 144) {
            return Some(tint);
        }
    }
    None
}

type IconFn = fn(usize, usize, usize, usize, u32) -> Option<u32>;

/// Landing list entry: title, the two subtitle lines and the icon for one
/// category.
///
/// WHY the subtitle is authored as two lines instead of one string the card
/// wraps at draw time: `landing_card_pixel` runs once per pixel, and measuring
/// every break candidate per pixel would cost more than the whole card fill.
/// The break points are content, not layout, so they live with the content and
/// each phrase stays whole.
/// WHY the words are the user's and not the machine's: these seven cards are
/// the first screen a person reaches, and they used to advertise internals --
/// "flight mode", "VFS partitions", "DVFS governor", "Keystore probe". None of
/// those is a word on a phone. The radio switch is named the way the
/// launcher's own shade names it ("Airplane" in `quick_controls.rs`,
/// `airplane` in the platform's search keywords), because one thing that is
/// called two things in one system is called nothing at all.
fn category(i: usize) -> (&'static [u8], &'static [u8], &'static [u8], IconFn) {
    match i {
        0 => (b"Device", b"Display, brightness,", b"sound & diagnostics", icon_device),
        1 => (b"Network", b"Wi-Fi, cellular,", b"Airplane mode", icon_network),
        2 => (b"Personal", b"Wallpapers, lockscreen", b"& preferences", icon_personal),
        3 => (b"Apps & Storage", b"Installed apps", b"Storage space", icon_apps),
        4 => (b"Power & Battery", b"Battery health", b"& performance mode", icon_battery),
        5 => (b"Security & Privacy", b"PIN configuration,", b"encryption & privacy", icon_security),
        _ => (b"About InterOS", b"Version & target", b"uptime & memory", icon_gear),
    }
}

/// Bounding rectangle (x, y, w, h) for landing card `i`.
/// Cards 0..5 are arranged in a 2-column grid; card 6 (About InterOS) spans full content width.
fn card_rect(i: usize) -> (usize, usize, usize, usize) {
    if i == 6 {
        (GRID_X, GRID_Y + 3 * (CARD_H + GRID_GAP), CONTENT_W, CARD_H)
    } else {
        let col = i % 2;
        let row = i / 2;
        (
            GRID_X + col * (CARD_W + GRID_GAP),
            GRID_Y + row * (CARD_H + GRID_GAP),
            CARD_W,
            CARD_H,
        )
    }
}

/// Top-left corner of landing card `i`.
#[allow(dead_code)]
fn card_origin(i: usize) -> (usize, usize) {
    let (x, y, _, _) = card_rect(i);
    (x, y)
}

/// Landing card hit-test: the whole rounded card is the touch target.
fn landing_card_at(px: u32, py: u32) -> Option<Section> {
    for i in 0..Section::COUNT {
        let (cx0, cy0, cw, ch) = card_rect(i);
        if in_round_rect(px as usize, py as usize, cx0, cy0, cw, ch, CARD_R) {
            return Section::from_index(i);
        }
    }
    None
}

// -----------------------------------------------------------------------------
// Detail screen rows
// -----------------------------------------------------------------------------

/// Number of rows on each section's detail screen.
fn row_count(section: Section) -> usize {
    match section {
        Section::Device => 6,
        Section::Network => 4,
        Section::Personal => 6,
        Section::Apps => 4,
        Section::Power => 4,
        Section::Security => 6,
        Section::System => 6,
    }
}

/// Height of row `row` on `section`'s detail screen.
///
/// WHY the height is asked at the published rung and not read from `ROW_H`:
/// this function is the single geometry choke point of a detail page -- the
/// draw loop stacks rows with it, `section_content_height` sums it to get the
/// scroll range, and every tap hit-test resolves the row through
/// `detail_row_rect_scrolled`. Deriving it here therefore moves the painted
/// box, the scroll extent and the touch target together, which is the property
/// that keeps a taller line from being clipped by its own row or a row from
/// moving out from under the finger aimed at it. At the default level every
/// number is the constant the page used before this line existed.
fn row_h(section: Section, row: usize) -> usize {
    let boxes = RowBoxes::user();
    match (section, row) {
        (Section::Power, 1) | (Section::Device, 1) => boxes.tall(),
        // WHY the fuel gauge and the thermal governor are the tall kind: the
        // platform's payloads for both carry more than one reading, and the
        // honest caption for them is two lines.
        (Section::Power, 0) | (Section::Power, 3) => boxes.tall_alt(),
        (Section::System, 3) | (Section::System, 4) => boxes.tall_alt(),
        // WHY the document rows are the list row's own height: the platform
        // says what a list row is, and its height is its padding around two
        // line boxes.
        (Section::Personal, 4) | (Section::Personal, 5) => boxes.handler_h(),
        _ => boxes.h(),
    }
}

/// Diagnostic row layout constants for the Sensors & Diagnostics surface.
const DIAG_ROW_H: usize = 96;
const DIAG_ROW_GAP: usize = spacing::GRID_12;

/// Height of the diagnostic rows that carry two caption lines.
///
/// WHY the rows are not all one height: the fuel gauge and the thermal zones
/// each carry more than one reading - four numbers and a charging state, five
/// zones and a cooling state - and the honest caption for them is two lines.
/// Squeezing that onto one line would have meant dropping a measurement, so
/// the card grew instead.
const DIAG_ROW_TALL: usize = 112;

/// Number of diagnostic rows on the Sensors & Diagnostics surface.
///
/// WHY seven: the page used to stack seven cards, two of which were for
/// devices the kernel has never had - an air-pressure reader and a magnetic
/// field sensor. Neither exists anywhere in the kernel, so a card for one was
/// a wishlist rather than a reading, and both were deleted. The fuel gauge
/// and the screen orientation took the freed slots, because the platform does
/// report both.
///
/// WHY eight now: the key-derivation probe left the Security page. It answers
/// a question no user asks -- did this app's one allowed derivation call
/// succeed -- and it cannot be acted on, so on a consumer page it was a
/// diagnostic wearing a setting's clothes. The reading is real, so it was not
/// deleted; it moved here, beside the readings that are also only reports.
const DIAG_ROWS: usize = 8;

/// Height of diagnostic row `row`.
///
/// WHY the tall rows are the last two: they are the two whose payload holds
/// more than one measurement.
fn diag_row_h(row: usize) -> usize {
    match row {
        5 | 6 => DIAG_ROW_TALL,
        _ => DIAG_ROW_H,
    }
}

/// Top edge and height of row `row`, stacked from `DETAIL_TOP`.
fn sensors_row_rect(row: usize) -> (usize, usize) {
    let mut y = DETAIL_TOP;
    for r in 0..row {
        y += diag_row_h(r) + DIAG_ROW_GAP;
    }
    (y, diag_row_h(row))
}

/// Top edge and height of row `row`, stacked from `DETAIL_TOP` with 16px gaps.
fn detail_row_rect(section: Section, row: usize) -> (usize, usize) {
    stacked_row_rect(DETAIL_TOP, ROW_GAP, row, |r| row_h(section, r))
}

/// Top edge and height of row `row` after the page's scroll offset.
///
/// WHY a second entry point and not an argument on the first: the row
/// rectangles are used both to draw a row and to hit-test a tap, and the two
/// have to agree on where the row is. A tap test that used the unscrolled
/// rectangle would answer for a row the user cannot see.
fn detail_row_rect_scrolled(section: Section, row: usize, offset: usize) -> (usize, usize) {
    let (cy, ch) = detail_row_rect(section, row);
    (cy.saturating_sub(offset), ch)
}

/// Top edge and height of diagnostic row `row` after the page's scroll offset.
fn sensors_row_rect_scrolled(row: usize, offset: usize) -> (usize, usize) {
    let (cy, ch) = sensors_row_rect(row);
    (cy.saturating_sub(offset), ch)
}

/// The bottom of the band a page's content may be drawn in.
///
/// WHY the band stops short of the screen edge: the home indicator strip
/// belongs to the page, not to the content, and a row drawn under it would
/// sit on the gesture bar.
const CONTENT_BOTTOM: usize = H - std::design::spacing::GRID_32;

/// The height of the band a page's content is drawn in.
fn page_viewport_height() -> usize {
    CONTENT_BOTTOM.saturating_sub(DETAIL_TOP)
}

/// The content height of the page on screen.
///
/// WHY the landing grid is not in here: it is a two-column grid whose cards
/// are all laid out from one origin, and it fits the band. A page with
/// nothing to scroll reports a content height of zero, and the scroll model
/// then refuses to move.
fn page_content_height(app: &SettingsApp) -> usize {
    if app.sensors_open {
        return sensors_content_height();
    }
    match app.current_section {
        Some(section) => section_content_height(section),
        None => 0,
    }
}

/// The content height of a section's detail page.
fn section_content_height(section: Section) -> usize {
    stacked_height(row_count(section), ROW_GAP, |r| row_h(section, r))
}

/// The content height of the diagnostics page.
fn sensors_content_height() -> usize {
    stacked_height(DIAG_ROWS, DIAG_ROW_GAP, diag_row_h)
}

/// Composes the About card's version line from the settings store's answer.
///
/// WHY: the card previously rendered a compile-time "Version: 0.8.2 ..."
/// literal; this builds the same line from `version` (capped at 16 bytes so
/// it cannot grow into the card badge) and falls back to an explicit
/// "not reported" line when the store did not answer.
fn compose_version_line(out: &mut [u8], version: &[u8], arch: &[u8]) -> usize {
    const PREFIX: &[u8] = b"Version: ";
    const UNKNOWN: &[u8] = b"Version: not reported by the settings store";
    if version.is_empty() {
        let n = UNKNOWN.len().min(out.len());
        out[..n].copy_from_slice(&UNKNOWN[..n]);
        return n;
    }
    let mut i = 0usize;
    for &b in PREFIX.iter().chain(version.iter().take(16)) {
        if i < out.len() {
            out[i] = b;
            i += 1;
        }
    }
    // The target name comes from the HAL query, not from a compile-time
    // literal, so the line cannot disagree with the running kernel.
    if !arch.is_empty() {
        for chunk in [b" (".as_slice(), arch, b" microkernel)".as_slice()] {
            for &b in chunk {
                if i < out.len() {
                    out[i] = b;
                    i += 1;
                }
            }
        }
    }
    i
}

/// Landing version subtitle: the store's version plus the HAL's arch.
fn compose_landing_version(out: &mut [u8], version: &[u8], arch: &[u8]) -> usize {
    if version.is_empty() {
        let msg = b"Version not reported";
        let n = msg.len().min(out.len());
        out[..n].copy_from_slice(&msg[..n]);
        return n;
    }
    let mut i = 0usize;
    let chunks: [&[u8]; 4] = if arch.is_empty() {
        [b"Version ".as_slice(), version, b"".as_slice(), b"".as_slice()]
    } else {
        [b"Version ".as_slice(), version, b", ".as_slice(), arch]
    };
    for chunk in chunks {
        for &b in chunk {
            if i < out.len() {
                out[i] = b;
                i += 1;
            }
        }
    }
    i
}

/// Writes `n` as decimal ASCII into `out`; returns the byte count.
fn write_decimal(n: u32, out: &mut [u8]) -> usize {
    if out.is_empty() {
        return 0;
    }
    if n == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut digits = [0u8; 10];
    let mut count = 0usize;
    let mut v = n;
    while v > 0 && count < digits.len() {
        digits[count] = b'0' + (v % 10) as u8;
        count += 1;
        v /= 10;
    }
    let n_out = count.min(out.len());
    for i in 0..n_out {
        out[i] = digits[count - 1 - i];
    }
    n_out
}

/// Writes 64-bit integer `n` as decimal ASCII into `out`; returns the byte count.
fn write_decimal_u64(n: u64, out: &mut [u8]) -> usize {
    if out.is_empty() {
        return 0;
    }
    if n == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut digits = [0u8; 20];
    let mut count = 0usize;
    let mut v = n;
    while v > 0 && count < digits.len() {
        digits[count] = b'0' + (v % 10) as u8;
        count += 1;
        v /= 10;
    }
    let n_out = count.min(out.len());
    for i in 0..n_out {
        out[i] = digits[count - 1 - i];
    }
    n_out
}

/// Appends `suffix` to `buf[..len]` (truncating the suffix, never the buffer).
fn push_suffix(buf: &mut [u8], len: usize, suffix: &[u8]) -> usize {
    let mut i = len;
    for &b in suffix {
        if i >= buf.len() {
            break;
        }
        buf[i] = b;
        i += 1;
    }
    i
}

/// Appends the platform's own `text` to `buf[..len]`; returns the new length.
///
/// WHY this exists: a status word, a cooling state and a charging state all
/// arrive from the kernel as text. Copying them verbatim is the whole point
/// of quoting the platform, so they get one code path instead of three
/// hand-rolled copies.
fn push_platform_text(buf: &mut [u8], len: usize, text: &[u8]) -> usize {
    let take = text.len().min(buf.len().saturating_sub(len));
    buf[len..len + take].copy_from_slice(&text[..take]);
    len + take
}

/// Writes `n` as decimal ASCII into `out`; returns the byte count.
///
/// WHY a signed writer: the kernel's thermal zones and the fuel gauge's
/// temperature are signed degrees, and a negative value printed as a positive
/// one is a different measurement.
fn write_signed(n: i64, out: &mut [u8]) -> usize {
    if n < 0 {
        if out.is_empty() {
            return 0;
        }
        out[0] = b'-';
        1 + write_decimal_u64(n.unsigned_abs(), &mut out[1..])
    } else {
        write_decimal_u64(n as u64, out)
    }
}

/// Builds the fuel-gauge caption from the platform's own payload.
///
/// WHY the numbers only appear when the platform says the gauge is present:
/// an absent payload carries zeroes, and zeroes in an absent payload are the
/// platform's absence rather than a measurement.
fn battery_reading_caption(out: &mut [u8], app: &SettingsApp) -> usize {
    let t = &app.battery_telemetry;
    let mut n = 0usize;
    n += write_signed(t.soc, &mut out[n..]);
    n = push_suffix(out, n, b"% - ");
    n += write_signed(t.voltage_mv, &mut out[n..]);
    n = push_suffix(out, n, b" mV - ");
    n += write_signed(t.temp_c, &mut out[n..]);
    n = push_suffix(out, n, b" C - ");
    n += write_signed(t.capacity_mah, &mut out[n..]);
    n = push_suffix(out, n, b" mAh");
    n
}

/// Builds the fuel gauge's charging-state caption from the platform's payload.
fn battery_charging_caption(out: &mut [u8], app: &SettingsApp) -> usize {
    let t = &app.battery_telemetry;
    let n = push_suffix(out, 0, b"Charging state: ");
    push_platform_text(out, n, &t.charging[..t.charging_len])
}

/// Builds the thermal zone caption from the platform's own payload.
///
/// WHY the zones are named one by one: the governor decides per zone, so a
/// single blended number is a measurement the platform never made.
fn thermal_zone_caption(out: &mut [u8], app: &SettingsApp) -> usize {
    let t = &app.thermal_telemetry;
    let mut n = 0usize;
    n = push_suffix(out, n, b"CPU ");
    n += write_signed(t.cpu_c, &mut out[n..]);
    n = push_suffix(out, n, b"C GPU ");
    n += write_signed(t.gpu_c, &mut out[n..]);
    n = push_suffix(out, n, b"C BAT ");
    n += write_signed(t.battery_c, &mut out[n..]);
    n = push_suffix(out, n, b"C MOD ");
    n += write_signed(t.modem_c, &mut out[n..]);
    n = push_suffix(out, n, b"C CHG ");
    n += write_signed(t.charging_c, &mut out[n..]);
    n = push_suffix(out, n, b"C");
    n
}

/// Builds the thermal cooling caption: the platform's cooling state and the
/// platform's throttling flag, both as the kernel published them.
fn thermal_cooling_caption(out: &mut [u8], app: &SettingsApp) -> usize {
    let t = &app.thermal_telemetry;
    let mut n = push_suffix(out, 0, b"Cooling: ");
    n = push_platform_text(out, n, &t.state[..t.state_len]);
    n = push_suffix(out, n, b" - ");
    n = push_suffix(
        out,
        n,
        if t.throttling {
            b"throttling: on"
        } else {
            b"throttling: off"
        },
    );
    n
}

/// Copies `text` into `out`; returns the byte count.
fn copy_text(out: &mut [u8], text: &[u8]) -> usize {
    let n = text.len().min(out.len());
    out[..n].copy_from_slice(&text[..n]);
    n
}

/// The reason the sensor bus gave no reading, in the platform's own words.
///
/// WHY the platform's words and not this app's: the kernel publishes the
/// status name for every failure and a verbatim `error` string for an
/// unbound bus. Paraphrasing either would let the app claim more than the
/// platform did.
fn sensor_absence_caption(out: &mut [u8], app: &SettingsApp) -> usize {
    match app.sensor_outcome {
        QueryOutcome::Failed(e) => {
            let n = push_suffix(out, 0, b"Sensor query failed: ");
            push_platform_text(out, n, syscall_status_name(e))
        }
        QueryOutcome::Malformed => copy_text(out, b"Sensor payload lacked the expected fields"),
        QueryOutcome::Empty => copy_text(out, b"Sensor telemetry unavailable"),
        _ => {
            // The platform's own `error` string, quoted verbatim.
            let t = &app.sensor_telemetry;
            let n = t.error_msg_len.min(out.len());
            out[..n].copy_from_slice(&t.error_msg[..n]);
            n
        }
    }
}

/// The reason the fuel-gauge query gave no reading, in the platform's words.
fn battery_absence_caption(out: &mut [u8], app: &SettingsApp) -> usize {
    match app.battery_outcome {
        QueryOutcome::Failed(e) => {
            let n = push_suffix(out, 0, b"Battery query failed: ");
            push_platform_text(out, n, syscall_status_name(e))
        }
        QueryOutcome::Absent => copy_text(
            out,
            b"The platform reports no fuel gauge (present=false)",
        ),
        QueryOutcome::Malformed => copy_text(out, b"Battery payload lacked the expected fields"),
        _ => copy_text(out, b"Battery telemetry unavailable"),
    }
}

/// The reason the thermal query gave no reading, in the platform's words.
fn thermal_absence_caption(out: &mut [u8], app: &SettingsApp) -> usize {
    match app.thermal_outcome {
        QueryOutcome::Failed(e) => {
            let n = push_suffix(out, 0, b"Thermal query failed: ");
            push_platform_text(out, n, syscall_status_name(e))
        }
        QueryOutcome::Absent => copy_text(
            out,
            b"The platform reports no thermal sensor (present=false)",
        ),
        QueryOutcome::Malformed => copy_text(out, b"Thermal payload lacked the expected fields"),
        _ => copy_text(out, b"Temperature telemetry unavailable"),
    }
}

/// Asks the platform whether it has a hardware category.
///
/// WHY the answer is kept even when it is "unavailable": the difference
/// between "the platform says it has no cellular controller" and "the app
/// never asked" is the difference between a fact and a silence.
fn hardware_availability(category: &str) -> HardwareAvailability {
    match std::settings_hardware_status(category) {
        Ok(code) => parse_hardware_availability(code),
        Err(_) => HardwareAvailability::Unknown,
    }
}

/// The badge for a hardware-category card: the platform's own verdict.
fn availability_badge(state: HardwareAvailability) -> (&'static [u8], u32) {
    match state {
        HardwareAvailability::Available => (b"AVAILABLE", SUCCESS_LABEL),
        HardwareAvailability::Emulated => (b"EMULATED", THEME.on_surface_variant),
        HardwareAvailability::Unavailable => (b"UNAVAILABLE", THEME.on_surface_variant),
        HardwareAvailability::Unknown => (b"UNAVAILABLE", THEME.on_surface_variant),
    }
}

/// The caption the Display row carries.
///
/// WHY the platform's answer decides the wording: the kernel publishes one
/// verdict per hardware category, so a row that said "not reported" about a
/// display the platform does have would be its own kind of untruth.
fn display_row_caption(out: &mut [u8; 72], state: HardwareAvailability) -> usize {
    display_caption(out, state != HardwareAvailability::Unknown)
}

/// Reads the document in `key` and asks the platform who handles it.
///
/// WHY the content index is asked first: a path does not say what a document
/// is, and the media type the index holds is the only thing the intent
/// registry resolves against.
fn read_document_slot(key: &str) -> DocumentSlot {
    let mut slot = DocumentSlot::EMPTY;
    let mut path = [0u8; 192];
    let Ok(n) = std::settings_get(key, &mut path) else {
        return slot;
    };
    let Ok(text) = core::str::from_utf8(&path[..n]) else {
        return slot;
    };
    let text = text.trim();
    if text.is_empty() {
        return slot;
    }
    let mut raw = [0u8; 2048];
    let Some(record) = std::content::content_index_find_path(text, &mut raw) else {
        return slot;
    };
    let path_len = text.len().min(slot.path.len());
    slot.path[..path_len].copy_from_slice(&text.as_bytes()[..path_len]);
    slot.path_len = path_len;
    let mime_len = record.mime.len().min(slot.mime.len());
    slot.mime[..mime_len].copy_from_slice(&record.mime.as_bytes()[..mime_len]);
    slot.mime_len = mime_len;
    fill_handlers(&mut slot);
    fill_resolved(&mut slot);
    slot
}

/// Fills the slot's handler list from the platform's intent registry.
///
/// WHY the registry is asked and not guessed: the set of apps that can open a
/// document is whatever the installed packages declared, and a list the app
/// wrote itself would name apps that are not installed.
fn fill_handlers(slot: &mut DocumentSlot) {
    let mut buf = [0u8; 1024];
    let Ok(n) = std::content::intent_list(&mut buf) else {
        return;
    };
    let Ok(text) = core::str::from_utf8(&buf[..n]) else {
        return;
    };
    for line in text.split('\n') {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split('|');
        let (Some(kind), Some(value), Some(package)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if kind != "mime" {
            continue;
        }
        if value.as_bytes() != &slot.mime[..slot.mime_len] {
            continue;
        }
        if slot.package_count >= slot.packages.len() {
            break;
        }
        let take = package.len().min(slot.packages[0].len());
        slot.packages[slot.package_count][..take].copy_from_slice(&package.as_bytes()[..take]);
        slot.package_lens[slot.package_count] = take;
        slot.package_count += 1;
    }
}

/// Asks the platform which package it resolves this media type to.
///
/// WHY a refusal names nothing: the platform's own answer to a media type
/// with no handler is that there is no handler, and the app must say that
/// rather than offer a substitute.
fn fill_resolved(slot: &mut DocumentSlot) {
    let Ok(mime) = core::str::from_utf8(&slot.mime[..slot.mime_len]) else {
        return;
    };
    let mut out = [0u8; 64];
    let Ok(n) = std::content::intent_resolve(
        std::content::IntentKind::Mime,
        mime,
        &mut out,
    ) else {
        return;
    };
    let take = n.min(slot.resolved.len());
    slot.resolved[..take].copy_from_slice(&out[..take]);
    slot.resolved_len = take;
}

/// Hands the document to the package the platform resolves for it.
///
/// WHY the platform picks and not the app: the registry is where the
/// installed packages declared what they take, and an app that chose for
/// itself would be choosing from a list it made up.
pub fn dispatch_document(slot: &DocumentSlot) -> DispatchOutcome {
    if slot.mime_len == 0 || slot.path_len == 0 {
        return DispatchOutcome::NoHandler;
    }
    let (Ok(mime), Ok(path)) = (
        core::str::from_utf8(&slot.mime[..slot.mime_len]),
        core::str::from_utf8(&slot.path[..slot.path_len]),
    ) else {
        return DispatchOutcome::Refused;
    };
    match std::content::intent_dispatch(std::content::IntentKind::Mime, mime, path) {
        Ok(_) => DispatchOutcome::Dispatched,
        Err(err) if err == std::content::ERR_NO_HANDLER => DispatchOutcome::NoHandler,
        Err(_) => DispatchOutcome::Refused,
    }
}

/// The caption the document-handler rows carry.
///
/// WHY the three cases are told apart: a slot with a document that the
/// platform holds has handlers, a slot with a document the platform does not
/// hold has none to ask about, and a slot holding a catalogue key is not a
/// document at all.
fn handler_row_caption(out: &mut [u8; 96], slot: &DocumentSlot) -> usize {
    let packages = slot.handler_packages();
    handler_caption(
        out,
        slot.mime_len > 0,
        &packages[..slot.package_count.min(packages.len())],
    )
}

/// Pill badge, right-aligned helper: the label's own surface as the plate, a
/// 1px ink rim, label centred. The width is derived from the measured label so
/// the pill always fits its text and the caller can reserve exactly that much
/// horizontal space.
///
/// WHY the plate is the caller's surface and not `surface_container_high`: the
/// chip used to be painted as a plate inside the badge, and against the white
/// card the badge sits on (#FFFFFF) that chip (#EFEEE9) measures 1.16:1 - and
/// 1.11:1 on the page. A plate that is invisible against the surface it is
/// supposed to sit on is not a plate, it is a smudge; it made the badge read as
/// flat text with a ragged edge. The rim (one pixel of the label's own ink) is
/// what defines the badge, so it is the part measured: `on_surface_variant`
/// #525458 on the card is 7.59:1 and the readable green is 5.02:1, both over
/// the 3:1 floor for a control's defining edge.
fn badge_w(label: &[u8], boxes: RowBoxes) -> usize {
    boxes.w(label, TYPE_H3, false) + BADGE_PAD
}

fn badge_pixel(
    x: usize,
    y: usize,
    bx0: usize,
    by0: usize,
    label: &[u8],
    ink: u32,
    bg: u32,
    boxes: RowBoxes,
) -> Option<u32> {
    let w = badge_w(label, boxes);
    let h = boxes.badge_h();
    if !in_round_rect(x, y, bx0, by0, w, h, h / 2) {
        return None;
    }
    if !in_round_rect(x, y, bx0 + 1, by0 + 1, w - 2, h - 2, h / 2 - 1) {
        return Some(ink);
    }
    let tw = boxes.w(label, TYPE_H3, false);
    let tx = bx0 + (w - tw) / 2;
    let ty = by0 + (h - boxes.title()) / 2;
    if let Some(c) = boxes.ink(x, y, tx, ty, TYPE_H3, label, tw + 1, ink, bg, false) {
        return Some(c);
    }
    Some(bg)
}

/// One action button: a pill with a fitted, centred label.
///
/// WHY this is a shared helper rather than three copies: the design doc's closing
/// note asks for reusable components and tokens rather than per-screen
/// hard-coding, and this app has three action rows (wallpaper Apply/Reset, screen
/// lock Set/Change/Remove) that must share one shape, one height and one label
/// treatment or the system stops reading as one system.
///
/// WHY a pill: the reference `PrimaryButton` and `SecondaryButton` components are
/// both 999-radius at 48px tall, which at this button's height is a full pill.
/// WHY the `rim` is a parameter: a dark primary pill wants no outline at all,
/// while a soft secondary pill needs a hairline to read against the base.
#[allow(clippy::too_many_arguments)]
fn button_pixel(
    x: usize,
    y: usize,
    bx0: usize,
    by0: usize,
    bw: usize,
    bh: usize,
    label: &[u8],
    fill: u32,
    ink: u32,
    rim: Option<u32>,
) -> Option<u32> {
    if !in_round_rect(x, y, bx0, by0, bw, bh, bh / 2) {
        return None;
    }
    if !in_round_rect(x, y, bx0 + 1, by0 + 1, bw - 2, bh - 2, bh / 2 - 1) {
        return Some(rim.unwrap_or(fill));
    }
    let lw = run_w(label, TYPE_H3, true);
    // WHY the label is fitted before it is centred: `bw - lw` underflows in usize
    // when a label is wider than its button, and the wrapped origin then puts the
    // text off the surface with the button drawn only part-way.
    let lx = if lw + 2 * BUTTON_PAD >= bw {
        bx0 + BUTTON_PAD
    } else {
        bx0 + (bw - lw) / 2
    };
    if let Some(c) = run_ink(
        x,
        y,
        lx,
        by0 + (bh - LINE_H) / 2,
        TYPE_H3,
        label,
        bw - 2 * BUTTON_PAD,
        ink,
        fill,
        true,
    ) {
        return Some(c);
    }
    Some(fill)
}

/// One segment of a segmented control: dark fill when selected, soft fill with
/// a visible resting edge when not.
///
/// WHY this is shared by the DVFS selector and the wallpaper target selector:
/// a segmented control is one component with one selected/unselected treatment,
/// and two treatments for "the chosen of three" would make the same interaction
/// mean two things.
///
/// WHY the inactive rim is `VISIBLE_HAIRLINE` and not `Theme::border`: the rim
/// is the only thing marking an unselected segment as a control you can press,
/// so it carries the 3:1 non-text floor by itself, and #E5E5E5 on the segment's
/// own chip fill (#EFEEE9) measures 1.08:1 - 1.21:1 against the page and 1.26:1
/// against the card the control sits on. `Theme::muted` measures 4.59 / 5.11 /
/// 5.33:1 on those three, and stays 3.72:1 away from the selected segment's
/// `on_surface` fill, so chosen-vs-resting is still readable as two states.
fn segment_pixel(
    x: usize,
    y: usize,
    sx0: usize,
    sy0: usize,
    sw: usize,
    sh: usize,
    label: &[u8],
    active: bool,
) -> Option<u32> {
    if !in_round_rect(x, y, sx0, sy0, sw, sh, CONTROL_R) {
        return None;
    }
    if !active && !in_round_rect(x, y, sx0 + 1, sy0 + 1, sw - 2, sh - 2, CONTROL_R - 1) {
        return Some(VISIBLE_HAIRLINE);
    }
    let fill = if active { THEME.on_surface } else { THEME.surface_container_high };
    let lw = run_w(label, TYPE_H3, true);
    let lx = if lw + 2 * std::design::spacing::GRID_8 >= sw {
        sx0 + std::design::spacing::GRID_8
    } else {
        sx0 + (sw - lw) / 2
    };
    if let Some(c) = run_ink(
        x,
        y,
        lx,
        sy0 + (sh - LINE_H) / 2,
        TYPE_H3,
        label,
        sw - 2 * std::design::spacing::GRID_8,
        if active { THEME.surface_container } else { THEME.on_surface },
        fill,
        true,
    ) {
        return Some(c);
    }
    Some(fill)
}

/// Standard row card head: bold title on its own line (never truncated by a
/// badge, because the title owns the full card width), caption below with the
/// badge column explicitly reserved, badge right-aligned on the caption line.
///
/// WHY the title is the H3 rung rather than the Display rung it used to be: the
/// doc puts a list label at Body/H3, and at the only two sizes this face can draw
/// the row title has to sit one rung below the screen title or the screen and its
/// rows read as one flat rank. The doc's H2 (28-32) is not expressible, so H3 is
/// the nearest rung that is *below* the screen title rather than a silent
/// approximation of Body.
///
/// WHY the caption is the rung below its title rather than the title's own rung
/// in a lighter ink: the two roles then differ only by weight, and a row whose
/// label and supporting line are the same cap height reads as one block of text
/// with an accent on the first word. The ladder has a caption rung, and this is
/// the pair it was meant for.
fn row_head(
    x: usize,
    y: usize,
    cy: usize,
    title: &[u8],
    caption: &[u8],
    cap_ink: u32,
    badge: &[u8],
    badge_ink: u32,
    boxes: RowBoxes,
) -> Option<u32> {
    let bw = badge_w(badge, boxes);
    let bx0 = DETAIL_X + DETAIL_W - ROW_PAD - bw;
    let cap_fit = DETAIL_W - 2 * ROW_PAD - bw - BADGE_GAP;
    let title_fit = if bw > 0 { cap_fit } else { DETAIL_W - 2 * ROW_PAD };
    if let Some(c) = boxes.ink(
        x,
        y,
        DETAIL_X + ROW_PAD,
        cy + boxes.title_dy(),
        TYPE_H3,
        title,
        title_fit,
        THEME.on_surface,
        THEME.surface_container,
        true,
    ) {
        return Some(c);
    }
    if let Some(c) = boxes.ink(
        x,
        y,
        DETAIL_X + ROW_PAD,
        cy + boxes.cap_dy(),
        TYPE_CAPTION,
        caption,
        cap_fit,
        cap_ink,
        THEME.surface_container,
        false,
    ) {
        return Some(c);
    }
    badge_pixel(
        x,
        y,
        bx0,
        cy + boxes.badge_dy(),
        badge,
        badge_ink,
        THEME.surface_container,
        boxes,
    )
}

/// One row of the document-handler list.
///
/// WHY it is a list row and not a card: the row answers a question about
/// the platform's intent registry, and a list of the apps that declared a
/// handler is a list. The platform's own list-row treatment supplies the
/// divider's ink and the padding.
///
/// WHY the plate is `CARD.fill` and not `ROW.fill`: the row is drawn inside its
/// own card (see `detail_pixel`, which clips every row with `card_pixel`), so
/// `ROW.fill` (#FAFAFA) painted a second plate 1.04:1 away from the card
/// (#FFFFFF) under it - the flat band this row was flagged for. The row now
/// takes the card's own fill, and only the divider marks the row boundary: the
/// platform's `outline_variant` (#E5E5E5) is 1.21:1 on that white, under the
/// 1.3:1 divider floor, so the divider uses `VISIBLE_HAIRLINE` (5.33:1).
fn handler_row_pixel(
    x: usize,
    y: usize,
    cy: usize,
    slot: &DocumentSlot,
    title: &[u8],
    outcome: &DispatchOutcome,
    boxes: RowBoxes,
) -> Option<u32> {
    // The divider the platform's list row draws between rows.
    if y == cy && x >= DETAIL_X && x < DETAIL_X + DETAIL_W {
        return Some(VISIBLE_HAIRLINE);
    }
    let text_x = DETAIL_X + ROW.pad;
    let text_w = DETAIL_W - 2 * ROW.pad;
    if let Some(c) = boxes.ink(
        x,
        y,
        text_x,
        cy + ROW.pad,
        TYPE_H3,
        title,
        text_w,
        THEME.on_surface,
        CARD.fill,
        true,
    ) {
        return Some(c);
    }
    let mut cap = [0u8; 96];
    let cap_len = handler_row_caption(&mut cap, slot);
    if let Some(c) = boxes.ink(
        x,
        y,
        text_x,
        cy + ROW.pad + boxes.title(),
        TYPE_CAPTION,
        &cap[..cap_len],
        text_w,
        THEME.on_surface_variant,
        CARD.fill,
        false,
    ) {
        return Some(c);
    }
    // The outcome of the last dispatch, in the platform's own terms.
    let (badge, badge_ink): (&[u8], u32) = match outcome {
        DispatchOutcome::Dispatched => (&b"DISPATCHED"[..], SUCCESS_LABEL),
        DispatchOutcome::NoHandler => (&b"NO HANDLER"[..], THEME.on_surface_variant),
        DispatchOutcome::Refused => (&b"REFUSED"[..], THEME.on_surface_variant),
        DispatchOutcome::Unattempted => (&b"TAP TO SEND"[..], THEME.on_surface_variant),
    };
    let bw = badge_w(badge, boxes);
    let bx0 = DETAIL_X + DETAIL_W - ROW.pad - bw;
    if let Some(c) = badge_pixel(
        x,
        y,
        bx0,
        cy + boxes.handler_badge_dy(),
        badge,
        badge_ink,
        CARD.fill,
        boxes,
    ) {
        return Some(c);
    }
    Some(CARD.fill)
}

/// One segment of the DVFS profile selector.
/// One segment of the user text scale selector.
fn font_scale_segment_pixel(x: usize, y: usize, cy: usize, app: &SettingsApp, i: usize) -> Option<u32> {
    let sx = DETAIL_X + ROW_PAD + i * (FONT_SEG_W + FONT_SEG_GAP);
    let label: &[u8] = match i {
        0 => b"Compact",
        1 => b"Normal",
        2 => b"Large",
        _ => b"X-Large",
    };
    let active = app.text_scale.as_u8() as usize == i;
    segment_pixel(
        x,
        y,
        sx,
        cy + RowBoxes::user().seg_dy(),
        FONT_SEG_W,
        SEG_H,
        label,
        active,
    )
}

fn profile_segment_pixel(x: usize, y: usize, cy: usize, app: &SettingsApp, i: usize) -> Option<u32> {
    let sx = DETAIL_X + ROW_PAD + i * (SEG_W + SEG_GAP);
    let label: &[u8] = match i {
        0 => b"Performance",
        1 => b"Balanced",
        _ => b"PowerSaver",
    };
    // WHY the `map(...) == Some(i)` guard: `power_profile` is `Option`, so a profile
    // that has never been read from or applied to the kernel highlights NO
    // segment. Previously this defaulted to a hardcoded Balanced, which drew a
    // committed-looking selection the kernel had never reported.
    let active = app.power_profile.map(|p| p.index()) == Some(i);
    segment_pixel(
        x,
        y,
        sx,
        cy + RowBoxes::user().seg_dy(),
        SEG_W,
        SEG_H,
        label,
        active,
    )
}

/// Diagnostic row item text and badge positioning offsets.
const DIAG_TITLE_DY: usize = 16;
const DIAG_CAP_DY: usize = 48;
const DIAG_BADGE_DY: usize = 44;

/// The same offsets for the two-caption diagnostic rows.
///
/// WHY the tall rows start higher: a two-caption row has one more 24px line,
/// and the card grew by 16px, so the title moves up to keep the block of
/// text the same distance from the card's top edge.
const DIAG_TALL_TITLE_DY: usize = 12;
const DIAG_TALL_CAP_DY: usize = 40;
const DIAG_TALL_CAP2_DY: usize = 64;
const DIAG_TALL_BADGE_DY: usize = 36;

/// Specialized row head renderer for the Sensors & Diagnostics cards.
///
/// WHY there is a second caption: two of the platform's payloads carry more
/// than one reading, and the honest caption for them is two lines. The
/// second line reserves the badge column, so a long caption can never run
/// under the pill.
#[allow(clippy::too_many_arguments)]
fn diag_row_head(
    x: usize,
    y: usize,
    cy: usize,
    title: &[u8],
    caption: &[u8],
    cap_ink: u32,
    caption2: &[u8],
    badge: &[u8],
    badge_ink: u32,
    tall: bool,
) -> Option<u32> {
    // WHY this surface pins the platform's own boxes: the diagnostic cards are a
    // fixed stack of `DIAG_ROW_H` cards at written-down offsets, and a rung that
    // moved the caption would move ink off the plate the reading sits on. The
    // rows are not derived from the ladder, so the ladder is what they draw.
    let boxes = RowBoxes::platform();
    let (title_dy, cap_dy, cap2_dy, badge_dy) = if tall {
        (
            DIAG_TALL_TITLE_DY,
            DIAG_TALL_CAP_DY,
            DIAG_TALL_CAP2_DY,
            DIAG_TALL_BADGE_DY,
        )
    } else {
        (DIAG_TITLE_DY, DIAG_CAP_DY, DIAG_CAP_DY, DIAG_BADGE_DY)
    };
    let bw = badge_w(badge, boxes);
    let bx0 = DETAIL_X + DETAIL_W - ROW_PAD - bw;
    let cap_fit = DETAIL_W - 2 * ROW_PAD - bw - BADGE_GAP;
    let title_fit = if bw > 0 { cap_fit } else { DETAIL_W - 2 * ROW_PAD };
    if let Some(c) = boxes.ink(
        x,
        y,
        DETAIL_X + ROW_PAD,
        cy + title_dy,
        TYPE_H3,
        title,
        title_fit,
        THEME.on_surface,
        THEME.surface_container,
        true,
    ) {
        return Some(c);
    }
    if let Some(c) = run_ink(
        x,
        y,
        DETAIL_X + ROW_PAD,
        cy + cap_dy,
        TYPE_CAPTION,
        caption,
        cap_fit,
        cap_ink,
        THEME.surface_container,
        false,
    ) {
        return Some(c);
    }
    if !caption2.is_empty() {
        if let Some(c) = run_ink(
            x,
            y,
            DETAIL_X + ROW_PAD,
            cy + cap2_dy,
            TYPE_CAPTION,
            caption2,
            cap_fit,
            cap_ink,
            THEME.surface_container,
            false,
        ) {
            return Some(c);
        }
    }
    badge_pixel(
        x,
        y,
        bx0,
        cy + badge_dy,
        badge,
        badge_ink,
        THEME.surface_container,
        boxes,
    )
}

/// The badge for a sensor-bus row: the platform's verdict, not this app's.
fn sensor_badge(app: &SettingsApp) -> (&'static [u8], u32) {
    match app.sensor_outcome {
        QueryOutcome::Reported => (b"ONLINE", SUCCESS_LABEL),
        QueryOutcome::Absent => (b"UNBOUND", THEME.on_surface_variant),
        _ => (b"UNAVAILABLE", THEME.on_surface_variant),
    }
}

/// The badge for a fuel-gauge row: the platform's verdict, not this app's.
fn battery_badge(app: &SettingsApp) -> (&'static [u8], u32) {
    match app.battery_outcome {
        QueryOutcome::Reported => (b"REPORTED", SUCCESS_LABEL),
        QueryOutcome::Absent => (b"UNBOUND", THEME.on_surface_variant),
        _ => (b"UNAVAILABLE", THEME.on_surface_variant),
    }
}

/// The badge for a thermal row: the platform's verdict, not this app's.
fn thermal_badge(app: &SettingsApp) -> (&'static [u8], u32) {
    match app.thermal_outcome {
        QueryOutcome::Reported => (b"REPORTED", SUCCESS_LABEL),
        QueryOutcome::Absent => (b"UNBOUND", THEME.on_surface_variant),
        _ => (b"UNAVAILABLE", THEME.on_surface_variant),
    }
}

/// Renders one live diagnostic sensor row on the dedicated Sensors & Diagnostics sub-page.
fn diag_row_pixel(
    x: usize,
    y: usize,
    app: &SettingsApp,
    row: usize,
    cy: usize,
) -> Option<u32> {
    let t = &app.sensor_telemetry;
    match row {
        0 => {
            let mut cap_buf = [0u8; 96];
            if t.is_present {
                let mut n = 0;
                let s = b"Y-axis accel: ";
                cap_buf[..s.len()].copy_from_slice(s);
                n += s.len();
                if t.accel_y < 0 {
                    cap_buf[n] = b'-';
                    n += 1;
                }
                let mag = (if t.accel_y < 0 { -t.accel_y } else { t.accel_y }) as u32;
                n += write_decimal(mag, &mut cap_buf[n..]);
                let mg = b" mg (live)";
                let take = mg.len().min(cap_buf.len() - n);
                cap_buf[n..n + take].copy_from_slice(&mg[..take]);
                n += take;
                diag_row_head(
                    x,
                    y,
                    cy,
                    b"Accelerometer (3-Axis IMU)",
                    &cap_buf[..n],
                    SUCCESS_LABEL,
                    b"",
                    b"ONLINE",
                    SUCCESS_LABEL,
                    false,
                )
            } else {
                let n = sensor_absence_caption(&mut cap_buf, app);
                let (badge, badge_ink) = sensor_badge(app);
                diag_row_head(
                    x,
                    y,
                    cy,
                    b"Accelerometer (3-Axis IMU)",
                    &cap_buf[..n],
                    THEME.on_surface_variant,
                    b"",
                    badge,
                    badge_ink,
                    false,
                )
            }
        }
        1 => {
            // WHY this row never claims a reading: the kernel's
            // `sys_sensor_read` serialises orientation, one acceleration
            // axis, ambient lux and the proximity flag - and no angular rate
            // of any kind. There is no gyro axis in the payload to decode, so
            // the honest card names the absence instead of describing a
            // gyroscope that is spinning.
            diag_row_head(
                x,
                y,
                cy,
                b"Gyroscope (Angular Rate)",
                b"The platform reports no gyroscope axis",
                THEME.on_surface_variant,
                b"",
                b"NOT REPORTED",
                THEME.on_surface_variant,
                false,
            )
        }
        2 => {
            // The screen orientation. WHY this row exists: the platform
            // reports an orientation in the sensor payload, and the card that
            // used to show it was titled for a magnetic field sensor - a
            // card for a device the kernel does not have, displaying a
            // reading from one it does. The reading is real; the title was
            // the fabrication, so the title changed and the reading stayed.
            let mut cap_buf = [0u8; 96];
            if t.is_present {
                if t.orientation_len > 0 {
                    let mut n = push_suffix(&mut cap_buf, 0, b"Orientation: ");
                    n = push_platform_text(&mut cap_buf, n, &t.orientation[..t.orientation_len]);
                    diag_row_head(
                        x,
                        y,
                        cy,
                        b"Screen Orientation",
                        &cap_buf[..n],
                        SUCCESS_LABEL,
                        b"",
                        b"ONLINE",
                        SUCCESS_LABEL,
                        false,
                    )
                } else {
                    let n = copy_text(&mut cap_buf, b"The platform reported no screen orientation");
                    diag_row_head(
                        x,
                        y,
                        cy,
                        b"Screen Orientation",
                        &cap_buf[..n],
                        THEME.on_surface_variant,
                        b"",
                        b"UNAVAILABLE",
                        THEME.on_surface_variant,
                        false,
                    )
                }
            } else {
                let n = sensor_absence_caption(&mut cap_buf, app);
                let (badge, badge_ink) = sensor_badge(app);
                diag_row_head(
                    x,
                    y,
                    cy,
                    b"Screen Orientation",
                    &cap_buf[..n],
                    THEME.on_surface_variant,
                    b"",
                    badge,
                    badge_ink,
                    false,
                )
            }
        }
        3 => {
            let mut cap_buf = [0u8; 96];
            if t.is_present {
                let mut n = 0;
                let s = b"Ambient illuminance: ";
                cap_buf[..s.len()].copy_from_slice(s);
                n += s.len();
                let mag = t.lux.max(0) as u32;
                n += write_decimal(mag, &mut cap_buf[n..]);
                let lx = b" lux";
                let take = lx.len().min(cap_buf.len() - n);
                cap_buf[n..n + take].copy_from_slice(&lx[..take]);
                n += take;
                diag_row_head(
                    x,
                    y,
                    cy,
                    b"Ambient Light Sensor",
                    &cap_buf[..n],
                    SUCCESS_LABEL,
                    b"",
                    b"ONLINE",
                    SUCCESS_LABEL,
                    false,
                )
            } else {
                let n = sensor_absence_caption(&mut cap_buf, app);
                let (badge, badge_ink) = sensor_badge(app);
                diag_row_head(
                    x,
                    y,
                    cy,
                    b"Ambient Light Sensor",
                    &cap_buf[..n],
                    THEME.on_surface_variant,
                    b"",
                    badge,
                    badge_ink,
                    false,
                )
            }
        }
        4 => {
            let mut cap_buf = [0u8; 96];
            if t.is_present {
                // WHY 30 mm and not the 5 cm this used to print: the kernel's
                // own threshold is `distance_mm < 30`
                // (kernel/src/sensor/proximity.rs:19), so a card that
                // announced a 50 mm near-range was describing a range the
                // platform never used.
                if t.is_near {
                    diag_row_head(
                        x,
                        y,
                        cy,
                        b"Proximity Sensor (IR ToF)",
                        b"Infrared proximity: object near (<30 mm)",
                        THEME.primary,
                        b"",
                        b"NEAR",
                        THEME.primary,
                        false,
                    )
                } else {
                    diag_row_head(
                        x,
                        y,
                        cy,
                        b"Proximity Sensor (IR ToF)",
                        b"Infrared proximity: clear (>=30 mm)",
                        SUCCESS_LABEL,
                        b"",
                        b"ONLINE",
                        SUCCESS_LABEL,
                        false,
                    )
                }
            } else {
                let n = sensor_absence_caption(&mut cap_buf, app);
                let (badge, badge_ink) = sensor_badge(app);
                diag_row_head(
                    x,
                    y,
                    cy,
                    b"Proximity Sensor (IR ToF)",
                    &cap_buf[..n],
                    THEME.on_surface_variant,
                    b"",
                    badge,
                    badge_ink,
                    false,
                )
            }
        }
        5 => {
            // The fuel gauge: the platform's own state of charge, voltage,
            // temperature and capacity, with the charging state it reported.
            let mut cap_buf = [0u8; 96];
            let mut cap2_buf = [0u8; 48];
            if app.battery_outcome == QueryOutcome::Reported {
                let n = battery_reading_caption(&mut cap_buf, app);
                let n2 = battery_charging_caption(&mut cap2_buf, app);
                diag_row_head(
                    x,
                    y,
                    cy,
                    b"Fuel Gauge (Battery)",
                    &cap_buf[..n],
                    SUCCESS_LABEL,
                    &cap2_buf[..n2],
                    b"REPORTED",
                    SUCCESS_LABEL,
                    true,
                )
            } else {
                let n = battery_absence_caption(&mut cap_buf, app);
                let (badge, badge_ink) = battery_badge(app);
                diag_row_head(
                    x,
                    y,
                    cy,
                    b"Fuel Gauge (Battery)",
                    &cap_buf[..n],
                    THEME.on_surface_variant,
                    b"",
                    badge,
                    badge_ink,
                    true,
                )
            }
        }
        7 => {
            // The key-derivation probe, moved off the Security page. WHY it
            // stays: the answer is the kernel's own, from the one derivation
            // this app is allowed to attempt, and the old row on the consumer
            // page replaced it with a literal. WHY it is not on that page: a
            // user can neither read nor act on whether an application key
            // derived, so the row was a diagnostic wearing a setting's
            // clothes - and the word "keystore" is not a word on a phone.
            let (cap, badge, badge_ink): (&[u8], &[u8], u32) = match app.keystore {
                KeystoreProbe::Derived => (
                    b"Application key derivation succeeded",
                    b"REPORTED",
                    SUCCESS_LABEL,
                ),
                KeystoreProbe::Short => (
                    b"Derivation returned a short, unusable key",
                    b"REPORTED",
                    THEME.on_surface_variant,
                ),
                KeystoreProbe::Refused => (
                    b"Derivation refused by the kernel",
                    b"REFUSED",
                    THEME.on_surface_variant,
                ),
                KeystoreProbe::Untested => (
                    b"Derivation has not been attempted",
                    b"UNTESTED",
                    THEME.on_surface_variant,
                ),
            };
            diag_row_head(
                x,
                y,
                cy,
                b"Key derivation probe",
                cap,
                THEME.on_surface_variant,
                b"",
                badge,
                badge_ink,
                false,
            )
        }
        _ => {
            // The thermal zones: the platform's own per-zone temperatures,
            // its cooling state and its throttling flag.
            let mut cap_buf = [0u8; 96];
            let mut cap2_buf = [0u8; 48];
            if app.thermal_outcome == QueryOutcome::Reported {
                let n = thermal_zone_caption(&mut cap_buf, app);
                let n2 = thermal_cooling_caption(&mut cap2_buf, app);
                diag_row_head(
                    x,
                    y,
                    cy,
                    b"Thermal Telemetry Zones",
                    &cap_buf[..n],
                    SUCCESS_LABEL,
                    &cap2_buf[..n2],
                    b"REPORTED",
                    SUCCESS_LABEL,
                    true,
                )
            } else {
                let n = thermal_absence_caption(&mut cap_buf, app);
                let (badge, badge_ink) = thermal_badge(app);
                diag_row_head(
                    x,
                    y,
                    cy,
                    b"Thermal Telemetry Zones",
                    &cap_buf[..n],
                    THEME.on_surface_variant,
                    b"",
                    badge,
                    badge_ink,
                    true,
                )
            }
        }
    }
}

/// Dedicated full-screen Sensors & Diagnostics pixel renderer (7 stacked diagnostic cards).
fn sensors_pixel(x: usize, y: usize, app: &SettingsApp) -> u32 {
    if let Some(c) = run_ink(
        x,
        y,
        HEADER_X,
        HEADER_Y,
        TYPE_DISPLAY,
        b"Sensors & Diagnostics",
        W - HEADER_X - MARGIN,
        THEME.on_surface,
        THEME.surface,
        true,
    ) {
        return c;
    }
    if y == DIVIDER_Y {
        // WHY `VISIBLE_HAIRLINE`: this one-pixel rule separates the screen
        // header from the content below it, so it carries the divider floor of
        // 1.3:1 against the page - and `Theme::border` measured 1.21:1 there,
        // i.e. no rule at all. `Theme::muted` measures 5.11:1 on the same page.
        return VISIBLE_HAIRLINE;
    }
    // WHY the band is clipped: the diagnostics page is a stack, and a stack
    // that scrolls may reach up under the screen title.
    if y < DETAIL_TOP {
        return THEME.surface;
    }
    for row in 0..DIAG_ROWS {
        let (cy, ch) = sensors_row_rect_scrolled(row, app.scroll.offset);
        if cy + ch <= DETAIL_TOP || cy >= CONTENT_BOTTOM {
            continue;
        }
        if let Some(fill) = card_pixel(x, y, CONTENT_X, cy, CONTENT_W, ch, CARD_R) {
            let _ = fill;
            if let Some(c) = diag_row_pixel(x, y, app, row, cy) {
                return c;
            }
            return THEME.surface_container;
        }
    }
    THEME.surface
}

/// Renders the contents of one detail row for the pixel under test.
#[allow(clippy::too_many_arguments)]
fn row_pixel(
    x: usize,
    y: usize,
    app: &SettingsApp,
    section: Section,
    row: usize,
    cy: usize,
    fill: u32,
) -> u32 {
    let _ = fill; // rows are drawn on the white card surface

    // WHY the whole row is painted through one value: every offset and every run below
    // comes from the same rung the row's height was derived from, so a page that grew
    // its rows grew their ink with them and the tap targets stacked by `row_h` still
    // land on the card the finger was aimed at.
    let boxes = RowBoxes::user();
    match section {
        Section::Device => match row {
            0 => {
                // WHY the row asks the platform now: it used to print
                // "Direct DRM/KMS FrameBuffer (720x1440, 60Hz)" next to an
                // "ACTIVE" badge. The size in that caption was this app's own
                // logical surface, the refresh rate was never observed by
                // anything, and the badge asserted a live state no query had
                // produced. The row now carries the platform's own answer
                // about the display, the platform's own scanout size, and says
                // plainly that the refresh rate is not reported.
                let (badge, badge_ink) = match app.display {
                    HardwareAvailability::Unknown => {
                        (&b"NOT REPORTED"[..], THEME.on_surface_variant)
                    }
                    other => availability_badge(other),
                };
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Display",
                    &app.display_caption[..app.display_caption_len],
                    THEME.on_surface_variant,
                    badge,
                    badge_ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            1 => {
                // WHY the notice names the surfaces instead of the percentage
                // alone: this row used to say "Saved: ...; apps do not apply it",
                // which was the honest sentence for a build where nothing read
                // `display.text_scale`. The detail pages of this app now do --
                // their rows, captions, badges and scroll height are derived at
                // the published rung -- and the landing grid, the wallpaper and
                // screen-lock panels and the Sensors & Diagnostics page still
                // draw the platform's ladder. Both halves are stated, because a
                // notice that only names what changed is read as "everything
                // changed". How far the rung reaches past this app is deliberately
                // not listed here: `text_scale_notice` holds why, and where the
                // reach stands today.
                //
                // WHY the notice carries what the store did with the last
                // choice: the rung is published to this session whatever the
                // store says, and a badge that read "APPLIED" over a refused
                // write would claim a persistence that did not happen.
                let notice = text_scale_notice_for(app.text_scale, app.text_scale_write);
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Font Scaling",
                    notice.caption,
                    THEME.on_surface_variant,
                    notice.badge,
                    THEME.primary,
                    RowBoxes::user(),
                ) {
                    return c;
                }
                for i in 0..4 {
                    if let Some(c) = font_scale_segment_pixel(x, y, cy, app, i) {
                        return c;
                    }
                }
                // The scope line, in the feedback slot the tall row already
                // reserves. WHY the caption rung: the row's height was derived
                // from a title's box for this line, so a caption's ink in a
                // title's box has room and cannot collide with the card's edge,
                // at any level.
                if let Some(c) = boxes.ink(
                    x,
                    y,
                    DETAIL_X + ROW_PAD,
                    cy + boxes.seg_feedback_dy(),
                    TYPE_CAPTION,
                    notice.scope,
                    DETAIL_W - 2 * ROW_PAD,
                    THEME.on_surface_variant,
                    THEME.surface_container,
                    false,
                ) {
                    return c;
                }
            }
            2 => {
                // Why this row now asks the platform: it used to print
                // "Hardware audio sink unavailable" unconditionally, while the
                // very next row queried the same sound path and reported it
                // available. Two rows cannot both be readings when one is a
                // literal.
                let cap: &[u8] = match app.sound {
                    HardwareAvailability::Available => b"PCM playback reported by the platform",
                    HardwareAvailability::Emulated => b"PCM playback reported as emulated",
                    HardwareAvailability::Unavailable => {
                        b"No sound path reported by the platform"
                    }
                    HardwareAvailability::Unknown => {
                        b"Sound path not reported by the platform"
                    }
                };
                let (badge, badge_ink) = availability_badge(app.sound);
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Sound Output",
                    cap,
                    THEME.on_surface_variant,
                    badge,
                    badge_ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            3 => {
                // WHY "not reported" and not "unavailable": the platform has no
                // haptics query at all, so this app cannot know whether a motor
                // exists. The row used to assert an absent audio sink here.
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Tactile Feedback",
                    b"Haptics are not reported by the platform",
                    THEME.on_surface_variant,
                    b"NOT REPORTED",
                    THEME.on_surface_variant,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            4 => {
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"System Gestures",
                    b"Edge swipes are handled by the launcher",
                    THEME.on_surface_variant,
                    b"BUILT IN",
                    THEME.on_surface_variant,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            _ => {
                // WHY the caption names the platform's reason and not a
                // generic "unavailable": the platform distinguishes a refused
                // query from an unbound bus, and the row has to carry that
                // difference to the user.
                let mut cap_buf = [0u8; 96];
                let (cap, cap_ink): (&[u8], u32) = if app.sensor_telemetry.is_present {
                    (b"Hardware IMU & ambient photodiode online", SUCCESS_LABEL)
                } else {
                    let n = sensor_absence_caption(&mut cap_buf, app);
                    (&cap_buf[..n], THEME.on_surface_variant)
                };
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Sensors & Diagnostics",
                    cap,
                    cap_ink,
                    b"VIEW",
                    THEME.primary,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
        },
        Section::Network => match row {
            0 => {
                let reported = app.wireless == TelemetryState::Reported;
                let (caption, badge, badge_ink) = if reported {
                    (
                        &b"Wireless telemetry reported"[..],
                        &b"REPORTED"[..],
                        SUCCESS_LABEL,
                    )
                } else {
                    (
                        &b"Radio status unavailable"[..],
                        &b"UNAVAILABLE"[..],
                        THEME.on_surface_variant,
                    )
                };
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Wi-Fi Radio",
                    caption,
                    if reported { SUCCESS_LABEL } else { THEME.on_surface_variant },
                    badge,
                    badge_ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            1 => {
                // WHY the platform's own answer: the cellular controller is
                // either there or it is not, and the row used to state a
                // conclusion it had never drawn.
                let cap: &[u8] = match app.cellular {
                    HardwareAvailability::Available => {
                        b"Cellular controller reported by the platform"
                    }
                    HardwareAvailability::Emulated => {
                        b"Cellular controller reported as emulated"
                    }
                    HardwareAvailability::Unavailable => {
                        b"No cellular controller reported by the platform"
                    }
                    HardwareAvailability::Unknown => {
                        b"Cellular status not reported by the platform"
                    }
                };
                let (badge, badge_ink) = availability_badge(app.cellular);
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Cellular Baseband",
                    cap,
                    THEME.on_surface_variant,
                    badge,
                    badge_ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            2 => {
                // WHY this row no longer claims a radio is listening: the
                // platform has no radio-control call to ask, so there is no
                // switch state to report and nothing that is listening.
                //
                // WHY the row is called "Airplane mode": it is the name the
                // platform already uses for the switch -- the launcher's shade
                // inks "Airplane" and the shared section keywords carry
                // "airplane" -- and a row the user cannot switch on is still a
                // row about something they can name. "Flight Mode Status" was
                // the machine's phrase for it, and the caption below carries
                // the answer, so the row cannot be read as a switch.
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Airplane mode",
                    b"Not reported by the platform",
                    THEME.on_surface_variant,
                    b"UNAVAILABLE",
                    THEME.on_surface_variant,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            _ => {
                // WHY the platform's own answer: the Bluetooth controller is
                // either there or it is not.
                let cap: &[u8] = match app.bluetooth {
                    HardwareAvailability::Available => {
                        b"Bluetooth controller reported by the platform"
                    }
                    HardwareAvailability::Emulated => {
                        b"Bluetooth controller reported as emulated"
                    }
                    HardwareAvailability::Unavailable => {
                        b"No Bluetooth radio reported by the platform"
                    }
                    HardwareAvailability::Unknown => {
                        b"Bluetooth status not reported by the platform"
                    }
                };
                let (badge, badge_ink) = availability_badge(app.bluetooth);
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Bluetooth Low Energy",
                    cap,
                    THEME.on_surface_variant,
                    badge,
                    badge_ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
        },
        Section::Personal => match row {
            0 => {
                // WHY the card does not name an owner the store did not
                // report: an identity and an "ACTIVE" badge are a claim, and
                // the store had not answered when this card was drawn.
                let (owner, badge, badge_ink) = if app.owner_name_len > 0 {
                    (
                        &app.owner_name[..app.owner_name_len],
                        &b"REPORTED"[..],
                        SUCCESS_LABEL,
                    )
                } else {
                    (
                        &b"Owner name not reported by the settings store"[..],
                        &b"UNAVAILABLE"[..],
                        THEME.on_surface_variant,
                    )
                };
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Sovereign Identity",
                    owner,
                    if app.owner_name_len > 0 { THEME.on_surface } else { THEME.on_surface_variant },
                    badge,
                    badge_ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            1 => {
                // WHY the same rule: an "ENCRYPTED" badge on a phrase the
                // store never returned asserted an encryption state that no
                // syscall had reported.
                let (status, badge, badge_ink) = if app.user_status_len > 0 {
                    (
                        &app.user_status[..app.user_status_len],
                        &b"REPORTED"[..],
                        SUCCESS_LABEL,
                    )
                } else {
                    (
                        &b"Status not reported by the settings store"[..],
                        &b"UNAVAILABLE"[..],
                        THEME.on_surface_variant,
                    )
                };
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Status Phrase",
                    status,
                    if app.user_status_len > 0 { THEME.primary } else { THEME.on_surface_variant },
                    badge,
                    badge_ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            2 => {
                let home = app
                    .wallpaper_home
                    .map(|s| s.name)
                    .unwrap_or(b"not set".as_slice());
                let lock = app
                    .wallpaper_lock
                    .map(|s| s.name)
                    .unwrap_or(b"not set".as_slice());
                let mut cap = [0u8; 96];
                let mut n = 0usize;
                for chunk in [b"Home: ", home, b"  Lock: ", lock] {
                    let take = chunk.len().min(cap.len() - n);
                    cap[n..n + take].copy_from_slice(&chunk[..take]);
                    n += take;
                }
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Wallpaper",
                    &cap[..n],
                    THEME.on_surface_variant,
                    if app.wallpaper_source == WallpaperSource::Answered {
                        b"OPEN"
                    } else {
                        b"UNREAD"
                    },
                    if app.wallpaper_source == WallpaperSource::Answered {
                        THEME.primary
                    } else {
                        THEME.on_surface_variant
                    },
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            3 => {
                // WHY the row no longer names a language: the platform has no
                // locale anywhere - no setting, no syscall, no payload - so
                // "System language: English (en-US)" was a string the app
                // carried, and a "DEFAULT" badge on it claimed a locale the
                // platform never reported.
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Language & Locale",
                    b"The platform reports no system language",
                    THEME.on_surface_variant,
                    b"NOT REPORTED",
                    THEME.on_surface_variant,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            4 | 5 => {
                // WHY these rows are the platform's list rows and not cards:
                // they are a list of the apps the platform says can open the
                // documents in this app's own slots, and the platform already
                // says what a list row looks like.
                let (slot, outcome, title) = if row == 4 {
                    (
                        &app.wallpaper_slot,
                        &app.wallpaper_dispatch,
                        &b"Wallpaper document"[..],
                    )
                } else {
                    (
                        &app.ringtone_slot,
                        &app.ringtone_dispatch,
                        &b"Ringtone document"[..],
                    )
                };
                if let Some(c) = handler_row_pixel(x, y, cy, slot, title, outcome, RowBoxes::user()) {
                    return c;
                }
            }
            _ => {}
        },
        Section::Apps => match row {
            0 => {
                // WHY the count is the registry's own: a "VERIFIED" badge on
                // a number the app invented is a claim about the registry that
                // the registry never made.
                let mut abuf = [0u8; 64];
                let (an, badge, badge_ink) = match app.app_count {
                    Some(count) => {
                        let an = write_decimal(count as u32, &mut abuf);
                        let an = push_suffix(&mut abuf, an, b" sovereign packages");
                        (an, &b"VERIFIED"[..], SUCCESS_LABEL)
                    }
                    None => {
                        let msg = b"Package registry did not answer";
                        let n = msg.len().min(abuf.len());
                        abuf[..n].copy_from_slice(&msg[..n]);
                        (n, &b"UNAVAILABLE"[..], THEME.on_surface_variant)
                    }
                };
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Installed Applications",
                    &abuf[..an],
                    if app.app_count.is_some() { THEME.on_surface } else { THEME.on_surface_variant },
                    badge,
                    badge_ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            1 => {
                // WHY the same rule: a "MOUNTED" badge on a capacity the
                // storage query never reported claimed a mounted volume.
                let mut sbuf = [0u8; 64];
                let (sn, badge, badge_ink) = match app.storage_bytes {
                    Some(bytes) => {
                        let mb = (bytes / (1024 * 1024)) as u32;
                        let sn = write_decimal(mb, &mut sbuf);
                        let sn = push_suffix(&mut sbuf, sn, b" MB total storage");
                        (sn, &b"REPORTED"[..], SUCCESS_LABEL)
                    }
                    None => {
                        let msg = b"Storage capacity not reported by the platform";
                        let n = msg.len().min(sbuf.len());
                        sbuf[..n].copy_from_slice(&msg[..n]);
                        (n, &b"UNAVAILABLE"[..], THEME.on_surface_variant)
                    }
                };
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    // WHY the row is called "Storage": it answers one question
                    // a user owns -- how much of this device is used -- and the
                    // filesystem that holds it is not part of the answer. "VFS"
                    // named the mechanism and said nothing about the space.
                    b"Storage",
                    &sbuf[..sn],
                    if app.storage_bytes.is_some() { THEME.on_surface } else { THEME.on_surface_variant },
                    badge,
                    badge_ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            2 => {
                // The badge says POLICY, not ENFORCED: capability enforcement is
                // a kernel invariant, not a reading this app can sample. The
                // caption states the invariant without pretending to measure it.
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Sandboxing & Isolation",
                    b"Zero ambient authority; capabilities gate every call",
                    THEME.on_surface_variant,
                    b"POLICY",
                    THEME.primary,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            _ => {
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"App Permissions",
                    b"Object-scoped capabilities delegated per package",
                    THEME.on_surface_variant,
                    b"POLICY",
                    THEME.primary,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
        },
        Section::Power => match row {
            0 => {
                // The fuel gauge. WHY the numbers are shown: the platform's
                // payload carries the state of charge, the terminal voltage,
                // the pack temperature and the capacity, and this card used to
                // keep only a boolean and throw the rest away.
                let mut cap_buf = [0u8; 96];
                let mut cap2_buf = [0u8; 48];
                if app.battery_outcome == QueryOutcome::Reported {
                    let n = battery_reading_caption(&mut cap_buf, app);
                    let n2 = battery_charging_caption(&mut cap2_buf, app);
                    if let Some(c) = row_head(
                        x,
                        y,
                        cy,
                        b"Battery Fuel Gauge",
                        &cap_buf[..n],
                        THEME.on_surface_variant,
                        b"REPORTED",
                        SUCCESS_LABEL,
                        RowBoxes::user(),
                    ) {
                        return c;
                    }
                    if let Some(c) = boxes.ink(
                        x,
                        y,
                        DETAIL_X + ROW_PAD,
                        cy + boxes.cap2_dy(),
                        TYPE_CAPTION,
                        &cap2_buf[..n2],
                        DETAIL_W - 2 * ROW_PAD,
                        THEME.on_surface_variant,
                        THEME.surface_container,
                        false,
                    ) {
                        return c;
                    }
                } else {
                    let n = battery_absence_caption(&mut cap_buf, app);
                    let (badge, badge_ink) = battery_badge(app);
                    if let Some(c) = row_head(
                        x,
                        y,
                        cy,
                        b"Battery Fuel Gauge",
                        &cap_buf[..n],
                        THEME.on_surface_variant,
                        badge,
                        badge_ink,
                        RowBoxes::user(),
                    ) {
                        return c;
                    }
                }
            }
            1 => {
                // The performance picker: what the device says it is doing
                // today, the three settings it offers, and the answer to the
                // last change asked of it.
                //
                // WHY the words changed: the row was titled "CPU Frequency
                // Scaling" and its caption named the "governor" and the "DVFS"
                // state. Those are the kernel's names for a scheduler policy,
                // and a person choosing between a fast phone and a phone that
                // lasts the day owns neither. The value the query returns is
                // still printed as the platform spelled it -- a reading the app
                // did not name is not the app's to rename.
                let (gov_run, gov_ink): (&[u8], u32) = match app.governor {
                    Some(0) => (b"Mode reported by the kernel: Performance", THEME.on_surface_variant),
                    Some(1) => (b"Mode reported by the kernel: Power Saver", THEME.on_surface_variant),
                    Some(2) => (b"Mode reported by the kernel: Interactive", THEME.on_surface_variant),
                    Some(3) => (b"Mode reported by the kernel: Schedutil", THEME.on_surface_variant),
                    _ => (b"Mode not reported by the kernel", THEME.on_surface_variant),
                };
                let gov_reported = app.governor.is_some();
                let (gov_badge, gov_badge_ink): (&[u8], u32) = if gov_reported {
                    (b"REPORTED", SUCCESS_LABEL)
                } else {
                    (b"UNAVAILABLE", THEME.on_surface_variant)
                };
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Performance mode",
                    gov_run,
                    gov_ink,
                    gov_badge,
                    gov_badge_ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
                for i in 0..3 {
                    if let Some(c) = profile_segment_pixel(x, y, cy, app, i) {
                        return c;
                    }
                }
                // Honest outcome line for the last profile request.
                let mut fb = [0u8; 96];
                let (fb_len, fb_ink) = match app.profile_feedback {
                    ProfileFeedback::Applied(mhz) => {
                        let mut i = write_decimal(mhz, &mut fb);
                        i = push_suffix(&mut fb, i, b" MHz accepted by the kernel");
                        (i, THEME.primary)
                    }
                    ProfileFeedback::Refused => {
                        let s = b"Kernel refused the change; no profile applied";
                        fb[..s.len()].copy_from_slice(s);
                        (s.len(), THEME.on_surface_variant)
                    }
                    ProfileFeedback::Unattempted => {
                        let s = b"Profile not yet sent to the kernel";
                        fb[..s.len()].copy_from_slice(s);
                        (s.len(), THEME.on_surface_variant)
                    }
                };
                if let Some(c) = boxes.ink(
                    x,
                    y,
                    DETAIL_X + ROW_PAD,
                    cy + boxes.seg_feedback_dy(),
                    TYPE_H3,
                    &fb[..fb_len],
                    DETAIL_W - 2 * ROW_PAD,
                    fb_ink,
                    THEME.surface_container,
                    false,
                ) {
                    return c;
                }
            }
            2 => {
                // WHY the row states an absence: there is no display-timeout
                // service or syscall. The old caption ("30 seconds idle") and
                // its green ACTIVE badge were both literals.
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Display Timeout & Sleep",
                    b"Screen timeout is not reported by the platform",
                    THEME.on_surface_variant,
                    b"NOT REPORTED",
                    THEME.on_surface_variant,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            _ => {
                // The thermal governor. WHY the zones are shown: the payload
                // carries all five zone temperatures, the cooling state and
                // the throttling flag, and this card used to keep only a
                // boolean and throw the rest away.
                let mut cap_buf = [0u8; 96];
                let mut cap2_buf = [0u8; 48];
                if app.thermal_outcome == QueryOutcome::Reported {
                    let n = thermal_zone_caption(&mut cap_buf, app);
                    let n2 = thermal_cooling_caption(&mut cap2_buf, app);
                    if let Some(c) = row_head(
                        x,
                        y,
                        cy,
                        b"Device temperature",
                        &cap_buf[..n],
                        THEME.on_surface_variant,
                        b"REPORTED",
                        SUCCESS_LABEL,
                        RowBoxes::user(),
                    ) {
                        return c;
                    }
                    if let Some(c) = boxes.ink(
                        x,
                        y,
                        DETAIL_X + ROW_PAD,
                        cy + boxes.cap2_dy(),
                        TYPE_CAPTION,
                        &cap2_buf[..n2],
                        DETAIL_W - 2 * ROW_PAD,
                        THEME.on_surface_variant,
                        THEME.surface_container,
                        false,
                    ) {
                        return c;
                    }
                } else {
                    let n = thermal_absence_caption(&mut cap_buf, app);
                    let (badge, badge_ink) = thermal_badge(app);
                    if let Some(c) = row_head(
                        x,
                        y,
                        cy,
                        b"Device temperature",
                        &cap_buf[..n],
                        THEME.on_surface_variant,
                        badge,
                        badge_ink,
                        RowBoxes::user(),
                    ) {
                        return c;
                    }
                }
            }
        },
        Section::Security => match row {
            0 => {
                // The one row on this screen that reports a state this app can
                // actually change, so it carries the account layer's own answer
                // rather than the "UNAVAILABLE" treatment the rows below use for
                // subsystems this platform has no way to read.
                let (_, detail, ink, badge) = sl_state_line(app);
                if let Some(c) = row_head(x, y, cy, b"Screen lock", detail, ink, badge, THEME.on_surface, RowBoxes::user()) {
                    return c;
                }
            }
            1 => {
                // Agent Tool Execution & Consent Request
                let (detail, ink, badge, badge_ink): (&[u8], u32, &[u8], u32) = match app.agent_consent_state {
                    AgentConsentState::Pending => (
                        b"Pending approval (Tap to Allow)",
                        THEME.primary,
                        b"PENDING",
                        THEME.primary,
                    ),
                    AgentConsentState::Granted => (
                        b"Permission granted (Tap to Revoke)",
                        THEME.on_surface,
                        b"GRANTED",
                        THEME.on_surface,
                    ),
                    AgentConsentState::None => (
                        b"No active consent requested",
                        THEME.on_surface_variant,
                        b"INACTIVE",
                        THEME.on_surface_variant,
                    ),
                };
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Agent Tool Execution",
                    detail,
                    ink,
                    badge,
                    badge_ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            2 => {
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Storage Vault Encryption",
                    b"No vault encryption status query is exposed",
                    THEME.on_surface_variant,
                    b"NOT REPORTED",
                    THEME.on_surface_variant,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            3 => {
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Privacy Shield Filter",
                    b"No privacy filter status query is exposed",
                    THEME.on_surface_variant,
                    b"NOT REPORTED",
                    THEME.on_surface_variant,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            4 => {
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Camera & Location Privacy",
                    b"No sensor privacy status query is exposed",
                    THEME.on_surface_variant,
                    b"NOT REPORTED",
                    THEME.on_surface_variant,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            _ => {
                let mut cbuf = [0u8; 64];
                let (detail, detail_ink, badge, ink): (&[u8], u32, &[u8], u32) =
                    match app.companion_status {
                        CompanionStatus::Unknown => (
                            b"Companion service did not answer",
                            THEME.on_surface_variant,
                            b"UNAVAILABLE",
                            THEME.on_surface_variant,
                        ),
                        CompanionStatus::Refused { locked: true } => (
                            b"Locked while device is locked",
                            THEME.on_surface_variant,
                            b"LOCKED",
                            THEME.on_surface_variant,
                        ),
                        CompanionStatus::Refused { locked: false } => (
                            b"Companion request refused by service",
                            THEME.on_surface_variant,
                            b"REFUSED",
                            THEME.on_surface_variant,
                        ),
                        CompanionStatus::Reported {
                            mode,
                            budget_kb,
                            locked,
                            ..
                        } => {
                            if locked {
                                (
                                    b"Locked while device is locked",
                                    THEME.on_surface_variant,
                                    b"LOCKED",
                                    THEME.on_surface_variant,
                                )
                            } else {
                                let (prefix, badge, ink): (&[u8], &[u8], u32) = match mode {
                                    0 => (b"Companion: Off", b"OFF", THEME.on_surface_variant),
                                    1 => (b"Companion: Explicit only", b"EXPLICIT", THEME.primary),
                                    2 => (b"Companion: Adaptive", b"ADAPTIVE", SUCCESS_LABEL),
                                    _ => (b"Companion: Custom", b"CUSTOM", THEME.primary),
                                };
                                let mut n = push_suffix(&mut cbuf, 0, prefix);
                                if budget_kb > 0 {
                                    n = push_suffix(&mut cbuf, n, b" | Budget: ");
                                    n += write_decimal(budget_kb, &mut cbuf[n..]);
                                    n = push_suffix(&mut cbuf, n, b"KB (Tap)");
                                } else {
                                    n = push_suffix(&mut cbuf, n, b" (Tap to cycle)");
                                }
                                (&cbuf[..n], THEME.on_surface, badge, ink)
                            }
                        }
                    };
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Local AI Companion Memory",
                    detail,
                    detail_ink,
                    badge,
                    ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
        },
        Section::System => match row {
            0 => {
                // Version line built from the settings store's answer.
                let mut ver = [0u8; 64];
                let n = compose_version_line(
                    &mut ver,
                    &app.os_version[..app.os_version_len],
                    &app.platform_arch[..app.platform_arch_len],
                );
                let reported = app.os_version_len > 0;
                let (badge, badge_ink) = if reported {
                    (&b"REPORTED"[..], SUCCESS_LABEL)
                } else {
                    (&b"UNAVAILABLE"[..], THEME.on_surface_variant)
                };
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"InterOS Core",
                    &ver[..n],
                    if reported { THEME.on_surface } else { THEME.on_surface_variant },
                    badge,
                    badge_ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            1 => {
                // Live uptime from the kernel tick counter. The row used to
                // carry a static "RING 0" badge and no reading at all.
                let mut ubuf = [0u8; 80];
                let (cap, ink, badge, badge_ink): (&[u8], u32, &[u8], u32) =
                    if app.uptime_ticks > 0 {
                        let secs = app.uptime_ticks / 1000;
                        let mut n = push_suffix(&mut ubuf, 0, b"Kernel uptime: ");
                        n = write_decimal(
                            secs.min(u32::MAX as u64) as u32,
                            &mut ubuf[n..],
                        ) + n;
                        n = push_suffix(&mut ubuf, n, b" s");
                        (&ubuf[..n], THEME.on_surface, b"REPORTED", SUCCESS_LABEL)
                    } else {
                        (
                            b"Kernel uptime not reported",
                            THEME.on_surface_variant,
                            b"UNAVAILABLE",
                            THEME.on_surface_variant,
                        )
                    };
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Platform Microkernel",
                    cap,
                    ink,
                    badge,
                    badge_ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            2 => {
                let reported = app.rtc == TelemetryState::Reported;
                let mut rbuf = [0u8; 80];
                let n = if reported {
                    let raw = &app.rtc_time[..app.rtc_time_len];
                    if let Some(r) = std::rtc::from_payload(raw) {
                        let mut cursor = 0;
                        let y = r.year;
                        rbuf[cursor] = b'0' + ((y / 1000) % 10) as u8; cursor += 1;
                        rbuf[cursor] = b'0' + ((y / 100) % 10) as u8; cursor += 1;
                        rbuf[cursor] = b'0' + ((y / 10) % 10) as u8; cursor += 1;
                        rbuf[cursor] = b'0' + (y % 10) as u8; cursor += 1;
                        rbuf[cursor] = b'-'; cursor += 1;
                        let m = r.month;
                        rbuf[cursor] = b'0' + ((m / 10) % 10) as u8; cursor += 1;
                        rbuf[cursor] = b'0' + (m % 10) as u8; cursor += 1;
                        rbuf[cursor] = b'-'; cursor += 1;
                        let d = r.day;
                        rbuf[cursor] = b'0' + ((d / 10) % 10) as u8; cursor += 1;
                        rbuf[cursor] = b'0' + (d % 10) as u8; cursor += 1;
                        rbuf[cursor] = b' '; cursor += 1;
                        let ct = r.clock_text();
                        rbuf[cursor..cursor + 5].copy_from_slice(&ct); cursor += 5;
                        match std::rtc::tz_offset_from_payload(raw) {
                            Some(offset) if offset != 0 => {
                                let sign = if offset < 0 { b'-' } else { b'+' };
                                let total_min = if offset < 0 { (-offset) as u32 } else { offset as u32 };
                                let hours = (total_min / 60).min(23) as u8;
                                let mins = (total_min % 60).min(59) as u8;
                                let suffix = [
                                    b' ', b'(', b'U', b'T', b'C', sign,
                                    b'0' + (hours / 10), b'0' + (hours % 10),
                                    b':',
                                    b'0' + (mins / 10), b'0' + (mins % 10),
                                    b')',
                                ];
                                let slen = suffix.len().min(rbuf.len() - cursor);
                                rbuf[cursor..cursor + slen].copy_from_slice(&suffix[..slen]);
                                cursor += slen;
                            }
                            _ => {
                                let suffix = b" (UTC)";
                                let slen = suffix.len().min(rbuf.len() - cursor);
                                rbuf[cursor..cursor + slen].copy_from_slice(&suffix[..slen]);
                                cursor += slen;
                            }
                        }
                        cursor
                    } else {
                        let src = &app.rtc_time[..app.rtc_time_len];
                        let n = src.len().min(rbuf.len());
                        rbuf[..n].copy_from_slice(&src[..n]);
                        n
                    }
                } else {
                    let s = b"No RTC reading (query failed or was refused)";
                    rbuf[..s.len()].copy_from_slice(s);
                    s.len()
                };
                let (badge, badge_ink) = if reported {
                    (&b"REPORTED"[..], SUCCESS_LABEL)
                } else {
                    (&b"UNAVAILABLE"[..], THEME.on_surface_variant)
                };
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Hardware Real-Time Clock",
                    &rbuf[..n],
                    if reported { THEME.primary } else { THEME.on_surface_variant },
                    badge,
                    badge_ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            3 => {
                // WHY the identity comes from the HAL query: this row used to
                // state "x86_64 Sovereign SMP / 64-bit Paging" from a
                // compile-time literal, which is a claim about the running
                // kernel that nothing had measured. The HAL reports the target
                // it was built for, the core count and the base frequency; the
                // row quotes those and says so when the query is refused.
                let mut cap1 = [0u8; 64];
                let mut cap2 = [0u8; 80];
                let n1: usize;
                let n2: usize;
                let ink: u32;
                let badge: &[u8];
                let badge_ink: u32;
                if app.platform_reported && app.platform_arch_len > 0 {
                    let mut n = push_suffix(&mut cap1, 0, &app.platform_arch[..app.platform_arch_len]);
                    n = push_suffix(&mut cap1, n, b", ");
                    n = write_decimal(app.platform_cores, &mut cap1[n..]) + n;
                    n = push_suffix(&mut cap1, n, if app.platform_cores == 1 { b" core" } else { b" cores" });
                    n1 = n;
                    let mut m = 0usize;
                    if app.platform_soc_len > 0 {
                        m = push_suffix(&mut cap2, m, &app.platform_soc[..app.platform_soc_len]);
                    }
                    if app.platform_freq_mhz > 0 {
                        if m > 0 {
                            m = push_suffix(&mut cap2, m, b", ");
                        }
                        m = write_decimal(app.platform_freq_mhz / 1000, &mut cap2[m..]) + m;
                        m = push_suffix(&mut cap2, m, b".");
                        let frac = (app.platform_freq_mhz % 1000) / 100;
                        m = write_decimal(frac, &mut cap2[m..]) + m;
                        m = push_suffix(&mut cap2, m, b" GHz base");
                    }
                    n2 = m;
                    ink = THEME.on_surface;
                    badge = b"REPORTED";
                    badge_ink = SUCCESS_LABEL;
                } else {
                    n1 = push_suffix(&mut cap1, 0, b"Platform identity not reported");
                    n2 = push_suffix(&mut cap2, 0, b"HAL identity query refused or unavailable");
                    ink = THEME.on_surface_variant;
                    badge = b"UNAVAILABLE";
                    badge_ink = THEME.on_surface_variant;
                }
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Architecture & SMP",
                    &cap1[..n1],
                    ink,
                    badge,
                    badge_ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
                if let Some(c) = boxes.ink(
                    x,
                    y,
                    DETAIL_X + ROW_PAD,
                    cy + boxes.cap2_dy(),
                    TYPE_CAPTION,
                    &cap2[..n2],
                    DETAIL_W - 2 * ROW_PAD,
                    THEME.on_surface_variant,
                    THEME.surface_container,
                    false,
                ) {
                    return c;
                }
            }
            4 => {
                // Live allocator totals from the memory syscall. WHY both
                // lines: the used figure means nothing without the total, and
                // the free figure is the one the caller can act on.
                const NO_MEM: &[u8] = b"Kernel RAM counters not reported";
                let mut cap1 = [0u8; 64];
                let mut cap2 = [0u8; 64];
                let n1: usize;
                let n2: usize;
                let badge: &[u8];
                let badge_ink: u32;
                if app.memory_reported {
                    let used = app.memory_used_mb.min(u32::MAX as u64) as u32;
                    let total = app.memory_total_mb.min(u32::MAX as u64) as u32;
                    let free = app.memory_free_mb.min(u32::MAX as u64) as u32;
                    let mut n = write_decimal(used, &mut cap1);
                    n = push_suffix(&mut cap1, n, b" / ");
                    n = write_decimal(total, &mut cap1[n..]) + n;
                    n = push_suffix(&mut cap1, n, b" MiB in use");
                    n1 = n;
                    let mut m = write_decimal(free, &mut cap2);
                    m = push_suffix(&mut cap2, m, b" MiB free");
                    n2 = m;
                    badge = b"REPORTED";
                    badge_ink = SUCCESS_LABEL;
                } else {
                    n1 = push_suffix(&mut cap1, 0, NO_MEM);
                    n2 = push_suffix(&mut cap2, 0, b"memory_telemetry refused or unavailable");
                    badge = b"UNAVAILABLE";
                    badge_ink = THEME.on_surface_variant;
                }
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"Physical Memory",
                    &cap1[..n1],
                    if app.memory_reported { THEME.on_surface } else { THEME.on_surface_variant },
                    badge,
                    badge_ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
                if let Some(c) = boxes.ink(
                    x,
                    y,
                    DETAIL_X + ROW_PAD,
                    cy + boxes.cap2_dy(),
                    TYPE_CAPTION,
                    &cap2[..n2],
                    DETAIL_W - 2 * ROW_PAD,
                    THEME.on_surface_variant,
                    THEME.surface_container,
                    false,
                ) {
                    return c;
                }
            }
            5 => {
                let mut cap = [0u8; 64];
                let n = if app.system_update.service_available {
                    app.system_update.format_version_and_slot(&mut cap)
                } else {
                    push_suffix(&mut cap, 0, b"Check for updates or view status")
                };
                let (badge, tone) = app.system_update.status_badge();
                let badge_ink = update_badge_color(tone);
                if let Some(c) = row_head(
                    x,
                    y,
                    cy,
                    b"System Update",
                    &cap[..n],
                    if app.system_update.service_available {
                        THEME.on_surface
                    } else {
                        THEME.on_surface_variant
                    },
                    badge,
                    badge_ink,
                    RowBoxes::user(),
                ) {
                    return c;
                }
            }
            _ => {}
        },
    }
    THEME.surface_container
}

/// Detail screen pixel: header (back + title + divider) then the stacked rows.
///
/// WHY the title stays on the Display rung: the screen title and the row titles
/// have to be two different ranks for the hierarchy to read at all, and with a
/// face that rasterises at 24/48/72 the only two ranks available are H3 (24) and
/// Display (48). H2 (28-32) is not expressible, so the screen title keeps
/// Display and the row titles take H3, exactly as the typography constants record.
fn detail_pixel(x: usize, y: usize, app: &SettingsApp, section: Section) -> u32 {
    if let Some(c) = run_ink(
        x,
        y,
        HEADER_X,
        HEADER_Y,
        TYPE_DISPLAY,
        section.title(),
        W - HEADER_X - MARGIN,
        THEME.on_surface,
        THEME.surface,
        true,
    ) {
        return c;
    }
    if y == DIVIDER_Y {
        // WHY `VISIBLE_HAIRLINE`: this one-pixel rule separates the screen
        // header from the content below it, so it carries the divider floor of
        // 1.3:1 against the page - and `Theme::border` measured 1.21:1 there,
        // i.e. no rule at all. `Theme::muted` measures 5.11:1 on the same page.
        return VISIBLE_HAIRLINE;
    }
    // WHY the band is clipped: a scrolled row may reach up under the screen
    // title, and a row drawn over the title would read as part of the
    // header. The band below the divider belongs to the page's content.
    if y < DETAIL_TOP {
        return THEME.surface;
    }
    for row in 0..row_count(section) {
        let (cy, ch) = detail_row_rect_scrolled(section, row, app.scroll.offset);
        if cy + ch <= DETAIL_TOP || cy >= CONTENT_BOTTOM {
            continue;
        }
        if let Some(fill) = card_pixel(x, y, CONTENT_X, cy, CONTENT_W, ch, CARD_R) {
            return row_pixel(x, y, app, section, row, cy, fill);
        }
    }
    THEME.surface
}

/// One landing category card: icon, bold title, and a two-line subtitle that
/// spans the full inner card width.
///
/// WHY the icon and the title share one line box: the reference System Space puts
/// the mark beside the label rather than above it, and centring the icon on the
/// title's line box is what makes that a column rather than a stack. WHY the
/// title is the H3 rung: it is a card heading, which the doc sizes at H3, and it
/// keeps the card one rank below the screen's own Display title.
///
/// WHY the subtitle starts under the icon rather than beside the title:
/// sharing the title's text column (about 220px) forced a body run into half a
/// phrase. Starting at the card's own 24px inset gives the caption the whole
/// inner width, which is what lets both authored lines fit without an ellipsis.
///
/// WHY the subtitle is the rung below the title and not the title's own rung in
/// secondary ink: a card whose heading and supporting line are the same cap
/// height reads as one block of text, and the only thing telling the two roles
/// apart is then weight and grey. The ladder's caption rung is what makes the
/// title sit one rank above the line under it.
fn landing_card_pixel(x: usize, y: usize, i: usize, app: &SettingsApp) -> Option<u32> {
    let (cx0, cy0, cw, ch) = card_rect(i);
    if let Some(fill) = card_pixel(x, y, cx0, cy0, cw, ch, CARD_R) {
        let (title, static_a, static_b, icon) = category(i);
        // Two cards lead with a live reading: the registry's package count and
        // the store's version. Everything else is descriptive copy.
        let (sub_a, sub_b): (&[u8], &[u8]) = match i {
            3 if app.landing_apps_line_len > 0 => (
                &app.landing_apps_line[..app.landing_apps_line_len],
                // WHY the card's own second line and not a second literal: the
                // phrase below the live count is what the card says about
                // itself when the registry has not answered, and it was written
                // out twice -- once in `category` and once here, where it had
                // gone stale as "VFS partitions".
                static_b,
            ),
            6 if app.landing_version_line_len > 0 => (
                &app.landing_version_line[..app.landing_version_line_len],
                static_b,
            ),
            _ => (static_a, static_b),
        };
        if let Some(ic) = icon(x, y, cx0 + CARD_ICON_CX, cy0 + CARD_PAD + LINE_H / 2, THEME.on_surface) {
            return Some(ic);
        }
        let text_w = cw.saturating_sub(CARD_TEXT_X + CARD_PAD);
        // Title owns the full remaining card width; the subtitle spans the
        // inner card width below it, one line box per authored line.
        if let Some(c) = run_ink(
            x,
            y,
            cx0 + CARD_TEXT_X,
            cy0 + CARD_PAD,
            TYPE_H3,
            title,
            text_w,
            THEME.on_surface,
            fill,
            true,
        ) {
            return Some(c);
        }
        let sub_x = cx0 + CARD_PAD;
        let sub_w = cw.saturating_sub(CARD_PAD * 2);
        let sub_y = cy0 + CARD_PAD + LINE_H + CARD_LINE_GAP;
        if let Some(c) = run_ink(
            x, y, sub_x, sub_y, TYPE_CAPTION, sub_a, sub_w, THEME.on_surface_variant, fill, false,
        ) {
            return Some(c);
        }
        if let Some(c) = run_ink(
            x,
            y,
            sub_x,
            sub_y + CAPTION_LINE_H,
            TYPE_CAPTION,
            sub_b,
            sub_w,
            THEME.on_surface_variant,
            fill,
            false,
        ) {
            return Some(c);
        }
        return Some(fill);
    }
    None
}

/// Whether `(px, py)` lands on the vitality orb.
///
/// WHY wider than the painted core: the core is a 96px disc, which is a legal
/// touch target but a small one. The halo is decorative and always present, so
/// the target extends into it rather than demanding a hit on the gradient.
fn orb_hit(px: u32, py: u32) -> bool {
    let dx = px as i32 - ORB_CX as i32;
    let dy = py as i32 - ORB_CY as i32;
    let radius = ORB_R as i32 + 16;
    dx * dx + dy * dy <= radius * radius
}

/// Renders a pixel of the Dynamic Device Vitality Orb at (ORB_CX, ORB_CY) with core radius ORB_R
/// and ethereal ambient halo extending out to HALO_R.
///
/// WHY `tap_frame` is an argument: the orb is the landing screen's one control,
/// and a control that answers a tap without showing that it was hit reads as
/// broken. A ripple leaves the core edge at the tap and fades at the halo edge.
fn vitality_orb_pixel(
    x: usize,
    y: usize,
    state: OrbState,
    frame: u32,
    tap_frame: u32,
) -> Option<u32> {
    if x < ORB_CX.saturating_sub(HALO_R)
        || x > ORB_CX + HALO_R
        || y < ORB_CY.saturating_sub(HALO_R)
        || y > ORB_CY + HALO_R
    {
        return None;
    }
    let dx = (x as i32) - (ORB_CX as i32);
    let dy = (y as i32) - (ORB_CY as i32);
    let d2 = (dx * dx + dy * dy) as u32;
    if d2 > (HALO_R * HALO_R) as u32 {
        return None;
    }
    let dist = d2.isqrt();
    let (c_inner, c_outer) = state.colors();
    let r_inner = (c_inner >> 16) & 0xFF;
    let g_inner = (c_inner >> 8) & 0xFF;
    let b_inner = c_inner & 0xFF;

    let r_outer = (c_outer >> 16) & 0xFF;
    let g_outer = (c_outer >> 8) & 0xFF;
    let b_outer = c_outer & 0xFF;

    // The orb's edge ink: the theme's `outline` role, dragged half-way into
    // this state's deep colour so it still reads as this orb's own rim rather
    // than as a black ring pasted on a gradient.
    //
    // WHY the silhouette needs one at all: the orb is the landing screen's one
    // control, so the band that defines it is non-text UI and its floor is
    // 3:1 against the page (#FAFAFA). The two rim pixels used to be lifted
    // TOWARDS WHITE (`+ (dist + 2 - r_core) * 36` on every channel), i.e.
    // towards the page they are supposed to stand out from: measured across
    // all 64 breathing frames the worst rim pixel was Sapphire 2.11:1,
    // Ultraviolet 1.85:1, Emerald 1.21:1 and Amber 1.20:1 - a flat band.
    // Blending the same two pixels towards this ink instead gives, worst frame
    // first, 8.80 / 7.79 / 5.26 / 4.70:1 on the outer rim pixel and
    // 6.30 / 5.49 / 3.40 / 3.04:1 on the inner one (Sapphire / Ultraviolet /
    // Emerald / Amber). No geometry moves: same disc, same 2px band.
    let edge_ink = blend_over(THEME.outline, c_outer, 128);

    // Continuous breathing pulse of core radius (period 64 frames)
    let pulse_phase = (frame % 64) as i32;
    let pulse_tri = if pulse_phase < 32 { pulse_phase } else { 64 - pulse_phase };
    let r_core = (ORB_R as i32 + (pulse_tri - 16) / 8) as u32;

    let mut color;
    if dist <= r_core {
        // Core: outward-travelling luminous wave over a smooth radial ramp.
        // WHY the perceptual curve: a linear ramp makes the disc look flat,
        // because most of its area sits in the middle of the gradient. The
        // `c*(510-c)/255` curve keeps the lit centre and moves the transition
        // towards the rim, which is where the eye reads depth.
        let wave_phase = (dist as i32 * 3 - (frame as i32 * 4)).rem_euclid(48);
        let wave_amp = if wave_phase < 24 { wave_phase } else { 48 - wave_phase };
        let t_lin = ((dist * 255) / r_core.max(1)).min(255);
        let t_mid = (t_lin * (510 - t_lin)) / 255;
        let t = ((t_mid as i32 + (wave_amp - 12) * 2).clamp(0, 255)) as u32;

        let mut r = (r_inner * (255 - t) + r_outer * t) / 255;
        let mut g = (g_inner * (255 - t) + g_outer * t) / 255;
        let mut b = (b_inner * (255 - t) + b_outer * t) / 255;

        // Soft specular highlight, upper-left, fading with the square of the
        // distance rather than linearly: a linear falloff leaves a visible
        // ring where the highlight stops.
        let sx = dx + 14;
        let sy = dy + 14;
        let sd2 = (sx * sx + sy * sy) as u32;
        if sd2 < 196 {
            let s_factor = ((196 - sd2) * 64) / 196;
            r = (r + s_factor).min(255);
            g = (g + s_factor).min(255);
            b = (b + s_factor).min(255);
        }

        color = 0xFF000000 | (r << 16) | (g << 8) | b;

        // Rim edge: the two pixels at the core edge keep a clean silhouette
        // against the halo instead of letting the disc dissolve into it.
        // WHY a blend towards `edge_ink` and not an additive lift: see that
        // binding. Same band, same two pixels, same weights scaled by 96
        // instead of 36, but towards the dark half of the page instead of the
        // light half.
        if dist + 2 >= r_core {
            let w = ((dist + 2 - r_core) * 96).min(255);
            color = blend_over(edge_ink, color, w);
        }
    } else {
        // Ambient halo with continuous outward-pulsing wave shimmer
        let halo_span = (HALO_R as u32).saturating_sub(r_core);
        let halo_d = dist.saturating_sub(r_core);
        let span_rem = halo_span.saturating_sub(halo_d);

        let halo_wave_phase = (halo_d as i32 * 4 - (frame as i32 * 5)).rem_euclid(32);
        let halo_wave = if halo_wave_phase < 16 { halo_wave_phase } else { 32 - halo_wave_phase };
        let wave_boost = (halo_wave * 32) / 16;

        // WHY the squared falloff: a halo that fades linearly ends in a
        // visible disc edge; squaring it puts the last of the light at the
        // rim and leaves the background clean.
        let base_alpha = (span_rem * span_rem * 150) / (halo_span * halo_span).max(1);
        let alpha = ((base_alpha as i32 + wave_boost).clamp(0, 255)) as u32;

        let bg_r = (THEME.surface >> 16) & 0xFF;
        let bg_g = (THEME.surface >> 8) & 0xFF;
        let bg_b = THEME.surface & 0xFF;

        let r = (r_outer * alpha + bg_r * (255 - alpha)) / 255;
        let g = (g_outer * alpha + bg_g * (255 - alpha)) / 255;
        let b = (b_outer * alpha + bg_b * (255 - alpha)) / 255;
        color = 0xFF000000 | (r << 16) | (g << 8) | b;
    }

    // Tap ripple: one expanding ring, fading as it reaches the halo edge.
    if tap_frame != 0 && frame >= tap_frame {
        let elapsed = frame - tap_frame;
        if elapsed < ORB_RIPPLE_FRAMES {
            let span = (HALO_R as u32).saturating_sub(r_core);
            let ring_r = r_core + (span * elapsed) / ORB_RIPPLE_FRAMES;
            let gap = dist.abs_diff(ring_r);
            if gap <= 2 {
                let ring_weight = match gap {
                    0 => 255u32,
                    1 => 168,
                    _ => 84,
                };
                let strength = ((ORB_RIPPLE_FRAMES - elapsed) * 200) / ORB_RIPPLE_FRAMES;
                let a = (strength * ring_weight) / 255;
                // WHY the ripple now takes `edge_ink` and not `c_inner`: the
                // ring leaves the core into the halo, whose painted colour is
                // the state's outer colour over the page at a fading alpha, so
                // a same-family light ink on top of it dissolves. Measured
                // against that near-page halo the old `c_inner` ripple peaked
                // at Sapphire 1.78:1, Emerald 1.28:1, Ultraviolet 2.10:1 and
                // Amber 1.59:1 against the page's 3:1 control floor - the tap
                // answer was invisible. The rim's own edge ink puts the first
                // frame at 5.96 / 4.35 / 5.44 / 3.98:1 in the same order, and
                // the tail still fades to the page by design.
                color = blend_over(edge_ink, color, a);
            }
        }
    }

    Some(color)
}

/// Landing screen pixel: Dynamic Device Vitality Orb, identity, and grouped cards.
fn landing_pixel(x: usize, y: usize, app: &SettingsApp) -> u32 {
    // WHY the guard is the grid's own top: no card exists above it.
    if y >= GRID_Y {
        for i in 0..Section::COUNT {
            if let Some(c) = landing_card_pixel(x, y, i, app) {
                return c;
            }
        }
    }
    // Device identity title, in its own band, asked before the orb.
    //
    // WHY this branch comes first: the two painters describe one canvas, and
    // whichever is asked first owns the rows they share. The screen's word is
    // the thing the reader came to read and the orb is its decoration, so the
    // title answers and the halo gives way -- the order the landing used to
    // keep the other way round, which is how a title ended up drawn under the
    // thing next to it.
    let title = b"Settings";
    let tw = run_w(title, TYPE_DISPLAY, true);
    let tx = if tw < W { (W - tw) / 2 } else { CONTENT_X };
    if let Some(c) = run_ink(
        x,
        y,
        tx,
        IDENTITY_TITLE_Y,
        TYPE_DISPLAY,
        title,
        W - 2 * CONTENT_X,
        THEME.on_surface,
        THEME.surface,
        true,
    ) {
        return c;
    }
    // Dynamic Device Vitality Orb centered at ORB_CX, ORB_CY
    if let Some(c) = vitality_orb_pixel(
        x,
        y,
        app.orb_state(),
        app.frame_count,
        app.orb_tap_frame,
    ) {
        return c;
    }
    THEME.surface
}

// -----------------------------------------------------------------------------
// Wallpaper picker
// -----------------------------------------------------------------------------

/// Relative luminance of an `0xAARRGGBB` colour, on the wallpaper's own scale.
///
/// WHY this exists on this app and not in the SDK: the picker is the only surface
/// that has to choose ink for something drawn *on top of* a wallpaper, and the SDK
/// already provides the wallpaper. A two-line helper here keeps that decision local
/// instead of exporting a colour utility for one caller.
fn wall_luma(color: u32) -> u32 {
    let r = (color >> 16) & 0xFF;
    let g = (color >> 8) & 0xFF;
    let b = color & 0xFF;
    (r * 299 + g * 587 + b * 114) / 1000
}

/// Top-left corner of gallery cell `i`, laid out three to a row.
fn wp_cell_origin(i: usize) -> (usize, usize) {
    let col = i % 3;
    let row = i / 3;
    (
        CONTENT_X + col * (WP_CELL_W + WP_CELL_GAP),
        WP_GALLERY_Y + row * (WP_CELL_H + WP_CELL_GAP),
    )
}

/// Gallery cell hit-test: the whole rounded cell is the target.
fn wp_cell_at(px: u32, py: u32) -> Option<usize> {
    for i in 0..std::design::walls::SCENES.len() {
        let (cx0, cy0) = wp_cell_origin(i);
        if in_round_rect(
            px as usize,
            py as usize,
            cx0,
            cy0,
            WP_CELL_W,
            WP_CELL_H,
            CARD_R,
        ) {
            return Some(i);
        }
    }
    None
}

/// The preview strip's crop rectangle.
///
/// WHY the preview shows a horizontal slice of the scene rather than the whole
/// of it: a wallpaper is chosen by how it fills a 9:20 screen, so showing the
/// whole surface at once in this box would shrink it to a thumbnail and hide the
/// part that matters -- whether the horizon lands above or behind the status bar.
/// The slice shown is the scene's upper rows, which is where the sky, the ridge
/// and the status bar all end up.
fn wp_preview_slice(scene: &std::design::walls::Scene, x: usize, y: usize) -> u32 {
    let sy = WP_PREVIEW_Y + (y * 1440) / (WP_PREVIEW_H * 4).min(1440);
    let sx = CONTENT_X + (x * 720) / CONTENT_W;
    std::design::walls::scene_pixel(scene, sx.min(719), sy.min(1439), 720, 1440)
}

/// The target selector's three segments: a segmented control on the doc's control
/// rung, with the doc's 4px segment gap so the three read as one control.
fn wp_segment_rect(i: usize) -> (usize, usize, usize, usize) {
    let seg_w = (CONTENT_W - 2 * SEG_GAP) / 3;
    (
        CONTENT_X + i * (seg_w + SEG_GAP),
        WP_TARGET_Y,
        seg_w,
        WP_TARGET_H,
    )
}

/// The wallpaper picker panel.
///
/// WHY the whole panel is one function that answers per pixel: this app has no
/// allocation, so there is nothing to build ahead of time and a per-pixel
/// painter is the only shape available. Every measurement below is a cheap
/// integer step, not a text metric.
fn wallpaper_pixel(x: usize, y: usize, app: &SettingsApp) -> u32 {
    // WHY there is no "y < 104 is empty" early return: the header below is drawn
    // at `HEADER_Y` and `HEADER_SUB_Y`, so a return on a number in that range
    // was erasing the panel's own title and the top of its subtitle. That is why
    // the header looked clipped rather than missing. The panel fills its own
    // background at the end of this function instead.
    // Header, on the shared header geometry the detail screens use, so the title
    // of a panel and the title of the screen it was opened from line up.
    if let Some(c) = run_ink(
        x,
        y,
        HEADER_X,
        HEADER_Y,
        TYPE_DISPLAY,
        b"Wallpaper",
        W - HEADER_X - MARGIN,
        THEME.on_surface,
        THEME.surface,
        true,
    ) {
        return c;
    }
    if let Some(c) = run_ink(
        x,
        y,
        HEADER_X,
        HEADER_SUB_Y,
        TYPE_H3,
        b"Shown on the lock screen and the home surface",
        W - HEADER_X - MARGIN,
        THEME.on_surface_variant,
        THEME.surface,
        false,
    ) {
        return c;
    }

    // Preview strip: the scene itself, so what is selected is what is seen.
    if (WP_PREVIEW_Y..WP_PREVIEW_Y + WP_PREVIEW_H).contains(&y) {
        let preview = app.wallpaper_preview();
        let base = wp_preview_slice(preview, x, y);
        if !in_round_rect(
            x,
            y,
            CONTENT_X,
            WP_PREVIEW_Y,
            CONTENT_W,
            WP_PREVIEW_H,
            WP_PREVIEW_R,
        ) {
            return THEME.surface;
        }
        // Name plate over the lower edge of the preview, so the scene in view is
        // named without covering its sky.
        //
        // WHY the plate's polarity is decided from the wallpaper pixel under it
        // and not from the scene's palette: the plate sits at the bottom of the
        // strip, and a scene whose sky is light has a dark foreground. Deciding
        // polarity from the sky would put dark ink on dark rock.
        let plate_y = WP_PREVIEW_Y + WP_PREVIEW_H - MARGIN - PLATE_H;
        if y >= plate_y
            && in_round_rect(
                x,
                y,
                CONTENT_X + PLATE_INSET,
                plate_y,
                CONTENT_W - 2 * PLATE_INSET,
                PLATE_H,
                CONTROL_R,
            )
        {
            let dark_under = wall_luma(base) < 96;
            let (ink, plate) = if dark_under {
                (
                    std::design::color::DARK_TEXT,
                    blend_over(std::design::color::DARK_BACKGROUND, base, PLATE_ALPHA),
                )
            } else {
                (THEME.on_surface, blend_over(THEME.surface, base, PLATE_ALPHA))
            };
            if let Some(c) = run_ink(
                x,
                y,
                CONTENT_X + PLATE_INSET + CARD_GAP,
                plate_y + (PLATE_H - LINE_H) / 2,
                TYPE_H3,
                preview.name,
                CONTENT_W - 2 * PLATE_INSET - 2 * CARD_GAP,
                ink,
                plate,
                false,
            ) {
                return c;
            }
            return plate;
        }
        return base;
    }

    // Target selector.
    if (WP_TARGET_Y..WP_TARGET_Y + WP_TARGET_H).contains(&y) {
        for i in 0..WallpaperTarget::COUNT {
            let (sx0, sy0, sw, sh) = wp_segment_rect(i);
            let selected = WallpaperTarget::from_index(i) == app.wallpaper_target;
            let label = WallpaperTarget::from_index(i).label();
            if let Some(c) = segment_pixel(x, y, sx0, sy0, sw, sh, label, selected) {
                return c;
            }
        }
        return THEME.surface;
    }

    // Gallery.
    if y >= WP_GALLERY_Y && y < WP_ACTION_Y {
        for i in 0..std::design::walls::SCENES.len() {
            let (cx0, cy0) = wp_cell_origin(i);
            if !in_round_rect(x, y, cx0, cy0, WP_CELL_W, WP_CELL_H, CARD_R) {
                continue;
            }
            let scene = &std::design::walls::SCENES[i];
            let is_pending = app.wallpaper_pending == Some(scene);
            // WHY the resting ring is `VISIBLE_HAIRLINE`: a gallery cell is
            // tappable, so its ring carries the 3:1 control-edge floor, and
            // `Theme::border` measured 1.21:1 against the page the cell sits on -
            // an unselected cell had no edge at all. `Theme::muted` measures
            // 5.11:1 there and stays 3.72:1 from the pending cell's
            // `Theme::primary` ring (18.97:1 on the page), so "this is the one
            // you chose" still reads instantly. The band itself is untouched:
            // same cell rect, same 3px ring.
            let ring = if is_pending { THEME.primary } else { VISIBLE_HAIRLINE };
            if !in_round_rect(
                x + 3,
                y + 3,
                cx0 + 3,
                cy0 + 3,
                WP_CELL_W - 6,
                WP_CELL_H - 6,
                CARD_R - 3,
            ) {
                return ring;
            }
            // Thumbnail: a band of the scene rather than a swatch, so a gallery
            // entry shows the composition it will paint.
            //
            // WHY the band is the scene's *upper three quarters* and why it is
            // rendered through `scene_pixel` rather than `ramp3`: a daylight
            // scene's sky stop sits within a few steps of white, so a ramp swatch
            // of it is invisible against the white card it sits on. The full
            // composition reaches the dark foreground, which is what makes an
            // entry recognisable at thumbnail size.
            let bx = cx0 + WP_CELL_PAD;
            let by = cy0 + WP_CELL_PAD;
            let bw = WP_CELL_W - 2 * WP_CELL_PAD;
            let bh = WP_THUMB_H;
            if in_round_rect(x, y, bx, by, bw, bh, IMAGE_R) {
                let tx = ((x - bx) * 720) / bw;
                // Sample the scene's top three quarters: the sky, the ridge line
                // and part of the foreground, which is the range that actually
                // distinguishes one wallpaper from another.
                let ty = ((y - by) * 1080) / bh;
                return std::design::walls::scene_pixel(
                    scene,
                    tx.min(719),
                    ty.min(1439),
                    720,
                    1440,
                );
            }
            let lw = run_w(scene.name, TYPE_H3, true);
            let lx = if lw + 2 * WP_CELL_PAD >= WP_CELL_W {
                cx0 + WP_CELL_PAD
            } else {
                cx0 + (WP_CELL_W - lw) / 2
            };
            if let Some(c) = run_ink(
                x,
                y,
                lx,
                cy0 + WP_CELL_H - WP_CELL_PAD - LINE_H,
                TYPE_H3,
                scene.name,
                WP_CELL_W - 2 * WP_CELL_PAD,
                THEME.on_surface,
                THEME.surface_container,
                true,
            ) {
                return c;
            }
            return THEME.surface_container;
        }
        return THEME.surface;
    }

    // Actions.
    if (WP_ACTION_Y..WP_ACTION_Y + WP_ACTION_H).contains(&y) {
        let apply = in_round_rect(
            x,
            y,
            CONTENT_X,
            WP_ACTION_Y,
            BUTTON_HALF,
            BUTTON_H,
            BUTTON_H / 2,
        );
        let reset = in_round_rect(
            x,
            y,
            CONTENT_X + BUTTON_HALF + CARD_GAP,
            WP_ACTION_Y,
            BUTTON_HALF,
            BUTTON_H,
            BUTTON_H / 2,
        );
        if !apply && !reset {
            return THEME.surface;
        }
        // WHY the Apply press is only drawn enabled and only enabled when a
        // selection exists: an enabled-looking Apply with nothing to write is the
        // dead control this app's contract forbids.
        let enabled = app.wallpaper_pending.is_some();
        // WHY Apply is the palette's primary ink and Reset the soft fill: the
        // reference `PrimaryButton` is a dark pill and `SecondaryButton` a soft
        // one, and this panel has exactly one of each.
        //
        // WHY every soft rim here is `VISIBLE_HAIRLINE`: the rim is the only
        // edge a secondary pill has - its chip fill (#EFEEE9) is 1.11:1 against
        // the page and the old `Theme::border` rim 1.08:1 against its own fill,
        // 1.21:1 against the page - so an unpressed pill painted as a flat band
        // where the 3:1 control-edge floor applies. `Theme::muted` measures
        // 4.59:1 on the pill's fill and 5.11:1 against the page. The enabled
        // Apply pill needs no rim at all - its `on_surface` fill is 18.97:1
        // against the page - so only the soft pills carry one.
        let (label, bx, fill, ink, rim) = if apply {
            (
                b"Apply".as_slice(),
                CONTENT_X,
                if enabled { THEME.on_surface } else { THEME.surface_container_high },
                if enabled { THEME.surface_container } else { THEME.on_surface_variant },
                if enabled { None } else { Some(VISIBLE_HAIRLINE) },
            )
        } else {
            (
                b"Reset to default".as_slice(),
                CONTENT_X + BUTTON_HALF + CARD_GAP,
                THEME.surface_container_high,
                THEME.on_surface,
                Some(VISIBLE_HAIRLINE),
            )
        };
        if let Some(c) = button_pixel(
            x,
            y,
            bx,
            WP_ACTION_Y,
            BUTTON_HALF,
            BUTTON_H,
            label,
            fill,
            ink,
            rim,
        ) {
            return c;
        }
        return THEME.surface;
    }

    // Choose from Gallery action button
    if (WP_CHOOSE_GALLERY_Y..WP_CHOOSE_GALLERY_Y + WP_CHOOSE_GALLERY_H).contains(&y) {
        if let Some(c) = button_pixel(
            x,
            y,
            CONTENT_X,
            WP_CHOOSE_GALLERY_Y,
            CONTENT_W,
            WP_CHOOSE_GALLERY_H,
            b"Choose from Gallery",
            THEME.surface_container_high,
            THEME.on_surface,
            Some(VISIBLE_HAIRLINE),
        ) {
            return c;
        }
        return THEME.surface;
    }

    // Outcome line.
    if y >= WP_STATUS_Y {
        let (line, ink): (&[u8], u32) = match app.wallpaper_write {
            WallpaperWrite::Applied(target) => match target {
                WallpaperTarget::Home => (&b"Applied to the home surface"[..], THEME.primary),
                WallpaperTarget::Lock => (&b"Applied to the lock screen"[..], THEME.primary),
                WallpaperTarget::Both => (&b"Applied to home and lock screens"[..], THEME.primary),
            },
            WallpaperWrite::Refused => (
                &b"The settings store refused the write; nothing changed"[..],
                THEME.on_surface_variant,
            ),
            WallpaperWrite::Unattempted => match app.wallpaper_source {
                WallpaperSource::Answered => (
                    &b"Select a wallpaper, then choose a target and apply"[..],
                    THEME.on_surface_variant,
                ),
                WallpaperSource::Unread => (
                    &b"The settings store did not answer; the current wallpaper is unknown"[..],
                    THEME.on_surface_variant,
                ),
            },
        };
        if let Some(c) = run_ink(
            x,
            y,
            CONTENT_X,
            WP_STATUS_Y,
            TYPE_H3,
            line,
            CONTENT_W,
            ink,
            THEME.surface,
            false,
        ) {
            return c;
        }
    }

    THEME.surface
}

/// Hit-test for the picker's three interactive regions.
///
/// WHY every region uses the same radius the painter uses: the drawer and the
/// hit-test used to disagree (14 drawn, 16 tested), so the corners of a segment
/// answered taps that landed on the base. One radius per component removes that
/// class of bug rather than fixing an instance of it.
fn wallpaper_at(px: u32, py: u32) -> Option<WallpaperHit> {
    if (WP_TARGET_Y..WP_TARGET_Y + WP_TARGET_H).contains(&(py as usize)) {
        for i in 0..WallpaperTarget::COUNT {
            let (sx0, sy0, sw, sh) = wp_segment_rect(i);
            if in_round_rect(px as usize, py as usize, sx0, sy0, sw, sh, CONTROL_R) {
                return Some(WallpaperHit::Target(i));
            }
        }
    }
    if let Some(i) = wp_cell_at(px, py) {
        return Some(WallpaperHit::Cell(i));
    }
    if (WP_ACTION_Y..WP_ACTION_Y + WP_ACTION_H).contains(&(py as usize)) {
        if in_round_rect(
            px as usize,
            py as usize,
            CONTENT_X,
            WP_ACTION_Y,
            BUTTON_HALF,
            BUTTON_H,
            BUTTON_H / 2,
        ) {
            return Some(WallpaperHit::Apply);
        }
        if in_round_rect(
            px as usize,
            py as usize,
            CONTENT_X + BUTTON_HALF + CARD_GAP,
            WP_ACTION_Y,
            BUTTON_HALF,
            BUTTON_H,
            BUTTON_H / 2,
        ) {
            return Some(WallpaperHit::Reset);
        }
    }
    if (WP_CHOOSE_GALLERY_Y..WP_CHOOSE_GALLERY_Y + WP_CHOOSE_GALLERY_H).contains(&(py as usize)) {
        if in_round_rect(
            px as usize,
            py as usize,
            CONTENT_X,
            WP_CHOOSE_GALLERY_Y,
            CONTENT_W,
            WP_CHOOSE_GALLERY_H,
            WP_CHOOSE_GALLERY_H / 2,
        ) {
            return Some(WallpaperHit::ChooseGallery);
        }
    }
    None
}

/// The picker's interactive regions, resolved to one value so the hit-test's
/// return type names what was pressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WallpaperHit {
    /// Segment `n` of the target selector, 0=Home 1=Lock 2=Both.
    Target(usize),
    /// Gallery cell `n`.
    Cell(usize),
    /// The Apply button.
    Apply,
    /// The Reset to default button.
    Reset,
    /// Launch gallery to choose a custom wallpaper.
    ChooseGallery,
}

// Screen lock panel: rendering and hit-test
// -----------------------------------------------------------------------------

/// The keypad's digit for grid position `row`/`col`, or `None` for the CLR and OK
/// keys that share the last row with the digits.
///
/// WHY the same 3x4 grid as the lock screen's own pad: the owner learns the
/// keypad once. The geometry is identical on purpose - a key is where the
/// owner's finger already expects it.
fn sl_digit(row: usize, col: usize) -> Option<u8> {
    match (row, col) {
        (0, 0) => Some(b'1'),
        (0, 1) => Some(b'2'),
        (0, 2) => Some(b'3'),
        (1, 0) => Some(b'4'),
        (1, 1) => Some(b'5'),
        (1, 2) => Some(b'6'),
        (2, 0) => Some(b'7'),
        (2, 1) => Some(b'8'),
        (2, 2) => Some(b'9'),
        (3, 1) => Some(b'0'),
        _ => None,
    }
}

/// Top-left of keypad key `row`/`col`.
fn sl_key_origin(row: usize, col: usize) -> (usize, usize) {
    (
        CONTENT_X + col * (SL_KEY_W + SL_KEY_GAP),
        SL_KEYS_Y + row * (SL_KEY_H + SL_KEY_GAP),
    )
}

/// The one sentence that describes the account layer's answer, and its ink.
///
/// WHY the credential query leads: the lock state cannot say whether a PIN
/// exists, and only the account layer can. WHY each line is short: the card is
/// measured against the badge, and a sentence long enough to be ellipsised is a
/// sentence that does not get read.
///
/// WHY the refused case has its own line: "no PIN is set" and "the account layer
/// did not answer" are different states, and collapsing them would show an owner
/// a definite lock state the device never reported.
fn sl_state_line(app: &SettingsApp) -> (&'static [u8], &'static [u8], u32, &'static [u8]) {
    match app.screen_lock_has_credential {
        None => (
            b"Unknown",
            b"The account layer did not answer",
            THEME.on_surface_variant,
            b"UNKNOWN",
        ),
        Some(false) => (
            b"No PIN set",
            b"The lock screen unlocks on a swipe",
            THEME.on_surface_variant,
            b"OFF",
        ),
        Some(true) => match app.screen_lock_reported {
            Some(std::UserLockState::Unlocked) => (
                b"PIN set",
                b"Unlocked in this session",
                THEME.on_surface,
                b"PIN",
            ),
            Some(std::UserLockState::Lockout) => (
                b"PIN set",
                b"Locked out after failed attempts",
                THEME.on_surface,
                b"WAIT",
            ),
            Some(std::UserLockState::Uninitialized) => (
                // WHY the account layer's two answers are reported rather than
                // reconciled here: it says a credential exists while also
                // reporting no initialized lock. Resolving that in this app
                // would be inventing a state the kernel never reported.
                b"PIN set",
                b"The account reports no initialized lock",
                THEME.on_surface_variant,
                b"PIN",
            ),
            _ => (
                b"PIN set",
                b"Required to unlock this device",
                THEME.on_surface,
                b"PIN",
            ),
        },
    }
}

/// The prompt for the step in progress, or an empty run on the overview.
fn sl_prompt(app: &SettingsApp) -> &'static [u8] {
    match app.screen_lock.mode {
        ScreenLockMode::Idle => b"",
        ScreenLockMode::EnterCurrent => match app.screen_lock.action {
            ScreenLockAction::Change => b"Enter the current PIN",
            ScreenLockAction::Remove => b"Enter the current PIN to remove it",
            ScreenLockAction::Establish => b"Enter the current PIN",
        },
        ScreenLockMode::EnterNew => b"Enter a new PIN",
        ScreenLockMode::ConfirmNew => b"Enter it again to confirm",
    }
}

/// The complaint line for the current error, or an empty run.
fn sl_error_line(app: &SettingsApp) -> &'static [u8] {
    match app.screen_lock.error {
        SL_ERR_SHORT => b"At least 4 digits are required",
        SL_ERR_MISMATCH => b"The two entries did not match; nothing was written",
        SL_ERR_REFUSED => b"The account layer refused the change; nothing was written",
        SL_ERR_NOT_CURRENT => b"That is not the current PIN",
        SL_ERR_LOCKOUT => b"Too many wrong attempts; wait before trying again",
        _ => b"",
    }
}

/// The outcome line for the last credential write.
fn sl_write_line(app: &SettingsApp) -> &'static [u8] {
    match app.screen_lock.write {
        ScreenLockWrite::Unattempted => {
            b"Changes are written by the account layer and kept across reboots"
        }
        ScreenLockWrite::Established => b"A PIN is set and now required to unlock",
        ScreenLockWrite::Changed => b"The PIN was replaced and now required to unlock",
        ScreenLockWrite::Removed => b"The PIN was removed; the lock screen unlocks on a swipe",
        ScreenLockWrite::Refused => b"The account layer refused the change; nothing changed",
    }
}

/// The screen-lock panel, answering per pixel like every other surface here.
fn screen_lock_pixel(x: usize, y: usize, app: &SettingsApp) -> u32 {
    // WHY there is no "y < 104 is empty" early return here: the header lives at
    // `HEADER_Y` and `HEADER_SUB_Y`, so such a return erases the title whole and
    // leaves the subtitle stranded over the card. The panel fills its own
    // background at the end of this function instead.
    // Header on the shared header geometry, so a panel opened from a detail row
    // keeps that row's title on the same line.
    if let Some(c) = run_ink(
        x,
        y,
        HEADER_X,
        HEADER_Y,
        TYPE_DISPLAY,
        b"Screen lock",
        W - HEADER_X - MARGIN,
        THEME.on_surface,
        THEME.surface,
        true,
    ) {
        return c;
    }
    if let Some(c) = run_ink(
        x,
        y,
        HEADER_X,
        HEADER_SUB_Y,
        TYPE_H3,
        b"Set, change or remove the PIN this device asks for",
        W - HEADER_X - MARGIN,
        THEME.on_surface_variant,
        THEME.surface,
        false,
    ) {
        return c;
    }

    // Status card: the account layer's own answer, with its badge. It is a detail
    // row card in every respect — same width, radius, padding, type rungs and the
    // platform card's own hairline (`CARD_BORDER`, not a private copy of it) —
    // because it is the same component playing the same role on another screen.
    if (SL_STATUS_Y..SL_STATUS_Y + SL_STATUS_H).contains(&y) {
        let (_, _, _, badge) = sl_state_line(app);
        // WHY the platform's boxes here and not the published ones: this card is
        // fixed at `SL_STATUS_H`, a canvas the panel writes down rather than a
        // row `row_h` derives, so it keeps the ladder -- see `RowBoxes::platform`.
        let boxes = RowBoxes::platform();
        let bw = badge_w(badge, boxes);
        let bx0 = CONTENT_X + CONTENT_W - ROW_PAD - bw;
        if in_round_rect(x, y, CONTENT_X, SL_STATUS_Y, CONTENT_W, SL_STATUS_H, CARD_R) {
            let inner = in_round_rect(
                x,
                y,
                CONTENT_X + 1,
                SL_STATUS_Y + 1,
                CONTENT_W - 2,
                SL_STATUS_H - 2,
                CARD_R - 1,
            );
            if !inner {
                return CARD_BORDER;
            }
            let (headline, detail, ink, _) = sl_state_line(app);
            // WHY the headline is the H3 rung and not the Display rung it used to
            // be: it is a card's own heading, and the doc sizes a list label at
            // Body/H3. Leaving it at Display made one card's heading the same rank
            // as the panel's title.
            if let Some(c) = run_ink(
                x,
                y,
                CONTENT_X + ROW_PAD,
                SL_STATUS_Y + ROW_TITLE_DY,
                TYPE_H3,
                headline,
                CONTENT_W - 2 * ROW_PAD - bw - BADGE_GAP,
                ink,
                THEME.surface_container,
                true,
            ) {
                return c;
            }
            if let Some(c) = run_ink(
                x,
                y,
                CONTENT_X + ROW_PAD,
                SL_STATUS_Y + ROW_CAP_DY,
                TYPE_CAPTION,
                detail,
                CONTENT_W - 2 * ROW_PAD,
                THEME.on_surface_variant,
                THEME.surface_container,
                false,
            ) {
                return c;
            }
            if let Some(c) = badge_pixel(x, y, bx0, SL_STATUS_Y + BADGE_DY, badge, THEME.on_surface, THEME.surface_container, boxes) {
                return c;
            }
            return THEME.surface_container;
        }
        return THEME.surface;
    }

    // Step prompt and the typed-entry dots, only while a step is in progress.
    if app.screen_lock.mode != ScreenLockMode::Idle {
        // WHY the prompt is the H3 rung: it is the panel's body text for the step
        // in progress, one rank below the panel's own title. Display made the
        // prompt compete with the title it belongs to.
        if let Some(c) = run_ink(
            x,
            y,
            CONTENT_X,
            SL_PROMPT_Y,
            TYPE_H3,
            sl_prompt(app),
            CONTENT_W,
            THEME.on_surface,
            THEME.surface,
            true,
        ) {
            return c;
        }
        let line = sl_error_line(app);
        if !line.is_empty() {
            // WHY this line is not painted in the danger role: an error line is
            // text, so its floor is 4.5:1, and the monochrome theme has no
            // legible red ink at all - `error` and `emergency` are the same
            // #EF4444, which measures 3.61:1 on this panel's page surface
            // (#FAFAFA) and 3.76:1 on a card, and there is no
            // `on_error_container` role to move to. Inventing one is out of
            // scope for this app. The sentence itself names the failure ("That
            // is not the current PIN"), so the meaning survives the ink change;
            // the danger role stays where 3:1 does apply, on the destructive
            // pill's rim.
            let ink = THEME.on_surface;
            if let Some(c) = run_ink(
                x,
                y,
                CONTENT_X,
                SL_PROMPT_Y + SL_ERROR_DY,
                TYPE_H3,
                line,
                CONTENT_W,
                ink,
                THEME.surface,
                false,
            ) {
                return c;
            }
        }
        // Eight dots, one per digit the account layer accepts, filled to the
        // number typed so far. WHY eight and not four: the account layer accepts
        // 4..=8, and a pad that drew four could not show a longer entry.
        let dot = SL_DOT;
        let gap = SL_DOT_GAP;
        let total = 8 * dot + 7 * gap;
        let dx0 = (CONTENT_W - total) / 2;
        let filled = app.screen_lock.len;
        for i in 0..8usize {
            let cx0 = CONTENT_X + dx0 + i * (dot + gap);
            let cy0 = SL_DOTS_Y;
            if in_round_rect(x, y, cx0, cy0, dot, dot, SL_DOT_R) {
                let inner = in_round_rect(x, y, cx0 + 2, cy0 + 2, dot - 4, dot - 4, SL_DOT_R - 2);
                if !inner {
                    // WHY `VISIBLE_HAIRLINE`: this ring is the only thing that
                    // shows a slot the PIN has not filled yet, so it carries the
                    // 3:1 control-edge floor. `Theme::border` measured 1.08:1 on
                    // the dot's own chip fill and 1.21:1 against the page - the
                    // eight slots read as one flat band. `Theme::muted` measures
                    // 4.59:1 / 5.11:1 there, and an empty slot still sits 17.04:1
                    // from a filled one (`Theme::primary`), so the count of
                    // digits typed so far is still readable at a glance.
                    return VISIBLE_HAIRLINE;
                }
                return if i < filled { THEME.primary } else { THEME.surface_container_high };
            }
        }
    }

    // Keypad: only rendered when a PIN entry or change step is active.
    if app.screen_lock.mode != ScreenLockMode::Idle && y >= SL_KEYS_Y && y < SL_KEYS_BOTTOM {
        for row in 0..4usize {
            for col in 0..3usize {
                let (kx, ky) = sl_key_origin(row, col);
                if !in_round_rect(x, y, kx, ky, SL_KEY_W, SL_KEY_H, SL_KEY_R) {
                    continue;
                }
                let inner = in_round_rect(
                    x,
                    y,
                    kx + 2,
                    ky + 2,
                    SL_KEY_W - 4,
                    SL_KEY_H - 4,
                    SL_KEY_R - 2,
                );
                if !inner {
                    // WHY `VISIBLE_HAIRLINE`: the rim is the only edge a keypad
                    // key has - its white fill on the page is 1.04:1, so with the
                    // #E5E5E5 rim (1.26:1 on the key, 1.21:1 on the page) the
                    // whole 12-key pad painted as one flat band instead of twelve
                    // pressable controls. The floor here is 3:1; `Theme::muted`
                    // gives 5.33:1 against the key's own fill and 5.11:1 against
                    // the page behind it. Geometry is untouched: same key rect,
                    // same 2px band, same hit test.
                    return VISIBLE_HAIRLINE;
                }
                let label: &[u8] = match sl_digit(row, col) {
                    Some(d) => {
                        let one = [d, 0];
                        return run_one_digit(x, y, kx, ky, &one[..1], THEME.on_surface, THEME.surface_container);
                    }
                    None if col == 0 => b"CLR",
                    None => b"OK",
                };
                let lw = run_w(label, TYPE_H3, true);
                // WHY the label is fitted before it is centred: `SL_KEY_W - lw`
                // underflows in usize when a label is wider than its key, and the
                // wrapped origin then puts the text off the key altogether.
                let lx = if lw + 2 * std::design::spacing::GRID_8 >= SL_KEY_W {
                    kx + std::design::spacing::GRID_8
                } else {
                    kx + (SL_KEY_W - lw) / 2
                };
                if let Some(c) = run_ink(
                    x,
                    y,
                    lx,
                    ky + (SL_KEY_H - LINE_H) / 2,
                    TYPE_H3,
                    label,
                    SL_KEY_W - 2 * std::design::spacing::GRID_8,
                    THEME.on_surface,
                    THEME.surface_container,
                    true,
                ) {
                    return c;
                }
                return THEME.surface_container;
            }
        }
        return THEME.surface;
    }

    // Action row: what the reported state actually allows.
    if (SL_ACTION_Y..SL_ACTION_Y + SL_ACTION_H).contains(&y) {
        let half = BUTTON_HALF;
        let has_pin = app.screen_lock_has_pin();
        // WHY the row is tested as ONE full-width button when no PIN exists: the
        // first pass still split it into halves and drew only the left one, which
        // left the right half of a visible full-width button as background and
        // clipped the label against the half it did draw.
        let left = in_round_rect(
            x,
            y,
            CONTENT_X,
            SL_ACTION_Y,
            half,
            SL_ACTION_H,
            SL_ACTION_H / 2,
        );
        let right = has_pin
            && in_round_rect(
                x,
                y,
                CONTENT_X + half + CARD_GAP,
                SL_ACTION_Y,
                half,
                SL_ACTION_H,
                SL_ACTION_H / 2,
            );
        let inside = if has_pin {
            left || right
        } else {
            in_round_rect(
                x,
                y,
                CONTENT_X,
                SL_ACTION_Y,
                CONTENT_W,
                SL_ACTION_H,
                SL_ACTION_H / 2,
            )
        };
        if !inside {
            return THEME.surface;
        }
        // WHY the layout changes with the state rather than always drawing two
        // buttons: an account with no PIN has nothing to change and nothing to
        // remove, and an account with one has nothing to establish. Drawing both
        // would put a second identical "Set PIN" on the screen -- which is what
        // the first pass of this panel did.
        //
        // WHY the fills follow the reference buttons: "Set a screen lock PIN" is
        // this panel's one primary action and takes the dark pill; the other two
        // are secondary and take the soft fill, with the destructive one marked
        // by the palette's danger colour rather than a filled red block.
        //
        // WHY the destructive pill's danger colour sits on the rim and not on the
        // label: a label is text, so its floor is 4.5:1, and `Theme::error`
        // (#EF4444) measures 3.24:1 on the pill's chip fill / 3.61:1 on the page -
        // it cannot be readable red text, and this theme ships no darker error
        // ink (`emergency` is the same #EF4444 and there is no
        // `on_error_container` role), so inventing one is out of scope here. The
        // rim is non-text UI, where 3:1 does apply, so the danger colour moves
        // there and the label takes `Theme::on_surface`, which measures 17.04:1
        // on the same chip fill. "Change PIN" gets `VISIBLE_HAIRLINE` for the
        // same reason the wallpaper pills do: the #E5E5E5 rim was 1.08:1 on its
        // own fill.
        let (label, bx, bw, fill, ink, rim): (&[u8], usize, usize, u32, u32, Option<u32>) = if !has_pin {
            (
                &b"Set a screen lock PIN"[..],
                CONTENT_X,
                CONTENT_W,
                THEME.on_surface,
                THEME.surface_container,
                None,
            )
        } else if left {
            (
                &b"Change PIN"[..],
                CONTENT_X,
                half,
                THEME.surface_container_high,
                THEME.on_surface,
                Some(VISIBLE_HAIRLINE),
            )
        } else {
            (
                &b"Remove PIN"[..],
                CONTENT_X + half + CARD_GAP,
                half,
                THEME.surface_container_high,
                THEME.on_surface,
                Some(THEME.error),
            )
        };
        if let Some(c) = button_pixel(
            x,
            y,
            bx,
            SL_ACTION_Y,
            bw,
            SL_ACTION_H,
            label,
            fill,
            ink,
            rim,
        ) {
            return c;
        }
        return THEME.surface;
    }

    // Outcome line.
    if y >= SL_NOTE_Y {
        if let Some(c) = run_ink(
            x,
            y,
            CONTENT_X,
            SL_NOTE_Y,
            TYPE_H3,
            sl_write_line(app),
            CONTENT_W,
            THEME.on_surface_variant,
            THEME.surface,
            false,
        ) {
            return c;
        }
    }
    THEME.surface
}

/// Draws one keypad digit, centred in its key.
///
/// WHY a helper rather than a formatted run: the keypad has one digit per key and
/// building a string per pixel would allocate on a screen with no allocator.
fn run_one_digit(
    x: usize,
    y: usize,
    kx: usize,
    ky: usize,
    digit: &[u8],
    ink: u32,
    bg: u32,
) -> u32 {
    let adv = std::design::font::advance_of(digit[0], true);
    let w = adv * TYPE_DISPLAY;
    let ox = kx + (SL_KEY_W - w) / 2;
    let oy = ky + (SL_KEY_H - std::design::font::line_height(TYPE_DISPLAY)) / 2;
    match run_ink(x, y, ox, oy, TYPE_DISPLAY, digit, SL_KEY_W, ink, bg, true) {
        Some(c) => c,
        None => bg,
    }
}

/// What was pressed on the screen-lock panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenLockHit {
    /// Keypad digit.
    Digit(u8),
    /// The CLR key.
    Clear,
    /// The OK key, which submits the typed entry.
    Submit,
    /// The left action button: Set PIN when no PIN exists, Change PIN when one does.
    Primary,
    /// The Remove PIN button.
    Remove,
}

fn screen_lock_at(px: u32, py: u32, app: &SettingsApp) -> Option<ScreenLockHit> {
    let x = px as usize;
    let y = py as usize;
    // WHY the keypad only answers mid-flow: on the overview there is nothing to
    // type, and a dead keypad that still reacts would look like a screen waiting
    // for a PIN it was never asked for.
    if app.screen_lock.mode != ScreenLockMode::Idle && y >= SL_KEYS_Y {
        for row in 0..4usize {
            for col in 0..3usize {
                let (kx, ky) = sl_key_origin(row, col);
                if in_round_rect(x, y, kx, ky, SL_KEY_W, SL_KEY_H, SL_KEY_R) {
                    return Some(match sl_digit(row, col) {
                        Some(d) => ScreenLockHit::Digit(d),
                        None if col == 0 => ScreenLockHit::Clear,
                        None => ScreenLockHit::Submit,
                    });
                }
            }
        }
    }
    if (SL_ACTION_Y..SL_ACTION_Y + SL_ACTION_H).contains(&y) {
        let half = BUTTON_HALF;
        let has_pin = app.screen_lock_has_pin();
        // WHY the hit regions mirror the drawn geometry exactly: with no PIN the
        // single button spans the full width, so only testing the left half
        // would leave the right half of a visible button inert.
        if !has_pin {
            if in_round_rect(
                x,
                y,
                CONTENT_X,
                SL_ACTION_Y,
                CONTENT_W,
                SL_ACTION_H,
                SL_ACTION_H / 2,
            ) {
                return Some(ScreenLockHit::Primary);
            }
        } else {
            if in_round_rect(
                x,
                y,
                CONTENT_X,
                SL_ACTION_Y,
                half,
                SL_ACTION_H,
                SL_ACTION_H / 2,
            ) {
                return Some(ScreenLockHit::Primary);
            }
            if in_round_rect(
                x,
                y,
                CONTENT_X + half + CARD_GAP,
                SL_ACTION_Y,
                half,
                SL_ACTION_H,
                SL_ACTION_H / 2,
            ) {
                return Some(ScreenLockHit::Remove);
            }
        }
    }
    None
}

const STATUS_BAR_HEIGHT: usize = interos_std::design::viewport::STATUS_BAR_HEIGHT;

pub fn status_band() -> (usize, usize) {
    (0, STATUS_BAR_HEIGHT)
}

const SU_CARD_Y: usize = DETAIL_TOP;
const SU_CARD_H: usize = 160;
const SU_STATUS_Y: usize = SU_CARD_Y + SU_CARD_H + CARD_GAP;
const SU_STATUS_H: usize = 188;
const SU_BAR_X: usize = CONTENT_X + ROW_PAD;
const SU_BAR_W: usize = CONTENT_W - 2 * ROW_PAD;
const SU_BAR_Y: usize = SU_STATUS_Y + 124;
const SU_BAR_H: usize = 12;
const SU_ACTION_Y: usize = SU_STATUS_Y + SU_STATUS_H + spacing::GRID_24;
const SU_TRIAL_Y: usize = SU_ACTION_Y + BUTTON_H + CARD_GAP;
const SU_NOTE_Y: usize = SU_TRIAL_Y + BUTTON_H + CARD_GAP;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SystemUpdateHit {
    Check,
    Install,
    ConfirmTrial,
    Rollback,
}

const fn update_badge_color(tone: UpdateBadgeTone) -> u32 {
    match tone {
        UpdateBadgeTone::Neutral => THEME.on_surface_variant,
        UpdateBadgeTone::Active => THEME.primary,
        UpdateBadgeTone::Success => SUCCESS_LABEL,
        UpdateBadgeTone::Error => THEME.error,
        UpdateBadgeTone::Warning => THEME.error,
    }
}

fn system_update_pixel(x: usize, y: usize, app: &SettingsApp) -> u32 {
    if let Some(c) = run_ink(
        x,
        y,
        HEADER_X,
        HEADER_Y,
        TYPE_DISPLAY,
        b"System Update",
        W - HEADER_X - MARGIN,
        THEME.on_surface,
        THEME.surface,
        true,
    ) {
        return c;
    }
    if y == DIVIDER_Y {
        return VISIBLE_HAIRLINE;
    }
    if y < DETAIL_TOP {
        return THEME.surface;
    }

    let su = &app.system_update;

    // Card 1: Current Software & Active Slot
    if (SU_CARD_Y..SU_CARD_Y + SU_CARD_H).contains(&y) {
        if let Some(fill) = card_pixel(x, y, CONTENT_X, SU_CARD_Y, CONTENT_W, SU_CARD_H, CARD_R) {
            let (badge, tone) = su.status_badge();
            let badge_ink = update_badge_color(tone);
            let boxes = RowBoxes::platform();
            let mut vbuf = [0u8; 64];
            let vn = su.format_version_and_slot(&mut vbuf);
            if let Some(c) = row_head(
                x,
                y,
                SU_CARD_Y,
                b"Current Software",
                &vbuf[..vn],
                if su.current_version_len > 0 || su.active_slot != UpdateSlot::Unknown {
                    THEME.on_surface
                } else {
                    THEME.on_surface_variant
                },
                badge,
                badge_ink,
                boxes,
            ) {
                return c;
            }
            let mut sub_buf = [0u8; 64];
            let sn = su.format_slot_summary(&mut sub_buf);
            let sub_line: &[u8] = &sub_buf[..sn];
            if let Some(c) = boxes.ink(
                x,
                y,
                CONTENT_X + ROW_PAD,
                SU_CARD_Y + boxes.cap2_dy(),
                TYPE_CAPTION,
                sub_line,
                CONTENT_W - 2 * ROW_PAD,
                THEME.on_surface_variant,
                fill,
                false,
            ) {
                return c;
            }
            return fill;
        }
        return THEME.surface;
    }

    // Card 2: Update Status, Progress Bar, Result or Failure/Rollback Reason
    if (SU_STATUS_Y..SU_STATUS_Y + SU_STATUS_H).contains(&y) {
        if let Some(fill) = card_pixel(x, y, CONTENT_X, SU_STATUS_Y, CONTENT_W, SU_STATUS_H, CARD_R) {
            let boxes = RowBoxes::platform();
            let mut detail_buf = [0u8; 80];
            let (title, detail, detail_ink): (&[u8], &[u8], u32) = match su.phase {
                UpdatePhase::Unavailable => {
                    let title: &[u8] = if su.is_not_implemented() {
                        b"Not Implemented"
                    } else {
                        b"Service Unavailable"
                    };
                    let msg = if su.reason_len > 0 {
                        su.reason_bytes()
                    } else {
                        b"The update service did not answer"
                    };
                    (title, msg, THEME.on_surface_variant)
                }
                UpdatePhase::Idle => (
                    b"Up to Date",
                    b"No update staged. Tap Check for Update.",
                    THEME.on_surface_variant,
                ),
                UpdatePhase::Checking => (
                    b"Checking for Update",
                    b"Querying update service...",
                    THEME.primary,
                ),
                UpdatePhase::Available => {
                    let mut n = append_bytes_local(&mut detail_buf, 0, b"Version ");
                    if su.target_version_len > 0 {
                        n = append_bytes_local(&mut detail_buf, n, su.target_version_bytes());
                    } else {
                        n = append_bytes_local(&mut detail_buf, n, b"new");
                    }
                    if su.pending_slot != UpdateSlot::Unknown {
                        n = append_bytes_local(&mut detail_buf, n, b" -> ");
                        n = append_bytes_local(&mut detail_buf, n, su.pending_slot.label());
                    }
                    n = append_bytes_local(&mut detail_buf, n, b" ready to install");
                    (b"Update Available", &detail_buf[..n], THEME.primary)
                }
                UpdatePhase::Updating => {
                    let n = su.format_progress_line(&mut detail_buf);
                    (b"Installing Update", &detail_buf[..n], THEME.primary)
                }
                UpdatePhase::Success => {
                    let mut n = append_bytes_local(&mut detail_buf, 0, b"Installed version ");
                    if su.installed_version_len > 0 {
                        n = append_bytes_local(&mut detail_buf, n, su.installed_version_bytes());
                    } else if su.target_version_len > 0 {
                        n = append_bytes_local(&mut detail_buf, n, su.target_version_bytes());
                    } else {
                        n = append_bytes_local(&mut detail_buf, n, b"updated");
                    }
                    if su.reboot_required {
                        n = append_bytes_local(&mut detail_buf, n, b". Restart to switch slot.");
                    }
                    (b"Update Installed", &detail_buf[..n], SUCCESS_LABEL)
                }
                UpdatePhase::Failed => {
                    let msg = if su.reason_len > 0 {
                        su.reason_bytes()
                    } else {
                        b"Update failed without a reported reason"
                    };
                    (b"Update Failed", msg, THEME.error)
                }
                UpdatePhase::Rollback => {
                    let msg = if su.reason_len > 0 {
                        su.reason_bytes()
                    } else {
                        b"Previous working slot restored"
                    };
                    (b"Update Rolled Back", msg, THEME.error)
                }
            };

            if let Some(c) = boxes.ink(
                x,
                y,
                CONTENT_X + ROW_PAD,
                SU_STATUS_Y + boxes.title_dy(),
                TYPE_H3,
                title,
                CONTENT_W - 2 * ROW_PAD,
                THEME.on_surface,
                fill,
                true,
            ) {
                return c;
            }
            if let Some(c) = boxes.ink(
                x,
                y,
                CONTENT_X + ROW_PAD,
                SU_STATUS_Y + boxes.cap_dy(),
                TYPE_CAPTION,
                detail,
                CONTENT_W - 2 * ROW_PAD,
                detail_ink,
                fill,
                false,
            ) {
                return c;
            }
            if su.phase == UpdatePhase::Updating
                && (SU_BAR_X..SU_BAR_X + SU_BAR_W).contains(&x)
                && (SU_BAR_Y..SU_BAR_Y + SU_BAR_H).contains(&y)
            {
                let fill_w = (SU_BAR_W * (su.progress_pct.min(100) as usize)) / 100;
                if x < SU_BAR_X + fill_w {
                    return THEME.primary;
                }
                if x == SU_BAR_X
                    || x + 1 == SU_BAR_X + SU_BAR_W
                    || y == SU_BAR_Y
                    || y + 1 == SU_BAR_Y + SU_BAR_H
                {
                    return VISIBLE_HAIRLINE;
                }
                return THEME.surface_container_high;
            }
            return fill;
        }
        return THEME.surface;
    }

    // Action Buttons
    if (SU_ACTION_Y..SU_ACTION_Y + BUTTON_H).contains(&y) {
        if su.can_install() {
            if let Some(c) = button_pixel(
                x,
                y,
                CONTENT_X,
                SU_ACTION_Y,
                BUTTON_HALF,
                BUTTON_H,
                b"Install Update",
                THEME.on_surface,
                THEME.surface_container,
                None,
            ) {
                return c;
            }
            if let Some(c) = button_pixel(
                x,
                y,
                CONTENT_X + BUTTON_HALF + CARD_GAP,
                SU_ACTION_Y,
                BUTTON_HALF,
                BUTTON_H,
                b"Check Again",
                THEME.surface_container_high,
                THEME.on_surface,
                Some(VISIBLE_HAIRLINE),
            ) {
                return c;
            }
        } else {
            let enabled = su.can_check();
            if let Some(c) = button_pixel(
                x,
                y,
                CONTENT_X,
                SU_ACTION_Y,
                CONTENT_W,
                BUTTON_H,
                b"Check for Update",
                if enabled && su.service_available {
                    THEME.on_surface
                } else {
                    THEME.surface_container_high
                },
                if enabled && su.service_available {
                    THEME.surface_container
                } else if enabled {
                    THEME.on_surface
                } else {
                    THEME.on_surface_variant
                },
                if enabled && su.service_available {
                    None
                } else {
                    Some(VISIBLE_HAIRLINE)
                },
            ) {
                return c;
            }
        }
        return THEME.surface;
    }

    // Optional Trial Confirmation & Rollback Buttons
    if (su.can_confirm_trial() || su.can_rollback())
        && (SU_TRIAL_Y..SU_TRIAL_Y + BUTTON_H).contains(&y)
    {
        if su.can_confirm_trial() && su.can_rollback() {
            if let Some(c) = button_pixel(
                x,
                y,
                CONTENT_X,
                SU_TRIAL_Y,
                BUTTON_HALF,
                BUTTON_H,
                b"Confirm Trial",
                THEME.surface_container_high,
                THEME.on_surface,
                Some(VISIBLE_HAIRLINE),
            ) {
                return c;
            }
            if let Some(c) = button_pixel(
                x,
                y,
                CONTENT_X + BUTTON_HALF + CARD_GAP,
                SU_TRIAL_Y,
                BUTTON_HALF,
                BUTTON_H,
                b"Rollback",
                THEME.surface_container_high,
                THEME.error,
                Some(VISIBLE_HAIRLINE),
            ) {
                return c;
            }
        } else if su.can_confirm_trial() {
            if let Some(c) = button_pixel(
                x,
                y,
                CONTENT_X,
                SU_TRIAL_Y,
                CONTENT_W,
                BUTTON_H,
                b"Confirm Trial Boot",
                THEME.surface_container_high,
                THEME.on_surface,
                Some(VISIBLE_HAIRLINE),
            ) {
                return c;
            }
        } else if let Some(c) = button_pixel(
            x,
            y,
            CONTENT_X,
            SU_TRIAL_Y,
            CONTENT_W,
            BUTTON_H,
            b"Rollback Slot",
            THEME.surface_container_high,
            THEME.error,
            Some(VISIBLE_HAIRLINE),
        ) {
            return c;
        }
        return THEME.surface;
    }

    // Refusal notice line
    if app.system_update_command_refused && y >= SU_NOTE_Y {
        if let Some(c) = run_ink(
            x,
            y,
            CONTENT_X,
            SU_NOTE_Y,
            TYPE_CAPTION,
            b"Settings store refused the update command",
            CONTENT_W,
            THEME.error,
            THEME.surface,
            false,
        ) {
            return c;
        }
    }

    THEME.surface
}

fn append_bytes_local(out: &mut [u8], offset: usize, src: &[u8]) -> usize {
    if offset >= out.len() {
        return out.len();
    }
    let n = src.len().min(out.len() - offset);
    out[offset..offset + n].copy_from_slice(&src[..n]);
    offset + n
}

fn system_update_at(px: u32, py: u32, app: &SettingsApp) -> Option<SystemUpdateHit> {
    if (SU_ACTION_Y..SU_ACTION_Y + BUTTON_H).contains(&(py as usize)) {
        if app.system_update.can_install() {
            if in_round_rect(
                px as usize,
                py as usize,
                CONTENT_X,
                SU_ACTION_Y,
                BUTTON_HALF,
                BUTTON_H,
                BUTTON_H / 2,
            ) {
                return Some(SystemUpdateHit::Install);
            }
            if in_round_rect(
                px as usize,
                py as usize,
                CONTENT_X + BUTTON_HALF + CARD_GAP,
                SU_ACTION_Y,
                BUTTON_HALF,
                BUTTON_H,
                BUTTON_H / 2,
            ) {
                return Some(SystemUpdateHit::Check);
            }
        } else if app.system_update.can_check()
            && in_round_rect(
                px as usize,
                py as usize,
                CONTENT_X,
                SU_ACTION_Y,
                CONTENT_W,
                BUTTON_H,
                BUTTON_H / 2,
            )
        {
            return Some(SystemUpdateHit::Check);
        }
    }
    if (SU_TRIAL_Y..SU_TRIAL_Y + BUTTON_H).contains(&(py as usize)) {
        if app.system_update.can_confirm_trial() && app.system_update.can_rollback() {
            if in_round_rect(
                px as usize,
                py as usize,
                CONTENT_X,
                SU_TRIAL_Y,
                BUTTON_HALF,
                BUTTON_H,
                BUTTON_H / 2,
            ) {
                return Some(SystemUpdateHit::ConfirmTrial);
            }
            if in_round_rect(
                px as usize,
                py as usize,
                CONTENT_X + BUTTON_HALF + CARD_GAP,
                SU_TRIAL_Y,
                BUTTON_HALF,
                BUTTON_H,
                BUTTON_H / 2,
            ) {
                return Some(SystemUpdateHit::Rollback);
            }
        } else if app.system_update.can_confirm_trial()
            && in_round_rect(
                px as usize,
                py as usize,
                CONTENT_X,
                SU_TRIAL_Y,
                CONTENT_W,
                BUTTON_H,
                BUTTON_H / 2,
            )
        {
            return Some(SystemUpdateHit::ConfirmTrial);
        } else if app.system_update.can_rollback()
            && in_round_rect(
                px as usize,
                py as usize,
                CONTENT_X,
                SU_TRIAL_Y,
                CONTENT_W,
                BUTTON_H,
                BUTTON_H / 2,
            )
        {
            return Some(SystemUpdateHit::Rollback);
        }
    }
    None
}

fn refresh_clock(app: &mut SettingsApp) {
    if let Some(now) = std::rtc::Reading::now() {
        app.clock = now.clock_text();
        app.clock_ok = true;
    } else {
        app.clock_ok = false;
    }
}

#[inline(never)]
fn get_settings_pixel(x: usize, y: usize, app: &SettingsApp) -> u32 {
    // Status band: platform chrome across 0..STATUS_BAR_HEIGHT
    if y < STATUS_BAR_HEIGHT {
        let band = interos_std::design::components::StatusBand::new(W);
        let clock = if app.clock_ok { Some(&app.clock[..]) } else { None };
        let battery = if app.battery_telemetry.present && app.battery_telemetry.telemetry_valid {
            interos_std::design::components::Reading::Measured(app.battery_telemetry.soc as u32)
        } else {
            interos_std::design::components::Reading::Unbound
        };
        let instruments = interos_std::design::components::Instruments {
            cellular: interos_std::design::components::Reading::Unbound,
            wifi: interos_std::design::components::Reading::Unbound,
            battery,
        };
        return band
            .pixel(x, y, clock, &instruments, &THEME)
            .unwrap_or(THEME.surface);
    }
    // Home gesture pill: the shell's own mark, in the shell's own rows.
    if HOME_PILL.contains(x, y) {
        return THEME.on_surface_variant;
    }
    // Shared 48x48 back control: rendered on landing grid and sub-pages for uniform OS navigation
    if let Some(c) = back_button_pixel(x, y) {
        return c;
    }
    if app.sensors_open {
        return sensors_pixel(x, y, app);
    }
    if app.system_update_open {
        return system_update_pixel(x, y, app);
    }
    // WHY the panel is matched before the section: it is a screen the user
    // reached *through* a section, so it must stay in front of the detail it was
    // opened from rather than overwriting it.
    if app.wallpaper_open {
        return wallpaper_pixel(x, y, app);
    }
    // WHY checked before the wallpaper panel: both own the whole surface, and
    // whichever was opened last is the one in front.
    if app.screen_lock_open {
        return screen_lock_pixel(x, y, app);
    }
    match app.current_section {
        None => landing_pixel(x, y, app),
        Some(section) => detail_pixel(x, y, app, section),
    }
}

// -----------------------------------------------------------------------------
// Presentation & event loop
// -----------------------------------------------------------------------------

fn render_settings_ui(surface: u32, app: &SettingsApp) {
    render_settings_band(surface, app, 0, H);
}

/// Repaints only rows `y0..y1`.
///
/// WHY this exists: every tap used to push all 1,036,800 pixels through the
/// painter. Under the QEMU TCG debug profile a full repaint of this surface takes
/// 15-30 seconds, so taps that arrived while it was still running were dropped
/// by the guest and digits went missing from a PIN entry -- the screen was
/// correct, the device just felt broken. Typing a digit changes one band: the
/// step prompt, its error line and the entry dots. The keypad, the status card
/// and the action row are all still correct underneath it.
fn render_settings_band(surface: u32, app: &SettingsApp, y0: usize, y1: usize) {
    let y0 = y0.min(H);
    let y1 = y1.min(H);
    let mut chunk = [0u32; CHUNK];
    let mut offset = y0 * W;
    while offset < y1 * W {
        let count = (y1 * W - offset).min(CHUNK);
        let mut x = offset % W;
        let mut y = offset / W;
        for i in 0..count {
            chunk[i] = get_settings_pixel(x, y, app);
            x += 1;
            if x == W {
                x = 0;
                y += 1;
            }
        }
        let _ = std::surface_write(surface, offset, &chunk[..count]);
        offset += count;
    }
}

/// Hit-test for the DVFS profile selector segments on the Power detail.
/// Hit-test for the text scale selector segments on the Device detail.
fn font_scale_segment_at(px: u32, py: u32, offset: usize) -> Option<usize> {
    let (cy, _) = detail_row_rect_scrolled(Section::Device, 1, offset);
    let dy = RowBoxes::user().seg_dy();
    for i in 0..4 {
        let sx = CONTENT_X + ROW_PAD + i * (FONT_SEG_W + FONT_SEG_GAP);
        if in_round_rect(px as usize, py as usize, sx, cy + dy, FONT_SEG_W, SEG_H, CONTROL_R) {
            return Some(i);
        }
    }
    None
}

fn profile_segment_at(px: u32, py: u32, offset: usize) -> Option<usize> {
    let (cy, _) = detail_row_rect_scrolled(Section::Power, 1, offset);
    let dy = RowBoxes::user().seg_dy();
    for i in 0..3 {
        let sx = CONTENT_X + ROW_PAD + i * (SEG_W + SEG_GAP);
        if in_round_rect(px as usize, py as usize, sx, cy + dy, SEG_W, SEG_H, CONTROL_R) {
            return Some(i);
        }
    }
    None
}

/// Handles a capacitive tap input event on the Settings application surface.
fn handle_tap(
    settings: &mut SettingsApp,
    input: &std::InputEvent,
    surface: u32,
    repainted_band: &mut bool,
) {
    if std::design::back_button::contains(input.x as usize, input.y as usize) {
        if settings.sensors_open {
            settings.sensors_open = false;
            settings.reset_scroll();
            std::log("[SETTINGS APP] Sensors & Diagnostics sub-page dismissed.",
            )
            .ok();
        } else if settings.system_update_open {
            settings.system_update_open = false;
            settings.reset_scroll();
            std::log("[SETTINGS APP] System Update surface dismissed.").ok();
        } else if settings.screen_lock_open {
            if !settings.screen_lock_cancel_step() {
                settings.screen_lock.wipe_all();
                settings.screen_lock_open = false;
                std::log("[SETTINGS APP] Screen lock panel dismissed.",
                )
                .ok();
            }
        } else if settings.wallpaper_open {
            settings.wallpaper_open = false;
            std::log("[SETTINGS APP] Wallpaper picker dismissed without applying a change.",
            )
            .ok();
        } else if settings.current_section.is_some() {
            settings.current_section = None;
            settings.reset_scroll();
            std::log(
                "[SETTINGS APP] Back navigation: returned to the System Space landing grid.",
            )
            .ok();
        } else {
            settings.screen_lock.wipe_all();
            std::log(
                "[SETTINGS APP] Back control pressed at root. Exiting to launcher.",
            )
            .ok();
            if surface > 0 {
                let _ = std::surface_destroy(surface);
            }
            std::exit_with_code(0);
        }
    } else if HOME_HIT.contains(input.x as usize, input.y as usize) {
        settings.screen_lock.wipe_all();
        std::log("[SETTINGS APP] Home gesture pressed. Exiting to launcher.",
        )
        .ok();
        if surface > 0 {
            let _ = std::surface_destroy(surface);
        }
        std::exit_with_code(0);
    } else if settings.sensors_open {
        // Any tap on Sensors surface refreshes live sensor, battery, and key probes
        settings.refresh_thermals_and_sensors();
        settings.refresh_power();
        settings.audit_security();
    } else if settings.system_update_open {
        match system_update_at(input.x, input.y, settings) {
            Some(SystemUpdateHit::Check) => settings.check_for_system_update(),
            Some(SystemUpdateHit::Install) => settings.install_system_update(),
            Some(SystemUpdateHit::ConfirmTrial) => settings.confirm_trial_update(),
            Some(SystemUpdateHit::Rollback) => settings.rollback_system_update(),
            None => {}
        }
    } else if settings.screen_lock_open {
        match screen_lock_at(input.x, input.y, settings) {
            Some(ScreenLockHit::Digit(d)) => {
                settings.screen_lock_push(d);
                if surface > 0 {
                    render_settings_band(
                        surface,
                        settings,
                        SL_PROMPT_Y - 24,
                        SL_KEYS_Y,
                    );
                    let _ = std::surface_flip();
                    *repainted_band = true;
                }
            }
            Some(ScreenLockHit::Clear) => {
                settings.screen_lock_pop();
                if surface > 0 {
                    render_settings_band(
                        surface,
                        settings,
                        SL_PROMPT_Y - 24,
                        SL_KEYS_Y,
                    );
                    let _ = std::surface_flip();
                    *repainted_band = true;
                }
            }
            Some(ScreenLockHit::Submit) => {
                let was_typing = settings.screen_lock.mode != ScreenLockMode::Idle;
                let prev_write = settings.screen_lock.write;
                settings.screen_lock_submit();
                let still_typing = settings.screen_lock.mode != ScreenLockMode::Idle;
                if surface > 0
                    && was_typing
                    && still_typing
                    && settings.screen_lock.write == prev_write
                {
                    render_settings_band(
                        surface,
                        settings,
                        SL_PROMPT_Y - 24,
                        SL_KEYS_Y,
                    );
                    let _ = std::surface_flip();
                    *repainted_band = true;
                }
            }
            Some(ScreenLockHit::Primary) => {
                let action = if settings.screen_lock_has_pin() {
                    ScreenLockAction::Change
                } else {
                    ScreenLockAction::Establish
                };
                settings.screen_lock_begin(action);
            }
            Some(ScreenLockHit::Remove) => {
                settings.screen_lock_begin(ScreenLockAction::Remove)
            }
            None => {}
        }
    } else if settings.wallpaper_open {
        match wallpaper_at(input.x, input.y) {
            Some(WallpaperHit::Target(i)) => {
                settings.wallpaper_target = WallpaperTarget::from_index(i);
                std::log("[SETTINGS APP] Wallpaper target changed.").ok();
            }
            Some(WallpaperHit::Cell(i)) => {
                if i < std::design::walls::SCENES.len() {
                    let scene = &std::design::walls::SCENES[i];
                    settings.wallpaper_pending = Some(scene);
                    std::log("[SETTINGS APP] Wallpaper selected for preview; nothing written yet.",
                    )
                    .ok();
                }
            }
            Some(WallpaperHit::Apply) => settings.apply_wallpaper(),
            Some(WallpaperHit::Reset) => settings.reset_wallpaper(),
            Some(WallpaperHit::ChooseGallery) => {
                std::log("[SETTINGS APP] Launching Gallery for wallpaper selection.").ok();
                let _ = std::app_launch("org.interos.gallery");
            }
            None => {}
        }
    } else if settings.current_section == Some(Section::Personal) {
        let (cy, ch) =
            detail_row_rect_scrolled(Section::Personal, 2, settings.scroll.offset);
        if in_round_rect(
            input.x as usize,
            input.y as usize,
            DETAIL_X,
            cy,
            DETAIL_W,
            ch,
            CARD_R,
        ) {
            settings.open_wallpapers();
        } else {
            // WHY the two document rows are tappable: the app owns the
            // wallpaper and the ringtone slots, and a slot the app owns is a
            // slot the user can ask the platform to hand over to the app
            // that handles its media type.
            for row in [4usize, 5usize] {
                let (cy, ch) =
                    detail_row_rect_scrolled(Section::Personal, row, settings.scroll.offset);
                if in_round_rect(
                    input.x as usize,
                    input.y as usize,
                    DETAIL_X,
                    cy,
                    DETAIL_W,
                    ch,
                    ROW.radius,
                ) {
                    if row == 4 {
                        settings.dispatch_wallpaper_document();
                    } else {
                        settings.dispatch_ringtone_document();
                    }
                    break;
                }
            }
        }
    } else if settings.current_section.is_none() && orb_hit(input.x, input.y) {
        // WHY the orb is a control: it is the landing screen's one beacon and
        // it already summarises the device's power state, so tapping it opens
        // the readings it summarises instead of routing a hidden band of the
        // header to whichever section happened to sit under the tap.
        settings.orb_tap_frame = settings.frame_count.max(1);
        // WHY the open is deferred: the ripple is the orb's press feedback,
        // and replacing the landing in this frame would leave it unrendered.
        let now = std::get_ticks().unwrap_or(0);
        settings.pending_section_at = if now > 0 { now + ORB_OPEN_DELAY_MS } else { 0 };
        settings.pending_section = Some(Section::Power);
        std::log("[SETTINGS APP] Vitality orb pressed; ripple shown before Power opens.").ok();
    } else if let Some(section) = settings.current_section {
        match section {
            Section::Device => {
                if let Some(i) = font_scale_segment_at(input.x, input.y, settings.scroll.offset) {
                    let scale = match i {
                        0 => UserTextScale::Compact,
                        1 => UserTextScale::Normal,
                        2 => UserTextScale::Large,
                        _ => UserTextScale::ExtraLarge,
                    };
                    settings.apply_text_scale(scale);
                } else {
                    let (cy, ch) =
                        detail_row_rect_scrolled(Section::Device, 5, settings.scroll.offset);
                    if in_round_rect(
                        input.x as usize,
                        input.y as usize,
                        DETAIL_X,
                        cy,
                        DETAIL_W,
                        ch,
                        CARD_R,
                    ) {
                        settings.sensors_open = true;
                        settings.refresh_thermals_and_sensors();
                        settings.refresh_power();
                        settings.audit_security();
                        settings.reset_scroll();
                        std::log("[SETTINGS APP] Sensors & Diagnostics sub-page opened.",
                        )
                        .ok();
                    }
                }
            }
            Section::Power => {
                if let Some(i) = profile_segment_at(input.x, input.y, settings.scroll.offset) {
                    let profile = match i {
                        0 => PowerProfile::Performance,
                        1 => PowerProfile::Balanced,
                        _ => PowerProfile::PowerSaver,
                    };
                    settings.apply_power_profile(profile);
                }
            }
            Section::System => {
                let (cy5, ch5) =
                    detail_row_rect_scrolled(Section::System, 5, settings.scroll.offset);
                if in_round_rect(
                    input.x as usize,
                    input.y as usize,
                    DETAIL_X,
                    cy5,
                    DETAIL_W,
                    ch5,
                    CARD_R,
                ) {
                    settings.open_system_update();
                } else {
                    // Tapping either live-reading row re-queries it. Both come
                    // from queries that can refuse, so the tap is a retry rather
                    // than a decoration.
                    for row in [3usize, 4usize] {
                        let (cy, ch) =
                            detail_row_rect_scrolled(Section::System, row, settings.scroll.offset);
                        if in_round_rect(
                            input.x as usize,
                            input.y as usize,
                            DETAIL_X,
                            cy,
                            DETAIL_W,
                            ch,
                            CARD_R,
                        ) {
                            settings.refresh_platform();
                            std::log("[SETTINGS APP] Platform identity & RAM re-queried.").ok();
                            break;
                        }
                    }
                }
            }
            Section::Security => {
                let (cy, ch) =
                    detail_row_rect_scrolled(Section::Security, 0, settings.scroll.offset);
                if in_round_rect(
                    input.x as usize,
                    input.y as usize,
                    DETAIL_X,
                    cy,
                    DETAIL_W,
                    ch,
                    CARD_R,
                ) {
                    settings.open_screen_lock();
                }
                let (cy1, ch1) =
                    detail_row_rect_scrolled(Section::Security, 1, settings.scroll.offset);
                if in_round_rect(
                    input.x as usize,
                    input.y as usize,
                    DETAIL_X,
                    cy1,
                    DETAIL_W,
                    ch1,
                    CARD_R,
                ) {
                    settings.toggle_consent_or_agent_permission();
                }
                let (cy5, ch5) =
                    detail_row_rect_scrolled(Section::Security, 5, settings.scroll.offset);
                if in_round_rect(
                    input.x as usize,
                    input.y as usize,
                    DETAIL_X,
                    cy5,
                    DETAIL_W,
                    ch5,
                    CARD_R,
                ) {
                    settings.cycle_companion_learning_mode();
                }
            }
            _ => {}
        }
    } else if let Some(section) = landing_card_at(input.x, input.y) {
        settings.current_section = Some(section);
        settings.refresh_section(section);
        settings.refresh_wallpaper_values();
        settings.reset_scroll();
        std::log("[SETTINGS APP] System Space category opened; tab switched.",
        )
        .ok();
    }
}

/// Reads the settings section the launcher asked this app to open.
///
/// WHY the key is cleared afterwards: the intent describes one launch, not the
/// app's state. Leaving it in the store would make the next manual launch of
/// the Settings app open the last section somebody searched for.
fn read_section_intent() -> Option<Section> {
    let mut buf = [0u8; 48];
    let n = std::settings_get("intent.view.settings", &mut buf).ok()?;
    let text = core::str::from_utf8(&buf[..n]).ok()?;
    let section = Section::from_title(text.trim().as_bytes())?;
    let _ = std::settings_set("intent.view.settings", b"");
    Some(section)
}

// -----------------------------------------------------------------------------
// Sovereign AppMCP Tool Dispatcher (Zero-Allocation & Bounded)
// -----------------------------------------------------------------------------

fn handle_appmcp_request(_settings: &mut SettingsApp, raw: &[u8], sender: u64, msg_type: u32) -> bool {
    if msg_type != std::appmcp::APPMCP_MSG_INVOKE {
        return false;
    }
    let Some(req) = std::appmcp::AppMcpRequest::from_bytes(raw) else {
        return false;
    };
    // Zero ambient authority: the kernel verifies the sender's own capability
    // table. A non-zero integer in `cap_handle` proves nothing on its own.
    if !std::appmcp::authorize_tool_sender(sender, req.cap_handle) {
        let resp = std::appmcp::AppMcpResponse::error(
            std::appmcp::APPMCP_STATUS_PERMISSION_DENIED,
            req.tool_id,
            req.token,
        );
        let _ = std::ipc_send(sender, std::appmcp::APPMCP_MSG_RESPONSE, &resp.to_bytes());
        return true;
    }

    match req.tool_id {
        std::appmcp::TOOL_ID_SETTINGS_GET => {
            let key_bytes = req.payload();
            let Ok(key) = core::str::from_utf8(key_bytes) else {
                let resp = std::appmcp::AppMcpResponse::error(
                    std::appmcp::APPMCP_STATUS_INVALID_ARGUMENTS,
                    req.tool_id,
                    req.token,
                );
                let _ = std::ipc_send(sender, std::appmcp::APPMCP_MSG_RESPONSE, &resp.to_bytes());
                return true;
            };
            if key.is_empty() {
                let resp = std::appmcp::AppMcpResponse::error(
                    std::appmcp::APPMCP_STATUS_INVALID_ARGUMENTS,
                    req.tool_id,
                    req.token,
                );
                let _ = std::ipc_send(sender, std::appmcp::APPMCP_MSG_RESPONSE, &resp.to_bytes());
                return true;
            }
            let mut buf = [0u8; 32];
            match std::settings_get(key, &mut buf) {
                Ok(n) => {
                    let resp = std::appmcp::AppMcpResponse::success(req.tool_id, req.token)
                        .with_payload(&buf[..n]);
                    let _ = std::ipc_send(sender, std::appmcp::APPMCP_MSG_RESPONSE, &resp.to_bytes());
                }
                Err(_) => {
                    let resp = std::appmcp::AppMcpResponse::error(
                        std::appmcp::APPMCP_STATUS_INVALID_ARGUMENTS,
                        req.tool_id,
                        req.token,
                    );
                    let _ = std::ipc_send(sender, std::appmcp::APPMCP_MSG_RESPONSE, &resp.to_bytes());
                }
            }
            true
        }
        std::appmcp::TOOL_ID_SETTINGS_SET => {
            let payload = req.payload();
            let mut delim = None;
            for (i, &b) in payload.iter().enumerate() {
                if b == b'|' || b == 0 {
                    delim = Some(i);
                    break;
                }
            }
            if let Some(i) = delim {
                let Ok(key) = core::str::from_utf8(&payload[..i]) else {
                    let resp = std::appmcp::AppMcpResponse::error(
                        std::appmcp::APPMCP_STATUS_INVALID_ARGUMENTS,
                        req.tool_id,
                        req.token,
                    );
                    let _ = std::ipc_send(sender, std::appmcp::APPMCP_MSG_RESPONSE, &resp.to_bytes());
                    return true;
                };
                if key.is_empty() {
                    let resp = std::appmcp::AppMcpResponse::error(
                        std::appmcp::APPMCP_STATUS_INVALID_ARGUMENTS,
                        req.tool_id,
                        req.token,
                    );
                    let _ = std::ipc_send(sender, std::appmcp::APPMCP_MSG_RESPONSE, &resp.to_bytes());
                    return true;
                }
                let val = if i + 1 < payload.len() { &payload[i + 1..] } else { b"" };
                // WHY the status is read from the refusal and not fixed at
                // "storage full": a refused write is the device saying no --
                // to this caller, to this key, or to this moment -- and a
                // caller told the store is full looks for room that exists
                // and retries a write the device has already refused.
                match std::settings_set(key, val) {
                    Ok(()) => {
                        let resp = std::appmcp::AppMcpResponse::success(req.tool_id, req.token);
                        let _ = std::ipc_send(sender, std::appmcp::APPMCP_MSG_RESPONSE, &resp.to_bytes());
                    }
                    Err(code) => {
                        let resp = std::appmcp::AppMcpResponse::error(
                            write_refusal_status(code),
                            req.tool_id,
                            req.token,
                        );
                        let _ = std::ipc_send(sender, std::appmcp::APPMCP_MSG_RESPONSE, &resp.to_bytes());
                    }
                }
            } else {
                let resp = std::appmcp::AppMcpResponse::error(
                    std::appmcp::APPMCP_STATUS_INVALID_ARGUMENTS,
                    req.tool_id,
                    req.token,
                );
                let _ = std::ipc_send(sender, std::appmcp::APPMCP_MSG_RESPONSE, &resp.to_bytes());
            }
            true
        }
        _ => {
            let resp = std::appmcp::AppMcpResponse::error(
                std::appmcp::APPMCP_STATUS_TOOL_NOT_FOUND,
                req.tool_id,
                req.token,
            );
            let _ = std::ipc_send(sender, std::appmcp::APPMCP_MSG_RESPONSE, &resp.to_bytes());
            true
        }
    }
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    std::log("[SETTINGS APP (Ring 3)] System Space (Sovereign Settings & Diagnostics) online.",
    )
    .ok();

    // WHY there is no slot to resolve: the kernel authorises the surface by
    // the capability's *type*, so the app names the authority it wants and
    // the kernel finds it. A slot number here would be a position in this
    // app's capability table, and the position depends on the order the
    // kernel inserted the capabilities in.
    let surface = match std::surface_create(W as u32, H as u32, 200) {
        Ok(id) => {
            std::log("[SETTINGS APP] DRM/KMS Client Surface allocated (z=200).",
            )
            .ok();
            id
        }
        Err(_) => 0,
    };

    let mut settings = SettingsApp::new();
    refresh_clock(&mut settings);

    // 0. Open the section the launcher asked for, if it asked for one.
    //
    // WHY this read: the launcher's search offers the platform's settings
    // surfaces as destinations, and a destination that opens the Settings
    // app's landing grid instead of the section its label names is a
    // destination that opens something other than what it says. The launcher
    // writes the section into the settings store before it launches this app,
    // and this is where the app picks it up.
    if let Some(section) = read_section_intent() {
        settings.current_section = Some(section);
        std::log("[SETTINGS APP] Opened the section the launcher asked for.").ok();
    }

    // 1. Inspect Wireless Configuration (Network detail)
    settings.refresh_wireless();

    // 2. Ask the platform which hardware categories it has (Device + Network)
    settings.refresh_hardware_inventory();
    settings.refresh_display_settings();

    // 2. Inspect Power & Battery State (Power detail)
    settings.refresh_power();

    // 3. Inspect Thermals & Hardware Sensors (Power + Device details)
    settings.refresh_thermals_and_sensors();

    // 4. Inspect Personal & Identity values (Personal detail)
    settings.refresh_personal();

    // 5. Inspect Installed Applications & Storage (Apps detail)
    settings.refresh_apps_storage();

    // 6. Audit Security & Hardware Keystore (Security detail)
    settings.audit_security();
    settings.refresh_screen_lock();
    settings.refresh_agent_consent();
    settings.refresh_companion_state();

    // 7. Query About Device & Hardware RTC (System detail)
    // WHY before the About read: the landing card's version line and the
    // Architecture row both quote the HAL's target name, so the identity has
    // to be in hand before either is composed.
    settings.refresh_platform();
    settings.display_about_device();

    // Initial render & presentation
    if surface > 0 {
        settings.refresh_scroll();
        render_settings_ui(surface, &settings);
        let _ = std::surface_flip();
        std::log("[SETTINGS APP] Settings UI presented to scanout buffer.").ok();
    } else {
        let mut rx = [0u8; 64];
        if let Ok((sender, msg_type, len)) = std::ipc::receive_any(&mut rx) {
            if handle_appmcp_request(&mut settings, &rx[..len], sender, msg_type) {
                std::log("[SETTINGS APP] Headless AppMCP tool invocation handled successfully.").ok();
                std::exit_with_code(0);
            }
        }
        std::log("[SETTINGS APP] Display surface unavailable; refusing execution.").ok();
        std::exit_with_code(1);
    }

    // 6. Interactive Event Loop
    loop {
        // WHY the intent is taken on every pass: a dispatch may reach this
        // app while it is already running, and the slot it fills has to be
        // filled the same way whether the app was just launched or has been
        // up for a while.
        if settings.handle_pending_intent() {
            settings.refresh_wallpaper_values();
            if surface > 0 {
                render_settings_ui(surface, &settings);
                let _ = std::surface_flip();
            }
        }
        // A section the launcher's search asked for.
        //
        // WHY this is here and not only at startup: the platform launches an
        // app single-instance per parent, so a search result that names a
        // section would be ignored by an app that is already running, and the
        // result would open the landing grid instead of the section it names.
        if settings.open_requested_section() {
            settings.reset_scroll();
            if surface > 0 {
                render_settings_ui(surface, &settings);
                let _ = std::surface_flip();
            }
        }
        let interest = std::EVENT_TOUCH_INPUT | std::EVENT_IPC_MSG | std::EVENT_TIMER_TICK;
        if let Ok(triggered) = std::event_poll(interest, 100) {
            if (triggered & std::EVENT_IPC_MSG) != 0 {
                let mut rx = [0u8; 64];
                if let Ok((sender, msg_type, len)) = std::ipc::receive_any(&mut rx) {
                    if handle_appmcp_request(&mut settings, &rx[..len], sender, msg_type) {
                        if surface > 0 {
                            settings.refresh_hardware_inventory();
                            settings.refresh_display_settings();
                            render_settings_ui(surface, &settings);
                            let _ = std::surface_flip();
                        }
                    }
                }
            }
            if (triggered & std::EVENT_TIMER_TICK) != 0 {
                settings.frame_count = settings.frame_count.wrapping_add(1);
                if settings.current_section.is_none()
                    && !settings.sensors_open
                    && !settings.system_update_open
                    && !settings.screen_lock_open
                    && !settings.wallpaper_open
                {
                    let mut opened = false;
                    if let Some(section) = settings.pending_section {
                        let now = std::get_ticks().unwrap_or(0);
                        if settings.pending_section_at == 0 || now >= settings.pending_section_at {
                            settings.pending_section = None;
                            settings.current_section = Some(section);
                            settings.refresh_section(section);
                            settings.reset_scroll();
                            std::log("[SETTINGS APP] Vitality orb opened Power & Battery.").ok();
                            if surface > 0 {
                                render_settings_ui(surface, &settings);
                                let _ = std::surface_flip();
                            }
                            opened = true;
                        }
                    }
                    if !opened {
                        // Replays the orb band while the ripple is pending, so
                        // the press is animated rather than instant.
                        render_settings_band(surface, &settings, 70, 262);
                        let _ = std::surface_flip();
                    }
                } else if settings.current_section.is_some() {
                    // A card tap navigated while the orb's open was pending.
                    settings.pending_section = None;
                    if settings.current_section == Some(Section::Security) && (settings.frame_count % 8) == 0 {
                        let prev_consent = settings.agent_consent_state;
                        let prev_companion = settings.companion_status;
                        settings.refresh_agent_consent();
                        settings.refresh_companion_state();
                        if surface > 0
                            && (settings.agent_consent_state != prev_consent
                                || settings.companion_status != prev_companion)
                        {
                            render_settings_ui(surface, &settings);
                            let _ = std::surface_flip();
                        }
                    }
                }
                if settings.system_update_open
                    && ((matches!(
                        settings.system_update.phase,
                        UpdatePhase::Checking | UpdatePhase::Updating
                    ) && (settings.frame_count % 4) == 0)
                        || (settings.frame_count % 8) == 0)
                {
                    let prev = settings.system_update;
                    settings.refresh_system_update();
                    if settings.system_update != prev && surface > 0 {
                        render_settings_band(surface, &settings, SU_CARD_Y, SU_NOTE_Y + 40);
                        let _ = std::surface_flip();
                    }
                }
            }
            if (triggered & std::EVENT_TOUCH_INPUT) != 0 {
                let mut input = std::InputEvent {
                    kind: 0,
                    x: 0,
                    y: 0,
                    dx: 0,
                    dy: 0,
                    scale_milli: 1000,
                };
                while std::input_event_poll(&mut input).is_ok() {
                    if input.kind == 4 || input.kind == 6 || input.kind == 7 || input.kind == 8 || input.kind == 10 {
                        // A drag over the page's content is a scroll gesture;
                        // anything else is the system's navigation gesture.
                        //
                        // WHY the pages needed the gesture: a section page
                        // stacks its rows from one origin, and a row that
                        // falls past the bottom of the band had no way to be
                        // reached at all. The scroll model owns the offset,
                        // so the drawing and the hit test cannot disagree.
                        let over_content = (input.y as usize) >= DETAIL_TOP
                            && (input.y as usize) < CONTENT_BOTTOM
                            && settings.scroll.max_offset() > 0;
                        if (input.kind == 4 || input.kind == 10) && over_content {
                            settings.scroll.apply_drag(input.dy);
                            if surface > 0 {
                                render_settings_ui(surface, &settings);
                                let _ = std::surface_flip();
                            }
                            continue;
                        }
                        settings.screen_lock.wipe_all();
                        std::log("[SETTINGS APP] Navigation gesture recognized. Exiting to launcher.",
                        )
                        .ok();
                        if surface > 0 {
                            let _ = std::surface_destroy(surface);
                        }
                        std::exit_with_code(0);
                    }
                    // WHY the double tap answers as a tap: the kernel emits one
                    // event per physical release and labels the second of two
                    // quick presses at the same spot a double tap, so an app
                    // that answers only the plain tap loses the second press.
                    if std::input_event_is_tap(input.kind) {
                        let mut repainted_band = false;
                        handle_tap(&mut settings, &input, surface, &mut repainted_band);
                        if surface > 0 && !repainted_band {
                            settings.refresh_scroll();
                            render_settings_ui(surface, &settings);
                            let _ = std::surface_flip();
                        }
                    }
                }
            }
        }
        std::yield_now();
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    std::log("[SETTINGS APP] Panic detected! Terminating task...").ok();
    std::exit();
}
