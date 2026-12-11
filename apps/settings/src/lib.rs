// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

#![no_std]

pub use interos_std as std;

/// The app's view of the platform's design system.
pub mod theme;

pub const PIN_MAX_DIGITS: usize = 8;
pub const PIN_MIN_DIGITS: usize = 4;

/// The seven semantic System Space categories.
///
/// WHY this is the platform's catalogue and not a second copy of it: the
/// Settings app renders these sections and the launcher's search offers them
/// as destinations. Two lists would drift, and a search result that opens a
/// section the Settings app does not have is a destination that does not
/// exist -- so both sides read the one definition in the SDK.
///
/// `title()` is the detail screen's title ("Apps & Storage") and
/// `short_title()` is the name the landing grid uses ("Apps").
pub use interos_std::settings::Section;
pub use interos_std::design::accessibility::UserTextScale;

/// What the Font Scaling row says about the level it holds.
///
/// WHY a type and not three literals at the call site: the row's caption is a
/// claim about the renderer -- which screens take the person's size and which
/// keep the platform's -- and a claim written where nothing can measure it
/// goes stale the moment a surface starts or stops honouring the rung. Held
/// here, the same test that measures the strings against the boxes they are
/// painted in at every level can fail when the sentence outgrows the claim.
///
/// WHY the scope is stated rather than implied: a setting that resized
/// "everything" would be a lie, and a notice that only names the percentage
/// lets a reader assume the lie.
///
/// WHAT THE SENTENCES ARE ALLOWED TO SAY, and this is the whole of it: the rung
/// a level publishes moves a detail page's ROWS -- the row's height, its
/// title's and captions' line boxes, the badge plate, and a selector's position
/// and feedback line, all derived together through `RowBoxes::user()`. Inside
/// this app it moves nothing else: not a screen's own title (drawn with
/// `run_ink`, at the platform rung, whose line box the divider is derived
/// from), not a button or segment's label (that control's height is a touch
/// target, so its glyph is the one number in a row that must not follow the
/// type), not the landing grid's cards, not the Sensors & Diagnostics, wallpaper
/// or screen-lock panels (`RowBoxes::platform()`).
///
/// Outside this app the setting reaches wherever an application publishes the
/// rung it read and lays its own geometry out at it, and that is a set this row
/// cannot enumerate honestly, because it is another crate's business and it
/// changes as surfaces are migrated. What is true of it today, as the record for
/// whoever comes back to measure it: eleven applications -- the launcher, and
/// the agent manager, calculator, calendar, dialer, file manager, gallery,
/// messages, music, notes and video player -- publish and draw at the rung, the
/// browser, camera and vault still draw the platform's ladder, and the launcher
/// both scales its app drawer and holds its home dashboard at the tallest rung
/// that column can carry, which is the platform's at the larger settings.
///
/// WHY the on-screen scope line says "not every screen" instead of naming them:
/// a list of what stays put is only honest while it is complete, and this row
/// has no way to measure another application's renderer, so a list here would be
/// a claim about twelve binaries written in the thirteenth -- the exact stale
/// sentence this type exists to keep out of the tree. "Not every screen follows
/// this yet" is false only when everything does, so it says less than the truth
/// rather than more, which is the direction a notice is allowed to err in.
///
/// WHY "Detail page rows" and not "Detail pages": a detail page also carries a
/// screen title and a rule under it, and both stay the ladder's. A sentence
/// naming the page would claim the header too, and the header is the first
/// thing on that page that does not move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextScaleNotice {
    /// The row's caption: the level as a percentage, and where it applies.
    pub caption: &'static [u8],
    /// The line under the selector: how far the rung's reach has been proved.
    pub scope: &'static [u8],
    /// The row's badge: the setting took effect, in the rows it names.
    pub badge: &'static [u8],
}

/// The notice for one level.
pub const fn text_scale_notice(scale: UserTextScale) -> TextScaleNotice {
    match scale {
        UserTextScale::Compact => TextScaleNotice {
            caption: b"Detail page rows: 80%",
            scope: b"Not every screen follows this yet",
            badge: b"APPLIED",
        },
        UserTextScale::Normal => TextScaleNotice {
            caption: b"Detail page rows: 100%",
            scope: b"Not every screen follows this yet",
            badge: b"APPLIED",
        },
        UserTextScale::Large => TextScaleNotice {
            caption: b"Detail page rows: 125%",
            scope: b"Not every screen follows this yet",
            badge: b"APPLIED",
        },
        UserTextScale::ExtraLarge => TextScaleNotice {
            caption: b"Detail page rows: 150%",
            scope: b"Not every screen follows this yet",
            badge: b"APPLIED",
        },
    }
}

/// What the settings store did with the last Font Scaling choice.
///
/// WHY the row needs to know: the rung is published to this session whatever
/// the store says -- a person who picks "Large" and sees nothing change has
/// been told a lie by the control -- but a choice the store refused is not
/// carried into the next launch. A badge that says "APPLIED" over a refused
/// write would claim a persistence that did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextScaleWrite {
    /// No choice has been made since the app started.
    Unattempted,
    /// The store accepted the choice; the next launch draws at it.
    Stored,
    /// The store refused the choice: this session draws at it, the next launch
    /// does not.
    Refused,
}

/// The notice for one level, with what the store did with the last choice.
///
/// WHY a second function and not an extra field on the level: the level is
/// the rung and the outcome is the store's, and a caller that answered "what
/// does this row say?" from the rung alone could not tell a stored choice from
/// one the device refused.
pub const fn text_scale_notice_for(
    scale: UserTextScale,
    write: TextScaleWrite,
) -> TextScaleNotice {
    let base = text_scale_notice(scale);
    match write {
        TextScaleWrite::Refused => TextScaleNotice {
            caption: base.caption,
            scope: b"The store refused it; session only",
            badge: b"NOT SAVED",
        },
        _ => base,
    }
}

/// The status an MCP caller is told when the settings store refused a write.
///
/// WHY the refusal is not always "storage full": a refused write is the
/// device saying no -- to this caller, to this key, or to this moment -- and
/// a caller told "storage full" goes looking for room that exists and
/// retries a write the device has already refused.
pub fn write_refusal_status(code: i64) -> u32 {
    match code {
        std::content::ERR_PERMISSION_DENIED => std::appmcp::APPMCP_STATUS_PERMISSION_DENIED,
        std::content::ERR_INVALID_ARGUMENTS => std::appmcp::APPMCP_STATUS_INVALID_ARGUMENTS,
        _ => std::appmcp::APPMCP_STATUS_UNAVAILABLE,
    }
}

/// The content column a detail row paints inside: the panel less the page
/// margin and the card's own padding on both sides.
///
/// WHY derived from the SDK's tokens and written down: `main.rs` gates this
/// number against its own `DETAIL_W - 2 * ROW_PAD` at compile time, so the
/// measurement below and the row that draws the notice cannot drift apart.
pub const NOTICE_INNER_W: usize = std::design::viewport::LOGICAL_WIDTH
    - 2 * std::design::spacing::GRID_24
    - 2 * std::design::spacing::GRID_24;

/// The width the notice's caption has beside its badge, at one level.
///
/// WHY the badge is measured at the same level: the badge is a run of the body
/// rung inside the same row, and a row that grew its title and caption while
/// its plate stayed the platform's size would put the caption's budget in one
/// rung and the plate in another.
pub fn notice_caption_max_w(badge: &[u8], level: u8) -> usize {
    let plate = std::design::font::measure_user_scale(badge, 2, level)
        + std::design::spacing::GRID_24;
    NOTICE_INNER_W
        .saturating_sub(plate)
        .saturating_sub(std::design::spacing::GRID_16)
}

/// Dynamic Voltage and Frequency Scaling (DVFS) Governor profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerProfile {
    Performance = 0,
    Balanced = 1,
    PowerSaver = 2,
}

impl PowerProfile {
    pub fn index(self) -> usize {
        self as usize
    }

    pub fn syscall_id(self) -> u32 {
        match self {
            PowerProfile::PowerSaver => 0,
            PowerProfile::Balanced => 1,
            PowerProfile::Performance => 2,
        }
    }
}

/// Which surface a wallpaper write targets.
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
}

/// System color themes backed by the settings store (`ui.theme`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    Default = 0,
    Light = 1,
    Dark = 2,
    HighContrast = 3,
}

impl ThemeMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            ThemeMode::Default => "interos-default",
            ThemeMode::Light => "interos-light",
            ThemeMode::Dark => "interos-dark",
            ThemeMode::HighContrast => "interos-high-contrast",
        }
    }

    pub fn from_str(s: &str) -> Option<ThemeMode> {
        match s {
            "interos-default" => Some(ThemeMode::Default),
            "interos-light" => Some(ThemeMode::Light),
            "interos-dark" => Some(ThemeMode::Dark),
            "interos-high-contrast" => Some(ThemeMode::HighContrast),
            _ => None,
        }
    }
}

/// Bounded display brightness percent (10%..100%).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayBrightness(u8);

impl DisplayBrightness {
    pub const MIN: u8 = 10;
    pub const MAX: u8 = 100;
    pub const DEFAULT: u8 = 75;

    pub const fn new(percent: u8) -> Self {
        let clamped = if percent < Self::MIN {
            Self::MIN
        } else if percent > Self::MAX {
            Self::MAX
        } else {
            percent
        };
        Self(clamped)
    }

    pub const fn percent(self) -> u8 {
        self.0
    }
}

/// Bounded PIN buffer helper with zero heap allocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinBuffer {
    digits: [u8; PIN_MAX_DIGITS],
    len: usize,
}

impl PinBuffer {
    pub const EMPTY: PinBuffer = PinBuffer {
        digits: [0; PIN_MAX_DIGITS],
        len: 0,
    };

    pub fn push(&mut self, digit: u8) -> bool {
        if self.len < PIN_MAX_DIGITS {
            self.digits[self.len] = digit;
            self.len += 1;
            true
        } else {
            false
        }
    }

    pub fn pop(&mut self) -> Option<u8> {
        if self.len > 0 {
            self.len -= 1;
            let digit = self.digits[self.len];
            wipe_secret(&mut self.digits[self.len..]);
            Some(digit)
        } else {
            None
        }
    }

    pub fn reset(&mut self) {
        wipe_secret(&mut self.digits);
        self.len = 0;
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn is_valid_length(&self) -> bool {
        self.len >= PIN_MIN_DIGITS && self.len <= PIN_MAX_DIGITS
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.digits[..self.len]
    }
}

/// Detailed network interface telemetry model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkInterfaceRecord {
    pub name: [u8; 16],
    pub name_len: usize,
    pub ip_addr: [u8; 4],
    pub mac_addr: [u8; 6],
    pub mtu: u16,
    pub is_up: bool,
    pub is_wireless: bool,
}

impl NetworkInterfaceRecord {
    pub const EMPTY: Self = Self {
        name: [0u8; 16],
        name_len: 0,
        ip_addr: [0u8; 4],
        mac_addr: [0u8; 6],
        mtu: 1500,
        is_up: false,
        is_wireless: false,
    };
}

/// Standard discrete permission bits granted to Sovereign applications.
pub const PERM_VFS_READ: u32 = 1 << 0;
pub const PERM_VFS_WRITE: u32 = 1 << 1;
pub const PERM_NETWORK: u32 = 1 << 2;
pub const PERM_CAMERA: u32 = 1 << 3;
pub const PERM_AUDIO: u32 = 1 << 4;
pub const PERM_TELEPHONY: u32 = 1 << 5;
pub const PERM_LOCATION: u32 = 1 << 6;

/// Bounded per-app permission record supporting dynamic revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppPermissionState {
    pub app_name: [u8; 24],
    pub app_name_len: usize,
    pub granted_mask: u32,
    pub revoked_mask: u32,
}

impl AppPermissionState {
    pub const fn new(name: &[u8], granted: u32) -> Self {
        let mut app_name = [0u8; 24];
        let mut n = 0;
        while n < name.len() && n < 24 {
            app_name[n] = name[n];
            n += 1;
        }
        Self {
            app_name,
            app_name_len: n,
            granted_mask: granted,
            revoked_mask: 0,
        }
    }

    /// Effective active permissions: granted AND NOT revoked.
    #[inline(always)]
    pub fn effective_mask(&self) -> u32 {
        self.granted_mask & !self.revoked_mask
    }

    /// Checks if a specific permission is currently active.
    #[inline(always)]
    pub fn is_allowed(&self, perm_bit: u32) -> bool {
        (self.effective_mask() & perm_bit) == perm_bit
    }

    /// Revokes a permission bit.
    pub fn revoke(&mut self, perm_bit: u32) {
        self.revoked_mask |= perm_bit;
    }

    /// Restores a previously revoked permission bit.
    pub fn restore(&mut self, perm_bit: u32) {
        self.revoked_mask &= !perm_bit;
    }
}

// -----------------------------------------------------------------------------
// Real Hardware Sensor & Telemetry Decoding (Zero Heap, Pure Flat-JSON)
// -----------------------------------------------------------------------------

/// Individual hardware sensor status on the sovereign platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensorStatus {
    /// Sensor is unbound or absent on this physical/virtual board.
    Unbound,
    /// Sensor query refused by capability check.
    Denied,
    /// Real hardware sensor is bound and reporting live telemetry.
    Live,
}

/// The platform's own answer about whether a hardware category is present.
///
/// WHY the app asks instead of assuming: the kernel publishes three answers
/// per category - present, emulated, absent - and a card that assumed the
/// first one would claim hardware the platform says it does not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareAvailability {
    /// The platform reports the category as present.
    Available,
    /// The platform reports the category as present but emulated.
    Emulated,
    /// The platform reports the category as absent.
    Unavailable,
    /// The platform did not answer.
    Unknown,
}

/// Decodes the status code the kernel's `settings_hardware_status` returns.
///
/// WHY the codes are the kernel's: `kernel/src/syscall/mod.rs` maps
/// `HardwareAvailability::Available` to 0, `SimulatedVirtual` to 1 and
/// `Unavailable` to 2. Decoding them here keeps the mapping in one place
/// that a test can pin against the kernel.
pub fn parse_hardware_availability(code: i64) -> HardwareAvailability {
    match code {
        0 => HardwareAvailability::Available,
        1 => HardwareAvailability::Emulated,
        2 => HardwareAvailability::Unavailable,
        _ => HardwareAvailability::Unknown,
    }
}

/// Decoded sensor subsystem telemetry. Zero mock/fake values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SensorTelemetry {
    pub is_present: bool,
    pub lux: i64,
    pub accel_y: i64,
    pub is_near: bool,
    pub orientation: [u8; 24],
    pub orientation_len: usize,
    /// The kernel's own `status` field, quoted verbatim.
    ///
    /// WHY this is kept: the platform publishes `NOT_IMPLEMENTED` next to its
    /// `error` string when no sensor is bound, and that is the platform's own
    /// word for the situation. Replacing it with the app's own wording loses
    /// the one statement the platform actually made.
    pub status: [u8; 24],
    pub status_len: usize,
    /// The kernel's own `error` string, quoted verbatim.
    pub error_msg: [u8; 96],
    pub error_msg_len: usize,
}

impl SensorTelemetry {
    pub const EMPTY: Self = Self {
        is_present: false,
        lux: 0,
        accel_y: 0,
        is_near: false,
        orientation: [0u8; 24],
        orientation_len: 0,
        status: [0u8; 24],
        status_len: 0,
        error_msg: [0u8; 96],
        error_msg_len: 0,
    };
}

/// Why a platform query did not produce a reading.
///
/// WHY this is not a boolean: the platform tells three different stories -
/// "the call was refused", "nothing is bound to that bus" and "the payload
/// came back empty" - and they are not the same sentence. Collapsing them
/// into one `Unavailable` is what let the app claim a device was offline
/// when in fact it had never been asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryOutcome {
    /// The call succeeded and the payload carries a reading.
    Reported,
    /// The call succeeded and the payload declares that no hardware is bound.
    Absent,
    /// The call succeeded but the payload carried no bytes at all.
    Empty,
    /// The call succeeded but the payload did not carry the expected fields.
    Malformed,
    /// The kernel returned a negative status; this is that status code.
    Failed(i64),
}

/// The platform's own name for a negative `SyscallResult`.
///
/// WHY the names and not the bare numbers: the kernel publishes exactly these
/// spellings (`kernel/src/syscall/mod.rs`, `enum SyscallResult`), so quoting
/// them is quoting the platform rather than inventing a vocabulary.
pub fn syscall_status_name(code: i64) -> &'static [u8] {
    match code {
        -1 => b"PermissionDenied",
        -2 => b"InvalidSlot",
        -3 => b"InvalidArguments",
        -12 => b"DeviceError",
        _ => b"UnknownStatus",
    }
}

/// Decoded multi-zone thermal telemetry, exactly as the kernel serialised it.
///
/// WHY the zones are named rather than summed: the governor makes its
/// decisions per zone, so a single "average temperature" is a number the
/// platform never produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThermalTelemetry {
    /// The kernel's own `present` flag.
    pub present: bool,
    pub cpu_c: i64,
    pub gpu_c: i64,
    pub battery_c: i64,
    pub modem_c: i64,
    pub charging_c: i64,
    /// The cooling state, spelled exactly as the kernel spelled it
    /// (`Normal`, `Warm`, `Alert`, `Throttled`, `Critical`).
    pub state: [u8; 16],
    pub state_len: usize,
    /// The kernel's own throttling flag.
    pub throttling: bool,
}

impl ThermalTelemetry {
    pub const EMPTY: Self = Self {
        present: false,
        cpu_c: 0,
        gpu_c: 0,
        battery_c: 0,
        modem_c: 0,
        charging_c: 0,
        state: [0u8; 16],
        state_len: 0,
        throttling: false,
    };
}

/// Decoded fuel-gauge telemetry, exactly as the kernel serialised it.
///
/// WHY `present` and `telemetry_valid` are both kept: the payload carries
/// them separately, and the numbers in an absent payload are zeros that were
/// never measured. A card that prints them is printing the absence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatteryTelemetry {
    /// The kernel's own `present` flag.
    pub present: bool,
    /// The kernel's own `telemetry_valid` flag.
    pub telemetry_valid: bool,
    pub voltage_mv: i64,
    /// State of charge, in percent.
    pub soc: i64,
    pub capacity_mah: i64,
    /// The charging state, spelled exactly as the kernel spelled it
    /// (`Discharging`, `Charging`, `Full`, `Disconnected`).
    pub charging: [u8; 20],
    pub charging_len: usize,
    pub temp_c: i64,
    /// The DVFS governor the payload reported, when the payload carried one.
    pub governor: [u8; 20],
    pub governor_len: usize,
    pub mhz: i64,
}

impl BatteryTelemetry {
    pub const EMPTY: Self = Self {
        present: false,
        telemetry_valid: false,
        voltage_mv: 0,
        soc: 0,
        capacity_mah: 0,
        charging: [0u8; 20],
        charging_len: 0,
        temp_c: 0,
        governor: [0u8; 20],
        governor_len: 0,
        mhz: 0,
    };
}

/// Finds the starting byte index of a value following `"key":` in flat JSON.
pub fn json_value(buf: &[u8], key: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i + key.len() + 2 < buf.len() {
        if buf[i] == b'"'
            && &buf[i + 1..i + 1 + key.len()] == key
            && buf[i + 1 + key.len()] == b'"'
            && (i == 0 || buf[i - 1] == b'{' || buf[i - 1] == b',' || buf[i - 1] == b' ')
        {
            let mut after = i + key.len() + 2;
            while after < buf.len() && buf[after] == b' ' {
                after += 1;
            }
            if after < buf.len() && buf[after] == b':' {
                let mut v = after + 1;
                while v < buf.len() && buf[v] == b' ' {
                    v += 1;
                }
                return Some(v);
            }
        }
        i += 1;
    }
    None
}

/// Parses a boolean (`true`/`false`) value for `key`.
pub fn json_bool(buf: &[u8], key: &[u8]) -> Option<bool> {
    let i = json_value(buf, key)?;
    if i >= buf.len() {
        return None;
    }
    match buf[i] {
        b't' if buf[i..].starts_with(b"true") => Some(true),
        b'f' if buf[i..].starts_with(b"false") => Some(false),
        _ => None,
    }
}

/// Parses an integer value for `key`.
pub fn json_i64(buf: &[u8], key: &[u8]) -> Option<i64> {
    let mut i = json_value(buf, key)?;
    let negative = i < buf.len() && buf[i] == b'-';
    if negative {
        i += 1;
    }
    let mut v: i64 = 0;
    let mut digits = 0;
    while i < buf.len() && buf[i].is_ascii_digit() {
        v = v.saturating_mul(10).saturating_add((buf[i] - b'0') as i64);
        digits += 1;
        i += 1;
    }
    if digits == 0 {
        return None;
    }
    Some(if negative { v.saturating_neg() } else { v })
}

/// Parses a quoted string value for `key` into `out`.
pub fn json_str(buf: &[u8], key: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut i = json_value(buf, key)?;
    if i >= buf.len() || buf[i] != b'"' {
        return None;
    }
    i += 1;
    let mut n = 0usize;
    while i < buf.len() && buf[i] != b'"' {
        if n < out.len() {
            out[n] = buf[i];
        }
        n += 1;
        i += 1;
    }
    Some(n.min(out.len()))
}

/// Decodes a real `sensor_read()` JSON payload from the kernel.
pub fn parse_sensor_payload(payload: &[u8]) -> SensorTelemetry {
    let mut result = SensorTelemetry::EMPTY;
    match json_bool(payload, b"present") {
        Some(true) => {
            result.is_present = true;
            result.lux = json_i64(payload, b"lux").unwrap_or(0);
            result.accel_y = json_i64(payload, b"accel").unwrap_or(0);
            result.is_near = json_bool(payload, b"near").unwrap_or(false);
            if let Some(n) = json_str(payload, b"orientation", &mut result.orientation) {
                result.orientation_len = n;
            }
        }
        Some(false) => {
            result.is_present = false;
            // WHY both strings are kept: the platform states the situation in
            // `status` and explains it in `error`, and the app quotes both
            // rather than paraphrasing either.
            if let Some(n) = json_str(payload, b"status", &mut result.status) {
                result.status_len = n;
            }
            if let Some(n) = json_str(payload, b"error", &mut result.error_msg) {
                result.error_msg_len = n;
            }
        }
        None => {
            result.is_present = false;
        }
    }
    result
}

/// Decodes a real `thermal_query()` JSON payload from the kernel.
///
/// WHY this returns `None` for a malformed payload: a payload without the
/// fields is not a reading of zero, it is a payload this app cannot read, and
/// the two must not look the same on screen.
pub fn parse_thermal_payload(payload: &[u8]) -> Option<ThermalTelemetry> {
    let present = json_bool(payload, b"present")?;
    let mut result = ThermalTelemetry {
        present,
        ..ThermalTelemetry::EMPTY
    };
    if !present {
        // The platform declared that nothing is bound; there are no zone
        // numbers to read and the card must say so rather than print zeros.
        return Some(result);
    }
    result.cpu_c = json_i64(payload, b"cpu")?;
    result.gpu_c = json_i64(payload, b"gpu")?;
    result.battery_c = json_i64(payload, b"battery")?;
    result.modem_c = json_i64(payload, b"modem")?;
    result.charging_c = json_i64(payload, b"charging")?;
    result.state_len = json_str(payload, b"state", &mut result.state)?;
    result.throttling = json_bool(payload, b"throttling")?;
    Some(result)
}

/// Decodes a real `battery_query()` JSON payload from the kernel.
///
/// WHY the absent payload is still decoded: the platform reports "no fuel
/// gauge" as `present:false` with zeroes, and the app has to be able to say
/// that the zeroes are the platform's answer rather than a measurement.
pub fn parse_battery_payload(payload: &[u8]) -> Option<BatteryTelemetry> {
    let present = json_bool(payload, b"present")?;
    let telemetry_valid = json_bool(payload, b"telemetry_valid").unwrap_or(present);
    let mut result = BatteryTelemetry {
        present,
        telemetry_valid,
        ..BatteryTelemetry::EMPTY
    };
    result.voltage_mv = json_i64(payload, b"voltage_mv").unwrap_or(0);
    result.soc = json_i64(payload, b"soc").unwrap_or(0);
    result.capacity_mah = json_i64(payload, b"capacity").unwrap_or(0);
    result.temp_c = json_i64(payload, b"temp").unwrap_or(0);
    result.charging_len = json_str(payload, b"charging", &mut result.charging).unwrap_or(0);
    result.governor_len = json_str(payload, b"governor", &mut result.governor).unwrap_or(0);
    result.mhz = json_i64(payload, b"mhz").unwrap_or(0);
    Some(result)
}

/// Dynamic Device Vitality Orb visual states representing real-time system health.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrbState {
    /// Radiant sapphire and electric cyan vitality orb.
    Sapphire,
    /// Thermals and battery are optimal / cool.
    Emerald,
    /// High-performance profile engaged.
    Ultraviolet,
    /// Battery is low or root block storage is constrained (< 100 MB).
    Amber,
}

impl OrbState {
    /// Returns (inner_core_neon, outer_rim_glow) colors.
    pub fn colors(self) -> (u32, u32) {
        match self {
            OrbState::Sapphire => (0x38BDF8, 0x2563EB),
            OrbState::Emerald => (0x00FF87, 0x10B981),
            OrbState::Ultraviolet => (0xA78BFA, 0x8B5CF6),
            // WHY amber is a pair of its own: the state used to return the
            // sapphire pair, so a device the orb called constrained was
            // painted in the healthy blue. The core is the platform's caution
            // colour lifted towards the raised surface and the rim is the
            // caution colour itself, which gives amber the same light-core /
            // deep-rim shape the other three states have.
            //
            // WHY both colours come from the theme: the orb is the one place
            // on this screen that carries a colour of its own, and a colour
            // that was not a role would be a palette the platform does not
            // know about.
            OrbState::Amber => (
                theme::Theme::blend(
                    theme::THEME.warning,
                    theme::THEME.surface_container_high,
                    64,
                ),
                theme::THEME.warning,
            ),
        }
    }
}

/// The Display row's caption.
///
/// WHY it is built at run time: the scanout size is the platform's own
/// constant (`design::viewport`), and the refresh rate is not something the
/// platform reports at all. The row used to print a size and a rate that no
/// query had ever produced: the size was this app's own logical surface and
/// the rate was a number nothing had observed.
///
/// WHY `reported` decides the wording: the kernel publishes one verdict per
/// hardware category, so a row that said "not reported" about a display the
/// platform does have would be its own kind of untruth.
pub fn display_caption(out: &mut [u8; 72], reported: bool) -> usize {
    if !reported {
        let msg = b"Display not reported by the platform";
        out[..msg.len()].copy_from_slice(msg);
        return msg.len();
    }
    let mut n = 0usize;
    let mut push = |bytes: &[u8], n: &mut usize| {
        let take = bytes.len().min(out.len() - *n);
        out[*n..*n + take].copy_from_slice(&bytes[..take]);
        *n += take;
    };
    push(b"Scanout ", &mut n);
    let mut number = [0u8; 20];
    let width = decimal(interos_std::design::viewport::SCANOUT_WIDTH, &mut number);
    push(&number[..width], &mut n);
    push(b"x", &mut n);
    let height = decimal(interos_std::design::viewport::SCANOUT_HEIGHT, &mut number);
    push(&number[..height], &mut n);
    // WHY the refresh rate is named as unreported rather than omitted: the
    // platform has no call that answers it, and a row that simply left it out
    // would read as a complete description of a display it had only half
    // asked about.
    push(b"; refresh rate not reported", &mut n);
    n
}

/// Writes `value` as decimal ASCII into `out`; returns the byte count.
///
/// WHY it is written by hand: the app is `no_std` with no allocator, so the
/// formatting crates that turn a number into text are not available.
fn decimal(value: usize, out: &mut [u8; 20]) -> usize {
    let mut digits = [0u8; 20];
    let mut count = 0usize;
    let mut v = value;
    while v > 0 && count < digits.len() {
        digits[count] = b'0' + (v % 10) as u8;
        count += 1;
        v /= 10;
    }
    let n = count.min(out.len());
    for i in 0..n {
        out[i] = digits[count - 1 - i];
    }
    n
}

/// The caption a document-handler row carries.
///
/// WHY the three cases are told apart: a slot with a document the platform
/// holds has handlers, a slot with a document the platform does not hold has
/// none to ask about, and a slot holding a catalogue key is not a document at
/// all.
pub fn handler_caption(out: &mut [u8; 96], has_document: bool, packages: &[&[u8]]) -> usize {
    let mut n = 0usize;
    let mut push = |bytes: &[u8], n: &mut usize| {
        let take = bytes.len().min(out.len() - *n);
        out[*n..*n + take].copy_from_slice(&bytes[..take]);
        *n += take;
    };
    if !has_document {
        push(b"No document in this slot", &mut n);
        return n;
    }
    if packages.is_empty() {
        push(b"no installed app declares a handler", &mut n);
        return n;
    }
    push(b"handled by ", &mut n);
    for (i, package) in packages.iter().enumerate() {
        if i > 0 {
            push(b", ", &mut n);
        }
        push(package, &mut n);
    }
    n
}

/// The top edge and height of row `row` in a stack that starts at `top` and
/// separates its rows by `gap`.
///
/// WHY it is a helper and not a loop in the painter: the painter asks for a
/// row's rectangle once per pixel and the scroll model asks for the whole
/// stack's height once per page, and the two have to agree.
pub fn stacked_row_rect<F>(top: usize, gap: usize, row: usize, height_of: F) -> (usize, usize)
where
    F: Fn(usize) -> usize,
{
    let mut y = top;
    for r in 0..row {
        y += height_of(r) + gap;
    }
    (y, height_of(row))
}

/// The height of a whole stack of rows.
pub fn stacked_height<F>(count: usize, gap: usize, height_of: F) -> usize
where
    F: Fn(usize) -> usize,
{
    let mut height = 0usize;
    for r in 0..count {
        height += height_of(r);
        if r + 1 < count {
            height += gap;
        }
    }
    height
}

/// What the platform says about the document in one of the app's slots.
///
/// WHY the app keeps this: the wallpaper and the ringtone are the two
/// document slots the app owns, and a document is not only a path - it has a
/// media type, and the media type is what the platform's intent registry
/// resolves against. An app that holds a path but never asks the registry
/// what handles it cannot tell the user who else can open the document, and
/// cannot ask the platform to hand the document over.
#[derive(Clone, Copy)]
pub struct DocumentSlot {
    /// The document path the settings store holds.
    pub path: [u8; 192],
    pub path_len: usize,
    /// The media type the platform's content index reports for the document.
    pub mime: [u8; 48],
    pub mime_len: usize,
    /// The packages that declare a handler for that media type.
    pub packages: [[u8; 48]; 3],
    pub package_lens: [usize; 3],
    pub package_count: usize,
    /// The package the platform resolves that media type to, when it resolves
    /// one.
    pub resolved: [u8; 48],
    pub resolved_len: usize,
}

impl DocumentSlot {
    /// A slot the platform has said nothing about.
    pub const EMPTY: Self = Self {
        path: [0u8; 192],
        path_len: 0,
        mime: [0u8; 48],
        mime_len: 0,
        packages: [[0u8; 48]; 3],
        package_lens: [0; 3],
        package_count: 0,
        resolved: [0u8; 48],
        resolved_len: 0,
    };

    /// The packages that declare a handler for this slot's media type.
    pub fn handler_packages(&self) -> [&[u8]; 3] {
        let mut out: [&[u8]; 3] = [&[], &[], &[]];
        for i in 0..self.package_count.min(out.len()) {
            out[i] = &self.packages[i][..self.package_lens[i]];
        }
        out
    }
}

/// The outcome of the last dispatch the app made.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DispatchOutcome {
    /// Nothing has been dispatched yet.
    Unattempted,
    /// The platform launched a handler and named the task.
    Dispatched,
    /// No package declares a handler for the document's media type.
    NoHandler,
    /// The platform refused the dispatch.
    Refused,
}

/// Active or target A/B update slot reported by the platform or update service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateSlot {
    Unknown,
    SlotA,
    SlotB,
}

impl UpdateSlot {
    /// Parses a slot identifier from platform/service bytes.
    pub fn from_bytes(raw: &[u8]) -> Self {
        let trimmed = trim_ascii(raw);
        if trimmed.eq_ignore_ascii_case(b"a")
            || trimmed.eq_ignore_ascii_case(b"slot_a")
            || trimmed.eq_ignore_ascii_case(b"slota")
            || trimmed == b"0"
        {
            Self::SlotA
        } else if trimmed.eq_ignore_ascii_case(b"b")
            || trimmed.eq_ignore_ascii_case(b"slot_b")
            || trimmed.eq_ignore_ascii_case(b"slotb")
            || trimmed == b"1"
        {
            Self::SlotB
        } else {
            Self::Unknown
        }
    }

    pub const fn label(self) -> &'static [u8] {
        match self {
            Self::SlotA => b"Slot A",
            Self::SlotB => b"Slot B",
            Self::Unknown => b"Unknown",
        }
    }

    pub const fn short_label(self) -> &'static [u8] {
        match self {
            Self::SlotA => b"A",
            Self::SlotB => b"B",
            Self::Unknown => b"?",
        }
    }
}

/// Lifecycle phase of the guest system updater.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdatePhase {
    /// The guest update service is unreachable or refused queries.
    Unavailable,
    /// Service is available and no update is currently staged or active.
    Idle,
    /// Actively querying the update service for an available package.
    Checking,
    /// A signed update package is available to install.
    Available,
    /// Writing/verifying the update into the inactive slot with real progress.
    Updating,
    /// Update succeeded and is ready (or pending reboot to the new slot).
    Success,
    /// Update check or installation failed with an actual reason.
    Failed,
    /// System rolled back to the previous known-good slot.
    Rollback,
}

/// Semantic tone for status badges in the System Update surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateBadgeTone {
    Neutral,
    Active,
    Success,
    Error,
    Warning,
}

/// Trial / rollback status reported by `ota.rollback_state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackState {
    None,
    Testing(u8),
    Confirmed,
    RolledBack,
}

impl RollbackState {
    /// Parses `"none"`, `"testing:<attempts>"`, `"confirmed"`, or `"rolled_back"`.
    pub fn from_bytes(raw: &[u8]) -> Self {
        let s = trim_ascii(raw);
        if s.eq_ignore_ascii_case(b"confirmed") {
            Self::Confirmed
        } else if s.eq_ignore_ascii_case(b"rolled_back") {
            Self::RolledBack
        } else if s.len() > b"testing:".len()
            && s[..b"testing:".len()].eq_ignore_ascii_case(b"testing:")
        {
            let attempts = parse_u8_decimal(&s[b"testing:".len()..]).unwrap_or(0);
            Self::Testing(attempts)
        } else {
            Self::None
        }
    }
}

/// Zero-allocation snapshot of the guest System Update state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemUpdateState {
    pub service_available: bool,
    pub phase: UpdatePhase,
    pub active_slot: UpdateSlot,
    pub pending_slot: UpdateSlot,
    pub current_version: [u8; 24],
    pub current_version_len: usize,
    pub target_version: [u8; 24],
    pub target_version_len: usize,
    pub installed_version: [u8; 24],
    pub installed_version_len: usize,
    pub reason: [u8; 64],
    pub reason_len: usize,
    pub progress_pct: u8,
    pub reboot_required: bool,
    pub trial_unconfirmed: bool,
    pub rollback_state: RollbackState,
}

impl SystemUpdateState {
    pub const fn new_unavailable() -> Self {
        Self {
            service_available: false,
            phase: UpdatePhase::Unavailable,
            active_slot: UpdateSlot::Unknown,
            pending_slot: UpdateSlot::Unknown,
            current_version: [0u8; 24],
            current_version_len: 0,
            target_version: [0u8; 24],
            target_version_len: 0,
            installed_version: [0u8; 24],
            installed_version_len: 0,
            reason: [0u8; 64],
            reason_len: 0,
            progress_pct: 0,
            reboot_required: false,
            trial_unconfirmed: false,
            rollback_state: RollbackState::None,
        }
    }

    pub fn set_current_version(&mut self, v: &[u8]) {
        self.current_version_len = copy_bounded(&mut self.current_version, trim_ascii(v));
    }

    pub fn set_target_version(&mut self, v: &[u8]) {
        self.target_version_len = copy_bounded(&mut self.target_version, trim_ascii(v));
    }

    pub fn set_installed_version(&mut self, v: &[u8]) {
        self.installed_version_len = copy_bounded(&mut self.installed_version, trim_ascii(v));
    }

    pub fn set_reason(&mut self, r: &[u8]) {
        self.reason_len = copy_bounded(&mut self.reason, trim_ascii(r));
    }

    pub fn current_version_bytes(&self) -> &[u8] {
        &self.current_version[..self.current_version_len]
    }

    pub fn target_version_bytes(&self) -> &[u8] {
        &self.target_version[..self.target_version_len]
    }

    pub fn installed_version_bytes(&self) -> &[u8] {
        &self.installed_version[..self.installed_version_len]
    }

    pub fn reason_bytes(&self) -> &[u8] {
        &self.reason[..self.reason_len]
    }

    pub fn can_check(&self) -> bool {
        !matches!(self.phase, UpdatePhase::Checking | UpdatePhase::Updating)
    }

    pub fn can_install(&self) -> bool {
        self.service_available && self.phase == UpdatePhase::Available
    }

    pub fn can_confirm_trial(&self) -> bool {
        self.service_available && self.trial_unconfirmed
    }

    pub fn can_rollback(&self) -> bool {
        self.service_available
            && !matches!(self.phase, UpdatePhase::Checking | UpdatePhase::Updating)
            && (self.trial_unconfirmed || self.reboot_required || self.phase == UpdatePhase::Success)
    }

    /// Returns true when the backend reported `NOT IMPLEMENTED` in `reason`.
    pub fn is_not_implemented(&self) -> bool {
        contains_ascii_ignore_case(self.reason_bytes(), b"not implemented")
    }

    pub fn status_badge(&self) -> (&'static [u8], UpdateBadgeTone) {
        match self.phase {
            UpdatePhase::Unavailable => {
                if self.is_not_implemented() {
                    (b"NOT IMPLEMENTED", UpdateBadgeTone::Neutral)
                } else {
                    (b"UNAVAILABLE", UpdateBadgeTone::Neutral)
                }
            }
            UpdatePhase::Idle => (b"UP TO DATE", UpdateBadgeTone::Success),
            UpdatePhase::Checking => (b"CHECKING", UpdateBadgeTone::Active),
            UpdatePhase::Available => (b"AVAILABLE", UpdateBadgeTone::Active),
            UpdatePhase::Updating => (b"UPDATING", UpdateBadgeTone::Active),
            UpdatePhase::Success => (b"INSTALLED", UpdateBadgeTone::Success),
            UpdatePhase::Failed => (b"FAILED", UpdateBadgeTone::Error),
            UpdatePhase::Rollback => (b"ROLLED BACK", UpdateBadgeTone::Warning),
        }
    }

    /// Formats a concise A/B slot, trial-boot, or rollback summary into `out`.
    pub fn format_slot_summary(&self, out: &mut [u8]) -> usize {
        if self.trial_unconfirmed {
            let mut n = append_bytes(out, 0, b"Trial boot unconfirmed");
            if let RollbackState::Testing(attempts) = self.rollback_state {
                if attempts > 0 {
                    n = append_bytes(out, n, b" (attempts left: ");
                    n = append_u8_decimal(out, n, attempts);
                    n = append_bytes(out, n, b")");
                }
            }
            return n;
        }
        if self.phase == UpdatePhase::Rollback || self.rollback_state == RollbackState::RolledBack {
            if self.active_slot != UpdateSlot::Unknown {
                let n = append_bytes(out, 0, b"Rolled back to ");
                return append_bytes(out, n, self.active_slot.label());
            }
            return append_bytes(out, 0, b"Rolled back to previous working slot");
        }
        if !self.service_available {
            if self.is_not_implemented() {
                return append_bytes(out, 0, b"Backend OTA syscall not implemented");
            }
            return append_bytes(out, 0, b"Update service not reachable");
        }
        if self.pending_slot != UpdateSlot::Unknown && self.pending_slot != self.active_slot {
            let n = if self.phase == UpdatePhase::Success {
                append_bytes(out, 0, b"Staged in ")
            } else {
                append_bytes(out, 0, b"Next boot target: ")
            };
            let n = append_bytes(out, n, self.pending_slot.label());
            if self.phase == UpdatePhase::Success {
                return append_bytes(out, n, b" (restart to switch)");
            }
            return n;
        }
        if self.rollback_state == RollbackState::Confirmed {
            return append_bytes(out, 0, b"Confirmed A/B system slot");
        }
        append_bytes(out, 0, b"Verified A/B system slots")
    }

    /// Formats `"<version> - Slot <A|B>"` (or honest unavailable fallback) into `out`.
    pub fn format_version_and_slot(&self, out: &mut [u8]) -> usize {
        let mut n = 0usize;
        if self.current_version_len > 0 {
            n = append_bytes(out, n, self.current_version_bytes());
        } else {
            n = append_bytes(out, n, b"Version unavailable");
        }
        n = append_bytes(out, n, b" | ");
        match self.active_slot {
            UpdateSlot::SlotA => n = append_bytes(out, n, b"Active: Slot A"),
            UpdateSlot::SlotB => n = append_bytes(out, n, b"Active: Slot B"),
            UpdateSlot::Unknown => n = append_bytes(out, n, b"Slot unavailable"),
        }
        n
    }

    /// Formats `"Installing <version> (<pct>%)"` into `out` using real `progress_pct`.
    pub fn format_progress_line(&self, out: &mut [u8]) -> usize {
        let mut n = append_bytes(out, 0, b"Installing ");
        if self.target_version_len > 0 {
            n = append_bytes(out, n, self.target_version_bytes());
        } else {
            n = append_bytes(out, n, b"update");
        }
        n = append_bytes(out, n, b" (");
        n = append_u8_decimal(out, n, self.progress_pct.min(100));
        append_bytes(out, n, b"%)")
    }

    /// Parses a JSON status payload from the guest update service.
    ///
    /// Expected optional fields:
    /// - `"state"`: `"idle"` | `"checking"` | `"available"` | `"updating"` | `"success"` | `"failed"` | `"rollback"` | `"unavailable"`
    /// - `"current_version"`, `"target_version"`, `"installed_version"`
    /// - `"active_slot"`, `"pending_slot"`
    /// - `"progress"`: 0..=100
    /// - `"reason"`: failure or rollback reason
    /// - `"reboot_required"`: 0 or 1
    /// - `"trial_unconfirmed"`: 0 or 1
    pub fn apply_json_status(&mut self, body: &[u8]) -> bool {
        let mut state_buf = [0u8; 24];
        let state_len = json_str(body, b"state", &mut state_buf);
        if state_len.is_none() {
            return false;
        }
        let state_val = trim_ascii(&state_buf[..state_len.unwrap()]);
        self.phase = parse_phase_bytes(state_val);
        self.service_available = self.phase != UpdatePhase::Unavailable;

        let mut tmp = [0u8; 64];
        if let Some(n) = json_str(body, b"current_version", &mut tmp) {
            self.set_current_version(&tmp[..n]);
        }
        if let Some(n) = json_str(body, b"target_version", &mut tmp) {
            self.set_target_version(&tmp[..n]);
        }
        if let Some(n) = json_str(body, b"installed_version", &mut tmp) {
            self.set_installed_version(&tmp[..n]);
        }
        if let Some(n) = json_str(body, b"active_slot", &mut tmp) {
            self.active_slot = UpdateSlot::from_bytes(&tmp[..n]);
        }
        if let Some(n) = json_str(body, b"pending_slot", &mut tmp) {
            self.pending_slot = UpdateSlot::from_bytes(&tmp[..n]);
        }
        if let Some(n) = json_str(body, b"reason", &mut tmp) {
            self.set_reason(&tmp[..n]);
        }
        if let Some(pct) = json_i64(body, b"progress") {
            self.progress_pct = pct.clamp(0, 100) as u8;
        } else if self.phase != UpdatePhase::Updating {
            self.progress_pct = if self.phase == UpdatePhase::Success { 100 } else { 0 };
        }
        if let Some(rr) = json_i64(body, b"reboot_required") {
            self.reboot_required = rr != 0;
        }
        if let Some(tu) = json_i64(body, b"trial_unconfirmed") {
            self.trial_unconfirmed = tu != 0;
        }
        if let Some(n) = json_str(body, b"rollback_state", &mut tmp) {
            self.rollback_state = RollbackState::from_bytes(&tmp[..n]);
            if matches!(self.rollback_state, RollbackState::Testing(_)) {
                self.trial_unconfirmed = true;
            }
        }
        if self.phase == UpdatePhase::Unavailable {
            self.reboot_required = false;
            self.progress_pct = 0;
        }
        true
    }

    /// Populates state from the `ota.*` settings keys published by `update-agent`.
    ///
    /// If `status` is `None` (key absent) or `"unavailable"`, `service_available` is
    /// false and `phase` is `UpdatePhase::Unavailable` (never fabricated).
    pub fn apply_ota_settings(
        &mut self,
        status: Option<&[u8]>,
        current_version: Option<&[u8]>,
        active_slot: Option<&[u8]>,
        target_slot: Option<&[u8]>,
        available_version: Option<&[u8]>,
        installed_version: Option<&[u8]>,
        progress: Option<&[u8]>,
        failure_reason: Option<&[u8]>,
        rollback_state: Option<&[u8]>,
    ) {
        if let Some(v) = current_version {
            let trimmed = trim_ascii(v);
            if !trimmed.is_empty() && trimmed != b"0" {
                self.set_current_version(trimmed);
            }
        }
        if let Some(s) = active_slot {
            self.active_slot = UpdateSlot::from_bytes(s);
        } else {
            self.active_slot = UpdateSlot::Unknown;
        }
        if let Some(s) = target_slot {
            self.pending_slot = UpdateSlot::from_bytes(s);
        } else {
            self.pending_slot = UpdateSlot::Unknown;
        }
        if let Some(v) = available_version {
            let trimmed = trim_ascii(v);
            if !trimmed.is_empty() && trimmed != b"0" {
                self.set_target_version(trimmed);
            } else {
                self.target_version_len = 0;
            }
        }
        if let Some(v) = installed_version {
            let trimmed = trim_ascii(v);
            if !trimmed.is_empty() && trimmed != b"0" {
                self.set_installed_version(trimmed);
            } else {
                self.installed_version_len = 0;
            }
        }
        if let Some(r) = failure_reason {
            self.set_reason(r);
        } else {
            self.reason_len = 0;
        }
        if let Some(rb) = rollback_state {
            self.rollback_state = RollbackState::from_bytes(rb);
            self.trial_unconfirmed = matches!(self.rollback_state, RollbackState::Testing(_));
        } else {
            self.rollback_state = RollbackState::None;
            self.trial_unconfirmed = false;
        }

        match status.map(trim_ascii) {
            None => {
                self.service_available = false;
                self.phase = UpdatePhase::Unavailable;
                self.progress_pct = 0;
                self.reboot_required = false;
            }
            Some(s) => {
                self.phase = parse_phase_bytes(s);
                self.service_available = self.phase != UpdatePhase::Unavailable;
                if self.phase == UpdatePhase::Updating {
                    self.progress_pct = progress
                        .and_then(parse_u8_decimal)
                        .unwrap_or(0)
                        .min(100);
                    self.reboot_required = false;
                } else if self.phase == UpdatePhase::Success {
                    self.progress_pct = 100;
                    self.reboot_required = self.pending_slot != UpdateSlot::Unknown
                        && self.pending_slot != self.active_slot;
                } else {
                    self.progress_pct = 0;
                    self.reboot_required = false;
                }
            }
        }
    }
}

/// Parses an update phase name from ASCII bytes.
pub fn parse_phase_bytes(raw: &[u8]) -> UpdatePhase {
    let s = trim_ascii(raw);
    if s.eq_ignore_ascii_case(b"idle") || s.eq_ignore_ascii_case(b"up_to_date") {
        UpdatePhase::Idle
    } else if s.eq_ignore_ascii_case(b"checking") {
        UpdatePhase::Checking
    } else if s.eq_ignore_ascii_case(b"available") || s.eq_ignore_ascii_case(b"staged") {
        UpdatePhase::Available
    } else if s.eq_ignore_ascii_case(b"applying")
        || s.eq_ignore_ascii_case(b"updating")
        || s.eq_ignore_ascii_case(b"installing")
        || s.eq_ignore_ascii_case(b"in_progress")
    {
        UpdatePhase::Updating
    } else if s.eq_ignore_ascii_case(b"succeeded")
        || s.eq_ignore_ascii_case(b"success")
        || s.eq_ignore_ascii_case(b"installed")
    {
        UpdatePhase::Success
    } else if s.eq_ignore_ascii_case(b"failed") || s.eq_ignore_ascii_case(b"error") {
        UpdatePhase::Failed
    } else if s.eq_ignore_ascii_case(b"rolled_back") || s.eq_ignore_ascii_case(b"rollback") {
        UpdatePhase::Rollback
    } else {
        UpdatePhase::Unavailable
    }
}

fn parse_u8_decimal(raw: &[u8]) -> Option<u8> {
    let s = trim_ascii(raw);
    if s.is_empty() {
        return None;
    }
    let mut val = 0u16;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + (b - b'0') as u16;
        if val > 100 {
            return Some(100);
        }
    }
    Some(val as u8)
}

fn trim_ascii(mut b: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = b.split_first() {
        if first == b' ' || first == b'\t' || first == b'\n' || first == b'\r' {
            b = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = b.split_last() {
        if last == b' ' || last == b'\t' || last == b'\n' || last == b'\r' {
            b = rest;
        } else {
            break;
        }
    }
    b
}

fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    for i in 0..=(haystack.len() - needle.len()) {
        if haystack[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            return true;
        }
    }
    false
}

fn copy_bounded(dst: &mut [u8], src: &[u8]) -> usize {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    n
}

fn append_bytes(out: &mut [u8], offset: usize, src: &[u8]) -> usize {
    if offset >= out.len() {
        return out.len();
    }
    let n = src.len().min(out.len() - offset);
    out[offset..offset + n].copy_from_slice(&src[..n]);
    offset + n
}

fn append_u8_decimal(out: &mut [u8], offset: usize, val: u8) -> usize {
    let mut tmp = [0u8; 3];
    let mut len = 0usize;
    if val >= 100 {
        tmp[len] = b'0' + (val / 100);
        len += 1;
        tmp[len] = b'0' + ((val / 10) % 10);
        len += 1;
        tmp[len] = b'0' + (val % 10);
        len += 1;
    } else if val >= 10 {
        tmp[len] = b'0' + (val / 10);
        len += 1;
        tmp[len] = b'0' + (val % 10);
        len += 1;
    } else {
        tmp[len] = b'0' + val;
        len += 1;
    }
    append_bytes(out, offset, &tmp[..len])
}

/// Overwrites a secret buffer with volatile zero writes so the bytes do not
/// linger in process memory after use.
pub fn wipe_secret(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        unsafe {
            core::ptr::write_volatile(byte, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    core::hint::black_box(buf.as_mut_ptr());
}

/// Authoritative status of the local AI companion memory setting as reported
/// by `agentd` over IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompanionStatus {
    /// Service did not reply or has not been queried yet.
    Unknown,
    /// Service replied with `STATUS_SUCCESS` and a valid learning mode.
    Reported {
        mode: u8,
        budget_kb: u32,
        locked: bool,
        private_session: bool,
    },
    /// Service replied with a non-zero status (e.g. `DEVICE_LOCKED`,
    /// `UNAUTHORIZED_CALLER`, `MEMORY_UNAVAILABLE`).
    Refused { locked: bool },
}

/// Decodes an IPC response from `agentd` (`MSG_TYPE_COMPANION_QUERY`),
/// verifying `AiInferenceResponse.status == STATUS_SUCCESS` before trusting
/// any payload byte.
pub fn decode_companion_response(
    sender: u64,
    msg_type: u32,
    raw: &[u8],
    prev_budget_kb: u32,
) -> Option<CompanionStatus> {
    if sender != std::ai::SERVICE_AGENT_TASK_ID
        || msg_type != std::ai::MSG_TYPE_COMPANION_QUERY
    {
        return None;
    }
    let hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
    if raw.len() < hdr_len {
        return None;
    }
    let status = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let payload = &raw[hdr_len..];
    if status != std::ai::STATUS_SUCCESS {
        return Some(CompanionStatus::Refused {
            locked: payload == b"DEVICE_LOCKED",
        });
    }
    let &mode = payload.first()?;
    if mode > 3 {
        return None;
    }
    if payload.len() >= 15 {
        let private_session = payload[1] != 0;
        let locked = payload[2] != 0;
        let budget_bytes = u32::from_le_bytes([payload[11], payload[12], payload[13], payload[14]]);
        Some(CompanionStatus::Reported {
            mode,
            budget_kb: budget_bytes / 1024,
            locked,
            private_session,
        })
    } else {
        Some(CompanionStatus::Reported {
            mode,
            budget_kb: prev_budget_kb,
            locked: false,
            private_session: false,
        })
    }
}

/// Next learning mode to request when tapping the Companion Memory row.
pub const fn companion_next_mode(status: CompanionStatus) -> u8 {
    match status {
        CompanionStatus::Reported { mode, .. } => (mode + 1) % 4,
        _ => 1,
    }
}

/// Which step of the screen-lock flow the panel is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenLockMode {
    /// The overview: status, and the action the current lock state allows.
    Idle,
    /// Collecting the PIN currently set, before a change or a removal.
    EnterCurrent,
    /// Collecting the replacement PIN.
    EnterNew,
    /// Re-collecting the replacement PIN to confirm it.
    ConfirmNew,
}

/// What the collected credentials are for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenLockAction {
    /// No PIN exists: establishing the first one needs no current credential.
    Establish,
    /// A PIN exists: replace it. The kernel verifies the current one.
    Change,
    /// A PIN exists: remove it. The kernel verifies the current one.
    Remove,
}

/// Outcome of the last credential write, reported from what the account layer
/// actually returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenLockWrite {
    /// No write attempted since the panel opened.
    Unattempted,
    /// The account layer established a PIN; it is now required to unlock.
    Established,
    /// The account layer replaced the PIN.
    Changed,
    /// The account layer removed the PIN; the lock screen no longer demands one.
    Removed,
    /// The account layer refused the write and nothing changed.
    Refused,
}

/// No screen-lock input error.
pub const SL_ERR_NONE: u8 = 0;
/// Fewer than four digits were submitted.
pub const SL_ERR_SHORT: u8 = 1;
/// The two new-PIN entries did not match.
pub const SL_ERR_MISMATCH: u8 = 2;
/// The account layer refused the change.
pub const SL_ERR_REFUSED: u8 = 3;
/// The PIN typed as the current one was not accepted.
pub const SL_ERR_NOT_CURRENT: u8 = 4;
/// The account is temporarily locked out after too many failed attempts.
pub const SL_ERR_LOCKOUT: u8 = 5;

/// Pure state machine for screen-lock PIN entry, confirmation, and zeroization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreenLockFlow {
    pub mode: ScreenLockMode,
    pub action: ScreenLockAction,
    pub buf: [u8; PIN_MAX_DIGITS],
    pub len: usize,
    pub pending: [u8; PIN_MAX_DIGITS],
    pub pending_len: usize,
    pub current: [u8; PIN_MAX_DIGITS],
    pub current_len: usize,
    pub error: u8,
    pub write: ScreenLockWrite,
}

impl ScreenLockFlow {
    pub const fn new() -> Self {
        Self {
            mode: ScreenLockMode::Idle,
            action: ScreenLockAction::Establish,
            buf: [0; PIN_MAX_DIGITS],
            len: 0,
            pending: [0; PIN_MAX_DIGITS],
            pending_len: 0,
            current: [0; PIN_MAX_DIGITS],
            current_len: 0,
            error: SL_ERR_NONE,
            write: ScreenLockWrite::Unattempted,
        }
    }

    pub fn open(&mut self) {
        self.wipe_all();
        self.mode = ScreenLockMode::Idle;
        self.action = ScreenLockAction::Establish;
        self.error = SL_ERR_NONE;
        self.write = ScreenLockWrite::Unattempted;
    }

    pub fn clear_buf_preserve_error(&mut self) {
        wipe_secret(&mut self.buf);
        self.len = 0;
    }

    pub fn wipe_all(&mut self) {
        wipe_secret(&mut self.buf);
        self.len = 0;
        wipe_secret(&mut self.pending);
        self.pending_len = 0;
        wipe_secret(&mut self.current);
        self.current_len = 0;
    }

    pub fn push(&mut self, digit: u8) {
        if self.len < PIN_MAX_DIGITS {
            self.buf[self.len] = digit;
            self.len += 1;
            self.error = SL_ERR_NONE;
        }
    }

    pub fn pop(&mut self) {
        if self.len > 0 {
            self.len -= 1;
            wipe_secret(&mut self.buf[self.len..]);
            self.error = SL_ERR_NONE;
        }
    }

    pub fn begin(&mut self, action: ScreenLockAction) {
        self.wipe_all();
        self.action = action;
        self.error = SL_ERR_NONE;
        self.mode = match action {
            ScreenLockAction::Establish => ScreenLockMode::EnterNew,
            ScreenLockAction::Change | ScreenLockAction::Remove => ScreenLockMode::EnterCurrent,
        };
    }

    pub fn cancel_step(&mut self) -> bool {
        if self.mode == ScreenLockMode::Idle {
            return false;
        }
        self.wipe_all();
        self.mode = ScreenLockMode::Idle;
        self.error = SL_ERR_NONE;
        true
    }

    /// Records the outcome of verifying the current PIN before moving to `EnterNew`.
    pub fn apply_current_verify_for_change(&mut self, ok: bool, lockout: bool) {
        if ok {
            let len = self.len;
            self.current = self.buf;
            self.current_len = len;
            self.clear_buf_preserve_error();
            self.error = SL_ERR_NONE;
            self.mode = ScreenLockMode::EnterNew;
        } else {
            self.write = ScreenLockWrite::Refused;
            self.error = if lockout { SL_ERR_LOCKOUT } else { SL_ERR_NOT_CURRENT };
            self.clear_buf_preserve_error();
        }
    }

    /// Records the outcome of `user_clear_credential`.
    pub fn apply_remove_result(&mut self, ok: bool, lockout: bool) {
        if ok {
            self.write = ScreenLockWrite::Removed;
            self.mode = ScreenLockMode::Idle;
            self.error = SL_ERR_NONE;
        } else {
            self.write = ScreenLockWrite::Refused;
            self.error = if lockout { SL_ERR_LOCKOUT } else { SL_ERR_NOT_CURRENT };
        }
        self.clear_buf_preserve_error();
    }

    /// Records the first new-PIN entry and advances to `ConfirmNew`.
    pub fn stage_new_pin(&mut self) {
        let len = self.len;
        self.pending = self.buf;
        self.pending_len = len;
        self.clear_buf_preserve_error();
        self.error = SL_ERR_NONE;
        self.mode = ScreenLockMode::ConfirmNew;
    }

    /// Checks whether `ConfirmNew` matches the staged `pending` PIN.
    /// On mismatch, preserves `SL_ERR_MISMATCH`, wipes `pending` and `buf`,
    /// and returns to `EnterNew`.
    pub fn check_confirm_matches(&mut self) -> bool {
        let len = self.len;
        let pending_len = self.pending_len;
        if len != pending_len || self.buf[..len] != self.pending[..pending_len] {
            self.error = SL_ERR_MISMATCH;
            wipe_secret(&mut self.pending);
            self.pending_len = 0;
            self.clear_buf_preserve_error();
            self.mode = ScreenLockMode::EnterNew;
            return false;
        }
        true
    }

    /// Records the outcome of `user_change_credential`.
    /// On refusal, returns cleanly to `Idle` instead of wedging in `ConfirmNew`.
    pub fn apply_change_result(&mut self, ok: bool) {
        if ok {
            self.write = match self.action {
                ScreenLockAction::Establish => ScreenLockWrite::Established,
                _ => ScreenLockWrite::Changed,
            };
            self.error = SL_ERR_NONE;
        } else {
            self.write = ScreenLockWrite::Refused;
            self.error = SL_ERR_REFUSED;
        }
        self.mode = ScreenLockMode::Idle;
        self.wipe_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The notice's sentences say what the code does, in the words it is allowed
    /// to use, and the percentage they quote is the level's own.
    ///
    /// WHY this is a test and not a review note: the caption is the only place on
    /// the device where this setting states its scope, and it is the WORDING, not
    /// the arithmetic, that can quietly become false. "Detail pages: 150%" was
    /// such a sentence: those pages carry a screen title and a rule that stay the
    /// platform's, and a button's label inside the very row that states the
    /// setting stays the platform's too, so the page as named was not 150% of
    /// anything. The pin is on the noun -- the caption names the rows, the notice
    /// quotes the level's percentage, and the sentence cannot grow back into a
    /// claim about a page, a screen or an application the rung does not draw.
    #[test]
    fn the_notice_names_the_rows_and_not_the_page() {
        const PREFIX: &[u8] = b"Detail page rows: ";
        assert_eq!(
            text_scale_notice(UserTextScale::Compact).caption,
            b"Detail page rows: 80%"
        );
        assert_eq!(
            text_scale_notice(UserTextScale::Normal).caption,
            b"Detail page rows: 100%"
        );
        assert_eq!(
            text_scale_notice(UserTextScale::Large).caption,
            b"Detail page rows: 125%"
        );
        assert_eq!(
            text_scale_notice(UserTextScale::ExtraLarge).caption,
            b"Detail page rows: 150%"
        );
        for level in 0..=3u8 {
            let notice = text_scale_notice(UserTextScale::from_u8(level));
            assert!(
                notice.caption.starts_with(PREFIX),
                "the notice's caption no longer names the rows the rung moves"
            );
            // The number in the sentence is the level's percentage, read back out
            // of the bytes rather than written down beside them.
            let tail = &notice.caption[PREFIX.len()..];
            let (percent_sign, digits) = tail.split_last().unwrap();
            assert_eq!(percent_sign, &b'%');
            let mut quoted = 0u32;
            for &d in digits {
                quoted = quoted * 10 + (d - b'0') as u32;
            }
            assert_eq!(
                quoted,
                UserTextScale::from_u8(level).percentage() as u32,
                "the caption quotes a percentage the ladder does not draw at that level"
            );
            assert_eq!(notice.scope, b"Not every screen follows this yet");
            // The scope line states a limit, and a limit it cannot measure may
            // not be dressed as a figure: this crate reads no other application's
            // renderer, so a percentage here -- "Everything else: 100%" was the
            // one -- is a claim about twelve binaries written in the thirteenth.
            assert!(
                !notice.scope.contains(&b'%'),
                "the scope line quotes a percentage the row cannot measure"
            );
            assert_eq!(notice.badge, b"APPLIED");
        }
    }

    /// The notice's own margins at the level that stresses them most.
    ///
    /// WHY the figures are recorded here and not only compared: a fit test passes
    /// whether a run has one pixel of room or three hundred, and only the written
    /// margin shows a future rung eating it. Measured at level 3 (extra large),
    /// in the caption rung, against the column the Font Scaling row actually
    /// gives -- the row's content width less the badge plate measured at the same
    /// level: the caption "Detail page rows: 150%" takes 283px of a 432px budget,
    /// and the scope line "Not every screen follows this yet" takes 419px of the
    /// 624px column. The gate below is the difference, not the fit.
    #[test]
    fn the_notice_leaves_the_row_room_at_the_largest_level() {
        let notice = text_scale_notice(UserTextScale::ExtraLarge);
        let caption_w = std::design::font::measure_user_scale(notice.caption, 1, 3);
        let budget = notice_caption_max_w(notice.badge, 3);
        assert!(
            caption_w + 96 <= budget,
            "the 150% caption has {}px of a {}px column left -- a sentence that \
             fits by less than two words is one edit away from being ellipsised",
            budget - caption_w,
            budget
        );
        let scope_w = std::design::font::measure_user_scale(notice.scope, 1, 3);
        assert!(
            scope_w + 96 <= NOTICE_INNER_W,
            "the scope line has {}px of the {}px column left",
            NOTICE_INNER_W - scope_w,
            NOTICE_INNER_W
        );
    }

    /// The Font Scaling notice still fits the boxes it is painted in, at every
    /// level -- including the one the row itself is drawn at when the person has
    /// chosen the largest setting.
    ///
    /// WHY this is a test and not a review note: the notice is the row's
    /// caption, so it is fitted with `fit_run` like any other run, and a
    /// caption that does not fit is ellipsised. "Detail page rows: 150%"
    /// arriving on the screen as "Detail page rows: 1..." is both unreadable
    /// and, in a sentence whose job is to state a scope, a broken claim -- the
    /// clipped text this app's rung history keeps producing. The budget is the
    /// caption's own: the row's content column less the badge plate measured
    /// at the same level.
    #[test]
    fn the_text_scale_notice_fits_the_row_that_states_it() {
        for level in 0..=3u8 {
            let notice = text_scale_notice(UserTextScale::from_u8(level));
            let caption_w = std::design::font::measure_user_scale(notice.caption, 1, level);
            let cap = notice_caption_max_w(notice.badge, level);
            assert!(
                caption_w <= cap,
                "the {}% notice's caption measures {}px and the row gives it {}px",
                UserTextScale::from_u8(level).percentage(),
                caption_w,
                cap
            );
            let scope_w = std::design::font::measure_user_scale(notice.scope, 1, level);
            assert!(
                scope_w <= NOTICE_INNER_W,
                "the {}% notice's scope line measures {}px in a {}px column",
                UserTextScale::from_u8(level).percentage(),
                scope_w,
                NOTICE_INNER_W
            );
            // The notice's own numbers are the level's, so the sentence cannot
            // disagree with the rung the page is drawing at.
            assert!(caption_w > 0 && scope_w > 0);
        }
        assert_eq!(UserTextScale::ExtraLarge.percentage(), 150);
        assert_eq!(UserTextScale::Compact.percentage(), 80);
    }

    /// A refused write is said out loud, in the row that holds the setting.
    ///
    /// WHY this is a test and not a review note: the rung is published to this
    /// session whatever the store says, so the only place a person can learn
    /// that their choice will not survive a reboot is the row's own badge and
    /// scope line. A badge that still read "APPLIED" over a refused write
    /// would be the app claiming a persistence the device refused.
    #[test]
    fn a_refused_text_scale_write_is_said_in_the_row() {
        for level in 0..=3u8 {
            let scale = UserTextScale::from_u8(level);
            let stored = text_scale_notice_for(scale, TextScaleWrite::Stored);
            let refused = text_scale_notice_for(scale, TextScaleWrite::Refused);
            // The caption names the rung either way: the rows really are drawn
            // at it in this session.
            assert_eq!(stored.caption, refused.caption);
            // The badge stops claiming a persistence that did not happen.
            assert_eq!(stored.badge, b"APPLIED");
            assert_eq!(refused.badge, b"NOT SAVED");
            // The scope line says what a refused write means.
            assert_eq!(refused.scope, b"The store refused it; session only");
            assert_ne!(stored.scope, refused.scope);
        }
    }

    /// The refused-write notice still fits the boxes it is painted in.
    ///
    /// WHY this matters here too: the badge plate is measured from the badge
    /// and the scope line is measured from the column, so a longer badge takes
    /// room from the caption and a longer scope takes room from the row.
    #[test]
    fn the_refused_text_scale_notice_fits_the_row() {
        for level in 0..=3u8 {
            let notice = text_scale_notice_for(UserTextScale::from_u8(level), TextScaleWrite::Refused);
            let caption_w = std::design::font::measure_user_scale(notice.caption, 1, level);
            let cap = notice_caption_max_w(notice.badge, level);
            assert!(
                caption_w <= cap,
                "the refused notice's caption measures {}px and the row gives it {}px",
                caption_w,
                cap
            );
            let scope_w = std::design::font::measure_user_scale(notice.scope, 1, level);
            assert!(
                scope_w <= NOTICE_INNER_W,
                "the refused notice's scope line measures {}px in a {}px column",
                scope_w,
                NOTICE_INNER_W
            );
        }
    }

    /// A refused write is reported for what it was.
    ///
    /// WHY this is a test and not a review note: "storage full" is a claim
    /// about room, and a caller that believes it goes looking for room that
    /// exists and retries a write the device has already refused.
    #[test]
    fn a_refused_settings_write_is_not_reported_as_storage_full() {
        assert_eq!(
            write_refusal_status(std::content::ERR_PERMISSION_DENIED),
            std::appmcp::APPMCP_STATUS_PERMISSION_DENIED
        );
        assert_eq!(
            write_refusal_status(std::content::ERR_INVALID_ARGUMENTS),
            std::appmcp::APPMCP_STATUS_INVALID_ARGUMENTS
        );
        // The settings store's own refusal is not a permission failure and not
        // a full store: the device said no, and that is what the caller hears.
        assert_eq!(
            write_refusal_status(-12),
            std::appmcp::APPMCP_STATUS_UNAVAILABLE
        );
        assert_ne!(
            write_refusal_status(-12),
            std::appmcp::APPMCP_STATUS_STORAGE_FULL
        );
    }

    #[test]
    fn test_sections() {
        assert_eq!(Section::from_index(0), Some(Section::Device));
        assert_eq!(Section::from_index(4), Some(Section::Power));
        assert_eq!(Section::from_index(6), Some(Section::System));
        assert_eq!(Section::from_index(7), None);

        // WHY the short title is asserted here: the landing grid calls the
        // section "Security" and the detail screen calls it
        // "Security & Privacy", and both are the same surface.
        assert_eq!(Section::Device.short_title(), b"Device");
        assert_eq!(Section::Security.short_title(), b"Security");
        assert_eq!(Section::Security.title(), b"Security & Privacy");
    }

    #[test]
    fn test_power_profiles() {
        assert_eq!(PowerProfile::PowerSaver.syscall_id(), 0);
        assert_eq!(PowerProfile::Balanced.syscall_id(), 1);
        assert_eq!(PowerProfile::Performance.syscall_id(), 2);
    }

    #[test]
    fn test_wallpaper_target() {
        assert_eq!(WallpaperTarget::from_index(0), WallpaperTarget::Home);
        assert_eq!(WallpaperTarget::from_index(1), WallpaperTarget::Lock);
        assert_eq!(WallpaperTarget::from_index(2), WallpaperTarget::Both);
        assert_eq!(WallpaperTarget::Home.label(), b"Home");
    }

    #[test]
    fn test_theme_mode() {
        assert_eq!(ThemeMode::Default.as_str(), "interos-default");
        assert_eq!(ThemeMode::Dark.as_str(), "interos-dark");
        assert_eq!(ThemeMode::from_str("interos-default"), Some(ThemeMode::Default));
        assert_eq!(ThemeMode::from_str("interos-dark"), Some(ThemeMode::Dark));
        assert_eq!(ThemeMode::from_str("unknown"), None);
    }

    #[test]
    fn test_display_brightness_clamping() {
        assert_eq!(DisplayBrightness::new(0).percent(), 10);
        assert_eq!(DisplayBrightness::new(75).percent(), 75);
        assert_eq!(DisplayBrightness::new(120).percent(), 100);
    }

    #[test]
    fn test_pin_buffer_operations() {
        let mut pin = PinBuffer::EMPTY;
        assert!(pin.is_empty());
        assert!(!pin.is_valid_length());

        pin.push(1);
        pin.push(2);
        pin.push(3);
        assert_eq!(pin.len(), 3);
        assert!(!pin.is_valid_length()); // needs >= 4

        pin.push(4);
        assert_eq!(pin.len(), 4);
        assert!(pin.is_valid_length());
        assert_eq!(pin.as_slice(), &[1, 2, 3, 4]);

        assert_eq!(pin.pop(), Some(4));
        assert_eq!(pin.len(), 3);

        pin.reset();
        assert_eq!(pin.len(), 0);
        assert!(pin.is_empty());
    }

    #[test]
    fn test_app_permissions_and_revocation() {
        let mut app = AppPermissionState::new(b"org.interos.camera", PERM_CAMERA | PERM_VFS_WRITE);
        assert_eq!(&app.app_name[..app.app_name_len], b"org.interos.camera");
        assert!(app.is_allowed(PERM_CAMERA));
        assert!(app.is_allowed(PERM_VFS_WRITE));
        assert!(!app.is_allowed(PERM_LOCATION));

        // Dynamically revoke camera permission
        app.revoke(PERM_CAMERA);
        assert!(!app.is_allowed(PERM_CAMERA));
        assert!(app.is_allowed(PERM_VFS_WRITE));
        assert_eq!(app.effective_mask(), PERM_VFS_WRITE);

        // Restore camera permission
        app.restore(PERM_CAMERA);
        assert!(app.is_allowed(PERM_CAMERA));
        assert_eq!(app.effective_mask(), PERM_CAMERA | PERM_VFS_WRITE);
    }

    #[test]
    fn test_network_interface_record() {
        let mut iface = NetworkInterfaceRecord::EMPTY;
        assert_eq!(iface.is_up, false);
        assert_eq!(iface.mtu, 1500);

        iface.name[..4].copy_from_slice(b"eth0");
        iface.name_len = 4;
        iface.ip_addr = [10, 0, 2, 15];
        iface.is_up = true;

        assert_eq!(&iface.name[..iface.name_len], b"eth0");
        assert_eq!(iface.ip_addr, [10, 0, 2, 15]);
        assert!(iface.is_up);
    }

    #[test]
    fn test_sensor_payload_present() {
        let payload = br#"{"present":true,"orientation":"Portrait","accel":980,"lux":450,"near":false}"#;
        let t = parse_sensor_payload(payload);
        assert!(t.is_present);
        assert_eq!(t.lux, 450);
        assert_eq!(t.accel_y, 980);
        assert_eq!(t.is_near, false);
        assert_eq!(&t.orientation[..t.orientation_len], b"Portrait");
    }

    #[test]
    fn test_sensor_payload_unbound() {
        let payload = br#"{"present":false,"status":"NOT_IMPLEMENTED","error":"No physical IMU or ambient sensor detected"}"#;
        let t = parse_sensor_payload(payload);
        assert!(!t.is_present);
        assert_eq!(&t.error_msg[..t.error_msg_len], b"No physical IMU or ambient sensor detected");
        assert_eq!(&t.status[..t.status_len], b"NOT_IMPLEMENTED");
    }

    #[test]
    fn test_sensor_payload_carries_no_gyroscope_axis() {
        // The kernel's `sys_sensor_read` serialises orientation, accel, lux
        // and near - and no angular rate of any kind. Nothing this app can
        // decode may be presented as a gyroscope reading.
        let payload: &[u8] = br#"{"present":true,"orientation":"Portrait","accel":980,"lux":450,"near":false}"#;
        let t = parse_sensor_payload(payload);
        assert!(t.is_present);
        for axis in [&b"gyro"[..], &b"yaw"[..], &b"pitch"[..], &b"roll"[..]] {
            assert!(
                !payload.windows(axis.len()).any(|w| w == axis),
                "the platform's sensor payload must not carry a gyroscope axis"
            );
        }
    }

    #[test]
    fn test_thermal_zones_are_decoded_not_guessed() {
        let payload = br#"{"present":true,"cpu":42,"gpu":39,"battery":31,"modem":28,"charging":30,"state":"Normal","throttling":false}"#;
        let t = parse_thermal_payload(payload).expect("thermal payload decodes");
        assert!(t.present);
        assert_eq!(t.cpu_c, 42);
        assert_eq!(t.gpu_c, 39);
        assert_eq!(t.battery_c, 31);
        assert_eq!(t.modem_c, 28);
        assert_eq!(t.charging_c, 30);
        assert_eq!(&t.state[..t.state_len], b"Normal");
        assert!(!t.throttling);
    }

    #[test]
    fn test_thermal_throttling_flag_is_the_kernels_own() {
        let payload = br#"{"present":true,"cpu":70,"gpu":68,"battery":60,"modem":55,"charging":58,"state":"Throttled","throttling":true}"#;
        let t = parse_thermal_payload(payload).expect("thermal payload decodes");
        assert!(t.throttling);
        assert_eq!(&t.state[..t.state_len], b"Throttled");
    }

    #[test]
    fn test_thermal_absent_payload_carries_no_zone_numbers() {
        let payload = br#"{"present":false}"#;
        let t = parse_thermal_payload(payload).expect("absent payload still decodes");
        assert!(!t.present);
        assert_eq!(t.cpu_c, 0);
        assert_eq!(t.state_len, 0);
    }

    #[test]
    fn test_thermal_malformed_payload_is_rejected() {
        assert!(parse_thermal_payload(br#"{"present":true,"cpu":42}"#).is_none());
        assert!(parse_thermal_payload(br#"{"cpu":42}"#).is_none());
    }

    #[test]
    fn test_battery_reading_is_decoded_field_by_field() {
        let payload = br#"{"present":true,"telemetry_valid":true,"voltage_mv":4046,"soc":78,"capacity":3150,"charging":"Discharging","temp":25,"governor":"Balanced","mhz":1000}"#;
        let b = parse_battery_payload(payload).expect("battery payload decodes");
        assert!(b.present);
        assert!(b.telemetry_valid);
        assert_eq!(b.voltage_mv, 4046);
        assert_eq!(b.soc, 78);
        assert_eq!(b.capacity_mah, 3150);
        assert_eq!(&b.charging[..b.charging_len], b"Discharging");
        assert_eq!(b.temp_c, 25);
    }

    #[test]
    fn test_battery_absent_payload_is_not_a_zero_percent_reading() {
        let payload = br#"{"present":false,"telemetry_valid":false,"voltage_mv":0,"soc":0,"capacity":0,"charging":"Disconnected","temp":0,"governor":"Balanced","mhz":1000}"#;
        let b = parse_battery_payload(payload).expect("absent payload still decodes");
        assert!(!b.present);
        assert!(!b.telemetry_valid);
        // The zeros are the platform's absence, so a card must not present
        // them as a measurement.
        assert_eq!(b.soc, 0);
        assert_eq!(&b.charging[..b.charging_len], b"Disconnected");
    }

    #[test]
    fn test_platform_status_names_are_the_kernels_own() {
        assert_eq!(syscall_status_name(-1), b"PermissionDenied");
        assert_eq!(syscall_status_name(-2), b"InvalidSlot");
        assert_eq!(syscall_status_name(-3), b"InvalidArguments");
        assert_eq!(syscall_status_name(-12), b"DeviceError");
    }

    #[test]
    fn test_hardware_availability_is_decoded_from_the_kernels_codes() {
        assert_eq!(
            parse_hardware_availability(0),
            HardwareAvailability::Available
        );
        assert_eq!(
            parse_hardware_availability(1),
            HardwareAvailability::Emulated
        );
        assert_eq!(
            parse_hardware_availability(2),
            HardwareAvailability::Unavailable
        );
        assert_eq!(
            parse_hardware_availability(-1),
            HardwareAvailability::Unknown
        );
    }

    // -----------------------------------------------------------------------
    // The Display row, the vitality orb, the document handlers and the
    // scroll model.
    // -----------------------------------------------------------------------

    #[test]
    fn test_the_display_row_reports_the_platforms_scanout_and_says_the_rate_is_unreported() {
        let mut out = [0u8; 72];
        let n = display_caption(&mut out, true);
        let caption = core::str::from_utf8(&out[..n]).expect("the caption is text");
        // The scanout is the platform's own constant, not this app's surface.
        assert!(caption.starts_with("Scanout 720x1440"), "{}", caption);
        // And the refresh rate is named as unreported rather than invented.
        assert!(caption.contains("refresh rate not reported"), "{}", caption);
        // The old caption claimed a mode the app had never been told.
        assert!(!caption.contains("60Hz"), "{}", caption);
        assert!(!caption.contains("FrameBuffer"), "{}", caption);
    }

    #[test]
    fn test_the_display_row_says_so_when_the_platform_did_not_report_a_display() {
        let mut out = [0u8; 72];
        let n = display_caption(&mut out, false);
        let caption = core::str::from_utf8(&out[..n]).expect("the caption is text");
        assert_eq!(caption, "Display not reported by the platform");
    }

    #[test]
    fn test_the_amber_orb_is_its_own_colour_and_not_the_sapphire_pair() {
        let amber = OrbState::Amber.colors();
        let sapphire = OrbState::Sapphire.colors();
        // WHY both halves matter: the state used to return the sapphire pair
        // outright, so a constrained device was painted in the healthy blue.
        assert_ne!(amber, sapphire);
        assert_ne!(amber.0, sapphire.0);
        assert_ne!(amber.1, sapphire.1);
        // And the amber pair is the platform's own caution colour, not a
        // colour the app made up.
        assert_eq!(amber.1, theme::THEME.warning);
    }

    #[test]
    fn test_every_orb_state_has_its_own_pair() {
        let states = [
            OrbState::Sapphire,
            OrbState::Emerald,
            OrbState::Ultraviolet,
            OrbState::Amber,
        ];
        for i in 0..states.len() {
            for j in (i + 1)..states.len() {
                assert_ne!(
                    states[i].colors(),
                    states[j].colors(),
                    "two orb states share a colour pair"
                );
            }
        }
    }

    #[test]
    fn test_the_handler_caption_names_the_apps_the_platform_declared() {
        let mut out = [0u8; 96];
        let n = handler_caption(&mut out, true, &[b"org.interos.gallery", b"org.interos.photos"]);
        let caption = core::str::from_utf8(&out[..n]).expect("the caption is text");
        assert_eq!(caption, "handled by org.interos.gallery, org.interos.photos");
    }

    #[test]
    fn test_the_handler_caption_says_when_nothing_declares_a_handler() {
        let mut out = [0u8; 96];
        let n = handler_caption(&mut out, true, &[]);
        let caption = core::str::from_utf8(&out[..n]).expect("the caption is text");
        assert_eq!(caption, "no installed app declares a handler");
    }

    #[test]
    fn test_the_handler_caption_says_when_the_slot_holds_no_document() {
        let mut out = [0u8; 96];
        let n = handler_caption(&mut out, false, &[]);
        let caption = core::str::from_utf8(&out[..n]).expect("the caption is text");
        assert_eq!(caption, "No document in this slot");
    }

    #[test]
    fn test_a_stacked_rows_rect_agrees_with_the_stack_height() {
        let heights = [120usize, 120, 96];
        let top = 128usize;
        let gap = 16usize;
        // The first row starts at the top of the stack.
        assert_eq!(stacked_row_rect(top, gap, 0, |r| heights[r]), (128, 120));
        // The second starts one row and one gap lower.
        assert_eq!(stacked_row_rect(top, gap, 1, |r| heights[r]), (264, 120));
        assert_eq!(stacked_row_rect(top, gap, 2, |r| heights[r]), (400, 96));
        // And the whole stack's height is the rows plus the gaps between them.
        assert_eq!(stacked_height(3, gap, |r| heights[r]), 120 + 120 + 96 + 2 * 16);
    }

    #[test]
    fn test_a_page_longer_than_its_viewport_can_be_scrolled_and_a_short_one_cannot() {
        let mut scroll = interos_std::design::scroll::ScrollState::new(1000, 400, 0);
        assert_eq!(scroll.max_offset(), 600);
        // A drag moves the offset and the model clamps it at both ends.
        scroll.apply_drag(-250);
        assert_eq!(scroll.offset, 250);
        scroll.apply_drag(-5000);
        assert_eq!(scroll.offset, 600);
        scroll.apply_drag(5000);
        assert_eq!(scroll.offset, 0);
        // A page that fits has nothing to scroll.
        let short = interos_std::design::scroll::ScrollState::new(300, 400, 0);
        assert_eq!(short.max_offset(), 0);
    }

    // -----------------------------------------------------------------------
    // Consumer language and the landing's title band.
    // -----------------------------------------------------------------------

    /// The words a regular user is shown instead of the machine's own names.
    const INTERNAL_WORDS: [&str; 11] = [
        "VFS", "DVFS", "Keystore", "keystore", "Governor", "governor", "Flight", "flight",
        "partition", "Ring 3", "syscall",
    ];

    /// The landing's seven cards are the first screen a user reaches, and they
    /// advertised internals -- "flight mode", "VFS partitions", "DVFS governor",
    /// "Keystore probe" -- none of which is a word on a phone. The radio switch
    /// is called "Airplane mode", which is what the launcher's shade already
    /// calls it and what the platform's own search keywords expect.
    #[test]
    fn the_landing_cards_name_their_sections_in_ordinary_words() {
        let main = include_str!("main.rs");
        let start = main
            .find("fn category(")
            .expect("the landing's categories are still authored in one table");
        let rest = &main[start..];
        let end = rest
            .find("\n/// Bounding rectangle")
            .expect("the category table ends where the card rectangles begin");
        let table = &rest[..end];

        assert!(
            table.contains("Airplane mode"),
            "the Network card does not name the radio switch the way the platform's own shade does"
        );

        for internal in INTERNAL_WORDS {
            assert!(
                !table.contains(internal),
                "the landing card table still speaks of {internal:?}"
            );
        }
    }

    /// The detail pages a user opens from those cards may report a reading the
    /// kernel handed over, but they may not name the mechanism: no partition
    /// table, no governor, no keystore probe, no privilege ring.
    #[test]
    fn the_consumer_detail_rows_do_not_speak_like_a_kernel_log() {
        let main = include_str!("main.rs");
        let start = main
            .find("fn row_pixel(")
            .expect("the detail rows are still drawn by one function");
        let rest = &main[start..];
        let end = rest
            .find("\nfn detail_pixel")
            .expect("the detail rows end where the page begins");
        let body = &rest[..end];

        // WHY the sweep walks `b"..."` literals and not the text of the
        // function: the comments here argue with the kernel in the kernel's own
        // vocabulary on purpose, and a user never reads a comment. A string
        // only fails this contract when it can reach the screen.
        let bytes = body.as_bytes();
        let mut i = 0usize;
        while i + 2 < bytes.len() {
            if bytes[i] == b'b' && bytes[i + 1] == b'"' {
                let mut j = i + 2;
                while j < bytes.len() && bytes[j] != b'"' {
                    j += 1;
                }
                let run = &body[i + 2..j];
                for internal in INTERNAL_WORDS {
                    assert!(
                        !run.contains(internal),
                        "a consumer detail row paints {run:?}, which names {internal:?}"
                    );
                }
                i = j + 1;
            } else {
                i += 1;
            }
        }
    }

    /// The screen title and the vitality orb used to be two numbers written
    /// next to each other -- the orb's halo radius and a remembered row 264 --
    /// with nothing tying them, and the orb's branch was tried first, so on any
    /// row the two bands shared the orb painted over the title's caps.
    ///
    /// WHY the three checks: the title's row has to come from the orb's own
    /// extent (so moving the orb moves the title with it), the build has to
    /// refuse a band that overlaps (so the derivation cannot be undone by a
    /// larger halo), and the title's run has to be tried before the orb's (so
    /// the title, not the decoration, wins whatever row they meet on).
    #[test]
    fn the_landing_title_owns_a_band_the_orb_cannot_paint_over() {
        let main = include_str!("main.rs");

        let start = main
            .find("const IDENTITY_TITLE_Y")
            .expect("the landing still places its title by a named row");
        let line_end = main[start..]
            .find('\n')
            .expect("the constant ends at its line");
        let line = &main[start..start + line_end];
        assert!(
            line.contains("ORB_CY") && line.contains("HALO_R"),
            "the title's row is a remembered number again: {line}"
        );

        assert!(
            main.contains("assert!(ORB_CY + HALO_R <= IDENTITY_TITLE_Y"),
            "nothing at compile time holds the orb's halo out of the title's band"
        );

        let lstart = main
            .find("fn landing_pixel(")
            .expect("the landing is still drawn by one function");
        let lrest = &main[lstart..];
        let lend = lrest
            .find("\n// ----")
            .expect("the landing painter ends at the next section");
        let body = &lrest[..lend];
        let title = body
            .find("IDENTITY_TITLE_Y")
            .expect("the title is still inked on the landing");
        let orb = body
            .find("vitality_orb_pixel(")
            .expect("the orb is still inked on the landing");
        assert!(
            title < orb,
            "the orb is still consulted before the title, so it paints over it"
        );
    }

    #[test]
    fn system_update_unavailable_is_honest_and_never_fakes_progress() {
        let mut st = SystemUpdateState::new_unavailable();
        assert!(!st.service_available);
        assert_eq!(st.phase, UpdatePhase::Unavailable);
        assert_eq!(st.active_slot, UpdateSlot::Unknown);
        assert_eq!(st.progress_pct, 0);
        assert!(!st.can_install());
        assert!(st.can_check());
        let (badge, tone) = st.status_badge();
        assert_eq!(badge, b"UNAVAILABLE");
        assert_eq!(tone, UpdateBadgeTone::Neutral);

        st.apply_ota_settings(None, None, None, None, None, None, Some(b"75"), None, None);
        assert_eq!(st.phase, UpdatePhase::Unavailable);
        assert_eq!(st.progress_pct, 0);
    }

    #[test]
    fn system_update_parses_active_slot_version_and_real_progress() {
        let mut st = SystemUpdateState::new_unavailable();
        st.apply_ota_settings(
            Some(b"applying"),
            Some(b"1"),
            Some(b"A"),
            Some(b"B"),
            Some(b"2"),
            None,
            Some(b"64"),
            None,
            Some(b"none"),
        );
        assert!(st.service_available);
        assert_eq!(st.phase, UpdatePhase::Updating);
        assert_eq!(st.active_slot, UpdateSlot::SlotA);
        assert_eq!(st.pending_slot, UpdateSlot::SlotB);
        assert_eq!(st.current_version_bytes(), b"1");
        assert_eq!(st.target_version_bytes(), b"2");
        assert_eq!(st.progress_pct, 64);
        assert!(!st.can_check());
        assert!(!st.can_install());

        let mut line = [0u8; 64];
        let n = st.format_progress_line(&mut line);
        assert_eq!(&line[..n], b"Installing 2 (64%)");

        let mut vs = [0u8; 64];
        let vn = st.format_version_and_slot(&mut vs);
        assert_eq!(&vs[..vn], b"1 | Active: Slot A");
    }

    #[test]
    fn system_update_handles_success_failure_and_rollback_states() {
        let mut st = SystemUpdateState::new_unavailable();
        st.apply_ota_settings(
            Some(b"succeeded"),
            Some(b"1"),
            Some(b"A"),
            Some(b"B"),
            Some(b"2"),
            Some(b"2"),
            Some(b"100"),
            None,
            Some(b"confirmed"),
        );
        assert_eq!(st.phase, UpdatePhase::Success);
        assert_eq!(st.installed_version_bytes(), b"2");
        assert_eq!(st.progress_pct, 100);
        assert!(st.reboot_required);
        assert_eq!(st.rollback_state, RollbackState::Confirmed);
        assert_eq!(st.status_badge(), (b"INSTALLED".as_slice(), UpdateBadgeTone::Success));

        st.apply_ota_settings(
            Some(b"failed"),
            Some(b"1"),
            Some(b"A"),
            Some(b""),
            Some(b"2"),
            Some(b"0"),
            Some(b"0"),
            Some(b"Signature verification failed"),
            Some(b"none"),
        );
        assert_eq!(st.phase, UpdatePhase::Failed);
        assert_eq!(st.reason_bytes(), b"Signature verification failed");
        assert_eq!(st.status_badge(), (b"FAILED".as_slice(), UpdateBadgeTone::Error));

        st.apply_ota_settings(
            Some(b"rolled_back"),
            Some(b"1"),
            Some(b"B"),
            Some(b""),
            None,
            None,
            None,
            Some(b"Trial boot attempts exhausted"),
            Some(b"rolled_back"),
        );
        assert_eq!(st.phase, UpdatePhase::Rollback);
        assert_eq!(st.active_slot, UpdateSlot::SlotB);
        assert_eq!(st.rollback_state, RollbackState::RolledBack);
        assert_eq!(st.reason_bytes(), b"Trial boot attempts exhausted");
        assert_eq!(st.status_badge(), (b"ROLLED BACK".as_slice(), UpdateBadgeTone::Warning));
    }

    #[test]
    fn system_update_parses_testing_attempts_and_clamps_progress() {
        let mut st = SystemUpdateState::new_unavailable();
        st.apply_ota_settings(
            Some(b"idle"),
            Some(b"3"),
            Some(b"B"),
            None,
            None,
            None,
            None,
            None,
            Some(b"testing:2"),
        );
        assert_eq!(st.rollback_state, RollbackState::Testing(2));
        assert!(st.trial_unconfirmed);

        st.apply_ota_settings(
            Some(b"applying"),
            Some(b"3"),
            Some(b"B"),
            Some(b"A"),
            Some(b"4"),
            None,
            Some(b"140"),
            None,
            None,
        );
        assert_eq!(st.progress_pct, 100);
    }

    #[test]
    fn update_slot_parses_all_canonical_and_unknown_forms() {
        assert_eq!(UpdateSlot::from_bytes(b"A"), UpdateSlot::SlotA);
        assert_eq!(UpdateSlot::from_bytes(b" slot_a "), UpdateSlot::SlotA);
        assert_eq!(UpdateSlot::from_bytes(b"SlotA"), UpdateSlot::SlotA);
        assert_eq!(UpdateSlot::from_bytes(b"0"), UpdateSlot::SlotA);
        assert_eq!(UpdateSlot::from_bytes(b"B"), UpdateSlot::SlotB);
        assert_eq!(UpdateSlot::from_bytes(b"slot_b\n"), UpdateSlot::SlotB);
        assert_eq!(UpdateSlot::from_bytes(b"SlotB"), UpdateSlot::SlotB);
        assert_eq!(UpdateSlot::from_bytes(b"1"), UpdateSlot::SlotB);
        assert_eq!(UpdateSlot::from_bytes(b""), UpdateSlot::Unknown);
        assert_eq!(UpdateSlot::from_bytes(b"slot_c"), UpdateSlot::Unknown);
        assert_eq!(UpdateSlot::SlotA.label(), b"Slot A");
        assert_eq!(UpdateSlot::SlotB.label(), b"Slot B");
        assert_eq!(UpdateSlot::Unknown.label(), b"Unknown");
    }

    #[test]
    fn system_update_state_transitions_and_action_guards() {
        let mut st = SystemUpdateState::new_unavailable();
        assert!(!st.can_install());
        assert!(!st.can_confirm_trial());
        assert!(!st.can_rollback());

        // Idle -> Checking -> Available -> Updating -> Success
        st.apply_ota_settings(
            Some(b"idle"),
            Some(b"1"),
            Some(b"A"),
            None,
            None,
            None,
            None,
            None,
            Some(b"confirmed"),
        );
        assert_eq!(st.phase, UpdatePhase::Idle);
        assert!(st.can_check());
        assert!(!st.can_install());
        assert!(!st.can_confirm_trial());
        assert!(!st.can_rollback());

        st.apply_ota_settings(
            Some(b"checking"),
            Some(b"1"),
            Some(b"A"),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        assert_eq!(st.phase, UpdatePhase::Checking);
        assert!(!st.can_check());
        assert!(!st.can_install());
        assert!(!st.can_rollback());

        st.apply_ota_settings(
            Some(b"available"),
            Some(b"1"),
            Some(b"A"),
            Some(b"B"),
            Some(b"2"),
            None,
            None,
            None,
            None,
        );
        assert_eq!(st.phase, UpdatePhase::Available);
        assert!(st.can_check());
        assert!(st.can_install());
        assert!(!st.can_rollback());

        st.apply_ota_settings(
            Some(b"succeeded"),
            Some(b"1"),
            Some(b"A"),
            Some(b"B"),
            Some(b"2"),
            Some(b"2"),
            Some(b"100"),
            None,
            Some(b"none"),
        );
        assert_eq!(st.phase, UpdatePhase::Success);
        assert!(st.reboot_required);
        assert!(st.can_rollback());

        let mut summary = [0u8; 64];
        let sn = st.format_slot_summary(&mut summary);
        assert_eq!(&summary[..sn], b"Staged in Slot B (restart to switch)");

        // Transitioning back to unavailable resets reboot_required and blocks mutations.
        st.apply_ota_settings(None, None, None, None, None, None, None, None, None);
        assert_eq!(st.phase, UpdatePhase::Unavailable);
        assert!(!st.reboot_required);
        assert!(!st.can_rollback());
        assert!(!st.can_confirm_trial());
    }

    #[test]
    fn system_update_reports_not_implemented_and_capability_refusal_honestly() {
        let mut st = SystemUpdateState::new_unavailable();
        st.apply_ota_settings(
            Some(b"unavailable"),
            Some(b"1"),
            Some(b"A"),
            None,
            None,
            None,
            None,
            Some(b"NOT IMPLEMENTED: Ring-3 OTA block-write syscall unavailable"),
            None,
        );
        assert!(!st.service_available);
        assert_eq!(st.phase, UpdatePhase::Unavailable);
        assert!(st.is_not_implemented());
        assert_eq!(
            st.status_badge(),
            (b"NOT IMPLEMENTED".as_slice(), UpdateBadgeTone::Neutral)
        );
        assert!(!st.can_install());
        assert!(!st.can_confirm_trial());
        assert!(!st.can_rollback());

        let mut summary = [0u8; 64];
        let sn = st.format_slot_summary(&mut summary);
        assert_eq!(&summary[..sn], b"Backend OTA syscall not implemented");

        // Capability denial during trial confirmation keeps trial_unconfirmed honest.
        st.apply_ota_settings(
            Some(b"failed"),
            Some(b"2"),
            Some(b"B"),
            None,
            None,
            None,
            None,
            Some(b"capability denied: OTA_MANAGEMENT"),
            Some(b"testing:2"),
        );
        assert!(st.service_available);
        assert_eq!(st.phase, UpdatePhase::Failed);
        assert!(st.trial_unconfirmed);
        assert!(st.can_confirm_trial());
        assert!(st.can_rollback());
        assert_eq!(
            st.reason_bytes(),
            b"capability denied: OTA_MANAGEMENT"
        );
        let sn = st.format_slot_summary(&mut summary);
        assert_eq!(&summary[..sn], b"Trial boot unconfirmed (attempts left: 2)");
    }

    fn build_companion_wire(status: u32, payload: &[u8]) -> ([u8; 64], usize) {
        let hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let mut raw = [0u8; 64];
        raw[0..4].copy_from_slice(&status.to_le_bytes());
        raw[4..8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        raw[16..24].copy_from_slice(&(hdr_len as u64).to_le_bytes());
        let n = payload.len().min(raw.len() - hdr_len);
        raw[hdr_len..hdr_len + n].copy_from_slice(&payload[..n]);
        (raw, hdr_len + n)
    }

    #[test]
    fn companion_response_rejects_non_zero_status_and_untrusted_sender() {
        let (locked_raw, len) = build_companion_wire(4, b"DEVICE_LOCKED");
        assert_eq!(
            decode_companion_response(
                std::ai::SERVICE_AGENT_TASK_ID,
                std::ai::MSG_TYPE_COMPANION_QUERY,
                &locked_raw[..len],
                64,
            ),
            Some(CompanionStatus::Refused { locked: true })
        );

        let (unauth_raw, ulen) = build_companion_wire(3, b"UNAUTHORIZED_CALLER");
        assert_eq!(
            decode_companion_response(
                std::ai::SERVICE_AGENT_TASK_ID,
                std::ai::MSG_TYPE_COMPANION_QUERY,
                &unauth_raw[..ulen],
                64,
            ),
            Some(CompanionStatus::Refused { locked: false })
        );

        // Wrong sender or message type is ignored.
        assert_eq!(
            decode_companion_response(
                1234,
                std::ai::MSG_TYPE_COMPANION_QUERY,
                &unauth_raw[..ulen],
                64,
            ),
            None
        );
        assert_eq!(
            decode_companion_response(
                std::ai::SERVICE_AGENT_TASK_ID,
                std::ai::MSG_TYPE_SEARCH,
                &unauth_raw[..ulen],
                64,
            ),
            None
        );

        // Out-of-range learning mode byte fails closed.
        let (bad_mode, blen) = build_companion_wire(std::ai::STATUS_SUCCESS, &[9u8]);
        assert_eq!(
            decode_companion_response(
                std::ai::SERVICE_AGENT_TASK_ID,
                std::ai::MSG_TYPE_COMPANION_QUERY,
                &bad_mode[..blen],
                64,
            ),
            None
        );
    }

    #[test]
    fn companion_response_decodes_query_state_and_mode_ack() {
        let mut query_payload = [0u8; 15];
        query_payload[0] = 2; // Adaptive
        query_payload[1] = 1; // private_session
        query_payload[2] = 0; // not locked
        query_payload[11..15].copy_from_slice(&(64u32 * 1024).to_le_bytes());

        let (raw, len) = build_companion_wire(std::ai::STATUS_SUCCESS, &query_payload);
        let st = decode_companion_response(
            std::ai::SERVICE_AGENT_TASK_ID,
            std::ai::MSG_TYPE_COMPANION_QUERY,
            &raw[..len],
            0,
        )
        .expect("valid query response");
        assert_eq!(
            st,
            CompanionStatus::Reported {
                mode: 2,
                budget_kb: 64,
                locked: false,
                private_session: true,
            }
        );
        assert_eq!(companion_next_mode(st), 3);

        // 1-byte mode-set ACK preserves previously reported budget.
        let (ack_raw, alen) = build_companion_wire(std::ai::STATUS_SUCCESS, &[3u8]);
        let ack = decode_companion_response(
            std::ai::SERVICE_AGENT_TASK_ID,
            std::ai::MSG_TYPE_COMPANION_QUERY,
            &ack_raw[..alen],
            64,
        )
        .expect("valid mode ACK");
        assert_eq!(
            ack,
            CompanionStatus::Reported {
                mode: 3,
                budget_kb: 64,
                locked: false,
                private_session: false,
            }
        );
        assert_eq!(companion_next_mode(ack), 0);
        assert_eq!(companion_next_mode(CompanionStatus::Unknown), 1);
    }

    #[test]
    fn screen_lock_flow_preserves_errors_wipes_secrets_and_never_wedges() {
        let mut flow = ScreenLockFlow::new();
        flow.open();
        flow.begin(ScreenLockAction::Remove);
        for d in *b"1234" {
            flow.push(d);
        }
        flow.pop();
        // Pop must wipe the removed byte.
        assert_eq!(flow.len, 3);
        assert_eq!(flow.buf[3], 0);
        flow.push(b'9');
        flow.apply_remove_result(false, false);
        assert_eq!(flow.mode, ScreenLockMode::EnterCurrent);
        assert_eq!(flow.error, SL_ERR_NOT_CURRENT);
        assert_eq!(flow.write, ScreenLockWrite::Refused);
        assert_eq!(flow.buf, [0u8; 8]);

        flow.apply_remove_result(false, true);
        assert_eq!(flow.error, SL_ERR_LOCKOUT);

        // Change flow: wrong current PIN fails immediately at EnterCurrent.
        flow.begin(ScreenLockAction::Change);
        for d in *b"0000" {
            flow.push(d);
        }
        flow.apply_current_verify_for_change(false, false);
        assert_eq!(flow.mode, ScreenLockMode::EnterCurrent);
        assert_eq!(flow.error, SL_ERR_NOT_CURRENT);
        assert_eq!(flow.buf, [0u8; 8]);

        // Valid current PIN moves to EnterNew, then ConfirmNew mismatch preserves SL_ERR_MISMATCH.
        for d in *b"1234" {
            flow.push(d);
        }
        flow.apply_current_verify_for_change(true, false);
        assert_eq!(flow.mode, ScreenLockMode::EnterNew);
        for d in *b"5678" {
            flow.push(d);
        }
        flow.stage_new_pin();
        assert_eq!(flow.mode, ScreenLockMode::ConfirmNew);
        for d in *b"5679" {
            flow.push(d);
        }
        assert!(!flow.check_confirm_matches());
        assert_eq!(flow.mode, ScreenLockMode::EnterNew);
        assert_eq!(flow.error, SL_ERR_MISMATCH);
        assert_eq!(flow.pending, [0u8; 8]);
        assert_eq!(flow.buf, [0u8; 8]);

        // Confirm matching new PIN, but account layer refuses write -> returns to Idle (not wedged!) and wipes all buffers.
        for d in *b"5678" {
            flow.push(d);
        }
        flow.stage_new_pin();
        for d in *b"5678" {
            flow.push(d);
        }
        assert!(flow.check_confirm_matches());
        flow.apply_change_result(false);
        assert_eq!(flow.mode, ScreenLockMode::Idle);
        assert_eq!(flow.write, ScreenLockWrite::Refused);
        assert_eq!(flow.error, SL_ERR_REFUSED);
        assert_eq!(flow.buf, [0u8; 8]);
        assert_eq!(flow.pending, [0u8; 8]);
        assert_eq!(flow.current, [0u8; 8]);

        // Cancel wipes everything in flight.
        flow.begin(ScreenLockAction::Establish);
        for d in *b"4321" {
            flow.push(d);
        }
        flow.stage_new_pin();
        assert!(flow.cancel_step());
        assert_eq!(flow.mode, ScreenLockMode::Idle);
        assert_eq!(flow.pending, [0u8; 8]);
        assert_eq!(flow.buf, [0u8; 8]);
    }

    #[test]
    fn security_section_makes_no_unverified_sensor_isolation_claim() {
        let main = include_str!("main.rs");
        assert!(!main.contains("Hardware sensors isolated"));
        assert!(!main.contains("b\"SECURED\""));
        assert!(main.contains("b\"No sensor privacy status query is exposed\""));
    }
}
