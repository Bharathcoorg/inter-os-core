// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

#![no_std]

//! The Agent Store's presentation layer.
//!
//! WHAT THIS SLICE IS: the device's own package decision. The Library
//! destination reads syscall 76, `package_registry`, through
//! `interos_std::package_registry`, and shows the active rows the platform
//! reported. The Discover destination lists the signed `.rapp` packages the
//! owner's host staged into the kernel-owned `/packages` namespace -- each
//! row comes from `fs_list("/packages")`, is checked against the registry
//! the app already read, and is verified with `verify_package` before it is
//! drawn -- and lets the person decide, per package, whether to install it.
//! The install itself is the platform's transaction: `package_install`
//! (syscall 27) re-reads the bytes from `/packages`, re-verifies them, and
//! activates them through the registry, rolling back on any failure. This
//! app draws the list, the confirmation card, and the platform's answer;
//! it writes nothing of its own.
//!
//! WHAT THIS SLICE IS NOT: it does not create packages and it keeps no
//! history. There is no on-device packaging service and no recorded
//! execution history, so those destinations say, in words, what is missing
//! rather than draw a plausible-looking list for a backend that does not
//! exist. See [`unavailable_sentence`].
//!
//! WHY the parsing lives here and not in `main.rs`: the parsing is a
//! decision (which rows are malformed, which are merely already installed,
//! how many were valid beyond the bound), and a decision buried in the
//! shell can only be exercised on the device. Split here, every rule below
//! is reachable from a host test with a byte string -- the same shape
//! `agent_manager::PackageRegistry::parse_payload` uses for the same
//! syscall.
//!
//! WHY nothing here allocates: the app is `#![no_std]` Ring 3 with no
//! heap in its render or event paths. Both lists are fixed arrays the
//! caller owns; a reply longer than the array is counted, not grown to
//! fit, and the count line says how many were not shown.

use interos_std::design::components::{
    button, card, list_row, BottomNavBar, ButtonKind, Elevation, ListRow, NavItem, Snackbar,
};
use interos_std::design::draw_target::Surface;
use interos_std::design::font;
use interos_std::design::monochrome;
use interos_std::design::outline_text;
use interos_std::design::primitives::Rect;
use interos_std::design::scroll::ScrollState;
use interos_std::design::spacing;
use interos_std::design::theme::Theme;
use interos_std::design::typography;
use interos_std::design::viewport;

/// The theme this app draws with: the design system's monochrome system.
///
/// WHY this theme and not a copy of Agent Manager's: the kit asks an app
/// not to rebuild tokens, and `monochrome::THEME` is already the
/// black/white/neutral-grey system with colour reserved for the status
/// roles (`error`, `success`, `warning`). Drawing a second palette here
/// would be a second design system wearing this app's name.
pub const THEME: Theme = monochrome::THEME;

// -----------------------------------------------------------------------------
// Layout (reference viewport: 720x1440)
// -----------------------------------------------------------------------------

/// The reference viewport width this app is authored against.
pub const LOGICAL_WIDTH: usize = viewport::LOGICAL_WIDTH;
/// The reference viewport height this app is authored against.
pub const LOGICAL_HEIGHT: usize = viewport::LOGICAL_HEIGHT;

/// The bottom navigation bar's height, from the platform's viewport.
pub const NAV_BAR_HEIGHT: usize = viewport::NAV_BAR_HEIGHT;

/// Where the app title sits: below the platform's status-bar band.
const HEADER_TOP: usize = viewport::HEADER_TOP;

/// The first row of the scrolling body at the reference size.
///
/// Derived from the same line boxes and gaps `render` walks down, so the
/// rect a drag is tested against and the rect the rows are drawn in are
/// the same rect. `body_rect_for` is the one place that derivation lives.
const BODY_TOP_REF: usize = HEADER_TOP
    + typography::TITLE_LINE_PX
    + spacing::MD
    + typography::SECTION_LINE_PX
    + spacing::MD
    + CATEGORY_ROW_H;

/// The height of one category chip.
pub const CATEGORY_CHIP_H: usize = 44;

/// The gap under the chip row before the body starts.
pub const CATEGORY_CHIP_GAP: usize = spacing::SM;

/// The full row the chips occupy, chip plus gap.
pub const CATEGORY_ROW_H: usize = CATEGORY_CHIP_H + CATEGORY_CHIP_GAP;

/// The four category chips' rects at a screen width.
///
/// WHY one derivation for the paint and the tap: the chips are drawn by
/// `render` and answered by `handle_tap`, and a chip a person sees is the
/// chip that answers. The row sits exactly where `BODY_TOP_REF` says the
/// body starts below, so the two cannot drift.
pub fn category_chip_rects(screen_w: usize) -> [Rect; StoreCategory::COUNT] {
    let pad = spacing::LG.min(screen_w / 2);
    let gap = spacing::SM;
    let total_w = screen_w.saturating_sub(pad * 2);
    let chip_w = total_w.saturating_sub(gap * (StoreCategory::COUNT - 1)) / StoreCategory::COUNT;
    let y = HEADER_TOP + typography::TITLE_LINE_PX + spacing::MD + typography::SECTION_LINE_PX + spacing::MD;
    let mut out = [Rect::new(0, 0, 0, 0); StoreCategory::COUNT];
    let mut index = 0;
    while index < StoreCategory::COUNT {
        out[index] = Rect::new(
            pad + index * (chip_w + gap),
            y,
            chip_w,
            CATEGORY_CHIP_H,
        );
        index += 1;
    }
    out
}

/// The last body row at the reference size: the bar below it is reserved
/// first, because a row drawn under the navigation bar is a row nobody
/// can read and a tap nobody can land.
const BODY_BOTTOM_REF: usize = LOGICAL_HEIGHT - NAV_BAR_HEIGHT - spacing::SM;

/// How much of the Library body the reference viewport shows.
const LIBRARY_VIEWPORT_H: usize = BODY_BOTTOM_REF - BODY_TOP_REF;

/// One Library row's height: a body line over a caption line, with the
/// air a two-line row needs to read as a row and not as two lines
/// touching. Never below the platform's touch minimum.
pub const ROW_HEIGHT: usize =
    typography::BODY_LINE_PX + typography::CAPTION_LINE_PX + spacing::LG;

/// The gap between two Library rows.
pub const ROW_GAP: usize = spacing::SM;

/// One row's full stride in the body: its height plus the gap under it.
/// The scroll offset is snapped to a multiple of this (see
/// `StoreApp::handle_body_drag`), so the first row in the body always
/// starts flush at the body's top edge and no row is ever half-drawn
/// over the heading — this platform paints no clip.
pub const ROW_STRIDE: usize = ROW_HEIGHT + ROW_GAP;

/// How many wrapped lines a notice card's sentence may take.
const NOTICE_MAX_LINES: usize = 12;

/// How long the count line above the Library rows may be.
const COUNT_LINE_MAX: usize = 64;

/// How long a transient message (a snackbar) may be.
///
/// WHY 128 and not less: the install answers name the package, and the
/// kernel's error code, and a message that cut either would report a
/// different failure than the one that happened.
const MESSAGE_MAX: usize = 128;
/// The console log line's bound.
///
/// WHY larger than the message bound: a log line carries diagnostics
/// (an action's identifier and outcome, or the AI panel's full model-id
/// list) and the id list can exceed the message bound. The message stays
/// at the smaller bound; only the log grows.
const LOG_MAX: usize = 256;

// -----------------------------------------------------------------------------
// The destinations
// -----------------------------------------------------------------------------

/// One of the four destinations the bottom navigation bar reaches.
///
/// WHY an enum and not the tab index: the index is where a destination
/// sits in the bar, and the bar's order is a layout fact. The
/// destination's name is what the screen means, and the screen should
/// not have to remember that 2 means Create.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Destination {
    /// Browse the signed packages the owner's host has staged, and decide
    /// which to install.
    Discover = 0,
    /// The packages the platform registry reports as installed.
    Library = 1,
    /// Package an app on-device. There is no packaging service yet,
    /// so this destination says so.
    Create = 2,
    /// Recorded execution history. None is recorded yet, so this
    /// destination says so.
    Activity = 3,
}

impl Destination {
    /// How many destinations the navigation bar carries.
    pub const COUNT: usize = 4;

    /// Every destination, in the order the navigation bar shows them.
    pub const ALL: [Destination; Destination::COUNT] = [
        Destination::Discover,
        Destination::Library,
        Destination::Create,
        Destination::Activity,
    ];

    /// The destination's position in the navigation bar.
    pub const fn index(self) -> usize {
        self as usize
    }

    /// The destination at a bar position, if there is one.
    pub const fn from_index(index: usize) -> Option<Self> {
        match index {
            0 => Some(Destination::Discover),
            1 => Some(Destination::Library),
            2 => Some(Destination::Create),
            3 => Some(Destination::Activity),
            _ => None,
        }
    }

    /// The destination's name, as its heading reads.
    pub const fn title(self) -> &'static str {
        match self {
            Destination::Discover => "Discover",
            Destination::Library => "Library",
            Destination::Create => "Create",
            Destination::Activity => "Activity",
        }
    }

    /// The label the navigation bar carries for this destination.
    pub const fn nav_label(self) -> &'static [u8] {
        match self {
            Destination::Discover => b"Discover",
            Destination::Library => b"Library",
            Destination::Create => b"Create",
            Destination::Activity => b"Activity",
        }
    }
}

// -----------------------------------------------------------------------------
// The storefront categories
// -----------------------------------------------------------------------------

/// The kinds the storefront's chip row can show.
///
/// WHY only two of the four carry rows: Native and AI have real on-device
/// sources (the package registry and the published model record). PWA and
/// AMCP have none in this tree -- the browser has no PWA install surface and
/// appmcp has no platform-wide tool listing -- so those chips exist, carry
/// their honest zero, and their panels say why nothing can be here. A chip
/// that disappeared would hide the gap; a chip that invented rows would lie.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StoreCategory {
    /// Packages the platform installs: Discover's staged rows and the
    /// Library's active rows.
    Native = 0,
    /// The models the published catalogue binds, read from the device's own
    /// model registry record. Managed by the Agent Manager, listed here.
    Ai = 1,
    /// Installable web apps. No on-device install surface exists yet.
    Pwa = 2,
    /// Apps exposing appmcp tools. No platform-wide tool listing exists.
    Amcp = 3,
}

impl StoreCategory {
    /// How many categories the chip row carries.
    pub const COUNT: usize = 4;

    /// Every category, in chip order.
    pub const ALL: [StoreCategory; StoreCategory::COUNT] = [
        StoreCategory::Native,
        StoreCategory::Ai,
        StoreCategory::Pwa,
        StoreCategory::Amcp,
    ];

    /// The category's chip label.
    pub const fn label(self) -> &'static [u8] {
        match self {
            StoreCategory::Native => b"Native",
            StoreCategory::Ai => b"AI",
            StoreCategory::Pwa => b"PWA",
            StoreCategory::Amcp => b"AMCP",
        }
    }

    /// The category at a chip position, if there is one.
    pub const fn from_index(index: usize) -> Option<Self> {
        match index {
            0 => Some(StoreCategory::Native),
            1 => Some(StoreCategory::Ai),
            2 => Some(StoreCategory::Pwa),
            3 => Some(StoreCategory::Amcp),
            _ => None,
        }
    }
}

/// The honest sentence for a category whose panel cannot list anything,
/// and `None` for the categories whose rows this device really has.
pub const fn category_empty_sentence(category: StoreCategory) -> Option<&'static [u8]> {
    match category {
        StoreCategory::Native | StoreCategory::Ai => None,
        StoreCategory::Pwa => Some(
            b"No PWA is installable on this device. The browser has no PWA install surface yet, so no web app can be added to this store.",
        ),
        StoreCategory::Amcp => Some(
            b"No appmcp apps are listed here. This platform has no platform-wide tool registry to read, so an app's tools cannot be enumerated by the store yet.",
        ),
    }
}

/// The AI panel's supply sentence: where its rows come from.
pub const AI_SUPPLY_SENTENCE: &[u8] = b"These are the models the published catalogue binds on this device, read from the device's own model registry record. Install, load and chat verbs belong to the Agent Manager, which owns the trust decision.";

/// The sentence shown when the model record could not be read.
pub const AI_REFUSED_SENTENCE: &[u8] = b"The device's model registry record could not be read, so its models are unknown. No list is shown.";

/// The longest model identifier a row keeps, matching the record's own bound.
pub const MODEL_ID_MAX: usize = 40;
/// How many model rows the AI panel holds.
pub const MAX_MODELS: usize = 8;
/// The model record's widest window, matching the publisher's own bound.
pub const MODEL_RECORD_MAX: usize = 8192;

/// Whether the device answered the model-record read, and how.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ModelsStatus {
    /// No read has run yet.
    NotQueried,
    /// The record was read and parsed.
    Listed,
    /// The platform refused the read, or the record was unreadable.
    Refused,
}

impl ModelsStatus {
    /// The word a status line uses.
    pub const fn as_str(self) -> &'static str {
        match self {
            ModelsStatus::NotQueried => "NOT QUERIED",
            ModelsStatus::Listed => "LISTED",
            ModelsStatus::Refused => "REFUSED",
        }
    }
}

/// One model row: the record's identifier, role and observed state.
#[derive(Clone, Copy)]
pub struct ModelRow {
    /// The catalogue identifier, as the record names it.
    id: [u8; MODEL_ID_MAX],
    /// How much of `id` is text.
    id_len: u16,
    /// The role column: 1 embedding, 2 generative-text, 3 speech-recognition,
    /// 4 speech-synthesis, 5 vision, 6 planning, 0 unspecified.
    role: u8,
    /// The state column: 0 absent, 1 installed, 2 mismatched, 3 refused,
    /// 4 present. Anything else is 5 (unreadable) and is not shown.
    state: u8,
}

impl ModelRow {
    /// An empty row.
    pub const fn empty() -> Self {
        Self { id: [0; MODEL_ID_MAX], id_len: 0, role: 0, state: 5 }
    }

    /// The identifier as text.
    pub fn id(&self) -> &str {
        core::str::from_utf8(&self.id[..self.id_len as usize]).unwrap_or("")
    }

    /// The role's word, for the row's subtitle.
    pub const fn role_word(&self) -> &'static [u8] {
        match self.role {
            1 => b"embedding",
            2 => b"generative-text",
            3 => b"speech-recognition",
            4 => b"speech-synthesis",
            5 => b"vision",
            6 => b"planning",
            _ => b"unspecified",
        }
    }

    /// The state's word, for the row's trailing chip.
    pub const fn state_word(&self) -> &'static [u8] {
        match self.state {
            1 => b"installed",
            2 => b"mismatched",
            3 => b"refused",
            4 => b"present",
            _ => b"absent",
        }
    }
}

/// Parses the device's model registry record into rows.
///
/// The record is the storage service's own publication: header
/// `interos-model-registry\t2`, an optional third header field carrying the
/// count of catalogue entries the device could not read, then TSV rows
/// `id state admission role size digest path reason`. Returns `None` when
/// the header is not the known shape -- a record of another shape would put
/// a role where a size belongs, and refusing beats misreading. On success
/// returns the row count and the dropped count from the header (zero for a
/// legacy header written before the field existed).
pub fn parse_registry_record(bytes: &[u8], out: &mut [ModelRow]) -> Option<(usize, u16)> {
    let mut lines = bytes.split(|&b| b == b'\n');
    let header = lines.next()?;
    let mut fields = header.split(|&b| b == b'\t');
    if fields.next()? != b"interos-model-registry" {
        return None;
    }
    if fields.next()? != b"2" {
        return None;
    }
    let dropped = fields
        .next()
        .and_then(parse_decimal)
        .unwrap_or(0)
        .min(u16::MAX as u64) as u16;
    let mut count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if count >= out.len() {
            break;
        }
        let mut row_fields = line.split(|&b| b == b'\t');
        let Some(id) = row_fields.next() else { continue };
        let Some(_state) = row_fields.next() else { continue };
        let Some(_admission) = row_fields.next() else { continue };
        let Some(role) = row_fields.next() else { continue };
        let state = line
            .split(|&b| b == b'\t')
            .nth(1)
            .map(state_code)
            .unwrap_or(5);
        if id.is_empty() || id.len() > MODEL_ID_MAX {
            continue;
        }
        // A state word this device does not know is a row it cannot
        // place, not a row that says "absent": showing it would report
        // a model as missing when the record was unreadable. The row is
        // dropped here, and the publisher's own dropped count is what
        // the header carries for the entries it never published.
        if state == 5 {
            continue;
        }
        let mut row = ModelRow::empty();
        row.id[..id.len()].copy_from_slice(id);
        row.id_len = id.len() as u16;
        row.role = role_code(role);
        row.state = state;
        out[count] = row;
        count += 1;
    }
    Some((count, dropped))
}

/// The role column's code.
fn role_code(word: &[u8]) -> u8 {
    match word {
        b"embedding" => 1,
        b"generative-text" => 2,
        b"speech-recognition" => 3,
        b"speech-synthesis" => 4,
        b"vision" => 5,
        b"planning" => 6,
        _ => 0,
    }
}

/// The state column's code.
fn state_code(word: &[u8]) -> u8 {
    match word {
        b"installed" => 1,
        b"mismatched" => 2,
        b"refused" => 3,
        b"present" => 4,
        b"absent" => 0,
        _ => 5,
    }
}

/// Reads a decimal number, refusing overflow rather than wrapping.
pub fn parse_decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((byte - b'0') as u64)?;
    }
    Some(value)
}

// -----------------------------------------------------------------------------
// The honest sentences
// -----------------------------------------------------------------------------

/// Discover, honestly: what this screen lists, and where the packages
/// come from.
///
/// WHY the sentence names the supply channel: the screen shows a real
/// list -- the signed packages the owner's host staged into the kernel's
/// package namespace, verified one by one before they are drawn -- and
/// the person decides per package. What the screen cannot show is a
/// repository: the host is the only inbound channel, packages arrive
/// through host tooling, and this app invents no row that is not a
/// staged file the platform named and verified.
pub const DISCOVER_SENTENCE: &[u8] = b"Discover lists the signed packages your host has staged for this device, verified before install. The host is the only inbound channel; packages arrive through host tooling, and this screen lets you decide which to install.";

/// Create, honestly: there is no on-device packaging service.
pub const CREATE_SENTENCE: &[u8] = b"This platform cannot package an app on-device yet. There is no on-device packaging service, so an app cannot be built or signed here.";

/// Activity, honestly: no execution history is recorded.
pub const ACTIVITY_SENTENCE: &[u8] = b"No execution history is recorded yet. This device keeps no record of store activity to show.";

/// The Library, when the registry answered and reported nothing.
pub const LIBRARY_EMPTY_SENTENCE: &[u8] =
    b"The package registry reported no active packages.";

/// The Library, before any package query has run.
pub const LIBRARY_NOT_QUERIED_SENTENCE: &[u8] = b"No package query has run yet. Packages are read from the platform package registry when this screen loads.";

/// The Library, when the registry could not be read.
///
/// WHY this is a screen of its own and not the empty sentence: a
/// registry that refused has not said that nothing is installed. It
/// has said nothing, and showing the empty sentence over it would turn
/// a refusal into a fact about the device.
pub const REGISTRY_REFUSED_SENTENCE: &[u8] = b"The package registry could not be read, so the installed packages are unknown. No list is shown.";

/// Discover, when the staged listing could not be read.
///
/// WHY the refusal and the empty list are different screens: a
/// namespace that refused has not said that the host staged nothing.
/// The list is what the platform said it held, and when the platform
/// has not said, the screen says so.
pub const DISCOVER_REFUSED_SENTENCE: &[u8] = b"The package namespace could not be read, so the staged packages are unknown. No list is shown.";

/// The honest sentence for a destination that has no backend yet, or
/// `None` for the destinations that have one (Library and Discover).
///
/// WHY one function for the sentences: the rule "a destination with
/// no backend says what is missing, and shows no list" is one rule, and
/// Create and Activity are its two applications. A test can then ask the
/// rule itself, for every destination, instead of re-deriving it from
/// two screens.
pub const fn unavailable_sentence(destination: Destination) -> Option<&'static [u8]> {
    match destination {
        Destination::Create => Some(CREATE_SENTENCE),
        Destination::Activity => Some(ACTIVITY_SENTENCE),
        Destination::Discover => None,
        Destination::Library => None,
    }
}

/// Whether a destination has a real backend in this slice.
pub const fn is_available(destination: Destination) -> bool {
    unavailable_sentence(destination).is_none()
}

// -----------------------------------------------------------------------------
// One installed package, as the registry reported it
// -----------------------------------------------------------------------------

/// The longest package identifier a row keeps, in bytes.
///
/// WHY 64: the launcher's drawer keeps 32 and drops longer ids
/// outright. A store row is not a drawer tile -- it carries the id as
/// the fallback title when the registry reports no display name -- so
/// the bound is the registry's own identifier shape, not the tile's.
/// A row whose id does not fit is skipped and counted, never cut in
/// half and shown as a different package.
pub const MAX_ID_LEN: usize = 64;

/// The longest display name a row keeps, in bytes.
pub const MAX_DISPLAY_NAME_LEN: usize = 48;

/// The longest version string a row keeps, in bytes.
pub const MAX_VERSION_LEN: usize = 24;

/// The longest lifecycle state a row keeps, in bytes.
pub const MAX_STATE_LEN: usize = 16;

/// The longest category a row keeps, in bytes.
pub const MAX_CATEGORY_LEN: usize = 24;

/// The longest icon token a row keeps, in bytes. The registry's tokens
/// are short (`AST`, `WEBV`, `COMP`); sixteen leaves room for a longer
/// token without letting a malformed row carry a paragraph as its badge.
pub const MAX_ICON_LEN: usize = 16;

/// How many packages the Library holds at once.
///
/// WHY a bound and not the whole reply: the reply arrives in a fixed
/// buffer and the list is drawn from a fixed array, and both are the
/// caller's. A device with more active packages than this shows the
/// first rows and says, in the count line, how many there are in
/// total -- the truncation is reported, never silent.
pub const MAX_PACKAGES: usize = 24;

/// One active package, as the registry reported it.
///
/// The fields are the registry row's, in the registry row's order:
/// `id|process|version|state|path|display_name|icon|category`. The
/// process and path are not kept: the Library shows what a package is
/// and where it stands, not the name of the process it last ran as.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PackageRow {
    /// The package identifier.
    pub id: [u8; MAX_ID_LEN],
    /// How much of `id` the identifier uses.
    pub id_len: u8,
    /// The name the registry reports, or the identifier when it
    /// reports none.
    pub display_name: [u8; MAX_DISPLAY_NAME_LEN],
    /// How much of `display_name` the name uses.
    pub display_name_len: u8,
    /// The version string, exactly as reported.
    pub version: [u8; MAX_VERSION_LEN],
    /// How much of `version` the version uses.
    pub version_len: u8,
    /// The lifecycle state, exactly as reported (`active` for every
    /// row this app keeps).
    pub state: [u8; MAX_STATE_LEN],
    /// How much of `state` the state uses.
    pub state_len: u8,
    /// The category, exactly as reported, or empty when the row
    /// carried none.
    pub category: [u8; MAX_CATEGORY_LEN],
    /// How much of `category` the category uses.
    pub category_len: u8,
    /// The registry's icon token, exactly as reported. The Library
    /// draws it as the row's badge: it is the only picture of the
    /// package the registry carries, and a text-only list reads as a
    /// settings dump rather than a store.
    pub icon: [u8; MAX_ICON_LEN],
    /// How much of `icon` the icon token uses.
    pub icon_len: u8,
}

impl PackageRow {
    /// An empty row.
    pub const fn empty() -> Self {
        Self {
            id: [0; MAX_ID_LEN],
            id_len: 0,
            display_name: [0; MAX_DISPLAY_NAME_LEN],
            display_name_len: 0,
            icon: [0; MAX_ICON_LEN],
            icon_len: 0,
            version: [0; MAX_VERSION_LEN],
            version_len: 0,
            state: [0; MAX_STATE_LEN],
            state_len: 0,
            category: [0; MAX_CATEGORY_LEN],
            category_len: 0,
        }
    }

    /// The package identifier.
    pub fn id(&self) -> &[u8] {
        &self.id[..self.id_len as usize]
    }

    /// The display name, or the identifier when none was reported.
    pub fn display_name(&self) -> &[u8] {
        &self.display_name[..self.display_name_len as usize]
    }

    /// The version string, exactly as reported.
    pub fn version(&self) -> &[u8] {
        &self.version[..self.version_len as usize]
    }

    /// The lifecycle state, exactly as reported.
    pub fn state(&self) -> &[u8] {
        &self.state[..self.state_len as usize]
    }

    /// The category, exactly as reported.
    pub fn category(&self) -> &[u8] {
        &self.category[..self.category_len as usize]
    }

    /// The registry's icon token, exactly as reported.
    pub fn icon(&self) -> &[u8] {
        &self.icon[..self.icon_len as usize]
    }
}

// -----------------------------------------------------------------------------
// One staged package, as the host put it in the package namespace
// -----------------------------------------------------------------------------

/// The longest staged-artifact name a row keeps, in bytes.
///
/// WHY 80: a staged file is named `{id}.rapp`, the platform's package
/// identifier is at most 32 bytes, and the extension adds five. Eighty
/// covers the platform's own shape with headroom for a longer host-side
/// name, and a row whose name does not fit is skipped and counted, never
/// cut in half and shown as a different package.
pub const MAX_STAGED_NAME_LEN: usize = 80;

/// The longest file size a row keeps, in digits.
pub const MAX_SIZE_DIGITS: usize = 8;

/// One staged package candidate, as the listing and the verification
/// summary reported it.
///
/// The fields are the device's own, not a catalogue's: the name
/// `fs_list` reported, the byte length `fs_list` reported, the
/// identifier and version `verify_package` reported for the file, and the
/// state of that verification. Nothing about a staged row can come from
/// anywhere else: a row with no verified summary is a row the app does
/// not draw as installable.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StagedRow {
    /// The file name as the directory listing reported it.
    pub name: [u8; MAX_STAGED_NAME_LEN],
    /// How much of `name` the name uses.
    pub name_len: u8,
    /// The file length in bytes, as the listing reported it.
    pub size: u32,
    /// The package identifier the verification summary reported.
    pub id: [u8; MAX_ID_LEN],
    /// How much of `id` the identifier uses.
    pub id_len: u8,
    /// The version string the verification summary reported.
    pub version: [u8; MAX_VERSION_LEN],
    /// How much of `version` the version uses.
    pub version_len: u8,
    /// Whether the platform verified the file.
    pub verified: bool,
}

impl StagedRow {
    /// An empty row.
    pub const fn empty() -> Self {
        Self {
            name: [0; MAX_STAGED_NAME_LEN],
            name_len: 0,
            size: 0,
            id: [0; MAX_ID_LEN],
            id_len: 0,
            version: [0; MAX_VERSION_LEN],
            version_len: 0,
            verified: false,
        }
    }

    /// The file name as listed.
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }

    /// The identifier the verification reported.
    pub fn id(&self) -> &[u8] {
        &self.id[..self.id_len as usize]
    }

    /// The version string the verification reported.
    pub fn version(&self) -> &[u8] {
        &self.version[..self.version_len as usize]
    }

    /// The install path the platform reads the file from: the package
    /// namespace, named by the file name the listing reported.
    pub fn path(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }

    /// The name the row answers a tap under: the file name, verified or
    /// not -- a tap on an unverified row is a tap on a file, and the app
    /// reports that rather than pretending the file is something else.
    pub fn tap_id(&self) -> &[u8] {
        self.name()
    }
}

/// Whether the platform answered the staged-package listing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DiscoverStatus {
    /// No listing has run yet, so nothing is known.
    NotListed,
    /// The platform answered; the rows are what it said, verified.
    Listed,
    /// The platform refused the listing; nothing is known.
    Refused,
}

/// What one parse of a directory listing kept, counted, and dropped.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StagedParseOutcome {
    /// How many `.rapp` rows landed in the caller's array.
    pub shown: usize,
    /// How many `.rapp` rows the listing held, including the ones past
    /// the array's bound.
    pub total: usize,
    /// How many listed entries were not staged packages: non-`.rapp`
    /// names, names that are not safe to name, names that do not fit a
    /// row, and entries whose size the platform reported as missing.
    pub skipped: usize,
}

/// Parses a `fs_list` reply for the package namespace into a bounded
/// array of staged rows.
///
/// THE PATTERN: the listing is the platform's own line format --
/// `name|size|type` per line -- and this parser is the store's reading
/// of that format: a row is a file whose name ends in `.rapp` and whose
/// name the platform may name. Everything else is counted, not shown.
///
/// WHY the name is checked twice: `fs_list` reports what is in the
/// directory, and the directory is the kernel's -- but a row the app
/// would hand to `verify_package` as a path is an argument to the
/// kernel, and an argument with a slash, a backslash or a dot-dot in it
/// is not a file name this app will argue about. The install syscall
/// performs the same check on the identifier it is handed; the row
/// check performs it on the file name it is going to hand over. A row
/// that fails the check is counted, never shown.
pub fn parse_staged_listing(
    payload: &[u8],
    out: &mut [StagedRow; MAX_PACKAGES],
) -> StagedParseOutcome {
    let mut outcome = StagedParseOutcome { shown: 0, total: 0, skipped: 0 };
    for slot in out.iter_mut() {
        *slot = StagedRow::empty();
    }

    for raw_line in payload.split(|&b| b == b'\n') {
        let line = match raw_line.last() {
            Some(b'\r') => &raw_line[..raw_line.len() - 1],
            _ => raw_line,
        };
        if line.is_empty() {
            continue;
        }
        let mut fields = line.splitn(3, |&b| b == b'|');
        let name = match fields.next() {
            Some(name) => name,
            None => {
                outcome.skipped += 1;
                continue;
            }
        };
        let size = match fields.next() {
            Some(size) if size.len() > 0 && size.len() <= MAX_SIZE_DIGITS => {
                let mut value = 0u32;
                for digit in size {
                    let Some(d) = digit.checked_sub(b'0') else {
                        break;
                    };
                    if d > 9 {
                        break;
                    }
                    value = match value.checked_mul(10).and_then(|v| v.checked_add(d as u32)) {
                        Some(value) => value,
                        None => break,
                    };
                }
                if size.iter().all(|&c| c.is_ascii_digit()) {
                    value
                } else {
                    // A size the platform reported in a shape the app
                    // cannot read is a missing size: the row is counted,
                    // not guessed at.
                    outcome.skipped += 1;
                    continue;
                }
            }
            _ => {
                outcome.skipped += 1;
                continue;
            }
        };
        let kind = fields.next().unwrap_or(b"");

        // A row is a file. A directory entry in the namespace is not a
        // package this app would name, and a device node is not one
        // either.
        if kind != b"file" {
            outcome.skipped += 1;
            continue;
        }
        // The package namespace is flat, so a safe name is a name with
        // no path characters in it at all, ending in the platform's
        // package extension, and no `..` that would resolve outside the
        // namespace when the install path names it.
        if !name.ends_with(b".rapp")
            || name.contains(&b'/')
            || name.contains(&b'\\')
            || (name.len() >= 2 && name.windows(2).any(|w| w == b".."))
            || name.len() > MAX_STAGED_NAME_LEN
        {
            outcome.skipped += 1;
            continue;
        }

        outcome.total += 1;
        if outcome.shown >= MAX_PACKAGES {
            continue;
        }
        let row = &mut out[outcome.shown];
        row.name_len = copy_trunc(&mut row.name, name) as u8;
        row.size = size;
        outcome.shown += 1;
    }
    outcome
}

/// Parses one `verify_package` summary line into the fields a staged
/// row keeps.
///
/// THE FORMAT: `package_id|major.minor.patch|payload_len`, the same
/// pipe shape `package_registry` uses, and the same reading rule --
/// every field in order, and a line that ends before the last field is
/// a line the app does not draw. The payload length is not kept: the
/// row shows the file size the listing reported, and a summary whose
/// payload length contradicted the file would be a summary the platform
/// has already refused as an integrity violation.
pub fn parse_verify_summary(line: &[u8], out: &mut StagedRow) -> bool {
    let line = match line.last() {
        Some(b'\n') | Some(b'\r') => &line[..line.len() - 1],
        _ => line,
    };
    if line.is_empty() {
        return false;
    }
    let mut fields = line.splitn(3, |&b| b == b'|');
    let id = match fields.next() {
        Some(id) if !id.is_empty() && id.len() <= MAX_ID_LEN => id,
        _ => return false,
    };
    let version = match fields.next() {
        Some(version) if !version.is_empty() && version.len() <= MAX_VERSION_LEN => version,
        _ => return false,
    };
    let payload = match fields.next() {
        Some(payload) => payload,
        None => return false,
    };
    if !payload.iter().all(|&c| c.is_ascii_digit()) {
        return false;
    }
    out.id_len = copy_trunc(&mut out.id, id) as u8;
    out.version_len = copy_trunc(&mut out.version, version) as u8;
    out.verified = true;
    true
}

/// Copies `src` into `dst`, truncated at `dst`'s edge, and returns how
/// many bytes landed.
fn copy_trunc(dst: &mut [u8], src: &[u8]) -> usize {
    let take = src.len().min(dst.len());
    dst[..take].copy_from_slice(&src[..take]);
    take
}

/// Copies `src` into `dst`, truncated at `dst`'s edge, and returns how
/// many bytes landed. The caller keeps the count, so the text it reports
/// is the text it actually drew.
fn copy_into(dst: &mut [u8], src: &[u8]) -> usize {
    copy_trunc(dst, src)
}

/// Formats a count in decimal into `out`, truncating rather than panicking
/// when the buffer is too small, and returns how many bytes landed.
fn format_count(mut value: usize, out: &mut [u8]) -> usize {
    if out.is_empty() {
        return 0;
    }
    let mut digits = [0u8; 20];
    let mut n = 0usize;
    loop {
        digits[n] = b'0' + (value % 10) as u8;
        value /= 10;
        n += 1;
        if value == 0 {
            break;
        }
    }
    let take = n.min(out.len());
    for i in 0..take {
        out[i] = digits[n - 1 - i];
    }
    take
}

// -----------------------------------------------------------------------------
// Parsing the package registry reply
// -----------------------------------------------------------------------------

/// Whether the platform answered the package query.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RegistryStatus {
    /// No query has run yet, so nothing is known.
    NotQueried,
    /// The platform answered; the list is what it said.
    Listed,
    /// The platform refused the query; nothing is known.
    Refused,
}

/// What one parse of a registry reply kept, counted, and dropped.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ParseOutcome {
    /// How many valid rows landed in the caller's array.
    pub shown: usize,
    /// How many valid rows the reply held, including the ones past
    /// the array's bound.
    pub total_valid: usize,
    /// How many non-empty lines were not counted as valid rows:
    /// malformed lines, rows that are not `active`, and rows whose
    /// identifier does not fit a row.
    pub skipped: usize,
}

impl ParseOutcome {
    /// Whether valid rows were left over past the bound.
    pub const fn truncated(self) -> bool {
        self.total_valid > self.shown
    }
}

/// Parses a `package_registry` reply into a bounded array of rows.
///
/// THE PATTERN, reused from the launcher's `refresh_package_catalog`
/// and the settings app's registry count, because it is the platform's
/// own reading of this reply: split on `\n`, split each line on `|`,
/// take the fields in registry order, and require the row to be
/// `active` with a usable identifier. Two deliberate differences,
/// both in the honest direction:
///
/// - the launcher's drawer drops shell components and empty display
///   names because a drawer tile needs a label and must not offer the
///   shell back to the person. A store list has no such excuse: it
///   shows what the registry reported, and a row with no display name
///   is shown under its identifier (the launcher's own search index
///   does the same) rather than hidden.
/// - the category defaults to empty, not to "Tools": a row that
///   carried no category has not declared one, and this app does not
///   invent the declaration.
///
/// A line is malformed when it ends before the icon field -- the
/// seventh field, the last one the launcher requires -- or when its
/// identifier is empty or too long for a row. A line that is merely
/// not `active` is skipped and counted the same way, because the
/// Library's promise is "active packages", and a row this app does
/// not show is a row it should be able to count.
pub fn parse_package_registry(
    payload: &[u8],
    out: &mut [PackageRow; MAX_PACKAGES],
) -> ParseOutcome {
    let mut outcome = ParseOutcome {
        shown: 0,
        total_valid: 0,
        skipped: 0,
    };
    for slot in out.iter_mut() {
        *slot = PackageRow::empty();
    }

    for raw_line in payload.split(|&b| b == b'\n') {
        // A CR-terminated reply would leave the last field carrying
        // the CR; the registry writes LF, and stripping one trailing
        // CR costs nothing and invents nothing.
        let line = match raw_line.last() {
            Some(b'\r') => &raw_line[..raw_line.len() - 1],
            _ => raw_line,
        };
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split(|&b| b == b'|');
        let id = match fields.next() {
            Some(id) => id,
            None => {
                outcome.skipped += 1;
                continue;
            }
        };
        // `process` and `path` are walked past, never kept: the
        // launcher walks them the same way, and a row that ends before
        // them is not a registry row.
        if fields.next().is_none() {
            outcome.skipped += 1;
            continue;
        }
        let version = match fields.next() {
            Some(version) => version,
            None => {
                outcome.skipped += 1;
                continue;
            }
        };
        let state = match fields.next() {
            Some(state) => state,
            None => {
                outcome.skipped += 1;
                continue;
            }
        };
        if fields.next().is_none() {
            outcome.skipped += 1;
            continue;
        }
        let display_name = match fields.next() {
            Some(display_name) => display_name,
            None => {
                outcome.skipped += 1;
                continue;
            }
        };
        let icon = match fields.next() {
            Some(icon) => icon,
            None => {
                outcome.skipped += 1;
                continue;
            }
        };
        let category = fields.next().unwrap_or(b"");

        if id.is_empty() || id.len() > MAX_ID_LEN || state != b"active" {
            outcome.skipped += 1;
            continue;
        }

        outcome.total_valid += 1;
        let shown = outcome.total_valid - 1;
        if shown >= MAX_PACKAGES {
            continue;
        }
        let row = &mut out[shown];
        row.id_len = copy_trunc(&mut row.id, id) as u8;
        // A row with no display name is shown under its identifier:
        // the identifier is what the platform calls the package, and
        // hiding the row for want of a prettier name would hide an
        // installed package.
        let shown_name = if display_name.is_empty() {
            id
        } else {
            display_name
        };
        row.display_name_len = copy_trunc(&mut row.display_name, shown_name) as u8;
        row.version_len = copy_trunc(&mut row.version, version) as u8;
        row.state_len = copy_trunc(&mut row.state, state) as u8;
        row.category_len = copy_trunc(&mut row.category, category) as u8;
        row.icon_len = copy_trunc(&mut row.icon, icon) as u8;
        outcome.shown += 1;
    }
    outcome
}

// -----------------------------------------------------------------------------
// Small fixed-buffer formatting (no heap, no fmt machinery)
// -----------------------------------------------------------------------------

/// Writes `value` in decimal into `out` and returns how many bytes
/// landed. A value wider than the buffer is cut at the buffer's edge,
/// which for a count line means the last digits the buffer held.
pub fn format_u32(mut value: u32, out: &mut [u8]) -> usize {
    if out.is_empty() {
        return 0;
    }
    // Digits are produced least-significant first into a ten-byte
    // scratch (a u32's most), then reversed into the caller's buffer.
    let mut scratch = [0u8; 10];
    let mut digits = 0usize;
    if value == 0 {
        scratch[digits] = b'0';
        digits += 1;
    }
    while value > 0 {
        scratch[digits] = b'0' + (value % 10) as u8;
        digits += 1;
        value /= 10;
    }
    let take = digits.min(out.len());
    for (i, slot) in out[..take].iter_mut().enumerate() {
        *slot = scratch[digits - 1 - i];
    }
    take
}

/// Appends `bytes` to `out` at `at`, stopping at the buffer's edge.
fn push_bytes(out: &mut [u8], at: &mut usize, bytes: &[u8]) {
    let take = bytes.len().min(out.len().saturating_sub(*at));
    out[*at..*at + take].copy_from_slice(&bytes[..take]);
    *at += take;
}

// -----------------------------------------------------------------------------
// The app state
// -----------------------------------------------------------------------------

// -----------------------------------------------------------------------------
// Library detail decisions and outcome mapping (pure; host-tested)
// -----------------------------------------------------------------------------

/// Parses a dotted numeric version `major.minor.patch`.
///
/// Returns `None` for anything that is not exactly three non-negative
/// decimal components -- a malformed version is never guessed at, matching
/// the "a decision, not a guess" rule the list parsing follows. Components
/// are parsed as `u32` so wide versions compare correctly.
pub fn parse_version(b: &[u8]) -> Option<(u32, u32, u32)> {
    let mut parts = b.split(|&byte| byte == b'.');
    let digit = |part: Option<&[u8]>| -> Option<u32> {
        let part = part?;
        if part.is_empty() {
            return None;
        }
        let mut value: u32 = 0;
        for &byte in part {
            if !byte.is_ascii_digit() {
                return None;
            }
            value = value.checked_mul(10)?.checked_add((byte - b'0') as u32)?;
        }
        Some(value)
    };
    let one = digit(parts.next())?;
    let two = digit(parts.next())?;
    let three = digit(parts.next())?;
    if parts.next().is_some() {
        return None;
    }
    Some((one, two, three))
}

/// Compares two dotted numeric versions.
///
/// `None` when either side is malformed (see [`parse_version`]) so a caller
/// never treats an unparseable version as equal-to or less-than a real one.
pub fn compare_versions(a: &[u8], b: &[u8]) -> Option<core::cmp::Ordering> {
    Some(parse_version(a)?.cmp(&parse_version(b)?))
}

/// The platform's answer to a package action (install/update/uninstall).
///
/// The kernel returns a single `i64` code; this maps it to a named outcome so
/// the app can show a truthful sentence and log a stable token instead of a
/// bare number, while still printing the raw code for the unmapped cases.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PackageActionReport {
    Succeeded,
    PermissionDenied,
    NotFound,
    IntegrityViolation,
    DeviceError,
    InUse,
    Failed(i64),
}

/// Maps a package syscall return code to its outcome.
///
/// The codes mirror the kernel's negative `DeviceError` values (`-1` permission,
/// `-8` not found, `-11` integrity, `-12` device/registry refusal, `-30` in use).
/// Any other value is kept verbatim as [`PackageActionReport::Failed`] so the
/// app reports the platform's exact answer rather than reclassifying it.
pub fn map_package_code(code: i64) -> PackageActionReport {
    match code {
        0 => PackageActionReport::Succeeded,
        -1 => PackageActionReport::PermissionDenied,
        -8 => PackageActionReport::NotFound,
        -11 => PackageActionReport::IntegrityViolation,
        -12 => PackageActionReport::DeviceError,
        -30 => PackageActionReport::InUse,
        other => PackageActionReport::Failed(other),
    }
}

/// A short stable token for a report, used in the console log line.
fn report_token(report: PackageActionReport) -> &'static [u8] {
    match report {
        PackageActionReport::Succeeded => b"OK",
        PackageActionReport::PermissionDenied => b"REFUSED_PERMISSION",
        PackageActionReport::NotFound => b"REFUSED_NOT_FOUND",
        PackageActionReport::IntegrityViolation => b"REFUSED_INTEGRITY",
        PackageActionReport::DeviceError => b"REFUSED_DEVICE",
        PackageActionReport::InUse => b"REFUSED_IN_USE",
        PackageActionReport::Failed(code) => {
            let _ = code;
            b"REFUSED_FAILED"
        }
    }
}

/// The newest verified staged build of `id` that is newer than `installed_version`.
///
/// Returns the index into `staged[..count]` or `None`. A staged row counts only
/// when the platform verified it, its verified identifier equals `id`, and its
/// version is strictly greater (numeric, via [`compare_versions`]). An equal or
/// older build, an unverified row, or a different package all yield `None` --
/// the store never offers an update it cannot prove is newer and verified.
pub fn newer_staged_index(
    staged: &[StagedRow],
    count: usize,
    id: &[u8],
    installed_version: &[u8],
) -> Option<usize> {
    for index in 0..count {
        let row = staged.get(index)?;
        if !row.verified {
            continue;
        }
        if row.id() != id {
            continue;
        }
        match compare_versions(row.version(), installed_version) {
            Some(core::cmp::Ordering::Greater) => return Some(index),
            _ => continue,
        }
    }
    None
}

/// Builds the on-screen sentence for a package action into `out`; returns its length.
fn build_action_message(
    verb: &[u8],
    id: &[u8],
    report: PackageActionReport,
    out: &mut [u8],
) -> usize {
    let mut n = 0usize;
    push_bytes(out, &mut n, verb);
    push_bytes(out, &mut n, b" ");
    match report {
        PackageActionReport::Succeeded => {
            push_bytes(out, &mut n, id);
            push_bytes(out, &mut n, b" is now active on this device.");
        }
        PackageActionReport::PermissionDenied => {
            push_bytes(out, &mut n, id);
            push_bytes(
                out,
                &mut n,
                b" refused by the platform (permission denied: a system package or not permitted).",
            );
        }
        PackageActionReport::NotFound => {
            push_bytes(out, &mut n, id);
            push_bytes(out, &mut n, b" refused: the package is not present in the registry.");
        }
        PackageActionReport::IntegrityViolation => {
            push_bytes(out, &mut n, id);
            push_bytes(out, &mut n, b" refused: verification failed (signature/digest/trust/revocation).");
        }
        PackageActionReport::DeviceError => {
            push_bytes(out, &mut n, id);
            push_bytes(
                out,
                &mut n,
                b" refused by the registry (device/version/dependency/persist); the log carries the platform's code.",
            );
        }
        PackageActionReport::InUse => {
            push_bytes(out, &mut n, id);
            push_bytes(out, &mut n, b" refused: the package is running; close it first.");
        }
        PackageActionReport::Failed(code) => {
            push_bytes(out, &mut n, id);
            push_bytes(out, &mut n, b" failed; the platform's exact code is: ");
            let mut code_buf = [0u8; 24];
            let rendered = format_u32(code.unsigned_abs() as u32, &mut code_buf);
            push_bytes(out, &mut n, &code_buf[..rendered]);
        }
    }
    n
}

/// Builds the console log line for a package action into `out`; returns its length.
fn build_action_log(
    verb: &[u8],
    id: &[u8],
    report: PackageActionReport,
    out: &mut [u8],
) -> usize {
    let mut n = 0usize;
    push_bytes(out, &mut n, b"[AGENT_STORE] ");
    push_bytes(out, &mut n, verb);
    push_bytes(out, &mut n, b" ");
    push_bytes(out, &mut n, id);
    push_bytes(out, &mut n, b": ");
    push_bytes(out, &mut n, report_token(report));
    if let PackageActionReport::Failed(code) = report {
        push_bytes(out, &mut n, b" code=");
        let mut code_buf = [0u8; 24];
        let rendered = format_u32(code.unsigned_abs() as u32, &mut code_buf);
        push_bytes(out, &mut n, &code_buf[..rendered]);
    }
    n
}

/// The honest notice shown in a Library detail card: the platform does not
/// expose manifest dependencies or permissions to apps, so none are listed
/// rather than invented.
pub const LIBRARY_DETAIL_INFO: &[u8] = b"Manifest dependencies and permissions are not exposed to apps on this platform.";

/// The Agent Store's state: where the person is, what the registry
/// said, what the host staged, and the one transient message the screen
/// can show.
///
/// Every field is a value the caller owns. The package list is the
/// fixed array `parse_package_registry` filled; the staged list is the
/// fixed array `parse_staged_listing` filled and `load_discover_from_listing`
/// verified. `total_valid` is the count the registry parse reported
/// past its array's bound, kept so the count line can say how many
/// packages there are in total, not only how many fit.
#[derive(Clone, Copy)]
pub struct StoreApp {
    /// The destination on screen.
    destination: Destination,
    /// The rows the last registry parse kept, in reply order.
    packages: [PackageRow; MAX_PACKAGES],
    /// How many of `packages` hold a row.
    package_count: usize,
    /// How many valid rows the registry reply held, shown or not.
    total_valid: usize,
    /// Whether the platform answered the last registry query.
    registry: RegistryStatus,
    /// The staged rows the last Discover refresh kept.
    staged: [StagedRow; MAX_PACKAGES],
    /// How many of `staged` hold a row.
    staged_count: usize,
    /// How many staged rows the listing held, shown or not.
    staged_total: usize,
    /// Whether the platform's listing ended mid-entry (cut tail).
    listing_truncated: bool,
    /// Whether the platform answered the last staged listing.
    discover: DiscoverStatus,
    /// The row the confirmation card is drawn for, or `None`.
    pending: Option<usize>,
    /// The row the Library detail card is drawn for, or `None`.
    library_pending: Option<usize>,
    /// A console log line for the last action, for the shell to emit, or empty.
    log: [u8; LOG_MAX],
    /// How much of `log` the log uses.
    log_len: usize,
    /// The Library's scroll position, snapped to a row stride.
    scroll: ScrollState,
    /// A transient message (a snackbar), or empty.
    message: [u8; MESSAGE_MAX],
    /// How much of `message` the message uses.
    message_len: usize,
    /// The storefront category the chip row has selected.
    category: StoreCategory,
    /// The model rows the last record parse kept.
    models: [ModelRow; MAX_MODELS],
    /// How many of `models` hold a row.
    model_count: usize,
    /// Catalogue entries the publisher could not read, from the record header.
    model_dropped: u16,
    /// Whether the device answered the model-record read, and how.
    models_status: ModelsStatus,
    /// The reader the AI panel uses to fetch the device's model record.
    ///
    /// WHY a seam rather than a direct call: which rows the panel shows
    /// and what a tap on them means are testable without a filesystem,
    /// and the device path is the same function the seam defaults to.
    /// The field is a plain function pointer -- no heap, no allocation --
    /// and the guest binary never replaces it, so the shipped app always
    /// reads the real record.
    load_record: fn(&mut StoreApp) -> bool,
}

impl StoreApp {
    /// A fresh store: on Discover, no listing run, no list, no message.
    ///
    /// WHY Discover first: it is the destination the bar offers first,
    /// and its first screen says the truest thing the app knows -- that
    /// the list it shows is the host's staged packages, verified --
    /// before it lists anything else.
    pub const fn new() -> Self {
        Self {
            destination: Destination::Discover,
            packages: [PackageRow::empty(); MAX_PACKAGES],
            package_count: 0,
            total_valid: 0,
            registry: RegistryStatus::NotQueried,
            staged: [StagedRow::empty(); MAX_PACKAGES],
            staged_count: 0,
            staged_total: 0,
            listing_truncated: false,
            discover: DiscoverStatus::NotListed,
            pending: None,
            library_pending: None,
            log: [0; LOG_MAX],
            log_len: 0,
            scroll: ScrollState::new(0, LIBRARY_VIEWPORT_H, 0),
            message: [0; MESSAGE_MAX],
            message_len: 0,
            category: StoreCategory::Native,
            models: [ModelRow::empty(); MAX_MODELS],
            model_count: 0,
            model_dropped: 0,
            models_status: ModelsStatus::NotQueried,
            load_record: Self::refresh_models,
        }
    }

    /// The storefront category the chip row has selected.
    pub const fn category(&self) -> StoreCategory {
        self.category
    }

    /// Selects a storefront category by chip position.
    ///
    /// WHY AI is read on the way in: the record is a live device value and
    /// the Agent Manager can install a model while the store is in the
    /// background, so a panel opened minutes ago may be stale. Reading it
    /// here keeps the panel honest without a refresh the screen does not
    /// ask for; a refusal is kept as a refusal and the panel says so.
    pub fn set_category(&mut self, index: usize) -> bool {
        let Some(category) = StoreCategory::from_index(index) else {
            return false;
        };
        if category == self.category {
            return false;
        }
        self.category = category;
        self.pending = None;
        self.library_pending = None;
        if category == StoreCategory::Ai {
            // The seam rather than a direct call: a host test
            // installs a fixture reader, and the guest keeps the
            // default that reads the device's own file.
            let reader = self.load_record;
            reader(self);
        }
        // WHY the change is logged with the ids: the panel's rows are
        // pixels, and a journey that can only compare pixels cannot say
        // which models the device's record carried. The line names the
        // category, the row count and the ids the panel will show, so a
        // QEMU run can assert the tap landed and that the record -- not
        // an empty list -- is what is on screen. The line is fixed-buffer
        // and truncates rather than allocating.
        let mut scratch = [0u8; MESSAGE_MAX];
        let mut n = 0usize;
        push_bytes(&mut scratch, &mut n, b"[AGENT_STORE] Category: ");
        push_bytes(&mut scratch, &mut n, category.label());
        if category == StoreCategory::Ai {
            // WHY the ids are logged, and why they can span two lines:
            // the panel's rows are pixels, so a log that drops ids
            // silently would hide a short read or a reordering. The
            // line is fixed-buffer and truncates rather than allocating;
            // when the ids do not fit, the rest go on a second line so
            // the record's full identifier list reaches the log.
            let mut line = [0u8; LOG_MAX];
            let mut n = 0usize;
            push_bytes(&mut line, &mut n, b"[AGENT_STORE] Category: AI (");
            n += format_count(self.model_count, &mut line[n..]);
            push_bytes(&mut line, &mut n, b"): ");
            let mut index = 0usize;
            while index < self.model_count {
                let row = &self.models[index];
                let need = row.id().len() + 1;
                if n + need > line.len() - 8 {
                    break;
                }
                push_bytes(&mut line, &mut n, row.id().as_bytes());
                push_bytes(&mut line, &mut n, b" ");
                index += 1;
            }
            if index < self.model_count {
                push_bytes(&mut line, &mut n, b"...");
                self.set_log(&line[..n]);
                let mut rest = [0u8; LOG_MAX];
                let mut m = 0usize;
                push_bytes(&mut rest, &mut m, b"[AGENT_STORE] Model ids: ");
                while index < self.model_count {
                    let row = &self.models[index];
                    let need = row.id().len() + 1;
                    if m + need > rest.len() - 8 {
                        break;
                    }
                    push_bytes(&mut rest, &mut m, row.id().as_bytes());
                    push_bytes(&mut rest, &mut m, b" ");
                    index += 1;
                }
                self.set_log(&rest[..m]);
            } else {
                self.set_log(&line[..n]);
            }
        } else {
            if category_empty_sentence(category).is_some() {
                // An empty category says why on screen; the log says the
                // same so a journey can tell "the person opened PWA"
                // from "the store has no PWA surface", without reading
                // pixels.
                push_bytes(&mut scratch, &mut n, b" (no rows on this device)");
            }
            self.set_log(&scratch[..n]);
        }
        true
    }

    /// How many rows a category holds on the current destination.
    ///
    /// WHY the Native count follows the destination: Discover shows what
    /// the host staged and Library shows what is installed, and a chip
    /// that always showed the same number would be naming a list the
    /// screen is not showing.
    pub fn category_count(&self, category: StoreCategory) -> usize {
        match category {
            StoreCategory::Native => match self.destination {
                Destination::Library => self.package_count,
                _ => self.staged_count,
            },
            StoreCategory::Ai => self.model_count,
            StoreCategory::Pwa | StoreCategory::Amcp => 0,
        }
    }

    /// The model rows the last record read kept.
    pub fn models(&self) -> &[ModelRow] {
        &self.models[..self.model_count]
    }

    /// How many model rows the last record read kept.
    pub const fn model_count(&self) -> usize {
        self.model_count
    }

    /// Installs a different model-record reader.
    ///
    /// WHY tests only: the guest binary must read the real file, so this
    /// seam is compiled out of the guest build. It exists so the chip
    /// tap and the row hit-test can be pinned against a fixture without
    /// standing up a filesystem.
    #[cfg(test)]
    pub fn set_record_reader(&mut self, reader: fn(&mut StoreApp) -> bool) {
        self.load_record = reader;
    }

    /// Catalogue entries the publisher could not read.
    pub const fn model_dropped(&self) -> u16 {
        self.model_dropped
    }

    /// Whether the device answered the model-record read, and how.
    pub const fn models_status(&self) -> ModelsStatus {
        self.models_status
    }

    /// Reads the device's model registry record into the AI panel.
    ///
    /// WHY the store reads the record and not the catalogue: the record is
    /// the storage service's own publication of what this device found for
    /// each catalogued model -- state, role and the dropped count. The
    /// catalogue describes; the record answers. A refusal is kept as a
    /// refusal and the panel says so rather than showing an empty list.
    pub fn refresh_models(&mut self) -> bool {
        let mut buf = [0u8; MODEL_RECORD_MAX];
        let fd = match interos_std::fs_open(
            "/data/models/registry.state",
            interos_std::FS_READ,
        ) {
            Ok(fd) => fd,
            Err(_) => {
                self.models_status = ModelsStatus::Refused;
                self.model_count = 0;
                return false;
            }
        };
        let read = match interos_std::fs_read(fd, &mut buf) {
            Ok(read) => read,
            Err(_) => {
                let _ = interos_std::fs_close(fd);
                self.models_status = ModelsStatus::Refused;
                self.model_count = 0;
                return false;
            }
        };
        let _ = interos_std::fs_close(fd);
        self.load_model_record(&buf[..read.min(buf.len())])
    }

    /// Installs one parse of a model record into the AI panel.
    ///
    /// WHY a seam: `refresh_models` reads the file and this applies the
    /// bytes, and the host tests share the second half. A test can then
    /// pin the v2 header's dropped count and a legacy v1 header's zero
    /// without standing up a filesystem.
    pub fn load_model_record(&mut self, bytes: &[u8]) -> bool {
        let mut row = [ModelRow::empty(); MAX_MODELS];
        match parse_registry_record(bytes, &mut row) {
            Some((count, dropped)) => {
                self.models = row;
                self.model_count = count;
                self.model_dropped = dropped;
                self.models_status = ModelsStatus::Listed;
                true
            }
            None => {
                self.models_status = ModelsStatus::Refused;
                self.model_count = 0;
                false
            }
        }
    }

    /// The destination on screen.
    pub const fn destination(&self) -> Destination {
        self.destination
    }

    /// Whether the platform answered the last package query, and how.
    pub const fn registry_status(&self) -> RegistryStatus {
        self.registry
    }

    /// How many package rows the Library holds.
    pub const fn package_count(&self) -> usize {
        self.package_count
    }

    /// How many valid rows the last reply held, shown or not.
    pub const fn total_valid(&self) -> usize {
        self.total_valid
    }

    /// Whether whole valid rows were left past the bound.
    pub const fn truncated(&self) -> bool {
        self.total_valid > self.package_count
    }

    /// The held package rows, in the order the registry reported them.
    pub fn packages(&self) -> &[PackageRow] {
        &self.packages[..self.package_count]
    }

    /// The held package row at a position, if there is one.
    pub fn package(&self, index: usize) -> Option<&PackageRow> {
        self.packages[..self.package_count].get(index)
    }

    /// Whether the platform answered the last staged listing, and how.
    pub const fn discover_status(&self) -> DiscoverStatus {
        self.discover
    }

    /// How many staged rows Discover holds.
    pub const fn staged_count(&self) -> usize {
        self.staged_count
    }

    /// How many staged rows the last listing held, shown or not.
    pub const fn staged_total(&self) -> usize {
        self.staged_total
    }

    /// The held staged rows, in the order the listing reported them.
    pub fn staged_rows(&self) -> &[StagedRow] {
        &self.staged[..self.staged_count]
    }

    /// The held staged row at a position, if there is one.
    pub fn staged_row(&self, index: usize) -> Option<&StagedRow> {
        self.staged[..self.staged_count].get(index)
    }

    /// The transient message, or empty when there is none.
    pub fn message(&self) -> &[u8] {
        &self.message[..self.message_len]
    }

    /// The Library scroll offset, in pixels from the first row.
    pub const fn scroll_offset(&self) -> usize {
        self.scroll.offset
    }

    /// Shows a transient message, truncated at its buffer's edge.
    pub fn set_message(&mut self, text: &[u8]) {
        self.message_len = copy_trunc(&mut self.message, text);
    }

    /// Clears the transient message.
    pub fn clear_message(&mut self) {
        self.message_len = 0;
    }

    /// Sets the console log line for the last action, for the shell to emit.
    ///
    /// WHY a separate buffer from the snackbar: the snackbar is drawn on the
    /// screen and clears on the next destination switch, while the console
    /// line is the acceptance/journey marker a QEMU run greps. The shell
    /// emits it once via [`take_log`] and clears it, so it is not a per-frame
    /// print. The app itself stays `#![no_std]` and does not log here, keeping
    /// the pure logic host-testable with no logging side effects.
    pub fn set_log(&mut self, text: &[u8]) {
        self.log_len = copy_trunc(&mut self.log, text);
    }

    /// Takes the pending console log line, clearing it, or `None` if there is none.
    pub fn take_log(&mut self) -> Option<&[u8]> {
        if self.log_len == 0 {
            return None;
        }
        let line = &self.log[..self.log_len];
        self.log_len = 0;
        Some(line)
    }

    /// Moves to a destination.
    ///
    /// WHY switching clears the message, the scroll, and the pending
    /// decision: a snackbar about the Library's registry is not a fact
    /// about Discover, a scroll position is a position in a list the
    /// person has just left, and a confirmation card open over the
    /// staged list is a decision about that list -- carrying any of the
    /// three across would show state measured against a screen that is
    /// no longer on display. Returns whether the destination changed,
    /// which is what a caller repaints on.
    pub fn select_destination(&mut self, destination: Destination) -> bool {
        let changed = destination != self.destination;
        self.destination = destination;
        // WHY a navigation tap returns the storefront to Native: the
        // bar's four slots are the app's destinations (Discover,
        // Library, Create, Activity), while the chip row is the
        // storefront's categories. Two selectors would otherwise show
        // two lists at once -- the bar on one screen, the chips on
        // another -- and a person could not tell which list was current.
        // Leaving by the bar always shows the package list the bar's
        // name promises.
        if changed {
            self.category = StoreCategory::Native;
        }
        self.clear_message();
        self.pending = None;
        self.library_pending = None;
        // WHY the Library scroll range is re-solved here instead of merely
        // preserved: one ScrollState is shared across the tabs, but content_h
        // belongs to the list behind it. Preserving it on a tab switch kept
        // Discover's small content_h (measured 173) behind the Library's 16
        // rows, so max_offset collapsed to 0 and every Library drag read as
        // a navigation gesture -- the list could not be scrolled and the app
        // exited. Re-solving the Library range from the loaded package count
        // (with the trailing stride, exactly as load_from_payload does) keeps
        // max_offset valid for the rows actually shown, so the last row is
        // reachable. Other tabs keep the content_h their own loader set.
        let content_h = if destination == Destination::Library {
            count_line_h() + ROW_GAP + self.package_count * ROW_STRIDE + ROW_STRIDE
        } else {
            self.scroll.content_h
        };
        self.scroll = ScrollState::new(content_h, self.scroll.viewport_h, 0);
        changed
    }

    /// Moves to the destination at a navigation-bar position.
    pub fn select_index(&mut self, index: usize) -> bool {
        match Destination::from_index(index) {
            Some(destination) => self.select_destination(destination),
            None => false,
        }
    }

    /// Replaces the held list with one parse of a registry reply.
    ///
    /// This is the seam the shell's syscall call and the host tests
    /// share: `refresh_packages` hands it the kernel's bytes, a test
    /// hands it a fixture, and both are read by the same rules. The
    /// scroll range is re-solved from the new count and the offset
    /// reset, because an offset into the old list is not a position
    /// in the new one.
    pub fn load_from_payload(&mut self, payload: &[u8]) -> ParseOutcome {
        let outcome = parse_package_registry(payload, &mut self.packages);
        self.package_count = outcome.shown;
        self.total_valid = outcome.total_valid;
        self.registry = RegistryStatus::Listed;
        // content_h includes a trailing stride so the LAST window (first =
        // shown - rows-per-viewport, which is what brings the final row into
        // view) is reachable: with only count_line_h + shown*ROW_STRIDE the
        // max_offset can fall short of (shown - viewport_rows)*ROW_STRIDE by a
        // few px (the viewport shows whole strides plus slack), leaving the
        // final row's window unreachable and the last row undrawable.
        let content_h = count_line_h() + ROW_GAP + outcome.shown * ROW_STRIDE + ROW_STRIDE;
        self.scroll = ScrollState::new(content_h, LIBRARY_VIEWPORT_H, 0);
        outcome
    }

    /// Replaces the held staged list with one parse of a directory
    /// listing, and returns how many rows it kept.
    ///
    /// This is the seam the shell's syscall call and the host tests
    /// share: `load_discover_from_listing` hands it the kernel's bytes,
    /// a test hands it a fixture, and both are read by the same rules.
    /// The verification summaries are not this function's concern: a
    /// row holds no verified fields until `load_discover_verification`
    /// or a test fills them, and a row without them is drawn as
    /// unverified, never as verified.
    pub fn load_discover_from_listing(&mut self, payload: &[u8]) -> StagedParseOutcome {
        let outcome = parse_staged_listing(payload, &mut self.staged);
        self.staged_count = outcome.shown;
        self.staged_total = outcome.total;
        // WHY: a listing that fills the platform's 4 KiB buffer and does not
        // end on a newline is cut; the next entry may be entirely missing.
        // The app must not present that as a complete list with a true total.
        self.listing_truncated = payload.len() >= 4096 && !matches!(payload.last(), Some(b'\n'));
        self.discover = DiscoverStatus::Listed;
        for row in &mut self.staged[..outcome.shown] {
            row.id_len = 0;
            row.version_len = 0;
            row.verified = false;
        }
        let content_h = COUNT_LINE_MAX + ROW_GAP + outcome.shown * ROW_STRIDE;
        self.scroll = ScrollState::new(content_h, LIBRARY_VIEWPORT_H, 0);
        outcome
    }

    /// Applies one verification summary to the staged row the file name
    /// names, or declines it.
    ///
    /// WHY the row is found by file name and not by position: the
    /// listing and the summaries arrive through two different syscalls,
    /// and the only name both of them carry is the file name. A summary
    /// whose name matches no held row is not an error to report -- the
    /// listing the app drew already said what the namespace held, and a
    /// summary for a name it does not hold is the platform's, not the
    /// app's, to reconcile.
    pub fn load_discover_verification(&mut self, path: &[u8], summary: &[u8]) -> bool {
        if self.discover != DiscoverStatus::Listed {
            return false;
        }
        // The listing reports the file name; the verification summary is
        // asked for the path, so the name is compared against the path
        // with the namespace's own prefix.
        let name = match path.strip_prefix(b"/packages/") {
            Some(name) => name,
            None => return false,
        };
        for slot in 0..self.staged_count {
            if self.staged[slot].name() == name {
                return parse_verify_summary(summary, &mut self.staged[slot]);
            }
        }
        false
    }

    /// Verifies every held staged row through the platform and keeps the
    /// answers.
    ///
    /// WHY the whole list and not the visible rows: a row scrolled out
    /// of view is still a row the person could scroll to, and a list
    /// whose off-screen rows are unverified is a list that re-queries
    /// the kernel on every scroll. The loop is bounded by the held
    /// count, which is bounded by the array, so it is one the event
    /// loop can run between frames without growing anything.
    ///
    /// WHY a refusal of one row is kept on the row and not on the
    /// screen: a file that does not verify is a file, and drawing it as
    /// unverified -- with the kernel's own refusal as the reason -- is
    /// the state. Hiding the row would make the namespace say it held
    /// one fewer package than it holds, and softening the refusal would
    /// turn the kernel's answer into a promise.
    pub fn load_discover_verifications(&mut self) {
        if self.discover != DiscoverStatus::Listed {
            return;
        }
        for slot in 0..self.staged_count {
            let mut path = [0u8; MAX_STAGED_NAME_LEN + 10];
            let mut n = 0usize;
            push_bytes(&mut path, &mut n, b"/packages/");
            push_bytes(&mut path, &mut n, self.staged[slot].name());
            let mut summary = [0u8; 256];
            let path_str = match core::str::from_utf8(&path[..n]) {
                Ok(s) => s,
                Err(_) => {
                    self.staged[slot].verified = false;
                    continue;
                }
            };
            match interos_std::verify_package(path_str, &mut summary) {
                Ok(len) => {
                    let _ = self.load_discover_verification(&path[..n], &summary[..len.min(summary.len())]);
                }
                Err(_) => {
                    self.staged[slot].verified = false;
                }
            }
        }
    }

    /// Asks the platform for the package registry, the staged listing,
    /// and the verification of every staged row, in that order.
    ///
    /// WHY the registry first: the staged list is drawn against the
    /// active registry -- a package the registry already reports active
    /// is not a package this screen offers to install -- and a registry
    /// refusal must not be read as "nothing is installed", which is the
    /// Library's own sentence to carry.
    pub fn refresh_discover(&mut self) {
        self.refresh_packages();
        self.refresh_discover_listing();
    }

    /// Completes the Discover refresh after the registry query has run:
    /// lists the staged namespace and verifies every row it held.
    ///
    /// WHY the listing half is its own method: the registry query is
    /// the Library's own syscall, and the shell logs its answer at
    /// boot. This method is the listing half, so each side asks what
    /// it is the one to ask, and the shell's log lines describe what
    /// the shell asked while the destination's sentences describe
    /// what the platform answered.
    pub fn refresh_discover_listing(&mut self) {
        let mut buf = [0u8; 4096];
        match interos_std::fs_list("/packages", &mut buf) {
            Ok(n) => {
                self.load_discover_from_listing(&buf[..n.min(buf.len())]);
            }
            Err(_) => {
                self.discover = DiscoverStatus::Refused;
                self.staged_count = 0;
                self.staged_total = 0;
                self.set_message(DISCOVER_REFUSED_SENTENCE);
                return;
            }
        }
        self.load_discover_verifications();
    }

    /// The row the confirmation card is drawn for, if any.
    pub const fn pending_row(&self) -> Option<usize> {
        self.pending
    }

    /// Whether the staged row at `index` is already active in the
    /// registry the app last read, so the screen does not offer to
    /// install what the platform already holds.
    ///
    /// WHY the match is on the verified identifier and not the file
    /// name: the registry's identifier is the package id without its
    /// `.rapp` extension, and the file name is the identifier with it.
    /// A match on the file name could never hold, and an unverified row
    /// has no identifier to match against at all -- so an unverified row
    /// is never "active", and the screen still offers the decision for a
    /// file the registry has not named.
    pub fn staged_is_active(&self, index: usize) -> bool {
        let Some(row) = self.staged.get(index) else {
            return false;
        };
        if !row.verified {
            return false;
        }
        self.packages[..self.package_count]
            .iter()
            .any(|p| p.id() == row.id())
    }

    /// Opens the confirmation card for the staged row under a tap.
    ///
    /// WHY the row must be verified first: the card names the
    /// identifier and the version, and both come from the platform's
    /// verification. A row the platform has not verified carries no
    /// identifier to name, and a tap on it is reported as the file the
    /// platform refused, not as a package the app is about to install.
    pub fn open_confirm(&mut self, index: usize) -> bool {
        let Some(row) = self.staged.get(index) else {
            return false;
        };
        if !row.verified {
            self.set_message(
                b"Install refused: the platform has not verified this file. The list shows what it verified.",
            );
            return false;
        }
        self.pending = Some(index);
        true
    }

    /// Closes the confirmation card without installing.
    pub fn cancel_confirm(&mut self) -> bool {
        self.pending.take().is_some()
    }

    /// Opens the Library detail card for an installed row.
    ///
    /// WHY no verification gate here: the Library shows rows the platform
    /// registry already reports as installed, so the row is an installed
    /// package by definition; the platform's own refusal (system package,
    /// in use, version) is the answer this card surfaces, exactly as the
    /// install card surfaces the installer's answer. The tap only opens the
    /// card; the action runs on a second, explicit tap on its button.
    pub fn open_library_confirm(&mut self, index: usize) -> bool {
        if index >= self.package_count {
            return false;
        }
        // Log the row the card opened for, so a QEMU journey can assert the
        // tap landed on a real row (and which one) before acting on it.
        let mut scratch = [0u8; MESSAGE_MAX];
        let mut n = 0usize;
        push_bytes(&mut scratch, &mut n, b"[AGENT_STORE] Library card: ");
        if let Some(row) = self.package(index) {
            push_bytes(&mut scratch, &mut n, row.id());
        }
        self.set_log(&scratch[..n]);
        self.library_pending = Some(index);
        true
    }

    /// Closes the Library detail card without acting.
    pub fn cancel_library_confirm(&mut self) -> bool {
        self.library_pending.take().is_some()
    }

    /// Whether the installed row at `index` has a newer verified staged build.
    pub fn library_row_has_update(&self, index: usize) -> bool {
        let Some(row) = self.package(index) else {
            return false;
        };
        newer_staged_index(&self.staged, self.staged_count, row.id(), row.version())
            .is_some()
    }

    /// The Library detail card's layout: the card and its controls.
    ///
    /// WHY one derivation for the tap and the paint: the card is drawn by
    /// `render_library_card` and answered by `handle_tap`, and a control a
    /// person sees is the control that answers. Up to three stacked buttons
    /// (Uninstall, an optional Update-to-newer, Cancel) are laid out bottom-up
    /// with a gap between them, each at least the touch target. `has_update`
    /// selects two or three buttons; the card height fits the count.
    pub fn library_confirm_layout_for(
        screen_w: usize,
        screen_h: usize,
        has_update: bool,
    ) -> (Rect, Rect, Rect, Option<Rect>) {
        let pad = spacing::LG.min(screen_w / 2);
        let theme = &THEME;
        let body = body_rect_for(screen_w, screen_h);
        let button_h = theme.touch.min_target;
        let inner_pad = theme.spacing.lg;
        let gap = theme.spacing.md;
        let button_count = if has_update { 3 } else { 2 };
        let content_h = inner_pad * 2
            + typography::BODY_LINE_PX * 2
            + typography::CAPTION_LINE_PX
            + theme.spacing.sm
            + gap * (button_count - 1)
            + button_h * button_count;
        let card_h = content_h.min(body.h);
        let card = Rect::new(body.x, body.y, body.w, card_h);
        let w = card.w.saturating_sub(pad * 2);
        let x = card.x + pad;
        // Bottom-up: Cancel lowest, Uninstall above it, Update above that.
        let bottom = card.y + card.h - inner_pad;
        let cancel_y = bottom.saturating_sub(button_h);
        let uninstall_y = cancel_y.saturating_sub(gap + button_h);
        let update_y = uninstall_y.saturating_sub(gap + button_h);
        let cancel = Rect::new(x, cancel_y, w, button_h);
        let uninstall = Rect::new(x, uninstall_y, w, button_h);
        let update = if has_update {
            Some(Rect::new(x, update_y, w, button_h))
        } else {
            None
        };
        (card, cancel, uninstall, update)
    }

    /// The layout for the currently open Library card, from its own row.
    pub fn library_card_layout(&self, index: usize) -> (Rect, Rect, Rect, Option<Rect>) {
        Self::library_confirm_layout_for(
            LOGICAL_WIDTH,
            LOGICAL_HEIGHT,
            self.library_row_has_update(index),
        )
    }

    /// The Library's first row at the reference size: the count line plus gap.
    ///
    /// WHY a shared derivation with the paint: `render_library` draws rows
    /// below the count line, and the tap must measure the same gap.
    pub fn library_row_start_for(&self, screen_w: usize) -> usize {
        let body = body_rect_for(screen_w, LOGICAL_HEIGHT);
        body.y + count_line_h() + ROW_GAP
    }

    /// Uninstalls the installed row the Library detail card is drawn for.
    ///
    /// WHY the consent is `true`: the card button tap is the person's
    /// explicit decision, the same consent event the install card's button
    /// is. The kernel re-checks the capability, the consent, the id, the
    /// registry and the live-process/dependency rules, and this app shows
    /// the answer it is given. The row is never removed optimistically:
    /// after the answer the registry is re-read, so the redraw shows the
    /// platform's actual state (a refusal leaves the row installed).
    pub fn confirm_uninstall(&mut self) -> bool {
        let Some(index) = self.library_pending else {
            return false;
        };
        let Some(row) = self.package(index) else {
            self.library_pending = None;
            return false;
        };
        let mut id_buf = [0u8; MAX_ID_LEN];
        let id_len = row.id().len().min(MAX_ID_LEN);
        id_buf[..id_len].copy_from_slice(&row.id()[..id_len]);
        let id: &[u8] = &id_buf[..id_len];
        self.library_pending = None;
        let id_str = match core::str::from_utf8(id) {
            Ok(s) => s,
            Err(_) => {
                self.set_message(b"Uninstall refused: the package identifier is not usable text.");
                self.set_log(b"[AGENT_STORE] Uninstall REFUSED_BAD_ID");
                return true;
            }
        };
        let outcome = interos_std::package_uninstall(id_str, true);
        // Re-read the registry so the redraw reflects the platform, not a
        // local guess.
        self.refresh_packages();
        let report = match outcome {
            Ok(()) => PackageActionReport::Succeeded,
            Err(code) => map_package_code(code),
        };
        let mut scratch = [0u8; MESSAGE_MAX];
        let n = build_action_message(b"Uninstall", id, report, &mut scratch);
        self.set_message(&scratch[..n]);
        let log_n = build_action_log(b"Uninstall", id, report, &mut scratch);
        self.set_log(&scratch[..log_n]);
        true
    }

    /// Updates the installed row to the newest verified staged build of it.
    ///
    /// WHY it uses the staged file name (minus `.rapp`) as the syscall
    /// identifier: the install syscall reads `/packages/<id>.rapp`, so the
    /// identifier must be the file name the listing reported, exactly as
    /// `confirm_install` does. The row is matched to the installed package
    /// by its verified id and only offered when it is strictly newer and
    /// verified (`newer_staged_index`); a downgrade or an equal build is
    /// never offered as an update, and the kernel's monotonic version and
    /// signer checks remain the final authority.
    pub fn confirm_update(&mut self) -> bool {
        let Some(index) = self.library_pending else {
            return false;
        };
        let Some(row) = self.package(index) else {
            self.library_pending = None;
            return false;
        };
        let mut id_buf = [0u8; MAX_ID_LEN];
        let id_len = row.id().len().min(MAX_ID_LEN);
        id_buf[..id_len].copy_from_slice(&row.id()[..id_len]);
        let mut ver_buf = [0u8; MAX_VERSION_LEN];
        let ver_len = row.version().len().min(MAX_VERSION_LEN);
        ver_buf[..ver_len].copy_from_slice(&row.version()[..ver_len]);
        let id = &id_buf[..id_len];
        let installed_version = &ver_buf[..ver_len];
        let staged_idx = match newer_staged_index(
            &self.staged,
            self.staged_count,
            id,
            installed_version,
        ) {
            Some(i) => i,
            None => {
                self.library_pending = None;
                self.set_message(
                    b"No update available: the platform has no newer verified build of this package.",
                );
                self.set_log(b"[AGENT_STORE] Update REFUSED_NO_NEWER");
                return false;
            }
        };
        let staged = &self.staged[staged_idx];
        let name = &staged.name[..staged.name_len as usize];
        let file_id_len = name.len().saturating_sub(5);
        let mut file_id_buf = [0u8; MAX_STAGED_NAME_LEN];
        file_id_buf[..file_id_len].copy_from_slice(&name[..file_id_len]);
        self.library_pending = None;
        let outcome = match core::str::from_utf8(&file_id_buf[..file_id_len]) {
            Ok(s) => interos_std::package_install(s, true),
            Err(_) => {
                self.set_message(b"Update refused: the staged file name is not usable text.");
                self.set_log(b"[AGENT_STORE] Update REFUSED_BAD_ID");
                return true;
            }
        };
        // Re-read both listings so the redraw reflects the platform.
        self.refresh_discover();
        self.refresh_packages();
        let report = match outcome {
            Ok(()) => PackageActionReport::Succeeded,
            Err(code) => map_package_code(code),
        };
        let mut scratch = [0u8; MESSAGE_MAX];
        let n = build_action_message(b"Update", id, report, &mut scratch);
        self.set_message(&scratch[..n]);
        let log_n = build_action_log(b"Update", id, report, &mut scratch);
        self.set_log(&scratch[..log_n]);
        true
    }

    /// Installs the staged row the confirmation card is drawn for.
    ///
    /// WHY the consent is passed as `true` here and nowhere else: the
    /// consent event is the person's own tap on the card this function
    /// answers, and the kernel's install path takes that tap as the
    /// `user_consent` it checks -- the same precedent Agent Manager's
    /// install button runs on. The kernel does not broker the consent;
    /// it checks the capability, the consent flag, the bytes, and the
    /// registry, and this app shows the answer it is given.
    ///
    /// WHY the identifier is the file name without its extension: the
    /// install syscall reads `/packages/{id}.rapp`, so the identifier it
    /// is handed must be the file name the listing reported with the
    /// extension the namespace itself adds. The verified identifier is
    /// what the row shows the person, and for every package the
    /// platform accepted the two agree; when they disagree the kernel's
    /// own id-match check is the one that refuses, with its own error.
    pub fn confirm_install(&mut self) -> bool {
        let Some(index) = self.pending.take() else {
            return false;
        };
        let Some(row) = self.staged.get(index) else {
            return false;
        };
        if !row.verified {
            self.set_message(b"Install refused: the platform has not verified this file.");
            return false;
        }
        let name = row.name();
        let id_len = name.len().saturating_sub(5);
        let id = &name[..id_len];
        let Ok(id_str) = core::str::from_utf8(id) else {
            self.set_message(b"Install refused: the file name is not a usable package identifier.");
            return false;
        };
        let ok = interos_std::package_install(id_str, true).is_ok();
        // Whatever the answer, the device's state has moved: the list
        // the app draws is the registry's and the namespace's, and both
        // may have changed. A refusal re-reads the list it came from; a
        // success draws the package in the Library.
        self.refresh_discover();
        if ok {
            self.set_message(b"Install finished. The package is now active in the platform registry.");
        } else {
            self.set_message(b"Install refused by the platform. The staged file is unchanged and can be retried.");
        }
        true
    }

    /// Asks the platform for the package registry and loads the reply.
    ///
    /// A refusal is kept as a refusal: the held list is cleared and
    /// the status says the registry could not be read, so the Library
    /// shows that sentence instead of an empty list it did not earn.
    /// Returns whether the platform answered.
    pub fn refresh_packages(&mut self) -> bool {
        let mut buf = [0u8; 4096];
        match interos_std::package_registry(&mut buf) {
            Ok(n) => {
                self.load_from_payload(&buf[..n.min(buf.len())]);
                true
            }
            Err(_) => {
                self.registry = RegistryStatus::Refused;
                self.package_count = 0;
                self.total_valid = 0;
                self.scroll = ScrollState::new(0, LIBRARY_VIEWPORT_H, 0);
                self.set_message(REGISTRY_REFUSED_SENTENCE);
                false
            }
        }
    }

    /// The Library's count line: how many packages there are, and --
    /// when the bound cut the list -- how many of them are shown.
    ///
    /// WHY the total is printed rather than only the shown count: a
    /// list that stops at the bound without saying so reads as a
    /// complete list, and a complete-looking list of twenty-four over
    /// a device holding thirty is a false statement by omission.
    pub fn write_count_line(&self, out: &mut [u8]) -> usize {
        let mut n = 0usize;
        n += format_u32(self.package_count as u32, &mut out[n..]);
        if self.truncated() {
            push_bytes(out, &mut n, b" of ");
            n += format_u32(self.total_valid as u32, &mut out[n..]);
            push_bytes(out, &mut n, b" installed packages shown");
        } else if self.total_valid == 1 {
            push_bytes(out, &mut n, b" installed package");
        } else {
            push_bytes(out, &mut n, b" installed packages");
        }
        n
    }

    /// Whether whole valid staged rows were left past the bound.
    pub const fn staged_truncated(&self) -> bool {
        self.staged_total > self.staged_count
    }

    /// Whether the platform's listing itself ended mid-entry.
    ///
    /// WHY this is separate from `staged_truncated`: the array bound cuts whole
    /// rows and can still report their true total, but a 4 KiB listing cut
    /// mid-line hides the fact that more entries may follow. The count line
    /// must not then claim a total the app could not see. This detects a cut
    /// tail (the kernel's listing buffer filled and the last line is not
    /// newline-terminated); a boundary-exact cut needs a kernel-side status
    /// flag and is a documented follow-up.
    pub const fn listing_truncated(&self) -> bool {
        self.listing_truncated
    }

    /// Discover's count line: how many staged packages there are, and
    /// -- when the bound cut the list -- how many of them are shown.
    /// The same honest rule as the Library's count line, applied to the
    /// staged list.
    pub fn write_discover_count_line(&self, out: &mut [u8]) -> usize {
        let mut n = 0usize;
        n += format_u32(self.staged_count as u32, &mut out[n..]);
        if self.listing_truncated() {
            // WHY: the platform cut the listing, so any total would be a
            // guess. Say how many rows were drawn and that the list was cut.
            push_bytes(out, &mut n, b" staged packages shown (listing truncated)");
        } else if self.staged_truncated() {
            push_bytes(out, &mut n, b" of ");
            n += format_u32(self.staged_total as u32, &mut out[n..]);
            push_bytes(out, &mut n, b" staged packages shown");
        } else if self.staged_total == 1 {
            push_bytes(out, &mut n, b" staged package");
        } else {
            push_bytes(out, &mut n, b" staged packages");
        }
        n
    }

    /// Answers a tap: a press on the navigation bar moves to the
    /// destination under it, a press on a staged row opens the
    /// confirmation card for it, and the confirmation card's own
    /// controls answer the decision. Returns whether anything changed.
    ///
    /// The hit test is the bar's own (`BottomNavBar::hit_test`) at the
    /// reference size the shell always runs, so the plate a person
    /// sees is the plate that answers.
    pub fn handle_tap(&mut self, x: u32, y: u32) -> bool {
        let items = nav_items();
        let bar = BottomNavBar::new(
            nav_rect_for(LOGICAL_WIDTH, LOGICAL_HEIGHT),
            &items,
            self.destination.index(),
        );
        if let Some(index) = bar.hit_test(x as usize, y as usize) {
            // The bar answers its own row even when the confirmation
            // card is open: the card is the body's content, and the bar
            // is the bar. Leaving the body while a decision is pending
            // cancels the card, because the tap that left it was a
            // decision to look elsewhere.
            let changed = self.select_index(index);
            if changed {
                self.pending = None;
            }
            return changed;
        }
        // The chip row is answered before any row of the body, and only
        // while no confirmation card is open: the card is the screen's
        // one decision, and the chips are not one of its controls.
        let card_open = self.pending.is_some() || self.library_pending.is_some();
        if !card_open {
            for (index, chip) in category_chip_rects(LOGICAL_WIDTH).iter().enumerate() {
                if chip.contains(x as usize, y as usize) {
                    return self.set_category(index);
                }
            }
            // The AI panel owns the body: a tap on a row names it and
            // sends the person to the Agent Manager, which owns the
            // install, load and chat verbs. A tap anywhere else in the
            // body is not a row, so it declines rather than reaching
            // into a list the panel is not showing.
            if self.category == StoreCategory::Ai {
                let body = body_rect_for(LOGICAL_WIDTH, LOGICAL_HEIGHT);
                if body.contains(x as usize, y as usize) {
                    if let Some(index) = self.models_row_at(body, y as usize) {
                        if let Some(row) = self.models.get(index) {
                            let mut scratch = [0u8; MESSAGE_MAX];
                            let mut n = 0usize;
                            push_bytes(&mut scratch, &mut n, b"[AGENT_STORE] AI row: ");
                            push_bytes(&mut scratch, &mut n, row.id().as_bytes());
                            push_bytes(&mut scratch, &mut n, b" -- managed by the Agent Manager.");
                            self.set_message(&scratch[..n]);
                            self.set_log(&scratch[..n]);
                        }
                        return true;
                    }
                    return false;
                }
                return false;
            }
        }
        // Library: a tap on a row opens its detail card, and while the card
        // is open its controls are the only answers. It mirrors the Discover
        // install card's pattern (one decision, closed by its own controls)
        // but acts on the installed registry rather than a staged file.
        if self.destination == Destination::Library {
            if let Some(index) = self.library_pending {
                let (_card, cancel, uninstall, update) = self.library_card_layout(index);
                let in_uninstall = uninstall.contains(x as usize, y as usize);
                let in_cancel = cancel.contains(x as usize, y as usize);
                let in_update = update.map_or(false, |r| r.contains(x as usize, y as usize));
                if in_uninstall {
                    return self.confirm_uninstall();
                }
                if in_update {
                    return self.confirm_update();
                }
                if in_cancel {
                    return self.cancel_library_confirm();
                }
                return false;
            }
            // Not on a card: a tap on a Library row opens its detail card.
            let body = body_rect_for(LOGICAL_WIDTH, LOGICAL_HEIGHT);
            if !body.contains(x as usize, y as usize) {
                return false;
            }
            let row_start = self.library_row_start_for(LOGICAL_WIDTH);
            if (y as usize) < row_start {
                return false;
            }
            let first = self.scroll.offset / ROW_STRIDE;
            let rel = y as usize - row_start;
            let index = first + rel / ROW_STRIDE;
            if index >= self.package_count {
                return false;
            }
            if rel % ROW_STRIDE > ROW_HEIGHT {
                return false;
            }
            return self.open_library_confirm(index);
        }
        if self.destination != Destination::Discover {
            return false;
        }
        if let Some(_index) = self.pending {
            // The card is open: its controls are the only answers, and
            // a tap anywhere else on the screen is a tap the card does
            // not have, so it declines -- a confirm that needed
            // pressing twice would be a confirm that is not one.
            let (_, cancel, confirm) = Self::confirm_layout_for(LOGICAL_WIDTH, LOGICAL_HEIGHT);
            let in_confirm = confirm.contains(x as usize, y as usize);
            let in_cancel = cancel.contains(x as usize, y as usize);
            if in_confirm {
                return self.confirm_install();
            }
            if in_cancel {
                return self.cancel_confirm();
            }
            return false;
        }
        // A row tap: the row the finger is over, if the row is one the
        // app holds and the body holds it at the scrolled offset. The
        // rows sit below the supply sentence, so the offset the render
        // uses -- the sentence's height plus the count-line and the gap --
        // is the same offset the tap measures, and the row the finger is
        // over is the row the screen draws.
        let body = body_rect_for(LOGICAL_WIDTH, LOGICAL_HEIGHT);
        if !body.contains(x as usize, y as usize) {
            return false;
        }
        let row_start = self.discover_row_start_for(LOGICAL_WIDTH);
        if (y as usize) < row_start {
            return false;
        }
        let first = self.scroll.offset / ROW_STRIDE;
        let rel = y as usize - row_start;
        let row = rel / ROW_STRIDE;
        let index = first + row;
        if index >= self.staged_count {
            return false;
        }
        // The row must actually reach the tap: a gap between two rows
        // is not a row.
        if rel % ROW_STRIDE > ROW_HEIGHT {
            return false;
        }
        self.open_confirm(index)
    }

    /// The Discover count line, when the body is listing: the supply
    /// sentence's height plus the count-line height and gap, which is
    /// the gap the rows start below.
    ///
    /// WHY a shared derivation for the tap and the paint: the render
    /// draws the rows below the sentence and the count line, and the
    /// tap handler must measure the same gap to find the row under the
    /// finger. One method owns the gap so the two cannot drift.
    pub fn discover_row_start_for(&self, screen_w: usize) -> usize {
        let body = body_rect_for(screen_w, LOGICAL_HEIGHT);
        let sentence_h = discover_supply_height(screen_w);
        let count_h = if self.staged_total > 1 { count_line_h() + ROW_GAP } else { 0 };
        body.y + sentence_h + count_h
    }

    /// The confirmation card's layout at a screen size: the card, and
    /// the two controls drawn inside it.
    ///
    /// WHY one derivation for the tap and the paint: the card is drawn
    /// by `render_confirm_card` and answered by `handle_tap`, and a
    /// control a person sees is the control that answers. The card is
    /// anchored at the body's top, tall enough for the name, the
    /// identifier, the version line, and the two stacked controls.
    pub fn confirm_layout_for(screen_w: usize, screen_h: usize) -> (Rect, Rect, Rect) {
        let pad = spacing::LG.min(screen_w / 2);
        let theme = &THEME;
        let body = body_rect_for(screen_w, screen_h);
        let button_h = theme.touch.min_target;
        let inner_pad = theme.spacing.lg;
        let content_h = inner_pad * 2
            + typography::BODY_LINE_PX * 2
            + typography::CAPTION_LINE_PX
            + theme.spacing.sm
            + button_h * 2
            + theme.spacing.md;
        let card_h = content_h.min(body.h);
        let card = Rect::new(body.x, body.y, body.w, card_h);
        let w = card.w.saturating_sub(pad * 2);
        let confirm = Rect::new(
            card.x + pad,
            card.y + card.h.saturating_sub(inner_pad + button_h),
            w,
            button_h,
        );
        let cancel = Rect::new(
            card.x + pad,
            card.y + card.h.saturating_sub(inner_pad + button_h * 2 + theme.spacing.md),
            w,
            button_h,
        );
        (card, cancel, confirm)
    }

    /// Answers a drag over the body by scrolling it.
    ///
    /// The offset is snapped down to a row stride after the platform
    /// scroll state clamps it, so the first row drawn always starts
    /// flush at the body's top. Returns whether the offset moved,
    /// which is what a caller repaints on.
    pub fn handle_body_drag(&mut self, x: u32, y: u32, dy: i32) -> bool {
        // A drag that lands while the confirmation card is open is not a
        // scroll: the card is the screen's one decision, and a scroll
        // behind it would move the rows the decision is about. The card
        // is closed by its own controls, not by a swipe.
        if self.pending.is_some() || self.library_pending.is_some() {
            return false;
        }
        // A drag that lands on a chip is a category change, not a
        // scroll: the chip row is a row of buttons, and scrolling it
        // would move the controls the finger is on. The drag carries
        // only its current position, so this checks where the finger is
        // now; a drag that began on a chip and slid off it scrolls from
        // there rather than guessing the press.
        for chip in category_chip_rects(LOGICAL_WIDTH).iter() {
            if chip.contains(x as usize, y as usize) {
                return false;
            }
        }
        let body = body_rect_for(LOGICAL_WIDTH, LOGICAL_HEIGHT);
        if !body.contains(x as usize, y as usize) {
            return false;
        }
        let before = self.scroll.offset;
        // Move by the drag (dy<0 reveals lower rows), then snap to the NEAREST
        // row stride and clamp to the reachable max AFTER snapping. WHY
        // nearest and not floor: the previous floor-snapped AFTER the clamp,
        // so a drag smaller than one stride (e.g. -100px) rounded the offset
        // back to 0, `offset == before`, and the caller read that as "not a
        // scroll" and exited the app as a navigation gesture. Rounding to the
        // nearest stride makes even a sub-stride drag move the list. Clamping
        // AFTER the snap (not before) keeps the max reachable offset intact so
        // the final rows can be scrolled to. Returns whether the offset moved.
        let moved = if dy < 0 {
            self.scroll.offset + (dy.unsigned_abs() as usize)
        } else {
            self.scroll.offset.saturating_sub(dy as usize)
        };
        let max = self.scroll.max_offset();
        let snapped = ((moved + ROW_STRIDE / 2) / ROW_STRIDE) * ROW_STRIDE;
        self.scroll.offset = snapped.min(max);
        let moved_flag = self.scroll.offset != before;
        moved_flag
    }

    /// Paints the whole screen into `surface`.
    ///
    /// The surface is cleared to the theme's page, the destination's
    /// body is drawn, and the navigation bar is drawn last so no body
    /// content can paint over it. A transient message floats above
    /// the bar only while it stands, and the body gives up its rows
    /// to make room for it rather than drawing under it.
    pub fn render(&self, surface: &mut Surface) {
        // WHY the pool is reset at the frame's head: the outline face
        // caches placed runs process-wide, and a caller painting a
        // whole frame asks for text the last frame also asked for.
        // Agent Manager resets at the head of its repaint for the
        // same reason; a stale placement from a previous screen must
        // not be handed to this one's run of the same words.
        outline_text::reset_slot_pool();

        let theme = &THEME;
        let w = surface.width();
        let h = surface.height();
        let total = w.saturating_mul(h);
        let pixels = surface.pixels_mut();
        let fill_to = total.min(pixels.len());
        pixels[..fill_to].fill(theme.surface);

        let pad = spacing::LG.min(w / 2);
        let screen = Rect::new(0, 0, w, h);
        let nav = nav_rect_for(w, h);

        // The app title, then the destination's name under it. Both
        // are drawn, not implied by the bar: the bar says where a
        // person can go, the heading says where they are.
        let mut y = HEADER_TOP.min(h);
        draw_text(
            surface,
            pad,
            y,
            typography::TITLE_SCALE,
            b"Agent Store",
            theme.on_surface,
            false,
        );
        y = y.saturating_add(typography::TITLE_LINE_PX + theme.spacing.md);
        draw_text(
            surface,
            pad,
            y,
            typography::SECTION_SCALE,
            self.destination.title().as_bytes(),
            theme.on_surface_variant,
            false,
        );
        y = y.saturating_add(typography::SECTION_LINE_PX + theme.spacing.md);

        // The storefront's category chips: the four kinds this store can
        // show, with the row count each holds on the current destination.
        // The chips sit exactly where `category_chip_rects` says, and the
        // body starts below them (`BODY_TOP_REF` adds the same row).
        for (index, chip) in category_chip_rects(w).iter().enumerate() {
            let Some(category) = StoreCategory::from_index(index) else {
                continue;
            };
            let mut label = [0u8; 24];
            let mut len = 0usize;
            len += copy_into(&mut label[len..], category.label());
            label[len] = b' ';
            len += 1;
            len += format_count(self.category_count(category), &mut label[len..]);
            button(
                surface,
                theme,
                *chip,
                &label[..len],
                typography::CAPTION_SCALE,
                if category == self.category {
                    ButtonKind::Primary
                } else {
                    ButtonKind::Secondary
                },
            );
        }
        y = y.saturating_add(CATEGORY_ROW_H);

        let message_h = if self.message_len > 0 {
            theme.touch.min_target + theme.spacing.md
        } else {
            0
        };
        let body_bottom = nav.y.saturating_sub(theme.spacing.sm + message_h);
        let body = Rect::new(
            pad,
            y.min(body_bottom),
            w.saturating_sub(pad * 2),
            body_bottom.saturating_sub(y),
        );

        // A category other than Native replaces the body: its panel is the
        // same wherever the bottom bar points, and the bar's destinations
        // return to Native (a nav tap resets the category), so the two
        // navigations never show two lists at once.
        if self.category != StoreCategory::Native {
            self.render_category_panel(surface, body);
        } else {
            match self.destination {
                Destination::Library => self.render_library(surface, body),
                Destination::Discover => {
                    if let Some(index) = self.pending {
                        self.render_confirm_card(surface, body, index);
                    } else {
                        self.render_discover(surface, body);
                    }
                }
                other => {
                    if let Some(sentence) = unavailable_sentence(other) {
                        render_notice(surface, body, b"Not available yet", sentence, theme.warning);
                    }
                }
            }
        }

        if self.message_len > 0 {
            let pill_h = theme.touch.min_target;
            let pill_y = nav.y.saturating_sub(theme.spacing.md + pill_h);
            let pill = Rect::new(pad, pill_y, body.w, pill_h);
            Snackbar::new(pill, self.message()).draw(surface, theme);
        }

        let items = nav_items();
        BottomNavBar::layout(screen, &items, self.destination.index(), NAV_BAR_HEIGHT)
            .draw(surface, theme);
    }

    /// Paints the panel for a non-Native category.
    ///
    /// WHY two categories have no rows: the AI panel lists the device's own
    /// model record, which is real; PWA and AMCP have no on-device source
    /// in this tree, and their panels say exactly that instead of drawing
    /// an empty list that would read as "nothing is published" rather than
    /// "nothing can be listed yet".
    fn render_category_panel(&self, surface: &mut Surface, body: Rect) {
        let theme = &THEME;
        match self.category {
            StoreCategory::Ai => self.render_models(surface, body),
            other => {
                if let Some(sentence) = category_empty_sentence(other) {
                    render_notice(surface, body, other.label(), sentence, theme.on_surface_variant);
                }
            }
        }
    }

    /// The y at which the AI panel's rows start: the wrapped supply
    /// sentence, the gap under it, and nothing else.
    ///
    /// WHY one derivation: the paint and the tap must agree, so the row
    /// under a finger is the row the panel drew. The sentence wraps by
    /// exactly the rule the panel uses, which is why this is a function
    /// and not a constant.
    fn models_list_top(body: Rect) -> usize {
        let mut lines: [&[u8]; NOTICE_MAX_LINES] = [b""; NOTICE_MAX_LINES];
        let supply_lines = font::wrap_text(
            AI_SUPPLY_SENTENCE,
            typography::CAPTION_SCALE,
            body.w,
            NOTICE_MAX_LINES,
            &mut lines,
        );
        body.y
            .saturating_add(supply_lines * typography::CAPTION_LINE_PX)
            .saturating_add(THEME.spacing.sm)
    }

    /// The model row under a y in the body, using the same top the panel
    /// paints from. `None` when the finger is above the rows, past the
    /// last row, or in the gap between two rows.
    fn models_row_at(&self, body: Rect, y: usize) -> Option<usize> {
        let top = Self::models_list_top(body);
        if y < top {
            return None;
        }
        let rel = y - top;
        let index = rel / ROW_STRIDE;
        if index >= self.model_count {
            return None;
        }
        if rel % ROW_STRIDE > ROW_HEIGHT {
            return None;
        }
        Some(index)
    }

    /// Paints the AI panel: the model rows the device's record names.
    fn render_models(&self, surface: &mut Surface, body: Rect) {
        let theme = &THEME;
        match self.models_status {
            ModelsStatus::NotQueried => {
                render_notice(
                    surface,
                    body,
                    b"AI",
                    b"No model-record read has run yet. The device's model registry record is read when this screen loads.",
                    theme.on_surface_variant,
                );
                return;
            }
            ModelsStatus::Refused => {
                render_notice(surface, body, b"AI unavailable", AI_REFUSED_SENTENCE, theme.warning);
                return;
            }
            ModelsStatus::Listed => {}
        }
        let mut lines: [&[u8]; NOTICE_MAX_LINES] = [b""; NOTICE_MAX_LINES];
        let supply_lines = font::wrap_text(
            AI_SUPPLY_SENTENCE,
            typography::CAPTION_SCALE,
            body.w,
            NOTICE_MAX_LINES,
            &mut lines,
        );
        let mut y = body.y;
        for line in &lines[..supply_lines] {
            draw_text(
                surface,
                body.x,
                y,
                typography::CAPTION_SCALE,
                line,
                theme.on_surface_variant,
                false,
            );
            y = y.saturating_add(typography::CAPTION_LINE_PX);
        }
        y = y.saturating_add(THEME.spacing.sm);
        let bottom = body.y.saturating_add(body.h);
        let mut index = 0usize;
        while index < self.model_count {
            if y.saturating_add(ROW_HEIGHT) > bottom {
                break;
            }
            let row = &self.models[index];
            let widget = ListRow::new(row.id().as_bytes())
                .with_subtitle(row.role_word())
                .with_trailing(row.state_word());
            let row_rect = Rect::new(body.x, y, body.w, ROW_HEIGHT);
            list_row(surface, theme, row_rect, &widget);
            y = y.saturating_add(ROW_STRIDE);
            index += 1;
        }
        if self.model_count == 0 {
            render_notice(
                surface,
                Rect::new(body.x, y, body.w, bottom.saturating_sub(y)),
                b"No models",
                b"The device's model registry record names no model. Provision a model on the data disk or through the Agent Manager.",
                theme.on_surface_variant,
            );
        } else if self.model_dropped > 0 {
            let mut line = [0u8; 128];
            let mut n = 0usize;
            n += copy_into(&mut line[n..], b"The catalogue holds ");
            n += format_count(self.model_dropped as usize, &mut line[n..]);
            n += copy_into(&mut line[n..], b" more model(s) this device could not read.");
            draw_text(
                surface,
                body.x,
                y.saturating_add(THEME.spacing.sm),
                typography::CAPTION_SCALE,
                &line[..n],
                theme.warning,
                false,
            );
        }
    }

    /// Paints the Library body: the count line over the held rows, or
    /// the honest sentence for the state the registry is in.
    fn render_library(&self, surface: &mut Surface, body: Rect) {
        let theme = &THEME;
        match self.registry {
            RegistryStatus::NotQueried => {
                render_notice(
                    surface,
                    body,
                    b"Library",
                    LIBRARY_NOT_QUERIED_SENTENCE,
                    theme.on_surface_variant,
                );
                return;
            }
            RegistryStatus::Refused => {
                render_notice(
                    surface,
                    body,
                    b"Library unavailable",
                    REGISTRY_REFUSED_SENTENCE,
                    theme.warning,
                );
                return;
            }
            RegistryStatus::Listed => {}
        }
        if let Some(index) = self.library_pending {
            self.render_library_card(surface, body, index);
            return;
        }
        if self.package_count == 0 {
            render_notice(
                surface,
                body,
                b"No installed packages",
                LIBRARY_EMPTY_SENTENCE,
                theme.on_surface_variant,
            );
            return;
        }

        let mut line = [0u8; COUNT_LINE_MAX];
        let line_len = self.write_count_line(&mut line);
        draw_text(
            surface,
            body.x,
            body.y,
            typography::BODY_SCALE,
            &line[..line_len],
            theme.on_surface_variant,
            false,
        );

        let first = (self.scroll.offset / ROW_STRIDE).min(self.package_count);
        let mut y = body.y.saturating_add(count_line_h() + ROW_GAP);
        let bottom = body.y.saturating_add(body.h);
        let mut index = first;
        while index < self.package_count {
            if y.saturating_add(ROW_HEIGHT) > bottom {
                break;
            }
            let row = &self.packages[index];
            let mut widget = ListRow::new(row.display_name());
            if !row.version().is_empty() {
                widget = widget.with_subtitle(row.version());
            }
            if !row.state().is_empty() {
                widget = widget.with_trailing(row.state());
            }
            // The registry's icon token as the row's badge, drawn by this
            // app because `ListRow` has no leading slot: a small resting
            // card with the token centred in it, and the row inset past
            // it. A row whose registry entry carried no token gets no
            // badge and the full width — the badge is the package's own
            // picture, never an invented one.
            let mut row_rect = Rect::new(body.x, y, body.w, ROW_HEIGHT);
            if !row.icon().is_empty() {
                let side = ROW_HEIGHT / 2;
                let badge = Rect::new(
                    body.x,
                    y.saturating_add((ROW_HEIGHT - side) / 2),
                    side,
                    side,
                );
                card(surface, theme, badge, Elevation::Resting);
                let text_w = font::measure(row.icon(), typography::CAPTION_SCALE);
                draw_text(
                    surface,
                    badge.x.saturating_add(side.saturating_sub(text_w) / 2),
                    badge.y.saturating_add(
                        side.saturating_sub(typography::CAPTION_LINE_PX) / 2,
                    ),
                    typography::CAPTION_SCALE,
                    row.icon(),
                    theme.on_surface,
                    true,
                );
                let inset = side + theme.spacing.md;
                row_rect = Rect::new(
                    body.x.saturating_add(inset),
                    y,
                    body.w.saturating_sub(inset),
                    ROW_HEIGHT,
                );
            }
            list_row(surface, theme, row_rect, &widget);
            y = y.saturating_add(ROW_STRIDE);
            index += 1;
        }
        // WHY the edges fade: the body paints no clip and shows no
        // scrollbar, so a list longer than the viewport used to end as
        // if it were the whole list. Fading the last rows into the page
        // at whichever edge hides more rows is the scroll affordance
        // this surface can honestly draw.
        if index < self.package_count {
            fade_body_edge(surface, body, true);
        }
        if first > 0 {
            fade_body_edge(surface, body, false);
        }
    }

    /// Paints the Discover body: the staged packages the host put in
    /// the package namespace, the honest sentence for the state the
    /// listing is in, and the confirmation card when one is open.
    ///
    /// WHY the sentence is drawn even over a list: the list is the
    /// host's staged files, and the sentence says so -- a row without
    /// the sentence would read as a repository the screen owns, and
    /// the screen does not own one. The sentence is the screen's own
    /// claim about where the rows came from, and it stays on screen
    /// for as long as the rows do.
    fn render_discover(&self, surface: &mut Surface, body: Rect) {
        let theme = &THEME;
        match self.discover {
            DiscoverStatus::NotListed => {
                render_notice(
                    surface,
                    body,
                    b"Discover",
                    b"No staged-package listing has run yet. Packages are listed from the kernel's package namespace when this screen loads.",
                    theme.on_surface_variant,
                );
                return;
            }
            DiscoverStatus::Refused => {
                render_notice(
                    surface,
                    body,
                    b"Discover unavailable",
                    DISCOVER_REFUSED_SENTENCE,
                    theme.warning,
                );
                return;
            }
            DiscoverStatus::Listed => {}
        }

        // The supply sentence, above the list: where these rows come
        // from, in the screen's own words. It wraps to whatever lines it
        // needs at the body's width, and the rows start below the last
        // line. The tap handler measures the same height, so the row the
        // finger is over is the row the screen draws.
        let sentence_h = discover_supply_height(LOGICAL_WIDTH);
        draw_supply_sentence(surface, body);

        if self.staged_count == 0 {
            // Nothing staged, and the sentence already says where the
            // rows would come from: the empty state is a fact about the
            // host, not about the screen.
            render_notice(
                surface,
                Rect::new(body.x, body.y + sentence_h, body.w, body.h.saturating_sub(sentence_h)),
                b"No staged packages",
                b"The host has not staged a package for this device. A package the host's tooling stages appears here, verified, before you are asked about it.",
                theme.on_surface_variant,
            );
            return;
        }

        // The count line, above the rows, when there is more than
        // the sentence to say about the count: how many staged
        // packages there are, and -- when the bound cut the list --
        // how many of them are shown.
        let count_h = if self.staged_total > 1 { count_line_h() + ROW_GAP } else { 0 };
        if count_h > 0 {
            let mut line = [0u8; COUNT_LINE_MAX];
            let line_len = self.write_discover_count_line(&mut line);
            draw_text(
                surface,
                body.x,
                body.y + sentence_h,
                typography::BODY_SCALE,
                &line[..line_len],
                theme.on_surface_variant,
                false,
            );
        }

        let first = (self.scroll.offset / ROW_STRIDE).min(self.staged_count);
        let mut y = self.discover_row_start_for(LOGICAL_WIDTH);
        let bottom = body.y.saturating_add(body.h);
        let mut index = first;
        while index < self.staged_count {
            if y.saturating_add(ROW_HEIGHT) > bottom {
                break;
            }
            let row = &self.staged[index];
            // The title is the package identifier when the platform
            // verified it, and the file name when it did not: a row the
            // platform has not verified is a file, and drawing it under
            // an identifier it does not carry would be the screen
            // naming the thing itself.
            let title = if row.verified { row.id() } else { row.name() };
            let mut widget = ListRow::new(title);
            if row.verified {
                if !row.version().is_empty() {
                    widget = widget.with_subtitle(&row.version());
                }
                if self.staged_is_active(index) {
                    widget = widget.with_trailing(b"active");
                } else {
                    widget = widget.with_trailing(b"verified");
                }
            } else {
                widget = widget.with_trailing(b"unverified");
            }
            let row_rect = Rect::new(body.x, y, body.w, ROW_HEIGHT);
            list_row(surface, theme, row_rect, &widget);
            y = y.saturating_add(ROW_STRIDE);
            index += 1;
        }
        if index < self.staged_count {
            fade_body_edge(surface, body, true);
        }
        if first > 0 {
            fade_body_edge(surface, body, false);
        }
    }

    /// Paints the confirmation card for the staged row the person is
    /// being asked about: the identifier, the version, and the two
    /// controls.
    ///
    /// WHY the card is the decision and not a banner: installing a
    /// package is a change the platform makes on the person's behalf,
    /// and the person's answer is a tap the card owns. A banner that
    /// installed would be a consent the person never pressed.
    fn render_confirm_card(&self, surface: &mut Surface, body: Rect, index: usize) {
        let theme = &THEME;
        let Some(row) = self.staged_row(index) else {
            return;
        };
        let (card_rect, cancel, confirm) =
            Self::confirm_layout_for(surface.width(), surface.height());
        let _ = body;
        card(surface, theme, card_rect, Elevation::Raised);
        let pad = theme.spacing.lg;
        let mut y = card_rect.y + pad;
        draw_text(
            surface,
            card_rect.x + pad,
            y,
            typography::BODY_SCALE,
            b"Install this package?",
            theme.on_surface,
            true,
        );
        y = y.saturating_add(typography::BODY_LINE_PX + theme.spacing.sm);
        if row.verified {
            draw_text(
                surface,
                card_rect.x + pad,
                y,
                typography::BODY_SCALE,
                row.id(),
                theme.on_surface,
                false,
            );
            y = y.saturating_add(typography::BODY_LINE_PX);
            if !row.version().is_empty() {
                draw_text(
                    surface,
                    card_rect.x + pad,
                    y,
                    typography::CAPTION_SCALE,
                    row.version(),
                    theme.on_surface_variant,
                    false,
                );
            }
        } else {
            draw_text(
                surface,
                card_rect.x + pad,
                y,
                typography::BODY_SCALE,
                row.name(),
                theme.on_surface,
                false,
            );
        }
        button(surface, theme, cancel, b"Cancel", typography::BODY_SCALE, ButtonKind::Secondary);
        button(surface, theme, confirm, b"Install", typography::BODY_SCALE, ButtonKind::Primary);
    }

    /// Paints the Library detail card for an installed row, replacing the list.
    ///
    /// WHY it names the honest gap: the card shows the identifier, the
    /// installed version, and -- when a newer verified staged build exists --
    /// an update button, and states that manifest dependencies and permissions
    /// are not exposed to apps; it never invents a list the platform does not
    /// hand the app. The control rects are the same ones `handle_tap` hits.
    fn render_library_card(&self, surface: &mut Surface, body: Rect, index: usize) {
        let theme = &THEME;
        let Some(row) = self.package(index) else {
            return;
        };
        let has_update = self.library_row_has_update(index);
        let (card_rect, cancel, uninstall, update) =
            Self::library_confirm_layout_for(surface.width(), surface.height(), has_update);
        let _ = body;
        card(surface, theme, card_rect, Elevation::Raised);
        let pad = theme.spacing.lg;
        let mut y = card_rect.y + pad;
        draw_text(
            surface,
            card_rect.x + pad,
            y,
            typography::BODY_SCALE,
            b"Package",
            theme.on_surface,
            true,
        );
        y = y.saturating_add(typography::BODY_LINE_PX + theme.spacing.sm);
        draw_text(
            surface,
            card_rect.x + pad,
            y,
            typography::BODY_SCALE,
            row.id(),
            theme.on_surface,
            false,
        );
        y = y.saturating_add(typography::BODY_LINE_PX);
        if !row.version().is_empty() {
            draw_text(
                surface,
                card_rect.x + pad,
                y,
                typography::CAPTION_SCALE,
                row.version(),
                theme.on_surface_variant,
                false,
            );
            y = y.saturating_add(typography::CAPTION_LINE_PX + theme.spacing.sm);
        }
        draw_text(
            surface,
            card_rect.x + pad,
            y,
            typography::CAPTION_SCALE,
            LIBRARY_DETAIL_INFO,
            theme.on_surface_variant,
            false,
        );
        button(surface, theme, cancel, b"Cancel", typography::BODY_SCALE, ButtonKind::Secondary);
        button(surface, theme, uninstall, b"Uninstall", typography::BODY_SCALE, ButtonKind::Primary);
        if let Some(up) = update {
            let mut label = [0u8; 64];
            let mut n = 0usize;
            push_bytes(&mut label, &mut n, b"Update to ");
            if let Some(staged_idx) =
                newer_staged_index(&self.staged, self.staged_count, row.id(), row.version())
            {
                if let Some(staged) = self.staged.get(staged_idx) {
                    push_bytes(&mut label, &mut n, staged.version());
                }
            }
            button(
                surface,
                theme,
                up,
                &label[..n],
                typography::BODY_SCALE,
                ButtonKind::Primary,
            );
        }
    }
}

/// Fades one horizontal edge of the Library body into the page colour.
///
/// `at_bottom` fades the body's last rows; otherwise its first. Each row
/// of the strip is blended toward the page by a factor that reaches 1 at
/// the edge itself, so the row nearest the edge is fully absorbed and
/// the next ones only partly -- the conventional "more below" cue drawn
/// with the pixels already on screen, no scrollbar invented.
fn fade_body_edge(surface: &mut Surface, body: Rect, at_bottom: bool) {
    let theme = &THEME;
    const STRIP: usize = 28;
    let strip_h = STRIP.min(body.h);
    if strip_h == 0 || body.w == 0 {
        return;
    }
    let base_y = if at_bottom {
        body.y.saturating_add(body.h).saturating_sub(strip_h)
    } else {
        body.y
    };
    for dy in 0..strip_h {
        // Distance from the edge, as a fraction of the strip: 1 at the
        // edge row itself, easing to 0 at the strip's inner boundary.
        let from_edge = if at_bottom { strip_h - 1 - dy } else { dy };
        let keep = ((from_edge + 1) * 255) / STRIP.max(1);
        for x in body.x..body.x.saturating_add(body.w) {
            let y = base_y + dy;
            let Some(px) = surface.get(x, y) else {
                continue;
            };
            let blend = |fg: u32, bg: u32| -> u32 {
                ((fg & 0xFF) * keep as u32 + (bg & 0xFF) * (255 - keep as u32)) / 255
            };
            let r = blend((px >> 16) & 0xFF, (theme.surface >> 16) & 0xFF);
            let g = blend((px >> 8) & 0xFF, (theme.surface >> 8) & 0xFF);
            let b = blend(px & 0xFF, theme.surface & 0xFF);
            surface.set(x, y, 0xFF00_0000 | (r << 16) | (g << 8) | b);
        }
    }
}

/// The height of the Library's count line at the body scale.
const fn count_line_h() -> usize {
    typography::BODY_LINE_PX
}

/// The four navigation items, in bar order, rebuilt per use from the
/// destinations themselves so the bar and the enum cannot disagree
/// about a label or an order.
fn nav_items() -> [NavItem<'static>; Destination::COUNT] {
    [
        NavItem::new(Destination::Discover.nav_label()),
        NavItem::new(Destination::Library.nav_label()),
        NavItem::new(Destination::Create.nav_label()),
        NavItem::new(Destination::Activity.nav_label()),
    ]
}

/// The navigation bar's rect for a screen of `screen_w` by `screen_h`:
/// full width, anchored to the bottom edge, at the platform's bar
/// height. The bar is drawn by `BottomNavBar::layout` from the same
/// numbers; this is the rect a tap is tested against.
pub fn nav_rect_for(screen_w: usize, screen_h: usize) -> Rect {
    let bar_h = NAV_BAR_HEIGHT.max(theme_min_target());
    Rect::new(
        0,
        screen_h.saturating_sub(bar_h),
        screen_w,
        bar_h,
    )
}

/// The platform's minimum touch target, read off the theme the kit
/// ships, for the bar-height floor `BottomNavBar` itself applies.
const fn theme_min_target() -> usize {
    interos_std::design::touch::MIN_TARGET
}

/// The Library body's rect for a screen size: the same walk `render`
/// makes from the title down, so a drag is tested against the rect
/// the rows actually occupy.
pub fn body_rect_for(screen_w: usize, screen_h: usize) -> Rect {
    let pad = spacing::LG.min(screen_w / 2);
    let nav = nav_rect_for(screen_w, screen_h);
    let bottom = nav.y.saturating_sub(spacing::SM);
    Rect::new(
        pad,
        BODY_TOP_REF.min(bottom),
        screen_w.saturating_sub(pad * 2),
        bottom.saturating_sub(BODY_TOP_REF),
    )
}

/// How many lines the Discover supply sentence takes at the body's
/// width, at the caption scale.
///
/// WHY a shared height and not a re-derivation: the render draws the
/// sentence and starts the rows below it, and the tap handler must
/// measure the same gap to find the row under the finger. One function
/// owns the height so the two cannot drift.
fn discover_supply_line_count(screen_w: usize) -> usize {
    let body = body_rect_for(screen_w, LOGICAL_HEIGHT);
    let mut lines: [&[u8]; NOTICE_MAX_LINES] = [b""; NOTICE_MAX_LINES];
    font::wrap_text(
        DISCOVER_SENTENCE,
        typography::CAPTION_SCALE,
        body.w,
        NOTICE_MAX_LINES,
        &mut lines,
    )
}

/// The height the Discover supply sentence occupies at the body's
/// width, including the gap the rows start below.
fn discover_supply_height(screen_w: usize) -> usize {
    let lines = discover_supply_line_count(screen_w);
    lines * typography::CAPTION_LINE_PX + THEME.spacing.sm
}

/// Draws the Discover supply sentence, wrapped, at the body's top.
fn draw_supply_sentence(surface: &mut Surface, body: Rect) {
    let theme = &THEME;
    let text_w = body.w;
    let mut lines: [&[u8]; NOTICE_MAX_LINES] = [b""; NOTICE_MAX_LINES];
    let line_count = font::wrap_text(
        DISCOVER_SENTENCE,
        typography::CAPTION_SCALE,
        text_w,
        NOTICE_MAX_LINES,
        &mut lines,
    );
    let mut y = body.y;
    for line in &lines[..line_count] {
        draw_text(
            surface,
            body.x,
            y,
            typography::CAPTION_SCALE,
            line,
            theme.on_surface_variant,
            false,
        );
        y = y.saturating_add(typography::CAPTION_LINE_PX);
    }
}

/// Draws one run of text into the surface at (`x`, `y`).
///
/// WHY a local helper: `components::draw_label` is the kit's own text
/// painter but is not public, and the widgets that are public
/// (`pill`, `button`, `list_row`) centre or column their labels. A
/// wrapped sentence needs a run at a known origin, so this walks the
/// run's measured box pixel by pixel through the font engine's public
/// per-pixel face -- the same pairing of `measure` and `test_text_aa`
/// the kit's own label painter uses -- and clips itself by the
/// surface's bounds rather than by a clip the platform does not have.
fn draw_text(
    surface: &mut Surface,
    x: usize,
    y: usize,
    scale: usize,
    text: &[u8],
    ink: u32,
    bold: bool,
) {
    if text.is_empty() || scale == 0 {
        return;
    }
    let w = font::measure(text, scale);
    let h = font::line_height(scale);
    if w == 0 || h == 0 {
        return;
    }
    for py in y..y.saturating_add(h) {
        for px in x..x.saturating_add(w) {
            let Some(bg) = surface.get(px, py) else {
                continue;
            };
            if let Some(color) = font::test_text_aa(px, py, x, y, scale, text, ink, bg, bold) {
                surface.set(px, py, color);
            }
        }
    }
}

/// Draws a notice card: a heading over a wrapped sentence, in a card
/// anchored at the body's top. Used for every state that has words
/// instead of a list, so no such state ever draws a fabricated list
/// to fill its body.
fn render_notice(
    surface: &mut Surface,
    body: Rect,
    heading: &[u8],
    sentence: &[u8],
    heading_ink: u32,
) {
    let theme = &THEME;
    if body.w == 0 || body.h == 0 {
        return;
    }
    let inner_pad = theme.spacing.lg;
    let text_w = body.w.saturating_sub(inner_pad * 2);
    let mut lines: [&[u8]; NOTICE_MAX_LINES] = [b""; NOTICE_MAX_LINES];
    let line_count = font::wrap_text(
        sentence,
        typography::BODY_SCALE,
        text_w,
        NOTICE_MAX_LINES,
        &mut lines,
    );
    let content_h = inner_pad
        + typography::BODY_LINE_PX
        + theme.spacing.sm
        + line_count * typography::BODY_LINE_PX
        + inner_pad;
    // WHY centred: anchored at the body's top, a three-line notice left
    // most of the screen blank below it and read as a header stub rather
    // than the destination's whole content. Centred in the body it is
    // plainly the page's one statement; a card taller than the body
    // keeps the top anchor so no line is pushed off-screen.
    let card_h = content_h.min(body.h);
    let card_y = body.y.saturating_add(body.h.saturating_sub(card_h) / 2);
    let card_rect = Rect::new(body.x, card_y, body.w, card_h);
    card(surface, theme, card_rect, Elevation::Resting);

    let text_x = body.x.saturating_add(inner_pad);
    let mut y = card_y.saturating_add(inner_pad);
    draw_text(
        surface,
        text_x,
        y,
        typography::BODY_SCALE,
        heading,
        heading_ink,
        true,
    );
    y = y.saturating_add(typography::BODY_LINE_PX + theme.spacing.sm);
    for line in &lines[..line_count] {
        if y.saturating_add(typography::BODY_LINE_PX) > card_rect.y.saturating_add(card_rect.h) {
            break;
        }
        draw_text(
            surface,
            text_x,
            y,
            typography::BODY_SCALE,
            line,
            theme.on_surface,
            false,
        );
        y = y.saturating_add(typography::BODY_LINE_PX);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One well-formed registry row, in the registry's own field order.
    const ROW_ALPHA: &[u8] =
        b"org.interos.alpha|alpha|1.2.3|active|/bin/alpha|Alpha App|AL|Tools";

    /// Loads a fixture record and fails the test if the panel refuses it.
    fn load_fixture(app: &mut StoreApp, bytes: &[u8]) {
        assert!(app.load_model_record(bytes), "the fixture record must parse");
    }
    /// A second well-formed row.
    const ROW_BETA: &[u8] =
        b"org.interos.beta|beta|0.9.0|active|/bin/beta|Beta App|BE|System";

    /// Writes `count` well-formed rows into `buf` and returns the
    /// length written. Row `i` is `org.interos.app{i}` at version
    /// `1.0.0`, so a test can name the row it expects at a position.
    fn write_rows(buf: &mut [u8], count: usize) -> usize {
        let mut n = 0usize;
        for i in 0..count {
            // The index in ASCII, at most two digits for the counts
            // these tests use; a two-digit id still parses, which is
            // all a count test needs.
            let digits = [(b'0' + (i / 10) as u8), (b'0' + (i % 10) as u8)];
            let parts: [&[u8]; 3] = [
                b"org.interos.app".as_slice(),
                &digits[..],
                b"|app|1.0.0|active|/bin/app|App |IC|Tools\n".as_slice(),
            ];
            for part in parts {
                let take = part.len().min(buf.len().saturating_sub(n));
                buf[n..n + take].copy_from_slice(&part[..take]);
                n += take;
            }
        }
        n
    }

    #[test]
    fn destinations_round_trip_through_their_bar_positions() {
        assert_eq!(Destination::COUNT, 4);
        assert_eq!(Destination::ALL.len(), 4);
        for dest in Destination::ALL {
            assert_eq!(Destination::from_index(dest.index()), Some(dest));
            assert!(!dest.title().is_empty());
            assert_eq!(dest.nav_label(), dest.title().as_bytes());
        }
        assert_eq!(Destination::from_index(4), None);
        assert_eq!(Destination::from_index(usize::MAX), None);
        // The bar order is the enum order: Discover first, Activity
        // last. A bar that offered them in another order would make
        // `handle_tap`'s index mean a different destination than the
        // plate under the finger.
        assert_eq!(Destination::ALL[0], Destination::Discover);
        assert_eq!(Destination::ALL[1], Destination::Library);
        assert_eq!(Destination::ALL[2], Destination::Create);
        assert_eq!(Destination::ALL[3], Destination::Activity);
    }

    #[test]
    fn switching_destination_clears_message_and_scroll() {
        let mut app = StoreApp::new();
        let mut buf = [0u8; 4096];
        let n = write_rows(&mut buf, MAX_PACKAGES);
        app.load_from_payload(&buf[..n]);
        app.select_destination(Destination::Library);
        app.set_message(b"registry unavailable");
        // Scroll deep into the list, then leave it.
        assert!(app.handle_body_drag(360, 800, -100_000));
        assert!(app.scroll_offset() > 0);

        assert!(app.select_destination(Destination::Create));
        assert_eq!(app.destination(), Destination::Create);
        assert!(app.message().is_empty(), "a message crossed destinations");
        assert_eq!(app.scroll_offset(), 0, "a scroll position crossed destinations");

        // Selecting the destination already on screen reports no
        // change, so a caller does not repaint for nothing.
        assert!(!app.select_destination(Destination::Create));
        assert!(!app.select_index(9));
    }

    #[test]
    fn small_drag_scrolls_and_last_row_is_reachable() {
        // WHY this test: the old handle_body_drag floor-snapped the offset to a
        // ROW_STRIDE multiple AFTER clamping, so a drag smaller than one stride
        // (e.g. -100px) rounded the offset back to 0, returned false, and the
        // input loop read that as "not a scroll" and exited the app as a
        // navigation gesture. A sub-stride drag must now scroll (return true
        // and move the offset by one stride), and a large drag must reach the
        // last window (first = shown - viewport_rows) so the final row renders.
        let mut app = StoreApp::new();
        let mut buf = [0u8; 4096];
        let n = write_rows(&mut buf, 16); // 15 first-party + the storekit row
        app.load_from_payload(&buf[..n]);
        app.select_destination(Destination::Library);
        // The -100px drag that used to be swallowed (and exit the app).
        assert!(app.handle_body_drag(360, 800, -100),
                "a -100px drag must scroll (not return false / exit)");
        assert_eq!(app.scroll_offset(), ROW_STRIDE,
                "one stride per sub-stride drag (nearest snap)");
        // A large drag reaches the last window (first = 16 - 11 = 5), bringing
        // the final row into view instead of leaving it unreachable.
        let before = app.scroll_offset();
        assert!(app.handle_body_drag(360, 800, -100_000), "large drag scrolls");
        assert!(app.scroll_offset() > before);
        assert!(app.scroll_offset() >= (16 - 11) * ROW_STRIDE,
                "last window (first=5) reachable so row 15 is drawn");
    }

    #[test]
    fn library_scroll_range_resolved_after_switching_from_discover() {
        // WHY this test: select_destination used to preserve the one shared
        // scroll.content_h across tabs. Entering Library after Discover kept
        // Discover's small content_h (measured 173) behind the Library's 16
        // rows, so max_offset collapsed to 0 and every Library drag read as a
        // navigation gesture (the app exited). Re-solving the Library range
        // from the loaded package count must restore a scrollable list, and a
        // large drag must still reach the last window.
        let mut app = StoreApp::new();
        let mut buf = [0u8; 4096];
        let n = write_rows(&mut buf, 16); // 15 first-party + the storekit row
        app.load_from_payload(&buf[..n]);
        // Browsing Discover first leaves a small content_h on the shared
        // scroll state, exactly the QEMU sequence that produced max_offset 0.
        app.select_destination(Destination::Discover);
        app.load_discover_from_listing(b"");
        app.select_destination(Destination::Library);
        // A -100px drag must scroll (not return false / exit the app).
        assert!(app.handle_body_drag(360, 800, -100),
                "Library must scroll after switching from Discover");
        assert_eq!(app.scroll_offset(), ROW_STRIDE,
                "one stride per sub-stride drag (nearest snap)");
        // A large drag still reaches the last window (first = 16 - 11 = 5).
        assert!(app.handle_body_drag(360, 800, -100_000), "large drag scrolls");
        assert!(app.scroll_offset() >= (16 - 11) * ROW_STRIDE,
                "last window reachable so row 15 is drawn");
    }

    #[test]
    fn nav_taps_select_the_destination_under_the_finger() {
        let mut app = StoreApp::new();
        // Bar slots at the 720-wide reference size are 180px each,
        // in the bottom 64 rows.
        let y = LOGICAL_HEIGHT - 10;
        // The app opens on Discover, so the first slot is already open and
        // tapping it changes nothing; the three taps that move land on the
        // destination under the finger.
        assert!(!app.handle_tap(90, y as u32));
        assert_eq!(app.destination(), Destination::Discover);
        assert!(app.handle_tap(270, y as u32));
        assert_eq!(app.destination(), Destination::Library);
        assert!(app.handle_tap(450, y as u32));
        assert_eq!(app.destination(), Destination::Create);
        assert!(app.handle_tap(630, y as u32));
        assert_eq!(app.destination(), Destination::Activity);
        // A tap in the body is not a navigation tap, and a tap on the
        // bar's current destination changes nothing.
        assert!(!app.handle_tap(360, 800));
        assert_eq!(app.destination(), Destination::Activity);
        assert!(!app.handle_tap(630, y as u32));
    }

    #[test]
    fn valid_rows_parse_in_registry_order() {
        let mut payload = [0u8; 256];
        let mut n = 0usize;
        for row in [ROW_ALPHA, ROW_BETA] {
            payload[n..n + row.len()].copy_from_slice(row);
            n += row.len();
            payload[n] = b'\n';
            n += 1;
        }

        let mut rows = [PackageRow::empty(); MAX_PACKAGES];
        let outcome = parse_package_registry(&payload[..n], &mut rows);
        assert_eq!(outcome.shown, 2);
        assert_eq!(outcome.total_valid, 2);
        assert_eq!(outcome.skipped, 0);
        assert!(!outcome.truncated());

        assert_eq!(rows[0].id(), b"org.interos.alpha");
        assert_eq!(rows[0].display_name(), b"Alpha App");
        assert_eq!(rows[0].version(), b"1.2.3");
        assert_eq!(rows[0].state(), b"active");
        assert_eq!(rows[0].category(), b"Tools");
        // The icon token is kept for the row badge: it is the seventh
        // field, and the parser used to walk past it like the process
        // and path, which left every Library row a text-only line.
        assert_eq!(rows[0].icon(), b"AL");
        assert_eq!(rows[1].icon(), b"BE");
        assert_eq!(rows[1].id(), b"org.interos.beta");
        assert_eq!(rows[1].display_name(), b"Beta App");
        assert_eq!(rows[1].version(), b"0.9.0");
    }

    #[test]
    fn a_row_without_a_display_name_is_shown_under_its_identifier() {
        // Six fields with an empty display name: the launcher's
        // drawer would drop this row. The store shows it under its
        // id, because the package is installed whether or not the
        // registry bothered to name it prettily.
        let payload = b"org.interos.noname|noname|2.0.0|active|/bin/noname||NM|Tools\n";
        let mut rows = [PackageRow::empty(); MAX_PACKAGES];
        let outcome = parse_package_registry(payload, &mut rows);
        assert_eq!(outcome.shown, 1);
        assert_eq!(rows[0].display_name(), b"org.interos.noname");
    }

    #[test]
    fn malformed_and_inactive_rows_are_skipped_and_counted() {
        let payload: &[u8] = b"org.interos.alpha|alpha|1.2.3|active|/bin/alpha|Alpha App|AL|Tools\n\
            org.interos.short|short|1.0.0\n\
            |noname|1.0.0|active|/bin/x|No Id|NI|Tools\n\
            org.interos.staged|staged|1.0.0|staged|/bin/s|Staged App|ST|Tools\n\
            \n\
            org.interos.beta|beta|0.9.0|active|/bin/beta|Beta App|BE|System";
        let mut rows = [PackageRow::empty(); MAX_PACKAGES];
        let outcome = parse_package_registry(payload, &mut rows);
        // Alpha and Beta are valid. The short row ends before the
        // icon field, the empty-id row has no identifier, and the
        // staged row is not active: three skips, counted, not shown.
        assert_eq!(outcome.shown, 2);
        assert_eq!(outcome.total_valid, 2);
        assert_eq!(outcome.skipped, 3);
        assert_eq!(rows[0].id(), b"org.interos.alpha");
        assert_eq!(rows[1].id(), b"org.interos.beta");
    }

    #[test]
    fn an_empty_reply_is_an_empty_list_not_an_error() {
        let mut rows = [PackageRow::empty(); MAX_PACKAGES];
        let outcome = parse_package_registry(b"", &mut rows);
        assert_eq!(outcome.shown, 0);
        assert_eq!(outcome.total_valid, 0);
        assert_eq!(outcome.skipped, 0);

        // A reply of blank lines only is the same empty list.
        let outcome = parse_package_registry(b"\n\n\n", &mut rows);
        assert_eq!(outcome.shown, 0);
        assert_eq!(outcome.skipped, 0);

        let mut app = StoreApp::new();
        app.load_from_payload(b"");
        assert_eq!(app.registry_status(), RegistryStatus::Listed);
        assert_eq!(app.package_count(), 0);
        // The Library has a backend; its empty state is not an
        // unavailable sentence.
        assert!(unavailable_sentence(Destination::Library).is_none());
    }

    #[test]
    fn rows_past_the_bound_are_counted_and_named_in_the_count_line() {
        let mut buf = [0u8; 8192];
        let total = MAX_PACKAGES + 3;
        let n = write_rows(&mut buf, total);

        let mut app = StoreApp::new();
        let outcome = app.load_from_payload(&buf[..n]);
        assert_eq!(outcome.shown, MAX_PACKAGES);
        assert_eq!(outcome.total_valid, total);
        assert!(outcome.truncated());
        assert!(app.truncated());
        assert_eq!(app.package_count(), MAX_PACKAGES);
        assert_eq!(app.total_valid(), total);

        let mut line = [0u8; COUNT_LINE_MAX];
        let len = app.write_count_line(&mut line);
        let text = &line[..len];
        // "24 of 27 installed packages shown": the shown count, the
        // total, and the word that admits the rest are not on screen.
        assert!(text.starts_with(b"24 of 27"), "count line was {text:?}");
        assert!(text.ends_with(b"installed packages shown"));

        // Without truncation the line names the whole list.
        let mut app = StoreApp::new();
        app.load_from_payload(ROW_ALPHA);
        let len = app.write_count_line(&mut line);
        assert_eq!(&line[..len], b"1 installed package");
    }

    #[test]
    fn every_unavailable_destination_says_what_is_missing_and_invents_no_list() {
        // The exact sentences, pinned: a rewording that softens "no
        // packaging service" into "coming soon" would fail here, and
        // should, because coming soon is a promise this app cannot
        // make on the platform's behalf.
        assert_eq!(
            unavailable_sentence(Destination::Create),
            Some(
                b"This platform cannot package an app on-device yet. There is no on-device packaging service, so an app cannot be built or signed here."
                    as &[u8]
            )
        );
        assert_eq!(
            unavailable_sentence(Destination::Activity),
            Some(
                b"No execution history is recorded yet. This device keeps no record of store activity to show."
                    as &[u8]
            )
        );
        // Discover is available now: it lists the staged namespace,
        // and its sentence is the screen's own statement of where the
        // rows come from, not an unavailable notice.
        assert_eq!(unavailable_sentence(Destination::Discover), None);
        assert!(!is_available(Destination::Create));
        assert!(!is_available(Destination::Activity));
        assert!(is_available(Destination::Library));
        assert!(is_available(Destination::Discover));

        // Visiting any destination populates nothing: the package list
        // is whatever the registry parse loaded, before and after, and
        // no destination switch fabricates a row.
        let mut app = StoreApp::new();
        app.load_from_payload(ROW_ALPHA);
        let before = app.package_count();
        for dest in Destination::ALL {
            app.select_destination(dest);
            assert_eq!(
                app.package_count(),
                before,
                "selecting {dest:?} changed the package list"
            );
            assert_eq!(app.packages()[0].id(), b"org.interos.alpha");
        }
        // A fresh app has no packages at all, and visiting Discover
        // does not conjure any.
        let mut fresh = StoreApp::new();
        fresh.select_destination(Destination::Discover);
        assert_eq!(fresh.package_count(), 0);
        assert!(fresh.packages().is_empty());
        assert_eq!(fresh.staged_count(), 0, "Discover conjured staged rows");
    }

    #[test]
    fn body_drags_scroll_in_row_strides_and_clamp_at_both_ends() {
        let mut app = StoreApp::new();
        let mut buf = [0u8; 8192];
        let n = write_rows(&mut buf, MAX_PACKAGES);
        app.load_from_payload(&buf[..n]);
        app.select_destination(Destination::Library);

        assert!(app.handle_body_drag(360, 800, -100_000));
        assert!(app.scroll_offset() > 0);
        // WHY not a stride multiple: the offset may sit in the last partial
        // stride at the bottom (that is how the final row is brought into
        // view), so what matters is that the last window is reachable and the
        // offset is clamped at the bottom -- not that it is a whole stride.
        assert!(app.scroll_offset() >= (MAX_PACKAGES - 11) * ROW_STRIDE,
                "last window reachable so the final row is drawn");

        // Already at the end: another drag down moves nothing.
        assert!(!app.handle_body_drag(360, 800, -100_000));

        assert!(app.handle_body_drag(360, 800, 100_000));
        assert_eq!(app.scroll_offset(), 0);

        // A drag in the navigation bar is not a body drag.
        assert!(!app.handle_body_drag(360, (LOGICAL_HEIGHT - 10) as u32, -500));
        assert_eq!(app.scroll_offset(), 0);
    }

    /// A `fs_list` reply for the package namespace: two staged
    /// packages, one file the namespace is not the right place for,
    /// and one entry in a shape the listing does not use.
    const STAGED_LISTING: &[u8] = b"org.interos.alpha.rapp|1024|file\norg.interos.beta.rapp|2048|file\nnotes.txt|64|file\nweird|12|file\n";

    /// A well-formed `verify_package` summary, in the kernel's own
    /// shape.
    const VERIFY_ALPHA: &[u8] = b"org.interos.alpha|1.0.0|1024\n";
    const VERIFY_BETA: &[u8] = b"org.interos.beta|0.9.0|2048\n";

    #[test]
    fn the_staged_listing_keeps_only_verified_shaped_packages_and_counts_the_rest() {
        let mut rows = [StagedRow::empty(); MAX_PACKAGES];
        let outcome = parse_staged_listing(STAGED_LISTING, &mut rows);
        // Two `.rapp` files are rows. `notes.txt` is not a package,
        // and `weird` is not a `.rapp` name: both are counted, not
        // shown, because the screen would have no verified reason to
        // draw them.
        assert_eq!(outcome.shown, 2);
        assert_eq!(outcome.total, 2);
        assert_eq!(outcome.skipped, 2);
        assert_eq!(rows[0].name(), b"org.interos.alpha.rapp");
        assert_eq!(rows[0].size, 1024);
        assert_eq!(rows[1].name(), b"org.interos.beta.rapp");
        assert_eq!(rows[1].size, 2048);
        // A freshly parsed row carries no verified fields: the listing
        // said what the namespace held, and the verification is a
        // separate question the app asks separately.
        assert!(!rows[0].verified);
        assert_eq!(rows[0].id_len, 0);
    }

    #[test]
    fn the_staged_count_line_discloses_a_cut_listing() {
        // 24 valid rows, 190 skipped non-package rows, and a 30-byte tail with
        // no newline: the listing fills the platform's 4 KiB buffer and is cut.
        let mut payload = [0u8; 4096];
        let mut len = 0usize;
        let row = b"p00.rapp|10|file\n";
        let skip = b"notes.txt|1|file\n";
        assert_eq!(row.len(), 17);
        assert_eq!(skip.len(), 17);
        for _ in 0..24 {
            payload[len..len + row.len()].copy_from_slice(row);
            len += row.len();
        }
        while len + skip.len() < 4096 - 16 {
            payload[len..len + skip.len()].copy_from_slice(skip);
            len += skip.len();
        }
        let tail = b"cut.rapp|123";
        assert!(tail.len() < 4096 - len, "the cut tail must fit");
        payload[len..len + tail.len()].copy_from_slice(tail);
        len += tail.len();
        while len < 4096 {
            payload[len] = b'0';
            len += 1;
        }
        assert_eq!(len, 4096);

        let mut app = StoreApp::new();
        app.load_discover_from_listing(&payload[..len]);
        assert!(app.listing_truncated(), "a 4 KiB listing without a trailing newline is cut");
        assert_eq!(app.staged_count(), 24);
        assert_eq!(app.staged_total(), 24, "the cut must not invent a larger total");

        let mut line = [0u8; 160];
        let n = app.write_discover_count_line(&mut line);
        assert!(
            line[..n].windows(b"listing truncated".len()).any(|w| w == b"listing truncated"),
            "count line must disclose the cut"
        );
    }

    #[test]
    fn the_staged_listing_refuses_names_it_would_not_argue_about() {
        let payload: &[u8] = b"../escape.rapp|10|file\na/b.rapp|10|file\nok.rapp|10|dir\n";
        let mut rows = [StagedRow::empty(); MAX_PACKAGES];
        let outcome = parse_staged_listing(payload, &mut rows);
        // The traversal name, the path-shaped name, and the directory
        // entry are all counted, none shown: a row the app would hand
        // to the kernel as a path must be a name the kernel may have.
        assert_eq!(outcome.shown, 0);
        assert_eq!(outcome.total, 0);
        assert_eq!(outcome.skipped, 3);
    }

    #[test]
    fn the_verification_summary_fills_the_row_the_name_names() {
        let mut rows = [StagedRow::empty(); MAX_PACKAGES];
        parse_staged_listing(STAGED_LISTING, &mut rows);
        let ok = parse_verify_summary(VERIFY_ALPHA, &mut rows[0]);
        assert!(ok);
        assert!(rows[0].verified);
        assert_eq!(rows[0].id(), b"org.interos.alpha");
        assert_eq!(rows[0].version(), b"1.0.0");
        // A summary with a field missing is not a summary: the row is
        // left unverified rather than drawn with a name the platform
        // did not report.
        let ok = parse_verify_summary(b"org.interos.beta|0.9.0", &mut rows[1]);
        assert!(!ok);
        assert!(!rows[1].verified);
        // And a well-formed summary for the second row fills it.
        let ok = parse_verify_summary(VERIFY_BETA, &mut rows[1]);
        assert!(ok);
        assert!(rows[1].verified);
        assert_eq!(rows[1].id(), b"org.interos.beta");
        assert_eq!(rows[1].version(), b"0.9.0");
    }

    #[test]
    fn the_confirm_flow_opens_only_for_a_verified_row_and_keeps_the_refusal() {
        let mut app = StoreApp::new();
        app.load_discover_from_listing(STAGED_LISTING);
        assert_eq!(app.staged_count(), 2);
        // Unverified rows refuse the card, with the reason kept as a
        // message the screen shows.
        assert!(!app.open_confirm(0));
        assert_eq!(
            app.pending_row(),
            None,
            "an unverified row opened the confirmation card"
        );
        assert!(!app.message().is_empty());
        // A verified row opens it.
        let mut summary = [0u8; 256];
        let len = VERIFY_ALPHA.len();
        summary[..len].copy_from_slice(VERIFY_ALPHA);
        let ok = app.load_discover_verification(b"/packages/org.interos.alpha.rapp", &summary[..len]);
        assert!(ok);
        assert!(app.open_confirm(0));
        assert_eq!(app.pending_row(), Some(0));
        // Leaving the body cancels the card: the tap that left it was
        // a decision to look elsewhere.
        assert!(app.select_destination(Destination::Library));
        assert_eq!(app.pending_row(), None);
    }

    #[test]
    fn the_confirm_layout_answers_the_controls_it_draws() {
        let (card, cancel, confirm) = StoreApp::confirm_layout_for(LOGICAL_WIDTH, LOGICAL_HEIGHT);
        // The two controls sit inside the card, do not overlap, and
        // are each at least the platform's minimum touch target.
        assert!(card.contains(cancel.x, cancel.y));
        assert!(card.contains(confirm.x, confirm.y));
        assert!(cancel.contains(cancel.x + cancel.w / 2, cancel.y + cancel.h / 2));
        assert!(confirm.contains(confirm.x + confirm.w / 2, confirm.y + confirm.h / 2));
        assert!(cancel.h >= THEME.touch.min_target);
        assert!(confirm.h >= THEME.touch.min_target);
        let overlap = cancel.x < confirm.x + confirm.w
            && confirm.x < cancel.x + cancel.w
            && cancel.y < confirm.y + confirm.h
            && confirm.y < cancel.y + cancel.h;
        assert!(!overlap, "the confirm and cancel controls overlap");
    }

    // WHY there is exactly one render test: painting text goes through
    // the outline face's process-global slot pool, and this crate's
    // tests cannot take the SDK's test-only pool lock (it is
    // `pub(crate)` to interos-std). One test that renders every
    // destination in sequence cannot race itself; two could.
    #[test]
    fn render_smoke_every_destination_paints_a_card() {
        // A reduced surface: render derives its layout from the
        // surface it is handed, so the same code path runs at this
        // size as at 720x1440, in a buffer a host test stack holds.
        let mut pixels = [0u32; 360 * 320];
        let mut app = StoreApp::new();
        app.load_from_payload(ROW_ALPHA);

        for dest in Destination::ALL {
            app.select_destination(dest);
            pixels.fill(0);
            {
                let mut surface =
                    Surface::new(&mut pixels, 360, 320).expect("canvas fits");
                app.render(&mut surface);
            }
            // The page fill and the card fill are both on screen for
            // every destination: Discover/Create/Activity draw their
            // notice card, the Library draws its row or its notice.
            assert!(
                pixels.contains(&THEME.surface),
                "{dest:?} did not paint the page"
            );
            assert!(
                pixels.iter().any(|p| *p != THEME.surface),
                "{dest:?} painted nothing but the page"
            );
        }
    }

    /// Builds a staged row with the given name/id/version/verified.
    fn staged_row(name: &[u8], id: &[u8], version: &[u8], verified: bool) -> StagedRow {
        let mut row = StagedRow::empty();
        let n = name.len().min(MAX_STAGED_NAME_LEN);
        row.name[..n].copy_from_slice(&name[..n]);
        row.name_len = n as u8;
        let n = id.len().min(MAX_ID_LEN);
        row.id[..n].copy_from_slice(&id[..n]);
        row.id_len = n as u8;
        let n = version.len().min(MAX_VERSION_LEN);
        row.version[..n].copy_from_slice(&version[..n]);
        row.version_len = n as u8;
        row.verified = verified;
        row
    }

    #[test]
    fn version_parse_and_compare_are_numeric_and_refuse_malformed() {
        assert_eq!(parse_version(b"1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version(b"0.0.0"), Some((0, 0, 0)));
        assert_eq!(parse_version(b"1.10.0"), Some((1, 10, 0)));
        // Malformed: wrong component count, empty component, non-digit.
        assert_eq!(parse_version(b"1.2"), None);
        assert_eq!(parse_version(b"1.2.3.4"), None);
        assert_eq!(parse_version(b"1..3"), None);
        assert_eq!(parse_version(b"1.2.x"), None);
        assert_eq!(parse_version(b""), None);
        // Numeric, not lexical: 1.10.0 > 1.9.0 even though "10" < "9" as text.
        assert_eq!(compare_versions(b"1.10.0", b"1.9.0"), Some(core::cmp::Ordering::Greater));
        assert_eq!(compare_versions(b"1.2.3", b"1.2.3"), Some(core::cmp::Ordering::Equal));
        assert_eq!(compare_versions(b"1.2.2", b"1.2.3"), Some(core::cmp::Ordering::Less));
        // A malformed side never compares equal/greater.
        assert_eq!(compare_versions(b"1.2.x", b"1.2.3"), None);
        assert_eq!(compare_versions(b"1.2.3", b"bad"), None);
    }

    #[test]
    fn package_code_mapping_keeps_the_platform_answer() {
        assert_eq!(map_package_code(0), PackageActionReport::Succeeded);
        assert_eq!(map_package_code(-1), PackageActionReport::PermissionDenied);
        assert_eq!(map_package_code(-8), PackageActionReport::NotFound);
        assert_eq!(map_package_code(-11), PackageActionReport::IntegrityViolation);
        assert_eq!(map_package_code(-12), PackageActionReport::DeviceError);
        assert_eq!(map_package_code(-30), PackageActionReport::InUse);
        // Unmapped codes are reported verbatim, not reclassified.
        assert_eq!(map_package_code(-99), PackageActionReport::Failed(-99));
        assert_eq!(map_package_code(-7), PackageActionReport::Failed(-7));
    }

    #[test]
    fn newer_staged_index_requires_verified_same_id_and_strictly_newer() {
        let staged = [
            staged_row(b"org.interos.alpha.1.3.0.rapp", b"org.interos.alpha", b"1.3.0", true),
            staged_row(b"org.interos.alpha.1.2.3.rapp", b"org.interos.alpha", b"1.2.3", true),
            staged_row(b"org.interos.alpha.9.9.9.rapp", b"org.interos.alpha", b"9.9.9", false),
            staged_row(b"org.interos.beta.2.0.0.rapp", b"org.interos.beta", b"2.0.0", true),
        ];
        // Newer verified build of the same id -> Some(0).
        assert_eq!(
            newer_staged_index(&staged, 4, b"org.interos.alpha", b"1.2.3"),
            Some(0)
        );
        // Equal version is not an update.
        assert_eq!(
            newer_staged_index(&staged, 4, b"org.interos.alpha", b"1.3.0"),
            None
        );
        // Older is not an update.
        assert_eq!(
            newer_staged_index(&staged, 4, b"org.interos.alpha", b"9.9.9"),
            None
        );
        // A different package is not an update for alpha, but beta's newer
        // verified build is found when querying beta (index 3).
        assert_eq!(
            newer_staged_index(&staged, 4, b"org.interos.beta", b"1.0.0"),
            Some(3)
        );
        // With only the unverified build present, there is no update.
        let only_unverified = [staged_row(
            b"org.interos.alpha.9.9.9.rapp",
            b"org.interos.alpha",
            b"9.9.9",
            false,
        )];
        assert_eq!(
            newer_staged_index(&only_unverified, 1, b"org.interos.alpha", b"1.2.3"),
            None
        );
    }

    #[test]
    fn action_message_and_log_name_the_package_and_outcome() {
        let mut buf = [0u8; MESSAGE_MAX];
        let id = b"org.interos.alpha";
        let n = build_action_message(
            b"Uninstall",
            id,
            PackageActionReport::Succeeded,
            &mut buf,
        );
        let msg = &buf[..n];
        assert!(msg.windows(id.len()).any(|w| w == id), "message names the id");
        assert!(msg.starts_with(b"Uninstall"), "message names the verb");

        let n = build_action_log(
            b"Update",
            id,
            PackageActionReport::Succeeded,
            &mut buf,
        );
        let log = &buf[..n];
        assert!(log.starts_with(b"[AGENT_STORE] Update "), "log is tagged");
        assert!(log.windows(id.len()).any(|w| w == id), "log names the id");
        assert!(log.windows(b"OK".len()).any(|w| w == b"OK"), "log carries OK");

        // A refused code appears verbatim in the log and the message.
        let n = build_action_log(
            b"Uninstall",
            id,
            PackageActionReport::Failed(-12),
            &mut buf,
        );
        let log = &buf[..n];
        assert!(log.windows(b"code=12".len()).any(|w| w == b"code=12"), "log carries the raw code");
        let n = build_action_message(
            b"Uninstall",
            id,
            PackageActionReport::Failed(-12),
            &mut buf,
        );
        assert!(
            &buf[..n].windows(b"12".len()).any(|w| w == b"12"),
            "message carries the raw code"
        );
    }

    #[test]
    fn library_layout_is_non_overlapping_touch_targeted() {
        let theme = &THEME;
        for has_update in [false, true] {
            let (card, cancel, uninstall, update) =
                StoreApp::library_confirm_layout_for(LOGICAL_WIDTH, LOGICAL_HEIGHT, has_update);
            let count = if has_update { 3 } else { 2 };
            let buttons: [Rect; 3] = match update {
                Some(u) => [cancel, uninstall, u],
                None => [cancel, uninstall, Rect::new(0, 0, 0, 0)],
            };
            for i in 0..count {
                let b = buttons[i];
                assert_eq!(b.h, theme.touch.min_target, "every control is a touch target");
                assert!(b.x >= card.x && b.x + b.w <= card.x + card.w, "inside card horizontally");
                assert!(b.y >= card.y && b.y + b.h <= card.y + card.h, "inside card vertically");
                for j in (i + 1)..count {
                    let o = buttons[j];
                    let overlap = !(b.x + b.w <= o.x
                        || o.x + o.w <= b.x
                        || b.y + b.h <= o.y
                        || o.y + o.h <= b.y);
                    assert!(!overlap, "controls overlap (has_update={has_update})");
                }
            }
            assert_eq!(update.is_some(), has_update, "update button tracks has_update");
        }
    }

    #[test]
    fn library_tap_opens_the_card_and_cancel_closes_it() {
        let mut app = StoreApp::new();
        app.load_from_payload(ROW_ALPHA);
        app.select_destination(Destination::Library);
        assert_eq!(app.package_count(), 1);
        assert!(!app.library_row_has_update(0), "no staged build in a fresh app");

        let row_start = app.library_row_start_for(LOGICAL_WIDTH);
        // Tap the first row's vertical middle, well inside the body.
        let tap_y = (row_start + ROW_HEIGHT / 2) as u32;
        assert!(app.handle_tap((LOGICAL_WIDTH / 2) as u32, tap_y), "row tap opens the card");
        assert_eq!(app.library_pending, Some(0));

        // Tapping a gap between rows does not open a card.
        app.cancel_library_confirm();
        assert_eq!(app.library_pending, None);
        let gap_y = (row_start + ROW_HEIGHT + ROW_GAP / 2) as u32;
        assert!(!app.handle_tap((LOGICAL_WIDTH / 2) as u32, gap_y), "gap tap is not a row");
        assert_eq!(app.library_pending, None);

        // Tapping below the last row does not open a card.
        let body = body_rect_for(LOGICAL_WIDTH, LOGICAL_HEIGHT);
        let below_y = (body.y + body.h - 1) as u32;
        assert!(!app.handle_tap((LOGICAL_WIDTH / 2) as u32, below_y), "below-list tap is not a row");
        assert_eq!(app.library_pending, None);

        // Open again and cancel via the card's Cancel control.
        assert!(app.handle_tap((LOGICAL_WIDTH / 2) as u32, tap_y));
        assert_eq!(app.library_pending, Some(0));
        let (_card, cancel, _uninstall, _update) = app.library_card_layout(0);
        let cx = (cancel.x + cancel.w / 2) as u32;
        let cy = (cancel.y + cancel.h / 2) as u32;
        assert!(app.handle_tap(cx, cy), "Cancel closes the card");
        assert_eq!(app.library_pending, None);
    }

    #[test]
    fn library_card_renders_without_panicking() {
        let mut app = StoreApp::new();
        app.load_from_payload(ROW_ALPHA);
        app.select_destination(Destination::Library);
        assert!(app.open_library_confirm(0));
        let mut pixels = [0u32; 360 * 320];
        {
            let mut surface = Surface::new(&mut pixels, 360, 320).expect("canvas fits");
            app.render(&mut surface);
        }
        assert!(
            pixels.iter().any(|p| *p != THEME.surface),
            "the open Library card painted something other than the page"
        );
    }

    // -------------------------------------------------------------------------
    // The storefront categories
    // -------------------------------------------------------------------------

    /// The device's model record as the storage service writes it: a v2
    /// header carrying a dropped count, then rows in
    /// `id state admission role size digest path reason` order.
    const MODEL_RECORD_V2: &[u8] = b"interos-model-registry\t2\t2\n\
gemma-4-e2b\tpresent\tapproved\tgenerative-text\t2100000000\tdigest-a\t/models/a.gguf\tok\n\
embeddinggemma-2\tpresent\tapproved\tembedding\t700000000\tdigest-b\t/models/b.gguf\tok\n";

    /// The same record as a v1 header, before the dropped-count field
    /// existed: the reader must still bind every row and report zero
    /// drops, because the absence of the field means "none", not "zero
    /// known".
    const MODEL_RECORD_V1: &[u8] = b"interos-model-registry\t2\n\
gemma-4-e2b\tpresent\tapproved\tgenerative-text\t2100000000\tdigest-a\t/models/a.gguf\tok\n";

    #[test]
    fn model_record_v2_header_binds_the_dropped_count() {
        let mut rows = [ModelRow::empty(); MAX_MODELS];
        let (count, dropped) =
            parse_registry_record(MODEL_RECORD_V2, &mut rows).expect("a v2 record parses");
        assert_eq!(count, 2);
        assert_eq!(dropped, 2, "the header's third field is the drop count");
        assert_eq!(rows[0].id(), "gemma-4-e2b");
        assert_eq!(rows[0].role_word(), b"generative-text");
        assert_eq!(rows[0].state_word(), b"present");
        assert_eq!(rows[1].id(), "embeddinggemma-2");
        assert_eq!(rows[1].role_word(), b"embedding");
    }

    #[test]
    fn model_record_v1_header_reports_zero_drops() {
        let mut rows = [ModelRow::empty(); MAX_MODELS];
        let (count, dropped) =
            parse_registry_record(MODEL_RECORD_V1, &mut rows).expect("a v1 record parses");
        assert_eq!(count, 1);
        assert_eq!(dropped, 0, "a header without the field has no drops to report");
    }

    #[test]
    fn model_record_with_an_unknown_header_is_refused() {
        let mut rows = [ModelRow::empty(); MAX_MODELS];
        assert!(parse_registry_record(b"something-else\t2\n", &mut rows).is_none());
        assert!(parse_registry_record(b"interos-model-registry\t3\n", &mut rows).is_none());
    }

    #[test]
    fn model_record_skips_rows_it_cannot_place() {
        // A row whose state word is not one the record defines is not
        // shown as "absent": it is unreadable, and an unreadable row is
        // no evidence that the model is missing.
        let malformed = b"interos-model-registry\t2\t0\n\
gemma-4-e2b\tpresent\tapproved\tgenerative-text\t1\td\t/p\tok\n\
mystery-model\twho-knows\tapproved\tgenerative-text\t1\td\t/p\tok\n\
\tpresent\tapproved\tgenerative-text\t1\td\t/p\tok\n";
        let mut rows = [ModelRow::empty(); MAX_MODELS];
        let (count, dropped) = parse_registry_record(malformed, &mut rows).expect("parses");
        assert_eq!(count, 1, "only the well-formed row is shown");
        assert_eq!(dropped, 0, "skipping a malformed row is not the publisher's drop");
        assert_eq!(rows[0].id(), "gemma-4-e2b");
    }

    #[test]
    fn category_empty_sentences_name_the_gap_and_not_a_empty_list() {
        assert!(category_empty_sentence(StoreCategory::Native).is_none());
        assert!(category_empty_sentence(StoreCategory::Ai).is_none());
        let pwa = core::str::from_utf8(
            category_empty_sentence(StoreCategory::Pwa).expect("PWA has a sentence"),
        )
        .expect("the sentence is ASCII");
        assert!(pwa.starts_with("No PWA"), "the sentence names the category: {pwa}");
        assert!(pwa.contains("no PWA install surface"), "the sentence says why");
        let amcp = core::str::from_utf8(
            category_empty_sentence(StoreCategory::Amcp).expect("AMCP has a sentence"),
        )
        .expect("the sentence is ASCII");
        assert!(
            amcp.contains("no platform-wide tool registry"),
            "the sentence says why: {amcp}"
        );
    }

    #[test]
    fn category_counts_follow_the_source_each_one_names() {
        let mut app = StoreApp::new();
        let mut buf = [0u8; 4096];
        let n = write_rows(&mut buf, 4);
        app.load_from_payload(&buf[..n]);
        load_fixture(&mut app, MODEL_RECORD_V2);

        // Native counts what the current destination shows: staged on
        // Discover, installed on Library.
        assert_eq!(app.category_count(StoreCategory::Native), app.staged_count());
        app.select_destination(Destination::Library);
        assert_eq!(app.category_count(StoreCategory::Native), app.package_count());
        assert_eq!(app.category_count(StoreCategory::Ai), 2);
        assert_eq!(app.category_count(StoreCategory::Pwa), 0);
        assert_eq!(app.category_count(StoreCategory::Amcp), 0);

        // A category with no rows reports zero, and the chip says zero.
        app.set_category(2);
        assert_eq!(app.category_count(StoreCategory::Pwa), 0);
    }

    #[test]
    fn chip_selection_switches_category_and_refreshes_the_model_record() {
        let mut app = StoreApp::new();
        load_fixture(&mut app, MODEL_RECORD_V1);
        assert_eq!(app.models_status(), ModelsStatus::Listed);
        assert_eq!(app.model_count(), 1);
        // The host has no data disk, so the reader seam is the fixture;
        // the guest keeps the default that reads the device's file.
        app.set_record_reader(|app| app.load_model_record(MODEL_RECORD_V2));

        // Selecting AI reads the record again, so a model the Agent
        // Manager installed while the store was in the background shows.
        assert!(app.set_category(1), "the AI chip is selectable");
        assert_eq!(app.category(), StoreCategory::Ai);
        assert_eq!(app.models_status(), ModelsStatus::Listed);
        assert_eq!(app.models().len(), 2, "the re-read record is the one shown");

        // Selecting the same chip again is not a change, so the caller
        // does not repaint for nothing.
        assert!(!app.set_category(1));

        // Leaving AI for an empty category keeps the rows it read; the
        // panel is not shown, so a stale list cannot be misread there.
        assert!(app.set_category(2));
        assert_eq!(app.category(), StoreCategory::Pwa);
        assert_eq!(app.models().len(), 2, "the last re-read stays available");
    }

    #[test]
    fn tapping_the_ai_chip_selects_it_and_a_row_names_the_manager() {
        let mut app = StoreApp::new();
        load_fixture(&mut app, MODEL_RECORD_V2);
        // The host has no /data/models/registry.state, so the reader seam
        // points at the fixture already parsed; the guest keeps the
        // default that reads the device file.
        app.set_record_reader(|app| app.load_model_record(MODEL_RECORD_V2));
        let chips = category_chip_rects(LOGICAL_WIDTH);
        let ai = chips[1];
        let cx = (ai.x + ai.w / 2) as u32;
        let cy = (ai.y + ai.h / 2) as u32;

        assert!(app.handle_tap(cx, cy), "the AI chip answers its tap");
        assert_eq!(app.category(), StoreCategory::Ai);
        assert_eq!(app.models_status(), ModelsStatus::Listed);
        assert_eq!(app.models().len(), 2);

        // A tap on the first model row names it and points at the Agent
        // Manager, which owns the install/load/chat verbs.
        let body = body_rect_for(LOGICAL_WIDTH, LOGICAL_HEIGHT);
        let top = StoreApp::models_list_top(body);
        let row_y = (top + ROW_HEIGHT / 2) as u32;
        assert!(app.handle_tap((body.x + body.w / 2) as u32, row_y));
        let message = core::str::from_utf8(app.message()).unwrap_or("");
        assert!(
            message.contains("gemma-4-e2b"),
            "the message names the row: {message}"
        );
        assert!(
            message.contains("Agent Manager"),
            "the message names the app that owns the verb: {message}"
        );

        // A tap in the AI body that is not a row declines, so it cannot
        // fall through into a package install the panel is not showing.
        assert!(!app.handle_tap((body.x + body.w / 2) as u32, (top - 4) as u32), "above the rows is not a row");
    }

    #[test]
    fn tapping_a_chip_while_a_card_is_open_does_not_change_category() {
        let mut app = StoreApp::new();
        let mut buf = [0u8; 4096];
        let n = write_rows(&mut buf, 4);
        app.load_from_payload(&buf[..n]);
        app.select_destination(Destination::Library);
        assert!(app.open_library_confirm(0), "the card is open");

        let chips = category_chip_rects(LOGICAL_WIDTH);
        let ai = chips[1];
        let cx = (ai.x + ai.w / 2) as u32;
        let cy = (ai.y + ai.h / 2) as u32;
        assert!(
            !app.handle_tap(cx, cy),
            "a chip is not a control of the open confirmation card"
        );
        assert_eq!(app.category(), StoreCategory::Native, "the card owns the screen");
        assert_eq!(app.library_pending, Some(0));
    }

    #[test]
    fn a_drag_starting_on_a_chip_does_not_scroll() {
        let mut app = StoreApp::new();
        let mut buf = [0u8; 4096];
        let n = write_rows(&mut buf, 16);
        app.load_from_payload(&buf[..n]);
        app.select_destination(Destination::Library);
        assert_eq!(app.scroll_offset(), 0);

        let chips = category_chip_rects(LOGICAL_WIDTH);
        let ai = chips[1];
        let cx = (ai.x + ai.w / 2) as u32;
        let cy = (ai.y + ai.h / 2) as u32;
        assert!(
            !app.handle_body_drag(cx, cy, -100_000),
            "a drag on the chip row is not a scroll"
        );
        assert_eq!(app.scroll_offset(), 0, "nothing scrolled");

        // The same drag away from the chips still scrolls, so the guard
        // is the chip and not a blanket "the body never scrolls".
        assert!(app.handle_body_drag(360, 800, -100_000));
        assert!(app.scroll_offset() > 0);
    }

    #[test]
    fn the_ai_row_hit_test_matches_the_painted_rows() {
        let mut app = StoreApp::new();
        load_fixture(&mut app, MODEL_RECORD_V2);
        let body = body_rect_for(LOGICAL_WIDTH, LOGICAL_HEIGHT);
        let top = StoreApp::models_list_top(body);
        // WHY computing the expectation instead of hardcoding it: the
        // sentence is wrapped by the same call the panel makes, so this
        // pins the geometry (rows start under the sentence plus its gap)
        // without freezing the sentence's line count, which is a layout
        // fact, not a contract. The separate assertion below proves the
        // sentence really wraps, so the top is not a single-line accident.
        let mut lines: [&[u8]; NOTICE_MAX_LINES] = [b""; NOTICE_MAX_LINES];
        let wrapped = font::wrap_text(
            AI_SUPPLY_SENTENCE,
            typography::CAPTION_SCALE,
            body.w,
            NOTICE_MAX_LINES,
            &mut lines,
        );
        assert!(wrapped >= 2, "the supply sentence wraps at this width");
        assert_eq!(top, body.y + wrapped * typography::CAPTION_LINE_PX + THEME.spacing.sm);

        // Two rows painted at ROW_STRIDE; a finger in the gap between
        // them is not a row, and a finger past the last row is not one
        // either.
        assert_eq!(app.models_row_at(body, top + ROW_HEIGHT / 2), Some(0));
        assert_eq!(app.models_row_at(body, top + ROW_STRIDE + ROW_HEIGHT / 2), Some(1));
        assert_eq!(
            app.models_row_at(body, top + ROW_HEIGHT + ROW_GAP / 2),
            None,
            "the gap between rows is not a row"
        );
        assert_eq!(
            app.models_row_at(body, top + 2 * ROW_STRIDE + 10),
            None,
            "past the last row is not a row"
        );
        assert_eq!(app.models_row_at(body, body.y + 2), None, "above the first row is not one");
    }
}
