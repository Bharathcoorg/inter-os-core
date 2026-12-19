// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

#![no_std]

//! The Agent Store's presentation layer (first slice).
//!
//! WHAT THIS SLICE IS: a native list of what the device already holds.
//! The Library destination reads syscall 76, `package_registry`, through
//! `interos_std::package_registry`, and shows the active rows the platform
//! reported. That is the whole of the data this app has, so that is the
//! whole of what it draws.
//!
//! WHAT THIS SLICE IS NOT: it does not install, remove, or package
//! anything. There is no installable-package catalogue service on the
//! device, there is no on-device packaging service, and there is no
//! recorded execution history. Rather than draw a plausible-looking
//! catalogue for a backend that does not exist, the other three
//! destinations say, in words, what is missing. See
//! [`unavailable_sentence`].
//!
//! WHY the parsing lives here and not in `main.rs`: the parsing is a
//! decision (which rows are malformed, which are merely not active, how
//! many were valid beyond the bound), and a decision buried in the shell
//! can only be exercised on the device. Split here, every rule below is
//! reachable from a host test with a byte string -- the same shape
//! `agent_manager::PackageRegistry::parse_payload` uses for the same
//! syscall.
//!
//! WHY nothing here allocates: the app is `#![no_std]` Ring 3 with no
//! heap in its render or event paths. The package list is a fixed array
//! the caller owns; a reply longer than the array is counted, not
//! grown to fit, and the count line says how many were not shown.

use interos_std::design::components::{
    card, list_row, BottomNavBar, Elevation, ListRow, NavItem, Snackbar,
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
    + spacing::MD;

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
const MESSAGE_MAX: usize = 96;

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
    /// Browse for packages to install. There is no catalogue service
    /// on the device yet, so this destination says so.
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
// The honest sentences
// -----------------------------------------------------------------------------

/// Discover, honestly: there is no catalogue service to browse.
///
/// WHY the sentence names the missing service rather than saying
/// "nothing here yet": a screen that says nothing is a screen a reader
/// assumes is broken or empty by accident. This one names the fact a
/// person can act on -- packages arrive through host tooling, not from
/// this screen -- and it invents no list to fill the space it leaves.
pub const DISCOVER_SENTENCE: &[u8] = b"No package repository is on this device yet. There is no installable-package catalogue service to browse, and packages arrive through host tooling rather than from this screen.";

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

/// The honest sentence for a destination that has no backend yet, or
/// `None` for the Library, which has one.
///
/// WHY one function for three sentences: the rule "a destination with
/// no backend says what is missing, and shows no list" is one rule,
/// and the three destinations are its three applications. A test can
/// then ask the rule itself, for every destination, instead of
/// re-deriving it from three screens.
pub const fn unavailable_sentence(destination: Destination) -> Option<&'static [u8]> {
    match destination {
        Destination::Discover => Some(DISCOVER_SENTENCE),
        Destination::Create => Some(CREATE_SENTENCE),
        Destination::Activity => Some(ACTIVITY_SENTENCE),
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

/// Copies `src` into `dst`, truncated at `dst`'s edge, and returns how
/// many bytes landed.
fn copy_trunc(dst: &mut [u8], src: &[u8]) -> usize {
    let take = src.len().min(dst.len());
    dst[..take].copy_from_slice(&src[..take]);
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

/// The Agent Store's state: where the person is, what the registry
/// said, and the one transient message the screen can show.
///
/// Every field is a value the caller owns. The package list is the
/// fixed array `parse_package_registry` filled; `total_valid` is the
/// count it reported past that array's bound, kept so the count line
/// can say how many packages there are in total, not only how many
/// fit.
#[derive(Clone, Copy)]
pub struct StoreApp {
    /// The destination on screen.
    destination: Destination,
    /// The rows the last parse kept, in reply order.
    packages: [PackageRow; MAX_PACKAGES],
    /// How many of `packages` hold a row.
    package_count: usize,
    /// How many valid rows the reply held, shown or not.
    total_valid: usize,
    /// Whether the platform answered the last query.
    registry: RegistryStatus,
    /// The Library's scroll position, snapped to a row stride.
    scroll: ScrollState,
    /// A transient message (a snackbar), or empty.
    message: [u8; MESSAGE_MAX],
    /// How much of `message` the message uses.
    message_len: usize,
}

impl StoreApp {
    /// A fresh store: on Discover, no query run, no list, no message.
    ///
    /// WHY Discover first: it is the destination the bar offers first,
    /// and the first screen says the truest thing the app knows -- that
    /// there is nowhere to browse yet -- before it lists anything.
    pub const fn new() -> Self {
        Self {
            destination: Destination::Discover,
            packages: [PackageRow::empty(); MAX_PACKAGES],
            package_count: 0,
            total_valid: 0,
            registry: RegistryStatus::NotQueried,
            scroll: ScrollState::new(0, LIBRARY_VIEWPORT_H, 0),
            message: [0; MESSAGE_MAX],
            message_len: 0,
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

    /// Moves to a destination.
    ///
    /// WHY switching clears the message and the scroll: a snackbar
    /// about the Library's registry is not a fact about Discover, and
    /// a scroll position is a position in a list the person has just
    /// left. Carrying either across would show state measured against
    /// a screen that is no longer on display. Returns whether the
    /// destination changed, which is what a caller repaints on.
    pub fn select_destination(&mut self, destination: Destination) -> bool {
        let changed = destination != self.destination;
        self.destination = destination;
        self.clear_message();
        self.scroll = ScrollState::new(self.scroll.content_h, self.scroll.viewport_h, 0);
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
        let content_h = count_line_h() + ROW_GAP + outcome.shown * ROW_STRIDE;
        self.scroll = ScrollState::new(content_h, LIBRARY_VIEWPORT_H, 0);
        outcome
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

    /// Answers a tap: a press on the navigation bar moves to the
    /// destination under it. Returns whether anything changed.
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
        match bar.hit_test(x as usize, y as usize) {
            Some(index) => self.select_index(index),
            None => false,
        }
    }

    /// Answers a drag over the Library body by scrolling it.
    ///
    /// The offset is snapped down to a row stride after the platform
    /// scroll state clamps it, so the first row drawn always starts
    /// flush at the body's top. Returns whether the offset moved,
    /// which is what a caller repaints on.
    pub fn handle_body_drag(&mut self, x: u32, y: u32, dy: i32) -> bool {
        let body = body_rect_for(LOGICAL_WIDTH, LOGICAL_HEIGHT);
        if !body.contains(x as usize, y as usize) {
            return false;
        }
        let before = self.scroll.offset;
        self.scroll.apply_drag(dy);
        self.scroll.offset = (self.scroll.offset / ROW_STRIDE) * ROW_STRIDE;
        self.scroll.clamp();
        self.scroll.offset != before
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

        match self.destination {
            Destination::Library => self.render_library(surface, body),
            other => {
                if let Some(sentence) = unavailable_sentence(other) {
                    render_notice(surface, body, b"Not available yet", sentence, theme.warning);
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
        // catalogue service" into "coming soon" would fail here, and
        // should, because coming soon is a promise this app cannot
        // make on the platform's behalf.
        assert_eq!(
            unavailable_sentence(Destination::Discover),
            Some(
                b"No package repository is on this device yet. There is no installable-package catalogue service to browse, and packages arrive through host tooling rather than from this screen."
                    as &[u8]
            )
        );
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
        assert!(!is_available(Destination::Discover));
        assert!(!is_available(Destination::Create));
        assert!(!is_available(Destination::Activity));
        assert!(is_available(Destination::Library));

        // Visiting an unavailable destination populates nothing: the
        // package list is whatever the registry parse loaded, before
        // and after, and no destination switch fabricates a row.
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
        assert_eq!(app.scroll_offset() % ROW_STRIDE, 0, "offset is not stride-snapped");

        // Already at the end: another drag down moves nothing.
        assert!(!app.handle_body_drag(360, 800, -100_000));

        assert!(app.handle_body_drag(360, 800, 100_000));
        assert_eq!(app.scroll_offset(), 0);

        // A drag in the navigation bar is not a body drag.
        assert!(!app.handle_body_drag(360, (LOGICAL_HEIGHT - 10) as u32, -500));
        assert_eq!(app.scroll_offset(), 0);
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
}
