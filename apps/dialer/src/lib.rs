// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

#![no_std]

pub use interos_std as std;

use interos_std::design::scroll::ScrollState;

/// The app's view of the platform's design system.
pub mod theme;

/// The rectangles the dialer paints its controls in and answers taps in.
pub mod chrome;

pub const CONTACT_NAME_MAX: usize = 16;
pub const CONTACT_NUM_MAX: usize = 16;
pub const CONTACT_RECORD_BYTES: usize = 1 + 1 + CONTACT_NAME_MAX + CONTACT_NUM_MAX; // 34 bytes

/// Maximum durable contacts. Previously capped at 8 due to unescaped 0x0A ('\n')
/// values in the length/id fields failing settings storage checks.
pub const MAX_CONTACTS: usize = 12;

pub const STORE_BLOB_BYTES: usize = 2 + MAX_CONTACTS * CONTACT_RECORD_BYTES;
pub const STORE_VERSION: u8 = 1;

pub const ESCAPE_BYTE: u8 = 0xFE;
pub const ESCAPED_NEWLINE: u8 = 0x8A;
pub const ESCAPED_ESCAPE: u8 = 0xEE;

/// What the modem reported about the call.
///
/// WHY the modem's own answer and not the app's guess: `telephony_dial`
/// returns as soon as the modem has accepted the request, and the modem
/// enters its own `Dialing` state. The app used to turn that acceptance
/// into a connected call, so the screen claimed a call that had never
/// connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModemCallState {
    /// The modem reported no call.
    Idle,
    /// The modem is placing the call.
    Dialing,
    /// The modem reports the call as connected.
    Connected,
    /// The modem reports the call as ended.
    Ended,
    /// The modem reported a state this build does not know.
    Other,
}

/// Reads the modem's own call state out of the telemetry payload.
///
/// WHY a parser and not a guess: the kernel writes the modem's call state
/// into the payload as the modem's own value, and the modem is the only
/// thing that knows whether a call connected. The token is the variant
/// name, so the word before the `{` is the state.
pub fn parse_modem_call_state(payload: &[u8]) -> ModemCallState {
    const KEY: &[u8] = b"\"call_state\":\"";
    let mut i = 0usize;
    while i + KEY.len() <= payload.len() {
        if &payload[i..i + KEY.len()] == KEY {
            let rest = &payload[i + KEY.len()..];
            let end = rest.iter().position(|&b| b == b'"').unwrap_or(rest.len());
            let token = &rest[..end];
            if token.starts_with(b"Idle") {
                return ModemCallState::Idle;
            }
            if token.starts_with(b"Dialing") {
                return ModemCallState::Dialing;
            }
            if token.starts_with(b"Active") {
                return ModemCallState::Connected;
            }
            if token.starts_with(b"Disconnected") {
                return ModemCallState::Ended;
            }
            return ModemCallState::Other;
        }
        i += 1;
    }
    ModemCallState::Other
}

/// Escapes any 0x0A ('\n') or 0xFE bytes in a raw store blob so the serialized
/// settings value never contains a newline.
pub fn escape_store_blob(raw: &[u8], out: &mut [u8]) -> Result<usize, ()> {
    let mut pos = 0usize;
    for &b in raw {
        if b == b'\n' {
            if pos + 2 > out.len() {
                return Err(());
            }
            out[pos] = ESCAPE_BYTE;
            out[pos + 1] = ESCAPED_NEWLINE;
            pos += 2;
        } else if b == ESCAPE_BYTE {
            if pos + 2 > out.len() {
                return Err(());
            }
            out[pos] = ESCAPE_BYTE;
            out[pos + 1] = ESCAPED_ESCAPE;
            pos += 2;
        } else {
            if pos + 1 > out.len() {
                return Err(());
            }
            out[pos] = b;
            pos += 1;
        }
    }
    Ok(pos)
}

/// Unescapes a store blob read from the settings store. Handles both escaped
/// modern payloads and legacy unescaped blobs transparently.
pub fn unescape_store_blob(encoded: &[u8], out: &mut [u8]) -> Result<usize, ()> {
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    while in_pos < encoded.len() {
        let b = encoded[in_pos];
        if b == ESCAPE_BYTE {
            in_pos += 1;
            if in_pos >= encoded.len() {
                return Err(());
            }
            match encoded[in_pos] {
                ESCAPED_NEWLINE => {
                    if out_pos >= out.len() {
                        return Err(());
                    }
                    out[out_pos] = b'\n';
                    out_pos += 1;
                }
                ESCAPED_ESCAPE => {
                    if out_pos >= out.len() {
                        return Err(());
                    }
                    out[out_pos] = ESCAPE_BYTE;
                    out_pos += 1;
                }
                _ => return Err(()),
            }
            in_pos += 1;
        } else {
            if out_pos >= out.len() {
                return Err(());
            }
            out[out_pos] = b;
            out_pos += 1;
            in_pos += 1;
        }
    }
    Ok(out_pos)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ContactRecord {
    pub id: u8,
    pub flags: u8,
    pub name: [u8; CONTACT_NAME_MAX],
    pub number: [u8; CONTACT_NUM_MAX],
}

impl ContactRecord {
    pub const EMPTY: ContactRecord = ContactRecord {
        id: 0,
        flags: 0,
        name: [0; CONTACT_NAME_MAX],
        number: [0; CONTACT_NUM_MAX],
    };

    pub const FLAG_FAVOURITE: u8 = 1 << 0;

    pub fn from_parts(id: u8, name: &[u8], number: &[u8], favourite: bool) -> Self {
        let mut rec = ContactRecord::EMPTY;
        rec.id = id;
        rec.set_favourite(favourite);
        let n = name.len().min(CONTACT_NAME_MAX);
        rec.name[..n].copy_from_slice(&name[..n]);
        let m = number.len().min(CONTACT_NUM_MAX);
        rec.number[..m].copy_from_slice(&number[..m]);
        rec
    }

    pub fn valid(&self) -> bool {
        (1..=MAX_CONTACTS as u8).contains(&self.id)
            && self.flags & !Self::FLAG_FAVOURITE == 0
            && self.name_bytes().iter().all(|b| (0x20..=0x7E).contains(b))
            && self
                .number
                .iter()
                .take(self.number_len())
                .all(|b| b.is_ascii_digit() || *b == b'+' || *b == b'*' || *b == b'#')
    }

    pub fn name_len(&self) -> usize {
        self.name.iter().position(|&b| b == 0).unwrap_or(CONTACT_NAME_MAX)
    }

    pub fn number_len(&self) -> usize {
        self.number
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(CONTACT_NUM_MAX)
    }

    pub fn name_bytes(&self) -> &[u8] {
        &self.name[..self.name_len()]
    }

    pub fn number_bytes(&self) -> &[u8] {
        &self.number[..self.number_len()]
    }

    pub fn is_favourite(&self) -> bool {
        self.flags & Self::FLAG_FAVOURITE != 0
    }

    pub fn set_favourite(&mut self, on: bool) {
        self.flags = (self.flags & !Self::FLAG_FAVOURITE) | (on as u8) * Self::FLAG_FAVOURITE;
    }

    pub fn initial(&self) -> u8 {
        let b = self.name_bytes().first().copied().unwrap_or(b'#');
        if b.is_ascii_lowercase() {
            b - 32
        } else {
            b
        }
    }

    pub fn encode(&self, out: &mut [u8]) {
        out[0] = self.id;
        out[1] = self.flags;
        out[2..2 + CONTACT_NAME_MAX].copy_from_slice(&self.name);
        out[2 + CONTACT_NAME_MAX..2 + CONTACT_NAME_MAX + CONTACT_NUM_MAX].copy_from_slice(&self.number);
    }

    pub fn decode(bytes: &[u8]) -> Option<ContactRecord> {
        if bytes.len() < CONTACT_RECORD_BYTES {
            return None;
        }
        let mut rec = ContactRecord::EMPTY;
        rec.id = bytes[0];
        rec.flags = bytes[1];
        rec.name.copy_from_slice(&bytes[2..2 + CONTACT_NAME_MAX]);
        let num_at = 2 + CONTACT_NAME_MAX;
        rec.number
            .copy_from_slice(&bytes[num_at..num_at + CONTACT_NUM_MAX]);
        if rec.valid() {
            Some(rec)
        } else {
            None
        }
    }
}

/// Standard ITU-T Q.23 Dual-Tone Multi-Frequency (DTMF) acoustic frequency pairs (Hz).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtmfPair {
    pub low_freq_hz: u16,
    pub high_freq_hz: u16,
}

impl DtmfPair {
    pub const fn from_key(key: char) -> Option<Self> {
        match key {
            '1' => Some(Self { low_freq_hz: 697, high_freq_hz: 1209 }),
            '2' => Some(Self { low_freq_hz: 697, high_freq_hz: 1336 }),
            '3' => Some(Self { low_freq_hz: 697, high_freq_hz: 1477 }),
            '4' => Some(Self { low_freq_hz: 770, high_freq_hz: 1209 }),
            '5' => Some(Self { low_freq_hz: 770, high_freq_hz: 1336 }),
            '6' => Some(Self { low_freq_hz: 770, high_freq_hz: 1477 }),
            '7' => Some(Self { low_freq_hz: 852, high_freq_hz: 1209 }),
            '8' => Some(Self { low_freq_hz: 852, high_freq_hz: 1336 }),
            '9' => Some(Self { low_freq_hz: 852, high_freq_hz: 1477 }),
            '*' => Some(Self { low_freq_hz: 941, high_freq_hz: 1209 }),
            '0' => Some(Self { low_freq_hz: 941, high_freq_hz: 1336 }),
            '#' => Some(Self { low_freq_hz: 941, high_freq_hz: 1477 }),
            _ => None,
        }
    }
}

/// Call type classification for call records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallType {
    Outgoing = 0,
    Incoming = 1,
    Missed = 2,
}

pub const MAX_CALL_LOGS: usize = 16;

/// Bounded call history record.
///
/// WHY there is no duration field: the platform's telephony telemetry carries
/// the modem's call state and its signal readings, and no duration. A record
/// that carried one would carry a number this app invented, and a call
/// history that shows an invented duration is a history that cannot be
/// believed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallLogEntry {
    pub number: [u8; CONTACT_NUM_MAX],
    pub number_len: usize,
    pub call_type: CallType,
    pub timestamp_epoch_secs: u64,
}

impl CallLogEntry {
    pub const EMPTY: Self = Self {
        number: [0; CONTACT_NUM_MAX],
        number_len: 0,
        call_type: CallType::Outgoing,
        timestamp_epoch_secs: 0,
    };

    pub fn new(number_bytes: &[u8], call_type: CallType, timestamp: u64) -> Self {
        let mut entry = Self::EMPTY;
        let n = number_bytes.len().min(CONTACT_NUM_MAX);
        entry.number[..n].copy_from_slice(&number_bytes[..n]);
        entry.number_len = n;
        entry.call_type = call_type;
        entry.timestamp_epoch_secs = timestamp;
        entry
    }
}

/// Settings key for persisted call history entries.
pub const RECENTS_STORE_KEY: &str = "dialer.recents.v1";
pub const RECENTS_STORE_VERSION: u8 = 1;
pub const RECENTS_NUM_MAX: usize = 24;
pub const MAX_PERSISTED_RECENTS: usize = 16;
pub const RECENTS_RECORD_BYTES: usize = 1 + 1 + RECENTS_NUM_MAX; // 26 bytes
pub const RECENTS_BLOB_BYTES: usize = 2 + MAX_PERSISTED_RECENTS * RECENTS_RECORD_BYTES; // 418 bytes

/// Outcome tag persisted with each call attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PersistedCallOutcome {
    Idle = 0,
    Dialing = 1,
    Connected = 2,
    Ended = 3,
    Unconfirmed = 4,
    Refused = 5,
    EmergencyRefused = 6,
}

impl PersistedCallOutcome {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Idle),
            1 => Some(Self::Dialing),
            2 => Some(Self::Connected),
            3 => Some(Self::Ended),
            4 => Some(Self::Unconfirmed),
            5 => Some(Self::Refused),
            6 => Some(Self::EmergencyRefused),
            _ => None,
        }
    }
}

/// Persisted entry for the dialer's recent-calls ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistedCallRecord {
    pub number: [u8; RECENTS_NUM_MAX],
    pub len: u8,
    pub emergency: bool,
    pub outcome: PersistedCallOutcome,
}

impl PersistedCallRecord {
    pub const EMPTY: Self = Self {
        number: [0; RECENTS_NUM_MAX],
        len: 0,
        emergency: false,
        outcome: PersistedCallOutcome::Idle,
    };

    pub fn from_parts(number: &[u8], emergency: bool, outcome: PersistedCallOutcome) -> Option<Self> {
        if number.is_empty() || !is_valid_dial_input(number) {
            return None;
        }
        let mut rec = Self::EMPTY;
        let n = number.len().min(RECENTS_NUM_MAX);
        rec.number[..n].copy_from_slice(&number[..n]);
        rec.len = n as u8;
        rec.emergency = emergency;
        rec.outcome = outcome;
        Some(rec)
    }

    pub fn number_bytes(&self) -> &[u8] {
        &self.number[..(self.len as usize).min(RECENTS_NUM_MAX)]
    }
}

/// Validates that `bytes` contains only printable dial characters.
pub fn is_valid_dial_input(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.iter().all(|&b| {
            b.is_ascii_digit() || matches!(b, b'+' | b'*' | b'#' | b'-' | b'(' | b')' | b' ')
        })
}

/// Encodes `records[..count]` into an escaped settings-safe blob.
pub fn encode_recents_blob(records: &[PersistedCallRecord], out: &mut [u8]) -> Result<usize, ()> {
    let count = records.len().min(MAX_PERSISTED_RECENTS);
    let mut raw = [0u8; RECENTS_BLOB_BYTES];
    raw[0] = RECENTS_STORE_VERSION;
    raw[1] = count as u8;
    for (i, rec) in records.iter().take(count).enumerate() {
        let len = (rec.len as usize).min(RECENTS_NUM_MAX);
        if len == 0 || !is_valid_dial_input(&rec.number[..len]) {
            return Err(());
        }
        let off = 2 + i * RECENTS_RECORD_BYTES;
        raw[off] = len as u8;
        raw[off + 1] = ((rec.emergency as u8) << 4) | (rec.outcome as u8 & 0x0F);
        raw[off + 2..off + 2 + len].copy_from_slice(&rec.number[..len]);
    }
    let raw_len = 2 + count * RECENTS_RECORD_BYTES;
    escape_store_blob(&raw[..raw_len], out)
}

/// Decodes an escaped settings blob into `out`, returning the number of valid records.
pub fn decode_recents_blob(encoded: &[u8], out: &mut [PersistedCallRecord]) -> Result<usize, ()> {
    let mut raw = [0u8; RECENTS_BLOB_BYTES];
    let raw_len = unescape_store_blob(encoded, &mut raw)?;
    if raw_len < 2 || raw[0] != RECENTS_STORE_VERSION {
        return Err(());
    }
    let count = raw[1] as usize;
    if count > MAX_PERSISTED_RECENTS || count > out.len() {
        return Err(());
    }
    if raw_len != 2 + count * RECENTS_RECORD_BYTES {
        return Err(());
    }
    for i in 0..count {
        let off = 2 + i * RECENTS_RECORD_BYTES;
        let len = raw[off] as usize;
        if len == 0 || len > RECENTS_NUM_MAX {
            return Err(());
        }
        let flags = raw[off + 1];
        if (flags & !0x1F) != 0 {
            return Err(());
        }
        let emergency = (flags & 0x10) != 0;
        let outcome = PersistedCallOutcome::from_u8(flags & 0x0F).ok_or(())?;
        let mut rec = PersistedCallRecord::EMPTY;
        rec.len = len as u8;
        rec.emergency = emergency;
        rec.outcome = outcome;
        rec.number[..len].copy_from_slice(&raw[off + 2..off + 2 + len]);
        if !is_valid_dial_input(&rec.number[..len]) {
            return Err(());
        }
        out[i] = rec;
    }
    Ok(count)
}

/// Signed screen-space top coordinate for a row starting at `content_y` under `scroll_offset`.
#[inline]
pub const fn scrolled_row_y(content_y: usize, scroll_offset: usize) -> isize {
    content_y as isize - scroll_offset as isize
}

/// Resolves which row index in a uniform scrolling list sits at screen `y`.
#[inline]
pub const fn list_row_at(
    y: usize,
    list_y0: usize,
    viewport_y1: usize,
    row_h: usize,
    scroll_offset: usize,
    count: usize,
) -> Option<usize> {
    if row_h == 0 || y < list_y0 || y >= viewport_y1 {
        return None;
    }
    let content_y = y + scroll_offset;
    if content_y < list_y0 {
        return None;
    }
    let idx = (content_y - list_y0) / row_h;
    if idx < count {
        Some(idx)
    } else {
        None
    }
}

/// Bounded, zero-heap call history circular ledger.
#[derive(Debug, Clone, Copy)]
pub struct CallHistoryLedger {
    pub entries: [CallLogEntry; MAX_CALL_LOGS],
    pub count: usize,
    pub head: usize,
}

impl CallHistoryLedger {
    pub const fn new() -> Self {
        Self {
            entries: [CallLogEntry::EMPTY; MAX_CALL_LOGS],
            count: 0,
            head: 0,
        }
    }

    pub fn push(&mut self, entry: CallLogEntry) {
        self.entries[self.head] = entry;
        self.head = (self.head + 1) % MAX_CALL_LOGS;
        if self.count < MAX_CALL_LOGS {
            self.count += 1;
        }
    }

    pub fn get(&self, idx: usize) -> Option<&CallLogEntry> {
        if idx >= self.count {
            return None;
        }
        // Most recent first: index 0 is (head - 1 + MAX_CALL_LOGS) % MAX_CALL_LOGS
        let slot = (self.head + MAX_CALL_LOGS - 1 - idx) % MAX_CALL_LOGS;
        Some(&self.entries[slot])
    }
}

// ---------------------------------------------------------------------------
// The lists the dialer scrolls.
//
// WHY the extents live here and not in the renderer: a list that is taller
// than its window has to be scrollable, and the height of a list and the
// height of the window it is shown in are one fact. Putting them in the
// model means the test can state the fact without drawing a pixel.
// ---------------------------------------------------------------------------

/// The height of one row in the recents ledger.
pub const RECENTS_ROW_H: usize = 96;

/// The top of the recents list.
pub const RECENTS_Y0: usize = 424;

/// The bottom of the recents list's window.
pub const RECENTS_VIEWPORT_Y1: usize = 1140;

/// The height of one row in the contact list.
pub const CONTACT_ROW_H: usize = 66;

/// The top of the contact list.
pub const CONTACTS_LIST_Y0: usize = 410;

/// The bottom of the contact list's window; the notice band starts here.
pub const CONTACTS_VIEWPORT_Y1: usize = 938;

// ---------------------------------------------------------------------------
// The tab row the dialer draws across the top of every section.
//
// WHY the geometry lives here and not only in the renderer: the row's width is
// the sum of the columns the painter seats, and the only honest way to know a
// tab's label fits its column -- and the row fits the surface -- is to add the
// real columns back. If those numbers live in the painter (`src/main.rs`, a
// `test = false` bin no host test can reach), the gate re-states them as
// literals and the gate and the row can disagree without either failing to
// compile. The painter reads these back, so the row and the gate are one fact.
// ---------------------------------------------------------------------------
pub mod tab_row {
    use crate::theme::type_scale;
    use interos_std::design::font;
    use interos_std::design::outline_text;
    use interos_std::design::viewport;

    /// The rung the tab labels are drawn at: the body rung. WHY not lowered: a
    /// tab that fits only by shrinking its type is a tab the gate passed by
    /// lying about the label, not by the label being short.
    pub const SCALE: usize = type_scale::BODY;

    /// How many tabs the row lays out -- all four sections are live.
    pub const COUNT: usize = 4;

    /// The tab labels, in section order, exactly as the painter draws them.
    pub const LABELS: [&[u8]; COUNT] = [b"Dial", b"Recents", b"Contacts", b"Settings"];

    /// The top of the band the tabs sit in.
    pub const BAND_Y0: usize = 120;

    /// The height of the band the tabs sit in.
    pub const BAND_H: usize = 44;

    /// The width of one tab column.
    pub const COL_W: usize = 147;

    /// The x the first column starts on: the display's margin.
    pub const START_X: usize = 48;

    /// The gap between two tab columns.
    pub const GAP: usize = 12;

    /// The width of the surface the row is laid out on. The painter draws into a
    /// surface of this width, so a row whose last edge passes it is off-screen.
    pub const SURFACE_W: usize = viewport::LOGICAL_WIDTH;

    /// The left edge of the column at `index`, derived forward from the margin,
    /// the column width and the gap -- never a literal that can drift.
    pub const fn col_x0(index: usize) -> usize {
        START_X + index * (COL_W + GAP)
    }

    /// The right edge (one-past) of the column at `index`.
    pub const fn col_x1(index: usize) -> usize {
        col_x0(index) + COL_W
    }

    /// The right edge (one-past the last column) the whole row reaches.
    pub const fn row_right_edge() -> usize {
        START_X + COUNT * COL_W + (COUNT - 1) * GAP
    }

    /// The ascent-plus-descent the rung occupies, i.e. the vertical band a tab's
    /// line box claims. WHY not the line box the painter centres with: the gate
    /// is asked whether the rung fits the band the app draws it into, and that
    /// extent is the face's own ascent plus descent at the rung's em.
    pub const fn rung_band_h() -> usize {
        // `row_band(0, scale).1` is the band's lower row for a run based at 0,
        // which is exactly the ascent-plus-descent height the rung occupies.
        outline_text::row_band(0, SCALE).1
    }

    /// Whether one tab label fits a column `col_w` wide at the rung it is drawn at.
    pub fn label_fits_column(label: &[u8], col_w: usize) -> bool {
        font::measure(label, SCALE) <= col_w
    }

    /// Whether every tab label fits the column the painter gives it.
    pub fn each_label_fits_column() -> bool {
        let mut i = 0;
        while i < COUNT {
            if !label_fits_column(LABELS[i], COL_W) {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Whether every tab label fits a column `col_w` wide -- the gate asked with
    /// the container narrowed, to prove it tracks the column and not a literal.
    pub fn each_label_fits_column_at(col_w: usize) -> bool {
        let mut i = 0;
        while i < COUNT {
            if !label_fits_column(LABELS[i], col_w) {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Whether the row ends on or before a surface `surface_w` wide.
    pub const fn row_fits(surface_w: usize) -> bool {
        row_right_edge() <= surface_w
    }
}

/// How tall a scrollable list is, and how much of it is on screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrollExtents {
    /// The height of the whole list.
    pub content_h: usize,
    /// The height of the part of the list that is on screen.
    pub viewport_h: usize,
}

impl ScrollExtents {
    /// Whether the list has anything below the fold.
    ///
    /// WHY this is asked of the extents and not of the scroll state: a list
    /// that fits does not need an indicator, and an indicator on a list that
    /// fits is a control that says there is more when there is not.
    pub const fn scrolls(self) -> bool {
        self.content_h > self.viewport_h
    }

    /// The scroll state these extents describe.
    pub const fn state(self) -> ScrollState {
        ScrollState::new(self.content_h, self.viewport_h, 0)
    }
}

/// The extents of the recents ledger.
///
/// WHY the ledger's window is the whole content band: the recents section
/// owns that band, and a ledger that could only be scrolled through a
/// window smaller than its own would leave the rows below the fold
/// unreachable in the one section that has nothing else to show.
pub const fn recents_scroll_extents(entries: usize) -> ScrollExtents {
    ScrollExtents {
        content_h: entries * RECENTS_ROW_H,
        viewport_h: RECENTS_VIEWPORT_Y1 - RECENTS_Y0,
    }
}

/// The extents of the contact list.
pub const fn contacts_scroll_extents(rows: usize) -> ScrollExtents {
    ScrollExtents {
        content_h: rows * CONTACT_ROW_H,
        viewport_h: CONTACTS_VIEWPORT_Y1 - CONTACTS_LIST_Y0,
    }
}

// ---------------------------------------------------------------------------
// The ringtone picker.
// ---------------------------------------------------------------------------

/// One audio document the picker can offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingtoneChoice {
    /// The document's file name, which is what the row shows.
    pub name: [u8; 40],
    /// How many bytes of the name are used.
    pub name_len: usize,
    /// The document's path, which is what the ringtone slot holds.
    pub path: [u8; 96],
    /// How many bytes of the path are used.
    pub path_len: usize,
}

impl RingtoneChoice {
    /// An empty choice.
    pub const EMPTY: Self = Self {
        name: [0; 40],
        name_len: 0,
        path: [0; 96],
        path_len: 0,
    };
}

/// Reads the audio documents out of the platform's index answer.
///
/// WHY the picker is built from the index and not from a list this app keeps:
/// the ringtone slot names a document on the device, and the documents on the
/// device are the platform's. A picker over the app's own list would offer
/// files the platform does not hold.
///
/// WHY only audio documents: the slot is a ringtone, and a ringtone that is
/// a photograph is not a ringtone.
pub fn parse_audio_documents(payload: &[u8], out: &mut [RingtoneChoice]) -> usize {
    let mut count = 0usize;
    for line in payload.split(|byte| *byte == b'\n') {
        if count >= out.len() {
            break;
        }
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split(|byte| *byte == b'|');
        let _id = fields.next();
        let Some(path) = fields.next() else { continue };
        let Some(mime) = fields.next() else { continue };
        if !mime.starts_with(b"audio/") {
            continue;
        }
        let n = path.len().min(out[count].path.len());
        out[count].path[..n].copy_from_slice(&path[..n]);
        out[count].path_len = n;
        let name = match path.iter().rposition(|byte| *byte == b'/') {
            Some(index) => &path[index + 1..],
            None => path,
        };
        let m = name.len().min(out[count].name.len());
        out[count].name[..m].copy_from_slice(&name[..m]);
        out[count].name_len = m;
        count += 1;
    }
    count
}

// ---------------------------------------------------------------------------
// The keypad-tone preference.
// ---------------------------------------------------------------------------

/// The settings key the keypad-tone preference is stored under.
pub const DTMF_ENABLED_KEY: &str = "dialer.dtmf.enabled";

/// Whether the keypad sounds while a digit is entered.
///
/// WHY the default is on: a phone whose keypad is silent because the
/// preference was never written is a phone the user cannot use without
/// looking at the screen, and the platform's own answer to "the user has not
/// chosen" is the ordinary behaviour.
pub fn dtmf_enabled() -> bool {
    let mut buf = [0u8; 16];
    match std::settings_get(DTMF_ENABLED_KEY, &mut buf) {
        Ok(n) if n > 0 => buf[0] != b'0',
        _ => true,
    }
}

/// Stores the keypad-tone preference.
pub fn set_dtmf_enabled(enabled: bool) -> Result<(), i64> {
    std::settings_set(DTMF_ENABLED_KEY, if enabled { b"1" } else { b"0" })
}

/// Writes a number into `out` as decimal and returns how many bytes it wrote.
///
/// WHY this is here and not only in the binary: the app has to put a
/// platform's error code into a log line, and a log line that says "code -"
/// without the number is not a report of what the platform answered.
pub fn put_decimal(mut value: u32, out: &mut [u8]) -> usize {
    if value == 0 {
        if out.is_empty() {
            return 0;
        }
        out[0] = b'0';
        return 1;
    }
    let mut digits = [0u8; 10];
    let mut count = 0usize;
    while value > 0 && count < digits.len() {
        digits[count] = b'0' + (value % 10) as u8;
        value /= 10;
        count += 1;
    }
    let mut written = 0usize;
    let mut index = count;
    while index > 0 {
        index -= 1;
        if written >= out.len() {
            break;
        }
        out[written] = digits[index];
        written += 1;
    }
    written
}

// ---------------------------------------------------------------------------
// The settings surface.
// ---------------------------------------------------------------------------

/// The settings the dialer's settings surface offers.
///
/// WHY the surface names the settings it cannot offer: the dialer's design
/// document asks for a default-SIM choice, and the platform exposes one SIM
/// profile and no subscription-selection call. A row that says so is an
/// answer; a row that offers a choice which cannot be made is a lie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsRow {
    /// The document the device plays for an incoming call.
    Ringtone,
    /// Whether a pressed key sounds.
    KeypadTone,
    /// Which SIM the phone calls on.
    DefaultSim,
    /// What the platform reports about the length of a call.
    CallDuration,
}

impl SettingsRow {
    /// The rows, in the order the surface shows them.
    pub const ORDER: [SettingsRow; 4] = [
        SettingsRow::Ringtone,
        SettingsRow::KeypadTone,
        SettingsRow::DefaultSim,
        SettingsRow::CallDuration,
    ];

    /// The row's title.
    pub const fn title(self) -> &'static [u8] {
        match self {
            SettingsRow::Ringtone => b"Ringtone",
            SettingsRow::KeypadTone => b"Keypad tone",
            SettingsRow::DefaultSim => b"Default SIM",
            SettingsRow::CallDuration => b"Call duration",
        }
    }

    /// The row's note: what the platform actually supports.
    pub const fn note(self) -> &'static [u8] {
        match self {
            SettingsRow::Ringtone => b"The document the device plays for an incoming call",
            SettingsRow::KeypadTone => b"Whether a pressed key sounds",
            SettingsRow::DefaultSim => {
                b"Not supported: the platform exposes one SIM and no way to choose"
            }
            SettingsRow::CallDuration => b"The platform's telephony telemetry carries no duration",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_and_unescape_roundtrip_with_0x0a() {
        let raw = [STORE_VERSION, 10, 0x0A, 42, 0xFE, 99];
        let mut enc = [0u8; 32];
        let enc_len = escape_store_blob(&raw, &mut enc).expect("escape");
        // Must contain NO 0x0A bytes
        assert!(!enc[..enc_len].iter().any(|&b| b == b'\n'));

        let mut dec = [0u8; 32];
        let dec_len = unescape_store_blob(&enc[..enc_len], &mut dec).expect("unescape");
        assert_eq!(&dec[..dec_len], &raw[..]);
    }

    #[test]
    fn contact_store_10_contacts_ceiling_lifted() {
        // Create 10 valid contact records
        let mut raw = [0u8; STORE_BLOB_BYTES];
        raw[0] = STORE_VERSION;
        raw[1] = 10; // count = 10 is 0x0A!

        for i in 1..=10 {
            let name = b"Contact";
            let num = b"+123456789";
            let rec = ContactRecord::from_parts(i as u8, name, num, i % 2 == 0);
            assert!(rec.valid());
            let offset = 2 + (i - 1) * CONTACT_RECORD_BYTES;
            rec.encode(&mut raw[offset..offset + CONTACT_RECORD_BYTES]);
        }
        let raw_len = 2 + 10 * CONTACT_RECORD_BYTES;

        // Escaped output must have no 0x0A
        let mut enc = [0u8; STORE_BLOB_BYTES + 32];
        let enc_len = escape_store_blob(&raw[..raw_len], &mut enc).expect("escape");
        assert!(!enc[..enc_len].iter().any(|&b| b == b'\n'));

        // Unescaped matches raw
        let mut dec = [0u8; STORE_BLOB_BYTES];
        let dec_len = unescape_store_blob(&enc[..enc_len], &mut dec).expect("unescape");
        assert_eq!(dec_len, raw_len);
        assert_eq!(&dec[..dec_len], &raw[..raw_len]);

        // Verify the 10th record (id = 10, which was 0x0A) decodes properly
        let offset_10 = 2 + 9 * CONTACT_RECORD_BYTES;
        let rec10 = ContactRecord::decode(&dec[offset_10..offset_10 + CONTACT_RECORD_BYTES]).expect("rec 10 decode");
        assert_eq!(rec10.id, 10);
    }

    #[test]
    fn legacy_unescaped_blob_decodes_identically() {
        let legacy = [STORE_VERSION, 2, 1, 0, b'A', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'1', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut dec = [0u8; 64];
        let dec_len = unescape_store_blob(&legacy, &mut dec).expect("unescape legacy");
        assert_eq!(&dec[..dec_len], &legacy[..]);
    }

    #[test]
    fn test_dtmf_frequencies() {
        assert_eq!(DtmfPair::from_key('1'), Some(DtmfPair { low_freq_hz: 697, high_freq_hz: 1209 }));
        assert_eq!(DtmfPair::from_key('5'), Some(DtmfPair { low_freq_hz: 770, high_freq_hz: 1336 }));
        assert_eq!(DtmfPair::from_key('#'), Some(DtmfPair { low_freq_hz: 941, high_freq_hz: 1477 }));
        assert_eq!(DtmfPair::from_key('X'), None);
    }

    #[test]
    fn the_modem_call_state_comes_from_the_modem_and_not_from_the_acceptance() {
        // WHY this test exists: `telephony_dial` returns as soon as the modem
        // has accepted the request, and the modem enters its own `Dialing`
        // state. The app used to report that acceptance as a connected call,
        // so the screen claimed a call that had never connected.
        let dialing = br#"{"present":true,"operator":"none","rssi":99,"bars":0,"dbm":-110,"state":"PowerDown","call_state":"Dialing { destination: \"555\", start_ticks: 42 }","pdp_active":false,"ip":0.0.0.0}"#;
        assert_eq!(parse_modem_call_state(dialing), ModemCallState::Dialing);

        let active = br#"{"present":true,"call_state":"Active { number: \"555\", start_ticks: 42 }"}"#;
        assert_eq!(parse_modem_call_state(active), ModemCallState::Connected);

        let idle = br#"{"present":true,"call_state":"Idle"}"#;
        assert_eq!(parse_modem_call_state(idle), ModemCallState::Idle);

        let ended = br#"{"present":true,"call_state":"Disconnected"}"#;
        assert_eq!(parse_modem_call_state(ended), ModemCallState::Ended);

        // "Alerting" is the modem ringing out, which is not a connection.
        let alerting = br#"{"present":true,"call_state":"Alerting { destination: \"555\", start_ticks: 42 }"}"#;
        assert_eq!(parse_modem_call_state(alerting), ModemCallState::Other);

        // A payload with no call state at all is not a call.
        assert_eq!(
            parse_modem_call_state(br#"{"present":false,"bars":0}"#),
            ModemCallState::Other
        );
    }

    #[test]
    fn test_call_history_ledger() {        let mut ledger = CallHistoryLedger::new();
        assert_eq!(ledger.count, 0);

        ledger.push(CallLogEntry::new(b"+15551234", CallType::Outgoing, 1000));
        assert_eq!(ledger.count, 1);
        let first = ledger.get(0).unwrap();
        assert_eq!(&first.number[..first.number_len], b"+15551234");
        assert_eq!(first.call_type, CallType::Outgoing);

        // Push 20 calls to verify circular overwrite at capacity 16
        for i in 2..=20 {
            ledger.push(CallLogEntry::new(b"+15550000", CallType::Incoming, 1000 + i as u64));
        }
        assert_eq!(ledger.count, MAX_CALL_LOGS);
        // The newest call is first and the oldest is still the sixteenth.
        assert_eq!(ledger.get(0).unwrap().timestamp_epoch_secs, 1020);
        assert_eq!(ledger.get(15).unwrap().timestamp_epoch_secs, 1005);
        assert_eq!(ledger.get(16), None);
    }

    #[test]
    fn the_recents_list_scrolls_when_there_is_more_than_it_can_show() {
        // A ledger that fits its window needs no indicator, and one that does
        // not fit has to be scrollable, or the rows below the fold are
        // unreachable.
        let fits = recents_scroll_extents(3);
        assert!(!fits.scrolls());
        assert_eq!(fits.content_h, 3 * RECENTS_ROW_H);
        assert_eq!(fits.viewport_h, RECENTS_VIEWPORT_Y1 - RECENTS_Y0);

        let overflows = recents_scroll_extents(16);
        assert!(overflows.scrolls());
        assert!(overflows.state().max_offset() > 0);
    }

    #[test]
    fn the_contact_list_scrolls_when_there_is_more_than_it_can_show() {
        let fits = contacts_scroll_extents(4);
        assert!(!fits.scrolls());
        assert_eq!(fits.content_h, 4 * CONTACT_ROW_H);
        assert_eq!(fits.viewport_h, CONTACTS_VIEWPORT_Y1 - CONTACTS_LIST_Y0);

        // Twelve saved and twelve unsaved contacts are more than the window
        // holds, and every one of them has to be reachable.
        let overflows = contacts_scroll_extents(24);
        assert!(overflows.scrolls());
        assert!(overflows.state().max_offset() > 0);
    }

    #[test]
    fn the_ringtone_picker_offers_only_the_audio_documents_the_platform_holds() {
        let payload = b"1|/storage/audio/chime.pcm|audio/x-wav|bytes|4096|7\n2|/storage/photos/shot-1.ppm|image/x-portable-pixmap|bytes|2048|9\n3|/storage/audio/alarm.pcm|audio/x-wav|bytes|1024|11\n";
        let mut choices = [RingtoneChoice::EMPTY; 4];
        let n = parse_audio_documents(payload, &mut choices);
        // The photograph is not a ringtone.
        assert_eq!(n, 2);
        assert_eq!(&choices[0].path[..choices[0].path_len], b"/storage/audio/chime.pcm");
        assert_eq!(&choices[0].name[..choices[0].name_len], b"chime.pcm");
        assert_eq!(&choices[1].name[..choices[1].name_len], b"alarm.pcm");
    }

    #[test]
    fn the_ringtone_picker_survives_an_index_answer_with_nothing_in_it() {
        let mut choices = [RingtoneChoice::EMPTY; 2];
        assert_eq!(parse_audio_documents(b"", &mut choices), 0);
        assert_eq!(parse_audio_documents(b"garbage\n", &mut choices), 0);
    }

    #[test]
    fn the_settings_surface_says_which_choices_the_platform_does_not_offer() {
        // The default-SIM row has to name the limit rather than offer a
        // choice the platform cannot make.
        let note = core::str::from_utf8(SettingsRow::DefaultSim.note()).unwrap();
        assert!(note.contains("Not supported"));
        assert!(note.contains("one SIM"));
        // The duration row has to say the platform reports none.
        let note = core::str::from_utf8(SettingsRow::CallDuration.note()).unwrap();
        assert!(note.contains("no duration"));
        // Every row has a title and a note.
        for row in SettingsRow::ORDER {
            assert!(!row.title().is_empty());
            assert!(!row.note().is_empty());
        }
    }

    #[test]
    fn test_dialer_ui_strings_fit_horizontal_bands() {
        use interos_std::design::font;

        const DISPLAY_W: usize = 672;

        // 1. The tab row is measured against what the app actually draws: the
        //    real labels, at the real column, on the real rung, and the whole row
        //    laid end to end against the real surface -- not a stale 3-label set
        //    held to a 208px pin that the painter never uses.
        for t in tab_row::LABELS.iter() {
            let w = font::measure(t, tab_row::SCALE);
            assert!(
                w <= tab_row::COL_W,
                "Tab label {:?} width {} exceeds its {}px column",
                core::str::from_utf8(t).unwrap(),
                w,
                tab_row::COL_W
            );
        }
        assert!(
            tab_row::each_label_fits_column(),
            "a tab label overruns the column the painter gives it"
        );
        assert!(
            tab_row::row_fits(tab_row::SURFACE_W),
            "tab row right edge {} overruns the {}-wide surface",
            tab_row::row_right_edge(),
            tab_row::SURFACE_W
        );
        let (_top, band_h) = interos_std::design::outline_text::row_band(0, tab_row::SCALE);
        assert!(
            band_h <= tab_row::BAND_H,
            "tab rung band {} exceeds the {}px tab band",
            band_h,
            tab_row::BAND_H
        );

        // 2. Settings row titles and notes must fit within DISPLAY_W - 48 at scale 1
        for row in SettingsRow::ORDER {
            let tw = font::measure(row.title(), 1);
            assert!(tw <= DISPLAY_W - 48, "Settings title {:?} exceeds band", core::str::from_utf8(row.title()).unwrap());
            let nw = font::measure(row.note(), 1);
            assert!(nw <= DISPLAY_W - 48, "Settings note {:?} exceeds band", core::str::from_utf8(row.note()).unwrap());
        }

        // 3. Contact store capacity line: ensure correct byte formatting without null bytes
        let mut line = [0u8; 96];
        let mut n = 0;
        let head = b"Saved ";
        line[n..n + head.len()].copy_from_slice(head);
        n += head.len();
        line[n] = b'3';
        n += 1;
        let mid = b" of ";
        line[n..n + mid.len()].copy_from_slice(mid);
        n += mid.len();
        line[n..n + 2].copy_from_slice(b"12");
        n += 2;
        assert_eq!(&line[..n], b"Saved 3 of 12");
        assert!(!line[..n].contains(&0), "Formatted string must not contain null bytes");
        assert!(font::measure(&line[..n], 1) <= DISPLAY_W - 48);
    }

    /// The re-pointed tab gate must actually bite: it refuses a row whose columns
    /// overrun the surface, and a label that no longer fits the column the painter
    /// gives it -- proving the gate tracks the geometry the app draws, not the
    /// stale 3-label / 208px pin it replaced.
    #[test]
    fn test_dialer_tab_gate_refuses_a_clipped_row() {
        use interos_std::design::{font, outline_text};

        // The real row fits the real surface, but the same arithmetic on a
        // surface narrowed to just under the row's own right edge is refused.
        let right = tab_row::row_right_edge();
        assert!(tab_row::row_fits(tab_row::SURFACE_W));
        assert!(!tab_row::row_fits(right - 1));

        // The real labels fit the column the painter gives them, but a column
        // narrowed under the widest label's own advance is refused -- the gate
        // tracks the column, not the 208px pin it replaced.
        let mut widest = 0usize;
        let mut widest_label: &[u8] = b"";
        for t in tab_row::LABELS.iter() {
            let w = font::measure(t, tab_row::SCALE);
            if w > widest {
                widest = w;
                widest_label = t;
            }
        }
        assert!(tab_row::each_label_fits_column());
        assert!(tab_row::label_fits_column(widest_label, widest));
        assert!(!tab_row::label_fits_column(widest_label, widest - 1));
        assert!(!tab_row::each_label_fits_column_at(widest - 1));

        // The rung's own ascent+descent fits the band the painter centres it in.
        let band_h = outline_text::row_band(0, tab_row::SCALE).1;
        assert!(band_h <= tab_row::BAND_H);
    }

    // ---------------------------------------------------------------------
    // Touch geometry: every control answers the plate it paints, at the size
    // the platform calls a floor.
    //
    // WHY these gates read `chrome` rather than the renderer: the renderer
    // lives in the binary, which is built without a test harness, so the only
    // way a test can hold it to a number is for the number to be declared here
    // and for the renderer to read it back. A gate against a copy of the
    // geometry would pass while the screen moved.
    // ---------------------------------------------------------------------

    #[test]
    fn the_back_chip_answers_only_the_plate_it_paints() {
        use interos_std::design::back_button;
        // Every pixel of the chip's plate answers.
        for y in back_button::Y..back_button::Y + back_button::SIZE {
            for x in back_button::X..back_button::X + back_button::SIZE {
                assert!(chrome::back_claims(x, y), "chip plate ({x},{y}) went dead");
            }
        }
        // The columns the header used to union past the plate -- 72..100 held
        // the app's own title ink -- answer nothing now.
        for x in back_button::X + back_button::SIZE..100 {
            assert!(
                !chrome::back_claims(x, back_button::Y + back_button::SIZE / 2),
                "x={x} past the chip still quit the app"
            );
        }
        assert!(!chrome::back_claims(
            back_button::X - 1,
            back_button::Y + back_button::SIZE / 2
        ));
    }

    #[test]
    fn the_back_chip_is_painted_and_its_plate_clears_the_floor() {
        use interos_std::design::back_button;
        // WHY ink is asked for here: a chip that answers a rect nobody drew is
        // the worst of the three defects, so the gate checks the SDK paints
        // inside the very rect `chrome::back_claims` answers.
        assert!(back_button::SIZE >= interos_std::design::touch::MIN_TARGET);
        let mut inked = 0usize;
        for y in back_button::Y..back_button::Y + back_button::SIZE {
            for x in back_button::X..back_button::X + back_button::SIZE {
                if back_button::pixel_for_theme(x, y, &theme::THEME).is_some() {
                    inked += 1;
                }
            }
        }
        assert!(
            inked > 0,
            "the back chip's plate is answered but holds no ink"
        );
    }

    #[test]
    fn the_card_discs_answer_the_ring_the_card_inks() {
        use interos_std::design::touch::MIN_TARGET;
        // The plate is the floor across, so a control that was forty rows of
        // ink is now forty-four of plate.
        assert!(chrome::DISC_R as usize * 2 >= MIN_TARGET);
        // The press answers exactly the ring the card fills: the floor's edge
        // claims, the row outside it does not.
        assert!(chrome::disc_claims(
            chrome::PLUS_CX + MIN_TARGET / 2,
            chrome::PLUS_CY,
            chrome::PLUS_CX + MIN_TARGET / 2,
            chrome::PLUS_CY
        ));
        assert!(!chrome::plus_claims(
            chrome::PLUS_CX + MIN_TARGET / 2 + 1,
            chrome::PLUS_CY
        ));
        assert!(!chrome::clear_claims(chrome::CLEAR_CX - MIN_TARGET / 2 - 1, chrome::CLEAR_CY));
        // Both discs stay inside the card they are painted on.
        assert!(chrome::PLUS_CX - chrome::DISC_R as usize >= chrome::DISPLAY_X0);
        assert!(chrome::CLEAR_CX + chrome::DISC_R as usize <= chrome::DISPLAY_X1);
    }

    #[test]
    fn the_action_pills_answer_their_own_plates() {
        use interos_std::design::touch::MIN_TARGET;
        for pill in chrome::ACTION_PILLS.iter() {
            assert!(pill.w >= MIN_TARGET && pill.h >= MIN_TARGET);
        }
        // Each plate answers corner to corner -- and the row just past each edge
        // does not answer at all. Those two rows are the fix: the press used to
        // test `y < 345`, six rows below the plate's own bottom edge.
        for pill in chrome::ACTION_PILLS.iter() {
            for y in pill.y..pill.y + pill.h {
                for x in pill.x..pill.x + pill.w {
                    assert!(chrome::action_pill_at(x, y).is_some());
                }
            }
            assert_eq!(chrome::action_pill_at(pill.x + 1, pill.y + pill.h), None);
            assert_eq!(chrome::action_pill_at(pill.x + pill.w, pill.y + 1), None);
        }
        assert_eq!(chrome::action_pill_at(90, 344), None);
        assert_eq!(chrome::action_pill_at(340, 310), None);
        // The gap between the two pills is page, not a control.
        assert_eq!(chrome::action_pill_at(360, 310), None);
    }

    #[test]
    fn the_favourite_pill_clears_the_floor_and_answers_its_plate() {
        use interos_std::design::touch::MIN_TARGET;
        // The pill used to be both painted and answered at thirty-six rows: two
        // agreeing numbers, both under the floor.
        assert!(chrome::FAV_PILL.h >= MIN_TARGET);
        assert!(chrome::FAV_PILL.w >= MIN_TARGET);
        assert!(chrome::fav_pill_claims(chrome::FAV_PILL.x, chrome::FAV_PILL.y));
        assert!(chrome::fav_pill_claims(
            chrome::FAV_PILL.x + chrome::FAV_PILL.w - 1,
            chrome::FAV_PILL.y + MIN_TARGET - 1
        ));
        assert!(!chrome::fav_pill_claims(
            chrome::FAV_PILL.x + chrome::FAV_PILL.w,
            chrome::FAV_PILL.y
        ));
        assert!(!chrome::fav_pill_claims(
            chrome::FAV_PILL.x,
            chrome::FAV_PILL.y + chrome::FAV_PILL.h
        ));
        assert!(chrome::FAV_PILL.y >= chrome::DISPLAY_Y0);
        assert!(chrome::FAV_PILL.y + chrome::FAV_PILL.h <= chrome::DISPLAY_Y1);
    }

    #[test]
    fn the_editor_field_discs_are_one_size_and_never_touch() {
        use interos_std::design::touch::MIN_TARGET;
        // Painted at eighteen rows, answered at twenty-two: the press landed on
        // four rows of card never drawn as a button. One radius now, and it
        // clears the floor.
        assert!(chrome::FIELD_DISC_R as usize * 2 >= MIN_TARGET);
        // Two tangent circles read as one control, so the centres sit further
        // apart than the two plates.
        assert!(
            chrome::FIELD_CLEAR_DX - chrome::FIELD_BACKSPACE_DX
                >= 2 * chrome::FIELD_DISC_R as usize + 8
        );
        let clear = chrome::DISPLAY_X1 - chrome::FIELD_CLEAR_DX;
        let back = chrome::DISPLAY_X1 - chrome::FIELD_BACKSPACE_DX;
        assert!(clear + chrome::FIELD_DISC_R as usize <= back - chrome::FIELD_DISC_R as usize);
        assert!(back + chrome::FIELD_DISC_R as usize <= chrome::DISPLAY_X1);
    }

    #[test]
    fn the_row_star_clears_the_floor() {
        use interos_std::design::touch::MIN_TARGET;
        assert!(chrome::STAR_R as usize * 2 >= MIN_TARGET);
        assert_eq!(chrome::STAR_R, chrome::DISC_R);
        assert!(chrome::STAR_CX + chrome::STAR_R as usize <= chrome::DISPLAY_X1);
    }

    #[test]
    fn the_home_pill_sits_inside_the_strip_that_answers_it() {
        use interos_std::design::touch::MIN_TARGET;
        // The strip is a gesture, so it may be generous -- but it must clear the
        // floor on both edges, and the pill drawn inside it must not be the
        // reason the strip is smaller than the page it lives on.
        assert!(chrome::HOME_HIT.w >= MIN_TARGET && chrome::HOME_HIT.h >= MIN_TARGET);
        assert!(chrome::HOME_PILL.x >= chrome::HOME_HIT.x);
        assert!(chrome::HOME_PILL.x + chrome::HOME_PILL.w
            <= chrome::HOME_HIT.x + chrome::HOME_HIT.w);
        assert!(chrome::HOME_PILL.y >= chrome::HOME_HIT.y);
        assert!(chrome::HOME_PILL.y + chrome::HOME_PILL.h
            <= chrome::HOME_HIT.y + chrome::HOME_HIT.h);
        // The points the interaction contracts tap stay live on the strip.
        assert!(chrome::home_claims(360, 1410));
        assert!(chrome::home_claims(360, 1420));
        assert!(chrome::home_claims(chrome::HOME_PILL.x + 1, chrome::HOME_PILL.y + 1));
        assert!(!chrome::home_claims(360, chrome::HOME_HIT.y - 1));
    }

    #[test]
    fn list_rows_answer_only_where_the_card_is_inked() {
        // The settings rows, the ringtone rows and the recents ledger all chose
        // their row from `y` alone, so the page margins answered controls no
        // ink had ever drawn there.
        assert!(!chrome::card_columns(chrome::DISPLAY_X0 - 1));
        assert!(chrome::card_columns(chrome::DISPLAY_X0));
        assert!(chrome::card_columns(chrome::DISPLAY_X1 - 1));
        assert!(!chrome::card_columns(chrome::DISPLAY_X1));
    }

    #[test]
    fn contact_record_width_matches_shared_store_format() {
        assert_eq!(CONTACT_NAME_MAX, 16);
        assert_eq!(CONTACT_NUM_MAX, 16);
        assert_eq!(CONTACT_RECORD_BYTES, 34);
        assert_eq!(STORE_BLOB_BYTES, 2 + 12 * 34);
        assert!(STORE_BLOB_BYTES + 32 <= 512);
    }

    #[test]
    fn recents_blob_roundtrips_with_newline_count_and_len_10() {
        let mut records = [PersistedCallRecord::EMPTY; MAX_PERSISTED_RECENTS];
        for i in 0..10 {
            let num = if i == 0 { b"911".as_slice() } else { b"+155501001".as_slice() }; // 10 bytes = 0x0A!
            records[i] = PersistedCallRecord::from_parts(
                num,
                i == 0,
                if i == 0 {
                    PersistedCallOutcome::EmergencyRefused
                } else {
                    PersistedCallOutcome::Refused
                },
            )
            .unwrap();
        }
        let mut encoded = [0u8; RECENTS_BLOB_BYTES + 32];
        let enc_len = encode_recents_blob(&records[..10], &mut encoded).expect("encode recents");
        assert!(!encoded[..enc_len].contains(&b'\n'));
        assert!(enc_len <= 512);

        let mut decoded = [PersistedCallRecord::EMPTY; MAX_PERSISTED_RECENTS];
        let dec_count = decode_recents_blob(&encoded[..enc_len], &mut decoded).expect("decode recents");
        assert_eq!(dec_count, 10);
        assert!(decoded[0].emergency);
        assert_eq!(decoded[0].outcome, PersistedCallOutcome::EmergencyRefused);
        assert_eq!(decoded[0].number_bytes(), b"911");
        assert_eq!(decoded[9].number_bytes(), b"+155501001");
        assert_eq!(decoded[9].outcome, PersistedCallOutcome::Refused);
    }

    #[test]
    fn recents_blob_rejects_corrupt_or_invalid_payloads() {
        let mut out = [PersistedCallRecord::EMPTY; MAX_PERSISTED_RECENTS];
        assert!(decode_recents_blob(&[0xFF, 0x00], &mut out).is_err());
        let mut bad = [0u8; 2 + RECENTS_RECORD_BYTES];
        bad[0] = RECENTS_STORE_VERSION;
        bad[1] = 1;
        bad[2] = 3; // len
        bad[3] = 0; // outcome
        bad[4..7].copy_from_slice(b"abc"); // invalid dial chars
        assert!(decode_recents_blob(&bad, &mut out).is_err());
    }

    #[test]
    fn list_row_at_tracks_scroll_offset_and_viewport_bounds() {
        // Above or below the viewport must never hit a row, even when scrolled.
        assert_eq!(list_row_at(RECENTS_Y0 - 1, RECENTS_Y0, RECENTS_VIEWPORT_Y1, RECENTS_ROW_H, 50, 10), None);
        assert_eq!(list_row_at(RECENTS_VIEWPORT_Y1, RECENTS_Y0, RECENTS_VIEWPORT_Y1, RECENTS_ROW_H, 0, 10), None);
        // Unscrolled row 0 and row 1.
        assert_eq!(list_row_at(RECENTS_Y0, RECENTS_Y0, RECENTS_VIEWPORT_Y1, RECENTS_ROW_H, 0, 10), Some(0));
        assert_eq!(list_row_at(RECENTS_Y0 + RECENTS_ROW_H, RECENTS_Y0, RECENTS_VIEWPORT_Y1, RECENTS_ROW_H, 0, 10), Some(1));
        // Scrolled past row 0 by a full row (and beyond list_y0 in large lists).
        assert_eq!(list_row_at(RECENTS_Y0, RECENTS_Y0, RECENTS_VIEWPORT_Y1, RECENTS_ROW_H, RECENTS_ROW_H, 10), Some(1));
        assert_eq!(list_row_at(RECENTS_Y0, RECENTS_Y0, RECENTS_VIEWPORT_Y1, RECENTS_ROW_H, 5 * RECENTS_ROW_H, 10), Some(5));
        // Signed row position must not clamp to 0 when offset > content_y.
        assert_eq!(scrolled_row_y(410, 600), -190);
    }
}
