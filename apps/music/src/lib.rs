// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

#![no_std]

pub use interos_std as std;

/// The app's view of the platform's design system.
pub mod theme;

/// The library's documents in the shared storage area, and the import that
/// reads the audio files the device holds.
pub mod library;

/// Streaming playback of an imported file over the platform's PCM output.
pub mod playback;

/// Bounded zero-heap extraction of ID3v2 APIC and FLAC PICTURE album art.
pub mod art;

use library::{ImportOutcome, PublishOutcome};

// -----------------------------------------------------------------------------
// The person's text size, and the geometry that follows it
//
// WHY this block exists: every box in the queue's track list was authored as the
// platform's type ladder read at one hundred per cent. The ladder's own faces --
// `font::line_height`, `font::ascent_for_scale`, `outline_text::row_band` -- are
// `const fn`s of a rung, so a layout built from them cannot see the setting a
// person changes in Settings: the list laid itself out at the platform rung
// whatever size was chosen, and "Text size" moved nothing here. Settings writes
// the level, `DynamicType::publish` hands it to the renderer, and the faces under
// [`rows_at`] answer at it. A layout that moves its ink and keeps its box clips
// the run it enlarged -- a row whose title grew inside the 84-row plate it was
// drawn with prints through the duration line and the row under it; a layout that
// moves its box to a rung the renderer never got resizes the screen under a reader
// who asked for nothing. Both are refused here: the rung is read from the one cell
// the renderer draws from, every box is derived twice -- once as a `const fn` of a
// level so the compile-time gates can sweep all four selectable levels, once at run
// time through that rung -- and every authored number survives as the anchor of its
// derivation, so the platform rung paints byte for byte the list it painted before.
//
// SCOPE, stated rather than hidden: the faces below drive the queue's track rows --
// the row's plate, its two run origins, the reorder controls that stand on them, the
// stride between rows, the divider each row draws, the scroll extent the rows are
// measured against and the empty-state card's two lines -- together with the tap
// bands that answer those rows. The artwork card and its caption, the now-playing
// title/artist/state stack, the search field, the sort and import controls, the
// availability caption, the timeline, the volume row, the transport discs, the queue
// header, the publish/ringtone/add controls and the add editor keep the pixels they
// were drawn with: adopting any of those means moving its painter and its tap
// handlers to the same rung-aware faces in one change, because one published rung
// has to size a region end to end or not at all.
// -----------------------------------------------------------------------------

/// The text-size level every box in this app was authored against.
///
/// WHY it is named: each box is derived twice -- once as a `const fn` of a level, so
/// the compile-time gates can sweep all four selectable levels, and once at run time
/// through the published rung, so the pixels a person gets follow the setting they
/// chose. The identity checks beside each derivation say the level-aware form answers
/// the authored number at *this* level, which is what keeps the list's Normal-size
/// pixels exactly the pixels it drew before it read the setting at all.
pub const PLATFORM_LEVEL: u8 = std::design::font::TEXT_SCALE_NORMAL;

/// The highest level the ladder offers, and therefore the level the gates sweep to.
/// [`std::design::accessibility::UserTextScale::from_u8`] clamps anything above it, so
/// a sweep past this rung would be a sweep over a level no renderer can be handed.
pub const MAX_LEVEL: u8 = 3;

/// The rung a queue row's title is set in.
///
/// WHY named here: the derivations below are functions of a rung as well as a level,
/// and a plate grown for the wrong rung is a plate that clips the run it was cut for.
pub const ROW_TITLE_RUNG: usize = crate::theme::type_scale::BODY;

/// The rung a queue row's duration is set in.
pub const ROW_SUB_RUNG: usize = crate::theme::type_scale::CAPTION;

/// The rung the list's empty-state card sets both of its lines in.
pub const LIST_EMPTY_RUNG: usize = crate::theme::type_scale::CAPTION;

/// The rows the track list is drawn between: its own top, and the first row of the
/// platform's home box, which is the foot the rows are clipped against.
///
/// WHY they live here: the fit gate below refuses a rung whose row does not fit the
/// band, and a band this app's painter and this app's gate read from two different
/// files is a band that drifts. The binary pins both numbers against its own.
pub const LIST_BAND_TOP: usize = 1124;
pub const LIST_BAND_BOTTOM: usize = std::design::home_band::HIT.y;

// --- The pixels the list was drawn with, kept as the anchors of their derivations --
/// A row's title run origin inside the row, at the level the row was authored at.
pub const AUTHORED_ROW_TITLE_DY: usize = 14;
/// A row's duration run origin inside the row, at the authored level.
pub const AUTHORED_ROW_SUB_DY: usize = 50;
/// The centre of the three reorder plates inside a row, at the authored level.
pub const AUTHORED_ROW_CTRL_CY: usize = 24;
/// The rows one row inks -- its plate and its press band -- at the authored level.
pub const AUTHORED_ROW_INK_H: usize = 84;
/// The stride between two rows at the authored level.
pub const AUTHORED_ROW_H: usize = 96;
/// The row inside a plate where the divider under it is drawn, at the authored level.
pub const AUTHORED_ROW_DIVIDER_DY: usize = 88;
/// The empty-state headline's row at the authored level.
pub const AUTHORED_LIST_EMPTY_TITLE_Y: usize = 1170;
/// The empty-state notice's row at the authored level.
pub const AUTHORED_LIST_EMPTY_SUB_Y: usize = 1210;

/// The air between a duration run's box and the bottom of the plate it is inked in --
/// solved from the authored pair rather than invented, so the authored plate is exactly
/// [`AUTHORED_ROW_INK_H`] at the authored level.
pub const AUTHORED_ROW_BOTTOM_AIR: usize =
    AUTHORED_ROW_INK_H - AUTHORED_ROW_SUB_DY - rows_at(ROW_SUB_RUNG, PLATFORM_LEVEL);
/// The gap one row's plate leaves before the next row's plate begins.
pub const AUTHORED_ROW_GAP: usize = AUTHORED_ROW_H - AUTHORED_ROW_INK_H;
/// The air between a plate's foot and the divider drawn under that row.
pub const AUTHORED_ROW_DIVIDER_AIR: usize = AUTHORED_ROW_DIVIDER_DY - AUTHORED_ROW_INK_H;

/// The later of two rows or columns: the max the union bands are walked with.
pub const fn later(a: usize, b: usize) -> usize {
    if a > b {
        a
    } else {
        b
    }
}

/// The cap height a rung inks at on a level.
pub const fn cap_at(scale: usize, level: u8) -> u32 {
    std::design::font::cap_for_user_scale(scale, level)
}

/// The line box a rung reserves on a level.
pub const fn line_at(scale: usize, level: u8) -> usize {
    std::design::font::line_height_for_user_scale(scale, level)
}

/// The ascent a rung's baseline sits above its box's top on a level.
pub const fn ascent_at(scale: usize, level: u8) -> usize {
    std::design::font::ascent_for_user_scale(scale, level)
}

/// The pixels-per-em a rung is rasterised at on a level.
pub const fn em_at(scale: usize, level: u8) -> u32 {
    std::design::font::em_for_user_scale(scale, level)
}

/// The rows a run at `scale` can ink on `level`: [`std::design::outline_text::row_band`]'s
/// union of the outline line box and the bitmap cell, asked at a level rather than at
/// the ladder.
///
/// WHY a restatement and not a call: `row_band` is the platform's own answer and it is
/// a `const fn` of the ladder, so a plate sized from it can never see the setting. The
/// arithmetic below is the same walk -- the lower of the two faces' baselines, the
/// deeper of the two faces' bottoms -- with every metric read through the
/// `*_user_scale` faces, and the gate beside it refuses the day the two answers
/// disagree at the level they were authored at.
pub const fn rows_at(scale: usize, level: u8) -> usize {
    if scale == 0 {
        return 0;
    }
    let em = em_at(scale, level);
    let (outline_ascent, outline_descent) = std::design::typeface::line_metrics(em);
    let outline_ascent = outline_ascent as usize;
    let outline_descent = outline_descent as usize;
    let line_ascent = ascent_at(scale, level);
    let baseline = later(outline_ascent, line_ascent);
    later(baseline + outline_descent, line_at(scale, level))
}

/// An authored vertical stride between two stacked runs, grown by the rows the rung's
/// box gained above the level the stride was authored at.
///
/// WHY this form: a stride is the space one run's box plus its air, and the only honest
/// way to keep the authored pixels at Normal *and* carry a raised rung is to add exactly
/// the growth the box took. It never shrinks a stride, and at the authored level it is
/// the stride itself.
pub const fn grown(stride: usize, scale: usize, level: u8) -> usize {
    stride + rows_at(scale, level).saturating_sub(rows_at(scale, PLATFORM_LEVEL))
}

/// The rows a level's row reserves for its title run.
pub const fn row_title_rows_at(level: u8) -> usize {
    rows_at(ROW_TITLE_RUNG, level)
}

/// The rows a level's row reserves for its duration run.
pub const fn row_sub_rows_at(level: u8) -> usize {
    rows_at(ROW_SUB_RUNG, level)
}

/// Where a row's title run begins inside the row.
///
/// WHY the level is unused here: the title is the row's topmost run, so its origin is
/// the row's own authored air and never moves with the rung; the plate grows below it.
/// The level stays in the signature so the row's faces read as one family, exactly as
/// Notes' empty-state headline does.
pub const fn row_title_dy_at(_level: u8) -> usize {
    AUTHORED_ROW_TITLE_DY
}

/// Where a row's duration run begins inside the row, at a level: the authored stride
/// from the row's top, grown by the title box above it.
pub const fn row_sub_dy_at(level: u8) -> usize {
    grown(AUTHORED_ROW_SUB_DY, ROW_TITLE_RUNG, level)
}

/// The centre the three reorder plates stand on, at a level: the authored centre grown
/// by the title box they ride.
///
/// WHY it grows: the plates mark the row's title line, and a control that stayed at
/// `24` while the line it marks moved down is a control that sits over the run it
/// belongs to rather than beside it.
pub const fn row_ctrl_cy_at(level: u8) -> usize {
    grown(AUTHORED_ROW_CTRL_CY, ROW_TITLE_RUNG, level)
}

/// The rows one row inks at a level: its two run boxes and their authored air, and
/// never shorter than the plate the screen was built with.
///
/// WHY the floor: the plate is also the row's press band and the clip the painter cuts
/// it against, so a rung below the authored one may draw smaller ink but never shorten
/// the reach of the row it selects.
pub const fn row_ink_h_at(level: u8) -> usize {
    later(
        AUTHORED_ROW_INK_H,
        row_sub_dy_at(level) + row_sub_rows_at(level) + AUTHORED_ROW_BOTTOM_AIR,
    )
}

/// The stride between two rows at a level: the rung's plate plus the authored gap.
pub const fn row_h_at(level: u8) -> usize {
    row_ink_h_at(level) + AUTHORED_ROW_GAP
}

/// The row inside the plate where the divider under a row is drawn, at a level.
pub const fn row_divider_dy_at(level: u8) -> usize {
    row_ink_h_at(level) + AUTHORED_ROW_DIVIDER_AIR
}

/// The empty-state headline's row at a level.
///
/// WHY the level is unused: as with the row's title, it is the topmost run of its stack.
pub const fn list_empty_title_y_at(_level: u8) -> usize {
    AUTHORED_LIST_EMPTY_TITLE_Y
}

/// The empty-state notice's row at a level: the authored stride grown by the headline
/// box above it.
pub const fn list_empty_sub_y_at(level: u8) -> usize {
    grown(AUTHORED_LIST_EMPTY_SUB_Y, LIST_EMPTY_RUNG, level)
}

/// Whether a level's row keeps its two runs on their own boxes, keeps its reorder
/// plates inside its plate, keeps the whole row inside the band it is drawn in, and
/// keeps a plate a finger can land on.
const fn row_band_fits(level: u8) -> bool {
    let ink_h = row_ink_h_at(level);
    // The duration line begins below the title's baseline, which is where the authored
    // row put it: the two *bands* overlap by the title's descender tail, and a gate that
    // refused that overlap would refuse the authored level itself.
    row_title_dy_at(level) + ascent_at(ROW_TITLE_RUNG, level) <= row_sub_dy_at(level)
        && row_sub_dy_at(level) + row_sub_rows_at(level) <= ink_h
        && row_ctrl_cy_at(level) >= std::design::touch::MIN_TARGET / 2
        && row_ctrl_cy_at(level) + std::design::touch::MIN_TARGET / 2 <= ink_h
        && ink_h >= std::design::touch::MIN_TARGET
        && ink_h <= LIST_BAND_BOTTOM - LIST_BAND_TOP
        && row_h_at(level) >= std::design::touch::MIN_TARGET
}

/// Whether a level's empty-state card keeps both lines inside the list's band.
const fn empty_state_fits(level: u8) -> bool {
    list_empty_title_y_at(level) + rows_at(LIST_EMPTY_RUNG, level)
        <= list_empty_sub_y_at(level)
        && list_empty_sub_y_at(level) + rows_at(LIST_EMPTY_RUNG, level) <= LIST_BAND_BOTTOM
}

/// Whether a level is one this app can paint: its rows inside the band they are
/// clipped to, and its empty state inside the same band.
const fn list_holds_at(level: u8) -> bool {
    row_band_fits(level) && empty_state_fits(level)
}

/// The largest rung this app can paint, at or below `want`.
///
/// WHY a clamp at all: growing every box to the person's rung is the right half of this
/// change; the other half is refusing a rung the list cannot carry rather than letting a
/// row's plate walk through the home box under it. The walk is downward because the
/// plate grows with the rung and never shrinks.
pub const fn draw_level_at(want: u8) -> u8 {
    let mut level = want;
    while level > 0 && !list_holds_at(level) {
        level -= 1;
    }
    level
}

/// The rung this process draws at: the person's level, clamped to what the queue's rows
/// and the list's empty state can carry.
#[inline]
pub fn draw_level() -> u8 {
    draw_level_at(std::design::font::user_text_scale())
}

/// The advance a run takes at `scale` on the level `lvl` names.
///
/// WHY not const: the SDK's glyph advance tables are ordinary functions, so a measured
/// width can only be asked at run time -- which is why every box whose width depends on
/// a measured run is a runtime face rather than a `const fn`.
pub fn run_w_at(text: &[u8], scale: usize, lvl: u8) -> usize {
    if scale == 0 || text.is_empty() {
        return 0;
    }
    if lvl == PLATFORM_LEVEL {
        return std::design::font::measure(text, scale);
    }
    let w = std::design::font::measure_user_scale(text, scale, lvl);
    if w == 0 {
        std::design::font::measure(text, scale)
    } else {
        w
    }
}

/// `font::ellipsize` at the rung `lvl` names.
///
/// WHY a restatement and not a call: `font::ellipsize` spends its trim budget in the
/// ladder's em, so a run cut to a lane at one rung and inked at another is an ellipsis
/// past the edge of the row it was trimmed for. At the authored level this *is*
/// `font::ellipsize`, byte for byte.
///
/// WHY the level is an argument: this face is reached from the queue's painter, which is
/// asked one pixel at a time, so every call would otherwise walk the clamp again for a
/// rung that only the wake path can move. The painter reads the rung once for the pixel
/// it is answering and hands that answer to every run the pixel tests.
pub fn ellipsize_run(
    text: &[u8],
    scale: usize,
    max_w: usize,
    lvl: u8,
    out_buf: &mut [u8],
) -> usize {
    if lvl == PLATFORM_LEVEL {
        return std::design::font::ellipsize(text, scale, max_w, out_buf);
    }
    if text.is_empty() || scale == 0 {
        return 0;
    }
    if run_w_at(text, scale, lvl) <= max_w {
        let len = text.len().min(out_buf.len());
        out_buf[..len].copy_from_slice(&text[..len]);
        return len;
    }
    let dots = b"...";
    let dots_w = run_w_at(dots, scale, lvl);
    if dots_w > max_w || out_buf.len() < 3 {
        return 0;
    }
    let em = em_at(scale, lvl);
    let fit_len = longest_fit(text, em, max_w - dots_w, out_buf.len() - 3);
    out_buf[..fit_len].copy_from_slice(&text[..fit_len]);
    out_buf[fit_len..fit_len + 3].copy_from_slice(dots);
    fit_len + 3
}

/// How many leading bytes of `text` a painter can ink inside `max_w` at `em`, given
/// `room` bytes of the caller's buffer for them.
///
/// WHY one decision, not one per byte: the width the painter then answers with is
/// `typeface::text_advance_px`, and that function validates the *whole* run once --
/// decoding it and charging one advance per codepoint, or, when the slice is not UTF-8 at
/// all, charging every byte the bitmap face's own. A walk that decided per suffix would
/// charge a valid word sitting behind one undecodable byte as a codepoint while the
/// painter charged its bytes, which is a run trimmed narrower than the run inked.
///
/// WHY this is public: the ink face reaches the lane through the refusal path, which has
/// to answer with the same arithmetic rather than with the run the lane refused.
pub fn longest_fit(text: &[u8], em: u32, max_w: usize, room: usize) -> usize {
    let decodes = core::str::from_utf8(text).is_ok();
    let mut current_w = 0usize;
    let mut fit_len = 0usize;
    let mut next = 0usize;
    while next < text.len() {
        let (adv, step) = if decodes {
            match core::str::from_utf8(&text[next..]).ok().and_then(|s| s.chars().next()) {
                Some(ch) => (
                    std::design::typeface::advance_codepoint(ch as u32, em) as usize,
                    ch.len_utf8(),
                ),
                None => break,
            }
        } else {
            (std::design::typeface::advance_px(text[next], em) as usize, 1)
        };
        if current_w + adv > max_w || fit_len + step > room {
            break;
        }
        current_w += adv;
        fit_len = next + step;
        next = fit_len;
    }
    fit_len
}

// WHY the derivations above are pinned to the ladder at the level they were authored at:
// they are only a faithful restatement of it if every rung answers the platform's own
// number there.
const _: () = assert!(rows_at(ROW_TITLE_RUNG, PLATFORM_LEVEL)
    == std::design::outline_text::row_band(0, ROW_TITLE_RUNG).1);
const _: () = assert!(rows_at(ROW_SUB_RUNG, PLATFORM_LEVEL)
    == std::design::outline_text::row_band(0, ROW_SUB_RUNG).1);
const _: () = assert!(rows_at(LIST_EMPTY_RUNG, PLATFORM_LEVEL)
    == std::design::outline_text::row_band(0, LIST_EMPTY_RUNG).1);
const _: () = assert!(line_at(ROW_TITLE_RUNG, PLATFORM_LEVEL)
    == std::design::font::line_height(ROW_TITLE_RUNG));
const _: () = assert!(cap_at(ROW_TITLE_RUNG, PLATFORM_LEVEL)
    == std::design::font::cap_for_scale(ROW_TITLE_RUNG));
const _: () = assert!(ascent_at(ROW_TITLE_RUNG, PLATFORM_LEVEL)
    == std::design::font::ascent_for_scale(ROW_TITLE_RUNG));
const _: () = assert!(em_at(ROW_SUB_RUNG, PLATFORM_LEVEL)
    == std::design::font::em_for_scale(ROW_SUB_RUNG));

// WHY these anchors hold to the pixels on the screen: a queue row was drawn as an
// 84-row plate holding its title at 14 and its duration at 50, its reorder plates on a
// 24-row centre, its divider at 88 and the next row 96 rows after it, and the empty
// state stood at 1170 and 1210 -- all at the level it was authored at, so adopting the
// setting must move no pixel for a reader who left it alone.
const _: () = assert!(row_title_dy_at(PLATFORM_LEVEL) == AUTHORED_ROW_TITLE_DY);
const _: () = assert!(row_sub_dy_at(PLATFORM_LEVEL) == AUTHORED_ROW_SUB_DY);
const _: () = assert!(row_ctrl_cy_at(PLATFORM_LEVEL) == AUTHORED_ROW_CTRL_CY);
const _: () = assert!(row_ink_h_at(PLATFORM_LEVEL) == AUTHORED_ROW_INK_H);
const _: () = assert!(row_h_at(PLATFORM_LEVEL) == AUTHORED_ROW_H);
const _: () = assert!(row_divider_dy_at(PLATFORM_LEVEL) == AUTHORED_ROW_DIVIDER_DY);
const _: () = assert!(list_empty_title_y_at(PLATFORM_LEVEL) == AUTHORED_LIST_EMPTY_TITLE_Y);
const _: () = assert!(list_empty_sub_y_at(PLATFORM_LEVEL) == AUTHORED_LIST_EMPTY_SUB_Y);
const _: () = assert!(AUTHORED_ROW_BOTTOM_AIR == 4);
const _: () = assert!(AUTHORED_ROW_GAP == 12);
const _: () = assert!(AUTHORED_ROW_DIVIDER_AIR == 4);

// WHY swept against the clamp rather than the raw rung: the clamp only earns its place
// if every selectable level answers the list once the clamp has had it, and the authored
// level must be untouched by it -- otherwise the app would resize the screen for a reader
// who asked for nothing.
const fn draw_level_holds_at_every_level() -> bool {
    if draw_level_at(PLATFORM_LEVEL) != PLATFORM_LEVEL {
        return false;
    }
    let mut want = 0;
    while want <= MAX_LEVEL {
        let chosen = draw_level_at(want);
        if chosen > want {
            return false;
        }
        if !list_holds_at(chosen) {
            return false;
        }
        want += 1;
    }
    true
}
const _: () = assert!(draw_level_holds_at_every_level());

// WHY a sweep and not the authored check alone: the whole point of the derivations is the
// rungs above the authored one, and each claim below is a fit gate the screen already
// needs, asked at every level the ladder can be handed -- the duration lands inside the
// plate, the plate holds its reorder plates, the plate stays inside the band the list
// draws into, and a row never answers a press outside the band the painter clipped it to.
const fn queue_rows_hold_at_every_level() -> bool {
    let mut level = 0usize;
    while level <= MAX_LEVEL as usize {
        let lvl = level as u8;
        if row_sub_dy_at(lvl) + row_sub_rows_at(lvl) > row_ink_h_at(lvl) {
            return false;
        }
        if row_title_dy_at(lvl) + ascent_at(ROW_TITLE_RUNG, lvl) > row_sub_dy_at(lvl) {
            return false;
        }
        if row_ctrl_cy_at(lvl) < std::design::touch::MIN_TARGET / 2 {
            return false;
        }
        if row_ctrl_cy_at(lvl) + std::design::touch::MIN_TARGET / 2 > row_ink_h_at(lvl) {
            return false;
        }
        if row_divider_dy_at(lvl) >= row_h_at(lvl) {
            return false;
        }
        if row_ink_h_at(lvl) > LIST_BAND_BOTTOM - LIST_BAND_TOP {
            return false;
        }
        if row_ink_h_at(lvl) < std::design::touch::MIN_TARGET {
            return false;
        }
        if list_empty_sub_y_at(lvl) + rows_at(LIST_EMPTY_RUNG, lvl) > LIST_BAND_BOTTOM {
            return false;
        }
        level += 1;
    }
    true
}
const _: () = assert!(queue_rows_hold_at_every_level());

/// WHY pinned here rather than remembered in the binary: the band the rows are clipped
/// against and the band the gate refuses against are one number stated in two files.
const _: () = assert!(LIST_BAND_BOTTOM > LIST_BAND_TOP);
const _: () = assert!(AUTHORED_LIST_EMPTY_TITLE_Y > LIST_BAND_TOP);

/// Capacity of the now-playing time line.
pub const CAPTION_MAX: usize = 24;

/// Capacity of the now-playing line (artist prefix plus the time line).
pub const NOW_PLAYING_MAX: usize = 64;

/// Capacity of a transient feedback line.
pub const FEEDBACK_MAX: usize = 64;

/// `FileSystemRead` slot: accepted by `sys_settings_get`.
pub const STORE_CAP_READ: usize = 4;
/// `FileSystemWrite` slot: accepted by `sys_settings_set`.
pub const STORE_CAP_WRITE: usize = 5;

/// Settings key the whole library is serialized under.
pub const STORE_KEY: &str = "music.library.v1";
/// Blob format version; a blob not starting with this byte is not ours.
pub const STORE_VERSION: u8 = 1;

/// Settings key for currently playing track title.
pub const NOW_PLAYING_TITLE_KEY: &str = "audio.now_playing.title";
/// Settings key for currently playing artist name.
pub const NOW_PLAYING_ARTIST_KEY: &str = "audio.now_playing.artist";
/// Settings key for playback state ("playing", "paused", "stopped").
pub const NOW_PLAYING_STATE_KEY: &str = "audio.now_playing.state";
/// Settings key for currently active audio app package.
pub const NOW_PLAYING_APP_KEY: &str = "audio.now_playing.app";
/// Settings key for system ringtone path.
pub const RINGTONE_KEY: &str = "audio.ringtone";
/// Legacy/telephony ringtone setting key for cross-subsystem compatibility.
pub const TELEPHONY_RINGTONE_KEY: &str = "telephony.ringtone";

/// Publishes now-playing metadata to the system settings store.
///
/// WHY this is published to the settings store: the Launcher Notification Shade
/// reads these keys to present a live Now Playing media card without requiring
/// a direct peer-to-peer IPC connection when the music player is backgrounded.
pub fn publish_now_playing(title: &[u8], artist: &[u8], state: &[u8]) -> bool {
    let t_ok = std::settings_set(NOW_PLAYING_TITLE_KEY, title).is_ok();
    let a_ok = std::settings_set(NOW_PLAYING_ARTIST_KEY, artist).is_ok();
    let s_ok = std::settings_set(NOW_PLAYING_STATE_KEY, state).is_ok();
    let p_ok = std::settings_set(NOW_PLAYING_APP_KEY, b"org.interos.music").is_ok();
    t_ok && a_ok && s_ok && p_ok
}

/// The audio service's id in the platform's service registry.
pub const AUDIO_SERVICE_ID: u8 = 7;

/// The registry's state byte for a service that is running.
pub const SERVICE_STATE_RUNNING: u8 = 2;

/// What the transport intends to do, before the platform is asked.
///
/// WHY the intent is not the state: the app's own state says what it *meant*
/// to do. Only the platform can say what the device is doing, and a screen
/// that shows the intent shows the app's wishes instead of the device's
/// facts. That is how a player ends up claiming "Playing" while the device
/// has already finished the last batch it was given.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TransportIntent {
    Stopped,
    Playing,
    Paused,
}

/// What the platform's audio output reported when it was asked.
///
/// WHY these are the platform's words and not the app's: every one of them
/// comes from the kernel's measured status of the output path, so the screen
/// can be built from what the device did instead of what the app assumed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StreamReport {
    /// A card answered, the stream is open and a batch is running.
    Running,
    /// A card answered and the stream is open, but nothing is playing.
    Idle,
    /// The card took every frame it was given: the track is over.
    Ended,
    /// There is no card, or the platform refused the stream.
    Absent,
    /// The platform did not answer.
    Unknown,
}

/// What the platform's service registry says about the audio service.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ServiceReport {
    Running,
    NotRunning,
    Unknown,
}

/// The state the now-playing surface may claim.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SurfaceState {
    Stopped,
    Playing,
    Paused,
    Ended,
    Unavailable,
    NotRunning,
}

/// Reads the platform's answer about the output path.
///
/// WHY the device's own status decides this: the app's intent says a stream
/// was opened; only the status says whether the card is playing it right now.
/// The status is the platform's measurement, so it is the only thing that may
/// decide what the screen claims.
pub const fn report_from_status(status: &std::AudioStreamStatus) -> StreamReport {
    if !status.device_present {
        return StreamReport::Absent;
    }
    if status.device_running {
        return StreamReport::Running;
    }
    // WHY the drained test comes before "idle": a card that took every frame
    // it was given and then went idle finished the track, which is a
    // different fact from a card that is sitting there with samples waiting.
    if playback::stream_drained(
        status.frames_written,
        status.frames_consumed,
        status.device_running,
    ) {
        return StreamReport::Ended;
    }
    StreamReport::Idle
}

/// Reads the service registry's state byte for the audio service.
pub const fn service_report(state_byte: u8) -> ServiceReport {
    if state_byte == SERVICE_STATE_RUNNING {
        ServiceReport::Running
    } else if state_byte <= 4 {
        // Declared, Starting, Stopped and Failed are all "not running".
        ServiceReport::NotRunning
    } else {
        ServiceReport::Unknown
    }
}

/// The state the surface may claim, given the transport's intent, the
/// device's answer and the audio service's lifecycle state.
///
/// WHY the device's answer outranks the intent: the screen must report what
/// the platform is doing, not what the app hoped it would do. "Playing" is
/// therefore only ever the answer to a card that is running a batch.
pub const fn surface_state(
    intent: TransportIntent,
    report: StreamReport,
    service: ServiceReport,
) -> SurfaceState {
    match intent {
        TransportIntent::Playing => match report {
            StreamReport::Running => SurfaceState::Playing,
            StreamReport::Ended => SurfaceState::Ended,
            StreamReport::Absent => SurfaceState::Unavailable,
            StreamReport::Idle => SurfaceState::NotRunning,
            // WHY the service decides here: the platform did not answer, and
            // a service that is down explains why nothing can be playing.
            StreamReport::Unknown => match service {
                ServiceReport::NotRunning => SurfaceState::NotRunning,
                _ => SurfaceState::Unavailable,
            },
        },
        TransportIntent::Paused => match report {
            // WHY there is no device to pause: the platform has no output at
            // all, so "Paused" would name a stream that does not exist.
            StreamReport::Absent => SurfaceState::Unavailable,
            _ => SurfaceState::Paused,
        },
        TransportIntent::Stopped => match report {
            StreamReport::Absent => SurfaceState::Unavailable,
            // WHY the finished track is still named: the last thing the
            // device did was play the track out, and "Stopped" alone would
            // hide the one fact the person needs.
            StreamReport::Ended => SurfaceState::Ended,
            _ => SurfaceState::Stopped,
        },
    }
}

/// The words the now-playing state label shows.
pub const fn surface_label(state: SurfaceState) -> &'static [u8] {
    match state {
        SurfaceState::Playing => b"Playing",
        SurfaceState::Paused => b"Paused",
        SurfaceState::Stopped => b"Stopped",
        SurfaceState::Ended => b"Track ended",
        SurfaceState::Unavailable => b"Audio unavailable",
        SurfaceState::NotRunning => b"Audio not running",
    }
}

/// The word the now-playing publication carries.
///
/// WHY the publication carries the same truth as the label: the launcher and
/// the notification shade read this key, and a shade that says "playing"
/// while the device is silent is the same lie on another surface.
pub const fn surface_state_name(state: SurfaceState) -> &'static [u8] {
    match state {
        SurfaceState::Playing => b"playing",
        SurfaceState::Paused => b"paused",
        SurfaceState::Stopped => b"stopped",
        SurfaceState::Ended => b"ended",
        SurfaceState::Unavailable => b"unavailable",
        SurfaceState::NotRunning => b"not_running",
    }
}

/// The word a tool caller is handed about the transport.
///
/// WHY this is the same face as the screen and the shade: three surfaces read
/// one answer. The now-playing label reads [`surface_label`], the settings
/// keys the launcher's shade reads carry [`surface_state_name`], and the
/// AppMCP play/pause tools answer with this. A fourth spelling of the state
/// here is how one of the three ends up saying "playing" while the device is
/// silent, and the caller has no way to tell which of them was the guess.
pub const fn tool_state_payload(state: SurfaceState) -> &'static [u8] {
    surface_state_name(state)
}

/// Whether a transport state's own word claims the device is playing.
///
/// WHY this predicate exists: the play tool used to answer `state:playing`
/// whenever the kernel accepted the stream, which the app's own start path
/// says is not the same as the card running it. Naming the single state whose
/// word is "playing" is what lets a test refuse the other five.
pub const fn state_word_claims_playing(state: SurfaceState) -> bool {
    matches!(state, SurfaceState::Playing)
}

/// Sets the given audio track or document path as the system-wide ringtone.
///
/// Writes both `audio.ringtone` and `telephony.ringtone` for seamless
/// cross-application compatibility with the dialer and system settings.
pub fn set_ringtone(path_or_title: &[u8]) -> bool {
    if path_or_title.is_empty() {
        return false;
    }
    let a = std::settings_set(RINGTONE_KEY, path_or_title).is_ok();
    let b = std::settings_set(TELEPHONY_RINGTONE_KEY, path_or_title).is_ok();
    a || b
}

/// Title bytes one track stores.
pub const TITLE_MAX: usize = 40;

/// The longest source path one track holds.
///
/// WHY the path stays in the record and not in the settings blob: the store's
/// whole value must fit the platform's 512-byte settings limit, and a path per
/// track would push a full library past it. The path is resolved from the
/// shared storage, which is where the file itself lives.
pub const SOURCE_MAX: usize = 96;

/// The position a stream of consumed frames represents, in milliseconds.
///
/// The frames are the device's count of what it took from the ring, so this is
/// a position read from the stream rather than an estimate from wall time.
pub fn position_millis(frames_consumed: u64) -> u64 {
    frames_consumed.saturating_mul(1_000) / interos_std::wav::OUTPUT_SAMPLE_RATE as u64
}

/// Appends `bytes` to `out` at `at`, keeping the cursor inside the buffer.
fn push_bytes(out: &mut [u8], at: &mut usize, bytes: &[u8]) {
    for &byte in bytes {
        if *at >= out.len() {
            return;
        }
        out[*at] = byte;
        *at += 1;
    }
}

/// Appends the decimal form of `value` to `out` at `at`.
fn push_decimal(out: &mut [u8], at: &mut usize, value: u32) {
    let mut digits = [0u8; 10];
    let mut n = 0usize;
    let mut rest = value;
    loop {
        digits[n] = b'0' + (rest % 10) as u8;
        rest /= 10;
        n += 1;
        if rest == 0 {
            break;
        }
    }
    for i in 0..n {
        if *at >= out.len() {
            return;
        }
        out[*at] = digits[n - 1 - i];
        *at += 1;
    }
}

/// Formats `secs` as `m:ss` (or `h:mm:ss` for an hour or more).
pub fn format_mmss(out: &mut [u8; 12], secs: u32) -> usize {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    let mut n = 0usize;
    if h > 0 {
        let mut hb = [0u8; 4];
        let hn = format_u32(&mut hb, h);
        out[..hn].copy_from_slice(&hb[..hn]);
        n += hn;
        out[n] = b':';
        n += 1;
        out[n] = b'0' + (m / 10) as u8;
        out[n + 1] = b'0' + (m % 10) as u8;
        n += 2;
    } else {
        let mut mb = [0u8; 4];
        let mn = format_u32(&mut mb, m);
        out[..mn].copy_from_slice(&mb[..mn]);
        n += mn;
    }
    out[n] = b':';
    out[n + 1] = b'0' + (s / 10) as u8;
    out[n + 2] = b'0' + (s % 10) as u8;
    n + 3
}

/// Decimal `v` into a four-byte scratch buffer, no leading zeros.
fn format_u32(scratch: &mut [u8; 4], v: u32) -> usize {
    let mut tmp = [0u8; 4];
    let mut n = 0usize;
    let mut x = v.min(9999);
    loop {
        tmp[n] = b'0' + (x % 10) as u8;
        x /= 10;
        n += 1;
        if x == 0 {
            break;
        }
    }
    for i in 0..n {
        scratch[i] = tmp[n - 1 - i];
    }
    n
}

/// The time line the now-playing row draws.
///
/// WHY the total comes only from the decoder: a playing stream knows how many
/// frames it holds (WAV and FLAC report a length, MP3 does not), while the
/// track record may hold a number the person typed when the track was added.
/// Substituting that number for a total the decoder did not report would put a
/// length on screen the file never claimed. When the decoder has no total the
/// line says `--:--`; when nothing is playing it reports the stored length or
/// says the length was never read.
pub fn playback_caption(
    position_ms: Option<u64>,
    total_ms: Option<u64>,
    record_duration_sec: u32,
    record_duration_known: bool,
    out: &mut [u8; CAPTION_MAX],
) -> usize {
    let mut at = 0usize;
    if let Some(position_ms) = position_ms {
        let mut buf = [0u8; 12];
        let secs = (position_ms / 1_000).min(u32::MAX as u64) as u32;
        let n = format_mmss(&mut buf, secs);
        push_bytes(out, &mut at, &buf[..n]);
        push_bytes(out, &mut at, b" / ");
        match total_ms {
            Some(total_ms) => {
                let secs = (total_ms / 1_000).min(u32::MAX as u64) as u32;
                let n = format_mmss(&mut buf, secs);
                push_bytes(out, &mut at, &buf[..n]);
            }
            // WHY the decoder's silence is shown as silence: an MP3 stream has
            // no trusted total, and the record's stored number is not one.
            None => push_bytes(out, &mut at, b"--:--"),
        }
        return at;
    }
    if record_duration_known {
        let mut buf = [0u8; 12];
        let n = format_mmss(&mut buf, record_duration_sec);
        push_bytes(out, &mut at, b"Duration ");
        push_bytes(out, &mut at, &buf[..n]);
    } else {
        push_bytes(out, &mut at, b"Duration not read");
    }
    at
}

/// Builds the now-playing line, naming an artist only when one is known.
pub fn now_playing_line(
    artist: Option<&[u8]>,
    position_ms: Option<u64>,
    total_ms: Option<u64>,
    record_duration_sec: u32,
    record_duration_known: bool,
    out: &mut [u8; NOW_PLAYING_MAX],
) -> usize {
    let mut at = 0usize;
    if let Some(artist) = artist {
        push_bytes(out, &mut at, artist);
        push_bytes(out, &mut at, b" - ");
    }
    let mut caption = [0u8; CAPTION_MAX];
    let n = playback_caption(
        position_ms,
        total_ms,
        record_duration_sec,
        record_duration_known,
        &mut caption,
    );
    push_bytes(out, &mut at, &caption[..n]);
    at
}

/// The position of `current` in the queue the list shows, one-based.
///
/// WHY the order table: a search hides tracks, so the current track's place in
/// the visible queue is not its index in the store.
pub fn queue_position(order: &[u8], order_len: usize, current: usize) -> Option<(usize, usize)> {
    let len = order_len.min(order.len());
    for n in 0..len {
        if order[n] as usize == current {
            return Some((n + 1, len));
        }
    }
    None
}

/// What the import did, in words the feedback line may show.
///
/// WHY the refused count is named: a person who put audio in shared storage and
/// got a refused settings write must not be told that no audio was found.
pub fn import_feedback(outcome: ImportOutcome, out: &mut [u8]) -> usize {
    let mut at = 0usize;
    match outcome {
        ImportOutcome::Imported(n) => {
            push_bytes(out, &mut at, b"Imported ");
            push_decimal(out, &mut at, n as u32);
            push_bytes(
                out,
                &mut at,
                if n == 1 {
                    b" track from storage"
                } else {
                    b" tracks from storage"
                },
            );
        }
        ImportOutcome::PartiallyImported(n, refused) => {
            push_bytes(out, &mut at, b"Imported ");
            push_decimal(out, &mut at, n as u32);
            push_bytes(out, &mut at, if n == 1 { b" track; " } else { b" tracks; " });
            push_decimal(out, &mut at, refused as u32);
            push_bytes(out, &mut at, b" refused");
        }
        ImportOutcome::WriteRefused(found) => {
            push_bytes(out, &mut at, b"Found ");
            push_decimal(out, &mut at, found as u32);
            push_bytes(
                out,
                &mut at,
                if found == 1 {
                    b" audio file; store refused"
                } else {
                    b" audio files; store refused"
                },
            );
        }
        ImportOutcome::ListRefused => {
            push_bytes(out, &mut at, b"Storage list refused; nothing imported");
        }
        ImportOutcome::NoneFound => {
            push_bytes(out, &mut at, b"No new audio files in shared storage");
        }
    }
    at
}

/// What the publish control did, in words the feedback line may show.
///
/// WHY this exists: publishing the library used to report only in the serial
/// log, and the feedback line was then cleared on the way out of the tap
/// handler. A person who pressed PUBLISH therefore saw the idle caption again
/// whether the documents had been written, the index had refused the refresh,
/// or the write itself had been refused -- and the last of those is the one
/// case where the ringtone path, which reads those documents back, would name
/// a file that is not on the device. The platform's own answer goes on the
/// screen now, in the same words the log carries.
pub fn publish_feedback(outcome: PublishOutcome, out: &mut [u8]) -> usize {
    let mut at = 0usize;
    match outcome {
        PublishOutcome::Published(n) => {
            push_bytes(out, &mut at, b"Published ");
            push_decimal(out, &mut at, n as u32);
            push_bytes(
                out,
                &mut at,
                if n == 1 {
                    b" document to the device index"
                } else {
                    b" documents to the device index"
                },
            );
        }
        PublishOutcome::IndexRefused(n) => {
            push_bytes(out, &mut at, b"Wrote ");
            push_decimal(out, &mut at, n as u32);
            push_bytes(
                out,
                &mut at,
                if n == 1 {
                    b" document; index refresh refused"
                } else {
                    b" documents; index refresh refused"
                },
            );
        }
        PublishOutcome::WriteRefused => {
            push_bytes(out, &mut at, b"Nothing published; the store refused the write");
        }
    }
    at
}

/// What the player says when a track played out.
///
/// WHY the title is only appended when the next track started: the older
/// wording said "track ended" whether or not anything followed it, which read
/// as an auto-advance that never happened.
///
/// WHY "playing" is conditional: the queue moved on, but only the platform
/// can say that the next track is actually being streamed. The old wording
/// claimed "playing" for a track the device had already finished, which is
/// the same lie the state label used to tell.
pub fn ended_feedback(next_title: Option<&[u8]>, next_playing: bool, out: &mut [u8]) -> usize {
    let mut at = 0usize;
    match next_title {
        Some(title) if next_playing => {
            push_bytes(out, &mut at, b"Track ended - playing: ");
            push_bytes(out, &mut at, title);
        }
        Some(title) => {
            // WHY no "playing" here: the device did not confirm that the
            // next track is streaming, so the line names the track and lets
            // the state label carry the platform's answer.
            push_bytes(out, &mut at, b"Track ended - next: ");
            push_bytes(out, &mut at, title);
        }
        None => push_bytes(out, &mut at, b"Track ended - no playable track remains"),
    }
    at
}

/// The artist the UI may name, or `None` when none is known.
///
/// WHY a control byte disqualifies the value: an artist name is text, and a
/// run of binary would be drawn as glyph soup that claims to be a credit.
pub fn known_artist(artist: &[u8]) -> Option<&[u8]> {
    if artist.is_empty() || !artist.iter().all(|b| (0x20..=0x7e).contains(b)) {
        None
    } else {
        Some(artist)
    }
}

/// The caption the artwork card shows when it cannot show embedded art.
///
/// WHY this is a caption and not a cover: the platform's decoders expose no
/// ID3 APIC or FLAC PICTURE block to this app, so there is no artwork to draw.
/// The card stays a designed placeholder and says which fact it is missing.
pub fn artwork_caption(has_track: bool, embedded_art: bool) -> &'static [u8] {
    if embedded_art {
        b""
    } else if has_track {
        b"No embedded album art"
    } else {
        b"No track selected"
    }
}

/// Library capacity, chosen so the serialized blob with escapes stays safely
/// within the kernel's 512-byte settings value cap.
pub const MAX_TRACKS: usize = 8;

/// Record width: id(u32,4) + title length(1) + TITLE_MAX(40) + duration(u32,4) = 49 bytes.
pub const RECORD_BYTES: usize = 4 + 1 + TITLE_MAX + 4;

/// Raw blob width = version(1) + count(1) + up to MAX_TRACKS records.
pub const STORE_BLOB_BYTES: usize = 2 + MAX_TRACKS * RECORD_BYTES;

pub const DUR_MIN: u32 = 1;
pub const DUR_MAX: u32 = 100_000;

/// How the library is ordered.
///
/// WHY this is an enum and not a number: the order is a choice the user
/// makes, and the names are what the screen shows next to the control that
/// changes it. A number would leave the screen to spell it out again.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SortMode {
    /// The order the tracks were added. This is the queue's own order.
    Added,
    /// Alphabetical by title.
    Title,
    /// Shortest first.
    Duration,
}

impl SortMode {
    /// The label the sort control shows.
    pub const fn label(self) -> &'static str {
        match self {
            SortMode::Added => "ADDED",
            SortMode::Title => "TITLE",
            SortMode::Duration => "LENGTH",
        }
    }

    /// The next mode the control cycles through.
    pub const fn next(self) -> SortMode {
        match self {
            SortMode::Added => SortMode::Title,
            SortMode::Title => SortMode::Duration,
            SortMode::Duration => SortMode::Added,
        }
    }
}

/// Case-insensitive substring match.
///
/// WHY the search is case-insensitive: a person looking for "nocturne" types
/// it in lower case whatever the track is called, and a search that only
/// matched the exact case would report that the library does not hold the
/// track it holds.
pub fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    for i in 0..=(haystack.len() - needle.len()) {
        let mut matched = true;
        for j in 0..needle.len() {
            if !haystack[i + j].eq_ignore_ascii_case(&needle[j]) {
                matched = false;
                break;
            }
        }
        if matched {
            return true;
        }
    }
    false
}

pub const ESCAPE_BYTE: u8 = 0xFE;
pub const ESCAPED_NEWLINE: u8 = 0x8A;
pub const ESCAPED_ESCAPE: u8 = 0xEE;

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
/// payloads and legacy unescaped blobs transparently.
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

/// One locally stored track: a title and a duration.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TrackRecord {
    pub id: u32,
    pub title: [u8; TITLE_MAX],
    pub title_len: u8,
    pub duration_sec: u32,
    /// The file the track was imported from. Empty when the track came from a
    /// library that predates sources, in which case the player resolves it
    /// from the shared storage by title.
    pub source: [u8; SOURCE_MAX],
    pub source_len: u8,
}

impl TrackRecord {
    pub const EMPTY: TrackRecord = TrackRecord {
        id: 0,
        title: [0; TITLE_MAX],
        title_len: 0,
        duration_sec: 0,
        source: [0; SOURCE_MAX],
        source_len: 0,
    };

    pub fn from_parts(id: u32, title: &[u8], duration_sec: u32) -> Self {
        let mut r = TrackRecord::EMPTY;
        r.id = id;
        let n = title.len().min(TITLE_MAX);
        r.title[..n].copy_from_slice(&title[..n]);
        r.title_len = n as u8;
        r.duration_sec = duration_sec;
        r
    }

    pub fn title(&self) -> &[u8] {
        &self.title[..self.title_len as usize]
    }

    /// The artist this record can claim.
    ///
    /// WHY this is empty: the library blob has no artist field -- the 512-byte
    /// settings limit leaves no room for one -- and the platform's decoders
    /// expose no ID3/FLAC text metadata to this app. An empty answer is honest;
    /// the old player published the literal "Local Library" as an artist,
    /// which named the store rather than the performer.
    pub fn artist(&self) -> &[u8] {
        b""
    }

    /// Records the file this track plays from.
    ///
    /// Returns `false` when the path is not text the platform's filesystem
    /// can open, so a malformed import is refused instead of stored.
    pub fn set_source(&mut self, path: &[u8]) -> bool {
        if path.is_empty() || path.len() > SOURCE_MAX || path[0] != b'/' {
            return false;
        }
        if !path.iter().all(|b| (0x20..=0x7e).contains(b)) {
            return false;
        }
        self.source[..path.len()].copy_from_slice(path);
        self.source_len = path.len() as u8;
        true
    }

    pub fn source(&self) -> &[u8] {
        &self.source[..self.source_len as usize]
    }

    pub fn duration_sec(&self) -> u32 {
        self.duration_sec
    }

    /// Whether the track's length is known.
    ///
    /// WHY zero means "unknown" and not "zero seconds": a track imported
    /// from the shared storage has a real file behind it and no length
    /// anybody has read, and a length of zero would be a claim that the
    /// track is empty.
    pub fn duration_known(&self) -> bool {
        self.duration_sec != 0
    }

    pub fn valid(&self) -> bool {
        self.id != 0
            && (self.title_len as usize) <= TITLE_MAX
            && self.title_len > 0
            && (self.source_len as usize) <= SOURCE_MAX
            // A duration of zero is the "not read" marker, not a length.
            && self.duration_sec <= DUR_MAX
            && self
                .title
                .iter()
                .take(self.title_len as usize)
                .all(|b| (0x20..=0x7E).contains(b))
    }

    pub fn encode(&self, out: &mut [u8]) {
        out[0..4].copy_from_slice(&self.id.to_le_bytes());
        out[4] = self.title_len;
        out[5..5 + TITLE_MAX].copy_from_slice(&self.title);
        out[5 + TITLE_MAX..5 + TITLE_MAX + 4].copy_from_slice(&self.duration_sec.to_le_bytes());
    }

    pub fn decode(bytes: &[u8]) -> Option<TrackRecord> {
        if bytes.len() < RECORD_BYTES {
            return None;
        }
        let mut r = TrackRecord::EMPTY;
        r.id = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        r.title_len = bytes[4];
        r.title.copy_from_slice(&bytes[5..5 + TITLE_MAX]);
        r.duration_sec = u32::from_le_bytes([
            bytes[5 + TITLE_MAX],
            bytes[5 + TITLE_MAX + 1],
            bytes[5 + TITLE_MAX + 2],
            bytes[5 + TITLE_MAX + 3],
        ]);
        if r.valid() {
            Some(r)
        } else {
            None
        }
    }
}

/// What the store's last contact with platform storage actually did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StoreState {
    Untouched,
    Empty,
    Loaded,
    ReadRefused,
    Invalid,
    Written,
    WriteRefused,
    Full,
}

impl StoreState {
    pub fn reason(self) -> &'static str {
        match self {
            StoreState::Untouched => "track store not read yet",
            StoreState::Empty => "no stored tracks",
            StoreState::Loaded => "tracks loaded from settings store",
            StoreState::ReadRefused => "settings read refused; no tracks loaded",
            StoreState::Invalid => "stored track data failed validation; no tracks loaded",
            StoreState::Written => "track written to settings store",
            StoreState::WriteRefused => "settings write refused; track not persisted",
            StoreState::Full => "store full; track not written",
        }
    }
}

/// Bounded track table plus an honest account of its last load or save.
#[derive(Clone, Copy)]
pub struct TrackStore {
    pub records: [TrackRecord; MAX_TRACKS],
    pub len: u8,
    pub next_id: u32,
    pub state: StoreState,
}

impl TrackStore {
    pub const EMPTY: TrackStore = TrackStore {
        records: [TrackRecord::EMPTY; MAX_TRACKS],
        len: 0,
        next_id: 1,
        state: StoreState::Untouched,
    };

    pub fn encode(&self) -> ([u8; STORE_BLOB_BYTES], usize) {
        let len = self.len as usize;
        let mut blob = [0u8; STORE_BLOB_BYTES];
        blob[0] = STORE_VERSION;
        blob[1] = len as u8;
        for i in 0..len {
            let start = 2 + i * RECORD_BYTES;
            self.records[i].encode(&mut blob[start..start + RECORD_BYTES]);
        }
        (blob, 2 + len * RECORD_BYTES)
    }

    pub fn write(&mut self) -> bool {
        let (raw, used) = self.encode();
        let mut enc = [0u8; 512];
        let enc_len = match escape_store_blob(&raw[..used], &mut enc) {
            Ok(n) => n,
            Err(_) => return false,
        };
        std::settings_set(STORE_KEY, &enc[..enc_len]).is_ok()
    }

    /// Reads the library back out of the settings store, validating the blob.
    pub fn load() -> Self {
        let mut store = TrackStore::EMPTY;
        let mut enc = [0u8; 512];
        match std::settings_get(STORE_KEY, &mut enc) {
            Ok(0) => store.state = StoreState::Empty,
            Ok(n) => {
                let mut blob = [0u8; STORE_BLOB_BYTES];
                let dec_len = match unescape_store_blob(&enc[..n], &mut blob) {
                    Ok(m) => m,
                    Err(_) => {
                        store.state = StoreState::Invalid;
                        return store;
                    }
                };
                let header_count = blob[1] as usize;
                let bad = dec_len < 2
                    || dec_len > STORE_BLOB_BYTES
                    || blob[0] != STORE_VERSION
                    || header_count > MAX_TRACKS
                    || dec_len != 2 + header_count * RECORD_BYTES;
                if bad {
                    store.state = StoreState::Invalid;
                } else {
                    let mut ok = true;
                    for i in 0..header_count {
                        let start = 2 + i * RECORD_BYTES;
                        if TrackRecord::decode(&blob[start..start + RECORD_BYTES]).is_none() {
                            ok = false;
                            break;
                        }
                    }
                    if !ok {
                        store.state = StoreState::Invalid;
                    } else {
                        for i in 0..header_count {
                            let start = 2 + i * RECORD_BYTES;
                            if let Some(r) = TrackRecord::decode(&blob[start..start + RECORD_BYTES]) {
                                store.records[i] = r;
                            }
                        }
                        store.len = header_count as u8;
                        store.next_id = store.records[..header_count]
                            .iter()
                            .map(|r| r.id)
                            .max()
                            .unwrap_or(0)
                            .saturating_add(1);
                        store.state = if header_count == 0 {
                            StoreState::Empty
                        } else {
                            StoreState::Loaded
                        };
                    }
                }
            }
            Err(_) => store.state = StoreState::ReadRefused,
        }
        store
    }

    pub fn len(&self) -> usize {
        self.len as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn capacity(&self) -> usize {
        MAX_TRACKS
    }

    pub fn is_full(&self) -> bool {
        self.len as usize >= MAX_TRACKS
    }

    pub fn last_reason(&self) -> &'static str {
        self.state.reason()
    }

    pub fn get(&self, idx: usize) -> Option<&TrackRecord> {
        self.records.get(idx).filter(|_| idx < self.len as usize)
    }

    pub fn add(&mut self, title: &[u8], duration_sec: u32) -> bool {
        self.add_with_source(title, duration_sec, b"")
    }

    /// Adds a track together with the file it plays from.
    pub fn add_with_source(
        &mut self,
        title: &[u8],
        duration_sec: u32,
        source: &[u8],
    ) -> bool {
        if self.is_full() {
            self.state = StoreState::Full;
            return false;
        }
        // WHY a duration of zero is accepted: a track imported from the
        // shared storage has a real file behind it and a length nobody has
        // read. Refusing it would leave the file out of the library, and
        // storing a made-up length would be worse.
        let known = (DUR_MIN..=DUR_MAX).contains(&duration_sec);
        if title.is_empty() || title.len() > TITLE_MAX || (!known && duration_sec != 0) {
            self.state = StoreState::Invalid;
            return false;
        }
        let idx = self.len as usize;
        let id = self.next_id.max(1);
        // WHY `==` rather than `>=`: u32::MAX is the largest value of the type,
        // so `>=` can only ever be true when the two are equal. The guard exists
        // because the next id is `id + 1`, which would wrap at u32::MAX.
        if id == u32::MAX {
            self.state = StoreState::Full;
            return false;
        }
        let mut r = TrackRecord::from_parts(id, title, duration_sec);
        if !source.is_empty() && !r.set_source(source) {
            self.state = StoreState::Invalid;
            return false;
        }
        if !r.valid() {
            self.state = StoreState::Invalid;
            return false;
        }
        self.records[idx] = r;
        self.len += 1;
        self.next_id = id + 1;
        if self.write() {
            self.state = StoreState::Written;
            true
        } else {
            self.len -= 1;
            self.records[idx] = TrackRecord::EMPTY;
            self.state = StoreState::WriteRefused;
            false
        }
    }

    pub fn remove(&mut self, idx: usize) -> bool {
        let len = self.len as usize;
        if idx >= len {
            return false;
        }
        let removed = self.records[idx];
        self.records.copy_within(idx + 1..len, idx);
        self.records[len - 1] = TrackRecord::EMPTY;
        self.len -= 1;
        if self.write() {
            self.state = StoreState::Written;
            true
        } else {
            let mut records = self.records;
            records.copy_within(idx..len - 1, idx + 1);
            records[idx] = removed;
            self.records = records;
            self.len += 1;
            self.state = StoreState::WriteRefused;
            false
        }
    }

    /// Moves the track at `idx` to `to`, keeping every other track in place.
    ///
    /// WHY this is the queue's reorder action: the library is one ordered
    /// list and the queue is that list in play order, so a track that moves
    /// up in the queue moves up in the library.
    ///
    /// Returns `true` only when the new order was persisted. A refused
    /// write leaves the queue exactly as it was.
    pub fn move_to(&mut self, idx: usize, to: usize) -> bool {
        let original = self.records;
        if !move_record(&mut self.records, idx, to) {
            return false;
        }
        if self.write() {
            self.state = StoreState::Written;
            true
        } else {
            self.records = original;
            self.state = StoreState::WriteRefused;
            false
        }
    }

    /// Orders the library by the order the tracks were added.
    ///
    /// WHY the id is the order: every track is given the next id when it is
    /// added, so the ids are the order the tracks arrived in and nothing
    /// else has to be stored to remember it.
    pub fn sort_by_added(&mut self) -> bool {
        self.sort_records(added_less)
    }

    /// Orders the library by title, keeping tracks with the same title in the
    /// order they were added.
    pub fn sort_by_title(&mut self) -> bool {
        self.sort_records(title_less)
    }

    /// Orders the library by length, shortest first.
    pub fn sort_by_duration(&mut self) -> bool {
        self.sort_records(duration_less)
    }

    /// Sorts the records with `less` and persists the new order.
    fn sort_records(&mut self, less: fn(&TrackRecord, &TrackRecord) -> bool) -> bool {
        let len = self.len as usize;
        if len < 2 {
            return true;
        }
        let original = self.records;
        if !sort_records(&mut self.records, len, less) {
            return false;
        }
        if self.write() {
            self.state = StoreState::Written;
            true
        } else {
            self.records = original;
            self.state = StoreState::WriteRefused;
            false
        }
    }
}

/// Moves the record at `idx` to `to` inside `records`, keeping the rest in
/// place.
///
/// WHY the permutation and the persistence are separate functions: the
/// permutation is the queue's behaviour and can be checked on its own, and
/// the persistence is the device's answer about it.
pub fn move_record(records: &mut [TrackRecord; MAX_TRACKS], idx: usize, to: usize) -> bool {
    let len = records.len();
    if idx >= len || to >= len || idx == to {
        return false;
    }
    let moved = records[idx];
    if idx < to {
        records.copy_within(idx + 1..=to, idx);
    } else {
        records.copy_within(to..idx, to + 1);
    }
    records[to] = moved;
    true
}

/// Sorts the first `len` records with `less`, keeping equal records in their
/// old order.
///
/// WHY an insertion sort: the library holds eight tracks, and a sort that
/// allocates is a sort the render path cannot pay for.
pub fn sort_records(
    records: &mut [TrackRecord; MAX_TRACKS],
    len: usize,
    less: fn(&TrackRecord, &TrackRecord) -> bool,
) -> bool {
    if len < 2 {
        return true;
    }
    for a in 1..len {
        let key = records[a];
        let mut b = a;
        while b > 0 && less(&key, &records[b - 1]) {
            records[b] = records[b - 1];
            b -= 1;
        }
        records[b] = key;
    }
    true
}

/// Whether `a` sorts before `b` by title, ignoring case.
pub fn title_less(a: &TrackRecord, b: &TrackRecord) -> bool {
    let at = a.title();
    let bt = b.title();
    let n = at.len().min(bt.len());
    for i in 0..n {
        let x = at[i].to_ascii_lowercase();
        let y = bt[i].to_ascii_lowercase();
        if x != y {
            return x < y;
        }
    }
    at.len() < bt.len()
}

/// Whether `a` sorts before `b` by the order the tracks were added.
///
/// WHY the id is the order: every track is given the next id when it is
/// added, so the ids are the order the tracks arrived in.
pub fn added_less(a: &TrackRecord, b: &TrackRecord) -> bool {
    a.id < b.id
}

/// Whether `a` sorts before `b` by length.
pub fn duration_less(a: &TrackRecord, b: &TrackRecord) -> bool {
    a.duration_sec() < b.duration_sec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_track_nobody_measured_is_stored_as_an_unknown_length() {
        // WHY this matters: a track imported from the shared storage has a
        // real file behind it and a length nobody read. Storing a length of
        // zero would claim the track is empty, and refusing the track would
        // leave the file out of the library.
        let unknown = TrackRecord::from_parts(1, b"nocturne", 0);
        assert!(unknown.valid());
        assert!(!unknown.duration_known());

        let known = TrackRecord::from_parts(2, b"nocturne", 225);
        assert!(known.valid());
        assert!(known.duration_known());
    }

    #[test]
    fn a_length_outside_the_platform_s_range_is_refused() {
        let too_long = TrackRecord::from_parts(1, b"nocturne", DUR_MAX + 1);
        assert!(!too_long.valid());
    }

    #[test]
    fn moving_a_track_up_reorders_the_queue() {
        // WHY this matters: the queue is the order the tracks are played in,
        // and the reorder action has to move the track and leave every
        // other track where it was.
        let mut records = [TrackRecord::EMPTY; MAX_TRACKS];
        records[0] = TrackRecord::from_parts(1, b"first", 10);
        records[1] = TrackRecord::from_parts(2, b"second", 20);
        records[2] = TrackRecord::from_parts(3, b"third", 30);

        assert!(move_record(&mut records, 2, 1));
        assert_eq!(records[0].title(), b"first");
        assert_eq!(records[1].title(), b"third");
        assert_eq!(records[2].title(), b"second");

        // A move that is out of the queue changes nothing.
        let before = records;
        assert!(!move_record(&mut records, 0, 9));
        assert_eq!(records[0].title(), before[0].title());
    }

    #[test]
    fn sorting_by_title_orders_the_queue_and_keeps_equal_titles_in_order() {
        let mut records = [TrackRecord::EMPTY; MAX_TRACKS];
        records[0] = TrackRecord::from_parts(1, b"banana", 10);
        records[1] = TrackRecord::from_parts(2, b"Apple", 20);
        records[2] = TrackRecord::from_parts(3, b"apple", 30);

        assert!(sort_records(&mut records, 3, title_less));
        assert_eq!(records[0].title(), b"Apple");
        assert_eq!(records[1].title(), b"apple");
        assert_eq!(records[2].title(), b"banana");
    }

    #[test]
    fn sorting_by_added_restores_the_order_the_tracks_arrived_in() {
        // WHY the id is the order: every track is given the next id when it
        // is added, so the ids are the order the tracks arrived in and
        // nothing else has to be stored to remember it.
        let mut records = [TrackRecord::EMPTY; MAX_TRACKS];
        records[0] = TrackRecord::from_parts(3, b"third", 10);
        records[1] = TrackRecord::from_parts(1, b"first", 20);
        records[2] = TrackRecord::from_parts(2, b"second", 30);

        assert!(sort_records(&mut records, 3, added_less));
        assert_eq!(records[0].title(), b"first");
        assert_eq!(records[1].title(), b"second");
        assert_eq!(records[2].title(), b"third");
    }

    #[test]
    fn the_search_matches_a_title_whatever_the_case_it_was_typed_in() {
        // WHY this matters: a person looking for "nocturne" types it in
        // lower case whatever the track is called, and a search that only
        // matched the exact case would report that the library does not
        // hold the track it holds.
        assert!(contains_ci(b"Nocturne in C", b"nocturne"));
        assert!(contains_ci(b"Nocturne in C", b"NOCTURNE"));
        assert!(contains_ci(b"Nocturne in C", b"in c"));
        assert!(!contains_ci(b"Nocturne in C", b"prelude"));
        assert!(contains_ci(b"Nocturne in C", b""));
    }

    #[test]
    fn test_escape_and_unescape_roundtrip_with_0x0a() {
        let raw = [STORE_VERSION, 10, 0x0A, 42, 0xFE, 99];
        let mut enc = [0u8; 32];
        let enc_len = escape_store_blob(&raw, &mut enc).expect("escape");
        assert!(!enc[..enc_len].iter().any(|&b| b == b'\n'));

        let mut dec = [0u8; 32];
        let dec_len = unescape_store_blob(&enc[..enc_len], &mut dec).expect("unescape");
        assert_eq!(&dec[..dec_len], &raw[..]);
    }

    #[test]
    fn test_track_record_encode_decode() {
        let rec = TrackRecord::from_parts(1, b"Nocturne in C-sharp Minor", 245);
        assert!(rec.valid());

        let mut buf = [0u8; RECORD_BYTES];
        rec.encode(&mut buf);

        let dec = TrackRecord::decode(&buf).expect("decode valid track");
        assert_eq!(dec.id, 1);
        assert_eq!(dec.title(), b"Nocturne in C-sharp Minor");
        assert_eq!(dec.duration_sec(), 245);
    }

    #[test]
    fn a_track_remembers_the_file_it_was_imported_from() {
        let mut record = TrackRecord::from_parts(1, b"Tone", 0);
        assert_eq!(record.source(), b"");
        assert!(record.set_source(b"/storage/audio/tone.wav"));
        assert_eq!(record.source(), b"/storage/audio/tone.wav");
        // A path the platform cannot open is refused rather than stored as a
        // promise the player cannot keep.
        assert!(!record.set_source(b"/storage/audio/\x01bad.wav"));
        assert!(!record.set_source(&[b'a'; SOURCE_MAX + 1]));
    }

    #[test]
    fn a_playback_position_is_derived_from_the_frames_the_device_took() {
        // WHY the device's own counter: the player knows how many frames it
        // handed over, and a position read from that counter is a fact about
        // the stream rather than an estimate from wall time.
        assert_eq!(position_millis(0), 0);
        assert_eq!(position_millis(24_000), 500);
        assert_eq!(position_millis(48_000), 1_000);
        assert_eq!(position_millis(72_000), 1_500);
    }

    #[test]
    fn test_track_record_with_0x0a_duration_escaped() {
        // duration 10 has byte 0 = 0x0A ('\n')
        let rec = TrackRecord::from_parts(10, b"Short Jingle", 10);
        assert!(rec.valid());

        let mut buf = [0u8; RECORD_BYTES];
        rec.encode(&mut buf);

        // buf MUST contain 0x0A in the raw duration bytes
        assert!(buf.iter().any(|&b| b == b'\n'));

        // Escape it
        let mut enc = [0u8; RECORD_BYTES + 16];
        let enc_len = escape_store_blob(&buf, &mut enc).expect("escape");

        // Escaped output MUST have NO 0x0A
        assert!(!enc[..enc_len].iter().any(|&b| b == b'\n'));

        // Unescape it
        let mut dec_buf = [0u8; RECORD_BYTES];
        let dec_len = unescape_store_blob(&enc[..enc_len], &mut dec_buf).expect("unescape");
        assert_eq!(dec_len, RECORD_BYTES);

        let dec = TrackRecord::decode(&dec_buf).expect("decode unescaped track");
        assert_eq!(dec.id, 10);
        assert_eq!(dec.title(), b"Short Jingle");
        assert_eq!(dec.duration_sec(), 10);
    }

    #[test]
    fn the_time_caption_reads_its_total_from_the_decoder() {
        // WHY: an imported MP3 has a record duration of zero and no trusted
        // total from the decoder. The line must not fill the gap with a number
        // the file never reported.
        let mut out = [0u8; CAPTION_MAX];
        let n = playback_caption(Some(7_000), Some(192_000), 0, false, &mut out);
        assert_eq!(&out[..n], b"0:07 / 3:12");

        let n = playback_caption(Some(7_000), None, 225, true, &mut out);
        assert_eq!(&out[..n], b"0:07 / --:--");

        // Nothing playing: the record's length is a stored fact, and an
        // unmeasured track says so instead of claiming zero seconds.
        let n = playback_caption(None, None, 225, true, &mut out);
        assert_eq!(&out[..n], b"Duration 3:45");
        let n = playback_caption(None, None, 0, false, &mut out);
        assert_eq!(&out[..n], b"Duration not read");
    }

    #[test]
    fn an_artist_is_named_only_when_one_is_really_known() {
        let mut out = [0u8; NOW_PLAYING_MAX];
        let n = now_playing_line(None, Some(7_000), Some(192_000), 0, false, &mut out);
        assert_eq!(&out[..n], b"0:07 / 3:12");

        let n = now_playing_line(Some(b"Aria"), Some(7_000), Some(192_000), 0, false, &mut out);
        assert_eq!(&out[..n], b"Aria - 0:07 / 3:12");

        // A run of control bytes is not an artist name.
        assert!(known_artist(b"").is_none());
        assert!(known_artist(b"Local Library").is_some());
        assert!(known_artist(b"bad\x01name").is_none());
    }

    #[test]
    fn the_visible_queue_position_follows_the_filtered_order() {
        // WHY: the list shows the tracks a search matched, so a current track
        // at store index 0 can be second in the visible queue.
        let order = [3u8, 0, 2];
        assert_eq!(queue_position(&order, 3, 0), Some((2, 3)));
        assert_eq!(queue_position(&order, 3, 3), Some((1, 3)));
        assert_eq!(queue_position(&order, 3, 1), None);
        assert_eq!(queue_position(&order, 2, 2), None);
        assert_eq!(queue_position(&order, 9, 0), Some((2, 3)));
    }

    #[test]
    fn an_import_feedback_line_names_what_actually_happened() {
        use crate::library::ImportOutcome;

        let cases: [(ImportOutcome, &[u8]); 8] = [
            (ImportOutcome::Imported(1), b"Imported 1 track from storage"),
            (ImportOutcome::Imported(3), b"Imported 3 tracks from storage"),
            (
                ImportOutcome::PartiallyImported(2, 1),
                b"Imported 2 tracks; 1 refused",
            ),
            (
                ImportOutcome::PartiallyImported(1, 3),
                b"Imported 1 track; 3 refused",
            ),
            (
                ImportOutcome::WriteRefused(1),
                b"Found 1 audio file; store refused",
            ),
            (
                ImportOutcome::WriteRefused(4),
                b"Found 4 audio files; store refused",
            ),
            (
                ImportOutcome::ListRefused,
                b"Storage list refused; nothing imported",
            ),
            (
                ImportOutcome::NoneFound,
                b"No new audio files in shared storage",
            ),
        ];
        for (outcome, expected) in cases {
            let mut out = [0u8; FEEDBACK_MAX];
            let n = import_feedback(outcome, &mut out);
            assert!(n <= FEEDBACK_MAX);
            assert_eq!(&out[..n], expected, "outcome {outcome:?}");
            assert!(!out[..n].iter().any(|&b| b == b'\n'));
        }
    }

    #[test]
    fn only_a_running_card_gets_the_word_playing() {
        // WHY: the play tool used to answer `state:playing` on the strength of
        // the kernel accepting the stream, which is not the card running it.
        // The screen, the shade and the tool must share one answer, and the
        // answer that says "playing" may only come from a card that is.
        for state in [
            SurfaceState::Stopped,
            SurfaceState::Paused,
            SurfaceState::Playing,
            SurfaceState::Ended,
            SurfaceState::Unavailable,
            SurfaceState::NotRunning,
        ] {
            let payload = tool_state_payload(state);
            let claims_playing = payload == b"playing";
            assert_eq!(
                claims_playing,
                state_word_claims_playing(state),
                "the word for {state:?} is {payload:?}"
            );
        }
        assert_eq!(tool_state_payload(SurfaceState::Ended), b"ended");
        assert_eq!(
            tool_state_payload(SurfaceState::Unavailable),
            b"unavailable"
        );
    }

    #[test]
    fn a_publish_line_names_what_the_platform_actually_did() {
        // WHY: the publish control used to log the outcome and clear the
        // feedback line, so a refused write and a refused index refresh were
        // both invisible on the screen the person is looking at.
        use crate::library::PublishOutcome;

        let cases: [(PublishOutcome, &[u8]); 5] = [
            (PublishOutcome::Published(1), b"Published 1 document to the device index"),
            (PublishOutcome::Published(3), b"Published 3 documents to the device index"),
            (
                PublishOutcome::IndexRefused(2),
                b"Wrote 2 documents; index refresh refused",
            ),
            (
                PublishOutcome::IndexRefused(1),
                b"Wrote 1 document; index refresh refused",
            ),
            (
                PublishOutcome::WriteRefused,
                b"Nothing published; the store refused the write",
            ),
        ];
        for (outcome, expected) in cases {
            let mut out = [0u8; FEEDBACK_MAX];
            let n = publish_feedback(outcome, &mut out);
            assert!(n <= FEEDBACK_MAX);
            assert_eq!(&out[..n], expected, "outcome {outcome:?}");
            assert!(!out[..n].iter().any(|&b| b == b'\n'));
        }
    }

    #[test]
    fn a_track_that_played_out_says_whether_anything_followed_it() {
        let mut out = [0u8; FEEDBACK_MAX];
        let n = ended_feedback(Some(b"Nocturne"), true, &mut out);
        assert_eq!(&out[..n], b"Track ended - playing: Nocturne");

        // WHY a separate case: the device did not confirm that the next
        // track is streaming, so the line must not claim it is playing.
        let n = ended_feedback(Some(b"Nocturne"), false, &mut out);
        assert_eq!(&out[..n], b"Track ended - next: Nocturne");

        let n = ended_feedback(None, false, &mut out);
        assert_eq!(&out[..n], b"Track ended - no playable track remains");

        // A long title is cut at the buffer, never written past it.
        let long = [b'x'; 60];
        let n = ended_feedback(Some(&long), true, &mut out);
        assert_eq!(n, FEEDBACK_MAX);
        assert!(out[..n].starts_with(b"Track ended - playing: "));
    }

    #[test]
    fn the_artwork_card_never_invents_a_cover() {
        // WHY: the platform exposes no ID3 APIC or FLAC PICTURE block, so the
        // card is a placeholder and says which fact is missing.
        assert_eq!(artwork_caption(false, false), b"No track selected");
        assert_eq!(artwork_caption(true, false), b"No embedded album art");
        assert!(artwork_caption(true, true).is_empty());
    }

    #[test]
    fn a_library_record_claims_no_artist_it_did_not_keep() {
        let record = TrackRecord::from_parts(1, b"Nocturne", 225);
        assert_eq!(record.artist(), b"");
        assert!(known_artist(record.artist()).is_none());
    }
}
