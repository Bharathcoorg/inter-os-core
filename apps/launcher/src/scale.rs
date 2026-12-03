// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The person's text size, and the shell geometry that follows it.
//!
//! WHY this module exists: every box in this crate was authored as the platform's
//! type ladder read at one hundred per cent, so a reader who raised "Text size" in
//! Settings kept getting the same pixels here -- the shell never asked the store for
//! the level, and no face below could answer at a rung it had never been handed.
//! Settings writes the level, `DynamicType::publish` hands it to this process's
//! renderer, and the faces here give it the geometry back. A layout that moves its
//! ink and keeps its plate is the defect this exists to prevent, so the rung is read
//! from the one cell the ink is drawn from ([`draw_level`]) and every plate a run
//! sits in is derived from that same number.
//!
//! The authored numbers stay as the anchor of each derivation rather than being
//! replaced by it: every `_at` face below answers the number the shell was drawn
//! with at [`PLATFORM_LEVEL`], and the sweeps beside them refuse the day it stops
//! being true. That is what lets the shell carry the setting without moving one
//! pixel for the reader who never raised it.
//!
//! SCOPE, stated rather than hidden: the app drawer's catalogue names and the power
//! menu's whole stack -- its header, both button plates, the Cancel pill and the sheet
//! that contains them -- are wired through here. The chips, the icon badges and the
//! search field still answer the authored ladder, because each sits in a pill sized to
//! the run inside it and moving one means moving the pill row, its band and its tap test
//! in the same stroke. A screen joins by deriving its own plate beside the authored
//! constant and keeping [`PLATFORM_LEVEL`]'s answer identical to the number it was drawn
//! with. A surface whose container the shell does not size -- the status strip is the one
//! -- joins by asking [`band_level_at`] what that container carries at the rung its frame
//! resolved, which for the 48-row clock band is the authored rung and nothing above it;
//! [`band_level`] is the same answer for a surface that has not resolved one.

use crate::font;
use crate::theme::type_scale;
use interos_std::design::outline_text;
use interos_std::design::spacing::GRID_20;
use interos_std::design::typeface;

/// The text-size level every box in this crate was authored against.
///
/// WHY it is named: each box is derived twice -- once as a `const fn` of a level, so
/// the compile-time gates can sweep all four selectable levels, and once at run time
/// through the published rung, so the pixels a person gets follow the setting they
/// chose.
pub const PLATFORM_LEVEL: u8 = font::TEXT_SCALE_NORMAL;

/// The highest level the ladder offers, and therefore the level the gates sweep to.
/// `UserTextScale::from_u8` clamps anything above it, so a sweep past this rung would
/// be a sweep over a level no renderer can be handed.
pub const MAX_LEVEL: u8 = 3;

/// The rung an app name is drawn at, and the numbers a tile is measured in.
///
/// WHY they are repeated here rather than read from the screen: the drawer lives in
/// the binary, and a binary cannot be imported by the library that has to test it. The
/// drawer asserts that each of these equals its own constant, so the clamp and the
/// layout cannot drift apart -- and because that assert is an equality, these two are
/// the *same* rows the drawer paints, not a rounded recollection of them. The drawer's
/// band is now derived from the navigation bar's top, so a change there has to be
/// written down here on the same stroke or the build refuses.
const NAME_SCALE: usize = type_scale::BODY;
pub const DRAWER_ICON_D: usize = 80;
pub const DRAWER_ICON_NAME_GAP: usize = 10;
pub const DRAWER_ROWS: usize = 6;
pub const DRAWER_GRID_H: usize = 1133;
pub const DRAWER_GUTTER: usize = GRID_20;

/// The later of two layout edges.
///
/// WHY a helper rather than `Ord::max`: `max` is not callable in a `const` context on
/// this toolchain, and every edge a plate is built from has to be a compile-time
/// constant, because a pixel function compares against it once per pixel.
pub const fn later(a: usize, b: usize) -> usize {
    if a > b {
        a
    } else {
        b
    }
}

/// The cap height a rung inks at on a level.
pub const fn cap_at(scale: usize, level: u8) -> u32 {
    font::cap_for_user_scale(scale, level)
}

/// The line box a rung reserves on a level.
pub const fn line_at(scale: usize, level: u8) -> usize {
    font::line_height_for_user_scale(scale, level)
}

/// The ascent a rung's baseline sits above its box's top on a level.
pub const fn ascent_at(scale: usize, level: u8) -> usize {
    font::ascent_for_user_scale(scale, level)
}

/// The pixels-per-em a rung is rasterised at on a level.
pub const fn em_at(scale: usize, level: u8) -> u32 {
    font::em_for_user_scale(scale, level)
}

/// The rows a run at `scale` can ink on `level`: [`outline_text::row_band`]'s union of
/// the outline line box and the bitmap cell, asked at a level rather than at the ladder.
///
/// WHY a restatement and not a call: `row_band` is the platform's own answer and it is
/// a `const fn` of the ladder, so a plate sized from it can never see the setting. The
/// walk below is the same arithmetic -- the lower of the two faces' baselines, the
/// deeper of the two faces' bottoms -- with every metric read through the
/// `*_user_scale` faces, and the identity gate beside the derivation of
/// [`DRAWER_CELL_H`] refuses the day the two answers disagree at the level they were
/// authored at.
pub const fn rows_at(scale: usize, level: u8) -> usize {
    if scale == 0 {
        return 0;
    }
    let em = em_at(scale, level);
    let (outline_ascent, outline_descent) = typeface::line_metrics(em);
    let outline_ascent = outline_ascent as usize;
    let outline_descent = outline_descent as usize;
    let line_ascent = ascent_at(scale, level);
    let baseline = later(outline_ascent, line_ascent);
    later(baseline + outline_descent, line_at(scale, level))
}

/// An authored vertical stride between two stacked runs, grown by the rows the rung's
/// box gained above the level the stride was authored at.
///
/// WHY this form: a stride is the space one run's box plus its air, and the only
/// honest way to keep the authored pixels at Normal *and* carry a raised rung is to add
/// exactly the growth the box took. It never shrinks a stride, and at the authored
/// level it is the stride itself.
pub const fn grown(stride: usize, scale: usize, level: u8) -> usize {
    stride + rows_at(scale, level).saturating_sub(rows_at(scale, PLATFORM_LEVEL))
}

/// A plate that reserves a rung's box plus its authored air, never below the height it
/// was drawn with.
///
/// WHY the floor: several of the shell's band heights are numbers its own fit gates
/// read, so a plate may only ever grow -- at the authored level this is `authored`
/// exactly, and the air is solved from the authored pair rather than invented here.
pub const fn plate_at(authored: usize, scale: usize, level: u8) -> usize {
    let air = authored.saturating_sub(rows_at(scale, PLATFORM_LEVEL));
    later(authored, rows_at(scale, level) + air)
}

// -----------------------------------------------------------------------------
// The rung the painter and the layout both ask for
// -----------------------------------------------------------------------------

/// Whether the rung `level` names is one the shell's binding surface can carry.
///
/// WHY the app drawer is the binding surface: a tile centres an icon disc above a
/// catalogue name, and the disc does not grow with the type. The drawer has no scroll
/// inside a page either, so the question is whether the tallest name box the level
/// answers still leaves the icon-and-name group inside the shortest cell its grid can
/// build.
pub const fn drawer_level_holds(level: u8) -> bool {
    let name_box = line_at(NAME_SCALE, level);
    let group = DRAWER_ICON_D + DRAWER_ICON_NAME_GAP + name_box;
    group <= DRAWER_CELL_H
}

/// The shortest tile cell the drawer's grid can build: `DRAWER_ROWS` rows in the
/// drawer's grid band, less the gutters between them.
///
/// WHY a face of this module: [`drawer_level_holds`] measures a tile against it, and a
/// screen module cannot be reached from here. `layout::grid_fixed_columns` divides the
/// band by the rows it actually needs, so a half-empty page gets *taller* cells -- the
/// full page is the tightest case, and the one a name's rung has to fit inside.
pub const DRAWER_CELL_H: usize =
    (DRAWER_GRID_H - (DRAWER_ROWS - 1) * GRID_20) / DRAWER_ROWS;

/// The rung this shell draws at, given the rung the person asked for.
///
/// WHY a clamp and not the published rung itself: growing every box to a rung the
/// panel cannot carry walks the last row of tiles out of the grid band, which is the
/// same failure the drawer's own fit gates refuse at compile time. The clamp hands
/// back the largest rung that fits rather than the one that does not.
///
/// WHY a downward walk: the binding box grows with the rung and never shrinks, so the
/// largest carrying rung is found by stepping down from the one asked for -- and at the
/// authored level the walk never moves, which the sweep below proves.
pub const fn draw_level_at(want: u8) -> u8 {
    let mut level = want;
    while level > 0 && !drawer_level_holds(level) {
        level -= 1;
    }
    level
}

/// The rung this process draws at.
#[inline]
pub fn draw_level() -> u8 {
    draw_level_at(font::user_text_scale())
}

/// The rows a run at `scale` can ink at the rung this process draws at.
#[inline]
pub fn run_rows(scale: usize) -> usize {
    rows_at(scale, draw_level())
}

/// The line box a run at `scale` reserves at the rung this process draws at.
#[inline]
pub fn run_line(scale: usize) -> usize {
    line_at(scale, draw_level())
}

/// The pixels-per-em a run at `scale` is rasterised at, at this process's rung.
#[inline]
pub fn run_em(scale: usize) -> u32 {
    em_at(scale, draw_level())
}

/// The cap height a run at `scale` inks at, at this process's rung.
#[inline]
pub fn run_cap(scale: usize) -> u32 {
    cap_at(scale, draw_level())
}

// -----------------------------------------------------------------------------
// The rung a container carries
//
// WHY this exists beside [`drawer_level_holds`]: every other clamp here measures one
// binding surface the shell owns -- the drawer's tile. A run also sits inside bands the
// platform sizes and this crate only reads, of which the 48-row status strip is the
// clearest: it is the clock's container, and several surfaces draw that clock through
// the geometry `screens::status.rs` owns. A raised rung whose box does not close inside
// its band cannot be carried there at all, so the honest answer is the largest rung the
// band holds -- and the walk that finds it stops at the authored rung, because a surface
// drawn at Normal may not be redrawn smaller for the reader who asked for nothing.
// -----------------------------------------------------------------------------

/// Whether a run at `scale`, placed at `top`, still closes inside a band of `band_h`
/// rows at `level`: the whole box it can ink, not the cap the reader sees, because the
/// band clips the box.
pub const fn band_holds(scale: usize, top: usize, band_h: usize, level: u8) -> bool {
    top + rows_at(scale, level) <= band_h
}

/// The largest rung at or below `want` whose box still closes inside the band.
///
/// WHY the walk stops at [`PLATFORM_LEVEL`] and not at zero: from any rung at or above
/// the authored one the answer is never below it, so a reader at Normal is never redrawn
/// smaller -- and the identity every `_at` face in this crate is pinned to would be false
/// at the level it exists to preserve. A `want` *below* the authored rung is answered as
/// asked, because the compact reader did ask for less.
///
/// WHY it is a walk and not a table: the box grows with the rung and never shrinks, so
/// stepping down from the rung asked for reaches the largest carrying one, and at the
/// authored rung the walk never moves.
pub const fn band_level_at(scale: usize, top: usize, band_h: usize, want: u8) -> u8 {
    let mut level = want;
    while level > PLATFORM_LEVEL && !band_holds(scale, top, band_h, level) {
        level -= 1;
    }
    level
}

/// The rung this process draws a run at `scale` in the band whose top is `top` and whose
/// height is `band_h`.
///
/// WHY it is not what the shell's screens call: a screen resolves the rung once per frame
/// and hands that answer down, so [`band_level_at`] is the face they use. This one reads
/// the published rung itself, which is only honest for a caller with no frame to resolve.
#[inline]
pub fn band_level(scale: usize, top: usize, band_h: usize) -> u8 {
    band_level_at(scale, top, band_h, draw_level())
}

/// WHY swept: the clamp's own two promises -- that it never answers above the rung it is
/// handed, and that it never steps below the authored rung from a rung at or above it --
/// are the shape of its walk, so restating them here would only compare the function with
/// its own definition. What can fail is the rung the walk lands on: the band must carry
/// the authored rung it floors at, and every answer for a rung at or above that one must
/// be a rung the band holds. Swept over every rung the ladder offers because a band the
/// ladder outgrew is exactly what one spot check misses.
const fn band_level_is_honest(scale: usize, top: usize, band_h: usize) -> bool {
    if !band_holds(scale, top, band_h, PLATFORM_LEVEL) {
        return false;
    }
    let mut want = PLATFORM_LEVEL as usize;
    while want <= MAX_LEVEL as usize {
        if !band_holds(scale, top, band_h, band_level_at(scale, top, band_h, want as u8)) {
            return false;
        }
        want += 1;
    }
    true
}
const _: () = assert!(band_level_is_honest(type_scale::BODY, 8, 48));
const _: () = assert!(band_level_is_honest(type_scale::BODY, 0, 48));
const _: () = assert!(band_level_is_honest(type_scale::TITLE, 0, 400));

// -----------------------------------------------------------------------------
// Measurement at a rung
//
// WHY these mirror [`crate::text`] rather than replace it: the shell's measurement
// path and its paint path have to name the same size, and `text` is what every screen
// already calls. Each face below is `text`'s arithmetic with the em read at a level,
// and at [`PLATFORM_LEVEL`] it delegates to `text` itself, byte for byte -- so a run
// measured here and drawn by a painter at the same rung cannot disagree about its
// width.
// -----------------------------------------------------------------------------

/// Advance of one byte at `scale` on `level`.
pub fn advance_at(c: u8, scale: usize, level: u8) -> usize {
    if level == PLATFORM_LEVEL {
        return crate::text::advance(c, scale);
    }
    if scale >= 2 {
        let outline = typeface::text_advance_px(&[c], em_at(scale, level)) as usize;
        if outline > 0 {
            return outline;
        }
    }
    font::advance_of(c, false) * scale
}

/// The advance a run steps by at `scale` on `level`: the sum of its bytes'
/// [`advance_at`] steps, which is [`crate::text::measure`]'s rule read at the rung's
/// em.
///
/// WHY the pen sum and nothing wider: this is the number a run's tail lands at, and
/// [`ellipsize_at`] below walks the very same advances and stops where this says the run
/// ends. Comparing it against the whole-run outline advance here would make the trim
/// answer a painted width instead of the step the pen takes, and a raised rung would
/// drop a glyph early from every name whose two faces disagree. The whole-run comparison
/// is the painted width's job, and it is in [`painted_width_at`], where the ink is sized.
pub fn measure_at(text: &[u8], scale: usize, level: u8) -> usize {
    if level == PLATFORM_LEVEL {
        return crate::text::measure(text, scale);
    }
    if scale == 0 {
        return 0;
    }
    let mut pen = 0usize;
    for &c in text {
        pen += advance_at(c, scale, level);
    }
    pen
}

/// The width a run of `text` is painted at on `level`: the wider of its measured
/// advance and the whole-run outline advance plus the column a bold stroke dilates,
/// which is [`crate::text::painted_width`]'s rule read at the rung's em.
///
/// WHY the wider of the two faces: the run has two renderers -- the outline the shell
/// places as a whole run and the per-byte pen [`measure_at`] steps -- and they disagree
/// by a size that depends on the run, because [`advance_at`] falls back to the bitmap
/// cell for bytes the outline face has no glyph for. Reserving only one of them is how
/// a name's tail ended up past the cell it was centred in, and the bold dilation is
/// inked a column past the advance it is measured with.
pub fn painted_width_at(text: &[u8], scale: usize, bold: bool, level: u8) -> usize {
    if level == PLATFORM_LEVEL {
        return crate::text::painted_width(text, scale, bold);
    }
    let measured = measure_at(text, scale, level);
    if scale < 2 {
        return measured;
    }
    let outline = typeface::text_advance_px(text, em_at(scale, level)) as usize;
    later(measured, outline + usize::from(bold))
}

/// Left edge that centres `text` across `available` at `scale` on `level`.
pub fn center_x_painted_at(
    text: &[u8],
    scale: usize,
    available: usize,
    bold: bool,
    level: u8,
) -> usize {
    let w = painted_width_at(text, scale, bold, level);
    if w >= available {
        0
    } else {
        (available - w) / 2
    }
}

/// [`crate::text::ellipsize`] at `level`: the same budget spent with the advances the
/// level's em carries.
///
/// WHY a restatement and not a call: `text::ellipsize` trims against `text::measure`,
/// which walks the ladder's em. A run trimmed at one rung and inked at another is an
/// ellipsis past the edge of the plate it was fitted to. At the authored level this is
/// `text::ellipsize`, byte for byte.
pub fn ellipsize_at(text: &[u8], scale: usize, max_width: usize, level: u8) -> ([u8; 96], usize) {
    let mut out = [0u8; 96];
    if level == PLATFORM_LEVEL {
        return crate::text::ellipsize(text, scale, max_width);
    }
    if scale == 0 || max_width == 0 {
        return (out, 0);
    }
    if measure_at(text, scale, level) <= max_width {
        let n = crate::text::char_boundary_at_or_below(text, text.len().min(out.len()));
        out[..n].copy_from_slice(&text[..n]);
        return (out, n);
    }
    let dots = measure_at(b"...", scale, level);
    if dots > max_width {
        return (out, 0);
    }
    let budget = max_width - dots;
    let mut keep = 0usize;
    let mut w = 0usize;
    // WHY the walk is a character and not a byte: a cut that lands inside a
    // multi-byte character leaves a run the outline face refuses, and the
    // label is then painted by the byte face as the two halves of the
    // character. The cut has to land on a character the face can ink.
    //
    // WHY the width of a character is still the sum of its bytes' advances:
    // the prefix this returns is measured by [`measure_at`], and a prefix
    // measured by any other rule than the one the layout asks for is a prefix
    // the layout mis-fitted.
    match core::str::from_utf8(text) {
        Ok(s) => {
            for (i, ch) in s.char_indices() {
                // WHY the room is checked against the character's own length and
                // not against the bytes kept so far: a character is more than one
                // byte, and a cut that left room for fewer than three bytes
                // would write the ellipsis past the end of the label window.
                if keep + ch.len_utf8() > out.len() - 3 {
                    break;
                }
                let mut a = 0usize;
                for &b in &text[i..i + ch.len_utf8()] {
                    a += advance_at(b, scale, level);
                }
                if w + a > budget {
                    break;
                }
                w += a;
                keep = i + ch.len_utf8();
            }
        }
        Err(_) => {
            for (i, &c) in text.iter().enumerate() {
                if keep >= out.len() - 3 {
                    break;
                }
                let a = advance_at(c, scale, level);
                if w + a > budget {
                    break;
                }
                w += a;
                keep = i + 1;
            }
        }
    }
    out[..keep].copy_from_slice(&text[..keep]);
    out[keep..keep + 3].copy_from_slice(b"...");
    (out, keep + 3)
}

/// The top of the line box whose cap box is centred on `center_y`, at `scale` on
/// `level`.
pub fn cap_centred_top_at(scale: usize, center_y: usize, level: u8) -> usize {
    if level == PLATFORM_LEVEL {
        return crate::text::cap_centred_top(scale, center_y);
    }
    if scale < 2 {
        return center_y.saturating_sub(font::CAP_TOP + font::CAP_HEIGHT / 2);
    }
    let cap = cap_at(scale, level) as usize;
    let baseline = center_y + cap / 2;
    baseline.saturating_sub(ascent_at(scale, level))
}

/// WHY swept: the clamp only earns its place if every selectable level answers the
/// panel once the clamp has had it, and the authored level must be untouched by it --
/// otherwise the shell would resize the drawer for a reader who asked for nothing.
const fn draw_level_holds_at_every_level() -> bool {
    if draw_level_at(PLATFORM_LEVEL) != PLATFORM_LEVEL {
        return false;
    }
    let mut want = 0usize;
    while want <= MAX_LEVEL as usize {
        let chosen = draw_level_at(want as u8);
        if chosen > want as u8 {
            return false;
        }
        if !drawer_level_holds(chosen) {
            return false;
        }
        want += 1;
    }
    true
}
const _: () = assert!(draw_level_holds_at_every_level());

// WHY checked here and not in a screen: the derivations above are only a faithful
// restatement of the ladder if every rung answers the platform's own number at the
// platform's level. Each of these is the identity that lets the shell adopt the
// setting and still draw, at Normal, the pixels it drew before it read the setting.
const _: () = assert!(cap_at(NAME_SCALE, PLATFORM_LEVEL) == font::cap_for_scale(NAME_SCALE));
const _: () = assert!(line_at(NAME_SCALE, PLATFORM_LEVEL) == font::line_height(NAME_SCALE));
const _: () = assert!(ascent_at(NAME_SCALE, PLATFORM_LEVEL) == font::ascent_for_scale(NAME_SCALE));
const _: () = assert!(em_at(NAME_SCALE, PLATFORM_LEVEL) == outline_text::em_for_scale(NAME_SCALE));
const _: () = assert!(rows_at(NAME_SCALE, PLATFORM_LEVEL) == outline_text::row_band(0, NAME_SCALE).1);
const _: () = assert!(grown(44, NAME_SCALE, PLATFORM_LEVEL) == 44);
const _: () = assert!(plate_at(44, NAME_SCALE, PLATFORM_LEVEL) == 44);
const _: () = assert!(DRAWER_CELL_H == (DRAWER_GRID_H - (DRAWER_ROWS - 1) * GRID_20) / DRAWER_ROWS);

/// WHY swept two ways: a plate that grew at a rung the ink did not grow to, or an ink
/// that grew past a plate that did not, is the same defect seen from either side. The
/// walk therefore has to be forwards in the level for both faces at once.
const fn boxes_grow_with_the_rung() -> bool {
    let mut level = 1usize;
    while level <= MAX_LEVEL as usize {
        let l = level as u8;
        if rows_at(NAME_SCALE, l) < rows_at(NAME_SCALE, l - 1) {
            return false;
        }
        if line_at(NAME_SCALE, l) < line_at(NAME_SCALE, PLATFORM_LEVEL) {
            return false;
        }
        level += 1;
    }
    true
}
const _: () = assert!(boxes_grow_with_the_rung());
