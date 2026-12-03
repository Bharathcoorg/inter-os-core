// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Glyph metrics, and the rasterisation helper that agrees with them.
//!
//! WHY metrics live next to the rasteriser: the previous dock centred its labels
//! with `x0 + 95 - (label.len() * 16) / 2`, hardcoding both the glyph cell width
//! and the scale. Change the type scale and every label is off-centre; change a
//! label and the centring silently drifts. Measuring is the only way a layout can
//! stay correct when the content changes, which is the entire premise of this
//! rewrite.
//!
//! WHY `measure` is now a sum of advances and not `len * GLYPH_W * scale`: the
//! face in [`crate::font`] is proportional. `i` advances 6 px, `m` 13, `W` 16,
//! and the figures are tabular at 10. A fixed-cell formula would report the
//! width of `iiii` as four cells wide and lay every label out for a face this
//! shell no longer has — the exact bug class this module exists to prevent.
//! `measure` is the sum of the advances the rasteriser actually steps by, so the
//! two cannot drift apart; `font::run_pixel` and `measure` are both asserted to
//! agree in `font.rs`'s tests.
//!
//! WHY a proportional face at all: `FONT_8X8` was a fixed 8x8 cell, so it was
//! 1.68x *less* condensed than the reference design's typeface, and a fixed cell
//! cannot be condensed — only shrunk. That mismatch is why the reference lock
//! screen's clock could not be matched on both axes. Condensing required real
//! metrics, and real metrics required giving up the fixed cell.

pub use crate::font::{BASELINE, CAP_TOP, GLYPH_H, GLYPH_W};

use crate::font;
use crate::layout::Rect;

/// The em, in pixels, that a run at `scale` is measured and drawn at.
///
/// WHY one function and not two numbers: a screen measured its labels with the
/// outline face at the rung's em and drew them with a hardcoded one, so the
/// face on the screen was about four per cent wider than the face the
/// centring had been computed from, and every centred label sat a pixel or two
/// right of its box. The measure path and the draw path have to name the same
/// size, so they name it here.
pub const fn run_em(scale: usize) -> u32 {
    crate::outline_text::em_for_scale(scale)
}

/// Advance of one byte in device pixels at `scale`, ignoring weight.
///
/// WHY a byte with no glyph still advances: it has to, or `measure` and the
/// rasteriser disagree for any string containing one and every centred label
/// containing one drifts. Both paths read `font::FALLBACK_ADVANCE`.
///
/// WHY this is the advance the run is *drawn* with and not the bitmap cell's:
/// a run at scale two and above is drawn with the outline face, and the
/// outline's advance is narrower than the bitmap cell's. Measuring a run with
/// the bitmap's advance and drawing it with the outline's put every label
/// to the left of the centre of its tile by the difference -- which is what
/// the home deck's captions looked like.
#[inline]
pub fn advance(c: u8, scale: usize) -> usize {
    if scale >= 2 {
        let em = run_em(scale);
        let outline = interos_std::design::typeface::text_advance_px(&[c], em) as usize;
        if outline > 0 {
            return outline;
        }
        // WHY the fallback is the bitmap's advance and not zero: a byte
        // the outline face has no glyph for would advance by nothing, and
        // the wrap and the ellipsis loops advance a cursor that never
        // moves. A label with one unmapped byte in it hung the shell's
        // home screen.
    }
    font::advance_of(c, false) * scale
}

/// Width in pixels a run of text occupies at `scale`.
///
/// This is the true advance width: the sum of each glyph's own advance, times
/// `scale`. It is what a centring, wrapping or truncation decision must be based
/// on, and it is what the rasteriser below steps by.
pub fn measure(text: &[u8], scale: usize) -> usize {
    let mut w = 0usize;
    for &c in text {
        w += advance(c, scale);
    }
    w
}

/// Height in pixels a line occupies at `scale`.
///
/// WHY this is the whole cell and not the cap height: the cell is what the
/// rasteriser can touch, so it is what a caller must reserve. Screens that want
/// to centre a line optically should use [`CAP_TOP`] and [`BASELINE`] to bias it
/// within that box.
pub const fn line_height(scale: usize) -> usize {
    GLYPH_H * scale
}

/// Left edge that centres `text` horizontally within `available`.
///
/// Returns 0 rather than underflowing when the text is wider than the space,
/// which is what lets a caller clamp rather than panic.
pub fn center_x(text: &[u8], scale: usize, available: usize) -> usize {
    let w = measure(text, scale);
    if w >= available {
        0
    } else {
        (available - w) / 2
    }
}

/// The width a run of `text` is painted at, in pixels.
///
/// WHY the painted width and not the measured advance: a bold run is dilated by
/// one column when it is drawn, so it inks a pixel past its advance, and a
/// label centred on the advance is half a pixel right of the box's centre.
/// The bitmap face is not dilated, so the two agree at scale one.
pub fn painted_width(text: &[u8], scale: usize, bold: bool) -> usize {
    let measured = measure(text, scale);
    if scale < 2 {
        return measured;
    }
    let em = run_em(scale);
    let outline = interos_std::design::typeface::text_advance_px(text, em) as usize
        + usize::from(bold);
    measured.max(outline)
}

/// Left edge that centres `text` horizontally within `available`, using the
/// width the run is painted at rather than the width it is measured at.
pub fn center_x_painted(text: &[u8], scale: usize, available: usize, bold: bool) -> usize {
    let w = painted_width(text, scale, bold);
    if w >= available {
        0
    } else {
        (available - w) / 2
    }
}

/// The top of the line box whose cap box is centred on `center_y`.
///
/// WHY the cap box and not the line box: a reader sees the cap box, and the
/// line box carries the face's ascent and descent above and below it. Putting
/// the line box's centre on a control's centre drops the glyphs by half the
/// descent, which is what left the category chips sitting low in their pills.
///
/// WHY the two faces are handled apart: a run at scale two and above is drawn
/// with the outline face, whose cap height the type scale names; a run at
/// scale one is drawn with the bitmap face, whose cell carries its own cap box.
pub fn cap_centred_top(scale: usize, center_y: usize) -> usize {
    if scale < 2 {
        return center_y.saturating_sub(font::CAP_TOP + font::CAP_HEIGHT / 2);
    }
    let cap = font::cap_for_scale(scale) as usize;
    let baseline = center_y + cap / 2;
    baseline.saturating_sub(font::ascent_for_scale(scale))
}

/// Turns a reverse-DNS package id into a title a person can read.
///
/// WHY this is a fallback and not a name: the package registry carries a display
/// label for every package the shell has catalogued, and that label is always
/// preferred. This exists for the case where it is not available -- a task
/// restored from the window list for a package the registry no longer describes.
/// That case used to render the id itself, so a card read `org.interos.card_demo`
/// where a person expects `Card Demo`.
///
/// WHY this is not fabrication: nothing is looked up or guessed. The vendor
/// segments are dropped, `_`, `-` and `.` become word breaks, and each word is
/// capitalised. The bytes are the same bytes the id already had.
///
/// WHY the LAST segment and not the first: a reverse-DNS id is
/// `<vendor>...<app>`, and the app name is the final segment. `org.interos` is a
/// vendor, `card_demo` is the app. Stripping only the first segment leaves
/// `interos.card_demo`, which reads as a product line nobody ships.
pub fn humanise_package_id<'a>(id: &[u8], buf: &'a mut [u8]) -> &'a [u8] {
    let mut start = 0usize;
    if let Some(last) = id.iter().rposition(|b| *b == b'.') {
        // Only take the tail when there IS one: `org` is an app called "org",
        // and rendering it as an empty label would be worse than showing it.
        if last + 1 < id.len() {
            start = last + 1;
        }
    }

    let mut at = 0usize;
    let mut capitalise = true;
    for &b in &id[start..] {
        if b == b'_' || b == b'-' || b == b'.' {
            if at > 0 && buf[at - 1] != b' ' {
                if at >= buf.len() {
                    break;
                }
                buf[at] = b' ';
                at += 1;
            }
            capitalise = true;
            continue;
        }
        // A digit ends the word, so `card2demo` reads "Card2demo" and not
        // "Card2D..." -- there is no word to capitalise after a figure.
        let c = if capitalise {
            capitalise = false;
            b.to_ascii_uppercase()
        } else {
            b
        };
        if at >= buf.len() {
            break;
        }
        buf[at] = c;
        at += 1;
    }

    while at > 0 && buf[at - 1] == b' ' {
        at -= 1;
    }
    &buf[..at]
}

/// Splits `text` into at most `max_lines` lines no wider than `max_width`.
///
/// Returns the byte length of each line; the caller slices with them.
///
/// WHY widths and not character counts: with proportional advances a line of
/// `iiiii` and a line of `WWWWW` hold very different numbers of characters, so a
/// character budget is either a lie or wastes most of the line. Each line here
/// is measured with [`measure`], the same function that positions it.
///
/// Breaks on a space where one is available so words stay intact, and falls back
/// to a hard break for a word too long to fit. Why truncate rather than drop:
/// silently discarding overflow is how labels disappear, and a UI that hides
/// content is worse than one that clips it.
///
/// WHY the line count is clamped to the array: the return type is a fixed
/// `[usize; 3]`, so a caller asking for more lines than that cannot be given
/// them, and writing past the array would be worse than returning fewer.
pub fn wrap(text: &[u8], scale: usize, max_width: usize, max_lines: usize) -> ([usize; 3], usize) {
    let mut breaks = [0usize; 3];
    let budget = max_lines.min(breaks.len());
    let mut n = 0usize;
    if budget == 0 || max_width == 0 || scale == 0 {
        return (breaks, 0);
    }
    let mut start = 0usize;
    while start < text.len() && n < budget {
        // Widest run from `start` that fits, in bytes.
        //
        // WHY the walk is a character and not a byte: a break that lands inside a
        // multi-byte character hands the painter half a character, and the face
        // refuses a run it cannot decode, so the line is painted by the bitmap
        // face as the two halves of the character. The break has to land on a
        // character boundary.
        //
        // WHY the width of a character is still the sum of its bytes' advances:
        // that is the pen sum [`measure`] counts, and a line measured by any
        // other rule than the one the layout asks for is a line the layout
        // mis-fitted.
        let mut end = start;
        let mut w = 0usize;
        match core::str::from_utf8(text) {
            Ok(s) => {
                for (i, ch) in s.char_indices() {
                    if i < start {
                        continue;
                    }
                    let mut a = 0usize;
                    for &b in &text[i..i + ch.len_utf8()] {
                        a += advance(b, scale);
                    }
                    if i > start && w + a > max_width {
                        break;
                    }
                    w += a;
                    end = i + ch.len_utf8();
                }
            }
            Err(_) => {
                while end < text.len() {
                    let a = advance(text[end], scale);
                    if end > start && w + a > max_width {
                        break;
                    }
                    w += a;
                    end += 1;
                }
            }
        }
        // Prefer the last space inside the run so the word stays whole.
        let mut cut = end;
        if end < text.len() {
            let mut found = None;
            for i in (start..end).rev() {
                if text[i] == b' ' {
                    found = Some(i);
                    break;
                }
            }
            if let Some(i) = found {
                if i > start {
                    cut = i;
                }
            }
        }
        breaks[n] = cut - start;
        n += 1;
        start = cut;
        // Skip the separator consumed by the break.
        if start < text.len() && text[start] == b' ' {
            start += 1;
        }
    }
    (breaks, n)
}

/// Truncates `text` to `max_width`, appending an ellipsis when it had to cut.
///
/// WHY an ellipsis and not a hard cut: a clipped word reads as a rendering fault,
/// whereas an ellipsis reads as intentional.
///
/// WHY it reserves room for the ellipsis before choosing the prefix: a string
/// truncated to the full width and then given an ellipsis is wider than the
/// space it was fitted to, which is how a label ends up one ellipsis past the
/// edge of its card. Returns nothing when even `...` will not fit.
pub fn ellipsize(text: &[u8], scale: usize, max_width: usize) -> ([u8; 96], usize) {
    let mut out = [0u8; 96];
    if scale == 0 || max_width == 0 {
        return (out, 0);
    }
    if measure(text, scale) <= max_width {
        let n = char_boundary_at_or_below(text, text.len().min(96));
        out[..n].copy_from_slice(&text[..n]);
        return (out, n);
    }
    let dots = measure(b"...", scale);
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
    // the prefix this returns is measured by [`measure`], and a prefix measured
    // by any other rule than the one the layout asks for is a prefix the
    // layout mis-fitted.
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
                    a += advance(b, scale);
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
                let a = advance(c, scale);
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

/// The largest prefix of `text` that is at most `limit` bytes long and ends on a
/// character boundary.
///
/// WHY a character boundary and not the byte `limit`: a prefix that stops inside
/// a multi-byte character is a run the outline face refuses, and the label is
/// then painted by the byte face as the two halves of the character.
///
/// WHY a run that is not text keeps its byte count: the byte face is what paints
/// a run it cannot decode, so a boundary there would be a cut the painter never
/// asked for.
pub(crate) fn char_boundary_at_or_below(text: &[u8], limit: usize) -> usize {
    match core::str::from_utf8(text) {
        Ok(s) => {
            let mut last = 0usize;
            for (i, ch) in s.char_indices() {
                let end = i + ch.len_utf8();
                if end > limit {
                    break;
                }
                last = end;
            }
            last
        }
        Err(_) => limit,
    }
}

/// Whether a byte has ink in this face.
pub fn is_printable(c: u8) -> bool {
    (32..=126).contains(&c)
}

/// A label placed once for a frame.
///
/// WHY this exists: the per-pixel painter is called once for every pixel of the
/// surface, and the old helpers re-placed the whole run for every one of them.
/// Placing a run costs a glyph lookup per character, so a screen with ten
/// labels was doing ten million glyph lookups per frame. A [`Label`] is placed
/// once, when the frame is planned, and then answers "do you ink this pixel?"
/// for the rest of the frame.
///
/// WHY the outline face is preferred at scale 2 and above: the bitmap face is
/// the fallback for the smallest step, and the platform's own screens draw
/// their body copy with the outline face, so a label drawn here has to be the
/// same letterforms or it reads as a different app.
#[derive(Clone, Copy)]
pub struct Label {
    x: usize,
    top: usize,
    w: usize,
    h: usize,
    scale: usize,
    len: usize,
    ink: u32,
    bytes: [u8; LABEL_CAP],
    outline: Option<crate::outline_text::OutlineRun>,
    /// The text-size rung this run was placed at, and the one [`Label::pixel`] rasterises
    /// it at.
    ///
    /// WHY it is stored rather than re-read: a label is placed once when a frame is
    /// planned and then asked about every pixel, so the rung has to travel with the run.
    /// A `pixel` that re-read the published cell could answer a frame that started at one
    /// rung and ended at another, which is the disagreement between the ink and the plate
    /// this whole ladder exists to refuse.
    level: u8,
}

/// The longest run a [`Label`] can hold.
pub const LABEL_CAP: usize = 64;

impl Label {
    /// A label that never inks anything.
    pub const EMPTY: Label = Label {
        x: 0,
        top: 0,
        w: 0,
        h: 0,
        scale: 1,
        len: 0,
        ink: 0,
        bytes: [0; LABEL_CAP],
        outline: None,
        level: crate::scale::PLATFORM_LEVEL,
    };

    /// Places `text` at the rung this shell was authored with, so a label built here draws
    /// the pixels it drew before the shell read the person's text size.
    pub fn at(x: usize, y: usize, scale: usize, text: &[u8], ink: u32) -> Label {
        Label::at_level(x, y, scale, text, ink, crate::scale::PLATFORM_LEVEL)
    }

    /// Places `text`, whose line box starts at (`x`, `y`), at the text-size rung `level`.
    ///
    /// WHY the rung is an argument and not a read of the published cell: the same reason
    /// [`Label`] is placed once per frame at all. A screen resolves the rung it draws at,
    /// derives its plates from it, and hands that one answer to every run it places, so
    /// the box a label was fitted to and the ink inside it are solved from one number.
    ///
    /// WHY [`Label::at`] delegates here: at [`crate::scale::PLATFORM_LEVEL`] every face
    /// below is the ladder's own arithmetic -- the em, the ascent and the fallback box are
    /// the numbers this function replaced, byte for byte -- so opting a screen in cannot
    /// move a pixel for the reader who asked for nothing.
    pub fn at_level(
        x: usize,
        y: usize,
        scale: usize,
        text: &[u8],
        ink: u32,
        level: u8,
    ) -> Label {
        let mut bytes = [0u8; LABEL_CAP];
        let len = text.len().min(LABEL_CAP);
        bytes[..len].copy_from_slice(&text[..len]);
        let run = &bytes[..len];
        let em = crate::scale::em_at(scale, level);
        let (ascent, _descent) = interos_std::design::typeface::line_metrics(em);
        let baseline = (y + crate::scale::ascent_at(scale, level)).max(ascent as usize);
        let outline = if em > 0 {
            crate::outline_text::OutlineRun::place(x, baseline, em, run)
        } else {
            None
        };
        // WHY the fallback box is the rung's line box, widened to the cell: `pixel`
        // below hands a scale-one run to the rasteriser, which puts its baseline at
        // `y + ascent` and accumulates whole-pixel coverage (0..=255, no subpixel
        // sampling) down to `y + ascent + descent`. A box of `GLYPH_H * scale` = 24 rows
        // at rung one ends ON that baseline, so the clip discarded every row at or below
        // it: the whole descender of g/j/p/q/y, and the last coverage row of a/c/o
        // (measured in target/verify/desc_probe). The `max` keeps the bitmap cell's 48
        // rows where the outline face declines a run, so only rung one changes.
        let (bx, by, bw, bh) = outline
            .map(|r| r.bounds())
            .unwrap_or((
                x,
                y,
                crate::scale::measure_at(run, scale, level),
                crate::scale::rows_at(scale, level).max(line_height(scale)),
            ));
        Label {
            x: bx,
            top: by,
            w: bw,
            h: bh,
            scale,
            len,
            ink,
            bytes,
            outline,
            level,
        }
    }

    /// The label's width in pixels.
    pub fn width(&self) -> usize {
        self.w
    }

    /// The exact box this label claims in surface coordinates.
    ///
    /// WHY this is public: [`Label::pixel`] clips to it, so it is the only set of
    /// rows a label can ever ink -- and a band that repaints fewer rows than this
    /// leaves the label's own rows unpainted. `pixel` answers the ink, so nothing
    /// outside this rectangle can ever appear, which makes it the number a dirty
    /// band has to be checked against.
    pub const fn rect(&self) -> Rect {
        Rect::new(self.x, self.top, self.w, self.h)
    }

    /// The colour of (`px`, `py`) if this label inks it, blended over `bg`.
    pub fn pixel(&self, px: usize, py: usize, bg: u32) -> Option<u32> {
        if self.len == 0 {
            return None;
        }
        if px < self.x || px >= self.x + self.w || py < self.top || py >= self.top + self.h {
            return None;
        }
        if let Some(ref outline) = self.outline {
            return outline.pixel(px, py, self.ink, bg);
        }
        if self.level == crate::scale::PLATFORM_LEVEL {
            return font::test_text_aa(
                px,
                py,
                self.x,
                self.top,
                self.scale,
                &self.bytes[..self.len],
                self.ink,
                bg,
                false,
            );
        }
        // The bitmap face, at the cap this rung's ladder answers for. WHY not
        // `font::test_text_aa_user`: that face reads the published cell, and the cell
        // holds the rung the person *asked* for, not the one this shell's clamp carried --
        // the same distinction [`crate::scale::draw_level`] exists to keep.
        interos_std::design::monochrome::text_px(
            px,
            py,
            self.x,
            self.top,
            crate::scale::cap_at(self.scale, self.level),
            &self.bytes[..self.len],
            self.ink,
            bg,
            false,
        )
    }
}

/// Maps a byte to its glyph index, or `None` when it has no glyph.
pub fn glyph_index(c: u8) -> Option<usize> {
    if is_printable(c) {
        Some((c - 32) as usize)
    } else {
        None
    }
}

/// Rasterises one device pixel of a run of text, returning `color` where the
/// glyph has ink and `None` where it does not.
///
/// THIS is what `main.rs`'s `test_text` must call. The version it replaces
/// derived the glyph from `(x - x0) / char_w`, which is only correct when every
/// character is the same width; with proportional advances the pen has to be
/// walked, and this walks it with the same [`advance`] the metrics use.
///
/// The argument order and meaning are identical to the function it replaces, so
/// no call site changes: `x0, y0` is the top-left of the first glyph cell, and
/// the run advances left to right by each glyph's own advance.
#[inline(always)]
pub fn rasterize_pixel(
    x: usize,
    y: usize,
    x0: usize,
    y0: usize,
    scale: usize,
    text: &[u8],
    color: u32,
) -> Option<u32> {
    match font::run_pixel(x, y, x0, y0, scale, text, false) {
        Some(_) => Some(color),
        None => None,
    }
}

/// [`rasterize_pixel`] in the bold weight.
///
/// Not used by the shell yet: it is here so a screen that wants a heavier label
/// can have one without a second rasteriser, and so the bold data in
/// [`font::FONT_BOLD`] is reachable rather than dead weight in the binary.
#[inline(always)]
pub fn rasterize_pixel_bold(
    x: usize,
    y: usize,
    x0: usize,
    y0: usize,
    scale: usize,
    text: &[u8],
    color: u32,
) -> Option<u32> {
    match font::run_pixel(x, y, x0, y0, scale, text, true) {
        Some(_) => Some(color),
        None => None,
    }
}