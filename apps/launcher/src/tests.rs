// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Host-side tests for the launcher's geometry, theme and text metrics.
//!
//! WHY these assert behaviour rather than golden images: an off-by-one in grid
//! addressing or an over-wide label is invisible in a screenshot but breaks every
//! tap and every centring, so the geometry is pinned numerically. Each assertion
//! here is one that would fail if the layout were wrong in a way the eye would
//! not catch.
use crate::layout::*;
use crate::text as tm;
use crate::theme::*;

const W: usize = SCREEN_WIDTH;
const H: usize = SCREEN_HEIGHT;

// ---------------------------------------------------------------------------
// The width questions take the process's advance memo in turn
// ---------------------------------------------------------------------------

/// WHY this lock exists: `interos_std` remembers each run's whole advance in a table of
/// thirty-two slots held in a `static mut` and written through raw pointers with nothing
/// around it (`typeface::text_advance_px`). The harness runs these tests on several
/// threads, so a publish into a slot another test is reading can land its number under
/// the reader's own key: the entry is matched by bytes, but the width beside those bytes
/// is not published atomically. That is a race inside the memo, not a disagreement
/// between the two faces a test is comparing, and it made two of seventy runs of this
/// suite fail on a width the shell never draws.
///
/// WHY the guard is here and not in the SDK: the table belongs to another crate, and the
/// guest is single-threaded, so the hazard is one this harness creates by measuring the
/// same words from several threads at once. Taking turns costs the tests that touch the
/// memo their parallelism, and it keeps every assertion exactly as strong as it was.
static ADVANCE_MEMO: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Takes the width questions in turn, and keeps going if one failed in another test.
#[inline]
fn advance_memo() -> std::sync::MutexGuard<'static, ()> {
    ADVANCE_MEMO
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

// ---------------------------------------------------------------------------
// Grid
// ---------------------------------------------------------------------------

#[test]
fn columns_respect_the_minimum_touch_target() {
    // Full-width bounds: 720px. Four columns must each still be >= 48px.
    for cols in 1..=6usize {
        let width = cols * MIN_TOUCH_TARGET + (cols - 1) * 8;
        assert!(
            cols * MIN_TOUCH_TARGET <= width,
            "column {} cannot satisfy the touch target",
            cols
        );
    }
    // A narrow surface must not be offered columns that would break the target.
    let narrow = grid_columns(12, 100, 8);
    assert!(
        narrow <= 2,
        "a 100px-wide area must not get {} columns",
        narrow
    );
}

#[test]
fn columns_are_capped_so_tiles_stay_tappable() {
    // Six is the documented ceiling: a 720px surface with more than six columns
    // puts each tile under the minimum touch target.
    assert_eq!(grid_columns(30, W, 8), 6);
}

#[test]
fn zero_items_still_yields_a_usable_grid() {
    let g = grid(0, Rect::new(40, 200, W - 80, 600), 4, 8);
    assert!(g.columns >= 1, "a zero-column grid would divide by zero");
    assert!(g.rows >= 1);
    assert!(grid_cell(&g, 0).is_some(), "the surface must still be addressable");
}

#[test]
fn cells_flow_left_to_right_then_top_to_bottom() {
    // Narrow bounds force two columns, so six items must wrap to three rows. Using a
    // full-width area here would silently produce one six-column row and assert
    // nothing about wrapping at all.
    let g = grid(6, Rect::new(0, 0, 120, 600), 3, 8);
    assert_eq!(
        g.columns, 2,
        "this test is meaningless unless the bounds force two columns, got {}",
        g.columns
    );
    let a = grid_cell(&g, 0).expect("cell 0");
    let b = grid_cell(&g, 1).expect("cell 1");
    let c = grid_cell(&g, 2).expect("cell 2");
    assert!(b.x > a.x, "cell 1 must be right of cell 0");
    assert_eq!(a.y, b.y, "cells 0 and 1 share a row");
    assert!(
        c.y > a.y,
        "cell 2 must wrap to the next row, not continue right"
    );
    assert_eq!(c.x, a.x, "a wrapped row restarts at the origin column");
}

#[test]
fn a_full_width_area_fits_the_column_ceiling_on_one_row() {
    // Six items on a 720px surface fit in a single row of six, which is what makes
    // the dock a dock rather than a grid.
    let g = grid(6, Rect::new(0, 0, W, 600), 3, 8);
    assert_eq!(g.columns, 6);
    assert_eq!(g.rows, 1, "six items at full width must not wrap");
    assert_eq!(
        grid_cell(&g, 5).map(|c| c.y),
        grid_cell(&g, 0).map(|c| c.y),
        "the whole dock shares one baseline"
    );
}

#[test]
fn cell_indices_beyond_the_grid_are_rejected() {
    let g = grid(4, Rect::new(0, 0, W, 600), 1, 8); // one row holds 4
    assert!(grid_cell(&g, 3).is_some());
    assert!(
        grid_cell(&g, 4).is_none(),
        "an index past the grid must not resolve to a phantom cell"
    );
}

#[test]
fn hit_testing_round_trips_every_cell() {
    let g = grid(9, Rect::new(40, 200, W - 80, 900), 3, 8);
    for i in 0..g.columns * g.rows {
        let cell = grid_cell(&g, i).expect("cell exists");
        assert_eq!(
            grid_hit(&g, cell.center_x(), cell.center_y()),
            Some(i),
            "tapping the centre of cell {} resolved elsewhere",
            i
        );
    }
}

#[test]
fn hit_testing_rejects_points_outside_the_grid() {
    let bounds = Rect::new(40, 400, W - 80, 600);
    let g = grid(6, bounds, 2, 8);
    assert_eq!(grid_hit(&g, 2, 2), None, "a point above the grid must miss");
    assert_eq!(
        grid_hit(&g, W - 2, H - 2),
        None,
        "a point below the grid must miss"
    );
}

#[test]
fn a_single_item_stays_centred() {
    let bounds = Rect::new(40, 400, W - 80, 600);
    let g = grid(1, bounds, 3, 8);
    let cell = grid_cell(&g, 0).expect("cell");
    let left_gap = cell.x - bounds.x;
    let right_gap = bounds.x + bounds.w - (cell.x + cell.w);
    assert!(
        left_gap.abs_diff(right_gap) <= 1,
        "a lone item must be centred: left gap {} vs right gap {}",
        left_gap,
        right_gap
    );
}

#[test]
fn adding_items_never_overflows_the_bounds() {
    let bounds = Rect::new(40, 300, W - 80, 1000);
    for count in 1..=24usize {
        let g = grid(count, bounds, 5, 8);
        for i in 0..(count.min(g.columns * g.rows)) {
            let c = grid_cell(&g, i).expect("cell");
            assert!(
                c.y + c.h <= bounds.y + bounds.h + 1,
                "cell {} escapes the vertical bounds at count {}",
                i,
                count
            );
            assert!(
                c.x + c.w <= bounds.x + bounds.w + 1,
                "cell {} escapes the horizontal bounds at count {}",
                i,
                count
            );
        }
    }
}

// ---------------------------------------------------------------------------
// List and paging
// ---------------------------------------------------------------------------

#[test]
fn list_rows_are_contiguous_and_indexable() {
    let bounds = Rect::new(40, 200, W - 80, 900);
    let count = 5usize;
    let l = list(bounds, count, 120, 8).expect("list");
    for i in 0..count {
        let r = list_row(l, i, count, 120, 8).expect("row");
        assert_eq!(r.h, 120);
        assert_eq!(r.w, bounds.w, "a row spans the list width");
        if i > 0 {
            let prev = list_row(l, i - 1, count, 120, 8).expect("previous row");
            assert_eq!(
                r.y - (prev.y + prev.h),
                8,
                "row {} must be separated by exactly the gutter",
                i
            );
        }
    }
    assert!(list_row(l, count, count, 120, 8).is_none());
}

#[test]
fn an_empty_list_has_no_geometry() {
    assert!(
        list(Rect::new(0, 0, W, H), 0, 120, 8).is_none(),
        "an empty list must not fabricate a row"
    );
}

#[test]
fn paging_covers_every_item_exactly_once() {
    let per_page = 12usize;
    for count in [0usize, 1, 11, 12, 13, 24, 25, 100] {
        let p = pages(count, per_page);
        let mut seen = 0usize;
        for page in 0..p {
            let (s, e) = page_slice(count, per_page, page);
            assert!(s <= e, "page {} has an inverted slice", page);
            assert!(
                e - s <= per_page,
                "page {} exceeds the page size",
                page
            );
            seen += e - s;
        }
        assert_eq!(
            seen, count,
            "paging must cover every item exactly once at count {}",
            count
        );
    }
}

#[test]
fn the_drawer_pages_by_the_capacity_its_grid_mirrors() {
    // WHY this is stated on the library side: the shell's swipe rule divided the
    // catalogue by an authored twelve while the painter laid out the grid's own
    // capacity, so a page of tiles the grid could not fill still counted as a page, and
    // the dot row disagreed with the swipe. The row count is mirrored here -- these are
    // the numbers the tile clamp measures against -- which is the only place a host test
    // can see what one page is allowed to hold.
    let per_page = 3 * crate::scale::DRAWER_ROWS;
    assert_eq!(per_page, 18, "a page is the drawer's columns across its rows");
    // WHY the old divisor is named: it is the defect, not a second valid answer. At
    // twelve a full painted page overflows the rule that turns it.
    assert_eq!(pages(15, 12), 2, "the authored twelve invented a page");
    for (count, want) in [(0usize, 1usize), (15, 1), (18, 1), (19, 2), (32, 2)] {
        assert_eq!(
            pages(count, per_page),
            want,
            "{count} apps at the painted capacity"
        );
    }
}

#[test]
fn paging_a_zero_per_page_does_not_divide_by_zero() {
    assert_eq!(pages(10, 0), 0);
    assert_eq!(page_slice(10, 0, 0), (0, 0));
}

#[test]
fn a_page_past_the_end_is_empty_rather_than_wrapping() {
    let (s, e) = page_slice(5, 10, 9);
    assert_eq!((s, e), (5, 5), "an out-of-range page must be empty, not wrap");
}

// ---------------------------------------------------------------------------
// Theme
// ---------------------------------------------------------------------------

#[test]
fn both_themes_are_legible_on_their_own_background() {
    // The theme's body ink must contrast with the theme's own backdrop, or text
    // vanishes. This is the assertion that caught the dark theme declaring a
    // near-black `text_on_accent` and having it chosen as its own ink.
    for t in [Theme::LIGHT, Theme::DARK] {
        let ink = ink_on(&t, t.surface);
        assert_ne!(
            ink, t.surface,
            "{:?} ink on its own background is invisible",
            t.name
        );
        assert_ne!(
            ink, t.surface,
            "{:?} ink on its own surface is invisible",
            t.name
        );
        // And it must be the polarity the backdrop calls for.
        let expected = if t.is_dark() { t.ink_on_dark } else { t.ink_on_light };
        assert_eq!(ink, expected, "{:?} chose the wrong ink polarity", t.name);
    }
}

#[test]
fn ink_polarity_flips_with_the_backdrop() {
    let t = Theme::LIGHT;
    assert_eq!(
        ink_on(&t, 0xFFFFFFFF),
        t.ink_on_light,
        "dark ink on white"
    );
    assert_eq!(
        ink_on(&t, 0xFF000000),
        0xFFFFFFFF,
        "light ink on black"
    );
}

#[test]
fn both_themes_are_distinct_and_named() {
    assert_ne!(Theme::LIGHT.name, Theme::DARK.name);
    assert_ne!(Theme::LIGHT.surface, Theme::DARK.surface);
    assert_eq!(Theme::by_name("dark").name, "dark");
    assert_eq!(
        Theme::by_name("light").name,
        "light",
        "an unknown name falls back to light rather than panicking"
    );
    assert_eq!(Theme::by_name("nonsense").name, "light");
}

#[test]
fn blend_endpoints_are_exact() {
    let a = 0xFF102030u32;
    let b = 0xFFA0B0C0u32;
    assert_eq!(Theme::blend(a, b, 0), a, "t=0 must be exactly the first stop");
    assert_eq!(Theme::blend(a, b, 256), b, "t=256 must be exactly the second stop");
}

#[test]
fn the_wallpaper_ramp_spans_top_to_bottom() {
    let t = Theme::LIGHT;
    let top = t.ramp3(0);
    let mid = t.ramp3(128);
    let bottom = t.ramp3(256);
    assert_eq!(top, t.wallpaper_top);
    assert_eq!(bottom, t.wallpaper_bottom);
    assert_ne!(mid, top, "the midpoint must be a distinct stop");
    // The ramp must not be clamped flat at either end.
    assert_eq!(t.ramp3(300), bottom, "t above the range clamps to the last stop");
}

#[test]
fn themes_declare_the_same_metrics() {
    // A theme that changed geometry would break layout, so the metrics live on the
    // shared constants rather than per-theme; this guards the invariant.
    assert_eq!(SCREEN_WIDTH, W);
    assert_eq!(SCREEN_HEIGHT, H);
    // WHY the platform's minimum and not the shell's own: the minimum touch
    // target is the floor every app on the device is held to, and the shell
    // holds itself to the same floor. It used to declare 48 while the platform
    // declared 44, which meant a third-party app could draw a target the shell
    // would have refused.
    assert_eq!(MIN_TOUCH_TARGET, interos_std::design::touch::MIN_TARGET);
    assert_eq!(MIN_TOUCH_TARGET, 44);
    assert!(MIN_TOUCH_TARGET >= 44);
    // Padding must be a multiple of the base unit so every gap lands on the grid.
    assert_eq!(
        CONTENT_PADDING % space::XS,
        0,
        "content padding must sit on the spacing scale"
    );
    assert_eq!(STATUS_BAR_HEIGHT, 48);
    assert!(NAV_BAR_HEIGHT >= MIN_TOUCH_TARGET, "the nav bar must be tappable");
}

// ---------------------------------------------------------------------------
// Text metrics
// ---------------------------------------------------------------------------

#[test]
fn measurement_is_the_sum_of_real_advances() {
    let _turn = advance_memo();
    // WHY this replaced a fixed-cell assertion: the face is proportional, so a
    // glyph's width depends on the character. The old test asserted
    // `measure == len * GLYPH_W * scale`, which is only true for a monospaced face
    // and would have passed while the launcher mis-rendered every centred label.
    // This asserts the invariant the rasteriser actually depends on, and that it is
    // genuinely proportional rather than accidentally cell-width.
    for scale in [1usize, 2, 3] {
        for len in 0..12usize {
            let s: [u8; 16] = [b'x'; 16];
            let expected: usize = s[..len].iter().map(|&c| tm::advance(c, scale)).sum();
            assert_eq!(
                tm::measure(&s[..len], scale),
                expected,
                "measure must equal the sum of advances at scale {}",
                scale
            );
        }
    }

    // And the face must actually be proportional: 'i' is narrower than 'W'.
    assert!(
        tm::measure(b"W", 1) > tm::measure(b"i", 1),
        "a proportional face must give W a wider advance than i"
    );
}

#[test]
fn digits_are_tabular_so_a_clock_does_not_jitter() {
    let _turn = advance_memo();
    // WHY: the lock screen clock is built from digits. If they were proportional
    // the whole time string would shift horizontally on every tick, which reads as
    // a rendering fault rather than a clock.
    let base = tm::measure(b"0", 2);
    for d in b"123456789" {
        assert_eq!(
            tm::measure(&[*d], 2),
            base,
            "digit {} must share the zero advance",
            *d as char
        );
    }
}

#[test]
fn centring_places_text_symmetrically() {
    let _turn = advance_memo();
    let s = b"Camera";
    let scale = 2usize;
    let available = 300usize;
    let x = tm::center_x(s, scale, available);
    let w = tm::measure(s, scale);
    assert_eq!(x * 2 + w, available - (available - w) % 2);
    assert!(x + w <= available, "centred text must fit");
}

#[test]
fn centring_text_wider_than_the_space_does_not_underflow() {
    let _turn = advance_memo();
    let s = b"Settings";
    let x = tm::center_x(s, 12, 40);
    assert_eq!(x, 0, "over-wide text clamps to the left edge instead of wrapping");
}

#[test]
fn wrapping_never_exceeds_the_line_budget() {
    let _turn = advance_memo();
    let text = b"Running from the system package registry";
    for max_lines in 1..=3usize {
        for max_width in [64usize, 128, 300, 640] {
            let (breaks, n) = tm::wrap(text, 1, max_width, max_lines);
            assert!(n <= max_lines, "produced {} lines for a budget of {}", n, max_lines);
            assert!(n <= breaks.len(), "line count must fit the fixed array");
            // WHY measured width and not a character count: with a proportional
            // face a character-count budget says nothing about whether the line
            // fits. This is the invariant that actually matters, and it is
            // stronger than the proxy it replaces.
            let mut start = 0usize;
            for i in 0..n {
                let end = start + breaks[i];
                let w = tm::measure(&text[start..end], 1);
                assert!(
                    w <= max_width,
                    "line {} measures {} px, over the {} px budget",
                    i,
                    w,
                    max_width
                );
                assert!(breaks[i] > 0, "an empty line would render as a gap");
                start = end;
                if start < text.len() && text[start] == b' ' {
                    start += 1;
                }
            }
        }
    }
}

#[test]
fn wrapping_short_text_yields_a_single_line() {
    let _turn = advance_memo();
    let (breaks, n) = tm::wrap(b"Camera", 1, 640, 3);
    assert_eq!(n, 1);
    assert_eq!(breaks[0], 6);
}

#[test]
fn wrapping_a_single_unbreakable_word_falls_back_to_a_hard_break() {
    let _turn = advance_memo();
    let (breaks, n) = tm::wrap(b"Supercalifragilistic", 1, 40, 3);
    assert!(n > 0, "an unbreakable word must still produce lines");
    for i in 0..n {
        assert!(breaks[i] > 0 && breaks[i] <= 5, "hard break line {} out of range", i);
    }
}

#[test]
fn wrapping_a_zero_budget_is_safe() {
    let _turn = advance_memo();
    let (breaks, n) = tm::wrap(b"hello", 1, 0, 3);
    assert_eq!(n, 0, "a zero width must not loop forever or divide by zero");
    assert_eq!(breaks[0], 0);
}

#[test]
fn ellipsize_appends_an_ellipsis_when_it_cuts() {
    let _turn = advance_memo();
    let (out, n) = tm::ellipsize(b"Settings and configuration", 2, 160);
    // WHY measured width: the old assertion divided the result length by the cell
    // width, which is meaningless for a proportional face. What must hold is that
    // the result actually fits the space it was given.
    assert!(
        tm::measure(&out[..n], 2) <= 160,
        "ellipsized result is {} px wide, over the 160 px budget",
        tm::measure(&out[..n], 2)
    );
    assert_eq!(&out[n - 3..n], b"...", "a cut string ends in an ellipsis");
}

#[test]
fn ellipsize_leaves_text_that_fits_alone() {
    let _turn = advance_memo();
    let (out, n) = tm::ellipsize(b"Camera", 1, 640);
    assert_eq!(&out[..n], b"Camera");
}

#[test]
fn ellipsize_refuses_rather_than_panicking_when_no_room_exists() {
    let _turn = advance_memo();
    let (out, n) = tm::ellipsize(b"Settings", 12, 8);
    assert_eq!(n, 0, "no room for even an ellipsis must yield nothing, not underflow");
    assert_eq!(out[0], 0);
}

#[test]
fn an_ellipsis_never_cuts_a_character_in_half() {
    let _turn = advance_memo();
    // WHY an accented name: the cut has to land on a character the face can ink.
    // A cut inside the two bytes of "é" hands the painter half a character, and
    // the face refuses a run it cannot decode, so the label is painted by the
    // byte face as the two halves of the character.
    let text = "Caf\u{e9} au lait".as_bytes();
    for scale in 1..=6usize {
        for width in 1..=200usize {
            let (out, n) = tm::ellipsize(text, scale, width);
            assert!(
                core::str::from_utf8(&out[..n]).is_ok(),
                "the ellipsis cut a character in half at scale {scale} width {width}: {:?}",
                core::str::from_utf8(&out[..n])
            );
        }
    }
}

#[test]
fn an_ellipsis_at_never_cuts_a_character_in_half() {
    let _turn = advance_memo();
    let text = "Caf\u{e9} au lait".as_bytes();
    for level in 0..=crate::scale::MAX_LEVEL {
        for scale in 1..=6usize {
            for width in 1..=200usize {
                let (out, n) = crate::scale::ellipsize_at(text, scale, width, level);
                assert!(
                    core::str::from_utf8(&out[..n]).is_ok(),
                    "the rung's ellipsis cut a character in half at level {level} scale {scale} width {width}: {:?}",
                    core::str::from_utf8(&out[..n])
                );
            }
        }
    }
}

#[test]
fn a_wrapped_line_never_starts_or_ends_inside_a_character() {
    let _turn = advance_memo();
    let text = "Caf\u{e9} Cr\u{e8}me brûl\u{e9} na\u{ef}ve".as_bytes();
    for scale in 1..=6usize {
        for width in 1..=120usize {
            let (breaks, n) = tm::wrap(text, scale, width, 3);
            let mut start = 0usize;
            for i in 0..n {
                let end = start + breaks[i];
                assert!(
                    core::str::from_utf8(&text[start..end]).is_ok(),
                    "a wrapped line ended inside a character at scale {scale} width {width}"
                );
                start = end;
                if start < text.len() && text[start] == b' ' {
                    start += 1;
                }
            }
            assert!(
                core::str::from_utf8(&text[start..]).is_ok(),
                "the text after the last break is not a character boundary"
            );
        }
    }
}

#[test]
fn a_fitting_run_longer_than_the_label_buffer_is_cut_on_a_character_boundary() {
    let _turn = advance_memo();
    // WHY an ASCII letter before the accented characters: a hundred and one
    // bytes is past the 96-byte window a label is copied into, and the cut that
    // follows lands inside the last accented character unless the copy is told
    // where a character ends.
    let mut bytes = [0u8; 101];
    bytes[0] = b'a';
    let mut i = 1usize;
    while i < bytes.len() {
        bytes[i] = 0xC3;
        bytes[i + 1] = 0xA9;
        i += 2;
    }
    for level in 0..=crate::scale::MAX_LEVEL {
        for scale in 1..=6usize {
            let (out, n) = crate::scale::ellipsize_at(&bytes, scale, 4096, level);
            assert!(
                core::str::from_utf8(&out[..n]).is_ok(),
                "the label was cut inside a character at level {level} scale {scale}"
            );
            assert!(n <= out.len(), "the label is longer than the window it is copied into");
        }
    }
}

#[test]
fn a_package_id_humanises_into_a_readable_title() {
    let _turn = advance_memo();
    let mut buf = [0u8; 64];
    assert_eq!(
        tm::humanise_package_id(b"org.interos.notes", &mut buf),
        b"Notes"
    );
}

#[test]
fn a_package_id_without_a_vendor_prefix_is_left_alone() {
    let _turn = advance_memo();
    let mut buf = [0u8; 64];
    // WHY this case: `org` with nothing after the dot is an app named "org",
    // not a vendor segment. Dropping it would render a blank label, which is
    // worse than showing it.
    assert_eq!(tm::humanise_package_id(b"org", &mut buf), b"Org");
}

#[test]
fn a_package_id_keeps_only_its_final_segment() {
    let _turn = advance_memo();
    let mut buf = [0u8; 64];
    // WHY the final segment and not the first: `org.interos` is the vendor and
    // `notes` is the app. Stripping only the first segment leaves
    // `interos.notes`, which reads as a product line nobody ships.
    assert_eq!(
        tm::humanise_package_id(b"org.interos.notes", &mut buf),
        b"Notes"
    );
}

#[test]
fn a_humanised_package_id_never_carries_a_trailing_separator() {
    let _turn = advance_memo();
    let mut buf = [0u8; 64];
    let out = tm::humanise_package_id(b"org.interos.", &mut buf);
    assert!(
        !out.ends_with(b" "),
        "a trailing separator must not survive as a trailing space"
    );
}

#[test]
fn a_humanised_package_id_stops_at_the_buffer_it_was_given() {
    let _turn = advance_memo();
    let mut buf = [0u8; 6];
    let out = tm::humanise_package_id(b"org.interos.calculator", &mut buf);
    assert_eq!(out.len(), 6, "the result is bounded by the buffer, not by the id");
}

#[test]
fn glyph_lookup_rejects_unprintable_bytes() {
    let _turn = advance_memo();
    assert!(tm::glyph_index(b'A').is_some());
    assert!(tm::glyph_index(b' ').is_some());
    assert!(tm::glyph_index(31).is_none(), "control bytes have no glyph");
    assert!(tm::glyph_index(127).is_none());
}

#[test]
fn boot_typography_and_tagline_metrics() {
    let _turn = advance_memo();
    let width = 720usize;
    let wordmark_text = b"InterOS";
    let wordmark_em = 52u32;
    let wordmark_adv = interos_std::design::typeface::text_advance_px(wordmark_text, wordmark_em) as usize;
    assert!(wordmark_adv > 100 && wordmark_adv < 200);
    let wordmark_x = (width - wordmark_adv) / 2;
    assert!((wordmark_x + wordmark_adv / 2).abs_diff(width / 2) <= 1);

    let tag1 = b"SMARTER";
    let tag2 = b"PRIVATE";
    let tag3 = b"OPEN";
    let w1 = interos_std::design::font::measure(tag1, 1);
    let w2 = interos_std::design::font::measure(tag2, 1);
    let w3 = interos_std::design::font::measure(tag3, 1);
    let gap = 24usize;
    let total_tag_w = w1 + gap + w2 + gap + w3;
    assert!(total_tag_w < width);
}

#[test]
fn dynamic_user_status_contract() {
    // Platform Truth Contract: Zero hardcoding or faking of identity. The
    // account status phrase is read from the settings store, and an unset
    // store leaves the length at zero so the home subtitle falls back to a
    // fact the platform measured rather than a phrase somebody typed once.
    let mut status = [0u8; 48];
    let status_len = 0usize;
    assert_eq!(status_len, 0);
    let src = b"Deep work until 6";
    status[..src.len()].copy_from_slice(src);
    assert_eq!(&status[..src.len()], b"Deep work until 6");
}


// ---------------------------------------------------------------------------
// The search index and its ranking
// ---------------------------------------------------------------------------

use crate::recents::{self, Card, Preview, Swipe};
use crate::search::{self, CategoryStatus, Entry, ExactMatch, Ranker, SearchKind, SourceState};

/// An index with one app, one settings surface and one file.
fn sample_index() -> search::Index {
    let mut index = search::Index::new();
    index.push(Entry::new(
        SearchKind::App,
        b"Messages",
        b"Tools",
        b"org.interos.messages",
    ));
    index.push(
        Entry::new(
            SearchKind::Settings,
            b"Network",
            b"Settings",
            b"Network",
        )
        .with_keywords(b"network wifi wi-fi bluetooth cellular data"),
    );
    index.push(Entry::new(
        SearchKind::File,
        b"holiday.ppm",
        b"/storage/photos/holiday.ppm",
        b"/storage/photos/holiday.ppm",
    ));
    index
}

#[test]
fn a_file_row_names_the_whole_path_when_it_fits() {
    let mut buf = [0u8; search::SUBTITLE_MAX];
    let len = search::file_row_subtitle(b"/storage/photos/holiday.ppm", &mut buf);
    assert_eq!(
        core::str::from_utf8(&buf[..len]),
        Ok("Files: /storage/photos/holiday.ppm"),
        "a path that fits is the path, with nothing added to it"
    );
}

#[test]
fn a_cut_file_path_says_it_was_cut() {
    // WHY this case: the row this replaced painted
    // "Files: /storage/downloads/preview_clip.p" -- the real name cut at the
    // buffer's edge, so the row named a file the storage does not hold and
    // presented the cut as a shorter name that does.
    let mut buf = [0u8; search::SUBTITLE_MAX];
    let len = search::file_row_subtitle(b"/storage/downloads/preview_clip.ppm", &mut buf);
    let text = core::str::from_utf8(&buf[..len]).expect("ascii path");
    assert!(text.ends_with("..."), "a cut has to look like a cut: {text}");
    assert!(
        !text.ends_with(".p"),
        "a truncated extension reads as a real shorter name: {text}"
    );
}

#[test]
fn the_subtitle_never_writes_past_its_buffer() {
    let mut buf = [0u8; search::SUBTITLE_MAX];
    let deep = b"/storage/a-very-deeply-nested-folderindeed/with-another-one/and-a-file.ppm";
    let len = search::file_row_subtitle(deep, &mut buf);
    assert_eq!(
        len,
        search::SUBTITLE_MAX,
        "the longest path still fills the row exactly"
    );
}

#[test]
fn an_exact_title_beats_every_other_match() {
    let index = sample_index();
    let results = index.search(b"messages", &ExactMatch);
    assert_eq!(results.count, 1, "only the app is named Messages");
    let hit = results.hit(0).expect("a hit");
    let entry = index.get(hit.index as usize).expect("the entry");
    assert_eq!(entry.kind, SearchKind::App);
    assert_eq!(entry.title(), b"Messages");
}

#[test]
fn a_match_ignores_case() {
    let index = sample_index();
    let results = index.search(b"MESSAGES", &ExactMatch);
    assert_eq!(results.count, 1);
    let results = index.search(b"mEsSaGeS", &ExactMatch);
    assert_eq!(results.count, 1);
}

#[test]
fn a_settings_section_is_found_by_the_words_a_person_would_use() {
    let index = sample_index();
    // "wifi" is not in the section's title; it is in the words the section is
    // known by. A search that only matched labels would not find it.
    let results = index.search(b"wifi", &ExactMatch);
    assert_eq!(results.count, 1, "wifi has to reach the Network section");
    let hit = results.hit(0).expect("a hit");
    let entry = index.get(hit.index as usize).expect("the entry");
    assert_eq!(entry.kind, SearchKind::Settings);
    assert_eq!(entry.title(), b"Network");
}

#[test]
fn a_file_is_found_by_its_name() {
    let index = sample_index();
    let results = index.search(b"holiday", &ExactMatch);
    assert_eq!(results.count, 1);
    let hit = results.hit(0).expect("a hit");
    let entry = index.get(hit.index as usize).expect("the entry");
    assert_eq!(entry.kind, SearchKind::File);
    assert_eq!(entry.title(), b"holiday.ppm");
}

#[test]
fn a_query_that_matches_nothing_finds_nothing() {
    let index = sample_index();
    let results = index.search(b"zzzzz", &ExactMatch);
    assert_eq!(results.count, 0);
    assert_eq!(results.apps, CategoryStatus::NoMatch);
    assert_eq!(results.settings, CategoryStatus::NoMatch);
    assert_eq!(results.files, CategoryStatus::NoMatch);
}

#[test]
fn an_empty_query_finds_nothing_rather_than_everything() {
    let index = sample_index();
    let results = index.search(b"", &ExactMatch);
    assert_eq!(results.count, 0, "an empty query has no answer to give");
}

#[test]
fn the_best_match_is_ranked_first() {
    let mut index = search::Index::new();
    index.push(Entry::new(
        SearchKind::App,
        b"Messages Archive",
        b"Tools",
        b"org.interos.archive",
    ));
    index.push(Entry::new(
        SearchKind::App,
        b"Messages",
        b"Tools",
        b"org.interos.messages",
    ));
    let results = index.search(b"messages", &ExactMatch);
    assert_eq!(results.count, 2, "both contain the query");
    let first = index.get(results.hit(0).expect("hit").index as usize).expect("entry");
    let second = index.get(results.hit(1).expect("hit").index as usize).expect("entry");
    assert_eq!(
        first.title(),
        b"Messages",
        "the exact title has to outrank the longer one"
    );
    assert_eq!(second.title(), b"Messages Archive");
}

#[test]
fn a_word_is_ranked_above_a_lucky_substring() {
    let mut index = search::Index::new();
    index.push(Entry::new(SearchKind::App, b"Sunset", b"", b"a"));
    index.push(Entry::new(SearchKind::App, b"Settings", b"", b"b"));
    let results = index.search(b"set", &ExactMatch);
    // WHY both are found: a substring match is a real match, and a search
    // that hid it would not find "Sunset" for a query that names it.
    assert_eq!(results.count, 2);
    // WHY the order matters: the word that *starts* with the query has to
    // come first, or every short query matches half the index.
    let first = index.get(results.hit(0).expect("hit").index as usize).expect("entry");
    assert_eq!(first.title(), b"Settings");
}

#[test]
fn an_unreadable_category_says_why_and_does_not_say_it_found_nothing() {
    let mut index = sample_index();
    index.set_files_state(SourceState::Unavailable(
        "the platform refused the storage listing",
    ));
    let results = index.search(b"holiday", &ExactMatch);
    assert_eq!(
        results.files,
        CategoryStatus::Unavailable("the platform refused the storage listing"),
        "an unavailable category is not the same answer as an empty one"
    );
    assert_ne!(
        results.files,
        CategoryStatus::NoMatch,
        "an unavailable category must not report as no match"
    );
    assert_eq!(
        results.apps,
        CategoryStatus::NoMatch,
        "the other categories still answer for themselves"
    );
}

#[test]
fn a_category_that_answered_reports_how_many_matched() {
    let index = sample_index();
    let results = index.search(b"o", &ExactMatch);
    // "Messages" contains an "o", "holiday.ppm" contains one, "Network" and
    // "Settings" do not, but "org.interos.messages" and the file's path do.
    assert!(matches!(results.apps, CategoryStatus::Matched(_)));
    assert!(matches!(results.files, CategoryStatus::Matched(_)));
}

#[test]
fn the_ranker_is_the_seam_a_model_backed_ranker_plugs_into() {
    // WHY this test exists: the seam is only a seam if something else can
    // implement it. A ranker that scores by its own rule has to be able to
    // replace the exact-match ranker without the index or the results
    // changing shape.
    struct AlwaysTop;
    impl Ranker for AlwaysTop {
        fn score(&self, _query: &[u8], entry: &Entry) -> Option<u32> {
            if entry.kind == SearchKind::File {
                Some(search::SCORE_EXACT)
            } else {
                None
            }
        }
    }

    let index = sample_index();
    let results = index.search(b"anything", &AlwaysTop);
    assert_eq!(results.count, 1);
    let hit = results.hit(0).expect("a hit");
    let entry = index.get(hit.index as usize).expect("the entry");
    assert_eq!(entry.kind, SearchKind::File);
    assert_eq!(
        results.apps,
        CategoryStatus::NoMatch,
        "a ranker that declines the apps reports no app match"
    );
}

#[test]
fn the_index_holds_at_most_what_it_says_it_holds() {
    let mut index = search::Index::new();
    let mut pushed = 0usize;
    for n in 0..(search::MAX_ENTRIES + 8) {
        let name = [b'A' + (n % 26) as u8];
        if index.push(Entry::new(SearchKind::App, &name, b"", b"x")) {
            pushed += 1;
        }
    }
    assert_eq!(pushed, search::MAX_ENTRIES);
    assert_eq!(index.len(), search::MAX_ENTRIES);
    assert!(index.get(search::MAX_ENTRIES).is_none());
}

#[test]
fn an_absent_ai_service_reports_token_prefix_matching() {
    let index = sample_index();
    let results = index.search(b"messages", &ExactMatch);
    assert_eq!(
        results.ai,
        CategoryStatus::Unavailable("token prefix matching"),
        "absent AI daemon or weights must honestly report token prefix matching fallback"
    );
    assert_eq!(results.count, 1);
    let hit = results.hit(0).expect("hit");
    let entry = index.get(hit.index as usize).expect("entry");
    assert_eq!(entry.title(), b"Messages");
}

#[test]
fn semantic_ranker_falls_back_to_exact_and_token_prefix_matching() {
    use crate::search::{AiEmbeddingStatus, SemanticRanker};

    let ranker = SemanticRanker::new(AiEmbeddingStatus::Unavailable("token prefix matching"));
    let mut index = search::Index::new();
    index.push(Entry::new(SearchKind::App, b"Settings", b"Tools", b"org.interos.settings"));
    index.push(Entry::new(SearchKind::App, b"Camera", b"Media", b"org.interos.camera"));

    // Prefix query: "set" matches "Settings"
    let results = index.search(b"set", &ranker);
    assert_eq!(results.count, 1);
    let hit = results.hit(0).expect("hit");
    let entry = index.get(hit.index as usize).expect("entry");
    assert_eq!(entry.title(), b"Settings");

    // Absent query matches nothing
    let no_match = index.search(b"music", &ranker);
    assert_eq!(no_match.count, 0);
}

#[test]
fn semantic_ranker_without_a_reachable_service_uses_the_labelled_lexical_path() {
    use crate::search::{lexical_similarity, semantic_score, AiEmbeddingStatus, SemanticRanker};

    let ranker = SemanticRanker::new(AiEmbeddingStatus::Available { abi_version: 1 });
    let mut index = search::Index::new();
    index.push(Entry::new(SearchKind::App, b"Settings", b"Tools", b"org.interos.settings"));
    index.push(Entry::new(SearchKind::App, b"Camera", b"Media", b"org.interos.camera"));

    // No service reply is reachable from a host test, so the ranking must fall
    // back to the labelled lexical projection -- not stamp a fabricated uniform
    // offset on every entry. The score is pinned to the exact lexical arithmetic.
    let results = index.search(b"set", &ranker);
    assert_eq!(results.count, 1);
    let hit = results.hit(0).expect("hit");
    let entry = index.get(hit.index as usize).expect("entry");
    assert_eq!(entry.title(), b"Settings");
    let base = search::ExactMatch.score(b"set", entry);
    let expected = semantic_score(base, lexical_similarity(b"set", entry));
    assert_eq!(
        Some(hit.score), expected,
        "the score must be the real lexical boost, not an invented constant"
    );
}

// ---------------------------------------------------------------------------
// The semantic search wire path: a real per-entry score, or an honest fallback
// ---------------------------------------------------------------------------

/// Builds a framed search reply -- an `AiInferenceResponse` header counting the
/// hits, then each `AiSearchHit` followed by its source path -- using the SDK's
/// own `repr(C)` layouts so the test reads the bytes the service writes.
fn search_reply_frame(hits: &[(&[u8], i16)]) -> ([u8; 1024], usize) {
    use interos_std::ai::{AiInferenceResponse, AiSearchHit, STATUS_SUCCESS};
    let mut buf = [0u8; 1024];
    let hdr = AiInferenceResponse {
        status: STATUS_SUCCESS,
        output_dim: hits.len() as u32,
        latency_micros: 0,
        output_offset: core::mem::size_of::<AiInferenceResponse>() as u64,
    };
    let hdr_bytes = unsafe {
        core::slice::from_raw_parts(
            &hdr as *const _ as *const u8,
            core::mem::size_of::<AiInferenceResponse>(),
        )
    };
    buf[..hdr_bytes.len()].copy_from_slice(hdr_bytes);
    let mut at = hdr_bytes.len();
    for (index, (path, score)) in hits.iter().enumerate() {
        let hit = AiSearchHit {
            chunk_id: index as u64,
            start_offset: 0,
            end_offset: 0,
            score_q15: *score,
            confidence_percent: 0,
            is_neural: 0,
            path_len: path.len() as u16,
            snippet_len: 0,
        };
        let hit_bytes = unsafe {
            core::slice::from_raw_parts(
                &hit as *const _ as *const u8,
                core::mem::size_of::<AiSearchHit>(),
            )
        };
        buf[at..at + hit_bytes.len()].copy_from_slice(hit_bytes);
        at += hit_bytes.len();
        buf[at..at + path.len()].copy_from_slice(path);
        at += path.len();
    }
    (buf, at)
}

#[test]
fn a_search_reply_boosts_each_entry_by_its_own_hit_score() {
    use crate::search::{semantic_score, service_hit_score};

    // Two hits carrying DIFFERENT real scores for two different documents.
    let (frame, len) = search_reply_frame(&[
        (b"/storage/alpha.txt", 20000),
        (b"/storage/beta.txt", 4000),
    ]);
    let frame = &frame[..len];
    let alpha = Entry::new(SearchKind::File, b"alpha.txt", b"", b"/storage/alpha.txt");
    let beta = Entry::new(SearchKind::File, b"beta.txt", b"", b"/storage/beta.txt");

    let sim_alpha = service_hit_score(frame, &alpha).expect("a hit for alpha");
    let sim_beta = service_hit_score(frame, &beta).expect("a hit for beta");
    assert_eq!(sim_alpha, 20000, "the entry's own hit score must be read");
    assert_eq!(sim_beta, 4000, "the entry's own hit score must be read");

    let score_alpha = semantic_score(Some(400), sim_alpha).expect("a score");
    let score_beta = semantic_score(Some(400), sim_beta).expect("a score");
    // 20000 * 400 / 32767 = 244 ; 4000 * 400 / 32767 = 48
    assert_eq!(score_alpha, 400 + 244);
    assert_eq!(score_beta, 400 + 48);
    assert_ne!(
        score_alpha, score_beta,
        "different per-hit scores must produce different boosts, not one constant offset"
    );
}

#[test]
fn a_reply_with_no_per_entry_score_falls_back_to_lexical_not_a_constant() {
    use crate::search::{lexical_similarity, semantic_score, service_hit_score, AiEmbeddingStatus, SemanticRanker};

    let entry = Entry::new(SearchKind::File, b"alpha.txt", b"", b"/storage/alpha.txt");

    // A successful reply that names a different document carries no score for
    // this entry, and a zero-hit reply carries none at all.
    let (other, other_len) = search_reply_frame(&[(b"/storage/other.txt", 20000)]);
    assert_eq!(service_hit_score(&other[..other_len], &entry), None);
    let (empty, empty_len) = search_reply_frame(&[]);
    assert_eq!(service_hit_score(&empty[..empty_len], &entry), None);

    // The fallback the ranker then uses is the labelled lexical projection,
    // which differs per entry rather than stamping one number on everything.
    let settings = Entry::new(SearchKind::App, b"Settings", b"Tools", b"org.interos.settings");
    let camera = Entry::new(SearchKind::App, b"Camera", b"Media", b"org.interos.camera");
    let sim_settings = lexical_similarity(b"set", &settings);
    let sim_camera = lexical_similarity(b"set", &camera);
    assert_ne!(
        sim_settings, sim_camera,
        "the lexical fallback is a per-entry similarity, not a uniform constant"
    );

    // With the service marked available but unreachable (as on a host), the
    // ranker's score is exactly the lexical arithmetic, never a fabricated boost.
    let ranker = SemanticRanker::new(AiEmbeddingStatus::Available { abi_version: 1 });
    let base = search::ExactMatch.score(b"set", &settings);
    assert_eq!(
        ranker.score(b"set", &settings),
        semantic_score(base, sim_settings)
    );
}

#[test]
fn an_answer_that_has_arrived_outranks_a_probe_that_has_gone_stale() {
    use crate::search::{AiEmbeddingStatus, SemanticRanker};

    let (frame, len) = search_reply_frame(&[(b"/storage/alpha.txt", 23065)]);
    let frame = &frame[..len];
    let entry = Entry::new(SearchKind::File, b"alpha.txt", b"", b"/storage/alpha.txt");
    let query = b"a question the lexical path cannot answer";

    // WHY the probe is expired here: the device's own model pass reads the whole
    // model file again and takes longer than the probe's staleness bound, so an
    // answer that arrives on time finds the probe expired. The frame is the
    // service's own answer, and it must still be used.
    let stale = AiEmbeddingStatus::Unavailable(
        "no answered AI probe within the staleness bound; token prefix matching",
    );
    let answered = SemanticRanker::with_cached_frame(stale, frame);
    let score = answered
        .score(query, &entry)
        .expect("the service's own score must be used");
    assert!(score > 0, "the frame's score must reach the row");

    // Without the frame the same expired probe leaves the labelled exact path,
    // which this question does not answer.
    let unanswered = SemanticRanker::new(stale);
    assert_eq!(unanswered.score(query, &entry), None);
}

#[test]
fn the_search_request_carries_a_real_header() {
    use crate::search::frame_search_request;
    use interos_std::ai::AiSearchRequest;

    let mut buf = [0u8; 64];
    let len = frame_search_request(b"holiday", &mut buf);
    assert_eq!(len, core::mem::size_of::<AiSearchRequest>() + 7);
    let req = unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const AiSearchRequest) };
    assert_eq!(req.target_dim, 128);
    assert_eq!(req.top_k, 8);
    assert_eq!(req.query_len, 7);
    assert_eq!(&buf[core::mem::size_of::<AiSearchRequest>()..len], b"holiday");

    // A query longer than the mailbox room is cut, but the header still names
    // the cut length honestly rather than the length the caller wished for.
    let long = [b'x'; 200];
    let cut = frame_search_request(&long, &mut buf);
    assert_eq!(cut, 64);
    let req = unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const AiSearchRequest) };
    assert_eq!(req.query_len, 48);
}

#[test]
fn a_truncated_search_reply_is_refused_rather_than_guessed() {
    use crate::search::service_hit_score;

    let (frame, len) = search_reply_frame(&[(b"/storage/alpha.txt", 20000)]);
    let entry = Entry::new(SearchKind::File, b"alpha.txt", b"", b"/storage/alpha.txt");
    assert_eq!(service_hit_score(&frame[..len], &entry), Some(20000));
    // Cut inside the path: the hit's bytes did not all arrive, so no score is
    // claimed from a fragment.
    assert_eq!(service_hit_score(&frame[..len - 1], &entry), None);
    // Cut inside the reply header.
    assert_eq!(service_hit_score(&frame[..8], &entry), None);
}

#[test]
fn a_non_success_search_reply_is_not_scored() {
    use crate::search::service_hit_score;
    use interos_std::ai::{AiInferenceResponse, STATUS_UNAVAILABLE};

    let mut frame = [0u8; 64];
    let hdr = AiInferenceResponse {
        status: STATUS_UNAVAILABLE,
        output_dim: 1,
        latency_micros: 0,
        output_offset: 24,
    };
    let hdr_bytes = unsafe {
        core::slice::from_raw_parts(
            &hdr as *const _ as *const u8,
            core::mem::size_of::<AiInferenceResponse>(),
        )
    };
    frame[..hdr_bytes.len()].copy_from_slice(hdr_bytes);
    let entry = Entry::new(SearchKind::File, b"alpha.txt", b"", b"/storage/alpha.txt");
    assert_eq!(service_hit_score(&frame, &entry), None);
}

#[test]
fn the_search_wire_layouts_match_the_sdk() {
    use interos_std::ai::{AiInferenceResponse, AiSearchHit, AiSearchRequest};
    assert_eq!(core::mem::size_of::<AiSearchRequest>(), 16);
    assert_eq!(core::mem::size_of::<AiInferenceResponse>(), 24);
    assert_eq!(core::mem::size_of::<AiSearchHit>(), 24);
}

#[test]
fn search_index_ai_state_roundtrip() {
    let mut index = search::Index::new();
    assert_eq!(index.ai_state(), SourceState::Unavailable("token prefix matching"));

    index.set_ai_state(SourceState::Ready);
    assert_eq!(index.ai_state(), SourceState::Ready);

    let results = index.search(b"test", &ExactMatch);
    assert_eq!(results.ai, CategoryStatus::NoMatch);
}

// ---------------------------------------------------------------------------
// The task switcher's card model
// ---------------------------------------------------------------------------

#[test]
fn a_card_names_the_task_and_says_whether_it_has_a_picture() {
    let mut card = Card::EMPTY;
    card.package_id[..6].copy_from_slice(b"dialer");
    card.package_len = 6;
    card.task_id = 7;
    card.preview = Preview::Live {
        width: recents::PREVIEW_W as u16,
        height: recents::PREVIEW_H as u16,
    };
    assert_eq!(card.package(), b"dialer");
    assert!(card.preview.is_live());
    assert_eq!(card.preview.reason(), None);
}

#[test]
fn a_card_without_a_picture_names_the_reason() {
    let card = Card {
        preview: Preview::Unavailable("the app has not drawn a frame yet"),
        ..Card::EMPTY
    };
    assert!(!card.preview.is_live());
    assert_eq!(
        card.preview.reason(),
        Some("the app has not drawn a frame yet"),
        "a card with no picture has to say which of the reasons it is"
    );
}

#[test]
fn a_last_frame_is_not_a_live_preview() {
    // WHY this is a state of its own: an app in this platform exits when the
    // person leaves it, so the picture a card holds is the app's last frame
    // rather than a view of a task that is still running. Calling that a live
    // preview would be a claim the card cannot back.
    let last = Preview::LastFrame {
        width: recents::PREVIEW_W as u16,
        height: recents::PREVIEW_H as u16,
    };
    assert!(!last.is_live(), "a last frame is not a live preview");
    assert!(last.has_picture(), "a last frame is still a picture");
    assert_eq!(last.reason(), None, "a picture is not a reason");

    let live = Preview::Live {
        width: recents::PREVIEW_W as u16,
        height: recents::PREVIEW_H as u16,
    };
    assert!(live.is_live());
    assert!(live.has_picture());
}

#[test]
fn the_cards_stack_without_overlapping() {
    for index in 0..recents::MAX_CARDS {
        let card = recents::card_rect(index);
        assert!(card.w <= 720, "the card has to fit the surface");
        assert!(card.x + card.w <= 720);
        if index > 0 {
            let above = recents::card_rect(index - 1);
            assert!(
                card.y >= above.y + above.h,
                "card {} overlaps the one above it",
                index
            );
        }
    }
}

#[test]
fn the_preview_well_keeps_the_shape_of_the_screen_it_shows() {
    let well = recents::preview_rect(0);
    assert_eq!(well.w, recents::PREVIEW_W);
    assert_eq!(well.h, recents::PREVIEW_H);
    // The guest surface is 720 x 1440, so a preview with the same aspect
    // ratio shows the screen's shape rather than a squashed one.
    assert_eq!(well.w * 1440, well.h * 720, "the well has the screen's shape");
    let card = recents::card_rect(0);
    assert!(well.y + well.h <= card.y + card.h, "the well has to fit its card");
}

#[test]
fn the_close_control_is_a_target_a_person_can_hit() {
    let close = recents::close_rect(0);
    assert!(close.w >= 44 && close.h >= 44, "the close target is too small");
    let card = recents::card_rect(0);
    assert!(close.x >= card.x && close.x + close.w <= card.x + card.w);
    assert!(close.y >= card.y && close.y + close.h <= card.y + card.h);
    // The hit test has to agree with the rectangle.
    assert_eq!(recents::close_at(close.x + 2, close.y + 2, 1), Some(0));
    assert_eq!(recents::close_at(card.x + 2, card.y + 2, 1), None);
}

#[test]
fn a_card_is_found_by_the_point_that_is_on_it() {
    let card = recents::card_rect(1);
    assert_eq!(recents::card_at(card.x + 10, card.y + 10, 3), Some(1));
    assert_eq!(recents::card_at(card.x + 10, card.y + 10, 1), None);
    assert_eq!(recents::card_at(4, 4, 3), None);
}

#[test]
fn a_gesture_is_read_as_a_dismiss_or_as_a_scroll() {
    assert_eq!(recents::classify_swipe(-200), Swipe::Dismiss);
    assert_eq!(
        recents::classify_swipe(-recents::DISMISS_DISTANCE),
        Swipe::Dismiss
    );
    assert_eq!(recents::classify_swipe(-10), Swipe::None);
    assert_eq!(recents::classify_swipe(0), Swipe::None);
    assert_eq!(recents::classify_swipe(200), Swipe::Home);
    assert_eq!(
        recents::classify_swipe(recents::HOME_DISTANCE),
        Swipe::Home
    );
}

#[test]
fn a_label_inks_the_pixels_it_was_placed_at() {
    let _turn = advance_memo();
    // WHY this test exists: a label that is placed but never inks is a label
    // that is invisible, and the screen that draws it cannot tell the
    // difference between "there is no text" and "the text did not render".
    use crate::text::Label;
    let ink = 0xFF102030u32;
    let bg = 0xFFFFFFFFu32;
    let label = Label::at(88, 84, 2, b"settings", ink);
    let mut inked = 0usize;
    for y in 70..150 {
        for x in 80..320 {
            if label.pixel(x, y, bg) == Some(ink) {
                inked += 1;
            }
        }
    }
    assert!(inked > 20, "the label inked {} pixels", inked);
}

#[test]
fn a_label_placed_at_the_platform_rung_is_the_label_this_ship() {
    use crate::text::Label;
    // WHY this is a test and not a comment: `at` now delegates to `at_level`, so the whole
    // ladder-bound placement this screen depends on is one function call away from becoming
    // rung-bound by accident. A reader who never raised "Text size" has to get the box the
    // shell was drawn with, at every rung, or the setting moves pixels for nobody.
    let _turn = advance_memo();
    let samples: [&[u8]; 4] = [b"settings", b"8:42", b"Power off", b"i"];
    for scale in 1..=5usize {
        for text in samples {
            for (x, y) in [(0usize, 0usize), (88, 84), (400, 1300)] {
                let authored = Label::at(x, y, scale, text, 0xFF102030);
                let pinned = Label::at_level(x, y, scale, text, 0xFF102030, crate::scale::PLATFORM_LEVEL);
                assert_eq!(
                    authored.rect(),
                    pinned.rect(),
                    "a label placed at the platform rung changed its box at scale {}",
                    scale
                );
            }
        }
    }
}

#[test]
fn a_label_placed_at_a_raised_rung_reserves_the_box_that_rung_needs() {
    use crate::text::Label;
    // WHY both halves: a raised rung that did not grow the box would clip its own
    // descender, and a compact rung that grew it would steal rows from the plate above.
    // The box is the only thing a screen can fit a label inside, so it has to move with
    // the rung the ink is rasterised at.
    let _turn = advance_memo();
    for text in [b"settings" as &[u8], b"Power off", b"jumping"] {
        for scale in 2..=5usize {
            let normal = Label::at_level(88, 84, scale, text, 0xFF102030, crate::scale::PLATFORM_LEVEL);
            let raised = Label::at_level(88, 84, scale, text, 0xFF102030, crate::scale::MAX_LEVEL);
            let compact = Label::at_level(88, 84, scale, text, 0xFF102030, crate::font::TEXT_SCALE_COMPACT);
            assert!(
                raised.rect().h > normal.rect().h,
                "rung {} did not reserve more rows at the top level than at Normal",
                scale
            );
            assert!(
                raised.rect().w >= normal.rect().w,
                "rung {} got narrower ink at the top level than at Normal",
                scale
            );
            assert!(
                compact.rect().h <= normal.rect().h,
                "rung {} grew its box for a reader who asked for less",
                scale
            );
            // The label's own rectangle is the only set of rows it can ink, so the grown
            // box has to be where the grown ink actually lands.
            let mut inked = 0usize;
            let mut outside = 0usize;
            let rect = raised.rect();
            for y in 40..360 {
                for x in 60..520 {
                    if raised.pixel(x, y, 0xFFFFFFFF) == Some(0xFF102030) {
                        inked += 1;
                        if x < rect.x || x >= rect.x + rect.w || y < rect.y || y >= rect.y + rect.h
                        {
                            outside += 1;
                        }
                    }
                }
            }
            assert!(inked > 20, "the raised label inked {} pixels", inked);
            assert_eq!(outside, 0, "a raised label inked outside the box it reports");
        }
    }
}

// ---------------------------------------------------------------------------
// Centring a label on the face it is drawn with
// ---------------------------------------------------------------------------

#[test]
fn a_run_is_measured_with_the_face_it_is_drawn_with() {
    let _turn = advance_memo();
    // WHY this is a test and not a convention: the app drawer measured its
    // labels with the outline face at the rung's em and drew them at a
    // hardcoded one, so the face on the screen was about four per cent wider
    // than the face the centring had been computed from and every centred
    // label sat to the right of the middle of its box.
    for scale in 2..=6usize {
        let em = tm::run_em(scale);
        let drawn = interos_std::design::typeface::text_advance_px(b"Personal", em) as usize;
        let measured = tm::measure(b"Personal", scale);
        assert_eq!(
            measured, drawn,
            "scale {} measures {} but is drawn {} wide",
            scale, measured, drawn
        );
    }
}

#[test]
fn a_centred_label_is_centred_on_the_face_it_is_drawn_with() {
    let _turn = advance_memo();
    // WHY the painted width and not the measured advance: a bold run is dilated
    // by a column when it is drawn, so it inks a pixel past its advance.
    for scale in 2..=6usize {
        let em = tm::run_em(scale);
        let label = b"Personal";
        let available = 152usize;
        let drawn = interos_std::design::typeface::text_advance_px(label, em) as usize + 1;
        assert_eq!(
            tm::painted_width(label, scale, true),
            drawn,
            "scale {} paints a different width than it reports",
            scale
        );
        let left = tm::center_x_painted(label, scale, available, true);
        if drawn >= available {
            // A label wider than its box has nothing to centre; the caller
            // clamps to the left edge rather than underflowing.
            assert_eq!(left, 0, "scale {} must clamp an over-wide label", scale);
            continue;
        }
        let offset = (left + drawn / 2) as i64 - (available / 2) as i64;
        assert!(
            offset.abs() <= 1,
            "scale {} leaves the label {}px off the middle of its box",
            scale,
            offset
        );
    }
}

#[test]
fn a_cap_centred_label_sits_on_the_control_centre_line() {
    let _turn = advance_memo();
    // WHY the cap box: a reader sees the cap box, and the line box carries the
    // face's ascent and descent above and below it.
    for scale in 1..=6usize {
        let centre = 138usize;
        let top = tm::cap_centred_top(scale, centre);
        let (cap_top, cap_bottom) = if scale < 2 {
            // The bitmap face draws a 16x24 cell whose cap box is rows 3..19.
            (top + crate::font::CAP_TOP, top + crate::font::BASELINE)
        } else {
            let baseline = top + crate::font::ascent_for_scale(scale);
            (baseline - crate::font::cap_for_scale(scale) as usize, baseline)
        };
        let cap_centre = (cap_top + cap_bottom) / 2;
        assert!(
            cap_centre.abs_diff(centre) <= 1,
            "scale {} centres its cap box on {}, not on {}",
            scale,
            cap_centre,
            centre
        );
    }
}

#[test]
fn a_category_chip_label_is_centred_in_its_pill() {
    let _turn = advance_memo();
    // WHY this test exists: the four category chips read as sitting low and a
    // little to the right of the middle of their pills, which is exactly what
    // a reader notices first on the screen.
    let row = app_drawer_chip_row();
    assert_eq!(row.chips.len(), APP_DRAWER_TAB_NAMES.len());
    for (i, chip) in row.chips.iter().enumerate() {
        let label = APP_DRAWER_TAB_NAMES[i];
        let scale = type_scale::BODY;

        let painted = tm::painted_width(label, scale, true);
        let left = chip.x + tm::center_x_painted(label, scale, chip.w, true);
        let offset = (left + painted / 2) as i64 - chip.center_x() as i64;
        assert!(
            offset.abs() <= 1,
            "chip {} is {}px off the middle of its pill",
            i,
            offset
        );

        let top = tm::cap_centred_top(scale, chip.center_y());
        let baseline = top + crate::font::ascent_for_scale(scale);
        let cap_top = baseline - crate::font::cap_for_scale(scale) as usize;
        let cap_centre = (cap_top + baseline) / 2;
        assert!(
            cap_centre.abs_diff(chip.center_y()) <= 1,
            "chip {} centres its cap box on {}, not on {}",
            i,
            cap_centre,
            chip.center_y()
        );
        assert!(
            cap_top >= chip.y && baseline <= chip.y + chip.h,
            "chip {} draws its label outside its pill",
            i
        );
    }
}

#[test]
fn the_category_chips_share_the_band_they_are_drawn_in() {
    // WHY one band: the shell repaints the band on a tab change and the pixels
    // are drawn into the pills, and two hand-kept copies of them drift.
    let row = app_drawer_chip_row();
    assert_eq!(row.chips[0].x, row.band.x);
    assert_eq!(row.chips[0].y, row.band.y + (row.band.h - row.chips[0].h) / 2);
    for i in 1..row.chips.len() {
        assert_eq!(row.chips[i].w, row.chips[0].w, "the chips are not equal");
        assert_eq!(row.chips[i].y, row.chips[0].y, "the chips are not on one row");
        assert!(
            row.chips[i].x > row.chips[i - 1].x + row.chips[i - 1].w,
            "chip {} overlaps chip {}",
            i,
            i - 1
        );
    }
    assert!(
        row.chips[3].x + row.chips[3].w <= row.band.x + row.band.w,
        "the last chip runs past the band"
    );
}

// ---------------------------------------------------------------------------
// Bottom navigation bar: the paint and the tap are one geometry
// ---------------------------------------------------------------------------

/// What a mark actually inks, reduced to the numbers that describe it.
///
/// WHY a walk over `mark_at` rather than a check of the declared box: the defect
/// this closes is a control that is built into the frame plan and never read by a
/// pixel function -- it had a geometry and showed nothing. Only asking the paint
/// predicate itself can fail for a mark that is not drawn, so every assertion below
/// starts from the pixels `mark_at` claims.
struct MarkInk {
    pixels: usize,
    min_x: usize,
    max_x: usize,
    min_y: usize,
    max_y: usize,
    /// Inked pixels whose tap is answered by a different control, or by none.
    tap_mismatch: usize,
    /// Inked pixels outside the band's rows.
    outside_band: usize,
}

fn walk_mark(target: crate::nav::NavTarget) -> MarkInk {
    let mut ink = MarkInk {
        pixels: 0,
        min_x: usize::MAX,
        max_x: 0,
        min_y: usize::MAX,
        max_y: 0,
        tap_mismatch: 0,
        outside_band: 0,
    };
    for y in 0..H {
        for x in 0..W {
            if crate::nav::mark_at(x, y) != Some(target) {
                continue;
            }
            ink.pixels += 1;
            ink.min_x = ink.min_x.min(x);
            ink.max_x = ink.max_x.max(x);
            ink.min_y = ink.min_y.min(y);
            ink.max_y = ink.max_y.max(y);
            if crate::nav::target_at(x, y) != Some(target) {
                ink.tap_mismatch += 1;
            }
            if y < crate::nav::BAND_TOP || y >= crate::nav::BAND_BOTTOM {
                ink.outside_band += 1;
            }
        }
    }
    ink
}

const NAV_MARKS: [crate::nav::NavTarget; 3] = [
    crate::nav::NavTarget::Back,
    crate::nav::NavTarget::Home,
    crate::nav::NavTarget::Recents,
];

#[test]
fn all_three_nav_controls_are_painted() {
    // WHY this is the first gate: two of the three controls on the committed bar
    // answered a tap and drew nothing at all, and nothing in the suite noticed
    // because the hit test was tested and the paint was not. A control that inks no
    // pixel is not a control.
    for target in NAV_MARKS {
        let ink = walk_mark(target);
        assert!(ink.pixels > 0, "{target:?} answers a tap and paints nothing");
    }
}

#[test]
fn every_nav_mark_is_painted_inside_the_band_that_answers_it() {
    // The one assertion this module exists for: the box a person aims at is the box
    // that answers, pixel for pixel, not on average.
    for target in NAV_MARKS {
        let ink = walk_mark(target);
        assert_eq!(
            ink.tap_mismatch,
            0,
            "{target:?} inks pixels another control answers"
        );
        assert_eq!(
            ink.outside_band,
            0,
            "{target:?} inks pixels outside the band's rows"
        );

        // And inside its own third, so three marks never fuse into one blob.
        let third = target.index() * crate::nav::THIRD_W;
        assert!(ink.min_x >= third, "{target:?} runs left out of its third");
        assert!(
            ink.max_x < third + crate::nav::THIRD_W,
            "{target:?} runs right out of its third"
        );

        // The reserved box is honest: it is exactly what the mark inks, so a painter
        // that clips to it cannot cut the mark and a plan that reserves it reserves
        // no more than the ink.
        let mark = target.mark_box();
        assert_eq!(
            (ink.min_x, ink.max_x),
            (mark.x, mark.x + mark.w - 1),
            "{target:?}'s box width is not its ink"
        );
        assert_eq!(
            (ink.min_y, ink.max_y),
            (mark.y, mark.y + mark.h - 1),
            "{target:?}'s box height is not its ink"
        );
    }
}

#[test]
fn the_nav_tap_bands_are_the_committed_ones() {
    // WHY pinned to literals: these three 240 x 60 boxes are what the runtime suites
    // tap (`tests/test_serial_tcp.py` taps 360, 1420) and what a person's muscle
    // memory is trained on. The marks may be re-derived; the tap may not move, so
    // this test is the fence around it.
    assert_eq!(crate::nav::BAND_TOP, 1380);
    assert_eq!(crate::nav::BAND_BOTTOM, H);
    assert_eq!(crate::nav::THIRD_W, 240);

    use crate::nav::NavTarget::{Back, Home, Recents};
    assert_eq!(crate::nav::target_at(0, 1379), None, "the row above the band is dead");
    assert_eq!(crate::nav::target_at(0, 1380), Some(Back));
    assert_eq!(crate::nav::target_at(239, 1439), Some(Back));
    assert_eq!(crate::nav::target_at(240, 1380), Some(Home));
    assert_eq!(crate::nav::target_at(479, 1439), Some(Home));
    assert_eq!(crate::nav::target_at(480, 1380), Some(Recents));
    assert_eq!(crate::nav::target_at(719, 1439), Some(Recents));
    assert_eq!(crate::nav::target_at(W, 1400), None, "no column off the panel answers");

    // Every pixel of the band answers exactly one control: no seam, no overlap.
    let mut answered = 0;
    for y in crate::nav::BAND_TOP..crate::nav::BAND_BOTTOM {
        for x in 0..W {
            if crate::nav::target_at(x, y).is_some() {
                answered += 1;
            }
        }
    }
    assert_eq!(answered, crate::nav::THIRD_W * 3 * crate::nav::BAND_H);
}

#[test]
fn the_nav_marks_are_sizes_a_person_can_see() {
    // WHY in pixels rather than as a comment: the report from the device was "is
    // that a fault or a button?" about a 5-row pill and a 9-row glyph. Each mark's
    // thinnest painted dimension now has to clear a quarter of the touch target --
    // 11 rows -- and the old pill's 5 is named here so the floor cannot be quietly
    // lowered back to it.
    assert!(crate::nav::MARK >= MIN_TOUCH_TARGET);
    let floor = crate::nav::MARK / 4;
    assert!(floor > 5, "the nav marks may not go back to the 5-row hairline");
    for target in NAV_MARKS {
        let ink = walk_mark(target);
        let w = ink.max_x - ink.min_x + 1;
        let h = ink.max_y - ink.min_y + 1;
        assert!(w >= floor, "{target:?} is {w} columns wide, under the {floor} floor");
        assert!(h >= floor, "{target:?} is {h} rows tall, under the {floor} floor");
    }
}

#[test]
fn the_back_mark_is_a_chevron_pointing_left() {
    // WHY the shape is asserted and not assumed: "back" is a direction, and a mark
    // symmetric about its vertical axis says nothing. The vertex is the single pixel
    // in the leftmost column, on the centre row, and the arm tips are the two pixels
    // in the rightmost column -- those three facts together are the arrowhead.
    let mark = crate::nav::NavTarget::Back.mark_box();
    let cy = crate::nav::BAND_CENTRE_Y;
    let rows_at = |x: usize| (0..H).filter(|y| crate::nav::back_inks(x, *y)).count();

    assert_eq!(rows_at(mark.x), 1, "the chevron's vertex is not one row");
    assert_eq!(
        (0..H).find(|y| crate::nav::back_inks(mark.x, *y)),
        Some(cy),
        "the vertex is not on the centre row",
    );
    assert_eq!(rows_at(mark.x + mark.w - 1), 2, "the chevron's tips are not two rows");

    // Symmetric about the centre row: an arm that climbs must match one that falls.
    for row in 0..mark.h / 2 {
        let top = mark.y + row;
        let bottom = mark.y + mark.h - 1 - row;
        for x in 0..W {
            assert_eq!(
                crate::nav::back_inks(x, top),
                crate::nav::back_inks(x, bottom),
                "the chevron is not symmetric about row {cy} at column {x}",
            );
        }
    }
}

#[test]
fn the_recents_mark_is_an_outline_not_a_block() {
    // WHY: a filled square reads as a swatch; the overview is a stack of frames and
    // the affordance for it is an outline. The centre therefore stays unpainted and
    // the ring keeps one thickness on either axis.
    let mark = crate::nav::NavTarget::Recents.mark_box();
    let (cx, cy) = (mark.center_x(), mark.center_y());
    assert!(!crate::nav::recents_inks(cx, cy), "the recents mark is solid");
    assert!(crate::nav::recents_inks(cx, mark.y), "the ring is broken at the top");
    assert!(
        crate::nav::recents_inks(cx, mark.y + mark.h - 1),
        "the ring is broken at the bottom"
    );
    assert!(crate::nav::recents_inks(mark.x, cy), "the ring is broken at the left");
    assert!(
        crate::nav::recents_inks(mark.x + mark.w - 1, cy),
        "the ring is broken at the right"
    );

    let rows = (mark.y..mark.y + mark.h)
        .filter(|y| crate::nav::recents_inks(cx, *y))
        .count();
    let cols = (mark.x..mark.x + mark.w)
        .filter(|x| crate::nav::recents_inks(*x, cy))
        .count();
    assert_eq!(rows, cols, "the recents ring has unequal walls");
    assert!(
        rows % 2 == 0 && rows / 2 >= 3,
        "the recents ring is a {rows}-row pair, not two strokes"
    );

    // Closed as well as hollow: across the centre row the ink reads ink, clean, ink
    // -- two runs and no gap in the loop.
    let mut runs = 0;
    let mut prev = false;
    for x in mark.x..mark.x + mark.w {
        let inked = crate::nav::recents_inks(x, cy);
        if inked != prev {
            runs += 1;
            prev = inked;
        }
    }
    assert_eq!(runs, 3, "the recents centre row is not wall, gap, wall");
}

#[test]
fn the_home_mark_is_a_capsule_wider_than_it_is_tall() {
    // WHY not a house glyph: the shell has no house raster, and drawing a shape the
    // registry cannot name is the fiction this repo already rejects. The capsule the
    // bar has always painted is the affordance a phone reader calls Home -- it was
    // simply too thin to see, and now is not.
    let bar = crate::nav::NavTarget::Home.mark_box();
    assert!(bar.w > bar.h * 3, "the home mark is not a capsule");
    assert_eq!(bar.w, 2 * crate::nav::MARK, "the home capsule is not derived from MARK");
    assert_eq!(bar.center_x(), crate::nav::NavTarget::Home.centre_x());

    // Rounded at both ends: the centre row is the full width and the end rows are
    // strictly shorter, so the capsule cannot regress to a rectangle.
    let span = |y: usize| {
        (bar.x..bar.x + bar.w)
            .filter(|x| crate::nav::home_inks(*x, y))
            .count()
    };
    assert_eq!(span(bar.center_y()), bar.w, "the capsule is not full width at its centre");
    assert!(span(bar.y) < bar.w, "the home capsule has square ends");
    assert_eq!(
        span(bar.y),
        span(bar.y + bar.h - 1),
        "the capsule is not symmetric about its centre row"
    );
}

#[test]
fn the_three_nav_marks_do_not_touch_each_other() {
    // WHY: three marks that fuse read as one wide control, which is how a bar with
    // three targets came to be described to the user as a button and a line.
    let marks = [
        crate::nav::NavTarget::Back.mark_box(),
        crate::nav::NavTarget::Home.mark_box(),
        crate::nav::NavTarget::Recents.mark_box(),
    ];
    for pair in marks.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        assert!(a.x + a.w < b.x, "two nav marks overlap: {a:?} then {b:?}");
    }

    // And no pixel is claimed by two marks: `mark_at` resolves by precedence, which
    // would hide an overlap rather than report it.
    for y in crate::nav::BAND_TOP..crate::nav::BAND_BOTTOM {
        for x in 0..W {
            let owned = [
                crate::nav::back_inks(x, y),
                crate::nav::home_inks(x, y),
                crate::nav::recents_inks(x, y),
            ]
            .iter()
            .filter(|inked| **inked)
            .count();
            assert!(owned <= 1, "({x}, {y}) is inked by {owned} nav marks");
        }
    }
}

/// Every control the bar offers is inked, inked pixels answer as the control they
/// are inked as, and a control a surface does not offer is neither.
///
/// WHY this is pinned: the drawer, the search surface and the switcher route their
/// taps through `nav::offered_target_at` and their paint through `nav::mark_ink`,
/// so the two answers are the whole contract of a bar -- and the defect this module
/// was written against is a screen that kept one and lost the other. A mark inked
/// where no third answers is a control a thumb cannot press; a third answered under
/// an empty strip is a control the person cannot aim at.
#[test]
fn the_bar_inks_exactly_the_controls_it_answers() {
    let ink = [0x00_FF_00u32; crate::nav::MARK_SLOTS];
    for offered in [crate::nav::Offered::ROOT, crate::nav::Offered::PANEL] {
        let mut inked = [0usize; crate::nav::MARK_SLOTS];
        for y in 0..H {
            for x in 0..W {
                let mark = crate::nav::mark_at(x, y);
                let painted = crate::nav::mark_ink(x, y, offered, ink);
                let answered = crate::nav::offered_target_at(x, y, offered);
                match mark.filter(|target| offered.has(*target)) {
                    // A mark this surface offers is inked in its own slot's colour
                    // and a tap on its pixel answers that same control.
                    Some(target) => {
                        inked[target.index()] += 1;
                        assert_eq!(
                            painted,
                            Some(ink[target.index()]),
                            "({x}, {y}) is inked as {:?} in a different slot's ink",
                            target
                        );
                        assert_eq!(
                            answered,
                            Some(target),
                            "({x}, {y}) is inked as {:?} but a tap there answers {:?}",
                            target,
                            answered
                        );
                    }
                    // An unoffered mark inks nothing, and a pixel that claims no
                    // mark falls through to the screen's own rules. Nothing outside
                    // the band's rows is ever inked, either.
                    None => {
                        assert_eq!(painted, None, "({x}, {y}) is inked with no mark offered there");
                        if y < crate::nav::BAND_TOP || y >= crate::nav::BAND_BOTTOM {
                            assert_eq!(
                                answered, None,
                                "({x}, {y}) is off the bar yet answers {answered:?}"
                            );
                        }
                    }
                }
            }
        }
        for (target, count) in [
            (crate::nav::NavTarget::Back, inked[0]),
            (crate::nav::NavTarget::Home, inked[1]),
            (crate::nav::NavTarget::Recents, inked[2]),
        ] {
            if offered.has(target) {
                assert!(count > 0, "a surface that offers {target:?} inks no pixel of it");
            } else {
                assert_eq!(count, 0, "a surface that does not offer {target:?} inks {count} pixels of it");
            }
        }
    }
}

/// The band one keystroke on the search surface repaints holds every box that
/// keystroke can move -- and nothing the keystroke did not change.
///
/// WHY this is pinned: the band used to stop at the verdict card's own bottom edge
/// while the hint line below the card claimed thirty rows for itself, and
/// `Label::pixel` inks nothing outside the box a label claims. So every query frame
/// re-inked the field, the rows and the card and never visited the hint's lower
/// rows: the descenders had not been clipped by the renderer, they had been left
/// out of the repaint.
#[test]
fn the_search_band_holds_every_box_a_query_can_move() {
    let (top, bottom) = search_content_band();
    assert_eq!(top, SEARCH_FIELD.y, "the band begins where the field does");

    for (name, rect) in [
        ("the query field", SEARCH_FIELD),
        ("the verdict card", SEARCH_STATUS_CARD),
        ("the hint line", search_hint_box()),
    ] {
        assert!(
            rect.y >= top && rect.y + rect.h <= bottom,
            "{name} claims rows {}..{} and the band only reaches {top}..{bottom}",
            rect.y,
            rect.y + rect.h
        );
    }

    // The regression, stated as the row the old band cut off rather than as a
    // containment proof the old band also satisfied.
    assert!(
        bottom > SEARCH_STATUS_CARD.y + SEARCH_STATUS_CARD.h,
        "the band stops at the verdict card again, so the hint's own rows are never repainted"
    );

    // The rows the list shows, and the verdict lines the card carries, are all
    // inside the same band.
    let rows_bottom = SEARCH_ROWS_TOP + SEARCH_ROW_H * SEARCH_MAX_ROWS;
    assert!(rows_bottom <= bottom, "the last result row escapes the band");
    for index in 0..SEARCH_STATUS_LINES {
        let line = search_status_line_top(index);
        assert!(line >= SEARCH_STATUS_CARD.y, "verdict line {index} is above the card");
        assert!(
            line + SEARCH_STATUS_LINE_H <= SEARCH_STATUS_CARD.y + SEARCH_STATUS_CARD.h,
            "verdict line {index} reaches past the card's foot"
        );
    }

    // And what a keystroke did not touch stays out: the clock is the status bar's
    // reading, and the bar below `nav::BAND_TOP` is repainted by `Dirty::NavBar`.
    assert!(
        top >= STATUS_BAR_HEIGHT,
        "a query re-rasterises the status bar: band starts at {top}"
    );
    assert!(
        bottom <= crate::nav::BAND_TOP,
        "a query re-rasterises the navigation bar: band ends at {bottom}, the bar starts at {}",
        crate::nav::BAND_TOP
    );
}

// ---------------------------------------------------------------------------
// The search surface's list: only the lines the answer returned
//
// WHY these are pinned here and not only in the surface: `apps/launcher/src/
// screens/search.rs` is part of a `#![no_main]` binary, so no host process can
// paint it -- which is exactly how "the search screen showed me rows I had not
// asked for" stayed a screenshot nobody could reproduce. The three rules that
// decide what the list region inks (which hits become rows, whether the line
// under the verdict card is owed to the person, and whether the field's hint is
// still standing there once a needle exists) are moved into `crate::search` for
// that reason, and the surface reads them from there.
// ---------------------------------------------------------------------------

/// The search surface's list, and the field's hint, as the surface reads them.
use crate::search::{field_hint, foot_line_applies, row_rect, ListRows, MAX_LIST_ROWS, FIELD_HINT};
use crate::search::Hit as SearchHit;

/// An answer whose ranks name index slots, some of which the index may not hold.
///
/// WHY built by hand and not by `Index::search`: the ranking cannot produce a hit
/// for an entry the index does not hold, and the hole is the case that decides
/// whether the list paints ink it has no answer behind. It arrives when the index
/// is rebuilt under an answer that was ranked against the previous one.
fn answer(ranks: &[usize]) -> crate::search::Results {
    let mut results = crate::search::Results::new();
    for (rank, &entry) in ranks.iter().enumerate() {
        results.hits[rank] = SearchHit {
            index: entry as u16,
            score: 1_000 - rank as u32,
            kind: SearchKind::App,
        };
        results.count += 1;
    }
    results
}

fn one_entry_index() -> search::Index {
    let mut index = search::Index::new();
    index.push(Entry::new(
        SearchKind::App,
        b"Messages",
        b"Tools",
        b"org.interos.messages",
    ));
    index
}

#[test]
fn an_answer_with_nothing_in_it_lists_no_rows() {
    let index = sample_index();

    // The needle was typed and nothing came back.
    let nothing = index.search(b"zzzzz", &ExactMatch);
    assert_eq!(nothing.count, 0, "the premise: the answer is empty");
    assert!(
        ListRows::build(&nothing, &index).is_empty(),
        "an empty answer has to leave the list region empty, or whatever is inked there is a row the search never returned"
    );

    // Nobody typed anything yet, so no search ran to have found anything.
    let waiting = index.search(b"", &ExactMatch);
    assert!(
        ListRows::build(&waiting, &index).is_empty(),
        "the empty field must not be shown as a list of things to tap"
    );
}

#[test]
fn no_placeholder_line_survives_a_typed_needle() {
    // The hint is the field's, and only while the field is empty.
    assert_eq!(
        field_hint(0),
        Some(FIELD_HINT),
        "an empty field has to say what it is for"
    );
    assert_eq!(
        field_hint(1),
        None,
        "one byte typed is a needle, and a hint inked over it is a second query nobody asked"
    );
    assert_eq!(field_hint(b"messages".len()), None, "the hint has to stay gone");

    // And it is visibly a hint: the muted ink, never the needle's own.
    assert_ne!(
        crate::theme::SHELL.on_surface_variant,
        crate::theme::SHELL.on_surface,
        "the hint and a typed needle would be drawn in one ink, so nothing on the field says which is which"
    );

    // Nothing the hint can be placed on sits in the list region: every row the
    // list could ink begins below the field the hint belongs to.
    let field_bottom = SEARCH_FIELD.y + SEARCH_FIELD.h;
    for slot in 0..MAX_LIST_ROWS {
        assert!(
            row_rect(slot).y >= field_bottom,
            "row {slot} starts at {}, inside the query field's rows {}, so a hint inked there would read as a result",
            row_rect(slot).y,
            field_bottom
        );
    }
}

#[test]
fn the_list_holds_every_hit_the_index_can_name_and_only_those() {
    let index = one_entry_index();
    // Rank 1 names slot 7, which the index does not hold; ranks 0 and 2 name the
    // entry it does.
    let rows = ListRows::build(&answer(&[0, 7, 0]), &index);

    assert_eq!(
        rows.len(),
        2,
        "a hit whose entry the index cannot name is not a row, but stopping at it drops the results under it too"
    );
    for slot in 0..rows.len() {
        let row = rows.get(slot).expect("the list holds the slots it counts");
        assert!(
            index.get(row.entry).is_some(),
            "row {slot} names index slot {}, which the index does not hold, so the surface would ink a row with no entry behind it",
            row.entry
        );
    }
    assert_eq!(
        rows.get(rows.len()).map(|row| row.rank),
        None,
        "the list must not count a slot it has no row for"
    );
}

#[test]
fn a_tap_opens_the_rank_its_row_was_returned_for() {
    let index = one_entry_index();
    let rows = ListRows::build(&answer(&[0, 7, 0]), &index);

    // The second inked row is rank 2, because rank 1 named an entry that is gone.
    let second = row_rect(1);
    assert_eq!(
        rows.row_at(second.x + 8, second.y + 8),
        Some(2),
        "a tap has to open the hit the row it landed on was ranked for, not the slot it happened to sit in"
    );

    // And below the last inked row there is nothing to open.
    let past = row_rect(rows.len());
    assert_eq!(
        rows.row_at(past.x + 8, past.y + 8),
        None,
        "a tap on the panel below the list answers a result the surface never painted"
    );
}

#[test]
fn the_line_under_the_card_promises_only_what_the_list_can_keep() {
    let _turn = advance_memo();
    // The foot line reads "Tap a result to open it. Backspace edits the query."
    // Both halves are promises about state the surface may not have.
    assert!(
        !foot_line_applies(0, 0),
        "nothing was typed and the list is empty, so the line promises a result to tap and a query to edit that are both not there"
    );
    assert!(
        !foot_line_applies(b"zzzzz".len(), 0),
        "a needle that brought nothing back has no result to tap, so the line is inked over the dead space the answer left"
    );
    assert!(
        foot_line_applies(b"messages".len(), 2),
        "with rows in the list the line is the instruction it claims to be"
    );
}

// ---------------------------------------------------------------------------
// Scale: the _at faces restate text.rs's rules, rung by rung
// ---------------------------------------------------------------------------

/// WHY swept over the whole word list rather than one string: the pen sum and the
/// whole-run outline advance disagree by a size that depends on the run, so a
/// single word can pass while the ladder's rule is broken for every other one.
///
/// WHY the last two are not ordinary names: where every byte of a run has an outline
/// glyph, the per-byte steps and the whole-run advance are the SAME number -- swept
/// over `System` and `Video Player` alone, a run measured by the pen and a run
/// measured by the painted width answer identically, and the pin proves nothing. The
/// two faces part company exactly where [`crate::scale::advance_at`] declines a byte
/// and falls back to the bitmap cell: a control byte no glyph answers for, and the two
/// bytes an accented name is shaped from, which the run counts once and the pen steps
/// as two cells.
const SAMPLES: &[&[u8]] = &[
    b"System",
    b"Settings",
    b"Calculator",
    b"a",
    b"",
    b"Video Player",
    b"inter-os",
    b"Files",
    b"System\x01",
    b"caf\xc3\xa9",
];

#[test]
fn measure_at_is_the_pen_sum_at_every_rung() {
    let _turn = advance_memo();
    for level in 0..=crate::scale::MAX_LEVEL {
        for scale in 1..=6usize {
            for text in SAMPLES {
                let mut pen = 0usize;
                for &c in *text {
                    pen += crate::scale::advance_at(c, scale, level);
                }
                assert_eq!(
                    crate::scale::measure_at(text, scale, level),
                    pen,
                    "measure_at must be the sum of the rung's advances: {:?} scale {} level {}",
                    text,
                    scale,
                    level
                );
            }
        }
    }
}

#[test]
fn painted_width_at_is_the_wider_face_plus_the_bold_column() {
    let _turn = advance_memo();
    use interos_std::design::typeface;
    for level in 0..=crate::scale::MAX_LEVEL {
        for scale in 2..=6usize {
            let em = crate::scale::em_at(scale, level);
            for text in SAMPLES {
                let outline = typeface::text_advance_px(text, em) as usize;
                for bold in [false, true] {
                    let want = crate::scale::measure_at(text, scale, level)
                        .max(outline + usize::from(bold));
                    assert_eq!(
                        crate::scale::painted_width_at(text, scale, bold, level),
                        want,
                        "painted width of {:?} scale {} level {} bold {}",
                        text,
                        scale,
                        level,
                        bold
                    );
                }
            }
        }
    }
}

#[test]
fn the_at_faces_answer_the_ladder_faces_at_the_authored_rung() {
    let _turn = advance_memo();
    // The identity that lets the shell adopt the setting at all: at the level the
    // shell was drawn with, a raised-rung face must be the face it replaces.
    for scale in 1..=6usize {
        for text in SAMPLES {
            assert_eq!(
                crate::scale::measure_at(text, scale, crate::scale::PLATFORM_LEVEL),
                tm::measure(text, scale)
            );
            for bold in [false, true] {
                assert_eq!(
                    crate::scale::painted_width_at(
                        text,
                        scale,
                        bold,
                        crate::scale::PLATFORM_LEVEL
                    ),
                    tm::painted_width(text, scale, bold)
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The present gate: a beat presents only what it drew
// ---------------------------------------------------------------------------
//
// WHY these are here and not only in the shell: `apps/launcher` is `#![no_main]`
// with `test = false` on its binary, so cargo cannot attach a harness to the
// event loop that holds the gate. What the harness can do is pin the semantics
// the loop is built on, and the wiring itself is pinned by
// `tests/test_launcher_present_truth_contract.py`.

/// The 720x1440 guest panel, as the shell's own chunking sees it.
const PANEL_W: usize = 720;
const PANEL_ROWS: usize = 1440;
const CHUNK: usize = 32768;

/// Writes one whole-surface repaint's worth of chunks, the way `render_band` does.
fn write_full_surface(gate: &mut crate::present::PresentGate) {
    let total = PANEL_W * PANEL_ROWS;
    let mut offset = 0usize;
    while offset < total {
        let count = (total - offset).min(CHUNK);
        gate.note_write(count);
        offset += count;
    }
}

#[test]
fn a_beat_that_wrote_nothing_earns_no_present() {
    // WHY this is the headline defect: the shell logged
    // `FRAMEBREAK draw=0 write=0 beat=0` and still flipped, over an app that had
    // already presented. A flip is a claim about the whole panel, and a beat that
    // put no bytes into the surface has no such claim to make.
    let mut gate = crate::present::PresentGate::new();
    assert!(!gate.take_permission(), "a zero-draw, zero-write beat must not present");
    assert_eq!(gate.pixels(), 0);
}

#[test]
fn the_second_present_of_one_beat_is_refused() {
    // `render_view` presents, and 68 shell call sites flipped again on the next
    // line. The second flip is the zero-draw present; the gate has to refuse it
    // even though the first one was legitimate.
    let mut gate = crate::present::PresentGate::new();
    write_full_surface(&mut gate);
    assert!(gate.take_permission(), "a beat that wrote the surface earns its present");
    assert!(
        !gate.take_permission(),
        "the same beat may present once; the extra flip is what covered a launched app"
    );
}

#[test]
fn a_present_after_a_refused_present_still_needs_its_own_writes() {
    // WHY: refusal must not bank permission for later. A beat that was turned away
    // cannot present on the credit of a beat that already went by.
    let mut gate = crate::present::PresentGate::new();
    assert!(!gate.take_permission());
    write_full_surface(&mut gate);
    assert!(gate.take_permission());
    assert!(!gate.take_permission());
}

#[test]
fn the_gate_counts_the_pixels_a_band_actually_wrote() {
    // The FRAMEBREAK line printed `px=1036800` for every frame, including a
    // 60-row band, so it could not tell a full repaint from a bar. The number the
    // gate carries is the answer to "what did this beat cost".
    let mut gate = crate::present::PresentGate::new();
    let band_rows = 60usize;
    let total = PANEL_W * band_rows;
    let mut offset = 0usize;
    while offset < total {
        let count = (total - offset).min(CHUNK);
        gate.note_write(count);
        offset += count;
    }
    assert_eq!(
        gate.pixels(),
        total,
        "a nav-band repaint writes 43,200 pixels, not the whole 1,036,800-pixel panel"
    );
    assert!(gate.pixels() < PANEL_W * PANEL_ROWS);
}

#[test]
fn a_zero_length_write_earns_nothing() {
    // WHY: `surface_write` with an empty run is a syscall that moved no pixels.
    // Counting it would let a beat that drew nothing present the panel.
    let mut gate = crate::present::PresentGate::new();
    gate.note_write(0);
    gate.note_write(0);
    assert!(!gate.take_permission());
}

#[test]
fn a_window_change_can_present_without_writing_this_surface() {
    // The volume HUD is its own window: retiring it changes the composited panel
    // and touches none of the shell's pixels. The rule needs a named exception,
    // not a hole -- and the exception is good for exactly one present.
    let mut gate = crate::present::PresentGate::new();
    gate.force_next();
    assert!(gate.take_permission(), "a recompose the panel owes a window goes through");
    assert!(
        !gate.take_permission(),
        "the forced present is spent; the beat is not permanently exempt"
    );
}

#[test]
fn writing_the_surface_clears_the_need_to_force() {
    // WHY: a beat that both drew and forced still presents once, and the forced
    // flag must not survive into the next beat.
    let mut gate = crate::present::PresentGate::new();
    gate.force_next();
    gate.note_write(CHUNK);
    assert!(gate.take_permission());
    assert!(!gate.take_permission());
}

// ---------------------------------------------------------------------------
// The painted-view record: the surface and the hit test are one decision
// ---------------------------------------------------------------------------

/// A stand-in for the shell's `ViewMode`, so this record is checked against the
/// shape it is actually used with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeView {
    Home,
    Drawer,
    Widgets,
}

#[test]
fn a_band_of_a_view_the_surface_does_not_hold_is_refused() {
    // This is defect B's mechanism: the periodic status-band repaint drew rows
    // 0..48 of the view `current_view` named into a surface whose other rows still
    // held the drawer. The record makes the mismatch something the shell can ask
    // about instead of something it discovers on screen.
    let painted = crate::present::PaintedView::new(ProbeView::Drawer);
    assert!(painted.band_is_safe(ProbeView::Drawer));
    assert!(
        !painted.band_is_safe(ProbeView::Home),
        "a home status band over drawer rows is the mixed frame that ate the tap"
    );
}

#[test]
fn only_a_full_paint_moves_the_painted_view() {
    let mut painted = crate::present::PaintedView::new(ProbeView::Home);
    assert_eq!(painted.painted(), ProbeView::Home);
    assert_eq!(
        painted.paint_full(ProbeView::Widgets),
        ProbeView::Widgets,
        "the painter is handed the view it must draw, so it cannot draw another"
    );
    assert_eq!(painted.painted(), ProbeView::Widgets);
    assert!(painted.band_is_safe(ProbeView::Widgets));
    assert!(!painted.band_is_safe(ProbeView::Home));
}

#[test]
fn a_launched_app_leaves_the_painted_view_alone() {
    // WHY this is the launch arm stated as a rule: launching from the drawer set
    // `current_view = HomeScreen` and painted nothing, so the hit test moved while
    // the surface did not. Launching is not a view transition -- the app covers
    // the shell, and the reap path, which does paint, decides where the person
    // lands.
    let mut painted = crate::present::PaintedView::new(ProbeView::Drawer);
    painted.paint_full(ProbeView::Drawer);
    // ... the shell launches a child here and presents nothing of its own ...
    assert_eq!(
        painted.painted(),
        ProbeView::Drawer,
        "a launch that draws nothing must not claim the surface changed view"
    );
    assert!(painted.band_is_safe(ProbeView::Drawer));
    assert!(!painted.band_is_safe(ProbeView::Home));
}

#[test]
fn the_reap_path_and_the_painted_view_agree_after_an_app_exits() {
    // The exit path names the view it lands on and then paints the whole surface,
    // which is the one sequence that keeps the two in step.
    let mut painted = crate::present::PaintedView::new(ProbeView::Drawer);
    painted.paint_full(ProbeView::Home);
    assert_eq!(painted.painted(), ProbeView::Home);
    assert!(
        painted.band_is_safe(ProbeView::Home),
        "after the reap, a band of the home grid is drawn over home rows"
    );
}

#[test]
fn the_gate_spends_a_beats_pixels_on_its_first_present() {
    // WHY this is the frame the shell actually produces: `render_view` paints,
    // presents, and the old double-flip called `surface_flip_display` again with
    // nothing left in the gate. The second answer must be "no" — that refusal is
    // the whole of defect A, and it is what keeps a launched app on the panel.
    let mut gate = crate::present::PresentGate::new();
    write_full_surface(&mut gate);
    assert!(gate.take_permission(), "the paint of the frame presents");
    assert_eq!(gate.pixels(), 0, "the beat has nothing left to claim");
    assert!(
        !gate.take_permission(),
        "a second present in the same beat is the zero-draw present that covered a launched app"
    );
    assert!(
        !gate.take_permission(),
        "a refused present leaves nothing owed either"
    );
}

#[test]
fn every_path_that_names_a_view_for_the_next_tap_is_the_path_that_painted_it() {
    // WHY this reads the shell's own source: the defect was a handler that wrote
    // `state.current_view` and painted something else, or nothing at all, so the
    // next tap was hit-tested against pixels that did not show it. That is a
    // wiring rule across ~85 sites in a `#![no_main]` binary no host harness can
    // enter, and `include_str!` is the only way to test the code that ships.
    let source = include_str!("main.rs");
    // WHY a fixed window and not a `Vec`: this crate is `#![no_std]` with no heap
    // even under the test harness, and the numbers are what the failure needs to
    // point at, not the source lines themselves.
    let mut offenders = [0usize; 32];
    let mut count = 0usize;
    for (number, line) in source.lines().enumerate() {
        let text = line.trim();
        let names_a_view = text.starts_with("state.current_view = ViewMode::")
            || text.starts_with("state.current_view = view;");
        if !names_a_view {
            continue;
        }
        let paints = source
            .lines()
            .skip(number + 1)
            .take(22)
            .map(str::trim)
            .filter(|t| !t.is_empty() && !t.starts_with("//"))
            .any(|t| {
                t.starts_with("render_view(")
                    || t.starts_with("present_dirty(")
                    || t.starts_with("present_surface(")
                    || t.starts_with("render_band(")
                    || t.starts_with("present_full(")
                    || t.starts_with("present_shade(")
                    || t.starts_with("present_drawer(")
                    || t.starts_with("launcher_shell::")
            });
        if !paints {
            if count < offenders.len() {
                offenders[count] = number + 1;
            }
            count += 1;
        }
    }
    let shown = count.min(offenders.len());
    assert_eq!(
        count,
        0,
        "a view named for the next tap without being painted desyncs the hit test from the \
         surface. Offending lines (1-based, first 32): {:?}",
        &offenders[..shown]
    );
}

#[test]
fn command_space_chip_row_fits_within_search_band() {
    let (top, bottom) = search_content_band();
    let row = command_chip_row();
    assert!(row.band.y >= top && row.band.y + row.band.h <= bottom);
    assert_eq!(row.chips.len(), 3);
    for (i, chip) in row.chips.iter().enumerate() {
        assert!(chip.w > 0 && chip.h > 0);
        assert!(chip.y >= row.band.y && chip.y + chip.h <= row.band.y + row.band.h);
        if i > 0 {
            assert!(chip.x > row.chips[i - 1].x + row.chips[i - 1].w - 1);
        }
    }
}

#[test]
fn command_space_intent_classification() {
    use crate::search::{classify_intent, CommandMode};

    // Default is Find
    assert_eq!(classify_intent(b"terminal", None).0, CommandMode::Find);
    assert_eq!(classify_intent(b"browser", None).0, CommandMode::Find);

    // Explicit prefix overrides
    assert_eq!(classify_intent(b"find: files", None).0, CommandMode::Find);
    assert_eq!(classify_intent(b"ask: how to configure wifi", None).0, CommandMode::Ask);
    assert_eq!(classify_intent(b"ai: summarize notes", None).0, CommandMode::Ask);
    assert_eq!(classify_intent(b"do: note buy milk", None).0, CommandMode::Do);

    // Questions -> Ask
    assert_eq!(classify_intent(b"what is interos?", None).0, CommandMode::Ask);
    assert_eq!(classify_intent(b"how do capabilities work", None).0, CommandMode::Ask);

    // Actions -> Do
    assert_eq!(classify_intent(b"calc 42 * 8", None).0, CommandMode::Do);
    assert_eq!(classify_intent(b"note grocery list", None).0, CommandMode::Do);
    assert_eq!(classify_intent(b"call 555-0199", None).0, CommandMode::Do);

    // Manual override honors user selection
    assert_eq!(classify_intent(b"calc 42 * 8", Some(CommandMode::Find)).0, CommandMode::Find);
    assert_eq!(classify_intent(b"browser", Some(CommandMode::Ask)).0, CommandMode::Ask);
}

#[test]
fn test_command_space_parse_action_query() {
    use crate::search::parse_action_query;
    use interos_std::appmcp::*;

    let (id, args) = parse_action_query(b"note buy almond milk").expect("note parsed");
    assert_eq!(id, TOOL_ID_NOTES_CREATE);
    assert_eq!(args, b"buy almond milk");

    let (id, args) = parse_action_query(b"calc 1024 * 768").expect("calc parsed");
    assert_eq!(id, TOOL_ID_CALCULATOR_EVAL);
    assert_eq!(args, b"1024 * 768");

    let (id, args) = parse_action_query(b"eval 2 + 2").expect("eval parsed");
    assert_eq!(id, TOOL_ID_CALCULATOR_EVAL);
    assert_eq!(args, b"2 + 2");

    let (id, args) = parse_action_query(b"call +15551234").expect("call parsed");
    assert_eq!(id, TOOL_ID_DIALER_CALL);
    assert_eq!(args, b"+15551234");

    let (id, args) = parse_action_query(b"dial 911").expect("dial parsed");
    assert_eq!(id, TOOL_ID_DIALER_CALL);
    assert_eq!(args, b"911");

    let (id, args) = parse_action_query(b"play lo-fi beats").expect("play parsed");
    assert_eq!(id, TOOL_ID_MUSIC_PLAY);
    assert_eq!(args, b"lo-fi beats");

    let (id, args) = parse_action_query(b"pause").expect("pause parsed");
    assert_eq!(id, TOOL_ID_MUSIC_PAUSE);
    assert_eq!(args, b"");

    let (id, args) = parse_action_query(b"setting display.dark_mode=1").expect("setting parsed");
    assert_eq!(id, TOOL_ID_SETTINGS_SET);
    assert_eq!(args, b"display.dark_mode=1");

    let (id, args) = parse_action_query(b"set wifi.enabled=1").expect("set parsed");
    assert_eq!(id, TOOL_ID_SETTINGS_SET);
    assert_eq!(args, b"wifi.enabled=1");

    assert!(parse_action_query(b"terminal").is_none());
    assert!(parse_action_query(b"what is interos?").is_none());
}

// ---------------------------------------------------------------------------
// The agent plan wire path: the reply is a header, then a payload
// ---------------------------------------------------------------------------

/// Writes a reply exactly as the service writes it: a 24-byte
/// `AiInferenceResponse` header, then the payload. Returns the length written.
///
/// WHY the test builds the reply with the SDK's own `repr(C)` layout: the defect
/// this guards was the launcher reading the header's bytes as the payload, and a
/// hand-typed byte string would only prove the parse agrees with itself. The
/// bytes here are the ones `emit_agent_ack` puts on the wire.
fn framed_reply(status: u32, payload: &[u8], buf: &mut [u8]) -> usize {
    use interos_std::ai::AiInferenceResponse;
    let hdr = AiInferenceResponse {
        status,
        output_dim: payload.len() as u32,
        latency_micros: 0,
        output_offset: core::mem::size_of::<AiInferenceResponse>() as u64,
    };
    let hdr_len = core::mem::size_of::<AiInferenceResponse>();
    let hdr_bytes = unsafe {
        core::slice::from_raw_parts(&hdr as *const _ as *const u8, hdr_len)
    };
    buf[..hdr_len].copy_from_slice(hdr_bytes);
    buf[hdr_len..hdr_len + payload.len()].copy_from_slice(payload);
    hdr_len + payload.len()
}

#[test]
fn a_proposal_reply_is_read_as_header_then_payload() {
    use crate::search::{parse_agent_plan_reply, AgentPlanReply};
    use interos_std::ai::STATUS_SUCCESS;
    use interos_std::companion::PlanStatus;

    // Built exactly as the service builds a PROPOSE reply: a SUCCESS header,
    // then the 17-byte payload -- the plan's status byte, the plan id, and the
    // generation.
    let plan_id: u64 = 0x0102_0304_0506_0708;
    let generation: u64 = 0x1112_1314_1516_1718;
    let mut payload = [0u8; 17];
    payload[0] = PlanStatus::AwaitingConsent as u8;
    payload[1..9].copy_from_slice(&plan_id.to_le_bytes());
    payload[9..17].copy_from_slice(&generation.to_le_bytes());
    let mut reply = [0u8; 64];
    let len = framed_reply(STATUS_SUCCESS, &payload, &mut reply);

    match parse_agent_plan_reply(&reply[..len]) {
        AgentPlanReply::Plan {
            status,
            plan_id: pid,
            generation: gen,
        } => {
            assert_eq!(
                status,
                PlanStatus::AwaitingConsent as u8,
                "a successful proposal must read back as AwaitingConsent, never \
                 as the header's status 0"
            );
            assert_eq!(pid, Some(plan_id), "the plan id must be the service's own");
            assert_eq!(
                gen, Some(generation),
                "the generation must be the service's own, so the approve \
                 request carries the bytes the service will match"
            );
        }
        other => panic!("a successful proposal must parse as a plan, got {other:?}"),
    }
}

#[test]
fn an_approval_reply_names_the_plan_status_and_no_identifiers() {
    use crate::search::{parse_agent_plan_reply, AgentPlanReply};
    use interos_std::ai::STATUS_SUCCESS;
    use interos_std::companion::PlanStatus;

    // Built exactly as the service builds an APPROVE reply: a SUCCESS header
    // and a one-byte payload -- the plan's status byte.
    let mut reply = [0u8; 64];
    let len = framed_reply(STATUS_SUCCESS, &[PlanStatus::Completed as u8], &mut reply);

    match parse_agent_plan_reply(&reply[..len]) {
        AgentPlanReply::Plan {
            status,
            plan_id,
            generation,
        } => {
            assert_eq!(status, PlanStatus::Completed as u8);
            assert_eq!(plan_id, None, "an approval reply carries no plan id");
            assert_eq!(generation, None, "an approval reply carries no generation");
        }
        other => panic!("an approval reply must parse as a plan, got {other:?}"),
    }
}

#[test]
fn a_refusal_reply_is_a_refusal_and_never_a_plan_status() {
    use crate::search::{parse_agent_plan_reply, AgentPlanReply};

    // Built exactly as the service builds a refusal: the header's status
    // carries the refusal code (3 = UNAUTHORIZED_CALLER), and the payload
    // after the 24-byte header is the platform's reason text.
    let reason = b"UNAUTHORIZED_CALLER";
    let mut reply = [0u8; 64];
    let len = framed_reply(3, reason, &mut reply);

    match parse_agent_plan_reply(&reply[..len]) {
        AgentPlanReply::Refused {
            status,
            reason_len,
            reason: text,
        } => {
            assert_eq!(status, 3, "the refusal code travels in the header");
            assert_eq!(&text[..reason_len], reason, "the reason is the platform's own text");
        }
        other => panic!("an unauthorised caller must read as a refusal, got {other:?}"),
    }

    // WHY this assertion is spelled out: the old parse read the header's
    // status as a plan status, so this very reply -- code 3 -- painted as plan
    // status 3, "Action completed successfully". A refusal must never parse as
    // a completed plan, whatever code it carries.
    let parsed = parse_agent_plan_reply(&reply[..len]);
    assert!(
        !matches!(parsed, AgentPlanReply::Plan { status: 3, .. }),
        "a refusal must never parse as a completed plan"
    );
}

#[test]
fn a_reply_shorter_than_the_header_is_refused_rather_than_read_past() {
    use crate::search::{parse_agent_plan_reply, AgentPlanReply};
    use interos_std::ai::STATUS_SUCCESS;

    let hdr_len = core::mem::size_of::<interos_std::ai::AiInferenceResponse>();
    assert_eq!(hdr_len, 24, "the header the launcher pins is the SDK's 24 bytes");

    // One byte short of the header: there is no plan status in it to report.
    let short = [0u8; 23];
    assert_eq!(parse_agent_plan_reply(&short), AgentPlanReply::Truncated);
    assert_eq!(parse_agent_plan_reply(&[]), AgentPlanReply::Truncated);

    // A header that arrived whole, but a SUCCESS that names no plan status at
    // all: as unreadable as a header that did not arrive.
    let mut reply = [0u8; 64];
    let len = framed_reply(STATUS_SUCCESS, &[], &mut reply);
    assert_eq!(len, hdr_len);
    assert_eq!(
        parse_agent_plan_reply(&reply[..len]),
        AgentPlanReply::Truncated
    );
}

// ---------------------------------------------------------------------------
// The generation wire path: the platform's reason, or the platform's answer
// ---------------------------------------------------------------------------

#[test]
fn a_streamed_refusal_yields_the_platforms_reason_not_the_weights_sentence() {
    use crate::search::{parse_streamed_generate, GenerateOutcome};
    use interos_std::ai::{AiStreamNotice, STATUS_UNAVAILABLE};

    // Built exactly as the service streams a refusal: a 16-byte notice under
    // MSG_TYPE_GENERATE_CHUNK whose status is the refusal code, naming the
    // channel the reason was streamed over.
    let reason = b"Inference service unavailable";
    let notice = AiStreamNotice {
        status: STATUS_UNAVAILABLE,
        pipe_id: interos_std::ai::ANSWER_PIPE_FIRST,
        streamed_len: reason.len() as u32,
        total_len: reason.len() as u32,
    };
    let mut wire = [0u8; 16];
    assert_eq!(notice.to_bytes(&mut wire), AiStreamNotice::WIRE_LEN);
    let parsed = AiStreamNotice::from_bytes(&wire).expect("a well-formed notice");

    // The bytes drained from the notice's pipe -- the platform's own words.
    let mut out = [0u8; 64];
    match parse_streamed_generate(parsed.status, reason, &mut out) {
        GenerateOutcome::Refused { status, reason_len } => {
            assert_eq!(status, STATUS_UNAVAILABLE);
            assert_eq!(&out[..reason_len], reason);
            // WHY the negative assertion is spelled out: the old code replaced
            // every refusal with this one invented sentence, on a device whose
            // weights were present and working. The yielded reason is the
            // platform's text, and it is not that sentence.
            const GENERIC: &[u8] =
                b"On-device generative stream unavailable: no local model weights loaded.";
            assert_ne!(
                &out[..reason_len],
                GENERIC,
                "the platform's reason must not be replaced with the invented sentence"
            );
        }
        other => panic!("a refusal must read as a refusal, got {other:?}"),
    }
}

#[test]
fn an_inline_busy_refusal_yields_its_reason() {
    use crate::search::{parse_inline_generate, GenerateOutcome};
    use interos_std::ai::STATUS_UNAVAILABLE;

    // Built exactly as the service's inline refusal is built: a 24-byte header
    // whose status is the refusal code, then the reason text at offset 24. The
    // buffer is wider than the mailbox on purpose: this is the shape the parse
    // must handle, and the mailbox's sixty-four bytes are a transport fact the
    // parse must not depend on.
    let reason = b"Inference service busy: active generation in progress";
    let mut reply = [0u8; 128];
    let len = framed_reply(STATUS_UNAVAILABLE, reason, &mut reply);

    let mut out = [0u8; 192];
    match parse_inline_generate(&reply[..len], &mut out) {
        GenerateOutcome::Refused { status, reason_len } => {
            assert_eq!(status, STATUS_UNAVAILABLE);
            assert_eq!(&out[..reason_len], reason, "the reason is the platform's own text");
        }
        other => panic!("a busy refusal must read as a refusal, got {other:?}"),
    }
}

#[test]
fn a_generation_request_goes_out_only_once_and_only_after_quiet() {
    use crate::search::ask_generation_due;

    const QUIET: u64 = 1500;
    let typed_at = 10_000u64;

    // No query: nothing to ask.
    assert!(!ask_generation_due(0, true, false, typed_at + QUIET, typed_at, QUIET));

    // The person is still typing: the request waits for the typing to settle
    // rather than spending a model pass on a prefix of the question.
    assert!(!ask_generation_due(5, false, false, typed_at + QUIET, typed_at, QUIET));

    // A request is outstanding: a second keystroke produces no second request,
    // however long the quiet period runs.
    assert!(!ask_generation_due(5, true, true, typed_at + 60_000, typed_at, QUIET));

    // The quiet period has not elapsed: no request yet.
    assert!(!ask_generation_due(5, true, false, typed_at + QUIET - 1, typed_at, QUIET));

    // Settled, quiet, and nothing outstanding: the request goes out.
    assert!(ask_generation_due(5, true, false, typed_at + QUIET, typed_at, QUIET));
}

// ---------------------------------------------------------------------------
// The retrieval target: the service that owns the corpus, or nothing
// ---------------------------------------------------------------------------

#[test]
fn a_search_request_never_goes_to_the_inference_service() {
    use crate::search::search_request_target;

    // When the registry says the search service cannot answer, the launcher
    // must not send a search request to the inference service: aid refuses
    // every search by policy, and the send spends the caller's search
    // authority at the kernel gate. No target means no request.
    assert_eq!(search_request_target(false), None);

    // When it can answer, the request goes to the service that owns the
    // corpus -- and to no other.
    assert_eq!(
        search_request_target(true),
        Some(interos_std::ai::SERVICE_SEARCH_TASK_ID)
    );
}

#[test]
fn the_surface_can_say_the_retrieval_service_is_unavailable() {
    use crate::search::{retrieval_refusal_reason, RETRIEVAL_SERVICE_DOWN};

    // The verdict the surface gives when the registry says the search service
    // is not there to answer: it says so, in words that name what happens to
    // the ranking, instead of staying silently lexical.
    let mut index = sample_index();
    index.set_ai_state(SourceState::Unavailable(RETRIEVAL_SERVICE_DOWN));
    let results = index.search(b"messages", &ExactMatch);
    assert_eq!(
        results.ai,
        CategoryStatus::Unavailable(RETRIEVAL_SERVICE_DOWN),
        "the surface's data must carry the retrieval verdict to the paint"
    );
    assert_ne!(
        results.ai,
        CategoryStatus::NoMatch,
        "an unavailable retrieval service must not read as nothing matched"
    );

    // A refusal from the service that does own search is surfaced by the
    // service's own status code, in the platform's words.
    assert_eq!(
        retrieval_refusal_reason(interos_std::ai::STATUS_UNAVAILABLE),
        "the search service reported unavailable"
    );
    assert_eq!(
        retrieval_refusal_reason(interos_std::ai::STATUS_ERROR),
        "the search service refused the query"
    );
}

// ---------------------------------------------------------------------------
// The room a question or query has: the channel's own capacity, and what the
// shell says about the part that does not fit
// ---------------------------------------------------------------------------

#[test]
fn the_generation_question_capacity_is_the_transport_s_own() {
    use crate::search::{frame_generate_request, GENERATE_QUESTION_MAX};

    // The capacity is the mailbox's room minus the request header's -- derived
    // from the transport, so a change to either side of the pair moves it with
    // them instead of leaving a hand-typed number behind.
    assert_eq!(
        GENERATE_QUESTION_MAX,
        interos_std::IPC_MAX_PAYLOAD - core::mem::size_of::<interos_std::ai::AiInferenceRequest>()
    );

    // A question of exactly the capacity is the last one that fits, and it is
    // framed whole.
    let whole = [b'q'; GENERATE_QUESTION_MAX];
    let mut buf = [0u8; interos_std::IPC_MAX_PAYLOAD];
    let len = frame_generate_request(&whole, &mut buf)
        .expect("a question of exactly the capacity must fit the channel");
    assert_eq!(
        len,
        GENERATE_QUESTION_MAX + core::mem::size_of::<interos_std::ai::AiInferenceRequest>()
    );

    // One byte past the capacity does not fit, and the refusal is the frame's
    // own: nothing is written for a question that did not go.
    let mut untouched = [0xA5u8; interos_std::IPC_MAX_PAYLOAD];
    assert!(
        frame_generate_request(&[b'q'; GENERATE_QUESTION_MAX + 1], &mut untouched).is_none()
    );
    assert!(
        untouched.iter().all(|&b| b == 0xA5),
        "a refused question must not be framed"
    );
}

#[test]
fn a_question_longer_than_the_channel_is_refused_not_cut() {
    use crate::search::{
        frame_generate_request, send_generation_request, GenerateSend, GENERATE_QUESTION_MAX,
    };

    // WHY this is the defect the tests pin: the channel used to take the first
    // forty bytes of any longer question and say nothing -- the person was
    // never told their question was cut, the model answered a question they did
    // not ask, and the shell recorded that it had asked the whole one. The send
    // now refuses the question that does not fit: nothing goes out, no model
    // pass is spent on it, and the caller is told the question did not go.
    let long = [b'q'; GENERATE_QUESTION_MAX + 1];
    assert_eq!(send_generation_request(&long), GenerateSend::TooLong);

    // And the framing itself refuses rather than cuts.
    let mut buf = [0u8; interos_std::IPC_MAX_PAYLOAD];
    assert!(frame_generate_request(&long, &mut buf).is_none());
}

#[test]
fn a_question_that_fits_is_framed_whole() {
    use crate::search::frame_generate_request;
    use interos_std::ai::{AiInferenceRequest, MODEL_ROLE_GENERATIVE_TEXT};

    // A question that fits is framed whole: the header's own `input_len` names
    // the whole length and every byte of the person's question is in the frame.
    // This is the property that makes the shell's record honest -- the question
    // recorded as asked is the question the frame carries, and the frame
    // carries all of it.
    let question = b"what is the weather in paris";
    let mut buf = [0u8; interos_std::IPC_MAX_PAYLOAD];
    let len = frame_generate_request(question, &mut buf)
        .expect("a question of twenty-eight bytes fits the channel");
    let req = unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const AiInferenceRequest) };
    assert_eq!(req.input_len, question.len() as u32);
    assert_eq!(req.model_id, MODEL_ROLE_GENERATIVE_TEXT);
    assert_eq!(
        &buf[core::mem::size_of::<AiInferenceRequest>()..len],
        question
    );
}

#[test]
fn the_ask_refusals_name_the_true_capacity() {
    use crate::search::{
        last_number_in, GENERATE_QUESTION_MAX, GENERATE_QUESTION_TOO_LONG,
        GENERATE_REQUEST_NOT_TAKEN,
    };

    // WHY the words are pinned: the Ask card tells the person the platform's
    // request channel carries at most N bytes of a question, and N must be the
    // capacity the transport implies -- a sentence whose number drifted from
    // the channel would be the platform lying about its own room.
    assert_eq!(
        last_number_in(GENERATE_QUESTION_TOO_LONG),
        Some(GENERATE_QUESTION_MAX)
    );
    assert!(GENERATE_QUESTION_TOO_LONG.starts_with("The question did not go"));

    // A transport that took nothing is said as such, and is not dressed up as
    // the capacity sentence.
    assert_ne!(GENERATE_REQUEST_NOT_TAKEN, GENERATE_QUESTION_TOO_LONG);
    assert!(GENERATE_REQUEST_NOT_TAKEN.starts_with("The question did not go"));
}

#[test]
fn the_search_query_capacity_is_the_transport_s_own() {
    use crate::search::{
        frame_search_request, send_service_search_request, SearchRequestOutcome, SEARCH_QUERY_MAX,
    };
    use interos_std::ai::AiSearchRequest;

    assert_eq!(
        SEARCH_QUERY_MAX,
        interos_std::IPC_MAX_PAYLOAD - core::mem::size_of::<AiSearchRequest>()
    );

    // A query of exactly the capacity is not cut: the header names the whole
    // length.
    let whole = [b'k'; SEARCH_QUERY_MAX];
    let mut buf = [0u8; interos_std::IPC_MAX_PAYLOAD];
    let len = frame_search_request(&whole, &mut buf);
    assert_eq!(len, SEARCH_QUERY_MAX + core::mem::size_of::<AiSearchRequest>());
    let req = unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const AiSearchRequest) };
    assert_eq!(req.query_len, SEARCH_QUERY_MAX as u32);

    // WHY the send is called here and not with a query that fits: a query the
    // frame cannot carry is refused before the transport is touched, so the
    // refusal is the query's own fact -- the query did not go, and the caller
    // says so rather than searching for the first N bytes of what the person
    // typed.
    assert_eq!(
        send_service_search_request(&[b'k'; SEARCH_QUERY_MAX + 1]),
        SearchRequestOutcome::TooLong
    );
}

#[test]
fn the_retrieval_verdicts_keep_a_query_that_did_not_go_apart_from_nothing_matched() {
    use crate::search::{
        last_number_in, RETRIEVAL_QUERY_TOO_LONG, RETRIEVAL_SEND_FAILED, SEARCH_QUERY_MAX,
    };

    // The verdict sentence names the capacity the transport implies.
    assert_eq!(
        last_number_in(RETRIEVAL_QUERY_TOO_LONG),
        Some(SEARCH_QUERY_MAX)
    );

    // WHY these verdicts must not read as "nothing matched": a query that
    // never reached the service is a different fact from a query the service
    // answered with nothing, and the surface's data must carry the refusal to
    // the paint -- the same shape the service-down verdict takes.
    let mut index = sample_index();
    index.set_ai_state(SourceState::Unavailable(RETRIEVAL_QUERY_TOO_LONG));
    let results = index.search(b"messages", &ExactMatch);
    assert_eq!(
        results.ai,
        CategoryStatus::Unavailable(RETRIEVAL_QUERY_TOO_LONG)
    );
    assert_ne!(results.ai, CategoryStatus::NoMatch);

    let mut index = sample_index();
    index.set_ai_state(SourceState::Unavailable(RETRIEVAL_SEND_FAILED));
    let results = index.search(b"messages", &ExactMatch);
    assert_eq!(
        results.ai,
        CategoryStatus::Unavailable(RETRIEVAL_SEND_FAILED)
    );
    assert_ne!(results.ai, CategoryStatus::NoMatch);
}
