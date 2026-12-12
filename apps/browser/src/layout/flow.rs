// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Block and inline layout for the browser view.
//!
//! The engine turns a styled DOM into a display list: filled and outlined
//! rectangles, text runs, image slots and form fields. The renderer paints
//! that list; hit testing reads the link boxes and field rectangles from
//! it.
//!
//! The model is a deliberately small block layout: every block owns the
//! column it is given, inline content is wrapped into lines, lists get a
//! marker, tables divide their width equally between columns, and form
//! controls occupy a box in the line. A narrow flexbox subset (row/column
//! direction, `justify-content`, `gap`) and a narrow grid subset
//! (`grid-columns`, `gap`) are laid out by `layout_flex` / `layout_grid`.
//! Floats and margin collapsing are not implemented and are not approximated.

use crate::css;
use crate::std::design::font;
use super::dom::{Dom, NodeId, StrRef, NO_LINK};
use super::style::{self, BoxStyle, Display, FieldKind, InputType};

/// The most text runs one page's display list holds.
pub const MAX_TEXT_RUNS: usize = 4096;
/// The most rectangles (backgrounds, borders, rules) one list holds.
pub const MAX_RECTS: usize = 768;
/// The most images the layout places. This is the image policy's own
/// number, because the display list and the placer are two halves of one
/// promise: a page that reserves six slots and fetches eight is neither.
pub const MAX_IMAGES: usize = crate::images::MAX_INLINE_IMAGES;
/// The most form controls one page holds.
pub const MAX_FIELDS: usize = 48;
/// The most link boxes one page holds.
pub const MAX_LINK_BOXES: usize = 128;
/// How many inline segments are buffered before they are laid into lines.
///
/// WHY a buffer that is emptied as it fills: the list is one per page, not one
/// per block, so this bounds how much of a paragraph is held at a time and not
/// how long a paragraph can be. It used to be one list per block level, which
/// made the same number a bound on every paragraph on the page and a charge
/// against the app's stack at every level of nesting.
const MAX_SEGMENTS: usize = 512;
/// The deepest block nesting the layout descends.
///
/// This is a stack bound, not a document bound. Every block level costs a
/// frame holding a computed style (240 bytes) and a few cursors, so the app's
/// 256 KiB user stack carries this depth with room to spare now that the
/// segment list is one buffer for the page rather than one per level. A
/// deeper block is laid out through its nearest tracked ancestor and the
/// display list reports the block depth it ran out of.
const MAX_LAYOUT_DEPTH: usize = 32;
/// The width a form control takes when neither markup nor style names one.
const DEFAULT_FIELD_W: usize = 260;
/// The side of a checkbox or radio button.
const TOGGLE_FIELD_W: usize = 24;
/// The bullet a list item shows when its parent is not an ordered list.
const BULLET: &[u8] = "•".as_bytes();

/// Which of the layout's own budgets was reached.
///
/// WHY per budget and not one flag: `truncated` is the honest thing to show a
/// reader and the useless thing to show whoever has to fix the page. A page
/// that ran out of text runs and a page nested deeper than the layout descends
/// both say `true` today, and they need different budgets raised.
///
/// The low bits belong to the document tree and are ORed in from
/// [`super::dom`], so one value names every budget a page can hit.
pub const OVERFLOW_SEGMENTS: u32 = 1 << 8;
pub const OVERFLOW_BLOCK_DEPTH: u32 = 1 << 9;
pub const OVERFLOW_RUNS: u32 = 1 << 10;
pub const OVERFLOW_RECTS: u32 = 1 << 11;
pub const OVERFLOW_IMAGES: u32 = 1 << 12;
pub const OVERFLOW_FIELDS: u32 = 1 << 13;
pub const OVERFLOW_LINKS: u32 = 1 << 14;
pub const OVERFLOW_COORDS: u32 = 1 << 15;

/// Every budget a page can hit, with what ran out, ranked worst first.
///
/// WHY a table and not an `if` chain: the sentence drawn on the page and the
/// lines written to the serial log have to name the same budgets, and two
/// spellings of one list drift apart. The order is the ranking -- the first
/// entry whose bit is set is the one a reader hears about, because missing
/// content matters more than missing decoration.
pub const OVERFLOW_BUDGETS: &[(u32, &str)] = &[
    (
        super::dom::OVERFLOW_NODES,
        "The document is larger than this browser holds; the rest of it was not read.",
    ),
    (
        super::dom::OVERFLOW_TEXT,
        "The document has more words than this browser holds; some of them are missing.",
    ),
    (
        super::dom::OVERFLOW_DEPTH,
        "The page nests deeper than this browser reads; some elements are missing.",
    ),
    (
        OVERFLOW_BLOCK_DEPTH,
        "The page nests deeper than this browser lays out; some blocks are missing.",
    ),
    (
        OVERFLOW_SEGMENTS,
        "A paragraph here is longer than this browser measures; part of it is missing.",
    ),
    (
        OVERFLOW_RUNS,
        "The page has more text than this browser holds; some of it is missing.",
    ),
    (
        OVERFLOW_COORDS,
        "The page is longer than this browser can address; the rest is off the end.",
    ),
    (
        OVERFLOW_IMAGES,
        "The page has more images than this browser fetches; some are missing.",
    ),
    (
        OVERFLOW_LINKS,
        "The page has more links than this browser tracks; some cannot be tapped.",
    ),
    (
        OVERFLOW_FIELDS,
        "The page has more form controls than this browser holds; some are missing.",
    ),
    (
        super::dom::OVERFLOW_ATTRS,
        "The document has more attributes than this browser holds; some tags are unread.",
    ),
    (
        super::dom::OVERFLOW_CSS,
        "The document has more styling than this browser holds; some of it is unread.",
    ),
    (
        OVERFLOW_RECTS,
        "The page has more panels and borders than this browser paints.",
    ),
];

/// What to tell a reader about a page that did not all fit.
///
/// WHY one sentence: the note is drawn on the page, and a list of bit flags is
/// not a sentence. When several budgets were hit the reader hears about the
/// worst one; the serial log carries every one. The sentence itself is as long
/// as it needs to be -- [`note_break`] gives it the second line it asks for.
pub fn overflow_note(overflow: u32) -> &'static str {
    match OVERFLOW_BUDGETS.iter().find(|(bit, _)| overflow & *bit != 0) {
        Some((_, reason)) => reason,
        None => "The page reached a layout capacity; it is shown in part.",
    }
}

/// The rung the truncation note is drawn at.
const NOTE_SCALE: usize = 1;

/// The gap between the document's last box and the note's first line.
pub const NOTE_GAP: usize = 12;

/// Where a truncation note breaks onto its second line, as a byte offset into
/// it: the offset of the note's own length when one line carries the whole
/// sentence.
///
/// WHY the last word boundary whose line fits and not the first word that
/// does not: the break is chosen so the first line carries all it can, which
/// leaves the shortest possible tail -- the tail most likely to fit the column
/// too. Two lines is the design, so a tail that still overflows is a sentence
/// the gates report rather than a sentence clipped again.
///
/// WHY an offset into a `&'static str`: the note is asked for once per pixel
/// the reader paints, and this break is a walk of one sentence. Done at the
/// paint site it would be that walk per pixel, which is the cost this repo has
/// already learned not to pay twice -- see the memo in
/// `design::outline_text::run_box`.
///
/// WHY a byte offset that lands on a space: the break is at a word boundary,
/// so it never splits a character, and the two halves together are the whole
/// sentence. Not one word of what ran out is dropped to make the line fit.
pub fn note_break(note: &str, column: usize) -> usize {
    let bytes = note.as_bytes();
    // The common case is a sentence the column already holds, and one walk
    // says so instead of one walk per word.
    if font::measure(bytes, NOTE_SCALE) <= column {
        return bytes.len();
    }
    let mut split = bytes.len();
    let mut word_start = 0usize;
    while word_start < bytes.len() {
        let mut word_end = word_start;
        while word_end < bytes.len() && bytes[word_end] != b' ' {
            word_end += 1;
        }
        // A word that opens the sentence is on the first line whatever its
        // width: a second line cannot hold it either, and moving it would
        // only move the overflow.
        if word_start > 0
            && font::measure(&bytes[..word_start], NOTE_SCALE)
                + font::measure(&bytes[word_start..word_end], NOTE_SCALE)
                > column
        {
            split = word_start;
            break;
        }
        word_start = word_end + 1;
    }
    split
}

/// What a rectangle means to the renderer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RectKind {
    Fill,
    Outline,
    Rule,
}

/// One painted rectangle.
#[derive(Clone, Copy, Debug)]
pub struct RectItem {
    pub x: i16,
    pub y: i16,
    pub w: u16,
    pub h: u16,
    pub color: u32,
    pub kind: RectKind,
}

impl RectItem {
    pub const EMPTY: Self = Self {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
        color: 0,
        kind: RectKind::Fill,
    };
}

/// One run of text, positioned in the document column.
#[derive(Clone, Copy, Debug)]
pub struct TextRun {
    pub x: i16,
    pub y: i16,
    pub w: u16,
    pub h: u16,
    pub scale: u8,
    pub bold: bool,
    pub color: u32,
    pub has_color: bool,
    /// The bytes, when they come from the document.
    pub text: StrRef,
    /// A short literal (a list number or bullet), used instead of `text`.
    pub literal: [u8; 4],
    pub literal_len: u8,
    pub link: u8,
}

impl TextRun {
    pub const EMPTY: Self = Self {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
        scale: 1,
        bold: false,
        color: 0,
        has_color: false,
        text: StrRef::EMPTY,
        literal: [0; 4],
        literal_len: 0,
        link: NO_LINK,
    };

    pub fn bytes<'a>(&'a self, dom: &'a Dom) -> &'a [u8] {
        if self.literal_len > 0 {
            &self.literal[..self.literal_len as usize]
        } else {
            self.text.get(dom)
        }
    }
}

/// One image slot in the display list.
#[derive(Clone, Copy, Debug)]
pub struct ImageItem {
    pub x: i16,
    pub y: i16,
    pub w: u16,
    pub h: u16,
    /// The slot in the browser's placed-image array, or 255 for none.
    pub slot: u8,
    pub src: StrRef,
    pub alt: StrRef,
    pub link: u8,
    /// The size the markup asked for, zero where it asked for nothing. The
    /// fetched picture is scaled into this box; the width the layout had to
    /// assume in its place is not a size the author named.
    pub declared_w: u16,
    pub declared_h: u16,
}

impl ImageItem {
    pub const EMPTY: Self = Self {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
        slot: 255,
        src: StrRef::EMPTY,
        alt: StrRef::EMPTY,
        link: NO_LINK,
        declared_w: 0,
        declared_h: 0,
    };
}

/// What an earlier pass learned about one image slot.
///
/// WHY the layout needs to be told: whether a picture can be shown, and how
/// large it lands, is only known once its bytes have been fetched, and that
/// is after the column has already been laid out. The second pass uses what
/// was learned so nothing reserves room the page never fills.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ImageOutcome {
    /// Nothing is known yet, so the box the markup declared is kept.
    Unknown,
    /// The box the placed image needs, in pixels.
    Placed { w: usize, h: usize },
}

/// Every slot unknown: what a page is laid out with before its images have
/// been fetched.
pub const UNKNOWN_OUTCOMES: [ImageOutcome; MAX_IMAGES] = [ImageOutcome::Unknown; MAX_IMAGES];

/// One form control. The fields are what a submission would send.
#[derive(Clone, Copy, Debug)]
pub struct FieldItem {
    pub x: i16,
    pub y: i16,
    pub w: u16,
    pub h: u16,
    /// The element the control came from, so its form and options can be
    /// found in the tree when it is used.
    pub node: NodeId,
    pub kind: FieldKind,
    pub input: InputType,
    pub name: StrRef,
    pub value: StrRef,
    pub placeholder: StrRef,
    pub checked: bool,
    pub link: u8,
}

impl FieldItem {
    pub const EMPTY: Self = Self {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
        node: super::dom::NO_NODE,
        kind: FieldKind::None,
        input: InputType::Text,
        name: StrRef::EMPTY,
        value: StrRef::EMPTY,
        placeholder: StrRef::EMPTY,
        checked: false,
        link: NO_LINK,
    };
}

/// One tappable link area.
#[derive(Clone, Copy, Debug)]
pub struct LinkBox {
    pub x: i16,
    pub y: i16,
    pub w: u16,
    pub h: u16,
    pub link: u8,
}

impl LinkBox {
    pub const EMPTY: Self = Self {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
        link: NO_LINK,
    };

    pub fn contains(&self, x: usize, y: usize) -> bool {
        let (x, y) = (x as i32, y as i32);
        x >= self.x as i32
            && y >= self.y as i32
            && x < self.x as i32 + self.w as i32
            && y < self.y as i32 + self.h as i32
    }
}

/// How a form sends its fields.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FormMethod {
    Get,
    Post,
}

/// The first form on the page, if any.
#[derive(Clone, Copy, Debug)]
pub struct FormInfo {
    pub action: StrRef,
    pub method: FormMethod,
    pub present: bool,
}

impl FormInfo {
    pub const EMPTY: Self = Self {
        action: StrRef::EMPTY,
        method: FormMethod::Get,
        present: false,
    };
}

/// The complete display list for one page.
pub struct TextLayout {
    pub runs: [TextRun; MAX_TEXT_RUNS],
    pub run_count: usize,
    pub rects: [RectItem; MAX_RECTS],
    pub rect_count: usize,
    pub images: [ImageItem; MAX_IMAGES],
    pub image_count: usize,
    pub fields: [FieldItem; MAX_FIELDS],
    pub field_count: usize,
    pub links: [LinkBox; MAX_LINK_BOXES],
    pub link_count: usize,
    pub form: FormInfo,
    /// The document's height in pixels.
    pub height: u32,
    /// Whether a display-list, DOM or layout-depth capacity was reached.
    pub truncated: bool,
    /// Which capacities were reached, as the `OVERFLOW_*` bits of this module
    /// and [`super::dom`]. Zero exactly when `truncated` is false.
    pub overflow: u32,
    /// The byte offset in [`overflow_note(self.overflow)`] where the note's
    /// second line begins, and that sentence's own length when the reader's
    /// column carries it in one line.
    ///
    /// WHY stored on the display list: the painter asks for the note once per
    /// pixel it paints, and the break is a walk of the whole sentence. It is
    /// resolved here, when the page is laid out, so the screen reads an offset
    /// instead of measuring. See [`note_break`].
    pub note_split: u16,
}

impl TextLayout {
    pub const fn new() -> Self {
        Self {
            runs: [TextRun::EMPTY; MAX_TEXT_RUNS],
            run_count: 0,
            rects: [RectItem::EMPTY; MAX_RECTS],
            rect_count: 0,
            images: [ImageItem::EMPTY; MAX_IMAGES],
            image_count: 0,
            fields: [FieldItem::EMPTY; MAX_FIELDS],
            field_count: 0,
            links: [LinkBox::EMPTY; MAX_LINK_BOXES],
            link_count: 0,
            form: FormInfo::EMPTY,
            height: 0,
            truncated: false,
            overflow: 0,
            note_split: 0,
        }
    }

    pub fn clear(&mut self) {
        self.run_count = 0;
        self.rect_count = 0;
        self.image_count = 0;
        self.field_count = 0;
        self.link_count = 0;
        self.form = FormInfo::EMPTY;
        self.height = 0;
        self.truncated = false;
        self.overflow = 0;
        self.note_split = 0;
    }

    pub fn is_empty(&self) -> bool {
        self.run_count == 0
            && self.rect_count == 0
            && self.image_count == 0
            && self.field_count == 0
    }

    /// Resolves where the truncation note the reader will show breaks onto its
    /// second line, from the budget bits this list already carries.
    ///
    /// WHY a method rather than an inline expression at the paint site: the
    /// screen and the gate that proves the screen have to agree on one break,
    /// and a second implementation of the wrap proves nothing about what is
    /// drawn.
    pub fn resolve_note(&mut self) {
        let note = overflow_note(self.overflow);
        self.note_split = note_break(note, crate::CONTENT_WIDTH).min(u16::MAX as usize) as u16;
    }

    /// The truncation note as the reader draws it: its first line and its
    /// second, which is empty exactly when the sentence needed only one.
    ///
    /// WHY byte slices: the two halves of the sentence are ranges into the
    /// same `'static` string, so a note that wraps costs the app an offset and
    /// no allocation.
    pub fn note_lines(&self) -> (&'static str, &'static str) {
        let note = overflow_note(self.overflow);
        let split = (self.note_split as usize).min(note.len());
        match (note.get(..split), note.get(split..)) {
            (Some(first), Some(second)) => (first, second),
            _ => (note, ""),
        }
    }

    /// The strip the truncation note reserves below the document's last box.
    ///
    /// WHY derived from the type ladder: the note is a line of rung-one text
    /// per line it wraps to, and a height remembered from an earlier ladder
    /// scrolls the note off the end of the page it belongs to.
    pub fn note_reserve(&self) -> usize {
        let (_, second) = self.note_lines();
        let lines = 1 + usize::from(!second.is_empty());
        NOTE_GAP + lines * font::line_height(NOTE_SCALE)
    }

    /// The line box the note's `index`th line sits in, in document space.
    pub fn note_line_y(&self, index: usize) -> usize {
        self.height as usize + NOTE_GAP + index * font::line_height(NOTE_SCALE)
    }

    /// The link at a document-space point, if any.
    pub fn link_at(&self, x: usize, y: usize) -> Option<u8> {
        for link in &self.links[..self.link_count] {
            if link.contains(x, y) {
                return Some(link.link);
            }
        }
        None
    }

    /// The field at a document-space point, if any.
    pub fn field_at(&self, x: usize, y: usize) -> Option<usize> {
        for (index, field) in self.fields[..self.field_count].iter().enumerate() {
            let (x, y) = (x as i32, y as i32);
            if x >= field.x as i32
                && y >= field.y as i32
                && x < field.x as i32 + field.w as i32
                && y < field.y as i32 + field.h as i32
            {
                return Some(index);
            }
        }
        None
    }
}

impl Default for TextLayout {
    fn default() -> Self {
        Self::new()
    }
}

/// Lays `dom` out in a column `width` pixels wide.
pub fn build(dom: &Dom, sheet: &css::Stylesheet<'_>, width: usize, out: &mut TextLayout) {
    build_with_outcomes(dom, sheet, width, &UNKNOWN_OUTCOMES, out);
}

/// Lays `dom` out again, with the boxes its fetched images ended up needing.
///
/// WHY a second pass and not a patch: everything below an image sits where
/// the column put it, so when a picture lands at a different size than the
/// markup declared — or cannot be shown at all — only re-flowing moves the
/// text back under it. A patched box would leave the notice's card small and
/// the hole it was drawn in behind.
///
/// The slots keep their numbers between passes: they are handed out in
/// document order under the same cap, so the images already fetched still
/// line up with the display list that names them, and the second pass fetches
/// nothing.
pub fn build_with_outcomes(
    dom: &Dom,
    sheet: &css::Stylesheet<'_>,
    width: usize,
    outcomes: &[ImageOutcome],
    out: &mut TextLayout,
) {
    out.clear();
    let width = width.max(32);
    let mut builder = Builder {
        dom,
        sheet,
        outcomes,
        out,
        segs: Segs::new(),
        segs_base: 0,
        inline_depth: 0,
        overflow: dom.overflow(),
        max_bottom: 0,
    };
    let root = dom.root();
    if root == super::dom::NO_NODE {
        builder.finish(0);
        return;
    }
    let body = find_body(dom, root);
    let body_style = style::compute(dom, body, sheet, None);
    builder.layout_children(body, 0, 0, width, &body_style, 0);
    let height = builder.max_bottom.clamp(0, i32::MAX) as u32;
    builder.finish(height);
}

fn find_body(dom: &Dom, root: NodeId) -> NodeId {
    for (index, candidate) in dom.nodes().iter().enumerate() {
        if candidate.is_element() && candidate.tag.get(dom) == b"body" {
            return index as NodeId;
        }
    }
    root
}

struct Builder<'a, 's> {
    dom: &'a Dom,
    sheet: &'s css::Stylesheet<'s>,
    /// What the images of an earlier pass turned out to be, by slot.
    outcomes: &'a [ImageOutcome],
    out: &'a mut TextLayout,
    /// The inline segments collected but not yet laid into lines. One list
    /// for the whole page, emptied whenever it fills.
    segs: Segs,
    segs_base: usize,
    inline_depth: u8,
    overflow: u32,
    max_bottom: i32,
}

/// The column inline content is being collected into, and where it will land.
///
/// WHY this travels with the collector: a paragraph longer than the segment
/// list has to be laid into lines from inside the walk that is reading it, so
/// the walk needs the column and the line cursor, not just the list.
struct Flow {
    x: i32,
    width: usize,
    y: i32,
    pending_space: bool,
    text_align: style::TextAlign,
    min_line_height: i32,
    depth: usize,
}

impl Flow {
    const fn new(
        x: i32,
        y: i32,
        width: usize,
        text_align: style::TextAlign,
        min_line_height: i32,
        depth: usize,
    ) -> Self {
        Self {
            x,
            width,
            y,
            pending_space: false,
            text_align,
            min_line_height,
            depth,
        }
    }
}

/// One piece of inline content.
///
/// A field or image stores only its node: the segment list is on the
/// stack at every block level, so it must not carry a whole computed
/// style. `flush_inline` recomputes the two styles it needs.
#[derive(Clone, Copy)]
enum Seg {
    Word {
        text: StrRef,
        scale: u8,
        bold: bool,
        color: u32,
        has_color: bool,
        space_before: bool,
        nowrap: bool,
        link: u8,
    },
    Break,
    Field {
        node: NodeId,
        link: u8,
    },
    Image {
        node: NodeId,
        link: u8,
    },
    InlineBlock {
        node: NodeId,
        link: u8,
        space_before: bool,
        nowrap: bool,
    },
}

impl Seg {
    const EMPTY: Seg = Seg::Break;
}

struct Segs {
    items: [Seg; MAX_SEGMENTS],
    len: usize,
    overflowed: bool,
}

impl Segs {
    const fn new() -> Self {
        Self {
            items: [Seg::EMPTY; MAX_SEGMENTS],
            len: 0,
            overflowed: false,
        }
    }

    fn push(&mut self, seg: Seg) {
        if self.len < MAX_SEGMENTS {
            self.items[self.len] = seg;
            self.len += 1;
        } else {
            self.overflowed = true;
        }
    }

    fn is_full(&self) -> bool {
        self.len >= MAX_SEGMENTS
    }
}

impl<'a, 's> Builder<'a, 's> {
    /// Lays out a block container's children and returns the bottom edge.
    fn layout_children(
        &mut self,
        parent: NodeId,
        x: i32,
        y: i32,
        width: usize,
        parent_style: &BoxStyle,
        depth: usize,
    ) -> i32 {
        if depth > MAX_LAYOUT_DEPTH {
            self.note(OVERFLOW_BLOCK_DEPTH);
            return y;
        }
        let mut flow = Flow::new(
            x,
            y,
            width,
            parent_style.text_align,
            parent_style.effective_line_height(font::line_height(parent_style.scale as usize)),
            depth,
        );
        let ordered = self.dom.tag(parent).eq_ignore_ascii_case(b"ol");
        let mut list_index = 0usize;

        let mut child = self.dom.first_child(parent);
        while let Some(node) = child {
            let is_text = self.dom.node(node).is_text();
            let is_element = self.dom.node(node).is_element();
            if is_text {
                self.collect_text(node, parent_style, NO_LINK, &mut flow);
            } else if is_element {
                let style = style::compute(self.dom, node, self.sheet, Some(parent_style));
                if style.display == Display::None {
                } else if style.is_inline_level() {
                    self.collect_inline(node, parent_style, NO_LINK, &mut flow);
                } else {
                    self.note_overflow();
                    self.flush_inline(&mut flow);
                    flow.pending_space = false;
                    let is_item = style.display == Display::ListItem;
                    let marker = if is_item {
                        list_index += 1;
                        match style.list_style_type {
                            style::ListStyleType::None => Marker::None,
                            style::ListStyleType::Decimal => Marker::Number(list_index),
                            style::ListStyleType::Disc => {
                                if ordered {
                                    Marker::Number(list_index)
                                } else {
                                    Marker::Bullet
                                }
                            }
                        }
                    } else {
                        Marker::None
                    };
                    flow.y = self.layout_block(
                        node,
                        x,
                        flow.y,
                        width,
                        parent_style,
                        depth + 1,
                        marker,
                    );
                }
            }
            child = self.dom.next_sibling(node);
        }
        self.note_overflow();
        self.flush_inline(&mut flow);
        flow.y
    }

    /// Lays out one block-level element and returns the bottom edge.
    fn layout_block(
        &mut self,
        node: NodeId,
        x: i32,
        y: i32,
        width: usize,
        parent_style: &BoxStyle,
        depth: usize,
        marker: Marker,
    ) -> i32 {
        if depth > MAX_LAYOUT_DEPTH {
            self.note(OVERFLOW_BLOCK_DEPTH);
            return y;
        }
        let style = style::compute(self.dom, node, self.sheet, Some(parent_style));
        if style.display == Display::None {
            return y;
        }
        let tag = self.dom.tag(node);

        if tag.eq_ignore_ascii_case(b"form") && !self.out.form.present {
            self.out.form.present = true;
            if let Some(action) = self.dom.attr_ref(node, b"action") {
                self.out.form.action = action;
            }
            if self
                .dom
                .attr(node, b"method")
                .map_or(false, |m| m.eq_ignore_ascii_case(b"post"))
            {
                self.out.form.method = FormMethod::Post;
            }
        }

        let margin_top = style.margin_top.max(0) as i32;
        let margin_bottom = style.margin_bottom.max(0) as i32;
        let margin_left = style.margin_left.max(0) as i32;
        let margin_right = style.margin_right.max(0) as i32;
        let border = style.border as i32;
        let box_x = x + margin_left;
        let mut inner_w = (width as i32
            - margin_left
            - margin_right
            - style.padding_left as i32
            - style.padding_right as i32
            - border * 2)
            .max(32) as usize;
        if style.has_width && style.width > 0 {
            let specified = style.width as usize;
            if style.box_sizing == super::style::BoxSizing::BorderBox {
                let pad_border = style.padding_left as usize + style.padding_right as usize + (border as usize) * 2;
                inner_w = specified.saturating_sub(pad_border).max(16);
            } else {
                inner_w = specified.max(16);
            }
        }
        let pos_offset_x = match style.position {
            super::style::Position::Relative if style.has_left => style.left as i32,
            super::style::Position::Relative if style.has_right => -(style.right as i32),
            super::style::Position::Absolute if style.has_left => style.left as i32 - box_x,
            _ => 0,
        };
        let pos_offset_y = match style.position {
            super::style::Position::Relative if style.has_top => style.top as i32,
            super::style::Position::Relative if style.has_bottom => -(style.bottom as i32),
            super::style::Position::Absolute if style.has_top => style.top as i32 - (y + margin_top),
            _ => 0,
        };
        let content_x = box_x + border + style.padding_left as i32 + pos_offset_x;
        let top = y + margin_top + pos_offset_y;

        if tag.eq_ignore_ascii_case(b"hr") {
            let rule_y = top + 6;
            self.push_rect(
                content_x,
                rule_y,
                inner_w as u16,
                1,
                0xFF_D8D8D8,
                RectKind::Rule,
            );
            let bottom = rule_y + 1 + 6 + margin_bottom;
            self.bump(bottom);
            return bottom;
        }

        if style.display == Display::Field {
            let bottom = self.layout_field(node, &style, content_x, top, inner_w);
            self.bump(bottom + margin_bottom);
            return bottom + margin_bottom;
        }

        if style.display == Display::Table {
            let bottom = self.layout_table(node, &style, content_x, top, inner_w, depth + 1);
            self.bump(bottom + margin_bottom);
            return bottom + margin_bottom;
        }

        if style.display == Display::Flex {
            let bottom = self.layout_flex(node, &style, content_x, top, inner_w, depth + 1);
            let mut final_bottom = bottom + style.padding_bottom as i32 + border;
            if style.has_height && style.height > 0 {
                final_bottom = final_bottom.max(top + style.height as i32);
            }
            if style.css.has_background {
                self.push_rect(
                    box_x,
                    top,
                    (inner_w as i32
                        + style.padding_left as i32
                        + style.padding_right as i32
                        + border * 2) as u16,
                    (final_bottom - top).max(1) as u16,
                    style.css.background,
                    RectKind::Fill,
                );
            }
            if border > 0 {
                if let Some(color) = style.border_color() {
                    self.push_rect(
                        box_x,
                        top,
                        (inner_w as i32
                            + style.padding_left as i32
                            + style.padding_right as i32
                            + border * 2) as u16,
                        (final_bottom - top).max(1) as u16,
                        color,
                        RectKind::Outline,
                    );
                }
            }
            let result = final_bottom + margin_bottom;
            self.bump(result);
            return result;
        }

        if style.display == Display::Grid {
            let bottom = self.layout_grid(node, &style, content_x, top, inner_w, depth + 1);
            let mut final_bottom = bottom + style.padding_bottom as i32 + border;
            if style.has_height && style.height > 0 {
                final_bottom = final_bottom.max(top + style.height as i32);
            }
            if style.css.has_background {
                self.push_rect(
                    box_x,
                    top,
                    (inner_w as i32
                        + style.padding_left as i32
                        + style.padding_right as i32
                        + border * 2) as u16,
                    (final_bottom - top).max(1) as u16,
                    style.css.background,
                    RectKind::Fill,
                );
            }
            if border > 0 {
                if let Some(color) = style.border_color() {
                    self.push_rect(
                        box_x,
                        top,
                        (inner_w as i32
                            + style.padding_left as i32
                            + style.padding_right as i32
                            + border * 2) as u16,
                        (final_bottom - top).max(1) as u16,
                        color,
                        RectKind::Outline,
                    );
                }
            }
            let result = final_bottom + margin_bottom;
            self.bump(result);
            return result;
        }

        let top_pad = top + style.padding_top as i32 + border;
        if marker != Marker::None {
            self.push_marker(marker, content_x, top_pad, &style);
        }
        let mut bottom = if self.has_only_inline_children(node) {
            self.layout_inline_children(node, content_x, top_pad, inner_w, &style, depth + 1)
        } else {
            self.layout_children(node, content_x, top_pad, inner_w, &style, depth + 1)
        };
        bottom += style.padding_bottom as i32 + border;
        if style.has_height && style.height > 0 {
            bottom = bottom.max(top + style.height as i32);
        }
        if style.css.has_background {
            self.push_rect(
                box_x,
                top,
                (inner_w as i32
                    + style.padding_left as i32
                    + style.padding_right as i32
                    + border * 2) as u16,
                (bottom - top).max(1) as u16,
                style.css.background,
                RectKind::Fill,
            );
        }
        if border > 0 {
            if let Some(color) = style.border_color() {
                self.push_rect(
                    box_x,
                    top,
                    (inner_w as i32
                        + style.padding_left as i32
                        + style.padding_right as i32
                        + border * 2) as u16,
                    (bottom - top).max(1) as u16,
                    color,
                    RectKind::Outline,
                );
            }
        }
        let result = bottom + margin_bottom;
        self.bump(result);
        result
    }

    /// Lays out a container whose children are all inline content.
    fn layout_inline_children(
        &mut self,
        node: NodeId,
        x: i32,
        y: i32,
        width: usize,
        style: &BoxStyle,
        depth: usize,
    ) -> i32 {
        if depth > MAX_LAYOUT_DEPTH {
            self.note(OVERFLOW_BLOCK_DEPTH);
            return y;
        }
        let mut flow = Flow::new(
            x,
            y,
            width,
            style.text_align,
            style.effective_line_height(font::line_height(style.scale as usize)),
            depth,
        );
        let mut child = self.dom.first_child(node);
        while let Some(child_id) = child {
            let is_text = self.dom.node(child_id).is_text();
            if is_text {
                self.collect_text(child_id, style, NO_LINK, &mut flow);
            } else {
                self.collect_inline(child_id, style, NO_LINK, &mut flow);
            }
            child = self.dom.next_sibling(child_id);
        }
        self.note_overflow();
        self.flush_inline(&mut flow);
        flow.y
    }

    fn has_only_inline_children(&self, node: NodeId) -> bool {
        let mut child = self.dom.first_child(node);
        while let Some(id) = child {
            if self.dom.node(id).is_element() {
                let style = style::compute(self.dom, id, self.sheet, None);
                if style.display != Display::None && !style.is_inline_level() {
                    return false;
                }
            }
            child = self.dom.next_sibling(id);
        }
        true
    }

    fn layout_field(
        &mut self,
        node: NodeId,
        style: &BoxStyle,
        x: i32,
        y: i32,
        width: usize,
    ) -> i32 {
        let (w, h) = field_size(self.dom, node, style, width);
        let checked = self.dom.has_attr(node, b"checked");
        self.push_field(node, style, x, y, w, h, checked, self.link_of(node));
        if style.css.has_background {
            self.push_rect(x, y, w as u16, h as u16, style.css.background, RectKind::Fill);
        }
        if let Some(color) = style.border_color() {
            self.push_rect(x, y, w as u16, h as u16, color, RectKind::Outline);
        }
        y + h as i32 + style.margin_bottom as i32
    }

    fn layout_flex(
        &mut self,
        node: NodeId,
        parent_style: &BoxStyle,
        content_x: i32,
        top: i32,
        inner_w: usize,
        depth: usize,
    ) -> i32 {
        if depth > MAX_LAYOUT_DEPTH {
            self.note(OVERFLOW_BLOCK_DEPTH);
            return top;
        }
        #[derive(Clone, Copy)]
        enum FlexItem {
            Element(NodeId),
            Text(NodeId),
        }
        let mut children = [FlexItem::Element(super::dom::NO_NODE); 64];
        let mut child_count = 0usize;
        let mut child = self.dom.first_child(node);
        while let Some(c) = child {
            if self.dom.node(c).is_element() {
                let s = style::compute(self.dom, c, self.sheet, Some(parent_style));
                if s.display != Display::None && child_count < children.len() {
                    children[child_count] = FlexItem::Element(c);
                    child_count += 1;
                }
            } else if self.dom.node(c).is_text() {
                let txt = self.dom.text_of(c);
                if !txt.iter().all(|&b| is_html_space(b)) && child_count < children.len() {
                    children[child_count] = FlexItem::Text(c);
                    child_count += 1;
                }
            }
            child = self.dom.next_sibling(c);
        }

        if child_count == 0 {
            return top;
        }

        let gap = parent_style.gap as i32;

        match parent_style.flex_direction {
            super::style::FlexDirection::Column => {
                let mut curr_y = top;
                for (i, &item) in children[..child_count].iter().enumerate() {
                    if i > 0 {
                        curr_y += gap;
                    }
                    match item {
                        FlexItem::Element(c) => {
                            curr_y = self.layout_block(c, content_x, curr_y, inner_w, parent_style, depth, Marker::None);
                        }
                        FlexItem::Text(t) => {
                            let mut flow = Flow::new(
                                content_x,
                                curr_y,
                                inner_w,
                                parent_style.text_align,
                                parent_style.effective_line_height(font::line_height(parent_style.scale as usize)),
                                depth,
                            );
                            self.collect_text(t, parent_style, NO_LINK, &mut flow);
                            curr_y = self.flush_inline(&mut flow);
                            self.bump(curr_y);
                        }
                    }
                }
                curr_y
            }
            super::style::FlexDirection::Row => {
                let total_gaps = (child_count.saturating_sub(1) as i32) * gap;
                let avail_w = (inner_w as i32).saturating_sub(total_gaps).max(16) as usize;

                let mut desired = [0usize; 64];
                let mut is_fixed = [false; 64];
                for i in 0..child_count {
                    match children[i] {
                        FlexItem::Element(c) => {
                            let s = style::compute(self.dom, c, self.sheet, Some(parent_style));
                            let ml = s.margin_left.max(0) as usize;
                            let mr = s.margin_right.max(0) as usize;
                            let pl = s.padding_left.max(0) as usize;
                            let pr = s.padding_right.max(0) as usize;
                            let b2 = (s.border as usize) * 2;
                            if s.has_width && s.width > 0 {
                                let outer = if s.box_sizing == super::style::BoxSizing::BorderBox {
                                    s.width as usize + ml + mr
                                } else {
                                    s.width as usize + ml + mr + pl + pr + b2
                                };
                                desired[i] = outer.clamp(16, avail_w);
                                is_fixed[i] = true;
                            } else if s.display == Display::Field {
                                let (fw, _) = field_size(self.dom, c, &s, avail_w);
                                desired[i] = (fw + ml + mr).clamp(16, avail_w);
                            } else {
                                let content_w = self.measure_inline_width(c, &s, avail_w);
                                desired[i] = (content_w + ml + mr + pl + pr + b2).clamp(16, avail_w);
                            }
                        }
                        FlexItem::Text(t) => {
                            let bytes = self.dom.text_of(t);
                            let tw = font::measure(bytes, parent_style.scale as usize) as usize;
                            desired[i] = tw.clamp(8, avail_w);
                        }
                    }
                }

                let mut item_w = [0usize; 64];
                let sum_desired: usize = desired[..child_count].iter().sum();
                if sum_desired <= avail_w {
                    item_w[..child_count].copy_from_slice(&desired[..child_count]);
                } else {
                    let fixed_sum: usize = (0..child_count)
                        .filter(|&i| is_fixed[i])
                        .map(|i| desired[i])
                        .sum();
                    let auto_count = (0..child_count).filter(|&i| !is_fixed[i]).count();
                    if auto_count == 0 || fixed_sum >= avail_w {
                        let fair = (avail_w / child_count).max(16);
                        for w in &mut item_w[..child_count] {
                            *w = fair;
                        }
                    } else {
                        let rem = avail_w - fixed_sum;
                        let fair = (rem / auto_count).max(16);
                        let mut small_sum = 0usize;
                        let mut large_count = 0usize;
                        for i in 0..child_count {
                            if is_fixed[i] {
                                item_w[i] = desired[i];
                            } else if desired[i] <= fair {
                                item_w[i] = desired[i];
                                small_sum += desired[i];
                            } else {
                                large_count += 1;
                            }
                        }
                        if large_count > 0 {
                            let large_w = (rem.saturating_sub(small_sum) / large_count).max(16);
                            for i in 0..child_count {
                                if !is_fixed[i] && item_w[i] == 0 {
                                    item_w[i] = large_w;
                                }
                            }
                        }
                    }
                }

                let total_content_w: i32 = item_w[..child_count].iter().map(|&w| w as i32).sum::<i32>() + total_gaps;
                let free_space = (inner_w as i32).saturating_sub(total_content_w).max(0);

                let start_offset = match parent_style.justify_content {
                    super::style::JustifyContent::Center => free_space / 2,
                    super::style::JustifyContent::FlexEnd => free_space,
                    _ => 0,
                };

                let extra_gap = if parent_style.justify_content == super::style::JustifyContent::SpaceBetween && child_count > 1 {
                    free_space / (child_count as i32 - 1)
                } else {
                    0
                };

                let mut spans = [(0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, top); 64];
                let mut max_bottom = top;
                let mut curr_x = content_x + start_offset;

                for i in 0..child_count {
                    let r0 = self.out.run_count;
                    let q0 = self.out.rect_count;
                    let f0 = self.out.field_count;
                    let m0 = self.out.image_count;
                    let l0 = self.out.link_count;
                    let w = item_w[i].max(8);
                    let child_bottom = match children[i] {
                        FlexItem::Element(c) => self.layout_block(c, curr_x, top, w, parent_style, depth, Marker::None),
                        FlexItem::Text(t) => {
                            let mut flow = Flow::new(
                                curr_x,
                                top,
                                w,
                                parent_style.text_align,
                                parent_style.effective_line_height(font::line_height(parent_style.scale as usize)),
                                depth,
                            );
                            self.collect_text(t, parent_style, NO_LINK, &mut flow);
                            let b = self.flush_inline(&mut flow);
                            self.bump(b);
                            b
                        }
                    };
                    spans[i] = (
                        r0, self.out.run_count,
                        q0, self.out.rect_count,
                        f0, self.out.field_count,
                        m0, self.out.image_count,
                        l0, self.out.link_count,
                        child_bottom,
                    );
                    max_bottom = max_bottom.max(child_bottom);
                    curr_x += w as i32 + gap + extra_gap;
                }

                if matches!(
                    parent_style.align_items,
                    super::style::AlignItems::Center | super::style::AlignItems::FlexEnd
                ) {
                    for &(r0, r1, q0, q1, f0, f1, m0, m1, l0, l1, cb) in &spans[..child_count] {
                        let dy = match parent_style.align_items {
                            super::style::AlignItems::Center => (max_bottom - cb).max(0) / 2,
                            super::style::AlignItems::FlexEnd => (max_bottom - cb).max(0),
                            _ => 0,
                        };
                        if dy > 0 {
                            self.shift_items_xy(r0, r1, q0, q1, f0, f1, m0, m1, l0, l1, 0, dy);
                        }
                    }
                }
                max_bottom
            }
        }
    }

    fn layout_grid(
        &mut self,
        node: NodeId,
        parent_style: &BoxStyle,
        content_x: i32,
        top: i32,
        inner_w: usize,
        depth: usize,
    ) -> i32 {
        if depth > MAX_LAYOUT_DEPTH {
            self.note(OVERFLOW_BLOCK_DEPTH);
            return top;
        }
        let mut children = [super::dom::NO_NODE; 64];
        let mut child_count = 0usize;
        let mut child = self.dom.first_child(node);
        while let Some(c) = child {
            if self.dom.node(c).is_element() {
                let s = style::compute(self.dom, c, self.sheet, Some(parent_style));
                if s.display != Display::None {
                    if child_count < children.len() {
                        children[child_count] = c;
                        child_count += 1;
                    }
                }
            }
            child = self.dom.next_sibling(c);
        }

        if child_count == 0 {
            return top;
        }

        let cols = (parent_style.grid_columns as usize).max(1).min(16);
        let gap = parent_style.gap as i32;
        let total_gaps = (cols.saturating_sub(1) as i32) * gap;
        let avail_w = (inner_w as i32).saturating_sub(total_gaps).max(16) as usize;
        let col_w = (avail_w / cols).max(16);

        let mut curr_row_top = top;
        let mut row_max_bottom = top;

        for (i, &c) in children[..child_count].iter().enumerate() {
            let col = i % cols;
            if i > 0 && col == 0 {
                curr_row_top = row_max_bottom + gap;
                row_max_bottom = curr_row_top;
            }

            let child_x = content_x + (col as i32) * (col_w as i32 + gap);
            let child_bottom = self.layout_block(c, child_x, curr_row_top, col_w, parent_style, depth, Marker::None);
            row_max_bottom = row_max_bottom.max(child_bottom);
        }

        row_max_bottom
    }

    fn layout_table(
        &mut self,
        node: NodeId,
        style: &BoxStyle,
        x: i32,
        y: i32,
        width: usize,
        depth: usize,
    ) -> i32 {
        if depth > MAX_LAYOUT_DEPTH {
            self.note(OVERFLOW_BLOCK_DEPTH);
            return y;
        }
        let mut rows = [super::dom::NO_NODE; 64];
        let mut row_count = 0usize;
        let mut child = self.dom.first_child(node);
        while let Some(id) = child {
            let tag = self.dom.tag(id);
            if tag.eq_ignore_ascii_case(b"tr") {
                if row_count < rows.len() {
                    rows[row_count] = id;
                    row_count += 1;
                }
            } else if tag.eq_ignore_ascii_case(b"thead")
                || tag.eq_ignore_ascii_case(b"tbody")
                || tag.eq_ignore_ascii_case(b"tfoot")
            {
                let mut inner = self.dom.first_child(id);
                while let Some(row) = inner {
                    if self.dom.tag(row).eq_ignore_ascii_case(b"tr") {
                        if row_count < rows.len() {
                            rows[row_count] = row;
                            row_count += 1;
                        }
                    }
                    inner = self.dom.next_sibling(row);
                }
            }
            child = self.dom.next_sibling(id);
        }
        if row_count == 0 {
            return y;
        }

        let mut columns = 1usize;
        for &row in &rows[..row_count] {
            let mut cells = 0usize;
            let mut cell = self.dom.first_child(row);
            while let Some(id) = cell {
                let tag = self.dom.tag(id);
                if tag == b"td" || tag == b"th" {
                    cells += 1;
                }
                cell = self.dom.next_sibling(id);
            }
            columns = columns.max(cells);
        }
        columns = columns.min(8).max(1);
        let cell_w = (width / columns).max(24);

        let mut cursor_y = y;
        for &row in &rows[..row_count] {
            let row_bottom =
                self.layout_table_row(row, x, cursor_y, cell_w, width, style, depth + 1);
            cursor_y = row_bottom;
        }
        cursor_y
    }

    fn layout_table_row(
        &mut self,
        row: NodeId,
        x: i32,
        y: i32,
        cell_w: usize,
        row_width: usize,
        table_style: &BoxStyle,
        depth: usize,
    ) -> i32 {
        if depth > MAX_LAYOUT_DEPTH {
            self.note(OVERFLOW_BLOCK_DEPTH);
            return y;
        }
        let mut column = 0usize;
        let mut row_bottom = y;
        let mut cell = self.dom.first_child(row);
        while let Some(id) = cell {
            let tag = self.dom.tag(id);
            if tag == b"td" || tag == b"th" {
                let span = self
                    .dom
                    .attr(id, b"colspan")
                    .and_then(parse_small)
                    .unwrap_or(1)
                    .clamp(1, 4);
                let w = (cell_w * span).min(row_width.saturating_sub(column * cell_w));
                let cell_x = x + (column * cell_w) as i32;
                let bottom = self.layout_block(
                    id,
                    cell_x,
                    y,
                    w.max(24),
                    table_style,
                    depth + 1,
                    Marker::None,
                );
                row_bottom = row_bottom.max(bottom);
                column += span;
            }
            cell = self.dom.next_sibling(id);
        }
        row_bottom
    }

    fn collect_inline(
        &mut self,
        node: NodeId,
        parent_style: &BoxStyle,
        parent_link: u8,
        flow: &mut Flow,
    ) {
        let style = style::compute(self.dom, node, self.sheet, Some(parent_style));
        if style.display == Display::None {
            return;
        }
        let link = self.link_of(node);
        let link = if link != NO_LINK { link } else { parent_link };
        let tag = self.dom.tag(node);

        if tag.eq_ignore_ascii_case(b"br") {
            self.push_seg(flow, Seg::Break);
            flow.pending_space = false;
            return;
        }
        if tag.eq_ignore_ascii_case(b"img") {
            self.push_seg(flow, Seg::Image { node, link });
            flow.pending_space = false;
            return;
        }
        if style.display == Display::Field {
            self.push_seg(flow, Seg::Field { node, link });
            flow.pending_space = false;
            return;
        }
        if style.display == Display::InlineBlock {
            let space_before = flow.pending_space && self.segs.len > self.segs_base;
            let nowrap = style.white_space == style::WhiteSpace::Nowrap;
            flow.pending_space = false;
            self.push_seg(
                flow,
                Seg::InlineBlock {
                    node,
                    link,
                    space_before,
                    nowrap,
                },
            );
            flow.pending_space = true;
            return;
        }
        if style.preformatted {
            let mut child = self.dom.first_child(node);
            while let Some(id) = child {
                let is_text = self.dom.node(id).is_text();
                if is_text {
                    self.collect_preformatted(id, &style, link, flow);
                } else {
                    self.collect_inline(id, &style, link, flow);
                }
                child = self.dom.next_sibling(id);
            }
            return;
        }
        let mut child = self.dom.first_child(node);
        while let Some(id) = child {
            let is_text = self.dom.node(id).is_text();
            if is_text {
                self.collect_text(id, &style, link, flow);
            } else {
                self.collect_inline(id, &style, link, flow);
            }
            child = self.dom.next_sibling(id);
        }
        // WHY a separator is owed on leaving an inline element too: minified and
        // framework markup puts adjacent inline elements together with no
        // whitespace between them, and `pending_space` was only ever set from a
        // space inside a text node. `<span>Rust</span><span>Microkernel</span>`
        // therefore produced two runs but no gap, and the page read
        // "RustMicrokernel". Owing the space on both ends of the element makes
        // the boundary itself the separator, which is what the reader path
        // already does.
        flow.pending_space = true;
    }

    fn collect_text(&mut self, node: NodeId, style: &BoxStyle, link: u8, flow: &mut Flow) {
        let text_ref = self.dom.node(node).text;
        let bytes = text_ref.get(self.dom);
        if bytes.is_empty() {
            return;
        }
        if style.preformatted {
            self.collect_preformatted(node, style, link, flow);
            return;
        }
        let mut i = 0usize;
        let n = bytes.len();
        while i < n {
            let b = bytes[i];
            if is_html_space(b) {
                if self.segs.len > self.segs_base {
                    flow.pending_space = true;
                }
                i += 1;
                continue;
            }
            let start = i;
            while i < n && !is_html_space(bytes[i]) {
                i += 1;
            }
            let word = StrRef {
                start: text_ref.start + start as u32,
                len: (i - start).min(u16::MAX as usize) as u16,
            };
            let space_before = flow.pending_space && self.segs.len > self.segs_base;
            let nowrap = style.white_space == style::WhiteSpace::Nowrap;
            flow.pending_space = false;
            self.push_seg(
                flow,
                Seg::Word {
                    text: word,
                    scale: style.scale,
                    bold: style.bold,
                    color: style.css.color,
                    has_color: style.css.has_color,
                    space_before,
                    nowrap,
                    link,
                },
            );
        }
    }

    fn collect_preformatted(&mut self, node: NodeId, style: &BoxStyle, link: u8, flow: &mut Flow) {
        let text_ref = self.dom.node(node).text;
        let bytes = text_ref.get(self.dom);
        let mut start = 0usize;
        for (index, &b) in bytes.iter().enumerate() {
            if b == b'\n' {
                if index > start {
                    self.push_seg(
                        flow,
                        Seg::Word {
                            text: StrRef {
                                start: text_ref.start + start as u32,
                                len: (index - start).min(u16::MAX as usize) as u16,
                            },
                            scale: style.scale,
                            bold: style.bold,
                            color: style.css.color,
                            has_color: style.css.has_color,
                            space_before: false,
                            nowrap: false,
                            link,
                        },
                    );
                }
                self.push_seg(flow, Seg::Break);
                start = index + 1;
            }
        }
        if start < bytes.len() {
            self.push_seg(
                flow,
                Seg::Word {
                    text: StrRef {
                        start: text_ref.start + start as u32,
                        len: (bytes.len() - start).min(u16::MAX as usize) as u16,
                    },
                    scale: style.scale,
                    bold: style.bold,
                    color: style.css.color,
                    has_color: style.css.has_color,
                    space_before: false,
                    nowrap: false,
                    link,
                },
            );
        }
    }

    /// Places collected inline segments into lines and clears the list.
    ///
    /// WHY this is the only place the line cursor moves: a collector that runs
    /// out of room mid-paragraph calls it, and the next collection resumes from
    /// the line this one ended, so a paragraph of any length flows.
    fn flush_inline(&mut self, flow: &mut Flow) -> i32 {
        let segs_start = self.segs_base;
        let segs_end = self.segs.len;
        if segs_start >= segs_end {
            return flow.y;
        }
        self.inline_depth = self.inline_depth.saturating_add(1);
        let dom = self.dom;
        let width = flow.width;
        let left = flow.x;
        let right = flow.x + width as i32;
        let mut line_x = left;
        let mut line_y = flow.y;
        let mut line_h = 0i32;
        let mut emitted = false;

        let mut line_r0 = self.out.run_count;
        let mut line_q0 = self.out.rect_count;
        let mut line_f0 = self.out.field_count;
        let mut line_m0 = self.out.image_count;
        let mut ib_links = [(NO_LINK, 0i32, 0i32, 0i32, 0i32); 16];
        let mut ib_link_count = 0usize;

        let mut index = segs_start;
        while index < segs_end {
            let seg = self.segs.items[index];
            index += 1;
            match seg {
                Seg::Break => {
                    self.finalize_inline_line(
                        flow,
                        line_x,
                        line_r0,
                        line_q0,
                        line_f0,
                        line_m0,
                        &ib_links[..ib_link_count],
                    );
                    line_y += line_h.max(flow.min_line_height).max(1);
                    line_x = left;
                    line_h = 0;
                    line_r0 = self.out.run_count;
                    line_q0 = self.out.rect_count;
                    line_f0 = self.out.field_count;
                    line_m0 = self.out.image_count;
                    ib_link_count = 0;
                }
                Seg::Word {
                    text,
                    scale,
                    bold,
                    color,
                    has_color,
                    space_before,
                    nowrap,
                    link,
                } => {
                    let bytes = text.get(dom);
                    if bytes.is_empty() {
                        continue;
                    }
                    let word_w = font::measure(bytes, scale as usize) as i32;
                    let space_w = if space_before {
                        font::measure(b" ", scale as usize) as i32
                    } else {
                        0
                    };
                    if !nowrap && line_x > left && line_x + space_w + word_w > right {
                        self.finalize_inline_line(
                            flow,
                            line_x,
                            line_r0,
                            line_q0,
                            line_f0,
                            line_m0,
                            &ib_links[..ib_link_count],
                        );
                        line_y += line_h.max(flow.min_line_height).max(1);
                        line_x = left;
                        line_h = 0;
                        line_r0 = self.out.run_count;
                        line_q0 = self.out.rect_count;
                        line_f0 = self.out.field_count;
                        line_m0 = self.out.image_count;
                        ib_link_count = 0;
                    } else if space_w > 0 && line_x > left {
                        line_x += space_w;
                    }
                    if word_w <= right - left || nowrap {
                        let h = font::line_height(scale as usize).max(1) as i32;
                        self.push_run(
                            line_x,
                            line_y,
                            word_w.max(1) as u16,
                            h as u16,
                            scale,
                            bold,
                            color,
                            has_color,
                            text,
                            [0; 4],
                            0,
                            link,
                        );
                        line_x += word_w;
                        line_h = line_h.max(h);
                        emitted = true;
                    } else {
                        // A word wider than the column is broken at a
                        // character boundary, never inside a character.
                        let mut start = 0usize;
                        while start < bytes.len() {
                            let mut end = start;
                            let mut w = 0usize;
                            while end < bytes.len() {
                                let step = utf8_len(bytes[end]);
                                let next = (end + step).min(bytes.len());
                                let cw = font::measure(&bytes[end..next], scale as usize);
                                if w + cw > width && end > start {
                                    break;
                                }
                                w += cw;
                                end = next;
                            }
                            if end == start {
                                end = (start + 1).min(bytes.len());
                            }
                            let piece = StrRef {
                                start: text.start + start as u32,
                                len: (end - start).min(u16::MAX as usize) as u16,
                            };
                            let h = font::line_height(scale as usize).max(1) as i32;
                            self.push_run(
                                line_x,
                                line_y,
                                w.max(1) as u16,
                                h as u16,
                                scale,
                                bold,
                                color,
                                has_color,
                                piece,
                                [0; 4],
                                0,
                                link,
                            );
                            start = end;
                            emitted = true;
                            line_h = line_h.max(h);
                            if start < bytes.len() {
                                self.finalize_inline_line(
                                    flow,
                                    line_x + w as i32,
                                    line_r0,
                                    line_q0,
                                    line_f0,
                                    line_m0,
                                    &ib_links[..ib_link_count],
                                );
                                line_y += line_h.max(flow.min_line_height).max(1);
                                line_x = left;
                                line_h = 0;
                                line_r0 = self.out.run_count;
                                line_q0 = self.out.rect_count;
                                line_f0 = self.out.field_count;
                                line_m0 = self.out.image_count;
                                ib_link_count = 0;
                            } else {
                                line_x += w as i32;
                            }
                        }
                    }
                }
                Seg::Field { node, link } => {
                    let style = style::compute(dom, node, self.sheet, None);
                    let (w, h) = field_size(dom, node, &style, width);
                    if line_x > left && line_x + w as i32 > right {
                        self.finalize_inline_line(
                            flow,
                            line_x,
                            line_r0,
                            line_q0,
                            line_f0,
                            line_m0,
                            &ib_links[..ib_link_count],
                        );
                        line_y += line_h.max(flow.min_line_height).max(1);
                        line_x = left;
                        line_h = 0;
                        line_r0 = self.out.run_count;
                        line_q0 = self.out.rect_count;
                        line_f0 = self.out.field_count;
                        line_m0 = self.out.image_count;
                        ib_link_count = 0;
                    }
                    let checked = dom.has_attr(node, b"checked");
                    self.push_field(node, &style, line_x, line_y, w, h, checked, link);
                    if let Some(color) = style.border_color() {
                        self.push_rect(
                            line_x,
                            line_y,
                            w as u16,
                            h as u16,
                            color,
                            RectKind::Outline,
                        );
                    }
                    line_x += w as i32;
                    line_h = line_h.max(h as i32);
                    emitted = true;
                }
                Seg::Image { node, link } => {
                    let style = style::compute(dom, node, self.sheet, None);
                    let slot = self.place_image(style.src);
                    let (w, h) = self.image_box(slot, &style, width);
                    if line_x > left && line_x + w as i32 > right {
                        self.finalize_inline_line(
                            flow,
                            line_x,
                            line_r0,
                            line_q0,
                            line_f0,
                            line_m0,
                            &ib_links[..ib_link_count],
                        );
                        line_y += line_h.max(flow.min_line_height).max(1);
                        line_x = left;
                        line_h = 0;
                        line_r0 = self.out.run_count;
                        line_q0 = self.out.rect_count;
                        line_f0 = self.out.field_count;
                        line_m0 = self.out.image_count;
                        ib_link_count = 0;
                    }
                    let (used_w, used_h) =
                        self.push_image(line_x, line_y, w, h, slot, &style, link);
                    line_x += used_w;
                    line_h = line_h.max(used_h.max(1));
                    emitted = true;
                }
                Seg::InlineBlock {
                    node,
                    link,
                    space_before,
                    nowrap,
                } => {
                    let style = style::compute(dom, node, self.sheet, None);
                    let ml = style.margin_left.max(0) as usize;
                    let mr = style.margin_right.max(0) as usize;
                    let pl = style.padding_left.max(0) as usize;
                    let pr = style.padding_right.max(0) as usize;
                    let b2 = (style.border as usize) * 2;
                    let outer_w = if style.has_width && style.width > 0 {
                        if style.box_sizing == super::style::BoxSizing::BorderBox {
                            style.width as usize + ml + mr
                        } else {
                            style.width as usize + ml + mr + pl + pr + b2
                        }
                    } else {
                        let content_w = self.measure_inline_width(node, &style, width);
                        content_w + ml + mr + pl + pr + b2
                    }
                    .clamp(16, width);
                    let space_w = if space_before && line_x > left {
                        font::measure(b" ", style.scale as usize) as i32
                    } else {
                        0
                    };
                    if !nowrap && line_x > left && line_x + space_w + outer_w as i32 > right {
                        self.finalize_inline_line(
                            flow,
                            line_x,
                            line_r0,
                            line_q0,
                            line_f0,
                            line_m0,
                            &ib_links[..ib_link_count],
                        );
                        line_y += line_h.max(flow.min_line_height).max(1);
                        line_x = left;
                        line_h = 0;
                        line_r0 = self.out.run_count;
                        line_q0 = self.out.rect_count;
                        line_f0 = self.out.field_count;
                        line_m0 = self.out.image_count;
                        ib_link_count = 0;
                    } else if space_w > 0 && line_x > left {
                        line_x += space_w;
                    }
                    let mut stub_parent = BoxStyle::EMPTY;
                    stub_parent.text_align = flow.text_align;
                    self.segs_base = segs_end;
                    let ib_bottom = self.layout_block(
                        node,
                        line_x,
                        line_y,
                        outer_w,
                        &stub_parent,
                        flow.depth + 1,
                        Marker::None,
                    );
                    self.segs_base = segs_start;
                    let ib_h = (ib_bottom - line_y).max(1);
                    if link != NO_LINK && ib_link_count < ib_links.len() {
                        ib_links[ib_link_count] = (link, line_x, line_y, outer_w as i32, ib_h);
                        ib_link_count += 1;
                    }
                    line_x += outer_w as i32;
                    line_h = line_h.max(ib_h);
                    emitted = true;
                }
            }
        }
        self.finalize_inline_line(
            flow,
            line_x,
            line_r0,
            line_q0,
            line_f0,
            line_m0,
            &ib_links[..ib_link_count],
        );
        self.segs.len = segs_start;
        self.segs.overflowed = false;
        self.inline_depth = self.inline_depth.saturating_sub(1);
        if emitted {
            flow.y = line_y + line_h.max(flow.min_line_height).max(1);
        }
        flow.pending_space = false;
        flow.y
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_inline_line(
        &mut self,
        flow: &Flow,
        line_end_x: i32,
        r0: usize,
        q0: usize,
        f0: usize,
        m0: usize,
        ib_links: &[(u8, i32, i32, i32, i32)],
    ) {
        let r1 = self.out.run_count;
        let q1 = self.out.rect_count;
        let f1 = self.out.field_count;
        let m1 = self.out.image_count;
        let used_w = line_end_x - flow.x;
        let free_w = (flow.width as i32).saturating_sub(used_w).max(0);
        let shift = match flow.text_align {
            style::TextAlign::Left => 0,
            style::TextAlign::Center => free_w / 2,
            style::TextAlign::Right => free_w,
        };
        if shift > 0 {
            self.shift_items_xy(r0, r1, q0, q1, f0, f1, m0, m1, 0, 0, shift, 0);
        }
        if self.inline_depth == 1 {
            for i in r0..r1 {
                let r = self.out.runs[i];
                self.expand_link(r.link, r.x as i32, r.y as i32, r.w as i32, r.h as i32);
            }
            for i in f0..f1 {
                let f = self.out.fields[i];
                self.expand_link(f.link, f.x as i32, f.y as i32, f.w as i32, f.h as i32);
            }
            for i in m0..m1 {
                let m = self.out.images[i];
                self.expand_link(m.link, m.x as i32, m.y as i32, m.w as i32, m.h as i32);
            }
            for &(link, x, y, w, h) in ib_links {
                self.expand_link(link, x + shift, y, w, h);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn shift_items_xy(
        &mut self,
        r0: usize,
        r1: usize,
        q0: usize,
        q1: usize,
        f0: usize,
        f1: usize,
        m0: usize,
        m1: usize,
        l0: usize,
        l1: usize,
        dx: i32,
        dy: i32,
    ) {
        let clamp16 = |v: i32| v.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        for r in &mut self.out.runs[r0..r1.min(self.out.run_count)] {
            r.x = clamp16(r.x as i32 + dx);
            r.y = clamp16(r.y as i32 + dy);
        }
        for q in &mut self.out.rects[q0..q1.min(self.out.rect_count)] {
            q.x = clamp16(q.x as i32 + dx);
            q.y = clamp16(q.y as i32 + dy);
        }
        for f in &mut self.out.fields[f0..f1.min(self.out.field_count)] {
            f.x = clamp16(f.x as i32 + dx);
            f.y = clamp16(f.y as i32 + dy);
        }
        for m in &mut self.out.images[m0..m1.min(self.out.image_count)] {
            m.x = clamp16(m.x as i32 + dx);
            m.y = clamp16(m.y as i32 + dy);
        }
        for l in &mut self.out.links[l0..l1.min(self.out.link_count)] {
            l.x = clamp16(l.x as i32 + dx);
            l.y = clamp16(l.y as i32 + dy);
        }
    }

    fn measure_inline_width(&self, node: NodeId, style: &BoxStyle, max_w: usize) -> usize {
        self.measure_inline_width_inner(node, style, max_w, 0)
            .min(max_w)
    }

    fn measure_inline_width_inner(
        &self,
        node: NodeId,
        style: &BoxStyle,
        max_w: usize,
        depth: usize,
    ) -> usize {
        if depth >= 8 {
            return 0;
        }
        let mut total = 0usize;
        let mut cur = self.dom.first_child(node);
        let mut guard = 0usize;
        while let Some(cid) = cur {
            if guard > self.dom.node_count() {
                break;
            }
            guard += 1;
            if self.dom.node(cid).is_text() {
                let bytes = self.dom.text_of(cid);
                let mut i = 0usize;
                let mut had_space = false;
                while i < bytes.len() {
                    while i < bytes.len() && is_html_space(bytes[i]) {
                        had_space = true;
                        i += 1;
                    }
                    if i >= bytes.len() {
                        break;
                    }
                    let start = i;
                    while i < bytes.len() && !is_html_space(bytes[i]) {
                        i += 1;
                    }
                    if total > 0 && had_space {
                        total += font::measure(b" ", style.scale as usize);
                    }
                    total += font::measure(&bytes[start..i], style.scale as usize);
                    had_space = false;
                }
            } else if self.dom.node(cid).is_element() {
                let cs = style::compute(self.dom, cid, self.sheet, Some(style));
                if cs.display != Display::None {
                    if cs.display == Display::Field {
                        total += field_size(self.dom, cid, &cs, max_w).0;
                    } else if self.dom.tag(cid).eq_ignore_ascii_case(b"img") {
                        total += if cs.width > 0 { cs.width as usize } else { 120 };
                    } else if cs.has_width && cs.width > 0 {
                        total += cs.width as usize;
                    } else {
                        let inner = self.measure_inline_width_inner(cid, &cs, max_w, depth + 1);
                        let chrome = cs.padding_left.max(0) as usize
                            + cs.padding_right.max(0) as usize
                            + (cs.border as usize) * 2;
                        total += inner + chrome;
                    }
                }
            }
            if total >= max_w {
                return max_w;
            }
            cur = self.dom.next_sibling(cid);
        }
        total
    }

    fn push_marker(&mut self, marker: Marker, x: i32, y: i32, style: &BoxStyle) {
        match marker {
            Marker::None => {}
            Marker::Bullet => {
                self.push_run(
                    (x - 14).max(0),
                    y,
                    3,
                    font::line_height(style.scale as usize).max(1) as u16,
                    style.scale,
                    style.bold,
                    style.css.color,
                    style.css.has_color,
                    StrRef::EMPTY,
                    [BULLET[0], BULLET[1], BULLET[2], 0],
                    3,
                    NO_LINK,
                );
            }
            Marker::Number(value) => {
                let mut lit = [0u8; 4];
                let len = format_small_number(value, &mut lit);
                self.push_run(
                    (x - 18).max(0),
                    y,
                    font::measure(&lit[..len], style.scale as usize).max(1) as u16,
                    font::line_height(style.scale as usize).max(1) as u16,
                    style.scale,
                    style.bold,
                    style.css.color,
                    style.css.has_color,
                    StrRef::EMPTY,
                    lit,
                    len as u8,
                    NO_LINK,
                );
            }
        }
    }

    /// The box an image is given before its bytes are known.
    ///
    /// WHY the column for an undeclared width: a picture's own size is not
    /// known yet, and a narrow guess would be fitted to and keep the picture
    /// small. The second pass, which knows, shrinks the box to what landed.
    fn image_box(&self, slot: u8, style: &BoxStyle, column: usize) -> (usize, usize) {
        if let Some(ImageOutcome::Placed { w, h }) = self.outcome(slot) {
            return (w.min(column).max(1), h.max(1));
        }
        let w = if style.width > 0 {
            (style.width as usize).min(column)
        } else {
            column
        };
        let h = if style.height > 0 {
            style.height as usize
        } else {
            120
        };
        (w.max(1), h.max(1))
    }

    /// What the earlier pass left behind for this slot, if anything.
    fn outcome(&self, slot: u8) -> Option<ImageOutcome> {
        if slot == 255 {
            return None;
        }
        self.outcomes.get(slot as usize).copied()
    }

    /// Reserves an image slot for `src`, or returns 255 when there is no
    /// source or the arena is full.
    fn place_image(&mut self, src: StrRef) -> u8 {
        if src.is_empty() || self.out.image_count >= MAX_IMAGES {
            return 255;
        }
        let slot = self.out.image_count as u8;
        self.out.image_count += 1;
        slot
    }

    #[allow(clippy::too_many_arguments)]
    fn push_run(
        &mut self,
        x: i32,
        y: i32,
        w: u16,
        h: u16,
        scale: u8,
        bold: bool,
        color: u32,
        has_color: bool,
        text: StrRef,
        literal: [u8; 4],
        literal_len: u8,
        link: u8,
    ) {
        if x < i16::MIN as i32 || y < i16::MIN as i32 || y > i16::MAX as i32 {
            self.note(OVERFLOW_COORDS);
            return;
        }
        if self.out.run_count >= MAX_TEXT_RUNS {
            self.note(OVERFLOW_RUNS);
            return;
        }
        let run = TextRun {
            x: x.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
            y: y.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
            w: w.min(i16::MAX as u16),
            h,
            scale,
            bold,
            color,
            has_color,
            text,
            literal,
            literal_len,
            link,
        };
        self.out.runs[self.out.run_count] = run;
        self.out.run_count += 1;
        if self.inline_depth == 0 {
            self.expand_link(link, x, y, w as i32, h as i32);
        }
    }

    fn push_rect(&mut self, x: i32, y: i32, w: u16, h: u16, color: u32, kind: RectKind) {
        if w == 0 || h == 0 {
            return;
        }
        if self.out.rect_count >= MAX_RECTS {
            self.note(OVERFLOW_RECTS);
            return;
        }
        if x > i16::MAX as i32 || y > i16::MAX as i32 || y < i16::MIN as i32 {
            self.note(OVERFLOW_COORDS);
            return;
        }
        self.out.rects[self.out.rect_count] = RectItem {
            x: x.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
            y: y.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
            w,
            h,
            color,
            kind,
        };
        self.out.rect_count += 1;
    }

    /// Records an image or falls back to its alt text when no slot could
    /// be reserved. Returns the width and height actually consumed.
    #[allow(clippy::too_many_arguments)]
    fn push_image(
        &mut self,
        x: i32,
        y: i32,
        w: usize,
        h: usize,
        slot: u8,
        style: &BoxStyle,
        link: u8,
    ) -> (i32, i32) {
        let (src, alt) = (style.src, style.alt);
        if slot != 255 {
            self.out.images[slot as usize] = ImageItem {
                x: x.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                y: y.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                w: w.min(u16::MAX as usize) as u16,
                h: h.min(u16::MAX as usize) as u16,
                slot,
                src,
                alt,
                link,
                declared_w: style.width,
                declared_h: style.height,
            };
            if self.inline_depth == 0 {
                self.expand_link(link, x, y, w as i32, h as i32);
            }
            return (w as i32, h as i32);
        }
        if !src.is_empty() {
            self.note(OVERFLOW_IMAGES);
        }
        if alt.is_empty() {
            return (0, 0);
        }
        let dom = self.dom;
        let bytes = alt.get(dom);
        let width = font::measure(bytes, 1).max(1) as i32;
        let height = font::line_height(1).max(1) as i32;
        self.push_run(
            x,
            y,
            width as u16,
            height as u16,
            1,
            false,
            0,
            false,
            alt,
            [0; 4],
            0,
            link,
        );
        (width, height)
    }

    fn push_field(
        &mut self,
        node: NodeId,
        style: &BoxStyle,
        x: i32,
        y: i32,
        w: usize,
        h: usize,
        checked: bool,
        link: u8,
    ) {
        if self.out.field_count >= MAX_FIELDS {
            self.note(OVERFLOW_FIELDS);
            return;
        }
        let value = if style.field == FieldKind::Textarea {
            self.textarea_value(node)
        } else if style.field == FieldKind::Select {
            self.selected_option(node)
        } else if style.field == FieldKind::Button && style.field_value.is_empty() {
            self.direct_text(node)
        } else {
            style.field_value
        };
        self.out.fields[self.out.field_count] = FieldItem {
            x: x.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
            y: y.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
            w: w.min(u16::MAX as usize) as u16,
            h: h.min(u16::MAX as usize) as u16,
            node,
            kind: style.field,
            input: style.input_type,
            name: style.field_name,
            value,
            placeholder: style.placeholder,
            checked,
            link,
        };
        self.out.field_count += 1;
        if self.inline_depth == 0 {
            self.expand_link(link, x, y, w as i32, h as i32);
        }
    }

    fn textarea_value(&self, node: NodeId) -> StrRef {
        self.direct_text(node)
    }

    /// The value of a select's selected option.
    ///
    /// A select with no selected option shows its first, which is what a
    /// browser does; an option's `value` wins over its label, and an
    /// option with neither carries an empty value.
    fn selected_option(&self, node: NodeId) -> StrRef {
        let mut first = StrRef::EMPTY;
        let mut child = self.dom.first_child(node);
        while let Some(id) = child {
            if self.dom.node(id).is_element() && self.dom.tag(id) == b"option" {
                let value = self
                    .dom
                    .attr_ref(id, b"value")
                    .unwrap_or_else(|| self.direct_text(id));
                if first.is_empty() {
                    first = value;
                }
                if self.dom.has_attr(id, b"selected") {
                    return value;
                }
            }
            child = self.dom.next_sibling(id);
        }
        first
    }

    fn direct_text(&self, node: NodeId) -> StrRef {
        let mut child = self.dom.first_child(node);
        while let Some(id) = child {
            if self.dom.node(id).is_text() {
                return self.dom.node(id).text;
            }
            child = self.dom.next_sibling(id);
        }
        StrRef::EMPTY
    }

    fn link_of(&self, node: NodeId) -> u8 {
        let link = self.dom.node(node).link;
        if link != NO_LINK {
            return link;
        }
        let mut cursor = self.dom.parent(node);
        while let Some(parent) = cursor {
            let link = self.dom.node(parent).link;
            if link != NO_LINK {
                return link;
            }
            cursor = self.dom.parent(parent);
        }
        NO_LINK
    }

    fn expand_link(&mut self, link: u8, x: i32, y: i32, w: i32, h: i32) {
        if link == NO_LINK {
            return;
        }
        for index in 0..self.out.link_count {
            if self.out.links[index].link == link {
                let existing = &mut self.out.links[index];
                let right = (existing.x as i32 + existing.w as i32).max(x + w);
                let bottom = (existing.y as i32 + existing.h as i32).max(y + h);
                existing.x = existing.x.min(x.clamp(i16::MIN as i32, i16::MAX as i32) as i16);
                existing.y = existing.y.min(y.clamp(i16::MIN as i32, i16::MAX as i32) as i16);
                existing.w = (right - existing.x as i32).clamp(0, u16::MAX as i32) as u16;
                existing.h = (bottom - existing.y as i32).clamp(0, u16::MAX as i32) as u16;
                return;
            }
        }
        if self.out.link_count >= MAX_LINK_BOXES {
            self.note(OVERFLOW_LINKS);
            return;
        }
        self.out.links[self.out.link_count] = LinkBox {
            x: x.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
            y: y.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
            w: w.clamp(0, u16::MAX as i32) as u16,
            h: h.clamp(0, u16::MAX as i32) as u16,
            link,
        };
        self.out.link_count += 1;
    }

    /// Adds one segment, laying out what is already buffered when the buffer
    /// is full. This is what lets a paragraph of any length flow.
    fn push_seg(&mut self, flow: &mut Flow, seg: Seg) {
        if self.segs.is_full() {
            self.flush_inline(flow);
        }
        self.segs.push(seg);
    }

    /// Reports a segment the list still could not hold. The flush above makes
    /// this unreachable today; it stays because a dropped segment is a page
    /// quietly missing words, and that is not something to discover later.
    fn note_overflow(&mut self) {
        if self.segs.overflowed {
            self.note(OVERFLOW_SEGMENTS);
        }
    }

    /// Records a budget that ran out. Every one of them is also a truncation.
    fn note(&mut self, budget: u32) {
        self.overflow |= budget;
    }

    /// Publishes the display list. `truncated` is kept as the one-bit answer
    /// every existing reader asks for, and it stays true exactly when the
    /// per-budget record says something ran out.
    fn finish(self, height: u32) {
        let overflow = self.overflow;
        self.out.height = height;
        self.out.overflow = overflow;
        self.out.truncated = overflow != 0;
        self.out.resolve_note();
    }

    fn bump(&mut self, bottom: i32) {
        self.max_bottom = self.max_bottom.max(bottom);
    }
}

/// The width and height a form control occupies.
fn field_size(dom: &Dom, node: NodeId, style: &BoxStyle, width: usize) -> (usize, usize) {
    match style.field {
        FieldKind::Input
            if style.input_type == InputType::Checkbox
                || style.input_type == InputType::Radio =>
        {
            (TOGGLE_FIELD_W.min(width), TOGGLE_FIELD_W)
        }
        FieldKind::Input
            if style.input_type == InputType::Submit || style.input_type == InputType::Reset =>
        {
            let label = style.field_value.get(dom);
            let measured = font::measure(label, 1) + 24;
            (measured.max(72).min(width), 40)
        }
        FieldKind::Button => {
            let label = if style.field_value.is_empty() {
                button_text(dom, node)
            } else {
                style.field_value.get(dom)
            };
            let measured = font::measure(label, 1) + 24;
            (measured.max(72).min(width), 40)
        }
        FieldKind::Textarea => (
            if style.width > 0 {
                (style.width as usize).min(width)
            } else {
                width
            },
            if style.height > 0 { style.height as usize } else { 96 },
        ),
        _ => (
            if style.width > 0 {
                (style.width as usize).min(width)
            } else {
                DEFAULT_FIELD_W.min(width)
            },
            if style.height > 0 { style.height as usize } else { 40 },
        ),
    }
}

fn button_text<'a>(dom: &'a Dom, node: NodeId) -> &'a [u8] {
    let mut child = dom.first_child(node);
    while let Some(id) = child {
        if dom.node(id).is_text() {
            return dom.text_of(id);
        }
        child = dom.next_sibling(id);
    }
    b""
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Marker {
    None,
    Bullet,
    Number(usize),
}

fn is_html_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c')
}

fn utf8_len(b: u8) -> usize {
    if b < 0x80 {
        1
    } else if b & 0xE0 == 0xC0 {
        2
    } else if b & 0xF0 == 0xE0 {
        3
    } else if b & 0xF8 == 0xF0 {
        4
    } else {
        1
    }
}

fn parse_small(raw: &[u8]) -> Option<usize> {
    let mut value = 0usize;
    let mut any = false;
    for &b in raw {
        if b.is_ascii_digit() {
            value = value.saturating_mul(10).saturating_add((b - b'0') as usize);
            any = true;
        } else {
            break;
        }
    }
    if any {
        Some(value)
    } else {
        None
    }
}

fn format_small_number(value: usize, out: &mut [u8; 4]) -> usize {
    let mut digits = [0u8; 3];
    let mut n = value.min(999);
    let mut count = 0usize;
    if n == 0 {
        digits[0] = b'0';
        count = 1;
    } else {
        while n > 0 && count < 3 {
            digits[count] = b'0' + (n % 10) as u8;
            n /= 10;
            count += 1;
        }
    }
    let mut len = 0usize;
    for i in (0..count).rev() {
        out[len] = digits[i];
        len += 1;
    }
    out[len] = b'.';
    len + 1
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    fn layout_html(html: &[u8], width: usize) -> (Dom, TextLayout) {
        let mut dom = Dom::new();
        dom.parse(html);
        let sheet = css::parse_stylesheet(dom.css(), dom.token_store());
        let mut out = TextLayout::new();
        build(&dom, &sheet, width, &mut out);
        (dom, out)
    }

    fn run_text(dom: &Dom, run: &TextRun) -> std::vec::Vec<u8> {
        run.bytes(dom).to_vec()
    }

    fn all_text(dom: &Dom, out: &TextLayout) -> std::vec::Vec<u8> {
        let mut text = std::vec::Vec::new();
        for run in &out.runs[..out.run_count] {
            if !text.is_empty() {
                text.push(b' ');
            }
            text.extend_from_slice(&run_text(dom, run));
        }
        text
    }

    #[test]
    fn a_heading_and_a_paragraph_stack_vertically() {
        let (dom, out) = layout_html(b"<h1>Title</h1><p>Body text.</p>", 300);
        assert!(out.run_count >= 2);
        let title = &out.runs[0];
        let body = out
            .runs
            .iter()
            .take(out.run_count)
            .find(|r| run_text(&dom, r) == b"Body")
            .unwrap();
        assert!(body.y > title.y);
        assert!(title.scale >= body.scale);
        assert!(out.height > 0);
    }

    #[test]
    fn adjacent_inline_elements_separate_with_a_space() {
        // Minified markup puts the two spans together with no whitespace between
        // them, so the element boundary itself has to become the separator.
        let (dom, out) = layout_html(b"<p><span>Rust</span><span>Microkernel</span></p>", 600);
        let left = out.runs[..out.run_count]
            .iter()
            .find(|r| run_text(&dom, r) == b"Rust")
            .expect("Rust run");
        let right = out.runs[..out.run_count]
            .iter()
            .find(|r| run_text(&dom, r) == b"Microkernel")
            .expect("Microkernel run");
        assert_eq!(left.y, right.y, "both runs stay on one line");
        assert!(
            right.x > left.x + left.w as i16,
            "adjacent inline elements must not touch: Rust ends at {}, Microkernel starts at {}",
            left.x + left.w as i16,
            right.x
        );
    }

    #[test]
    fn words_wrap_at_the_column_edge() {
        let (dom, out) = layout_html(
            b"<p>alpha beta gamma delta epsilon zeta eta theta iota kappa</p>",
            80,
        );
        let mut ys = std::vec::Vec::new();
        for run in &out.runs[..out.run_count] {
            if !ys.contains(&run.y) {
                ys.push(run.y);
            }
        }
        assert!(ys.len() > 1, "text did not wrap: {ys:?}");
        for run in &out.runs[..out.run_count] {
            assert!(run.x.max(0) as usize + run.w as usize <= 80 + 60);
        }
        let text = all_text(&dom, &out);
        assert!(text.windows(5).any(|w| w == b"alpha"));
        assert!(text.windows(5).any(|w| w == b"kappa"));
    }

    #[test]
    fn an_anchor_produces_a_link_box() {
        let (dom, out) = layout_html(b"<p>See <a href='/docs'>the docs</a> now.</p>", 400);
        assert_eq!(out.link_count, 1);
        let link = out.links[0];
        assert_eq!(dom.link_href(link.link), Some(&b"/docs"[..]));
        assert!(out.link_at(link.x as usize + 1, link.y as usize + 1).is_some());
    }

    #[test]
    fn a_list_emits_a_marker_for_each_item() {
        let (dom, out) = layout_html(b"<ul><li>one</li><li>two</li></ul>", 300);
        let markers: std::vec::Vec<_> = out.runs[..out.run_count]
            .iter()
            .filter(|r| r.literal_len > 0)
            .map(|r| run_text(&dom, r))
            .collect();
        assert_eq!(markers.len(), 2);
        assert_eq!(markers[0], BULLET);
        let (ordered_dom, ordered) = layout_html(b"<ol><li>one</li><li>two</li></ol>", 300);
        let numbers: std::vec::Vec<_> = ordered.runs[..ordered.run_count]
            .iter()
            .filter(|r| r.literal_len > 0)
            .map(|r| run_text(&ordered_dom, r))
            .collect();
        assert_eq!(numbers, std::vec![b"1.".to_vec(), b"2.".to_vec()]);
    }

    #[test]
    fn a_table_places_cells_in_columns() {
        let (dom, out) = layout_html(
            b"<table><tr><td>left</td><td>right</td></tr></table>",
            400,
        );
        let left = out
            .runs
            .iter()
            .take(out.run_count)
            .find(|r| run_text(&dom, r) == b"left")
            .unwrap();
        let right = out
            .runs
            .iter()
            .take(out.run_count)
            .find(|r| run_text(&dom, r) == b"right")
            .unwrap();
        assert!(right.x > left.x, "cells share a column");
        assert_eq!(left.y, right.y);
        assert!(out.rect_count >= 2, "table cells have no borders");
    }

    #[test]
    fn a_form_control_is_a_field_with_its_name() {
        let (dom, out) = layout_html(
            b"<form action='/search' method='post'><input name='q' value='rust'></form>",
            400,
        );
        assert!(out.form.present);
        assert_eq!(out.form.method, FormMethod::Post);
        assert_eq!(out.field_count, 1);
        let field = out.fields[0];
        assert_eq!(field.kind, FieldKind::Input);
        assert_eq!(field.name.get(&dom), b"q");
        assert_eq!(field.value.get(&dom), b"rust");
        assert!(out.field_at(field.x as usize + 1, field.y as usize + 1).is_some());
        assert!(!out.form.action.get(&dom).is_empty());
    }

    #[test]
    fn a_field_keeps_the_node_it_came_from_and_its_form() {
        let (dom, out) = layout_html(
            b"<form action='/one'><input name='a'></form><form action='/two'><input name='b'></form>",
            400,
        );
        assert_eq!(out.field_count, 2);
        for field in &out.fields[..out.field_count] {
            assert_eq!(dom.tag(field.node), b"input");
            let mut cursor = dom.parent(field.node);
            let mut form = None;
            while let Some(id) = cursor {
                if dom.tag(id) == b"form" {
                    form = Some(id);
                    break;
                }
                cursor = dom.parent(id);
            }
            assert!(form.is_some(), "the field lost its form");
        }
        let second = out.fields[1];
        let mut cursor = dom.parent(second.node);
        while let Some(id) = cursor {
            if dom.tag(id) == b"form" {
                assert_eq!(dom.attr(id, b"action"), Some(&b"/two"[..]));
                break;
            }
            cursor = dom.parent(id);
        }
    }

    #[test]
    fn a_select_shows_its_selected_option() {
        let (dom, out) = layout_html(
            b"<select name='size'><option value='s'>Small</option><option value='m' selected>Medium</option></select>",
            400,
        );
        assert_eq!(out.field_count, 1);
        let field = out.fields[0];
        assert_eq!(field.kind, FieldKind::Select);
        assert_eq!(field.value.get(&dom), b"m");
    }

    #[test]
    fn text_runs_are_ordered_by_their_top_edge() {
        let (_dom, out) = layout_html(
            b"<h1>Title</h1><p>One paragraph with enough words to wrap at the column edge.</p><ul><li>item</li></ul><table><tr><td>a</td><td>b</td></tr></table>",
            160,
        );
        let mut previous = i32::MIN;
        for run in &out.runs[..out.run_count] {
            assert!(
                run.y as i32 >= previous,
                "run at {} follows one at {}",
                run.y,
                previous
            );
            previous = run.y as i32;
        }
    }

    #[test]
    fn a_background_and_border_become_rectangles() {
        let (_dom, out) = layout_html(
            b"<div style='background:#ffeeaa;border:1px solid #333333'>box</div>",
            300,
        );
        assert!(out.rect_count >= 2);
        let mut fill = false;
        let mut outline = false;
        for rect in &out.rects[..out.rect_count] {
            fill |= rect.kind == RectKind::Fill && rect.color == 0xFF_FFEEAA;
            outline |= rect.kind == RectKind::Outline;
        }
        assert!(fill, "the background was not painted");
        assert!(outline, "the border was not painted");
    }

    #[test]
    fn an_hidden_element_is_not_in_the_display_list() {
        let (dom, out) = layout_html(
            b"<p>shown</p><p hidden>secret</p><input type='hidden' name='csrf' value='x'>",
            300,
        );
        let text = all_text(&dom, &out);
        assert!(text.windows(5).any(|w| w == b"shown"));
        assert!(!text.windows(6).any(|w| w == b"secret"));
        assert_eq!(out.field_count, 0);
    }

    #[test]
    fn an_image_claims_one_slot_and_keeps_its_alt_text() {
        let (dom, out) = layout_html(
            b"<p><img src='/a.png' alt='A picture' width='120' height='80'></p>",
            300,
        );
        assert_eq!(out.image_count, 1);
        let image = out.images[0];
        assert_eq!(image.w, 120);
        assert_eq!(image.h, 80);
        assert_eq!(image.src.get(&dom), b"/a.png");
        assert_eq!(image.alt.get(&dom), b"A picture");
    }

    #[test]
    fn a_declared_image_size_is_carried_for_the_fetch_to_fit_into() {
        let (_dom, out) = layout_html(
            b"<p><img src='/a.png' alt='A picture' width='120' height='80'></p>",
            300,
        );
        assert_eq!(out.images[0].declared_w, 120);
        assert_eq!(out.images[0].declared_h, 80);
        assert_eq!(out.images[0].w, 120);
        assert_eq!(out.images[0].h, 80);
    }

    #[test]
    fn an_image_that_declares_no_size_is_offered_the_whole_column() {
        // WHY not a small guess: the bytes are not in yet, and a picture is
        // fitted to the width it is offered. A guessed 160 made a hero that
        // could fill the page arrive as a thumbnail, and no later pass could
        // widen what had already been scaled down.
        let (_dom, out) = layout_html(b"<p><img src='/hero.png'></p>", 600);
        assert_eq!(out.images[0].w, 600);
        assert_eq!(out.images[0].declared_w, 0);
        assert_eq!(out.images[0].declared_h, 0);
    }

    #[test]
    fn the_second_pass_gives_an_image_the_box_it_ended_up_needing() {
        let (dom, first) = layout_html(b"<p><img src='/a.png'></p><p>Under</p>", 600);
        let sheet = css::parse_stylesheet(dom.css(), dom.token_store());
        let outcomes = [ImageOutcome::Placed { w: 200, h: 90 }; MAX_IMAGES];
        let mut out = TextLayout::new();
        build_with_outcomes(&dom, &sheet, 600, &outcomes, &mut out);
        assert_eq!(out.images[0].w, 200);
        assert_eq!(out.images[0].h, 90);
        assert!(
            out.height < first.height,
            "the text below moves up into the room the guess wasted: {} against {}",
            out.height,
            first.height
        );
    }

    #[test]
    fn a_slot_with_no_outcome_keeps_the_box_the_markup_declared() {
        let (dom, _first) = layout_html(b"<img src='/a.png' width='120' height='80'>", 600);
        let sheet = css::parse_stylesheet(dom.css(), dom.token_store());
        let mut out = TextLayout::new();
        build_with_outcomes(&dom, &sheet, 600, &UNKNOWN_OUTCOMES, &mut out);
        assert_eq!(out.images[0].w, 120);
        assert_eq!(out.images[0].h, 80);
    }

    #[test]
    fn the_second_pass_hands_out_the_same_slots_in_the_same_order() {
        // The fetched pictures are indexed by slot, so a second pass that
        // renumbered them would draw the wrong picture under the right box.
        let (dom, _first) = layout_html(b"<img src='/a.png'><img src='/b.png'><img>", 600);
        let sheet = css::parse_stylesheet(dom.css(), dom.token_store());
        let outcomes = [
            ImageOutcome::Placed { w: 100, h: 40 },
            ImageOutcome::Placed { w: 120, h: 60 },
            ImageOutcome::Unknown,
            ImageOutcome::Unknown,
            ImageOutcome::Unknown,
            ImageOutcome::Unknown,
            ImageOutcome::Unknown,
            ImageOutcome::Unknown,
        ];
        let mut out = TextLayout::new();
        build_with_outcomes(&dom, &sheet, 600, &outcomes, &mut out);
        assert_eq!(out.image_count, 2);
        assert_eq!(out.images[0].slot, 0);
        assert_eq!(out.images[1].slot, 1);
        assert_eq!(out.images[0].src.get(&dom), b"/a.png");
        assert_eq!(out.images[1].src.get(&dom), b"/b.png");
        assert_eq!(out.images[1].w, 120);
    }

    #[test]
    fn a_br_ends_the_line() {
        let (dom, out) = layout_html(b"<p>one<br>two</p>", 300);
        let one = out
            .runs
            .iter()
            .take(out.run_count)
            .find(|r| run_text(&dom, r) == b"one")
            .unwrap();
        let two = out
            .runs
            .iter()
            .take(out.run_count)
            .find(|r| run_text(&dom, r) == b"two")
            .unwrap();
        assert!(two.y > one.y);
    }

    #[test]
    fn preformatted_text_keeps_its_lines() {
        let (dom, out) = layout_html(b"<pre>a b\nc  d</pre>", 300);
        let first = out
            .runs
            .iter()
            .take(out.run_count)
            .find(|r| run_text(&dom, r) == b"a b")
            .unwrap();
        let second = out
            .runs
            .iter()
            .take(out.run_count)
            .find(|r| run_text(&dom, r) == b"c  d")
            .unwrap();
        assert!(second.y > first.y);
    }

    #[test]
    fn an_empty_document_lays_out_to_nothing() {
        let (_dom, out) = layout_html(b"", 300);
        assert!(out.is_empty());
        assert_eq!(out.height, 0);
        assert!(!out.truncated);
    }

    #[test]
    fn a_variety_of_form_controls_are_laid_out() {
        let (dom, out) = layout_html(
            b"<form action='/submit' method='post'>\
              <input type='text' name='uname' value='alice'>\
              <input type='password' name='pass' value='secret'>\
              <input type='checkbox' name='agree' checked>\
              <input type='radio' name='plan' value='pro' checked>\
              <textarea name='bio'>hello world</textarea>\
              <select name='role'><option value='user'>User</option><option value='admin' selected>Admin</option></select>\
              <button type='submit'>Save</button>\
              </form>",
            400,
        );
        assert!(out.form.present);
        assert_eq!(out.form.method, FormMethod::Post);
        assert_eq!(out.field_count, 7);

        // Text input
        let text_field = out.fields[0];
        assert_eq!(text_field.kind, FieldKind::Input);
        assert_eq!(text_field.input, InputType::Text);
        assert_eq!(text_field.name.get(&dom), b"uname");
        assert_eq!(text_field.value.get(&dom), b"alice");

        // Password input
        let pass_field = out.fields[1];
        assert_eq!(pass_field.kind, FieldKind::Input);
        assert_eq!(pass_field.input, InputType::Password);
        assert_eq!(pass_field.value.get(&dom), b"secret");

        // Checkbox
        let check_field = out.fields[2];
        assert_eq!(check_field.input, InputType::Checkbox);
        assert!(check_field.checked);

        // Radio
        let radio_field = out.fields[3];
        assert_eq!(radio_field.input, InputType::Radio);
        assert!(radio_field.checked);

        // Textarea
        let area_field = out.fields[4];
        assert_eq!(area_field.kind, FieldKind::Textarea);
        assert_eq!(area_field.value.get(&dom), b"hello world");

        // Select
        let select_field = out.fields[5];
        assert_eq!(select_field.kind, FieldKind::Select);
        assert_eq!(select_field.value.get(&dom), b"admin");

        // Submit Button
        let btn_field = out.fields[6];
        assert_eq!(btn_field.kind, FieldKind::Button);
        assert_eq!(btn_field.value.get(&dom), b"Save");

        // Hit testing for all fields
        for (i, f) in out.fields[..out.field_count].iter().enumerate() {
            assert_eq!(
                out.field_at(f.x as usize + 2, f.y as usize + 2),
                Some(i),
                "field {} hit test failed",
                i
            );
        }
    }

    #[test]
    fn hit_testing_returns_none_outside_elements() {
        let (_dom, out) = layout_html(
            b"<p><a href='/link'>click</a></p><input name='test'>",
            400,
        );
        assert!(out.link_count > 0);
        assert!(out.field_count > 0);

        // Points far outside the document content
        assert_eq!(out.link_at(1000, 1000), None);
        assert_eq!(out.field_at(1000, 1000), None);
    }

    #[test]
    fn layout_truncation_is_recorded() {
        let mut dom = Dom::new();
        dom.parse(b"<p>hello</p>");
        let sheet = css::parse_stylesheet(b"", css::TokenStore::NONE);
        let mut out = TextLayout::new();
        build(&dom, &sheet, 400, &mut out);
        assert!(!out.truncated);

        // If a dom is truncated, layout records truncation
        let mut truncated_dom = Dom::new();
        // A huge body that exceeds dom node or text bounds
        let mut huge = [b'a'; 4000];
        huge[0..3].copy_from_slice(b"<p>");
        huge[3996..4000].copy_from_slice(b"</p>");
        truncated_dom.parse(&huge);
        let mut out2 = TextLayout::new();
        build(&truncated_dom, &sheet, 400, &mut out2);
        // The display list reflects whether dom or layout reached capacity
        assert_eq!(out2.truncated, truncated_dom.truncated());
    }

    /// WHY this is the test for the whole feature: `truncated` alone told a
    /// reader "shown in part" and told whoever maintains the engine nothing
    /// about which of thirteen budgets ran out, so no budget ever got raised.
    #[test]
    fn a_deeper_page_than_the_layout_descends_names_the_block_depth() {
        let mut html = std::vec::Vec::new();
        for _ in 0..40 {
            html.extend_from_slice(b"<div>");
        }
        html.extend_from_slice(b"bottom");
        let (_dom, out) = layout_html(&html, 300);
        assert!(out.truncated);
        assert_eq!(out.overflow & OVERFLOW_BLOCK_DEPTH, OVERFLOW_BLOCK_DEPTH);
        assert!(overflow_note(out.overflow).contains("nests deeper"));
    }

    /// WHY: a paragraph longer than the segment buffer used to lose every word
    /// after the last one the buffer could hold, which is what a real article
    /// is. The buffer is emptied as it fills now, so the paragraph flows to its
    /// end and nothing is reported.
    #[test]
    fn a_paragraph_longer_than_the_segment_buffer_flows_to_the_end() {
        let words = MAX_SEGMENTS * 4;
        let mut html = std::vec::Vec::new();
        html.extend_from_slice(b"<p>");
        for index in 0..words {
            if index > 0 {
                html.push(b' ');
            }
            html.extend_from_slice(b"word");
        }
        html.extend_from_slice(b"</p>");
        let (dom, out) = layout_html(&html, 300);
        assert_eq!(out.overflow, 0, "reported: {}", overflow_note(out.overflow));
        let laid_out = out
            .runs
            .iter()
            .take(out.run_count)
            .filter(|r| run_text(&dom, r) == b"word")
            .count();
        assert_eq!(laid_out, words);
        let first = out.runs.iter().take(out.run_count).next().unwrap();
        let last = out.runs.iter().take(out.run_count).last().unwrap();
        assert!(last.y > first.y, "the paragraph never wrapped");
    }

    /// WHY: component markup nests twenty and thirty levels deep, and the bound
    /// this engine held itself to was sixteen. It went up because the segment
    /// list stopped costing a buffer at every level, not because the stack grew.
    #[test]
    fn a_page_nested_past_the_previous_bound_is_laid_out() {
        let mut html = std::vec::Vec::new();
        // A block level costs two frames, the element and its child walk, so
        // twelve divs sit past the sixteen this engine used to hold itself to.
        for _ in 0..MAX_LAYOUT_DEPTH / 2 - 4 {
            html.extend_from_slice(b"<div>");
        }
        html.extend_from_slice(b"<p>deep</p>");
        let (dom, out) = layout_html(&html, 300);
        assert_eq!(out.overflow, 0, "reported: {}", overflow_note(out.overflow));
        let text = all_text(&dom, &out);
        assert!(text.windows(4).any(|w| w == b"deep"));
    }

    #[test]
    fn a_document_that_ran_out_is_reported_by_the_display_list() {
        let mut dom = Dom::new();
        // Longer than the document text arena holds, so the tree reports
        // before the layout has any reason to.
        let mut huge = std::vec::Vec::new();
        huge.extend_from_slice(b"<p>");
        huge.resize(b"<p>".len() + crate::layout::dom::MAX_TEXT_BYTES + 4096, b'a');
        huge.extend_from_slice(b"</p>");
        dom.parse(&huge);
        assert_eq!(dom.overflow() & crate::layout::dom::OVERFLOW_TEXT, crate::layout::dom::OVERFLOW_TEXT);
        let sheet = css::parse_stylesheet(dom.css(), dom.token_store());
        let mut out = TextLayout::new();
        build(&dom, &sheet, 300, &mut out);
        assert_eq!(out.overflow & dom.overflow(), dom.overflow());
        assert!(overflow_note(out.overflow).contains("more words"));
    }

    /// WHY the width is checked for every reason: the note is drawn on the
    /// reader's column, and a reason wider than the column is cut mid-word --
    /// the exact failure the note exists to avoid. The note now takes the
    /// second line a long sentence needs, so what is measured is the pair of
    /// lines the painter draws, read back through the display list the painter
    /// reads: a gate that re-implemented the wrap would prove nothing about the
    /// screen. Two lines is the design, and the budget that cannot live inside
    /// them is named by the assertion that fails.
    ///
    /// WHY the words are counted: the sentence is the platform's honest account
    /// of what was dropped, so a break that loses one of its own words hides
    /// the very thing it is drawn to report.
    #[test]
    fn every_overflow_reason_fits_the_line_it_is_drawn_on() {
        // The reader's column at the narrowest phone it runs on.
        let column = 720 - 2 * crate::CONTENT_PADDING;
        let line_h = font::line_height(NOTE_SCALE);
        for (bit, reason) in OVERFLOW_BUDGETS {
            let mut out = TextLayout::new();
            out.overflow = *bit;
            out.truncated = true;
            out.resolve_note();
            let (first, second) = out.note_lines();
            assert_eq!(
                first.len() + second.len(),
                reason.len(),
                "budget {:#x} loses a word of its own reason",
                bit
            );
            assert!(
                font::measure(first.as_bytes(), NOTE_SCALE) <= column,
                "budget {:#x} needs {} px on its first line",
                bit,
                font::measure(first.as_bytes(), NOTE_SCALE)
            );
            assert!(
                font::measure(second.as_bytes(), NOTE_SCALE) <= column,
                "budget {:#x} needs {} px on its second line, and two lines is \
                 the note's whole design",
                bit,
                font::measure(second.as_bytes(), NOTE_SCALE)
            );
            let lines = 1 + usize::from(!second.is_empty());
            if font::measure(reason.as_bytes(), NOTE_SCALE) <= column {
                assert!(
                    second.is_empty(),
                    "budget {:#x} spends a second line it does not need",
                    bit
                );
            }
            // The strip the scroll extent reserves has to reach the bottom of
            // the last box the painter fills, or the note is drawn off the end
            // of the page it belongs to.
            let drawn = out.note_line_y(lines - 1) + line_h - out.height as usize;
            assert!(
                drawn <= out.note_reserve(),
                "budget {:#x} reserves {} px for {} px of note",
                bit,
                out.note_reserve(),
                drawn
            );
        }
        // The fallback for an overflow the table does not name is drawn by the
        // same painter path, so it is gated by the same read.
        let mut unnamed = TextLayout::new();
        unnamed.truncated = true;
        unnamed.resolve_note();
        let (first, second) = unnamed.note_lines();
        assert!(second.is_empty());
        assert_eq!(first, "The page reached a layout capacity; it is shown in part.");
        assert!(font::measure(first.as_bytes(), NOTE_SCALE) <= column);
    }

    #[test]
    fn the_note_names_the_worst_budget_and_only_that_one() {
        let worst = crate::layout::dom::OVERFLOW_NODES;
        let several = worst | OVERFLOW_RECTS | OVERFLOW_COORDS;
        assert!(overflow_note(several).starts_with("The document is larger"));
        assert!(overflow_note(OVERFLOW_RECTS).starts_with("The page has more panels"));
        assert_eq!(
            overflow_note(0),
            "The page reached a layout capacity; it is shown in part."
        );
    }

    /// WHY: the table is hand-written from two modules' constants. Two
    /// budgets sharing a bit would make one of them unraisable, silently.
    #[test]
    fn each_budget_owns_its_own_bit() {
        for (index, (bit, reason)) in OVERFLOW_BUDGETS.iter().enumerate() {
            assert!(*bit != 0, "budget {} names no bit", index);
            assert!(!reason.is_empty());
            for (other, _) in &OVERFLOW_BUDGETS[index + 1..] {
                assert_eq!(bit & other, 0, "budget {:#x} is claimed twice", bit);
            }
        }
    }

    #[test]
    fn test_grid_layout_columns_and_gap() {
        let mut dom = crate::layout::dom::Dom::new();
        let html = b"<div style=\"display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px;\"><div>A</div><div>B</div><div>C</div><div>D</div></div>";
        dom.parse(html);
        let sheet = crate::css::Stylesheet::empty();
        let mut layout = TextLayout::new();
        super::build(&dom, &sheet, 400, &mut layout);
        assert!(layout.run_count >= 4);
        assert!(layout.height > 0);
    }

    #[test]
    fn text_align_center_and_right_shift_inline_runs() {
        let html = b"<p style='text-align: center;'>Hi</p><p style='text-align: right;'>End</p>";
        let (_, layout) = layout_html(html, 400);
        assert!(layout.run_count >= 2);
        let center_run = layout.runs[0];
        let right_run = layout.runs[1];
        assert!(center_run.x > 100 && center_run.x < 250, "centered run x={}", center_run.x);
        assert!(right_run.x > 300, "right-aligned run x={}", right_run.x);
        assert_eq!(right_run.x as i32 + right_run.w as i32, 400);
    }

    #[test]
    fn display_inline_block_flows_horizontally_and_respects_box_sizing() {
        let html = b"<div><span style='display: inline-block; width: 100px; padding: 10px; box-sizing: border-box; background: #eeeeee;'>A</span><span style='display: inline-block; width: 100px; background: #dddddd;'>B</span></div>";
        let (_, layout) = layout_html(html, 400);
        assert_eq!(layout.run_count, 2);
        assert_eq!(layout.rect_count, 2);
        assert_eq!(layout.rects[0].y, layout.rects[1].y, "inline-block boxes share one row");
        assert!(layout.rects[1].x >= 100, "second inline-block starts after first: {}", layout.rects[1].x);
        assert_eq!(layout.rects[0].w, 100, "border-box inline-block width stays 100px");
        assert_eq!(layout.runs[0].y, 10, "first inline-block text respects 10px top padding");
    }

    #[test]
    fn white_space_nowrap_keeps_words_on_one_line() {
        let html = b"<p style='white-space: nowrap;'>alpha beta gamma delta epsilon</p>";
        let (_, layout) = layout_html(html, 80);
        assert!(layout.run_count >= 5);
        let y0 = layout.runs[0].y;
        for i in 1..layout.run_count {
            assert_eq!(layout.runs[i].y, y0, "nowrap run {} must stay on y={}", i, y0);
        }
    }

    #[test]
    fn flex_row_respects_explicit_widths_justify_content_and_align_items() {
        let html = b"<div style='display: flex; justify-content: space-between; align-items: center;'><div style='width: 60px; height: 60px;'>Tall</div><div style='width: 60px;'>Short</div></div>";
        let (_, layout) = layout_html(html, 400);
        assert_eq!(layout.run_count, 2);
        assert!(layout.runs[1].x >= 300, "space-between pushes second item to right edge: x={}", layout.runs[1].x);
        assert!(layout.runs[1].y > layout.runs[0].y, "align-items: center vertically centers shorter child");
    }

    #[test]
    fn margin_and_padding_shorthands_override_ua_defaults() {
        let mut dom = crate::layout::dom::Dom::new();
        dom.parse(b"<h1 style='margin: 0;'>Zero</h1><div style='padding: 6px 12px 18px 24px;'>Box</div>");
        let sheet = crate::css::Stylesheet::empty();
        let h1 = dom.nodes().iter().enumerate().find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"h1").map(|(i, _)| i as crate::layout::dom::NodeId).unwrap();
        let div = dom.nodes().iter().enumerate().find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"div").map(|(i, _)| i as crate::layout::dom::NodeId).unwrap();
        let h1_s = crate::layout::style::compute(&dom, h1, &sheet, None);
        let div_s = crate::layout::style::compute(&dom, div, &sheet, None);
        assert_eq!(h1_s.margin_top, 0);
        assert_eq!(h1_s.margin_bottom, 0);
        assert_eq!(div_s.padding_top, 6);
        assert_eq!(div_s.padding_right, 12);
        assert_eq!(div_s.padding_bottom, 18);
        assert_eq!(div_s.padding_left, 24);
    }
}

