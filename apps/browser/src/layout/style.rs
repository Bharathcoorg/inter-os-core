// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The layout engine's computed style.
//!
//! The reader's CSS subset ([`crate::css`]) answers five questions about a
//! block: ink, background, type rung, top margin and left inset. A box
//! layout needs more: whether an element is a block or inline, its own
//! margins on all four sides, padding, a border and the identity of a form
//! control.
//!
//! This layer starts from the element's user-agent defaults, applies the
//! author's cascade, and then inherits the properties CSS inherits.
//!
//! WHERE THE AUTHORITY SITS, and what changed: this layer used to defer to
//! `crate::css`'s parser for which author declarations it would read, and its
//! header said so -- "the parser's own subset remains the authority; a property
//! it does not parse is not invented here". That stopped being true when this
//! module grew its own applier, which now parses positioning and its four
//! insets, `display: flex|grid|block`, `font-weight`, all four margins and
//! paddings, `border`/`border-width`, `width`/`height`, `gap`,
//! `flex-direction`, `justify-content`, `align-items`, `line-height`,
//! `box-sizing`, `grid-template-columns`, `text-align`, `list-style*` and
//! `white-space`. The result stands on its own: this module decides what it can
//! apply, and `crate::css` decides what the reader's linear column can.
//!
//! WHAT A VALUE MUST LOOK LIKE TO BE READ: a length is read only as a bare
//! number or a `px` suffix (`parse_css_length`), and a
//! `grid-template-columns` value only as a `repeat(<n>, ...)` whose `n` is a
//! plain number or as a list of track sizings (`grid_template_columns`).
//! Anything else is refused, not guessed at -- a percentage or a unit nobody
//! converts (`width: 50%` was fifty pixels before this rule), a
//! `repeat(auto-fill, ...)`, a `none`, a `subgrid` -- and the declaration
//! leaves the default in place rather than inventing a number of pixels or a
//! number of columns the page never asked for. That is the rule
//! `crate::css`'s reader has always followed (`parse_length` refuses the very
//! same suffix); this layer used to read past it. `line-height` is the one
//! value that is not a length: its unitless form is a ratio in thousandths
//! (`parse_css_milli`), and a unit written on that ratio is refused for the
//! same reason -- the bare `1.5` keeps working.
//!
//! A property neither layer implements is recorded as unsupported when the
//! declaration is inline (`record_unsupported`), and silently ignored when it
//! arrives in a stylesheet rule -- the cascade passes `record_unsupported: true`
//! only on the inline path. It is worth knowing exactly how little that reaches
//! the person: the notice holds four property names at most, the reader stops at
//! the first element that has any notice at all, and everything it does record is
//! written to the host serial log by `apps/browser/src/main.rs`'s document
//! preparation loop. Nothing about an ignored property is drawn on the screen. A
//! person using this browser sees silently different geometry, and no amount of
//! fixing `record_unsupported` changes that.

use super::dom::{Dom, NodeId, StrRef};
use crate::css;

/// The deepest ancestor chain the cascade considers. A selector in the
/// supported subset has at most three parts, so a deeper chain cannot
/// change a match unless the page nests more than this.
pub const MAX_ANCESTORS: usize = 24;

/// How an element participates in layout.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Display {
    None,
    Block,
    Inline,
    InlineBlock,
    ListItem,
    Table,
    TableRow,
    TableCell,
    Field,
    Flex,
    Grid,
}

/// Direction of flex items.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FlexDirection {
    Row,
    Column,
}

/// Alignment along the main axis in flex layout.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum JustifyContent {
    FlexStart,
    Center,
    FlexEnd,
    SpaceBetween,
}

/// Alignment along the cross axis in flex layout.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AlignItems {
    Stretch,
    FlexStart,
    Center,
    FlexEnd,
}

/// CSS box sizing model.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BoxSizing {
    ContentBox,
    BorderBox,
}

/// The form control an element is, if any.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FieldKind {
    None,
    Input,
    Textarea,
    Select,
    Button,
}

/// The input type that changes a field's height and behaviour.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InputType {
    Text,
    Password,
    Checkbox,
    Radio,
    Submit,
    Reset,
    Hidden,
    Other,
}

/// CSS text alignment.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TextAlign {
    Left,
    Center,
    Right,
}

/// CSS list marker type.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ListStyleType {
    Disc,
    Decimal,
    None,
}

/// CSS whitespace handling.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WhiteSpace {
    Normal,
    Nowrap,
    Pre,
}

/// CSS box positioning model.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Position {
    Static,
    Relative,
    Absolute,
}

/// The maximum number of unsupported properties recorded per element.
pub const MAX_UNSUPPORTED_NOTICES: usize = 4;

/// Diagnostic notice for an unsupported CSS property.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UnsupportedStyleNotice {
    pub property: [u8; 32],
    pub len: u8,
}

impl UnsupportedStyleNotice {
    pub const EMPTY: Self = Self {
        property: [0u8; 32],
        len: 0,
    };

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.property[..self.len as usize]).unwrap_or("")
    }
}

/// The computed box properties for one element.
#[derive(Clone, Copy, Debug)]
pub struct BoxStyle {
    /// The author cascade's answer for the five reader properties.
    pub css: css::ComputedStyle,
    pub display: Display,
    /// The type rung: one or two. Always at least one.
    pub scale: u8,
    pub bold: bool,
    pub margin_top: i16,
    pub margin_bottom: i16,
    pub margin_left: i16,
    pub margin_right: i16,
    pub padding_top: i16,
    pub padding_bottom: i16,
    pub padding_left: i16,
    pub padding_right: i16,
    /// Border thickness in pixels; zero for none.
    pub border: u8,
    /// Whether this is an `<li>` and needs a marker.
    pub list_item: bool,
    /// Whether whitespace and newlines are literal.
    pub preformatted: bool,
    /// Whether the element is not rendered.
    pub hidden: bool,
    /// Width and height attributes, zero when absent.
    pub width: u16,
    pub height: u16,
    pub field: FieldKind,
    pub input_type: InputType,
    pub field_name: StrRef,
    pub field_value: StrRef,
    pub placeholder: StrRef,
    pub src: StrRef,
    pub alt: StrRef,
    pub text_align: TextAlign,
    pub list_style_type: ListStyleType,
    pub white_space: WhiteSpace,
    pub position: Position,
    pub top: i16,
    pub left: i16,
    pub right: i16,
    pub bottom: i16,
    pub has_top: bool,
    pub has_left: bool,
    pub has_right: bool,
    pub has_bottom: bool,
    pub flex_direction: FlexDirection,
    pub justify_content: JustifyContent,
    pub align_items: AlignItems,
    pub gap: u16,
    pub grid_columns: u8,
    pub box_sizing: BoxSizing,
    pub line_height: u16,
    pub line_height_milli: u16,
    pub has_width: bool,
    pub has_height: bool,
    pub unsupported: [UnsupportedStyleNotice; MAX_UNSUPPORTED_NOTICES],
    pub unsupported_count: u8,
}

impl BoxStyle {
    pub const EMPTY: Self = Self {
        css: css::ComputedStyle::DEFAULT,
        display: Display::Block,
        scale: 1,
        bold: false,
        margin_top: 0,
        margin_bottom: 0,
        margin_left: 0,
        margin_right: 0,
        padding_top: 0,
        padding_bottom: 0,
        padding_left: 0,
        padding_right: 0,
        border: 0,
        list_item: false,
        preformatted: false,
        hidden: false,
        width: 0,
        height: 0,
        field: FieldKind::None,
        input_type: InputType::Text,
        field_name: StrRef::EMPTY,
        field_value: StrRef::EMPTY,
        placeholder: StrRef::EMPTY,
        src: StrRef::EMPTY,
        alt: StrRef::EMPTY,
        text_align: TextAlign::Left,
        list_style_type: ListStyleType::Disc,
        white_space: WhiteSpace::Normal,
        position: Position::Static,
        top: 0,
        left: 0,
        right: 0,
        bottom: 0,
        has_top: false,
        has_left: false,
        has_right: false,
        has_bottom: false,
        flex_direction: FlexDirection::Row,
        justify_content: JustifyContent::FlexStart,
        align_items: AlignItems::Stretch,
        gap: 0,
        grid_columns: 2,
        box_sizing: BoxSizing::ContentBox,
        line_height: 0,
        line_height_milli: 0,
        has_width: false,
        has_height: false,
        unsupported: [UnsupportedStyleNotice::EMPTY; MAX_UNSUPPORTED_NOTICES],
        unsupported_count: 0,
    };

    pub fn record_unsupported(&mut self, prop: &[u8]) {
        if (self.unsupported_count as usize) < MAX_UNSUPPORTED_NOTICES {
            let mut notice = UnsupportedStyleNotice::EMPTY;
            let n = prop.len().min(notice.property.len());
            notice.property[..n].copy_from_slice(&prop[..n]);
            notice.len = n as u8;
            self.unsupported[self.unsupported_count as usize] = notice;
            self.unsupported_count += 1;
        }
    }

    pub fn has_unsupported(&self) -> bool {
        self.unsupported_count > 0
    }

    pub fn is_inline(&self) -> bool {
        matches!(self.display, Display::Inline)
    }

    pub fn is_inline_level(&self) -> bool {
        matches!(self.display, Display::Inline | Display::InlineBlock | Display::Field)
    }

    /// Returns the explicit CSS line height in logical pixels for `base_line_h`,
    /// or `0` when using the font's natural line height.
    pub fn effective_line_height(&self, base_line_h: usize) -> i32 {
        if self.line_height > 0 {
            self.line_height as i32
        } else if self.line_height_milli > 0 {
            ((base_line_h * self.line_height_milli as usize) / 1000).max(1) as i32
        } else {
            0
        }
    }

    pub fn text_color(&self) -> Option<u32> {
        if self.css.has_color {
            Some(self.css.color)
        } else {
            None
        }
    }

    pub fn background(&self) -> Option<u32> {
        if self.css.has_background {
            Some(self.css.background)
        } else {
            None
        }
    }

    pub fn border_color(&self) -> Option<u32> {
        if self.border > 0 {
            Some(if self.css.has_border {
                self.css.border_color
            } else {
                0xFF_D0D0D0
            })
        } else {
            None
        }
    }
}

/// The element as a CSS selector compound.
pub fn compound<'a>(dom: &'a Dom, node: NodeId) -> css::Compound<'a> {
    css::Compound {
        tag: dom.tag(node),
        class: dom.attr(node, b"class").unwrap_or(b""),
        id: dom.attr(node, b"id").unwrap_or(b""),
    }
}

/// Computes the style of `node`, inheriting from `parent` where CSS says
/// a property inherits.
pub fn compute(
    dom: &Dom,
    node: NodeId,
    sheet: &css::Stylesheet<'_>,
    parent: Option<&BoxStyle>,
) -> BoxStyle {
    let tag = dom.tag(node);
    let mut style = user_agent_style(dom, node, tag);

    let mut path = [css::Compound::EMPTY; MAX_ANCESTORS];
    let mut path_len = 0usize;
    let mut cursor = dom.parent(node);
    while let Some(ancestor) = cursor {
        if dom.node(ancestor).is_element() && path_len < MAX_ANCESTORS {
            path[path_len] = compound(dom, ancestor);
            path_len += 1;
        }
        cursor = dom.parent(ancestor);
    }
    // `css::cascade` expects the outermost ancestor first: its matcher
    // walks the slice from the end toward the root.
    let mut ancestors = [css::Compound::EMPTY; MAX_ANCESTORS];
    for index in 0..path_len {
        ancestors[index] = path[path_len - 1 - index];
    }
    let subject = compound(dom, node);
    let inline = dom.attr(node, b"style");
    let inherited_ua = style.css;
    let cascaded = css::cascade(sheet, subject, &ancestors[..path_len], inline);
    style.css = cascaded;
    // A user-agent background (the code block surface) survives when the
    // author did not set one; an author declaration always wins.
    if !cascaded.has_background && inherited_ua.has_background {
        style.css.background = inherited_ua.background;
        style.css.has_background = true;
    }

    if cascaded.font_scale > 0 {
        style.scale = cascaded.font_scale;
    }
    if cascaded.margin_top > 0 {
        style.margin_top = cascaded.margin_top as i16;
    }
    if cascaded.padding_left > 0 {
        style.padding_left = cascaded.padding_left as i16;
    }
    if cascaded.has_border {
        style.border = 1;
    }

    if let Some(parent) = parent {
        // Colour and font size inherit; a UA rung (a heading) wins over
        // the parent's rung, and an author declaration wins over both.
        if !cascaded.has_color {
            style.css.color = parent.css.color;
            style.css.has_color = parent.css.has_color;
        }
        if cascaded.font_scale == 0 && style.scale == 1 {
            style.scale = parent.scale;
        }
        style.bold |= parent.bold;
        // CSS text-align, line-height, list-style-type, and white-space inherit unless
        // the element's user-agent role specifies its own (ul/ol/pre).
        style.text_align = parent.text_align;
        style.line_height = parent.line_height;
        style.line_height_milli = parent.line_height_milli;
        if tag != b"ul" && tag != b"ol" {
            style.list_style_type = parent.list_style_type;
        }
        if tag != b"pre" {
            style.white_space = parent.white_space;
            style.preformatted |= parent.preformatted;
        }
    }

    // Apply matching stylesheet rules' box/layout declarations in specificity +
    // source order before inline style overrides.
    let rule_count = sheet.len.min(css::MAX_RULES);
    if rule_count > 0 {
        let mut matched = [0u8; css::MAX_RULES];
        let mut matched_len = 0usize;
        for idx in 0..rule_count {
            if css::selector_matches(&sheet.rules[idx].selector, &subject, &ancestors[..path_len]) {
                matched[matched_len] = idx as u8;
                matched_len += 1;
            }
        }
        // Stable insertion sort by ascending specificity, preserving source order on ties.
        for i in 1..matched_len {
            let cur_idx = matched[i];
            let cur_spec = sheet.rules[cur_idx as usize].selector.specificity;
            let mut j = i;
            while j > 0 && sheet.rules[matched[j - 1] as usize].selector.specificity > cur_spec {
                matched[j] = matched[j - 1];
                j -= 1;
            }
            matched[j] = cur_idx;
        }
        for &idx in &matched[..matched_len] {
            let decls = sheet.rules[idx as usize].declarations;
            if !decls.is_empty() {
                apply_declarations(&mut style, Some(decls), sheet.tokens, false);
            }
        }
    }

    // Apply author inline declarations for extended box properties and record unsupported styles.
    apply_declarations(&mut style, inline, sheet.tokens, true);

    if dom.has_attr(node, b"hidden") {
        style.hidden = true;
        style.display = Display::None;
    }
    // Ask the colour one last time against the band this node paints, which
    // is not the band the colour was chosen for: an ink inherited out of a
    // dark panel arrives on a node that carries no panel, and the reader fills
    // that with its own surface. `css::parse_declarations` guarded the pair
    // while both were in one block; inheritance is where they come apart.
    if style.css.has_color && !css::ink_shows(style.css.color, css::band_surface(&style.css)) {
        style.css.has_color = false;
        style.css.color = 0;
    }

    if style.scale == 0 {
        style.scale = 1;
    }
    style.scale = style.scale.min(2);
    style
}

fn user_agent_style(dom: &Dom, node: NodeId, tag: &[u8]) -> BoxStyle {
    let mut style = BoxStyle::EMPTY;
    style.display = display_for(tag);
    style.scale = if tag == b"h1" { 2 } else { 1 };

    match tag {
        b"h1" => {
            style.margin_top = 20;
            style.margin_bottom = 12;
            style.bold = true;
        }
        b"h2" => {
            style.margin_top = 18;
            style.margin_bottom = 8;
            style.bold = true;
        }
        b"h3" | b"h4" | b"h5" | b"h6" => {
            style.margin_top = 14;
            style.margin_bottom = 6;
            style.bold = true;
        }
        b"p" => {
            style.margin_top = 8;
            style.margin_bottom = 8;
        }
        b"ul" | b"ol" => {
            style.margin_top = 8;
            style.margin_bottom = 8;
            style.padding_left = 24;
            style.list_style_type = if tag == b"ol" {
                ListStyleType::Decimal
            } else {
                ListStyleType::Disc
            };
        }
        b"li" => {
            style.margin_top = 2;
            style.margin_bottom = 2;
            style.list_item = true;
        }
        b"blockquote" => {
            style.margin_top = 12;
            style.margin_bottom = 12;
            style.padding_left = 16;
            style.padding_right = 16;
            style.border = 1;
        }
        b"pre" => {
            style.margin_top = 10;
            style.margin_bottom = 10;
            style.padding_left = 10;
            style.padding_right = 10;
            style.padding_top = 8;
            style.padding_bottom = 8;
            style.preformatted = true;
            style.white_space = WhiteSpace::Pre;
            style.css.has_background = true;
            style.css.background = 0xFF_F2F2F2;
        }
        b"hr" => {
            style.margin_top = 12;
            style.margin_bottom = 12;
        }
        b"table" => {
            style.margin_top = 8;
            style.margin_bottom = 8;
        }
        b"td" | b"th" => {
            style.padding_top = 4;
            style.padding_bottom = 4;
            style.padding_left = 6;
            style.padding_right = 6;
            style.border = 1;
            if tag == b"th" {
                style.bold = true;
            }
        }
        b"figure" | b"form" | b"fieldset" => {
            style.margin_top = 8;
            style.margin_bottom = 8;
            if tag == b"fieldset" {
                style.border = 1;
            }
        }
        b"img" => {
            style.margin_top = 4;
            style.margin_bottom = 4;
        }
        b"strong" | b"b" => style.bold = true,
        b"input" | b"select" | b"button" | b"textarea" => {
            style.field = match tag {
                b"textarea" => FieldKind::Textarea,
                b"select" => FieldKind::Select,
                b"button" => FieldKind::Button,
                _ => FieldKind::Input,
            };
            style.border = 1;
            style.padding_left = 10;
            style.padding_right = 10;
            style.padding_top = 8;
            style.padding_bottom = 8;
            style.margin_top = 4;
            style.margin_bottom = 4;
            if tag == b"textarea" {
                style.height = 96;
            } else if tag == b"select" {
                style.height = 40;
            } else if tag == b"button" {
                style.height = 40;
            } else {
                style.height = 40;
            }
            if tag == b"input" {
                let kind = dom.attr(node, b"type").unwrap_or(b"text");
                style.input_type = input_type(kind);
                if style.input_type == InputType::Hidden {
                    style.hidden = true;
                    style.display = Display::None;
                }
            }
            style.field_name = attr_ref(dom, node, b"name");
            style.field_value = attr_ref(dom, node, b"value");
            style.placeholder = attr_ref(dom, node, b"placeholder");
        }
        _ => {}
    }

    if tag == b"img" {
        style.src = attr_ref(dom, node, b"src");
        style.alt = attr_ref(dom, node, b"alt");
    }
    style.width = dimension(dom.attr(node, b"width"));
    style.height = if style.height > 0 {
        style.height
    } else {
        dimension(dom.attr(node, b"height"))
    };
    if tag.eq_ignore_ascii_case(b"svg") {
        let mut w = dimension(dom.attr(node, b"width"));
        let mut h = dimension(dom.attr(node, b"height"));
        if let Some((vb_w, vb_h)) = parse_viewbox(get_viewbox_attr(dom, node)) {
            if vb_w > 0 && vb_h > 0 {
                if w > 0 && h == 0 {
                    h = (((w as u64) * (vb_h as u64)) / (vb_w as u64)).max(1).min(u16::MAX as u64) as u16;
                } else if w == 0 && h > 0 {
                    w = (((h as u64) * (vb_w as u64)) / (vb_h as u64)).max(1).min(u16::MAX as u64) as u16;
                } else if w == 0 && h == 0 {
                    w = vb_w.min(u16::MAX as u32) as u16;
                    h = vb_h.min(u16::MAX as u32) as u16;
                }
            }
        }
        style.width = w;
        style.height = h;
    }
    if is_inside_svg(dom, node) {
        style.display = Display::None;
        style.hidden = true;
    }
    style
}

fn get_viewbox_attr<'a>(dom: &'a Dom, node: NodeId) -> Option<&'a [u8]> {
    if let Some(vb) = dom.attr(node, b"viewBox").or_else(|| dom.attr(node, b"viewbox")) {
        return Some(vb);
    }
    if let Some(style) = dom.attr(node, b"style") {
        let key = b"viewbox";
        let mut i = 0;
        while i + key.len() <= style.len() {
            if style[i..i + key.len()].eq_ignore_ascii_case(key) {
                let mut j = i + key.len();
                while j < style.len() && style[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < style.len() && style[j] == b':' {
                    j += 1;
                    while j < style.len() && style[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    let val_start = j;
                    while j < style.len() && style[j] != b';' {
                        j += 1;
                    }
                    let mut val_end = j;
                    while val_end > val_start && style[val_end - 1].is_ascii_whitespace() {
                        val_end -= 1;
                    }
                    return Some(&style[val_start..val_end]);
                }
            }
            i += 1;
        }
    }
    None
}

fn is_inside_svg(dom: &Dom, node: NodeId) -> bool {
    let mut cur = dom.parent(node);
    while let Some(p) = cur {
        if dom.tag(p).eq_ignore_ascii_case(b"svg") {
            return true;
        }
        cur = dom.parent(p);
    }
    false
}

fn parse_viewbox(raw: Option<&[u8]>) -> Option<(u32, u32)> {
    let raw = raw?;
    let mut numbers = [0u32; 4];
    let mut count = 0;
    let mut i = 0;
    while i < raw.len() && count < 4 {
        while i < raw.len() && (raw[i].is_ascii_whitespace() || raw[i] == b',') {
            i += 1;
        }
        if i >= raw.len() {
            break;
        }
        let neg = if raw[i] == b'-' {
            i += 1;
            true
        } else if raw[i] == b'+' {
            i += 1;
            false
        } else {
            false
        };
        let mut val: u32 = 0;
        let mut has_digit = false;
        while i < raw.len() && raw[i].is_ascii_digit() {
            val = val.saturating_mul(10).saturating_add((raw[i] - b'0') as u32);
            has_digit = true;
            i += 1;
        }
        if i < raw.len() && raw[i] == b'.' {
            i += 1;
            while i < raw.len() && raw[i].is_ascii_digit() {
                has_digit = true;
                i += 1;
            }
        }
        if !has_digit {
            break;
        }
        numbers[count] = if neg { 0 } else { val };
        count += 1;
    }
    if count == 4 && numbers[2] > 0 && numbers[3] > 0 {
        Some((numbers[2], numbers[3]))
    } else {
        None
    }
}

fn display_for(tag: &[u8]) -> Display {
    match tag {
        b"head" | b"script" | b"style" | b"title" | b"meta" | b"link" | b"base" | b"template"
        | b"noscript" | b"iframe" | b"canvas" => Display::None,
        b"html" | b"body" | b"div" | b"p" | b"h1" | b"h2" | b"h3" | b"h4" | b"h5" | b"h6"
        | b"ul" | b"ol" | b"dl" | b"dt" | b"dd" | b"blockquote" | b"pre" | b"hr" | b"figure"
        | b"figcaption" | b"form" | b"fieldset" | b"header" | b"footer" | b"main" | b"nav"
        | b"section" | b"article" | b"aside" | b"address" | b"thead" | b"tbody"
        | b"tfoot" | b"caption" | b"colgroup" => Display::Block,
        b"table" => Display::Table,
        b"li" => Display::ListItem,
        b"tr" => Display::TableRow,
        b"td" | b"th" => Display::TableCell,
        b"input" | b"select" | b"button" | b"textarea" => Display::Field,
        _ => Display::Inline,
    }
}

fn input_type(raw: &[u8]) -> InputType {
    match raw {
        b"password" => InputType::Password,
        b"checkbox" => InputType::Checkbox,
        b"radio" => InputType::Radio,
        b"submit" => InputType::Submit,
        b"reset" => InputType::Reset,
        b"hidden" => InputType::Hidden,
        b"text" | b"" => InputType::Text,
        _ => InputType::Other,
    }
}

fn attr_ref(dom: &Dom, node: NodeId, name: &[u8]) -> StrRef {
    dom.attr_ref(node, name).unwrap_or(StrRef::EMPTY)
}

fn dimension(raw: Option<&[u8]>) -> u16 {
    let Some(raw) = raw else { return 0 };
    let mut value: u32 = 0;
    let mut any = false;
    for &b in raw {
        if b.is_ascii_digit() {
            value = value.saturating_mul(10).saturating_add((b - b'0') as u32);
            any = true;
        } else {
            break;
        }
    }
    if any {
        value.min(u16::MAX as u32) as u16
    } else {
        0
    }
}

fn apply_declarations(
    style: &mut BoxStyle,
    raw: Option<&[u8]>,
    tokens: css::TokenStore<'_>,
    record_unsupported: bool,
) {
    let Some(raw) = raw else { return };
    for decl in raw.split(|&b| b == b';') {
        let decl = trim_ascii(decl);
        if decl.is_empty() {
            continue;
        }
        let Some(colon) = decl.iter().position(|&b| b == b':') else {
            continue;
        };
        let prop = trim_ascii(&decl[..colon]);
        let val = trim_ascii(css::resolve_custom(tokens, trim_ascii(&decl[colon + 1..])));
        if prop.is_empty() || val.is_empty() || prop.starts_with(b"--") {
            continue;
        }
        apply_single_declaration(style, prop, val, record_unsupported);
    }
}

fn apply_single_declaration(
    style: &mut BoxStyle,
    prop: &[u8],
    val: &[u8],
    record_unsupported: bool,
) {
    if prop.eq_ignore_ascii_case(b"text-align") {
        if val.eq_ignore_ascii_case(b"left") {
            style.text_align = TextAlign::Left;
        } else if val.eq_ignore_ascii_case(b"center") {
            style.text_align = TextAlign::Center;
        } else if val.eq_ignore_ascii_case(b"right") {
            style.text_align = TextAlign::Right;
        } else if record_unsupported {
            style.record_unsupported(prop);
        }
    } else if prop.eq_ignore_ascii_case(b"list-style-type") || prop.eq_ignore_ascii_case(b"list-style") {
        if val.eq_ignore_ascii_case(b"disc") {
            style.list_style_type = ListStyleType::Disc;
        } else if val.eq_ignore_ascii_case(b"decimal") {
            style.list_style_type = ListStyleType::Decimal;
        } else if val.eq_ignore_ascii_case(b"none") {
            style.list_style_type = ListStyleType::None;
        } else if record_unsupported {
            style.record_unsupported(prop);
        }
    } else if prop.eq_ignore_ascii_case(b"white-space") {
        if val.eq_ignore_ascii_case(b"normal") {
            style.white_space = WhiteSpace::Normal;
            style.preformatted = false;
        } else if val.eq_ignore_ascii_case(b"nowrap") {
            style.white_space = WhiteSpace::Nowrap;
            style.preformatted = false;
        } else if val.eq_ignore_ascii_case(b"pre") || val.eq_ignore_ascii_case(b"pre-wrap") {
            style.white_space = WhiteSpace::Pre;
            style.preformatted = true;
        } else if record_unsupported {
            style.record_unsupported(prop);
        }
    } else if prop.eq_ignore_ascii_case(b"position") {
        if val.eq_ignore_ascii_case(b"static") {
            style.position = Position::Static;
        } else if val.eq_ignore_ascii_case(b"relative") {
            style.position = Position::Relative;
        } else if val.eq_ignore_ascii_case(b"absolute") {
            style.position = Position::Absolute;
        } else if record_unsupported {
            style.record_unsupported(prop);
        }
    } else if prop.eq_ignore_ascii_case(b"top") {
        if let Some(n) = parse_css_length(val) {
            style.top = n;
            style.has_top = true;
        }
    } else if prop.eq_ignore_ascii_case(b"bottom") {
        if let Some(n) = parse_css_length(val) {
            style.bottom = n;
            style.has_bottom = true;
        }
    } else if prop.eq_ignore_ascii_case(b"left") {
        if let Some(n) = parse_css_length(val) {
            style.left = n;
            style.has_left = true;
        }
    } else if prop.eq_ignore_ascii_case(b"right") {
        if let Some(n) = parse_css_length(val) {
            style.right = n;
            style.has_right = true;
        }
    } else if prop.eq_ignore_ascii_case(b"display") {
        if val.eq_ignore_ascii_case(b"flex") {
            style.display = Display::Flex;
            style.hidden = false;
        } else if val.eq_ignore_ascii_case(b"grid") {
            style.display = Display::Grid;
            style.hidden = false;
        } else if val.eq_ignore_ascii_case(b"block") {
            style.display = Display::Block;
            style.hidden = false;
        } else if val.eq_ignore_ascii_case(b"inline-block") {
            style.display = Display::InlineBlock;
            style.hidden = false;
        } else if val.eq_ignore_ascii_case(b"inline") {
            style.display = Display::Inline;
            style.hidden = false;
        } else if val.eq_ignore_ascii_case(b"none") {
            style.display = Display::None;
            style.hidden = true;
        } else if record_unsupported {
            style.record_unsupported(prop);
        }
    } else if prop.eq_ignore_ascii_case(b"grid-template-columns") {
        if let Some(cols) = grid_template_columns(val) {
            style.grid_columns = cols;
        } else if record_unsupported {
            // A track list this engine cannot read is reported, not counted:
            // the element keeps the column count it already had.
            style.record_unsupported(prop);
        }
    } else if prop.eq_ignore_ascii_case(b"width") {
        if let Some(n) = parse_css_length(val) {
            if n > 0 {
                style.width = n as u16;
                style.has_width = true;
            }
        }
    } else if prop.eq_ignore_ascii_case(b"height") {
        if let Some(n) = parse_css_length(val) {
            if n > 0 {
                style.height = n as u16;
                style.has_height = true;
            }
        }
    } else if prop.eq_ignore_ascii_case(b"flex-direction") {
        if val.eq_ignore_ascii_case(b"column") {
            style.flex_direction = FlexDirection::Column;
        } else if val.eq_ignore_ascii_case(b"row") {
            style.flex_direction = FlexDirection::Row;
        } else if record_unsupported {
            style.record_unsupported(prop);
        }
    } else if prop.eq_ignore_ascii_case(b"gap") || prop.eq_ignore_ascii_case(b"grid-gap") {
        if let Some(n) = parse_css_length(val) {
            if n >= 0 {
                style.gap = n as u16;
            }
        }
    } else if prop.eq_ignore_ascii_case(b"justify-content") {
        if val.eq_ignore_ascii_case(b"center") {
            style.justify_content = JustifyContent::Center;
        } else if val.eq_ignore_ascii_case(b"flex-end") {
            style.justify_content = JustifyContent::FlexEnd;
        } else if val.eq_ignore_ascii_case(b"space-between") {
            style.justify_content = JustifyContent::SpaceBetween;
        } else if val.eq_ignore_ascii_case(b"flex-start") {
            style.justify_content = JustifyContent::FlexStart;
        } else if record_unsupported {
            style.record_unsupported(prop);
        }
    } else if prop.eq_ignore_ascii_case(b"align-items") {
        if val.eq_ignore_ascii_case(b"stretch") {
            style.align_items = AlignItems::Stretch;
        } else if val.eq_ignore_ascii_case(b"flex-start") {
            style.align_items = AlignItems::FlexStart;
        } else if val.eq_ignore_ascii_case(b"center") {
            style.align_items = AlignItems::Center;
        } else if val.eq_ignore_ascii_case(b"flex-end") {
            style.align_items = AlignItems::FlexEnd;
        } else if record_unsupported {
            style.record_unsupported(prop);
        }
    } else if prop.eq_ignore_ascii_case(b"line-height") {
        if val.eq_ignore_ascii_case(b"normal") {
            style.line_height = 0;
            style.line_height_milli = 0;
        } else if ends_with_ignore_ascii_case(val, b"px") {
            if let Some(n) = parse_css_length(val) {
                if n > 0 {
                    style.line_height = n as u16;
                    style.line_height_milli = 0;
                }
            }
        } else if let Some(milli) = parse_css_milli(val) {
            if milli > 0 {
                style.line_height = 0;
                style.line_height_milli = milli;
            }
        }
    } else if prop.eq_ignore_ascii_case(b"box-sizing") {
        if val.eq_ignore_ascii_case(b"border-box") {
            style.box_sizing = BoxSizing::BorderBox;
        } else if val.eq_ignore_ascii_case(b"content-box") {
            style.box_sizing = BoxSizing::ContentBox;
        } else if record_unsupported {
            style.record_unsupported(prop);
        }
    } else if prop.eq_ignore_ascii_case(b"font-weight") {
        if val.eq_ignore_ascii_case(b"bold")
            || val.eq_ignore_ascii_case(b"600")
            || val.eq_ignore_ascii_case(b"700")
            || val.eq_ignore_ascii_case(b"800")
            || val.eq_ignore_ascii_case(b"900")
        {
            style.bold = true;
        } else if val.eq_ignore_ascii_case(b"normal") || val.eq_ignore_ascii_case(b"400") {
            style.bold = false;
        } else if record_unsupported {
            style.record_unsupported(prop);
        }
    } else if prop.eq_ignore_ascii_case(b"margin") {
        apply_box_shorthand(
            val,
            &mut style.margin_top,
            &mut style.margin_right,
            &mut style.margin_bottom,
            &mut style.margin_left,
        );
    } else if prop.eq_ignore_ascii_case(b"margin-top") {
        if let Some(n) = parse_css_length(val) {
            style.margin_top = n.clamp(0, 128);
        }
    } else if prop.eq_ignore_ascii_case(b"margin-bottom") {
        if let Some(n) = parse_css_length(val) {
            style.margin_bottom = n.clamp(0, 128);
        }
    } else if prop.eq_ignore_ascii_case(b"margin-left") {
        if let Some(n) = parse_css_length(val) {
            style.margin_left = n.clamp(0, 128);
        }
    } else if prop.eq_ignore_ascii_case(b"margin-right") {
        if let Some(n) = parse_css_length(val) {
            style.margin_right = n.clamp(0, 128);
        }
    } else if prop.eq_ignore_ascii_case(b"padding") {
        apply_box_shorthand(
            val,
            &mut style.padding_top,
            &mut style.padding_right,
            &mut style.padding_bottom,
            &mut style.padding_left,
        );
    } else if prop.eq_ignore_ascii_case(b"padding-top") {
        if let Some(n) = parse_css_length(val) {
            style.padding_top = n.clamp(0, 128);
        }
    } else if prop.eq_ignore_ascii_case(b"padding-bottom") {
        if let Some(n) = parse_css_length(val) {
            style.padding_bottom = n.clamp(0, 128);
        }
    } else if prop.eq_ignore_ascii_case(b"padding-left") {
        if let Some(n) = parse_css_length(val) {
            style.padding_left = n.clamp(0, 128);
        }
    } else if prop.eq_ignore_ascii_case(b"padding-right") {
        if let Some(n) = parse_css_length(val) {
            style.padding_right = n.clamp(0, 128);
        }
    } else if prop.eq_ignore_ascii_case(b"border") {
        if val.eq_ignore_ascii_case(b"none") || val.eq_ignore_ascii_case(b"0") || val.eq_ignore_ascii_case(b"0px") {
            style.border = 0;
        } else {
            let mut width = 1u8;
            for tok in val.split(|&b| b == b' ' || b == b'\t') {
                let tok = trim_ascii(tok);
                if !tok.is_empty() && tok[0].is_ascii_digit() {
                    if let Some(n) = parse_css_length(tok) {
                        width = n.clamp(0, 4) as u8;
                    }
                    break;
                }
            }
            style.border = width;
        }
    } else if prop.eq_ignore_ascii_case(b"border-width") {
        if let Some(n) = parse_css_length(val) {
            style.border = n.clamp(0, 4) as u8;
        }
    } else if is_known_css_property(prop) {
        // Standard core properties are cascaded by css::cascade or handled at the element level.
    } else if record_unsupported {
        // Emit explicit unsupported notice instead of silently ignoring unknown styles.
        style.record_unsupported(prop);
    }
}

fn is_known_css_property(prop: &[u8]) -> bool {
    prop.eq_ignore_ascii_case(b"color")
        || prop.eq_ignore_ascii_case(b"background-color")
        || prop.eq_ignore_ascii_case(b"background")
        || prop.eq_ignore_ascii_case(b"font-size")
        || prop.eq_ignore_ascii_case(b"font-weight")
        || prop.eq_ignore_ascii_case(b"margin")
        || prop.eq_ignore_ascii_case(b"margin-top")
        || prop.eq_ignore_ascii_case(b"margin-bottom")
        || prop.eq_ignore_ascii_case(b"margin-left")
        || prop.eq_ignore_ascii_case(b"margin-right")
        || prop.eq_ignore_ascii_case(b"padding")
        || prop.eq_ignore_ascii_case(b"padding-top")
        || prop.eq_ignore_ascii_case(b"padding-bottom")
        || prop.eq_ignore_ascii_case(b"padding-left")
        || prop.eq_ignore_ascii_case(b"padding-right")
        || prop.eq_ignore_ascii_case(b"border")
        || prop.eq_ignore_ascii_case(b"border-width")
        || prop.eq_ignore_ascii_case(b"border-color")
        || prop.eq_ignore_ascii_case(b"display")
        || prop.eq_ignore_ascii_case(b"width")
        || prop.eq_ignore_ascii_case(b"height")
        || prop.eq_ignore_ascii_case(b"gap")
        || prop.eq_ignore_ascii_case(b"flex-direction")
        || prop.eq_ignore_ascii_case(b"justify-content")
        || prop.eq_ignore_ascii_case(b"align-items")
        || prop.eq_ignore_ascii_case(b"line-height")
        || prop.eq_ignore_ascii_case(b"box-sizing")
        || prop.eq_ignore_ascii_case(b"grid-template-columns")
        || prop.eq_ignore_ascii_case(b"grid-gap")
}

/// Reads the number of columns a `grid-template-columns` value gives this
/// engine, or `None` when it cannot read one.
///
/// Two forms are read: a whole value of `repeat(<n>, ...)` whose `n` is a
/// plain number, and a whitespace-separated list of track sizings. Anything
/// else is refused rather than counted -- a `repeat(auto-fill, ...)` names a
/// count the container's width decides, `none` and `subgrid` name a track
/// list this engine does not build, and a `repeat` mixed into a list with
/// other tracks is a count it does not compute. A refused value leaves the
/// element at its default column count; the declaration is recorded as
/// unsupported when it arrived inline.
///
/// WHY the tracks are counted at the top level: whitespace inside a
/// `minmax(120px, 1fr)` separates that function's two arguments, and counting
/// them as two tracks would answer two for a list of one.
pub fn grid_template_columns(val: &[u8]) -> Option<u8> {
    let val = trim_ascii(val);
    if val.is_empty() {
        return None;
    }
    if val.len() >= 7 && val[..7].eq_ignore_ascii_case(b"repeat(") {
        // A `repeat(` is read only as the whole value: find the parenthesis
        // that closes the one after the name and refuse anything written
        // after it, so a list that mixes a repeat with other tracks is not
        // answered with the repeat's count alone.
        let mut depth = 0usize;
        let mut close = None;
        for (index, &b) in val[6..].iter().enumerate() {
            if b == b'(' {
                depth += 1;
            } else if b == b')' {
                depth -= 1;
                if depth == 0 {
                    close = Some(6 + index);
                    break;
                }
            }
        }
        let close = close?;
        if !trim_ascii(&val[close + 1..]).is_empty() {
            return None;
        }
        let inner = &val[7..close];
        let comma = inner.iter().position(|&b| b == b',')?;
        let count_str = trim_ascii(&inner[..comma]);
        let tracks = trim_ascii(&inner[comma + 1..]);
        if tracks.is_empty() {
            return None;
        }
        let mut num: u8 = 0;
        for &b in count_str {
            if !b.is_ascii_digit() {
                // `auto-fill` and `auto-fit` are counts the container's width
                // decides; this engine does not compute them, so it does not
                // count them either.
                return None;
            }
            num = num.saturating_mul(10).saturating_add(b - b'0');
        }
        if num == 0 {
            return None;
        }
        return Some(num.min(16));
    }
    let mut count: u8 = 0;
    let mut at = 0usize;
    while at < val.len() {
        while at < val.len() && val[at].is_ascii_whitespace() {
            at += 1;
        }
        if at >= val.len() {
            break;
        }
        let start = at;
        let mut depth = 0usize;
        while at < val.len() && (depth > 0 || !val[at].is_ascii_whitespace()) {
            if val[at] == b'(' {
                depth += 1;
            } else if val[at] == b')' {
                depth = depth.saturating_sub(1);
            }
            at += 1;
        }
        if !is_grid_track(&val[start..at]) {
            return None;
        }
        count = count.saturating_add(1);
    }
    if count == 0 {
        return None;
    }
    Some(count.min(16))
}

/// Whether one whitespace-separated token of a `grid-template-columns` value
/// is a track sizing this engine can count.
///
/// A bare keyword is not: `none`, `subgrid` and the global keywords name a
/// track list rather than a track, and counting them as one column would
/// invent a grid the page never asked for. A token that opens a function is
/// counted only for a function this engine reads, so a nested `repeat(...)`
/// is refused instead of being counted as the single track it looks like.
fn is_grid_track(token: &[u8]) -> bool {
    if token.is_empty() {
        return false;
    }
    if token[0].is_ascii_digit()
        || ((token[0] == b'-' || token[0] == b'+') && token.len() > 1 && token[1].is_ascii_digit())
    {
        // A length or a flex factor: `1fr`, `120px`, `0`, `50%`. The count
        // counts tracks and not sizes, so a unit this engine does not convert
        // still names one track.
        return true;
    }
    if token.eq_ignore_ascii_case(b"auto")
        || token.eq_ignore_ascii_case(b"min-content")
        || token.eq_ignore_ascii_case(b"max-content")
    {
        return true;
    }
    if let Some(open) = token.iter().position(|&b| b == b'(') {
        let head = &token[..open];
        return head.eq_ignore_ascii_case(b"minmax") || head.eq_ignore_ascii_case(b"fit-content");
    }
    false
}

fn ends_with_ignore_ascii_case(haystack: &[u8], suffix: &[u8]) -> bool {
    haystack.len() >= suffix.len()
        && haystack[haystack.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// Reads a unitless multiplier in thousandths: `1.5` is 1500.
///
/// The value is a ratio, not a length, so it carries no unit. A unit written
/// on it (`1.5rem`) is refused rather than read as the bare ratio: applying a
/// length the engine never converted as though the page had written a
/// multiplier is a guess, and it is the same guess `parse_css_length` now
/// refuses everywhere else.
fn parse_css_milli(val: &[u8]) -> Option<u16> {
    let val = trim_ascii(val);
    if val.is_empty() || val[0] == b'-' {
        return None;
    }
    let mut whole: u32 = 0;
    let mut frac: u32 = 0;
    let mut frac_scale: u32 = 1;
    let mut seen_dot = false;
    let mut any = false;
    let mut at = 0usize;
    while at < val.len() {
        let b = val[at];
        if b.is_ascii_digit() {
            any = true;
            if seen_dot {
                if frac_scale < 1000 {
                    frac = frac * 10 + (b - b'0') as u32;
                    frac_scale *= 10;
                }
            } else {
                whole = whole.saturating_mul(10).saturating_add((b - b'0') as u32);
            }
            at += 1;
        } else if b == b'.' && !seen_dot {
            seen_dot = true;
            at += 1;
        } else {
            break;
        }
    }
    if !any {
        return None;
    }
    // The ratio is unitless, so nothing may follow the number.
    if at < val.len() {
        return None;
    }
    let milli = whole
        .saturating_mul(1000)
        .saturating_add(frac.saturating_mul(1000 / frac_scale));
    Some(milli.min(u16::MAX as u32) as u16)
}

fn apply_box_shorthand(
    val: &[u8],
    top: &mut i16,
    right: &mut i16,
    bottom: &mut i16,
    left: &mut i16,
) {
    let mut vals: [Option<i16>; 4] = [None; 4];
    let mut count = 0usize;
    let mut i = 0usize;
    while i < val.len() && count < 4 {
        while i < val.len() && val[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= val.len() {
            break;
        }
        let start = i;
        while i < val.len() && !val[i].is_ascii_whitespace() {
            i += 1;
        }
        let tok = &val[start..i];
        vals[count] = if tok.eq_ignore_ascii_case(b"auto") {
            None
        } else {
            parse_css_length(tok).map(|n| n.clamp(0, 128))
        };
        count += 1;
    }
    match count {
        1 => {
            if let Some(v) = vals[0] {
                *top = v;
                *right = v;
                *bottom = v;
                *left = v;
            }
        }
        2 => {
            if let Some(v) = vals[0] {
                *top = v;
                *bottom = v;
            }
            if let Some(v) = vals[1] {
                *right = v;
                *left = v;
            }
        }
        3 => {
            if let Some(v) = vals[0] {
                *top = v;
            }
            if let Some(v) = vals[1] {
                *right = v;
                *left = v;
            }
            if let Some(v) = vals[2] {
                *bottom = v;
            }
        }
        4 => {
            if let Some(v) = vals[0] {
                *top = v;
            }
            if let Some(v) = vals[1] {
                *right = v;
            }
            if let Some(v) = vals[2] {
                *bottom = v;
            }
            if let Some(v) = vals[3] {
                *left = v;
            }
        }
        _ => {}
    }
}

/// Reads a length in the two forms this engine converts: a bare number and a
/// `px` suffix.
///
/// A percentage, or a unit this engine does not convert (`em`, `rem`, `vw`,
/// `vh`), is refused rather than guessed at: `width: 50%` is not fifty
/// pixels, and a layout layer that dropped the unit and kept the digits would
/// lay the page out in numbers nobody converted. `crate::css`'s own reader
/// (`parse_length`) has always refused the same suffix; this layer now does
/// too, so the two agree on what a length is.
///
/// `line-height` is the one property whose value is not a length at all: its
/// unitless form is a ratio, read by [`parse_css_milli`].
fn parse_css_length(val: &[u8]) -> Option<i16> {
    let val = trim_ascii(val);
    if val.is_empty() {
        return None;
    }
    let (neg, val) = if val[0] == b'-' {
        (true, &val[1..])
    } else {
        (false, val)
    };
    let mut num: i32 = 0;
    let mut any = false;
    let mut at = 0usize;
    while at < val.len() && val[at].is_ascii_digit() {
        num = num.saturating_mul(10).saturating_add((val[at] - b'0') as i32);
        any = true;
        at += 1;
    }
    if !any {
        return None;
    }
    // A percentage or a unit we do not implement is not guessed at. The `px`
    // suffix and a bare number are the two forms accepted -- the same rule
    // `crate::css::parse_length` states.
    if at < val.len() && !val[at..].eq_ignore_ascii_case(b"px") {
        return None;
    }
    let res = if neg { -num } else { num };
    Some(res.clamp(i16::MIN as i32, i16::MAX as i32) as i16)
}

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first == b' ' || first == b'\t' || first == b'\n' || first == b'\r' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last == b' ' || last == b'\t' || last == b'\n' || last == b'\r' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    fn styled<'a>(dom: &'a Dom, html: &[u8], tag: &[u8]) -> BoxStyle {
        let _ = html;
        let node = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(dom) == tag)
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let sheet = css::Stylesheet::empty();
        compute(dom, node, &sheet, None)
    }

    #[test]
    fn a_heading_is_a_scaled_bold_block_with_margins() {
        let mut dom = Dom::new();
        dom.parse(b"<h1>Title</h1>");
        let style = styled(&dom, b"", b"h1");
        assert_eq!(style.display, Display::Block);
        assert_eq!(style.scale, 2);
        assert!(style.bold);
        assert!(style.margin_top > 0);
        assert!(style.margin_bottom > 0);
    }

    #[test]
    fn an_anchor_is_inline_and_a_list_item_is_not() {
        let mut dom = Dom::new();
        dom.parse(b"<ul><li><a href='/x'>x</a></li></ul>");
        let anchor = styled(&dom, b"", b"a");
        let item = styled(&dom, b"", b"li");
        assert_eq!(anchor.display, Display::Inline);
        assert_eq!(item.display, Display::ListItem);
        assert!(item.list_item);
        assert!(item.padding_left == 0);
    }

    #[test]
    fn inherited_colour_and_rung_reach_a_child() {
        let mut dom = Dom::new();
        dom.parse(b"<div style='color:#112233;font-size:24px'>a<span>b</span></div>");
        let div = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"div")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let span = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"span")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let sheet = css::Stylesheet::empty();
        let parent = compute(&dom, div, &sheet, None);
        let child = compute(&dom, span, &sheet, Some(&parent));
        assert_eq!(child.css.color, 0xFF112233);
        assert!(child.css.has_color);
        assert_eq!(child.scale, 2);
    }

    #[test]
    fn an_ink_inherited_from_a_dark_band_does_not_reach_a_light_one() {
        // The panel and its ink are both the page's and the pair reads. A child
        // inherits the ink but paints no panel of its own -- the band under it
        // is the reader's surface, and white on that is no words at all.
        let mut dom = Dom::new();
        dom.parse(b"<div class='bar'>a<span>b</span></div>");
        let sheet = css::parse_stylesheet(b".bar{color:#ffffff;background:#0969da}", css::TokenStore::NONE);
        let div = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"div")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let span = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"span")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let bar = compute(&dom, div, &sheet, None);
        assert!(bar.css.has_color && bar.css.has_background);
        let child = compute(&dom, span, &sheet, Some(&bar));
        assert!(!child.css.has_color);
    }

    #[test]
    fn a_hidden_element_is_not_laid_out() {
        let mut dom = Dom::new();
        dom.parse(b"<input type='hidden' name='csrf' value='x'><p>shown</p>");
        let input = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"input")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let sheet = css::Stylesheet::empty();
        let style = compute(&dom, input, &sheet, None);
        assert_eq!(style.display, Display::None);
        assert!(style.hidden);
    }

    #[test]
    fn a_input_is_a_field_with_its_name_and_value() {
        let mut dom = Dom::new();
        dom.parse(b"<form><input name='q' value='rust' placeholder='Search'></form>");
        let input = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"input")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let sheet = css::Stylesheet::empty();
        let style = compute(&dom, input, &sheet, None);
        assert_eq!(style.field, FieldKind::Input);
        assert_eq!(style.input_type, InputType::Text);
        assert_eq!(style.field_name.len as usize, 1);
        assert_eq!(style.field_value.len as usize, 4);
        assert!(style.height >= 40);
    }

    #[test]
    fn a_presentational_width_attribute_is_read() {
        let mut dom = Dom::new();
        dom.parse(b"<img src='/a.png' width='320' height='180'>");
        let img = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"img")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let sheet = css::Stylesheet::empty();
        let style = compute(&dom, img, &sheet, None);
        assert_eq!(style.width, 320);
        assert_eq!(style.height, 180);
    }

    #[test]
    fn text_align_properties_are_parsed_and_inherited() {
        let mut dom = Dom::new();
        dom.parse(b"<div style='text-align: center;'><p style='text-align: right;'>right</p><span>inherit</span></div>");
        let div = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"div")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let p = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"p")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let span = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"span")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let sheet = css::Stylesheet::empty();
        let div_style = compute(&dom, div, &sheet, None);
        let p_style = compute(&dom, p, &sheet, Some(&div_style));
        let span_style = compute(&dom, span, &sheet, Some(&div_style));

        assert_eq!(div_style.text_align, TextAlign::Center);
        assert_eq!(p_style.text_align, TextAlign::Right);
        assert_eq!(span_style.text_align, TextAlign::Center);
    }

    #[test]
    fn list_style_type_defaults_and_override_none() {
        let mut dom = Dom::new();
        dom.parse(b"<ul><li>default</li><li style='list-style-type: none;'>none</li><li style='list-style-type: decimal;'>num</li></ul>");
        let lis: std::vec::Vec<NodeId> = dom
            .nodes()
            .iter()
            .enumerate()
            .filter(|(_, n)| n.is_element() && n.tag.get(&dom) == b"li")
            .map(|(i, _)| i as NodeId)
            .collect();
        let sheet = css::Stylesheet::empty();
        let li0 = compute(&dom, lis[0], &sheet, None);
        let li1 = compute(&dom, lis[1], &sheet, None);
        let li2 = compute(&dom, lis[2], &sheet, None);

        assert_eq!(li0.list_style_type, ListStyleType::Disc);
        assert_eq!(li1.list_style_type, ListStyleType::None);
        assert_eq!(li2.list_style_type, ListStyleType::Decimal);
    }

    #[test]
    fn white_space_and_positioning_properties() {
        let mut dom = Dom::new();
        dom.parse(b"<div style='white-space: nowrap; position: relative; top: 12px; left: 24px;'><p style='white-space: pre; position: absolute;'>code</p></div>");
        let div = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"div")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let p = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"p")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let sheet = css::Stylesheet::empty();
        let div_style = compute(&dom, div, &sheet, None);
        let p_style = compute(&dom, p, &sheet, Some(&div_style));

        assert_eq!(div_style.white_space, WhiteSpace::Nowrap);
        assert_eq!(div_style.position, Position::Relative);
        assert_eq!(div_style.top, 12);
        assert!(div_style.has_top);
        assert_eq!(div_style.left, 24);
        assert!(div_style.has_left);

        assert_eq!(p_style.white_space, WhiteSpace::Pre);
        assert!(p_style.preformatted);
        assert_eq!(p_style.position, Position::Absolute);
    }

    #[test]
    fn unsupported_styles_emit_explicit_notices() {
        let mut dom = Dom::new();
        dom.parse(b"<div style='transform: rotate(45deg); opacity: 0.8; color: #ff0000;'>test</div>");
        let div = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"div")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let sheet = css::Stylesheet::empty();
        let style = compute(&dom, div, &sheet, None);

        assert!(style.has_unsupported());
        assert_eq!(style.unsupported_count, 2);
        assert_eq!(style.unsupported[0].as_str(), "transform");
        assert_eq!(style.unsupported[1].as_str(), "opacity");
        // Supported properties are still applied
        assert_eq!(style.css.color, 0xFFFF0000);
    }

    #[test]
    fn inline_svg_participates_in_layout_with_dimensions_and_viewbox() {
        let mut dom = Dom::new();
        dom.parse(b"<svg width='100' height='50'><rect width='100' height='50'/></svg>");
        let svg = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"svg")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let rect = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"rect")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let sheet = css::Stylesheet::empty();
        let svg_style = compute(&dom, svg, &sheet, None);
        let rect_style = compute(&dom, rect, &sheet, Some(&svg_style));

        assert_eq!(svg_style.display, Display::Inline);
        assert!(svg_style.is_inline_level());
        assert_eq!(svg_style.width, 100);
        assert_eq!(svg_style.height, 50);
        assert_eq!(rect_style.display, Display::None);

        let mut dom2 = Dom::new();
        dom2.parse(b"<svg style='viewbox: 0 0 200 100'></svg>");
        let svg2 = dom2
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom2) == b"svg")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let svg2_style = compute(&dom2, svg2, &sheet, None);
        assert_eq!(svg2_style.width, 200);
        assert_eq!(svg2_style.height, 100);

        let mut dom3 = Dom::new();
        dom3.parse(b"<svg width='60' style='viewbox: 0 0 200 100'></svg>");
        let svg3 = dom3
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom3) == b"svg")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let svg3_style = compute(&dom3, svg3, &sheet, None);
        assert_eq!(svg3_style.width, 60);
        assert_eq!(svg3_style.height, 30);
    }

    #[test]
    fn stylesheet_rules_cascade_box_layout_properties_with_specificity_and_inline_override() {
        let mut dom = Dom::new();
        dom.parse(
            b"<html><head><style>\
            div { display: block; text-align: left; }\
            .row { display: flex; flex-direction: row; justify-content: space-between; gap: 12px; font-weight: bold; }\
            #hero { text-align: center; }\
            .hidden { display: none; }\
            </style></head><body>\
            <div id='hero' class='row'><span>A</span></div>\
            <div class='hidden' style='display: block'>Shown</div>\
            <div class='hidden'>Gone</div>\
            </body></html>",
        );
        let sheet = css::parse_stylesheet(dom.css(), dom.token_store());
        let divs: [NodeId; 3] = {
            let mut ids = [0u16; 3];
            let mut k = 0usize;
            for (i, n) in dom.nodes().iter().enumerate() {
                if n.is_element() && n.tag.get(&dom) == b"div" {
                    ids[k] = i as NodeId;
                    k += 1;
                }
            }
            assert_eq!(k, 3);
            ids
        };

        let hero = compute(&dom, divs[0], &sheet, None);
        assert_eq!(hero.display, Display::Flex);
        assert_eq!(hero.flex_direction, FlexDirection::Row);
        assert_eq!(hero.justify_content, JustifyContent::SpaceBetween);
        assert_eq!(hero.gap, 12);
        assert!(hero.bold);
        assert_eq!(hero.text_align, TextAlign::Center);

        let overridden = compute(&dom, divs[1], &sheet, None);
        assert_eq!(overridden.display, Display::Block);
        assert!(!overridden.hidden);

        let hidden = compute(&dom, divs[2], &sheet, None);
        assert_eq!(hidden.display, Display::None);
        assert!(hidden.hidden);
    }

    #[test]
    fn nested_pre_and_list_preserve_user_agent_white_space_and_marker() {
        let mut dom = Dom::new();
        dom.parse(b"<div><pre>a  b</pre><ol><ul><li>item</li></ul></ol></div>");
        let sheet = css::Stylesheet::empty();

        let find_tag = |tag: &[u8]| -> NodeId {
            dom.nodes()
                .iter()
                .enumerate()
                .find(|(_, n)| n.is_element() && n.tag.get(&dom) == tag)
                .map(|(i, _)| i as NodeId)
                .unwrap()
        };

        let div_id = find_tag(b"div");
        let pre_id = find_tag(b"pre");
        let ol_id = find_tag(b"ol");
        let ul_id = find_tag(b"ul");

        let div_s = compute(&dom, div_id, &sheet, None);
        let pre_s = compute(&dom, pre_id, &sheet, Some(&div_s));
        assert_eq!(pre_s.white_space, WhiteSpace::Pre);
        assert!(pre_s.preformatted);

        let ol_s = compute(&dom, ol_id, &sheet, Some(&div_s));
        assert_eq!(ol_s.list_style_type, ListStyleType::Decimal);
        let ul_s = compute(&dom, ul_id, &sheet, Some(&ol_s));
        assert_eq!(ul_s.list_style_type, ListStyleType::Disc);
    }

    /// A track list this engine cannot read is refused, not counted: the
    /// column count is never invented from a value nobody parsed.
    #[test]
    fn a_track_list_this_engine_cannot_read_gets_no_column_count() {
        // `repeat(auto-fill, ...)`: the count the container's width decides.
        assert_eq!(
            grid_template_columns(b"repeat(auto-fill, minmax(120px, 1fr))"),
            None
        );
        assert_eq!(grid_template_columns(b"repeat(auto-fit, 1fr)"), None);
        // `none` and `subgrid` name a track list, not tracks -- and neither
        // is one column, which is the count a whitespace split gave them.
        assert_eq!(grid_template_columns(b"none"), None);
        assert_eq!(grid_template_columns(b"subgrid"), None);
        // A `repeat` nested in a list, a line name and an empty value are
        // not counts this engine reads either.
        assert_eq!(grid_template_columns(b"repeat(2, 1fr) 100px"), None);
        assert_eq!(grid_template_columns(b"[full-start] 1fr [full-end]"), None);
        assert_eq!(grid_template_columns(b"repeat(3, )"), None);
        assert_eq!(grid_template_columns(b"repeat(0, 1fr)"), None);
        assert_eq!(grid_template_columns(b"repeat(3)"), None);
        assert_eq!(grid_template_columns(b"   "), None);
    }

    /// The two forms the engine does read still produce their column count.
    #[test]
    fn a_track_list_the_engine_reads_counts_its_columns() {
        assert_eq!(grid_template_columns(b"repeat(3, 1fr)"), Some(3));
        assert_eq!(
            grid_template_columns(b"repeat(3, minmax(120px, 1fr))"),
            Some(3)
        );
        assert_eq!(grid_template_columns(b"1fr 1fr"), Some(2));
        assert_eq!(grid_template_columns(b"120px auto 1fr"), Some(3));
        assert_eq!(grid_template_columns(b"1fr"), Some(1));
        // Whitespace inside a function separates its arguments, not tracks.
        assert_eq!(grid_template_columns(b"minmax(120px, 1fr)"), Some(1));
        assert_eq!(grid_template_columns(b"minmax(120px,1fr) 1fr"), Some(2));
        // A unit the engine does not convert still names one track: the
        // count counts tracks, not sizes.
        assert_eq!(grid_template_columns(b"50% 2em"), Some(2));
    }

    /// End to end: the refusal leaves the default in place and is reported
    /// when the declaration arrived inline.
    #[test]
    fn an_unreadable_grid_template_columns_leaves_the_default_and_is_noticed() {
        let mut dom = Dom::new();
        dom.parse(b"<div style='display: grid; grid-template-columns: repeat(auto-fill, minmax(120px, 1fr));'>a</div>");
        let div = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"div")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let sheet = css::Stylesheet::empty();
        let style = compute(&dom, div, &sheet, None);
        // The default two columns, not the two whitespace tokens of an
        // unparseable auto-fill list.
        assert_eq!(style.grid_columns, 2);
        assert!(style.has_unsupported());
        assert_eq!(style.unsupported[0].as_str(), "grid-template-columns");
    }

    /// The same value arriving in a stylesheet rule is recorded nowhere: the
    /// record flag is off there, so a refused track list is simply dropped
    /// and the element keeps the columns it already had.
    #[test]
    fn an_unreadable_track_list_in_a_rule_is_silently_ignored() {
        let mut dom = Dom::new();
        dom.parse(b"<div class='g'>a</div>");
        let sheet = css::parse_stylesheet(
            b".g{grid-template-columns:none}.h{grid-template-columns:1fr 1fr}",
            css::TokenStore::NONE,
        );
        let div = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"div")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let style = compute(&dom, div, &sheet, None);
        assert_eq!(style.grid_columns, 2);
        assert!(!style.has_unsupported());
        // The readable list beside it still lands two columns.
        let mut dom2 = Dom::new();
        dom2.parse(b"<div class='h'>a</div>");
        let div2 = dom2
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom2) == b"div")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        assert_eq!(compute(&dom2, div2, &sheet, None).grid_columns, 2);
    }

    /// A length is read only as a bare number or a `px` suffix.
    #[test]
    fn a_length_is_read_only_as_px_or_unitless() {
        assert_eq!(parse_css_length(b"50px"), Some(50));
        assert_eq!(parse_css_length(b"50"), Some(50));
        assert_eq!(parse_css_length(b"50PX"), Some(50));
        assert_eq!(parse_css_length(b"-10px"), Some(-10));
        assert_eq!(parse_css_length(b"0"), Some(0));
        // A percentage, or a unit nobody converts, is refused.
        assert_eq!(parse_css_length(b"50%"), None);
        assert_eq!(parse_css_length(b"2em"), None);
        assert_eq!(parse_css_length(b"3vw"), None);
        assert_eq!(parse_css_length(b"1.5rem"), None);
        assert_eq!(parse_css_length(b"12pt"), None);
        assert_eq!(parse_css_length(b"auto"), None);
        assert_eq!(parse_css_length(b""), None);
        assert_eq!(parse_css_length(b"-"), None);
    }

    /// End to end on every box length the engine reads: a unit it cannot
    /// convert leaves the default, it does not become that many pixels.
    #[test]
    fn a_length_written_in_a_unit_nobody_converts_leaves_the_default() {
        let mut dom = Dom::new();
        dom.parse(b"<div style='width: 50%; height: 50%; margin: 2em; padding: 1rem; top: 3vw; right: 4vh; bottom: 5em; left: 6%;'>a</div>");
        let div = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"div")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let sheet = css::Stylesheet::empty();
        let style = compute(&dom, div, &sheet, None);
        assert_eq!(style.width, 0);
        assert!(!style.has_width);
        assert_eq!(style.height, 0);
        assert!(!style.has_height);
        assert_eq!(style.margin_top, 0);
        assert_eq!(style.margin_right, 0);
        assert_eq!(style.margin_bottom, 0);
        assert_eq!(style.margin_left, 0);
        assert_eq!(style.padding_top, 0);
        assert_eq!(style.padding_right, 0);
        assert_eq!(style.padding_bottom, 0);
        assert_eq!(style.padding_left, 0);
        assert_eq!(style.top, 0);
        assert!(!style.has_top);
        assert_eq!(style.right, 0);
        assert!(!style.has_right);
        assert_eq!(style.bottom, 0);
        assert!(!style.has_bottom);
        assert_eq!(style.left, 0);
        assert!(!style.has_left);
    }

    /// The same lengths in `px` and unitless still land, so the refusal
    /// costs a page nothing it could read before.
    #[test]
    fn a_length_written_in_px_still_lands() {
        let mut dom = Dom::new();
        dom.parse(b"<div style='width: 120px; margin-top: 8px; left: 4px;'>a</div>");
        let div = dom
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(&dom) == b"div")
            .map(|(i, _)| i as NodeId)
            .unwrap();
        let sheet = css::Stylesheet::empty();
        let style = compute(&dom, div, &sheet, None);
        assert_eq!(style.width, 120);
        assert!(style.has_width);
        assert_eq!(style.margin_top, 8);
        assert_eq!(style.left, 4);
        assert!(style.has_left);
    }

    /// `line-height` is a ratio, not a length: the bare number keeps working.
    #[test]
    fn line_height_keeps_reading_a_bare_ratio_and_a_px_length() {
        assert_eq!(parse_css_milli(b"1.5"), Some(1500));
        assert_eq!(parse_css_milli(b"2"), Some(2000));
        assert_eq!(parse_css_milli(b"1"), Some(1000));
        // A unit written on the ratio is refused, not read as the bare
        // number: 1.5rem is a length nobody converted.
        assert_eq!(parse_css_milli(b"1.5rem"), None);
        assert_eq!(parse_css_milli(b"1.5em"), None);
        assert_eq!(parse_css_milli(b"normal"), None);

        let mut dom = Dom::new();
        dom.parse(b"<p style='line-height: 1.5;'>a</p><p style='line-height: 20px;'>b</p>");
        let ps: std::vec::Vec<NodeId> = dom
            .nodes()
            .iter()
            .enumerate()
            .filter(|(_, n)| n.is_element() && n.tag.get(&dom) == b"p")
            .map(|(i, _)| i as NodeId)
            .collect();
        let sheet = css::Stylesheet::empty();
        let ratio = compute(&dom, ps[0], &sheet, None);
        assert_eq!(ratio.line_height_milli, 1500);
        assert_eq!(ratio.line_height, 0);
        let fixed = compute(&dom, ps[1], &sheet, None);
        assert_eq!(fixed.line_height, 20);
        assert_eq!(fixed.line_height_milli, 0);
    }
}
