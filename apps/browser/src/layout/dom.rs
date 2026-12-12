// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! A bounded DOM for the browser's layout engine.
//!
//! WHY this exists: the reader flattens a page into lines before it is
//! drawn, which is why it cannot express a table, a form control or a
//! block whose width depends on its parent. A browser view needs the
//! element structure to lay the page out, so this module keeps a small
//! tree of elements and text.
//!
//! Everything is fixed-capacity and zero-allocation. Nodes, attributes,
//! decoded text and the stylesheet text live in arrays owned by [`Dom`].
//! A document that exceeds a capacity is parsed up to that capacity and
//! reports [`Dom::truncated`]; nothing panics and nothing is invented.
//!
//! The parser is deliberately forgiving in the way browsers are: void
//! elements never wait for a close tag, a paragraph is closed by the next
//! block element, a list item by the next item, and a close tag only pops
//! when it matches an open element.

/// The most nodes one document may hold.
pub const MAX_NODES: usize = 3072;

/// The most decoded text bytes one document may hold.
pub const MAX_TEXT_BYTES: usize = 64 * 1024;

/// The most attributes one document may hold.
pub const MAX_ATTRS: usize = 4096;

/// The deepest element nesting the parser tracks.
///
/// WHY a parser is bounded but the tree is not: an element opened past
/// this depth is still added as a child, it just does not become the
/// parent of what follows. A page with a runaway <div> therefore keeps
/// its text instead of losing it.
pub const MAX_DEPTH: usize = 64;

/// The most links (anchors with an href) one document may hold.
pub const MAX_LINKS: usize = 128;

/// The most bytes of stylesheet text one document may carry, from its own
/// `<style>` tags and from the files it links.
///
/// WHY so much of it: the bytes kept here are rules rather than files -- a
/// linked stylesheet is cut to what this engine can apply before it lands --
/// and a page that chains its styles needs the rules of every file it reaches
/// to sit side by side.
pub const MAX_CSS_BYTES: usize = 32 * 1024;

/// The room one document keeps for the `--token` names its styles declared.
///
/// WHY beside the style text and not inside it: a theme's token file carries no
/// rule this engine paints from, so the text it is written in is given back
/// when a stylesheet is cut down to what reaches a pixel -- and the names the
/// rules of the next file ask for would be gone with it. The names survive
/// here, out of the text they came from.
///
/// WHY this much: a name and its value together run to about forty-seven bytes
/// on a live page measured on 2026-10-28, and [`crate::css::MAX_TOKENS`] of them
/// are what the stylesheet window can reach, so the room is the table's full
/// count at that price. As with the table, the bytes are sized so that the
/// window is what cuts a theme short, not the arena.
pub const MAX_TOKEN_TEXT_BYTES: usize = 40 * 1024;

/// The most `<link rel="stylesheet">` addresses one document may name.
///
/// WHY a chain rather than one: a page that splits its styles is ordinary,
/// and the file that carries its colours and its type is not always the one it
/// asks for first.
///
/// WHY twenty-four: a site that ships one file per colour theme names eighteen
/// token sheets -- hundreds of declarations of custom properties, none of them
/// a rule this engine reads -- before the first file with a selector in it. A
/// walk that stops short of them styles nothing, and the reader measures the
/// chain once, at parse time, so the room is for the whole of it.
///
/// WHY not more: each link is fetched before the page is drawn, so the walk
/// also stops where the rule budget is spent, and the links past that are the
/// page's own business.
pub const MAX_STYLESHEET_LINKS: usize = 24;

/// The most `<link rel="icon">` addresses one document may name.
///
/// WHY more than one: a page lists its picture in the formats it likes best,
/// and the first is often one this browser has no decoder for. Four reaches
/// a drawable file past the vector variant and the sizes the page names for
/// other screens, without turning the icon into four more fetches.
pub const MAX_ICON_LINKS: usize = 4;

/// The longest tag name kept whole. A longer name is truncated, which can
/// only make it stop matching a selector; it never splits a node.
const MAX_TAG_BYTES: usize = 20;

/// An index into a [`Dom`]'s arenas.
pub type NodeId = u16;

/// The absence of a node.
pub const NO_NODE: NodeId = u16::MAX;

/// The absence of a link.
pub const NO_LINK: u8 = u8::MAX;

/// A range in the document's text pool.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StrRef {
    pub start: u32,
    pub len: u16,
}

impl StrRef {
    pub const EMPTY: Self = Self { start: 0, len: 0 };

    pub fn from_slice(bytes: &[u8], start: usize) -> Self {
        Self {
            start: start as u32,
            len: bytes.len().min(u16::MAX as usize) as u16,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn get<'a>(&self, dom: &'a Dom) -> &'a [u8] {
        let start = (self.start as usize).min(dom.text_len);
        let end = (start + self.len as usize).min(dom.text_len);
        &dom.text[start..end]
    }
}

/// What a node is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NodeKind {
    Document,
    Element,
    Text,
}

/// One attribute, with both strings in the text pool.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Attr {
    pub name: StrRef,
    pub value: StrRef,
}

impl Attr {
    pub const EMPTY: Self = Self {
        name: StrRef::EMPTY,
        value: StrRef::EMPTY,
    };
}

/// One node of the tree.
#[derive(Clone, Copy, Debug)]
pub struct Node {
    pub kind: NodeKind,
    /// The lowercased tag name for an element, empty otherwise.
    pub tag: StrRef,
    /// The decoded text for a text node, empty otherwise.
    pub text: StrRef,
    pub parent: NodeId,
    pub first_child: NodeId,
    pub last_child: NodeId,
    pub next_sibling: NodeId,
    pub attr_start: u16,
    pub attr_count: u16,
    /// The anchor this element opens, or [`NO_LINK`].
    pub link: u8,
}

impl Node {
    pub const EMPTY: Self = Self {
        kind: NodeKind::Document,
        tag: StrRef::EMPTY,
        text: StrRef::EMPTY,
        parent: NO_NODE,
        first_child: NO_NODE,
        last_child: NO_NODE,
        next_sibling: NO_NODE,
        attr_start: 0,
        attr_count: 0,
        link: NO_LINK,
    };

    pub fn is_element(&self) -> bool {
        self.kind == NodeKind::Element
    }

    pub fn is_text(&self) -> bool {
        self.kind == NodeKind::Text
    }
}

/// Which of the tree's own budgets was reached while parsing.
///
/// WHY named rather than folded into `truncated`: the flag says the document
/// is not all here, and that is the honest thing to tell a reader. It is not
/// the thing to tell anyone trying to fix it, because the budgets fail for
/// different reasons -- a page with ten thousand elements and a page with one
/// enormous stylesheet both say `true`.
pub const OVERFLOW_NODES: u32 = 1 << 0;
pub const OVERFLOW_TEXT: u32 = 1 << 1;
pub const OVERFLOW_ATTRS: u32 = 1 << 2;
pub const OVERFLOW_CSS: u32 = 1 << 3;
pub const OVERFLOW_DEPTH: u32 = 1 << 4;

/// Parsed `<meta name="viewport" content="...">` directives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ViewportMeta {
    pub has_viewport: bool,
    pub width_device_width: bool,
    pub width_px: u16,
    pub initial_scale_milli: u16,
    pub minimum_scale_milli: u16,
    pub maximum_scale_milli: u16,
    pub user_scalable: bool,
}

impl ViewportMeta {
    pub const EMPTY: Self = Self {
        has_viewport: false,
        width_device_width: false,
        width_px: 0,
        initial_scale_milli: 0,
        minimum_scale_milli: 0,
        maximum_scale_milli: 0,
        user_scalable: true,
    };

    /// Parses comma- or semicolon-separated viewport directives.
    pub fn parse(content: &[u8]) -> Self {
        let mut meta = Self::EMPTY;
        let mut any = false;
        for part in content.split(|&b| b == b',' || b == b';') {
            let part = trim_ascii_ws(part);
            if part.is_empty() {
                continue;
            }
            let Some(eq) = part.iter().position(|&b| b == b'=') else {
                continue;
            };
            let key = trim_ascii_ws(&part[..eq]);
            let val = trim_ascii_ws(&part[eq + 1..]);
            if key.eq_ignore_ascii_case(b"width") {
                if val.eq_ignore_ascii_case(b"device-width") {
                    meta.width_device_width = true;
                    meta.width_px = 0;
                    any = true;
                } else if val.eq_ignore_ascii_case(b"device-height") {
                    any = true;
                } else if let Some(px) = parse_viewport_px(val) {
                    meta.width_px = px;
                    meta.width_device_width = false;
                    any = true;
                }
            } else if key.eq_ignore_ascii_case(b"initial-scale") {
                if let Some(milli) = parse_scale_milli(val) {
                    meta.initial_scale_milli = milli;
                    any = true;
                }
            } else if key.eq_ignore_ascii_case(b"minimum-scale") {
                if let Some(milli) = parse_scale_milli(val) {
                    meta.minimum_scale_milli = milli;
                    any = true;
                }
            } else if key.eq_ignore_ascii_case(b"maximum-scale") {
                if let Some(milli) = parse_scale_milli(val) {
                    meta.maximum_scale_milli = milli;
                    any = true;
                }
            } else if key.eq_ignore_ascii_case(b"user-scalable") {
                if val.eq_ignore_ascii_case(b"yes")
                    || val == b"1"
                    || val.eq_ignore_ascii_case(b"true")
                {
                    meta.user_scalable = true;
                    any = true;
                } else if val.eq_ignore_ascii_case(b"no")
                    || val == b"0"
                    || val.eq_ignore_ascii_case(b"false")
                {
                    meta.user_scalable = false;
                    any = true;
                }
            }
        }
        meta.has_viewport = any;
        meta
    }

    /// Computes the effective layout content width given the physical viewport
    /// width and horizontal chrome padding.
    ///
    /// Returns `device_viewport_w.saturating_sub(padding_x)` when no viewport
    /// meta is present or when `width=device-width` is set; otherwise returns
    /// the explicit pixel width (or `base / initial_scale`) clamped to `[320..=2400]`.
    pub fn effective_content_width(&self, device_viewport_w: usize, padding_x: usize) -> usize {
        let base = device_viewport_w.saturating_sub(padding_x);
        if !self.has_viewport || self.width_device_width {
            return base;
        }
        let width = if self.width_px > 0 {
            self.width_px as usize
        } else if self.initial_scale_milli > 0 {
            base.saturating_mul(1000) / (self.initial_scale_milli as usize)
        } else {
            return base;
        };
        width.clamp(320, 2400)
    }
}

fn trim_ascii_ws(raw: &[u8]) -> &[u8] {
    let mut start = 0usize;
    let mut end = raw.len();
    while start < end && raw[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && raw[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &raw[start..end]
}

fn parse_viewport_px(raw: &[u8]) -> Option<u16> {
    let mut s = trim_ascii_ws(raw);
    if s.len() >= 2 && s[s.len() - 2..].eq_ignore_ascii_case(b"px") {
        s = trim_ascii_ws(&s[..s.len() - 2]);
    }
    if s.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.saturating_mul(10).saturating_add((b - b'0') as u32);
    }
    if val == 0 {
        return None;
    }
    Some(val.min(u16::MAX as u32) as u16)
}

fn parse_scale_milli(raw: &[u8]) -> Option<u16> {
    let s = trim_ascii_ws(raw);
    if s.is_empty() {
        return None;
    }
    let (int_part, frac_part) = match s.iter().position(|&b| b == b'.') {
        Some(dot) => (&s[..dot], Some(&s[dot + 1..])),
        None => (s, None),
    };
    if int_part.is_empty() && frac_part.map_or(true, |f| f.is_empty()) {
        return None;
    }
    let mut whole = 0u32;
    for &b in int_part {
        if !b.is_ascii_digit() {
            return None;
        }
        whole = whole.saturating_mul(10).saturating_add((b - b'0') as u32);
    }
    let mut frac_milli = 0u32;
    if let Some(frac) = frac_part {
        let mut scale = 100u32;
        for &b in frac {
            if !b.is_ascii_digit() {
                return None;
            }
            if scale > 0 {
                frac_milli += ((b - b'0') as u32) * scale;
                scale /= 10;
            }
        }
    }
    let total = whole.saturating_mul(1000).saturating_add(frac_milli);
    if total == 0 {
        return None;
    }
    Some(total.min(10_000) as u16)
}

/// What a document says about itself.
///
/// WHY this is kept beside the tree instead of in it: none of it is body
/// content, so the reader never draws it -- but the tab, the history list, the
/// download sheet and the start page all need a name for the page, and until
/// now the only name any of them had was the URL it was fetched from.
///
/// Every field is a range in the document's text pool, already entity-decoded
/// and reduced to the glyphs the face can draw. An empty range means the
/// document did not say, which is reported as such rather than guessed.
#[derive(Clone, Copy, Debug)]
pub struct DocMeta {
    /// The text of the first `<title>`, or of `og:title` when it has none.
    pub title: StrRef,
    /// `meta[name="description"]` or `og:description`.
    pub description: StrRef,
    /// The hrefs of the `<link rel="icon">` tags, in the order the document
    /// gave them. `icon_count` says how many of the four it actually named.
    pub icons: [StrRef; MAX_ICON_LINKS],
    pub icon_count: u8,
    /// The hrefs of the `<link rel="stylesheet">` tags, in the order the
    /// document gave them. `stylesheet_count` says how many of the four it
    /// actually named.
    pub stylesheets: [StrRef; MAX_STYLESHEET_LINKS],
    pub stylesheet_count: u8,
    /// Parsed `<meta name="viewport" content="...">`.
    pub viewport: ViewportMeta,
    /// Raw `<meta http-equiv="Content-Security-Policy" content="...">`.
    pub csp: [u8; 256],
    pub csp_len: usize,
    /// Additional `<meta http-equiv="Content-Security-Policy">` policies beyond the first.
    pub csp_extra: [StrRef; 4],
    pub csp_extra_count: u8,
}

impl DocMeta {
    pub const EMPTY: Self = Self {
        title: StrRef::EMPTY,
        description: StrRef::EMPTY,
        icons: [StrRef::EMPTY; MAX_ICON_LINKS],
        icon_count: 0,
        stylesheets: [StrRef::EMPTY; MAX_STYLESHEET_LINKS],
        stylesheet_count: 0,
        viewport: ViewportMeta::EMPTY,
        csp: [0; 256],
        csp_len: 0,
        csp_extra: [StrRef::EMPTY; 4],
        csp_extra_count: 0,
    };

    pub fn csp_header(&self) -> &[u8] {
        &self.csp[..self.csp_len.min(self.csp.len())]
    }
}

/// The bounded document tree.
pub struct Dom {
    pub(super) nodes: [Node; MAX_NODES],
    pub(super) node_count: usize,
    pub(super) text: [u8; MAX_TEXT_BYTES],
    pub(super) text_len: usize,
    pub(super) attrs: [Attr; MAX_ATTRS],
    pub(super) attr_count: usize,
    links: [StrRef; MAX_LINKS],
    link_count: usize,
    css: [u8; MAX_CSS_BYTES],
    css_len: usize,
    tokens: [crate::css::TokenSlot; crate::css::MAX_TOKENS],
    token_len: usize,
    token_text: [u8; MAX_TOKEN_TEXT_BYTES],
    token_text_len: usize,
    name_bits: [u64; crate::css::NAME_WORDS],
    names_known: bool,
    meta: DocMeta,
    root: NodeId,
    truncated: bool,
    overflow: u32,
}

impl Dom {
    pub const fn new() -> Self {
        Self {
            nodes: [Node::EMPTY; MAX_NODES],
            node_count: 0,
            text: [0; MAX_TEXT_BYTES],
            text_len: 0,
            attrs: [Attr::EMPTY; MAX_ATTRS],
            attr_count: 0,
            links: [StrRef::EMPTY; MAX_LINKS],
            link_count: 0,
            css: [0; MAX_CSS_BYTES],
            css_len: 0,
            tokens: [crate::css::TokenSlot::EMPTY; crate::css::MAX_TOKENS],
            token_len: 0,
            token_text: [0; MAX_TOKEN_TEXT_BYTES],
            token_text_len: 0,
            name_bits: [0; crate::css::NAME_WORDS],
            names_known: false,
            meta: DocMeta::EMPTY,
            root: NO_NODE,
            truncated: false,
            overflow: 0,
        }
    }

    /// Parses `html` and returns the document node.
    pub fn parse(&mut self, html: &[u8]) -> NodeId {
        self.reset();
        let root = self.push_node(NodeKind::Document, StrRef::EMPTY, StrRef::EMPTY);
        self.root = root;
        self.parse_into(html, root, true);
        self.root
    }

    /// Replaces `target`'s children by parsing `html` as an HTML fragment.
    pub fn set_inner_html(&mut self, target: NodeId, html: &[u8]) -> bool {
        let idx = target as usize;
        if idx >= self.node_count || !self.nodes[idx].is_element() {
            return false;
        }
        self.detach_all_children(target);
        if !html.is_empty() {
            self.parse_into(html, target, false);
        }
        true
    }

    /// Serializes `node`'s children as HTML into `out`, returning bytes written.
    pub fn serialize_inner_html(&self, node: NodeId, out: &mut [u8]) -> usize {
        if (node as usize) >= self.node_count {
            return 0;
        }
        let mut pos = 0usize;
        let mut child = self.first_child(node);
        let mut guard = 0usize;
        while let Some(id) = child {
            if guard > self.node_count {
                break;
            }
            guard += 1;
            self.serialize_node_into(id, out, &mut pos, 0);
            child = self.next_sibling(id);
        }
        pos
    }

    fn serialize_node_into(&self, id: NodeId, out: &mut [u8], pos: &mut usize, depth: usize) {
        if depth >= MAX_DEPTH || (id as usize) >= self.node_count {
            return;
        }
        let push_bytes = |dst: &mut [u8], p: &mut usize, src: &[u8]| {
            let avail = dst.len().saturating_sub(*p);
            let n = src.len().min(avail);
            if n > 0 {
                dst[*p..*p + n].copy_from_slice(&src[..n]);
                *p += n;
            }
        };
        let node = self.node(id);
        if node.is_text() {
            for &b in node.text.get(self) {
                match b {
                    b'&' => push_bytes(out, pos, b"&amp;"),
                    b'<' => push_bytes(out, pos, b"&lt;"),
                    b'>' => push_bytes(out, pos, b"&gt;"),
                    _ => push_bytes(out, pos, &[b]),
                }
            }
            return;
        }
        if !node.is_element() {
            return;
        }
        let tag = node.tag.get(self);
        if tag.is_empty() {
            return;
        }
        push_bytes(out, pos, b"<");
        push_bytes(out, pos, tag);
        let start = node.attr_start as usize;
        let end = (start + node.attr_count as usize).min(self.attr_count);
        for attr in &self.attrs[start.min(end)..end] {
            let name = attr.name.get(self);
            if name.is_empty() {
                continue;
            }
            push_bytes(out, pos, b" ");
            push_bytes(out, pos, name);
            push_bytes(out, pos, b"=\"");
            for &b in attr.value.get(self) {
                match b {
                    b'&' => push_bytes(out, pos, b"&amp;"),
                    b'"' => push_bytes(out, pos, b"&quot;"),
                    _ => push_bytes(out, pos, &[b]),
                }
            }
            push_bytes(out, pos, b"\"");
        }
        push_bytes(out, pos, b">");
        if is_void(tag) {
            return;
        }
        let mut child = self.first_child(id);
        let mut guard = 0usize;
        while let Some(cid) = child {
            if guard > self.node_count {
                break;
            }
            guard += 1;
            self.serialize_node_into(cid, out, pos, depth + 1);
            child = self.next_sibling(cid);
        }
        push_bytes(out, pos, b"</");
        push_bytes(out, pos, tag);
        push_bytes(out, pos, b">");
    }

    fn parse_into(&mut self, html: &[u8], root: NodeId, allow_metadata: bool) {
        let mut stack = [NO_NODE; MAX_DEPTH];
        stack[0] = root;
        let mut depth = 1usize;
        let mut i = 0usize;
        let n = html.len();

        while i < n {
            if html[i] != b'<' {
                let start = i;
                while i < n && html[i] != b'<' {
                    i += 1;
                }
                let parent = stack[depth - 1];
                self.push_text(parent, &html[start..i]);
                continue;
            }

            if html[i..].starts_with(b"<!--") {
                i = find_after(html, i + 4, b"-->").unwrap_or(n);
                continue;
            }
            if html[i..].starts_with(b"<!") || html[i..].starts_with(b"<?") {
                i = find_after(html, i + 2, b">").unwrap_or(n);
                continue;
            }

            if html[i..].starts_with(b"</") {
                let (name, name_len, next) = parse_close_tag(html, i + 2);
                i = next;
                if name_len == 0 {
                    continue;
                }
                close_element(&mut stack, &mut depth, &name[..name_len], self);
                continue;
            }

            let Some((tag, next)) = parse_open_tag(html, i + 1) else {
                // A lone `<` is text, which is what a browser shows too.
                self.push_text(stack[depth - 1], b"<");
                i += 1;
                continue;
            };
            i = next;

            // Raw-text elements are not markup. A script body is captured
            // into the DOM so the JS engine can execute it; the first
            // stylesheet is kept because layout needs it; a textarea's body is text.
            if tag.name_eq(b"script") {
                let start = i;
                let close_idx = find_close(html, i, b"script").unwrap_or(n);
                let end = find_close_start(html, start, b"script").unwrap_or(close_idx);
                i = close_idx;
                let node = self.open_element(&tag, &mut stack, &mut depth, allow_metadata);
                if node != NO_NODE && end > start {
                    self.push_raw_text(node, &html[start..end]);
                }
                continue;
            }
            if tag.name_eq(b"style") {
                let start = i;
                if tag.self_closing {
                    continue;
                }
                i = find_close(html, i, b"style").unwrap_or(n);
                let end = find_close_start(html, start, b"style").unwrap_or(i);
                if allow_metadata {
                    self.capture_css(&html[start..end]);
                }
                continue;
            }
            if tag.name_eq(b"title") {
                if tag.self_closing {
                    continue;
                }
                let start = i;
                i = find_close(html, i, b"title").unwrap_or(n);
                let end = find_close_start(html, start, b"title").unwrap_or(i);
                // WHY the title is kept on the document instead of in the tree:
                // it is not body content, so the reader must never draw it --
                // but the tab, the history entry and the download sheet are all
                // asking what this page is called, and nothing but this ever
                // knew. The first title wins, which is what the markup's own
                // order asks for.
                if allow_metadata && end > start && self.meta.title.is_empty() {
                    let mut line = [0u8; 256];
                    let len = one_line(&html[start..end], &mut line);
                    if len > 0 {
                        let title = self.decode_display(&line[..len]);
                        self.meta.title = title;
                    }
                }
                continue;
            }
            if tag.name_eq(b"textarea") {
                let start = i;
                i = find_close(html, i, b"textarea").unwrap_or(n);
                let end = find_close_start(html, start, b"textarea").unwrap_or(i);
                let node = self.open_element(&tag, &mut stack, &mut depth, allow_metadata);
                if node != NO_NODE {
                    self.push_text(node, &html[start..end]);
                }
                continue;
            }

            let self_closing = tag.self_closing || is_void(tag.name());
            let node = self.open_element(&tag, &mut stack, &mut depth, allow_metadata);
            if node == NO_NODE {
                continue;
            }
            if !self_closing && depth < MAX_DEPTH {
                stack[depth] = node;
                depth += 1;
            } else if !self_closing {
                // Deeper than the parser tracks: the element exists, but
                // what follows belongs to the nearest tracked ancestor.
                self.note(OVERFLOW_DEPTH);
            }
        }
    }

    fn reset(&mut self) {
        self.node_count = 0;
        self.text_len = 0;
        self.attr_count = 0;
        self.link_count = 0;
        self.css_len = 0;
        self.token_len = 0;
        self.token_text_len = 0;
        self.name_bits = [0; crate::css::NAME_WORDS];
        self.names_known = false;
        self.meta = DocMeta::EMPTY;
        self.root = NO_NODE;
        self.truncated = false;
        self.overflow = 0;
    }

    /// Records which budget was reached. Every call is also a truncation, so
    /// the readers that only ask `truncated` keep working.
    fn note(&mut self, budget: u32) {
        self.overflow |= budget;
        self.truncated = true;
    }

    pub fn root(&self) -> NodeId {
        self.root
    }

    pub fn node(&self, id: NodeId) -> &Node {
        &self.nodes[(id as usize).min(MAX_NODES - 1)]
    }

    pub fn nodes(&self) -> &[Node] {
        &self.nodes[..self.node_count]
    }

    pub fn node_count(&self) -> usize {
        self.node_count
    }

    pub fn tag<'a>(&'a self, id: NodeId) -> &'a [u8] {
        self.node(id).tag.get(self)
    }

    pub fn text_of<'a>(&'a self, id: NodeId) -> &'a [u8] {
        self.node(id).text.get(self)
    }

    /// What the document said about itself.
    pub fn meta(&self) -> &DocMeta {
        &self.meta
    }

    /// Parses and intersects all `<meta http-equiv="Content-Security-Policy">`
    /// policies declared in `<head>`, returning `None` if none were present.
    pub fn meta_csp_policy(&self) -> Option<crate::http::CspPolicy> {
        let first = self.meta.csp_header();
        if first.is_empty() {
            return None;
        }
        let mut policy = crate::http::CspPolicy::parse(first);
        let extra_count = (self.meta.csp_extra_count as usize).min(self.meta.csp_extra.len());
        for i in 0..extra_count {
            let raw = self.meta.csp_extra[i].get(self);
            if !raw.is_empty() {
                policy.merge(&crate::http::CspPolicy::parse(raw));
            }
        }
        Some(policy)
    }

    /// The stylesheets the document linked, in the order it linked them.
    pub fn stylesheets(&self) -> &[StrRef] {
        let count = (self.meta.stylesheet_count as usize).min(MAX_STYLESHEET_LINKS);
        &self.meta.stylesheets[..count]
    }

    /// The pictures the document offered as its own, in the order it offered
    /// them.
    pub fn icons(&self) -> &[StrRef] {
        let count = (self.meta.icon_count as usize).min(MAX_ICON_LINKS);
        &self.meta.icons[..count]
    }

    /// The value of `name` on this element, or `None`.
    pub fn attr<'a>(&'a self, id: NodeId, name: &[u8]) -> Option<&'a [u8]> {
        let node = self.node(id);
        let start = node.attr_start as usize;
        let end = (start + node.attr_count as usize).min(self.attr_count);
        for attr in &self.attrs[start.min(end)..end] {
            if attr.name.get(self).eq_ignore_ascii_case(name) {
                return Some(attr.value.get(self));
            }
        }
        None
    }

    pub fn has_attr(&self, id: NodeId, name: &[u8]) -> bool {
        self.attr(id, name).is_some()
    }

    /// Sets or updates an attribute on an element node.
    ///
    /// Maintains contiguous attribute slices per node by relocating existing
    /// attributes to the end of `self.attrs` when appending to a node whose
    /// slice is followed by another node's attributes. Rejects lengths above
    /// `u16::MAX` and notes [`OVERFLOW_ATTRS`] / [`OVERFLOW_TEXT`] on capacity
    /// exhaustion without modifying state.
    pub fn set_attr(&mut self, id: NodeId, name: &[u8], value: &[u8]) -> bool {
        let idx = id as usize;
        if idx >= self.node_count || !self.nodes[idx].is_element() {
            return false;
        }
        if name.len() > u16::MAX as usize || value.len() > u16::MAX as usize {
            self.note(OVERFLOW_TEXT);
            return false;
        }
        let start = self.nodes[idx].attr_start as usize;
        let count = self.nodes[idx].attr_count as usize;
        let end = (start + count).min(self.attr_count);
        let actual_count = end.saturating_sub(start);
        for i in start..end {
            if self.attrs[i].name.get(self).eq_ignore_ascii_case(name) {
                if self.text_len + value.len() > MAX_TEXT_BYTES {
                    self.note(OVERFLOW_TEXT);
                    return false;
                }
                let v_start = self.text_len as u32;
                let v_len = value.len() as u16;
                self.text[self.text_len..self.text_len + value.len()].copy_from_slice(value);
                self.text_len += value.len();
                self.attrs[i].value = StrRef { start: v_start, len: v_len };
                return true;
            }
        }
        let relocate = actual_count > 0 && end < self.attr_count;
        let need_attrs = if relocate { actual_count + 1 } else { 1 };
        let mut ok = true;
        if self.attr_count + need_attrs > MAX_ATTRS {
            self.note(OVERFLOW_ATTRS);
            ok = false;
        }
        if self.text_len + name.len() + value.len() > MAX_TEXT_BYTES {
            self.note(OVERFLOW_TEXT);
            ok = false;
        }
        if !ok {
            return false;
        }

        let n_start = self.text_len as u32;
        let n_len = name.len() as u16;
        self.text[self.text_len..self.text_len + name.len()].copy_from_slice(name);
        self.text_len += name.len();

        let v_start = self.text_len as u32;
        let v_len = value.len() as u16;
        self.text[self.text_len..self.text_len + value.len()].copy_from_slice(value);
        self.text_len += value.len();

        if relocate {
            // Relocate existing attributes to the end so this node's attribute
            // slice remains contiguous and never overlaps neighboring nodes.
            let new_start = self.attr_count;
            for i in 0..actual_count {
                self.attrs[new_start + i] = self.attrs[start + i];
            }
            self.nodes[idx].attr_start = new_start as u16;
            self.attr_count += actual_count;
        } else if actual_count == 0 {
            self.nodes[idx].attr_start = self.attr_count as u16;
        }

        let attr_idx = self.attr_count;
        self.attrs[attr_idx] = Attr {
            name: StrRef { start: n_start, len: n_len },
            value: StrRef { start: v_start, len: v_len },
        };
        self.attr_count += 1;
        self.nodes[idx].attr_count = (actual_count + 1) as u16;
        true
    }

    /// Removes the attribute `name` (ASCII case-insensitive) from `id`.
    /// Returns whether the attribute was found and removed.
    pub fn remove_attr(&mut self, id: NodeId, name: &[u8]) -> bool {
        let idx = id as usize;
        if idx >= self.node_count || !self.nodes[idx].is_element() {
            return false;
        }
        let start = self.nodes[idx].attr_start as usize;
        let count = self.nodes[idx].attr_count as usize;
        let end = (start + count).min(self.attr_count);
        for i in start..end {
            if self.attrs[i].name.get(self).eq_ignore_ascii_case(name) {
                for j in i..end.saturating_sub(1) {
                    self.attrs[j] = self.attrs[j + 1];
                }
                let new_count = end.saturating_sub(start).saturating_sub(1);
                self.nodes[idx].attr_count = new_count as u16;
                if end == self.attr_count && self.attr_count > 0 {
                    self.attr_count -= 1;
                }
                return true;
            }
        }
        false
    }

    /// Sets or replaces the text content of a node.
    ///
    /// WHY an element with no text child gets one: a script that builds a
    /// node with `createElement` and then assigns `textContent` holds an
    /// element with nothing inside it, and the only honest place for the
    /// text is a fresh text child. Returning `false` there would drop the
    /// assignment while the script believed it had run.
    pub fn set_text(&mut self, id: NodeId, new_text: &[u8]) -> bool {
        let idx = id as usize;
        if idx >= self.node_count { return false; }
        // A StrRef length is a u16; a value that cannot be represented is
        // rejected rather than silently truncated.
        if new_text.len() > u16::MAX as usize {
            self.note(OVERFLOW_TEXT);
            return false;
        }
        if self.text_len + new_text.len() > MAX_TEXT_BYTES {
            self.note(OVERFLOW_TEXT);
            return false;
        }
        // A non-text element needs a fresh text child; if the node arena is
        // full, fail BEFORE detaching anything so the assignment never destroys
        // existing children and then reports failure.
        if !self.nodes[idx].is_text() && self.node_count >= MAX_NODES {
            self.note(OVERFLOW_NODES);
            return false;
        }
        // textContent replaces existing child content: detach all children
        // before installing the new text, so an element never keeps stale
        // children beside the new value.
        self.detach_all_children(id);
        // An empty assignment leaves the element empty (no text child).
        if new_text.is_empty() {
            return true;
        }
        let start = self.text_len as u32;
        let len = new_text.len() as u16;
        self.text[self.text_len..self.text_len + new_text.len()].copy_from_slice(new_text);
        self.text_len += new_text.len();
        let text = StrRef { start, len };
        if self.nodes[idx].is_text() {
            self.nodes[idx].text = text;
            return true;
        }
        let child = self.push_node(NodeKind::Text, StrRef::EMPTY, text);
        if child == NO_NODE {
            return false;
        }
        self.append_child(id, child);
        true
    }

    /// Detaches every child of `id`, clearing `first_child`/`last_child` and
    /// each child's `parent`/`next_sibling`. Bounded by the node count so a
    /// corrupted list cannot loop forever.
    fn detach_all_children(&mut self, id: NodeId) {
        if id as usize >= self.node_count { return; }
        let mut child = self.nodes[id as usize].first_child;
        self.nodes[id as usize].first_child = NO_NODE;
        self.nodes[id as usize].last_child = NO_NODE;
        let mut guard = 0;
        while child != NO_NODE && guard <= self.node_count {
            let next = self.nodes[child as usize].next_sibling;
            self.nodes[child as usize].parent = NO_NODE;
            self.nodes[child as usize].next_sibling = NO_NODE;
            child = next;
            guard += 1;
        }
    }

    /// The stored range of an attribute value, for a caller that keeps a
    /// [`StrRef`] rather than borrowing the DOM.
    pub fn attr_ref(&self, id: NodeId, name: &[u8]) -> Option<StrRef> {
        let node = self.node(id);
        let start = node.attr_start as usize;
        let end = (start + node.attr_count as usize).min(self.attr_count);
        for attr in &self.attrs[start.min(end)..end] {
            if attr.name.get(self).eq_ignore_ascii_case(name) {
                return Some(attr.value);
            }
        }
        None
    }

    pub fn first_child(&self, id: NodeId) -> Option<NodeId> {
        let child = self.node(id).first_child;
        if child == NO_NODE {
            None
        } else {
            Some(child)
        }
    }

    pub fn next_sibling(&self, id: NodeId) -> Option<NodeId> {
        let next = self.node(id).next_sibling;
        if next == NO_NODE {
            None
        } else {
            Some(next)
        }
    }

    pub fn parent(&self, id: NodeId) -> Option<NodeId> {
        let parent = self.node(id).parent;
        if parent == NO_NODE {
            None
        } else {
            Some(parent)
        }
    }

    pub fn children<'a>(&'a self, id: NodeId) -> Children<'a> {
        Children {
            dom: self,
            next: self.node(id).first_child,
        }
    }

    /// The `href` of a link id, or `None` when the anchor had no value.
    pub fn link_href(&self, link: u8) -> Option<&[u8]> {
        if link == NO_LINK || link as usize >= self.link_count {
            return None;
        }
        let href = self.links[link as usize].get(self);
        if href.is_empty() {
            None
        } else {
            Some(href)
        }
    }

    /// The stylesheet text this document is styled by: what it wrote between
    /// its own `<style>` tags, then what its links brought.
    pub fn css(&self) -> &[u8] {
        &self.css[..self.css_len]
    }

    /// The body text of a script element, or empty if none.
    pub fn script_body<'a>(&'a self, node: NodeId) -> &'a [u8] {
        let mut child = self.first_child(node);
        while let Some(c) = child {
            if self.node(c).is_text() {
                return self.text_of(c);
            }
            child = self.next_sibling(c);
        }
        b""
    }

    /// Whether any capacity was reached while parsing.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// Which capacities were reached, as `OVERFLOW_*` for this module.
    pub fn overflow(&self) -> u32 {
        self.overflow
    }

    fn capture_css(&mut self, css: &[u8]) {
        let avail = MAX_CSS_BYTES.saturating_sub(self.css_len);
        let n = css.len().min(avail);
        if n > 0 {
            self.stow_tokens_from(&css[..n]);
            self.css[self.css_len..self.css_len + n].copy_from_slice(&css[..n]);
            self.css_len += n;
        }
        if css.len() > avail {
            self.note(OVERFLOW_CSS);
        }
    }

    /// The names this document's elements carry, for the files that are cut
    /// down to the rules which can reach one of them.
    pub fn name_set(&self) -> crate::css::NameSet<'_> {
        crate::css::NameSet { bits: &self.name_bits, known: self.names_known }
    }

    /// Marks every tag, class and id the document's elements carry.
    ///
    /// WHY before the chain of stylesheets and not during it: a file is cut
    /// down as it is read, so a rule that has been dropped is gone -- and the
    /// second file of a page would otherwise be asked about a tree the first
    /// had not finished describing.
    ///
    /// WHY a class is cut at its spaces: `class="a b c"` is three names to a
    /// selector and one string to the parser, and marking the string would
    /// answer for none of them.
    pub fn collect_names(&mut self) {
        let mut node_index = 0usize;
        while node_index < self.node_count {
            let node = self.nodes[node_index];
            if node.kind == NodeKind::Element {
                let (at, len) = (node.tag.start as usize, node.tag.len as usize);
                if len > 0 && at + len <= self.text_len {
                    crate::css::mark_name(
                        &mut self.name_bits,
                        crate::css::NameKind::Tag,
                        &self.text[at..at + len],
                    );
                }
                let start = node.attr_start as usize;
                let end = (start + node.attr_count as usize).min(self.attr_count);
                let mut index = start;
                while index < end {
                    let attr = self.attrs[index];
                    let name = attr.name.get(self);
                    let is_class = name.eq_ignore_ascii_case(b"class");
                    let is_id = !is_class && name.eq_ignore_ascii_case(b"id");
                    if is_class || is_id {
                        let (at, len) = (attr.value.start as usize, attr.value.len as usize);
                        if at + len <= self.text_len {
                            let mut word = at;
                            while word < at + len {
                                let space = self.text[word..at + len]
                                    .iter()
                                    .position(|b| b.is_ascii_whitespace())
                                    .map(|p| word + p)
                                    .unwrap_or(at + len);
                                if space > word {
                                    let kind = if is_class {
                                        crate::css::NameKind::Class
                                    } else {
                                        crate::css::NameKind::Id
                                    };
                                    crate::css::mark_name(
                                        &mut self.name_bits,
                                        kind,
                                        &self.text[word..space],
                                    );
                                }
                                word = space + 1;
                            }
                        }
                    }
                    index += 1;
                }
            }
            node_index += 1;
        }
        self.names_known = true;
    }

    /// The `--token` names this document's styles declared, for the rules that
    /// ask one for a colour.
    pub fn token_store(&self) -> crate::css::TokenStore<'_> {
        crate::css::TokenStore {
            slots: &self.tokens[..self.token_len],
            text: &self.token_text[..self.token_text_len],
        }
    }

    /// Keeps every `--token: value` a stylesheet declares.
    ///
    /// `css` must not be a slice of this document: the walk reads it while the
    /// names are being written into the arena.
    pub fn stow_tokens_from(&mut self, css: &[u8]) {
        crate::css::for_each_custom_property(css, &mut |name, value| {
            let _ = self.stow_token(name, value);
        });
    }

    /// Keeps one `--token` definition, and says whether it was kept.
    ///
    /// WHY a repeat is refused rather than written over: a site that ships a
    /// light and a dark theme declares the same names in both files, and this
    /// reader cannot tell which one the page is wearing. The first file a page
    /// links is the style sheet it asked for first, and overwriting it with the
    /// last would paint a dark page's colours onto a light surface.
    ///
    /// WHY a full table is not an overflow the reader reports: a theme file
    /// declares its names by the hundred -- GitHub leads with nearly two
    /// thousand -- and the names past the first 832 are ones no rule in the
    /// page asks for. Saying so would mark a whole page truncated for a list
    /// of colours it never needed.
    fn stow_token(&mut self, name: &[u8], value: &[u8]) -> bool {
        if name.len() > crate::css::MAX_TOKEN_LEN
            || value.len() > crate::css::MAX_TOKEN_LEN
            || self.token_len >= crate::css::MAX_TOKENS
            || self.token_text_len + name.len() + value.len() > MAX_TOKEN_TEXT_BYTES
        {
            return false;
        }
        let mut index = 0usize;
        while index < self.token_len {
            let slot = self.tokens[index];
            let (at, len) = (slot.name.0 as usize, slot.name.1 as usize);
            if len == name.len() && at + len <= self.token_text_len && &self.token_text[at..at + len] == name {
                return false;
            }
            index += 1;
        }
        let name_at = self.token_text_len as u16;
        self.token_text[name_at as usize..name_at as usize + name.len()].copy_from_slice(name);
        let value_at = (name_at as usize + name.len()) as u16;
        self.token_text[value_at as usize..value_at as usize + value.len()].copy_from_slice(value);
        self.token_text_len = value_at as usize + value.len();
        self.tokens[self.token_len] = crate::css::TokenSlot {
            name: (name_at, name.len() as u16),
            value: (value_at, value.len() as u16),
        };
        self.token_len += 1;
        true
    }

    /// Adds a linked stylesheet's rules after the ones the page carried.
    ///
    /// WHY appended and not swapped in: what a page writes between its own
    /// `<style>` tags and what it links from a file are both part of how it
    /// wants to look, and the cascade reads the two as one text. Replacing
    /// would drop whichever arrived second.
    ///
    /// The arena is bounded, so rules that do not fit are not applied and
    /// the overflow is recorded rather than hidden. Returns how many of the
    /// given bytes were kept, which is fewer than the input once the arena
    /// is full.
    pub fn append_css(&mut self, css: &[u8]) -> usize {
        if css.is_empty() {
            return 0;
        }
        // The separator costs one byte and buys the parser a clean edge
        // between two stylesheets that are being read as one.
        if self.css_len > 0 && self.css_len < MAX_CSS_BYTES {
            self.css[self.css_len] = b'\n';
            self.css_len += 1;
        }
        let free = MAX_CSS_BYTES - self.css_len;
        let n = css.len().min(free);
        self.css[self.css_len..self.css_len + n].copy_from_slice(&css[..n]);
        self.css_len += n;
        if css.len() > n {
            self.note(OVERFLOW_CSS);
        }
        n
    }

    fn push_node(&mut self, kind: NodeKind, tag: StrRef, text: StrRef) -> NodeId {
        if self.node_count >= MAX_NODES {
            self.note(OVERFLOW_NODES);
            return NO_NODE;
        }
        let id = self.node_count as NodeId;
        self.nodes[self.node_count] = Node {
            kind,
            tag,
            text,
            parent: NO_NODE,
            first_child: NO_NODE,
            last_child: NO_NODE,
            next_sibling: NO_NODE,
            attr_start: self.attr_count as u16,
            attr_count: 0,
            link: NO_LINK,
        };
        self.node_count += 1;
        id
    }

    /// Attaches `child` under `parent` as its last child, reusing the
    /// existing sibling/child links. Returns whether the link was made.
    ///
    /// WHY a bool and not silence: the JS surface routes its mutations
    /// through here, and a caller that asked to append a node which is not
    /// in the document must be told the append did not happen rather than
    /// shown a success that never took.
    pub fn append_child(&mut self, parent: NodeId, child: NodeId) -> bool {
        if parent == NO_NODE || child == NO_NODE || parent == child {
            return false;
        }
        if parent as usize >= self.node_count || child as usize >= self.node_count {
            return false;
        }
        // Reject ancestor/descendant cycles: if `child` is an ancestor of
        // `parent` (including parent == child, handled above), appending would
        // create a cycle. Walk up from `parent`, bounded by the node count.
        let mut cur = parent;
        let mut guard = 0;
        while cur != NO_NODE && guard <= self.node_count {
            if cur == child {
                return false;
            }
            cur = self.nodes[cur as usize].parent;
            guard += 1;
        }
        // Idempotent: already a child of `parent` is a no-op success, never a
        // duplicate attachment.
        if self.nodes[child as usize].parent == parent {
            return true;
        }
        // Detach from the previous parent (fixing its sibling links) before
        // attaching, so a node has exactly one parent.
        let old = self.nodes[child as usize].parent;
        if old != NO_NODE && (old as usize) < self.node_count {
            let _ = self.remove_child(old, child);
        }
        self.nodes[child as usize].parent = parent;
        self.nodes[child as usize].next_sibling = NO_NODE;
        let last = self.nodes[parent as usize].last_child;
        if last == NO_NODE {
            self.nodes[parent as usize].first_child = child;
        } else if (last as usize) < self.node_count {
            self.nodes[last as usize].next_sibling = child;
        } else {
            // Corrupt last_child: repair by treating child as the only child.
            self.nodes[parent as usize].first_child = child;
        }
        self.nodes[parent as usize].last_child = child;
        true
    }

    /// Allocates a fresh element node tagged `tag`, with no children.
    ///
    /// The tag is interned into the text pool and the node into the node
    /// arena, so both [`MAX_NODES`] and [`MAX_TEXT_BYTES`] bound it. A
    /// document that cannot hold the element is told `None` and the
    /// overflow is recorded; nothing is half-built.
    pub fn create_element(&mut self, tag: &[u8]) -> Option<NodeId> {
        if self.node_count >= MAX_NODES {
            self.note(OVERFLOW_NODES);
            return None;
        }
        if tag.len() > u16::MAX as usize || self.text_len + tag.len() > MAX_TEXT_BYTES {
            self.note(OVERFLOW_TEXT);
            return None;
        }
        let start = self.text_len;
        for (i, &b) in tag.iter().enumerate() {
            self.text[start + i] = b.to_ascii_lowercase();
        }
        self.text_len += tag.len();
        let tag_ref = StrRef {
            start: start as u32,
            len: tag.len() as u16,
        };
        let id = self.push_node(NodeKind::Element, tag_ref, StrRef::EMPTY);
        if id == NO_NODE {
            return None;
        }
        Some(id)
    }

    /// Detaches `child` from `parent`'s child list, reusing the sibling
    /// links. Returns whether the child was found and removed.
    pub fn remove_child(&mut self, parent: NodeId, child: NodeId) -> bool {
        if parent == NO_NODE || child == NO_NODE || parent == child {
            return false;
        }
        if parent as usize >= self.node_count || child as usize >= self.node_count {
            return false;
        }
        let mut current = self.nodes[parent as usize].first_child;
        let mut prev = NO_NODE;
        let mut guard = 0;
        while current != NO_NODE && guard <= self.node_count {
            if (current as usize) >= self.node_count {
                return false;
            }
            if current == child {
                let next = self.nodes[current as usize].next_sibling;
                if prev == NO_NODE {
                    self.nodes[parent as usize].first_child = next;
                } else if (prev as usize) < self.node_count {
                    self.nodes[prev as usize].next_sibling = next;
                }
                if self.nodes[parent as usize].last_child == current {
                    self.nodes[parent as usize].last_child = prev;
                }
                self.nodes[current as usize].parent = NO_NODE;
                self.nodes[current as usize].next_sibling = NO_NODE;
                return true;
            }
            prev = current;
            current = self.nodes[current as usize].next_sibling;
            guard += 1;
        }
        false
    }

    fn intern(&mut self, bytes: &[u8]) -> StrRef {
        if bytes.is_empty() {
            return StrRef::EMPTY;
        }
        let room = MAX_TEXT_BYTES - self.text_len;
        let n = bytes.len().min(room).min(u16::MAX as usize);
        if n < bytes.len() {
            self.note(OVERFLOW_TEXT);
        }
        if n == 0 {
            return StrRef::EMPTY;
        }
        let start = self.text_len;
        self.text[start..start + n].copy_from_slice(&bytes[..n]);
        self.text_len += n;
        StrRef {
            start: start as u32,
            len: n as u16,
        }
    }

    fn push_text(&mut self, parent: NodeId, raw: &[u8]) {
        if parent == NO_NODE || raw.is_empty() {
            return;
        }
        let start = self.text_len;
        self.decode_entities_into(raw, true);
        if self.text_len == start {
            return;
        }
        let len = (self.text_len - start).min(u16::MAX as usize) as u16;
        let last = self.node(parent).last_child;
        if last != NO_NODE {
            let node = &mut self.nodes[last as usize];
            if node.is_text() {
                let end = node.text.start as usize + node.text.len as usize;
                if end == start {
                    node.text.len = node.text.len.saturating_add(len);
                    return;
                }
            }
        }
        let text = StrRef {
            start: start as u32,
            len,
        };
        let id = self.push_node(NodeKind::Text, StrRef::EMPTY, text);
        self.append_child(parent, id);
    }

    fn push_raw_text(&mut self, parent: NodeId, raw: &[u8]) {
        if parent == NO_NODE || raw.is_empty() {
            return;
        }
        let start = self.text_len;
        let room = MAX_TEXT_BYTES.saturating_sub(self.text_len);
        let n = raw.len().min(room);
        if n < raw.len() {
            self.note(OVERFLOW_TEXT);
        }
        if n == 0 {
            return;
        }
        self.text[start..start + n].copy_from_slice(&raw[..n]);
        self.text_len += n;
        let text = StrRef {
            start: start as u32,
            len: n as u16,
        };
        let id = self.push_node(NodeKind::Text, StrRef::EMPTY, text);
        self.append_child(parent, id);
    }

    fn open_element(
        &mut self,
        tag: &OpenTag<'_>,
        stack: &mut [NodeId; MAX_DEPTH],
        depth: &mut usize,
        allow_metadata: bool,
    ) -> NodeId {
        // A block element closes an open paragraph. This is what makes
        // `<p>one<div>two</div>three` lay out as two paragraphs rather
        // than one paragraph containing a div.
        if is_block_name(tag.name()) {
            while *depth > 1 {
                let top = stack[*depth - 1];
                if self.tag(top).eq_ignore_ascii_case(b"p") {
                    *depth -= 1;
                } else {
                    break;
                }
            }
        }
        if tag.name_eq(b"li") {
            self.close_while(stack, depth, b"li");
        } else if tag.name_eq(b"tr") {
            self.close_while(stack, depth, b"td");
            self.close_while(stack, depth, b"th");
            self.close_while(stack, depth, b"li");
        } else if tag.name_eq(b"td") || tag.name_eq(b"th") {
            self.close_while(stack, depth, b"td");
            self.close_while(stack, depth, b"th");
        } else if tag.name_eq(b"option") {
            self.close_while(stack, depth, b"option");
        } else if tag.name_eq(b"dt") || tag.name_eq(b"dd") {
            self.close_while(stack, depth, b"dt");
            self.close_while(stack, depth, b"dd");
        } else if tag.name_eq(b"p") {
            self.close_while(stack, depth, b"p");
        } else if is_heading(tag.name()) {
            self.close_open_heading(stack, depth);
        } else if tag.name_eq(b"a") {
            // Anchors do not nest. A new one closes the previous one.
            self.close_while(stack, depth, b"a");
        }

        let tag_ref = self.intern(tag.name());
        let id = self.push_node(NodeKind::Element, tag_ref, StrRef::EMPTY);
        if id == NO_NODE {
            return NO_NODE;
        }
        let attr_start = self.attr_count;
        let mut parser = tag.attrs();
        while let Some(attr) = parser.next() {
            if !is_layout_attribute(attr.name()) {
                continue;
            }
            if self.attr_count >= MAX_ATTRS {
                self.note(OVERFLOW_ATTRS);
                break;
            }
            let name = self.intern(attr.name());
            let value = self.intern_decode(&attr.value);
            self.attrs[self.attr_count] = Attr { name, value };
            self.attr_count += 1;
        }
        let count = self.attr_count - attr_start;
        self.nodes[id as usize].attr_start = attr_start as u16;
        self.nodes[id as usize].attr_count = count as u16;

        if tag.name_eq(b"a") {
            let mut href = [0u8; 160];
            let mut href_len = 0usize;
            let start = self.nodes[id as usize].attr_start as usize;
            let end = start + self.nodes[id as usize].attr_count as usize;
            for attr in &self.attrs[start..end.min(self.attr_count)] {
                if attr.name.get(self) == b"href" {
                    let value = attr.value.get(self);
                    href_len = value.len().min(href.len());
                    href[..href_len].copy_from_slice(&value[..href_len]);
                    break;
                }
            }
            if href_len > 0 && self.link_count < MAX_LINKS {
                let link = self.link_count;
                self.links[link] = self.intern(&href[..href_len]);
                self.link_count += 1;
                self.nodes[id as usize].link = link as u8;
            }
        }
        if allow_metadata {
            self.read_document_meta(id);
        }
        let parent = stack[*depth - 1];
        self.append_child(parent, id);
        id
    }

    /// Records what a `<meta>` or `<link>` says about the document.
    ///
    /// WHY the attribute values are copied into local buffers first: `attr`
    /// lends a slice of the text pool, and storing what it says needs to write
    /// into that same pool.
    fn read_document_meta(&mut self, node: NodeId) {
        let tag = self.tag(node);
        let is_meta = tag.eq_ignore_ascii_case(b"meta");
        let is_link = !is_meta && tag.eq_ignore_ascii_case(b"link");
        if !is_meta && !is_link {
            return;
        }
        let mut key = [0u8; 32];
        let mut http_equiv = [0u8; 48];
        let mut rel = [0u8; 64];
        let mut content = [0u8; 256];
        let mut href = [0u8; 256];
        let mut key_len = attr_into(self, node, b"name", &mut key);
        if key_len == 0 {
            // Open Graph and the other social dialects spell their key
            // `property` instead of `name`; either one means the same thing here.
            key_len = attr_into(self, node, b"property", &mut key);
        }
        let http_equiv_len = if is_meta {
            attr_into(self, node, b"http-equiv", &mut http_equiv)
        } else {
            0
        };
        let rel_len = attr_into(self, node, b"rel", &mut rel);
        let content_len = attr_into(self, node, b"content", &mut content);
        let href_len = attr_into(self, node, b"href", &mut href);

        if is_meta {
            if content_len == 0 {
                return;
            }
            let key = &key[..key_len];
            let content = &content[..content_len];
            if key.eq_ignore_ascii_case(b"description") || key.eq_ignore_ascii_case(b"og:description") {
                let description = self.decode_display(content);
                self.meta.description = description;
            } else if key.eq_ignore_ascii_case(b"og:title") && self.meta.title.is_empty() {
                let title = self.decode_display(content);
                self.meta.title = title;
            } else if key.eq_ignore_ascii_case(b"viewport") {
                self.meta.viewport = ViewportMeta::parse(content);
            }
            if http_equiv_len > 0
                && http_equiv[..http_equiv_len].eq_ignore_ascii_case(b"Content-Security-Policy")
            {
                if self.meta.csp_len == 0 {
                    let copy_len = content.len().min(self.meta.csp.len());
                    self.meta.csp[..copy_len].copy_from_slice(&content[..copy_len]);
                    self.meta.csp_len = copy_len;
                } else {
                    let count = self.meta.csp_extra_count as usize;
                    if count < self.meta.csp_extra.len() {
                        let stored = self.intern(content);
                        self.meta.csp_extra[count] = stored;
                        self.meta.csp_extra_count = (count + 1) as u8;
                    }
                }
            }
        } else if href_len > 0 {
            let rel = &rel[..rel_len];
            let href = &href[..href_len];
            if rel_contains(rel, b"icon") || rel_contains(rel, b"apple-touch-icon") {
                self.link_icon(href);
            } else if rel_contains(rel, b"stylesheet") {
                self.link_stylesheet(href);
            }
        }
    }

    /// Remembers one `<link rel="icon">` address, in document order.
    ///
    /// WHY the list rather than the first: a page names the picture it is
    /// known by several times over, in the formats it likes best, and the
    /// first is very often one this browser cannot draw. The reader tries
    /// them in the order given and takes the one that arrives as a picture.
    fn link_icon(&mut self, href: &[u8]) {
        let count = (self.meta.icon_count as usize).min(MAX_ICON_LINKS);
        if count == MAX_ICON_LINKS {
            return;
        }
        let icon = self.intern(href);
        self.meta.icons[count] = icon;
        self.meta.icon_count = count as u8 + 1;
    }

    /// Remembers one `<link rel="stylesheet">` address, in document order.
    ///
    /// WHY the list stops at [`MAX_STYLESHEET_LINKS`] rather than overwriting
    /// the last slot: the reader fetches these before it draws anything, so
    /// what it holds has to be what the page asked for first, not whatever it
    /// happened to reach last.
    ///
    /// WHY a repeated address is not remembered twice: a bundler that names
    /// the same component stylesheet once per component is ordinary, and the
    /// file applies the same either way. Holding it once leaves the slot to a
    /// file the reader has not seen.
    fn link_stylesheet(&mut self, href: &[u8]) {
        let count = (self.meta.stylesheet_count as usize).min(MAX_STYLESHEET_LINKS);
        if count == MAX_STYLESHEET_LINKS {
            return;
        }
        for index in 0..count {
            let held = self.meta.stylesheets[index];
            if held.get(self) == href {
                return;
            }
        }
        let sheet = self.intern(href);
        self.meta.stylesheets[count] = sheet;
        self.meta.stylesheet_count = count as u8 + 1;
    }

    fn close_while(&mut self, stack: &mut [NodeId; MAX_DEPTH], depth: &mut usize, name: &[u8]) {
        while *depth > 1 {
            let top = stack[*depth - 1];
            if self.tag(top).eq_ignore_ascii_case(name) {
                *depth -= 1;
            } else {
                break;
            }
        }
    }

    fn close_open_heading(&mut self, stack: &mut [NodeId; MAX_DEPTH], depth: &mut usize) {
        while *depth > 1 {
            let top = stack[*depth - 1];
            let tag = self.tag(top);
            if is_heading(tag) {
                *depth -= 1;
            } else {
                break;
            }
        }
    }

    fn intern_decode(&mut self, raw: &[u8]) -> StrRef {
        let start = self.text_len;
        self.decode_entities_into(raw, false);
        StrRef {
            start: start as u32,
            len: (self.text_len - start) as u16,
        }
    }

    /// Appends `raw` to the end of the pool as text a person will read.
    fn decode_display(&mut self, raw: &[u8]) -> StrRef {
        let start = self.text_len;
        self.decode_entities_into(raw, true);
        StrRef {
            start: start as u32,
            len: (self.text_len - start).min(u16::MAX as usize) as u16,
        }
    }

    /// Decodes the character references a page uses and appends them.
    ///
    /// WHY `to_display` is a flag and not two functions: the two callers differ
    /// only in what the bytes are for. An attribute value is a string the reader
    /// never sees and the fetcher must send unchanged -- transliterating an `href`
    /// would ask for `/cafe%CC%81`'s neighbour `/cafe` and quietly break the link.
    /// Text content is drawn, so it is reduced to what the drawing face has.
    fn decode_entities_into(&mut self, raw: &[u8], to_display: bool) {
        let mut i = 0usize;
        while i < raw.len() {
            if raw[i] == b'&' {
                if let Some((decoded, consumed)) = decode_entity(&raw[i..]) {
                    if !self.push_char(decoded, to_display) {
                        return;
                    }
                    i += consumed;
                    continue;
                }
            }
            // WHY the whole sequence is stepped over, not one byte: a UTF-8
            // continuation byte on its own is not a character, and appending it
            // is what drew a hollow box per fragment of an accented letter.
            if to_display && raw[i] >= 0x80 {
                let (cp, next) = crate::decode_utf8_at(raw, i);
                if next > i {
                    if cp >= 0x80 {
                        for &b in crate::transliterate(cp) {
                            if !self.push_byte(b) {
                                return;
                            }
                        }
                    }
                    i = next;
                    continue;
                }
            }
            if !self.push_byte(raw[i]) {
                return;
            }
            i += 1;
        }
    }

    /// Appends one byte to the text arena, reporting whether there was room.
    fn push_byte(&mut self, b: u8) -> bool {
        if self.text_len < MAX_TEXT_BYTES {
            self.text[self.text_len] = b;
            self.text_len += 1;
            true
        } else {
            self.note(OVERFLOW_TEXT);
            false
        }
    }

    /// Appends a character reference's value.
    ///
    /// Returns false once the arena is full, so the caller stops rather than
    /// silently dropping the rest of a node's text.
    fn push_char(&mut self, ch: char, to_display: bool) -> bool {
        if to_display && !ch.is_ascii() {
            for &b in crate::transliterate(ch as u32) {
                if !self.push_byte(b) {
                    return false;
                }
            }
            return true;
        }
        let mut buf = [0u8; 4];
        let bytes = ch.encode_utf8(&mut buf).as_bytes();
        for &b in bytes {
            if !self.push_byte(b) {
                return false;
            }
        }
        true
    }
}

impl Default for Dom {
    fn default() -> Self {
        Self::new()
    }
}

/// Iterates a node's children.
pub struct Children<'a> {
    dom: &'a Dom,
    next: NodeId,
}

impl<'a> Iterator for Children<'a> {
    type Item = NodeId;

    fn next(&mut self) -> Option<Self::Item> {
        let id = self.next;
        if id == NO_NODE {
            return None;
        }
        self.next = self.dom.node(id).next_sibling;
        Some(id)
    }
}

/// Parsed open tag data. The name is lowercased in place.
struct OpenTag<'a> {
    name: [u8; MAX_TAG_BYTES],
    name_len: usize,
    rest: &'a [u8],
    self_closing: bool,
}

impl<'a> OpenTag<'a> {
    fn name(&self) -> &[u8] {
        &self.name[..self.name_len]
    }

    fn name_eq(&self, other: &[u8]) -> bool {
        self.name().eq_ignore_ascii_case(other)
    }

    fn attrs(&self) -> AttrParser<'a> {
        AttrParser { rest: self.rest }
    }

    #[allow(dead_code)]
    fn has_attribute(&self, name: &[u8]) -> bool {
        let mut attrs = self.attrs();
        while let Some(attr) = attrs.next() {
            if attr.name().eq_ignore_ascii_case(name) {
                return true;
            }
        }
        false
    }
}

/// Parses `<name ...>` starting after the `<`.
fn parse_open_tag(html: &[u8], start: usize) -> Option<(OpenTag<'_>, usize)> {
    let mut i = start;
    let n = html.len();
    while i < n && is_space(html[i]) {
        i += 1;
    }
    if i >= n || !is_name_start(html[i]) {
        return None;
    }
    let mut name = [0u8; MAX_TAG_BYTES];
    let mut name_len = 0usize;
    while i < n && is_name_char(html[i]) {
        if name_len < MAX_TAG_BYTES {
            name[name_len] = html[i].to_ascii_lowercase();
            name_len += 1;
        }
        i += 1;
    }
    let attr_start = i;
    let mut quote: Option<u8> = None;
    while i < n {
        let b = html[i];
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    break;
                }
            }
        }
        i += 1;
    }
    if i >= n {
        return None;
    }
    let rest = &html[attr_start..i];
    let self_closing = rest
        .iter()
        .rposition(|&b| !is_space(b))
        .map(|p| rest[p] == b'/')
        .unwrap_or(false);
    Some((
        OpenTag {
            name,
            name_len,
            rest,
            self_closing,
        },
        i + 1,
    ))
}

/// Parses `</name>` starting after `</`. Returns the lowercased name, its
/// length, and the offset after the tag.
fn parse_close_tag(html: &[u8], start: usize) -> ([u8; MAX_TAG_BYTES], usize, usize) {
    let mut name = [0u8; MAX_TAG_BYTES];
    let mut len = 0usize;
    let mut i = start;
    let n = html.len();
    while i < n && is_space(html[i]) {
        i += 1;
    }
    while i < n && is_name_char(html[i]) {
        if len < MAX_TAG_BYTES {
            name[len] = html[i].to_ascii_lowercase();
            len += 1;
        }
        i += 1;
    }
    while i < n && html[i] != b'>' {
        i += 1;
    }
    if i < n {
        i += 1;
    }
    (name, len, i)
}

struct AttrParser<'a> {
    rest: &'a [u8],
}

struct ParsedAttr<'a> {
    name: [u8; MAX_TAG_BYTES],
    name_len: usize,
    value: &'a [u8],
}

impl<'a> AttrParser<'a> {
    fn next(&mut self) -> Option<ParsedAttr<'a>> {
        let bytes = self.rest;
        let mut i = 0usize;
        while i < bytes.len() && (is_space(bytes[i]) || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let mut name = [0u8; MAX_TAG_BYTES];
        let mut name_len = 0usize;
        while i < bytes.len() && !is_space(bytes[i]) && bytes[i] != b'=' && bytes[i] != b'/' {
            if name_len < MAX_TAG_BYTES {
                name[name_len] = bytes[i].to_ascii_lowercase();
                name_len += 1;
            }
            i += 1;
        }
        while i < bytes.len() && is_space(bytes[i]) {
            i += 1;
        }
        let mut value = &b""[..];
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && is_space(bytes[i]) {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                value = &bytes[start..i];
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let start = i;
                while i < bytes.len() && !is_space(bytes[i]) {
                    i += 1;
                }
                value = &bytes[start..i];
            }
        }
        self.rest = &bytes[i..];
        if name_len == 0 {
            return self.next();
        }
        Some(ParsedAttr {
            name,
            name_len,
            value,
        })
    }
}

impl<'a> ParsedAttr<'a> {
    fn name(&self) -> &[u8] {
        &self.name[..self.name_len]
    }
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c')
}

fn is_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'!' || b == b'?'
}

fn is_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.')
}

fn find_after(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if from >= haystack.len() {
        return None;
    }
    let mut i = from;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            return Some(i + needle.len());
        }
        i += 1;
    }
    None
}

fn find_close_start(haystack: &[u8], from: usize, tag: &[u8]) -> Option<usize> {
    let mut i = from;
    while i + 2 + tag.len() <= haystack.len() {
        if haystack[i] == b'<' && haystack[i + 1] == b'/' {
            let rest = &haystack[i + 2..];
            if rest.len() >= tag.len() && rest[..tag.len()].eq_ignore_ascii_case(tag) {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn find_close(haystack: &[u8], from: usize, tag: &[u8]) -> Option<usize> {
    let start = find_close_start(haystack, from, tag)?;
    let mut i = start + 2 + tag.len();
    while i < haystack.len() && haystack[i] != b'>' {
        i += 1;
    }
    Some(if i < haystack.len() { i + 1 } else { haystack.len() })
}

fn close_element(
    stack: &mut [NodeId; MAX_DEPTH],
    depth: &mut usize,
    name: &[u8],
    dom: &Dom,
) {
    let mut index = None;
    let mut i = *depth;
    while i > 1 {
        i -= 1;
        if dom.tag(stack[i]).eq_ignore_ascii_case(name) {
            index = Some(i);
            break;
        }
    }
    if let Some(i) = index {
        *depth = i;
    }
}

fn is_void(name: &[u8]) -> bool {
    matches!(
        name,
        b"area"
            | b"base"
            | b"br"
            | b"col"
            | b"embed"
            | b"hr"
            | b"img"
            | b"input"
            | b"link"
            | b"meta"
            | b"param"
            | b"source"
            | b"track"
            | b"wbr"
    )
}

fn is_heading(name: &[u8]) -> bool {
    matches!(name, b"h1" | b"h2" | b"h3" | b"h4" | b"h5" | b"h6")
}

pub(super) fn is_block_name(name: &[u8]) -> bool {
    matches!(
        name,
        b"address"
            | b"article"
            | b"aside"
            | b"blockquote"
            | b"body"
            | b"dd"
            | b"div"
            | b"dl"
            | b"dt"
            | b"fieldset"
            | b"figcaption"
            | b"figure"
            | b"footer"
            | b"form"
            | b"h1"
            | b"h2"
            | b"h3"
            | b"h4"
            | b"h5"
            | b"h6"
            | b"header"
            | b"hr"
            | b"li"
            | b"main"
            | b"nav"
            | b"ol"
            | b"p"
            | b"pre"
            | b"section"
            | b"table"
            | b"tbody"
            | b"td"
            | b"tfoot"
            | b"th"
            | b"thead"
            | b"tr"
            | b"ul"
    )
}

/// Copies one attribute's value into a fixed buffer and returns how much of it
/// fitted. A missing or empty attribute reads as zero bytes.
fn attr_into(dom: &Dom, node: NodeId, name: &[u8], dst: &mut [u8]) -> usize {
    match dom.attr(node, name) {
        Some(value) if !value.is_empty() => {
            let n = value.len().min(dst.len());
            dst[..n].copy_from_slice(&value[..n]);
            n
        }
        _ => 0,
    }
}

/// Copies `raw` into `dst` as a single line: the whitespace a page's authors
/// put around the title is dropped and the runs inside it become one space,
/// because the tab and the history row have exactly one line to show it on.
fn one_line(raw: &[u8], dst: &mut [u8]) -> usize {
    let mut len = 0usize;
    let mut pending_space = false;
    for &byte in raw {
        if byte == b' ' || byte == b'\t' || byte == b'\n' || byte == b'\r' || byte == b'\x0c' {
            pending_space = len > 0;
            continue;
        }
        if pending_space {
            if len == dst.len() {
                break;
            }
            dst[len] = b' ';
            len += 1;
            pending_space = false;
        }
        if len == dst.len() {
            break;
        }
        dst[len] = byte;
        len += 1;
    }
    len
}

/// Whether a `rel` list names `keyword` as one of its space-separated tokens.
///
/// WHY tokens and not a substring: `rel="alternate stylesheet"` has to match,
/// and a plain contains() would also let `rel="next-stylesheet"` claim it.
fn rel_contains(rel: &[u8], keyword: &[u8]) -> bool {
    rel.split(|&byte| byte == b' ' || byte == b'\t' || byte == b'\n')
        .any(|token| token.eq_ignore_ascii_case(keyword))
}

/// Only the attributes the layout engine consumes are kept. Keeping every
/// attribute of a framework-heavy page would spend the attribute arena on
/// data the renderer never reads.
fn is_layout_attribute(name: &[u8]) -> bool {
    matches!(
        name,
        b"class"
            | b"id"
            | b"style"
            | b"href"
            | b"src"
            | b"alt"
            | b"type"
            | b"name"
            | b"value"
            | b"placeholder"
            | b"action"
            | b"method"
            | b"width"
            | b"height"
            | b"colspan"
            | b"rowspan"
            | b"title"
            | b"label"
            | b"content"
            | b"rel"
            | b"property"
            | b"http-equiv"
            | b"charset"
            | b"checked"
            | b"selected"
            | b"disabled"
            | b"hidden"
            | b"size"
            | b"maxlength"
            | b"onclick"
            | b"onsubmit"
            | b"onchange"
            | b"oninput"
            | b"onload"
    ) || name.starts_with(b"on")
}

/// Decodes one character reference at the start of `raw` (which begins
/// with `&`). Returns the character and the bytes consumed, or `None`
/// when this ampersand is not a reference.
fn decode_entity(raw: &[u8]) -> Option<(char, usize)> {
    if raw.len() < 3 || raw[0] != b'&' {
        return None;
    }
    // Numeric: &#123; or &#x1F600;
    if raw[1] == b'#' {
        let (hex, digit_start) = if raw.get(2).map_or(false, |&b| b == b'x' || b == b'X') {
            (true, 3)
        } else {
            (false, 2)
        };
        let mut value: u32 = 0;
        let mut i = digit_start;
        let mut digits = 0usize;
        while i < raw.len() && i < 12 {
            let b = raw[i];
            let digit = if hex {
                match b {
                    b'0'..=b'9' => Some((b - b'0') as u32),
                    b'a'..=b'f' => Some((b - b'a' + 10) as u32),
                    b'A'..=b'F' => Some((b - b'A' + 10) as u32),
                    _ => None,
                }
            } else if b.is_ascii_digit() {
                Some((b - b'0') as u32)
            } else {
                None
            };
            let Some(d) = digit else { break };
            value = value.saturating_mul(if hex { 16 } else { 10 }).saturating_add(d);
            digits += 1;
            i += 1;
        }
        if digits == 0 || i >= raw.len() || raw[i] != b';' {
            return None;
        }
        let ch = char::from_u32(value)?;
        if ch == '\0' {
            return None;
        }
        return Some((ch, i + 1));
    }
    let semi = raw.iter().take(10).position(|&b| b == b';')?;
    let name = &raw[1..semi];
    let ch = match name {
        b"amp" => '&',
        b"lt" => '<',
        b"gt" => '>',
        b"quot" => '"',
        b"apos" => '\'',
        b"nbsp" => '\u{00A0}',
        b"copy" => '\u{00A9}',
        b"reg" => '\u{00AE}',
        b"trade" => '\u{2122}',
        b"hellip" => '\u{2026}',
        b"mdash" => '\u{2014}',
        b"ndash" => '\u{2013}',
        b"lsquo" => '\u{2018}',
        b"rsquo" => '\u{2019}',
        b"ldquo" => '\u{201C}',
        b"rdquo" => '\u{201D}',
        b"middot" => '\u{00B7}',
        b"bull" => '\u{2022}',
        b"deg" => '\u{00B0}',
        b"plusmn" => '\u{00B1}',
        b"times" => '\u{00D7}',
        b"divide" => '\u{00F7}',
        b"laquo" => '\u{00AB}',
        b"raquo" => '\u{00BB}',
        b"euro" => '\u{20AC}',
        b"pound" => '\u{00A3}',
        b"yen" => '\u{00A5}',
        b"cent" => '\u{00A2}',
        b"sect" => '\u{00A7}',
        b"para" => '\u{00B6}',
        _ => return None,
    };
    Some((ch, semi + 1))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    fn find(dom: &Dom, tag: &[u8]) -> Option<NodeId> {
        dom.nodes()
            .iter()
            .enumerate()
            .find(|(_, n)| n.is_element() && n.tag.get(dom).eq_ignore_ascii_case(tag))
            .map(|(i, _)| i as NodeId)
    }

    fn collect_text(dom: &Dom, id: NodeId, out: &mut std::vec::Vec<u8>) {
        let node = dom.node(id);
        if node.is_text() {
            out.extend_from_slice(node.text.get(dom));
            return;
        }
        for child in dom.children(id) {
            collect_text(dom, child, out);
        }
    }

    #[test]
    fn elements_nest_and_text_is_decoded() {
        let mut dom = Dom::new();
        let root = dom.parse(b"<html><body><p>One &amp; two</p></body></html>");
        assert_eq!(root, dom.root());
        let p = find(&dom, b"p").unwrap();
        assert_eq!(dom.tag(p), b"p");
        let mut text = std::vec::Vec::new();
        collect_text(&dom, p, &mut text);
        assert_eq!(text, b"One & two");
    }

    #[test]
    fn drawn_text_is_reduced_to_glyphs_the_face_has() {
        // "café" is 0x63 0x61 0x66 0xC3 0xA9. The drawing face is the ASCII
        // bitmap cell, so the two bytes of the é would each paint a hollow box
        // and the word would read "caf[]". Transliterating the code point, not
        // the byte, is what keeps the word readable.
        let mut dom = Dom::new();
        dom.parse("<p>café &mdash; naïve</p>".as_bytes());
        let p = find(&dom, b"p").unwrap();
        let mut text = std::vec::Vec::new();
        collect_text(&dom, p, &mut text);
        assert_eq!(text, b"cafe -- naive");
    }

    #[test]
    fn an_href_keeps_the_bytes_the_server_wants() {
        // Transliterating a URL is a request for a different document, so the
        // attribute path decodes entities and nothing else.
        let mut dom = Dom::new();
        dom.parse("<a href=\"/café&amp;x\">link</a>".as_bytes());
        let a = find(&dom, b"a").unwrap();
        assert_eq!(dom.attr(a, b"href"), Some("/café&x".as_bytes()));
    }

    #[test]
    fn a_block_closes_an_open_paragraph() {
        let mut dom = Dom::new();
        dom.parse(b"<p>alpha<div>beta</div>gamma");
        let p = find(&dom, b"p").unwrap();
        let div = find(&dom, b"div").unwrap();
        assert_eq!(dom.node(div).parent, dom.node(p).parent);
        let mut text = std::vec::Vec::new();
        collect_text(&dom, div, &mut text);
        assert_eq!(text, b"beta");
    }

    #[test]
    fn void_elements_do_not_capture_following_text() {
        let mut dom = Dom::new();
        dom.parse(b"<div>a<br>b<img src='/x.png' alt='x'>c</div>");
        let div = find(&dom, b"div").unwrap();
        let mut text = std::vec::Vec::new();
        collect_text(&dom, div, &mut text);
        assert_eq!(text, b"abc");
        let img = find(&dom, b"img").unwrap();
        assert_eq!(dom.attr(img, b"src"), Some(&b"/x.png"[..]));
        assert_eq!(dom.attr(img, b"alt"), Some(&b"x"[..]));
    }

    #[test]
    fn a_list_item_is_closed_by_the_next_item() {
        let mut dom = Dom::new();
        dom.parse(b"<ul><li>one<li>two</ul>");
        let items: std::vec::Vec<_> = dom
            .nodes()
            .iter()
            .enumerate()
            .filter(|(_, n)| n.is_element() && n.tag.get(&dom) == b"li")
            .map(|(i, _)| i as NodeId)
            .collect();
        assert_eq!(items.len(), 2);
        assert_eq!(dom.node(items[0]).parent, dom.node(items[1]).parent);
    }

    #[test]
    fn the_first_stylesheet_is_kept_and_a_script_is_captured() {
        let mut dom = Dom::new();
        dom.parse(b"<style>p{color:#112233}</style><p>ok</p><script>var x='<p>no</p>';</script>");
        assert_eq!(dom.css(), b"p{color:#112233}");
        let p = find(&dom, b"p").unwrap();
        let mut text = std::vec::Vec::new();
        collect_text(&dom, p, &mut text);
        assert_eq!(text, b"ok");
        let script = find(&dom, b"script").expect("script element must be captured into DOM");
        assert_eq!(dom.script_body(script), b"var x='<p>no</p>';");
    }

    #[test]
    fn a_linked_stylesheet_lands_after_the_inline_one() {
        let mut dom = Dom::new();
        dom.parse(b"<style>p{color:#112233}</style>");
        assert_eq!(dom.append_css(b"h1{font-weight:bold}"), 20);
        assert_eq!(
            dom.css(),
            b"p{color:#112233}\nh1{font-weight:bold}",
            "the two are read as one cascade, with an edge between them"
        );
    }

    #[test]
    fn a_page_with_no_inline_style_starts_its_arena_at_the_link() {
        let mut dom = Dom::new();
        dom.parse(b"<p>plain</p>");
        assert_eq!(dom.append_css(b"p{color:red}"), 12);
        assert_eq!(dom.css(), b"p{color:red}", "no leading separator");
    }

    #[test]
    fn a_stylesheet_that_does_not_fit_is_said_not_to_have_fit() {
        let mut dom = Dom::new();
        dom.parse(b"<p>plain</p>");
        let too_big = std::vec![b'x'; MAX_CSS_BYTES + 8];
        assert_eq!(dom.append_css(&too_big), MAX_CSS_BYTES);
        assert_eq!(dom.css().len(), MAX_CSS_BYTES);
        assert_ne!(dom.overflow() & OVERFLOW_CSS, 0);
    }

    #[test]
    fn script_tag_retains_type_attribute() {
        let mut dom = Dom::new();
        dom.parse(b"<script type=\"application/ld+json\">{\"key\":\"value\"}</script>");
        let script = find(&dom, b"script").expect("script element must be captured into DOM");
        assert_eq!(dom.attr(script, b"type"), Some(&b"application/ld+json"[..]));
        assert_eq!(dom.script_body(script), b"{\"key\":\"value\"}");
    }

    #[test]
    fn a_textarea_body_is_text_with_markup_inside_it() {
        let mut dom = Dom::new();
        dom.parse(b"<textarea><b>not bold</b></textarea>");
        let area = find(&dom, b"textarea").unwrap();
        let mut text = std::vec::Vec::new();
        collect_text(&dom, area, &mut text);
        assert_eq!(text, b"<b>not bold</b>");
    }

    #[test]
    fn a_mismatched_close_tag_is_ignored() {
        let mut dom = Dom::new();
        dom.parse(b"<div><p>kept</p></span></div>tail");
        let div = find(&dom, b"div").unwrap();
        let mut text = std::vec::Vec::new();
        collect_text(&dom, div, &mut text);
        assert_eq!(text, b"kept");
        let body = dom.node(div).parent;
        let mut all = std::vec::Vec::new();
        collect_text(&dom, body, &mut all);
        assert_eq!(all, b"kepttail");
    }

    #[test]
    fn an_anchor_keeps_its_href_and_link_id() {
        let mut dom = Dom::new();
        dom.parse(b"<p><a href='/docs?q=1&amp;r=2'>Docs</a></p>");
        let a = find(&dom, b"a").unwrap();
        assert_ne!(dom.node(a).link, NO_LINK);
        assert_eq!(dom.link_href(dom.node(a).link), Some(&b"/docs?q=1&r=2"[..]));
    }

    #[test]
    fn named_and_numeric_entities_decode() {
        let mut dom = Dom::new();
        dom.parse(b"<p>&lt;x&gt; &#65; &#x42; &nbsp; &unknown;</p>");
        let p = find(&dom, b"p").unwrap();
        let mut text = std::vec::Vec::new();
        collect_text(&dom, p, &mut text);
        // The no-break space arrives as U+00A0 and leaves as the space the face
        // can draw; the two around it are the ones the markup already had.
        assert_eq!(text, b"<x> A B   &unknown;");
    }

    #[test]
    fn attributes_outside_the_layout_set_are_dropped() {
        let mut dom = Dom::new();
        dom.parse(b"<div data-tracker='1' class='hero' style='color:red'>x</div>");
        let div = find(&dom, b"div").unwrap();
        assert_eq!(dom.attr(div, b"class"), Some(&b"hero"[..]));
        assert_eq!(dom.attr(div, b"data-tracker"), None);
    }

    #[test]
    fn a_document_beyond_the_node_budget_is_reported_truncated() {
        let mut dom = Dom::new();
        let mut html = std::vec::Vec::new();
        for _ in 0..(MAX_NODES + 8) {
            html.extend_from_slice(b"<i>x</i>");
        }
        dom.parse(&html);
        assert!(dom.truncated());
        assert_eq!(dom.node_count(), MAX_NODES);
    }

    #[test]
    fn the_title_is_read_off_the_document_and_never_drawn() {
        let mut dom = Dom::new();
        dom.parse(b"<head><title>Weather &amp; Tides</title></head><body><p>sea</p></body>");
        assert_eq!(dom.meta().title.get(&dom), b"Weather & Tides");
        // The body of the title is not content: nothing in the tree may show it.
        assert!(find(&dom, b"title").is_none());
        let mut text = std::vec::Vec::new();
        collect_text(&dom, dom.root(), &mut text);
        assert_eq!(text, b"sea");
    }

    #[test]
    fn a_title_the_authors_indented_still_fits_one_line() {
        let mut dom = Dom::new();
        dom.parse(b"<title>\n   InterOS\n   Core\n</title>");
        assert_eq!(dom.meta().title.get(&dom), b"InterOS Core");
    }

    #[test]
    fn the_first_title_wins() {
        let mut dom = Dom::new();
        dom.parse(b"<title>First</title><title>Second</title>");
        assert_eq!(dom.meta().title.get(&dom), b"First");
    }

    #[test]
    fn a_social_title_names_the_page_when_it_says_none() {
        let mut dom = Dom::new();
        dom.parse(b"<meta property=\"og:title\" content=\"Shared page\">");
        assert_eq!(dom.meta().title.get(&dom), b"Shared page");
        // A real title is the page's own word on itself, so it is not overwritten.
        dom.parse(b"<title>Named</title><meta property=\"og:title\" content=\"Shared\">");
        assert_eq!(dom.meta().title.get(&dom), b"Named");
    }

    #[test]
    fn the_description_is_read_from_either_spelling() {
        let mut dom = Dom::new();
        dom.parse(b"<meta name=\"description\" content=\"A short summary.\">");
        assert_eq!(dom.meta().description.get(&dom), b"A short summary.");
        dom.parse(b"<meta property=\"og:description\" content=\"Another summary.\">");
        assert_eq!(dom.meta().description.get(&dom), b"Another summary.");
    }

    #[test]
    fn the_icon_and_stylesheet_hrefs_are_read_as_the_page_gives_them() {
        let mut dom = Dom::new();
        dom.parse(b"<link rel=\"shortcut icon\" href=\"/f.ico\"><link REL=\"Alternate Stylesheet\" href=\"/a.css\">");
        assert_eq!(dom.icons()[0].get(&dom), b"/f.ico");
        assert_eq!(dom.stylesheets()[0].get(&dom), b"/a.css");
    }

    #[test]
    fn a_page_that_offers_its_picture_in_several_formats_keeps_them_all() {
        let mut dom = Dom::new();
        dom.parse(b"<link rel=\"icon\" type=\"image/svg+xml\" href=\"/f.svg\"><link rel=\"icon\" type=\"image/png\" sizes=\"32x32\" href=\"/f-32.png\"><link rel=\"apple-touch-icon\" href=\"/touch.png\">");
        let links: std::vec::Vec<_> = dom
            .icons()
            .iter()
            .map(|s| s.get(&dom))
            .collect();
        assert_eq!(
            links,
            std::vec![b"/f.svg".as_slice(), b"/f-32.png".as_slice(), b"/touch.png".as_slice()]
        );
    }

    #[test]
    fn every_stylesheet_the_page_links_is_kept_in_the_order_it_said() {
        let mut dom = Dom::new();
        dom.parse(b"<link rel=\"stylesheet\" href=\"/a.css\"><link rel=\"stylesheet\" href=\"/b.css\">");
        let links: std::vec::Vec<_> = dom
            .stylesheets()
            .iter()
            .map(|s| s.get(&dom))
            .collect();
        assert_eq!(links, std::vec![b"/a.css".as_slice(), b"/b.css".as_slice()]);
    }

    #[test]
    fn a_link_chain_longer_than_the_reader_holds_keeps_the_front_of_it() {
        let mut page = std::vec::Vec::new();
        for letter in b'a'..=b'z' {
            page.extend_from_slice(b"<link rel=\"stylesheet\" href=\"/");
            page.push(letter);
            page.extend_from_slice(b".css\">");
        }
        let mut dom = Dom::new();
        dom.parse(&page);
        assert_eq!(dom.stylesheets().len(), MAX_STYLESHEET_LINKS);
        assert_eq!(dom.stylesheets()[0].get(&dom), b"/a.css");
        let mut last = std::vec::Vec::new();
        last.push(b'/');
        last.push(b'a' + (MAX_STYLESHEET_LINKS - 1) as u8);
        last.extend_from_slice(b".css");
        assert_eq!(
            dom.stylesheets()[MAX_STYLESHEET_LINKS - 1].get(&dom),
            last.as_slice()
        );
    }

    #[test]
    fn a_stylesheet_linked_twice_holds_one_place_in_the_chain() {
        let mut dom = Dom::new();
        dom.parse(
            b"<link rel=\"stylesheet\" href=\"/a.css\"><link rel=\"stylesheet\" href=\"/a.css\">\
              <link rel=\"stylesheet\" href=\"/b.css\">",
        );
        let links: std::vec::Vec<_> = dom
            .stylesheets()
            .iter()
            .map(|s| s.get(&dom))
            .collect();
        assert_eq!(links, std::vec![b"/a.css".as_slice(), b"/b.css".as_slice()]);
    }

    #[test]
    fn a_rel_that_only_rhymes_with_icon_is_not_the_icon() {
        let mut dom = Dom::new();
        dom.parse(b"<link rel=\"next-stylesheet\" href=\"/x.css\">");
        assert!(dom.icons().is_empty());
        assert!(dom.stylesheets().is_empty());
    }

    #[test]
    fn a_page_that_says_nothing_about_itself_is_reported_as_saying_nothing() {
        let mut dom = Dom::new();
        dom.parse(b"<body><p>plain</p></body>");
        assert!(dom.meta().title.is_empty());
        assert!(dom.meta().description.is_empty());
        assert!(dom.icons().is_empty());
        assert!(dom.stylesheets().is_empty());
    }

    #[test]
    fn the_document_metadata_does_not_survive_into_the_next_page() {
        let mut dom = Dom::new();
        dom.parse(b"<title>Old</title><meta name=\"description\" content=\"Old.\"><link rel=\"stylesheet\" href=\"/old.css\">");
        dom.parse(b"<p>New</p>");
        assert!(dom.meta().title.is_empty());
        assert!(dom.meta().description.is_empty());
        assert!(dom.stylesheets().is_empty());
    }

    #[test]
    fn a_stylesheets_names_are_stowed_before_its_rules_are_cut() {
        let mut dom = Dom::new();
        dom.parse(b"<style>:root{--accent:#0969da;color-scheme:light}</style><p>text</p>");
        let tokens = dom.token_store();
        assert_eq!(tokens.value(b"--accent"), Some(&b"#0969da"[..]));
        // A name the page never declared has no answer, and inventing one
        // would paint a colour the page did not ask for.
        assert_eq!(tokens.value(b"--missing"), None);
    }

    #[test]
    fn a_names_second_answer_is_refused() {
        // WHY: the reader cannot tell a light theme from the dark one written
        // after it, so the first answer stands and the second is dropped.
        let mut dom = Dom::new();
        dom.stow_tokens_from(b":root{--bg:#ffffff}");
        dom.stow_tokens_from(b":root{--bg:#0d1117}");
        assert_eq!(dom.token_store().value(b"--bg"), Some(&b"#ffffff"[..]));
    }

    #[test]
    fn a_value_too_long_to_keep_is_not_kept() {
        // WHY the whole definition goes rather than the tail of it: half of a
        // colour is a colour, and it is the wrong one.
        let mut dom = Dom::new();
        let mut sheet = [0u8; 128];
        let head = b":root{--n:";
        sheet[..head.len()].copy_from_slice(head);
        let mut at = head.len();
        let long = [b'x'; crate::css::MAX_TOKEN_LEN + 1];
        sheet[at..at + long.len()].copy_from_slice(&long);
        at += long.len();
        sheet[at] = b'}';
        dom.stow_tokens_from(&sheet[..at + 1]);
        assert_eq!(dom.token_store().value(b"--n"), None);
    }

    #[test]
    fn the_name_budget_holds_the_first_names_and_lets_the_rest_go() {
        let mut dom = Dom::new();
        let mut sheet = std::vec![0u8; 32 * 1024];
        let mut at = 0usize;
        sheet[at..at + 6].copy_from_slice(b":root{");
        at += 6;
        // Enough names to fill the table and spill past it, each one a colour
        // this engine would paint with.
        for i in 0..(crate::css::MAX_TOKENS + 8) {
            let decl = std::format!("--n{}:#0969da;", i);
            if at + decl.len() + 1 > sheet.len() {
                break;
            }
            sheet[at..at + decl.len()].copy_from_slice(decl.as_bytes());
            at += decl.len();
        }
        sheet[at] = b'}';
        dom.stow_tokens_from(&sheet[..at + 1]);
        assert_eq!(dom.token_store().slots.len(), crate::css::MAX_TOKENS);
        assert_eq!(dom.token_store().value(b"--n0"), Some(&b"#0969da"[..]));
        assert_eq!(dom.token_store().value(b"--past-the-table"), None);
    }

    #[test]
    fn a_name_for_a_value_this_engine_cannot_paint_is_not_kept() {
        // The theme list names shadows, font stacks and gradient curves in the
        // same run as its colours; only the colours are worth a slot.
        let mut dom = Dom::new();
        dom.stow_tokens_from(
            b":root{--fg:#0969da;--shadow:0 1px 2px #0000001a;--stack:-apple-system,BlinkMacSystemFont,\"Segoe UI\",sans-serif;--size:12px;--next:var(--fg)}",
        );
        let tokens = dom.token_store();
        assert_eq!(tokens.value(b"--fg"), Some(&b"#0969da"[..]));
        assert_eq!(tokens.value(b"--size"), Some(&b"12px"[..]));
        assert_eq!(tokens.value(b"--next"), Some(&b"var(--fg)"[..]));
        assert_eq!(tokens.value(b"--shadow"), None);
        assert_eq!(tokens.value(b"--stack"), None);
    }

    #[test]
    fn the_document_names_what_its_elements_carry() {
        let mut dom = Dom::new();
        dom.parse(b"<div class='card hidden' id='main'><a>Link</a></div>");
        // Before the names are read the document has answered no question about
        // itself, and a caller that asked one would be told nothing is there.
        assert!(!dom.name_set().known);
        dom.collect_names();
        let names = dom.name_set();
        assert!(names.known);
        assert!(names.holds(crate::css::NameKind::Tag, b"div"));
        assert!(names.holds(crate::css::NameKind::Tag, b"a"));
        assert!(names.holds(crate::css::NameKind::Id, b"main"));
        // A class attribute is read as the words it carries, because a selector
        // names one of them and never the string beside the rest.
        assert!(names.holds(crate::css::NameKind::Class, b"card"));
        assert!(names.holds(crate::css::NameKind::Class, b"hidden"));
        assert!(!names.holds(crate::css::NameKind::Class, b"card hidden"));
        assert!(!names.holds(crate::css::NameKind::Class, b"nav"));
    }

    #[test]
    fn a_pages_names_are_gone_when_the_next_page_is_read() {
        let mut dom = Dom::new();
        dom.parse(b"<div class='from-the-first'>one</div>");
        dom.collect_names();
        assert!(dom.name_set().holds(crate::css::NameKind::Class, b"from-the-first"));
        dom.parse(b"<p>two</p>");
        assert!(!dom.name_set().known);
        dom.collect_names();
        assert!(!dom.name_set().holds(crate::css::NameKind::Class, b"from-the-first"));
    }

    #[test]
    fn append_child_reparents_without_corrupting_links() {
        let mut dom = Dom::new();
        let a = dom.create_element(b"a").unwrap();
        let b = dom.create_element(b"b").unwrap();
        let c = dom.create_element(b"c").unwrap();
        assert!(dom.append_child(a, b));
        assert!(dom.append_child(a, c));
        assert_eq!(dom.node(a).last_child, c);
        // Reparent b under c: b leaves a, a.last_child stays c, c.last_child == b.
        assert!(dom.append_child(c, b));
        assert_eq!(dom.node(b).parent, c);
        assert_eq!(dom.node(c).last_child, b);
        assert_eq!(dom.node(a).last_child, c);
        // b is now an ancestor of a? No: a is ancestor of c is ancestor of b.
        // Appending a under b would create a cycle and must be rejected.
        assert!(!dom.append_child(b, a));
        assert_eq!(dom.node(a).parent, NO_NODE);
        // Idempotent re-append is a no-op success, not a duplicate.
        assert!(dom.append_child(c, b));
        assert_eq!(dom.node(c).last_child, b);
    }

    #[test]
    fn set_text_replaces_children_and_empty_clears() {
        let mut dom = Dom::new();
        let e = dom.create_element(b"e").unwrap();
        assert!(dom.set_text(e, b"hello"));
        let mut buf = std::vec::Vec::new();
        collect_text(&dom, e, &mut buf);
        assert_eq!(buf, b"hello");
        // Replacement: old text is gone, only the new value remains.
        assert!(dom.set_text(e, b"bye"));
        buf.clear();
        collect_text(&dom, e, &mut buf);
        assert_eq!(buf, b"bye");
        // Empty assignment clears all child content.
        assert!(dom.set_text(e, b""));
        buf.clear();
        collect_text(&dom, e, &mut buf);
        assert!(buf.is_empty());
        assert_eq!(dom.node(e).first_child, NO_NODE);
    }

    #[test]
    fn set_text_rejects_unrepresentable_length() {
        let mut dom = Dom::new();
        let e = dom.create_element(b"e").unwrap();
        let big = std::vec![b'x'; (u16::MAX as usize) + 1];
        assert!(!dom.set_text(e, &big));
    }

    #[test]
    fn set_text_on_full_node_arena_fails_without_destroying_children() {
        // Regression: a full node arena must make set_text fail BEFORE it
        // detaches existing children, so the assignment never silently drops
        // content while reporting success to the page.
        let mut dom = Dom::new();
        let e = dom.create_element(b"e").unwrap();
        assert!(dom.set_text(e, b"keep"));
        while dom.node_count() < MAX_NODES {
            if dom.create_element(b"x").is_none() {
                break;
            }
        }
        assert!(dom.node_count() >= MAX_NODES, "arena should be full");
        assert!(!dom.set_text(e, b"new"));
        let mut buf = std::vec::Vec::new();
        collect_text(&dom, e, &mut buf);
        assert_eq!(buf, b"keep");
    }

    #[test]
    fn set_attr_preserves_existing_and_neighbor_attrs() {
        let mut dom = Dom::new();
        let a = dom.create_element(b"p").unwrap();
        let b = dom.create_element(b"span").unwrap();
        assert!(dom.set_attr(a, b"class", b"card"));
        assert!(dom.set_attr(b, b"id", b"neighbor"));
        // Adding id and value to `a` after `b` has attrs must relocate `a`'s
        // slice cleanly without overlapping `b` or losing `class`.
        assert!(dom.set_attr(a, b"id", b"out"));
        assert!(dom.set_attr(a, b"value", b"v1"));
        assert_eq!(dom.attr(a, b"class"), Some(&b"card"[..]));
        assert_eq!(dom.attr(a, b"id"), Some(&b"out"[..]));
        assert_eq!(dom.attr(a, b"value"), Some(&b"v1"[..]));
        assert_eq!(dom.attr(b, b"id"), Some(&b"neighbor"[..]));
        // Updating existing attribute updates value in place without duplicating.
        assert!(dom.set_attr(a, b"value", b"v2"));
        assert_eq!(dom.attr(a, b"value"), Some(&b"v2"[..]));
        assert_eq!(dom.node(a).attr_count, 3);
    }

    #[test]
    fn remove_attr_deletes_matching_and_preserves_siblings() {
        let mut dom = Dom::new();
        let cb = dom.create_element(b"input").unwrap();
        assert!(dom.set_attr(cb, b"type", b"checkbox"));
        assert!(dom.set_attr(cb, b"checked", b"checked"));
        assert!(dom.set_attr(cb, b"id", b"agree"));
        assert!(dom.remove_attr(cb, b"checked"));
        assert!(!dom.has_attr(cb, b"checked"));
        assert_eq!(dom.attr(cb, b"type"), Some(&b"checkbox"[..]));
        assert_eq!(dom.attr(cb, b"id"), Some(&b"agree"[..]));
        assert!(!dom.remove_attr(cb, b"checked"));
    }

    #[test]
    fn set_attr_rejects_overflow_without_wrapping_and_notes_overflow() {
        let mut dom = Dom::new();
        let e = dom.create_element(b"div").unwrap();
        let big = std::vec![b'a'; (u16::MAX as usize) + 1];
        assert!(!dom.set_attr(e, b"id", &big));
        assert_ne!(dom.overflow() & OVERFLOW_TEXT, 0);

        let mut dom2 = Dom::new();
        let target = dom2.create_element(b"div").unwrap();
        let mut count = 0usize;
        while count < MAX_ATTRS {
            let n = dom2.create_element(b"span").unwrap();
            for _ in 0..8 {
                if count >= MAX_ATTRS {
                    break;
                }
                let mut key = [b'k', b'0', b'0', b'0', b'0'];
                key[1] = b'0' + ((count / 1000) % 10) as u8;
                key[2] = b'0' + ((count / 100) % 10) as u8;
                key[3] = b'0' + ((count / 10) % 10) as u8;
                key[4] = b'0' + (count % 10) as u8;
                assert!(dom2.set_attr(n, &key, b"v"));
                count += 1;
            }
        }
        assert!(!dom2.set_attr(target, b"id", b"overflow"));
        assert_ne!(dom2.overflow() & OVERFLOW_ATTRS, 0);
        assert_eq!(dom2.attr(target, b"id"), None);
    }

    #[test]
    fn create_element_lowercases_ascii_tag_names() {
        let mut dom = Dom::new();
        let el = dom.create_element(b"DiV").unwrap();
        assert_eq!(dom.tag(el), b"div");
    }

    #[test]
    fn viewport_meta_parses_device_width_explicit_width_and_scales() {
        let vp = ViewportMeta::parse(
            b"width=device-width, initial-scale=1.0; minimum-scale=0.5, maximum-scale=3.0, user-scalable=no",
        );
        assert!(vp.has_viewport);
        assert!(vp.width_device_width);
        assert_eq!(vp.width_px, 0);
        assert_eq!(vp.initial_scale_milli, 1000);
        assert_eq!(vp.minimum_scale_milli, 500);
        assert_eq!(vp.maximum_scale_milli, 3000);
        assert!(!vp.user_scalable);
        assert_eq!(vp.effective_content_width(720, 48), 672);

        let fixed = ViewportMeta::parse(b"width=980, user-scalable=1");
        assert!(fixed.has_viewport);
        assert!(!fixed.width_device_width);
        assert_eq!(fixed.width_px, 980);
        assert!(fixed.user_scalable);
        assert_eq!(fixed.effective_content_width(720, 48), 980);

        let clamped_low = ViewportMeta::parse(b"width=120");
        assert_eq!(clamped_low.effective_content_width(720, 48), 320);

        let clamped_high = ViewportMeta::parse(b"width=5000");
        assert_eq!(clamped_high.effective_content_width(720, 48), 2400);

        let scaled_only = ViewportMeta::parse(b"initial-scale=0.5");
        assert_eq!(scaled_only.effective_content_width(720, 48), 1344);
    }

    #[test]
    fn dom_reads_viewport_and_csp_meta_tags() {
        let mut dom = Dom::new();
        dom.parse(
            br#"<!doctype html>
            <html><head>
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <meta http-equiv="Content-Security-Policy" content="default-src 'self'; img-src https:">
            </head><body><p>Hello</p></body></html>"#,
        );
        let meta = dom.meta();
        assert!(meta.viewport.has_viewport);
        assert!(meta.viewport.width_device_width);
        assert_eq!(meta.viewport.initial_scale_milli, 1000);
        assert_eq!(meta.viewport.effective_content_width(720, 48), 672);
        assert_eq!(
            meta.csp_header(),
            b"default-src 'self'; img-src https:"
        );
    }

    #[test]
    fn dom_merges_multiple_meta_csp_tags() {
        let mut dom = Dom::new();
        dom.parse(
            br#"<!doctype html>
            <html><head>
            <meta http-equiv="Content-Security-Policy" content="default-src 'self' https://cdn.test https://img.test; script-src 'self' 'unsafe-inline'">
            <meta http-equiv="Content-Security-Policy" content="script-src 'self'; img-src https://img.test">
            </head><body><p>Hello</p></body></html>"#,
        );
        let policy = dom.meta_csp_policy().expect("meta CSP policy present");
        let page = b"https://app.test/";
        assert!(!policy.allows_inline_script());
        assert!(policy.allows_script_url(page, b"https://app.test/app.js"));
        assert!(!policy.allows_script_url(page, b"https://cdn.test/app.js"));
        assert!(policy.allows_image_url(page, b"https://img.test/a.png"));
        assert!(!policy.allows_image_url(page, b"https://app.test/a.png"));
        assert!(!policy.allows_image_url(page, b"https://cdn.test/a.png"));
    }
}
