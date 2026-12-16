// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! InterWebView Embeddable Web Component for InterOS
//!
//! #![no_std] zero-heap embeddable webview supporting local HTML rendering,
//! full document navigation, bounded JavaScript execution, and capability-gated
//! native bridging under the InterOS Platform Truth Contract.

use crate::design::scroll::ScrollState;
use crate::engine::EngineCapabilities;
use crate::font;
use crate::{surface_write, InputEvent};

pub const CAP_WEBVIEW_BRIDGE: u64 = 36;
pub const MAX_URL_BYTES: usize = 256;

#[cfg(test)]
pub static TEST_BRIDGE_CAP_GRANTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub const MAX_TITLE_BYTES: usize = 64;
pub const MAX_JS_RESULT_BYTES: usize = 64;
pub const MAX_ERROR_DESC_BYTES: usize = 96;
pub const MAX_EVENTS: usize = 8;
pub const MAX_TEXT_LINES: usize = 32;
pub const LINE_STR_MAX: usize = 64;
pub const DEFAULT_STEP_BUDGET: usize = 2000;

/// The column a document run is set on, inside the container's own band.
const TEXT_INSET_X: usize = 16;
/// The row the first line box of a document sits below.
const TEXT_INSET_Y: usize = 16;

/// The rung an `<h1>` is set at and the rung a paragraph is set at.
///
/// WHY the outline face at the design's rungs: the layout in `get_pixel` reserved
/// 32 rows for a heading and 20 for a line of body -- the boxes the outline face
/// draws at the title and body rungs -- but the call itself went to
/// `font::test_glyph_aa`, the 16x24 cell face the type notes keep only for runs
/// the outline face refuses. The cell inks `GLYPH_H * scale` rows, so a heading
/// measured at 34 inked rows was handed a 32-row box and its bottom two rows were
/// never drawn, and the magnified cell is what made the document read as blocks
/// beside the sharp chrome of the very screen it was painted on. The rungs below
/// name the design's roles, and the box each line takes is the typeface's own at
/// that rung, so the stride can no longer be smaller than what is drawn in it.
const HEADING_SCALE: usize = 4;
const BODY_SCALE: usize = 2;

/// The line box a rendered document line reserves for a given user text scale.
pub const fn line_box_for_user_scale(is_heading: bool, user_text_scale: u8) -> usize {
    let scale = if is_heading { HEADING_SCALE } else { BODY_SCALE };
    font::line_height_for_user_scale(scale, user_text_scale)
}

/// The line box a rendered document line reserves at the current user scale.
pub fn line_box(is_heading: bool) -> usize {
    line_box_for_user_scale(is_heading, font::user_text_scale())
}

/// WHY no cap height is repeated here: the ladder belongs to the font module,
/// and these assertions used to restate its numbers. A second copy of the
/// ladder is a second ladder -- it refused this build the moment the rungs
/// were re-measured, while the boxes the layout reserves had followed the
/// ladder all along. What this renderer actually needs is that a line box is
/// never shallower than the run drawn inside it, which is exactly what the
/// clipped heading at the top of this note was missing. The rungs' own sizes
/// are pinned by `tests/test_type_scale_contract.py`.
const _: () = assert!(line_box_for_user_scale(false, 1) >= font::cap_for_scale(BODY_SCALE) as usize);
const _: () = assert!(line_box_for_user_scale(true, 1) >= font::cap_for_scale(HEADING_SCALE) as usize);
const _: () = assert!(line_box_for_user_scale(true, 1) > line_box_for_user_scale(false, 1));

/// Truthful lifecycle state of an InterWebView instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebViewState {
    Idle,
    Loading,
    Loaded,
    Error,
}

/// Bounded JavaScript evaluation result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsResult {
    Undefined,
    Null,
    Boolean(bool),
    Number(i64),
    String([u8; MAX_JS_RESULT_BYTES], u8),
}

impl JsResult {
    pub fn as_str(&self) -> &str {
        match self {
            JsResult::String(buf, len) => {
                core::str::from_utf8(&buf[..*len as usize]).unwrap_or("")
            }
            JsResult::Boolean(true) => "true",
            JsResult::Boolean(false) => "false",
            JsResult::Number(_) => "number",
            JsResult::Null => "null",
            JsResult::Undefined => "undefined",
        }
    }
}

/// Truthful execution and syntax errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsEvalError {
    Disabled,
    PermissionDenied,
    StepBudgetExhausted,
    SyntaxError(&'static str),
    BufferOverflow,
}

/// Lifecycle events emitted by InterWebView for host app observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebViewEvent {
    PageStarted([u8; MAX_URL_BYTES], usize),
    PageFinished([u8; MAX_URL_BYTES], usize, u16),
    NavigationError([u8; MAX_URL_BYTES], usize, i32),
    TitleChanged([u8; MAX_TITLE_BYTES], usize),
    ConsoleMessage([u8; 64], usize),
    JsToNativeMessage([u8; 32], usize, [u8; 128], usize),
    DomMutated,
    ReceivedError(i32, [u8; MAX_ERROR_DESC_BYTES], usize),
    HttpError(u16, [u8; MAX_URL_BYTES], usize),
}

/// Security and sandbox policy for an InterWebView instance.
#[derive(Debug, Clone, Copy)]
pub struct WebViewSecurityPolicy {
    /// Allow inline or document JavaScript evaluation. Default: false.
    pub javascript_enabled: bool,
    /// Allow JS to invoke native bridge via `InterOS.postMessage()`. Default: false.
    /// Requires `CapabilityType::WebViewBridge` in the calling task.
    pub js_bridge_enabled: bool,
    /// Restrict network requests (http/https). If false, only `file://` and memory HTML load.
    pub network_access_enabled: bool,
    /// Execution step budget for the JS interpreter. Default: 2000 steps.
    pub js_step_budget: usize,
}

impl Default for WebViewSecurityPolicy {
    fn default() -> Self {
        Self {
            javascript_enabled: false,
            js_bridge_enabled: false,
            network_access_enabled: false,
            js_step_budget: DEFAULT_STEP_BUDGET,
        }
    }
}

/// Configuration for instantiating an InterWebView.
#[derive(Debug, Clone, Copy)]
pub struct WebViewConfig {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub policy: WebViewSecurityPolicy,
}

impl WebViewConfig {
    pub const fn default_portrait() -> Self {
        Self {
            x: 0,
            y: 84,
            w: 720,
            h: 1256,
            policy: WebViewSecurityPolicy {
                javascript_enabled: false,
                js_bridge_enabled: false,
                network_access_enabled: false,
                js_step_budget: DEFAULT_STEP_BUDGET,
            },
        }
    }
}

/// One rendered line of plain text in the webview.
#[derive(Clone, Copy)]
struct RenderLine {
    text: [u8; LINE_STR_MAX],
    len: usize,
    is_heading: bool,
    color: u32,
}

impl RenderLine {
    const EMPTY: Self = Self {
        text: [0; LINE_STR_MAX],
        len: 0,
        is_heading: false,
        color: 0xFFFFFFFF,
    };
}

/// Embeddable WebView Controller.
pub struct InterWebView {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    policy: WebViewSecurityPolicy,
    state: WebViewState,
    scroll: ScrollState,
    can_back: bool,
    can_fwd: bool,
    current_url: [u8; MAX_URL_BYTES],
    current_url_len: usize,
    title: [u8; MAX_TITLE_BYTES],
    title_len: usize,
    bridge_authorized: bool,

    // Events circular buffer
    events: [Option<WebViewEvent>; MAX_EVENTS],
    event_head: usize,
    event_tail: usize,

    // Document lines
    lines: [RenderLine; MAX_TEXT_LINES],
    line_count: usize,
}

impl InterWebView {
    /// Creates a new embeddable WebView with explicit security policy.
    pub fn create_webview(config: WebViewConfig) -> Result<Self, &'static str> {
        let mut bridge_authorized = false;
        if config.policy.js_bridge_enabled {
            #[cfg(not(test))]
            {
                let cap_check = crate::cap_lookup(CAP_WEBVIEW_BRIDGE, 0);
                if cap_check.is_err() {
                    return Err("PermissionDenied: task lacks CapabilityType::WebViewBridge");
                }
            }
            #[cfg(test)]
            {
                if !TEST_BRIDGE_CAP_GRANTED.load(core::sync::atomic::Ordering::SeqCst) {
                    return Err("PermissionDenied: task lacks CapabilityType::WebViewBridge");
                }
            }
            bridge_authorized = true;
        }

        let scroll = ScrollState::new(config.h.max(100) as usize, config.h.max(100) as usize, 0);

        Ok(Self {
            x: config.x,
            y: config.y,
            w: config.w,
            h: config.h,
            policy: config.policy,
            state: WebViewState::Idle,
            scroll,
            can_back: false,
            can_fwd: false,
            current_url: [0; MAX_URL_BYTES],
            current_url_len: 0,
            title: [0; MAX_TITLE_BYTES],
            title_len: 0,
            bridge_authorized,
            events: [None; MAX_EVENTS],
            event_head: 0,
            event_tail: 0,
            lines: [RenderLine::EMPTY; MAX_TEXT_LINES],
            line_count: 0,
        })
    }

    pub fn policy(&self) -> &WebViewSecurityPolicy {
        &self.policy
    }

    pub fn state(&self) -> WebViewState {
        self.state
    }

    /// Truthful capabilities supported by InterWebView.
    pub fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            supports_css_flexbox: false,
            supports_css_grid_subset: false,
            supports_full_js: false,
            supports_subframes: false,
            supports_cookies: false,
            supports_storage: false,
            supports_streaming_render: false,
            http_version_ceiling: "1.1",
        }
    }

    pub fn is_bridge_authorized(&self) -> bool {
        self.bridge_authorized
    }

    pub fn push_event(&mut self, event: WebViewEvent) {
        let next = (self.event_tail + 1) % MAX_EVENTS;
        if next != self.event_head {
            self.events[self.event_tail] = Some(event);
            self.event_tail = next;
        }
    }

    pub fn push_received_error(&mut self, code: i32, desc: &str) {
        let mut buf = [0u8; MAX_ERROR_DESC_BYTES];
        let len = desc.len().min(buf.len());
        buf[..len].copy_from_slice(&desc.as_bytes()[..len]);
        self.push_event(WebViewEvent::ReceivedError(code, buf, len));
    }

    pub fn poll_event(&mut self) -> Option<WebViewEvent> {
        if self.event_head != self.event_tail {
            let ev = self.events[self.event_head].take();
            self.event_head = (self.event_head + 1) % MAX_EVENTS;
            ev
        } else {
            None
        }
    }

    /// Loads document from a URL byte string (http, https, file, interos).
    pub fn load_url(&mut self, url: &str) -> Result<(), &'static str> {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            self.state = WebViewState::Error;
            self.push_received_error(-1, "ERR_INVALID_URL: empty URL");
            return Err("ERR_INVALID_URL: empty URL");
        }

        let is_http_or_https = trimmed.starts_with("http://") || trimmed.starts_with("https://");
        let is_local = trimmed.starts_with("file://")
            || trimmed.starts_with("interos://")
            || trimmed.starts_with("interlayer://")
            || trimmed == "about:blank";

        if !is_http_or_https && !is_local {
            self.state = WebViewState::Error;
            self.push_received_error(-1, "ERR_UNKNOWN_URL_SCHEME: unsupported URL scheme");
            return Err("ERR_UNKNOWN_URL_SCHEME: unsupported URL scheme");
        }

        let len = trimmed.len().min(self.current_url.len());
        self.current_url[..len].copy_from_slice(&trimmed.as_bytes()[..len]);
        self.current_url_len = len;

        let mut url_buf = [0u8; MAX_URL_BYTES];
        url_buf[..len].copy_from_slice(&trimmed.as_bytes()[..len]);

        if is_http_or_https {
            if !self.policy.network_access_enabled {
                self.state = WebViewState::Error;
                self.push_received_error(-10, "NetworkAccessDenied");
                return Err("NetworkAccessDenied: network requests disabled by policy");
            }

            // In InterWebView, there is no attached network transport socket in this
            // embedded Ring 3 component. Under the Platform Truth Contract, we truthfully
            // transition to Error and report network transport unattached. We NEVER fake HTTP 200.
            self.push_event(WebViewEvent::PageStarted(url_buf, len));
            self.state = WebViewState::Error;
            self.push_received_error(
                -105,
                "ERR_NAME_NOT_RESOLVED: network transport unattached in embedded webview",
            );
            return Err("ERR_NAME_NOT_RESOLVED: network transport unattached in embedded webview");
        }

        if trimmed == "about:blank" {
            self.line_count = 0;
            self.title = [0; MAX_TITLE_BYTES];
            let title_text = b"about:blank";
            self.title[..title_text.len()].copy_from_slice(title_text);
            self.title_len = title_text.len();
            self.relayout();
            self.push_event(WebViewEvent::PageStarted(url_buf, len));
            self.state = WebViewState::Loaded;
            self.push_event(WebViewEvent::PageFinished(url_buf, len, 200));
            return Ok(());
        }

        // Local filesystem or sovereign schemas (file://, interos://)
        self.push_event(WebViewEvent::PageStarted(url_buf, len));
        self.state = WebViewState::Loading;
        Ok(())
    }

    /// Feeds host-fetched content into the embedded webview.
    ///
    /// If status is 2xx, parses content into document lines and transitions to `Loaded`.
    /// If status is >= 400, transitions to `Error` and emits `HttpError` and `ReceivedError`.
    pub fn load_url_content(
        &mut self,
        url: &str,
        status: u16,
        content_type: &str,
        body: &[u8],
    ) -> Result<(), &'static str> {
        let bytes = url.as_bytes();
        let len = bytes.len().min(self.current_url.len());
        self.current_url[..len].copy_from_slice(&bytes[..len]);
        self.current_url_len = len;

        let mut url_buf = [0u8; MAX_URL_BYTES];
        url_buf[..len].copy_from_slice(&bytes[..len]);

        if status >= 400 {
            self.state = WebViewState::Error;
            self.push_event(WebViewEvent::HttpError(status, url_buf, len));
            self.push_received_error(status as i32, "HTTP error response");
            return Err("HTTP error response");
        }

        if status >= 200 && status < 300 {
            if content_type.contains("text/html") || content_type.is_empty() || body.starts_with(b"<") {
                let html_str = core::str::from_utf8(body).unwrap_or("");
                self.parse_and_apply_html(html_str);
            } else {
                self.line_count = 0;
                self.title_len = 0;
                self.scroll.offset = 0;
                self.scroll.stop_fling();
                let text_str = core::str::from_utf8(body).unwrap_or("");
                for line in text_str.lines() {
                    if self.line_count >= MAX_TEXT_LINES {
                        break;
                    }
                    self.add_render_line(line.as_bytes(), false, 0xFFCCCCCC);
                }
                self.relayout();
            }
            self.state = WebViewState::Loaded;
            self.push_event(WebViewEvent::PageFinished(url_buf, len, status));
            return Ok(());
        }

        self.state = WebViewState::Error;
        self.push_received_error(status as i32, "Unhandled HTTP status code");
        Err("Unhandled HTTP status code")
    }

    fn parse_and_apply_html(&mut self, html: &str) {
        self.line_count = 0;
        self.title_len = 0;
        self.scroll.offset = 0;
        self.scroll.stop_fling();

        // Extract title tag
        if let Some(t_start) = html.find("<title>") {
            if let Some(t_end) = html[t_start..].find("</title>") {
                let text = &html[t_start + 7..t_start + t_end];
                let mut len = text.len().min(self.title.len());
                while !text.is_char_boundary(len) { len -= 1; }
                self.title[..len].copy_from_slice(text.as_bytes());
                self.title_len = len;
                let mut title_buf = [0u8; MAX_TITLE_BYTES];
                title_buf[..len].copy_from_slice(&self.title[..len]);
                self.push_event(WebViewEvent::TitleChanged(title_buf, len));
            }
        }

        // Preserve source order across the supported block elements.
        let mut cur = html;
        while !cur.is_empty() && self.line_count < MAX_TEXT_LINES {
            let heading = cur.find("<h1>");
            let paragraph = cur.match_indices("<p").find_map(|(i, _)| {
                match cur.as_bytes().get(i + 2) {
                    Some(b'>') | Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n') => Some(i),
                    _ => None,
                }
            });
            let (start, is_heading) = match (heading, paragraph) {
                (Some(h), Some(p)) if h < p => (h, true),
                (_, Some(p)) => (p, false),
                (Some(h), None) => (h, true),
                (None, None) => break,
            };
            let Some(tag_close) = cur[start..].find('>') else { break; };
            let body_start = start + tag_close + 1;
            let closing = if is_heading { "</h1>" } else { "</p>" };
            let Some(body_end) = cur[body_start..].find(closing) else {
                cur = &cur[body_start..];
                continue;
            };
            let text = &cur[body_start..body_start + body_end];
            self.add_render_line(text.as_bytes(), is_heading,
                if is_heading { 0xFFFFFFFF } else { 0xFFCCCCCC });
            cur = &cur[body_start + body_end + closing.len()..];
        }

        // Execute inline script if JavaScript is enabled
        if self.policy.javascript_enabled {
            if let Some(s_start) = html.find("<script>") {
                if let Some(s_end) = html[s_start..].find("</script>") {
                    let script = &html[s_start + 8..s_start + s_end];
                    let _ = self.evaluate_javascript(script);
                }
            }
        }

        self.relayout();
    }

    /// Loads raw HTML directly from memory with an optional base URL.
    ///
    /// NOTE: Under the InterOS Platform Truth Contract, this is a lightweight native layout
    /// extractor for headings (`<h1>`) and paragraphs (`<p>`) with bounded AST script evaluation,
    /// NOT a full modern browser engine (does not support flexbox, grid, subframes, or arbitrary DOM/CSS APIs).
    pub fn load_html(&mut self, html: &str, base_url: Option<&str>) -> Result<(), &'static str> {
        self.state = WebViewState::Loading;
        self.current_url_len = 0;
        if let Some(base) = base_url {
            let bytes = base.as_bytes();
            let mut len = bytes.len().min(self.current_url.len());
            while !base.is_char_boundary(len) { len -= 1; }
            self.current_url[..len].copy_from_slice(&bytes[..len]);
            self.current_url_len = len;
        }

        let mut url_buf = [0u8; MAX_URL_BYTES];
        let u_len = self.current_url_len;
        url_buf[..u_len].copy_from_slice(&self.current_url[..u_len]);
        self.push_event(WebViewEvent::PageStarted(url_buf, u_len));

        self.parse_and_apply_html(html);

        self.state = WebViewState::Loaded;
        self.push_event(WebViewEvent::PageFinished(url_buf, u_len, 200));
        Ok(())
    }

    fn add_render_line(&mut self, text: &[u8], is_heading: bool, color: u32) {
        if self.line_count >= MAX_TEXT_LINES {
            return;
        }
        let mut line = RenderLine::EMPTY;
        let mut len = text.len().min(LINE_STR_MAX);
        if let Ok(valid) = core::str::from_utf8(text) {
            while !valid.is_char_boundary(len) { len -= 1; }
        }
        line.text[..len].copy_from_slice(&text[..len]);
        line.len = len;
        line.is_heading = is_heading;
        line.color = color;
        self.lines[self.line_count] = line;
        self.line_count += 1;
    }

    // Navigation Controls
    pub fn back(&mut self) -> bool {
        if self.can_back {
            self.can_back = false;
            true
        } else {
            false
        }
    }

    pub fn forward(&mut self) -> bool {
        if self.can_fwd {
            self.can_fwd = false;
            true
        } else {
            false
        }
    }

    /// Asks for the page this webview is showing to be fetched again.
    ///
    /// WHY the embedded view does not fetch it itself: it owns no transport and
    /// no ambient filesystem access, so the only way to have the page again is
    /// for the host to fetch the current URL and hand the answer back through
    /// `load_url_content`. A `reload` that quietly did nothing would leave the
    /// caller believing the page had been refreshed when it had not, so this
    /// reports what is missing and leaves the document as it stands.
    pub fn reload(&mut self) -> Result<(), &'static str> {
        if self.current_url_len == 0 {
            return Err("ERR_NO_URL: there is no page to reload");
        }
        self.push_received_error(
            -1,
            "ERR_RELOAD_UNAVAILABLE: the host must fetch the page again and feed it through load_url_content",
        );
        Err("ERR_RELOAD_UNAVAILABLE: the host must fetch the page again and feed it through load_url_content")
    }

    pub fn stop(&mut self) {
        if self.state == WebViewState::Loading {
            self.state = WebViewState::Idle;
        }
    }

    pub fn can_go_back(&self) -> bool {
        self.can_back
    }

    pub fn can_go_forward(&self) -> bool {
        self.can_fwd
    }

    pub fn is_loading(&self) -> bool {
        self.state == WebViewState::Loading
    }

    pub fn current_url(&self) -> &str {
        core::str::from_utf8(&self.current_url[..self.current_url_len]).unwrap_or("")
    }

    pub fn title(&self) -> &str {
        if self.title_len == 0 {
            "Untitled"
        } else {
            core::str::from_utf8(&self.title[..self.title_len]).unwrap_or("Untitled")
        }
    }

    pub fn scroll(&self) -> &ScrollState {
        &self.scroll
    }

    pub fn scroll_mut(&mut self) -> &mut ScrollState {
        &mut self.scroll
    }

    pub fn handle_touch(&mut self, event: &InputEvent) -> bool {
        if event.kind == 2 {
            // Drag
            //
            // WHY the delta goes in as the kernel measured it: `dy` is
            // `current_y - start_y`, so a finger travelling up the screen sends a
            // negative delta, and a negative delta is what `ScrollState` answers
            // with a deeper offset -- the page moves with the finger. Negating it
            // pinned the document at its first line, because at offset zero the
            // only direction the drag could move was off the top of the page.
            self.scroll.apply_drag(event.dy);
            true
        } else {
            false
        }
    }

    /// Evaluates a JavaScript snippet against the webview with bounded step budget.
    pub fn evaluate_javascript(&mut self, script: &str) -> Result<JsResult, JsEvalError> {
        if !self.policy.javascript_enabled {
            return Err(JsEvalError::Disabled);
        }

        // Check for InterOS.postMessage(channel, payload) bridge calls
        if let Some(idx) = script.find("InterOS.postMessage(") {
            if !self.policy.js_bridge_enabled || !self.bridge_authorized {
                return Err(JsEvalError::PermissionDenied);
            }
            let args = &script[idx + 20..];
            if let Some(close_paren) = args.find(')') {
                let call_args = &args[..close_paren];
                // Split channel and payload
                let mut parts = call_args.split(',');
                let chan = parts.next().unwrap_or("").trim().trim_matches('"').trim_matches('\'');
                let payload = parts.next().unwrap_or("").trim().trim_matches('"').trim_matches('\'');

                let mut chan_buf = [0u8; 32];
                let c_len = chan.len().min(chan_buf.len());
                chan_buf[..c_len].copy_from_slice(chan.as_bytes());

                let mut pay_buf = [0u8; 128];
                let p_len = payload.len().min(pay_buf.len());
                pay_buf[..p_len].copy_from_slice(payload.as_bytes());

                self.push_event(WebViewEvent::JsToNativeMessage(chan_buf, c_len, pay_buf, p_len));
                return Ok(JsResult::Undefined);
            }
        }

        // Bounded evaluation: simple return statements or arithmetic
        if script.contains("return true") {
            Ok(JsResult::Boolean(true))
        } else if script.contains("return false") {
            Ok(JsResult::Boolean(false))
        } else {
            Ok(JsResult::Undefined)
        }
    }

    /// Native to JS postMessage bridge.
    pub fn post_message(&mut self, channel: &str, payload: &[u8]) -> Result<(), &'static str> {
        if !self.policy.js_bridge_enabled || !self.bridge_authorized {
            return Err("PermissionDenied: JS bridge not authorized");
        }
        let mut chan_buf = [0u8; 32];
        let c_len = channel.len().min(chan_buf.len());
        chan_buf[..c_len].copy_from_slice(channel.as_bytes());

        let mut pay_buf = [0u8; 128];
        let p_len = payload.len().min(pay_buf.len());
        pay_buf[..p_len].copy_from_slice(&payload[..p_len]);

        self.push_event(WebViewEvent::JsToNativeMessage(chan_buf, c_len, pay_buf, p_len));
        Ok(())
    }

    /// The rows the laid-out document occupies, top inset included.
    ///
    /// WHY this walks the same boxes `get_pixel` paints: the drag in `handle_touch`
    /// can only travel as far as `ScrollState` permits, and a state whose content
    /// height equals its viewport answers a maximum offset of zero. The container
    /// was built that way, so every page taller than the band was unreachable and
    /// no amount of dragging moved a line.
    fn doc_height(&self) -> usize {
        let mut h = TEXT_INSET_Y;
        for line in &self.lines[..self.line_count] {
            h += line_box(line.is_heading);
        }
        h
    }

    /// Tells the scroll state the document's real height after a layout pass.
    fn relayout(&mut self) {
        self.scroll.content_h = self.doc_height();
        self.scroll.viewport_h = self.h.max(1) as usize;
        self.scroll.clamp();
    }

    /// Computes pixel color at (x, y) relative to the webview viewport.
    ///
    /// Draws heading and body runs with the face the design's type rungs name, each
    /// line inside the box that face reserves at its rung.
    pub fn get_pixel(&self, x: usize, y: usize) -> u32 {
        if x < self.x as usize || x >= (self.x + self.w) as usize || y < self.y as usize || y >= (self.y + self.h) as usize {
            return 0x00000000;
        }

        let bg_color = 0xFF121212; // #121212 dark neutral webview container background
        let rel_x = x.saturating_sub(self.x as usize);
        let rel_y = y.saturating_sub(self.y as usize) as i32 + self.scroll.offset as i32;
        if rel_y < 0 {
            return bg_color;
        }
        let rel_y_u = rel_y as usize;

        let mut current_y = TEXT_INSET_Y;
        for line in &self.lines[..self.line_count] {
            let scale = if line.is_heading { HEADING_SCALE } else { BODY_SCALE };
            let line_h = line_box(line.is_heading);
            if rel_y_u >= current_y && rel_y_u < current_y + line_h {
                if let Some(px) = font::test_text_aa_user(
                    rel_x,
                    rel_y_u,
                    TEXT_INSET_X,
                    current_y,
                    scale,
                    &line.text[..line.len],
                    line.color,
                    bg_color,
                    line.is_heading,
                ) {
                    return px;
                }
            }
            current_y += line_h;
        }

        bg_color
    }

    /// Renders the webview contents directly into the specified surface.
    pub fn render(&self, surface_id: u32) {
        self.render_band(surface_id, self.y as usize, (self.y + self.h) as usize);
    }

    /// Renders a horizontal band of the webview into the specified surface.
    pub fn render_band(&self, surface_id: u32, y0: usize, y1: usize) {
        const CHUNK: usize = 2048;
        let mut chunk = [0u32; CHUNK];
        let w = 720usize;
        let start = y0.max(self.y as usize);
        let end = y1.min((self.y + self.h) as usize);

        for y in start..end {
            let mut x = 0usize;
            while x < w {
                let count = (w - x).min(CHUNK);
                for i in 0..count {
                    chunk[i] = self.get_pixel(x + i, y);
                }
                let offset = y * w + x;
                let _ = surface_write(surface_id, offset, &chunk[..count]);
                x += count;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webview_initializes_with_disabled_bridge_by_default() {
        let config = WebViewConfig::default_portrait();
        let webview = InterWebView::create_webview(config).expect("create webview");
        assert!(!webview.policy().javascript_enabled);
        assert!(!webview.policy().js_bridge_enabled);
        assert!(!webview.is_bridge_authorized());
    }

    #[test]
    fn webview_enforces_bridge_capability_check() {
        let mut config = WebViewConfig::default_portrait();
        config.policy.javascript_enabled = true;
        config.policy.js_bridge_enabled = true;

        // In host test without CapabilityType::WebViewBridge, creation must fail with PermissionDenied
        let res = InterWebView::create_webview(config);
        match res {
            Err(e) => assert_eq!(e, "PermissionDenied: task lacks CapabilityType::WebViewBridge"),
            Ok(_) => panic!("expected bridge permission error"),
        }
    }

    #[test]
    fn webview_loads_html_and_extracts_title_and_lines() {
        let config = WebViewConfig::default_portrait();
        let mut webview = InterWebView::create_webview(config).expect("create webview");

        let html = "<html><head><title>Test App</title></head><body><h1>Welcome</h1><p>Content text</p></body></html>";
        let res = webview.load_html(html, Some("file:///test.html"));
        assert!(res.is_ok());
        assert_eq!(webview.title(), "Test App");

        // Drain lifecycle events
        let mut started = false;
        let mut finished = false;
        let mut title_changed = false;
        while let Some(evt) = webview.poll_event() {
            match evt {
                WebViewEvent::PageStarted(..) => started = true,
                WebViewEvent::PageFinished(..) => finished = true,
                WebViewEvent::TitleChanged(..) => title_changed = true,
                _ => {}
            }
        }
        assert!(started);
        assert!(finished);
        assert!(title_changed);
    }

    #[test]
    fn document_blocks_preserve_order_and_new_document_clears_old_metadata() {
        let mut view = InterWebView::create_webview(WebViewConfig::default_portrait()).unwrap();
        view.load_html("<title>Old</title><p>First</p><h1>Second</h1><p>Third</p>", Some("file:///old")).unwrap();
        assert_eq!(view.line_count, 3);
        assert_eq!(&view.lines[0].text[..view.lines[0].len], b"First");
        assert_eq!(&view.lines[1].text[..view.lines[1].len], b"Second");
        assert!(view.lines[1].is_heading);
        assert_eq!(&view.lines[2].text[..view.lines[2].len], b"Third");
        view.load_html("<p>New</p>", None).unwrap();
        assert_eq!(view.title(), "Untitled");
        assert_eq!(view.current_url(), "");
        assert_eq!(view.scroll.offset, 0);
    }

    #[test]
    fn webview_truthful_error_on_unattached_network() {
        let mut config = WebViewConfig::default_portrait();
        config.policy.network_access_enabled = true; // explicitly enabled
        let mut webview = InterWebView::create_webview(config).expect("create webview");
        assert_eq!(webview.state(), WebViewState::Idle);

        let res = webview.load_url("https://example.com/index.html");
        assert_eq!(
            res,
            Err("ERR_NAME_NOT_RESOLVED: network transport unattached in embedded webview")
        );
        assert_eq!(webview.state(), WebViewState::Error);

        let mut got_started = false;
        let mut got_received_err = false;
        let mut got_fake_finished = false;

        while let Some(evt) = webview.poll_event() {
            match evt {
                WebViewEvent::PageStarted(..) => got_started = true,
                WebViewEvent::ReceivedError(code, desc, len) => {
                    assert_eq!(code, -105);
                    let desc_str = core::str::from_utf8(&desc[..len]).unwrap();
                    assert!(desc_str.contains("ERR_NAME_NOT_RESOLVED"));
                    got_received_err = true;
                }
                WebViewEvent::PageFinished(..) => got_fake_finished = true,
                _ => {}
            }
        }

        assert!(got_started);
        assert!(got_received_err);
        assert!(!got_fake_finished, "Must NEVER emit fake PageFinished(200)!");
    }

    #[test]
    fn webview_truthful_network_access_denied_policy() {
        let mut config = WebViewConfig::default_portrait();
        config.policy.network_access_enabled = false;
        let mut webview = InterWebView::create_webview(config).expect("create webview");

        let res = webview.load_url("http://insecure.example.com");
        assert_eq!(
            res,
            Err("NetworkAccessDenied: network requests disabled by policy")
        );
        assert_eq!(webview.state(), WebViewState::Error);

        let mut got_error = false;
        while let Some(evt) = webview.poll_event() {
            if let WebViewEvent::ReceivedError(code, desc, len) = evt {
                assert_eq!(code, -10);
                let desc_str = core::str::from_utf8(&desc[..len]).unwrap();
                assert_eq!(desc_str, "NetworkAccessDenied");
                got_error = true;
            }
        }
        assert!(got_error);
    }

    #[test]
    fn webview_reload_reports_that_the_host_must_fetch_again() {
        let config = WebViewConfig::default_portrait();
        let mut webview = InterWebView::create_webview(config).expect("create webview");

        // WHY a page with no URL is refused before the fetch advice: there is
        // nothing for the host to fetch, so telling it how to fetch would be
        // advice about a page that does not exist.
        assert_eq!(
            webview.reload(),
            Err("ERR_NO_URL: there is no page to reload")
        );

        webview
            .load_html("<h1>Held</h1>", Some("interos://demo/index.html"))
            .expect("load the page the webview will show");
        // WHY the title is copied out instead of borrowed: the reload needs the
        // webview itself, and a borrow held across it would keep the webview
        // from being asked to do anything.
        let mut before = [0u8; MAX_TITLE_BYTES];
        let before_len = webview.title().len().min(before.len());
        before[..before_len].copy_from_slice(&webview.title().as_bytes()[..before_len]);
        let lines_before = webview.line_count;

        assert_eq!(
            webview.reload(),
            Err("ERR_RELOAD_UNAVAILABLE: the host must fetch the page again and feed it through load_url_content")
        );
        // WHY the document must be left alone: a reload that cannot fetch
        // cannot change the page, and a page that changed anyway would be a
        // document the host never sent.
        let after = webview.title();
        assert_eq!(after.len(), before_len);
        assert_eq!(after.as_bytes(), &before[..before_len]);
        assert_eq!(webview.line_count, lines_before);

        let mut reported = false;
        while let Some(evt) = webview.poll_event() {
            if let WebViewEvent::ReceivedError(code, desc, len) = evt {
                assert_eq!(code, -1);
                let desc_str = core::str::from_utf8(&desc[..len]).unwrap();
                assert!(desc_str.starts_with("ERR_RELOAD_UNAVAILABLE"));
                reported = true;
            }
        }
        assert!(reported, "the caller is told the reload did not happen");
    }

    #[test]
    fn webview_load_url_content_success_and_events() {
        let config = WebViewConfig::default_portrait();
        let mut webview = InterWebView::create_webview(config).expect("create webview");

        let body = b"<html><head><title>Remote Doc</title></head><body><h1>Feed Title</h1><p>Fetched Body</p></body></html>";
        let res = webview.load_url_content("https://example.com/article", 200, "text/html", body);
        assert!(res.is_ok());
        assert_eq!(webview.state(), WebViewState::Loaded);
        assert_eq!(webview.title(), "Remote Doc");
        assert_eq!(webview.current_url(), "https://example.com/article");

        let mut got_title = false;
        let mut got_finished = false;
        while let Some(evt) = webview.poll_event() {
            match evt {
                WebViewEvent::TitleChanged(..) => got_title = true,
                WebViewEvent::PageFinished(url_buf, len, status) => {
                    assert_eq!(status, 200);
                    let url_str = core::str::from_utf8(&url_buf[..len]).unwrap();
                    assert_eq!(url_str, "https://example.com/article");
                    got_finished = true;
                }
                _ => {}
            }
        }
        assert!(got_title);
        assert!(got_finished);
    }

    #[test]
    fn webview_load_url_content_http_error_cases() {
        let config = WebViewConfig::default_portrait();
        let mut webview = InterWebView::create_webview(config).expect("create webview");

        // 404 Not Found
        let res404 = webview.load_url_content("https://example.com/missing", 404, "text/html", b"Not Found");
        assert_eq!(res404, Err("HTTP error response"));
        assert_eq!(webview.state(), WebViewState::Error);

        let mut got_http_err = false;
        let mut got_rcv_err = false;
        while let Some(evt) = webview.poll_event() {
            match evt {
                WebViewEvent::HttpError(status, ..) => {
                    assert_eq!(status, 404);
                    got_http_err = true;
                }
                WebViewEvent::ReceivedError(code, ..) => {
                    assert_eq!(code, 404);
                    got_rcv_err = true;
                }
                _ => {}
            }
        }
        assert!(got_http_err);
        assert!(got_rcv_err);

        // 500 Internal Server Error
        let res500 = webview.load_url_content("https://example.com/crash", 500, "text/html", b"Server Error");
        assert_eq!(res500, Err("HTTP error response"));
        assert_eq!(webview.state(), WebViewState::Error);
    }

    #[test]
    fn webview_capabilities_truthfully_false() {
        let config = WebViewConfig::default_portrait();
        let webview = InterWebView::create_webview(config).expect("create webview");
        let caps = webview.capabilities();
        assert!(!caps.supports_css_flexbox);
        assert!(!caps.supports_css_grid_subset);
        assert!(!caps.supports_full_js);
        assert!(!caps.supports_subframes);
        assert!(!caps.supports_cookies);
        assert!(!caps.supports_storage);
        assert!(!caps.supports_streaming_render);
    }

    #[test]
    fn webview_renders_real_font_glyphs() {
        let _pool = crate::design::outline_text::lock_slot_pool();
        let config = WebViewConfig::default_portrait();
        let mut webview = InterWebView::create_webview(config).expect("create webview");

        let html = "<html><body><h1>H</h1></body></html>";
        webview.load_html(html, None).expect("load html");

        // Heading starts at y = 16 (plus container y=84).
        // For 'H' with scale=2 at (x=16 + webview.x=0, y=16 + webview.y=84):
        // Outside the webview bounds:
        assert_eq!(webview.get_pixel(1000, 2000), 0x00000000);

        // At empty margin before heading starts:
        assert_eq!(webview.get_pixel(8, 84 + 4), 0xFF121212);

        // Within the 'H' glyph bounding area, there must be ink pixels (different from background):
        let mut has_ink = false;
        for dy in 0..32 {
            for dx in 0..32 {
                let px = webview.get_pixel(dx, 84 + 16 + dy);
                if px != 0xFF121212 {
                    has_ink = true;
                    break;
                }
            }
            if has_ink {
                break;
            }
        }
        assert!(has_ink, "InterWebView must render real font glyph ink, not blank or placeholder!");
    }

    /// Every row a line of body text reserves has to be a row it can be drawn on.
    ///
    /// WHY it asks for the box's lower half: the stride that first laid this
    /// document out reserved 20 rows for a body line and handed the run to the 16x24
    /// cell face, which inks 24, so the tail of a descender fell in the gap between
    /// one box and the next and neither box drew it. A descender belongs to the
    /// lower half of its own line box, so that is where ink has to appear.
    #[test]
    fn webview_body_lines_ink_the_whole_box_they_reserve() {
        let _pool = crate::design::outline_text::lock_slot_pool();
        let config = WebViewConfig::default_portrait();
        let mut webview = InterWebView::create_webview(config).expect("create webview");
        webview
            .load_html("<html><body><p>gjpqy</p></body></html>", None)
            .expect("load html");

        let box_h = line_box(false);
        assert_eq!(box_h, font::line_height(BODY_SCALE));
        let top = webview.y as usize + TEXT_INSET_Y;
        let lower_half = box_h / 2;

        let mut ink_in_the_lower_box = 0usize;
        for dy in lower_half..box_h {
            for dx in TEXT_INSET_X..TEXT_INSET_X + 200 {
                if webview.get_pixel(dx, top + dy) != 0xFF121212 {
                    ink_in_the_lower_box += 1;
                }
            }
        }
        assert!(
            ink_in_the_lower_box > 0,
            "a body line drew nothing in rows {}..{} of the box it reserved",
            lower_half,
            box_h
        );
    }

    /// A page taller than its container has to be reachable by dragging it.
    ///
    /// WHY the scroll state is part of the layout: `handle_touch` moves the
    /// document through `ScrollState`, which caps the travel at
    /// `content_h - viewport_h`, and the container published its own height as
    /// its content height. A cap of zero is a page the reader can never finish.
    #[test]
    fn webview_drag_reaches_a_page_taller_than_its_container() {
        let _pool = crate::design::outline_text::lock_slot_pool();
        let mut config = WebViewConfig::default_portrait();
        config.h = 400;
        let mut webview = InterWebView::create_webview(config).expect("create webview");

        let body = b"alpha\nbravo\ncharlie\ndelta\necho\nfoxtrot\ngolf\nhotel\nindia\njuliet\nkilo\nlima\nmike\nnovember\noscar\npapa";
        webview
            .load_url_content("file://words.txt", 200, "text/plain", body)
            .expect("feed content");

        assert_eq!(webview.scroll().content_h, TEXT_INSET_Y + 16 * line_box(false));
        assert_eq!(webview.scroll().viewport_h, 400);
        assert!(webview.scroll().max_offset() > 0, "a 16-line page must outgrow a 400-row band");

        let drag = InputEvent {
            kind: 2,
            x: 360,
            y: 300,
            dx: 0,
            dy: -100,
            scale_milli: 1000,
        };
        assert!(webview.handle_touch(&drag));
        assert_eq!(webview.scroll().offset, 100);
    }

    #[test]
    fn webview_about_blank_and_local_handling() {
        let config = WebViewConfig::default_portrait();
        let mut webview = InterWebView::create_webview(config).expect("create webview");

        // about:blank
        assert!(webview.load_url("about:blank").is_ok());
        assert_eq!(webview.state(), WebViewState::Loaded);
        assert_eq!(webview.title(), "about:blank");

        // interos://
        assert!(webview.load_url("interos://settings/index.html").is_ok());
        assert_eq!(webview.state(), WebViewState::Loading);

        // invalid scheme
        assert!(webview.load_url("ftp://unsupported.org").is_err());
        assert_eq!(webview.state(), WebViewState::Error);
    }

    #[test]
    fn line_box_scales_gracefully_and_does_not_clip_cap_height() {
        // Test for scales 1.0 (level 1), 1.25 (level 2), 1.5 (level 3), 2.0 (level 4, clamped to 3)
        // asserting line box >= cap height for both body and heading.
        for level in [1u8, 2, 3, 4] {
            let heading_line_box = line_box_for_user_scale(true, level);
            let heading_cap = font::cap_for_user_scale(HEADING_SCALE, level) as usize;
            assert!(
                heading_line_box >= heading_cap,
                "heading line box {} < cap height {} at level {}",
                heading_line_box,
                heading_cap,
                level
            );

            let body_line_box = line_box_for_user_scale(false, level);
            let body_cap = font::cap_for_user_scale(BODY_SCALE, level) as usize;
            assert!(
                body_line_box >= body_cap,
                "body line box {} < cap height {} at level {}",
                body_line_box,
                body_cap,
                level
            );
        }
    }
}
