// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Bounded Native JavaScript AST Lexer, Parser, and Interpreter.
//!
//! Provides a safe, deterministic, `#![no_std]` zero-heap JavaScript subset
//! for interactive DOM scripts and form validation. Statements: `let`/`var`/
//! `const`, assignment and compound assignment (`+=` `-=`, `*=`, `/=`, `%=`),
//! `if`/`else`, `while`, `for` with optional clauses, `break`/`continue`
//! (rejected at parse time outside a loop), blocks, `return`, and function
//! declarations. Strictly bounded by step, memory, and nesting budgets.
//! Unsupported syntax and budget overruns report truthful typed errors.

use crate::layout::dom::{Dom, NodeId, NO_NODE};

/// Result of evaluating a script-initiated fetch or subresource request policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsFetchDecision {
    /// Request is allowed under Same-Origin Policy (and CSP if configured).
    AllowSameOrigin,
    /// Cross-origin request is allowed by CSP and validated CORS response headers.
    AllowCrossOrigin(crate::http::CorsReport),
    /// Cross-origin request is permitted by CSP, awaiting response CORS validation.
    RequireCorsCheck,
    /// Blocked because the document or target URL has an opaque or invalid origin.
    DenyInvalidOrigin,
    /// Blocked by the document's `Content-Security-Policy` (`connect-src` / `default-src`).
    DenyCspConnectSrc,
    /// Blocked by Same-Origin Policy / CORS response validation.
    DenyCors(crate::http::CorsOutcome),
}

impl JsFetchDecision {
    /// Returns `true` when the request (and response, if provided) is allowed.
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::AllowSameOrigin | Self::AllowCrossOrigin(_))
    }
}

/// Bounded, `#![no_std]`-compatible request-policy gate for script-initiated
/// requests (`fetch`, `XMLHttpRequest`, subresource loads).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsFetchPolicy {
    page_url: [u8; crate::http::MAX_URL_BYTES],
    page_url_len: u16,
    csp: Option<crate::http::CspPolicy>,
}

impl JsFetchPolicy {
    /// Builds a request-policy gate for `page_url` and an optional document `CspPolicy`.
    pub fn new(page_url: &[u8], csp: Option<crate::http::CspPolicy>) -> Self {
        let mut buf = [0u8; crate::http::MAX_URL_BYTES];
        let len = if page_url.len() <= crate::http::MAX_URL_BYTES {
            buf[..page_url.len()].copy_from_slice(page_url);
            page_url.len() as u16
        } else {
            0
        };
        Self {
            page_url: buf,
            page_url_len: len,
            csp,
        }
    }

    pub fn page_url(&self) -> &[u8] {
        &self.page_url[..self.page_url_len as usize]
    }

    pub fn csp(&self) -> Option<&crate::http::CspPolicy> {
        self.csp.as_ref()
    }

    /// Evaluates pre-flight policy (document origin, target origin, CSP `connect-src` /
    /// `default-src`, and same-origin check) before a script-initiated request is sent.
    pub fn check_request(&self, target_url: &[u8]) -> JsFetchDecision {
        evaluate_script_fetch_policy(
            self.page_url(),
            target_url,
            self.csp.as_ref(),
            None,
            false,
        )
    }

    /// Evaluates full policy including cross-origin CORS response validation.
    pub fn check_response(
        &self,
        target_url: &[u8],
        raw_response: &[u8],
        include_credentials: bool,
    ) -> JsFetchDecision {
        evaluate_script_fetch_policy(
            self.page_url(),
            target_url,
            self.csp.as_ref(),
            Some(raw_response),
            include_credentials,
        )
    }

    /// Evaluates a redirect hop for a script-initiated `fetch()` request.
    ///
    /// Enforces:
    /// - CORS on cross-origin redirect responses before following `Location`
    /// - Redirect safety (`prepare_redirect_hop`: unsafe schemes, HTTPS->HTTP downgrade, loops, hop limit)
    /// - CSP `connect-src` / `default-src` against the resolved redirect target
    /// - Cross-origin tainting across multi-hop redirect chains (`a.test -> b.test -> a.test`)
    pub fn check_redirect_hop(
        &self,
        current_hop_url: &[u8],
        location: &[u8],
        status: u16,
        method: crate::http::HttpMethod,
        redirect_response: Option<&[u8]>,
        include_credentials: bool,
        state: &mut JsFetchRedirectState,
        next_out: &mut [u8; crate::http::MAX_URL_BYTES],
    ) -> Result<(crate::http::RedirectHopPlan, JsFetchDecision), JsFetchDecision> {
        evaluate_script_fetch_redirect(
            self.page_url(),
            current_hop_url,
            location,
            status,
            method,
            self.csp.as_ref(),
            redirect_response,
            include_credentials,
            state,
            next_out,
        )
    }
}

/// Tracks redirect hop history and cross-origin tainting for one `fetch()` call.
#[derive(Clone, Copy)]
pub struct JsFetchRedirectState {
    pub tracker: crate::http::RedirectTracker,
    pub cross_origin_tainted: bool,
}

impl JsFetchRedirectState {
    pub fn new(initial_url: &[u8]) -> Self {
        let mut tracker = crate::http::RedirectTracker::new();
        tracker.start(initial_url);
        Self {
            tracker,
            cross_origin_tainted: false,
        }
    }
}

/// Evaluates a script-initiated `fetch()` redirect hop under Same-Origin,
/// CSP `connect-src`, CORS, downgrade, and redirect-tainting policies.
pub fn evaluate_script_fetch_redirect(
    page_url: &[u8],
    current_hop_url: &[u8],
    location: &[u8],
    status: u16,
    method: crate::http::HttpMethod,
    csp: Option<&crate::http::CspPolicy>,
    redirect_response: Option<&[u8]>,
    include_credentials: bool,
    state: &mut JsFetchRedirectState,
    next_out: &mut [u8; crate::http::MAX_URL_BYTES],
) -> Result<(crate::http::RedirectHopPlan, JsFetchDecision), JsFetchDecision> {
    if crate::http::Origin::parse(page_url).is_none()
        || crate::http::Origin::parse(current_hop_url).is_none()
    {
        return Err(JsFetchDecision::DenyInvalidOrigin);
    }

    let current_is_same_origin = crate::http::is_same_origin(page_url, current_hop_url);
    if !current_is_same_origin {
        state.cross_origin_tainted = true;
        let Some(resp) = redirect_response else {
            return Err(JsFetchDecision::RequireCorsCheck);
        };
        let report = crate::http::validate_cors_response(
            page_url,
            current_hop_url,
            resp,
            include_credentials,
        );
        if !report.is_allowed() {
            return Err(JsFetchDecision::DenyCors(report.outcome));
        }
    }

    let plan = crate::http::prepare_redirect_hop(
        current_hop_url,
        location,
        status,
        method,
        &mut state.tracker,
        next_out,
    )
    .map_err(|_| JsFetchDecision::DenyInvalidOrigin)?;

    let next_url = &next_out[..plan.next_len];
    if crate::http::Origin::parse(next_url).is_none() {
        return Err(JsFetchDecision::DenyInvalidOrigin);
    }

    if let Some(policy) = csp {
        if !policy.allows_connect_url(page_url, next_url) {
            return Err(JsFetchDecision::DenyCspConnectSrc);
        }
    }

    if !crate::http::is_same_origin(page_url, next_url) {
        state.cross_origin_tainted = true;
        return Ok((plan, JsFetchDecision::RequireCorsCheck));
    }

    if state.cross_origin_tainted {
        // A redirect chain that crossed origins cannot regain Same-Origin privilege
        // by bouncing back to `page_url`: require CORS verification on the target.
        return Ok((plan, JsFetchDecision::RequireCorsCheck));
    }

    Ok((plan, JsFetchDecision::AllowSameOrigin))
}

fn trim_ascii_bytes(raw: &[u8]) -> &[u8] {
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

fn has_explicit_scheme(url: &[u8]) -> bool {
    let Some(colon) = url.iter().position(|&b| b == b':') else {
        return false;
    };
    let limit = url
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(url.len());
    colon > 0
        && colon < limit
        && url[0].is_ascii_alphabetic()
        && url[..colon]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Evaluates Same-Origin, CSP (`connect-src` / `default-src`), and optional CORS
/// response headers for a script-initiated request from `page_url` to `target_url`.
pub fn evaluate_script_fetch_policy(
    page_url: &[u8],
    target_url: &[u8],
    csp: Option<&crate::http::CspPolicy>,
    raw_response: Option<&[u8]>,
    include_credentials: bool,
) -> JsFetchDecision {
    if crate::http::Origin::parse(page_url).is_none() {
        return JsFetchDecision::DenyInvalidOrigin;
    }

    let trimmed_target = trim_ascii_bytes(target_url);
    if trimmed_target.is_empty() {
        return JsFetchDecision::DenyInvalidOrigin;
    }

    let mut resolved_buf = [0u8; crate::http::MAX_URL_BYTES];
    let effective_target = if (trimmed_target.len() >= 7
        && trimmed_target[..7].eq_ignore_ascii_case(b"http://"))
        || (trimmed_target.len() >= 8 && trimmed_target[..8].eq_ignore_ascii_case(b"https://"))
        || (trimmed_target.len() >= 9 && trimmed_target[..9].eq_ignore_ascii_case(b"gemini://"))
    {
        trimmed_target
    } else if has_explicit_scheme(trimmed_target) {
        return JsFetchDecision::DenyInvalidOrigin;
    } else {
        let Some(len) = crate::http::resolve_url(page_url, trimmed_target, &mut resolved_buf) else {
            return JsFetchDecision::DenyInvalidOrigin;
        };
        &resolved_buf[..len]
    };

    if crate::http::Origin::parse(effective_target).is_none() {
        return JsFetchDecision::DenyInvalidOrigin;
    }

    if let Some(policy) = csp {
        if !policy.allows_connect_url(page_url, effective_target) {
            return JsFetchDecision::DenyCspConnectSrc;
        }
    }

    if crate::http::is_same_origin(page_url, effective_target) {
        return JsFetchDecision::AllowSameOrigin;
    }

    match raw_response {
        None => JsFetchDecision::RequireCorsCheck,
        Some(resp) => {
            let report = crate::http::validate_cors_response(
                page_url,
                effective_target,
                resp,
                include_credentials,
            );
            if report.is_allowed() {
                JsFetchDecision::AllowCrossOrigin(report)
            } else {
                JsFetchDecision::DenyCors(report.outcome)
            }
        }
    }
}

/// Maximum variables tracked in the local script execution scope.
pub const MAX_VARS: usize = 64;
/// Maximum AST nodes allocated in preallocated arena per script.
pub const MAX_AST_NODES: usize = 256;
/// Maximum function or call arguments.
pub const MAX_ARGS: usize = 8;
/// Maximum string byte length for variables and literals.
pub const MAX_STR_LEN: usize = 64;
/// Maximum arrays allocated per script execution.
pub const MAX_ARRAYS: usize = 16;
/// Maximum elements per array.
pub const MAX_ARRAY_ELEMS: usize = 16;
/// Maximum functions declared in script scope.
pub const MAX_FUNCTIONS: usize = 16;
/// Default execution step budget before halting with StepBudgetExhausted.
pub const DEFAULT_STEP_BUDGET: usize = 2000;

/// Maximum event listeners registered through `addEventListener` in one run.
///
/// WHY bounded: the runtime is a fixed arena with no heap, so the listener
/// table is a fixed array. A page that registers more than this keeps the
/// first `MAX_LISTENERS` and the rest are refused with `CapacityExceeded`.
pub const MAX_LISTENERS: usize = 16;

/// Maximum event objects alive at once in one run.
///
/// WHY bounded: an event object is handed to a handler, and a handler may
/// dispatch another event. The runtime keeps the live events in a fixed
/// stack, and a page that nests deeper than this is refused with
/// `CapacityExceeded` rather than losing track of an event.
pub const MAX_EVENTS: usize = 4;

/// Maximum event names one event object carries.
pub const MAX_EVENT_NAME_LEN: usize = 16;

/// Maximum timers one script run may schedule.
///
/// WHY bounded: the timer table is a fixed arena with no heap, so a page
/// that schedules more than this is refused with `CapacityExceeded` rather
/// than losing a timer it was told was accepted.
pub const MAX_TIMERS: usize = 16;

/// The longest delay a timer may ask for.
///
/// WHY a bound: a page that asks for a timer years away would keep the
/// entry for years. The delay is cut to this bound, and the cut is reported
/// as the delay the timer was given.
pub const MAX_TIMER_DELAY_MS: u64 = 60_000;

/// One timer a page scheduled and the browser has not run yet.
///
/// WHY the function is named rather than numbered: the runtime's function
/// arena belongs to the run that scheduled the timer. A timer that outlives
/// its run is entered later through the page's own program, and the name is
/// how the page's program is asked for that function again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScheduledTimer {
    pub id: u16,
    pub function: [u8; 32],
    pub function_len: u8,
    pub delay_ms: u64,
}

/// One timer inside a run.
#[derive(Debug, Clone, Copy)]
struct JsTimer {
    id: u16,
    fn_id: u8,
    delay_ms: u64,
    name: [u8; 32],
    name_len: u8,
    cancelled: bool,
}

/// Maximum event listeners persisted across script runs for later user gestures.
pub const MAX_PERSISTED_LISTENERS: usize = 32;

/// Maximum retained script bytes for replaying persisted event listeners.
pub const MAX_PERSISTED_SCRIPT_BYTES: usize = 4096;

/// What one script run left behind.
///
/// WHY the timers are reported: a timer with a delay outlives the run that
/// scheduled it, so the caller has to learn which callbacks are waiting and
/// how long they asked to wait.
#[derive(Debug, Clone, Copy)]
pub struct ScriptRun {
    pub value: JsValue,
    pub mutated: bool,
    pub storage_mutated: bool,
    pub default_prevented: bool,
    pub timers: [ScheduledTimer; MAX_TIMERS],
    pub timer_count: usize,
}

/// One `addEventListener` registration persisted across script runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistedListener {
    pub node: NodeId,
    pub event: [u8; MAX_EVENT_NAME_LEN],
    pub event_len: u8,
    pub handler: [u8; 32],
    pub handler_len: u8,
    pub capture: bool,
}

impl PersistedListener {
    pub const EMPTY: Self = Self {
        node: NO_NODE,
        event: [0; MAX_EVENT_NAME_LEN],
        event_len: 0,
        handler: [0; 32],
        handler_len: 0,
        capture: false,
    };
}

/// Zero-heap, fixed-size store of DOM event listeners and top-level script
/// state retained across runs for later user gestures (`click`, `submit`,
/// `input`, `change`).
#[derive(Clone, Copy)]
pub struct PersistedListeners {
    entries: [PersistedListener; MAX_PERSISTED_LISTENERS],
    count: usize,
    script: [u8; MAX_PERSISTED_SCRIPT_BYTES],
    script_len: usize,
    vars: [JsVar; MAX_VARS],
    var_count: usize,
    anon_count: u16,
}

impl PersistedListeners {
    pub const fn new() -> Self {
        Self {
            entries: [PersistedListener::EMPTY; MAX_PERSISTED_LISTENERS],
            count: 0,
            script: [0; MAX_PERSISTED_SCRIPT_BYTES],
            script_len: 0,
            vars: [JsVar {
                name: [0; 32],
                name_len: 0,
                val: JsValue::Undefined,
            }; MAX_VARS],
            var_count: 0,
            anon_count: 0,
        }
    }

    pub fn clear(&mut self) {
        self.entries = [PersistedListener::EMPTY; MAX_PERSISTED_LISTENERS];
        self.count = 0;
        self.script_len = 0;
        self.var_count = 0;
        self.anon_count = 0;
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn has_listener(&self, dom: &Dom, target: NodeId, event: &[u8]) -> bool {
        if self.count == 0 || self.script_len == 0 || (target as usize) >= dom.node_count() {
            return false;
        }
        let limit = dom.node_count();
        let root = dom.root();
        let mut cur = Some(target);
        let mut guard = 0usize;
        while let Some(nid) = cur {
            for i in 0..self.count {
                let entry = &self.entries[i];
                let elen = entry.event_len as usize;
                if entry.node == nid && elen == event.len() && &entry.event[..elen] == event {
                    return true;
                }
            }
            if nid == root || guard >= limit {
                break;
            }
            guard += 1;
            cur = dom.parent(nid);
        }
        false
    }

    fn sync_vars_from_runtime(&mut self, runtime: &JsRuntime<'_>) {
        self.var_count = 0;
        for i in 0..runtime.var_count {
            let v = runtime.vars[i];
            if matches!(
                v.val,
                JsValue::Function(_) | JsValue::Array(_) | JsValue::Event(_)
            ) {
                continue;
            }
            if self.var_count < MAX_VARS {
                self.vars[self.var_count] = v;
                self.var_count += 1;
            }
        }
    }

    fn capture_from_runtime(
        &mut self,
        runtime: &JsRuntime<'_>,
        script: &[u8],
        anon_count: u16,
    ) -> Result<(), JsError> {
        self.sync_vars_from_runtime(runtime);
        if runtime.listener_count == 0 {
            return Ok(());
        }
        let sep = usize::from(self.script_len > 0);
        if sep + script.len() > MAX_PERSISTED_SCRIPT_BYTES.saturating_sub(self.script_len) {
            return Err(JsError::CapacityExceeded);
        }
        if sep > 0 {
            self.script[self.script_len] = b'\n';
            self.script_len += 1;
        }
        self.script[self.script_len..self.script_len + script.len()].copy_from_slice(script);
        self.script_len += script.len();
        self.anon_count = anon_count;

        for i in 0..runtime.listener_count {
            let listener = runtime.listeners[i];
            let fn_idx = listener.fn_id as usize;
            if fn_idx >= runtime.function_count {
                continue;
            }
            let fndef = runtime.functions[fn_idx];
            if fndef.name_len == 0 {
                continue;
            }
            let mut exists = false;
            for k in 0..self.count {
                let e = &self.entries[k];
                if e.node == listener.node
                    && e.event_len == listener.event_len
                    && &e.event[..e.event_len as usize]
                        == &listener.event[..listener.event_len as usize]
                    && e.handler_len == fndef.name_len
                    && &e.handler[..e.handler_len as usize]
                        == &fndef.name[..fndef.name_len as usize]
                    && e.capture == listener.capture
                {
                    exists = true;
                    break;
                }
            }
            if exists {
                continue;
            }
            if self.count >= MAX_PERSISTED_LISTENERS {
                return Err(JsError::CapacityExceeded);
            }
            self.entries[self.count] = PersistedListener {
                node: listener.node,
                event: listener.event,
                event_len: listener.event_len,
                handler: fndef.name,
                handler_len: fndef.name_len,
                capture: listener.capture,
            };
            self.count += 1;
        }
        Ok(())
    }
}

impl Default for PersistedListeners {
    fn default() -> Self {
        Self::new()
    }
}

/// Outcome of dispatching a persisted event listener against the DOM and storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PersistedDispatchResult {
    pub fired: usize,
    pub mutated: bool,
    pub storage_mutated: bool,
    pub default_prevented: bool,
}

/// Bounded JavaScript value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsValue {
    Undefined,
    Null,
    Boolean(bool),
    Number(i64),
    NaN,
    String([u8; MAX_STR_LEN], u8),
    Element(NodeId),
    ClassList(NodeId),
    Array(u8),
    Function(u8),
    /// The event object handed to a listener.
    ///
    /// WHY an index and not a pointer: the runtime is a fixed arena, so an
    /// event is a slot in the event stack and the value names the slot.
    Event(u8),
    /// The page's own storage: zero for the origin's lasting storage, one
    /// for the tab's session storage.
    Storage(u8),
    Math,
    Json,
}

impl JsValue {
    pub const fn string_from_slice(bytes: &[u8]) -> Self {
        let mut buf = [0u8; MAX_STR_LEN];
        let mut len = 0usize;
        while len < bytes.len() && len < MAX_STR_LEN {
            buf[len] = bytes[len];
            len += 1;
        }
        JsValue::String(buf, len as u8)
    }

    pub fn as_str<'a>(&'a self) -> &'a str {
        match self {
            JsValue::String(buf, len) => core::str::from_utf8(&buf[..*len as usize]).unwrap_or(""),
            JsValue::Boolean(true) => "true",
            JsValue::Boolean(false) => "false",
            JsValue::Null => "null",
            JsValue::Undefined => "undefined",
            JsValue::Array(_) => "[array]",
            JsValue::ClassList(_) => "[DOMTokenList]",
            JsValue::Function(_) => "[function]",
            JsValue::Event(_) => "[event]",
            JsValue::NaN => "NaN",
            JsValue::Math => "[object Math]",
            JsValue::Json => "[object JSON]",
            _ => "",
        }
    }

    pub fn to_bool(&self) -> bool {
        match self {
            JsValue::Undefined | JsValue::Null | JsValue::NaN => false,
            JsValue::Boolean(b) => *b,
            JsValue::Number(n) => *n != 0,
            JsValue::String(_, len) => *len > 0,
            JsValue::Element(_)
            | JsValue::ClassList(_)
            | JsValue::Array(_)
            | JsValue::Function(_)
            | JsValue::Event(_)
            | JsValue::Storage(_)
            | JsValue::Math
            | JsValue::Json => true,
        }
    }

    pub fn to_number(&self) -> i64 {
        match self {
            JsValue::Undefined | JsValue::Null | JsValue::NaN => 0,
            JsValue::Boolean(b) => {
                if *b {
                    1
                } else {
                    0
                }
            }
            JsValue::Number(n) => *n,
            JsValue::String(buf, len) => {
                let s = core::str::from_utf8(&buf[..*len as usize]).unwrap_or("");
                parse_i64(s.trim()).unwrap_or(0)
            }
            JsValue::Element(_)
            | JsValue::ClassList(_)
            | JsValue::Array(_)
            | JsValue::Function(_)
            | JsValue::Event(_)
            | JsValue::Storage(_)
            | JsValue::Math
            | JsValue::Json => 0,
        }
    }
}

/// Truthful execution and parsing errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsError {
    /// Step budget exhausted (infinite loop / runaway execution prevention).
    StepBudgetExhausted,
    /// Language feature or syntax not supported by the bounded engine.
    UnsupportedSyntax(&'static str),
    /// Tokenizer encountered unexpected byte or premature EOF.
    UnexpectedToken,
    /// Variable not declared in scope.
    ReferenceError,
    /// Type mismatch or invalid operation.
    TypeError,
    /// Static AST or environment capacity exceeded.
    CapacityExceeded,
    /// Network or origin security policy (CORS / CSP / same-origin) refused the call.
    SecurityError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Eof,
    Let,
    Var,
    Const,
    If,
    Else,
    While,
    For,
    Break,
    Continue,
    Return,
    True,
    False,
    Null,
    Undefined,
    Ident,
    Number(i64),
    String,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    PercentEq,
    PlusPlus,
    MinusMinus,
    Eq,
    EqEq,
    NotEq,
    StrictEq,
    StrictNotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    Bang,
    AmpAmp,
    PipePipe,
    Dot,
    Comma,
    Semi,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Function,
}

#[derive(Debug, Clone, Copy)]
pub struct Token<'a> {
    pub kind: TokenKind,
    pub slice: &'a [u8],
}

pub struct Lexer<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> Lexer<'a> {
    pub fn new(src: &'a [u8]) -> Self {
        Self { src, pos: 0 }
    }

    fn skip_whitespace(&mut self) -> Result<(), JsError> {
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
                self.pos += 1;
            } else if b == b'/' && self.pos + 1 < self.src.len() && self.src[self.pos + 1] == b'/' {
                // Line comment
                self.pos += 2;
                while self.pos < self.src.len() && self.src[self.pos] != b'\n' {
                    self.pos += 1;
                }
            } else if self.src[self.pos..].starts_with(b"/*") {
                self.pos += 2;
                while self.pos + 1 < self.src.len() && !self.src[self.pos..].starts_with(b"*/") {
                    self.pos += 1;
                }
                if !self.src[self.pos..].starts_with(b"*/") { return Err(JsError::UnexpectedToken); }
                self.pos += 2;
            } else {
                break;
            }
        }
        Ok(())
    }

    pub fn next_token(&mut self) -> Result<Token<'a>, JsError> {
        self.skip_whitespace()?;
        if self.pos >= self.src.len() {
            return Ok(Token {
                kind: TokenKind::Eof,
                slice: &[],
            });
        }

        let start = self.pos;
        let b = self.src[self.pos];

        // Delimiters & Single-char operators
        match b {
            b';' => {
                self.pos += 1;
                return Ok(Token {
                    kind: TokenKind::Semi,
                    slice: &self.src[start..self.pos],
                });
            }
            b',' => {
                self.pos += 1;
                return Ok(Token {
                    kind: TokenKind::Comma,
                    slice: &self.src[start..self.pos],
                });
            }
            b'.' => {
                self.pos += 1;
                return Ok(Token {
                    kind: TokenKind::Dot,
                    slice: &self.src[start..self.pos],
                });
            }
            b'(' => {
                self.pos += 1;
                return Ok(Token {
                    kind: TokenKind::LParen,
                    slice: &self.src[start..self.pos],
                });
            }
            b')' => {
                self.pos += 1;
                return Ok(Token {
                    kind: TokenKind::RParen,
                    slice: &self.src[start..self.pos],
                });
            }
            b'{' => {
                self.pos += 1;
                return Ok(Token {
                    kind: TokenKind::LBrace,
                    slice: &self.src[start..self.pos],
                });
            }
            b'}' => {
                self.pos += 1;
                return Ok(Token {
                    kind: TokenKind::RBrace,
                    slice: &self.src[start..self.pos],
                });
            }
            b'[' => {
                self.pos += 1;
                return Ok(Token {
                    kind: TokenKind::LBracket,
                    slice: &self.src[start..self.pos],
                });
            }
            b']' => {
                self.pos += 1;
                return Ok(Token {
                    kind: TokenKind::RBracket,
                    slice: &self.src[start..self.pos],
                });
            }
            b'+' => {
                self.pos += 1;
                // Maximal munch: `++` and `+=` lex before a bare `+`.
                let kind = if self.src.get(self.pos) == Some(&b'+') {
                    self.pos += 1;
                    TokenKind::PlusPlus
                } else if self.src.get(self.pos) == Some(&b'=') {
                    self.pos += 1;
                    TokenKind::PlusEq
                } else {
                    TokenKind::Plus
                };
                return Ok(Token {
                    kind,
                    slice: &self.src[start..self.pos],
                });
            }
            b'-' => {
                self.pos += 1;
                // Maximal munch: `--` and `-=` lex before a bare `-`.
                let kind = if self.src.get(self.pos) == Some(&b'-') {
                    self.pos += 1;
                    TokenKind::MinusMinus
                } else if self.src.get(self.pos) == Some(&b'=') {
                    self.pos += 1;
                    TokenKind::MinusEq
                } else {
                    TokenKind::Minus
                };
                return Ok(Token {
                    kind,
                    slice: &self.src[start..self.pos],
                });
            }
            b'*' => {
                self.pos += 1;
                let kind = if self.src.get(self.pos) == Some(&b'=') {
                    self.pos += 1;
                    TokenKind::StarEq
                } else {
                    TokenKind::Star
                };
                return Ok(Token {
                    kind,
                    slice: &self.src[start..self.pos],
                });
            }
            b'/' => {
                self.pos += 1;
                // Comments were already consumed by `skip_whitespace`, so a
                // `/` here is always the division or compound-assign operator.
                let kind = if self.src.get(self.pos) == Some(&b'=') {
                    self.pos += 1;
                    TokenKind::SlashEq
                } else {
                    TokenKind::Slash
                };
                return Ok(Token {
                    kind,
                    slice: &self.src[start..self.pos],
                });
            }
            b'%' => {
                self.pos += 1;
                let kind = if self.src.get(self.pos) == Some(&b'=') {
                    self.pos += 1;
                    TokenKind::PercentEq
                } else {
                    TokenKind::Percent
                };
                return Ok(Token {
                    kind,
                    slice: &self.src[start..self.pos],
                });
            }
            b'!' => {
                if self.pos + 1 < self.src.len() && self.src[self.pos + 1] == b'=' {
                    self.pos += 2;
                    let kind = if self.src.get(self.pos) == Some(&b'=') {
                        self.pos += 1;
                        TokenKind::StrictNotEq
                    } else { TokenKind::NotEq };
                    return Ok(Token {
                        kind,
                        slice: &self.src[start..self.pos],
                    });
                }
                self.pos += 1;
                return Ok(Token {
                    kind: TokenKind::Bang,
                    slice: &self.src[start..self.pos],
                });
            }
            b'=' => {
                if self.pos + 1 < self.src.len() && self.src[self.pos + 1] == b'=' {
                    self.pos += 2;
                    let kind = if self.src.get(self.pos) == Some(&b'=') {
                        self.pos += 1;
                        TokenKind::StrictEq
                    } else { TokenKind::EqEq };
                    return Ok(Token {
                        kind,
                        slice: &self.src[start..self.pos],
                    });
                }
                self.pos += 1;
                return Ok(Token {
                    kind: TokenKind::Eq,
                    slice: &self.src[start..self.pos],
                });
            }
            b'<' => {
                if self.pos + 1 < self.src.len() && self.src[self.pos + 1] == b'=' {
                    self.pos += 2;
                    return Ok(Token {
                        kind: TokenKind::LtEq,
                        slice: &self.src[start..self.pos],
                    });
                }
                self.pos += 1;
                return Ok(Token {
                    kind: TokenKind::Lt,
                    slice: &self.src[start..self.pos],
                });
            }
            b'>' => {
                if self.pos + 1 < self.src.len() && self.src[self.pos + 1] == b'=' {
                    self.pos += 2;
                    return Ok(Token {
                        kind: TokenKind::GtEq,
                        slice: &self.src[start..self.pos],
                    });
                }
                self.pos += 1;
                return Ok(Token {
                    kind: TokenKind::Gt,
                    slice: &self.src[start..self.pos],
                });
            }
            b'&' => {
                if self.pos + 1 < self.src.len() && self.src[self.pos + 1] == b'&' {
                    self.pos += 2;
                    return Ok(Token {
                        kind: TokenKind::AmpAmp,
                        slice: &self.src[start..self.pos],
                    });
                }
                return Err(JsError::UnsupportedSyntax("bitwise & operator"));
            }
            b'|' => {
                if self.pos + 1 < self.src.len() && self.src[self.pos + 1] == b'|' {
                    self.pos += 2;
                    return Ok(Token {
                        kind: TokenKind::PipePipe,
                        slice: &self.src[start..self.pos],
                    });
                }
                return Err(JsError::UnsupportedSyntax("bitwise | operator"));
            }
            b'\'' | b'"' => {
                let quote = b;
                self.pos += 1;
                let str_start = self.pos;
                while self.pos < self.src.len() && self.src[self.pos] != quote {
                    match self.src[self.pos] {
                        b'\\' => {
                            self.pos += 1;
                            if self.pos >= self.src.len() { return Err(JsError::UnexpectedToken); }
                            if self.src[self.pos] == b'\r' && self.src.get(self.pos + 1) == Some(&b'\n') {
                                self.pos += 1;
                            }
                        }
                        b'\r' | b'\n' => return Err(JsError::UnexpectedToken),
                        _ => {}
                    }
                    self.pos += 1;
                }
                if self.pos >= self.src.len() {
                    return Err(JsError::UnexpectedToken);
                }
                let str_slice = &self.src[str_start..self.pos];
                self.pos += 1; // skip closing quote
                return Ok(Token {
                    kind: TokenKind::String,
                    slice: str_slice,
                });
            }
            _ => {}
        }

        // Numbers
        if b.is_ascii_digit() {
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            let num_slice = &self.src[start..self.pos];
            let num_str = core::str::from_utf8(num_slice).map_err(|_| JsError::UnexpectedToken)?;
            let n = parse_i64(num_str).ok_or(JsError::UnexpectedToken)?;
            return Ok(Token {
                kind: TokenKind::Number(n),
                slice: num_slice,
            });
        }

        // Identifiers & Keywords
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            while self.pos < self.src.len() {
                let c = self.src[self.pos];
                if c.is_ascii_alphanumeric() || c == b'_' || c == b'$' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            let slice = &self.src[start..self.pos];
            if slice.len() > 32 { return Err(JsError::CapacityExceeded); }
            let kind = match slice {
                b"let" => TokenKind::Let,
                b"var" => TokenKind::Var,
                b"const" => TokenKind::Const,
                b"if" => TokenKind::If,
                b"else" => TokenKind::Else,
                b"while" => TokenKind::While,
                b"for" => TokenKind::For,
                b"break" => TokenKind::Break,
                b"continue" => TokenKind::Continue,
                b"return" => TokenKind::Return,
                b"function" => TokenKind::Function,
                b"true" => TokenKind::True,
                b"false" => TokenKind::False,
                b"null" => TokenKind::Null,
                b"undefined" => TokenKind::Undefined,
                b"async" | b"await" | b"class" | b"import" | b"export" | b"throw" | b"try"
                | b"catch" => {
                    return Err(JsError::UnsupportedSyntax("advanced ES6 syntax"));
                }
                _ => TokenKind::Ident,
            };
            return Ok(Token { kind, slice });
        }

        Err(JsError::UnexpectedToken)
    }
}

fn decode_js_string(src: &[u8]) -> Result<JsValue, JsError> {
    fn hex(src: &[u8], at: &mut usize, count: usize) -> Result<u32, JsError> {
        let mut value = 0u32;
        for _ in 0..count {
            let b = *src.get(*at).ok_or(JsError::UnexpectedToken)?;
            *at += 1;
            let digit = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => return Err(JsError::UnexpectedToken),
            };
            value = value * 16 + digit as u32;
        }
        Ok(value)
    }
    let mut out = [0u8; MAX_STR_LEN];
    let (mut at, mut len) = (0usize, 0usize);
    while at < src.len() {
        let b = src[at];
        at += 1;
        let mut encoded = [0u8; 4];
        let bytes: &[u8] = if b != b'\\' {
            encoded[0] = b;
            &encoded[..1]
        } else {
            let escape = *src.get(at).ok_or(JsError::UnexpectedToken)?;
            at += 1;
            let scalar = match escape {
                b'n' => 10, b'r' => 13, b't' => 9, b'b' => 8, b'f' => 12, b'v' => 11,
                b'0' if !src.get(at).is_some_and(u8::is_ascii_digit) => 0,
                b'x' => hex(src, &mut at, 2)?,
                b'u' => {
                    let first = hex(src, &mut at, 4)?;
                    if (0xd800..=0xdbff).contains(&first) {
                        if !src[at..].starts_with(b"\\u") { return Err(JsError::UnsupportedSyntax("unpaired surrogate")); }
                        at += 2;
                        let second = hex(src, &mut at, 4)?;
                        if !(0xdc00..=0xdfff).contains(&second) { return Err(JsError::UnexpectedToken); }
                        0x10000 + ((first - 0xd800) << 10) + second - 0xdc00
                    } else { first }
                }
                b'\r' => { if src.get(at) == Some(&b'\n') { at += 1; } continue; }
                b'\n' => continue,
                b'0'..=b'9' => return Err(JsError::UnsupportedSyntax("legacy numeric escape")),
                b if b.is_ascii() => b as u32,
                _ => return Err(JsError::UnsupportedSyntax("non-ASCII identity escape")),
            };
            let ch = char::from_u32(scalar).ok_or(JsError::UnsupportedSyntax("unpaired surrogate"))?;
            ch.encode_utf8(&mut encoded).as_bytes()
        };
        let end = len.checked_add(bytes.len()).ok_or(JsError::CapacityExceeded)?;
        if end > out.len() { return Err(JsError::CapacityExceeded); }
        out[len..end].copy_from_slice(bytes);
        len = end;
    }
    core::str::from_utf8(&out[..len]).map_err(|_| JsError::UnexpectedToken)?;
    Ok(JsValue::String(out, len as u8))
}

fn parse_i64(s: &str) -> Option<i64> {
    let mut val = 0i64;
    let mut sign = 1i64;
    let bytes = s.as_bytes();
    let mut i = 0;
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] == b'-' {
        sign = -1;
        i += 1;
    } else if bytes[0] == b'+' {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as i64)?;
        i += 1;
    }
    Some(val * sign)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    EqEq,
    NotEq,
    StrictEq,
    StrictNotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    And,
    Or,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnOp {
    Neg,
    Not,
}

/// `++` / `--`. The operand must be a storage location (a variable or an
/// element property); anything else is a runtime `TypeError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateOp {
    Increment,
    Decrement,
}

#[derive(Debug, Clone, Copy)]
pub enum ExprKind {
    Literal(JsValue),
    Ident([u8; 32], u8),
    Binary {
        op: BinOp,
        left: usize,
        right: usize,
    },
    Unary {
        op: UnOp,
        expr: usize,
    },
    Update {
        target: usize,
        op: UpdateOp,
        /// `true` for prefix (`++i`), `false` for postfix (`i++`).
        prefix: bool,
    },
    Call {
        callee: usize,
        args_start: usize,
        args_count: u8,
    },
    Member {
        object: usize,
        prop: [u8; 32],
        prop_len: u8,
    },
    Index {
        object: usize,
        index: usize,
    },
    Array {
        elements_start: usize,
        elements_count: u8,
    },
    FunctionExpr {
        name: [u8; 32],
        name_len: u8,
        params_start: usize,
        params_count: u8,
        body: usize,
    },
}

#[derive(Debug, Clone, Copy)]
pub enum StmtKind {
    VarDecl {
        name: [u8; 32],
        name_len: u8,
        init: Option<usize>,
    },
    Assign {
        target: usize,
        value: usize,
    },
    If {
        cond: usize,
        then_stmt: usize,
        else_stmt: Option<usize>,
    },
    While {
        cond: usize,
        body: usize,
    },
    /// `for (init; cond; update) body`. `init` and `update` hold statement
    /// ids (a declaration, an assignment, or a bare expression); `cond` holds
    /// an expression id. Every clause is optional (`for (;;)`).
    For {
        init: Option<usize>,
        cond: Option<usize>,
        update: Option<usize>,
        body: usize,
    },
    Break,
    Continue,
    /// `target op= value` for the arithmetic compound-assign operators
    /// (`+=`, `-=`, `*=`, `/=`, `%=`). Same writable targets as `Assign`.
    CompoundAssign {
        target: usize,
        op: BinOp,
        value: usize,
    },
    Expr(usize),
    Block {
        stmts_start: usize,
        stmts_count: usize,
    },
    Return(Option<usize>),
    FunctionDecl {
        name: [u8; 32],
        name_len: u8,
        params_start: usize,
        params_count: u8,
        body: usize,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct AstNode {
    pub expr: Option<ExprKind>,
    pub stmt: Option<StmtKind>,
}

impl AstNode {
    pub const EMPTY: Self = Self {
        expr: None,
        stmt: None,
    };
}

pub struct Parser<'a> {
    lexer: Lexer<'a>,
    curr: Token<'a>,
    nodes: [AstNode; MAX_AST_NODES],
    node_count: usize,
    args_pool: [usize; 64],
    args_count: usize,
    stmts_pool: [usize; 128],
    stmts_count: usize,
    params_pool: [[u8; 32]; 32],
    params_lens: [u8; 32],
    params_count: usize,
    depth: usize,
    anon_count: u16,
    /// How many `for`/`while` bodies the parser is currently inside.
    ///
    /// WHY it is tracked here and not at runtime: ECMAScript makes
    /// `break`/`continue` outside a loop a *syntax* error, so a script that
    /// contains one is rejected before a single step of it runs.
    loop_depth: usize,
}

/// Nesting limit for expression parsing. Each paren/bracket level recurses
/// through `parse_expr`, so nesting depth is bounded well before the fixed
/// node pool could drive the stack past its budget.
const MAX_PARSE_DEPTH: usize = 128;

fn append_js_str(val: &JsValue, out: &mut [u8; MAX_STR_LEN], start: usize) -> usize {
    if start >= out.len() {
        return out.len();
    }
    if let JsValue::Number(n) = val {
        let mut digits = [0u8; 24];
        let mut dlen = 0usize;
        let neg = *n < 0;
        let mut mag = n.unsigned_abs();
        if mag == 0 {
            digits[0] = b'0';
            dlen = 1;
        } else {
            while mag > 0 {
                digits[dlen] = b'0' + (mag % 10) as u8;
                dlen += 1;
                mag /= 10;
            }
        }
        let mut pos = start;
        if neg && pos < out.len() {
            out[pos] = b'-';
            pos += 1;
        }
        while dlen > 0 && pos < out.len() {
            dlen -= 1;
            out[pos] = digits[dlen];
            pos += 1;
        }
        return pos;
    }
    let bytes = val.as_str().as_bytes();
    let take = bytes.len().min(out.len() - start);
    out[start..start + take].copy_from_slice(&bytes[..take]);
    start + take
}

fn format_anon_fn_name(id: u16, out: &mut [u8; 32]) -> u8 {
    let prefix = b"__anon_";
    out[..prefix.len()].copy_from_slice(prefix);
    let mut digits = [0u8; 6];
    let mut dlen = 0usize;
    let mut n = id;
    if n == 0 {
        digits[0] = b'0';
        dlen = 1;
    } else {
        while n > 0 {
            digits[dlen] = b'0' + (n % 10) as u8;
            dlen += 1;
            n /= 10;
        }
    }
    let mut pos = prefix.len();
    while dlen > 0 {
        dlen -= 1;
        out[pos] = digits[dlen];
        pos += 1;
    }
    pos as u8
}

impl<'a> Parser<'a> {
    pub fn new(lexer: Lexer<'a>) -> Result<Self, JsError> {
        Self::new_with_anon_offset(lexer, 0)
    }

    fn new_with_anon_offset(mut lexer: Lexer<'a>, anon_offset: u16) -> Result<Self, JsError> {
        let curr = lexer.next_token()?;
        Ok(Self {
            lexer,
            curr,
            nodes: [AstNode::EMPTY; MAX_AST_NODES],
            node_count: 0,
            args_pool: [0; 64],
            args_count: 0,
            stmts_pool: [0; 128],
            stmts_count: 0,
            params_pool: [[0; 32]; 32],
            params_lens: [0; 32],
            params_count: 0,
            depth: 0,
            anon_count: anon_offset,
            loop_depth: 0,
        })
    }

    fn parse_function_params_and_body(&mut self) -> Result<(usize, u8, usize), JsError> {
        if self.curr.kind != TokenKind::LParen {
            return Err(JsError::UnexpectedToken);
        }
        self.advance()?;
        let params_start = self.params_count;
        let mut pcount = 0u8;
        while self.curr.kind != TokenKind::RParen && self.curr.kind != TokenKind::Eof {
            let ptok = self.advance()?;
            if ptok.kind != TokenKind::Ident {
                return Err(JsError::UnexpectedToken);
            }
            if self.params_count >= self.params_pool.len() {
                return Err(JsError::CapacityExceeded);
            }
            let mut pname = [0u8; 32];
            let plen = ptok.slice.len().min(32);
            pname[..plen].copy_from_slice(&ptok.slice[..plen]);
            self.params_pool[self.params_count] = pname;
            self.params_lens[self.params_count] = plen as u8;
            self.params_count += 1;
            pcount += 1;
            if self.curr.kind == TokenKind::Comma {
                self.advance()?;
            } else {
                break;
            }
        }
        if self.curr.kind != TokenKind::RParen {
            return Err(JsError::UnexpectedToken);
        }
        self.advance()?;
        if self.curr.kind != TokenKind::LBrace {
            return Err(JsError::UnexpectedToken);
        }
        // A function body is a fresh loop context: `break`/`continue` inside
        // it must name a loop *in that function*, exactly as ECMAScript
        // requires.
        let saved_loop_depth = self.loop_depth;
        self.loop_depth = 0;
        let body = self.parse_stmt();
        self.loop_depth = saved_loop_depth;
        let body = body?;
        Ok((params_start, pcount, body))
    }

    fn advance(&mut self) -> Result<Token<'a>, JsError> {
        let prev = self.curr;
        self.curr = self.lexer.next_token()?;
        Ok(prev)
    }

    fn alloc_expr(&mut self, expr: ExprKind) -> Result<usize, JsError> {
        if self.node_count >= MAX_AST_NODES {
            return Err(JsError::CapacityExceeded);
        }
        let id = self.node_count;
        self.nodes[id] = AstNode {
            expr: Some(expr),
            stmt: None,
        };
        self.node_count += 1;
        Ok(id)
    }

    fn alloc_stmt(&mut self, stmt: StmtKind) -> Result<usize, JsError> {
        if self.node_count >= MAX_AST_NODES {
            return Err(JsError::CapacityExceeded);
        }
        let id = self.node_count;
        self.nodes[id] = AstNode {
            expr: None,
            stmt: Some(stmt),
        };
        self.node_count += 1;
        Ok(id)
    }

    pub fn parse_program(&mut self) -> Result<usize, JsError> {
        let mut local = [0usize; 64];
        let mut lcount = 0;
        while self.curr.kind != TokenKind::Eof {
            let stmt = self.parse_stmt()?;
            if lcount >= local.len() {
                return Err(JsError::CapacityExceeded);
            }
            local[lcount] = stmt;
            lcount += 1;
        }
        let start = self.stmts_count;
        if self.stmts_count + lcount > self.stmts_pool.len() {
            return Err(JsError::CapacityExceeded);
        }
        self.stmts_pool[start..start + lcount].copy_from_slice(&local[..lcount]);
        self.stmts_count += lcount;
        self.alloc_stmt(StmtKind::Block {
            stmts_start: start,
            stmts_count: lcount,
        })
    }

    fn parse_stmt(&mut self) -> Result<usize, JsError> {
        self.enter_nested()?;
        let result = self.parse_stmt_inner();
        self.depth -= 1;
        result
    }

    /// Parses `let|var|const name (= expr)?` without consuming a trailing
    /// `;`. Shared by the standalone declaration statement (which consumes
    /// the optional `;` itself) and the `for` header (whose `;` belongs to
    /// the header).
    fn parse_simple_var_decl(&mut self) -> Result<usize, JsError> {
        self.advance()?;
        let tok = self.advance()?;
        if tok.kind != TokenKind::Ident {
            return Err(JsError::UnexpectedToken);
        }
        let mut name = [0u8; 32];
        let nlen = tok.slice.len().min(32);
        name[..nlen].copy_from_slice(&tok.slice[..nlen]);

        let init = if self.curr.kind == TokenKind::Eq {
            self.advance()?;
            Some(self.parse_expr()?)
        } else {
            None
        };

        self.alloc_stmt(StmtKind::VarDecl {
            name,
            name_len: nlen as u8,
            init,
        })
    }

    /// Parses an expression, an assignment (`x = e`), or a compound
    /// assignment (`x += e` and friends) into a statement id, without
    /// consuming a trailing `;` or `)`.
    ///
    /// Shared by the expression-statement branch and the `for` header's
    /// init/update clauses, where a real assignment expression
    /// (`for (; i < n; i = i + 2)`) is legal ECMAScript.
    fn parse_expr_or_assign_stmt(&mut self) -> Result<usize, JsError> {
        let expr = self.parse_expr()?;
        let compound_op = match self.curr.kind {
            TokenKind::PlusEq => Some(BinOp::Add),
            TokenKind::MinusEq => Some(BinOp::Sub),
            TokenKind::StarEq => Some(BinOp::Mul),
            TokenKind::SlashEq => Some(BinOp::Div),
            TokenKind::PercentEq => Some(BinOp::Mod),
            _ => None,
        };
        if let Some(op) = compound_op {
            self.advance()?;
            let val = self.parse_expr()?;
            return self.alloc_stmt(StmtKind::CompoundAssign { target: expr, op, value: val });
        }
        if self.curr.kind == TokenKind::Eq {
            self.advance()?;
            let val = self.parse_expr()?;
            return self.alloc_stmt(StmtKind::Assign {
                target: expr,
                value: val,
            });
        }
        self.alloc_stmt(StmtKind::Expr(expr))
    }

    fn parse_stmt_inner(&mut self) -> Result<usize, JsError> {
        match self.curr.kind {
            TokenKind::Let | TokenKind::Var | TokenKind::Const => {
                let stmt = self.parse_simple_var_decl()?;
                if self.curr.kind == TokenKind::Semi {
                    self.advance()?;
                }
                Ok(stmt)
            }
            TokenKind::If => {
                self.advance()?;
                if self.curr.kind != TokenKind::LParen {
                    return Err(JsError::UnexpectedToken);
                }
                self.advance()?;
                let cond = self.parse_expr()?;
                if self.curr.kind != TokenKind::RParen {
                    return Err(JsError::UnexpectedToken);
                }
                self.advance()?;
                let then_stmt = self.parse_stmt()?;
                let else_stmt = if self.curr.kind == TokenKind::Else {
                    self.advance()?;
                    Some(self.parse_stmt()?)
                } else {
                    None
                };
                self.alloc_stmt(StmtKind::If {
                    cond,
                    then_stmt,
                    else_stmt,
                })
            }
            TokenKind::While => {
                self.advance()?;
                if self.curr.kind != TokenKind::LParen {
                    return Err(JsError::UnexpectedToken);
                }
                self.advance()?;
                let cond = self.parse_expr()?;
                if self.curr.kind != TokenKind::RParen {
                    return Err(JsError::UnexpectedToken);
                }
                self.advance()?;
                self.loop_depth += 1;
                let body = self.parse_stmt();
                self.loop_depth -= 1;
                let body = body?;
                self.alloc_stmt(StmtKind::While { cond, body })
            }
            TokenKind::For => {
                self.advance()?;
                if self.curr.kind != TokenKind::LParen {
                    return Err(JsError::UnexpectedToken);
                }
                self.advance()?;
                // init: empty, a declaration, or an assignment / expression.
                let init = if self.curr.kind == TokenKind::Semi {
                    None
                } else if matches!(
                    self.curr.kind,
                    TokenKind::Let | TokenKind::Var | TokenKind::Const
                ) {
                    Some(self.parse_simple_var_decl()?)
                } else {
                    Some(self.parse_expr_or_assign_stmt()?)
                };
                if self.curr.kind != TokenKind::Semi {
                    return Err(JsError::UnexpectedToken);
                }
                self.advance()?;
                // cond: empty means "always".
                let cond = if self.curr.kind == TokenKind::Semi {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                if self.curr.kind != TokenKind::Semi {
                    return Err(JsError::UnexpectedToken);
                }
                self.advance()?;
                // update: an assignment or expression; `i++` and `i += 2`
                // land here as statements.
                let update = if self.curr.kind == TokenKind::RParen {
                    None
                } else {
                    Some(self.parse_expr_or_assign_stmt()?)
                };
                if self.curr.kind != TokenKind::RParen {
                    return Err(JsError::UnexpectedToken);
                }
                self.advance()?;
                self.loop_depth += 1;
                let body = self.parse_stmt();
                self.loop_depth -= 1;
                let body = body?;
                self.alloc_stmt(StmtKind::For {
                    init,
                    cond,
                    update,
                    body,
                })
            }
            TokenKind::Break => {
                self.advance()?;
                if self.loop_depth == 0 {
                    return Err(JsError::UnexpectedToken);
                }
                if self.curr.kind == TokenKind::Semi {
                    self.advance()?;
                }
                self.alloc_stmt(StmtKind::Break)
            }
            TokenKind::Continue => {
                self.advance()?;
                if self.loop_depth == 0 {
                    return Err(JsError::UnexpectedToken);
                }
                if self.curr.kind == TokenKind::Semi {
                    self.advance()?;
                }
                self.alloc_stmt(StmtKind::Continue)
            }
            TokenKind::LBrace => {
                self.advance()?;
                let mut local = [0usize; 32];
                let mut lcount = 0;
                while self.curr.kind != TokenKind::RBrace && self.curr.kind != TokenKind::Eof {
                    let s = self.parse_stmt()?;
                    if lcount >= local.len() {
                        return Err(JsError::CapacityExceeded);
                    }
                    local[lcount] = s;
                    lcount += 1;
                }
                if self.curr.kind != TokenKind::RBrace {
                    return Err(JsError::UnexpectedToken);
                }
                self.advance()?;
                let start = self.stmts_count;
                if self.stmts_count + lcount > self.stmts_pool.len() {
                    return Err(JsError::CapacityExceeded);
                }
                self.stmts_pool[start..start + lcount].copy_from_slice(&local[..lcount]);
                self.stmts_count += lcount;
                self.alloc_stmt(StmtKind::Block {
                    stmts_start: start,
                    stmts_count: lcount,
                })
            }
            TokenKind::Return => {
                self.advance()?;
                let val = if self.curr.kind != TokenKind::Semi
                    && self.curr.kind != TokenKind::RBrace
                    && self.curr.kind != TokenKind::Eof
                {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                if self.curr.kind == TokenKind::Semi {
                    self.advance()?;
                }
                self.alloc_stmt(StmtKind::Return(val))
            }
            TokenKind::Function => {
                self.advance()?;
                let tok = self.advance()?;
                if tok.kind != TokenKind::Ident {
                    return Err(JsError::UnexpectedToken);
                }
                let mut name = [0u8; 32];
                let nlen = tok.slice.len().min(32);
                name[..nlen].copy_from_slice(&tok.slice[..nlen]);
                let (params_start, pcount, body) = self.parse_function_params_and_body()?;
                self.alloc_stmt(StmtKind::FunctionDecl {
                    name,
                    name_len: nlen as u8,
                    params_start,
                    params_count: pcount,
                    body,
                })
            }
            _ => {
                let stmt = self.parse_expr_or_assign_stmt()?;
                if self.curr.kind == TokenKind::Semi {
                    self.advance()?;
                }
                Ok(stmt)
            }
        }
    }

    fn parse_expr(&mut self) -> Result<usize, JsError> {
        self.enter_nested()?;
        let result = self.parse_logical_or();
        self.depth -= 1;
        result
    }

    fn parse_logical_or(&mut self) -> Result<usize, JsError> {
        let mut left = self.parse_logical_and()?;
        while self.curr.kind == TokenKind::PipePipe {
            self.advance()?;
            let right = self.parse_logical_and()?;
            left = self.alloc_expr(ExprKind::Binary {
                op: BinOp::Or,
                left,
                right,
            })?;
        }
        Ok(left)
    }

    fn parse_logical_and(&mut self) -> Result<usize, JsError> {
        let mut left = self.parse_equality()?;
        while self.curr.kind == TokenKind::AmpAmp {
            self.advance()?;
            let right = self.parse_equality()?;
            left = self.alloc_expr(ExprKind::Binary {
                op: BinOp::And,
                left,
                right,
            })?;
        }
        Ok(left)
    }

    fn parse_equality(&mut self) -> Result<usize, JsError> {
        let mut left = self.parse_relational()?;
        while matches!(self.curr.kind, TokenKind::EqEq | TokenKind::NotEq | TokenKind::StrictEq | TokenKind::StrictNotEq) {
            let op = match self.curr.kind {
                TokenKind::EqEq => BinOp::EqEq,
                TokenKind::NotEq => BinOp::NotEq,
                TokenKind::StrictEq => BinOp::StrictEq,
                _ => BinOp::StrictNotEq,
            };
            self.advance()?;
            let right = self.parse_relational()?;
            left = self.alloc_expr(ExprKind::Binary { op, left, right })?;
        }
        Ok(left)
    }

    fn parse_relational(&mut self) -> Result<usize, JsError> {
        let mut left = self.parse_additive()?;
        while matches!(
            self.curr.kind,
            TokenKind::Lt | TokenKind::LtEq | TokenKind::Gt | TokenKind::GtEq
        ) {
            let op = match self.curr.kind {
                TokenKind::Lt => BinOp::Lt,
                TokenKind::LtEq => BinOp::LtEq,
                TokenKind::Gt => BinOp::Gt,
                _ => BinOp::GtEq,
            };
            self.advance()?;
            let right = self.parse_additive()?;
            left = self.alloc_expr(ExprKind::Binary { op, left, right })?;
        }
        Ok(left)
    }

    fn parse_additive(&mut self) -> Result<usize, JsError> {
        let mut left = self.parse_multiplicative()?;
        while self.curr.kind == TokenKind::Plus || self.curr.kind == TokenKind::Minus {
            let op = if self.curr.kind == TokenKind::Plus {
                BinOp::Add
            } else {
                BinOp::Sub
            };
            self.advance()?;
            let right = self.parse_multiplicative()?;
            left = self.alloc_expr(ExprKind::Binary { op, left, right })?;
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> Result<usize, JsError> {
        let mut left = self.parse_unary()?;
        while matches!(
            self.curr.kind,
            TokenKind::Star | TokenKind::Slash | TokenKind::Percent
        ) {
            let op = match self.curr.kind {
                TokenKind::Star => BinOp::Mul,
                TokenKind::Slash => BinOp::Div,
                _ => BinOp::Mod,
            };
            self.advance()?;
            let right = self.parse_unary()?;
            left = self.alloc_expr(ExprKind::Binary { op, left, right })?;
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<usize, JsError> {
        if matches!(self.curr.kind, TokenKind::PlusPlus | TokenKind::MinusMinus) {
            self.enter_nested()?;
            let op = if self.curr.kind == TokenKind::PlusPlus {
                UpdateOp::Increment
            } else {
                UpdateOp::Decrement
            };
            self.advance()?;
            let target = self.parse_unary()?;
            self.depth -= 1;
            return self.alloc_expr(ExprKind::Update {
                target,
                op,
                prefix: true,
            });
        }
        if self.curr.kind == TokenKind::Bang {
            self.enter_nested()?;
            self.advance()?;
            let expr = self.parse_unary()?;
            self.depth -= 1;
            return self.alloc_expr(ExprKind::Unary {
                op: UnOp::Not,
                expr,
            });
        }
        if self.curr.kind == TokenKind::Minus {
            self.enter_nested()?;
            self.advance()?;
            let expr = self.parse_unary()?;
            self.depth -= 1;
            return self.alloc_expr(ExprKind::Unary {
                op: UnOp::Neg,
                expr,
            });
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<usize, JsError> {
        let mut expr = self.parse_primary()?;
        loop {
            if self.curr.kind == TokenKind::Dot {
                self.advance()?;
                let tok = self.advance()?;
                if tok.kind != TokenKind::Ident {
                    return Err(JsError::UnexpectedToken);
                }
                let mut prop = [0u8; 32];
                let plen = tok.slice.len().min(32);
                prop[..plen].copy_from_slice(&tok.slice[..plen]);
                expr = self.alloc_expr(ExprKind::Member {
                    object: expr,
                    prop,
                    prop_len: plen as u8,
                })?;
            } else if self.curr.kind == TokenKind::LParen {
                self.advance()?;
                let mut local_args = [0usize; MAX_ARGS];
                let mut count = 0usize;
                while self.curr.kind != TokenKind::RParen && self.curr.kind != TokenKind::Eof {
                    if count >= MAX_ARGS {
                        return Err(JsError::CapacityExceeded);
                    }
                    let arg = self.parse_expr()?;
                    local_args[count] = arg;
                    count += 1;
                    if self.curr.kind == TokenKind::Comma {
                        self.advance()?;
                    } else {
                        break;
                    }
                }
                if self.curr.kind != TokenKind::RParen {
                    return Err(JsError::UnexpectedToken);
                }
                self.advance()?;
                let args_start = self.args_count;
                if self.args_count + count > self.args_pool.len() {
                    return Err(JsError::CapacityExceeded);
                }
                self.args_pool[args_start..args_start + count].copy_from_slice(&local_args[..count]);
                self.args_count += count;
                expr = self.alloc_expr(ExprKind::Call {
                    callee: expr,
                    args_start,
                    args_count: count as u8,
                })?;
            } else if self.curr.kind == TokenKind::LBracket {
                self.advance()?;
                let index = self.parse_expr()?;
                if self.curr.kind != TokenKind::RBracket {
                    return Err(JsError::UnexpectedToken);
                }
                self.advance()?;
                expr = self.alloc_expr(ExprKind::Index {
                    object: expr,
                    index,
                })?;
            } else if matches!(self.curr.kind, TokenKind::PlusPlus | TokenKind::MinusMinus) {
                // Postfix update binds to the completed member/index chain,
                // matching ECMAScript's PostfixExpression.
                let op = if self.curr.kind == TokenKind::PlusPlus {
                    UpdateOp::Increment
                } else {
                    UpdateOp::Decrement
                };
                self.advance()?;
                expr = self.alloc_expr(ExprKind::Update {
                    target: expr,
                    op,
                    prefix: false,
                })?;
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<usize, JsError> {
        match self.curr.kind {
            TokenKind::Number(n) => {
                self.advance()?;
                self.alloc_expr(ExprKind::Literal(JsValue::Number(n)))
            }
            TokenKind::String => {
                let tok = self.advance()?;
                self.alloc_expr(ExprKind::Literal(decode_js_string(tok.slice)?))
            }
            TokenKind::True => {
                self.advance()?;
                self.alloc_expr(ExprKind::Literal(JsValue::Boolean(true)))
            }
            TokenKind::False => {
                self.advance()?;
                self.alloc_expr(ExprKind::Literal(JsValue::Boolean(false)))
            }
            TokenKind::Null => {
                self.advance()?;
                self.alloc_expr(ExprKind::Literal(JsValue::Null))
            }
            TokenKind::Undefined => {
                self.advance()?;
                self.alloc_expr(ExprKind::Literal(JsValue::Undefined))
            }
            TokenKind::Ident => {
                let tok = self.advance()?;
                let mut name = [0u8; 32];
                let nlen = tok.slice.len().min(32);
                name[..nlen].copy_from_slice(&tok.slice[..nlen]);
                self.alloc_expr(ExprKind::Ident(name, nlen as u8))
            }
            TokenKind::LParen => {
                self.enter_nested()?;
                self.advance()?;
                let expr = self.parse_expr()?;
                if self.curr.kind != TokenKind::RParen {
                    self.depth -= 1;
                    return Err(JsError::UnexpectedToken);
                }
                self.advance()?;
                self.depth -= 1;
                Ok(expr)
            }
            TokenKind::LBracket => {
                self.enter_nested()?;
                self.advance()?;
                let mut local_elems = [0usize; MAX_ARGS];
                let mut count = 0usize;
                while self.curr.kind != TokenKind::RBracket && self.curr.kind != TokenKind::Eof {
                    if count >= MAX_ARGS {
                        self.depth -= 1;
                        return Err(JsError::CapacityExceeded);
                    }
                    let elem = self.parse_expr()?;
                    local_elems[count] = elem;
                    count += 1;
                    if self.curr.kind == TokenKind::Comma {
                        self.advance()?;
                    } else {
                        break;
                    }
                }
                if self.curr.kind != TokenKind::RBracket {
                    self.depth -= 1;
                    return Err(JsError::UnexpectedToken);
                }
                self.advance()?;
                self.depth -= 1;
                let start = self.args_count;
                if self.args_count + count > self.args_pool.len() {
                    return Err(JsError::CapacityExceeded);
                }
                self.args_pool[start..start + count].copy_from_slice(&local_elems[..count]);
                self.args_count += count;
                self.alloc_expr(ExprKind::Array {
                    elements_start: start,
                    elements_count: count as u8,
                })
            }
            TokenKind::Function => {
                self.enter_nested()?;
                self.advance()?;
                let mut name = [0u8; 32];
                let nlen = if self.curr.kind == TokenKind::Ident {
                    let tok = self.advance()?;
                    let len = tok.slice.len().min(32);
                    name[..len].copy_from_slice(&tok.slice[..len]);
                    len as u8
                } else {
                    let len = format_anon_fn_name(self.anon_count, &mut name);
                    self.anon_count = self.anon_count.wrapping_add(1);
                    len
                };
                let parsed = self.parse_function_params_and_body();
                self.depth -= 1;
                let (params_start, params_count, body) = parsed?;
                self.alloc_expr(ExprKind::FunctionExpr {
                    name,
                    name_len: nlen,
                    params_start,
                    params_count,
                    body,
                })
            }
            _ => Err(JsError::UnexpectedToken),
        }
    }

    fn enter_nested(&mut self) -> Result<(), JsError> {
        if self.depth >= MAX_PARSE_DEPTH {
            return Err(JsError::CapacityExceeded);
        }
        self.depth += 1;
        Ok(())
    }
}

/// Variable stored in the environment.
#[derive(Debug, Clone, Copy)]
pub struct JsVar {
    pub name: [u8; 32],
    pub name_len: u8,
    pub val: JsValue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StmtResult {
    Normal(JsValue),
    Return(JsValue),
    /// Propagated from a `break` to the nearest enclosing loop, which stops.
    Break,
    /// Propagated from a `continue` to the nearest enclosing loop, which
    /// jumps to its update / condition. Stopped by no other construct: only
    /// a loop consumes it.
    Continue,
}

#[derive(Debug, Clone, Copy)]
pub struct JsFunctionDef {
    pub name: [u8; 32],
    pub name_len: u8,
    pub params_start: usize,
    pub params_count: u8,
    pub body: usize,
}

/// One `addEventListener` registration made during a script run.
///
/// WHY the handler is a function id and not source: the interpreter keeps
/// function bodies in the per-run arena, so a listener is a reference into
/// that arena. Listeners live for the run in which they were registered and
/// are dispatched by [`JsRuntime::dispatch_event`] before that run ends; they
/// are not persisted to a later user gesture (inline `on*` attributes cover
/// that path).
#[derive(Debug, Clone, Copy)]
struct JsListener {
    node: NodeId,
    event: [u8; 16],
    event_len: u8,
    fn_id: u8,
    /// Whether this listener takes part in the capture phase.
    ///
    /// WHY it is stored and not derived: `addEventListener` names the phase
    /// when the listener is registered, and the phase decides whether the
    /// listener runs while the event travels down to the target or while it
    /// travels back up.
    capture: bool,
}

/// The state one live event carries while it is being dispatched.
///
/// WHY this is a table and not a field: a handler may dispatch another
/// event, so the events in flight are a stack. Each slot says whether the
/// event has been stopped and whether its default action was prevented.
#[derive(Debug, Clone, Copy)]
struct JsEventState {
    name: [u8; MAX_EVENT_NAME_LEN],
    name_len: u8,
    target: NodeId,
    current_target: NodeId,
    event_phase: u8,
    propagation_stopped: bool,
    immediate_stopped: bool,
    default_prevented: bool,
}

impl JsEventState {
    const EMPTY: Self = Self {
        name: [0; MAX_EVENT_NAME_LEN],
        name_len: 0,
        target: NO_NODE,
        current_target: NO_NODE,
        event_phase: 0,
        propagation_stopped: false,
        immediate_stopped: false,
        default_prevented: false,
    };
}

/// Runtime Execution Environment.
pub struct JsRuntime<'a> {
    vars: [JsVar; MAX_VARS],
    var_count: usize,
    arrays: [[JsValue; MAX_ARRAY_ELEMS]; MAX_ARRAYS],
    array_lens: [u8; MAX_ARRAYS],
    array_count: usize,
    functions: [JsFunctionDef; MAX_FUNCTIONS],
    function_count: usize,
    listeners: [JsListener; MAX_LISTENERS],
    listener_count: usize,
    events: [JsEventState; MAX_EVENTS],
    event_depth: usize,
    /// The timers this run scheduled.
    timers: [JsTimer; MAX_TIMERS],
    timer_count: usize,
    next_timer_id: u16,
    /// The storage the page's scripts may reach, when the browser attached
    /// one.
    ///
    /// WHY it is optional: a runtime with no storage attached has no
    /// `localStorage` at all, and a page that uses one is told the store is
    /// unavailable rather than being handed an empty store that looks like a
    /// store that lost its contents.
    storage: Option<&'a mut crate::WebStorage>,
    /// The origin the page's storage belongs to.
    origin: [u8; crate::MAX_STORAGE_ORIGIN_LEN],
    origin_len: u8,
    fetch_policy: Option<JsFetchPolicy>,
    last_fetch_decision: Option<JsFetchDecision>,
    call_depth: usize,
    dom: &'a mut Dom,
    remaining_steps: usize,
    mutated: bool,
    storage_mutated: bool,
}

impl<'a> JsRuntime<'a> {
    pub fn new(dom: &'a mut Dom, step_budget: usize) -> Self {
        Self {
            vars: [JsVar {
                name: [0; 32],
                name_len: 0,
                val: JsValue::Undefined,
            }; MAX_VARS],
            var_count: 0,
            arrays: [[JsValue::Undefined; MAX_ARRAY_ELEMS]; MAX_ARRAYS],
            array_lens: [0; MAX_ARRAYS],
            array_count: 0,
            functions: [JsFunctionDef {
                name: [0; 32],
                name_len: 0,
                params_start: 0,
                params_count: 0,
                body: 0,
            }; MAX_FUNCTIONS],
            function_count: 0,
            listeners: [JsListener {
                node: NO_NODE,
                event: [0; 16],
                event_len: 0,
                fn_id: 0,
                capture: false,
            }; MAX_LISTENERS],
            listener_count: 0,
            events: [JsEventState::EMPTY; MAX_EVENTS],
            event_depth: 0,
            timers: [JsTimer {
                id: 0,
                fn_id: 0,
                delay_ms: 0,
                name: [0; 32],
                name_len: 0,
                cancelled: false,
            }; MAX_TIMERS],
            timer_count: 0,
            next_timer_id: 1,
            storage: None,
            origin: [0; crate::MAX_STORAGE_ORIGIN_LEN],
            origin_len: 0,
            fetch_policy: None,
            last_fetch_decision: None,
            call_depth: 0,
            dom,
            remaining_steps: step_budget,
            mutated: false,
            storage_mutated: false,
        }
    }

    pub fn dom_mutated(&self) -> bool {
        self.mutated
    }

    pub fn storage_mutated(&self) -> bool {
        self.storage_mutated
    }

    /// Builds a runtime whose page may reach `storage` under `origin`.
    ///
    /// WHY the origin is parsed and canonicalized with `Origin::parse`: only
    /// valid network tuple origins (`http`, `https`, `gemini`) are permitted to
    /// access `localStorage` / `sessionStorage`, and case/default-port variants
    /// map to one canonical origin key. Opaque or invalid origins receive no
    /// storage access.
    pub fn with_storage(
        dom: &'a mut Dom,
        step_budget: usize,
        storage: &'a mut crate::WebStorage,
        origin: &[u8],
    ) -> Self {
        let mut runtime = Self::new(dom, step_budget);
        if let Some(parsed) = crate::http::Origin::parse(origin) {
            if let Some(nlen) = parsed.format(&mut runtime.origin) {
                runtime.origin_len = nlen as u8;
                runtime.storage = Some(storage);
                runtime.fetch_policy = Some(JsFetchPolicy::new(&runtime.origin[..nlen], None));
            }
        }
        runtime
    }

    /// Attaches an origin + CSP fetch policy to this runtime for `fetch()` enforcement.
    pub fn with_fetch_policy(mut self, policy: JsFetchPolicy) -> Self {
        self.fetch_policy = Some(policy);
        self
    }

    /// Returns the policy verdict recorded by the most recent `fetch()` call, if any.
    pub fn last_fetch_decision(&self) -> Option<JsFetchDecision> {
        self.last_fetch_decision
    }

    /// The origin the page's storage belongs to.
    fn storage_origin(&self) -> &[u8] {
        &self.origin[..self.origin_len as usize]
    }

    /// Records a timer the page asked for and returns its id.
    ///
    /// WHY a callback without a name is refused: the timer outlives this
    /// run, and the page's program is the only way back to the function. A
    /// callback the program cannot name could never be entered, so accepting
    /// it would be accepting a timer that cannot fire.
    fn schedule_timer(&mut self, handler: u8, delay_ms: u64) -> Result<JsValue, JsError> {
        let handler = handler as usize;
        if handler >= self.function_count {
            return Err(JsError::ReferenceError);
        }
        let definition = self.functions[handler];
        if definition.name_len == 0 {
            return Err(JsError::UnsupportedSyntax(
                "a timer callback must be a named function",
            ));
        }
        if self.timer_count >= MAX_TIMERS {
            return Err(JsError::CapacityExceeded);
        }
        let id = self.next_timer_id;
        self.next_timer_id = self.next_timer_id.wrapping_add(1);
        let mut name = [0u8; 32];
        name[..definition.name_len as usize]
            .copy_from_slice(&definition.name[..definition.name_len as usize]);
        self.timers[self.timer_count] = JsTimer {
            id,
            fn_id: handler as u8,
            delay_ms,
            name,
            name_len: definition.name_len,
            cancelled: false,
        };
        self.timer_count += 1;
        Ok(JsValue::Number(id as i64))
    }

    /// Removes the timer with this id.
    fn cancel_timer(&mut self, id: u16) {
        let mut index = 0usize;
        while index < self.timer_count {
            if self.timers[index].id == id {
                for position in index..self.timer_count - 1 {
                    self.timers[position] = self.timers[position + 1];
                }
                self.timer_count -= 1;
                return;
            }
            index += 1;
        }
    }

    /// Runs the timers whose delay has passed, in the order they were
    /// scheduled, and returns how many ran.
    ///
    /// WHY only the timers whose delay has passed: a timer that asked to wait
    /// is still waiting, and running it early would be a lie about when the
    /// page's own code was entered.
    fn fire_ready_timers(&mut self, parser: &Parser) -> Result<usize, JsError> {
        let mut fired = 0usize;
        while fired < MAX_TIMERS {
            let mut found = None;
            for index in 0..self.timer_count {
                let timer = self.timers[index];
                if !timer.cancelled && timer.delay_ms == 0 {
                    found = Some(index);
                    break;
                }
            }
            let Some(index) = found else {
                break;
            };
            let timer = self.timers[index];
            for position in index..self.timer_count - 1 {
                self.timers[position] = self.timers[position + 1];
            }
            self.timer_count -= 1;
            self.invoke_function(parser, timer.fn_id, &[])?;
            fired += 1;
        }
        Ok(fired)
    }

    /// The timers this run left waiting, with the delay each asked for.
    fn pending_timers(&self) -> ([ScheduledTimer; MAX_TIMERS], usize) {
        let mut out = [ScheduledTimer::default(); MAX_TIMERS];
        let mut count = 0usize;
        for index in 0..self.timer_count {
            let timer = self.timers[index];
            if timer.cancelled {
                continue;
            }
            let mut entry = ScheduledTimer::default();
            entry.id = timer.id;
            entry.function[..timer.name_len as usize]
                .copy_from_slice(&timer.name[..timer.name_len as usize]);
            entry.function_len = timer.name_len;
            entry.delay_ms = timer.delay_ms;
            out[count] = entry;
            count += 1;
        }
        (out, count)
    }

    /// Defines the program's functions without running its other statements.
    ///
    /// WHY this exists: a timer callback has to outlive the run that
    /// scheduled it, and the runtime's function arena does not. The page's
    /// program is parsed again and only its function declarations are
    /// evaluated, so the callback can be entered later without repeating the
    /// page's top-level work.
    fn eval_declarations(&mut self, parser: &Parser, root: usize) -> Result<(), JsError> {
        let Some(node) = parser.nodes.get(root) else {
            return Err(JsError::UnexpectedToken);
        };
        let Some(StmtKind::Block {
            stmts_start,
            stmts_count,
        }) = node.stmt.as_ref()
        else {
            return Err(JsError::UnexpectedToken);
        };
        for index in 0..*stmts_count {
            let stmt_id = parser.stmts_pool[stmts_start + index];
            let Some(stmt_node) = parser.nodes.get(stmt_id) else {
                continue;
            };
            if matches!(stmt_node.stmt, Some(StmtKind::FunctionDecl { .. })) {
                self.eval_stmt(parser, stmt_id)?;
            }
        }
        Ok(())
    }

    /// Registers every function declaration and function expression in the
    /// parsed AST without executing top-level imperative statements.
    fn eval_persisted_functions(&mut self, parser: &Parser) -> Result<(), JsError> {
        for idx in 0..parser.node_count {
            let node = &parser.nodes[idx];
            if let Some(StmtKind::FunctionDecl {
                name,
                name_len,
                params_start,
                params_count,
                body,
            }) = node.stmt
            {
                if self.function_by_name(&name[..name_len as usize]).is_none() {
                    if self.function_count >= MAX_FUNCTIONS {
                        return Err(JsError::CapacityExceeded);
                    }
                    let fn_id = self.function_count;
                    self.functions[fn_id] = JsFunctionDef {
                        name,
                        name_len,
                        params_start,
                        params_count,
                        body,
                    };
                    self.function_count += 1;
                    self.set_var(&name[..name_len as usize], JsValue::Function(fn_id as u8))?;
                }
            }
            if let Some(ExprKind::FunctionExpr {
                name,
                name_len,
                params_start,
                params_count,
                body,
            }) = node.expr
            {
                if self.function_by_name(&name[..name_len as usize]).is_none() {
                    if self.function_count >= MAX_FUNCTIONS {
                        return Err(JsError::CapacityExceeded);
                    }
                    let fn_id = self.function_count;
                    self.functions[fn_id] = JsFunctionDef {
                        name,
                        name_len,
                        params_start,
                        params_count,
                        body,
                    };
                    self.function_count += 1;
                }
            }
        }
        Ok(())
    }

    /// The id of the function this run defined under this name.
    fn function_by_name(&self, name: &[u8]) -> Option<u8> {
        for index in 0..self.function_count {
            let definition = &self.functions[index];
            let len = definition.name_len as usize;
            if len == name.len() && &definition.name[..len] == name {
                return Some(index as u8);
            }
        }
        None
    }

    fn tick_step(&mut self) -> Result<(), JsError> {
        if self.remaining_steps == 0 {
            return Err(JsError::StepBudgetExhausted);
        }
        self.remaining_steps -= 1;
        Ok(())
    }

    pub fn set_var(&mut self, name: &[u8], val: JsValue) -> Result<(), JsError> {
        for i in 0..self.var_count {
            let v = &self.vars[i];
            if v.name_len as usize == name.len() && &v.name[..name.len()] == name {
                self.vars[i].val = val;
                return Ok(());
            }
        }
        if self.var_count >= MAX_VARS {
            return Err(JsError::CapacityExceeded);
        }
        let mut buf = [0u8; 32];
        let nlen = name.len().min(32);
        buf[..nlen].copy_from_slice(&name[..nlen]);
        self.vars[self.var_count] = JsVar {
            name: buf,
            name_len: nlen as u8,
            val,
        };
        self.var_count += 1;
        Ok(())
    }

    pub fn get_var(&self, name: &[u8]) -> Option<JsValue> {
        for i in 0..self.var_count {
            let v = &self.vars[i];
            if v.name_len as usize == name.len() && &v.name[..name.len()] == name {
                return Some(v.val);
            }
        }
        None
    }

    pub fn eval_program(&mut self, parser: &Parser, root: usize) -> Result<JsValue, JsError> {
        match self.eval_stmt(parser, root)? {
            StmtResult::Normal(v) | StmtResult::Return(v) => Ok(v),
            // Unreachable: the parser rejects `break`/`continue` outside a
            // loop, including across a function boundary. Kept fail-closed
            // so a stray control token can never be silently dropped.
            StmtResult::Break | StmtResult::Continue => Err(JsError::UnexpectedToken),
        }
    }

    fn eval_stmt(&mut self, parser: &Parser, id: usize) -> Result<StmtResult, JsError> {
        self.tick_step()?;
        let node = parser.nodes.get(id).ok_or(JsError::UnexpectedToken)?;
        let stmt = node.stmt.as_ref().ok_or(JsError::UnexpectedToken)?;

        match stmt {
            StmtKind::VarDecl {
                name,
                name_len,
                init,
            } => {
                let val = match init {
                    Some(expr_id) => self.eval_expr(parser, *expr_id)?,
                    None => JsValue::Undefined,
                };
                self.set_var(&name[..*name_len as usize], val)?;
                Ok(StmtResult::Normal(val))
            }
            StmtKind::Assign { target, value } => {
                let val = self.eval_expr(parser, *value)?;
                self.write_assign_target(parser, *target, val)?;
                Ok(StmtResult::Normal(val))
            }
            StmtKind::CompoundAssign { target, op, value } => {
                // `x op= y` reads the current value, applies the operator,
                // and writes the result back through the same locations `=`
                // accepts. `document.x += 1` runs the property read, not a
                // read of the write target's old value.
                let current = self.eval_assign_target(parser, *target)?;
                let rhs = self.eval_expr(parser, *value)?;
                let val = self.eval_binop_values(*op, current, rhs)?;
                self.write_assign_target(parser, *target, val)?;
                Ok(StmtResult::Normal(val))
            }
            StmtKind::If {
                cond,
                then_stmt,
                else_stmt,
            } => {
                let cond_val = self.eval_expr(parser, *cond)?;
                if cond_val.to_bool() {
                    self.eval_stmt(parser, *then_stmt)
                } else if let Some(e) = else_stmt {
                    self.eval_stmt(parser, *e)
                } else {
                    Ok(StmtResult::Normal(JsValue::Undefined))
                }
            }
            StmtKind::While { cond, body } => {
                let mut last = JsValue::Undefined;
                while self.eval_expr(parser, *cond)?.to_bool() {
                    self.tick_step()?;
                    let res = self.eval_stmt(parser, *body)?;
                    match res {
                        StmtResult::Return(v) => return Ok(StmtResult::Return(v)),
                        StmtResult::Break => break,
                        StmtResult::Continue => continue,
                        StmtResult::Normal(v) => {
                            last = v;
                        }
                    }
                }
                Ok(StmtResult::Normal(last))
            }
            StmtKind::For {
                init,
                cond,
                update,
                body,
            } => {
                // init runs once; a declaration or assignment can never
                // return from it, so its result is discarded.
                if let Some(init_id) = init {
                    self.eval_stmt(parser, *init_id)?;
                }
                let mut last = JsValue::Undefined;
                loop {
                    // An empty cond is an always-true condition.
                    if let Some(cond_id) = cond {
                        if !self.eval_expr(parser, *cond_id)?.to_bool() {
                            break;
                        }
                    }
                    self.tick_step()?;
                    let res = self.eval_stmt(parser, *body)?;
                    match res {
                        StmtResult::Return(v) => return Ok(StmtResult::Return(v)),
                        StmtResult::Break => break,
                        // `continue` still runs the update clause: that is
                        // the whole point of a `for` over a `while`.
                        StmtResult::Continue => {}
                        StmtResult::Normal(v) => {
                            last = v;
                        }
                    }
                    if let Some(update_id) = update {
                        self.eval_stmt(parser, *update_id)?;
                    }
                }
                Ok(StmtResult::Normal(last))
            }
            StmtKind::Break => Ok(StmtResult::Break),
            StmtKind::Continue => Ok(StmtResult::Continue),
            StmtKind::Block {
                stmts_start,
                stmts_count,
            } => {
                let mut last = JsValue::Undefined;
                for i in 0..*stmts_count {
                    let sid = parser.stmts_pool[*stmts_start + i];
                    match self.eval_stmt(parser, sid)? {
                        StmtResult::Return(v) => return Ok(StmtResult::Return(v)),
                        // A block never absorbs loop control; the nearest
                        // enclosing loop sees it.
                        StmtResult::Break => return Ok(StmtResult::Break),
                        StmtResult::Continue => return Ok(StmtResult::Continue),
                        StmtResult::Normal(v) => {
                            last = v;
                        }
                    }
                }
                Ok(StmtResult::Normal(last))
            }
            StmtKind::Expr(expr_id) => {
                let val = self.eval_expr(parser, *expr_id)?;
                Ok(StmtResult::Normal(val))
            }
            StmtKind::Return(expr_id) => {
                let val = match expr_id {
                    Some(eid) => self.eval_expr(parser, *eid)?,
                    None => JsValue::Undefined,
                };
                Ok(StmtResult::Return(val))
            }
            StmtKind::FunctionDecl {
                name,
                name_len,
                params_start,
                params_count,
                body,
            } => {
                if self.function_count >= MAX_FUNCTIONS {
                    return Err(JsError::CapacityExceeded);
                }
                let fn_id = self.function_count;
                self.functions[fn_id] = JsFunctionDef {
                    name: *name,
                    name_len: *name_len,
                    params_start: *params_start,
                    params_count: *params_count,
                    body: *body,
                };
                self.function_count += 1;
                self.set_var(&name[..*name_len as usize], JsValue::Function(fn_id as u8))?;
                Ok(StmtResult::Normal(JsValue::Function(fn_id as u8)))
            }
        }
    }

    /// Applies a non-short-circuit binary operator to two already-evaluated
    /// values. Shared by `Binary` expressions and the compound-assignment
    /// statements so `x += y` and `x = x + y` cannot drift apart.
    fn eval_binop_values(&self, op: BinOp, l: JsValue, r: JsValue) -> Result<JsValue, JsError> {
        match op {
            BinOp::Add => {
                // String concatenation if either is string
                if let (JsValue::String(..), _) | (_, JsValue::String(..)) = (&l, &r) {
                    let mut buf = [0u8; MAX_STR_LEN];
                    let mut pos = append_js_str(&l, &mut buf, 0);
                    pos = append_js_str(&r, &mut buf, pos);
                    Ok(JsValue::String(buf, pos as u8))
                } else {
                    Ok(JsValue::Number(l.to_number().wrapping_add(r.to_number())))
                }
            }
            BinOp::Sub => Ok(JsValue::Number(l.to_number().wrapping_sub(r.to_number()))),
            BinOp::Mul => Ok(JsValue::Number(l.to_number().wrapping_mul(r.to_number()))),
            BinOp::Div => {
                let rn = r.to_number();
                if rn == 0 {
                    Ok(JsValue::Number(0))
                } else {
                    l.to_number().checked_div(rn).map(JsValue::Number).ok_or(JsError::TypeError)
                }
            }
            BinOp::Mod => {
                let rn = r.to_number();
                if rn == 0 {
                    Ok(JsValue::Number(0))
                } else {
                    l.to_number().checked_rem(rn).map(JsValue::Number).ok_or(JsError::TypeError)
                }
            }
            BinOp::EqEq => Ok(JsValue::Boolean(self.eval_expr_bin_eq(l, r))),
            BinOp::NotEq => Ok(JsValue::Boolean(!self.eval_expr_bin_eq(l, r))),
            BinOp::StrictEq => Ok(JsValue::Boolean(self.strict_eq(l, r))),
            BinOp::StrictNotEq => Ok(JsValue::Boolean(!self.strict_eq(l, r))),
            BinOp::Lt => Ok(JsValue::Boolean(l.to_number() < r.to_number())),
            BinOp::LtEq => Ok(JsValue::Boolean(l.to_number() <= r.to_number())),
            BinOp::Gt => Ok(JsValue::Boolean(l.to_number() > r.to_number())),
            BinOp::GtEq => Ok(JsValue::Boolean(l.to_number() >= r.to_number())),
            BinOp::And | BinOp::Or => Ok(r),
        }
    }

    /// Reads the current value of an assignment target without writing it.
    /// Same locations as [`Self::write_assign_target`].
    fn eval_assign_target(&mut self, parser: &Parser, target: usize) -> Result<JsValue, JsError> {
        let target_node = parser.nodes.get(target).ok_or(JsError::UnexpectedToken)?;
        match target_node.expr.as_ref() {
            Some(ExprKind::Ident(name, nlen)) => {
                self.get_var(&name[..*nlen as usize]).ok_or(JsError::ReferenceError)
            }
            Some(ExprKind::Member {
                object,
                prop,
                prop_len,
            }) => {
                let obj_val = self.eval_expr(parser, *object)?;
                let JsValue::Element(node_id) = obj_val else {
                    return Err(JsError::TypeError);
                };
                self.get_element_prop(node_id, &prop[..*prop_len as usize])
            }
            _ => Err(JsError::TypeError),
        }
    }

    /// Writes `val` to an assignment target: a variable or an element
    /// property. Anything else is a `TypeError`, as before.
    fn write_assign_target(&mut self, parser: &Parser, target: usize, val: JsValue) -> Result<(), JsError> {
        let target_node = parser.nodes.get(target).ok_or(JsError::UnexpectedToken)?;
        match target_node.expr.as_ref() {
            Some(ExprKind::Ident(name, nlen)) => {
                self.set_var(&name[..*nlen as usize], val)
            }
            Some(ExprKind::Member {
                object,
                prop,
                prop_len,
            }) => {
                let obj_val = self.eval_expr(parser, *object)?;
                if let JsValue::Element(node_id) = obj_val {
                    self.set_element_prop(node_id, &prop[..*prop_len as usize], val)
                } else {
                    Err(JsError::TypeError)
                }
            }
            _ => Err(JsError::TypeError),
        }
    }

    fn eval_expr(&mut self, parser: &Parser, id: usize) -> Result<JsValue, JsError> {
        self.tick_step()?;
        let node = parser.nodes.get(id).ok_or(JsError::UnexpectedToken)?;
        let expr = node.expr.as_ref().ok_or(JsError::UnexpectedToken)?;

        match expr {
            ExprKind::Literal(v) => Ok(*v),
            ExprKind::Ident(name, nlen) => {
                let slice = &name[..*nlen as usize];
                if slice == b"document" {
                    // Document root sentinel
                    return Ok(JsValue::Element(self.dom.root()));
                }
                if slice == b"Math" {
                    return Ok(JsValue::Math);
                }
                if slice == b"JSON" {
                    return Ok(JsValue::Json);
                }
                if slice == b"NaN" {
                    return Ok(JsValue::NaN);
                }
                // WHY the storage globals are only there when a store is
                // attached: a page that asks for storage the browser did not
                // give it is told the store is missing, rather than being
                // handed an empty one that reads like a store that lost
                // everything.
                if slice == b"localStorage" || slice == b"sessionStorage" {
                    return if self.storage.is_some() {
                        Ok(JsValue::Storage(u8::from(slice == b"sessionStorage")))
                    } else {
                        Ok(JsValue::Undefined)
                    };
                }
                self.get_var(slice).ok_or(JsError::ReferenceError)
            }
            ExprKind::Unary { op, expr } => {
                let val = self.eval_expr(parser, *expr)?;
                match op {
                    UnOp::Neg => val.to_number().checked_neg().map(JsValue::Number).ok_or(JsError::TypeError),
                    UnOp::Not => Ok(JsValue::Boolean(!val.to_bool())),
                }
            }
            ExprKind::Update { target, op, prefix } => {
                // `++`/`--` read, modify, and write a storage location, then
                // yield the old value (postfix) or the new one (prefix).
                let target_node = parser.nodes.get(*target).ok_or(JsError::UnexpectedToken)?;
                let (old, updated) = match target_node.expr.as_ref() {
                    Some(ExprKind::Ident(name, nlen)) => {
                        let slice = &name[..*nlen as usize];
                        let old = self.get_var(slice).ok_or(JsError::ReferenceError)?;
                        let n = old.to_number();
                        let updated = match op {
                            UpdateOp::Increment => n.checked_add(1),
                            UpdateOp::Decrement => n.checked_sub(1),
                        }
                        .ok_or(JsError::TypeError)?;
                        self.set_var(slice, JsValue::Number(updated))?;
                        (old, updated)
                    }
                    Some(ExprKind::Member {
                        object,
                        prop,
                        prop_len,
                    }) => {
                        let obj_val = self.eval_expr(parser, *object)?;
                        let JsValue::Element(node_id) = obj_val else {
                            return Err(JsError::TypeError);
                        };
                        let prop_slice = &prop[..*prop_len as usize];
                        let old = self.get_element_prop(node_id, prop_slice)?;
                        let n = old.to_number();
                        let updated = match op {
                            UpdateOp::Increment => n.checked_add(1),
                            UpdateOp::Decrement => n.checked_sub(1),
                        }
                        .ok_or(JsError::TypeError)?;
                        self.set_element_prop(node_id, prop_slice, JsValue::Number(updated))?;
                        (old, updated)
                    }
                    // `5++` and `(a + b)++` are not writable locations.
                    _ => return Err(JsError::TypeError),
                };
                if *prefix {
                    Ok(JsValue::Number(updated))
                } else {
                    Ok(old)
                }
            }
            ExprKind::Binary { op, left, right } => {
                let l = self.eval_expr(parser, *left)?;
                // Logical operators return an operand and never evaluate a skipped branch.
                if (*op == BinOp::And && !l.to_bool()) || (*op == BinOp::Or && l.to_bool()) {
                    return Ok(l);
                }
                let r = self.eval_expr(parser, *right)?;
                self.eval_binop_values(*op, l, r)
            }
            ExprKind::Member {
                object,
                prop,
                prop_len,
            } => {
                let obj = self.eval_expr(parser, *object)?;
                let prop_slice = &prop[..*prop_len as usize];
                match obj {
                    JsValue::Element(node_id) => self.get_element_prop(node_id, prop_slice),
                    JsValue::ClassList(node_id) => {
                        if prop_slice == b"length" {
                            let classes = self.dom.attr(node_id, b"class").unwrap_or(b"");
                            Ok(JsValue::Number(count_class_tokens(classes) as i64))
                        } else {
                            Err(JsError::UnsupportedSyntax("unsupported classList property"))
                        }
                    }
                    JsValue::Event(index) => {
                        let Some(state) = self.events.get(index as usize) else {
                            return Err(JsError::ReferenceError);
                        };
                        match prop_slice {
                            b"type" => Ok(JsValue::string_from_slice(
                                &state.name[..state.name_len as usize],
                            )),
                            b"target" => {
                                if state.target == NO_NODE {
                                    Ok(JsValue::Null)
                                } else {
                                    Ok(JsValue::Element(state.target))
                                }
                            }
                            b"currentTarget" => {
                                if state.current_target == NO_NODE {
                                    Ok(JsValue::Null)
                                } else {
                                    Ok(JsValue::Element(state.current_target))
                                }
                            }
                            b"eventPhase" => Ok(JsValue::Number(state.event_phase as i64)),
                            b"defaultPrevented" => Ok(JsValue::Boolean(state.default_prevented)),
                            b"cancelBubble" => Ok(JsValue::Boolean(state.propagation_stopped)),
                            _ => Err(JsError::UnsupportedSyntax("unsupported event property")),
                        }
                    }
                    JsValue::Storage(store) => {
                        let session = store == 1;
                        if self.origin_len == 0 {
                            return Err(JsError::UnsupportedSyntax("storage is not available"));
                        }
                        let Some(storage) = self.storage.as_ref() else {
                            return Err(JsError::UnsupportedSyntax("storage is not available"));
                        };
                        match prop_slice {
                            b"length" => Ok(JsValue::Number(
                                storage.count_for(self.storage_origin(), session) as i64,
                            )),
                            _ => Err(JsError::UnsupportedSyntax("unsupported storage property")),
                        }
                    }
                    JsValue::Array(aid) => {
                        if prop_slice == b"length" {
                            let aid_usize = aid as usize;
                            if aid_usize < self.array_count {
                                Ok(JsValue::Number(self.array_lens[aid_usize] as i64))
                            } else {
                                Ok(JsValue::Number(0))
                            }
                        } else {
                            Err(JsError::UnsupportedSyntax("unsupported array property"))
                        }
                    }
                    JsValue::String(_, len) => {
                        if prop_slice == b"length" {
                            Ok(JsValue::Number(len as i64))
                        } else {
                            Err(JsError::UnsupportedSyntax("unsupported string property"))
                        }
                    }
                    _ => Err(JsError::TypeError),
                }
            }
            ExprKind::Call {
                callee,
                args_start,
                args_count,
            } => {
                let callee_node = parser.nodes.get(*callee).ok_or(JsError::UnexpectedToken)?;
                match callee_node.expr.as_ref() {
                    Some(ExprKind::Ident(name, nlen)) => {
                        let global = &name[..*nlen as usize];
                        // Method: setTimeout(handler, delay)
                        //
                        // WHY the callback is named: the runtime's function
                        // arena belongs to this run, and a timer that outlives
                        // the run is entered later through the page's own
                        // program, where the name is how that program is
                        // asked for the function again.
                        if global == b"setTimeout" {
                            if *args_count < 1 {
                                return Err(JsError::TypeError);
                            }
                            let handler_id = parser.args_pool[*args_start];
                            let handler_val = self.eval_expr(parser, handler_id)?;
                            let JsValue::Function(handler) = handler_val else {
                                return Err(JsError::TypeError);
                            };
                            let delay = if *args_count >= 2 {
                                let delay_id = parser.args_pool[*args_start + 1];
                                let delay_val = self.eval_expr(parser, delay_id)?;
                                delay_val.to_number()
                            } else {
                                0
                            };
                            let delay = if delay < 0 {
                                0
                            } else {
                                delay.min(MAX_TIMER_DELAY_MS as i64) as u64
                            };
                            return self.schedule_timer(handler, delay);
                        }
                        // Method: clearTimeout(id)
                        //
                        // WHY a cancelled timer is removed rather than left
                        // behind: a cancelled timer that later ran would be a
                        // callback the page was told would not run.
                        if global == b"clearTimeout" {
                            if *args_count < 1 {
                                return Err(JsError::TypeError);
                            }
                            let id_id = parser.args_pool[*args_start];
                            let id_val = self.eval_expr(parser, id_id)?;
                            let id = id_val.to_number();
                            if id < 0 {
                                return Ok(JsValue::Undefined);
                            }
                            self.cancel_timer(id as u16);
                            return Ok(JsValue::Undefined);
                        }
                        if global == b"parseInt" {
                            return self.eval_parse_int(parser, *args_start, *args_count as usize);
                        }
                        if global == b"parseFloat" {
                            return self.eval_parse_float(
                                parser,
                                *args_start,
                                *args_count as usize,
                            );
                        }
                        if global == b"isNaN" {
                            if *args_count < 1 {
                                return Ok(JsValue::Boolean(true));
                            }
                            let val = self.eval_expr(parser, parser.args_pool[*args_start])?;
                            return Ok(JsValue::Boolean(is_js_nan(&val)));
                        }
                        if global == b"fetch" {
                            if *args_count < 1 {
                                return Err(JsError::TypeError);
                            }
                            let url_id = parser.args_pool[*args_start];
                            let url_val = self.eval_expr(parser, url_id)?;
                            let url_bytes = url_val.as_str().as_bytes();
                            let Some(ref policy) = self.fetch_policy else {
                                self.last_fetch_decision = Some(JsFetchDecision::DenyInvalidOrigin);
                                return Err(JsError::SecurityError);
                            };
                            let decision = policy.check_request(url_bytes);
                            self.last_fetch_decision = Some(decision);
                            if decision.is_allowed() {
                                // Policy permits same-origin fetch; no network transport is attached to JsRuntime.
                                return Ok(JsValue::Undefined);
                            }
                            return Err(JsError::SecurityError);
                        }
                    }
                    _ => {}
                }
                match callee_node.expr.as_ref() {
                    Some(ExprKind::Member {
                        object,
                        prop,
                        prop_len,
                    }) => {
                        let obj = self.eval_expr(parser, *object)?;
                        let method = &prop[..*prop_len as usize];

                        // Method: event.stopPropagation()
                        // Method: event.preventDefault()
                        // Method: event.stopImmediatePropagation()
                        //
                        // WHY these are handled first: the event object is not
                        // an element, and a handler that calls
                        // `stopPropagation()` is asking the dispatch to stop
                        // travelling -- a request the runtime has to answer
                        // rather than pass on.
                        if let JsValue::Event(index) = obj {
                            match method {
                                b"stopPropagation" => {
                                    if let Some(state) = self.events.get_mut(index as usize) {
                                        state.propagation_stopped = true;
                                    }
                                    return Ok(JsValue::Undefined);
                                }
                                b"stopImmediatePropagation" => {
                                    if let Some(state) = self.events.get_mut(index as usize) {
                                        state.propagation_stopped = true;
                                        state.immediate_stopped = true;
                                    }
                                    return Ok(JsValue::Undefined);
                                }
                                b"preventDefault" => {
                                    if let Some(state) = self.events.get_mut(index as usize) {
                                        state.default_prevented = true;
                                    }
                                    return Ok(JsValue::Undefined);
                                }
                                _ => return Err(JsError::UnsupportedSyntax("unsupported event method")),
                            }
                        }

                        // Method: localStorage.setItem(key, value)
                        // Method: localStorage.getItem(key)
                        // Method: localStorage.removeItem(key)
                        // Method: localStorage.clear()
                        // Method: localStorage.key(index)
                        //
                        // WHY the store is the page's own: the runtime holds
                        // the origin the page was served from and asks the
                        // store for that origin's entries, so a page cannot
                        // read or write another origin's storage even by
                        // naming it.
                        if let JsValue::Storage(store) = obj {
                            let session = store == 1;
                            if self.origin_len == 0 {
                                return Err(JsError::UnsupportedSyntax("storage is not available"));
                            }
                            // WHY the origin is copied out first: the store is
                            // borrowed from the runtime, and the runtime is
                            // what evaluates the arguments.
                            let mut origin = [0u8; crate::MAX_STORAGE_ORIGIN_LEN];
                            let origin_len = self.origin_len as usize;
                            origin[..origin_len].copy_from_slice(&self.origin[..origin_len]);
                            let origin = &origin[..origin_len];
                            // WHY the arguments are evaluated before the store
                            // is borrowed: evaluating them needs the runtime,
                            // and the store is part of the runtime.
                            let first = if *args_count >= 1 {
                                let arg_id = parser.args_pool[*args_start];
                                Some(self.eval_expr(parser, arg_id)?)
                            } else {
                                None
                            };
                            let second = if *args_count >= 2 {
                                let arg_id = parser.args_pool[*args_start + 1];
                                Some(self.eval_expr(parser, arg_id)?)
                            } else {
                                None
                            };
                            let Some(storage) = self.storage.as_mut() else {
                                return Err(JsError::UnsupportedSyntax("storage is not available"));
                            };
                            match method {
                                b"setItem" => {
                                    let (Some(key), Some(value)) = (first, second) else {
                                        return Err(JsError::TypeError);
                                    };
                                    let outcome = storage.set(
                                        origin,
                                        key.as_str().as_bytes(),
                                        value.as_str().as_bytes(),
                                        session,
                                    );
                                    if outcome == crate::StorageOutcome::Refused {
                                        return Err(JsError::CapacityExceeded);
                                    }
                                    if !session {
                                        self.storage_mutated = true;
                                    }
                                    return Ok(JsValue::Undefined);
                                }
                                b"getItem" => {
                                    let Some(key) = first else {
                                        return Err(JsError::TypeError);
                                    };
                                    return Ok(match storage.get(
                                        origin,
                                        key.as_str().as_bytes(),
                                        session,
                                    ) {
                                        Some(value) => JsValue::string_from_slice(value),
                                        None => JsValue::Null,
                                    });
                                }
                                b"removeItem" => {
                                    let Some(key) = first else {
                                        return Err(JsError::TypeError);
                                    };
                                    if storage.remove(origin, key.as_str().as_bytes(), session)
                                        && !session
                                    {
                                        self.storage_mutated = true;
                                    }
                                    return Ok(JsValue::Undefined);
                                }
                                b"clear" => {
                                    if storage.clear_origin(origin, session) > 0 && !session {
                                        self.storage_mutated = true;
                                    }
                                    return Ok(JsValue::Undefined);
                                }
                                b"key" => {
                                    let Some(index) = first else {
                                        return Err(JsError::TypeError);
                                    };
                                    let index = index.to_number();
                                    if index < 0 {
                                        return Ok(JsValue::Null);
                                    }
                                    return Ok(match storage.key_at(origin, session, index as usize) {
                                        Some(key) => JsValue::string_from_slice(key),
                                        None => JsValue::Null,
                                    });
                                }
                                _ => {
                                    return Err(JsError::UnsupportedSyntax(
                                        "unsupported storage method",
                                    ))
                                }
                            }
                        }

                        // Method: document.getElementById(id_str)
                        if method == b"getElementById" && *args_count >= 1 {
                            if !matches!(obj, JsValue::Element(_)) {
                                return Err(JsError::TypeError);
                            }
                            let arg_id = parser.args_pool[*args_start];
                            let arg_val = self.eval_expr(parser, arg_id)?;
                            let target_id = arg_val.as_str().as_bytes();
                            let found = self.find_element_by_id(target_id);
                            return Ok(found.map(JsValue::Element).unwrap_or(JsValue::Null));
                        }

                        // Method: document.getElementsByTagName(tag_str)
                        // Returns an array of matching attached element nodes
                        // under `obj` (empty when none match), bounded by the
                        // array arena.
                        if method == b"getElementsByTagName" && *args_count >= 1 {
                            let scope = match obj {
                                JsValue::Element(n) => n,
                                _ => return Err(JsError::TypeError),
                            };
                            let arg_id = parser.args_pool[*args_start];
                            let arg_val = self.eval_expr(parser, arg_id)?;
                            let tag = arg_val.as_str().as_bytes();
                            let mut matches = [NO_NODE; MAX_ARRAY_ELEMS];
                            let mut count = 0usize;
                            let n = self.dom.node_count();
                            for id in 0..n {
                                let nid = id as NodeId;
                                if self.dom.node(nid).is_element()
                                    && self.is_descendant_of(nid, scope)
                                    && (tag == b"*" || self.dom.tag(nid).eq_ignore_ascii_case(tag))
                                {
                                    if count >= MAX_ARRAY_ELEMS {
                                        break;
                                    }
                                    matches[count] = nid;
                                    count += 1;
                                }
                            }
                            return self.alloc_element_array(&matches[..count]);
                        }

                        // Method: document.getElementsByClassName(names)
                        if method == b"getElementsByClassName" && *args_count >= 1 {
                            let scope = match obj {
                                JsValue::Element(n) => n,
                                _ => return Err(JsError::TypeError),
                            };
                            let arg_id = parser.args_pool[*args_start];
                            let arg_val = self.eval_expr(parser, arg_id)?;
                            let wanted = arg_val.as_str().as_bytes();
                            let mut matches = [NO_NODE; MAX_ARRAY_ELEMS];
                            let mut count = 0usize;
                            let n = self.dom.node_count();
                            for id in 0..n {
                                let nid = id as NodeId;
                                if self.dom.node(nid).is_element() && self.is_descendant_of(nid, scope) {
                                    let classes = self.dom.attr(nid, b"class").unwrap_or(b"");
                                    if has_all_classes(classes, wanted) {
                                        if count >= MAX_ARRAY_ELEMS {
                                            break;
                                        }
                                        matches[count] = nid;
                                        count += 1;
                                    }
                                }
                            }
                            return self.alloc_element_array(&matches[..count]);
                        }

                        // Method: document.createElement(tag_str)
                        if method == b"createElement" && *args_count >= 1 {
                            if !matches!(obj, JsValue::Element(_)) {
                                return Err(JsError::TypeError);
                            }
                            let arg_id = parser.args_pool[*args_start];
                            let arg_val = self.eval_expr(parser, arg_id)?;
                            let tag = arg_val.as_str().as_bytes();
                            return match self.dom.create_element(tag) {
                                Some(node) => {
                                    self.mutated = true;
                                    Ok(JsValue::Element(node))
                                }
                                None => Err(JsError::CapacityExceeded),
                            };
                        }

                        // Method: element.appendChild(child_element)
                        if method == b"appendChild" && *args_count >= 1 {
                            let parent = match obj {
                                JsValue::Element(n) => n,
                                _ => return Err(JsError::TypeError),
                            };
                            let arg_id = parser.args_pool[*args_start];
                            let arg_val = self.eval_expr(parser, arg_id)?;
                            let child = match arg_val {
                                JsValue::Element(n) => n,
                                _ => return Err(JsError::TypeError),
                            };
                            if self.dom.append_child(parent, child) {
                                self.mutated = true;
                                return Ok(JsValue::Element(child));
                            } else {
                                return Err(JsError::TypeError);
                            }
                        }

                        // Method: element.removeChild(child_element)
                        if method == b"removeChild" && *args_count >= 1 {
                            let parent = match obj {
                                JsValue::Element(n) => n,
                                _ => return Err(JsError::TypeError),
                            };
                            let arg_id = parser.args_pool[*args_start];
                            let arg_val = self.eval_expr(parser, arg_id)?;
                            let child = match arg_val {
                                JsValue::Element(n) => n,
                                _ => return Err(JsError::TypeError),
                            };
                            if self.dom.remove_child(parent, child) {
                                self.mutated = true;
                                return Ok(JsValue::Element(child));
                            } else {
                                return Err(JsError::TypeError);
                            }
                        }

                        // Method: element.addEventListener(event, handler, capture)
                        // Registers a function-valued handler for a named event
                        // on this element. The handler runs when the runtime
                        // dispatches that event (see `dispatch_event`). The third
                        // argument names the phase: a true value puts the
                        // listener in the capture phase, which runs while the
                        // event travels down to the target instead of back up
                        // from it.
                        if method == b"addEventListener" && *args_count >= 2 {
                            let node = match obj {
                                JsValue::Element(n) => n,
                                _ => return Err(JsError::TypeError),
                            };
                            let ev_id = parser.args_pool[*args_start];
                            let ev_val = self.eval_expr(parser, ev_id)?;
                            let ev_bytes = ev_val.as_str().as_bytes();
                            let fn_id = parser.args_pool[*args_start + 1];
                            let fn_val = self.eval_expr(parser, fn_id)?;
                            let handler = match fn_val {
                                JsValue::Function(f) => f,
                                _ => return Err(JsError::TypeError),
                            };
                            let capture = if *args_count >= 3 {
                                let cap_id = parser.args_pool[*args_start + 2];
                                let cap_val = self.eval_expr(parser, cap_id)?;
                                cap_val.to_bool()
                            } else {
                                false
                            };
                            if self.listener_count >= MAX_LISTENERS {
                                return Err(JsError::CapacityExceeded);
                            }
                            let mut event = [0u8; 16];
                            let elen = ev_bytes.len().min(event.len());
                            event[..elen].copy_from_slice(&ev_bytes[..elen]);
                            self.listeners[self.listener_count] = JsListener {
                                node,
                                event,
                                event_len: elen as u8,
                                fn_id: handler,
                                capture,
                            };
                            self.listener_count += 1;
                            return Ok(JsValue::Undefined);
                        }

                        // Method: element.removeEventListener(event, handler, capture)
                        // Removes the first listener matching this node, event
                        // name, function id and phase (the identity
                        // addEventListener keys on). A no-op when none is
                        // registered.
                        if method == b"removeEventListener" && *args_count >= 2 {
                            let node = match obj {
                                JsValue::Element(n) => n,
                                _ => return Err(JsError::TypeError),
                            };
                            let ev_id = parser.args_pool[*args_start];
                            let ev_val = self.eval_expr(parser, ev_id)?;
                            let ev_bytes = ev_val.as_str().as_bytes();
                            let fn_id = parser.args_pool[*args_start + 1];
                            let fn_val = self.eval_expr(parser, fn_id)?;
                            let handler = match fn_val {
                                JsValue::Function(f) => f,
                                _ => return Err(JsError::TypeError),
                            };
                            let capture = if *args_count >= 3 {
                                let cap_id = parser.args_pool[*args_start + 2];
                                let cap_val = self.eval_expr(parser, cap_id)?;
                                cap_val.to_bool()
                            } else {
                                false
                            };
                            let mut event = [0u8; 16];
                            let elen = ev_bytes.len().min(event.len());
                            event[..elen].copy_from_slice(&ev_bytes[..elen]);
                            let elen = elen as u8;
                            let mut i = 0;
                            while i < self.listener_count {
                                let l = self.listeners[i];
                                if l.node == node
                                    && l.event_len == elen
                                    && &l.event[..elen as usize] == &event[..elen as usize]
                                    && l.fn_id == handler
                                    && l.capture == capture
                                {
                                    let mut j = i;
                                    while j + 1 < self.listener_count {
                                        self.listeners[j] = self.listeners[j + 1];
                                        j += 1;
                                    }
                                    self.listener_count -= 1;
                                    self.listeners[self.listener_count] = JsListener {
                                        node: NO_NODE,
                                        event: [0; 16],
                                        event_len: 0,
                                        fn_id: 0,
                                        capture: false,
                                    };
                                    break;
                                }
                                i += 1;
                            }
                            return Ok(JsValue::Undefined);
                        }

                        // Method: console.log(...)
                        if method == b"log" {
                            return Ok(JsValue::Undefined);
                        }

                        // Method: document.querySelector(selector) / element.querySelector(selector)
                        // Method: document.querySelectorAll(selector) / element.querySelectorAll(selector)
                        if method == b"querySelector" || method == b"querySelectorAll" {
                            let scope = match obj {
                                JsValue::Element(n) => n,
                                _ => return Err(JsError::TypeError),
                            };
                            if *args_count < 1 {
                                return Err(JsError::TypeError);
                            }
                            let arg_id = parser.args_pool[*args_start];
                            let arg_val = self.eval_expr(parser, arg_id)?;
                            let raw = arg_val.as_str().as_bytes();
                            return if method == b"querySelector" {
                                self.query_selector(scope, raw)
                            } else {
                                self.query_selector_all(scope, raw)
                            };
                        }

                        // Element attribute methods: hasAttribute, getAttribute, setAttribute, removeAttribute
                        if matches!(
                            method,
                            b"hasAttribute" | b"getAttribute" | b"setAttribute" | b"removeAttribute"
                        ) {
                            let node = match obj {
                                JsValue::Element(n) => n,
                                _ => return Err(JsError::TypeError),
                            };
                            if *args_count < 1 {
                                return Err(JsError::TypeError);
                            }
                            let name_id = parser.args_pool[*args_start];
                            let name_val = self.eval_expr(parser, name_id)?;
                            let attr_name = name_val.as_str().as_bytes();
                            if attr_name.is_empty() {
                                return Err(JsError::TypeError);
                            }
                            return match method {
                                b"hasAttribute" => {
                                    Ok(JsValue::Boolean(self.dom.has_attr(node, attr_name)))
                                }
                                b"getAttribute" => Ok(self
                                    .dom
                                    .attr(node, attr_name)
                                    .map(JsValue::string_from_slice)
                                    .unwrap_or(JsValue::Null)),
                                b"removeAttribute" => {
                                    if self.dom.remove_attr(node, attr_name) {
                                        self.mutated = true;
                                    }
                                    Ok(JsValue::Undefined)
                                }
                                b"setAttribute" => {
                                    if *args_count < 2 {
                                        return Err(JsError::TypeError);
                                    }
                                    let val_id = parser.args_pool[*args_start + 1];
                                    let val = self.eval_expr(parser, val_id)?;
                                    if self.dom.set_attr(node, attr_name, val.as_str().as_bytes()) {
                                        self.mutated = true;
                                        Ok(JsValue::Undefined)
                                    } else {
                                        Err(JsError::CapacityExceeded)
                                    }
                                }
                                _ => unreachable!(),
                            };
                        }

                        // classList methods: contains, add, remove, toggle
                        if let JsValue::ClassList(node) = obj {
                            return self.eval_class_list_method(
                                parser,
                                node,
                                method,
                                *args_start,
                                *args_count as usize,
                            );
                        }

                        // String methods: trim, includes, startsWith, endsWith, indexOf
                        if let JsValue::String(buf, len) = obj {
                            return self.eval_string_method(
                                parser,
                                &buf[..len as usize],
                                method,
                                *args_start,
                                *args_count as usize,
                            );
                        }

                        // Array methods: push, pop, join, indexOf
                        if let JsValue::Array(aid) = obj {
                            return self.eval_array_method(
                                parser,
                                aid,
                                method,
                                *args_start,
                                *args_count as usize,
                            );
                        }

                        // Math methods: abs, min, max, floor, ceil
                        if matches!(obj, JsValue::Math) {
                            return self.eval_math_method(
                                parser,
                                method,
                                *args_start,
                                *args_count as usize,
                            );
                        }

                        // JSON methods: stringify
                        if matches!(obj, JsValue::Json) {
                            return self.eval_json_method(
                                parser,
                                method,
                                *args_start,
                                *args_count as usize,
                            );
                        }

                        // WHY a method on nothing is a type error: a page that
                        // asks for a store the browser did not give it holds
                        // `undefined`, and calling a method on it is a type
                        // error rather than an unknown method.
                        if matches!(obj, JsValue::Undefined | JsValue::Null) {
                            return Err(JsError::TypeError);
                        }

                        Err(JsError::UnsupportedSyntax("unsupported object method"))
                    }
                    _ => {
                        let callee_val = self.eval_expr(parser, *callee)?;
                        if let JsValue::Function(fn_id) = callee_val {
                            let mut evaled_args = [JsValue::Undefined; MAX_ARGS];
                            let arg_take = (*args_count as usize).min(MAX_ARGS);
                            for i in 0..arg_take {
                                let arg_expr = parser.args_pool[*args_start + i];
                                evaled_args[i] = self.eval_expr(parser, arg_expr)?;
                            }
                            self.invoke_function(parser, fn_id, &evaled_args[..arg_take])
                        } else {
                            Err(JsError::UnsupportedSyntax("unsupported function call"))
                        }
                    }
                }
            }
            ExprKind::Index { object, index } => {
                let obj = self.eval_expr(parser, *object)?;
                let idx_val = self.eval_expr(parser, *index)?;
                let i = idx_val.to_number();
                match obj {
                    JsValue::Array(aid) => {
                        let aid_usize = aid as usize;
                        if aid_usize < self.array_count
                            && i >= 0
                            && (i as usize) < self.array_lens[aid_usize] as usize
                        {
                            Ok(self.arrays[aid_usize][i as usize])
                        } else {
                            Ok(JsValue::Undefined)
                        }
                    }
                    JsValue::String(buf, len) => {
                        if i >= 0 && (i as usize) < len as usize {
                            let pos = i as usize;
                            Ok(JsValue::string_from_slice(&buf[pos..pos + 1]))
                        } else {
                            Ok(JsValue::Undefined)
                        }
                    }
                    _ => Err(JsError::TypeError),
                }
            }
            ExprKind::Array {
                elements_start,
                elements_count,
            } => {
                if self.array_count >= MAX_ARRAYS {
                    return Err(JsError::CapacityExceeded);
                }
                let aid = self.array_count;
                self.array_count += 1;
                let count = (*elements_count as usize).min(MAX_ARRAY_ELEMS);
                for i in 0..count {
                    let elem_id = parser.args_pool[*elements_start + i];
                    let val = self.eval_expr(parser, elem_id)?;
                    self.arrays[aid][i] = val;
                }
                self.array_lens[aid] = count as u8;
                Ok(JsValue::Array(aid as u8))
            }
            ExprKind::FunctionExpr {
                name,
                name_len,
                params_start,
                params_count,
                body,
            } => {
                if self.function_count >= MAX_FUNCTIONS {
                    return Err(JsError::CapacityExceeded);
                }
                let fn_id = self.function_count;
                self.functions[fn_id] = JsFunctionDef {
                    name: *name,
                    name_len: *name_len,
                    params_start: *params_start,
                    params_count: *params_count,
                    body: *body,
                };
                self.function_count += 1;
                Ok(JsValue::Function(fn_id as u8))
            }
        }
    }

    /// Invokes a user function by id with already-evaluated arguments.
    ///
    /// WHY a helper: both a call expression and an event dispatch need to
    /// enter a function body, and the body sets and restores the variable
    /// scope and the call-depth guard. Keeping one copy means a listener
    /// runs under exactly the same budgets as an ordinary call.
    fn invoke_function(
        &mut self,
        parser: &Parser,
        fn_id: u8,
        evaled_args: &[JsValue],
    ) -> Result<JsValue, JsError> {
        let fn_idx = fn_id as usize;
        if fn_idx >= self.function_count {
            return Err(JsError::ReferenceError);
        }
        if self.call_depth >= 8 {
            return Err(JsError::CapacityExceeded);
        }
        self.call_depth += 1;
        let fndef = self.functions[fn_idx];
        let saved_var_count = self.var_count;
        let arg_take = evaled_args.len().min(MAX_ARGS);

        for i in 0..fndef.params_count as usize {
            let pidx = fndef.params_start + i;
            let pname = &parser.params_pool[pidx][..parser.params_lens[pidx] as usize];
            let pval = if i < arg_take {
                evaled_args[i]
            } else {
                JsValue::Undefined
            };
            self.set_var(pname, pval)?;
        }

        let res = self.eval_stmt(parser, fndef.body);
        self.var_count = saved_var_count;
        self.call_depth -= 1;

        match res? {
            StmtResult::Return(v) | StmtResult::Normal(v) => Ok(v),
            // Unreachable: a function body starts with an empty loop depth,
            // so the parser rejects stray `break`/`continue` inside it.
            StmtResult::Break | StmtResult::Continue => Err(JsError::UnexpectedToken),
        }
    }

    /// Dispatches `event` to every listener registered on `document` for that name.
    ///
    /// Returns whether the event's default action was prevented.
    fn dispatch_event(&mut self, parser: &Parser, event: &[u8]) -> Result<bool, JsError> {
        let root = self.dom.root();
        self.dispatch_event_on(parser, root, event)
    }

    /// Dispatches `event` to every listener registered on `target` for that name.
    ///
    /// The dispatch follows the DOM event path (DOM Standard §2.9): the
    /// capture phase runs from the root down to the target's parent, the
    /// target itself runs its listeners in registration order, and the bubble
    /// phase runs from the target's parent back up to the root. A listener
    /// registered with a true third argument belongs to the capture phase;
    /// every other listener belongs to the bubble phase.
    ///
    /// The matching function ids are gathered first so the mutable borrow
    /// taken by [`JsRuntime::invoke_function`] does not overlap the listener
    /// table read. A handler that overruns its budget aborts the dispatch
    /// with the same error an ordinary call would report.
    fn dispatch_event_on(
        &mut self,
        parser: &Parser,
        target: NodeId,
        event: &[u8],
    ) -> Result<bool, JsError> {
        let (prevented, _) = self.dispatch_event_on_counted(parser, target, event)?;
        Ok(prevented)
    }

    fn dispatch_event_on_counted(
        &mut self,
        parser: &Parser,
        target: NodeId,
        event: &[u8],
    ) -> Result<(bool, usize), JsError> {
        // The path is collected first so a handler that mutates the tree cannot
        // change it mid-dispatch.
        let mut path = [NO_NODE; 64];
        let mut depth = 0usize;
        let root = self.dom.root();
        let limit = self.dom.node_count();
        let mut guard = 0usize;
        let mut cur = Some(target);
        while let Some(nid) = cur {
            if depth >= path.len() {
                break;
            }
            path[depth] = nid;
            depth += 1;
            if nid == root {
                break;
            }
            guard += 1;
            if guard > limit {
                break;
            }
            cur = self.dom.parent(nid);
        }
        if depth == 0 {
            return Ok((false, 0));
        }

        // The event object handed to every handler. It lives in the runtime's
        // event stack while the dispatch runs, so a handler that dispatches
        // another event gets its own object.
        let event_value = self.begin_event(event, target)?;

        // The nodes the event visits, in the order the DOM visits them: the
        // root first for the capture phase, then the target, then the target's
        // parent upwards for the bubble phase.
        let mut nodes = [NO_NODE; 64];
        let mut node_count = 0usize;
        // Capture phase: the root down to the target's parent.
        for i in (1..depth).rev() {
            if node_count < nodes.len() {
                nodes[node_count] = path[i];
                node_count += 1;
            }
        }
        // The target.
        if node_count < nodes.len() {
            nodes[node_count] = path[0];
            node_count += 1;
        }
        // Bubble phase: the target's parent up to the root.
        for i in 1..depth {
            if node_count < nodes.len() {
                nodes[node_count] = path[i];
                node_count += 1;
            }
        }

        let mut fired = 0usize;
        for (position, node) in nodes[..node_count].iter().enumerate() {
            let is_target = position + 1 == depth && *node == path[0];
            let in_capture_phase = position + 1 < depth;
            let mut ids = [0u8; MAX_LISTENERS];
            let mut count = 0usize;
            if let JsValue::Event(ev_idx) = event_value {
                if let Some(ev) = self.events.get_mut(ev_idx as usize) {
                    ev.current_target = *node;
                    ev.event_phase = if is_target {
                        2
                    } else if in_capture_phase {
                        1
                    } else {
                        3
                    };
                }
            }
            for j in 0..self.listener_count {
                let listener = self.listeners[j];
                let len = listener.event_len as usize;
                if listener.node == *node && len == event.len() && &listener.event[..len] == event {
                    // A listener belongs to the capture phase only if it asked
                    // for it; the target runs both kinds, in the order they
                    // were registered.
                    let takes_part = listener.capture == in_capture_phase || is_target;
                    if takes_part && count < ids.len() {
                        ids[count] = listener.fn_id;
                        count += 1;
                    }
                }
            }
            for k in 0..count {
                self.invoke_function(parser, ids[k], &[event_value])?;
                fired += 1;
                if self.event_immediate_stopped(event_value) {
                    break;
                }
            }
            if self.event_propagation_stopped(event_value) {
                break;
            }
        }

        let prevented = self.event_default_prevented(event_value);
        self.end_event();
        Ok((prevented, fired))
    }

    /// Opens an event object for a dispatch and returns the value a handler
    /// receives as its event argument.
    fn begin_event(&mut self, name: &[u8], target: NodeId) -> Result<JsValue, JsError> {
        if self.event_depth >= MAX_EVENTS {
            return Err(JsError::CapacityExceeded);
        }
        let mut state = JsEventState::EMPTY;
        let nlen = name.len().min(MAX_EVENT_NAME_LEN);
        state.name[..nlen].copy_from_slice(&name[..nlen]);
        state.name_len = nlen as u8;
        state.target = target;
        state.current_target = target;
        self.events[self.event_depth] = state;
        self.event_depth += 1;
        Ok(JsValue::Event((self.event_depth - 1) as u8))
    }

    /// Closes the innermost event object.
    fn end_event(&mut self) {
        if self.event_depth > 0 {
            self.event_depth -= 1;
        }
    }

    fn event_state(&self, value: JsValue) -> Option<&JsEventState> {
        match value {
            JsValue::Event(index) => self.events.get(index as usize),
            _ => None,
        }
    }

    fn event_propagation_stopped(&self, value: JsValue) -> bool {
        self.event_state(value)
            .map(|state| state.propagation_stopped)
            .unwrap_or(false)
    }

    fn event_immediate_stopped(&self, value: JsValue) -> bool {
        self.event_state(value)
            .map(|state| state.immediate_stopped)
            .unwrap_or(false)
    }

    fn event_default_prevented(&self, value: JsValue) -> bool {
        self.event_state(value)
            .map(|state| state.default_prevented)
            .unwrap_or(false)
    }

    fn eval_expr_bin_eq(&self, l: JsValue, r: JsValue) -> bool {
        if self.strict_eq(l, r) { return true; }
        // The interpreter supports integers, not the full IEEE-754 Number
        // domain. Only perform coercions represented without approximation.
        let number = |value: JsValue| -> Option<i64> {
            match value {
                JsValue::Number(n) => Some(n),
                JsValue::Boolean(b) => Some(i64::from(b)),
                JsValue::String(bytes, len) => {
                    let text = core::str::from_utf8(&bytes[..len as usize]).ok()?.trim();
                    if text.is_empty() { Some(0) } else { text.parse::<i64>().ok() }
                }
                _ => None,
            }
        };
        match (l, r) {
            (JsValue::Null, JsValue::Undefined) | (JsValue::Undefined, JsValue::Null) => true,
            (JsValue::Number(_) | JsValue::Boolean(_), JsValue::Number(_) | JsValue::Boolean(_) | JsValue::String(..))
            | (JsValue::String(..), JsValue::Number(_) | JsValue::Boolean(_)) => {
                match (number(l), number(r)) { (Some(a), Some(b)) => a == b, _ => false }
            }
            _ => false,
        }
    }

    fn strict_eq(&self, l: JsValue, r: JsValue) -> bool {
        match (l, r) {
            (JsValue::Number(a), JsValue::Number(b)) => a == b,
            (JsValue::Boolean(a), JsValue::Boolean(b)) => a == b,
            (JsValue::String(a, la), JsValue::String(b, lb)) => {
                la == lb && a[..la as usize] == b[..lb as usize]
            }
            (JsValue::Null, JsValue::Null) | (JsValue::Undefined, JsValue::Undefined) => true,
            (JsValue::Element(a), JsValue::Element(b))
            | (JsValue::ClassList(a), JsValue::ClassList(b)) => a == b,
            (JsValue::Array(a), JsValue::Array(b)) | (JsValue::Function(a), JsValue::Function(b))
            | (JsValue::Event(a), JsValue::Event(b)) | (JsValue::Storage(a), JsValue::Storage(b)) => a == b,
            (JsValue::Math, JsValue::Math) | (JsValue::Json, JsValue::Json) => true,
            _ => false,
        }
    }

    fn is_descendant_of(&self, node: NodeId, ancestor: NodeId) -> bool {
        if node == ancestor {
            return false;
        }
        let mut cur = self.dom.parent(node);
        let mut guard = 0usize;
        let limit = self.dom.node_count();
        while let Some(nid) = cur {
            if nid == ancestor {
                return true;
            }
            if guard > limit {
                return false;
            }
            guard += 1;
            cur = self.dom.parent(nid);
        }
        false
    }

    fn is_in_document(&self, node: NodeId) -> bool {
        let root = self.dom.root();
        node == root || self.is_descendant_of(node, root)
    }

    fn find_element_by_id(&self, target_id: &[u8]) -> Option<NodeId> {
        let n = self.dom.node_count();
        for id in 0..n {
            let nid = id as NodeId;
            if self.dom.node(nid).is_element() && self.is_in_document(nid) {
                if let Some(id_attr) = self.dom.attr(nid, b"id") {
                    if id_attr == target_id {
                        return Some(nid);
                    }
                }
            }
        }
        None
    }

    fn collect_text_content(&self, node_id: NodeId) -> JsValue {
        let mut buf = [0u8; MAX_STR_LEN];
        if self.dom.node(node_id).is_text() {
            let t = self.dom.text_of(node_id);
            let take = t.len().min(MAX_STR_LEN);
            buf[..take].copy_from_slice(&t[..take]);
            return JsValue::String(buf, take as u8);
        }
        let mut len = 0usize;
        let mut cur = self.dom.first_child(node_id);
        let mut guard = 0usize;
        let max_steps = self.dom.node_count().saturating_mul(2).max(1);
        while let Some(id) = cur {
            if guard > max_steps || len >= MAX_STR_LEN {
                break;
            }
            guard += 1;
            if self.dom.node(id).is_text() {
                let t = self.dom.text_of(id);
                let take = t.len().min(MAX_STR_LEN - len);
                buf[len..len + take].copy_from_slice(&t[..take]);
                len += take;
            }
            if let Some(child) = self.dom.first_child(id) {
                cur = Some(child);
            } else {
                let mut backtrack = Some(id);
                cur = None;
                while let Some(b) = backtrack {
                    if guard > max_steps {
                        break;
                    }
                    guard += 1;
                    if b == node_id {
                        break;
                    }
                    if let Some(sib) = self.dom.next_sibling(b) {
                        cur = Some(sib);
                        break;
                    }
                    backtrack = self.dom.parent(b);
                    if backtrack == Some(node_id) {
                        break;
                    }
                }
            }
        }
        JsValue::String(buf, len as u8)
    }

    fn alloc_element_array(&mut self, nodes: &[NodeId]) -> Result<JsValue, JsError> {
        if self.array_count >= MAX_ARRAYS {
            return Err(JsError::CapacityExceeded);
        }
        let aid = self.array_count;
        let count = nodes.len().min(MAX_ARRAY_ELEMS);
        for (i, &nid) in nodes[..count].iter().enumerate() {
            self.arrays[aid][i] = JsValue::Element(nid);
        }
        self.array_lens[aid] = count as u8;
        self.array_count += 1;
        Ok(JsValue::Array(aid as u8))
    }

    fn get_element_prop(&mut self, node_id: NodeId, prop: &[u8]) -> Result<JsValue, JsError> {
        if (node_id as usize) >= self.dom.node_count() {
            return Err(JsError::TypeError);
        }
        match prop {
            b"id" => {
                if let Some(id_val) = self.dom.attr(node_id, b"id") {
                    Ok(JsValue::string_from_slice(id_val))
                } else {
                    Ok(JsValue::string_from_slice(b""))
                }
            }
            b"value" => {
                if let Some(val) = self.dom.attr(node_id, b"value") {
                    Ok(JsValue::string_from_slice(val))
                } else {
                    Ok(JsValue::string_from_slice(b""))
                }
            }
            b"textContent" | b"innerText" => Ok(self.collect_text_content(node_id)),
            b"innerHTML" => {
                let mut buf = [0u8; MAX_STR_LEN];
                let n = self.dom.serialize_inner_html(node_id, &mut buf);
                Ok(JsValue::String(buf, n as u8))
            }
            b"tagName" | b"nodeName" => {
                if self.dom.node(node_id).is_element() {
                    let mut buf = [0u8; MAX_STR_LEN];
                    let tag = self.dom.tag(node_id);
                    let n = tag.len().min(buf.len());
                    for i in 0..n {
                        buf[i] = tag[i].to_ascii_uppercase();
                    }
                    Ok(JsValue::String(buf, n as u8))
                } else if node_id == self.dom.root() {
                    Ok(JsValue::string_from_slice(b"#document"))
                } else {
                    Ok(JsValue::string_from_slice(b"#text"))
                }
            }
            b"parentNode" => Ok(self
                .dom
                .parent(node_id)
                .map(JsValue::Element)
                .unwrap_or(JsValue::Null)),
            b"parentElement" => Ok(self
                .dom
                .parent(node_id)
                .filter(|&p| self.dom.node(p).is_element())
                .map(JsValue::Element)
                .unwrap_or(JsValue::Null)),
            b"firstElementChild" => {
                let mut child = self.dom.first_child(node_id);
                while let Some(cid) = child {
                    if self.dom.node(cid).is_element() {
                        return Ok(JsValue::Element(cid));
                    }
                    child = self.dom.next_sibling(cid);
                }
                Ok(JsValue::Null)
            }
            b"lastElementChild" => {
                let mut last = None;
                let mut child = self.dom.first_child(node_id);
                while let Some(cid) = child {
                    if self.dom.node(cid).is_element() {
                        last = Some(cid);
                    }
                    child = self.dom.next_sibling(cid);
                }
                Ok(last.map(JsValue::Element).unwrap_or(JsValue::Null))
            }
            b"nextElementSibling" => {
                let mut sib = self.dom.next_sibling(node_id);
                while let Some(sid) = sib {
                    if self.dom.node(sid).is_element() {
                        return Ok(JsValue::Element(sid));
                    }
                    sib = self.dom.next_sibling(sid);
                }
                Ok(JsValue::Null)
            }
            b"previousElementSibling" => {
                let Some(parent) = self.dom.parent(node_id) else {
                    return Ok(JsValue::Null);
                };
                let mut prev = None;
                let mut cur = self.dom.first_child(parent);
                while let Some(cid) = cur {
                    if cid == node_id {
                        break;
                    }
                    if self.dom.node(cid).is_element() {
                        prev = Some(cid);
                    }
                    cur = self.dom.next_sibling(cid);
                }
                Ok(prev.map(JsValue::Element).unwrap_or(JsValue::Null))
            }
            b"children" => {
                let mut kids = [NO_NODE; MAX_ARRAY_ELEMS];
                let mut count = 0usize;
                let mut cur = self.dom.first_child(node_id);
                while let Some(cid) = cur {
                    if self.dom.node(cid).is_element() {
                        if count >= MAX_ARRAY_ELEMS {
                            break;
                        }
                        kids[count] = cid;
                        count += 1;
                    }
                    cur = self.dom.next_sibling(cid);
                }
                self.alloc_element_array(&kids[..count])
            }
            b"childElementCount" => {
                let mut count = 0i64;
                let mut cur = self.dom.first_child(node_id);
                while let Some(cid) = cur {
                    if self.dom.node(cid).is_element() {
                        count += 1;
                    }
                    cur = self.dom.next_sibling(cid);
                }
                Ok(JsValue::Number(count))
            }
            b"checked" => Ok(JsValue::Boolean(self.dom.has_attr(node_id, b"checked"))),
            b"disabled" => Ok(JsValue::Boolean(self.dom.has_attr(node_id, b"disabled"))),
            b"className" => {
                let cls = self.dom.attr(node_id, b"class").unwrap_or(b"");
                Ok(JsValue::string_from_slice(cls))
            }
            b"classList" => Ok(JsValue::ClassList(node_id)),
            b"body" => {
                // The first <body> element, or the document root's first
                // element child when the page never named one, or Null when
                // the tree holds no element at all.
                let n = self.dom.node_count();
                for i in 0..n {
                    let nid = i as NodeId;
                    if self.dom.node(nid).is_element()
                        && self.dom.tag(nid).eq_ignore_ascii_case(b"body")
                    {
                        return Ok(JsValue::Element(nid));
                    }
                }
                let root = self.dom.root();
                match self.dom.first_child(root) {
                    Some(child) => Ok(JsValue::Element(child)),
                    None => Ok(JsValue::Null),
                }
            }
            _ => Err(JsError::UnsupportedSyntax(
                "unsupported DOM property getter",
            )),
        }
    }

    fn set_element_prop(
        &mut self,
        node_id: NodeId,
        prop: &[u8],
        val: JsValue,
    ) -> Result<(), JsError> {
        if (node_id as usize) >= self.dom.node_count() {
            return Err(JsError::TypeError);
        }
        match prop {
            b"value" => {
                if !self.dom.node(node_id).is_element() {
                    return Err(JsError::TypeError);
                }
                let mut buf = [0u8; MAX_STR_LEN];
                let len = append_js_str(&val, &mut buf, 0);
                if !self.dom.set_attr(node_id, b"value", &buf[..len]) {
                    return Err(JsError::CapacityExceeded);
                }
                self.mutated = true;
                Ok(())
            }
            b"checked" => {
                if !self.dom.node(node_id).is_element() {
                    return Err(JsError::TypeError);
                }
                if val.to_bool() {
                    if !self.dom.set_attr(node_id, b"checked", b"checked") {
                        return Err(JsError::CapacityExceeded);
                    }
                    self.mutated = true;
                } else if self.dom.remove_attr(node_id, b"checked") {
                    self.mutated = true;
                }
                Ok(())
            }
            b"textContent" | b"innerText" => {
                if !self.dom.node(node_id).is_element() && !self.dom.node(node_id).is_text() {
                    return Err(JsError::TypeError);
                }
                let mut buf = [0u8; MAX_STR_LEN];
                let len = append_js_str(&val, &mut buf, 0);
                if !self.dom.set_text(node_id, &buf[..len]) {
                    return Err(JsError::CapacityExceeded);
                }
                self.mutated = true;
                Ok(())
            }
            b"innerHTML" => {
                if !self.dom.node(node_id).is_element() {
                    return Err(JsError::TypeError);
                }
                let mut buf = [0u8; MAX_STR_LEN];
                let len = append_js_str(&val, &mut buf, 0);
                if !self.dom.set_inner_html(node_id, &buf[..len]) {
                    return Err(JsError::CapacityExceeded);
                }
                self.mutated = true;
                Ok(())
            }
            b"id" => {
                if !self.dom.node(node_id).is_element() {
                    return Err(JsError::TypeError);
                }
                // Assigning `id` must store the attribute so getElementById can
                // resolve the node (used by script-built UI and event handlers).
                let mut buf = [0u8; MAX_STR_LEN];
                let len = append_js_str(&val, &mut buf, 0);
                if !self.dom.set_attr(node_id, b"id", &buf[..len]) {
                    return Err(JsError::CapacityExceeded);
                }
                self.mutated = true;
                Ok(())
            }
            b"className" => {
                if !self.dom.node(node_id).is_element() {
                    return Err(JsError::TypeError);
                }
                let mut buf = [0u8; MAX_STR_LEN];
                let len = append_js_str(&val, &mut buf, 0);
                if !self.dom.set_attr(node_id, b"class", &buf[..len]) {
                    return Err(JsError::CapacityExceeded);
                }
                self.mutated = true;
                Ok(())
            }
            _ => Err(JsError::UnsupportedSyntax(
                "unsupported DOM property setter",
            )),
        }
    }

    fn query_selector(&self, scope: NodeId, raw_selector: &[u8]) -> Result<JsValue, JsError> {
        let sel = trim_ascii_bytes(raw_selector);
        validate_selector_list(sel)?;
        let n = self.dom.node_count();
        for idx in 0..n {
            let nid = idx as NodeId;
            if !self.dom.node(nid).is_element() || !self.is_descendant_of(nid, scope) {
                continue;
            }
            if selector_list_matches(self.dom, nid, sel)? {
                return Ok(JsValue::Element(nid));
            }
        }
        Ok(JsValue::Null)
    }

    fn query_selector_all(&mut self, scope: NodeId, raw_selector: &[u8]) -> Result<JsValue, JsError> {
        let sel = trim_ascii_bytes(raw_selector);
        validate_selector_list(sel)?;
        let mut matches = [NO_NODE; MAX_ARRAY_ELEMS];
        let mut count = 0usize;
        let n = self.dom.node_count();
        for idx in 0..n {
            let nid = idx as NodeId;
            if !self.dom.node(nid).is_element() || !self.is_descendant_of(nid, scope) {
                continue;
            }
            if selector_list_matches(self.dom, nid, sel)? {
                if count >= MAX_ARRAY_ELEMS {
                    break;
                }
                matches[count] = nid;
                count += 1;
            }
        }
        self.alloc_element_array(&matches[..count])
    }

    fn eval_class_list_method(
        &mut self,
        parser: &Parser,
        node: NodeId,
        method: &[u8],
        args_start: usize,
        args_count: usize,
    ) -> Result<JsValue, JsError> {
        if (node as usize) >= self.dom.node_count() || !self.dom.node(node).is_element() {
            return Err(JsError::TypeError);
        }
        match method {
            b"contains" => {
                if args_count < 1 {
                    return Err(JsError::TypeError);
                }
                let val = self.eval_expr(parser, parser.args_pool[args_start])?;
                let token = val.as_str().as_bytes();
                if !is_valid_class_token(token) {
                    return Err(JsError::TypeError);
                }
                let classes = self.dom.attr(node, b"class").unwrap_or(b"");
                Ok(JsValue::Boolean(class_list_contains(classes, token)))
            }
            b"add" => {
                if args_count < 1 {
                    return Err(JsError::TypeError);
                }
                let mut tokens = [[0u8; MAX_STR_LEN]; MAX_ARGS];
                let mut token_lens = [0usize; MAX_ARGS];
                let take = args_count.min(MAX_ARGS);
                for i in 0..take {
                    let val = self.eval_expr(parser, parser.args_pool[args_start + i])?;
                    let tok = val.as_str().as_bytes();
                    if !is_valid_class_token(tok) {
                        return Err(JsError::TypeError);
                    }
                    tokens[i][..tok.len()].copy_from_slice(tok);
                    token_lens[i] = tok.len();
                }
                self.class_list_add_tokens(node, &tokens[..take], &token_lens[..take])?;
                Ok(JsValue::Undefined)
            }
            b"remove" => {
                if args_count < 1 {
                    return Err(JsError::TypeError);
                }
                let mut tokens = [[0u8; MAX_STR_LEN]; MAX_ARGS];
                let mut token_lens = [0usize; MAX_ARGS];
                let take = args_count.min(MAX_ARGS);
                for i in 0..take {
                    let val = self.eval_expr(parser, parser.args_pool[args_start + i])?;
                    let tok = val.as_str().as_bytes();
                    if !is_valid_class_token(tok) {
                        return Err(JsError::TypeError);
                    }
                    tokens[i][..tok.len()].copy_from_slice(tok);
                    token_lens[i] = tok.len();
                }
                self.class_list_remove_tokens(node, &tokens[..take], &token_lens[..take])?;
                Ok(JsValue::Undefined)
            }
            b"toggle" => {
                if args_count < 1 {
                    return Err(JsError::TypeError);
                }
                let val = self.eval_expr(parser, parser.args_pool[args_start])?;
                let tok = val.as_str().as_bytes();
                if !is_valid_class_token(tok) {
                    return Err(JsError::TypeError);
                }
                let mut tok_buf = [0u8; MAX_STR_LEN];
                tok_buf[..tok.len()].copy_from_slice(tok);
                let tok_len = tok.len();
                let force = if args_count >= 2 {
                    Some(
                        self.eval_expr(parser, parser.args_pool[args_start + 1])?
                            .to_bool(),
                    )
                } else {
                    None
                };
                let present = {
                    let classes = self.dom.attr(node, b"class").unwrap_or(b"");
                    class_list_contains(classes, &tok_buf[..tok_len])
                };
                let should_add = force.unwrap_or(!present);
                if should_add {
                    if !present {
                        self.class_list_add_tokens(node, &[tok_buf], &[tok_len])?;
                    }
                    Ok(JsValue::Boolean(true))
                } else {
                    if present {
                        self.class_list_remove_tokens(node, &[tok_buf], &[tok_len])?;
                    }
                    Ok(JsValue::Boolean(false))
                }
            }
            b"replace" => {
                if args_count < 2 {
                    return Err(JsError::TypeError);
                }
                let old_val = self.eval_expr(parser, parser.args_pool[args_start])?;
                let old_tok = old_val.as_str().as_bytes();
                let new_val = self.eval_expr(parser, parser.args_pool[args_start + 1])?;
                let new_tok = new_val.as_str().as_bytes();
                if !is_valid_class_token(old_tok) || !is_valid_class_token(new_tok) {
                    return Err(JsError::TypeError);
                }
                let mut old_buf = [0u8; MAX_STR_LEN];
                old_buf[..old_tok.len()].copy_from_slice(old_tok);
                let old_len = old_tok.len();
                let mut new_buf = [0u8; MAX_STR_LEN];
                new_buf[..new_tok.len()].copy_from_slice(new_tok);
                let new_len = new_tok.len();
                let present = {
                    let classes = self.dom.attr(node, b"class").unwrap_or(b"");
                    class_list_contains(classes, &old_buf[..old_len])
                };
                if !present {
                    return Ok(JsValue::Boolean(false));
                }
                self.class_list_remove_tokens(node, &[old_buf], &[old_len])?;
                self.class_list_add_tokens(node, &[new_buf], &[new_len])?;
                Ok(JsValue::Boolean(true))
            }
            _ => Err(JsError::UnsupportedSyntax("unsupported classList method")),
        }
    }

    fn class_list_add_tokens(
        &mut self,
        node: NodeId,
        tokens: &[[u8; MAX_STR_LEN]],
        token_lens: &[usize],
    ) -> Result<(), JsError> {
        let mut buf = [0u8; 256];
        let mut len;
        let mut changed = false;
        {
            let existing = self.dom.attr(node, b"class").unwrap_or(b"");
            if existing.len() > buf.len() {
                return Err(JsError::CapacityExceeded);
            }
            buf[..existing.len()].copy_from_slice(existing);
            len = existing.len();
        }
        for (i, &tlen) in token_lens.iter().enumerate() {
            let tok = &tokens[i][..tlen];
            if class_list_contains(&buf[..len], tok) {
                continue;
            }
            let need = usize::from(len > 0) + tok.len();
            if len + need > buf.len() {
                return Err(JsError::CapacityExceeded);
            }
            if len > 0 {
                buf[len] = b' ';
                len += 1;
            }
            buf[len..len + tok.len()].copy_from_slice(tok);
            len += tok.len();
            changed = true;
        }
        if changed {
            if !self.dom.set_attr(node, b"class", &buf[..len]) {
                return Err(JsError::CapacityExceeded);
            }
            self.mutated = true;
        }
        Ok(())
    }

    fn class_list_remove_tokens(
        &mut self,
        node: NodeId,
        tokens: &[[u8; MAX_STR_LEN]],
        token_lens: &[usize],
    ) -> Result<(), JsError> {
        let mut buf = [0u8; 256];
        let mut len = 0usize;
        let mut removed_any = false;
        {
            let existing = self.dom.attr(node, b"class").unwrap_or(b"");
            let mut idx = 0usize;
            while idx < existing.len() {
                while idx < existing.len() && existing[idx].is_ascii_whitespace() {
                    idx += 1;
                }
                if idx >= existing.len() {
                    break;
                }
                let start = idx;
                while idx < existing.len() && !existing[idx].is_ascii_whitespace() {
                    idx += 1;
                }
                let tok = &existing[start..idx];
                let should_remove = tokens
                    .iter()
                    .zip(token_lens.iter())
                    .any(|(t, &tlen)| &t[..tlen] == tok);
                if should_remove {
                    removed_any = true;
                    continue;
                }
                let need = usize::from(len > 0) + tok.len();
                if len + need > buf.len() {
                    return Err(JsError::CapacityExceeded);
                }
                if len > 0 {
                    buf[len] = b' ';
                    len += 1;
                }
                buf[len..len + tok.len()].copy_from_slice(tok);
                len += tok.len();
            }
        }
        if removed_any {
            if !self.dom.set_attr(node, b"class", &buf[..len]) {
                return Err(JsError::CapacityExceeded);
            }
            self.mutated = true;
        }
        Ok(())
    }

    fn eval_string_method(
        &mut self,
        parser: &Parser,
        s: &[u8],
        method: &[u8],
        args_start: usize,
        args_count: usize,
    ) -> Result<JsValue, JsError> {
        match method {
            b"trim" => Ok(JsValue::string_from_slice(trim_ascii_bytes(s))),
            b"includes" => {
                if args_count < 1 {
                    return Err(JsError::TypeError);
                }
                let needle_val = self.eval_expr(parser, parser.args_pool[args_start])?;
                let needle = needle_val.as_str().as_bytes();
                let start = if args_count >= 2 {
                    let pos = self
                        .eval_expr(parser, parser.args_pool[args_start + 1])?
                        .to_number()
                        .max(0) as usize;
                    pos.min(s.len())
                } else {
                    0
                };
                Ok(JsValue::Boolean(
                    find_subslice(&s[start..], needle).is_some(),
                ))
            }
            b"startsWith" => {
                if args_count < 1 {
                    return Err(JsError::TypeError);
                }
                let prefix_val = self.eval_expr(parser, parser.args_pool[args_start])?;
                let prefix = prefix_val.as_str().as_bytes();
                let start = if args_count >= 2 {
                    let pos = self
                        .eval_expr(parser, parser.args_pool[args_start + 1])?
                        .to_number()
                        .max(0) as usize;
                    pos.min(s.len())
                } else {
                    0
                };
                Ok(JsValue::Boolean(s[start..].starts_with(prefix)))
            }
            b"endsWith" => {
                if args_count < 1 {
                    return Err(JsError::TypeError);
                }
                let suffix_val = self.eval_expr(parser, parser.args_pool[args_start])?;
                let suffix = suffix_val.as_str().as_bytes();
                let end = if args_count >= 2 {
                    let len = self
                        .eval_expr(parser, parser.args_pool[args_start + 1])?
                        .to_number()
                        .max(0) as usize;
                    len.min(s.len())
                } else {
                    s.len()
                };
                Ok(JsValue::Boolean(s[..end].ends_with(suffix)))
            }
            b"indexOf" => {
                if args_count < 1 {
                    return Err(JsError::TypeError);
                }
                let needle_val = self.eval_expr(parser, parser.args_pool[args_start])?;
                let needle = needle_val.as_str().as_bytes();
                let start = if args_count >= 2 {
                    let pos = self
                        .eval_expr(parser, parser.args_pool[args_start + 1])?
                        .to_number()
                        .max(0) as usize;
                    pos.min(s.len())
                } else {
                    0
                };
                let found = find_subslice(&s[start..], needle).map(|rel| (start + rel) as i64);
                Ok(JsValue::Number(found.unwrap_or(-1)))
            }
            _ => Err(JsError::UnsupportedSyntax("unsupported string method")),
        }
    }

    fn eval_array_method(
        &mut self,
        parser: &Parser,
        aid: u8,
        method: &[u8],
        args_start: usize,
        args_count: usize,
    ) -> Result<JsValue, JsError> {
        let aid_usize = aid as usize;
        if aid_usize >= self.array_count {
            return Err(JsError::TypeError);
        }
        match method {
            b"push" => {
                for i in 0..args_count {
                    let val = self.eval_expr(parser, parser.args_pool[args_start + i])?;
                    let len = self.array_lens[aid_usize] as usize;
                    if len >= MAX_ARRAY_ELEMS {
                        return Err(JsError::CapacityExceeded);
                    }
                    self.arrays[aid_usize][len] = val;
                    self.array_lens[aid_usize] = (len + 1) as u8;
                }
                Ok(JsValue::Number(self.array_lens[aid_usize] as i64))
            }
            b"pop" => {
                let len = self.array_lens[aid_usize] as usize;
                if len == 0 {
                    return Ok(JsValue::Undefined);
                }
                let val = self.arrays[aid_usize][len - 1];
                self.arrays[aid_usize][len - 1] = JsValue::Undefined;
                self.array_lens[aid_usize] = (len - 1) as u8;
                Ok(val)
            }
            b"join" => {
                let sep_val = if args_count >= 1 {
                    Some(self.eval_expr(parser, parser.args_pool[args_start])?)
                } else {
                    None
                };
                let sep = match sep_val {
                    Some(ref v) => v.as_str().as_bytes(),
                    None => b",",
                };
                let len = self.array_lens[aid_usize] as usize;
                let mut out = [0u8; MAX_STR_LEN];
                let mut out_len = 0usize;
                for i in 0..len {
                    if i > 0 {
                        if out_len + sep.len() > MAX_STR_LEN {
                            return Err(JsError::CapacityExceeded);
                        }
                        out[out_len..out_len + sep.len()].copy_from_slice(sep);
                        out_len += sep.len();
                    }
                    let elem = self.arrays[aid_usize][i];
                    let mut num_buf = [0u8; 24];
                    let elem_bytes: &[u8] = match elem {
                        JsValue::Number(n) => {
                            let nlen = format_i64_bytes(n, &mut num_buf);
                            &num_buf[..nlen]
                        }
                        JsValue::Undefined | JsValue::Null => b"",
                        _ => elem.as_str().as_bytes(),
                    };
                    if out_len + elem_bytes.len() > MAX_STR_LEN {
                        return Err(JsError::CapacityExceeded);
                    }
                    out[out_len..out_len + elem_bytes.len()].copy_from_slice(elem_bytes);
                    out_len += elem_bytes.len();
                }
                Ok(JsValue::string_from_slice(&out[..out_len]))
            }
            b"indexOf" => {
                if args_count < 1 {
                    return Err(JsError::TypeError);
                }
                let needle = self.eval_expr(parser, parser.args_pool[args_start])?;
                let len = self.array_lens[aid_usize] as usize;
                let start = if args_count >= 2 {
                    let pos = self
                        .eval_expr(parser, parser.args_pool[args_start + 1])?
                        .to_number();
                    if pos < 0 {
                        (len as i64 + pos).max(0) as usize
                    } else {
                        (pos as usize).min(len)
                    }
                } else {
                    0
                };
                for i in start..len {
                    if self.strict_eq(self.arrays[aid_usize][i], needle) {
                        return Ok(JsValue::Number(i as i64));
                    }
                }
                Ok(JsValue::Number(-1))
            }
            _ => Err(JsError::UnsupportedSyntax("unsupported array method")),
        }
    }

    fn eval_parse_int(
        &mut self,
        parser: &Parser,
        args_start: usize,
        args_count: usize,
    ) -> Result<JsValue, JsError> {
        if args_count < 1 {
            return Ok(JsValue::NaN);
        }
        let first = self.eval_expr(parser, parser.args_pool[args_start])?;
        let radix: i64 = if args_count >= 2 {
            let rval = self.eval_expr(parser, parser.args_pool[args_start + 1])?;
            if matches!(rval, JsValue::NaN) {
                0
            } else {
                rval.to_number()
            }
        } else {
            0
        };
        if radix != 0 && !(2..=36).contains(&radix) {
            return Ok(JsValue::NaN);
        }
        let mut num_buf = [0u8; 24];
        let raw: &[u8] = match first {
            JsValue::Number(n) => {
                let nlen = format_i64_bytes(n, &mut num_buf);
                &num_buf[..nlen]
            }
            JsValue::NaN | JsValue::Undefined | JsValue::Null | JsValue::Boolean(_) => {
                return Ok(JsValue::NaN);
            }
            _ => first.as_str().as_bytes(),
        };
        Ok(parse_int_bytes(raw, radix as u32)
            .map(JsValue::Number)
            .unwrap_or(JsValue::NaN))
    }

    fn eval_parse_float(
        &mut self,
        parser: &Parser,
        args_start: usize,
        args_count: usize,
    ) -> Result<JsValue, JsError> {
        if args_count < 1 {
            return Ok(JsValue::NaN);
        }
        let first = self.eval_expr(parser, parser.args_pool[args_start])?;
        match first {
            JsValue::Number(n) => Ok(JsValue::Number(n)),
            JsValue::NaN | JsValue::Undefined | JsValue::Null | JsValue::Boolean(_) => {
                Ok(JsValue::NaN)
            }
            _ => Ok(parse_float_trunc_bytes(first.as_str().as_bytes())
                .map(JsValue::Number)
                .unwrap_or(JsValue::NaN)),
        }
    }

    fn eval_math_method(
        &mut self,
        parser: &Parser,
        method: &[u8],
        args_start: usize,
        args_count: usize,
    ) -> Result<JsValue, JsError> {
        match method {
            b"abs" => {
                if args_count < 1 {
                    return Ok(JsValue::NaN);
                }
                let val = self.eval_expr(parser, parser.args_pool[args_start])?;
                let Some(n) = to_finite_i64(&val) else {
                    return Ok(JsValue::NaN);
                };
                Ok(n.checked_abs()
                    .map(JsValue::Number)
                    .unwrap_or(JsValue::NaN))
            }
            b"floor" | b"ceil" => {
                if args_count < 1 {
                    return Ok(JsValue::NaN);
                }
                let val = self.eval_expr(parser, parser.args_pool[args_start])?;
                Ok(to_finite_i64(&val)
                    .map(JsValue::Number)
                    .unwrap_or(JsValue::NaN))
            }
            b"min" | b"max" => {
                if args_count == 0 {
                    return Ok(JsValue::NaN);
                }
                let is_min = method == b"min";
                let mut acc: Option<i64> = None;
                let mut saw_nan = false;
                for i in 0..args_count {
                    let val = self.eval_expr(parser, parser.args_pool[args_start + i])?;
                    if saw_nan {
                        continue;
                    }
                    let Some(n) = to_finite_i64(&val) else {
                        saw_nan = true;
                        continue;
                    };
                    acc = Some(match acc {
                        None => n,
                        Some(cur) => {
                            if is_min {
                                cur.min(n)
                            } else {
                                cur.max(n)
                            }
                        }
                    });
                }
                if saw_nan {
                    Ok(JsValue::NaN)
                } else {
                    Ok(acc.map(JsValue::Number).unwrap_or(JsValue::NaN))
                }
            }
            _ => Err(JsError::UnsupportedSyntax("unsupported Math method")),
        }
    }

    fn eval_json_method(
        &mut self,
        parser: &Parser,
        method: &[u8],
        args_start: usize,
        args_count: usize,
    ) -> Result<JsValue, JsError> {
        if method != b"stringify" {
            return Err(JsError::UnsupportedSyntax("unsupported JSON method"));
        }
        if args_count < 1 {
            return Ok(JsValue::Undefined);
        }
        let val = self.eval_expr(parser, parser.args_pool[args_start])?;
        if matches!(val, JsValue::Undefined | JsValue::Function(_)) {
            return Ok(JsValue::Undefined);
        }
        let mut out = [0u8; MAX_STR_LEN];
        let mut len = 0usize;
        self.json_stringify_into(val, &mut out, &mut len, 0)?;
        Ok(JsValue::string_from_slice(&out[..len]))
    }

    fn json_stringify_into(
        &self,
        val: JsValue,
        out: &mut [u8; MAX_STR_LEN],
        len: &mut usize,
        depth: usize,
    ) -> Result<(), JsError> {
        if depth > 8 {
            return Err(JsError::CapacityExceeded);
        }
        match val {
            JsValue::Null | JsValue::NaN | JsValue::Undefined | JsValue::Function(_) => {
                json_push_bytes(out, len, b"null")
            }
            JsValue::Boolean(true) => json_push_bytes(out, len, b"true"),
            JsValue::Boolean(false) => json_push_bytes(out, len, b"false"),
            JsValue::Number(n) => {
                let mut num_buf = [0u8; 24];
                let nlen = format_i64_bytes(n, &mut num_buf);
                json_push_bytes(out, len, &num_buf[..nlen])
            }
            JsValue::String(buf, slen) => {
                json_push_bytes(out, len, b"\"")?;
                for &b in &buf[..slen as usize] {
                    match b {
                        b'"' => json_push_bytes(out, len, b"\\\"")?,
                        b'\\' => json_push_bytes(out, len, b"\\\\")?,
                        b'\n' => json_push_bytes(out, len, b"\\n")?,
                        b'\r' => json_push_bytes(out, len, b"\\r")?,
                        b'\t' => json_push_bytes(out, len, b"\\t")?,
                        0x00..=0x1f => {
                            const HEX: &[u8; 16] = b"0123456789abcdef";
                            let esc = [
                                b'\\',
                                b'u',
                                b'0',
                                b'0',
                                HEX[(b >> 4) as usize],
                                HEX[(b & 0x0f) as usize],
                            ];
                            json_push_bytes(out, len, &esc)?;
                        }
                        _ => json_push_bytes(out, len, &[b])?,
                    }
                }
                json_push_bytes(out, len, b"\"")
            }
            JsValue::Array(aid) => {
                let aid_usize = aid as usize;
                if aid_usize >= self.array_count {
                    return Err(JsError::TypeError);
                }
                let count = self.array_lens[aid_usize] as usize;
                json_push_bytes(out, len, b"[")?;
                for i in 0..count {
                    if i > 0 {
                        json_push_bytes(out, len, b",")?;
                    }
                    self.json_stringify_into(self.arrays[aid_usize][i], out, len, depth + 1)?;
                }
                json_push_bytes(out, len, b"]")
            }
            JsValue::Element(_)
            | JsValue::ClassList(_)
            | JsValue::Event(_)
            | JsValue::Storage(_)
            | JsValue::Math
            | JsValue::Json => json_push_bytes(out, len, b"{}"),
        }
    }
}

fn json_push_bytes(
    out: &mut [u8; MAX_STR_LEN],
    len: &mut usize,
    bytes: &[u8],
) -> Result<(), JsError> {
    if *len + bytes.len() > MAX_STR_LEN {
        return Err(JsError::CapacityExceeded);
    }
    out[*len..*len + bytes.len()].copy_from_slice(bytes);
    *len += bytes.len();
    Ok(())
}

fn to_finite_i64(val: &JsValue) -> Option<i64> {
    match val {
        JsValue::Number(n) => Some(*n),
        JsValue::Boolean(b) => Some(i64::from(*b)),
        JsValue::Null => Some(0),
        JsValue::String(buf, len) => {
            let trimmed = trim_ascii_bytes(&buf[..*len as usize]);
            if trimmed.is_empty() {
                Some(0)
            } else {
                let s = core::str::from_utf8(trimmed).ok()?;
                parse_i64(s)
            }
        }
        _ => None,
    }
}

fn is_js_nan(val: &JsValue) -> bool {
    match val {
        JsValue::NaN | JsValue::Undefined => true,
        JsValue::Number(_) | JsValue::Boolean(_) | JsValue::Null => false,
        JsValue::String(buf, len) => {
            let trimmed = trim_ascii_bytes(&buf[..*len as usize]);
            if trimmed.is_empty() {
                return false;
            }
            core::str::from_utf8(trimmed)
                .ok()
                .and_then(parse_i64)
                .is_none()
        }
        _ => true,
    }
}

fn parse_int_bytes(raw: &[u8], mut radix: u32) -> Option<i64> {
    let s = trim_ascii_bytes(raw);
    if s.is_empty() {
        return None;
    }
    let mut i = 0usize;
    let mut neg = false;
    if s[i] == b'-' {
        neg = true;
        i += 1;
    } else if s[i] == b'+' {
        i += 1;
    }
    if radix == 0 {
        if i + 1 < s.len() && s[i] == b'0' && (s[i + 1] == b'x' || s[i + 1] == b'X') {
            radix = 16;
            i += 2;
        } else {
            radix = 10;
        }
    } else if radix == 16
        && i + 1 < s.len()
        && s[i] == b'0'
        && (s[i + 1] == b'x' || s[i + 1] == b'X')
    {
        i += 2;
    }
    if !(2..=36).contains(&radix) {
        return None;
    }
    let mut acc: i64 = 0;
    let mut any_digit = false;
    while i < s.len() {
        let b = s[i];
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'a'..=b'z' => (b - b'a' + 10) as u32,
            b'A'..=b'Z' => (b - b'A' + 10) as u32,
            _ => break,
        };
        if d >= radix {
            break;
        }
        any_digit = true;
        acc = acc.checked_mul(radix as i64)?;
        acc = if neg {
            acc.checked_sub(d as i64)?
        } else {
            acc.checked_add(d as i64)?
        };
        i += 1;
    }
    if any_digit {
        Some(acc)
    } else {
        None
    }
}

fn parse_float_trunc_bytes(raw: &[u8]) -> Option<i64> {
    let s = trim_ascii_bytes(raw);
    if s.is_empty() {
        return None;
    }
    let mut i = 0usize;
    let mut neg = false;
    if s[i] == b'-' {
        neg = true;
        i += 1;
    } else if s[i] == b'+' {
        i += 1;
    }
    let mut acc: i64 = 0;
    let mut int_digits = false;
    while i < s.len() && s[i].is_ascii_digit() {
        int_digits = true;
        acc = acc.checked_mul(10)?;
        let d = (s[i] - b'0') as i64;
        acc = if neg {
            acc.checked_sub(d)?
        } else {
            acc.checked_add(d)?
        };
        i += 1;
    }
    let mut frac_digits = false;
    if i < s.len() && s[i] == b'.' {
        i += 1;
        while i < s.len() && s[i].is_ascii_digit() {
            frac_digits = true;
            i += 1;
        }
    }
    if int_digits || frac_digits {
        Some(acc)
    } else {
        None
    }
}

fn is_valid_class_token(token: &[u8]) -> bool {
    !token.is_empty() && !token.iter().any(|b| b.is_ascii_whitespace())
}

fn count_class_tokens(classes: &[u8]) -> usize {
    let mut count = 0usize;
    let mut i = 0usize;
    while i < classes.len() {
        while i < classes.len() && classes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= classes.len() {
            break;
        }
        count += 1;
        while i < classes.len() && !classes[i].is_ascii_whitespace() {
            i += 1;
        }
    }
    count
}

fn class_list_contains(classes: &[u8], token: &[u8]) -> bool {
    if token.is_empty() {
        return false;
    }
    let mut i = 0usize;
    while i < classes.len() {
        while i < classes.len() && classes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= classes.len() {
            break;
        }
        let start = i;
        while i < classes.len() && !classes[i].is_ascii_whitespace() {
            i += 1;
        }
        if &classes[start..i] == token {
            return true;
        }
    }
    false
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn format_i64_bytes(n: i64, out: &mut [u8; 24]) -> usize {
    if n == 0 {
        out[0] = b'0';
        return 1;
    }
    let neg = n < 0;
    let mut mag: u64 = if neg {
        n.wrapping_neg() as u64
    } else {
        n as u64
    };
    let mut tmp = [0u8; 24];
    let mut tlen = 0usize;
    while mag > 0 {
        tmp[tlen] = b'0' + (mag % 10) as u8;
        mag /= 10;
        tlen += 1;
    }
    let mut pos = 0usize;
    if neg {
        out[pos] = b'-';
        pos += 1;
    }
    while tlen > 0 {
        tlen -= 1;
        out[pos] = tmp[tlen];
        pos += 1;
    }
    pos
}

fn has_all_classes(classes: &[u8], wanted: &[u8]) -> bool {
    let mut i = 0usize;
    let mut any = false;
    while i < wanted.len() {
        while i < wanted.len() && wanted[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= wanted.len() {
            break;
        }
        let start = i;
        while i < wanted.len() && !wanted[i].is_ascii_whitespace() {
            i += 1;
        }
        any = true;
        if !class_list_contains(classes, &wanted[start..i]) {
            return false;
        }
    }
    any
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SelectorCombinator {
    None,
    Descendant,
    Child,
}

const MAX_SEL_PARTS: usize = 16;

fn validate_selector_list(sel: &[u8]) -> Result<(), JsError> {
    if sel.is_empty() {
        return Err(JsError::TypeError);
    }
    // Check syntax of every comma-separated selector up front so non-matching
    // elements still surface syntax errors on invalid selectors.
    let mut i = 0usize;
    let mut bracket_depth = 0usize;
    let mut quote: u8 = 0;
    let mut start = 0usize;
    while i <= sel.len() {
        let at_end = i == sel.len();
        let b = if at_end { b',' } else { sel[i] };
        if quote != 0 {
            if b == quote && !at_end {
                quote = 0;
            }
            i += 1;
            continue;
        }
        if !at_end {
            if b == b'"' || b == b'\'' {
                quote = b;
                i += 1;
                continue;
            }
            if b == b'[' {
                bracket_depth += 1;
                i += 1;
                continue;
            }
            if b == b']' {
                if bracket_depth == 0 {
                    return Err(JsError::TypeError);
                }
                bracket_depth -= 1;
                i += 1;
                continue;
            }
            if bracket_depth == 0 && matches!(b, b':' | b'+' | b'~') {
                return Err(JsError::UnsupportedSyntax("unsupported querySelector syntax"));
            }
        }
        if at_end || (b == b',' && bracket_depth == 0) {
            let part = trim_ascii_bytes(&sel[start..i]);
            if part.is_empty() {
                return Err(JsError::TypeError);
            }
            let mut dummy_parts = [&b""[..]; MAX_SEL_PARTS];
            let mut dummy_combs = [SelectorCombinator::None; MAX_SEL_PARTS];
            let n = parse_complex_selector(part, &mut dummy_parts, &mut dummy_combs)?;
            for k in 0..n {
                validate_compound_selector(dummy_parts[k])?;
            }
            start = i + 1;
        }
        i += 1;
    }
    if quote != 0 || bracket_depth != 0 {
        return Err(JsError::TypeError);
    }
    Ok(())
}

fn parse_complex_selector<'a>(
    sel: &'a [u8],
    parts_out: &mut [&'a [u8]; MAX_SEL_PARTS],
    combs_out: &mut [SelectorCombinator; MAX_SEL_PARTS],
) -> Result<usize, JsError> {
    let mut count = 0usize;
    let mut i = 0usize;
    let mut pending_comb = SelectorCombinator::None;
    while i < sel.len() {
        while i < sel.len() && sel[i].is_ascii_whitespace() {
            if count > 0 && pending_comb == SelectorCombinator::None {
                pending_comb = SelectorCombinator::Descendant;
            }
            i += 1;
        }
        if i >= sel.len() {
            break;
        }
        if sel[i] == b'>' {
            if count == 0 || pending_comb == SelectorCombinator::Child {
                return Err(JsError::TypeError);
            }
            pending_comb = SelectorCombinator::Child;
            i += 1;
            while i < sel.len() && sel[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= sel.len() || sel[i] == b'>' {
                return Err(JsError::TypeError);
            }
            continue;
        }
        let start = i;
        let mut bracket_depth = 0usize;
        let mut quote: u8 = 0;
        while i < sel.len() {
            let b = sel[i];
            if quote != 0 {
                if b == quote {
                    quote = 0;
                }
                i += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                quote = b;
                i += 1;
                continue;
            }
            if b == b'[' {
                bracket_depth += 1;
                i += 1;
                continue;
            }
            if b == b']' && bracket_depth > 0 {
                bracket_depth -= 1;
                i += 1;
                continue;
            }
            if bracket_depth == 0 && (b.is_ascii_whitespace() || b == b'>') {
                break;
            }
            i += 1;
        }
        if count >= MAX_SEL_PARTS {
            return Err(JsError::CapacityExceeded);
        }
        parts_out[count] = &sel[start..i];
        combs_out[count] = pending_comb;
        count += 1;
        pending_comb = SelectorCombinator::None;
    }
    if count == 0 || pending_comb != SelectorCombinator::None {
        return Err(JsError::TypeError);
    }
    Ok(count)
}

fn is_selector_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn validate_compound_selector(comp: &[u8]) -> Result<(), JsError> {
    if comp.is_empty() {
        return Err(JsError::TypeError);
    }
    let mut i = 0usize;
    if comp[0] == b'*' {
        i = 1;
    } else if is_selector_ident_char(comp[0]) {
        while i < comp.len() && is_selector_ident_char(comp[i]) {
            i += 1;
        }
    }
    while i < comp.len() {
        match comp[i] {
            b'.' | b'#' => {
                i += 1;
                let start = i;
                while i < comp.len() && is_selector_ident_char(comp[i]) {
                    i += 1;
                }
                if i == start {
                    return Err(JsError::TypeError);
                }
            }
            b'[' => {
                let close = comp[i + 1..]
                    .iter()
                    .position(|&b| b == b']')
                    .map(|p| i + 1 + p)
                    .ok_or(JsError::TypeError)?;
                let inner = trim_ascii_bytes(&comp[i + 1..close]);
                if inner.is_empty() {
                    return Err(JsError::TypeError);
                }
                if let Some(eq) = inner.iter().position(|&b| b == b'=') {
                    let attr_name = trim_ascii_bytes(&inner[..eq]);
                    if attr_name.is_empty()
                        || !attr_name.iter().all(|&b| is_selector_ident_char(b))
                    {
                        return Err(JsError::UnsupportedSyntax("unsupported querySelector syntax"));
                    }
                } else if !inner.iter().all(|&b| is_selector_ident_char(b)) {
                    return Err(JsError::UnsupportedSyntax("unsupported querySelector syntax"));
                }
                i = close + 1;
            }
            _ => return Err(JsError::UnsupportedSyntax("unsupported querySelector syntax")),
        }
    }
    Ok(())
}

fn compound_matches_dom(dom: &Dom, node: NodeId, comp: &[u8]) -> bool {
    if !dom.node(node).is_element() || comp.is_empty() {
        return false;
    }
    let mut i = 0usize;
    if comp[0] == b'*' {
        i = 1;
    } else if is_selector_ident_char(comp[0]) {
        while i < comp.len() && is_selector_ident_char(comp[i]) {
            i += 1;
        }
        if !dom.tag(node).eq_ignore_ascii_case(&comp[..i]) {
            return false;
        }
    }
    while i < comp.len() {
        match comp[i] {
            b'.' => {
                i += 1;
                let start = i;
                while i < comp.len() && is_selector_ident_char(comp[i]) {
                    i += 1;
                }
                let classes = dom.attr(node, b"class").unwrap_or(b"");
                if !class_list_contains(classes, &comp[start..i]) {
                    return false;
                }
            }
            b'#' => {
                i += 1;
                let start = i;
                while i < comp.len() && is_selector_ident_char(comp[i]) {
                    i += 1;
                }
                if dom.attr(node, b"id") != Some(&comp[start..i]) {
                    return false;
                }
            }
            b'[' => {
                let Some(rel_close) = comp[i + 1..].iter().position(|&b| b == b']') else {
                    return false;
                };
                let close = i + 1 + rel_close;
                let inner = trim_ascii_bytes(&comp[i + 1..close]);
                if let Some(eq) = inner.iter().position(|&b| b == b'=') {
                    let attr_name = trim_ascii_bytes(&inner[..eq]);
                    let mut val = trim_ascii_bytes(&inner[eq + 1..]);
                    if val.len() >= 2
                        && ((val[0] == b'"' && val[val.len() - 1] == b'"')
                            || (val[0] == b'\'' && val[val.len() - 1] == b'\''))
                    {
                        val = &val[1..val.len() - 1];
                    }
                    if dom.attr(node, attr_name) != Some(val) {
                        return false;
                    }
                } else if !dom.has_attr(node, inner) {
                    return false;
                }
                i = close + 1;
            }
            _ => return false,
        }
    }
    true
}

fn complex_selector_matches_dom(dom: &Dom, node: NodeId, sel: &[u8]) -> Result<bool, JsError> {
    let mut parts = [&b""[..]; MAX_SEL_PARTS];
    let mut combs = [SelectorCombinator::None; MAX_SEL_PARTS];
    let n = parse_complex_selector(sel, &mut parts, &mut combs)?;
    if !compound_matches_dom(dom, node, parts[n - 1]) {
        return Ok(false);
    }
    let mut cur = node;
    let mut idx = n - 1;
    while idx > 0 {
        let comb = combs[idx];
        let wanted = parts[idx - 1];
        match comb {
            SelectorCombinator::Child => {
                let Some(parent) = dom.parent(cur) else {
                    return Ok(false);
                };
                if !compound_matches_dom(dom, parent, wanted) {
                    return Ok(false);
                }
                cur = parent;
            }
            SelectorCombinator::Descendant => {
                let mut anc = dom.parent(cur);
                let mut found = None;
                let mut guard = 0usize;
                while let Some(a) = anc {
                    if guard > dom.node_count() {
                        break;
                    }
                    guard += 1;
                    if compound_matches_dom(dom, a, wanted) {
                        found = Some(a);
                        break;
                    }
                    anc = dom.parent(a);
                }
                let Some(matched) = found else {
                    return Ok(false);
                };
                cur = matched;
            }
            SelectorCombinator::None => return Ok(false),
        }
        idx -= 1;
    }
    Ok(true)
}

fn selector_list_matches(dom: &Dom, node: NodeId, sel_list: &[u8]) -> Result<bool, JsError> {
    let mut i = 0usize;
    let mut bracket_depth = 0usize;
    let mut quote: u8 = 0;
    let mut start = 0usize;
    while i <= sel_list.len() {
        let at_end = i == sel_list.len();
        let b = if at_end { b',' } else { sel_list[i] };
        if quote != 0 {
            if b == quote && !at_end {
                quote = 0;
            }
            i += 1;
            continue;
        }
        if !at_end {
            if b == b'"' || b == b'\'' {
                quote = b;
                i += 1;
                continue;
            }
            if b == b'[' {
                bracket_depth += 1;
                i += 1;
                continue;
            }
            if b == b']' && bracket_depth > 0 {
                bracket_depth -= 1;
                i += 1;
                continue;
            }
        }
        if at_end || (b == b',' && bracket_depth == 0) {
            let part = trim_ascii_bytes(&sel_list[start..i]);
            if complex_selector_matches_dom(dom, node, part)? {
                return Ok(true);
            }
            start = i + 1;
        }
        i += 1;
    }
    Ok(false)
}

/// Executes an inline JavaScript snippet against the browser's DOM and returns whether DOM was mutated.
pub fn execute_script_with_mutations(
    script: &[u8],
    dom: &mut Dom,
    step_budget: usize,
) -> Result<(JsValue, bool), JsError> {
    let lexer = Lexer::new(script);
    let mut parser = Parser::new(lexer)?;
    let root = parser.parse_program()?;
    let mut runtime = JsRuntime::new(dom, step_budget);
    let val = runtime.eval_program(&parser, root)?;
    Ok((val, runtime.dom_mutated()))
}

/// Executes a script with the page's storage attached and returns whether the
/// DOM was mutated.
///
/// WHY the origin travels with the store: the script may only reach the
/// entries its own origin wrote, so the runtime is told which origin the
/// page was served from and asks the store for that origin alone.
/// Executes a script with the page's storage attached and reports whether the
/// DOM or persistent storage was mutated.
pub fn execute_script_with_storage_status(
    script: &[u8],
    dom: &mut Dom,
    step_budget: usize,
    storage: &mut crate::WebStorage,
    origin: &[u8],
) -> Result<(JsValue, bool, bool), JsError> {
    execute_script_with_storage_status_and_policy(script, dom, step_budget, storage, origin, None)
}

/// Executes a script with the page's storage and an explicit fetch policy attached,
/// reporting whether the DOM or persistent storage was mutated.
pub fn execute_script_with_storage_status_and_policy(
    script: &[u8],
    dom: &mut Dom,
    step_budget: usize,
    storage: &mut crate::WebStorage,
    origin: &[u8],
    fetch_policy: Option<JsFetchPolicy>,
) -> Result<(JsValue, bool, bool), JsError> {
    let lexer = Lexer::new(script);
    let mut parser = Parser::new(lexer)?;
    let root = parser.parse_program()?;
    let mut runtime = JsRuntime::with_storage(dom, step_budget, storage, origin);
    if let Some(policy) = fetch_policy {
        runtime = runtime.with_fetch_policy(policy);
    }
    let val = runtime.eval_program(&parser, root)?;
    Ok((val, runtime.dom_mutated(), runtime.storage_mutated()))
}

pub fn execute_script_with_mutations_and_storage(
    script: &[u8],
    dom: &mut Dom,
    step_budget: usize,
    storage: &mut crate::WebStorage,
    origin: &[u8],
) -> Result<(JsValue, bool), JsError> {
    execute_script_with_storage_status(script, dom, step_budget, storage, origin)
        .map(|(v, mutated, _)| (v, mutated))
}

/// Executes an inline JavaScript snippet against the browser's DOM.
pub fn execute_script(
    script: &[u8],
    dom: &mut Dom,
    step_budget: usize,
) -> Result<JsValue, JsError> {
    execute_script_with_mutations(script, dom, step_budget).map(|(v, _)| v)
}

/// Executes a script, then dispatches `event` to listeners it registered.
///
/// WHY this exists beside `execute_script_with_mutations`: a page that wires
/// itself up with `addEventListener('DOMContentLoaded', ...)` does nothing
/// until that event is delivered. Running the program and then dispatching
/// the named event inside the same runtime is what makes such a page build
/// its content during load. Returns the program value and whether the DOM
/// was mutated (by the program or by a listener).
pub fn execute_script_with_events(
    script: &[u8],
    dom: &mut Dom,
    step_budget: usize,
    event: &[u8],
) -> Result<(JsValue, bool), JsError> {
    execute_script_with_events_detailed(script, dom, step_budget, event).map(|(v, mutated, _)| (v, mutated))
}

/// Runs a script, dispatches `event`, and reports what the dispatch decided.
///
/// The third value says whether a handler called `preventDefault()`: the
/// event's default action was called off, and the page that asked for that
/// has to be told the request was handled rather than defaulted.
pub fn execute_script_with_events_detailed(
    script: &[u8],
    dom: &mut Dom,
    step_budget: usize,
    event: &[u8],
) -> Result<(JsValue, bool, bool), JsError> {
    let lexer = Lexer::new(script);
    let mut parser = Parser::new(lexer)?;
    let root = parser.parse_program()?;
    let mut runtime = JsRuntime::new(dom, step_budget);
    let val = runtime.eval_program(&parser, root)?;
    let default_prevented = runtime.dispatch_event(&parser, event)?;
    runtime.fire_ready_timers(&parser)?;
    Ok((val, runtime.dom_mutated(), default_prevented))
}

/// Runs a script, dispatches `event`, and reports what the run left behind.
///
/// The timers the run did not fire are reported so the caller can run them
/// when their delay has passed.
pub fn execute_script_reporting(
    script: &[u8],
    dom: &mut Dom,
    step_budget: usize,
    event: &[u8],
) -> Result<ScriptRun, JsError> {
    let lexer = Lexer::new(script);
    let mut parser = Parser::new(lexer)?;
    let root = parser.parse_program()?;
    let mut runtime = JsRuntime::new(dom, step_budget);
    let value = runtime.eval_program(&parser, root)?;
    let default_prevented = runtime.dispatch_event(&parser, event)?;
    runtime.fire_ready_timers(&parser)?;
    let (timers, timer_count) = runtime.pending_timers();
    Ok(ScriptRun {
        value,
        mutated: runtime.dom_mutated(),
        storage_mutated: runtime.storage_mutated(),
        default_prevented,
        timers,
        timer_count,
    })
}

/// Runs a script with the page's storage attached and reports what the run
/// left behind.
///
/// WHY the origin travels with the store: the page may only reach the
/// entries its own origin wrote, so the runtime is told which origin the
/// page was served from and asks the store for that origin alone.
pub fn execute_script_reporting_with_storage(
    script: &[u8],
    dom: &mut Dom,
    step_budget: usize,
    event: &[u8],
    storage: &mut crate::WebStorage,
    origin: &[u8],
) -> Result<ScriptRun, JsError> {
    execute_script_reporting_with_storage_and_policy(
        script,
        dom,
        step_budget,
        event,
        storage,
        origin,
        None,
    )
}

/// Runs a script with the page's storage and an explicit fetch policy attached,
/// reporting what the run left behind.
pub fn execute_script_reporting_with_storage_and_policy(
    script: &[u8],
    dom: &mut Dom,
    step_budget: usize,
    event: &[u8],
    storage: &mut crate::WebStorage,
    origin: &[u8],
    fetch_policy: Option<JsFetchPolicy>,
) -> Result<ScriptRun, JsError> {
    let lexer = Lexer::new(script);
    let mut parser = Parser::new(lexer)?;
    let root = parser.parse_program()?;
    let mut runtime = JsRuntime::with_storage(dom, step_budget, storage, origin);
    if let Some(policy) = fetch_policy {
        runtime = runtime.with_fetch_policy(policy);
    }
    let value = runtime.eval_program(&parser, root)?;
    let default_prevented = runtime.dispatch_event(&parser, event)?;
    runtime.fire_ready_timers(&parser)?;
    let (timers, timer_count) = runtime.pending_timers();
    Ok(ScriptRun {
        value,
        mutated: runtime.dom_mutated(),
        storage_mutated: runtime.storage_mutated(),
        default_prevented,
        timers,
        timer_count,
    })
}

/// Runs a script, optionally attaching storage, dispatches `event`, and
/// captures any `addEventListener` registrations into `persisted` so later
/// user interactions (`click`, `submit`, `input`, `change`) can replay them.
pub fn execute_script_reporting_with_listeners(
    script: &[u8],
    dom: &mut Dom,
    step_budget: usize,
    event: &[u8],
    storage: Option<(&mut crate::WebStorage, &[u8])>,
    persisted: &mut PersistedListeners,
) -> Result<ScriptRun, JsError> {
    execute_script_reporting_with_listeners_and_policy(
        script,
        dom,
        step_budget,
        event,
        storage,
        persisted,
        None,
    )
}

/// Runs a script with optional storage and an explicit fetch policy, dispatches
/// `event`, and captures any `addEventListener` registrations into `persisted`.
pub fn execute_script_reporting_with_listeners_and_policy(
    script: &[u8],
    dom: &mut Dom,
    step_budget: usize,
    event: &[u8],
    storage: Option<(&mut crate::WebStorage, &[u8])>,
    persisted: &mut PersistedListeners,
    fetch_policy: Option<JsFetchPolicy>,
) -> Result<ScriptRun, JsError> {
    let lexer = Lexer::new(script);
    let mut parser = Parser::new_with_anon_offset(lexer, persisted.anon_count)?;
    let root = parser.parse_program()?;
    let mut runtime = match storage {
        Some((store, origin)) => JsRuntime::with_storage(dom, step_budget, store, origin),
        None => JsRuntime::new(dom, step_budget),
    };
    if let Some(policy) = fetch_policy {
        runtime = runtime.with_fetch_policy(policy);
    }
    let value = runtime.eval_program(&parser, root)?;
    let default_prevented = runtime.dispatch_event(&parser, event)?;
    runtime.fire_ready_timers(&parser)?;
    let (timers, timer_count) = runtime.pending_timers();
    persisted.capture_from_runtime(&runtime, script, parser.anon_count)?;
    Ok(ScriptRun {
        value,
        mutated: runtime.dom_mutated(),
        storage_mutated: runtime.storage_mutated(),
        default_prevented,
        timers,
        timer_count,
    })
}

/// Dispatches `event` (e.g. `b"click"`, `b"submit"`, `b"input"`, `b"change"`)
/// on `target` against previously captured [`PersistedListeners`].
pub fn dispatch_persisted_listener(
    persisted: &mut PersistedListeners,
    target: NodeId,
    event: &[u8],
    dom: &mut Dom,
    step_budget: usize,
    storage: Option<(&mut crate::WebStorage, &[u8])>,
) -> Result<PersistedDispatchResult, JsError> {
    dispatch_persisted_listener_with_policy(
        persisted,
        target,
        event,
        dom,
        step_budget,
        storage,
        None,
    )
}

/// Dispatches `event` on `target` against previously captured [`PersistedListeners`]
/// with an explicit fetch policy attached to the runtime.
pub fn dispatch_persisted_listener_with_policy(
    persisted: &mut PersistedListeners,
    target: NodeId,
    event: &[u8],
    dom: &mut Dom,
    step_budget: usize,
    storage: Option<(&mut crate::WebStorage, &[u8])>,
    fetch_policy: Option<JsFetchPolicy>,
) -> Result<PersistedDispatchResult, JsError> {
    if !persisted.has_listener(dom, target, event) {
        return Ok(PersistedDispatchResult::default());
    }
    let script_slice = &persisted.script[..persisted.script_len];
    let mut parser = Parser::new(Lexer::new(script_slice))?;
    let _root = parser.parse_program()?;
    let mut runtime = match storage {
        Some((store, origin)) => JsRuntime::with_storage(dom, step_budget, store, origin),
        None => JsRuntime::new(dom, step_budget),
    };
    if let Some(policy) = fetch_policy {
        runtime = runtime.with_fetch_policy(policy);
    }
    for i in 0..persisted.var_count {
        let v = persisted.vars[i];
        runtime.set_var(&v.name[..v.name_len as usize], v.val)?;
    }
    runtime.eval_persisted_functions(&parser)?;
    for i in 0..persisted.count {
        let entry = persisted.entries[i];
        let elen = entry.event_len as usize;
        if elen != event.len() || &entry.event[..elen] != event {
            continue;
        }
        let Some(fn_id) = runtime.function_by_name(&entry.handler[..entry.handler_len as usize])
        else {
            continue;
        };
        if runtime.listener_count >= MAX_LISTENERS {
            break;
        }
        runtime.listeners[runtime.listener_count] = JsListener {
            node: entry.node,
            event: entry.event,
            event_len: entry.event_len,
            fn_id,
            capture: entry.capture,
        };
        runtime.listener_count += 1;
    }
    let (default_prevented, fired) = runtime.dispatch_event_on_counted(&parser, target, event)?;
    runtime.fire_ready_timers(&parser)?;
    persisted.sync_vars_from_runtime(&runtime);
    Ok(PersistedDispatchResult {
        fired,
        mutated: runtime.dom_mutated(),
        storage_mutated: runtime.storage_mutated(),
        default_prevented,
    })
}

/// Runs a page's program far enough to define its functions, then calls the
/// named one.
///
/// WHY the definitions are made without running the page's other statements:
/// a timer callback is entered later, and running the page's top-level work
/// again would repeat work the page already did. The callback therefore
/// starts from the page's functions and not from the page's variables, and
/// a callback that needs a variable the page set up sees it as undefined.
pub fn execute_named_callback(
    script: &[u8],
    dom: &mut Dom,
    step_budget: usize,
    name: &[u8],
) -> Result<bool, JsError> {
    execute_named_callback_with_policy(script, dom, step_budget, name, None, None)
        .map(|(dom_mutated, _)| dom_mutated)
}

/// Runs a named callback with optional storage and an explicit fetch policy,
/// returning `(dom_mutated, storage_mutated)`.
pub fn execute_named_callback_with_policy(
    script: &[u8],
    dom: &mut Dom,
    step_budget: usize,
    name: &[u8],
    storage: Option<(&mut crate::WebStorage, &[u8])>,
    fetch_policy: Option<JsFetchPolicy>,
) -> Result<(bool, bool), JsError> {
    let lexer = Lexer::new(script);
    let mut parser = Parser::new(lexer)?;
    let root = parser.parse_program()?;
    let mut runtime = match storage {
        Some((store, origin)) => JsRuntime::with_storage(dom, step_budget, store, origin),
        None => JsRuntime::new(dom, step_budget),
    };
    if let Some(policy) = fetch_policy {
        runtime = runtime.with_fetch_policy(policy);
    }
    runtime.eval_declarations(&parser, root)?;
    let Some(handler) = runtime.function_by_name(name) else {
        return Err(JsError::ReferenceError);
    };
    runtime.invoke_function(&parser, handler, &[])?;
    Ok((runtime.dom_mutated(), runtime.storage_mutated()))
}

/// Runs a script with the page's storage attached, then dispatches `event`.
///
/// WHY the origin travels with the store: the page may only reach the
/// entries its own origin wrote, so the runtime is told which origin the
/// page was served from and asks the store for that origin alone.
pub fn execute_script_with_events_and_storage(
    script: &[u8],
    dom: &mut Dom,
    step_budget: usize,
    event: &[u8],
    storage: &mut crate::WebStorage,
    origin: &[u8],
) -> Result<(JsValue, bool, bool), JsError> {
    let lexer = Lexer::new(script);
    let mut parser = Parser::new(lexer)?;
    let root = parser.parse_program()?;
    let mut runtime = JsRuntime::with_storage(dom, step_budget, storage, origin);
    let val = runtime.eval_program(&parser, root)?;
    let default_prevented = runtime.dispatch_event(&parser, event)?;
    Ok((val, runtime.dom_mutated(), default_prevented))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lexer_tokens_and_delimiters() {
        let src = b"let count = 42; if (count == 42) { count = count + 1; }";
        let mut lexer = Lexer::new(src);
        let mut tokens = [TokenKind::Eof; 16];
        let mut count = 0;
        loop {
            let tok = lexer.next_token().expect("token valid");
            if tok.kind == TokenKind::Eof || count >= tokens.len() {
                break;
            }
            tokens[count] = tok.kind;
            count += 1;
        }
        assert_eq!(tokens[0], TokenKind::Let);
        assert_eq!(tokens[1], TokenKind::Ident);
        assert_eq!(tokens[2], TokenKind::Eq);
        assert_eq!(tokens[3], TokenKind::Number(42));
        assert_eq!(tokens[4], TokenKind::Semi);
        assert_eq!(tokens[5], TokenKind::If);
    }

    #[test]
    fn script_strings_decode_escapes_and_block_comments() {
        let mut dom = Dom::new();
        let result = execute_script(br#"/* heading */ "a\"b\n\u00e9\uD83D\uDE00";"#, &mut dom, 1000).unwrap();
        assert_eq!(result.as_str(), "a\"b\né😀");
        assert_eq!(execute_script(b"/* unterminated", &mut dom, 1000), Err(JsError::UnexpectedToken));
        assert_eq!(execute_script(br#""\xZZ";"#, &mut dom, 1000), Err(JsError::UnexpectedToken));
    }

    #[test]
    fn test_variable_assignment_and_arithmetic() {
        let mut dom = Dom::new();
        let src = b"let a = 10; let b = 20; let c = a * b + 5;";
        let res = execute_script(src, &mut dom, 1000).expect("script succeeds");
        assert_eq!(res, JsValue::Number(205));
    }

    #[test]
    fn strict_and_coercive_equality_are_distinct() {
        let mut dom = Dom::new();
        for (script, expected) in [
            (&b"1 === 1;"[..], true), (&b"1 !== '1';"[..], true),
            (&b"1 == '1';"[..], true), (&b"0 == '';"[..], true),
            (&b"null == undefined;"[..], true), (&b"null === undefined;"[..], false),
            (&b"0 == 'no';"[..], false), (&b"true == 1;"[..], true),
            (&b"let a = []; a === a;"[..], true),
        ] {
            assert_eq!(execute_script(script, &mut dom, 1000), Ok(JsValue::Boolean(expected)));
        }
    }

    #[test]
    fn logical_operators_short_circuit_and_return_operands() {
        let mut dom = Dom::new();
        assert_eq!(execute_script(b"0 && missingVariable;", &mut dom, 1000), Ok(JsValue::Number(0)));
        assert_eq!(execute_script(b"'ready' || missingVariable;", &mut dom, 1000), Ok(JsValue::string_from_slice(b"ready")));
        assert_eq!(execute_script(b"true && 42;", &mut dom, 1000), Ok(JsValue::Number(42)));
        assert_eq!(execute_script(b"false || 17;", &mut dom, 1000), Ok(JsValue::Number(17)));
        assert_eq!(execute_script(b"true && missingVariable;", &mut dom, 1000), Err(JsError::ReferenceError));
    }

    #[test]
    fn integer_overflow_does_not_panic_the_script_runtime() {
        let mut dom = Dom::new();
        assert_eq!(execute_script(b"let n = -9223372036854775807 - 1; -n;", &mut dom, 1000), Err(JsError::TypeError));
        assert_eq!(execute_script(b"let n = -9223372036854775807 - 1; n / -1;", &mut dom, 1000), Err(JsError::TypeError));
        assert_eq!(execute_script(b"let n = -9223372036854775807 - 1; n % -1;", &mut dom, 1000), Err(JsError::TypeError));
    }

    #[test]
    fn test_conditional_execution() {
        let mut dom = Dom::new();
        let src = b"let x = 5; let result = 0; if (x > 3) { result = 100; } else { result = 50; }";
        let res = execute_script(src, &mut dom, 1000).expect("script succeeds");
        assert_eq!(res, JsValue::Number(100));
    }

    #[test]
    fn test_step_budget_exhaustion_on_infinite_loop() {
        let mut dom = Dom::new();
        let src = b"let i = 0; while (true) { i = i + 1; }";
        let err = execute_script(src, &mut dom, 50).expect_err("must exhaust budget");
        assert_eq!(err, JsError::StepBudgetExhausted);
    }

    #[test]
    fn test_deeply_nested_expression_is_bounded_not_stack_exhaustion() {
        // A hostile page nesting 20_000 parens deep used to drive unbounded
        // parse_expr recursion (stack exhaustion); it must be refused through
        // the parse-depth budget instead of crashing the parser.
        let mut src = [0u8; 40_002];
        let half = src.len() / 2;
        for b in src[..half].iter_mut() {
            *b = b'(';
        }
        src[half] = b'1';
        for b in src[half + 1..].iter_mut() {
            *b = b')';
        }
        let mut dom = Dom::new();
        let err = execute_script(&src, &mut dom, usize::MAX).expect_err("deep nesting refused");
        assert_eq!(err, JsError::CapacityExceeded);
    }

    #[test]
    fn nested_statement_and_postfix_arguments_share_the_parse_budget() {
        let mut dom = Dom::new();
        let n = MAX_PARSE_DEPTH + 5;
        let mut blocks = [b'{'; (MAX_PARSE_DEPTH + 5) * 2 + 2];
        blocks[n] = b'1';
        blocks[n + 1] = b';';
        blocks[n + 2..].fill(b'}');
        assert_eq!(execute_script(&blocks, &mut dom, usize::MAX), Err(JsError::CapacityExceeded));

        let mut calls = [0; (MAX_PARSE_DEPTH + 5) * 3 + 2];
        for i in 0..n { calls[2*i..2*i+2].copy_from_slice(b"f("); }
        calls[2*n] = b'1';
        calls[2*n+1..3*n+1].fill(b')');
        calls[3*n+1] = b';';
        assert_eq!(execute_script(&calls, &mut dom, usize::MAX), Err(JsError::CapacityExceeded));
    }

    #[test]
    fn test_prefix_unary_recursion_is_bounded() {
        // `!!!!...!x` recursion: each unary prefix must count against the
        // nesting budget rather than recursing per-operator unbounded.
        let mut src = [0u8; 20_002];
        let bangs = src.len() - 2;
        for b in src[..bangs].iter_mut() {
            *b = b'!';
        }
        src[bangs] = b'1';
        src[bangs + 1] = b';';
        let mut dom = Dom::new();
        let err = execute_script(&src, &mut dom, usize::MAX).expect_err("unary chain refused");
        assert_eq!(err, JsError::CapacityExceeded);
    }

    #[test]
    fn test_unsupported_syntax_fails_truthfully() {
        let mut dom = Dom::new();
        let src = b"async function fetchUserData() { return null; }";
        let err = execute_script(src, &mut dom, 1000).expect_err("unsupported syntax");
        assert_eq!(err, JsError::UnsupportedSyntax("advanced ES6 syntax"));
    }

    #[test]
    fn test_dom_get_element_by_id_and_value() {
        let mut dom = Dom::new();
        dom.parse(b"<div><input id=\"username\" value=\"alice\"></input></div>");
        let src = b"let input = document.getElementById('username'); let val = input.value;";
        let res = execute_script(src, &mut dom, 1000).expect("DOM query succeeds");
        assert_eq!(res, JsValue::string_from_slice(b"alice"));
    }

    #[test]
    fn test_dom_set_element_property_mutation() {
        let mut dom = Dom::new();
        dom.parse(
            b"<div><input id=\"username\" value=\"alice\"></input><p id=\"status\">idle</p></div>",
        );
        assert!(dom.node_count() > 0);

        let src = b"let input = document.getElementById('username'); input.value = 'bob';";
        let res = execute_script(src, &mut dom, 1000).expect("mutation succeeds");
        let _ = res;

        // Verify mutated DOM attributes
        let mut found_input = false;
        for i in 0..dom.node_count() {
            let id = i as u16;
            if dom.attr(id, b"id") == Some(b"username") {
                assert_eq!(dom.attr(id, b"value"), Some(&b"bob"[..]));
                found_input = true;
            }
        }
        assert!(found_input);
    }

    /// A number written to an element property must reach the DOM as its
    /// decimal form.
    ///
    /// WHY this is its own case: the property was written through the
    /// engine's string view, and a number has no string view -- it rendered
    /// as the empty string. So `input.value = 5` silently blanked the field
    /// instead of putting "5" in it, and nothing said so.
    #[test]
    fn a_number_written_to_an_element_property_reaches_the_dom_as_digits() {
        let mut dom = Dom::new();
        dom.parse(b"<div><input id=\"quantity\"></input></div>");
        assert!(dom.node_count() > 0);

        execute_script(
            b"let field = document.getElementById('quantity'); field.value = 5;",
            &mut dom,
            1000,
        )
        .expect("the numeric write succeeds");

        let mut found = false;
        for i in 0..dom.node_count() {
            let id = i as u16;
            if dom.attr(id, b"id") == Some(b"quantity") {
                assert_eq!(
                    dom.attr(id, b"value"),
                    Some(&b"5"[..]),
                    "the number the script wrote is the value the DOM holds"
                );
                found = true;
            }
        }
        assert!(found, "the input the script wrote to is in the DOM");
    }

    /// A negative number written to an element property keeps its sign.
    ///
    /// WHY this is separate: the formatter takes the magnitude and prints the
    /// sign itself, and the smallest representable number has a magnitude that
    /// does not fit in the value it came from. A formatter that took the
    /// magnitude of a signed value naively would answer "9223372036854775808"
    /// for -9223372036854775808.
    #[test]
    fn a_negative_number_written_to_an_element_property_keeps_its_sign() {
        let mut dom = Dom::new();
        dom.parse(b"<div><input id=\"offset\"></input></div>");
        assert!(dom.node_count() > 0);

        execute_script(
            b"let field = document.getElementById('offset'); field.value = -42;",
            &mut dom,
            1000,
        )
        .expect("the negative write succeeds");

        let mut found = false;
        for i in 0..dom.node_count() {
            let id = i as u16;
            if dom.attr(id, b"id") == Some(b"offset") {
                assert_eq!(
                    dom.attr(id, b"value"),
                    Some(&b"-42"[..]),
                    "the sign the script wrote is the sign the DOM holds"
                );
                found = true;
            }
        }
        assert!(found, "the input the script wrote to is in the DOM");
    }

    #[test]
    fn test_string_concatenation() {
        let mut dom = Dom::new();
        let src = b"let greeting = 'Hello ' + 'World';";
        let res = execute_script(src, &mut dom, 1000).expect("string cat succeeds");
        assert_eq!(res.as_str(), "Hello World");
    }

    #[test]
    fn test_function_declaration_and_call() {
        let mut dom = Dom::new();
        let src = b"function add(x, y) { return x + y; } let sum = add(15, 27);";
        let res = execute_script(src, &mut dom, 1000).expect("function execution succeeds");
        assert_eq!(res, JsValue::Number(42));
    }

    #[test]
    fn test_array_literal_indexing_and_length() {
        let mut dom = Dom::new();
        let src = b"let arr = [10, 20, 30]; let first = arr[0]; let len = arr.length; let sum = first + len;";
        let res = execute_script(src, &mut dom, 1000).expect("array operations succeed");
        assert_eq!(res, JsValue::Number(13));
    }

    #[test]
    fn test_mutation_detection() {
        let mut dom = Dom::new();
        dom.parse(b"<div><p id=\"msg\">hello</p></div>");
        let src = b"let p = document.getElementById('msg'); p.textContent = 'world';";
        let (res, mutated) =
            execute_script_with_mutations(src, &mut dom, 1000).expect("script succeeds");
        let _ = res;
        assert!(mutated);
    }

    #[test]
    fn test_create_element_and_append_child_grow_dom_with_text() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body></body></html>");
        let before = dom.node_count();

        let src = b"var d=document.createElement('p'); d.textContent='hi'; document.body.appendChild(d);";
        let (_res, mutated) =
            execute_script_with_mutations(src, &mut dom, 1000).expect("DOM construction succeeds");
        assert!(mutated, "building nodes must report a DOM mutation");

        // The element and its text child were really allocated.
        assert!(
            dom.node_count() > before,
            "node_count must grow after createElement + textContent"
        );

        // The assigned text 'hi' is present in a text node in the tree.
        let mut found_text = false;
        for i in 0..dom.node_count() {
            let nid = i as NodeId;
            if dom.node(nid).is_text() && dom.text_of(nid) == b"hi" {
                found_text = true;
            }
        }
        assert!(found_text, "the assigned text 'hi' must be present in the DOM");

        // The created <p> is a child of <body>.
        let mut body = None;
        for i in 0..dom.node_count() {
            let nid = i as NodeId;
            if dom.node(nid).is_element() && dom.tag(nid).eq_ignore_ascii_case(b"body") {
                body = Some(nid);
            }
        }
        let body = body.expect("skeleton DOM has a body");
        let mut p_is_child = false;
        let mut child = dom.first_child(body);
        while let Some(c) = child {
            if dom.node(c).is_element() && dom.tag(c).eq_ignore_ascii_case(b"p") {
                p_is_child = true;
            }
            child = dom.next_sibling(c);
        }
        assert!(p_is_child, "the created <p> must be appended under <body>");
    }

    #[test]
    fn test_add_event_listener_runs_on_dispatch_and_mutates() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body></body></html>");
        let before = dom.node_count();

        // A function is registered for DOMContentLoaded; the dispatch at the
        // end of the run must call it, and the handler builds a node.
        let src = b"function boot() { var s = document.createElement('p'); s.textContent = 'BOOTED'; document.body.appendChild(s); } document.addEventListener('DOMContentLoaded', boot);";
        let (_res, mutated) =
            execute_script_with_events(src, &mut dom, 1000, b"DOMContentLoaded")
                .expect("listener dispatch succeeds");
        assert!(mutated, "a listener that builds a node must report a mutation");
        assert!(
            dom.node_count() > before,
            "the dispatched listener must allocate the element and its text"
        );

        let mut found = false;
        for i in 0..dom.node_count() {
            let nid = i as NodeId;
            if dom.node(nid).is_text() && dom.text_of(nid) == b"BOOTED" {
                found = true;
            }
        }
        assert!(found, "the listener's text 'BOOTED' must be in the DOM");
    }

    #[test]
    fn test_event_dispatch_only_fires_matching_listeners() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body></body></html>");
        let before = dom.node_count();

        // Registered for 'click', but the dispatched event is 'load': the
        // handler must NOT run, so the DOM is unchanged.
        let src = b"function onClick() { var s = document.createElement('p'); s.textContent = 'CLICKED'; document.body.appendChild(s); } document.addEventListener('click', onClick);";
        let (_res, mutated) =
            execute_script_with_events(src, &mut dom, 1000, b"load")
                .expect("non-matching dispatch succeeds");
        assert!(!mutated, "a non-matching event must not run the handler");
        assert_eq!(
            dom.node_count(),
            before,
            "no node may be added when the event name does not match"
        );
    }

    #[test]
    fn test_multi_attribute_set_attr_and_get_element_by_id() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body><p class=\"card\">init</p><span id=\"other\">x</span></body></html>");
        let src = b"var list = document.getElementsByTagName('p'); \
                    var p = list[0]; \
                    p.id = 'target'; \
                    p.textContent = 'updated'; \
                    var resolved = document.getElementById('target'); \
                    var result = resolved.id + ':' + resolved.textContent;";
        let (res, mutated) =
            execute_script_with_mutations(src, &mut dom, 2000).expect("script succeeds");
        assert!(mutated);
        assert_eq!(res.as_str(), "target:updated");
        let other = (0..dom.node_count() as NodeId)
            .find(|&id| dom.attr(id, b"id") == Some(&b"other"[..]));
        assert!(other.is_some(), "neighbor element attribute must remain intact");
    }

    #[test]
    fn test_set_element_prop_fails_cleanly_on_attr_capacity_exhaustion() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body><p id=\"t\">keep</p></body></html>");
        let mut count = 0usize;
        'fill: while count < crate::layout::dom::MAX_ATTRS {
            let Some(n) = dom.create_element(b"span") else {
                break;
            };
            for _ in 0..8 {
                if count >= crate::layout::dom::MAX_ATTRS {
                    break 'fill;
                }
                let mut key = [b'k', b'0', b'0', b'0', b'0'];
                key[1] = b'0' + ((count / 1000) % 10) as u8;
                key[2] = b'0' + ((count / 100) % 10) as u8;
                key[3] = b'0' + ((count / 10) % 10) as u8;
                key[4] = b'0' + (count % 10) as u8;
                if !dom.set_attr(n, &key, b"v") {
                    break 'fill;
                }
                count += 1;
            }
        }
        let mut rt = JsRuntime::new(&mut dom, 1000);
        let t = rt.find_element_by_id(b"t").expect("target exists");
        let err = rt
            .set_element_prop(t, b"value", JsValue::string_from_slice(b"new"))
            .expect_err("attribute capacity exhaustion must fail");
        assert_eq!(err, JsError::CapacityExceeded);
        assert!(!rt.dom_mutated(), "failed mutation must not mark runtime mutated");
        assert_eq!(dom.attr(t, b"id"), Some(&b"t"[..]));
        assert_eq!(dom.attr(t, b"value"), None);
    }

    #[test]
    fn test_checked_false_removes_attribute() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body><input id=\"cb\" type=\"checkbox\" checked></body></html>");
        let src = b"var cb = document.getElementById('cb'); \
                    var was = cb.checked; \
                    cb.checked = false; \
                    var now = cb.checked; \
                    was && !now;";
        let (res, mutated) =
            execute_script_with_mutations(src, &mut dom, 1000).expect("checked toggle succeeds");
        assert!(mutated);
        assert_eq!(res, JsValue::Boolean(true));
        let cb = (0..dom.node_count() as NodeId)
            .find(|&id| dom.attr(id, b"id") == Some(&b"cb"[..]))
            .expect("checkbox exists");
        assert!(!dom.has_attr(cb, b"checked"));
    }

    #[test]
    fn test_el_id_and_text_content_getters_and_detached_nodes() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body><div id=\"box\"><span>hello </span>world</div></body></html>");
        let src = b"var box = document.getElementById('box'); \
                    var d = document.createElement('p'); \
                    d.id = 'detached'; \
                    var ghost = document.getElementById('detached'); \
                    var ps = document.getElementsByTagName('p'); \
                    var ok_before = (ghost == null) && (ps.length == 0); \
                    document.body.appendChild(d); \
                    var found = document.getElementById('detached'); \
                    var ps_after = document.getElementsByTagName('p'); \
                    var ok_after = ps_after.length == 1; \
                    box.id + '|' + box.textContent + '|' + ok_before + '|' + found.id + '|' + ok_after;";
        let res = execute_script(src, &mut dom, 2000).expect("getters and detached checks succeed");
        assert_eq!(res.as_str(), "box|hello world|true|detached|true");
    }

    #[test]
    fn test_listener_targeted_by_node() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body><button id=\"b\">Go</button></body></html>");
        let before = dom.node_count();
        let src = b"function onBtn() { var p = document.createElement('p'); p.textContent = 'WRONG'; document.body.appendChild(p); } \
                    var b = document.getElementById('b'); \
                    b.addEventListener('DOMContentLoaded', onBtn);";
        let (_res, mutated) =
            execute_script_with_events(src, &mut dom, 1000, b"DOMContentLoaded")
                .expect("dispatch succeeds");
        assert!(!mutated, "element listener must not fire on document DOMContentLoaded");
        assert_eq!(dom.node_count(), before);
    }

    #[test]
    fn test_remove_event_listener_prevents_dispatch() {
        // Without removeEventListener the script errors with UnsupportedSyntax
        // and the .expect panics; with it, the removed handler must not run.
        let mut dom = Dom::new();
        dom.parse(b"<html><body></body></html>");
        let before = dom.node_count();
        let src = b"function boot() { var s = document.createElement('p'); s.textContent = 'BOOTED'; document.body.appendChild(s); } document.addEventListener('DOMContentLoaded', boot); document.removeEventListener('DOMContentLoaded', boot);";
        let (_res, mutated) =
            execute_script_with_events(src, &mut dom, 1000, b"DOMContentLoaded")
                .expect("removeEventListener dispatch succeeds");
        assert!(!mutated, "a removed listener must not run on dispatch");
        assert_eq!(dom.node_count(), before, "a removed listener must not mutate the DOM");
    }

    /// Runs a script and dispatches `event` on the element with that id.
    ///
    /// WHY a helper: the phase rules only show themselves when the event is
    /// dispatched on a node below the root, so the tests need the element the
    /// page names rather than the document.
    fn dispatch_on_element(
        src: &[u8],
        dom: &mut Dom,
        element_id: &[u8],
        event: &[u8],
    ) -> Result<(JsValue, bool), JsError> {
        let lexer = Lexer::new(src);
        let mut parser = Parser::new(lexer)?;
        let root = parser.parse_program()?;
        let mut runtime = JsRuntime::new(dom, 2000);
        runtime.eval_program(&parser, root)?;
        let target = runtime
            .find_element_by_id(element_id)
            .ok_or(JsError::ReferenceError)?;
        let prevented = runtime.dispatch_event_on(&parser, target, event)?;
        let order = runtime.get_var(b"order").unwrap_or(JsValue::Undefined);
        Ok((order, prevented))
    }

    #[test]
    fn a_capture_listener_runs_before_the_target_and_the_bubble_listener() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body><div id=\"outer\"><div id=\"inner\"></div></div></body></html>");
        let src = b"var order = '-'; \
                    function outerCapture() { order = order + 'C'; } \
                    function outerBubble() { order = order + 'B'; } \
                    function innerHandler() { order = order + 'I'; } \
                    var outer = document.getElementById('outer'); \
                    var inner = document.getElementById('inner'); \
                    outer.addEventListener('click', outerCapture, true); \
                    outer.addEventListener('click', outerBubble); \
                    inner.addEventListener('click', innerHandler);";
        let (order, prevented) =
            dispatch_on_element(src, &mut dom, b"inner", b"click").expect("dispatch succeeds");
        assert_eq!(
            order.as_str(), "-CIB",
            "the capture phase runs while the event travels down, the target runs next, and the bubble phase runs last"
        );
        assert!(!prevented, "a handler that says nothing must not prevent the default");
    }

    #[test]
    fn a_capture_listener_that_stops_the_event_keeps_the_target_from_running() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body><div id=\"outer\"><div id=\"inner\"></div></div></body></html>");
        let src = b"var order = '-'; \
                    function stopper(e) { order = order + 'S'; e.stopPropagation(); } \
                    function outerBubble() { order = order + 'B'; } \
                    function innerHandler() { order = order + 'I'; } \
                    var outer = document.getElementById('outer'); \
                    var inner = document.getElementById('inner'); \
                    outer.addEventListener('click', stopper, true); \
                    outer.addEventListener('click', outerBubble); \
                    inner.addEventListener('click', innerHandler);";
        let (order, prevented) =
            dispatch_on_element(src, &mut dom, b"inner", b"click").expect("dispatch succeeds");
        assert_eq!(
            order.as_str(), "-S",
            "a stopped event must not reach the target or the bubble phase"
        );
        assert!(!prevented);
    }

    #[test]
    fn a_handler_that_prevents_the_default_is_reported() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body><button id=\"go\">Go</button></body></html>");
        let src = b"var order = '-'; \
                    function onGo(e) { order = order + 'P'; e.preventDefault(); } \
                    var go = document.getElementById('go'); \
                    go.addEventListener('click', onGo);";
        let (order, prevented) =
            dispatch_on_element(src, &mut dom, b"go", b"click").expect("dispatch succeeds");
        assert_eq!(order.as_str(), "-P");
        assert!(
            prevented,
            "a handler that called preventDefault must be reported to the caller"
        );
    }

    #[test]
    fn a_handler_receives_the_event_it_was_called_for() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body><button id=\"go\">Go</button></body></html>");
        let src = b"var order = '-'; \
                    function onGo(e) { order = order + e.type; } \
                    var go = document.getElementById('go'); \
                    go.addEventListener('submit', onGo);";
        let (order, prevented) =
            dispatch_on_element(src, &mut dom, b"go", b"submit").expect("dispatch succeeds");
        assert_eq!(order.as_str(), "-submit", "the handler must receive the event it was called for");
        assert!(!prevented);
    }

    #[test]
    fn a_removed_capture_listener_does_not_run() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body><div id=\"outer\"><div id=\"inner\"></div></div></body></html>");
        let src = b"var order = '-'; \
                    function outerCapture() { order = order + 'C'; } \
                    function innerHandler() { order = order + 'I'; } \
                    var outer = document.getElementById('outer'); \
                    var inner = document.getElementById('inner'); \
                    outer.addEventListener('click', outerCapture, true); \
                    outer.removeEventListener('click', outerCapture, true); \
                    inner.addEventListener('click', innerHandler);";
        let (order, prevented) =
            dispatch_on_element(src, &mut dom, b"inner", b"click").expect("dispatch succeeds");
        assert_eq!(
            order.as_str(), "-I",
            "a removed capture listener must not run while the event travels down"
        );
        assert!(!prevented);
    }

    /// Runs a script with a storage attached and returns the program's value.
    fn run_with_storage(
        src: &[u8],
        dom: &mut Dom,
        storage: &mut crate::WebStorage,
        origin: &[u8],
    ) -> Result<JsValue, JsError> {
        let lexer = Lexer::new(src);
        let mut parser = Parser::new(lexer)?;
        let root = parser.parse_program()?;
        let mut runtime = JsRuntime::with_storage(dom, 2000, storage, origin);
        runtime.eval_program(&parser, root)
    }

    #[test]
    fn a_page_reads_back_the_storage_its_own_origin_wrote() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body></body></html>");
        let mut storage = crate::WebStorage::new();
        let src = b"var missing = localStorage.getItem('absent'); \
                    localStorage.setItem('name', 'interos'); \
                    var read = localStorage.getItem('name');";
        let res = run_with_storage(src, &mut dom, &mut storage, b"https://example.test")
            .expect("storage script succeeds");
        assert_eq!(res.as_str(), "interos");
        assert_eq!(
            storage.get(b"https://example.test", b"name", false),
            Some(&b"interos"[..]),
            "the entry belongs to the origin that wrote it"
        );
        assert_eq!(
            storage.get(b"https://example.test", b"absent", false),
            None,
            "a key that was never written has no value"
        );
    }

    #[test]
    fn another_origin_cannot_see_the_entries_of_this_one() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body></body></html>");
        let mut storage = crate::WebStorage::new();
        let src = b"localStorage.setItem('name', 'interos'); \
                    localStorage.setItem('shared', 'first');";
        run_with_storage(src, &mut dom, &mut storage, b"https://one.test").expect("first page writes");

        // A page served from another origin sees an empty store.
        let mut other_dom = Dom::new();
        other_dom.parse(b"<html><body></body></html>");
        let src = b"var seen = localStorage.getItem('shared'); \
                    var count = localStorage.length; \
                    (seen == null) && (count == 0);";
        let res = run_with_storage(
            src,
            &mut other_dom,
            &mut storage,
            b"https://two.test",
        )
        .expect("second page reads");
        assert_eq!(
            res.as_str(),
            "true",
            "another origin must not see this origin's entries"
        );

        // The first origin's entry is still there for the first origin.
        assert_eq!(
            storage.get(b"https://one.test", b"shared", false),
            Some(&b"first"[..])
        );
    }

    #[test]
    fn the_session_store_is_not_the_origins_own_store() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body></body></html>");
        let mut storage = crate::WebStorage::new();
        let src = b"localStorage.setItem('k', 'lasting'); \
                    sessionStorage.setItem('k', 'tab'); \
                    var lasting = localStorage.getItem('k'); \
                    var tab = sessionStorage.getItem('k'); \
                    lasting + '/' + tab;";
        let res = run_with_storage(src, &mut dom, &mut storage, b"https://example.test")
            .expect("storage script succeeds");
        assert_eq!(
            res.as_str(),
            "lasting/tab",
            "the tab's session store and the origin's store are separate"
        );
        assert_eq!(storage.get(b"https://example.test", b"k", true), Some(&b"tab"[..]));
        assert_eq!(
            storage.get(b"https://example.test", b"k", false),
            Some(&b"lasting"[..])
        );
    }

    #[test]
    fn a_page_with_no_storage_attached_is_told_the_store_is_missing() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body></body></html>");
        let src = b"localStorage.setItem('k', 'v');";
        let err = execute_script(src, &mut dom, 1000).expect_err("storage must not be invented");
        assert_eq!(
            err,
            JsError::TypeError,
            "a page with no store must fail rather than write into one that does not exist"
        );
    }

    #[test]
    fn a_timer_that_asked_to_wait_is_reported_rather_than_run_early() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body></body></html>");
        let src = b"function later() { var s = document.createElement('p'); s.textContent = 'LATE'; document.body.appendChild(s); } \
                    setTimeout(later, 250);";
        let run = execute_script_reporting(src, &mut dom, 2000, b"DOMContentLoaded")
            .expect("the page runs");
        assert_eq!(
            run.timer_count, 1,
            "the timer that is waiting has to be reported to the caller"
        );
        assert_eq!(&run.timers[0].function[..5], b"later");
        assert_eq!(run.timers[0].delay_ms, 250);
        assert!(
            !run.mutated,
            "a timer that has not come due must not have run the page's code"
        );
    }

    #[test]
    fn a_timer_with_no_delay_runs_after_the_page_has_loaded() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body></body></html>");
        let before = dom.node_count();
        let src = b"function soon() { var s = document.createElement('p'); s.textContent = 'SOON'; document.body.appendChild(s); } \
                    setTimeout(soon, 0);";
        let run = execute_script_reporting(src, &mut dom, 2000, b"DOMContentLoaded")
            .expect("the page runs");
        assert_eq!(run.timer_count, 0, "a timer that ran is not one still waiting");
        assert!(run.mutated, "a timer with no delay runs at the end of the run");
        assert!(dom.node_count() > before, "the callback built its node");
    }

    #[test]
    fn a_cancelled_timer_does_not_run_and_is_not_reported() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body></body></html>");
        let before = dom.node_count();
        let src = b"function soon() { var s = document.createElement('p'); s.textContent = 'SOON'; document.body.appendChild(s); } \
                    var id = setTimeout(soon, 0); \
                    clearTimeout(id);";
        let run = execute_script_reporting(src, &mut dom, 2000, b"DOMContentLoaded")
            .expect("the page runs");
        assert_eq!(run.timer_count, 0);
        assert!(!run.mutated, "a cancelled timer must not run the page's code");
        assert_eq!(dom.node_count(), before, "a cancelled timer must not touch the page");
    }

    #[test]
    fn a_named_callback_runs_the_pages_function_without_repeating_the_page() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body></body></html>");
        let src = b"var side = 0; \
                    function later() { var s = document.createElement('p'); s.textContent = 'LATE'; document.body.appendChild(s); } \
                    side = 1;";
        let before = dom.node_count();
        let mutated = execute_named_callback(src, &mut dom, 2000, b"later")
            .expect("the named callback runs");
        assert!(mutated, "the callback built its node");
        assert_eq!(dom.node_count(), before + 2, "the callback added its element and text");
    }

    #[test]
    fn persisted_click_listener_survives_across_runs_and_mutates_dom_and_storage() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body><button id=\"btn\">Tap</button><p id=\"out\">INIT</p></body></html>");
        let mut storage = crate::WebStorage::new();
        let mut persisted = PersistedListeners::new();
        let origin = b"https://app.test";

        let src = b"var taps = 0; \
                    var btn = document.getElementById('btn'); \
                    function onTap(e) { \
                        taps = taps + 1; \
                        var out = document.getElementById('out'); \
                        out.textContent = 'TAPS:' + taps; \
                        localStorage.setItem('taps', '' + taps); \
                    } \
                    btn.addEventListener('click', onTap);";
        let run = execute_script_reporting_with_listeners(
            src,
            &mut dom,
            DEFAULT_STEP_BUDGET,
            b"DOMContentLoaded",
            Some((&mut storage, origin)),
            &mut persisted,
        )
        .expect("initial script succeeds");
        assert!(!run.mutated, "click listener must not run on DOMContentLoaded");
        assert_eq!(persisted.len(), 1, "click listener must be persisted");

        let btn_node = (0..dom.node_count() as NodeId)
            .find(|&id| dom.attr(id, b"id") == Some(&b"btn"[..]))
            .expect("button exists");
        let out_node = (0..dom.node_count() as NodeId)
            .find(|&id| dom.attr(id, b"id") == Some(&b"out"[..]))
            .expect("output exists");

        // First simulated user tap in a fresh runtime
        let res1 = dispatch_persisted_listener(
            &mut persisted,
            btn_node,
            b"click",
            &mut dom,
            DEFAULT_STEP_BUDGET,
            Some((&mut storage, origin)),
        )
        .expect("first click dispatch succeeds");
        assert_eq!(res1.fired, 1);
        assert!(res1.mutated);
        assert!(res1.storage_mutated);
        assert_eq!(storage.get(origin, b"taps", false), Some(&b"1"[..]));
        let text1 = JsRuntime::new(&mut dom, 100).collect_text_content(out_node);
        assert_eq!(text1.as_str(), "TAPS:1");

        // Second simulated user tap retains incremented `taps` state
        let res2 = dispatch_persisted_listener(
            &mut persisted,
            btn_node,
            b"click",
            &mut dom,
            DEFAULT_STEP_BUDGET,
            Some((&mut storage, origin)),
        )
        .expect("second click dispatch succeeds");
        assert_eq!(res2.fired, 1);
        assert!(res2.mutated);
        assert!(res2.storage_mutated);
        assert_eq!(storage.get(origin, b"taps", false), Some(&b"2"[..]));
        let text2 = JsRuntime::new(&mut dom, 100).collect_text_content(out_node);
        assert_eq!(text2.as_str(), "TAPS:2");
    }

    #[test]
    fn persisted_anonymous_listener_supports_input_and_prevent_default() {
        let mut dom = Dom::new();
        dom.parse(b"<html><body><input id=\"q\" value=\"hi\"><a id=\"go\" href=\"https://x.test\">Go</a></body></html>");
        let mut storage = crate::WebStorage::new();
        let mut persisted = PersistedListeners::new();
        let origin = b"https://app.test";

        let src = b"var q = document.getElementById('q'); \
                    var go = document.getElementById('go'); \
                    q.addEventListener('input', function(e) { localStorage.setItem('q', q.value); }); \
                    go.addEventListener('click', function(e) { e.preventDefault(); });";
        execute_script_reporting_with_listeners(
            src,
            &mut dom,
            DEFAULT_STEP_BUDGET,
            b"DOMContentLoaded",
            Some((&mut storage, origin)),
            &mut persisted,
        )
        .expect("setup succeeds");
        assert_eq!(persisted.len(), 2);

        let q_node = (0..dom.node_count() as NodeId)
            .find(|&id| dom.attr(id, b"id") == Some(&b"q"[..]))
            .unwrap();
        let go_node = (0..dom.node_count() as NodeId)
            .find(|&id| dom.attr(id, b"id") == Some(&b"go"[..]))
            .unwrap();

        let input_res = dispatch_persisted_listener(
            &mut persisted,
            q_node,
            b"input",
            &mut dom,
            DEFAULT_STEP_BUDGET,
            Some((&mut storage, origin)),
        )
        .expect("input dispatch succeeds");
        assert_eq!(input_res.fired, 1);
        assert!(input_res.storage_mutated);
        assert_eq!(storage.get(origin, b"q", false), Some(&b"hi"[..]));

        let click_res = dispatch_persisted_listener(
            &mut persisted,
            go_node,
            b"click",
            &mut dom,
            DEFAULT_STEP_BUDGET,
            Some((&mut storage, origin)),
        )
        .expect("click dispatch succeeds");
        assert_eq!(click_res.fired, 1);
        assert!(click_res.default_prevented);
    }

    #[test]
    fn script_fetch_policy_allows_same_origin_and_relative_urls() {
        let csp = crate::http::CspPolicy::parse(b"default-src 'self'");
        let policy = JsFetchPolicy::new(b"https://app.test/dashboard", Some(csp));

        assert_eq!(
            policy.check_request(b"HTTPS://App.Test:443/api/profile"),
            JsFetchDecision::AllowSameOrigin
        );
        assert_eq!(
            policy.check_request(b"/api/items?page=2"),
            JsFetchDecision::AllowSameOrigin
        );
        assert!(policy
            .check_response(b"/api/items", b"HTTP/1.1 200 OK\r\n\r\n{}", false)
            .is_allowed());
    }

    #[test]
    fn script_fetch_policy_enforces_csp_connect_src_and_default_src() {
        let page = b"https://app.test/index.html";

        // connect-src overrides default-src
        let connect_csp =
            crate::http::CspPolicy::parse(b"default-src 'none'; connect-src 'self' https://api.app.test");
        let gate = JsFetchPolicy::new(page, Some(connect_csp));
        assert_eq!(
            gate.check_request(b"https://app.test/data.json"),
            JsFetchDecision::AllowSameOrigin
        );
        assert_eq!(
            gate.check_request(b"https://api.app.test/v1"),
            JsFetchDecision::RequireCorsCheck
        );
        assert_eq!(
            gate.check_request(b"https://evil.test/steal"),
            JsFetchDecision::DenyCspConnectSrc
        );

        // default-src fallback when connect-src is absent
        let default_csp = crate::http::CspPolicy::parse(b"default-src 'self'");
        assert_eq!(
            evaluate_script_fetch_policy(
                page,
                b"https://other.test/api",
                Some(&default_csp),
                None,
                false,
            ),
            JsFetchDecision::DenyCspConnectSrc
        );
    }

    #[test]
    fn script_fetch_policy_enforces_cors_allow_and_deny_on_cross_origin() {
        let csp = crate::http::CspPolicy::parse(b"connect-src 'self' https://api.example.test");
        let policy = JsFetchPolicy::new(b"https://app.test/main", Some(csp));
        let target = b"https://api.example.test/v1/user";

        assert_eq!(policy.check_request(target), JsFetchDecision::RequireCorsCheck);

        // Missing ACAO header -> denied
        let missing_acao = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}";
        assert_eq!(
            policy.check_response(target, missing_acao, false),
            JsFetchDecision::DenyCors(crate::http::CorsOutcome::MissingAllowOrigin)
        );

        // Mismatched ACAO -> denied
        let wrong_origin =
            b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://other.test\r\n\r\n{}";
        assert_eq!(
            policy.check_response(target, wrong_origin, false),
            JsFetchDecision::DenyCors(crate::http::CorsOutcome::OriginMismatch)
        );

        // Wildcard with credentials -> denied
        let wildcard = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\n\r\n{}";
        assert_eq!(
            policy.check_response(target, wildcard, true),
            JsFetchDecision::DenyCors(crate::http::CorsOutcome::WildcardWithCredentials)
        );

        // Wildcard without credentials -> allowed
        let ok_anon = policy.check_response(target, wildcard, false);
        assert!(ok_anon.is_allowed());
        assert!(matches!(ok_anon, JsFetchDecision::AllowCrossOrigin(_)));

        // Exact origin + ACAC: true with credentials -> allowed
        let cred_resp = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://app.test\r\nAccess-Control-Allow-Credentials: true\r\nVary: Origin\r\n\r\n{}";
        let ok_cred = policy.check_response(target, cred_resp, true);
        assert!(ok_cred.is_allowed());
    }

    #[test]
    fn script_fetch_policy_rejects_opaque_and_non_network_origins() {
        assert_eq!(
            evaluate_script_fetch_policy(
                b"file:///tmp/local.html",
                b"https://api.test/data",
                None,
                None,
                false,
            ),
            JsFetchDecision::DenyInvalidOrigin
        );
        assert_eq!(
            evaluate_script_fetch_policy(
                b"https://app.test/index.html",
                b"javascript:alert(1)",
                None,
                None,
                false,
            ),
            JsFetchDecision::DenyInvalidOrigin
        );
        assert_eq!(
            evaluate_script_fetch_policy(
                b"https://app.test/index.html",
                b"file:///etc/passwd",
                None,
                None,
                false,
            ),
            JsFetchDecision::DenyInvalidOrigin
        );
    }

    #[test]
    fn storage_enforces_origin_parse_canonicalization_and_opaque_denial() {
        let mut storage = crate::WebStorage::new();
        let mut dom = Dom::new();
        dom.parse(b"<html><body></body></html>");

        // Write from unnormalized URL with uppercase host, default port, and path.
        run_with_storage(
            b"localStorage.setItem('token', 'abc'); sessionStorage.setItem('s', '1');",
            &mut dom,
            &mut storage,
            b"HTTPS://App.Test:443/login?next=/home",
        )
        .expect("canonical network origin may write storage");

        // Same canonical origin (lowercase, no port, different path) sees the entry.
        let same = run_with_storage(
            b"var t = localStorage.getItem('token'); var s = sessionStorage.getItem('s');",
            &mut dom,
            &mut storage,
            b"https://app.test/dashboard",
        )
        .expect("same canonical origin may read storage");
        assert_eq!(same, JsValue::string_from_slice(b"1"));
        assert_eq!(
            storage.get(b"https://app.test", b"token", false),
            Some(&b"abc"[..])
        );

        // Different scheme or port is isolated.
        let diff_scheme = run_with_storage(
            b"var t = localStorage.getItem('token');",
            &mut dom,
            &mut storage,
            b"http://app.test/dashboard",
        )
        .expect("http origin is isolated");
        assert_eq!(diff_scheme, JsValue::Null);

        let diff_port = run_with_storage(
            b"var t = localStorage.getItem('token');",
            &mut dom,
            &mut storage,
            b"https://app.test:8443/dashboard",
        )
        .expect("non-default port origin is isolated");
        assert_eq!(diff_port, JsValue::Null);

        // Opaque local/non-network origins cannot access localStorage or sessionStorage.
        let file_err = run_with_storage(
            b"localStorage.setItem('k', 'v');",
            &mut dom,
            &mut storage,
            b"file:///tmp/index.html",
        );
        assert!(file_err.is_err(), "file:// opaque origin must not access localStorage");

        let interos_err = run_with_storage(
            b"sessionStorage.setItem('k', 'v');",
            &mut dom,
            &mut storage,
            b"interos://settings",
        );
        assert!(
            interos_err.is_err(),
            "interos:// opaque origin must not access sessionStorage"
        );
    }

    #[test]
    fn js_runtime_fetch_enforces_same_origin_and_csp_connect_src() {
        let mut dom = Dom::new();
        let csp = crate::http::CspPolicy::parse(b"connect-src 'self'");

        // Same-origin relative and absolute requests are allowed by policy.
        let lexer = Lexer::new(b"fetch('/api/items'); fetch('https://app.test:443/v1');");
        let mut parser = Parser::new(lexer).unwrap();
        let root = parser.parse_program().unwrap();
        let mut rt = JsRuntime::new(&mut dom, 500)
            .with_fetch_policy(JsFetchPolicy::new(b"https://app.test/home", Some(csp)));
        rt.eval_program(&parser, root).expect("same-origin fetch passes policy");
        assert_eq!(rt.last_fetch_decision(), Some(JsFetchDecision::AllowSameOrigin));

        // Cross-origin fetch blocked by CSP connect-src 'self'.
        let lexer_bad = Lexer::new(b"fetch('https://evil.test/exfil');");
        let mut parser_bad = Parser::new(lexer_bad).unwrap();
        let root_bad = parser_bad.parse_program().unwrap();
        let mut rt_bad = JsRuntime::new(&mut dom, 500)
            .with_fetch_policy(JsFetchPolicy::new(b"https://app.test/home", Some(csp)));
        assert_eq!(rt_bad.eval_program(&parser_bad, root_bad), Err(JsError::SecurityError));
        assert_eq!(rt_bad.last_fetch_decision(), Some(JsFetchDecision::DenyCspConnectSrc));

        // Non-network scheme is refused as invalid origin.
        let lexer_scheme = Lexer::new(b"fetch('file:///etc/passwd');");
        let mut parser_scheme = Parser::new(lexer_scheme).unwrap();
        let root_scheme = parser_scheme.parse_program().unwrap();
        let mut rt_scheme = JsRuntime::new(&mut dom, 500)
            .with_fetch_policy(JsFetchPolicy::new(b"https://app.test/home", None));
        assert_eq!(rt_scheme.eval_program(&parser_scheme, root_scheme), Err(JsError::SecurityError));
        assert_eq!(rt_scheme.last_fetch_decision(), Some(JsFetchDecision::DenyInvalidOrigin));
    }

    #[test]
    fn js_fetch_redirect_enforces_csp_cors_downgrade_and_cross_origin_tainting() {
        let page = b"https://app.test/home";
        let csp = crate::http::CspPolicy::parse(
            b"connect-src 'self' https://api.test",
        );
        let policy = JsFetchPolicy::new(page, Some(csp));
        let mut next = [0u8; crate::http::MAX_URL_BYTES];

        // 1. Same-origin redirect remains AllowSameOrigin.
        let mut same_state = JsFetchRedirectState::new(b"https://app.test/v1");
        let (plan, decision) = policy
            .check_redirect_hop(
                b"https://app.test/v1",
                b"/v2",
                302,
                crate::http::HttpMethod::Get,
                None,
                false,
                &mut same_state,
                &mut next,
            )
            .expect("same-origin redirect allowed");
        assert_eq!(&next[..plan.next_len], b"https://app.test/v2");
        assert_eq!(decision, JsFetchDecision::AllowSameOrigin);
        assert!(!same_state.cross_origin_tainted);

        // 2. Redirect to host disallowed by CSP connect-src is blocked.
        let mut csp_state = JsFetchRedirectState::new(b"https://app.test/v1");
        assert_eq!(
            policy.check_redirect_hop(
                b"https://app.test/v1",
                b"https://evil.test/leak",
                302,
                crate::http::HttpMethod::Get,
                None,
                false,
                &mut csp_state,
                &mut next,
            ),
            Err(JsFetchDecision::DenyCspConnectSrc)
        );

        // 3. Cross-origin redirect response missing ACAO fails closed before following Location.
        let mut no_cors_state = JsFetchRedirectState::new(b"https://api.test/start");
        let no_acao_resp = b"HTTP/1.1 302 Found\r\nLocation: https://app.test/secret\r\n\r\n";
        assert_eq!(
            policy.check_redirect_hop(
                b"https://api.test/start",
                b"https://app.test/secret",
                302,
                crate::http::HttpMethod::Get,
                Some(no_acao_resp),
                false,
                &mut no_cors_state,
                &mut next,
            ),
            Err(JsFetchDecision::DenyCors(
                crate::http::CorsOutcome::MissingAllowOrigin
            ))
        );

        // 4. Cross-origin redirect with valid ACAO taint-marks chain even when bouncing back to page origin.
        let mut tainted_state = JsFetchRedirectState::new(b"https://api.test/start");
        let ok_resp = b"HTTP/1.1 302 Found\r\nAccess-Control-Allow-Origin: https://app.test\r\nLocation: https://app.test/secret\r\n\r\n";
        let (_, bounce_decision) = policy
            .check_redirect_hop(
                b"https://api.test/start",
                b"https://app.test/secret",
                302,
                crate::http::HttpMethod::Get,
                Some(ok_resp),
                false,
                &mut tainted_state,
                &mut next,
            )
            .expect("CORS-allowed redirect computes tainted decision");
        assert!(tainted_state.cross_origin_tainted);
        assert_eq!(bounce_decision, JsFetchDecision::RequireCorsCheck);

        // 5. HTTPS -> HTTP downgrade redirect is refused.
        let mut dg_state = JsFetchRedirectState::new(b"https://app.test/v1");
        assert_eq!(
            policy.check_redirect_hop(
                b"https://app.test/v1",
                b"http://app.test/v1",
                302,
                crate::http::HttpMethod::Get,
                None,
                false,
                &mut dg_state,
                &mut next,
            ),
            Err(JsFetchDecision::DenyInvalidOrigin)
        );
    }

    #[test]
    fn test_classlist_attributes_and_query_selector() {
        let mut dom = Dom::new();
        dom.parse(
            b"<html><body><div id=\"card\" class=\"panel active\" title=\"nav\">Hi</div>\
<p class=\"note\">Text</p></body></html>",
        );

        let script = b"
            var card = document.querySelector('#card');
            var note = document.querySelector('p.note');
            var miss = document.querySelector('.missing');
            var hadRole = card.hasAttribute('title');
            var role = card.getAttribute('title');
            card.setAttribute('data-state', 'open');
            card.removeAttribute('title');
            var hasRoleAfter = card.hasAttribute('title');
            var hasActive = card.classList.contains('active');
            card.classList.add('elevated');
            card.classList.remove('panel');
            var toggledOff = card.classList.toggle('active');
            var toggledOn = card.classList.toggle('pinned', true);
            var clsLen = card.classList.length;
            var clsName = card.className;
            var state = card.getAttribute('data-state');
        ";
        let lexer = Lexer::new(script);
        let mut parser = Parser::new(lexer).unwrap();
        let root = parser.parse_program().unwrap();
        let mut rt = JsRuntime::new(&mut dom, 2000);
        rt.eval_program(&parser, root).expect("dom helpers succeed");
        assert!(rt.dom_mutated());
        assert!(matches!(rt.get_var(b"note"), Some(JsValue::Element(_))));
        assert_eq!(rt.get_var(b"miss"), Some(JsValue::Null));
        assert_eq!(rt.get_var(b"hadRole"), Some(JsValue::Boolean(true)));
        assert_eq!(rt.get_var(b"role"), Some(JsValue::string_from_slice(b"nav")));
        assert_eq!(rt.get_var(b"hasRoleAfter"), Some(JsValue::Boolean(false)));
        assert_eq!(rt.get_var(b"hasActive"), Some(JsValue::Boolean(true)));
        assert_eq!(rt.get_var(b"toggledOff"), Some(JsValue::Boolean(false)));
        assert_eq!(rt.get_var(b"toggledOn"), Some(JsValue::Boolean(true)));
        assert_eq!(rt.get_var(b"clsLen"), Some(JsValue::Number(2)));
        assert_eq!(
            rt.get_var(b"clsName"),
            Some(JsValue::string_from_slice(b"elevated pinned"))
        );
        assert_eq!(
            rt.get_var(b"state"),
            Some(JsValue::string_from_slice(b"open"))
        );

        // Negative cases: invalid classList token, empty attr name, unsupported/empty selector.
        assert_eq!(
            execute_script(
                b"document.getElementById('card').classList.add('');",
                &mut dom,
                500
            ),
            Err(JsError::TypeError)
        );
        assert_eq!(
            execute_script(
                b"document.getElementById('card').classList.contains('a b');",
                &mut dom,
                500
            ),
            Err(JsError::TypeError)
        );
        assert_eq!(
            execute_script(
                b"document.getElementById('card').hasAttribute('');",
                &mut dom,
                500
            ),
            Err(JsError::TypeError)
        );
        assert_eq!(
            execute_script(b"document.querySelector('');", &mut dom, 500),
            Err(JsError::TypeError)
        );
        assert!(matches!(
            execute_script(b"document.querySelector('div:nth-child(2)');", &mut dom, 500),
            Err(JsError::UnsupportedSyntax(_))
        ));
    }

    #[test]
    fn test_query_selector_all_combinators_inner_html_nav_and_event_target() {
        let mut dom = Dom::new();
        dom.parse(
            b"<html><body>\
            <ul id=\"list\" class=\"menu\"><li class=\"item active\"><button type=\"button\">Go</button></li><li class=\"item\"><span>Two</span></li></ul>\
            <div id=\"box\"><p>Old</p></div>\
            </body></html>",
        );

        let script = b"
            var items = document.querySelectorAll('#list > li.item');
            var itemCount = items.length;
            var active = document.querySelector('li.item.active');
            var activeTag = active.tagName;
            var btn = document.querySelector('button[type=\"button\"]');
            var btnParent = btn.parentElement;
            var nextSib = active.nextElementSibling;
            var prevSib = nextSib.previousElementSibling;
            var firstKid = document.getElementById('list').firstElementChild;
            var lastKid = document.getElementById('list').lastElementChild;
            var kidsLen = document.getElementById('list').children.length;
            var byCls = document.getElementsByClassName('item');
            var byClsLen = byCls.length;
            active.classList.replace('active', 'selected');
            var hasSelected = active.classList.contains('selected');
            var box = document.getElementById('box');
            var oldHtml = box.innerHTML;
            box.innerHTML = '<span class=\"tag\">New</span>';
            var newTag = box.firstElementChild.tagName;
            var newText = box.firstElementChild.textContent;
        ";
        let lexer = Lexer::new(script);
        let mut parser = Parser::new(lexer).unwrap();
        let root = parser.parse_program().unwrap();
        let mut rt = JsRuntime::new(&mut dom, 4000);
        rt.eval_program(&parser, root).expect("extended DOM APIs succeed");
        assert_eq!(rt.get_var(b"itemCount"), Some(JsValue::Number(2)));
        assert_eq!(rt.get_var(b"activeTag"), Some(JsValue::string_from_slice(b"LI")));
        assert!(matches!(rt.get_var(b"btn"), Some(JsValue::Element(_))));
        assert_eq!(rt.get_var(b"btnParent"), rt.get_var(b"active"));
        assert_eq!(rt.get_var(b"prevSib"), rt.get_var(b"active"));
        assert_eq!(rt.get_var(b"firstKid"), rt.get_var(b"active"));
        assert_eq!(rt.get_var(b"lastKid"), rt.get_var(b"nextSib"));
        assert_eq!(rt.get_var(b"kidsLen"), Some(JsValue::Number(2)));
        assert_eq!(rt.get_var(b"byClsLen"), Some(JsValue::Number(2)));
        assert_eq!(rt.get_var(b"hasSelected"), Some(JsValue::Boolean(true)));
        assert_eq!(rt.get_var(b"oldHtml"), Some(JsValue::string_from_slice(b"<p>Old</p>")));
        assert_eq!(rt.get_var(b"newTag"), Some(JsValue::string_from_slice(b"SPAN")));
        assert_eq!(rt.get_var(b"newText"), Some(JsValue::string_from_slice(b"New")));

        // Verify event.target and event.currentTarget during event delegation / bubbling.
        let mut dom2 = Dom::new();
        dom2.parse(b"<div id=\"wrap\"><button id=\"btn\">Tap</button><p id=\"out\"></p></div>");
        let ev_script = b"
            function onWrap(e) {
                var out = document.getElementById('out');
                out.textContent = e.target.id + ':' + e.currentTarget.id + ':' + e.eventPhase;
            }
            var wrap = document.getElementById('wrap');
            wrap.addEventListener('click', onWrap);
        ";
        let btn_id = (0..dom2.node_count())
            .map(|i| i as NodeId)
            .find(|&n| dom2.attr(n, b"id") == Some(b"btn"))
            .unwrap();
        let out_id = (0..dom2.node_count())
            .map(|i| i as NodeId)
            .find(|&n| dom2.attr(n, b"id") == Some(b"out"))
            .unwrap();
        let mut persisted = PersistedListeners::new();
        execute_script_reporting_with_listeners(
            ev_script,
            &mut dom2,
            2000,
            b"DOMContentLoaded",
            None,
            &mut persisted,
        )
        .unwrap();
        let dispatch = dispatch_persisted_listener(&mut persisted, btn_id, b"click", &mut dom2, 2000, None).unwrap();
        assert_eq!(dispatch.fired, 1);
        let child_text = dom2.first_child(out_id).unwrap();
        assert_eq!(dom2.text_of(child_text), b"btn:wrap:3");
    }

    #[test]
    fn test_string_methods_positive_and_negative() {
        let mut dom = Dom::new();
        let script = b"
            var s = '  hello world  ';
            var t = s.trim();
            t === 'hello world'
                && t.startsWith('hello')
                && t.startsWith('world', 6)
                && !t.startsWith('world')
                && t.endsWith('world')
                && t.endsWith('hello', 5)
                && t.includes('lo wo')
                && !t.includes('hello', 3)
                && t.indexOf('world') === 6
                && t.indexOf('o', 5) === 7
                && t.indexOf('xyz') === -1;
        ";
        let val = execute_script(script, &mut dom, 1000).expect("string methods succeed");
        assert_eq!(val, JsValue::Boolean(true));

        // Negative cases: missing required argument -> TypeError.
        for bad in [
            &b"'abc'.includes();"[..],
            &b"'abc'.startsWith();"[..],
            &b"'abc'.endsWith();"[..],
            &b"'abc'.indexOf();"[..],
        ] {
            assert_eq!(execute_script(bad, &mut dom, 500), Err(JsError::TypeError));
        }
    }

    #[test]
    fn test_array_methods_positive_and_capacity() {
        let mut dom = Dom::new();
        let script = b"
            var a = [10, 20];
            var n = a.push(30, 40);
            var popped = a.pop();
            var joined = a.join('-');
            var idx = a.indexOf(20);
            var miss = a.indexOf(99);
            var empty = [];
            var emptyPop = empty.pop();
            n === 4 && popped === 40 && joined === '10-20-30'
                && idx === 1 && miss === -1 && emptyPop === undefined && a.length === 3;
        ";
        let val = execute_script(script, &mut dom, 1000).expect("array methods succeed");
        assert_eq!(val, JsValue::Boolean(true));

        // Negative case: push past MAX_ARRAY_ELEMS -> CapacityExceeded.
        let overflow_push = b"
            var arr = [];
            var i = 0;
            while (i < 20) {
                arr.push(i);
                i = i + 1;
            }
        ";
        assert_eq!(
            execute_script(overflow_push, &mut dom, 1000),
            Err(JsError::CapacityExceeded)
        );

        // Negative case: join exceeding MAX_STR_LEN (64) -> CapacityExceeded.
        let overflow_join = b"
            var arr = ['aaaaaaaaaa', 'bbbbbbbbbb', 'cccccccccc', 'dddddddddd', 'eeeeeeeeee', 'ffffffffff', 'gggggggggg'];
            arr.join(',');
        ";
        assert_eq!(
            execute_script(overflow_join, &mut dom, 1000),
            Err(JsError::CapacityExceeded)
        );

        // Negative case: indexOf without argument -> TypeError.
        assert_eq!(
            execute_script(b"[1, 2].indexOf();", &mut dom, 500),
            Err(JsError::TypeError)
        );
    }

    #[test]
    fn test_math_and_numeric_globals_positive_and_negative() {
        let mut dom = Dom::new();
        let script = b"
            var mOk = Math.abs(-7) === 7
                && Math.abs(5) === 5
                && Math.min(9, -3, 4) === -3
                && Math.max(9, -3, 4) === 9
                && Math.floor(-4) === -4
                && Math.ceil(12) === 12;
            var pOk = parseInt('  -42px') === -42
                && parseInt('ff', 16) === 255
                && parseInt('0x1a') === 26
                && parseInt('101', 2) === 5
                && parseFloat(' 19.75em ') === 19
                && parseFloat('-3.5') === -3;
            var nOk = !isNaN(42)
                && !isNaN('42')
                && isNaN(NaN)
                && isNaN(undefined)
                && isNaN('abc')
                && isNaN(parseInt('10', 1))
                && isNaN(parseInt('10', 37))
                && isNaN(parseInt('xyz'))
                && isNaN(parseFloat('xyz'))
                && isNaN(Math.abs(NaN))
                && isNaN(Math.min(1, NaN, 2))
                && isNaN(Math.max(1, 'bad'))
                && !(NaN === NaN);
            mOk && pOk && nOk;
        ";
        let val = execute_script(script, &mut dom, 2000).expect("math and numeric globals succeed");
        assert_eq!(val, JsValue::Boolean(true));

        assert!(matches!(
            execute_script(b"Math.sqrt(9);", &mut dom, 500),
            Err(JsError::UnsupportedSyntax(_))
        ));
    }

    #[test]
    fn test_json_stringify_positive_and_capacity() {
        let mut dom = Dom::new();
        let prim_script = b"
            JSON.stringify(42) === '42'
                && JSON.stringify(true) === 'true'
                && JSON.stringify(null) === 'null'
                && JSON.stringify(NaN) === 'null'
                && JSON.stringify(undefined) === undefined;
        ";
        assert_eq!(
            execute_script(prim_script, &mut dom, 1000),
            Ok(JsValue::Boolean(true))
        );

        let esc_script = br#"JSON.stringify('a"b\\c\nd') === '"a\\"b\\\\c\\nd"';"#;
        assert_eq!(
            execute_script(esc_script, &mut dom, 1000),
            Ok(JsValue::Boolean(true))
        );

        let arr_script =
            br#"JSON.stringify([1, 'x', true, [2, undefined]]) === '[1,"x",true,[2,null]]';"#;
        assert_eq!(
            execute_script(arr_script, &mut dom, 1000),
            Ok(JsValue::Boolean(true))
        );

        // Negative case: output exceeding MAX_STR_LEN (64) -> CapacityExceeded.
        let overflow = b"
            JSON.stringify(['aaaaaaaaaa', 'bbbbbbbbbb', 'cccccccccc', 'dddddddddd', 'eeeeeeeeee', 'ffffffffff']);
        ";
        assert_eq!(
            execute_script(overflow, &mut dom, 1000),
            Err(JsError::CapacityExceeded)
        );

        // Negative case: unsupported JSON method -> UnsupportedSyntax.
        assert!(matches!(
            execute_script(b"JSON.parse('{}');", &mut dom, 500),
            Err(JsError::UnsupportedSyntax(_))
        ));
    }

    #[test]
    fn a_classic_for_loop_builds_a_string_and_counts() {
        let mut dom = Dom::new();
        let src = b"
            let s = '';
            for (let i = 0; i < 5; i++) { s = s + i; }
            s;
        ";
        let val = execute_script(src, &mut dom, 500).expect("for loop succeeds");
        assert_eq!(val.as_str(), "01234");

        // The loop condition is re-checked each pass and the counter is
        // visible after the loop (the engine keeps variables flat, without
        // per-block scoping).
        let src = b"for (let i = 0; i < 3; i++) {} i;";
        assert_eq!(execute_script(src, &mut dom, 500), Ok(JsValue::Number(3)));
    }

    #[test]
    fn for_loop_clauses_are_independently_optional_and_assignment_capable() {
        let mut dom = Dom::new();
        // Empty init: the counter comes from an earlier declaration.
        let src = b"let i = 0; for (; i < 4; i = i + 1) {} i;";
        assert_eq!(execute_script(src, &mut dom, 500), Ok(JsValue::Number(4)));

        // Empty cond and empty update: the body does the work and breaks out.
        let src = b"
            let n = 0;
            for (;;) { n++; if (n >= 7) { break; } }
            n;
        ";
        assert_eq!(execute_script(src, &mut dom, 500), Ok(JsValue::Number(7)));

        // Descending loop with a compound-assign update clause.
        let src = b"for (let j = 10; j > 0; j -= 3) {} j;";
        assert_eq!(execute_script(src, &mut dom, 500), Ok(JsValue::Number(-2)));
    }

    #[test]
    fn break_exits_the_loop_and_continue_skips_one_iteration() {
        let mut dom = Dom::new();
        // break: only 0 + 1 + 2 accumulate; 3..9 never run.
        let src = b"
            let t = 0;
            for (let i = 0; i < 10; i++) {
                if (i == 3) { break; }
                t += i;
            }
            t;
        ";
        assert_eq!(execute_script(src, &mut dom, 500), Ok(JsValue::Number(3)));

        // continue: odd iterations are skipped but the loop still advances.
        let src = b"
            let s = '';
            for (let i = 0; i < 6; i++) {
                if (i % 2 == 1) { continue; }
                s = s + i;
            }
            s;
        ";
        assert_eq!(execute_script(src, &mut dom, 500), Ok(JsValue::string_from_slice(b"024")));
    }

    #[test]
    fn continue_in_a_for_still_runs_the_update_clause() {
        let mut dom = Dom::new();
        // If `continue` skipped the update clause this would loop forever
        // and die with StepBudgetExhausted; instead it terminates with the
        // counter past the condition.
        let src = b"
            let seen = 0;
            for (let i = 0; i < 3; i++) {
                seen++;
                if (i == 1) { continue; }
            }
            seen * 100 + i;
        ";
        assert_eq!(execute_script(src, &mut dom, 500), Ok(JsValue::Number(303)));
    }

    #[test]
    fn break_and_continue_work_inside_while_loops() {
        let mut dom = Dom::new();
        let src = b"
            let i = 0;
            let c = 0;
            while (true) {
                i++;
                if (i == 2) { continue; }
                if (i >= 5) { break; }
                c++;
            }
            c * 10 + i;
        ";
        assert_eq!(execute_script(src, &mut dom, 500), Ok(JsValue::Number(35)));
    }

    #[test]
    fn nested_loops_break_only_the_inner_one() {
        let mut dom = Dom::new();
        let src = b"
            let hits = 0;
            for (let i = 0; i < 3; i++) {
                for (let j = 0; j < 10; j++) {
                    if (j == 1) { break; }
                    hits++;
                }
            }
            hits;
        ";
        assert_eq!(execute_script(src, &mut dom, 500), Ok(JsValue::Number(3)));
    }

    #[test]
    fn a_for_loop_can_walk_an_array_by_index_and_length() {
        let mut dom = Dom::new();
        let src = b"
            let a = [10, 20, 30];
            let t = 0;
            for (let i = 0; i < a.length; i++) { t += a[i]; }
            t;
        ";
        assert_eq!(execute_script(src, &mut dom, 500), Ok(JsValue::Number(60)));
    }

    #[test]
    fn compound_assignment_operators_match_their_expanded_forms() {
        let mut dom = Dom::new();
        let src = b"
            let x = 10;
            x += 5;   // 15
            x -= 3;   // 12
            x *= 2;   // 24
            x /= 4;   // 6
            x %= 5;   // 1
            x;
        ";
        assert_eq!(execute_script(src, &mut dom, 500), Ok(JsValue::Number(1)));

        // String targets concatenate, exactly like `s = s + '...'`.
        let src = b"let s = 'a'; s += 'b'; s += 1; s;";
        assert_eq!(execute_script(src, &mut dom, 500), Ok(JsValue::string_from_slice(b"ab1")));

        // The statement yields the assigned value.
        let src = b"let y = 0; y += 9;";
        assert_eq!(execute_script(src, &mut dom, 500), Ok(JsValue::Number(9)));
    }

    #[test]
    fn compound_assignment_writes_element_properties() {
        let mut dom = Dom::new();
        let src = b"
            var d = document.createElement('input');
            d.value = '5';
            d.value += 10;
            d.value;
        ";
        let val = execute_script(src, &mut dom, 500).expect("member compound assign succeeds");
        // The stored value is the string '5', so `+=` concatenates exactly
        // as ECMAScript's string `+` does: '5' + 10 === '510'.
        assert_eq!(val.as_str(), "510");
    }

    #[test]
    fn increment_and_decrement_return_old_and_new_values() {
        let mut dom = Dom::new();
        // Postfix yields the old value; prefix yields the new one.
        let src = b"let i = 0; let a = i++; let b = ++i; a * 10 + b * 1 + i * 100;";
        assert_eq!(execute_script(src, &mut dom, 500), Ok(JsValue::Number(202)));

        let src = b"let n = 10; let a = n--; let b = --n; a + b + n;";
        assert_eq!(execute_script(src, &mut dom, 500), Ok(JsValue::Number(26)));

        // An element property increments in place and reads back numeric.
        let src = b"
            var d = document.createElement('input');
            d.value = '9';
            d.value--;
            d.value;
        ";
        let val = execute_script(src, &mut dom, 500).expect("element decrement succeeds");
        assert_eq!(val.as_str(), "8");
    }

    #[test]
    fn break_or_continue_outside_a_loop_is_a_parse_error() {
        let mut dom = Dom::new();
        // ECMAScript makes these syntax errors; nothing may run.
        assert_eq!(execute_script(b"break;", &mut dom, 100), Err(JsError::UnexpectedToken));
        assert_eq!(execute_script(b"continue;", &mut dom, 100), Err(JsError::UnexpectedToken));
        // ...also when reached only after an assignment that would mutate.
        let src = b"let x = 0; x = 5; break; x = 9;";
        assert_eq!(execute_script(src, &mut dom, 100), Err(JsError::UnexpectedToken));
    }

    #[test]
    fn break_inside_a_function_body_outside_its_own_loop_is_rejected() {
        let mut dom = Dom::new();
        // The function body starts its own loop context: a `break` that
        // would leap out of a *caller's* loop is a syntax error.
        assert_eq!(
            execute_script(b"function f() { break; }", &mut dom, 100),
            Err(JsError::UnexpectedToken)
        );
        assert_eq!(
            execute_script(b"for (let i = 0; i < 2; i++) { function g() { continue; } }", &mut dom, 100),
            Err(JsError::UnexpectedToken)
        );
    }

    #[test]
    fn an_infinite_for_loop_is_bounded_by_the_step_budget() {
        let mut dom = Dom::new();
        assert_eq!(
            execute_script(b"for (;;) {}", &mut dom, 50),
            Err(JsError::StepBudgetExhausted)
        );
        assert_eq!(
            execute_script(b"while (true) { break; }", &mut dom, 50),
            Ok(JsValue::Undefined)
        );
    }

    #[test]
    fn malformed_for_headers_fail_closed() {
        let mut dom = Dom::new();
        // Missing init/cond separator.
        assert_eq!(
            execute_script(b"for (let i = 0 i < 3; i++) {}", &mut dom, 100),
            Err(JsError::UnexpectedToken)
        );
        // Missing cond/update separator.
        assert_eq!(
            execute_script(b"for (let i = 0; i < 3 i++) {}", &mut dom, 100),
            Err(JsError::UnexpectedToken)
        );
        // Multi-declarator init stays unsupported and is refused, not
        // half-parsed.
        assert_eq!(
            execute_script(b"for (let i = 0, j = 0; i < 3; i++) {}", &mut dom, 100),
            Err(JsError::UnexpectedToken)
        );
        // Unclosed header.
        assert_eq!(
            execute_script(b"for (let i = 0; i < 3; i++) {", &mut dom, 100),
            Err(JsError::UnexpectedToken)
        );
    }

    #[test]
    fn update_and_compound_assign_on_non_references_fail_closed() {
        let mut dom = Dom::new();
        // `5++` is not a writable location.
        assert_eq!(execute_script(b"5++;", &mut dom, 100), Err(JsError::TypeError));
        // Neither is a computed value.
        assert_eq!(
            execute_script(b"let a = 1; let b = 2; (a + b)++;", &mut dom, 100),
            Err(JsError::TypeError)
        );
        // Compound assignment to a literal target is refused as well.
        assert_eq!(execute_script(b"5 += 1;", &mut dom, 100), Err(JsError::TypeError));
        // An undeclared operand is a ReferenceError, not a silent 1.
        assert_eq!(
            execute_script(b"nope++;", &mut dom, 100),
            Err(JsError::ReferenceError)
        );
    }

    #[test]
    fn overflowing_increment_reports_a_type_error() {
        let mut dom = Dom::new();
        // i64::MAX + 1 must be a truthful error, never a panic or a wrap.
        assert_eq!(
            execute_script(b"let n = 9223372036854775807; n++; n;", &mut dom, 100),
            Err(JsError::TypeError)
        );
        assert_eq!(
            execute_script(b"let n = -9223372036854775807 - 1; --n;", &mut dom, 100),
            Err(JsError::TypeError)
        );
    }
}
