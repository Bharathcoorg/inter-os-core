// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Stable browser engine abstraction for the InterOS sovereign browser application.
//!
//! Provides the `NativeFlowEngine` backend implementing `interos_std::engine::BrowserEngine`.

pub use interos_std::engine::{BrowserEngine, EngineAction, EngineCapabilities, EngineStatus};
use crate::layout::dom::{Dom, NodeId, NO_NODE};
use crate::layout::flow::{self, TextLayout};

/// The room one page's inline scripts may occupy when run at load.
///
/// WHY a fixed buffer: the engine is `#![no_std]` and never allocates, so the
/// concatenated program text lives in a bounded buffer. A page whose scripts
/// exceed this is run up to the cap; the remainder is not executed rather than
/// silently truncated mid-statement.
const SCRIPT_BUF_BYTES: usize = 4096;

/// The most `<script>` elements one page may run at load.
const MAX_PAGE_SCRIPTS: usize = 16;

/// Truthful outcome of executing a document's inline `<script>` elements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScriptRunReport {
    pub executed_count: usize,
    pub mutated: bool,
    pub storage_mutated: bool,
    pub unsupported_module: bool,
    pub skipped_external: usize,
    pub truncated: bool,
    pub last_error: Option<crate::js::JsError>,
    /// The timers the page scheduled that have not run yet.
    ///
    /// WHY they are reported: a timer with a delay outlives the run that
    /// scheduled it, so the caller has to learn which callbacks are waiting
    /// and how long they asked to wait.
    pub timers: [crate::js::ScheduledTimer; crate::js::MAX_TIMERS],
    pub timer_count: usize,
}

/// Runs a page's inline classic scripts, then dispatches `DOMContentLoaded` to
/// any listener they registered.
///
/// WHY the scripts share one runtime: a browser runs all of a page's scripts
/// in one global scope, so a function declared in one script is visible to the
/// next and a listener registered by any of them fires on the load event.
/// `<script src>` tags are skipped without consuming inline script slots,
/// `<script type="module">` is explicitly rejected/skipped without poisoning
/// classic scripts, and inline scripts that exceed [`SCRIPT_BUF_BYTES`] are
/// refused whole rather than truncated mid-statement.
pub fn run_page_scripts(dom: &mut Dom) -> ScriptRunReport {
    run_page_scripts_inner(dom, None, &[], None, None)
}

/// Runs a page's inline scripts with the page's storage attached.
///
/// WHY the origin travels with the store: the page may only reach the
/// entries its own origin wrote, so the runtime is told which origin the
/// document was served from.
pub fn run_page_scripts_with_storage(
    dom: &mut Dom,
    storage: &mut crate::WebStorage,
    origin: &[u8],
) -> ScriptRunReport {
    run_page_scripts_inner(dom, Some(storage), origin, None, None)
}

/// Runs a page's inline scripts with storage and persists `addEventListener`
/// registrations into `listeners` for later user interactions.
pub fn run_page_scripts_with_storage_and_listeners(
    dom: &mut Dom,
    storage: &mut crate::WebStorage,
    origin: &[u8],
    listeners: &mut crate::js::PersistedListeners,
) -> ScriptRunReport {
    run_page_scripts_inner(dom, Some(storage), origin, Some(listeners), None)
}

/// Runs a page's inline scripts with storage, persists `addEventListener`
/// registrations into `listeners`, and enforces `csp` on script-initiated
/// requests (`fetch`).
pub fn run_page_scripts_with_storage_listeners_and_csp(
    dom: &mut Dom,
    storage: &mut crate::WebStorage,
    origin: &[u8],
    listeners: &mut crate::js::PersistedListeners,
    csp: Option<crate::http::CspPolicy>,
) -> ScriptRunReport {
    run_page_scripts_inner(dom, Some(storage), origin, Some(listeners), csp)
}

/// Runs one script buffer with the store and optional CSP fetch policy attached.
fn run_script_buffer(
    script: &[u8],
    dom: &mut Dom,
    storage: &mut Option<&mut crate::WebStorage>,
    origin: &[u8],
    listeners: &mut Option<&mut crate::js::PersistedListeners>,
    csp: Option<crate::http::CspPolicy>,
) -> Result<crate::js::ScriptRun, crate::js::JsError> {
    let fetch_policy = if !origin.is_empty() || csp.is_some() {
        Some(crate::js::JsFetchPolicy::new(origin, csp))
    } else {
        None
    };
    if let Some(persisted) = listeners.as_deref_mut() {
        let store_pair = storage.as_deref_mut().map(|s| (s, origin));
        return crate::js::execute_script_reporting_with_listeners_and_policy(
            script,
            dom,
            crate::js::DEFAULT_STEP_BUDGET,
            b"DOMContentLoaded",
            store_pair,
            persisted,
            fetch_policy,
        );
    }
    match storage.as_mut() {
        Some(store) => crate::js::execute_script_reporting_with_storage_and_policy(
            script,
            dom,
            crate::js::DEFAULT_STEP_BUDGET,
            b"DOMContentLoaded",
            &mut *store,
            origin,
            fetch_policy,
        ),
        None => crate::js::execute_script_reporting(
            script,
            dom,
            crate::js::DEFAULT_STEP_BUDGET,
            b"DOMContentLoaded",
        ),
    }
}

/// Collects the page's inline script text into `buf` and returns its length.
///
/// WHY the text is gathered into one buffer: a browser runs all of a page's
/// classic scripts in one global scope, so a function declared in one script
/// is visible to the next.
fn collect_page_scripts(dom: &mut Dom, buf: &mut [u8; SCRIPT_BUF_BYTES]) -> usize {
    let node_count = dom.node_count();
    let mut len = 0usize;
    for id in 0..node_count as NodeId {
        let nid = id as NodeId;
        if !(dom.node(nid).is_element() && dom.tag(nid).eq_ignore_ascii_case(b"script")) {
            continue;
        }
        if let Some(kind) = dom.attr(nid, b"type") {
            if kind.eq_ignore_ascii_case(b"module") {
                continue;
            }
            let is_js = kind.is_empty()
                || kind.eq_ignore_ascii_case(b"text/javascript")
                || kind.eq_ignore_ascii_case(b"application/javascript")
                || kind.eq_ignore_ascii_case(b"text/ecmascript")
                || kind.eq_ignore_ascii_case(b"application/ecmascript");
            if !is_js {
                continue;
            }
        }
        if dom.has_attr(nid, b"src") {
            continue;
        }
        let body = dom.script_body(nid);
        if body.is_empty() {
            continue;
        }
        let sep = usize::from(len > 0);
        if sep + body.len() > buf.len().saturating_sub(len) {
            continue;
        }
        if sep > 0 {
            buf[len] = b'\n';
            len += 1;
        }
        buf[len..len + body.len()].copy_from_slice(body);
        len += body.len();
    }
    len
}

/// Runs the page's named function, for a timer that came due.
///
/// WHY the page's program is parsed again: the timer outlived the run that
/// scheduled it, and that run's function arena is gone. The page's program
/// is the only place the function still exists, so it is parsed again and
/// its functions are defined without running the page's other statements.
pub fn run_named_callback(dom: &mut Dom, name: &[u8]) -> Result<bool, crate::js::JsError> {
    let mut buf = [0u8; SCRIPT_BUF_BYTES];
    let len = collect_page_scripts(dom, &mut buf);
    if len == 0 {
        return Err(crate::js::JsError::ReferenceError);
    }
    crate::js::execute_named_callback(
        &buf[..len],
        dom,
        crate::js::DEFAULT_STEP_BUDGET,
        name,
    )
}

/// Runs the page's named timer callback with storage and CSP fetch policy attached.
/// Returns `(dom_mutated, storage_mutated)`.
pub fn run_named_callback_with_storage_and_csp(
    dom: &mut Dom,
    name: &[u8],
    storage: &mut crate::WebStorage,
    origin: &[u8],
    csp: Option<crate::http::CspPolicy>,
) -> Result<(bool, bool), crate::js::JsError> {
    let mut buf = [0u8; SCRIPT_BUF_BYTES];
    let len = collect_page_scripts(dom, &mut buf);
    if len == 0 {
        return Err(crate::js::JsError::ReferenceError);
    }
    let fetch_policy = if !origin.is_empty() || csp.is_some() {
        Some(crate::js::JsFetchPolicy::new(origin, csp))
    } else {
        None
    };
    crate::js::execute_named_callback_with_policy(
        &buf[..len],
        dom,
        crate::js::DEFAULT_STEP_BUDGET,
        name,
        Some((storage, origin)),
        fetch_policy,
    )
}

fn run_page_scripts_inner(
    dom: &mut Dom,
    mut storage: Option<&mut crate::WebStorage>,
    origin: &[u8],
    mut listeners: Option<&mut crate::js::PersistedListeners>,
    csp: Option<crate::http::CspPolicy>,
) -> ScriptRunReport {
    let mut report = ScriptRunReport::default();
    let node_count = dom.node_count();
    let mut scripts: [NodeId; MAX_PAGE_SCRIPTS] = [NO_NODE; MAX_PAGE_SCRIPTS];
    let mut script_count = 0usize;
    for id in 0..node_count as NodeId {
        if dom.node(id).is_element() && dom.tag(id).eq_ignore_ascii_case(b"script") {
            if let Some(t) = dom.attr(id, b"type") {
                if t.eq_ignore_ascii_case(b"module") {
                    report.unsupported_module = true;
                    continue;
                }
                let is_js = t.is_empty()
                    || t.eq_ignore_ascii_case(b"text/javascript")
                    || t.eq_ignore_ascii_case(b"application/javascript")
                    || t.eq_ignore_ascii_case(b"text/ecmascript")
                    || t.eq_ignore_ascii_case(b"application/ecmascript");
                if !is_js {
                    continue;
                }
            }
            if dom.has_attr(id, b"src") {
                report.skipped_external += 1;
                continue;
            }
            if script_count < scripts.len() {
                scripts[script_count] = id;
                script_count += 1;
            } else {
                report.truncated = true;
            }
        }
    }
    if script_count == 0 {
        return report;
    }

    let mut buf = [0u8; SCRIPT_BUF_BYTES];
    let mut len = 0usize;
    let mut included: [NodeId; MAX_PAGE_SCRIPTS] = [NO_NODE; MAX_PAGE_SCRIPTS];
    let mut included_count = 0usize;
    for i in 0..script_count {
        let body = dom.script_body(scripts[i]);
        if body.is_empty() {
            continue;
        }
        let sep = usize::from(len > 0);
        let need = sep + body.len();
        if need > buf.len().saturating_sub(len) {
            report.truncated = true;
            continue;
        }
        if sep > 0 {
            buf[len] = b'\n';
            len += 1;
        }
        buf[len..len + body.len()].copy_from_slice(body);
        len += body.len();
        included[included_count] = scripts[i];
        included_count += 1;
    }
    if len == 0 {
        return report;
    }
    match run_script_buffer(&buf[..len], dom, &mut storage, origin, &mut listeners, csp) {
        Ok(run) => {
            report.executed_count = included_count;
            report.mutated = run.mutated;
            report.storage_mutated = run.storage_mutated;
            report.timers = run.timers;
            report.timer_count = run.timer_count;
        }
        Err(err) => {
            report.last_error = Some(err);
            // If parsing/capacity failed on the combined buffer across multiple
            // classic scripts, isolate each script so one bad tag cannot poison
            // the remaining valid scripts on the page.
            if included_count > 1
                && matches!(
                    err,
                    crate::js::JsError::UnsupportedSyntax(_)
                        | crate::js::JsError::UnexpectedToken
                        | crate::js::JsError::CapacityExceeded
                )
            {
                for i in 0..included_count {
                    let body = dom.script_body(included[i]);
                    let n = body.len();
                    if n == 0 || n > buf.len() {
                        continue;
                    }
                    buf[..n].copy_from_slice(body);
                    match run_script_buffer(&buf[..n], dom, &mut storage, origin, &mut listeners, csp) {
                        Ok(run) => {
                            report.executed_count += 1;
                            report.mutated |= run.mutated;
                            report.storage_mutated |= run.storage_mutated;
                            report.timers = run.timers;
                            report.timer_count = run.timer_count;
                        }
                        Err(e) => {
                            report.last_error = Some(e);
                        }
                    }
                }
            }
        }
    }
    report
}

/// Sovereign `#![no_std]` native flow layout browser engine.
pub struct NativeFlowEngine {
    dom: Dom,
    layout: TextLayout,
    viewport_w: u32,
    viewport_h: u32,
    scroll_y: i32,
    current_url: [u8; 256],
    current_url_len: usize,
    /// The storage the documents this engine loads may reach.
    ///
    /// WHY the engine keeps its own: a document's storage belongs to the
    /// origin it was served from, so the store has to outlive a single
    /// document and sit with the engine that loads them.
    storage: crate::WebStorage,
    /// `addEventListener` registrations captured during document load.
    listeners: crate::js::PersistedListeners,
    /// Active Content-Security-Policy for the loaded document.
    csp: crate::http::CspPolicy,
    /// Focused text/textarea DOM node, if any.
    focused_field: Option<NodeId>,
    /// True if the focused field's value changed since focus.
    focused_dirty: bool,
    /// Initial markup `value` strings captured at load for `<input type="reset">`.
    initial_field_values: [crate::layout::StrRef; crate::layout::MAX_FIELDS],
    /// Initial markup `checked` flags captured at load for `<input type="reset">`.
    initial_field_checked: [bool; crate::layout::MAX_FIELDS],
    initial_field_count: usize,
    title: [u8; 64],
    title_len: usize,
    status: EngineStatus,
    script_report: ScriptRunReport,
}

impl NativeFlowEngine {
    pub fn new(viewport_w: u32, viewport_h: u32) -> Self {
        Self {
            dom: Dom::new(),
            layout: TextLayout::new(),
            viewport_w,
            viewport_h,
            scroll_y: 0,
            current_url: [0u8; 256],
            current_url_len: 0,
            storage: crate::WebStorage::new(),
            listeners: crate::js::PersistedListeners::new(),
            csp: crate::http::CspPolicy::UNRESTRICTED,
            focused_field: None,
            focused_dirty: false,
            initial_field_values: [crate::layout::StrRef::EMPTY; crate::layout::MAX_FIELDS],
            initial_field_checked: [false; crate::layout::MAX_FIELDS],
            initial_field_count: 0,
            title: [0u8; 64],
            title_len: 0,
            status: EngineStatus::Ready,
            script_report: ScriptRunReport::default(),
        }
    }

    pub fn csp(&self) -> crate::http::CspPolicy {
        self.csp
    }

    pub fn set_csp(&mut self, csp: crate::http::CspPolicy) {
        self.csp = csp;
    }

    pub fn allows_style_url(&self, style_url: &[u8]) -> bool {
        self.csp
            .allows_style_url(&self.current_url[..self.current_url_len], style_url)
    }

    pub fn allows_image_url(&self, image_url: &[u8]) -> bool {
        self.csp
            .allows_image_url(&self.current_url[..self.current_url_len], image_url)
    }

    pub fn allows_script_url(&self, script_url: &[u8]) -> bool {
        self.csp
            .allows_script_url(&self.current_url[..self.current_url_len], script_url)
    }

    pub fn allows_connect_url(&self, target_url: &[u8]) -> bool {
        self.csp
            .allows_connect_url(&self.current_url[..self.current_url_len], target_url)
    }

    pub fn load_html_with_csp(
        &mut self,
        html: &str,
        base_url: Option<&str>,
        http_csp_header: Option<&[u8]>,
    ) -> Result<(), &'static str> {
        if base_url.is_some_and(|base| base.len() > self.current_url.len()) {
            return Err("base address too long");
        }
        self.csp = match http_csp_header {
            Some(header) if !header.is_empty() => crate::http::CspPolicy::parse(header),
            _ => crate::http::CspPolicy::UNRESTRICTED,
        };
        self.load_html_inner(html, base_url, false)
    }

    pub fn dom(&self) -> &Dom {
        &self.dom
    }

    pub fn dom_mut(&mut self) -> &mut Dom {
        &mut self.dom
    }

    pub fn layout(&self) -> &TextLayout {
        &self.layout
    }

    pub fn script_report(&self) -> ScriptRunReport {
        self.script_report
    }

    pub fn script_notice(&self) -> Option<&'static str> {
        if self.script_report.unsupported_module {
            Some("unsupported script type: module")
        } else if self.script_report.truncated {
            Some("script buffer capacity exceeded")
        } else {
            None
        }
    }

    pub fn relayout(&mut self) {
        self.layout = TextLayout::new();
        self.dom.collect_names();
        let sheet = crate::css::parse_stylesheet(self.dom.css(), self.dom.token_store());
        let width = self
            .dom
            .meta()
            .viewport
            .effective_content_width(self.viewport_w as usize, 32)
            .max(32);
        flow::build(&self.dom, &sheet, width, &mut self.layout);
        let max_scroll = (self.layout.height as i32)
            .saturating_sub(self.viewport_h as i32)
            .max(0);
        self.scroll_y = self.scroll_y.clamp(0, max_scroll);
    }

    fn run_node_attr_script(&mut self, node: NodeId, attr: &[u8]) -> bool {
        if !self.csp.allows_inline_script() {
            return false;
        }
        let Some(script) = self.dom.attr(node, attr) else {
            return false;
        };
        let mut buf = [0u8; SCRIPT_BUF_BYTES];
        if script.len() > buf.len() {
            self.script_report.truncated = true;
            return false;
        }
        let n = script.len();
        buf[..n].copy_from_slice(&script[..n]);
        let mut origin = [0u8; crate::MAX_STORAGE_ORIGIN_LEN];
        let origin_len = crate::origin_of(
            &self.current_url[..self.current_url_len],
            &mut origin,
        );
        let fetch_policy = Some(crate::js::JsFetchPolicy::new(
            &origin[..origin_len],
            Some(self.csp),
        ));
        match crate::js::execute_script_with_storage_status_and_policy(
            &buf[..n],
            &mut self.dom,
            crate::js::DEFAULT_STEP_BUDGET,
            &mut self.storage,
            &origin[..origin_len],
            fetch_policy,
        ) {
            Ok((_, mutated, _)) => {
                self.script_report.mutated |= mutated;
                mutated
            }
            Err(err) => {
                self.script_report.last_error = Some(err);
                false
            }
        }
    }

    fn dispatch_persisted_event(&mut self, node: NodeId, event: &[u8]) -> (bool, bool) {
        if !self.csp.allows_inline_script() || self.listeners.is_empty() {
            return (false, false);
        }
        let mut origin = [0u8; crate::MAX_STORAGE_ORIGIN_LEN];
        let origin_len = crate::origin_of(
            &self.current_url[..self.current_url_len],
            &mut origin,
        );
        let fetch_policy = Some(crate::js::JsFetchPolicy::new(
            &origin[..origin_len],
            Some(self.csp),
        ));
        match crate::js::dispatch_persisted_listener_with_policy(
            &mut self.listeners,
            node,
            event,
            &mut self.dom,
            crate::js::DEFAULT_STEP_BUDGET,
            Some((&mut self.storage, &origin[..origin_len])),
            fetch_policy,
        ) {
            Ok(res) => {
                self.script_report.mutated |= res.mutated;
                self.script_report.storage_mutated |= res.storage_mutated;
                (res.mutated, res.default_prevented)
            }
            Err(err) => {
                self.script_report.last_error = Some(err);
                (false, false)
            }
        }
    }

    fn toggle_check_field(&mut self, index: usize) {
        if index >= self.layout.field_count {
            return;
        }
        let is_radio = self.layout.fields[index].input == crate::layout::InputType::Radio;
        let checked = if is_radio {
            true
        } else {
            !self.layout.fields[index].checked
        };
        self.layout.fields[index].checked = checked;
        if is_radio && checked {
            let group_ref = self.layout.fields[index].name;
            let group_name = group_ref.get(&self.dom);
            if !group_name.is_empty() {
                for other in 0..self.layout.field_count {
                    if other != index
                        && self.layout.fields[other].input == crate::layout::InputType::Radio
                        && self.layout.fields[other].name.get(&self.dom) == group_name
                    {
                        self.layout.fields[other].checked = false;
                    }
                }
            }
        }
        for i in 0..self.layout.field_count {
            let field = self.layout.fields[i];
            if field.node != crate::layout::NO_NODE
                && field.kind == crate::layout::FieldKind::Input
                && matches!(
                    field.input,
                    crate::layout::InputType::Checkbox | crate::layout::InputType::Radio
                )
            {
                if field.checked {
                    let _ = self.dom.set_attr(field.node, b"checked", b"checked");
                } else {
                    let _ = self.dom.remove_attr(field.node, b"checked");
                }
            }
        }
    }

    fn cycle_select_field(&mut self, index: usize) {
        if index >= self.layout.field_count {
            return;
        }
        let field = self.layout.fields[index];
        if field.node == crate::layout::NO_NODE {
            return;
        }
        let current = field.value.get(&self.dom);
        let mut first_id: Option<NodeId> = None;
        let mut next_id: Option<NodeId> = None;
        let mut seen = false;
        let mut child = self.dom.first_child(field.node);
        while let Some(id) = child {
            if self.dom.node(id).is_element() && self.dom.tag(id) == b"option" {
                let opt_val = self.option_value(id);
                if first_id.is_none() {
                    first_id = Some(id);
                }
                if seen && next_id.is_none() {
                    next_id = Some(id);
                }
                if opt_val == current {
                    seen = true;
                }
            }
            child = self.dom.next_sibling(id);
        }
        let chosen = next_id.or(first_id);
        if let Some(chosen_id) = chosen {
            let mut val_buf = [0u8; 64];
            let val_bytes = self.option_value(chosen_id);
            let n = val_bytes.len().min(val_buf.len());
            val_buf[..n].copy_from_slice(&val_bytes[..n]);

            let mut cur = self.dom.first_child(field.node);
            while let Some(id) = cur {
                if self.dom.node(id).is_element() && self.dom.tag(id) == b"option" {
                    if id == chosen_id {
                        let _ = self.dom.set_attr(id, b"selected", b"selected");
                    } else {
                        let _ = self.dom.remove_attr(id, b"selected");
                    }
                }
                cur = self.dom.next_sibling(id);
            }
            let _ = self.dom.set_attr(field.node, b"value", &val_buf[..n]);
        }
    }

    pub fn option_value_of(&self, opt_node: NodeId) -> &[u8] {
        self.option_value(opt_node)
    }

    pub fn focused_field(&self) -> Option<NodeId> {
        self.focused_field
    }

    /// Blurs the currently focused input/textarea, firing `onchange` if edited.
    pub fn blur_input(&mut self) {
        let Some(node) = self.focused_field.take() else {
            self.focused_dirty = false;
            return;
        };
        let was_dirty = self.focused_dirty;
        self.focused_dirty = false;
        if was_dirty {
            let attr_mutated = self.run_node_attr_script(node, b"onchange");
            let (listener_mutated, _) = self.dispatch_persisted_event(node, b"change");
            if attr_mutated || listener_mutated {
                self.relayout();
            }
        }
    }

    /// Appends one character (`32..=126`, or `\n` for `<textarea>`) to the focused field.
    pub fn input_byte(&mut self, byte: u8) -> bool {
        let Some(node) = self.focused_field else {
            return false;
        };
        let Some(field) = self.layout.fields[..self.layout.field_count]
            .iter()
            .copied()
            .find(|f| f.node == node)
        else {
            return false;
        };
        let allowed = (32..=126).contains(&byte)
            || (byte == b'\n' && field.kind == crate::layout::FieldKind::Textarea);
        if !allowed {
            return false;
        }
        let mut buf = [0u8; 64];
        let cur = self.dom.attr(node, b"value").unwrap_or(b"");
        if cur.len() >= buf.len() {
            return false;
        }
        buf[..cur.len()].copy_from_slice(cur);
        buf[cur.len()] = byte;
        if !self.dom.set_attr(node, b"value", &buf[..cur.len() + 1]) {
            return false;
        }
        self.focused_dirty = true;
        let _ = self.run_node_attr_script(node, b"oninput");
        let _ = self.dispatch_persisted_event(node, b"input");
        self.relayout();
        true
    }

    /// Deletes the trailing byte from the focused input/textarea field.
    pub fn backspace_input(&mut self) -> bool {
        let Some(node) = self.focused_field else {
            return false;
        };
        let mut buf = [0u8; 64];
        let cur = self.dom.attr(node, b"value").unwrap_or(b"");
        if cur.is_empty() {
            return false;
        }
        let n = (cur.len() - 1).min(buf.len());
        buf[..n].copy_from_slice(&cur[..n]);
        if !self.dom.set_attr(node, b"value", &buf[..n]) {
            return false;
        }
        self.focused_dirty = true;
        let _ = self.run_node_attr_script(node, b"oninput");
        let _ = self.dispatch_persisted_event(node, b"input");
        self.relayout();
        true
    }

    /// Clears the focused input/textarea field value.
    pub fn clear_focused_input(&mut self) -> bool {
        let Some(node) = self.focused_field else {
            return false;
        };
        if self.dom.attr(node, b"value").unwrap_or(b"").is_empty() {
            return false;
        }
        if !self.dom.set_attr(node, b"value", b"") {
            return false;
        }
        self.focused_dirty = true;
        let _ = self.run_node_attr_script(node, b"oninput");
        let _ = self.dispatch_persisted_event(node, b"input");
        self.relayout();
        true
    }

    fn nearest_form(&self, mut node: NodeId) -> Option<NodeId> {
        while node != NO_NODE {
            if self.dom.node(node).is_element() && self.dom.tag(node) == b"form" {
                return Some(node);
            }
            node = self.dom.parent(node)?;
        }
        None
    }

    fn reset_form_fields(&mut self, form: Option<NodeId>) {
        let limit = self.layout.field_count.min(self.initial_field_count);
        for index in 0..limit {
            let field = self.layout.fields[index];
            if field.node == NO_NODE || self.nearest_form(field.node) != form {
                continue;
            }
            if field.kind == crate::layout::FieldKind::Input
                && matches!(
                    field.input,
                    crate::layout::InputType::Checkbox | crate::layout::InputType::Radio
                )
            {
                if self.initial_field_checked[index] {
                    let _ = self.dom.set_attr(field.node, b"checked", b"checked");
                } else {
                    let _ = self.dom.remove_attr(field.node, b"checked");
                }
            } else {
                let mut buf = [0u8; 64];
                let init = self.initial_field_values[index].get(&self.dom);
                let n = init.len().min(buf.len());
                buf[..n].copy_from_slice(&init[..n]);
                let _ = self.dom.set_attr(field.node, b"value", &buf[..n]);
            }
        }
        self.focused_dirty = false;
        self.relayout();
    }

    fn submit_form_field(&mut self, trigger: usize) -> EngineAction {
        if trigger >= self.layout.field_count {
            return EngineAction::None;
        }
        let field = self.layout.fields[trigger];
        if field.kind == crate::layout::FieldKind::Button
            && self
                .dom
                .attr(field.node, b"type")
                .is_some_and(|t| t.eq_ignore_ascii_case(b"button"))
        {
            return EngineAction::None;
        }
        let is_reset = field.input == crate::layout::InputType::Reset
            || (field.kind == crate::layout::FieldKind::Button
                && self
                    .dom
                    .attr(field.node, b"type")
                    .is_some_and(|t| t.eq_ignore_ascii_case(b"reset")));
        if is_reset {
            let form = self.nearest_form(field.node);
            self.reset_form_fields(form);
            return EngineAction::None;
        }
        let Some(form) = self.nearest_form(field.node) else {
            return EngineAction::None;
        };
        let onsubmit_mutated = self.run_node_attr_script(form, b"onsubmit");
        let (submit_listener_mutated, submit_prevented) =
            self.dispatch_persisted_event(form, b"submit");
        if onsubmit_mutated || submit_listener_mutated {
            self.relayout();
        }
        if submit_prevented {
            return EngineAction::None;
        }

        let is_post = self
            .dom
            .attr(form, b"method")
            .is_some_and(|m| m.eq_ignore_ascii_case(b"post"));
        if is_post {
            return EngineAction::None;
        }

        let active_trigger = (0..self.layout.field_count)
            .find(|&i| self.layout.fields[i].node == field.node)
            .unwrap_or(trigger);

        let mut pairs: [(&[u8], &[u8]); crate::layout::MAX_FIELDS] =
            [(&b""[..], &b""[..]); crate::layout::MAX_FIELDS];
        let mut count = 0usize;
        for index in 0..self.layout.field_count {
            if count >= pairs.len() {
                break;
            }
            let control = self.layout.fields[index];
            if control.name.is_empty() || self.nearest_form(control.node) != Some(form) {
                continue;
            }
            if control.kind == crate::layout::FieldKind::Button && index != active_trigger {
                continue;
            }
            match control.input {
                crate::layout::InputType::Checkbox | crate::layout::InputType::Radio => {
                    if !control.checked {
                        continue;
                    }
                }
                crate::layout::InputType::Submit | crate::layout::InputType::Reset => {
                    if index != active_trigger {
                        continue;
                    }
                }
                _ => {}
            }
            let mut value = self.dom.attr(control.node, b"value").unwrap_or(b"");
            if value.is_empty()
                && (control.input == crate::layout::InputType::Checkbox
                    || control.input == crate::layout::InputType::Radio)
            {
                value = b"on";
            }
            pairs[count] = (control.name.get(&self.dom), value);
            count += 1;
        }
        for nid in 0..self.dom.node_count() {
            if count >= pairs.len() {
                break;
            }
            let node = nid as NodeId;
            if !self.dom.node(node).is_element() || self.dom.tag(node) != b"input" {
                continue;
            }
            if !self
                .dom
                .attr(node, b"type")
                .is_some_and(|t| t.eq_ignore_ascii_case(b"hidden"))
            {
                continue;
            }
            let name = self.dom.attr(node, b"name").unwrap_or(b"");
            if name.is_empty() || self.nearest_form(node) != Some(form) {
                continue;
            }
            pairs[count] = (name, self.dom.attr(node, b"value").unwrap_or(b""));
            count += 1;
        }

        let action = self.dom.attr(form, b"action").unwrap_or(b"");
        let mut base_url = [0u8; crate::http::MAX_URL_BYTES];
        let base_len = if action.is_empty() {
            let n = self.current_url_len.min(base_url.len());
            base_url[..n].copy_from_slice(&self.current_url[..n]);
            n
        } else {
            let Some(n) = crate::http::resolve_url(
                &self.current_url[..self.current_url_len],
                action,
                &mut base_url,
            ) else {
                return EngineAction::None;
            };
            n
        };
        if base_len == 0 {
            return EngineAction::None;
        }

        let mut nav_buf = [0u8; 256];
        let Some(nav_len) =
            crate::http::form_urlencode_url(&base_url[..base_len], &pairs[..count], &mut nav_buf)
        else {
            return EngineAction::None;
        };
        EngineAction::Navigate(nav_buf, nav_len)
    }

    fn option_value(&self, opt_node: NodeId) -> &[u8] {
        if let Some(val) = self.dom.attr(opt_node, b"value") {
            return val;
        }
        let mut child = self.dom.first_child(opt_node);
        while let Some(id) = child {
            if self.dom.node(id).is_text() {
                return self.dom.text_of(id);
            }
            child = self.dom.next_sibling(id);
        }
        b""
    }

    fn load_html_inner(
        &mut self,
        html: &str,
        base_url: Option<&str>,
        reset_csp: bool,
    ) -> Result<(), &'static str> {
        if let Some(base) = base_url {
            let bytes = base.as_bytes();
            if bytes.len() > self.current_url.len() {
                return Err("base address too long");
            }
            self.current_url.fill(0);
            self.current_url[..bytes.len()].copy_from_slice(bytes);
            self.current_url_len = bytes.len();
        } else if self.status != EngineStatus::Loading {
            // A standalone document has no inherited network authority.
            self.current_url.fill(0);
            self.current_url_len = 0;
        }

        self.title.fill(0);
        self.title_len = 0;

        self.dom = Dom::new();
        self.listeners.clear();
        self.focused_field = None;
        self.focused_dirty = false;
        self.initial_field_count = 0;
        if reset_csp {
            self.csp = crate::http::CspPolicy::UNRESTRICTED;
        }
        self.dom.parse(html.as_bytes());
        let meta_title = self.dom.meta().title.get(&self.dom);
        if !meta_title.is_empty() {
            let len = meta_title.len().min(self.title.len());
            self.title[..len].copy_from_slice(&meta_title[..len]);
            self.title_len = len;
        }
        if let Some(meta_csp) = self.dom.meta_csp_policy() {
            self.csp.merge(&meta_csp);
        }
        let mut origin = [0u8; crate::MAX_STORAGE_ORIGIN_LEN];
        let origin_len = crate::origin_of(
            &self.current_url[..self.current_url_len],
            &mut origin,
        );
        if self.csp.allows_inline_script() {
            self.script_report = run_page_scripts_with_storage_listeners_and_csp(
                &mut self.dom,
                &mut self.storage,
                &origin[..origin_len],
                &mut self.listeners,
                Some(self.csp),
            );
        } else {
            self.script_report = ScriptRunReport::default();
        }

        self.scroll_y = 0;
        self.relayout();
        self.initial_field_count = self.layout.field_count.min(crate::layout::MAX_FIELDS);
        for i in 0..self.initial_field_count {
            self.initial_field_values[i] = self.layout.fields[i].value;
            self.initial_field_checked[i] = self.layout.fields[i].checked;
        }
        self.status = EngineStatus::Ready;
        Ok(())
    }

    pub fn rect_color_at(&self, x: usize, doc_y: usize) -> Option<u32> {
        for i in (0..self.layout.rect_count).rev() {
            let r = &self.layout.rects[i];
            // Skip transparent rects (alpha == 0)
            if (r.color >> 24) == 0 {
                continue;
            }
            let ry = r.y as usize;
            let rh = r.h as usize;
            if doc_y < ry || doc_y >= ry.saturating_add(rh) {
                continue;
            }
            let rx = r.x as usize;
            let rw = r.w as usize;
            if x < rx || x >= rx.saturating_add(rw) {
                continue;
            }
            if r.kind == crate::layout::flow::RectKind::Outline {
                let is_perimeter = x == rx
                    || x == rx.saturating_add(rw).saturating_sub(1)
                    || doc_y == ry
                    || doc_y == ry.saturating_add(rh).saturating_sub(1);
                if !is_perimeter {
                    continue;
                }
            }
            return Some(r.color);
        }
        None
    }
}

impl BrowserEngine for NativeFlowEngine {
    fn name(&self) -> &'static str {
        "InterOS Native Flow Engine"
    }

    fn version(&self) -> &'static str {
        "1.0.0-sovereign"
    }

    fn status(&self) -> EngineStatus {
        self.status
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities::native_flow()
    }

    /// Navigates to a remote or local URL.
    ///
    /// In NativeFlowEngine, URL navigation registers the target URL and enters `EngineStatus::Loading`
    /// state, awaiting document delivery via `load_html()` or response feeder from the browser's
    /// real network pipeline.
    fn load_url(&mut self, url: &str) -> Result<(), &'static str> {
        let bytes = url.as_bytes();
        // WHY the address is refused rather than cut: the engine used to keep
        // the first 256 bytes of a longer address, so the document it showed
        // was attributed to an address that named a different page. The
        // address is refused whole, and the caller keeps the page it had.
        if bytes.len() > self.current_url.len() {
            return Err("address too long");
        }
        self.current_url[..bytes.len()].copy_from_slice(bytes);
        self.current_url_len = bytes.len();
        // Fail closed: starting a navigation abandons the on-screen document now.
        // If the fetch that follows fails, the viewport must show an empty/Loading
        // state -- never the previous page's DOM/title laid out under the new URL,
        // which would attribute stale content to the new origin.
        self.dom = Dom::new();
        self.layout = TextLayout::new();
        self.listeners.clear();
        self.focused_field = None;
        self.focused_dirty = false;
        self.initial_field_count = 0;
        self.csp = crate::http::CspPolicy::UNRESTRICTED;
        self.title_len = 0;
        self.script_report = ScriptRunReport::default();
        self.scroll_y = 0;
        self.status = EngineStatus::Loading;
        Ok(())
    }

    fn load_html(&mut self, html: &str, base_url: Option<&str>) -> Result<(), &'static str> {
        self.load_html_inner(html, base_url, true)
    }

    fn viewport(&self) -> (u32, u32) {
        (self.viewport_w, self.viewport_h)
    }

    fn set_viewport(&mut self, w: u32, h: u32) {
        self.viewport_w = w;
        self.viewport_h = h;
    }

    fn scroll(&mut self, dy: i32) {
        let max_scroll = (self.layout.height as i32).saturating_sub(self.viewport_h as i32).max(0);
        self.scroll_y = self.scroll_y.saturating_add(dy).clamp(0, max_scroll);
    }

    fn render_pixel(&self, x: usize, y: usize) -> u32 {
        if x >= self.viewport_w as usize || y >= self.viewport_h as usize {
            return 0x00000000;
        }

        let doc_y = y as i32 + self.scroll_y;
        if doc_y < 0 {
            return 0xFF121212;
        }

        let doc_y_u = doc_y as usize;

        // 1. Text runs (ink on top of page backgrounds)
        let mut bg_color_cached: Option<u32> = None;
        for i in 0..self.layout.run_count {
            let run = &self.layout.runs[i];
            let ry = run.y as usize;
            let rh = (run.h as usize).max(interos_std::font::line_height(run.scale as usize));
            if doc_y_u < ry || doc_y_u >= ry.saturating_add(rh) {
                continue;
            }
            let rx = run.x as usize;
            let rw = run.w as usize;
            if x >= rx && x < rx.saturating_add(rw) {
                let bytes = run.bytes(&self.dom);
                if !bytes.is_empty() {
                    let text_color = if run.link != crate::layout::NO_LINK {
                        0xFF2563EB // Link blue
                    } else if run.has_color {
                        run.color
                    } else {
                        0xFF1E293B // Dark slate typography
                    };
                    let bg_color = *bg_color_cached.get_or_insert_with(|| {
                        self.rect_color_at(x, doc_y_u).unwrap_or(0xFFFFFFFF)
                    });
                    if let Some(px) = interos_std::font::test_glyph_aa(
                        x,
                        doc_y_u,
                        rx,
                        ry,
                        run.scale as usize,
                        bytes,
                        text_color,
                        bg_color,
                        run.bold,
                    ) {
                        return px;
                    }
                    if run.link != crate::layout::NO_LINK {
                        let underline_y = ry + interos_std::font::line_height(run.scale as usize).saturating_sub(2);
                        if doc_y_u == underline_y {
                            return 0xFF2563EB;
                        }
                    }
                }
            }
        }

        // 2. Form controls (buttons and inputs)
        for i in 0..self.layout.field_count {
            let field = &self.layout.fields[i];
            let fx = field.x as usize;
            let fy = field.y as usize;
            let fw = field.w as usize;
            let fh = field.h as usize;
            if fw == 0 || fh == 0 || x < fx || x >= fx + fw || doc_y_u < fy || doc_y_u >= fy + fh {
                continue;
            }
            let on_border = x == fx || x == fx + fw - 1 || doc_y_u == fy || doc_y_u == fy + fh - 1;
            let is_button = field.kind == crate::layout::FieldKind::Button
                || (field.kind == crate::layout::FieldKind::Input
                    && (field.input == crate::layout::InputType::Submit
                        || field.input == crate::layout::InputType::Reset));
            if is_button {
                let bg_col = 0xFFE2E8F0;
                let fg_col = 0xFF1E293B;
                let border_col = 0xFF64748B;
                let raw = field.value.get(&self.dom);
                let label: &[u8] = if !raw.is_empty() {
                    raw
                } else if field.input == crate::layout::InputType::Reset {
                    b"Reset"
                } else {
                    b"Button"
                };
                let tw = interos_std::font::measure(label, 1) as usize;
                let lh = interos_std::font::line_height(1);
                let tx = fx + fw.saturating_sub(tw) / 2;
                let ty = fy + fh.saturating_sub(lh) / 2;
                if let Some(px) = interos_std::font::test_glyph_aa(
                    x,
                    doc_y_u,
                    tx,
                    ty,
                    1,
                    label,
                    fg_col,
                    bg_col,
                    true,
                ) {
                    return px;
                }
                return if on_border { border_col } else { bg_col };
            }
            if field.kind == crate::layout::FieldKind::Input
                && matches!(
                    field.input,
                    crate::layout::InputType::Checkbox | crate::layout::InputType::Radio
                )
            {
                if on_border {
                    return if field.checked { 0xFF2563EB } else { 0xFF64748B };
                }
                if field.checked {
                    let inset = 4usize;
                    if x >= fx + inset
                        && x < fx + fw.saturating_sub(inset)
                        && doc_y_u >= fy + inset
                        && doc_y_u < fy + fh.saturating_sub(inset)
                    {
                        return 0xFF2563EB;
                    }
                }
                return 0xFFF8FAFC;
            }
            let bg_col = 0xFFF8FAFC;
            let is_focused = self.focused_field == Some(field.node);
            let val = field.value.get(&self.dom);
            let (display_bytes, fg_col): (&[u8], u32) = if !val.is_empty() {
                (val, 0xFF1E293B)
            } else {
                (field.placeholder.get(&self.dom), 0xFF64748B)
            };
            let mut masked = [b'*'; 64];
            let shown_value: &[u8] = if field.input == crate::layout::InputType::Password && !val.is_empty() {
                let n = val.len().min(masked.len());
                &masked[..n]
            } else {
                let _ = &mut masked;
                val
            };
            let lh = interos_std::font::line_height(1);
            let tx = fx + 8;
            let ty = fy + fh.saturating_sub(lh) / 2;
            if !display_bytes.is_empty() && !on_border {
                let shown: &[u8] = if !val.is_empty() { shown_value } else { display_bytes };
                if let Some(px) = interos_std::font::test_glyph_aa(
                    x,
                    doc_y_u,
                    tx,
                    ty,
                    1,
                    shown,
                    fg_col,
                    bg_col,
                    false,
                ) {
                    return px;
                }
            }
            if is_focused && !on_border {
                let caret_x = tx + interos_std::font::measure(shown_value, 1) as usize;
                if x >= caret_x && x < caret_x + 2 && doc_y_u >= ty && doc_y_u < ty + lh {
                    return 0xFF2563EB;
                }
            }
            let border_col = if is_focused { 0xFF2563EB } else { 0xFF94A3B8 };
            return if on_border { border_col } else { bg_col };
        }

        // 3. Check rect items (backgrounds, borders)
        if let Some(color) = bg_color_cached.or_else(|| self.rect_color_at(x, doc_y_u)) {
            return color;
        }

        0xFFFFFFFF // Default page background
    }

    fn handle_touch(&mut self, x: u32, y: u32, kind: u8) -> EngineAction {
        if kind != 1 || self.status != EngineStatus::Ready
            || x >= self.viewport_w || y >= self.viewport_h
        {
            return EngineAction::None;
        }
        let doc_y = (y.min(i32::MAX as u32) as i32).saturating_add(self.scroll_y);
        if doc_y < 0 {
            return EngineAction::None;
        }

        // Hit-test links
        if let Some(link_id) = self.layout.link_at(x as usize, doc_y as usize) {
            self.blur_input();
            let mut prevented = false;
            for nid in 0..self.dom.node_count() as NodeId {
                if self.dom.node(nid).link == link_id {
                    let attr_mutated = self.run_node_attr_script(nid, b"onclick");
                    let (listener_mutated, listener_prevented) = self.dispatch_persisted_event(nid, b"click");
                    prevented = listener_prevented;
                    if attr_mutated || listener_mutated {
                        self.relayout();
                    }
                    break;
                }
            }
            if !prevented {
                if let Some(href) = self.dom.link_href(link_id) {
                    let mut buf = [0u8; 256];
                    if href.len() > buf.len() {
                        return EngineAction::None;
                    }
                    let len = href.len();
                    buf[..len].copy_from_slice(href);
                    return EngineAction::Navigate(buf, len);
                }
            }
            return EngineAction::None;
        }

        // Hit-test form fields
        if let Some(field_idx) = self.layout.field_at(x as usize, doc_y as usize) {
            if field_idx < self.layout.field_count {
                let field = self.layout.fields[field_idx];
                let attr_mutated = self.run_node_attr_script(field.node, b"onclick");
                let (listener_mutated, _) = self.dispatch_persisted_event(field.node, b"click");
                if attr_mutated || listener_mutated {
                    self.relayout();
                }
                if field.kind == crate::layout::FieldKind::Select {
                    self.blur_input();
                    self.cycle_select_field(field_idx);
                    let change_attr = self.run_node_attr_script(field.node, b"onchange");
                    let (change_listener, _) = self.dispatch_persisted_event(field.node, b"change");
                    let _ = (change_attr, change_listener);
                    self.relayout();
                    return EngineAction::None;
                }
                if field.kind == crate::layout::FieldKind::Input
                    && matches!(
                        field.input,
                        crate::layout::InputType::Checkbox | crate::layout::InputType::Radio
                    )
                {
                    self.blur_input();
                    self.toggle_check_field(field_idx);
                    let change_attr = self.run_node_attr_script(field.node, b"onchange");
                    let (change_listener, _) = self.dispatch_persisted_event(field.node, b"change");
                    if change_attr || listener_mutated || change_listener {
                        self.relayout();
                    }
                    return EngineAction::None;
                }
                if field.kind == crate::layout::FieldKind::Button
                    || (field.kind == crate::layout::FieldKind::Input
                        && matches!(
                            field.input,
                            crate::layout::InputType::Submit | crate::layout::InputType::Reset
                        ))
                {
                    self.blur_input();
                    return self.submit_form_field(field_idx);
                }
                if self.focused_field != Some(field.node) {
                    self.blur_input();
                    self.focused_field = Some(field.node);
                    self.focused_dirty = false;
                }
                return EngineAction::FocusInput(field.node as u32);
            }
        }

        self.blur_input();
        let root = self.dom.root();
        let (listener_mutated, _) = self.dispatch_persisted_event(root, b"click");
        if listener_mutated {
            self.relayout();
        }

        EngineAction::None
    }

    fn title(&self) -> &str {
        if self.title_len == 0 {
            "Untitled"
        } else {
            core::str::from_utf8(&self.title[..self.title_len]).unwrap_or("Untitled")
        }
    }

    fn url(&self) -> &str {
        core::str::from_utf8(&self.current_url[..self.current_url_len]).unwrap_or("")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_flow_engine_renders_html_and_reports_ready() {
        let mut engine = NativeFlowEngine::new(720, 1234);
        assert_eq!(engine.status(), EngineStatus::Ready);
        assert_eq!(engine.name(), "InterOS Native Flow Engine");

        let html = "<html><head><TITLE>Tom &amp; Jerry</TITLE></head><body><h1>Heading</h1><p>Paragraph</p></body></html>";
        let res = engine.load_html(html, Some("https://example.com/test"));
        assert!(res.is_ok());
        assert_eq!(engine.title(), "Tom & Jerry");
        assert_eq!(engine.url(), "https://example.com/test");
        assert!(engine.layout().run_count > 0);
    }

    #[test]
    fn rejected_document_does_not_replace_active_policy() {
        let mut engine = NativeFlowEngine::new(720, 1234);
        engine.load_html_with_csp(
            "<title>Protected</title>",
            Some("https://example.test/"),
            Some(b"default-src 'self'"),
        ).unwrap();
        let oversized = [b'a'; 257];
        let address = core::str::from_utf8(&oversized).unwrap();
        assert!(engine.load_html_with_csp("<p>Other</p>", Some(address), None).is_err());
        assert!(!engine.csp().allows_inline_script());
        assert_eq!(engine.title(), "Protected");
        assert_eq!(engine.url(), "https://example.test/");
    }

    #[test]
    fn standalone_document_does_not_inherit_url_or_title() {
        let mut engine = NativeFlowEngine::new(720, 1234);
        engine.load_html("<title>Previous</title>", Some("https://example.test/")).unwrap();
        engine.load_html("<p>Standalone</p>", None).unwrap();
        assert_eq!(engine.url(), "");
        assert_eq!(engine.title(), "Untitled");
        assert_eq!(engine.handle_touch(720, 1234, 1), EngineAction::None);
        engine.scroll(i32::MAX);
        engine.scroll(i32::MAX);
    }

    #[test]
    fn native_flow_capabilities_match_contract() {
        let engine = NativeFlowEngine::new(720, 1234);
        let caps = engine.capabilities();
        assert!(caps.supports_css_flexbox);
        assert!(caps.supports_css_grid_subset);
        assert!(!caps.supports_full_js);
        assert!(caps.supports_cookies);
        assert!(!caps.supports_streaming_render);
        // WHY the ceiling is asserted and not left implicit: the flags above are
        // read as a list of what the device can do, and a list with no transport
        // entry reads as a list of everything. The engine that answers `true` to
        // flexbox and grid answers `1.1` to HTTP, and a reader comparing the two
        // capability sets is entitled to see both halves.
        assert_eq!(caps.http_version_ceiling, "1.1");
        assert_ne!(caps.http_version_ceiling, EngineCapabilities::modern_web().http_version_ceiling);
    }

    #[test]
    fn native_flow_lifecycle_and_rendering_bounds() {
        let mut engine = NativeFlowEngine::new(720, 1234);
        assert_eq!(engine.status(), EngineStatus::Ready);

        // 1. URL navigation transitions to Loading awaiting network document delivery
        let res = engine.load_url("https://example.com/feed");
        assert!(res.is_ok());
        assert_eq!(engine.status(), EngineStatus::Loading);
        assert_eq!(engine.url(), "https://example.com/feed");

        // 2. Document delivery via load_html transitions to Ready
        let html = "<html><head><title>Page Loaded</title></head><body><h1>Document Title</h1><p>Document body line</p></body></html>";
        assert!(engine.load_html(html, None).is_ok());
        assert_eq!(engine.status(), EngineStatus::Ready);
        assert_eq!(engine.title(), "Page Loaded");

        // 3. Viewport bounds clipping
        assert_eq!(engine.render_pixel(720, 500), 0x00000000, "Must clip x >= viewport_w");
        assert_eq!(engine.render_pixel(500, 1234), 0x00000000, "Must clip y >= viewport_h");
        assert_eq!(engine.render_pixel(1000, 2000), 0x00000000);

        // 4. Scrolling and bounds
        engine.scroll(50);
        let px_scrolled = engine.render_pixel(100, 100);
        assert!(px_scrolled != 0x00000000);
        engine.scroll(-100); // clamped to 0
        let px_top = engine.render_pixel(100, 100);
        assert!(px_top != 0x00000000);
    }

    #[test]
    fn native_flow_render_pixel_samples_glyph_ink() {
        let mut engine = NativeFlowEngine::new(720, 1234);
        let html = "<html><body><h1>Hello InterOS</h1></body></html>";
        assert!(engine.load_html(html, None).is_ok());

        // Probe pixel area where heading text is laid out
        let mut found_ink = false;
        for y in 0..60 {
            for x in 0..200 {
                let px = engine.render_pixel(x, y);
                if px != 0xFFFFFFFF && px != 0xFF121212 {
                    found_ink = true;
                    break;
                }
            }
            if found_ink {
                break;
            }
        }
        assert!(found_ink, "render_pixel must sample font glyph ink");
    }

    #[test]
    fn native_flow_parses_multiple_style_blocks_into_layout() {
        let mut engine = NativeFlowEngine::new(720, 1234);
        let html = "<html><head><style>h1 { color: #FF0000; }</style><style>p { color: #00FF00; }</style></head><body><h1>Heading</h1><p>Paragraph</p></body></html>";
        assert!(engine.load_html(html, None).is_ok());
        assert!(!engine.dom().css().is_empty());
        assert!(engine.layout().run_count >= 2);
    }

    #[test]
    fn native_flow_multiple_styles_apply_colors_dimensions_and_pixel_values() {
        let mut engine = NativeFlowEngine::new(720, 1234);
        let html = "<html><head><style>h1 { color: #D32F2F; }</style><style>p { color: #1565C0; }</style></head><body><h1>Header</h1><p>Paragraph text</p></body></html>";
        assert!(engine.load_html(html, None).is_ok());
        assert!(engine.layout().run_count >= 2);

        // Find run with h1 color (#D32F2F) and run with p color (#1565C0)
        let r0 = engine.layout().runs[..engine.layout().run_count]
            .iter()
            .find(|r| r.has_color && r.color == 0xFFD32F2F)
            .expect("h1 run with #D32F2F");
        let r1 = engine.layout().runs[..engine.layout().run_count]
            .iter()
            .find(|r| r.has_color && r.color == 0xFF1565C0)
            .expect("p run with #1565C0");
        assert!(r0.has_color);
        assert!(r1.has_color);

        // Pixel rasterization detects font glyph ink for h1
        let mut found_h1_ink = false;
        for y in (r0.y as usize)..(r0.y as usize + r0.h as usize) {
            for x in (r0.x as usize)..(r0.x as usize + r0.w as usize) {
                let px = engine.render_pixel(x, y);
                if px != 0xFFFFFFFF {
                    found_h1_ink = true;
                    break;
                }
            }
            if found_h1_ink {
                break;
            }
        }
        assert!(found_h1_ink, "h1 glyph ink must be rasterized");
    }

    #[test]
    fn native_flow_contrast_rule_drops_low_contrast_colors() {
        let mut engine = NativeFlowEngine::new(720, 1234);
        // Pure white #FFFFFF on white background fails 2:1 contrast ratio
        let html = "<html><head><style>h1 { color: #FFFFFF; }</style></head><body><h1>Invisible</h1></body></html>";
        assert!(engine.load_html(html, None).is_ok());
        assert_eq!(engine.layout().run_count, 1);
        let r0 = &engine.layout().runs[0];
        // Low contrast color must be dropped to preserve readability
        assert!(!r0.has_color, "Low contrast color on light background must be dropped");
    }

    #[test]
    fn native_flow_nested_rects_follow_painters_order() {
        let mut engine = NativeFlowEngine::new(720, 1234);
        // Outer rect (white), inner card (blue), topmost button (red)
        engine.layout.rects[0] = crate::layout::RectItem { x: 10, y: 10, w: 200, h: 200, color: 0xFFFFFFFF, kind: crate::layout::RectKind::Fill };
        engine.layout.rects[1] = crate::layout::RectItem { x: 20, y: 20, w: 100, h: 100, color: 0xFF0000FF, kind: crate::layout::RectKind::Fill };
        engine.layout.rects[2] = crate::layout::RectItem { x: 30, y: 30, w: 40, h: 40, color: 0xFFFF0000, kind: crate::layout::RectKind::Fill };
        engine.layout.rect_count = 3;

        // Inside innermost button (35, 35) -> should get topmost color (red)
        assert_eq!(engine.render_pixel(35, 35), 0xFFFF0000);
        // Inside card but outside button (25, 25) -> should get middle color (blue)
        assert_eq!(engine.render_pixel(25, 25), 0xFF0000FF);
        // Inside outer rect only (15, 15) -> should get outer color (white)
        assert_eq!(engine.render_pixel(15, 15), 0xFFFFFFFF);
        // Outside all rects (5, 5) -> should get default background (white)
        assert_eq!(engine.render_pixel(5, 5), 0xFFFFFFFF);
    }

    #[test]
    fn native_flow_outline_rect_does_not_occlude_interior_fill() {
        let mut engine = NativeFlowEngine::new(720, 1234);
        // Card background fill (gray 0xFFE2E8F0) followed by card outline (blue 0xFF2563EB)
        engine.layout.rects[0] = crate::layout::RectItem {
            x: 10,
            y: 10,
            w: 100,
            h: 100,
            color: 0xFFE2E8F0,
            kind: crate::layout::RectKind::Fill,
        };
        engine.layout.rects[1] = crate::layout::RectItem {
            x: 10,
            y: 10,
            w: 100,
            h: 100,
            color: 0xFF2563EB,
            kind: crate::layout::RectKind::Outline,
        };
        engine.layout.rect_count = 2;

        // Perimeter pixels must show outline color
        assert_eq!(engine.render_pixel(10, 10), 0xFF2563EB);
        assert_eq!(engine.render_pixel(109, 10), 0xFF2563EB);
        assert_eq!(engine.render_pixel(10, 109), 0xFF2563EB);
        assert_eq!(engine.render_pixel(109, 109), 0xFF2563EB);

        // Interior pixels must show fill color, NOT be occluded by outline
        assert_eq!(engine.render_pixel(11, 11), 0xFFE2E8F0);
        assert_eq!(engine.render_pixel(50, 50), 0xFFE2E8F0);
        assert_eq!(engine.render_pixel(108, 108), 0xFFE2E8F0);
    }

    #[test]
    fn native_flow_transparent_rect_passes_through_to_underlying_layer() {
        let mut engine = NativeFlowEngine::new(720, 1234);
        // Base fill (red 0xFFFF0000) covered by transparent rect (alpha = 0)
        engine.layout.rects[0] = crate::layout::RectItem {
            x: 10,
            y: 10,
            w: 50,
            h: 50,
            color: 0xFFFF0000,
            kind: crate::layout::RectKind::Fill,
        };
        engine.layout.rects[1] = crate::layout::RectItem {
            x: 10,
            y: 10,
            w: 50,
            h: 50,
            color: 0x00FFFFFF, // Transparent
            kind: crate::layout::RectKind::Fill,
        };
        engine.layout.rect_count = 2;

        assert_eq!(engine.render_pixel(25, 25), 0xFFFF0000);
    }

    /// Acceptance: a `<script>` that creates an element and sets its text is
    /// executed at load, and the new content reaches the display list and the
    /// rasterized pixels -- not merely the DOM or the source string.
    #[test]
    fn dynamic_script_mutation_reaches_rendered_pixels() {
        let with_script = "<html><body><p id=\"s\">start</p>\
<script>var d = document.createElement('p'); d.textContent = 'DYNAMIC'; \
document.body.appendChild(d);</script></body></html>";
        let mut engine = NativeFlowEngine::new(720, 1234);
        assert!(engine.load_html(with_script, None).is_ok());

        // A laid-out text run carries the injected word.
        let run = engine.layout().runs[..engine.layout().run_count]
            .iter()
            .find(|r| r.bytes(engine.dom()).windows(7).any(|w| w == b"DYNAMIC"))
            .expect("the script-injected text must be laid out as a run");

        // The run's box rasterizes to glyph ink, not a blank background.
        let mut ink = false;
        for y in run.y as usize..run.y as usize + run.h as usize {
            for x in run.x as usize..run.x as usize + run.w as usize {
                let px = engine.render_pixel(x, y);
                if px != 0xFFFFFFFF && px != 0xFF121212 {
                    ink = true;
                    break;
                }
            }
            if ink {
                break;
            }
        }
        assert!(ink, "the script-injected text must rasterize to pixels");

        // Control: the same page without the script has no such run, proving
        // the pixels came from script execution and not the source markup.
        let without_script = "<html><body><p id=\"s\">start</p></body></html>";
        let mut control = NativeFlowEngine::new(720, 1234);
        assert!(control.load_html(without_script, None).is_ok());
        let leaked = control.layout().runs[..control.layout().run_count]
            .iter()
            .any(|r| r.bytes(control.dom()).windows(7).any(|w| w == b"DYNAMIC"));
        assert!(!leaked, "without the script the injected text must be absent");
        assert!(
            engine.layout().run_count > control.layout().run_count,
            "the script must add at least one laid-out run"
        );
    }

    /// Acceptance: a listener registered with `addEventListener` for
    /// `DOMContentLoaded` runs during load and its DOM mutation is laid out.
    #[test]
    fn dom_content_loaded_listener_builds_content_at_load() {
        let html = "<html><body>\
<script>function boot() { var s = document.createElement('p'); \
s.textContent = 'BOOTED'; document.body.appendChild(s); } \
document.addEventListener('DOMContentLoaded', boot);</script></body></html>";
        let mut engine = NativeFlowEngine::new(720, 1234);
        assert!(engine.load_html(html, None).is_ok());

        let laid_out = engine.layout().runs[..engine.layout().run_count]
            .iter()
            .any(|r| r.bytes(engine.dom()).windows(6).any(|w| w == b"BOOTED"));
        assert!(
            laid_out,
            "the DOMContentLoaded listener must run at load and its content must be laid out"
        );
    }

    const DYNAMIC_HTML: &str = "<html><head><title>Dynamic App</title></head><body>\
<h1>Interactive</h1>\
<button id=\"btn\" onclick=\"var target = document.getElementById('out'); target.textContent = 'CLICKED';\">Trigger</button>\
<script>\
function init() {\
  var p = document.createElement('p');\
  p.id = 'out';\
  p.textContent = 'READY';\
  document.body.appendChild(p);\
}\
document.addEventListener('DOMContentLoaded', init);\
</script>\
</body></html>";

    /// Acceptance: `DYNAMIC_HTML` exercises `createElement`, `appendChild`,
    /// `p.id = 'out'`, `textContent`, `DOMContentLoaded`, button `<button>`
    /// rendering, `onclick` live mutation resolved via `getElementById('out')`
    /// (without any harness `set_attr` workaround), and relayout + repaint.
    #[test]
    fn dynamic_html_end_to_end_load_button_onclick_relayout_and_repaint() {
        let mut engine = NativeFlowEngine::new(720, 1234);
        assert!(engine.load_html(DYNAMIC_HTML, None).is_ok());
        assert_eq!(engine.title(), "Dynamic App");
        assert!(engine.script_report().mutated);
        assert_eq!(engine.script_report().last_error, None);

        // 1. DOMContentLoaded created <p id="out">READY</p> and laid it out.
        let ready_run = engine.layout().runs[..engine.layout().run_count]
            .iter()
            .find(|r| r.bytes(engine.dom()).windows(5).any(|w| w == b"READY"))
            .expect("DOMContentLoaded must build and lay out READY");

        let mut ready_ink = false;
        for y in ready_run.y as usize..ready_run.y as usize + ready_run.h as usize {
            for x in ready_run.x as usize..ready_run.x as usize + ready_run.w as usize {
                let px = engine.render_pixel(x, y);
                if px != 0xFFFFFFFF && px != 0xFF121212 {
                    ready_ink = true;
                    break;
                }
            }
            if ready_ink {
                break;
            }
        }
        assert!(ready_ink, "READY must rasterize to glyph ink");

        // 2. <button> child text node is in FieldItem.value and renders to pixels.
        let btn = engine.layout().fields[..engine.layout().field_count]
            .iter()
            .find(|f| f.kind == crate::layout::FieldKind::Button)
            .expect("button field must be laid out");
        assert_eq!(btn.value.get(engine.dom()), b"Trigger");

        let bx = (btn.x as usize) + (btn.w as usize) / 2;
        let by = (btn.y as usize) + (btn.h as usize) / 2;
        let mut btn_ink = false;
        for y in btn.y as usize..btn.y as usize + btn.h as usize {
            for x in btn.x as usize..btn.x as usize + btn.w as usize {
                let px = engine.render_pixel(x, y);
                if px == 0xFF1E293B {
                    btn_ink = true;
                    break;
                }
            }
            if btn_ink {
                break;
            }
        }
        assert!(btn_ink, "<button> label 'Trigger' must rasterize inside button");

        // 3. Tapping the button executes onclick -> getElementById('out') -> relayout.
        let action = engine.handle_touch(bx as u32, by as u32, 1);
        assert_eq!(action, EngineAction::None);
        assert_eq!(engine.script_report().last_error, None);

        let clicked_run = engine.layout().runs[..engine.layout().run_count]
            .iter()
            .find(|r| r.bytes(engine.dom()).windows(7).any(|w| w == b"CLICKED"))
            .expect("onclick mutation must relayout CLICKED");
        let still_ready = engine.layout().runs[..engine.layout().run_count]
            .iter()
            .any(|r| r.bytes(engine.dom()).windows(5).any(|w| w == b"READY"));
        assert!(!still_ready, "old READY run must be replaced by CLICKED after relayout");

        let mut clicked_ink = false;
        for y in clicked_run.y as usize..clicked_run.y as usize + clicked_run.h as usize {
            for x in clicked_run.x as usize..clicked_run.x as usize + clicked_run.w as usize {
                let px = engine.render_pixel(x, y);
                if px != 0xFFFFFFFF && px != 0xFF121212 {
                    clicked_ink = true;
                    break;
                }
            }
            if clicked_ink {
                break;
            }
        }
        assert!(clicked_ink, "CLICKED must rasterize to glyph ink after relayout");
    }

    #[test]
    fn module_script_is_skipped_with_unsupported_status_without_poisoning_classic() {
        let html = "<html><body>\
<script type=\"module\">import { x } from './app.js';</script>\
<script>var p = document.createElement('p'); p.textContent = 'CLASSIC'; document.body.appendChild(p);</script>\
</body></html>";
        let mut engine = NativeFlowEngine::new(720, 1234);
        assert!(engine.load_html(html, None).is_ok());
        assert!(engine.script_report().unsupported_module);
        assert_eq!(engine.script_notice(), Some("unsupported script type: module"));
        assert_eq!(engine.script_report().last_error, None);
        let has_classic = engine.layout().runs[..engine.layout().run_count]
            .iter()
            .any(|r| r.bytes(engine.dom()).windows(7).any(|w| w == b"CLASSIC"));
        assert!(has_classic, "classic script must still run when module script is present");
    }

    #[test]
    fn external_script_src_does_not_consume_inline_slots() {
        let mut buf = [0u8; 2048];
        let mut pos = 0usize;
        let head = b"<html><body>";
        buf[pos..pos + head.len()].copy_from_slice(head);
        pos += head.len();
        let ext = b"<script src=\"/s.js\"></script>";
        for _ in 0..MAX_PAGE_SCRIPTS {
            buf[pos..pos + ext.len()].copy_from_slice(ext);
            pos += ext.len();
        }
        let tail = b"<script>var p = document.createElement('p'); p.textContent = 'INLINE_OK'; document.body.appendChild(p);</script></body></html>";
        buf[pos..pos + tail.len()].copy_from_slice(tail);
        pos += tail.len();
        let html = core::str::from_utf8(&buf[..pos]).unwrap();
        let mut engine = NativeFlowEngine::new(720, 1234);
        assert!(engine.load_html(html, None).is_ok());
        assert_eq!(engine.script_report().skipped_external, MAX_PAGE_SCRIPTS);
        assert!(!engine.script_report().truncated);
        let ok = engine.layout().runs[..engine.layout().run_count]
            .iter()
            .any(|r| r.bytes(engine.dom()).windows(9).any(|w| w == b"INLINE_OK"));
        assert!(ok, "inline script after MAX_PAGE_SCRIPTS external scripts must run");
    }

    #[test]
    fn oversized_inline_script_is_not_truncated_mid_statement() {
        let mut buf = [0u8; 8192];
        let mut pos = 0usize;
        let head = b"<html><body><script>var x = 1; ";
        buf[pos..pos + head.len()].copy_from_slice(head);
        pos += head.len();
        let stmt = b"x = x + 1; ";
        while pos <= head.len() + SCRIPT_BUF_BYTES {
            buf[pos..pos + stmt.len()].copy_from_slice(stmt);
            pos += stmt.len();
        }
        let tail = b"var bad = document.createElement('p'); bad.textContent = 'BAD'; document.body.appendChild(bad);</script><script>var ok = document.createElement('p'); ok.textContent = 'SAFE'; document.body.appendChild(ok);</script></body></html>";
        buf[pos..pos + tail.len()].copy_from_slice(tail);
        pos += tail.len();
        let html = core::str::from_utf8(&buf[..pos]).unwrap();
        let mut engine = NativeFlowEngine::new(720, 1234);
        assert!(engine.load_html(html, None).is_ok());
        assert!(engine.script_report().truncated);
        assert_eq!(engine.script_report().last_error, None);
        let has_safe = engine.layout().runs[..engine.layout().run_count]
            .iter()
            .any(|r| r.bytes(engine.dom()).windows(4).any(|w| w == b"SAFE"));
        assert!(has_safe, "subsequent fitting script runs without mid-statement syntax error");
    }

    #[test]
    fn persisted_click_listener_runs_on_handle_touch_and_relayouts() {
        let html = "<html><body>\
<button id=\"btn\">Tap</button>\
<p id=\"out\">BEFORE</p>\
<script>\
var btn = document.getElementById('btn');\
function handleTap() {\
  var out = document.getElementById('out');\
  out.textContent = 'AFTER';\
}\
btn.addEventListener('click', handleTap);\
</script></body></html>";
        let mut engine = NativeFlowEngine::new(720, 1234);
        assert!(engine.load_html(html, Some("https://app.test/")).is_ok());

        let btn = engine.layout().fields[..engine.layout().field_count]
            .iter()
            .find(|f| f.kind == crate::layout::FieldKind::Button)
            .expect("button field laid out");
        let bx = (btn.x as u32) + (btn.w as u32) / 2;
        let by = (btn.y as u32) + (btn.h as u32) / 2;

        let action = engine.handle_touch(bx, by, 1);
        assert_eq!(action, EngineAction::None);
        assert_eq!(engine.script_report().last_error, None);
        let has_after = engine.layout().runs[..engine.layout().run_count]
            .iter()
            .any(|r| r.bytes(engine.dom()).windows(5).any(|w| w == b"AFTER"));
        assert!(has_after, "persisted click listener must mutate DOM and relayout");
    }

    #[test]
    fn csp_blocks_inline_script_and_disallowed_subresource_urls() {
        let html = "<html><head>\
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; style-src 'self'; img-src https://cdn.test\">\
</head><body>\
<button id=\"btn\" onclick=\"var out = document.getElementById('out'); out.textContent = 'HACKED';\">Tap</button>\
<p id=\"out\">SAFE</p>\
<script>var out = document.getElementById('out'); out.textContent = 'INJECTED';</script>\
</body></html>";
        let mut engine = NativeFlowEngine::new(720, 1234);
        assert!(engine.load_html(html, Some("https://app.test/page")).is_ok());

        assert!(!engine.csp().allows_inline_script());
        assert!(engine.allows_style_url(b"https://app.test/site.css"));
        assert!(!engine.allows_style_url(b"https://evil.test/site.css"));
        assert!(engine.allows_image_url(b"https://cdn.test/pic.png"));
        assert!(!engine.allows_image_url(b"https://app.test/pic.png"));

        let has_injected = engine.layout().runs[..engine.layout().run_count]
            .iter()
            .any(|r| r.bytes(engine.dom()).windows(8).any(|w| w == b"INJECTED"));
        assert!(!has_injected, "CSP without unsafe-inline must block <script>");

        let btn = engine.layout().fields[..engine.layout().field_count]
            .iter()
            .find(|f| f.kind == crate::layout::FieldKind::Button)
            .expect("button exists");
        engine.handle_touch(
            (btn.x as u32) + (btn.w as u32) / 2,
            (btn.y as u32) + (btn.h as u32) / 2,
            1,
        );

        let has_hacked = engine.layout().runs[..engine.layout().run_count]
            .iter()
            .any(|r| r.bytes(engine.dom()).windows(6).any(|w| w == b"HACKED"));
        assert!(!has_hacked, "CSP without unsafe-inline must block onclick handler");
    }

    #[test]
    fn csp_connect_src_enforced_by_page_script_runner_and_engine() {
        // 1. Script runner with connect-src 'none' blocks same-origin fetch() with SecurityError.
        let mut dom_blocked = Dom::new();
        dom_blocked.parse(
            b"<html><body><p id=\"out\">INIT</p>\
<script>fetch('https://app.test/api'); document.getElementById('out').textContent = 'REACHED';</script>\
</body></html>",
        );
        let mut storage = crate::WebStorage::new();
        let mut listeners = crate::js::PersistedListeners::new();
        let csp_block = crate::http::CspPolicy::parse(
            b"default-src 'self'; script-src 'unsafe-inline'; connect-src 'none'",
        );
        let blocked_report = run_page_scripts_with_storage_listeners_and_csp(
            &mut dom_blocked,
            &mut storage,
            b"https://app.test/home",
            &mut listeners,
            Some(csp_block),
        );
        assert_eq!(
            blocked_report.last_error,
            Some(crate::js::JsError::SecurityError)
        );
        assert_eq!(blocked_report.executed_count, 0);

        // 2. Script runner with connect-src 'self' permits same-origin fetch() and continues execution.
        let mut dom_allowed = Dom::new();
        dom_allowed.parse(
            b"<html><body><p id=\"out\">INIT</p>\
<script>fetch('https://app.test/api'); document.getElementById('out').textContent = 'ALLOWED';</script>\
</body></html>",
        );
        let mut listeners_ok = crate::js::PersistedListeners::new();
        let csp_allow = crate::http::CspPolicy::parse(
            b"default-src 'self'; script-src 'unsafe-inline'; connect-src 'self'",
        );
        let allowed_report = run_page_scripts_with_storage_listeners_and_csp(
            &mut dom_allowed,
            &mut storage,
            b"https://app.test/home",
            &mut listeners_ok,
            Some(csp_allow),
        );
        assert_eq!(allowed_report.last_error, None);
        assert_eq!(allowed_report.executed_count, 1);
        assert!(allowed_report.mutated);

        // 3. End-to-end through NativeFlowEngine::load_html with <meta> CSP connect-src.
        let html = "<html><head>\
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; script-src 'unsafe-inline'; connect-src https://api.test\">\
</head><body><p id=\"out\">SAFE</p>\
<script>fetch('https://app.test/api'); document.getElementById('out').textContent = 'REACHED';</script>\
</body></html>";
        let mut engine = NativeFlowEngine::new(720, 1234);
        assert!(engine.load_html(html, Some("https://app.test/page")).is_ok());
        assert_eq!(
            engine.script_report().last_error,
            Some(crate::js::JsError::SecurityError)
        );
        let has_reached = engine.layout().runs[..engine.layout().run_count]
            .iter()
            .any(|r| r.bytes(engine.dom()).windows(7).any(|w| w == b"REACHED"));
        assert!(!has_reached, "fetch() blocked by CSP connect-src must halt script before DOM mutation");
    }

    #[test]
    fn meta_viewport_controls_effective_layout_width() {
        let html_wide = "<html><head><meta name=\"viewport\" content=\"width=980\"></head>\
<body><div style=\"background:#111111;border:1px solid #333333\">box</div></body></html>";
        let mut engine_wide = NativeFlowEngine::new(720, 1234);
        assert!(engine_wide.load_html(html_wide, None).is_ok());
        assert_eq!(
            engine_wide
                .dom()
                .meta()
                .viewport
                .effective_content_width(720, 32),
            980
        );
        let max_w_wide = engine_wide.layout().rects[..engine_wide.layout().rect_count]
            .iter()
            .map(|r| r.w)
            .max()
            .unwrap_or(0);
        assert!(
            max_w_wide >= 900,
            "width=980 viewport must lay out full-width block around 980px, got {max_w_wide}"
        );

        let html_device = "<html><head><meta name=\"viewport\" content=\"width=device-width\"></head>\
<body><div style=\"background:#111111;border:1px solid #333333\">box</div></body></html>";
        let mut engine_device = NativeFlowEngine::new(720, 1234);
        assert!(engine_device.load_html(html_device, None).is_ok());
        let max_w_device = engine_device.layout().rects[..engine_device.layout().rect_count]
            .iter()
            .map(|r| r.w)
            .max()
            .unwrap_or(0);
        assert!(
            max_w_device <= 688 && max_w_device >= 600,
            "width=device-width must lay out near 688px, got {max_w_device}"
        );
    }

    #[test]
    fn e2e_page_scripts_use_math_json_classlist_query_selector_and_csp() {
        let html = "<html><head>\
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; script-src 'unsafe-inline' https://scripts.test; style-src 'self'; img-src https://cdn.test; connect-src 'self'\">\
</head><body>\
<p id=\"out\" class=\"init\">WAIT</p>\
<script>\
var out = document.querySelector('#out');\
out.classList.add('ready');\
out.classList.remove('init');\
var n = Math.max(parseInt('42px'), Math.abs(-10), parseFloat('7.5'));\
if (!isNaN(n) && isNaN(parseInt('bad', 99))) {\
  fetch('https://app.test/api');\
  out.textContent = JSON.stringify([n, 2]);\
}\
</script>\
</body></html>";
        let mut engine = NativeFlowEngine::new(720, 1234);
        assert!(engine.load_html(html, Some("https://app.test/home")).is_ok());

        assert_eq!(engine.script_report().last_error, None);
        assert!(engine.script_report().mutated);
        let has_json = engine.layout().runs[..engine.layout().run_count]
            .iter()
            .any(|r| r.bytes(engine.dom()).windows(6).any(|w| w == b"[42,2]"));
        assert!(has_json, "page script must render JSON.stringify([42,2])");

        // CSP resource helpers: allowed vs denied.
        assert!(engine.allows_script_url(b"https://scripts.test/app.js"));
        assert!(!engine.allows_script_url(b"https://evil.test/app.js"));
        assert!(engine.allows_style_url(b"https://app.test/site.css"));
        assert!(!engine.allows_style_url(b"https://evil.test/site.css"));
        assert!(engine.allows_image_url(b"https://cdn.test/logo.png"));
        assert!(!engine.allows_image_url(b"https://app.test/logo.png"));
        assert!(engine.allows_connect_url(b"https://app.test/api"));
        assert!(!engine.allows_connect_url(b"https://evil.test/api"));
    }

    #[test]
    fn e2e_onclick_and_timer_callback_enforce_csp_connect_src() {
        let html = "<html><head>\
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; script-src 'unsafe-inline'; connect-src 'none'\">\
</head><body>\
<button id=\"go\" onclick=\"fetch('https://app.test/api'); document.getElementById('out').textContent = 'MUTATED';\">Go</button>\
<p id=\"out\">SAFE</p>\
<script>function onTick() { fetch('https://app.test/api'); }</script>\
</body></html>";
        let mut engine = NativeFlowEngine::new(720, 1234);
        assert!(engine.load_html(html, Some("https://app.test/home")).is_ok());
        assert_eq!(engine.script_report().last_error, None);

        // Tap button: onclick fetch() must be blocked by connect-src 'none'.
        let btn = engine.layout().fields[..engine.layout().field_count]
            .iter()
            .find(|f| f.kind == crate::layout::FieldKind::Button)
            .expect("button exists");
        engine.handle_touch(
            (btn.x as u32) + (btn.w as u32) / 2,
            (btn.y as u32) + (btn.h as u32) / 2,
            1,
        );
        assert_eq!(
            engine.script_report().last_error,
            Some(crate::js::JsError::SecurityError)
        );
        let has_mutated = engine.layout().runs[..engine.layout().run_count]
            .iter()
            .any(|r| r.bytes(engine.dom()).windows(7).any(|w| w == b"MUTATED"));
        assert!(!has_mutated, "blocked onclick fetch must halt before DOM mutation");

        // Timer callback runner: blocked under connect-src 'none', allowed under connect-src 'self'.
        let mut dom = Dom::new();
        dom.parse(b"<html><body><script>function onTick() { fetch('https://app.test/api'); }</script></body></html>");
        let mut storage = crate::WebStorage::new();
        let csp_block = crate::http::CspPolicy::parse(b"connect-src 'none'");
        assert_eq!(
            run_named_callback_with_storage_and_csp(
                &mut dom,
                b"onTick",
                &mut storage,
                b"https://app.test/home",
                Some(csp_block),
            ),
            Err(crate::js::JsError::SecurityError)
        );
        let csp_allow = crate::http::CspPolicy::parse(b"connect-src 'self'");
        assert_eq!(
            run_named_callback_with_storage_and_csp(
                &mut dom,
                b"onTick",
                &mut storage,
                b"https://app.test/home",
                Some(csp_allow),
            ),
            Ok((false, false))
        );
    }

    #[test]
    fn native_flow_engine_toggles_checkbox_radio_and_cycles_select_with_change_events() {
        let html = "<html><head><style>\
.hidden { display: none; }\
.panel { display: flex; gap: 10px; }\
</style></head><body>\
<div class=\"hidden\">HIDDEN_BLOCK</div>\
<div class=\"panel\">\
<input id=\"cb\" type=\"checkbox\">\
<input id=\"r1\" type=\"radio\" name=\"choice\" value=\"a\" checked>\
<input id=\"r2\" type=\"radio\" name=\"choice\" value=\"b\">\
<select id=\"sel\"><option value=\"one\">One</option><option value=\"two\">Two</option></select>\
<input id=\"txt\" type=\"text\" placeholder=\"Type\">\
</div>\
<p id=\"status\">INIT</p>\
<script>\
var cb = document.getElementById('cb');\
var r2 = document.getElementById('r2');\
var sel = document.getElementById('sel');\
var st = document.getElementById('status');\
cb.addEventListener('change', function() { if (cb.checked) { st.textContent = 'CB_ON'; } else { st.textContent = 'CB_OFF'; } });\
r2.addEventListener('change', function() { st.textContent = 'R2_ON'; });\
sel.addEventListener('change', function() { st.textContent = 'SEL_' + sel.value; });\
</script></body></html>";
        let mut engine = NativeFlowEngine::new(720, 1234);
        assert!(engine.load_html(html, Some("https://app.test/form")).is_ok());
        assert_eq!(engine.script_report().last_error, None);

        // Hidden block from <style> rule must not appear in runs.
        let has_hidden = engine.layout().runs[..engine.layout().run_count]
            .iter()
            .any(|r| r.bytes(engine.dom()).windows(12).any(|w| w == b"HIDDEN_BLOCK"));
        assert!(!has_hidden, ".hidden display:none must hide block");

        // 1. Tap checkbox -> becomes checked, renders checked pixel, fires 'change'.
        let cb = engine.layout().fields[0];
        let cb_cx = (cb.x as usize) + (cb.w as usize) / 2;
        let cb_cy = (cb.y as usize) + (cb.h as usize) / 2;
        assert_ne!(engine.render_pixel(cb_cx, cb_cy), 0xFF2563EB);
        assert_eq!(engine.handle_touch(cb_cx as u32, cb_cy as u32, 1), EngineAction::None);
        assert_eq!(engine.render_pixel(cb_cx, cb_cy), 0xFF2563EB);
        assert!(engine.layout().runs[..engine.layout().run_count]
            .iter()
            .any(|r| r.bytes(engine.dom()).windows(5).any(|w| w == b"CB_ON")));

        // 2. Tap radio r2 -> clears r1, checks r2, fires 'change'.
        let r2 = engine.layout().fields[2];
        engine.handle_touch(
            (r2.x as u32) + (r2.w as u32) / 2,
            (r2.y as u32) + (r2.h as u32) / 2,
            1,
        );
        assert!(!engine.layout().fields[1].checked, "r1 must uncheck when r2 selected");
        assert!(engine.layout().fields[2].checked, "r2 must check on tap");
        assert!(engine.layout().runs[..engine.layout().run_count]
            .iter()
            .any(|r| r.bytes(engine.dom()).windows(5).any(|w| w == b"R2_ON")));

        // 3. Tap select -> cycles from 'one' to 'two' and fires 'change'.
        let sel = engine.layout().fields[3];
        engine.handle_touch(
            (sel.x as u32) + (sel.w as u32) / 2,
            (sel.y as u32) + (sel.h as u32) / 2,
            1,
        );
        assert!(engine.layout().runs[..engine.layout().run_count]
            .iter()
            .any(|r| r.bytes(engine.dom()).windows(7).any(|w| w == b"SEL_two")));
    }

    #[test]
    fn native_flow_engine_supports_text_input_reset_and_get_form_submission() {
        let html = "<html><head>\
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self' https://cdn.test; script-src 'self' 'unsafe-inline'\">\
<meta http-equiv=\"Content-Security-Policy\" content=\"script-src 'unsafe-inline' 'self'\">\
</head><body>\
<form id=\"f\" action=\"/search\" method=\"get\">\
<input id=\"q\" name=\"q\" type=\"text\" value=\"hi\">\
<input id=\"pw\" name=\"pw\" type=\"password\" value=\"\">\
<input id=\"go\" type=\"submit\" value=\"Go\">\
<input id=\"rst\" type=\"reset\" value=\"Reset\">\
</form>\
<p id=\"log\">READY</p>\
<script>\
var q = document.getElementById('q');\
var log = document.getElementById('log');\
q.addEventListener('input', function() { log.textContent = 'IN_' + q.value; });\
q.addEventListener('change', function() { log.textContent = 'CH_' + q.value; });\
</script></body></html>";
        let mut engine = NativeFlowEngine::new(720, 1234);
        assert!(engine.load_html(html, Some("https://app.test/page")).is_ok());
        assert_eq!(engine.script_report().last_error, None);

        // Multi-meta CSP merges without widening.
        assert!(!engine.allows_script_url(b"https://cdn.test/x.js"));
        assert!(engine.allows_script_url(b"https://app.test/x.js"));

        // Focus text input -> returns FocusInput and accepts typed bytes + backspace.
        let q = engine.layout().fields[0];
        let action = engine.handle_touch(
            (q.x as u32) + (q.w as u32) / 2,
            (q.y as u32) + (q.h as u32) / 2,
            1,
        );
        assert_eq!(action, EngineAction::FocusInput(q.node as u32));
        assert_eq!(engine.focused_field(), Some(q.node));
        assert!(engine.input_byte(b'!'));
        assert!(engine.input_byte(b'?'));
        assert!(engine.backspace_input());
        assert!(engine.layout().runs[..engine.layout().run_count]
            .iter()
            .any(|r| r.bytes(engine.dom()).windows(6).any(|w| w == b"IN_hi!")));

        // Focus password field -> blurs `q` (firing 'change') and renders focus border.
        let pw = engine.layout().fields[1];
        engine.handle_touch(
            (pw.x as u32) + (pw.w as u32) / 2,
            (pw.y as u32) + (pw.h as u32) / 2,
            1,
        );
        assert!(engine.layout().runs[..engine.layout().run_count]
            .iter()
            .any(|r| r.bytes(engine.dom()).windows(6).any(|w| w == b"CH_hi!")));
        assert_eq!(engine.render_pixel(pw.x as usize, pw.y as usize), 0xFF2563EB);

        // Submit form -> encodes GET query and yields EngineAction::Navigate.
        let go = engine.layout().fields[2];
        let submit_action = engine.handle_touch(
            (go.x as u32) + (go.w as u32) / 2,
            (go.y as u32) + (go.h as u32) / 2,
            1,
        );
        match submit_action {
            EngineAction::Navigate(buf, len) => {
                assert_eq!(&buf[..len], b"https://app.test/search?q=hi%21&pw=");
            }
            other => panic!("expected Navigate on GET form submit, got {other:?}"),
        }

        // Tap Reset -> restores `q` back to initial value `"hi"`.
        let rst = engine.layout().fields[3];
        assert_eq!(
            engine.handle_touch(
                (rst.x as u32) + (rst.w as u32) / 2,
                (rst.y as u32) + (rst.h as u32) / 2,
                1,
            ),
            EngineAction::None
        );
        assert_eq!(engine.dom().attr(q.node, b"value"), Some(&b"hi"[..]));
    }
}
