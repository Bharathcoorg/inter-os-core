// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Android Compatibility Runtime (ACR) Dalvik Virtual Machine Engine
//!
//! Provides a bounded interpreter for a deliberately limited subset of Dalvik bytecode.
//! This implementation is kernel-mediated and is not ART or a separate Ring-3 Android
//! runtime. Unsupported opcodes and framework effects fail closed; callers must not
//! treat this interpreter as general APK compatibility or a process-isolation boundary.

#[path = "intent_bundle.rs"]
mod intent_bundle;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use crate::binder::Parcel;
use interos_android_format::dex::*;
use interos_android_format::resources::{ResourceTable, ResourceValue};

/// Diagnostic metadata recorded when [`DalvikVmError::UnsupportedFrameworkApi`] occurs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedFrameworkApiInfo {
    pub caller_class: String,
    pub caller_method: String,
    pub instruction_offset: usize,
    pub api_class: String,
    pub api_method: String,
    pub api_proto: String,
}

/// Errors encountered during Dalvik bytecode execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DalvikVmError {
    MethodNotFound,
    InvalidBytecode,
    RegisterOutOfBounds,
    ExecutionStepLimit,
    IllegalInstruction(u8),
    SecurityViolationForbiddenApi,
    UnsupportedFrameworkApi,
    ObjectHeapLimitExceeded,
    DivideByZero,
    ArrayIndexOutOfBounds,
    NullPointerDereference,
    UnhandledException(u32),
    MonitorBlocked(u32),
}

/// Per-slice instruction budget for cooperative scheduling. A thread that
/// exhausts this budget without returning yields to the scheduler and resumes
/// at its saved pc on the next slice; it is not a fault.
pub const SLICE_STEP_LIMIT: usize = 4096;

/// The result of running one cooperative slice for a managed thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThreadSliceOutcome {
    /// The thread executed a return and is now finished.
    Returned,
    /// The thread exhausted its slice budget and must be re-enqueued; its pc
    /// has been advanced and persisted so it resumes at the next instruction.
    Yielded,
    /// The thread blocked on a monitor and must not be re-enqueued until the
    /// monitor is released.
    Blocked,
    /// The thread hit a malformed instruction, illegal operation, or the
    /// cumulative execution limit and must be terminated.
    Fatal(DalvikVmError),
}

/// Host-level component intent descriptor passed from `DalvikVmState` to
/// `AcrManager` (`ComponentHost`) for `startService`, `bindService`, and
/// `sendBroadcast`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostIntent {
    pub action: Option<String>,
    pub data_uri: Option<String>,
    pub package_name: Option<String>,
    pub component: Option<String>,
}

/// Host-level cursor summary returned by `ComponentHost::host_query_content_provider`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCursorData {
    pub authority: String,
    pub class_name: String,
    pub row_count: usize,
    pub return_value: u32,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<SqlValue>>,
}

/// Errors returned by [`ComponentHost`] when enforcing manifest `enabled`,
/// `exported`, and permission checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostComponentError {
    AppNotFound,
    ComponentNotDeclared,
    ComponentDisabled,
    ComponentNotExported,
    PermissionDenied,
    ExecutionFailed,
}

/// Write/mutation operations routed from `ContentResolver` through [`ComponentHost`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostProviderOp {
    Insert,
    Update,
    Delete,
}

/// Notification posted via `NotificationManager.notify` in `DalvikVmState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostedNotification {
    pub id: i32,
    pub tag: Option<String>,
    pub channel_id: String,
    pub title: String,
    pub text: String,
    pub small_icon: u32,
    pub ongoing: bool,
}

/// Toast shown via `android.widget.Toast.show()` in `DalvikVmState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownToast {
    pub toast_id: u32,
    pub text: String,
    pub duration: i32,
}

/// Result returned by a launched Activity via `Activity.setResult` and
/// delivered to the caller's `onActivityResult(requestCode, resultCode, data)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostActivityResult {
    pub result_code: i32,
    pub data_action: Option<String>,
    pub data_uri: Option<String>,
    pub data_package: Option<String>,
    pub data_component: Option<String>,
}

/// Host bridge allowing `DalvikVmState` DEX bytecode to dispatch Android
/// component operations (`startActivity`, `startActivityForResult`, `startService`,
/// `bindService`, `stopService`, `unbindService`, `sendBroadcast`,
/// `ContentResolver.{query,insert,update,delete}`)
/// into `AcrManager` with `ComponentCaller` authorization and real return values.
pub trait ComponentHost {
    fn host_start_activity(
        &mut self,
        caller_vm: &mut DalvikVmState,
        caller_pid: u32,
        intent: &HostIntent,
        request_code: Option<i32>,
    ) -> Result<Option<HostActivityResult>, HostComponentError>;
    fn host_start_service(
        &mut self,
        caller_vm: &mut DalvikVmState,
        caller_pid: u32,
        intent: &HostIntent,
    ) -> Result<String, HostComponentError>;

    fn host_bind_service(
        &mut self,
        caller_vm: &mut DalvikVmState,
        caller_pid: u32,
        intent: &HostIntent,
    ) -> Result<Option<(String, String)>, HostComponentError>;

    fn host_stop_service(
        &mut self,
        caller_vm: &mut DalvikVmState,
        caller_pid: u32,
        intent: &HostIntent,
    ) -> Result<bool, HostComponentError>;

    fn host_unbind_service(
        &mut self,
        caller_vm: &mut DalvikVmState,
        caller_pid: u32,
        package_name: Option<&str>,
        service_name: &str,
    ) -> Result<bool, HostComponentError>;

    fn host_send_broadcast(
        &mut self,
        caller_vm: &mut DalvikVmState,
        caller_pid: u32,
        intent: &HostIntent,
    ) -> Result<usize, HostComponentError>;

    fn host_query_content_provider(
        &mut self,
        caller_vm: &mut DalvikVmState,
        caller_pid: u32,
        authority: &str,
        uri: &str,
    ) -> Result<HostCursorData, HostComponentError>;

    fn host_mutate_content_provider(
        &mut self,
        caller_vm: &mut DalvikVmState,
        caller_pid: u32,
        authority: &str,
        uri: &str,
        op: HostProviderOp,
    ) -> Result<HostCursorData, HostComponentError>;
}

const MAX_TRIES_COUNT: usize = 256;
const MAX_CATCH_HANDLERS_PER_TRY: usize = 256;

/// Checks if thrown exception is compatible with catch type descriptor according to Java exception hierarchy.
fn is_exception_compatible(dex: &DexPackage, thrown_desc: &str, catch_type_idx: u32) -> bool {
    let Some(catch_desc) = dex.types.get(catch_type_idx as usize) else {
        return false;
    };
    if catch_desc == thrown_desc {
        return true;
    }
    match catch_desc.as_str() {
        "Ljava/lang/Object;" | "Ljava/lang/Throwable;" => true,
        "Ljava/lang/Exception;" => !matches!(
            thrown_desc,
            "Ljava/lang/Error;" | "Ljava/lang/VirtualMachineError;" | "Ljava/lang/OutOfMemoryError;"
        ),
        "Ljava/lang/RuntimeException;" => matches!(
            thrown_desc,
            "Ljava/lang/RuntimeException;"
                | "Ljava/lang/NullPointerException;"
                | "Ljava/lang/IndexOutOfBoundsException;"
                | "Ljava/lang/ArrayIndexOutOfBoundsException;"
                | "Ljava/lang/StringIndexOutOfBoundsException;"
                | "Ljava/lang/IllegalArgumentException;"
                | "Ljava/lang/IllegalStateException;"
                | "Ljava/lang/ArithmeticException;"
                | "Ljava/lang/ClassCastException;"
        ),
        "Ljava/lang/IndexOutOfBoundsException;" => matches!(
            thrown_desc,
            "Ljava/lang/IndexOutOfBoundsException;"
                | "Ljava/lang/ArrayIndexOutOfBoundsException;"
                | "Ljava/lang/StringIndexOutOfBoundsException;"
        ),
        _ => false,
    }
}

/// Finds a matching catch handler offset in bytes for a given bytecode pc within the method.
/// Validates tries_size, bounded handlers, safe sleb128 abs without overflow, and instruction 2-byte alignment.
fn find_catch_handler(
    dex: &DexPackage,
    code_offset: usize,
    pc_bytes: usize,
    ex_class_desc: Option<&str>,
) -> Option<usize> {
    if code_offset == 0 || code_offset + 16 > dex.raw.len() {
        return None;
    }
    let tries_size = u16::from_le_bytes([dex.raw[code_offset + 6], dex.raw[code_offset + 7]]) as usize;
    if tries_size == 0 || tries_size > MAX_TRIES_COUNT {
        return None;
    }
    let insns_size = u32::from_le_bytes([
        dex.raw[code_offset + 12],
        dex.raw[code_offset + 13],
        dex.raw[code_offset + 14],
        dex.raw[code_offset + 15],
    ]) as usize;
    let insns_bytes_len = insns_size.checked_mul(2)?;
    let padding = if insns_size % 2 == 1 { 2 } else { 0 };
    let tries_start = code_offset.checked_add(16)?.checked_add(insns_bytes_len)?.checked_add(padding)?;
    let tries_bytes = tries_size.checked_mul(8)?;
    let handlers_list_start = tries_start.checked_add(tries_bytes)?;
    if handlers_list_start > dex.raw.len() {
        return None;
    }

    let code_unit_pc = (pc_bytes / 2) as u32;

    for i in 0..tries_size {
        let try_offset = tries_start + i * 8;
        if try_offset + 8 > dex.raw.len() {
            break;
        }
        let start_addr = u32::from_le_bytes([
            dex.raw[try_offset],
            dex.raw[try_offset + 1],
            dex.raw[try_offset + 2],
            dex.raw[try_offset + 3],
        ]);
        let insn_count = u16::from_le_bytes([
            dex.raw[try_offset + 4],
            dex.raw[try_offset + 5],
        ]) as u32;
        let handler_off = u16::from_le_bytes([
            dex.raw[try_offset + 6],
            dex.raw[try_offset + 7],
        ]) as usize;

        if code_unit_pc >= start_addr && code_unit_pc < start_addr.saturating_add(insn_count) {
            let mut cur = handlers_list_start.checked_add(handler_off)?;
            if cur >= dex.raw.len() {
                return None;
            }
            let handler_size = read_sleb128(&dex.raw, &mut cur).ok()?;
            if handler_size == i32::MIN {
                return None;
            }
            let abs_size = handler_size.unsigned_abs() as usize;
            if abs_size > MAX_CATCH_HANDLERS_PER_TRY {
                return None;
            }

            for _ in 0..abs_size {
                let type_idx = read_uleb128(&dex.raw, &mut cur).ok()?;
                let target_addr = read_uleb128(&dex.raw, &mut cur).ok()?;

                let matches = if let Some(ex_desc) = ex_class_desc {
                    is_exception_compatible(dex, ex_desc, type_idx)
                } else {
                    true
                };

                if matches {
                    let target_byte_pc = (target_addr as usize).checked_mul(2)?;
                    if target_byte_pc < insns_bytes_len && (target_byte_pc % 2 == 0) {
                        return Some(target_byte_pc);
                    }
                }
            }

            if handler_size <= 0 {
                let catch_all_addr = read_uleb128(&dex.raw, &mut cur).ok()?;
                let target_byte_pc = (catch_all_addr as usize).checked_mul(2)?;
                if target_byte_pc < insns_bytes_len && (target_byte_pc % 2 == 0) {
                    return Some(target_byte_pc);
                }
            }
        }
    }

    None
}

/// Decodes Dalvik format 35c's C/D/E/F/G register list and validates the count.
fn decode_invoke_registers(insns: &[u8], pc: usize) -> Result<([usize; 5], usize), DalvikVmError> {
    if pc.checked_add(6).filter(|end| *end <= insns.len()).is_none() { return Err(DalvikVmError::InvalidBytecode); }
    let count = (insns[pc + 1] >> 4) as usize;
    if count > 5 { return Err(DalvikVmError::InvalidBytecode); }
    let regs = [
        (insns[pc + 4] & 0x0f) as usize,
        (insns[pc + 4] >> 4) as usize,
        (insns[pc + 5] & 0x0f) as usize,
        (insns[pc + 5] >> 4) as usize,
        (insns[pc + 1] & 0x0f) as usize,
    ];
    Ok((regs, count))
}

/// Typed value stored inside an Android Bundle or Intent extras.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleValue {
    String(String),
    Int(i32),
    Long(i64),
    Float(u32),
    Boolean(bool),
    Bundle(BTreeMap<String, BundleValue>),
    StringArrayList(Vec<String>),
    Parcelable(u32),
    Serializable(u32),
}

/// Typed value stored inside `org.json.JSONObject` / `org.json.JSONArray`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    FloatBits(u64),
    String(String),
    Object(BTreeMap<String, JsonValue>),
    Array(Vec<JsonValue>),
}

impl JsonValue {
    fn estimated_size_bytes(&self) -> usize {
        core::mem::size_of::<Self>()
            + match self {
                JsonValue::String(s) => s.len(),
                JsonValue::Object(m) => m.iter().map(|(k, v)| k.len() + v.estimated_size_bytes() + 24).sum(),
                JsonValue::Array(a) => a.iter().map(|v| v.estimated_size_bytes()).sum(),
                _ => 0,
            }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Int(i) => Some(*i),
            JsonValue::FloatBits(b) => Some(f64::from_bits(*b) as i64),
            JsonValue::String(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            JsonValue::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
            JsonValue::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<String> {
        match self {
            JsonValue::String(s) => Some(s.clone()),
            JsonValue::Int(i) => Some(alloc::format!("{}", i)),
            JsonValue::FloatBits(b) => Some(alloc::format!("{}", f64::from_bits(*b))),
            JsonValue::Bool(b) => Some(String::from(if *b { "true" } else { "false" })),
            JsonValue::Null => None,
            other => {
                let mut out = String::new();
                serialize_json_value(other, &mut out);
                Some(out)
            }
        }
    }
}

fn serialize_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = core::fmt::Write::write_fmt(out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn serialize_json_value(val: &JsonValue, out: &mut String) {
    match val {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Int(i) => {
            let _ = core::fmt::Write::write_fmt(out, format_args!("{}", i));
        }
        JsonValue::FloatBits(b) => {
            let f = f64::from_bits(*b);
            if f.is_finite() {
                let _ = core::fmt::Write::write_fmt(out, format_args!("{}", f));
            } else {
                out.push_str("null");
            }
        }
        JsonValue::String(s) => serialize_json_string(s, out),
        JsonValue::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                serialize_json_value(item, out);
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                serialize_json_string(k, out);
                out.push(':');
                serialize_json_value(v, out);
            }
            out.push('}');
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self { bytes: s.as_bytes(), pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, ()> {
        if depth > 32 {
            return Err(());
        }
        match self.peek() {
            Some(b'{') => self.parse_object(depth).map(JsonValue::Object),
            Some(b'[') => self.parse_array(depth).map(JsonValue::Array),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b't') => {
                if self.bytes[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(JsonValue::Bool(true))
                } else {
                    Err(())
                }
            }
            Some(b'f') => {
                if self.bytes[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(JsonValue::Bool(false))
                } else {
                    Err(())
                }
            }
            Some(b'n') => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(JsonValue::Null)
                } else {
                    Err(())
                }
            }
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            _ => Err(()),
        }
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        if self.peek() != Some(b'"') {
            return Err(());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                if self.pos >= self.bytes.len() {
                    return Err(());
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err(());
                        }
                        let hex = core::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).map_err(|_| ())?;
                        let code = u32::from_str_radix(hex, 16).map_err(|_| ())?;
                        self.pos += 4;
                        out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                    }
                    _ => return Err(()),
                }
            } else if b < 0x20 {
                return Err(());
            } else if b < 0x80 {
                out.push(b as char);
            } else {
                // Multi-byte UTF-8 sequence
                let start = self.pos - 1;
                let width = if b & 0xE0 == 0xC0 { 2 } else if b & 0xF0 == 0xE0 { 3 } else if b & 0xF8 == 0xF0 { 4 } else { return Err(()); };
                if start + width > self.bytes.len() {
                    return Err(());
                }
                let s = core::str::from_utf8(&self.bytes[start..start + width]).map_err(|_| ())?;
                out.push_str(s);
                self.pos = start + width;
            }
        }
        Err(())
    }

    fn parse_number(&mut self) -> Result<JsonValue, ()> {
        let start = self.pos;
        let mut is_float = false;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err(());
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(());
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(());
            }
        }
        let num_str = core::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| ())?;
        if is_float {
            let f = num_str.parse::<f64>().map_err(|_| ())?;
            Ok(JsonValue::FloatBits(f.to_bits()))
        } else {
            let i = num_str.parse::<i64>().map_err(|_| ())?;
            Ok(JsonValue::Int(i))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<BTreeMap<String, JsonValue>, ()> {
        if self.peek() != Some(b'{') {
            return Err(());
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(map);
        }
        loop {
            if map.len() >= 4096 {
                return Err(());
            }
            let key = self.parse_string()?;
            if self.peek() != Some(b':') {
                return Err(());
            }
            self.pos += 1;
            let val = self.parse_value(depth + 1)?;
            map.insert(key, val);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(map);
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Vec<JsonValue>, ()> {
        if self.peek() != Some(b'[') {
            return Err(());
        }
        self.pos += 1;
        let mut arr = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(arr);
        }
        loop {
            if arr.len() >= 4096 {
                return Err(());
            }
            let val = self.parse_value(depth + 1)?;
            arr.push(val);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(arr);
                }
                _ => return Err(()),
            }
        }
    }
}

fn parse_json_root_object(s: &str) -> Result<BTreeMap<String, JsonValue>, ()> {
    let mut p = JsonParser::new(s);
    let obj = p.parse_object(0)?;
    if p.peek().is_some() {
        return Err(());
    }
    Ok(obj)
}

fn parse_json_root_array(s: &str) -> Result<Vec<JsonValue>, ()> {
    let mut p = JsonParser::new(s);
    let arr = p.parse_array(0)?;
    if p.peek().is_some() {
        return Err(());
    }
    Ok(arr)
}

fn escape_pref_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '=' => out.push_str("\\="),
            c => out.push(c),
        }
    }
    out
}

fn unescape_pref_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('=') => out.push('='),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

impl BundleValue {
    pub fn estimated_size_bytes(&self) -> usize {
        core::mem::size_of::<Self>() + match self {
            BundleValue::String(s) => s.len(),
            BundleValue::Bundle(m) => m.iter().map(|(k, v)| k.len() + v.estimated_size_bytes() + 32).sum(),
            BundleValue::StringArrayList(list) => {
                list.iter().map(|s| s.len() + core::mem::size_of::<String>()).sum()
            }
            _ => 0,
        }
    }
}

/// Encodes bytes using Android `android.util.Base64` flags (`DEFAULT=0`, `NO_PADDING=1`, `NO_WRAP=2`, `CRLF=4`, `URL_SAFE=8`).
fn android_base64_encode(input: &[u8], flags: u32) -> String {
    if input.is_empty() {
        return String::new();
    }
    const STD_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let no_padding = (flags & 1) != 0;
    let no_wrap = (flags & 2) != 0;
    let crlf = (flags & 4) != 0;
    let url_safe = (flags & 8) != 0;
    let alpha = if url_safe { URL_ALPHA } else { STD_ALPHA };

    let mut raw_chars = Vec::with_capacity(((input.len() + 2) / 3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let triple = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        raw_chars.push(alpha[((triple >> 18) & 0x3F) as usize] as char);
        raw_chars.push(alpha[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            raw_chars.push(alpha[((triple >> 6) & 0x3F) as usize] as char);
        } else if !no_padding {
            raw_chars.push('=');
        }
        if i + 2 < input.len() {
            raw_chars.push(alpha[(triple & 0x3F) as usize] as char);
        } else if !no_padding {
            raw_chars.push('=');
        }
        i += 3;
    }

    let mut out = String::with_capacity(raw_chars.len() + (raw_chars.len() / 76) * 2 + 2);
    let line_sep = if crlf { "\r\n" } else { "\n" };
    for (idx, ch) in raw_chars.into_iter().enumerate() {
        if !no_wrap && idx > 0 && idx % 76 == 0 {
            out.push_str(line_sep);
        }
        out.push(ch);
    }
    if !no_wrap {
        out.push_str(line_sep);
    }
    out
}

/// Decodes bytes using Android `android.util.Base64` flags (`DEFAULT=0`, `NO_WRAP=2`, `URL_SAFE=8`).
fn android_base64_decode(input: &[u8], flags: u32) -> Result<Vec<u8>, &'static str> {
    let url_safe = (flags & 8) != 0;
    let mut vals: Vec<u8> = Vec::with_capacity(input.len());
    let mut pad_count = 0usize;
    let mut total_non_ws = 0usize;

    for &b in input {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        total_non_ws += 1;
        if b == b'=' {
            pad_count += 1;
            if pad_count > 2 {
                return Err("bad base-64");
            }
            continue;
        }
        if pad_count > 0 {
            return Err("bad base-64");
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' if !url_safe => 62,
            b'/' if !url_safe => 63,
            b'-' if url_safe => 62,
            b'_' if url_safe => 63,
            _ => return Err("bad base-64"),
        };
        vals.push(v);
    }

    if total_non_ws == 0 {
        return Ok(Vec::new());
    }
    if total_non_ws % 4 == 1 || (pad_count > 0 && total_non_ws % 4 != 0) {
        return Err("bad base-64");
    }

    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i + 3 < vals.len() {
        let n = ((vals[i] as u32) << 18)
            | ((vals[i + 1] as u32) << 12)
            | ((vals[i + 2] as u32) << 6)
            | (vals[i + 3] as u32);
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push((n & 0xFF) as u8);
        i += 4;
    }
    let rem = vals.len() - i;
    if rem == 2 {
        let n = ((vals[i] as u32) << 18) | ((vals[i + 1] as u32) << 12);
        out.push(((n >> 16) & 0xFF) as u8);
    } else if rem == 3 {
        let n = ((vals[i] as u32) << 18) | ((vals[i + 1] as u32) << 12) | ((vals[i + 2] as u32) << 6);
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
    }
    Ok(out)
}

/// Parses an Android `Color.parseColor` string (`#RRGGBB`, `#AARRGGBB`, or named color).
fn android_parse_color(color_string: &str) -> Result<u32, &'static str> {
    if let Some(hex) = color_string.strip_prefix('#') {
        if hex.len() == 6 {
            let rgb = u32::from_str_radix(hex, 16).map_err(|_| "Unknown color")?;
            return Ok(0xFF00_0000 | rgb);
        } else if hex.len() == 8 {
            return u32::from_str_radix(hex, 16).map_err(|_| "Unknown color");
        } else {
            return Err("Unknown color");
        }
    }
    if color_string.eq_ignore_ascii_case("black") {
        Ok(0xFF00_0000)
    } else if color_string.eq_ignore_ascii_case("darkgray") || color_string.eq_ignore_ascii_case("darkgrey") {
        Ok(0xFF44_4444)
    } else if color_string.eq_ignore_ascii_case("gray") || color_string.eq_ignore_ascii_case("grey") {
        Ok(0xFF88_8888)
    } else if color_string.eq_ignore_ascii_case("lightgray") || color_string.eq_ignore_ascii_case("lightgrey") {
        Ok(0xFFCC_CCCC)
    } else if color_string.eq_ignore_ascii_case("white") {
        Ok(0xFFFF_FFFF)
    } else if color_string.eq_ignore_ascii_case("red") {
        Ok(0xFFFF_0000)
    } else if color_string.eq_ignore_ascii_case("green") || color_string.eq_ignore_ascii_case("lime") {
        Ok(0xFF00_FF00)
    } else if color_string.eq_ignore_ascii_case("blue") {
        Ok(0xFF00_00FF)
    } else if color_string.eq_ignore_ascii_case("yellow") {
        Ok(0xFFFF_FF00)
    } else if color_string.eq_ignore_ascii_case("cyan") || color_string.eq_ignore_ascii_case("aqua") {
        Ok(0xFF00_FFFF)
    } else if color_string.eq_ignore_ascii_case("magenta") || color_string.eq_ignore_ascii_case("fuchsia") {
        Ok(0xFFFF_00FF)
    } else if color_string.eq_ignore_ascii_case("transparent") {
        Ok(0x0000_0000)
    } else if color_string.eq_ignore_ascii_case("maroon") {
        Ok(0xFF80_0000)
    } else if color_string.eq_ignore_ascii_case("navy") {
        Ok(0xFF00_0080)
    } else if color_string.eq_ignore_ascii_case("olive") {
        Ok(0xFF80_8000)
    } else if color_string.eq_ignore_ascii_case("purple") {
        Ok(0xFF80_0080)
    } else if color_string.eq_ignore_ascii_case("silver") {
        Ok(0xFFC0_C0C0)
    } else if color_string.eq_ignore_ascii_case("teal") {
        Ok(0xFF00_8080)
    } else {
        Err("Unknown color")
    }
}

/// Software square root using Newton-Raphson method for no_std targets.
pub fn soft_sqrt(val: f64) -> f64 {
    if val < 0.0 || val.is_nan() {
        f64::NAN
    } else if val == 0.0 || val.is_infinite() {
        val
    } else {
        let mut curr = val;
        let mut prev = 0.0;
        for _ in 0..64 {
            if (curr - prev).abs() < 1e-15 {
                break;
            }
            prev = curr;
            curr = 0.5 * (curr + val / curr);
        }
        curr
    }
}

/// VM-managed view widget kinds backing an application-owned UI tree.
///
/// This is distinct from the fail-closed pure [`crate::framework::dispatch`]
/// surface: a DEX `onCreate` that drives these through
/// [`DalvikVmState::dispatch_framework_method`] records real view state that
/// the system service renders via [`crate::view`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewKind {
    View,
    TextView,
    Button,
    EditText,
    CheckBox,
    Switch,
    ProgressBar,
    SeekBar,
    ImageView,
    LinearLayoutVertical,
    LinearLayoutHorizontal,
    FrameLayout,
    RelativeLayout,
    ScrollView,
    ListView,
}

/// VM-managed payload for stateful Java and Android objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectPayload {
    None,
    String(String),
    StringBuilder(String),
    BoxedBoolean(bool),
    BoxedInteger(i32),
    BoxedLong(i64),
    Class { descriptor: String },
    /// Application-owned view node recorded by the VM view model.
    View {
        kind: ViewKind,
        text: String,
        children: Vec<u32>,
    },
    ArrayList(Vec<u32>),
    HashMap(BTreeMap<String, u32>),
    SharedPreferences {
        name: String,
        values: BTreeMap<String, BundleValue>,
    },
    SharedPreferencesEditor {
        pref_name: String,
        staged: BTreeMap<String, Option<BundleValue>>,
        clear_staged: bool,
    },
    File {
        path: String,
    },
    FileInputStream {
        path: String,
        offset: usize,
        closed: bool,
    },
    FileOutputStream {
        path: String,
        buffer: Vec<u8>,
        closed: bool,
    },
    Parcel(Parcel),
    Bundle(BTreeMap<String, BundleValue>),
    JsonObject(BTreeMap<String, JsonValue>),
    JsonArray(Vec<JsonValue>),
    Intent {
        action: Option<String>,
        categories: Vec<String>,
        data_uri: Option<String>,
        extras: BTreeMap<String, BundleValue>,
        package_name: Option<String>,
        component: Option<String>,
    },
    ComponentName {
        package_name: String,
        class_name: String,
    },
    Uri {
        uri_string: String,
    },
    ContentResolver,
    Cursor {
        authority: String,
        class_name: String,
        row_count: usize,
        position: isize,
        return_value: u32,
        closed: bool,
        columns: Vec<String>,
        rows: Vec<Vec<SqlValue>>,
    },
    Throwable {
        message: Option<String>,
        cause_id: Option<u32>,
    },
    ArrayAdapter {
        items: Vec<String>,
        list_view_id: Option<u32>,
    },
    ContentValues(BTreeMap<String, SqlValue>),
    SqliteDatabase(SqliteDatabaseState),
    SqliteOpenHelper {
        name: String,
        version: i32,
        db_id: Option<u32>,
    },
    Url(UrlParts),
    HttpConnection(HttpConnectionState),
    ByteArrayInputStream {
        data: Vec<u8>,
        offset: usize,
        closed: bool,
    },
    ByteArrayOutputStream {
        conn_id: Option<u32>,
        buffer: Vec<u8>,
        closed: bool,
    },
    Looper,
    Handler {
        looper_id: u32,
    },
    SparseArray(BTreeMap<i32, u32>),
    ArrayMap(Vec<(u32, Option<String>, u32)>),
    KotlinPair {
        first: u32,
        second: u32,
    },
    KotlinTriple {
        first: u32,
        second: u32,
        third: u32,
    },
    Toast {
        text: String,
        duration: i32,
        cancelled: bool,
    },
    AtomicInt(i32),
    AtomicRef(u32),
    Iterator {
        items: Vec<u32>,
        index: usize,
    },
    FieldUpdater {
        field_idx: Option<u16>,
        fallback: BTreeMap<u32, u32>,
    },
}

/// Parsed URL components for `java.net.URL`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlParts {
    pub raw: String,
    pub protocol: String,
    pub host: String,
    pub port: i32,
    pub path: String,
    pub query: Option<String>,
}

/// Outbound HTTP request passed to [`HttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub url: String,
    pub method: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub connect_timeout_ms: u32,
    pub read_timeout_ms: u32,
}

/// HTTP response returned by [`HttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status_code: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Pluggable host/service HTTP transport for `HttpURLConnection`.
pub trait HttpTransport: Send + Sync {
    fn execute(&mut self, req: &HttpRequest) -> Result<HttpResponse, DalvikVmError>;
}

/// Stateful `java.net.HttpURLConnection` object state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpConnectionState {
    pub url: UrlParts,
    pub method: String,
    pub request_headers: BTreeMap<String, String>,
    pub request_body: Vec<u8>,
    pub do_output: bool,
    pub connect_timeout_ms: u32,
    pub read_timeout_ms: u32,
    pub connected: bool,
    pub response_code: Option<u16>,
    pub response_headers: BTreeMap<String, String>,
    pub response_body: Vec<u8>,
}

impl HttpConnectionState {
    fn new(url: UrlParts) -> Self {
        Self {
            url,
            method: String::from("GET"),
            request_headers: BTreeMap::new(),
            request_body: Vec::new(),
            do_output: false,
            connect_timeout_ms: 10_000,
            read_timeout_ms: 10_000,
            connected: false,
            response_code: None,
            response_headers: BTreeMap::new(),
            response_body: Vec::new(),
        }
    }
}

fn is_ssrf_blocked_host(host: &str) -> bool {
    let h = host.trim().trim_matches(|c| c == '[' || c == ']');
    if h.is_empty()
        || h.eq_ignore_ascii_case("localhost")
        || h.ends_with(".localhost")
        || h == "::1"
        || h == "::"
    {
        return true;
    }
    let lower = h.to_ascii_lowercase();
    if lower.starts_with("fe80:") || lower.starts_with("fc") || lower.starts_with("fd") {
        return true;
    }
    let octets: Vec<&str> = h.split('.').collect();
    if octets.len() == 4 && octets.iter().all(|o| o.parse::<u8>().is_ok()) {
        let a: u8 = octets[0].parse().unwrap_or(0);
        let b: u8 = octets[1].parse().unwrap_or(0);
        if a == 0 || a == 10 || a == 127 || (a == 169 && b == 254) || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) {
            return true;
        }
    }
    false
}

fn parse_url_parts(raw: &str) -> Result<UrlParts, ()> {
    let trimmed = raw.trim();
    let (proto_raw, rest) = trimmed.split_once("://").ok_or(())?;
    let protocol = proto_raw.to_ascii_lowercase();
    if protocol.is_empty() || !protocol.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.') {
        return Err(());
    }
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() && protocol != "file" {
        return Err(());
    }
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end_b = after_bracket.find(']').ok_or(())?;
        let h = &after_bracket[..end_b];
        let rem = &after_bracket[end_b + 1..];
        let p = if let Some(p_str) = rem.strip_prefix(':') {
            p_str.parse::<i32>().map_err(|_| ())?
        } else {
            -1
        };
        (String::from(h), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str.parse::<i32>().map_err(|_| ())?;
        (String::from(h), p)
    } else {
        (String::from(authority), -1)
    };
    if host.is_empty() && protocol != "file" {
        return Err(());
    }
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (String::from(p), Some(String::from(q))),
        None => (String::from(path_and_query), None),
    };
    Ok(UrlParts {
        raw: String::from(trimmed),
        protocol,
        host,
        port,
        path,
        query,
    })
}

/// Typed column/cell value stored in `ContentValues`, `SQLiteDatabase`, and `Cursor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlValue {
    Null,
    Integer(i64),
    RealBits(u64),
    Text(String),
}

impl SqlValue {
    fn estimated_size_bytes(&self) -> usize {
        core::mem::size_of::<Self>()
            + match self {
                SqlValue::Text(s) => s.len(),
                _ => 0,
            }
    }

    fn as_i64(&self) -> i64 {
        match self {
            SqlValue::Null => 0,
            SqlValue::Integer(i) => *i,
            SqlValue::RealBits(b) => f64::from_bits(*b) as i64,
            SqlValue::Text(s) => s.trim().parse::<i64>().unwrap_or(0),
        }
    }

    fn as_str(&self) -> String {
        match self {
            SqlValue::Null => String::new(),
            SqlValue::Integer(i) => alloc::format!("{}", i),
            SqlValue::RealBits(b) => alloc::format!("{}", f64::from_bits(*b)),
            SqlValue::Text(s) => s.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlTable {
    pub name: String,
    pub columns: Vec<String>,
    pub rows: Vec<BTreeMap<String, SqlValue>>,
    pub next_rowid: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteDatabaseState {
    pub path: String,
    pub version: i32,
    pub tables: BTreeMap<String, SqlTable>,
    pub in_transaction: bool,
    pub tx_successful: bool,
    pub tx_snapshot: Option<BTreeMap<String, SqlTable>>,
    pub closed: bool,
}

impl SqliteDatabaseState {
    fn new(path: String) -> Self {
        Self {
            path,
            version: 0,
            tables: BTreeMap::new(),
            in_transaction: false,
            tx_successful: false,
            tx_snapshot: None,
            closed: false,
        }
    }
}

/// Bounded object allocated by one isolated Dalvik VM instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DalvikObject {
    pub id: u32,
    pub class_descriptor: String,
    pub fields: Vec<(u16, u32)>,
    pub array_elements: Option<Vec<u32>>,
    pub payload: ObjectPayload,
}

impl DalvikObject {
    fn new(id: u32, class_descriptor: &str) -> Self {
        let payload = match class_descriptor {
            "Ljava/lang/String;" => ObjectPayload::String(String::new()),
            "Ljava/lang/StringBuilder;" => ObjectPayload::StringBuilder(String::new()),
            "Ljava/lang/Integer;" => ObjectPayload::BoxedInteger(0),
            "Ljava/lang/Long;" => ObjectPayload::BoxedLong(0),
            "Ljava/lang/Boolean;" => ObjectPayload::BoxedBoolean(false),
            "Ljava/lang/Class;" => ObjectPayload::Class { descriptor: String::new() },
            "Ljava/util/ArrayList;"
            | "Ljava/util/ArrayDeque;"
            | "Ljava/util/concurrent/CopyOnWriteArrayList;"
            | "Ljava/util/concurrent/CopyOnWriteArraySet;"
            | "Ljava/util/HashSet;"
            | "Ljava/util/LinkedHashSet;" => ObjectPayload::ArrayList(Vec::new()),
            "Ljava/util/HashMap;"
            | "Ljava/util/Map;"
            | "Ljava/util/WeakHashMap;"
            | "Ljava/util/LinkedHashMap;" => ObjectPayload::HashMap(BTreeMap::new()),
            "Ljava/util/concurrent/atomic/AtomicInteger;"
            | "Ljava/util/concurrent/atomic/AtomicBoolean;"
            | "Ljava/util/concurrent/locks/ReentrantLock;" => ObjectPayload::AtomicInt(0),
            "Ljava/util/concurrent/atomic/AtomicReference;"
            | "Ljava/lang/ref/WeakReference;"
            | "Ljava/lang/ref/SoftReference;" => ObjectPayload::AtomicRef(0),
            "Ljava/util/Iterator;" => ObjectPayload::Iterator {
                items: Vec::new(),
                index: 0,
            },
            "Ljava/util/concurrent/atomic/AtomicReferenceFieldUpdater;"
            | "Ljava/util/concurrent/atomic/AtomicIntegerFieldUpdater;"
            | "Ljava/util/concurrent/atomic/AtomicLongFieldUpdater;" => ObjectPayload::FieldUpdater {
                field_idx: None,
                fallback: BTreeMap::new(),
            },
            "Ljava/io/File;" => ObjectPayload::File { path: String::new() },
            "Ljava/io/FileInputStream;" => ObjectPayload::FileInputStream {
                path: String::new(),
                offset: 0,
                closed: false,
            },
            "Ljava/io/FileOutputStream;" => ObjectPayload::FileOutputStream {
                path: String::new(),
                buffer: Vec::new(),
                closed: false,
            },
            "Landroid/os/Parcel;" => ObjectPayload::Parcel(Parcel::obtain()),
            "Landroid/content/SharedPreferences;" => ObjectPayload::SharedPreferences {
                name: String::from("default"),
                values: BTreeMap::new(),
            },
            "Landroid/content/SharedPreferences$Editor;" => ObjectPayload::SharedPreferencesEditor {
                pref_name: String::from("default"),
                staged: BTreeMap::new(),
                clear_staged: false,
            },
            "Landroid/content/Intent;" => ObjectPayload::Intent {
                action: None,
                categories: Vec::new(),
                data_uri: None,
                extras: BTreeMap::new(),
                package_name: None,
                component: None,
            },
            "Landroid/content/ComponentName;" => ObjectPayload::ComponentName {
                package_name: String::new(),
                class_name: String::new(),
            },
            "Landroid/net/Uri;" => ObjectPayload::Uri {
                uri_string: String::new(),
            },
            "Landroid/content/ContentResolver;" => ObjectPayload::ContentResolver,
            "Landroid/database/Cursor;" | "Landroid/database/MatrixCursor;" => ObjectPayload::Cursor {
                authority: String::new(),
                class_name: String::new(),
                row_count: 0,
                position: -1,
                return_value: 0,
                closed: false,
                columns: Vec::new(),
                rows: Vec::new(),
            },
            "Landroid/os/Bundle;" => ObjectPayload::Bundle(BTreeMap::new()),
            "Landroid/widget/ArrayAdapter;" | "Landroid/widget/BaseAdapter;" => ObjectPayload::ArrayAdapter {
                items: Vec::new(),
                list_view_id: None,
            },
            "Lorg/json/JSONObject;" => ObjectPayload::JsonObject(BTreeMap::new()),
            "Lorg/json/JSONArray;" => ObjectPayload::JsonArray(Vec::new()),
            "Landroid/content/ContentValues;" => ObjectPayload::ContentValues(BTreeMap::new()),
            "Landroid/database/sqlite/SQLiteDatabase;" => {
                ObjectPayload::SqliteDatabase(SqliteDatabaseState::new(String::new()))
            }
            "Landroid/database/sqlite/SQLiteOpenHelper;" => ObjectPayload::SqliteOpenHelper {
                name: String::new(),
                version: 1,
                db_id: None,
            },
            "Landroid/util/SparseArray;" => ObjectPayload::SparseArray(BTreeMap::new()),
            "Landroid/util/ArrayMap;" | "Landroidx/collection/ArrayMap;" => ObjectPayload::ArrayMap(Vec::new()),
            "Lkotlin/Pair;" => ObjectPayload::KotlinPair { first: 0, second: 0 },
            "Lkotlin/Triple;" => ObjectPayload::KotlinTriple { first: 0, second: 0, third: 0 },
            "Landroid/widget/Toast;" => ObjectPayload::Toast {
                text: String::new(),
                duration: 0,
                cancelled: false,
            },
            desc if desc.contains("Exception") || desc.contains("Throwable") || desc.contains("Error") => {
                ObjectPayload::Throwable { message: None, cause_id: None }
            }
            _ => ObjectPayload::None,
        };
        Self {
            id,
            class_descriptor: String::from(class_descriptor),
            fields: Vec::new(),
            array_elements: None,
            payload,
        }
    }

    fn new_array(id: u32, element_type: &str, length: usize) -> Self {
        Self {
            id,
            class_descriptor: String::from(element_type),
            fields: Vec::new(),
            array_elements: Some(alloc::vec![0u32; length]),
            payload: ObjectPayload::None,
        }
    }

    fn get_field(&self, field_idx: u16) -> u32 {
        self.fields.iter().find(|(k, _)| *k == field_idx).map(|(_, v)| *v).unwrap_or(0)
    }

    fn set_field(&mut self, field_idx: u16, val: u32) {
        if let Some(entry) = self.fields.iter_mut().find(|(k, _)| *k == field_idx) {
            entry.1 = val;
        } else {
            self.fields.push((field_idx, val));
        }
    }

    pub fn estimated_size_bytes(&self) -> usize {
        let mut size = core::mem::size_of::<Self>() + self.class_descriptor.len();
        size += self.fields.len() * (core::mem::size_of::<(u16, u32)>() + 8);
        if let Some(ref arr) = self.array_elements {
            size += arr.len() * core::mem::size_of::<u32>();
        }
        size += match &self.payload {
            ObjectPayload::None => 0,
            ObjectPayload::String(s) | ObjectPayload::StringBuilder(s) => s.len(),
            ObjectPayload::Class { descriptor } => descriptor.len(),
            ObjectPayload::View { text, children, .. } => {
                text.len() + children.len() * core::mem::size_of::<u32>()
            }
            ObjectPayload::ArrayList(list) => list.len() * core::mem::size_of::<u32>(),
            ObjectPayload::HashMap(map) => map.iter().map(|(k, _)| k.len() + 24).sum(),
            ObjectPayload::SharedPreferences { name, values } => {
                name.len() + values.iter().map(|(k, v)| k.len() + v.estimated_size_bytes() + 24).sum::<usize>()
            }
            ObjectPayload::SharedPreferencesEditor { pref_name, staged, .. } => {
                pref_name.len()
                    + staged
                        .iter()
                        .map(|(k, opt_v)| {
                            k.len() + opt_v.as_ref().map(|v| v.estimated_size_bytes()).unwrap_or(0) + 24
                        })
                        .sum::<usize>()
            }
            ObjectPayload::File { path } => path.len(),
            ObjectPayload::FileInputStream { path, .. } => path.len(),
            ObjectPayload::FileOutputStream { path, buffer, .. } => path.len() + buffer.len(),
            ObjectPayload::Parcel(p) => p.data_size(),
            ObjectPayload::Bundle(b) => b.iter().map(|(k, v)| k.len() + v.estimated_size_bytes() + 24).sum(),
            ObjectPayload::JsonObject(m) => m.iter().map(|(k, v)| k.len() + v.estimated_size_bytes() + 24).sum(),
            ObjectPayload::JsonArray(a) => a.iter().map(|v| v.estimated_size_bytes()).sum(),
            ObjectPayload::ContentValues(cv) => cv.iter().map(|(k, v)| k.len() + v.estimated_size_bytes() + 24).sum(),
            ObjectPayload::SqliteDatabase(db) => {
                db.path.len()
                    + db.tables
                        .values()
                        .map(|t| {
                            t.name.len()
                                + t.columns.iter().map(|c| c.len()).sum::<usize>()
                                + t.rows
                                    .iter()
                                    .map(|r| r.iter().map(|(k, v)| k.len() + v.estimated_size_bytes() + 24).sum::<usize>())
                                    .sum::<usize>()
                        })
                        .sum::<usize>()
            }
            ObjectPayload::SqliteOpenHelper { name, .. } => name.len(),
            ObjectPayload::Url(u) => u.raw.len(),
            ObjectPayload::HttpConnection(c) => {
                c.url.raw.len() + c.request_body.len() + c.response_body.len()
            }
            ObjectPayload::ByteArrayInputStream { data, .. } => data.len(),
            ObjectPayload::ByteArrayOutputStream { buffer, .. } => buffer.len(),
            ObjectPayload::Looper | ObjectPayload::Handler { .. } => 0,
            ObjectPayload::SparseArray(m) => m.len() * (core::mem::size_of::<(i32, u32)>() + 16),
            ObjectPayload::ArrayMap(v) => v.iter().map(|(_, s, _)| s.as_ref().map(|x| x.len()).unwrap_or(0) + 24).sum(),
            ObjectPayload::KotlinPair { .. } | ObjectPayload::KotlinTriple { .. } => 16,
            ObjectPayload::Intent { action, categories, data_uri, extras, package_name, component } => {
                action.as_ref().map(|s| s.len()).unwrap_or(0)
                    + categories.iter().map(|s| s.len()).sum::<usize>()
                    + data_uri.as_ref().map(|s| s.len()).unwrap_or(0)
                    + package_name.as_ref().map(|s| s.len()).unwrap_or(0)
                    + component.as_ref().map(|s| s.len()).unwrap_or(0)
                    + extras.iter().map(|(k, v)| k.len() + v.estimated_size_bytes() + 24).sum::<usize>()
            }
            ObjectPayload::ComponentName { package_name, class_name } => {
                package_name.len() + class_name.len()
            }
            ObjectPayload::Uri { uri_string } => uri_string.len(),
            ObjectPayload::Cursor { authority, class_name, .. } => authority.len() + class_name.len(),
            ObjectPayload::Throwable { message, .. } => message.as_ref().map(|s| s.len()).unwrap_or(0),
            ObjectPayload::ArrayAdapter { items, .. } => items.iter().map(|s| s.len() + 24).sum(),
            ObjectPayload::Toast { text, .. } => text.len(),
            ObjectPayload::Iterator { items, .. } => items.len() * core::mem::size_of::<u32>(),
            _ => 0,
        };
        size
    }
}

pub const DEFAULT_HEAP_MAX_BYTES: usize = 16 * 1024 * 1024; // 16 MB default quota
pub const MAX_HEAP_CEILING_BYTES: usize = 64 * 1024 * 1024; // 64 MB maximum ceiling
pub const MAX_REGISTERS_LIMIT: usize = 2048;
/// Reserved DalvikObject field slots for VM-managed View properties.
const FIELD_NOTIF_TITLE_OBJ: u16 = 0xFFD0;
const FIELD_NOTIF_TEXT_OBJ: u16 = 0xFFD1;
const FIELD_NOTIF_CHANNEL_OBJ: u16 = 0xFFD2;
const FIELD_NOTIF_ICON: u16 = 0xFFD3;
const FIELD_NOTIF_ONGOING: u16 = 0xFFD4;
const FIELD_MSG_WHAT: u16 = 0xFFD5;
const FIELD_MSG_ARG1: u16 = 0xFFD6;
const FIELD_MSG_ARG2: u16 = 0xFFD7;
const FIELD_VIEW_ALPHA_BITS: u16 = 0xFFD8;
const FIELD_VIEW_TAG_OBJ: u16 = 0xFFD9;
const FIELD_VIEW_DISABLED: u16 = 0xFFDA;
const FIELD_VIEW_HAS_ALPHA: u16 = 0xFFDB;
const FIELD_SVC_CONN_PKG_OBJ: u16 = 0xFFDC;
const FIELD_SVC_CONN_CLS_OBJ: u16 = 0xFFDD;
const FIELD_ON_ITEM_CLICK_METHOD: u16 = 0xFFDE;
const FIELD_LIST_ADAPTER_OBJ: u16 = 0xFFDF;
const FIELD_ON_ITEM_CLICK_SET: u16 = 0xFFE0;
const FIELD_ON_ITEM_CLICK_DEX: u16 = 0xFFE1;
const FIELD_ON_SEEK_CHANGE_SET: u16 = 0xFFE2;
const FIELD_ON_CHECKED_CHANGE_SET: u16 = 0xFFE3;
const FIELD_ON_SEEK_CHANGE_DEX: u16 = 0xFFE4;
const FIELD_ON_SEEK_CHANGE_METHOD: u16 = 0xFFE5;
const FIELD_ON_CHECKED_CHANGE_DEX: u16 = 0xFFE6;
const FIELD_ON_CHECKED_CHANGE_METHOD: u16 = 0xFFE7;
const FIELD_VIEW_CHECKED: u16 = 0xFFE8;
const FIELD_VIEW_PROGRESS: u16 = 0xFFE9;
const FIELD_VIEW_MAX: u16 = 0xFFEA;
const FIELD_VIEW_HINT_OBJ: u16 = 0xFFEB;
const FIELD_VIEW_PADDING_L: u16 = 0xFFEC;
const FIELD_VIEW_PADDING_T: u16 = 0xFFED;
const FIELD_VIEW_PADDING_R: u16 = 0xFFEE;
const FIELD_VIEW_PADDING_B: u16 = 0xFFEF;
const FIELD_VIEW_HAS_ID: u16 = 0xFFF0;
const FIELD_VIEW_ID: u16 = 0xFFF1;
const FIELD_VIEW_VISIBILITY: u16 = 0xFFF2;
const FIELD_VIEW_HAS_BG_COLOR: u16 = 0xFFF3;
const FIELD_VIEW_BG_COLOR: u16 = 0xFFF4;
const FIELD_VIEW_HAS_TEXT_COLOR: u16 = 0xFFF5;
const FIELD_VIEW_TEXT_COLOR: u16 = 0xFFF6;
const FIELD_VIEW_TEXT_SIZE: u16 = 0xFFF7;
const FIELD_VIEW_CLICKABLE_OVERRIDE: u16 = 0xFFF8;
const FIELD_VIEW_CLICKABLE: u16 = 0xFFF9;
const FIELD_VIEW_IMAGE_RES: u16 = 0xFFFA;
const FIELD_VIEW_HAS_PADDING: u16 = 0xFFFB;
/// Reserved DalvikObject field slot holding an application click DEX index (0 = primary, 1+ = secondary[idx - 1]).
const FIELD_ON_CLICK_DEX: u16 = 0xFFFD;
/// Reserved DalvikObject field slot holding an application click method handle.
const FIELD_ON_CLICK_METHOD: u16 = 0xFFFE;

/// Execution state of the sovereign Dalvik Virtual Machine.
pub struct DalvikVmState {
    /// Dynamic general-purpose 32-bit Dalvik virtual registers (v0..vN), up to MAX_REGISTERS_LIMIT.
    pub registers: Vec<u32>,
    /// Shadow string registers for tracking loaded string object references.
    pub string_registers: Vec<Option<String>>,
    /// Total instruction opcodes executed.
    pub instructions_executed: u64,
    /// Last value returned by a return opcode or method invocation.
    pub last_return_value: u32,
    /// High 32 bits for wide 64-bit returns.
    pub last_return_wide_hi: u32,
    /// Shadow return string for methods returning String objects.
    pub last_return_string: Option<String>,
    /// Shorty prototype of the currently-executing framework invoke (if any).
    current_invoke_proto: Option<String>,
    /// Current executing class descriptor, for precise error diagnostics.
    current_exec_class: String,
    /// Current executing method name, for precise error diagnostics.
    current_exec_method: String,
    /// Diagnostic metadata captured when `UnsupportedFrameworkApi` occurs.
    pub last_unsupported_api: Option<UnsupportedFrameworkApiInfo>,
    /// Intercepted Android framework logging calls.
    pub captured_logs: Vec<String>,
    /// Nested DEX calls are bounded to prevent recursive bytecode exhaustion.
    pub call_depth: u8,
    /// Pending exception object ID if an exception is currently unwinding.
    pub pending_exception: Option<u32>,
    /// Task/thread identity executing in this VM instance.
    pub pid: u32,
    pub current_task_id: u64,
    pub current_thread_id: u64,
    /// Thread execution contexts managed by this VM.
    pub threads: BTreeMap<u64, JavaThreadState>,
    /// Cooperative green-thread execution run queue.
    pub run_queue: VecDeque<u64>,
    /// Current virtual machine monotonic tick count for timer and waiter expiration.
    pub now_ticks: u64,
    /// Caller context providing security credentials for VFS operations.
    pub caller_context: Option<super::vfs::AndroidCaller>,
    /// Monitor lock table tracking object identities, thread ownership, and recursion depth.
    pub     monitors: BTreeMap<u32, MonitorRecord>,
    objects: Vec<DalvikObject>,
    next_object_id: u32,
    /// Object id of the Activity content-view root set via
    /// `Activity.setContentView` at the VM level (distinct from the
    /// fail-closed pure `framework::dispatch`). Rendered by the system service.
    content_view_id: Option<u32>,
    activity_lifecycle: super::framework::FrameworkLifecycleManager,
    static_fields: Vec<(u16, u32)>,
    /// Classes whose `<clinit>` has already executed in this VM (JVM "initialized").
    initialized_classes: BTreeSet<String>,
    /// The permissions the APK audit granted this application, by name.
    ///
    /// WHY the VM holds them: a capability-bearing service answers only to an
    /// application that asked for it in its manifest. The names come from the
    /// audit, never from the application itself, so an application cannot
    /// declare a permission to itself.
    pub granted_permissions: BTreeSet<String>,
    /// The private directory this application owns, e.g. `/data/data/org.example`.
    ///
    /// WHY the VM holds it: `Context.getFilesDir()` has to answer with the
    /// application's OWN directory. A path shared by every application would
    /// put one application's files where another application could reach
    /// them.
    pub private_data_dir: String,
    pub package_name: String,
    pub resource_table: Option<ResourceTable>,
    primary_dex: Option<Arc<DexPackage>>,
    secondary_dexes: Vec<Arc<DexPackage>>,
    pub heap_max_bytes: usize,
    pub heap_used_bytes: usize,
    pub gc_trigger_threshold_bytes: usize,
    pub gc_cycles: u64,
    pub gc_reclaimed_objects: usize,
    pub gc_total_pause_ticks: u64,
    pub main_looper: super::looper::Looper,
    http_transport: Option<alloc::boxed::Box<dyn HttpTransport>>,
    pub activity_result_code: i32,
    pub activity_result_data: Option<HostIntent>,
    pub posted_notifications: Vec<PostedNotification>,
    pub shown_toasts: Vec<ShownToast>,
    pub notification_channels: BTreeSet<String>,
}

/// Execution state of a managed Java thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JavaThreadStatus {
    Runnable,
    BlockedOnMonitor(u32),
    WaitingOnCondition(u32),
    TimedWaiting(u32, u64),
    Terminated,
}

/// Saved stack frame for inter-method Dalvik calls within a Java thread context.
#[derive(Debug, Clone)]
pub struct DalvikCallFrame {
    pub current_class: String,
    pub current_method: String,
    pub return_pc: usize,
    pub saved_registers: Vec<u32>,
    pub saved_string_registers: Vec<Option<String>>,
    pub code_offset: usize,
    pub registers_size: u16,
}

/// A managed Java thread state within the Dalvik VM holding complete execution context.
#[derive(Debug, Clone)]
pub struct JavaThreadState {
    pub thread_id: u64,
    pub name: String,
    pub status: JavaThreadStatus,
    pub interrupted: bool,
    pub owned_monitors: Vec<u32>,
    pub registers: Vec<u32>,
    pub string_registers: Vec<Option<String>>,
    pub call_depth: u8,
    pub pending_exception: Option<u32>,
    pub pc: usize,
    pub current_class: String,
    pub current_method: String,
    pub code_offset: usize,
    pub registers_size: u16,
    pub target_object: Option<u32>,
    pub call_stack: Vec<DalvikCallFrame>,
}

/// State of a synchronized Java monitor lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorRecord {
    pub owner_thread: u64,
    pub recursion_count: u32,
    pub wait_queue: Vec<u64>,
    pub cond_waiters: Vec<u64>,
}

/// The permission a framework service needs before it answers an application.
///
/// WHY the table is here and not inside each service: every service answers
/// for every application that reaches it, and the question "did this
/// application ask for this?" is the same question for each of them. Naming
/// it once keeps a service that is added later from answering an application
/// that never declared it.
///
/// WHY these three: they are the services that stand for a device capability
/// -- a position, a camera, a microphone. The other surfaces answer nothing
/// at all (no mixer, no notification service), so there is nothing to
/// authorize there yet.
fn required_permission_for(class: &str) -> Option<&'static str> {
    match class {
        "android/location/LocationManager" => Some("android.permission.ACCESS_FINE_LOCATION"),
        "android/hardware/camera2/CameraManager" | "android/camera/CameraManager" => Some("android.permission.CAMERA"),
        "android/media/AudioRecord" => Some("android.permission.RECORD_AUDIO"),
        _ => None,
    }
}

/// Returns true if a source class descriptor is assignable to target class descriptor.
pub fn is_type_compatible(dex: &DexPackage, source_desc: &str, target_desc: &str) -> bool {
    if source_desc == target_desc {
        return true;
    }
    if target_desc == "Ljava/lang/Object;" {
        return true;
    }
    if source_desc.starts_with('[') {
        if target_desc == "Ljava/lang/Cloneable;" || target_desc == "Ljava/io/Serializable;" {
            return true;
        }
        if target_desc.starts_with('[') {
            let elem_source = &source_desc[1..];
            let elem_target = &target_desc[1..];
            if (elem_source.starts_with('L') || elem_source.starts_with('['))
                && (elem_target.starts_with('L') || elem_target.starts_with('['))
            {
                return is_type_compatible(dex, elem_source, elem_target);
            }
        }
        return false;
    }
    if class_implements_framework_interface(source_desc, target_desc) {
        return true;
    }

    let mut curr = source_desc;
    let mut depth = 0;
    while depth < 32 {
        if curr == target_desc {
            return true;
        }
        if class_implements_framework_interface(curr, target_desc) {
            return true;
        }
        if check_dex_interfaces(dex, curr, target_desc) {
            return true;
        }

        if let Some(super_desc) = find_dex_superclass(dex, curr) {
            curr = super_desc;
        } else if let Some(framework_super) = get_framework_superclass(curr) {
            curr = framework_super;
        } else {
            break;
        }
        depth += 1;
    }

    false
}

/// Zero-copy resolution of a class's declared superclass from DEX class_defs.
pub fn find_dex_superclass<'a>(dex: &'a DexPackage, class_desc: &str) -> Option<&'a str> {
    let class_defs_size = u32::from_le(dex.header.class_defs_size) as usize;
    let class_defs_off = u32::from_le(dex.header.class_defs_off) as usize;
    for i in 0..class_defs_size {
        let off = class_defs_off.checked_add(i.checked_mul(32)?)?;
        if off + 32 > dex.raw.len() { break; }
        let c_idx = u32::from_le_bytes(dex.raw[off..off + 4].try_into().ok()?);
        if let Ok(c_name) = dex.get_type_slice(c_idx) {
            if c_name == class_desc {
                let super_idx = u32::from_le_bytes(dex.raw[off + 8..off + 12].try_into().ok()?);
                if super_idx != 0xFFFF_FFFF {
                    return dex.get_type_slice(super_idx).ok();
                }
                return None;
            }
        }
    }
    None
}

/// Zero-copy check if a DEX class implements an interface directly or transitively.
pub fn check_dex_interfaces(dex: &DexPackage, class_desc: &str, target_iface: &str) -> bool {
    let class_defs_size = u32::from_le(dex.header.class_defs_size) as usize;
    let class_defs_off = u32::from_le(dex.header.class_defs_off) as usize;
    for i in 0..class_defs_size {
        let off = match class_defs_off.checked_add(i * 32) {
            Some(o) if o + 32 <= dex.raw.len() => o,
            _ => break,
        };
        let c_idx = match dex.raw[off..off + 4].try_into() {
            Ok(b) => u32::from_le_bytes(b),
            Err(_) => break,
        };
        if let Ok(c_name) = dex.get_type_slice(c_idx) {
            if c_name == class_desc {
                let if_off = match dex.raw[off + 12..off + 16].try_into() {
                    Ok(b) => u32::from_le_bytes(b) as usize,
                    Err(_) => 0,
                };
                if if_off > 0 && if_off + 4 <= dex.raw.len() {
                    let count = match dex.raw[if_off..if_off + 4].try_into() {
                        Ok(b) => u32::from_le_bytes(b) as usize,
                        Err(_) => 0,
                    };
                    for k in 0..count.min(64) {
                        let item_pos = if_off + 4 + k * 2;
                        if item_pos + 2 <= dex.raw.len() {
                            let type_idx = u16::from_le_bytes([dex.raw[item_pos], dex.raw[item_pos + 1]]) as u32;
                            if let Ok(if_name) = dex.get_type_slice(type_idx) {
                                if if_name == target_iface || is_type_compatible(dex, if_name, target_iface) {
                                    return true;
                                }
                            }
                        }
                    }
                }
                break;
            }
        }
    }
    false
}

/// Known Android and Java standard framework class hierarchy.
pub fn get_framework_superclass(class_desc: &str) -> Option<&'static str> {
    match class_desc {
        "Landroid/app/Activity;" => Some("Landroid/view/ContextThemeWrapper;"),
        "Landroid/view/ContextThemeWrapper;" => Some("Landroid/content/ContextWrapper;"),
        "Landroid/app/Service;" | "Landroid/app/Application;" => Some("Landroid/content/ContextWrapper;"),
        "Landroid/content/ContextWrapper;" => Some("Landroid/content/Context;"),
        "Landroid/content/Context;" => Some("Ljava/lang/Object;"),
        "Landroid/view/ViewGroup;" | "Landroid/widget/TextView;" | "Landroid/widget/ImageView;" | "Landroid/widget/ProgressBar;" => Some("Landroid/view/View;"),
        "Landroid/widget/Button;" | "Landroid/widget/EditText;" => Some("Landroid/widget/TextView;"),
        "Landroid/widget/CompoundButton;" => Some("Landroid/widget/Button;"),
        "Landroid/widget/CheckBox;" | "Landroid/widget/Switch;" => Some("Landroid/widget/CompoundButton;"),
        "Landroid/widget/SeekBar;" => Some("Landroid/widget/ProgressBar;"),
        "Landroid/widget/LinearLayout;" | "Landroid/widget/RelativeLayout;" | "Landroid/widget/FrameLayout;" | "Landroid/widget/AdapterView;" => Some("Landroid/view/ViewGroup;"),
        "Landroid/widget/ScrollView;" => Some("Landroid/widget/FrameLayout;"),
        "Landroid/widget/AbsListView;" => Some("Landroid/widget/AdapterView;"),
        "Landroid/widget/ListView;" => Some("Landroid/widget/AbsListView;"),
        "Landroid/widget/BaseAdapter;" => Some("Ljava/lang/Object;"),
        "Landroid/widget/ArrayAdapter;" => Some("Landroid/widget/BaseAdapter;"),
        "Landroid/view/View;" => Some("Ljava/lang/Object;"),
        "Ljava/lang/Throwable;" => Some("Ljava/lang/Object;"),
        "Ljava/lang/Exception;" | "Ljava/lang/Error;" => Some("Ljava/lang/Throwable;"),
        "Ljava/lang/RuntimeException;" => Some("Ljava/lang/Exception;"),
        "Ljava/lang/NullPointerException;"
        | "Ljava/lang/IndexOutOfBoundsException;"
        | "Ljava/lang/IllegalArgumentException;"
        | "Ljava/lang/IllegalStateException;"
        | "Ljava/lang/IllegalMonitorStateException;"
        | "Ljava/lang/ArrayStoreException;"
        | "Ljava/lang/ClassCastException;"
        | "Ljava/lang/ArithmeticException;"
        | "Landroid/database/sqlite/SQLiteException;" => Some("Ljava/lang/RuntimeException;"),
        "Ljava/lang/ArrayIndexOutOfBoundsException;" | "Ljava/lang/StringIndexOutOfBoundsException;" => Some("Ljava/lang/IndexOutOfBoundsException;"),
        "Ljava/lang/ClassNotFoundException;"
        | "Lorg/json/JSONException;"
        | "Ljava/io/IOException;" => Some("Ljava/lang/Exception;"),
        "Ljava/io/FileNotFoundException;" | "Ljava/net/MalformedURLException;" => Some("Ljava/io/IOException;"),
        "Ljava/io/InputStream;" | "Ljava/io/OutputStream;" | "Ljava/net/URLConnection;" => Some("Ljava/lang/Object;"),
        "Ljava/io/FileInputStream;" | "Ljava/io/ByteArrayInputStream;" => Some("Ljava/io/InputStream;"),
        "Ljava/io/FileOutputStream;" | "Ljava/io/ByteArrayOutputStream;" => Some("Ljava/io/OutputStream;"),
        "Ljava/net/HttpURLConnection;" => Some("Ljava/net/URLConnection;"),
        "Ljava/lang/Number;" => Some("Ljava/lang/Object;"),
        "Ljava/lang/Integer;" | "Ljava/lang/Long;" | "Ljava/lang/Float;" | "Ljava/lang/Double;" | "Ljava/lang/Byte;" | "Ljava/lang/Short;" => Some("Ljava/lang/Number;"),
        "Ljava/lang/Boolean;" | "Ljava/lang/Character;" | "Ljava/lang/String;" | "Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;" => Some("Ljava/lang/Object;"),
        "Ljava/util/AbstractCollection;" => Some("Ljava/lang/Object;"),
        "Ljava/util/AbstractList;" => Some("Ljava/util/AbstractCollection;"),
        "Ljava/util/ArrayList;" => Some("Ljava/util/AbstractList;"),
        "Ljava/util/AbstractMap;" => Some("Ljava/lang/Object;"),
        "Ljava/util/HashMap;" => Some("Ljava/util/AbstractMap;"),
        _ => None,
    }
}

/// Known interfaces implemented by Java standard library and Android framework classes.
pub fn class_implements_framework_interface(class_desc: &str, iface_desc: &str) -> bool {
    match iface_desc {
        "Ljava/lang/CharSequence;" => matches!(
            class_desc,
            "Ljava/lang/String;" | "Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;"
        ),
        "Ljava/io/Serializable;" => matches!(
            class_desc,
            "Ljava/lang/String;"
                | "Ljava/lang/StringBuilder;"
                | "Ljava/lang/Number;"
                | "Ljava/lang/Integer;"
                | "Ljava/lang/Long;"
                | "Ljava/lang/Float;"
                | "Ljava/lang/Double;"
                | "Ljava/lang/Boolean;"
                | "Ljava/lang/Character;"
                | "Ljava/lang/Byte;"
                | "Ljava/lang/Short;"
                | "Ljava/lang/Throwable;"
                | "Ljava/lang/Exception;"
                | "Ljava/lang/RuntimeException;"
                | "Ljava/lang/NullPointerException;"
                | "Ljava/lang/IndexOutOfBoundsException;"
                | "Ljava/lang/ArrayIndexOutOfBoundsException;"
                | "Ljava/lang/IllegalArgumentException;"
                | "Ljava/lang/IllegalStateException;"
                | "Ljava/lang/IllegalMonitorStateException;"
                | "Ljava/lang/ArrayStoreException;"
                | "Ljava/lang/ClassCastException;"
                | "Ljava/util/ArrayList;"
                | "Ljava/util/HashMap;"
        ),
        "Ljava/lang/Comparable;" => matches!(
            class_desc,
            "Ljava/lang/String;"
                | "Ljava/lang/Integer;"
                | "Ljava/lang/Long;"
                | "Ljava/lang/Float;"
                | "Ljava/lang/Double;"
                | "Ljava/lang/Boolean;"
                | "Ljava/lang/Character;"
                | "Ljava/lang/Byte;"
                | "Ljava/lang/Short;"
        ),
        "Ljava/lang/Cloneable;" => matches!(
            class_desc,
            "Ljava/util/ArrayList;" | "Ljava/util/HashMap;" | "Landroid/content/Intent;" | "Landroid/os/Bundle;"
        ),
        "Ljava/util/List;" => matches!(class_desc, "Ljava/util/ArrayList;" | "Ljava/util/AbstractList;"),
        "Ljava/util/Collection;" | "Ljava/lang/Iterable;" => matches!(
            class_desc,
            "Ljava/util/ArrayList;" | "Ljava/util/AbstractList;" | "Ljava/util/AbstractCollection;"
        ),
        "Ljava/util/Map;" => matches!(class_desc, "Ljava/util/HashMap;" | "Ljava/util/AbstractMap;"),
        "Landroid/os/Parcelable;" => matches!(class_desc, "Landroid/content/Intent;" | "Landroid/os/Bundle;"),
        _ => false,
    }
}

impl JavaThreadState {
    pub fn new(thread_id: u64, name: &str) -> Self {
        Self {
            thread_id,
            name: String::from(name),
            status: JavaThreadStatus::Runnable,
            interrupted: false,
            owned_monitors: Vec::new(),
            registers: alloc::vec![0u32; 32],
            string_registers: alloc::vec![None; 32],
            call_depth: 0,
            pending_exception: None,
            pc: 0,
            current_class: String::new(),
            current_method: String::new(),
            code_offset: 0,
            registers_size: 0,
            target_object: None,
            call_stack: Vec::new(),
        }
    }
}

impl DalvikVmState {
    /// Creates a fresh Dalvik Virtual Machine state with cleared registers and initial main thread.
    pub fn new() -> Self {
        let mut threads = BTreeMap::new();
        threads.insert(1, JavaThreadState::new(1, "main"));
        let mut run_queue = VecDeque::new();
        run_queue.push_back(1);

        Self {
            registers: alloc::vec![0u32; 32],
            string_registers: alloc::vec![None; 32],
            instructions_executed: 0,
            last_return_value: 0,
            last_return_wide_hi: 0,
            last_return_string: None,
            current_invoke_proto: None,
            current_exec_class: String::new(),
            current_exec_method: String::new(),
            last_unsupported_api: None,
            captured_logs: Vec::new(),
            call_depth: 0,
            pending_exception: None,
            pid: 0,
            current_task_id: 1,
            current_thread_id: 1,
            threads,
            run_queue,
            now_ticks: 0,
            caller_context: None,
            monitors: BTreeMap::new(),
            objects: Vec::new(),
            next_object_id: 1,
            content_view_id: None,
            activity_lifecycle: super::framework::FrameworkLifecycleManager::new(),
            static_fields: Vec::new(),
            initialized_classes: BTreeSet::new(),
            granted_permissions: BTreeSet::new(),
            private_data_dir: String::new(),
            package_name: String::new(),
            resource_table: None,
            primary_dex: None,
            secondary_dexes: Vec::new(),
            heap_max_bytes: DEFAULT_HEAP_MAX_BYTES,
            heap_used_bytes: 0,
            gc_trigger_threshold_bytes: DEFAULT_HEAP_MAX_BYTES * 3 / 4,
            gc_cycles: 0,
            gc_reclaimed_objects: 0,
            gc_total_pause_ticks: 0,
            main_looper: super::looper::Looper::new(),
            http_transport: None,
            activity_result_code: 0,
            activity_result_data: None,
            posted_notifications: Vec::new(),
            shown_toasts: Vec::new(),
            notification_channels: BTreeSet::new(),
        }
    }

    pub fn set_http_transport(&mut self, transport: alloc::boxed::Box<dyn HttpTransport>) {
        self.http_transport = Some(transport);
    }

    /// Drains all due messages from `main_looper` and invokes `Runnable.run()` on posted callbacks.
    pub fn pump_looper(&mut self, dex: &DexPackage) -> Result<usize, DalvikVmError> {
        let mut dispatched = 0usize;
        while dispatched < super::looper::MAX_MESSAGES_PER_PUMP {
            let Some(msg) = self.main_looper.queue.poll_next(self.now_ticks) else { break; };
            self.main_looper.messages_dispatched = self.main_looper.messages_dispatched.saturating_add(1);
            dispatched += 1;
            if msg.obj_id != 0 {
                let runnable_cls = self.get_object(msg.obj_id).ok().map(|o| o.class_descriptor.clone());
                if let Some(cls) = runnable_cls {
                    let has_run = dex.methods.iter().any(|m| m.class_name == cls && m.method_name == "run");
                    if has_run {
                        self.registers[0] = msg.obj_id;
                        self.invoke_method(dex, &cls, "run")?;
                    }
                }
            }
        }
        Ok(dispatched)
    }

    /// Records the permissions the APK audit granted this application.
    ///
    /// WHY the manager is the only caller that may set this: the set is the
    /// application's authority, and authority comes from the platform's audit
    /// of the manifest. An application cannot widen it from inside its own VM.
    pub fn set_granted_permissions<I: IntoIterator<Item = String>>(&mut self, permissions: I) {
        self.granted_permissions = permissions.into_iter().collect();
    }

    /// Records the private directory this application owns.
    ///
    /// WHY the manager is the only caller that may set this: the directory is
    /// the application's identity in the filesystem, and it is derived from
    /// the package name the manifest declared.
    pub fn set_private_data_dir(&mut self, dir: String) {
        self.private_data_dir = dir;
    }

    /// Returns diagnostic details from the most recent `UnsupportedFrameworkApi` failure, if any.
    pub fn last_unsupported_api(&self) -> Option<&UnsupportedFrameworkApiInfo> {
        self.last_unsupported_api.as_ref()
    }

    fn current_caller_location(&self) -> (String, String) {
        if !self.current_exec_class.is_empty() || !self.current_exec_method.is_empty() {
            return (self.current_exec_class.clone(), self.current_exec_method.clone());
        }
        if let Some(t) = self.threads.get(&self.current_thread_id) {
            return (t.current_class.clone(), t.current_method.clone());
        }
        (String::new(), String::new())
    }

    /// Sets the application package name reported by `Context.getPackageName()`.
    pub fn set_package_name(&mut self, name: &str) {
        self.package_name = String::from(name);
    }

    /// Attaches the parsed `resources.arsc` table for `Resources` and `TextView.setText(resId)`.
    pub fn set_resource_table(&mut self, table: ResourceTable) {
        self.resource_table = Some(table);
    }

    /// Attaches the primary `classes.dex` for reverse cross-DEX calls from secondary DEXes.
    pub fn set_primary_dex(&mut self, dex: DexPackage) {
        self.primary_dex = Some(Arc::new(dex));
    }

    /// Attaches secondary DEX packages (`classes2.dex`, ...) for cross-DEX invocation and click callbacks.
    pub fn set_secondary_dexes(&mut self, dexes: Vec<DexPackage>) {
        self.secondary_dexes = dexes.into_iter().map(Arc::new).collect();
    }

    /// Invokes a method by locating the DEX package in `dexes` that defines it.
    pub fn invoke_method_in_dexes(
        &mut self,
        dexes: &[DexPackage],
        class_name: &str,
        method_name: &str,
    ) -> Result<u32, DalvikVmError> {
        let target_dex = dexes
            .iter()
            .find(|d| {
                d.methods.iter().any(|m| {
                    m.class_name == class_name && m.method_name == method_name && m.code_offset > 0
                })
            })
            .or_else(|| {
                dexes.iter().find(|d| {
                    d.methods
                        .iter()
                        .any(|m| m.class_name == class_name && m.method_name == method_name)
                })
            })
            .ok_or(DalvikVmError::MethodNotFound)?;
        self.invoke_method(target_dex, class_name, method_name)
    }

    fn resolve_resource_value(&self, mut res_id: u32) -> Option<&ResourceValue> {
        let table = self.resource_table.as_ref()?;
        for _ in 0..8 {
            let val = table.get_value(res_id)?;
            match val {
                ResourceValue::Reference(next_id) if *next_id != res_id => {
                    res_id = *next_id;
                }
                _ => return Some(val),
            }
        }
        None
    }

    fn resolve_resource_string(&self, res_id: u32) -> Option<String> {
        match self.resolve_resource_value(res_id)? {
            ResourceValue::String(s) => Some(s.clone()),
            _ => None,
        }
    }

    /// Sets the sandboxed Android caller identity for VFS operations.
    pub fn set_caller_context(&mut self, caller: super::vfs::AndroidCaller) {
        self.caller_context = Some(caller);
    }

    /// Returns the active caller context or fails closed with SecurityException.
    fn require_caller_context(&mut self) -> Result<super::vfs::AndroidCaller, DalvikVmError> {
        match self.caller_context.clone() {
            Some(caller) => Ok(caller),
            None => Err(self.throw_exception(
                "Ljava/lang/SecurityException;",
                Some("Missing Android caller context"),
            )),
        }
    }

    /// Saves the active VM execution context into the current thread state.
    pub fn save_current_thread_context(&mut self) {
        if let Some(t) = self.threads.get_mut(&self.current_thread_id) {
            t.registers = self.registers.clone();
            t.string_registers = self.string_registers.clone();
            t.call_depth = self.call_depth;
            t.pending_exception = self.pending_exception;
        }
    }

    /// Loads the active VM execution context from the specified thread state.
    pub fn load_current_thread_context(&mut self, thread_id: u64) {
        if let Some(t) = self.threads.get(&thread_id) {
            self.current_thread_id = thread_id;
            self.current_task_id = thread_id;
            self.registers = t.registers.clone();
            self.string_registers = t.string_registers.clone();
            self.call_depth = t.call_depth;
            self.pending_exception = t.pending_exception;
        }
    }

    /// Enqueues a thread into the cooperative run queue and marks it Runnable.
    pub fn enqueue_runnable(&mut self, thread_id: u64) {
        if let Some(t) = self.threads.get_mut(&thread_id) {
            t.status = JavaThreadStatus::Runnable;
        }
        if !self.run_queue.contains(&thread_id) {
            self.run_queue.push_back(thread_id);
        }
    }

    /// Pops the next runnable thread ID from the cooperative run queue.
    pub fn pop_next_runnable(&mut self) -> Option<u64> {
        while let Some(tid) = self.run_queue.pop_front() {
            if let Some(t) = self.threads.get(&tid) {
                if t.status == JavaThreadStatus::Runnable {
                    return Some(tid);
                }
            }
        }
        None
    }

    /// Wakes up threads waiting on timed monitor conditions or Thread.sleep whose timeout has elapsed.
    pub fn wake_timed_waiters(&mut self, current_ticks: u64) {
        self.now_ticks = current_ticks;
        let mut woke = Vec::new();
        for (&tid, t) in self.threads.iter() {
            if let JavaThreadStatus::TimedWaiting(obj_id, until_ticks) = t.status {
                if current_ticks >= until_ticks {
                    woke.push((tid, obj_id));
                }
            }
        }

        for (tid, obj_id) in woke {
            if obj_id == 0 {
                // Pure Thread.sleep() elapsed -> make Runnable and enqueue
                self.enqueue_runnable(tid);
            } else if let Some(rec) = self.monitors.get_mut(&obj_id) {
                rec.cond_waiters.retain(|&w| w != tid);
                if rec.owner_thread == 0 {
                    rec.owner_thread = tid;
                    rec.recursion_count = 1;
                    if let Some(t) = self.threads.get_mut(&tid) {
                        t.status = JavaThreadStatus::Runnable;
                        t.pc = t.pc.saturating_add(2);
                        if !t.owned_monitors.contains(&obj_id) {
                            t.owned_monitors.push(obj_id);
                        }
                    }
                    self.enqueue_runnable(tid);
                } else {
                    if !rec.wait_queue.contains(&tid) {
                        rec.wait_queue.push(tid);
                    }
                    if let Some(t) = self.threads.get_mut(&tid) {
                        t.status = JavaThreadStatus::BlockedOnMonitor(obj_id);
                    }
                }
            } else {
                self.enqueue_runnable(tid);
            }
        }
    }

    /// Advances the cooperative green-thread scheduler by up to `max_quanta` slices at monotonic tick `current_ticks`.
    pub fn step_scheduler_slice(&mut self, max_quanta: usize, current_ticks: u64) -> usize {
        self.wake_timed_waiters(current_ticks);

        let mut steps = 0;
        while steps < max_quanta {
            if let Some(next_tid) = self.pop_next_runnable() {
                self.save_current_thread_context();
                self.load_current_thread_context(next_tid);
                steps = steps.saturating_add(1);

                // If thread remains runnable, re-enqueue for round-robin fairness
                if let Some(t) = self.threads.get(&next_tid) {
                    if t.status == JavaThreadStatus::Runnable {
                        self.run_queue.push_back(next_tid);
                    }
                }
            } else {
                break;
            }
        }
        steps
    }

    /// Runs one resumable bytecode slice for `thread_id` from its saved pc.
    ///
    /// The thread's own `code_offset`, `registers_size` and `pc` are used, and
    /// the advanced pc is persisted back onto the thread, so a method that
    /// exceeds the slice budget resumes at the next instruction rather than
    /// restarting. Distinguishes a voluntary yield (re-enqueue), a monitor
    /// block (wait), a return (finish) and a fatal error (terminate).
    pub fn step_thread_slice(
        &mut self,
        dex: &DexPackage,
        thread_id: u64,
        step_budget: usize,
    ) -> ThreadSliceOutcome {
        let (code_off, reg_sz, start_pc) = match self.threads.get(&thread_id) {
            Some(t) => (t.code_offset, t.registers_size, t.pc),
            None => return ThreadSliceOutcome::Fatal(DalvikVmError::InvalidBytecode),
        };
        if code_off == 0 || code_off.checked_add(16).map_or(true, |e| e > dex.raw.len()) {
            return ThreadSliceOutcome::Fatal(DalvikVmError::InvalidBytecode);
        }
        let insns_size = u32::from_le_bytes([
            dex.raw[code_off + 12],
            dex.raw[code_off + 13],
            dex.raw[code_off + 14],
            dex.raw[code_off + 15],
        ]) as usize;
        let insns_bytes = insns_size.saturating_mul(2);
        let insns_start = code_off + 16;
        let insns_end = match insns_start.checked_add(insns_bytes) {
            Some(e) if e <= dex.raw.len() => e,
            _ => return ThreadSliceOutcome::Fatal(DalvikVmError::InvalidBytecode),
        };
        if start_pc > insns_bytes {
            return ThreadSliceOutcome::Fatal(DalvikVmError::InvalidBytecode);
        }
        let insns = &dex.raw[insns_start..insns_end];
        let (_end_pc, result, yielded) =
            self.interpret_slice(dex, reg_sz, code_off, insns, start_pc, step_budget);
        match result {
            Ok(_) => ThreadSliceOutcome::Returned,
            Err(DalvikVmError::MonitorBlocked(_)) => ThreadSliceOutcome::Blocked,
            Err(e) if yielded => {
                let _ = e;
                ThreadSliceOutcome::Yielded
            }
            Err(e) => ThreadSliceOutcome::Fatal(e),
        }
    }

    /// Advances thread execution by slicing resumable bytecode execution across
    /// runnable threads using DEX. Each thread runs at most [`SLICE_STEP_LIMIT`]
    /// instructions per quantum, resumes from its saved pc, and is re-enqueued
    /// only while it remains runnable.
    pub fn step_scheduler_slice_with_dex(
        &mut self,
        dex: &DexPackage,
        max_quanta: usize,
        current_ticks: u64,
    ) -> usize {
        self.wake_timed_waiters(current_ticks);

        let mut steps = 0;
        while steps < max_quanta {
            if let Some(next_tid) = self.pop_next_runnable() {
                self.save_current_thread_context();
                self.load_current_thread_context(next_tid);
                steps = steps.saturating_add(1);

                match self.step_thread_slice(dex, next_tid, SLICE_STEP_LIMIT) {
                    ThreadSliceOutcome::Returned => {
                        self.thread_exit(next_tid);
                    }
                    ThreadSliceOutcome::Blocked => {
                        // Blocked on a monitor; do not re-enqueue.
                    }
                    ThreadSliceOutcome::Yielded => {
                        // Voluntary yield; re-enqueue below for round-robin.
                    }
                    ThreadSliceOutcome::Fatal(_) => {
                        if let Some(t) = self.threads.get_mut(&next_tid) {
                            t.status = JavaThreadStatus::Terminated;
                        }
                        self.thread_exit(next_tid);
                    }
                }

                // If thread remains runnable, re-enqueue for round-robin fairness
                if let Some(t) = self.threads.get(&next_tid) {
                    if t.status == JavaThreadStatus::Runnable {
                        self.run_queue.push_back(next_tid);
                    }
                }
            } else {
                break;
            }
        }
        steps
    }

    /// Sets the currently active thread identity for this VM.
    pub fn set_current_thread(&mut self, thread_id: u64) {
        self.save_current_thread_context();
        if !self.threads.contains_key(&thread_id) {
            let name = alloc::format!("Thread-{}", thread_id);
            self.threads.insert(thread_id, JavaThreadState::new(thread_id, &name));
        }
        self.load_current_thread_context(thread_id);
        self.enqueue_runnable(thread_id);
    }

    /// Spawns a new managed thread in the VM.
    pub fn spawn_thread(&mut self, thread_id: u64, name: &str) {
        self.threads.insert(thread_id, JavaThreadState::new(thread_id, name));
        self.enqueue_runnable(thread_id);
    }

    /// Releases all monitors held by a terminating thread, waking up contending waiters.
    pub fn thread_exit(&mut self, thread_id: u64) {
        self.run_queue.retain(|&tid| tid != thread_id);
        let owned = if let Some(t) = self.threads.get_mut(&thread_id) {
            t.status = JavaThreadStatus::Terminated;
            core::mem::take(&mut t.owned_monitors)
        } else {
            Vec::new()
        };

        for obj_id in owned {
            if let Some(rec) = self.monitors.get_mut(&obj_id) {
                if rec.owner_thread == thread_id {
                    rec.recursion_count = 0;
                    if !rec.wait_queue.is_empty() {
                        let next_owner = rec.wait_queue.remove(0);
                        rec.owner_thread = next_owner;
                        rec.recursion_count = 1;
                        if let Some(t) = self.threads.get_mut(&next_owner) {
                            t.status = JavaThreadStatus::Runnable;
                            t.pc = t.pc.saturating_add(2);
                            if !t.owned_monitors.contains(&obj_id) {
                                t.owned_monitors.push(obj_id);
                            }
                        }
                        self.enqueue_runnable(next_owner);
                    } else if rec.cond_waiters.is_empty() {
                        self.monitors.remove(&obj_id);
                    } else {
                        rec.owner_thread = 0;
                    }
                }
            }
        }
    }

    /// Implements Object.wait(): verifies caller owns monitor, releases lock, and enqueues thread on condition.
    pub fn monitor_wait(&mut self, obj_id: u32, timeout_millis: u64) -> Result<u32, DalvikVmError> {
        let tid = self.current_thread_id;
        let Some(rec) = self.monitors.get_mut(&obj_id) else {
            return Err(self.throw_illegal_monitor_state(Some("Object not locked")));
        };
        if rec.owner_thread != tid || rec.recursion_count == 0 {
            return Err(self.throw_illegal_monitor_state(Some("Current thread does not own monitor")));
        }

        // Release lock
        rec.recursion_count = 0;
        rec.cond_waiters.push(tid);

        if let Some(t) = self.threads.get_mut(&tid) {
            t.status = if timeout_millis > 0 {
                JavaThreadStatus::TimedWaiting(obj_id, timeout_millis)
            } else {
                JavaThreadStatus::WaitingOnCondition(obj_id)
            };
            t.owned_monitors.retain(|&m| m != obj_id);
        }

        // Wake next contending waiter if any
        if !rec.wait_queue.is_empty() {
            let next_owner = rec.wait_queue.remove(0);
            rec.owner_thread = next_owner;
            rec.recursion_count = 1;
            if let Some(t) = self.threads.get_mut(&next_owner) {
                t.status = JavaThreadStatus::Runnable;
                t.pc = t.pc.saturating_add(2);
                if !t.owned_monitors.contains(&obj_id) {
                    t.owned_monitors.push(obj_id);
                }
            }
            self.enqueue_runnable(next_owner);
        } else {
            rec.owner_thread = 0;
        }

        self.last_return_value = 0;
        self.last_return_string = None;
        Ok(0)
    }

    /// Implements Object.notify() / Object.notifyAll(): moves condition waiters to monitor acquisition wait queue.
    pub fn monitor_notify(&mut self, obj_id: u32, notify_all: bool) -> Result<u32, DalvikVmError> {
        let tid = self.current_thread_id;
        let Some(rec) = self.monitors.get_mut(&obj_id) else {
            return Err(self.throw_illegal_monitor_state(Some("Object not locked")));
        };
        if rec.owner_thread != tid || rec.recursion_count == 0 {
            return Err(self.throw_illegal_monitor_state(Some("Current thread does not own monitor")));
        }

        if notify_all {
            while !rec.cond_waiters.is_empty() {
                let waiter_tid = rec.cond_waiters.remove(0);
                if !rec.wait_queue.contains(&waiter_tid) {
                    rec.wait_queue.push(waiter_tid);
                }
                if let Some(t) = self.threads.get_mut(&waiter_tid) {
                    t.status = JavaThreadStatus::BlockedOnMonitor(obj_id);
                }
            }
        } else if !rec.cond_waiters.is_empty() {
            let waiter_tid = rec.cond_waiters.remove(0);
            if !rec.wait_queue.contains(&waiter_tid) {
                rec.wait_queue.push(waiter_tid);
            }
            if let Some(t) = self.threads.get_mut(&waiter_tid) {
                t.status = JavaThreadStatus::BlockedOnMonitor(obj_id);
            }
        }

        self.last_return_value = 0;
        self.last_return_string = None;
        Ok(0)
    }

    /// Mark-and-sweep garbage collection over the managed Dalvik object heap.
    /// Traces roots from active registers across all threads, call stacks, and static fields.
    pub fn gc_mark_and_sweep(&mut self) -> (usize, u64) {
        let mut marked = alloc::collections::BTreeSet::new();

        // Roots from currently active registers
        for reg in &self.registers {
            if *reg > 0 && *reg < self.next_object_id {
                marked.insert(*reg);
            }
        }

        // Roots from all thread contexts (registers, call stack frames, target objects)
        for thread in self.threads.values() {
            for reg in &thread.registers {
                if *reg > 0 && *reg < self.next_object_id {
                    marked.insert(*reg);
                }
            }
            if let Some(target) = thread.target_object {
                if target > 0 && target < self.next_object_id {
                    marked.insert(target);
                }
            }
            // A pending exception holds a live object id across the throw→catch
            // boundary; without this root it can be swept while the thread waits.
            if let Some(pe) = thread.pending_exception {
                if pe > 0 && pe < self.next_object_id {
                    marked.insert(pe);
                }
            }
            for frame in &thread.call_stack {
                for reg in &frame.saved_registers {
                    if *reg > 0 && *reg < self.next_object_id {
                        marked.insert(*reg);
                    }
                }
            }
        }

        // Asynchronous messages hold references outside the register file.
        // A delayed Runnable must survive collection until its scheduled tick.
        for id in self.main_looper.queue.object_roots() {
            if id > 0 && id < self.next_object_id { marked.insert(id); }
        }
        for &id in self.monitors.keys() {
            if id > 0 && id < self.next_object_id { marked.insert(id); }
        }
        if self.last_return_value > 0 && self.last_return_value < self.next_object_id {
            marked.insert(self.last_return_value);
        }

        // Roots from static fields
        for (_, val) in &self.static_fields {
            if *val > 0 && *val < self.next_object_id {
                marked.insert(*val);
            }
        }

        // Root from the Activity content view: without this the live UI subtree
        // could be swept once the app allocates past the GC threshold, silently
        // replacing the real view with the placeholder.
        if let Some(cid) = self.content_view_id {
            if cid > 0 && cid < self.next_object_id {
                marked.insert(cid);
            }
        }

        // The VM-level pending exception is likewise a live root.
        if let Some(pe) = self.pending_exception {
            if pe > 0 && pe < self.next_object_id {
                marked.insert(pe);
            }
        }

        // Traverse fields and stateful payloads of marked objects
        let mut queue: Vec<u32> = marked.iter().copied().collect();
        while let Some(obj_id) = queue.pop() {
            if let Some(obj) = self.objects.iter().find(|o| o.id == obj_id) {
                for (_, f_val) in &obj.fields {
                    if *f_val > 0 && *f_val < self.next_object_id && marked.insert(*f_val) {
                        queue.push(*f_val);
                    }
                }
                if let Some(ref elems) = obj.array_elements {
                    for elem in elems {
                        if *elem > 0 && *elem < self.next_object_id && marked.insert(*elem) {
                            queue.push(*elem);
                        }
                    }
                }
                match &obj.payload {
                    ObjectPayload::ArrayList(list) => {
                        for item in list {
                            if *item > 0 && *item < self.next_object_id && marked.insert(*item) {
                                queue.push(*item);
                            }
                        }
                    }
                    ObjectPayload::HashMap(map) => {
                        for (_, val) in map {
                            if *val > 0 && *val < self.next_object_id && marked.insert(*val) {
                                queue.push(*val);
                            }
                        }
                    }
                    ObjectPayload::SqliteOpenHelper { db_id: Some(id), .. }
                    | ObjectPayload::ByteArrayOutputStream { conn_id: Some(id), .. } => {
                        if *id > 0 && *id < self.next_object_id && marked.insert(*id) {
                            queue.push(*id);
                        }
                    }
                    ObjectPayload::Handler { looper_id } => {
                        if *looper_id > 0 && *looper_id < self.next_object_id && marked.insert(*looper_id) {
                            queue.push(*looper_id);
                        }
                    }
                    ObjectPayload::Throwable { cause_id: Some(cause), .. } => {
                        if *cause > 0 && *cause < self.next_object_id && marked.insert(*cause) {
                            queue.push(*cause);
                        }
                    }
                    ObjectPayload::View { children, .. } => {
                        for child in children {
                            if *child > 0 && *child < self.next_object_id && marked.insert(*child) {
                                queue.push(*child);
                            }
                        }
                    }
                    ObjectPayload::SparseArray(map) => {
                        for &val in map.values() {
                            if val > 0 && val < self.next_object_id && marked.insert(val) {
                                queue.push(val);
                            }
                        }
                    }
                    ObjectPayload::ArrayMap(entries) => {
                        for &(k, _, v) in entries {
                            if k > 0 && k < self.next_object_id && marked.insert(k) {
                                queue.push(k);
                            }
                            if v > 0 && v < self.next_object_id && marked.insert(v) {
                                queue.push(v);
                            }
                        }
                    }
                    ObjectPayload::KotlinPair { first, second } => {
                        for id in [*first, *second] {
                            if id > 0 && id < self.next_object_id && marked.insert(id) {
                                queue.push(id);
                            }
                        }
                    }
                    ObjectPayload::KotlinTriple { first, second, third } => {
                        for id in [*first, *second, *third] {
                            if id > 0 && id < self.next_object_id && marked.insert(id) {
                                queue.push(id);
                            }
                        }
                    }
                    ObjectPayload::AtomicRef(target) => {
                        if *target > 0 && *target < self.next_object_id && marked.insert(*target) {
                            queue.push(*target);
                        }
                    }
                    ObjectPayload::Iterator { items, .. } => {
                        for item in items {
                            if *item > 0 && *item < self.next_object_id && marked.insert(*item) {
                                queue.push(*item);
                            }
                        }
                    }
                    ObjectPayload::FieldUpdater { fallback, .. } => {
                        for &val in fallback.values() {
                            if val > 0 && val < self.next_object_id && marked.insert(val) {
                                queue.push(val);
                            }
                        }
                    }
                    ObjectPayload::Bundle(map) | ObjectPayload::Intent { extras: map, .. } => {
                        fn mark_bundle(
                            map: &BTreeMap<String, BundleValue>,
                            next_id: u32,
                            marked: &mut BTreeSet<u32>,
                            queue: &mut Vec<u32>,
                        ) {
                            for val in map.values() {
                                match val {
                                    BundleValue::Parcelable(id) | BundleValue::Serializable(id) => {
                                        if *id > 0 && *id < next_id && marked.insert(*id) {
                                            queue.push(*id);
                                        }
                                    }
                                    BundleValue::Bundle(sub) => {
                                        mark_bundle(sub, next_id, marked, queue);
                                    }
                                    _ => {}
                                }
                            }
                        }
                        mark_bundle(map, self.next_object_id, &mut marked, &mut queue);
                    }
                    _ => {}
                }
            }
        }

        let initial_count = self.objects.len();
        self.objects.retain(|o| marked.contains(&o.id));
        let reclaimed = initial_count.saturating_sub(self.objects.len());
        self.heap_used_bytes = self.objects.iter().map(|o| o.estimated_size_bytes()).sum();
        self.gc_cycles += 1;
        self.gc_reclaimed_objects += reclaimed;
        let pause_ticks = (reclaimed as u64) * 5 + 10;
        self.gc_total_pause_ticks += pause_ticks;
        (reclaimed, pause_ticks)
    }

    /// Reads a static field value, returning 0 if uninitialized.
    pub fn get_static_field(&self, field_idx: u16) -> u32 {
        self.static_fields.iter().find(|(idx, _)| *idx == field_idx).map(|(_, v)| *v).unwrap_or(0)
    }

    /// Sets a static field value in the VM's static storage table.
    pub fn set_static_field(&mut self, field_idx: u16, val: u32) -> Result<(), DalvikVmError> {
        if let Some(entry) = self.static_fields.iter_mut().find(|(idx, _)| *idx == field_idx) {
            entry.1 = val;
            Ok(())
        } else if self.static_fields.len() < 256 {
            self.static_fields.push((field_idx, val));
            Ok(())
        } else {
            Err(DalvikVmError::ObjectHeapLimitExceeded)
        }
    }

    /// Allocates an actual VM-local object identity; IDs are never reused during this VM's life.
    pub fn allocate_object(&mut self, class_descriptor: &str) -> Result<u32, DalvikVmError> {
        let est_size = 64 + class_descriptor.len();
        if self.heap_used_bytes.saturating_add(est_size) > self.gc_trigger_threshold_bytes {
            self.gc_mark_and_sweep();
        }
        if self.heap_used_bytes.saturating_add(est_size) > self.heap_max_bytes {
            self.gc_mark_and_sweep();
            if self.heap_used_bytes.saturating_add(est_size) > self.heap_max_bytes {
                return Err(DalvikVmError::ObjectHeapLimitExceeded);
            }
        }
        if (!class_descriptor.starts_with('L') || !class_descriptor.ends_with(';')) && !class_descriptor.starts_with('[') {
            return Err(DalvikVmError::InvalidBytecode);
        }
        let id = self.next_object_id;
        self.next_object_id = id.checked_add(1).ok_or(DalvikVmError::ObjectHeapLimitExceeded)?;
        let obj = DalvikObject::new(id, class_descriptor);
        let actual_size = obj.estimated_size_bytes();
        self.heap_used_bytes = self.heap_used_bytes.saturating_add(actual_size);
        self.objects.push(obj);
        Ok(id)
    }

    pub(crate) fn allocate_array(&mut self, element_type: &str, length: usize) -> Result<u32, DalvikVmError> {
        if length > 65536 {
            return Err(DalvikVmError::ObjectHeapLimitExceeded);
        }
        let slots = if element_type.starts_with("[J") || element_type.starts_with("[D") {
            length.saturating_mul(2)
        } else {
            length
        };
        let est_size = 64 + element_type.len() + slots.saturating_mul(4);
        if self.heap_used_bytes.saturating_add(est_size) > self.gc_trigger_threshold_bytes {
            self.gc_mark_and_sweep();
        }
        if self.heap_used_bytes.saturating_add(est_size) > self.heap_max_bytes {
            self.gc_mark_and_sweep();
            if self.heap_used_bytes.saturating_add(est_size) > self.heap_max_bytes {
                return Err(DalvikVmError::ObjectHeapLimitExceeded);
            }
        }
        let id = self.next_object_id;
        self.next_object_id = id.checked_add(1).ok_or(DalvikVmError::ObjectHeapLimitExceeded)?;
        let arr = DalvikObject::new_array(id, element_type, slots);
        let actual_size = arr.estimated_size_bytes();
        self.heap_used_bytes = self.heap_used_bytes.saturating_add(actual_size);
        self.objects.push(arr);
        Ok(id)
    }

    pub fn get_wide_reg(&self, reg: usize) -> u64 {
        if reg + 1 < self.registers.len() {
            (self.registers[reg] as u64) | ((self.registers[reg + 1] as u64) << 32)
        } else if reg < self.registers.len() {
            self.registers[reg] as u64
        } else {
            0
        }
    }

    pub fn set_wide_reg(&mut self, reg: usize, val: u64) -> Result<(), DalvikVmError> {
        let reg_cap = self.registers.len();
        if reg + 1 >= reg_cap {
            return Err(DalvikVmError::RegisterOutOfBounds);
        }
        self.registers[reg] = val as u32;
        self.registers[reg + 1] = (val >> 32) as u32;
        if reg < self.string_registers.len() {
            self.string_registers[reg] = None;
        }
        if reg + 1 < self.string_registers.len() {
            self.string_registers[reg + 1] = None;
        }
        Ok(())
    }

    pub fn throw_class_cast(&mut self, msg: Option<&str>) -> DalvikVmError {
        if let Ok(obj_id) = self.allocate_object("Ljava/lang/ClassCastException;") {
            if let Ok(obj) = self.get_object_mut(obj_id) {
                obj.payload = ObjectPayload::Throwable {
                    message: msg.map(String::from),
                    cause_id: None,
                };
            }
            DalvikVmError::UnhandledException(obj_id)
        } else {
            DalvikVmError::InvalidBytecode
        }
    }

    fn get_object(&self, id: u32) -> Result<&DalvikObject, DalvikVmError> {
        self.objects.iter().find(|o| o.id == id).ok_or(DalvikVmError::NullPointerDereference)
    }

    fn get_object_mut(&mut self, id: u32) -> Result<&mut DalvikObject, DalvikVmError> {
        self.objects.iter_mut().find(|o| o.id == id).ok_or(DalvikVmError::NullPointerDereference)
    }

    #[cfg(test)]
    pub(crate) fn set_array_element(&mut self, array_id: u32, index: usize, value: u32) -> Result<(), DalvikVmError> {
        let obj = self.get_object_mut(array_id)?;
        let elems = obj.array_elements.as_mut().ok_or(DalvikVmError::InvalidBytecode)?;
        let slot = elems.get_mut(index).ok_or(DalvikVmError::ArrayIndexOutOfBounds)?;
        *slot = value;
        Ok(())
    }

    /// Allocates a new String object identity with the given content.
    pub fn allocate_string(&mut self, text: &str) -> Result<u32, DalvikVmError> {
        let id = self.allocate_object("Ljava/lang/String;")?;
        if let Ok(obj) = self.get_object_mut(id) {
            obj.payload = ObjectPayload::String(String::from(text));
        }
        Ok(id)
    }

    /// Retrieves string text if the given object is a String, StringBuilder, or Class.
    pub fn get_string_payload(&self, id: u32) -> Option<String> {
        if id == 0 {
            return None;
        }
        if let Ok(obj) = self.get_object(id) {
            match &obj.payload {
                ObjectPayload::String(s) => return Some(s.clone()),
                ObjectPayload::StringBuilder(s) => return Some(s.clone()),
                ObjectPayload::Class { descriptor } => {
                    let clean = descriptor.strip_prefix('L').and_then(|d| d.strip_suffix(';')).unwrap_or(descriptor);
                    return Some(clean.replace('/', "."));
                }
                _ => {}
            }
        }
        None
    }

    /// Extracts populated cursor columns, rows, and row count if `id` refers
    /// to a `Cursor` or `MatrixCursor` object in the VM heap.
    pub fn extract_cursor_data(&self, id: u32) -> Option<(Vec<String>, Vec<Vec<SqlValue>>, usize)> {
        if id == 0 {
            return None;
        }
        match &self.get_object(id).ok()?.payload {
            ObjectPayload::Cursor { columns, rows, row_count, .. } => {
                Some((columns.clone(), rows.clone(), *row_count))
            }
            _ => None,
        }
    }

    /// Allocates an `Intent` object populated with the given host routing fields.
    pub fn allocate_intent_object(
        &mut self,
        action: Option<&str>,
        data_uri: Option<&str>,
        package_name: Option<&str>,
        component: Option<&str>,
    ) -> Result<u32, DalvikVmError> {
        let id = self.allocate_object("Landroid/content/Intent;")?;
        if let Ok(obj) = self.get_object_mut(id) {
            obj.payload = ObjectPayload::Intent {
                action: action.map(String::from),
                categories: Vec::new(),
                data_uri: data_uri.map(String::from),
                extras: BTreeMap::new(),
                package_name: package_name.map(String::from),
                component: component.map(String::from),
            };
        }
        Ok(id)
    }

    /// Seamlessly resolves a string argument across shadow registers, object heap, and DEX string pool.
    pub fn resolve_string_arg(&self, dex: &DexPackage, reg_val: u32, shadow_str: Option<&str>) -> Option<String> {
        if let Some(s) = shadow_str {
            return Some(String::from(s));
        }
        if let Some(s) = self.get_string_payload(reg_val) {
            return Some(s);
        }
        if let Ok(s) = dex.get_string_slice(reg_val) {
            return Some(String::from(s));
        }
        None
    }

    fn resolve_string_for_receiver(&self, dex: &DexPackage, arg_registers: &[usize], arg_values: &[u32]) -> String {
        if !arg_values.is_empty() {
            let shadow = if !arg_registers.is_empty() && arg_registers[0] < self.string_registers.len() {
                self.string_registers[arg_registers[0]].as_deref()
            } else {
                None
            };
            self.resolve_string_arg(dex, arg_values[0], shadow).unwrap_or_default()
        } else {
            String::new()
        }
    }

    fn get_class_descriptor_for_receiver(&self, arg_values: &[u32]) -> String {
        if !arg_values.is_empty() {
            if let Ok(obj) = self.get_object(arg_values[0]) {
                if let ObjectPayload::Class { descriptor } = &obj.payload {
                    return descriptor.clone();
                }
                return obj.class_descriptor.clone();
            }
        }
        String::from("Ljava/lang/Object;")
    }

    fn resolve_dex_field_declaring_class<'a>(dex: &'a DexPackage, field_idx: u16) -> Option<&'a str> {
        let field_ids_size = u32::from_le(dex.header.field_ids_size) as usize;
        let idx = field_idx as usize;
        if idx >= field_ids_size {
            return None;
        }
        let field_ids_off = u32::from_le(dex.header.field_ids_off) as usize;
        let pos = field_ids_off.checked_add(idx * 8)?;
        if pos + 8 > dex.raw.len() {
            return None;
        }
        let class_idx = u16::from_le_bytes([dex.raw[pos], dex.raw[pos + 1]]) as usize;
        dex.types.get(class_idx).map(|s| s.as_str())
    }

    fn find_dex_field_index(&self, dex: &DexPackage, class_desc: &str, field_name: &str) -> Option<u16> {
        let field_ids_size = u32::from_le(dex.header.field_ids_size) as usize;
        let field_ids_off = u32::from_le(dex.header.field_ids_off) as usize;
        let mut curr = String::from(class_desc);
        for _ in 0..16 {
            for idx in 0..field_ids_size {
                let pos = field_ids_off + idx * 8;
                if pos + 8 > dex.raw.len() {
                    break;
                }
                let c_idx = u16::from_le_bytes([dex.raw[pos], dex.raw[pos + 1]]) as usize;
                let n_idx = u32::from_le_bytes([dex.raw[pos + 4], dex.raw[pos + 5], dex.raw[pos + 6], dex.raw[pos + 7]]) as usize;
                if dex.types.get(c_idx).map(|s| s.as_str()) == Some(curr.as_str())
                    && dex.strings.get(n_idx).map(|s| s.as_str()) == Some(field_name)
                {
                    return u16::try_from(idx).ok();
                }
            }
            if let Some(sup) = self.find_superclass_across_dexes(dex, &curr) {
                curr = sup;
            } else {
                break;
            }
        }
        None
    }

    fn get_or_alloc_class_object(&mut self, descriptor: &str) -> Result<u32, DalvikVmError> {
        if let Some(existing) = self.objects.iter().find(|o| {
            matches!(&o.payload, ObjectPayload::Class { descriptor: d } if d == descriptor)
        }) {
            return Ok(existing.id);
        }
        let id = self.allocate_object("Ljava/lang/Class;")?;
        if let Ok(obj) = self.get_object_mut(id) {
            obj.payload = ObjectPayload::Class {
                descriptor: String::from(descriptor),
            };
        }
        Ok(id)
    }

    /// Allocates an exception object and returns an UnhandledException error with its ID.
    pub fn throw_exception(&mut self, class_descriptor: &str, message: Option<&str>) -> DalvikVmError {
        match self.allocate_object(class_descriptor) {
            Ok(ex_id) => {
                if let Ok(obj) = self.get_object_mut(ex_id) {
                    obj.payload = ObjectPayload::Throwable {
                        message: message.map(String::from),
                        cause_id: None,
                    };
                }
                DalvikVmError::UnhandledException(ex_id)
            }
            Err(e) => e,
        }
    }

    pub fn throw_npe(&mut self, message: Option<&str>) -> DalvikVmError {
        self.throw_exception("Ljava/lang/NullPointerException;", message)
    }

    pub fn throw_oob(&mut self, message: Option<&str>) -> DalvikVmError {
        self.throw_exception("Ljava/lang/IndexOutOfBoundsException;", message)
    }

    pub fn throw_class_not_found(&mut self, message: Option<&str>) -> DalvikVmError {
        self.throw_exception("Ljava/lang/ClassNotFoundException;", message)
    }

    pub fn throw_illegal_monitor_state(&mut self, message: Option<&str>) -> DalvikVmError {
        self.throw_exception("Ljava/lang/IllegalMonitorStateException;", message)
    }

    pub fn throw_array_store(&mut self, message: Option<&str>) -> DalvikVmError {
        self.throw_exception("Ljava/lang/ArrayStoreException;", message)
    }

    pub fn throw_arithmetic(&mut self, message: Option<&str>) -> DalvikVmError {
        self.throw_exception("Ljava/lang/ArithmeticException;", message)
    }

    /// Dispatches Java standard library and Android framework methods with genuine VM-managed state.
    /// Handles VM-managed, application-owned view construction and mutation.
    ///
    /// Returns `Ok(Some(v))` when the call was a real view-model operation
    /// (recorded on the VM object heap / content-view slot), `Ok(None)` when the
    /// class/method is not part of the view model (so the caller falls through
    /// to the fail-closed `framework::dispatch`), and `Err(..)` on a fault.
    fn shared_prefs_path(&self, name: &str) -> Option<String> {
        if self.private_data_dir.is_empty()
            || name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name.contains("..")
            || name.contains('\0')
        {
            return None;
        }
        let base = self.private_data_dir.trim_end_matches('/');
        Some(alloc::format!("{}/shared_prefs/{}.prefs", base, name))
    }

    fn load_shared_prefs_from_vfs(&self, name: &str) -> BTreeMap<String, BundleValue> {
        let mut map = BTreeMap::new();
        let (Some(caller), Some(path)) = (self.caller_context.as_ref(), self.shared_prefs_path(name)) else {
            return map;
        };
        let bytes = {
            let mut fs = super::vfs::ANDROID_SANDBOX_FS.lock();
            match fs.open_read_as(caller, &path) {
                Ok(data) => data.to_vec(),
                Err(_) => return map,
            }
        };
        let Ok(text) = core::str::from_utf8(&bytes) else {
            return map;
        };
        for line in text.lines() {
            if line.len() < 3 || line.as_bytes()[1] != b':' {
                continue;
            }
            let tag = line.as_bytes()[0];
            let rest = &line[2..];
            // Find unescaped '='
            let mut split_at = None;
            let mut esc = false;
            for (i, b) in rest.bytes().enumerate() {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'=' {
                    split_at = Some(i);
                    break;
                }
            }
            let Some(eq_idx) = split_at else { continue };
            let key = unescape_pref_str(&rest[..eq_idx]);
            let val_raw = &rest[eq_idx + 1..];
            match tag {
                b'S' => {
                    map.insert(key, BundleValue::String(unescape_pref_str(val_raw)));
                }
                b'I' => {
                    if let Ok(v) = val_raw.parse::<i32>() {
                        map.insert(key, BundleValue::Int(v));
                    }
                }
                b'L' => {
                    if let Ok(v) = val_raw.parse::<i64>() {
                        map.insert(key, BundleValue::Long(v));
                    }
                }
                b'F' => {
                    if let Ok(v) = val_raw.parse::<u32>() {
                        map.insert(key, BundleValue::Float(v));
                    }
                }
                b'B' => {
                    map.insert(key, BundleValue::Boolean(val_raw == "1" || val_raw == "true"));
                }
                _ => {}
            }
        }
        map
    }

    fn save_shared_prefs_to_vfs(&self, name: &str, values: &BTreeMap<String, BundleValue>) {
        let (Some(caller), Some(path)) = (self.caller_context.as_ref(), self.shared_prefs_path(name)) else {
            return;
        };
        let mut out = String::new();
        for (k, v) in values {
            let ek = escape_pref_str(k);
            match v {
                BundleValue::String(s) => {
                    let ev = escape_pref_str(s);
                    let _ = core::fmt::Write::write_fmt(&mut out, format_args!("S:{}={}\n", ek, ev));
                }
                BundleValue::Int(i) => {
                    let _ = core::fmt::Write::write_fmt(&mut out, format_args!("I:{}={}\n", ek, i));
                }
                BundleValue::Long(l) => {
                    let _ = core::fmt::Write::write_fmt(&mut out, format_args!("L:{}={}\n", ek, l));
                }
                BundleValue::Float(bits) => {
                    let _ = core::fmt::Write::write_fmt(&mut out, format_args!("F:{}={}\n", ek, bits));
                }
                BundleValue::Boolean(b) => {
                    let _ = core::fmt::Write::write_fmt(&mut out, format_args!("B:{}={}\n", ek, if *b { 1 } else { 0 }));
                }
                BundleValue::Bundle(_)
                | BundleValue::StringArrayList(_)
                | BundleValue::Parcelable(_)
                | BundleValue::Serializable(_) => {}
            }
        }
        let _ = super::vfs::ANDROID_SANDBOX_FS
            .lock()
            .open_write_as(caller, &path, out.as_bytes());
    }

    fn sqlite_db_path(&self, name_or_path: &str) -> Option<String> {
        if name_or_path.is_empty() || name_or_path.contains("..") || name_or_path.contains('\0') {
            return None;
        }
        if name_or_path.starts_with('/') {
            Some(String::from(name_or_path))
        } else if !self.private_data_dir.is_empty() {
            let base = self.private_data_dir.trim_end_matches('/');
            Some(alloc::format!("{}/databases/{}", base, name_or_path))
        } else {
            Some(alloc::format!("/data/data/databases/{}", name_or_path))
        }
    }

    fn load_sqlite_from_vfs(&self, db_path: &str) -> (i32, BTreeMap<String, SqlTable>) {
        let mut tables = BTreeMap::new();
        let mut version = 0i32;
        let Some(caller) = self.caller_context.as_ref() else {
            return (version, tables);
        };
        let bytes = {
            let mut fs = super::vfs::ANDROID_SANDBOX_FS.lock();
            match fs.open_read_as(caller, db_path) {
                Ok(d) => d.to_vec(),
                Err(_) => return (version, tables),
            }
        };
        let Ok(text) = core::str::from_utf8(&bytes) else {
            return (version, tables);
        };
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VER:") {
                version = rest.trim().parse::<i32>().unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("TBL:") {
                let mut parts = rest.splitn(3, '|');
                let Some(tname) = parts.next() else { continue };
                let Some(next_id_str) = parts.next() else { continue };
                let cols_str = parts.next().unwrap_or("");
                let next_rowid = next_id_str.parse::<i64>().unwrap_or(1);
                let columns: Vec<String> = if cols_str.is_empty() {
                    Vec::new()
                } else {
                    cols_str.split(',').map(String::from).collect()
                };
                tables.insert(
                    String::from(tname),
                    SqlTable {
                        name: String::from(tname),
                        columns,
                        rows: Vec::new(),
                        next_rowid,
                    },
                );
            } else if let Some(rest) = line.strip_prefix("ROW:") {
                let mut parts = rest.splitn(2, '|');
                let Some(tname) = parts.next() else { continue };
                let fields_str = parts.next().unwrap_or("");
                let Some(tbl) = tables.get_mut(tname) else { continue };
                let mut row = BTreeMap::new();
                if !fields_str.is_empty() {
                    for kv in fields_str.split('\t') {
                        if let Some((col, typed)) = kv.split_once('=') {
                            let val = if let Some(s) = typed.strip_prefix("S:") {
                                SqlValue::Text(unescape_pref_str(s))
                            } else if let Some(i) = typed.strip_prefix("I:") {
                                SqlValue::Integer(i.parse::<i64>().unwrap_or(0))
                            } else if let Some(r) = typed.strip_prefix("R:") {
                                SqlValue::RealBits(r.parse::<u64>().unwrap_or(0))
                            } else {
                                SqlValue::Null
                            };
                            row.insert(String::from(col), val);
                        }
                    }
                }
                tbl.rows.push(row);
            }
        }
        (version, tables)
    }

    fn save_sqlite_to_vfs(&self, db: &SqliteDatabaseState) {
        let Some(caller) = self.caller_context.as_ref() else {
            return;
        };
        if db.path.is_empty() {
            return;
        }
        let mut out = alloc::format!("VER:{}\n", db.version);
        for (tname, tbl) in &db.tables {
            let cols = tbl.columns.join(",");
            let _ = core::fmt::Write::write_fmt(
                &mut out,
                format_args!("TBL:{}|{}|{}\n", tname, tbl.next_rowid, cols),
            );
            for row in &tbl.rows {
                let _ = core::fmt::Write::write_fmt(&mut out, format_args!("ROW:{}|", tname));
                for (idx, (col, val)) in row.iter().enumerate() {
                    if idx > 0 {
                        out.push('\t');
                    }
                    match val {
                        SqlValue::Null => {
                            let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{}=N:", col));
                        }
                        SqlValue::Integer(i) => {
                            let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{}=I:{}", col, i));
                        }
                        SqlValue::RealBits(b) => {
                            let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{}=R:{}", col, b));
                        }
                        SqlValue::Text(s) => {
                            let esc = escape_pref_str(s).replace('\t', "\\t");
                            let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{}=S:{}", col, esc));
                        }
                    }
                }
                out.push('\n');
            }
        }
        let _ = super::vfs::ANDROID_SANDBOX_FS
            .lock()
            .open_write_as(caller, &db.path, out.as_bytes());
    }

    fn sql_value_from_dalvik_arg(
        &self,
        arg_registers: &[usize],
        arg_values: &[u32],
        idx: usize,
    ) -> SqlValue {
        if let Some(s) = arg_registers
            .get(idx)
            .copied()
            .and_then(|r| self.string_registers.get(r))
            .and_then(|s| s.as_ref())
        {
            return SqlValue::Text(s.clone());
        }
        let val = arg_values.get(idx).copied().unwrap_or(0);
        if val == 0 {
            return SqlValue::Null;
        }
        if let Ok(obj) = self.get_object(val) {
            match &obj.payload {
                ObjectPayload::String(s) | ObjectPayload::StringBuilder(s) => {
                    return SqlValue::Text(s.clone());
                }
                ObjectPayload::BoxedInteger(i) => return SqlValue::Integer(*i as i64),
                ObjectPayload::BoxedLong(l) => return SqlValue::Integer(*l),
                ObjectPayload::BoxedBoolean(b) => return SqlValue::Integer(if *b { 1 } else { 0 }),
                _ => {}
            }
        }
        SqlValue::Integer(val as i32 as i64)
    }

    fn extract_sql_string_array_arg(&self, arr_id: u32) -> Vec<SqlValue> {
        if arr_id == 0 {
            return Vec::new();
        }
        let Ok(obj) = self.get_object(arr_id) else {
            return Vec::new();
        };
        let Some(elems) = &obj.array_elements else {
            return Vec::new();
        };
        elems
            .iter()
            .map(|&eid| self.sql_value_from_dalvik_arg(&[], &[eid], 0))
            .collect()
    }

    fn sqlite_open_or_create_db(&mut self, name_or_path: &str) -> Result<(u32, bool), DalvikVmError> {
        let Some(db_path) = self.sqlite_db_path(name_or_path) else {
            return Err(self.throw_exception("Landroid/database/sqlite/SQLiteException;", Some("Invalid database path")));
        };
        // Enforce caller sandbox access when caller_context is set
        if let Some(caller) = self.caller_context.as_ref() {
            let mut fs = super::vfs::ANDROID_SANDBOX_FS.lock();
            if !fs.exists_as(caller, &db_path) {
                fs.open_write_as(caller, &db_path, b"VER:0\n").map_err(|e| match e {
                    super::vfs::AndroidFsError::PermissionDenied | super::vfs::AndroidFsError::SecurityViolation => {
                        DalvikVmError::SecurityViolationForbiddenApi
                    }
                    _ => self.throw_exception("Landroid/database/sqlite/SQLiteException;", Some("Cannot create database")),
                })?;
            }
        }
        let (version, tables) = self.load_sqlite_from_vfs(&db_path);
        let is_new = version == 0 && tables.is_empty();
        let db_id = self.allocate_object("Landroid/database/sqlite/SQLiteDatabase;")?;
        if let Ok(obj) = self.get_object_mut(db_id) {
            let mut state = SqliteDatabaseState::new(db_path);
            state.version = version;
            state.tables = tables;
            obj.payload = ObjectPayload::SqliteDatabase(state);
        }
        Ok((db_id, is_new))
    }

    fn sqlite_parse_literal(tok: &str, bind_args: &[SqlValue], bind_idx: &mut usize) -> SqlValue {
        let t = tok.trim();
        if t == "?" {
            let v = bind_args.get(*bind_idx).cloned().unwrap_or(SqlValue::Null);
            *bind_idx += 1;
            return v;
        }
        if t.eq_ignore_ascii_case("NULL") {
            return SqlValue::Null;
        }
        if (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
            || (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        {
            return SqlValue::Text(String::from(&t[1..t.len() - 1]));
        }
        if let Ok(i) = t.parse::<i64>() {
            return SqlValue::Integer(i);
        }
        if let Ok(f) = t.parse::<f64>() {
            return SqlValue::RealBits(f.to_bits());
        }
        SqlValue::Text(String::from(t))
    }

    fn sqlite_row_matches_where(
        row: &BTreeMap<String, SqlValue>,
        where_clause: Option<&str>,
        bind_args: &[SqlValue],
    ) -> bool {
        let Some(wc) = where_clause.map(str::trim).filter(|s| !s.is_empty()) else {
            return true;
        };
        let mut bind_idx = 0usize;
        for cond in wc.split(" AND ").flat_map(|s| s.split(" and ")) {
            let (op, col_raw, val_raw) = if let Some((c, v)) = cond.split_once(">=") {
                (">=", c, v)
            } else if let Some((c, v)) = cond.split_once("<=") {
                ("<=", c, v)
            } else if let Some((c, v)) = cond.split_once("!=") {
                ("!=", c, v)
            } else if let Some((c, v)) = cond.split_once("<>") {
                ("!=", c, v)
            } else if let Some((c, v)) = cond.split_once('=') {
                ("=", c, v)
            } else if let Some((c, v)) = cond.split_once('>') {
                (">", c, v)
            } else if let Some((c, v)) = cond.split_once('<') {
                ("<", c, v)
            } else {
                continue;
            };
            let col = col_raw.trim();
            let expected = Self::sqlite_parse_literal(val_raw, bind_args, &mut bind_idx);
            let actual = row.get(col).cloned().unwrap_or(SqlValue::Null);
            let cmp_res = match (&actual, &expected) {
                (SqlValue::Integer(a), SqlValue::Integer(b)) => Some(a.cmp(b)),
                (SqlValue::Integer(a), SqlValue::Text(b)) => b.trim().parse::<i64>().ok().map(|b_i| a.cmp(&b_i)),
                (SqlValue::Text(a), SqlValue::Integer(b)) => a.trim().parse::<i64>().ok().map(|a_i| a_i.cmp(b)),
                (SqlValue::Text(a), SqlValue::Text(b)) => Some(a.cmp(b)),
                (SqlValue::Null, SqlValue::Null) => Some(core::cmp::Ordering::Equal),
                _ => Some(actual.as_str().cmp(&expected.as_str())),
            };
            let matched = match (op, cmp_res) {
                ("=", Some(core::cmp::Ordering::Equal)) => true,
                ("!=", Some(o)) => o != core::cmp::Ordering::Equal,
                (">", Some(core::cmp::Ordering::Greater)) => true,
                (">=", Some(core::cmp::Ordering::Greater | core::cmp::Ordering::Equal)) => true,
                ("<", Some(core::cmp::Ordering::Less)) => true,
                ("<=", Some(core::cmp::Ordering::Less | core::cmp::Ordering::Equal)) => true,
                _ => false,
            };
            if !matched {
                return false;
            }
        }
        true
    }

    fn sqlite_split_csv_respecting_quotes(s: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = String::new();
        let mut in_sq = false;
        let mut in_dq = false;
        for ch in s.chars() {
            match ch {
                '\'' if !in_dq => {
                    in_sq = !in_sq;
                    cur.push(ch);
                }
                '"' if !in_sq => {
                    in_dq = !in_dq;
                    cur.push(ch);
                }
                ',' if !in_sq && !in_dq => {
                    out.push(String::from(cur.trim()));
                    cur.clear();
                }
                _ => cur.push(ch),
            }
        }
        if !cur.trim().is_empty() {
            out.push(String::from(cur.trim()));
        }
        out
    }

    fn sqlite_exec_sql(
        &mut self,
        db_id: u32,
        sql: &str,
        bind_args: &[SqlValue],
    ) -> Result<(), DalvikVmError> {
        let trimmed = sql.trim().trim_end_matches(';').trim();
        let upper = trimmed.to_ascii_uppercase();
        let mut snapshot_to_save: Option<SqliteDatabaseState> = None;
        {
            let obj = self.get_object_mut(db_id)?;
            let ObjectPayload::SqliteDatabase(db) = &mut obj.payload else {
                return Err(DalvikVmError::InvalidBytecode);
            };
            if db.closed {
                return Err(DalvikVmError::InvalidBytecode);
            }
            if upper.starts_with("CREATE TABLE") {
                let mut rest = trimmed["CREATE TABLE".len()..].trim();
                let if_not_exists = rest.to_ascii_uppercase().starts_with("IF NOT EXISTS");
                if if_not_exists {
                    rest = rest["IF NOT EXISTS".len()..].trim();
                }
                let Some(paren_idx) = rest.find('(') else {
                    return Err(DalvikVmError::InvalidBytecode);
                };
                let tname = rest[..paren_idx].trim();
                let cols_inner = rest[paren_idx + 1..].trim().trim_end_matches(')');
                let columns: Vec<String> = Self::sqlite_split_csv_respecting_quotes(cols_inner)
                    .into_iter()
                    .filter_map(|def| def.split_whitespace().next().map(|c| String::from(c.trim_matches(|ch| ch == '"' || ch == '`'))))
                    .collect();
                if !db.tables.contains_key(tname) || !if_not_exists {
                    db.tables.entry(String::from(tname)).or_insert_with(|| SqlTable {
                        name: String::from(tname),
                        columns,
                        rows: Vec::new(),
                        next_rowid: 1,
                    });
                }
            } else if upper.starts_with("DROP TABLE") {
                let mut rest = trimmed["DROP TABLE".len()..].trim();
                if rest.to_ascii_uppercase().starts_with("IF EXISTS") {
                    rest = rest["IF EXISTS".len()..].trim();
                }
                db.tables.remove(rest);
            } else if upper.starts_with("INSERT INTO") {
                let rest = trimmed["INSERT INTO".len()..].trim();
                let vals_kw = rest.to_ascii_uppercase().find("VALUES");
                let Some(v_pos) = vals_kw else {
                    return Err(DalvikVmError::InvalidBytecode);
                };
                let head = rest[..v_pos].trim();
                let (tname, explicit_cols) = if let Some(p) = head.find('(') {
                    let tn = head[..p].trim();
                    let cols_str = head[p + 1..].trim().trim_end_matches(')');
                    let cols = Self::sqlite_split_csv_respecting_quotes(cols_str);
                    (tn, Some(cols))
                } else {
                    (head, None)
                };
                let vals_part = rest[v_pos + "VALUES".len()..].trim();
                let vals_inner = vals_part.trim_start_matches('(').trim_end_matches(')');
                let raw_vals = Self::sqlite_split_csv_respecting_quotes(vals_inner);
                let Some(tbl) = db.tables.get_mut(tname) else {
                    return Err(DalvikVmError::InvalidBytecode);
                };
                let cols = explicit_cols.unwrap_or_else(|| tbl.columns.clone());
                let mut row = BTreeMap::new();
                let mut bind_idx = 0usize;
                for (c, v_tok) in cols.iter().zip(raw_vals.iter()) {
                    row.insert(c.clone(), Self::sqlite_parse_literal(v_tok, bind_args, &mut bind_idx));
                }
                tbl.next_rowid += 1;
                tbl.rows.push(row);
            } else if upper.starts_with("UPDATE ") {
                let rest = trimmed["UPDATE ".len()..].trim();
                let set_pos = rest.to_ascii_uppercase().find(" SET ").ok_or(DalvikVmError::InvalidBytecode)?;
                let tname = rest[..set_pos].trim();
                let after_set = &rest[set_pos + 5..];
                let (set_part, where_part) = if let Some(wp) = after_set.to_ascii_uppercase().find(" WHERE ") {
                    (&after_set[..wp], Some(&after_set[wp + 7..]))
                } else {
                    (after_set, None)
                };
                let assignments = Self::sqlite_split_csv_respecting_quotes(set_part);
                let mut parsed_updates: Vec<(String, SqlValue)> = Vec::new();
                let mut bind_idx = 0usize;
                for assign in assignments {
                    if let Some((col, val_tok)) = assign.split_once('=') {
                        parsed_updates.push((
                            String::from(col.trim()),
                            Self::sqlite_parse_literal(val_tok, bind_args, &mut bind_idx),
                        ));
                    }
                }
                let where_binds = &bind_args[bind_idx.min(bind_args.len())..];
                let Some(tbl) = db.tables.get_mut(tname) else {
                    return Err(DalvikVmError::InvalidBytecode);
                };
                for row in &mut tbl.rows {
                    if Self::sqlite_row_matches_where(row, where_part, where_binds) {
                        for (col, val) in &parsed_updates {
                            row.insert(col.clone(), val.clone());
                        }
                    }
                }
            } else if upper.starts_with("DELETE FROM ") {
                let rest = trimmed["DELETE FROM ".len()..].trim();
                let (tname, where_part) = if let Some(wp) = rest.to_ascii_uppercase().find(" WHERE ") {
                    (rest[..wp].trim(), Some(&rest[wp + 7..]))
                } else {
                    (rest, None)
                };
                let Some(tbl) = db.tables.get_mut(tname) else {
                    return Err(DalvikVmError::InvalidBytecode);
                };
                tbl.rows.retain(|row| !Self::sqlite_row_matches_where(row, where_part, bind_args));
            }
            if !db.in_transaction {
                snapshot_to_save = Some(db.clone());
            }
        }
        if let Some(snap) = snapshot_to_save {
            self.save_sqlite_to_vfs(&snap);
        }
        Ok(())
    }

    fn sqlite_query_to_cursor(
        &mut self,
        db_id: u32,
        table: &str,
        columns: Option<&[String]>,
        selection: Option<&str>,
        selection_args: &[SqlValue],
        order_by: Option<&str>,
        limit: Option<&str>,
    ) -> Result<u32, DalvikVmError> {
        let (out_cols, out_rows) = {
            let obj = self.get_object(db_id)?;
            let ObjectPayload::SqliteDatabase(db) = &obj.payload else {
                return Err(DalvikVmError::InvalidBytecode);
            };
            if db.closed {
                return Err(self.throw_exception("Ljava/lang/IllegalStateException;", Some("SQLiteDatabase is closed")));
            }
            let Some(tbl) = db.tables.get(table) else {
                return Err(self.throw_exception("Landroid/database/sqlite/SQLiteException;", Some("No such table")));
            };
            let out_cols: Vec<String> = match columns {
                Some(cols) if !cols.is_empty() => cols.to_vec(),
                _ => tbl.columns.clone(),
            };
            let mut matched: Vec<&BTreeMap<String, SqlValue>> = tbl
                .rows
                .iter()
                .filter(|row| Self::sqlite_row_matches_where(row, selection, selection_args))
                .collect();
            if let Some(ord) = order_by.map(str::trim).filter(|s| !s.is_empty()) {
                let mut parts = ord.split_whitespace();
                if let Some(col_name) = parts.next() {
                    let desc = parts.next().is_some_and(|d| d.eq_ignore_ascii_case("DESC"));
                    matched.sort_by(|a, b| {
                        let va = a.get(col_name);
                        let vb = b.get(col_name);
                        let ord_cmp = match (va, vb) {
                            (Some(SqlValue::Integer(x)), Some(SqlValue::Integer(y))) => x.cmp(y),
                            (Some(SqlValue::RealBits(x)), Some(SqlValue::RealBits(y))) => f64::from_bits(*x)
                                .partial_cmp(&f64::from_bits(*y))
                                .unwrap_or(core::cmp::Ordering::Equal),
                            (Some(x), Some(y)) => x.as_str().cmp(&y.as_str()),
                            (None, Some(_)) => core::cmp::Ordering::Less,
                            (Some(_), None) => core::cmp::Ordering::Greater,
                            (None, None) => core::cmp::Ordering::Equal,
                        };
                        if desc { ord_cmp.reverse() } else { ord_cmp }
                    });
                }
            }
            if let Some(lim_str) = limit.map(str::trim).filter(|s| !s.is_empty()) {
                if let Ok(max_rows) = lim_str.parse::<usize>() {
                    matched.truncate(max_rows);
                }
            }
            let out_rows: Vec<Vec<SqlValue>> = matched
                .into_iter()
                .map(|row| {
                    out_cols
                        .iter()
                        .map(|c| row.get(c).cloned().unwrap_or(SqlValue::Null))
                        .collect()
                })
                .collect();
            (out_cols, out_rows)
        };
        let row_count = out_rows.len();
        let c_id = self.allocate_object("Landroid/database/Cursor;")?;
        if let Ok(c_obj) = self.get_object_mut(c_id) {
            c_obj.payload = ObjectPayload::Cursor {
                authority: String::new(),
                class_name: String::new(),
                row_count,
                position: -1,
                return_value: 0,
                closed: false,
                columns: out_cols,
                rows: out_rows,
            };
        }
        Ok(c_id)
    }

    fn sqlite_raw_query(
        &mut self,
        db_id: u32,
        sql: &str,
        selection_args: &[SqlValue],
    ) -> Result<u32, DalvikVmError> {
        let trimmed = sql.trim().trim_end_matches(';').trim();
        let upper = trimmed.to_ascii_uppercase();
        if !upper.starts_with("SELECT ") {
            return Err(self.throw_exception("Landroid/database/sqlite/SQLiteException;", Some("Unsupported rawQuery")));
        }
        let after_select = &trimmed[7..];
        let from_pos = after_select
            .to_ascii_uppercase()
            .find(" FROM ")
            .ok_or_else(|| self.throw_exception("Landroid/database/sqlite/SQLiteException;", Some("Missing FROM")))?;
        let cols_part = after_select[..from_pos].trim();
        let mut rest = after_select[from_pos + 6..].trim();
        let limit_part = if let Some(lp) = rest.to_ascii_uppercase().find(" LIMIT ") {
            let lim = rest[lp + 7..].trim();
            rest = rest[..lp].trim();
            Some(lim)
        } else {
            None
        };
        let order_part = if let Some(op) = rest.to_ascii_uppercase().find(" ORDER BY ") {
            let ord = rest[op + 10..].trim();
            rest = rest[..op].trim();
            Some(ord)
        } else {
            None
        };
        let (table_name, where_part) = if let Some(wp) = rest.to_ascii_uppercase().find(" WHERE ") {
            (rest[..wp].trim(), Some(rest[wp + 7..].trim()))
        } else {
            (rest, None)
        };
        let cols_opt = if cols_part == "*" {
            None
        } else {
            Some(Self::sqlite_split_csv_respecting_quotes(cols_part))
        };
        self.sqlite_query_to_cursor(
            db_id,
            table_name,
            cols_opt.as_deref(),
            where_part,
            selection_args,
            order_part,
            limit_part,
        )
    }

    fn json_value_from_dalvik_arg(
        &self,
        arg_registers: &[usize],
        arg_values: &[u32],
        idx: usize,
    ) -> JsonValue {
        if let Some(s) = arg_registers
            .get(idx)
            .copied()
            .and_then(|r| self.string_registers.get(r))
            .and_then(|s| s.as_ref())
        {
            return JsonValue::String(s.clone());
        }
        let val = arg_values.get(idx).copied().unwrap_or(0);
        if val == 0 {
            return JsonValue::Null;
        }
        if let Ok(obj) = self.get_object(val) {
            match &obj.payload {
                ObjectPayload::String(s) | ObjectPayload::StringBuilder(s) => {
                    return JsonValue::String(s.clone());
                }
                ObjectPayload::BoxedInteger(i) => return JsonValue::Int(*i as i64),
                ObjectPayload::BoxedLong(l) => return JsonValue::Int(*l),
                ObjectPayload::BoxedBoolean(b) => return JsonValue::Bool(*b),
                ObjectPayload::JsonObject(m) => return JsonValue::Object(m.clone()),
                ObjectPayload::JsonArray(a) => return JsonValue::Array(a.clone()),
                _ => {}
            }
        }
        JsonValue::Int(val as i32 as i64)
    }

    fn resolve_view_string_arg(
        &self,
        dex: &DexPackage,
        arg_registers: &[usize],
        arg_values: &[u32],
        idx: usize,
    ) -> String {
        let shadow = arg_registers
            .get(idx)
            .copied()
            .and_then(|r| self.string_registers.get(r))
            .and_then(|s| s.as_deref());
        let arg = arg_values.get(idx).copied().unwrap_or(0);
        if let Some(s) = shadow {
            String::from(s)
        } else if let Some(s) = self.get_string_payload(arg) {
            s
        } else if let Some(s) = self.resolve_resource_string(arg) {
            s
        } else {
            dex.get_string_slice(arg).map(String::from).unwrap_or_default()
        }
    }

    fn try_dispatch_view_method(
        &mut self,
        dex: &DexPackage,
        class: &str,
        method_name: &str,
        arg_registers: &[usize],
        arg_values: &[u32],
    ) -> Result<Option<u32>, DalvikVmError> {
        let receiver = arg_values.first().copied().unwrap_or(0);
        match class {
            "android/view/View"
            | "android/view/ViewGroup"
            | "android/widget/TextView"
            | "android/widget/Button"
            | "android/widget/EditText"
            | "android/widget/CompoundButton"
            | "android/widget/CheckBox"
            | "android/widget/Switch"
            | "android/widget/ProgressBar"
            | "android/widget/SeekBar"
            | "android/widget/ImageView"
            | "android/widget/LinearLayout"
            | "android/widget/FrameLayout"
            | "android/widget/RelativeLayout"
            | "android/widget/ScrollView"
            | "android/widget/ListView"
            | "android/widget/AbsListView"
            | "android/widget/AdapterView" => match method_name {
                "<init>" => {
                    let kind = match class {
                        "android/widget/TextView" => ViewKind::TextView,
                        "android/widget/Button" | "android/widget/CompoundButton" => ViewKind::Button,
                        "android/widget/EditText" => ViewKind::EditText,
                        "android/widget/CheckBox" => ViewKind::CheckBox,
                        "android/widget/Switch" => ViewKind::Switch,
                        "android/widget/ProgressBar" => ViewKind::ProgressBar,
                        "android/widget/SeekBar" => ViewKind::SeekBar,
                        "android/widget/ImageView" => ViewKind::ImageView,
                        "android/widget/FrameLayout" => ViewKind::FrameLayout,
                        "android/widget/RelativeLayout" => ViewKind::RelativeLayout,
                        "android/widget/ScrollView" => ViewKind::ScrollView,
                        "android/widget/ListView" | "android/widget/AbsListView" | "android/widget/AdapterView" => ViewKind::ListView,
                        "android/widget/LinearLayout" => ViewKind::LinearLayoutVertical,
                        "android/view/ViewGroup" => ViewKind::LinearLayoutVertical,
                        _ => ViewKind::View,
                    };
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in View.<init>")));
                    }
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        obj.payload = ObjectPayload::View {
                            kind,
                            text: String::new(),
                            children: Vec::new(),
                        };
                        if matches!(kind, ViewKind::ProgressBar | ViewKind::SeekBar) {
                            obj.set_field(FIELD_VIEW_MAX, 100);
                            obj.set_field(FIELD_VIEW_PROGRESS, 0);
                        }
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "setText" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in TextView.setText")));
                    }
                    let text = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        if let ObjectPayload::View { text: slot, .. } = &mut obj.payload {
                            *slot = text;
                        } else {
                            obj.payload = ObjectPayload::View {
                                kind: ViewKind::TextView,
                                text,
                                children: Vec::new(),
                            };
                        }
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "append" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in TextView.append")));
                    }
                    let suffix = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        if let ObjectPayload::View { text: slot, .. } = &mut obj.payload {
                            slot.push_str(&suffix);
                        }
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "setHint" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in TextView.setHint")));
                    }
                    let hint = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                    let hint_id = self.allocate_string(&hint)?;
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        obj.set_field(FIELD_VIEW_HINT_OBJ, hint_id);
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "getHint" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in TextView.getHint")));
                    }
                    let hint_id = self
                        .get_object(receiver)
                        .map(|o| o.get_field(FIELD_VIEW_HINT_OBJ))
                        .unwrap_or(0);
                    let (ret_id, ret_str) = if hint_id != 0 {
                        let s = self.get_string_payload(hint_id).unwrap_or_default();
                        (hint_id, s)
                    } else {
                        let id = self.allocate_string("")?;
                        (id, String::new())
                    };
                    self.last_return_value = ret_id;
                    self.last_return_string = Some(ret_str);
                    Ok(Some(ret_id))
                }
                "getText" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in TextView.getText")));
                    }
                    let text = match self.get_object(receiver) {
                        Ok(obj) => match &obj.payload {
                            ObjectPayload::View { text, .. } => text.clone(),
                            _ => String::new(),
                        },
                        Err(_) => String::new(),
                    };
                    let str_id = self.allocate_string(&text)?;
                    self.last_return_value = str_id;
                    self.last_return_string = Some(text);
                    Ok(Some(str_id))
                }
                "setTextColor" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in TextView.setTextColor")));
                    }
                    let color = arg_values.get(1).copied().unwrap_or(0);
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        obj.set_field(FIELD_VIEW_HAS_TEXT_COLOR, 1);
                        obj.set_field(FIELD_VIEW_TEXT_COLOR, color);
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "setTextSize" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in TextView.setTextSize")));
                    }
                    // Supports both setTextSize(float size) and setTextSize(int unit, float size)
                    let size_bits = if arg_values.len() >= 3 {
                        arg_values[2]
                    } else {
                        arg_values.get(1).copied().unwrap_or(0)
                    };
                    let size_f = f32::from_bits(size_bits);
                    if size_f.is_finite() && size_f > 0.0 {
                        let px = ((size_f + 0.5) as u32).clamp(1, 512);
                        if let Ok(obj) = self.get_object_mut(receiver) {
                            obj.set_field(FIELD_VIEW_TEXT_SIZE, px);
                        }
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "setId" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in View.setId")));
                    }
                    let view_id = arg_values.get(1).copied().unwrap_or(0);
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        obj.set_field(FIELD_VIEW_HAS_ID, 1);
                        obj.set_field(FIELD_VIEW_ID, view_id);
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "getId" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in View.getId")));
                    }
                    let id = match self.get_object(receiver) {
                        Ok(obj) if obj.get_field(FIELD_VIEW_HAS_ID) != 0 => obj.get_field(FIELD_VIEW_ID),
                        _ => (-1i32) as u32,
                    };
                    self.last_return_value = id;
                    self.last_return_string = None;
                    Ok(Some(id))
                }
                "findViewById" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in View.findViewById")));
                    }
                    let target_id = arg_values.get(1).copied().unwrap_or(0);
                    let found = self.find_view_by_id_in_subtree(receiver, target_id);
                    self.last_return_value = found;
                    self.last_return_string = None;
                    Ok(Some(found))
                }
                "setVisibility" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in View.setVisibility")));
                    }
                    let vis = arg_values.get(1).copied().unwrap_or(0);
                    if matches!(vis, 0 | 4 | 8) {
                        if let Ok(obj) = self.get_object_mut(receiver) {
                            obj.set_field(FIELD_VIEW_VISIBILITY, vis);
                        }
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "getVisibility" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in View.getVisibility")));
                    }
                    let vis = self
                        .get_object(receiver)
                        .map(|o| o.get_field(FIELD_VIEW_VISIBILITY))
                        .unwrap_or(0);
                    self.last_return_value = vis;
                    self.last_return_string = None;
                    Ok(Some(vis))
                }
                "setBackgroundColor" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in View.setBackgroundColor")));
                    }
                    let color = arg_values.get(1).copied().unwrap_or(0);
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        obj.set_field(FIELD_VIEW_HAS_BG_COLOR, 1);
                        obj.set_field(FIELD_VIEW_BG_COLOR, color);
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "setPadding" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in View.setPadding")));
                    }
                    let l = (arg_values.get(1).copied().unwrap_or(0) as i32).max(0) as u32;
                    let t = (arg_values.get(2).copied().unwrap_or(0) as i32).max(0) as u32;
                    let r = (arg_values.get(3).copied().unwrap_or(0) as i32).max(0) as u32;
                    let b = (arg_values.get(4).copied().unwrap_or(0) as i32).max(0) as u32;
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        obj.set_field(FIELD_VIEW_HAS_PADDING, 1);
                        obj.set_field(FIELD_VIEW_PADDING_L, l);
                        obj.set_field(FIELD_VIEW_PADDING_T, t);
                        obj.set_field(FIELD_VIEW_PADDING_R, r);
                        obj.set_field(FIELD_VIEW_PADDING_B, b);
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "setClickable" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in View.setClickable")));
                    }
                    let clickable = if arg_values.get(1).copied().unwrap_or(0) != 0 { 1 } else { 0 };
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        obj.set_field(FIELD_VIEW_CLICKABLE_OVERRIDE, 1);
                        obj.set_field(FIELD_VIEW_CLICKABLE, clickable);
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "isClickable" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in View.isClickable")));
                    }
                    let clickable = match self.get_object(receiver) {
                        Ok(obj) if obj.get_field(FIELD_VIEW_CLICKABLE_OVERRIDE) != 0 => {
                            obj.get_field(FIELD_VIEW_CLICKABLE) != 0
                        }
                        Ok(obj) => {
                            matches!(obj.payload, ObjectPayload::View { kind: ViewKind::Button, .. })
                                || obj.get_field(FIELD_ON_CLICK_METHOD) != 0
                                || obj.get_field(FIELD_ON_CLICK_DEX) != 0
                        }
                        Err(_) => false,
                    };
                    let res = if clickable { 1 } else { 0 };
                    self.last_return_value = res;
                    self.last_return_string = None;
                    Ok(Some(res))
                }
                "setOrientation" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in LinearLayout.setOrientation")));
                    }
                    let orientation = arg_values.get(1).copied().unwrap_or(1);
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        if let ObjectPayload::View { kind, .. } = &mut obj.payload {
                            if matches!(kind, ViewKind::LinearLayoutVertical | ViewKind::LinearLayoutHorizontal) {
                                *kind = if orientation == 0 {
                                    ViewKind::LinearLayoutHorizontal
                                } else {
                                    ViewKind::LinearLayoutVertical
                                };
                            }
                        }
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "setImageResource" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in ImageView.setImageResource")));
                    }
                    let res_id = arg_values.get(1).copied().unwrap_or(0);
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        obj.set_field(FIELD_VIEW_IMAGE_RES, res_id);
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "setChecked" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in CompoundButton.setChecked")));
                    }
                    let checked = if arg_values.get(1).copied().unwrap_or(0) != 0 { 1 } else { 0 };
                    let mut changed_cb = None;
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        let prev = obj.get_field(FIELD_VIEW_CHECKED);
                        obj.set_field(FIELD_VIEW_CHECKED, checked);
                        if prev != checked && obj.get_field(FIELD_ON_CHECKED_CHANGE_SET) != 0 {
                            changed_cb = Some((
                                obj.get_field(FIELD_ON_CHECKED_CHANGE_DEX),
                                obj.get_field(FIELD_ON_CHECKED_CHANGE_METHOD),
                            ));
                        }
                    }
                    if let Some((dex_idx, handle)) = changed_cb {
                        self.invoke_listener_callback(dex, dex_idx, handle)?;
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "isChecked" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in CompoundButton.isChecked")));
                    }
                    let checked = self
                        .get_object(receiver)
                        .map(|o| if o.get_field(FIELD_VIEW_CHECKED) != 0 { 1 } else { 0 })
                        .unwrap_or(0);
                    self.last_return_value = checked;
                    self.last_return_string = None;
                    Ok(Some(checked))
                }
                "toggle" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in CompoundButton.toggle")));
                    }
                    let mut changed_cb = None;
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        let next = if obj.get_field(FIELD_VIEW_CHECKED) != 0 { 0 } else { 1 };
                        obj.set_field(FIELD_VIEW_CHECKED, next);
                        if obj.get_field(FIELD_ON_CHECKED_CHANGE_SET) != 0 {
                            changed_cb = Some((
                                obj.get_field(FIELD_ON_CHECKED_CHANGE_DEX),
                                obj.get_field(FIELD_ON_CHECKED_CHANGE_METHOD),
                            ));
                        }
                    }
                    if let Some((dex_idx, handle)) = changed_cb {
                        self.invoke_listener_callback(dex, dex_idx, handle)?;
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "setOnCheckedChangeListener" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in CompoundButton.setOnCheckedChangeListener")));
                    }
                    let listener = arg_values.get(1).copied().unwrap_or(0);
                    let resolved = if listener != 0 {
                        if let Ok(lobj) = self.get_object(listener) {
                            let desc = lobj.class_descriptor.clone();
                            self.resolve_listener_method_opt(dex, &desc, "onCheckedChanged")
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        if let Some((dex_idx, handle)) = resolved {
                            obj.set_field(FIELD_ON_CHECKED_CHANGE_SET, 1);
                            obj.set_field(FIELD_ON_CHECKED_CHANGE_DEX, dex_idx);
                            obj.set_field(FIELD_ON_CHECKED_CHANGE_METHOD, handle);
                        } else {
                            obj.set_field(FIELD_ON_CHECKED_CHANGE_SET, 0);
                            obj.set_field(FIELD_ON_CHECKED_CHANGE_DEX, 0);
                            obj.set_field(FIELD_ON_CHECKED_CHANGE_METHOD, 0);
                        }
                        if listener != 0 {
                            obj.set_field(FIELD_VIEW_CLICKABLE_OVERRIDE, 1);
                            obj.set_field(FIELD_VIEW_CLICKABLE, 1);
                        }
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "setOnSeekBarChangeListener" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in SeekBar.setOnSeekBarChangeListener")));
                    }
                    let listener = arg_values.get(1).copied().unwrap_or(0);
                    let resolved = if listener != 0 {
                        if let Ok(lobj) = self.get_object(listener) {
                            let desc = lobj.class_descriptor.clone();
                            self.resolve_listener_method_opt(dex, &desc, "onProgressChanged")
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        if let Some((dex_idx, handle)) = resolved {
                            obj.set_field(FIELD_ON_SEEK_CHANGE_SET, 1);
                            obj.set_field(FIELD_ON_SEEK_CHANGE_DEX, dex_idx);
                            obj.set_field(FIELD_ON_SEEK_CHANGE_METHOD, handle);
                        } else {
                            obj.set_field(FIELD_ON_SEEK_CHANGE_SET, 0);
                            obj.set_field(FIELD_ON_SEEK_CHANGE_DEX, 0);
                            obj.set_field(FIELD_ON_SEEK_CHANGE_METHOD, 0);
                        }
                        if listener != 0 {
                            obj.set_field(FIELD_VIEW_CLICKABLE_OVERRIDE, 1);
                            obj.set_field(FIELD_VIEW_CLICKABLE, 1);
                        }
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "setMax" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in ProgressBar.setMax")));
                    }
                    let max_val = (arg_values.get(1).copied().unwrap_or(100) as i32).max(1) as u32;
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        obj.set_field(FIELD_VIEW_MAX, max_val);
                        let prog = obj.get_field(FIELD_VIEW_PROGRESS).min(max_val);
                        obj.set_field(FIELD_VIEW_PROGRESS, prog);
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "getMax" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in ProgressBar.getMax")));
                    }
                    let max_val = self
                        .get_object(receiver)
                        .map(|o| {
                            let m = o.get_field(FIELD_VIEW_MAX);
                            if m == 0 { 100 } else { m }
                        })
                        .unwrap_or(100);
                    self.last_return_value = max_val;
                    self.last_return_string = None;
                    Ok(Some(max_val))
                }
                "setProgress" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in ProgressBar.setProgress")));
                    }
                    let raw_prog = (arg_values.get(1).copied().unwrap_or(0) as i32).max(0) as u32;
                    let mut seek_cb = None;
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        let max_val = match obj.get_field(FIELD_VIEW_MAX) {
                            0 => 100,
                            m => m,
                        };
                        obj.set_field(FIELD_VIEW_PROGRESS, raw_prog.min(max_val));
                        if obj.get_field(FIELD_ON_SEEK_CHANGE_SET) != 0 {
                            seek_cb = Some((
                                obj.get_field(FIELD_ON_SEEK_CHANGE_DEX),
                                obj.get_field(FIELD_ON_SEEK_CHANGE_METHOD),
                            ));
                        }
                    }
                    if let Some((dex_idx, handle)) = seek_cb {
                        self.invoke_listener_callback(dex, dex_idx, handle)?;
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "getProgress" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in ProgressBar.getProgress")));
                    }
                    let prog = self
                        .get_object(receiver)
                        .map(|o| o.get_field(FIELD_VIEW_PROGRESS))
                        .unwrap_or(0);
                    self.last_return_value = prog;
                    self.last_return_string = None;
                    Ok(Some(prog))
                }
                "addView" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in ViewGroup.addView")));
                    }
                    let child = arg_values.get(1).copied().unwrap_or(0);
                    if child == 0 {
                        return Err(self.throw_npe(Some("Null child in ViewGroup.addView")));
                    }
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        if let ObjectPayload::View { children, .. } = &mut obj.payload {
                            if children.len() < 256 {
                                children.push(child);
                            }
                        }
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "getChildCount" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in ViewGroup.getChildCount")));
                    }
                    let count = self
                        .get_object(receiver)
                        .ok()
                        .and_then(|o| match &o.payload {
                            ObjectPayload::View { children, .. } => Some(children.len() as u32),
                            _ => None,
                        })
                        .unwrap_or(0);
                    self.last_return_value = count;
                    self.last_return_string = None;
                    Ok(Some(count))
                }
                "getChildAt" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in ViewGroup.getChildAt")));
                    }
                    let idx = arg_values.get(1).copied().unwrap_or(0) as i32;
                    let child_id = if idx < 0 {
                        0
                    } else {
                        self.get_object(receiver)
                            .ok()
                            .and_then(|o| match &o.payload {
                                ObjectPayload::View { children, .. } => children.get(idx as usize).copied(),
                                _ => None,
                            })
                            .unwrap_or(0)
                    };
                    self.last_return_value = child_id;
                    self.last_return_string = None;
                    Ok(Some(child_id))
                }
                "removeView" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in ViewGroup.removeView")));
                    }
                    let target = arg_values.get(1).copied().unwrap_or(0);
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        if let ObjectPayload::View { children, .. } = &mut obj.payload {
                            children.retain(|&c| c != target);
                        }
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "removeAllViews" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in ViewGroup.removeAllViews")));
                    }
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        if let ObjectPayload::View { children, .. } = &mut obj.payload {
                            children.clear();
                        }
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "setTag" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in View.setTag")));
                    }
                    let tag = arg_values.get(1).copied().unwrap_or(0);
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        obj.set_field(FIELD_VIEW_TAG_OBJ, tag);
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "getTag" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in View.getTag")));
                    }
                    let tag = self.get_object(receiver).map(|o| o.get_field(FIELD_VIEW_TAG_OBJ)).unwrap_or(0);
                    self.last_return_value = tag;
                    self.last_return_string = None;
                    Ok(Some(tag))
                }
                "setEnabled" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in View.setEnabled")));
                    }
                    let enabled = arg_values.get(1).copied().unwrap_or(0) != 0;
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        obj.set_field(FIELD_VIEW_DISABLED, if enabled { 0 } else { 1 });
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "isEnabled" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in View.isEnabled")));
                    }
                    let disabled = self.get_object(receiver).map(|o| o.get_field(FIELD_VIEW_DISABLED)).unwrap_or(0) != 0;
                    let res = if disabled { 0 } else { 1 };
                    self.last_return_value = res;
                    self.last_return_string = None;
                    Ok(Some(res))
                }
                "setAlpha" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in View.setAlpha")));
                    }
                    let bits = arg_values.get(1).copied().unwrap_or(1.0f32.to_bits());
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        obj.set_field(FIELD_VIEW_HAS_ALPHA, 1);
                        obj.set_field(FIELD_VIEW_ALPHA_BITS, bits);
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "getAlpha" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in View.getAlpha")));
                    }
                    let bits = self
                        .get_object(receiver)
                        .map(|o| {
                            if o.get_field(FIELD_VIEW_HAS_ALPHA) != 0 {
                                o.get_field(FIELD_VIEW_ALPHA_BITS)
                            } else {
                                1.0f32.to_bits()
                            }
                        })
                        .unwrap_or(1.0f32.to_bits());
                    self.last_return_value = bits;
                    self.last_return_string = None;
                    Ok(Some(bits))
                }
                "setSelection" | "selectAll" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in EditText selection")));
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "setOnClickListener" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in View.setOnClickListener")));
                    }
                    // Resolve the listener's application-defined onClick method handle across DEXes.
                    let listener = arg_values.get(1).copied().unwrap_or(0);
                    let (dex_idx, handle) = if listener != 0 {
                        if let Ok(lobj) = self.get_object(listener) {
                            let desc = lobj.class_descriptor.clone();
                            self.resolve_on_click_method(dex, &desc)
                        } else {
                            (0, 0)
                        }
                    } else {
                        (0, 0)
                    };
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        obj.set_field(FIELD_ON_CLICK_DEX, dex_idx);
                        obj.set_field(FIELD_ON_CLICK_METHOD, handle);
                        if listener != 0 {
                            obj.set_field(FIELD_VIEW_CLICKABLE_OVERRIDE, 1);
                            obj.set_field(FIELD_VIEW_CLICKABLE, 1);
                        }
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "setAdapter" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in AdapterView.setAdapter")));
                    }
                    let adapter_id = arg_values.get(1).copied().unwrap_or(0);
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        obj.set_field(FIELD_LIST_ADAPTER_OBJ, adapter_id);
                    }
                    if adapter_id != 0 {
                        if let Ok(aobj) = self.get_object_mut(adapter_id) {
                            if let ObjectPayload::ArrayAdapter { list_view_id, .. } = &mut aobj.payload {
                                *list_view_id = Some(receiver);
                            }
                        }
                        self.sync_list_view_children(receiver, adapter_id)?;
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "getAdapter" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in AdapterView.getAdapter")));
                    }
                    let adapter_id = self.get_object(receiver).map(|o| o.get_field(FIELD_LIST_ADAPTER_OBJ)).unwrap_or(0);
                    self.last_return_value = adapter_id;
                    self.last_return_string = None;
                    Ok(Some(adapter_id))
                }
                "setOnItemClickListener" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in AdapterView.setOnItemClickListener")));
                    }
                    let listener = arg_values.get(1).copied().unwrap_or(0);
                    let resolved = if listener != 0 {
                        if let Ok(lobj) = self.get_object(listener) {
                            let desc = lobj.class_descriptor.clone();
                            self.resolve_listener_method_opt(dex, &desc, "onItemClick")
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        if let Some((dex_idx, handle)) = resolved {
                            obj.set_field(FIELD_ON_ITEM_CLICK_SET, 1);
                            obj.set_field(FIELD_ON_ITEM_CLICK_DEX, dex_idx);
                            obj.set_field(FIELD_ON_ITEM_CLICK_METHOD, handle);
                        } else {
                            obj.set_field(FIELD_ON_ITEM_CLICK_SET, 0);
                            obj.set_field(FIELD_ON_ITEM_CLICK_DEX, 0);
                            obj.set_field(FIELD_ON_ITEM_CLICK_METHOD, 0);
                        }
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "performItemClick" => {
                    if receiver == 0 {
                        return Err(self.throw_npe(Some("Null receiver in AdapterView.performItemClick")));
                    }
                    let item_cb = self.get_object(receiver).ok().and_then(|obj| {
                        if obj.get_field(FIELD_ON_ITEM_CLICK_SET) != 0 {
                            Some((obj.get_field(FIELD_ON_ITEM_CLICK_DEX), obj.get_field(FIELD_ON_ITEM_CLICK_METHOD)))
                        } else {
                            None
                        }
                    });
                    let fired = if let Some((dex_idx, handle)) = item_cb {
                        self.invoke_listener_callback(dex, dex_idx, handle)?;
                        1
                    } else {
                        0
                    };
                    self.last_return_value = fired;
                    self.last_return_string = None;
                    Ok(Some(fired))
                }
                "getResources"
                | "getParent"
                | "getViewTreeObserver"
                | "requestApplyInsets"
                | "requestFocus"
                | "findFocus"
                | "clearFocus"
                | "isAttachedToWindow"
                | "addOnAttachStateChangeListener"
                | "setLayoutDirection"
                | "setBackgroundTintList"
                | "setSaveFromParentEnabled"
                | "saveHierarchyState"
                | "setOnTouchListener"
                | "setElevation"
                | "getElevation"
                | "getBackground" => {
                    match method_name {
                        "getResources" => {
                            let existing = self
                                .objects
                                .iter()
                                .find(|o| o.class_descriptor == "Landroid/content/res/Resources;")
                                .map(|o| o.id);
                            let res_id = match existing {
                                Some(id) => id,
                                None => self.allocate_object("Landroid/content/res/Resources;")?,
                            };
                            self.last_return_value = res_id;
                            self.last_return_string = None;
                            Ok(Some(res_id))
                        }
                        "getViewTreeObserver" => {
                            let obs_id = self.allocate_object("Landroid/view/ViewTreeObserver;")?;
                            self.last_return_value = obs_id;
                            self.last_return_string = None;
                            Ok(Some(obs_id))
                        }
                        "getElevation" => {
                            let bits = 0.0f32.to_bits();
                            self.last_return_value = bits;
                            self.last_return_string = None;
                            Ok(Some(bits))
                        }
                        "requestFocus" => {
                            self.last_return_value = 1;
                            self.last_return_string = None;
                            Ok(Some(1))
                        }
                        "isAttachedToWindow" => {
                            let attached = u32::from(self.content_view_id.is_some());
                            self.last_return_value = attached;
                            self.last_return_string = None;
                            Ok(Some(attached))
                        }
                        _ => {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(Some(0))
                        }
                    }
                }
                _ => Ok(None),
            },
            "android/app/Activity"
            | "androidx/appcompat/app/AppCompatActivity"
            | "androidx/fragment/app/FragmentActivity" => match method_name {
                "setContentView" => {
                    let view_id = arg_values.get(1).copied().unwrap_or(0);
                    if view_id == 0 {
                        return Err(self.throw_npe(Some("Null content view in Activity.setContentView")));
                    }
                    self.content_view_id = Some(view_id);
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(Some(0))
                }
                "findViewById" => {
                    let target_id = arg_values.get(1).copied().unwrap_or(0);
                    let found = match self.content_view_id {
                        Some(root_id) => self.find_view_by_id_in_subtree(root_id, target_id),
                        None => 0,
                    };
                    self.last_return_value = found;
                    self.last_return_string = None;
                    Ok(Some(found))
                }
                _ => Ok(None),
            },
            _ => Ok(None),
        }
    }

    /// Cycle-safe, depth-bounded DFS for `findViewById` over a VM view subtree.
    fn find_view_by_id_in_subtree(&self, root_id: u32, target_id: u32) -> u32 {
        let mut visited = alloc::collections::BTreeSet::new();
        self.find_view_by_id_inner(root_id, target_id, 0, &mut visited)
    }

    fn find_view_by_id_inner(
        &self,
        id: u32,
        target_id: u32,
        depth: usize,
        visited: &mut alloc::collections::BTreeSet<u32>,
    ) -> u32 {
        if depth > 64 || !visited.insert(id) {
            return 0;
        }
        let Ok(obj) = self.get_object(id) else {
            return 0;
        };
        if obj.get_field(FIELD_VIEW_HAS_ID) != 0 && obj.get_field(FIELD_VIEW_ID) == target_id {
            return id;
        }
        if let ObjectPayload::View { children, .. } = &obj.payload {
            for &child_id in children {
                let found = self.find_view_by_id_inner(child_id, target_id, depth + 1, visited);
                if found != 0 {
                    return found;
                }
            }
        }
        0
    }

    /// Synchronizes edited text from a native `View::EditText` back into the
    /// VM-managed `DalvikObject` identified by `target_id` so `getText()`
    /// observes user edits.
    pub fn sync_view_text_by_id(&mut self, target_id: i32, new_text: &str) -> bool {
        let Some(root_id) = self.content_view_id() else {
            return false;
        };
        let mut visited = alloc::collections::BTreeSet::new();
        let obj_id = self.find_view_by_id_inner(root_id, target_id as u32, 0, &mut visited);
        if obj_id == 0 {
            return false;
        }
        if let Ok(obj) = self.get_object_mut(obj_id) {
            if let ObjectPayload::View { text, .. } = &mut obj.payload {
                text.clear();
                text.push_str(new_text);
                return true;
            }
        }
        false
    }

    /// Synchronizes a CheckBox/Switch checked state from native `View` back into the VM `DalvikObject`.
    pub fn sync_view_checked_by_id(&mut self, target_id: i32, checked: bool) -> bool {
        let Some(root_id) = self.content_view_id() else {
            return false;
        };
        let mut visited = alloc::collections::BTreeSet::new();
        let obj_id = self.find_view_by_id_inner(root_id, target_id as u32, 0, &mut visited);
        if obj_id == 0 {
            return false;
        }
        if let Ok(obj) = self.get_object_mut(obj_id) {
            obj.set_field(FIELD_VIEW_CHECKED, if checked { 1 } else { 0 });
            return true;
        }
        false
    }

    /// Synchronizes a SeekBar progress value from native `View` back into the VM `DalvikObject`.
    pub fn sync_view_progress_by_id(&mut self, target_id: i32, progress: u32) -> bool {
        let Some(root_id) = self.content_view_id() else {
            return false;
        };
        let mut visited = alloc::collections::BTreeSet::new();
        let obj_id = self.find_view_by_id_inner(root_id, target_id as u32, 0, &mut visited);
        if obj_id == 0 {
            return false;
        }
        if let Ok(obj) = self.get_object_mut(obj_id) {
            let max_val = match obj.get_field(FIELD_VIEW_MAX) {
                0 => 100,
                m => m,
            };
            obj.set_field(FIELD_VIEW_PROGRESS, progress.min(max_val));
            return true;
        }
        false
    }

    /// Recursively builds a renderable [`crate::view::View`] tree from a VM
    /// view-model object graph rooted at `id`.
    fn build_view(&self, id: u32) -> Option<crate::view::View> {
        let mut visited = alloc::collections::BTreeSet::new();
        self.build_view_inner(id, 0, &mut visited)
    }

    /// Depth-bounded, cycle-safe view construction. A `visited` set prevents both
    /// an addView cycle (stack overflow) and a diamond/shared-child graph from
    /// being re-descended exponentially; a depth cap is defense in depth.
    fn build_view_inner(
        &self,
        id: u32,
        depth: usize,
        visited: &mut alloc::collections::BTreeSet<u32>,
    ) -> Option<crate::view::View> {
        if depth > 64 || !visited.insert(id) {
            return None;
        }
        let obj = self.get_object(id).ok()?;
        let ObjectPayload::View { kind, text, children } = &obj.payload else {
            return None;
        };
        let effective_id = if obj.get_field(FIELD_VIEW_HAS_ID) != 0 {
            obj.get_field(FIELD_VIEW_ID) as i32
        } else {
            id as i32
        };
        let text_size_override = obj.get_field(FIELD_VIEW_TEXT_SIZE);
        let has_text_color = obj.get_field(FIELD_VIEW_HAS_TEXT_COLOR) != 0;
        let text_color_override = obj.get_field(FIELD_VIEW_TEXT_COLOR);
        let mut view = match kind {
            ViewKind::TextView => crate::view::View::text_view(
                effective_id,
                text,
                if text_size_override != 0 { text_size_override } else { 16 },
                if has_text_color { text_color_override } else { 0xFFFF_FFFF },
            ),
            ViewKind::Button => crate::view::View::button(
                effective_id,
                text,
                if text_size_override != 0 { text_size_override } else { 14 },
                if has_text_color { text_color_override } else { 0xFF00_FF00 },
            ),
            ViewKind::EditText => {
                let hint_id = obj.get_field(FIELD_VIEW_HINT_OBJ);
                let hint = if hint_id != 0 {
                    self.get_string_payload(hint_id).unwrap_or_default()
                } else {
                    String::new()
                };
                let mut v = crate::view::View::new(
                    effective_id,
                    crate::view::ViewType::EditText {
                        hint,
                        text: text.clone(),
                    },
                );
                v.is_clickable = true;
                v
            }
            ViewKind::CheckBox => crate::view::View::check_box(
                effective_id,
                text,
                obj.get_field(FIELD_VIEW_CHECKED) != 0,
                if text_size_override != 0 { text_size_override } else { 14 },
                if has_text_color { text_color_override } else { 0xFFFF_FFFF },
            ),
            ViewKind::Switch => crate::view::View::switch(
                effective_id,
                text,
                obj.get_field(FIELD_VIEW_CHECKED) != 0,
                if text_size_override != 0 { text_size_override } else { 14 },
                if has_text_color { text_color_override } else { 0xFFFF_FFFF },
            ),
            ViewKind::ProgressBar => {
                let max_val = match obj.get_field(FIELD_VIEW_MAX) {
                    0 => 100,
                    m => m,
                };
                crate::view::View::progress_bar(
                    effective_id,
                    obj.get_field(FIELD_VIEW_PROGRESS).min(max_val),
                    max_val,
                )
            }
            ViewKind::SeekBar => {
                let max_val = match obj.get_field(FIELD_VIEW_MAX) {
                    0 => 100,
                    m => m,
                };
                crate::view::View::seek_bar(
                    effective_id,
                    obj.get_field(FIELD_VIEW_PROGRESS).min(max_val),
                    max_val,
                )
            }
            ViewKind::ImageView => crate::view::View::new(
                effective_id,
                crate::view::ViewType::ImageView {
                    image_res_id: obj.get_field(FIELD_VIEW_IMAGE_RES),
                    tint_color: None,
                },
            ),
            ViewKind::View => crate::view::View::new(effective_id, crate::view::ViewType::Plain),
            ViewKind::LinearLayoutVertical => crate::view::View::linear_layout(effective_id, true),
            ViewKind::LinearLayoutHorizontal => crate::view::View::linear_layout(effective_id, false),
            ViewKind::FrameLayout => crate::view::View::new(
                effective_id,
                crate::view::ViewType::ViewGroup {
                    kind: crate::view::ViewGroupKind::FrameLayout,
                    children: Vec::new(),
                },
            ),
            ViewKind::RelativeLayout => crate::view::View::new(
                effective_id,
                crate::view::ViewType::ViewGroup {
                    kind: crate::view::ViewGroupKind::RelativeLayout,
                    children: Vec::new(),
                },
            ),
            ViewKind::ScrollView => crate::view::View::new(
                effective_id,
                crate::view::ViewType::ViewGroup {
                    kind: crate::view::ViewGroupKind::ScrollView,
                    children: Vec::new(),
                },
            ),
            ViewKind::ListView => crate::view::View::list_view(effective_id),
        };
        view.visibility = match obj.get_field(FIELD_VIEW_VISIBILITY) {
            4 => crate::view::ViewVisibility::Invisible,
            8 => crate::view::ViewVisibility::Gone,
            _ => crate::view::ViewVisibility::Visible,
        };
        if obj.get_field(FIELD_VIEW_HAS_BG_COLOR) != 0 {
            view.background_color = Some(obj.get_field(FIELD_VIEW_BG_COLOR));
        }
        if obj.get_field(FIELD_VIEW_HAS_PADDING) != 0 {
            view.padding = crate::view::EdgeOffsets {
                left: obj.get_field(FIELD_VIEW_PADDING_L),
                top: obj.get_field(FIELD_VIEW_PADDING_T),
                right: obj.get_field(FIELD_VIEW_PADDING_R),
                bottom: obj.get_field(FIELD_VIEW_PADDING_B),
            };
        }
        // Carry the application click callback (set via setOnClickListener) onto
        // the render node so a touch can execute the real DEX method.
        let click_dex = obj.get_field(FIELD_ON_CLICK_DEX);
        let click_handle = obj.get_field(FIELD_ON_CLICK_METHOD);
        if click_handle != 0 || click_dex != 0 {
            view.on_click_callback = Some((click_dex << 16) | (click_handle & 0xFFFF));
            view.is_clickable = true;
        }
        if obj.get_field(FIELD_ON_CHECKED_CHANGE_SET) != 0 {
            let checked_dex = obj.get_field(FIELD_ON_CHECKED_CHANGE_DEX);
            let checked_handle = obj.get_field(FIELD_ON_CHECKED_CHANGE_METHOD);
            view.on_checked_change_callback = Some((checked_dex << 16) | (checked_handle & 0xFFFF));
            view.is_clickable = true;
        }
        if obj.get_field(FIELD_ON_SEEK_CHANGE_SET) != 0 {
            let seek_dex = obj.get_field(FIELD_ON_SEEK_CHANGE_DEX);
            let seek_handle = obj.get_field(FIELD_ON_SEEK_CHANGE_METHOD);
            view.on_seek_change_callback = Some((seek_dex << 16) | (seek_handle & 0xFFFF));
            view.is_clickable = true;
        }
        if obj.get_field(FIELD_ON_ITEM_CLICK_SET) != 0 {
            let item_dex = obj.get_field(FIELD_ON_ITEM_CLICK_DEX);
            let item_handle = obj.get_field(FIELD_ON_ITEM_CLICK_METHOD);
            view.on_item_click_callback = Some((item_dex << 16) | (item_handle & 0xFFFF));
            view.is_clickable = true;
        }
        if obj.get_field(FIELD_VIEW_CLICKABLE_OVERRIDE) != 0 {
            view.is_clickable = obj.get_field(FIELD_VIEW_CLICKABLE) != 0;
        }
        for &child_id in children {
            if let Some(child) = self.build_view_inner(child_id, depth + 1, visited) {
                view.add_child(child);
            }
        }
        Some(view)
    }

    /// Object id of the Activity content-view root, if `setContentView` was
    /// driven through the VM view model.
    pub fn content_view_id(&self) -> Option<u32> {
        self.content_view_id
    }

    fn sync_list_view_children(&mut self, list_view_id: u32, adapter_id: u32) -> Result<(), DalvikVmError> {
        let items = match &self.get_object(adapter_id)?.payload {
            ObjectPayload::ArrayAdapter { items, .. } => items.clone(),
            _ => return Ok(()),
        };
        let mut child_ids = Vec::with_capacity(items.len().min(256));
        for item_text in items.into_iter().take(256) {
            let tv_id = self.allocate_object("Landroid/widget/TextView;")?;
            if let Ok(tv_obj) = self.get_object_mut(tv_id) {
                tv_obj.payload = ObjectPayload::View {
                    kind: ViewKind::TextView,
                    text: item_text,
                    children: Vec::new(),
                };
            }
            child_ids.push(tv_id);
        }
        if let Ok(lv_obj) = self.get_object_mut(list_view_id) {
            if let ObjectPayload::View { children, .. } = &mut lv_obj.payload {
                *children = child_ids;
            }
        }
        Ok(())
    }

    fn resolve_on_click_method(&self, dex: &DexPackage, desc: &str) -> (u32, u32) {
        self.resolve_listener_method_opt(dex, desc, "onClick").unwrap_or((0, 0))
    }

    fn resolve_listener_method_opt(&self, dex: &DexPackage, desc: &str, method_name: &str) -> Option<(u32, u32)> {
        if let Some(m) = dex
            .methods
            .iter()
            .find(|m| m.class_name == desc && m.method_name == method_name)
        {
            let idx = self
                .secondary_dexes
                .iter()
                .position(|sec| sec.raw == dex.raw)
                .map(|i| (i + 1) as u32)
                .unwrap_or(0);
            return Some((idx, m.method_index as u32));
        }
        if let Some(ref primary) = self.primary_dex {
            if let Some(m) = primary
                .methods
                .iter()
                .find(|m| m.class_name == desc && m.method_name == method_name)
            {
                return Some((0, m.method_index as u32));
            }
        }
        for (i, sec) in self.secondary_dexes.iter().enumerate() {
            if let Some(m) = sec
                .methods
                .iter()
                .find(|m| m.class_name == desc && m.method_name == method_name)
            {
                return Some(((i + 1) as u32, m.method_index as u32));
            }
        }
        None
    }

    fn invoke_listener_callback(
        &mut self,
        dex: &DexPackage,
        dex_idx: u32,
        handle: u32,
    ) -> Result<(), DalvikVmError> {
        let target = if dex_idx > 0 {
            self.secondary_dexes.get((dex_idx - 1) as usize).cloned()
        } else {
            self.primary_dex.clone()
        };
        let saved_regs = self.registers.clone();
        let saved_str_regs = self.string_registers.clone();
        let res = if let Some(target_dex) = target {
            if let Some(m) = target_dex.methods.iter().find(|m| m.method_index as u32 == handle) {
                let cls = m.class_name.clone();
                let mname = m.method_name.clone();
                self.invoke_method(&target_dex, &cls, &mname).map(|_| ())
            } else {
                Ok(())
            }
        } else if let Some(m) = dex.methods.iter().find(|m| m.method_index as u32 == handle) {
            let cls = m.class_name.clone();
            let mname = m.method_name.clone();
            self.invoke_method(dex, &cls, &mname).map(|_| ())
        } else {
            Ok(())
        };
        self.registers = saved_regs;
        self.string_registers = saved_str_regs;
        res
    }

    fn dispatch_resources_method(
        &mut self,
        method_name: &str,
        arg_values: &[u32],
    ) -> Result<u32, DalvikVmError> {
        match method_name {
            "<init>" => {
                self.last_return_value = 0;
                self.last_return_string = None;
                Ok(0)
            }
            "getString" | "getText" => {
                let res_id = arg_values.get(1).copied().ok_or(DalvikVmError::InvalidBytecode)?;
                if let Some(s) = self.resolve_resource_string(res_id) {
                    let id = self.allocate_string(&s)?;
                    self.last_return_value = id;
                    self.last_return_string = Some(s);
                    Ok(id)
                } else {
                    Err(self.throw_exception(
                        "Landroid/content/res/Resources$NotFoundException;",
                        Some("String resource ID not found"),
                    ))
                }
            }
            "getColor" => {
                let res_id = arg_values.get(1).copied().ok_or(DalvikVmError::InvalidBytecode)?;
                match self.resolve_resource_value(res_id) {
                    Some(ResourceValue::Color(c)) => {
                        let color = *c;
                        self.last_return_value = color;
                        self.last_return_string = None;
                        Ok(color)
                    }
                    _ => Err(self.throw_exception(
                        "Landroid/content/res/Resources$NotFoundException;",
                        Some("Color resource ID not found"),
                    )),
                }
            }
            "getConfiguration" => {
                let id = self
                    .objects
                    .iter()
                    .find(|o| o.class_descriptor == "Landroid/content/res/Configuration;")
                    .map(|o| o.id)
                    .unwrap_or(0);
                let cfg_id = if id != 0 {
                    id
                } else {
                    self.allocate_object("Landroid/content/res/Configuration;")?
                };
                self.last_return_value = cfg_id;
                self.last_return_string = None;
                Ok(cfg_id)
            }
            "getDisplayMetrics" => {
                let id = self
                    .objects
                    .iter()
                    .find(|o| o.class_descriptor == "Landroid/util/DisplayMetrics;")
                    .map(|o| o.id)
                    .unwrap_or(0);
                let dm_id = if id != 0 {
                    id
                } else {
                    let obj_id = self.allocate_object("Landroid/util/DisplayMetrics;")?;
                    if let Ok(obj) = self.get_object_mut(obj_id) {
                        obj.set_field(1, 1080); // widthPixels
                        obj.set_field(2, 2400); // heightPixels
                        obj.set_field(3, 2.0f32.to_bits()); // density
                        obj.set_field(4, 320); // densityDpi
                    }
                    obj_id
                };
                self.last_return_value = dm_id;
                self.last_return_string = None;
                Ok(dm_id)
            }
            "getDimension" => {
                let res_id = arg_values.get(1).copied().unwrap_or(0);
                let val = match self.resolve_resource_value(res_id) {
                    Some(ResourceValue::Dimension(d)) => (*d as f32).to_bits(),
                    Some(ResourceValue::Integer(i)) => (*i as f32).to_bits(),
                    _ => 0.0f32.to_bits(),
                };
                self.last_return_value = val;
                self.last_return_string = None;
                Ok(val)
            }
            "getDimensionPixelSize" | "getDimensionPixelOffset" => {
                let res_id = arg_values.get(1).copied().unwrap_or(0);
                let val = match self.resolve_resource_value(res_id) {
                    Some(ResourceValue::Dimension(d)) => *d,
                    Some(ResourceValue::Integer(i)) => *i as u32,
                    _ => 0,
                };
                self.last_return_value = val;
                self.last_return_string = None;
                Ok(val)
            }
            "getDrawable" => {
                let d_id = self.allocate_object("Landroid/graphics/drawable/Drawable;")?;
                self.last_return_value = d_id;
                self.last_return_string = None;
                Ok(d_id)
            }
            "getResourceName" | "getResourceEntryName" => {
                let res_id = arg_values.get(1).copied().unwrap_or(0);
                let pkg = if self.package_name.is_empty() { "android" } else { &self.package_name };
                let name = alloc::format!("{}:res/0x{:08x}", pkg, res_id);
                let sid = self.allocate_string(&name)?;
                self.last_return_value = sid;
                self.last_return_string = Some(name);
                Ok(sid)
            }
            "getValue" => {
                self.last_return_value = 0;
                self.last_return_string = None;
                Ok(0)
            }
            "getInteger" => {
                let res_id = arg_values.get(1).copied().ok_or(DalvikVmError::InvalidBytecode)?;
                match self.resolve_resource_value(res_id) {
                    Some(ResourceValue::Integer(v)) => {
                        let val = *v as u32;
                        self.last_return_value = val;
                        self.last_return_string = None;
                        Ok(val)
                    }
                    _ => Err(self.throw_exception(
                        "Landroid/content/res/Resources$NotFoundException;",
                        Some("Integer resource ID not found"),
                    )),
                }
            }
            "getBoolean" => {
                let res_id = arg_values.get(1).copied().ok_or(DalvikVmError::InvalidBytecode)?;
                match self.resolve_resource_value(res_id) {
                    Some(ResourceValue::Boolean(b)) => {
                        let val = if *b { 1 } else { 0 };
                        self.last_return_value = val;
                        self.last_return_string = None;
                        Ok(val)
                    }
                    _ => Err(self.throw_exception(
                        "Landroid/content/res/Resources$NotFoundException;",
                        Some("Boolean resource ID not found"),
                    )),
                }
            }
            _ => Err(DalvikVmError::UnsupportedFrameworkApi),
        }
    }

    fn extract_host_intent(&self, intent_id: u32) -> Result<HostIntent, DalvikVmError> {
        let obj = self.get_object(intent_id).map_err(|_| DalvikVmError::NullPointerDereference)?;
        match &obj.payload {
            ObjectPayload::Intent {
                action,
                data_uri,
                package_name,
                component,
                ..
            } => Ok(HostIntent {
                action: action.clone(),
                data_uri: data_uri.clone(),
                package_name: package_name.clone(),
                component: component.clone(),
            }),
            _ => Err(DalvikVmError::InvalidBytecode),
        }
    }

    fn extract_uri_string(&self, dex: &DexPackage, arg_reg: Option<usize>, arg_val: u32) -> Option<String> {
        if let Ok(obj) = self.get_object(arg_val) {
            if let ObjectPayload::Uri { uri_string } = &obj.payload {
                return Some(uri_string.clone());
            }
        }
        let shadow = arg_reg.and_then(|r| self.string_registers.get(r).and_then(|s| s.as_deref()));
        self.resolve_string_arg(dex, arg_val, shadow)
    }

    fn parse_uri_authority(uri: &str) -> String {
        let without_scheme = uri.strip_prefix("content://").unwrap_or(uri);
        let auth = without_scheme.split('/').next().unwrap_or("");
        String::from(auth)
    }

    fn map_host_component_error(
        &mut self,
        err: HostComponentError,
        not_found_returns_zero: bool,
    ) -> Result<u32, DalvikVmError> {
        match err {
            HostComponentError::PermissionDenied | HostComponentError::ComponentNotExported => {
                Err(self.throw_exception(
                    "Ljava/lang/SecurityException;",
                    Some("Component access denied"),
                ))
            }
            HostComponentError::ComponentNotDeclared
            | HostComponentError::ComponentDisabled
            | HostComponentError::AppNotFound => {
                if not_found_returns_zero {
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                } else {
                    Err(self.throw_exception(
                        "Ljava/lang/SecurityException;",
                        Some("Target component unavailable"),
                    ))
                }
            }
            HostComponentError::ExecutionFailed => Err(self.throw_exception(
                "Ljava/lang/RuntimeException;",
                Some("Component execution failed"),
            )),
        }
    }

    fn dispatch_context_method<'h>(
        &mut self,
        dex: &DexPackage,
        method_name: &str,
        arg_registers: &[usize],
        arg_values: &[u32],
        host: Option<&mut (dyn ComponentHost + 'h)>,
    ) -> Result<u32, DalvikVmError> {
        match method_name {
            "openOrCreateDatabase" => {
                let name = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                let (db_id, _) = self.sqlite_open_or_create_db(&name)?;
                self.last_return_value = db_id;
                self.last_return_string = None;
                Ok(db_id)
            }
            "getSystemService" => {
                let svc = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                let cls = match svc.as_str() {
                    "notification" => Some("Landroid/app/NotificationManager;"),
                    "layout_inflater" => Some("Landroid/view/LayoutInflater;"),
                    "uimode" => Some("Landroid/app/UiModeManager;"),
                    "appops" => Some("Landroid/app/AppOpsManager;"),
                    "user" => Some("Landroid/os/UserManager;"),
                    "window" => Some("Landroid/view/WindowManager;"),
                    _ => None,
                };
                if let Some(desc) = cls {
                    let id = self.allocate_object(desc)?;
                    self.last_return_value = id;
                    self.last_return_string = None;
                    Ok(id)
                } else {
                    Err(DalvikVmError::UnsupportedFrameworkApi)
                }
            }
            "<init>" | "setTheme" => {
                self.last_return_value = 0;
                self.last_return_string = None;
                Ok(0)
            }
            "getBaseContext" | "getApplicationContext" => {
                let receiver = arg_values.first().copied().unwrap_or(0);
                let id = if receiver != 0 {
                    receiver
                } else {
                    self.allocate_object("Landroid/content/Context;")?
                };
                self.last_return_value = id;
                self.last_return_string = None;
                Ok(id)
            }
            "getMainLooper" => {
                let existing = self.objects.iter().find(|o| o.class_descriptor == "Landroid/os/Looper;").map(|o| o.id);
                let looper_id = match existing {
                    Some(id) => id,
                    None => self.allocate_object("Landroid/os/Looper;")?,
                };
                self.last_return_value = looper_id;
                self.last_return_string = None;
                Ok(looper_id)
            }
            "getOpPackageName" => {
                let pkg = if self.package_name.is_empty() {
                    String::from("org.interos.acr")
                } else {
                    self.package_name.clone()
                };
                let id = self.allocate_string(&pkg)?;
                self.last_return_value = id;
                self.last_return_string = Some(pkg);
                Ok(id)
            }
            "getDatabasePath" => {
                let db_name = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                let base = if self.private_data_dir.is_empty() {
                    "/data/data/databases"
                } else {
                    &self.private_data_dir
                };
                let path = alloc::format!("{}/databases/{}", base, db_name);
                let f_id = self.allocate_object("Ljava/io/File;")?;
                if let Ok(obj) = self.get_object_mut(f_id) {
                    obj.payload = ObjectPayload::File { path };
                }
                self.last_return_value = f_id;
                self.last_return_string = None;
                Ok(f_id)
            }
            "getColor" | "getDrawable" => self.dispatch_resources_method(method_name, arg_values),
            "getTheme" => {
                let existing = self.objects.iter().find(|o| o.class_descriptor == "Landroid/content/res/Resources$Theme;").map(|o| o.id);
                let tid = match existing {
                    Some(id) => id,
                    None => self.allocate_object("Landroid/content/res/Resources$Theme;")?,
                };
                self.last_return_value = tid;
                self.last_return_string = None;
                Ok(tid)
            }
            "obtainStyledAttributes" => {
                let ta_id = self.allocate_object("Landroid/content/res/TypedArray;")?;
                self.last_return_value = ta_id;
                self.last_return_string = None;
                Ok(ta_id)
            }
            "checkPermission" | "checkSelfPermission" => {
                let perm = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                let granted = if self.granted_permissions.contains(&perm) { 0u32 } else { (-1i32) as u32 };
                self.last_return_value = granted;
                self.last_return_string = None;
                Ok(granted)
            }
            "getPackageManager" => {
                let existing = self.objects.iter().find(|o| o.class_descriptor == "Landroid/content/pm/PackageManager;").map(|o| o.id);
                let pm_id = match existing {
                    Some(id) => id,
                    None => self.allocate_object("Landroid/content/pm/PackageManager;")?,
                };
                self.last_return_value = pm_id;
                self.last_return_string = None;
                Ok(pm_id)
            }
            "getIntent" => {
                let receiver = arg_values.first().copied().unwrap_or(0);
                let stored = if receiver != 0 {
                    self.get_object(receiver).ok().map(|o| o.get_field(0xFFE0)).unwrap_or(0)
                } else {
                    0
                };
                let intent_id = if stored != 0 {
                    stored
                } else {
                    let iid = self.allocate_object("Landroid/content/Intent;")?;
                    let pkg_opt = if self.package_name.is_empty() {
                        None
                    } else {
                        Some(self.package_name.clone())
                    };
                    if let Ok(obj) = self.get_object_mut(iid) {
                        obj.payload = ObjectPayload::Intent {
                            action: Some(String::from("android.intent.action.MAIN")),
                            categories: alloc::vec![String::from("android.intent.category.LAUNCHER")],
                            data_uri: None,
                            extras: BTreeMap::new(),
                            package_name: pkg_opt,
                            component: None,
                        };
                    }
                    if receiver != 0 {
                        if let Ok(act_obj) = self.get_object_mut(receiver) {
                            act_obj.set_field(0xFFE0, iid);
                        }
                    }
                    iid
                };
                self.last_return_value = intent_id;
                self.last_return_string = None;
                Ok(intent_id)
            }
            "setIntent" => {
                let receiver = arg_values.first().copied().unwrap_or(0);
                let intent_id = arg_values.get(1).copied().unwrap_or(0);
                if receiver != 0 {
                    if let Ok(act_obj) = self.get_object_mut(receiver) {
                        act_obj.set_field(0xFFE0, intent_id);
                    }
                }
                self.last_return_value = 0;
                self.last_return_string = None;
                Ok(0)
            }
            "getWindow" => {
                let existing = self.objects.iter().find(|o| o.class_descriptor == "Landroid/view/Window;").map(|o| o.id);
                let wid = match existing {
                    Some(id) => id,
                    None => self.allocate_object("Landroid/view/Window;")?,
                };
                self.last_return_value = wid;
                self.last_return_string = None;
                Ok(wid)
            }
            "getLayoutInflater" => {
                let li_id = self.allocate_object("Landroid/view/LayoutInflater;")?;
                self.last_return_value = li_id;
                self.last_return_string = None;
                Ok(li_id)
            }
            "getOnBackInvokedDispatcher" => {
                let d_id = self.allocate_object("Landroid/window/OnBackInvokedDispatcher;")?;
                self.last_return_value = d_id;
                self.last_return_string = None;
                Ok(d_id)
            }
            "getFragmentManager" => {
                let fm_id = self.allocate_object("Landroid/app/FragmentManager;")?;
                self.last_return_value = fm_id;
                self.last_return_string = None;
                Ok(fm_id)
            }
            "isChangingConfigurations" | "isChild" => {
                self.last_return_value = 0;
                self.last_return_string = None;
                Ok(0)
            }
            "isDestroyed" => {
                let d = u32::from(
                    self.activity_lifecycle.current_state()
                        == super::framework::ActivityLifecycleState::Destroyed,
                );
                self.last_return_value = d;
                self.last_return_string = None;
                Ok(d)
            }
            "invalidateOptionsMenu" | "recreate" | "registerActivityLifecycleCallbacks" => {
                self.last_return_value = 0;
                self.last_return_string = None;
                Ok(0)
            }
            "getSharedPreferences" => {
                let name_shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                    self.string_registers[arg_registers[1]].as_deref()
                } else {
                    None
                };
                let name = if arg_values.len() > 1 {
                    self.resolve_string_arg(dex, arg_values[1], name_shadow).unwrap_or_else(|| String::from("default"))
                } else {
                    String::from("default")
                };
                let existing = self.objects.iter().find(|o| {
                    if let ObjectPayload::SharedPreferences { name: n, .. } = &o.payload {
                        n == &name
                    } else {
                        false
                    }
                }).map(|o| o.id);

                let sp_id = match existing {
                    Some(id) => id,
                    None => {
                        let loaded_values = self.load_shared_prefs_from_vfs(&name);
                        let id = self.allocate_object("Landroid/content/SharedPreferences;")?;
                        if let Ok(obj) = self.get_object_mut(id) {
                            obj.payload = ObjectPayload::SharedPreferences {
                                name,
                                values: loaded_values,
                            };
                        }
                        id
                    }
                };
                self.last_return_value = sp_id;
                self.last_return_string = None;
                Ok(sp_id)
            }
            "getFilesDir" => {
                let path = if self.private_data_dir.is_empty() {
                    String::from("/data/data/files")
                } else {
                    self.private_data_dir.clone()
                };
                let f_id = self.allocate_object("Ljava/io/File;")?;
                if let Ok(obj) = self.get_object_mut(f_id) {
                    obj.payload = ObjectPayload::File { path };
                }
                self.last_return_value = f_id;
                self.last_return_string = None;
                Ok(f_id)
            }
            "getCacheDir" => {
                let path = if self.private_data_dir.is_empty() {
                    String::from("/data/data/cache")
                } else {
                    alloc::format!("{}/cache", self.private_data_dir)
                };
                let f_id = self.allocate_object("Ljava/io/File;")?;
                if let Ok(obj) = self.get_object_mut(f_id) {
                    obj.payload = ObjectPayload::File { path };
                }
                self.last_return_value = f_id;
                self.last_return_string = None;
                Ok(f_id)
            }
            "getPackageName" => {
                let pkg = if self.package_name.is_empty() {
                    String::from("org.interos.acr")
                } else {
                    self.package_name.clone()
                };
                let id = self.allocate_string(&pkg)?;
                self.last_return_value = id;
                self.last_return_string = Some(pkg);
                Ok(id)
            }
            "getResources" => {
                let existing = self
                    .objects
                    .iter()
                    .find(|o| o.class_descriptor == "Landroid/content/res/Resources;")
                    .map(|o| o.id);
                let res_id = match existing {
                    Some(id) => id,
                    None => self.allocate_object("Landroid/content/res/Resources;")?,
                };
                self.last_return_value = res_id;
                self.last_return_string = None;
                Ok(res_id)
            }
            "getString" | "getText" => self.dispatch_resources_method(method_name, arg_values),
            "getContentResolver" => {
                let existing = self
                    .objects
                    .iter()
                    .find(|o| o.class_descriptor == "Landroid/content/ContentResolver;")
                    .map(|o| o.id);
                let cr_id = match existing {
                    Some(id) => id,
                    None => self.allocate_object("Landroid/content/ContentResolver;")?,
                };
                self.last_return_value = cr_id;
                self.last_return_string = None;
                Ok(cr_id)
            }
            "startService" => {
                let Some(host) = host else {
                    return Err(DalvikVmError::UnsupportedFrameworkApi);
                };
                let intent_id = arg_values.get(1).copied().unwrap_or(0);
                if intent_id == 0 {
                    return Err(self.throw_npe(Some("Null Intent in Context.startService")));
                }
                let intent = self.extract_host_intent(intent_id)?;
                let caller_pid = self.pid;
                match host.host_start_service(self, caller_pid, &intent) {
                    Ok(class_name) => {
                        let pkg = intent
                            .package_name
                            .unwrap_or_else(|| self.package_name.clone());
                        let cn_id = self.allocate_object("Landroid/content/ComponentName;")?;
                        if let Ok(obj) = self.get_object_mut(cn_id) {
                            obj.payload = ObjectPayload::ComponentName {
                                package_name: pkg,
                                class_name,
                            };
                        }
                        self.last_return_value = cn_id;
                        self.last_return_string = None;
                        Ok(cn_id)
                    }
                    Err(e) => self.map_host_component_error(e, true),
                }
            }
            "bindService" => {
                let Some(host) = host else {
                    return Err(DalvikVmError::UnsupportedFrameworkApi);
                };
                let intent_id = arg_values.get(1).copied().unwrap_or(0);
                if intent_id == 0 {
                    return Err(self.throw_npe(Some("Null Intent in Context.bindService")));
                }
                let conn_id = arg_values.get(2).copied().unwrap_or(0);
                let intent = self.extract_host_intent(intent_id)?;
                let caller_pid = self.pid;
                match host.host_bind_service(self, caller_pid, &intent) {
                    Ok(Some((pkg, cls))) => {
                        if conn_id != 0 {
                            let pkg_str_id = self.allocate_string(&pkg)?;
                            let cls_str_id = self.allocate_string(&cls)?;
                            let conn_desc = self.get_object(conn_id).ok().map(|o| o.class_descriptor.clone());
                            if let Ok(conn_obj) = self.get_object_mut(conn_id) {
                                conn_obj.set_field(FIELD_SVC_CONN_PKG_OBJ, pkg_str_id);
                                conn_obj.set_field(FIELD_SVC_CONN_CLS_OBJ, cls_str_id);
                            }
                            if let Some(desc) = conn_desc {
                                if let Some((dex_idx, handle)) = self.resolve_listener_method_opt(dex, &desc, "onServiceConnected") {
                                    self.invoke_listener_callback(dex, dex_idx, handle)?;
                                }
                            }
                        }
                        self.last_return_value = 1;
                        self.last_return_string = None;
                        Ok(1)
                    }
                    Ok(None) => {
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    Err(e) => self.map_host_component_error(e, true),
                }
            }
            "unbindService" => {
                let Some(host) = host else {
                    return Err(DalvikVmError::UnsupportedFrameworkApi);
                };
                let conn_id = arg_values.get(1).copied().unwrap_or(0);
                if conn_id == 0 {
                    return Err(self.throw_npe(Some("Null ServiceConnection in Context.unbindService")));
                }
                let (pkg, cls, conn_desc) = {
                    let obj = self.get_object(conn_id)?;
                    let pkg_id = obj.get_field(FIELD_SVC_CONN_PKG_OBJ);
                    let cls_id = obj.get_field(FIELD_SVC_CONN_CLS_OBJ);
                    (
                        self.get_string_payload(pkg_id),
                        self.get_string_payload(cls_id).unwrap_or_default(),
                        obj.class_descriptor.clone(),
                    )
                };
                if cls.is_empty() {
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    return Ok(0);
                }
                let caller_pid = self.pid;
                match host.host_unbind_service(self, caller_pid, pkg.as_deref(), &cls) {
                    Ok(unbound) => {
                        if let Ok(obj) = self.get_object_mut(conn_id) {
                            obj.set_field(FIELD_SVC_CONN_PKG_OBJ, 0);
                            obj.set_field(FIELD_SVC_CONN_CLS_OBJ, 0);
                        }
                        if unbound {
                            if let Some((dex_idx, handle)) = self.resolve_listener_method_opt(dex, &conn_desc, "onServiceDisconnected") {
                                self.invoke_listener_callback(dex, dex_idx, handle)?;
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    Err(e) => self.map_host_component_error(e, true),
                }
            }
            "stopService" => {
                let Some(host) = host else {
                    return Err(DalvikVmError::UnsupportedFrameworkApi);
                };
                let intent_id = arg_values.get(1).copied().unwrap_or(0);
                if intent_id == 0 {
                    return Err(self.throw_npe(Some("Null Intent in Context.stopService")));
                }
                let intent = self.extract_host_intent(intent_id)?;
                let caller_pid = self.pid;
                match host.host_stop_service(self, caller_pid, &intent) {
                    Ok(stopped) => {
                        let val = if stopped { 1 } else { 0 };
                        self.last_return_value = val;
                        self.last_return_string = None;
                        Ok(val)
                    }
                    Err(e) => self.map_host_component_error(e, true),
                }
            }
            "startActivity" => {
                let Some(host) = host else {
                    return Err(DalvikVmError::UnsupportedFrameworkApi);
                };
                let intent_id = arg_values.get(1).copied().unwrap_or(0);
                if intent_id == 0 {
                    return Err(self.throw_npe(Some("Null Intent in Context.startActivity")));
                }
                let intent = self.extract_host_intent(intent_id)?;
                let caller_pid = self.pid;
                match host.host_start_activity(self, caller_pid, &intent, None) {
                    Ok(_) => {
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    Err(e) => self.map_host_component_error(e, false),
                }
            }
            "startActivityForResult" => {
                let Some(host) = host else {
                    return Err(DalvikVmError::UnsupportedFrameworkApi);
                };
                let caller_act_id = arg_values.first().copied().unwrap_or(0);
                let intent_id = arg_values.get(1).copied().unwrap_or(0);
                if intent_id == 0 {
                    return Err(self.throw_npe(Some("Null Intent in Activity.startActivityForResult")));
                }
                let request_code = arg_values.get(2).copied().unwrap_or(0) as i32;
                let intent = self.extract_host_intent(intent_id)?;
                let caller_pid = self.pid;
                match host.host_start_activity(self, caller_pid, &intent, Some(request_code)) {
                    Ok(Some(res)) => {
                        let data_intent_id = if res.data_action.is_some()
                            || res.data_uri.is_some()
                            || res.data_package.is_some()
                            || res.data_component.is_some()
                        {
                            self.allocate_intent_object(
                                res.data_action.as_deref(),
                                res.data_uri.as_deref(),
                                res.data_package.as_deref(),
                                res.data_component.as_deref(),
                            )?
                        } else {
                            0
                        };
                        if caller_act_id != 0 {
                            if let Ok(desc) = self.get_object(caller_act_id).map(|o| o.class_descriptor.clone()) {
                                if let Some((dex_idx, handle)) = self.resolve_listener_method_opt(dex, &desc, "onActivityResult") {
                                    let target = if dex_idx > 0 {
                                        self.secondary_dexes.get((dex_idx - 1) as usize).cloned()
                                    } else {
                                        self.primary_dex.clone()
                                    };
                                    let args = [caller_act_id, request_code as u32, res.result_code as u32, data_intent_id];
                                    if let Some(target_dex) = target {
                                        if let Some(m) = target_dex.methods.iter().find(|m| m.method_index as u32 == handle) {
                                            let cls = m.class_name.clone();
                                            let mname = m.method_name.clone();
                                            self.invoke_method_with_args(&target_dex, &cls, &mname, &args)?;
                                        }
                                    } else if let Some(m) = dex.methods.iter().find(|m| m.method_index as u32 == handle) {
                                        let cls = m.class_name.clone();
                                        let mname = m.method_name.clone();
                                        self.invoke_method_with_args(dex, &cls, &mname, &args)?;
                                    }
                                }
                            }
                        }
                        self.last_return_value = res.result_code as u32;
                        self.last_return_string = None;
                        Ok(res.result_code as u32)
                    }
                    Ok(None) => {
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    Err(e) => self.map_host_component_error(e, false),
                }
            }
            "setResult" => {
                let result_code = arg_values.get(1).copied().unwrap_or(0) as i32;
                let data_id = arg_values.get(2).copied().unwrap_or(0);
                let data_intent = if data_id != 0 {
                    Some(self.extract_host_intent(data_id)?)
                } else {
                    None
                };
                self.activity_result_code = result_code;
                self.activity_result_data = data_intent;
                self.last_return_value = 0;
                self.last_return_string = None;
                Ok(0)
            }
            "sendBroadcast" => {
                let Some(host) = host else {
                    return Err(DalvikVmError::UnsupportedFrameworkApi);
                };
                let intent_id = arg_values.get(1).copied().unwrap_or(0);
                if intent_id == 0 {
                    return Err(self.throw_npe(Some("Null Intent in Context.sendBroadcast")));
                }
                let intent = self.extract_host_intent(intent_id)?;
                let caller_pid = self.pid;
                match host.host_send_broadcast(self, caller_pid, &intent) {
                    Ok(_) => {
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    Err(e) => self.map_host_component_error(e, true),
                }
            }
            _ => Err(DalvikVmError::UnsupportedFrameworkApi),
        }
    }

    fn dispatch_content_resolver_method<'h>(
        &mut self,
        dex: &DexPackage,
        method_name: &str,
        arg_registers: &[usize],
        arg_values: &[u32],
        host: Option<&mut (dyn ComponentHost + 'h)>,
    ) -> Result<u32, DalvikVmError> {
        match method_name {
            "query" => {
                let Some(host) = host else {
                    return Err(DalvikVmError::UnsupportedFrameworkApi);
                };
                let uri_val = arg_values.get(1).copied().unwrap_or(0);
                if uri_val == 0 {
                    return Err(self.throw_npe(Some("Null Uri in ContentResolver.query")));
                }
                let uri_str = self
                    .extract_uri_string(dex, arg_registers.get(1).copied(), uri_val)
                    .unwrap_or_default();
                let authority = Self::parse_uri_authority(&uri_str);
                let caller_pid = self.pid;
                match host.host_query_content_provider(self, caller_pid, &authority, &uri_str) {
                    Ok(cursor_data) => {
                        let c_id = self.allocate_object("Landroid/database/Cursor;")?;
                        if let Ok(obj) = self.get_object_mut(c_id) {
                            obj.payload = ObjectPayload::Cursor {
                                authority: cursor_data.authority,
                                class_name: cursor_data.class_name,
                                row_count: cursor_data.row_count,
                                position: -1,
                                return_value: cursor_data.return_value,
                                closed: false,
                                columns: cursor_data.columns,
                                rows: cursor_data.rows,
                            };
                        }
                        self.last_return_value = c_id;
                        self.last_return_string = None;
                        Ok(c_id)
                    }
                    Err(e) => self.map_host_component_error(e, true),
                }
            }
            "insert" => {
                let Some(host) = host else {
                    return Err(DalvikVmError::UnsupportedFrameworkApi);
                };
                let uri_val = arg_values.get(1).copied().unwrap_or(0);
                if uri_val == 0 {
                    return Err(self.throw_npe(Some("Null Uri in ContentResolver.insert")));
                }
                let uri_str = self
                    .extract_uri_string(dex, arg_registers.get(1).copied(), uri_val)
                    .unwrap_or_default();
                let authority = Self::parse_uri_authority(&uri_str);
                let caller_pid = self.pid;
                match host.host_mutate_content_provider(self, caller_pid, &authority, &uri_str, HostProviderOp::Insert) {
                    Ok(cursor_data) => {
                        let inserted_uri = alloc::format!("content://{}/{}", cursor_data.authority, cursor_data.return_value);
                        let u_id = self.allocate_object("Landroid/net/Uri;")?;
                        if let Ok(obj) = self.get_object_mut(u_id) {
                            obj.payload = ObjectPayload::Uri { uri_string: inserted_uri };
                        }
                        self.last_return_value = u_id;
                        self.last_return_string = None;
                        Ok(u_id)
                    }
                    Err(e) => self.map_host_component_error(e, true),
                }
            }
            "update" | "delete" => {
                let Some(host) = host else {
                    return Err(DalvikVmError::UnsupportedFrameworkApi);
                };
                let uri_val = arg_values.get(1).copied().unwrap_or(0);
                if uri_val == 0 {
                    return Err(self.throw_npe(Some("Null Uri in ContentResolver")));
                }
                let uri_str = self
                    .extract_uri_string(dex, arg_registers.get(1).copied(), uri_val)
                    .unwrap_or_default();
                let authority = Self::parse_uri_authority(&uri_str);
                let op = if method_name == "update" { HostProviderOp::Update } else { HostProviderOp::Delete };
                let caller_pid = self.pid;
                match host.host_mutate_content_provider(self, caller_pid, &authority, &uri_str, op) {
                    Ok(cursor_data) => {
                        let count = cursor_data.return_value;
                        self.last_return_value = count;
                        self.last_return_string = None;
                        Ok(count)
                    }
                    Err(e) => self.map_host_component_error(e, true),
                }
            }
            _ => Err(DalvikVmError::UnsupportedFrameworkApi),
        }
    }

    fn dispatch_cursor_method(
        &mut self,
        dex: &DexPackage,
        method_name: &str,
        arg_registers: &[usize],
        arg_values: &[u32],
    ) -> Result<u32, DalvikVmError> {
        let receiver = arg_values.first().copied().unwrap_or(0);
        if receiver == 0 {
            return Err(self.throw_npe(Some("Null receiver in Cursor")));
        }
        match method_name {
            "<init>" => {
                let col_arr_id = arg_values.get(1).copied().unwrap_or(0);
                let mut cols = Vec::new();
                if col_arr_id != 0 {
                    if let Ok(arr) = self.get_object(col_arr_id) {
                        if let Some(elems) = &arr.array_elements {
                            for &el in elems {
                                let name = self.get_string_payload(el).unwrap_or_default();
                                cols.push(name);
                            }
                        }
                    }
                }
                if let Ok(obj) = self.get_object_mut(receiver) {
                    if let ObjectPayload::Cursor { columns, rows, row_count, position, .. } = &mut obj.payload {
                        *columns = cols;
                        rows.clear();
                        *row_count = 0;
                        *position = -1;
                    }
                }
                self.last_return_value = 0;
                self.last_return_string = None;
                Ok(0)
            }
            "addRow" => {
                let row_arr_id = arg_values.get(1).copied().unwrap_or(0);
                let mut row_vals = Vec::new();
                if row_arr_id != 0 {
                    if let Ok(arr) = self.get_object(row_arr_id) {
                        if let Some(elems) = &arr.array_elements {
                            for &el in elems {
                                if el == 0 {
                                    row_vals.push(SqlValue::Null);
                                } else if let Some(s) = self.get_string_payload(el) {
                                    row_vals.push(SqlValue::Text(s));
                                } else {
                                    row_vals.push(SqlValue::Integer(el as i32 as i64));
                                }
                            }
                        }
                    }
                }
                if let Ok(obj) = self.get_object_mut(receiver) {
                    if let ObjectPayload::Cursor { rows, row_count, .. } = &mut obj.payload {
                        rows.push(row_vals);
                        *row_count = rows.len();
                    }
                }
                self.last_return_value = 0;
                self.last_return_string = None;
                Ok(0)
            }
            "getCount" => {
                let count = match &self.get_object(receiver)?.payload {
                    ObjectPayload::Cursor { row_count, .. } => *row_count as u32,
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                self.last_return_value = count;
                self.last_return_string = None;
                Ok(count)
            }
            "getPosition" => {
                let pos = match &self.get_object(receiver)?.payload {
                    ObjectPayload::Cursor { position, .. } => *position as i32 as u32,
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                self.last_return_value = pos;
                self.last_return_string = None;
                Ok(pos)
            }
            "moveToFirst" => {
                let moved = match &mut self.get_object_mut(receiver)?.payload {
                    ObjectPayload::Cursor { row_count, position, closed, .. } => {
                        if !*closed && *row_count > 0 {
                            *position = 0;
                            1
                        } else {
                            0
                        }
                    }
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                self.last_return_value = moved;
                self.last_return_string = None;
                Ok(moved)
            }
            "moveToNext" => {
                let moved = match &mut self.get_object_mut(receiver)?.payload {
                    ObjectPayload::Cursor { row_count, position, closed, .. } => {
                        if !*closed && (*position + 1) < (*row_count as isize) {
                            *position += 1;
                            1
                        } else {
                            0
                        }
                    }
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                self.last_return_value = moved;
                self.last_return_string = None;
                Ok(moved)
            }
            "getColumnCount" => {
                let count = match &self.get_object(receiver)?.payload {
                    ObjectPayload::Cursor { columns, .. } => columns.len() as u32,
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                self.last_return_value = count;
                self.last_return_string = None;
                Ok(count)
            }
            "getColumnIndex" | "getColumnIndexOrThrow" => {
                let col_name = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                let idx = match &self.get_object(receiver)?.payload {
                    ObjectPayload::Cursor { columns, .. } => columns
                        .iter()
                        .position(|c| c.eq_ignore_ascii_case(&col_name))
                        .map(|i| i as i32)
                        .unwrap_or(-1),
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                if idx < 0 && method_name == "getColumnIndexOrThrow" {
                    return Err(self.throw_exception("Ljava/lang/IllegalArgumentException;", Some("Column not found")));
                }
                let ret = idx as u32;
                self.last_return_value = ret;
                self.last_return_string = None;
                Ok(ret)
            }
            "getColumnName" => {
                let col = arg_values.get(1).copied().unwrap_or(0) as usize;
                let name = match &self.get_object(receiver)?.payload {
                    ObjectPayload::Cursor { columns, .. } => columns.get(col).cloned().unwrap_or_default(),
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                let id = self.allocate_string(&name)?;
                self.last_return_value = id;
                self.last_return_string = Some(name);
                Ok(id)
            }
            "isNull" => {
                let col = arg_values.get(1).copied().unwrap_or(0) as usize;
                let is_null = match &self.get_object(receiver)?.payload {
                    ObjectPayload::Cursor { rows, position, closed, .. } if !*closed && *position >= 0 => {
                        match rows.get(*position as usize).and_then(|r| r.get(col)) {
                            None | Some(SqlValue::Null) => 1,
                            Some(_) => 0,
                        }
                    }
                    ObjectPayload::Cursor { .. } => 1,
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                self.last_return_value = is_null;
                self.last_return_string = None;
                Ok(is_null)
            }
            "getInt" => {
                let col = arg_values.get(1).copied().unwrap_or(0) as usize;
                let val = match &self.get_object(receiver)?.payload {
                    ObjectPayload::Cursor { rows, position, return_value, closed, .. } if !*closed => {
                        if !rows.is_empty() && *position >= 0 {
                            rows.get(*position as usize)
                                .and_then(|r| r.get(col))
                                .map(|v| v.as_i64() as i32 as u32)
                                .unwrap_or(0)
                        } else {
                            *return_value
                        }
                    }
                    ObjectPayload::Cursor { .. } => 0,
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                self.last_return_value = val;
                self.last_return_string = None;
                Ok(val)
            }
            "getLong" => {
                let col = arg_values.get(1).copied().unwrap_or(0) as usize;
                let val = match &self.get_object(receiver)?.payload {
                    ObjectPayload::Cursor { rows, position, return_value, closed, .. } if !*closed => {
                        if !rows.is_empty() && *position >= 0 {
                            rows.get(*position as usize)
                                .and_then(|r| r.get(col))
                                .map(|v| v.as_i64())
                                .unwrap_or(0)
                        } else {
                            *return_value as i64
                        }
                    }
                    ObjectPayload::Cursor { .. } => 0,
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                self.last_return_value = (val as u64 & 0xFFFF_FFFF) as u32;
                self.last_return_wide_hi = ((val as u64 >> 32) & 0xFFFF_FFFF) as u32;
                self.last_return_string = None;
                Ok(self.last_return_value)
            }
            "getString" => {
                let col = arg_values.get(1).copied().unwrap_or(0) as usize;
                let s = match &self.get_object(receiver)?.payload {
                    ObjectPayload::Cursor { rows, position, authority, class_name, closed, .. } if !*closed => {
                        if !rows.is_empty() && *position >= 0 {
                            rows.get(*position as usize)
                                .and_then(|r| r.get(col))
                                .map(|v| v.as_str())
                                .unwrap_or_default()
                        } else if col == 0 {
                            authority.clone()
                        } else {
                            class_name.clone()
                        }
                    }
                    ObjectPayload::Cursor { .. } => String::new(),
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                let s_id = self.allocate_string(&s)?;
                self.last_return_value = s_id;
                self.last_return_string = Some(s);
                Ok(s_id)
            }
            "isClosed" => {
                let closed = match &self.get_object(receiver)?.payload {
                    ObjectPayload::Cursor { closed, .. } => if *closed { 1 } else { 0 },
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                self.last_return_value = closed;
                self.last_return_string = None;
                Ok(closed)
            }
            "close" => {
                if let ObjectPayload::Cursor { closed, .. } = &mut self.get_object_mut(receiver)?.payload {
                    *closed = true;
                }
                self.last_return_value = 0;
                self.last_return_string = None;
                Ok(0)
            }
            _ => Err(DalvikVmError::UnsupportedFrameworkApi),
        }
    }

    fn dispatch_component_name_method(
        &mut self,
        dex: &DexPackage,
        method_name: &str,
        arg_registers: &[usize],
        arg_values: &[u32],
    ) -> Result<u32, DalvikVmError> {
        let receiver = arg_values.first().copied().unwrap_or(0);
        if receiver == 0 {
            return Err(self.throw_npe(Some("Null receiver in ComponentName")));
        }
        match method_name {
            "<init>" => {
                let pkg = if arg_values.len() >= 3 {
                    let s = arg_registers.get(1).and_then(|&r| self.string_registers.get(r).and_then(|v| v.as_deref()));
                    self.resolve_string_arg(dex, arg_values[1], s).unwrap_or_default()
                } else {
                    String::new()
                };
                let cls = if arg_values.len() >= 3 {
                    let s = arg_registers.get(2).and_then(|&r| self.string_registers.get(r).and_then(|v| v.as_deref()));
                    self.resolve_string_arg(dex, arg_values[2], s).unwrap_or_default()
                } else {
                    String::new()
                };
                if let Ok(obj) = self.get_object_mut(receiver) {
                    obj.payload = ObjectPayload::ComponentName {
                        package_name: pkg,
                        class_name: cls,
                    };
                }
                self.last_return_value = 0;
                self.last_return_string = None;
                Ok(0)
            }
            "getPackageName" => {
                let pkg = match &self.get_object(receiver)?.payload {
                    ObjectPayload::ComponentName { package_name, .. } => package_name.clone(),
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                let id = self.allocate_string(&pkg)?;
                self.last_return_value = id;
                self.last_return_string = Some(pkg);
                Ok(id)
            }
            "getClassName" => {
                let cls = match &self.get_object(receiver)?.payload {
                    ObjectPayload::ComponentName { class_name, .. } => class_name.clone(),
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                let id = self.allocate_string(&cls)?;
                self.last_return_value = id;
                self.last_return_string = Some(cls);
                Ok(id)
            }
            "flattenToString" => {
                let flat = match &self.get_object(receiver)?.payload {
                    ObjectPayload::ComponentName { package_name, class_name } => {
                        alloc::format!("{package_name}/{class_name}")
                    }
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                let id = self.allocate_string(&flat)?;
                self.last_return_value = id;
                self.last_return_string = Some(flat);
                Ok(id)
            }
            _ => Err(DalvikVmError::UnsupportedFrameworkApi),
        }
    }

    fn dispatch_uri_method(
        &mut self,
        dex: &DexPackage,
        method_name: &str,
        arg_registers: &[usize],
        arg_values: &[u32],
    ) -> Result<u32, DalvikVmError> {
        match method_name {
            "parse" => {
                let s = arg_registers.first().and_then(|&r| self.string_registers.get(r).and_then(|v| v.as_deref()));
                let uri_str = arg_values
                    .first()
                    .and_then(|&v| self.resolve_string_arg(dex, v, s))
                    .unwrap_or_default();
                let id = self.allocate_object("Landroid/net/Uri;")?;
                if let Ok(obj) = self.get_object_mut(id) {
                    obj.payload = ObjectPayload::Uri { uri_string: uri_str };
                }
                self.last_return_value = id;
                self.last_return_string = None;
                Ok(id)
            }
            "getAuthority" => {
                let receiver = arg_values.first().copied().unwrap_or(0);
                let auth = match &self.get_object(receiver)?.payload {
                    ObjectPayload::Uri { uri_string } => Self::parse_uri_authority(uri_string),
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                let id = self.allocate_string(&auth)?;
                self.last_return_value = id;
                self.last_return_string = Some(auth);
                Ok(id)
            }
            "getScheme" => {
                let receiver = arg_values.first().copied().unwrap_or(0);
                let scheme = match &self.get_object(receiver)?.payload {
                    ObjectPayload::Uri { uri_string } => {
                        String::from(uri_string.split("://").next().unwrap_or(""))
                    }
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                let id = self.allocate_string(&scheme)?;
                self.last_return_value = id;
                self.last_return_string = Some(scheme);
                Ok(id)
            }
            "toString" => {
                let receiver = arg_values.first().copied().unwrap_or(0);
                let uri_str = match &self.get_object(receiver)?.payload {
                    ObjectPayload::Uri { uri_string } => uri_string.clone(),
                    _ => return Err(DalvikVmError::InvalidBytecode),
                };
                let id = self.allocate_string(&uri_str)?;
                self.last_return_value = id;
                self.last_return_string = Some(uri_str);
                Ok(id)
            }
            _ => Err(DalvikVmError::UnsupportedFrameworkApi),
        }
    }

    /// Renders the Activity content view as a real [`crate::view::View`] tree
    /// for the system service to measure, layout, and draw. Returns `None` when
    /// no content view has been set through the VM view model.
    pub fn content_view(&self) -> Option<crate::view::View> {
        self.build_view(self.content_view_id?)
    }

    fn resolve_arg_string(
        &self,
        dex: &DexPackage,
        arg_registers: &[usize],
        arg_values: &[u32],
        idx: usize,
    ) -> Option<String> {
        let val = arg_values.get(idx).copied()?;
        let shadow = arg_registers
            .get(idx)
            .and_then(|&r| self.string_registers.get(r))
            .and_then(|s| s.as_deref());
        self.resolve_string_arg(dex, val, shadow)
    }


    fn extract_byte_array(&mut self, arr_id: u32) -> Result<Vec<u8>, DalvikVmError> {
        const MAX_BYTE_ARRAY_BYTES: usize = 256 * 1024;
        if arr_id == 0 {
            return Err(self.throw_npe(Some("Null byte[] argument")));
        }
        let obj = self.get_object(arr_id)?;
        let elems = obj
            .array_elements
            .as_ref()
            .ok_or(DalvikVmError::InvalidBytecode)?;
        if elems.len() > MAX_BYTE_ARRAY_BYTES {
            return Err(self.throw_exception(
                "Ljava/lang/IllegalArgumentException;",
                Some("Byte array exceeds maximum bounded size"),
            ));
        }
        Ok(elems.iter().map(|&v| v as u8).collect())
    }

    fn allocate_byte_array(&mut self, bytes: &[u8]) -> Result<u32, DalvikVmError> {
        let arr_id = self.allocate_array("[B", bytes.len())?;
        if let Ok(obj) = self.get_object_mut(arr_id) {
            if let Some(elems) = obj.array_elements.as_mut() {
                for (i, &b) in bytes.iter().enumerate() {
                    elems[i] = b as u32;
                }
            }
        }
        Ok(arr_id)
    }

    fn stringify_vm_object(&self, obj_id: u32) -> String {
        if obj_id == 0 {
            return String::from("null");
        }
        if let Some(s) = self.get_string_payload(obj_id) {
            return s;
        }
        match self.get_object(obj_id) {
            Ok(obj) => match &obj.payload {
                ObjectPayload::StringBuilder(s) => s.clone(),
                ObjectPayload::BoxedInteger(v) => alloc::format!("{}", v),
                ObjectPayload::BoxedLong(v) => alloc::format!("{}", v),
                ObjectPayload::BoxedBoolean(v) => alloc::format!("{}", v),
                _ => obj.class_descriptor.clone(),
            },
            Err(_) => String::from("null"),
        }
    }

    pub fn dispatch_framework_method(
        &mut self,
        dex: &DexPackage,
        class_name: &str,
        method_name: &str,
        arg_registers: &[usize],
        arg_values: &[u32],
    ) -> Result<u32, DalvikVmError> {
        self.dispatch_framework_method_with_host(
            dex,
            class_name,
            method_name,
            arg_registers,
            arg_values,
            None,
        )
    }

    pub fn dispatch_framework_method_with_host<'h>(
        &mut self,
        dex: &DexPackage,
        class_name: &str,
        method_name: &str,
        arg_registers: &[usize],
        arg_values: &[u32],
        host: Option<&mut (dyn ComponentHost + 'h)>,
    ) -> Result<u32, DalvikVmError> {
        self.last_unsupported_api = None;
        let res = self.dispatch_framework_method_inner(
            dex,
            class_name,
            method_name,
            arg_registers,
            arg_values,
            host,
        );
        if let Err(DalvikVmError::UnsupportedFrameworkApi) = res {
            let (caller_class, caller_method) = self.current_caller_location();
            self.last_unsupported_api = Some(UnsupportedFrameworkApiInfo {
                caller_class,
                caller_method,
                instruction_offset: 0,
                api_class: String::from(class_name),
                api_method: String::from(method_name),
                api_proto: self.current_invoke_proto.clone().unwrap_or_default(),
            });
        }
        res
    }

    fn dispatch_framework_method_inner<'h>(
        &mut self,
        dex: &DexPackage,
        class_name: &str,
        method_name: &str,
        arg_registers: &[usize],
        arg_values: &[u32],
        host: Option<&mut (dyn ComponentHost + 'h)>,
    ) -> Result<u32, DalvikVmError> {
        let class = class_name.strip_prefix('L').and_then(|s| s.strip_suffix(';')).unwrap_or(class_name);
        // VM-managed, application-owned UI: real view state recorded by the VM,
        // distinct from the fail-closed pure `framework::dispatch` surface.
        if let Some(result) = self.try_dispatch_view_method(dex, class, method_name, arg_registers, arg_values)? {
            return Ok(result);
        }
        // WHY the permission is asked before the service answers: the service
        // is a capability, and the application holds it only if its manifest
        // asked for it and the audit granted it. An application that never
        // asked is refused here, so a service that attaches to this platform
        // later cannot hand its answer to an application that did not ask for
        // it.
        if let Some(required) = required_permission_for(class) {
            if !self.granted_permissions.contains(required) {
                return Err(self.throw_exception("Ljava/lang/SecurityException;", Some(required)));
            }
        }
        match class {
            "java/lang/Object" => {
                match method_name {
                    "<init>" => {
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "wait" => {
                        let receiver_id = arg_values.get(0).copied().unwrap_or(0);
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null receiver in Object.wait")));
                        }
                        self.monitor_wait(receiver_id, 0)
                    }
                    "notify" => {
                        let receiver_id = arg_values.get(0).copied().unwrap_or(0);
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null receiver in Object.notify")));
                        }
                        self.monitor_notify(receiver_id, false)
                    }
                    "notifyAll" => {
                        let receiver_id = arg_values.get(0).copied().unwrap_or(0);
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null receiver in Object.notifyAll")));
                        }
                        self.monitor_notify(receiver_id, true)
                    }
                    "equals" => {
                        let a = arg_values.get(0).copied().unwrap_or(0);
                        let b = arg_values.get(1).copied().unwrap_or(0);
                        let eq = if a == b { 1 } else { 0 };
                        self.last_return_value = eq;
                        self.last_return_string = None;
                        Ok(eq)
                    }
                    "hashCode" => {
                        let a = arg_values.get(0).copied().unwrap_or(0);
                        self.last_return_value = a;
                        self.last_return_string = None;
                        Ok(a)
                    }
                    "getClass" => {
                        let receiver_id = arg_values.get(0).copied().unwrap_or(0);
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null receiver in Object.getClass")));
                        }
                        let descriptor = if let Ok(obj) = self.get_object(receiver_id) {
                            obj.class_descriptor.clone()
                        } else {
                            String::from("Ljava/lang/Object;")
                        };
                        let cls_id = self.allocate_object("Ljava/lang/Class;")?;
                        if let Ok(cls_obj) = self.get_object_mut(cls_id) {
                            cls_obj.payload = ObjectPayload::Class { descriptor };
                        }
                        self.last_return_value = cls_id;
                        self.last_return_string = None;
                        Ok(cls_id)
                    }
                    "toString" => {
                        let receiver_id = arg_values.get(0).copied().unwrap_or(0);
                        let s = self.stringify_vm_object(receiver_id);
                        let sid = self.allocate_string(&s)?;
                        self.last_return_value = sid;
                        self.last_return_string = Some(s);
                        Ok(sid)
                    }
                    _ => {
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                }
            }
            "java/lang/Thread" => {
                match method_name {
                    "<init>" => {
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "currentThread" => {
                        self.last_return_value = self.current_thread_id as u32;
                        self.last_return_string = None;
                        Ok(self.current_thread_id as u32)
                    }
                    "getId" => {
                        self.last_return_value = self.current_thread_id as u32;
                        self.last_return_string = None;
                        Ok(self.current_thread_id as u32)
                    }
                    "isInterrupted" => {
                        let interrupted = self.threads.get(&self.current_thread_id).map(|t| t.interrupted).unwrap_or(false);
                        let res = if interrupted { 1 } else { 0 };
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    "interrupt" => {
                        let target_tid = arg_values.get(0).copied().unwrap_or(0) as u64;
                        let tid = if target_tid == 0 { self.current_thread_id } else { target_tid };
                        if let Some(t) = self.threads.get_mut(&tid) {
                            t.interrupted = true;
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "start" => {
                        let new_tid = self.threads.keys().max().copied().unwrap_or(1) + 1;
                        let name = alloc::format!("Thread-{}", new_tid);
                        self.spawn_thread(new_tid, &name);
                        let target_obj = arg_values.first().copied().unwrap_or(0);
                        let target_desc = if target_obj > 0 {
                            self.get_object(target_obj).ok().map(|o| o.class_descriptor.clone())
                        } else {
                            None
                        };
                        if let Some(t) = self.threads.get_mut(&new_tid) {
                            if let Some(desc) = target_desc {
                                t.target_object = Some(target_obj);
                                t.current_class = desc.clone();
                                t.current_method = String::from("run");
                                if let Some(meth) = dex.methods.iter().find(|m| m.class_name == desc && m.method_name == "run") {
                                    t.code_offset = meth.code_offset;
                                    t.registers_size = meth.registers_size;
                                    if (meth.registers_size as usize) > t.registers.len() {
                                        t.registers.resize(meth.registers_size as usize, 0);
                                        t.string_registers.resize(meth.registers_size as usize, None);
                                    }
                                    if meth.registers_size > 0 && meth.ins_size > 0 {
                                        let this_reg = (meth.registers_size.saturating_sub(meth.ins_size)) as usize;
                                        if this_reg < t.registers.len() {
                                            t.registers[this_reg] = target_obj;
                                        }
                                    }
                                }
                            }
                        }
                        self.last_return_value = new_tid as u32;
                        self.last_return_string = None;
                        Ok(new_tid as u32)
                    }
                    "yield" => {
                        self.enqueue_runnable(self.current_thread_id);
                        if let Some(next_tid) = self.pop_next_runnable() {
                            self.current_thread_id = next_tid;
                            self.current_task_id = next_tid;
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "sleep" => {
                        let millis = arg_values.first().copied().unwrap_or(1) as u64;
                        let until_ticks = self.now_ticks.saturating_add(millis);
                        if let Some(t) = self.threads.get_mut(&self.current_thread_id) {
                            t.status = JavaThreadStatus::TimedWaiting(0, until_ticks);
                        }
                        if let Some(next_tid) = self.pop_next_runnable() {
                            self.current_thread_id = next_tid;
                            self.current_task_id = next_tid;
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    _ => {
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                }
            }
            "java/lang/String" => {
                match method_name {
                    "<init>" => {
                        if !arg_values.is_empty() {
                            let receiver_id = arg_values[0];
                            let init_str = if arg_values.len() > 1 {
                                let shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                                    self.string_registers[arg_registers[1]].as_deref()
                                } else {
                                    None
                                };
                                self.resolve_string_arg(dex, arg_values[1], shadow).unwrap_or_default()
                            } else {
                                String::new()
                            };
                            if let Ok(obj) = self.get_object_mut(receiver_id) {
                                obj.payload = ObjectPayload::String(init_str.clone());
                            }
                            if let Some(r) = arg_registers.first() {
                                if *r < self.string_registers.len() {
                                    self.string_registers[*r] = Some(init_str);
                                }
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "length" => {
                        let s = self.resolve_string_for_receiver(dex, arg_registers, arg_values);
                        let len = s.encode_utf16().count() as u32;
                        self.last_return_value = len;
                        self.last_return_string = None;
                        Ok(len)
                    }
                    "charAt" => {
                        let s = self.resolve_string_for_receiver(dex, arg_registers, arg_values);
                        let idx = arg_values.get(1).copied().unwrap_or(0) as usize;
                        let utf16: Vec<u16> = s.encode_utf16().collect();
                        if idx >= utf16.len() {
                            return Err(self.throw_oob(Some("String index out of bounds")));
                        }
                        let ch = utf16[idx] as u32;
                        self.last_return_value = ch;
                        self.last_return_string = None;
                        Ok(ch)
                    }
                    "substring" => {
                        let s = self.resolve_string_for_receiver(dex, arg_registers, arg_values);
                        let utf16: Vec<u16> = s.encode_utf16().collect();
                        let begin = arg_values.get(1).copied().unwrap_or(0) as usize;
                        let end = if arg_values.len() > 2 { arg_values[2] as usize } else { utf16.len() };
                        if begin > end || end > utf16.len() {
                            return Err(self.throw_oob(Some("String index out of bounds")));
                        }
                        let sub = String::from_utf16_lossy(&utf16[begin..end]);
                        let new_id = self.allocate_string(&sub)?;
                        self.last_return_value = new_id;
                        self.last_return_string = Some(sub);
                        Ok(new_id)
                    }
                    "concat" => {
                        let s1 = self.resolve_string_for_receiver(dex, arg_registers, arg_values);
                        let shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                            self.string_registers[arg_registers[1]].as_deref()
                        } else {
                            None
                        };
                        let s2 = if arg_values.len() > 1 {
                            self.resolve_string_arg(dex, arg_values[1], shadow).unwrap_or_default()
                        } else {
                            String::new()
                        };
                        let mut res = s1;
                        res.push_str(&s2);
                        let new_id = self.allocate_string(&res)?;
                        self.last_return_value = new_id;
                        self.last_return_string = Some(res);
                        Ok(new_id)
                    }
                    "equals" => {
                        let s1 = self.resolve_string_for_receiver(dex, arg_registers, arg_values);
                        let s2_opt = if arg_values.len() > 1 {
                            let shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                                self.string_registers[arg_registers[1]].as_deref()
                            } else {
                                None
                            };
                            self.resolve_string_arg(dex, arg_values[1], shadow)
                        } else {
                            None
                        };
                        let eq = match s2_opt {
                            Some(s2) => s1 == s2,
                            None => false,
                        };
                        let res = if eq { 1 } else { 0 };
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    "isEmpty" => {
                        let s = self.resolve_string_for_receiver(dex, arg_registers, arg_values);
                        let is_empty = if s.is_empty() { 1 } else { 0 };
                        self.last_return_value = is_empty;
                        self.last_return_string = None;
                        Ok(is_empty)
                    }
                    "valueOf" => {
                        let s = if !arg_values.is_empty() {
                            let shadow = if !arg_registers.is_empty() && arg_registers[0] < self.string_registers.len() {
                                self.string_registers[arg_registers[0]].as_deref()
                            } else {
                                None
                            };
                            self.resolve_string_arg(dex, arg_values[0], shadow).unwrap_or_else(|| {
                                alloc::format!("{}", arg_values[0])
                            })
                        } else {
                            String::new()
                        };
                        let new_id = self.allocate_string(&s)?;
                        self.last_return_value = new_id;
                        self.last_return_string = Some(s);
                        Ok(new_id)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/lang/StringBuilder" => {
                match method_name {
                    "<init>" => {
                        if !arg_values.is_empty() {
                            let receiver_id = arg_values[0];
                            let init_str = if arg_values.len() > 1 {
                                let shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                                    self.string_registers[arg_registers[1]].as_deref()
                                } else {
                                    None
                                };
                                self.resolve_string_arg(dex, arg_values[1], shadow).unwrap_or_default()
                            } else {
                                String::new()
                            };
                            if let Ok(obj) = self.get_object_mut(receiver_id) {
                                obj.payload = ObjectPayload::StringBuilder(init_str);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "append" => {
                        if arg_values.is_empty() {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        let receiver_id = arg_values[0];
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null StringBuilder receiver")));
                        }
                        let append_str = if arg_values.len() > 1 {
                            let shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                                self.string_registers[arg_registers[1]].as_deref()
                            } else {
                                None
                            };
                            self.resolve_string_arg(dex, arg_values[1], shadow).unwrap_or_else(|| {
                                alloc::format!("{}", arg_values[1])
                            })
                        } else {
                            String::new()
                        };
                        let current_buf = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            match &mut obj.payload {
                                ObjectPayload::StringBuilder(buf) => {
                                    buf.push_str(&append_str);
                                    buf.clone()
                                }
                                _ => {
                                    let mut buf = String::new();
                                    buf.push_str(&append_str);
                                    obj.payload = ObjectPayload::StringBuilder(buf.clone());
                                    buf
                                }
                            }
                        } else {
                            return Err(self.throw_npe(Some("Invalid StringBuilder object")));
                        };
                        self.last_return_value = receiver_id;
                        self.last_return_string = Some(current_buf);
                        Ok(receiver_id)
                    }
                    "toString" => {
                        if arg_values.is_empty() {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        let receiver_id = arg_values[0];
                        let buf = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::StringBuilder(s) => s.clone(),
                                _ => String::new(),
                            }
                        } else {
                            String::new()
                        };
                        let str_id = self.allocate_string(&buf)?;
                        self.last_return_value = str_id;
                        self.last_return_string = Some(buf);
                        Ok(str_id)
                    }
                    "length" => {
                        if arg_values.is_empty() {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        let receiver_id = arg_values[0];
                        let len = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::StringBuilder(s) => s.encode_utf16().count() as u32,
                                _ => 0,
                            }
                        } else {
                            0
                        };
                        self.last_return_value = len;
                        self.last_return_string = None;
                        Ok(len)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/lang/Integer" => {
                match method_name {
                    "<init>" => {
                        if !arg_values.is_empty() {
                            let receiver_id = arg_values[0];
                            let val = arg_values.get(1).copied().unwrap_or(0) as i32;
                            if let Ok(obj) = self.get_object_mut(receiver_id) {
                                obj.payload = ObjectPayload::BoxedInteger(val);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "valueOf" => {
                        let val = arg_values.first().copied().unwrap_or(0) as i32;
                        let id = self.allocate_object("Ljava/lang/Integer;")?;
                        if let Ok(obj) = self.get_object_mut(id) {
                            obj.payload = ObjectPayload::BoxedInteger(val);
                        }
                        self.last_return_value = id;
                        self.last_return_string = None;
                        Ok(id)
                    }
                    "intValue" => {
                        if arg_values.is_empty() {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        let receiver_id = arg_values[0];
                        let val = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::BoxedInteger(v) => *v as u32,
                                _ => 0,
                            }
                        } else {
                            0
                        };
                        self.last_return_value = val;
                        self.last_return_string = None;
                        Ok(val)
                    }
                    "toString" => {
                        let val_str = if !arg_values.is_empty() {
                            if let Ok(obj) = self.get_object(arg_values[0]) {
                                match &obj.payload {
                                    ObjectPayload::BoxedInteger(v) => alloc::format!("{}", v),
                                    _ => String::from("0"),
                                }
                            } else {
                                alloc::format!("{}", arg_values[0])
                            }
                        } else {
                            String::from("0")
                        };
                        let id = self.allocate_string(&val_str)?;
                        self.last_return_value = id;
                        self.last_return_string = Some(val_str);
                        Ok(id)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/lang/Long" => {
                match method_name {
                    "<init>" => {
                        if !arg_values.is_empty() {
                            let receiver_id = arg_values[0];
                            let lo = arg_values.get(1).copied().unwrap_or(0) as u64;
                            let hi = arg_values.get(2).copied().unwrap_or(0) as u64;
                            let val = ((hi << 32) | lo) as i64;
                            if let Ok(obj) = self.get_object_mut(receiver_id) {
                                obj.payload = ObjectPayload::BoxedLong(val);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "valueOf" => {
                        let lo = arg_values.first().copied().unwrap_or(0) as u64;
                        let hi = arg_values.get(1).copied().unwrap_or(0) as u64;
                        let val = ((hi << 32) | lo) as i64;
                        let id = self.allocate_object("Ljava/lang/Long;")?;
                        if let Ok(obj) = self.get_object_mut(id) {
                            obj.payload = ObjectPayload::BoxedLong(val);
                        }
                        self.last_return_value = id;
                        self.last_return_string = None;
                        Ok(id)
                    }
                    "longValue" => {
                        if arg_values.is_empty() {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        let receiver_id = arg_values[0];
                        let val = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::BoxedLong(v) => *v,
                                _ => 0,
                            }
                        } else {
                            0
                        };
                        self.last_return_value = (val as u64 & 0xFFFFFFFF) as u32;
                        self.last_return_wide_hi = ((val as u64 >> 32) & 0xFFFFFFFF) as u32;
                        self.last_return_string = None;
                        Ok(self.last_return_value)
                    }
                    "intValue" => {
                        if arg_values.is_empty() {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        let receiver_id = arg_values[0];
                        let val = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::BoxedLong(v) => *v as i32 as u32,
                                _ => 0,
                            }
                        } else {
                            0
                        };
                        self.last_return_value = val;
                        self.last_return_string = None;
                        Ok(val)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/lang/Boolean" => {
                match method_name {
                    "<init>" => {
                        if !arg_values.is_empty() {
                            let receiver_id = arg_values[0];
                            let val = arg_values.get(1).copied().unwrap_or(0) != 0;
                            if let Ok(obj) = self.get_object_mut(receiver_id) {
                                obj.payload = ObjectPayload::BoxedBoolean(val);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "valueOf" => {
                        let val = arg_values.first().copied().unwrap_or(0) != 0;
                        let id = self.allocate_object("Ljava/lang/Boolean;")?;
                        if let Ok(obj) = self.get_object_mut(id) {
                            obj.payload = ObjectPayload::BoxedBoolean(val);
                        }
                        self.last_return_value = id;
                        self.last_return_string = None;
                        Ok(id)
                    }
                    "booleanValue" => {
                        if arg_values.is_empty() {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        let receiver_id = arg_values[0];
                        let val = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::BoxedBoolean(b) => if *b { 1 } else { 0 },
                                _ => 0,
                            }
                        } else {
                            0
                        };
                        self.last_return_value = val;
                        self.last_return_string = None;
                        Ok(val)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/lang/Character" => {
                match method_name {
                    "<init>" | "valueOf" => {
                        let ch = arg_values.get(if method_name == "<init>" { 1 } else { 0 }).copied().unwrap_or(0);
                        let id = if method_name == "<init>" {
                            arg_values.first().copied().unwrap_or(0)
                        } else {
                            self.allocate_object("Ljava/lang/Character;")?
                        };
                        if let Ok(obj) = self.get_object_mut(id) {
                            obj.payload = ObjectPayload::BoxedInteger(ch as i32);
                        }
                        if method_name == "<init>" {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(0)
                        } else {
                            self.last_return_value = id;
                            self.last_return_string = None;
                            Ok(id)
                        }
                    }
                    "charValue" => {
                        let receiver_id = arg_values.first().copied().unwrap_or(0);
                        let val = self.get_object(receiver_id).ok().map(|o| match o.payload {
                            ObjectPayload::BoxedInteger(v) => v as u32,
                            _ => 0,
                        }).unwrap_or(0);
                        self.last_return_value = val;
                        self.last_return_string = None;
                        Ok(val)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/lang/Number" => {
                let receiver_id = arg_values.first().copied().unwrap_or(0);
                if receiver_id == 0 {
                    return Err(self.throw_npe(Some("Null Number receiver")));
                }
                let val_i64: i64 = self.get_object(receiver_id).ok().map(|o| match o.payload {
                    ObjectPayload::BoxedInteger(v) => v as i64,
                    ObjectPayload::BoxedLong(v) => v,
                    _ => 0,
                }).unwrap_or(0);
                match method_name {
                    "intValue" => {
                        let res = val_i64 as i32 as u32;
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    "byteValue" => {
                        let res = (val_i64 as i8) as i32 as u32;
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    "shortValue" => {
                        let res = (val_i64 as i16) as i32 as u32;
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    "longValue" => {
                        self.last_return_value = (val_i64 as u64 & 0xFFFF_FFFF) as u32;
                        self.last_return_wide_hi = ((val_i64 as u64 >> 32) & 0xFFFF_FFFF) as u32;
                        self.last_return_string = None;
                        Ok(self.last_return_value)
                    }
                    "floatValue" => {
                        let bits = (val_i64 as f32).to_bits();
                        self.last_return_value = bits;
                        self.last_return_string = None;
                        Ok(bits)
                    }
                    "doubleValue" => {
                        let bits = (val_i64 as f64).to_bits();
                        self.last_return_value = (bits & 0xFFFF_FFFF) as u32;
                        self.last_return_wide_hi = ((bits >> 32) & 0xFFFF_FFFF) as u32;
                        self.last_return_string = None;
                        Ok(self.last_return_value)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/lang/Enum" => {
                let receiver_id = arg_values.first().copied().unwrap_or(0);
                match method_name {
                    "<init>" => {
                        let name_id = arg_values.get(1).copied().unwrap_or(0);
                        let ord = arg_values.get(2).copied().unwrap_or(0);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.set_field(0xFFF0, name_id);
                            obj.set_field(0xFFF1, ord);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "ordinal" => {
                        let ord = self.get_object(receiver_id).ok().map(|o| o.get_field(0xFFF1)).unwrap_or(0);
                        self.last_return_value = ord;
                        self.last_return_string = None;
                        Ok(ord)
                    }
                    "name" | "toString" => {
                        let name_id = self.get_object(receiver_id).ok().map(|o| o.get_field(0xFFF0)).unwrap_or(0);
                        if name_id != 0 {
                            self.last_return_value = name_id;
                            self.last_return_string = self.get_string_payload(name_id);
                            Ok(name_id)
                        } else {
                            let s = self.stringify_vm_object(receiver_id);
                            let sid = self.allocate_string(&s)?;
                            self.last_return_value = sid;
                            self.last_return_string = Some(s);
                            Ok(sid)
                        }
                    }
                    "compareTo" => {
                        let other_id = arg_values.get(1).copied().unwrap_or(0);
                        let o1 = self.get_object(receiver_id).ok().map(|o| o.get_field(0xFFF1) as i32).unwrap_or(0);
                        let o2 = self.get_object(other_id).ok().map(|o| o.get_field(0xFFF1) as i32).unwrap_or(0);
                        let res = (o1 - o2) as u32;
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/lang/Throwable"
            | "java/lang/Exception"
            | "java/lang/RuntimeException"
            | "java/lang/IllegalStateException"
            | "java/lang/IllegalArgumentException"
            | "java/lang/NullPointerException"
            | "java/lang/UnsupportedOperationException"
            | "java/lang/ClassCastException"
            | "java/lang/IndexOutOfBoundsException"
            | "java/util/NoSuchElementException"
            | "java/util/ConcurrentModificationException"
            | "android/util/AndroidRuntimeException" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "<init>" => {
                        let mut message: Option<String> = None;
                        let mut cause_id: Option<u32> = None;
                        if let Some(&arg1) = arg_values.get(1) {
                            if let Some(s) = self.resolve_arg_string(dex, arg_registers, arg_values, 1) {
                                message = Some(s);
                                if let Some(&arg2) = arg_values.get(2) {
                                    if arg2 != 0 {
                                        cause_id = Some(arg2);
                                    }
                                }
                            } else if arg1 != 0 {
                                cause_id = Some(arg1);
                            }
                        }
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::Throwable { message, cause_id };
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "getMessage" | "getLocalizedMessage" => {
                        let msg = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::Throwable { message, .. } => message.clone(),
                            _ => None,
                        });
                        if let Some(m) = msg {
                            let id = self.allocate_string(&m)?;
                            self.last_return_value = id;
                            self.last_return_string = Some(m);
                            Ok(id)
                        } else {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(0)
                        }
                    }
                    "getCause" => {
                        let c = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::Throwable { cause_id, .. } => *cause_id,
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = c;
                        self.last_return_string = None;
                        Ok(c)
                    }
                    "initCause" => {
                        let c = arg_values.get(1).copied().unwrap_or(0);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::Throwable { cause_id, .. } = &mut obj.payload {
                                *cause_id = if c != 0 { Some(c) } else { None };
                            }
                        }
                        self.last_return_value = receiver_id;
                        self.last_return_string = None;
                        Ok(receiver_id)
                    }
                    "toString" => {
                        let s = self.stringify_vm_object(receiver_id);
                        let id = self.allocate_string(&s)?;
                        self.last_return_value = id;
                        self.last_return_string = Some(s);
                        Ok(id)
                    }
                    "printStackTrace" => {
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/lang/ref/WeakReference"
            | "java/lang/ref/SoftReference"
            | "java/lang/ref/Reference" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                if receiver_id == 0 {
                    return Err(self.throw_npe(Some("Null Reference receiver")));
                }
                match method_name {
                    "<init>" => {
                        let referent = arg_values.get(1).copied().unwrap_or(0);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::AtomicRef(referent);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "get" => {
                        let val = self.get_object(receiver_id).ok().map(|o| match o.payload {
                            ObjectPayload::AtomicRef(v) => v,
                            _ => 0,
                        }).unwrap_or(0);
                        self.last_return_value = val;
                        self.last_return_string = self.get_string_payload(val);
                        Ok(val)
                    }
                    "clear" => {
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::AtomicRef(0);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/util/concurrent/locks/ReentrantLock"
            | "java/util/concurrent/locks/Lock" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                if receiver_id == 0 {
                    return Err(self.throw_npe(Some("Null Lock receiver")));
                }
                match method_name {
                    "<init>" => {
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::AtomicInt(0);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "lock" | "lockInterruptibly" => {
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            let c = match obj.payload {
                                ObjectPayload::AtomicInt(v) => v,
                                _ => 0,
                            };
                            obj.payload = ObjectPayload::AtomicInt(c.saturating_add(1));
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "tryLock" => {
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            let c = match obj.payload {
                                ObjectPayload::AtomicInt(v) => v,
                                _ => 0,
                            };
                            obj.payload = ObjectPayload::AtomicInt(c.saturating_add(1));
                        }
                        self.last_return_value = 1;
                        self.last_return_string = None;
                        Ok(1)
                    }
                    "unlock" => {
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            let c = match obj.payload {
                                ObjectPayload::AtomicInt(v) => v,
                                _ => 0,
                            };
                            obj.payload = ObjectPayload::AtomicInt((c - 1).max(0));
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/lang/Class" => {
                match method_name {
                    "forName" => {
                        let shadow = if !arg_registers.is_empty() && arg_registers[0] < self.string_registers.len() {
                            self.string_registers[arg_registers[0]].as_deref()
                        } else {
                            None
                        };
                        let class_name = if !arg_values.is_empty() {
                            self.resolve_string_arg(dex, arg_values[0], shadow).unwrap_or_default()
                        } else {
                            String::new()
                        };
                        let descriptor = if class_name.starts_with('L') && class_name.ends_with(';') {
                            class_name.clone()
                        } else {
                            alloc::format!("L{};", class_name.replace('.', "/"))
                        };
                        let exists = dex.types.iter().any(|t| t == &descriptor)
                            || dex.methods.iter().any(|m| m.class_name == descriptor)
                            || matches!(descriptor.as_str(), "Ljava/lang/String;" | "Ljava/lang/Object;" | "Ljava/lang/Integer;" | "Ljava/lang/Boolean;");
                        if !exists {
                            return Err(self.throw_class_not_found(Some(&class_name)));
                        }
                        let id = self.allocate_object("Ljava/lang/Class;")?;
                        if let Ok(obj) = self.get_object_mut(id) {
                            obj.payload = ObjectPayload::Class { descriptor };
                        }
                        self.last_return_value = id;
                        self.last_return_string = None;
                        Ok(id)
                    }
                    "getName" | "getCanonicalName" => {
                        let desc = self.get_class_descriptor_for_receiver(arg_values);
                        let clean = desc.strip_prefix('L').and_then(|d| d.strip_suffix(';')).unwrap_or(&desc);
                        let dotted = clean.replace('/', ".");
                        let id = self.allocate_string(&dotted)?;
                        self.last_return_value = id;
                        self.last_return_string = Some(dotted);
                        Ok(id)
                    }
                    "getSimpleName" => {
                        let desc = self.get_class_descriptor_for_receiver(arg_values);
                        let clean = desc.strip_prefix('L').and_then(|d| d.strip_suffix(';')).unwrap_or(&desc);
                        let simple = clean.rsplit('/').next().unwrap_or(clean);
                        let id = self.allocate_string(simple)?;
                        self.last_return_value = id;
                        self.last_return_string = Some(String::from(simple));
                        Ok(id)
                    }
                    "isArray" => {
                        let desc = self.get_class_descriptor_for_receiver(arg_values);
                        let res = if desc.starts_with('[') { 1 } else { 0 };
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    "isPrimitive" => {
                        let desc = self.get_class_descriptor_for_receiver(arg_values);
                        let res = if matches!(desc.as_str(), "Z" | "B" | "S" | "C" | "I" | "J" | "F" | "D" | "V") { 1 } else { 0 };
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    "getComponentType" => {
                        let desc = self.get_class_descriptor_for_receiver(arg_values);
                        if let Some(elem) = desc.strip_prefix('[') {
                            let id = self.allocate_object("Ljava/lang/Class;")?;
                            if let Ok(obj) = self.get_object_mut(id) {
                                obj.payload = ObjectPayload::Class { descriptor: String::from(elem) };
                            }
                            self.last_return_value = id;
                            self.last_return_string = None;
                            Ok(id)
                        } else {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(0)
                        }
                    }
                    "isAssignableFrom" => {
                        let target_desc = self.get_class_descriptor_for_receiver(arg_values);
                        let other_id = arg_values.get(1).copied().unwrap_or(0);
                        if other_id == 0 {
                            return Err(self.throw_npe(Some("Null Class in isAssignableFrom")));
                        }
                        let src_desc = self.get_class_descriptor_for_receiver(&[other_id]);
                        let ok = is_type_compatible(dex, &src_desc, &target_desc);
                        let res = if ok { 1 } else { 0 };
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/util/ArrayList"
            | "java/util/ArrayDeque"
            | "java/util/List"
            | "java/util/Collection"
            | "java/util/AbstractCollection"
            | "java/util/AbstractList"
            | "java/lang/Iterable"
            | "java/util/Set"
            | "java/util/HashSet"
            | "java/util/LinkedHashSet"
            | "java/util/concurrent/CopyOnWriteArrayList"
            | "java/util/concurrent/CopyOnWriteArraySet" => {
                match method_name {
                    "<init>" => {
                        if !arg_values.is_empty() {
                            let receiver_id = arg_values[0];
                            if let Ok(obj) = self.get_object_mut(receiver_id) {
                                obj.payload = ObjectPayload::ArrayList(Vec::new());
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "add" => {
                        if arg_values.len() < 2 {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        let receiver_id = arg_values[0];
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null ArrayList receiver")));
                        }
                        if arg_values.len() == 2 {
                            let elem = arg_values[1];
                            if let Ok(obj) = self.get_object_mut(receiver_id) {
                                match &mut obj.payload {
                                    ObjectPayload::ArrayList(list) => {
                                        list.push(elem);
                                    }
                                    _ => {
                                        obj.payload = ObjectPayload::ArrayList(alloc::vec![elem]);
                                    }
                                }
                            }
                            self.last_return_value = 1;
                            self.last_return_string = None;
                            Ok(1)
                        } else {
                            let idx = arg_values[1] as usize;
                            let elem = arg_values[2];
                            if let Ok(obj) = self.get_object_mut(receiver_id) {
                                match &mut obj.payload {
                                    ObjectPayload::ArrayList(list) => {
                                        if idx > list.len() {
                                            return Err(self.throw_oob(Some("IndexOutOfBoundsException")));
                                        }
                                        list.insert(idx, elem);
                                    }
                                    _ => {
                                        if idx > 0 {
                                            return Err(self.throw_oob(Some("IndexOutOfBoundsException")));
                                        }
                                        obj.payload = ObjectPayload::ArrayList(alloc::vec![elem]);
                                    }
                                }
                            }
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(0)
                        }
                    }
                    "get" => {
                        if arg_values.len() < 2 {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        let receiver_id = arg_values[0];
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null ArrayList receiver")));
                        }
                        let idx = arg_values[1] as usize;
                        let elem = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::ArrayList(list) => {
                                    if idx >= list.len() {
                                        return Err(self.throw_oob(Some("IndexOutOfBoundsException")));
                                    }
                                    list[idx]
                                }
                                _ => return Err(self.throw_oob(Some("IndexOutOfBoundsException"))),
                            }
                        } else {
                            0
                        };
                        self.last_return_value = elem;
                        self.last_return_string = self.get_string_payload(elem);
                        Ok(elem)
                    }
                    "size" => {
                        if arg_values.is_empty() {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        let receiver_id = arg_values[0];
                        let len = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::ArrayList(list) => list.len() as u32,
                                _ => 0,
                            }
                        } else {
                            0
                        };
                        self.last_return_value = len;
                        self.last_return_string = None;
                        Ok(len)
                    }
                    "isEmpty" => {
                        if arg_values.is_empty() {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        let receiver_id = arg_values[0];
                        let is_empty = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::ArrayList(list) => if list.is_empty() { 1 } else { 0 },
                                _ => 1,
                            }
                        } else {
                            1
                        };
                        self.last_return_value = is_empty;
                        self.last_return_string = None;
                        Ok(is_empty)
                    }
                    "clear" => {
                        if arg_values.is_empty() {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        let receiver_id = arg_values[0];
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::ArrayList(list) = &mut obj.payload {
                                list.clear();
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "contains" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let target = arg_values.get(1).copied().unwrap_or(0);
                        let found = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::ArrayList(list) => list.contains(&target),
                                _ => false,
                            }
                        } else {
                            false
                        };
                        let res = if found { 1 } else { 0 };
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    "remove" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let target = arg_values.get(1).copied().unwrap_or(0);
                        let removed = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            match &mut obj.payload {
                                ObjectPayload::ArrayList(list) => {
                                    if let Some(pos) = list.iter().position(|&x| x == target) {
                                        list.remove(pos);
                                        1
                                    } else {
                                        0
                                    }
                                }
                                _ => 0,
                            }
                        } else {
                            0
                        };
                        self.last_return_value = removed;
                        self.last_return_string = None;
                        Ok(removed)
                    }
                    "iterator" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let items = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::ArrayList(list) => list.clone(),
                                _ => Vec::new(),
                            }
                        } else {
                            Vec::new()
                        };
                        let it_id = self.allocate_object("Ljava/util/Iterator;")?;
                        if let Ok(it_obj) = self.get_object_mut(it_id) {
                            it_obj.payload = ObjectPayload::Iterator { items, index: 0 };
                        }
                        self.last_return_value = it_id;
                        self.last_return_string = None;
                        Ok(it_id)
                    }
                    "addAll" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let src_id = arg_values.get(1).copied().unwrap_or(0);
                        let extra = if src_id != 0 {
                            self.get_object(src_id).ok().and_then(|o| match &o.payload {
                                ObjectPayload::ArrayList(v) => Some(v.clone()),
                                _ => None,
                            }).unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        let changed = !extra.is_empty();
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::ArrayList(list) = &mut obj.payload {
                                list.extend(extra);
                            }
                        }
                        let res = if changed { 1 } else { 0 };
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    "removeAll" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let src_id = arg_values.get(1).copied().unwrap_or(0);
                        let to_remove = if src_id != 0 {
                            self.get_object(src_id).ok().and_then(|o| match &o.payload {
                                ObjectPayload::ArrayList(v) => Some(v.clone()),
                                _ => None,
                            }).unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        let mut changed = false;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::ArrayList(list) = &mut obj.payload {
                                let before = list.len();
                                list.retain(|x| !to_remove.contains(x));
                                changed = list.len() != before;
                            }
                        }
                        let res = if changed { 1 } else { 0 };
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    "indexOf" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let target = arg_values.get(1).copied().unwrap_or(0);
                        let pos = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::ArrayList(list) => list.iter().position(|&x| x == target).map(|i| i as i32),
                            _ => None,
                        }).unwrap_or(-1) as u32;
                        self.last_return_value = pos;
                        self.last_return_string = None;
                        Ok(pos)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/util/Iterator" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                if receiver_id == 0 {
                    return Err(self.throw_npe(Some("Null Iterator receiver")));
                }
                match method_name {
                    "hasNext" => {
                        let has = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::Iterator { items, index } => *index < items.len(),
                                _ => false,
                            }
                        } else {
                            false
                        };
                        let res = if has { 1 } else { 0 };
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    "next" => {
                        let next_item = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            match &mut obj.payload {
                                ObjectPayload::Iterator { items, index } => {
                                    if *index < items.len() {
                                        let v = items[*index];
                                        *index += 1;
                                        Some(v)
                                    } else {
                                        None
                                    }
                                }
                                _ => None,
                            }
                        } else {
                            None
                        };
                        match next_item {
                            Some(v) => {
                                self.last_return_value = v;
                                self.last_return_string = self.get_string_payload(v);
                                Ok(v)
                            }
                            None => Err(self.throw_exception("Ljava/util/NoSuchElementException;", Some("Iterator exhausted"))),
                        }
                    }
                    "remove" => {
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/util/concurrent/atomic/AtomicReferenceFieldUpdater"
            | "java/util/concurrent/atomic/AtomicIntegerFieldUpdater"
            | "java/util/concurrent/atomic/AtomicLongFieldUpdater" => {
                match method_name {
                    "newUpdater" => {
                        let tclass = self.get_class_descriptor_for_receiver(arg_values);
                        let name_idx = if class.ends_with("AtomicReferenceFieldUpdater") { 2 } else { 1 };
                        let field_name = self.resolve_view_string_arg(dex, arg_registers, arg_values, name_idx);
                        let field_idx = self.find_dex_field_index(dex, &tclass, &field_name);
                        let updater_desc = alloc::format!("L{};", class);
                        let up_id = self.allocate_object(&updater_desc)?;
                        if let Ok(obj) = self.get_object_mut(up_id) {
                            obj.payload = ObjectPayload::FieldUpdater {
                                field_idx,
                                fallback: BTreeMap::new(),
                            };
                        }
                        self.last_return_value = up_id;
                        self.last_return_string = None;
                        Ok(up_id)
                    }
                    "get" => {
                        let updater_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let target_id = arg_values.get(1).copied().unwrap_or(0);
                        if target_id == 0 {
                            return Err(self.throw_npe(Some("Null target in FieldUpdater.get")));
                        }
                        let val = match &self.get_object(updater_id)?.payload {
                            ObjectPayload::FieldUpdater { field_idx: Some(fidx), .. } => {
                                self.get_object(target_id)?.get_field(*fidx)
                            }
                            ObjectPayload::FieldUpdater { field_idx: None, fallback } => {
                                fallback.get(&target_id).copied().unwrap_or(0)
                            }
                            _ => 0,
                        };
                        self.last_return_value = val;
                        self.last_return_string = self.get_string_payload(val);
                        Ok(val)
                    }
                    "set" | "lazySet" => {
                        let updater_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let target_id = arg_values.get(1).copied().unwrap_or(0);
                        let new_val = arg_values.get(2).copied().unwrap_or(0);
                        if target_id == 0 {
                            return Err(self.throw_npe(Some("Null target in FieldUpdater.set")));
                        }
                        let fidx_opt = match &self.get_object(updater_id)?.payload {
                            ObjectPayload::FieldUpdater { field_idx, .. } => *field_idx,
                            _ => None,
                        };
                        if let Some(fidx) = fidx_opt {
                            self.get_object_mut(target_id)?.set_field(fidx, new_val);
                        } else if let ObjectPayload::FieldUpdater { fallback, .. } = &mut self.get_object_mut(updater_id)?.payload {
                            fallback.insert(target_id, new_val);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "getAndSet" => {
                        let updater_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let target_id = arg_values.get(1).copied().unwrap_or(0);
                        let new_val = arg_values.get(2).copied().unwrap_or(0);
                        if target_id == 0 {
                            return Err(self.throw_npe(Some("Null target in FieldUpdater.getAndSet")));
                        }
                        let fidx_opt = match &self.get_object(updater_id)?.payload {
                            ObjectPayload::FieldUpdater { field_idx, .. } => *field_idx,
                            _ => None,
                        };
                        let prev = if let Some(fidx) = fidx_opt {
                            let target_obj = self.get_object_mut(target_id)?;
                            let old = target_obj.get_field(fidx);
                            target_obj.set_field(fidx, new_val);
                            old
                        } else if let ObjectPayload::FieldUpdater { fallback, .. } = &mut self.get_object_mut(updater_id)?.payload {
                            fallback.insert(target_id, new_val).unwrap_or(0)
                        } else {
                            0
                        };
                        self.last_return_value = prev;
                        self.last_return_string = self.get_string_payload(prev);
                        Ok(prev)
                    }
                    "compareAndSet" | "weakCompareAndSet" => {
                        let updater_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let target_id = arg_values.get(1).copied().unwrap_or(0);
                        let expect = arg_values.get(2).copied().unwrap_or(0);
                        let update = arg_values.get(3).copied().unwrap_or(0);
                        if target_id == 0 {
                            return Err(self.throw_npe(Some("Null target in FieldUpdater.compareAndSet")));
                        }
                        let fidx_opt = match &self.get_object(updater_id)?.payload {
                            ObjectPayload::FieldUpdater { field_idx, .. } => *field_idx,
                            _ => None,
                        };
                        let swapped = if let Some(fidx) = fidx_opt {
                            let target_obj = self.get_object_mut(target_id)?;
                            let cur = target_obj.get_field(fidx);
                            if cur == expect {
                                target_obj.set_field(fidx, update);
                                1
                            } else {
                                0
                            }
                        } else if let ObjectPayload::FieldUpdater { fallback, .. } = &mut self.get_object_mut(updater_id)?.payload {
                            let cur = fallback.get(&target_id).copied().unwrap_or(0);
                            if cur == expect {
                                fallback.insert(target_id, update);
                                1
                            } else {
                                0
                            }
                        } else {
                            0
                        };
                        self.last_return_value = swapped;
                        self.last_return_string = None;
                        Ok(swapped)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/util/concurrent/atomic/AtomicReference" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                if receiver_id == 0 {
                    return Err(self.throw_npe(Some("Null AtomicReference receiver")));
                }
                match method_name {
                    "<init>" => {
                        let initial = arg_values.get(1).copied().unwrap_or(0);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::AtomicRef(initial);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "get" => {
                        let val = if let Ok(obj) = self.get_object(receiver_id) {
                            match obj.payload {
                                ObjectPayload::AtomicRef(v) => v,
                                _ => 0,
                            }
                        } else {
                            0
                        };
                        self.last_return_value = val;
                        self.last_return_string = self.get_string_payload(val);
                        Ok(val)
                    }
                    "set" | "lazySet" => {
                        let new_val = arg_values.get(1).copied().unwrap_or(0);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::AtomicRef(new_val);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "getAndSet" => {
                        let new_val = arg_values.get(1).copied().unwrap_or(0);
                        let prev = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            let old = match obj.payload {
                                ObjectPayload::AtomicRef(v) => v,
                                _ => 0,
                            };
                            obj.payload = ObjectPayload::AtomicRef(new_val);
                            old
                        } else {
                            0
                        };
                        self.last_return_value = prev;
                        self.last_return_string = self.get_string_payload(prev);
                        Ok(prev)
                    }
                    "compareAndSet" | "weakCompareAndSet" => {
                        let expect = arg_values.get(1).copied().unwrap_or(0);
                        let update = arg_values.get(2).copied().unwrap_or(0);
                        let swapped = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            let cur = match obj.payload {
                                ObjectPayload::AtomicRef(v) => v,
                                _ => 0,
                            };
                            if cur == expect {
                                obj.payload = ObjectPayload::AtomicRef(update);
                                1
                            } else {
                                0
                            }
                        } else {
                            0
                        };
                        self.last_return_value = swapped;
                        self.last_return_string = None;
                        Ok(swapped)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/util/concurrent/atomic/AtomicInteger"
            | "java/util/concurrent/atomic/AtomicBoolean" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                if receiver_id == 0 {
                    return Err(self.throw_npe(Some("Null Atomic receiver")));
                }
                let is_bool = class == "java/util/concurrent/atomic/AtomicBoolean";
                match method_name {
                    "<init>" => {
                        let raw = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let initial = if is_bool { if raw != 0 { 1 } else { 0 } } else { raw };
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::AtomicInt(initial);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "get" => {
                        let val = if let Ok(obj) = self.get_object(receiver_id) {
                            match obj.payload {
                                ObjectPayload::AtomicInt(v) => v as u32,
                                _ => 0,
                            }
                        } else {
                            0
                        };
                        self.last_return_value = val;
                        self.last_return_string = None;
                        Ok(val)
                    }
                    "set" | "lazySet" => {
                        let raw = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let val = if is_bool { if raw != 0 { 1 } else { 0 } } else { raw };
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::AtomicInt(val);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "getAndIncrement" => {
                        let prev = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            let cur = match obj.payload {
                                ObjectPayload::AtomicInt(v) => v,
                                _ => 0,
                            };
                            obj.payload = ObjectPayload::AtomicInt(cur.wrapping_add(1));
                            cur as u32
                        } else {
                            0
                        };
                        self.last_return_value = prev;
                        self.last_return_string = None;
                        Ok(prev)
                    }
                    "incrementAndGet" => {
                        let next = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            let cur = match obj.payload {
                                ObjectPayload::AtomicInt(v) => v,
                                _ => 0,
                            };
                            let n = cur.wrapping_add(1);
                            obj.payload = ObjectPayload::AtomicInt(n);
                            n as u32
                        } else {
                            1
                        };
                        self.last_return_value = next;
                        self.last_return_string = None;
                        Ok(next)
                    }
                    "getAndDecrement" => {
                        let prev = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            let cur = match obj.payload {
                                ObjectPayload::AtomicInt(v) => v,
                                _ => 0,
                            };
                            obj.payload = ObjectPayload::AtomicInt(cur.wrapping_sub(1));
                            cur as u32
                        } else {
                            0
                        };
                        self.last_return_value = prev;
                        self.last_return_string = None;
                        Ok(prev)
                    }
                    "decrementAndGet" => {
                        let next = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            let cur = match obj.payload {
                                ObjectPayload::AtomicInt(v) => v,
                                _ => 0,
                            };
                            let n = cur.wrapping_sub(1);
                            obj.payload = ObjectPayload::AtomicInt(n);
                            n as u32
                        } else {
                            (-1i32) as u32
                        };
                        self.last_return_value = next;
                        self.last_return_string = None;
                        Ok(next)
                    }
                    "getAndAdd" => {
                        let delta = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let prev = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            let cur = match obj.payload {
                                ObjectPayload::AtomicInt(v) => v,
                                _ => 0,
                            };
                            obj.payload = ObjectPayload::AtomicInt(cur.wrapping_add(delta));
                            cur as u32
                        } else {
                            0
                        };
                        self.last_return_value = prev;
                        self.last_return_string = None;
                        Ok(prev)
                    }
                    "addAndGet" => {
                        let delta = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let next = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            let cur = match obj.payload {
                                ObjectPayload::AtomicInt(v) => v,
                                _ => 0,
                            };
                            let n = cur.wrapping_add(delta);
                            obj.payload = ObjectPayload::AtomicInt(n);
                            n as u32
                        } else {
                            delta as u32
                        };
                        self.last_return_value = next;
                        self.last_return_string = None;
                        Ok(next)
                    }
                    "getAndSet" => {
                        let raw = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let new_val = if is_bool { if raw != 0 { 1 } else { 0 } } else { raw };
                        let prev = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            let cur = match obj.payload {
                                ObjectPayload::AtomicInt(v) => v,
                                _ => 0,
                            };
                            obj.payload = ObjectPayload::AtomicInt(new_val);
                            cur as u32
                        } else {
                            0
                        };
                        self.last_return_value = prev;
                        self.last_return_string = None;
                        Ok(prev)
                    }
                    "compareAndSet" | "weakCompareAndSet" => {
                        let raw_exp = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let raw_upd = arg_values.get(2).copied().unwrap_or(0) as i32;
                        let expect = if is_bool { if raw_exp != 0 { 1 } else { 0 } } else { raw_exp };
                        let update = if is_bool { if raw_upd != 0 { 1 } else { 0 } } else { raw_upd };
                        let swapped = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            let cur = match obj.payload {
                                ObjectPayload::AtomicInt(v) => v,
                                _ => 0,
                            };
                            if cur == expect {
                                obj.payload = ObjectPayload::AtomicInt(update);
                                1
                            } else {
                                0
                            }
                        } else {
                            0
                        };
                        self.last_return_value = swapped;
                        self.last_return_string = None;
                        Ok(swapped)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "android/content/Intent" => self.dispatch_intent_method(dex, method_name, arg_registers, arg_values),
            "android/os/Bundle" | "android/os/BaseBundle" => {
                self.dispatch_bundle_method(dex, method_name, arg_registers, arg_values)
            }
            "java/util/Map$Entry" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "getKey" => {
                        let k = self.get_object(receiver_id).ok().map(|o| match o.payload {
                            ObjectPayload::KotlinPair { first, .. } => first,
                            _ => 0,
                        }).unwrap_or(0);
                        self.last_return_value = k;
                        self.last_return_string = self.get_string_payload(k);
                        Ok(k)
                    }
                    "getValue" => {
                        let v = self.get_object(receiver_id).ok().map(|o| match o.payload {
                            ObjectPayload::KotlinPair { second, .. } => second,
                            _ => 0,
                        }).unwrap_or(0);
                        self.last_return_value = v;
                        self.last_return_string = self.get_string_payload(v);
                        Ok(v)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/util/HashMap"
            | "java/util/WeakHashMap"
            | "java/util/LinkedHashMap"
            | "java/util/Collections$SynchronizedMap"
            | "java/util/Map" => {
                match method_name {
                    "<init>" => {
                        if !arg_values.is_empty() {
                            let receiver_id = arg_values[0];
                            if let Ok(obj) = self.get_object_mut(receiver_id) {
                                obj.payload = ObjectPayload::HashMap(BTreeMap::new());
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "put" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null HashMap receiver")));
                        }
                        let key = if arg_values.len() > 1 {
                            let shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                                self.string_registers[arg_registers[1]].as_deref()
                            } else {
                                None
                            };
                            self.resolve_string_arg(dex, arg_values[1], shadow).unwrap_or_else(|| alloc::format!("id_{}", arg_values[1]))
                        } else {
                            String::new()
                        };
                        let val = arg_values.get(2).copied().unwrap_or(0);
                        let prev = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            match &mut obj.payload {
                                ObjectPayload::HashMap(map) => map.insert(key, val).unwrap_or(0),
                                _ => {
                                    let mut m = BTreeMap::new();
                                    m.insert(key, val);
                                    obj.payload = ObjectPayload::HashMap(m);
                                    0
                                }
                            }
                        } else {
                            0
                        };
                        self.last_return_value = prev;
                        self.last_return_string = None;
                        Ok(prev)
                    }
                    "get" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null HashMap receiver")));
                        }
                        let key = if arg_values.len() > 1 {
                            let shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                                self.string_registers[arg_registers[1]].as_deref()
                            } else {
                                None
                            };
                            self.resolve_string_arg(dex, arg_values[1], shadow).unwrap_or_else(|| alloc::format!("id_{}", arg_values[1]))
                        } else {
                            String::new()
                        };
                        let val = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::HashMap(map) => map.get(&key).copied().unwrap_or(0),
                                _ => 0,
                            }
                        } else {
                            0
                        };
                        self.last_return_value = val;
                        self.last_return_string = self.get_string_payload(val);
                        Ok(val)
                    }
                    "putFloat" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let bits = arg_values.get(2).copied().unwrap_or(0);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SharedPreferencesEditor { staged, .. } = &mut obj.payload {
                                staged.insert(key, Some(BundleValue::Float(bits)));
                            }
                        }
                        self.last_return_value = receiver_id;
                        self.last_return_string = None;
                        Ok(receiver_id)
                    }
                    "remove" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null HashMap receiver")));
                        }
                        let key = if arg_values.len() > 1 {
                            let shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                                self.string_registers[arg_registers[1]].as_deref()
                            } else {
                                None
                            };
                            self.resolve_string_arg(dex, arg_values[1], shadow).unwrap_or_else(|| alloc::format!("id_{}", arg_values[1]))
                        } else {
                            String::new()
                        };
                        let prev = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            match &mut obj.payload {
                                ObjectPayload::HashMap(map) => map.remove(&key).unwrap_or(0),
                                _ => 0,
                            }
                        } else {
                            0
                        };
                        self.last_return_value = prev;
                        self.last_return_string = None;
                        Ok(prev)
                    }
                    "containsKey" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null HashMap receiver")));
                        }
                        let key = if arg_values.len() > 1 {
                            let shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                                self.string_registers[arg_registers[1]].as_deref()
                            } else {
                                None
                            };
                            self.resolve_string_arg(dex, arg_values[1], shadow).unwrap_or_else(|| alloc::format!("id_{}", arg_values[1]))
                        } else {
                            String::new()
                        };
                        let contains = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::HashMap(map) => if map.contains_key(&key) { 1 } else { 0 },
                                _ => 0,
                            }
                        } else {
                            0
                        };
                        self.last_return_value = contains;
                        self.last_return_string = None;
                        Ok(contains)
                    }
                    "size" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let len = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::HashMap(map) => map.len() as u32,
                                _ => 0,
                            }
                        } else {
                            0
                        };
                        self.last_return_value = len;
                        self.last_return_string = None;
                        Ok(len)
                    }
                    "isEmpty" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let is_empty = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::HashMap(map) => if map.is_empty() { 1 } else { 0 },
                                _ => 1,
                            }
                        } else {
                            1
                        };
                        self.last_return_value = is_empty;
                        self.last_return_string = None;
                        Ok(is_empty)
                    }
                    "clear" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::HashMap(map) = &mut obj.payload {
                                map.clear();
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "values" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let vals = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::HashMap(map) => Some(map.values().copied().collect::<Vec<_>>()),
                            _ => None,
                        }).unwrap_or_default();
                        let list_id = self.allocate_object("Ljava/util/ArrayList;")?;
                        if let Ok(obj) = self.get_object_mut(list_id) {
                            obj.payload = ObjectPayload::ArrayList(vals);
                        }
                        self.last_return_value = list_id;
                        self.last_return_string = None;
                        Ok(list_id)
                    }
                    "keySet" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let raw_keys = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::HashMap(map) => Some(map.keys().cloned().collect::<Vec<_>>()),
                            _ => None,
                        }).unwrap_or_default();
                        let mut key_ids = Vec::with_capacity(raw_keys.len());
                        for k in raw_keys {
                            if let Some(id) = k.strip_prefix("id_").and_then(|s| s.parse::<u32>().ok()) {
                                key_ids.push(id);
                            } else {
                                key_ids.push(self.allocate_string(&k)?);
                            }
                        }
                        let set_id = self.allocate_object("Ljava/util/HashSet;")?;
                        if let Ok(obj) = self.get_object_mut(set_id) {
                            obj.payload = ObjectPayload::ArrayList(key_ids);
                        }
                        self.last_return_value = set_id;
                        self.last_return_string = None;
                        Ok(set_id)
                    }
                    "entrySet" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let pairs = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::HashMap(map) => Some(map.iter().map(|(k, v)| (k.clone(), *v)).collect::<Vec<_>>()),
                            _ => None,
                        }).unwrap_or_default();
                        let mut entry_ids = Vec::with_capacity(pairs.len());
                        for (k, v) in pairs {
                            let kid = if let Some(id) = k.strip_prefix("id_").and_then(|s| s.parse::<u32>().ok()) {
                                id
                            } else {
                                self.allocate_string(&k)?
                            };
                            let eid = self.allocate_object("Ljava/util/Map$Entry;")?;
                            if let Ok(eobj) = self.get_object_mut(eid) {
                                eobj.payload = ObjectPayload::KotlinPair { first: kid, second: v };
                            }
                            entry_ids.push(eid);
                        }
                        let set_id = self.allocate_object("Ljava/util/HashSet;")?;
                        if let Ok(obj) = self.get_object_mut(set_id) {
                            obj.payload = ObjectPayload::ArrayList(entry_ids);
                        }
                        self.last_return_value = set_id;
                        self.last_return_string = None;
                        Ok(set_id)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "android/content/SharedPreferences" => {
                match method_name {
                    "edit" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let pref_name = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::SharedPreferences { name, .. } => name.clone(),
                                _ => String::from("default"),
                            }
                        } else {
                            String::from("default")
                        };
                        let ed_id = self.allocate_object("Landroid/content/SharedPreferences$Editor;")?;
                        if let Ok(obj) = self.get_object_mut(ed_id) {
                            obj.payload = ObjectPayload::SharedPreferencesEditor {
                                pref_name,
                                staged: BTreeMap::new(),
                                clear_staged: false,
                            };
                        }
                        self.last_return_value = ed_id;
                        self.last_return_string = None;
                        Ok(ed_id)
                    }
                    "getString" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let key_shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                            self.string_registers[arg_registers[1]].as_deref()
                        } else { None };
                        let key = self.resolve_string_arg(dex, arg_values.get(1).copied().unwrap_or(0), key_shadow).unwrap_or_default();
                        let def_shadow = if arg_registers.len() > 2 && arg_registers[2] < self.string_registers.len() {
                            self.string_registers[arg_registers[2]].as_deref()
                        } else { None };
                        let def_val = self.resolve_string_arg(dex, arg_values.get(2).copied().unwrap_or(0), def_shadow);

                        let val = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::SharedPreferences { values, .. } => {
                                    match values.get(&key) {
                                        Some(BundleValue::String(s)) => Some(s.clone()),
                                        _ => def_val,
                                    }
                                }
                                _ => def_val,
                            }
                        } else {
                            def_val
                        };
                        if let Some(s) = val {
                            let s_id = self.allocate_string(&s)?;
                            self.last_return_value = s_id;
                            self.last_return_string = Some(s);
                            Ok(s_id)
                        } else {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(0)
                        }
                    }
                    "getInt" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let key_shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                            self.string_registers[arg_registers[1]].as_deref()
                        } else { None };
                        let key = self.resolve_string_arg(dex, arg_values.get(1).copied().unwrap_or(0), key_shadow).unwrap_or_default();
                        let def_val = arg_values.get(2).copied().unwrap_or(0);
                        let val = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::SharedPreferences { values, .. } => {
                                    match values.get(&key) {
                                        Some(BundleValue::Int(v)) => *v as u32,
                                        _ => def_val,
                                    }
                                }
                                _ => def_val,
                            }
                        } else {
                            def_val
                        };
                        self.last_return_value = val;
                        self.last_return_string = None;
                        Ok(val)
                    }
                    "getLong" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let key_shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                            self.string_registers[arg_registers[1]].as_deref()
                        } else { None };
                        let key = self.resolve_string_arg(dex, arg_values.get(1).copied().unwrap_or(0), key_shadow).unwrap_or_default();
                        let def_lo = arg_values.get(2).copied().unwrap_or(0) as u64;
                        let def_hi = arg_values.get(3).copied().unwrap_or(0) as u64;
                        let def_val = ((def_hi << 32) | def_lo) as i64;
                        let val = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::SharedPreferences { values, .. } => {
                                    match values.get(&key) {
                                        Some(BundleValue::Long(v)) => *v,
                                        _ => def_val,
                                    }
                                }
                                _ => def_val,
                            }
                        } else {
                            def_val
                        };
                        self.last_return_value = (val as u64 & 0xFFFFFFFF) as u32;
                        self.last_return_wide_hi = ((val as u64 >> 32) & 0xFFFFFFFF) as u32;
                        self.last_return_string = None;
                        Ok(self.last_return_value)
                    }
                    "getBoolean" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let key_shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                            self.string_registers[arg_registers[1]].as_deref()
                        } else { None };
                        let key = self.resolve_string_arg(dex, arg_values.get(1).copied().unwrap_or(0), key_shadow).unwrap_or_default();
                        let def_val = arg_values.get(2).copied().unwrap_or(0) != 0;
                        let val = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::SharedPreferences { values, .. } => {
                                    match values.get(&key) {
                                        Some(BundleValue::Boolean(b)) => *b,
                                        _ => def_val,
                                    }
                                }
                                _ => def_val,
                            }
                        } else {
                            def_val
                        };
                        let res = if val { 1 } else { 0 };
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    "contains" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let key_shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                            self.string_registers[arg_registers[1]].as_deref()
                        } else { None };
                        let key = self.resolve_string_arg(dex, arg_values.get(1).copied().unwrap_or(0), key_shadow).unwrap_or_default();
                        let has = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::SharedPreferences { values, .. } => if values.contains_key(&key) { 1 } else { 0 },
                                _ => 0,
                            }
                        } else { 0 };
                        self.last_return_value = has;
                        self.last_return_string = None;
                        Ok(has)
                    }
                    "getFloat" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let def_bits = arg_values.get(2).copied().unwrap_or(0);
                        let val = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::SharedPreferences { values, .. } => match values.get(&key) {
                                    Some(BundleValue::Float(bits)) => *bits,
                                    _ => def_bits,
                                },
                                _ => def_bits,
                            }
                        } else {
                            def_bits
                        };
                        self.last_return_value = val;
                        self.last_return_string = None;
                        Ok(val)
                    }
                    "getAll" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let entries: Vec<(String, BundleValue)> = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::SharedPreferences { values, .. } => {
                                    values.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
                                }
                                _ => Vec::new(),
                            }
                        } else {
                            Vec::new()
                        };
                        let map_id = self.allocate_object("Ljava/util/HashMap;")?;
                        let mut converted: BTreeMap<String, u32> = BTreeMap::new();
                        for (k, v) in entries {
                            let val_id = match v {
                                BundleValue::String(s) => self.allocate_string(&s)?,
                                BundleValue::Int(i) => {
                                    let bid = self.allocate_object("Ljava/lang/Integer;")?;
                                    if let Ok(bo) = self.get_object_mut(bid) {
                                        bo.payload = ObjectPayload::BoxedInteger(i);
                                    }
                                    bid
                                }
                                BundleValue::Long(l) => {
                                    let bid = self.allocate_object("Ljava/lang/Long;")?;
                                    if let Ok(bo) = self.get_object_mut(bid) {
                                        bo.payload = ObjectPayload::BoxedLong(l);
                                    }
                                    bid
                                }
                                BundleValue::Boolean(b) => {
                                    let bid = self.allocate_object("Ljava/lang/Boolean;")?;
                                    if let Ok(bo) = self.get_object_mut(bid) {
                                        bo.payload = ObjectPayload::BoxedBoolean(b);
                                    }
                                    bid
                                }
                                BundleValue::Float(bits) => {
                                    let bid = self.allocate_object("Ljava/lang/Float;")?;
                                    if let Ok(bo) = self.get_object_mut(bid) {
                                        bo.set_field(0, bits);
                                    }
                                    bid
                                }
                                BundleValue::Bundle(_)
                                | BundleValue::StringArrayList(_)
                                | BundleValue::Parcelable(_)
                                | BundleValue::Serializable(_) => 0,
                            };
                            converted.insert(k, val_id);
                        }
                        if let Ok(mo) = self.get_object_mut(map_id) {
                            mo.payload = ObjectPayload::HashMap(converted);
                        }
                        self.last_return_value = map_id;
                        self.last_return_string = None;
                        Ok(map_id)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "android/content/SharedPreferences$Editor" => {
                match method_name {
                    "putString" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let key_shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                            self.string_registers[arg_registers[1]].as_deref()
                        } else { None };
                        let key = self.resolve_string_arg(dex, arg_values.get(1).copied().unwrap_or(0), key_shadow).unwrap_or_default();
                        let val_shadow = if arg_registers.len() > 2 && arg_registers[2] < self.string_registers.len() {
                            self.string_registers[arg_registers[2]].as_deref()
                        } else { None };
                        let val = self.resolve_string_arg(dex, arg_values.get(2).copied().unwrap_or(0), val_shadow).unwrap_or_default();
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SharedPreferencesEditor { staged, .. } = &mut obj.payload {
                                staged.insert(key, Some(BundleValue::String(val)));
                            }
                        }
                        self.last_return_value = receiver_id;
                        self.last_return_string = None;
                        Ok(receiver_id)
                    }
                    "putInt" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let key_shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                            self.string_registers[arg_registers[1]].as_deref()
                        } else { None };
                        let key = self.resolve_string_arg(dex, arg_values.get(1).copied().unwrap_or(0), key_shadow).unwrap_or_default();
                        let val = arg_values.get(2).copied().unwrap_or(0) as i32;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SharedPreferencesEditor { staged, .. } = &mut obj.payload {
                                staged.insert(key, Some(BundleValue::Int(val)));
                            }
                        }
                        self.last_return_value = receiver_id;
                        self.last_return_string = None;
                        Ok(receiver_id)
                    }
                    "putLong" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let key_shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                            self.string_registers[arg_registers[1]].as_deref()
                        } else { None };
                        let key = self.resolve_string_arg(dex, arg_values.get(1).copied().unwrap_or(0), key_shadow).unwrap_or_default();
                        let lo = arg_values.get(2).copied().unwrap_or(0) as u64;
                        let hi = arg_values.get(3).copied().unwrap_or(0) as u64;
                        let val = ((hi << 32) | lo) as i64;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SharedPreferencesEditor { staged, .. } = &mut obj.payload {
                                staged.insert(key, Some(BundleValue::Long(val)));
                            }
                        }
                        self.last_return_value = receiver_id;
                        self.last_return_string = None;
                        Ok(receiver_id)
                    }
                    "putBoolean" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let key_shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                            self.string_registers[arg_registers[1]].as_deref()
                        } else { None };
                        let key = self.resolve_string_arg(dex, arg_values.get(1).copied().unwrap_or(0), key_shadow).unwrap_or_default();
                        let val = arg_values.get(2).copied().unwrap_or(0) != 0;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SharedPreferencesEditor { staged, .. } = &mut obj.payload {
                                staged.insert(key, Some(BundleValue::Boolean(val)));
                            }
                        }
                        self.last_return_value = receiver_id;
                        self.last_return_string = None;
                        Ok(receiver_id)
                    }
                    "putFloat" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let bits = arg_values.get(2).copied().unwrap_or(0);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SharedPreferencesEditor { staged, .. } = &mut obj.payload {
                                staged.insert(key, Some(BundleValue::Float(bits)));
                            }
                        }
                        self.last_return_value = receiver_id;
                        self.last_return_string = None;
                        Ok(receiver_id)
                    }
                    "remove" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let key_shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                            self.string_registers[arg_registers[1]].as_deref()
                        } else { None };
                        let key = self.resolve_string_arg(dex, arg_values.get(1).copied().unwrap_or(0), key_shadow).unwrap_or_default();
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SharedPreferencesEditor { staged, .. } = &mut obj.payload {
                                staged.insert(key, None);
                            }
                        }
                        self.last_return_value = receiver_id;
                        self.last_return_string = None;
                        Ok(receiver_id)
                    }
                    "clear" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SharedPreferencesEditor { clear_staged, staged, .. } = &mut obj.payload {
                                *clear_staged = true;
                                staged.clear();
                            }
                        }
                        self.last_return_value = receiver_id;
                        self.last_return_string = None;
                        Ok(receiver_id)
                    }
                    "apply" | "commit" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let (target_pref, staged_muts, do_clear) = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::SharedPreferencesEditor { pref_name, staged, clear_staged } => {
                                    (pref_name.clone(), staged.clone(), *clear_staged)
                                }
                                _ => (String::new(), BTreeMap::new(), false),
                            }
                        } else {
                            (String::new(), BTreeMap::new(), false)
                        };

                        let mut persisted_snapshot: Option<(String, BTreeMap<String, BundleValue>)> = None;
                        if let Some(sp_obj) = self.objects.iter_mut().find(|o| {
                            if let ObjectPayload::SharedPreferences { name, .. } = &o.payload {
                                name == &target_pref
                            } else {
                                false
                            }
                        }) {
                            if let ObjectPayload::SharedPreferences { name, values } = &mut sp_obj.payload {
                                if do_clear {
                                    values.clear();
                                }
                                for (k, v_opt) in staged_muts {
                                    match v_opt {
                                        Some(v) => { values.insert(k, v); }
                                        None => { values.remove(&k); }
                                    }
                                }
                                persisted_snapshot = Some((name.clone(), values.clone()));
                            }
                        }
                        if let Some((name, values)) = persisted_snapshot {
                            self.save_shared_prefs_to_vfs(&name, &values);
                        }

                        let ret = if method_name == "commit" { 1 } else { 0 };
                        self.last_return_value = ret;
                        self.last_return_string = None;
                        Ok(ret)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/io/File" => {
                match method_name {
                    "<init>" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let path = if arg_values.len() > 2 {
                            let parent = self.get_string_payload(arg_values[1]).unwrap_or_default();
                            let shadow = if arg_registers.len() > 2 && arg_registers[2] < self.string_registers.len() {
                                self.string_registers[arg_registers[2]].as_deref()
                            } else { None };
                            let child = self.resolve_string_arg(dex, arg_values[2], shadow).unwrap_or_default();
                            if parent.ends_with('/') {
                                alloc::format!("{}{}", parent, child)
                            } else {
                                alloc::format!("{}/{}", parent, child)
                            }
                        } else if arg_values.len() > 1 {
                            let shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                                self.string_registers[arg_registers[1]].as_deref()
                            } else { None };
                            self.resolve_string_arg(dex, arg_values[1], shadow).unwrap_or_default()
                        } else {
                            String::new()
                        };
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::File { path };
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "getPath" | "getAbsolutePath" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let path = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::File { path } => path.clone(),
                                _ => String::new(),
                            }
                        } else { String::new() };
                        let id = self.allocate_string(&path)?;
                        self.last_return_value = id;
                        self.last_return_string = Some(path);
                        Ok(id)
                    }
                    "getName" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let path = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::File { path } => path.clone(),
                                _ => String::new(),
                            }
                        } else { String::new() };
                        let name = path.rsplit('/').next().unwrap_or(&path);
                        let id = self.allocate_string(name)?;
                        self.last_return_value = id;
                        self.last_return_string = Some(String::from(name));
                        Ok(id)
                    }
                    "exists" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let path = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::File { path } => path.clone(),
                                _ => String::new(),
                            }
                        } else { String::new() };
                        let caller = self.require_caller_context()?;
                        let exists = if super::vfs::ANDROID_SANDBOX_FS.lock().exists_as(&caller, &path) { 1 } else { 0 };
                        self.last_return_value = exists;
                        self.last_return_string = None;
                        Ok(exists)
                    }
                    "isDirectory" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let path = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::File { path } => path.clone(),
                                _ => String::new(),
                            }
                        } else { String::new() };
                        let caller = self.require_caller_context()?;
                        let is_dir = if super::vfs::ANDROID_SANDBOX_FS.lock().is_directory_as(&caller, &path) { 1 } else { 0 };
                        self.last_return_value = is_dir;
                        self.last_return_string = None;
                        Ok(is_dir)
                    }
                    "isFile" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let path = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::File { path } => path.clone(),
                                _ => String::new(),
                            }
                        } else { String::new() };
                        let caller = self.require_caller_context()?;
                        let mut fs = super::vfs::ANDROID_SANDBOX_FS.lock();
                        let is_file = if fs.exists_as(&caller, &path) && !fs.is_directory_as(&caller, &path) { 1 } else { 0 };
                        self.last_return_value = is_file;
                        self.last_return_string = None;
                        Ok(is_file)
                    }
                    "length" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let path = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::File { path } => path.clone(),
                                _ => String::new(),
                            }
                        } else { String::new() };
                        let caller = self.require_caller_context()?;
                        let len = super::vfs::ANDROID_SANDBOX_FS.lock().open_read_as(&caller, &path).map(|d| d.len() as u64).unwrap_or(0);
                        self.last_return_value = (len & 0xFFFFFFFF) as u32;
                        self.last_return_wide_hi = ((len >> 32) & 0xFFFFFFFF) as u32;
                        self.last_return_string = None;
                        Ok(self.last_return_value)
                    }
                    "delete" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let path = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::File { path } => path.clone(),
                                _ => String::new(),
                            }
                        } else { String::new() };
                        let caller = self.require_caller_context()?;
                        let ok = match super::vfs::ANDROID_SANDBOX_FS.lock().delete_file_as(&caller, &path) {
                            Ok(deleted) => if deleted { 1 } else { 0 },
                            Err(_) => 0,
                        };
                        self.last_return_value = ok;
                        self.last_return_string = None;
                        Ok(ok)
                    }
                    "list" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let path = if let Ok(obj) = self.get_object(receiver_id) {
                            match &obj.payload {
                                ObjectPayload::File { path } => path.clone(),
                                _ => String::new(),
                            }
                        } else { String::new() };
                        let caller = self.require_caller_context()?;
                        let entries = super::vfs::ANDROID_SANDBOX_FS.lock().list_directory_as(&caller, &path).unwrap_or_default();
                        let arr_id = self.allocate_array("[Ljava/lang/String;", entries.len())?;
                        for (i, entry) in entries.into_iter().enumerate() {
                            let s_id = self.allocate_string(&entry)?;
                            if let Ok(arr_obj) = self.get_object_mut(arr_id) {
                                if let Some(elems) = arr_obj.array_elements.as_mut() {
                                    if i < elems.len() { elems[i] = s_id; }
                                }
                            }
                        }
                        self.last_return_value = arr_id;
                        self.last_return_string = None;
                        Ok(arr_id)
                    }
                    "getParent" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let path = match self.get_object(receiver_id) {
                            Ok(obj) => match &obj.payload {
                                ObjectPayload::File { path } => path.clone(),
                                _ => String::new(),
                            },
                            Err(_) => String::new(),
                        };
                        let trimmed = path.trim_end_matches('/');
                        let parent = match trimmed.rfind('/') {
                            Some(0) => Some("/"),
                            Some(idx) => Some(&trimmed[..idx]),
                            None => None,
                        };
                        if let Some(p) = parent {
                            let id = self.allocate_string(p)?;
                            self.last_return_value = id;
                            self.last_return_string = Some(String::from(p));
                            Ok(id)
                        } else {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(0)
                        }
                    }
                    "mkdir" | "mkdirs" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let path = match self.get_object(receiver_id) {
                            Ok(obj) => match &obj.payload {
                                ObjectPayload::File { path } => path.clone(),
                                _ => String::new(),
                            },
                            Err(_) => String::new(),
                        };
                        let caller = self.require_caller_context()?;
                        let mut fs = super::vfs::ANDROID_SANDBOX_FS.lock();
                        let created = if method_name == "mkdirs" {
                            let mut any_created = false;
                            let mut accum = String::new();
                            for part in path.split('/').filter(|s| !s.is_empty()) {
                                accum.push('/');
                                accum.push_str(part);
                                if let Ok(c) = fs.create_directory_as(&caller, &accum) {
                                    any_created |= c;
                                }
                            }
                            if any_created { 1 } else { 0 }
                        } else {
                            match fs.create_directory_as(&caller, &path) {
                                Ok(true) => 1,
                                _ => 0,
                            }
                        };
                        self.last_return_value = created;
                        self.last_return_string = None;
                        Ok(created)
                    }
                    "createNewFile" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let path = match self.get_object(receiver_id) {
                            Ok(obj) => match &obj.payload {
                                ObjectPayload::File { path } => path.clone(),
                                _ => String::new(),
                            },
                            Err(_) => String::new(),
                        };
                        let caller = self.require_caller_context()?;
                        let mut fs = super::vfs::ANDROID_SANDBOX_FS.lock();
                        let created = if fs.exists_as(&caller, &path) {
                            0
                        } else {
                            match fs.open_write_as(&caller, &path, &[]) {
                                Ok(()) => 1,
                                Err(super::vfs::AndroidFsError::PermissionDenied) => {
                                    return Err(DalvikVmError::SecurityViolationForbiddenApi);
                                }
                                Err(_) => 0,
                            }
                        };
                        self.last_return_value = created;
                        self.last_return_string = None;
                        Ok(created)
                    }
                    "canRead" | "canWrite" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let path = match self.get_object(receiver_id) {
                            Ok(obj) => match &obj.payload {
                                ObjectPayload::File { path } => path.clone(),
                                _ => String::new(),
                            },
                            Err(_) => String::new(),
                        };
                        let caller = self.require_caller_context()?;
                        let mut fs = super::vfs::ANDROID_SANDBOX_FS.lock();
                        let allowed = if fs.exists_as(&caller, &path) {
                            if method_name == "canRead" {
                                fs.open_read_as(&caller, &path).is_ok()
                            } else {
                                !fs.is_directory_as(&caller, &path)
                            }
                        } else {
                            false
                        };
                        let res = if allowed { 1 } else { 0 };
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/io/FileInputStream" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "<init>" => {
                        let arg1 = arg_values.get(1).copied().unwrap_or(0);
                        let path = if let Ok(ObjectPayload::File { path }) = self.get_object(arg1).map(|o| &o.payload) {
                            path.clone()
                        } else {
                            self.resolve_view_string_arg(dex, arg_registers, arg_values, 1)
                        };
                        let caller = self.require_caller_context()?;
                        {
                            let mut fs = super::vfs::ANDROID_SANDBOX_FS.lock();
                            match fs.open_read_as(&caller, &path) {
                                Ok(_) => {}
                                Err(super::vfs::AndroidFsError::NotFound) => {
                                    return Err(self.throw_exception("Ljava/io/FileNotFoundException;", Some(&path)));
                                }
                                Err(super::vfs::AndroidFsError::PermissionDenied) => {
                                    return Err(DalvikVmError::SecurityViolationForbiddenApi);
                                }
                                Err(_) => {
                                    return Err(self.throw_exception("Ljava/io/IOException;", Some("Invalid path")));
                                }
                            }
                        }
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::FileInputStream { path, offset: 0, closed: false };
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "read" => {
                        let (path, offset, closed) = match self.get_object(receiver_id)?.payload.clone() {
                            ObjectPayload::FileInputStream { path, offset, closed } => (path, offset, closed),
                            _ => return Err(DalvikVmError::InvalidBytecode),
                        };
                        if closed {
                            return Err(self.throw_exception("Ljava/io/IOException;", Some("Stream closed")));
                        }
                        let caller = self.require_caller_context()?;
                        let data = {
                            let mut fs = super::vfs::ANDROID_SANDBOX_FS.lock();
                            fs.open_read_as(&caller, &path)
                                .map(|d| d.to_vec())
                                .map_err(|_| self.throw_exception("Ljava/io/IOException;", Some("Read failed")))?
                        };
                        if arg_values.len() == 1 {
                            let ret = if offset < data.len() {
                                let b = data[offset] as u32;
                                if let Ok(obj) = self.get_object_mut(receiver_id) {
                                    if let ObjectPayload::FileInputStream { offset: off, .. } = &mut obj.payload {
                                        *off = offset + 1;
                                    }
                                }
                                b
                            } else {
                                (-1i32) as u32
                            };
                            self.last_return_value = ret;
                            self.last_return_string = None;
                            Ok(ret)
                        } else {
                            let arr_id = arg_values.get(1).copied().unwrap_or(0);
                            if arr_id == 0 {
                                return Err(self.throw_npe(Some("Null buffer in FileInputStream.read")));
                            }
                            let arr_len = self.get_object(arr_id)?.array_elements.as_ref().map(|e| e.len()).unwrap_or(0);
                            let (dst_off, req_len) = if arg_values.len() >= 4 {
                                (arg_values[2] as usize, arg_values[3] as usize)
                            } else {
                                (0, arr_len)
                            };
                            if dst_off.saturating_add(req_len) > arr_len {
                                return Err(self.throw_oob(Some("Buffer out of bounds in FileInputStream.read")));
                            }
                            if offset >= data.len() {
                                let ret = (-1i32) as u32;
                                self.last_return_value = ret;
                                self.last_return_string = None;
                                return Ok(ret);
                            }
                            let n = req_len.min(data.len() - offset);
                            if let Ok(arr_obj) = self.get_object_mut(arr_id) {
                                if let Some(elems) = arr_obj.array_elements.as_mut() {
                                    for i in 0..n {
                                        elems[dst_off + i] = data[offset + i] as u32;
                                    }
                                }
                            }
                            if let Ok(obj) = self.get_object_mut(receiver_id) {
                                if let ObjectPayload::FileInputStream { offset: off, .. } = &mut obj.payload {
                                    *off = offset + n;
                                }
                            }
                            let ret = n as u32;
                            self.last_return_value = ret;
                            self.last_return_string = None;
                            Ok(ret)
                        }
                    }
                    "available" => {
                        let (path, offset, closed) = match self.get_object(receiver_id)?.payload.clone() {
                            ObjectPayload::FileInputStream { path, offset, closed } => (path, offset, closed),
                            _ => return Err(DalvikVmError::InvalidBytecode),
                        };
                        if closed {
                            return Err(self.throw_exception("Ljava/io/IOException;", Some("Stream closed")));
                        }
                        let caller = self.require_caller_context()?;
                        let len = super::vfs::ANDROID_SANDBOX_FS
                            .lock()
                            .open_read_as(&caller, &path)
                            .map(|d| d.len())
                            .unwrap_or(0);
                        let avail = len.saturating_sub(offset) as u32;
                        self.last_return_value = avail;
                        self.last_return_string = None;
                        Ok(avail)
                    }
                    "close" => {
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::FileInputStream { closed, .. } = &mut obj.payload {
                                *closed = true;
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/io/FileOutputStream" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "<init>" => {
                        let arg1 = arg_values.get(1).copied().unwrap_or(0);
                        let path = if let Ok(ObjectPayload::File { path }) = self.get_object(arg1).map(|o| &o.payload) {
                            path.clone()
                        } else {
                            self.resolve_view_string_arg(dex, arg_registers, arg_values, 1)
                        };
                        let append = arg_values.get(2).copied().unwrap_or(0) != 0;
                        let caller = self.require_caller_context()?;
                        let initial_buf = {
                            let mut fs = super::vfs::ANDROID_SANDBOX_FS.lock();
                            let existing = if append {
                                fs.open_read_as(&caller, &path).map(|d| d.to_vec()).unwrap_or_default()
                            } else {
                                Vec::new()
                            };
                            match fs.open_write_as(&caller, &path, &existing) {
                                Ok(()) => existing,
                                Err(super::vfs::AndroidFsError::PermissionDenied) => {
                                    return Err(DalvikVmError::SecurityViolationForbiddenApi);
                                }
                                Err(_) => {
                                    return Err(self.throw_exception("Ljava/io/IOException;", Some("Cannot open output stream")));
                                }
                            }
                        };
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::FileOutputStream { path, buffer: initial_buf, closed: false };
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "write" => {
                        let closed = match &self.get_object(receiver_id)?.payload {
                            ObjectPayload::FileOutputStream { closed, .. } => *closed,
                            _ => return Err(DalvikVmError::InvalidBytecode),
                        };
                        if closed {
                            return Err(self.throw_exception("Ljava/io/IOException;", Some("Stream closed")));
                        }
                        if arg_values.len() == 2 {
                            let arg1 = arg_values[1];
                            let maybe_bytes = self.get_object(arg1).ok().and_then(|o| o.array_elements.clone());
                            if let Some(elems) = maybe_bytes {
                                if let Ok(obj) = self.get_object_mut(receiver_id) {
                                    if let ObjectPayload::FileOutputStream { buffer, .. } = &mut obj.payload {
                                        for e in elems {
                                            buffer.push((e & 0xFF) as u8);
                                        }
                                    }
                                }
                            } else if let Ok(obj) = self.get_object_mut(receiver_id) {
                                if let ObjectPayload::FileOutputStream { buffer, .. } = &mut obj.payload {
                                    buffer.push((arg1 & 0xFF) as u8);
                                }
                            }
                        } else if arg_values.len() >= 4 {
                            let arr_id = arg_values[1];
                            let src_off = arg_values[2] as usize;
                            let len = arg_values[3] as usize;
                            let elems = self
                                .get_object(arr_id)?
                                .array_elements
                                .clone()
                                .ok_or(DalvikVmError::NullPointerDereference)?;
                            if src_off.saturating_add(len) > elems.len() {
                                return Err(self.throw_oob(Some("Buffer out of bounds in FileOutputStream.write")));
                            }
                            if let Ok(obj) = self.get_object_mut(receiver_id) {
                                if let ObjectPayload::FileOutputStream { buffer, .. } = &mut obj.payload {
                                    for &e in &elems[src_off..src_off + len] {
                                        buffer.push((e & 0xFF) as u8);
                                    }
                                }
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "flush" | "close" => {
                        let (path, buffer, closed) = match self.get_object(receiver_id)?.payload.clone() {
                            ObjectPayload::FileOutputStream { path, buffer, closed } => (path, buffer, closed),
                            _ => return Err(DalvikVmError::InvalidBytecode),
                        };
                        if !closed {
                            let caller = self.require_caller_context()?;
                            super::vfs::ANDROID_SANDBOX_FS
                                .lock()
                                .open_write_as(&caller, &path, &buffer)
                                .map_err(|e| match e {
                                    super::vfs::AndroidFsError::PermissionDenied => DalvikVmError::SecurityViolationForbiddenApi,
                                    _ => self.throw_exception("Ljava/io/IOException;", Some("Flush failed")),
                                })?;
                            if method_name == "close" {
                                if let Ok(obj) = self.get_object_mut(receiver_id) {
                                    if let ObjectPayload::FileOutputStream { closed: c, .. } = &mut obj.payload {
                                        *c = true;
                                    }
                                }
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "android/os/Parcel" => {
                match method_name {
                    "obtain" => {
                        let p_id = self.allocate_object("Landroid/os/Parcel;")?;
                        if let Ok(obj) = self.get_object_mut(p_id) {
                            obj.payload = ObjectPayload::Parcel(Parcel::obtain());
                        }
                        self.last_return_value = p_id;
                        self.last_return_string = None;
                        Ok(p_id)
                    }
                    "recycle" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::Parcel(p) = &mut obj.payload {
                                p.recycle();
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "writeInt" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let val = arg_values.get(1).copied().unwrap_or(0) as i32;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::Parcel(p) = &mut obj.payload {
                                p.write_int(val);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "readInt" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let val = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::Parcel(p) = &mut obj.payload {
                                p.read_int().unwrap_or(0) as u32
                            } else { 0 }
                        } else { 0 };
                        self.last_return_value = val;
                        self.last_return_string = None;
                        Ok(val)
                    }
                    "writeLong" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let lo = arg_values.get(1).copied().unwrap_or(0) as u64;
                        let hi = arg_values.get(2).copied().unwrap_or(0) as u64;
                        let val = ((hi << 32) | lo) as i64;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::Parcel(p) = &mut obj.payload {
                                p.write_long(val);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "readLong" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let val = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::Parcel(p) = &mut obj.payload {
                                p.read_long().unwrap_or(0)
                            } else { 0 }
                        } else { 0 };
                        self.last_return_value = (val as u64 & 0xFFFFFFFF) as u32;
                        self.last_return_wide_hi = ((val as u64 >> 32) & 0xFFFFFFFF) as u32;
                        self.last_return_string = None;
                        Ok(self.last_return_value)
                    }
                    "writeFloat" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let bits = arg_values.get(1).copied().unwrap_or(0);
                        let val = f32::from_bits(bits);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::Parcel(p) = &mut obj.payload {
                                p.write_float(val);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "readFloat" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let val = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::Parcel(p) = &mut obj.payload {
                                p.read_float().unwrap_or(0.0).to_bits()
                            } else { 0 }
                        } else { 0 };
                        self.last_return_value = val;
                        self.last_return_string = None;
                        Ok(val)
                    }
                    "writeDouble" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let lo = arg_values.get(1).copied().unwrap_or(0) as u64;
                        let hi = arg_values.get(2).copied().unwrap_or(0) as u64;
                        let val = f64::from_bits((hi << 32) | lo);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::Parcel(p) = &mut obj.payload {
                                p.write_double(val);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "readDouble" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let val = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::Parcel(p) = &mut obj.payload {
                                p.read_double().unwrap_or(0.0).to_bits()
                            } else { 0 }
                        } else { 0 };
                        self.last_return_value = (val & 0xFFFFFFFF) as u32;
                        self.last_return_wide_hi = ((val >> 32) & 0xFFFFFFFF) as u32;
                        self.last_return_string = None;
                        Ok(self.last_return_value)
                    }
                    "writeString" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                            self.string_registers[arg_registers[1]].as_deref()
                        } else { None };
                        let s = if arg_values.len() > 1 {
                            self.resolve_string_arg(dex, arg_values[1], shadow).unwrap_or_default()
                        } else { String::new() };
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::Parcel(p) = &mut obj.payload {
                                p.write_string(&s);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "readString" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let opt_s = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::Parcel(p) = &mut obj.payload {
                                p.read_string()
                            } else { None }
                        } else { None };
                        if let Some(s) = opt_s {
                            let s_id = self.allocate_string(&s)?;
                            self.last_return_value = s_id;
                            self.last_return_string = Some(s);
                            Ok(s_id)
                        } else {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(0)
                        }
                    }
                    "dataSize" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let sz = if let Ok(obj) = self.get_object(receiver_id) {
                            if let ObjectPayload::Parcel(p) = &obj.payload {
                                p.data_size() as u32
                            } else { 0 }
                        } else { 0 };
                        self.last_return_value = sz;
                        self.last_return_string = None;
                        Ok(sz)
                    }
                    "dataPosition" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let pos = if let Ok(obj) = self.get_object(receiver_id) {
                            if let ObjectPayload::Parcel(p) = &obj.payload {
                                p.data_position() as u32
                            } else { 0 }
                        } else { 0 };
                        self.last_return_value = pos;
                        self.last_return_string = None;
                        Ok(pos)
                    }
                    "setDataPosition" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let pos = arg_values.get(1).copied().unwrap_or(0) as usize;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::Parcel(p) = &mut obj.payload {
                                p.set_data_position(pos);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/lang/Math" => {
                match method_name {
                    "min" => {
                        let a = arg_values.get(0).copied().unwrap_or(0) as i32;
                        let b = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let res = a.min(b) as u32;
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    "max" => {
                        let a = arg_values.get(0).copied().unwrap_or(0) as i32;
                        let b = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let res = a.max(b) as u32;
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    "abs" => {
                        let a = arg_values.get(0).copied().unwrap_or(0) as i32;
                        let res = a.abs() as u32;
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    "sqrt" => {
                        let lo = arg_values.get(0).copied().unwrap_or(0) as u64;
                        let hi = arg_values.get(1).copied().unwrap_or(0) as u64;
                        let val = f64::from_bits((hi << 32) | lo);
                        let root = soft_sqrt(val);
                        let bits = root.to_bits();
                        self.last_return_value = (bits & 0xFFFFFFFF) as u32;
                        self.last_return_wide_hi = ((bits >> 32) & 0xFFFFFFFF) as u32;
                        self.last_return_string = None;
                        Ok(self.last_return_value)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/lang/System" => {
                match method_name {
                    "currentTimeMillis" => {
                        let ts = 1774300000000i64.wrapping_add(self.instructions_executed as i64);
                        self.last_return_value = (ts as u64 & 0xFFFFFFFF) as u32;
                        self.last_return_wide_hi = ((ts as u64 >> 32) & 0xFFFFFFFF) as u32;
                        self.last_return_string = None;
                        Ok(self.last_return_value)
                    }
                    "nanoTime" => {
                        let nt = 1774300000000000000i64.wrapping_add(self.instructions_executed as i64 * 100);
                        self.last_return_value = (nt as u64 & 0xFFFFFFFF) as u32;
                        self.last_return_wide_hi = ((nt as u64 >> 32) & 0xFFFFFFFF) as u32;
                        self.last_return_string = None;
                        Ok(self.last_return_value)
                    }
                    "arraycopy" => {
                        if arg_values.len() < 5 {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        let src_id = arg_values[0];
                        let src_pos = arg_values[1] as usize;
                        let dest_id = arg_values[2];
                        let dest_pos = arg_values[3] as usize;
                        let len = arg_values[4] as usize;
                        if src_id == 0 || dest_id == 0 {
                            return Err(self.throw_npe(Some("Null array in arraycopy")));
                        }
                        let src_slice: Vec<u32> = {
                            let src_obj = self.get_object(src_id)?;
                            let elems = src_obj.array_elements.as_ref().ok_or(DalvikVmError::NullPointerDereference)?;
                            if src_pos.checked_add(len).map_or(true, |end| end > elems.len()) {
                                return Err(self.throw_oob(Some("Source arraycopy index out of bounds")));
                            }
                            elems[src_pos..src_pos + len].to_vec()
                        };
                        {
                            let dest_obj = self.get_object_mut(dest_id)?;
                            let elems = dest_obj.array_elements.as_mut().ok_or(DalvikVmError::NullPointerDereference)?;
                            if dest_pos.checked_add(len).map_or(true, |end| end > elems.len()) {
                                return Err(self.throw_oob(Some("Destination arraycopy index out of bounds")));
                            }
                            elems[dest_pos..dest_pos + len].copy_from_slice(&src_slice);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "kotlin/jvm/internal/Intrinsics" => match method_name {
                "checkNotNullParameter"
                | "checkParameterIsNotNull"
                | "checkNotNullExpressionValue"
                | "checkExpressionValueIsNotNull"
                | "checkReturnedValueIsNotNull"
                | "checkNotNull" => {
                    let obj = arg_values.first().copied().unwrap_or(0);
                    if obj == 0 {
                        let param = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let msg = if param.is_empty() {
                            String::from("Null argument in Kotlin Intrinsics")
                        } else {
                            alloc::format!("Parameter specified as non-null is null: {}", param)
                        };
                        return Err(self.throw_npe(Some(&msg)));
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "stringPlus" => {
                    let s0 = if arg_values.first().copied().unwrap_or(0) == 0 {
                        String::from("null")
                    } else {
                        self.resolve_view_string_arg(dex, arg_registers, arg_values, 0)
                    };
                    let arg1 = arg_values.get(1).copied().unwrap_or(0);
                    let s1 = if arg1 == 0 {
                        String::from("null")
                    } else if let Some(s) = self.get_string_payload(arg1) {
                        s
                    } else {
                        alloc::format!("{}", arg1 as i32)
                    };
                    let combined = alloc::format!("{}{}", s0, s1);
                    let id = self.allocate_string(&combined)?;
                    self.last_return_value = id;
                    self.last_return_string = Some(combined);
                    Ok(id)
                }
                "compare" => {
                    let a = arg_values.first().copied().unwrap_or(0) as i32;
                    let b = arg_values.get(1).copied().unwrap_or(0) as i32;
                    let res = match a.cmp(&b) {
                        core::cmp::Ordering::Less => (-1i32) as u32,
                        core::cmp::Ordering::Equal => 0,
                        core::cmp::Ordering::Greater => 1,
                    };
                    self.last_return_value = res;
                    self.last_return_string = None;
                    Ok(res)
                }
                "throwNpe" => {
                    let msg = if arg_values.first().copied().unwrap_or(0) != 0 {
                        self.resolve_view_string_arg(dex, arg_registers, arg_values, 0)
                    } else {
                        String::from("KotlinNullPointerException")
                    };
                    Err(self.throw_npe(Some(&msg)))
                }
                "areEqual" => {
                    let a = arg_values.first().copied().unwrap_or(0);
                    let b = arg_values.get(1).copied().unwrap_or(0);
                    let eq = if a == b {
                        true
                    } else if a == 0 || b == 0 {
                        false
                    } else {
                        match (self.get_string_payload(a), self.get_string_payload(b)) {
                            (Some(sa), Some(sb)) => sa == sb,
                            _ => false,
                        }
                    };
                    let res = if eq { 1 } else { 0 };
                    self.last_return_value = res;
                    self.last_return_string = None;
                    Ok(res)
                }
                "throwUninitializedPropertyAccessException" => {
                    let prop = self.resolve_view_string_arg(dex, arg_registers, arg_values, 0);
                    let msg = alloc::format!("lateinit property {} has not been initialized", prop);
                    Err(self.throw_exception("Ljava/lang/IllegalStateException;", Some(&msg)))
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "java/util/Arrays" => match method_name {
                "asList" => {
                    let arr_id = arg_values.first().copied().unwrap_or(0);
                    if arr_id == 0 {
                        return Err(self.throw_npe(Some("Null array in Arrays.asList")));
                    }
                    let elems = self
                        .get_object(arr_id)?
                        .array_elements
                        .clone()
                        .ok_or(DalvikVmError::InvalidBytecode)?;
                    let list_id = self.allocate_object("Ljava/util/ArrayList;")?;
                    if let Ok(obj) = self.get_object_mut(list_id) {
                        obj.payload = ObjectPayload::ArrayList(elems);
                    }
                    self.last_return_value = list_id;
                    self.last_return_string = None;
                    Ok(list_id)
                }
                "copyOf" => {
                    let arr_id = arg_values.first().copied().unwrap_or(0);
                    if arr_id == 0 {
                        return Err(self.throw_npe(Some("Null array in Arrays.copyOf")));
                    }
                    let new_len_i = arg_values.get(1).copied().unwrap_or(0) as i32;
                    if new_len_i < 0 {
                        return Err(self.throw_exception("Ljava/lang/NegativeArraySizeException;", Some("Negative length")));
                    }
                    let new_len = (new_len_i as usize).min(65536);
                    let (desc, orig_elems) = {
                        let obj = self.get_object(arr_id)?;
                        (
                            obj.class_descriptor.clone(),
                            obj.array_elements.clone().ok_or(DalvikVmError::InvalidBytecode)?,
                        )
                    };
                    let new_arr = self.allocate_array(&desc, new_len)?;
                    if let Ok(obj) = self.get_object_mut(new_arr) {
                        if let Some(dst) = &mut obj.array_elements {
                            let n = orig_elems.len().min(new_len);
                            dst[..n].copy_from_slice(&orig_elems[..n]);
                        }
                    }
                    self.last_return_value = new_arr;
                    self.last_return_string = None;
                    Ok(new_arr)
                }
                "fill" => {
                    let arr_id = arg_values.first().copied().unwrap_or(0);
                    if arr_id == 0 {
                        return Err(self.throw_npe(Some("Null array in Arrays.fill")));
                    }
                    let (from, to, val) = if arg_values.len() >= 4 {
                        (
                            arg_values[1] as usize,
                            arg_values[2] as usize,
                            arg_values[3],
                        )
                    } else {
                        (0, usize::MAX, arg_values.get(1).copied().unwrap_or(0))
                    };
                    let obj = self.get_object_mut(arr_id)?;
                    let elems = obj.array_elements.as_mut().ok_or(DalvikVmError::InvalidBytecode)?;
                    let end = to.min(elems.len());
                    if from > end {
                        return Err(self.throw_exception("Ljava/lang/IllegalArgumentException;", Some("fromIndex > toIndex")));
                    }
                    for slot in &mut elems[from..end] {
                        *slot = val;
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "equals" => {
                    let a = arg_values.first().copied().unwrap_or(0);
                    let b = arg_values.get(1).copied().unwrap_or(0);
                    let eq = if a == b {
                        true
                    } else if a == 0 || b == 0 {
                        false
                    } else {
                        match (
                            self.get_object(a).ok().and_then(|o| o.array_elements.as_ref()),
                            self.get_object(b).ok().and_then(|o| o.array_elements.as_ref()),
                        ) {
                            (Some(ea), Some(eb)) => ea == eb,
                            _ => false,
                        }
                    };
                    let res = if eq { 1 } else { 0 };
                    self.last_return_value = res;
                    self.last_return_string = None;
                    Ok(res)
                }
                "toString" => {
                    let arr_id = arg_values.first().copied().unwrap_or(0);
                    let s = if arr_id == 0 {
                        String::from("null")
                    } else if let Some(elems) = self.get_object(arr_id).ok().and_then(|o| o.array_elements.as_ref()) {
                        let mut out = String::from("[");
                        for (i, &el) in elems.iter().enumerate() {
                            if i > 0 {
                                out.push_str(", ");
                            }
                            if let Some(txt) = self.get_string_payload(el) {
                                out.push_str(&txt);
                            } else {
                                let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{}", el as i32));
                            }
                        }
                        out.push(']');
                        out
                    } else {
                        String::from("[]")
                    };
                    let id = self.allocate_string(&s)?;
                    self.last_return_value = id;
                    self.last_return_string = Some(s);
                    Ok(id)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "java/util/Objects" => match method_name {
                "equals" => {
                    let a = arg_values.first().copied().unwrap_or(0);
                    let b = arg_values.get(1).copied().unwrap_or(0);
                    let eq = if a == b {
                        true
                    } else if a == 0 || b == 0 {
                        false
                    } else {
                        match (self.get_string_payload(a), self.get_string_payload(b)) {
                            (Some(sa), Some(sb)) => sa == sb,
                            _ => false,
                        }
                    };
                    let res = if eq { 1 } else { 0 };
                    self.last_return_value = res;
                    self.last_return_string = None;
                    Ok(res)
                }
                "requireNonNull" => {
                    let obj = arg_values.first().copied().unwrap_or(0);
                    if obj == 0 {
                        let msg = arg_values
                            .get(1)
                            .and_then(|_| self.resolve_arg_string(dex, arg_registers, arg_values, 1));
                        return Err(self.throw_npe(msg.as_deref().or(Some("Objects.requireNonNull"))));
                    }
                    self.last_return_value = obj;
                    self.last_return_string = self.get_string_payload(obj);
                    Ok(obj)
                }
                "hashCode" => {
                    let a = arg_values.first().copied().unwrap_or(0);
                    self.last_return_value = a;
                    self.last_return_string = None;
                    Ok(a)
                }
                "toString" => {
                    let a = arg_values.first().copied().unwrap_or(0);
                    let s = if a == 0 {
                        arg_values
                            .get(1)
                            .and_then(|_| self.resolve_arg_string(dex, arg_registers, arg_values, 1))
                            .unwrap_or_else(|| String::from("null"))
                    } else {
                        self.stringify_vm_object(a)
                    };
                    let sid = self.allocate_string(&s)?;
                    self.last_return_value = sid;
                    self.last_return_string = Some(s);
                    Ok(sid)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "java/util/Collections" => match method_name {
                "emptyList" => {
                    let list_id = self.allocate_object("Ljava/util/ArrayList;")?;
                    self.last_return_value = list_id;
                    self.last_return_string = None;
                    Ok(list_id)
                }
                "emptySet" => {
                    let set_id = self.allocate_object("Ljava/util/HashSet;")?;
                    self.last_return_value = set_id;
                    self.last_return_string = None;
                    Ok(set_id)
                }
                "emptyMap" => {
                    let map_id = self.allocate_object("Ljava/util/HashMap;")?;
                    self.last_return_value = map_id;
                    self.last_return_string = None;
                    Ok(map_id)
                }
                "singleton" => {
                    let item = arg_values.first().copied().unwrap_or(0);
                    let set_id = self.allocate_object("Ljava/util/HashSet;")?;
                    if let Ok(obj) = self.get_object_mut(set_id) {
                        obj.payload = ObjectPayload::ArrayList(alloc::vec![item]);
                    }
                    self.last_return_value = set_id;
                    self.last_return_string = None;
                    Ok(set_id)
                }
                "synchronizedMap" | "unmodifiableMap" => {
                    let map_id = arg_values.first().copied().unwrap_or(0);
                    if map_id == 0 {
                        return Err(self.throw_npe(Some("Null map in Collections")));
                    }
                    self.last_return_value = map_id;
                    self.last_return_string = None;
                    Ok(map_id)
                }
                "unmodifiableSet" => {
                    let set_id = arg_values.first().copied().unwrap_or(0);
                    if set_id == 0 {
                        return Err(self.throw_npe(Some("Null set in Collections")));
                    }
                    self.last_return_value = set_id;
                    self.last_return_string = None;
                    Ok(set_id)
                }
                "singletonList" => {
                    let item = arg_values.first().copied().unwrap_or(0);
                    let list_id = self.allocate_object("Ljava/util/ArrayList;")?;
                    if let Ok(obj) = self.get_object_mut(list_id) {
                        obj.payload = ObjectPayload::ArrayList(alloc::vec![item]);
                    }
                    self.last_return_value = list_id;
                    self.last_return_string = None;
                    Ok(list_id)
                }
                "unmodifiableList" => {
                    let src_id = arg_values.first().copied().unwrap_or(0);
                    if src_id == 0 {
                        return Err(self.throw_npe(Some("Null list in Collections.unmodifiableList")));
                    }
                    let elems = match &self.get_object(src_id)?.payload {
                        ObjectPayload::ArrayList(v) => v.clone(),
                        _ => return Err(DalvikVmError::InvalidBytecode),
                    };
                    let list_id = self.allocate_object("Ljava/util/ArrayList;")?;
                    if let Ok(obj) = self.get_object_mut(list_id) {
                        obj.payload = ObjectPayload::ArrayList(elems);
                    }
                    self.last_return_value = list_id;
                    self.last_return_string = None;
                    Ok(list_id)
                }
                "reverse" => {
                    let list_id = arg_values.first().copied().unwrap_or(0);
                    if list_id == 0 {
                        return Err(self.throw_npe(Some("Null list in Collections.reverse")));
                    }
                    if let ObjectPayload::ArrayList(v) = &mut self.get_object_mut(list_id)?.payload {
                        v.reverse();
                    } else {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "sort" => {
                    let list_id = arg_values.first().copied().unwrap_or(0);
                    if list_id == 0 {
                        return Err(self.throw_npe(Some("Null list in Collections.sort")));
                    }
                    let elems = match &self.get_object(list_id)?.payload {
                        ObjectPayload::ArrayList(v) => v.clone(),
                        _ => return Err(DalvikVmError::InvalidBytecode),
                    };
                    let mut keyed: Vec<(Option<String>, u32)> = elems
                        .into_iter()
                        .map(|id| (self.get_string_payload(id), id))
                        .collect();
                    keyed.sort_by(|(sa, ia), (sb, ib)| match (sa, sb) {
                        (Some(a), Some(b)) => a.cmp(b),
                        _ => (*ia as i32).cmp(&(*ib as i32)),
                    });
                    let sorted: Vec<u32> = keyed.into_iter().map(|(_, id)| id).collect();
                    if let ObjectPayload::ArrayList(v) = &mut self.get_object_mut(list_id)?.payload {
                        *v = sorted;
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/text/TextUtils" => match method_name {
                "isEmpty" => {
                    let arg0 = arg_values.first().copied().unwrap_or(0);
                    let shadow = arg_registers
                        .first()
                        .copied()
                        .and_then(|r| self.string_registers.get(r))
                        .and_then(|s| s.as_deref());
                    let empty = if let Some(s) = shadow {
                        s.is_empty()
                    } else if arg0 == 0 {
                        true
                    } else {
                        self.get_string_payload(arg0).map(|s| s.is_empty()).unwrap_or(false)
                    };
                    let res = if empty { 1 } else { 0 };
                    self.last_return_value = res;
                    self.last_return_string = None;
                    Ok(res)
                }
                "equals" => {
                    let a = arg_values.first().copied().unwrap_or(0);
                    let b = arg_values.get(1).copied().unwrap_or(0);
                    let eq = if a == b {
                        true
                    } else if a == 0 || b == 0 {
                        false
                    } else {
                        match (self.get_string_payload(a), self.get_string_payload(b)) {
                            (Some(sa), Some(sb)) => sa == sb,
                            _ => false,
                        }
                    };
                    let res = if eq { 1 } else { 0 };
                    self.last_return_value = res;
                    self.last_return_string = None;
                    Ok(res)
                }
                "join" => {
                    const MAX_TEXTUTILS_JOIN_BYTES: usize = 256 * 1024;
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let delimiter = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 0)
                        .unwrap_or_else(|| String::from("null"));
                    let tokens_id = arg_values[1];
                    if tokens_id == 0 {
                        return Err(self.throw_npe(Some("Null tokens in TextUtils.join")));
                    }
                    let item_ids: Vec<u32> = {
                        let obj = self.get_object(tokens_id)?;
                        if let ObjectPayload::ArrayList(items) = &obj.payload {
                            items.clone()
                        } else if let Some(elems) = &obj.array_elements {
                            elems.clone()
                        } else {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                    };
                    let mut out = String::new();
                    for (idx, item_id) in item_ids.into_iter().enumerate() {
                        if idx > 0 {
                            if out.len().saturating_add(delimiter.len()) > MAX_TEXTUTILS_JOIN_BYTES {
                                return Err(DalvikVmError::ObjectHeapLimitExceeded);
                            }
                            out.push_str(&delimiter);
                        }
                        let part = self.stringify_vm_object(item_id);
                        if out.len().saturating_add(part.len()) > MAX_TEXTUTILS_JOIN_BYTES {
                            return Err(DalvikVmError::ObjectHeapLimitExceeded);
                        }
                        out.push_str(&part);
                    }
                    let id = self.allocate_string(&out)?;
                    self.last_return_value = id;
                    self.last_return_string = Some(out);
                    Ok(id)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/graphics/Color" => match method_name {
                "parseColor" => {
                    if arg_values.is_empty() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    if arg_values[0] == 0
                        && arg_registers
                            .first()
                            .and_then(|&r| self.string_registers.get(r))
                            .and_then(|s| s.as_deref())
                            .is_none()
                    {
                        return Err(self.throw_exception(
                            "Ljava/lang/IllegalArgumentException;",
                            Some("Unknown color"),
                        ));
                    }
                    let color_str = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 0)
                        .ok_or_else(|| {
                            self.throw_exception(
                                "Ljava/lang/IllegalArgumentException;",
                                Some("Unknown color"),
                            )
                        })?;
                    let color = android_parse_color(&color_str).map_err(|msg| {
                        self.throw_exception("Ljava/lang/IllegalArgumentException;", Some(msg))
                    })?;
                    self.last_return_value = color;
                    self.last_return_string = None;
                    Ok(color)
                }
                "argb" => {
                    if arg_values.len() < 4 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let color = ((arg_values[0] & 0xFF) << 24)
                        | ((arg_values[1] & 0xFF) << 16)
                        | ((arg_values[2] & 0xFF) << 8)
                        | (arg_values[3] & 0xFF);
                    self.last_return_value = color;
                    self.last_return_string = None;
                    Ok(color)
                }
                "rgb" => {
                    if arg_values.len() < 3 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let color = 0xFF00_0000
                        | ((arg_values[0] & 0xFF) << 16)
                        | ((arg_values[1] & 0xFF) << 8)
                        | (arg_values[2] & 0xFF);
                    self.last_return_value = color;
                    self.last_return_string = None;
                    Ok(color)
                }
                "alpha" => {
                    if arg_values.is_empty() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let c = (arg_values[0] >> 24) & 0xFF;
                    self.last_return_value = c;
                    self.last_return_string = None;
                    Ok(c)
                }
                "red" => {
                    if arg_values.is_empty() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let c = (arg_values[0] >> 16) & 0xFF;
                    self.last_return_value = c;
                    self.last_return_string = None;
                    Ok(c)
                }
                "green" => {
                    if arg_values.is_empty() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let c = (arg_values[0] >> 8) & 0xFF;
                    self.last_return_value = c;
                    self.last_return_string = None;
                    Ok(c)
                }
                "blue" => {
                    if arg_values.is_empty() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let c = arg_values[0] & 0xFF;
                    self.last_return_value = c;
                    self.last_return_string = None;
                    Ok(c)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/widget/Toast" => match method_name {
                "<init>" => {
                    let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                    if receiver_id == 0 {
                        return Err(self.throw_npe(Some("Null receiver in Toast.<init>")));
                    }
                    if let Ok(obj) = self.get_object_mut(receiver_id) {
                        obj.payload = ObjectPayload::Toast {
                            text: String::new(),
                            duration: 0,
                            cancelled: false,
                        };
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "makeText" => {
                    if arg_values.len() < 3 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    if arg_values[0] == 0 {
                        return Err(self.throw_npe(Some("Null Context in Toast.makeText")));
                    }
                    let text = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .or_else(|| self.resolve_resource_string(arg_values[1]))
                        .unwrap_or_default();
                    let duration = arg_values[2] as i32;
                    let toast_id = self.allocate_object("Landroid/widget/Toast;")?;
                    if let Ok(obj) = self.get_object_mut(toast_id) {
                        obj.payload = ObjectPayload::Toast {
                            text,
                            duration,
                            cancelled: false,
                        };
                    }
                    self.last_return_value = toast_id;
                    self.last_return_string = None;
                    Ok(toast_id)
                }
                "setText" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    if receiver_id == 0 {
                        return Err(self.throw_npe(Some("Null receiver in Toast.setText")));
                    }
                    let new_text = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .or_else(|| self.resolve_resource_string(arg_values[1]))
                        .unwrap_or_default();
                    match &mut self.get_object_mut(receiver_id)?.payload {
                        ObjectPayload::Toast { text, .. } => {
                            *text = new_text;
                        }
                        _ => return Err(DalvikVmError::InvalidBytecode),
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "setDuration" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    if receiver_id == 0 {
                        return Err(self.throw_npe(Some("Null receiver in Toast.setDuration")));
                    }
                    let new_dur = arg_values[1] as i32;
                    match &mut self.get_object_mut(receiver_id)?.payload {
                        ObjectPayload::Toast { duration, .. } => {
                            *duration = new_dur;
                        }
                        _ => return Err(DalvikVmError::InvalidBytecode),
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "show" => {
                    const MAX_SHOWN_TOASTS: usize = 64;
                    const MAX_TOAST_TEXT_BYTES: usize = 512;
                    let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                    if receiver_id == 0 {
                        return Err(self.throw_npe(Some("Null receiver in Toast.show")));
                    }
                    let (raw_text, duration) = match &mut self.get_object_mut(receiver_id)?.payload {
                        ObjectPayload::Toast { text, duration, cancelled } => {
                            *cancelled = false;
                            (text.clone(), *duration)
                        }
                        _ => return Err(DalvikVmError::InvalidBytecode),
                    };
                    let mut bounded_text = String::new();
                    for ch in raw_text.chars() {
                        if bounded_text.len().saturating_add(ch.len_utf8()) > MAX_TOAST_TEXT_BYTES {
                            break;
                        }
                        bounded_text.push(ch);
                    }
                    if self.shown_toasts.len() >= MAX_SHOWN_TOASTS {
                        self.shown_toasts.remove(0);
                    }
                    self.shown_toasts.push(ShownToast {
                        toast_id: receiver_id,
                        text: bounded_text,
                        duration,
                    });
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "cancel" => {
                    let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                    if receiver_id == 0 {
                        return Err(self.throw_npe(Some("Null receiver in Toast.cancel")));
                    }
                    match &mut self.get_object_mut(receiver_id)?.payload {
                        ObjectPayload::Toast { cancelled, .. } => {
                            *cancelled = true;
                        }
                        _ => return Err(DalvikVmError::InvalidBytecode),
                    }
                    self.shown_toasts.retain(|t| t.toast_id != receiver_id);
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/util/Log" => match method_name {
                "isLoggable" => {
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "v" | "d" | "i" | "w" | "e" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    const MAX_VM_LOG_ENTRIES: usize = 64;
                    const MAX_VM_LOG_LINE_BYTES: usize = 512;
                    let level = match method_name {
                        "v" => "V",
                        "d" => "D",
                        "i" => "I",
                        "w" => "W",
                        "e" => "E",
                        _ => "I",
                    };
                    let tag = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 0)
                        .unwrap_or_default();
                    let msg = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let formatted = if tag.is_empty() {
                        alloc::format!("[ANDROID][LOG][{}] {}", level, msg)
                    } else {
                        alloc::format!("[ANDROID][LOG][{}] {}: {}", level, tag, msg)
                    };
                    let mut line = String::new();
                    for ch in formatted.chars() {
                        if line.len().saturating_add(ch.len_utf8()) > MAX_VM_LOG_LINE_BYTES {
                            break;
                        }
                        line.push(ch);
                    }
                    if self.captured_logs.len() >= MAX_VM_LOG_ENTRIES {
                        self.captured_logs.remove(0);
                    }
                    let written = line.len() as u32;
                    self.captured_logs.push(line);
                    self.last_return_value = written;
                    self.last_return_string = None;
                    Ok(written)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/util/Base64" => match method_name {
                "encode" | "encodeToString" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let raw = self.extract_byte_array(arg_values[0])?;
                    let (slice, flags) = if arg_values.len() >= 4 {
                        let off = arg_values[1] as i32;
                        let len = arg_values[2] as i32;
                        if off < 0 || len < 0 || (off as usize).saturating_add(len as usize) > raw.len() {
                            return Err(self.throw_oob(Some("Base64.encode slice out of bounds")));
                        }
                        let start = off as usize;
                        (&raw[start..start + len as usize], arg_values[3])
                    } else {
                        (raw.as_slice(), arg_values[1])
                    };
                    let encoded = android_base64_encode(slice, flags);
                    if method_name == "encodeToString" {
                        let id = self.allocate_string(&encoded)?;
                        self.last_return_value = id;
                        self.last_return_string = Some(encoded);
                        Ok(id)
                    } else {
                        let arr_id = self.allocate_byte_array(encoded.as_bytes())?;
                        self.last_return_value = arr_id;
                        self.last_return_string = None;
                        Ok(arr_id)
                    }
                }
                "decode" => {
                    const MAX_BASE64_INPUT_BYTES: usize = 256 * 1024;
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let arg0 = arg_values[0];
                    if arg0 == 0 {
                        return Err(self.throw_npe(Some("Null input in Base64.decode")));
                    }
                    let (raw_bytes, flags) = if let Some(s) = self.resolve_arg_string(dex, arg_registers, arg_values, 0) {
                        if s.len() > MAX_BASE64_INPUT_BYTES {
                            return Err(self.throw_exception(
                                "Ljava/lang/IllegalArgumentException;",
                                Some("Base64 input exceeds maximum bounded size"),
                            ));
                        }
                        (s.into_bytes(), arg_values[1])
                    } else {
                        let bytes = self.extract_byte_array(arg0)?;
                        if arg_values.len() >= 4 {
                            let off = arg_values[1] as i32;
                            let len = arg_values[2] as i32;
                            if off < 0 || len < 0 || (off as usize).saturating_add(len as usize) > bytes.len() {
                                return Err(self.throw_oob(Some("Base64.decode slice out of bounds")));
                            }
                            let start = off as usize;
                            (bytes[start..start + len as usize].to_vec(), arg_values[3])
                        } else {
                            (bytes, arg_values[1])
                        }
                    };
                    let decoded = android_base64_decode(&raw_bytes, flags).map_err(|msg| {
                        self.throw_exception("Ljava/lang/IllegalArgumentException;", Some(msg))
                    })?;
                    let arr_id = self.allocate_byte_array(&decoded)?;
                    self.last_return_value = arr_id;
                    self.last_return_string = None;
                    Ok(arr_id)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "org/json/JSONObject" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "<init>" => {
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null receiver in JSONObject.<init>")));
                        }
                        let map = if arg_values.len() > 1 {
                            let json_str = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                            parse_json_root_object(&json_str).map_err(|_| {
                                self.throw_exception("Lorg/json/JSONException;", Some("Invalid JSONObject"))
                            })?
                        } else {
                            BTreeMap::new()
                        };
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::JsonObject(map);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "put" | "putOpt" => {
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let jval = self.json_value_from_dalvik_arg(arg_registers, arg_values, 2);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::JsonObject(map) = &mut obj.payload {
                                map.insert(key, jval);
                            }
                        }
                        self.last_return_value = receiver_id;
                        self.last_return_string = None;
                        Ok(receiver_id)
                    }
                    "getString" | "optString" => {
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let found = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::JsonObject(map) => map.get(&key).and_then(|v| v.as_str()),
                            _ => None,
                        });
                        let s = match found {
                            Some(v) => v,
                            None if method_name == "getString" => {
                                return Err(self.throw_exception("Lorg/json/JSONException;", Some("Missing key in JSONObject")));
                            }
                            None if arg_values.len() > 2 => self.resolve_view_string_arg(dex, arg_registers, arg_values, 2),
                            None => String::new(),
                        };
                        let id = self.allocate_string(&s)?;
                        self.last_return_value = id;
                        self.last_return_string = Some(s);
                        Ok(id)
                    }
                    "getInt" | "optInt" => {
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let found = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::JsonObject(map) => map.get(&key).and_then(|v| v.as_i64()),
                            _ => None,
                        });
                        let val = match found {
                            Some(v) => v as i32 as u32,
                            None if method_name == "getInt" => {
                                return Err(self.throw_exception("Lorg/json/JSONException;", Some("Missing int key in JSONObject")));
                            }
                            None => arg_values.get(2).copied().unwrap_or(0),
                        };
                        self.last_return_value = val;
                        self.last_return_string = None;
                        Ok(val)
                    }
                    "getLong" | "optLong" => {
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let found = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::JsonObject(map) => map.get(&key).and_then(|v| v.as_i64()),
                            _ => None,
                        });
                        let val = match found {
                            Some(v) => v,
                            None if method_name == "getLong" => {
                                return Err(self.throw_exception("Lorg/json/JSONException;", Some("Missing long key in JSONObject")));
                            }
                            None => {
                                let lo = arg_values.get(2).copied().unwrap_or(0) as u64;
                                let hi = arg_values.get(3).copied().unwrap_or(0) as u64;
                                ((hi << 32) | lo) as i64
                            }
                        };
                        self.last_return_value = (val as u64 & 0xFFFF_FFFF) as u32;
                        self.last_return_wide_hi = ((val as u64 >> 32) & 0xFFFF_FFFF) as u32;
                        self.last_return_string = None;
                        Ok(self.last_return_value)
                    }
                    "getBoolean" | "optBoolean" => {
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let found = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::JsonObject(map) => map.get(&key).and_then(|v| v.as_bool()),
                            _ => None,
                        });
                        let val = match found {
                            Some(b) => if b { 1 } else { 0 },
                            None if method_name == "getBoolean" => {
                                return Err(self.throw_exception("Lorg/json/JSONException;", Some("Missing boolean key in JSONObject")));
                            }
                            None => if arg_values.get(2).copied().unwrap_or(0) != 0 { 1 } else { 0 },
                        };
                        self.last_return_value = val;
                        self.last_return_string = None;
                        Ok(val)
                    }
                    "getJSONObject" | "optJSONObject" => {
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let found = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::JsonObject(map) => match map.get(&key) {
                                Some(JsonValue::Object(m)) => Some(m.clone()),
                                _ => None,
                            },
                            _ => None,
                        });
                        match found {
                            Some(m) => {
                                let id = self.allocate_object("Lorg/json/JSONObject;")?;
                                if let Ok(o) = self.get_object_mut(id) {
                                    o.payload = ObjectPayload::JsonObject(m);
                                }
                                self.last_return_value = id;
                                self.last_return_string = None;
                                Ok(id)
                            }
                            None if method_name == "getJSONObject" => {
                                Err(self.throw_exception("Lorg/json/JSONException;", Some("Missing JSONObject key")))
                            }
                            None => {
                                self.last_return_value = 0;
                                self.last_return_string = None;
                                Ok(0)
                            }
                        }
                    }
                    "getJSONArray" | "optJSONArray" => {
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let found = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::JsonObject(map) => match map.get(&key) {
                                Some(JsonValue::Array(a)) => Some(a.clone()),
                                _ => None,
                            },
                            _ => None,
                        });
                        match found {
                            Some(a) => {
                                let id = self.allocate_object("Lorg/json/JSONArray;")?;
                                if let Ok(o) = self.get_object_mut(id) {
                                    o.payload = ObjectPayload::JsonArray(a);
                                }
                                self.last_return_value = id;
                                self.last_return_string = None;
                                Ok(id)
                            }
                            None if method_name == "getJSONArray" => {
                                Err(self.throw_exception("Lorg/json/JSONException;", Some("Missing JSONArray key")))
                            }
                            None => {
                                self.last_return_value = 0;
                                self.last_return_string = None;
                                Ok(0)
                            }
                        }
                    }
                    "has" => {
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let has = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::JsonObject(map) => Some(if map.contains_key(&key) { 1 } else { 0 }),
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = has;
                        self.last_return_string = None;
                        Ok(has)
                    }
                    "isNull" => {
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let is_null = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::JsonObject(map) => Some(match map.get(&key) {
                                None | Some(JsonValue::Null) => 1,
                                Some(_) => 0,
                            }),
                            _ => None,
                        }).unwrap_or(1);
                        self.last_return_value = is_null;
                        self.last_return_string = None;
                        Ok(is_null)
                    }
                    "remove" => {
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let removed = if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::JsonObject(map) = &mut obj.payload {
                                map.remove(&key)
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        let res = match removed.and_then(|v| v.as_str()) {
                            Some(s) => {
                                let id = self.allocate_string(&s)?;
                                self.last_return_string = Some(s);
                                id
                            }
                            None => {
                                self.last_return_string = None;
                                0
                            }
                        };
                        self.last_return_value = res;
                        Ok(res)
                    }
                    "length" => {
                        let len = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::JsonObject(map) => Some(map.len() as u32),
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = len;
                        self.last_return_string = None;
                        Ok(len)
                    }
                    "names" => {
                        let keys: Vec<JsonValue> = self
                            .get_object(receiver_id)
                            .ok()
                            .and_then(|o| match &o.payload {
                                ObjectPayload::JsonObject(map) => Some(
                                    map.keys().map(|k| JsonValue::String(k.clone())).collect(),
                                ),
                                _ => None,
                            })
                            .unwrap_or_default();
                        let res = if keys.is_empty() {
                            0
                        } else {
                            let arr_id = self.allocate_object("Lorg/json/JSONArray;")?;
                            if let Ok(obj) = self.get_object_mut(arr_id) {
                                obj.payload = ObjectPayload::JsonArray(keys);
                            }
                            arr_id
                        };
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    "toString" => {
                        let mut s = String::new();
                        if let Ok(o) = self.get_object(receiver_id) {
                            if let ObjectPayload::JsonObject(map) = &o.payload {
                                serialize_json_value(&JsonValue::Object(map.clone()), &mut s);
                            }
                        }
                        if s.is_empty() {
                            s.push_str("{}");
                        }
                        let id = self.allocate_string(&s)?;
                        self.last_return_value = id;
                        self.last_return_string = Some(s);
                        Ok(id)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "org/json/JSONArray" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "<init>" => {
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null receiver in JSONArray.<init>")));
                        }
                        let arr = if arg_values.len() > 1 {
                            let json_str = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                            parse_json_root_array(&json_str).map_err(|_| {
                                self.throw_exception("Lorg/json/JSONException;", Some("Invalid JSONArray"))
                            })?
                        } else {
                            Vec::new()
                        };
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::JsonArray(arr);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "put" => {
                        let jval = self.json_value_from_dalvik_arg(arg_registers, arg_values, 1);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::JsonArray(arr) = &mut obj.payload {
                                if arr.len() < 4096 {
                                    arr.push(jval);
                                }
                            }
                        }
                        self.last_return_value = receiver_id;
                        self.last_return_string = None;
                        Ok(receiver_id)
                    }
                    "getString" | "optString" => {
                        let idx = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let found = if idx < 0 {
                            None
                        } else {
                            self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                                ObjectPayload::JsonArray(arr) => arr.get(idx as usize).and_then(|v| v.as_str()),
                                _ => None,
                            })
                        };
                        let s = match found {
                            Some(v) => v,
                            None if method_name == "getString" => {
                                return Err(self.throw_exception("Lorg/json/JSONException;", Some("Index out of bounds in JSONArray")));
                            }
                            None => String::new(),
                        };
                        let id = self.allocate_string(&s)?;
                        self.last_return_value = id;
                        self.last_return_string = Some(s);
                        Ok(id)
                    }
                    "getInt" | "optInt" => {
                        let idx = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let found = if idx < 0 {
                            None
                        } else {
                            self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                                ObjectPayload::JsonArray(arr) => arr.get(idx as usize).and_then(|v| v.as_i64()),
                                _ => None,
                            })
                        };
                        let val = match found {
                            Some(v) => v as i32 as u32,
                            None if method_name == "getInt" => {
                                return Err(self.throw_exception("Lorg/json/JSONException;", Some("Index out of bounds in JSONArray")));
                            }
                            None => arg_values.get(2).copied().unwrap_or(0),
                        };
                        self.last_return_value = val;
                        self.last_return_string = None;
                        Ok(val)
                    }
                    "getBoolean" | "optBoolean" => {
                        let idx = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let found = if idx < 0 {
                            None
                        } else {
                            self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                                ObjectPayload::JsonArray(arr) => arr.get(idx as usize).and_then(|v| v.as_bool()),
                                _ => None,
                            })
                        };
                        let val = match found {
                            Some(b) => if b { 1 } else { 0 },
                            None if method_name == "getBoolean" => {
                                return Err(self.throw_exception("Lorg/json/JSONException;", Some("Index out of bounds in JSONArray")));
                            }
                            None => if arg_values.get(2).copied().unwrap_or(0) != 0 { 1 } else { 0 },
                        };
                        self.last_return_value = val;
                        self.last_return_string = None;
                        Ok(val)
                    }
                    "getJSONObject" | "optJSONObject" => {
                        let idx = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let found = if idx < 0 {
                            None
                        } else {
                            self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                                ObjectPayload::JsonArray(arr) => match arr.get(idx as usize) {
                                    Some(JsonValue::Object(m)) => Some(m.clone()),
                                    _ => None,
                                },
                                _ => None,
                            })
                        };
                        match found {
                            Some(m) => {
                                let id = self.allocate_object("Lorg/json/JSONObject;")?;
                                if let Ok(o) = self.get_object_mut(id) {
                                    o.payload = ObjectPayload::JsonObject(m);
                                }
                                self.last_return_value = id;
                                self.last_return_string = None;
                                Ok(id)
                            }
                            None if method_name == "getJSONObject" => {
                                Err(self.throw_exception("Lorg/json/JSONException;", Some("Index out of bounds in JSONArray")))
                            }
                            None => {
                                self.last_return_value = 0;
                                self.last_return_string = None;
                                Ok(0)
                            }
                        }
                    }
                    "getJSONArray" | "optJSONArray" => {
                        let idx = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let found = if idx < 0 {
                            None
                        } else {
                            self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                                ObjectPayload::JsonArray(arr) => match arr.get(idx as usize) {
                                    Some(JsonValue::Array(a)) => Some(a.clone()),
                                    _ => None,
                                },
                                _ => None,
                            })
                        };
                        match found {
                            Some(a) => {
                                let id = self.allocate_object("Lorg/json/JSONArray;")?;
                                if let Ok(o) = self.get_object_mut(id) {
                                    o.payload = ObjectPayload::JsonArray(a);
                                }
                                self.last_return_value = id;
                                self.last_return_string = None;
                                Ok(id)
                            }
                            None if method_name == "getJSONArray" => {
                                Err(self.throw_exception("Lorg/json/JSONException;", Some("Index out of bounds in JSONArray")))
                            }
                            None => {
                                self.last_return_value = 0;
                                self.last_return_string = None;
                                Ok(0)
                            }
                        }
                    }
                    "length" => {
                        let len = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::JsonArray(arr) => Some(arr.len() as u32),
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = len;
                        self.last_return_string = None;
                        Ok(len)
                    }
                    "remove" => {
                        let idx = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let removed = if idx >= 0 {
                            if let Ok(obj) = self.get_object_mut(receiver_id) {
                                if let ObjectPayload::JsonArray(arr) = &mut obj.payload {
                                    if (idx as usize) < arr.len() {
                                        Some(arr.remove(idx as usize))
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        let res = match removed.and_then(|v| v.as_str()) {
                            Some(s) => {
                                let id = self.allocate_string(&s)?;
                                self.last_return_string = Some(s);
                                id
                            }
                            None => {
                                self.last_return_string = None;
                                0
                            }
                        };
                        self.last_return_value = res;
                        Ok(res)
                    }
                    "toString" => {
                        let mut s = String::new();
                        if let Ok(o) = self.get_object(receiver_id) {
                            if let ObjectPayload::JsonArray(arr) = &o.payload {
                                serialize_json_value(&JsonValue::Array(arr.clone()), &mut s);
                            }
                        }
                        if s.is_empty() {
                            s.push_str("[]");
                        }
                        let id = self.allocate_string(&s)?;
                        self.last_return_value = id;
                        self.last_return_string = Some(s);
                        Ok(id)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "android/widget/ArrayAdapter" | "android/widget/BaseAdapter" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "<init>" => {
                        let mut initial_items = Vec::new();
                        if let Some(&arg3) = arg_values.get(3) {
                            if arg3 != 0 {
                                if let Ok(src_obj) = self.get_object(arg3) {
                                    if let ObjectPayload::ArrayList(list) = &src_obj.payload {
                                        for &elem_id in list {
                                            if let Some(s) = self.get_string_payload(elem_id) {
                                                initial_items.push(s);
                                            }
                                        }
                                    } else if let Some(elems) = &src_obj.array_elements {
                                        for &elem_id in elems {
                                            if let Some(s) = self.get_string_payload(elem_id) {
                                                initial_items.push(s);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::ArrayAdapter {
                                items: initial_items,
                                list_view_id: None,
                            };
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "add" => {
                        let item = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::ArrayAdapter { items, .. } = &mut obj.payload {
                                if items.len() < 4096 {
                                    items.push(item);
                                }
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "clear" => {
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::ArrayAdapter { items, .. } = &mut obj.payload {
                                items.clear();
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "getCount" => {
                        let count = self
                            .get_object(receiver_id)
                            .ok()
                            .and_then(|o| match &o.payload {
                                ObjectPayload::ArrayAdapter { items, .. } => Some(items.len() as u32),
                                _ => None,
                            })
                            .unwrap_or(0);
                        self.last_return_value = count;
                        self.last_return_string = None;
                        Ok(count)
                    }
                    "getItem" => {
                        let pos = arg_values.get(1).copied().unwrap_or(0) as usize;
                        let item = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::ArrayAdapter { items, .. } => items.get(pos).cloned(),
                            _ => None,
                        });
                        if let Some(s) = item {
                            let id = self.allocate_string(&s)?;
                            self.last_return_value = id;
                            self.last_return_string = Some(s);
                            Ok(id)
                        } else {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(0)
                        }
                    }
                    "notifyDataSetChanged" => {
                        let lv_id = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::ArrayAdapter { list_view_id, .. } => *list_view_id,
                            _ => None,
                        });
                        if let Some(lv) = lv_id {
                            self.sync_list_view_children(lv, receiver_id)?;
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "android/content/res/Resources" => {
                self.dispatch_resources_method(method_name, arg_values)
            }
            "android/content/ComponentName" => {
                self.dispatch_component_name_method(dex, method_name, arg_registers, arg_values)
            }
            "android/net/Uri" => {
                self.dispatch_uri_method(dex, method_name, arg_registers, arg_values)
            }
            "android/content/ContentResolver" => {
                self.dispatch_content_resolver_method(dex, method_name, arg_registers, arg_values, host)
            }
            "android/database/Cursor" | "android/database/MatrixCursor" => {
                self.dispatch_cursor_method(dex, method_name, arg_registers, arg_values)
            }
            "java/net/URL" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "<init>" => {
                        let spec = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let parts = parse_url_parts(&spec).map_err(|_| {
                            self.throw_exception("Ljava/net/MalformedURLException;", Some(&spec))
                        })?;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::Url(parts);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "getProtocol" | "getHost" | "getPath" | "getQuery" | "toString" => {
                        let s = match &self.get_object(receiver_id)?.payload {
                            ObjectPayload::Url(u) => match method_name {
                                "getProtocol" => u.protocol.clone(),
                                "getHost" => u.host.clone(),
                                "getPath" => u.path.clone(),
                                "getQuery" => u.query.clone().unwrap_or_default(),
                                _ => u.raw.clone(),
                            },
                            _ => String::new(),
                        };
                        if method_name == "getQuery" && s.is_empty() {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            return Ok(0);
                        }
                        let id = self.allocate_string(&s)?;
                        self.last_return_value = id;
                        self.last_return_string = Some(s);
                        Ok(id)
                    }
                    "getPort" => {
                        let port = match &self.get_object(receiver_id)?.payload {
                            ObjectPayload::Url(u) => u.port as u32,
                            _ => (-1i32) as u32,
                        };
                        self.last_return_value = port;
                        self.last_return_string = None;
                        Ok(port)
                    }
                    "openConnection" => {
                        if !self.granted_permissions.contains("android.permission.INTERNET") {
                            return Err(DalvikVmError::SecurityViolationForbiddenApi);
                        }
                        let url_parts = match &self.get_object(receiver_id)?.payload {
                            ObjectPayload::Url(u) => u.clone(),
                            _ => return Err(DalvikVmError::InvalidBytecode),
                        };
                        if !matches!(url_parts.protocol.as_str(), "http" | "https")
                            || is_ssrf_blocked_host(&url_parts.host)
                        {
                            return Err(DalvikVmError::SecurityViolationForbiddenApi);
                        }
                        let conn_id = self.allocate_object("Ljava/net/HttpURLConnection;")?;
                        if let Ok(obj) = self.get_object_mut(conn_id) {
                            obj.payload = ObjectPayload::HttpConnection(HttpConnectionState::new(url_parts));
                        }
                        self.last_return_value = conn_id;
                        self.last_return_string = None;
                        Ok(conn_id)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/net/HttpURLConnection" | "java/net/URLConnection" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "setRequestMethod" => {
                        let m = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1).to_ascii_uppercase();
                        if !matches!(m.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "PATCH") {
                            return Err(self.throw_exception("Ljava/io/IOException;", Some("Invalid HTTP method")));
                        }
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::HttpConnection(c) = &mut obj.payload {
                                c.method = m;
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "getRequestMethod" => {
                        let m = match &self.get_object(receiver_id)?.payload {
                            ObjectPayload::HttpConnection(c) => c.method.clone(),
                            _ => String::from("GET"),
                        };
                        let id = self.allocate_string(&m)?;
                        self.last_return_value = id;
                        self.last_return_string = Some(m);
                        Ok(id)
                    }
                    "setRequestProperty" => {
                        let k = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let v = self.resolve_view_string_arg(dex, arg_registers, arg_values, 2);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::HttpConnection(c) = &mut obj.payload {
                                c.request_headers.insert(k, v);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "getRequestProperty" => {
                        let k = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let val = match &self.get_object(receiver_id)?.payload {
                            ObjectPayload::HttpConnection(c) => c.request_headers.get(&k).cloned(),
                            _ => None,
                        };
                        if let Some(v) = val {
                            let id = self.allocate_string(&v)?;
                            self.last_return_value = id;
                            self.last_return_string = Some(v);
                            Ok(id)
                        } else {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(0)
                        }
                    }
                    "setDoOutput" => {
                        let flag = arg_values.get(1).copied().unwrap_or(0) != 0;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::HttpConnection(c) = &mut obj.payload {
                                c.do_output = flag;
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "setConnectTimeout" | "setReadTimeout" => {
                        let ms = arg_values.get(1).copied().unwrap_or(10_000);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::HttpConnection(c) = &mut obj.payload {
                                if method_name == "setConnectTimeout" {
                                    c.connect_timeout_ms = ms;
                                } else {
                                    c.read_timeout_ms = ms;
                                }
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "getOutputStream" => {
                        let os_id = self.allocate_object("Ljava/io/ByteArrayOutputStream;")?;
                        if let Ok(obj) = self.get_object_mut(os_id) {
                            obj.payload = ObjectPayload::ByteArrayOutputStream {
                                conn_id: Some(receiver_id),
                                buffer: Vec::new(),
                                closed: false,
                            };
                        }
                        self.last_return_value = os_id;
                        self.last_return_string = None;
                        Ok(os_id)
                    }
                    "connect" | "getResponseCode" | "getInputStream" => {
                        if !self.granted_permissions.contains("android.permission.INTERNET") {
                            return Err(DalvikVmError::SecurityViolationForbiddenApi);
                        }
                        let (already_connected, req) = match &self.get_object(receiver_id)?.payload {
                            ObjectPayload::HttpConnection(c) => {
                                if !matches!(c.url.protocol.as_str(), "http" | "https")
                                    || is_ssrf_blocked_host(&c.url.host)
                                {
                                    return Err(DalvikVmError::SecurityViolationForbiddenApi);
                                }
                                (
                                    c.connected,
                                    HttpRequest {
                                        url: c.url.raw.clone(),
                                        method: c.method.clone(),
                                        headers: c.request_headers.clone(),
                                        body: c.request_body.clone(),
                                        connect_timeout_ms: c.connect_timeout_ms,
                                        read_timeout_ms: c.read_timeout_ms,
                                    },
                                )
                            }
                            _ => return Err(DalvikVmError::InvalidBytecode),
                        };
                        if !already_connected {
                            let resp = match self.http_transport.as_mut() {
                                Some(transport) => transport.execute(&req)?,
                                None => {
                                    return Err(self.throw_exception(
                                        "Ljava/io/IOException;",
                                        Some("Network transport unavailable"),
                                    ));
                                }
                            };
                            if let Ok(obj) = self.get_object_mut(receiver_id) {
                                if let ObjectPayload::HttpConnection(c) = &mut obj.payload {
                                    c.connected = true;
                                    c.response_code = Some(resp.status_code);
                                    c.response_headers = resp.headers;
                                    c.response_body = resp.body;
                                }
                            }
                        }
                        match method_name {
                            "connect" => {
                                self.last_return_value = 0;
                                self.last_return_string = None;
                                Ok(0)
                            }
                            "getResponseCode" => {
                                let code = match &self.get_object(receiver_id)?.payload {
                                    ObjectPayload::HttpConnection(c) => c.response_code.unwrap_or(0) as u32,
                                    _ => 0,
                                };
                                self.last_return_value = code;
                                self.last_return_string = None;
                                Ok(code)
                            }
                            _ => {
                                let body = match &self.get_object(receiver_id)?.payload {
                                    ObjectPayload::HttpConnection(c) => c.response_body.clone(),
                                    _ => Vec::new(),
                                };
                                let is_id = self.allocate_object("Ljava/io/ByteArrayInputStream;")?;
                                if let Ok(obj) = self.get_object_mut(is_id) {
                                    obj.payload = ObjectPayload::ByteArrayInputStream {
                                        data: body,
                                        offset: 0,
                                        closed: false,
                                    };
                                }
                                self.last_return_value = is_id;
                                self.last_return_string = None;
                                Ok(is_id)
                            }
                        }
                    }
                    "getHeaderField" => {
                        let k = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let val = match &self.get_object(receiver_id)?.payload {
                            ObjectPayload::HttpConnection(c) => c
                                .response_headers
                                .iter()
                                .find(|(hk, _)| hk.eq_ignore_ascii_case(&k))
                                .map(|(_, v)| v.clone()),
                            _ => None,
                        };
                        if let Some(v) = val {
                            let id = self.allocate_string(&v)?;
                            self.last_return_value = id;
                            self.last_return_string = Some(v);
                            Ok(id)
                        } else {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(0)
                        }
                    }
                    "getErrorStream" => {
                        let err_body = match &self.get_object(receiver_id)?.payload {
                            ObjectPayload::HttpConnection(c) if c.response_code.unwrap_or(0) >= 400 => {
                                Some(c.response_body.clone())
                            }
                            _ => None,
                        };
                        if let Some(body) = err_body {
                            let is_id = self.allocate_object("Ljava/io/ByteArrayInputStream;")?;
                            if let Ok(obj) = self.get_object_mut(is_id) {
                                obj.payload = ObjectPayload::ByteArrayInputStream {
                                    data: body,
                                    offset: 0,
                                    closed: false,
                                };
                            }
                            self.last_return_value = is_id;
                            self.last_return_string = None;
                            Ok(is_id)
                        } else {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(0)
                        }
                    }
                    "disconnect" => {
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::HttpConnection(c) = &mut obj.payload {
                                c.connected = false;
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/io/ByteArrayInputStream" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "read" => {
                        let ret = if arg_values.len() == 1 {
                            match &mut self.get_object_mut(receiver_id)?.payload {
                                ObjectPayload::ByteArrayInputStream { data, offset, closed } => {
                                    if *closed {
                                        return Err(self.throw_exception("Ljava/io/IOException;", Some("Stream closed")));
                                    }
                                    if *offset < data.len() {
                                        let b = data[*offset] as u32;
                                        *offset += 1;
                                        b
                                    } else {
                                        (-1i32) as u32
                                    }
                                }
                                _ => return Err(DalvikVmError::InvalidBytecode),
                            }
                        } else {
                            let arr_id = arg_values.get(1).copied().unwrap_or(0);
                            if arr_id == 0 {
                                return Err(self.throw_npe(Some("Null buffer in ByteArrayInputStream.read")));
                            }
                            let arr_len = self.get_object(arr_id)?.array_elements.as_ref().map(|e| e.len()).unwrap_or(0);
                            let (dst_off, req_len) = if arg_values.len() >= 4 {
                                (arg_values[2] as usize, arg_values[3] as usize)
                            } else {
                                (0, arr_len)
                            };
                            if dst_off.saturating_add(req_len) > arr_len {
                                return Err(self.throw_oob(Some("Buffer out of bounds")));
                            }
                            let chunk: Option<Vec<u8>> = match &mut self.get_object_mut(receiver_id)?.payload {
                                ObjectPayload::ByteArrayInputStream { data, offset, closed } => {
                                    if *closed {
                                        return Err(self.throw_exception("Ljava/io/IOException;", Some("Stream closed")));
                                    }
                                    if *offset >= data.len() {
                                        None
                                    } else {
                                        let n = req_len.min(data.len() - *offset);
                                        let slice = data[*offset..*offset + n].to_vec();
                                        *offset += n;
                                        Some(slice)
                                    }
                                }
                                _ => return Err(DalvikVmError::InvalidBytecode),
                            };
                            match chunk {
                                None => (-1i32) as u32,
                                Some(slice) => {
                                    let n = slice.len();
                                    if let Ok(arr_obj) = self.get_object_mut(arr_id) {
                                        if let Some(elems) = arr_obj.array_elements.as_mut() {
                                            for (i, &b) in slice.iter().enumerate() {
                                                elems[dst_off + i] = b as u32;
                                            }
                                        }
                                    }
                                    n as u32
                                }
                            }
                        };
                        self.last_return_value = ret;
                        self.last_return_string = None;
                        Ok(ret)
                    }
                    "available" => {
                        let avail = match &self.get_object(receiver_id)?.payload {
                            ObjectPayload::ByteArrayInputStream { data, offset, .. } => {
                                data.len().saturating_sub(*offset) as u32
                            }
                            _ => 0,
                        };
                        self.last_return_value = avail;
                        self.last_return_string = None;
                        Ok(avail)
                    }
                    "close" => {
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::ByteArrayInputStream { closed, .. } = &mut obj.payload {
                                *closed = true;
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/io/ByteArrayOutputStream" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "<init>" => {
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::ByteArrayOutputStream {
                                conn_id: None,
                                buffer: Vec::new(),
                                closed: false,
                            };
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "write" => {
                        if arg_values.len() == 2 {
                            let arg1 = arg_values[1];
                            let maybe_bytes = self.get_object(arg1).ok().and_then(|o| o.array_elements.clone());
                            if let Ok(obj) = self.get_object_mut(receiver_id) {
                                if let ObjectPayload::ByteArrayOutputStream { buffer, closed, .. } = &mut obj.payload {
                                    if *closed {
                                        return Err(self.throw_exception("Ljava/io/IOException;", Some("Stream closed")));
                                    }
                                    if let Some(elems) = maybe_bytes {
                                        for e in elems {
                                            buffer.push((e & 0xFF) as u8);
                                        }
                                    } else {
                                        buffer.push((arg1 & 0xFF) as u8);
                                    }
                                }
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "flush" | "close" => {
                        let (conn_id, buf) = match &mut self.get_object_mut(receiver_id)?.payload {
                            ObjectPayload::ByteArrayOutputStream { conn_id, buffer, closed } => {
                                if method_name == "close" {
                                    *closed = true;
                                }
                                (*conn_id, buffer.clone())
                            }
                            _ => return Err(DalvikVmError::InvalidBytecode),
                        };
                        if let Some(cid) = conn_id {
                            if let Ok(cobj) = self.get_object_mut(cid) {
                                if let ObjectPayload::HttpConnection(c) = &mut cobj.payload {
                                    c.request_body = buf;
                                }
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "android/app/Notification$Builder"
            | "androidx/core/app/NotificationCompat$Builder" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                if receiver_id == 0 {
                    return Err(self.throw_npe(Some("Null receiver in Notification.Builder")));
                }
                match method_name {
                    "<init>" => {
                        if arg_values.len() >= 3 && arg_values[2] != 0 {
                            let ch = self.resolve_view_string_arg(dex, arg_registers, arg_values, 2);
                            let ch_id = self.allocate_string(&ch)?;
                            if let Ok(obj) = self.get_object_mut(receiver_id) {
                                obj.set_field(FIELD_NOTIF_CHANNEL_OBJ, ch_id);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "setContentTitle" => {
                        let s = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let sid = self.allocate_string(&s)?;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.set_field(FIELD_NOTIF_TITLE_OBJ, sid);
                        }
                        self.last_return_value = receiver_id;
                        self.last_return_string = None;
                        Ok(receiver_id)
                    }
                    "setContentText" => {
                        let s = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let sid = self.allocate_string(&s)?;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.set_field(FIELD_NOTIF_TEXT_OBJ, sid);
                        }
                        self.last_return_value = receiver_id;
                        self.last_return_string = None;
                        Ok(receiver_id)
                    }
                    "setChannelId" => {
                        let s = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let sid = self.allocate_string(&s)?;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.set_field(FIELD_NOTIF_CHANNEL_OBJ, sid);
                        }
                        self.last_return_value = receiver_id;
                        self.last_return_string = None;
                        Ok(receiver_id)
                    }
                    "setSmallIcon" => {
                        let icon = arg_values.get(1).copied().unwrap_or(0);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.set_field(FIELD_NOTIF_ICON, icon);
                        }
                        self.last_return_value = receiver_id;
                        self.last_return_string = None;
                        Ok(receiver_id)
                    }
                    "setOngoing" => {
                        let ongoing = u32::from(arg_values.get(1).copied().unwrap_or(0) != 0);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.set_field(FIELD_NOTIF_ONGOING, ongoing);
                        }
                        self.last_return_value = receiver_id;
                        self.last_return_string = None;
                        Ok(receiver_id)
                    }
                    "setAutoCancel" | "setPriority" => {
                        self.last_return_value = receiver_id;
                        self.last_return_string = None;
                        Ok(receiver_id)
                    }
                    "build" | "getNotification" => {
                        let (title, text, ch, icon, ongoing) = {
                            let b = self.get_object(receiver_id)?;
                            (
                                b.get_field(FIELD_NOTIF_TITLE_OBJ),
                                b.get_field(FIELD_NOTIF_TEXT_OBJ),
                                b.get_field(FIELD_NOTIF_CHANNEL_OBJ),
                                b.get_field(FIELD_NOTIF_ICON),
                                b.get_field(FIELD_NOTIF_ONGOING),
                            )
                        };
                        let notif_id = self.allocate_object("Landroid/app/Notification;")?;
                        if let Ok(n) = self.get_object_mut(notif_id) {
                            n.set_field(FIELD_NOTIF_TITLE_OBJ, title);
                            n.set_field(FIELD_NOTIF_TEXT_OBJ, text);
                            n.set_field(FIELD_NOTIF_CHANNEL_OBJ, ch);
                            n.set_field(FIELD_NOTIF_ICON, icon);
                            n.set_field(FIELD_NOTIF_ONGOING, ongoing);
                        }
                        self.last_return_value = notif_id;
                        self.last_return_string = None;
                        Ok(notif_id)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "android/app/NotificationChannel" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "<init>" => {
                        let ch = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let sid = self.allocate_string(&ch)?;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.set_field(FIELD_NOTIF_CHANNEL_OBJ, sid);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "android/app/NotificationManager" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                if receiver_id == 0 {
                    return Err(self.throw_npe(Some("Null receiver in NotificationManager")));
                }
                match method_name {
                    "createNotificationChannel" => {
                        let ch_obj = arg_values.get(1).copied().unwrap_or(0);
                        if ch_obj == 0 {
                            return Err(self.throw_npe(Some("Null NotificationChannel")));
                        }
                        let ch_str_id = self.get_object(ch_obj)?.get_field(FIELD_NOTIF_CHANNEL_OBJ);
                        if let Some(ch_id) = self.get_string_payload(ch_str_id) {
                            if !ch_id.is_empty() && self.notification_channels.len() < 64 {
                                self.notification_channels.insert(ch_id);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "notify" => {
                        if !self.granted_permissions.contains("android.permission.POST_NOTIFICATIONS") {
                            return Err(self.throw_exception(
                                "Ljava/lang/SecurityException;",
                                Some("android.permission.POST_NOTIFICATIONS"),
                            ));
                        }
                        let (tag, id, notif_obj_id) = if arg_values.len() >= 4 {
                            (
                                Some(self.resolve_view_string_arg(dex, arg_registers, arg_values, 1)),
                                arg_values[2] as i32,
                                arg_values[3],
                            )
                        } else {
                            (
                                None,
                                arg_values.get(1).copied().unwrap_or(0) as i32,
                                arg_values.get(2).copied().unwrap_or(0),
                            )
                        };
                        if notif_obj_id == 0 {
                            return Err(self.throw_npe(Some("Null Notification in NotificationManager.notify")));
                        }
                        let (title_id, text_id, ch_id, small_icon, ongoing) = {
                            let n = self.get_object(notif_obj_id)?;
                            (
                                n.get_field(FIELD_NOTIF_TITLE_OBJ),
                                n.get_field(FIELD_NOTIF_TEXT_OBJ),
                                n.get_field(FIELD_NOTIF_CHANNEL_OBJ),
                                n.get_field(FIELD_NOTIF_ICON),
                                n.get_field(FIELD_NOTIF_ONGOING) != 0,
                            )
                        };
                        let posted = PostedNotification {
                            id,
                            tag: tag.clone(),
                            channel_id: self.get_string_payload(ch_id).unwrap_or_default(),
                            title: self.get_string_payload(title_id).unwrap_or_default(),
                            text: self.get_string_payload(text_id).unwrap_or_default(),
                            small_icon,
                            ongoing,
                        };
                        if let Some(existing) = self.posted_notifications.iter_mut().find(|n| n.id == id && n.tag == tag) {
                            *existing = posted;
                        } else if self.posted_notifications.len() < 64 {
                            self.posted_notifications.push(posted);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "cancel" => {
                        if arg_values.len() >= 3 {
                            let tag = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                            let id = arg_values[2] as i32;
                            self.posted_notifications.retain(|n| !(n.id == id && n.tag.as_deref() == Some(tag.as_str())));
                        } else {
                            let id = arg_values.get(1).copied().unwrap_or(0) as i32;
                            self.posted_notifications.retain(|n| !(n.id == id && n.tag.is_none()));
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "cancelAll" => {
                        self.posted_notifications.clear();
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "areNotificationsEnabled" => {
                        let enabled = u32::from(
                            self.granted_permissions.contains("android.permission.POST_NOTIFICATIONS"),
                        );
                        self.last_return_value = enabled;
                        self.last_return_string = None;
                        Ok(enabled)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "java/util/concurrent/Executors" => match method_name {
                "newFixedThreadPool" | "newSingleThreadExecutor" | "newCachedThreadPool" => {
                    let ex_id = self.allocate_object("Ljava/util/concurrent/ExecutorService;")?;
                    self.last_return_value = ex_id;
                    self.last_return_string = None;
                    Ok(ex_id)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "java/util/concurrent/ExecutorService" | "java/util/concurrent/Executor" => match method_name {
                "execute" | "submit" => {
                    let runnable_id = arg_values.get(1).copied().unwrap_or(0);
                    if runnable_id != 0 {
                        let msg = super::looper::Message {
                            what: 0,
                            arg1: 0,
                            arg2: 0,
                            obj_id: runnable_id,
                            target_handler_id: 0,
                            when_ticks: self.now_ticks,
                        };
                        let _ = self.main_looper.queue.enqueue_message(msg);
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "shutdown" | "shutdownNow" | "isShutdown" | "isTerminated" => {
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/os/SystemClock" => match method_name {
                "uptimeMillis" | "elapsedRealtime" => {
                    let ms = self.now_ticks.saturating_add(self.instructions_executed / 100) as i64;
                    self.last_return_value = (ms as u64 & 0xFFFF_FFFF) as u32;
                    self.last_return_wide_hi = ((ms as u64 >> 32) & 0xFFFF_FFFF) as u32;
                    self.last_return_string = None;
                    Ok(self.last_return_value)
                }
                "elapsedRealtimeNanos" => {
                    let ns = self.now_ticks.saturating_add(self.instructions_executed / 100).saturating_mul(1_000_000) as i64;
                    self.last_return_value = (ns as u64 & 0xFFFF_FFFF) as u32;
                    self.last_return_wide_hi = ((ns as u64 >> 32) & 0xFFFF_FFFF) as u32;
                    self.last_return_string = None;
                    Ok(self.last_return_value)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/os/Process" => match method_name {
                "myPid" => {
                    let p = self.pid.max(1);
                    self.last_return_value = p;
                    self.last_return_string = None;
                    Ok(p)
                }
                "myUid" => {
                    let u = self.caller_context.as_ref().map(|c| c.app_id).unwrap_or(10000);
                    self.last_return_value = u;
                    self.last_return_string = None;
                    Ok(u)
                }
                "myTid" => {
                    let t = self.current_thread_id as u32;
                    self.last_return_value = t;
                    self.last_return_string = None;
                    Ok(t)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/os/Binder" => match method_name {
                "<init>" => {
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "getCallingUid" => {
                    let u = self.caller_context.as_ref().map(|c| c.app_id).unwrap_or(10000);
                    self.last_return_value = u;
                    self.last_return_string = None;
                    Ok(u)
                }
                "getCallingPid" => {
                    let p = self.pid.max(1);
                    self.last_return_value = p;
                    self.last_return_string = None;
                    Ok(p)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/os/UserManager" => match method_name {
                "isUserUnlocked" => {
                    self.last_return_value = 1;
                    self.last_return_string = None;
                    Ok(1)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/app/UiModeManager" => match method_name {
                "getNightMode" => {
                    self.last_return_value = 1;
                    self.last_return_string = None;
                    Ok(1)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/app/AppOpsManager" => match method_name {
                "permissionToOp" => {
                    let perm = self.resolve_view_string_arg(dex, arg_registers, arg_values, 0);
                    let sid = self.allocate_string(&perm)?;
                    self.last_return_value = sid;
                    self.last_return_string = Some(perm);
                    Ok(sid)
                }
                "checkOpNoThrow" | "noteProxyOpNoThrow" => {
                    let op_str = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                    let allowed = if self.granted_permissions.contains(&op_str) { 0 } else { 1 };
                    self.last_return_value = allowed;
                    self.last_return_string = None;
                    Ok(allowed)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/content/pm/PackageManager" => match method_name {
                "getPackageInfo" => {
                    let pkg = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                    let expected = if self.package_name.is_empty() { "org.interos.acr" } else { &self.package_name };
                    if pkg == expected {
                        let pi_id = self.allocate_object("Landroid/content/pm/PackageInfo;")?;
                        self.last_return_value = pi_id;
                        self.last_return_string = None;
                        Ok(pi_id)
                    } else {
                        Err(self.throw_exception("Landroid/content/pm/PackageManager$NameNotFoundException;", Some(&pkg)))
                    }
                }
                "getActivityInfo" => {
                    let ai_id = self.allocate_object("Landroid/content/pm/ActivityInfo;")?;
                    self.last_return_value = ai_id;
                    self.last_return_string = None;
                    Ok(ai_id)
                }
                "getPackagesForUid" => {
                    let pkg = if self.package_name.is_empty() {
                        String::from("org.interos.acr")
                    } else {
                        self.package_name.clone()
                    };
                    let pkg_id = self.allocate_string(&pkg)?;
                    let arr_id = self.allocate_array("[Ljava/lang/String;", 1)?;
                    if let Ok(obj) = self.get_object_mut(arr_id) {
                        if let Some(elems) = &mut obj.array_elements {
                            elems[0] = pkg_id;
                        }
                    }
                    self.last_return_value = arr_id;
                    self.last_return_string = None;
                    Ok(arr_id)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/content/res/Configuration" => match method_name {
                "<init>" | "setTo" | "getLayoutDirection" => {
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "getLocales" => {
                    let ll_id = self.allocate_object("Landroid/os/LocaleList;")?;
                    self.last_return_value = ll_id;
                    self.last_return_string = None;
                    Ok(ll_id)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/os/LocaleList" => match method_name {
                "<init>" | "isEmpty" => {
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "size" => {
                    self.last_return_value = 1;
                    self.last_return_string = None;
                    Ok(1)
                }
                "get" => {
                    let loc_id = self.allocate_object("Ljava/util/Locale;")?;
                    self.last_return_value = loc_id;
                    self.last_return_string = None;
                    Ok(loc_id)
                }
                "toLanguageTags" => {
                    let sid = self.allocate_string("en-US")?;
                    self.last_return_value = sid;
                    self.last_return_string = Some(String::from("en-US"));
                    Ok(sid)
                }
                "equals" => {
                    let eq = u32::from(arg_values.first() == arg_values.get(1));
                    self.last_return_value = eq;
                    self.last_return_string = None;
                    Ok(eq)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "java/util/Locale" => match method_name {
                "forLanguageTag" | "getDefault" => {
                    let loc_id = self.allocate_object("Ljava/util/Locale;")?;
                    self.last_return_value = loc_id;
                    self.last_return_string = None;
                    Ok(loc_id)
                }
                "getLanguage" => {
                    let sid = self.allocate_string("en")?;
                    self.last_return_value = sid;
                    self.last_return_string = Some(String::from("en"));
                    Ok(sid)
                }
                "getCountry" => {
                    let sid = self.allocate_string("US")?;
                    self.last_return_value = sid;
                    self.last_return_string = Some(String::from("US"));
                    Ok(sid)
                }
                "toString" => {
                    let sid = self.allocate_string("en_US")?;
                    self.last_return_value = sid;
                    self.last_return_string = Some(String::from("en_US"));
                    Ok(sid)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/content/res/Resources$Theme" => match method_name {
                "applyStyle" | "setTo" | "resolveAttribute" => {
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/content/res/TypedArray" => match method_name {
                "getBoolean" | "getColor" | "getDimensionPixelSize" | "getResourceId" | "getInt" => {
                    let def = arg_values.get(2).copied().unwrap_or(0);
                    self.last_return_value = def;
                    self.last_return_string = None;
                    Ok(def)
                }
                "hasValue" | "recycle" => {
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/util/TypedValue" => match method_name {
                "<init>" => {
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "getDimension" => {
                    let bits = 0.0f32.to_bits();
                    self.last_return_value = bits;
                    self.last_return_string = None;
                    Ok(bits)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/view/Window" => match method_name {
                "getDecorView" => {
                    let v_id = if let Some(root) = self.content_view_id {
                        root
                    } else {
                        let fid = self.allocate_object("Landroid/widget/FrameLayout;")?;
                        if let Ok(obj) = self.get_object_mut(fid) {
                            obj.payload = ObjectPayload::View {
                                kind: ViewKind::FrameLayout,
                                text: String::new(),
                                children: Vec::new(),
                            };
                        }
                        fid
                    };
                    self.last_return_value = v_id;
                    self.last_return_string = None;
                    Ok(v_id)
                }
                "getCallback" => {
                    let receiver = arg_values.first().copied().unwrap_or(0);
                    let cb = self.get_object(receiver).ok().map(|o| o.get_field(0xFFE1)).unwrap_or(0);
                    self.last_return_value = cb;
                    self.last_return_string = None;
                    Ok(cb)
                }
                "setCallback" => {
                    let receiver = arg_values.first().copied().unwrap_or(0);
                    let cb = arg_values.get(1).copied().unwrap_or(0);
                    if let Ok(obj) = self.get_object_mut(receiver) {
                        obj.set_field(0xFFE1, cb);
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "setBackgroundDrawable" => {
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/view/LayoutInflater" => match method_name {
                "inflate" => {
                    let v_id = self.allocate_object("Landroid/widget/FrameLayout;")?;
                    if let Ok(obj) = self.get_object_mut(v_id) {
                        obj.payload = ObjectPayload::View {
                            kind: ViewKind::FrameLayout,
                            text: String::new(),
                            children: Vec::new(),
                        };
                    }
                    self.last_return_value = v_id;
                    self.last_return_string = None;
                    Ok(v_id)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/view/ViewTreeObserver" => match method_name {
                "addOnDrawListener" | "removeOnDrawListener" | "addOnGlobalLayoutListener" => {
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/view/ViewConfiguration" => match method_name {
                "get" => {
                    let vc_id = self.allocate_object("Landroid/view/ViewConfiguration;")?;
                    self.last_return_value = vc_id;
                    self.last_return_string = None;
                    Ok(vc_id)
                }
                "getScaledWindowTouchSlop" | "getScaledTouchSlop" => {
                    self.last_return_value = 8;
                    self.last_return_string = None;
                    Ok(8)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/window/OnBackInvokedDispatcher" => match method_name {
                "registerOnBackInvokedCallback" | "unregisterOnBackInvokedCallback" => {
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/app/FragmentManager" => match method_name {
                "findFragmentByTag" | "executePendingTransactions" => {
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/os/Looper" => match method_name {
                "getMainLooper" | "myLooper" => {
                    let existing = self.objects.iter().find(|o| matches!(o.payload, ObjectPayload::Looper)).map(|o| o.id);
                    let id = match existing {
                        Some(id) => id,
                        None => {
                            let id = self.allocate_object("Landroid/os/Looper;")?;
                            if let Ok(obj) = self.get_object_mut(id) {
                                obj.payload = ObjectPayload::Looper;
                            }
                            id
                        }
                    };
                    self.last_return_value = id;
                    self.last_return_string = None;
                    Ok(id)
                }
                "getThread" => {
                    let id = self.allocate_object("Ljava/lang/Thread;")?;
                    self.last_return_value = id;
                    self.last_return_string = None;
                    Ok(id)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            },
            "android/os/Handler" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "<init>" => {
                        let looper_id = arg_values.get(1).copied().unwrap_or(0);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::Handler { looper_id };
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "post" | "postDelayed" => {
                        let runnable_id = arg_values.get(1).copied().unwrap_or(0);
                        if runnable_id == 0 {
                            return Err(self.throw_npe(Some("Null Runnable in Handler.post")));
                        }
                        let delay = if method_name == "postDelayed" {
                            let lo = arg_values.get(2).copied().unwrap_or(0) as u64;
                            let hi = arg_values.get(3).copied().unwrap_or(0) as u64;
                            (((hi << 32) | lo) as i64).max(0) as u64
                        } else {
                            0
                        };
                        let accepted = self.main_looper.queue.enqueue_message(super::looper::Message {
                            what: 0,
                            arg1: 0,
                            arg2: 0,
                            obj_id: runnable_id,
                            target_handler_id: receiver_id,
                            when_ticks: self.now_ticks.saturating_add(delay),
                        });
                        self.last_return_value = u32::from(accepted);
                        self.last_return_string = None;
                        Ok(u32::from(accepted))
                    }
                    "sendEmptyMessage" | "sendEmptyMessageDelayed" => {
                        let what = arg_values.get(1).copied().unwrap_or(0);
                        let delay = if method_name == "sendEmptyMessageDelayed" {
                            let lo = arg_values.get(2).copied().unwrap_or(0) as u64;
                            let hi = arg_values.get(3).copied().unwrap_or(0) as u64;
                            (((hi << 32) | lo) as i64).max(0) as u64
                        } else {
                            0
                        };
                        let accepted = self.main_looper.queue.enqueue_message(super::looper::Message {
                            what,
                            arg1: 0,
                            arg2: 0,
                            obj_id: 0,
                            target_handler_id: receiver_id,
                            when_ticks: self.now_ticks.saturating_add(delay),
                        });
                        self.last_return_value = u32::from(accepted);
                        self.last_return_string = None;
                        Ok(u32::from(accepted))
                    }
                    "removeMessages" => {
                        let what = arg_values.get(1).copied().unwrap_or(0);
                        self.main_looper.queue.remove_handler_messages(receiver_id, what);
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "hasMessages" => {
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null receiver in Handler.hasMessages")));
                        }
                        let what = arg_values.get(1).copied().unwrap_or(0);
                        let has = if self.main_looper.queue.has_handler_messages(receiver_id, what) {
                            1
                        } else {
                            0
                        };
                        self.last_return_value = has;
                        self.last_return_string = None;
                        Ok(has)
                    }
                    "removeCallbacks" => {
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null receiver in Handler.removeCallbacks")));
                        }
                        let runnable_id = arg_values.get(1).copied().unwrap_or(0);
                        if runnable_id != 0 {
                            self.main_looper.queue.remove_handler_callbacks(receiver_id, runnable_id);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "removeCallbacksAndMessages" => {
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null receiver in Handler.removeCallbacksAndMessages")));
                        }
                        let token = arg_values.get(1).copied().unwrap_or(0);
                        if token == 0 {
                            self.main_looper.queue.remove_all_handler_callbacks_and_messages(receiver_id);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "obtainMessage" => {
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null receiver in Handler.obtainMessage")));
                        }
                        let what = arg_values.get(1).copied().unwrap_or(0);
                        let arg1 = arg_values.get(2).copied().unwrap_or(0);
                        let arg2 = arg_values.get(3).copied().unwrap_or(0);
                        let msg_id = self.allocate_object("Landroid/os/Message;")?;
                        if let Ok(obj) = self.get_object_mut(msg_id) {
                            obj.set_field(FIELD_MSG_WHAT, what);
                            obj.set_field(FIELD_MSG_ARG1, arg1);
                            obj.set_field(FIELD_MSG_ARG2, arg2);
                        }
                        self.last_return_value = msg_id;
                        self.last_return_string = None;
                        Ok(msg_id)
                    }
                    "sendMessage" | "sendMessageDelayed" => {
                        if receiver_id == 0 {
                            return Err(self.throw_npe(Some("Null receiver in Handler.sendMessage")));
                        }
                        let msg_id = arg_values.get(1).copied().unwrap_or(0);
                        if msg_id == 0 {
                            return Err(self.throw_npe(Some("Null Message in Handler.sendMessage")));
                        }
                        let (what, arg1, arg2) = {
                            let obj = self.get_object(msg_id)?;
                            (
                                obj.get_field(FIELD_MSG_WHAT),
                                obj.get_field(FIELD_MSG_ARG1),
                                obj.get_field(FIELD_MSG_ARG2),
                            )
                        };
                        let delay = if method_name == "sendMessageDelayed" {
                            let lo = arg_values.get(2).copied().unwrap_or(0) as u64;
                            let hi = arg_values.get(3).copied().unwrap_or(0) as u64;
                            (((hi << 32) | lo) as i64).max(0) as u64
                        } else {
                            0
                        };
                        let accepted = self.main_looper.queue.enqueue_message(super::looper::Message {
                            what,
                            arg1: arg1 as i32,
                            arg2: arg2 as i32,
                            obj_id: 0,
                            target_handler_id: receiver_id,
                            when_ticks: self.now_ticks.saturating_add(delay),
                        });
                        self.last_return_value = u32::from(accepted);
                        self.last_return_string = None;
                        Ok(u32::from(accepted))
                    }
                    "getLooper" => {
                        let looper_id = match &self.get_object(receiver_id)?.payload {
                            ObjectPayload::Handler { looper_id } => *looper_id,
                            _ => 0,
                        };
                        self.last_return_value = looper_id;
                        self.last_return_string = None;
                        Ok(looper_id)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "android/util/SparseArray" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "<init>" => {
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::SparseArray(BTreeMap::new());
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "put" | "append" => {
                        let key = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let val = arg_values.get(2).copied().unwrap_or(0);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SparseArray(map) = &mut obj.payload {
                                map.insert(key, val);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "get" => {
                        let key = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let default_val = arg_values.get(2).copied().unwrap_or(0);
                        let val = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::SparseArray(map) => map.get(&key).copied(),
                            _ => None,
                        }).unwrap_or(default_val);
                        self.last_return_value = val;
                        self.last_return_string = None;
                        Ok(val)
                    }
                    "remove" | "delete" => {
                        let key = arg_values.get(1).copied().unwrap_or(0) as i32;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SparseArray(map) = &mut obj.payload {
                                map.remove(&key);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "removeAt" => {
                        let idx = arg_values.get(1).copied().unwrap_or(0) as usize;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SparseArray(map) = &mut obj.payload {
                                if let Some(&k) = map.keys().nth(idx) {
                                    map.remove(&k);
                                }
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "clear" => {
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SparseArray(map) = &mut obj.payload {
                                map.clear();
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "size" => {
                        let sz = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::SparseArray(map) => Some(map.len() as u32),
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = sz;
                        self.last_return_string = None;
                        Ok(sz)
                    }
                    "keyAt" => {
                        let idx = arg_values.get(1).copied().unwrap_or(0) as usize;
                        let k = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::SparseArray(map) => map.keys().nth(idx).map(|&k| k as u32),
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = k;
                        self.last_return_string = None;
                        Ok(k)
                    }
                    "valueAt" => {
                        let idx = arg_values.get(1).copied().unwrap_or(0) as usize;
                        let v = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::SparseArray(map) => map.values().nth(idx).copied(),
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = v;
                        self.last_return_string = None;
                        Ok(v)
                    }
                    "setValueAt" => {
                        let idx = arg_values.get(1).copied().unwrap_or(0) as usize;
                        let val = arg_values.get(2).copied().unwrap_or(0);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SparseArray(map) = &mut obj.payload {
                                if let Some(slot) = map.values_mut().nth(idx) {
                                    *slot = val;
                                }
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "indexOfKey" => {
                        let key = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let idx = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::SparseArray(map) => map.keys().position(|&k| k == key).map(|i| i as i32),
                            _ => None,
                        }).unwrap_or(-1) as u32;
                        self.last_return_value = idx;
                        self.last_return_string = None;
                        Ok(idx)
                    }
                    "indexOfValue" => {
                        let val = arg_values.get(1).copied().unwrap_or(0);
                        let idx = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::SparseArray(map) => map.values().position(|&v| v == val).map(|i| i as i32),
                            _ => None,
                        }).unwrap_or(-1) as u32;
                        self.last_return_value = idx;
                        self.last_return_string = None;
                        Ok(idx)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "android/util/ArrayMap" | "androidx/collection/ArrayMap" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "<init>" => {
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::ArrayMap(Vec::new());
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "put" => {
                        let key_id = arg_values.get(1).copied().unwrap_or(0);
                        let key_str = self.get_string_payload(key_id).or_else(|| {
                            arg_registers.get(1).copied().and_then(|r| self.string_registers.get(r)).and_then(|s| s.clone())
                        });
                        let val = arg_values.get(2).copied().unwrap_or(0);
                        let mut prev = 0u32;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::ArrayMap(entries) = &mut obj.payload {
                                if let Some(entry) = entries.iter_mut().find(|(k, ks, _)| {
                                    *k == key_id || (key_str.is_some() && *ks == key_str)
                                }) {
                                    prev = entry.2;
                                    entry.2 = val;
                                } else {
                                    entries.push((key_id, key_str, val));
                                }
                            }
                        }
                        self.last_return_value = prev;
                        self.last_return_string = None;
                        Ok(prev)
                    }
                    "get" | "containsKey" => {
                        let key_id = arg_values.get(1).copied().unwrap_or(0);
                        let key_str = self.get_string_payload(key_id).or_else(|| {
                            arg_registers.get(1).copied().and_then(|r| self.string_registers.get(r)).and_then(|s| s.clone())
                        });
                        let found = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::ArrayMap(entries) => entries.iter().find(|(k, ks, _)| {
                                *k == key_id || (key_str.is_some() && *ks == key_str)
                            }).map(|(_, _, v)| *v),
                            _ => None,
                        });
                        let ret = if method_name == "containsKey" {
                            if found.is_some() { 1 } else { 0 }
                        } else {
                            found.unwrap_or(0)
                        };
                        self.last_return_value = ret;
                        self.last_return_string = None;
                        Ok(ret)
                    }
                    "remove" => {
                        let key_id = arg_values.get(1).copied().unwrap_or(0);
                        let key_str = self.get_string_payload(key_id).or_else(|| {
                            arg_registers.get(1).copied().and_then(|r| self.string_registers.get(r)).and_then(|s| s.clone())
                        });
                        let mut removed = 0u32;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::ArrayMap(entries) = &mut obj.payload {
                                if let Some(pos) = entries.iter().position(|(k, ks, _)| {
                                    *k == key_id || (key_str.is_some() && *ks == key_str)
                                }) {
                                    removed = entries.remove(pos).2;
                                }
                            }
                        }
                        self.last_return_value = removed;
                        self.last_return_string = None;
                        Ok(removed)
                    }
                    "keyAt" | "valueAt" => {
                        let idx = arg_values.get(1).copied().unwrap_or(0) as usize;
                        let ret = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::ArrayMap(entries) => entries.get(idx).map(|(k, _, v)| {
                                if method_name == "keyAt" { *k } else { *v }
                            }),
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = ret;
                        self.last_return_string = None;
                        Ok(ret)
                    }
                    "size" | "isEmpty" => {
                        let len = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::ArrayMap(entries) => Some(entries.len()),
                            _ => None,
                        }).unwrap_or(0);
                        let ret = if method_name == "isEmpty" {
                            if len == 0 { 1 } else { 0 }
                        } else {
                            len as u32
                        };
                        self.last_return_value = ret;
                        self.last_return_string = None;
                        Ok(ret)
                    }
                    "clear" => {
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::ArrayMap(entries) = &mut obj.payload {
                                entries.clear();
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "kotlin/Pair" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "<init>" => {
                        let first = arg_values.get(1).copied().unwrap_or(0);
                        let second = arg_values.get(2).copied().unwrap_or(0);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::KotlinPair { first, second };
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "getFirst" | "component1" => {
                        let v = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::KotlinPair { first, .. } => Some(*first),
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = v;
                        self.last_return_string = None;
                        Ok(v)
                    }
                    "getSecond" | "component2" => {
                        let v = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::KotlinPair { second, .. } => Some(*second),
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = v;
                        self.last_return_string = None;
                        Ok(v)
                    }
                    "toString" => {
                        let (a, b) = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::KotlinPair { first, second } => Some((*first, *second)),
                            _ => None,
                        }).unwrap_or((0, 0));
                        let sa = self.get_string_payload(a).unwrap_or_else(|| alloc::format!("{}", a));
                        let sb = self.get_string_payload(b).unwrap_or_else(|| alloc::format!("{}", b));
                        let s = alloc::format!("({}, {})", sa, sb);
                        let id = self.allocate_string(&s)?;
                        self.last_return_value = id;
                        self.last_return_string = Some(s);
                        Ok(id)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "kotlin/Triple" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "<init>" => {
                        let first = arg_values.get(1).copied().unwrap_or(0);
                        let second = arg_values.get(2).copied().unwrap_or(0);
                        let third = arg_values.get(3).copied().unwrap_or(0);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::KotlinTriple { first, second, third };
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "getFirst" | "component1" => {
                        let v = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::KotlinTriple { first, .. } => Some(*first),
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = v;
                        self.last_return_string = None;
                        Ok(v)
                    }
                    "getSecond" | "component2" => {
                        let v = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::KotlinTriple { second, .. } => Some(*second),
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = v;
                        self.last_return_string = None;
                        Ok(v)
                    }
                    "getThird" | "component3" => {
                        let v = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::KotlinTriple { third, .. } => Some(*third),
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = v;
                        self.last_return_string = None;
                        Ok(v)
                    }
                    "toString" => {
                        let (a, b, c) = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::KotlinTriple { first, second, third } => Some((*first, *second, *third)),
                            _ => None,
                        }).unwrap_or((0, 0, 0));
                        let sa = self.get_string_payload(a).unwrap_or_else(|| alloc::format!("{}", a));
                        let sb = self.get_string_payload(b).unwrap_or_else(|| alloc::format!("{}", b));
                        let sc = self.get_string_payload(c).unwrap_or_else(|| alloc::format!("{}", c));
                        let s = alloc::format!("({}, {}, {})", sa, sb, sc);
                        let id = self.allocate_string(&s)?;
                        self.last_return_value = id;
                        self.last_return_string = Some(s);
                        Ok(id)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "android/content/ContentValues" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "<init>" => {
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::ContentValues(BTreeMap::new());
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "put" => {
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let val = self.sql_value_from_dalvik_arg(arg_registers, arg_values, 2);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::ContentValues(cv) = &mut obj.payload {
                                cv.insert(key, val);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "putNull" => {
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::ContentValues(cv) = &mut obj.payload {
                                cv.insert(key, SqlValue::Null);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "getAsString" => {
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let val = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::ContentValues(cv) => cv.get(&key).map(|v| v.as_str()),
                            _ => None,
                        });
                        if let Some(s) = val {
                            let id = self.allocate_string(&s)?;
                            self.last_return_value = id;
                            self.last_return_string = Some(s);
                            Ok(id)
                        } else {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(0)
                        }
                    }
                    "getAsInteger" => {
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let val = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::ContentValues(cv) => cv.get(&key).map(|v| v.as_i64() as i32),
                            _ => None,
                        });
                        if let Some(i) = val {
                            let bid = self.allocate_object("Ljava/lang/Integer;")?;
                            if let Ok(bo) = self.get_object_mut(bid) {
                                bo.payload = ObjectPayload::BoxedInteger(i);
                            }
                            self.last_return_value = bid;
                            self.last_return_string = None;
                            Ok(bid)
                        } else {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(0)
                        }
                    }
                    "containsKey" => {
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let has = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::ContentValues(cv) => Some(if cv.contains_key(&key) { 1 } else { 0 }),
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = has;
                        self.last_return_string = None;
                        Ok(has)
                    }
                    "remove" => {
                        let key = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::ContentValues(cv) = &mut obj.payload {
                                cv.remove(&key);
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "clear" => {
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::ContentValues(cv) = &mut obj.payload {
                                cv.clear();
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "size" => {
                        let sz = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::ContentValues(cv) => Some(cv.len() as u32),
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = sz;
                        self.last_return_string = None;
                        Ok(sz)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "android/database/sqlite/SQLiteDatabase" => {
                match method_name {
                    "openOrCreateDatabase" => {
                        let path = self.resolve_view_string_arg(dex, arg_registers, arg_values, 0);
                        let (db_id, _) = self.sqlite_open_or_create_db(&path)?;
                        self.last_return_value = db_id;
                        self.last_return_string = None;
                        Ok(db_id)
                    }
                    "execSQL" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let sql = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let mut bind_args = Vec::new();
                        if let Some(&arr_id) = arg_values.get(2) {
                            if arr_id != 0 {
                                if let Ok(arr_obj) = self.get_object(arr_id) {
                                    if let Some(elems) = &arr_obj.array_elements {
                                        for &eid in elems {
                                            bind_args.push(self.sql_value_from_dalvik_arg(&[], &[eid], 0));
                                        }
                                    }
                                }
                            }
                        }
                        self.sqlite_exec_sql(receiver_id, &sql, &bind_args)?;
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "insert" | "insertOrThrow" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let table = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let cv_id = arg_values.get(3).copied().unwrap_or(0);
                        let cv_map = self.get_object(cv_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::ContentValues(cv) => Some(cv.clone()),
                            _ => None,
                        }).unwrap_or_default();
                        let mut snapshot_to_save = None;
                        let row_id: i64 = {
                            let obj = self.get_object_mut(receiver_id)?;
                            let ObjectPayload::SqliteDatabase(db) = &mut obj.payload else {
                                return Err(DalvikVmError::InvalidBytecode);
                            };
                            if let Some(tbl) = db.tables.get_mut(&table) {
                                let rid = tbl.next_rowid;
                                tbl.next_rowid += 1;
                                tbl.rows.push(cv_map);
                                if !db.in_transaction {
                                    snapshot_to_save = Some(db.clone());
                                }
                                rid
                            } else {
                                -1
                            }
                        };
                        if let Some(snap) = snapshot_to_save {
                            self.save_sqlite_to_vfs(&snap);
                        }
                        self.last_return_value = (row_id as u64 & 0xFFFF_FFFF) as u32;
                        self.last_return_wide_hi = ((row_id as u64 >> 32) & 0xFFFF_FFFF) as u32;
                        self.last_return_string = None;
                        Ok(self.last_return_value)
                    }
                    "update" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let table = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let cv_id = arg_values.get(2).copied().unwrap_or(0);
                        let cv_map = self.get_object(cv_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::ContentValues(cv) => Some(cv.clone()),
                            _ => None,
                        }).unwrap_or_default();
                        let where_clause = if arg_values.get(3).copied().unwrap_or(0) != 0 {
                            Some(self.resolve_view_string_arg(dex, arg_registers, arg_values, 3))
                        } else {
                            None
                        };
                        let where_args = self.extract_sql_string_array_arg(arg_values.get(4).copied().unwrap_or(0));
                        let mut snapshot_to_save = None;
                        let mut updated = 0u32;
                        {
                            let obj = self.get_object_mut(receiver_id)?;
                            let ObjectPayload::SqliteDatabase(db) = &mut obj.payload else {
                                return Err(DalvikVmError::InvalidBytecode);
                            };
                            if let Some(tbl) = db.tables.get_mut(&table) {
                                for row in &mut tbl.rows {
                                    if Self::sqlite_row_matches_where(row, where_clause.as_deref(), &where_args) {
                                        for (k, v) in &cv_map {
                                            row.insert(k.clone(), v.clone());
                                        }
                                        updated += 1;
                                    }
                                }
                                if !db.in_transaction {
                                    snapshot_to_save = Some(db.clone());
                                }
                            }
                        }
                        if let Some(snap) = snapshot_to_save {
                            self.save_sqlite_to_vfs(&snap);
                        }
                        self.last_return_value = updated;
                        self.last_return_string = None;
                        Ok(updated)
                    }
                    "delete" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let table = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let where_clause = if arg_values.get(2).copied().unwrap_or(0) != 0 {
                            Some(self.resolve_view_string_arg(dex, arg_registers, arg_values, 2))
                        } else {
                            None
                        };
                        let where_args = self.extract_sql_string_array_arg(arg_values.get(3).copied().unwrap_or(0));
                        let mut snapshot_to_save = None;
                        let mut deleted = 0u32;
                        {
                            let obj = self.get_object_mut(receiver_id)?;
                            let ObjectPayload::SqliteDatabase(db) = &mut obj.payload else {
                                return Err(DalvikVmError::InvalidBytecode);
                            };
                            if let Some(tbl) = db.tables.get_mut(&table) {
                                let before = tbl.rows.len();
                                tbl.rows.retain(|row| !Self::sqlite_row_matches_where(row, where_clause.as_deref(), &where_args));
                                deleted = (before - tbl.rows.len()) as u32;
                                if !db.in_transaction {
                                    snapshot_to_save = Some(db.clone());
                                }
                            }
                        }
                        if let Some(snap) = snapshot_to_save {
                            self.save_sqlite_to_vfs(&snap);
                        }
                        self.last_return_value = deleted;
                        self.last_return_string = None;
                        Ok(deleted)
                    }
                    "query" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let table = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let cols: Vec<String> = self
                            .extract_sql_string_array_arg(arg_values.get(2).copied().unwrap_or(0))
                            .into_iter()
                            .map(|v| v.as_str())
                            .collect();
                        let selection = if arg_values.get(3).copied().unwrap_or(0) != 0 {
                            Some(self.resolve_view_string_arg(dex, arg_registers, arg_values, 3))
                        } else {
                            None
                        };
                        let sel_args = self.extract_sql_string_array_arg(arg_values.get(4).copied().unwrap_or(0));
                        let order_by = if arg_values.get(6).copied().unwrap_or(0) != 0 {
                            Some(self.resolve_view_string_arg(dex, arg_registers, arg_values, 6))
                        } else {
                            None
                        };
                        let limit = if arg_values.get(7).copied().unwrap_or(0) != 0 {
                            Some(self.resolve_view_string_arg(dex, arg_registers, arg_values, 7))
                        } else {
                            None
                        };
                        let c_id = self.sqlite_query_to_cursor(
                            receiver_id,
                            &table,
                            if cols.is_empty() { None } else { Some(&cols) },
                            selection.as_deref(),
                            &sel_args,
                            order_by.as_deref(),
                            limit.as_deref(),
                        )?;
                        self.last_return_value = c_id;
                        self.last_return_string = None;
                        Ok(c_id)
                    }
                    "rawQuery" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let sql = self.resolve_view_string_arg(dex, arg_registers, arg_values, 1);
                        let sel_args = self.extract_sql_string_array_arg(arg_values.get(2).copied().unwrap_or(0));
                        let c_id = self.sqlite_raw_query(receiver_id, &sql, &sel_args)?;
                        self.last_return_value = c_id;
                        self.last_return_string = None;
                        Ok(c_id)
                    }
                    "beginTransaction" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SqliteDatabase(db) = &mut obj.payload {
                                db.tx_snapshot = Some(db.tables.clone());
                                db.in_transaction = true;
                                db.tx_successful = false;
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "setTransactionSuccessful" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SqliteDatabase(db) = &mut obj.payload {
                                db.tx_successful = true;
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "endTransaction" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let mut to_save = None;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SqliteDatabase(db) = &mut obj.payload {
                                if !db.tx_successful {
                                    if let Some(prev) = db.tx_snapshot.take() {
                                        db.tables = prev;
                                    }
                                } else {
                                    db.tx_snapshot = None;
                                }
                                db.in_transaction = false;
                                db.tx_successful = false;
                                to_save = Some(db.clone());
                            }
                        }
                        if let Some(snap) = to_save {
                            self.save_sqlite_to_vfs(&snap);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "inTransaction" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let in_tx = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::SqliteDatabase(db) => Some(if db.in_transaction { 1 } else { 0 }),
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = in_tx;
                        self.last_return_string = None;
                        Ok(in_tx)
                    }
                    "getVersion" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let ver = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::SqliteDatabase(db) => Some(db.version as u32),
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = ver;
                        self.last_return_string = None;
                        Ok(ver)
                    }
                    "setVersion" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let ver = arg_values.get(1).copied().unwrap_or(0) as i32;
                        let mut to_save = None;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SqliteDatabase(db) = &mut obj.payload {
                                db.version = ver;
                                to_save = Some(db.clone());
                            }
                        }
                        if let Some(snap) = to_save {
                            self.save_sqlite_to_vfs(&snap);
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "isOpen" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        let open = self.get_object(receiver_id).ok().and_then(|o| match &o.payload {
                            ObjectPayload::SqliteDatabase(db) => Some(if !db.closed { 1 } else { 0 }),
                            _ => None,
                        }).unwrap_or(0);
                        self.last_return_value = open;
                        self.last_return_string = None;
                        Ok(open)
                    }
                    "close" => {
                        let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            if let ObjectPayload::SqliteDatabase(db) = &mut obj.payload {
                                db.closed = true;
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "android/database/sqlite/SQLiteOpenHelper" => {
                let receiver_id = *arg_values.first().ok_or(DalvikVmError::InvalidBytecode)?;
                match method_name {
                    "<init>" => {
                        let name = self.resolve_view_string_arg(dex, arg_registers, arg_values, 2);
                        let version = arg_values.get(4).copied().unwrap_or(1) as i32;
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::SqliteOpenHelper { name, version, db_id: None };
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "getWritableDatabase" | "getReadableDatabase" => {
                        let (name, version, cached_db) = match &self.get_object(receiver_id)?.payload {
                            ObjectPayload::SqliteOpenHelper { name, version, db_id } => (name.clone(), *version, *db_id),
                            _ => return Err(DalvikVmError::InvalidBytecode),
                        };
                        let db_id = if let Some(id) = cached_db {
                            id
                        } else {
                            let (id, _is_new) = self.sqlite_open_or_create_db(&name)?;
                            let mut to_save = None;
                            if let Ok(db_obj) = self.get_object_mut(id) {
                                if let ObjectPayload::SqliteDatabase(db) = &mut db_obj.payload {
                                    if db.version == 0 {
                                        db.version = version;
                                        to_save = Some(db.clone());
                                    }
                                }
                            }
                            if let Some(snap) = to_save {
                                self.save_sqlite_to_vfs(&snap);
                            }
                            if let Ok(h_obj) = self.get_object_mut(receiver_id) {
                                if let ObjectPayload::SqliteOpenHelper { db_id: slot, .. } = &mut h_obj.payload {
                                    *slot = Some(id);
                                }
                            }
                            id
                        };
                        self.last_return_value = db_id;
                        self.last_return_string = None;
                        Ok(db_id)
                    }
                    "getDatabaseName" => {
                        let name = match &self.get_object(receiver_id)?.payload {
                            ObjectPayload::SqliteOpenHelper { name, .. } => name.clone(),
                            _ => String::new(),
                        };
                        let id = self.allocate_string(&name)?;
                        self.last_return_value = id;
                        self.last_return_string = Some(name);
                        Ok(id)
                    }
                    "close" => {
                        let cached_db = match &mut self.get_object_mut(receiver_id)?.payload {
                            ObjectPayload::SqliteOpenHelper { db_id, .. } => db_id.take(),
                            _ => None,
                        };
                        if let Some(id) = cached_db {
                            if let Ok(db_obj) = self.get_object_mut(id) {
                                if let ObjectPayload::SqliteDatabase(db) = &mut db_obj.payload {
                                    db.closed = true;
                                }
                            }
                        }
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    _ => Err(DalvikVmError::UnsupportedFrameworkApi),
                }
            }
            "android/content/Context"
            | "android/content/ContextWrapper"
            | "android/view/ContextThemeWrapper"
            | "android/app/Application" => {
                self.dispatch_context_method(dex, method_name, arg_registers, arg_values, host)
            }
            "android/app/Activity"
            | "androidx/appcompat/app/AppCompatActivity"
            | "androidx/fragment/app/FragmentActivity"
                if matches!(
                    method_name,
                    "<init>"
                        | "onCreate"
                        | "onStart"
                        | "onResume"
                        | "onPause"
                        | "onStop"
                        | "onDestroy"
                        | "finish"
                        | "isFinishing"
                ) =>
            {
                match method_name {
                    "<init>" => {
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "onCreate" => {
                        if self.activity_lifecycle.current_state() != super::framework::ActivityLifecycleState::Uninitialized {
                            self.activity_lifecycle.reset();
                        }
                        let _ = self.activity_lifecycle.transition_to(super::framework::ActivityLifecycleState::Created);
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "onStart" => {
                        let _ = self.activity_lifecycle.transition_to(super::framework::ActivityLifecycleState::Started);
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "onResume" => {
                        let _ = self.activity_lifecycle.transition_to(super::framework::ActivityLifecycleState::Resumed);
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "onPause" => {
                        let _ = self.activity_lifecycle.transition_to(super::framework::ActivityLifecycleState::Paused);
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "onStop" => {
                        let _ = self.activity_lifecycle.transition_to(super::framework::ActivityLifecycleState::Stopped);
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "onDestroy" => {
                        let _ = self.activity_lifecycle.transition_to(super::framework::ActivityLifecycleState::Destroyed);
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "finish" => {
                        let _ = self.activity_lifecycle.finish();
                        self.last_return_value = 0;
                        self.last_return_string = None;
                        Ok(0)
                    }
                    "isFinishing" => {
                        let res = if self.activity_lifecycle.is_finishing() { 1 } else { 0 };
                        self.last_return_value = res;
                        self.last_return_string = None;
                        Ok(res)
                    }
                    _ => unreachable!(),
                }
            }
            "android/app/Activity"
            | "androidx/appcompat/app/AppCompatActivity"
            | "androidx/fragment/app/FragmentActivity" => {
                self.dispatch_context_method(dex, method_name, arg_registers, arg_values, host)
            }
            _ => {
                let string_args = [
                    if !arg_registers.is_empty() && arg_registers[0] < self.string_registers.len() {
                        self.string_registers[arg_registers[0]].as_deref()
                    } else {
                        None
                    },
                    if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                        self.string_registers[arg_registers[1]].as_deref()
                    } else {
                        None
                    },
                ];
                match super::framework::dispatch(class_name, method_name, &string_args, &mut self.captured_logs) {
                    Ok(super::framework::AndroidFrameworkResult::Return(value)) => {
                        self.last_return_value = value;
                        self.last_return_string = None;
                        Ok(value)
                    }
                    Ok(super::framework::AndroidFrameworkResult::ReturnString(s)) => {
                        self.last_return_value = 0;
                        self.last_return_string = Some(alloc::string::String::from(s));
                        Ok(0)
                    }
                    Ok(super::framework::AndroidFrameworkResult::ReturnOwnedString(s)) => {
                        self.last_return_value = 0;
                        self.last_return_string = Some(s);
                        Ok(0)
                    }
                    Ok(super::framework::AndroidFrameworkResult::Service(svc)) => {
                        self.last_return_value = svc.handle();
                        self.last_return_string = None;
                        Ok(svc.handle())
                    }
                    Err(super::framework::AndroidFrameworkError::UnsupportedApi) => Err(DalvikVmError::UnsupportedFrameworkApi),
                    Err(_) => Err(DalvikVmError::SecurityViolationForbiddenApi),
                }
            }
        }
    }

    /// Runs a class's `<clinit>` exactly once before its first use, matching the
    /// JVM "initialize on first active use" rule. The class is marked initialized
    /// before its body runs so a re-entrant call is a no-op. The caller's register
    /// frame is saved/restored so the initializer cannot clobber live registers.
    fn ensure_class_initialized(
        &mut self,
        dex: &DexPackage,
        class_name: &str,
    ) -> Result<(), DalvikVmError> {
        if self.initialized_classes.contains(class_name) {
            return Ok(());
        }
        self.initialized_classes.insert(String::from(class_name));
        let clinit = match dex
            .methods
            .iter()
            .find(|m| m.class_name == class_name && m.method_name == "<clinit>")
        {
            Some(m) => m,
            None => return Ok(()),
        };
        let frame_size = (clinit.registers_size as usize).max(32).min(MAX_REGISTERS_LIMIT);
        let saved_regs = core::mem::replace(&mut self.registers, alloc::vec![0u32; frame_size]);
        let saved_strs =
            core::mem::replace(&mut self.string_registers, alloc::vec![None; frame_size]);
        let saved_depth = self.call_depth;
        self.call_depth = self.call_depth.max(1);
        let res = self.invoke_method_inner(dex, class_name, "<clinit>", None);
        self.call_depth = saved_depth;
        self.registers = saved_regs;
        self.string_registers = saved_strs;
        res.map(|_| ())
    }

    /// Invokes a specific method on a class by name, executing its Dalvik bytecode.
    pub fn invoke_method(
        &mut self,
        dex: &DexPackage,
        class_name: &str,
        method_name: &str,
    ) -> Result<u32, DalvikVmError> {
        self.invoke_method_with_host(dex, class_name, method_name, None)
    }

    /// Invokes a specific method on a class by name with explicit Dalvik
    /// parameter register values (`p0..pN`).
    pub fn invoke_method_with_args(
        &mut self,
        dex: &DexPackage,
        class_name: &str,
        method_name: &str,
        args: &[u32],
    ) -> Result<u32, DalvikVmError> {
        self.invoke_method_with_host_and_args(dex, class_name, method_name, None, args)
    }

    /// Invokes a specific method on a class by name with an optional [`ComponentHost`]
    /// for dispatching `Context` and `ContentResolver` component calls back to `AcrManager`.
    pub fn invoke_method_with_host<'h>(
        &mut self,
        dex: &DexPackage,
        class_name: &str,
        method_name: &str,
        host: Option<&mut (dyn ComponentHost + 'h)>,
    ) -> Result<u32, DalvikVmError> {
        self.invoke_method_with_host_and_args(dex, class_name, method_name, host, &[])
    }

    /// Invokes a specific method on a class by name with an optional [`ComponentHost`]
    /// and explicit Dalvik parameter register values (`p0..pN`).
    pub fn invoke_method_with_host_and_args<'h>(
        &mut self,
        dex: &DexPackage,
        class_name: &str,
        method_name: &str,
        host: Option<&mut (dyn ComponentHost + 'h)>,
        args: &[u32],
    ) -> Result<u32, DalvikVmError> {
        if self.call_depth >= 32 {
            return Err(DalvikVmError::ExecutionStepLimit);
        }
        if method_name != "<clinit>" {
            self.ensure_class_initialized(dex, class_name)?;
        }
        let method_meta = dex
            .methods
            .iter()
            .find(|m| m.class_name == class_name && m.method_name == method_name)
            .map(|m| (m.registers_size as usize, m.ins_size as usize));
        let initial_size = method_meta.map(|(r, _)| r).unwrap_or(32).max(32).min(MAX_REGISTERS_LIMIT);
        let saved_regs = if self.call_depth == 0 {
            self.last_unsupported_api = None;
            self.registers = alloc::vec![0u32; initial_size];
            self.string_registers = alloc::vec![None; initial_size];
            None
        } else {
            let regs = core::mem::take(&mut self.registers);
            let strs = core::mem::take(&mut self.string_registers);
            self.registers = alloc::vec![0u32; initial_size];
            self.string_registers = alloc::vec![None; initial_size];
            Some((regs, strs))
        };
        if !args.is_empty() {
            let (regs_sz, ins_sz) = method_meta.unwrap_or((initial_size, args.len()));
            let param_start = regs_sz.saturating_sub(ins_sz);
            for (idx, &val) in args.iter().enumerate() {
                let reg_idx = param_start + idx;
                if reg_idx < self.registers.len() {
                    self.registers[reg_idx] = val;
                }
            }
        }
        self.call_depth += 1;
        let result = self.invoke_method_inner_with_proto(dex, class_name, method_name, None, host);
        self.call_depth -= 1;
        if let Some((regs, strs)) = saved_regs {
            self.registers = regs;
            self.string_registers = strs;
        }
        result
    }

    fn invoke_resolved_dex_method<'h>(
        &mut self,
        dex: &DexPackage,
        class_name: &str,
        method_name: &str,
        proto_shorty: &str,
        reg_sz: u16,
        ins_sz: u16,
        arg_vals: &[u32],
        arg_strs: &[Option<String>],
        host: Option<&mut (dyn ComponentHost + 'h)>,
    ) -> Result<u32, DalvikVmError> {
        if self.call_depth >= 32 {
            return Err(DalvikVmError::ExecutionStepLimit);
        }
        if method_name != "<clinit>" {
            self.ensure_class_initialized(dex, class_name)?;
        }
        let target_registers_size = reg_sz as usize;
        let target_ins_size = ins_sz as usize;
        if arg_vals.len() != target_ins_size
            || target_ins_size > target_registers_size
            || target_registers_size > MAX_REGISTERS_LIMIT
        {
            return Err(DalvikVmError::InvalidBytecode);
        }
        let caller_registers = core::mem::take(&mut self.registers);
        let caller_strings = core::mem::take(&mut self.string_registers);
        let frame_len = target_registers_size.max(32);
        self.registers = alloc::vec![0u32; frame_len];
        self.string_registers = alloc::vec![None; frame_len];
        let base = target_registers_size - target_ins_size;
        for (i, &val) in arg_vals.iter().enumerate() {
            self.registers[base + i] = val;
            if let Some(s) = arg_strs.get(i).and_then(|o| o.clone()) {
                self.string_registers[base + i] = Some(s);
            }
        }
        self.call_depth += 1;
        let result = self.invoke_method_inner_with_proto(
            dex,
            class_name,
            method_name,
            Some(proto_shorty),
            host,
        );
        self.call_depth -= 1;
        self.registers = caller_registers;
        self.string_registers = caller_strings;
        result
    }

    fn invoke_method_inner<'h>(
        &mut self,
        dex: &DexPackage,
        class_name: &str,
        method_name: &str,
        host: Option<&mut (dyn ComponentHost + 'h)>,
    ) -> Result<u32, DalvikVmError> {
        self.invoke_method_inner_with_proto(dex, class_name, method_name, None, host)
    }

    fn invoke_method_inner_with_proto<'h>(
        &mut self,
        dex: &DexPackage,
        class_name: &str,
        method_name: &str,
        proto_shorty: Option<&str>,
        host: Option<&mut (dyn ComponentHost + 'h)>,
    ) -> Result<u32, DalvikVmError> {
        // 1. Locate the method definition in the parsed DEX binary
        let method = proto_shorty
            .filter(|p| !p.is_empty())
            .and_then(|p| {
                dex.methods
                    .iter()
                    .find(|m| m.class_name == class_name && m.method_name == method_name && m.proto_shorty == p)
            })
            .or_else(|| {
                dex.methods
                    .iter()
                    .find(|m| m.class_name == class_name && m.method_name == method_name)
            })
            .ok_or(DalvikVmError::MethodNotFound)?;

        let Some(code_header_end) = method.code_offset.checked_add(16) else {
            return Err(DalvikVmError::InvalidBytecode);
        };
        if method.code_offset == 0 || code_header_end > dex.raw.len() {
            return Err(DalvikVmError::InvalidBytecode);
        }

        // Dynamically resize register frames to method-defined registers_size (up to MAX_REGISTERS_LIMIT)
        let frame_size = (method.registers_size as usize).max(32);
        if frame_size > MAX_REGISTERS_LIMIT {
            return Err(DalvikVmError::RegisterOutOfBounds);
        }
        if self.registers.len() < frame_size {
            self.registers.resize(frame_size, 0);
        }
        if self.string_registers.len() < frame_size {
            self.string_registers.resize(frame_size, None);
        }

        // 2. Read instruction stream parameters from code_item
        let insns_count = u32::from_le_bytes(
            dex.raw[method.code_offset + 12..method.code_offset + 16]
                .try_into()
                .map_err(|_| DalvikVmError::InvalidBytecode)?,
        ) as usize;

        let Some(insns_bytes_len) = insns_count.checked_mul(2) else {
            return Err(DalvikVmError::InvalidBytecode);
        };
        let insns_start = code_header_end;
        let Some(insns_end) = insns_start.checked_add(insns_bytes_len) else {
            return Err(DalvikVmError::InvalidBytecode);
        };
        if insns_end > dex.raw.len() {
            return Err(DalvikVmError::InvalidBytecode);
        }

        let insns = &dex.raw[insns_start..insns_end];
        let prev_exec_class = core::mem::replace(&mut self.current_exec_class, String::from(class_name));
        let prev_exec_method = core::mem::replace(&mut self.current_exec_method, String::from(method_name));
        let res = self.interpret_insns_with_code_offset_and_host(
            dex,
            method.registers_size,
            method.code_offset,
            insns,
            host,
        );
        self.current_exec_class = prev_exec_class;
        self.current_exec_method = prev_exec_method;
        res
    }

    /// Resolves virtual method implementation by traversing runtime receiver class inheritance hierarchy.
    pub fn resolve_virtual_method<'a>(
        &self,
        dex: &'a DexPackage,
        receiver_class: &str,
        method_name: &str,
        proto_shorty: &str,
    ) -> Option<&'a DexMethod> {
        let mut curr = receiver_class;
        let mut depth = 0;
        while depth < 32 {
            if let Some(m) = dex.methods.iter().find(|m| {
                m.class_name == curr
                    && m.method_name == method_name
                    && m.proto_shorty == proto_shorty
                    && !m.is_direct
            }) {
                return Some(m);
            }

            if let Some(super_desc) = find_dex_superclass(dex, curr) {
                curr = super_desc;
            } else if let Some(framework_super) = get_framework_superclass(curr) {
                curr = framework_super;
            } else {
                break;
            }
            depth += 1;
        }
        None
    }

    /// Checks if a source class is compatible with/assignable to target class descriptor.
    pub fn is_type_compatible(&self, dex: &DexPackage, source_desc: &str, target_desc: &str) -> bool {
        is_type_compatible(dex, source_desc, target_desc)
    }

    fn resolve_method_id_ref(dex: &DexPackage, method_index: usize) -> Option<(String, String, String)> {
        if let Some(m) = dex.methods.iter().find(|m| m.method_index == method_index) {
            return Some((m.class_name.clone(), m.method_name.clone(), m.proto_shorty.clone()));
        }
        let method_ids_size = u32::from_le(dex.header.method_ids_size) as usize;
        if method_index >= method_ids_size {
            return None;
        }
        let method_ids_off = u32::from_le(dex.header.method_ids_off) as usize;
        let pos = method_ids_off.checked_add(method_index.checked_mul(8)?)?;
        let end = pos.checked_add(8)?;
        if end > dex.raw.len() {
            return None;
        }
        let class_idx = u16::from_le_bytes([dex.raw[pos], dex.raw[pos + 1]]) as usize;
        let proto_idx = u16::from_le_bytes([dex.raw[pos + 2], dex.raw[pos + 3]]) as usize;
        let name_idx = u32::from_le_bytes([
            dex.raw[pos + 4],
            dex.raw[pos + 5],
            dex.raw[pos + 6],
            dex.raw[pos + 7],
        ]) as usize;
        let class_name = dex.types.get(class_idx)?.clone();
        let method_name = dex.strings.get(name_idx)?.clone();
        let proto_ids_size = u32::from_le(dex.header.proto_ids_size) as usize;
        let proto_shorty = if proto_idx < proto_ids_size {
            let proto_ids_off = u32::from_le(dex.header.proto_ids_off) as usize;
            let ppos = proto_ids_off.checked_add(proto_idx.checked_mul(12)?)?;
            if ppos + 4 <= dex.raw.len() {
                let shorty_idx = u32::from_le_bytes([
                    dex.raw[ppos],
                    dex.raw[ppos + 1],
                    dex.raw[ppos + 2],
                    dex.raw[ppos + 3],
                ]) as usize;
                dex.strings.get(shorty_idx).cloned().unwrap_or_default()
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        Some((class_name, method_name, proto_shorty))
    }

    fn find_method_in_dex<'a>(
        dex: &'a DexPackage,
        class_name: &str,
        method_name: &str,
        proto_shorty: &str,
        expected_ins: Option<usize>,
        require_code: bool,
        virtual_only: bool,
    ) -> Option<&'a DexMethod> {
        let mut fallback: Option<&'a DexMethod> = None;
        for m in &dex.methods {
            if m.class_name != class_name || m.method_name != method_name {
                continue;
            }
            if virtual_only && m.is_direct {
                continue;
            }
            if require_code && m.code_offset == 0 {
                continue;
            }
            if !proto_shorty.is_empty() && m.proto_shorty == proto_shorty {
                if expected_ins.map_or(true, |ins| m.ins_size as usize == ins) {
                    return Some(m);
                }
            }
            if fallback.is_none() && expected_ins.map_or(true, |ins| m.ins_size as usize == ins) {
                fallback = Some(m);
            }
        }
        if proto_shorty.is_empty() || !virtual_only {
            fallback
        } else {
            None
        }
    }

    fn find_superclass_across_dexes(&self, dex: &DexPackage, class_desc: &str) -> Option<String> {
        if let Some(s) = find_dex_superclass(dex, class_desc) {
            return Some(String::from(s));
        }
        if let Some(ref primary) = self.primary_dex {
            if let Some(s) = find_dex_superclass(primary, class_desc) {
                return Some(String::from(s));
            }
        }
        for sec in &self.secondary_dexes {
            if let Some(s) = find_dex_superclass(sec, class_desc) {
                return Some(String::from(s));
            }
        }
        get_framework_superclass(class_desc).map(String::from)
    }

    fn resolve_invoke_target(
        &self,
        dex: &DexPackage,
        target_class: &str,
        target_method: &str,
        target_proto: &str,
        is_virtual: bool,
        arg_vals: &[u32],
    ) -> Result<(usize, String, String, String, u16, u16), DalvikVmError> {
        let expected_ins = Some(arg_vals.len());
        // Virtual dispatch across current, primary, and secondary DEXes.
        if is_virtual && !arg_vals.is_empty() {
            let receiver_id = arg_vals[0];
            if receiver_id == 0 {
                return Err(DalvikVmError::NullPointerDereference);
            }
            if let Ok(receiver_obj) = self.get_object(receiver_id) {
                let mut curr = receiver_obj.class_descriptor.clone();
                for _ in 0..32 {
                    for (dex_slot, cand) in core::iter::once((0usize, dex))
                        .chain(self.primary_dex.as_deref().map(|p| (1usize, p)))
                        .chain(self.secondary_dexes.iter().enumerate().map(|(i, s)| (i + 2, s.as_ref())))
                    {
                        if let Some(m) = Self::find_method_in_dex(
                            cand,
                            &curr,
                            target_method,
                            target_proto,
                            expected_ins,
                            true,
                            true,
                        ) {
                            return Ok((
                                dex_slot,
                                m.class_name.clone(),
                                m.method_name.clone(),
                                m.proto_shorty.clone(),
                                m.registers_size,
                                m.ins_size,
                            ));
                        }
                    }
                    if let Some(super_desc) = self.find_superclass_across_dexes(dex, &curr) {
                        curr = super_desc;
                    } else {
                        break;
                    }
                }
            }
        }

        // Direct/static/super/non-overridden target: prefer a DEX that defines code_offset > 0.
        for require_code in [true, false] {
            for (dex_slot, cand) in core::iter::once((0usize, dex))
                .chain(self.primary_dex.as_deref().map(|p| (1usize, p)))
                .chain(self.secondary_dexes.iter().enumerate().map(|(i, s)| (i + 2, s.as_ref())))
            {
                if let Some(m) = Self::find_method_in_dex(
                    cand,
                    target_class,
                    target_method,
                    target_proto,
                    expected_ins,
                    require_code,
                    false,
                ) {
                    return Ok((
                        dex_slot,
                        m.class_name.clone(),
                        m.method_name.clone(),
                        m.proto_shorty.clone(),
                        m.registers_size,
                        m.ins_size,
                    ));
                }
            }
        }

        Err(DalvikVmError::MethodNotFound)
    }

    fn find_framework_superclass_for_method(
        &self,
        dex: &DexPackage,
        start_class: &str,
    ) -> Option<String> {
        let mut curr = String::from(start_class);
        for _ in 0..32 {
            if curr.starts_with("Landroid/")
                || curr.starts_with("Landroidx/")
                || curr.starts_with("Ljava/")
                || curr.starts_with("Ljavax/")
            {
                return Some(curr);
            }
            if let Some(sup) = self.find_superclass_across_dexes(dex, &curr) {
                curr = sup;
            } else {
                break;
            }
        }
        None
    }

    fn execute_invoke<'h>(
        &mut self,
        dex: &DexPackage,
        code_offset: usize,
        pc: usize,
        method_index: usize,
        is_virtual: bool,
        arg_registers: &[usize],
        host: Option<&mut (dyn ComponentHost + 'h)>,
    ) -> Result<Option<usize>, DalvikVmError> {
        let (target_class, target_method, target_proto) =
            Self::resolve_method_id_ref(dex, method_index)
                .ok_or(DalvikVmError::MethodNotFound)?;
        let always_framework = target_class.starts_with("Landroid/")
            || target_class.starts_with("Ljava/")
            || target_class.starts_with("Ljavax/");
        let optional_framework = target_class.starts_with("Landroidx/")
            || target_class.starts_with("Lcom/google/android/gms/")
            || target_class.starts_with("Lkotlin/")
            || target_class.starts_with("Lkotlinx/");
        let arg_vals: Vec<u32> = arg_registers.iter().map(|&r| self.registers[r]).collect();
        let arg_strs: Vec<Option<String>> = arg_registers
            .iter()
            .map(|&r| self.string_registers.get(r).cloned().flatten())
            .collect();

        let invoke_res = if always_framework {
            self.current_invoke_proto = Some(target_proto.clone());
            let res = self.dispatch_framework_method_with_host(
                dex,
                &target_class,
                &target_method,
                arg_registers,
                &arg_vals,
                host,
            )
            .map(|value| {
                self.last_return_value = value;
                value
            });
            if let Err(DalvikVmError::UnsupportedFrameworkApi) = res {
                if let Some(ref mut info) = self.last_unsupported_api {
                    info.instruction_offset = pc;
                }
            }
            self.current_invoke_proto = None;
            res
        } else {
            let dex_target = match self.resolve_invoke_target(
                dex,
                &target_class,
                &target_method,
                &target_proto,
                is_virtual,
                &arg_vals,
            ) {
                Ok(found) => Some(found),
                Err(DalvikVmError::NullPointerDereference) => {
                    return Err(self.throw_npe(Some("Null receiver for virtual invoke")));
                }
                Err(DalvikVmError::MethodNotFound) if optional_framework => None,
                Err(DalvikVmError::MethodNotFound) if is_virtual => {
                    // Inherited virtual call on an app class whose method is implemented by a framework superclass.
                    if let Some(fw_class) = self.find_framework_superclass_for_method(dex, &target_class) {
                        self.current_invoke_proto = Some(target_proto.clone());
                        let res = self.dispatch_framework_method_with_host(
                            dex,
                            &fw_class,
                            &target_method,
                            arg_registers,
                            &arg_vals,
                            host,
                        )
                        .map(|value| {
                            self.last_return_value = value;
                            value
                        });
                        if let Err(DalvikVmError::UnsupportedFrameworkApi) = res {
                            if let Some(ref mut info) = self.last_unsupported_api {
                                info.instruction_offset = pc;
                            }
                        }
                        self.current_invoke_proto = None;
                        return match res {
                            Ok(_) => Ok(None),
                            Err(DalvikVmError::UnhandledException(ex_id)) => {
                                if code_offset > 0 {
                                    let ex_class = self.get_object(ex_id).map(|o| o.class_descriptor.clone()).ok();
                                    if let Some(handler_pc) = find_catch_handler(dex, code_offset, pc, ex_class.as_deref()) {
                                        self.pending_exception = Some(ex_id);
                                        return Ok(Some(handler_pc));
                                    }
                                }
                                Err(DalvikVmError::UnhandledException(ex_id))
                            }
                            Err(e) => Err(e),
                        };
                    }
                    return Err(DalvikVmError::MethodNotFound);
                }
                Err(e) => return Err(e),
            };
            if let Some((dex_slot, resolved_class, resolved_method, resolved_proto, reg_sz, ins_sz)) = dex_target {
                let result = match dex_slot {
                    0 => self.invoke_resolved_dex_method(
                        dex,
                        &resolved_class,
                        &resolved_method,
                        &resolved_proto,
                        reg_sz,
                        ins_sz,
                        &arg_vals,
                        &arg_strs,
                        host,
                    ),
                    1 => {
                        let p = Arc::clone(self.primary_dex.as_ref().ok_or(DalvikVmError::MethodNotFound)?);
                        self.invoke_resolved_dex_method(
                            &p,
                            &resolved_class,
                            &resolved_method,
                            &resolved_proto,
                            reg_sz,
                            ins_sz,
                            &arg_vals,
                            &arg_strs,
                            host,
                        )
                    }
                    slot => {
                        let s = Arc::clone(
                            self.secondary_dexes
                                .get(slot - 2)
                                .ok_or(DalvikVmError::MethodNotFound)?,
                        );
                        self.invoke_resolved_dex_method(
                            &s,
                            &resolved_class,
                            &resolved_method,
                            &resolved_proto,
                            reg_sz,
                            ins_sz,
                            &arg_vals,
                            &arg_strs,
                            host,
                        )
                    }
                };
                result.map(|val| {
                    self.last_return_value = val;
                    self.last_return_string = None;
                    val
                })
            } else {
                self.current_invoke_proto = Some(target_proto.clone());
                let res = self.dispatch_framework_method_with_host(
                    dex,
                    &target_class,
                    &target_method,
                    arg_registers,
                    &arg_vals,
                    host,
                )
                .map(|value| {
                    self.last_return_value = value;
                    value
                });
                if let Err(DalvikVmError::UnsupportedFrameworkApi) = res {
                    if let Some(ref mut info) = self.last_unsupported_api {
                        info.instruction_offset = pc;
                    }
                }
                self.current_invoke_proto = None;
                res
            }
        };

        match invoke_res {
            Ok(_) => Ok(None),
            Err(DalvikVmError::UnhandledException(ex_id)) => {
                if code_offset > 0 {
                    let ex_class = self
                        .get_object(ex_id)
                        .map(|o| o.class_descriptor.clone())
                        .ok();
                    if let Some(handler_pc) =
                        find_catch_handler(dex, code_offset, pc, ex_class.as_deref())
                    {
                        self.pending_exception = Some(ex_id);
                        return Ok(Some(handler_pc));
                    }
                }
                Err(DalvikVmError::UnhandledException(ex_id))
            }
            Err(e) => Err(e),
        }
    }

    /// Interprets a sequence of Dalvik bytecode instructions directly.
    pub fn interpret_insns(
        &mut self,
        dex: &DexPackage,
        registers_size: u16,
        insns: &[u8],
    ) -> Result<u32, DalvikVmError> {
        self.interpret_insns_with_code_offset(dex, registers_size, 0, insns)
    }

    /// Interprets a sequence of Dalvik bytecode instructions with method code_offset for try-catch table resolution.
    ///
    /// This is the legacy, run-to-completion entry: it resumes from pc 0 and
    /// returns `Err(ExecutionStepLimit)` when the per-slice budget is exhausted
    /// before the method returns. New callers that need resumable, per-thread
    /// execution use [`DalvikVmState::step_thread_slice`].
    pub fn interpret_insns_with_code_offset(
        &mut self,
        dex: &DexPackage,
        registers_size: u16,
        code_offset: usize,
        insns: &[u8],
    ) -> Result<u32, DalvikVmError> {
        self.interpret_insns_with_code_offset_and_host(dex, registers_size, code_offset, insns, None)
    }

    fn interpret_insns_with_code_offset_and_host<'h>(
        &mut self,
        dex: &DexPackage,
        registers_size: u16,
        code_offset: usize,
        insns: &[u8],
        host: Option<&mut (dyn ComponentHost + 'h)>,
    ) -> Result<u32, DalvikVmError> {
        let (_end_pc, result, _yielded) =
            self.interpret_slice_with_host(dex, registers_size, code_offset, insns, 0, SLICE_STEP_LIMIT, host);
        result
    }

    /// Resumable slice interpreter.
    ///
    /// Executes at most `step_budget` instructions starting at `start_pc` and
    /// returns `(end_pc, result, yielded)`. `yielded` is true only when the
    /// slice stopped because it exhausted `step_budget` with instructions
    /// remaining -- a voluntary scheduling yield, not a fault. The end pc is
    /// persisted onto the current thread so the next slice resumes at the
    /// correct instruction instead of restarting the method. Cumulative
    /// execution past [`TOTAL_INSTRUCTION_LIMIT`] is a fatal resource-exhaustion
    /// error, distinct from a per-slice yield.
    fn interpret_slice(
        &mut self,
        dex: &DexPackage,
        registers_size: u16,
        code_offset: usize,
        insns: &[u8],
        start_pc: usize,
        step_budget: usize,
    ) -> (usize, Result<u32, DalvikVmError>, bool) {
        self.interpret_slice_with_host(dex, registers_size, code_offset, insns, start_pc, step_budget, None)
    }

    fn interpret_slice_with_host<'h>(
        &mut self,
        dex: &DexPackage,
        registers_size: u16,
        code_offset: usize,
        insns: &[u8],
        start_pc: usize,
        step_budget: usize,
        mut host: Option<&mut (dyn ComponentHost + 'h)>,
    ) -> (usize, Result<u32, DalvikVmError>, bool) {
        struct MethodFrame {
            registers_size: u16,
        }
        let method = MethodFrame { registers_size };
        let mut pc: usize = start_pc;
        let mut steps = 0;
        let mut yielded = false;
        let reg_cap = self.registers.len();

        const TOTAL_INSTRUCTION_LIMIT: u64 = 1_000_000;
        let result: Result<u32, DalvikVmError> = (|| {
        while pc < insns.len() && steps < step_budget {
            if self.instructions_executed >= TOTAL_INSTRUCTION_LIMIT {
                return Err(DalvikVmError::ExecutionStepLimit);
            }
            steps += 1;
            self.instructions_executed = self.instructions_executed.saturating_add(1);

            let opcode = insns[pc];

            match opcode {
                OP_NOP => {
                    pc += 2;
                }
                OP_MOVE => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest >= reg_cap || v_src >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.registers[v_dest] = self.registers[v_src];
                    self.string_registers[v_dest] = self.string_registers[v_src].clone();
                    pc += 2;
                }
                OP_MOVE_RESULT => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    if v_dest >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.registers[v_dest] = self.last_return_value;
                    self.string_registers[v_dest] = self.last_return_string.clone();
                    pc += 2;
                }
                OP_MOVE_EXCEPTION => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    if v_dest >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.registers[v_dest] = self.pending_exception.take().unwrap_or(0);
                    self.string_registers[v_dest] = None;
                    pc += 2;
                }
                OP_CONST_4 => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let val = ((insns[pc + 1] as i8) >> 4) as u32;
                    if v_dest >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.registers[v_dest] = val;
                    self.string_registers[v_dest] = None;
                    pc += 2;
                }
                OP_CONST_16 => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let val = i16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as i32 as u32;
                    if v_dest >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.registers[v_dest] = val;
                    self.string_registers[v_dest] = None;
                    pc += 4;
                }
                OP_CONST => {
                    if pc + 6 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let val = u32::from_le_bytes([insns[pc + 2], insns[pc + 3], insns[pc + 4], insns[pc + 5]]);
                    if v_dest >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.registers[v_dest] = val;
                    self.string_registers[v_dest] = None;
                    pc += 6;
                }
                OP_CONST_HIGH16 => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let val = (u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as u32) << 16;
                    if v_dest >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.registers[v_dest] = val;
                    self.string_registers[v_dest] = None;
                    pc += 4;
                }
                OP_CONST_WIDE => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let val = i16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as i64;
                    if v_dest >= reg_cap || v_dest + 1 >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.set_wide_reg(v_dest, val as u64)?;
                    pc += 4;
                }
                OP_CONST_WIDE_32 => {
                    if pc + 6 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let val = i32::from_le_bytes([insns[pc + 2], insns[pc + 3], insns[pc + 4], insns[pc + 5]]) as i64;
                    if v_dest >= reg_cap || v_dest + 1 >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.set_wide_reg(v_dest, val as u64)?;
                    pc += 6;
                }
                OP_CONST_WIDE_FULL => {
                    if pc + 10 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let val = u64::from_le_bytes([
                        insns[pc + 2], insns[pc + 3], insns[pc + 4], insns[pc + 5],
                        insns[pc + 6], insns[pc + 7], insns[pc + 8], insns[pc + 9],
                    ]);
                    if v_dest >= reg_cap || v_dest + 1 >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.set_wide_reg(v_dest, val)?;
                    pc += 10;
                }
                OP_CONST_WIDE_HIGH16 => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let val = (u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as u64) << 48;
                    if v_dest >= reg_cap || v_dest + 1 >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.set_wide_reg(v_dest, val)?;
                    pc += 4;
                }
                OP_CONST_STRING => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let str_idx = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                    if v_dest >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let text = dex.get_string_slice(str_idx as u32).map_err(|_| DalvikVmError::InvalidBytecode)?;
                    self.string_registers[v_dest] = Some(alloc::string::String::from(text));
                    self.registers[v_dest] = str_idx as u32;
                    pc += 4;
                }
                OP_CONST_STRING_JUMBO => {
                    if pc + 6 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let str_idx = u32::from_le_bytes([
                        insns[pc + 2],
                        insns[pc + 3],
                        insns[pc + 4],
                        insns[pc + 5],
                    ]) as usize;
                    if v_dest >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let text = dex.get_string_slice(str_idx as u32).map_err(|_| DalvikVmError::InvalidBytecode)?;
                    self.string_registers[v_dest] = Some(alloc::string::String::from(text));
                    self.registers[v_dest] = str_idx as u32;
                    pc += 6;
                }
                OP_CONST_CLASS => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let type_idx = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                    if v_dest >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let desc = dex.get_type_slice(type_idx as u32).map_err(|_| DalvikVmError::InvalidBytecode)?;
                    let cls_id = self.get_or_alloc_class_object(desc)?;
                    self.registers[v_dest] = cls_id;
                    self.string_registers[v_dest] = None;
                    pc += 4;
                }
                OP_NEW_INSTANCE => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let type_idx = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                    if v_dest >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let class_descriptor = String::from(
                        dex.get_type_slice(type_idx as u32).map_err(|_| DalvikVmError::InvalidBytecode)?,
                    );
                    if !self.initialized_classes.contains(&class_descriptor) {
                        self.ensure_class_initialized(dex, &class_descriptor)?;
                    }
                    let object_id = self.allocate_object(&class_descriptor)?;
                    self.registers[v_dest] = object_id;
                    self.string_registers[v_dest] = None;
                    pc += 4;
                }
                OP_GOTO => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let offset = (insns[pc + 1] as i8 as isize) * 2;
                    let next_pc = pc as isize + offset;
                    if next_pc < 0 || next_pc as usize > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    pc = next_pc as usize;
                }
                OP_GOTO_16 => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let offset = (i16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as isize) * 2;
                    let next_pc = pc as isize + offset;
                    if next_pc < 0 || next_pc as usize > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    pc = next_pc as usize;
                }
                OP_GOTO_32 => {
                    if pc + 6 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let offset = (i32::from_le_bytes([insns[pc + 2], insns[pc + 3], insns[pc + 4], insns[pc + 5]]) as isize) * 2;
                    let next_pc = pc as isize + offset;
                    if next_pc < 0 || next_pc as usize > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    pc = next_pc as usize;
                }
                OP_IF_EQ => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    if self.registers[v_a] == self.registers[v_b] {
                        let offset = (i16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as isize) * 2;
                        let next_pc = pc as isize + offset;
                        if next_pc < 0 || next_pc as usize > insns.len() {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        pc = next_pc as usize;
                    } else {
                        pc += 4;
                    }
                }
                OP_IF_NE => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    if self.registers[v_a] != self.registers[v_b] {
                        let offset = (i16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as isize) * 2;
                        let next_pc = pc as isize + offset;
                        if next_pc < 0 || next_pc as usize > insns.len() {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        pc = next_pc as usize;
                    } else {
                        pc += 4;
                    }
                }
                OP_IF_EQZ => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    if v_dest >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    if self.registers[v_dest] == 0 {
                        let offset = (i16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as isize) * 2;
                        let next_pc = pc as isize + offset;
                        if next_pc < 0 || next_pc as usize > insns.len() {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        pc = next_pc as usize;
                    } else {
                        pc += 4;
                    }
                }
                OP_IF_NEZ => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    if v_dest >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    if self.registers[v_dest] != 0 {
                        let offset = (i16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as isize) * 2;
                        let next_pc = pc as isize + offset;
                        if next_pc < 0 || next_pc as usize > insns.len() {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        pc = next_pc as usize;
                    } else {
                        pc += 4;
                    }
                }
                OP_INVOKE_VIRTUAL | OP_INVOKE_DIRECT | OP_INVOKE_STATIC | OP_INVOKE_SUPER | OP_INVOKE_INTERFACE => {
                    if pc + 6 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let (arg_registers, arg_count) = decode_invoke_registers(insns, pc)?;
                    if arg_registers[..arg_count].iter().any(|register| *register >= method.registers_size as usize) {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let method_index = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                    let is_virtual = opcode == OP_INVOKE_VIRTUAL || opcode == OP_INVOKE_INTERFACE;
                    if let Some(handler_pc) = self.execute_invoke(
                        dex,
                        code_offset,
                        pc,
                        method_index,
                        is_virtual,
                        &arg_registers[..arg_count],
                        host.as_deref_mut(),
                    )? {
                        pc = handler_pc;
                        continue;
                    }
                    pc += 6;
                }
                OP_INVOKE_VIRTUAL_RANGE
                | OP_INVOKE_SUPER_RANGE
                | OP_INVOKE_DIRECT_RANGE
                | OP_INVOKE_STATIC_RANGE
                | OP_INVOKE_INTERFACE_RANGE => {
                    if pc + 6 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let arg_count = insns[pc + 1] as usize;
                    let method_index = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                    let first_reg = u16::from_le_bytes([insns[pc + 4], insns[pc + 5]]) as usize;
                    if first_reg.checked_add(arg_count).map_or(true, |end| end > method.registers_size as usize) {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let arg_regs: Vec<usize> = (first_reg..first_reg + arg_count).collect();
                    let is_virtual =
                        opcode == OP_INVOKE_VIRTUAL_RANGE || opcode == OP_INVOKE_INTERFACE_RANGE;
                    if let Some(handler_pc) = self.execute_invoke(
                        dex,
                        code_offset,
                        pc,
                        method_index,
                        is_virtual,
                        &arg_regs,
                        host.as_deref_mut(),
                    )? {
                        pc = handler_pc;
                        continue;
                    }
                    pc += 6;
                }
                OP_ADD_INT_2ADDR => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.registers[v_a] = self.registers[v_a].wrapping_add(self.registers[v_b]);
                    self.string_registers[v_a] = None;
                    pc += 2;
                }
                OP_SUB_INT_2ADDR => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.registers[v_a] = self.registers[v_a].wrapping_sub(self.registers[v_b]);
                    self.string_registers[v_a] = None;
                    pc += 2;
                }
                OP_MUL_INT_2ADDR => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.registers[v_a] = self.registers[v_a].wrapping_mul(self.registers[v_b]);
                    self.string_registers[v_a] = None;
                    pc += 2;
                }
                OP_DIV_INT_2ADDR => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let divisor = self.registers[v_b] as i32;
                    if divisor == 0 {
                        return Err(DalvikVmError::DivideByZero);
                    }
                    let dividend = self.registers[v_a] as i32;
                    self.registers[v_a] = dividend.wrapping_div(divisor) as u32;
                    self.string_registers[v_a] = None;
                    pc += 2;
                }
                OP_REM_INT_2ADDR => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let divisor = self.registers[v_b] as i32;
                    if divisor == 0 {
                        return Err(DalvikVmError::DivideByZero);
                    }
                    let dividend = self.registers[v_a] as i32;
                    self.registers[v_a] = dividend.wrapping_rem(divisor) as u32;
                    self.string_registers[v_a] = None;
                    pc += 2;
                }
                OP_AND_INT_2ADDR => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.registers[v_a] &= self.registers[v_b];
                    self.string_registers[v_a] = None;
                    pc += 2;
                }
                OP_OR_INT_2ADDR => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.registers[v_a] |= self.registers[v_b];
                    self.string_registers[v_a] = None;
                    pc += 2;
                }
                OP_XOR_INT_2ADDR => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.registers[v_a] ^= self.registers[v_b];
                    self.string_registers[v_a] = None;
                    pc += 2;
                }
                OP_SHL_INT_2ADDR => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let shift = self.registers[v_b] & 0x1F;
                    self.registers[v_a] = self.registers[v_a].wrapping_shl(shift);
                    self.string_registers[v_a] = None;
                    pc += 2;
                }
                OP_SHR_INT_2ADDR => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let shift = self.registers[v_b] & 0x1F;
                    self.registers[v_a] = (self.registers[v_a] as i32).wrapping_shr(shift) as u32;
                    self.string_registers[v_a] = None;
                    pc += 2;
                }
                OP_USHR_INT_2ADDR => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let shift = self.registers[v_b] & 0x1F;
                    self.registers[v_a] = self.registers[v_a].wrapping_shr(shift);
                    self.string_registers[v_a] = None;
                    pc += 2;
                }
                OP_ADD_INT | OP_SUB_INT | OP_MUL_INT | OP_DIV_INT | OP_REM_INT
                | OP_AND_INT | OP_OR_INT | OP_XOR_INT | OP_SHL_INT | OP_SHR_INT | OP_USHR_INT => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let v_b = insns[pc + 2] as usize;
                    let v_c = insns[pc + 3] as usize;
                    if v_dest >= reg_cap || v_b >= reg_cap || v_c >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let rb = self.registers[v_b];
                    let rc = self.registers[v_c];
                    let res = match opcode {
                        OP_ADD_INT => rb.wrapping_add(rc),
                        OP_SUB_INT => rb.wrapping_sub(rc),
                        OP_MUL_INT => rb.wrapping_mul(rc),
                        OP_DIV_INT => {
                            let divisor = rc as i32;
                            if divisor == 0 { return Err(DalvikVmError::DivideByZero); }
                            (rb as i32).wrapping_div(divisor) as u32
                        }
                        OP_REM_INT => {
                            let divisor = rc as i32;
                            if divisor == 0 { return Err(DalvikVmError::DivideByZero); }
                            (rb as i32).wrapping_rem(divisor) as u32
                        }
                        OP_AND_INT => rb & rc,
                        OP_OR_INT => rb | rc,
                        OP_XOR_INT => rb ^ rc,
                        OP_SHL_INT => rb.wrapping_shl(rc & 0x1F),
                        OP_SHR_INT => ((rb as i32).wrapping_shr(rc & 0x1F)) as u32,
                        OP_USHR_INT => rb.wrapping_shr(rc & 0x1F),
                        _ => 0,
                    };
                    self.registers[v_dest] = res;
                    self.string_registers[v_dest] = None;
                    pc += 4;
                }
                OP_IF_LT | OP_IF_GE | OP_IF_GT | OP_IF_LE => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let va = self.registers[v_a] as i32;
                    let vb = self.registers[v_b] as i32;
                    let cond = match opcode {
                        OP_IF_LT => va < vb,
                        OP_IF_GE => va >= vb,
                        OP_IF_GT => va > vb,
                        OP_IF_LE => va <= vb,
                        _ => false,
                    };
                    if cond {
                        let offset = (i16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as isize) * 2;
                        let next_pc = pc as isize + offset;
                        if next_pc < 0 || next_pc as usize > insns.len() {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        pc = next_pc as usize;
                    } else {
                        pc += 4;
                    }
                }
                OP_IF_LTZ | OP_IF_GEZ | OP_IF_GTZ | OP_IF_LEZ => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    if v_dest >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let val = self.registers[v_dest] as i32;
                    let cond = match opcode {
                        OP_IF_LTZ => val < 0,
                        OP_IF_GEZ => val >= 0,
                        OP_IF_GTZ => val > 0,
                        OP_IF_LEZ => val <= 0,
                        _ => false,
                    };
                    if cond {
                        let offset = (i16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as isize) * 2;
                        let next_pc = pc as isize + offset;
                        if next_pc < 0 || next_pc as usize > insns.len() {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        pc = next_pc as usize;
                    } else {
                        pc += 4;
                    }
                }
                OP_ARRAY_LENGTH => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let obj_id = self.registers[v_b];
                    let obj = self.get_object(obj_id)?;
                    let len = obj.array_elements.as_ref().map(|a| a.len()).ok_or(DalvikVmError::NullPointerDereference)?;
                    self.registers[v_a] = len as u32;
                    self.string_registers[v_a] = None;
                    pc += 2;
                }
                OP_NEW_ARRAY => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    let type_idx = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let elem_type = dex.get_type_slice(type_idx as u32).map_err(|_| DalvikVmError::InvalidBytecode)?;
                    let length = self.registers[v_b] as usize;
                    let obj_id = self.allocate_array(elem_type, length)?;
                    self.registers[v_a] = obj_id;
                    self.string_registers[v_a] = None;
                    pc += 4;
                }
                OP_FILLED_NEW_ARRAY => {
                    if pc + 6 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let (arg_regs, count) = decode_invoke_registers(insns, pc)?;
                    let type_idx = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                    let elem_type = dex.get_type_slice(type_idx as u32).map_err(|_| DalvikVmError::InvalidBytecode)?;
                    let mut vals = [0u32; 5];
                    for i in 0..count {
                        if arg_regs[i] >= reg_cap {
                            return Err(DalvikVmError::RegisterOutOfBounds);
                        }
                        vals[i] = self.registers[arg_regs[i]];
                    }
                    let obj_id = self.allocate_array(elem_type, count)?;
                    if let Ok(obj) = self.get_object_mut(obj_id) {
                        if let Some(elements) = obj.array_elements.as_mut() {
                            for i in 0..count {
                                elements[i] = vals[i];
                            }
                        }
                    }
                    self.last_return_value = obj_id;
                    self.last_return_string = None;
                    pc += 6;
                }
                OP_FILLED_NEW_ARRAY_RANGE => {
                    if pc + 6 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let count = insns[pc + 1] as usize;
                    let type_idx = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                    let start_reg = u16::from_le_bytes([insns[pc + 4], insns[pc + 5]]) as usize;
                    let elem_type = dex.get_type_slice(type_idx as u32).map_err(|_| DalvikVmError::InvalidBytecode)?;
                    let mut vals = Vec::with_capacity(count);
                    for i in 0..count {
                        let reg = start_reg + i;
                        if reg >= reg_cap {
                            return Err(DalvikVmError::RegisterOutOfBounds);
                        }
                        vals.push(self.registers[reg]);
                    }
                    let obj_id = self.allocate_array(elem_type, count)?;
                    if let Ok(obj) = self.get_object_mut(obj_id) {
                        if let Some(elements) = obj.array_elements.as_mut() {
                            for i in 0..count {
                                elements[i] = vals[i];
                            }
                        }
                    }
                    self.last_return_value = obj_id;
                    self.last_return_string = None;
                    pc += 6;
                }
                OP_CMP_LONG => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let v_b = insns[pc + 2] as usize;
                    let v_c = insns[pc + 3] as usize;
                    if v_dest >= reg_cap || v_b + 1 >= reg_cap || v_c + 1 >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let b = self.get_wide_reg(v_b) as i64;
                    let c = self.get_wide_reg(v_c) as i64;
                    let res: i32 = if b < c { -1 } else if b > c { 1 } else { 0 };
                    self.registers[v_dest] = res as u32;
                    self.string_registers[v_dest] = None;
                    pc += 4;
                }
                OP_CMPL_DOUBLE | OP_CMPG_DOUBLE => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let v_b = insns[pc + 2] as usize;
                    let v_c = insns[pc + 3] as usize;
                    if v_dest >= reg_cap || v_b + 1 >= reg_cap || v_c + 1 >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let db = f64::from_bits(self.get_wide_reg(v_b));
                    let dc = f64::from_bits(self.get_wide_reg(v_c));
                    let res: i32 = if db.is_nan() || dc.is_nan() {
                        if opcode == OP_CMPL_DOUBLE { -1 } else { 1 }
                    } else if db < dc {
                        -1
                    } else if db > dc {
                        1
                    } else {
                        0
                    };
                    self.registers[v_dest] = res as u32;
                    self.string_registers[v_dest] = None;
                    pc += 4;
                }
                OP_AGET | OP_AGET_OBJECT | OP_AGET_BOOLEAN | OP_AGET_BYTE | OP_AGET_CHAR | OP_AGET_SHORT => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let v_arr = insns[pc + 2] as usize;
                    let v_idx = insns[pc + 3] as usize;
                    if v_dest >= reg_cap || v_arr >= reg_cap || v_idx >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let arr_id = self.registers[v_arr];
                    let idx = self.registers[v_idx] as usize;
                    let obj = self.get_object(arr_id)?;
                    let elements = obj.array_elements.as_ref().ok_or(DalvikVmError::NullPointerDereference)?;
                    if idx >= elements.len() {
                        return Err(DalvikVmError::ArrayIndexOutOfBounds);
                    }
                    let raw = elements[idx];
                    self.registers[v_dest] = match opcode {
                        OP_AGET_BOOLEAN => raw & 0x01,
                        OP_AGET_BYTE => (raw as i8 as i32) as u32,
                        OP_AGET_CHAR => (raw as u16) as u32,
                        OP_AGET_SHORT => (raw as i16 as i32) as u32,
                        _ => raw,
                    };
                    self.string_registers[v_dest] = if opcode == OP_AGET_OBJECT {
                        self.get_string_payload(raw)
                    } else {
                        None
                    };
                    pc += 4;
                }
                OP_AGET_WIDE => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let v_arr = insns[pc + 2] as usize;
                    let v_idx = insns[pc + 3] as usize;
                    if v_dest + 1 >= reg_cap || v_arr >= reg_cap || v_idx >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let arr_id = self.registers[v_arr];
                    let idx = self.registers[v_idx] as usize;
                    let (val_lo, val_hi) = {
                        let obj = self.get_object(arr_id)?;
                        let elements = obj.array_elements.as_ref().ok_or(DalvikVmError::NullPointerDereference)?;
                        let slot = idx * 2;
                        if slot + 1 >= elements.len() {
                            return Err(DalvikVmError::ArrayIndexOutOfBounds);
                        }
                        (elements[slot], elements[slot + 1])
                    };
                    self.registers[v_dest] = val_lo;
                    self.registers[v_dest + 1] = val_hi;
                    self.string_registers[v_dest] = None;
                    self.string_registers[v_dest + 1] = None;
                    pc += 4;
                }
                OP_APUT | OP_APUT_OBJECT | OP_APUT_BOOLEAN | OP_APUT_BYTE | OP_APUT_CHAR | OP_APUT_SHORT => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_val = insns[pc + 1] as usize;
                    let v_arr = insns[pc + 2] as usize;
                    let v_idx = insns[pc + 3] as usize;
                    if v_val >= reg_cap || v_arr >= reg_cap || v_idx >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let arr_id = self.registers[v_arr];
                    if arr_id == 0 {
                        return Err(self.throw_npe(Some("Null array reference in aput")));
                    }
                    let idx = self.registers[v_idx] as usize;
                    let val = self.registers[v_val];
                    if opcode == OP_APUT_OBJECT && val != 0 {
                        let val_obj = self.get_object(val)?;
                        let val_desc = val_obj.class_descriptor.clone();
                        let arr_obj = self.get_object(arr_id)?;
                        if let Some(comp_type) = arr_obj.class_descriptor.strip_prefix('[') {
                            if !self.is_type_compatible(dex, &val_desc, comp_type) {
                                return Err(self.throw_array_store(Some("Incompatible array element type")));
                            }
                        }
                    }
                    let obj = self.get_object_mut(arr_id)?;
                    let elements = obj.array_elements.as_mut().ok_or(DalvikVmError::NullPointerDereference)?;
                    if idx >= elements.len() {
                        return Err(DalvikVmError::ArrayIndexOutOfBounds);
                    }
                    elements[idx] = match opcode {
                        OP_APUT_BOOLEAN => val & 0x01,
                        OP_APUT_BYTE => (val as u8) as u32,
                        OP_APUT_CHAR => (val as u16) as u32,
                        OP_APUT_SHORT => (val as u16) as u32,
                        _ => val,
                    };
                    pc += 4;
                }
                OP_APUT_WIDE => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_val = insns[pc + 1] as usize;
                    let v_arr = insns[pc + 2] as usize;
                    let v_idx = insns[pc + 3] as usize;
                    if v_val + 1 >= reg_cap || v_arr >= reg_cap || v_idx >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let arr_id = self.registers[v_arr];
                    let idx = self.registers[v_idx] as usize;
                    let val_lo = self.registers[v_val];
                    let val_hi = self.registers[v_val + 1];
                    let obj = self.get_object_mut(arr_id)?;
                    let elements = obj.array_elements.as_mut().ok_or(DalvikVmError::NullPointerDereference)?;
                    let slot = idx * 2;
                    if slot + 1 >= elements.len() {
                        return Err(DalvikVmError::ArrayIndexOutOfBounds);
                    }
                    elements[slot] = val_lo;
                    elements[slot + 1] = val_hi;
                    pc += 4;
                }
                OP_IGET | OP_IGET_OBJECT | OP_IGET_BOOLEAN | OP_IGET_BYTE | OP_IGET_CHAR | OP_IGET_SHORT => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    let field_idx = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]);
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let obj_id = self.registers[v_b];
                    let obj = self.get_object(obj_id)?;
                    if obj.array_elements.is_some() || obj.class_descriptor.starts_with('[') {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let raw = obj.get_field(field_idx);
                    self.registers[v_a] = match opcode {
                        OP_IGET_BOOLEAN => raw & 0x01,
                        OP_IGET_BYTE => (raw as i8 as i32) as u32,
                        OP_IGET_CHAR => (raw as u16) as u32,
                        OP_IGET_SHORT => (raw as i16 as i32) as u32,
                        _ => raw,
                    };
                    self.string_registers[v_a] = if opcode == OP_IGET_OBJECT {
                        self.get_string_payload(raw)
                    } else {
                        None
                    };
                    pc += 4;
                }
                OP_IGET_WIDE => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    let field_idx = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]);
                    if v_a + 1 >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let obj_id = self.registers[v_b];
                    let (val_lo, val_hi) = {
                        let obj = self.get_object(obj_id)?;
                        if obj.array_elements.is_some() || obj.class_descriptor.starts_with('[') {
                            return Err(DalvikVmError::InvalidBytecode);
                        }
                        (obj.get_field(field_idx), obj.get_field(field_idx.wrapping_add(1)))
                    };
                    self.registers[v_a] = val_lo;
                    self.registers[v_a + 1] = val_hi;
                    self.string_registers[v_a] = None;
                    self.string_registers[v_a + 1] = None;
                    pc += 4;
                }
                OP_IPUT | OP_IPUT_OBJECT | OP_IPUT_BOOLEAN | OP_IPUT_BYTE | OP_IPUT_CHAR | OP_IPUT_SHORT => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    let field_idx = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]);
                    if v_a >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let val = self.registers[v_a];
                    let obj_id = self.registers[v_b];
                    let obj = self.get_object_mut(obj_id)?;
                    if obj.array_elements.is_some() || obj.class_descriptor.starts_with('[') {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let store_val = match opcode {
                        OP_IPUT_BOOLEAN => val & 0x01,
                        _ => val,
                    };
                    obj.set_field(field_idx, store_val);
                    pc += 4;
                }
                OP_IPUT_WIDE => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    let field_idx = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]);
                    if v_a + 1 >= reg_cap || v_b >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let val_lo = self.registers[v_a];
                    let val_hi = self.registers[v_a + 1];
                    let obj_id = self.registers[v_b];
                    let obj = self.get_object_mut(obj_id)?;
                    if obj.array_elements.is_some() || obj.class_descriptor.starts_with('[') {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    obj.set_field(field_idx, val_lo);
                    obj.set_field(field_idx.wrapping_add(1), val_hi);
                    pc += 4;
                }
                OP_SGET | OP_SGET_OBJECT | OP_SGET_BOOLEAN | OP_SGET_BYTE | OP_SGET_CHAR | OP_SGET_SHORT => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let field_idx = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]);
                    if v_dest >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    if let Some(decl_cls) = Self::resolve_dex_field_declaring_class(dex, field_idx) {
                        let decl_owned = String::from(decl_cls);
                        if !self.initialized_classes.contains(&decl_owned) {
                            self.ensure_class_initialized(dex, &decl_owned)?;
                        }
                    }
                    let raw = self.get_static_field(field_idx);
                    self.registers[v_dest] = match opcode {
                        OP_SGET_BOOLEAN => raw & 0x01,
                        OP_SGET_BYTE => (raw as i8 as i32) as u32,
                        OP_SGET_CHAR => (raw as u16) as u32,
                        OP_SGET_SHORT => (raw as i16 as i32) as u32,
                        _ => raw,
                    };
                    self.string_registers[v_dest] = if opcode == OP_SGET_OBJECT {
                        self.get_string_payload(raw)
                    } else {
                        None
                    };
                    pc += 4;
                }
                OP_SGET_WIDE => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let field_idx = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]);
                    if v_dest + 1 >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.registers[v_dest] = self.get_static_field(field_idx);
                    self.registers[v_dest + 1] = self.get_static_field(field_idx.wrapping_add(1));
                    self.string_registers[v_dest] = None;
                    self.string_registers[v_dest + 1] = None;
                    pc += 4;
                }
                OP_SPUT | OP_SPUT_OBJECT | OP_SPUT_BOOLEAN | OP_SPUT_BYTE | OP_SPUT_CHAR | OP_SPUT_SHORT => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_src = insns[pc + 1] as usize;
                    let field_idx = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]);
                    if v_src >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let val = self.registers[v_src];
                    let store_val = match opcode {
                        OP_SPUT_BOOLEAN => val & 0x01,
                        _ => val,
                    };
                    self.set_static_field(field_idx, store_val)?;
                    pc += 4;
                }
                OP_SPUT_WIDE => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_src = insns[pc + 1] as usize;
                    let field_idx = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]);
                    if v_src + 1 >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    self.set_static_field(field_idx, self.registers[v_src])?;
                    self.set_static_field(field_idx.wrapping_add(1), self.registers[v_src + 1])?;
                    pc += 4;
                }
                OP_INT_TO_LONG => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest + 1 >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let val = (self.registers[v_src] as i32) as i64;
                    self.set_wide_reg(v_dest, val as u64)?;
                    pc += 2;
                }
                OP_LONG_TO_INT => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest >= reg_cap || v_src + 1 >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    self.registers[v_dest] = self.get_wide_reg(v_src) as u32;
                    self.string_registers[v_dest] = None;
                    pc += 2;
                }
                OP_INT_TO_DOUBLE => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest + 1 >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let val = (self.registers[v_src] as i32) as f64;
                    self.set_wide_reg(v_dest, val.to_bits())?;
                    pc += 2;
                }
                OP_INT_TO_FLOAT => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let int_val = self.registers[v_src] as i32;
                    let float_val = int_val as f32;
                    self.registers[v_dest] = float_val.to_bits();
                    self.string_registers[v_dest] = None;
                    pc += 2;
                }
                OP_LONG_TO_FLOAT => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest >= reg_cap || v_src + 1 >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let val = (self.get_wide_reg(v_src) as i64) as f32;
                    self.registers[v_dest] = val.to_bits();
                    self.string_registers[v_dest] = None;
                    pc += 2;
                }
                OP_LONG_TO_DOUBLE => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest + 1 >= reg_cap || v_src + 1 >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let val = (self.get_wide_reg(v_src) as i64) as f64;
                    self.set_wide_reg(v_dest, val.to_bits())?;
                    pc += 2;
                }
                OP_FLOAT_TO_INT => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let float_val = f32::from_bits(self.registers[v_src]);
                    self.registers[v_dest] = (float_val as i32) as u32;
                    self.string_registers[v_dest] = None;
                    pc += 2;
                }
                OP_FLOAT_TO_LONG => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest + 1 >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let float_val = f32::from_bits(self.registers[v_src]);
                    self.set_wide_reg(v_dest, (float_val as i64) as u64)?;
                    pc += 2;
                }
                OP_FLOAT_TO_DOUBLE => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest + 1 >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let float_val = f32::from_bits(self.registers[v_src]) as f64;
                    self.set_wide_reg(v_dest, float_val.to_bits())?;
                    pc += 2;
                }
                OP_DOUBLE_TO_INT => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest >= reg_cap || v_src + 1 >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let d = f64::from_bits(self.get_wide_reg(v_src));
                    self.registers[v_dest] = (d as i32) as u32;
                    self.string_registers[v_dest] = None;
                    pc += 2;
                }
                OP_DOUBLE_TO_LONG => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest + 1 >= reg_cap || v_src + 1 >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let d = f64::from_bits(self.get_wide_reg(v_src));
                    self.set_wide_reg(v_dest, (d as i64) as u64)?;
                    pc += 2;
                }
                OP_DOUBLE_TO_FLOAT => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest >= reg_cap || v_src + 1 >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let d = f64::from_bits(self.get_wide_reg(v_src)) as f32;
                    self.registers[v_dest] = d.to_bits();
                    self.string_registers[v_dest] = None;
                    pc += 2;
                }
                OP_INT_TO_BYTE => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let byte_val = (self.registers[v_src] as i8) as i32;
                    self.registers[v_dest] = byte_val as u32;
                    self.string_registers[v_dest] = None;
                    pc += 2;
                }
                OP_INT_TO_CHAR => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    self.registers[v_dest] = (self.registers[v_src] as u16) as u32;
                    self.string_registers[v_dest] = None;
                    pc += 2;
                }
                OP_INT_TO_SHORT => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let short_val = (self.registers[v_src] as i16) as i32;
                    self.registers[v_dest] = short_val as u32;
                    self.string_registers[v_dest] = None;
                    pc += 2;
                }
                OP_CMPL_FLOAT | OP_CMPG_FLOAT => {
                    if pc + 4 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_dest = insns[pc + 1] as usize;
                    let v_b = insns[pc + 2] as usize;
                    let v_c = insns[pc + 3] as usize;
                    if v_dest >= reg_cap || v_b >= reg_cap || v_c >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let fb = f32::from_bits(self.registers[v_b]);
                    let fc = f32::from_bits(self.registers[v_c]);
                    let res: i32 = if fb.is_nan() || fc.is_nan() {
                        if opcode == OP_CMPL_FLOAT { -1 } else { 1 }
                    } else if fb < fc {
                        -1
                    } else if fb > fc {
                        1
                    } else {
                        0
                    };
                    self.registers[v_dest] = res as u32;
                    self.string_registers[v_dest] = None;
                    pc += 4;
                }
                OP_RETURN_VOID => {
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    return Ok(0);
                }
                OP_RETURN | OP_RETURN_WIDE | OP_RETURN_OBJECT => {
                    if pc + 2 > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let v_src = insns[pc + 1] as usize;
                    if v_src >= reg_cap {
                        return Err(DalvikVmError::RegisterOutOfBounds);
                    }
                    let ret_val = self.registers[v_src];
                    self.last_return_value = ret_val;
                    if opcode == OP_RETURN_WIDE {
                        if v_src + 1 >= reg_cap {
                            return Err(DalvikVmError::RegisterOutOfBounds);
                        }
                        self.last_return_wide_hi = self.registers[v_src + 1];
                        self.last_return_string = None;
                    } else if opcode == OP_RETURN_OBJECT {
                        self.last_return_wide_hi = 0;
                        if let Some(ref s) = self.string_registers[v_src] {
                            self.last_return_string = Some(s.clone());
                        } else if let Ok(obj) = self.get_object(ret_val) {
                            if let ObjectPayload::String(ref s) = obj.payload {
                                self.last_return_string = Some(s.clone());
                            } else {
                                self.last_return_string = None;
                            }
                        } else {
                            self.last_return_string = None;
                        }
                    } else {
                        self.last_return_wide_hi = 0;
                        self.last_return_string = self.string_registers[v_src].clone();
                    }
                    return Ok(ret_val);
                }
                OP_MOVE_FROM16 => {
                    if pc + 4 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = insns[pc + 1] as usize;
                    let v_src = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                    if v_dest >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    self.registers[v_dest] = self.registers[v_src];
                    self.string_registers[v_dest] = self.string_registers[v_src].clone();
                    pc += 4;
                }
                OP_MOVE_16 => {
                    if pc + 6 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                    let v_src = u16::from_le_bytes([insns[pc + 4], insns[pc + 5]]) as usize;
                    if v_dest >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    self.registers[v_dest] = self.registers[v_src];
                    self.string_registers[v_dest] = self.string_registers[v_src].clone();
                    pc += 6;
                }
                OP_MOVE_WIDE => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest + 1 >= reg_cap || v_src + 1 >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    self.registers[v_dest] = self.registers[v_src];
                    self.registers[v_dest + 1] = self.registers[v_src + 1];
                    self.string_registers[v_dest] = None;
                    self.string_registers[v_dest + 1] = None;
                    pc += 2;
                }
                OP_MOVE_WIDE_FROM16 => {
                    if pc + 4 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = insns[pc + 1] as usize;
                    let v_src = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                    if v_dest + 1 >= reg_cap || v_src + 1 >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    self.registers[v_dest] = self.registers[v_src];
                    self.registers[v_dest + 1] = self.registers[v_src + 1];
                    self.string_registers[v_dest] = None;
                    self.string_registers[v_dest + 1] = None;
                    pc += 4;
                }
                OP_MOVE_WIDE_16 => {
                    if pc + 6 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                    let v_src = u16::from_le_bytes([insns[pc + 4], insns[pc + 5]]) as usize;
                    if v_dest + 1 >= reg_cap || v_src + 1 >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    self.registers[v_dest] = self.registers[v_src];
                    self.registers[v_dest + 1] = self.registers[v_src + 1];
                    self.string_registers[v_dest] = None;
                    self.string_registers[v_dest + 1] = None;
                    pc += 6;
                }
                OP_MOVE_OBJECT => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    self.registers[v_dest] = self.registers[v_src];
                    self.string_registers[v_dest] = self.string_registers[v_src].clone();
                    pc += 2;
                }
                OP_MOVE_OBJECT_FROM16 => {
                    if pc + 4 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = insns[pc + 1] as usize;
                    let v_src = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                    if v_dest >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    self.registers[v_dest] = self.registers[v_src];
                    self.string_registers[v_dest] = self.string_registers[v_src].clone();
                    pc += 4;
                }
                OP_MOVE_OBJECT_16 => {
                    if pc + 6 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                    let v_src = u16::from_le_bytes([insns[pc + 4], insns[pc + 5]]) as usize;
                    if v_dest >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    self.registers[v_dest] = self.registers[v_src];
                    self.string_registers[v_dest] = self.string_registers[v_src].clone();
                    pc += 6;
                }
                OP_MOVE_RESULT_WIDE => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = insns[pc + 1] as usize;
                    if v_dest + 1 >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    self.registers[v_dest] = self.last_return_value;
                    self.registers[v_dest + 1] = self.last_return_wide_hi;
                    self.string_registers[v_dest] = None;
                    self.string_registers[v_dest + 1] = None;
                    pc += 2;
                }
                OP_MOVE_RESULT_OBJECT => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = insns[pc + 1] as usize;
                    if v_dest >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    self.registers[v_dest] = self.last_return_value;
                    self.string_registers[v_dest] = self.last_return_string.clone();
                    pc += 2;
                }
                OP_MONITOR_ENTER => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_src = insns[pc + 1] as usize;
                    if v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let obj_id = self.registers[v_src];
                    if obj_id == 0 {
                        return Err(self.throw_npe(Some("Null object reference in monitor-enter")));
                    }
                    let tid = self.current_thread_id;
                    let mut is_blocked = false;

                    if let Some(rec) = self.monitors.get_mut(&obj_id) {
                        if rec.recursion_count == 0 {
                            rec.owner_thread = tid;
                            rec.recursion_count = 1;
                        } else if rec.owner_thread == tid {
                            rec.recursion_count = rec.recursion_count.saturating_add(1);
                        } else {
                            // Contention: monitor held by another thread!
                            // Enqueue current thread on wait_queue and mark Blocked
                            if !rec.wait_queue.contains(&tid) {
                                rec.wait_queue.push(tid);
                            }
                            if let Some(t) = self.threads.get_mut(&tid) {
                                t.status = JavaThreadStatus::BlockedOnMonitor(obj_id);
                            }
                            is_blocked = true;
                        }
                    } else {
                        self.monitors.insert(obj_id, MonitorRecord {
                            owner_thread: tid,
                            recursion_count: 1,
                            wait_queue: Vec::new(),
                            cond_waiters: Vec::new(),
                        });
                    }

                    if is_blocked {
                        // Save pc on thread state for acquisition retry
                        if let Some(t) = self.threads.get_mut(&tid) {
                            t.pc = pc;
                        }
                        return Err(DalvikVmError::MonitorBlocked(obj_id));
                    }

                    if let Some(t) = self.threads.get_mut(&tid) {
                        if !t.owned_monitors.contains(&obj_id) {
                            t.owned_monitors.push(obj_id);
                        }
                    }
                    pc += 2;
                }
                OP_MONITOR_EXIT => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_src = insns[pc + 1] as usize;
                    if v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let obj_id = self.registers[v_src];
                    if obj_id == 0 {
                        return Err(self.throw_npe(Some("Null object reference in monitor-exit")));
                    }
                    let tid = self.current_thread_id;
                    let mut should_remove = false;
                    let mut woken_thread = None;

                    if let Some(rec) = self.monitors.get_mut(&obj_id) {
                        if rec.owner_thread != tid || rec.recursion_count == 0 {
                            return Err(self.throw_illegal_monitor_state(Some("Current thread does not own monitor")));
                        }
                        rec.recursion_count -= 1;
                        if rec.recursion_count == 0 {
                            if !rec.wait_queue.is_empty() {
                                let next_owner = rec.wait_queue.remove(0);
                                rec.owner_thread = next_owner;
                                rec.recursion_count = 1;
                                woken_thread = Some(next_owner);
                            } else if rec.cond_waiters.is_empty() {
                                should_remove = true;
                            } else {
                                rec.owner_thread = 0;
                            }
                        }
                    } else {
                        return Err(self.throw_illegal_monitor_state(Some("Monitor not locked")));
                    }

                    if should_remove {
                        self.monitors.remove(&obj_id);
                    }
                    if let Some(w_tid) = woken_thread {
                        if let Some(t) = self.threads.get_mut(&w_tid) {
                            t.status = JavaThreadStatus::Runnable;
                            t.pc = t.pc.saturating_add(2);
                            if !t.owned_monitors.contains(&obj_id) {
                                t.owned_monitors.push(obj_id);
                            }
                        }
                        self.enqueue_runnable(w_tid);
                    }
                    if should_remove || woken_thread.is_some() {
                        if let Some(curr_t) = self.threads.get_mut(&tid) {
                            curr_t.owned_monitors.retain(|&m| m != obj_id);
                        }
                    }
                    pc += 2;
                }
                OP_CHECK_CAST => {
                    if pc + 4 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = insns[pc + 1] as usize;
                    let type_idx = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                    if v_dest >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let obj_id = self.registers[v_dest];
                    if obj_id > 0 {
                        let target_type = dex.get_type_slice(type_idx as u32).map_err(|_| DalvikVmError::InvalidBytecode)?;
                        let obj = self.get_object(obj_id)?;
                        if !self.is_type_compatible(dex, &obj.class_descriptor, target_type) {
                            return Err(self.throw_class_cast(Some("Incompatible cast")));
                        }
                    }
                    pc += 4;
                }
                OP_INSTANCE_OF => {
                    if pc + 4 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    let type_idx = u16::from_le_bytes([insns[pc + 2], insns[pc + 3]]) as usize;
                    if v_dest >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let obj_id = self.registers[v_src];
                    let is_inst = if obj_id > 0 {
                        if let Ok(target_type) = dex.get_type_slice(type_idx as u32) {
                            if let Ok(obj) = self.get_object(obj_id) {
                                self.is_type_compatible(dex, &obj.class_descriptor, target_type)
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    self.registers[v_dest] = if is_inst { 1 } else { 0 };
                    self.string_registers[v_dest] = None;
                    pc += 4;
                }
                OP_FILL_ARRAY_DATA => {
                    if pc + 6 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_arr = insns[pc + 1] as usize;
                    if v_arr >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let raw_off = i32::from_le_bytes([insns[pc + 2], insns[pc + 3], insns[pc + 4], insns[pc + 5]]);
                    let offset = (raw_off as isize)
                        .checked_mul(2)
                        .ok_or(DalvikVmError::InvalidBytecode)?;
                    let payload_pos = (pc as isize)
                        .checked_add(offset)
                        .ok_or(DalvikVmError::InvalidBytecode)?;
                    if payload_pos < 0 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let p = payload_pos as usize;
                    let data_start = p.checked_add(8).ok_or(DalvikVmError::InvalidBytecode)?;
                    if data_start > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let elem_width = u16::from_le_bytes([insns[p + 2], insns[p + 3]]) as usize;
                    if !matches!(elem_width, 1 | 2 | 4 | 8) {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let size = u32::from_le_bytes([insns[p + 4], insns[p + 5], insns[p + 6], insns[p + 7]]) as usize;
                    let total_bytes = elem_width
                        .checked_mul(size)
                        .ok_or(DalvikVmError::InvalidBytecode)?;
                    let payload_end = data_start
                        .checked_add(total_bytes)
                        .ok_or(DalvikVmError::InvalidBytecode)?;
                    if payload_end > insns.len() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let arr_id = self.registers[v_arr];
                    if arr_id == 0 {
                        return Err(self.throw_npe(Some("Null array reference in fill-array-data")));
                    }
                    let obj = self.get_object_mut(arr_id)?;
                    let elements = obj.array_elements.as_mut().ok_or(DalvikVmError::NullPointerDereference)?;
                    if elem_width == 8 {
                        let required_slots = size.checked_mul(2).ok_or(DalvikVmError::ArrayIndexOutOfBounds)?;
                        if required_slots > elements.len() {
                            return Err(DalvikVmError::ArrayIndexOutOfBounds);
                        }
                        for i in 0..size {
                            let ep = data_start + i * 8;
                            let lo = u32::from_le_bytes([insns[ep], insns[ep + 1], insns[ep + 2], insns[ep + 3]]);
                            let hi = u32::from_le_bytes([insns[ep + 4], insns[ep + 5], insns[ep + 6], insns[ep + 7]]);
                            elements[i * 2] = lo;
                            elements[i * 2 + 1] = hi;
                        }
                    } else {
                        if size > elements.len() {
                            return Err(DalvikVmError::ArrayIndexOutOfBounds);
                        }
                        for i in 0..size {
                            let ep = data_start + i * elem_width;
                            elements[i] = match elem_width {
                                1 => insns[ep] as u32,
                                2 => u16::from_le_bytes([insns[ep], insns[ep + 1]]) as u32,
                                4 => u32::from_le_bytes([insns[ep], insns[ep + 1], insns[ep + 2], insns[ep + 3]]),
                                _ => unreachable!(),
                            };
                        }
                    }
                    pc += 6;
                }
                OP_THROW => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_ex = insns[pc + 1] as usize;
                    if v_ex >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let ex_id = self.registers[v_ex];
                    if ex_id == 0 { return Err(DalvikVmError::NullPointerDereference); }
                    if code_offset > 0 {
                        let ex_class = self.get_object(ex_id).map(|o| o.class_descriptor.clone()).ok();
                        if let Some(handler_pc) = find_catch_handler(dex, code_offset, pc, ex_class.as_deref()) {
                            self.pending_exception = Some(ex_id);
                            pc = handler_pc;
                            continue;
                        }
                    }
                    return Err(DalvikVmError::UnhandledException(ex_id));
                }
                OP_PACKED_SWITCH => {
                    if pc + 6 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_src = insns[pc + 1] as usize;
                    if v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let test_val = self.registers[v_src] as i32;
                    let offset = (i32::from_le_bytes([insns[pc + 2], insns[pc + 3], insns[pc + 4], insns[pc + 5]]) as isize) * 2;
                    let payload_pos = pc as isize + offset;
                    let mut matched = false;
                    if payload_pos >= 0 && (payload_pos as usize + 8) <= insns.len() {
                        let p = payload_pos as usize;
                        let size = u16::from_le_bytes([insns[p + 2], insns[p + 3]]) as usize;
                        let first_key = i32::from_le_bytes([insns[p + 4], insns[p + 5], insns[p + 6], insns[p + 7]]);
                        if test_val >= first_key && (test_val as isize) < (first_key as isize + size as isize) {
                            let idx = (test_val - first_key) as usize;
                            let target_off_pos = p + 8 + idx * 4;
                            if target_off_pos + 4 <= insns.len() {
                                let target_offset = (i32::from_le_bytes([insns[target_off_pos], insns[target_off_pos + 1], insns[target_off_pos + 2], insns[target_off_pos + 3]]) as isize) * 2;
                                let target_pc = pc as isize + target_offset;
                                if target_pc >= 0 && (target_pc as usize) < insns.len() {
                                    pc = target_pc as usize;
                                    matched = true;
                                }
                            }
                        }
                    }
                    if !matched { pc += 6; }
                }
                OP_SPARSE_SWITCH => {
                    if pc + 6 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_src = insns[pc + 1] as usize;
                    if v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let test_val = self.registers[v_src] as i32;
                    let offset = (i32::from_le_bytes([insns[pc + 2], insns[pc + 3], insns[pc + 4], insns[pc + 5]]) as isize) * 2;
                    let payload_pos = pc as isize + offset;
                    let mut matched = false;
                    if payload_pos >= 0 && (payload_pos as usize + 4) <= insns.len() {
                        let p = payload_pos as usize;
                        let size = u16::from_le_bytes([insns[p + 2], insns[p + 3]]) as usize;
                        let keys_start = p + 4;
                        let targets_start = keys_start + size * 4;
                        if targets_start + size * 4 <= insns.len() {
                            for i in 0..size {
                                let kp = keys_start + i * 4;
                                let key = i32::from_le_bytes([insns[kp], insns[kp + 1], insns[kp + 2], insns[kp + 3]]);
                                if key == test_val {
                                    let tp = targets_start + i * 4;
                                    let target_offset = (i32::from_le_bytes([insns[tp], insns[tp + 1], insns[tp + 2], insns[tp + 3]]) as isize) * 2;
                                    let target_pc = pc as isize + target_offset;
                                    if target_pc >= 0 && (target_pc as usize) < insns.len() {
                                        pc = target_pc as usize;
                                        matched = true;
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    if !matched { pc += 6; }
                }
                OP_NEG_INT | OP_NOT_INT | OP_NEG_FLOAT => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let val = self.registers[v_src];
                    self.registers[v_dest] = match opcode {
                        OP_NEG_INT => (-(val as i32)) as u32,
                        OP_NOT_INT => !val,
                        OP_NEG_FLOAT => {
                            let f = f32::from_bits(val);
                            (-f).to_bits()
                        }
                        _ => 0,
                    };
                    self.string_registers[v_dest] = None;
                    pc += 2;
                }
                OP_NEG_LONG | OP_NOT_LONG | OP_NEG_DOUBLE => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_dest + 1 >= reg_cap || v_src + 1 >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let val = self.get_wide_reg(v_src);
                    let res = match opcode {
                        OP_NEG_LONG => (-(val as i64)) as u64,
                        OP_NOT_LONG => !val,
                        OP_NEG_DOUBLE => {
                            let d = f64::from_bits(val);
                            (-d).to_bits()
                        }
                        _ => 0,
                    };
                    self.set_wide_reg(v_dest, res)?;
                    pc += 2;
                }
                OP_ADD_INT_LIT8 | OP_RSUB_INT_LIT8 | OP_MUL_INT_LIT8 | OP_DIV_INT_LIT8 | OP_REM_INT_LIT8
                | OP_AND_INT_LIT8 | OP_OR_INT_LIT8 | OP_XOR_INT_LIT8 | OP_SHL_INT_LIT8 | OP_SHR_INT_LIT8 | OP_USHR_INT_LIT8 => {
                    if pc + 4 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = insns[pc + 1] as usize;
                    let v_src = insns[pc + 2] as usize;
                    let lit8 = insns[pc + 3] as i8 as i32;
                    if v_dest >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let src_val = self.registers[v_src] as i32;
                    let res: u32 = match opcode {
                        OP_ADD_INT_LIT8 => src_val.wrapping_add(lit8) as u32,
                        OP_RSUB_INT_LIT8 => lit8.wrapping_sub(src_val) as u32,
                        OP_MUL_INT_LIT8 => src_val.wrapping_mul(lit8) as u32,
                        OP_DIV_INT_LIT8 => {
                            if lit8 == 0 { return Err(DalvikVmError::DivideByZero); }
                            src_val.wrapping_div(lit8) as u32
                        }
                        OP_REM_INT_LIT8 => {
                            if lit8 == 0 { return Err(DalvikVmError::DivideByZero); }
                            src_val.wrapping_rem(lit8) as u32
                        }
                        OP_AND_INT_LIT8 => (src_val & lit8) as u32,
                        OP_OR_INT_LIT8 => (src_val | lit8) as u32,
                        OP_XOR_INT_LIT8 => (src_val ^ lit8) as u32,
                        OP_SHL_INT_LIT8 => (src_val.wrapping_shl((lit8 & 0x1F) as u32)) as u32,
                        OP_SHR_INT_LIT8 => (src_val.wrapping_shr((lit8 & 0x1F) as u32)) as u32,
                        OP_USHR_INT_LIT8 => (src_val as u32).wrapping_shr((lit8 & 0x1F) as u32),
                        _ => 0,
                    };
                    self.registers[v_dest] = res;
                    self.string_registers[v_dest] = None;
                    pc += 4;
                }
                OP_ADD_INT_LIT16 | OP_RSUB_INT | OP_MUL_INT_LIT16 | OP_DIV_INT_LIT16 | OP_REM_INT_LIT16
                | OP_AND_INT_LIT16 | OP_OR_INT_LIT16 | OP_XOR_INT_LIT16 => {
                    if pc + 4 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = (insns[pc + 1] & 0x0F) as usize;
                    let v_src = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    let lit16 = (i16::from_le_bytes([insns[pc + 2], insns[pc + 3]])) as i32;
                    if v_dest >= reg_cap || v_src >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let src_val = self.registers[v_src] as i32;
                    let res: u32 = match opcode {
                        OP_ADD_INT_LIT16 => src_val.wrapping_add(lit16) as u32,
                        OP_RSUB_INT => lit16.wrapping_sub(src_val) as u32,
                        OP_MUL_INT_LIT16 => src_val.wrapping_mul(lit16) as u32,
                        OP_DIV_INT_LIT16 => {
                            if lit16 == 0 { return Err(DalvikVmError::DivideByZero); }
                            src_val.wrapping_div(lit16) as u32
                        }
                        OP_REM_INT_LIT16 => {
                            if lit16 == 0 { return Err(DalvikVmError::DivideByZero); }
                            src_val.wrapping_rem(lit16) as u32
                        }
                        OP_AND_INT_LIT16 => (src_val & lit16) as u32,
                        OP_OR_INT_LIT16 => (src_val | lit16) as u32,
                        OP_XOR_INT_LIT16 => (src_val ^ lit16) as u32,
                        _ => 0,
                    };
                    self.registers[v_dest] = res;
                    self.string_registers[v_dest] = None;
                    pc += 4;
                }
                OP_ADD_LONG | OP_SUB_LONG | OP_MUL_LONG | OP_DIV_LONG | OP_REM_LONG
                | OP_AND_LONG | OP_OR_LONG | OP_XOR_LONG | OP_SHL_LONG | OP_SHR_LONG | OP_USHR_LONG => {
                    if pc + 4 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = insns[pc + 1] as usize;
                    let v_b = insns[pc + 2] as usize;
                    let v_c = insns[pc + 3] as usize;
                    if v_dest + 1 >= reg_cap || v_b + 1 >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let b = self.get_wide_reg(v_b) as i64;
                    let res: i64 = match opcode {
                        OP_SHL_LONG | OP_SHR_LONG | OP_USHR_LONG => {
                            if v_c >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                            let shift = (self.registers[v_c] & 0x3F) as u32;
                            match opcode {
                                OP_SHL_LONG => b.wrapping_shl(shift),
                                OP_SHR_LONG => b.wrapping_shr(shift),
                                OP_USHR_LONG => ((b as u64).wrapping_shr(shift)) as i64,
                                _ => 0,
                            }
                        }
                        _ => {
                            if v_c + 1 >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                            let c = self.get_wide_reg(v_c) as i64;
                            match opcode {
                                OP_ADD_LONG => b.wrapping_add(c),
                                OP_SUB_LONG => b.wrapping_sub(c),
                                OP_MUL_LONG => b.wrapping_mul(c),
                                OP_DIV_LONG => {
                                    if c == 0 { return Err(DalvikVmError::DivideByZero); }
                                    b.wrapping_div(c)
                                }
                                OP_REM_LONG => {
                                    if c == 0 { return Err(DalvikVmError::DivideByZero); }
                                    b.wrapping_rem(c)
                                }
                                OP_AND_LONG => b & c,
                                OP_OR_LONG => b | c,
                                OP_XOR_LONG => b ^ c,
                                _ => 0,
                            }
                        }
                    };
                    self.set_wide_reg(v_dest, res as u64)?;
                    pc += 4;
                }
                OP_ADD_LONG_2ADDR | OP_SUB_LONG_2ADDR | OP_MUL_LONG_2ADDR | OP_DIV_LONG_2ADDR | OP_REM_LONG_2ADDR
                | OP_AND_LONG_2ADDR | OP_OR_LONG_2ADDR | OP_XOR_LONG_2ADDR | OP_SHL_LONG_2ADDR | OP_SHR_LONG_2ADDR | OP_USHR_LONG_2ADDR => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a + 1 >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let a = self.get_wide_reg(v_a) as i64;
                    let res: i64 = match opcode {
                        OP_SHL_LONG_2ADDR | OP_SHR_LONG_2ADDR | OP_USHR_LONG_2ADDR => {
                            if v_b >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                            let shift = (self.registers[v_b] & 0x3F) as u32;
                            match opcode {
                                OP_SHL_LONG_2ADDR => a.wrapping_shl(shift),
                                OP_SHR_LONG_2ADDR => a.wrapping_shr(shift),
                                OP_USHR_LONG_2ADDR => ((a as u64).wrapping_shr(shift)) as i64,
                                _ => 0,
                            }
                        }
                        _ => {
                            if v_b + 1 >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                            let b = self.get_wide_reg(v_b) as i64;
                            match opcode {
                                OP_ADD_LONG_2ADDR => a.wrapping_add(b),
                                OP_SUB_LONG_2ADDR => a.wrapping_sub(b),
                                OP_MUL_LONG_2ADDR => a.wrapping_mul(b),
                                OP_DIV_LONG_2ADDR => {
                                    if b == 0 { return Err(DalvikVmError::DivideByZero); }
                                    a.wrapping_div(b)
                                }
                                OP_REM_LONG_2ADDR => {
                                    if b == 0 { return Err(DalvikVmError::DivideByZero); }
                                    a.wrapping_rem(b)
                                }
                                OP_AND_LONG_2ADDR => a & b,
                                OP_OR_LONG_2ADDR => a | b,
                                OP_XOR_LONG_2ADDR => a ^ b,
                                _ => 0,
                            }
                        }
                    };
                    self.set_wide_reg(v_a, res as u64)?;
                    pc += 2;
                }
                OP_ADD_FLOAT | OP_SUB_FLOAT | OP_MUL_FLOAT | OP_DIV_FLOAT | OP_REM_FLOAT => {
                    if pc + 4 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = insns[pc + 1] as usize;
                    let v_b = insns[pc + 2] as usize;
                    let v_c = insns[pc + 3] as usize;
                    if v_dest >= reg_cap || v_b >= reg_cap || v_c >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let fb = f32::from_bits(self.registers[v_b]);
                    let fc = f32::from_bits(self.registers[v_c]);
                    let res = match opcode {
                        OP_ADD_FLOAT => fb + fc,
                        OP_SUB_FLOAT => fb - fc,
                        OP_MUL_FLOAT => fb * fc,
                        OP_DIV_FLOAT => fb / fc,
                        OP_REM_FLOAT => fb % fc,
                        _ => 0.0,
                    };
                    self.registers[v_dest] = res.to_bits();
                    self.string_registers[v_dest] = None;
                    pc += 4;
                }
                OP_ADD_FLOAT_2ADDR | OP_SUB_FLOAT_2ADDR | OP_MUL_FLOAT_2ADDR | OP_DIV_FLOAT_2ADDR | OP_REM_FLOAT_2ADDR => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a >= reg_cap || v_b >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let fa = f32::from_bits(self.registers[v_a]);
                    let fb = f32::from_bits(self.registers[v_b]);
                    let res = match opcode {
                        OP_ADD_FLOAT_2ADDR => fa + fb,
                        OP_SUB_FLOAT_2ADDR => fa - fb,
                        OP_MUL_FLOAT_2ADDR => fa * fb,
                        OP_DIV_FLOAT_2ADDR => fa / fb,
                        OP_REM_FLOAT_2ADDR => fa % fb,
                        _ => 0.0,
                    };
                    self.registers[v_a] = res.to_bits();
                    self.string_registers[v_a] = None;
                    pc += 2;
                }
                OP_ADD_DOUBLE | OP_SUB_DOUBLE | OP_MUL_DOUBLE | OP_DIV_DOUBLE | OP_REM_DOUBLE => {
                    if pc + 4 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_dest = insns[pc + 1] as usize;
                    let v_b = insns[pc + 2] as usize;
                    let v_c = insns[pc + 3] as usize;
                    if v_dest + 1 >= reg_cap || v_b + 1 >= reg_cap || v_c + 1 >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let db = f64::from_bits(self.get_wide_reg(v_b));
                    let dc = f64::from_bits(self.get_wide_reg(v_c));
                    let res = match opcode {
                        OP_ADD_DOUBLE => db + dc,
                        OP_SUB_DOUBLE => db - dc,
                        OP_MUL_DOUBLE => db * dc,
                        OP_DIV_DOUBLE => db / dc,
                        OP_REM_DOUBLE => db % dc,
                        _ => 0.0,
                    };
                    self.set_wide_reg(v_dest, res.to_bits())?;
                    pc += 4;
                }
                OP_ADD_DOUBLE_2ADDR | OP_SUB_DOUBLE_2ADDR | OP_MUL_DOUBLE_2ADDR | OP_DIV_DOUBLE_2ADDR | OP_REM_DOUBLE_2ADDR => {
                    if pc + 2 > insns.len() { return Err(DalvikVmError::InvalidBytecode); }
                    let v_a = (insns[pc + 1] & 0x0F) as usize;
                    let v_b = ((insns[pc + 1] >> 4) & 0x0F) as usize;
                    if v_a + 1 >= reg_cap || v_b + 1 >= reg_cap { return Err(DalvikVmError::RegisterOutOfBounds); }
                    let da = f64::from_bits(self.get_wide_reg(v_a));
                    let db = f64::from_bits(self.get_wide_reg(v_b));
                    let res = match opcode {
                        OP_ADD_DOUBLE_2ADDR => da + db,
                        OP_SUB_DOUBLE_2ADDR => da - db,
                        OP_MUL_DOUBLE_2ADDR => da * db,
                        OP_DIV_DOUBLE_2ADDR => da / db,
                        OP_REM_DOUBLE_2ADDR => da % db,
                        _ => 0.0,
                    };
                    self.set_wide_reg(v_a, res.to_bits())?;
                    pc += 2;
                }
                unknown_op => {
                    return Err(DalvikVmError::IllegalInstruction(unknown_op));
                }
            }
        }

        if steps >= step_budget && pc < insns.len() {
            yielded = true;
            Err(DalvikVmError::ExecutionStepLimit)
        } else {
            Ok(self.last_return_value)
        }
        })();
        if let Some(t) = self.threads.get_mut(&self.current_thread_id) {
            t.pc = pc;
        }
        (pc, result, yielded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::*;
    use interos_android_format::dex::create_test_dex;

    #[test]
    fn invoke_format_35c_decodes_all_register_slots_and_rejects_bad_counts() {
        let bytes = [OP_INVOKE_STATIC, 0x53, 0x02, 0x00, 0x10, 0x43];
        let (registers, count) = decode_invoke_registers(&bytes, 0).unwrap();
        assert_eq!(count, 5);
        assert_eq!(registers, [0, 1, 3, 4, 3]);
        let malformed = [OP_INVOKE_STATIC, 0x63, 0, 0, 0, 0];
        assert_eq!(decode_invoke_registers(&malformed, 0), Err(DalvikVmError::InvalidBytecode));
    }

    #[test]
    fn object_allocations_have_distinct_vm_local_identity_and_a_hard_limit() {
        let mut vm = DalvikVmState::new();
        let first = vm.allocate_object("Lorg/interos/First;").unwrap();
        let second = vm.allocate_object("Lorg/interos/Second;").unwrap();
        assert_ne!(first, second);
        assert_eq!(vm.objects[0].id, first);
        assert_eq!(vm.objects[0].class_descriptor, "Lorg/interos/First;");
        vm.registers[0] = first;
        vm.registers[1] = second;
        vm.heap_max_bytes = vm.heap_used_bytes;
        assert_eq!(vm.allocate_object("Lorg/interos/Overflow;"), Err(DalvikVmError::ObjectHeapLimitExceeded));
    }

    #[test]
    fn object_allocator_rejects_non_class_descriptors() {
        let mut vm = DalvikVmState::new();
        assert_eq!(vm.allocate_object("not-a-class"), Err(DalvikVmError::InvalidBytecode));
        assert!(vm.objects.is_empty());
    }

    #[test]
    fn cumulative_instruction_budget_fails_closed() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "budget");
        let dex = DexPackage::parse(&dex_bytes).expect("test DEX should parse");
        let mut vm = DalvikVmState::new();
        vm.instructions_executed = 1_000_000;
        assert_eq!(
            vm.invoke_method(&dex, "Lorg/interos/Test;", "onCreate"),
            Err(DalvikVmError::ExecutionStepLimit)
        );
    }

    #[test]
    fn microg_framework_dispatch_updates_vm_return_state() {
        let mut vm = DalvikVmState::new();
        // Invoke GoogleApiAvailability: isGooglePlayServicesAvailable
        let res = super::super::framework::dispatch(
            "Lcom/google/android/gms/common/GoogleApiAvailability;",
            "isGooglePlayServicesAvailable",
            &[],
            &mut vm.captured_logs,
        ).unwrap();
        match res {
            super::super::framework::AndroidFrameworkResult::Return(v) => {
                vm.last_return_value = v;
                vm.last_return_string = None;
            }
            _ => panic!("Expected Return(1)"),
        }
        assert_eq!(vm.last_return_value, 1);
        assert_eq!(vm.last_return_string, None);

        // Invoke AdvertisingIdClient$Info: getId
        let res = super::super::framework::dispatch(
            "Lcom/google/android/gms/ads/identifier/AdvertisingIdClient$Info;",
            "getId",
            &[],
            &mut vm.captured_logs,
        ).unwrap();
        match res {
            super::super::framework::AndroidFrameworkResult::ReturnString(s) => {
                vm.last_return_value = 0;
                vm.last_return_string = Some(alloc::string::String::from(s));
            }
            _ => panic!("Expected ReturnString"),
        }
        assert_eq!(vm.last_return_value, 0);
        assert_eq!(vm.last_return_string.as_deref(), Some("00000000-0000-0000-0000-000000000000"));
    }

    #[test]
    fn framework_service_and_lifecycle_dispatch_updates_vm_state() {
        let mut vm = DalvikVmState::new();

        // 1. Context getSystemService returns service handle
        let res = super::super::framework::dispatch(
            "Landroid/content/Context;",
            "getSystemService",
            &[Some("window")],
            &mut vm.captured_logs,
        ).unwrap();
        match res {
            super::super::framework::AndroidFrameworkResult::Service(svc) => {
                vm.last_return_value = svc.handle();
                vm.last_return_string = None;
            }
            _ => panic!("Expected Service"),
        }
        assert_eq!(vm.last_return_value, 2); // Window handle is 2
        assert_eq!(vm.last_return_string, None);

        // 2. Activity lifecycle dispatch
        let res = super::super::framework::dispatch(
            "Landroid/app/Activity;",
            "onCreate",
            &[],
            &mut vm.captured_logs,
        ).unwrap();
        match res {
            super::super::framework::AndroidFrameworkResult::Return(v) => {
                vm.last_return_value = v;
                vm.last_return_string = None;
            }
            _ => panic!("Expected Return"),
        }
        assert_eq!(vm.last_return_value, 0);

        // 3. Unimplemented method fails closed
        let res = super::super::framework::dispatch(
            "Landroid/widget/TextView;",
            "setText",
            &[],
            &mut vm.captured_logs,
        );
        assert_eq!(res, Err(super::super::framework::AndroidFrameworkError::UnsupportedApi));
    }

    #[test]
    fn test_dalvik_arithmetic_2addr_operations() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // v0 = 100, v1 = 20
        vm.registers[0] = 100;
        vm.registers[1] = 20;

        // div-int/2addr v0, v1 -> 100 / 20 = 5
        let insns = [OP_DIV_INT_2ADDR, 0x10, OP_RETURN, 0x00];
        let res = vm.interpret_insns(&dex, 2, &insns).unwrap();
        assert_eq!(res, 5);

        // rem-int/2addr v0, v1 -> 17 % 5 = 2
        vm.registers[0] = 17;
        vm.registers[1] = 5;
        let insns = [OP_REM_INT_2ADDR, 0x10, OP_RETURN, 0x00];
        let res = vm.interpret_insns(&dex, 2, &insns).unwrap();
        assert_eq!(res, 2);

        // and-int/2addr v0, v1 -> 0xFF & 0x0F = 0x0F
        vm.registers[0] = 0xFF;
        vm.registers[1] = 0x0F;
        let insns = [OP_AND_INT_2ADDR, 0x10, OP_RETURN, 0x00];
        let res = vm.interpret_insns(&dex, 2, &insns).unwrap();
        assert_eq!(res, 0x0F);

        // or-int/2addr v0, v1 -> 0xF0 | 0x0F = 0xFF
        vm.registers[0] = 0xF0;
        vm.registers[1] = 0x0F;
        let insns = [OP_OR_INT_2ADDR, 0x10, OP_RETURN, 0x00];
        let res = vm.interpret_insns(&dex, 2, &insns).unwrap();
        assert_eq!(res, 0xFF);

        // xor-int/2addr v0, v1 -> 0xAA ^ 0xFF = 0x55
        vm.registers[0] = 0xAA;
        vm.registers[1] = 0xFF;
        let insns = [OP_XOR_INT_2ADDR, 0x10, OP_RETURN, 0x00];
        let res = vm.interpret_insns(&dex, 2, &insns).unwrap();
        assert_eq!(res, 0x55);

        // shl-int/2addr v0, v1 -> 1 << 4 = 16
        vm.registers[0] = 1;
        vm.registers[1] = 4;
        let insns = [OP_SHL_INT_2ADDR, 0x10, OP_RETURN, 0x00];
        let res = vm.interpret_insns(&dex, 2, &insns).unwrap();
        assert_eq!(res, 16);

        // shr-int/2addr v0, v1 -> -16 >> 2 = -4
        vm.registers[0] = (-16i32) as u32;
        vm.registers[1] = 2;
        let insns = [OP_SHR_INT_2ADDR, 0x10, OP_RETURN, 0x00];
        let res = vm.interpret_insns(&dex, 2, &insns).unwrap();
        assert_eq!(res as i32, -4);

        // ushr-int/2addr v0, v1 -> 0xF0000000 >>> 4 = 0x0F000000
        vm.registers[0] = 0xF000_0000;
        vm.registers[1] = 4;
        let insns = [OP_USHR_INT_2ADDR, 0x10, OP_RETURN, 0x00];
        let res = vm.interpret_insns(&dex, 2, &insns).unwrap();
        assert_eq!(res, 0x0F00_0000);
    }

    #[test]
    fn test_dalvik_arithmetic_3reg_operations() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        vm.registers[1] = 40;
        vm.registers[2] = 2;

        // add-int v0, v1, v2 -> 42
        let insns = [OP_ADD_INT, 0x00, 0x01, 0x02, OP_RETURN, 0x00];
        assert_eq!(vm.interpret_insns(&dex, 3, &insns).unwrap(), 42);

        // sub-int v0, v1, v2 -> 38
        let insns = [OP_SUB_INT, 0x00, 0x01, 0x02, OP_RETURN, 0x00];
        assert_eq!(vm.interpret_insns(&dex, 3, &insns).unwrap(), 38);

        // mul-int v0, v1, v2 -> 80
        let insns = [OP_MUL_INT, 0x00, 0x01, 0x02, OP_RETURN, 0x00];
        assert_eq!(vm.interpret_insns(&dex, 3, &insns).unwrap(), 80);

        // div-int v0, v1, v2 -> 20
        let insns = [OP_DIV_INT, 0x00, 0x01, 0x02, OP_RETURN, 0x00];
        assert_eq!(vm.interpret_insns(&dex, 3, &insns).unwrap(), 20);

        // rem-int v0, v1, v2 -> 0
        let insns = [OP_REM_INT, 0x00, 0x01, 0x02, OP_RETURN, 0x00];
        assert_eq!(vm.interpret_insns(&dex, 3, &insns).unwrap(), 0);
    }

    #[test]
    fn test_dalvik_division_by_zero_fails_closed() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        vm.registers[0] = 50;
        vm.registers[1] = 0;

        let insns = [OP_DIV_INT_2ADDR, 0x10, OP_RETURN, 0x00];
        assert_eq!(vm.interpret_insns(&dex, 2, &insns), Err(DalvikVmError::DivideByZero));

        let insns = [OP_REM_INT_2ADDR, 0x10, OP_RETURN, 0x00];
        assert_eq!(vm.interpret_insns(&dex, 2, &insns), Err(DalvikVmError::DivideByZero));

        let insns = [OP_DIV_INT, 0x00, 0x00, 0x01, OP_RETURN, 0x00];
        assert_eq!(vm.interpret_insns(&dex, 2, &insns), Err(DalvikVmError::DivideByZero));
    }

    #[test]
    fn test_dalvik_comparison_and_branch_operations() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // Test if-lt: v0 = 5, v1 = 10 -> branch +4 words (+8 bytes) to return 99
        vm.registers[0] = 5;
        vm.registers[1] = 10;
        let insns = [
            OP_IF_LT, 0x10, 0x04, 0x00,       // if v0 < v1 goto pc+8
            OP_CONST_4, 0x00,                  // v0 = 0
            OP_RETURN, 0x00,                   // return v0
            OP_NOP, 0x00,                      // padding
            OP_CONST_4, 0x30,                  // v0 = 3
            OP_RETURN, 0x00,                   // return v0
        ];
        let res = vm.interpret_insns(&dex, 2, &insns).unwrap();
        assert_eq!(res, 3);

        // Test if-gtz: v0 = 10 -> branch to return 77
        vm.registers[0] = 10;
        let insns = [
            OP_IF_GTZ, 0x00, 0x04, 0x00,      // if v0 > 0 goto pc+8
            OP_CONST_4, 0x00,                 // v0 = 0
            OP_RETURN, 0x00,                  // return v0
            OP_NOP, 0x00,                     // padding
            OP_CONST_4, 0x70,                 // v0 = 7
            OP_RETURN, 0x00,                  // return v0
        ];
        let res = vm.interpret_insns(&dex, 1, &insns).unwrap();
        assert_eq!(res, 7);
    }

    #[test]
    fn test_dalvik_array_and_field_lifecycle() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // 1. Array allocation and indexing
        let arr_id = vm.allocate_array("[I", 5).unwrap();
        vm.registers[0] = arr_id;
        // length opcode
        let insns = [OP_ARRAY_LENGTH, 0x01, OP_RETURN, 0x01]; // v1 = length(v0), return v1
        let len = vm.interpret_insns(&dex, 2, &insns).unwrap();
        assert_eq!(len, 5);

        // aput v2 into array[v0][v1]: v2 = 777, v1 = 3
        vm.registers[0] = arr_id;
        vm.registers[1] = 3;
        vm.registers[2] = 777;
        let insns = [OP_APUT, 0x02, 0x00, 0x01, OP_RETURN_VOID];
        vm.interpret_insns(&dex, 3, &insns).unwrap();

        // aget v3 from array[v0][v1]
        let insns = [OP_AGET, 0x03, 0x00, 0x01, OP_RETURN, 0x03];
        let val = vm.interpret_insns(&dex, 4, &insns).unwrap();
        assert_eq!(val, 777);

        // 2. Object field access (iput / iget)
        let obj_id = vm.allocate_object("Lorg/interos/Test;").unwrap();
        vm.registers[0] = 12345;
        vm.registers[1] = obj_id;
        let insns = [OP_IPUT, 0x10, 0x0A, 0x00, OP_RETURN_VOID]; // iput v0 into obj v1 at field 10
        vm.interpret_insns(&dex, 2, &insns).unwrap();

        // iget into v2 from obj v1 at field 10
        let insns = [OP_IGET, 0x12, 0x0A, 0x00, OP_RETURN, 0x02];
        let val = vm.interpret_insns(&dex, 3, &insns).unwrap();
        assert_eq!(val, 12345);
    }

    #[test]
    fn test_dalvik_static_fields() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // sput v0 into static field 42
        vm.registers[0] = 8888;
        let insns = [OP_SPUT, 0x00, 0x2A, 0x00, OP_RETURN_VOID];
        vm.interpret_insns(&dex, 1, &insns).unwrap();

        // sget v1 from static field 42
        let insns = [OP_SGET, 0x01, 0x2A, 0x00, OP_RETURN, 0x01];
        let val = vm.interpret_insns(&dex, 2, &insns).unwrap();
        assert_eq!(val, 8888);
    }

    #[test]
    fn test_dalvik_conversions_and_float_comparisons() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // int-to-float: v1 = (float)v0 (42 -> 42.0f)
        vm.registers[0] = 42;
        let insns = [OP_INT_TO_FLOAT, 0x01, OP_RETURN, 0x01];
        let f_bits = vm.interpret_insns(&dex, 2, &insns).unwrap();
        assert_eq!(f32::from_bits(f_bits), 42.0f32);

        // float-to-int: v2 = (int)v1
        let insns = [OP_FLOAT_TO_INT, 0x12, OP_RETURN, 0x02];
        let int_val = vm.interpret_insns(&dex, 3, &insns).unwrap();
        assert_eq!(int_val, 42);

        // int-to-byte: v3 = (byte)v0 (258 -> 2)
        vm.registers[0] = 258;
        let insns = [OP_INT_TO_BYTE, 0x03, OP_RETURN, 0x03];
        let byte_val = vm.interpret_insns(&dex, 4, &insns).unwrap();
        assert_eq!(byte_val, 2);

        // int-to-char: v4 = (char)v0 (0x10041 -> 0x0041)
        vm.registers[0] = 0x10041;
        let insns = [OP_INT_TO_CHAR, 0x04, OP_RETURN, 0x04];
        let char_val = vm.interpret_insns(&dex, 5, &insns).unwrap();
        assert_eq!(char_val, 0x0041);

        // int-to-short: v5 = (short)v0 (0x10005 -> 5)
        vm.registers[0] = 0x10005;
        let insns = [OP_INT_TO_SHORT, 0x05, OP_RETURN, 0x05];
        let short_val = vm.interpret_insns(&dex, 6, &insns).unwrap();
        assert_eq!(short_val, 5);

        // cmpl-float: v0 = 1.5f, v1 = 2.5f -> v2 = -1
        vm.registers[0] = 1.5f32.to_bits();
        vm.registers[1] = 2.5f32.to_bits();
        let insns = [OP_CMPL_FLOAT, 0x02, 0x00, 0x01, OP_RETURN, 0x02];
        let cmp_res = vm.interpret_insns(&dex, 3, &insns).unwrap();
        assert_eq!(cmp_res as i32, -1);

        // cmpg-float: v0 = 3.0f, v1 = 2.0f -> v2 = 1
        vm.registers[0] = 3.0f32.to_bits();
        vm.registers[1] = 2.0f32.to_bits();
        let insns = [OP_CMPG_FLOAT, 0x02, 0x00, 0x01, OP_RETURN, 0x02];
        let cmp_res2 = vm.interpret_insns(&dex, 3, &insns).unwrap();
        assert_eq!(cmp_res2 as i32, 1);
    }

    #[test]
    fn test_dalvik_literals_and_moves() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        vm.registers[1] = 10;
        let insns = [OP_ADD_INT_LIT8, 0x00, 0x01, 0x05, OP_RETURN, 0x00];
        assert_eq!(vm.interpret_insns(&dex, 2, &insns).unwrap(), 15);

        let insns = [OP_RSUB_INT_LIT8, 0x00, 0x01, 0x32, OP_RETURN, 0x00];
        assert_eq!(vm.interpret_insns(&dex, 2, &insns).unwrap(), 40);

        let insns = [OP_MUL_INT_LIT16, 0x10, 0x64, 0x00, OP_RETURN, 0x00];
        assert_eq!(vm.interpret_insns(&dex, 2, &insns).unwrap(), 1000);

        vm.registers[1] = 999;
        let insns = [OP_MOVE_FROM16, 0x00, 0x01, 0x00, OP_RETURN, 0x00];
        assert_eq!(vm.interpret_insns(&dex, 2, &insns).unwrap(), 999);
    }

    #[test]
    fn delayed_handler_references_survive_collection() {
        let mut vm = DalvikVmState::new();
        let looper = vm.allocate_object("Landroid/os/Looper;").unwrap();
        let handler = vm.allocate_object("Landroid/os/Handler;").unwrap();
        vm.get_object_mut(handler).unwrap().payload = ObjectPayload::Handler { looper_id: looper };
        let runnable = vm.allocate_object("Lorg/interos/Runnable;").unwrap();
        vm.registers.fill(0);
        vm.last_return_value = 0;
        assert!(vm.main_looper.queue.enqueue_message(super::super::looper::Message {
            what: 0, arg1: 0, arg2: 0, obj_id: runnable, target_handler_id: handler, when_ticks: 20,
        }));
        vm.gc_mark_and_sweep();
        assert!(vm.get_object(looper).is_ok());
        assert!(vm.get_object(handler).is_ok());
        assert!(vm.get_object(runnable).is_ok());
        vm.main_looper.queue.poll_next(20).unwrap();
        vm.gc_mark_and_sweep();
        assert!(vm.get_object(runnable).is_err());
    }

    #[test]
    fn test_dalvik_gc_mark_and_sweep() {
        let mut vm = DalvikVmState::new();
        let obj1 = vm.allocate_object("Ljava/lang/Object;").expect("alloc 1");
        let obj2 = vm.allocate_object("Ljava/lang/Object;").expect("alloc 2");
        let _obj3 = vm.allocate_object("Ljava/lang/Object;").expect("alloc 3");
        assert_eq!(vm.objects.len(), 3);

        vm.registers[0] = obj1;
        let _ = vm.set_static_field(10, obj2);

        let (reclaimed, pause_ticks) = vm.gc_mark_and_sweep();
        assert_eq!(reclaimed, 1);
        assert!(pause_ticks > 0);
        assert_eq!(vm.objects.len(), 2);
        assert_eq!(vm.gc_cycles, 1);
        assert_eq!(vm.gc_reclaimed_objects, 1);
    }

    #[test]
    fn test_security_wide_opcode_at_reg_cap_minus_one_rejected() {
        let mut vm = DalvikVmState::new();
        let insns = [OP_RETURN_WIDE, 31];
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        assert_eq!(
            vm.interpret_insns(&dex, 32, &insns),
            Err(DalvikVmError::RegisterOutOfBounds)
        );
    }

    #[test]
    fn test_security_oversized_register_count_fails_closed() {
        let mut vm = DalvikVmState::new();
        let mut dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let initial_dex = DexPackage::parse(&dex_bytes).unwrap();
        let code_offset = initial_dex.methods[0].code_offset;
        let oversized = (MAX_REGISTERS_LIMIT + 1) as u16;
        dex_bytes[code_offset..code_offset + 2].copy_from_slice(&oversized.to_le_bytes());
        let checksum = interos_android_format::dex::compute_adler32(&dex_bytes[12..]);
        dex_bytes[8..12].copy_from_slice(&checksum.to_le_bytes());
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let res = vm.invoke_method(&dex, "Lorg/interos/Test;", "onCreate");
        assert_eq!(res, Err(DalvikVmError::RegisterOutOfBounds));
    }

    #[test]
    fn test_dalvik_range_invoke_opcodes() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // Test range invoke with 3 arguments starting at register 4
        let insns = [
            OP_INVOKE_STATIC_RANGE, 0x03, 0x00, 0x00, 0x04, 0x00,
            OP_RETURN, 0x00,
        ];
        let res = vm.interpret_insns(&dex, 16, &insns);
        assert!(matches!(res, Err(DalvikVmError::MethodNotFound | DalvikVmError::InvalidBytecode)));

        // Range invoke with first_reg + count exceeding registers_size fails closed with RegisterOutOfBounds
        let out_of_bounds = [
            OP_INVOKE_STATIC_RANGE, 0x05, 0x00, 0x00, 0x0C, 0x00,
            OP_RETURN, 0x00,
        ];
        let res = vm.interpret_insns(&dex, 16, &out_of_bounds);
        assert_eq!(res, Err(DalvikVmError::RegisterOutOfBounds));
    }

    #[test]
    fn test_dalvik_exception_handling_and_throw() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // 1. Throwing null (reg = 0) returns NullPointerDereference
        let throw_null = [OP_THROW, 0x01, OP_RETURN_VOID];
        vm.registers[1] = 0;
        assert_eq!(vm.interpret_insns(&dex, 8, &throw_null), Err(DalvikVmError::NullPointerDereference));

        // 2. Throwing a valid object without try-catch returns UnhandledException
        let obj_id = vm.allocate_object("Ljava/lang/RuntimeException;").unwrap();
        vm.registers[1] = obj_id;
        assert_eq!(vm.interpret_insns(&dex, 8, &throw_null), Err(DalvikVmError::UnhandledException(obj_id)));

        // 3. Move exception clears pending_exception into destination register
        vm.pending_exception = Some(obj_id);
        let move_ex = [OP_MOVE_EXCEPTION, 0x02, OP_RETURN, 0x02];
        let caught = vm.interpret_insns(&dex, 8, &move_ex).unwrap();
        assert_eq!(caught, obj_id);
        assert_eq!(vm.registers[2], obj_id);
        assert_eq!(vm.pending_exception, None);
    }

    #[test]
    fn test_dalvik_java_standard_library_framework_dispatch() {
        let mut logs = Vec::new();
        // 1. java/lang/String length & equals
        assert_eq!(
            dispatch("Ljava/lang/String;", "length", &[Some("InterOS")], &mut logs),
            Ok(AndroidFrameworkResult::Return(7))
        );
        assert_eq!(
            dispatch("Ljava/lang/String;", "isEmpty", &[Some("")], &mut logs),
            Ok(AndroidFrameworkResult::Return(1))
        );
        assert_eq!(
            dispatch("Ljava/lang/String;", "equals", &[Some("abc"), Some("abc")], &mut logs),
            Ok(AndroidFrameworkResult::Return(1))
        );
        assert_eq!(
            dispatch("Ljava/lang/String;", "equals", &[Some("abc"), Some("xyz")], &mut logs),
            Ok(AndroidFrameworkResult::Return(0))
        );

        // 2. java/lang/StringBuilder append & toString
        assert_eq!(
            dispatch("Ljava/lang/StringBuilder;", "<init>", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(0))
        );
        assert_eq!(
            dispatch("Ljava/lang/StringBuilder;", "append", &[Some("Hello "), Some("World")], &mut logs),
            Ok(AndroidFrameworkResult::ReturnOwnedString(String::from("Hello World")))
        );

        // 3. java/lang/Class reflection
        assert_eq!(
            dispatch("Ljava/lang/Class;", "forName", &[Some("java.lang.String")], &mut logs),
            Ok(AndroidFrameworkResult::Return(1))
        );
        assert_eq!(
            dispatch("Ljava/lang/Class;", "getSimpleName", &[Some("java.lang.String")], &mut logs),
            Ok(AndroidFrameworkResult::ReturnOwnedString(String::from("String")))
        );

        // 4. android/content/Intent
        assert_eq!(
            dispatch("Landroid/content/Intent;", "<init>", &[], &mut logs),
            Ok(AndroidFrameworkResult::Return(0))
        );
        assert_eq!(
            dispatch("Landroid/content/Intent;", "getAction", &[], &mut logs),
            Ok(AndroidFrameworkResult::ReturnString("android.intent.action.MAIN"))
        );
    }

    #[test]
    fn test_vm_stateful_collections_retain_elements() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        let list_id = vm.allocate_object("Ljava/util/ArrayList;").unwrap();
        // <init>
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "<init>", &[0], &[list_id]), Ok(0));

        // Initial isEmpty is true (1), size is 0
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "isEmpty", &[0], &[list_id]), Ok(1));
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "size", &[0], &[list_id]), Ok(0));

        // add element 42 and element 99
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "add", &[0, 1], &[list_id, 42]), Ok(1));
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "add", &[0, 1], &[list_id, 99]), Ok(1));

        // size is now 2, isEmpty is 0
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "size", &[0], &[list_id]), Ok(2));
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "isEmpty", &[0], &[list_id]), Ok(0));

        // get(0) == 42, get(1) == 99
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "get", &[0, 1], &[list_id, 0]), Ok(42));
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "get", &[0, 1], &[list_id, 1]), Ok(99));

        // get(2) throws IndexOutOfBoundsException
        let oob = vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "get", &[0, 1], &[list_id, 2]);
        match oob {
            Err(DalvikVmError::UnhandledException(ex_id)) => {
                assert_eq!(vm.get_object(ex_id).unwrap().class_descriptor, "Ljava/lang/IndexOutOfBoundsException;");
            }
            _ => panic!("Expected IndexOutOfBoundsException"),
        }

        // clear()
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "clear", &[0], &[list_id]), Ok(0));
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "size", &[0], &[list_id]), Ok(0));
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "isEmpty", &[0], &[list_id]), Ok(1));
    }

    #[test]
    fn test_vm_stateful_intent_and_bundle_typed_extras() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // 1. Intent setAction and getAction
        let intent_id = vm.allocate_object("Landroid/content/Intent;").unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "<init>", &[0], &[intent_id]), Ok(0));

        let act_str = vm.allocate_string("android.intent.action.VIEW").unwrap();
        let set_res = vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "setAction", &[0, 1], &[intent_id, act_str]).unwrap();
        assert_eq!(set_res, intent_id);

        let get_act = vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "getAction", &[0], &[intent_id]).unwrap();
        assert_eq!(vm.get_string_payload(get_act).as_deref(), Some("android.intent.action.VIEW"));

        // 2. Intent putExtra int and getIntExtra
        let k_id = vm.allocate_string("user_id").unwrap();
        let put_res = vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "putExtra", &[0, 1, 2], &[intent_id, k_id, 1337]).unwrap();
        assert_eq!(put_res, intent_id);
        let get_int = vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "getIntExtra", &[0, 1, 2], &[intent_id, k_id, 0]).unwrap();
        assert_eq!(get_int, 1337);

        // 3. Bundle putString and getString
        let bundle_id = vm.allocate_object("Landroid/os/Bundle;").unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "<init>", &[0], &[bundle_id]), Ok(0));
        let b_key = vm.allocate_string("session_token").unwrap();
        let b_val = vm.allocate_string("tok_sec_999").unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "putString", &[0, 1, 2], &[bundle_id, b_key, b_val]), Ok(0));
        let b_ret = vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getString", &[0, 1], &[bundle_id, b_key]).unwrap();
        assert_eq!(vm.get_string_payload(b_ret).as_deref(), Some("tok_sec_999"));

        // 4. putExtras copies bundle into intent
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "putExtras", &[0, 1], &[intent_id, bundle_id]), Ok(intent_id));
        let from_intent = vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "getStringExtra", &[0, 1], &[intent_id, b_key]).unwrap();
        assert_eq!(vm.get_string_payload(from_intent).as_deref(), Some("tok_sec_999"));

        // 5. getExtras returns a new Bundle object with copied extras
        let extracted_bundle = vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "getExtras", &[0], &[intent_id]).unwrap();
        assert!(extracted_bundle > 0);
        let ex_str = vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getString", &[0, 1], &[extracted_bundle, b_key]).unwrap();
        assert_eq!(vm.get_string_payload(ex_str).as_deref(), Some("tok_sec_999"));
    }

    #[test]
    fn test_vm_bundle_and_intent_parcelable_serializable_arraylist_extras_positive() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // Bundle: boolean, long (64-bit), float, StringArrayList, Parcelable, Serializable, nested Bundle
        let b_id = vm.allocate_object("Landroid/os/Bundle;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "<init>", &[0], &[b_id]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "isEmpty", &[0], &[b_id]), Ok(1));

        let k_bool = vm.allocate_string("flag").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "putBoolean", &[0, 1, 2], &[b_id, k_bool, 1]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getBoolean", &[0, 1, 2], &[b_id, k_bool, 0]), Ok(1));
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "containsKey", &[0, 1], &[b_id, k_bool]), Ok(1));

        let k_long = vm.allocate_string("ts").unwrap();
        let long_val: i64 = 0x1234_5678_9ABC_DEF0_u64 as i64;
        let lo = (long_val as u64 & 0xFFFF_FFFF) as u32;
        let hi = ((long_val as u64 >> 32) & 0xFFFF_FFFF) as u32;
        vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "putLong", &[0, 1, 2, 3], &[b_id, k_long, lo, hi]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getLong", &[0, 1, 2, 3], &[b_id, k_long, 0, 0]), Ok(lo));
        assert_eq!(vm.last_return_wide_hi, hi);

        let k_float = vm.allocate_string("ratio").unwrap();
        let f_bits = 3.5f32.to_bits();
        vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "putFloat", &[0, 1, 2], &[b_id, k_float, f_bits]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getFloat", &[0, 1, 2], &[b_id, k_float, 0]), Ok(f_bits));

        // StringArrayList
        let list_id = vm.allocate_object("Ljava/util/ArrayList;").unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "<init>", &[0], &[list_id]).unwrap();
        let s_a = vm.allocate_string("alpha").unwrap();
        let s_b = vm.allocate_string("beta").unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "add", &[0, 1], &[list_id, s_a]).unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "add", &[0, 1], &[list_id, s_b]).unwrap();
        let k_list = vm.allocate_string("tags").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "putStringArrayList", &[0, 1, 2], &[b_id, k_list, list_id]).unwrap();
        let got_list = vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getStringArrayList", &[0, 1], &[b_id, k_list]).unwrap();
        assert_ne!(got_list, 0);
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "size", &[0], &[got_list]), Ok(2));
        let item1 = vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "get", &[0, 1], &[got_list, 1]).unwrap();
        assert_eq!(vm.get_string_payload(item1).as_deref(), Some("beta"));

        // Parcelable (ComponentName) and Serializable (HashMap)
        let cn_id = vm.allocate_object("Landroid/content/ComponentName;").unwrap();
        let pkg_s = vm.allocate_string("com.example.app").unwrap();
        let cls_s = vm.allocate_string("com.example.app.DetailActivity").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/ComponentName;", "<init>", &[0, 1, 2], &[cn_id, pkg_s, cls_s]).unwrap();
        let k_parc = vm.allocate_string("comp").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "putParcelable", &[0, 1, 2], &[b_id, k_parc, cn_id]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getParcelable", &[0, 1], &[b_id, k_parc]), Ok(cn_id));

        let map_id = vm.allocate_object("Ljava/util/HashMap;").unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/util/HashMap;", "<init>", &[0], &[map_id]).unwrap();
        let k_ser = vm.allocate_string("payload_map").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "putSerializable", &[0, 1, 2], &[b_id, k_ser, map_id]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getSerializable", &[0, 1], &[b_id, k_ser]), Ok(map_id));

        // Nested Bundle & copy constructor
        let sub_id = vm.allocate_object("Landroid/os/Bundle;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "<init>", &[0], &[sub_id]).unwrap();
        let k_sub_inner = vm.allocate_string("inner").unwrap();
        let v_sub_inner = vm.allocate_string("ok").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "putString", &[0, 1, 2], &[sub_id, k_sub_inner, v_sub_inner]).unwrap();
        let k_sub = vm.allocate_string("nested").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "putBundle", &[0, 1, 2], &[b_id, k_sub, sub_id]).unwrap();
        let got_sub = vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getBundle", &[0, 1], &[b_id, k_sub]).unwrap();
        let got_inner = vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getString", &[0, 1], &[got_sub, k_sub_inner]).unwrap();
        assert_eq!(vm.get_string_payload(got_inner).as_deref(), Some("ok"));

        // Bundle copy constructor & remove
        let copy_id = vm.allocate_object("Landroid/os/Bundle;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "<init>", &[0, 1], &[copy_id, b_id]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "containsKey", &[0, 1], &[copy_id, k_bool]), Ok(1));
        vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "remove", &[0, 1], &[copy_id, k_bool]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "containsKey", &[0, 1], &[copy_id, k_bool]), Ok(0));

        // Intent: putExtras(b_id), typed getters, putStringArrayListExtra, hasExtra, removeExtra
        let intent_id = vm.allocate_object("Landroid/content/Intent;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "<init>", &[0], &[intent_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "putExtras", &[0, 1], &[intent_id, b_id]).unwrap();

        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "hasExtra", &[0, 1], &[intent_id, k_bool]), Ok(1));
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "getBooleanExtra", &[0, 1, 2], &[intent_id, k_bool, 0]), Ok(1));
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "getLongExtra", &[0, 1, 2, 3], &[intent_id, k_long, 0, 0]), Ok(lo));
        assert_eq!(vm.last_return_wide_hi, hi);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "getFloatExtra", &[0, 1, 2], &[intent_id, k_float, 0]), Ok(f_bits));
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "getParcelableExtra", &[0, 1], &[intent_id, k_parc]), Ok(cn_id));
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "getSerializableExtra", &[0, 1], &[intent_id, k_ser]), Ok(map_id));
        let intent_sub = vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "getBundleExtra", &[0, 1], &[intent_id, k_sub]).unwrap();
        let intent_inner = vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getString", &[0, 1], &[intent_sub, k_sub_inner]).unwrap();
        assert_eq!(vm.get_string_payload(intent_inner).as_deref(), Some("ok"));

        // putStringArrayListExtra / getStringArrayListExtra & removeExtra
        let k_extra_list = vm.allocate_string("recipients").unwrap();
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "putStringArrayListExtra", &[0, 1, 2], &[intent_id, k_extra_list, list_id]),
            Ok(intent_id)
        );
        let got_intent_list = vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "getStringArrayListExtra", &[0, 1], &[intent_id, k_extra_list]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "size", &[0], &[got_intent_list]), Ok(2));

        vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "removeExtra", &[0, 1], &[intent_id, k_extra_list]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "hasExtra", &[0, 1], &[intent_id, k_extra_list]), Ok(0));
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "getStringArrayListExtra", &[0, 1], &[intent_id, k_extra_list]), Ok(0));

        // GC preserves Parcelable and Serializable referenced by a live Intent
        vm.registers[0] = intent_id;
        vm.gc_mark_and_sweep();
        assert!(vm.get_object(cn_id).is_ok());
        assert!(vm.get_object(map_id).is_ok());
    }

    #[test]
    fn test_vm_bundle_and_intent_extras_negative_and_type_mismatch() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        let k_str = vm.allocate_string("k_str").unwrap();
        let v_str = vm.allocate_string("hello").unwrap();
        let k_missing = vm.allocate_string("missing").unwrap();
        let def_str = vm.allocate_string("fallback").unwrap();

        // 1. Null receiver fails closed on Bundle and Intent
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "putString", &[0, 1, 2], &[0, k_str, v_str]),
            Err(DalvikVmError::NullPointerDereference)
        );
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "containsKey", &[0, 1], &[0, k_str]),
            Err(DalvikVmError::NullPointerDereference)
        );
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "hasExtra", &[0, 1], &[0, k_str]),
            Err(DalvikVmError::NullPointerDereference)
        );
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "removeExtra", &[0, 1], &[0, k_str]),
            Err(DalvikVmError::NullPointerDereference)
        );

        // 2. Type mismatches return defaults/null without fabricating values
        let b_id = vm.allocate_object("Landroid/os/Bundle;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "<init>", &[0], &[b_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "putString", &[0, 1, 2], &[b_id, k_str, v_str]).unwrap();

        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getInt", &[0, 1, 2], &[b_id, k_str, 42]), Ok(42));
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getBoolean", &[0, 1, 2], &[b_id, k_str, 1]), Ok(1));
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getFloat", &[0, 1, 2], &[b_id, k_str, 99]), Ok(99));
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getStringArrayList", &[0, 1], &[b_id, k_str]), Ok(0));
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getParcelable", &[0, 1], &[b_id, k_str]), Ok(0));
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getBundle", &[0, 1], &[b_id, k_str]), Ok(0));

        // getString(missing, defaultValue) returns defaultValue
        let got_def = vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "getString", &[0, 1, 2], &[b_id, k_missing, def_str]).unwrap();
        assert_eq!(vm.get_string_payload(got_def).as_deref(), Some("fallback"));

        // 3. Invalid / dangling object handles fail closed
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "putParcelable", &[0, 1, 2], &[b_id, k_str, 0xDEAD]),
            Err(DalvikVmError::NullPointerDereference)
        );
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "putSerializable", &[0, 1, 2], &[b_id, k_str, 0xDEAD]),
            Err(DalvikVmError::NullPointerDereference)
        );
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "putBundle", &[0, 1, 2], &[b_id, k_str, v_str]),
            Err(DalvikVmError::InvalidBytecode)
        );

        // 4. Non-String element inside ArrayList passed to putStringArrayListExtra fails closed
        let bad_list = vm.allocate_object("Ljava/util/ArrayList;").unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "<init>", &[0], &[bad_list]).unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "add", &[0, 1], &[bad_list, b_id]).unwrap();
        let intent_id = vm.allocate_object("Landroid/content/Intent;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "<init>", &[0], &[intent_id]).unwrap();
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "putStringArrayListExtra", &[0, 1, 2], &[intent_id, k_str, bad_list]),
            Err(DalvikVmError::InvalidBytecode)
        );

        // 5. Wrong receiver type fails closed
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/os/Bundle;", "size", &[0], &[bad_list]),
            Err(DalvikVmError::InvalidBytecode)
        );
    }

    #[test]
    fn test_vm_text_utils_base64_and_log_positive() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // 1. TextUtils.join with ArrayList and String[]
        let delim = vm.allocate_string(", ").unwrap();
        let list_id = vm.allocate_object("Ljava/util/ArrayList;").unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "<init>", &[0], &[list_id]).unwrap();
        let s1 = vm.allocate_string("one").unwrap();
        let s2 = vm.allocate_string("two").unwrap();
        let s3 = vm.allocate_string("three").unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "add", &[0, 1], &[list_id, s1]).unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "add", &[0, 1], &[list_id, s2]).unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "add", &[0, 1], &[list_id, s3]).unwrap();

        let joined_id = vm.dispatch_framework_method(&dex, "Landroid/text/TextUtils;", "join", &[0, 1], &[delim, list_id]).unwrap();
        assert_eq!(vm.get_string_payload(joined_id).as_deref(), Some("one, two, three"));

        let arr_id = vm.allocate_array("[Ljava/lang/String;", 2).unwrap();
        vm.set_array_element(arr_id, 0, s1).unwrap();
        vm.set_array_element(arr_id, 1, s3).unwrap();
        let dash = vm.allocate_string("-").unwrap();
        let joined_arr = vm.dispatch_framework_method(&dex, "Landroid/text/TextUtils;", "join", &[0, 1], &[dash, arr_id]).unwrap();
        assert_eq!(vm.get_string_payload(joined_arr).as_deref(), Some("one-three"));

        // 2. Base64 encode, encodeToString, decode across DEFAULT(0), NO_WRAP(2), URL_SAFE(8)
        let raw_bytes: &[u8] = &[0xFB, 0xEF, 0xFF, b'A', b'B'];
        let in_arr = vm.allocate_array("[B", raw_bytes.len()).unwrap();
        for (i, &b) in raw_bytes.iter().enumerate() {
            vm.set_array_element(in_arr, i, b as u32).unwrap();
        }

        // DEFAULT (0) wraps & appends '\n'
        let b64_def = vm.dispatch_framework_method(&dex, "Landroid/util/Base64;", "encodeToString", &[0, 1], &[in_arr, 0]).unwrap();
        assert_eq!(vm.get_string_payload(b64_def).as_deref(), Some("++//QUI=\n"));

        // NO_WRAP (2) omits trailing '\n'
        let b64_nowrap = vm.dispatch_framework_method(&dex, "Landroid/util/Base64;", "encodeToString", &[0, 1], &[in_arr, 2]).unwrap();
        assert_eq!(vm.get_string_payload(b64_nowrap).as_deref(), Some("++//QUI="));

        // URL_SAFE | NO_WRAP (10) uses '-' and '_'
        let b64_url = vm.dispatch_framework_method(&dex, "Landroid/util/Base64;", "encodeToString", &[0, 1], &[in_arr, 10]).unwrap();
        assert_eq!(vm.get_string_payload(b64_url).as_deref(), Some("--__QUI="));

        // encode(byte[], flags) -> byte[] and decode(byte[], flags) -> byte[]
        let enc_bytes_id = vm.dispatch_framework_method(&dex, "Landroid/util/Base64;", "encode", &[0, 1], &[in_arr, 2]).unwrap();
        let dec_from_bytes = vm.dispatch_framework_method(&dex, "Landroid/util/Base64;", "decode", &[0, 1], &[enc_bytes_id, 2]).unwrap();
        let dec_elems = vm.get_object(dec_from_bytes).unwrap().array_elements.as_ref().unwrap();
        let dec_u8: Vec<u8> = dec_elems.iter().map(|&v| v as u8).collect();
        assert_eq!(dec_u8.as_slice(), raw_bytes);

        // decode(String, URL_SAFE) -> byte[]
        let dec_from_url = vm.dispatch_framework_method(&dex, "Landroid/util/Base64;", "decode", &[0, 1], &[b64_url, 8]).unwrap();
        let dec_url_elems = vm.get_object(dec_from_url).unwrap().array_elements.as_ref().unwrap();
        let dec_url_u8: Vec<u8> = dec_url_elems.iter().map(|&v| v as u8).collect();
        assert_eq!(dec_url_u8.as_slice(), raw_bytes);

        // 4-arg slice encodeToString(byte[], offset, len, flags)
        let b64_slice = vm.dispatch_framework_method(&dex, "Landroid/util/Base64;", "encodeToString", &[0, 1, 2, 3], &[in_arr, 3, 2, 2]).unwrap();
        assert_eq!(vm.get_string_payload(b64_slice).as_deref(), Some("QUI="));

        // 3. Log.v / d / i / w / e wired into bounded VM captured_logs
        let tag = vm.allocate_string("AuthMgr").unwrap();
        let msg = vm.allocate_string("token refreshed").unwrap();
        for lvl in ["v", "d", "i", "w", "e"] {
            let written = vm.dispatch_framework_method(&dex, "Landroid/util/Log;", lvl, &[0, 1], &[tag, msg]).unwrap();
            assert!(written > 0);
        }
        assert_eq!(vm.captured_logs.len(), 5);
        assert_eq!(vm.captured_logs[0], "[ANDROID][LOG][V] AuthMgr: token refreshed");
        assert_eq!(vm.captured_logs[4], "[ANDROID][LOG][E] AuthMgr: token refreshed");
    }

    #[test]
    fn test_vm_text_utils_base64_and_log_negative_and_bounds() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // 1. TextUtils.join with null tokens throws NullPointerException
        let delim = vm.allocate_string(",").unwrap();
        assert!(matches!(
            vm.dispatch_framework_method(&dex, "Landroid/text/TextUtils;", "join", &[0, 1], &[delim, 0]),
            Err(DalvikVmError::UnhandledException(_))
        ));

        // 2. Base64.decode on invalid base64 throws IllegalArgumentException
        let bad_b64 = vm.allocate_string("not!valid!base64===").unwrap();
        let err_bad = vm.dispatch_framework_method(&dex, "Landroid/util/Base64;", "decode", &[0, 1], &[bad_b64, 0]);
        match err_bad {
            Err(DalvikVmError::UnhandledException(ex_id)) => {
                assert_eq!(vm.get_object(ex_id).unwrap().class_descriptor, "Ljava/lang/IllegalArgumentException;");
            }
            other => panic!("expected IllegalArgumentException, got {:?}", other),
        }

        // URL_SAFE characters rejected when URL_SAFE flag is not set
        let url_only = vm.allocate_string("--_8QUI=").unwrap();
        assert!(matches!(
            vm.dispatch_framework_method(&dex, "Landroid/util/Base64;", "decode", &[0, 1], &[url_only, 0]),
            Err(DalvikVmError::UnhandledException(_))
        ));

        // Base64 null input throws NPE, out-of-bounds slice throws IndexOutOfBoundsException
        assert!(matches!(
            vm.dispatch_framework_method(&dex, "Landroid/util/Base64;", "decode", &[0, 1], &[0, 0]),
            Err(DalvikVmError::UnhandledException(_))
        ));
        let small_arr = vm.allocate_array("[B", 2).unwrap();
        assert!(matches!(
            vm.dispatch_framework_method(&dex, "Landroid/util/Base64;", "encodeToString", &[0, 1, 2, 3], &[small_arr, 1, 5, 2]),
            Err(DalvikVmError::UnhandledException(_))
        ));

        // Base64 bounded input limit (> 256 KiB) rejected with IllegalArgumentException
        let huge_str = vm.allocate_string(&"A".repeat(256 * 1024 + 4)).unwrap();
        match vm.dispatch_framework_method(&dex, "Landroid/util/Base64;", "decode", &[0, 1], &[huge_str, 0]) {
            Err(DalvikVmError::UnhandledException(ex_id)) => {
                assert_eq!(vm.get_object(ex_id).unwrap().class_descriptor, "Ljava/lang/IllegalArgumentException;");
            }
            other => panic!("expected IllegalArgumentException for oversized input, got {:?}", other),
        }

        // 3. Log bounds: max 64 entries and max 512 bytes per line; < 2 args fails closed
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/util/Log;", "d", &[0], &[delim]),
            Err(DalvikVmError::InvalidBytecode)
        );
        let long_msg = vm.allocate_string(&"x".repeat(1024)).unwrap();
        for _ in 0..80 {
            vm.dispatch_framework_method(&dex, "Landroid/util/Log;", "i", &[0, 1], &[delim, long_msg]).unwrap();
        }
        assert_eq!(vm.captured_logs.len(), 64);
        assert!(vm.captured_logs.iter().all(|l| l.len() <= 512));
    }

    #[test]
    fn test_vm_color_and_toast_positive() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // 1. Color.parseColor: #RRGGBB, #AARRGGBB, and named colors
        let s_rgb = vm.allocate_string("#1A2B3C").unwrap();
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/graphics/Color;", "parseColor", &[0], &[s_rgb]).unwrap(),
            0xFF1A_2B3C
        );
        let s_argb = vm.allocate_string("#801A2B3C").unwrap();
        let parsed_argb = vm.dispatch_framework_method(&dex, "Landroid/graphics/Color;", "parseColor", &[0], &[s_argb]).unwrap();
        assert_eq!(parsed_argb, 0x801A_2B3C);

        let s_red = vm.allocate_string("RED").unwrap();
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/graphics/Color;", "parseColor", &[0], &[s_red]).unwrap(),
            0xFFFF_0000
        );
        let s_trans = vm.allocate_string("transparent").unwrap();
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/graphics/Color;", "parseColor", &[0], &[s_trans]).unwrap(),
            0x0000_0000
        );

        // Color.argb / rgb / alpha / red / green / blue
        let c_argb = vm.dispatch_framework_method(&dex, "Landroid/graphics/Color;", "argb", &[0, 1, 2, 3], &[0x80, 0x1A, 0x2B, 0x3C]).unwrap();
        assert_eq!(c_argb, 0x801A_2B3C);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/graphics/Color;", "rgb", &[0, 1, 2], &[0x1A, 0x2B, 0x3C]).unwrap(), 0xFF1A_2B3C);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/graphics/Color;", "alpha", &[0], &[c_argb]).unwrap(), 0x80);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/graphics/Color;", "red", &[0], &[c_argb]).unwrap(), 0x1A);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/graphics/Color;", "green", &[0], &[c_argb]).unwrap(), 0x2B);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/graphics/Color;", "blue", &[0], &[c_argb]).unwrap(), 0x3C);

        // 2. Toast.makeText, setText, show, cancel
        let ctx_id = vm.allocate_object("Landroid/app/Activity;").unwrap();
        let msg1 = vm.allocate_string("Saved!").unwrap();
        let toast_id = vm.dispatch_framework_method(&dex, "Landroid/widget/Toast;", "makeText", &[0, 1, 2], &[ctx_id, msg1, 1]).unwrap();
        assert_ne!(toast_id, 0);
        assert!(vm.shown_toasts.is_empty());

        let msg2 = vm.allocate_string("Profile updated").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/Toast;", "setText", &[0, 1], &[toast_id, msg2]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/Toast;", "show", &[0], &[toast_id]).unwrap();
        assert_eq!(vm.shown_toasts.len(), 1);
        assert_eq!(vm.shown_toasts[0].toast_id, toast_id);
        assert_eq!(vm.shown_toasts[0].text, "Profile updated");
        assert_eq!(vm.shown_toasts[0].duration, 1);

        vm.dispatch_framework_method(&dex, "Landroid/widget/Toast;", "cancel", &[0], &[toast_id]).unwrap();
        assert!(vm.shown_toasts.is_empty());
    }

    #[test]
    fn test_vm_color_and_toast_negative_and_bounds() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // 1. Color.parseColor throws IllegalArgumentException on null, empty, bad length, or bad hex
        for bad in [None, Some(""), Some("#12345"), Some("#GGGGGG"), Some("not_a_color")] {
            let arg = match bad {
                Some(s) => vm.allocate_string(s).unwrap(),
                None => 0,
            };
            match vm.dispatch_framework_method(&dex, "Landroid/graphics/Color;", "parseColor", &[0], &[arg]) {
                Err(DalvikVmError::UnhandledException(ex_id)) => {
                    assert_eq!(vm.get_object(ex_id).unwrap().class_descriptor, "Ljava/lang/IllegalArgumentException;");
                }
                other => panic!("expected IllegalArgumentException for {:?}, got {:?}", bad, other),
            }
        }

        // 2. Toast null Context / null receiver fails closed
        let msg = vm.allocate_string("hi").unwrap();
        assert!(matches!(
            vm.dispatch_framework_method(&dex, "Landroid/widget/Toast;", "makeText", &[0, 1, 2], &[0, msg, 0]),
            Err(DalvikVmError::UnhandledException(_))
        ));
        assert!(matches!(
            vm.dispatch_framework_method(&dex, "Landroid/widget/Toast;", "show", &[0], &[0]),
            Err(DalvikVmError::UnhandledException(_))
        ));
        assert!(matches!(
            vm.dispatch_framework_method(&dex, "Landroid/widget/Toast;", "cancel", &[0], &[0]),
            Err(DalvikVmError::UnhandledException(_))
        ));

        // 3. Toast bounds: max 64 shown_toasts and max 512 bytes per toast text
        let ctx_id = vm.allocate_object("Landroid/app/Activity;").unwrap();
        let long_msg = vm.allocate_string(&"t".repeat(1024)).unwrap();
        for _ in 0..80 {
            let tid = vm.dispatch_framework_method(&dex, "Landroid/widget/Toast;", "makeText", &[0, 1, 2], &[ctx_id, long_msg, 0]).unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/widget/Toast;", "show", &[0], &[tid]).unwrap();
        }
        assert_eq!(vm.shown_toasts.len(), 64);
        assert!(vm.shown_toasts.iter().all(|t| t.text.len() <= 512));
    }

    #[test]
    fn test_vm_stateful_string_and_stringbuilder_utf16() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // 1. String UTF-16 code units length: "InterOS 🚀" has 8 ASCII + 2 surrogate code units = 10
        let s_id = vm.allocate_string("InterOS 🚀").unwrap();
        let len = vm.dispatch_framework_method(&dex, "Ljava/lang/String;", "length", &[0], &[s_id]).unwrap();
        assert_eq!(len, 10);

        // charAt(0) == 'I' (0x49 = 73)
        let ch0 = vm.dispatch_framework_method(&dex, "Ljava/lang/String;", "charAt", &[0, 1], &[s_id, 0]).unwrap();
        assert_eq!(ch0, 73);

        // charAt(15) throws IndexOutOfBoundsException
        let oob = vm.dispatch_framework_method(&dex, "Ljava/lang/String;", "charAt", &[0, 1], &[s_id, 15]);
        match oob {
            Err(DalvikVmError::UnhandledException(ex_id)) => {
                assert_eq!(vm.get_object(ex_id).unwrap().class_descriptor, "Ljava/lang/IndexOutOfBoundsException;");
            }
            _ => panic!("Expected IndexOutOfBoundsException"),
        }

        // substring(0, 7) == "InterOS"
        let sub_id = vm.dispatch_framework_method(&dex, "Ljava/lang/String;", "substring", &[0, 1, 2], &[s_id, 0, 7]).unwrap();
        assert_eq!(vm.get_string_payload(sub_id).as_deref(), Some("InterOS"));

        // concat
        let world_id = vm.allocate_string(" World").unwrap();
        let cat_id = vm.dispatch_framework_method(&dex, "Ljava/lang/String;", "concat", &[0, 1], &[sub_id, world_id]).unwrap();
        assert_eq!(vm.get_string_payload(cat_id).as_deref(), Some("InterOS World"));

        // equals
        let eq_same = vm.dispatch_framework_method(&dex, "Ljava/lang/String;", "equals", &[0, 1], &[sub_id, sub_id]).unwrap();
        assert_eq!(eq_same, 1);
        let eq_diff = vm.dispatch_framework_method(&dex, "Ljava/lang/String;", "equals", &[0, 1], &[sub_id, world_id]).unwrap();
        assert_eq!(eq_diff, 0);

        // 2. StringBuilder mutating append & chaining
        let sb_id = vm.allocate_object("Ljava/lang/StringBuilder;").unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/lang/StringBuilder;", "<init>", &[0], &[sb_id]), Ok(0));

        let part1 = vm.allocate_string("Pure ").unwrap();
        let chain1 = vm.dispatch_framework_method(&dex, "Ljava/lang/StringBuilder;", "append", &[0, 1], &[sb_id, part1]).unwrap();
        assert_eq!(chain1, sb_id);

        let part2 = vm.allocate_string("Rust").unwrap();
        let chain2 = vm.dispatch_framework_method(&dex, "Ljava/lang/StringBuilder;", "append", &[0, 1], &[sb_id, part2]).unwrap();
        assert_eq!(chain2, sb_id);

        let res_str_id = vm.dispatch_framework_method(&dex, "Ljava/lang/StringBuilder;", "toString", &[0], &[sb_id]).unwrap();
        assert_eq!(vm.get_string_payload(res_str_id).as_deref(), Some("Pure Rust"));
    }

    #[test]
    fn test_vm_stateful_reflection_and_exceptions() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // 1. Class.forName on known DEX class Lorg/interos/Test;
        let c_test = vm.allocate_string("org.interos.Test").unwrap();
        let cls_id = vm.dispatch_framework_method(&dex, "Ljava/lang/Class;", "forName", &[0], &[c_test]).unwrap();
        assert!(cls_id > 0);

        // Class.getName and getSimpleName
        let name_id = vm.dispatch_framework_method(&dex, "Ljava/lang/Class;", "getName", &[0], &[cls_id]).unwrap();
        assert_eq!(vm.get_string_payload(name_id).as_deref(), Some("org.interos.Test"));
        let simple_id = vm.dispatch_framework_method(&dex, "Ljava/lang/Class;", "getSimpleName", &[0], &[cls_id]).unwrap();
        assert_eq!(vm.get_string_payload(simple_id).as_deref(), Some("Test"));

        // 2. Class.forName on non-existent class throws ClassNotFoundException
        let c_fake = vm.allocate_string("com.unknown.NonExistent").unwrap();
        let err = vm.dispatch_framework_method(&dex, "Ljava/lang/Class;", "forName", &[0], &[c_fake]);
        match err {
            Err(DalvikVmError::UnhandledException(ex_id)) => {
                assert_eq!(vm.get_object(ex_id).unwrap().class_descriptor, "Ljava/lang/ClassNotFoundException;");
            }
            _ => panic!("Expected ClassNotFoundException"),
        }

        // 3. Exception hierarchy matching: IndexOutOfBoundsException is caught by RuntimeException catch block
        assert!(is_exception_compatible(&dex, "Ljava/lang/IndexOutOfBoundsException;", 1)); // 1 is Object
        assert!(is_exception_compatible(&dex, "Ljava/lang/NullPointerException;", 1));
    }

    #[test]
    fn test_vm_virtual_dispatch_subclass_override() {
        let dex_bytes = create_test_dex("Lorg/interos/Base;", "compute", "test");
        let mut dex = DexPackage::parse(&dex_bytes).unwrap();

        // Add a subclass method override to DEX package:
        // Lorg/interos/Derived;->compute() overriding Base->compute()
        let mut derived_method = dex.methods[0].clone();
        derived_method.class_name = String::from("Lorg/interos/Derived;");
        derived_method.method_index = 100;
        dex.methods.push(derived_method);

        let mut vm = DalvikVmState::new();

        // Allocate a Derived instance
        let derived_obj_id = vm.allocate_object("Lorg/interos/Derived;").unwrap();
        vm.registers[0] = derived_obj_id;

        // Bytecode invoking virtual method 0 (Base->compute) with Derived receiver in v0
        // Format 35c: OP_INVOKE_VIRTUAL, count=1 in high nibble (0x10), method_index=0 (0x00, 0x00), reg 0 (0x00, 0x00)
        let insns = [
            OP_INVOKE_VIRTUAL, 0x10, 0x00, 0x00, 0x00, 0x00,
            OP_RETURN, 0x00,
        ];

        // Should resolve to Derived->compute (and successfully execute) rather than failing
        let res = vm.interpret_insns(&dex, 4, &insns);
        assert!(res.is_ok(), "Virtual dispatch must execute Derived override");
    }

    #[test]
    fn test_dalvik_long_and_double_arithmetic() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "compute", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // 1. Long addition: v0:v1 (1_000_000_000_000L) + v2:v3 (2_000_000_000_000L) -> v4:v5
        vm.set_wide_reg(0, 1_000_000_000_000u64).unwrap();
        vm.set_wide_reg(2, 2_000_000_000_000u64).unwrap();
        let insns = [
            OP_ADD_LONG, 0x04, 0x00, 0x02,
            OP_RETURN_WIDE, 0x04,
        ];
        let res = vm.interpret_insns(&dex, 6, &insns).unwrap();
        let wide_res = vm.get_wide_reg(4);
        assert_eq!(wide_res, 3_000_000_000_000u64);
        assert_eq!(res, (3_000_000_000_000u64 & 0xFFFFFFFF) as u32);

        // 2. Long 2addr subtraction: v0:v1 -= v2:v3
        let insns_sub = [
            OP_SUB_LONG_2ADDR, 0x20, // v_a = 0, v_b = 2
            OP_RETURN_VOID,
        ];
        vm.interpret_insns(&dex, 4, &insns_sub).unwrap();
        assert_eq!(vm.get_wide_reg(0) as i64, -1_000_000_000_000i64);

        // 3. Double multiplication: v0:v1 (2.5) * v2:v3 (4.0) -> v4:v5 (10.0)
        vm.set_wide_reg(0, 2.5f64.to_bits()).unwrap();
        vm.set_wide_reg(2, 4.0f64.to_bits()).unwrap();
        let insns_mul = [
            OP_MUL_DOUBLE, 0x04, 0x00, 0x02,
            OP_RETURN_VOID,
        ];
        vm.interpret_insns(&dex, 6, &insns_mul).unwrap();
        assert_eq!(f64::from_bits(vm.get_wide_reg(4)), 10.0f64);

        // 4. Double comparisons (cmpl-double and cmpg-double)
        vm.set_wide_reg(0, 1.5f64.to_bits()).unwrap();
        vm.set_wide_reg(2, 3.5f64.to_bits()).unwrap();
        let insns_cmp = [
            OP_CMPL_DOUBLE, 0x04, 0x00, 0x02,
            OP_RETURN, 0x04,
        ];
        let cmp_val = vm.interpret_insns(&dex, 6, &insns_cmp).unwrap() as i32;
        assert_eq!(cmp_val, -1);

        // 5. Long comparison (cmp-long)
        vm.set_wide_reg(0, 500u64).unwrap();
        vm.set_wide_reg(2, 500u64).unwrap();
        let insns_cmpl = [
            OP_CMP_LONG, 0x04, 0x00, 0x02,
            OP_RETURN, 0x04,
        ];
        let cmp_long_val = vm.interpret_insns(&dex, 6, &insns_cmpl).unwrap() as i32;
        assert_eq!(cmp_long_val, 0);
    }

    #[test]
    fn test_dalvik_full_conversions_and_casts() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "compute", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // 1. int-to-long: v0 (12345) -> v2:v3
        vm.registers[0] = 12345;
        let insns = [
            OP_INT_TO_LONG, 0x02, // v_dest=2, v_src=0
            OP_RETURN_VOID,
        ];
        vm.interpret_insns(&dex, 4, &insns).unwrap();
        assert_eq!(vm.get_wide_reg(2), 12345u64);

        // 2. long-to-int: v2:v3 (12345) -> v4
        let insns2 = [
            OP_LONG_TO_INT, 0x24, // v_dest=4, v_src=2
            OP_RETURN, 0x04,
        ];
        let int_val = vm.interpret_insns(&dex, 5, &insns2).unwrap();
        assert_eq!(int_val, 12345);

        // 3. int-to-double: v0 (42) -> v2:v3 (42.0)
        vm.registers[0] = 42;
        let insns3 = [
            OP_INT_TO_DOUBLE, 0x02,
            OP_RETURN_VOID,
        ];
        vm.interpret_insns(&dex, 4, &insns3).unwrap();
        assert_eq!(f64::from_bits(vm.get_wide_reg(2)), 42.0f64);

        // 4. check-cast valid: HashMap to Map
        let map_id = vm.allocate_object("Ljava/util/HashMap;").unwrap();
        vm.registers[0] = map_id;
        let insns_cast = [
            OP_CHECK_CAST, 0x00, 0x01, 0x00, // v0 against type 1 (Ljava/lang/Object;)
            OP_RETURN, 0x00,
        ];
        assert_eq!(vm.interpret_insns(&dex, 2, &insns_cast).unwrap(), map_id);

        // 5. instance-of: v0 is instance of Object -> v1 = 1
        let insns_inst = [
            OP_INSTANCE_OF, 0x01, 0x01, 0x00, // v_dest=1, v_src=0, type 1 (Object)
            OP_RETURN, 0x01,
        ];
        assert_eq!(vm.interpret_insns(&dex, 2, &insns_inst).unwrap(), 1);
    }

    #[test]
    fn test_dalvik_typed_arrays_and_filled_new_array() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "compute", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // 1. filled-new-array with 3 elements: v0=10, v1=20, v2=30
        vm.registers[0] = 10;
        vm.registers[1] = 20;
        vm.registers[2] = 30;
        let insns = [
            OP_FILLED_NEW_ARRAY, 0x30, 0x00, 0x00, 0x10, 0x02,
            OP_MOVE_RESULT, 0x03,
            OP_RETURN, 0x03,
        ];
        let arr_id = vm.interpret_insns(&dex, 4, &insns).unwrap();
        assert!(arr_id > 0);
        let obj = vm.get_object(arr_id).unwrap();
        let elems = obj.array_elements.as_ref().unwrap();
        assert_eq!(elems.len(), 3);
        assert_eq!(elems[0], 10);
        assert_eq!(elems[1], 20);
        assert_eq!(elems[2], 30);

        // 2. Wide array aput-wide and aget-wide
        let wide_arr = vm.allocate_array("[J", 4).unwrap();
        vm.registers[0] = wide_arr;
        vm.registers[1] = 2; // index 2
        vm.set_wide_reg(2, 0x0123_4567_89AB_CDEFu64).unwrap(); // val in v2:v3
        let insns_wide = [
            OP_APUT_WIDE, 0x02, 0x00, 0x01, // aput-wide v2 into arr v0 at idx v1
            OP_AGET_WIDE, 0x04, 0x00, 0x01, // aget-wide v4 from arr v0 at idx v1
            OP_RETURN_VOID,
        ];
        vm.interpret_insns(&dex, 6, &insns_wide).unwrap();
        assert_eq!(vm.get_wide_reg(4), 0x0123_4567_89AB_CDEFu64);
    }

    #[test]
    fn test_vm_framework_dispatch_math_and_system() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "compute", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // 1. Math.abs(-999) -> 999
        let res = vm.dispatch_framework_method(&dex, "Ljava/lang/Math;", "abs", &[0], &[(-999i32) as u32]).unwrap();
        assert_eq!(res, 999);

        // 2. Math.max(15, 88) -> 88
        let res = vm.dispatch_framework_method(&dex, "Ljava/lang/Math;", "max", &[0, 1], &[15, 88]).unwrap();
        assert_eq!(res, 88);

        // 3. System.currentTimeMillis() -> timestamp > 0
        let res = vm.dispatch_framework_method(&dex, "Ljava/lang/System;", "currentTimeMillis", &[], &[]).unwrap();
        assert!(res > 0);

        // 4. System.arraycopy
        let src = vm.allocate_array("[I", 5).unwrap();
        let dst = vm.allocate_array("[I", 5).unwrap();
        {
            let s_obj = vm.get_object_mut(src).unwrap();
            s_obj.array_elements.as_mut().unwrap().copy_from_slice(&[10, 20, 30, 40, 50]);
        }
        vm.dispatch_framework_method(&dex, "Ljava/lang/System;", "arraycopy", &[0, 1, 2, 3, 4], &[src, 1, dst, 2, 3]).unwrap();
        let d_obj = vm.get_object(dst).unwrap();
        let d_elems = d_obj.array_elements.as_ref().unwrap();
        assert_eq!(d_elems, &[0, 0, 20, 30, 40]);
    }

    #[test]
    fn test_vm_framework_dispatch_collections_and_parcel() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "compute", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // 1. HashMap operations: new, put, get, containsKey, size, remove
        let map_id = vm.allocate_object("Ljava/util/HashMap;").unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/util/HashMap;", "<init>", &[0], &[map_id]).unwrap();
        let k1 = vm.allocate_string("itemKey").unwrap();
        let v1 = vm.allocate_string("itemValue").unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/util/HashMap;", "put", &[0, 1, 2], &[map_id, k1, v1]).unwrap();

        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/HashMap;", "size", &[0], &[map_id]).unwrap(), 1);
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/HashMap;", "containsKey", &[0, 1], &[map_id, k1]).unwrap(), 1);
        let retrieved = vm.dispatch_framework_method(&dex, "Ljava/util/HashMap;", "get", &[0, 1], &[map_id, k1]).unwrap();
        assert_eq!(retrieved, v1);
        assert_eq!(vm.get_string_payload(retrieved).as_deref(), Some("itemValue"));

        // 2. SharedPreferences & Editor
        let sp_id = vm.allocate_object("Landroid/content/SharedPreferences;").unwrap();
        let ed_id = vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences;", "edit", &[0], &[sp_id]).unwrap();
        let pref_key = vm.allocate_string("theme").unwrap();
        let pref_val = vm.allocate_string("dark").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences$Editor;", "putString", &[0, 1, 2], &[ed_id, pref_key, pref_val]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences$Editor;", "apply", &[0], &[ed_id]).unwrap();

        let got_val = vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences;", "getString", &[0, 1, 2], &[sp_id, pref_key, 0]).unwrap();
        assert_eq!(vm.get_string_payload(got_val).as_deref(), Some("dark"));

        // 3. Parcel serialization and deserialization roundtrip
        let p_id = vm.dispatch_framework_method(&dex, "Landroid/os/Parcel;", "obtain", &[], &[]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Parcel;", "writeInt", &[0, 1], &[p_id, 98765]).unwrap();
        let p_str = vm.allocate_string("ParcelTestString").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Parcel;", "writeString", &[0, 1], &[p_id, p_str]).unwrap();

        // Rewind parcel position to 0
        vm.dispatch_framework_method(&dex, "Landroid/os/Parcel;", "setDataPosition", &[0, 1], &[p_id, 0]).unwrap();
        let read_i = vm.dispatch_framework_method(&dex, "Landroid/os/Parcel;", "readInt", &[0], &[p_id]).unwrap();
        assert_eq!(read_i, 98765);
        let read_s = vm.dispatch_framework_method(&dex, "Landroid/os/Parcel;", "readString", &[0], &[p_id]).unwrap();
        assert_eq!(vm.get_string_payload(read_s).as_deref(), Some("ParcelTestString"));
    }

    #[test]
    fn test_dalvik_monitor_synchronization_reentrancy_and_mismatched_unlock() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "test", "()V");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        let obj_id = vm.allocate_object("Ljava/lang/Object;").unwrap();
        vm.registers[0] = obj_id;

        // Bytecode: monitor-enter v0, monitor-enter v0, monitor-exit v0, monitor-exit v0, return-void
        let insns = [
            OP_MONITOR_ENTER, 0x00,
            OP_MONITOR_ENTER, 0x00,
            OP_MONITOR_EXIT, 0x00,
            OP_MONITOR_EXIT, 0x00,
            OP_RETURN_VOID, 0x00,
        ];

        let res = vm.interpret_insns(&dex, 2, &insns);
        assert!(res.is_ok(), "Reentrant monitor enter/exit must succeed");
        assert!(vm.monitors.is_empty(), "All monitors must be cleared after matching exits");

        // Test mismatched unlock throws IllegalMonitorStateException
        let bad_insns = [
            OP_MONITOR_EXIT, 0x00,
            OP_RETURN_VOID, 0x00,
        ];
        let err = vm.interpret_insns(&dex, 2, &bad_insns).unwrap_err();
        match err {
            DalvikVmError::UnhandledException(ex_id) => {
                let obj = vm.get_object(ex_id).unwrap();
                assert_eq!(obj.class_descriptor, "Ljava/lang/IllegalMonitorStateException;");
            }
            other => panic!("Expected IllegalMonitorStateException, got {:?}", other),
        }

        // Test null monitor enter throws NullPointerException
        vm.registers[0] = 0;
        let null_insns = [
            OP_MONITOR_ENTER, 0x00,
            OP_RETURN_VOID, 0x00,
        ];
        let err2 = vm.interpret_insns(&dex, 2, &null_insns).unwrap_err();
        match err2 {
            DalvikVmError::UnhandledException(ex_id) => {
                let obj = vm.get_object(ex_id).unwrap();
                assert_eq!(obj.class_descriptor, "Ljava/lang/NullPointerException;");
            }
            other => panic!("Expected NullPointerException, got {:?}", other),
        }
    }

    #[test]
    fn test_dalvik_runtime_type_checking_checkcast_and_instanceof_hierarchy() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "test", "()V");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let vm = DalvikVmState::new();

        // Exact match
        assert!(vm.is_type_compatible(&dex, "Ljava/lang/String;", "Ljava/lang/String;"));
        // Superclass Object
        assert!(vm.is_type_compatible(&dex, "Ljava/lang/String;", "Ljava/lang/Object;"));
        // Interfaces for String
        assert!(vm.is_type_compatible(&dex, "Ljava/lang/String;", "Ljava/lang/CharSequence;"));
        assert!(vm.is_type_compatible(&dex, "Ljava/lang/String;", "Ljava/io/Serializable;"));
        assert!(vm.is_type_compatible(&dex, "Ljava/lang/String;", "Ljava/lang/Comparable;"));

        // Interfaces and superclass for ArrayList
        assert!(vm.is_type_compatible(&dex, "Ljava/util/ArrayList;", "Ljava/util/List;"));
        assert!(vm.is_type_compatible(&dex, "Ljava/util/ArrayList;", "Ljava/util/Collection;"));
        assert!(vm.is_type_compatible(&dex, "Ljava/util/ArrayList;", "Ljava/lang/Iterable;"));
        assert!(vm.is_type_compatible(&dex, "Ljava/util/ArrayList;", "Ljava/lang/Object;"));

        // Incompatible types fail closed
        assert!(!vm.is_type_compatible(&dex, "Ljava/lang/String;", "Ljava/util/List;"));
        assert!(!vm.is_type_compatible(&dex, "Ljava/util/HashMap;", "Ljava/util/List;"));
        assert!(!vm.is_type_compatible(&dex, "Landroid/content/Context;", "Ljava/util/Map;"));
    }

    #[test]
    fn test_dalvik_array_store_exception_and_wide_register_bounds() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "test", "()V");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // Create String array: [Ljava/lang/String;
        let arr_id = vm.allocate_array("[Ljava/lang/String;", 2).unwrap();
        let str_id = vm.allocate_string("valid_str").unwrap();
        let int_id = vm.allocate_object("Ljava/lang/Integer;").unwrap();

        vm.registers[0] = str_id;
        vm.registers[1] = arr_id;
        vm.registers[2] = 0; // index 0

        // aput-object v0, v1, v2
        let valid_aput = [
            OP_APUT_OBJECT, 0x00, 0x01, 0x02,
            OP_RETURN_VOID, 0x00,
        ];
        assert!(vm.interpret_insns(&dex, 4, &valid_aput).is_ok());

        // Now attempt storing Integer into String array: aput-object v0 (with Integer), v1, v2
        vm.registers[0] = int_id;
        let err = vm.interpret_insns(&dex, 4, &valid_aput).unwrap_err();
        match err {
            DalvikVmError::UnhandledException(ex_id) => {
                let obj = vm.get_object(ex_id).unwrap();
                assert_eq!(obj.class_descriptor, "Ljava/lang/ArrayStoreException;");
            }
            other => panic!("Expected ArrayStoreException, got {:?}", other),
        }
    }

    #[test]
    fn test_dalvik_multi_level_virtual_dispatch() {
        let dex_bytes = create_test_dex("Landroid/view/View;", "getId", "()I");
        let mut dex = DexPackage::parse(&dex_bytes).unwrap();

        // Grandparent defines getId() -> returns 42
        dex.methods.push(DexMethod {
            method_index: dex.methods.len(),
            class_name: String::from("Landroid/view/View;"),
            method_name: String::from("getId"),
            proto_shorty: String::from("I"),
            is_direct: false,
            code_offset: 0,
            registers_size: 1,
            ins_size: 0,
            outs_size: 0,
            instruction_count: 2,
        });

        let vm = DalvikVmState::new();
        // Landroid/widget/Button; -> TextView -> View (defined in framework hierarchy)
        let resolved = vm.resolve_virtual_method(&dex, "Landroid/widget/Button;", "getId", "I");
        assert!(resolved.is_some(), "Multi-level virtual dispatch must find View::getId from Button receiver");
        assert_eq!(resolved.unwrap().class_name, "Landroid/view/View;");
    }

    #[test]
    fn test_dalvik_monitor_reentrant_and_contention() {
        let dex_bytes = create_test_dex("Lcom/example/SyncTest;", "run", "()V");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        let obj_id = vm.allocate_string("monitor_target").unwrap();
        vm.registers[0] = obj_id;

        // Thread 1 acquires monitor
        vm.set_current_thread(1);
        let insns_enter = [OP_MONITOR_ENTER, 0x00, OP_RETURN_VOID, 0x00];
        assert!(vm.interpret_insns(&dex, 2, &insns_enter).is_ok());

        let mon = vm.monitors.get(&obj_id).unwrap();
        assert_eq!(mon.owner_thread, 1);
        assert_eq!(mon.recursion_count, 1);

        // Reentrant enter: count becomes 2
        assert!(vm.interpret_insns(&dex, 2, &insns_enter).is_ok());
        let mon = vm.monitors.get(&obj_id).unwrap();
        assert_eq!(mon.recursion_count, 2);

        // Reentrant exit: count becomes 1, still owned by Thread 1
        let insns_exit = [OP_MONITOR_EXIT, 0x00, OP_RETURN_VOID, 0x00];
        assert!(vm.interpret_insns(&dex, 2, &insns_exit).is_ok());
        let mon = vm.monitors.get(&obj_id).unwrap();
        assert_eq!(mon.owner_thread, 1);
        assert_eq!(mon.recursion_count, 1);

        // Thread 2 attempts to acquire: contention -> MonitorBlocked(obj_id)
        vm.spawn_thread(2, "Worker-1");
        vm.set_current_thread(2);
        vm.registers[0] = obj_id;
        let err = vm.interpret_insns(&dex, 2, &insns_enter).unwrap_err();
        assert_eq!(err, DalvikVmError::MonitorBlocked(obj_id));

        // Thread 2 status must be BlockedOnMonitor(obj_id)
        let t2 = vm.threads.get(&2).unwrap();
        assert_eq!(t2.status, JavaThreadStatus::BlockedOnMonitor(obj_id));

        // Thread 1 exits: ownership transfers to Thread 2!
        vm.set_current_thread(1);
        assert!(vm.interpret_insns(&dex, 2, &insns_exit).is_ok());

        let mon = vm.monitors.get(&obj_id).unwrap();
        assert_eq!(mon.owner_thread, 2);
        assert_eq!(mon.recursion_count, 1);

        let t2 = vm.threads.get(&2).unwrap();
        assert_eq!(t2.status, JavaThreadStatus::Runnable);
    }

    #[test]
    fn test_dalvik_object_wait_and_notify() {
        let mut vm = DalvikVmState::new();
        let obj_id = vm.allocate_string("cond_var").unwrap();

        vm.spawn_thread(10, "Producer");
        vm.spawn_thread(20, "Consumer");

        // Consumer enters monitor
        vm.set_current_thread(20);
        vm.registers[0] = obj_id;
        let dex_bytes = create_test_dex("Lcom/example/CondTest;", "run", "()V");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let insns_enter = [OP_MONITOR_ENTER, 0x00, OP_RETURN_VOID, 0x00];
        assert!(vm.interpret_insns(&dex, 2, &insns_enter).is_ok());

        // Consumer calls monitor_wait: releases lock and joins cond_waiters
        assert!(vm.monitor_wait(obj_id, 0).is_ok());
        let consumer = vm.threads.get(&20).unwrap();
        assert_eq!(consumer.status, JavaThreadStatus::WaitingOnCondition(obj_id));

        let mon = vm.monitors.get(&obj_id).unwrap();
        assert_eq!(mon.owner_thread, 0); // Lock is free
        assert_eq!(mon.cond_waiters, alloc::vec![20]);

        // Producer enters monitor
        vm.set_current_thread(10);
        vm.registers[0] = obj_id;
        assert!(vm.interpret_insns(&dex, 2, &insns_enter).is_ok());

        // Producer notifies: Consumer moves from cond_waiters to wait_queue
        assert_eq!(vm.monitor_notify(obj_id, false), Ok(0));
        let mon = vm.monitors.get(&obj_id).unwrap();
        assert!(mon.cond_waiters.is_empty());
        assert_eq!(mon.wait_queue, alloc::vec![20]);

        // Producer exits: Consumer acquires lock and becomes Runnable
        let insns_exit = [OP_MONITOR_EXIT, 0x00, OP_RETURN_VOID, 0x00];
        assert!(vm.interpret_insns(&dex, 2, &insns_exit).is_ok());

        let mon = vm.monitors.get(&obj_id).unwrap();
        assert_eq!(mon.owner_thread, 20);
        let consumer = vm.threads.get(&20).unwrap();
        assert_eq!(consumer.status, JavaThreadStatus::Runnable);
    }

    #[test]
    fn test_dalvik_thread_exit_cleanup_releases_monitors() {
        let mut vm = DalvikVmState::new();
        let obj_id = vm.allocate_string("shared_resource").unwrap();

        vm.spawn_thread(100, "Worker");
        vm.spawn_thread(200, "Waiter");

        vm.set_current_thread(100);
        vm.registers[0] = obj_id;
        let dex_bytes = create_test_dex("Lcom/example/ExitTest;", "run", "()V");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let insns_enter = [OP_MONITOR_ENTER, 0x00, OP_RETURN_VOID, 0x00];
        assert!(vm.interpret_insns(&dex, 2, &insns_enter).is_ok());

        // Waiter attempts acquisition and gets blocked
        vm.set_current_thread(200);
        vm.registers[0] = obj_id;
        assert_eq!(vm.interpret_insns(&dex, 2, &insns_enter), Err(DalvikVmError::MonitorBlocked(obj_id)));

        // Worker terminates unexpectedly
        vm.thread_exit(100);

        // Lock must have transferred to Waiter
        let mon = vm.monitors.get(&obj_id).unwrap();
        assert_eq!(mon.owner_thread, 200);
        let waiter = vm.threads.get(&200).unwrap();
        assert_eq!(waiter.status, JavaThreadStatus::Runnable);
    }

    #[test]
    fn test_cooperative_scheduler_slices_and_round_robin() {
        let mut vm = DalvikVmState::new();
        // Initial thread is main (tid 1)
        assert_eq!(vm.current_thread_id, 1);
        assert_eq!(vm.run_queue.len(), 1);

        // Spawn two additional worker threads
        vm.spawn_thread(2, "Worker-1");
        vm.spawn_thread(3, "Worker-2");
        assert_eq!(vm.run_queue.len(), 3);

        // Step 3 quanta: threads 1, 2, 3 take turns in round-robin order
        let steps = vm.step_scheduler_slice(3, 100);
        assert_eq!(steps, 3);
        assert_eq!(vm.current_thread_id, 3);
        assert_eq!(vm.now_ticks, 100);

        // All 3 threads remain runnable and re-enqueued
        assert_eq!(vm.run_queue.len(), 3);
    }

    #[test]
    fn test_timed_waiting_and_scheduler_wakeup() {
        let mut vm = DalvikVmState::new();
        vm.spawn_thread(10, "SleepingThread");
        vm.set_current_thread(10);

        // Thread 10 sleeps until tick 500
        vm.threads.get_mut(&10).unwrap().status = JavaThreadStatus::TimedWaiting(0, 500);
        vm.run_queue.retain(|&tid| tid != 10);

        // Tick 200: thread 10 should still be sleeping
        vm.wake_timed_waiters(200);
        assert_eq!(vm.threads.get(&10).unwrap().status, JavaThreadStatus::TimedWaiting(0, 500));
        assert!(!vm.run_queue.contains(&10));

        // Tick 500: thread 10 should wake up and become Runnable in run_queue
        vm.wake_timed_waiters(500);
        assert_eq!(vm.threads.get(&10).unwrap().status, JavaThreadStatus::Runnable);
        assert!(vm.run_queue.contains(&10));
    }

    #[test]
    fn test_thread_framework_dispatch_lifecycle() {
        let mut vm = DalvikVmState::new();
        let dex_bytes = create_test_dex("Lcom/example/ThreadTest;", "run", "()V");
        let dex = DexPackage::parse(&dex_bytes).unwrap();

        // 1. Thread.start creates new thread and enqueues it
        let start_res = vm.dispatch_framework_method(&dex, "java/lang/Thread", "start", &[], &[]);
        assert!(start_res.is_ok());
        let new_tid = start_res.unwrap() as u64;
        assert!(new_tid > 1);
        assert!(vm.threads.contains_key(&new_tid));
        assert!(vm.run_queue.contains(&new_tid));

        // 2. Thread.sleep puts current thread to TimedWaiting
        let sleep_res = vm.dispatch_framework_method(&dex, "java/lang/Thread", "sleep", &[], &[50]);
        assert_eq!(sleep_res, Ok(0));
        assert!(matches!(vm.threads.get(&1).unwrap().status, JavaThreadStatus::TimedWaiting(0, _)));

        // 3. Thread.yield re-enqueues runnable
        vm.threads.get_mut(&1).unwrap().status = JavaThreadStatus::Runnable;
        let yield_res = vm.dispatch_framework_method(&dex, "java/lang/Thread", "yield", &[], &[]);
        assert_eq!(yield_res, Ok(0));
    }

    #[test]
    fn test_dalvik_extended_opcodes() {
        let dex_bytes = create_test_dex("Lorg/interos/ExtendedOps;", "test", "()I");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // 1. OP_CONST (0x14) loads full 32-bit integer: v0 = 0x12345678
        let insns_const = [
            OP_CONST, 0x00, 0x78, 0x56, 0x34, 0x12,
            OP_RETURN, 0x00,
        ];
        let res = vm.interpret_insns(&dex, 2, &insns_const).unwrap();
        assert_eq!(res, 0x1234_5678);

        // 2. OP_GOTO_32 (0x2A): jumps 4 code units (+8 bytes) ahead past an unreachable trap
        let insns_goto32 = [
            OP_CONST_4, 0x10, // v0 = 1 (2 bytes, pc: 0..2)
            OP_GOTO_32, 0x00, 0x04, 0x00, 0x00, 0x00, // jump +4 code units (+8 bytes) from pc=2 to pc=10
            OP_CONST_4, 0x90, // v0 = -7 (skipped, 2 bytes, pc: 8..10)
            OP_RETURN, 0x00,  // pc: 10..12
        ];
        let res = vm.interpret_insns(&dex, 2, &insns_goto32).unwrap();
        assert_eq!(res, 1);

        // 3. OP_RETURN_OBJECT (0x11): returns object ID and shadow string
        let obj_id = vm.allocate_string("test").unwrap();
        vm.registers[0] = obj_id;
        let insns_ret_obj = [
            OP_RETURN_OBJECT, 0x00,
        ];
        let ret_obj = vm.interpret_insns(&dex, 2, &insns_ret_obj).unwrap();
        assert_eq!(ret_obj, obj_id);
        assert_eq!(vm.last_return_string.as_deref(), Some("test"));

        // 4. OP_MOVE_WIDE_FROM16 (0x05) and OP_MOVE_WIDE_16 (0x06)
        let insns_wide_moves = [
            OP_CONST_WIDE_32, 0x02, 0xEF, 0xBE, 0xAD, 0xDE, // v2:v3 = 0xDEADBEEF
            OP_MOVE_WIDE_FROM16, 0x00, 0x02, 0x00,          // v0:v1 = v2:v3
            OP_MOVE_WIDE_16, 0x00, 0x04, 0x00, 0x00, 0x00,  // v4:v5 = v0:v1
            OP_RETURN_WIDE, 0x04,
        ];
        let ret_wide = vm.interpret_insns(&dex, 6, &insns_wide_moves).unwrap();
        assert_eq!(ret_wide, 0xDEAD_BEEF);

        // 5. OP_MOVE_OBJECT_FROM16 (0x08) and OP_MOVE_OBJECT_16 (0x09)
        vm.registers[2] = obj_id;
        let insns_obj_moves = [
            OP_MOVE_OBJECT_FROM16, 0x00, 0x02, 0x00,       // v0 = v2
            OP_MOVE_OBJECT_16, 0x00, 0x04, 0x00, 0x00, 0x00, // v4 = v0
            OP_RETURN_OBJECT, 0x04,
        ];
        let ret_obj2 = vm.interpret_insns(&dex, 6, &insns_obj_moves).unwrap();
        assert_eq!(ret_obj2, obj_id);
        assert_eq!(vm.last_return_string.as_deref(), Some("test"));

        // 6. Wide unary ops: OP_NEG_LONG (0x7D), OP_NOT_LONG (0x7E), OP_NEG_DOUBLE (0x80)
        let insns_neg_long = [
            OP_CONST_WIDE_32, 0x00, 0x2A, 0x00, 0x00, 0x00, // v0:v1 = 42
            OP_NEG_LONG, 0x02,                              // v2:v3 = -42
            OP_RETURN_WIDE, 0x02,
        ];
        vm.interpret_insns(&dex, 4, &insns_neg_long).unwrap();
        assert_eq!(vm.get_wide_reg(2) as i64, -42);

        let insns_not_long = [
            OP_CONST_WIDE_32, 0x00, 0x00, 0x00, 0x00, 0x00, // v0:v1 = 0
            OP_NOT_LONG, 0x02,                              // v2:v3 = !0 = ~0
            OP_RETURN_WIDE, 0x02,
        ];
        vm.interpret_insns(&dex, 4, &insns_not_long).unwrap();
        assert_eq!(vm.get_wide_reg(2), !0u64);
    }

    #[test]
    fn test_heap_quota_and_gc_scaling() {
        let mut vm = DalvikVmState::new();

        // Under the old 256 limit, allocating 500 objects would fail.
        // With the 16MB quota, allocating 500 objects succeeds cleanly!
        let mut live_ids = Vec::new();
        for _ in 0..500 {
            let id = vm.allocate_object("Ljava/lang/String;").unwrap();
            live_ids.push(id);
        }
        assert_eq!(vm.objects.len(), 500);
        assert!(vm.heap_used_bytes > 0 && vm.heap_used_bytes < vm.heap_max_bytes);

        // Keep 10 roots in static fields, rest become garbage
        for i in 0..10 {
            vm.set_static_field(i as u16, live_ids[i]).unwrap();
        }
        // Force GC
        let (reclaimed, pause) = vm.gc_mark_and_sweep();
        assert_eq!(reclaimed, 490);
        assert_eq!(vm.objects.len(), 10);
        assert!(pause > 0);
        assert!(vm.heap_used_bytes < 5000);

        // Verify ceiling enforcement
        vm.heap_max_bytes = 100; // Artificially constrain quota
        let err = vm.allocate_object("Ljava/lang/String;").unwrap_err();
        assert_eq!(err, DalvikVmError::ObjectHeapLimitExceeded);
    }

    #[test]
    fn test_dalvik_two_thread_producer_consumer_wait_notify_and_isolation() {
        let dex_bytes = create_test_dex("Lorg/interos/SyncTest;", "run", "()V");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        let lock_obj = vm.allocate_object("Ljava/lang/Object;").unwrap();

        // Main thread (tid=1) acquires lock
        vm.set_current_thread(1);
        let insns_enter = [OP_MONITOR_ENTER, 0x00, OP_RETURN_VOID, 0x00];
        vm.registers[0] = lock_obj;
        assert!(vm.interpret_insns(&dex, 2, &insns_enter).is_ok());

        // Spawn consumer thread (tid=2)
        vm.spawn_thread(2, "Consumer");
        vm.set_current_thread(2);
        vm.registers[0] = lock_obj;

        // Thread 2 attempts to enter held monitor -> must fail with MonitorBlocked and save PC
        let err = vm.interpret_insns(&dex, 2, &insns_enter).unwrap_err();
        assert_eq!(err, DalvikVmError::MonitorBlocked(lock_obj));
        assert!(matches!(vm.threads.get(&2).unwrap().status, JavaThreadStatus::BlockedOnMonitor(id) if id == lock_obj));

        // Switch back to thread 1 and exit monitor
        vm.set_current_thread(1);
        let insns_exit = [OP_MONITOR_EXIT, 0x00, OP_RETURN_VOID, 0x00];
        vm.registers[0] = lock_obj;
        assert!(vm.interpret_insns(&dex, 2, &insns_exit).is_ok());

        // Lock ownership has transferred to thread 2, and thread 2 is now Runnable with advanced PC
        let mon = vm.monitors.get(&lock_obj).unwrap();
        assert_eq!(mon.owner_thread, 2);
        assert_eq!(vm.threads.get(&2).unwrap().status, JavaThreadStatus::Runnable);
        assert_eq!(vm.threads.get(&2).unwrap().pc, 2);

        // Step scheduler: thread 2 executes its slice in complete isolation
        vm.step_scheduler_slice(2, 50);
        assert_eq!(vm.current_thread_id, 2);
    }

    #[test]
    fn scheduler_with_dex_executes_bytecode_while_context_only_does_not() {
        // WHAT THIS IS FOR: the ACR service loop must drive the bytecode-executing
        // scheduler, not the context-only one. This pins the difference on the
        // same runnable thread: `step_scheduler_slice` switches context but never
        // advances the PC, while `step_scheduler_slice_with_dex` interprets the
        // thread's `return-void` and terminates it.
        let dex_bytes = create_test_dex("Lorg/interos/Sched;", "run", "()V");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let code_off = dex.methods[0].code_offset;
        let reg_sz = dex.methods[0].registers_size;
        assert!(code_off > 0, "the fixture method must carry a code item");

        // Context-only path: the thread is switched but its PC never moves and
        // it stays Runnable -- no bytecode executed.
        let mut ctx_only = DalvikVmState::new();
        ctx_only.spawn_thread(1, "T1");
        {
            let t = ctx_only.threads.get_mut(&1).unwrap();
            t.code_offset = code_off;
            t.registers_size = reg_sz;
        }
        assert_eq!(ctx_only.step_scheduler_slice(1, 10), 1);
        assert_eq!(ctx_only.threads.get(&1).unwrap().pc, 0);
        assert!(matches!(
            ctx_only.threads.get(&1).unwrap().status,
            JavaThreadStatus::Runnable
        ));

        // DEX path: the same thread interprets its instruction and terminates.
        let mut with_dex = DalvikVmState::new();
        with_dex.spawn_thread(1, "T1");
        {
            let t = with_dex.threads.get_mut(&1).unwrap();
            t.code_offset = code_off;
            t.registers_size = reg_sz;
        }
        assert_eq!(with_dex.step_scheduler_slice_with_dex(&dex, 1, 10), 1);
        assert!(
            matches!(
                with_dex.threads.get(&1).unwrap().status,
                JavaThreadStatus::Terminated
            ),
            "the DEX scheduler must execute the thread's return-void and terminate it"
        );
    }

    #[test]
    fn scheduler_resumes_long_method_at_advanced_pc_without_restarting() {
        // WHAT THIS IS FOR: a method longer than one slice must yield and then
        // resume at the next instruction, not restart from pc 0. A monotonically
        // increasing pc across slices and a final Returned prove resumption.
        let dex_bytes = create_test_dex("Lorg/interos/Res;", "run", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let m = &dex.methods[0];
        let code_off = m.code_offset;
        let reg_sz = m.registers_size;
        assert!(m.instruction_count >= 2, "fixture method must have >1 instruction");

        let mut vm = DalvikVmState::new();
        vm.spawn_thread(1, "T1");
        {
            let t = vm.threads.get_mut(&1).unwrap();
            t.code_offset = code_off;
            t.registers_size = reg_sz;
            t.pc = 0;
        }
        vm.set_current_thread(1);

        let mut slices = 0;
        let mut last_pc = 0usize;
        let mut outcome;
        loop {
            outcome = vm.step_thread_slice(&dex, 1, 1);
            slices += 1;
            let pc = vm.threads.get(&1).map(|t| t.pc).unwrap_or(0);
            match outcome {
                ThreadSliceOutcome::Yielded => {
                    assert!(pc > last_pc, "pc must advance on a yield, never restart");
                    last_pc = pc;
                }
                ThreadSliceOutcome::Returned => break,
                ThreadSliceOutcome::Blocked => panic!("fixture must not block"),
                ThreadSliceOutcome::Fatal(e) => panic!("unexpected fatal: {:?}", e),
            }
            assert!(slices < 10_000, "method must terminate");
        }
        assert!(slices >= 2, "a >1-instruction method must require multiple slices");
        assert_eq!(outcome, ThreadSliceOutcome::Returned);
    }

    #[test]
    fn scheduler_bounds_cumulative_execution_as_fatal_not_yield() {
        // WHAT THIS IS FOR: a per-slice budget exhaustion is a voluntary yield,
        // but the cumulative instruction limit is a hard resource bound and must
        // be Fatal (terminate), never an infinite re-enqueue loop.
        let dex_bytes = create_test_dex("Lorg/interos/Bound;", "run", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let m = &dex.methods[0];
        let mut vm = DalvikVmState::new();
        vm.spawn_thread(1, "T1");
        {
            let t = vm.threads.get_mut(&1).unwrap();
            t.code_offset = m.code_offset;
            t.registers_size = m.registers_size;
            t.pc = 0;
        }
        vm.set_current_thread(1);
        vm.instructions_executed = 1_000_000;
        assert_eq!(
            vm.step_thread_slice(&dex, 1, SLICE_STEP_LIMIT),
            ThreadSliceOutcome::Fatal(DalvikVmError::ExecutionStepLimit)
        );
    }

    #[test]
    fn parsed_dex_is_owned_static_and_reparseable() {
        // WHAT THIS IS FOR: the parsed DEX owns its bytes (no lifetime, no leak),
        // so repeated application loads can parse, use and drop it without
        // retaining allocations. A compile-time 'static assertion plus a
        // repeated parse/drop loop model the app lifecycle.
        fn assert_static<T: 'static>(_: &T) {}
        let bytes = create_test_dex("Lorg/interos/Own;", "run", "test");
        for _ in 0..500 {
            let dex = DexPackage::parse(&bytes).unwrap();
            assert_static(&dex);
            assert!(!dex.methods.is_empty());
            drop(dex);
        }
    }

    #[test]
    fn step_thread_slice_fails_closed_on_forged_offsets() {
        // WHAT THIS IS FOR: a forged code offset or an instruction length that
        // runs past the DEX must be a fatal error, never a silent restart.
        let dex_bytes = create_test_dex("Lorg/interos/Forged;", "run", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();
        vm.spawn_thread(1, "T1");
        vm.set_current_thread(1);

        // code_offset == 0 (no code item) is fatal.
        vm.threads.get_mut(&1).unwrap().code_offset = 0;
        assert_eq!(
            vm.step_thread_slice(&dex, 1, 4096),
            ThreadSliceOutcome::Fatal(DalvikVmError::InvalidBytecode)
        );

        // code_offset past the end of the DEX is fatal.
        vm.threads.get_mut(&1).unwrap().code_offset = dex.raw.len() + 4096;
        assert_eq!(
            vm.step_thread_slice(&dex, 1, 4096),
            ThreadSliceOutcome::Fatal(DalvikVmError::InvalidBytecode)
        );

        // A pc beyond the method's instruction bytes is fatal.
        vm.threads.get_mut(&1).unwrap().code_offset = dex.methods[0].code_offset;
        vm.threads.get_mut(&1).unwrap().pc = dex.methods[0].instruction_count * 2 + 64;
        assert_eq!(
            vm.step_thread_slice(&dex, 1, 4096),
            ThreadSliceOutcome::Fatal(DalvikVmError::InvalidBytecode)
        );
    }

    #[test]
    fn vm_view_model_records_dex_created_textview_settext_and_contentview() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).expect("test DEX should parse");
        let mut vm = DalvikVmState::new();
        assert_eq!(vm.content_view_id(), None);
        assert!(vm.content_view().is_none());

        // DEX `new TextView(this)` + `<init>` records a real VM view object.
        let tv_id = vm.allocate_object("Landroid/widget/TextView;").unwrap();
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "<init>", &[0], &[tv_id]),
            Ok(0)
        );
        assert!(matches!(
            vm.objects.iter().find(|o| o.id == tv_id).map(|o| &o.payload),
            Some(ObjectPayload::View { kind: ViewKind::TextView, text, children }) if text.is_empty() && children.is_empty()
        ));

        // `textView.setText("Hello InterOS")` mutates the recorded view text.
        let text_id = vm.allocate_string("Hello InterOS").unwrap();
        assert_eq!(
            vm.dispatch_framework_method(
                &dex,
                "Landroid/widget/TextView;",
                "setText",
                &[0, 1],
                &[tv_id, text_id]
            ),
            Ok(0)
        );
        assert!(matches!(
            vm.objects.iter().find(|o| o.id == tv_id).map(|o| &o.payload),
            Some(ObjectPayload::View { kind: ViewKind::TextView, text, .. }) if text == "Hello InterOS"
        ));

        // `activity.setContentView(textView)` stores the content-view slot.
        let activity_id = vm.allocate_object("Landroid/app/Activity;").unwrap();
        assert_eq!(
            vm.dispatch_framework_method(
                &dex,
                "Landroid/app/Activity;",
                "setContentView",
                &[0, 1],
                &[activity_id, tv_id]
            ),
            Ok(0)
        );
        assert_eq!(vm.content_view_id(), Some(tv_id));

        // The system service renders a real view tree from the VM state.
        let rendered = vm.content_view().expect("content view should render");
        assert_eq!(rendered.id, tv_id as i32);
        match rendered.view_type {
            crate::view::ViewType::TextView { text, .. } => assert_eq!(text, "Hello InterOS"),
            other => panic!("expected TextView, got {other:?}"),
        }
    }

    #[test]
    fn vm_view_model_records_viewgroup_children_tree() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).expect("test DEX should parse");
        let mut vm = DalvikVmState::new();

        // Build a vertical LinearLayout with two TextView children via the VM.
        let root_id = vm.allocate_object("Landroid/widget/LinearLayout;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "<init>", &[0], &[root_id])
            .unwrap();

        let child_a = vm.allocate_object("Landroid/widget/TextView;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "<init>", &[0], &[child_a])
            .unwrap();
        let a_text = vm.allocate_string("Row A").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "setText", &[0, 1], &[child_a, a_text])
            .unwrap();

        let child_b = vm.allocate_object("Landroid/widget/TextView;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "<init>", &[0], &[child_b])
            .unwrap();
        let b_text = vm.allocate_string("Row B").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "setText", &[0, 1], &[child_b, b_text])
            .unwrap();

        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "addView", &[0, 1], &[root_id, child_a])
            .unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "addView", &[0, 1], &[root_id, child_b])
            .unwrap();

        assert!(matches!(
            vm.objects.iter().find(|o| o.id == root_id).map(|o| &o.payload),
            Some(ObjectPayload::View { kind: ViewKind::LinearLayoutVertical, children, .. })
                if children.as_slice() == [child_a, child_b]
        ));

        let activity_id = vm.allocate_object("Landroid/app/Activity;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/app/Activity;", "setContentView", &[0, 1], &[activity_id, root_id])
            .unwrap();

        let rendered = vm.content_view().expect("content view should render");
        match rendered.view_type {
            crate::view::ViewType::ViewGroup { children, .. } => {
                assert_eq!(children.len(), 2);
                assert!(matches!(&children[0].view_type, crate::view::ViewType::TextView { text, .. } if text == "Row A"));
                assert!(matches!(&children[1].view_type, crate::view::ViewType::TextView { text, .. } if text == "Row B"));
            }
            other => panic!("expected ViewGroup, got {other:?}"),
        }
    }

    #[test]
    fn framework_dispatch_stays_fail_closed_for_view_and_content_apis() {
        // The pure framework surface must NOT fabricate view success; the VM view
        // model above is the only genuine path.
        let mut logs = Vec::new();
        assert_eq!(
            super::super::framework::dispatch("Landroid/widget/TextView;", "setText", &[], &mut logs),
            Err(super::super::framework::AndroidFrameworkError::UnsupportedApi)
        );
        assert_eq!(
            super::super::framework::dispatch("Landroid/app/Activity;", "setContentView", &[], &mut logs),
            Err(super::super::framework::AndroidFrameworkError::UnsupportedApi)
        );
    }

    #[test]
    fn in_memory_ui_apk_oncreate_bytecode_builds_and_renders_textview() {
        const APP_PKG: &str = "org.interos.genui";
        const APP_CLASS: &str = "Lorg/interos/genui/MainActivity;";
        const APP_TEXT: &str = "Hello from app code";

        let apk_bytes = interos_android_format::create_signed_ui_test_apk(
            APP_PKG,
            &["android.permission.INTERNET"],
            APP_TEXT,
        );
        let apk = interos_android_format::ApkPackage::parse(&apk_bytes)
            .expect("in-memory UI APK must parse cleanly");
        assert!(apk.is_signed, "in-memory UI APK must verify its v2 signature");
        assert_eq!(apk.manifest.package_name, APP_PKG);

        let dex = DexPackage::parse(&apk.classes_dex).expect("in-memory UI DEX must parse");
        dex.audit_bytecode().expect("in-memory UI DEX must pass bytecode audit");

        let mut vm = DalvikVmState::new();
        assert_eq!(vm.content_view_id(), None);
        assert!(vm.content_view().is_none());

        let ret = vm.invoke_method(&dex, APP_CLASS, "onCreate");
        assert_eq!(ret, Ok(0), "MainActivity.onCreate must complete cleanly");

        let mut view = vm
            .content_view()
            .expect("app onCreate must publish its content view through the VM");
        match view.view_type {
            crate::view::ViewType::TextView { ref text, .. } => {
                assert_eq!(text, APP_TEXT, "content view must hold the app bytecode string");
            }
            ref other => panic!("expected TextView root from app bytecode, got {other:?}"),
        }

        // Measure, layout, draw, and rasterize to a portrait 720x1440 buffer,
        // proving visible glyph pixels differ from the opaque background fill.
        view.measure(
            crate::view::MeasureSpec::exactly(720),
            crate::view::MeasureSpec::exactly(1440),
        );
        view.layout(0, 0, 720, 1440);
        let mut dl = crate::draw::DrawList::new();
        view.draw(&mut dl);

        let bg: u32 = 0xFF12_1212;
        let mut buf = alloc::vec![bg; 720 * 1440];
        crate::draw::render_draw_list_to_buffer(&dl, &mut buf, 720, 1440);

        let mut glyph_pixels = 0usize;
        for y in 0..32 {
            for x in 0..240 {
                if buf[y * 720 + x] != bg {
                    glyph_pixels += 1;
                }
            }
        }
        assert!(glyph_pixels > 0, "rendered TextView must draw visible glyph pixels");
    }

    #[test]
    fn java_io_file_fails_closed_without_caller_context() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        let file_id = vm.allocate_object("Ljava/io/File;").unwrap();
        if let Ok(obj) = vm.get_object_mut(file_id) {
            obj.payload = ObjectPayload::File {
                path: String::from("/data/audit.log"),
            };
        }

        for method in ["exists", "isDirectory", "isFile", "length", "delete", "list"] {
            let res = vm.dispatch_framework_method(&dex, "Ljava/io/File;", method, &[0], &[file_id]);
            let ex_id = match res {
                Err(DalvikVmError::UnhandledException(id)) => id,
                other => panic!(
                    "java/io/File.{method} must throw SecurityException when caller_context is None, got {other:?}"
                ),
            };
            assert_eq!(
                vm.get_object(ex_id).unwrap().class_descriptor,
                "Ljava/lang/SecurityException;"
            );
        }

        // Setting a sandboxed caller context lets the app inspect its own path while still denying /data/audit.log.
        vm.set_caller_context(
            crate::vfs::AndroidCaller::new(
                "org.interos.test",
                10001,
                crate::vfs::AndroidStorageCaps::isolated(),
            )
            .unwrap(),
        );
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Ljava/io/File;", "exists", &[0], &[file_id]),
            Ok(0)
        );
    }

    #[test]
    fn camera_manager_requires_camera_permission() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        for cls in [
            "Landroid/hardware/camera2/CameraManager;",
            "Landroid/camera/CameraManager;",
        ] {
            let denied = vm.dispatch_framework_method(&dex, cls, "getCameraIdList", &[], &[]);
            assert!(
                matches!(denied, Err(DalvikVmError::UnhandledException(_))),
                "{cls} must fail closed without android.permission.CAMERA"
            );
        }

        vm.set_granted_permissions([String::from("android.permission.CAMERA")]);
        assert_eq!(
            vm.dispatch_framework_method(
                &dex,
                "Landroid/hardware/camera2/CameraManager;",
                "getCameraIdList",
                &[],
                &[],
            ),
            Ok(0)
        );
    }

    #[test]
    fn fill_array_data_rejects_overflow_and_handles_8byte_elements() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "compute", "test");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // 1. Valid 8-byte (long) fill-array-data payload at offset +4 code units (8 bytes)
        let wide_arr = vm.allocate_array("[J", 2).unwrap();
        vm.registers[0] = wide_arr;
        let v0: u64 = 0x1122_3344_5566_7788;
        let v1: u64 = 0x99AA_BBCC_DDEE_FF00;
        let mut insns = alloc::vec![
            OP_FILL_ARRAY_DATA, 0x00, 0x04, 0x00, 0x00, 0x00, // payload at byte 8 (4 * 2)
            OP_RETURN_VOID, 0x00, // nop pad to byte 8
            0x00, 0x03, // ident = 0x0300
            0x08, 0x00, // elem_width = 8
            0x02, 0x00, 0x00, 0x00, // size = 2
        ];
        insns.extend_from_slice(&v0.to_le_bytes());
        insns.extend_from_slice(&v1.to_le_bytes());
        vm.interpret_insns(&dex, 2, &insns).expect("valid 8-byte fill-array-data");
        let elems = vm.get_object(wide_arr).unwrap().array_elements.as_ref().unwrap();
        assert_eq!(elems[0], (v0 & 0xFFFF_FFFF) as u32);
        assert_eq!(elems[1], (v0 >> 32) as u32);
        assert_eq!(elems[2], (v1 & 0xFFFF_FFFF) as u32);
        assert_eq!(elems[3], (v1 >> 32) as u32);

        // 2. Crafted elem_width * size multiplication overflow must fail closed
        let int_arr = vm.allocate_array("[I", 2).unwrap();
        vm.registers[0] = int_arr;
        let overflow_insns = [
            OP_FILL_ARRAY_DATA, 0x00, 0x04, 0x00, 0x00, 0x00,
            OP_RETURN_VOID, 0x00,
            0x00, 0x03,
            0x08, 0x00, // elem_width = 8
            0xFF, 0xFF, 0xFF, 0x3F, // huge size -> 8 * size overflows / exceeds insns
        ];
        assert_eq!(
            vm.interpret_insns(&dex, 2, &overflow_insns),
            Err(DalvikVmError::InvalidBytecode)
        );
    }

    #[test]
    fn resources_and_context_arsc_resolution_and_textview_settext_res_id() {
        use interos_android_format::resources::{
            create_test_resources_arsc, ResourceEntry, ResourceTable, ResourceValue,
        };

        let dex_bytes = create_test_dex("Lcom/android/dialer/MainActivity;", "onCreate", "dialer");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let mut vm = DalvikVmState::new();

        // Default package name when unset
        let default_pkg_id = vm
            .dispatch_framework_method(&dex, "Landroid/content/Context;", "getPackageName", &[0], &[1])
            .expect("default getPackageName");
        assert_eq!(vm.get_string_payload(default_pkg_id).as_deref(), Some("org.interos.acr"));

        // Parse real resources.arsc and add integer, boolean, and reference entries
        let arsc_bytes = create_test_resources_arsc(
            "com.android.dialer",
            &[("app_name", "Phone")],
            &[("dialer_blue", 0xFF1A_73E8)],
        );
        let mut table = ResourceTable::parse(&arsc_bytes).expect("parse resources.arsc");
        let str_res_id = 0x7f04_0000u32;
        let color_res_id = 0x7f05_0000u32;
        let int_res_id = 0x7f06_0000u32;
        let bool_res_id = 0x7f07_0000u32;
        let ref_res_id = 0x7f08_0000u32;
        assert_eq!(table.get_string(str_res_id), Some("Phone"));
        assert_eq!(table.get_color(color_res_id), Some(0xFF1A_73E8));

        let pkg = table.packages.get_mut(&0x7f).expect("app package 0x7f");
        pkg.entries.insert(
            (6, 0),
            ResourceEntry {
                key_name: String::from("max_recents"),
                value: ResourceValue::Integer(42),
            },
        );
        pkg.entries.insert(
            (7, 0),
            ResourceEntry {
                key_name: String::from("enable_dialpad"),
                value: ResourceValue::Boolean(true),
            },
        );
        pkg.entries.insert(
            (8, 0),
            ResourceEntry {
                key_name: String::from("app_title_alias"),
                value: ResourceValue::Reference(str_res_id),
            },
        );

        vm.set_package_name("com.android.dialer");
        vm.set_resource_table(table);

        // Context.getPackageName() returns the wired package name
        let act_id = vm.allocate_object("Landroid/app/Activity;").unwrap();
        let pkg_id = vm
            .dispatch_framework_method(&dex, "Landroid/app/Activity;", "getPackageName", &[0], &[act_id])
            .expect("Activity.getPackageName");
        assert_eq!(vm.get_string_payload(pkg_id).as_deref(), Some("com.android.dialer"));

        // Context.getResources() returns a lightweight Resources handle
        let res_obj = vm
            .dispatch_framework_method(&dex, "Landroid/content/Context;", "getResources", &[0], &[act_id])
            .expect("Context.getResources");
        assert!(res_obj > 0);
        assert_eq!(
            vm.get_object(res_obj).unwrap().class_descriptor,
            "Landroid/content/res/Resources;"
        );

        // Resources.getString / getColor / getInteger / getBoolean + Context.getString + Reference
        let s1 = vm
            .dispatch_framework_method(
                &dex,
                "Landroid/content/res/Resources;",
                "getString",
                &[0, 1],
                &[res_obj, str_res_id],
            )
            .unwrap();
        assert_eq!(vm.get_string_payload(s1).as_deref(), Some("Phone"));

        let s_ref = vm
            .dispatch_framework_method(
                &dex,
                "Landroid/content/Context;",
                "getString",
                &[0, 1],
                &[act_id, ref_res_id],
            )
            .unwrap();
        assert_eq!(vm.get_string_payload(s_ref).as_deref(), Some("Phone"));

        assert_eq!(
            vm.dispatch_framework_method(
                &dex,
                "Landroid/content/res/Resources;",
                "getColor",
                &[0, 1],
                &[res_obj, color_res_id],
            ),
            Ok(0xFF1A_73E8)
        );
        assert_eq!(
            vm.dispatch_framework_method(
                &dex,
                "Landroid/content/res/Resources;",
                "getInteger",
                &[0, 1],
                &[res_obj, int_res_id],
            ),
            Ok(42)
        );
        assert_eq!(
            vm.dispatch_framework_method(
                &dex,
                "Landroid/content/res/Resources;",
                "getBoolean",
                &[0, 1],
                &[res_obj, bool_res_id],
            ),
            Ok(1)
        );

        // Missing resource throws Resources$NotFoundException
        let missing = vm.dispatch_framework_method(
            &dex,
            "Landroid/content/res/Resources;",
            "getString",
            &[0, 1],
            &[res_obj, 0x7f99_9999],
        );
        assert!(matches!(missing, Err(DalvikVmError::UnhandledException(_))));
        if let Err(DalvikVmError::UnhandledException(ex_id)) = missing {
            assert_eq!(
                vm.get_object(ex_id).unwrap().class_descriptor,
                "Landroid/content/res/Resources$NotFoundException;"
            );
        }

        // TextView.setText(resId) resolves ARSC string when no shadow/string object is present
        let tv_id = vm.allocate_object("Landroid/widget/TextView;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "<init>", &[0], &[tv_id])
            .unwrap();
        vm.string_registers[1] = None;
        vm.dispatch_framework_method(
            &dex,
            "Landroid/widget/TextView;",
            "setText",
            &[0, 1],
            &[tv_id, str_res_id],
        )
        .unwrap();
        vm.dispatch_framework_method(
            &dex,
            "Landroid/app/Activity;",
            "setContentView",
            &[0, 1],
            &[act_id, tv_id],
        )
        .unwrap();
        let rendered = vm.content_view().expect("content view");
        match rendered.view_type {
            crate::view::ViewType::TextView { text, .. } => assert_eq!(text, "Phone"),
            other => panic!("expected TextView, got {other:?}"),
        }
    }

    /// Builds a minimal valid DEX with a single caller class `Lorg/example/Caller;`
    /// whose `run()` method invokes external `Lorg/example/Target;->compute()I`
    /// (present in `method_ids` at index 1, NOT in `class_defs`) and returns its result.
    fn build_cross_dex_caller_dex() -> Vec<u8> {
        let mut dex = Vec::new();
        let strings = [
            "Lorg/example/Caller;", // 0
            "Lorg/example/Target;", // 1
            "Ljava/lang/Object;",   // 2
            "run",                  // 3
            "compute",              // 4
            "I",                    // 5
        ];
        // type_ids: 0 -> Caller, 1 -> Target, 2 -> Object
        // proto_ids: 0 -> shorty "I" (ret type 0)
        // method_ids: 0 -> Caller.run():I, 1 -> Target.compute():I
        let string_ids_off = DEX_HEADER_SIZE;
        let type_ids_off = string_ids_off + strings.len() * 4;
        let proto_ids_off = type_ids_off + 3 * 4;
        let method_ids_off = proto_ids_off + 12;
        let class_defs_off = method_ids_off + 2 * 8;
        let data_off = class_defs_off + 32;
        dex.resize(data_off, 0);

        let mut string_offsets = Vec::new();
        for s in &strings {
            string_offsets.push(dex.len() as u32);
            let b = s.as_bytes();
            dex.push(b.len() as u8);
            dex.extend_from_slice(b);
            dex.push(0);
        }
        while dex.len() % 4 != 0 {
            dex.push(0);
        }

        // Code item for Caller.run():
        // invoke-static {v0}, method@1 (Lorg/example/Target;->compute() with ins_size=1)
        // move-result v0
        // return v0
        let code_off = dex.len() as u32;
        dex.extend_from_slice(&2u16.to_le_bytes()); // registers_size = 2
        dex.extend_from_slice(&0u16.to_le_bytes()); // ins_size = 0
        dex.extend_from_slice(&1u16.to_le_bytes()); // outs_size = 1
        dex.extend_from_slice(&0u16.to_le_bytes()); // tries_size = 0
        dex.extend_from_slice(&0u32.to_le_bytes()); // debug_info_off = 0
        dex.extend_from_slice(&5u32.to_le_bytes()); // insns_size = 5 code units
        dex.extend_from_slice(&[OP_INVOKE_STATIC, 0x10, 0x01, 0x00, 0x00, 0x00]); // 3 units
        dex.extend_from_slice(&[OP_MOVE_RESULT, 0x00]); // 1 unit
        dex.extend_from_slice(&[OP_RETURN, 0x00]); // 1 unit
        while dex.len() % 4 != 0 {
            dex.push(0);
        }

        let class_data_off = dex.len() as u32;
        dex.push(0); // static_fields
        dex.push(0); // instance_fields
        dex.push(1); // direct_methods
        dex.push(0); // virtual_methods
        dex.push(0); // method_idx_diff = 0 (Caller.run)
        dex.push(0x09); // public static
        // uleb128 code_off
        let mut v = code_off;
        loop {
            let mut byte = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            dex.push(byte);
            if v == 0 {
                break;
            }
        }

        let file_size = dex.len() as u32;
        let hdr = DexHeader {
            magic: *DEX_MAGIC,
            checksum: 0,
            signature: [0u8; 20],
            file_size,
            header_size: (DEX_HEADER_SIZE as u32).to_le(),
            endian_tag: ENDIAN_CONSTANT.to_le(),
            link_size: 0,
            link_off: 0,
            map_off: 0,
            string_ids_size: (strings.len() as u32).to_le(),
            string_ids_off: (string_ids_off as u32).to_le(),
            type_ids_size: 3u32.to_le(),
            type_ids_off: (type_ids_off as u32).to_le(),
            proto_ids_size: 1u32.to_le(),
            proto_ids_off: (proto_ids_off as u32).to_le(),
            field_ids_size: 0,
            field_ids_off: 0,
            method_ids_size: 2u32.to_le(),
            method_ids_off: (method_ids_off as u32).to_le(),
            class_defs_size: 1u32.to_le(),
            class_defs_off: (class_defs_off as u32).to_le(),
            data_size: file_size - data_off as u32,
            data_off: (data_off as u32).to_le(),
        };
        let hdr_bytes: &[u8] = unsafe {
            core::slice::from_raw_parts(&hdr as *const DexHeader as *const u8, DEX_HEADER_SIZE)
        };
        dex[0..DEX_HEADER_SIZE].copy_from_slice(hdr_bytes);

        for (i, &off) in string_offsets.iter().enumerate() {
            let pos = string_ids_off + i * 4;
            dex[pos..pos + 4].copy_from_slice(&off.to_le_bytes());
        }
        // type_ids: 0 -> string 0, 1 -> string 1, 2 -> string 2
        for i in 0..3u32 {
            let pos = type_ids_off + (i as usize) * 4;
            dex[pos..pos + 4].copy_from_slice(&i.to_le_bytes());
        }
        // proto_ids: shorty_idx=5, return_type_idx=0, params=0
        dex[proto_ids_off..proto_ids_off + 4].copy_from_slice(&5u32.to_le_bytes());
        dex[proto_ids_off + 4..proto_ids_off + 8].copy_from_slice(&0u32.to_le_bytes());
        dex[proto_ids_off + 8..proto_ids_off + 12].copy_from_slice(&0u32.to_le_bytes());
        // method_ids[0]: Caller.run
        dex[method_ids_off..method_ids_off + 2].copy_from_slice(&0u16.to_le_bytes());
        dex[method_ids_off + 2..method_ids_off + 4].copy_from_slice(&0u16.to_le_bytes());
        dex[method_ids_off + 4..method_ids_off + 8].copy_from_slice(&3u32.to_le_bytes());
        // method_ids[1]: Target.compute
        dex[method_ids_off + 8..method_ids_off + 10].copy_from_slice(&1u16.to_le_bytes());
        dex[method_ids_off + 10..method_ids_off + 12].copy_from_slice(&0u16.to_le_bytes());
        dex[method_ids_off + 12..method_ids_off + 16].copy_from_slice(&4u32.to_le_bytes());
        // class_def[0]: Caller
        dex[class_defs_off..class_defs_off + 4].copy_from_slice(&0u32.to_le_bytes());
        dex[class_defs_off + 4..class_defs_off + 8].copy_from_slice(&1u32.to_le_bytes());
        dex[class_defs_off + 8..class_defs_off + 12].copy_from_slice(&2u32.to_le_bytes());
        dex[class_defs_off + 24..class_defs_off + 28].copy_from_slice(&class_data_off.to_le_bytes());

        let cksum = compute_adler32(&dex[12..]);
        dex[8..12].copy_from_slice(&cksum.to_le_bytes());
        dex
    }

    #[test]
    fn cross_dex_invoke_dispatches_to_secondary_dex_and_resolves_click_listener() {
        let primary_bytes = build_cross_dex_caller_dex();
        let primary_dex = DexPackage::parse(&primary_bytes).expect("primary DEX");

        // Secondary DEX defines Lorg/example/Target;->compute() (returns 1 via const/4)
        // AND Lorg/example/SecClickListener;->onClick() at method_index 0.
        let secondary_bytes = create_test_dex("Lorg/example/Target;", "compute", "computed");
        let secondary_dex = DexPackage::parse(&secondary_bytes).expect("secondary DEX");

        let mut vm = DalvikVmState::new();
        // Without secondary DEX, invoking Caller.run fails closed with MethodNotFound.
        assert_eq!(
            vm.invoke_method(&primary_dex, "Lorg/example/Caller;", "run"),
            Err(DalvikVmError::MethodNotFound)
        );

        // Attach secondary DEX and re-run: cross-DEX OP_INVOKE_STATIC resolves Target.compute in secondary DEX.
        vm.set_secondary_dexes(alloc::vec![secondary_dex]);
        let before_insns = vm.instructions_executed;
        let ret = vm
            .invoke_method(&primary_dex, "Lorg/example/Caller;", "run")
            .expect("cross-DEX invoke must succeed");
        assert_eq!(ret, 0, "Target.compute in secondary DEX completed cleanly");
        assert_eq!(
            vm.instructions_executed - before_insns,
            5,
            "3 instructions in Caller.run + 2 instructions in Target.compute"
        );

        // Now attach a listener class defined only in secondary DEX at method_index 0 (colliding with primary index 0)
        let click_sec_bytes = create_test_dex("Lorg/example/SecListener;", "onClick", "clicked");
        let click_sec = DexPackage::parse(&click_sec_bytes).expect("click secondary DEX");
        vm.set_secondary_dexes(alloc::vec![click_sec]);

        let act_id = vm.allocate_object("Landroid/app/Activity;").unwrap();
        let btn_id = vm.allocate_object("Landroid/widget/Button;").unwrap();
        vm.dispatch_framework_method(&primary_dex, "Landroid/widget/Button;", "<init>", &[0], &[btn_id])
            .unwrap();
        let listener_id = vm.allocate_object("Lorg/example/SecListener;").unwrap();
        vm.dispatch_framework_method(
            &primary_dex,
            "Landroid/widget/Button;",
            "setOnClickListener",
            &[0, 1],
            &[btn_id, listener_id],
        )
        .unwrap();
        vm.dispatch_framework_method(
            &primary_dex,
            "Landroid/app/Activity;",
            "setContentView",
            &[0, 1],
            &[act_id, btn_id],
        )
        .unwrap();

        let btn_obj = vm.get_object(btn_id).unwrap();
        assert_eq!(btn_obj.get_field(FIELD_ON_CLICK_DEX), 1);
        assert_eq!(btn_obj.get_field(FIELD_ON_CLICK_METHOD), 0);
        let view = vm.content_view().expect("content view");
        assert_eq!(view.on_click_callback, Some(0x0001_0000));
    }

    #[test]
    fn vm_view_find_view_by_id_and_id_roundtrip() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).expect("test DEX");
        let mut vm = DalvikVmState::new();

        let act_id = vm.allocate_object("Landroidx/appcompat/app/AppCompatActivity;").unwrap();
        let root_id = vm.allocate_object("Landroid/widget/LinearLayout;").unwrap();
        let nested_id = vm.allocate_object("Landroid/widget/FrameLayout;").unwrap();
        let tv_id = vm.allocate_object("Landroid/widget/TextView;").unwrap();

        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "<init>", &[0], &[root_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/FrameLayout;", "<init>", &[0], &[nested_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "<init>", &[0], &[tv_id]).unwrap();

        // Unset ID returns View.NO_ID (-1)
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "getId", &[0], &[tv_id]).unwrap(),
            (-1i32) as u32
        );

        // Set IDs and wire hierarchy
        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "setId", &[0, 1], &[root_id, 0x7f08_0001]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "setId", &[0, 1], &[tv_id, 0x7f08_0002]).unwrap();
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "getId", &[0], &[tv_id]).unwrap(),
            0x7f08_0002
        );

        vm.dispatch_framework_method(&dex, "Landroid/widget/FrameLayout;", "addView", &[0, 1], &[nested_id, tv_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "addView", &[0, 1], &[root_id, nested_id]).unwrap();
        vm.dispatch_framework_method(
            &dex,
            "Landroidx/appcompat/app/AppCompatActivity;",
            "setContentView",
            &[0, 1],
            &[act_id, root_id],
        )
        .unwrap();

        // Activity.findViewById finds nested TextView and returns 0 (null) for missing IDs
        assert_eq!(
            vm.dispatch_framework_method(
                &dex,
                "Landroidx/appcompat/app/AppCompatActivity;",
                "findViewById",
                &[0, 1],
                &[act_id, 0x7f08_0002],
            )
            .unwrap(),
            tv_id
        );
        assert_eq!(
            vm.dispatch_framework_method(
                &dex,
                "Landroid/app/Activity;",
                "findViewById",
                &[0, 1],
                &[act_id, 0x7f08_9999],
            )
            .unwrap(),
            0
        );
        // View.findViewById searches its own subtree
        assert_eq!(
            vm.dispatch_framework_method(
                &dex,
                "Landroid/widget/FrameLayout;",
                "findViewById",
                &[0, 1],
                &[nested_id, 0x7f08_0002],
            )
            .unwrap(),
            tv_id
        );
        assert_eq!(
            vm.dispatch_framework_method(
                &dex,
                "Landroid/widget/FrameLayout;",
                "findViewById",
                &[0, 1],
                &[nested_id, 0x7f08_0001],
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn vm_view_properties_orientation_widgets_and_render_sync() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).expect("test DEX");
        let mut vm = DalvikVmState::new();

        let act_id = vm.allocate_object("Landroid/app/Activity;").unwrap();
        let scroll_id = vm.allocate_object("Landroid/widget/ScrollView;").unwrap();
        let row_id = vm.allocate_object("Landroid/widget/LinearLayout;").unwrap();
        let edit_id = vm.allocate_object("Landroid/widget/EditText;").unwrap();
        let img_id = vm.allocate_object("Landroid/widget/ImageView;").unwrap();
        let tv_id = vm.allocate_object("Landroid/widget/TextView;").unwrap();

        vm.dispatch_framework_method(&dex, "Landroid/widget/ScrollView;", "<init>", &[0], &[scroll_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "<init>", &[0], &[row_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/EditText;", "<init>", &[0], &[edit_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/ImageView;", "<init>", &[0], &[img_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "<init>", &[0], &[tv_id]).unwrap();

        // LinearLayout.setOrientation(HORIZONTAL = 0)
        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "setOrientation", &[0, 1], &[row_id, 0]).unwrap();

        // EditText setText / getText roundtrip
        let input_str = vm.allocate_string("user@interos").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/EditText;", "setText", &[0, 1], &[edit_id, input_str]).unwrap();
        let got_id = vm.dispatch_framework_method(&dex, "Landroid/widget/EditText;", "getText", &[0], &[edit_id]).unwrap();
        assert_eq!(vm.get_string_payload(got_id).as_deref(), Some("user@interos"));

        // ImageView.setImageResource
        vm.dispatch_framework_method(&dex, "Landroid/widget/ImageView;", "setImageResource", &[0, 1], &[img_id, 0x7f07_0042]).unwrap();

        // TextView styling, visibility, padding, background, and clickable via setOnClickListener
        let label_str = vm.allocate_string("Tap me").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "setText", &[0, 1], &[tv_id, label_str]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "setTextColor", &[0, 1], &[tv_id, 0xFF11_2233]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "setTextSize", &[0, 1], &[tv_id, 22.0f32.to_bits()]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "setVisibility", &[0, 1], &[tv_id, 4]).unwrap();
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "getVisibility", &[0], &[tv_id]).unwrap(),
            4
        );
        vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "setBackgroundColor", &[0, 1], &[tv_id, 0xFFAA_BBCC]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "setPadding", &[0, 1, 2, 3, 4], &[tv_id, 4, 8, 12, 16]).unwrap();
        let listener_id = vm.allocate_object("Lorg/interos/Test;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "setOnClickListener", &[0, 1], &[tv_id, listener_id]).unwrap();
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/widget/TextView;", "isClickable", &[0], &[tv_id]).unwrap(),
            1
        );

        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "addView", &[0, 1], &[row_id, edit_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "addView", &[0, 1], &[row_id, img_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "addView", &[0, 1], &[row_id, tv_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/ScrollView;", "addView", &[0, 1], &[scroll_id, row_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/app/Activity;", "setContentView", &[0, 1], &[act_id, scroll_id]).unwrap();

        let rendered = vm.content_view().expect("content view should render");
        let crate::view::ViewType::ViewGroup { kind: crate::view::ViewGroupKind::ScrollView, children: scroll_children } = rendered.view_type else {
            panic!("expected ScrollView");
        };
        assert_eq!(scroll_children.len(), 1);
        let crate::view::ViewType::ViewGroup { kind: crate::view::ViewGroupKind::LinearLayoutHorizontal, children } = &scroll_children[0].view_type else {
            panic!("expected horizontal LinearLayout");
        };
        assert_eq!(children.len(), 3);
        assert!(matches!(&children[0].view_type, crate::view::ViewType::EditText { text, .. } if text == "user@interos"));
        assert!(matches!(&children[1].view_type, crate::view::ViewType::ImageView { image_res_id: 0x7f07_0042, .. }));
        let tv_view = &children[2];
        assert_eq!(tv_view.visibility, crate::view::ViewVisibility::Invisible);
        assert_eq!(tv_view.background_color, Some(0xFFAA_BBCC));
        assert_eq!(tv_view.padding, crate::view::EdgeOffsets { left: 4, top: 8, right: 12, bottom: 16 });
        assert!(tv_view.is_clickable);
        assert!(matches!(
            &tv_view.view_type,
            crate::view::ViewType::TextView { text, text_size: 22, text_color: 0xFF11_2233 } if text == "Tap me"
        ));
    }

    #[test]
    fn context_and_content_resolver_fail_closed_without_host() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).expect("test DEX");
        let mut vm = DalvikVmState::new();

        let ctx_id = vm.allocate_object("Landroid/content/Context;").unwrap();
        let intent_id = vm.allocate_object("Landroid/content/Intent;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "<init>", &[0], &[intent_id])
            .unwrap();

        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/content/Context;", "startService", &[0, 1], &[ctx_id, intent_id]),
            Err(DalvikVmError::UnsupportedFrameworkApi)
        );
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/content/Context;", "bindService", &[0, 1, 2, 3], &[ctx_id, intent_id, 0, 1]),
            Err(DalvikVmError::UnsupportedFrameworkApi)
        );
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/content/Context;", "sendBroadcast", &[0, 1], &[ctx_id, intent_id]),
            Err(DalvikVmError::UnsupportedFrameworkApi)
        );

        let cr_id = vm
            .dispatch_framework_method(&dex, "Landroid/content/Context;", "getContentResolver", &[0], &[ctx_id])
            .unwrap();
        let uri_str = vm.allocate_string("content://org.example.provider/items").unwrap();
        let uri_id = vm
            .dispatch_framework_method(&dex, "Landroid/net/Uri;", "parse", &[0], &[uri_str])
            .unwrap();
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Landroid/content/ContentResolver;", "query", &[0, 1], &[cr_id, uri_id]),
            Err(DalvikVmError::UnsupportedFrameworkApi)
        );
    }

    #[test]
    fn intent_component_name_uri_and_cursor_roundtrip() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).expect("test DEX");
        let mut vm = DalvikVmState::new();

        let pkg = vm.allocate_string("org.example.app").unwrap();
        let cls = vm.allocate_string(".SyncService").unwrap();
        let cn_id = vm.allocate_object("Landroid/content/ComponentName;").unwrap();
        vm.dispatch_framework_method(
            &dex,
            "Landroid/content/ComponentName;",
            "<init>",
            &[0, 1, 2],
            &[cn_id, pkg, cls],
        )
        .unwrap();
        let got_pkg = vm
            .dispatch_framework_method(&dex, "Landroid/content/ComponentName;", "getPackageName", &[0], &[cn_id])
            .unwrap();
        let got_cls = vm
            .dispatch_framework_method(&dex, "Landroid/content/ComponentName;", "getClassName", &[0], &[cn_id])
            .unwrap();
        let got_flat = vm
            .dispatch_framework_method(&dex, "Landroid/content/ComponentName;", "flattenToString", &[0], &[cn_id])
            .unwrap();
        assert_eq!(vm.get_string_payload(got_pkg).as_deref(), Some("org.example.app"));
        assert_eq!(vm.get_string_payload(got_cls).as_deref(), Some(".SyncService"));
        assert_eq!(vm.get_string_payload(got_flat).as_deref(), Some("org.example.app/.SyncService"));

        let uri_str = vm.allocate_string("content://org.example.provider/rows").unwrap();
        let uri_id = vm
            .dispatch_framework_method(&dex, "Landroid/net/Uri;", "parse", &[0], &[uri_str])
            .unwrap();
        let auth_id = vm
            .dispatch_framework_method(&dex, "Landroid/net/Uri;", "getAuthority", &[0], &[uri_id])
            .unwrap();
        let scheme_id = vm
            .dispatch_framework_method(&dex, "Landroid/net/Uri;", "getScheme", &[0], &[uri_id])
            .unwrap();
        assert_eq!(vm.get_string_payload(auth_id).as_deref(), Some("org.example.provider"));
        assert_eq!(vm.get_string_payload(scheme_id).as_deref(), Some("content"));

        let intent_id = vm.allocate_object("Landroid/content/Intent;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "<init>", &[0], &[intent_id])
            .unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "setComponent", &[0, 1], &[intent_id, cn_id])
            .unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "setData", &[0, 1], &[intent_id, uri_id])
            .unwrap();
        let extracted = vm.extract_host_intent(intent_id).unwrap();
        assert_eq!(extracted.package_name.as_deref(), Some("org.example.app"));
        assert_eq!(extracted.component.as_deref(), Some(".SyncService"));
        assert_eq!(extracted.data_uri.as_deref(), Some("content://org.example.provider/rows"));
    }

    #[test]
    fn vm_checkbox_switch_progressbar_hint_append_and_viewgroup_children() {
        let mut vm = DalvikVmState::new();
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).expect("test DEX");

        let root_id = vm.allocate_object("Landroid/widget/LinearLayout;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "<init>", &[0], &[root_id]).unwrap();

        let cb_id = vm.allocate_object("Landroid/widget/CheckBox;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/CheckBox;", "<init>", &[0], &[cb_id]).unwrap();
        let cb_label = vm.allocate_string("Accept").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/CheckBox;", "setText", &[0, 1], &[cb_id, cb_label]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/CheckBox;", "setChecked", &[0, 1], &[cb_id, 1]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/widget/CheckBox;", "isChecked", &[0], &[cb_id]).unwrap(), 1);
        vm.dispatch_framework_method(&dex, "Landroid/widget/CheckBox;", "toggle", &[0], &[cb_id]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/widget/CheckBox;", "isChecked", &[0], &[cb_id]).unwrap(), 0);

        let sw_id = vm.allocate_object("Landroid/widget/Switch;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/Switch;", "<init>", &[0], &[sw_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/Switch;", "setChecked", &[0, 1], &[sw_id, 1]).unwrap();

        let pb_id = vm.allocate_object("Landroid/widget/ProgressBar;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/ProgressBar;", "<init>", &[0], &[pb_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/ProgressBar;", "setMax", &[0, 1], &[pb_id, 200]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/ProgressBar;", "setProgress", &[0, 1], &[pb_id, 250]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/widget/ProgressBar;", "getMax", &[0], &[pb_id]).unwrap(), 200);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/widget/ProgressBar;", "getProgress", &[0], &[pb_id]).unwrap(), 200);

        let ed_id = vm.allocate_object("Landroid/widget/EditText;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/EditText;", "<init>", &[0], &[ed_id]).unwrap();
        let hint_str = vm.allocate_string("Email").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/EditText;", "setHint", &[0, 1], &[ed_id, hint_str]).unwrap();
        let got_hint = vm.dispatch_framework_method(&dex, "Landroid/widget/EditText;", "getHint", &[0], &[ed_id]).unwrap();
        assert_eq!(vm.get_string_payload(got_hint).as_deref(), Some("Email"));
        let part1 = vm.allocate_string("a@").unwrap();
        let part2 = vm.allocate_string("b.io").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/EditText;", "setText", &[0, 1], &[ed_id, part1]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/EditText;", "append", &[0, 1], &[ed_id, part2]).unwrap();

        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "addView", &[0, 1], &[root_id, cb_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "addView", &[0, 1], &[root_id, sw_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "addView", &[0, 1], &[root_id, pb_id]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "addView", &[0, 1], &[root_id, ed_id]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "getChildCount", &[0], &[root_id]).unwrap(), 4);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "getChildAt", &[0, 1], &[root_id, 2]).unwrap(), pb_id);

        vm.dispatch_framework_method(&dex, "Landroid/app/Activity;", "setContentView", &[0, 1], &[0, root_id]).unwrap();
        let rendered = vm.content_view().expect("content view should build");
        let crate::view::ViewType::ViewGroup { children, .. } = &rendered.view_type else {
            panic!("expected ViewGroup");
        };
        assert_eq!(children.len(), 4);
        assert!(matches!(&children[0].view_type, crate::view::ViewType::CheckBox { text, checked: false, .. } if text == "Accept"));
        assert!(matches!(&children[1].view_type, crate::view::ViewType::Switch { checked: true, .. }));
        assert!(matches!(&children[2].view_type, crate::view::ViewType::ProgressBar { progress: 200, max: 200 }));
        assert!(matches!(&children[3].view_type, crate::view::ViewType::EditText { hint, text } if hint == "Email" && text == "a@b.io"));

        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "removeView", &[0, 1], &[root_id, sw_id]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "getChildCount", &[0], &[root_id]).unwrap(), 3);
        vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "removeAllViews", &[0], &[root_id]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/widget/LinearLayout;", "getChildCount", &[0], &[root_id]).unwrap(), 0);
    }

    #[test]
    fn kotlin_intrinsics_and_text_utils_bridges() {
        let mut vm = DalvikVmState::new();
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).expect("test DEX");

        let s1 = vm.allocate_string("abc").unwrap();
        let s2 = vm.allocate_string("abc").unwrap();
        let s_empty = vm.allocate_string("").unwrap();
        let param = vm.allocate_string("name").unwrap();

        assert_eq!(vm.dispatch_framework_method(&dex, "Lkotlin/jvm/internal/Intrinsics;", "checkNotNullParameter", &[0, 1], &[s1, param]).unwrap(), 0);
        assert!(vm.dispatch_framework_method(&dex, "Lkotlin/jvm/internal/Intrinsics;", "checkNotNullParameter", &[0, 1], &[0, param]).is_err());
        assert_eq!(vm.dispatch_framework_method(&dex, "Lkotlin/jvm/internal/Intrinsics;", "areEqual", &[0, 1], &[s1, s2]).unwrap(), 1);
        assert_eq!(vm.dispatch_framework_method(&dex, "Lkotlin/jvm/internal/Intrinsics;", "areEqual", &[0, 1], &[s1, s_empty]).unwrap(), 0);
        assert!(vm.dispatch_framework_method(&dex, "Lkotlin/jvm/internal/Intrinsics;", "throwUninitializedPropertyAccessException", &[0], &[param]).is_err());

        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/text/TextUtils;", "isEmpty", &[0], &[0]).unwrap(), 1);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/text/TextUtils;", "isEmpty", &[0], &[s_empty]).unwrap(), 1);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/text/TextUtils;", "isEmpty", &[0], &[s1]).unwrap(), 0);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/text/TextUtils;", "equals", &[0, 1], &[s1, s2]).unwrap(), 1);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/text/TextUtils;", "equals", &[0, 1], &[0, s1]).unwrap(), 0);
    }

    #[test]
    fn shared_preferences_persists_across_vm_restart_and_supports_float_get_all() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).expect("test DEX");
        let pkg = "org.interos.prefstest";
        let data_dir = alloc::format!("/data/data/{}", pkg);
        let caller = crate::vfs::AndroidCaller::app(2042, pkg, Vec::new());
        {
            let mut fs = crate::vfs::ANDROID_SANDBOX_FS.lock();
            fs.provision_app_sandbox(pkg);
        }

        // 1. First VM session writes prefs (including special chars and float) and commits
        {
            let mut vm = DalvikVmState::new();
            vm.set_caller_context(caller.clone());
            vm.private_data_dir = data_dir.clone();

            let name = vm.allocate_string("settings").unwrap();
            let sp = vm.dispatch_framework_method(&dex, "Landroid/content/Context;", "getSharedPreferences", &[0, 1, 2], &[0, name, 0]).unwrap();
            let ed = vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences;", "edit", &[0], &[sp]).unwrap();

            let k_str = vm.allocate_string("greeting=1\n2\\3").unwrap();
            let v_str = vm.allocate_string("hello=world\nok\\").unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences$Editor;", "putString", &[0, 1, 2], &[ed, k_str, v_str]).unwrap();

            let k_int = vm.allocate_string("count").unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences$Editor;", "putInt", &[0, 1, 2], &[ed, k_int, 42]).unwrap();

            let k_flt = vm.allocate_string("ratio").unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences$Editor;", "putFloat", &[0, 1, 2], &[ed, k_flt, 0.75f32.to_bits()]).unwrap();

            let k_bool = vm.allocate_string("dark").unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences$Editor;", "putBoolean", &[0, 1, 2], &[ed, k_bool, 1]).unwrap();

            assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences$Editor;", "commit", &[0], &[ed]).unwrap(), 1);
        }

        // 2. Fresh VM session reloads persisted values from VFS
        {
            let mut vm2 = DalvikVmState::new();
            vm2.set_caller_context(caller);
            vm2.private_data_dir = data_dir;

            let name = vm2.allocate_string("settings").unwrap();
            let sp = vm2.dispatch_framework_method(&dex, "Landroid/content/Context;", "getSharedPreferences", &[0, 1, 2], &[0, name, 0]).unwrap();

            let k_str = vm2.allocate_string("greeting=1\n2\\3").unwrap();
            let got_str = vm2.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences;", "getString", &[0, 1, 2], &[sp, k_str, 0]).unwrap();
            assert_eq!(vm2.get_string_payload(got_str).as_deref(), Some("hello=world\nok\\"));

            let k_int = vm2.allocate_string("count").unwrap();
            assert_eq!(vm2.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences;", "getInt", &[0, 1, 2], &[sp, k_int, 0]).unwrap(), 42);

            let k_flt = vm2.allocate_string("ratio").unwrap();
            assert_eq!(vm2.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences;", "getFloat", &[0, 1, 2], &[sp, k_flt, 0]).unwrap(), 0.75f32.to_bits());

            let k_bool = vm2.allocate_string("dark").unwrap();
            assert_eq!(vm2.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences;", "getBoolean", &[0, 1, 2], &[sp, k_bool, 0]).unwrap(), 1);

            let all_map = vm2.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences;", "getAll", &[0], &[sp]).unwrap();
            assert_eq!(vm2.dispatch_framework_method(&dex, "Ljava/util/HashMap;", "size", &[0], &[all_map]).unwrap(), 4);
        }
    }

    #[test]
    fn json_object_and_array_parse_query_mutate_and_fail_closed() {
        let mut vm = DalvikVmState::new();
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).expect("test DEX");

        // Parse nested JSON
        let raw = vm.allocate_string("{\"name\":\"InterOS\",\"ver\":2,\"ok\":true,\"items\":[\"a\",\"b\"]}").unwrap();
        let obj = vm.allocate_object("Lorg/json/JSONObject;").unwrap();
        vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "<init>", &[0, 1], &[obj, raw]).unwrap();

        let k_name = vm.allocate_string("name").unwrap();
        let k_ver = vm.allocate_string("ver").unwrap();
        let k_ok = vm.allocate_string("ok").unwrap();
        let k_items = vm.allocate_string("items").unwrap();
        let k_missing = vm.allocate_string("missing").unwrap();

        let got_name = vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "getString", &[0, 1], &[obj, k_name]).unwrap();
        assert_eq!(vm.get_string_payload(got_name).as_deref(), Some("InterOS"));
        assert_eq!(vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "getInt", &[0, 1], &[obj, k_ver]).unwrap(), 2);
        assert_eq!(vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "getBoolean", &[0, 1], &[obj, k_ok]).unwrap(), 1);
        assert_eq!(vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "has", &[0, 1], &[obj, k_items]).unwrap(), 1);
        assert_eq!(vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "isNull", &[0, 1], &[obj, k_missing]).unwrap(), 1);

        let arr = vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "getJSONArray", &[0, 1], &[obj, k_items]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Lorg/json/JSONArray;", "length", &[0], &[arr]).unwrap(), 2);
        let item1 = vm.dispatch_framework_method(&dex, "Lorg/json/JSONArray;", "getString", &[0, 1], &[arr, 1]).unwrap();
        assert_eq!(vm.get_string_payload(item1).as_deref(), Some("b"));

        // Mutate and serialize
        let k_extra = vm.allocate_string("extra").unwrap();
        let v_extra = vm.allocate_string("hello").unwrap();
        vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "put", &[0, 1, 2], &[obj, k_extra, v_extra]).unwrap();
        vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "remove", &[0, 1], &[obj, k_ok]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "length", &[0], &[obj]).unwrap(), 4);
        let serialized = vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "toString", &[0], &[obj]).unwrap();
        let s_str = vm.get_string_payload(serialized).unwrap();
        assert!(s_str.contains("\"extra\":\"hello\""));
        assert!(!s_str.contains("\"ok\""));

        // Fail-closed on invalid JSON and missing get* key
        assert!(vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "getString", &[0, 1], &[obj, k_missing]).is_err());
        let bad = vm.allocate_string("{bad json").unwrap();
        let bad_obj = vm.allocate_object("Lorg/json/JSONObject;").unwrap();
        assert!(vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "<init>", &[0, 1], &[bad_obj, bad]).is_err());
    }

    #[test]
    fn file_streams_persist_across_vm_restart_and_enforce_sandbox_isolation() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).expect("test DEX");
        let pkg_a = "org.interos.fileapp_a";
        let pkg_b = "org.interos.fileapp_b";
        let caller_a = crate::vfs::AndroidCaller::app(3001, pkg_a, Vec::new());
        let caller_b = crate::vfs::AndroidCaller::app(3002, pkg_b, Vec::new());
        {
            let mut fs = crate::vfs::ANDROID_SANDBOX_FS.lock();
            fs.provision_app_sandbox(pkg_a);
            fs.provision_app_sandbox(pkg_b);
        }

        let dir_path_str = alloc::format!("/data/data/{}/files/sub", pkg_a);
        let file_path_str = alloc::format!("/data/data/{}/files/sub/note.txt", pkg_a);

        // 1. App A creates directory + writes bytes via FileOutputStream
        {
            let mut vm = DalvikVmState::new();
            vm.set_caller_context(caller_a.clone());

            let dir_s = vm.allocate_string(&dir_path_str).unwrap();
            let dir_f = vm.allocate_object("Ljava/io/File;").unwrap();
            vm.dispatch_framework_method(&dex, "Ljava/io/File;", "<init>", &[0, 1], &[dir_f, dir_s]).unwrap();
            assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/io/File;", "mkdirs", &[0], &[dir_f]).unwrap(), 1);
            assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/io/File;", "isDirectory", &[0], &[dir_f]).unwrap(), 1);

            let file_s = vm.allocate_string(&file_path_str).unwrap();
            let file_f = vm.allocate_object("Ljava/io/File;").unwrap();
            vm.dispatch_framework_method(&dex, "Ljava/io/File;", "<init>", &[0, 1], &[file_f, file_s]).unwrap();
            let parent = vm.dispatch_framework_method(&dex, "Ljava/io/File;", "getParent", &[0], &[file_f]).unwrap();
            assert_eq!(vm.get_string_payload(parent).as_deref(), Some(dir_path_str.as_str()));

            let fos = vm.allocate_object("Ljava/io/FileOutputStream;").unwrap();
            vm.dispatch_framework_method(&dex, "Ljava/io/FileOutputStream;", "<init>", &[0, 1], &[fos, file_f]).unwrap();
            let payload_arr = vm.allocate_array("[B", 3).unwrap();
            if let Ok(arr_obj) = vm.get_object_mut(payload_arr) {
                arr_obj.array_elements = Some(alloc::vec![b'A' as u32, b'B' as u32, b'C' as u32]);
            }
            vm.dispatch_framework_method(&dex, "Ljava/io/FileOutputStream;", "write", &[0, 1], &[fos, payload_arr]).unwrap();
            vm.dispatch_framework_method(&dex, "Ljava/io/FileOutputStream;", "write", &[0, 1], &[fos, b'!' as u32]).unwrap();
            vm.dispatch_framework_method(&dex, "Ljava/io/FileOutputStream;", "close", &[0], &[fos]).unwrap();

            assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/io/File;", "canRead", &[0], &[file_f]).unwrap(), 1);
            assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/io/File;", "canWrite", &[0], &[file_f]).unwrap(), 1);
            assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/io/File;", "length", &[0], &[file_f]).unwrap(), 4);
        }

        // 2. Fresh App A VM reads back persisted bytes via FileInputStream
        {
            let mut vm2 = DalvikVmState::new();
            vm2.set_caller_context(caller_a);

            let file_s = vm2.allocate_string(&file_path_str).unwrap();
            let fis = vm2.allocate_object("Ljava/io/FileInputStream;").unwrap();
            vm2.dispatch_framework_method(&dex, "Ljava/io/FileInputStream;", "<init>", &[0, 1], &[fis, file_s]).unwrap();
            assert_eq!(vm2.dispatch_framework_method(&dex, "Ljava/io/FileInputStream;", "available", &[0], &[fis]).unwrap(), 4);
            assert_eq!(vm2.dispatch_framework_method(&dex, "Ljava/io/FileInputStream;", "read", &[0], &[fis]).unwrap(), b'A' as u32);
            let buf = vm2.allocate_array("[B", 4).unwrap();
            assert_eq!(vm2.dispatch_framework_method(&dex, "Ljava/io/FileInputStream;", "read", &[0, 1], &[fis, buf]).unwrap(), 3);
            let elems = vm2.get_object(buf).unwrap().array_elements.as_ref().unwrap().clone();
            assert_eq!(&elems[..3], &[b'B' as u32, b'C' as u32, b'!' as u32]);
            assert_eq!(vm2.dispatch_framework_method(&dex, "Ljava/io/FileInputStream;", "read", &[0], &[fis]).unwrap(), (-1i32) as u32);
            vm2.dispatch_framework_method(&dex, "Ljava/io/FileInputStream;", "close", &[0], &[fis]).unwrap();
        }

        // 3. App B cannot open App A's private file for read or write
        {
            let mut vm_b = DalvikVmState::new();
            vm_b.set_caller_context(caller_b);
            let file_s = vm_b.allocate_string(&file_path_str).unwrap();
            let fis_b = vm_b.allocate_object("Ljava/io/FileInputStream;").unwrap();
            assert!(vm_b.dispatch_framework_method(&dex, "Ljava/io/FileInputStream;", "<init>", &[0, 1], &[fis_b, file_s]).is_err());
            let fos_b = vm_b.allocate_object("Ljava/io/FileOutputStream;").unwrap();
            assert!(vm_b.dispatch_framework_method(&dex, "Ljava/io/FileOutputStream;", "<init>", &[0, 1], &[fos_b, file_s]).is_err());
        }
    }

    #[test]
    fn sqlite_open_helper_crud_transactions_cursor_and_persistence() {
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).expect("test DEX");
        let pkg = "org.interos.sqlapp";
        let data_dir = alloc::format!("/data/data/{}", pkg);
        let caller = crate::vfs::AndroidCaller::app(4001, pkg, Vec::new());
        {
            let mut fs = crate::vfs::ANDROID_SANDBOX_FS.lock();
            fs.provision_app_sandbox(pkg);
        }

        // 1. First VM: SQLiteOpenHelper -> CREATE TABLE -> insert(ContentValues) -> transaction rollback -> update -> delete
        {
            let mut vm = DalvikVmState::new();
            vm.set_caller_context(caller.clone());
            vm.private_data_dir = data_dir.clone();

            let db_name = vm.allocate_string("notes.db").unwrap();
            let helper = vm.allocate_object("Landroid/database/sqlite/SQLiteOpenHelper;").unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteOpenHelper;", "<init>", &[0, 1, 2, 3, 4], &[helper, 0, db_name, 0, 2]).unwrap();
            let db = vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteOpenHelper;", "getWritableDatabase", &[0], &[helper]).unwrap();
            assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "getVersion", &[0], &[db]).unwrap(), 2);

            let create_sql = vm.allocate_string("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, title TEXT, score INTEGER)").unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "execSQL", &[0, 1], &[db, create_sql]).unwrap();

            let tbl = vm.allocate_string("notes").unwrap();
            let cv1 = vm.allocate_object("Landroid/content/ContentValues;").unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/content/ContentValues;", "<init>", &[0], &[cv1]).unwrap();
            let k_id = vm.allocate_string("id").unwrap();
            let k_title = vm.allocate_string("title").unwrap();
            let k_score = vm.allocate_string("score").unwrap();
            let v_t1 = vm.allocate_string("Alpha").unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/content/ContentValues;", "put", &[0, 1, 2], &[cv1, k_id, 101]).unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/content/ContentValues;", "put", &[0, 1, 2], &[cv1, k_title, v_t1]).unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/content/ContentValues;", "put", &[0, 1, 2], &[cv1, k_score, 10]).unwrap();
            assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "insert", &[0, 1, 2, 3], &[db, tbl, 0, cv1]).unwrap(), 1);

            let ins_sql = vm.allocate_string("INSERT INTO notes (id, title, score) VALUES (202, 'Beta', 20)").unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "execSQL", &[0, 1], &[db, ins_sql]).unwrap();

            // Rolled-back transaction must not persist
            vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "beginTransaction", &[0], &[db]).unwrap();
            assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "inTransaction", &[0], &[db]).unwrap(), 1);
            let tmp_sql = vm.allocate_string("INSERT INTO notes (id, title, score) VALUES (99, 'Temp', 99)").unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "execSQL", &[0, 1], &[db, tmp_sql]).unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "endTransaction", &[0], &[db]).unwrap();

            // Update row 101 score -> 15, delete row 202
            let cv_upd = vm.allocate_object("Landroid/content/ContentValues;").unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/content/ContentValues;", "<init>", &[0], &[cv_upd]).unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/content/ContentValues;", "put", &[0, 1, 2], &[cv_upd, k_score, 15]).unwrap();
            let where_id1 = vm.allocate_string("id=101").unwrap();
            assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "update", &[0, 1, 2, 3, 4], &[db, tbl, cv_upd, where_id1, 0]).unwrap(), 1);
            let where_id2 = vm.allocate_string("id=202").unwrap();
            assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "delete", &[0, 1, 2, 3], &[db, tbl, where_id2, 0]).unwrap(), 1);
        }

        // 2. Fresh VM: reopen notes.db via Context.openOrCreateDatabase and verify Cursor
        {
            let mut vm2 = DalvikVmState::new();
            vm2.set_caller_context(caller);
            vm2.private_data_dir = data_dir;

            let db_name = vm2.allocate_string("notes.db").unwrap();
            let db = vm2.dispatch_framework_method(&dex, "Landroid/content/Context;", "openOrCreateDatabase", &[0, 1, 2, 3], &[0, db_name, 0, 0]).unwrap();
            assert_eq!(vm2.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "getVersion", &[0], &[db]).unwrap(), 2);

            let raw_sql = vm2.allocate_string("SELECT id, title, score FROM notes").unwrap();
            let cursor = vm2.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "rawQuery", &[0, 1, 2], &[db, raw_sql, 0]).unwrap();
            assert_eq!(vm2.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "getCount", &[0], &[cursor]).unwrap(), 1);
            assert_eq!(vm2.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "getColumnCount", &[0], &[cursor]).unwrap(), 3);
            assert_eq!(vm2.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "moveToFirst", &[0], &[cursor]).unwrap(), 1);

            let col_title = vm2.allocate_string("title").unwrap();
            let col_score = vm2.allocate_string("score").unwrap();
            let idx_title = vm2.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "getColumnIndex", &[0, 1], &[cursor, col_title]).unwrap();
            let idx_score = vm2.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "getColumnIndex", &[0, 1], &[cursor, col_score]).unwrap();
            let got_title = vm2.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "getString", &[0, 1], &[cursor, idx_title]).unwrap();
            let got_score = vm2.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "getInt", &[0, 1], &[cursor, idx_score]).unwrap();
            assert_eq!(vm2.get_string_payload(got_title).as_deref(), Some("Alpha"));
            assert_eq!(got_score, 15);
            assert_eq!(vm2.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "moveToNext", &[0], &[cursor]).unwrap(), 0);
            vm2.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "close", &[0], &[cursor]).unwrap();
        }
    }

    #[test]
    fn http_url_connection_enforces_internet_permission_ssrf_and_transport_roundtrip() {
        struct MockHttpTransport {
            last_req: Option<HttpRequest>,
        }
        impl HttpTransport for MockHttpTransport {
            fn execute(&mut self, req: &HttpRequest) -> Result<HttpResponse, DalvikVmError> {
                self.last_req = Some(req.clone());
                let mut headers = BTreeMap::new();
                headers.insert(String::from("Content-Type"), String::from("application/json"));
                Ok(HttpResponse {
                    status_code: 201,
                    headers,
                    body: b"{\"ok\":true}".to_vec(),
                })
            }
        }

        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).expect("test DEX");

        // 1. Denied without android.permission.INTERNET
        let mut vm = DalvikVmState::new();
        let url_s = vm.allocate_string("https://api.example.com/v1/items?q=1").unwrap();
        let url_obj = vm.allocate_object("Ljava/net/URL;").unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/net/URL;", "<init>", &[0, 1], &[url_obj, url_s]).unwrap();
        assert_eq!(
            vm.dispatch_framework_method(&dex, "Ljava/net/URL;", "openConnection", &[0], &[url_obj]),
            Err(DalvikVmError::SecurityViolationForbiddenApi)
        );

        // 2. Grant INTERNET: SSRF hosts and non-HTTP schemes are still blocked; missing transport fails closed
        vm.granted_permissions.insert(String::from("android.permission.INTERNET"));
        for blocked in ["http://127.0.0.1:8080/admin", "http://169.254.169.254/latest", "http://localhost/x", "file:///etc/passwd"] {
            let bs = vm.allocate_string(blocked).unwrap();
            let bu = vm.allocate_object("Ljava/net/URL;").unwrap();
            vm.dispatch_framework_method(&dex, "Ljava/net/URL;", "<init>", &[0, 1], &[bu, bs]).unwrap();
            assert_eq!(
                vm.dispatch_framework_method(&dex, "Ljava/net/URL;", "openConnection", &[0], &[bu]),
                Err(DalvikVmError::SecurityViolationForbiddenApi)
            );
        }

        let conn_no_tx = vm.dispatch_framework_method(&dex, "Ljava/net/URL;", "openConnection", &[0], &[url_obj]).unwrap();
        assert!(vm.dispatch_framework_method(&dex, "Ljava/net/HttpURLConnection;", "getResponseCode", &[0], &[conn_no_tx]).is_err());

        // 3. With HttpTransport installed: POST + header + body + responseCode + getInputStream
        vm.set_http_transport(alloc::boxed::Box::new(MockHttpTransport { last_req: None }));
        let conn = vm.dispatch_framework_method(&dex, "Ljava/net/URL;", "openConnection", &[0], &[url_obj]).unwrap();
        let m_post = vm.allocate_string("POST").unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/net/HttpURLConnection;", "setRequestMethod", &[0, 1], &[conn, m_post]).unwrap();
        let hk = vm.allocate_string("Authorization").unwrap();
        let hv = vm.allocate_string("Bearer tok").unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/net/HttpURLConnection;", "setRequestProperty", &[0, 1, 2], &[conn, hk, hv]).unwrap();
        let os = vm.dispatch_framework_method(&dex, "Ljava/net/HttpURLConnection;", "getOutputStream", &[0], &[conn]).unwrap();
        let body_arr = vm.allocate_array("[B", 2).unwrap();
        if let Ok(bo) = vm.get_object_mut(body_arr) {
            bo.array_elements = Some(alloc::vec![b'h' as u32, b'i' as u32]);
        }
        vm.dispatch_framework_method(&dex, "Ljava/io/ByteArrayOutputStream;", "write", &[0, 1], &[os, body_arr]).unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/io/ByteArrayOutputStream;", "close", &[0], &[os]).unwrap();

        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/net/HttpURLConnection;", "getResponseCode", &[0], &[conn]).unwrap(), 201);
        let ct_key = vm.allocate_string("content-type").unwrap();
        let ct_val = vm.dispatch_framework_method(&dex, "Ljava/net/HttpURLConnection;", "getHeaderField", &[0, 1], &[conn, ct_key]).unwrap();
        assert_eq!(vm.get_string_payload(ct_val).as_deref(), Some("application/json"));

        let ins = vm.dispatch_framework_method(&dex, "Ljava/net/HttpURLConnection;", "getInputStream", &[0], &[conn]).unwrap();
        let rbuf = vm.allocate_array("[B", 16).unwrap();
        let n = vm.dispatch_framework_method(&dex, "Ljava/io/ByteArrayInputStream;", "read", &[0, 1], &[ins, rbuf]).unwrap();
        assert_eq!(n, 11);
        let read_bytes: Vec<u8> = vm.get_object(rbuf).unwrap().array_elements.as_ref().unwrap()[..11].iter().map(|&v| v as u8).collect();
        assert_eq!(&read_bytes, b"{\"ok\":true}");
    }

    #[test]
    fn looper_and_handler_post_delayed_and_pump_dispatches_in_order() {
        let dex_bytes = create_test_dex("Lorg/interos/MyRunnable;", "run", "ran");
        // Set return-void on MyRunnable.run (0x0e00) and verify dispatch via Handler.postDelayed
        let mut vm = DalvikVmState::new();
        let dex = DexPackage::parse(&dex_bytes).expect("test DEX");

        let looper = vm.dispatch_framework_method(&dex, "Landroid/os/Looper;", "getMainLooper", &[], &[]).unwrap();
        let handler = vm.allocate_object("Landroid/os/Handler;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "<init>", &[0, 1], &[handler, looper]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "getLooper", &[0], &[handler]).unwrap(), looper);

        let r1 = vm.allocate_object("Lorg/interos/MyRunnable;").unwrap();
        let r2 = vm.allocate_object("Lorg/interos/MyRunnable;").unwrap();
        // r2 posted immediately, r1 delayed by 50 ticks
        vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "postDelayed", &[0, 1, 2, 3], &[handler, r1, 50, 0]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "post", &[0, 1], &[handler, r2]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "sendEmptyMessage", &[0, 1], &[handler, 7]).unwrap();

        assert_eq!(vm.pump_looper(&dex).unwrap(), 2); // r2 + msg 7 due at tick 0; r1 still queued
        assert_eq!(vm.main_looper.queue.len(), 1);
        vm.now_ticks = 50;
        assert_eq!(vm.pump_looper(&dex).unwrap(), 1); // r1 now due
        assert_eq!(vm.main_looper.messages_dispatched, 3);
    }

    #[test]
    fn sparse_array_array_map_and_kotlin_pair_triple_roundtrip() {
        let mut vm = DalvikVmState::new();
        let dex_bytes = create_test_dex("Lorg/interos/Test;", "onCreate", "test");
        let dex = DexPackage::parse(&dex_bytes).expect("test DEX");

        // SparseArray
        let sa = vm.allocate_object("Landroid/util/SparseArray;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/util/SparseArray;", "<init>", &[0], &[sa]).unwrap();
        let v10 = vm.allocate_string("ten").unwrap();
        let v20 = vm.allocate_string("twenty").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/util/SparseArray;", "put", &[0, 1, 2], &[sa, 10, v10]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/util/SparseArray;", "append", &[0, 1, 2], &[sa, 20, v20]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/util/SparseArray;", "size", &[0], &[sa]).unwrap(), 2);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/util/SparseArray;", "get", &[0, 1], &[sa, 10]).unwrap(), v10);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/util/SparseArray;", "indexOfKey", &[0, 1], &[sa, 20]).unwrap(), 1);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/util/SparseArray;", "keyAt", &[0, 1], &[sa, 0]).unwrap(), 10);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/util/SparseArray;", "valueAt", &[0, 1], &[sa, 1]).unwrap(), v20);
        vm.dispatch_framework_method(&dex, "Landroid/util/SparseArray;", "remove", &[0, 1], &[sa, 10]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/util/SparseArray;", "size", &[0], &[sa]).unwrap(), 1);

        // ArrayMap (matches equivalent String key objects)
        let am = vm.allocate_object("Landroid/util/ArrayMap;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/util/ArrayMap;", "<init>", &[0], &[am]).unwrap();
        let k1 = vm.allocate_string("mode").unwrap();
        let k1_dup = vm.allocate_string("mode").unwrap();
        let val_fast = vm.allocate_string("fast").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/util/ArrayMap;", "put", &[0, 1, 2], &[am, k1, val_fast]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/util/ArrayMap;", "containsKey", &[0, 1], &[am, k1_dup]).unwrap(), 1);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/util/ArrayMap;", "get", &[0, 1], &[am, k1_dup]).unwrap(), val_fast);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/util/ArrayMap;", "valueAt", &[0, 1], &[am, 0]).unwrap(), val_fast);

        // Kotlin Pair & Triple
        let pair = vm.allocate_object("Lkotlin/Pair;").unwrap();
        vm.dispatch_framework_method(&dex, "Lkotlin/Pair;", "<init>", &[0, 1, 2], &[pair, k1, val_fast]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Lkotlin/Pair;", "component1", &[0], &[pair]).unwrap(), k1);
        assert_eq!(vm.dispatch_framework_method(&dex, "Lkotlin/Pair;", "component2", &[0], &[pair]).unwrap(), val_fast);
        let ps = vm.dispatch_framework_method(&dex, "Lkotlin/Pair;", "toString", &[0], &[pair]).unwrap();
        assert_eq!(vm.get_string_payload(ps).as_deref(), Some("(mode, fast)"));

        let triple = vm.allocate_object("Lkotlin/Triple;").unwrap();
        vm.dispatch_framework_method(&dex, "Lkotlin/Triple;", "<init>", &[0, 1, 2, 3], &[triple, k1, val_fast, v10]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Lkotlin/Triple;", "component3", &[0], &[triple]).unwrap(), v10);
        let ts = vm.dispatch_framework_method(&dex, "Lkotlin/Triple;", "toString", &[0], &[triple]).unwrap();
        assert_eq!(vm.get_string_payload(ts).as_deref(), Some("(mode, fast, ten)"));
    }

    #[test]
    fn list_view_array_adapter_and_item_click_listener_sync_and_dispatch() {
        let mut vm = DalvikVmState::new();
        let dex_bytes = create_test_dex("Lorg/interos/ItemListener;", "onItemClick", "clicked");
        let dex = DexPackage::parse(&dex_bytes).expect("item listener DEX");

        let lv_id = vm.allocate_object("Landroid/widget/ListView;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/ListView;", "<init>", &[0], &[lv_id]).unwrap();

        let adapter_id = vm.allocate_object("Landroid/widget/ArrayAdapter;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/ArrayAdapter;", "<init>", &[0, 1, 2], &[adapter_id, 0, 0]).unwrap();
        let s0 = vm.allocate_string("Item A").unwrap();
        let s1 = vm.allocate_string("Item B").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/ArrayAdapter;", "add", &[0, 1], &[adapter_id, s0]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/ArrayAdapter;", "add", &[0, 1], &[adapter_id, s1]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/widget/ArrayAdapter;", "getCount", &[0], &[adapter_id]).unwrap(), 2);
        let got_1 = vm.dispatch_framework_method(&dex, "Landroid/widget/ArrayAdapter;", "getItem", &[0, 1], &[adapter_id, 1]).unwrap();
        assert_eq!(vm.get_string_payload(got_1).as_deref(), Some("Item B"));

        vm.dispatch_framework_method(&dex, "Landroid/widget/ListView;", "setAdapter", &[0, 1], &[lv_id, adapter_id]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/widget/ListView;", "getAdapter", &[0], &[lv_id]).unwrap(), adapter_id);

        let listener = vm.allocate_object("Lorg/interos/ItemListener;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/ListView;", "setOnItemClickListener", &[0, 1], &[lv_id, listener]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/widget/ListView;", "performItemClick", &[0, 1, 2, 3], &[lv_id, 0, 1, 0]).unwrap(), 1);

        // Mutate adapter + notifyDataSetChanged -> refreshes ListView children
        let s2 = vm.allocate_string("Item C").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/ArrayAdapter;", "add", &[0, 1], &[adapter_id, s2]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/ArrayAdapter;", "notifyDataSetChanged", &[0], &[adapter_id]).unwrap();

        vm.dispatch_framework_method(&dex, "Landroid/app/Activity;", "setContentView", &[0, 1], &[0, lv_id]).unwrap();
        let rendered = vm.content_view().expect("content view should build");
        assert!(rendered.on_item_click_callback.is_some());
        let crate::view::ViewType::ViewGroup { kind: crate::view::ViewGroupKind::ListView, children } = &rendered.view_type else {
            panic!("expected ListView");
        };
        assert_eq!(children.len(), 3);
        assert!(matches!(&children[2].view_type, crate::view::ViewType::TextView { text, .. } if text == "Item C"));

        vm.dispatch_framework_method(&dex, "Landroid/widget/ArrayAdapter;", "clear", &[0], &[adapter_id]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/widget/ArrayAdapter;", "getCount", &[0], &[adapter_id]).unwrap(), 0);
    }

    #[test]
    fn sqlite_raw_query_order_limit_cursor_and_shared_prefs_vfs_roundtrip() {
        let pkg = "org.interos.sqlprefs.test";
        {
            let mut fs = crate::vfs::ANDROID_SANDBOX_FS.lock();
            fs.provision_app_sandbox(pkg);
        }

        let dex_bytes = create_test_dex("Lorg/interos/Main;", "onCreate", "ok");
        let dex = DexPackage::parse(&dex_bytes).unwrap();
        let caller = crate::vfs::AndroidCaller::app(2043, pkg, Vec::new());
        let priv_dir = alloc::format!("/data/data/{}", pkg);

        let mut vm = DalvikVmState::new();
        vm.set_caller_context(caller.clone());
        vm.private_data_dir = priv_dir.clone();

        // 1. SQLiteDatabase: execSQL + rawQuery with WHERE ? + ORDER BY DESC + LIMIT -> Cursor traversal
        let db_name = vm.allocate_string("scores.db").unwrap();
        let db = vm
            .dispatch_framework_method(&dex, "Landroid/content/Context;", "openOrCreateDatabase", &[0, 1, 2, 3], &[0, db_name, 0, 0])
            .unwrap();
        let create_sql = vm.allocate_string("CREATE TABLE players (name TEXT, score INTEGER)").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "execSQL", &[0, 1], &[db, create_sql]).unwrap();
        for stmt in [
            "INSERT INTO players (name, score) VALUES ('alice', 10)",
            "INSERT INTO players (name, score) VALUES ('bob', 50)",
            "INSERT INTO players (name, score) VALUES ('carol', 30)",
        ] {
            let s = vm.allocate_string(stmt).unwrap();
            vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "execSQL", &[0, 1], &[db, s]).unwrap();
        }
        let raw_sql = vm
            .allocate_string("SELECT name, score FROM players WHERE score >= ? ORDER BY score DESC LIMIT 2")
            .unwrap();
        let sel_args = vm.allocate_array("[Ljava/lang/String;", 1).unwrap();
        let min_score = vm.allocate_string("20").unwrap();
        vm.set_array_element(sel_args, 0, min_score).unwrap();
        let cursor = vm
            .dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "rawQuery", &[0, 1, 2], &[db, raw_sql, sel_args])
            .unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "getCount", &[0], &[cursor]).unwrap(), 2);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "moveToFirst", &[0], &[cursor]).unwrap(), 1);
        let n0 = vm.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "getString", &[0, 1], &[cursor, 0]).unwrap();
        assert_eq!(vm.get_string_payload(n0).as_deref(), Some("bob"));
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "getInt", &[0, 1], &[cursor, 1]).unwrap(), 50);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "moveToNext", &[0], &[cursor]).unwrap(), 1);
        let n1 = vm.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "getString", &[0, 1], &[cursor, 0]).unwrap();
        assert_eq!(vm.get_string_payload(n1).as_deref(), Some("carol"));
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "getInt", &[0, 1], &[cursor, 1]).unwrap(), 30);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/database/Cursor;", "moveToNext", &[0], &[cursor]).unwrap(), 0);

        // Negative: closed DB rawQuery fails with IllegalStateException
        vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "close", &[0], &[db]).unwrap();
        assert!(matches!(
            vm.dispatch_framework_method(&dex, "Landroid/database/sqlite/SQLiteDatabase;", "rawQuery", &[0, 1, 2], &[db, raw_sql, 0]),
            Err(DalvikVmError::UnhandledException(_))
        ));

        // 2. SharedPreferences: putString/putInt/putBoolean + apply -> persisted in VFS sandbox & loaded by fresh VM
        let sp_name = vm.allocate_string("user_prefs").unwrap();
        let sp = vm.dispatch_framework_method(&dex, "Landroid/content/Context;", "getSharedPreferences", &[0, 1, 2], &[0, sp_name, 0]).unwrap();
        let ed = vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences;", "edit", &[0], &[sp]).unwrap();
        let k_s = vm.allocate_string("theme").unwrap();
        let v_s = vm.allocate_string("dark").unwrap();
        let k_i = vm.allocate_string("launches").unwrap();
        let k_b = vm.allocate_string("onboarded").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences$Editor;", "putString", &[0, 1, 2], &[ed, k_s, v_s]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences$Editor;", "putInt", &[0, 1, 2], &[ed, k_i, 3]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences$Editor;", "putBoolean", &[0, 1, 2], &[ed, k_b, 1]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences$Editor;", "apply", &[0], &[ed]).unwrap();

        // Negative: path traversal preference name cannot resolve a VFS path
        assert!(vm.shared_prefs_path("../escape").is_none());

        let mut vm2 = DalvikVmState::new();
        vm2.set_caller_context(caller);
        vm2.private_data_dir = priv_dir;
        let sp2_name = vm2.allocate_string("user_prefs").unwrap();
        let sp2 = vm2.dispatch_framework_method(&dex, "Landroid/content/Context;", "getSharedPreferences", &[0, 1, 2], &[0, sp2_name, 0]).unwrap();
        let k2_s = vm2.allocate_string("theme").unwrap();
        let k2_i = vm2.allocate_string("launches").unwrap();
        let k2_b = vm2.allocate_string("onboarded").unwrap();
        let got_s = vm2.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences;", "getString", &[0, 1, 2], &[sp2, k2_s, 0]).unwrap();
        assert_eq!(vm2.get_string_payload(got_s).as_deref(), Some("dark"));
        assert_eq!(vm2.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences;", "getInt", &[0, 1, 2], &[sp2, k2_i, 0]).unwrap(), 3);
        assert_eq!(vm2.dispatch_framework_method(&dex, "Landroid/content/SharedPreferences;", "getBoolean", &[0, 1, 2], &[sp2, k2_b, 0]).unwrap(), 1);
    }

    #[test]
    fn kotlin_intrinsics_arrays_collections_and_view_state_methods() {
        let mut vm = DalvikVmState::new();
        let dex_bytes = create_test_dex("Lorg/interos/Main;", "onCreate", "ok");
        let dex = DexPackage::parse(&dex_bytes).unwrap();

        // 1. Kotlin Intrinsics: stringPlus, compare, checkParameterIsNotNull, throwNpe
        let prefix = vm.allocate_string("v=").unwrap();
        let plus_id = vm.dispatch_framework_method(&dex, "Lkotlin/jvm/internal/Intrinsics;", "stringPlus", &[0, 1], &[prefix, 7]).unwrap();
        assert_eq!(vm.get_string_payload(plus_id).as_deref(), Some("v=7"));
        assert_eq!(vm.dispatch_framework_method(&dex, "Lkotlin/jvm/internal/Intrinsics;", "compare", &[0, 1], &[3, 9]).unwrap(), (-1i32) as u32);
        assert!(vm.dispatch_framework_method(&dex, "Lkotlin/jvm/internal/Intrinsics;", "checkParameterIsNotNull", &[0, 1], &[0, prefix]).is_err());
        assert!(vm.dispatch_framework_method(&dex, "Lkotlin/jvm/internal/Intrinsics;", "throwNpe", &[], &[]).is_err());

        // 2. Arrays & Collections
        let arr = vm.allocate_array("[Ljava/lang/String;", 2).unwrap();
        let sb = vm.allocate_string("beta").unwrap();
        let sa = vm.allocate_string("alpha").unwrap();
        vm.set_array_element(arr, 0, sb).unwrap();
        vm.set_array_element(arr, 1, sa).unwrap();
        let arr_str = vm.dispatch_framework_method(&dex, "Ljava/util/Arrays;", "toString", &[0], &[arr]).unwrap();
        assert_eq!(vm.get_string_payload(arr_str).as_deref(), Some("[beta, alpha]"));
        let copy_arr = vm.dispatch_framework_method(&dex, "Ljava/util/Arrays;", "copyOf", &[0, 1], &[arr, 3]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/Arrays;", "equals", &[0, 1], &[arr, copy_arr]).unwrap(), 0);

        let list = vm.dispatch_framework_method(&dex, "Ljava/util/Arrays;", "asList", &[0], &[arr]).unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/util/Collections;", "sort", &[0], &[list]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "get", &[0, 1], &[list, 0]).unwrap(), sa);
        vm.dispatch_framework_method(&dex, "Ljava/util/Collections;", "reverse", &[0], &[list]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "get", &[0, 1], &[list, 0]).unwrap(), sb);
        let empty = vm.dispatch_framework_method(&dex, "Ljava/util/Collections;", "emptyList", &[], &[]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/util/ArrayList;", "size", &[0], &[empty]).unwrap(), 0);
        assert!(vm.dispatch_framework_method(&dex, "Ljava/util/Arrays;", "copyOf", &[0, 1], &[arr, (-1i32) as u32]).is_err());
        assert!(vm.dispatch_framework_method(&dex, "Ljava/util/Collections;", "sort", &[0], &[0]).is_err());

        // 3. View tag/enabled/clickable/alpha + EditText selection
        let btn = vm.allocate_object("Landroid/widget/Button;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/widget/Button;", "<init>", &[0, 1], &[btn, 0]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/widget/Button;", "isEnabled", &[0], &[btn]).unwrap(), 1);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/widget/Button;", "isClickable", &[0], &[btn]).unwrap(), 1);
        vm.dispatch_framework_method(&dex, "Landroid/view/View;", "setEnabled", &[0, 1], &[btn, 0]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/view/View;", "isEnabled", &[0], &[btn]).unwrap(), 0);
        vm.dispatch_framework_method(&dex, "Landroid/view/View;", "setTag", &[0, 1], &[btn, sa]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/view/View;", "getTag", &[0], &[btn]).unwrap(), sa);
        vm.dispatch_framework_method(&dex, "Landroid/view/View;", "setAlpha", &[0, 1], &[btn, 0.5f32.to_bits()]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/view/View;", "getAlpha", &[0], &[btn]).unwrap(), 0.5f32.to_bits());
        assert!(vm.dispatch_framework_method(&dex, "Landroid/view/View;", "getTag", &[0], &[0]).is_err());
    }

    #[test]
    fn handler_looper_json_object_and_array_extensions() {
        let mut vm = DalvikVmState::new();
        let dex_bytes = create_test_dex("Lorg/interos/Main;", "onCreate", "ok");
        let dex = DexPackage::parse(&dex_bytes).unwrap();

        // 1. Looper + Handler message/callback lifecycle + null guards
        let looper = vm.dispatch_framework_method(&dex, "Landroid/os/Looper;", "getMainLooper", &[], &[]).unwrap();
        assert_ne!(looper, 0);
        let handler = vm.allocate_object("Landroid/os/Handler;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "<init>", &[0, 1], &[handler, looper]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "getLooper", &[0], &[handler]).unwrap(), looper);

        let msg = vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "obtainMessage", &[0, 1, 2, 3], &[handler, 42, 7, 9]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "sendMessage", &[0, 1], &[handler, msg]).unwrap(), 1);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "hasMessages", &[0, 1], &[handler, 42]).unwrap(), 1);
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "hasMessages", &[0, 1], &[handler, 99]).unwrap(), 0);

        let runnable = vm.allocate_object("Ljava/lang/Object;").unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "postDelayed", &[0, 1, 2, 3], &[handler, runnable, 10, 0]).unwrap(), 1);
        vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "removeCallbacks", &[0, 1], &[handler, runnable]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "hasMessages", &[0, 1], &[handler, 42]).unwrap(), 1);
        vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "removeCallbacksAndMessages", &[0, 1], &[handler, 0]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "hasMessages", &[0, 1], &[handler, 42]).unwrap(), 0);

        assert!(vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "post", &[0, 1], &[handler, 0]).is_err());
        assert!(vm.dispatch_framework_method(&dex, "Landroid/os/Handler;", "sendMessage", &[0, 1], &[handler, 0]).is_err());

        // 2. JSONObject length/names/remove & JSONArray remove
        let json_s = vm.allocate_string("{\"a\":\"one\",\"b\":2}").unwrap();
        let jo = vm.allocate_object("Lorg/json/JSONObject;").unwrap();
        vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "<init>", &[0, 1], &[jo, json_s]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "length", &[0], &[jo]).unwrap(), 2);
        let names = vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "names", &[0], &[jo]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Lorg/json/JSONArray;", "length", &[0], &[names]).unwrap(), 2);
        let key_a = vm.allocate_string("a").unwrap();
        let removed_a = vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "remove", &[0, 1], &[jo, key_a]).unwrap();
        assert_eq!(vm.get_string_payload(removed_a).as_deref(), Some("one"));
        assert_eq!(vm.dispatch_framework_method(&dex, "Lorg/json/JSONObject;", "length", &[0], &[jo]).unwrap(), 1);

        let arr_s = vm.allocate_string("[\"x\",\"y\"]").unwrap();
        let ja = vm.allocate_object("Lorg/json/JSONArray;").unwrap();
        vm.dispatch_framework_method(&dex, "Lorg/json/JSONArray;", "<init>", &[0, 1], &[ja, arr_s]).unwrap();
        let removed_0 = vm.dispatch_framework_method(&dex, "Lorg/json/JSONArray;", "remove", &[0, 1], &[ja, 0]).unwrap();
        assert_eq!(vm.get_string_payload(removed_0).as_deref(), Some("x"));
        assert_eq!(vm.dispatch_framework_method(&dex, "Lorg/json/JSONArray;", "length", &[0], &[ja]).unwrap(), 1);
    }

    #[test]
    fn http_error_stream_and_notification_manager_enforce_permissions() {
        struct ErrorHttpTransport;
        impl HttpTransport for ErrorHttpTransport {
            fn execute(&mut self, _req: &HttpRequest) -> Result<HttpResponse, DalvikVmError> {
                Ok(HttpResponse {
                    status_code: 404,
                    headers: BTreeMap::new(),
                    body: b"not-found".to_vec(),
                })
            }
        }

        let dex_bytes = create_test_dex("Lorg/interos/Main;", "onCreate", "ok");
        let dex = DexPackage::parse(&dex_bytes).unwrap();

        // 1. HttpURLConnection.getErrorStream returns error body on HTTP >= 400
        let mut vm = DalvikVmState::new();
        vm.granted_permissions.insert(String::from("android.permission.INTERNET"));
        vm.set_http_transport(alloc::boxed::Box::new(ErrorHttpTransport));
        let url_id = vm.allocate_object("Ljava/net/URL;").unwrap();
        let url_s = vm.allocate_string("https://example.com/missing").unwrap();
        vm.dispatch_framework_method(&dex, "Ljava/net/URL;", "<init>", &[0, 1], &[url_id, url_s]).unwrap();
        let conn = vm.dispatch_framework_method(&dex, "Ljava/net/URL;", "openConnection", &[0], &[url_id]).unwrap();
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/net/HttpURLConnection;", "getResponseCode", &[0], &[conn]).unwrap(), 404);
        let es = vm.dispatch_framework_method(&dex, "Ljava/net/HttpURLConnection;", "getErrorStream", &[0], &[conn]).unwrap();
        assert_ne!(es, 0);
        assert_eq!(vm.dispatch_framework_method(&dex, "Ljava/io/ByteArrayInputStream;", "read", &[0], &[es]).unwrap(), b'n' as u32);
        vm.dispatch_framework_method(&dex, "Ljava/net/HttpURLConnection;", "disconnect", &[0], &[conn]).unwrap();

        // 2. NotificationManager + Notification.Builder: denied without POST_NOTIFICATIONS, succeeds with permission
        let ctx = vm.allocate_object("Landroid/content/Context;").unwrap();
        let svc_name = vm.allocate_string("notification").unwrap();
        let nm = vm.dispatch_framework_method(&dex, "Landroid/content/Context;", "getSystemService", &[0, 1], &[ctx, svc_name]).unwrap();

        let ch = vm.allocate_object("Landroid/app/NotificationChannel;").unwrap();
        let ch_id_s = vm.allocate_string("alerts").unwrap();
        let ch_name_s = vm.allocate_string("Alerts").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/app/NotificationChannel;", "<init>", &[0, 1, 2, 3], &[ch, ch_id_s, ch_name_s, 3]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/app/NotificationManager;", "createNotificationChannel", &[0, 1], &[nm, ch]).unwrap();
        assert!(vm.notification_channels.contains("alerts"));

        let b = vm.allocate_object("Landroid/app/Notification$Builder;").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/app/Notification$Builder;", "<init>", &[0, 1, 2], &[b, ctx, ch_id_s]).unwrap();
        let title_s = vm.allocate_string("Sync Complete").unwrap();
        let body_s = vm.allocate_string("3 items updated").unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/app/Notification$Builder;", "setContentTitle", &[0, 1], &[b, title_s]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/app/Notification$Builder;", "setContentText", &[0, 1], &[b, body_s]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/app/Notification$Builder;", "setSmallIcon", &[0, 1], &[b, 101]).unwrap();
        vm.dispatch_framework_method(&dex, "Landroid/app/Notification$Builder;", "setOngoing", &[0, 1], &[b, 1]).unwrap();
        let notif = vm.dispatch_framework_method(&dex, "Landroid/app/Notification$Builder;", "build", &[0], &[b]).unwrap();

        // Security denial: missing POST_NOTIFICATIONS
        assert!(matches!(
            vm.dispatch_framework_method(&dex, "Landroid/app/NotificationManager;", "notify", &[0, 1, 2], &[nm, 7, notif]),
            Err(DalvikVmError::UnhandledException(_))
        ));
        assert!(vm.posted_notifications.is_empty());

        // Grant POST_NOTIFICATIONS -> notify succeeds, cancel removes
        vm.granted_permissions.insert(String::from("android.permission.POST_NOTIFICATIONS"));
        vm.dispatch_framework_method(&dex, "Landroid/app/NotificationManager;", "notify", &[0, 1, 2], &[nm, 7, notif]).unwrap();
        assert_eq!(vm.posted_notifications.len(), 1);
        assert_eq!(vm.posted_notifications[0].title, "Sync Complete");
        assert_eq!(vm.posted_notifications[0].text, "3 items updated");
        assert_eq!(vm.posted_notifications[0].channel_id, "alerts");
        assert!(vm.posted_notifications[0].ongoing);

        vm.dispatch_framework_method(&dex, "Landroid/app/NotificationManager;", "cancel", &[0, 1], &[nm, 7]).unwrap();
        assert!(vm.posted_notifications.is_empty());
    }
}


