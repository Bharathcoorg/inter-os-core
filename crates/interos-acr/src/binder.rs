// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Android Binder IPC Transaction Mediator (Zone 4 Isolation)
//!
//! Mediates Android Binder RPC transactions between Android container processes
//! and host microkernel services, enforcing zero-trust capability validation.
//! Android processes are strictly barred from ambient IPC.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;

use interos_android_format::manifest::{CapabilityTable, CapabilityType, Rights};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct TaskId(pub u64);

/// Capability object namespace for Android Binder services.
/// A caller must hold IpcSend against the exact target object; a generic Binder
/// capability must never authorize arbitrary service handles.
pub const BINDER_SERVICE_OBJECT_BASE: u64 = 0x4249_4E44_0000_0000;

pub const fn binder_service_object(handle: u32) -> u64 {
    BINDER_SERVICE_OBJECT_BASE | handle as u64
}

pub const MAX_PARCEL_CAPACITY: usize = 64 * 1024;
pub const MAX_STRING_LENGTH: usize = 32 * 1024;
pub const MAX_ARRAY_LENGTH: usize = 64 * 1024;

// Standard IBinder transaction codes
pub const FIRST_CALL_TRANSACTION: u32 = 0x0000_0001;
pub const LAST_CALL_TRANSACTION: u32 = 0x00FF_FFFF;
pub const PING_TRANSACTION: u32 = 0x5F50_4E47;          // "_PNG"
pub const DUMP_TRANSACTION: u32 = 0x5F44_4D50;          // "_DMP"
pub const SHELL_COMMAND_TRANSACTION: u32 = 0x5F43_4D44; // "_CMD"
pub const INTERFACE_TRANSACTION: u32 = 0x5F4E_5446;     // "_NTF"
pub const SYSPROPS_TRANSACTION: u32 = 0x5F53_5052;      // "_SPR"

// Binder transaction flags
pub const FLAG_ONEWAY: u32 = 0x0000_0001;
pub const FLAG_CLEAR_BUF: u32 = 0x0000_0020;

// AIDL Exception codes
pub const EX_NONE: i32 = 0;
pub const EX_SECURITY: i32 = -1;
pub const EX_BAD_PARCELABLE: i32 = -2;
pub const EX_ILLEGAL_ARGUMENT: i32 = -3;
pub const EX_NULL_POINTER: i32 = -4;
pub const EX_ILLEGAL_STATE: i32 = -5;
pub const EX_NETWORK_MAIN_THREAD: i32 = -6;
pub const EX_UNSUPPORTED_OPERATION: i32 = -7;
pub const EX_SERVICE_SPECIFIC: i32 = -8;
pub const EX_PARCELABLE: i32 = -9;
pub const EX_TRANSACTION_FAILED: i32 = -129;

pub const STRICT_MODE_PENALTY_GATHER: i32 = 0x0040_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParcelError {
    BufferOverRead,
    BufferOverflow,
    MalformedNegativeLength(i32),
    UnboundedLength(usize),
    ArithmeticOverflow,
    InvalidUtf8,
    InvalidUtf16,
    MissingNullTerminator,
    MalformedPadding,
    InterfaceMismatch,
}

/// Standard Android System Service Binder Handles.
pub const HANDLE_SERVICE_MANAGER: u32 = 0;
pub const HANDLE_ACTIVITY: u32 = 1;
pub const HANDLE_WINDOW: u32 = 2;
pub const HANDLE_INPUT: u32 = 3;
pub const HANDLE_AUDIO: u32 = 4;
pub const HANDLE_NOTIFICATION: u32 = 5;
pub const HANDLE_STORAGE: u32 = 6;
pub const HANDLE_NETWORK: u32 = 7;
pub const HANDLE_TELEPHONY: u32 = 8;
pub const HANDLE_LOCATION: u32 = 9;
pub const HANDLE_PACKAGE: u32 = 10;
pub const HANDLE_POWER: u32 = 11;
pub const HANDLE_CAMERA: u32 = 12;
pub const HANDLE_SENSOR: u32 = 13;
pub const HANDLE_TELEPHONY_REGISTRY: u32 = 14;

pub const HANDLE_AUDIO_PLAYER_BASE: u32 = 0x2000;

/// Sovereign native microG / GMS Compatibility Binder Handles.
pub const HANDLE_MICROG_GMS_BROKER: u32 = 0x1001;
pub const HANDLE_MICROG_LOCATION: u32 = 0x1002;
pub const HANDLE_MICROG_GCM_PUSH: u32 = 0x1003;
pub const HANDLE_MICROG_ADS_ID: u32 = 0x1004;

/// Android Binder transaction command codes written to `/dev/binder`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum BinderCommand {
    BcTransaction = 0x40046300,
    BcReply = 0x40046301,
    BcAcquire = 0x40046302,
    BcRelease = 0x40046303,
}

/// Android Binder return protocol response codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum BinderReturn {
    BrTransaction = 0x80047200,
    BrReply = 0x80047201,
    BrTransactionComplete = 0x7202,
    BrFailedReply = 0x7203,
    BrDeadReply = 0x7204,
    BrSecurityDenied = 0x7205,
}

/// Android Binder transaction payload data.
#[derive(Debug, Clone)]
pub struct BinderTransaction {
    /// Target service handle (0 = ServiceManager).
    pub target_handle: u32,
    /// Method / opcode code within interface.
    pub code: u32,
    /// Async or sync flags.
    pub flags: u32,
    /// Raw serialized payload buffer.
    pub data: Vec<u8>,
}

/// Security audit log entry for unauthorized Android Binder access attempts.
#[derive(Debug, Clone)]
pub struct BinderSecurityAudit {
    pub caller_task: TaskId,
    pub target_handle: u32,
    pub code: u32,
    pub reason: &'static str,
}

/// Global mediator for Android Binder IPC communication.
pub struct BinderMediator {
    registered_services: BTreeMap<String, u32>,
    audit_log: Vec<BinderSecurityAudit>,
    violations: usize,
}

impl BinderMediator {
    /// Creates a new Binder mediator.
    pub const fn new() -> Self {
        Self {
            registered_services: BTreeMap::new(),
            audit_log: Vec::new(),
            violations: 0,
        }
    }

    /// Registers a virtual Android service handle (e.g. `activity`, `package`).
    pub fn register_service(&mut self, name: &str, handle: u32) {
        self.registered_services.insert(String::from(name), handle);
    }

    /// Mediates and capability-verifies a Binder transaction from an Android task.
    ///
    /// Zone 4 Security Boundary:
    /// - Service handle 0 (ServiceManager) queries are mediated.
    /// - Calling protected native services requires the Android task to present an explicit
    ///   `IpcSend` capability token specifically bound to that service.
    /// - Unauthorized access attempts are rejected with `BinderReturn::BrSecurityDenied`.
    pub fn dispatch_transaction(
        &mut self,
        caller: TaskId,
        caller_caps: &CapabilityTable,
        _cap_slot: usize,
        transaction: &BinderTransaction,
    ) -> Result<BinderReturn, BinderReturn> {
        // ServiceManager query (Handle 0, Code 1 = getService)
        if transaction.data.len() > MAX_PARCEL_CAPACITY {
            self.record_violation(BinderSecurityAudit {
                caller_task: caller,
                target_handle: transaction.target_handle,
                code: transaction.code,
                reason: "Android Binder payload exceeds bounded transaction size",
            });
            return Err(BinderReturn::BrSecurityDenied);
        }
        if transaction.target_handle == 0 {
            // ServiceManager enumeration is intentionally read-only and carries no
            // arbitrary transaction payload or native capability.
            if transaction.code != 1 || !transaction.data.is_empty() {
                self.record_violation(BinderSecurityAudit {
                    caller_task: caller,
                    target_handle: transaction.target_handle,
                    code: transaction.code,
                    reason: "Malformed ServiceManager query",
                });
                return Err(BinderReturn::BrSecurityDenied);
            }
            return Ok(BinderReturn::BrTransactionComplete);
        }

        // Bounded Service Call: Verify capability token
        if caller_caps.authorize_object(CapabilityType::IpcSend, Rights::WRITE, binder_service_object(transaction.target_handle)) == false {
            self.record_violation(BinderSecurityAudit {
                caller_task: caller,
                target_handle: transaction.target_handle,
                code: transaction.code,
                reason: "Android Zone 4 caller missing required IpcSend capability",
            });
            return Err(BinderReturn::BrSecurityDenied);
        }

        Ok(BinderReturn::BrReply)
    }

    /// Mediates a microG GMS service request into a sovereign, privacy-respecting response.
    pub fn handle_microg_transaction(
        &mut self,
        target_handle: u32,
        code: u32,
        data: &[u8],
        reply: &mut [u8],
    ) -> Result<usize, BinderReturn> {
        if code != 1 || !data.is_empty() {
            return Err(BinderReturn::BrFailedReply);
        }
        match target_handle {
            HANDLE_MICROG_LOCATION => {
                let mut writer = ParcelWriter::new(reply);
                writer.write_no_exception().map_err(|_| BinderReturn::BrFailedReply)?;
                writer.write_i32(0).map_err(|_| BinderReturn::BrFailedReply)?; // has_location = false (honest no satellite fix)
                Ok(writer.len())
            }
            HANDLE_MICROG_ADS_ID => {
                let mut writer = ParcelWriter::new(reply);
                writer.write_no_exception().map_err(|_| BinderReturn::BrFailedReply)?;
                writer.write_string16_utf8("00000000-0000-0000-0000-000000000000")
                    .map_err(|_| BinderReturn::BrFailedReply)?;
                writer.write_i32(1).map_err(|_| BinderReturn::BrFailedReply)?; // limit_ad_tracking = 1
                Ok(writer.len())
            }
            HANDLE_MICROG_GMS_BROKER => {
                let mut writer = ParcelWriter::new(reply);
                writer.write_no_exception().map_err(|_| BinderReturn::BrFailedReply)?;
                writer.write_i32(0).map_err(|_| BinderReturn::BrFailedReply)?;
                Ok(writer.len())
            }
            HANDLE_MICROG_GCM_PUSH => {
                let mut writer = ParcelWriter::new(reply);
                writer.write_exception(EX_UNSUPPORTED_OPERATION, "Push registration backend unavailable")
                    .map_err(|_| BinderReturn::BrFailedReply)?;
                Ok(writer.len())
            }
            _ => Err(BinderReturn::BrSecurityDenied),
        }
    }

    /// Mediates a microG GMS service request after verifying the caller holds
    /// an explicit `IpcSend` capability bound to `binder_service_object(target_handle)`.
    pub fn handle_microg_transaction_checked(
        &mut self,
        target_handle: u32,
        code: u32,
        data: &[u8],
        reply: &mut [u8],
        caller_caps: &CapabilityTable,
    ) -> Result<usize, BinderReturn> {
        if !caller_caps.authorize_object(
            CapabilityType::IpcSend,
            Rights::WRITE,
            binder_service_object(target_handle),
        ) {
            self.record_violation(BinderSecurityAudit {
                caller_task: TaskId(0),
                target_handle,
                code,
                reason: "Android Zone 4 caller missing required microG IpcSend capability",
            });
            return Err(BinderReturn::BrSecurityDenied);
        }
        self.handle_microg_transaction(target_handle, code, data, reply)
    }

    /// Bound retained diagnostics independently of the denial counter.
    fn record_violation(&mut self, event: BinderSecurityAudit) {
        const MAX_AUDIT_ENTRIES: usize = 128;
        self.violations = self.violations.saturating_add(1);
        if self.audit_log.len() == MAX_AUDIT_ENTRIES {
            self.audit_log.remove(0);
        }
        self.audit_log.push(event);
    }

    /// Returns the total number of security violations intercepted and blocked.
    pub fn violation_count(&self) -> usize {
        self.violations
    }
}

/// Heap-allocated, serialization-safe Android Parcel implementation for IPC and framework usage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parcel {
    pub data: Vec<u8>,
    pub position: usize,
}

impl Parcel {
    pub fn new() -> Self {
        Self {
            data: Vec::new(),
            position: 0,
        }
    }

    pub fn obtain() -> Self {
        Self::new()
    }

    pub fn recycle(&mut self) {
        self.data.clear();
        self.position = 0;
    }

    pub fn data_size(&self) -> usize {
        self.data.len()
    }

    pub fn data_position(&self) -> usize {
        self.position
    }

    pub fn set_data_position(&mut self, pos: usize) {
        self.position = pos.min(self.data.len());
    }

    pub fn write_int(&mut self, val: i32) {
        self.data.extend_from_slice(&val.to_le_bytes());
    }

    pub fn read_int(&mut self) -> Option<i32> {
        if self.position + 4 <= self.data.len() {
            let val = i32::from_le_bytes(self.data[self.position..self.position + 4].try_into().ok()?);
            self.position += 4;
            Some(val)
        } else {
            None
        }
    }

    pub fn write_long(&mut self, val: i64) {
        self.data.extend_from_slice(&val.to_le_bytes());
    }

    pub fn read_long(&mut self) -> Option<i64> {
        if self.position + 8 <= self.data.len() {
            let val = i64::from_le_bytes(self.data[self.position..self.position + 8].try_into().ok()?);
            self.position += 8;
            Some(val)
        } else {
            None
        }
    }

    pub fn write_float(&mut self, val: f32) {
        self.data.extend_from_slice(&val.to_bits().to_le_bytes());
    }

    pub fn read_float(&mut self) -> Option<f32> {
        if self.position + 4 <= self.data.len() {
            let val = u32::from_le_bytes(self.data[self.position..self.position + 4].try_into().ok()?);
            self.position += 4;
            Some(f32::from_bits(val))
        } else {
            None
        }
    }

    pub fn write_double(&mut self, val: f64) {
        self.data.extend_from_slice(&val.to_bits().to_le_bytes());
    }

    pub fn read_double(&mut self) -> Option<f64> {
        if self.position + 8 <= self.data.len() {
            let val = u64::from_le_bytes(self.data[self.position..self.position + 8].try_into().ok()?);
            self.position += 8;
            Some(f64::from_bits(val))
        } else {
            None
        }
    }

    pub fn write_string(&mut self, val: &str) {
        let bytes = val.as_bytes();
        let len = bytes.len().min(MAX_STRING_LENGTH);
        self.write_int(len as i32);
        self.data.extend_from_slice(&bytes[..len]);
        let pad = (4 - (len % 4)) % 4;
        for _ in 0..pad {
            self.data.push(0);
        }
    }

    pub fn read_string(&mut self) -> Option<String> {
        let raw_len = self.read_int()?;
        if raw_len == -1 {
            return None; // null string representation
        }
        if raw_len < 0 {
            return None; // malformed negative length rejected
        }
        let len = raw_len as usize;
        if len > MAX_STRING_LENGTH || len > self.data.len().saturating_sub(self.position) {
            return None; // bounded allocation enforcement
        }
        let end = self.position.checked_add(len)?;
        let str_bytes = self.data.get(self.position..end)?;
        let s = String::from(core::str::from_utf8(str_bytes).ok()?);
        self.position = end;
        let pad = (4 - (len % 4)) % 4;
        self.position = self.position.checked_add(pad)?.min(self.data.len());
        Some(s)
    }

    pub fn write_strong_binder(&mut self, handle: u32) {
        self.data.extend_from_slice(&handle.to_le_bytes());
    }

    pub fn read_strong_binder(&mut self) -> Option<u32> {
        if self.position + 4 <= self.data.len() {
            let h = u32::from_le_bytes(self.data[self.position..self.position + 4].try_into().ok()?);
            self.position += 4;
            Some(h)
        } else {
            None
        }
    }

    pub fn write_byte_array(&mut self, slice: &[u8]) {
        let len = slice.len().min(MAX_ARRAY_LENGTH);
        self.write_int(len as i32);
        self.data.extend_from_slice(&slice[..len]);
        let pad = (4 - (len % 4)) % 4;
        for _ in 0..pad {
            self.data.push(0);
        }
    }

    pub fn create_byte_array(&mut self) -> Option<Vec<u8>> {
        let raw_len = self.read_int()?;
        if raw_len == -1 {
            return None; // null array representation
        }
        if raw_len < 0 {
            return None; // malformed negative length rejected
        }
        let len = raw_len as usize;
        if len > MAX_ARRAY_LENGTH || len > self.data.len().saturating_sub(self.position) {
            return None; // bounded allocation enforcement
        }
        let end = self.position.checked_add(len)?;
        let bytes = self.data.get(self.position..end)?.to_vec();
        self.position = end;
        let pad = (4 - (len % 4)) % 4;
        self.position = self.position.checked_add(pad)?.min(self.data.len());
        Some(bytes)
    }
}

/// Zero-allocation bounded AIDL Parcel reader for microG and Android Binder transactions.
pub struct ParcelReader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> ParcelReader<'a> {
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    pub fn offset(&self) -> usize {
        self.offset
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }

    pub fn read_i32(&mut self) -> Option<i32> {
        if self.offset + 4 > self.data.len() {
            return None;
        }
        let val = i32::from_le_bytes([
            self.data[self.offset],
            self.data[self.offset + 1],
            self.data[self.offset + 2],
            self.data[self.offset + 3],
        ]);
        self.offset += 4;
        Some(val)
    }

    pub fn read_u32(&mut self) -> Option<u32> {
        self.read_i32().map(|v| v as u32)
    }

    pub fn read_i64(&mut self) -> Option<i64> {
        if self.offset + 8 > self.data.len() {
            return None;
        }
        let bytes: [u8; 8] = [
            self.data[self.offset],
            self.data[self.offset + 1],
            self.data[self.offset + 2],
            self.data[self.offset + 3],
            self.data[self.offset + 4],
            self.data[self.offset + 5],
            self.data[self.offset + 6],
            self.data[self.offset + 7],
        ];
        let val = i64::from_le_bytes(bytes);
        self.offset += 8;
        Some(val)
    }

    pub fn read_float(&mut self) -> Option<f32> {
        self.read_u32().map(f32::from_bits)
    }

    pub fn read_double(&mut self) -> Option<f64> {
        self.read_i64().map(|v| f64::from_bits(v as u64))
    }

    /// Reads an AOSP UTF-8 string (length + bytes + '\0' + padding).
    pub fn read_string8(&mut self) -> Result<Option<&'a str>, ParcelError> {
        let raw_len = self.read_i32().ok_or(ParcelError::BufferOverRead)?;
        if raw_len == -1 {
            return Ok(None);
        }
        if raw_len < -1 {
            return Err(ParcelError::MalformedNegativeLength(raw_len));
        }
        let byte_len = raw_len as usize;
        if byte_len > MAX_STRING_LENGTH || byte_len > self.remaining() {
            return Err(ParcelError::UnboundedLength(byte_len));
        }
        let with_null = byte_len.checked_add(1).ok_or(ParcelError::ArithmeticOverflow)?;
        let pad = (4 - (with_null % 4)) % 4;
        let total_wire_len = with_null.checked_add(pad).ok_or(ParcelError::ArithmeticOverflow)?;
        let end = self.offset.checked_add(total_wire_len).ok_or(ParcelError::ArithmeticOverflow)?;
        if end > self.data.len() {
            return Err(ParcelError::BufferOverRead);
        }

        let str_bytes = &self.data[self.offset..self.offset + byte_len];
        if self.data[self.offset + byte_len] != 0 {
            return Err(ParcelError::MissingNullTerminator);
        }
        let s = core::str::from_utf8(str_bytes).map_err(|_| ParcelError::InvalidUtf8)?;
        self.offset = end;
        Ok(Some(s))
    }

    /// Reads an AOSP UTF-16 string (length + code units + 0x0000 + padding).
    pub fn read_string16(&mut self) -> Result<Option<String>, ParcelError> {
        let raw_len = self.read_i32().ok_or(ParcelError::BufferOverRead)?;
        if raw_len == -1 {
            return Ok(None);
        }
        if raw_len < -1 {
            return Err(ParcelError::MalformedNegativeLength(raw_len));
        }
        let char_count = raw_len as usize;
        if char_count > MAX_STRING_LENGTH {
            return Err(ParcelError::UnboundedLength(char_count));
        }
        let byte_len = char_count.checked_mul(2).ok_or(ParcelError::ArithmeticOverflow)?;
        let with_null = byte_len.checked_add(2).ok_or(ParcelError::ArithmeticOverflow)?;
        let pad = (4 - (with_null % 4)) % 4;
        let total_wire_len = with_null.checked_add(pad).ok_or(ParcelError::ArithmeticOverflow)?;
        let end = self.offset.checked_add(total_wire_len).ok_or(ParcelError::ArithmeticOverflow)?;
        if end > self.data.len() {
            return Err(ParcelError::BufferOverRead);
        }

        // Verify 16-bit null terminator
        let term_start = self.offset + byte_len;
        let term_bytes = [self.data[term_start], self.data[term_start + 1]];
        if u16::from_le_bytes(term_bytes) != 0 {
            return Err(ParcelError::MissingNullTerminator);
        }

        // Decode UTF-16 LE code units
        let u16_iter = (0..char_count).map(|i| {
            let start = self.offset + i * 2;
            u16::from_le_bytes([self.data[start], self.data[start + 1]])
        });
        let s = char::decode_utf16(u16_iter)
            .collect::<Result<String, _>>()
            .map_err(|_| ParcelError::InvalidUtf16)?;

        self.offset = end;
        Ok(Some(s))
    }

    /// Validates and enforces an AIDL interface token against an expected descriptor.
    pub fn enforce_interface(&mut self, expected_descriptor: &str) -> Result<(), ParcelError> {
        let _strict_mode = self.read_i32().ok_or(ParcelError::BufferOverRead)?;
        let descriptor = self.read_string16()?.ok_or(ParcelError::InterfaceMismatch)?;
        if descriptor != expected_descriptor {
            return Err(ParcelError::InterfaceMismatch);
        }
        Ok(())
    }

    pub fn read_byte_array(&mut self) -> Result<Option<&'a [u8]>, ParcelError> {
        let raw_len = self.read_i32().ok_or(ParcelError::BufferOverRead)?;
        if raw_len == -1 {
            return Ok(None);
        }
        if raw_len < -1 {
            return Err(ParcelError::MalformedNegativeLength(raw_len));
        }
        let len = raw_len as usize;
        if len > MAX_ARRAY_LENGTH || len > self.remaining() {
            return Err(ParcelError::UnboundedLength(len));
        }
        let pad = (4 - (len % 4)) % 4;
        let total_wire_len = len.checked_add(pad).ok_or(ParcelError::ArithmeticOverflow)?;
        let end = self.offset.checked_add(total_wire_len).ok_or(ParcelError::ArithmeticOverflow)?;
        if end > self.data.len() {
            return Err(ParcelError::BufferOverRead);
        }
        let slice = &self.data[self.offset..self.offset + len];
        self.offset = end;
        Ok(Some(slice))
    }

    pub fn read_interface_token(&mut self) -> Option<&'a [u8]> {
        let checkpoint = self.offset;
        let result = (|| {
            let _strict_mode = self.read_i32()?;
            let count = self.read_i32()?;
            if count < 0 || count as usize > MAX_STRING_LENGTH {
                return None;
            }
            let bytes = (count as usize).checked_mul(2)?;
            let token_end = self.offset.checked_add(bytes)?;
            let wire_len = bytes.checked_add(2)?.checked_add(3)? & !3;
            let end = self.offset.checked_add(wire_len)?;
            let token = self.data.get(self.offset..token_end)?;
            let tail = self.data.get(token_end..end)?;
            if tail.iter().any(|&b| b != 0) {
                return None;
            }
            if char::decode_utf16(token.chunks_exact(2).map(|pair|
                u16::from_le_bytes([pair[0], pair[1]]))).any(|unit| unit.is_err()) {
                return None;
            }
            self.offset = end;
            Some(token)
        })();
        if result.is_none() {
            self.offset = checkpoint;
        }
        result
    }
}

/// Zero-allocation bounded AIDL Parcel writer for microG responses.
pub struct ParcelWriter<'a> {
    buffer: &'a mut [u8],
    offset: usize,
}

impl<'a> ParcelWriter<'a> {
    pub fn new(buffer: &'a mut [u8]) -> Self {
        Self { buffer, offset: 0 }
    }

    pub fn write_i32(&mut self, val: i32) -> Result<(), ()> {
        if self.offset + 4 > self.buffer.len() {
            return Err(());
        }
        self.buffer[self.offset..self.offset + 4].copy_from_slice(&val.to_le_bytes());
        self.offset += 4;
        Ok(())
    }

    pub fn write_u32(&mut self, val: u32) -> Result<(), ()> {
        self.write_i32(val as i32)
    }

    pub fn write_i64(&mut self, val: i64) -> Result<(), ()> {
        if self.offset + 8 > self.buffer.len() {
            return Err(());
        }
        self.buffer[self.offset..self.offset + 8].copy_from_slice(&val.to_le_bytes());
        self.offset += 8;
        Ok(())
    }

    pub fn write_float(&mut self, val: f32) -> Result<(), ()> {
        self.write_u32(val.to_bits())
    }

    pub fn write_double(&mut self, val: f64) -> Result<(), ()> {
        self.write_i64(val.to_bits() as i64)
    }

    pub fn write_no_exception(&mut self) -> Result<(), ()> {
        self.write_i32(EX_NONE)
    }

    fn preflight_string16(&self, text: &str, prefix: usize) -> Result<(), ()> {
        let units = text.encode_utf16().count();
        if units > MAX_STRING_LENGTH {
            return Err(());
        }
        let payload = units.checked_mul(2).ok_or(())?
            .checked_add(5).ok_or(())? & !3;
        let required = prefix.checked_add(4).ok_or(())?
            .checked_add(payload).ok_or(())?;
        if required > self.buffer.len().saturating_sub(self.offset) {
            return Err(());
        }
        Ok(())
    }

    pub fn write_exception(&mut self, code: i32, msg: &str) -> Result<(), ()> {
        self.preflight_string16(msg, 4)?;
        self.write_i32(code)?;
        self.write_string16_utf8(msg)
    }

    pub fn write_string16_utf8(&mut self, text: &str) -> Result<(), ()> {
        let utf16_units = text.encode_utf16().count();
        if utf16_units > MAX_STRING_LENGTH {
            return Err(());
        }
        self.preflight_string16(text, 0)?;
        self.write_i32(utf16_units as i32)?;

        let byte_len = utf16_units.checked_mul(2).ok_or(())?;
        let with_null = byte_len.checked_add(2).ok_or(())?;
        let pad = (4 - (with_null % 4)) % 4;
        let total_wire_len = with_null.checked_add(pad).ok_or(())?;
        let end = self.offset.checked_add(total_wire_len).ok_or(())?;
        if end > self.buffer.len() {
            return Err(());
        }

        // Write UTF-16 LE code units
        for (i, unit) in text.encode_utf16().enumerate() {
            let start = self.offset + i * 2;
            self.buffer[start..start + 2].copy_from_slice(&unit.to_le_bytes());
        }
        // Write 16-bit null terminator (0x0000)
        self.buffer[self.offset + byte_len..self.offset + byte_len + 2].copy_from_slice(&[0, 0]);
        // Zero-fill padding
        for i in with_null..total_wire_len {
            self.buffer[self.offset + i] = 0;
        }

        self.offset = end;
        Ok(())
    }

    pub fn write_string8_utf8(&mut self, text: &str) -> Result<(), ()> {
        let byte_len = text.len();
        if byte_len > MAX_STRING_LENGTH {
            return Err(());
        }
        let required = byte_len.checked_add(4).ok_or(())? & !3;
        if required.checked_add(4).ok_or(())? > self.buffer.len().saturating_sub(self.offset) {
            return Err(());
        }
        self.write_i32(byte_len as i32)?;

        let with_null = byte_len.checked_add(1).ok_or(())?;
        let pad = (4 - (with_null % 4)) % 4;
        let total_wire_len = with_null.checked_add(pad).ok_or(())?;
        let end = self.offset.checked_add(total_wire_len).ok_or(())?;
        if end > self.buffer.len() {
            return Err(());
        }

        self.buffer[self.offset..self.offset + byte_len].copy_from_slice(text.as_bytes());
        self.buffer[self.offset + byte_len] = 0; // null terminator
        for i in with_null..total_wire_len {
            self.buffer[self.offset + i] = 0;
        }

        self.offset = end;
        Ok(())
    }

    pub fn write_interface_token(&mut self, descriptor: &str) -> Result<(), ()> {
        self.preflight_string16(descriptor, 4)?;
        self.write_i32(STRICT_MODE_PENALTY_GATHER)?;
        self.write_string16_utf8(descriptor)
    }

    pub fn write_byte_array(&mut self, slice: &[u8]) -> Result<(), ()> {
        let len = slice.len();
        if len > MAX_ARRAY_LENGTH {
            return Err(());
        }
        let required = len.checked_add(3).ok_or(())? & !3;
        if required.checked_add(4).ok_or(())? > self.buffer.len().saturating_sub(self.offset) {
            return Err(());
        }
        self.write_i32(len as i32)?;
        let pad = (4 - (len % 4)) % 4;
        let total_wire_len = len.checked_add(pad).ok_or(())?;
        let end = self.offset.checked_add(total_wire_len).ok_or(())?;
        if end > self.buffer.len() {
            return Err(());
        }
        self.buffer[self.offset..self.offset + len].copy_from_slice(slice);
        for i in len..total_wire_len {
            self.buffer[self.offset + i] = 0;
        }
        self.offset = end;
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.offset
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buffer[..self.offset]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioTrackPlayState {
    Stopped = 1,
    Paused = 2,
    Playing = 3,
}

/// The state of the device's real audio backend as far as this service can
/// observe it.
///
/// `AidlServiceManager` is a Binder mediator, not an audio device: it owns no
/// PCM sink and no mixer. InterOS Core attaches no backend to this runtime, so
/// the only representable state is [`AudioBackendState::Detached`], and no API
/// exists to attach one.
///
/// Cache contract: [`AidlServiceManager::audio_volume`] and the per-track
/// playback fields are caches of an attached backend's readings — never the
/// reading itself. While `Detached` they are inert, and every transaction that
/// reports or changes device audio state is refused with
/// [`EX_UNSUPPORTED_OPERATION`]. If a backend is ever attached, the attach point
/// must populate those caches from the backend, and the transactions must read
/// from and write to the backend itself (refreshing the cache on read, writing
/// through on write) so a local field can never be the source of an answer on
/// its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AudioBackendState {
    /// No PCM sink or mixer is attached; device audio state is unobservable and
    /// every device-audio-state transaction fails closed.
    #[default]
    Detached,
    /// A backend is attached; device audio state must come from the backend and
    /// the local fields are caches of its readings.
    Attached,
}

/// A track record held by the AIDL audio service.
///
/// `sample_rate`, `channel_count` and `format` describe the track object this
/// service allocated — real, local configuration. `state`, `bytes_written` and
/// `volume` are caches of what an attached PCM backend would report for the
/// track; while no backend is attached they are inert initial values and are
/// never reported as device playback state.
#[derive(Debug, Clone)]
pub struct AudioTrackState {
    pub sample_rate: u32,
    pub channel_count: u32,
    pub format: u32,
    pub state: AudioTrackPlayState,
    pub bytes_written: usize,
    pub volume: f32,
}

/// Sovereign Native AIDL Service Dispatcher for Core Android Framework Services.
pub struct AidlServiceManager {
    /// Whether a real audio device backend (PCM sink + mixer) is attached. See
    /// [`AudioBackendState`] for the cache contract this gates.
    pub audio_backend: AudioBackendState,
    /// Cached device volume mirrored from an attached mixer. Inert while the
    /// backend is [`AudioBackendState::Detached`]: with no mixer there is no
    /// device volume to cache, and `getStreamVolume` reports unavailability
    /// instead of this field.
    pub audio_volume: u32,
    pub audio_tracks: BTreeMap<u32, AudioTrackState>,
    pub next_track_id: u32,
}

impl AidlServiceManager {
    pub const fn new() -> Self {
        Self {
            audio_backend: AudioBackendState::Detached,
            audio_volume: 50,
            audio_tracks: BTreeMap::new(),
            next_track_id: 1,
        }
    }

    /// Refuses a well-formed device-audio-state transaction because no backend
    /// can produce or consume device audio state.
    ///
    /// The local cache fields are deliberately never consulted: device audio
    /// state comes only from an attached backend. The refusal uses
    /// [`EX_UNSUPPORTED_OPERATION`] so a caller can distinguish "backend
    /// unavailable" from a malformed request, which is rejected earlier with
    /// [`BinderReturn::BrFailedReply`] or [`EX_ILLEGAL_ARGUMENT`].
    fn write_backend_unavailable(
        &self,
        writer: &mut ParcelWriter<'_>,
        detached_reason: &'static str,
    ) -> Result<(), BinderReturn> {
        let reason = match self.audio_backend {
            AudioBackendState::Detached => detached_reason,
            // A backend is claimed attached, but nothing is wired to produce
            // device state from it. Refuse rather than answer from the local
            // cache, which is not a reading.
            AudioBackendState::Attached => "audio backend attached but not wired to device state",
        };
        writer
            .write_exception(EX_UNSUPPORTED_OPERATION, reason)
            .map_err(|_| BinderReturn::BrFailedReply)
    }

    pub fn handle_aidl_transaction(
        &mut self,
        target_handle: u32,
        code: u32,
        data: &[u8],
        reply: &mut [u8],
        caller_caps: &CapabilityTable,
    ) -> Result<usize, BinderReturn> {
        if data.len() > MAX_PARCEL_CAPACITY {
            return Err(BinderReturn::BrFailedReply);
        }
        // Enforce capability gating:
        // Must have IpcSend for binder_service_object(target_handle)
        if !caller_caps.authorize_object(CapabilityType::IpcSend, Rights::WRITE, binder_service_object(target_handle)) {
            return Err(BinderReturn::BrSecurityDenied);
        }

        let mut reader = ParcelReader::new(data);
        let mut writer = ParcelWriter::new(reply);

        match target_handle {
            HANDLE_AUDIO => {
                if reader.enforce_interface("android.media.IAudioService").is_err() {
                    return Err(BinderReturn::BrSecurityDenied);
                }
                match code {
                    1 => { // getStreamVolume
                        // `audio_volume` is a cache of an attached mixer's reading,
                        // not the reading itself. With no mixer attached there is no
                        // device volume to report, so fail closed instead of
                        // answering from the cache.
                        self.write_backend_unavailable(
                            &mut writer,
                            "getStreamVolume: no audio mixer attached",
                        )?;
                        Ok(writer.len())
                    }
                    2 => { // setStreamVolume
                        // Validate the request first so a malformed volume stays
                        // distinguishable from "no mixer attached".
                        let vol = reader.read_i32().ok_or(BinderReturn::BrFailedReply)?;
                        if !(0..=100).contains(&vol) || reader.remaining() != 0 {
                            return Err(BinderReturn::BrFailedReply);
                        }
                        // A well-formed volume change requires a mixer to apply it
                        // to. None is attached, so the cached `audio_volume` is not
                        // mutated and the change is not confirmed.
                        self.write_backend_unavailable(
                            &mut writer,
                            "setStreamVolume: no audio mixer attached",
                        )?;
                        Ok(writer.len())
                    }
                    3 => { // openAudioTrack
                        const MAX_AUDIO_TRACKS: usize = 32;
                        let sample_rate = reader.read_i32().ok_or(BinderReturn::BrFailedReply)?;
                        let channel_count = reader.read_i32().ok_or(BinderReturn::BrFailedReply)?;
                        let format = reader.read_i32().ok_or(BinderReturn::BrFailedReply)?;
                        if !(8000..=192000).contains(&sample_rate)
                            || !(1..=8).contains(&channel_count)
                            || format <= 0
                            || reader.remaining() != 0
                            || self.audio_tracks.len() >= MAX_AUDIO_TRACKS
                        {
                            return Err(BinderReturn::BrFailedReply);
                        }
                        let track_handle = HANDLE_AUDIO_PLAYER_BASE
                            .checked_add(self.next_track_id)
                            .ok_or(BinderReturn::BrFailedReply)?;
                        let next_id = self.next_track_id.checked_add(1)
                            .ok_or(BinderReturn::BrFailedReply)?;
                        if self.audio_tracks.contains_key(&track_handle) || writer.buffer.len().saturating_sub(writer.offset) < 8 {
                            return Err(BinderReturn::BrFailedReply);
                        }
                        writer.write_no_exception().map_err(|_| BinderReturn::BrFailedReply)?;
                        writer.write_u32(track_handle).map_err(|_| BinderReturn::BrFailedReply)?;
                        self.next_track_id = next_id;
                        self.audio_tracks.insert(track_handle, AudioTrackState {
                            sample_rate: sample_rate as u32,
                            channel_count: channel_count as u32,
                            format: format as u32,
                            state: AudioTrackPlayState::Stopped,
                            bytes_written: 0,
                            volume: 1.0,
                        });
                        Ok(writer.len())
                    }
                    _ => {
                        writer.write_exception(EX_UNSUPPORTED_OPERATION, "Unsupported audio transaction")
                            .map_err(|_| BinderReturn::BrFailedReply)?;
                        Ok(writer.len())
                    }
                }
            }
            h if h >= HANDLE_AUDIO_PLAYER_BASE => {
                // Unknown track handles fail closed. A known track record exists,
                // but its device playback state can only come from an attached
                // PCM backend, never from the local cache fields.
                if !self.audio_tracks.contains_key(&h) {
                    return Err(BinderReturn::BrFailedReply);
                }
                match code {
                    1 => { // play
                        if reader.remaining() != 0 {
                            return Err(BinderReturn::BrFailedReply);
                        }
                        // No PCM sink is attached, so playback cannot start and the
                        // cached `state` is not advanced to `Playing`.
                        self.write_backend_unavailable(
                            &mut writer,
                            "play: no audio output backend attached",
                        )?;
                        Ok(writer.len())
                    }
                    2 => { // pause
                        if reader.remaining() != 0 {
                            return Err(BinderReturn::BrFailedReply);
                        }
                        self.write_backend_unavailable(
                            &mut writer,
                            "pause: no audio output backend attached",
                        )?;
                        Ok(writer.len())
                    }
                    3 => { // stop
                        if reader.remaining() != 0 {
                            return Err(BinderReturn::BrFailedReply);
                        }
                        self.write_backend_unavailable(
                            &mut writer,
                            "stop: no audio output backend attached",
                        )?;
                        Ok(writer.len())
                    }
                    4 => { // write
                        match reader.read_byte_array() {
                            Ok(Some(_)) if reader.remaining() == 0 => {
                                // A well-formed PCM buffer, but the track metadata is
                                // local and no PCM sink is attached to write to.
                                self.write_backend_unavailable(
                                    &mut writer,
                                    "Audio output backend unavailable",
                                )?;
                            }
                            _ => {
                                writer.write_exception(EX_ILLEGAL_ARGUMENT, "Invalid PCM buffer")
                                    .map_err(|_| BinderReturn::BrFailedReply)?;
                            }
                        }
                        Ok(writer.len())
                    }
                    5 => { // setVolume
                        if let Some(_vol) = reader.read_float().filter(|v|
                            v.is_finite() && (0.0..=1.0).contains(v) && reader.remaining() == 0)
                        {
                            // A well-formed track volume change requires a mixer to
                            // apply it to. None is attached, so the cached `volume`
                            // is not mutated and the change is not confirmed.
                            self.write_backend_unavailable(
                                &mut writer,
                                "setVolume: no audio mixer attached",
                            )?;
                        } else {
                            writer.write_exception(EX_ILLEGAL_ARGUMENT, "Invalid volume")
                                .map_err(|_| BinderReturn::BrFailedReply)?;
                        }
                        Ok(writer.len())
                    }
                    6 => { // getPlayState
                        // Play state is device state: with no backend attached there
                        // is no playback state to report, so this fails closed rather
                        // than answering from the cached `state` (and never `Playing`).
                        self.write_backend_unavailable(
                            &mut writer,
                            "getPlayState: no audio output backend attached",
                        )?;
                        Ok(writer.len())
                    }
                    _ => {
                        writer.write_exception(EX_UNSUPPORTED_OPERATION, "Unsupported track transaction")
                            .map_err(|_| BinderReturn::BrFailedReply)?;
                        Ok(writer.len())
                    }
                }
            }
            HANDLE_CAMERA => {
                if reader.enforce_interface("android.hardware.ICameraService").is_err() {
                    return Err(BinderReturn::BrSecurityDenied);
                }
                match code {
                    1 => { // getNumberOfCameras -> Platform truth: 0 cameras in QEMU default configuration
                        writer.write_no_exception().map_err(|_| BinderReturn::BrFailedReply)?;
                        writer.write_i32(0).map_err(|_| BinderReturn::BrFailedReply)?;
                        Ok(writer.len())
                    }
                    2 => { // getCameraInfo -> Fail closed with EX_SERVICE_SPECIFIC
                        writer.write_exception(EX_SERVICE_SPECIFIC, "No camera devices present")
                            .map_err(|_| BinderReturn::BrFailedReply)?;
                        Ok(writer.len())
                    }
                    3 => { // connectDevice
                        writer.write_exception(EX_SERVICE_SPECIFIC, "Camera hardware unavailable")
                            .map_err(|_| BinderReturn::BrFailedReply)?;
                        Ok(writer.len())
                    }
                    _ => {
                        writer.write_exception(EX_UNSUPPORTED_OPERATION, "Unsupported camera transaction")
                            .map_err(|_| BinderReturn::BrFailedReply)?;
                        Ok(writer.len())
                    }
                }
            }
            HANDLE_SENSOR => {
                if reader.enforce_interface("android.gui.SensorServer").is_err() {
                    return Err(BinderReturn::BrSecurityDenied);
                }
                match code {
                    1 => { // getSensorList -> 0 sensors
                        writer.write_no_exception().map_err(|_| BinderReturn::BrFailedReply)?;
                        writer.write_i32(0).map_err(|_| BinderReturn::BrFailedReply)?;
                        Ok(writer.len())
                    }
                    2 => { // createSensorEventConnection -> null binder
                        writer.write_no_exception().map_err(|_| BinderReturn::BrFailedReply)?;
                        writer.write_i32(0).map_err(|_| BinderReturn::BrFailedReply)?;
                        Ok(writer.len())
                    }
                    _ => {
                        writer.write_exception(EX_UNSUPPORTED_OPERATION, "Unsupported sensor transaction")
                            .map_err(|_| BinderReturn::BrFailedReply)?;
                        Ok(writer.len())
                    }
                }
            }
            HANDLE_TELEPHONY => {
                if reader.enforce_interface("com.android.internal.telephony.ITelephony").is_err() {
                    return Err(BinderReturn::BrSecurityDenied);
                }
                match code {
                    1 => { // getCallState: no attached modem
                        writer.write_exception(EX_UNSUPPORTED_OPERATION, "Telephony backend unavailable")
                            .map_err(|_| BinderReturn::BrFailedReply)?;
                        Ok(writer.len())
                    }
                    2 => { // getSimState -> SIM_STATE_UNKNOWN (0)
                        writer.write_no_exception().map_err(|_| BinderReturn::BrFailedReply)?;
                        writer.write_i32(0).map_err(|_| BinderReturn::BrFailedReply)?;
                        Ok(writer.len())
                    }
                    3 => { // getNetworkOperator: no operator reported
                        writer.write_no_exception().map_err(|_| BinderReturn::BrFailedReply)?;
                        writer.write_string16_utf8("").map_err(|_| BinderReturn::BrFailedReply)?;
                        Ok(writer.len())
                    }
                    4 | 5 => { // getDeviceId / getImei -> Unconditionally denied!
                        writer.write_exception(EX_SECURITY, "Permission Denial: READ_PRIVILEGED_PHONE_STATE required")
                            .map_err(|_| BinderReturn::BrFailedReply)?;
                        Ok(writer.len())
                    }
                    _ => {
                        writer.write_exception(EX_UNSUPPORTED_OPERATION, "Unsupported telephony transaction")
                            .map_err(|_| BinderReturn::BrFailedReply)?;
                        Ok(writer.len())
                    }
                }
            }
            HANDLE_TELEPHONY_REGISTRY => {
                if reader.enforce_interface("com.android.internal.telephony.ITelephonyRegistry").is_err() {
                    return Err(BinderReturn::BrSecurityDenied);
                }
                match code {
                    1 => { // listen: no subscription backend
                        writer.write_exception(EX_UNSUPPORTED_OPERATION, "Telephony events unavailable")
                            .map_err(|_| BinderReturn::BrFailedReply)?;
                        Ok(writer.len())
                    }
                    2 => { // notifyCallState -> Caller container is guest, system API forbidden
                        writer.write_exception(EX_SECURITY, "Permission Denial: notifyCallState is a system-only API")
                            .map_err(|_| BinderReturn::BrFailedReply)?;
                        Ok(writer.len())
                    }
                    _ => {
                        writer.write_exception(EX_UNSUPPORTED_OPERATION, "Unsupported telephony registry transaction")
                            .map_err(|_| BinderReturn::BrFailedReply)?;
                        Ok(writer.len())
                    }
                }
            }
            _ => Err(BinderReturn::BrSecurityDenied),
        }
    }
}

pub static AIDL_SERVICE_MANAGER: Mutex<AidlServiceManager> = Mutex::new(AidlServiceManager::new());

/// Global system-wide Android Binder mediator.
pub static BINDER_MEDIATOR: Mutex<BinderMediator> = Mutex::new(BinderMediator::new());

#[cfg(test)]
mod tests {
    use super::*;
    use interos_android_format::manifest::{Capability, CapabilityId};

    #[test]
    fn denied_transactions_have_bounded_diagnostics() {
        let mut mediator = BinderMediator::new();
        let caps = CapabilityTable::new(4);
        let tx = BinderTransaction {
            target_handle: HANDLE_NETWORK,
            code: 1,
            flags: 0,
            data: Vec::new(),
        };
        for _ in 0..512 {
            assert_eq!(mediator.dispatch_transaction(TaskId(1), &caps, 0, &tx),
                Err(BinderReturn::BrSecurityDenied));
        }
        assert_eq!(mediator.violation_count(), 512);
        assert_eq!(mediator.audit_log.len(), 128);
    }

    #[test]
    fn interface_tokens_consume_terminator_and_padding() {
        for name in ["AB", "ABC", "A\u{1f600}"] {
            let mut bytes = [0u8; 64];
            let mut writer = ParcelWriter::new(&mut bytes);
            writer.write_interface_token(name).unwrap();
            writer.write_i32(42).unwrap();
            let mut reader = ParcelReader::new(writer.as_slice());
            assert_eq!(reader.read_interface_token().unwrap().len(), name.encode_utf16().count() * 2);
            assert_eq!(reader.read_i32(), Some(42));
        }
        let mut bytes = [0u8; 12];
        bytes[4..8].copy_from_slice(&2i32.to_le_bytes());
        let mut reader = ParcelReader::new(&bytes);
        assert_eq!(reader.read_interface_token(), None);
        assert_eq!(reader.offset(), 0);
    }

    #[test]
    fn failed_parcel_writes_leave_no_partial_record() {
        let mut bytes = [0xAAu8; 8];
        let mut writer = ParcelWriter::new(&mut bytes);
        assert!(writer.write_string16_utf8("AB").is_err());
        assert!(writer.write_string8_utf8("ABCD").is_err());
        assert!(writer.write_byte_array(b"ABCDE").is_err());
        assert!(writer.write_interface_token("A").is_err());
        assert!(writer.write_exception(EX_SECURITY, "A").is_err());
        assert_eq!(writer.len(), 0);
        assert_eq!(bytes, [0xAA; 8]);
    }

    #[test]
    fn test_service_manager_enumeration_contract() {
        let mut mediator = BinderMediator::new();
        let empty_caps = CapabilityTable::new(4);

        // Valid ServiceManager getService query (handle 0, code 1, empty data)
        let valid_sm_tx = BinderTransaction {
            target_handle: 0,
            code: 1,
            flags: 0,
            data: Vec::new(),
        };
        assert_eq!(
            mediator.dispatch_transaction(TaskId(10), &empty_caps, 0, &valid_sm_tx),
            Ok(BinderReturn::BrTransactionComplete)
        );

        // Disallowed ServiceManager query (code != 1)
        let bad_code_tx = BinderTransaction {
            target_handle: 0,
            code: 2,
            flags: 0,
            data: Vec::new(),
        };
        assert_eq!(
            mediator.dispatch_transaction(TaskId(10), &empty_caps, 0, &bad_code_tx),
            Err(BinderReturn::BrSecurityDenied)
        );

        // Disallowed ServiceManager query with payload
        let bad_payload_tx = BinderTransaction {
            target_handle: 0,
            code: 1,
            flags: 0,
            data: alloc::vec![1, 2, 3],
        };
        assert_eq!(
            mediator.dispatch_transaction(TaskId(10), &empty_caps, 0, &bad_payload_tx),
            Err(BinderReturn::BrSecurityDenied)
        );
    }

    #[test]
    fn test_microg_handles_capability_gating() {
        let mut mediator = BinderMediator::new();
        let empty_caps = CapabilityTable::new(4);

        let microg_handles = [
            HANDLE_MICROG_GMS_BROKER,
            HANDLE_MICROG_LOCATION,
            HANDLE_MICROG_GCM_PUSH,
            HANDLE_MICROG_ADS_ID,
        ];

        // 1. Without capability, all microG handles fail closed
        for &handle in &microg_handles {
            let tx = BinderTransaction {
                target_handle: handle,
                code: 1,
                flags: 0,
                data: Vec::new(),
            };
            assert_eq!(
                mediator.dispatch_transaction(TaskId(20), &empty_caps, 0, &tx),
                Err(BinderReturn::BrSecurityDenied)
            );
        }
        assert_eq!(mediator.violation_count(), 4);

        // 2. Grant capability only for HANDLE_MICROG_LOCATION
        let mut location_caps = CapabilityTable::new(4);
        location_caps.insert(Capability {
            id: CapabilityId(1),
            cap_type: CapabilityType::IpcSend,
            rights: Rights::WRITE,
            object_id: binder_service_object(HANDLE_MICROG_LOCATION),
        }).unwrap();

        let location_tx = BinderTransaction {
            target_handle: HANDLE_MICROG_LOCATION,
            code: 1,
            flags: 0,
            data: Vec::new(),
        };
        assert_eq!(
            mediator.dispatch_transaction(TaskId(21), &location_caps, 0, &location_tx),
            Ok(BinderReturn::BrReply)
        );

        // 3. HANDLE_MICROG_LOCATION capability must NOT authorize HANDLE_MICROG_GCM_PUSH
        let push_tx = BinderTransaction {
            target_handle: HANDLE_MICROG_GCM_PUSH,
            code: 1,
            flags: 0,
            data: Vec::new(),
        };
        assert_eq!(
            mediator.dispatch_transaction(TaskId(21), &location_caps, 0, &push_tx),
            Err(BinderReturn::BrSecurityDenied)
        );
    }

    #[test]
    fn test_oversized_transaction_rejected() {
        let mut mediator = BinderMediator::new();
        let empty_caps = CapabilityTable::new(4);

        let oversized_tx = BinderTransaction {
            target_handle: 0,
            code: 1,
            flags: 0,
            data: alloc::vec![0u8; 64 * 1024 + 1],
        };
        assert_eq!(
            mediator.dispatch_transaction(TaskId(30), &empty_caps, 0, &oversized_tx),
            Err(BinderReturn::BrSecurityDenied)
        );
    }

    #[test]
    fn test_parcel_reader_writer_roundtrip() {
        let mut buf = [0u8; 128];
        let mut writer = ParcelWriter::new(&mut buf);
        writer.write_no_exception().unwrap();
        writer.write_i32(42).unwrap();
        writer.write_u32(100).unwrap();
        writer.write_i64(0x0102030405060708).unwrap();
        writer.write_string16_utf8("InterOS").unwrap();
        let written_len = writer.len();

        let mut reader = ParcelReader::new(&buf[..written_len]);
        assert_eq!(reader.read_i32(), Some(0)); // no exception
        assert_eq!(reader.read_i32(), Some(42));
        assert_eq!(reader.read_u32(), Some(100));
        assert_eq!(reader.read_i64(), Some(0x0102030405060708));
    }

    #[test]
    fn test_handle_microg_transaction() {
        let mut mediator = BinderMediator::new();
        let mut reply = [0u8; 256];

        // 1. Ads ID returns zeroed UUID + limit tracking = 1
        let len = mediator.handle_microg_transaction(HANDLE_MICROG_ADS_ID, 1, &[], &mut reply).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(0)); // no exception
        let char_count = reader.read_i32().unwrap();
        assert_eq!(char_count, 36); // length of UUID string

        // 2. Location returns honest no satellite fix
        let len = mediator.handle_microg_transaction(HANDLE_MICROG_LOCATION, 1, &[], &mut reply).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(0)); // no exception
        assert_eq!(reader.read_i32(), Some(0)); // has_location = false

        let len = mediator.handle_microg_transaction(HANDLE_MICROG_GCM_PUSH, 1, &[], &mut reply).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_UNSUPPORTED_OPERATION));
        assert_eq!(mediator.handle_microg_transaction(HANDLE_MICROG_LOCATION, 99, &[], &mut reply),
            Err(BinderReturn::BrFailedReply));
    }

    #[test]
    fn test_negative_length_handling() {
        // 1. Valid null string (-1)
        let mut buf = [0u8; 16];
        buf[0..4].copy_from_slice(&(-1i32).to_le_bytes());
        let mut reader = ParcelReader::new(&buf);
        assert_eq!(reader.read_string8(), Ok(None));
        assert_eq!(reader.offset(), 4);

        // 2. Malformed negative length (-2) must fail closed
        let mut bad_buf = [0u8; 16];
        bad_buf[0..4].copy_from_slice(&(-2i32).to_le_bytes());
        let mut bad_reader = ParcelReader::new(&bad_buf);
        assert_eq!(bad_reader.read_string8(), Err(ParcelError::MalformedNegativeLength(-2)));

        // 3. Minimum i32 (-2147483648) must fail closed without underflow/panic
        let mut min_buf = [0u8; 16];
        min_buf[0..4].copy_from_slice(&i32::MIN.to_le_bytes());
        let mut min_reader = ParcelReader::new(&min_buf);
        assert_eq!(min_reader.read_string16(), Err(ParcelError::MalformedNegativeLength(i32::MIN)));
    }

    #[test]
    fn test_unbounded_allocation_rejected() {
        // Declared string length of 10 MB in a 16-byte parcel
        let mut buf = [0u8; 16];
        buf[0..4].copy_from_slice(&(10_000_000i32).to_le_bytes());
        let mut reader = ParcelReader::new(&buf);
        assert_eq!(reader.read_string8(), Err(ParcelError::UnboundedLength(10_000_000)));

        // Declared byte array of 10 MB
        let mut reader2 = ParcelReader::new(&buf);
        assert_eq!(reader2.read_byte_array(), Err(ParcelError::UnboundedLength(10_000_000)));
    }

    #[test]
    fn test_arithmetic_overflow_protection() {
        // Declared UTF-16 count near i32::MAX would overflow `count * 2`
        let mut buf = [0u8; 16];
        buf[0..4].copy_from_slice(&(0x7FFF_FFFFi32).to_le_bytes());
        let mut reader = ParcelReader::new(&buf);
        assert_eq!(reader.read_string16(), Err(ParcelError::UnboundedLength(0x7FFF_FFFF)));
    }

    #[test]
    fn test_truncated_buffer_overread_prevention() {
        // String declared length = 8, but only 4 payload bytes present
        let mut buf = [0u8; 8];
        buf[0..4].copy_from_slice(&(8i32).to_le_bytes());
        buf[4..8].copy_from_slice(b"test");
        let mut reader = ParcelReader::new(&buf);
        assert_eq!(reader.read_string8(), Err(ParcelError::UnboundedLength(8)));

        // Buffer truncated right inside padding
        let mut buf2 = [0u8; 9];
        buf2[0..4].copy_from_slice(&(2i32).to_le_bytes());
        buf2[4..6].copy_from_slice(b"hi");
        buf2[6] = 0; // null terminator
        let mut reader2 = ParcelReader::new(&buf2[..7]);
        assert_eq!(reader2.read_string8(), Err(ParcelError::BufferOverRead));
    }

    #[test]
    fn test_utf16_surrogate_pairs_and_null_terminator() {
        let mut buf = [0u8; 64];
        let mut writer = ParcelWriter::new(&mut buf);
        writer.write_string16_utf8("Hi 🎉!").unwrap();
        let written_len = writer.len();

        let mut reader = ParcelReader::new(&buf[..written_len]);
        let decoded = reader.read_string16().unwrap().unwrap();
        assert_eq!(decoded, "Hi 🎉!");
        assert_eq!(reader.remaining(), 0);
    }

    #[test]
    fn test_aidl_interface_enforce_and_security_denial() {
        let mut buf = [0u8; 128];
        let mut writer = ParcelWriter::new(&mut buf);
        writer.write_interface_token("android.location.ILocationManager").unwrap();
        let written_len = writer.len();

        // 1. Enforcing correct descriptor succeeds
        let mut reader_ok = ParcelReader::new(&buf[..written_len]);
        assert_eq!(reader_ok.enforce_interface("android.location.ILocationManager"), Ok(()));

        // 2. Enforcing mismatched descriptor fails closed
        let mut reader_bad = ParcelReader::new(&buf[..written_len]);
        assert_eq!(
            reader_bad.enforce_interface("android.os.IPowerManager"),
            Err(ParcelError::InterfaceMismatch)
        );
    }

    #[test]
    fn test_aidl_status_code_reply_roundtrip() {
        let mut buf = [0u8; 128];
        let mut writer = ParcelWriter::new(&mut buf);
        writer.write_exception(EX_SECURITY, "Permission Denial: Requires ACCESS_FINE_LOCATION").unwrap();
        let written_len = writer.len();

        let mut reader = ParcelReader::new(&buf[..written_len]);
        let exception_code = reader.read_i32().unwrap();
        assert_eq!(exception_code, EX_SECURITY);
        let msg = reader.read_string16().unwrap().unwrap();
        assert_eq!(msg, "Permission Denial: Requires ACCESS_FINE_LOCATION");
    }

    #[test]
    fn test_aidl_service_manager_audio_and_track_lifecycle() {
        let mut sm = AidlServiceManager::new();
        let mut caps = CapabilityTable::new(8);
        caps.insert(Capability {
            id: CapabilityId(1),
            cap_type: CapabilityType::IpcSend,
            rights: Rights::WRITE,
            object_id: binder_service_object(HANDLE_AUDIO),
        }).unwrap();
        caps.insert(Capability {
            id: CapabilityId(2),
            cap_type: CapabilityType::IpcSend,
            rights: Rights::WRITE,
            object_id: binder_service_object(HANDLE_AUDIO_PLAYER_BASE + 1),
        }).unwrap();

        let mut reply = [0u8; 256];

        // No PCM sink or mixer is attached to this runtime, so the device-audio
        // state surface fails closed. This test previously asserted the opposite
        // -- a volume of 50 reported as the device volume, a successful set to
        // 80, and `play` advancing the track to `Playing` -- which described an
        // audio device the service does not have. It now asserts the platform
        // truth: every device-audio-state transaction is refused with
        // EX_UNSUPPORTED_OPERATION while the local cache fields stay inert.
        assert_eq!(sm.audio_backend, AudioBackendState::Detached);

        // 1. getStreamVolume reports no device volume instead of the cache.
        let mut in_buf = [0u8; 128];
        let mut writer = ParcelWriter::new(&mut in_buf);
        writer.write_interface_token("android.media.IAudioService").unwrap();
        let in_len = writer.len();

        let len = sm.handle_aidl_transaction(HANDLE_AUDIO, 1, &in_buf[..in_len], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_UNSUPPORTED_OPERATION));
        assert_eq!(sm.audio_volume, 50, "the inert cache is not reported as device volume");

        // 2. setStreamVolume validates the request, then refuses: no mixer to
        //    apply the change to, so the cache is not mutated and nothing is
        //    confirmed.
        let mut set_buf = [0u8; 128];
        let mut writer = ParcelWriter::new(&mut set_buf);
        writer.write_interface_token("android.media.IAudioService").unwrap();
        writer.write_i32(80).unwrap();
        let set_len = writer.len();

        let len = sm.handle_aidl_transaction(HANDLE_AUDIO, 2, &set_buf[..set_len], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_UNSUPPORTED_OPERATION));
        assert_eq!(sm.audio_volume, 50, "a refused volume change does not mutate the cache");

        // A malformed request is still distinguishable from "no mixer": a
        // truncated request and an undersized reply both fail as BrFailedReply.
        assert_eq!(sm.handle_aidl_transaction(HANDLE_AUDIO, 2, &in_buf[..in_len], &mut reply, &caps),
            Err(BinderReturn::BrFailedReply));
        let mut short_reply = [0u8; 2];
        assert_eq!(sm.handle_aidl_transaction(HANDLE_AUDIO, 2, &set_buf[..set_len], &mut short_reply, &caps),
            Err(BinderReturn::BrFailedReply));
        assert_eq!(sm.audio_volume, 50);

        // 3. openAudioTrack allocates a real track record (a service-side fact),
        //    so it still succeeds and hands out a track handle.
        let mut open_buf = [0u8; 128];
        let mut writer = ParcelWriter::new(&mut open_buf);
        writer.write_interface_token("android.media.IAudioService").unwrap();
        writer.write_i32(48000).unwrap(); // sample_rate
        writer.write_i32(2).unwrap();     // channel_count
        writer.write_i32(1).unwrap();     // format
        let open_len = writer.len();

        let mut short_reply = [0u8; 4];
        assert_eq!(sm.handle_aidl_transaction(HANDLE_AUDIO, 3, &open_buf[..open_len], &mut short_reply, &caps),
            Err(BinderReturn::BrFailedReply));
        assert!(sm.audio_tracks.is_empty());
        assert_eq!(sm.next_track_id, 1);
        let len = sm.handle_aidl_transaction(HANDLE_AUDIO, 3, &open_buf[..open_len], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_NONE));
        let track_handle = reader.read_u32().unwrap();
        assert_eq!(track_handle, HANDLE_AUDIO_PLAYER_BASE + 1);

        // 4. play refuses: no PCM sink, so the track never reaches `Playing`.
        let len = sm.handle_aidl_transaction(track_handle, 1, &[], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_UNSUPPORTED_OPERATION));
        assert_eq!(sm.audio_tracks.get(&track_handle).unwrap().state, AudioTrackPlayState::Stopped);

        // 5. write refuses a well-formed PCM buffer: no PCM sink is attached.
        let mut write_buf = [0u8; 128];
        let mut writer = ParcelWriter::new(&mut write_buf);
        writer.write_byte_array(&[0x10, 0x20, 0x30, 0x40]).unwrap();
        let write_len = writer.len();

        let len = sm.handle_aidl_transaction(track_handle, 4, &write_buf[..write_len], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_UNSUPPORTED_OPERATION));
        assert_eq!(sm.audio_tracks.get(&track_handle).unwrap().bytes_written, 0);

        // 6. stop refuses as well: there is no playback to stop.
        let len = sm.handle_aidl_transaction(track_handle, 3, &[], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_UNSUPPORTED_OPERATION));
        assert_eq!(sm.audio_tracks.get(&track_handle).unwrap().state, AudioTrackPlayState::Stopped);
    }

    /// Opens an audio track against a fresh service and returns its handle.
    fn open_track_for_test(sm: &mut AidlServiceManager, caps: &CapabilityTable, reply: &mut [u8]) -> u32 {
        let mut buf = [0u8; 128];
        let mut writer = ParcelWriter::new(&mut buf);
        writer.write_interface_token("android.media.IAudioService").unwrap();
        writer.write_i32(48000).unwrap();
        writer.write_i32(2).unwrap();
        writer.write_i32(1).unwrap();
        let len = writer.len();
        let reply_len = sm
            .handle_aidl_transaction(HANDLE_AUDIO, 3, &buf[..len], reply, caps)
            .expect("openAudioTrack succeeds without a backend");
        let mut reader = ParcelReader::new(&reply[..reply_len]);
        assert_eq!(reader.read_i32(), Some(EX_NONE));
        reader.read_u32().expect("a track handle is returned")
    }

    fn audio_service_caps(track_handle: u32) -> CapabilityTable {
        let mut caps = CapabilityTable::new(8);
        caps.insert(Capability {
            id: CapabilityId(1),
            cap_type: CapabilityType::IpcSend,
            rights: Rights::WRITE,
            object_id: binder_service_object(HANDLE_AUDIO),
        })
        .unwrap();
        caps.insert(Capability {
            id: CapabilityId(2),
            cap_type: CapabilityType::IpcSend,
            rights: Rights::WRITE,
            object_id: binder_service_object(track_handle),
        })
        .unwrap();
        caps
    }

    #[test]
    fn audiotrack_play_without_pcm_sink_reports_unavailable() {
        let mut sm = AidlServiceManager::new();
        let mut reply = [0u8; 256];
        // Opening only needs the audio-service capability; the track capability
        // is added once the handle exists.
        let mut open_caps = CapabilityTable::new(8);
        open_caps.insert(Capability {
            id: CapabilityId(1),
            cap_type: CapabilityType::IpcSend,
            rights: Rights::WRITE,
            object_id: binder_service_object(HANDLE_AUDIO),
        })
        .unwrap();
        let track = open_track_for_test(&mut sm, &open_caps, &mut reply);
        let caps = audio_service_caps(track);

        // `play` must not report success without a PCM sink.
        let len = sm.handle_aidl_transaction(track, 1, &[], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_UNSUPPORTED_OPERATION));

        // `getPlayState` must not report `Playing`. With no backend attached it
        // fails closed with an exception rather than answering a state value.
        let len = sm.handle_aidl_transaction(track, 6, &[], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_UNSUPPORTED_OPERATION));

        // The cached track state was never advanced to `Playing`.
        assert_ne!(
            sm.audio_tracks.get(&track).unwrap().state,
            AudioTrackPlayState::Playing
        );
    }

    #[test]
    fn audiotrack_write_and_play_state_are_consistent() {
        let mut sm = AidlServiceManager::new();
        let mut reply = [0u8; 256];
        let mut open_caps = CapabilityTable::new(8);
        open_caps.insert(Capability {
            id: CapabilityId(1),
            cap_type: CapabilityType::IpcSend,
            rights: Rights::WRITE,
            object_id: binder_service_object(HANDLE_AUDIO),
        })
        .unwrap();
        let track = open_track_for_test(&mut sm, &open_caps, &mut reply);
        let caps = audio_service_caps(track);

        // play
        let len = sm.handle_aidl_transaction(track, 1, &[], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        let play_code = reader.read_i32().expect("play replies");

        // write: a well-formed PCM buffer
        let mut write_buf = [0u8; 128];
        let mut writer = ParcelWriter::new(&mut write_buf);
        writer.write_byte_array(&[0x01, 0x02, 0x03, 0x04]).unwrap();
        let write_len = writer.len();
        let len = sm
            .handle_aidl_transaction(track, 4, &write_buf[..write_len], &mut reply, &caps)
            .unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        let write_code = reader.read_i32().expect("write replies");

        // getPlayState
        let len = sm.handle_aidl_transaction(track, 6, &[], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        let state_code = reader.read_i32().expect("getPlayState replies");

        // A track cannot report successful playback while PCM writes are
        // unsupported: play, write and getPlayState all refuse with the same
        // "backend unavailable" reason, and the cached state is not `Playing`.
        assert_eq!(play_code, EX_UNSUPPORTED_OPERATION);
        assert_eq!(write_code, EX_UNSUPPORTED_OPERATION);
        assert_eq!(state_code, EX_UNSUPPORTED_OPERATION);
        assert_ne!(
            sm.audio_tracks.get(&track).unwrap().state,
            AudioTrackPlayState::Playing
        );
        assert_eq!(sm.audio_tracks.get(&track).unwrap().bytes_written, 0);
    }

    #[test]
    fn audiotrack_volume_without_a_mixer_reports_unavailable() {
        let mut sm = AidlServiceManager::new();
        let mut caps = CapabilityTable::new(8);
        caps.insert(Capability {
            id: CapabilityId(1),
            cap_type: CapabilityType::IpcSend,
            rights: Rights::WRITE,
            object_id: binder_service_object(HANDLE_AUDIO),
        })
        .unwrap();
        let mut reply = [0u8; 256];

        // getStreamVolume does not report a confirmed device volume.
        let mut in_buf = [0u8; 128];
        let mut writer = ParcelWriter::new(&mut in_buf);
        writer.write_interface_token("android.media.IAudioService").unwrap();
        let in_len = writer.len();
        let len = sm
            .handle_aidl_transaction(HANDLE_AUDIO, 1, &in_buf[..in_len], &mut reply, &caps)
            .unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_UNSUPPORTED_OPERATION));

        // setStreamVolume does not confirm a change to a device volume, and the
        // inert cache is not mutated.
        let mut set_buf = [0u8; 128];
        let mut writer = ParcelWriter::new(&mut set_buf);
        writer.write_interface_token("android.media.IAudioService").unwrap();
        writer.write_i32(70).unwrap();
        let set_len = writer.len();
        let len = sm
            .handle_aidl_transaction(HANDLE_AUDIO, 2, &set_buf[..set_len], &mut reply, &caps)
            .unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_UNSUPPORTED_OPERATION));
        assert_eq!(sm.audio_volume, 50);

        // The per-track setVolume transaction refuses as well.
        let track = open_track_for_test(&mut sm, &caps, &mut reply);
        let mut vol_caps = audio_service_caps(track);
        let mut vol_buf = [0u8; 128];
        let mut writer = ParcelWriter::new(&mut vol_buf);
        writer.write_float(0.5).unwrap();
        let vol_len = writer.len();
        let len = sm
            .handle_aidl_transaction(track, 5, &vol_buf[..vol_len], &mut reply, &vol_caps)
            .unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_UNSUPPORTED_OPERATION));
    }

    #[test]
    fn test_aidl_camera_sensor_telephony_services() {
        let mut sm = AidlServiceManager::new();
        let mut caps = CapabilityTable::new(8);
        caps.insert(Capability {
            id: CapabilityId(1),
            cap_type: CapabilityType::IpcSend,
            rights: Rights::WRITE,
            object_id: binder_service_object(HANDLE_CAMERA),
        }).unwrap();
        caps.insert(Capability {
            id: CapabilityId(2),
            cap_type: CapabilityType::IpcSend,
            rights: Rights::WRITE,
            object_id: binder_service_object(HANDLE_SENSOR),
        }).unwrap();
        caps.insert(Capability {
            id: CapabilityId(3),
            cap_type: CapabilityType::IpcSend,
            rights: Rights::WRITE,
            object_id: binder_service_object(HANDLE_TELEPHONY),
        }).unwrap();
        caps.insert(Capability {
            id: CapabilityId(4),
            cap_type: CapabilityType::IpcSend,
            rights: Rights::WRITE,
            object_id: binder_service_object(HANDLE_TELEPHONY_REGISTRY),
        }).unwrap();

        let mut reply = [0u8; 256];

        // 1. Camera: getNumberOfCameras returns 0 (Platform truth)
        let mut cam_buf = [0u8; 128];
        let mut writer = ParcelWriter::new(&mut cam_buf);
        writer.write_interface_token("android.hardware.ICameraService").unwrap();
        let cam_len = writer.len();

        let len = sm.handle_aidl_transaction(HANDLE_CAMERA, 1, &cam_buf[..cam_len], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_NONE));
        assert_eq!(reader.read_i32(), Some(0));

        // Camera: connectDevice fails closed with EX_SERVICE_SPECIFIC
        let len = sm.handle_aidl_transaction(HANDLE_CAMERA, 3, &cam_buf[..cam_len], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_SERVICE_SPECIFIC));

        // 2. Sensor: getSensorList returns 0 sensors
        let mut sensor_buf = [0u8; 128];
        let mut writer = ParcelWriter::new(&mut sensor_buf);
        writer.write_interface_token("android.gui.SensorServer").unwrap();
        let sensor_len = writer.len();

        let len = sm.handle_aidl_transaction(HANDLE_SENSOR, 1, &sensor_buf[..sensor_len], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_NONE));
        assert_eq!(reader.read_i32(), Some(0));

        // 3. Telephony: getCallState, getSimState, getNetworkOperator
        let mut tel_buf = [0u8; 128];
        let mut writer = ParcelWriter::new(&mut tel_buf);
        writer.write_interface_token("com.android.internal.telephony.ITelephony").unwrap();
        let tel_len = writer.len();

        let len = sm.handle_aidl_transaction(HANDLE_TELEPHONY, 1, &tel_buf[..tel_len], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_UNSUPPORTED_OPERATION));

        let len = sm.handle_aidl_transaction(HANDLE_TELEPHONY, 2, &tel_buf[..tel_len], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_NONE));
        assert_eq!(reader.read_i32(), Some(0)); // SIM_STATE_UNKNOWN

        let len = sm.handle_aidl_transaction(HANDLE_TELEPHONY, 3, &tel_buf[..tel_len], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_NONE));
        assert_eq!(reader.read_string16(), Ok(Some(String::new())));

        // Telephony: getDeviceId is unconditionally denied!
        let len = sm.handle_aidl_transaction(HANDLE_TELEPHONY, 4, &tel_buf[..tel_len], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_SECURITY));

        // 4. Telephony Registry: no backend for listen, notifyCallState denied
        let mut reg_buf = [0u8; 128];
        let mut writer = ParcelWriter::new(&mut reg_buf);
        writer.write_interface_token("com.android.internal.telephony.ITelephonyRegistry").unwrap();
        let reg_len = writer.len();

        let len = sm.handle_aidl_transaction(HANDLE_TELEPHONY_REGISTRY, 1, &reg_buf[..reg_len], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_UNSUPPORTED_OPERATION));

        let len = sm.handle_aidl_transaction(HANDLE_TELEPHONY_REGISTRY, 2, &reg_buf[..reg_len], &mut reply, &caps).unwrap();
        let mut reader = ParcelReader::new(&reply[..len]);
        assert_eq!(reader.read_i32(), Some(EX_SECURITY));

        // 5. Capability denial: caller without IpcSend capability for handle is rejected
        let empty_caps = CapabilityTable::new(4);
        assert_eq!(
            sm.handle_aidl_transaction(HANDLE_CAMERA, 1, &cam_buf[..cam_len], &mut reply, &empty_caps),
            Err(BinderReturn::BrSecurityDenied)
        );
    }

    #[test]
    fn test_aidl_missing_or_mismatched_interface_token_rejected_and_track_overflow_bounded() {
        let mut sm = AidlServiceManager::new();
        let mut caps = CapabilityTable::new(8);
        for (idx, handle) in [
            HANDLE_AUDIO,
            HANDLE_CAMERA,
            HANDLE_SENSOR,
            HANDLE_TELEPHONY,
            HANDLE_TELEPHONY_REGISTRY,
        ]
        .iter()
        .enumerate()
        {
            caps.insert(Capability {
                id: CapabilityId((idx + 1) as u64),
                cap_type: CapabilityType::IpcSend,
                rights: Rights::WRITE,
                object_id: binder_service_object(*handle),
            })
            .unwrap();
        }

        let mut reply = [0u8; 256];
        let mut wrong_buf = [0u8; 128];
        let mut writer = ParcelWriter::new(&mut wrong_buf);
        writer.write_interface_token("com.evil.WrongInterface").unwrap();
        let wrong_len = writer.len();

        for &handle in &[
            HANDLE_AUDIO,
            HANDLE_CAMERA,
            HANDLE_SENSOR,
            HANDLE_TELEPHONY,
            HANDLE_TELEPHONY_REGISTRY,
        ] {
            // Empty parcel (missing interface token) -> BrSecurityDenied
            assert_eq!(
                sm.handle_aidl_transaction(handle, 1, &[], &mut reply, &caps),
                Err(BinderReturn::BrSecurityDenied)
            );
            // Wrong interface token -> BrSecurityDenied
            assert_eq!(
                sm.handle_aidl_transaction(handle, 1, &wrong_buf[..wrong_len], &mut reply, &caps),
                Err(BinderReturn::BrSecurityDenied)
            );
        }

        // openAudioTrack exhaustion returns BrFailedReply instead of colliding handles
        let mut audio_buf = [0u8; 128];
        let mut aw = ParcelWriter::new(&mut audio_buf);
        aw.write_interface_token("android.media.IAudioService").unwrap();
        aw.write_i32(48000).unwrap();
        aw.write_i32(2).unwrap();
        aw.write_i32(1).unwrap();
        let audio_len = aw.len();
        sm.next_track_id = u32::MAX - HANDLE_AUDIO_PLAYER_BASE + 1;
        assert_eq!(
            sm.handle_aidl_transaction(HANDLE_AUDIO, 3, &audio_buf[..audio_len], &mut reply, &caps),
            Err(BinderReturn::BrFailedReply)
        );
    }

    #[test]
    fn test_read_interface_token_bounds_and_microg_checked_capability_gating() {
        // Negative char_count rejected
        let mut neg_buf = [0u8; 16];
        neg_buf[0..4].copy_from_slice(&STRICT_MODE_PENALTY_GATHER.to_le_bytes());
        neg_buf[4..8].copy_from_slice(&(-5i32).to_le_bytes());
        assert_eq!(ParcelReader::new(&neg_buf).read_interface_token(), None);

        // Oversized char_count > MAX_STRING_LENGTH rejected
        let mut big_buf = [0u8; 16];
        big_buf[0..4].copy_from_slice(&STRICT_MODE_PENALTY_GATHER.to_le_bytes());
        big_buf[4..8].copy_from_slice(&((MAX_STRING_LENGTH as i32) + 1).to_le_bytes());
        assert_eq!(ParcelReader::new(&big_buf).read_interface_token(), None);

        // handle_microg_transaction_checked enforces IpcSend on binder_service_object(handle)
        let mut mediator = BinderMediator::new();
        let empty_caps = CapabilityTable::new(4);
        let mut reply = [0u8; 256];
        assert_eq!(
            mediator.handle_microg_transaction_checked(
                HANDLE_MICROG_LOCATION,
                1,
                &[],
                &mut reply,
                &empty_caps,
            ),
            Err(BinderReturn::BrSecurityDenied)
        );

        let mut loc_caps = CapabilityTable::new(4);
        loc_caps
            .insert(Capability {
                id: CapabilityId(1),
                cap_type: CapabilityType::IpcSend,
                rights: Rights::WRITE,
                object_id: binder_service_object(HANDLE_MICROG_LOCATION),
            })
            .unwrap();
        let len = mediator
            .handle_microg_transaction_checked(HANDLE_MICROG_LOCATION, 1, &[], &mut reply, &loc_caps)
            .expect("authorized microG call must succeed");
        assert!(len >= 8);
    }
}
