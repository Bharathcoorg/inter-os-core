// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! InterOS Ring-3 guest OTA update service (`update-agent`).
//!
//! Responsibilities:
//! - Discover and verify staged signed OTA packages (`INTSOTA1`) using `interos-ota`
//!   (board, architecture, anti-rollback version floor, SHA-256 digest, Ed25519
//!   signature, and trusted publisher check).
//! - Apply verified packages into the inactive A/B slot with real byte/stage
//!   progress reporting.
//! - Report current version, active/target slot, progress, success, failure
//!   reason, and rollback state over capability-gated IPC and `ota.*` settings.
//! - Trigger durable trial confirmation only after the launcher milestone is
//!   reached.
//!
//! Security & Platform Truth:
//! - `#![no_std]` with zero third-party crates and zero heap allocation in the
//!   IPC/settings/service loop.
//! - Zero ambient authority: every privileged operation requires an explicit
//!   non-zero `CapHandle`, and every mutating verb (apply, confirm, rollback)
//!   additionally requires the dedicated `ota.management` capability.
//! - Never fabricates progress, version, signature verification, or success;
//!   missing kernel/Ring-3 primitives report `NOT IMPLEMENTED` honestly.

#![no_std]

#[cfg(test)]
extern crate std;

use interos_ota::package::{
    verify_package, PackageError, PackageManifest, ARCH_X86_64, BOARD_X86_QEMU_PHONE,
    PACKAGE_HEADER_LEN,
};
use interos_ota::policy::{accepts_version, select_boot_slot};
use interos_ota::state::{OtaError, OtaState, Slot, SlotStatus};
use interos_std as ios;

/// IPC magic for OTA update service messages.
pub const OTA_IPC_MAGIC: [u8; 4] = *b"IOTA";

/// IPC message type for requests sent to `update-agent`.
pub const OTA_MSG_REQUEST: u32 = 0x4F54_4101;

/// IPC message type for responses sent by `update-agent`.
pub const OTA_MSG_RESPONSE: u32 = 0x4F54_4102;

/// Fixed size of an encoded `OtaIpcRequest`.
pub const OTA_IPC_REQUEST_LEN: usize = 16;

/// Fixed size of an encoded `OtaIpcResponse`.
pub const OTA_IPC_RESPONSE_LEN: usize = 128;

/// Maximum length of the UTF-8 reason field inside `OtaIpcResponse`.
pub const OTA_REASON_MAX_LEN: usize = 64;

/// Maximum staged package buffer size for Ring-3 fixed-buffer inspection.
pub const MAX_STAGED_PACKAGE_BYTES: usize = 16 * 1024;

/// Candidate VFS paths checked for staged signed update packages.
pub const STAGED_PACKAGE_PATHS: [&str; 2] = ["/data/ota/update.iota", "/ota/update.iota"];

/// Settings keys published/observed by `update-agent`.
pub mod settings_keys {
    pub const STATUS: &str = "ota.status";
    pub const CURRENT_VERSION: &str = "ota.current_version";
    pub const ACTIVE_SLOT: &str = "ota.active_slot";
    pub const TARGET_SLOT: &str = "ota.target_slot";
    pub const AVAILABLE_VERSION: &str = "ota.available_version";
    pub const INSTALLED_VERSION: &str = "ota.installed_version";
    pub const PROGRESS: &str = "ota.progress";
    pub const FAILURE_REASON: &str = "ota.failure_reason";
    pub const ROLLBACK_STATE: &str = "ota.rollback_state";
    pub const LAUNCHER_MILESTONE: &str = "ota.milestone.launcher";
    pub const COMMAND: &str = "ota.command";
}

/// Explicit generation-counted capability handle. Zero is never valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapHandle(pub u64);

impl CapHandle {
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }
}

/// Explicit capability bundle held by `update-agent`.
///
/// Every privileged operation checks the specific `CapHandle` it needs; there is
/// no ambient lookup or fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UpdateCapabilities {
    pub fs_read: Option<CapHandle>,
    pub fs_write: Option<CapHandle>,
    pub ipc_send: Option<CapHandle>,
    pub ipc_recv: Option<CapHandle>,
    pub system_control: Option<CapHandle>,
    pub event_poll: Option<CapHandle>,
    /// Authority to replace the image the device runs.
    ///
    /// WHY it is separate: applying, confirming or rolling back an update
    /// rewrites every program on the device, so the authority to do it is
    /// named on its own rather than borrowed from a bundle that also carries
    /// power, clock or device-policy authority.
    pub ota_management: Option<CapHandle>,
}

impl UpdateCapabilities {
    /// Resolves capabilities already present in the task's capability table.
    #[cfg(target_os = "none")]
    pub fn from_process_handles() -> Self {
        let lookup = |cap_type: u64| -> Option<CapHandle> {
            match ios::capability_handle(cap_type, 0) {
                Ok(h) if h != 0 => Some(CapHandle(h)),
                _ => None,
            }
        };
        Self {
            fs_read: lookup(ios::cap_type::FILE_SYSTEM_READ),
            fs_write: lookup(ios::cap_type::FILE_SYSTEM_WRITE),
            ipc_send: lookup(ios::cap_type::IPC_SEND),
            ipc_recv: lookup(ios::cap_type::IPC_RECEIVE),
            system_control: lookup(ios::cap_type::SYSTEM_CONTROL),
            event_poll: lookup(ios::cap_type::EVENT_POLL),
            ota_management: lookup(ios::cap_type::OTA_MANAGEMENT),
        }
    }

    fn require(handle: Option<CapHandle>, name: &'static str) -> Result<CapHandle, UpdateError> {
        match handle {
            Some(h) if h.is_valid() => Ok(h),
            _ => Err(UpdateError::CapabilityDenied(name)),
        }
    }

    /// Requires the dedicated OTA management authority for a mutating verb.
    ///
    /// WHY it is checked ahead of the supporting authorities: applying,
    /// confirming or rolling back an update replaces the image every process
    /// on the device runs from, so a refusal must name the authority that is
    /// actually missing, and it must happen before any state is touched.
    fn require_ota_management(&self) -> Result<CapHandle, UpdateError> {
        Self::require(self.ota_management, "ota_management")
    }

    /// Whether this service may write the `ota.` settings namespace.
    ///
    /// WHY THE OTA AUTHORITY IS ENOUGH: the kernel mediates every
    /// inactive-slot write behind the OTA management authority, so this
    /// service deliberately holds no filesystem-write authority. The kernel
    /// therefore lets a holder of the OTA authority write the `ota.` namespace
    /// and nothing else -- a namespace rather than a flag, because the
    /// authority that may replace the running image may publish the running
    /// image's update state and may not write another component's state.
    ///
    /// WHY THE SERVICE MUST BE ABLE TO PUBLISH: the Settings screen reads
    /// `ota.status`. A service that could not publish its own state would be a
    /// service the Settings screen reports as unavailable, which is a report
    /// about a device that does not exist rather than about a policy that was
    /// applied.
    fn may_write_status(&self) -> bool {
        self.fs_write.is_some() || self.ota_management.is_some()
    }

    /// Requires the authority that lets this service publish its status.
    fn require_status_write(&self) -> Result<(), UpdateError> {
        if self.may_write_status() {
            Ok(())
        } else {
            Err(UpdateError::CapabilityDenied("ota_management"))
        }
    }
}

/// High-level update lifecycle state reported over IPC and settings.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateState {
    Idle = 0,
    Checking = 1,
    Available = 2,
    Applying = 3,
    Succeeded = 4,
    Failed = 5,
    RolledBack = 6,
    Unavailable = 7,
}

impl UpdateState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Checking => "checking",
            Self::Available => "available",
            Self::Applying => "applying",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::RolledBack => "rolled_back",
            Self::Unavailable => "unavailable",
        }
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Idle),
            1 => Some(Self::Checking),
            2 => Some(Self::Available),
            3 => Some(Self::Applying),
            4 => Some(Self::Succeeded),
            5 => Some(Self::Failed),
            6 => Some(Self::RolledBack),
            7 => Some(Self::Unavailable),
            _ => None,
        }
    }
}

/// Durable rollback / trial state reported over IPC and settings.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackState {
    None = 0,
    Testing = 1,
    Confirmed = 2,
    RolledBack = 3,
}

impl RollbackState {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Testing),
            2 => Some(Self::Confirmed),
            3 => Some(Self::RolledBack),
            _ => None,
        }
    }
}

/// Errors returned by `update-agent` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateError {
    CapabilityDenied(&'static str),
    NotImplemented(&'static str),
    NoPackageStaged,
    PackageTooLarge,
    PackageInvalid(PackageError),
    PublisherNotTrusted,
    /// The device's own signature policy refuses this package.
    DevicePolicyRefused,
    Ota(OtaError),
    IoFailed,
    InvalidRequest,
}

impl UpdateError {
    pub fn reason_str(&self) -> &'static str {
        match self {
            Self::CapabilityDenied("fs_read") => "capability denied: FILE_SYSTEM_READ",
            Self::CapabilityDenied("fs_write") => "capability denied: FILE_SYSTEM_WRITE",
            Self::CapabilityDenied("system_control") => "capability denied: SYSTEM_CONTROL",
            Self::CapabilityDenied("ipc_send") => "capability denied: IPC_SEND",
            Self::CapabilityDenied("ipc_recv") => "capability denied: IPC_RECEIVE",
            Self::CapabilityDenied("ota_management") => "capability denied: OTA_MANAGEMENT",
            Self::CapabilityDenied(_) => "capability denied",
            Self::NotImplemented(msg) => msg,
            Self::NoPackageStaged => "no signed update package staged",
            Self::PackageTooLarge => "staged package exceeds fixed buffer",
            Self::PackageInvalid(PackageError::TooShort) => "package too short",
            Self::PackageInvalid(PackageError::BadMagic) => "invalid package magic",
            Self::PackageInvalid(PackageError::BadFormatVersion) => "unsupported package format",
            Self::PackageInvalid(PackageError::BadHeaderLength) => "invalid package header length",
            Self::PackageInvalid(PackageError::BadSignedLength) => "invalid signed region length",
            Self::PackageInvalid(PackageError::ImageTruncated) => "package image truncated",
            Self::PackageInvalid(PackageError::DigestMismatch) => "package digest mismatch",
            Self::PackageInvalid(PackageError::WrongBoard { .. }) => "package board mismatch",
            Self::PackageInvalid(PackageError::WrongArchitecture { .. }) => {
                "package architecture mismatch"
            }
            Self::PackageInvalid(PackageError::VersionTooOld { .. }) => {
                "anti-rollback: version below floor"
            }
            Self::PackageInvalid(PackageError::SignatureInvalid) => "invalid package signature",
            Self::PublisherNotTrusted => "package publisher not trusted",
            Self::DevicePolicyRefused => "the device's signature policy refuses this package",
            Self::Ota(OtaError::AntiRollback) => "anti-rollback: version below floor",
            Self::Ota(OtaError::SlotDigestMismatch) => "slot digest mismatch",
            Self::Ota(OtaError::SlotHeaderCorrupt) => "slot header corrupt",
            Self::Ota(OtaError::SlotContentMissing) => "slot content missing",
            Self::Ota(OtaError::SlotContentTooLarge) => "slot content too large",
            Self::Ota(OtaError::SlotNotBootable) => "slot not bootable",
            Self::Ota(OtaError::NoBootableSlot) => "no bootable rollback slot",
            Self::Ota(OtaError::PersistenceFailed) => "ota persistence failed",
            Self::Ota(_) => "ota store error",
            Self::IoFailed => "platform I/O failed",
            Self::InvalidRequest => "invalid OTA IPC request",
        }
    }
}

/// IPC operations exposed by `update-agent`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtaIpcOp {
    GetStatus = 1,
    CheckUpdate = 2,
    ApplyUpdate = 3,
    ConfirmTrial = 4,
    Rollback = 5,
}

impl OtaIpcOp {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::GetStatus),
            2 => Some(Self::CheckUpdate),
            3 => Some(Self::ApplyUpdate),
            4 => Some(Self::ConfirmTrial),
            5 => Some(Self::Rollback),
            _ => None,
        }
    }
}

/// Fixed-width 16-byte IPC request for `update-agent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaIpcRequest {
    pub op: OtaIpcOp,
    pub flags: u8,
    pub request_id: u32,
}

impl OtaIpcRequest {
    pub fn encode(&self) -> [u8; OTA_IPC_REQUEST_LEN] {
        let mut out = [0u8; OTA_IPC_REQUEST_LEN];
        out[0..4].copy_from_slice(&OTA_IPC_MAGIC);
        out[4] = 1; // protocol version
        out[5] = self.op as u8;
        out[6] = self.flags;
        out[8..12].copy_from_slice(&self.request_id.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < OTA_IPC_REQUEST_LEN || buf[0..4] != OTA_IPC_MAGIC || buf[4] != 1 {
            return None;
        }
        let op = OtaIpcOp::from_u8(buf[5])?;
        let flags = buf[6];
        let request_id = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        Some(Self {
            op,
            flags,
            request_id,
        })
    }
}

/// Fixed-width 128-byte IPC response from `update-agent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaIpcResponse {
    pub op: OtaIpcOp,
    pub ok: bool,
    pub state: UpdateState,
    pub active_slot: u8, // b'A' or b'B'
    pub target_slot: u8, // b'A', b'B', or 0
    pub progress_pct: u8,
    pub rollback_state: RollbackState,
    pub attempts_left: u8,
    pub request_id: u32,
    pub current_version: u32,
    pub available_version: u32,
    pub installed_version: u32,
    pub reason_len: u8,
    pub reason: [u8; OTA_REASON_MAX_LEN],
}

impl OtaIpcResponse {
    pub fn encode(&self) -> [u8; OTA_IPC_RESPONSE_LEN] {
        let mut out = [0u8; OTA_IPC_RESPONSE_LEN];
        out[0..4].copy_from_slice(&OTA_IPC_MAGIC);
        out[4] = 1; // protocol version
        out[5] = self.op as u8;
        out[6] = if self.ok { 1 } else { 0 };
        out[7] = self.state as u8;
        out[8] = self.active_slot;
        out[9] = self.target_slot;
        out[10] = self.progress_pct;
        out[11] = self.rollback_state as u8;
        out[12] = self.attempts_left;
        out[16..20].copy_from_slice(&self.request_id.to_le_bytes());
        out[20..24].copy_from_slice(&self.current_version.to_le_bytes());
        out[24..28].copy_from_slice(&self.available_version.to_le_bytes());
        out[28..32].copy_from_slice(&self.installed_version.to_le_bytes());
        let len = (self.reason_len as usize).min(OTA_REASON_MAX_LEN);
        out[32] = len as u8;
        out[36..36 + len].copy_from_slice(&self.reason[..len]);
        out
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < OTA_IPC_RESPONSE_LEN || buf[0..4] != OTA_IPC_MAGIC || buf[4] != 1 {
            return None;
        }
        let op = OtaIpcOp::from_u8(buf[5])?;
        let ok = buf[6] != 0;
        let state = UpdateState::from_u8(buf[7])?;
        let rollback_state = RollbackState::from_u8(buf[11])?;
        let reason_len = buf[32].min(OTA_REASON_MAX_LEN as u8);
        let mut reason = [0u8; OTA_REASON_MAX_LEN];
        reason[..reason_len as usize].copy_from_slice(&buf[36..36 + reason_len as usize]);
        Some(Self {
            op,
            ok,
            state,
            active_slot: buf[8],
            target_slot: buf[9],
            progress_pct: buf[10],
            rollback_state,
            attempts_left: buf[12],
            request_id: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
            current_version: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
            available_version: u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]),
            installed_version: u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]),
            reason_len,
            reason,
        })
    }

    pub fn reason_str(&self) -> &str {
        let len = (self.reason_len as usize).min(OTA_REASON_MAX_LEN);
        core::str::from_utf8(&self.reason[..len]).unwrap_or("")
    }
}

/// Platform abstraction for `update-agent`.
///
/// Separates OS syscall I/O from the pure OTA state machine so host tests can
/// run against `interos_ota::OtaEngine` and `FakeDevice` while Ring-3 uses
/// explicit-capability syscalls.
pub trait UpdatePlatform {
    fn board_id(&self) -> u32 {
        BOARD_X86_QEMU_PHONE
    }

    fn arch_id(&self) -> u32 {
        ARCH_X86_64
    }

    /// Reads the staged signed package bytes into `out`, returning `Ok(Some(len))`
    /// if a package is staged or `Ok(None)` if none is present.
    fn read_staged_package(&mut self, out: &mut [u8]) -> Result<Option<usize>, UpdateError>;

    /// Reads the current durable A/B metadata state.
    fn current_ota_state(&mut self) -> Result<OtaState, UpdateError>;

    /// Verifies an Ed25519 signature over `msg` under `pubkey`.
    fn verify_ed25519(
        &self,
        pubkey: &[u8; 32],
        sig: &[u8; 64],
        msg: &[u8],
    ) -> Result<bool, UpdateError>;

    /// Checks whether `pubkey` is in the device's trusted OTA publisher set.
    fn is_trusted_publisher(&self, pubkey: &[u8; 32]) -> Result<bool, UpdateError>;

    /// Asks the device whether it would admit this package under its own
    /// signature policy.
    ///
    /// WHY THE DEVICE IS ASKED: the post-quantum policy lives in the kernel,
    /// and this service runs in userspace where an ML-DSA signature cannot be
    /// verified. A package the device will refuse must not be reported as
    /// available, or this surface would promise an update the device will not
    /// take.
    fn package_admitted_by_device(&self, package: &[u8]) -> Result<bool, UpdateError>;

    /// Stages a verified package into the inactive slot, invoking `on_progress`
    /// with real percentage milestones (0..=100) as sectors are written, flushed,
    /// read back, and metadata is committed.
    fn stage_verified_package(
        &mut self,
        package: &[u8],
        expected_board: u32,
        expected_arch: u32,
        on_progress: &mut dyn FnMut(u8),
    ) -> Result<(Slot, u32), UpdateError>;

    /// Confirms the active trial slot as `Valid` after launcher milestone.
    fn confirm_trial_boot(&mut self) -> Result<(), UpdateError>;

    /// Rolls back from the active slot to the alternate bootable slot.
    fn rollback_slot(&mut self) -> Result<Slot, UpdateError>;

    /// Reads a platform setting.
    fn read_setting(&self, key: &str, out: &mut [u8]) -> Result<usize, UpdateError>;

    /// Writes a platform setting.
    fn write_setting(&mut self, key: &str, val: &[u8]) -> Result<(), UpdateError>;
}

/// Guest update service state machine.
pub struct UpdateAgent<P: UpdatePlatform> {
    platform: P,
    caps: UpdateCapabilities,
    state: UpdateState,
    active_slot: Slot,
    target_slot: Option<Slot>,
    current_version: u32,
    highest_version: u32,
    available_version: u32,
    installed_version: u32,
    progress_pct: u8,
    rollback_state: RollbackState,
    attempts_left: u8,
    failure_len: u8,
    failure_reason: [u8; OTA_REASON_MAX_LEN],
    milestone_confirmed: bool,
}

impl<P: UpdatePlatform> UpdateAgent<P> {
    pub fn new(platform: P, caps: UpdateCapabilities, fallback_version: u32) -> Self {
        Self {
            platform,
            caps,
            state: UpdateState::Idle,
            active_slot: Slot::SlotA,
            target_slot: None,
            current_version: fallback_version,
            highest_version: fallback_version,
            available_version: 0,
            installed_version: 0,
            progress_pct: 0,
            rollback_state: RollbackState::None,
            attempts_left: 0,
            failure_len: 0,
            failure_reason: [0u8; OTA_REASON_MAX_LEN],
            milestone_confirmed: false,
        }
    }

    pub fn platform(&self) -> &P {
        &self.platform
    }

    pub fn platform_mut(&mut self) -> &mut P {
        &mut self.platform
    }

    pub fn state(&self) -> UpdateState {
        self.state
    }

    pub fn active_slot(&self) -> Slot {
        self.active_slot
    }

    pub fn target_slot(&self) -> Option<Slot> {
        self.target_slot
    }

    pub fn current_version(&self) -> u32 {
        self.current_version
    }

    pub fn available_version(&self) -> u32 {
        self.available_version
    }

    pub fn installed_version(&self) -> u32 {
        self.installed_version
    }

    pub fn progress_pct(&self) -> u8 {
        self.progress_pct
    }

    pub fn rollback_state(&self) -> RollbackState {
        self.rollback_state
    }

    pub fn failure_reason(&self) -> &str {
        let len = (self.failure_len as usize).min(OTA_REASON_MAX_LEN);
        core::str::from_utf8(&self.failure_reason[..len]).unwrap_or("")
    }

    fn set_failure_reason(&mut self, msg: &str) {
        let bytes = msg.as_bytes();
        let len = bytes.len().min(OTA_REASON_MAX_LEN);
        self.failure_reason = [0u8; OTA_REASON_MAX_LEN];
        self.failure_reason[..len].copy_from_slice(&bytes[..len]);
        self.failure_len = len as u8;
    }

    fn clear_failure_reason(&mut self) {
        self.failure_len = 0;
        self.failure_reason = [0u8; OTA_REASON_MAX_LEN];
    }

    /// Synchronizes in-memory metadata from the platform's durable OTA store.
    pub fn sync_from_platform(&mut self) -> Result<(), UpdateError> {
        match self.platform.current_ota_state() {
            Ok(ota) => {
                self.active_slot = ota.active_slot;
                let active_meta = ota.slot(ota.active_slot);
                self.current_version = active_meta.version;
                self.highest_version = ota.highest_version();
                self.attempts_left = active_meta.boot_tries_left;
                self.rollback_state = match active_meta.status {
                    SlotStatus::Testing => RollbackState::Testing,
                    SlotStatus::Valid => {
                        if ota.slot(ota.active_slot.alternate()).status == SlotStatus::Corrupted {
                            RollbackState::RolledBack
                        } else {
                            RollbackState::Confirmed
                        }
                    }
                    SlotStatus::Corrupted => RollbackState::RolledBack,
                    SlotStatus::Unverified => RollbackState::None,
                };
                if self.rollback_state == RollbackState::RolledBack
                    && self.state == UpdateState::Idle
                {
                    self.state = UpdateState::RolledBack;
                }
                let _ = self.publish_settings();
                Ok(())
            }
            Err(err) => {
                if matches!(err, UpdateError::NotImplemented(_)) {
                    self.state = UpdateState::Unavailable;
                    self.set_failure_reason(err.reason_str());
                    let _ = self.publish_settings();
                }
                Err(err)
            }
        }
    }

    /// Publishes current state to `ota.*` settings keys.
    ///
    /// WHY THE OTA AUTHORITY IS ACCEPTED HERE: the kernel grants this service
    /// the OTA management authority and withholds filesystem-write authority,
    /// because the kernel itself mediates every write the service would need
    /// on the media. The status namespace follows the same rule: the service
    /// that owns the update may publish the update's state.
    pub fn publish_settings(&mut self) -> Result<(), UpdateError> {
        self.caps.require_status_write()?;
        let mut buf = [0u8; 32];

        self.platform
            .write_setting(settings_keys::STATUS, self.state.as_str().as_bytes())?;
        self.platform.write_setting(
            settings_keys::CURRENT_VERSION,
            format_u32(self.current_version, &mut buf),
        )?;
        self.platform
            .write_setting(settings_keys::ACTIVE_SLOT, slot_label(self.active_slot))?;
        let target = match self.target_slot {
            Some(s) => slot_label(s),
            None => b"",
        };
        self.platform.write_setting(settings_keys::TARGET_SLOT, target)?;
        self.platform.write_setting(
            settings_keys::AVAILABLE_VERSION,
            format_u32(self.available_version, &mut buf),
        )?;
        self.platform.write_setting(
            settings_keys::INSTALLED_VERSION,
            format_u32(self.installed_version, &mut buf),
        )?;
        self.platform.write_setting(
            settings_keys::PROGRESS,
            format_u32(self.progress_pct as u32, &mut buf),
        )?;

        let reason_len = (self.failure_len as usize).min(OTA_REASON_MAX_LEN);
        self.platform
            .write_setting(settings_keys::FAILURE_REASON, &self.failure_reason[..reason_len])?;

        let rb_bytes: &[u8] = match self.rollback_state {
            RollbackState::None => b"none",
            RollbackState::Confirmed => b"confirmed",
            RollbackState::RolledBack => b"rolled_back",
            RollbackState::Testing => format_testing(self.attempts_left, &mut buf),
        };
        self.platform
            .write_setting(settings_keys::ROLLBACK_STATE, rb_bytes)?;
        Ok(())
    }

    /// Verifies a staged package buffer against board, architecture, version
    /// floor, image digest, Ed25519 signature, and trusted publisher list.
    fn verify_staged_bytes(&self, package: &[u8]) -> Result<PackageManifest, UpdateError> {
        if package.len() < PACKAGE_HEADER_LEN {
            return Err(UpdateError::PackageInvalid(PackageError::TooShort));
        }
        let manifest_preview =
            PackageManifest::decode(package).map_err(UpdateError::PackageInvalid)?;
        if !self
            .platform
            .is_trusted_publisher(&manifest_preview.publisher_key)?
        {
            return Err(UpdateError::PublisherNotTrusted);
        }

        let sig_err: core::cell::Cell<Option<UpdateError>> = core::cell::Cell::new(None);
        let minimum_version = self.highest_version.saturating_add(1);
        let res = verify_package(
            package,
            self.platform.board_id(),
            self.platform.arch_id(),
            minimum_version,
            |pk, sig, msg| match self.platform.verify_ed25519(pk, sig, msg) {
                Ok(valid) => valid,
                Err(e) => {
                    sig_err.set(Some(e));
                    false
                }
            },
        );
        if let Some(e) = sig_err.get() {
            return Err(e);
        }
        res.map_err(UpdateError::PackageInvalid)
    }

    /// Checks for a staged signed update package and validates its manifest,
    /// anti-rollback floor, digest, publisher trust, and Ed25519 signature.
    pub fn check_for_update(&mut self) -> Result<Option<u32>, UpdateError> {
        if let Err(e) = UpdateCapabilities::require(self.caps.fs_read, "fs_read") {
            self.record_failure(e);
            return Err(e);
        }

        self.state = UpdateState::Checking;
        self.progress_pct = 0;
        self.clear_failure_reason();
        let _ = self.publish_settings();

        let _ = self.sync_from_platform();

        let mut pkg_buf = [0u8; MAX_STAGED_PACKAGE_BYTES];
        let pkg_len = match self.platform.read_staged_package(&mut pkg_buf) {
            Ok(Some(len)) => len,
            Ok(None) => {
                self.available_version = 0;
                self.target_slot = None;
                self.state = UpdateState::Idle;
                self.progress_pct = 0;
                let _ = self.publish_settings();
                return Ok(None);
            }
            Err(e) => {
                self.record_failure(e);
                return Err(e);
            }
        };

        match self.verify_staged_bytes(&pkg_buf[..pkg_len]) {
            Ok(manifest) => {
                // WHY THE DEVICE IS ASKED BEFORE AN UPDATE IS CALLED AVAILABLE:
                // the post-quantum policy lives in the kernel, and this service
                // runs in userspace where an ML-DSA signature cannot be
                // verified. A package the device will refuse must not be
                // reported as available, or this surface would promise an
                // update the device will not take.
                let admitted = match self.platform.package_admitted_by_device(&pkg_buf[..pkg_len]) {
                    Ok(admitted) => admitted,
                    Err(e) => {
                        self.available_version = 0;
                        self.record_failure(e);
                        return Err(e);
                    }
                };
                if !admitted {
                    let err = UpdateError::DevicePolicyRefused;
                    self.available_version = 0;
                    self.record_failure(err);
                    return Err(err);
                }
                self.available_version = manifest.version;
                self.target_slot = Some(self.active_slot.alternate());
                self.state = UpdateState::Available;
                self.progress_pct = 10;
                self.clear_failure_reason();
                let _ = self.publish_settings();
                Ok(Some(manifest.version))
            }
            Err(e) => {
                self.available_version = 0;
                self.record_failure(e);
                Err(e)
            }
        }
    }

    /// Applies a staged signed update package into the inactive slot via
    /// `interos-ota` with real progress reporting.
    pub fn apply_update(&mut self) -> Result<(Slot, u32), UpdateError> {
        if let Err(e) = self.caps.require_ota_management() {
            self.record_failure(e);
            return Err(e);
        }
        if let Err(e) = UpdateCapabilities::require(self.caps.fs_read, "fs_read") {
            self.record_failure(e);
            return Err(e);
        }

        self.state = UpdateState::Applying;
        self.progress_pct = 5;
        self.clear_failure_reason();
        let _ = self.publish_settings();

        let mut pkg_buf = [0u8; MAX_STAGED_PACKAGE_BYTES];
        let pkg_len = match self.platform.read_staged_package(&mut pkg_buf) {
            Ok(Some(len)) => len,
            Ok(None) => {
                let err = UpdateError::NoPackageStaged;
                self.record_failure(err);
                return Err(err);
            }
            Err(e) => {
                self.record_failure(e);
                return Err(e);
            }
        };

        self.progress_pct = 15;
        let _ = self.publish_settings();

        let manifest = match self.verify_staged_bytes(&pkg_buf[..pkg_len]) {
            Ok(m) => m,
            Err(e) => {
                self.record_failure(e);
                return Err(e);
            }
        };

        self.available_version = manifest.version;
        self.progress_pct = 25;
        let _ = self.publish_settings();

        let board = self.platform.board_id();
        let arch = self.platform.arch_id();
        let mut last_pct = 25u8;
        let mut progress_cb = |pct: u8| {
            let clamped = pct.clamp(25, 99);
            if clamped > last_pct {
                last_pct = clamped;
            }
        };

        let result = self.platform.stage_verified_package(
            &pkg_buf[..pkg_len],
            board,
            arch,
            &mut progress_cb,
        );

        match result {
            Ok((target, installed_ver)) => {
                self.target_slot = Some(target);
                self.installed_version = installed_ver;
                self.progress_pct = 100;
                self.state = UpdateState::Succeeded;
                self.clear_failure_reason();
                let _ = self.publish_settings();
                Ok((target, installed_ver))
            }
            Err(e) => {
                self.progress_pct = last_pct;
                self.record_failure(e);
                Err(e)
            }
        }
    }

    /// Confirms the current trial boot slot after the launcher milestone is reached.
    pub fn confirm_trial(&mut self) -> Result<(), UpdateError> {
        if let Err(e) = self.caps.require_ota_management() {
            self.record_failure(e);
            return Err(e);
        }
        if let Err(e) = UpdateCapabilities::require(self.caps.system_control, "system_control") {
            self.record_failure(e);
            return Err(e);
        }

        match self.platform.confirm_trial_boot() {
            Ok(()) => {
                self.milestone_confirmed = true;
                self.rollback_state = RollbackState::Confirmed;
                self.attempts_left = 0;
                self.clear_failure_reason();
                let _ = self.publish_settings();
                Ok(())
            }
            Err(e) => {
                self.record_failure(e);
                Err(e)
            }
        }
    }

    /// Observes the launcher milestone setting (`ota.milestone.launcher == "1"`)
    /// and triggers trial confirmation once if the active slot is `Testing`.
    pub fn poll_launcher_milestone(&mut self) -> Result<bool, UpdateError> {
        if self.milestone_confirmed || self.rollback_state != RollbackState::Testing {
            return Ok(false);
        }
        UpdateCapabilities::require(self.caps.fs_read, "fs_read")?;
        let mut buf = [0u8; 8];
        let n = match self
            .platform
            .read_setting(settings_keys::LAUNCHER_MILESTONE, &mut buf)
        {
            Ok(n) => n,
            Err(_) => return Ok(false),
        };
        if &buf[..n] == b"1" || &buf[..n] == b"ready" {
            self.confirm_trial()?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Rolls back from the active slot to the alternate bootable slot.
    pub fn rollback(&mut self) -> Result<Slot, UpdateError> {
        if let Err(e) = self.caps.require_ota_management() {
            self.record_failure(e);
            return Err(e);
        }
        if let Err(e) = UpdateCapabilities::require(self.caps.system_control, "system_control") {
            self.record_failure(e);
            return Err(e);
        }

        match self.platform.rollback_slot() {
            Ok(new_active) => {
                self.active_slot = new_active;
                self.target_slot = Some(new_active);
                self.rollback_state = RollbackState::RolledBack;
                self.state = UpdateState::RolledBack;
                self.progress_pct = 100;
                self.clear_failure_reason();
                let _ = self.sync_from_platform();
                let _ = self.publish_settings();
                Ok(new_active)
            }
            Err(e) => {
                self.record_failure(e);
                Err(e)
            }
        }
    }

    /// Checks `ota.command` setting for a pending command from Settings UI or shell.
    pub fn poll_settings_command(&mut self) {
        if UpdateCapabilities::require(self.caps.fs_read, "fs_read").is_err() {
            return;
        }
        let mut buf = [0u8; 32];
        let Ok(n) = self.platform.read_setting(settings_keys::COMMAND, &mut buf) else {
            return;
        };
        if n == 0 {
            return;
        }
        let cmd = &buf[..n];
        // Clear the command first if we may write the namespace it lives in,
        // so it is not re-run. WHY THIS MATTERS: without the clear, the loop
        // re-runs the command on every tick -- an `apply` would stage the
        // same package again and again, and a `check` would keep re-asking
        // the device about a package the device already answered about.
        if self.caps.may_write_status() {
            let _ = self.platform.write_setting(settings_keys::COMMAND, b"");
        }
        if cmd == b"check" {
            let _ = self.check_for_update();
        } else if cmd == b"apply" {
            let _ = self.apply_update();
        } else if cmd == b"confirm_trial" {
            let _ = self.confirm_trial();
        } else if cmd == b"rollback" {
            let _ = self.rollback();
        }
    }

    /// Handles a decoded capability-gated IPC request and builds the fixed-width response.
    pub fn handle_ipc_request(&mut self, req: &OtaIpcRequest) -> OtaIpcResponse {
        let res = match req.op {
            OtaIpcOp::GetStatus => {
                let _ = self.sync_from_platform();
                Ok(())
            }
            OtaIpcOp::CheckUpdate => self.check_for_update().map(|_| ()),
            OtaIpcOp::ApplyUpdate => self.apply_update().map(|_| ()),
            OtaIpcOp::ConfirmTrial => self.confirm_trial(),
            OtaIpcOp::Rollback => self.rollback().map(|_| ()),
        };
        self.build_response(req.op, req.request_id, res.is_ok())
    }

    fn build_response(&self, op: OtaIpcOp, request_id: u32, ok: bool) -> OtaIpcResponse {
        OtaIpcResponse {
            op,
            ok,
            state: self.state,
            active_slot: match self.active_slot {
                Slot::SlotA => b'A',
                Slot::SlotB => b'B',
            },
            target_slot: match self.target_slot {
                Some(Slot::SlotA) => b'A',
                Some(Slot::SlotB) => b'B',
                None => 0,
            },
            progress_pct: self.progress_pct,
            rollback_state: self.rollback_state,
            attempts_left: self.attempts_left,
            request_id,
            current_version: self.current_version,
            available_version: self.available_version,
            installed_version: self.installed_version,
            reason_len: self.failure_len,
            reason: self.failure_reason,
        }
    }

    fn record_failure(&mut self, err: UpdateError) {
        self.state = if matches!(err, UpdateError::NotImplemented(_)) {
            UpdateState::Unavailable
        } else {
            UpdateState::Failed
        };
        self.set_failure_reason(err.reason_str());
        let _ = self.publish_settings();
    }
}

/// Real Ring-3 platform implementation backed by `interos-std` syscalls and
/// on-device RFC 8032 Ed25519 verification (`interos_std::tls::ed25519`).
///
/// Honestly reports `UpdateError::NotImplemented` for primitives not yet
/// exposed to Ring 3 (such as raw OTA block-device write/commit or live Ring-3
/// OTA trust-store query), rather than faking slot writes or trust decisions.
pub struct SyscallPlatform;

impl UpdatePlatform for SyscallPlatform {
    fn read_staged_package(&mut self, out: &mut [u8]) -> Result<Option<usize>, UpdateError> {
        for path in STAGED_PACKAGE_PATHS {
            if let Ok(fd) = ios::fs_open(path, ios::FS_READ) {
                let mut total = 0usize;
                loop {
                    if total >= out.len() {
                        let _ = ios::fs_close(fd);
                        return Err(UpdateError::PackageTooLarge);
                    }
                    match ios::fs_read(fd, &mut out[total..]) {
                        Ok(0) => break,
                        Ok(n) => total += n,
                        Err(_) => {
                            let _ = ios::fs_close(fd);
                            return Err(UpdateError::IoFailed);
                        }
                    }
                }
                let _ = ios::fs_close(fd);
                if total > 0 {
                    return Ok(Some(total));
                }
            }
        }
        Ok(None)
    }

    fn current_ota_state(&mut self) -> Result<OtaState, UpdateError> {
        #[cfg(target_os = "none")]
        {
            let mut raw = [0u8; 512];
            match ios::ota_get_state(&mut raw) {
                Ok(_) => interos_ota::state::MetadataRecord::decode(&raw)
                    .map(|r| r.state)
                    .map_err(UpdateError::Ota),
                Err(-1) => Err(UpdateError::CapabilityDenied("ota_management")),
                Err(-8) => Ok(OtaState::initial(1)),
                Err(_) => Err(UpdateError::IoFailed),
            }
        }
        #[cfg(not(target_os = "none"))]
        {
            Err(UpdateError::NotImplemented(
                "NOT IMPLEMENTED: Ring-3 OTA metadata read requires InterOS kernel target",
            ))
        }
    }

    fn verify_ed25519(
        &self,
        pubkey: &[u8; 32],
        sig: &[u8; 64],
        msg: &[u8],
    ) -> Result<bool, UpdateError> {
        Ok(ios::tls::ed25519::verify_ed25519(pubkey, msg, sig).is_ok())
    }

    fn is_trusted_publisher(&self, pubkey: &[u8; 32]) -> Result<bool, UpdateError> {
        #[cfg(target_os = "none")]
        {
            match ios::ota_check_publisher(pubkey) {
                Ok(trusted) => Ok(trusted),
                Err(-1) => Err(UpdateError::CapabilityDenied("ota_management")),
                Err(_) => Err(UpdateError::IoFailed),
            }
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = pubkey;
            Err(UpdateError::NotImplemented(
                "NOT IMPLEMENTED: Ring-3 OTA trust store requires InterOS kernel target",
            ))
        }
    }

    fn package_admitted_by_device(&self, package: &[u8]) -> Result<bool, UpdateError> {
        #[cfg(target_os = "none")]
        {
            match ios::ota_package_admitted(package) {
                Ok(admitted) => Ok(admitted),
                Err(-1) => Err(UpdateError::CapabilityDenied("ota_management")),
                Err(_) => Err(UpdateError::IoFailed),
            }
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = package;
            Err(UpdateError::NotImplemented(
                "NOT IMPLEMENTED: Ring-3 OTA admission query requires InterOS kernel target",
            ))
        }
    }

    fn stage_verified_package(
        &mut self,
        package: &[u8],
        expected_board: u32,
        expected_arch: u32,
        on_progress: &mut dyn FnMut(u8),
    ) -> Result<(Slot, u32), UpdateError> {
        #[cfg(target_os = "none")]
        {
            on_progress(10);
            match ios::ota_stage_package(package, expected_board, expected_arch) {
                Ok((slot_idx, version)) => {
                    on_progress(100);
                    let slot = if slot_idx == 0 { Slot::SlotA } else { Slot::SlotB };
                    Ok((slot, version))
                }
                Err(-1) => Err(UpdateError::CapabilityDenied("ota_management")),
                Err(-11) => Err(UpdateError::PublisherNotTrusted),
                Err(_) => Err(UpdateError::IoFailed),
            }
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (package, expected_board, expected_arch, on_progress);
            Err(UpdateError::NotImplemented(
                "NOT IMPLEMENTED: Ring-3 OTA package staging requires InterOS kernel target",
            ))
        }
    }

    fn confirm_trial_boot(&mut self) -> Result<(), UpdateError> {
        #[cfg(target_os = "none")]
        {
            match ios::ota_confirm_trial() {
                Ok(_) => Ok(()),
                Err(-1) => Err(UpdateError::CapabilityDenied("ota_management")),
                Err(_) => Err(UpdateError::IoFailed),
            }
        }
        #[cfg(not(target_os = "none"))]
        {
            Err(UpdateError::NotImplemented(
                "NOT IMPLEMENTED: Ring-3 OTA trial confirmation requires InterOS kernel target",
            ))
        }
    }

    fn rollback_slot(&mut self) -> Result<Slot, UpdateError> {
        #[cfg(target_os = "none")]
        {
            match ios::ota_rollback_slot() {
                Ok(slot_idx) => Ok(if slot_idx == 0 { Slot::SlotA } else { Slot::SlotB }),
                Err(-1) => Err(UpdateError::CapabilityDenied("ota_management")),
                Err(-3) => Err(UpdateError::InvalidRequest),
                Err(_) => Err(UpdateError::IoFailed),
            }
        }
        #[cfg(not(target_os = "none"))]
        {
            Err(UpdateError::NotImplemented(
                "NOT IMPLEMENTED: Ring-3 OTA rollback requires InterOS kernel target",
            ))
        }
    }

    fn read_setting(&self, key: &str, out: &mut [u8]) -> Result<usize, UpdateError> {
        ios::settings_get(key, out).map_err(|_| UpdateError::IoFailed)
    }

    fn write_setting(&mut self, key: &str, val: &[u8]) -> Result<(), UpdateError> {
        ios::settings_set(key, val).map_err(|_| UpdateError::IoFailed)
    }
}

/// The kernel's service slot this daemon occupies.
///
/// WHY the number lives here and not behind a kernel type import: this crate is a
/// library with no allocator and no dependency on kernel types, and the id is the
/// one number the kernel and the daemon must agree on for the heartbeat below to
/// be accepted. `kernel/src/task/images.rs` embeds this daemon under the same slot.
pub const SERVICE_UPDATE: u8 = 17;

/// Entrypoint for the standalone Ring-3 `update-agent` service loop.
pub fn run_service() -> ! {
    let _ = ios::log("[update-agent] Ring-3 OTA update service online.");
    #[cfg(target_os = "none")]
    let caps = UpdateCapabilities::from_process_handles();
    #[cfg(not(target_os = "none"))]
    let caps = UpdateCapabilities::default();

    let mut agent = UpdateAgent::new(SyscallPlatform, caps, 1);
    let _ = agent.sync_from_platform();

    let mut rx_buf = [0u8; 64];
    loop {
        // WHY the heartbeat is the first thing in the loop and not a consequence of
        // the work below: this service was declared always-on without one, so the
        // supervisor's own timeout marked it `Failed` 500 ticks after it started,
        // and PID 1's retry then refused it for the rest of the boot -- `start`
        // answers "failed service requires recovery" for a failed record that still
        // owns a task, and the recovery arm is not what the service manager reaches
        // for. The daemon stayed alive and served nothing, which is worse than
        // either outcome: a live process the platform reports as dead. Every other
        // always-on daemon heartbeats at the top of its loop for exactly this
        // reason, so the omission is the defect and not the policy.
        let _ = ios::service_heartbeat(SERVICE_UPDATE);
        if caps.ipc_recv.is_some() {
            while let Ok((sender, msg_type, len)) = ios::ipc::receive_any(&mut rx_buf) {
                if msg_type == OTA_MSG_REQUEST {
                    if let Some(req) = OtaIpcRequest::decode(&rx_buf[..len]) {
                        let resp = agent.handle_ipc_request(&req);
                        if caps.ipc_send.is_some() {
                            let encoded = resp.encode();
                            let _ = ios::ipc::send(sender, OTA_MSG_RESPONSE, &encoded);
                        }
                    }
                }
            }
        }
        agent.poll_settings_command();
        let _ = agent.poll_launcher_milestone();
        if caps.event_poll.is_some() {
            let _ = ios::event_poll(ios::EVENT_TIMER_TICK | ios::EVENT_IPC_MSG, 50);
        } else {
            ios::yield_now();
        }
    }
}

/// Evaluates whether a bootable slot can be selected under `interos-ota` policy.
pub fn policy_boot_slot(state: &OtaState) -> Option<Slot> {
    select_boot_slot(state)
}

/// Evaluates whether `candidate_version` satisfies the anti-rollback floor.
pub fn policy_accepts_version(state: &OtaState, candidate_version: u32) -> bool {
    accepts_version(state, candidate_version)
}

fn slot_label(slot: Slot) -> &'static [u8] {
    match slot {
        Slot::SlotA => b"A",
        Slot::SlotB => b"B",
    }
}

fn format_u32(mut v: u32, buf: &mut [u8; 32]) -> &[u8] {
    if v == 0 {
        buf[0] = b'0';
        return &buf[..1];
    }
    let mut i = buf.len();
    while v > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    &buf[i..]
}

fn format_testing(attempts: u8, buf: &mut [u8; 32]) -> &[u8] {
    let prefix = b"testing:";
    buf[..prefix.len()].copy_from_slice(prefix);
    let mut num_buf = [0u8; 32];
    let num = format_u32(attempts as u32, &mut num_buf);
    let total = prefix.len() + num.len();
    buf[prefix.len()..total].copy_from_slice(num);
    &buf[..total]
}

#[cfg(test)]
mod tests {
    use super::*;
    use interos_ota::engine::OtaEngine;
    use interos_ota::package::build_package;
    use interos_ota::sha256::sha256;
    use interos_ota::store::{BlockDevice, BlockDeviceOtaStore, BlockError, Layout};
    use std::collections::BTreeMap;
    use std::string::String;
    use std::vec::Vec;

    struct MemBlockDevice {
        sectors: Vec<[u8; 512]>,
        fail_writes: bool,
    }

    impl MemBlockDevice {
        fn new(sector_count: usize) -> Self {
            Self {
                sectors: std::vec![[0u8; 512]; sector_count],
                fail_writes: false,
            }
        }
    }

    impl BlockDevice for MemBlockDevice {
        fn read_sector(&mut self, lba: u32, buf: &mut [u8; 512]) -> Result<(), BlockError> {
            let s = self
                .sectors
                .get(lba as usize)
                .ok_or(BlockError::LbaOutOfRange)?;
            buf.copy_from_slice(s);
            Ok(())
        }

        fn write_sector(&mut self, lba: u32, buf: &[u8; 512]) -> Result<(), BlockError> {
            if self.fail_writes {
                return Err(BlockError::WriteError);
            }
            let s = self
                .sectors
                .get_mut(lba as usize)
                .ok_or(BlockError::LbaOutOfRange)?;
            s.copy_from_slice(buf);
            Ok(())
        }

        fn sector_count(&self) -> u32 {
            self.sectors.len() as u32
        }

        fn flush(&mut self) -> Result<(), BlockError> {
            if self.fail_writes {
                return Err(BlockError::FlushError);
            }
            Ok(())
        }
    }

    // Test-only RFC 8032 Ed25519 signer built on interos-std primitives so tests
    // exercise real Ed25519 verification end-to-end without third-party crates.
    const TEST_PUBLISHER_SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
        0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
    ];
    const TEST_UNTRUSTED_SEED: [u8; 32] = [
        0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
        0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb,
    ];

    const L_LIMBS_LE: [u64; 4] = [
        0x5812631a5cf5d3ed,
        0x14def9dea2f79cd6,
        0x0000000000000000,
        0x1000000000000000,
    ];

    fn gte_256(a: &[u64; 4], b: &[u64; 4]) -> bool {
        for i in (0..4).rev() {
            if a[i] > b[i] {
                return true;
            }
            if a[i] < b[i] {
                return false;
            }
        }
        true
    }

    fn sub_256(a: &mut [u64; 4], b: &[u64; 4]) {
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d1, b1) = a[i].overflowing_sub(b[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            a[i] = d2;
            borrow = (b1 as u64) + (b2 as u64);
        }
    }

    fn reduce_mod_l_test(h: &[u8; 64]) -> [u8; 32] {
        let mut rem = [0u64; 4];
        for bit_idx in (0..512).rev() {
            let bit = ((h[bit_idx / 8] >> (bit_idx % 8)) & 1) as u64;
            let mut carry = bit;
            for limb in &mut rem {
                let next = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = next;
            }
            if carry != 0 || gte_256(&rem, &L_LIMBS_LE) {
                sub_256(&mut rem, &L_LIMBS_LE);
            }
        }
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&rem[i].to_le_bytes());
        }
        out
    }

    fn encode_ed25519_point(p: &ios::tls::ed25519::Point) -> [u8; 32] {
        let z_inv = p.z.invert();
        let x = p.x.mul(&z_inv);
        let y = p.y.mul(&z_inv);
        let mut out = y.to_bytes();
        out[31] |= (x.to_bytes()[0] & 1) << 7;
        out
    }

    fn ed25519_pubkey_from_seed(seed: &[u8; 32]) -> [u8; 32] {
        let h = ios::tls::ed25519::Sha512::digest(seed);
        let mut a = [0u8; 32];
        a.copy_from_slice(&h[..32]);
        a[0] &= 248;
        a[31] &= 127;
        a[31] |= 64;
        let pt = ios::tls::ed25519::Point::base().scalar_mul(&a);
        encode_ed25519_point(&pt)
    }

    fn ed25519_sign_test(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
        let h = ios::tls::ed25519::Sha512::digest(seed);
        let mut a = [0u8; 32];
        a.copy_from_slice(&h[..32]);
        a[0] &= 248;
        a[31] &= 127;
        a[31] |= 64;
        let pk = encode_ed25519_point(&ios::tls::ed25519::Point::base().scalar_mul(&a));

        let mut r_hasher = ios::tls::ed25519::Sha512::new();
        r_hasher.update(&h[32..64]);
        r_hasher.update(msg);
        let r = reduce_mod_l_test(&r_hasher.finalize());
        let r_enc = encode_ed25519_point(&ios::tls::ed25519::Point::base().scalar_mul(&r));

        let mut k_hasher = ios::tls::ed25519::Sha512::new();
        k_hasher.update(&r_enc);
        k_hasher.update(&pk);
        k_hasher.update(msg);
        let k = reduce_mod_l_test(&k_hasher.finalize());

        // Compute S = (r + k * a) mod L in 512-bit little-endian arithmetic.
        let mut wide = [0u64; 8];
        for i in 0..4 {
            let ki = u64::from_le_bytes(k[i * 8..(i + 1) * 8].try_into().unwrap());
            let mut carry = 0u128;
            for j in 0..4 {
                let aj = u64::from_le_bytes(a[j * 8..(j + 1) * 8].try_into().unwrap());
                let prod = (ki as u128) * (aj as u128) + (wide[i + j] as u128) + carry;
                wide[i + j] = prod as u64;
                carry = prod >> 64;
            }
            wide[i + 4] = wide[i + 4].wrapping_add(carry as u64);
        }
        let mut r_carry = 0u128;
        for i in 0..4 {
            let ri = u64::from_le_bytes(r[i * 8..(i + 1) * 8].try_into().unwrap());
            let sum = (wide[i] as u128) + (ri as u128) + r_carry;
            wide[i] = sum as u64;
            r_carry = sum >> 64;
        }
        for i in 4..8 {
            if r_carry == 0 {
                break;
            }
            let sum = (wide[i] as u128) + r_carry;
            wide[i] = sum as u64;
            r_carry = sum >> 64;
        }
        let mut wide_bytes = [0u8; 64];
        for i in 0..8 {
            wide_bytes[i * 8..(i + 1) * 8].copy_from_slice(&wide[i].to_le_bytes());
        }
        let s = reduce_mod_l_test(&wide_bytes);

        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r_enc);
        sig[32..].copy_from_slice(&s);
        sig
    }

    struct TestPlatform {
        engine: OtaEngine<BlockDeviceOtaStore<MemBlockDevice>>,
        staged: Option<Vec<u8>>,
        signing_seed: [u8; 32],
        trusted_keys: Vec<[u8; 32]>,
        settings: core::cell::RefCell<BTreeMap<String, Vec<u8>>>,
        /// What the device's own policy answers when it is asked about a
        /// package. The default is that the device admits it; a device whose
        /// policy refuses it is what the post-quantum rule produces.
        device_admits_packages: bool,
    }

    impl TestPlatform {
        fn new(initial_version: u32) -> Self {
            let dev = MemBlockDevice::new(64);
            let layout = Layout::at(4, 16);
            let store = BlockDeviceOtaStore::new(dev, layout);
            let mut engine = OtaEngine::open(store, initial_version).expect("open ota engine");
            engine.reconcile().expect("reconcile baseline");
            let trusted_pub = ed25519_pubkey_from_seed(&TEST_PUBLISHER_SEED);
            Self {
                engine,
                staged: None,
                signing_seed: TEST_PUBLISHER_SEED,
                trusted_keys: alloc_vec_one(trusted_pub),
                settings: core::cell::RefCell::new(BTreeMap::new()),
                device_admits_packages: true,
            }
        }

        fn sign_manifest_with_seed(seed: &[u8; 32], m: &mut PackageManifest) {
            m.publisher_key = ed25519_pubkey_from_seed(seed);
            let signed = m.signed_bytes();
            m.signature = ed25519_sign_test(seed, &signed);
        }

        fn make_signed_package_with_seed(
            &self,
            seed: &[u8; 32],
            version: u32,
            board: u32,
            arch: u32,
            image: &[u8],
        ) -> Vec<u8> {
            let mut m = PackageManifest {
                board,
                architecture: arch,
                version,
                image_len: image.len() as u32,
                image_digest: sha256(image),
                publisher_key: [0u8; 32],
                signature: [0u8; 64],
            };
            Self::sign_manifest_with_seed(seed, &mut m);
            build_package(&m, image)
        }

        fn make_signed_package(&self, version: u32, board: u32, arch: u32, image: &[u8]) -> Vec<u8> {
            self.make_signed_package_with_seed(&self.signing_seed, version, board, arch, image)
        }
    }

    fn alloc_vec_one(key: [u8; 32]) -> Vec<[u8; 32]> {
        let mut v = Vec::new();
        v.push(key);
        v
    }

    impl UpdatePlatform for TestPlatform {
        fn read_staged_package(&mut self, out: &mut [u8]) -> Result<Option<usize>, UpdateError> {
            match &self.staged {
                Some(bytes) => {
                    if bytes.len() > out.len() {
                        return Err(UpdateError::PackageTooLarge);
                    }
                    out[..bytes.len()].copy_from_slice(bytes);
                    Ok(Some(bytes.len()))
                }
                None => Ok(None),
            }
        }

        fn current_ota_state(&mut self) -> Result<OtaState, UpdateError> {
            self.engine.resync().map_err(UpdateError::Ota)?;
            Ok(*self.engine.state())
        }

        fn verify_ed25519(
            &self,
            pubkey: &[u8; 32],
            sig: &[u8; 64],
            msg: &[u8],
        ) -> Result<bool, UpdateError> {
            SyscallPlatform.verify_ed25519(pubkey, sig, msg)
        }

        fn is_trusted_publisher(&self, pubkey: &[u8; 32]) -> Result<bool, UpdateError> {
            Ok(self.trusted_keys.iter().any(|k| k == pubkey))
        }

        fn package_admitted_by_device(&self, _package: &[u8]) -> Result<bool, UpdateError> {
            Ok(self.device_admits_packages)
        }

        fn stage_verified_package(
            &mut self,
            package: &[u8],
            expected_board: u32,
            expected_arch: u32,
            on_progress: &mut dyn FnMut(u8),
        ) -> Result<(Slot, u32), UpdateError> {
            on_progress(40);
            let trusted_keys = self.trusted_keys.clone();
            let slot = self
                .engine
                .stage_package(package, expected_board, expected_arch, |pk, sig, msg| {
                    trusted_keys.iter().any(|k| k == pk)
                        && SyscallPlatform.verify_ed25519(pk, sig, msg).unwrap_or(false)
                })
                .map_err(UpdateError::Ota)?;
            on_progress(95);
            let installed_version = self.engine.state().slot(slot).version;
            on_progress(100);
            Ok((slot, installed_version))
        }

        fn confirm_trial_boot(&mut self) -> Result<(), UpdateError> {
            self.engine
                .commit_successful_boot()
                .map_err(UpdateError::Ota)
        }

        fn rollback_slot(&mut self) -> Result<Slot, UpdateError> {
            self.engine.rollback().map_err(UpdateError::Ota)
        }

        fn read_setting(&self, key: &str, out: &mut [u8]) -> Result<usize, UpdateError> {
            let map = self.settings.borrow();
            let Some(val) = map.get(key) else {
                return Err(UpdateError::IoFailed);
            };
            let n = val.len().min(out.len());
            out[..n].copy_from_slice(&val[..n]);
            Ok(n)
        }

        fn write_setting(&mut self, key: &str, val: &[u8]) -> Result<(), UpdateError> {
            self.settings
                .borrow_mut()
                .insert(String::from(key), val.to_vec());
            Ok(())
        }
    }

    fn full_caps() -> UpdateCapabilities {
        UpdateCapabilities {
            fs_read: Some(CapHandle(1)),
            fs_write: Some(CapHandle(2)),
            ipc_send: Some(CapHandle(3)),
            ipc_recv: Some(CapHandle(4)),
            system_control: Some(CapHandle(6)),
            event_poll: Some(CapHandle(7)),
            ota_management: Some(CapHandle(8)),
        }
    }

    /// The same bundle without the dedicated OTA management authority.
    fn caps_without_ota_management() -> UpdateCapabilities {
        UpdateCapabilities {
            ota_management: None,
            ..full_caps()
        }
    }

    #[test]
    fn capability_denials_fail_closed() {
        let mut caps = full_caps();
        caps.fs_read = None;
        let mut agent = UpdateAgent::new(TestPlatform::new(1), caps, 1);
        assert_eq!(
            agent.check_for_update(),
            Err(UpdateError::CapabilityDenied("fs_read"))
        );
        assert_eq!(agent.state(), UpdateState::Failed);

        let mut caps2 = full_caps();
        caps2.ota_management = Some(CapHandle(0)); // zero handle is invalid
        let mut agent2 = UpdateAgent::new(TestPlatform::new(1), caps2, 1);
        assert_eq!(
            agent2.apply_update(),
            Err(UpdateError::CapabilityDenied("ota_management"))
        );

        let mut caps3 = full_caps();
        caps3.system_control = None;
        let mut agent3 = UpdateAgent::new(TestPlatform::new(1), caps3, 1);
        assert_eq!(
            agent3.confirm_trial(),
            Err(UpdateError::CapabilityDenied("system_control"))
        );
        assert_eq!(
            agent3.rollback(),
            Err(UpdateError::CapabilityDenied("system_control"))
        );
    }

    /// The dedicated OTA authority gates every mutating verb, and a refusal
    /// leaves the device exactly as it was.
    ///
    /// WHY this is executed rather than asserted in source: the gate is the
    /// only thing standing between a caller and a rewritten system image, so
    /// it has to fail for a caller that holds every other authority.
    #[test]
    fn ota_management_gates_every_mutating_verb() {
        let mut platform = TestPlatform::new(1);
        platform.staged = Some(platform.make_signed_package(
            2,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            b"v2",
        ));
        let before = *platform.engine.state();

        let mut agent = UpdateAgent::new(platform, caps_without_ota_management(), 1);

        assert_eq!(
            agent.apply_update(),
            Err(UpdateError::CapabilityDenied("ota_management"))
        );
        assert_eq!(
            agent.confirm_trial(),
            Err(UpdateError::CapabilityDenied("ota_management"))
        );
        assert_eq!(
            agent.rollback(),
            Err(UpdateError::CapabilityDenied("ota_management"))
        );

        // The refusal is explicit and typed, not a silent no-op.
        assert_eq!(agent.state(), UpdateState::Failed);
        assert_eq!(agent.failure_reason(), "capability denied: OTA_MANAGEMENT");

        // No partial state: no slot was written, no version was installed and
        // no progress was reported.
        assert_eq!(agent.active_slot(), Slot::SlotA);
        assert_eq!(agent.target_slot(), None);
        assert_eq!(agent.installed_version(), 0);
        assert_eq!(agent.progress_pct(), 0);
        assert_eq!(agent.rollback_state(), RollbackState::None);
        assert_eq!(*agent.platform_mut().engine.state(), before);

        // The gate covers mutations only: inspecting a staged package does not
        // change the device and stays available without the OTA authority.
        assert_eq!(agent.check_for_update(), Ok(Some(2)));
    }

    /// Holding the OTA management authority is what admits the mutating verbs.
    #[test]
    fn ota_management_admits_the_mutating_verbs() {
        let mut platform = TestPlatform::new(1);
        platform.staged = Some(platform.make_signed_package(
            2,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            b"v2",
        ));

        let mut agent = UpdateAgent::new(platform, full_caps(), 1);
        assert_eq!(agent.apply_update(), Ok((Slot::SlotB, 2)));
        assert_eq!(agent.state(), UpdateState::Succeeded);
        assert_eq!(agent.installed_version(), 2);
    }

    /// A refused verb is reported to the caller over IPC with its reason.
    #[test]
    fn ipc_reports_the_ota_management_refusal() {
        let mut platform = TestPlatform::new(1);
        platform.staged = Some(platform.make_signed_package(
            2,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            b"v2",
        ));

        let mut agent = UpdateAgent::new(platform, caps_without_ota_management(), 1);
        for op in [
            OtaIpcOp::ApplyUpdate,
            OtaIpcOp::ConfirmTrial,
            OtaIpcOp::Rollback,
        ] {
            let req = OtaIpcRequest {
                op,
                flags: 0,
                request_id: 11,
            };
            let resp = agent.handle_ipc_request(&req);
            assert!(!resp.ok);
            assert_eq!(resp.reason_str(), "capability denied: OTA_MANAGEMENT");

            let decoded = OtaIpcResponse::decode(&resp.encode()).unwrap();
            assert!(!decoded.ok);
            assert_eq!(decoded.reason_str(), "capability denied: OTA_MANAGEMENT");
        }
    }

    #[test]
    fn check_apply_and_confirm_after_launcher_milestone() {
        let mut platform = TestPlatform::new(1);
        let pkg = platform.make_signed_package(2, BOARD_X86_QEMU_PHONE, ARCH_X86_64, b"interos-v2-image");
        platform.staged = Some(pkg);

        let mut agent = UpdateAgent::new(platform, full_caps(), 1);
        assert_eq!(agent.check_for_update(), Ok(Some(2)));
        assert_eq!(agent.state(), UpdateState::Available);
        assert_eq!(agent.available_version(), 2);
        assert_eq!(agent.target_slot(), Some(Slot::SlotB));

        let (slot, ver) = agent.apply_update().expect("apply signed update");
        assert_eq!(slot, Slot::SlotB);
        assert_eq!(ver, 2);
        assert_eq!(agent.state(), UpdateState::Succeeded);
        assert_eq!(agent.progress_pct(), 100);
        assert_eq!(agent.installed_version(), 2);

        // Sync after reboot into Slot B (Testing) and trigger launcher milestone.
        agent.sync_from_platform().expect("sync");
        assert_eq!(agent.active_slot(), Slot::SlotB);
        assert_eq!(agent.rollback_state(), RollbackState::Testing);

        agent
            .platform_mut()
            .write_setting(settings_keys::LAUNCHER_MILESTONE, b"1")
            .unwrap();
        assert_eq!(agent.poll_launcher_milestone(), Ok(true));
        assert_eq!(agent.rollback_state(), RollbackState::Confirmed);
    }

    #[test]
    fn rejects_anti_rollback_wrong_board_untrusted_and_bad_sig() {
        // Anti-rollback
        let mut p1 = TestPlatform::new(3);
        p1.staged = Some(p1.make_signed_package(2, BOARD_X86_QEMU_PHONE, ARCH_X86_64, b"old"));
        let mut a1 = UpdateAgent::new(p1, full_caps(), 3);
        assert!(matches!(
            a1.check_for_update(),
            Err(UpdateError::PackageInvalid(PackageError::VersionTooOld { .. }))
        ));
        assert_eq!(a1.state(), UpdateState::Failed);

        // Wrong board
        let mut p2 = TestPlatform::new(1);
        p2.staged = Some(p2.make_signed_package(2, 99, ARCH_X86_64, b"wrong-board"));
        let mut a2 = UpdateAgent::new(p2, full_caps(), 1);
        assert!(matches!(
            a2.check_for_update(),
            Err(UpdateError::PackageInvalid(PackageError::WrongBoard { .. }))
        ));

        // Untrusted publisher
        let mut p3 = TestPlatform::new(1);
        let mut pkg = p3.make_signed_package(2, BOARD_X86_QEMU_PHONE, ARCH_X86_64, b"untrusted");
        pkg[64] ^= 0xFF; // mutate publisher key
        p3.staged = Some(pkg);
        let mut a3 = UpdateAgent::new(p3, full_caps(), 1);
        assert_eq!(a3.check_for_update(), Err(UpdateError::PublisherNotTrusted));

        // Bad signature
        let mut p4 = TestPlatform::new(1);
        let mut pkg4 = p4.make_signed_package(2, BOARD_X86_QEMU_PHONE, ARCH_X86_64, b"bad-sig");
        pkg4[96] ^= 0xFF; // mutate signature
        p4.staged = Some(pkg4);
        let mut a4 = UpdateAgent::new(p4, full_caps(), 1);
        assert_eq!(
            a4.check_for_update(),
            Err(UpdateError::PackageInvalid(PackageError::SignatureInvalid))
        );
    }

    #[test]
    fn a_package_the_device_refuses_is_not_reported_as_available() {
        // WHY this matters: the post-quantum policy lives in the kernel, and
        // this service runs in userspace where an ML-DSA signature cannot be
        // verified. A package the device will refuse must not be called
        // available, or this surface promises an update the device will not
        // take.
        let mut platform = TestPlatform::new(1);
        platform.staged =
            Some(platform.make_signed_package(2, BOARD_X86_QEMU_PHONE, ARCH_X86_64, b"image"));
        platform.device_admits_packages = false;
        let mut agent = UpdateAgent::new(platform, full_caps(), 1);

        assert_eq!(
            agent.check_for_update(),
            Err(UpdateError::DevicePolicyRefused),
            "a package the device refuses must not be reported as available"
        );
        assert_eq!(agent.available_version(), 0);
        assert_eq!(agent.state(), UpdateState::Failed);
        assert!(
            agent.failure_reason().contains("device"),
            "the reason must name the device's policy: {}",
            agent.failure_reason()
        );
    }

    #[test]
    fn a_package_the_device_admits_is_reported_as_available() {
        // WHY this is asked too: a check that always refused would satisfy the
        // case above, and the surface would never offer an update again.
        let mut platform = TestPlatform::new(1);
        platform.staged =
            Some(platform.make_signed_package(2, BOARD_X86_QEMU_PHONE, ARCH_X86_64, b"image"));
        let mut agent = UpdateAgent::new(platform, full_caps(), 1);

        assert_eq!(agent.check_for_update(), Ok(Some(2)));
        assert_eq!(agent.available_version(), 2);
        assert_eq!(agent.state(), UpdateState::Available);
    }

    /// The status namespace is published by the OTA authority alone.
    ///
    /// WHY this matters in production: the update service deliberately holds
    /// no filesystem-write authority, because the kernel mediates every
    /// inactive-slot write behind the OTA management authority. If the
    /// service could not publish without filesystem-write authority, the
    /// Settings screen would read an absent `ota.status` and report the
    /// update surface as unavailable -- a report about a device that does not
    /// exist rather than about a policy that was applied.
    #[test]
    fn the_status_namespace_is_published_without_filesystem_write() {
        let caps = UpdateCapabilities {
            fs_write: None,
            ..full_caps()
        };
        let mut platform = TestPlatform::new(1);
        platform.staged =
            Some(platform.make_signed_package(2, BOARD_X86_QEMU_PHONE, ARCH_X86_64, b"image"));
        let mut agent = UpdateAgent::new(platform, caps, 1);

        assert_eq!(agent.check_for_update(), Ok(Some(2)));

        let mut status = [0u8; 32];
        let n = agent
            .platform
            .read_setting(settings_keys::STATUS, &mut status)
            .expect("the status must be readable");
        assert_eq!(&status[..n], b"available");

        let mut version = [0u8; 32];
        let n = agent
            .platform
            .read_setting(settings_keys::AVAILABLE_VERSION, &mut version)
            .expect("the available version must be published");
        assert_eq!(&version[..n], b"2");
    }

    /// A service with neither authority cannot publish, and says so.
    #[test]
    fn a_service_without_any_status_authority_cannot_publish() {
        let caps = UpdateCapabilities {
            fs_write: None,
            ota_management: None,
            ..full_caps()
        };
        let mut agent = UpdateAgent::new(TestPlatform::new(1), caps, 1);
        assert_eq!(
            agent.publish_settings(),
            Err(UpdateError::CapabilityDenied("ota_management"))
        );
    }

    /// The command is consumed once, so the loop does not run it again.
    ///
    /// WHY this matters: the service polls `ota.command` on every tick. A
    /// command that is never cleared would be re-run forever -- an `apply`
    /// would stage the same package again on every tick, writing the media
    /// over and over.
    #[test]
    fn the_command_is_consumed_so_it_is_not_run_again() {
        let caps = UpdateCapabilities {
            fs_write: None,
            ..full_caps()
        };
        let mut platform = TestPlatform::new(1);
        platform
            .write_setting(settings_keys::COMMAND, b"check")
            .expect("the command is written");

        let mut agent = UpdateAgent::new(platform, caps, 1);
        agent.poll_settings_command();

        let mut command = [0u8; 32];
        let n = agent
            .platform
            .read_setting(settings_keys::COMMAND, &mut command)
            .expect("the command key exists");
        assert!(
            n == 0 || &command[..n] != b"check",
            "the command must be cleared once it has been run"
        );
    }

    #[test]
    fn failed_slot_write_preserves_previous_slot_and_reports_failure() {
        let mut platform = TestPlatform::new(1);
        platform.staged = Some(platform.make_signed_package(
            2,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            b"v2",
        ));
        platform.engine.store_mut().device_mut().fail_writes = true;

        let mut agent = UpdateAgent::new(platform, full_caps(), 1);
        let err = agent.apply_update().expect_err("write failure must fail");
        assert!(matches!(err, UpdateError::Ota(_)));
        assert_eq!(agent.state(), UpdateState::Failed);
        assert_eq!(agent.active_slot(), Slot::SlotA);
    }

    #[test]
    fn ipc_roundtrip_and_rollback_state() {
        let mut platform = TestPlatform::new(1);
        platform.staged = Some(platform.make_signed_package(
            2,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            b"v2-img",
        ));
        let mut agent = UpdateAgent::new(platform, full_caps(), 1);

        let check_req = OtaIpcRequest {
            op: OtaIpcOp::CheckUpdate,
            flags: 0,
            request_id: 7,
        };
        let encoded_req = check_req.encode();
        let decoded_req = OtaIpcRequest::decode(&encoded_req).unwrap();
        let resp = agent.handle_ipc_request(&decoded_req);
        let encoded_resp = resp.encode();
        let decoded_resp = OtaIpcResponse::decode(&encoded_resp).unwrap();
        assert!(decoded_resp.ok);
        assert_eq!(decoded_resp.state, UpdateState::Available);
        assert_eq!(decoded_resp.available_version, 2);

        let apply_req = OtaIpcRequest {
            op: OtaIpcOp::ApplyUpdate,
            flags: 0,
            request_id: 8,
        };
        let apply_resp = agent.handle_ipc_request(&apply_req);
        assert!(apply_resp.ok);
        assert_eq!(apply_resp.state, UpdateState::Succeeded);
        assert_eq!(apply_resp.progress_pct, 100);

        let rb_req = OtaIpcRequest {
            op: OtaIpcOp::Rollback,
            flags: 0,
            request_id: 9,
        };
        let rb_resp = agent.handle_ipc_request(&rb_req);
        assert!(rb_resp.ok);
        assert_eq!(rb_resp.state, UpdateState::RolledBack);
        assert_eq!(rb_resp.rollback_state, RollbackState::RolledBack);
        assert_eq!(rb_resp.active_slot, b'A');
    }

    #[test]
    fn syscall_platform_reports_not_implemented_honestly() {
        let mut agent = UpdateAgent::new(SyscallPlatform, full_caps(), 1);
        let sync_err = agent
            .sync_from_platform()
            .expect_err("must not fake durable OTA state");
        assert!(matches!(sync_err, UpdateError::NotImplemented(_)));
        assert_eq!(agent.state(), UpdateState::Unavailable);
        assert!(agent.failure_reason().contains("NOT IMPLEMENTED"));

        let confirm_err = agent
            .confirm_trial()
            .expect_err("must not fake trial confirmation");
        assert!(matches!(confirm_err, UpdateError::NotImplemented(_)));

        let rb_err = agent.rollback().expect_err("must not fake rollback");
        assert!(matches!(rb_err, UpdateError::NotImplemented(_)));

        // Ring-3 trust store query still reports NotImplemented until a kernel syscall exists.
        let pk = ed25519_pubkey_from_seed(&TEST_PUBLISHER_SEED);
        let trust_err = SyscallPlatform
            .is_trusted_publisher(&pk)
            .expect_err("must not fake Ring-3 OTA trust store");
        assert!(matches!(trust_err, UpdateError::NotImplemented(_)));
    }

    #[test]
    fn ed25519_real_verification_accepts_valid_and_rejects_forgeries() {
        // 1. Genuinely signed OTA package accepted
        let mut p_ok = TestPlatform::new(1);
        let image = b"interos-real-ed25519-v2";
        p_ok.staged = Some(p_ok.make_signed_package(2, BOARD_X86_QEMU_PHONE, ARCH_X86_64, image));
        let mut agent_ok = UpdateAgent::new(p_ok, full_caps(), 1);
        assert_eq!(agent_ok.check_for_update(), Ok(Some(2)));
        assert_eq!(agent_ok.apply_update(), Ok((Slot::SlotB, 2)));

        // 2. Tampered payload rejected
        let mut p_tampered = TestPlatform::new(1);
        let mut pkg_tampered =
            p_tampered.make_signed_package(2, BOARD_X86_QEMU_PHONE, ARCH_X86_64, image);
        let last = pkg_tampered.len() - 1;
        pkg_tampered[last] ^= 0x01;
        p_tampered.staged = Some(pkg_tampered);
        let mut agent_tampered = UpdateAgent::new(p_tampered, full_caps(), 1);
        assert_eq!(
            agent_tampered.check_for_update(),
            Err(UpdateError::PackageInvalid(PackageError::DigestMismatch))
        );

        // 3. Signature over a different message rejected
        let mut p_diff_msg = TestPlatform::new(1);
        let pkg_a =
            p_diff_msg.make_signed_package(2, BOARD_X86_QEMU_PHONE, ARCH_X86_64, b"payload-a");
        let pkg_b =
            p_diff_msg.make_signed_package(2, BOARD_X86_QEMU_PHONE, ARCH_X86_64, b"payload-b");
        let mut transplanted = pkg_a.clone();
        // Copy signature (bytes 96..160) from pkg_b onto pkg_a's header/payload.
        transplanted[96..160].copy_from_slice(&pkg_b[96..160]);
        p_diff_msg.staged = Some(transplanted);
        let mut agent_diff = UpdateAgent::new(p_diff_msg, full_caps(), 1);
        assert_eq!(
            agent_diff.check_for_update(),
            Err(UpdateError::PackageInvalid(PackageError::SignatureInvalid))
        );

        // 4. Untrusted key (with a valid Ed25519 signature under that untrusted key) rejected
        let mut p_untrusted = TestPlatform::new(1);
        p_untrusted.staged = Some(p_untrusted.make_signed_package_with_seed(
            &TEST_UNTRUSTED_SEED,
            2,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            image,
        ));
        let mut agent_untrusted = UpdateAgent::new(p_untrusted, full_caps(), 1);
        assert_eq!(
            agent_untrusted.check_for_update(),
            Err(UpdateError::PublisherNotTrusted)
        );

        // 5. Corrupted signature rejected
        let mut p_corrupt = TestPlatform::new(1);
        let mut pkg_corrupt =
            p_corrupt.make_signed_package(2, BOARD_X86_QEMU_PHONE, ARCH_X86_64, image);
        pkg_corrupt[100] ^= 0x80;
        p_corrupt.staged = Some(pkg_corrupt);
        let mut agent_corrupt = UpdateAgent::new(p_corrupt, full_caps(), 1);
        assert_eq!(
            agent_corrupt.check_for_update(),
            Err(UpdateError::PackageInvalid(PackageError::SignatureInvalid))
        );

        // 6. Regression: former fake `sig[..32] == sha256(msg) && sig[32..] == pubkey` shape fails
        let mut p_fake_sig = TestPlatform::new(1);
        let trusted_pub = ed25519_pubkey_from_seed(&TEST_PUBLISHER_SEED);
        let mut fake_manifest = PackageManifest {
            board: BOARD_X86_QEMU_PHONE,
            architecture: ARCH_X86_64,
            version: 2,
            image_len: image.len() as u32,
            image_digest: sha256(image),
            publisher_key: trusted_pub,
            signature: [0u8; 64],
        };
        let signed = fake_manifest.signed_bytes();
        let digest = sha256(&signed);
        fake_manifest.signature[..32].copy_from_slice(&digest);
        fake_manifest.signature[32..].copy_from_slice(&trusted_pub);
        assert_eq!(
            SyscallPlatform.verify_ed25519(&trusted_pub, &fake_manifest.signature, &signed),
            Ok(false)
        );
        p_fake_sig.staged = Some(build_package(&fake_manifest, image));
        let mut agent_fake = UpdateAgent::new(p_fake_sig, full_caps(), 1);
        assert_eq!(
            agent_fake.check_for_update(),
            Err(UpdateError::PackageInvalid(PackageError::SignatureInvalid))
        );
    }
}
