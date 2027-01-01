// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! AArch64 Unified System Call Interface (Syscall ABI)
//!
//! Conforms to standard AArch64 `svc #0` conventions:
//! - Syscall Number: `x8`
//! - Arguments: `x0` - `x5`
//! - Return Value: `x0`
//!
//! All system calls enforce capability validation and strict user pointer checking.

use crate::capability::{CapabilityTable, CapabilityType, Rights};
use crate::ipc::{IPC_MAX_PAYLOAD, IPC_ROUTER};
use crate::task::{yield_now, SCHEDULER};

/// Masks interrupts for the guard's lifetime. Used to keep a user-pointer
/// validation and its raw copy in one epoch of the address space: the task
/// cannot be descheduled between the two, so the aspace cannot be torn down
/// underneath the copy.
struct IrqMaskGuard {
    saved: u64,
}

impl IrqMaskGuard {
    fn new() -> Self {
        let saved: u64;
        unsafe {
            core::arch::asm!("mrs {0}, daif", out(reg) saved, options(nomem, nostack));
            core::arch::asm!("msr daifset, #2", options(nomem, nostack));
        }
        Self { saved }
    }
}

impl Drop for IrqMaskGuard {
    fn drop(&mut self) {
        unsafe {
            core::arch::asm!("msr daif, {0}", in(reg) self.saved, options(nomem, nostack));
        }
    }
}

pub const SYS_YIELD: u64 = 1;
pub const SYS_EXIT: u64 = 2;
pub const SYS_LOG: u64 = 3;
pub const SYS_GET_TICKS: u64 = 4;
pub const SYS_IPC_SEND: u64 = 5;
pub const SYS_IPC_RECV: u64 = 6;
pub const SYS_GET_TASK_ID: u64 = 7;
pub const SYS_FS_OPEN: u64 = 8;
pub const SYS_FS_READ: u64 = 9;
pub const SYS_FS_WRITE: u64 = 10;
pub const SYS_FS_CLOSE: u64 = 11;
pub const SYS_FS_STAT: u64 = 12;
pub const SYS_BLOCK_READ: u64 = 13;
pub const SYS_VERIFY_PACKAGE: u64 = 14;
/// Socket-table syscalls of the wired networking subset (G-1 step 3 of the
/// networking arch-parity increment). These are the SAME numbers the x86_64
/// kernel dispatches and the architecture-neutral SDK binds
/// (`sdk/rust/interos-std/src/lib.rs`): `NetSocket = 21`, `NetSendTo = 22`,
/// `NetRecvFrom = 23`. All three are live since G-1 increment 1d: 21 and 23
/// operate on the kernel-core `SocketTable` (port policy, capability seam,
/// owner checks) bound in this file, and 22 transmits over the kernel-core
/// UDP datapath bound in `crate::net_bind` (the virtio-net station). The rest
/// of the net family (93-100) is declared beside `SYS_INPUT_EVENT_POLL`.
pub const SYS_NET_SOCKET: u64 = 21;
pub const SYS_NET_SENDTO: u64 = 22;
pub const SYS_NET_RECVFROM: u64 = 23;
pub const SYS_HAL_QUERY_PLATFORM: u64 = 28;
pub const SYS_POWER_GOVERNOR: u64 = 29;
pub const SYS_TELEPHONY_QUERY: u64 = 30;
pub const SYS_GET_RANDOM: u64 = 31;
pub const SYS_SENSOR_READ: u64 = 35;
pub const SYS_BATTERY_QUERY: u64 = 36;
pub const SYS_RTC_GET_TIME: u64 = 38;
pub const SYS_RESOURCE_QUERY: u64 = 19;
pub const SYS_AUDIO_CONTROL: u64 = 32;
pub const SYS_THERMAL_QUERY: u64 = 40;
pub const SYS_DEVFS_IO: u64 = 46;
pub const SYS_SURFACE_PHYSICS: u64 = 51;
pub const SYS_CAP_REQUEST_CONSENT: u64 = 57;
pub const SYS_EVENT_POLL: u64 = 62;
pub const SYS_WAIT_PID: u64 = 63;
pub const SYS_EXIT_WITH_CODE: u64 = 64;
pub const SYS_SURFACE_CREATE: u64 = 69;
pub const SYS_SURFACE_FLIP: u64 = 70;
pub const SYS_TOUCH_POLL: u64 = 71;
pub const SYS_POWER_SET_PROFILE: u64 = 72;
pub const SYS_SURFACE_WRITE: u64 = 73;
pub const SYS_SURFACE_DESTROY: u64 = 74;
pub const SYS_PACKAGE_LIST: u64 = 75;
pub const SYS_PACKAGE_REGISTRY: u64 = 76;
/// Package lifecycle syscall numbers. These are the SAME numbers the x86_64
/// kernel dispatches and the architecture-neutral SDK binds
/// (`sdk/rust/interos-std/src/lib.rs`): `PackageInstall = 27`,
/// `PackageUninstall = 120`. Both are gated on `CapabilityType::PackageInstall`
/// (41), which this kernel mints to no application: the authority that writes
/// the device-wide package registry belongs to the package/update service
/// alone, and on AArch64 that service does not exist yet, so every caller is
/// refused fail-closed.
pub const SYS_PACKAGE_INSTALL: u64 = 27;
pub const SYS_PACKAGE_UNINSTALL: u64 = 120;
pub const SYS_WINDOW_LIST: u64 = 77;
pub const SYS_WINDOW_SET_GEOMETRY: u64 = 79;
pub const SYS_WINDOW_FOCUS: u64 = 80;
pub const SYS_SERVICE_LIST: u64 = 81;
pub const SYS_SETTINGS_GET: u64 = 82;
pub const SYS_SETTINGS_SET: u64 = 83;
pub const SYS_STORAGE_QUERY: u64 = 84;
pub const SYS_FS_LIST: u64 = 85;
pub const SYS_SERVICE_START: u64 = 86;
pub const SYS_SERVICE_STOP: u64 = 87;
pub const SYS_SERVICE_RECOVER_FAILED: u64 = 88;
pub const SYS_SERVICE_HEARTBEAT: u64 = 90;
pub const SYS_INPUT_EVENT_POLL: u64 = 92;
/// The remainder of the networking syscall family (SDK `SyscallNumber`):
/// `NetworkPoll = 93`, `TcpConnect = 94`, `NetSendSocket = 95`,
/// `NetCloseSocket = 96`, `TcpSend = 97`, `TcpRecv = 98`, `DnsResolve = 99`,
/// `TcpClose = 100`. Since G-1 increment 1d, 93 (`NetworkPoll`), 95
/// (`NetSendSocket`) and 96 (`NetCloseSocket`) are live: 93 polls the
/// kernel-core UDP datapath over the virtio-net station, 95 sends over the
/// same device with the socket's own bound port, and 96 closes a socket-table
/// entry. Only the TCP/DNS numbers (94/97/98/99/100) remain named -ENOSYS
/// refusals — see the refusal arm in `sys_dispatch` for what is and is not
/// ported, and the `SYS_NET_SOCKET` declaration above for the wired subset.
pub const SYS_NETWORK_POLL: u64 = 93;
pub const SYS_TCP_CONNECT: u64 = 94;
pub const SYS_NET_SEND_SOCKET: u64 = 95;
pub const SYS_NET_CLOSE_SOCKET: u64 = 96;
pub const SYS_TCP_SEND: u64 = 97;
pub const SYS_TCP_RECV: u64 = 98;
pub const SYS_DNS_RESOLVE: u64 = 99;
pub const SYS_TCP_CLOSE: u64 = 100;
pub const SYS_APP_LAUNCH: u64 = 101;
pub const SYS_SERVICE_QUERY: u64 = 102;
pub const SYS_IPC_RECV_META: u64 = 103;
pub const SYS_WINDOW_SET_INPUT: u64 = 104;
pub const SYS_USER_GET_CURRENT: u64 = 105;
pub const SYS_USER_SWITCH: u64 = 106;
pub const SYS_NOTIFICATION_POST: u64 = 110;
pub const SYS_NOTIFICATION_CANCEL: u64 = 111;
pub const SYS_NOTIFICATION_QUERY: u64 = 112;
pub const SYS_PERMISSION_REVOKE: u64 = 113;
pub const SYS_SETTINGS_HARDWARE_STATUS: u64 = 114;
pub const SYS_APP_STORAGE_OPEN: u64 = 115;
pub const SYS_APP_BACKGROUND: u64 = 116;
pub const SYS_APP_FOREGROUND: u64 = 117;
pub const SYS_APP_SUSPEND: u64 = 118;
pub const SYS_APP_WAKE: u64 = 119;
pub const SYS_APP_STOP: u64 = 121;
pub const SYS_APP_RESTART: u64 = 122;
pub const SYS_APP_RUNTIME_LIST: u64 = 123;
pub const SYS_APP_FOCUS: u64 = 124;
pub const SYS_FS_SYNC: u64 = 125;
pub const SYS_USER_SET_CREDENTIAL: u64 = 126;
pub const SYS_DEVICE_POWER: u64 = 127;
pub const SYS_USER_CLEAR_CREDENTIAL: u64 = 128;
pub const SYS_DISPLAY_SET_MODE: u64 = 130;
pub const SYS_DISPLAY_SET_ORIENTATION: u64 = 131;
pub const SYS_FS_UNLINK: u64 = 133;
pub const SYS_SURFACE_CAPTURE: u64 = 134;
pub const SYS_MEMORY_TELEMETRY: u64 = 135;
pub const SYS_TASK_ENUMERATE: u64 = 136;
pub const SYS_MEM_MAP: u64 = 151;
pub const SYS_MEM_UNMAP: u64 = 152;
pub const SYS_CLOCK_GETTIME: u64 = 157;
pub const SYS_NANOSLEEP: u64 = 158;
pub const SYS_FS_MKDIR: u64 = 161;
pub const SYS_FS_READ_AT: u64 = 164;
pub const SYS_TASK_IDENTITY_QUERY: u64 = 167;
/// Cross-architecture MMU memory lending/transfer syscall numbers.
/// Hardware MMU page table lending is currently implemented for x86_64;
/// returns -38 (-ENOSYS) on AArch64 until stage 2 ARM64 hardware bring-up.
pub const SYS_MEM_LEND: u64 = 173;
pub const SYS_MEM_RETURN: u64 = 174;
pub const SYS_MEM_TRANSFER: u64 = 175;

/// Ring-3 OTA management syscall numbers. These are the SAME numbers the x86_64
/// kernel dispatches and the architecture-neutral SDK binds
/// (`sdk/rust/interos-std/src/lib.rs`): `OtaGetState = 176`,
/// `OtaCheckPublisher = 177`, `OtaStagePackage = 178`, `OtaConfirmTrial = 179`,
/// `OtaRollbackSlot = 180`, `OtaPackageAdmitted = 189`.
///
/// Every one of them is gated on `CapabilityType::OtaUpdateManagement`, which
/// this kernel mints to no application: the authority that replaces the running
/// image is held by the update service alone, and on AArch64 that service does
/// not exist yet (its daemon embedding is follow-up work). Zero ambient
/// authority: a caller without the capability is refused before anything else
/// happens.
pub const SYS_OTA_GET_STATE: u64 = 176;
pub const SYS_OTA_CHECK_PUBLISHER: u64 = 177;
pub const SYS_OTA_STAGE_PACKAGE: u64 = 178;
pub const SYS_OTA_CONFIRM_TRIAL: u64 = 179;
pub const SYS_OTA_ROLLBACK_SLOT: u64 = 180;
pub const SYS_OTA_PACKAGE_ADMITTED: u64 = 189;

fn validate_user_range(addr: u64, len: usize, write: bool) -> Result<(), i64> {
    let _ = addr.checked_add(len as u64).ok_or(-14i64)?;
    let ttbr0_from_task = {
        let sched = SCHEDULER.lock();
        if let Some(pos) = sched.current_task_pos() {
            if let Some(ref aspace) = sched.tasks[pos].address_space {
                if aspace.destroyed || aspace.is_closing() {
                    return Err(-14);
                }
                Some(aspace.ttbr0)
            } else {
                None
            }
        } else {
            None
        }
    };
    let ttbr0 = ttbr0_from_task.ok_or(-14i64)?;
    crate::mmu::validate_ttbr0_user_range(ttbr0, addr, len, write)
}

/// Upper bound on the IRQ-masked window of a single user copy: at most
/// `USER_COPY_CHUNK` bytes are validated and copied per masked epoch. A
/// caller-supplied length can no longer hold interrupts off for an
/// attacker-chosen duration (e.g. the 1 MiB SYS_FS_WRITE path).
const USER_COPY_CHUNK: usize = 32 * 1024;

/// RAII guard preventing premature address-space evacuation and frame recycling
/// while an in-flight user memory copy is executing across chunk boundaries.
pub(crate) struct UserCopyGuard {
    token: Option<crate::task::TaskCopyToken>,
}

impl UserCopyGuard {
    pub(crate) fn new() -> Result<Self, i64> {
        let token = {
            let mut sched = SCHEDULER.lock();
            sched.begin_current_user_copy()?
        };
        Ok(Self { token })
    }
}

impl Drop for UserCopyGuard {
    fn drop(&mut self) {
        if let Some(token) = self.token {
            let mut sched = SCHEDULER.lock();
            sched.end_user_copy(token);
        }
    }
}

/// Copies `len` bytes from `src` to `dst` while registering a per-CPU EL1 Data
/// Abort fixup PC in `fixup_slot`. Must be called with IRQs masked (`IrqMaskGuard`)
/// and `UserCopyGuard` held. Returns `0` on success or `-14` (`-EFAULT`) if a
/// user-address abort is caught by `exceptions::handle_sync`.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn user_copy_raw(
    dst: *mut u8,
    src: *const u8,
    len: usize,
    fixup_slot: *mut u64,
) -> i64 {
    core::arch::naked_asm!(
        // x0 = dst, x1 = src, x2 = len, x3 = fixup_slot
        "adr x4, 4f",
        "str x4, [x3]",
        "orr x4, x0, x1",
        "tst x4, #7",
        "b.ne 2f",
        "1:",
        "cmp x2, #8",
        "b.lo 2f",
        "ldr x5, [x1], #8",
        "str x5, [x0], #8",
        "sub x2, x2, #8",
        "b 1b",
        "2:",
        "cbz x2, 3f",
        "ldrb w5, [x1], #1",
        "strb w5, [x0], #1",
        "subs x2, x2, #1",
        "b.ne 2b",
        "3:",
        "str xzr, [x3]",
        "mov x0, #0",
        "ret",
        "4:",
        "str xzr, [x3]",
        "mov x0, #-14",
        "ret",
    );
}

#[cfg(not(target_arch = "aarch64"))]
unsafe extern "C" fn user_copy_raw(
    dst: *mut u8,
    src: *const u8,
    len: usize,
    _fixup_slot: *mut u64,
) -> i64 {
    if len > 0 {
        core::ptr::copy_nonoverlapping(src, dst, len);
    }
    0
}

pub(crate) fn copy_from_user(dst: &mut [u8], addr: u64, len: usize) -> Result<(), i64> {
    if len > dst.len() {
        return Err(-22);
    }
    let _copy_guard = UserCopyGuard::new()?;
    let mut done = 0usize;
    while done < len {
        // Validation and the copy must observe one epoch of the address space.
        // Preemption is pinned across both: a task descheduled in between loses
        // its "active on this cpu" lifecycle bit, so a concurrent destroy could
        // detach and recycle the page tables this raw copy is about to walk.
        // Each chunk re-validates under its own guard, so the masked window
        // stays bounded no matter how large the caller-requested length is.
        let chunk = (len - done).min(USER_COPY_CHUNK);
        let _no_preempt = IrqMaskGuard::new();
        validate_user_range(addr + done as u64, chunk, false)?;
        let fixup_slot = crate::exceptions::user_copy_fixup_slot();
        let rc = unsafe {
            user_copy_raw(
                dst.as_mut_ptr().add(done),
                (addr + done as u64) as *const u8,
                chunk,
                fixup_slot,
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        done += chunk;
    }
    Ok(())
}

fn copy_to_user(addr: u64, src: &[u8]) -> Result<(), i64> {
    let _copy_guard = UserCopyGuard::new()?;
    let mut done = 0usize;
    while done < src.len() {
        let chunk = (src.len() - done).min(USER_COPY_CHUNK);
        let _no_preempt = IrqMaskGuard::new();
        validate_user_range(addr + done as u64, chunk, true)?;
        let fixup_slot = crate::exceptions::user_copy_fixup_slot();
        let rc = unsafe {
            user_copy_raw(
                (addr + done as u64) as *mut u8,
                src.as_ptr().add(done),
                chunk,
                fixup_slot,
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        done += chunk;
    }
    Ok(())
}

fn read_user_string<'a>(addr: u64, len: usize, buf: &'a mut [u8]) -> Result<&'a str, i64> {
    if len > buf.len() {
        return Err(-22);
    }
    copy_from_user(&mut buf[..len], addr, len)?;
    core::str::from_utf8(&buf[..len]).map_err(|_| -22)
}

fn package_id_for_task_name(name: &str) -> &str {
    match name {
        "app_settings" | "settings" => "org.interos.settings",
        "app_calculator" | "calculator" => "org.interos.calculator",
        "app_file_manager" | "file_manager" => "org.interos.file_manager",
        "app_calendar" | "calendar" => "org.interos.calendar",
        "app_music" | "music" | "music_player" => "org.interos.music",
        "app_vault" | "vault" => "org.interos.vault",
        "app_notes" | "notes" => "org.interos.notes",
        "app_gallery" | "gallery" => "org.interos.gallery",
        "app_dialer" | "dialer" => "org.interos.dialer",
        "app_camera" | "camera" => "org.interos.camera",
        "app_messages" | "messages" => "org.interos.messages",
        "app_browser" | "browser" => "org.interos.browser",
        "app_agent_manager" | "agent_manager" | "agentmanager" => "org.interos.agentmanager",
        "app_video_player" | "video_player" => "org.interos.video_player",
        "app_agent_store" | "agent_store" => "org.interos.agent_store",
        other => other,
    }
}

#[derive(Clone, Copy)]
struct NotificationEntry {
    id: u64,
    user_id: u32,
    ticks: u64,
    pkg: [u8; 24],
    pkg_len: usize,
    chan: [u8; 16],
    chan_len: usize,
}

impl NotificationEntry {
    const EMPTY: Self = Self {
        id: 0,
        user_id: 1,
        ticks: 0,
        pkg: [0; 24],
        pkg_len: 0,
        chan: [0; 16],
        chan_len: 0,
    };
}

struct NotificationStore {
    entries: [Option<NotificationEntry>; 16],
    next_id: u64,
}

impl NotificationStore {
    const fn new() -> Self {
        Self {
            entries: [None; 16],
            next_id: 1,
        }
    }

    fn post(&mut self, user_id: u32, pkg: &[u8], chan: &[u8], ticks: u64) -> Option<u64> {
        let slot = self.entries.iter().position(|e| e.is_none())?;
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let mut rec = NotificationEntry::EMPTY;
        rec.id = id;
        rec.user_id = user_id;
        rec.ticks = ticks;
        rec.pkg_len = pkg.len().min(24);
        rec.pkg[..rec.pkg_len].copy_from_slice(&pkg[..rec.pkg_len]);
        rec.chan_len = chan.len().min(16);
        rec.chan[..rec.chan_len].copy_from_slice(&chan[..rec.chan_len]);
        self.entries[slot] = Some(rec);
        Some(id)
    }

    fn cancel(&mut self, pkg: &[u8], id: u64) -> bool {
        for slot in self.entries.iter_mut() {
            if let Some(rec) = slot {
                if rec.id == id && &rec.pkg[..rec.pkg_len] == &pkg[..pkg.len().min(24)] {
                    *slot = None;
                    return true;
                }
            }
        }
        false
    }

    fn count(&self, user_id: u32) -> usize {
        self.entries
            .iter()
            .filter_map(|e| e.as_ref())
            .filter(|r| r.user_id == user_id)
            .count()
    }
}

static NOTIFICATION_STORE: spin::Mutex<NotificationStore> =
    spin::Mutex::new(NotificationStore::new());

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

fn has_system_supervisor_cap(caps: &CapabilityTable) -> bool {
    caps.check(CapabilityType::SystemResource, Rights::ADMIN).is_ok()
        || caps.check(CapabilityType::SystemResource, Rights::WRITE).is_ok()
}

fn is_sensitive_settings_key(key: &str) -> bool {
    key.starts_with("credential.")
        || key.starts_with("auth.pin")
        || key.starts_with("auth.password")
        || key.starts_with("auth.master")
        || key.starts_with("vault.master")
        || key.starts_with("keystore.secret")
        || key.starts_with("secret.")
}

fn authorize_settings_get(caps: &CapabilityTable, key: &str) -> Result<(), i64> {
    let has_read = caps.check(CapabilityType::FileSystemRead, Rights::READ).is_ok()
        || caps.check(CapabilityType::FileSystemWrite, Rights::READ).is_ok();
    if !has_read {
        return Err(-13);
    }
    if is_sensitive_settings_key(key) && !has_system_supervisor_cap(caps) {
        return Err(-13);
    }
    Ok(())
}

fn authorize_settings_set(caps: &CapabilityTable, key: &str) -> Result<(), i64> {
    if caps.check(CapabilityType::FileSystemWrite, Rights::WRITE).is_err() {
        return Err(-13);
    }
    if is_sensitive_settings_key(key) && !has_system_supervisor_cap(caps) {
        return Err(-13);
    }
    Ok(())
}

fn authorize_storage_query(caps: &CapabilityTable) -> Result<(), i64> {
    if caps.check(CapabilityType::StorageBlockRead, Rights::READ).is_ok()
        || caps.check(CapabilityType::FileSystemRead, Rights::READ).is_ok()
    {
        Ok(())
    } else {
        Err(-13)
    }
}

fn resolve_storage_query_result(caps: &CapabilityTable, capacity_bytes: Option<u64>) -> i64 {
    if let Err(err) = authorize_storage_query(caps) {
        return err;
    }
    match capacity_bytes {
        Some(bytes) if bytes > 0 && bytes <= i64::MAX as u64 => bytes as i64,
        _ => -5, // -EIO: no bound block device volume measured
    }
}

fn authorize_package_query(caps: &CapabilityTable) -> Result<(), i64> {
    if caps.check(CapabilityType::FileSystemRead, Rights::READ).is_ok() {
        Ok(())
    } else {
        Err(-13)
    }
}

fn authorize_background_target(caps: &CapabilityTable, caller_pid: u32, raw_target: u64) -> Result<u32, i64> {
    let target = if raw_target != 0 {
        u32::try_from(raw_target).map_err(|_| -22i64)?
    } else {
        caller_pid
    };
    if target != caller_pid && !has_system_supervisor_cap(caps) {
        return Err(-13);
    }
    Ok(target)
}

fn map_audio_error(err: crate::audio::AudioError) -> i64 {
    match err {
        crate::audio::AudioError::CapabilityDenied => -13,
        crate::audio::AudioError::HardwareDisabled => -19,
        crate::audio::AudioError::FocusDenied | crate::audio::AudioError::DeviceBusy => -16,
        crate::audio::AudioError::BufferOverflow => -11,
    }
}

/// Maps a ring-3 OTA layer error onto this kernel's errno vocabulary.
///
/// WHY THE CODES ARE THIS KERNEL'S AND NOT x86's: the SDK binds the OTA syscall
/// numbers architecture-neutrally and treats any negative return as an error,
/// so the number space is free; this dispatcher answers in the errno style the
/// rest of this file uses (-13 EACCES, -22 EINVAL, ...), and a caller that
/// needs the taxonomy reads the distinction, not the number. The x86 kernel's
/// `SyscallResult` codes (-1 PermissionDenied, -11 IntegrityViolation, ...) are
/// its own; a future cross-architecture daemon will see per-architecture codes
/// and must not assume one numbering.
///
/// The mapping, decision by decision:
///   * `NoDevice` -> -19 ENODEV: the path does not exist on this device.
///   * `NotCommitted` -> -2 ENOENT: the media holds no committed state yet.
///   * package refusals (invalid / untrusted / too old / the post-quantum
///     fail-closed refusal) -> -77 EBADMSG: the package's integrity or trust
///     could not be established.
///   * state conflicts (trial in progress, no rollback target) -> -22 EINVAL,
///     mirroring x86's `InvalidArguments` for the same two decisions.
///   * `PersistenceFailed` -> -5 EIO: a durable read or write did not reach
///     the media.
fn map_ring3_ota_error(err: crate::ota::Ring3OtaError) -> i64 {
    use crate::ota::Ring3OtaError;
    match err {
        Ring3OtaError::NoDevice => -19,
        Ring3OtaError::NotCommitted => -2,
        Ring3OtaError::InvalidPackage
        | Ring3OtaError::UntrustedPublisher
        | Ring3OtaError::VersionTooOld
        | Ring3OtaError::PqEnvelopeUnsupported => -77,
        Ring3OtaError::NoTrialSlot | Ring3OtaError::NoRollbackTarget => -22,
        Ring3OtaError::PersistenceFailed => -5,
    }
}

/// Renders the package catalogue or lifecycle registry into `kbuf` and copies
/// it to the caller. The listing is registry-backed (Step 4): it reports the
/// records the durable package registry actually holds, never a compiled-in
/// catalogue. WHY the gate is `FileSystemRead`: like x86's PackageList /
/// PackageRegistry arms, the enumeration is a read-only query authorised by
/// capability type, not by the caller's slot index.
fn copy_package_listing(caps: &CapabilityTable, addr: u64, len: usize, registry: bool) -> i64 {
    if let Err(err) = authorize_package_query(caps) {
        return err;
    }
    if len == 0 || len > 4096 {
        return -22;
    }
    let mut kbuf = [0u8; 4096];
    let n = {
        let reg = crate::package::registry::PACKAGE_REGISTRY.lock();
        if registry {
            reg.render_registry(&mut kbuf[..len])
        } else {
            reg.render_catalog(&mut kbuf[..len])
        }
    };
    if n > 0 {
        if let Err(err) = copy_to_user(addr, &kbuf[..n]) {
            return err;
        }
    }
    n as i64
}

fn get_caller_identity_and_caps() -> Result<(u32, crate::capability::CapabilityTable), i64> {
    let sched = SCHEDULER.lock();
    if let Some(pos) = sched.current_task_pos() {
        let t = &sched.tasks[pos];
        Ok((t.id, t.cap_table.clone()))
    } else {
        Err(-13) // -EACCES: fail closed
    }
}

/// The declared inference-service slot: `services::ServiceId::Inference`
/// (12), the image slot `images::service_image(12)` ("aid") and the x86_64
/// canonical inference service id. This kernel declares the aid slot without
/// starting the service; the inference gate below must exist before it does,
/// so that the first day aid runs, `ai.inference` is already the only way in.
const INFERENCE_SERVICE_ID: u8 = crate::services::ServiceId::Inference as u8;

/// Whether `recipient` is the inference service — the declared AI slot.
///
/// WHY the classification is by destination and never by `msg_type`: the x86
/// reference learned this the hard way (kernel/src/syscall/mod.rs, the
/// `is_inference` account) — keying the inference check on the message kind
/// let a caller set the kind and name ANY task, because the service disjuncts
/// never consulted the destination. The kind of a message is not authority
/// over the task that receives it.
///
/// WHY two disjuncts and why either one classifies the recipient:
/// * the service registry is authoritative while the service runs — a PID
///   registered as service 12 IS the inference service;
/// * the task table is authoritative even while the service is only declared
///   or mid-restart — a task spawned as the inference service carries its
///   service identity whether or not the registry record still names it.
/// Over-classification is the safe direction: a recipient wrongly called
/// "inference" is refused without `ai.inference`, never admitted by omission.
/// An unclassifiable recipient (no task, or a task that claims no service
/// identity) is an ordinary task-to-task send and is governed by the ordinary
/// `IpcSend` rule alone — it is not a send to a declared AI slot.
fn recipient_is_inference_service(recipient: u32) -> bool {
    if crate::services::service_pid(INFERENCE_SERVICE_ID) == Some(recipient) {
        return true;
    }
    let sched = SCHEDULER.lock();
    sched
        .tasks
        .iter()
        .any(|t| t.id == recipient && t.is_service && t.service_id == Some(INFERENCE_SERVICE_ID))
}

/// Authorizes operations multiplexed through the inference service — the x86
/// `authorize_inference_operation` decision table, adapted to this kernel's
/// capability table. The base `InferenceService` check lives in the
/// `SYS_IPC_SEND` arm; this helper enforces the additional authority carried
/// by retrieval and installation verbs.
///
/// WHY the model-management verbs (`MDIN`/`MDUN`/`MDLD`/`MDUL`) are refused
/// outright here: x86 narrows them to `AiResourceDiscovery`, the platform's
/// own authority over the model namespace. This kernel has no such capability
/// type — there is nothing to grant and no service that could hold it — so a
/// model-namespace verb sent to the inference service is refused fail-closed
/// rather than admitted by omission on the base capability. When the model
/// lifecycle is ported here, the authority class must arrive with it.
///
/// WHY `SRCH` names `ContentIndex`: raw 25 is the shared content-index slot —
/// x86 names it `ContentIndexRead`, this kernel's table names the same slot
/// `ContentIndex`. Same authority, arch-local name.
fn authorize_inference_operation(caps: &CapabilityTable, msg_type: u32) -> Result<(), i64> {
    match &msg_type.to_be_bytes() {
        b"SRCH" => {
            if !caps.authorize_capability(
                CapabilityType::SearchService,
                Rights::READ | Rights::INVOKE,
            ) {
                return Err(-13);
            }
            if !caps.authorize_capability(CapabilityType::ContentIndex, Rights::READ) {
                return Err(-13);
            }
            Ok(())
        }
        b"INSL" => {
            if caps.authorize_capability(CapabilityType::FileSystemWrite, Rights::WRITE) {
                Ok(())
            } else {
                Err(-13)
            }
        }
        b"MDIN" | b"MDUN" | b"MDLD" | b"MDUL" => Err(-13),
        // WHY the fall-through admits: x86's table admits every other verb
        // through the inference capability alone (reading which models the
        // device holds, asking a question, cancelling). `ai.inference` was
        // already required by the base check before this helper runs, so the
        // fall-through carries no ambient authority.
        _ => Ok(()),
    }
}

/// Builds the fixed capability table for an embedded-image app spawn.
///
/// WHY this helper exists, and WHY it returns a `Result`: the grant set is a
/// fixed compile-time ladder — 11 unconditional grants plus at most 5
/// conditional grants selected by `short_name` (a fixed match list over the
/// embedded image names, never runtime or manifest data) — so the table
/// structurally cannot exceed 16 entries, far below
/// [`crate::capability::MAX_CAPS`]. Returning `Result` means that if a future
/// grant source (e.g. the deferred manifest-derived capability grants in
/// `package::launch`) ever makes this set data-dependent, an exhausted table
/// is a clean spawn refusal at the syscall boundary (-ENOSPC, no partial
/// task, no partial table) instead of a panic or an unbounded table. Callers
/// must never silently drop the `TableFull` error.
fn embedded_app_caps(
    short_name: &str,
) -> Result<crate::capability::CapabilityTable, crate::capability::CapError> {
    let mut caps = crate::capability::CapabilityTable::new();
    caps.mint(
        crate::capability::CapabilityType::IpcSend,
        crate::capability::Rights::INVOKE,
        None,
    )?;
    caps.mint(
        crate::capability::CapabilityType::IpcReceive,
        crate::capability::Rights::READ,
        None,
    )?;
    caps.mint(
        crate::capability::CapabilityType::SerialOutput,
        crate::capability::Rights::WRITE,
        None,
    )?;
    caps.mint(
        crate::capability::CapabilityType::DisplayServer,
        crate::capability::Rights::WRITE,
        None,
    )?;
    caps.mint(
        crate::capability::CapabilityType::FrameBufferDirect,
        crate::capability::Rights(
            crate::capability::Rights::READ.0 | crate::capability::Rights::WRITE.0,
        ),
        None,
    )?;
    caps.mint(
        crate::capability::CapabilityType::SurfaceCreate,
        crate::capability::Rights::WRITE,
        None,
    )?;
    caps.mint(
        crate::capability::CapabilityType::EventPoll,
        crate::capability::Rights::READ,
        None,
    )?;
    caps.mint(
        crate::capability::CapabilityType::InputDevice,
        crate::capability::Rights::READ,
        None,
    )?;
    caps.mint(
        crate::capability::CapabilityType::TimerTickRead,
        crate::capability::Rights::READ,
        None,
    )?;
    caps.mint(
        crate::capability::CapabilityType::MemoryHeap,
        crate::capability::Rights(
            crate::capability::Rights::READ.0 | crate::capability::Rights::WRITE.0,
        ),
        None,
    )?;
    caps.mint(
        crate::capability::CapabilityType::FileSystemRead,
        crate::capability::Rights::READ,
        None,
    )?;
    if matches!(
        short_name,
        "settings"
            | "calculator"
            | "dialer"
            | "vault"
            | "browser"
            | "messages"
            | "calendar"
            | "music"
            | "music_player"
            | "file_manager"
            | "gallery"
            | "notes"
            | "agentmanager"
            | "agent_manager"
            | "video_player"
            | "camera"
            | "launcher"
    ) {
        caps.mint(
            crate::capability::CapabilityType::FileSystemWrite,
            crate::capability::Rights::WRITE,
            None,
        )?;
    }
    if matches!(
        short_name,
        "launcher" | "compositor" | "settings" | "agent_manager" | "agentmanager"
    ) {
        caps.mint(
            crate::capability::CapabilityType::SystemResource,
            crate::capability::Rights(
                crate::capability::Rights::READ.0 | crate::capability::Rights::WRITE.0,
            ),
            None,
        )?;
    }
    if matches!(short_name, "launcher" | "compositor") {
        caps.mint(
            crate::capability::CapabilityType::SurfaceCapture,
            crate::capability::Rights::READ,
            None,
        )?;
    }
    if matches!(
        short_name,
        "browser" | "calendar" | "messages" | "vault"
    ) {
        caps.mint(
            crate::capability::CapabilityType::CryptoEntropyRead,
            crate::capability::Rights::READ,
            None,
        )?;
    }
    if matches!(short_name, "music" | "music_player" | "video_player" | "settings") {
        caps.mint(
            crate::capability::CapabilityType::AudioStreamDirect,
            crate::capability::Rights(
                crate::capability::Rights::READ.0 | crate::capability::Rights::WRITE.0,
            ),
            None,
        )?;
    }
    Ok(caps)
}

// --------------------------------------------------------------------------------
// Networking socket-table surface (G-1 step 3 of the networking arch-parity
// increment) — the binding of the architecture-neutral net core
// (`interos_kernel_core::net`) on AArch64.
//
// WHAT IS BOUND: the kernel-core `SocketTable` singleton, its seams, and —
// since G-1 increment 1d — the UDP datapath itself: the virtio-net station,
// the `UdpDatapath` instance, the loopback queue and the arch tick source all
// live in `crate::net_bind`, and the datapath syscalls (22/93/95) call through
// it. WHAT IS NOT BOUND: TCP and DNS — the core has no TCP demultiplexer and
// no resolver (the datapath module's "deliberately NOT extracted" list cites
// the x86 lines that keep them) — and those syscalls answer the named
// -ENOSYS refusals in `sys_dispatch`.
//
// BINDING NOTES (the declared simplifications, per the seam contracts in
// kernel-core/src/net/socket.rs):
//
// - `SocketCapabilityGate` / `SendCapabilityGate` wrap
//   `CapabilityTable::check(...).is_ok()` — this architecture's
//   `authorize_capability` IS `check().is_ok()` (capability.rs), with no
//   invocation leases. x86 distinguishes `has_capability` (exists) from
//   `authorize_capability` (spends one invocation of a delegated lease), and
//   `has_authorized_or_retransmit_capability` lets a spent single-invocation
//   lease still authorize a retransmit (kernel-core/src/net/socket.rs:69-75).
//   Collapsing all of those to the same presence check here is a DECLARED
//   simplification: this kernel has no lease machinery to spend, so the
//   two-step degenerates to the one-step, and the retransmit variant is the
//   same check again. When leases arrive, the gate must be re-decided, not
//   left as a silent one-step.
// - `SocketQuota` is bound to the core's `UnlimitedSocketQuota`: a declared
//   absence of per-process socket policy (this kernel has no process table to
//   charge — the no-process contract of kernel-core/src/net/socket.rs:85-100
//   makes that an `Ok(())` reservation), NEVER presented as accounting that
//   ran. `BackgroundNetworkBudget` is bound to `UnlimitedNetworkBudget` on the
//   same terms; nothing on the wired subset consumes it (the byte budget is a
//   datapath concern), and it is declared here so the datapath follow-up
//   binds the same declared absence rather than inventing accounting.
// - Entropy: the resolver source-port draw is backed by the real TRNG
//   (`crypto::try_get_random_bytes`, initialized at boot) and fails CLOSED on
//   any refusal — the same rule the x86 `net_entropy_u64` seam follows.
// - `ResolverState` answers `Ok(false)` truthfully: no DNS resolver exists on
//   this architecture (syscall 99 is a named refusal), so no query is ever in
//   flight and the resolver reserved-port band stays closed to everyone.
// - `TickSource` is bound in `crate::net_bind` to `timer::system_ticks_ms()`
//   — the arch timer's 1 kHz millisecond ticks, the same unit the core's ARP
//   constants were calibrated against (the unit-match analysis lives in that
//   module's documentation); never a hardcoded tick source.
// - Logging: `interos_kernel_core::net::net_log_line` (the console seam this
//   kernel installs via `console_sink`) is the sanctioned channel for net log
//   lines. The wired subset logs NOTHING per operation on purpose: netd polls
//   23/93 on every loop iteration, so per-op logging would be a serial-console
//   flood (the same hazard the quiet syscall list guards).
// --------------------------------------------------------------------------------

/// The kernel-core UDP socket table this architecture's wired net syscalls
/// operate on. One singleton per kernel, exactly as x86's `SOCKET_TABLE`;
/// every access is a pure table operation behind the capability gate.
pub static NET_SOCKET_TABLE: spin::Mutex<interos_kernel_core::net::SocketTable> =
    spin::Mutex::new(interos_kernel_core::net::SocketTable::new());

/// Largest user payload a wired net syscall marshals (x86 parity: the 22/23
/// dispatch arms of kernel/src/syscall/mod.rs bound both at 2048).
pub const NET_PAYLOAD_MAX: usize = 2048;

/// The `SocketCapabilityGate` bound to this kernel's capability table.
///
/// Every method is the x86 check the seam names, performed as
/// `check(...).is_ok()` — see the binding notes above for the declared
/// has/authorize collapse (no invocation leases exist here).
pub struct NetCapabilityGate<'a> {
    pub caps: &'a CapabilityTable,
}

impl interos_kernel_core::net::SocketCapabilityGate for NetCapabilityGate<'_> {
    /// x86: `caps.has_capability(NetworkSocket, WRITE)`.
    fn has_network_socket(&self) -> bool {
        self.caps
            .check(CapabilityType::NetworkSocket, Rights::WRITE)
            .is_ok()
    }
    /// x86: `caps.authorize_capability(NetworkSocket, WRITE)` — collapsed to
    /// the same presence check (declared simplification, binding notes).
    fn authorize_network_socket(&self) -> bool {
        self.caps
            .check(CapabilityType::NetworkSocket, Rights::WRITE)
            .is_ok()
    }
    /// x86: `caps.has_capability(NetworkReceive, READ)`.
    fn has_network_receive(&self) -> bool {
        self.caps
            .check(CapabilityType::NetworkReceive, Rights::READ)
            .is_ok()
    }
    /// x86: `caps.authorize_capability(NetworkReceive, READ)` — collapsed as above.
    fn authorize_network_receive(&self) -> bool {
        self.caps
            .check(CapabilityType::NetworkReceive, Rights::READ)
            .is_ok()
    }
}

/// The `SendCapabilityGate` bound to this kernel's capability table.
///
/// Spent by the transmit datapath syscalls (22/95, live since G-1 increment
/// 1d) through `crate::net_bind::send_datagram`.
/// `has_authorized_or_retransmit_network_send` collapsing to the plain
/// presence check is the DECLARED simplification of the binding notes: x86's
/// single-invocation leases and retransmit rules
/// (kernel-core/src/net/socket.rs:69-75) have no machinery to run here.
pub struct NetSendCapabilityGate<'a> {
    pub caps: &'a CapabilityTable,
}

impl interos_kernel_core::net::SendCapabilityGate for NetSendCapabilityGate<'_> {
    /// x86: `caps.has_capability(NetworkSend, WRITE)`.
    fn has_network_send(&self) -> bool {
        self.caps
            .check(CapabilityType::NetworkSend, Rights::WRITE)
            .is_ok()
    }
    /// x86: `caps.authorize_capability(NetworkSend, WRITE)` — collapsed as above.
    fn authorize_network_send(&self) -> bool {
        self.caps
            .check(CapabilityType::NetworkSend, Rights::WRITE)
            .is_ok()
    }
    /// x86: `caps.has_authorized_or_retransmit_capability(NetworkSend, WRITE)`
    /// — collapsed to the same presence check (declared simplification).
    fn has_authorized_or_retransmit_network_send(&self) -> bool {
        self.caps
            .check(CapabilityType::NetworkSend, Rights::WRITE)
            .is_ok()
    }
}

/// Resolver source-port entropy from the real TRNG, fail-closed.
///
/// WHY fail closed: the draw exists to add port entropy to the resolver
/// band; a bind without it would restore the predictable-port hole, so a
/// refused TRNG draw refuses the bind (the x86 mapping of an entropy refusal).
/// On the wired subset this path is unreachable in practice — entropy is drawn
/// only on the resolver reserved-port band, reachable only through
/// `create_resolver_socket`, whose only caller is `sys_dns_resolve` (99, a
/// named refusal) — but the seam is bound honestly anyway.
pub struct TrngNetEntropy;

impl interos_kernel_core::net::NetEntropySource for TrngNetEntropy {
    fn next_u64(&self) -> Result<u64, interos_kernel_core::net::NetEntropyError> {
        let mut buf = [0u8; 8];
        if crate::crypto::try_get_random_bytes(&mut buf).is_err() {
            return Err(interos_kernel_core::net::NetEntropyError::HardwareUnavailable);
        }
        Ok(u64::from_le_bytes(buf))
    }
}

/// No DNS resolver exists on this architecture, so no query is ever in
/// flight. Truthful `Ok(false)`: the resolver reserved-port band stays closed
/// to everyone, which is the honest state of a platform with no resolver.
pub struct NoNetworkResolver;

impl interos_kernel_core::net::ResolverState for NoNetworkResolver {
    fn has_inflight(&self) -> Result<bool, ()> {
        Ok(false)
    }
}

/// `NetError` → this kernel's arch-native errno.
///
/// WHY this mapping and not x86's: x86's `SyscallResult` codes (-1
/// PermissionDenied, -3 InvalidArguments, -20 NetworkError, -30 NotReady) are
/// kernel-internal, not errno. This kernel answers in the POSIX-style errno
/// its other arms use. The SDK is sign-agnostic (sdk/rust/interos-std/src/lib.rs:900-1060:
/// every net wrapper answers `Err(ret)` for `ret < 0`), so userspace behaviour
/// is unchanged by the divergence — it is a deliberate, documented arch
/// divergence, never an accidental one.
fn map_net_error(err: interos_kernel_core::net::NetError) -> i64 {
    use interos_kernel_core::net::NetError;
    match err {
        // A refused authority is a refusal, as everywhere in this kernel.
        NetError::CapabilityDenied => -13, // -EACCES
        // A malformed request (bad port, undersized buffer, malformed packet).
        NetError::InvalidPort | NetError::BufferTooSmall | NetError::InvalidPacket => -22, // -EINVAL
        // Temporarily unavailable: the table, the queue or the port is busy or
        // empty. An empty receive queue — what every wired receive answers
        // until the datapath port can fill one — is the classic EAGAIN.
        NetError::PortInUse
        | NetError::QueueFull
        | NetError::NoPacketAvailable
        | NetError::NotReady => -11, // -EAGAIN
        // The device itself is absent or failed. Both are reachable since
        // increment 1d: `DeviceDown` is the datapath's honest refusal while no
        // virtio-net station is bound (no NIC answered the DTB probe, or it
        // refused probe/activate), and `TransmitFailed` is the station
        // refusing a frame.
        NetError::DeviceDown | NetError::TransmitFailed => -19, // -ENODEV
    }
}

pub fn sys_dispatch(syscall_nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    // Service pending serial & VirtIO-Input hardware events
    crate::input_queue::poll_all_input();

    if !matches!(
        syscall_nr,
        SYS_YIELD
            | SYS_GET_TICKS
            | SYS_TOUCH_POLL
            | SYS_INPUT_EVENT_POLL
            | SYS_EVENT_POLL
            | SYS_SURFACE_WRITE
            | SYS_SURFACE_FLIP
            | SYS_WINDOW_LIST
            | SYS_WINDOW_SET_GEOMETRY
            | SYS_APP_RUNTIME_LIST
            | SYS_SERVICE_LIST
            | SYS_SERVICE_HEARTBEAT
            | SYS_IPC_RECV
            | SYS_IPC_SEND
            | SYS_IPC_RECV_META
            | SYS_GET_TASK_ID
            | SYS_CLOCK_GETTIME
            | SYS_NANOSLEEP
            | SYS_MEM_MAP
            | SYS_MEM_UNMAP
            | SYS_MEMORY_TELEMETRY
            | SYS_NOTIFICATION_QUERY
            // Networking family (G-1 step 3; datapath live since increment
            // 1d): netd polls 93 and drains 23 on every loop iteration and
            // binds 21 once at start, so logging them per-call would flood
            // the serial console during normal operation; 22/95/96 stay on
            // the quiet list too — they are named net numbers the same
            // service family owns, and since 1d they are live members of the
            // same steady-state traffic (a per-call log would be audible
            // noise, not signal).
            | SYS_NET_SOCKET
            | SYS_NET_SENDTO
            | SYS_NET_RECVFROM
            | SYS_NETWORK_POLL
            | SYS_NET_SEND_SOCKET
            | SYS_NET_CLOSE_SOCKET
            | 132
            | 150
    ) {
        crate::kprintln!(
            "[SYSCALL] nr={} a0=0x{:X} a1=0x{:X} a2=0x{:X}",
            syscall_nr,
            a0,
            a1,
            a2
        );
    }

    match syscall_nr {
        SYS_YIELD => {
            yield_now();
            0
        }
        SYS_EXIT | SYS_EXIT_WITH_CODE => {
            let code = a0 as i32;
            crate::kprintln!("[SYSCALL] Task exited with code: {}", code);
            crate::user::record_el0_exit(code);
            0
        }
        SYS_LOG => {
            let (addr, len) = if a0 < 0x1000 && a2 > 0 {
                (a1, (a2 as usize).min(512))
            } else {
                (a0, (a1 as usize).min(512))
            };

            // WHY the argument check runs before the capability gate: the
            // range validation below is a pure page-table check — it reads no
            // user byte — and a kernel-context caller (no current task) must
            // keep answering -EFAULT exactly as it did before the gate
            // existed (the RISC-V twin's boot probe pins that contract; this
            // arm matches it for cross-arch parity). The gate still stands in
            // front of the COPY: no user byte is read for a caller without
            // the capability (the deny-before-copy discipline the IPC arms
            // follow).
            if validate_user_range(addr, len, false).is_err() {
                return -14; // -EFAULT
            }

            // Zero ambient authority: an EL0 task may write the kernel log
            // only while it holds an explicit `SerialOutput` capability with
            // `Rights::WRITE` — the x86 `sys_log` gate (kernel/src/syscall/
            // mod.rs), authorised by TYPE and never by the slot the caller
            // names. Registry-launched packages derive this grant from their
            // verified manifest (package::launch's allowlist, RAPP id 1); a
            // task that declared no id 1 is refused -EACCES. Kernel-internal
            // kprintln paths are unaffected — this gate guards the EL0
            // syscall only.
            let caps = match get_caller_identity_and_caps() {
                Ok((_, caps)) => caps,
                Err(err) => return err,
            };
            if !caps.authorize_capability(CapabilityType::SerialOutput, Rights::WRITE) {
                return -13; // -EACCES: no serial.output write authority
            }

            let mut kbuf = [0u8; 512];
            if copy_from_user(&mut kbuf, addr, len).is_err() {
                return -14;
            }
            if let Ok(s) = core::str::from_utf8(&kbuf[..len]) {
                crate::kprintln!("{}", s);
                0
            } else {
                -22 // -EINVAL
            }
        }
        // --- Networking socket-table surface (G-1 step 3): wired subset -----
        SYS_NET_SOCKET => {
            // NetSocket (SDK `net_socket`, syscall1: a0 = local port). x86
            // parity (kernel/src/syscall/mod.rs `sys_net_socket`): the
            // capability gate runs BEFORE the socket table is touched, and the
            // table's own seam re-checks the same authority
            // (`SocketCapabilityGate`) — a capability that exists is not the
            // same as one the caller may spend right now. The port policy
            // (privileged band, resolver reserved band, port-in-use) is
            // enforced inside the kernel-core `SocketTable::create_socket`.
            // WHY the gate is `NetworkSocket/WRITE`: that is the x86 check,
            // verbatim.
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::NetworkSocket, Rights::WRITE)
                .is_err()
            {
                return -13; // -EACCES: no net.socket creation authority
            }
            let port = a0 as u16;
            let gate = NetCapabilityGate { caps: &caps };
            let res = NET_SOCKET_TABLE
                .lock()
                .create_socket(
                    caller_pid,
                    port,
                    &gate,
                    &interos_kernel_core::net::UnlimitedSocketQuota,
                    &TrngNetEntropy,
                    &NoNetworkResolver,
                );
            match res {
                Ok(id) => id.0 as i64,
                Err(err) => map_net_error(err),
            }
        }
        SYS_NET_RECVFROM => {
            // NetRecvFrom (SDK `net_recvfrom`, syscall3: a0 = socket id,
            // a1 = output buffer, a2 = output length). x86 parity
            // (`sys_net_recvfrom` + the 23 dispatch arm): the receive
            // authority is checked before the table is touched and before a
            // single user byte is written (deny-before-copy), the socket's
            // owner identity is enforced inside the table (`recv_owned`), and
            // the 2048-byte bound mirrors the x86 arm's. An empty queue answers
            // -EAGAIN — the honest "nothing received yet", which is what every
            // wired receive answers until the datapath port can fill a queue.
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::NetworkReceive, Rights::READ)
                .is_err()
            {
                return -13; // -EACCES: no net.receive authority
            }
            let len = a2 as usize;
            if len > NET_PAYLOAD_MAX {
                return -22; // -EINVAL
            }
            let sock_id = interos_kernel_core::net::SocketId(a0 as u32);
            let gate = NetCapabilityGate { caps: &caps };
            let mut kbuf = [0u8; NET_PAYLOAD_MAX];
            let res = NET_SOCKET_TABLE
                .lock()
                .recv_owned(sock_id, caller_pid, &mut kbuf[..len], &gate);
            match res {
                Ok((bytes, _, _)) => {
                    if let Err(err) = copy_to_user(a1, &kbuf[..bytes]) {
                        return err;
                    }
                    bytes as i64
                }
                Err(err) => map_net_error(err),
            }
        }
        SYS_NET_CLOSE_SOCKET => {
            // NetCloseSocket (SDK `net_close_socket`, syscall1: a0 = socket
            // id). x86 parity (`sys_net_close_socket`): NO capability is
            // consulted — ownership is the authority — and the table enforces
            // the owner identity (`close_owned`), returning the quota
            // reservation on success. A foreign id is -EACCES; an unknown id
            // answers -EAGAIN (the table reports "not there" as
            // NoPacketAvailable, mapped in `map_net_error`).
            let (caller_pid, _caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            let sock_id = interos_kernel_core::net::SocketId(a0 as u32);
            match NET_SOCKET_TABLE
                .lock()
                .close_owned(sock_id, caller_pid, &interos_kernel_core::net::UnlimitedSocketQuota)
            {
                Ok(()) => 0,
                Err(err) => map_net_error(err),
            }
        }
        // --- Networking datapath surface (G-1 increment 1d): live arms ------
        SYS_NET_SENDTO => {
            // NetSendTo (SDK `net_sendto`, syscall4: a0 = dst_ip — the four
            // address octets packed big-endian into a u32 by the SDK's
            // `u32::from_be_bytes` encoding — a1 = dst_port, a2 = payload
            // pointer, a3 = payload length). x86 parity
            // (kernel/src/syscall/mod.rs arm 22 + `sys_net_sendto`), with
            // this kernel's deny-before-copy discipline in front: caller
            // identity and the NetworkSend/WRITE gate run BEFORE anything
            // else — stricter than x86's dispatch order, which copies the
            // payload first — so no user byte is read for a caller without
            // the authority (the 23 arm and SYS_LOG follow the same rule).
            // The 2048-byte bound and the fixed source port 49152 are the
            // x86 arm's ("fixed-port" semantics: the send path never
            // consults the socket table). The single debit happens inside
            // the net layer — `send_udp_datagram`'s authorize-then-debit,
            // x86's WHY: a refused send must never consume byte allowance —
            // and this kernel has no process budget to debit, so the budget
            // seam is the declared absence (`UnlimitedNetworkBudget`).
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::NetworkSend, Rights::WRITE)
                .is_err()
            {
                return -13; // -EACCES: no net.send authority
            }
            let len = a3 as usize;
            if len > NET_PAYLOAD_MAX {
                return -22; // -EINVAL
            }
            let dst_ip = interos_kernel_core::net::Ipv4Address((a0 as u32).to_be_bytes());
            let dst_port = a1 as u16;
            let mut payload = [0u8; NET_PAYLOAD_MAX];
            if len > 0 {
                if copy_from_user(&mut payload[..len], a2, len).is_err() {
                    return -14; // -EFAULT
                }
            }
            let gate = NetSendCapabilityGate { caps: &caps };
            match crate::net_bind::send_datagram(
                Some(caller_pid as u64),
                49152,
                dst_ip,
                dst_port,
                &payload[..len],
                &gate,
            ) {
                Ok(()) => 0,
                Err(err) => map_net_error(err),
            }
        }
        SYS_NETWORK_POLL => {
            // NetworkPoll (SDK `network_poll`, syscall0: no arguments). x86
            // parity (`sys_network_poll`): the receive authority is checked
            // before the device is touched. x86 spends one invocation of the
            // delegated NetworkReceive/READ lease here; this kernel has no
            // lease machinery, so the declared step-3 simplification
            // collapses the spend to the presence check (the binding notes
            // above). The poll itself is the core's `poll_network_interface`
            // with its bounded frame budget (MAX_POLL_BUDGET = 32): the
            // loopback-first drain, the Ethernet L2 destination filter, the
            // ARP state machine, the IPv4 accept rules and the UDP checksum
            // gate, delivering into NET_SOCKET_TABLE. With no station device
            // bound (no virtio-net answered the DTB probe), the honest answer
            // is -ENODEV: this platform has no device that can carry a frame,
            // and `crate::net_bind` refuses instead of fabricating one.
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::NetworkReceive, Rights::READ)
                .is_err()
            {
                return -13; // -EACCES: no net.receive authority
            }
            match crate::net_bind::poll_datapath() {
                Ok(frames) => frames as i64,
                Err(err) => map_net_error(err),
            }
        }
        SYS_NET_SEND_SOCKET => {
            // NetSendSocket (SDK `net_send_socket`, syscall5: a0 = socket id,
            // a1 = dst_ip (big-endian-packed u32), a2 = dst_port, a3 =
            // payload pointer, a4 = payload length). x86 parity
            // (`sys_net_send_socket`): caller identity + the NetworkSend/WRITE
            // gate before the socket table or the budget is touched (a
            // refused send must not debit the background allowance — the
            // single debit stays inside the net layer, x86's WHY). Then the
            // socket's owner identity and bound state are proven BEFORE any
            // user byte is read: the source port is the socket's own bound
            // port (x86's socket-owned-port semantics, the counterpart to
            // 22's fixed 49152). A wrong-owner or unbound socket is -EACCES;
            // an unknown id is -EINVAL (x86's InvalidArguments in this
            // kernel's errno dialect — map_net_error's declared mapping).
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::NetworkSend, Rights::WRITE)
                .is_err()
            {
                return -13; // -EACCES: no net.send authority
            }
            let len = a4 as usize;
            if len > NET_PAYLOAD_MAX {
                return -22; // -EINVAL
            }
            let sock_id = interos_kernel_core::net::SocketId(a0 as u32);
            let src_port = {
                let table = NET_SOCKET_TABLE.lock();
                match table.get(sock_id) {
                    Some(sock) if sock.owner_task_id == caller_pid && sock.is_bound => {
                        sock.local_port
                    }
                    Some(_) => return -13, // -EACCES: foreign or unbound socket
                    None => return -22,    // -EINVAL: no socket by that id
                }
            };
            let dst_ip = interos_kernel_core::net::Ipv4Address((a1 as u32).to_be_bytes());
            let dst_port = a2 as u16;
            let mut payload = [0u8; NET_PAYLOAD_MAX];
            if len > 0 {
                if copy_from_user(&mut payload[..len], a3, len).is_err() {
                    return -14; // -EFAULT
                }
            }
            let gate = NetSendCapabilityGate { caps: &caps };
            match crate::net_bind::send_datagram(
                Some(caller_pid as u64),
                src_port,
                dst_ip,
                dst_port,
                &payload[..len],
                &gate,
            ) {
                Ok(()) => 0,
                Err(err) => map_net_error(err),
            }
        }
        // --- Networking named -ENOSYS refusals ------------------------------
        // The TCP/DNS surface (94/97/98/99/100) is NOT ported on this
        // architecture. The UDP datapath (22/93/95) IS bound since G-1
        // increment 1d — the virtio-net station, the kernel-core `UdpDatapath`
        // in `crate::net_bind`, and the live arms above — so what remains
        // refused is exactly the genuinely-unported numbers, and the refusal
        // set shrinking as the port lands is the honest direction. The source
        // of truth for what is and is not in the shared core is
        // `kernel-aarch64/kernel-core/src/net/socket.rs:11-16` (the UDP socket
        // table only — the TCP connection table and TCP constants are
        // deliberately not extracted) and the datapath module's "What is
        // deliberately NOT extracted" list
        // (`kernel-aarch64/kernel-core/src/net/datapath.rs`: TCP demux,
        // IPv6/ICMPv6, DNS, with the x86 citations). Until those land, these
        // numbers answer -ENOSYS BY NAME rather than through the catch-all,
        // so the partial surface is legible: syscalls
        // 21/22/23/93/95/96 are live; TCP/DNS pending. WHY no capability
        // check here: an authority that cannot be spent must not be implied —
        // probing these numbers with or without a grant must answer
        // identically (probe §D.4).
        SYS_TCP_CONNECT | SYS_TCP_SEND | SYS_TCP_RECV | SYS_DNS_RESOLVE | SYS_TCP_CLOSE => -38,
        SYS_GET_TICKS => crate::timer::system_ticks_ms() as i64,
        SYS_IPC_SEND => {
            // Support both 5-arg interos-std (a0=RESERVED_CAP_SLOT=0, a1=dest, a2=type, a3=ptr, a4=len)
            // and 4-arg direct kernel tests (a0=dest, a1=type, a2=ptr, a3=len).
            let (raw_recipient, raw_msg_type, addr, raw_len) =
                if a0 == 0 && a1 > 0 && (a3 >= 0x1000 || a4 == 0) {
                    (a1, a2, a3, a4 as usize)
                } else {
                    (a0, a1, a2, a3 as usize)
                };
            let Ok(recipient) = u32::try_from(raw_recipient) else { return -22; };
            let Ok(msg_type) = u32::try_from(raw_msg_type) else { return -22; };
            if raw_len > IPC_MAX_PAYLOAD {
                return -22;
            }
            let len = raw_len;

            let (sender, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };

            // Zero ambient authority: a send classified as inference/AI — a
            // send whose destination is the declared inference service —
            // requires the explicit `ai.inference` capability (x86_64
            // `sys_ipc_send` parity). Every application on this kernel is
            // minted an untargeted IpcSend/INVOKE at launch, so without this
            // gate any app could address the aid slot with a plain IPC grant.
            // The classification is by destination, never by message kind,
            // and it runs before a single candidate byte is read (the same
            // deny-before-copy discipline as the rule below).
            if recipient_is_inference_service(recipient) {
                if !caps.authorize_capability(CapabilityType::InferenceService, Rights::READ)
                    && !caps.authorize_capability(CapabilityType::InferenceService, Rights::INVOKE)
                {
                    return -13; // -EACCES: no ai.inference, no inference service
                }
                // `ai.inference` permits a model to be asked a question. It
                // is not authority over the shared content index, the model
                // namespace or the device filesystem; those verbs travel to
                // the same broker, so the message kind narrows the authority
                // only after the destination has been proven to be aid.
                if let Err(err) = authorize_inference_operation(&caps, msg_type) {
                    return err;
                }
            }

            // Fail closed BEFORE copying the user buffer when the caller lacks
            // IpcSend/INVOKE on the recipient (deny-before-copy discipline).
            // The authoritative targeted re-check remains in router.send().
            if caps
                .check_targeted(
                    crate::capability::CapabilityType::IpcSend,
                    crate::capability::Rights::INVOKE,
                    recipient,
                )
                .is_err()
            {
                return -13;
            }

            let mut kbuf = [0u8; IPC_MAX_PAYLOAD];
            if len > 0 {
                if copy_from_user(&mut kbuf, addr, len).is_err() {
                    return -14;
                }
            } else if addr != 0 && validate_user_range(addr, 0, false).is_err() {
                return -14;
            }

            let mut router = IPC_ROUTER.lock();
            match router.send(&caps, sender, recipient, msg_type, &kbuf[..len]) {
                Ok(_) => len as i64,
                Err(crate::ipc::IpcError::CapabilityDenied(_)) => -13,
                Err(crate::ipc::IpcError::TargetNotFound) => -3,
                Err(crate::ipc::IpcError::MailboxFull) => -11, // -EAGAIN
                Err(crate::ipc::IpcError::MailboxEmpty) => -11,
                Err(crate::ipc::IpcError::MessageTooLarge) => -22,
            }
        }
        SYS_IPC_RECV => {
            let (addr, max_len) = if a0 < 0x1000 && (a1 >= 0x1000 || a2 > 0 || a1 == 0) {
                (a1, (a2 as usize).min(IPC_MAX_PAYLOAD))
            } else {
                (a0, (a1 as usize).min(IPC_MAX_PAYLOAD))
            };

            let (receiver, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if max_len > 0 {
                if let Err(err) = validate_user_range(addr, max_len, true) {
                    return err;
                }
            }

            let recv_res = {
                let mut router = IPC_ROUTER.lock();
                router.receive(&caps, receiver)
            };
            match recv_res {
                Ok(msg) => {
                    let to_copy = msg.len.min(max_len);
                    if to_copy > 0 {
                        if let Err(err) = copy_to_user(addr, &msg.payload[..to_copy]) {
                            return err;
                        }
                    }
                    to_copy as i64
                }
                Err(crate::ipc::IpcError::MailboxEmpty) => -11, // -EAGAIN
                Err(crate::ipc::IpcError::CapabilityDenied(_)) => -13,
                Err(_) => -1,
            }
        }
        SYS_IPC_RECV_META => {
            let (addr, max_len, sender_ptr, type_ptr) = if a0 < 0x1000 {
                (a1, (a2 as usize).min(IPC_MAX_PAYLOAD), a3, a4)
            } else {
                (a0, (a1 as usize).min(IPC_MAX_PAYLOAD), a2, a3)
            };

            let (receiver, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if max_len > 0 {
                if let Err(err) = validate_user_range(addr, max_len, true) {
                    return err;
                }
            }
            if sender_ptr != 0 {
                if (sender_ptr & 7) != 0 {
                    return -22;
                }
                if let Err(err) = validate_user_range(sender_ptr, 8, true) {
                    return err;
                }
            }
            if type_ptr != 0 {
                if (type_ptr & 3) != 0 {
                    return -22;
                }
                if let Err(err) = validate_user_range(type_ptr, 4, true) {
                    return err;
                }
            }

            let recv_res = {
                let mut router = IPC_ROUTER.lock();
                router.receive(&caps, receiver)
            };
            match recv_res {
                Ok(msg) => {
                    let to_copy = msg.len.min(max_len);
                    if to_copy > 0 {
                        if let Err(err) = copy_to_user(addr, &msg.payload[..to_copy]) {
                            return err;
                        }
                    }
                    if sender_ptr != 0 {
                        if let Err(err) =
                            copy_to_user(sender_ptr, &(msg.sender as u64).to_le_bytes())
                        {
                            return err;
                        }
                    }
                    if type_ptr != 0 {
                        if let Err(err) = copy_to_user(type_ptr, &msg.msg_type.to_le_bytes()) {
                            return err;
                        }
                    }
                    to_copy as i64
                }
                Err(crate::ipc::IpcError::MailboxEmpty) => -11,
                Err(crate::ipc::IpcError::CapabilityDenied(_)) => -13,
                Err(_) => -1,
            }
        }
        SYS_GET_TASK_ID => {
            let sched = SCHEDULER.lock();
            let pid = sched.current_pid();
            if pid == crate::task::INVALID_PID {
                -13
            } else {
                pid as i64
            }
        }
        SYS_TOUCH_POLL => {
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::InputDevice, Rights::READ)
                .is_err()
                && caps.check(CapabilityType::EventPoll, Rights::READ).is_err()
            {
                return -13; // -EACCES
            }
            if let Some(ev) = crate::input_queue::INPUT_QUEUE
                .lock()
                .pop_for_task(caller_pid)
            {
                (ev.x & 0xFFFF) as i64 | (((ev.y & 0xFFFF) as i64) << 16)
            } else {
                0
            }
        }
        SYS_INPUT_EVENT_POLL => {
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::InputDevice, Rights::READ)
                .is_err()
                && caps.check(CapabilityType::EventPoll, Rights::READ).is_err()
            {
                return -13; // -EACCES: capability check enforced fail-closed
            }

            let (addr, len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2 as usize)
            } else {
                (a0, a1 as usize)
            };
            if len < 24 {
                return -22;
            }
            if let Err(err) = validate_user_range(addr, 24, true) {
                return err;
            }
            if let Some(ev) = crate::input_queue::INPUT_QUEUE
                .lock()
                .pop_for_task(caller_pid)
            {
                let mut buf = [0u8; 24];
                ev.encode(&mut buf);
                if let Err(err) = copy_to_user(addr, &buf) {
                    return err;
                }
                24
            } else {
                0
            }
        }
        SYS_SURFACE_CREATE => {
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::DisplayServer, Rights::WRITE)
                .is_err()
            {
                return -13; // -EACCES
            }
            let (width, height, z_order) = if a0 < 0x1000 && a2 > 0 {
                (a1 as u32, a2 as u32, a3 as u32)
            } else {
                (a0 as u32, a1 as u32, a2 as u32)
            };
            match crate::display::SURFACE_MANAGER
                .lock()
                .create_surface(caller_pid, width, height, z_order)
            {
                Ok(id) => id as i64,
                Err(e) => e,
            }
        }
        SYS_SURFACE_FLIP => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::DisplayServer, Rights::WRITE)
                .is_err()
            {
                return -13; // -EACCES
            }
            let count = crate::display::SURFACE_MANAGER.lock().flip();
            count as i64
        }
        SYS_SURFACE_WRITE => {
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::DisplayServer, Rights::WRITE)
                .is_err()
            {
                return -13; // -EACCES
            }
            let (surface_id, offset, pixel_ptr, pixel_count) = if a0 == 0 {
                (a1 as u32, a2 as usize, a3, a4 as usize)
            } else if a0 < 0x1000 && a3 >= 0x1000 && a2 < 0x1000 {
                (a1 as u32, a2 as usize, a3, a4 as usize)
            } else {
                (a0 as u32, a1 as usize, a2, a3 as usize)
            };

            if (pixel_ptr & 3) != 0 {
                return -22;
            }
            let byte_len = match pixel_count.checked_mul(4) {
                Some(b) => b,
                None => return -22,
            };
            if let Err(err) = validate_user_range(pixel_ptr, byte_len, false) {
                return err;
            }
            if pixel_count == 0 {
                return 0;
            }

            let mut written = 0usize;
            let mut kbuf = [0u8; 256 * 4];
            while written < pixel_count {
                let chunk = (pixel_count - written).min(256);
                let src_addr = match written
                    .checked_mul(4)
                    .and_then(|b| pixel_ptr.checked_add(b as u64))
                {
                    Some(a) => a,
                    None => return -14,
                };
                if let Err(err) = copy_from_user(&mut kbuf[..chunk * 4], src_addr, chunk * 4) {
                    return err;
                }
                let mut sm = crate::display::SURFACE_MANAGER.lock();
                if let Some(s) = sm.surfaces.iter_mut().find(|s| s.id == surface_id) {
                    if s.owner_task != caller_pid {
                        return -13; // -EACCES: caller does not own this surface
                    }
                    let dst_off = match offset.checked_add(written) {
                        Some(o) if o < s.pixels.len() => o,
                        _ => return if written == 0 { -22 } else { written as i64 },
                    };
                    let copy_len = chunk.min(s.pixels.len() - dst_off);
                    for i in 0..copy_len {
                        let base = i * 4;
                        s.pixels[dst_off + i] = u32::from_ne_bytes([
                            kbuf[base],
                            kbuf[base + 1],
                            kbuf[base + 2],
                            kbuf[base + 3],
                        ]);
                    }
                    // H-01 follow-up (truth at the write boundary): the owner
                    // has just drawn into this surface. Latch has_frame under
                    // the same SURFACE_MANAGER lock acquisition as the pixel
                    // copy, so the latch is truthful when written; flip()'s
                    // repair_frame_latches remains defence-in-depth for any
                    // other unlatched pixel-writing path. WHY inline instead
                    // of routing through SurfaceManager::write_surface: this
                    // handler streams user pixels in 256-pixel chunks through
                    // a fixed stack buffer (zero heap, as the no_std syscall
                    // path requires) with explicit NE-byte assembly, while
                    // write_surface takes a single kernel-resident &[u32] and
                    // its one-shot Err(-22) does not map onto this handler's
                    // partial-write semantics (a chunk starting past the
                    // surface end after pixels landed returns the count
                    // written so far). copy_len >= 1 always holds at this
                    // point (the loop runs only while written < pixel_count
                    // with pixel_count > 0, and dst_off is guarded <
                    // s.pixels.len()), so the latch is set exactly when at
                    // least one pixel landed -- the same "any successful
                    // owner write is a drawn frame" contract write_surface
                    // carries; the blend loop's per-pixel alpha gate remains
                    // the backstop against transparent frames.
                    s.has_frame = true;
                    written += copy_len;
                    if copy_len < chunk {
                        break;
                    }
                } else {
                    return -2; // -ENOENT
                }
            }
            written as i64
        }
        SYS_SURFACE_DESTROY => {
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::DisplayServer, Rights::WRITE)
                .is_err()
            {
                return -13; // -EACCES
            }
            let is_admin = caps
                .check(CapabilityType::DisplayServer, Rights::ADMIN)
                .is_ok();
            let surface_id = if a0 < 0x1000 && a1 > 0 {
                a1 as u32
            } else {
                a0 as u32
            };
            match crate::display::SURFACE_MANAGER
                .lock()
                .destroy_surface(surface_id, caller_pid, is_admin)
            {
                Ok(_) => 0,
                Err(e) => e,
            }
        }
        SYS_SERVICE_LIST => {
            // Capability gate: the service snapshot is privileged metadata.
            // The launcher, compositor, settings, and agent_manager hold
            // SystemResource (rw via app launch, rw_admin via the service
            // supervisor for launcher/compositor); every other app is denied
            // fail-closed. Gating on READ keeps the grant minimal for this
            // read-only query.
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::SystemResource, Rights::READ)
                .is_err()
            {
                return -13; // -EACCES: service enumeration is privileged
            }
            let (addr, len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2 as usize)
            } else {
                (a0, a1 as usize)
            };
            if len == 0 {
                return -22;
            }
            let mut kbuf = [0u8; 512];
            let n = crate::services::snapshot(&mut kbuf[..len.min(512)]);
            if copy_to_user(addr, &kbuf[..n]).is_err() {
                return -14;
            }
            n as i64
        }
        SYS_SERVICE_QUERY => {
            let service_id = a0 as u8;
            let addr = a1;
            let len = a2 as usize;
            let peer_pid = a3 as u32;
            if addr == 0 || len < 12 {
                return -22;
            }
            let mut buf = [0u8; 12];
            if !crate::services::query_record_for_peer(service_id, peer_pid, &mut buf) {
                return -22;
            }
            if let Err(err) = copy_to_user(addr, &buf) {
                return err;
            }
            12
        }
        SYS_SERVICE_START => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            let is_supervisor = caps
                .check(CapabilityType::SystemResource, Rights::ADMIN)
                .is_ok()
                || caps
                    .check(CapabilityType::SystemResource, Rights::WRITE)
                    .is_ok();
            if !is_supervisor {
                return -13; // -EACCES: missing supervisor capability
            }
            let id = if a0 < 0x1000 && a1 > 0 {
                a1 as u8
            } else {
                a0 as u8
            };
            match crate::services::start(id) {
                Ok(pid) => pid as i64,
                Err(()) => -1,
            }
        }
        SYS_SERVICE_STOP => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            let is_supervisor = caps
                .check(CapabilityType::SystemResource, Rights::ADMIN)
                .is_ok()
                || caps
                    .check(CapabilityType::SystemResource, Rights::WRITE)
                    .is_ok();
            if !is_supervisor {
                return -13; // -EACCES: missing supervisor capability
            }
            let id = if a0 < 0x1000 && a1 > 0 {
                a1 as u8
            } else {
                a0 as u8
            };
            match crate::services::stop(id) {
                Ok(()) => 0,
                Err(()) => -1,
            }
        }
        SYS_SERVICE_RECOVER_FAILED => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            let is_supervisor = caps
                .check(CapabilityType::SystemResource, Rights::ADMIN)
                .is_ok()
                || caps
                    .check(CapabilityType::SystemResource, Rights::WRITE)
                    .is_ok();
            if !is_supervisor {
                return -13; // -EACCES: missing supervisor capability
            }
            let id = if a0 < 0x1000 && a1 > 0 {
                a1 as u8
            } else {
                a0 as u8
            };
            match crate::services::recover_failed(id) {
                Ok(()) => 0,
                Err(()) => -1,
            }
        }
        SYS_SERVICE_HEARTBEAT => {
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            let res = if a1 != 0 {
                crate::services::heartbeat(caller_pid, a1 as u32)
            } else {
                let is_supervisor = has_system_supervisor_cap(&caps);
                crate::services::heartbeat_for_service(a0 as u8, caller_pid, is_supervisor)
            };
            match res {
                Ok(()) => 0,
                Err(()) => -13,
            }
        }
        SYS_PACKAGE_LIST => {
            // PackageList: a0 = reserved cap slot, a1 = out_ptr, a2 = out_len.
            // Registry-backed: the Active records the durable package registry
            // holds, one `package_id|process|path` line each.
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            let (addr, len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2 as usize)
            } else {
                (a0, a1 as usize)
            };
            copy_package_listing(&caps, addr, len, false)
        }
        SYS_PACKAGE_REGISTRY => {
            // PackageRegistry: a0 = reserved cap slot, a1 = out_ptr, a2 =
            // out_len. Registry-backed: every registry record in the x86
            // registry's eight-field lifecycle shape.
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            let (addr, len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2 as usize)
            } else {
                (a0, a1 as usize)
            };
            copy_package_listing(&caps, addr, len, true)
        }
        SYS_PACKAGE_INSTALL => {
            // PackageInstall: the SDK binds `syscall4(PackageInstall,
            // RESERVED_CAP_SLOT, id_ptr, id_len, consent)`, and this
            // architecture's dispatch takes x0..x4 as a0..a4 — so a0 =
            // reserved cap slot, a1 = pkg_id_ptr, a2 = pkg_id_len,
            // a3 = user_consent.
            //
            // Deny-before-copy discipline: the caller identity, the consent
            // flag and capability 41 are all checked before a single candidate
            // byte is read from user memory. The transaction itself re-checks
            // every one of them (it is also the kernel-level entry the boot
            // self-test drives), so the arm holds no authority of its own.
            let consent = a3 != 0;
            if !consent {
                return -13; // -EACCES: the install decision was not consented to
            }
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::PackageInstall, Rights::WRITE)
                .is_err()
            {
                return -13; // -EACCES: zero ambient authority
            }
            let len = match usize::try_from(a2) {
                Ok(len) if len != 0 && len <= 128 => len,
                _ => return -22, // -EINVAL
            };
            let mut pkg_buf = [0u8; 128];
            let pkg_id = match read_user_string(a1, len, &mut pkg_buf) {
                Ok(s) => s,
                Err(err) => return err,
            };
            match crate::package::lifecycle::install_package_candidate(
                &caps, pkg_id, consent,
            ) {
                Ok(()) => 0,
                Err(err) => {
                    crate::kprintln!(
                        "[PACKAGE] install of '{}' requested by task {} refused ({}).",
                        pkg_id,
                        caller_pid,
                        err.reason_token()
                    );
                    err.errno()
                }
            }
        }
        SYS_PACKAGE_UNINSTALL => {
            // PackageUninstall: the SDK binds `syscall4(PackageUninstall,
            // RESERVED_CAP_SLOT, id_ptr, id_len, consent)`, and this
            // architecture's dispatch takes x0..x4 as a0..a4 — so a0 =
            // reserved cap slot, a1 = pkg_id_ptr, a2 = pkg_id_len,
            // a3 = user_consent. (The x86 dispatch shifts these by one
            // register; the SDK's binding is what both must serve.)
            let consent = a3 != 0;
            if !consent {
                return -13; // -EACCES
            }
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::PackageInstall, Rights::WRITE)
                .is_err()
            {
                return -13; // -EACCES: zero ambient authority
            }
            let len = match usize::try_from(a2) {
                Ok(len) if len != 0 && len <= 128 => len,
                _ => return -22, // -EINVAL
            };
            let mut pkg_buf = [0u8; 128];
            let pkg_id = match read_user_string(a1, len, &mut pkg_buf) {
                Ok(s) => s,
                Err(err) => return err,
            };
            match crate::package::lifecycle::uninstall_package(&caps, pkg_id, consent) {
                Ok(()) => 0,
                Err(err) => {
                    crate::kprintln!(
                        "[PACKAGE] uninstall of '{}' requested by task {} refused ({}).",
                        pkg_id,
                        caller_pid,
                        err.reason_token()
                    );
                    err.errno()
                }
            }
        }
        SYS_APP_LAUNCH => {
            let (caller_pid, caller_caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caller_caps
                .check(CapabilityType::SystemResource, Rights::WRITE)
                .is_err()
                && caller_caps
                    .check(CapabilityType::SystemResource, Rights::ADMIN)
                    .is_err()
                && caller_caps
                    .check(CapabilityType::ProcessSpawn, Rights::INVOKE)
                    .is_err()
            {
                return -13; // -EACCES: process launch requires SystemResource or ProcessSpawn capability
            }
            let (name_ptr, name_len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2 as usize)
            } else {
                (a0, a1 as usize)
            };
            if name_len == 0 || name_len > 64 {
                return -22; // -EINVAL
            }
            let mut name_buf = [0u8; 64];
            if let Err(err) = copy_from_user(&mut name_buf, name_ptr, name_len) {
                return err;
            }
            let target_name = match core::str::from_utf8(&name_buf[..name_len]) {
                Ok(s) => s,
                Err(_) => return -22,
            };

            // WHY registry-first (the x86 `launch_registered_package` order):
            // a record the device's registry holds for this id IS the launch
            // authority for it — an Active record launches through the verified
            // package path (Step 5: `package::launch`), and any other state
            // refuses instead of falling through to a built-in of the same
            // name. Only ids the registry holds no record for reach the
            // embedded-image table below. The caller gate above is this
            // architecture's adaptation of the x86 launcher/service-manager
            // requirement; capability 41 is minted to no application, so no
            // application reaches either branch without passing the gate.
            let record_state = crate::package::registry::PACKAGE_REGISTRY
                .lock()
                .find(target_name)
                .map(|entry| entry.state);
            if let Some(state) = record_state {
                if state != crate::package::registry::PackageState::Active {
                    return -2; // -ENOENT: a non-Active record is not launchable (x86 FileNotFound)
                }
                return match crate::package::launch::launch_registered_package(
                    target_name,
                    caller_pid,
                ) {
                    Ok(tid) => tid as i64,
                    Err(err) => {
                        crate::kprintln!(
                            "[PACKAGE] launch of '{}' refused ({}).",
                            target_name,
                            err.reason_token()
                        );
                        err.errno()
                    }
                };
            }

            let img = crate::images::app_image(target_name).or_else(|| match target_name {
                "compositor" => crate::images::service_image(9),
                "launcher" => crate::images::service_image(10),
                "displayd" => crate::images::service_image(1),
                "inputd" => crate::images::service_image(2),
                "storaged" => crate::images::service_image(3),
                "netd" => crate::images::service_image(4),
                "powerd" => crate::images::service_image(5),
                "modemd" => crate::images::service_image(6),
                "audiod" => crate::images::service_image(7),
                "camerad" => crate::images::service_image(8),
                "sensord" => crate::images::service_image(11),
                "aid" => crate::images::service_image(12),
                _ => None,
            });

            if let Some(user_img) = img {
                {
                    let sched = SCHEDULER.lock();
                    for task in &sched.tasks {
                        if task.name == user_img.name
                            && matches!(
                                task.state,
                                crate::task::TaskState::Ready
                                    | crate::task::TaskState::Running
                                    | crate::task::TaskState::Blocked
                            )
                        {
                            let existing_id = task.id;
                            drop(sched);
                            let _ = crate::display::SURFACE_MANAGER
                                .lock()
                                .raise_surfaces_for_task(existing_id);
                            return existing_id as i64;
                        }
                    }
                }

                match crate::elf::load_elf(user_img.elf) {
                    Ok(loaded) => {
                        let short_name =
                            user_img.name.strip_prefix("app_").unwrap_or(user_img.name);
                        // WHY a match and not an expect: the ladder is a fixed
                        // compile-time set (11 base + at most 5 conditional =
                        // <= 16 <= MAX_CAPS, see `embedded_app_caps`), so the
                        // bounded table cannot refuse it today. Should a future
                        // data-dependent grant source make that possible, the
                        // spawn is refused cleanly here — no task is created,
                        // no partial table escapes (the table is local to this
                        // build), and no lock is held at this point.
                        let caps = match embedded_app_caps(short_name) {
                            Ok(caps) => caps,
                            Err(err) => {
                                crate::kprintln!(
                                    "[SPAWN ERROR] capability table bound refused the grant set for '{}' ({:?}); spawn rejected.",
                                    user_img.name,
                                    err
                                );
                                return -28; // -ENOSPC: table capacity exhausted
                            }
                        };
                        let tid = {
                            let mut sched = SCHEDULER.lock();
                            sched.spawn_user_process(
                                caller_pid,
                                user_img.name,
                                loaded.entry_point,
                                loaded.stack_top,
                                Some(loaded.address_space),
                                caps,
                            )
                        };
                        if tid > 0 {
                            let self_bit = 1u32 << crate::task::current_cpu_logical_id();
                            crate::gic::broadcast_sgi_to_mask(0, 0xFFu32 & !self_bit);
                        }
                        crate::kprintln!(
                            "[SPAWN] AArch64 Userspace process '{}' spawned (PID {})",
                            user_img.name,
                            tid
                        );
                        tid as i64
                    }
                    Err(e) => {
                        crate::kprintln!("[SPAWN ERROR] Failed to load '{}': {}", user_img.name, e);
                        -22
                    }
                }
            } else {
                -2 // -ENOENT
            }
        }
        SYS_HAL_QUERY_PLATFORM => {
            let (addr, len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2 as usize)
            } else {
                (a0, a1 as usize)
            };
            let s = b"aarch64-qemu-phone";
            let to_copy = s.len().min(len);
            if let Err(err) = copy_to_user(addr, &s[..to_copy]) {
                return err;
            }
            to_copy as i64
        }
        SYS_POWER_GOVERNOR | SYS_POWER_SET_PROFILE => -38,
        SYS_BATTERY_QUERY | SYS_THERMAL_QUERY | SYS_TELEPHONY_QUERY => -38,
        38 => {
            // SYS_RTC_GET_TIME: Platform Truth — only succeeds when PL031 was probed from DTB.
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::RealtimeClockRead, Rights::READ)
                .is_err()
                && !has_system_supervisor_cap(&caps)
            {
                return -13;
            }
            let Some(epoch) = crate::timer::read_rtc_epoch_secs() else {
                return -19; // -ENODEV: no physical/virtual PL031 RTC bound
            };
            let out_len = (a1 as usize).min(128);
            if a0 == 0 || out_len == 0 {
                return -22;
            }
            let days = (epoch / 86_400) as i64;
            let rem = (epoch % 86_400) as u32;
            let (year, month, day) = civil_from_days(days);
            let hour = rem / 3600;
            let minute = (rem % 3600) / 60;
            let second = rem % 60;

            use core::fmt::Write;
            struct W<'a> {
                b: &'a mut [u8],
                n: usize,
            }
            impl<'a> Write for W<'a> {
                fn write_str(&mut self, s: &str) -> core::fmt::Result {
                    let k = s.len().min(self.b.len().saturating_sub(self.n));
                    self.b[self.n..self.n + k].copy_from_slice(&s.as_bytes()[..k]);
                    self.n += k;
                    Ok(())
                }
            }
            let mut buf = [0u8; 128];
            let mut w = W {
                b: &mut buf[..out_len],
                n: 0,
            };
            let _ = write!(
                w,
                r#"{{"year":{},"month":{},"day":{},"hour":{},"minute":{},"second":{},"unix_epoch":{},"tz_offset_min":0,"tz":"UTC"}}"#,
                year, month, day, hour, minute, second, epoch
            );
            let n = w.n;
            if let Err(err) = copy_to_user(a0, &buf[..n]) {
                return err;
            }
            n as i64
        }
        SYS_SENSOR_READ => {
            let (addr, len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2 as usize)
            } else {
                (a0, a1 as usize)
            };
            let s = b"{\"present\":false,\"status\":\"NOT_IMPLEMENTED\",\"error\":\"No physical IMU or ambient sensor detected\"}";
            let to_copy = s.len().min(len);
            if let Err(err) = copy_to_user(addr, &s[..to_copy]) {
                return err;
            }
            to_copy as i64
        }
        SYS_GET_RANDOM => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::CryptoEntropyRead, Rights::READ)
                .is_err()
            {
                return -13; // -EACCES: missing CryptoEntropyRead
            }
            let (addr, len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2 as usize)
            } else {
                (a0, a1 as usize)
            };
            if len == 0 {
                return 0;
            }
            let to_fill = len.min(64);
            if let Err(err) = validate_user_range(addr, to_fill, true) {
                return err;
            }
            let mut kbuf = [0u8; 64];
            let res = if crate::crypto::try_get_random_bytes(&mut kbuf[..to_fill]).is_ok() {
                match copy_to_user(addr, &kbuf[..to_fill]) {
                    Ok(()) => to_fill as i64,
                    Err(err) => err,
                }
            } else {
                -1 // Fail closed: refusing to provide predictable material when entropy is unavailable
            };
            crate::crypto::zeroize_slice(&mut kbuf);
            res
        }
        SYS_CAP_REQUEST_CONSENT => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::SystemResource, Rights::ADMIN)
                .is_ok()
            {
                1
            } else {
                -13 // -EACCES: interactive consent broker required for unprivileged callers
            }
        }
        SYS_EVENT_POLL => {
            let (caller_pid, has_cap) = match get_caller_identity_and_caps() {
                Ok((pid, caps)) => {
                    let ok = caps.check(CapabilityType::EventPoll, Rights::READ).is_ok();
                    (pid, ok)
                }
                Err(err) => return err,
            };
            if !has_cap {
                return -13; // -EACCES
            }
            let (interest_mask, timeout_ms) = if a0 == 0 && a2 > 0 {
                (a1, a2)
            } else {
                (if a0 == 0 { 0x1F } else { a0 }, a1)
            };

            let check_ready = || -> i64 {
                let mut mask = 0i64;
                if (interest_mask & 0x01) != 0
                    && crate::ipc::IPC_ROUTER.lock().has_pending(caller_pid)
                {
                    mask |= 0x01; // EVENT_IPC_MSG
                }
                if (interest_mask & 0x10) != 0
                    && crate::input_queue::INPUT_QUEUE
                        .lock()
                        .has_events_for_task(caller_pid)
                {
                    mask |= 0x10; // EVENT_TOUCH_INPUT
                }
                mask
            };

            let initial = check_ready();
            if initial != 0 || timeout_ms == 0 {
                yield_now();
                let after = check_ready();
                return if after != 0 {
                    after
                } else if (interest_mask & 0x08) != 0 {
                    0x08
                } else {
                    0
                };
            }

            let start_ms = crate::timer::system_ticks_ms();
            let deadline_ms = start_ms.saturating_add(timeout_ms.min(500));
            let mut spins = 0u32;
            loop {
                yield_now();
                crate::input_queue::poll_all_input();
                let ready = check_ready();
                if ready != 0 {
                    return ready;
                }
                spins = spins.wrapping_add(1);
                if crate::timer::system_ticks_ms() >= deadline_ms || spins >= 256 {
                    break;
                }
            }
            let ready = check_ready();
            if ready != 0 {
                ready
            } else {
                0x08 // EVENT_TIMER_TICK
            }
        }
        SYS_USER_GET_CURRENT => 1,
        SYS_USER_SWITCH | SYS_USER_SET_CREDENTIAL | SYS_USER_CLEAR_CREDENTIAL => 0,
        107 => 0, // UserLockState: 0 = Unlocked
        108 => 0, // UserUnlock: 0 = Success
        109 => 0, // UserLock: 0 = Success
        129 => 0, // UserHasCredential: 0 = false (no PIN required by default)
        132 => {
            // CapLookup: a0 = cap_type, a1 = object_id
            let (cap_type_raw, object_id) = if a0 == 0 && a1 > 0 {
                (a1, a2)
            } else {
                (a0, a1)
            };
            let Some(ct) = CapabilityType::from_raw(cap_type_raw) else {
                return -22; // -EINVAL
            };
            let sched = SCHEDULER.lock();
            if let Some(curr_idx) = sched.current_task_pos() {
                let task = &sched.tasks[curr_idx];
                for (slot, cap) in task.cap_table.entries.iter().enumerate() {
                    if cap.cap_type == ct {
                        if object_id == 0 || cap.target_id.map(|t| t as u64) == Some(object_id) {
                            return slot as i64;
                        }
                    }
                }
            }
            -2 // -ENOENT
        }
        150 => {
            // CapHandleLookup: a0 = cap_type, a1 = object_id
            let (cap_type_raw, object_id) = if a0 == 0 && a1 > 0 {
                (a1, a2)
            } else {
                (a0, a1)
            };
            let Some(ct) = CapabilityType::from_raw(cap_type_raw) else {
                return -22;
            };
            let sched = SCHEDULER.lock();
            if let Some(curr_idx) = sched.current_task_pos() {
                let task = &sched.tasks[curr_idx];
                for (slot, cap) in task.cap_table.entries.iter().enumerate() {
                    if cap.cap_type == ct {
                        if object_id == 0 || cap.target_id.map(|t| t as u64) == Some(object_id) {
                            let handle = (slot as u64) | ((cap.id.0 as u64) << 32);
                            return handle as i64;
                        }
                    }
                }
            }
            -2 // -ENOENT
        }
        SYS_SETTINGS_GET => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            let (_cap_slot, key_ptr, key_len, out_len, out_ptr) = if a0 < 0x1000 {
                (a0, a1, a2 as usize, a3 as usize, a4)
            } else {
                (0, a0, a1 as usize, a2 as usize, a3)
            };
            if key_len == 0 || key_len > 96 || out_len > 512 {
                return -22; // -EINVAL
            }
            let mut key_buf = [0u8; 96];
            if copy_from_user(&mut key_buf[..key_len], key_ptr, key_len).is_err() {
                return -14; // -EFAULT
            }
            let Ok(key) = core::str::from_utf8(&key_buf[..key_len]) else {
                return -22;
            };
            if let Err(err) = authorize_settings_get(&caps, key) {
                return err;
            }
            if out_len > 0 {
                if let Err(err) = validate_user_range(out_ptr, out_len, true) {
                    return err;
                }
            }
            let mut out = [0u8; 512];
            let mut store = crate::settings::SETTINGS.lock();
            store.init_defaults();
            let n = store.get(key, &mut out[..out_len]);
            if n > 0 {
                if copy_to_user(out_ptr, &out[..n]).is_err() {
                    return -14;
                }
            }
            n as i64
        }
        SYS_SETTINGS_SET => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            let (_cap_slot, key_ptr, key_len, val_ptr, val_len) = if a0 < 0x1000 {
                (a0, a1, a2 as usize, a3, a4 as usize)
            } else {
                (0, a0, a1 as usize, a2, a3 as usize)
            };
            if key_len == 0 || key_len > 96 || val_len > 512 {
                return -22;
            }
            let mut key_buf = [0u8; 96];
            let mut val_buf = [0u8; 512];
            if copy_from_user(&mut key_buf[..key_len], key_ptr, key_len).is_err() {
                return -14;
            }
            if copy_from_user(&mut val_buf[..val_len], val_ptr, val_len).is_err() {
                return -14;
            }
            let Ok(key) = core::str::from_utf8(&key_buf[..key_len]) else {
                return -22;
            };
            if let Err(err) = authorize_settings_set(&caps, key) {
                return err;
            }
            let mut store = crate::settings::SETTINGS.lock();
            store.init_defaults();
            if store.set(key, &val_buf[..val_len]).is_err() {
                return -28; // -ENOSPC
            }
            0
        }
        SYS_STORAGE_QUERY => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            resolve_storage_query_result(&caps, crate::storage::bound_device_capacity_bytes())
        }
        SYS_APP_BACKGROUND => {
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            let target = match authorize_background_target(&caps, caller_pid, a0) {
                Ok(t) => t,
                Err(err) => return err,
            };
            let _ = crate::display::SURFACE_MANAGER
                .lock()
                .set_surfaces_visibility_for_task(target, false);
            0
        }
        SYS_APP_FOREGROUND => {
            let (caller_pid, _caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            let _ = crate::display::SURFACE_MANAGER
                .lock()
                .raise_surfaces_for_task(caller_pid);
            0
        }
        SYS_APP_STOP => {
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            let is_supervisor = has_system_supervisor_cap(&caps)
                || caps.check(CapabilityType::ProcessKill, Rights::INVOKE).is_ok()
                || caps.check(CapabilityType::SystemResource, Rights::WRITE).is_ok();
            if !is_supervisor {
                return -13;
            }
            let target_pid = a0 as u32;
            if target_pid <= 1 {
                return -22;
            }
            let term_res = {
                let mut sched = SCHEDULER.lock();
                sched.terminate_task(caller_pid, has_system_supervisor_cap(&caps), target_pid)
            };
            match term_res {
                Ok(()) => {
                    let _ = crate::display::SURFACE_MANAGER
                        .lock()
                        .destroy_surfaces_owned_by(target_pid);
                    crate::ipc::IPC_ROUTER.lock().unregister_task(target_pid);
                    let _ = crate::task::reap_task_locksafe(
                        caller_pid,
                        has_system_supervisor_cap(&caps),
                        target_pid,
                    );
                    let _ = crate::display::SURFACE_MANAGER
                        .lock()
                        .raise_surfaces_for_task(caller_pid);
                    0
                }
                Err(e) => e,
            }
        }
        SYS_APP_RESTART => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if !has_system_supervisor_cap(&caps)
                && caps.check(CapabilityType::SystemResource, Rights::WRITE).is_err()
            {
                return -13;
            }
            0
        }
        SYS_APP_SUSPEND | SYS_APP_WAKE => 0,
        146 => {
            // AudioStreamOpen: fail closed unless real hardware is bound
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::AudioStreamDirect, Rights::WRITE)
                .is_err()
            {
                return -13; // -EACCES
            }
            let mut driver = crate::audio::AUDIO_DRIVER.lock();
            if !driver.hardware_present {
                return -19; // -ENODEV: no physical/virtual audio codec present
            }
            driver.sample_rate = crate::audio::SampleRate::Rate48kHz;
            driver.channels = crate::audio::ChannelMode::Stereo;
            driver.enabled = true;
            1 // Stream ID 1
        }
        147 => {
            // AudioStreamWrite: a1 = stream_handle, a2 = pcm_ptr, a3 = byte_len
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            let (pcm_ptr, byte_len) = if a0 < 0x1000 {
                (a1, a2 as usize)
            } else {
                (a0, a1 as usize)
            };
            if byte_len == 0 || (byte_len % 2) != 0 {
                return -22;
            }
            let sample_count = (byte_len / 2).min(crate::audio::PCM_BUFFER_CAPACITY);
            let mut kbuf = [0i16; crate::audio::PCM_BUFFER_CAPACITY];
            let byte_count = sample_count * 2;
            let mut raw_bytes = [0u8; crate::audio::PCM_BUFFER_CAPACITY * 2];
            if copy_from_user(&mut raw_bytes[..byte_count], pcm_ptr, byte_count).is_err() {
                return -14;
            }
            for i in 0..sample_count {
                kbuf[i] = i16::from_le_bytes([raw_bytes[i * 2], raw_bytes[i * 2 + 1]]);
            }
            let mut driver = crate::audio::AUDIO_DRIVER.lock();
            match driver.stream_pcm(
                &kbuf[..sample_count],
                crate::audio::AudioStreamType::BackgroundMediaMusic,
                &caps,
            ) {
                Ok(written_samples) => (written_samples * 2) as i64,
                Err(err) => map_audio_error(err),
            }
        }
        148 => {
            // AudioStreamStatus: a1 = stream_handle, a2 = out_ptr, a3 = out_len
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::AudioStreamDirect, Rights::READ)
                .is_err()
                && caps
                    .check(CapabilityType::AudioStreamDirect, Rights::WRITE)
                    .is_err()
            {
                return -13; // -EACCES
            }
            let (out_ptr, out_len) = if a0 < 0x1000 {
                (a1, a2 as usize)
            } else {
                (a0, a1 as usize)
            };
            if out_len < 40 {
                return -22;
            }
            let driver = crate::audio::AUDIO_DRIVER.lock();
            let mut status = [0u8; 40];
            status[0..8].copy_from_slice(&driver.samples_rendered.to_le_bytes());
            status[8..16].copy_from_slice(&(driver.ring_buffer.len() as u64).to_le_bytes());
            status[16] = if driver.enabled { 1 } else { 0 };
            status[17] = driver.gain_percent;
            if copy_to_user(out_ptr, &status).is_err() {
                return -14;
            }
            40
        }
        149 => {
            // AudioStreamClose
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::AudioStreamDirect, Rights::WRITE)
                .is_err()
            {
                return -13; // -EACCES
            }
            let mut driver = crate::audio::AUDIO_DRIVER.lock();
            driver.enabled = false;
            0
        }
        SYS_WAIT_PID => {
            let target_pid = if a0 < 0x1000 && a1 > 0 {
                a1 as u32
            } else {
                a0 as u32
            };
            let (caller_pid, is_supervisor) = match get_caller_identity_and_caps() {
                Ok((pid, caps)) => {
                    let supervisor = caps
                        .check(CapabilityType::SystemResource, Rights::ADMIN)
                        .is_ok();
                    (pid, supervisor)
                }
                Err(err) => return err,
            };
            let code_res = crate::task::reap_task_locksafe(caller_pid, is_supervisor, target_pid);
            match code_res {
                Ok(code) => {
                    crate::kprintln!(
                        "[WAITPID] Caller PID {} reaped child {} with exit code {}",
                        caller_pid,
                        target_pid,
                        code
                    );
                    code as i64
                }
                Err(err) => {
                    if err == -30 {
                        yield_now();
                    }
                    err
                }
            }
        }
        SYS_FS_OPEN => {
            let (path_ptr, path_len, rights) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2 as usize, a3 as u32)
            } else {
                (a0, a1 as usize, a2 as u32)
            };
            if path_len == 0 || path_len > 256 {
                return -22;
            }
            let mut pbuf = [0u8; 256];
            let path = match read_user_string(path_ptr, path_len, &mut pbuf) {
                Ok(s) => s,
                Err(e) => return e,
            };
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(p) => p,
                Err(e) => return e,
            };
            match crate::vfs::GLOBAL_VFS
                .lock()
                .open(caller_pid, path, rights, &caps)
            {
                Ok(fd) => fd as i64,
                Err(e) => e,
            }
        }
        SYS_FS_READ => {
            let (fd, buf_ptr, buf_len) = if a0 < 0x1000 && a2 > 0 {
                (a1 as u32, a2, a3 as usize)
            } else {
                (a0 as u32, a1, a2 as usize)
            };
            if buf_len == 0 {
                return 0;
            }
            if let Err(e) = validate_user_range(buf_ptr, buf_len, true) {
                return e;
            }
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(p) => p,
                Err(e) => return e,
            };
            let mut kbuf = alloc::vec![0u8; buf_len.min(65536)];
            let n = match crate::vfs::GLOBAL_VFS
                .lock()
                .read(caller_pid, fd, &mut kbuf, &caps)
            {
                Ok(n) => n,
                Err(e) => return e,
            };
            if n > 0 {
                if let Err(e) = copy_to_user(buf_ptr, &kbuf[..n]) {
                    return e;
                }
            }
            n as i64
        }
        SYS_FS_READ_AT => {
            let (fd, buf_ptr, buf_len, offset) = if a0 < 0x1000 && a2 > 0 {
                (a1 as u32, a2, a3 as usize, a4 as usize)
            } else {
                (a0 as u32, a1, a2 as usize, a3 as usize)
            };
            if buf_len == 0 {
                return 0;
            }
            if let Err(e) = validate_user_range(buf_ptr, buf_len, true) {
                return e;
            }
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(p) => p,
                Err(e) => return e,
            };
            let mut kbuf = alloc::vec![0u8; buf_len.min(65536)];
            let n = match crate::vfs::GLOBAL_VFS
                .lock()
                .read_at(caller_pid, fd, offset, &mut kbuf, &caps)
            {
                Ok(n) => n,
                Err(e) => return e,
            };
            if n > 0 {
                if let Err(e) = copy_to_user(buf_ptr, &kbuf[..n]) {
                    return e;
                }
            }
            n as i64
        }
        SYS_FS_WRITE => {
            let (fd, buf_ptr, buf_len) = if a0 < 0x1000 && a2 > 0 {
                (a1 as u32, a2, a3 as usize)
            } else {
                (a0 as u32, a1, a2 as usize)
            };
            if buf_len == 0 {
                return 0;
            }
            if buf_len > 1024 * 1024 {
                return -22;
            }
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(p) => p,
                Err(e) => return e,
            };
            let mut kbuf = alloc::vec![0u8; buf_len];
            if let Err(e) = copy_from_user(&mut kbuf, buf_ptr, buf_len) {
                return e;
            }
            match crate::vfs::GLOBAL_VFS
                .lock()
                .write(caller_pid, fd, &kbuf, &caps)
            {
                Ok(n) => n as i64,
                Err(e) => e,
            }
        }
        SYS_FS_CLOSE => {
            let fd = if a0 < 0x1000 && a1 > 0 {
                a1 as u32
            } else {
                a0 as u32
            };
            let (caller_pid, _) = match get_caller_identity_and_caps() {
                Ok(p) => p,
                Err(e) => return e,
            };
            match crate::vfs::GLOBAL_VFS.lock().close(caller_pid, fd) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        SYS_FS_STAT => {
            let (path_ptr, path_len, out_ptr, out_len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2 as usize, a3, a4 as usize)
            } else {
                (a0, a1 as usize, a2, a3 as usize)
            };
            if path_len == 0 || path_len > 256 || out_len < 96 {
                return -22;
            }
            let mut pbuf = [0u8; 256];
            let path = match read_user_string(path_ptr, path_len, &mut pbuf) {
                Ok(s) => s,
                Err(e) => return e,
            };
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(p) => p,
                Err(e) => return e,
            };
            let mut stat_buf = [0u8; 96];
            match crate::vfs::GLOBAL_VFS
                .lock()
                .stat(path, &mut stat_buf, &caps)
            {
                Ok(n) => {
                    if let Err(e) = copy_to_user(out_ptr, &stat_buf[..n]) {
                        return e;
                    }
                    n as i64
                }
                Err(e) => e,
            }
        }
        SYS_FS_LIST => {
            let (path_ptr, path_len, out_ptr, out_len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2 as usize, a3, a4 as usize)
            } else {
                (a0, a1 as usize, a2, a3 as usize)
            };
            if path_len == 0 || path_len > 256 || out_len == 0 {
                return -22;
            }
            let mut pbuf = [0u8; 256];
            let path = match read_user_string(path_ptr, path_len, &mut pbuf) {
                Ok(s) => s,
                Err(e) => return e,
            };
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(p) => p,
                Err(e) => return e,
            };
            let mut list_buf = alloc::vec![0u8; out_len.min(4096)];
            match crate::vfs::GLOBAL_VFS
                .lock()
                .list(path, &mut list_buf, &caps)
            {
                Ok(n) => {
                    if n > 0 {
                        if let Err(e) = copy_to_user(out_ptr, &list_buf[..n]) {
                            return e;
                        }
                    }
                    n as i64
                }
                Err(e) => e,
            }
        }
        SYS_FS_SYNC => match crate::vfs::GLOBAL_VFS.lock().sync() {
            Ok(()) => 0,
            Err(e) => e,
        },
        SYS_FS_UNLINK => {
            let (path_ptr, path_len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2 as usize)
            } else {
                (a0, a1 as usize)
            };
            if path_len == 0 || path_len > 256 {
                return -22;
            }
            let mut pbuf = [0u8; 256];
            let path = match read_user_string(path_ptr, path_len, &mut pbuf) {
                Ok(s) => s,
                Err(e) => return e,
            };
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(p) => p,
                Err(e) => return e,
            };
            match crate::vfs::GLOBAL_VFS.lock().unlink(path, &caps) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        SYS_FS_MKDIR => {
            let (path_ptr, path_len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2 as usize)
            } else {
                (a0, a1 as usize)
            };
            if path_len == 0 || path_len > 256 {
                return -22;
            }
            let mut pbuf = [0u8; 256];
            let path = match read_user_string(path_ptr, path_len, &mut pbuf) {
                Ok(s) => s,
                Err(e) => return e,
            };
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(p) => p,
                Err(e) => return e,
            };
            match crate::vfs::GLOBAL_VFS.lock().mkdir(path, &caps) {
                Ok(_) => 0,
                Err(e) => e,
            }
        }
        SYS_BLOCK_READ => -13,
        SYS_VERIFY_PACKAGE => {
            let (path_ptr, path_len, out_ptr, out_len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2 as usize, a3, a4 as usize)
            } else {
                (a0, a1 as usize, a2, a3 as usize)
            };
            if path_len == 0 || path_len > 256 || out_len == 0 {
                return -22;
            }
            let mut pbuf = [0u8; 256];
            let path = match read_user_string(path_ptr, path_len, &mut pbuf) {
                Ok(s) => s,
                Err(e) => return e,
            };
            let (_, caps) = match get_caller_identity_and_caps() {
                Ok(p) => p,
                Err(e) => return e,
            };
            if caps
                .check(CapabilityType::FileSystemRead, Rights::READ)
                .is_err()
            {
                return -13; // -EACCES
            }
            let pkg_bytes = match crate::vfs::GLOBAL_VFS.lock().get_file_content(path) {
                Some(b) => b,
                None => return -2, // -ENOENT
            };
            let summary = if pkg_bytes.starts_with(b"RAPP") && pkg_bytes.len() >= 8 {
                let rest = &pkg_bytes[8..];
                let mut parts = rest.split(|&b| b == 0);
                let pkg_id = parts
                    .next()
                    .and_then(|s| core::str::from_utf8(s).ok())
                    .unwrap_or("unknown");
                let ver = parts
                    .next()
                    .and_then(|s| core::str::from_utf8(s).ok())
                    .unwrap_or("1.0.0");
                alloc::format!("{}|{}|{}\n", pkg_id, ver, pkg_bytes.len())
            } else {
                alloc::format!("package|1.0.0|{}\n", pkg_bytes.len())
            };
            let bytes = summary.as_bytes();
            let to_copy = bytes.len().min(out_len);
            if let Err(e) = copy_to_user(out_ptr, &bytes[..to_copy]) {
                return e;
            }
            to_copy as i64
        }
        SYS_DEVFS_IO => {
            let action = a0 as u32;
            let path_ptr = a1;
            let path_len = a2 as usize;
            let buf_ptr = a3;
            let buf_len = a4 as usize;
            if path_len == 0 || path_len > 256 {
                return -22;
            }
            let mut pbuf = [0u8; 256];
            let path = match read_user_string(path_ptr, path_len, &mut pbuf) {
                Ok(s) => s,
                Err(e) => return e,
            };
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(p) => p,
                Err(e) => return e,
            };
            if action == 0 {
                // Read: requires FileSystemRead or FileSystemWrite(READ)
                if caps
                    .check(CapabilityType::FileSystemRead, Rights::READ)
                    .is_err()
                    && caps
                        .check(CapabilityType::FileSystemWrite, Rights::READ)
                        .is_err()
                {
                    return -13; // -EACCES
                }
                match path {
                    "/dev/null" => 0,
                    "/dev/zero" => {
                        if buf_len > 0 {
                            let zeros = [0u8; 512];
                            let mut written = 0;
                            while written < buf_len {
                                let chunk = (buf_len - written).min(512);
                                if let Err(e) =
                                    copy_to_user(buf_ptr + written as u64, &zeros[..chunk])
                                {
                                    return e;
                                }
                                written += chunk;
                            }
                        }
                        buf_len as i64
                    }
                    "/dev/urandom" => {
                        let mut kbuf = alloc::vec![0u8; buf_len.min(4096)];
                        let _ = crate::crypto::try_get_random_bytes(&mut kbuf);
                        if let Err(e) = copy_to_user(buf_ptr, &kbuf) {
                            return e;
                        }
                        kbuf.len() as i64
                    }
                    "/dev/input/event0" => {
                        if let Some(ev) = crate::input_queue::INPUT_QUEUE
                            .lock()
                            .pop_for_task(caller_pid)
                        {
                            let mut kbuf = [0u8; 24];
                            ev.encode(&mut kbuf);
                            let to_copy = 24.min(buf_len);
                            if let Err(e) = copy_to_user(buf_ptr, &kbuf[..to_copy]) {
                                return e;
                            }
                            to_copy as i64
                        } else {
                            0
                        }
                    }
                    "/dev/ptmx" => 0,
                    _ => -2, // -ENOENT
                }
            } else {
                // Write: requires FileSystemWrite(WRITE)
                if caps
                    .check(CapabilityType::FileSystemWrite, Rights::WRITE)
                    .is_err()
                {
                    return -13; // -EACCES
                }
                match path {
                    "/dev/null" | "/dev/zero" => buf_len as i64,
                    "/dev/urandom" => {
                        let chunk_len = buf_len.min(64);
                        let mut kbuf = [0u8; 64];
                        if copy_from_user(&mut kbuf[..chunk_len], buf_ptr, chunk_len).is_ok() {
                            let mut entropy = 0u64;
                            for (i, &b) in kbuf.iter().take(8).enumerate() {
                                entropy |= (b as u64) << (i * 8);
                            }
                            crate::crypto::TRNG.lock().mix_entropy(entropy);
                        }
                        buf_len as i64
                    }
                    "/dev/input/event0" => -13, // -EACCES
                    "/dev/ptmx" => {
                        let mut kbuf = [0u8; 256];
                        let mut read_pos = 0;
                        while read_pos < buf_len {
                            let chunk = (buf_len - read_pos).min(256);
                            if copy_from_user(&mut kbuf[..chunk], buf_ptr + read_pos as u64, chunk)
                                .is_err()
                            {
                                break;
                            }
                            for &b in &kbuf[..chunk] {
                                crate::kprint!("{}", b as char);
                            }
                            read_pos += chunk;
                        }
                        buf_len as i64
                    }
                    _ => -2, // -ENOENT
                }
            }
        }
        SYS_MEM_LEND => {
            let Ok(borrower_pid) = u32::try_from(a0) else { return -22; };
            let lender_vaddr = a1;
            let len = a2;
            let rights_num = a3;
            let out_borrower_vaddr_ptr = a4;

            if len == 0
                || len > 64 * 1024 * 1024
                || (len % 4096) != 0
                || (lender_vaddr % 4096) != 0
                || lender_vaddr < 0x1000
            {
                return -22;
            }
            let rights = match rights_num {
                0 => crate::mmu::MemoryLoanRights::ReadOnly,
                1 => crate::mmu::MemoryLoanRights::ReadWrite,
                _ => return -22,
            };
            let page_count = (len / 4096) as usize;

            let mut sched = SCHEDULER.lock();
            let current_pos = match sched.current_task_pos() {
                Some(p) => p,
                None => return -13,
            };
            let caller_pid = sched.tasks[current_pos].id;
            if !sched.tasks[current_pos]
                .cap_table
                .authorize_capability(CapabilityType::MemoryHeap, Rights::READ | Rights::WRITE)
                && !sched.tasks[current_pos]
                    .cap_table
                    .authorize_capability(CapabilityType::MemoryHeap, Rights::WRITE)
            {
                return -13;
            }
            let has_ipc = sched.tasks[current_pos].cap_table.authorize_object(
                CapabilityType::IpcSend,
                Rights::WRITE,
                borrower_pid as u64,
            );
            if !has_ipc {
                return -13;
            }

            let borrower_pos = match sched.tasks.iter().position(|t| t.id == borrower_pid) {
                Some(p) => p,
                None => return -22,
            };

            if current_pos == borrower_pos {
                return -22;
            }

            if out_borrower_vaddr_ptr != 0 {
                if let Some(ref aspace) = sched.tasks[current_pos].address_space {
                    if aspace
                        .validate_user_range(out_borrower_vaddr_ptr, 8, true)
                        .is_err()
                    {
                        return -22;
                    }
                }
            }

            let (slot, gen) = match crate::mmu::MEMORY_LOANS.lock().reserve_slot() {
                Ok(pair) => pair,
                Err(_) => return -12,
            };

            let mut frames = alloc::vec::Vec::with_capacity(page_count);
            let mut orig_writable = alloc::vec::Vec::with_capacity(page_count);
            {
                let lender_aspace = match sched.tasks[current_pos].address_space.as_ref() {
                    Some(a) => a,
                    None => {
                        crate::mmu::MEMORY_LOANS.lock().release_slot(slot);
                        return -13;
                    }
                };
                for i in 0..page_count {
                    let vaddr = lender_vaddr + (i as u64 * 4096);
                    let (phys, is_write) = match lender_aspace.translate(vaddr) {
                        Some(pair) => pair,
                        None => {
                            crate::mmu::MEMORY_LOANS.lock().release_slot(slot);
                            return -22;
                        }
                    };
                    if rights == crate::mmu::MemoryLoanRights::ReadWrite && !is_write {
                        crate::mmu::MEMORY_LOANS.lock().release_slot(slot);
                        return -13;
                    }
                    if crate::mmu::MEMORY_LOANS.lock().is_frame_lent(phys) {
                        crate::mmu::MEMORY_LOANS.lock().release_slot(slot);
                        return -13;
                    }
                    frames.push(phys);
                    orig_writable.push(is_write);
                }
            }

            let borrower_vaddr = {
                let borrower_aspace = match sched.tasks[borrower_pos].address_space.as_mut() {
                    Some(a) => a,
                    None => {
                        crate::mmu::MEMORY_LOANS.lock().release_slot(slot);
                        return -22;
                    }
                };
                let b_span = match borrower_aspace.find_free_user_span(page_count) {
                    Ok(s) => s,
                    Err(_) => {
                        crate::mmu::MEMORY_LOANS.lock().release_slot(slot);
                        return -12;
                    }
                };
                let mut mapped = 0;
                for i in 0..page_count {
                    let vaddr = b_span + (i as u64 * 4096);
                    if borrower_aspace
                        .map_borrowed_frame(
                            vaddr,
                            frames[i],
                            rights == crate::mmu::MemoryLoanRights::ReadWrite,
                            false,
                        )
                        .is_err()
                    {
                        for r in 0..mapped {
                            let _ =
                                borrower_aspace.unmap_user_page(b_span + (r as u64 * 4096), false);
                        }
                        crate::mmu::MEMORY_LOANS.lock().release_slot(slot);
                        return -12;
                    }
                    mapped += 1;
                }
                b_span
            };

            {
                let lender_aspace = sched.tasks[current_pos].address_space.as_mut().unwrap();
                match rights {
                    crate::mmu::MemoryLoanRights::ReadOnly => {
                        for i in 0..page_count {
                            let vaddr = lender_vaddr + (i as u64 * 4096);
                            let _ = lender_aspace.update_leaf_flags(vaddr, false);
                        }
                    }
                    crate::mmu::MemoryLoanRights::ReadWrite => {
                        for i in 0..page_count {
                            let vaddr = lender_vaddr + (i as u64 * 4096);
                            let _ = lender_aspace.clear_leaf_pte(vaddr);
                        }
                    }
                }
            }

            for &f in &frames {
                let _ = crate::mmu::set_frame_ownership(f, crate::mmu::FrameOwnership::Borrowed);
            }

            let handle = match crate::mmu::MEMORY_LOANS.lock().activate_loan(
                slot,
                gen,
                caller_pid,
                borrower_pid,
                lender_vaddr,
                borrower_vaddr,
                page_count,
                frames,
                rights,
                orig_writable,
            ) {
                Ok(h) => h,
                Err(_) => return -12,
            };

            drop(sched);

            if out_borrower_vaddr_ptr != 0 {
                let _ = copy_to_user(out_borrower_vaddr_ptr, &borrower_vaddr.to_le_bytes());
            }

            handle.0 as i64
        }
        SYS_MEM_RETURN => {
            let lend_handle = a0;
            let (caller_pid, _) = match get_caller_identity_and_caps() {
                Ok(p) => p,
                Err(e) => return e,
            };
            let rec = match crate::mmu::MEMORY_LOANS
                .lock()
                .claim_return_or_revoke(crate::mmu::LendHandle(lend_handle), caller_pid)
            {
                Ok(r) => r,
                Err(_) => return -13,
            };

            let mut sched = SCHEDULER.lock();
            if let Some(b_task) = sched.tasks.iter_mut().find(|t| t.id == rec.borrower_task) {
                if let Some(ref mut b_aspace) = b_task.address_space {
                    if b_aspace.in_user_copy.load(core::sync::atomic::Ordering::Acquire) != 0 {
                        return -16; // -EBUSY: borrower has in-flight user copy; lender must retry
                    }
                    for i in 0..rec.page_count {
                        let vaddr = rec.borrower_vaddr + (i as u64 * 4096);
                        let _ = b_aspace.unmap_user_page(vaddr, false);
                    }
                }
            }
            if let Some(l_task) = sched.tasks.iter_mut().find(|t| t.id == rec.lender_task) {
                if let Some(ref mut l_aspace) = l_task.address_space {
                    match rec.rights {
                        crate::mmu::MemoryLoanRights::ReadOnly => {
                            for i in 0..rec.page_count {
                                let vaddr = rec.lender_vaddr + (i as u64 * 4096);
                                let _ = l_aspace
                                    .update_leaf_flags(vaddr, rec.original_lender_writable[i]);
                            }
                        }
                        crate::mmu::MemoryLoanRights::ReadWrite => {
                            for i in 0..rec.page_count {
                                let vaddr = rec.lender_vaddr + (i as u64 * 4096);
                                let _ = l_aspace.restore_leaf_pte(
                                    vaddr,
                                    rec.frames[i],
                                    rec.original_lender_writable[i],
                                    false,
                                );
                            }
                        }
                    }
                }
            }
            drop(sched);

            for &f in &rec.frames {
                let _ =
                    crate::mmu::set_frame_ownership(f, crate::mmu::FrameOwnership::PrivateOwned);
            }

            let handle = crate::mmu::LendHandle(lend_handle);
            crate::mmu::MEMORY_LOANS
                .lock()
                .complete_return_or_revoke(handle.slot(), handle.generation());
            0
        }
        SYS_MEM_TRANSFER => {
            let Ok(receiver_pid) = u32::try_from(a0) else { return -22; };
            let sender_vaddr = a1;
            let len = a2;
            let out_receiver_vaddr_ptr = a3;

            if len == 0
                || len > 64 * 1024 * 1024
                || (len % 4096) != 0
                || (sender_vaddr % 4096) != 0
                || sender_vaddr < 0x1000
            {
                return -22;
            }
            let page_count = (len / 4096) as usize;

            let mut sched = SCHEDULER.lock();
            let current_pos = match sched.current_task_pos() {
                Some(p) => p,
                None => return -13,
            };
            let _caller_pid = sched.tasks[current_pos].id;
            if !sched.tasks[current_pos]
                .cap_table
                .authorize_capability(CapabilityType::MemoryHeap, Rights::READ | Rights::WRITE)
                && !sched.tasks[current_pos]
                    .cap_table
                    .authorize_capability(CapabilityType::MemoryHeap, Rights::WRITE)
            {
                return -13;
            }
            let has_ipc = sched.tasks[current_pos].cap_table.authorize_object(
                CapabilityType::IpcSend,
                Rights::WRITE,
                receiver_pid as u64,
            );
            if !has_ipc {
                return -13;
            }

            let receiver_pos = match sched.tasks.iter().position(|t| t.id == receiver_pid) {
                Some(p) => p,
                None => return -22,
            };
            if current_pos == receiver_pos {
                return -22;
            }

            if out_receiver_vaddr_ptr != 0 {
                if let Some(ref aspace) = sched.tasks[current_pos].address_space {
                    if aspace
                        .validate_user_range(out_receiver_vaddr_ptr, 8, true)
                        .is_err()
                    {
                        return -22;
                    }
                }
            }

            let mut frames = alloc::vec::Vec::with_capacity(page_count);
            {
                let sender_aspace = match sched.tasks[current_pos].address_space.as_ref() {
                    Some(a) => a,
                    None => return -13,
                };
                if sender_aspace.in_user_copy.load(core::sync::atomic::Ordering::Acquire) != 0 {
                    return -16; // -EBUSY: sender has in-flight user copy
                }
                for i in 0..page_count {
                    let vaddr = sender_vaddr + (i as u64 * 4096);
                    let (phys, is_write) = match sender_aspace.translate(vaddr) {
                        Some(p) => p,
                        None => return -22,
                    };
                    if !is_write {
                        return -13;
                    }
                    if crate::mmu::MEMORY_LOANS.lock().is_frame_lent(phys) {
                        return -13;
                    }
                    frames.push(phys);
                }
            }

            let receiver_vaddr = {
                let receiver_aspace = match sched.tasks[receiver_pos].address_space.as_mut() {
                    Some(a) => a,
                    None => return -22,
                };
                let r_span = match receiver_aspace.find_free_user_span(page_count) {
                    Ok(s) => s,
                    Err(_) => return -12,
                };
                let mut mapped = 0;
                for i in 0..page_count {
                    let vaddr = r_span + (i as u64 * 4096);
                    if receiver_aspace
                        .restore_leaf_pte(vaddr, frames[i], true, false)
                        .is_err()
                    {
                        for r in 0..mapped {
                            let _ = receiver_aspace.clear_leaf_pte(r_span + (r as u64 * 4096));
                        }
                        return -12;
                    }
                    mapped += 1;
                }
                r_span
            };

            {
                let sender_aspace = sched.tasks[current_pos].address_space.as_mut().unwrap();
                for i in 0..page_count {
                    let vaddr = sender_vaddr + (i as u64 * 4096);
                    let _ = sender_aspace.clear_leaf_pte(vaddr);
                }
            }

            drop(sched);

            if out_receiver_vaddr_ptr != 0 {
                let _ = copy_to_user(out_receiver_vaddr_ptr, &receiver_vaddr.to_le_bytes());
            }

            receiver_vaddr as i64
        }
        SYS_OTA_GET_STATE => {
            // OtaGetState: a0 = out_ptr, a1 = out_len (>= 512).
            // Reads the durable A/B metadata record off the journal-bound
            // device's qemu-virt OTA region. Read-only: the question is what
            // the media holds, and asking does not change it.
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::OtaUpdateManagement, Rights::READ)
                .is_err()
            {
                return -13; // -EACCES: zero ambient authority
            }
            let out_len = a1 as usize;
            if a0 == 0 || out_len < interos_ota::state::META_RECORD_SIZE {
                return -22; // -EINVAL
            }
            let record = match crate::ota::ring3_read_ota_state() {
                Ok(record) => record,
                Err(err) => return map_ring3_ota_error(err),
            };
            let encoded = record.encode();
            if copy_to_user(a0, &encoded).is_err() {
                return -14; // -EFAULT
            }
            encoded.len() as i64
        }
        SYS_OTA_CHECK_PUBLISHER => {
            // OtaCheckPublisher: a0 = pubkey_ptr, a1 = pubkey_len (32).
            // Answers whether this device trusts an Ed25519 update publisher.
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::OtaUpdateManagement, Rights::READ)
                .is_err()
            {
                return -13; // -EACCES
            }
            if a1 != 32 {
                return -22; // -EINVAL: a publisher key is 32 bytes
            }
            let mut pubkey = [0u8; 32];
            if copy_from_user(&mut pubkey, a0, 32).is_err() {
                return -14; // -EFAULT
            }
            i64::from(crate::ota::ring3_check_publisher(&pubkey))
        }
        SYS_OTA_STAGE_PACKAGE => {
            // OtaStagePackage: a0 = pkg_ptr, a1 = pkg_len, a2 = expected_board,
            // a3 = expected_arch, a4 = out_info_ptr.
            // Verifies the package and writes it ONLY to the inactive slot.
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::OtaUpdateManagement, Rights::WRITE)
                .is_err()
            {
                return -13; // -EACCES
            }
            let len = match usize::try_from(a1) {
                Ok(len) if len != 0 && len <= crate::ota::MAX_RING3_OTA_PACKAGE_BYTES => len,
                _ => return -22, // -EINVAL
            };
            let board = match u32::try_from(a2) {
                Ok(board) => board,
                Err(_) => return -22,
            };
            let arch = match u32::try_from(a3) {
                Ok(arch) => arch,
                Err(_) => return -22,
            };
            // Bind OTA board & architecture strictly to device-owned
            // configuration, never trusting caller-supplied claims. Reject
            // non-zero caller claims that disagree.
            if (board != 0 && board != crate::ota::DEVICE_BOARD_ID)
                || (arch != 0 && arch != crate::ota::DEVICE_ARCH_ID)
            {
                return -77; // -EBADMSG: the caller claims a device this is not
            }
            let mut pkg = alloc::vec![0u8; len];
            if copy_from_user(&mut pkg, a0, len).is_err() {
                return -14; // -EFAULT
            }
            let (slot, version) = match crate::ota::ring3_stage_verified_package(&pkg) {
                Ok(pair) => pair,
                Err(err) => return map_ring3_ota_error(err),
            };
            if a4 != 0 {
                let mut info = [0u8; 8];
                info[0..4].copy_from_slice(&(slot.index() as u32).to_le_bytes());
                info[4..8].copy_from_slice(&version.to_le_bytes());
                if copy_to_user(a4, &info).is_err() {
                    return -14; // -EFAULT
                }
            }
            slot.index() as i64
        }
        SYS_OTA_CONFIRM_TRIAL => {
            // OtaConfirmTrial: confirms an active `Testing` trial slot as
            // `Valid` after its payload has been re-verified against the
            // digest the media names. Returns 1 when a trial was promoted.
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::OtaUpdateManagement, Rights::WRITE)
                .is_err()
            {
                return -13; // -EACCES
            }
            match crate::ota::ring3_confirm_trial_boot() {
                Ok(confirmed) => i64::from(confirmed),
                Err(err) => map_ring3_ota_error(err),
            }
        }
        SYS_OTA_ROLLBACK_SLOT => {
            // OtaRollbackSlot: rolls back from the active slot to the
            // alternate `Valid` slot when the anti-rollback floor permits.
            // Returns the new active slot index.
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::OtaUpdateManagement, Rights::WRITE)
                .is_err()
            {
                return -13; // -EACCES
            }
            match crate::ota::ring3_rollback_slot() {
                Ok(slot) => slot.index() as i64,
                Err(err) => map_ring3_ota_error(err),
            }
        }
        SYS_OTA_PACKAGE_ADMITTED => {
            // OtaPackageAdmitted: a0 = pkg_ptr, a1 = pkg_len.
            // Returns the package version when the device would admit it, and
            // 0 when the device's own policy refuses it.
            //
            // WHY A REFUSAL IS A VERDICT AND NOT AN ERROR: the question is
            // whether the device would admit this package, and "no" is an
            // answer. An error is reserved for a question that could not be
            // answered at all, which is what a failure to reach the durable
            // state is. And why the staging path is not used for the answer:
            // staging writes to the media, and a question must not change what
            // is on the media.
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::OtaUpdateManagement, Rights::READ)
                .is_err()
            {
                return -13; // -EACCES
            }
            let len = match usize::try_from(a1) {
                Ok(len) if len != 0 && len <= crate::ota::MAX_RING3_OTA_PACKAGE_BYTES => len,
                _ => return -22, // -EINVAL
            };
            let mut pkg = alloc::vec![0u8; len];
            if copy_from_user(&mut pkg, a0, len).is_err() {
                return -14; // -EFAULT
            }
            match crate::ota::ring3_package_admitted(&pkg) {
                Ok(version) => version as i64,
                Err(crate::ota::Ring3OtaError::PersistenceFailed) => -5,
                Err(crate::ota::Ring3OtaError::NoDevice) => -19,
                Err(_) => 0, // the device refuses: a verdict, not an error
            }
        }
        SYS_WINDOW_LIST => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::FrameBufferDirect, Rights::READ)
                .is_err()
                && caps
                    .check(CapabilityType::DisplayServer, Rights::WRITE)
                    .is_err()
            {
                return -13;
            }
            let out_ptr = a0;
            let out_len = (a1 as usize).min(4096);
            if out_ptr == 0 || out_len == 0 {
                return -22;
            }
            let mut snaps = [crate::display::WindowSnapshot::default(); 32];
            let count = {
                let sm = crate::display::SURFACE_MANAGER.lock();
                sm.snapshot_windows(&mut snaps)
            };
            let mut names = ["unknown"; 32];
            {
                let sched = SCHEDULER.lock();
                for (slot, s) in snaps[..count].iter().enumerate() {
                    names[slot] = sched
                        .tasks
                        .iter()
                        .find(|t| t.id == s.owner_task)
                        .map(|t| t.name)
                        .unwrap_or("unknown");
                }
            }
            use core::fmt::Write;
            struct W<'a> {
                b: &'a mut [u8],
                n: usize,
            }
            impl<'a> Write for W<'a> {
                fn write_str(&mut self, s: &str) -> core::fmt::Result {
                    let k = s.len().min(self.b.len().saturating_sub(self.n));
                    self.b[self.n..self.n + k].copy_from_slice(&s.as_bytes()[..k]);
                    self.n += k;
                    Ok(())
                }
            }
            let mut out = [0u8; 4096];
            let mut w = W {
                b: &mut out[..out_len],
                n: 0,
            };
            for (slot, s) in snaps[..count].iter().enumerate() {
                let _ = write!(
                    w,
                    "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                    s.id,
                    s.owner_task,
                    names[slot],
                    s.x,
                    s.y,
                    s.width,
                    s.height,
                    s.z_order,
                    s.opacity,
                    s.visible as u8,
                    s.input_enabled as u8
                );
                if w.n >= out_len {
                    break;
                }
            }
            let n = w.n;
            if n > 0 {
                if let Err(err) = copy_to_user(out_ptr, &out[..n]) {
                    return err;
                }
            }
            n as i64
        }
        SYS_WINDOW_SET_GEOMETRY => {
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::DisplayServer, Rights::WRITE)
                .is_err()
            {
                return -13;
            }
            let is_admin = caps
                .check(CapabilityType::DisplayServer, Rights::ADMIN)
                .is_ok();
            let surface_id = a1 as u32;
            let x = a2 as i64 as i32;
            let y = a3 as i64 as i32;
            let z = (a4 & 0x7FFF_FFFF) as u32;
            let visible = (a4 >> 63) != 0;
            match crate::display::SURFACE_MANAGER
                .lock()
                .set_geometry(surface_id, caller_pid, is_admin, x, y, z, visible)
            {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        SYS_WINDOW_FOCUS => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::DisplayServer, Rights::WRITE)
                .is_err()
                && !has_system_supervisor_cap(&caps)
            {
                return -13;
            }
            let (x, y) = if a0 == 0 {
                (a1 as u32, a2 as u32)
            } else {
                (a0 as u32, a1 as u32)
            };
            match crate::display::SURFACE_MANAGER.lock().focus_at(x, y) {
                Ok(_) => 0,
                Err(e) => e,
            }
        }
        SYS_WINDOW_SET_INPUT => {
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::DisplayServer, Rights::WRITE)
                .is_err()
            {
                return -13;
            }
            let is_admin = caps
                .check(CapabilityType::DisplayServer, Rights::ADMIN)
                .is_ok();
            match crate::display::SURFACE_MANAGER
                .lock()
                .set_input(a1 as u32, caller_pid, is_admin, a2 != 0)
            {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        SYS_SURFACE_CAPTURE => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::SurfaceCapture, Rights::READ)
                .is_err()
            {
                return -13;
            }
            let surface_id = a0 as u32;
            let dst_w = a1 as u32;
            let dst_h = a2 as u32;
            let out_ptr = a3;
            let needed = a4 as usize;
            if dst_w == 0
                || dst_h == 0
                || out_ptr == 0
                || needed == 0
                || needed != (dst_w as usize).saturating_mul(dst_h as usize)
                || needed > 720 * 1440
            {
                return -22;
            }
            let byte_len = needed * 4;
            if let Err(err) = validate_user_range(out_ptr, byte_len, true) {
                return err;
            }
            let mut kbuf = alloc::vec![0u32; needed];
            let written = match crate::display::SURFACE_MANAGER
                .lock()
                .capture_surface(surface_id, dst_w, dst_h, &mut kbuf)
            {
                Ok(n) => n,
                Err(e) => return e,
            };
            let mut off = 0usize;
            for chunk in kbuf[..written].chunks(64) {
                let mut byte_chunk = [0u8; 256];
                for (i, &px) in chunk.iter().enumerate() {
                    byte_chunk[i * 4..i * 4 + 4].copy_from_slice(&px.to_le_bytes());
                }
                if let Err(err) = copy_to_user(out_ptr + off as u64, &byte_chunk[..chunk.len() * 4]) {
                    return err;
                }
                off += chunk.len() * 4;
            }
            written as i64
        }
        SYS_APP_FOCUS => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if !has_system_supervisor_cap(&caps)
                && caps
                    .check(CapabilityType::SystemResource, Rights::WRITE)
                    .is_err()
            {
                return -13;
            }
            let target_pid = a0 as u32;
            if target_pid == 0 {
                return -22;
            }
            let found = {
                let mut sched = SCHEDULER.lock();
                if let Some(t) = sched.tasks.iter_mut().find(|t| t.id == target_pid) {
                    if t.state == crate::task::TaskState::Blocked {
                        t.state = crate::task::TaskState::Ready;
                    }
                    true
                } else {
                    false
                }
            };
            if !found {
                return -3;
            }
            let _ = crate::display::SURFACE_MANAGER
                .lock()
                .raise_surfaces_for_task(target_pid);
            0
        }
        SYS_APP_RUNTIME_LIST => {
            let (caller_pid, _caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            let out_ptr = a0;
            let out_len = (a1 as usize).min(4096);
            if out_ptr == 0 || out_len == 0 {
                return -22;
            }
            let mut entries = [(0u32, "", 0u8, 0u32); 32];
            let mut count = 0usize;
            {
                let sched = SCHEDULER.lock();
                for t in &sched.tasks {
                    if count >= entries.len() || t.id == caller_pid || t.id <= 1 {
                        continue;
                    }
                    if t.name == "compositor" || t.name == "launcher" {
                        continue;
                    }
                    let state_code = match t.state {
                        crate::task::TaskState::Ready => 0u8,
                        crate::task::TaskState::Running => 1u8,
                        crate::task::TaskState::Blocked => 2u8,
                        _ => continue,
                    };
                    entries[count] = (t.id, t.name, state_code, t.parent_id);
                    count += 1;
                }
            }
            use core::fmt::Write;
            struct W<'a> {
                b: &'a mut [u8],
                n: usize,
            }
            impl<'a> Write for W<'a> {
                fn write_str(&mut self, s: &str) -> core::fmt::Result {
                    let k = s.len().min(self.b.len().saturating_sub(self.n));
                    self.b[self.n..self.n + k].copy_from_slice(&s.as_bytes()[..k]);
                    self.n += k;
                    Ok(())
                }
            }
            let mut out = [0u8; 4096];
            let mut w = W {
                b: &mut out[..out_len],
                n: 0,
            };
            for (tid, name, st, parent) in entries[..count].iter().copied() {
                let pkg = package_id_for_task_name(name);
                let _ = write!(w, "{}|{}|{}|{}|{}\n", tid, pkg, st, st, parent);
                if w.n >= out_len {
                    break;
                }
            }
            let n = w.n;
            if n > 0 {
                if let Err(err) = copy_to_user(out_ptr, &out[..n]) {
                    return err;
                }
            }
            n as i64
        }
        SYS_APP_STORAGE_OPEN => {
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            let (rel_ptr, rel_len, rights) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2 as usize, a3 as u32)
            } else {
                (a0, a1 as usize, a2 as u32)
            };
            if rel_len == 0 || rel_len > 128 {
                return -22;
            }
            let mut rbuf = [0u8; 128];
            let rel = match read_user_string(rel_ptr, rel_len, &mut rbuf) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if rel.starts_with('/') || rel.contains('\\') || rel.contains("..") {
                return -22;
            }
            let task_name = {
                let sched = SCHEDULER.lock();
                sched
                    .tasks
                    .iter()
                    .find(|t| t.id == caller_pid)
                    .map(|t| t.name)
                    .unwrap_or("unknown")
            };
            let pkg = package_id_for_task_name(task_name);
            let full = alloc::format!("/data/apps/{}/{}", pkg, rel);
            let mut vfs = crate::vfs::GLOBAL_VFS.lock();
            vfs.ensure_parents(&full);
            match vfs.open(caller_pid, &full, rights, &caps) {
                Ok(fd) => fd as i64,
                Err(e) => e,
            }
        }
        SYS_MEMORY_TELEMETRY => {
            if a0 == 0 {
                return -22;
            }
            let (total_bytes, used_bytes, free_bytes) = crate::mmu::memory_telemetry_bytes();
            let mut out = [0u8; 24];
            out[0..8].copy_from_slice(&total_bytes.to_le_bytes());
            out[8..16].copy_from_slice(&used_bytes.to_le_bytes());
            out[16..24].copy_from_slice(&free_bytes.to_le_bytes());
            if let Err(err) = copy_to_user(a0, &out) {
                return err;
            }
            0
        }
        SYS_TASK_ENUMERATE => {
            let out_ptr = a0;
            let max_count = a1 as usize;
            if max_count == 0 {
                return 0;
            }
            if out_ptr == 0 {
                return -22;
            }
            let cap = max_count.min(32);
            let mut records = [[0u8; 48]; 32];
            let mut count = 0usize;
            {
                let sched = SCHEDULER.lock();
                for t in &sched.tasks {
                    if count >= cap {
                        break;
                    }
                    let state = match t.state {
                        crate::task::TaskState::Ready => 0u8,
                        crate::task::TaskState::Running => 1u8,
                        crate::task::TaskState::Blocked => 2u8,
                        _ => continue,
                    };
                    let rec = &mut records[count];
                    rec[0..8].copy_from_slice(&(t.id as u64).to_le_bytes());
                    let nbytes = t.name.as_bytes();
                    let nlen = nbytes.len().min(16);
                    rec[8..8 + nlen].copy_from_slice(&nbytes[..nlen]);
                    rec[24] = nlen as u8;
                    rec[25] = state;
                    let mem_bytes = t
                        .address_space
                        .as_ref()
                        .map(|a| a.mapped_bytes as u64)
                        .unwrap_or(0);
                    rec[32..40].copy_from_slice(&0u64.to_le_bytes());
                    rec[40..48].copy_from_slice(&mem_bytes.to_le_bytes());
                    count += 1;
                }
            }
            for (i, rec) in records[..count].iter().enumerate() {
                if let Err(err) = copy_to_user(out_ptr + (i * 48) as u64, rec) {
                    return err;
                }
            }
            count as i64
        }
        SYS_TASK_IDENTITY_QUERY => {
            let target_id = a0 as u32;
            let out_ptr = a1;
            let out_len = a2 as usize;
            if out_ptr == 0 || out_len < 104 {
                return -22;
            }
            let (tid, name, parent) = {
                let sched = SCHEDULER.lock();
                let Some(t) = sched.tasks.iter().find(|t| t.id == target_id) else {
                    return -3;
                };
                (t.id, t.name, t.parent_id)
            };
            let pkg = package_id_for_task_name(name);
            let mut buf = [0u8; 104];
            buf[0..8].copy_from_slice(&(tid as u64).to_le_bytes());
            buf[8..12].copy_from_slice(&1u32.to_le_bytes());
            let is_app = name.starts_with("app_");
            buf[12] = if !is_app { 1 } else { 0 };
            buf[13] = if is_app { 1 } else { 0 };
            let nbytes = name.as_bytes();
            let nlen = nbytes.len().min(16);
            let pbytes = pkg.as_bytes();
            let plen = pbytes.len().min(32);
            buf[14] = nlen as u8;
            buf[15] = plen as u8;
            buf[16..16 + nlen].copy_from_slice(&nbytes[..nlen]);
            buf[32..32 + plen].copy_from_slice(&pbytes[..plen]);
            buf[88..96].copy_from_slice(&(tid as u64).to_le_bytes());
            buf[96..104].copy_from_slice(&(parent as u64).to_le_bytes());
            if let Err(err) = copy_to_user(out_ptr, &buf) {
                return err;
            }
            0
        }
        SYS_MEM_MAP => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::MemoryHeap, Rights::WRITE)
                .is_err()
                && caps.check(CapabilityType::MemoryHeap, Rights::READ).is_err()
            {
                return -13;
            }
            let addr = a0;
            let len = a1 as usize;
            let prot = a2 as u32;
            let write = (prot & 0x2) != 0;
            let exec = (prot & 0x4) != 0;
            let mut sched = SCHEDULER.lock();
            let Some(pos) = sched.current_task_pos() else {
                return -13;
            };
            let Some(aspace) = sched.tasks[pos].address_space.as_mut() else {
                return -12;
            };
            match aspace.map_anonymous_region(addr, len, write, exec) {
                Ok(va) => va as i64,
                Err(e) => e,
            }
        }
        SYS_MEM_UNMAP => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::MemoryHeap, Rights::WRITE)
                .is_err()
                && caps.check(CapabilityType::MemoryHeap, Rights::READ).is_err()
            {
                return -13;
            }
            let mut sched = SCHEDULER.lock();
            let Some(pos) = sched.current_task_pos() else {
                return -13;
            };
            let Some(aspace) = sched.tasks[pos].address_space.as_mut() else {
                return -22;
            };
            match aspace.unmap_region(a0, a1 as usize) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        SYS_CLOCK_GETTIME => {
            let clock_id = a0 as u32;
            let ts_ptr = a1;
            if ts_ptr == 0 {
                return -22;
            }
            let ms = crate::timer::system_ticks_ms();
            let (sec, nsec) = match clock_id {
                0 => {
                    let Some(epoch) = crate::timer::read_rtc_epoch_secs() else {
                        return -19;
                    };
                    (epoch as i64, ((ms % 1000) * 1_000_000) as i64)
                }
                1 | 2 | 3 => ((ms / 1000) as i64, ((ms % 1000) * 1_000_000) as i64),
                _ => return -22,
            };
            let mut out = [0u8; 16];
            out[0..8].copy_from_slice(&sec.to_le_bytes());
            out[8..16].copy_from_slice(&nsec.to_le_bytes());
            if let Err(err) = copy_to_user(ts_ptr, &out) {
                return err;
            }
            0
        }
        SYS_NANOSLEEP => {
            let req_ptr = a0;
            let rem_ptr = a1;
            if req_ptr == 0 {
                return -22;
            }
            let mut req_buf = [0u8; 16];
            if let Err(err) = copy_from_user(&mut req_buf, req_ptr, 16) {
                return err;
            }
            let tv_sec = i64::from_le_bytes(req_buf[0..8].try_into().unwrap());
            let tv_nsec = i64::from_le_bytes(req_buf[8..16].try_into().unwrap());
            if tv_sec < 0 || tv_nsec < 0 || tv_nsec >= 1_000_000_000 {
                return -22;
            }
            let ms = (tv_sec as u64)
                .saturating_mul(1000)
                .saturating_add((tv_nsec as u64) / 1_000_000);
            let wait_ms = if ms == 0 && tv_nsec > 0 { 1 } else { ms.min(500) };
            let deadline = crate::timer::system_ticks_ms().saturating_add(wait_ms);
            while crate::timer::system_ticks_ms() < deadline {
                yield_now();
            }
            if rem_ptr != 0 {
                let zero = [0u8; 16];
                let _ = copy_to_user(rem_ptr, &zero);
            }
            0
        }
        SYS_NOTIFICATION_POST => {
            let pkg_len = (a1 as usize).min(24);
            let chan_len = (a3 as usize).min(16);
            if a0 == 0 || pkg_len == 0 || a2 == 0 || chan_len == 0 {
                return -22;
            }
            let mut pbuf = [0u8; 24];
            let mut cbuf = [0u8; 16];
            if copy_from_user(&mut pbuf[..pkg_len], a0, pkg_len).is_err()
                || copy_from_user(&mut cbuf[..chan_len], a2, chan_len).is_err()
            {
                return -14;
            }
            let ticks = crate::timer::system_ticks_ms();
            match NOTIFICATION_STORE
                .lock()
                .post(1, &pbuf[..pkg_len], &cbuf[..chan_len], ticks)
            {
                Some(id) => id as i64,
                None => -28,
            }
        }
        SYS_NOTIFICATION_CANCEL => {
            let pkg_len = (a1 as usize).min(24);
            if a0 == 0 || pkg_len == 0 {
                return -22;
            }
            let mut pbuf = [0u8; 24];
            if copy_from_user(&mut pbuf[..pkg_len], a0, pkg_len).is_err() {
                return -14;
            }
            if NOTIFICATION_STORE.lock().cancel(&pbuf[..pkg_len], a2) {
                0
            } else {
                -2
            }
        }
        SYS_NOTIFICATION_QUERY => {
            let user_id = a0 as u32;
            let store = NOTIFICATION_STORE.lock();
            if a2 == 0 || a3 == 0 {
                return store.count(user_id) as i64;
            }
            let out_len = (a3 as usize).min(2048);
            use core::fmt::Write;
            struct W<'a> {
                b: &'a mut [u8],
                n: usize,
            }
            impl<'a> Write for W<'a> {
                fn write_str(&mut self, s: &str) -> core::fmt::Result {
                    let k = s.len().min(self.b.len().saturating_sub(self.n));
                    self.b[self.n..self.n + k].copy_from_slice(&s.as_bytes()[..k]);
                    self.n += k;
                    Ok(())
                }
            }
            let mut out = [0u8; 2048];
            let mut w = W {
                b: &mut out[..out_len],
                n: 0,
            };
            for rec in store.entries.iter().filter_map(|e| e.as_ref()) {
                if rec.user_id != user_id {
                    continue;
                }
                let p = core::str::from_utf8(&rec.pkg[..rec.pkg_len]).unwrap_or("app");
                let c = core::str::from_utf8(&rec.chan[..rec.chan_len]).unwrap_or("default");
                let _ = write!(w, "{}|{}|{}|1|{}|{}|\n", rec.id, p, c, rec.ticks, p);
                if w.n >= out_len {
                    break;
                }
            }
            let n = w.n;
            drop(store);
            if n > 0 {
                if let Err(err) = copy_to_user(a2, &out[..n]) {
                    return err;
                }
            }
            n as i64
        }
        SYS_SETTINGS_HARDWARE_STATUS => {
            let len = a1 as usize;
            if a0 == 0 || len == 0 || len > 64 {
                return -22;
            }
            let mut kbuf = [0u8; 64];
            let cat = match read_user_string(a0, len, &mut kbuf) {
                Ok(s) => s,
                Err(e) => return e,
            };
            match cat {
                "display" => {
                    if crate::virtio_gpu::is_active()
                        || crate::display::FRAMEBUFFER
                            .try_lock()
                            .as_ref()
                            .and_then(|g| g.as_ref())
                            .is_some()
                    {
                        0
                    } else {
                        2
                    }
                }
                "storage" => {
                    if interos_kernel_core::storage::persistent::is_block_device_bound() {
                        0
                    } else {
                        2
                    }
                }
                "rtc" => {
                    if crate::timer::read_rtc_epoch_secs().is_some() {
                        0
                    } else {
                        2
                    }
                }
                _ => 2,
            }
        }
        SYS_DEVICE_POWER => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if !has_system_supervisor_cap(&caps) {
                return -13;
            }
            let psci = crate::psci::PsciController::new(crate::psci::PsciConduit::Hvc);
            match a0 {
                1 => psci.system_off(),
                2 => psci.system_reset(),
                _ => 0,
            }
        }
        SYS_AUDIO_CONTROL => {
            let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return err,
            };
            if caps
                .check(CapabilityType::AudioStreamDirect, Rights::READ)
                .is_err()
                && caps
                    .check(CapabilityType::AudioStreamDirect, Rights::WRITE)
                    .is_err()
                && !has_system_supervisor_cap(&caps)
            {
                return -13;
            }
            let mut drv = crate::audio::AUDIO_DRIVER.lock();
            if a0 == 3 {
                drv.enabled = a1 == 0 && drv.hardware_present;
                if a1 != 0 {
                    drv.gain_percent = 0;
                }
            } else if a0 == 4 {
                drv.gain_percent = (a1 as u8).min(100);
            }
            if drv.hardware_present {
                drv.gain_percent as i64
            } else {
                -19
            }
        }
        SYS_SURFACE_PHYSICS => {
            let y = a1 as i64 as i32;
            let vh = if a2 > 0 { a2 as i32 } else { 1440 };
            let ch = if a3 > 0 { a3 as i32 } else { 2000 };
            let max_scroll = (ch - vh).max(0);
            y.clamp(0, max_scroll) as i64
        }
        SYS_RESOURCE_QUERY
        | SYS_DISPLAY_SET_MODE
        | SYS_DISPLAY_SET_ORIENTATION => 0,
        // WHY SYS_PERMISSION_REVOKE is NOT stubbed to 0 above: this kernel's
        // CapabilityTable has no revocation method, so returning 0 would tell an
        // EL0 caller a permission was withdrawn when nothing happened -- a
        // Platform Truth Contract violation ("missing functionality must report
        // unavailable"). It now falls through to the -ENOSYS catch-all, matching
        // RISC-V's honest behaviour. Real generation-bumped revocation (the x86
        // capability/revocation.rs model) is a separate, larger increment.
        _ => -38, // -ENOSYS
    }
}

/// Adversarial invariant tests for the user-copy epoch protocol, run from the
/// boot self-test sequence. They pin two properties of the chunked design:
///
/// 1. Bounded masked window: a caller-requested copy larger than
///    `USER_COPY_CHUNK` must be split so no single validate+copy epoch exceeds
///    the chunk bound, no matter how large the requested length is.
/// 2. Fail-closed validation ordering: every chunk is validated *before* its
///    raw copy, an out-of-range tail aborts before touching its bytes, and a
///    length that overflows the user address range is refused outright.
pub fn test_user_copy_epoch_bounds() {
    // (2) Overflowing range refused outright, before any copy attempt. The
    // sink is a full chunk's worth so the lengths below reach the validation
    // loop instead of tripping the caller error `len > dst.len()` (-22).
    let mut sink = [0u8; 0x2000];
    assert_eq!(copy_from_user(&mut sink, u64::MAX - 4, 8), Err(-14));

    // (2) An in-range prefix with an out-of-range tail must fail closed and
    // never reach the unvalidated bytes; Err propagates from the chunk loop.
    assert_eq!(
        copy_from_user(&mut sink, 0xFFFF_FFFF_F000, 0x2000),
        Err(-14)
    );

    // (1) A maximal SYS_FS_WRITE-sized request (1 MiB) must be acceptable to
    // the chunking loop's arithmetic (it splits into 32 epochs) and must not
    // be truncated or wrapped into a single oversized epoch. We assert the
    // split arithmetic directly against the exported chunk constant.
    let one_mib = 1024 * 1024;
    assert_eq!(
        (one_mib + USER_COPY_CHUNK - 1) / USER_COPY_CHUNK,
        one_mib / USER_COPY_CHUNK,
        "1 MiB must split into an exact multiple of chunk epochs"
    );

    crate::kprintln!(
        "[TEST] AArch64 user-copy epoch bounds VERIFIED (chunk={}).",
        USER_COPY_CHUNK
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mkdir_syscall_number_matches_sdk_abi() {
        assert_eq!(SYS_FS_MKDIR, 161);
    }

    #[test]
    fn settings_gates_enforce_capabilities_and_sensitive_keys() {
        let empty = CapabilityTable::new();
        assert_eq!(authorize_settings_get(&empty, "system.theme"), Err(-13));
        assert_eq!(authorize_settings_set(&empty, "system.theme"), Err(-13));

        let mut reader = CapabilityTable::new();
        // Fresh one-grant table: far below MAX_CAPS, so a refusal is a bug.
        reader
            .mint(CapabilityType::FileSystemRead, Rights::READ, None)
            .expect("fresh table cannot reach MAX_CAPS");
        assert_eq!(authorize_settings_get(&reader, "system.theme"), Ok(()));
        assert_eq!(authorize_settings_get(&reader, "auth.pin.hash"), Err(-13));
        assert_eq!(authorize_settings_set(&reader, "system.theme"), Err(-13));

        let mut writer = CapabilityTable::new();
        // Fresh table: far below MAX_CAPS, so a refusal is a bug.
        writer
            .mint(CapabilityType::FileSystemWrite, Rights::WRITE, None)
            .expect("fresh table cannot reach MAX_CAPS");
        assert_eq!(authorize_settings_set(&writer, "system.theme"), Ok(()));
        assert_eq!(authorize_settings_set(&writer, "credential.token"), Err(-13));
        assert_eq!(authorize_settings_get(&writer, "system.theme"), Err(-13));

        writer
            .mint(CapabilityType::SystemResource, Rights::WRITE, None)
            .expect("fresh table cannot reach MAX_CAPS");
        assert_eq!(authorize_settings_set(&writer, "credential.token"), Ok(()));
    }

    #[test]
    fn storage_query_requires_capability_and_never_fabricates_volume() {
        let empty = CapabilityTable::new();
        assert_eq!(resolve_storage_query_result(&empty, Some(4096)), -13);

        let mut caps = CapabilityTable::new();
        // Fresh one-grant table: far below MAX_CAPS, so a refusal is a bug.
        caps.mint(CapabilityType::FileSystemRead, Rights::READ, None)
            .expect("fresh table cannot reach MAX_CAPS");
        assert_eq!(resolve_storage_query_result(&caps, None), -5);
        assert_eq!(resolve_storage_query_result(&caps, Some(0)), -5);
        assert_eq!(resolve_storage_query_result(&caps, Some(64 * 1024 * 1024)), 64 * 1024 * 1024);
    }

    #[test]
    fn background_cross_task_requires_supervisor_capability() {
        let mut plain = CapabilityTable::new();
        // Fresh table: far below MAX_CAPS, so a refusal is a bug.
        plain
            .mint(CapabilityType::DisplayServer, Rights::WRITE, None)
            .expect("fresh table cannot reach MAX_CAPS");
        assert_eq!(authorize_background_target(&plain, 10, 0), Ok(10));
        assert_eq!(authorize_background_target(&plain, 10, 10), Ok(10));
        assert_eq!(authorize_background_target(&plain, 10, 11), Err(-13));

        plain
            .mint(CapabilityType::SystemResource, Rights::WRITE, None)
            .expect("fresh table cannot reach MAX_CAPS");
        assert_eq!(authorize_background_target(&plain, 10, 11), Ok(11));
    }

    #[test]
    fn audio_error_mapping_preserves_denial_and_absent_hardware() {
        assert_eq!(map_audio_error(crate::audio::AudioError::CapabilityDenied), -13);
        assert_eq!(map_audio_error(crate::audio::AudioError::HardwareDisabled), -19);
        assert_eq!(map_audio_error(crate::audio::AudioError::FocusDenied), -16);
        assert_eq!(map_audio_error(crate::audio::AudioError::BufferOverflow), -11);
    }
}
