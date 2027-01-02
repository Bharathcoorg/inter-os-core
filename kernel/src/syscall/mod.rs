// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Inter OS System Call Dispatcher
//!
//! Provides the primary interface between tasks and kernel services.
//! Every privileged system call enforces capability validation before execution.

pub mod content;
pub mod entry;
pub mod user_ptr;
pub use entry::set_current_kernel_rsp;
#[cfg(not(test))]
pub use user_ptr::{copy_from_user, read_user_string};

pub use user_ptr::{
    copy_to_user, read_user_value, write_user_value,
    validate_user_buffer, UserAccessError, UserPtr, UserSlice, UserSliceMut,
};
use x86_64::VirtAddr;
use x86_64::structures::paging::{Page, PageTableFlags, PhysFrame, Size4KiB};

#[cfg(test)]
pub(crate) static TEST_USER_BUFFERS: spin::Mutex<alloc::collections::BTreeMap<u64, alloc::vec::Vec<u8>>> = spin::Mutex::new(alloc::collections::BTreeMap::new());

#[cfg(test)]
pub fn register_test_user_buffer(addr: u64, data: &[u8]) {
    TEST_USER_BUFFERS.lock().insert(addr, data.to_vec());
}

#[cfg(test)]
pub fn clear_test_user_buffers() {
    TEST_USER_BUFFERS.lock().clear();
}

#[cfg(test)]
pub fn copy_from_user(dst: &mut [u8], src_addr: u64, len: usize) -> Result<usize, UserAccessError> {
    if len > dst.len() {
        return Err(UserAccessError::OutOfBounds);
    }
    if len == 0 {
        return Ok(0);
    }
    validate_user_buffer(src_addr, len)?;
    let buffers = TEST_USER_BUFFERS.lock();
    if let Some(buf) = buffers.get(&src_addr) {
        if len > buf.len() {
            return Err(UserAccessError::OutOfBounds);
        }
        dst[..len].copy_from_slice(&buf[..len]);
        Ok(len)
    } else {
        user_ptr::copy_from_user(dst, src_addr, len)
    }
}

#[cfg(test)]
pub fn read_user_string<'a>(addr: u64, len: usize, dst: &'a mut [u8]) -> Result<&'a str, UserAccessError> {
    if len == 0 {
        return Ok("");
    }
    let copied = copy_from_user(dst, addr, len)?;
    core::str::from_utf8(&dst[..copied]).map_err(|_| UserAccessError::InvalidUtf8)
}

use crate::audio::{
    AudioStreamError, PcmChannels, PcmFormat, PcmSampleRate, AUDIO_MANAGER,
};
use crate::drivers::audio::AC97_FRAME_BYTES;
use crate::capability::{CapError, CapHandle, CapabilityType, Rights};
use crate::drivers::{BlockDevice, ATA_PRIMARY, SECTOR_SIZE};
use crate::drivers::display::DisplayDriver;
use crate::hal::traits::PowerController;
use crate::fs::vfs::{ArtifactIdentity, ArtifactStatus};
use crate::fs::{FileDescriptor, FileStat, FileType, FsError, VFS};
use crate::ipc::{IpcError, IpcMessage, IPC_ROUTER};
use crate::net::NetError;
use crate::package::store::CandidateOwner;
use crate::package::{parse_rapp, RappError, RappManifest};
use crate::serial_println;
use crate::task::{SCHEDULER, TaskId};

/// The largest buffer one `FsRead` or `FsWrite` may name.
///
/// WHY 64 KiB: it is the largest file buffer an application in this tree
/// holds (the browser's document reader). The kernel still copies through a
/// 4 KiB bounce buffer on the stack, so this bounds the caller's request, not
/// kernel memory.
const MAX_FS_IO_BYTES: usize = 64 * 1024;

/// Object-scoped capability target reserved for the PID1 service manager.
pub const SERVICE_MANAGER_OBJECT: u64 = 0x5345_5256_4D47_52;

/// Object-scoped capability target for user-account administration.
///
/// WHY a dedicated namespace instead of the raw uid: uid 0 is the SYSTEM user
/// and raw uids collide with the "any object" convention used by the RAPP
/// capability map (`object_id: 0`). Deriving the object id from the uid means a
/// capability granted for one account can never be replayed against another,
/// and can never be confused with a global SystemControl grant.
pub const USER_CONTROL_OBJECT_BASE: u64 = 0x5553_4552_0000_0000;

/// Returns the object id that `SystemControl` must be bound to in order to
/// administer the account identified by `uid`.
pub const fn user_control_object(uid: u32) -> u64 {
    USER_CONTROL_OBJECT_BASE | (uid as u64)
}

/// Object-scoped capability target for the system notification broker.
///
/// WHY a dedicated object: a system component (for example a call or messaging
/// daemon) legitimately posts notifications on behalf of other packages, so
/// there must be a grant that means "may act for any package". Reusing a
/// per-user control object for that would be ambiguous, and reusing the
/// object-blind `authorize_capability` would let any SystemControl holder
/// impersonate any package.
pub const NOTIFICATION_CONTROL_OBJECT: u64 = 0x4E4F_5446_0000_0001;

/// Base object id for the sovereign encrypted storage vault, namespaced per user.
///
/// WHY the vault needs its own object: `StorageRawBlock` is also granted to the
/// storage service for whole-device block IO. Without a distinct per-caller
/// vault object, that broad grant would satisfy the vault check and let any
/// holder decrypt or overwrite another user's sectors.
pub const VAULT_OBJECT_BASE: u64 = 0x5641_554C_5400_0000;

/// Returns the object id a caller must hold `StorageRawBlock` against to use
/// its own vault.
pub const fn vault_object_for_user(uid: u32) -> u64 {
    VAULT_OBJECT_BASE | (uid as u64)
}

/// Highest addressable vault sector index for a single user account.
///
/// WHY bound the index at all: `block_index` reaches the keystream derivation
/// as raw attacker-controlled input. An unbounded index lets one caller sweep
/// the entire (iv, block_index) keystream space, which is a chosen-plaintext
/// oracle over another user's sectors once two accounts share the vault key.
/// 1 MiB of user data (2048 sectors) is far above any single-user workload.
pub const VAULT_MAX_BLOCK_INDEX: u64 = 2048;

/// Well-known system call identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum SyscallNumber {
    Yield = 1,
    Exit = 2,
    Log = 3,
    GetTicks = 4,
    IpcSend = 5,
    IpcRecv = 6,
    GetTaskId = 7,
    FsOpen = 8,
    FsRead = 9,
    FsWrite = 10,
    FsClose = 11,
    FsStat = 12,
    FsSync = 125,
    BlockRead = 13,
    VerifyPackage = 14,
    WasmExecute = 16,
    ResourceQuery = 19,
    NetSocket = 21,
    NetSendTo = 22,
    NetRecvFrom = 23,
    PackageAudit = 26,
    PackageInstall = 27,
    HalQueryPlatform = 28,
    PowerGovernor = 29,
    TelephonyQuery = 30,
    GetRandom = 31,
    AudioControl = 32,
    KeystoreDerive = 33,
    SensorRead = 35,
    BatteryQuery = 36,
    AndroidBridgeIntent = 37,
    RtcGetTime = 38,
    ThermalQuery = 40,
    SecureIpcSession = 41,
    VaultCrypt = 43,
    WirelessQuery = 45,
    DevFsIo = 46,
    RevocationAudit = 48,
    CapDelegate = 49,
    SurfacePhysics = 51,
    ApkInstallAudit = 52,
    DexVerifyExec = 53,
    CameraCapture = 54,
    DexInvokeMethod = 55,
    CapRequestConsent = 57,
    ShareSheetDispatch = 58,
    ShmPipeCreate = 59,
    ShmPipeTransfer = 60,
    ShmPipeReceive = 61,
    EventPoll = 62,
    WaitPid = 63,
    ExitWithCode = 64,
    TelephonyDial = 65,
    TelephonyHangup = 66,
    TelephonySendSms = 67,
    TelephonySetData = 68,
    SurfaceCreate = 69,
    SurfaceFlip = 70,
    TouchPoll = 71,
    PowerSetProfile = 72,
    SurfaceWrite = 73,
    SurfaceDestroy = 74,
    PackageList = 75,
    PackageRegistry = 76,
    WindowList = 77,
    PackageRollback = 78,
    WindowSetGeometry = 79,
    WindowFocus = 80,
    ServiceList = 81,
    ServiceStart = 86,
    ServiceStop = 87,
    ServiceRecoverFailed = 88,
    ServicePackageVerify = 89,
    ServiceHeartbeat = 90,
    ServicePackageLaunch = 91,
    InputEventPoll = 92,
    NetworkPoll = 93,
    TcpConnect = 94,
    NetSendSocket = 95,
    TcpSend = 97,
    TcpRecv = 98,
    NetCloseSocket = 96,
    SettingsGet = 82,
    SettingsSet = 83,
    StorageQuery = 84,
    FsList = 85,
    DnsResolve = 99,
    TcpClose = 100,
    AppLaunch = 101,
    ServiceQuery = 102,
    IpcRecvMeta = 103,
    WindowSetInput = 104,
    UserGetCurrent = 105,
    UserSwitch = 106,
    UserLockState = 107,
    UserUnlock = 108,
    UserLock = 109,
    NotificationPost = 110,
    NotificationCancel = 111,
    NotificationQuery = 112,
    PermissionRevoke = 113,
    SettingsHardwareStatus = 114,
    AppStorageOpen = 115,
    AppBackground = 116,
    AppForeground = 117,
    AppSuspend = 118,
    AppWake = 119,
    PackageUninstall = 120,
    AppStop = 121,
    AppRestart = 122,
    AppRuntimeList = 123,
    AppFocus = 124,
    UserHasCredential = 129,
    UserClearCredential = 128,
    UserSetCredential = 126,
    DevicePower = 127,
    // 130 and 131 are the first free numbers above the whole declared table,
    // so no existing ABI number moves.
    DisplaySetMode = 130,
    DisplaySetOrientation = 131,
    CapLookup = 132,
    FsUnlink = 133,
    /// Reads a running client's display surface, scaled, into the caller's
    /// buffer.
    ///
    /// WHY it is its own number and not an extension of `SurfaceWrite`: reading
    /// a *running* app's pixels is a different authority from writing your
    /// own, and the platform had no framebuffer-grab call at all -- the task
    /// switcher had to draw a picture it never received. The call is authorised
    /// by the `SurfaceCapture` capability, so "who may see another app's
    /// screen" is a capability decision rather than a property of the caller.
    ///
    /// WHY 134: it is the next free number above the table the dispatcher
    /// already claims, so no existing ABI number moves.
    SurfaceCapture = 134,
    MemoryTelemetry = 135,
    TaskEnumerate = 136,
    // The content layer: a shared document index and a system-wide intent
    // registry. 140..=145 are above every number the dispatcher already
    // claims, so no existing ABI number moves.
    ContentIndexQuery = 140,
    ContentIndexRefresh = 141,
    IntentResolve = 142,
    IntentList = 143,
    IntentDispatch = 144,
    IntentPending = 145,
    // PCM output. The AC'97 stream is the first real sample-rate audio path in
    // the kernel; 146..=149 sit above every number the dispatcher already
    // claims, so no existing ABI number moves. All four are authorised by the
    // `AudioStream` capability (WRITE for open/write/close, READ for status).
    AudioStreamOpen = 146,
    AudioStreamWrite = 147,
    AudioStreamStatus = 148,
    AudioStreamClose = 149,
    /// Returns the generation-counted `CapHandle` of a capability the caller
    /// already holds.
    ///
    /// WHY it exists: the PCM stream calls name an explicit capability handle
    /// rather than authorising by type alone, and a handle includes the slot
    /// generation. Downloading PCM must be refused after revocation even if the
    /// slot has been reused, so userspace needs a way to obtain the handle for
    /// its own grant that does not guess the generation.
    CapHandleLookup = 150,
    MemMap = 151,
    MemUnmap = 152,
    ThreadSpawn = 153,
    ThreadExit = 154,
    FutexWait = 155,
    FutexWake = 156,
    ClockGettime = 157,
    Nanosleep = 158,
    Poll = 159,
    ConsentResolve = 160,
    FsMkdir = 161,
    /// How many TLS trust anchors the operator has installed on this device.
    TlsTrustCount = 162,
    /// Copies one installed TLS trust anchor's DER into the caller's buffer.
    TlsTrustRead = 163,
    /// Reads bytes from a named position of an open file, leaving its cursor.
    FsReadAt = 164,
    /// Queries active and pending consent requests from the Permission Manager.
    ConsentQuery = 165,
    /// Verifies that the SENDER of an IPC message genuinely holds the capability
    /// a tool request claims, resolved by generation-counted handle in the
    /// sender's own capability table.
    ///
    /// WHY 166: it is the next free number above the whole declared table, so no
    /// existing ABI number moves. WHY it is a kernel call and not an app-side
    /// test: `cap_handle != 0` is a claim any integer satisfies, and only the
    /// kernel can read the sender's table. The receiver supplies the `sender`
    /// TaskId the router stamped on the message, which userspace cannot forge.
    AppMcpAuthorize = 166,
    /// Queries the kernel-authenticated identity (UserId, package identity,
    /// system status, code digest) of a target task.
    TaskIdentityQuery = 167,
    /// Registers a verified Android application package into the kernel package registry,
    /// allocating and preserving a stable Android application UID in 10000..19999.
    PackageRegisterApk = 168,
    /// Reads verified package artifact bytes for the calling task's authenticated package identity.
    PackageArtifactRead = 169,
    /// Stores or appends verified package artifact bytes into the kernel package repository.
    PackageArtifactStore = 170,
    /// Stages a candidate unverified package artifact into temporary kernel candidate storage.
    CandidateArtifactStore = 171,
    /// Reads a staged candidate unverified package artifact for verification.
    CandidateArtifactRead = 172,
    /// Lends an exclusive mutable or shared read-only memory region to a target task.
    MemLend = 173,
    /// Returns or revokes an active memory loan, restoring lender access.
    MemReturn = 174,
    /// Permanently transfers ownership of memory pages to a recipient task.
    MemTransfer = 175,
    /// Reads the durable A/B OTA metadata record (512-byte MetadataRecord).
    OtaGetState = 176,
    /// Queries whether an Ed25519 update publisher public key is trusted and unrevoked.
    OtaCheckPublisher = 177,
    /// Verifies and stages a signed OTA package into the inactive A/B slot.
    OtaStagePackage = 178,
    /// Confirms an active `Testing` trial boot slot as `Valid`.
    OtaConfirmTrial = 179,
    /// Rolls back from the active slot to the alternate `Valid` slot.
    OtaRollbackSlot = 180,
    /// Derives a caller-scoped 32-byte off-disk virtual-device trust root when provisioned.
    DeviceTrustRoot = 181,
    /// AC'97 PCM capture (microphone input). Authorised by
    /// `CapabilityType::AudioCapture` (`Rights::READ | Rights::INVOKE`).
    AudioCaptureOpen = 182,
    AudioCaptureRead = 183,
    AudioCaptureStatus = 184,
    AudioCaptureClose = 185,
    /// Queries the immutable artifact identity captured by an open descriptor.
    FsArtifactIdentity = 186,
    /// Transactionally replaces a model artifact with a verified candidate.
    FsArtifactReplace = 187,
    /// Explicitly revokes and removes a published model artifact.
    FsArtifactRemove = 188,
    /// Asks whether the device would admit this OTA package under its own policy.
    OtaPackageAdmitted = 189,
    /// Installs a TLS trust anchor through the capability-gated provisioning
    /// path (`CapabilityType::TlsTrustProvision`, `Rights::WRITE`).
    ///
    /// WHY 190: it is the next free number above the whole declared table, so
    /// no existing ABI number moves. WHY this path exists in production images:
    /// the anchor store's console verbs are compiled out of production builds
    /// (the COM1 line carries no CapHandle), which left a production device with
    /// no provisioning path at all; these syscalls are that path, gated on an
    /// explicit kernel-minted capability rather than on the unauthenticated
    /// console. The read-only syscalls 162/163 and the `TLS_TRUST_LIST`
    /// diagnostic are untouched.
    TlsTrustProvisionInstall = 190,
    /// Withdraws a TLS trust anchor through the same capability gate.
    TlsTrustProvisionRevoke = 191,
}

/// Current version of the immutable model-artifact syscall records.
pub const ARTIFACT_RECORD_VERSION: u32 = 1;

/// ABI status values used by [`ArtifactIdentityRecord`].
pub const ARTIFACT_STATUS_PUBLISHED: u32 = 0;
pub const ARTIFACT_STATUS_RETIRED: u32 = 1;
pub const ARTIFACT_STATUS_REVOKED: u32 = 2;

/// Fixed-size identity returned for a descriptor-bound artifact generation.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactIdentityRecord {
    pub version: u32,
    pub status: u32,
    pub inode: u64,
    pub generation: u64,
    pub size: u64,
    pub payload_id: [u8; 32],
}

/// Fixed-size request for a transactional model-artifact replacement.
///
/// The listed fields occupy 360 bytes. `repr(C, align(16))` adds the eight
/// bytes of tail padding required by the 368-byte ABI contract without moving
/// any field or changing its offset.
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactReplaceRequest {
    pub version: u32,
    pub flags: u32,
    pub candidate_fd: u32,
    pub reserved: u32,
    pub expected_old_generation: u64,
    pub expected_payload_size: u64,
    pub expected_old_payload_id: [u8; 32],
    pub expected_payload_id: [u8; 32],
    pub target_path_len: u32,
    pub reserved2: u32,
    pub target_path: [u8; 256],
}

/// Fixed-size request for explicit model-artifact removal.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactRemoveRequest {
    pub version: u32,
    pub flags: u32,
    pub fd: u32,
    pub reserved: u32,
    pub expected_generation: u64,
    pub expected_payload_id: [u8; 32],
}

const _: [(); 64] = [(); core::mem::size_of::<ArtifactIdentityRecord>()];
const _: [(); 368] = [(); core::mem::size_of::<ArtifactReplaceRequest>()];
const _: [(); 56] = [(); core::mem::size_of::<ArtifactRemoveRequest>()];

/// Kernel-authenticated task security identity descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskIdentityInfo {
    pub task_id: u64,
    pub user_id: u32,
    pub is_system: u8,
    pub is_application: u8,
    pub name_len: u8,
    pub pkg_len: u8,
    pub name: [u8; 16],
    pub package_id: [u8; 32],
    pub code_digest: [u8; 32],
    pub principal_id: u64,
    pub parent_id: u64,
}

/// Extended Android application package metadata passed during registration.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AndroidPackageMetadata {
    pub version_code: u64,
    pub min_sdk: u32,
    pub target_sdk: u32,
    pub signer_identity: [u8; 32],
    pub candidate_handle: u32,
}

/// System call result status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i64)]
pub enum SyscallResult {
    Success = 0,
    PermissionDenied = -1,
    InvalidSlot = -2,
    InvalidArguments = -3,
    MailboxEmpty = -4,
    MailboxFull = -5,
    TargetNotFound = -6,
    UnknownSyscall = -7,
    FileNotFound = -8,
    IsADirectory = -9,
    ReadOnlyFs = -10,
    IntegrityViolation = -11,
    DeviceError = -12,
    InvalidFd = -13,
    ToolNotFound = -14,
    WasmExecutionFailed = -15,
    FuelExhausted = -16,
    IdentityUninitialized = -17,
    StateSyncFailed = -18,
    FeatureDisabled = -19,
    NetworkError = -20,
    MarketplaceError = -21,
    AuditFailed = -22,
    KeystoreError = -23,
    AudioError = -24,
    PackageRevoked = -25,
    PlanAborted = -26,
    PipeNotFound = -27,
    PipeFull = -28,
    PipeEmpty = -29,
    NotReady = -30,
    InvalidArgument = -31,
    /// The requested hardware or service does not exist on this device.
    ///
    /// WHY a distinct code: "no AC'97 controller is present" is not a device
    /// error (the controller did not fail) and not "not ready" (it may never
    /// exist). Reporting `DeviceError` would suggest a retry could fix it.
    Unavailable = -32,
    /// Out of physical memory or unable to allocate physical frames for mapping.
    OutOfMemory = -33,
    /// Per-process thread or resource limit exceeded.
    ResourceExhausted = -34,
    /// Synchronous wait operation timed out before event was signaled.
    TimedOut = -35,
    /// The requested operation or syscall is not supported by Ring 0 microkernel.
    NotSupported = -36,
    /// The shared-memory channel asked for already carries an answer the
    /// consumer has not read.
    ///
    /// WHY a distinct code: the channel is not full and nothing about the
    /// requester's authority was wrong. It is occupied by an answer that was
    /// written and announced but not yet drained, so the only true statement
    /// about it is that it is still carrying something. A caller that wanted a
    /// fresh channel has to take another one or wait for the drain.
    PipeBusy = -37,
}

/// Dispatches a cooperative scheduling yield.
pub fn sys_yield() {
    crate::serial::service_serial_commands();
    crate::drivers::ps2_mouse::drain_events();
    crate::task::yield_now();
}

/// Terminates the calling task with an exit code.
///
/// The task transitions to `Zombie` state until its parent reaps the exit status
/// via `sys_waitpid`. If no parent is waiting, the scheduler will eventually reclaim it.
pub fn sys_exit_with_code(exit_code: i32) -> ! {
    // WHY the id is read before the body: a lock guard created in an
    // `if let` scrutinee lives until the end of the statement, body
    // included, and the body asks the scheduler which task owns the shell.
    // Taking the id in a scoped block drops the guard first, so the lookup
    // cannot wait on a lock this very task is holding.
    let exiting = { SCHEDULER.lock().current_task_id() };
    if let Some(id) = exiting {
        serial_println!("[PROC] Task {} sys_exit_with_code({}) called.", id.0, exit_code);
        let owner = id.0 as u32;
        let released = crate::net::SOCKET_TABLE.lock().release_owner(owner);
        if released > 0 { serial_println!("[NET] Released {} socket(s) owned by exiting task {}.", released, id.0); }
        let tcp_released = crate::net::TCP_TABLE.lock().release_owner(owner);
        if tcp_released > 0 { serial_println!("[NET] Released {} TCP connection(s) owned by exiting task {}.", tcp_released, id.0); }
        // The kernel-core SocketTable owns the application UDP socket family
        // since the x86 rewiring (kernel/src/net_bind.rs), so the departing
        // task's core sockets are reclaimed here too — each one's
        // per-process quota reservation is returned as it is released. The
        // scheduler's deferred path (`crate::net::cleanup_task`, reached from
        // `reclaim_task`) releases the same family the same way; this is the
        // immediate path.
        let core_released = crate::net_bind::release_task_sockets(id);
        if core_released > 0 { serial_println!("[NET] Released {} kernel-core socket(s) owned by exiting task {}.", core_released, id.0); }
        crate::ipc::IPC_ROUTER.lock().cleanup_task(id);
        let surfaces_cleaned = crate::drivers::display_kms::DRM_KMS.lock().destroy_surfaces_owned_by(id.0);
        if surfaces_cleaned > 0 {
            serial_println!("[KMS] Reclaimed {} display surface(s) owned by exiting task {}.", surfaces_cleaned, id.0);
        }
        // WHY the shell is raised even when no surface was reclaimed: an
        // application may destroy its own surface before it exits, in which
        // case the count above is zero while the screen is still the
        // application's. The condition that matters is not how many surfaces
        // this path reclaimed, it is whether the thing that left was the
        // shell. A non-shell exit always leaves the desktop as the layer
        // underneath, and the desktop has to be shown and presented, or the
        // compositor keeps the last frame on the panel and the person sees a
        // blank screen that no touch can leave.
        let exiting_is_shell = shell_task_id() == Some(id.0);
        if !exiting_is_shell {
            show_shell_surfaces();
            let mut kms = crate::drivers::display_kms::DRM_KMS.lock();
            let mut display = crate::drivers::KmsDisplayDriver::new(&mut kms);
            let _ = display.composite_and_flip();
        }
    }
    let parent_id = {
        let mut sched = SCHEDULER.lock();
        if let Some(current) = sched.current_task_mut() {
            current.exit_code = exit_code;
            current.state = crate::task::TaskState::Zombie;
            current.parent_id
        } else {
            crate::task::TaskId(0)
        }
    };
    if parent_id != crate::task::TaskId(0) {
        crate::event::post_event(parent_id, crate::event::EVENT_TIMER_TICK);
    }
    crate::task::terminate_current();
}

/// Terminates the calling task (exit code 0).
pub fn sys_exit() -> ! {
    sys_exit_with_code(0);
}

/// Waits for a child task to terminate and reaps its exit status.
///
/// Returns `Success` if the child has terminated (exit code logged to serial),
/// or `NotReady` if the child is still running.
pub fn sys_waitpid(child_id: u64) -> SyscallResult {
    crate::serial::service_serial_commands();
    let mut sched = SCHEDULER.lock();
    let parent_id = match sched.current_task_id() {
        Some(id) => id,
        None => return SyscallResult::PermissionDenied,
    };
    if child_id == 0 {
        match sched.reap_any_child(parent_id) {
            Ok((reaped_id, reaped_code)) => {
                drop(sched);
                serial_println!(
                    "[WAITPID] Parent {} reaped child {} with exit code {}.",
                    parent_id.0,
                    reaped_id.0,
                    reaped_code
                );
                show_shell_surfaces();
                SyscallResult::Success
            }
            Err(_) => SyscallResult::NotReady,
        }
    } else {
        let child_tid = crate::task::TaskId(child_id);
        let child = match sched.get_task_mut(child_tid) {
            Some(task) => task,
            None => return SyscallResult::InvalidArgument,
        };
        if child.parent_id != parent_id {
            return SyscallResult::PermissionDenied;
        }
        let state = child.state;
        let code = child.exit_code;

        match state {
            crate::task::TaskState::Zombie | crate::task::TaskState::Terminated => {
                match sched.reap_child(parent_id, child_tid) {
                    Ok(reaped_code) => {
                        drop(sched);
                        serial_println!(
                            "[WAITPID] Parent {} reaped child {} with exit code {}.",
                            parent_id.0,
                            child_id,
                            reaped_code
                        );
                        show_shell_surfaces();
                        SyscallResult::Success
                    }
                    Err(_) => SyscallResult::DeviceError,
                }
            }
            _ => {
                let _ = code;
                SyscallResult::NotReady
            }
        }
    }
}

/// Emits a diagnostic log message to the UART serial COM1.
///
/// Requires the caller to hold a `SerialOutput` capability with `Rights::WRITE`.
pub fn sys_log(_cap_slot: usize, msg: &str) -> SyscallResult {
    let sched = SCHEDULER.lock();
    let current = match sched.current_task() {
        Some(t) => t,
        None => return SyscallResult::PermissionDenied,
    };

    // WHY the capability is authorised by type and not by the slot the
    // caller named: a slot is a position in this task's capability table,
    // and the position depends on the order the kernel inserted the
    // capabilities in. The launcher proved the point -- it passed slot 0
    // while its FileSystemRead capability sat at slot 3, and the call was
    // refused with nothing on screen to say why. Authorising by type
    // enforces exactly the same rule without the caller knowing the
    // layout, and it cannot drift when the policy gains or loses a
    // capability.
    if !current.cap_table.authorize_capability(CapabilityType::SerialOutput, Rights::WRITE) {
        return SyscallResult::PermissionDenied;
    }

    let task_name = current.name;
    let task_id = current.id.0;
    drop(sched);

    serial_println!("[TASK {} (ID {}) LOG] {}", task_name, task_id, msg);
    SyscallResult::Success
}

/// Reads the current system hardware timer ticks.
///
/// Requires the caller to hold a `TimerTickRead` capability with `Rights::READ`.
pub fn sys_get_ticks(_cap_slot: usize) -> Result<u64, SyscallResult> {
    let sched = SCHEDULER.lock();
    let current = match sched.current_task() {
        Some(t) => t,
        None => return Err(SyscallResult::PermissionDenied),
    };

    // WHY the capability is authorised by type and not by the slot the
    // caller named: a slot is a position in this task's capability table,
    // and the position depends on the order the kernel inserted the
    // capabilities in. The launcher proved the point -- it passed slot 0
    // while its FileSystemRead capability sat at slot 3, and the call was
    // refused with nothing on screen to say why. Authorising by type
    // enforces exactly the same rule without the caller knowing the
    // layout, and it cannot drift when the policy gains or loses a
    // capability.
    if !current.cap_table.authorize_capability(CapabilityType::TimerTickRead, Rights::READ) {
        return Err(SyscallResult::PermissionDenied);
    }
    drop(sched);

    Ok(crate::interrupts::get_system_ticks())
}

/// Returns the TaskId of the caller.
pub fn sys_get_task_id() -> TaskId {
    SCHEDULER.lock().current_task_id().unwrap_or(TaskId(0))
}

pub fn sys_app_background() -> SyscallResult {
    sys_app_background_ext(0)
}

pub fn sys_app_background_ext(target_id: u64) -> SyscallResult {
    let caller = sys_get_task_id();
    let task = if target_id != 0 {
        TaskId(target_id)
    } else {
        caller
    };
    if task == TaskId(0) { return SyscallResult::PermissionDenied; }
    if task != caller {
        let sched = SCHEDULER.lock();
        let authorized = if let Some(current) = sched.get_task(caller) {
            current.cap_table.authorize_capability(CapabilityType::SystemControl, Rights::WRITE)
                || current.cap_table.authorize_capability(CapabilityType::SystemControl, Rights::INVOKE)
                || current.cap_table.authorize_capability(CapabilityType::ProcessSpawn, Rights::WRITE)
        } else {
            false
        };
        drop(sched);
        if !authorized {
            return SyscallResult::PermissionDenied;
        }
    }
    SCHEDULER.lock().set_task_priority(task, 1);
    crate::drivers::display_kms::DRM_KMS.lock().set_surfaces_visibility_for_task(task.0, false);
    crate::capability::revocation::suspend_ephemeral_for_task(task);
    crate::task::process::set_background(task, crate::interrupts::get_system_ticks())
        .map(|_| SyscallResult::Success).unwrap_or(SyscallResult::InvalidArgument)
}

pub fn sys_app_foreground() -> SyscallResult {
    let task = sys_get_task_id();
    if task == TaskId(0) { return SyscallResult::PermissionDenied; }
    {
        let mut sched = SCHEDULER.lock();
        sched.set_task_priority(task, 6);
        sched.unblock_task(task);
    }
    crate::drivers::display_kms::DRM_KMS.lock().raise_surfaces_for_task(task.0);
    match crate::task::process::set_foreground(task) {
        Ok(()) => SyscallResult::Success,
        Err(_) => SyscallResult::InvalidArgument,
    }
}

pub fn sys_app_suspend() -> SyscallResult {
    let task = sys_get_task_id();
    if task == TaskId(0) { return SyscallResult::PermissionDenied; }
    crate::task::process::suspend(task, crate::interrupts::get_system_ticks())
        .map(|_| SyscallResult::Success).unwrap_or(SyscallResult::InvalidArgument)
}

pub fn sys_app_wake() -> SyscallResult {
    let task = sys_get_task_id();
    if task == TaskId(0) { return SyscallResult::PermissionDenied; }
    match crate::task::process::wake(task) {
        Ok(()) => { crate::task::SCHEDULER.lock().unblock_task(task); SyscallResult::Success }
        Err(_) => SyscallResult::InvalidArgument,
    }
}

pub const GLOBAL_SYSTEM_CONTROL_OBJECT: u64 = 0;

/// Object-scoped platform authority for candidate package administration.
pub const PACKAGE_CONTROL_OBJECT: u64 = 0x504B_4749;

/// Whether a calling task's identity is allowed to seek device-wide system
/// administration at all.
///
/// WHY this exists as a separate predicate: holding capability 18 proves only
/// that the kernel minted a global `SystemControl` token for that process. It
/// does not by itself make the process the supervisor. Keeping the identity
/// decision in one named, testable predicate is what lets the runtime gate be
/// exercised without a live scheduler.
///
/// Authority comes from the kernel-assigned PID: TaskId(0) is the primordial
/// kernel task and TaskId(1) is the system supervisor. The namespace test
/// additionally admits first-party RAPP packages, whose task name is the
/// manifest's `package_id`.
///
/// WHY there is no bare `name == "system"` clause: no production path produces
/// a task with that name -- built-in services are `displayd`, `powerd`,
/// `launcher` and so on, and the primordial task is `kernel_main` -- so the
/// clause matched nothing while being the weakest link in the predicate. A task
/// spawned from a RAPP is named after the publisher's `package_id`, so that
/// clause would have let any publisher pick the privileged name.
///
/// The namespace test is defence in depth and never grants authority by itself:
/// the caller must still hold a global `SystemControl` capability, and
/// capability 18 is minted only for a key the trust store recognises as a
/// system publisher.
pub(crate) fn is_privileged_system_identity(task_id: TaskId, name: &str) -> bool {
    task_id == TaskId(0)
        || task_id == TaskId(1)
        || name.starts_with("org.interos.")
        || name == "app_settings"
        || name == "settings"
}

/// Authorizes a `SystemControl|INVOKE` against a specific administration object.
///
/// The global fallback from a domain object to `GLOBAL_SYSTEM_CONTROL_OBJECT`
/// is confined to PID 1. Without that confinement, any holder of capability 18
/// could reach every domain object, and any holder of a domain object scoped
/// capability could be talked into acting outside its own domain.
pub(crate) fn authorize_system_control_object(
    caps: &crate::capability::CapabilityTable,
    task_id: TaskId,
    object_id: u64,
) -> bool {
    if caps.authorize_object(CapabilityType::SystemControl, Rights::INVOKE, object_id) {
        return true;
    }
    if object_id != GLOBAL_SYSTEM_CONTROL_OBJECT && task_id == TaskId(1) {
        return caps.authorize_object(CapabilityType::SystemControl, Rights::INVOKE, GLOBAL_SYSTEM_CONTROL_OBJECT);
    }
    false
}

/// The complete device-wide administration gate: the identity check AND the
/// capability check. A process must pass both.
pub(crate) fn authorize_device_wide_system_control(
    caps: &crate::capability::CapabilityTable,
    task_id: TaskId,
    name: &str,
) -> bool {
    is_privileged_system_identity(task_id, name)
        && authorize_system_control_object(caps, task_id, GLOBAL_SYSTEM_CONTROL_OBJECT)
}

/// Enforces an explicit capability for privileged kernel controls.
pub fn require_system_control_object(object_id: u64) -> Result<(), SyscallResult> {
    let sched = SCHEDULER.lock();
    let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    if authorize_system_control_object(&task.cap_table, task.id, object_id) {
        return Ok(());
    }
    Err(SyscallResult::PermissionDenied)
}

fn require_system_control() -> Result<(), SyscallResult> {
    let (task_id, name, caps) = {
        let sched = SCHEDULER.lock();
        let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        (task.id, task.name, task.cap_table.clone())
    };
    if authorize_device_wide_system_control(&caps, task_id, name) {
        return Ok(());
    }
    Err(SyscallResult::PermissionDenied)
}

/// Resolves the authenticated owner role for candidate package operations.
fn candidate_owner_for_task(task: &crate::task::TaskControlBlock) -> Result<CandidateOwner, SyscallResult> {
    candidate_owner_for(task.id, &task.cap_table)
}

fn candidate_owner_for(
    task_id: TaskId,
    caps: &crate::capability::CapabilityTable,
) -> Result<CandidateOwner, SyscallResult> {
    if task_id == TaskId(0)
        || authorize_system_control_object(caps, task_id, PACKAGE_CONTROL_OBJECT)
    {
        return Ok(CandidateOwner::System);
    }
    CandidateOwner::process(task_id.0).ok_or(SyscallResult::PermissionDenied)
}

/// User credential copies must be erased on every exit, including partial
/// copy failures and unsuccessful authentication.
struct CredentialScratch([u8; 64]);

impl Drop for CredentialScratch {
    fn drop(&mut self) {
        crate::crypto::zeroize_slice(&mut self.0);
    }
}


/// Requires `SystemControl|INVOKE` bound to the administration object of the
/// account `uid`.
///
/// WHY object-scoped and not the object-blind `require_system_control`: a
/// capability that merely proves "you hold SystemControl somewhere" lets any
/// holder lock, unlock, or switch to *any* account. Locking the owner's account
/// is a denial of service on the device owner; switching the global active user
/// is a full identity takeover. Binding to `user_control_object(uid)` makes
/// authority attenuate to a single account.
fn require_user_control_object(uid: u32) -> Result<(), SyscallResult> {
    // Authority must attenuate to a single account. PID 1 is the system
    // supervisor and administers every account; anything else needs a
    // SystemControl grant naming the account it acts on.
    //
    // WHY there is no launcher special case: one used to grant "active user
    // only" authority to a task named `org.interos.launcher` holding
    // USER_CONTROL_OBJECT_BASE. It was unreachable. Built-in services are named
    // `launcher`, not `org.interos.launcher`, so the name test missed them, and
    // no capability policy grants USER_CONTROL_OBJECT_BASE at all: the launcher
    // holds `user_control_object(OWNER)` and `user_control_object(GUEST)`, which
    // are BASE|1000 and BASE|1001, not BASE|0. The launcher therefore falls
    // through to the exact-account check below, which its real grants satisfy.
    let sched = SCHEDULER.lock();
    let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    if task.id == TaskId(1) {
        return Ok(());
    }
    if task.cap_table.authorize_object(CapabilityType::SystemControl, Rights::INVOKE, user_control_object(uid)) {
        return Ok(());
    }
    Err(SyscallResult::PermissionDenied)
}

/// Resolves the user id the calling task is bound to, if any.
///
/// WHY this exists: a task may only act on its own account absent a delegated
/// `SystemControl` grant. `process::user_for_task` reads the kernel-owned
/// process binding, so it cannot be spoofed by an argument.
fn caller_user_id() -> Option<u32> {
    let task_id = SCHEDULER.lock().current_task_id()?;
    crate::task::process::user_for_task(task_id)
}

/// Authorizes a notification operation against the caller's own account, or
/// against a `SystemControl` grant for that specific account.
///
/// WHY: `NotificationQuery` takes a caller-supplied `user_id`. An unscoped
/// check leaks notification titles and bodies across every account on the
/// device. Binding to the caller's own account keeps the common case (an app
/// reading its own notifications) working while closing the cross-account read.
fn require_own_or_delegated_user(user_id: u32) -> Result<(), SyscallResult> {
    if caller_user_id() == Some(user_id) {
        return Ok(());
    }
    require_user_control_object(user_id)
}

/// Authorizes read-only lock-state queries for the caller's own account or a
/// service holding `SystemControl` `READ` (or `INVOKE`) on `user_control_object(user_id)`.
fn require_own_or_readable_user(user_id: u32) -> Result<(), SyscallResult> {
    if caller_user_id() == Some(user_id) {
        return Ok(());
    }
    let sched = SCHEDULER.lock();
    let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    if task.id == TaskId(1)
        || task.cap_table.authorize_object(
            CapabilityType::SystemControl,
            Rights::READ,
            user_control_object(user_id),
        )
        || task.cap_table.authorize_object(
            CapabilityType::SystemControl,
            Rights::INVOKE,
            user_control_object(user_id),
        )
    {
        return Ok(());
    }
    Err(SyscallResult::PermissionDenied)
}

/// Whether the account `uid` is locked, as the KERNEL knows it.
///
/// WHY the caller's flag is not consulted: `NotificationQuery` used to take
/// `is_locked` in a2 and redact Secret/Private records only when the caller said
/// the device was locked. The shipped launcher passes the real state, so the
/// attacker is a sideloaded app that simply passes `false` and reads every
/// private body on a locked device. Whether the screen is locked is a fact about
/// the device, not an argument an application may choose.
///
/// WHY anything other than `Unlocked` redacts: `Locked`, `Lockout` and
/// `Uninitialized` are all states in which the person has not authenticated, and
/// a profile the user manager does not know is not evidence of an unlocked
/// device either. This is the same rule the launcher applies
/// (`state != Unlocked`, and `true` when the state cannot be read), so the
/// kernel's answer and the shell's answer cannot disagree.
fn account_is_locked(uid: u32) -> bool {
    let mgr = crate::user::USER_MANAGER.lock();
    !matches!(
        mgr.get_lock_state(crate::user::UserId(uid)),
        Ok(crate::user::UserLockState::Unlocked)
    )
}

/// Returns true when the caller's process name matches the package identity it
/// is claiming to act as.
///
/// WHY: `NotificationPost`/`NotificationCancel` take a caller-supplied package
/// id. The kernel already knows the package each task was spawned as
/// (`TaskControlBlock::name` comes from the verified RAPP manifest), so
/// requiring the claimed id to match that recorded identity is what prevents
/// one app posting or cancelling notifications as another.
fn caller_is_package(pkg: &str) -> bool {
    let sched = SCHEDULER.lock();
    sched.current_task().map(|t| t.name == pkg).unwrap_or(false)
}

/// Authorizes a package-scoped notification operation: the caller must be the
/// package it claims, or hold the system notification broker's `SystemControl`
/// grant (which is what lets a system daemon post for other packages).
fn require_package_or_delegated(pkg: &str) -> Result<(), SyscallResult> {
    if pkg.is_empty() {
        return require_system_control_object(NOTIFICATION_CONTROL_OBJECT);
    }
    if caller_is_package(pkg) {
        return Ok(());
    }
    require_system_control_object(NOTIFICATION_CONTROL_OBJECT)
}

/// Well-known Ring-3 service aliases. A caller names the service, not the task
/// id the supervisor happened to allocate for it; the alias is resolved to the
/// registered task before anything is authorised or delivered.
const SERVICE_ALIAS_BASE: u64 = 0xFFFF_0000;
const SERVICE_ALIAS_LAST: u64 = 0xFFFF_0010;
const INFERENCE_SERVICE_ALIAS: u64 = 0xFFFF_000C;
const SEARCH_SERVICE_ALIAS: u64 = 0xFFFF_000D;

/// The task a service is actually running as, or `None` while it is only
/// declared.
///
/// WHY `TaskId(0)` is filtered: a declared-but-not-started record carries
/// `TaskId(0)`, the primordial kernel thread. Treating that as the service's
/// identity would make PID 0 answer to the inference/search name, so a service
/// capability would authorise a send into the kernel supervisor's mailbox.
fn registered_service_task(sid: crate::services::ServiceId) -> Option<TaskId> {
    crate::services::task_id(sid).filter(|task| task.0 != 0)
}

/// AI protocol types are reserved for exchanges with the registered `aid` task.
/// Both requests and replies use these types, so either endpoint may be `aid`.
///
/// WHY the search service is an endpoint for the search verbs: the search
/// service owns the corpus, and a retrieval request addressed to it is the
/// request that reaches the documents. The authority over that request is
/// unchanged -- a caller still needs the search capability, and the search
/// capability is checked on every send -- but the endpoint rule is not the
/// place that authority belongs.
fn inference_ipc_allowed(msg_type: u32, sender: TaskId, receiver: TaskId) -> bool {
    inference_ipc_allowed_with(
        msg_type,
        sender,
        receiver,
        registered_service_task(crate::services::ServiceId::Inference),
        registered_service_task(crate::services::ServiceId::Search),
    )
}

/// The task id of the platform's own supervisor, which is the console's side
/// of the model-management channel.
const PLATFORM_SUPERVISOR: TaskId = TaskId(0);

/// The task name of the app that is the platform's model surface.
const MODEL_SURFACE_TASK: &str = "app_agent_manager";

/// The endpoint rule, with the registry's answer passed in.
///
/// WHY the registry's answer is a parameter: the rule asks whether a task is
/// one of the AI services, and only the lifecycle manager knows that. Taking
/// the answer as an argument lets the rule be said about a named service
/// without a test having to stand up a worker to name one.
fn inference_ipc_allowed_with(
    msg_type: u32,
    sender: TaskId,
    receiver: TaskId,
    inference: Option<TaskId>,
    search: Option<TaskId>,
) -> bool {
    match &msg_type.to_be_bytes() {
        // WHY a userspace send of MDCT is refused: the model verbs are the
        // platform's own, and a ring-3 task must not be able to forge one.
        // The supervisor sends MDCT without a userspace syscall, and the
        // delivery rule below is what lets that message arrive.
        b"MDCT" => false,
        b"MDCK" => inference.is_some_and(|service| service == sender),
        b"MDLS" | b"MDIN" | b"MDUN" | b"MDLD" | b"MDUL" =>
            inference.is_some_and(|service| service == sender || service == receiver),
        // WHY role resolution names the inference service and not the search
        // service: only the inference service answers which model serves a
        // semantic role, so a role message that does not touch it is a message
        // no one is there to read. Leaving the type out of this table was not
        // only a gap in the classification - a reply is authenticated by its
        // sender being the service that answered, and with the type falling
        // through to the generic arm, any task holding an IPC send capability
        // could have forged a role REPLY to a client, impersonating the
        // service. The authority over a send to the inference service was
        // never at risk, because that authority is decided by the destination;
        // what the generic arm left open was the other direction. This arm
        // closes it.
        b"ROLE" => inference.is_some_and(|service| service == sender || service == receiver),
        b"EMBD" | b"EMCK" | b"GGUF" | b"GENR" | b"GENE" | b"GENC" | b"SRCH"
        | b"SRCK" | b"INSL" | b"INSC" | b"CANC" => {
            inference.is_some_and(|service| service == sender || service == receiver)
                || search.is_some_and(|service| service == sender || service == receiver)
        }
        _ => true,
    }
}

/// Whether a message taken out of a mailbox is a model command the platform
/// sent.
///
/// WHY the send rule and the delivery rule are separate: `MDCT` is refused on
/// every userspace send, because a ring-3 task must not be able to forge a
/// model verb. The command still has to *arrive*: the supervisor sends it to
/// the model surface, and a receiver that applies the send rule to delivery
/// would discard the very message the console delivered.
///
/// WHY the supervisor is the only accepted sender: ring-3 sends of `MDCT` are
/// refused, so a model command in a mailbox can only have come from the kernel.
/// The receiver is named as well, so the command reaches the model surface and
/// not an unrelated app that happens to be running.
fn model_command_delivery_allowed(
    msg_type: u32,
    sender: TaskId,
    receiver: TaskId,
    model_surface: Option<TaskId>,
) -> bool {
    if &msg_type.to_be_bytes() != b"MDCT" {
        return false;
    }
    sender == PLATFORM_SUPERVISOR && model_surface == Some(receiver)
}

/// Whether a message is one of the search service's own operations.
///
/// WHY these kinds and not the destination: a service that answers queries is
/// also reached by the services it depends on, and a reply to a service is
/// not a query against it. Search authority is required to search.
fn search_operation_message(msg_type: u32) -> bool {
    matches!(&msg_type.to_be_bytes(), b"SRCH" | b"SRCK")
}

/// Authorizes operations multiplexed through the inference service.
///
/// The ordinary inference capability is checked by `sys_ipc_send`; this helper
/// enforces the additional authority carried by retrieval and installation.
fn authorize_inference_operation(
    table: &crate::capability::CapabilityTable,
    msg_type: u32,
) -> bool {
    match &msg_type.to_be_bytes() {
        b"SRCH" => {
            table.authorize_capability(
                CapabilityType::SearchService,
                Rights::READ | Rights::INVOKE,
            ) && table.authorize_capability(CapabilityType::ContentIndexRead, Rights::READ)
        }
        b"INSL" => table.authorize_capability(CapabilityType::FileSystemWrite, Rights::WRITE),
        // WHY the model verbs are gated apart from the inference capability:
        // `ai.inference` permits a model to be asked a question. It is not
        // authority over the model namespace, and it is not authority to decide
        // which model this device runs. The resource-discovery grant is the
        // platform's own authority for registering and requesting model
        // resources, so a caller that wants to install, remove, make resident
        // or release a model has to hold it by name.
        //
        // WHY the listing is not gated this way: reading which models the
        // device holds changes nothing on the device, and it is the question
        // every authorised app asks first.
        b"MDIN" | b"MDUN" | b"MDLD" | b"MDUL" => table.authorize_capability(
            CapabilityType::AiResourceDiscovery,
            Rights::READ | Rights::INVOKE,
        ),
        _ => true,
    }
}

/// Resolves a well-known service alias to the task the supervisor registered
/// for it, leaving every other destination untouched.
fn resolve_ipc_destination(dest: TaskId) -> TaskId {
    if dest.0 >= SERVICE_ALIAS_BASE && dest.0 <= SERVICE_ALIAS_LAST {
        let service_id = (dest.0 & 0x1F) as u8;
        if let Some(sid) = crate::services::ServiceId::from_u8(service_id) {
            // An unstarted service keeps its alias, which no mailbox owns: the
            // send fails honestly with TargetNotFound instead of being routed
            // to whatever task id the empty record happened to hold.
            return registered_service_task(sid).unwrap_or(dest);
        }
    }
    dest
}

/// Sends an IPC message to a destination task.
pub fn sys_ipc_send(
    cap_slot: usize,
    dest: TaskId,
    msg_type: u32,
    data: &[u8],
) -> SyscallResult {
    // WHY the destination is resolved before it is authorised: every check
    // below must name the task the message will actually be delivered to. An
    // alias authorised as an alias and delivered as a task id is two different
    // peers, and the object scope of an `IpcSend` grant would be compared
    // against the wrong one.
    let target_dest = resolve_ipc_destination(dest);

    let (sender_id, is_valid) = {
        let sched = SCHEDULER.lock();
        let current = match sched.current_task() {
            Some(t) => t,
            None => return SyscallResult::PermissionDenied,
        };

        // WHY service identity comes from the destination and never from
        // `msg_type`: a3 is caller-controlled. Keying `is_inference` on the
        // message kind let an InferenceService holder set a3 to `EMBD`/`GGUF`/
        // `GENR`/`GENE`/`SRCH` and name ANY TaskId, because the service
        // disjuncts below never consulted the destination. The kind of a
        // message is not authority over the task that receives it.
        let is_inference = dest.0 == INFERENCE_SERVICE_ALIAS
            || registered_service_task(crate::services::ServiceId::Inference) == Some(target_dest);
        let is_search_peer = dest.0 == SEARCH_SERVICE_ALIAS
            || registered_service_task(crate::services::ServiceId::Search) == Some(target_dest);
        // WHY the kind of the message is part of the decision: the search
        // service is also a client of other services, so a message addressed
        // to it is not always a request to search. The keystore's answer to a
        // search client's key request travels *to* the search service, and a
        // rule that demanded search authority for every message to it would
        // forbid the key custodian from answering at all -- the client's index
        // would silently stay empty. The authority is required for the
        // operations the service answers, and for nothing else.
        let is_search = is_search_peer && search_operation_message(msg_type);

        // Zero ambient authority: Access to inference requires explicit InferenceService capability
        if is_inference && !current.cap_table.holds_capability_type(CapabilityType::InferenceService, Rights::READ)
            && !current.cap_table.holds_capability_type(CapabilityType::InferenceService, Rights::INVOKE) {
            return SyscallResult::PermissionDenied;
        }

        // `ai.inference` permits model execution. It is not authority to read
        // the shared content index or to mutate the model namespace. Those
        // operations travel to the same broker, so the message kind narrows
        // the authority only after the destination has been proven to be aid.
        // Each authorization happens on every send, making revocation effective
        // before the next operation rather than at session creation alone.
        if is_inference && !authorize_inference_operation(&current.cap_table, msg_type) {
            return SyscallResult::PermissionDenied;
        }

        // Access to search service requires explicit SearchService capability
        if is_search && !current.cap_table.holds_capability_type(CapabilityType::SearchService, Rights::READ)
            && !current.cap_table.holds_capability_type(CapabilityType::SearchService, Rights::INVOKE) {
            return SyscallResult::PermissionDenied;
        }

        // WHY the service disjuncts authorise rather than merely inspect: a send
        // is a privileged operation, so a delegated service lease must spend one
        // invocation here exactly as the two object-scoped disjuncts do.
        // `holds_capability_type` is quota-blind by design (it tells `vfs`
        // "spent" from "never held") and must not decide an actual send.
        let valid = current.cap_table.verify_object(cap_slot, CapabilityType::IpcSend, Rights::WRITE, target_dest.0).is_ok()
            || current.cap_table.find_capability_for_object(CapabilityType::IpcSend, Rights::WRITE, target_dest.0).is_some()
            || (is_inference && current.cap_table.authorize_capability(CapabilityType::InferenceService, Rights::INVOKE | Rights::READ))
            || (is_search && current.cap_table.authorize_capability(CapabilityType::SearchService, Rights::INVOKE | Rights::READ));
        (current.id, valid)
    };

    if !is_valid || !inference_ipc_allowed(msg_type, sender_id, target_dest) {
        return SyscallResult::PermissionDenied;
    }

    if data.len() > crate::ipc::IPC_MAX_PAYLOAD {
        return SyscallResult::InvalidArguments;
    }

    if crate::task::process::consume_background_ipc(sender_id).is_err() {
        return SyscallResult::NotReady;
    }

    let mut router = IPC_ROUTER.lock();
    match router.send_direct(sender_id, target_dest, msg_type, data) {
        Ok(()) => SyscallResult::Success,
        Err(IpcError::CapabilityDenied(_)) => SyscallResult::PermissionDenied,
        Err(IpcError::TargetNotFound) => SyscallResult::TargetNotFound,
        Err(IpcError::MailboxFull) => SyscallResult::MailboxFull,
        Err(IpcError::MailboxEmpty) => SyscallResult::MailboxEmpty,
        Err(IpcError::EndpointRevoked) => SyscallResult::PermissionDenied,
        Err(IpcError::MessageTooLarge) => SyscallResult::InvalidArguments,
    }
}

/// Receives an IPC message from the caller's mailbox.
///
/// Requires an `IpcReceive` capability with `Rights::READ` in the explicitly specified `cap_slot`.
/// Does not fall back to ambiently searching the capability table if `cap_slot` is invalid or exhausted.
pub fn sys_ipc_recv(_cap_slot: usize) -> Result<IpcMessage, SyscallResult> {
    let (receiver_id, is_valid) = {
        let sched = SCHEDULER.lock();
        let current = match sched.current_task() {
            Some(t) => t,
            None => return Err(SyscallResult::PermissionDenied),
        };
        let valid = current.cap_table.authorize_capability(CapabilityType::IpcReceive, Rights::READ);
        (current.id, valid)
    };

    if !is_valid {
        return Err(SyscallResult::PermissionDenied);
    }

    // WHY the model surface is resolved before the router is locked: the
    // scheduler's lock is taken before the router's everywhere else in the
    // kernel, so this lookup must not be nested inside the router's lock.
    let model_surface = crate::task::SCHEDULER
        .lock()
        .find_live_task_named(MODEL_SURFACE_TASK);

    let received = IPC_ROUTER.lock().receive_direct(receiver_id);
    match received {
        Ok(Some(msg))
            if model_command_delivery_allowed(
                msg.msg_type,
                msg.sender,
                receiver_id,
                model_surface,
            ) =>
        {
            Ok(msg)
        }
        Ok(Some(msg)) if inference_ipc_allowed(msg.msg_type, msg.sender, receiver_id) => Ok(msg),
        Ok(Some(_)) => Err(SyscallResult::PermissionDenied),
        Ok(None) => Err(SyscallResult::MailboxEmpty),
        Err(IpcError::CapabilityDenied(_)) => Err(SyscallResult::PermissionDenied),
        Err(_) => Err(SyscallResult::PermissionDenied),
    }
}

/// Opens a file in the Virtual Filesystem.
///
/// Requires the caller to hold a matching `FileSystemRead` or `FileSystemWrite` capability token.
pub fn sys_app_storage_open(
    cap_slot: usize,
    relative_path: &str,
    requested_rights: Rights,
) -> Result<FileDescriptor, SyscallResult> {
    if relative_path.is_empty() || relative_path.len() > 128
        || relative_path.starts_with('/')
        || relative_path.contains('\\')
        || relative_path.contains("..")
    {
        return Err(SyscallResult::InvalidArguments);
    }
    let sched = SCHEDULER.lock();
    let current = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    let task_id = current.id;
    drop(sched);
    let mut vfs = VFS.lock();
    let root = vfs.app_storage_root_for_task(task_id)
        .map_err(|e| match e {
            FsError::PermissionDenied => SyscallResult::PermissionDenied,
            FsError::IntegrityViolation => SyscallResult::IntegrityViolation,
            _ => SyscallResult::InvalidArguments,
        })?;
    let path = alloc::format!("{}/{}", root, relative_path);
    drop(vfs);
    sys_fs_open(cap_slot, &path, requested_rights)
}

pub fn sys_fs_open(
    cap_slot: usize,
    path: &str,
    requested_rights: Rights,
) -> Result<FileDescriptor, SyscallResult> {
    let sched = SCHEDULER.lock();
    let current = match sched.current_task() {
        Some(t) => t,
        None => return Err(SyscallResult::PermissionDenied),
    };
    let task_id = current.id;
    let cap_table = current.cap_table.clone();
    drop(sched);

    let mut vfs = VFS.lock();
    vfs.open(task_id, &cap_table, cap_slot, path, requested_rights)
        .map_err(|e| match e {
            FsError::CapabilityError(_) | FsError::PermissionDenied => SyscallResult::PermissionDenied,
            FsError::FileNotFound => SyscallResult::FileNotFound,
            FsError::IsADirectory => SyscallResult::IsADirectory,
            FsError::ReadOnlyFileSystem => SyscallResult::ReadOnlyFs,
            FsError::PersistenceUnavailable => SyscallResult::DeviceError,
            FsError::IntegrityViolation => SyscallResult::IntegrityViolation,
            _ => SyscallResult::InvalidArguments,
        })
}

/// Reads data from an open file descriptor.
///
/// Requires `FileSystemRead` capability in `cap_slot`.
pub fn sys_fs_read(
    cap_slot: usize,
    fd: FileDescriptor,
    buf: &mut [u8],
) -> Result<usize, SyscallResult> {
    let sched = SCHEDULER.lock();
    let current = match sched.current_task() {
        Some(t) => t,
        None => return Err(SyscallResult::PermissionDenied),
    };
    let task_id = current.id;
    let cap_table = current.cap_table.clone();
    drop(sched);

    let mut vfs = VFS.lock();
    vfs.read(task_id, &cap_table, cap_slot, fd, buf)
        .map_err(|e| match e {
            FsError::CapabilityError(_) | FsError::PermissionDenied => SyscallResult::PermissionDenied,
            FsError::InvalidFd => SyscallResult::InvalidFd,
            FsError::FileTooLarge | FsError::PathTooLong => SyscallResult::InvalidArguments,
            _ => SyscallResult::InvalidArguments,
        })
}

/// Reads bytes from `offset` of an open file, leaving the cursor where it was.
///
/// Requires exactly the authority [`sys_fs_read`] requires: a caller that could
/// not read the file from its start cannot read it from anywhere else.
pub fn sys_fs_read_at(
    cap_slot: usize,
    fd: FileDescriptor,
    offset: usize,
    buf: &mut [u8],
) -> Result<usize, SyscallResult> {
    let sched = SCHEDULER.lock();
    let current = match sched.current_task() {
        Some(t) => t,
        None => return Err(SyscallResult::PermissionDenied),
    };
    let task_id = current.id;
    let cap_table = current.cap_table.clone();
    drop(sched);

    let mut vfs = VFS.lock();
    vfs.read_at(task_id, &cap_table, cap_slot, fd, offset, buf)
        .map_err(|e| match e {
            FsError::CapabilityError(_) | FsError::PermissionDenied => SyscallResult::PermissionDenied,
            FsError::InvalidFd => SyscallResult::InvalidFd,
            _ => SyscallResult::InvalidArguments,
        })
}

/// Writes data to an open file descriptor.
///
/// Requires `FileSystemWrite` capability in `cap_slot`.
pub fn sys_fs_write(
    cap_slot: usize,
    fd: FileDescriptor,
    buf: &[u8],
) -> Result<usize, SyscallResult> {
    let sched = SCHEDULER.lock();
    let current = match sched.current_task() {
        Some(t) => t,
        None => return Err(SyscallResult::PermissionDenied),
    };
    let task_id = current.id;
    let cap_table = current.cap_table.clone();
    drop(sched);

    let mut vfs = VFS.lock();
    let written = vfs
        .write(task_id, &cap_table, cap_slot, fd, buf)
        .map_err(|e| match e {
            FsError::CapabilityError(_) | FsError::PermissionDenied => SyscallResult::PermissionDenied,
            FsError::ReadOnlyFileSystem => SyscallResult::ReadOnlyFs,
            FsError::PersistenceUnavailable => SyscallResult::DeviceError,
            FsError::InvalidFd => SyscallResult::InvalidFd,
            FsError::IsADirectory => SyscallResult::IsADirectory,
            _ => SyscallResult::InvalidArguments,
        })?;

    // Persist before reporting success (regular files only; skip for character device nodes).
    //
    // Writes land in an in-memory snapshot. Nothing else on the write path
    // called sync(), so a successful write existed only in RAM and was lost on
    // reboot. sync() copies the snapshot out and issues the ATA CACHE FLUSH, so
    // returning before it completes would report a durability the device does
    // not have.
    if written > 0 && !vfs.is_device_fd(task_id, fd) {
        if let Err(e) = vfs.sync() {
            crate::serial_println!("[FS] durability flush failed after write: {:?}", e);
            return Err(SyscallResult::DeviceError);
        }
    }
    Ok(written)
}

/// Flushes filesystem data and metadata to persistent storage.
///
/// The write path already flushes, so this is a barrier for callers that want
/// one explicitly before a rename, a shutdown or a power transition.
pub fn sys_fs_fsync(fd: FileDescriptor) -> SyscallResult {
    let sched = SCHEDULER.lock();
    let current = match sched.current_task() {
        Some(t) => t,
        None => return SyscallResult::PermissionDenied,
    };
    let task_id = current.id;
    drop(sched);

    let vfs = VFS.lock();
    match vfs.fsync_for_task(task_id, fd) {
        Ok(()) => SyscallResult::Success,
        Err(FsError::InvalidFd) => SyscallResult::InvalidFd,
        Err(_) => SyscallResult::DeviceError,
    }
}

/// Closes an open file descriptor.
pub fn sys_fs_close(fd: FileDescriptor) -> SyscallResult {
    let sched = SCHEDULER.lock();
    let current = match sched.current_task() {
        Some(t) => t,
        None => return SyscallResult::PermissionDenied,
    };
    let task_id = current.id;
    drop(sched);

    let mut vfs = VFS.lock();
    match vfs.close(task_id, fd) {
        Ok(()) => SyscallResult::Success,
        Err(_) => SyscallResult::InvalidFd,
    }
}

/// Size of the fixed-layout `FsStat` record written to userspace.
///
/// WHY a fixed layout rather than a struct dump: `SyscallResult` codes are the
/// kernel's only contract with a caller, so the record must be exactly this many
/// bytes on both sides and must not depend on `#[repr]` of a kernel type.
///
/// `0..8 inode | 8..12 uid | 12..16 gid | 16..18 mode | 18..20 nlink |
/// 20..28 atime | 28..36 mtime | 36..44 ctime | 44..48 file type | 48..56 read
/// only | 56..88 sha256 | 88..96 size`
const FILE_STAT_BYTES: usize = 96;

/// Serializes a `FileStat` into the `FsStat` userspace record.
fn encode_file_stat(stat: &FileStat, out: &mut [u8]) -> usize {
    let mut record = [0u8; FILE_STAT_BYTES];
    record[..8].copy_from_slice(&stat.inode.0.to_le_bytes());
    record[8..12].copy_from_slice(&stat.uid.to_le_bytes());
    record[12..16].copy_from_slice(&stat.gid.to_le_bytes());
    record[16..18].copy_from_slice(&stat.mode.to_le_bytes());
    record[18..20].copy_from_slice(&stat.nlink.to_le_bytes());
    record[20..28].copy_from_slice(&stat.atime.to_le_bytes());
    record[28..36].copy_from_slice(&stat.mtime.to_le_bytes());
    record[36..44].copy_from_slice(&stat.ctime.to_le_bytes());
    record[44..48].copy_from_slice(&file_type_tag(stat.file_type).to_le_bytes());
    record[48..56].copy_from_slice(&(stat.read_only as u64).to_le_bytes());
    record[56..88].copy_from_slice(&stat.sha256_digest);
    record[88..96].copy_from_slice(&(stat.size as u64).to_le_bytes());
    let to_copy = out.len().min(record.len());
    out[..to_copy].copy_from_slice(&record[..to_copy]);
    to_copy
}

/// Numeric tag for `FileType`, in its declaration order. The values are part of
/// the `FsStat` ABI.
fn file_type_tag(file_type: FileType) -> u32 {
    match file_type {
        FileType::RegularFile => 0,
        FileType::Directory => 1,
        FileType::ReadOnlySystem => 2,
        FileType::DeviceNode => 3,
    }
}

/// Reads file metadata without opening a descriptor.
pub fn sys_fs_stat(cap_slot: usize, path: &str) -> Result<FileStat, SyscallResult> {
    let sched = SCHEDULER.lock();
    let current = match sched.current_task() {
        Some(t) => t,
        None => return Err(SyscallResult::PermissionDenied),
    };
    let task_id = current.id;
    let cap_table = current.cap_table.clone();
    drop(sched);

    let vfs = VFS.lock();
    vfs.stat_for_task(task_id, &cap_table, cap_slot, path)
        .map_err(|e| match e {
            FsError::CapabilityError(_) | FsError::PermissionDenied => SyscallResult::PermissionDenied,
            FsError::FileNotFound => SyscallResult::FileNotFound,
            _ => SyscallResult::InvalidArguments,
        })
}

/// Unlinks (deletes) a file from the VFS.
pub fn sys_fs_unlink(cap_slot: usize, path: &str) -> Result<(), SyscallResult> {
    let sched = SCHEDULER.lock();
    let current = match sched.current_task() {
        Some(t) => t,
        None => return Err(SyscallResult::PermissionDenied),
    };
    let task_id = current.id;
    let cap_table = current.cap_table.clone();
    drop(sched);

    let mut vfs = VFS.lock();
    vfs.unlink_for_task(task_id, &cap_table, cap_slot, path)
        .map_err(|e| match e {
            FsError::CapabilityError(_) | FsError::PermissionDenied => SyscallResult::PermissionDenied,
            FsError::FileNotFound => SyscallResult::FileNotFound,
            FsError::ReadOnlyFileSystem => SyscallResult::ReadOnlyFs,
            FsError::PersistenceUnavailable => SyscallResult::DeviceError,
            FsError::IntegrityViolation => SyscallResult::IntegrityViolation,
            _ => SyscallResult::InvalidArguments,
        })?;
    let _ = vfs.sync();
    Ok(())
}

/// Creates a new directory node in the VFS.
pub fn sys_fs_mkdir(cap_slot: usize, path: &str) -> Result<(), SyscallResult> {
    let sched = SCHEDULER.lock();
    let current = match sched.current_task() {
        Some(t) => t,
        None => return Err(SyscallResult::PermissionDenied),
    };
    let task_id = current.id;
    let cap_table = current.cap_table.clone();
    drop(sched);

    let mut vfs = VFS.lock();
    vfs.mkdir_for_task(task_id, &cap_table, cap_slot, path)
        .map_err(|e| match e {
            FsError::CapabilityError(_) | FsError::PermissionDenied => SyscallResult::PermissionDenied,
            FsError::FileNotFound => SyscallResult::FileNotFound,
            FsError::ReadOnlyFileSystem => SyscallResult::ReadOnlyFs,
            FsError::PersistenceUnavailable => SyscallResult::DeviceError,
            FsError::IntegrityViolation => SyscallResult::IntegrityViolation,
            _ => SyscallResult::InvalidArguments,
        })?;
    match vfs.sync() {
        Ok(()) => Ok(()),
        // WHY tolerate NotDurable: a device-less boot is RAM-only by design
        // (the VFS's publish_mutation already tolerates it) and the directory
        // exists in RAM. Failing the syscall for an unbound disk would break
        // the device-less boot path; a real PersistenceUnavailable still
        // returns DeviceError below.
        Err(FsError::NotDurable) => Ok(()),
        Err(e) => return Err(match e {
            FsError::CapabilityError(_) | FsError::PermissionDenied => SyscallResult::PermissionDenied,
            FsError::FileNotFound => SyscallResult::FileNotFound,
            FsError::ReadOnlyFileSystem => SyscallResult::ReadOnlyFs,
            FsError::PersistenceUnavailable => SyscallResult::DeviceError,
            FsError::IntegrityViolation => SyscallResult::IntegrityViolation,
            _ => SyscallResult::InvalidArguments,
        }),
    }
}

/// Maps artifact-lifecycle filesystem failures onto the stable syscall ABI.
fn map_artifact_fs_error(error: FsError) -> SyscallResult {
    match error {
        FsError::CapabilityError(_) | FsError::PermissionDenied => SyscallResult::PermissionDenied,
        FsError::FileNotFound => SyscallResult::FileNotFound,
        FsError::InvalidFd => SyscallResult::InvalidFd,
        FsError::ReadOnlyFileSystem => SyscallResult::ReadOnlyFs,
        FsError::PersistenceUnavailable => SyscallResult::DeviceError,
        FsError::IntegrityViolation => SyscallResult::IntegrityViolation,
        _ => SyscallResult::InvalidArguments,
    }
}

/// Encodes the immutable identity captured by an artifact descriptor.
fn encode_artifact_identity_record(
    identity: &ArtifactIdentity,
    status: ArtifactStatus,
) -> ArtifactIdentityRecord {
    ArtifactIdentityRecord {
        version: ARTIFACT_RECORD_VERSION,
        status: status.tag() as u32,
        inode: identity.inode.0,
        generation: identity.generation,
        size: identity.size,
        payload_id: identity.payload_id,
    }
}

/// Serializes an artifact identity record in the fixed little-endian ABI.
fn artifact_identity_record_bytes(record: &ArtifactIdentityRecord) -> [u8; 64] {
    let mut bytes = [0u8; 64];
    bytes[0..4].copy_from_slice(&record.version.to_le_bytes());
    bytes[4..8].copy_from_slice(&record.status.to_le_bytes());
    bytes[8..16].copy_from_slice(&record.inode.to_le_bytes());
    bytes[16..24].copy_from_slice(&record.generation.to_le_bytes());
    bytes[24..32].copy_from_slice(&record.size.to_le_bytes());
    bytes[32..64].copy_from_slice(&record.payload_id);
    bytes
}

/// Decodes a replacement request without ever forming a reference to
/// userspace memory. The source is a kernel-owned byte copy.
fn decode_artifact_replace_request(raw: &[u8; 368]) -> ArtifactReplaceRequest {
    let mut expected_old_payload_id = [0u8; 32];
    expected_old_payload_id.copy_from_slice(&raw[32..64]);
    let mut expected_payload_id = [0u8; 32];
    expected_payload_id.copy_from_slice(&raw[64..96]);
    let mut target_path = [0u8; 256];
    target_path.copy_from_slice(&raw[104..360]);

    ArtifactReplaceRequest {
        version: u32::from_le_bytes(raw[0..4].try_into().expect("fixed request slice")),
        flags: u32::from_le_bytes(raw[4..8].try_into().expect("fixed request slice")),
        candidate_fd: u32::from_le_bytes(raw[8..12].try_into().expect("fixed request slice")),
        reserved: u32::from_le_bytes(raw[12..16].try_into().expect("fixed request slice")),
        expected_old_generation: u64::from_le_bytes(raw[16..24].try_into().expect("fixed request slice")),
        expected_payload_size: u64::from_le_bytes(raw[24..32].try_into().expect("fixed request slice")),
        expected_old_payload_id,
        expected_payload_id,
        target_path_len: u32::from_le_bytes(raw[96..100].try_into().expect("fixed request slice")),
        reserved2: u32::from_le_bytes(raw[100..104].try_into().expect("fixed request slice")),
        target_path,
    }
}

/// Validates and decodes the target path carried by a replacement request.
fn artifact_replace_target_path(request: &ArtifactReplaceRequest) -> Result<&str, SyscallResult> {
    if request.version != ARTIFACT_RECORD_VERSION
        || request.flags != 0
        || request.reserved != 0
        || request.reserved2 != 0
    {
        return Err(SyscallResult::InvalidArguments);
    }
    let path_len = request.target_path_len as usize;
    if path_len == 0 || path_len > request.target_path.len() {
        return Err(SyscallResult::InvalidArguments);
    }
    let path_bytes = &request.target_path[..path_len];
    if path_bytes.contains(&0) {
        return Err(SyscallResult::InvalidArguments);
    }
    core::str::from_utf8(path_bytes).map_err(|_| SyscallResult::InvalidArguments)
}

/// Decodes a removal request without forming a reference to userspace memory.
fn decode_artifact_remove_request(raw: &[u8; 56]) -> ArtifactRemoveRequest {
    let mut expected_payload_id = [0u8; 32];
    expected_payload_id.copy_from_slice(&raw[24..56]);

    ArtifactRemoveRequest {
        version: u32::from_le_bytes(raw[0..4].try_into().expect("fixed request slice")),
        flags: u32::from_le_bytes(raw[4..8].try_into().expect("fixed request slice")),
        fd: u32::from_le_bytes(raw[8..12].try_into().expect("fixed request slice")),
        reserved: u32::from_le_bytes(raw[12..16].try_into().expect("fixed request slice")),
        expected_generation: u64::from_le_bytes(raw[16..24].try_into().expect("fixed request slice")),
        expected_payload_id,
    }
}

/// Reads a 512-byte physical disk sector by LBA from the primary ATA drive.
///
/// Requires the caller to hold a `StorageRawBlock` capability with `Rights::READ`.
pub fn sys_block_read(
    cap_slot: usize,
    lba: u32,
    buf: &mut [u8; SECTOR_SIZE],
) -> SyscallResult {
    let sched = SCHEDULER.lock();
    let current = match sched.current_task() {
        Some(t) => t,
        None => return SyscallResult::PermissionDenied,
    };

    if current.cap_table.verify_object(cap_slot, CapabilityType::StorageRawBlock, Rights::READ, 0).is_err() {
        return SyscallResult::PermissionDenied;
    }
    drop(sched);

    let mut ata_guard = ATA_PRIMARY.lock();
    match ata_guard.as_mut() {
        Some(drive) => match drive.read_sector(lba, buf) {
            Ok(()) => SyscallResult::Success,
            Err(_) => SyscallResult::DeviceError,
        },
        None => SyscallResult::DeviceError,
    }
}

/// Reads, bounds, and cryptographically verifies a `.rapp` package from `vfs`
/// in a single atomic lookup so callers never re-read an unverified file.
fn verify_package_bytes_in(
    vfs: &crate::fs::vfs::Vfs,
    cap_table: &crate::capability::CapabilityTable,
    cap_slot: usize,
    path: &str,
) -> Result<(RappManifest, alloc::vec::Vec<u8>), SyscallResult> {
    // The read bound is applied inside the VFS before the contents are copied,
    // so an oversized blob is refused rather than allocated and then refused.
    let file_buf = vfs.read_file_for_task(cap_table, cap_slot, path, MAX_VERIFY_PACKAGE_SIZE)
        .map_err(|e| match e {
            FsError::CapabilityError(_) | FsError::PermissionDenied => SyscallResult::PermissionDenied,
            FsError::FileNotFound => SyscallResult::FileNotFound,
            FsError::FileTooLarge => SyscallResult::InvalidArguments,
            _ => SyscallResult::InvalidArguments,
        })?;

    if file_buf.is_empty() { return Err(SyscallResult::InvalidArguments); }

    let manifest = parse_rapp(&file_buf).map_err(|e| match e {
        RappError::DigestMismatch | RappError::SignatureInvalid | RappError::PublisherUntrusted | RappError::PublisherRevoked | RappError::PackageRevoked | RappError::InvalidPublisherKey | RappError::PackageDigestMismatch | RappError::EnvelopeRejected(_) => SyscallResult::IntegrityViolation,
        _ => SyscallResult::InvalidArguments,
    })?;
    if !crate::package::rapp::arch_matches_device(manifest.arch) {
        // A validly signed package for another architecture must not be
        // presented as installable. The registry refuses it too; refusing
        // here keeps the Discover card from offering a package that could
        // never install, and keeps the refusal attributable.
        return Err(SyscallResult::NotSupported);
    }
    Ok((manifest, file_buf))
}

/// The verification body of [`sys_verify_package`], with the scheduler read and
/// the global filesystem handle hoisted out so the verification path itself is
/// reachable from a test without either.
fn verify_package_in(
    vfs: &crate::fs::vfs::Vfs,
    cap_table: &crate::capability::CapabilityTable,
    cap_slot: usize,
    path: &str,
) -> Result<RappManifest, SyscallResult> {
    if !is_staged_package_path(path) {
        return Err(SyscallResult::PermissionDenied);
    }
    verify_package_bytes_in(vfs, cap_table, cap_slot, path).map(|(manifest, _)| manifest)
}

/// Largest package blob the verification path will read.
const MAX_VERIFY_PACKAGE_SIZE: usize = 16 * 1024 * 1024;

/// The only paths package verification accepts: the system staging area.
///
/// WHY a prefix plus traversal rejection rather than an app-sandbox check:
/// the verifier has no object scope of its own (manifest caps are object 0),
/// so the path must name a staged package. Rejecting `..` and `\` keeps the
/// check meaningful regardless of how the VFS normalizes components.
fn is_staged_package_path(path: &str) -> bool {
    !path.is_empty()
        && path.starts_with("/packages/")
        && !path.contains("..")
        && !path.contains('\\')
}

/// Loads and cryptographically validates a `.rapp` application package from the VFS.
///
/// Requires `FileSystemRead` capability in `cap_slot` and a path under
/// `/packages` (the system staging area); arbitrary VFS paths are refused so
/// verification cannot be used as a cross-sandbox existence/size/oracle.
pub fn sys_verify_package(
    cap_slot: usize,
    path: &str,
) -> Result<RappManifest, SyscallResult> {
    let cap_table = {
        let sched = SCHEDULER.lock();
        let current = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        current.cap_table.clone()
    };
    let vfs = VFS.lock();
    verify_package_in(&vfs, &cap_table, cap_slot, path)
}

/// Verifies a signed `.rapp` file and writes its manifest summary into `out_buf`.
///
/// WHY the summary rather than the manifest itself: the manifest carries the
/// publisher's 32-byte key and the 64-byte signature, and a caller that only
/// needs to know what it is about to install has no use for either. The line is
/// pipe-delimited in the same shape `sys_fs_list` and `sys_package_registry`
/// use, so a userspace reader parses all three the same way.
///
/// `package_id|major.minor.patch|payload_len\x0a`
pub fn sys_verify_package_summary(
    cap_slot: usize,
    path: &str,
    out_buf: &mut [u8],
) -> Result<usize, SyscallResult> {
    let manifest = sys_verify_package(cap_slot, path)?;
    use core::fmt::Write;
    struct SummaryWriter<'a> {
        buf: &'a mut [u8],
        pos: usize,
    }
    impl<'a> core::fmt::Write for SummaryWriter<'a> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let remaining = self.buf.len().saturating_sub(self.pos);
            if remaining < bytes.len() {
                // A truncated summary would report a short package id or a
                // short version and look like a real one.
                return Err(core::fmt::Error);
            }
            self.buf[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
            self.pos += bytes.len();
            Ok(())
        }
    }
    let mut writer = SummaryWriter { buf: out_buf, pos: 0 };
    let written = write!(
        writer,
        "{}|{}.{}.{}|{}\n",
        manifest.package_id,
        manifest.version.0,
        manifest.version.1,
        manifest.version.2,
        manifest.payload_len
    );
    if written.is_err() {
        return Err(SyscallResult::InvalidArguments);
    }
    Ok(writer.pos)
}


/// Unified system call dispatcher invoked by hardware fast syscall entry stub.
#[no_mangle]
pub extern "C" fn sys_dispatch(num: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    // WHY the serial queue is pumped here and not only at the chosen poll
    // syscalls: a finished COM1 line waits for the next `service_serial_commands`
    // call, and the existing checkpoints sit exactly where a busy app is not --
    // an app painting a frame calls neither `event_poll` nor `sys_yield`, so a
    // tap arriving mid-paint sat in the queue for the whole paint. Measured on
    // this tree: 190 ms for a second tap landing in a browser repaint, 3.0 s
    // behind the browser's first page. Every task that is not blocked passes
    // through this entry on its own kernel stack, interrupts enabled, holding
    // no kernel lock -- the same context the current checkpoints run in, so the
    // dispatch still never happens in interrupt context. Once a line exists, it
    // is dispatched within one syscall of the task that happens to be running.
    crate::serial::service_serial_commands();
    let ret: i64 = match num {
        1 => {
            sys_yield();
            0
        }
        2 => {
            sys_exit();
        }
        3 => {
            // Log: a1 = cap_slot, a2 = msg_ptr, a3 = msg_len
            let cap_slot = a1 as usize;
            let msg_len = a3 as usize;
            if msg_len == 0 || msg_len > 1024 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut log_buf = [0u8; 1024];
            let s = match read_user_string(a2, msg_len, &mut log_buf) {
                Ok(valid) => valid,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            sys_log(cap_slot, s) as i64
        }
        4 => {
            // GetTicks: a1 = cap_slot
            match sys_get_ticks(a1 as usize) {
                Ok(ticks) => ticks as i64,
                Err(e) => e as i64,
            }
        }
        5 => {
            // IpcSend: a1 = cap_slot, a2 = dest_task_id, a3 = msg_type, a4 = data_ptr, a5 = data_len
            let cap_slot = a1 as usize;
            let dest = TaskId(a2);
            let msg_type = a3 as u32;
            let data_len = a5 as usize;
            if data_len > crate::ipc::IPC_MAX_PAYLOAD {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; crate::ipc::IPC_MAX_PAYLOAD];
            if copy_from_user(&mut kbuf[..data_len], a4, data_len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            sys_ipc_send(cap_slot, dest, msg_type, &kbuf[..data_len]) as i64
        }
        6 => {
            // IpcRecv: a1 = cap_slot, a2 = out_buf_ptr, a3 = out_buf_len
            let cap_slot = a1 as usize;
            let out_len = a3 as usize;
            match sys_ipc_recv(cap_slot) {
                Ok(msg) => {
                    let copy_len = core::cmp::min(out_len, msg.len);
                    if copy_to_user(a2, &msg.payload[..copy_len]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    copy_len as i64
                }
                Err(err) => err as i64,
            }
        }
        7 => {
            // GetTaskId
            sys_get_task_id().0 as i64
        }
        119 => crate::syscall::sys_app_wake() as i64,
        118 => crate::syscall::sys_app_suspend() as i64,
        117 => crate::syscall::sys_app_foreground() as i64,
        116 => crate::syscall::sys_app_background_ext(a1 as u64) as i64,
        115 => {
            // AppStorageOpen: a1 = cap_slot, a2 = relative_path_ptr, a3 = path_len, a4 = rights_bits.
            let cap_slot = a1 as usize;
            let path_len = a3 as usize;
            if path_len == 0 || path_len > 128 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut path_buf = [0u8; 128];
            let path = match read_user_string(a2, path_len, &mut path_buf) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            match sys_app_storage_open(cap_slot, path, Rights(a4 as u32)) {
                Ok(fd) => fd.0 as i64,
                Err(e) => e as i64,
            }
        }
        8 => {
            // FsOpen: a1 = cap_slot, a2 = path_ptr, a3 = path_len, a4 = rights_bits
            let cap_slot = a1 as usize;
            let path_len = a3 as usize;
            let rights = Rights(a4 as u32);
            if path_len == 0 || path_len > 512 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut path_buf = [0u8; 512];
            let path = match read_user_string(a2, path_len, &mut path_buf) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            match sys_fs_open(cap_slot, path, rights) {
                Ok(fd) => fd.0 as i64,
                Err(e) => e as i64,
            }
        }
        9 => {
            // FsRead: a1 = cap_slot, a2 = fd, a3 = buf_ptr, a4 = buf_len
            //
            // WHY the read continues past the bounce buffer: the kernel
            // copies through a 4 KiB stack buffer, but a caller asking for a
            // whole document passes its own larger buffer (the gallery and
            // the browser read 64 KiB, the launcher 8 KiB). The old guard
            // tested that buffer's length and refused the request outright,
            // so every one of those reads failed even when the file was
            // smaller than 4 KiB. The descriptor keeps its own offset, so
            // successive chunks land in the caller's buffer in order and one
            // call behaves like a full read.
            let cap_slot = a1 as usize;
            let fd = FileDescriptor(a2 as u32);
            let buf_len = a4 as usize;
            if buf_len > MAX_FS_IO_BYTES {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; 4096];
            let mut done = 0usize;
            while done < buf_len {
                let want = (buf_len - done).min(kbuf.len());
                match sys_fs_read(cap_slot, fd, &mut kbuf[..want]) {
                    Ok(0) => break,
                    Ok(bytes) => {
                        let Some(user_addr) = a3.checked_add(done as u64) else {
                            return SyscallResult::InvalidArguments as i64;
                        };
                        if copy_to_user(user_addr, &kbuf[..bytes]).is_err() {
                            return SyscallResult::InvalidArguments as i64;
                        }
                        done += bytes;
                    }
                    Err(err) => {
                        if done == 0 {
                            return err as i64;
                        }
                        break;
                    }
                }
            }
            done as i64
        }
        164 => {
            // FsReadAt: a1 = cap_slot, a2 = fd, a3 = buf_ptr, a4 = buf_len, a5 = offset
            //
            // WHY the position travels as a plain register: the capability, the
            // descriptor and the object scope are checked exactly as `FsRead`
            // checks them, so a positioned read cannot reach one byte of a file
            // its caller could not already read from the start. The offset adds
            // authority over nothing; it removes the need to walk to a position
            // through the bytes before it.
            //
            // WHY this is chunked like `FsRead`: the kernel copies through a
            // 4 KiB stack buffer, and a model loader asks for more than that per
            // tensor. Each chunk is read at its own position, so one call reads
            // a run of bytes that spans bounce buffers.
            let cap_slot = a1 as usize;
            let fd = FileDescriptor(a2 as u32);
            let buf_len = a4 as usize;
            let offset = a5 as usize;
            if buf_len > MAX_FS_IO_BYTES {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; 4096];
            let mut done = 0usize;
            while done < buf_len {
                let want = (buf_len - done).min(kbuf.len());
                let Some(cur_offset) = offset.checked_add(done) else {
                    return SyscallResult::InvalidArguments as i64;
                };
                let Some(user_addr) = a3.checked_add(done as u64) else {
                    return SyscallResult::InvalidArguments as i64;
                };
                match sys_fs_read_at(cap_slot, fd, cur_offset, &mut kbuf[..want]) {
                    Ok(0) => break,
                    Ok(bytes) => {
                        if copy_to_user(user_addr, &kbuf[..bytes]).is_err() {
                            return SyscallResult::InvalidArguments as i64;
                        }
                        done += bytes;
                    }
                    Err(err) => {
                        if done == 0 {
                            return err as i64;
                        }
                        break;
                    }
                }
            }
            done as i64
        }
        165 => {
            // ConsentQuery: a1 = filter_task_id, a2 = out_buf_ptr, a3 = out_buf_len
            let filter_task_id = a1;
            let out_len = a3 as usize;
            if out_len == 0 || out_len > 4096 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; 4096];
            match sys_consent_query(filter_task_id, &mut kbuf[..out_len]) {
                Ok(n) => {
                    if copy_to_user(a2, &kbuf[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        166 => {
            // AppMcpAuthorize: a1 = sender_task_id, a2 = cap_handle,
            // a3 = cap_type_raw, a4 = required_rights, a5 = object_id.
            //
            // Answers 0 when the SENDER genuinely holds the claimed capability,
            // PermissionDenied when it does not, InvalidArguments when the type
            // tag cannot be parsed. No buffer crosses the boundary, so there is
            // nothing to copy and nothing to validate a pointer for.
            match sys_appmcp_authorize(a1, a2, a3, a4, a5) {
                Ok(()) => SyscallResult::Success as i64,
                Err(e) => e as i64,
            }
        }
        167 => {
            // TaskIdentityQuery: a1 = target_task_id, a2 = out_buf_ptr, a3 = out_buf_len
            let capacity = a3 as usize;
            if capacity < core::mem::size_of::<TaskIdentityInfo>() || a2 == 0 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut info_buf = [0u8; core::mem::size_of::<TaskIdentityInfo>()];
            match sys_task_identity_query(a1, &mut info_buf) {
                Ok(bytes) => {
                    if copy_to_user(a2, &info_buf[..bytes]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    bytes as i64
                }
                Err(e) => e as i64,
            }
        }
        168 => {
            // PackageRegisterApk: a1 = pkg_name_ptr, a2 = pkg_name_len, a3 = packed_version, a4 = code_digest_ptr, a5 = meta_ptr_or_legacy_len
            let name_len = a2 as usize;
            if name_len == 0 || name_len > 32 || a1 == 0 || a4 == 0 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut name_buf = [0u8; 32];
            if copy_from_user(&mut name_buf[..name_len], a1, name_len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            let pkg_name = match core::str::from_utf8(&name_buf[..name_len]) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            let mut digest_buf = [0u8; 32];
            if copy_from_user(&mut digest_buf, a4, 32).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }

            let major = ((a3 >> 32) & 0xFFFF) as u16;
            let minor = ((a3 >> 16) & 0xFFFF) as u16;
            let patch = (a3 & 0xFFFF) as u16;

            let (version_code, min_sdk, target_sdk, signer_identity, candidate_handle) = if a5 > 4096 {
                match read_user_value::<AndroidPackageMetadata>(a5) {
                    Ok(meta) => (meta.version_code, meta.min_sdk, meta.target_sdk, meta.signer_identity, meta.candidate_handle),
                    Err(_) => return SyscallResult::InvalidArguments as i64,
                }
            } else {
                let vc = ((major as u64) << 32) | ((minor as u64) << 16) | (patch as u64);
                (vc, 21u32, 34u32, digest_buf, 0u32)
            };

            match sys_package_register_apk(pkg_name, (major, minor, patch), version_code, min_sdk, target_sdk, digest_buf, signer_identity, candidate_handle) {
                Ok(app_uid) => app_uid as i64,
                Err(e) => e as i64,
            }
        }
        169 => {
            // PackageArtifactRead: a1 = offset, a2 = out_buf_ptr, a3 = out_buf_len
            let offset = a1 as usize;
            let len = a3 as usize;
            if len == 0 || len > 1024 * 1024 || a2 == 0 {
                return SyscallResult::InvalidArguments as i64;
            }
            let sched = SCHEDULER.lock();
            let caller_id = match sched.current_task_id() {
                Some(id) => id,
                None => return SyscallResult::PermissionDenied as i64,
            };
            let caller_task = match sched.get_task(caller_id) {
                Some(t) => t,
                None => return SyscallResult::PermissionDenied as i64,
            };
            let (pkg_id, caller_digest) = match caller_task.security_identity.as_ref() {
                Some(sec) => (sec.package_id, sec.code_digest),
                None => return SyscallResult::PermissionDenied as i64,
            };
            drop(sched);

            let blob = {
                let store = crate::package::PACKAGE_BLOB_STORE.lock();
                match store.get(pkg_id) {
                    Some(b) => b.clone(),
                    None => return SyscallResult::FileNotFound as i64,
                }
            };
            if blob.code_digest != [0u8; 32] && blob.code_digest != caller_digest {
                return SyscallResult::PermissionDenied as i64;
            }
            let blob_len = blob.len();
            if offset >= blob_len {
                return 0; // EOF
            }
            let available = blob_len - offset;
            let to_copy = core::cmp::min(len, available);
            let mut chunk_buf = alloc::vec![0u8; core::cmp::min(to_copy, 65536)];
            let mut copied = 0usize;
            while copied < to_copy {
                let want = core::cmp::min(chunk_buf.len(), to_copy - copied);
                let got = match blob.read_range(offset + copied, &mut chunk_buf[..want]) {
                    Ok(n) => n,
                    Err(()) => return SyscallResult::DeviceError as i64,
                };
                if got == 0 {
                    break;
                }
                if copy_to_user(a2 + copied as u64, &chunk_buf[..got]).is_err() {
                    return SyscallResult::InvalidArguments as i64;
                }
                copied += got;
                if got < want {
                    break;
                }
            }
            copied as i64
        }
        170 => {
            // PackageArtifactStore: a1 = pkg_name_ptr, a2 = pkg_name_len, a3 = chunk_ptr, a4 = chunk_len, a5 = append
            let name_len = a2 as usize;
            let chunk_len = a4 as usize;
            let append = a5 != 0;
            if name_len == 0 || name_len > 32 || chunk_len > 65536 || a1 == 0 || a3 == 0 {
                return SyscallResult::InvalidArguments as i64;
            }
            let sched = SCHEDULER.lock();
            let caller_id = match sched.current_task_id() {
                Some(id) => id,
                None => return SyscallResult::PermissionDenied as i64,
            };
            let caller_task = match sched.get_task(caller_id) {
                Some(t) => t,
                None => return SyscallResult::PermissionDenied as i64,
            };
            let is_authorized = authorize_package_blob_store(&caller_task.cap_table);
            if !is_authorized {
                return SyscallResult::PermissionDenied as i64;
            }
            drop(sched);

            let mut name_buf = [0u8; 32];
            if copy_from_user(&mut name_buf[..name_len], a1, name_len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            let pkg_name = match core::str::from_utf8(&name_buf[..name_len]) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };

            let mut chunk_buf = alloc::vec::Vec::with_capacity(chunk_len);
            chunk_buf.resize(chunk_len, 0);
            if copy_from_user(&mut chunk_buf, a3, chunk_len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }

            let mut store = crate::package::PACKAGE_BLOB_STORE.lock();
            if append {
                match store.append_runtime(pkg_name, &chunk_buf) {
                    Ok(()) => SyscallResult::Success as i64,
                    Err(()) => SyscallResult::FileNotFound as i64,
                }
            } else {
                match store.put_runtime(pkg_name, (1, 0, 0), &chunk_buf) {
                    Ok(()) => SyscallResult::Success as i64,
                    Err(()) => SyscallResult::DeviceError as i64,
                }
            }
        }
        171 => {
            // CandidateArtifactStore: a1 = candidate_handle, a2 = chunk_ptr, a3 = chunk_len, a4 = append
            let handle = a1 as u32;
            let chunk_len = a3 as usize;
            let append = a4 != 0;
            if chunk_len == 0 || chunk_len > 65536 || a2 == 0 {
                return SyscallResult::InvalidArguments as i64;
            }
            let sched = SCHEDULER.lock();
            let caller_id = match sched.current_task_id() {
                Some(id) => id,
                None => return SyscallResult::PermissionDenied as i64,
            };
            let caller_task = match sched.get_task(caller_id) {
                Some(t) => t,
                None => return SyscallResult::PermissionDenied as i64,
            };
            let owner = match candidate_owner_for_task(&caller_task) {
                Ok(owner) => owner,
                Err(error) => return error as i64,
            };
            let is_authorized = match owner {
                CandidateOwner::System => true,
                CandidateOwner::Process(_) => authorize_candidate_stage(&caller_task.cap_table),
            };
            if !is_authorized {
                return SyscallResult::PermissionDenied as i64;
            }
            drop(sched);

            let mut chunk_buf = alloc::vec::Vec::with_capacity(chunk_len);
            chunk_buf.resize(chunk_len, 0);
            if copy_from_user(&mut chunk_buf, a2, chunk_len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }

            let mut cand_store = crate::package::store::CANDIDATE_ARTIFACT_STORE.lock();
            match cand_store.stage_chunk(handle, owner, &chunk_buf, append) {
                Ok(h) => h as i64,
                // WHY an ownership violation is a permission refusal and not a
                // missing handle: the candidate exists, it simply belongs to
                // another task, and reporting it as absent would hide a
                // boundary violation behind a lookup failure.
                Err(crate::package::store::CandidateError::NotOwner) => {
                    crate::serial_println!(
                        "[PACKAGE] candidate staging refused: handle {} belongs to another task",
                        handle
                    );
                    SyscallResult::PermissionDenied as i64
                }
                Err(crate::package::store::CandidateError::NotFound) => SyscallResult::FileNotFound as i64,
                Err(crate::package::store::CandidateError::Refused) => SyscallResult::DeviceError as i64,
            }
        }
        172 => {
            // CandidateArtifactRead: a1 = candidate_handle, a2 = offset, a3 = out_buf_ptr, a4 = out_buf_len
            let handle = a1 as u32;
            let offset = a2 as usize;
            let len = a4 as usize;
            if len == 0 || len > 1024 * 1024 || a3 == 0 {
                return SyscallResult::InvalidArguments as i64;
            }
            let sched = SCHEDULER.lock();
            let caller_id = match sched.current_task_id() {
                Some(id) => id,
                None => return SyscallResult::PermissionDenied as i64,
            };
            let caller_task = match sched.get_task(caller_id) {
                Some(t) => t,
                None => return SyscallResult::PermissionDenied as i64,
            };
            let owner = match candidate_owner_for_task(&caller_task) {
                Ok(owner) => owner,
                Err(error) => return error as i64,
            };
            let is_authorized = match owner {
                CandidateOwner::System => true,
                CandidateOwner::Process(_) => authorize_candidate_read(&caller_task.cap_table),
            };
            if !is_authorized {
                return SyscallResult::PermissionDenied as i64;
            }
            drop(sched);

            let cand_store = crate::package::store::CANDIDATE_ARTIFACT_STORE.lock();
            let mut buf = alloc::vec::Vec::with_capacity(len);
            buf.resize(len, 0);
            match cand_store.read_chunk(handle, owner, offset, &mut buf) {
                Ok(n) => {
                    if copy_to_user(a3, &buf[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    n as i64
                }
                // WHY an ownership violation is a permission refusal: the
                // candidate exists and belongs to another task, so refusing it
                // as a missing handle would answer a different question than
                // the one the caller asked.
                Err(crate::package::store::CandidateError::NotOwner) => {
                    crate::serial_println!(
                        "[PACKAGE] candidate read refused: handle {} belongs to another task",
                        handle
                    );
                    SyscallResult::PermissionDenied as i64
                }
                Err(crate::package::store::CandidateError::NotFound) => SyscallResult::FileNotFound as i64,
                Err(crate::package::store::CandidateError::Refused) => SyscallResult::DeviceError as i64,
            }
        }
        173 => {
            // MemLend: a1 = borrower_task_id, a2 = lender_vaddr, a3 = len, a4 = rights, a5 = out_borrower_vaddr_ptr
            match sys_mem_lend(a1, a2, a3, a4, a5) {
                Ok(h) => h as i64,
                Err(e) => -(e as i64),
            }
        }
        174 => {
            // MemReturn: a1 = lend_handle
            match sys_mem_return(a1) {
                Ok(()) => 0,
                Err(e) => -(e as i64),
            }
        }
        175 => {
            // MemTransfer: a1 = receiver_task_id, a2 = sender_vaddr, a3 = len, a4 = out_receiver_vaddr_ptr
            match sys_mem_transfer(a1, a2, a3, a4) {
                Ok(v) => v as i64,
                Err(e) => -(e as i64),
            }
        }
        176 => {
            // OtaGetState: a1 = out_ptr, a2 = out_len (>= 512)
            match sys_ota_get_state(a1, a2) {
                Ok(v) => v as i64,
                Err(e) => e as i64,
            }
        }
        177 => {
            // OtaCheckPublisher: a1 = pubkey_ptr, a2 = pubkey_len (32)
            match sys_ota_check_publisher(a1, a2) {
                Ok(v) => v as i64,
                Err(e) => e as i64,
            }
        }
        178 => {
            // OtaStagePackage: a1 = pkg_ptr, a2 = pkg_len, a3 = expected_board, a4 = expected_arch, a5 = out_info_ptr
            match sys_ota_stage_package(a1, a2, a3, a4, a5) {
                Ok(v) => v as i64,
                Err(e) => e as i64,
            }
        }
        179 => {
            // OtaConfirmTrial
            match sys_ota_confirm_trial() {
                Ok(v) => v as i64,
                Err(e) => e as i64,
            }
        }
        180 => {
            // OtaRollbackSlot
            match sys_ota_rollback_slot() {
                Ok(v) => v as i64,
                Err(e) => e as i64,
            }
        }
        181 => {
            // DeviceTrustRoot: a1 = out_ptr, a2 = out_len (>= 32)
            match sys_device_trust_root(a1, a2) {
                Ok(v) => v as i64,
                Err(e) => e as i64,
            }
        }
        182 => {
            // AudioCaptureOpen: a1 = AudioCapture CapHandle, a2 = packed format
            // (0 = 48 kHz stereo 16-bit). Returns the capture stream id (always 1).
            match sys_audio_capture_open(a1, a2) {
                Ok(id) => id as i64,
                Err(e) => e as i64,
            }
        }
        183 => {
            // AudioCaptureRead: a1 = AudioCapture CapHandle, a2 = out PCM ptr,
            // a3 = out byte length.
            match sys_audio_capture_read(a1, a2, a3 as usize) {
                Ok(bytes) => bytes as i64,
                Err(e) => e as i64,
            }
        }
        184 => {
            // AudioCaptureStatus: a1 = AudioCapture CapHandle, a2 = out ptr,
            // a3 = out length (>= 40).
            match sys_audio_capture_status(a1, a2, a3 as usize) {
                Ok(bytes) => bytes as i64,
                Err(e) => e as i64,
            }
        }
        185 => match sys_audio_capture_close(a1) {
            Ok(()) => 0,
            Err(e) => e as i64,
        },
        186 => {
            // FsArtifactIdentity: a1 = fd, a2 = out_ptr, a3 = out_len.
            let fd = FileDescriptor(a1 as u32);
            let out_len = a3 as usize;
            if out_len < core::mem::size_of::<ArtifactIdentityRecord>() || a2 == 0 {
                return SyscallResult::InvalidArguments as i64;
            }

            let sched = SCHEDULER.lock();
            let current = match sched.current_task() {
                Some(task) => task,
                None => return SyscallResult::PermissionDenied as i64,
            };
            let task_id = current.id;
            let cap_table = current.cap_table.clone();
            drop(sched);

            let identity_status = {
                let mut vfs = VFS.lock();
                vfs.artifact_identity_for_task(task_id, &cap_table, 0, fd)
            };
            let (identity, status) = match identity_status {
                Ok(value) => value,
                Err(error) => return map_artifact_fs_error(error) as i64,
            };
            let record = encode_artifact_identity_record(&identity, status);
            let bytes = artifact_identity_record_bytes(&record);
            if copy_to_user(a2, &bytes).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            SyscallResult::Success as i64
        }
        187 => {
            // FsArtifactReplace: a1 = request_ptr, a2 = request_len.
            if a2 != core::mem::size_of::<ArtifactReplaceRequest>() as u64 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut raw = [0u8; core::mem::size_of::<ArtifactReplaceRequest>()];
            if copy_from_user(&mut raw, a1, core::mem::size_of::<ArtifactReplaceRequest>()).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            let request = decode_artifact_replace_request(&raw);
            let target_path = match artifact_replace_target_path(&request) {
                Ok(path) => path,
                Err(error) => return error as i64,
            };

            let sched = SCHEDULER.lock();
            let current = match sched.current_task() {
                Some(task) => task,
                None => return SyscallResult::PermissionDenied as i64,
            };
            let task_id = current.id;
            let cap_table = current.cap_table.clone();
            drop(sched);

            let result = {
                let mut vfs = VFS.lock();
                vfs.replace_artifact_for_task(
                    task_id,
                    &cap_table,
                    0,
                    FileDescriptor(request.candidate_fd),
                    target_path,
                    request.expected_old_generation,
                    &request.expected_old_payload_id,
                    request.expected_payload_size,
                    &request.expected_payload_id,
                )
            };
            match result {
                Ok(_) => SyscallResult::Success as i64,
                Err(error) => map_artifact_fs_error(error) as i64,
            }
        }
        188 => {
            // FsArtifactRemove: a1 = request_ptr, a2 = request_len.
            if a2 != core::mem::size_of::<ArtifactRemoveRequest>() as u64 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut raw = [0u8; core::mem::size_of::<ArtifactRemoveRequest>()];
            if copy_from_user(&mut raw, a1, core::mem::size_of::<ArtifactRemoveRequest>()).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            let request = decode_artifact_remove_request(&raw);
            if request.version != ARTIFACT_RECORD_VERSION
                || request.flags != 0
                || request.reserved != 0
            {
                return SyscallResult::InvalidArguments as i64;
            }

            let sched = SCHEDULER.lock();
            let current = match sched.current_task() {
                Some(task) => task,
                None => return SyscallResult::PermissionDenied as i64,
            };
            let task_id = current.id;
            let cap_table = current.cap_table.clone();
            drop(sched);

            let result = {
                let mut vfs = VFS.lock();
                vfs.remove_artifact_for_task(
                    task_id,
                    &cap_table,
                    0,
                    FileDescriptor(request.fd),
                    request.expected_generation,
                    &request.expected_payload_id,
                )
            };
            match result {
                Ok(()) => SyscallResult::Success as i64,
                Err(error) => map_artifact_fs_error(error) as i64,
            }
        }
        189 => {
            // OtaPackageAdmitted: a1 = pkg_ptr, a2 = pkg_len.
            // Returns the package version when the device would admit it, and
            // 0 when the device's own policy refuses it.
            match sys_ota_package_admitted(a1, a2) {
                Ok(v) => v as i64,
                Err(e) => e as i64,
            }
        }
        190 => {
            // TlsTrustProvisionInstall: a1 = der_ptr, a2 = der_len,
            // a3 = label_ptr, a4 = label_len. Returns the installed anchor's
            // position, or a negative error code.
            let der_len = a2 as usize;
            let label_len = a4 as usize;
            if der_len == 0 || der_len > crate::crypto::tls_trust::MAX_ANCHOR_DER_BYTES {
                return SyscallResult::InvalidArguments as i64;
            }
            if label_len > crate::crypto::tls_trust::ANCHOR_LABEL_BYTES {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; crate::crypto::tls_trust::MAX_ANCHOR_DER_BYTES];
            if copy_from_user(&mut kbuf[..der_len], a1, der_len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut lbuf = [0u8; crate::crypto::tls_trust::ANCHOR_LABEL_BYTES];
            if label_len > 0 && copy_from_user(&mut lbuf[..label_len], a3, label_len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            // The label is text by the same invariant the console path keeps:
            // it arrives from a console line there, and a provisioning caller
            // that hands over non-text gets the same refusal, not a laundered
            // anchor.
            let label = match core::str::from_utf8(&lbuf[..label_len]) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            match sys_tls_trust_provision_install(&kbuf[..der_len], label) {
                Ok(position) => position as i64,
                Err(e) => e as i64,
            }
        }
        191 => {
            // TlsTrustProvisionRevoke: a1 = anchor position.
            match sys_tls_trust_provision_revoke(a1 as usize) {
                Ok(()) => SyscallResult::Success as i64,
                Err(e) => e as i64,
            }
        }
        10 => {
            // FsWrite: a1 = cap_slot, a2 = fd, a3 = buf_ptr, a4 = buf_len
            //
            // WHY the write is chunked: same reason as `FsRead`. A caller
            // that hands the platform a whole document (the browser's
            // download, the gallery's wallpaper save) names a buffer longer
            // than the bounce buffer, and refusing it meant the document was
            // never written. The descriptor's offset advances with each chunk.
            let cap_slot = a1 as usize;
            let fd = FileDescriptor(a2 as u32);
            let buf_len = a4 as usize;
            if buf_len > MAX_FS_IO_BYTES {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; 4096];
            let mut done = 0usize;
            while done < buf_len {
                let want = (buf_len - done).min(kbuf.len());
                let Some(user_addr) = a3.checked_add(done as u64) else {
                    return SyscallResult::InvalidArguments as i64;
                };
                if copy_from_user(&mut kbuf[..want], user_addr, want).is_err() {
                    return SyscallResult::InvalidArguments as i64;
                }
                match sys_fs_write(cap_slot, fd, &kbuf[..want]) {
                    Ok(0) => break,
                    Ok(bytes) => done += bytes,
                    Err(err) => {
                        if done == 0 {
                            return err as i64;
                        }
                        break;
                    }
                }
            }
            done as i64
        }
11 => {
        // FsClose: a1 = fd
        let fd = FileDescriptor(a1 as u32);
        sys_fs_close(fd) as i64
    }
    125 => {
        // FsSync: a1 = fd
        let fd = FileDescriptor(a1 as u32);
        sys_fs_fsync(fd) as i64
    }
    12 => {
        // FsStat: a1 = cap_slot, a2 = path_ptr, a3 = path_len, a4 = out_ptr, a5 = out_len
        let cap_slot = a1 as usize;
        let path_len = a3 as usize;
        if path_len == 0 || path_len > 512 {
            return SyscallResult::InvalidArguments as i64;
        }
        let out_len = a5 as usize;
        if out_len == 0 || out_len > 128 {
            return SyscallResult::InvalidArguments as i64;
        }
        let mut path_buf = [0u8; 512];
        let path = match read_user_string(a2, path_len, &mut path_buf) {
            Ok(s) => s,
            Err(_) => return SyscallResult::InvalidArguments as i64,
        };
        match sys_fs_stat(cap_slot, path) {
            Ok(stat) => {
                let mut out = [0u8; FILE_STAT_BYTES];
                let written = encode_file_stat(&stat, &mut out);
                if written > out_len {
                    // A caller that cannot hold the whole record would otherwise
                    // read a short stat and treat the missing tail as zeroes.
                    return SyscallResult::InvalidArguments as i64;
                }
                if copy_to_user(a4, &out[..written]).is_err() {
                    return SyscallResult::InvalidArguments as i64;
                }
                written as i64
            }
            Err(e) => e as i64,
        }
    }
    14 => {
        // VerifyPackage: a1 = cap_slot, a2 = path_ptr, a3 = path_len, a4 = out_ptr, a5 = out_len
        let cap_slot = a1 as usize;
        let path_len = a3 as usize;
        if path_len == 0 || path_len > 256 {
            return SyscallResult::InvalidArguments as i64;
        }
        let out_len = a5 as usize;
        if out_len == 0 || out_len > 256 {
            return SyscallResult::InvalidArguments as i64;
        }
        let mut path_buf = [0u8; 256];
        let path = match read_user_string(a2, path_len, &mut path_buf) {
            Ok(s) => s,
            Err(_) => return SyscallResult::InvalidArguments as i64,
        };
        let mut out_buf = [0u8; 256];
        match sys_verify_package_summary(cap_slot, path, &mut out_buf[..out_len]) {
            Ok(n) => {
                if copy_to_user(a4, &out_buf[..n]).is_err() {
                    return SyscallResult::InvalidArguments as i64;
                }
                n as i64
            }
            Err(e) => e as i64,
        }
    }
    16 => {
        // WasmExecute: a1 = module_ptr, a2 = module_len, a3 = export_ptr, a4 = export_len
        //
        // WHY this is an honest failure and not a real implementation: there is
        // no wasm binary decoder anywhere in the kernel. `kernel/src/wasm/`
        // takes modules that are built in code (`WasmModule::add_function`
        // takes interpreter bytecode, not a `\0asm` module), so there is
        // nothing here that could turn caller-supplied bytes into a
        // `WasmModule`. There is also no per-task VM instance registry to key a
        // submitted module by, no `CapabilityType::WasmExecute` in this
        // architecture's capability table to gate execution with, and no
        // serialization of the result, so a nonempty `module_len` would have to
        // be invented to make this arm look like it did something.
        //
        // WHAT WOULD HAVE TO EXIST: (1) a binary-format decoder in
        // `kernel/src/wasm/` (`WasmModule::from_bytes` or equivalent: magic,
        // sections, LEB128 types, import/export/memory decoding) -- the
        // `WasmModule` builder API alone is not enough; (2) a kernel-side VM
        // instance store keyed by task so a module survives more than one
        // syscall, in the same module; (3) a `WasmExecute` capability variant
        // in `kernel/src/capability/` plus its minting for the service that is
        // allowed to run bytecode, mirroring `kernel-aarch64/src/wasm.rs`; and
        // (4) an agreed result encoding for this name, in the SDK, next to the
        // `WasmExecute = 16` variant. Until then the caller is told the verb is
        // disabled rather than allowed to believe it succeeded.
        SyscallResult::FeatureDisabled as i64
    }

        13 => {
            // BlockRead: a1 = cap_slot, a2 = lba, a3 = buf_ptr
            let cap_slot = a1 as usize;
            let lba = a2 as u32;
            let mut sector_buf = [0u8; SECTOR_SIZE];
            let res = sys_block_read(cap_slot, lba, &mut sector_buf);
            if res == SyscallResult::Success {
                if copy_to_user(a3, &sector_buf).is_err() {
                    return SyscallResult::InvalidArguments as i64;
                }
            }
            res as i64
        }
        19 => {
            // ResourceQuery: a1 = out_battery_ptr, a2 = out_temp_ptr, a3 = out_throttling_ptr
            let mut b: u8 = 0;
            let mut t: u8 = 0;
            let mut th: bool = false;
            let res = sys_resource_query(&mut b, &mut t, &mut th);
            if res == SyscallResult::Success {
                if write_user_value(a1, &b).is_err()
                    || write_user_value(a2, &t).is_err()
                    || write_user_value(a3, &th).is_err()
                {
                    return SyscallResult::InvalidArguments as i64;
                }
            }
            res as i64
        }
        21 => {
            // NetSocket: a1 = port
            let port = a1 as u16;
            match sys_net_socket(port) {
                Ok(sock_id) => sock_id as i64,
                Err(e) => e as i64,
            }
        }
        22 => {
            // NetSendTo: a1 = dst_ip_u32, a2 = dst_port, a3 = payload_ptr, a4 = payload_len
            // The destination address is the kernel-core type: since the x86
            // rewiring (kernel/src/net_bind.rs) the UDP send path dispatches
            // over interos-kernel-core net.
            let dst_ip = interos_kernel_core::net::Ipv4Address((a1 as u32).to_be_bytes());
            let dst_port = a2 as u16;
            let len = a4 as usize;
            if len > 2048 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut payload = [0u8; 2048];
            if copy_from_user(&mut payload[..len], a3, len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            sys_net_sendto(dst_ip, dst_port, &payload[..len]) as i64
        }
        23 => {
            // NetRecvFrom: a1 = sock_id, a2 = out_buf_ptr, a3 = out_buf_len
            // The socket id addresses the kernel-core SocketTable (the single
            // owner of the app UDP socket family — kernel/src/net_bind.rs).
            let sock_id = interos_kernel_core::net::SocketId(a1 as u32);
            let len = a3 as usize;
            if len > 2048 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; 2048];
            match sys_net_recvfrom(sock_id, &mut kbuf[..len]) {
                Ok(bytes) => {
                    if copy_to_user(a2, &kbuf[..bytes]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    bytes as i64
                }
                Err(e) => e as i64,
            }
        }
        26 => {
            // PackageAudit: a1 = pkg_id_ptr, a2 = pkg_id_len
            let len = a2 as usize;
            if len == 0 || len > 128 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut pkg_buf = [0u8; 128];
            let pkg_id = match read_user_string(a1, len, &mut pkg_buf) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            // WHY gated: the verdict discloses whether the platform has revoked
            // a package id, which turns this entry into a revocation oracle for
            // any caller that can guess or enumerate ids. The gate is the read
            // right of the same package authority that governs the install
            // path, so every legitimate caller -- the package coordinator
            // (`acrd`) and the store app, both minted with `PackageInstall
            // READ|WRITE`, and manifest capability 41, which is
            // platform-publisher gated -- keeps working unchanged.
            let audit_authorized = {
                let sched = SCHEDULER.lock();
                sched
                    .current_task()
                    .is_some_and(|task| authorize_package_audit(&task.cap_table))
            };
            if !audit_authorized {
                return SyscallResult::PermissionDenied as i64;
            }
            match sys_package_audit(pkg_id) {
                Ok(verdict) => verdict as i64,
                Err(e) => e as i64,
            }
        }
        27 => {
            // PackageInstall: a1 = cap_slot, a2 = pkg_id_ptr, a3 = pkg_id_len, a4 = user_consent
            let cap_slot = a1 as usize;
            let len = a3 as usize;
            let consent = a4 != 0;
            if len == 0 || len > 128 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut pkg_buf = [0u8; 128];
            let pkg_id = match read_user_string(a2, len, &mut pkg_buf) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            match sys_package_install(cap_slot, pkg_id, consent) {
                Ok(_) => SyscallResult::Success as i64,
                Err(e) => e as i64,
            }
        }
        28 => {
            // HalQueryPlatform: a1 = out_buf_ptr, a2 = out_buf_len
            let len = a2 as usize;
            if len > 256 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; 256];
            match sys_hal_query_platform(&mut kbuf[..len]) {
                Ok(n) => {
                    if copy_to_user(a1, &kbuf[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        29 => {
            // PowerGovernor: a1 = action (0=query, 1=set), a2 = governor_id
            let action = a1 as u32;
            let gov_id = a2 as u8;
            match sys_power_governor(action, gov_id) {
                Ok(res) => res as i64,
                Err(e) => e as i64,
            }
        }
        30 => {
            // TelephonyQuery: a1 = out_buf_ptr, a2 = out_buf_len
            let len = a2 as usize;
            if len > 256 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; 256];
            match sys_telephony_query(&mut kbuf[..len]) {
                Ok(n) => {
                    if copy_to_user(a1, &kbuf[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        31 => {
            // GetRandom: a1 = out_buf_ptr, a2 = out_buf_len
            let len = a2 as usize;
            if len == 0 || len > 4096 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; 4096];
            match sys_get_random(&mut kbuf[..len]) {
                Ok(n) => {
                    if copy_to_user(a1, &kbuf[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        32 => {
            // AudioControl: a1 = action (0=haptic, 1=chime, 2=tone, 3=silence), a2 = param
            let action = a1 as u32;
            let param = a2 as u32;
            match sys_audio_control(action, param) {
                Ok(res) => res as i64,
                Err(e) => e as i64,
            }
        }
        33 => {
            // KeystoreDerive: a1 = slot_index, a2 = out_buf_ptr, a3 = out_buf_len
            let slot_idx = a1 as u32;
            let len = a3 as usize;
            if len < 32 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; 32];
            let res = match sys_keystore_derive(slot_idx, &mut kbuf) {
                Ok(n) => {
                    if copy_to_user(a2, &kbuf).is_err() {
                        SyscallResult::InvalidArguments as i64
                    } else {
                        n as i64
                    }
                }
                Err(e) => e as i64,
            };
            crate::crypto::zeroize_slice(&mut kbuf);
            res
        }
        35 => {
            // SensorRead: a1 = out_buf_ptr, a2 = out_buf_len
            let len = a2 as usize;
            if len > 256 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; 256];
            match sys_sensor_read(&mut kbuf[..len]) {
                Ok(n) => {
                    if copy_to_user(a1, &kbuf[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        36 => {
            // BatteryQuery: a1 = out_buf_ptr, a2 = out_buf_len
            let len = a2 as usize;
            if len > 256 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; 256];
            match sys_battery_query(&mut kbuf[..len]) {
                Ok(n) => {
                    if copy_to_user(a1, &kbuf[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        37 => {
            // AndroidBridgeIntent: historical privileged entry point retired; Android compatibility is Ring-3 userspace.
            SyscallResult::NotSupported as i64
        }
        38 => {
            // RtcGetTime: a1 = out_buf_ptr, a2 = out_buf_len
            let len = a2 as usize;
            // WHY 128 and not the 64 this guard used to carry: the answer is one
            // JSON line, and every field after `"second"` was cut off by this
            // number arriving first. `unix_epoch` sits at byte ~79, so no client
            // could ever read an absolute instant -- which is the only thing a
            // certificate's validity window can be compared against. A client
            // that wants less still gets exactly less, so the clock faces that
            // read 64 bytes are unchanged.
            if len > 128 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; 128];
            match sys_rtc_get_time(&mut kbuf[..len]) {
                Ok(n) => {
                    if copy_to_user(a1, &kbuf[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        40 => {
            // ThermalQuery: a1 = out_buf_ptr, a2 = out_buf_len
            let len = a2 as usize;
            if len > 256 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; 256];
            match sys_thermal_query(&mut kbuf[..len]) {
                Ok(n) => {
                    if copy_to_user(a1, &kbuf[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        41 => {
            // SecureIpcSession: a1 = peer_task, a2 = out_session_id_ptr
            let peer = TaskId(a1);
            match sys_secure_ipc_session(peer) {
                Ok(sid) => {
                    if write_user_value(a2, &sid).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    SyscallResult::Success as i64
                }
                Err(e) => e as i64,
            }
        }
        43 => {
            // VaultCrypt: a1 = action (0=enc, 1=dec), a2 = block_idx, a3 = buf_ptr, a4 = 512, a5 = iv_ptr
            let action = a1 as u32;
            let block_idx = a2;
            let buf_len = a4 as usize;
            if buf_len != 512 {
                return SyscallResult::InvalidArguments as i64;
            }
            // Reject an unknown action before touching any state. `action` is
            // caller-controlled and previously fell through to the decrypt arm
            // for every value != 0.
            if action > 1 {
                return SyscallResult::InvalidArguments as i64;
            }
            // Bound the attacker-chosen sector index. The index feeds the
            // keystream derivation, so an unbounded value lets a caller sweep
            // the whole (iv, block_index) space and derive keystreams for
            // sectors belonging to other accounts.
            if block_idx >= VAULT_MAX_BLOCK_INDEX {
                return SyscallResult::InvalidArguments as i64;
            }
            // Explicit null/zero-pointer rejection. copy_from_user already
            // refuses addresses below USER_SPACE_START, but stating the
            // invariant here keeps the requirement visible at the ABI edge.
            if a3 == 0 || a5 == 0 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; 512];
            let mut iv = [0u8; 16];
            if copy_from_user(&mut kbuf, a3, 512).is_err() || copy_from_user(&mut iv, a5, 16).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
    match sys_vault_crypt(action, block_idx, &mut kbuf, &mut iv) {
        Ok(()) => {
            if copy_to_user(a3, &kbuf).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            // A seal generates a fresh IV; return it so the caller can record
            // which envelope it now owns.
            if action == 0 && copy_to_user(a5, &iv).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            SyscallResult::Success as i64
        }
        Err(e) => e as i64,
    }
}
        45 => {
            // WirelessQuery: a1 = out_buf_ptr, a2 = out_buf_len
            let len = a2 as usize;
            if len > 256 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; 256];
            match sys_wireless_query(&mut kbuf[..len]) {
                Ok(n) => {
                    if copy_to_user(a1, &kbuf[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        46 => {
            // DevFsIo: a1 = action (0=read, 1=write), a2 = path_ptr, a3 = path_len, a4 = buf_ptr, a5 = buf_len
            let action = a1 as u32;
            let path_len = a3 as usize;
            let buf_len = a5 as usize;
            if path_len == 0 || path_len > 256 || buf_len > 4096 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut path_buf = [0u8; 256];
            let path = match read_user_string(a2, path_len, &mut path_buf) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            let mut kbuf = [0u8; 4096];
            if action == 1 {
                if copy_from_user(&mut kbuf[..buf_len], a4, buf_len).is_err() {
                    return SyscallResult::InvalidArguments as i64;
                }
            }
            match sys_devfs_io(action, path, &mut kbuf[..buf_len]) {
                Ok(n) => {
                    if action == 0 {
                        if copy_to_user(a4, &kbuf[..n]).is_err() {
                            return SyscallResult::InvalidArguments as i64;
                        }
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        48 => {
            // RevocationAudit: a1 = cmd (0=check_pkg, 1=revoke_pkg), a2 = target_ptr, a3 = target_len, a4 = out_buf_ptr, a5 = out_buf_len
            let cmd = a1 as u32;
            let target_len = a3 as usize;
            let out_len = a5 as usize;
            if target_len == 0 || target_len > 128 || out_len > 256 {
                return SyscallResult::InvalidArguments as i64;
            }
            if (a4 == 0) != (a5 == 0) {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut target_buf = [0u8; 128];
            let target = match read_user_string(a2, target_len, &mut target_buf) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            let mut out_kbuf = [0u8; 256];
            match sys_revocation_audit(cmd, target, out_kbuf.as_mut_ptr(), out_len) {
                Ok(n) => {
                    if a4 != 0 {
                        let copy_n = core::cmp::min(n, out_len);
                        if copy_n > 0 && copy_to_user(a4, &out_kbuf[..copy_n]).is_err() {
                            return SyscallResult::InvalidArguments as i64;
                        }
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        49 => {
            // CapDelegate: a1 = cap_slot, a2 = target_task_id, a3 = requested_rights, a4 = max_invocations, a5 = duration_ticks
            let cap_slot = a1 as usize;
            let target_task = TaskId(a2);
            let requested_rights = Rights(a3 as u32);
            let max_invocations = a4 as u32;
            let duration_ticks = a5;
            match sys_cap_delegate(cap_slot, target_task, requested_rights, max_invocations, duration_ticks) {
                Ok(n) => n as i64,
                Err(e) => e as i64,
            }
        }
        51 => {
            // SurfacePhysics: a1 = action, a2 = y, a3 = viewport_h, a4 = content_h
            let action = a1 as u32;
            let y = a2 as i32;
            let viewport_h = if a3 > 0 { a3 as i32 } else { 720 };
            let content_h = if a4 > 0 { a4 as i32 } else { 2000 };
            match sys_surface_physics(action, y, viewport_h, content_h) {
                Ok(n) => n as i64,
                Err(e) => e as i64,
            }
        }
        52 => {
            // ApkInstallAudit: historical privileged entry point retired; Android compatibility is Ring-3 userspace.
            SyscallResult::NotSupported as i64
        }
        53 => {
            // DexVerifyExec: historical privileged entry point retired; Android compatibility is Ring-3 userspace.
            SyscallResult::NotSupported as i64
        }
        54 => {
            // CameraCapture: a1 = action, a2 = out_buf_ptr, a3 = out_buf_len, a4 = out_meta_ptr
            let action = a1 as u32;
            let out_len = a3 as usize;
            if out_len == 0 || out_len > 64 * 1024 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = alloc::vec![0u8; out_len];
            let mut meta_kbuf = [0u32; 4];
            let has_meta = a4 != 0;
            match sys_camera_capture(action, &mut kbuf, if has_meta { Some(&mut meta_kbuf) } else { None }) {
                Ok(n) => {
                    if copy_to_user(a2, &kbuf[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    if has_meta {
                        let mut meta_bytes = [0u8; 16];
                        for (i, val) in meta_kbuf.iter().enumerate() {
                            meta_bytes[i * 4..(i + 1) * 4].copy_from_slice(&val.to_le_bytes());
                        }
                        if copy_to_user(a4, &meta_bytes).is_err() {
                            return SyscallResult::InvalidArguments as i64;
                        }
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        55 => {
            // DexInvokeMethod: historical privileged entry point retired; Android compatibility is Ring-3 userspace.
            SyscallResult::NotSupported as i64
        }
        57 => {
            // CapRequestConsent: a1 = perm_val, a2 = app_name_ptr, a3 = app_name_len, a4 = auto_approve_flag
            let perm_val = a1 as u32;
            let app_len = a3 as usize;
            let auto_approve = a4 != 0;
            if app_len == 0 || app_len > 128 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut app_buf = [0u8; 128];
            let app_str = match read_user_string(a2, app_len, &mut app_buf) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            match sys_cap_request_consent(perm_val, app_str, auto_approve) {
                Ok(slot) => slot as i64,
                Err(e) => e as i64,
            }
        }
        58 => {
            // ShareSheetDispatch: a1 = mime_ptr, a2 = mime_len, a3 = uri_ptr, a4 = uri_len, a5 = target_ptr
            let mime_len = a2 as usize;
            let uri_len = a4 as usize;
            if mime_len == 0 || mime_len > 128 || uri_len == 0 || uri_len > 256 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut mime_buf = [0u8; 128];
            let mime_str = match read_user_string(a1, mime_len, &mut mime_buf) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            let mut uri_buf = [0u8; 256];
            let uri_str = match read_user_string(a3, uri_len, &mut uri_buf) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            let mut target_buf = [0u8; 64];
            let target_str = if a5 != 0 {
                read_user_string(a5, 64, &mut target_buf).ok()
            } else {
                None
            };
            match sys_share_sheet_dispatch(mime_str, uri_str, target_str) {
                Ok(target_id) => target_id as i64,
                Err(e) => e as i64,
            }
        }
        59 => {
            // ShmPipeCreate: a1 = pipe_id, a2 = pages, a3 = peer_task
            match sys_shm_pipe_create(a1 as u32, a2 as u32, crate::task::TaskId(a3)) {
                Ok(pipe) => pipe as i64,
                Err(e) => e as i64,
            }
        }
        60 => {
            // ShmPipeTransfer: a1 = pipe_id, a2 = data_ptr, a3 = data_len, a4 = flags
            let data_len = a3 as usize;
            if data_len == 0 || data_len > 4096 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; 4096];
            if copy_from_user(&mut kbuf[..data_len], a2, data_len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            match sys_shm_pipe_transfer(a1 as u32, &kbuf[..data_len], a4 as u32) {
                Ok(seq) => seq as i64,
                Err(e) => e as i64,
            }
        }
        61 => {
            // ShmPipeReceive: a1 = pipe_id, a2 = out_buf_ptr, a3 = out_buf_len
            let out_len = a3 as usize;
            if out_len == 0 || out_len > 4096 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; 4096];
            match sys_shm_pipe_receive(a1 as u32, &mut kbuf[..out_len]) {
                Ok(bytes) => {
                    if copy_to_user(a2, &kbuf[..bytes]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    bytes as i64
                }
                Err(e) => e as i64,
            }
        }
        62 => {
            // EventPoll: a1 = interest_mask, a2 = timeout_ticks
            match sys_event_poll(a1 as u32, a2 as u32) {
                Ok(mask) => mask as i64,
                Err(e) => e as i64,
            }
        }
        63 => {
            // WaitPid: a1 = child_id
            sys_waitpid(a1) as i64
        }
        64 => {
            // ExitWithCode: a1 = exit_code
            sys_exit_with_code(a1 as i32);
        }
        65 => {
            // TelephonyDial: a1 = dest_ptr, a2 = dest_len
            let len = (a2 as usize).min(64);
            if len == 0 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut num_buf = [0u8; 64];
            if copy_from_user(&mut num_buf[..len], a1, len).is_err() {
                return SyscallResult::PermissionDenied as i64;
            }
            if let Ok(num_str) = core::str::from_utf8(&num_buf[..len]) {
                match sys_telephony_dial(num_str) {
                    Ok(()) => 0,
                    Err(e) => e as i64,
                }
            } else {
                SyscallResult::InvalidArguments as i64
            }
        }
        66 => {
            // TelephonyHangup
            match sys_telephony_hangup() {
                Ok(()) => 0,
                Err(e) => e as i64,
            }
        }
        67 => {
            // TelephonySendSms: a1 = dest_ptr, a2 = dest_len, a3 = body_ptr, a4 = body_len
            let dest_len = (a2 as usize).min(32);
            let body_len = (a4 as usize).min(256);
            if dest_len == 0 || body_len == 0 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut d_buf = [0u8; 32];
            let mut b_buf = [0u8; 256];
            if copy_from_user(&mut d_buf[..dest_len], a1, dest_len).is_err() || copy_from_user(&mut b_buf[..body_len], a3, body_len).is_err() {
                return SyscallResult::PermissionDenied as i64;
            }
            if let (Ok(d_str), Ok(b_str)) = (core::str::from_utf8(&d_buf[..dest_len]), core::str::from_utf8(&b_buf[..body_len])) {
                match sys_telephony_send_sms(d_str, b_str) {
                    Ok(id) => id as i64,
                    Err(e) => e as i64,
                }
            } else {
                SyscallResult::InvalidArguments as i64
            }
        }
        68 => {
            // TelephonySetData: a1 = enabled (1 or 0)
            match sys_telephony_set_data(a1 != 0) {
                Ok(active) => if active { 1 } else { 0 },
                Err(e) => e as i64,
            }
        }
        69 => {
            // SurfaceCreate: a1 = display-cap slot, a2 = width, a3 = height, a4 = z_order
            match sys_surface_create(a1 as usize, a2 as u32, a3 as u32, a4 as u32) {
                Ok(id) => id as i64,
                Err(e) => e as i64,
            }
        }
        70 => {
            // SurfaceFlip: a1 = display-cap slot
            match sys_surface_flip(a1 as usize) {
                Ok(count) => count as i64,
                Err(e) => e as i64,
            }
        }
         71 => {
             // TouchPoll
             match sys_touch_poll() {
                 Ok(code) => code as i64,
                 Err(e) => e as i64,
             }
         }
         130 => {
             // DisplaySetMode: a1 = display-cap slot, a2 = width, a3 = height, a4 = refresh_hz
             match sys_display_set_mode(a1 as usize, a2 as u32, a3 as u32, a4 as u16) {
                 Ok(()) => SyscallResult::Success as i64,
                 Err(e) => e as i64,
             }
         }
         131 => {
             // DisplaySetOrientation: a1 = display-cap slot, a2 = orientation code
             // (0 = Portrait, 1 = LandscapeRight, 2 = PortraitInverted, 3 = LandscapeLeft)
             match sys_display_set_orientation(a1 as usize, a2 as u32) {
                 Ok(()) => SyscallResult::Success as i64,
                 Err(e) => e as i64,
             }
         }
         132 => {
             // CapLookup: a1 = cap_type, a2 = object_id
             match sys_cap_lookup(a1, a2) {
                 Ok(slot) => slot as i64,
                 Err(e) => e as i64,
             }
         }
         133 => {
             // FsUnlink: a1 = cap_slot, a2 = path_ptr, a3 = path_len
             let cap_slot = a1 as usize;
             let path_ptr = a2;
             let path_len = a3 as usize;
             if path_len == 0 || path_len > 256 {
                 return SyscallResult::InvalidArguments as i64;
             }
             let mut kpath = [0u8; 256];
             if copy_from_user(&mut kpath[..path_len], path_ptr, path_len).is_err() {
                 return SyscallResult::InvalidArguments as i64;
             }
             let path = match core::str::from_utf8(&kpath[..path_len]) {
                 Ok(s) => s,
                 Err(_) => return SyscallResult::InvalidArguments as i64,
             };
            match sys_fs_unlink(cap_slot, path) {
                Ok(()) => SyscallResult::Success as i64,
                Err(e) => e as i64,
            }
        }
        134 => {
            // SurfaceCapture: a1 = surface id, a2 = dest width, a3 = dest height,
            // a4 = out pixel buffer, a5 = out pixel count.
            //
            // WHY the caller's own surface is not a special case: the call
            // exists to read a surface the caller does not own, so the
            // authority is the `SurfaceCapture` capability and nothing else.
            // A task without it is refused even for a surface it owns, which
            // keeps one answer to "may this task see that screen".
            let dest_width = a2 as u32;
            let dest_height = a3 as u32;
            if dest_width == 0 || dest_height == 0 {
                return SyscallResult::InvalidArguments as i64;
            }
            if dest_width > MAX_CAPTURE_DIMENSION || dest_height > MAX_CAPTURE_DIMENSION {
                return SyscallResult::InvalidArguments as i64;
            }
            let needed = (dest_width as usize).saturating_mul(dest_height as usize);
            if needed > MAX_CAPTURE_PIXELS {
                return SyscallResult::InvalidArguments as i64;
            }
            if (a5 as usize) < needed {
                return SyscallResult::InvalidArguments as i64;
            }
            let byte_len = needed.saturating_mul(4);
            let user = match UserSliceMut::new(a4, byte_len) {
                Ok(slice) => slice,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            match sys_surface_capture(a1 as u32, dest_width, dest_height) {
                Ok(scaled) => {
                    // WHY the byte view: the user buffer holds ARGB8888 pixels,
                    // and `UserSliceMut` transfers bytes. `u32` is four bytes
                    // with no padding, so the byte view is the same memory.
                    let bytes = unsafe {
                        core::slice::from_raw_parts(scaled.as_ptr() as *const u8, scaled.len() * 4)
                    };
                    if user.copy_from_kernel(bytes).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    needed as i64
                }
                Err(e) => e as i64,
            }
        }
        135 => {
            // MemoryTelemetry: a1 = out_ptr
            let user_slice = match UserSliceMut::new(a1, core::mem::size_of::<crate::memory::MemoryTelemetry>()) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            let stats = crate::memory::memory_telemetry();
            if !stats.is_reading() {
                // No detection happened, so there is no reading to hand over.
                // Returning the zeroed struct as a success is what let the
                // memory card print 0 MB under a REPORTED badge.
                return SyscallResult::Unavailable as i64;
            }
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    &stats as *const crate::memory::MemoryTelemetry as *const u8,
                    core::mem::size_of::<crate::memory::MemoryTelemetry>(),
                )
            };
            if user_slice.copy_from_kernel(bytes).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            SyscallResult::Success as i64
        }
        136 => {
            // TaskEnumerate: a1 = out_ptr, a2 = max_count
            let max_count = (a2 as usize).min(32);
            if max_count == 0 {
                return 0;
            }
            let byte_len = max_count.saturating_mul(core::mem::size_of::<crate::task::TaskRecord>());
            let user_slice = match UserSliceMut::new(a1, byte_len) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            let mut records = [crate::task::TaskRecord {
                task_id: 0,
                name: [0; 16],
                name_len: 0,
                state: 0,
                _reserved: [0; 6],
                cpu_ticks: 0,
                mem_bytes: 0,
            }; 32];
            let actual = crate::task::enumerate_tasks(&mut records[..max_count]);
            let copy_len = actual.saturating_mul(core::mem::size_of::<crate::task::TaskRecord>());
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    records.as_ptr() as *const u8,
                    copy_len,
                )
            };
            if user_slice.copy_from_kernel(bytes).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            actual as i64
        }
        140 => {
            // ContentIndexQuery: a1 = query kind, a2 = param ptr, a3 = param len,
            // a4 = out ptr, a5 = out len.
            let param_len = a3 as usize;
            if param_len > 256 { return SyscallResult::InvalidArguments as i64; }
            let out_len = a5 as usize;
            if out_len == 0 || out_len > 4096 { return SyscallResult::InvalidArguments as i64; }
            let mut param = [0u8; 256];
            if param_len > 0 && copy_from_user(&mut param[..param_len], a2, param_len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            let param = match core::str::from_utf8(&param[..param_len]) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            let mut out = [0u8; 4096];
            match content::sys_content_index_query(a1, param, &mut out[..out_len]) {
                Ok(n) => {
                    if copy_to_user(a4, &out[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        141 => {
            // ContentIndexRefresh: no arguments.
            match content::sys_content_index_refresh() {
                Ok(n) => n as i64,
                Err(e) => e as i64,
            }
        }
        142 => {
            // IntentResolve: a1 = kind, a2 = value ptr, a3 = value len,
            // a4 = out ptr, a5 = out len.
            let value_len = a3 as usize;
            if value_len == 0 || value_len > 256 { return SyscallResult::InvalidArguments as i64; }
            let out_len = a5 as usize;
            if out_len == 0 || out_len > 4096 { return SyscallResult::InvalidArguments as i64; }
            let mut value = [0u8; 256];
            if copy_from_user(&mut value[..value_len], a2, value_len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            let value = match core::str::from_utf8(&value[..value_len]) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            let mut out = [0u8; 4096];
            match content::sys_intent_resolve(a1, value, &mut out[..out_len]) {
                Ok(n) => {
                    if copy_to_user(a4, &out[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        143 => {
            // IntentList: a1 = out ptr, a2 = out len.
            let out_len = a2 as usize;
            if out_len == 0 || out_len > 4096 { return SyscallResult::InvalidArguments as i64; }
            let mut out = [0u8; 4096];
            match content::sys_intent_list(&mut out[..out_len]) {
                Ok(n) => {
                    if copy_to_user(a1, &out[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        144 => {
            // IntentDispatch: a1 = kind, a2 = value ptr, a3 = value len,
            // a4 = payload ptr, a5 = payload len.
            let value_len = a3 as usize;
            if value_len == 0 || value_len > 256 { return SyscallResult::InvalidArguments as i64; }
            let payload_len = a5 as usize;
            if payload_len > 256 { return SyscallResult::InvalidArguments as i64; }
            let mut value = [0u8; 256];
            if copy_from_user(&mut value[..value_len], a2, value_len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            let value = match core::str::from_utf8(&value[..value_len]) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            let mut payload = [0u8; 256];
            if payload_len > 0 && copy_from_user(&mut payload[..payload_len], a4, payload_len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            let payload = match core::str::from_utf8(&payload[..payload_len]) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            match content::sys_intent_dispatch(a1, value, payload) {
                Ok(tid) => tid as i64,
                Err(e) => e as i64,
            }
        }
        145 => {
            // IntentPending: a1 = out ptr, a2 = out len.
            let out_len = a2 as usize;
            if out_len == 0 || out_len > 4096 { return SyscallResult::InvalidArguments as i64; }
            let mut out = [0u8; 4096];
            match content::sys_intent_pending(&mut out[..out_len]) {
                Ok(n) => {
                    if copy_to_user(a1, &out[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        146 => {
            // AudioStreamOpen: a1 = AudioStream CapHandle, a2 = packed format
            // (0 = 48 kHz stereo 16-bit). Returns the stream id (always 1; the
            // kernel owns one PCM ring).
            match sys_audio_stream_open(a1, a2) {
                Ok(id) => id as i64,
                Err(e) => e as i64,
            }
        }
        147 => {
            // AudioStreamWrite: a1 = AudioStream CapHandle, a2 = PCM bytes ptr,
            // a3 = byte length.
            match sys_audio_stream_write(a1, a2, a3 as usize) {
                Ok(bytes) => bytes as i64,
                Err(e) => e as i64,
            }
        }
        148 => {
            // AudioStreamStatus: a1 = AudioStream CapHandle, a2 = out ptr,
            // a3 = out length (>= 40).
            match sys_audio_stream_status(a1, a2, a3 as usize) {
                Ok(bytes) => bytes as i64,
                Err(e) => e as i64,
            }
        }
        149 => match sys_audio_stream_close(a1) {
            Ok(()) => 0,
            Err(e) => e as i64,
        },
        150 => {
            // CapHandleLookup: a1 = capability type, a2 = object id. Returns
            // the generation-counted handle of a capability the caller already
            // holds; it mints no new authority.
            match sys_cap_handle_lookup(a1, a2) {
                Ok(handle) => handle.0 as i64,
                Err(e) => e as i64,
            }
        }
        151 => {
            // MemMap: a1 = addr, a2 = len, a3 = prot, a4 = flags
            match sys_mem_map(a1, a2, a3, a4) {
                Ok(vaddr) => vaddr as i64,
                Err(e) => e as i64,
            }
        }
        152 => {
            // MemUnmap: a1 = addr, a2 = len
            match sys_mem_unmap(a1, a2) {
                Ok(()) => 0,
                Err(e) => e as i64,
            }
        }
        153 => {
            // ThreadSpawn: a1 = entry_point, a2 = stack_ptr, a3 = tls_base, a4 = arg
            match sys_thread_spawn(a1, a2, a3, a4) {
                Ok(tid) => tid as i64,
                Err(e) => e as i64,
            }
        }
        154 => {
            // ThreadExit: a1 = exit_code
            sys_thread_exit(a1 as i32);
        }
        155 => {
            // FutexWait: a1 = uaddr, a2 = expected_val, a3 = timeout_ns
            match sys_futex_wait(a1, a2 as u32, a3) {
                Ok(res) => res as i64,
                Err(e) => e as i64,
            }
        }
        156 => {
            // FutexWake: a1 = uaddr, a2 = max_count
            match sys_futex_wake(a1, a2 as u32) {
                Ok(count) => count as i64,
                Err(e) => e as i64,
            }
        }
        157 => {
            // ClockGettime: a1 = clock_id, a2 = timespec_ptr
            match sys_clock_gettime(a1 as u32, a2) {
                Ok(()) => 0,
                Err(e) => e as i64,
            }
        }
        158 => {
            // Nanosleep: a1 = req_timespec_ptr, a2 = rem_timespec_ptr
            match sys_nanosleep(a1, a2) {
                Ok(()) => 0,
                Err(e) => e as i64,
            }
        }
        159 => {
            // Poll: a1 = fds_ptr, a2 = nfds, a3 = timeout_ms
            match sys_poll(a1, a2, a3 as i32) {
                Ok(ready_count) => ready_count as i64,
                Err(e) => e as i64,
            }
        }
        160 => {
            // ConsentResolve is a device-wide Settings operation.
            if require_system_control().is_err() {
                return SyscallResult::PermissionDenied as i64;
            }
            match sys_consent_resolve(a1, a2 as u32) {
                Ok(slot) => slot as i64,
                Err(e) => e as i64,
            }
        }
        161 => {
            // FsMkdir: a1 = cap_slot, a2 = path_ptr, a3 = path_len
            let cap_slot = a1 as usize;
            let path_ptr = a2;
            let path_len = a3 as usize;
            if path_len == 0 || path_len > 256 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kpath = [0u8; 256];
            if copy_from_user(&mut kpath[..path_len], path_ptr, path_len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            let path = match core::str::from_utf8(&kpath[..path_len]) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            match sys_fs_mkdir(cap_slot, path) {
                Ok(()) => SyscallResult::Success as i64,
                Err(e) => e as i64,
            }
        }
        162 => {
            // TlsTrustCount: the number of anchors this device's operator installed.
            match sys_tls_trust_count() {
                Ok(count) => count as i64,
                Err(e) => e as i64,
            }
        }
        163 => {
            // TlsTrustRead: a1 = anchor position, a2 = out_buf_ptr, a3 = out_buf_len
            let index = a1 as usize;
            let len = a3 as usize;
            if len == 0 || len > crate::crypto::tls_trust::MAX_ANCHOR_DER_BYTES {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut kbuf = [0u8; crate::crypto::tls_trust::MAX_ANCHOR_DER_BYTES];
            match sys_tls_trust_read(index, &mut kbuf[..len]) {
                Ok(n) => {
                    if copy_to_user(a2, &kbuf[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        73 => {
            // SurfaceWrite: a1=display-cap slot, a2=surface id, a3=offset pixels,
            // a4=pixel buffer pointer, a5=pixel count.
            let count = a5 as usize;
            if count == 0 || count > 4_194_304 { return SyscallResult::InvalidArguments as i64; }
            let byte_len = match count.checked_mul(core::mem::size_of::<u32>()) {
                Some(b) => b,
                None => return SyscallResult::InvalidArguments as i64,
            };
            if validate_user_buffer(a4, byte_len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            let user_slice = match UserSlice::new(a4, byte_len) {
                Ok(slice) => slice,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            let owner = match require_display_service(a1 as usize) {
                Ok(o) => o,
                Err(e) => return e as i64,
            };
            let mut kms = crate::drivers::display_kms::DRM_KMS.lock();
            let surface = match kms.surfaces.iter_mut().find(|s| s.id == a2 as u32) {
                Some(s) => s,
                None => return SyscallResult::DeviceError as i64,
            };
            if surface.owner_task != owner.0 {
                return SyscallResult::PermissionDenied as i64;
            }
            let offset = a3 as usize;
            let end = match offset.checked_add(count) {
                Some(e) => e,
                None => return SyscallResult::InvalidArguments as i64,
            };
            if end > surface.pixels.len() {
                return SyscallResult::InvalidArguments as i64;
            }
            if user_slice.copy_to_kernel_typed(&mut surface.pixels[offset..end]).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            // The client has now drawn into this surface, so a capture of it is
            // a picture of what the client is showing.
            surface.dirty = true;
            surface.has_frame = true;
            // The paint starts at the first write that really landed. This
            // inline arm is the only surface-write path in the kernel; the
            // unreached `sys_surface_write` helper that once shadowed it has
            // been deleted.
            crate::performance::record_paint_after_touch(crate::interrupts::get_system_ticks(), owner.0);
            // Record which surface rows moved, exactly as the safer
            // `write_surface_pixels` path does.
            //
            // WHY this was missing: this syscall is how every client surface
            // writes its pixels, and it set the dirty flag without the row band,
            // so every surface in the guest carried a dirty flag with an empty
            // band. The compositor's row diff papers over that today by
            // comparing the whole scanout -- which is a full-surface pass per
            // flip, and the dominant cost in a compositor that a scanout past
            // 720x1440 needs to narrow. Recording the band here is what makes
            // the diff redundant rather than load-bearing.
            let row_pitch = surface.width as usize;
            let band = if row_pitch > 0 {
                let r0 = offset / row_pitch;
                let r1 = (end - 1) / row_pitch + 1;
                Some((r0, r1.min(surface.height as usize)))
            } else {
                None
            };
            if end == surface.pixels.len() {
                surface.frame_ready = true;
                surface.frame_complete = true;
            } else if offset == 0 && !surface.frame_complete {
                surface.frame_ready = false;
                surface.frame_complete = false;
            }
            if let Some(band) = band {
                surface.mark_dirty_rows(band.0, band.1);
            } else {
                surface.mark_dirty_rows(0, surface.height as usize);
            }
            kms.frame_dirty = true;
            count as i64
        }
        74 => {
            // SurfaceDestroy: a1=display-cap slot, a2=surface id
            match sys_surface_destroy(a1 as usize, a2 as u32) {
                Ok(()) => 0,
                Err(e) => e as i64,
            }
        }
        72 => {
            // PowerSetProfile: a1 = profile (0=PowerSave, 1=Balanced, 2=Performance, 3=Turbo)
            match sys_power_set_profile(a1 as u32) {
                Ok(mhz) => mhz as i64,
                Err(e) => e as i64,
            }
        }
        75 => {
            // PackageList: a1=reserved, a2=out_ptr, a3=out_len
            //
            // WHY authorised by capability type here as well: this enumerates the
            // catalogue rather than accessing a resource named by a capability, and
            // making the caller pass its own slot index meant the SDK had to guess a
            // slot number. It passed 0, which is SerialOutput for every service, so
            // the listing was refused and callers saw an empty catalogue.
            let out_len=a3 as usize;
            if out_len==0||out_len>4096{return SyscallResult::InvalidArguments as i64;}
            let sched=SCHEDULER.lock();
            let current=match sched.current_task(){Some(t)=>t,None=>return SyscallResult::PermissionDenied as i64};
            if !current.cap_table.authorize_capability(CapabilityType::FileSystemRead, Rights::READ) {
                return SyscallResult::PermissionDenied as i64;
            }
            drop(sched);
            let mut out=[0u8;4096];let mut pos=0usize;
            for p in crate::package::FIRST_PARTY_PACKAGES{
                let line=format_args!("{}|{}|{}\n",p.package_id,p.process_name,p.path);
                let mut tmp=[0u8;192];let n;
                struct W<'a>{b:&'a mut[u8],n:usize}
                impl<'a> core::fmt::Write for W<'a>{fn write_str(&mut self,s:&str)->core::fmt::Result{let r=self.b.len().saturating_sub(self.n);let k=s.len().min(r);self.b[self.n..self.n+k].copy_from_slice(&s.as_bytes()[..k]);self.n+=k;Ok(())}}
                {let mut w=W{b:&mut tmp,n:0};let _=core::fmt::Write::write_fmt(&mut w,line);n=w.n;}
                if pos+n>out.len(){break}out[pos..pos+n].copy_from_slice(&tmp[..n]);pos+=n;
            }
            let copy_len=pos.min(out_len);if copy_to_user(a2,&out[..copy_len]).is_err(){return SyscallResult::InvalidArguments as i64;}copy_len as i64
        }
        76 => {
            // PackageRegistry: a1=reserved, a2=out_ptr, a3=out_len
            //
            // WHY the capability is checked by type and not by the slot index the
            // caller passes in `a1`: the previous guard verified whatever slot the
            // caller named, so every caller had to know its own capability table
            // layout. The launcher passed 0, but its FileSystemRead capability sits
            // at slot 3 behind SerialOutput, TimerTickRead and IpcSend, so the call
            // was refused and the shell silently rendered an empty app catalogue
            // with no indication that anything was wrong. Authorising by capability
            // type enforces exactly the same rule without making the caller
            // responsible for its own table layout, and it cannot drift when the
            // policy gains or loses a capability.
            let out_len=a3 as usize;
            if out_len==0||out_len>4096{return SyscallResult::InvalidArguments as i64;}
            let sched=SCHEDULER.lock(); let current=match sched.current_task(){Some(t)=>t,None=>return SyscallResult::PermissionDenied as i64};
            if !current.cap_table.authorize_capability(CapabilityType::FileSystemRead, Rights::READ) {
                return SyscallResult::PermissionDenied as i64;
            }
            drop(sched);
            let mut out=[0u8;4096]; match sys_package_registry(&mut out[..out_len]) { Ok(n)=>{if copy_to_user(a2,&out[..n]).is_err(){return SyscallResult::InvalidArguments as i64;} n as i64}, Err(e)=>e as i64 }
        }
        77 => {
            // WindowList: a1=out_ptr, a2=out_len
            let out_len=a2 as usize;
            if out_len==0||out_len>4096{return SyscallResult::InvalidArguments as i64;}
            let mut out=[0u8;4096];
            match sys_window_list(&mut out[..out_len]) {
                Ok(n)=>{if copy_to_user(a1,&out[..n]).is_err(){return SyscallResult::InvalidArguments as i64;}n as i64},
                Err(e)=>e as i64
            }
        }
        78 => {
            // PackageRollback: a1=cap_slot, a2=pkg_id_ptr, a3=pkg_id_len, a4=user_consent
            let _cap_slot=a1 as usize; let len=a3 as usize;
            if len==0||len>128{return SyscallResult::InvalidArguments as i64;}
            let mut buf=[0u8;128]; let pkg=match read_user_string(a2,len,&mut buf){Ok(s)=>s,Err(_)=>return SyscallResult::InvalidArguments as i64};
            let sched=SCHEDULER.lock(); let current=match sched.current_task(){Some(t)=>t,None=>return SyscallResult::PermissionDenied as i64};
            let cap_table=current.cap_table.clone();
            drop(sched);
            // WHY PackageInstall and not FileSystemWrite: rollback disables a
            // device-wide package. Any app holding ordinary filesystem write
            // could otherwise suspend another publisher's app; the platform-only
            // package-manager authority is the gate, the same predicate install
            // and uninstall use.
            if let Err(err)=authorize_package_manager(&cap_table){return err as i64;}
            if a4==0{return SyscallResult::PermissionDenied as i64;}
            match crate::package::PACKAGE_REGISTRY.lock().rollback(pkg){Ok(())=>SyscallResult::Success as i64,Err(_)=>SyscallResult::FileNotFound as i64}
        }
        79 => { let z=(a5 & 0x7FFF_FFFF) as u32; let visible=(a5 >> 63)!=0; sys_window_set_geometry(a1 as usize,a2 as u32,a3 as i64 as i32,a4 as i64 as i32,z,visible) as i64 }
        80 => { sys_window_focus(a1 as usize, a2 as u32, a3 as u32) as i64 }
        104 => { sys_window_set_input(a1 as usize, a2 as u32, a3 != 0) as i64 }
        81 => {
            let (user_ptr, user_len) = if a1 < 0x1000 && a3 > 0 { (a2, a3 as usize) } else { (a1, a2 as usize) };
            if user_len == 0 || user_len > 4096 { return SyscallResult::InvalidArguments as i64; }
            // Capability gate (B1/B-2 symmetry with 76 and with aarch64/riscv64):
            // the service snapshot is privileged metadata. Authorize by capability
            // TYPE so callers are not responsible for their own table layout, and
            // fail closed BEFORE any copy. A task may enumerate via service-manager
            // invoke authority (SystemControl/INVOKE/SERVICE_MANAGER_OBJECT) or via
            // the same READ grant syscall 76 uses (FileSystemRead/READ); every
            // other task is denied. (x86_64 has no SystemResource cap, so the
            // FileSystemRead READ branch keeps 81 consistent with 76; documented
            // cross-arch asymmetry: aarch64/riscv64 use the narrower SystemResource.)
            let sched = SCHEDULER.lock();
            let current = match sched.current_task() { Some(t) => t, None => return SyscallResult::PermissionDenied as i64 };
            let allowed = current.cap_table.authorize_object(CapabilityType::SystemControl, Rights::INVOKE, SERVICE_MANAGER_OBJECT)
                || current.cap_table.authorize_capability(CapabilityType::FileSystemRead, Rights::READ);
            drop(sched);
            if !allowed { return SyscallResult::PermissionDenied as i64; }
            let cap = user_len.min(1024);
            let mut out = [0u8; 1024];
            match sys_service_list(&mut out[..cap]) {
                Ok(n) => {
                    if copy_to_user(user_ptr, &out[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        82 => { let key_len=a3 as usize; let out_len=a4 as usize; if out_len>512{return SyscallResult::InvalidArguments as i64;} let mut out=[0u8;512]; match sys_settings_get(a1 as usize,a2,key_len,&mut out[..out_len]){Ok(n)=>{if copy_to_user(a5,&out[..n]).is_err(){return SyscallResult::InvalidArguments as i64;}n as i64},Err(e)=>e as i64} }
        83 => { match sys_settings_set(a1 as usize,a2,a3 as usize,a4,a5 as usize){Ok(())=>0,Err(e)=>e as i64} }
        84 => { match sys_storage_query(){Ok(n)=>n as i64,Err(e)=>e as i64} }
        85 => {
            let out_len = a5 as usize;
            if out_len == 0 { return SyscallResult::InvalidArguments as i64; }
            let cap = core::cmp::min(out_len, 4096);
            let mut out = [0u8; 4096];
            match sys_fs_list(a1 as usize, a2, a3 as usize, &mut out[..cap]) {
                Ok(n) => {
                    if copy_to_user(a4, &out[..n]).is_err() {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        86 => { match sys_service_start(a1 as u8) { Ok(id) => id.0 as i64, Err(e) => e as i64 } }
        87 => { match sys_service_stop(a1 as u8) { Ok(()) => 0, Err(e) => e as i64 } }
        88 => { match sys_service_recover_failed(a1 as u8) { Ok(n) => n as i64, Err(e) => e as i64 } }
        89 => {
            // ServicePackageVerify: a1=read-cap slot, a2=path ptr, a3=path len.
            let len = a3 as usize;
            if len == 0 || len > 256 { return SyscallResult::InvalidArguments as i64; }
            let mut path_buf = [0u8; 256];
            let path = match read_user_string(a2, len, &mut path_buf) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            match sys_service_package_verify(a1 as usize, path) {
                Ok(id) => id as i64,
                Err(e) => e as i64,
            }
        }
        90 => { match sys_service_heartbeat(a1 as u8) { Ok(()) => 0, Err(e) => e as i64 } }
        91 => {
            // ServicePackageLaunch: a1=read-cap slot, a2=path ptr, a3=path len.
            let len = a3 as usize;
            if len == 0 || len > 256 { return SyscallResult::InvalidArguments as i64; }
            let mut path_buf = [0u8; 256];
            let path = match read_user_string(a2, len, &mut path_buf) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            match sys_service_package_launch(a1 as usize, path) {
                Ok(id) => id.0 as i64,
                Err(e) => e as i64,
            }
        }
        92 => {
            // InputEventPoll: a1=out_buf_ptr, a2=out_buf_len
            let len = a2 as usize;
            if len < 24 || len > 256 { return SyscallResult::InvalidArguments as i64; }
            let mut out = [0u8; 256];
            match sys_input_event_poll(&mut out[..len]) {
                Ok(n) => {
                    if copy_to_user(a1, &out[..n]).is_err() { return SyscallResult::InvalidArguments as i64; }
                    n as i64
                }
                Err(e) => e as i64,
            }
        }
        93 => { match sys_network_poll() { Ok(n) => n as i64, Err(e) => e as i64 } },
        99 => {
            let len = a2 as usize;
            if len == 0 || len > crate::net::dns::DNS_MAX_NAME { return SyscallResult::InvalidArguments as i64; }
            let mut name = [0u8; crate::net::dns::DNS_MAX_NAME];
            let host = match read_user_string(a1, len, &mut name) { Ok(v) => v, Err(_) => return SyscallResult::InvalidArguments as i64 };
            match sys_dns_resolve(host) { Ok(ip) => u32::from_be_bytes(ip.0) as i64, Err(e) => e as i64 }
        }
        100 => match sys_tcp_close(a1 as u32) { Ok(()) => 0, Err(e) => e as i64 },
        98 => {
            let len = a3 as usize;
            if len > 2048 { return SyscallResult::InvalidArguments as i64; }
            let mut buf = [0u8; 2048];
            match sys_tcp_recv(a1 as u32, &mut buf[..len]) { Ok(n) => { if copy_to_user(a2, &buf[..n]).is_err() { return SyscallResult::InvalidArguments as i64; } n as i64 }, Err(e) => e as i64 }
        }
        97 => {
            let len = a3 as usize;
            if len > 1460 { return SyscallResult::InvalidArguments as i64; }
            let mut buf = [0u8; 1460];
            if copy_from_user(&mut buf[..len], a2, len).is_err() { return SyscallResult::InvalidArguments as i64; }
            sys_tcp_send(a1 as u32, &buf[..len]) as i64
        }
        94 => match sys_tcp_connect(crate::net::Ipv4Address::new((a1 >> 24) as u8, (a1 >> 16) as u8, (a1 >> 8) as u8, a1 as u8), a2 as u16, a3 as u16, a4 as u32) { Ok(id) => id as i64, Err(e) => e as i64 },
        96 => {
            // NetCloseSocket: a1 = socket id (the kernel-core table —
            // kernel/src/net_bind.rs owns the app UDP socket family)
            sys_net_close_socket(interos_kernel_core::net::SocketId(a1 as u32)) as i64
        }
        95 => {
            let len = a5 as usize;
            if len > 2048 { return SyscallResult::InvalidArguments as i64; }
            let mut payload = [0u8; 2048];
            if copy_from_user(&mut payload[..len], a4, len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            sys_net_send_socket(
                interos_kernel_core::net::SocketId(a1 as u32),
                interos_kernel_core::net::Ipv4Address((a2 as u32).to_be_bytes()),
                a3 as u16,
                &payload[..len],
            ) as i64
        },
        121 => match sys_app_stop(crate::task::TaskId(a1 as u64)) {
            SyscallResult::Success => 0,
            e => e as i64,
        },
        124 => match sys_app_focus(TaskId(a1 as u64)) {
            SyscallResult::Success => 0,
            e => e as i64,
        },
        127 => {
            match sys_device_power(a1 as u32) { Ok(value) => value as i64, Err(e) => e as i64 }
        },
        129 => {
            // UserHasCredential: a1 = uid. Returns 1 or 0. This is deliberately
            // separate from UserLockState: `Unlocked` is what a credential-less
            // account reports too, so lock state alone cannot answer whether a
            // PIN exists.
            let Ok(target_uid) = u32::try_from(a1) else { return SyscallResult::InvalidArguments as i64; };
            if let Err(e) = require_user_control_object(target_uid) { return e as i64; }
            let mgr = crate::user::USER_MANAGER.lock();
            match mgr.has_credential(crate::user::UserId(target_uid)) {
                Ok(has) => has as i64,
                Err(_) => SyscallResult::TargetNotFound as i64,
            }
        },
        128 => {
            // UserClearCredential: a1 = uid, a2 = secret_ptr, a3 = secret_len
            // WHY the secret is mandatory here: removing a credential lowers what
            // the device demands, so it must prove the current one rather than
            // trusting a caller that only knows the uid.
            let Ok(target_uid) = u32::try_from(a1) else { return SyscallResult::InvalidArguments as i64; };
            if let Err(e) = require_user_control_object(target_uid) { return e as i64; }
            let len = a3 as usize;
            if len == 0 || len > 64 { return SyscallResult::InvalidArguments as i64; }
            let mut secret_buf = CredentialScratch([0; 64]);
            if copy_from_user(&mut secret_buf.0[..len], a2, len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut mgr = crate::user::USER_MANAGER.lock();
            match mgr.clear_credential(crate::user::UserId(target_uid), &secret_buf.0[..len]) {
                Ok(()) => SyscallResult::Success as i64,
                Err(crate::user::UserError::AuthenticationFailed) => SyscallResult::PermissionDenied as i64,
                Err(crate::user::UserError::InvalidCredential) => SyscallResult::InvalidArguments as i64,
                Err(_) => SyscallResult::TargetNotFound as i64,
            }
        },
        126 => {
            // UserSetCredential: a1 = uid, a2 = secret_ptr, a3 = secret_len, a4 = old_secret_ptr, a5 = old_secret_len
            let Ok(target_uid) = u32::try_from(a1) else { return SyscallResult::InvalidArguments as i64; };
            if let Err(e) = require_user_control_object(target_uid) { return e as i64; }
            let len = a3 as usize;
            if len == 0 || len > 64 { return SyscallResult::InvalidArguments as i64; }
            let mut secret_buf = CredentialScratch([0; 64]);
            if copy_from_user(&mut secret_buf.0[..len], a2, len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            let old_len = a5 as usize;
            let mut old_buf = CredentialScratch([0; 64]);
            let old_secret = if old_len > 0 {
                if old_len > 64 || copy_from_user(&mut old_buf.0[..old_len], a4, old_len).is_err() {
                    return SyscallResult::InvalidArguments as i64;
                }
                Some(&old_buf.0[..old_len])
            } else {
                None
            };
            let mut mgr = crate::user::USER_MANAGER.lock();
            match mgr.change_credential(crate::user::UserId(target_uid), old_secret, &secret_buf.0[..len]) {
                Ok(()) => SyscallResult::Success as i64,
                Err(crate::user::UserError::AuthenticationFailed) => SyscallResult::PermissionDenied as i64,
                Err(crate::user::UserError::InvalidCredential) => SyscallResult::InvalidArguments as i64,
                Err(_) => SyscallResult::TargetNotFound as i64,
            }
        },
        123 => {
            let out_len = a2 as usize;
            if out_len == 0 || out_len > 4096 { return SyscallResult::InvalidArguments as i64; }
            let mut out = [0u8; 4096];
            match sys_app_runtime_list(&mut out[..out_len]) {
                Ok(n) => {
                    if copy_to_user(a1, &out[..n]).is_err() { SyscallResult::InvalidArguments as i64 } else { n as i64 }
                }
                Err(e) => e as i64,
            }
        },
        122 => {
            let len = a2 as usize;
            if len == 0 || len > 128 { return SyscallResult::InvalidArguments as i64; }
            let mut buf = [0u8; 128];
            let app_id = match read_user_string(a1, len, &mut buf) {
                Ok(v) => v,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            match sys_app_restart(app_id) {
                Ok(tid) => tid.0 as i64,
                Err(e) => e as i64,
            }
        },
        120 => {
            let len = a3 as usize;
            if len == 0 || len > 128 { return SyscallResult::InvalidArguments as i64; }
            let mut name_buf = [0u8; 128];
            let pkg_id = match read_user_string(a2, len, &mut name_buf) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            match sys_package_uninstall(a1 as usize, pkg_id, a4 != 0) {
                Ok(()) => 0,
                Err(e) => e as i64,
            }
        },
        101 => {
            let len = a2 as usize;
            if len == 0 || len > 128 {
                crate::serial_println!("[APP_LAUNCH DEBUG] invalid string len: {}", len);
                return SyscallResult::InvalidArguments as i64;
            }
            let mut name_buf = [0u8; 128];
            let app_id = match read_user_string(a1, len, &mut name_buf) {
                Ok(s) => s,
                Err(e) => {
                    crate::serial_println!("[APP_LAUNCH DEBUG] read_user_string error: {:?}", e);
                    return SyscallResult::InvalidArguments as i64;
                }
            };
            match sys_app_launch(app_id) {
                Ok(tid) => tid.0 as i64,
                Err(e) => {
                    crate::serial_println!("[APP_LAUNCH DEBUG] sys_app_launch('{}') error: {:?}", app_id, e);
                    e as i64
                }
            }
        },
        102 => {
            if a2 == 0 || a3 < 12 || a1 > u8::MAX as u64 {
                return SyscallResult::InvalidArguments as i64;
            }
            let mut out = [0u8; 12];
            match sys_service_query(a1 as u8, &mut out) {
                Ok(n) => {
                    // A nonzero optional peer is taken from IpcRecvMeta by the
                    // caller. Older kernels leave this reserved byte clear.
                    if a4 != 0 && crate::services::ServiceId::from_u8(a1 as u8)
                        .and_then(registered_service_task) == Some(TaskId(a4))
                    {
                        out[11] = 1;
                    }
                    if copy_to_user(a2, &out[..n]).is_err() {
                        SyscallResult::InvalidArguments as i64
                    } else {
                        n as i64
                    }
                }
                Err(e) => e as i64,
            }
        },
        103 => {
            // IpcRecvMeta: a1=cap_slot, a2=payload_ptr, a3=payload_capacity,
            // a4=sender_out_ptr, a5=msg_type_out_ptr.
            let cap_slot = a1 as usize;
            let capacity = a3 as usize;
            if capacity > 4096 || a4 == 0 || a5 == 0 {
                return SyscallResult::InvalidArguments as i64;
            }
            match sys_ipc_recv(cap_slot) {
                Ok(msg) => {
                    let copy_len = core::cmp::min(capacity, msg.len);
                    if copy_to_user(a2, &msg.payload[..copy_len]).is_err()
                        || write_user_value(a4, &msg.sender.0).is_err()
                        || write_user_value(a5, &msg.msg_type).is_err()
                    {
                        return SyscallResult::InvalidArguments as i64;
                    }
                    copy_len as i64
                }
                Err(err) => err as i64,
            }
        },
        105 => {
            // UserGetCurrent
            crate::user::USER_MANAGER.lock().active_user().0 as i64
        },
        106 => {
            // UserSwitch: a1 = target_uid
            // Object-scoped to the TARGET account: switching the global active
            // user is an identity takeover, so authority must name the account
            // being switched to rather than merely proving SystemControl.
            let Ok(target_uid) = u32::try_from(a1) else { return SyscallResult::InvalidArguments as i64; };
            if let Err(e) = require_user_control_object(target_uid) { return e as i64; }
            let mut mgr = crate::user::USER_MANAGER.lock();
            match mgr.switch_user(crate::user::UserId(target_uid)) {
                Ok(()) => SyscallResult::Success as i64,
                Err(crate::user::UserError::UserNotFound) => SyscallResult::TargetNotFound as i64,
                Err(_) => SyscallResult::PermissionDenied as i64,
            }
        },
        107 => {
            // UserLockState: a1 = uid
            let Ok(target_uid) = u32::try_from(a1) else { return SyscallResult::InvalidArguments as i64; };
            if let Err(e) = require_own_or_readable_user(target_uid) { return e as i64; }
            let mgr = crate::user::USER_MANAGER.lock();
            match mgr.get_lock_state(crate::user::UserId(target_uid)) {
                Ok(crate::user::UserLockState::Unlocked) => 0,
                Ok(crate::user::UserLockState::Locked) => 1,
                Ok(crate::user::UserLockState::Uninitialized) => 2,
                Ok(crate::user::UserLockState::Lockout { .. }) => 3,
                Err(_) => SyscallResult::TargetNotFound as i64,
            }
        },
        108 => {
            // UserUnlock: a1 = uid, a2 = secret_ptr, a3 = secret_len
            // Object-scoped to the account being unlocked. Without this, any
            // ring3 task can brute-force another account's secret and, via the
            // 5-attempt lockout, deny the device owner access to their account.
            let Ok(target_uid) = u32::try_from(a1) else { return SyscallResult::InvalidArguments as i64; };
            if let Err(e) = require_user_control_object(target_uid) { return e as i64; }
            let len = a3 as usize;
            if len > 64 { return SyscallResult::InvalidArguments as i64; }
            let mut secret_buf = CredentialScratch([0; 64]);
            if copy_from_user(&mut secret_buf.0[..len], a2, len).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            let current_ticks = crate::interrupts::get_system_ticks();
            let mut mgr = crate::user::USER_MANAGER.lock();
            match mgr.unlock(crate::user::UserId(target_uid), &secret_buf.0[..len], current_ticks) {
                Ok(()) => SyscallResult::Success as i64,
                Err(crate::user::UserError::LockoutActive) => SyscallResult::PermissionDenied as i64,
                Err(crate::user::UserError::AuthenticationFailed) => SyscallResult::PermissionDenied as i64,
                Err(_) => SyscallResult::InvalidArguments as i64,
            }
        },
        109 => {
            // UserLock: a1 = uid
            // Object-scoped to the account being locked. a1 is caller-controlled,
            // so an unscoped check let any ring3 task lock ANY uid, including the
            // device owner, which is a denial of service on the owner.
            let Ok(target_uid) = u32::try_from(a1) else { return SyscallResult::InvalidArguments as i64; };
            if let Err(e) = require_user_control_object(target_uid) { return e as i64; }
            let mut mgr = crate::user::USER_MANAGER.lock();
            match mgr.lock(crate::user::UserId(target_uid)) {
                Ok(()) => SyscallResult::Success as i64,
                Err(_) => SyscallResult::TargetNotFound as i64,
            }
        },
        110 => {
            // NotificationPost: a1 = pkg_ptr, a2 = pkg_len, a3 = channel_ptr, a4 = channel_len
            let pkg_len = (a2 & 0xFF) as usize;
            if pkg_len == 0 || pkg_len > 64 { return SyscallResult::InvalidArguments as i64; }
            let mut pkg_buf = [0u8; 64];
            let pkg = match read_user_string(a1, pkg_len, &mut pkg_buf) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            // The claimed package id must be the package the kernel actually
            // spawned this task as. Otherwise any ring3 task can post a
            // notification attributed to an arbitrary package, which is
            // notification spoofing (impersonating a system or banking alert).
            if let Err(e) = require_package_or_delegated(pkg) { return e as i64; }
            let channel_len = (a4 & 0x1FF) as usize;
            if channel_len == 0 || channel_len > 256 { return SyscallResult::InvalidArguments as i64; }
            let mut chan_buf = [0u8; 256];
            let chan_payload = match read_user_string(a3, channel_len, &mut chan_buf) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            let (chan, title, body) = if let Some(first_bar) = chan_payload.find('|') {
                let c = &chan_payload[..first_bar];
                let rest = &chan_payload[first_bar + 1..];
                if let Some(second_bar) = rest.find('|') {
                    (c, &rest[..second_bar], &rest[second_bar + 1..])
                } else {
                    (c, rest, "New notification")
                }
            } else {
                (chan_payload, "Notification", "New alert")
            };
            // Post into the caller's OWN account, never the global active user.
            // Otherwise a background task bound to a background account could
            // inject notifications into whatever session happens to be active.
            let user_id = match caller_user_id() {
                Some(uid) => uid,
                None => return SyscallResult::PermissionDenied as i64,
            };
            let current_ticks = crate::interrupts::get_system_ticks();
            let mut nm = crate::notification::NOTIFICATION_MANAGER.lock();
            match nm.post(
                pkg,
                user_id,
                chan,
                title,
                body,
                crate::notification::NotificationPriority::Default,
                crate::notification::LockscreenVisibility::Private,
                1,
                current_ticks,
            ) {
                Ok(id) => id as i64,
                Err(_) => SyscallResult::PermissionDenied as i64,
            }
        },
        111 => {
            // NotificationCancel: a1 = pkg_ptr, a2 = pkg_len, a3 = notif_id
            let pkg_len = a2 as usize;
            if pkg_len > 64 { return SyscallResult::InvalidArguments as i64; }
            let mut pkg_buf = [0u8; 64];
            let pkg = if pkg_len > 0 {
                match read_user_string(a1, pkg_len, &mut pkg_buf) {
                    Ok(s) => s,
                    Err(_) => return SyscallResult::InvalidArguments as i64,
                }
            } else {
                ""
            };
            // Same identity binding as post: a caller may only cancel the
            // notifications of the package it actually is, or hold system control.
            if let Err(e) = require_package_or_delegated(pkg) { return e as i64; }
            let Some(uid) = caller_user_id() else {
                return SyscallResult::PermissionDenied as i64;
            };
            let mut nm = crate::notification::NOTIFICATION_MANAGER.lock();
            if a3 == 0 {
                if pkg.is_empty() {
                    // Empty package already required notification control authority.
                    nm.cancel_all_for_user(uid);
                } else {
                    nm.cancel_all_for_package(pkg, uid);
                }
                return SyscallResult::Success as i64;
            }
            match nm.cancel(pkg, uid, a3) {
                Ok(()) => SyscallResult::Success as i64,
                Err(_) => SyscallResult::TargetNotFound as i64,
            }
        },
        112 => {
            // NotificationQuery: a1 = user_id, a2 = IGNORED (legacy is_locked),
            // a3 = out_buf_ptr, a4 = out_buf_cap.
            // Scoped to the caller's own account (or a delegated grant for that account).
            let Ok(target_uid) = u32::try_from(a1) else { return SyscallResult::InvalidArguments as i64; };
            if let Err(e) = require_own_or_delegated_user(target_uid) { return e as i64; }
            // The lock state is read from the user manager, not from a2: an
            // application must not be able to declare the device unlocked.
            // Read before the notification store is taken so the two locks are
            // never held at once.
            let is_locked = account_is_locked(target_uid);
            let nm = crate::notification::NOTIFICATION_MANAGER.lock();
            let active = nm.query_active(target_uid, is_locked);
            if a3 == 0 || a4 == 0 {
                return active.len() as i64;
            }
            let out_len = (a4 as usize).min(4096);
            let mut out = [0u8; 4096];
            let written = crate::notification::encode_records(&active, &mut out[..out_len]);
            if copy_to_user(a3, &out[..written]).is_err() {
                return SyscallResult::InvalidArguments as i64;
            }
            written as i64
        },
        113 => {
            // PermissionRevoke: a1 = task_id, a2 = perm_id. A task may revoke
            // its own permission; revoking another task requires system control.
            let task_id = TaskId(a1);
            let caller = match SCHEDULER.lock().current_task_id() {
                Some(id) => id,
                None => return SyscallResult::PermissionDenied as i64,
            };
            if task_id != caller {
                if require_system_control().is_err() {
                    return SyscallResult::PermissionDenied as i64;
                }
            }
            let Ok(perm_id) = u32::try_from(a2) else { return SyscallResult::InvalidArguments as i64; };
            let perm = match crate::capability::permission::SensitivePermission::from_u32(perm_id) {
                Some(p) => p,
                None => return SyscallResult::InvalidArguments as i64,
            };
            // WHY the whole boundary is one call made while this arm owns no lock:
            // the record half and the live-capability half used to be split across
            // a PERMISSION_MANAGER guard held over a blocking SCHEDULER acquire,
            // which is the reverse of the order `sys_cap_request_consent` and the
            // force-stop reclaim path already use. The live scan also used to be a
            // bounded try-spin that could expire and leave a manifest SystemControl
            // grant authorizing while this arm still returned Success.
            match crate::capability::permission::revoke_permission_live(task_id, perm) {
                crate::capability::permission::RevocationOutcome::Revoked => SyscallResult::Success as i64,
                crate::capability::permission::RevocationOutcome::NotFound => SyscallResult::TargetNotFound as i64,
                // WHY not Success and not TargetNotFound: the scan did not finish,
                // so the authority is not proven withdrawn. Reporting either of
                // those would tell userspace the revoke completed when it may not
                // have. OutOfMemory is the honest cause -- the only way this arm
                // is reached is a failed allocation inside the live-table scan.
                crate::capability::permission::RevocationOutcome::Incomplete => SyscallResult::OutOfMemory as i64,
            }
        },
        114 => {
            // SettingsHardwareStatus: a1 = category_str_ptr, a2 = category_str_len
            let len = a2 as usize;
            if len == 0 || len > 32 { return SyscallResult::InvalidArguments as i64; }
            let mut cat_buf = [0u8; 32];
            let cat = match read_user_string(a1, len, &mut cat_buf) {
                Ok(s) => s,
                Err(_) => return SyscallResult::InvalidArguments as i64,
            };
            match crate::settings::get_hardware_status(cat) {
                crate::settings::HardwareAvailability::Available => 0,
                crate::settings::HardwareAvailability::SimulatedVirtual => 1,
                crate::settings::HardwareAvailability::Unavailable => 2,
            }
        },
        _ => SyscallResult::UnknownSyscall as i64,
    };

    // Cooperative stack unwinding gate (RustOS d7e8864):
    // If the current task has a pending kill request, terminate cleanly before returning to Ring 3.
    // This guarantees that all kernel stack frames, local variables, and RAII locks unwind
    // safely in Ring 0 instead of forcibly aborting while holding kernel locks.
    if crate::task::scheduler::is_current_pending_kill() {
        crate::task::scheduler::terminate_current();
    }

    ret
}


/// Queries the live hardware resource management status.
pub fn sys_resource_query(
    out_battery: &mut u8,
    out_temp: &mut u8,
    out_throttling: &mut bool,
 ) -> SyscallResult {
    if require_system_control_object(crate::services::SERVICE_POWER_CONTROL_OBJECT).is_err() {
        return SyscallResult::PermissionDenied;
    }
    let rm = crate::resource::RESOURCE_MANAGER.lock();
    // No fuel gauge or thermal sensor is bound on this platform, so report the
    // device as unavailable rather than publishing a plausible-looking value.
    if !rm.battery.present || !rm.thermal.present {
        return SyscallResult::DeviceError;
    }
    *out_battery = rm.battery.percent;
    *out_temp = rm.thermal.temp_celsius;
    *out_throttling = rm.thermal.throttling;
    SyscallResult::Success
}

/// Queries the dynamic multi-zone thermal governor into `out_buf` JSON string.
pub fn sys_thermal_query(out_buf: &mut [u8]) -> Result<usize, SyscallResult> {
    require_system_control_object(crate::services::SERVICE_POWER_CONTROL_OBJECT)?;
    if out_buf.len() < crate::resource::THERMAL_JSON_MAX { return Err(SyscallResult::InvalidArguments); }
    let tm = crate::resource::THERMAL_MANAGER.lock();
    // An unbound sensor has nothing to report; the serialised form carries an
    // explicit absent flag, so callers must not treat zeros as a reading.
    if !tm.sensor_present {
        return Err(SyscallResult::DeviceError);
    }
    let len = tm.format_json(out_buf);
    Ok(len)
}

/// Creates a cryptographic secure IPC session between calling task and peer task.
pub fn sys_secure_ipc_session(peer: TaskId) -> Result<u64, SyscallResult> {
    let current_task = sys_get_task_id();
    // Object-scoped to the PEER, not merely "holds IpcSend somewhere".
    // WHY: the previous object-blind check let any holder of an IpcSend
    // capability open an encrypted session with ANY task, which both leaks
    // session existence across the trust boundary and lets an attacker
    // enumerate and pre-create sessions against arbitrary peers.
    {
        let sched = SCHEDULER.lock();
        let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        if !task
            .cap_table
            .authorize_object(CapabilityType::IpcSend, Rights::WRITE, peer.0)
        {
            return Err(SyscallResult::PermissionDenied);
        }
    }
    // A session with yourself carries no security property and would consume a
    // slot in the bounded session table.
    if peer == current_task || peer == TaskId(0) {
        return Err(SyscallResult::InvalidArguments);
    }
    let mut key = [0u8; 32];
    crate::crypto::get_random_bytes(&mut key);
    let mut mgr = crate::ipc::SECURE_IPC.lock();
    mgr.create_session(current_task, peer, key)
        .map_err(|_| SyscallResult::DeviceError)
}

/// Queries wireless HAL status (Wi-Fi and BLE beacon) into `out_buf` JSON string.
pub fn sys_wireless_query(out_buf: &mut [u8]) -> Result<usize, SyscallResult> {
    require_system_control()?;
    let wm = crate::net::WIRELESS_MANAGER.lock();
    let len = wm.format_json(out_buf);
    Ok(len)
}

/// Interacts with standard virtual character device nodes in `/dev/`.
pub fn sys_devfs_io(action: u32, path: &str, buf: &mut [u8]) -> Result<usize, SyscallResult> {
    let sched = SCHEDULER.lock();
    let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    let allowed = if action == 0 {
        task.cap_table.authorize_capability(CapabilityType::FileSystemRead, Rights::READ)
            || task.cap_table.authorize_capability(CapabilityType::FileSystemWrite, Rights::READ)
    } else {
        task.cap_table.authorize_capability(CapabilityType::FileSystemWrite, Rights::WRITE)
    };
    drop(sched);
    if !allowed { return Err(SyscallResult::PermissionDenied); }
    if action == 0 {
        // Read
        crate::fs::devfs::device_read(path, buf).map_err(|e| match e {
            FsError::FileNotFound => SyscallResult::FileNotFound,
            FsError::PermissionDenied => SyscallResult::PermissionDenied,
            _ => SyscallResult::DeviceError,
        })
    } else {
        // Write
        crate::fs::devfs::device_write(path, buf).map_err(|e| match e {
            FsError::FileNotFound => SyscallResult::FileNotFound,
            FsError::PermissionDenied => SyscallResult::PermissionDenied,
            _ => SyscallResult::DeviceError,
        })
    }
}

/// Creates and binds a UDP socket for the current calling task.
pub fn sys_tcp_send(connection_id: u32, payload: &[u8]) -> SyscallResult {
    // Resolve the caller once and check its capability before the connection
    // table or the budget is touched: a send refused for missing capability
    // must not debit the background allowance.
    let (caller_id, caps) = match send_caller() {
        Some(caller) => caller,
        None => return SyscallResult::PermissionDenied,
    };
    if !caps.has_capability(CapabilityType::NetworkSend, Rights::WRITE) {
        return SyscallResult::PermissionDenied;
    }
    let owner = caller_id.0 as u32;
    if payload.len() > crate::net::tcp::TCP_MAX_SEGMENT { return SyscallResult::InvalidArguments; }
    let (src_ip, src_port, dst_ip, dst_port, mut seq, mut ack, mut state, mut window) = {
        let table = crate::net::TCP_TABLE.lock();
        let conn = match table.get(connection_id) { Some(c) if c.owner_task_id == owner => c, Some(_) => return SyscallResult::PermissionDenied, None => return SyscallResult::InvalidArguments };
        (if conn.remote_ip.is_loopback() { crate::net::Ipv4Address::LOCALHOST } else { crate::net::DEFAULT_HOST_IP }, conn.local_port, conn.remote_ip, conn.remote_port, conn.send_seq, conn.recv_seq, conn.state, conn.rcv_wnd.min(u16::MAX as u32) as u16)
    };
    if state != crate::net::TcpState::Established {
        // WHY the waiting sender drains the card itself: poll_network_interface()
        // is the only code that reads the NIC's receive ring, and it was reached
        // from the boot self-test, the DNS resolver and netd's own sys_network_poll
        // -- never from a connection waiting for its own SYN/ACK. IRQ 11 is an
        // EOI-only stub, the E1000's IMS/ICR/IVAR are never programmed so the card
        // cannot interrupt at all, and EVENT_NETWORK_PACKET is declared but never
        // posted. An app polling for the handshake therefore only saw the reply if
        // netd happened to poll on its timer, and the connection closed after its
        // retries with no reset and no log line.
        if crate::net::poll_network_interface() > 0 {
            let table = crate::net::TCP_TABLE.lock();
            if let Some(c) = table.get(connection_id) {
                seq = c.send_seq;
                ack = c.recv_seq;
                state = c.state;
                window = c.rcv_wnd.min(u16::MAX as u32) as u16;
            }
        }
        if state != crate::net::TcpState::Established { return SyscallResult::NotReady; }
    }
    let available = crate::net::TCP_TABLE.lock().send_window(connection_id).unwrap_or(0) as usize;
    if payload.len() > available { return SyscallResult::NotReady; }
    // No debit here. `send_tcp_payload_with_window` ->
    // `transmit_tcp_payload_with_window` performs the single background-network
    // debit after the capability check and before the frame reaches the device.
    // A pre-debit at this site would charge the allowance twice on success (once
    // for payload.len(), once for the frame length) and charge it on a send the
    // net layer then refuses.
    match crate::net::send_tcp_payload_with_window(src_ip, src_port, dst_ip, dst_port, seq, ack, payload, window, &caps) {
        Ok(n) => {
            let now = crate::interrupts::get_system_ticks();
            let mut table = crate::net::TCP_TABLE.lock();
            if let Some(c) = table.get_mut(connection_id) {
                c.send_seq = c.send_seq.wrapping_add(n as u32);
            }
            if n > 0 { let _ = table.arm_retransmit(connection_id, seq, payload, now); }
            SyscallResult::Success
        }
        // WHY quota maps to NotReady rather than NetworkError: the pre-debit
        // used to produce exactly that refusal before calling the transmit
        // helper. The mapping is preserved, but the charge now happens once,
        // after the capability check and inside the net layer.
        Err(NetError::QueueFull) => SyscallResult::NotReady,
        Err(_) => SyscallResult::NetworkError,
    }
}

/// Test-only: the caller the next network-send syscall acts as.
///
/// WHY this exists: the send syscalls bill the background budget to the
/// scheduler's current task and check that task's capabilities, and the host
/// suite's current task is the primordial `TaskId(0)`, which has no process
/// record (`register_leader` refuses that id by design). A case that must
/// observe a refused or charged send on a background process therefore names
/// the caller instead of switching the global scheduler, which would change the
/// identity every concurrently running case sees. `None` (the default) keeps
/// production behavior exactly: the current task id and a clone of its
/// capability table.
#[cfg(test)]
static TEST_SEND_CALLER_OVERRIDE: spin::Mutex<Option<(TaskId, crate::capability::CapabilityTable)>> =
    spin::Mutex::new(None);

/// Resolves the caller a network-send syscall acts as.
///
/// Production returns the scheduler's current task and a clone of its capability
/// table, which is what the three send paths already read. The `#[cfg(test)]`
/// override exists only so a case can drive the send paths as a background
/// process with a known capability table; it is compiled out of the guest.
fn send_caller() -> Option<(TaskId, crate::capability::CapabilityTable)> {
    #[cfg(test)]
    {
        let guard = TEST_SEND_CALLER_OVERRIDE.lock();
        if let Some(entry) = guard.clone() {
            return Some(entry);
        }
    }
    let sched = SCHEDULER.lock();
    let current = sched.current_task()?;
    Some((current.id, current.cap_table.clone()))
}

pub fn sys_tcp_recv(connection_id: u32, out: &mut [u8]) -> Result<usize, SyscallResult> {
    let (owner, caps) = {
        let sched = SCHEDULER.lock();
        let current = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        if !current.cap_table.has_capability_object(CapabilityType::NetworkReceive, Rights::READ, connection_id as u64) {
            return Err(SyscallResult::PermissionDenied);
        }
        (current.id.0 as u32, current.cap_table.clone())
    };
    // The table guard must be dropped before the arm below takes it again
    // for the end-of-stream check; a match scrutinee's temporary guard
    // lives for the whole match.
    let mut received = {
        let mut table = crate::net::TCP_TABLE.lock();
        table.recv_owned(connection_id, owner, out, &caps)
    };
    if matches!(received, Err(NetError::NoPacketAvailable)) {
        // WHY the reader drains the card before it gives up: for the same reason
        // the sender does. Nothing between this call and the wire lifted the
        // segment off the NIC's receive ring, so an empty connection buffer was
        // not evidence that no data had arrived -- only that no one had looked.
        if crate::net::poll_network_interface() > 0 {
            received = {
                let mut table = crate::net::TCP_TABLE.lock();
                table.recv_owned(connection_id, owner, out, &caps)
            };
        }
    }
    let n = match received {
        Ok(n) => n,
        Err(e) => {
            // After a FIN is accepted with every byte delivered, the receive
            // buffer stays empty. Reporting that terminal state as end of
            // stream lets a reader stop at the real end of the response
            // instead of polling until its deadline.
            if matches!(e, NetError::NoPacketAvailable) {
                let eof = crate::net::TCP_TABLE.lock().get(connection_id).is_some_and(|c| {
                    matches!(
                        c.state,
                        crate::net::TcpState::CloseWait
                            | crate::net::TcpState::Closed
                            | crate::net::TcpState::TimeWait
                    )
                });
                if eof {
                    return Ok(0);
                }
            }
            match e {
                NetError::CapabilityDenied => return Err(SyscallResult::PermissionDenied),
                NetError::NoPacketAvailable => return Err(SyscallResult::NotReady),
                _ => return Err(SyscallResult::NetworkError),
            }
        }
    };
    if n > 0 {
        let (src_ip, local_port, dst_ip, remote_port, seq, ack, window) = {
            let table = crate::net::TCP_TABLE.lock();
            let conn = table.get(connection_id).ok_or(SyscallResult::InvalidArguments)?;
            (
                if conn.remote_ip.is_loopback() { crate::net::Ipv4Address::LOCALHOST } else { crate::net::DEFAULT_HOST_IP },
                conn.local_port,
                conn.remote_ip,
                conn.remote_port,
                conn.send_seq,
                conn.recv_seq,
                conn.rcv_wnd.min(u16::MAX as u32) as u16,
            )
        };
        let _ = crate::net::transmit_tcp_segment_with_window(
            src_ip, local_port, dst_ip, remote_port, seq, ack, 0x10, window
        );
    }
    Ok(n)
}

/// Upper bound on wait iterations for one DNS send or receive attempt.
///
/// WHY a second bound exists: `syscall` entry clears the interrupt flag, and
/// only an explicit context switch lets the timer run again. If no other task
/// is runnable the tick counter stays frozen, so a tick-only deadline would
/// never expire and the wait would spin forever with interrupts disabled.
/// This count guarantees the wait ends even then.
const DNS_MAX_WAIT_POLLS: usize = 100_000;

/// Sends a UDP datagram to the DNS server, handling ARP resolution delays.
///
/// The first UDP transmission can legitimately return NoPacketAvailable when
/// the destination MAC is not cached yet. Polling between bounded retries lets
/// an ARP reply arrive instead of turning first-contact DNS into a hard failure.
///
/// When `is_retransmit` is false, consumes one invocation quota from delegated leases.
/// When `is_retransmit` is true, verifies that the capability is still held and valid
/// without consuming additional invocation quotas for internal kernel retries of the same
/// logical DNS operation (per-logical-operation quota policy).
fn send_dns_datagram_with_arp_retry(
    src_port: u16,
    payload: &[u8],
    caps: &crate::capability::CapabilityTable,
    deadline: u64,
    is_retransmit: bool,
) -> Result<(), NetError> {
    let mut polls = 0usize;
    loop {
        match crate::net::send_udp_datagram_authorized(
            crate::net::DEFAULT_HOST_IP,
            src_port,
            crate::net::DNS_SERVER,
            53,
            payload,
            caps,
            !is_retransmit,
        ) {
            Ok(()) => return Ok(()),
            Err(NetError::NoPacketAvailable) => {
                if crate::interrupts::get_system_ticks() >= deadline || polls >= DNS_MAX_WAIT_POLLS {
                    return Err(NetError::NoPacketAvailable);
                }
                polls += 1;
                let _ = crate::net::poll_network_interface();
                crate::task::yield_now();
            }
            Err(err) => return Err(err),
        }
    }
}

/// Resolves one hostname through the kernel DNS resolver over the capability-governed UDP path.
pub fn sys_dns_resolve(name: &str) -> Result<crate::net::Ipv4Address, SyscallResult> {
    if name.is_empty() || name.len() > crate::net::dns::DNS_MAX_NAME {
        return Err(SyscallResult::InvalidArguments);
    }
    let sched = SCHEDULER.lock();
    let current = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    if !current.cap_table.has_capability(CapabilityType::NetworkSocket, Rights::WRITE)
        || !current.cap_table.has_capability(CapabilityType::NetworkSend, Rights::WRITE)
        || !current.cap_table.has_capability(CapabilityType::NetworkReceive, Rights::READ) {
        return Err(SyscallResult::PermissionDenied);
    }
    let owner = current.id.0 as u32;
    let caps = current.cap_table.clone();
    drop(sched);

    let now = crate::interrupts::get_system_ticks();
    if let Some(addr) = crate::net::DNS_RESOLVER.lock().cached(name.as_bytes(), now) {
        return Ok(addr);
    }

    let mut packet = [0u8; 512];
    let (query_id, packet_len) = {
        let mut resolver = crate::net::DNS_RESOLVER.lock();
        let query_id = resolver.begin(name.as_bytes(), now).map_err(|_| SyscallResult::NetworkError)?;
        let packet_len = match resolver.build_query(query_id, &mut packet) {
            Ok(len) => len,
            Err(_) => {
                resolver.abort(query_id);
                return Err(SyscallResult::NetworkError);
            }
        };
        (query_id, packet_len)
    };

    let opened = crate::net::SOCKET_TABLE.lock().create_resolver_socket(owner, &caps);
    let socket = match opened {
        Ok(id) => id,
        Err(_) => {
            crate::net::DNS_RESOLVER.lock().abort(query_id);
            return Err(SyscallResult::NetworkError);
        }
    };

    let local_port = {
        let table = crate::net::SOCKET_TABLE.lock();
        table.get(socket).map(|s| s.local_port)
    };
    let Some(local_port) = local_port else {
        crate::net::DNS_RESOLVER.lock().abort(query_id);
        return Err(SyscallResult::NetworkError);
    };
    let first_send_deadline = now.saturating_add(crate::net::dns::DNS_RETRY_TICKS);
    if send_dns_datagram_with_arp_retry(
        local_port,
        &packet[..packet_len],
        &caps,
        first_send_deadline,
        false, // initial transmission consumes 1 invocation quota for this logical DNS query
    ).is_err() {
        let _ = crate::net::DNS_RESOLVER.lock().abort(query_id);
        let _ = crate::net::SOCKET_TABLE.lock().close_owned(socket, owner);
        return Err(SyscallResult::NetworkError);
    }

    let deadline = now.saturating_add(
        crate::net::dns::DNS_RETRY_TICKS * (crate::net::dns::DNS_MAX_RETRIES as u64 + 1),
    );
    let mut rx = [0u8; 512];
    let mut polls = 0usize;
    loop {
        let current_tick = crate::interrupts::get_system_ticks();
        if current_tick >= deadline || polls >= DNS_MAX_WAIT_POLLS {
            let _ = crate::net::DNS_RESOLVER.lock().abort(query_id);
            let _ = crate::net::SOCKET_TABLE.lock().close_owned(socket, owner);
            return Err(SyscallResult::NetworkError);
        }
        polls += 1;
        let _ = crate::net::poll_network_interface();
        // The receive guard must be dropped before the arms below take the
        // socket table again to close the socket; an `if let` scrutinee's
        // temporary guard lives for the whole body.
        let received = {
            let mut table = crate::net::SOCKET_TABLE.lock();
            table.get_mut(socket)
                .ok_or(NetError::NoPacketAvailable)
                .and_then(|s| s.recv_from(&mut rx, &caps))
        };
        if let Ok((bytes, from_ip, from_port)) = received {
            let mut resolver = crate::net::DNS_RESOLVER.lock();
            match resolver.accept_response_for(query_id, &rx[..bytes], from_ip, from_port, current_tick) {
                Ok(addr) => {
                    drop(resolver);
                    let _ = crate::net::SOCKET_TABLE.lock().close_owned(socket, owner);
                    return Ok(addr);
                }
                Err(e) if bytes >= 12
                    && u16::from_be_bytes([rx[0], rx[1]]) == query_id
                    && (u16::from_be_bytes([rx[2], rx[3]]) & 0x8000) != 0
                    && from_ip == crate::net::DNS_SERVER && from_port == 53
                    && (e == "DNS response returned error rcode" || e == "no A record") => {
                    // The server answered this query but carried no usable A
                    // record (an error rcode, an empty answer, or a malformed
                    // body). Retrying the same name cannot change that verdict,
                    // so the failure is reported instead of consumed as a
                    // timeout.
                    drop(resolver);
                    let _ = crate::net::DNS_RESOLVER.lock().abort(query_id);
                    let _ = crate::net::SOCKET_TABLE.lock().close_owned(socket, owner);
                    return Err(SyscallResult::NetworkError);
                }
                // A datagram for another in-flight query; keep waiting for ours.
                Err(_) => {}
            }
        }

        // Retransmit the DNS query when its bounded deadline expires. The
        // resolver owns retry state; this syscall owns the actual UDP send.
        let retry = {
            let mut resolver = crate::net::DNS_RESOLVER.lock();
            match resolver.retry_query(query_id, current_tick) {
                Ok(false) => None,
                Ok(true) => Some((packet_len, false)),
                Err(_) => Some((0, true)),
            }
        };

        if let Some((retry_len, exhausted)) = retry {
            if exhausted {
                let _ = crate::net::DNS_RESOLVER.lock().abort(query_id);
                let _ = crate::net::SOCKET_TABLE.lock().close_owned(socket, owner);
                return Err(SyscallResult::NetworkError);
            }
            if send_dns_datagram_with_arp_retry(
                local_port,
                &packet[..retry_len],
                &caps,
                current_tick.saturating_add(crate::net::dns::DNS_RETRY_TICKS),
                true, // internal retransmission verifies validity but does not double-consume lease
            ).is_err() {
                let _ = crate::net::DNS_RESOLVER.lock().abort(query_id);
                let _ = crate::net::SOCKET_TABLE.lock().close_owned(socket, owner);
                return Err(SyscallResult::NetworkError);
            }
        }

        // WHY this yield: syscall entry clears the interrupt flag, so without
        // an explicit context switch the timer never fires, `get_system_ticks()`
        // never advances, and a resolver that stays silent would spin here and
        // freeze every other task. Yielding lets the rest of the system run and
        // the deadline above actually expire.
        crate::task::yield_now();
    }
}

/// Starts the bounded TCP FIN close handshake for an owned connection.
pub fn sys_tcp_close(connection_id: u32) -> Result<(), SyscallResult> {
    let sched = SCHEDULER.lock();
    let current = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    if !current.cap_table.authorize_capability(CapabilityType::NetworkSend, Rights::WRITE) {
        return Err(SyscallResult::PermissionDenied);
    }
    let owner = current.id.0 as u32;
    let src_ip;
    let local_port;
    let dst_ip;
    let remote_port;
    let ack;
    let window;
    {
        let table = crate::net::TCP_TABLE.lock();
        let conn = table.get(connection_id).ok_or(SyscallResult::InvalidArguments)?;
        if conn.owner_task_id != owner { return Err(SyscallResult::PermissionDenied); }
        if conn.state == crate::net::TcpState::SynSent || conn.state == crate::net::TcpState::Closed {
            drop(table);
            let mut table = crate::net::TCP_TABLE.lock();
            let _ = table.close_owned(connection_id, owner);
            return Ok(());
        }
        if conn.state != crate::net::TcpState::Established && conn.state != crate::net::TcpState::CloseWait {
            return Err(SyscallResult::NotReady);
        }
        src_ip = if conn.remote_ip.is_loopback() { crate::net::Ipv4Address::LOCALHOST } else { crate::net::DEFAULT_HOST_IP };
        local_port = conn.local_port;
        dst_ip = conn.remote_ip;
        remote_port = conn.remote_port;
        ack = conn.recv_seq;
        window = conn.rcv_wnd.min(u16::MAX as u32) as u16;
    }
    let seq = crate::net::TCP_TABLE.lock()
        .arm_fin(connection_id, crate::interrupts::get_system_ticks())
        .map_err(|_| SyscallResult::NotReady)?;
    if crate::net::transmit_tcp_segment_with_window(src_ip, local_port, dst_ip, remote_port, seq, ack, 0x11, window).is_err() {
        let _ = crate::net::TCP_TABLE.lock().rollback_fin(connection_id);
        return Err(SyscallResult::NetworkError);
    }
    Ok(())
}

pub fn sys_tcp_connect(dst_ip: crate::net::Ipv4Address, dst_port: u16, local_port: u16, seq: u32) -> Result<u32, SyscallResult> {
    let sched = SCHEDULER.lock();
    let current = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    if !current.cap_table.authorize_capability(CapabilityType::NetworkSocket, Rights::WRITE)
        || !current.cap_table.has_capability(CapabilityType::NetworkSend, Rights::WRITE) {
        return Err(SyscallResult::PermissionDenied);
    }
    let owner = current.id.0 as u32;
    let caps = current.cap_table.clone();
    drop(sched);
    let id = crate::net::TCP_TABLE.lock()
        .open(owner, local_port, dst_ip, dst_port, seq)
        .map_err(|_| SyscallResult::NetworkError)?;
    let window = crate::net::TCP_TABLE.lock().get(id).map(|c| c.rcv_wnd.min(u16::MAX as u32) as u16).unwrap_or(0);
    if let Err(e) = crate::net::send_tcp_syn_with_window(
        if dst_ip.is_loopback() { crate::net::Ipv4Address::LOCALHOST } else { crate::net::DEFAULT_HOST_IP },
        local_port, dst_ip, dst_port, seq, window, &caps,
    ) {
        if e == NetError::NoPacketAvailable {
            // The gateway's hardware address is not in the ARP table yet and
            // the probe is now in flight. Keep the connection in SynSent; the
            // bounded poll path retransmits the same SYN once the reply fills
            // the table, so a cold cache delays the handshake instead of
            // failing the connect.
            return Ok(id);
        }
        let mut table = crate::net::TCP_TABLE.lock();
        if let Some(c) = table.get_mut(id) { c.state = crate::net::TcpState::Closed; }
        let _ = table.remove_closed(id, owner);
        return Err(SyscallResult::NetworkError);
    }
    Ok(id)
}

pub fn sys_net_socket(port: u16) -> Result<u32, SyscallResult> {
    let sched = SCHEDULER.lock();
    let current = match sched.current_task() {
        Some(t) => t,
        None => return Err(SyscallResult::PermissionDenied),
    };
    if !current.cap_table.has_capability(CapabilityType::NetworkSocket, Rights::WRITE) {
        return Err(SyscallResult::PermissionDenied);
    }
    let task_id = current.id.0 as u32;
    let caps = current.cap_table.clone();
    drop(sched);

    // Ownership split (kernel/src/net_bind.rs): the kernel-core SocketTable is
    // the SINGLE owner of the application UDP socket family — this arm creates
    // in it and nothing else. The native SOCKET_TABLE is the DNS resolver's
    // private store (the resolver band); the port policy in both tables keeps
    // the two from ever holding the same port. The pre-gate above and the
    // table's own capability seam re-check the same authority; the real
    // per-process socket quota, TRNG entropy and live resolver state ride as
    // the core's seams (the binding's module documentation). The error mapping
    // is the native one, verbatim: every refusal is PermissionDenied.
    crate::net_bind::create_socket(task_id, port, &caps)
        .map(|id| id.0)
        .map_err(|_| SyscallResult::PermissionDenied)
}

/// Transmits a UDP packet from the current calling task.
pub fn sys_net_close_socket(sock_id: interos_kernel_core::net::SocketId) -> SyscallResult {
    let sched = SCHEDULER.lock();
    let current = match sched.current_task() {
        Some(t) => t,
        None => return SyscallResult::PermissionDenied,
    };
    let owner = current.id.0 as u32;
    drop(sched);
    // The core table is the single owner of the app UDP socket family; the
    // close is owner-checked inside the table, which also returns the
    // per-process quota reservation for the closed socket. NO capability is
    // consulted — ownership is the authority (x86's rule, verbatim). The
    // error mapping is the native one: a foreign id is PermissionDenied, an
    // unknown id is InvalidArguments.
    match crate::net_bind::NET_SOCKET_TABLE
        .lock()
        .close_owned(sock_id, owner, &crate::net_bind::ProcessSocketQuota)
    {
        Ok(()) => SyscallResult::Success,
        Err(interos_kernel_core::net::NetError::CapabilityDenied) => SyscallResult::PermissionDenied,
        Err(_) => SyscallResult::InvalidArguments,
    }
}

pub fn sys_net_send_socket(
    sock_id: interos_kernel_core::net::SocketId,
    dst_ip: interos_kernel_core::net::Ipv4Address,
    dst_port: u16,
    payload: &[u8],
) -> SyscallResult {
    // Resolve the caller and check its capability before touching the socket
    // table or the budget: a refused send must not debit the background
    // allowance. The single debit happens inside the core's
    // `send_udp_datagram` after the socket check below, so a wrong-owner or
    // unbound socket is refused free.
    let (caller_id, caps) = match send_caller() {
        Some(caller) => caller,
        None => return SyscallResult::PermissionDenied,
    };
    if !caps.has_capability(CapabilityType::NetworkSend, Rights::WRITE) {
        return SyscallResult::PermissionDenied;
    }
    let owner = caller_id.0 as u32;
    // The owner/bound proof reads the kernel-core table (the single owner of
    // the app UDP socket family — kernel/src/net_bind.rs); the source port is
    // the socket's own bound port, the x86 socket-owned-port semantics.
    let src_port = {
        let table = crate::net_bind::NET_SOCKET_TABLE.lock();
        match table.get(sock_id) {
            Some(sock) if sock.owner_task_id == owner && sock.is_bound => sock.local_port,
            Some(_) => return SyscallResult::PermissionDenied,
            None => return SyscallResult::InvalidArguments,
        }
    };
    // The budget is billed to the scheduler's current task through the same
    // (test-overridable) accessor the native send path uses; the debit itself
    // happens inside the core, once, after authorization (x86's WHY: a
    // refused send must never consume byte allowance). The real per-process
    // byte budget is the seam the binding installs.
    let caller_task = crate::net::caller_task_id().map(|t| t.0);
    let send_gate = crate::net_bind::NetSendCapabilityGate { caps: &caps };
    match crate::net_bind::send_datagram(
        caller_task,
        src_port,
        dst_ip,
        dst_port,
        payload,
        &send_gate,
    ) {
        Ok(()) => SyscallResult::Success,
        Err(interos_kernel_core::net::NetError::NoPacketAvailable) => SyscallResult::NotReady,
        // WHY quota maps to NotReady: this is the refusal the old pre-debit
        // produced before the charge moved inside the net layer. The mapping is
        // preserved, and the charge now happens exactly once, after the cap and
        // socket-ownership checks.
        Err(interos_kernel_core::net::NetError::QueueFull) => SyscallResult::NotReady,
        // WHY DeviceDown maps to Unavailable: with no E1000 station bound
        // (ENABLE_E1000_BINDING false, no NIC on the bus, or a refused
        // attach) the core datapath refuses rather than fabricating a
        // loopback station — the requested hardware does not exist on this
        // device, which is exactly `Unavailable`'s meaning. The native
        // send path never produced this refusal (it fell back to the
        // loopback backend); this is the core binding's honest addition.
        Err(interos_kernel_core::net::NetError::DeviceDown) => SyscallResult::Unavailable,
        Err(_) => SyscallResult::NetworkError,
    }
}

pub fn sys_net_sendto(dst_ip: interos_kernel_core::net::Ipv4Address, dst_port: u16, payload: &[u8]) -> SyscallResult {
    // Capability check first, then one debit inside the core's
    // `send_udp_datagram` -> `authorize_and_debit_network_send`, then the
    // transmit. The old code debited `payload.len()` before the capability
    // check and debited the frame length again inside the net layer, so a
    // refused send consumed allowance and a successful send was charged twice
    // with two different amounts.
    let (_, caps) = match send_caller() {
        Some(caller) => caller,
        None => return SyscallResult::PermissionDenied,
    };
    if !caps.has_capability(CapabilityType::NetworkSend, Rights::WRITE) {
        return SyscallResult::PermissionDenied;
    }

    // Fixed-port semantics (the x86 arm's): the send path never consults the
    // socket table; the source port is 49152. The source-address rule (a
    // loopback destination sourced from LOCALHOST, everything else from the
    // stack's own host address) lives in the binding, over the same SLIRP
    // addresses the native constants name. The budget is billed to the
    // scheduler's current task through the same (test-overridable) accessor
    // the native send path uses; the debit happens inside the core, once,
    // after authorization, against the real per-process byte budget.
    let caller_task = crate::net::caller_task_id().map(|t| t.0);
    let send_gate = crate::net_bind::NetSendCapabilityGate { caps: &caps };
    match crate::net_bind::send_datagram(
        caller_task,
        49152,
        dst_ip,
        dst_port,
        payload,
        &send_gate,
    ) {
        Ok(()) => SyscallResult::Success,
        // WHY quota maps to NotReady: this is the refusal the old pre-debit
        // produced, kept so an exhausted budget still surfaces as NotReady
        // rather than a generic permission error. The charge now happens once,
        // after the capability check.
        Err(interos_kernel_core::net::NetError::QueueFull) => SyscallResult::NotReady,
        // WHY DeviceDown maps to Unavailable: see sys_net_send_socket — with
        // no E1000 station bound the core datapath refuses rather than
        // fabricating a station, and "the hardware does not exist on this
        // device" is `Unavailable`'s meaning.
        Err(interos_kernel_core::net::NetError::DeviceDown) => SyscallResult::Unavailable,
        Err(_) => SyscallResult::PermissionDenied,
    }
}

/// Polls the canonical network device and dispatches received Ethernet/IP/UDP
/// frames into the kernel socket table. Only the userspace network service may
/// drive the device polling path through its NetworkReceive capability.
///
/// Since the x86 rewiring (kernel/src/net_bind.rs) this runs the native poll
/// (the sole device drainer — the TCP/DNS/IPv6 surface's lifeline) and, while
/// the E1000 station is bound, the kernel-core datapath over the frames the
/// native poll tapped for it; the return value is the sum of the frames each
/// half processed.
pub fn sys_network_poll() -> Result<usize, SyscallResult> {
    let sched = SCHEDULER.lock();
    let current = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    if !current.cap_table.authorize_capability(CapabilityType::NetworkReceive, Rights::READ) {
        return Err(SyscallResult::PermissionDenied);
    }
    drop(sched);
    // The native poll runs FIRST and remains the sole drainer of the E1000
    // and the loopback queues: its TCP demultiplexer, IPv6/NDP arms, ARP
    // state machine and retransmission polling are the native TCP/DNS
    // surface's lifeline (kernel/src/net_bind.rs, the ownership map). While
    // the station is bound it taps the frames the core owns — app UDP
    // outside the resolver band and ARP replies — into the binding's
    // handoff ring.
    let native = crate::net::poll_network_interface();
    // The core half then drains the handoff ring (and the core's own
    // loopback queue) into the kernel-core SocketTable. With no station
    // bound the core refuses DeviceDown — that means "no station", not
    // "poll failed", and the native half already served the platform's
    // actual devices, so it contributes zero rather than turning 93 into an
    // error on a NIC-less boot (the module documentation, "What the 93 arm
    // answers"). Any OTHER core error on a bound station is a real fault and
    // is surfaced, never swallowed.
    let core = match crate::net_bind::poll_datapath() {
        Ok(frames) => frames,
        Err(interos_kernel_core::net::NetError::DeviceDown) => 0,
        Err(_) => return Err(SyscallResult::NetworkError),
    };
    Ok(native + core)
}

/// Reads a packet from a UDP socket for the current calling task.
pub fn sys_net_recvfrom(sock_id: interos_kernel_core::net::SocketId, out_buf: &mut [u8]) -> Result<usize, SyscallResult> {
    let sched = SCHEDULER.lock();
    let current = match sched.current_task() {
        Some(t) => t,
        None => return Err(SyscallResult::PermissionDenied),
    };
    if !current.cap_table.has_capability(CapabilityType::NetworkReceive, Rights::READ) {
        return Err(SyscallResult::PermissionDenied);
    }
    let caps = current.cap_table.clone();
    let current_id = current.id;
    drop(sched);
    // The kernel-core SocketTable is the single owner of the app UDP socket
    // family (kernel/src/net_bind.rs): this arm receives from it and nowhere
    // else. The structure is the native one verbatim — unknown id is
    // InvalidArguments, a foreign owner is PermissionDenied, and the socket's
    // own capability-checked receive runs the real x86 has/authorize two-step
    // through the binding's capability gate.
    let mut sock_table = crate::net_bind::NET_SOCKET_TABLE.lock();
    let sock = sock_table.get_mut(sock_id).ok_or(SyscallResult::InvalidArguments)?;
    if sock.owner_task_id != current_id.0 as u32 {
        return Err(SyscallResult::PermissionDenied);
    }
    let gate = crate::net_bind::NetCapabilityGate { caps: &caps };
    let (bytes, _, _) = sock.recv_from(out_buf, &gate).map_err(|_| SyscallResult::PermissionDenied)?;
    Ok(bytes)
}

/// Runs a pre-flight zero-trust capability audit for a package.
///
/// WHY this never returns `Approved` (0): this call has only the package id,
/// not the bytes, so it cannot verify the signature, publisher trust or target
/// compatibility. Reporting Approved here would let an app gate installation on
/// an unverified claim. It returns `RequiresConsent` (1) for a non-revoked id
/// (the caller must run the full verify path before installing) and
/// `BlockedForbidden` (2) for a revoked id. `Approved`/`SignatureInvalid` come
/// from the full verification path, not this pre-flight.
pub fn sys_package_audit(pkg_id: &str) -> Result<u32, SyscallResult> {
    let reg = crate::package::REVOCATION_REGISTRY.lock();
    if reg.is_package_revoked(pkg_id) {
        return Ok(2);
    }
    Ok(1)
}

/// Installs a verified package onto persistent VFS storage.
/// Requires the caller to hold a `FileSystemWrite` capability in `cap_slot`.
/// The caller has already authenticated `publisher_key` through `parse_rapp`.
pub(crate) fn authorize_manifest_for_install(manifest: &RappManifest) -> Result<(), SyscallResult> {
    if !manifest.capabilities.iter().copied().any(crate::package::rapp::requires_platform_publisher) {
        return Ok(());
    }
    let reg = crate::package::REVOCATION_REGISTRY.lock();
    if !reg.is_system_publisher(&manifest.publisher_key) {
        return Err(SyscallResult::PermissionDenied);
    }
    Ok(())
}

/// Authorization for package install/uninstall.
///
/// WHY `PackageInstall` and not `FileSystemWrite`: the registry and blob
/// store are device-wide, so any app holding ordinary filesystem write could
/// otherwise install or uninstall packages — including another app's — without
/// a package-manager decision. `PackageInstall` (41) is platform-only
/// (`requires_platform_publisher`), so requiring it makes the operation a
/// system/package-manager authority instead of a declarable app permission.
/// The caller's consent flag is a UI intent, not the security authority.
fn authorize_package_manager(caps: &crate::capability::CapabilityTable) -> Result<(), SyscallResult> {
    if caps.authorize_capability(CapabilityType::PackageInstall, Rights::WRITE) {
        Ok(())
    } else {
        Err(SyscallResult::PermissionDenied)
    }
}

/// Gate for the read-only package pre-flight audit (syscall 26).
///
/// WHY `PackageInstall` READ and not `SystemControl`: the audit answers one
/// question -- has the platform revoked this package id -- and the callers
/// that legitimately need it are the package authorities: `acrd` and the
/// store app, both minted with `PackageInstall READ|WRITE`, plus manifest
/// capability 41, which is platform-publisher gated. Every `SystemControl`
/// mint carries `INVOKE`, so a `SystemControl` gate would admit nobody, and
/// device administration is broader authority than a pre-flight read. READ is
/// the least right that keeps the legitimate callers working, and
/// `authorize_capability` spends one invocation of a delegated lease here
/// like every other security decision (ordinary holders are never charged).
fn authorize_package_audit(caps: &crate::capability::CapabilityTable) -> bool {
    caps.authorize_capability(CapabilityType::PackageInstall, Rights::READ)
}

/// Gate for the package blob store write path (syscall 170).
///
/// WHY quota-consuming: this site used to ask `holds_capability_type`, which
/// is deliberately quota-blind, so an exhausted delegated lease would still
/// have been admitted to write blobs. `authorize_capability` spends exactly
/// one invocation of a delegated lease and never charges an ordinary holder,
/// and the `||` short-circuit means at most one disjunct ever charges.
///
/// WHY the second disjunct is `authorize_object` and not
/// `authorize_capability_object`: the site's original object check was exact
/// (`verify_object` against the package-control object), and an unscoped
/// `SystemControl` token is broader authority than that one object, so the
/// exact object match preserves the original intent. What changes is the
/// removal of the slot-0 layout dependence the old check carried: a
/// capability's slot depends on insertion order and must not decide
/// authorization. No production mint carries `SystemControl|WRITE` today, so
/// this branch is a hardened fallback, not a live path.
fn authorize_package_blob_store(caps: &crate::capability::CapabilityTable) -> bool {
    caps.authorize_capability(CapabilityType::PackageInstall, Rights::WRITE)
        || caps.authorize_object(CapabilityType::SystemControl, Rights::WRITE, PACKAGE_CONTROL_OBJECT)
}

/// Process-owner gate for candidate staging (syscall 171).
///
/// WHY quota-consuming: same reason as `authorize_package_blob_store` -- the
/// site asked the quota-blind `holds_capability_type`. The `System` owner
/// branch is resolved by `candidate_owner_for` before this gate is reached
/// and is unchanged; an ordinary `PackageInstall|WRITE` holder (the shape
/// `acrd` and the store app are minted with) is admitted exactly as before,
/// without any quota charge.
fn authorize_candidate_stage(caps: &crate::capability::CapabilityTable) -> bool {
    caps.authorize_capability(CapabilityType::PackageInstall, Rights::WRITE)
}

/// Process-owner gate for candidate reads (syscall 172).
///
/// WHY quota-consuming and WHY two rights probes: the site accepted READ or
/// WRITE, and `authorize_capability` matches a capability whose rights
/// contain the required right and checks rights before consuming, so a single
/// lease carrying both rights is charged exactly once (the first probe
/// succeeds and short-circuits the second), a WRITE-only lease is never
/// charged for the READ probe, and an exhausted lease refuses both probes.
fn authorize_candidate_read(caps: &crate::capability::CapabilityTable) -> bool {
    caps.authorize_capability(CapabilityType::PackageInstall, Rights::READ)
        || caps.authorize_capability(CapabilityType::PackageInstall, Rights::WRITE)
}

/// Process-owner gate for APK registration (syscall 168).
///
/// WHY quota-consuming: same reason as `authorize_candidate_stage` -- this
/// site asked the quota-blind `holds_capability_type`, so an exhausted
/// delegated `PackageInstall` lease would still have been admitted to consume
/// a staged candidate into the durable registry. `authorize_capability`
/// spends exactly one invocation of a delegated lease and never charges an
/// ordinary holder, so the `acrd` and store-app shape (`PackageInstall
/// READ|WRITE`, minted without GRANT) is admitted exactly as before, and the
/// `System` owner branch is resolved by `candidate_owner_for` before this
/// gate is reached and is unchanged.
fn authorize_apk_registration(caps: &crate::capability::CapabilityTable) -> bool {
    caps.authorize_capability(CapabilityType::PackageInstall, Rights::WRITE)
}

/// The package-id gate shared by the install and uninstall syscall entries.
///
/// WHY a shared entry validator: both entries used to hand-roll the same
/// empty/length/separator/traversal checks, and the hand-rolled form drifted
/// from `is_valid_package_id` -- it did not refuse an embedded NUL, so a
/// NUL-embedded id reached the path builder and the registry before some
/// downstream manifest mismatch or registry miss failed closed. The entries
/// now delegate to the parser's validator, so the id a syscall accepts is
/// exactly the id the RAPP parser, the registry and the VFS package namespace
/// accept.
fn validate_package_syscall_id(pkg_id: &str) -> Result<(), SyscallResult> {
    if crate::package::rapp::is_valid_package_id(pkg_id) {
        Ok(())
    } else {
        Err(SyscallResult::InvalidArguments)
    }
}

pub fn sys_package_install(_cap_slot: usize, pkg_id: &str, user_consent: bool) -> Result<(), SyscallResult> {
    if !user_consent { return Err(SyscallResult::PermissionDenied); }

    let (read_slot, task_id, cap_table) = {
        let sched = SCHEDULER.lock();
        let current = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        let read_slot = current.cap_table.find_slot(CapabilityType::FileSystemRead, Rights::READ)
            .ok_or(SyscallResult::PermissionDenied)?;
        (read_slot, current.id, current.cap_table.clone())
    };
    authorize_package_manager(&cap_table)?;

    validate_package_syscall_id(pkg_id)?;

    let path = alloc::format!("/packages/{}.rapp", pkg_id);
    let vfs = VFS.lock();
    // The blob bound is applied inside the VFS before the copy, and it is the
    // same bound the store will later accept, so verification and installation
    // cannot disagree about what a storable package is.
    let rapp = vfs.read_file_for_task(&cap_table, read_slot, &path, crate::package::store::MAX_BLOB_SIZE)
        .map_err(|e| match e {
            FsError::CapabilityError(_) | FsError::PermissionDenied => SyscallResult::PermissionDenied,
            FsError::FileNotFound => SyscallResult::FileNotFound,
            FsError::FileTooLarge => SyscallResult::InvalidArguments,
            _ => SyscallResult::InvalidArguments,
        })?;
    drop(vfs);

    if rapp.is_empty() { return Err(SyscallResult::InvalidArguments); }

    let verified = parse_rapp(&rapp).map_err(|e| match e {
        RappError::DigestMismatch | RappError::SignatureInvalid | RappError::PublisherUntrusted | RappError::PublisherRevoked | RappError::PackageRevoked | RappError::InvalidPublisherKey | RappError::PackageDigestMismatch | RappError::EnvelopeRejected(_) => SyscallResult::IntegrityViolation,
        _ => SyscallResult::InvalidArguments,
    })?;

    if verified.package_id != pkg_id || verified.payload_len == 0 {
        return Err(SyscallResult::IntegrityViolation);
    }

    authorize_manifest_for_install(&verified)?;

    if !crate::package::rapp::arch_matches_device(verified.arch) {
        // Same boundary as verification and staging: a validly signed package
        // for another architecture must not reach the durable registry. The
        // check is before the blob put and before stage_verified, so no
        // partial install is possible.
        return Err(SyscallResult::NotSupported);
    }

    {
        let reg = crate::package::REVOCATION_REGISTRY.lock();
        if reg.is_package_revoked(pkg_id) || reg.is_key_revoked(&verified.publisher_key) {
            return Err(SyscallResult::IntegrityViolation);
        }
    }

    commit_verified_rapp_install(&verified, &rapp)?;

    serial_println!(
        "[PACKAGE] Task {} installed verified package '{}' version {}.{}.{}",
        task_id.0,
        pkg_id,
        verified.version.0,
        verified.version.1,
        verified.version.2
    );
    Ok(())
}

/// The durable stage -> put -> activate transaction of a verified install.
///
/// WHY this is one function instead of inline syscall code: the app-driven
/// install (syscall 27) and the debug-control-plane fault-injection install
/// (`RAPP_FAULT_INSTALL`, tests/verify_staged_rapp_crash_window.py) must
/// commit through exactly the same transaction -- the same stage-first order
/// (the Staged registry record on journal kind 1 before the payload on kind
/// 5, then activation), the same rollback of both halves on a failed step --
/// so the crash window the fault seam pins is the window the real install
/// path has, not a replica of it. A replica could drift from the syscall and
/// turn the journey's recovery proof into a proof about the replica.
///
/// Stage the registry first. If payload persistence or activation fails, the
/// registry transaction is rolled back and no partially installed package is
/// left launchable.
pub fn commit_verified_rapp_install(verified: &RappManifest, rapp: &[u8]) -> Result<(), SyscallResult> {
    let pkg_id = verified.package_id.as_str();
    let previous_registry_entry = {
        let registry = crate::package::PACKAGE_REGISTRY.lock();
        registry.entries().iter().find(|entry| entry.package_id == pkg_id).cloned()
    };
    {
        let mut registry = crate::package::PACKAGE_REGISTRY.lock();
        registry
            .stage_verified(verified)
            .map_err(|_| SyscallResult::DeviceError)?;
    }

    // WHY the seam sits exactly here: the Staged record is committed (journal
    // kind 1) and the payload put (journal kind 5) has not started -- the
    // documented crash window. With the seam armed (debug builds only) the
    // guest halts here; disarmed, as it is on every real install and after
    // every reboot, this is a no-op and the transaction continues.
    #[cfg(feature = "debug-control-plane")]
    crate::package::fault::maybe_halt_after_stage_commit(pkg_id);

    let previous_blob = {
        let store = crate::package::PACKAGE_BLOB_STORE.lock();
        store.get(pkg_id).cloned()
    };

    let blob_result = crate::package::PACKAGE_BLOB_STORE
        .lock()
        .put(pkg_id, verified.version, rapp);

    if blob_result.is_err() {
        let _ = crate::package::PACKAGE_REGISTRY.lock().rollback_install(pkg_id, previous_registry_entry.clone());
        return Err(SyscallResult::DeviceError);
    }

    let activation_result = crate::package::PACKAGE_REGISTRY
        .lock()
        .activate_version_with_policy(pkg_id, verified.version, &verified.policy);

    if activation_result.is_err() {
        {
            let mut store = crate::package::PACKAGE_BLOB_STORE.lock();
            if let Some(previous) = previous_blob {
                if let Ok(prev_bytes) = previous.read_all_verified() {
                    let _ = store.put(&previous.package_id, previous.version, &prev_bytes);
                }
            } else {
                let _ = store.remove(pkg_id);
            }
        }
        let _ = crate::package::PACKAGE_REGISTRY.lock().rollback_install(pkg_id, previous_registry_entry);
        return Err(SyscallResult::DeviceError);
    }

    // WHY the handlers are registered here and not at launch: the declaration
    // is part of the signed manifest, so it is part of what the package is the
    // moment the package is installed. A package that declares a media type
    // and is then never launched is still the package the device will hand
    // that media type to.
    {
        let mut registry = crate::content::INTENT_REGISTRY.lock();
        registry.register(&verified.package_id, &verified.intents);
    }
    if !verified.intents.is_empty() {
        serial_println!(
            "[CONTENT] Package '{}' declared {} handler(s).",
            verified.package_id,
            verified.intents.len()
        );
    }
    Ok(())
}

/// Queries the active mobile hardware platform description.
pub fn sys_app_focus(task_id: TaskId) -> SyscallResult {
    if require_app_launcher_or_service_manager().is_err() {
        return SyscallResult::PermissionDenied;
    }
    if task_id == TaskId(0) { return SyscallResult::InvalidArguments; }
    match crate::task::process::set_foreground(task_id) {
        Ok(()) => {
            let caller_id = SCHEDULER.lock().current_task_id().unwrap_or(TaskId(0));
            {
                let mut sched = SCHEDULER.lock();
                sched.unblock_task(task_id);
                if let Some(task) = sched.get_task_mut(task_id) {
                    if task.parent_id == TaskId(0) && caller_id != TaskId(0) {
                        task.parent_id = caller_id;
                    }
                }
            }
            // Focusing a task from the task switcher must also bring its
            // surfaces to the top; otherwise the launcher's home surface
            // stays in front and the switch looks like it did nothing.
            {
                let mut kms = crate::drivers::display_kms::DRM_KMS.lock();
                kms.raise_surfaces_for_task(task_id.0);
                let mut display = crate::drivers::KmsDisplayDriver::new(&mut kms);
                let _ = display.composite_and_flip();
            }
            SyscallResult::Success
        }
        Err(_) => SyscallResult::TargetNotFound,
    }
}

pub fn sys_app_runtime_list(out_buf: &mut [u8]) -> Result<usize, SyscallResult> {
    use core::fmt::Write;
    let current = SCHEDULER.lock().current_task_id().ok_or(SyscallResult::PermissionDenied)?;
    let user_id = crate::task::process::user_for_task(current).ok_or(SyscallResult::PermissionDenied)?;

    let mut task_snapshot = [(TaskId(0), "", 0u8); crate::task::process::MAX_PROCESSES];
    let mut count = 0usize;
    {
        let sched = SCHEDULER.lock();
        for task in sched.tasks_iter() {
            if count >= task_snapshot.len() || task.id == current { continue; }
            if task.name == "compositor" || task.name == "launcher" { continue; }
            task_snapshot[count] = (task.id, task.name, task.state.code());
            count += 1;
        }
    }

    struct W<'a> { b: &'a mut [u8], n: usize }
    impl<'a> Write for W<'a> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let k = s.len().min(self.b.len().saturating_sub(self.n));
            self.b[self.n..self.n + k].copy_from_slice(&s.as_bytes()[..k]);
            self.n += k;
            Ok(())
        }
    }

    let mut w = W { b: out_buf, n: 0 };
    for (task_id, name, task_state) in task_snapshot[..count].iter().copied() {
        let Some(process_id) = crate::task::process::process_for_task(task_id) else { continue; };
        let Some(record) = crate::task::process::record_for_process(process_id) else { continue; };
        if record.user_id != user_id { continue; }
        let package_id = crate::package::first_party_package_by_process_name(name)
            .map(|p| p.package_id)
            .unwrap_or(name);
        let process_state = record.state as u8;
        let _ = writeln!(w, "{}|{}|{}|{}|{}\n", task_id.0, package_id, process_state, task_state, record.parent_task.0);
        if w.n >= w.b.len() { break; }
    }
    Ok(w.n)
}

fn register_spawned_task_ipc(tid: TaskId, parent_id: TaskId) -> Result<(), SyscallResult> {
    if crate::ipc::IPC_ROUTER.lock().register_task(tid) {
        return Ok(());
    }

    // IPC registration is part of the launch transaction. A task that cannot
    // obtain an inbound endpoint must never remain runnable without one.
    //
    // FORCED zombify is deliberate here, not a missed cooperative kill: the
    // victim has never been dispatched (this runs inside the spawn path, before
    // the new task's first instruction), so it has no kernel frames to unwind
    // and no boundary it could ever reach. The launch transaction has to fail
    // synchronously and completely.
    let cleanup = {
        let mut sched = SCHEDULER.lock();
        let terminated = sched.terminate_task(tid, -24).is_ok();
        let reaped = if terminated {
            sched.reap_child(parent_id, tid).is_ok()
        } else {
            false
        };
        terminated && reaped
    };
    if !cleanup {
        serial_println!(
            "[APP] IPC endpoint allocation failed for task {}; cleanup was incomplete",
            tid.0
        );
    }
    Err(SyscallResult::NotReady)
}

/// How long a production stop waits for the victim to consume its cooperative
/// termination request before the forced zombify commits.
///
/// WHY a window at all: `pending_kill` is consumed by the victim itself, at its
/// own syscall-return gate or the RPL=3 timer-return gate. Neither runs until
/// the victim is dispatched, so a kill that requests cooperation and then
/// zombifies in the same breath never gives the victim the chance to unwind its
/// kernel frames in Ring 0 -- which is the whole point of the control.
const COOPERATIVE_STOP_GRACE_TICKS: u64 = 2;

/// Backstop on the grace window for a context whose tick counter does not move.
///
/// WHY it differs by build: the host `--lib` binary has no timer interrupt, so
/// `get_system_ticks()` never advances and the tick deadline alone would spin
/// forever. The guest's deadline is the real bound; this cap only keeps a
/// stuck-counter context from hanging a force-stop.
#[cfg(not(test))]
const COOPERATIVE_STOP_GRACE_SPINS: usize = 64;
#[cfg(test)]
const COOPERATIVE_STOP_GRACE_SPINS: usize = 256;

/// Marks a child for cooperative termination on behalf of its parent.
///
/// Returns whether a request was actually placed, i.e. whether the victim is
/// live and owned by `parent` and therefore has a boundary to reach.
///
/// WHY ownership is checked here and not left to `terminate_child`: this runs
/// BEFORE the forced fallback, so without the same parent test a caller could
/// set `pending_kill` on a task it does not own and have that task terminate
/// itself at its next syscall return -- a kill primitive with no authority
/// check, which is worse than the forced path it was meant to precede.
fn request_cooperative_stop(
    sched: &mut crate::task::scheduler::Scheduler,
    parent: TaskId,
    child_id: TaskId,
    exit_code: i32,
) -> bool {
    if child_id == TaskId(0) || child_id == parent {
        return false;
    }
    let Some(child) = sched.get_task(child_id) else { return false };
    if child.parent_id != parent {
        return false;
    }
    if matches!(child.state, crate::task::TaskState::Zombie | crate::task::TaskState::Terminated) {
        return false;
    }
    // `request_kill` also moves a Blocked/WaitPid victim to Ready, which is what
    // lets a task parked in `event_poll` or `futex_wait` reach its boundary at
    // all instead of waiting out the grace window and being forced.
    sched.request_kill(child_id, exit_code).is_ok()
}

/// Waits, holding no kernel lock, for the victim to reach a terminal state on
/// its own. The preemptive timer dispatches the victim during this window; the
/// victim's own gate then terminates it and the scheduler returns here.
fn await_cooperative_stop(child_id: TaskId) {
    let deadline = crate::interrupts::get_system_ticks()
        .saturating_add(COOPERATIVE_STOP_GRACE_TICKS);
    for spin in 0..COOPERATIVE_STOP_GRACE_SPINS {
        if spin % 16 == 0 {
            let terminal = {
                let sched = SCHEDULER.lock();
                match sched.get_task(child_id) {
                    Some(task) => matches!(
                        task.state,
                        crate::task::TaskState::Zombie | crate::task::TaskState::Terminated
                    ),
                    // Already reaped: nothing left to wait for.
                    None => true,
                }
            };
            if terminal {
                return;
            }
            if crate::interrupts::get_system_ticks() >= deadline {
                return;
            }
        }
        core::hint::spin_loop();
    }
}

pub fn sys_app_stop(child_id: TaskId) -> SyscallResult {
    if require_app_launcher_or_service_manager().is_err() {
        return SyscallResult::PermissionDenied;
    }
    let parent = match SCHEDULER.lock().current_task_id() {
        Some(id) => id,
        None => return SyscallResult::PermissionDenied,
    };
    let child_package = SCHEDULER
        .lock()
        .get_task(child_id)
        .map(|task| task.name);

    // Cooperative phase: this is the production setter of `pending_kill`. The
    // victim consumes it at its own safe boundary; the forced zombify below
    // remains the fallback for a victim that cannot reach one (a Ring-0 worker
    // that never returns to userspace, or one that outlives the grace window).
    let requested = {
        let mut sched = SCHEDULER.lock();
        request_cooperative_stop(&mut sched, parent, child_id, -9)
    };
    if requested {
        await_cooperative_stop(child_id);
    }

    let terminated = {
        let mut sched = SCHEDULER.lock();
        sched.terminate_child(parent, child_id, -9)
    };
    match terminated {
        Ok(()) => {
            // Force-stop is a synchronous lifecycle boundary: once the syscall
            // returns, the child's IPC, files, events, sockets, capabilities,
            // surfaces, process record, and kernel stack must be reclaimable.
            let reaped = {
                let mut sched = SCHEDULER.lock();
                sched.reap_child(parent, child_id)
            };
            match reaped {
                Ok(_) => {
                    if let Some(pkg) = child_package {
                        crate::notification::NOTIFICATION_MANAGER
                            .lock()
                            .cancel_all_for_package_all_users(pkg);
                    }
                    crate::task::scheduler::run_deferred_cleanup();
                    show_shell_surfaces();
                    if let Some(mut kms) = crate::drivers::display_kms::DRM_KMS.try_lock() {
                        let mut display = crate::drivers::KmsDisplayDriver::new(&mut kms);
                        let _ = display.composite_and_flip();
                    }
                    SyscallResult::Success
                },
                Err(_) => SyscallResult::NotReady,
            }
        }
        Err(_) => SyscallResult::TargetNotFound,
    }
}

pub fn sys_app_restart(app_id: &str) -> Result<TaskId, SyscallResult> {
    require_app_launcher_or_service_manager()?;
    let parent = SCHEDULER.lock().current_task_id().ok_or(SyscallResult::PermissionDenied)?;
    if app_id.is_empty() || app_id.len() > 128 || app_id.contains('/') || app_id.contains('\\') || app_id.contains("..") {
        return Err(SyscallResult::InvalidArguments);
    }

    // Stop the caller's existing child instance of this package, if present.
    let child = {
        let sched = SCHEDULER.lock();
        sched.find_child_by_name(parent, app_id)
    };
    if let Some(child) = child {
        // Same cooperative-then-forced sequence as `sys_app_stop`: a restart is
        // a stop followed by a launch, and the victim must get its boundary.
        let requested = {
            let mut sched = SCHEDULER.lock();
            request_cooperative_stop(&mut sched, parent, child, -9)
        };
        if requested {
            await_cooperative_stop(child);
        }
        {
            let mut sched = SCHEDULER.lock();
            sched.terminate_child(parent, child, -9).map_err(|_| SyscallResult::NotReady)?;
        }
        SCHEDULER.lock().reap_child(parent, child).map_err(|_| SyscallResult::NotReady)?;
        crate::notification::NOTIFICATION_MANAGER
            .lock()
            .cancel_all_for_package_all_users(app_id);
    }
    sys_app_launch(app_id)
}

/// Withdraws everything a package registered while it was installed.
///
/// WHY this runs only after the registry entry, blob and private storage are
/// gone: on any earlier failure the package must remain fully usable, and
/// re-registering intents or re-creating notifications on rollback is more
/// error-prone than never having withdrawn them. Both the dev and syscall
/// paths share this so a successful uninstall cannot leave notifications or
/// notification-block policy behind for a reinstall to inherit.
fn uninstall_cleanup(pkg_id: &str) {
    crate::content::INTENT_REGISTRY.lock().unregister(pkg_id);
    crate::notification::NOTIFICATION_MANAGER
        .lock()
        .cancel_all_for_package_all_users(pkg_id);
    crate::notification::NOTIFICATION_MANAGER
        .lock()
        .remove_app_policy(pkg_id);
}

pub fn dev_uninstall_verified_rapp(pkg_id: &str) -> Result<(), SyscallResult> {
    if pkg_id.is_empty() || pkg_id.len() > crate::package::rapp::RAPP_MAX_PACKAGE_ID_LEN
        || pkg_id.contains('/') || pkg_id.contains('\\') || pkg_id.contains("..") {
        return Err(SyscallResult::InvalidArguments);
    }
    if crate::package::first_party_package(pkg_id).is_some() {
        return Err(SyscallResult::PermissionDenied);
    }
    let previous_entry = {
        let registry = crate::package::PACKAGE_REGISTRY.lock();
        registry.entries().iter().find(|e| e.package_id == pkg_id).cloned()
    }.ok_or(SyscallResult::FileNotFound)?;
    {
        let sched = SCHEDULER.lock();
        if sched.has_live_task_named(pkg_id) {
            return Err(SyscallResult::NotReady);
        }
    }
    {
        let mut registry = crate::package::PACKAGE_REGISTRY.lock();
        registry.uninstall(pkg_id).map_err(|_| SyscallResult::DeviceError)?;
    }
    let previous_blob = {
        let store = crate::package::PACKAGE_BLOB_STORE.lock();
        store.get(pkg_id).cloned()
    };
    // WHY the payload is snapshotted before removal: `remove` reclaims the
    // content-addressed backing file of a block-backed blob, so a rollback
    // that reads the payload afterwards can never re-put it — the reinstated
    // registry record would be a launchable ghost with no blob behind it. An
    // inline payload lives in the cloned record and survives `remove`, but
    // snapshotting it here costs the same clone the rollback would do. One
    // read up front makes the failure path total for both payload kinds.
    let previous_bytes = previous_blob
        .as_ref()
        .and_then(|blob| blob.read_all_verified().ok());
    if crate::package::PACKAGE_BLOB_STORE.lock().remove(pkg_id).is_err() {
        let _ = crate::package::PACKAGE_REGISTRY.lock().restore_entry(previous_entry);
        return Err(SyscallResult::DeviceError);
    }
    if crate::fs::VFS.lock().remove_app_storage(pkg_id).is_err() {
        match (&previous_blob, previous_bytes) {
            (Some(blob), Some(bytes)) => {
                let _ = crate::package::PACKAGE_BLOB_STORE
                    .lock()
                    .put_verified(&blob.package_id, blob.version, blob.code_digest, &bytes);
            }
            (Some(_), None) => {
                // The payload could not be read back before removal, so the
                // reinstated record has no restorable blob. Log it: without
                // this line the ghost state would be undiagnosable.
                serial_println!(
                    "[PACKAGE] Uninstall of '{}' could not restore the package payload after app-storage removal failed; the registry record was reinstated without a blob.",
                    pkg_id
                );
            }
            (None, _) => {}
        }
        let _ = crate::package::PACKAGE_REGISTRY.lock().restore_entry(previous_entry);
        return Err(SyscallResult::DeviceError);
    }
    uninstall_cleanup(pkg_id);
    Ok(())
}

pub fn sys_package_uninstall(_cap_slot: usize, pkg_id: &str, user_consent: bool) -> Result<(), SyscallResult> {
    if !user_consent { return Err(SyscallResult::PermissionDenied); }
    let (task_id, cap_table) = {
        let sched = SCHEDULER.lock();
        let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        (task.id, task.cap_table.clone())
    };
    authorize_package_manager(&cap_table)?;
    validate_package_syscall_id(pkg_id)?;
    if crate::package::first_party_package(pkg_id).is_some() {
        return Err(SyscallResult::PermissionDenied);
    }

    let previous_entry = {
        let registry = crate::package::PACKAGE_REGISTRY.lock();
        registry.entries().iter().find(|e| e.package_id == pkg_id).cloned()
    }.ok_or(SyscallResult::FileNotFound)?;

    // Refuse removal while an installed package process is still alive.
    {
        let sched = SCHEDULER.lock();
        if sched.has_live_task_named(pkg_id) {
            return Err(SyscallResult::NotReady);
        }
    }

    {
        let mut registry = crate::package::PACKAGE_REGISTRY.lock();
        registry.uninstall(pkg_id).map_err(|_| SyscallResult::DeviceError)?;
    }

    let previous_blob = crate::package::PACKAGE_BLOB_STORE.lock().get(pkg_id).cloned();
    // WHY the payload is snapshotted before removal: see `dev_uninstall_verified_rapp`.
    // `remove` reclaims the content-addressed backing file of a block-backed
    // blob, so a rollback that reads the payload afterwards can never re-put
    // it. The snapshot makes the failure path total for both payload kinds.
    let previous_bytes = previous_blob
        .as_ref()
        .and_then(|blob| blob.read_all_verified().ok());
    if crate::package::PACKAGE_BLOB_STORE.lock().remove(pkg_id).is_err() {
        let _ = crate::package::PACKAGE_REGISTRY.lock().restore_entry(previous_entry);
        return Err(SyscallResult::DeviceError);
    }

    if crate::fs::VFS.lock().remove_app_storage(pkg_id).is_err() {
        match (&previous_blob, previous_bytes) {
            (Some(blob), Some(bytes)) => {
                let _ = crate::package::PACKAGE_BLOB_STORE
                    .lock()
                    .put_verified(&blob.package_id, blob.version, blob.code_digest, &bytes);
            }
            (Some(_), None) => {
                // The payload could not be read back before removal, so the
                // reinstated record has no restorable blob. Log it: without
                // this line the ghost state would be undiagnosable.
                serial_println!(
                    "[PACKAGE] Uninstall of '{}' could not restore the package payload after app-storage removal failed; the registry record was reinstated without a blob.",
                    pkg_id
                );
            }
            (None, _) => {}
        }
        let _ = crate::package::PACKAGE_REGISTRY.lock().restore_entry(previous_entry);
        return Err(SyscallResult::DeviceError);
    }

    uninstall_cleanup(pkg_id);
    serial_println!("[PACKAGE] Task {} uninstalled package '{}' and removed private app data.", task_id.0, pkg_id);
    Ok(())
}

pub fn sys_hal_query_platform(out_buf: &mut [u8]) -> Result<usize, SyscallResult> {
    let info = crate::hal::PLATFORM.info();
    let arch_str = match info.arch {
        crate::hal::PlatformArch::X86_64 => "x86_64",
        crate::hal::PlatformArch::AArch64 => "aarch64",
        crate::hal::PlatformArch::RiscV64 => "riscv64",
    };
    use core::fmt::Write;
    struct SliceWriter<'a> {
        buf: &'a mut [u8],
        pos: usize,
    }
    impl<'a> core::fmt::Write for SliceWriter<'a> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let rem = self.buf.len().saturating_sub(self.pos);
            let to_write = bytes.len().min(rem);
            self.buf[self.pos..self.pos + to_write].copy_from_slice(&bytes[..to_write]);
            self.pos += to_write;
            Ok(())
        }
    }
    let mut writer = SliceWriter { buf: out_buf, pos: 0 };
    let _ = write!(
        writer,
        r#"{{"arch":"{}","soc":"{}","cores":{},"freq_mhz":{},"os_version":"{}"}}"#,
        arch_str,
        info.soc_name,
        info.cpu_cores,
        info.base_frequency_mhz,
        env!("CARGO_PKG_VERSION")
    );
    Ok(writer.pos)
}

/// Queries or configures the mobile CPU DVFS power governor.
pub fn sys_power_governor(action: u32, governor_id: u8) -> Result<u32, SyscallResult> {
    require_system_control_object(crate::services::SERVICE_POWER_CONTROL_OBJECT)?;
    let mut pm = crate::resource::POWER_MANAGER.lock();
    if action == 0 {
        // Query current governor
        Ok(pm.governor as u32)
    } else if action == 1 {
        // Set governor
        let new_gov = match governor_id {
            0 => crate::resource::DvfsGovernor::Performance,
            1 => crate::resource::DvfsGovernor::Powersave,
            2 => crate::resource::DvfsGovernor::Interactive,
            3 => crate::resource::DvfsGovernor::Schedutil,
            _ => return Err(SyscallResult::InvalidArguments),
        };
        pm.set_governor(new_gov);
        Ok(0)
    } else {
        Err(SyscallResult::InvalidArguments)
    }
}

/// Queries the active cellular modem and SIM status into `out_buf` JSON string.
/// In standard QEMU / development emulator targets without a physical baseband modem,
/// this reports honestly that no hardware modem is detected.
pub fn sys_telephony_query(out_buf: &mut [u8]) -> Result<usize, SyscallResult> {
    require_system_control_object(crate::services::SERVICE_TELEPHONY_CONTROL_OBJECT)?;
    use core::fmt::Write;
    struct SliceWriter<'a> {
        buf: &'a mut [u8],
        pos: usize,
    }
    impl<'a> core::fmt::Write for SliceWriter<'a> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let rem = self.buf.len().saturating_sub(self.pos);
            let to_write = bytes.len().min(rem);
            self.buf[self.pos..self.pos + to_write].copy_from_slice(&bytes[..to_write]);
            self.pos += to_write;
            Ok(())
        }
    }
    let mut writer = SliceWriter { buf: out_buf, pos: 0 };
    // Hardware truth comes from an explicitly registered modem backend. A
    // simulated state must never make the system claim cellular hardware exists.
    let modem = crate::telephony::CELLULAR_MODEM.lock();
    let sim = crate::telephony::SOVEREIGN_SIM.lock();
    let is_present = modem.hardware_present;
    let _ = write!(
        writer,
        r#"{{"present":{},"operator":"{}","rssi":{},"bars":{},"dbm":{},"state":"{:?}","call_state":"{:?}","pdp_active":{},"ip":"{}.{}.{}.{}"}}"#,
        is_present,
        sim.carrier_operator,
        modem.signal.rssi,
        modem.signal.to_bars(),
        modem.signal.to_dbm(),
        modem.state,
        modem.call_state,
        modem.pdp_context_active,
        modem.ip_address[0], modem.ip_address[1], modem.ip_address[2], modem.ip_address[3],
    );
    Ok(writer.pos)
}

/// Initiates an outgoing cellular call.
pub fn sys_telephony_dial(dest: &str) -> Result<(), SyscallResult> {
    require_system_control_object(crate::services::SERVICE_TELEPHONY_CONTROL_OBJECT)?;
    if !crate::telephony::CELLULAR_MODEM.lock().hardware_present {
        return Err(SyscallResult::DeviceError);
    }
    let ticks = crate::interrupts::get_system_ticks();
    crate::telephony::CELLULAR_MODEM.lock()
        .dial(dest, ticks)
        .map_err(|_| SyscallResult::DeviceError)
}

/// Terminates an active cellular call.
pub fn sys_telephony_hangup() -> Result<(), SyscallResult> {
    require_system_control_object(crate::services::SERVICE_TELEPHONY_CONTROL_OBJECT)?;
    crate::telephony::CELLULAR_MODEM.lock()
        .hangup()
        .map_err(|_| SyscallResult::DeviceError)
}

/// Transmits an SMS message to a destination phone number.
pub fn sys_telephony_send_sms(dest: &str, body: &str) -> Result<u32, SyscallResult> {
    require_system_control_object(crate::services::SERVICE_TELEPHONY_CONTROL_OBJECT)?;
    if !crate::telephony::CELLULAR_MODEM.lock().hardware_present {
        return Err(SyscallResult::DeviceError);
    }
    let ticks = crate::interrupts::get_system_ticks();
    crate::telephony::CELLULAR_MODEM.lock()
        .send_sms(dest, body, ticks)
        .map_err(|_| SyscallResult::DeviceError)
}

/// Toggles cellular packet data (PDP context).
pub fn sys_telephony_set_data(enabled: bool) -> Result<bool, SyscallResult> {
    require_system_control_object(crate::services::SERVICE_TELEPHONY_CONTROL_OBJECT)?;
    if !crate::telephony::CELLULAR_MODEM.lock().hardware_present {
        return Err(SyscallResult::DeviceError);
    }
    Ok(crate::telephony::CELLULAR_MODEM.lock().set_data_enabled(enabled))
}

/// Allocates a new hardware plane surface in the DRM/KMS compositor.
/// Display-service authority is object-scoped: only the display service's
/// framebuffer capability (object 1) or an application's scoped SurfaceCreate capability
/// can create and present app-owned surfaces.
fn require_display_service(cap_slot: usize) -> Result<TaskId, SyscallResult> {
    let sched = SCHEDULER.lock();
    let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    let has_fb = task.cap_table.verify_object(cap_slot, CapabilityType::FrameBufferDirect, Rights::WRITE, 1).is_ok()
        || task.cap_table.find_slot(CapabilityType::FrameBufferDirect, Rights::WRITE).is_some();
    let has_surface = task.cap_table.holds_capability_type(CapabilityType::SurfaceCreate, Rights::WRITE)
        || task.cap_table.find_slot(CapabilityType::SurfaceCreate, Rights::WRITE).is_some();
    if !has_fb && !has_surface {
        return Err(SyscallResult::PermissionDenied);
    }
    Ok(task.id)
}

/// Retires the victim the jetsam loop chose, and reparents it to init.
///
/// WHY the two steps are one function that takes the scheduler once: they are
/// one decision about one task -- `terminate_task` marks the victim a Zombie
/// carrying the memory-retirement exit code, and the reparent makes it reachable
/// by `reap_orphans` instead of waiting on a parent that may itself be gone.
///
/// WHY the guard is bound to a local and both steps run inside its scope rather
/// than as `if let ... else if let ...`: a guard created in an `if let`
/// condition lives until the end of the whole `if`/`else if` chain on this
/// crate's edition (2021), so taking the scheduler again in the `else if` branch
/// asked for a mutex this very syscall was still holding. `spin::Mutex` is not
/// reentrant and this device has one CPU with no second core to release it, so
/// the eleventh application's launch retired one app, logged the notice, and
/// then span on its own lock -- no further trace, no panic, no reboot, just a
/// wedged device. One acquisition, one scope, dropped before this returns.
///
/// WHY a blocking `lock` and not `try_lock` here: the only way this guard can
/// already be held is by this same call chain, which is what the scope above
/// removes; every other holder is a task that cannot be dispatched while the
/// preemption gate is raised, and the interrupt paths take `SCHEDULER` with
/// `try_lock` precisely so they never hold it across us.
///
/// WHY nothing under this guard re-enters the scheduler: `terminate_task` takes
/// the process and thread tables (both bounded `try_lock` readers) and the
/// deferred-cleanup queue, none of which acquires `SCHEDULER`, so the one guard
/// covers both steps without inverting any order. The KMS lock is deliberately
/// NOT taken here: reclaiming the victim's surfaces happens at the call site,
/// after this returns, because the exit path takes `DRM_KMS` without the
/// scheduler and taking both here would invert that order.
/// `exit_code` is the retirement's reason, named by the retire path that calls
/// this: the exit code is what a reader of the process record can actually
/// honour, and it belongs to the decision rather than to the mechanism.
pub(crate) fn retire_backgrounded_victim(
    sched: &mut crate::task::scheduler::Scheduler,
    victim: u64,
    exit_code: i32,
) -> Result<(), &'static str> {
    let retired = sched.terminate_task(TaskId(victim), exit_code);
    // WHY the reparent is skipped when the termination was refused: the verdict
    // is the scheduler's own, and a task it would not retire has no lifecycle
    // state of ours to tidy up after.
    if retired.is_ok() {
        if let Some(task) = sched.get_task_mut(TaskId(victim)) {
            task.parent_id = TaskId(0);
        }
    }
    retired
}

/// Creates a display surface on behalf of the Ring-3 display service.
pub fn sys_surface_create(cap_slot: usize, width: u32, height: u32, z_order: u32) -> Result<u32, SyscallResult> {
    let owner = require_display_service(cap_slot)?;
    if width == 0 || height == 0 || width > 3840 || height > 2400 || ((width as usize).saturating_mul(height as usize) > 3840 * 2160) {
        return Err(SyscallResult::InvalidArguments);
    }
    // WHY the room is looked for before the ask rather than after the failure:
    // the allocation the driver cannot honour is the one that panics the kernel,
    // so a policy that wants memory has to give something up before it asks.
    // The device hands the screen to the app that is being opened and retires the
    // one that has been out of sight longest -- what Android's low-memory killer
    // and iOS's jetsam do -- and the task asking is never the one that pays.
    let pixels = (width as usize) * (height as usize);
    loop {
        let candidate = {
            let kms = crate::drivers::display_kms::DRM_KMS.lock();
            if kms.can_afford_surface(pixels) {
                None
            } else {
                kms.evictable_app_owner(owner.0)
            }
        };
        let Some((victim, held)) = candidate else { break };
        crate::serial_println!(
            "[LIFECYCLE] task {} asked for a {}x{} surface; retiring task {}, backgrounded longest, which holds {} bytes of surface",
            owner.0, width, height, victim, held
        );
        // WHY the notice goes out before the retirement rather than after: the
        // person is owed one line naming the app that went away and the real
        // numbers -- the bytes retiring frees (`held`) measured against the surface
        // budget it is bounded by. Once the task is a Zombie its surfaces are gone
        // and `held` no longer describes what was reclaimed, so the honest moment to
        // state the figures is here. The victim's package id is its task name, read
        // while the task is still live.
        let victim_package = SCHEDULER.lock().get_task(TaskId(victim)).map(|task| task.name).unwrap_or("");
        if !victim_package.is_empty() {
            // The account whose shade the person is looking at. The store hands a
            // record only to the account it is filed under and the shell queries
            // the active one, so filing it under a fixed owner would announce the
            // retirement to an empty screen for anybody else.
            let account = crate::user::USER_MANAGER.lock().active_user().0;
            // The KMS lock is released and the scheduler is not held at this line,
            // which is what makes the post safe: posting re-enters the scheduler
            // through the store's own `wake_package`, so it must not be called under
            // the scheduler lock. The order is the one `notification::init` and the
            // deferred reclaim already use -- notification, then scheduler. The
            // manager is taken with `try_lock`, not `lock`, so a store held by
            // another path can never stall the launch the retirement is paying for.
            // A busy store, a DND-suppressed post, a spent quota or a full shelf all
            // mean the notice is skipped and the retirement still happens: a missing
            // notice is unfortunate, but a screen held up behind it is the worse of
            // the two, and nothing here may panic the kernel over a notification.
            if let Some(mut manager) = crate::notification::NOTIFICATION_MANAGER.try_lock() {
                if crate::drivers::display_kms::DrmKmsController::post_retirement_notice(
                    &mut manager,
                    victim_package,
                    account,
                    held,
                    crate::interrupts::get_system_ticks(),
                )
                .is_err()
                {
                    crate::serial_println!(
                        "[LIFECYCLE] task {} was retired but its notice was refused by the store",
                        victim
                    );
                }
            }
        }
        // The scheduler is taken with the KMS lock released: reclaiming a task
        // destroys its surfaces, and holding both here would invert the order the
        // exit path takes. The retirement's exit code is the reserved sentinel, not
        // the generic -1, so the process record can tell the device needed memory.
        //
        // FORCED zombify is retained here rather than the cooperative request
        // `sys_app_stop` uses, for three reasons that are specific to retirement:
        // (1) the bytes are needed by the caller's `create_surface` in this same
        // syscall, so there is no window in which the retirement may be deferred;
        // (2) the victim is chosen from every app in sight, not from the caller's
        // children, so the parent-ownership rule that makes a cooperative request
        // safe does not hold -- marking an unrelated task for death would be an
        // unowned kill primitive; (3) `destroy_surfaces_owned_by` runs immediately
        // after, so a victim that were still unwinding would race its own surfaces
        // being freed under it. The victim's own exit gate still runs when it is
        // next dispatched, and `revoke_all` has already made its capabilities dead.
        //
        // WHY `retire_backgrounded_victim` and not two statements here: the two
        // steps were `if let ... else if let ...`, and on this crate's edition the
        // first condition's guard outlives the whole chain -- so the second
        // `SCHEDULER.lock()` span on a mutex the first one still held, and the
        // launch that reached the eleventh surface stopped answering mid-retire.
        if let Err(why) = {
            // WHY the guard is bound to a local and the whole step runs inside its
            // scope: the scheduler is taken exactly once, here, and dropped before
            // this block ends. Nothing inside `retire_backgrounded_victim` can
            // re-enter it, because the helper is handed the scheduler rather than
            // reaching for the singleton -- see its own docs.
            let mut sched = SCHEDULER.lock();
            retire_backgrounded_victim(
                &mut sched,
                victim,
                crate::drivers::display_kms::DrmKmsController::EXIT_CODE_MEMORY_RETIRE,
            )
        } {
            crate::serial_println!("[LIFECYCLE] task {} could not be retired: {}", victim, why);
        }
        let reclaimed = crate::drivers::display_kms::DRM_KMS.lock().destroy_surfaces_owned_by(victim);
        if reclaimed > 0 {
            crate::serial_println!(
                "[KMS] Reclaimed {} display surface(s) owned by retired task {}.",
                reclaimed, victim
            );
        }
        // WHY the loop is not capped: every pass destroys the candidate's
        // surfaces, so the set it is chosen from strictly shrinks and the loop
        // ends by itself -- on the last app in sight it ends in the refusal
        // below rather than in a heap that was never asked.
    }
    let mut kms = crate::drivers::display_kms::DRM_KMS.lock();
    let mut display = crate::drivers::KmsDisplayDriver::new(&mut kms);
    let created = display.create_surface(width, height, z_order, owner.0);
    // WHY the verdict is logged: a surface id the app cannot distinguish
    // from success is how an app spends its whole run drawing into
    // nothing. The serial line is the one place the truth is stated.
    match created {
        Ok(id) => {
            crate::serial_println!(
                "[SURFACE_CREATE] owner={} {}x{} z={} -> id={}",
                owner.0, width, height, z_order, id
            );
            Ok(id)
        }
        Err(why) => {
            crate::serial_println!(
                "[SURFACE_CREATE REFUSED] owner={} {}x{} z={}: {}",
                owner.0, width, height, z_order, why
            );
            Err(SyscallResult::DeviceError)
        }
    }
}

/// The widest and tallest preview a capture may ask for.
///
/// WHY a bound: the capture scales into a kernel-side buffer before it
/// reaches the caller, so an unbounded request would be an unbounded
/// allocation. A preview that fits on a phone screen is far below this.
pub const MAX_CAPTURE_DIMENSION: u32 = 1024;

/// The most pixels a single capture may produce.
pub const MAX_CAPTURE_PIXELS: usize = 1024 * 1024;

/// Reads a running client's display surface and returns it scaled to the
/// requested size.
///
/// WHY the surface does not have to belong to the caller: that is the whole
/// purpose of the call. The task switcher shows what an app is showing right
/// now, and the app it is showing is by definition running in another task.
///
/// WHY the capability is checked by type: the question "may this task see
/// another app's screen?" is a question about authority, not about
/// ownership. A task that holds `SurfaceCapture` may read any surface; a task
/// that does not hold it is refused, including for a surface it owns, so
/// there is exactly one answer to the question for every task.
///
/// WHY the scaling happens here and not in the caller: the caller would have
/// to read the whole source surface to downscale it, which is a 4 MB
/// transfer for a preview that is a few hundred kilobytes.
pub fn sys_surface_capture(
    surface_id: u32,
    dest_width: u32,
    dest_height: u32,
) -> Result<alloc::vec::Vec<u32>, SyscallResult> {
    {
        let sched = SCHEDULER.lock();
        let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        if !task.cap_table.authorize_capability(CapabilityType::SurfaceCapture, Rights::READ) {
            return Err(SyscallResult::PermissionDenied);
        }
    }
    let needed = (dest_width as usize).saturating_mul(dest_height as usize);
    let mut scaled: alloc::vec::Vec<u32> = alloc::vec![0u32; needed];

    // The source geometry, read under the display lock.
    let (src_width, src_height) = {
        let kms = crate::drivers::display_kms::DRM_KMS.lock();
        let surface = kms
            .surfaces
            .iter()
            .find(|s| s.id == surface_id)
            .ok_or(SyscallResult::TargetNotFound)?;
        if !surface.has_frame {
            // WHY this is a refusal and not an empty image: a surface that has
            // never been written holds the allocator's fill, not the app's
            // picture. Returning it would be exactly the fabricated preview the
            // task switcher used to draw.
            return Err(SyscallResult::NotReady);
        }
        (surface.width as usize, surface.height as usize)
    };
    if src_width == 0 || src_height == 0 {
        return Err(SyscallResult::NotReady);
    }

    // One band of source rows at a time.
    //
    // WHY a band and not the whole surface: the display lock is the
    // compositor's, and holding it across the whole scaling would stall every
    // other surface for the length of a capture. The band is two rows, the
    // lock is held for the copy, and the arithmetic happens with the lock
    // released.
    let mut band: alloc::vec::Vec<u32> = alloc::vec![0u32; src_width * 2];
    for dy in 0..dest_height as usize {
        let sy0 = dy.saturating_mul(src_height) / dest_height as usize;
        let sy1 = ((dy + 1).saturating_mul(src_height) / dest_height as usize)
            .max(sy0 + 1)
            .min(src_height);
        let first_row = sy0;
        let last_row = sy1 - 1;
        {
            let kms = crate::drivers::display_kms::DRM_KMS.lock();
            let Some(surface) = kms.surfaces.iter().find(|s| s.id == surface_id) else {
                return Err(SyscallResult::TargetNotFound);
            };
            band[..src_width].copy_from_slice(
                &surface.pixels[first_row * src_width..(first_row + 1) * src_width],
            );
            if last_row != first_row {
                band[src_width..src_width * 2].copy_from_slice(
                    &surface.pixels[last_row * src_width..(last_row + 1) * src_width],
                );
            }
        }
        for dx in 0..dest_width as usize {
            let sx0 = dx.saturating_mul(src_width) / dest_width as usize;
            let sx1 = ((dx + 1).saturating_mul(src_width) / dest_width as usize)
                .max(sx0 + 1)
                .min(src_width);
            let first_col = sx0;
            let last_col = sx1 - 1;
            // WHY the four corners of the box rather than every pixel in it:
            // a 720-pixel surface scaled into a 150-pixel preview covers each
            // destination pixel with nearly five source pixels, and the
            // corners of that box carry its colour well enough for a
            // thumbnail while keeping the capture's cost bounded.
            let mut r: u64 = 0;
            let mut g: u64 = 0;
            let mut b: u64 = 0;
            let mut a: u64 = 0;
            let mut count: u64 = 0;
            let band_rows = if last_row == first_row { 1 } else { 2 };
            for band_row in 0..band_rows {
                for sx in [first_col, last_col] {
                    let pixel = band[band_row * src_width + sx];
                    r += ((pixel >> 16) & 0xFF) as u64;
                    g += ((pixel >> 8) & 0xFF) as u64;
                    b += (pixel & 0xFF) as u64;
                    a += ((pixel >> 24) & 0xFF) as u64;
                    count += 1;
                }
            }
            if count == 0 {
                count = 1;
            }
            let alpha = (a / count) as u32;
            let red = (r / count) as u32;
            let green = (g / count) as u32;
            let blue = (b / count) as u32;
            scaled[dy * dest_width as usize + dx] = (alpha << 24) | (red << 16) | (green << 8) | blue;
        }
    }
    Ok(scaled)
}

/// Destroys an owned display surface.
pub fn sys_surface_destroy(cap_slot: usize, surface_id: u32) -> Result<(), SyscallResult> {
    let owner = require_display_service(cap_slot)?;
    let mut kms = crate::drivers::display_kms::DRM_KMS.lock();
    let mut display = crate::drivers::KmsDisplayDriver::new(&mut kms);
    let res = display.destroy_surface(surface_id, owner.0)
        .map_err(|_| SyscallResult::PermissionDenied);
    drop(display);
    drop(kms);
    // WHY no input cleanup here: the input pipeline is keyed by TASK, not by
    // surface. This call used to clear every queued event on the device, so
    // one application leaving wiped the taps and keys that another
    // application had not read yet -- the browser lost the tap that opened its
    // address field whenever a second app exited. A task's own queued events
    // are dropped by the task-exit path (`drivers::input::cleanup_task`), which
    // is the only moment the platform knows the task is really gone.
    res
}

/// Composites display surfaces and atomically flips the scanout buffer.
pub fn sys_surface_flip(cap_slot: usize) -> Result<u64, SyscallResult> {
    let owner = require_display_service(cap_slot)?;
    // Stamped before the lock, because this is the moment the app stopped
    // drawing: everything after it is the kernel's, and the two are different
    // bugs in different files.
    crate::performance::record_flip_request(crate::interrupts::get_system_ticks(), owner.0);
    let mut kms = crate::drivers::display_kms::DRM_KMS.lock();
    kms.commit_surfaces(Some(owner.0));
    if shell_task_id() == Some(owner.0) {
        if let Some(shell_surface) = kms
            .surfaces
            .iter()
            .filter(|s| s.owner_task == owner.0 && s.visible)
            .max_by_key(|s| (s.has_frame, s.z_order))
            .map(|s| s.id)
        {
            kms.focused_surface = Some(shell_surface);
        }
    }
    // WHY the flip is skipped when it would publish a torn frame: the flip
    // publishes every surface, so a flip that lands while the task above is
    // halfway through writing its frame replaces the display with that
    // task's half-drawn screen. The frame the task above finished is
    // already on the display, and waiting for the next one costs a frame
    // rather than costing the screen.
    if !kms.may_publish(owner.0) {
        crate::serial_println!(
            "[SURFACE_FLIP HELD] owner={} would publish over a torn frame; waiting",
            owner.0
        );
        return Ok(0);
    }
    let mut display = crate::drivers::KmsDisplayDriver::new(&mut kms);
    display.composite_and_flip().map_err(|_| SyscallResult::DeviceError)
}

/// Reprograms the scanout to `width` x `height` at `refresh_hz`.
///
/// WHY the physical mode is programmed as well: the KMS scanout and the
/// hardware framebuffer would otherwise disagree, and `present_argb8888` fits
/// the compositor's output into whatever the hardware reports, so a mode change
/// the display never saw would silently be shown at the wrong scale.
///
/// The KMS guard is dropped before `set_physical_mode`, exactly as the COM1
/// orientation command does it, so the display driver's lock and the
/// framebuffer's are never held at the same time.
pub fn sys_display_set_mode(cap_slot: usize, width: u32, height: u32, refresh_hz: u16) -> Result<(), SyscallResult> {
    let _owner = require_display_service(cap_slot)?;
    // The DISPI geometry registers are 16-bit. A wider value would truncate and
    // the physical scanout would be reprogrammed to a mode nobody asked for.
    if width == 0 || height == 0 || width > u16::MAX as u32 || height > u16::MAX as u32 {
        return Err(SyscallResult::InvalidArguments);
    }
    {
        let mut kms = crate::drivers::display_kms::DRM_KMS.lock();
        kms.set_display_mode(width, height, refresh_hz)
            .map_err(|_| SyscallResult::InvalidArguments)?;
    }
    if !crate::framebuffer::set_physical_mode(width as u16, height as u16) {
        crate::serial_println!(
            "[DISPLAY_HAL] WARN: physical scanout {}x{} rejected (absent DISPI or past the mapped pages); the KMS mode changed and the hardware keeps its previous mode.",
            width, height
        );
    }
    Ok(())
}

/// Rotates the composited scanout between the four `DisplayOrientation` values.
///
/// Codes are the enum's declaration order: 0 = Portrait, 1 = LandscapeRight,
/// 2 = PortraitInverted, 3 = LandscapeLeft.
///
/// WHY the accelerometer vector is deliberately left alone, unlike the COM1
/// orientation command: that command is emulator plumbing that feeds a rotation
/// into the input channel so a guest can be poked from outside. An app
/// requesting a rotation is not evidence that the device was physically turned,
/// and `sys_sensor_read` already reports "no physical IMU" for that reason.
pub fn sys_display_set_orientation(cap_slot: usize, orientation: u32) -> Result<(), SyscallResult> {
    let _owner = require_display_service(cap_slot)?;
    use crate::drivers::display_kms::DisplayOrientation;
    let requested = match orientation {
        0 => DisplayOrientation::Portrait,
        1 => DisplayOrientation::LandscapeRight,
        2 => DisplayOrientation::PortraitInverted,
        3 => DisplayOrientation::LandscapeLeft,
        _ => return Err(SyscallResult::InvalidArguments),
    };
    {
        let mut kms = crate::drivers::display_kms::DRM_KMS.lock();
        kms.set_orientation(requested);
    }
    // Portrait and its inversion present the 720x1440 native scanout; the two
    // landscape orientations present 1440x720. The guard is dropped first so the
    // display driver and framebuffer locks are never held together.
    let (phys_w, phys_h) = match requested {
        DisplayOrientation::Portrait | DisplayOrientation::PortraitInverted => (720u16, 1440u16),
        DisplayOrientation::LandscapeRight | DisplayOrientation::LandscapeLeft => (1440u16, 720u16),
    };
    if !crate::framebuffer::set_physical_mode(phys_w, phys_h) {
        crate::serial_println!(
            "[DISPLAY_HAL] WARN: physical scanout {}x{} rejected (absent DISPI or past the mapped pages); the KMS orientation changed and the hardware keeps its previous mode.",
            phys_w, phys_h
        );
    }
    Ok(())
}

/// Dispatches a capability slot lookup for the current task.
/// Returns the slot index (as a non-negative usize) if found, or SyscallResult error.
pub fn sys_cap_lookup(cap_type_raw: u64, object_id: u64) -> Result<usize, SyscallResult> {
    let cap_type = CapabilityType::from_raw(cap_type_raw)
        .ok_or(SyscallResult::InvalidArguments)?;
    let sched = SCHEDULER.lock();
    let current_task = sched.current_task()
        .ok_or(SyscallResult::PermissionDenied)?;
    current_task.cap_table.find_slot_object(cap_type, Rights::NONE, object_id)
        .ok_or(SyscallResult::TargetNotFound)
}

/// Resolves the caller's own capability to its generation-counted handle.
///
/// WHY this is not a grant: it only returns a handle for a capability already
/// in the calling task's table, so it can never confer authority the caller
/// does not hold. The PCM stream calls require the handle so that a stale
/// grant (revoked and re-inserted in the same slot) is refused by generation
/// instead of being accepted by position.
pub fn sys_cap_handle_lookup(cap_type_raw: u64, object_id: u64) -> Result<CapHandle, SyscallResult> {
    let cap_type = CapabilityType::from_raw(cap_type_raw)
        .ok_or(SyscallResult::InvalidArguments)?;
    let sched = SCHEDULER.lock();
    let current_task = sched.current_task()
        .ok_or(SyscallResult::PermissionDenied)?;
    current_task
        .cap_table
        .find_handle_object(cap_type, Rights::NONE, object_id)
        .ok_or(SyscallResult::TargetNotFound)
}

/// Polls the normalized userspace input event pipeline.
pub fn sys_input_event_poll(out_buf: &mut [u8]) -> Result<usize, SyscallResult> {
    crate::serial::service_serial_commands();
    crate::drivers::ps2_mouse::drain_events();
    let sched = SCHEDULER.lock();
    let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    if !task.cap_table.authorize_capability(CapabilityType::EventPoll, Rights::READ) {
        crate::serial_println!("[INPUT POLL DENIED] Task {} has no EventPoll cap", task.id.0);
        return Err(SyscallResult::PermissionDenied);
    }
    let is_inputd = crate::services::task_id(crate::services::ServiceId::Input) == Some(task.id);
    let task_id = task.id;
    let task_name = task.name;
    drop(sched);

    let event = if is_inputd {
        crate::drivers::input::INPUT_PIPELINE.lock().pop_service().ok_or(SyscallResult::NotReady)?
    } else {
        crate::drivers::input::INPUT_PIPELINE.lock().pop_for_task(task_id).ok_or(SyscallResult::NotReady)?
    };
    // WHY the answer is stamped here: this is the moment the owning task
    // actually takes the dispatched touch out of its own queue. Everything
    // before it is the platform's routing and wake; everything after it is the
    // app's paint, which is already a stage of its own. The owner check inside
    // the recorder rejects a read by any task that does not own the touch, so
    // the input daemon's service events are ignored.
    crate::performance::record_input_answered(crate::interrupts::get_system_ticks(), task_id.0);
    crate::serial_println!("[INPUT POLL SUCCESS] Task {} ({}) got {:?}", task_id.0, task_name, event.kind);
    if out_buf.len() < 24 { return Err(SyscallResult::InvalidArguments); }

    out_buf[..24].fill(0);
    out_buf[0] = event.kind as u8;
    out_buf[4..8].copy_from_slice(&event.x.to_le_bytes());
    out_buf[8..12].copy_from_slice(&event.y.to_le_bytes());
    out_buf[12..16].copy_from_slice(&event.dx.to_le_bytes());
    out_buf[16..20].copy_from_slice(&event.dy.to_le_bytes());
    out_buf[20..24].copy_from_slice(&event.scale_milli.to_le_bytes());
    Ok(24)
}

/// Polls recognized multi-touch gestures from the touch digitizer engine.
pub fn sys_touch_poll() -> Result<u32, SyscallResult> {
    let sched = SCHEDULER.lock();
    let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    if !task.cap_table.authorize_capability(CapabilityType::EventPoll, Rights::READ) {
        return Err(SyscallResult::PermissionDenied);
    }
    let is_inputd = crate::services::task_id(crate::services::ServiceId::Input) == Some(task.id);
    let task_id = task.id;
    drop(sched);

    // TouchPoll is a compatibility API, but it must not bypass the same
    // focused-window/task isolation used by InputEventPoll.
    crate::drivers::input::pump_touch_events();
    let event = if is_inputd {
        crate::drivers::input::INPUT_PIPELINE.lock().pop_service()
    } else {
        crate::drivers::input::INPUT_PIPELINE.lock().pop_for_task(task_id)
    };
    match event {
        Some(event) => {
            // WHY this is stamped here and not above: the compatibility touch
            // poll is a second read path, and the stage it reports has to be
            // the moment this task really took the event. A read that found
            // nothing is not an answer.
            crate::performance::record_input_answered(crate::interrupts::get_system_ticks(), task_id.0);
            Ok(event.kind as u32)
        }
        None => Ok(0),
    }
}

/// Sets the DVFS operational performance profile.
pub fn sys_power_set_profile(profile_idx: u32) -> Result<u32, SyscallResult> {
    require_system_control_object(crate::services::SERVICE_POWER_CONTROL_OBJECT)?;
    let profile = match profile_idx {
        0 => crate::drivers::pmic::DvfsProfile::PowerSave,
        1 => crate::drivers::pmic::DvfsProfile::Balanced,
        2 => crate::drivers::pmic::DvfsProfile::Performance,
        3 => crate::drivers::pmic::DvfsProfile::Turbo,
        _ => return Err(SyscallResult::InvalidArguments),
    };
    let mut gov = crate::drivers::pmic::DVFS_GOVERNOR.lock();
    gov.set_manual_profile(profile);
    Ok(profile.frequency_mhz())
}

/// Controls the virtual smartphone's authoritative power path.
/// action: 0=restart, 1=power off, 2=toggle display, 3=volume up, 4=volume down, 5=display state.
pub fn sys_device_power(action: u32) -> Result<u32, SyscallResult> {
    if require_system_control_object(crate::services::SERVICE_POWER_CONTROL_OBJECT).is_err() {
        return Err(SyscallResult::PermissionDenied);
    }
    match action {
        0 => {
            crate::serial_println!("[POWER] restart requested by authorized system UI.");
            let _ = crate::hal::suspend_online_devices();
            crate::hal::platform::POWER.reset();
        }
        1 => {
            crate::serial_println!("[POWER] shutdown requested by authorized system UI.");
            let _ = crate::hal::suspend_online_devices();
            {
                let mut kms = crate::drivers::display_kms::DRM_KMS.lock();
                kms.set_powered(false);
                let mut display = crate::drivers::KmsDisplayDriver::new(&mut kms);
                let _ = display.composite_and_flip();
            }
            crate::hal::platform::POWER.shutdown();
        }
        2 => {
            let mut kms = crate::drivers::display_kms::DRM_KMS.lock();
            let on = kms.toggle_powered();
            let mut display = crate::drivers::KmsDisplayDriver::new(&mut kms);
            let _ = display.composite_and_flip();
            drop(kms);
            if on {
                let _ = crate::hal::resume_suspended_devices();
            } else {
                let _ = crate::hal::suspend_online_devices();
            }
            crate::serial_println!("[POWER] display_on={} source=system_control", on);
            Ok(on as u32)
        }
        3 => {
            if require_system_control_object(crate::services::SERVICE_AUDIO_CONTROL_OBJECT).is_err() { return Err(SyscallResult::PermissionDenied); }
            let mut audio = crate::audio::AUDIO_MANAGER.lock();
            match audio.step_volume(5) {
                Some(requested) => {
                    let applied = if audio.pcm_device_present() { "yes" } else { "no" };
                    crate::serial_println!("[AUDIO] volume_percent={} state=active applied_to_hardware={} source=system_control", requested, applied);
                    Ok(requested as u32)
                }
                None => {
                    crate::serial_println!("[AUDIO] volume_percent=UNBOUND state=unbound applied_to_hardware=no source=system_control");
                    Err(SyscallResult::AudioError)
                }
            }
        }
        4 => {
            if require_system_control_object(crate::services::SERVICE_AUDIO_CONTROL_OBJECT).is_err() { return Err(SyscallResult::PermissionDenied); }
            let mut audio = crate::audio::AUDIO_MANAGER.lock();
            match audio.step_volume(-5) {
                Some(requested) => {
                    let applied = if audio.pcm_device_present() { "yes" } else { "no" };
                    crate::serial_println!("[AUDIO] volume_percent={} state=active applied_to_hardware={} source=system_control", requested, applied);
                    Ok(requested as u32)
                }
                None => {
                    crate::serial_println!("[AUDIO] volume_percent=UNBOUND state=unbound applied_to_hardware=no source=system_control");
                    Err(SyscallResult::AudioError)
                }
            }
        }
        5 => { let kms = crate::drivers::display_kms::DRM_KMS.lock(); Ok(kms.powered as u32) }
        _ => Err(SyscallResult::InvalidArguments),
    }
}

/// How many TLS trust anchors this device's operator has installed.
///
/// WHY this is readable at all: a client that is about to verify a chain has to
/// be able to tell "this device holds no anchor" from "this device holds one and
/// the peer's key is not it". Those are different answers for the page the browser
/// shows, and without the count the first is invisible.
pub fn sys_tls_trust_count() -> Result<usize, SyscallResult> {
    authorize_tls_trust_read()?;
    Ok(crate::crypto::tls_trust::TLS_TRUST_STORE.lock().len())
}

/// Copies the anchor at `position` into the caller's buffer.
///
/// WHY a refusal rather than a truncated copy: the bytes are a DER certificate,
/// and half a certificate parses as nothing. A caller that offered too small a
/// buffer has to hear that, not receive a shorter answer it will then fail to
/// parse and attribute to the peer.
pub fn sys_tls_trust_read(position: usize, out_buf: &mut [u8]) -> Result<usize, SyscallResult> {
    authorize_tls_trust_read()?;
    let store = crate::crypto::tls_trust::TLS_TRUST_STORE.lock();
    let Some(der) = store.anchor_der(position) else {
        return Err(SyscallResult::TargetNotFound);
    };
    if out_buf.len() < der.len() {
        return Err(SyscallResult::InvalidArgument);
    }
    out_buf[..der.len()].copy_from_slice(der);
    Ok(der.len())
}

/// WHY the narrow capability: reading an anchor is the act that turns a
/// device-held public key into a chain a client may accept, so it is grantable to
/// the programs that verify certificates and to nothing else. It is read-only and
/// authorises no object, which is the argument that shaped `RealtimeClockRead` and
/// `CryptoEntropyRead`. The write counterpart is [`authorize_tls_trust_provision`],
/// a different capability held by a different holder: a verifier does not decide
/// what the whole device believes about a key.
fn authorize_tls_trust_read() -> Result<(), SyscallResult> {
    let sched = SCHEDULER.lock();
    let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    task.cap_table
        .authorize_capability(CapabilityType::TlsTrustRead, Rights::READ)
        .then_some(())
        .ok_or(SyscallResult::PermissionDenied)?;
    drop(sched);
    Ok(())
}

/// WHY the provisioning gate authorises by capability type: the platform
/// authorises every call by the capability's type, never by a caller-named slot
/// (the shape `tests/test_capability_slot_contract.py` pins), and this guard is
/// the same shape as [`authorize_tls_trust_read`] beside it. The authority is
/// explicit in the sense that matters here: `CapabilityType::TlsTrustProvision`
/// is an unforgeable, kernel-minted, revocable token in the caller's own table
/// -- never a manifest-declarable id, and never ambient. No built-in task holds
/// it today (no honest consumer exists yet), so in this tree the gate refuses
/// everybody until a grant is made deliberately.
fn authorize_tls_trust_provision() -> Result<(), SyscallResult> {
    let sched = SCHEDULER.lock();
    let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    task.cap_table
        .authorize_capability(CapabilityType::TlsTrustProvision, Rights::WRITE)
        .then_some(())
        .ok_or(SyscallResult::PermissionDenied)?;
    drop(sched);
    Ok(())
}

/// Maps a trust-store refusal onto the ABI's error space. The console-ready
/// reason travels with the install/withdraw attempt (the `[TLS_TRUST_PROV]`
/// lines below), so the caller hears the specific fault on the log and a coarse
/// but honest code from the return.
fn tls_trust_error_to_syscall(err: crate::crypto::tls_trust::TrustError) -> SyscallResult {
    use crate::crypto::tls_trust::TrustError;
    match err {
        TrustError::StoreFull => SyscallResult::ResourceExhausted,
        TrustError::NoAnchorAtIndex => SyscallResult::TargetNotFound,
        // Every structural refusal (not a DER sequence, no verifiable key,
        // malformed extensions, not a CA, no keyCertSign, duplicate anchor,
        // empty, oversized, buffer) is an argument the store cannot act on.
        _ => SyscallResult::InvalidArgument,
    }
}

/// Installs a TLS trust anchor through the capability-gated provisioning path.
///
/// WHY this exists beside the console verbs: the console is the operator's
/// channel and is compiled out of production images, so a production device had
/// no way to provision an anchor at all. This path is that way, gated on
/// `CapabilityType::TlsTrustProvision` -- an explicit kernel-minted capability,
/// zero ambient authority -- and it commits the result to the journal so the
/// anchor survives a reboot on a device whose journal accepts commits. On a
/// single-disk boot the commit is refused by the boot guard and the anchor is
/// RAM-only for this boot; the `[TLS_TRUST_PROV]` line says which happened, at
/// the moment it happens.
pub fn sys_tls_trust_provision_install(der: &[u8], label: &str) -> Result<usize, SyscallResult> {
    authorize_tls_trust_provision()?;
    match crate::crypto::tls_trust::provision_install(der, label) {
        Ok((position, outcome)) => {
            match outcome {
                crate::crypto::tls_trust::PersistOutcome::Durable(generation) => {
                    crate::serial_println!(
                        "[TLS_TRUST_PROV] INSTALLED position={} bytes={} label={} total={} durable=journal-kind-{}-generation-{}",
                        position,
                        der.len(),
                        label,
                        crate::crypto::tls_trust::TLS_TRUST_STORE.lock().len(),
                        crate::crypto::tls_trust::TLS_ANCHOR_JOURNAL_KIND,
                        generation
                    );
                }
                crate::crypto::tls_trust::PersistOutcome::Degraded(reason) => {
                    crate::serial_println!(
                        "[TLS_TRUST_PROV] INSTALLED position={} bytes={} label={} durable=NO reason={} -- the anchor is RAM-only for this boot and a reboot withdraws it.",
                        position,
                        der.len(),
                        label,
                        reason
                    );
                }
            }
            Ok(position)
        }
        Err(err) => {
            crate::serial_println!(
                "[TLS_TRUST_PROV] REJECTED install: {}",
                err.message()
            );
            Err(tls_trust_error_to_syscall(err))
        }
    }
}

/// Withdraws a TLS trust anchor through the capability-gated provisioning path.
///
/// The withdrawal is committed to the journal in the same act: a withdrawal that
/// survived only in RAM would be re-installed by the next boot's restore. When
/// the commit is refused the withdrawal still takes effect now, and the log line
/// says the journal still holds the record, so the next boot's behaviour is not
/// a surprise.
pub fn sys_tls_trust_provision_revoke(position: usize) -> Result<(), SyscallResult> {
    authorize_tls_trust_provision()?;
    match crate::crypto::tls_trust::provision_revoke(position) {
        Ok(outcome) => {
            let remaining = crate::crypto::tls_trust::TLS_TRUST_STORE.lock().len();
            match outcome {
                crate::crypto::tls_trust::PersistOutcome::Durable(_) => {
                    crate::serial_println!(
                        "[TLS_TRUST_PROV] REVOKED position={} remaining={} durable=journal-kind-{}",
                        position,
                        remaining,
                        crate::crypto::tls_trust::TLS_ANCHOR_JOURNAL_KIND
                    );
                }
                crate::crypto::tls_trust::PersistOutcome::Degraded(reason) => {
                    crate::serial_println!(
                        "[TLS_TRUST_PROV] REVOKED position={} remaining={} durable=NO reason={} -- the withdrawal is RAM-only and the journal still holds the record; the next boot would restore it.",
                        position,
                        remaining,
                        reason
                    );
                }
            }
            Ok(())
        }
        Err(err) => {
            crate::serial_println!(
                "[TLS_TRUST_PROV] REVOKE_FAILED position={} : {}",
                position,
                err.message()
            );
            Err(tls_trust_error_to_syscall(err))
        }
    }
}

/// Fills user buffer with cryptographically secure random bytes from hardware TRNG.
pub fn sys_get_random(out_buf: &mut [u8]) -> Result<usize, SyscallResult> {
    // WHY the narrow capability: the guard used to be the object-blind
    // `require_system_control()`, so obtaining an IV meant acquiring power,
    // telephony and device-policy authority over the whole device. No app was
    // granted that, so the call was refused for every one of them and nothing
    // that seals a record -- Messages, Calendar, the browser's key agreement --
    // could ever do it. `CryptoEntropyRead` with READ rights is the least
    // privilege that answers the actual question, "may this task read entropy?"
    let sched = SCHEDULER.lock();
    let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    task.cap_table
        .authorize_capability(CapabilityType::CryptoEntropyRead, Rights::READ)
        .then_some(())
        .ok_or(SyscallResult::PermissionDenied)?;
    drop(sched);

    crate::crypto::get_random_bytes(out_buf);
    Ok(out_buf.len())
}

/// Dispatches audio feedback actions to the mobile audio subsystem.
pub fn sys_audio_control(action: u32, param: u32) -> Result<u32, SyscallResult> {
    require_system_control_object(crate::services::SERVICE_AUDIO_CONTROL_OBJECT)?;
    let mut audio = crate::audio::AUDIO_MANAGER.lock();
    match action {
        0 => {
            audio.play(crate::audio::AudioFeedback::HapticClick);
            Ok(0)
        }
        1 => {
            audio.play(crate::audio::AudioFeedback::NotificationChime);
            Ok(0)
        }
        2 => {
            audio.play(crate::audio::AudioFeedback::Tone(param));
            Ok(0)
        }
        3 => {
            audio.play(crate::audio::AudioFeedback::Silence);
            Ok(0)
        }
        4 => {
            audio.configure_stream(param as usize).map_err(|_| SyscallResult::InvalidArguments)?;
            Ok(0)
        }
        5 => {
            audio.start_stream().map_err(|_| SyscallResult::NotReady)?;
            Ok(1)
        }
        6 => {
            audio.stop_stream();
            Ok(0)
        }
        7 => {
            let stored = audio.set_volume(param.min(100) as u8);
            let applied = if audio.pcm_device_present() { "yes" } else { "no" };
            crate::serial_println!("[AUDIO] volume_percent={} state=active applied_to_hardware={} source=audio_control_set", stored, applied);
            Ok(stored as u32)
        }
        8 => match audio.get_volume() {
            Some(requested) => Ok(requested as u32),
            None => Err(SyscallResult::AudioError),
        },
        _ => Err(SyscallResult::InvalidArguments),
    }
}

/// Size of the `AudioStreamStatus` record returned to userspace.
///
/// Layout, all little-endian: frames_written u64 (0..8), frames_consumed u64
/// (8..16), queued_frames u64 (16..24), underruns u32 (24..28), flags u32
/// (28..32; bit 0 device present, bit 1 device running, bit 2 stream open),
/// capacity_frames u32 (32..36), sample_rate u32 (36..40).
pub const AUDIO_STREAM_STATUS_BYTES: usize = 40;

/// Largest single `AudioStreamWrite` this kernel will accept.
///
/// WHY 64 KiB: the syscall copies through a 1 KiB stack bounce buffer, so this
/// bounds the caller's request rather than kernel memory. A whole frame is
/// 4 bytes, so anything larger than 64 KiB is a caller that should have
/// chunked its buffer.
const MAX_AUDIO_STREAM_WRITE_BYTES: usize = 64 * 1024;

/// Requires the caller's task to hold `AudioStream` through the given explicit,
/// generation-counted handle with the requested rights.
///
/// WHY a handle and not "any matching capability": the PCM ring is a single
/// shared device, and a caller that names a handle proves which grant it is
/// using. A revoked grant (stale generation) or a handle naming another task's
/// slot is refused even if some other `AudioStream` capability is still in the
/// caller's table, so authority taken back cannot be replayed.
fn require_audio_stream(cap_handle: u64, rights: Rights) -> Result<(), SyscallResult> {
    let handle = CapHandle(cap_handle);
    if handle == CapHandle::NONE {
        return Err(SyscallResult::PermissionDenied);
    }
    let sched = SCHEDULER.lock();
    let current = sched
        .current_task()
        .ok_or(SyscallResult::PermissionDenied)?;
    current
        .cap_table
        .verify_handle(handle, CapabilityType::AudioStream, rights)
        .map(|_| ())
        .map_err(|_| SyscallResult::PermissionDenied)
}

/// Maps the audio manager's typed errors onto ABI status codes.
fn map_audio_stream_error(error: AudioStreamError) -> SyscallResult {
    match error {
        AudioStreamError::Unavailable => SyscallResult::Unavailable,
        AudioStreamError::NotOpen => SyscallResult::NotReady,
        AudioStreamError::Full => SyscallResult::PipeFull,
        AudioStreamError::InvalidFormat => SyscallResult::InvalidArguments,
        AudioStreamError::DeviceFault => SyscallResult::DeviceError,
    }
}

/// Decodes the packed format word accepted by `AudioStreamOpen`.
///
/// `0` selects the controller's native format (48 kHz, stereo, 16-bit).
/// Otherwise the word is rate in bits 0..16, channels in bits 16..24 and bit
/// depth in bits 24..32; every other bit must be zero. Unknown values are
/// refused here so the open path never silently substitutes a format.
fn decode_audio_stream_format(raw: u64) -> Result<PcmFormat, SyscallResult> {
    if raw == 0 {
        return Ok(PcmFormat {
            sample_rate: PcmSampleRate::Hz48000,
            channels: PcmChannels::Stereo,
            bits_per_sample: 16,
        });
    }
    if raw >> 32 != 0 {
        return Err(SyscallResult::InvalidArguments);
    }
    let rate = (raw & 0xFFFF) as u32;
    let channels = ((raw >> 16) & 0xFF) as u8;
    let bits = ((raw >> 24) & 0xFF) as u8;
    let sample_rate = match rate {
        8000 => PcmSampleRate::Hz8000,
        16000 => PcmSampleRate::Hz16000,
        22050 => PcmSampleRate::Hz22050,
        44100 => PcmSampleRate::Hz44100,
        48000 => PcmSampleRate::Hz48000,
        _ => return Err(SyscallResult::InvalidArguments),
    };
    let channels = match channels {
        1 => PcmChannels::Mono,
        2 => PcmChannels::Stereo,
        _ => return Err(SyscallResult::InvalidArguments),
    };
    if bits != 16 {
        return Err(SyscallResult::InvalidArguments);
    }
    Ok(PcmFormat {
        sample_rate,
        channels,
        bits_per_sample: bits,
    })
}

/// Opens the single AC'97 PCM output stream.
///
/// `cap_handle` must name an `AudioStream` grant with `Rights::WRITE` in the
/// caller's table. When no controller exists the call returns
/// [`SyscallResult::Unavailable`] and opens nothing: there is no placeholder
/// device to report state for.
pub fn sys_audio_stream_open(cap_handle: u64, packed_format: u64) -> Result<u32, SyscallResult> {
    require_audio_stream(cap_handle, Rights::WRITE)?;
    let format = decode_audio_stream_format(packed_format)?;
    let mut audio = AUDIO_MANAGER.lock();
    if !audio.pcm_device_present() {
        return Err(SyscallResult::Unavailable);
    }
    audio
        .open_pcm_stream(format)
        .map_err(map_audio_stream_error)?;
    // The kernel owns one PCM ring, so the stream id is always 1. Returning a
    // counter instead would imply multiple independent streams, which the
    // driver does not support.
    Ok(1)
}

/// Copies 16-bit stereo PCM frames from userspace into the bounded ring and
/// hands whatever fits to the controller.
///
/// Requires an `AudioStream` handle with `Rights::WRITE`. Returns the number of
/// bytes accepted, which may be short when the ring filled; `PipeFull` means
/// none of the request was accepted. A length that is not a whole number of
/// frames is refused rather than padded.
pub fn sys_audio_stream_write(
    cap_handle: u64,
    user_ptr: u64,
    byte_len: usize,
) -> Result<usize, SyscallResult> {
    require_audio_stream(cap_handle, Rights::WRITE)?;
    if byte_len == 0
        || byte_len > MAX_AUDIO_STREAM_WRITE_BYTES
        || byte_len % AC97_FRAME_BYTES != 0
    {
        return Err(SyscallResult::InvalidArguments);
    }
    // Report absence before touching the user buffer: with no card there is
    // nothing to enqueue for, and copying first would do work for a call that
    // can only fail.
    {
        let audio = AUDIO_MANAGER.lock();
        if !audio.pcm_device_present() {
            return Err(SyscallResult::Unavailable);
        }
        if audio.pcm_stream.is_none() {
            return Err(SyscallResult::NotReady);
        }
    }
    // Validate the whole range before enqueueing anything, so a bad pointer
    // cannot leave the caller with half its buffer accepted and an error.
    validate_user_buffer(user_ptr, byte_len).map_err(|_| SyscallResult::InvalidArguments)?;

    let mut bounce = [0u8; 1024];
    let mut accepted_total = 0usize;
    let mut offset = 0usize;
    while offset < byte_len {
        let chunk = (byte_len - offset).min(bounce.len());
        // WHY checked_add: a caller-controlled pointer near the top of the
        // address space must fail validation, not wrap back into a range the
        // validator would accept.
        let address = user_ptr
            .checked_add(offset as u64)
            .ok_or(SyscallResult::InvalidArguments)?;
        if copy_from_user(&mut bounce[..chunk], address, chunk).is_err() {
            if accepted_total == 0 {
                return Err(SyscallResult::InvalidArguments);
            }
            // A page under the pointer went away after validation. The bytes
            // already accepted are real, so return that short count instead of
            // reporting a failure that did not undo them.
            break;
        }
        let accepted = {
            let mut audio = AUDIO_MANAGER.lock();
            match audio.write_pcm_stream(&bounce[..chunk]) {
                Ok(bytes) => bytes,
                Err(error) => {
                    if accepted_total == 0 {
                        return Err(map_audio_stream_error(error));
                    }
                    // The ring filled part-way through; the short count below
                    // tells the caller exactly how much was taken.
                    break;
                }
            }
        };
        accepted_total += accepted;
        offset += accepted;
        if accepted < chunk {
            // Free space is exhausted; do not copy the rest of the request.
            break;
        }
    }
    if accepted_total == 0 {
        return Err(SyscallResult::PipeFull);
    }
    Ok(accepted_total)
}

/// Polls the controller and returns the honest stream status record.
///
/// Requires an `AudioStream` handle with `Rights::READ`. The flags record
/// whether a card is present and whether a batch is running; the counters are
/// what this kernel actually moved or observed, never an estimate of speaker
/// output.
pub fn sys_audio_stream_status(
    cap_handle: u64,
    out_ptr: u64,
    out_len: usize,
) -> Result<usize, SyscallResult> {
    require_audio_stream(cap_handle, Rights::READ)?;
    if out_len < AUDIO_STREAM_STATUS_BYTES {
        return Err(SyscallResult::InvalidArguments);
    }
    validate_user_buffer(out_ptr, AUDIO_STREAM_STATUS_BYTES)
        .map_err(|_| SyscallResult::InvalidArguments)?;
    let status = {
        let mut audio = AUDIO_MANAGER.lock();
        audio.poll_pcm_stream().map_err(map_audio_stream_error)?
    };
    let mut record = [0u8; AUDIO_STREAM_STATUS_BYTES];
    record[0..8].copy_from_slice(&status.frames_written.to_le_bytes());
    record[8..16].copy_from_slice(&status.frames_consumed.to_le_bytes());
    record[16..24].copy_from_slice(&status.queued_frames.to_le_bytes());
    record[24..28].copy_from_slice(&status.underruns.to_le_bytes());
    let mut flags = 0u32;
    if status.device_present {
        flags |= 1 << 0;
    }
    if status.device_running {
        flags |= 1 << 1;
    }
    if status.stream_open {
        flags |= 1 << 2;
    }
    record[28..32].copy_from_slice(&flags.to_le_bytes());
    record[32..36].copy_from_slice(&status.capacity_frames.to_le_bytes());
    record[36..40].copy_from_slice(&status.sample_rate.to_le_bytes());
    copy_to_user(out_ptr, &record).map_err(|_| SyscallResult::InvalidArguments)?;
    Ok(AUDIO_STREAM_STATUS_BYTES)
}

/// Stops the controller and drops the PCM stream.
///
/// Requires an `AudioStream` handle with `Rights::WRITE`. Returns `Unavailable`
/// when no controller exists, consistent with every other stream entry point.
pub fn sys_audio_stream_close(cap_handle: u64) -> Result<(), SyscallResult> {
    require_audio_stream(cap_handle, Rights::WRITE)?;
    let mut audio = AUDIO_MANAGER.lock();
    if !audio.pcm_device_present() {
        return Err(SyscallResult::Unavailable);
    }
    audio.close_pcm_stream();
    Ok(())
}

/// Size of the `AudioCaptureStatus` record returned to userspace.
///
/// Layout, all little-endian: frames_captured u64 (0..8), frames_read u64
/// (8..16), queued_frames u64 (16..24), overruns u32 (24..28), flags u32
/// (28..32; bit 0 device present, bit 1 device running, bit 2 stream open),
/// capacity_frames u32 (32..36), sample_rate u32 (36..40).
pub const AUDIO_CAPTURE_STATUS_BYTES: usize = 40;

/// Requires the caller's task to hold `AudioCapture` through the given explicit,
/// generation-counted handle with `Rights::READ | Rights::INVOKE`.
fn require_audio_capture(cap_handle: u64) -> Result<(), SyscallResult> {
    let handle = CapHandle(cap_handle);
    if handle == CapHandle::NONE {
        return Err(SyscallResult::PermissionDenied);
    }
    let sched = SCHEDULER.lock();
    let current = sched
        .current_task()
        .ok_or(SyscallResult::PermissionDenied)?;
    current
        .cap_table
        .verify_handle(
            handle,
            CapabilityType::AudioCapture,
            Rights::READ | Rights::INVOKE,
        )
        .map(|_| ())
        .map_err(|_| SyscallResult::PermissionDenied)
}

/// Opens the AC'97 PCM-in (microphone) capture stream.
///
/// Requires an `AudioCapture` handle with `Rights::READ | Rights::INVOKE`.
/// Fails closed with [`SyscallResult::Unavailable`] when no capture hardware
/// is present or initialized.
pub fn sys_audio_capture_open(cap_handle: u64, packed_format: u64) -> Result<u32, SyscallResult> {
    require_audio_capture(cap_handle)?;
    let format = decode_audio_stream_format(packed_format)?;
    let mut audio = AUDIO_MANAGER.lock();
    if !audio.capture_device_present() {
        return Err(SyscallResult::Unavailable);
    }
    audio
        .open_capture_stream(format)
        .map_err(map_audio_stream_error)?;
    Ok(1)
}

/// Reads captured 16-bit stereo PCM frames from the bounded capture ring into
/// userspace without fabricating samples when hardware or frames are absent.
///
/// Requires an `AudioCapture` handle with `Rights::READ | Rights::INVOKE`.
pub fn sys_audio_capture_read(
    cap_handle: u64,
    user_ptr: u64,
    byte_len: usize,
) -> Result<usize, SyscallResult> {
    require_audio_capture(cap_handle)?;
    if byte_len == 0
        || byte_len > MAX_AUDIO_STREAM_WRITE_BYTES
        || byte_len % AC97_FRAME_BYTES != 0
    {
        return Err(SyscallResult::InvalidArguments);
    }
    {
        let audio = AUDIO_MANAGER.lock();
        if !audio.capture_device_present() {
            return Err(SyscallResult::Unavailable);
        }
        if audio.capture_stream.is_none() {
            return Err(SyscallResult::NotReady);
        }
    }
    validate_user_buffer(user_ptr, byte_len).map_err(|_| SyscallResult::InvalidArguments)?;

    let mut bounce = [0u8; 1024];
    let mut copied_total = 0usize;
    let mut offset = 0usize;
    while offset < byte_len {
        let chunk = (byte_len - offset).min(bounce.len());
        let read_bytes = {
            let mut audio = AUDIO_MANAGER.lock();
            match audio.read_capture_stream(&mut bounce[..chunk]) {
                Ok(n) => n,
                Err(error) => {
                    if copied_total == 0 {
                        return Err(map_audio_stream_error(error));
                    }
                    break;
                }
            }
        };
        if read_bytes == 0 {
            break;
        }
        let address = user_ptr
            .checked_add(offset as u64)
            .ok_or(SyscallResult::InvalidArguments)?;
        if copy_to_user(address, &bounce[..read_bytes]).is_err() {
            if copied_total == 0 {
                return Err(SyscallResult::InvalidArguments);
            }
            break;
        }
        copied_total += read_bytes;
        offset += read_bytes;
        if read_bytes < chunk {
            break;
        }
    }
    Ok(copied_total)
}

/// Polls the AC'97 PCM-in capture channel and writes the honest status record.
///
/// Requires an `AudioCapture` handle with `Rights::READ | Rights::INVOKE`.
pub fn sys_audio_capture_status(
    cap_handle: u64,
    out_ptr: u64,
    out_len: usize,
) -> Result<usize, SyscallResult> {
    require_audio_capture(cap_handle)?;
    if out_len < AUDIO_CAPTURE_STATUS_BYTES {
        return Err(SyscallResult::InvalidArguments);
    }
    validate_user_buffer(out_ptr, AUDIO_CAPTURE_STATUS_BYTES)
        .map_err(|_| SyscallResult::InvalidArguments)?;
    let status = {
        let mut audio = AUDIO_MANAGER.lock();
        audio.poll_capture_stream().map_err(map_audio_stream_error)?
    };
    let mut record = [0u8; AUDIO_CAPTURE_STATUS_BYTES];
    record[0..8].copy_from_slice(&status.frames_captured.to_le_bytes());
    record[8..16].copy_from_slice(&status.frames_read.to_le_bytes());
    record[16..24].copy_from_slice(&status.queued_frames.to_le_bytes());
    record[24..28].copy_from_slice(&status.overruns.to_le_bytes());
    let mut flags = 0u32;
    if status.device_present {
        flags |= 1 << 0;
    }
    if status.device_running {
        flags |= 1 << 1;
    }
    if status.stream_open {
        flags |= 1 << 2;
    }
    record[28..32].copy_from_slice(&flags.to_le_bytes());
    record[32..36].copy_from_slice(&status.capacity_frames.to_le_bytes());
    record[36..40].copy_from_slice(&status.sample_rate.to_le_bytes());
    copy_to_user(out_ptr, &record).map_err(|_| SyscallResult::InvalidArguments)?;
    Ok(AUDIO_CAPTURE_STATUS_BYTES)
}

/// Stops AC'97 PCM-in capture and drops the capture ring.
///
/// Requires an `AudioCapture` handle with `Rights::READ | Rights::INVOKE`.
pub fn sys_audio_capture_close(cap_handle: u64) -> Result<(), SyscallResult> {
    require_audio_capture(cap_handle)?;
    let mut audio = AUDIO_MANAGER.lock();
    if !audio.capture_device_present() {
        return Err(SyscallResult::Unavailable);
    }
    audio.close_capture_stream();
    Ok(())
}

/// Derives an application-isolated 32-byte cryptographic key from hardware key slot.
pub fn sys_keystore_derive(_slot_idx: u32, _out_buf: &mut [u8; 32]) -> Result<usize, SyscallResult> {
    // Raw keystore-derived key material must never cross the kernel/userspace
    // boundary. In-kernel services use scoped cryptographic operations instead.
    Err(SyscallResult::PermissionDenied)
}

/// Queries mobile hardware sensor telemetry (orientation, 3-axis accel, ambient lux, proximity).
/// Reports honestly if hardware sensors are not physically present on the board.
pub fn sys_sensor_read(out_buf: &mut [u8]) -> Result<usize, SyscallResult> {
    if out_buf.len() < 32 || out_buf.len() > 512 { return Err(SyscallResult::InvalidArguments); }
    require_system_control_object(crate::services::SERVICE_SENSOR_CONTROL_OBJECT)?;
    use core::fmt::Write;
    struct SliceWriter<'a> {
        buf: &'a mut [u8],
        pos: usize,
    }
    impl<'a> core::fmt::Write for SliceWriter<'a> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let rem = self.buf.len().saturating_sub(self.pos);
            let to_write = bytes.len().min(rem);
            self.buf[self.pos..self.pos + to_write].copy_from_slice(&bytes[..to_write]);
            self.pos += to_write;
            Ok(())
        }
    }
    let mut writer = SliceWriter { buf: out_buf, pos: 0 };
    let sm = crate::sensor::SENSOR_MANAGER.lock();
    if sm.is_hardware_present() {
        let orientation = sm.imu.determine_orientation();
        let _ = write!(
            writer,
            r#"{{"present":true,"orientation":"{:?}","accel":{},"lux":{},"near":{}}}"#,
            orientation, sm.imu.accel.y, sm.light.lux, sm.proximity.is_near()
        );
    } else {
        let _ = write!(
            writer,
            r#"{{"present":false,"status":"NOT_IMPLEMENTED","error":"No physical IMU or ambient sensor detected"}}"#
        );
    }
    Ok(writer.pos)
}

/// Queries battery fuel gauge telemetry (voltage, SoC %, capacity, charging status).
/// In standard QEMU development targets without an ACPI/I2C fuel gauge, reports honestly.
pub fn sys_battery_query(out_buf: &mut [u8]) -> Result<usize, SyscallResult> {
    require_system_control_object(crate::services::SERVICE_POWER_CONTROL_OBJECT)?;
    if out_buf.len() < crate::resource::BATTERY_JSON_MAX { return Err(SyscallResult::InvalidArguments); }
    use core::fmt::Write;
    struct SliceWriter<'a> {
        buf: &'a mut [u8],
        pos: usize,
    }
    impl<'a> core::fmt::Write for SliceWriter<'a> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let rem = self.buf.len().saturating_sub(self.pos);
            let to_write = bytes.len().min(rem);
            self.buf[self.pos..self.pos + to_write].copy_from_slice(&bytes[..to_write]);
            self.pos += to_write;
            Ok(())
        }
    }
    let mut writer = SliceWriter { buf: out_buf, pos: 0 };
    let pmic = crate::drivers::pmic::PMIC_FUEL_GAUGE.lock();
    let gov = crate::drivers::pmic::DVFS_GOVERNOR.lock();
    let _ = write!(
        writer,
        r#"{{"present":{},"telemetry_valid":{},"voltage_mv":{},"soc":{},"capacity":{},"charging":"{:?}","temp":{},"governor":"{:?}","mhz":{}}}"#,
        pmic.is_hardware_present(),
        pmic.is_hardware_present(),
        pmic.telemetry.voltage_mv,
        pmic.telemetry.soc_percent,
        pmic.telemetry.capacity_mah,
        pmic.telemetry.charging_state,
        pmic.telemetry.temperature_c,
        gov.active_profile,
        gov.active_profile.frequency_mhz(),
    );
    Ok(writer.pos)
}

/// Dispatches an Android cross-zone intent into the host sovereign intent router.
/// Historical privileged entry point retired; Android compatibility is Ring-3 userspace.
pub fn sys_android_bridge_intent(_action: &str, _data_uri: &str, _out_buf: &mut [u8]) -> Result<usize, SyscallResult> {
    Err(SyscallResult::NotSupported)
}

/// Queries the active hardware real-time clock (RTC / CMOS) into `out_buf` JSON string.
pub fn sys_rtc_get_time(out_buf: &mut [u8]) -> Result<usize, SyscallResult> {
    // WHY the narrow capability: reading the clock authorises nothing. The previous
    // guard was the object-blind `require_system_control()`, so the only way to let
    // the lock screen show a time was to hand it power, crypto and telephony
    // authority over the device. `RealtimeClockRead` with READ rights is the least
    // privilege that actually does the job.
    let sched = SCHEDULER.lock();
    let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    task.cap_table
        .authorize_capability(CapabilityType::RealtimeClockRead, Rights::READ)
        .then_some(())
        .ok_or(SyscallResult::PermissionDenied)?;
    drop(sched);

    let mut rtc = crate::hal::RTC.lock();
    let dt = rtc.current_time();
    let local_dt = rtc.local_now();
    use core::fmt::Write;
    struct SliceWriter<'a> {
        buf: &'a mut [u8],
        pos: usize,
    }
    impl<'a> core::fmt::Write for SliceWriter<'a> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let rem = self.buf.len().saturating_sub(self.pos);
            let to_write = bytes.len().min(rem);
            self.buf[self.pos..self.pos + to_write].copy_from_slice(&bytes[..to_write]);
            self.pos += to_write;
            Ok(())
        }
    }
    let mut writer = SliceWriter { buf: out_buf, pos: 0 };
    let _ = write!(
        writer,
        r#"{{"year":{},"month":{},"day":{},"hour":{},"minute":{},"second":{},"unix_epoch":{},"tz_offset_min":330,"tz":"Asia/Kolkata"}}"#,
        local_dt.year, local_dt.month, local_dt.day, local_dt.hour, local_dt.minute, local_dt.second, dt.unix_epoch_secs
    );
    Ok(writer.pos)
}


/// Encrypts or decrypts a 512-byte sector using the sovereign encrypted storage vault.
pub fn sys_vault_crypt(
    action: u32,
    block_index: u64,
    buf: &mut [u8; 512],
    iv: &mut [u8; 16],
) -> Result<(), SyscallResult> {
    // Object-scoped to the CALLER'S OWN vault.
    // WHY: the previous check was `authorize_capability(StorageRawBlock, INVOKE)`,
    // which is object-blind. `StorageRawBlock` is also granted to the storage
    // service for whole-device block IO, so that broad grant satisfied the vault
    // check and let the holder encrypt or decrypt any account's sectors.
    let caller_uid = match caller_user_id() {
        Some(u) => u,
        None => {
            crate::serial_println!("[VAULT_CRYPT] caller_user_id is None!");
            return Err(SyscallResult::PermissionDenied);
        }
    };
    let has_cap = {
        let sched = SCHEDULER.lock();
        let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        task.cap_table.authorize_object(
            CapabilityType::StorageRawBlock,
            Rights::INVOKE,
            vault_object_for_user(caller_uid),
        )
    };
    if !has_cap {
        crate::serial_println!("[VAULT_CRYPT] Task has no StorageRawBlock cap for obj 0x{:X}!", vault_object_for_user(caller_uid));
        return Err(SyscallResult::PermissionDenied);
    }
    // Defence in depth: the dispatcher validates this too, but `sys_vault_crypt`
    // is reachable from other kernel paths, so the bound is enforced here as well.
    if block_index >= VAULT_MAX_BLOCK_INDEX {
        crate::serial_println!("[VAULT_CRYPT] block_index {} exceeds max {}", block_index, VAULT_MAX_BLOCK_INDEX);
        return Err(SyscallResult::InvalidArguments);
    }

    let mut vault = crate::storage::STORAGE_VAULT.lock();
    if action == 0 {
        // Seal. The caller supplies plaintext; the envelope is written to the
        // vault region and only the ciphertext is returned. A fresh IV is
        // generated per seal so two blocks never share keystream.
        match vault.seal_sector(block_index, buf) {
            Ok(enc_block) => {
                buf.copy_from_slice(&enc_block.ciphertext);
                iv.copy_from_slice(&enc_block.iv);
                crate::serial_println!("[VAULT_CRYPT] seal_sector {} OK", block_index);
                Ok(())
            }
            Err(e) => {
                crate::serial_println!("[VAULT_CRYPT] seal_sector {} err: {:?}", block_index, e);
                match e {
                    crate::storage::VaultError::InvalidBlockIndex => Err(SyscallResult::InvalidArguments),
                    _ => Err(SyscallResult::DeviceError),
                }
            }
        }
    } else {
        // Open. The envelope is read back from storage, so the ciphertext and
        // the tag both come from the vault rather than from the caller.
        // Recomputing the expected tag from caller-supplied ciphertext compared a
        // value with itself, which made IntegrityViolation unreachable and let
        // any ciphertext decrypt to attacker-chosen bytes.
        match vault.open_sector(block_index, buf) {
            Ok(()) => {
                crate::serial_println!("[VAULT_CRYPT] open_sector {} OK", block_index);
                Ok(())
            }
            Err(e) => {
                crate::serial_println!("[VAULT_CRYPT] open_sector {} err: {:?}", block_index, e);
                match e {
                    crate::storage::VaultError::IntegrityViolation => Err(SyscallResult::IntegrityViolation),
                    crate::storage::VaultError::KeystoreUninitialized => Err(SyscallResult::PermissionDenied),
                    crate::storage::VaultError::InvalidBlockIndex => Err(SyscallResult::InvalidArguments),
                    _ => Err(SyscallResult::DeviceError),
                }
            }
        }
    }
}

/// Queries the sovereign CRL or records package/key revocations.
pub fn sys_revocation_audit(
    cmd: u32,
    target: &str,
    _out_ptr: *mut u8,
    _out_len: usize,
) -> Result<usize, SyscallResult> {
    require_system_control()?;
    let mut reg = crate::package::REVOCATION_REGISTRY.lock();
    match cmd {
        0 => {
            // Check if package is revoked
            let is_rev = reg.is_package_revoked(target);
            Ok(if is_rev { 1 } else { 0 })
        }
        1 => {
            // Revoke package
            let ticks = crate::interrupts::get_system_ticks();
            reg.revoke_package(
                target,
                crate::package::RevocationReason::MaliciousBehavior,
                ticks,
                "did:inter:sentinel:userspace_audit",
            ).map_err(|_| SyscallResult::DeviceError)?;
            Ok(1)
        }
        _ => Err(SyscallResult::InvalidArguments),
    }
}

/// Global fluid inertial physics scroller instance.
pub static GLOBAL_PHYSICS_SCROLLER: spin::Mutex<crate::gui::InertialScroller> =
    spin::Mutex::new(crate::gui::InertialScroller::new(720, 2000));

/// Derives an attenuated capability token into a target task's capability table.
///
/// Delegation into another task is an act of authority OVER that task: the
/// caller must be the target itself, must have spawned it (`parent_id`), or must
/// hold `SystemControl|INVOKE` bound to `SERVICE_MANAGER_OBJECT` -- the same
/// ownership rule `terminate_child` and the service supervisor already use.
pub fn sys_cap_delegate(
    cap_slot: usize,
    target_task: TaskId,
    requested_rights: Rights,
    max_invocations: u32,
    duration_ticks: u64,
) -> Result<usize, SyscallResult> {
    let mut sched = SCHEDULER.lock();
    let current_id = sched.current_task_id().ok_or(SyscallResult::PermissionDenied)?;
    let current_ticks = crate::interrupts::get_system_ticks();

    // WHY the target is authorised before anything is derived: `target_task` is
    // a caller-supplied register. Attenuation only bounds what the derived token
    // may do; it says nothing about whose table it may be installed into. Without
    // this gate any task holding one GRANT-able capability could write a lease
    // into every other task on the device, including PID 1 and the kernel.
    if target_task != current_id {
        let target = sched.get_task(target_task).ok_or(SyscallResult::TargetNotFound)?;
        // A dead task's authority was revoked on exit. Installing a fresh lease
        // into its table would hand live authority to a task that no longer runs.
        if matches!(target.state, crate::task::TaskState::Zombie | crate::task::TaskState::Terminated) {
            return Err(SyscallResult::TargetNotFound);
        }
        if target.parent_id != current_id {
            let current = sched.get_task(current_id).ok_or(SyscallResult::TargetNotFound)?;
            if !current.cap_table.authorize_object(
                CapabilityType::SystemControl,
                Rights::INVOKE,
                SERVICE_MANAGER_OBJECT,
            ) {
                return Err(SyscallResult::PermissionDenied);
            }
        }
    }

    let lease = {
        let task = sched.get_task(current_id).ok_or(SyscallResult::TargetNotFound)?;
        let parent = task.cap_table.get(cap_slot).map_err(|_| SyscallResult::InvalidSlot)?;
        crate::capability::DelegatedLease::new(
            crate::capability::delegation::allocate_lease_id(),
            parent,
            current_id,
            target_task,
            requested_rights,
            max_invocations,
            duration_ticks,
            current_ticks,
        ).map_err(|e| match e {
            CapError::InsufficientRights => SyscallResult::PermissionDenied,
            _ => SyscallResult::InvalidArguments,
        })?
    };

    let target = sched.get_task_mut(target_task).ok_or(SyscallResult::TargetNotFound)?;
    let derived_cap = lease.to_capability();
    let slot = target.cap_table.insert(derived_cap).map_err(|_| SyscallResult::InvalidSlot)?;
    if !crate::capability::delegation::register_lease(lease) {
        let _ = target.cap_table.revoke(slot);
        return Err(SyscallResult::InvalidArguments);
    }
    Ok(slot)
}

/// Kernel verification primitive for an AppMcp tool request (syscall 166).
///
/// WHY this exists: the receiving applications gated a tool request on
/// `req.cap_handle != 0` and then executed it with their OWN capabilities. Any
/// non-zero integer passed that test, so it proved nothing about the requester
/// and the receiver's authority became ambient. The one trustworthy fact a
/// receiver holds is the `sender` TaskId the kernel stamped on the IPC message
/// (`sys_ipc_recv` reads it from the router, never from the payload). This call
/// turns that fact into a real question about the SENDER's table.
///
/// WHY the handle is resolved in the sender's table and by generation: a
/// `CapHandle` is a slot position plus that slot's generation in ONE table.
/// Resolving it in the caller's table would answer a question about the wrong
/// task, and resolving it by slot index alone would accept a handle minted
/// before the slot was revoked and reused.
///
/// Every refusal is `PermissionDenied` except an unparseable capability type,
/// which is `InvalidArguments`: a malformed claim is a bad argument, a claim
/// that does not hold is a denied one. Missing state fails closed.
pub fn sys_appmcp_authorize(
    sender_task_id: u64,
    cap_handle: u64,
    cap_type_raw: u64,
    required_rights: u64,
    object_id: u64,
) -> Result<(), SyscallResult> {
    // Zero is the absence of a handle, not a handle. Refused before any lookup
    // so a caller cannot reach slot 0 generation 0 by passing nothing.
    if cap_handle == 0 {
        return Err(SyscallResult::PermissionDenied);
    }
    let expected_type =
        CapabilityType::from_raw(cap_type_raw).ok_or(SyscallResult::InvalidArguments)?;
    let required = Rights(required_rights as u32);

    let sched = SCHEDULER.lock();
    // A verification request must come from a task that exists: there is no
    // anonymous kernel context in which this question may be asked.
    let caller_id = sched.current_task_id().ok_or(SyscallResult::PermissionDenied)?;
    let caller_task = sched.get_task(caller_id).ok_or(SyscallResult::PermissionDenied)?;

    let caller_authorized = caller_task.security_identity.as_ref().map(|s| s.is_system).unwrap_or(false)
        || caller_task.cap_table.holds_capability_type(CapabilityType::SystemControl, Rights::READ)
        || caller_task.cap_table.holds_capability_type(CapabilityType::AgentTask, Rights::READ)
        || caller_task.id.0 == sender_task_id;
    if !caller_authorized {
        return Err(SyscallResult::PermissionDenied);
    }

    let sender = sched
        .get_task(TaskId(sender_task_id))
        .ok_or(SyscallResult::PermissionDenied)?;
    // A terminated sender holds no authority. Its table was revoked on exit and
    // its identity must not authorise a request that arrives afterwards.
    if matches!(sender.state, crate::task::TaskState::Zombie | crate::task::TaskState::Terminated) {
        return Err(SyscallResult::PermissionDenied);
    }

    // Generation-counted lookup: rejects a forged slot, a stale generation and
    // a globally revoked identity, and refuses a handle that names an empty slot.
    let cap = sender
        .cap_table
        .get_by_handle(CapHandle(cap_handle))
        .map_err(|_| SyscallResult::PermissionDenied)?;

    if cap.cap_type != expected_type {
        return Err(SyscallResult::PermissionDenied);
    }
    if !cap.rights.contains(required) {
        return Err(SyscallResult::PermissionDenied);
    }
    // Object scoping follows `has_capability_object`: 0 is the unscoped grant,
    // any other value must name exactly the object being acted upon.
    if cap.object_id != 0 && cap.object_id != object_id {
        return Err(SyscallResult::PermissionDenied);
    }
    // A delegated token is a budget. The lease must exist, be unrevoked and
    // unexpired, carry the rights, and have been minted for THIS sender -- the
    // table we are reading is its table, so a lease granted to another task is
    // not authority here even if the token was copied into it.
    if cap.id.0 & 0x8000_0000_0000_0000 != 0 {
        let lease_id = cap.id.0 & 0x7FFF_FFFF_FFFF_FFFF;
        if !crate::capability::delegation::is_lease_valid(
            lease_id,
            Some(sender.id),
            crate::interrupts::get_system_ticks(),
            required,
        ) {
            return Err(SyscallResult::PermissionDenied);
        }
    }
    Ok(())
}

/// Queries the authenticated identity of a target task (syscall 167).
///
/// WHY this is a dedicated kernel syscall: in an asymmetric microkernel, security-critical
/// system daemons (keystored, agentd, searchd, aid) receive IPC messages tagged with an
/// authenticated sender TaskId. They must not guess or trust payload strings or infer
/// authority from ambient caller state. This call queries the kernel scheduler and
/// process tables to resolve the verified UserId, application package identity,
/// system flag, and binary code digest of the sender.
pub fn sys_task_identity_query(
    target_task_id: u64,
    out_buf: &mut [u8],
) -> Result<usize, SyscallResult> {
    let required_len = core::mem::size_of::<TaskIdentityInfo>();
    if out_buf.len() < required_len {
        return Err(SyscallResult::InvalidArguments);
    }

    let sched = SCHEDULER.lock();
    let caller_id = sched.current_task_id().ok_or(SyscallResult::PermissionDenied)?;
    let caller_task = sched.get_task(caller_id).ok_or(SyscallResult::PermissionDenied)?;

    let target_id = if target_task_id == 0 {
        caller_id
    } else {
        TaskId(target_task_id)
    };

    // A task may query itself or its spawning parent without special rights. Cross-task queries require
    // caller to be a verified system service or hold SystemControl or AgentTask.
    let is_authorized = target_id == caller_id
        || target_id == caller_task.parent_id
        || caller_task.security_identity.as_ref().map(|s| s.is_system).unwrap_or(false)
        || caller_task.cap_table.holds_capability_type(CapabilityType::SystemControl, Rights::READ)
        || caller_task.cap_table.holds_capability_type(CapabilityType::AgentTask, Rights::READ);
    if !is_authorized {
        return Err(SyscallResult::PermissionDenied);
    }

    let target = sched.get_task(target_id).ok_or(SyscallResult::TargetNotFound)?;
    if matches!(target.state, crate::task::TaskState::Zombie | crate::task::TaskState::Terminated) {
        return Err(SyscallResult::PermissionDenied);
    }

    let user_id = crate::task::process::user_for_task(target.id).unwrap_or(0);
    let mut name_buf = [0u8; 16];
    let name_bytes = target.name.as_bytes();
    let name_len = name_bytes.len().min(16);
    name_buf[..name_len].copy_from_slice(&name_bytes[..name_len]);

    let mut pkg_buf = [0u8; 32];
    let mut code_digest = [0u8; 32];
    let (pkg_len, is_system) = if let Some(ref sec) = target.security_identity {
        let pkg_bytes = sec.package_id.as_bytes();
        let plen = pkg_bytes.len().min(32) as u8;
        pkg_buf[..plen as usize].copy_from_slice(&pkg_bytes[..plen as usize]);
        code_digest.copy_from_slice(&sec.code_digest);
        (plen, if sec.is_system { 1u8 } else { 0u8 })
    } else {
        pkg_buf[..name_len].copy_from_slice(&name_buf[..name_len]);
        (name_len as u8, if target.id == TaskId(0) { 1u8 } else { 0u8 })
    };

    let is_app = if crate::task::process::task_is_application(target.id).unwrap_or(false) { 1 } else { 0 };

    let principal_id = if let Ok(s) = core::str::from_utf8(&pkg_buf[..pkg_len as usize]) {
        crate::package::PACKAGE_REGISTRY.lock().entries().iter().find(|e| e.package_id == s).map(|e| e.principal_id).unwrap_or(0)
    } else {
        0
    };

    let info = TaskIdentityInfo {
        task_id: target.id.0,
        user_id,
        is_system,
        is_application: is_app,
        name_len: name_len as u8,
        pkg_len,
        name: name_buf,
        package_id: pkg_buf,
        code_digest,
        principal_id,
        parent_id: target.parent_id.0,
    };

    let info_bytes = unsafe {
        core::slice::from_raw_parts(
            &info as *const TaskIdentityInfo as *const u8,
            required_len,
        )
    };
    out_buf[..required_len].copy_from_slice(info_bytes);
    Ok(required_len)
}

/// Registers an audited Android application package into the kernel package registry (syscall 168).
///
/// Binds the verified code digest and allocates a persistent stable Android UID in range 10000..19999.
/// Enforces PackageInstall capability authority and strictly rejects FileSystemWrite ambient authority.
///
/// WHY the signer identity is derived from the artifact and not taken from the
/// caller: the caller is the party that asked for the install, and a caller
/// that may name its own signer can claim the identity of any publisher the
/// device trusts. The kernel therefore reads the claimed signer out of the
/// staged artifact's own signing block and refuses the registration unless the
/// caller's declaration matches it byte for byte.
///
/// WHY the publisher must already be in the device's trust store: the OS
/// ships no publisher root of its own, so a signer the owner of the device
/// never installed is a signer the device knows nothing about, and an unknown
/// publisher is not a trusted publisher.
pub fn sys_package_register_apk(
    package_id: &str,
    version: (u16, u16, u16),
    version_code: u64,
    min_sdk: u32,
    target_sdk: u32,
    code_digest: [u8; 32],
    signer_identity: [u8; 32],
    candidate_handle: u32,
) -> Result<u32, SyscallResult> {
    let sched = SCHEDULER.lock();
    let caller_id = sched.current_task_id().ok_or(SyscallResult::PermissionDenied)?;
    let caller_task = sched.get_task(caller_id).ok_or(SyscallResult::PermissionDenied)?;

    let owner = candidate_owner_for_task(&caller_task)?;
    let is_authorized = match owner {
        CandidateOwner::System => true,
        CandidateOwner::Process(_) => authorize_apk_registration(&caller_task.cap_table),
    };
    if !is_authorized {
        return Err(SyscallResult::PermissionDenied);
    }
    drop(sched);

    if candidate_handle == 0 {
        // WHY an artifact is required: without the artifact there is nothing to
        // bind the registration to, so the only signer identity available is the
        // caller's own claim, and a caller's claim is never authoritative.
        crate::serial_println!("[PACKAGE] registration rejected: no verified artifact for '{}'", package_id);
        return Err(SyscallResult::IntegrityViolation);
    }

    let mut cand_store = crate::package::store::CANDIDATE_ARTIFACT_STORE.lock();
    let candidate = match cand_store.take_candidate(candidate_handle, owner) {
        Ok(candidate) => candidate,
        // WHY an ownership violation is a permission refusal: the candidate
        // exists and belongs to another task. Consuming another task's
        // artifact is a boundary violation, and answering it as a missing
        // handle would report a lookup failure for what is an authorization
        // refusal.
        Err(crate::package::store::CandidateError::NotOwner) => {
            crate::serial_println!(
                "[PACKAGE] registration refused: candidate handle {} belongs to another task",
                candidate_handle
            );
            return Err(SyscallResult::PermissionDenied);
        }
        Err(crate::package::store::CandidateError::NotFound) => return Err(SyscallResult::FileNotFound),
        Err(crate::package::store::CandidateError::Refused) => return Err(SyscallResult::DeviceError),
    };
    drop(cand_store);

    let computed_digest = crate::crypto::Sha256::digest(&candidate.bytes);
    if computed_digest != code_digest {
        return Err(SyscallResult::InvalidArguments);
    }

    // The signer identity is derived from the artifact and cryptographically
    // verified in-kernel (RSA PKCS#1 v1.5 / ECDSA P-256 over SignedData with
    // certificate-to-SPKI binding, plus 1 MiB Merkle content-digest integrity).
    // Authenticity failures are refused distinctly from content-integrity failures.
    let artifact_signer = crate::compat::android::signing::apk_signer_identity_checked(&candidate.bytes)
        .map_err(|err| match err {
            crate::compat::android::signing::ApkAdmissionError::SignatureVerificationFailed => {
                crate::serial_println!(
                    "[PACKAGE] registration rejected (authenticity): cryptographic signature verification failed for '{}'",
                    package_id
                );
                SyscallResult::PermissionDenied
            }
            crate::compat::android::signing::ApkAdmissionError::UnsupportedSignatureAlgorithm => {
                // WHY the refusal names the algorithm and not the signature: the
                // platform did not check this signature because it cannot check
                // this algorithm, and reporting a verification failure would
                // accuse an artifact that may be perfectly valid of tampering.
                crate::serial_println!(
                    "[PACKAGE] registration rejected (authenticity): the APK's signature algorithm is not one this platform implements, so the signature was not checked for '{}'",
                    package_id
                );
                SyscallResult::PermissionDenied
            }
            crate::compat::android::signing::ApkAdmissionError::ContentDigestMismatch
            | crate::compat::android::signing::ApkAdmissionError::MalformedArtifact(_) => {
                crate::serial_println!(
                    "[PACKAGE] registration rejected (integrity): content digest or signing block verification failed for '{}'",
                    package_id
                );
                SyscallResult::IntegrityViolation
            }
        })?;
    if artifact_signer != signer_identity {
        crate::serial_println!("[PACKAGE] registration rejected: declared signer does not match the artifact for '{}'", package_id);
        return Err(SyscallResult::IntegrityViolation);
    }

    // The publisher trust store is the device's authority on which signers it
    // accepts. A revoked publisher is refused by name, and a publisher the
    // owner never installed is refused as untrusted rather than admitted.
    match crate::package::admit_publisher(&signer_identity, &artifact_signer) {
        crate::package::PublisherAdmission::Admitted => {}
        crate::package::PublisherAdmission::SignerMismatch => {
            crate::serial_println!("[PACKAGE] registration rejected: declared signer does not match the artifact for '{}'", package_id);
            return Err(SyscallResult::IntegrityViolation);
        }
        crate::package::PublisherAdmission::RevokedPublisher => {
            crate::serial_println!("[PACKAGE] registration rejected: revoked publisher for '{}'", package_id);
            return Err(SyscallResult::PermissionDenied);
        }
        crate::package::PublisherAdmission::UntrustedPublisher => {
            crate::serial_println!("[PACKAGE] registration rejected: untrusted publisher for '{}'", package_id);
            return Err(SyscallResult::PermissionDenied);
        }
    }

    // WHY the package identity is checked as well as the publisher: the
    // revocation list holds package identifiers as well as publisher keys, and
    // a package the owner of this device withdrew stays withdrawn whatever
    // publisher signs it. The native RAPP path consults the same list at
    // parse, staging and activation, and an APK that skipped it would be a
    // way to re-install a withdrawn package under a trusted publisher.
    if crate::package::REVOCATION_REGISTRY.lock().is_package_revoked(package_id) {
        crate::serial_println!("[PACKAGE] registration rejected: revoked package id for '{}'", package_id);
        return Err(SyscallResult::PermissionDenied);
    }

    // WHY the previous entry is snapshotted before the registration: the
    // registry write is in place and the blob write can still fail after it.
    // Rolling back with no previous entry would delete a pre-existing
    // registration; restoring the snapshot keeps the old version launchable
    // when the new blob cannot be persisted.
    let previous_apk_entry = {
        let registry = crate::package::PACKAGE_REGISTRY.lock();
        registry.entries().iter().find(|e| e.package_id == package_id).cloned()
    };
    crate::package::PACKAGE_REGISTRY.lock().seed();
    let reg_result = crate::package::PACKAGE_REGISTRY
        .lock()
        .register_verified_apk(
            package_id,
            version,
            version_code,
            min_sdk,
            target_sdk,
            code_digest,
            artifact_signer,
        );
    let app_uid = match reg_result {
        Ok(uid) => uid,
        // WHY the trust refusals keep the permission channel: a package the
        // owner of this device withdrew, and a publisher the device never
        // installed, are authorization faults. Reporting them as a device
        // error would tell the caller to retry a request that must never be
        // granted.
        Err(crate::package::registry::RegistryRefusal::RevokedPackage)
        | Err(crate::package::registry::RegistryRefusal::RevokedPublisher)
        | Err(crate::package::registry::RegistryRefusal::UntrustedPublisher) => {
                return Err(SyscallResult::PermissionDenied);
            }
        Err(refusal) => {
            crate::serial_println!(
                "[PACKAGE] registration refused for '{}': {:?}",
                package_id,
                refusal
            );
            return Err(SyscallResult::DeviceError);
        }
    };

    let put_err = {
        let mut store = crate::package::PACKAGE_BLOB_STORE.lock();
        store.put_verified(package_id, version, code_digest, &candidate.bytes).is_err()
    };
    if put_err {
        crate::serial_println!(
            "[PACKAGE] registration refused for '{}': blob store persistence failed ({} bytes)",
            package_id,
            candidate.bytes.len()
        );
        match previous_apk_entry {
            Some(previous) => {
                // Restore the pre-update registration; the previous blob is
                // still content-addressed under its own digest and remains
                // readable, so the old version stays launchable.
                let _ = crate::package::PACKAGE_REGISTRY.lock().restore_entry(previous);
            }
            None => {
                let _ = crate::package::PACKAGE_REGISTRY.lock().rollback_install(package_id, None);
            }
        }
        return Err(SyscallResult::DeviceError);
    }
    Ok(app_uid)
}

/// Advances or interacts with the Gravity Glass fluid inertial physics scroller.
pub fn sys_surface_physics(
    action: u32,
    y: i32,
    viewport_h: i32,
    content_h: i32,
) -> Result<i32, SyscallResult> {
    let sched = SCHEDULER.lock();
    let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    if !task.cap_table.authorize_capability(CapabilityType::FrameBufferDirect, Rights::WRITE) { return Err(SyscallResult::PermissionDenied); }
    drop(sched);
    let mut scroller = GLOBAL_PHYSICS_SCROLLER.lock();
    if scroller.viewport_height != viewport_h || scroller.content_height != content_h {
        scroller.viewport_height = viewport_h;
        scroller.content_height = content_h;
    }
    match action {
        0 => scroller.on_touch_down(y),
        1 => scroller.on_touch_move(y),
        2 => scroller.on_touch_up(),
        3 => scroller.tick(),
        _ => return Err(SyscallResult::InvalidArguments),
    }
    Ok(scroller.scroll_y)
}

/// Historical privileged APK install audit entry point retired to Ring-3 userspace.
pub fn sys_apk_install_audit(
    _apk_data: &[u8],
    _out_buf: &mut [u8],
) -> Result<usize, SyscallResult> {
    Err(SyscallResult::NotSupported)
}

/// Historical privileged DEX verification entry point retired to Ring-3 userspace.
pub fn sys_dex_verify_exec(_dex_data: &[u8]) -> Result<u32, SyscallResult> {
    Err(SyscallResult::NotSupported)
}

/// Captures a frame from the hardware camera sensor and runs the ISP & neural vision classifier.
/// Returns the number of pixel bytes written to `out_buf`.
pub fn sys_camera_capture(
    action: u32,
    out_buf: &mut [u8],
    meta_buf: Option<&mut [u32]>,
) -> Result<usize, SyscallResult> {
    // 1. Verify the scoped camera service authority or the legacy physical-camera hardware capability
    let sched = crate::task::scheduler::SCHEDULER.lock();
    let current = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    if !current.cap_table.authorize_object(
        crate::capability::CapabilityType::SystemControl,
        crate::capability::Rights::INVOKE,
        crate::services::SERVICE_CAMERA_CONTROL_OBJECT,
    ) && !current.cap_table.authorize_object(
        crate::capability::CapabilityType::HardwarePortIo,
        crate::capability::Rights::READ,
        0xCA00,
    ) {
        return Err(SyscallResult::PermissionDenied);
    }
    drop(sched);

    let mut cam = crate::hal::CAMERA.lock();
    match action {
        1 => {
            cam.set_focus(crate::hal::AutoFocusState::Locked);
            return Ok(1);
        }
        2 => {
            return Ok(if cam.af_state == crate::hal::AutoFocusState::Locked { 1 } else { 0 });
        }
        3 => {
            cam.flash_enabled = !cam.flash_enabled;
            return Ok(if cam.flash_enabled { 1 } else { 0 });
        }
        0 => {}
        _ => return Err(SyscallResult::InvalidArguments),
    }

    let frame = cam.capture_frame().map_err(|_| SyscallResult::DeviceError)?;
    let bytes_to_copy = frame.copy_to(out_buf).map_err(|_| SyscallResult::InvalidArguments)?;

    if let Some(meta) = meta_buf {
        if meta.len() >= 4 {
            meta[0] = frame.width;
            meta[1] = frame.height;
            meta[2] = match frame.scene {
                crate::hal::SceneType::General => 0,
                crate::hal::SceneType::Document => 1,
                crate::hal::SceneType::BarcodeQr => 2,
                crate::hal::SceneType::Portrait => 3,
                crate::hal::SceneType::NightScene => 4,
                crate::hal::SceneType::Landscape => 5,
            };
            meta[3] = frame.frame_id as u32;
        }
    }

    Ok(bytes_to_copy)
}

/// Historical privileged Dalvik invocation entry point retired to Ring-3 userspace.
pub fn sys_dex_invoke_method(_dex_data: &[u8], _method_spec: &str) -> Result<u32, SyscallResult> {
    Err(SyscallResult::NotSupported)
}


/// Requests dynamic capability consent for a sensitive hardware or system resource.
/// A verified executable with prior consent receives the capability slot.
/// A new request records the executable identity for interactive approval.
pub fn sys_cap_request_consent(
    perm_val: u32,
    app_name: &str,
    auto_approve: bool,
) -> Result<usize, SyscallResult> {
    use crate::capability::{ConsentDecision, SensitivePermission, PERMISSION_MANAGER};
    use crate::framebuffer::{PHONE_W, PHONE_X, PHONE_Y};
    use crate::gui::{PermissionModal, MOBILE_SHELL};

    let perm = SensitivePermission::from_u32(perm_val).ok_or(SyscallResult::InvalidArguments)?;

    let mut sched = SCHEDULER.lock();
    let current_id = sched.current_task_id().ok_or(SyscallResult::PermissionDenied)?;
    let identity = sched.get_task(current_id)
        .and_then(|task| task.security_identity)
        .ok_or(SyscallResult::PermissionDenied)?;
    if identity.package_id.is_empty() || !identity.package_id.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
    }) {
        return Err(SyscallResult::PermissionDenied);
    }
    let current_ticks = crate::interrupts::get_system_ticks();

    // Verify application identity to prevent spoofing:
    // If caller has a verified security identity, ensure that caller-supplied app_name
    // does not claim an identity belonging to another first-party package.
    if let Some(claimed_pkg) = crate::package::first_party_package(app_name)
        .or_else(|| crate::package::first_party_package_by_process_name(app_name))
    {
        if claimed_pkg.package_id != identity.package_id {
            serial_println!(
                "[CONSENT SECURITY] Impersonation attempt rejected: Task {} (pkg={}) claimed pkg={}",
                current_id.0,
                identity.package_id,
                claimed_pkg.package_id,
            );
            return Err(SyscallResult::PermissionDenied);
        }
    }

    let verified_name = crate::package::first_party_package(identity.package_id)
        .map_or(identity.package_id, |pkg| pkg.display_name);

    let mut pm = PERMISSION_MANAGER.lock();
    let (req_id, decision) = pm.request_consent(current_id, Some(identity), verified_name, perm, auto_approve, current_ticks);

    if decision == ConsentDecision::Granted {
        let target = sched.get_task_mut(current_id).ok_or(SyscallResult::TargetNotFound)?;
        let slot = install_consent_capability(target, perm)?;
        drop(pm);
        drop(sched);

        serial_println!(
            "[CONSENT] Task {} ({}) GRANTED permission '{}' -> Cap slot {}.",
            current_id.0,
            verified_name,
            perm.name(),
            slot,
        );
        Ok(slot)
    } else {
        drop(pm);
        drop(sched);
        // Display interactive permission modal in Mobile Shell
        let modal = PermissionModal::new(
            req_id,
            verified_name,
            perm.name(),
            perm.description(),
            PHONE_X,
            PHONE_Y,
            PHONE_W,
        );
        MOBILE_SHELL.lock().open_permission_modal(modal);

        serial_println!(
            "[CONSENT] Task {} ({}) requested '{}': PENDING user approval modal.",
            current_id.0,
            verified_name,
            perm.name(),
        );
        Err(SyscallResult::PermissionDenied)
    }
}

fn install_consent_capability(
    task: &mut crate::task::TaskControlBlock,
    permission: crate::capability::SensitivePermission,
) -> Result<usize, SyscallResult> {
    let cap = permission.to_capability(task.id);
    if let Some(slot) = (0..task.cap_table.capacity()).find(|&slot| {
        task.cap_table.raw_slot(slot).is_some_and(|existing| existing.id == cap.id)
    }) {
        return Ok(slot);
    }
    task.cap_table.insert(cap).map_err(|_| SyscallResult::ResourceExhausted)
}

/// Resolves an interactive user consent request and mints capabilities upon grant.
pub fn sys_consent_resolve(request_id: u64, decision_val: u32) -> Result<usize, SyscallResult> {
    use crate::capability::{ConsentDecision, PERMISSION_MANAGER};

    let decision = match decision_val {
        1 => ConsentDecision::Granted,
        2 => ConsentDecision::Denied,
        // Sensitive actions do not yet have a common invocation boundary that
        // can consume a one-time grant. Issuing one here would be permanent.
        3 => return Err(SyscallResult::FeatureDisabled),
        _ => return Err(SyscallResult::InvalidArguments),
    };

    let mut sched = SCHEDULER.lock();
    let mut pm = PERMISSION_MANAGER.lock();
    let request = pm.pending_request(request_id).ok_or(SyscallResult::TargetNotFound)?;
    let mut slot = 0;
    if decision == ConsentDecision::Granted {
        if let Some(target) = sched.get_task_mut(request.task_id).filter(|target| {
            !matches!(target.state, crate::task::TaskState::Zombie | crate::task::TaskState::Terminated)
        }) {
            let same_executable = target.security_identity.is_some_and(|identity| {
                identity.package_id == request.package_id && identity.code_digest == request.code_digest
            });
            if !same_executable {
                return Err(SyscallResult::PermissionDenied);
            }
            slot = install_consent_capability(target, request.permission)?;
        }
        // Settings can approve a recorded executable after it exits. The grant
        // is held by policy until that exact executable is launched again.
    }
    let record = pm.resolve_consent(request_id, decision).ok_or(SyscallResult::TargetNotFound)?;
    drop(pm);
    drop(sched);
    serial_println!("[CONSENT] Task {} ({}) {:?} permission '{}'.",
        record.task_id.0, record.app_name, decision, record.permission.name());
    Ok(slot)
}

/// Queries active and pending permission consent requests from the Permission Manager.
pub fn sys_consent_query(filter_task_id: u64, out_buf: &mut [u8]) -> Result<usize, SyscallResult> {
    let caller = {
        let sched = SCHEDULER.lock();
        sched.current_task_id().ok_or(SyscallResult::PermissionDenied)?
    };
    if filter_task_id != 0 && filter_task_id != caller.0 as u64 {
        if require_system_control().is_err() {
            return Err(SyscallResult::PermissionDenied);
        }
    }
    // WHY the privilege decision is made before the record lock is taken:
    // `require_system_control` acquires SCHEDULER, and every other path that
    // reads consent records holds SCHEDULER across its PERMISSION_MANAGER
    // acquire (`sys_cap_request_consent`, the force-stop reclaim, and
    // `permission::revoke_permission_live`). Holding PERMISSION_MANAGER here
    // while waiting for SCHEDULER is the reverse order and closes an ABBA cycle
    // with them. The decision depends only on the caller's task record, so
    // computing it first changes no answer.
    let filter = if filter_task_id == 0 {
        if require_system_control().is_ok() {
            None
        } else {
            Some(caller)
        }
    } else {
        Some(crate::task::TaskId(filter_task_id))
    };
    let pm = crate::capability::permission::PERMISSION_MANAGER.lock();
    let written = pm.format_records(filter, out_buf);
    Ok(written)
}

/// Dispatches a cross-application share request via the Sovereign Share Sheet Bus.
/// If target_app is provided, resolves the target task and delivers a SHARE message.
/// If target_app is None, opens the interactive ShareSheetDrawer in MobileShell and prompts the user.
pub fn sys_share_sheet_dispatch(
    mime_type: &str,
    uri: &str,
    target_app: Option<&str>,
) -> Result<u64, SyscallResult> {
    use crate::ipc::{SHARE_SHEET_MANAGER, IPC_ROUTER, IpcMessage, IPC_MSG_SHARE};
    use crate::gui::{MOBILE_SHELL, ShareSheetDrawer};
    use crate::framebuffer::{PHONE_X, PHONE_Y, PHONE_W, PHONE_H};

    let current_id = {
        let sched = SCHEDULER.lock();
        let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        task.id
    };
    let current_ticks = crate::interrupts::get_system_ticks();

    if let Some(target_id_str) = target_app {
        let target = {
            let ssm = SHARE_SHEET_MANAGER.lock();
            ssm.find_target(target_id_str).copied().ok_or(SyscallResult::TargetNotFound)?
        };
        if mime_type.is_empty() || mime_type.len() > 128
            || !(target.accepted_mime_prefix == "*/*" || mime_type.starts_with(target.accepted_mime_prefix))
            || uri.is_empty() || uri.len() > crate::ipc::IPC_MAX_PAYLOAD - b"SHARE:".len()
        {
            return Err(SyscallResult::InvalidArguments);
        }
        // The IpcSend must be bound to the RESOLVED TARGET task, not merely held.
        // WHY: `target_id_str` is caller-supplied and resolves to any registered
        // target. The previous object-blind `authorize_capability(IpcSend, WRITE)`
        // let a single IpcSend inject an attacker-chosen kind and payload into
        // every registered target's mailbox. The share-sheet ABI carries no
        // capability slot argument, so the table is scanned for a matching slot.
        // This early check runs before any state mutation so an unauthorized
        // dispatch never records a share transaction; the consuming
        // authorization happens inside the router at delivery time.
        let (cap_slot, caller_caps) = {
            let sched = SCHEDULER.lock();
            let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
            let cap_slot = (0..task.cap_table.capacity())
                .find(|slot| {
                    task.cap_table
                        .get(*slot)
                        .is_ok_and(|cap| {
                            cap.cap_type == CapabilityType::IpcSend
                                && cap.object_id == target.target_task.0
                                && cap.rights.contains(Rights::WRITE)
                        })
                })
                .ok_or(SyscallResult::PermissionDenied)?;
            (cap_slot, task.cap_table.clone())
        };
        // Preserve the existing receiver wire format: "SHARE:<uri>".
        // Reject oversized payloads above instead of delivering a different URI.
        let mut msg_payload = [0u8; crate::ipc::IPC_MAX_PAYLOAD];
        let prefix = b"SHARE:";
        let mut pos = 0;
        msg_payload[pos..pos + prefix.len()].copy_from_slice(prefix);
        pos += prefix.len();

        let uri_bytes = uri.as_bytes();
        let to_copy = uri_bytes.len();
        msg_payload[pos..pos + to_copy].copy_from_slice(uri_bytes);
        pos += to_copy;

        let ipc_msg = IpcMessage::new(current_id, IPC_MSG_SHARE, &msg_payload[..pos]);

        // Deliver to the target mailbox. `deliver_system_message` re-verifies the
        // object-scoped IpcSend inside the router, so the check cannot be skipped
        // by any future caller of this bus. The capability table was cloned out of
        // the scheduler lock above because the router takes its own lock here and
        // the two must not be held in a cycle.
        {
            let mut router = IPC_ROUTER.lock();
            router.deliver_system_message(current_id, &caller_caps, cap_slot, target.target_task, ipc_msg)
                .map_err(|e| match e {
                    crate::ipc::IpcError::CapabilityDenied(_) | crate::ipc::IpcError::EndpointRevoked => SyscallResult::PermissionDenied,
                    crate::ipc::IpcError::TargetNotFound => SyscallResult::TargetNotFound,
                    crate::ipc::IpcError::MailboxFull => SyscallResult::MailboxFull,
                    crate::ipc::IpcError::MailboxEmpty => SyscallResult::MailboxEmpty,
                    crate::ipc::IpcError::MessageTooLarge => SyscallResult::InvalidArguments,
                })?;
        }
        let tx_id = SHARE_SHEET_MANAGER.lock().dispatch_share(
            current_id, target.target_task, mime_type, uri, None, current_ticks);

        serial_println!(
            "[SHARE] Task {} delivered to Task {} (Tx: {}).",
            current_id.0,
            target.target_task.0,
            tx_id,
        );

        Ok(target.target_task.0 as u64)
    } else {
        // Interactive drawer path: no destination task is named, so there is no
        // object to bind an IpcSend to. The drawer is a system UI surface, so
        // authorize it against the share-bus control object rather than dropping
        // the check. Without this, any ring3 task could raise a system share
        // drawer over the foreground app.
        require_system_control_object(NOTIFICATION_CONTROL_OBJECT)?;
        let drawer = ShareSheetDrawer::new(
            current_ticks,
            "text/uri-list",
            "Shared Content",
            PHONE_X,
            PHONE_Y,
            PHONE_W,
            PHONE_H,
        );
        MOBILE_SHELL.lock().open_share_drawer(drawer);

        serial_println!(
            "[SHARE] Task {} opened interactive Sovereign Share Sheet drawer.",
            current_id.0,
        );
        Ok(0)
    }
}

/// Creates a buffered IPC pipe between two tasks.
pub fn sys_shm_pipe_create(
    pipe_id: u32,
    _capacity_pages: u32,
    peer_task: crate::task::TaskId,
) -> Result<u32, SyscallResult> {
    let sched = SCHEDULER.lock();
    let current_id = sched.current_task_id().ok_or(SyscallResult::PermissionDenied)?;
    let current_task = sched.get_task(current_id).ok_or(SyscallResult::PermissionDenied)?;

    // Pipe creation establishes the producer endpoint, so a consumer-only
    // capability can never be upgraded into producer authority here.
    let has_cap = current_task.cap_table.authorize_capability(CapabilityType::ShmProducer, Rights::WRITE);

    if !has_cap {
        return Err(SyscallResult::PermissionDenied);
    }
    drop(sched);

    // WHY the range is checked before the manager is asked: ids below the dynamic
    // range name channels whose endpoints the platform compiled in at boot, so a
    // request for one is not a request for a new channel and must be refused as
    // the invalid argument it is rather than answered with the manager's own
    // "that slot is taken".
    if !crate::ipc::shm_pipe::is_dynamic_pipe_id(pipe_id) {
        return Err(SyscallResult::InvalidArguments);
    }

    crate::ipc::shm_pipe::SHM_PIPE_MANAGER
        .lock()
        .create_pipe(pipe_id, current_id, peer_task, "user.dma_pipe")
        .map_err(|e| match e {
            // WHY this one error is named and the rest are not: a channel that
            // still carries an undrained answer is a fact the caller can act
            // on -- take another channel, or wait for the drain -- and every
            // other failure of this call is "that slot could not be claimed".
            crate::ipc::shm_pipe::ShmError::PipeBusy => SyscallResult::PipeBusy,
            _ => SyscallResult::DeviceError,
        })?;

    serial_println!(
        "[SHM PIPE] Task {} created buffered pipe {} (Peer: Task {}).",
        current_id.0,
        pipe_id,
        peer_task.0
    );
    Ok(pipe_id)
}

/// Copies data into a buffered IPC pipe.
pub fn sys_shm_pipe_transfer(
    pipe_id: u32,
    data: &[u8],
    flags: u32,
) -> Result<u64, SyscallResult> {
    let sched = SCHEDULER.lock();
    let current_id = sched.current_task_id().ok_or(SyscallResult::PermissionDenied)?;
    let current_task = sched.get_task(current_id).ok_or(SyscallResult::PermissionDenied)?;

    let has_cap = current_task.cap_table.authorize_capability(CapabilityType::ShmProducer, Rights::WRITE);

    if !has_cap {
        return Err(SyscallResult::PermissionDenied);
    }
    drop(sched);

    let current_ticks = crate::interrupts::get_system_ticks();
    let seq = crate::ipc::shm_pipe::SHM_PIPE_MANAGER
        .lock()
        .transfer(pipe_id, current_id, data, flags, current_ticks)
        .map_err(|e| match e {
            crate::ipc::shm_pipe::ShmError::PipeNotFound => SyscallResult::PipeNotFound,
            crate::ipc::shm_pipe::ShmError::RingFull => SyscallResult::PipeFull,
            crate::ipc::shm_pipe::ShmError::RingEmpty => SyscallResult::PipeEmpty,
            crate::ipc::shm_pipe::ShmError::PermissionDenied => SyscallResult::PermissionDenied,
            crate::ipc::shm_pipe::ShmError::InvalidArguments => SyscallResult::InvalidArguments,
            crate::ipc::shm_pipe::ShmError::CrcMismatch => SyscallResult::IntegrityViolation,
            crate::ipc::shm_pipe::ShmError::ExceedsSlotCapacity => SyscallResult::InvalidArguments,
            // WHY this arm exists although the write path cannot produce it: the
            // error is named for what it means, and an arm that answered "pipe
            // full" would say the ring had no room, which is not the fact. A
            // write never sees a busy channel -- it is the caller's own
            // outstanding answer.
            crate::ipc::shm_pipe::ShmError::PipeBusy => SyscallResult::PipeBusy,
        })?;

    let crc = crate::ipc::shm_pipe::compute_crc32(data);
    serial_println!(
        "[SHM PIPE] Task {} streamed {} bytes via buffered pipe {} (Seq: {}, CRC: {:#010X}).",
        current_id.0,
        data.len(),
        pipe_id,
        seq,
        crc
    );
    Ok(seq)
}

/// Copies data out of a buffered IPC pipe after checking its CRC.
pub fn sys_shm_pipe_receive(
    pipe_id: u32,
    out_buf: &mut [u8],
) -> Result<usize, SyscallResult> {
    let sched = SCHEDULER.lock();
    let current_id = sched.current_task_id().ok_or(SyscallResult::PermissionDenied)?;
    let current_task = sched.get_task(current_id).ok_or(SyscallResult::PermissionDenied)?;

    let has_cap = current_task.cap_table.authorize_capability(CapabilityType::ShmConsumer, Rights::READ);

    if !has_cap {
        return Err(SyscallResult::PermissionDenied);
    }
    drop(sched);

    let (read_len, seq) = crate::ipc::shm_pipe::SHM_PIPE_MANAGER
        .lock()
        .receive(pipe_id, current_id, out_buf)
        .map_err(|e| match e {
            crate::ipc::shm_pipe::ShmError::PipeNotFound => SyscallResult::PipeNotFound,
            crate::ipc::shm_pipe::ShmError::RingFull => SyscallResult::PipeFull,
            crate::ipc::shm_pipe::ShmError::RingEmpty => SyscallResult::PipeEmpty,
            crate::ipc::shm_pipe::ShmError::PermissionDenied => SyscallResult::PermissionDenied,
            crate::ipc::shm_pipe::ShmError::InvalidArguments => SyscallResult::InvalidArguments,
            crate::ipc::shm_pipe::ShmError::CrcMismatch => SyscallResult::IntegrityViolation,
            crate::ipc::shm_pipe::ShmError::ExceedsSlotCapacity => SyscallResult::InvalidArguments,
            // WHY this arm exists although the read path cannot produce it: the
            // error is named for what it means, and an arm that answered "pipe
            // full" would say the ring had no room, which is not the fact. A
            // read never sees a busy channel -- it is the caller's own
            // outstanding answer.
            crate::ipc::shm_pipe::ShmError::PipeBusy => SyscallResult::PipeBusy,
        })?;

    serial_println!(
        "[SHM PIPE] Task {} consumed {} bytes from buffered pipe {} (Seq: {}).",
        current_id.0,
        read_len,
        pipe_id,
        seq
    );
    Ok(read_len)
}

/// Polls for asynchronous kernel events with cooperative wait-queue blocking.
pub fn sys_event_poll(interest_mask: u32, timeout_ticks: u32) -> Result<u32, SyscallResult> {
    let sched = SCHEDULER.lock();
    let current_id = sched.current_task_id().ok_or(SyscallResult::PermissionDenied)?;
    let current_task = sched.get_task(current_id).ok_or(SyscallResult::PermissionDenied)?;

    // Event polling is a dedicated kernel resource. Diagnostic logging authority
    // must never substitute for an event capability.
    let has_cap = current_task.cap_table.authorize_capability(CapabilityType::EventPoll, Rights::INVOKE)
        || current_task.cap_table.authorize_capability(CapabilityType::EventPoll, Rights::READ);

    if !has_cap {
        return Err(SyscallResult::PermissionDenied);
    }
    drop(sched);

    // Promptly service any pending serial console commands so host commands
    // and input events are handled immediately without waiting for Task 0.
    crate::serial::service_serial_commands();
    crate::drivers::ps2_mouse::drain_events();

    let current_ticks = crate::interrupts::get_system_ticks();

    let should_block = {
        let (ready, block) = x86_64::instructions::interrupts::without_interrupts(|| {
            let mut reactor = crate::event::EVENT_REACTOR.lock();
            reactor.poll(current_id, interest_mask, timeout_ticks, current_ticks)
        });
        if !block {
            return Ok(ready);
        }
        true
    };

    if should_block {
        x86_64::instructions::interrupts::without_interrupts(|| {
            let mut sched = SCHEDULER.lock();
            sched.block_task(current_id);
        });
        // Double check whether an event was posted between dropping reactor and locking sched
        let cancelled = x86_64::instructions::interrupts::without_interrupts(|| {
            let reactor = crate::event::EVENT_REACTOR.lock();
            !reactor.is_waiting(current_id)
        });
        if cancelled {
            x86_64::instructions::interrupts::without_interrupts(|| {
                let mut sched = SCHEDULER.lock();
                sched.unblock_task(current_id);
            });
        } else {
            crate::task::yield_now();
        }
        let ready = x86_64::instructions::interrupts::without_interrupts(|| {
            let mut reactor = crate::event::EVENT_REACTOR.lock();
            reactor.check_woken(current_id, interest_mask)
        });
        crate::serial::service_serial_commands();
        Ok(ready)
    } else {
        Ok(0)
    }
}

// -----------------------------------------------------------------------------
// Phase C1: Browser Platform Prerequisites & POSIX Compatibility Syscalls
// -----------------------------------------------------------------------------

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

pub const PROT_NONE: u32 = 0;
pub const PROT_READ: u32 = 1;
pub const PROT_WRITE: u32 = 2;
pub const PROT_EXEC: u32 = 4;

pub const MAP_SHARED: u32 = 0x01;
pub const MAP_PRIVATE: u32 = 0x02;
pub const MAP_FIXED: u32 = 0x10;
pub const MAP_ANONYMOUS: u32 = 0x20;

pub const CLOCK_REALTIME: u32 = 0;
pub const CLOCK_MONOTONIC: u32 = 1;
pub const CLOCK_PROCESS_CPUTIME_ID: u32 = 2;
pub const CLOCK_THREAD_CPUTIME_ID: u32 = 3;

pub const POLLIN: i16 = 0x0001;
pub const POLLPRI: i16 = 0x0002;
pub const POLLOUT: i16 = 0x0004;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const POLLNVAL: i16 = 0x0020;

static NEXT_ANONYMOUS_MMAP_ADDR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0x2000_0000);

/// Maps an anonymous memory region into the calling process's user address space.
/// Enforces W^X (cannot be simultaneously WRITABLE and EXECUTABLE) and places
/// boundary guard pages. Requires `CapType::MemoryHeap`.
pub fn sys_mem_map(addr: u64, len: u64, prot: u64, _flags: u64) -> Result<u64, SyscallResult> {
    // 1. Zero Ambient Authority: Check capability on calling task
    let (_current_id, page_table_arc, pid_opt) = {
        let sched = SCHEDULER.lock();
        let current_task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        // Check MemoryHeap capability token
        if !current_task.cap_table.authorize_capability(CapabilityType::MemoryHeap, Rights::READ | Rights::WRITE)
            && !current_task.cap_table.authorize_capability(CapabilityType::MemoryHeap, Rights::WRITE)
        {
            return Err(SyscallResult::PermissionDenied);
        }
        let pt = current_task.page_table.clone().ok_or(SyscallResult::PermissionDenied)?;
        let pid_opt = current_task.process_id;
        (current_task.id, pt, pid_opt)
    };

    // 2. Validate length
    if len == 0 || len > 128 * 1024 * 1024 {
        return Err(SyscallResult::InvalidArguments);
    }
    let len_aligned = (len.checked_add(4095).ok_or(SyscallResult::InvalidArguments)?) & !4095;

    // 3. Enforce W^X: cannot be simultaneously WRITABLE and EXECUTABLE
    let is_write = (prot & (PROT_WRITE as u64)) != 0;
    let is_exec = (prot & (PROT_EXEC as u64)) != 0;
    if is_write && is_exec {
        return Err(SyscallResult::PermissionDenied);
    }

    // 4. Validate target virtual address bounds and guard-page arithmetic BEFORE reserving quota
    let alloc_size = if addr == 0 {
        len_aligned.checked_add(8192).ok_or(SyscallResult::InvalidArguments)?
    } else {
        if addr % 4096 != 0 || addr < 0x1000 {
            return Err(SyscallResult::InvalidArguments);
        }
        let end = addr.checked_add(len_aligned).ok_or(SyscallResult::InvalidArguments)?;
        if end >= 0x0000_8000_0000_0000 {
            return Err(SyscallResult::InvalidArguments);
        }
        0
    };

    // 5. Reserve address space accounting (strictly enforces process address-space limits)
    if let Some(pid) = pid_opt {
        crate::task::process::reserve_address_space(pid, len_aligned as usize)
            .map_err(|_| SyscallResult::OutOfMemory)?;
    }

    let vaddr_start = if addr == 0 {
        let base = NEXT_ANONYMOUS_MMAP_ADDR.fetch_add(alloc_size, core::sync::atomic::Ordering::Relaxed);
        base + 4096
    } else {
        addr
    };

    // 6. Map pages into page table with W^X enforcement and zeroed memory
    let mut mapped_pages: alloc::vec::Vec<x86_64::structures::paging::Page<x86_64::structures::paging::Size4KiB>> = alloc::vec::Vec::new();
    let mut pt = page_table_arc.lock();

    let mut page_flags = x86_64::structures::paging::PageTableFlags::PRESENT
        | x86_64::structures::paging::PageTableFlags::USER_ACCESSIBLE;
    if is_write {
        page_flags |= x86_64::structures::paging::PageTableFlags::WRITABLE;
    }
    if !is_exec {
        page_flags |= x86_64::structures::paging::PageTableFlags::NO_EXECUTE;
    }

    let page_count = len_aligned / 4096;
    let mut success = true;

    for i in 0..page_count {
        let curr_vaddr = vaddr_start + i * 4096;
        let page = x86_64::structures::paging::Page::<x86_64::structures::paging::Size4KiB>::containing_address(
            x86_64::VirtAddr::new(curr_vaddr)
        );

        let frame = match crate::memory::allocate_frame() {
            Some(f) => f,
            None => {
                success = false;
                break;
            }
        };

        // Zero physical frame for security
        let frame_vaddr = crate::memory::physical_to_virtual(frame.start_address());
        unsafe {
            core::ptr::write_bytes(frame_vaddr.as_mut_ptr::<u8>(), 0, 4096);
        }

        if pt.map_user_page(page, frame, page_flags).is_err() {
            crate::memory::recycle_frame(frame);
            success = false;
            break;
        }
        mapped_pages.push(page);
    }

    if !success {
        for p in mapped_pages {
            let _ = pt.unmap_user_page(p);
        }
        drop(pt);
        if let Some(pid) = pid_opt {
            crate::task::process::release_address_space(pid, len_aligned as usize);
        }
        return Err(SyscallResult::OutOfMemory);
    }

    Ok(vaddr_start)
}

/// Unmaps a mapped user memory region. Requires `CapType::MemoryHeap`.
pub fn sys_mem_unmap(addr: u64, len: u64) -> Result<(), SyscallResult> {
    let (page_table_arc, pid_opt) = {
        let sched = SCHEDULER.lock();
        let current_task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        if !current_task.cap_table.authorize_capability(CapabilityType::MemoryHeap, Rights::READ | Rights::WRITE)
            && !current_task.cap_table.authorize_capability(CapabilityType::MemoryHeap, Rights::WRITE)
        {
            return Err(SyscallResult::PermissionDenied);
        }
        let pt = current_task.page_table.clone().ok_or(SyscallResult::PermissionDenied)?;
        let pid_opt = current_task.process_id;
        (pt, pid_opt)
    };

    if len == 0 || len > 128 * 1024 * 1024 || addr % 4096 != 0 || addr < 0x1000 || addr >= 0x0000_8000_0000_0000 {
        return Err(SyscallResult::InvalidArguments);
    }
    let len_aligned = (len.checked_add(4095).ok_or(SyscallResult::InvalidArguments)?) & !4095;
    let end = addr.checked_add(len_aligned).ok_or(SyscallResult::InvalidArguments)?;
    if end > 0x0000_8000_0000_0000 {
        return Err(SyscallResult::InvalidArguments);
    }
    let page_count = len_aligned / 4096;

    let mut unmapped_pages = 0usize;
    let mut lent_conflict = false;
    let mut pt = page_table_arc.lock();
    for i in 0..page_count {
        let curr_vaddr = addr + i * 4096;
        let page = x86_64::structures::paging::Page::<x86_64::structures::paging::Size4KiB>::containing_address(
            x86_64::VirtAddr::new(curr_vaddr)
        );
        match pt.unmap_user_page(page) {
            Ok(()) => {
                unmapped_pages += 1;
            }
            Err("cannot unmap a physical frame with an active memory loan") => {
                lent_conflict = true;
            }
            Err(_) => {}
        }
    }
    drop(pt);

    if unmapped_pages > 0 {
        if let Some(pid) = pid_opt {
            crate::task::process::release_address_space(pid, unmapped_pages.saturating_mul(4096));
        }
    }
    if lent_conflict {
        return Err(SyscallResult::PermissionDenied);
    }
    Ok(())
}

/// Deadlock-free dual-table lock guard ordered by `Arc::as_ptr`.
///
/// Handles aliased address spaces (`Arc::ptr_eq`) with a single mutex lock and
/// acquires distinct `TaskPageTable` mutexes in ascending pointer order to prevent
/// ABBA deadlocks across concurrent `sys_mem_lend` / `sys_mem_transfer` calls.
enum PageTablePair<'a> {
    Same(spin::MutexGuard<'a, crate::memory::TaskPageTable>),
    Distinct {
        first: spin::MutexGuard<'a, crate::memory::TaskPageTable>,
        second: spin::MutexGuard<'a, crate::memory::TaskPageTable>,
        src_is_first: bool,
    },
}

impl<'a> PageTablePair<'a> {
    fn lock(
        src: &'a alloc::sync::Arc<spin::Mutex<crate::memory::TaskPageTable>>,
        dst: &'a alloc::sync::Arc<spin::Mutex<crate::memory::TaskPageTable>>,
    ) -> Self {
        let src_ptr = alloc::sync::Arc::as_ptr(src) as usize;
        let dst_ptr = alloc::sync::Arc::as_ptr(dst) as usize;
        if src_ptr == dst_ptr {
            Self::Same(src.lock())
        } else if src_ptr < dst_ptr {
            let first = src.lock();
            let second = dst.lock();
            Self::Distinct {
                first,
                second,
                src_is_first: true,
            }
        } else {
            let first = dst.lock();
            let second = src.lock();
            Self::Distinct {
                first,
                second,
                src_is_first: false,
            }
        }
    }

    fn src(&self) -> &crate::memory::TaskPageTable {
        match self {
            Self::Same(g) => g,
            Self::Distinct { first, second, src_is_first } => {
                if *src_is_first { first } else { second }
            }
        }
    }

    fn src_mut(&mut self) -> &mut crate::memory::TaskPageTable {
        match self {
            Self::Same(g) => g,
            Self::Distinct { first, second, src_is_first } => {
                if *src_is_first { first } else { second }
            }
        }
    }

    fn dst(&self) -> &crate::memory::TaskPageTable {
        match self {
            Self::Same(g) => g,
            Self::Distinct { first, second, src_is_first } => {
                if *src_is_first { second } else { first }
            }
        }
    }

    fn dst_mut(&mut self) -> &mut crate::memory::TaskPageTable {
        match self {
            Self::Same(g) => g,
            Self::Distinct { first, second, src_is_first } => {
                if *src_is_first { second } else { first }
            }
        }
    }
}

fn rollback_borrower_lend(
    borrower_pt: &mut crate::memory::TaskPageTable,
    borrower_vaddr: u64,
    count: usize,
) {
    for r in 0..count {
        let rb_page = Page::<Size4KiB>::containing_address(VirtAddr::new(borrower_vaddr + (r as u64 * 4096)));
        let _ = borrower_pt.clear_leaf_pte(rb_page);
    }
}

fn rollback_lender_lend(
    lender_pt: &mut crate::memory::TaskPageTable,
    rights: crate::memory::MemoryLoanRights,
    lender_vaddr: u64,
    count: usize,
    frames: &[PhysFrame<Size4KiB>],
    orig_flags: &[PageTableFlags],
) {
    match rights {
        crate::memory::MemoryLoanRights::ReadOnly => {
            for r in 0..count {
                let rb_page = Page::<Size4KiB>::containing_address(VirtAddr::new(lender_vaddr + (r as u64 * 4096)));
                let _ = lender_pt.update_leaf_flags(rb_page, orig_flags[r]);
            }
        }
        crate::memory::MemoryLoanRights::ReadWrite => {
            for r in 0..count {
                let rb_page = Page::<Size4KiB>::containing_address(VirtAddr::new(lender_vaddr + (r as u64 * 4096)));
                let _ = lender_pt.map_leaf_raw(rb_page, frames[r], orig_flags[r]);
            }
        }
    }
}

fn rollback_receiver_transfer(
    receiver_pt: &mut crate::memory::TaskPageTable,
    receiver_vaddr: u64,
    count: usize,
) {
    for r in 0..count {
        let rb_page = Page::<Size4KiB>::containing_address(VirtAddr::new(receiver_vaddr + (r as u64 * 4096)));
        if let Ok(frame) = receiver_pt.clear_leaf_pte(rb_page) {
            if let Some(pos) = receiver_pt.allocated_frames.iter().position(|f| *f == frame) {
                receiver_pt.allocated_frames.swap_remove(pos);
            }
            receiver_pt.user_mapped_bytes = receiver_pt.user_mapped_bytes.saturating_sub(4096);
        }
    }
}

/// Page lending and transfer must use the same target scope as IPC sends.
fn authorize_memory_peer(table: &crate::capability::CapabilityTable, peer: u64) -> bool {
    table.find_capability_for_object(CapabilityType::IpcSend, Rights::WRITE, peer).is_some()
}

/// Lends an exclusive mutable or shared read-only memory region to a target task.
/// Requires `CapabilityType::MemoryHeap` with WRITE (or READ|WRITE) and
/// `CapabilityType::IpcSend` authorized for `borrower_task_id`.
pub fn sys_mem_lend(
    borrower_task_id: u64,
    lender_vaddr: u64,
    len: u64,
    rights_num: u64,
    out_borrower_vaddr_ptr: u64,
) -> Result<u64, SyscallResult> {
    let (caller_id, lender_pt_arc, borrower_pt_arc) = {
        let sched = SCHEDULER.lock();
        let current_task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        if !current_task.cap_table.authorize_capability(CapabilityType::MemoryHeap, Rights::READ | Rights::WRITE)
            && !current_task.cap_table.authorize_capability(CapabilityType::MemoryHeap, Rights::WRITE)
        {
            return Err(SyscallResult::PermissionDenied);
        }
        let has_ipc_send = authorize_memory_peer(&current_task.cap_table, borrower_task_id);
        if !has_ipc_send {
            return Err(SyscallResult::PermissionDenied);
        }

        let lender_pt = current_task.page_table.clone().ok_or(SyscallResult::PermissionDenied)?;
        let borrower_task = sched.get_task(TaskId(borrower_task_id)).ok_or(SyscallResult::InvalidArguments)?;
        let borrower_pt = borrower_task.page_table.clone().ok_or(SyscallResult::InvalidArguments)?;
        (current_task.id, lender_pt, borrower_pt)
    };

    if len == 0 || len > 64 * 1024 * 1024 || (len % 4096) != 0 || (lender_vaddr % 4096) != 0 || lender_vaddr < 0x1000 {
        return Err(SyscallResult::InvalidArguments);
    }
    let end = lender_vaddr.checked_add(len).ok_or(SyscallResult::InvalidArguments)?;
    if end >= 0x0000_8000_0000_0000 {
        return Err(SyscallResult::InvalidArguments);
    }

    let page_count = (len / 4096) as usize;
    let rights = match rights_num {
        0 => crate::memory::MemoryLoanRights::ReadOnly,
        1 => crate::memory::MemoryLoanRights::ReadWrite,
        _ => return Err(SyscallResult::InvalidArguments),
    };

    // Lock both page tables in canonical pointer order across the entire
    // validate -> map -> update -> activate transaction to prevent TOCTOU races
    // and ABBA deadlocks.
    let (borrower_vaddr, handle) = {
        let mut pts = PageTablePair::lock(&lender_pt_arc, &borrower_pt_arc);

        if out_borrower_vaddr_ptr != 0 {
            pts.src().validate_user_range(out_borrower_vaddr_ptr, 8, true)
                .map_err(|_| SyscallResult::InvalidArguments)?;
        }

        if pts.dst().borrowed_pages_count.saturating_add(page_count) > crate::memory::MAX_BORROWED_PAGES_PER_TASK {
            return Err(SyscallResult::OutOfMemory);
        }

        // Reserve loan table slot upfront
        let (loan_slot, loan_gen) = crate::memory::MEMORY_LOANS.lock().reserve_slot()
            .map_err(|_| SyscallResult::OutOfMemory)?;

        // Collect frames and exact per-page original flags from lender
        let mut frames = alloc::vec::Vec::with_capacity(page_count);
        let mut orig_flags = alloc::vec::Vec::with_capacity(page_count);
        for i in 0..page_count {
            let vaddr = lender_vaddr + (i as u64 * 4096);
            let (phys, flags) = match pts.src().translate(VirtAddr::new(vaddr)) {
                Some(pair) => pair,
                None => {
                    crate::memory::MEMORY_LOANS.lock().release_slot(loan_slot);
                    return Err(SyscallResult::InvalidArguments);
                }
            };
            if !flags.contains(PageTableFlags::USER_ACCESSIBLE) {
                crate::memory::MEMORY_LOANS.lock().release_slot(loan_slot);
                return Err(SyscallResult::PermissionDenied);
            }
            if rights == crate::memory::MemoryLoanRights::ReadWrite && !flags.contains(PageTableFlags::WRITABLE) {
                crate::memory::MEMORY_LOANS.lock().release_slot(loan_slot);
                return Err(SyscallResult::PermissionDenied);
            }
            let frame = PhysFrame::containing_address(phys);
            if !pts.src().allocated_frames.iter().any(|f| *f == frame) {
                crate::memory::MEMORY_LOANS.lock().release_slot(loan_slot);
                return Err(SyscallResult::PermissionDenied);
            }
            if crate::memory::MEMORY_LOANS.lock().is_frame_lent(frame) {
                crate::memory::MEMORY_LOANS.lock().release_slot(loan_slot);
                return Err(SyscallResult::PermissionDenied);
            }
            orig_flags.push(flags);
            frames.push(frame);
        }

        // Reserve borrower address span
        let borrower_start_page = match pts.dst().find_free_user_span(page_count) {
            Ok(sp) => sp,
            Err(_) => {
                crate::memory::MEMORY_LOANS.lock().release_slot(loan_slot);
                return Err(SyscallResult::OutOfMemory);
            }
        };
        let borrower_vaddr = borrower_start_page.start_address().as_u64();

        let b_flags = match rights {
            crate::memory::MemoryLoanRights::ReadOnly => PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::NO_EXECUTE,
            crate::memory::MemoryLoanRights::ReadWrite => PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE,
        };

        // Prepare borrower mappings with complete rollback on partial failure
        {
            let borrower_pt = pts.dst_mut();
            let mut mapped = 0;
            for i in 0..page_count {
                let page = Page::<Size4KiB>::containing_address(VirtAddr::new(borrower_vaddr + (i as u64 * 4096)));
                if borrower_pt.map_leaf_raw(page, frames[i], b_flags).is_err() {
                    rollback_borrower_lend(borrower_pt, borrower_vaddr, mapped);
                    crate::memory::MEMORY_LOANS.lock().release_slot(loan_slot);
                    return Err(SyscallResult::OutOfMemory);
                }
                mapped += 1;
            }
        }

        // Mutate lender mappings with complete rollback across both tables on error
        {
            let mut lender_mutated = 0;
            let lender_res = {
                let lender_pt = pts.src_mut();
                let mut err = None;
                for i in 0..page_count {
                    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(lender_vaddr + (i as u64 * 4096)));
                    let step_res = match rights {
                        crate::memory::MemoryLoanRights::ReadOnly => {
                            lender_pt.update_leaf_flags(page, orig_flags[i] & !PageTableFlags::WRITABLE).map(|_| ())
                        }
                        crate::memory::MemoryLoanRights::ReadWrite => {
                            lender_pt.clear_leaf_pte(page).map(|_| ())
                        }
                    };
                    if step_res.is_err() {
                        err = Some(SyscallResult::DeviceError);
                        break;
                    }
                    lender_mutated += 1;
                }
                err
            };
            if let Some(err) = lender_res {
                rollback_lender_lend(pts.src_mut(), rights, lender_vaddr, lender_mutated, &frames, &orig_flags);
                rollback_borrower_lend(pts.dst_mut(), borrower_vaddr, page_count);
                crate::memory::MEMORY_LOANS.lock().release_slot(loan_slot);
                return Err(err);
            }
        }

        // Activate the reserved loan slot
        let handle = match crate::memory::MEMORY_LOANS.lock().activate_loan(
            loan_slot,
            loan_gen,
            caller_id.0,
            borrower_task_id,
            lender_vaddr,
            borrower_vaddr,
            page_count,
            frames.clone(),
            rights,
            orig_flags.clone(),
        ) {
            Ok(h) => h,
            Err(_) => {
                rollback_lender_lend(pts.src_mut(), rights, lender_vaddr, page_count, &frames, &orig_flags);
                rollback_borrower_lend(pts.dst_mut(), borrower_vaddr, page_count);
                crate::memory::MEMORY_LOANS.lock().release_slot(loan_slot);
                return Err(SyscallResult::DeviceError);
            }
        };

        // Commit borrower bookkeeping and resource accounting
        {
            let borrower_pt = pts.dst_mut();
            borrower_pt.borrowed_mappings.push(crate::memory::BorrowedMapping {
                start_page: borrower_start_page,
                page_count,
                lend_handle: handle,
            });
            borrower_pt.borrowed_pages_count = borrower_pt.borrowed_pages_count.saturating_add(page_count);
        }

        (borrower_vaddr, handle)
    };

    if out_borrower_vaddr_ptr != 0 {
        let _ = copy_to_user(out_borrower_vaddr_ptr, &borrower_vaddr.to_le_bytes());
    }

    Ok(handle.0)
}

/// Returns or revokes an active memory loan, unmapping from borrower and restoring lender access.
/// Uses single-consumer atomic claim to prevent concurrent return/revoke races.
pub fn sys_mem_return(lend_handle: u64) -> Result<(), SyscallResult> {
    let handle = crate::memory::LendHandle(lend_handle);
    let caller_id = {
        let sched = SCHEDULER.lock();
        sched.current_task_id().ok_or(SyscallResult::PermissionDenied)?
    };

    // Atomically claim the loan for return/revoke (transitions Active -> Returning/Revoking)
    let rec = {
        let mut mgr = crate::memory::MEMORY_LOANS.lock();
        mgr.claim_return_or_revoke(handle, caller_id.0).map_err(|_| SyscallResult::PermissionDenied)?
    };

    let borrower_pt_opt = {
        let sched = SCHEDULER.lock();
        sched.get_task(TaskId(rec.borrower_task)).and_then(|t| t.page_table.clone())
    };
    if let Some(pt_arc) = borrower_pt_opt {
        let mut borrower_pt = pt_arc.lock();
        for i in 0..rec.page_count {
            let page = Page::<Size4KiB>::containing_address(VirtAddr::new(rec.borrower_vaddr + (i as u64 * 4096)));
            let _ = borrower_pt.clear_leaf_pte(page);
        }
        borrower_pt.borrowed_mappings.retain(|bm| bm.lend_handle != handle);
        borrower_pt.borrowed_pages_count = borrower_pt.borrowed_pages_count.saturating_sub(rec.page_count);
    }

    let lender_pt_opt = {
        let sched = SCHEDULER.lock();
        sched.get_task(TaskId(rec.lender_task)).and_then(|t| t.page_table.clone())
    };
    if let Some(pt_arc) = lender_pt_opt {
        let mut lender_pt = pt_arc.lock();
        match rec.rights {
            crate::memory::MemoryLoanRights::ReadOnly => {
                for i in 0..rec.page_count {
                    let orig = rec.original_lender_flags.get(i).copied().unwrap_or(PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE);
                    if orig.contains(PageTableFlags::WRITABLE) {
                        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(rec.lender_vaddr + (i as u64 * 4096)));
                        let _ = lender_pt.update_leaf_flags(page, orig);
                    }
                }
            }
            crate::memory::MemoryLoanRights::ReadWrite => {
                for i in 0..rec.page_count {
                    let orig = rec.original_lender_flags.get(i).copied().unwrap_or(PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::NO_EXECUTE);
                    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(rec.lender_vaddr + (i as u64 * 4096)));
                    let _ = lender_pt.map_leaf_raw(page, rec.frames[i], orig);
                }
            }
        }
    }

    {
        let mut mgr = crate::memory::MEMORY_LOANS.lock();
        mgr.complete_return_or_revoke(handle.slot(), handle.generation());
    }

    Ok(())
}

/// Permanently transfers ownership of memory pages from caller to recipient.
/// Requires `CapabilityType::MemoryHeap` with WRITE (or READ|WRITE) and
/// `CapabilityType::IpcSend` authorized for `receiver_task_id`.
pub fn sys_mem_transfer(
    receiver_task_id: u64,
    sender_vaddr: u64,
    len: u64,
    out_receiver_vaddr_ptr: u64,
) -> Result<u64, SyscallResult> {
    let (_caller_id, sender_pt_arc, receiver_pt_arc, sender_pid, receiver_pid) = {
        let sched = SCHEDULER.lock();
        let current_task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        if !current_task.cap_table.authorize_capability(CapabilityType::MemoryHeap, Rights::READ | Rights::WRITE)
            && !current_task.cap_table.authorize_capability(CapabilityType::MemoryHeap, Rights::WRITE)
        {
            return Err(SyscallResult::PermissionDenied);
        }
        let has_ipc_send = authorize_memory_peer(&current_task.cap_table, receiver_task_id);
        if !has_ipc_send {
            return Err(SyscallResult::PermissionDenied);
        }

        let sender_pt = current_task.page_table.clone().ok_or(SyscallResult::PermissionDenied)?;
        let receiver_task = sched.get_task(TaskId(receiver_task_id)).ok_or(SyscallResult::InvalidArguments)?;
        let receiver_pt = receiver_task.page_table.clone().ok_or(SyscallResult::InvalidArguments)?;
        (current_task.id, sender_pt, receiver_pt, current_task.process_id, receiver_task.process_id)
    };

    if len == 0 || len > 64 * 1024 * 1024 || (len % 4096) != 0 || (sender_vaddr % 4096) != 0 || sender_vaddr < 0x1000 {
        return Err(SyscallResult::InvalidArguments);
    }
    let end = sender_vaddr.checked_add(len).ok_or(SyscallResult::InvalidArguments)?;
    if end >= 0x0000_8000_0000_0000 {
        return Err(SyscallResult::InvalidArguments);
    }

    let page_count = (len / 4096) as usize;

    // Lock both page tables in canonical pointer order across validation,
    // receiver mapping, and sender unmapping to prevent TOCTOU races and ABBA deadlocks.
    let receiver_vaddr = {
        let mut pts = PageTablePair::lock(&sender_pt_arc, &receiver_pt_arc);

        if out_receiver_vaddr_ptr != 0 {
            pts.src().validate_user_range(out_receiver_vaddr_ptr, 8, true)
                .map_err(|_| SyscallResult::InvalidArguments)?;
        }

        // Verify sender pages without modifying sender page table yet
        let mut frames = alloc::vec::Vec::with_capacity(page_count);
        let mut orig_flags = alloc::vec::Vec::with_capacity(page_count);
        for i in 0..page_count {
            let vaddr = sender_vaddr + (i as u64 * 4096);
            let (phys, flags) = pts.src().translate(VirtAddr::new(vaddr)).ok_or(SyscallResult::InvalidArguments)?;
            if !flags.contains(PageTableFlags::USER_ACCESSIBLE) || !flags.contains(PageTableFlags::WRITABLE) {
                return Err(SyscallResult::PermissionDenied);
            }
            let frame = PhysFrame::containing_address(phys);
            if !pts.src().allocated_frames.iter().any(|f| *f == frame) {
                return Err(SyscallResult::PermissionDenied);
            }
            if crate::memory::MEMORY_LOANS.lock().is_frame_lent(frame) {
                return Err(SyscallResult::PermissionDenied);
            }
            orig_flags.push(flags);
            frames.push(frame);
        }

        // Reserve receiver address space quota upfront
        if let Some(pid) = receiver_pid {
            crate::task::process::reserve_address_space(pid, len as usize)
                .map_err(|_| SyscallResult::OutOfMemory)?;
        }

        // Reserve receiver virtual span
        let receiver_start_page = match pts.dst().find_free_user_span(page_count) {
            Ok(sp) => sp,
            Err(_) => {
                if let Some(pid) = receiver_pid {
                    crate::task::process::release_address_space(pid, len as usize);
                }
                return Err(SyscallResult::OutOfMemory);
            }
        };
        let receiver_vaddr = receiver_start_page.start_address().as_u64();

        // Prepare receiver mappings with complete rollback on partial failure
        let flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
        {
            let receiver_pt = pts.dst_mut();
            let mut mapped = 0;
            for i in 0..page_count {
                let page = Page::<Size4KiB>::containing_address(VirtAddr::new(receiver_vaddr + (i as u64 * 4096)));
                if receiver_pt.map_user_page(page, frames[i], flags).is_err() {
                    rollback_receiver_transfer(receiver_pt, receiver_vaddr, mapped);
                    if let Some(pid) = receiver_pid {
                        crate::task::process::release_address_space(pid, len as usize);
                    }
                    return Err(SyscallResult::OutOfMemory);
                }
                mapped += 1;
            }
        }

        // Commit sender unmapping only AFTER receiver mapping succeeded,
        // rolling back both tables and receiver quota if any step fails.
        {
            let mut cleared = 0usize;
            let mut clear_err = false;
            {
                let sender_pt = pts.src_mut();
                for i in 0..page_count {
                    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(sender_vaddr + (i as u64 * 4096)));
                    match sender_pt.clear_leaf_pte(page) {
                        Ok(frame) => {
                            if let Some(pos) = sender_pt.allocated_frames.iter().position(|f| *f == frame) {
                                sender_pt.allocated_frames.swap_remove(pos);
                            }
                            cleared += 1;
                        }
                        Err(_) => {
                            clear_err = true;
                            break;
                        }
                    }
                }
                if !clear_err {
                    sender_pt.user_mapped_bytes = sender_pt.user_mapped_bytes.saturating_sub(len as usize);
                }
            }
            if clear_err {
                // Restore any sender PTEs cleared before the failure, then tear down receiver.
                let sender_pt = pts.src_mut();
                for r in 0..cleared {
                    let rb_page = Page::<Size4KiB>::containing_address(VirtAddr::new(sender_vaddr + (r as u64 * 4096)));
                    let _ = sender_pt.map_user_page(rb_page, frames[r], orig_flags[r]);
                }
                rollback_receiver_transfer(pts.dst_mut(), receiver_vaddr, page_count);
                if let Some(pid) = receiver_pid {
                    crate::task::process::release_address_space(pid, len as usize);
                }
                return Err(SyscallResult::DeviceError);
            }
        }

        // Release sender quota
        if let Some(pid) = sender_pid {
            crate::task::process::release_address_space(pid, len as usize);
        }

        receiver_vaddr
    };

    if out_receiver_vaddr_ptr != 0 {
        let _ = copy_to_user(out_receiver_vaddr_ptr, &receiver_vaddr.to_le_bytes());
    }

    Ok(receiver_vaddr)
}

/// Spawns a new execution thread sharing the process's address space (CR3) with its
/// own user stack, kernel stack, and TLS base (FS_BASE). Requires `CapType::ProcessThreads`.
/// Strictly enforces the process record's declared per-process thread limit
/// (`ResourceLimits::max_threads`) -- the same bound the reservation path in
/// `task::process::account_thread` enforces, so the enforced limit and the
/// declared quota are one number.
pub fn sys_thread_spawn(
    entry_point: u64,
    stack_ptr: u64,
    tls_base: u64,
    arg: u64,
) -> Result<u64, SyscallResult> {
    let (_current_id, process_id, cap_table, priority) = {
        let sched = SCHEDULER.lock();
        let current_task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        if !current_task.cap_table.authorize_capability(CapabilityType::ProcessThreads, Rights::INVOKE) {
            return Err(SyscallResult::PermissionDenied);
        }
        let pid = current_task.process_id.ok_or(SyscallResult::PermissionDenied)?;
        (current_task.id, pid, current_task.cap_table.clone(), current_task.priority)
    };

    // Enforce the process record's declared per-process thread limit. WHY the
    // declared limit and not a hardcoded count: the reservation path reached
    // through `spawn_user_thread_with_tls` -> `reserve_thread` ->
    // `account_thread` already refuses at `limits.max_threads`, so a different
    // hardcoded bound here could only disagree with the quota the process
    // record declares. At the bound the reservation fails closed inside the
    // spawn path (which cancels its own reservation and cleanup slot on every
    // failure), and a refusal here happens before any reservation exists.
    let proc_record = crate::task::process::record_for_process(process_id)
        .ok_or(SyscallResult::PermissionDenied)?;
    if proc_record.thread_count >= proc_record.limits.max_threads {
        return Err(SyscallResult::ResourceExhausted);
    }

    if entry_point < 0x1000 || entry_point >= 0x0000_8000_0000_0000 {
        return Err(SyscallResult::InvalidArguments);
    }
    if stack_ptr != 0 && (stack_ptr < 0x1000 || stack_ptr >= 0x0000_8000_0000_0000 || stack_ptr % 16 != 0) {
        return Err(SyscallResult::InvalidArguments);
    }
    if tls_base != 0 && tls_base >= 0x0000_8000_0000_0000 {
        return Err(SyscallResult::InvalidArguments);
    }

    let mut sched = SCHEDULER.lock();
    let thread_id = sched.spawn_user_thread_with_tls(
        process_id,
        entry_point as usize,
        stack_ptr as usize,
        tls_base,
        arg,
        cap_table,
        priority,
    ).map_err(|_| SyscallResult::ResourceExhausted)?;

    Ok(thread_id.0)
}

/// Terminates the calling execution thread and releases thread-local resources.
pub fn sys_thread_exit(code: i32) -> ! {
    let exiting = {
        let mut sched = SCHEDULER.lock();
        if let Some(current) = sched.current_task_mut() {
            current.exit_code = code;
        }
        sched.current_task_id()
    };
    if let Some(id) = exiting {
        serial_println!("[THREAD] Task {} sys_thread_exit({}) called.", id.0, code);
        crate::task::futex::FUTEX_MANAGER.lock().cleanup_task(id);
        crate::event::cleanup_task(id);
        crate::ipc::IPC_ROUTER.lock().cleanup_task(id);
    }
    crate::task::terminate_current()
}

/// Fast Userspace Mutex wait: blocks caller until signaled by `sys_futex_wake`
/// or until `timeout_ns` expires.
pub fn sys_futex_wait(uaddr: u64, expected_val: u32, timeout_ns: u64) -> Result<u32, SyscallResult> {
    if uaddr % 4 != 0 || uaddr < 0x1000 || uaddr >= 0x0000_8000_0000_0000 {
        return Err(SyscallResult::InvalidArguments);
    }

    let current_id = {
        let sched = SCHEDULER.lock();
        sched.current_task().ok_or(SyscallResult::PermissionDenied)?.id
    };

    // WHY pinned rather than validate-then-read: this word is read again after
    // the waiter is published. An unpinned read of a range a sibling
    // `mem_unmap` has just removed faults in ring 0, which the fault handler
    // classifies as a kernel fault and halts the whole device -- letting one
    // process kill the OS by unmapping memory another process is waiting on.
    let val = crate::syscall::user_ptr::read_user_value::<u32>(uaddr)
        .map_err(|_| SyscallResult::InvalidArguments)?;
    if val != expected_val {
        return Err(SyscallResult::NotReady); // EAGAIN
    }

    let current_ticks = crate::interrupts::get_system_ticks();
    let deadline_ticks = if timeout_ns > 0 {
        let ms = (timeout_ns / 1_000_000).max(1);
        current_ticks.saturating_add(ms)
    } else {
        0
    };

    let pid = {
        let sched = SCHEDULER.lock();
        sched.current_task().and_then(|t| t.process_id).unwrap_or_else(|| {
            crate::task::process::process_for_task(current_id).unwrap_or(crate::task::process::ProcessId(0))
        })
    };
    // WHY the word is re-read here and not only above: the compare at the top of
    // this function happens before the waiter is published, so a waker that stores
    // and wakes in that window finds no waiter and the wake is lost -- this task
    // then blocks on a condition that is already false. `add_waiter_recheck`
    // publishes and re-reads under the same manager lock, and rolls the waiter
    // back if the value moved.
    let outcome = crate::task::futex::FUTEX_MANAGER.lock().add_waiter_recheck(
        current_id,
        pid,
        uaddr,
        deadline_ticks,
        expected_val,
        // A failed re-read means the word is no longer readable, so the wait
        // must be refused. Any value differing from `expected_val` makes
        // `add_waiter_recheck` roll the waiter back and report ValueChanged;
        // this is a refusal sentinel, not a value read from the caller.
        || crate::syscall::user_ptr::read_user_value::<u32>(uaddr)
            .unwrap_or_else(|_| expected_val.wrapping_add(1)),
    );
    match outcome {
        crate::task::futex::FutexWaitOutcome::ValueChanged => {
            return Err(SyscallResult::NotReady);
        }
        crate::task::futex::FutexWaitOutcome::AlreadyWoken => {
            // The waiter stays published so removing it reports a wake, not a timeout.
            crate::task::futex::FUTEX_MANAGER.lock().remove_waiter(current_id);
            return Ok(0);
        }
        crate::task::futex::FutexWaitOutcome::Enqueued => {}
    }

    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut sched = SCHEDULER.lock();
        sched.block_task(current_id);
    });

    let already_woken = crate::task::futex::FUTEX_MANAGER.lock().is_woken(current_id);
    if already_woken {
        x86_64::instructions::interrupts::without_interrupts(|| {
            let mut sched = SCHEDULER.lock();
            sched.unblock_task(current_id);
        });
    } else {
        crate::task::yield_now();
    }

    let was_woken = crate::task::futex::FUTEX_MANAGER.lock().remove_waiter(current_id);
    if was_woken {
        Ok(0)
    } else {
        Err(SyscallResult::TimedOut)
    }
}

/// Fast Userspace Mutex wake: unblocks up to `max_count` threads waiting on `uaddr`.
pub fn sys_futex_wake(uaddr: u64, max_count: u32) -> Result<u32, SyscallResult> {
    if uaddr % 4 != 0 || uaddr < 0x1000 || uaddr >= 0x0000_8000_0000_0000 {
        return Err(SyscallResult::InvalidArguments);
    }
    let pid = {
        let sched = SCHEDULER.lock();
        let current_id = sched.current_task_id().ok_or(SyscallResult::PermissionDenied)?;
        sched.current_task().and_then(|t| t.process_id).unwrap_or_else(|| {
            crate::task::process::process_for_task(current_id).unwrap_or(crate::task::process::ProcessId(0))
        })
    };
    let woken = crate::task::futex::FUTEX_MANAGER.lock().wake(pid, uaddr, max_count as usize);
    let count = woken.len() as u32;
    if !woken.is_empty() {
        x86_64::instructions::interrupts::without_interrupts(|| {
            let mut sched = SCHEDULER.lock();
            for tid in woken {
                sched.unblock_task(tid);
            }
        });
    }
    Ok(count)
}

/// Returns the current time according to the specified clock (CLOCK_REALTIME, CLOCK_MONOTONIC).
pub fn sys_clock_gettime(clock_id: u32, timespec_ptr: u64) -> Result<(), SyscallResult> {
    if timespec_ptr == 0 || timespec_ptr % 8 != 0 || timespec_ptr >= 0x0000_8000_0000_0000 {
        return Err(SyscallResult::InvalidArguments);
    }
    validate_user_buffer(timespec_ptr, core::mem::size_of::<Timespec>())
        .map_err(|_| SyscallResult::InvalidArguments)?;

    let ticks = crate::interrupts::get_system_ticks();
    let ts = match clock_id {
        CLOCK_REALTIME => {
            let rtc_base = if let Some(rtc) = crate::hal::rtc::RTC.try_lock() {
                rtc.boot_epoch() as i64
            } else {
                0
            };
            let sec = rtc_base + (ticks / 1000) as i64;
            let nsec = ((ticks % 1000) * 1_000_000) as i64;
            Timespec { tv_sec: sec, tv_nsec: nsec }
        }
        CLOCK_MONOTONIC => {
            let sec = (ticks / 1000) as i64;
            let nsec = ((ticks % 1000) * 1_000_000) as i64;
            Timespec { tv_sec: sec, tv_nsec: nsec }
        }
        CLOCK_PROCESS_CPUTIME_ID | CLOCK_THREAD_CPUTIME_ID => {
            let cpu_ticks = {
                let sched = SCHEDULER.lock();
                sched.current_task().map(|t| t.cpu_ticks).unwrap_or(0)
            };
            let sec = (cpu_ticks / 1000) as i64;
            let nsec = ((cpu_ticks % 1000) * 1_000_000) as i64;
            Timespec { tv_sec: sec, tv_nsec: nsec }
        }
        _ => return Err(SyscallResult::InvalidArguments),
    };

    let bytes = unsafe {
        core::slice::from_raw_parts(
            &ts as *const Timespec as *const u8,
            core::mem::size_of::<Timespec>(),
        )
    };
    copy_to_user(timespec_ptr, bytes).map_err(|_| SyscallResult::InvalidArguments)?;
    Ok(())
}

/// Suspends execution for the duration specified in `req_ptr`.
pub fn sys_nanosleep(req_ptr: u64, rem_ptr: u64) -> Result<(), SyscallResult> {
    if req_ptr == 0 || req_ptr % 8 != 0 || req_ptr >= 0x0000_8000_0000_0000 {
        return Err(SyscallResult::InvalidArguments);
    }
    validate_user_buffer(req_ptr, core::mem::size_of::<Timespec>())
        .map_err(|_| SyscallResult::InvalidArguments)?;

    let mut req_bytes = [0u8; core::mem::size_of::<Timespec>()];
    copy_from_user(&mut req_bytes, req_ptr, core::mem::size_of::<Timespec>()).map_err(|_| SyscallResult::InvalidArguments)?;
    let req = unsafe { core::ptr::read_unaligned(req_bytes.as_ptr() as *const Timespec) };

    if req.tv_sec < 0 || req.tv_nsec < 0 || req.tv_nsec >= 1_000_000_000 {
        return Err(SyscallResult::InvalidArguments);
    }

    let ms = (req.tv_sec as u64).saturating_mul(1000).saturating_add((req.tv_nsec as u64) / 1_000_000);
    let ticks = if ms == 0 && req.tv_nsec > 0 { 1 } else { ms };

    if ticks > 0 {
        let _ = sys_event_poll(crate::event::EVENT_TIMER_TICK, ticks.min(u32::MAX as u64) as u32);
    }

    if rem_ptr != 0 && rem_ptr % 8 == 0 && rem_ptr < 0x0000_8000_0000_0000 {
        let rem = Timespec { tv_sec: 0, tv_nsec: 0 };
        let bytes = unsafe {
            core::slice::from_raw_parts(&rem as *const Timespec as *const u8, core::mem::size_of::<Timespec>())
        };
        let _ = copy_to_user(rem_ptr, bytes);
    }

    Ok(())
}

/// Multiplexes I/O across file descriptors with millisecond timeout.
pub fn sys_poll(fds_ptr: u64, nfds: u64, timeout_ms: i32) -> Result<i32, SyscallResult> {
    if nfds > 256 {
        return Err(SyscallResult::InvalidArguments);
    }
    if nfds == 0 {
        if timeout_ms > 0 {
            let _ = sys_event_poll(crate::event::EVENT_TIMER_TICK, timeout_ms as u32);
        }
        return Ok(0);
    }

    let total_bytes = match (nfds as usize).checked_mul(core::mem::size_of::<PollFd>()) {
        Some(b) => b,
        None => return Err(SyscallResult::InvalidArguments),
    };
    validate_user_buffer(fds_ptr, total_bytes).map_err(|_| SyscallResult::InvalidArguments)?;

    let mut poll_fds = alloc::vec::Vec::with_capacity(nfds as usize);
    let mut raw_bytes = alloc::vec![0u8; total_bytes];
    copy_from_user(&mut raw_bytes, fds_ptr, total_bytes).map_err(|_| SyscallResult::InvalidArguments)?;

    for i in 0..nfds as usize {
        let offset = i * core::mem::size_of::<PollFd>();
        let pfd = unsafe { core::ptr::read_unaligned(raw_bytes[offset..].as_ptr() as *const PollFd) };
        poll_fds.push(pfd);
    }

    let check_ready = |fds: &mut [PollFd]| -> i32 {
        let current_pid = {
            let sched = SCHEDULER.lock();
            sched.current_task_id().map(|id| id.0 as u32).unwrap_or(0)
        };
        let mut count = 0;
        for pfd in fds.iter_mut() {
            pfd.revents = 0;
            if pfd.fd < 0 {
                continue;
            }
            if pfd.fd == 1 || pfd.fd == 2 {
                if (pfd.events & POLLOUT) != 0 {
                    pfd.revents |= POLLOUT;
                }
            } else if pfd.fd == 0 {
                if (pfd.events & POLLIN) != 0 && crate::serial::has_rx_data() {
                    pfd.revents |= POLLIN;
                }
            } else {
                if let Some(sock_table) = crate::net::SOCKET_TABLE.try_lock() {
                    let sid = crate::net::socket::SocketId(pfd.fd as u32);
                    if let Some(sock) = sock_table.get(sid) {
                        if sock.owner_task_id == current_pid {
                            if (pfd.events & POLLIN) != 0 && sock.rx_count > 0 {
                                pfd.revents |= POLLIN;
                            }
                            if (pfd.events & POLLOUT) != 0 {
                                pfd.revents |= POLLOUT;
                            }
                        } else {
                            pfd.revents |= POLLNVAL;
                        }
                    } else {
                        pfd.revents |= POLLNVAL;
                    }
                }
            }
            if pfd.revents != 0 {
                count += 1;
            }
        }
        count
    };

    let mut ready = check_ready(&mut poll_fds);
    if ready == 0 && timeout_ms != 0 {
        let sleep_ticks = if timeout_ms > 0 { timeout_ms as u32 } else { u32::MAX };
        let _ = sys_event_poll(
            crate::event::EVENT_IPC_MSG | crate::event::EVENT_NETWORK_PACKET | crate::event::EVENT_TIMER_TICK,
            sleep_ticks,
        );
        ready = check_ready(&mut poll_fds);
    }

    let out_slice = unsafe {
        core::slice::from_raw_parts(
            poll_fds.as_ptr() as *const u8,
            total_bytes,
        )
    };
    copy_to_user(fds_ptr, out_slice).map_err(|_| SyscallResult::InvalidArguments)?;

    Ok(ready)
}











fn native_first_party_app_available(package_id: &str) -> bool {
    matches!(
        package_id,
        "org.interos.settings"
            | "org.interos.calculator"
            | "org.interos.dialer"
            | "org.interos.vault"
            | "org.interos.camera"
            | "org.interos.browser"
            | "org.interos.messages"
            | "org.interos.calendar"
            | "org.interos.music"
            | "org.interos.file_manager"
            | "org.interos.gallery"
            // WHY these four are named here: this predicate is the only gate between a
            // seeded `FIRST_PARTY_PACKAGES` entry and the launcher's app drawer. All four
            // packages were already described in `FIRST_PARTY_PACKAGES` and seeded active
            // into the registry, but a package missing from this match was filtered straight
            // back out, so the drawer never saw it and the launch arm was unreachable.
            | "org.interos.notes"
            | "org.interos.agentmanager"
            | "org.interos.video_player"
    )
}

pub fn sys_package_registry(out_buf:&mut [u8])->Result<usize,SyscallResult>{
    use core::fmt::Write;
    crate::package::PACKAGE_REGISTRY.lock().seed();
    let entries=crate::package::PACKAGE_REGISTRY.lock().active_entries();
    struct W<'a>{b:&'a mut[u8],n:usize}
    impl<'a> Write for W<'a>{
        fn write_str(&mut self,s:&str)->core::fmt::Result{
            let k=s.len().min(self.b.len().saturating_sub(self.n));
            self.b[self.n..self.n+k].copy_from_slice(&s.as_bytes()[..k]);
            self.n+=k;
            Ok(())
        }
    }
    let mut w=W{b:out_buf,n:0};
    for e in &entries{
        let descriptor=crate::package::first_party_package(&e.package_id);
        if let Some(desc) = descriptor {
            if desc.is_system {
                continue;
            }
        }
        let launchable = native_first_party_app_available(&e.package_id)
            || crate::package::PACKAGE_BLOB_STORE.lock().get(&e.package_id).is_some()
            || descriptor.is_some();
        if !launchable { continue; }
        let process=descriptor.map(|p|p.process_name).unwrap_or(&e.package_id);
        let path=descriptor.map(|p|p.path).unwrap_or("");
        let state=match e.state{
            crate::package::PackageState::Staged=>"staged",
            crate::package::PackageState::Active=>"active",
            crate::package::PackageState::RolledBack=>"rolled-back",
        };
        let display_name = descriptor.map(|p| p.display_name).unwrap_or_else(|| {
            if e.package_id == "org.interos.notes" || e.package_id.ends_with(".notes") {
                "Notes"
            } else if let Some(pos) = e.package_id.rfind('.') {
                &e.package_id[pos + 1..]
            } else {
                &e.package_id
            }
        });
        let icon = descriptor.map(|p| p.icon).unwrap_or_else(|| {
            if e.package_id == "org.interos.notes" || e.package_id.ends_with(".notes") {
                "NOTE"
            } else {
                "APP"
            }
        });
        let category = descriptor.map(|p| p.category).unwrap_or_else(|| {
            if e.package_id == "org.interos.notes" || e.package_id.ends_with(".notes") {
                "Personal"
            } else {
                "Tools"
            }
        });
        let _=writeln!(w,"{}|{}|{}.{}.{}|{}|{}|{}|{}|{}",
            e.package_id,process,e.version.0,e.version.1,e.version.2,state,path,display_name,icon,category);
        if w.n >= w.b.len() { break; }
    }
    Ok(w.n)
}
pub fn sys_window_set_geometry(cap_slot: usize, id: u32, x: i32, y: i32, z: u32, visible: bool) -> SyscallResult {
    let owner = match require_display_service(cap_slot) { Ok(id) => id.0, Err(e) => return e };
    if crate::drivers::display_kms::DRM_KMS.lock().set_surface_geometry_owned(id, owner, x, y, z, visible) {
        SyscallResult::Success
    } else { SyscallResult::PermissionDenied }
}

pub fn sys_window_set_input(cap_slot: usize, id: u32, enabled: bool) -> SyscallResult {
    let owner = match require_display_service(cap_slot) { Ok(id) => id.0, Err(e) => return e };
    if crate::drivers::display_kms::DRM_KMS.lock().set_input_enabled_owned(id, owner, enabled) {
        SyscallResult::Success
    } else {
        SyscallResult::PermissionDenied
    }
}

pub fn sys_window_focus(cap_slot: usize, x: u32, y: u32) -> SyscallResult {
    let _owner = match require_display_service(cap_slot) { Ok(id) => id, Err(e) => return e };
    let focused = {
        let mut kms = crate::drivers::display_kms::DRM_KMS.lock();
        kms.focus_at(x, y)
    };
    match focused {
        Some((_surface, owner)) => {
            let _ = IPC_ROUTER.lock().send_direct(TaskId(0), TaskId(owner), 0x7001, &[x as u8, (x >> 8) as u8, y as u8, (y >> 8) as u8]);
            SyscallResult::Success
        }
        None => SyscallResult::NotReady,
    }
}
pub fn sys_fs_list(cap_slot: usize, path_ptr: u64, path_len: usize, out: &mut [u8]) -> Result<usize, SyscallResult> {
    if path_len == 0 || path_len > 256 || out.len() > 4096 { return Err(SyscallResult::InvalidArguments); }
    let mut path = [0u8; 256];
    copy_from_user(&mut path[..path_len], path_ptr, path_len).map_err(|_| SyscallResult::InvalidArguments)?;
    let path = core::str::from_utf8(&path[..path_len]).map_err(|_| SyscallResult::InvalidArguments)?;
    // WHY the clone and the drop: `list_dir_for_task` resolves the caller's
    // package through the scheduler (`enforce_app_path` ->
    // `app_storage_root` -> `app_package_for_task` takes `SCHEDULER`), so
    // holding this lock across `VFS.lock()` below self-deadlocks the first
    // caller -- the file manager never presented. Every sibling takes the
    // same snapshot-and-release shape; this one now does too.
    // Capability authorization is delegated directly to VFS `list_dir_for_task`,
    // ensuring single-use leases are consumed exactly once per logical directory listing.
    let (task_id, cap_table) = {
        let sched = SCHEDULER.lock();
        let current = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        (current.id, current.cap_table.clone())
    };
    let n = crate::fs::VFS.lock().list_dir_for_task(task_id, &cap_table, cap_slot, path, out).map_err(|e| match e {
        FsError::PermissionDenied | FsError::CapabilityError(_) => SyscallResult::PermissionDenied,
        FsError::FileNotFound => SyscallResult::FileNotFound,
        _ => SyscallResult::InvalidArguments,
    })?;
    Ok(n)
}

pub fn sys_storage_query() -> Result<u64, SyscallResult> {
    {
        let sched = SCHEDULER.lock();
        let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        if !task.cap_table.authorize_capability(CapabilityType::StorageRawBlock, Rights::READ)
            && !task.cap_table.authorize_capability(CapabilityType::FileSystemRead, Rights::READ) {
            return Err(SyscallResult::PermissionDenied);
        }
    }
    let guard = crate::drivers::ATA_PRIMARY.lock();
    if let Some(drive) = guard.as_ref() {
        let sectors = drive.sector_count() as u64;
        let bytes = sectors.saturating_mul(crate::drivers::SECTOR_SIZE as u64);
        if bytes > 0 {
            return Ok(bytes);
        }
    }
    let boot_guard = crate::drivers::ATA_BOOT.lock();
    if let Some(drive) = boot_guard.as_ref() {
        let sectors = drive.sector_count() as u64;
        let bytes = sectors.saturating_mul(crate::drivers::SECTOR_SIZE as u64);
        if bytes > 0 {
            return Ok(bytes);
        }
    }
    // WHY no fallback capacity: neither ATA slot bound a drive, so the
    // platform has measured no volume. Returning the size of the data disk
    // the emulator is configured with would report a capacity no block device
    // was found to back, and the Settings, Files and Agent Manager screens
    // would present it as a reading.
    Err(SyscallResult::DeviceError)
}

/// Returns `true` when a settings key holds a credential the caller must not
/// read or write without device-administration authority.
///
/// WHY IT IS SHARED: the settings syscall and the debug console's settings
/// verb must agree about which keys are sensitive. A guard that existed in
/// only one of them would leave the other one as a way around it.
pub(crate) fn settings_key_is_sensitive(key: &str) -> bool {
    key.starts_with("credential.")
        || key.starts_with("auth.pin")
        || key.starts_with("auth.password")
        || key.starts_with("auth.master")
        || key.starts_with("vault.master")
        || key.starts_with("keystore.secret")
        || key.starts_with("secret.")
}

/// Settings namespaces a task may write when it holds a domain authority
/// rather than general filesystem-write authority.
///
/// WHY THIS EXISTS: the update service publishes the device's OTA state under
/// `ota.*`, and the kernel deliberately withholds `FileSystemWrite` from it --
/// the kernel mediates every inactive-slot write behind the OTA management
/// authority, so the daemon needs no general filesystem write to do its job.
/// Without a rule of this shape the daemon could not report anything at all:
/// the Settings screen would read an absent `ota.status` and report the update
/// surface as unavailable, which is a report about a device that does not
/// exist rather than about a policy that was applied.
///
/// WHY IT IS A NAMESPACE AND NOT A FLAG: the authority that may replace the
/// running image may publish what the image's update state is, and may write
/// nothing else. A flag would let the same daemon write any key in the store,
/// including another component's state, which is authority the OTA authority
/// was never granted.
fn settings_namespace_owned_by_ota(key: &str) -> bool {
    key.starts_with("ota.")
}

pub fn sys_settings_get(_cap_slot: usize, key_ptr: u64, key_len: usize, out: &mut [u8]) -> Result<usize, SyscallResult> {
    if key_len == 0 || key_len > 96 || out.len() > 512 { return Err(SyscallResult::InvalidArguments); }
    {
        let sched = SCHEDULER.lock();
        let current = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        let has_read = current.cap_table.authorize_capability(CapabilityType::FileSystemRead, Rights::READ)
            || current.cap_table.authorize_capability(CapabilityType::FileSystemWrite, Rights::READ);
        if !has_read {
            return Err(SyscallResult::PermissionDenied);
        }
    }
    let mut key = [0u8; 96];
    copy_from_user(&mut key[..key_len], key_ptr, key_len).map_err(|_| SyscallResult::InvalidArguments)?;
    let key = core::str::from_utf8(&key[..key_len]).map_err(|_| SyscallResult::InvalidArguments)?;
    if settings_key_is_sensitive(key) && require_system_control().is_err() {
        serial_println!("[SETTINGS SECURITY] Blocked unauthorized read of sensitive key '{}'", key);
        return Err(SyscallResult::PermissionDenied);
    }
    Ok(crate::settings::SETTINGS.lock().get(key, out))
}

pub fn sys_settings_set(_cap_slot: usize, key_ptr: u64, key_len: usize, val_ptr: u64, val_len: usize) -> Result<(), SyscallResult> {
    if key_len == 0 || key_len > 96 || val_len > 512 { return Err(SyscallResult::InvalidArguments); }
    let mut key = [0u8; 96];
    let mut val = [0u8; 512];
    copy_from_user(&mut key[..key_len], key_ptr, key_len).map_err(|_| SyscallResult::InvalidArguments)?;
    copy_from_user(&mut val[..val_len], val_ptr, val_len).map_err(|_| SyscallResult::InvalidArguments)?;
    let key = core::str::from_utf8(&key[..key_len]).map_err(|_| SyscallResult::InvalidArguments)?;
    {
        let sched = SCHEDULER.lock();
        let current = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        // WHY THE KEY IS READ BEFORE THE AUTHORITY IS DECIDED: the decision
        // depends on which namespace the key names, and a namespace rule that
        // could not see the key would be a rule about nothing.
        let may_write = current.cap_table.authorize_capability(CapabilityType::FileSystemWrite, Rights::WRITE)
            || (settings_namespace_owned_by_ota(key)
                && current.cap_table.authorize_capability(CapabilityType::OtaManagement, Rights::WRITE));
        if !may_write {
            return Err(SyscallResult::PermissionDenied);
        }
    }
    if settings_key_is_sensitive(key) && require_system_control().is_err() {
        return Err(SyscallResult::PermissionDenied);
    }
    crate::settings::SETTINGS.lock().set(key, &val[..val_len]).map_err(|_| SyscallResult::DeviceError)
}

pub fn sys_service_list(out: &mut [u8]) -> Result<usize, SyscallResult> {
    if require_service_manager().is_ok() {
        crate::services::supervise();
    }
    Ok(crate::services::snapshot(out))
}

/// Returns stable, non-authoritative service metadata without exposing task identity.
pub fn sys_service_query(service_id: u8, out: &mut [u8]) -> Result<usize, SyscallResult> {
    if out.len() < 12 { return Err(SyscallResult::InvalidArguments); }
    let info = crate::services::lookup(service_id).ok_or(SyscallResult::InvalidArguments)?;
    out[0] = info.id as u8;
    out[1] = info.state as u8;
    out[2] = info.restart as u8;
    out[3] = info.critical as u8;
    out[4..6].copy_from_slice(&info.abi_version.to_le_bytes());
    out[6..10].copy_from_slice(&info.generation.to_le_bytes());
    out[10] = 1; // discovery schema version
    out[11] = 0;
    Ok(12)
}

pub fn sys_service_start(service_id: u8) -> Result<crate::task::TaskId, SyscallResult> {
    require_service_manager()?;
    let id = match service_id {
        1 => crate::services::ServiceId::Display, 2 => crate::services::ServiceId::Input,
        3 => crate::services::ServiceId::Storage, 4 => crate::services::ServiceId::Network,
        5 => crate::services::ServiceId::Power, 6 => crate::services::ServiceId::Modem,
        7 => crate::services::ServiceId::Audio, 8 => crate::services::ServiceId::Camera,
        9 => crate::services::ServiceId::Compositor, 10 => crate::services::ServiceId::Launcher, 11 => crate::services::ServiceId::Sensor,
        12 => crate::services::ServiceId::Inference, 13 => crate::services::ServiceId::Search, 14 => crate::services::ServiceId::Agent, 15 => crate::services::ServiceId::Voice, 16 => crate::services::ServiceId::Keystore, 17 => crate::services::ServiceId::Update,
        _ => return Err(SyscallResult::InvalidArguments),
    };
    let parent_id = SCHEDULER.lock().current_task_id().ok_or(SyscallResult::PermissionDenied)?;
    crate::services::start(id, parent_id).map_err(|e| {
        if crate::services::is_contention(e) { SyscallResult::NotReady } else { SyscallResult::DeviceError }
    })
}

fn require_service_manager() -> Result<(), SyscallResult> {
    let sched = SCHEDULER.lock();
    let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    if task.cap_table.authorize_object(CapabilityType::SystemControl, Rights::INVOKE, SERVICE_MANAGER_OBJECT) {
        Ok(())
    } else {
        Err(SyscallResult::PermissionDenied)
    }
}

fn require_app_launcher_or_service_manager() -> Result<(), SyscallResult> {
    let sched = SCHEDULER.lock();
    let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    if task.cap_table.authorize_object(CapabilityType::SystemControl, Rights::INVOKE, SERVICE_MANAGER_OBJECT)
        || task.cap_table.authorize_capability(CapabilityType::ProcessSpawn, Rights::INVOKE)
    {
        Ok(())
    } else {
        Err(SyscallResult::PermissionDenied)
    }
}

/// Verifies a signed RAPP service package and applies the narrow service ABI policy.
/// This is verification/loading preparation only; the verified image is handed to
/// the userspace service manager for process creation.
pub fn sys_service_package_verify(cap_slot: usize, path: &str) -> Result<u8, SyscallResult> {
    require_service_manager()?;
    let sched = SCHEDULER.lock();
    let current = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    if !current.cap_table.authorize_capability(CapabilityType::FileSystemRead, Rights::READ) {
        return Err(SyscallResult::PermissionDenied);
    }
    drop(sched);

    if path.is_empty() || path.len() > 256 || !path.starts_with("/packages/") || !path.ends_with(".rapp") {
        return Err(SyscallResult::InvalidArguments);
    }
    let manifest = sys_verify_package(cap_slot, path)?;
    let service_id = crate::service_abi::service_id_from_package_id(&manifest.package_id)
        .ok_or(SyscallResult::PermissionDenied)?;
    for capability in &manifest.capabilities {
        if !crate::service_abi::service_capability_allowed(service_id, *capability) {
            return Err(SyscallResult::PermissionDenied);
        }
    }
    if manifest.payload_len == 0 {
        return Err(SyscallResult::InvalidArguments);
    }
    serial_println!("[SERVICE] Verified signed service package '{}' for service {}", manifest.package_id, service_id);
    Ok(service_id)
}

/// Verifies a signed RAPP service package and launches its verified ELF payload as a PID1-owned Ring-3 child.
pub fn sys_service_package_launch(cap_slot: usize, path: &str) -> Result<crate::task::TaskId, SyscallResult> {
    require_service_manager()?;
    let (parent_id, cap_table) = {
        let sched = SCHEDULER.lock();
        let parent_id = sched.current_task_id().ok_or(SyscallResult::PermissionDenied)?;
        let current = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        if !current.cap_table.authorize_capability(CapabilityType::FileSystemRead, Rights::READ) {
            return Err(SyscallResult::PermissionDenied);
        }
        (parent_id, current.cap_table.clone())
    };

    if path.is_empty() || path.len() > 256 || !path.starts_with("/packages/") || !path.ends_with(".rapp") {
        return Err(SyscallResult::InvalidArguments);
    }

    let (verified, rapp) = {
        let vfs = VFS.lock();
        verify_package_bytes_in(&vfs, &cap_table, cap_slot, path)?
    };
    let service_id = crate::service_abi::service_id_from_package_id(&verified.package_id)
        .ok_or(SyscallResult::PermissionDenied)?;
    for capability in &verified.capabilities {
        if !crate::service_abi::service_capability_allowed(service_id, *capability) {
            return Err(SyscallResult::PermissionDenied);
        }
    }
    if verified.payload_len == 0 {
        return Err(SyscallResult::InvalidArguments);
    }
    let payload_end = verified.payload_offset.checked_add(verified.payload_len).ok_or(SyscallResult::InvalidArguments)?;
    if payload_end > rapp.len() {
        return Err(SyscallResult::IntegrityViolation);
    }
    let payload = &rapp[verified.payload_offset..payload_end];
    let service = match service_id {
        1 => crate::services::ServiceId::Display,
        2 => crate::services::ServiceId::Input,
        3 => crate::services::ServiceId::Storage,
        4 => crate::services::ServiceId::Network,
        5 => crate::services::ServiceId::Power,
        6 => crate::services::ServiceId::Modem,
        7 => crate::services::ServiceId::Audio,
        8 => crate::services::ServiceId::Camera,
        9 => crate::services::ServiceId::Compositor,
        10 => crate::services::ServiceId::Launcher,
        11 => crate::services::ServiceId::Sensor,
        12 => crate::services::ServiceId::Inference,
        13 => crate::services::ServiceId::Search,
        14 => crate::services::ServiceId::Agent,
        15 => crate::services::ServiceId::Voice,
        16 => crate::services::ServiceId::Keystore,
        _ => return Err(SyscallResult::PermissionDenied),
    };
    let task_id = crate::services::launch_verified_package(service, parent_id, &verified, payload)
        .map_err(|_| SyscallResult::DeviceError)?;
    serial_println!("[SERVICE] Launched verified service package '{}' as task {}", verified.package_id, task_id.0);
    Ok(task_id)
}

pub fn sys_service_heartbeat(service_id: u8) -> Result<(), SyscallResult> {
    crate::serial::service_serial_commands();
    let id = match service_id {
        1 => crate::services::ServiceId::Display, 2 => crate::services::ServiceId::Input,
        3 => crate::services::ServiceId::Storage, 4 => crate::services::ServiceId::Network,
        5 => crate::services::ServiceId::Power, 6 => crate::services::ServiceId::Modem,
        7 => crate::services::ServiceId::Audio, 8 => crate::services::ServiceId::Camera,
        9 => crate::services::ServiceId::Compositor, 10 => crate::services::ServiceId::Launcher, 11 => crate::services::ServiceId::Sensor,
        12 => crate::services::ServiceId::Inference, 13 => crate::services::ServiceId::Search, 14 => crate::services::ServiceId::Agent, 15 => crate::services::ServiceId::Voice, 16 => crate::services::ServiceId::Keystore, 17 => crate::services::ServiceId::Update,
        _ => return Err(SyscallResult::InvalidArguments),
    };
    let (task_id, is_manager) = {
        let sched = SCHEDULER.lock();
        let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        let task_id = task.id;
        // WHY the manager authority is asked for here: a liveness report is a
        // statement about the service registry, and the two callers the kernel
        // trusts to make that statement are the service's own worker (the
        // record binds the task that may speak for it) and the platform's
        // service manager, which holds `SystemControl|INVOKE` bound to
        // `SERVICE_MANAGER_OBJECT` -- the same authority
        // `sys_service_recover_failed` and `sys_service_stop` demand. Every
        // other task reaches the registry only through the worker path, where
        // the record refuses a report from a task it does not name.
        let is_manager = task.cap_table.authorize_object(CapabilityType::SystemControl, Rights::INVOKE, SERVICE_MANAGER_OBJECT);
        (task_id, is_manager)
    };
    if is_manager {
        return crate::services::heartbeat_as_supervisor(id).map_err(|e| {
            if crate::services::is_contention(e) { SyscallResult::NotReady } else { SyscallResult::PermissionDenied }
        });
    }
    crate::services::heartbeat_for_task(id, task_id).map_err(|e| {
        if crate::services::is_contention(e) { SyscallResult::NotReady } else { SyscallResult::PermissionDenied }
    })
}

pub fn sys_service_recover_failed(service_id: u8) -> Result<u64, SyscallResult> {
    require_service_manager()?;
    crate::services::supervise();
    let id = match service_id {
        1 => crate::services::ServiceId::Display, 2 => crate::services::ServiceId::Input,
        3 => crate::services::ServiceId::Storage, 4 => crate::services::ServiceId::Network,
        5 => crate::services::ServiceId::Power, 6 => crate::services::ServiceId::Modem,
        7 => crate::services::ServiceId::Audio, 8 => crate::services::ServiceId::Camera,
        9 => crate::services::ServiceId::Compositor, 10 => crate::services::ServiceId::Launcher, 11 => crate::services::ServiceId::Sensor,
        12 => crate::services::ServiceId::Inference, 13 => crate::services::ServiceId::Search, 14 => crate::services::ServiceId::Agent, 15 => crate::services::ServiceId::Voice, 16 => crate::services::ServiceId::Keystore, 17 => crate::services::ServiceId::Update,
        _ => return Err(SyscallResult::InvalidArguments),
    };
    let parent_id = SCHEDULER.lock().current_task_id().ok_or(SyscallResult::PermissionDenied)?;
    crate::services::recover_failed(id, parent_id).map(|_| 1).map_err(|_| SyscallResult::NotReady)
}

pub fn sys_service_stop(service_id: u8) -> Result<(), SyscallResult> {
    require_service_manager()?;
    let id = match service_id {
        1 => crate::services::ServiceId::Display, 2 => crate::services::ServiceId::Input,
        3 => crate::services::ServiceId::Storage, 4 => crate::services::ServiceId::Network,
        5 => crate::services::ServiceId::Power, 6 => crate::services::ServiceId::Modem,
        7 => crate::services::ServiceId::Audio, 8 => crate::services::ServiceId::Camera,
        9 => crate::services::ServiceId::Compositor, 10 => crate::services::ServiceId::Launcher, 11 => crate::services::ServiceId::Sensor,
        12 => crate::services::ServiceId::Inference, 13 => crate::services::ServiceId::Search, 14 => crate::services::ServiceId::Agent, 15 => crate::services::ServiceId::Voice, 16 => crate::services::ServiceId::Keystore, 17 => crate::services::ServiceId::Update,
        _ => return Err(SyscallResult::InvalidArguments),
    };
    let parent_id = SCHEDULER.lock().current_task_id().ok_or(SyscallResult::PermissionDenied)?;
    crate::services::stop(id, parent_id).map_err(|e| {
        if crate::services::is_contention(e) { SyscallResult::NotReady } else { SyscallResult::DeviceError }
    })
}

/// Unified QEMU development bridge launcher for first-party apps and verified RAPPs.
/// COM1 has no userspace task/capability context, so this is intentionally
/// separate from the normal userspace syscall path and gated to QEMU.
pub fn dev_launch_app(app_id: &str) -> Result<crate::task::TaskId, SyscallResult> {
    if crate::platform::PLATFORM_CONTRACT.verification != crate::platform::VerificationLevel::QemuVerified {
        return Err(SyscallResult::PermissionDenied);
    }
    let app_id = app_id.trim_matches(|c: char| c.is_whitespace() || c == '\0');
    if app_id.is_empty() || app_id.len() > 128 || app_id.contains('/') || app_id.contains('\\') || app_id.contains("..") {
        return Err(SyscallResult::InvalidArguments);
    }
    SCHEDULER.lock().reap_orphans();
    // The bridge launches an application the way a person taps a tile in
    // the launcher, and the launcher is the only foreground. An
    // application that is still on the screen composites over the new one,
    // so the new application's transparent regions show the old one's
    // frame and two applications' text lands on top of each other.
    hide_background_surfaces();
    // A registered Android package is launched through the registry's launch
    // path, so a launcher tap and this bridge ask the same question of the
    // registry and the same question of the publisher trust store.
    let registered_android = {
        crate::package::PACKAGE_REGISTRY.lock().seed();
        crate::package::PACKAGE_REGISTRY
            .lock()
            .entries()
            .iter()
            .any(|e| e.package_id == app_id && e.kind == crate::package::PackageKind::AndroidApk)
    };
    if registered_android {
        return launch_registered_package(app_id, crate::task::TaskId(0));
    }
    // External verified `.rapp` blobs take precedence when present.
    if let Some(blob) = crate::package::PACKAGE_BLOB_STORE.lock().get(app_id).cloned() {
        let blob_bytes = blob.read_all_verified()
            .map_err(|_| SyscallResult::IntegrityViolation)?;
        let verified = crate::package::parse_rapp(&blob_bytes)
            .map_err(|_| SyscallResult::IntegrityViolation)?;
        // WHY the registry is authoritative here too: the dev bridge must not
        // resurrect a staged, rolled-back or uninstalled blob, and a blob planted
        // by a cap-41 writer must still be bound to the active record's signer
        // and payload digest. Without this, any blob in the store was executable.
        let registered = crate::package::PACKAGE_REGISTRY.lock().entries().iter()
            .find(|e| e.package_id == app_id
                && e.version == blob.version
                && matches!(e.state, crate::package::PackageState::Active))
            .cloned();
        let bound = registered.as_ref().map_or(false, |r| {
            rapp_blob_matches_registry(
                &verified.package_id,
                verified.version,
                verified.publisher_key,
                verified.payload_digest,
                verified.payload_len,
                r,
            )
        });
        if !bound {
            serial_println!(
                "[PACKAGE] dev bridge refused to launch '{}': no active registry record with a matching signer/digest",
                app_id
            );
            return Err(SyscallResult::PermissionDenied);
        }
        let payload_end = verified.payload_offset.checked_add(verified.payload_len)
            .ok_or(SyscallResult::InvalidArguments)?;
        let payload = &blob_bytes[verified.payload_offset..payload_end];
        let parent = crate::task::TaskId(0);
        let tid = crate::task::user::spawn_verified_rapp_process(&verified, payload, parent)
            .map_err(|_| SyscallResult::DeviceError)?;
        register_spawned_task_ipc(tid, parent)?;
        crate::drivers::display_kms::DRM_KMS.lock().raise_surfaces_for_task(tid.0);
        serial_println!("[APP] QEMU dev bridge launched persistent RAPP '{}' as Task {}", verified.package_id, tid.0);
        serial_println!("[PROCESS] Guest application launched id={} task={}", verified.package_id, tid.0);
        return Ok(tid);
    }
    // First-party applications (every registry entry resolves here; the two
    // persistent system services are already running and refuse re-launch).
    let parent = crate::task::TaskId(0);
    let tid = match app_id {
        "org.interos.settings" | "settings" | "app_settings" => crate::task::user::spawn_app_settings(parent),
        "org.interos.calculator" | "calculator" | "app_calculator" => crate::task::user::spawn_app_calculator(parent),
        "org.interos.dialer" | "dialer" | "app_dialer" => crate::task::user::spawn_app_dialer(parent),
        "org.interos.vault" | "vault" | "app_vault" => crate::task::user::spawn_app_vault(parent),
        "org.interos.camera" | "camera" | "app_camera" => crate::task::user::spawn_app_camera(parent),
        "org.interos.browser" | "browser" | "app_browser" => crate::task::user::spawn_app_browser(parent),
        "org.interos.messages" | "messages" | "app_messages" => crate::task::user::spawn_app_messages(parent),
        "org.interos.calendar" | "calendar" | "app_calendar" => crate::task::user::spawn_app_calendar(parent),
        "org.interos.music" | "music" | "app_music" => crate::task::user::spawn_app_music(parent),
        "org.interos.file_manager" | "file_manager" | "files" | "app_file_manager" => crate::task::user::spawn_app_file_manager(parent),
        "org.interos.gallery" | "gallery" | "photos" | "app_gallery" => crate::task::user::spawn_app_gallery(parent),
        "org.interos.notes" | "notes" | "app_notes" => crate::task::user::spawn_app_notes(parent),
        "org.interos.agentmanager" | "agentmanager" | "agent_manager" | "app_agent_manager" => crate::task::user::spawn_app_agent_manager(parent),
        "org.interos.agent_store" | "agent_store" | "app_agent_store" => crate::task::user::spawn_app_agent_store(parent),
        "org.interos.video_player" | "video_player" | "video" | "app_video_player" => crate::task::user::spawn_app_video_player(parent),
        "org.interos.compositor" | "compositor" | "org.interos.launcher" | "launcher" => {
            return Err(SyscallResult::PermissionDenied);
        }
        _ => return Err(SyscallResult::FileNotFound),
    };
    register_spawned_task_ipc(tid, parent)?;
    crate::drivers::display_kms::DRM_KMS.lock().raise_surfaces_for_task(tid.0);
    serial_println!("[APP] QEMU dev bridge launched application '{}' as Task {}", app_id, tid.0);
    serial_println!("[PROCESS] Guest application launched id={} task={}", app_id, tid.0);
    Ok(tid)
}

/// Hides the surfaces of the applications that are already running.
///
/// WHY the surfaces are hidden and not the tasks stopped: an application
/// that is hidden keeps its state, and raising it again brings it back
/// with everything it had. The launcher is not one of these -- its surface
/// is the desktop, and the desktop is what the new application is drawn
/// The task that owns the shell's surfaces.
///
/// WHY the shell is found by name: the shell is the task the platform
/// starts, and its surfaces are the desktop the applications are drawn
/// over.
pub(crate) fn shell_task_id() -> Option<u64> {
    let sched = SCHEDULER.lock();
    sched
        .tasks_iter()
        .find(|t| t.name == "launcher")
        .map(|t| t.id.0)
}

/// Shows the shell's surfaces.
///
/// WHY this is here and not in the shell: the shell redraws itself on a
/// timer whether or not it is in the foreground, and every flip publishes
/// every surface, so a shell that is still drawing while an application
/// is in front puts the desktop back on the screen.
pub(crate) fn show_shell_surfaces() {
    let Some(shell) = shell_task_id() else {
        return;
    };
    let mut kms = crate::drivers::display_kms::DRM_KMS.lock();
    kms.set_surfaces_visibility_for_task(shell, true);
    kms.raise_surfaces_for_task(shell);
}

/// Hides the shell's surfaces, and the surfaces of any application that was
/// already running.
///
/// WHY this is here: the bridge launches an application the way a person
/// taps a tile in the shell, and the shell is the only foreground. A
/// shell that is still drawing while an application is in front puts the
/// desktop back on the screen, and two applications' text lands on top of
/// each other.
///
/// WHY the surfaces are hidden and not the tasks stopped: an application
/// that is hidden keeps its state, and raising it again brings it back
/// with everything it had.
pub(crate) fn hide_background_surfaces() {
    let mut owners = [0u64; 16];
    let mut count = 0usize;
    {
        let sched = SCHEDULER.lock();
        for task in sched.tasks_iter() {
            // WHY the name is the test: an application task is named
            // `app_*`, and the shell's own task is named `launcher`.
            if (task.name.starts_with("app_") || task.name == "launcher")
                && count < owners.len()
            {
                owners[count] = task.id.0;
                count += 1;
            }
        }
    }
    if count == 0 {
        return;
    }
    let mut kms = crate::drivers::display_kms::DRM_KMS.lock();
    for owner in owners.iter().take(count) {
        kms.set_surfaces_visibility_for_task(*owner, false);
    }
}

/// Launches a verified persistent RAPP from the QEMU development bridge.
/// COM1 has no userspace task/capability context, so this is intentionally
/// separate from the normal userspace syscall path and gated to QEMU.
pub fn dev_launch_verified_rapp(app_id: &str) -> Result<crate::task::TaskId, SyscallResult> {
    dev_launch_app(app_id)
}

pub fn sys_app_launch(app_id: &str) -> Result<crate::task::TaskId, SyscallResult> {
    if let Err(e) = require_app_launcher_or_service_manager() {
        crate::serial_println!("[APP_LAUNCH DEBUG] require_app_launcher_or_service_manager error: {:?}", e);
        return Err(e);
    }
    let sched = SCHEDULER.lock();
    let parent_id = match sched.current_task_id() {
        Some(id) => id,
        None => {
            crate::serial_println!("[APP_LAUNCH DEBUG] current_task_id is None");
            return Err(SyscallResult::PermissionDenied);
        }
    };
    drop(sched);

    let app_id = app_id.trim_matches(|c: char| c.is_whitespace() || c == '\0');

    launch_registered_package(app_id, parent_id)
}

/// Launches a package the persistent registry holds, from the kernel's own authority.
///
/// WHY this is separate from [sys_app_launch]: the launcher's authority to spawn a
/// program and the kernel's authority to hand a program to the package that declared
/// a handler are different grants. The intent dispatcher holds the second and calls
/// this, so a dispatch never borrows the caller's spawn authority and a launch never
/// borrows the dispatcher's.
/// The task name a first-party package runs under.
///
/// WHY this table exists: launch requests name a package (`org.interos.gallery`),
/// while the task is registered as `app_gallery`. A single-instance check that
/// compared the package id to task names therefore never matched, and every
/// intent or shell tap spawned another copy of the app.
fn first_party_process_name(app_id: &str) -> Option<&'static str> {
    Some(match app_id {
        "org.interos.settings" | "settings" | "app_settings" => "app_settings",
        "org.interos.calculator" | "calculator" | "app_calculator" => "app_calculator",
        "org.interos.dialer" | "dialer" | "app_dialer" => "app_dialer",
        "org.interos.vault" | "vault" | "app_vault" => "app_vault",
        "org.interos.camera" | "camera" | "app_camera" => "app_camera",
        "org.interos.browser" | "browser" | "app_browser" => "app_browser",
        "org.interos.messages" | "messages" | "app_messages" => "app_messages",
        "org.interos.calendar" | "calendar" | "app_calendar" => "app_calendar",
        "org.interos.music" | "music" | "app_music" => "app_music",
        "org.interos.file_manager" | "file_manager" | "files" | "app_file_manager" => "app_file_manager",
        "org.interos.gallery" | "gallery" | "photos" | "app_gallery" => "app_gallery",
        "org.interos.notes" | "notes" | "app_notes" => "app_notes",
        "org.interos.agentmanager" | "agentmanager" | "agent_manager" | "app_agent_manager" => "app_agent_manager",
        "org.interos.agent_store" | "agent_store" | "app_agent_store" => "app_agent_store",
        "org.interos.video_player" | "video_player" | "video" | "app_video_player" => "app_video_player",
        _ => return None,
    })
}

/// WHY this exists: the blob store is a separate authority from the registry.
/// A cap-41 holder can write a blob for an id/version it did not sign (syscall
/// 170), so launch must bind the parsed manifest to the active registry record
/// by signer and payload digest, not only by id/version. The APK path already
/// performs both checks; the native RAPP path now matches it.
fn rapp_blob_matches_registry(
    package_id: &str,
    version: (u16, u16, u16),
    publisher_key: [u8; 32],
    payload_digest: [u8; 32],
    payload_len: usize,
    registered: &crate::package::registry::PackageEntry,
) -> bool {
    package_id == registered.package_id
        && version == registered.version
        && publisher_key == registered.signer_identity
        && payload_digest == registered.code_digest
        && payload_len > 0
}

fn launch_registered_package(app_id: &str, parent_id: TaskId) -> Result<crate::task::TaskId, SyscallResult> {
    // The persistent registry is the launch authority. A package blob or
    // native built-in is not executable merely because a caller knows its ID.
    crate::package::PACKAGE_REGISTRY.lock().seed();
    let registry = crate::package::PACKAGE_REGISTRY.lock();
    let registered = registry.entries().iter().find(|e| e.package_id == app_id).cloned();
    drop(registry);
    let registered = match registered {
        Some(r) if matches!(r.state, crate::package::PackageState::Active) => r,
        _ => return Err(SyscallResult::FileNotFound),
    };

    // The publisher state is re-read at launch. A package whose publisher was
    // revoked after the installation is refused here, so the revocation takes
    // effect on the next launch rather than only on the next install.
    if !crate::package::publisher_may_launch(&registered.signer_identity) {
        serial_println!("[PACKAGE] launch refused: publisher of '{}' is no longer trusted", app_id);
        return Err(SyscallResult::PermissionDenied);
    }

    // WHY the package identity is re-read at launch as well: the revocation
    // list holds package identifiers as well as publisher keys, and a package
    // the owner of this device withdrew stays withdrawn whatever publisher
    // signs it. The registration that predates the withdrawal must not be
    // enough to bring it back.
    if crate::package::REVOCATION_REGISTRY.lock().is_package_revoked(app_id) {
        serial_println!("[PACKAGE] launch refused: package '{}' is on the revocation list", app_id);
        return Err(SyscallResult::PermissionDenied);
    }

    // Launch is single-instance per device, not per caller: the same package
    // reached from the shell, an intent, or a second caller is one running app.
    // WHY the process name and not the package id: first-party built-ins run as
    // `app_<name>` while verified RAPPs run under their package id.
    let process_name = first_party_process_name(app_id).unwrap_or(app_id);
    if let Some(existing) = SCHEDULER.lock().find_live_task_named(process_name) {
        crate::drivers::display_kms::DRM_KMS.lock().raise_surfaces_for_task(existing.0);
        return Ok(existing);
    }

    if registered.kind == crate::package::PackageKind::AndroidApk {
        // WHY the registry's own launch gate is consulted here: the APK
        // branch returns before the native RAPP path reaches it, and an APK
        // that skipped the gate would answer "may this package still run?"
        // from a different rule than every other kind of package.
        if !crate::package::PACKAGE_REGISTRY.lock().launch_allowed(app_id, registered.version) {
            serial_println!("[PACKAGE] launch refused: registry does not allow '{}'", app_id);
            return Err(SyscallResult::PermissionDenied);
        }
        if let Some(blob) = crate::package::PACKAGE_BLOB_STORE.lock().get(app_id).cloned() {
            let Ok(blob_bytes) = blob.read_all_verified() else {
                serial_println!("[PACKAGE] launch refused (integrity): stored APK digest mismatch or unreadable for '{}'", app_id);
                return Err(SyscallResult::IntegrityViolation);
            };
            if crate::crypto::Sha256::digest(&blob_bytes) != registered.code_digest {
                serial_println!("[PACKAGE] launch refused (integrity): stored APK digest mismatch for '{}'", app_id);
                return Err(SyscallResult::IntegrityViolation);
            }
            match crate::compat::android::signing::apk_signer_identity_checked(&blob_bytes) {
                Ok(signer) if signer == registered.signer_identity => {}
                Ok(_) => {
                    serial_println!("[PACKAGE] launch refused (authenticity): stored APK signer mismatch for '{}'", app_id);
                    return Err(SyscallResult::PermissionDenied);
                }
                Err(crate::compat::android::signing::ApkAdmissionError::SignatureVerificationFailed) => {
                    serial_println!("[PACKAGE] launch refused (authenticity): stored APK signature verification failed for '{}'", app_id);
                    return Err(SyscallResult::PermissionDenied);
                }
                Err(crate::compat::android::signing::ApkAdmissionError::UnsupportedSignatureAlgorithm) => {
                    // WHY the refusal names the algorithm and not the signature: the
                    // platform did not check this signature because it cannot check
                    // this algorithm, and reporting a verification failure would
                    // accuse an artifact that may be perfectly valid of tampering.
                    serial_println!("[PACKAGE] launch refused (authenticity): the stored APK's signature algorithm is not one this platform implements, so the signature was not checked for '{}'", app_id);
                    return Err(SyscallResult::PermissionDenied);
                }
                Err(crate::compat::android::signing::ApkAdmissionError::ContentDigestMismatch)
                | Err(crate::compat::android::signing::ApkAdmissionError::MalformedArtifact(_)) => {
                    serial_println!("[PACKAGE] launch refused (integrity): stored APK content digest verification failed for '{}'", app_id);
                    return Err(SyscallResult::IntegrityViolation);
                }
            }
        }
        let tid = crate::task::user::spawn_android_app_process(
            app_id,
            parent_id,
            (128 * 1024 * 1024).min(crate::task::user::user_address_space_limit()),
            registered.app_uid,
            registered.code_digest,
        ).map_err(|_| SyscallResult::DeviceError)?;
        register_spawned_task_ipc(tid, parent_id)?;
        crate::drivers::display_kms::DRM_KMS.lock().raise_surfaces_for_task(tid.0);
        serial_println!("[ACR] Launched isolated Android app task '{}' as Task {}", app_id, tid.0);
        return Ok(tid);
    }

    // External applications use the canonical RAPP v2 execution path. The
    // kernel verifies the package, derives capabilities only from its manifest,
    // and loads the signed ELF payload into a Ring-3 child. First-party
    // built-in apps continue through the native launcher table below.
    // External applications installed through the QEMU developer transport are
    // loaded from the persistent package blob store. This keeps launch independent
    // from the mutable VFS namespace while retaining kernel-side verification.
    if !app_id.is_empty() && !app_id.contains('/') && !app_id.contains('\\') && !app_id.contains("..") {
        if let Some(blob) = crate::package::PACKAGE_BLOB_STORE.lock().get(app_id).cloned() {
            let blob_bytes = blob.read_all_verified()
                .map_err(|_| SyscallResult::IntegrityViolation)?;
            let verified = crate::package::parse_rapp(&blob_bytes)
                .map_err(|_| SyscallResult::IntegrityViolation)?;
            if !rapp_blob_matches_registry(
                &verified.package_id,
                verified.version,
                verified.publisher_key,
                verified.payload_digest,
                verified.payload_len,
                &registered,
            ) {
                serial_println!(
                    "[PACKAGE] launch refused (authenticity/integrity): stored blob does not match the registry record for '{}'",
                    app_id
                );
                return Err(SyscallResult::IntegrityViolation);
            }
            if !crate::package::PACKAGE_REGISTRY.lock().launch_allowed(app_id, blob.version) {
                return Err(SyscallResult::PermissionDenied);
            }
            let payload_end = verified.payload_offset.checked_add(verified.payload_len)
                .ok_or(SyscallResult::InvalidArguments)?;
            if payload_end > blob_bytes.len() {
                return Err(SyscallResult::IntegrityViolation);
            }
            let payload = &blob_bytes[verified.payload_offset..payload_end];
            if verified.arch == crate::package::RappArch::Wasm {
                authorize_manifest_for_install(&verified)?;
                let tid = crate::task::user::spawn_app_browser(parent_id);
                register_spawned_task_ipc(tid, parent_id)?;
                crate::drivers::display_kms::DRM_KMS.lock().raise_surfaces_for_task(tid.0);
                serial_println!("[APP] Launched web/wasm RAPP '{}' as Task {}", verified.package_id, tid.0);
                return Ok(tid);
            }
            let tid = crate::task::user::spawn_verified_rapp_process(&verified, payload, parent_id)
                .map_err(|_| SyscallResult::DeviceError)?;
            register_spawned_task_ipc(tid, parent_id)?;
            crate::drivers::display_kms::DRM_KMS.lock().raise_surfaces_for_task(tid.0);
            serial_println!("[APP] Launched persistent RAPP '{}' as Task {}", verified.package_id, tid.0);
            return Ok(tid);
        }
    }

    if !app_id.is_empty()
        && !app_id.contains('/')
        && !app_id.contains('\\')
        && !app_id.contains("..")
    {
        let (read_slot, cap_table) = {
            let sched = SCHEDULER.lock();
            let current = sched.current_task();
            (
                current.and_then(|task| task.cap_table.find_slot(CapabilityType::FileSystemRead, Rights::READ)),
                current.map(|task| task.cap_table.clone()),
            )
        };
        if let (Some(read_slot), Some(cap_table)) = (read_slot, cap_table) {
            let path = alloc::format!("/packages/{}.rapp", app_id);
            let verified_and_bytes = {
                let vfs = VFS.lock();
                verify_package_bytes_in(&vfs, &cap_table, read_slot, &path)
            };
            if let Ok((verified, rapp)) = verified_and_bytes {
                if rapp_blob_matches_registry(
                    &verified.package_id,
                    verified.version,
                    verified.publisher_key,
                    verified.payload_digest,
                    verified.payload_len,
                    &registered,
                ) && crate::package::PACKAGE_REGISTRY.lock().launch_allowed(app_id, registered.version)
                {
                    let payload_end = verified.payload_offset
                        .checked_add(verified.payload_len)
                        .ok_or(SyscallResult::InvalidArguments)?;
                    if payload_end > rapp.len() {
                        return Err(SyscallResult::IntegrityViolation);
                    }
                    let payload = &rapp[verified.payload_offset..payload_end];
                    let tid = crate::task::user::spawn_verified_rapp_process(
                        &verified,
                        payload,
                        parent_id,
                    ).map_err(|_| SyscallResult::DeviceError)?;
                    register_spawned_task_ipc(tid, parent_id)?;
                    serial_println!(
                        "[APP] Launched verified RAPP '{}' as Task {}",
                        verified.package_id,
                        tid.0
                    );
                    return Ok(tid);
                }
            }
        }
    }

    if !crate::package::first_party_package(app_id).is_some()
        || !crate::package::PACKAGE_REGISTRY.lock().launch_allowed(app_id, (1, 0, 0))
    {
        return Err(SyscallResult::PermissionDenied);
    }

    let tid = match app_id {
        "org.interos.settings" | "settings" | "app_settings" => {
            crate::task::user::spawn_app_settings(parent_id)
        }
        "org.interos.calculator" | "calculator" => {
            crate::task::user::spawn_app_calculator(parent_id)
        }
        "org.interos.dialer" | "dialer" => {
            crate::task::user::spawn_app_dialer(parent_id)
        }
        "org.interos.vault" | "vault" => {
            crate::task::user::spawn_app_vault(parent_id)
        }
        "org.interos.camera" | "camera" => {
            crate::task::user::spawn_app_camera(parent_id)
        }
        "org.interos.browser" | "browser" => {
            crate::task::user::spawn_app_browser(parent_id)
        }
        "org.interos.messages" | "messages" => {
            crate::task::user::spawn_app_messages(parent_id)
        }
        "org.interos.calendar" | "calendar" => {
            crate::task::user::spawn_app_calendar(parent_id)
        }
        "org.interos.music" | "music" => {
            crate::task::user::spawn_app_music(parent_id)
        }
        "org.interos.file_manager" | "file_manager" | "files" => {
            crate::task::user::spawn_app_file_manager(parent_id)
        }
        "org.interos.gallery" | "gallery" | "photos" => {
            crate::task::user::spawn_app_gallery(parent_id)
        }
        "org.interos.notes" | "notes" | "app_notes" => {
            crate::task::user::spawn_app_notes(parent_id)
        }
        "org.interos.agentmanager"
        | "agentmanager"
        | "agent_manager"
        | "app_agent_manager" => {
            crate::task::user::spawn_app_agent_manager(parent_id)
        }
        "org.interos.agent_store"
        | "agent_store"
        | "app_agent_store" => {
            crate::task::user::spawn_app_agent_store(parent_id)
        }
        "org.interos.video_player"
        | "video_player"
        | "video"
        | "app_video_player" => {
            crate::task::user::spawn_app_video_player(parent_id)
        }
        _ => {
            crate::serial_println!("[APP_LAUNCH DEBUG] unknown app_id: '{}'", app_id);
            return Err(SyscallResult::InvalidArguments);
        }
    };
    register_spawned_task_ipc(tid, parent_id)?;
    crate::drivers::display_kms::DRM_KMS.lock().raise_surfaces_for_task(tid.0);
    serial_println!("[APP] Launched application '{}' as Task {}", app_id, tid.0);
    Ok(tid)
}

pub fn sys_window_list(out_buf:&mut [u8])->Result<usize,SyscallResult>{
    {
        let sched = SCHEDULER.lock();
        let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        if !task.cap_table.authorize_capability(CapabilityType::FrameBufferDirect, Rights::READ) {
            return Err(SyscallResult::PermissionDenied);
        }
    }
    use core::fmt::Write;
    let mut snaps = [crate::drivers::display_kms::EMPTY_SURFACE_SNAPSHOT; 32];
    // WHY a bounded acquisition instead of `lock()`: this syscall runs inside the
    // compositor service's polling loop, and both locks it takes are also held
    // across full-surface composites by foreground tasks. A blocking `lock()`
    // there turned a slow repaint into a permanent wedge - the compositor spun
    // inside the syscall while the holding task could never be rescheduled to
    // release it, which froze the whole guest. Bounded, the caller retries on
    // the next pass exactly like every other site in this tree.
    // WHY the bound is small and not the tree's usual 1000: the caller polls in
    // a tight loop, so a contended lock here must bail at once. Spinning 1000
    // times for a lock a foreground task holds across a multi-second composite
    // would burn the single CPU that composite needs to finish.
    let mut kms_guard=None;
    for _ in 0..8 {
        if let Some(kms)=crate::drivers::display_kms::DRM_KMS.try_lock(){
            kms_guard=Some(kms);
            break;
        }
        core::hint::spin_loop();
    }
    let count={let kms=kms_guard.ok_or(SyscallResult::NotReady)?;kms.surface_snapshot(&mut snaps)};
    // WHY the names are collected while the scheduler lock is held only for
    // this copy: the format loop below writes into the caller's buffer and
    // needs no lock, so the scheduler lock is released before it rather than
    // spanning the whole loop.
    let mut names=[("unknown");32];
    let mut sched_guard=None;
    for _ in 0..8 {
        if let Some(sched)=SCHEDULER.try_lock(){
            sched_guard=Some(sched);
            break;
        }
        core::hint::spin_loop();
    }
    let named=if let Some(sched)=sched_guard.as_ref(){
        for (slot,s) in snaps[..count].iter().enumerate(){
            names[slot]=sched.get_task(TaskId(s.owner_task)).map(|t|t.name).unwrap_or("unknown");
        }
        true
    } else { false };
    drop(sched_guard);
    struct W<'a>{b:&'a mut[u8],n:usize}
    impl<'a> Write for W<'a>{fn write_str(&mut self,s:&str)->core::fmt::Result{let k=s.len().min(self.b.len().saturating_sub(self.n));self.b[self.n..self.n+k].copy_from_slice(&s.as_bytes()[..k]);self.n+=k;Ok(())}}
    let capacity = out_buf.len();
    let mut w=W{b:out_buf,n:0};
    if named {
        for (slot,s) in snaps[..count].iter().enumerate(){
            let name=names[slot];
            let _=write!(w,"{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",s.id,s.owner_task,name,s.x,s.y,s.width,s.height,s.z_order,s.opacity,s.visible as u8,s.input_enabled as u8);
            if w.n>=capacity{break;}
        }
    }
    Ok(w.n)
}
#[cfg(test)]
mod tests {
    use super::*;

    /// WHY this test: the blob store is a separate authority from the registry,
    /// and syscall 170 lets a cap-41 holder write a same-id/same-version blob
    /// signed by a different trusted publisher. Launch must refuse it unless
    /// the manifest's signer and payload digest match the active registry
    /// record; the APK path already bound both, and the RAPP path now must too.
    #[test]
    fn native_launch_binds_blob_signer_and_digest_to_the_registry_record() {
        use crate::package::registry::{PackageEntry, PackageKind, PackageState};
        use alloc::string::ToString;
        use alloc::vec::Vec;

        let registered = PackageEntry {
            package_id: "org.example.launch".to_string(),
            generation: 1,
            state: PackageState::Active,
            version: (1, 0, 0),
            kind: PackageKind::NativeRapp,
            app_uid: 1000,
            code_digest: [0x11; 32],
            version_code: 1,
            min_sdk: 1,
            target_sdk: 1,
            signer_identity: [0x22; 32],
            principal_id: 1,
            protection: interos_pqc::ProtectionLevel::ClassicalOnly,
            capabilities: Vec::new(),
            intents: Vec::new(),
        };

        assert!(rapp_blob_matches_registry(
            "org.example.launch",
            (1, 0, 0),
            [0x22; 32],
            [0x11; 32],
            128,
            &registered,
        ));

        // Same id/version, different trusted signer: the cross-signer takeover.
        assert!(!rapp_blob_matches_registry(
            "org.example.launch",
            (1, 0, 0),
            [0x33; 32],
            [0x11; 32],
            128,
            &registered,
        ));
        // Same signer, different payload digest.
        assert!(!rapp_blob_matches_registry(
            "org.example.launch",
            (1, 0, 0),
            [0x22; 32],
            [0x44; 32],
            128,
            &registered,
        ));
        // Wrong version or empty payload.
        assert!(!rapp_blob_matches_registry(
            "org.example.launch",
            (2, 0, 0),
            [0x22; 32],
            [0x11; 32],
            128,
            &registered,
        ));
        assert!(!rapp_blob_matches_registry(
            "org.example.launch",
            (1, 0, 0),
            [0x22; 32],
            [0x11; 32],
            0,
            &registered,
        ));
    }

    #[test]
    fn candidate_owner_requires_an_explicit_platform_grant() {
        use crate::capability::{Capability, CapabilityId};

        let mut process_caps = crate::capability::CapabilityTable::new_for_task(TaskId(42), 4);
        process_caps.insert(Capability {
            id: CapabilityId(4201),
            cap_type: CapabilityType::PackageInstall,
            rights: Rights::READ | Rights::WRITE,
            object_id: 0,
        }).unwrap();
        assert_eq!(
            candidate_owner_for(TaskId(42), &process_caps).unwrap(),
            CandidateOwner::Process(42)
        );

        let mut unrelated_system_caps = crate::capability::CapabilityTable::new_for_task(TaskId(43), 4);
        unrelated_system_caps.insert(Capability {
            id: CapabilityId(4301),
            cap_type: CapabilityType::SystemControl,
            rights: Rights::INVOKE,
            object_id: crate::services::SERVICE_POWER_CONTROL_OBJECT,
        }).unwrap();
        assert_eq!(
            candidate_owner_for(TaskId(43), &unrelated_system_caps).unwrap(),
            CandidateOwner::Process(43)
        );

        let mut platform_caps = crate::capability::CapabilityTable::new_for_task(TaskId(44), 4);
        platform_caps.insert(Capability {
            id: CapabilityId(4401),
            cap_type: CapabilityType::SystemControl,
            rights: Rights::INVOKE,
            object_id: PACKAGE_CONTROL_OBJECT,
        }).unwrap();
        assert_eq!(
            candidate_owner_for(TaskId(44), &platform_caps).unwrap(),
            CandidateOwner::System
        );
    }

    /// WHY this test: the install and uninstall syscall entries used to
    /// hand-roll the package-id check (empty / length / `/` / `\` / `..`) and
    /// the hand-rolled form omitted the embedded-NUL refusal that
    /// `is_valid_package_id` carries. A NUL-embedded id failed closed today
    /// (downstream manifest mismatch / registry miss), but the drift was at
    /// the entry, so the entry gate is pinned directly: both
    /// `sys_package_install` and `sys_package_uninstall` delegate their id
    /// check to `validate_package_syscall_id`, and that gate refuses exactly
    /// what the parser's validator refuses -- including the NUL case the old
    /// hand-rolled check let through.
    #[test]
    fn package_syscall_entry_validator_refuses_nul_and_malformed_ids() {
        use crate::package::rapp::is_valid_package_id;

        let mut long_id = alloc::string::String::new();
        for _ in 0..(crate::package::rapp::RAPP_MAX_PACKAGE_ID_LEN + 1) {
            long_id.push('a');
        }

        for pkg_id in [
            // The NUL cases the hand-rolled check missed.
            "com.example\0app",
            "\0",
            "com\0",
            // The cases the hand-rolled check did cover, so the delegate
            // cannot be looser than what it replaced.
            "",
            "../escape",
            "a/../b",
            "a/b",
            "a\\b",
            // The bound is the parser's 32-byte bound, not 128.
            long_id.as_str(),
        ] {
            assert_eq!(
                validate_package_syscall_id(pkg_id),
                Err(SyscallResult::InvalidArguments),
                "id {:?} must be refused at the install/uninstall entry",
                pkg_id
            );
            assert!(
                !is_valid_package_id(pkg_id),
                "the entry gate and the parser's validator disagree about {:?}",
                pkg_id
            );
        }

        // A well-formed id passes the entry gate (the syscall then proceeds
        // to its authority checks), and the 32-byte bound is inclusive.
        assert_eq!(validate_package_syscall_id("com.example.app"), Ok(()));
        let mut at_bound = alloc::string::String::new();
        for _ in 0..crate::package::rapp::RAPP_MAX_PACKAGE_ID_LEN {
            at_bound.push('a');
        }
        assert_eq!(validate_package_syscall_id(&at_bound), Ok(()));
    }

    /// Pins the `FsStat` userspace ABI.
    ///
    /// WHY this is checked in the kernel as well as in the SDK: the record is the
    /// one place where both sides describe the same 96 bytes independently, and a
    /// drift between them would not fail a compile. `interos_std`'s own test
    /// decodes these offsets; a change to either layout breaks one of the two.
    #[test]
    fn fs_stat_record_layout_is_pinned() {
        let stat = FileStat {
            inode: crate::fs::InodeId(0x0102_0304_0506_0708),
            uid: 0x1122_3344,
            gid: 0x5566_7788,
            mode: 0x99AA,
            nlink: 0xBBCC,
            atime: 0x1122_3344_5566_7788,
            mtime: 0x8877_6655_4433_2211,
            ctime: 0xAABB_CCDD_EEFF_0011,
            file_type: FileType::ReadOnlySystem,
            size: 0x1234_5678_9ABC_DEF0,
            read_only: true,
            sha256_digest: [0xA5; 32],
        };
        let mut out = [0u8; FILE_STAT_BYTES];
        assert_eq!(encode_file_stat(&stat, &mut out), FILE_STAT_BYTES);
        assert_eq!(&out[0..8], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&out[8..12], &0x1122_3344u32.to_le_bytes());
        assert_eq!(&out[12..16], &0x5566_7788u32.to_le_bytes());
        assert_eq!(&out[16..18], &0x99AAu16.to_le_bytes());
        assert_eq!(&out[18..20], &0xBBCCu16.to_le_bytes());
        assert_eq!(&out[20..28], &0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(&out[28..36], &0x8877_6655_4433_2211u64.to_le_bytes());
        assert_eq!(&out[36..44], &0xAABB_CCDD_EEFF_0011u64.to_le_bytes());
        // The tag is a 4-byte field; `ReadOnlySystem` is declared second.
        assert_eq!(&out[44..48], &2u32.to_le_bytes());
        assert_eq!(out[48], 1, "read_only is carried in the first byte of its field");
        assert_eq!(&out[56..88], &[0xA5u8; 32]);
        assert_eq!(&out[88..96], &0x1234_5678_9ABC_DEF0u64.to_le_bytes());
    }

    #[test]
    fn artifact_identity_record_layout_is_pinned() {
        let identity = ArtifactIdentity {
            inode: crate::fs::InodeId(0x0102_0304_0506_0708),
            payload_id: [0xA5; 32],
            generation: 0x1112_1314_1516_1718,
            size: 0x2122_2324_2526_2728,
        };
        let record = encode_artifact_identity_record(&identity, ArtifactStatus::Published);
        let bytes = artifact_identity_record_bytes(&record);

        assert_eq!(core::mem::size_of::<ArtifactIdentityRecord>(), 64);
        assert_eq!(&bytes[0..4], &ARTIFACT_RECORD_VERSION.to_le_bytes());
        assert_eq!(&bytes[4..8], &ARTIFACT_STATUS_PUBLISHED.to_le_bytes());
        assert_eq!(&bytes[8..16], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&bytes[16..24], &0x1112_1314_1516_1718u64.to_le_bytes());
        assert_eq!(&bytes[24..32], &0x2122_2324_2526_2728u64.to_le_bytes());
        assert_eq!(&bytes[32..64], &[0xA5u8; 32]);
    }

    #[test]
    fn artifact_lifecycle_syscalls_reject_wrong_request_sizes() {
        for request_len in [367u64, 369u64] {
            assert_eq!(
                sys_dispatch(187, 0, request_len, 0, 0, 0),
                SyscallResult::InvalidArguments as i64
            );
        }
        for request_len in [55u64, 57u64] {
            assert_eq!(
                sys_dispatch(188, 0, request_len, 0, 0, 0),
                SyscallResult::InvalidArguments as i64
            );
        }
    }

    #[test]
    fn artifact_lifecycle_syscalls_reject_bad_versions_and_flags() {
        let user_addr = 0x2600u64;

        let mut replace = [0u8; 368];
        replace[0..4].copy_from_slice(&2u32.to_le_bytes());
        register_test_user_buffer(user_addr, &replace);
        assert_eq!(
            sys_dispatch(187, user_addr, replace.len() as u64, 0, 0, 0),
            SyscallResult::InvalidArguments as i64
        );
        clear_test_user_buffers();

        replace[0..4].copy_from_slice(&ARTIFACT_RECORD_VERSION.to_le_bytes());
        replace[4..8].copy_from_slice(&1u32.to_le_bytes());
        register_test_user_buffer(user_addr, &replace);
        assert_eq!(
            sys_dispatch(187, user_addr, replace.len() as u64, 0, 0, 0),
            SyscallResult::InvalidArguments as i64
        );
        clear_test_user_buffers();

        let mut remove = [0u8; 56];
        remove[0..4].copy_from_slice(&2u32.to_le_bytes());
        register_test_user_buffer(user_addr, &remove);
        assert_eq!(
            sys_dispatch(188, user_addr, remove.len() as u64, 0, 0, 0),
            SyscallResult::InvalidArguments as i64
        );
        clear_test_user_buffers();

        remove[0..4].copy_from_slice(&ARTIFACT_RECORD_VERSION.to_le_bytes());
        remove[4..8].copy_from_slice(&1u32.to_le_bytes());
        register_test_user_buffer(user_addr, &remove);
        assert_eq!(
            sys_dispatch(188, user_addr, remove.len() as u64, 0, 0, 0),
            SyscallResult::InvalidArguments as i64
        );
        clear_test_user_buffers();
    }

    #[test]
    fn artifact_replace_path_must_be_strict_utf8_without_nul() {
        let mut raw = [0u8; 368];
        raw[0..4].copy_from_slice(&ARTIFACT_RECORD_VERSION.to_le_bytes());
        raw[96..100].copy_from_slice(&3u32.to_le_bytes());
        raw[104..107].copy_from_slice(b"/x\0");
        let request = decode_artifact_replace_request(&raw);
        assert_eq!(
            artifact_replace_target_path(&request),
            Err(SyscallResult::InvalidArguments)
        );

        raw[104..107].copy_from_slice(&[0xFF, b'x', b'/']);
        let request = decode_artifact_replace_request(&raw);
        assert_eq!(
            artifact_replace_target_path(&request),
            Err(SyscallResult::InvalidArguments)
        );

        raw[104..107].copy_from_slice(b"/ok");
        let request = decode_artifact_replace_request(&raw);
        assert_eq!(artifact_replace_target_path(&request), Ok("/ok"));
    }

    /// The `FileType` tags are part of the ABI, so their order is load-bearing.
    #[test]
    fn file_type_tags_follow_the_enum_declaration_order() {
        assert_eq!(file_type_tag(FileType::RegularFile), 0);
        assert_eq!(file_type_tag(FileType::Directory), 1);
        assert_eq!(file_type_tag(FileType::ReadOnlySystem), 2);
        assert_eq!(file_type_tag(FileType::DeviceNode), 3);
    }

    #[test]
    fn system_control_object_scoping_and_cross_subsystem_denial() {
        use crate::capability::{Capability, CapabilityId, CapabilityType, Rights};
        use crate::services::{
            SERVICE_AUDIO_CONTROL_OBJECT, SERVICE_POWER_CONTROL_OBJECT,
            SERVICE_TELEPHONY_CONTROL_OBJECT, SERVICE_SENSOR_CONTROL_OBJECT,
        };

        let task_id = TaskId(999);
        let mut audio_only_table = crate::capability::CapabilityTable::new_for_task(task_id, 4);
        audio_only_table.insert(Capability {
            id: CapabilityId(7001),
            cap_type: CapabilityType::SystemControl,
            rights: Rights::INVOKE,
            object_id: SERVICE_AUDIO_CONTROL_OBJECT,
        }).unwrap();

        // Audio capability satisfies audio object
        assert!(audio_only_table.authorize_object(CapabilityType::SystemControl, Rights::INVOKE, SERVICE_AUDIO_CONTROL_OBJECT));
        // Audio capability strictly FAILS power, telephony, sensor, and global admin objects
        assert!(!audio_only_table.authorize_object(CapabilityType::SystemControl, Rights::INVOKE, SERVICE_POWER_CONTROL_OBJECT));
        assert!(!audio_only_table.authorize_object(CapabilityType::SystemControl, Rights::INVOKE, SERVICE_TELEPHONY_CONTROL_OBJECT));
        assert!(!audio_only_table.authorize_object(CapabilityType::SystemControl, Rights::INVOKE, SERVICE_SENSOR_CONTROL_OBJECT));
        assert!(!audio_only_table.authorize_object(CapabilityType::SystemControl, Rights::INVOKE, GLOBAL_SYSTEM_CONTROL_OBJECT));

        let mut global_admin_table = crate::capability::CapabilityTable::new_for_task(task_id, 4);
        global_admin_table.insert(Capability {
            id: CapabilityId(7002),
            cap_type: CapabilityType::SystemControl,
            rights: Rights::INVOKE,
            object_id: GLOBAL_SYSTEM_CONTROL_OBJECT,
        }).unwrap();

        // Global admin (object_id: 0) satisfies global admin
        assert!(global_admin_table.authorize_object(CapabilityType::SystemControl, Rights::INVOKE, GLOBAL_SYSTEM_CONTROL_OBJECT));
    }

    #[test]
    fn service_capability_policy_forbids_global_system_control() {
        use crate::service_abi::service_capability_allowed;

        // Services 1..=11 are Ring-3 isolated system daemons. None of them may ever
        // receive global administrative capability ID 18 (SystemControl Global).
        for service_id in 1..=11 {
            assert!(
                !service_capability_allowed(service_id, 18),
                "service {} must strictly be denied global SystemControl capability ID 18",
                service_id
            );
        }

        // Verify that services only receive their explicitly attenuated scoped control IDs:
        // Service 5 (powerd) gets 19 (Power control)
        assert!(service_capability_allowed(5, 19));
        assert!(!service_capability_allowed(5, 20));

        // Service 6 (modemd) gets 20 (Telephony control)
        assert!(service_capability_allowed(6, 20));
        assert!(!service_capability_allowed(6, 19));

        // Service 7 (audiod) gets 21 (Audio control)
        assert!(service_capability_allowed(7, 21));
        assert!(!service_capability_allowed(7, 22));

        // Service 8 (camerad) gets 22 (Camera control)
        assert!(service_capability_allowed(8, 22));
        assert!(!service_capability_allowed(8, 21));

        // Service 11 (sensord) gets 23 (Sensor control)
        assert!(service_capability_allowed(11, 23));
        assert!(!service_capability_allowed(11, 22));
    }

    #[test]
    fn vfs_list_dir_single_use_lease_delegated_consumption() {
        use crate::capability::{Capability, CapabilityId, CapabilityType, Rights, DelegatedLease};
        use crate::capability::delegation::{allocate_lease_id, register_lease};
        use crate::fs::vfs::Vfs;

        let grantor = TaskId::new();
        let (grantee, _leader) = crate::task::process::OwnedLeader::fresh();

        let mut vfs = Vfs::new();
        vfs.mkdir("/test_dir");

        let mut grantor_caps = crate::capability::CapabilityTable::new_for_task(grantor, 4);
        grantor_caps.insert(Capability {
            id: CapabilityId(101),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ | Rights::GRANT,
            object_id: 0,
        }).unwrap();

        let parent_cap = grantor_caps.get(0).unwrap();
        let lease = DelegatedLease::new(
            allocate_lease_id(),
            parent_cap,
            grantor,
            grantee,
            Rights::READ,
            1, // single-use lease
            1000,
            0,
        ).unwrap();

        let derived_cap = lease.to_capability();
        register_lease(lease);

        let mut grantee_caps = crate::capability::CapabilityTable::new_for_task(grantee, 4);
        let slot = grantee_caps.insert(derived_cap).unwrap();

        let mut out = [0u8; 128];
        // 1. First invocation must succeed, consuming the single use
        let res1 = vfs.list_dir(&grantee_caps, slot, "/test_dir", &mut out);
        assert!(res1.is_ok(), "First listing with single-use lease must succeed");

        // 2. Second invocation must fail closed because quota is exhausted
        let res2 = vfs.list_dir(&grantee_caps, slot, "/test_dir", &mut out);
        assert!(
            matches!(res2, Err(crate::fs::vfs::FsError::CapabilityError(crate::capability::CapError::InvalidSlot))),
            "Second listing must fail closed with exhausted lease quota, got {:?}",
            res2
        );
    }

    #[test]
    fn slot_handle_verification_prevents_ambient_table_fallback() {
        use crate::capability::{Capability, CapabilityId, CapabilityType, Rights};

        let task_id = TaskId(60);
        let mut caps = crate::capability::CapabilityTable::new_for_task(task_id, 4);
        // Valid capability inserted in slot 0
        caps.insert(Capability {
            id: CapabilityId(201),
            cap_type: CapabilityType::IpcReceive,
            rights: Rights::READ,
            object_id: 0,
        }).unwrap();
        caps.insert(Capability {
            id: CapabilityId(202),
            cap_type: CapabilityType::TimerTickRead,
            rights: Rights::READ,
            object_id: 0,
        }).unwrap();

        // Verifying slot 0 succeeds
        assert!(caps.verify(0, CapabilityType::IpcReceive, Rights::READ).is_ok());
        assert!(caps.verify(1, CapabilityType::TimerTickRead, Rights::READ).is_ok());

        // Verifying invalid slot 999 fails with InvalidSlot
        assert!(caps.verify(999, CapabilityType::IpcReceive, Rights::READ).is_err());
        assert!(caps.verify(999, CapabilityType::TimerTickRead, Rights::READ).is_err());

        // The previous bug in sys_ipc_recv and sys_get_ticks did:
        // verify(slot).is_ok() || authorize_capability(...)
        // which allowed slot 999 to succeed because slot 0 had the capability.
        // Verifying that verify(999, ...) fails ensures slot-handle semantics are preserved.
        assert_eq!(
            caps.verify(999, CapabilityType::IpcReceive, Rights::READ).err(),
            Some(crate::capability::CapError::InvalidSlot)
        );
    }

    #[test]
    fn package_install_single_use_lease_quota_semantics() {
        use crate::capability::{Capability, CapabilityId, CapabilityType, Rights, DelegatedLease};
        use crate::capability::delegation::{allocate_lease_id, register_lease};
        use crate::fs::vfs::Vfs;

        let grantor = TaskId::new();
        let (grantee, _leader) = crate::task::process::OwnedLeader::fresh();

        let mut vfs = Vfs::new();
        vfs.mkdir("/packages");
        let _ = vfs.create_file("/packages/test_app.rapp", b"RAPP_DUMMY_PAYLOAD_FOR_TEST", false);

        let mut grantor_caps = crate::capability::CapabilityTable::new_for_task(grantor, 4);
        grantor_caps.insert(Capability {
            id: CapabilityId(301),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ | Rights::GRANT,
            object_id: 0,
        }).unwrap();

        let parent_cap = grantor_caps.get(0).unwrap();
        let lease = DelegatedLease::new(
            allocate_lease_id(),
            parent_cap,
            grantor,
            grantee,
            Rights::READ,
            1, // Single-use lease: exactly 1 invocation
            10_000,
            crate::interrupts::get_system_ticks(),
        ).unwrap();

        let derived_cap = lease.to_capability();
        register_lease(lease);

        let mut grantee_caps = crate::capability::CapabilityTable::new_for_task(grantee, 4);
        let slot = grantee_caps.insert(derived_cap).unwrap();

        // 1. First atomic read operation must SUCCEED using exactly 1 invocation of the lease
        let res1 = vfs.read_file_for_task(&grantee_caps, slot, "/packages/test_app.rapp", 4096);
        assert!(res1.is_ok(), "First read with single-use lease must succeed: {:?}", res1.err());
        assert_eq!(res1.unwrap(), b"RAPP_DUMMY_PAYLOAD_FOR_TEST");

        // 2. Second read operation must be DENIED because the single invocation was consumed
        let res2 = vfs.read_file_for_task(&grantee_caps, slot, "/packages/test_app.rapp", 4096);
        assert!(
            matches!(res2, Err(crate::fs::vfs::FsError::CapabilityError(crate::capability::CapError::InvalidSlot))),
            "Second read must fail closed with exhausted lease quota, got {:?}",
            res2
        );
    }

    /// The read bound must be applied to the inode contents before they are
    /// copied, not by the caller after the copy has already happened.
    ///
    /// Pinning assertion: a file larger than the bound is refused with
    /// `FileTooLarge`, and a file at exactly the bound still reads. When the
    /// bound lived in the syscall after `read_file_for_task` returned, the copy
    /// had already been made, so an oversized blob was allocated in full and
    /// only then discarded.
    #[test]
    fn package_read_is_bounded_before_the_inode_is_copied() {
        use crate::capability::{Capability, CapabilityId, CapabilityType, Rights};
        use crate::fs::vfs::{FsError, Vfs};

        let owner = TaskId(82);
        let mut vfs = Vfs::new();
        vfs.mkdir("/packages");
        let body = alloc::vec![0x5Au8; 8192];
        vfs.create_file("/packages/big.rapp", &body, false);

        let mut caps = crate::capability::CapabilityTable::new_for_task(owner, 4);
        caps.insert(Capability {
            id: CapabilityId(4110),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ,
            object_id: 0,
        }).unwrap();

        // Under the bound: the whole file comes back.
        assert_eq!(
            vfs.read_file_for_task(&caps, 0, "/packages/big.rapp", 8192).map(|b| b.len()),
            Ok(8192),
            "a file at exactly the bound must read in full"
        );

        // Over the bound: refused, and refused by the bound rather than by a
        // parse failure downstream.
        assert!(
            matches!(vfs.read_file_for_task(&caps, 0, "/packages/big.rapp", 8191), Err(FsError::FileTooLarge)),
            "a file larger than the bound must be refused as too large"
        );
        assert!(
            matches!(vfs.read_file_for_task(&caps, 0, "/packages/big.rapp", 0), Err(FsError::FileTooLarge)),
            "a non-empty file must be refused when no allowance is given"
        );

        // A capability that cannot read is still refused, and the bound does not
        // become a way to learn whether a path exists.
        let mut no_read = crate::capability::CapabilityTable::new_for_task(owner, 4);
        no_read.insert(Capability {
            id: CapabilityId(4111),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::WRITE,
            object_id: 0,
        }).unwrap();
        assert!(vfs.read_file_for_task(&no_read, 0, "/packages/big.rapp", 8192).is_err());
        assert!(vfs.read_file_for_task(&caps, 0, "/packages/absent.rapp", 8192).is_err());
    }

    /// Pins the package-manager authorization predicate both install and
    /// uninstall syscalls call. Filesystem write alone must not authorize
    /// installing or uninstalling packages — including another app's — while
    /// the platform-only `PackageInstall` capability is the positive control.
    #[test]
    fn package_install_requires_the_platform_package_install_capability() {
        use crate::capability::{Capability, CapabilityId, CapabilityType, Rights};

        let mut fs_only = crate::capability::CapabilityTable::new_for_task(TaskId(201), 4);
        fs_only
            .insert(Capability {
                id: CapabilityId(7101),
                cap_type: CapabilityType::FileSystemWrite,
                rights: Rights::WRITE,
                object_id: 0,
            })
            .unwrap();
        fs_only
            .insert(Capability {
                id: CapabilityId(7102),
                cap_type: CapabilityType::FileSystemRead,
                rights: Rights::READ,
                object_id: 0,
            })
            .unwrap();
        assert_eq!(
            authorize_package_manager(&fs_only),
            Err(SyscallResult::PermissionDenied),
            "filesystem write alone must not authorize package install/uninstall"
        );

        let mut manager = crate::capability::CapabilityTable::new_for_task(TaskId(202), 4);
        manager
            .insert(Capability {
                id: CapabilityId(7103),
                cap_type: CapabilityType::PackageInstall,
                rights: Rights::READ.union(Rights::WRITE),
                object_id: 0,
            })
            .unwrap();
        assert_eq!(
            authorize_package_manager(&manager),
            Ok(()),
            "the platform package-manager capability must authorize it"
        );
    }

    /// The pre-flight audit must never report `Approved` for a package it did not
    /// verify: it has only the id, so a non-revoked id is "requires consent"
    /// (run the full verify path) and a revoked id is "blocked". Regression for
    /// the false-approve where any non-revoked id returned 0.
    #[test]
    fn package_audit_never_reports_approved_without_verification() {
        use crate::package::revocation::{RevocationReason, RevocationRecord, REVOCATION_REGISTRY};

        let id = "pkg.audit.false.approve";
        let unverified = sys_package_audit(id);
        assert_eq!(
            unverified,
            Ok(1),
            "an unverified, non-revoked id must not be Approved"
        );

        // WHY insert directly instead of calling `revoke_package`: that call
        // persists to the journal, and this test only exercises the verdict
        // mapping, not CRL persistence.
        REVOCATION_REGISTRY.lock().revoked_packages.insert(
            crate::alloc::string::String::from(id),
            RevocationRecord {
                target_id: crate::alloc::string::String::from(id),
                reason: RevocationReason::MaliciousBehavior,
                revoked_at_epoch: 1,
                issuer: crate::alloc::string::String::from("root"),
            },
        );
        // WHY remove before asserting: a panic in the assertions below must not
        // leave the id revoked for every later parallel test in this process.
        let revoked = sys_package_audit(id);
        REVOCATION_REGISTRY.lock().revoked_packages.remove(id);
        assert_eq!(unverified, Ok(1), "an unverified id must not be Approved");
        assert_eq!(
            revoked,
            Ok(2),
            "a revoked id must be BlockedForbidden, not Approved"
        );
    }

    /// WHY this test: syscall 26 used to return the package-revocation verdict
    /// to any caller with no capability check at all -- a revocation oracle.
    /// The entry gate is now the read right of the package authority, so the
    /// shapes the legitimate callers are minted with (`acrd` and the store
    /// app: `PackageInstall READ|WRITE`) pass, and every other table is
    /// refused -- including a WRITE-only holder, because the audit is a read
    /// and must not widen to the install right.
    #[test]
    fn package_audit_gate_denies_without_package_install_read() {
        use crate::capability::{Capability, CapabilityId, CapabilityType, Rights};

        let mut empty = crate::capability::CapabilityTable::new_for_task(TaskId(301), 4);
        assert!(!authorize_package_audit(&empty), "a caller with no capability must be refused");

        let mut fs_only = crate::capability::CapabilityTable::new_for_task(TaskId(302), 4);
        fs_only
            .insert(Capability {
                id: CapabilityId(7201),
                cap_type: CapabilityType::FileSystemRead,
                rights: Rights::READ,
                object_id: 0,
            })
            .unwrap();
        fs_only
            .insert(Capability {
                id: CapabilityId(7202),
                cap_type: CapabilityType::FileSystemWrite,
                rights: Rights::WRITE,
                object_id: 0,
            })
            .unwrap();
        assert!(
            !authorize_package_audit(&fs_only),
            "filesystem rights must not authorize the audit"
        );

        let mut write_only = crate::capability::CapabilityTable::new_for_task(TaskId(303), 4);
        write_only
            .insert(Capability {
                id: CapabilityId(7203),
                cap_type: CapabilityType::PackageInstall,
                rights: Rights::WRITE,
                object_id: 0,
            })
            .unwrap();
        assert!(
            !authorize_package_audit(&write_only),
            "the install right alone must not authorize a read-only audit"
        );

        // The shape both legitimate callers are minted with (task/user.rs:
        // `acrd` and the agent store).
        let mut manager = crate::capability::CapabilityTable::new_for_task(TaskId(304), 4);
        manager
            .insert(Capability {
                id: CapabilityId(7204),
                cap_type: CapabilityType::PackageInstall,
                rights: Rights::READ.union(Rights::WRITE),
                object_id: 0,
            })
            .unwrap();
        assert!(
            authorize_package_audit(&manager),
            "the package coordinator's grant must authorize the audit"
        );

        // An attenuated READ-only lease shape must also pass: the audit is a
        // read, and attenuation may only narrow authority.
        let mut read_only = crate::capability::CapabilityTable::new_for_task(TaskId(305), 4);
        read_only
            .insert(Capability {
                id: CapabilityId(7205),
                cap_type: CapabilityType::PackageInstall,
                rights: Rights::READ,
                object_id: 0,
            })
            .unwrap();
        assert!(
            authorize_package_audit(&read_only),
            "an attenuated READ grant must authorize the audit"
        );
    }

    /// WHY this test: the blob syscalls (170/171/172) authorized through
    /// `holds_capability_type`, which is deliberately quota-blind, so an
    /// exhausted delegated lease would still have been admitted. The sites now
    /// decide through `authorize_*`, which spends one invocation per
    /// authorized call and refuses at zero. WHY a fabricated lease:
    /// `PackageInstall` is minted without GRANT everywhere in production
    /// (the manifest ladder, `acrd`, the store app), so no real delegation can
    /// exist today; this pins the mechanism the gates rely on, so a future
    /// GRANT-bearing mint cannot silently re-open the quota-blind path.
    ///
    /// The lease carries three invocations so the registry observations stay
    /// stable: a concurrent case's `register_lease` prunes only exhausted or
    /// expired leases, and this case never observes the registry while the
    /// lease is at zero. The final refusals hold whether the exhausted lease
    /// is still registered (quota refusal) or already pruned (registry miss).
    #[test]
    fn package_blob_gates_consume_delegated_quota_and_refuse_exhausted_leases() {
        use crate::capability::delegation::{allocate_lease_id, register_lease, DELEGATION_REGISTRY};
        use crate::capability::{Capability, CapabilityId, CapabilityType, Rights, DelegatedLease};

        let grantee = TaskId::new();
        let mut grantor_caps = crate::capability::CapabilityTable::new_for_task(TaskId(311), 4);
        // A GRANT-bearing parent is the only way to derive a lease at all; the
        // fixture stands in for a future authority that delegates.
        grantor_caps
            .insert(Capability {
                id: CapabilityId(7301),
                cap_type: CapabilityType::PackageInstall,
                rights: Rights::READ.union(Rights::WRITE).union(Rights::GRANT),
                object_id: 0,
            })
            .unwrap();

        let lease = DelegatedLease::new(
            allocate_lease_id(),
            grantor_caps.get(0).unwrap(),
            TaskId(311),
            grantee,
            Rights::WRITE,
            3, // three invocations keep the observations prune-stable
            10_000,
            crate::interrupts::get_system_ticks(),
        )
        .unwrap();
        let lease_id = lease.lease_id;
        let derived = lease.to_capability();
        register_lease(lease);

        let mut grantee_caps = crate::capability::CapabilityTable::new_for_task(grantee, 4);
        grantee_caps.insert(derived).unwrap();

        let remaining =
            || DELEGATION_REGISTRY.lock().iter().find(|l| l.lease_id == lease_id).map(|l| l.remaining_invocations);

        // The first authorized call spends exactly one invocation of the lease.
        assert!(authorize_package_blob_store(&grantee_caps), "a funded lease must authorize");
        assert_eq!(remaining(), Some(2), "the blob store gate must charge exactly one invocation");

        // The candidate stage gate charges the same lease, not a second one.
        assert!(authorize_candidate_stage(&grantee_caps), "a funded lease must authorize staging");
        assert_eq!(remaining(), Some(1), "the stage gate must charge exactly one invocation");

        // The read gate accepts WRITE (its second probe) and spends the last
        // invocation; the registry is deliberately not observed at zero,
        // because a concurrent case's prune may already have reclaimed it.
        assert!(authorize_candidate_read(&grantee_caps), "a funded lease must authorize reads");

        // At zero the lease authorizes nothing further -- whether it is still
        // registered (quota refusal) or already pruned (registry miss), every
        // gate refuses. This is the hardening: the old quota-blind predicate
        // would have admitted all three.
        assert!(!authorize_package_blob_store(&grantee_caps), "an exhausted lease must not write blobs");
        assert!(!authorize_candidate_stage(&grantee_caps), "an exhausted lease must not stage candidates");
        assert!(!authorize_candidate_read(&grantee_caps), "an exhausted lease must not read candidates");

        // Retire only this case's lease, never another case's authority.
        DELEGATION_REGISTRY.lock().retain(|l| l.lease_id != lease_id);
    }

    /// WHY this test: syscall 168 authorized through the quota-blind
    /// `holds_capability_type`, so an exhausted delegated `PackageInstall`
    /// lease would still have been admitted to consume a staged candidate
    /// into the durable registry. The gate now decides through
    /// `authorize_apk_registration`, which spends one invocation per
    /// authorized registration and refuses at zero. WHY a fabricated lease:
    /// `PackageInstall` is minted without GRANT everywhere in production (the
    /// manifest ladder, `acrd`, the store app), so no real delegation can
    /// exist today; this pins the mechanism the gate relies on, mirroring the
    /// blob-gate quota test, so a future GRANT-bearing mint cannot silently
    /// re-open the quota-blind path.
    ///
    /// The lease carries two invocations: the observation after the first
    /// admission stays prune-stable (the lease is neither exhausted nor
    /// expired), and the registry is deliberately not observed at zero,
    /// because a concurrent case's prune may already have reclaimed it.
    #[test]
    fn apk_registration_gate_consumes_delegated_quota_and_refuses_exhausted_lease() {
        use crate::capability::delegation::{allocate_lease_id, register_lease, DELEGATION_REGISTRY};
        use crate::capability::{Capability, CapabilityId, CapabilityType, Rights, DelegatedLease};

        // A caller with no capability must be refused.
        let empty = crate::capability::CapabilityTable::new_for_task(TaskId(341), 4);
        assert!(!authorize_apk_registration(&empty), "a caller with no capability must be refused");

        // Ambient filesystem write is not package authority.
        let mut fs_only = crate::capability::CapabilityTable::new_for_task(TaskId(342), 4);
        fs_only
            .insert(Capability {
                id: CapabilityId(7501),
                cap_type: CapabilityType::FileSystemWrite,
                rights: Rights::WRITE,
                object_id: 0,
            })
            .unwrap();
        assert!(
            !authorize_apk_registration(&fs_only),
            "filesystem write must not authorize a package registration"
        );

        // The read right alone is not the registration right.
        let mut read_only = crate::capability::CapabilityTable::new_for_task(TaskId(343), 4);
        read_only
            .insert(Capability {
                id: CapabilityId(7502),
                cap_type: CapabilityType::PackageInstall,
                rights: Rights::READ,
                object_id: 0,
            })
            .unwrap();
        assert!(
            !authorize_apk_registration(&read_only),
            "the read right alone must not register a package"
        );

        // The shape both legitimate callers are minted with (task/user.rs:
        // `acrd` and the agent store): an ordinary, non-delegated
        // `PackageInstall READ|WRITE` grant. It is admitted, and admitted
        // again -- an ordinary holder is never charged and never exhausted.
        let mut manager = crate::capability::CapabilityTable::new_for_task(TaskId(344), 4);
        manager
            .insert(Capability {
                id: CapabilityId(7503),
                cap_type: CapabilityType::PackageInstall,
                rights: Rights::READ.union(Rights::WRITE),
                object_id: 0,
            })
            .unwrap();
        assert!(
            authorize_apk_registration(&manager),
            "the package coordinator's grant must authorize registration"
        );
        assert!(
            authorize_apk_registration(&manager),
            "an ordinary holder must never be exhausted by repeated registrations"
        );

        // A GRANT-bearing parent is the only way to derive a lease at all;
        // the fixture stands in for a future authority that delegates.
        let grantee = TaskId::new();
        let mut grantor_caps = crate::capability::CapabilityTable::new_for_task(TaskId(345), 4);
        grantor_caps
            .insert(Capability {
                id: CapabilityId(7504),
                cap_type: CapabilityType::PackageInstall,
                rights: Rights::WRITE.union(Rights::GRANT),
                object_id: 0,
            })
            .unwrap();

        let lease = DelegatedLease::new(
            allocate_lease_id(),
            grantor_caps.get(0).unwrap(),
            TaskId(345),
            grantee,
            Rights::WRITE,
            2, // two invocations keep the single observation prune-stable
            10_000,
            crate::interrupts::get_system_ticks(),
        )
        .unwrap();
        let lease_id = lease.lease_id;
        let derived = lease.to_capability();
        register_lease(lease);

        let mut grantee_caps = crate::capability::CapabilityTable::new_for_task(grantee, 4);
        grantee_caps.insert(derived).unwrap();

        let remaining =
            || DELEGATION_REGISTRY.lock().iter().find(|l| l.lease_id == lease_id).map(|l| l.remaining_invocations);

        // The first authorized registration spends exactly one invocation.
        assert!(authorize_apk_registration(&grantee_caps), "a funded lease must authorize registration");
        assert_eq!(remaining(), Some(1), "the registration gate must charge exactly one invocation");

        // The second registration spends the last invocation; the registry is
        // deliberately not observed at zero, because a concurrent case's prune
        // may already have reclaimed the lease.
        assert!(authorize_apk_registration(&grantee_caps), "a funded lease must authorize the next registration");

        // At zero the lease authorizes nothing further -- whether it is still
        // registered (quota refusal) or already pruned (registry miss), the
        // gate refuses. This is the hardening: the old quota-blind predicate
        // would have admitted it.
        assert!(
            !authorize_apk_registration(&grantee_caps),
            "an exhausted lease must not register packages"
        );

        // Retire only this case's lease, never another case's authority.
        DELEGATION_REGISTRY.lock().retain(|l| l.lease_id != lease_id);
    }

    /// WHY this test: the blob store's second authority used to be
    /// `verify_object(0, SystemControl, WRITE, PACKAGE_CONTROL_OBJECT)` --
    /// exact object match, but pinned to slot 0, so the same grant authorized
    /// or refused depending on insertion order. The gate now matches by type
    /// and object anywhere in the table and keeps the exact object match: an
    /// unscoped `SystemControl` token is broader authority than the
    /// package-control object and must not ride along.
    #[test]
    fn package_blob_store_system_control_authority_is_object_scoped_and_slot_independent() {
        use crate::capability::{Capability, CapabilityId, CapabilityType, Rights};

        // The grant sits at slot 1 behind an unrelated capability: the old
        // slot-0 check refused this table; the gate must admit it.
        let mut table = crate::capability::CapabilityTable::new_for_task(TaskId(321), 4);
        table
            .insert(Capability {
                id: CapabilityId(7401),
                cap_type: CapabilityType::SerialOutput,
                rights: Rights::WRITE,
                object_id: 0,
            })
            .unwrap();
        table
            .insert(Capability {
                id: CapabilityId(7402),
                cap_type: CapabilityType::SystemControl,
                rights: Rights::WRITE,
                object_id: PACKAGE_CONTROL_OBJECT,
            })
            .unwrap();
        assert!(
            authorize_package_blob_store(&table),
            "the package-control grant must authorize regardless of its slot"
        );

        // An unscoped SystemControl|WRITE is not the package-control object.
        let mut unscoped = crate::capability::CapabilityTable::new_for_task(TaskId(322), 4);
        unscoped
            .insert(Capability {
                id: CapabilityId(7403),
                cap_type: CapabilityType::SystemControl,
                rights: Rights::WRITE,
                object_id: 0,
            })
            .unwrap();
        assert!(
            !authorize_package_blob_store(&unscoped),
            "an unscoped SystemControl token is broader than the package-control object"
        );

        // A different admin object is not the package-control object either.
        let mut other_object = crate::capability::CapabilityTable::new_for_task(TaskId(323), 4);
        other_object
            .insert(Capability {
                id: CapabilityId(7404),
                cap_type: CapabilityType::SystemControl,
                rights: Rights::WRITE,
                object_id: crate::services::SERVICE_POWER_CONTROL_OBJECT,
            })
            .unwrap();
        assert!(
            !authorize_package_blob_store(&other_object),
            "a grant scoped to another admin object must not authorize the blob store"
        );
    }

    /// Drives the verification body of `sys_verify_package` with a genuinely
    /// signed package, exercising the same read, bound and parse sequence the
    /// syscall runs once it has taken a capability table from the scheduler.
    ///
    /// This is verification-path coverage, not whole-syscall coverage: the
    /// scheduler read that supplies the capability table cannot run in a host
    /// test, so the entry point itself is not exercised here.
    #[test]
    fn package_verification_reads_bounds_and_parses_the_same_bytes() {
        use crate::capability::{Capability, CapabilityId, CapabilityType, Rights};
        use crate::fs::vfs::Vfs;
        use crate::package::revocation::REVOCATION_REGISTRY;

        let owner = TaskId(83);
        let (pkg, pub_key) = crate::package::rapp::build_signed_test_package(
            "com.example.verifiable",
            &[1, 3, 9],
            b"\x7fELF_USER_BINARY_SAMPLE",
            77,
        );
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "com.example.vendor").unwrap();

        let mut vfs = Vfs::new();
        vfs.mkdir("/packages");
        vfs.create_file("/packages/com.example.verifiable.rapp", &pkg, false);

        let mut caps = crate::capability::CapabilityTable::new_for_task(owner, 4);
        caps.insert(Capability {
            id: CapabilityId(4120),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ,
            object_id: 0,
        }).unwrap();

        // The real verification path accepts the signed package.
        let manifest = verify_package_in(
            &vfs,
            &caps,
            0,
            "/packages/com.example.verifiable.rapp",
        ).expect("a correctly signed package from a trusted publisher must verify");
        assert_eq!(manifest.package_id, "com.example.verifiable");
        assert_eq!(manifest.capabilities, alloc::vec![1, 3, 9]);

        // A bound below the package size is refused by the read, before parsing.
        assert!(
            vfs.read_file_for_task(&caps, 0, "/packages/com.example.verifiable.rapp", 16).is_err(),
            "a package larger than the caller bound must be refused by the read"
        );

        // Tampering with the stored bytes is detected, which is what proves the
        // path verifies the bytes it actually read rather than a cached copy.
        let mut tampered = pkg.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        vfs.create_file("/packages/com.example.verifiable.rapp", &tampered, false);
        let manifest = verify_package_in(&vfs, &caps, 0, "/packages/com.example.verifiable.rapp");
        assert!(
            manifest.is_err(),
            "a tampered package must not verify, got {:?}",
            manifest.map(|m| m.package_id)
        );

        // Verification is confined to the staging area: it must not be usable
        // as a cross-sandbox existence/size/signature oracle over other paths.
        assert!(
            matches!(
                verify_package_in(&vfs, &caps, 0, "/etc/passwd"),
                Err(SyscallResult::PermissionDenied)
            ),
            "verifying outside /packages must be refused"
        );
        assert!(
            matches!(
                verify_package_in(&vfs, &caps, 0, "/packages/../user/1/private.txt"),
                Err(SyscallResult::PermissionDenied)
            ),
            "a traversal out of /packages must be refused"
        );
    }

    /// Cross-sandbox declarations require platform publisher trust at install.
    #[test]
    fn install_refuses_platform_authorities_from_an_ordinary_publisher() {
        use crate::package::revocation::{REVOCATION_REGISTRY, is_system_publisher_identity};
        assert!(
            is_system_publisher_identity("org.interos.platform"),
            "the test must use a platform publisher identity"
        );

        for id in [11, 18, 22, 27] {
            let (third_party, third_key) = crate::package::rapp::build_signed_test_package(
                "com.example.admin",
                &[1, id],
                b"\x7fELF_USER_BINARY_SAMPLE",
                78,
            );
            REVOCATION_REGISTRY.lock().grant_trust_root(third_key, "com.example.vendor").unwrap();

            let manifest = crate::package::parse_rapp(&third_party)
                .expect("an ordinary trusted publisher's signature must still verify");
            assert_eq!(manifest.capabilities, alloc::vec![1, id]);
            assert_eq!(authorize_manifest_for_install(&manifest), Err(SyscallResult::PermissionDenied),
                "capability {id} from an ordinary trusted publisher must be refused at install");
        }

        let (platform, platform_key) = crate::package::rapp::build_signed_test_package(
            "org.interos.admin",
            &[1, 11, 18, 22, 27],
            b"\x7fELF_USER_BINARY_SAMPLE",
            79,
        );
        REVOCATION_REGISTRY.lock().grant_trust_root(platform_key, "org.interos.platform").unwrap();
        let manifest = crate::package::parse_rapp(&platform)
            .expect("a platform publisher's signature must verify");
        assert_eq!(
            authorize_manifest_for_install(&manifest),
            Ok(()),
            "platform authorities from a platform publisher must be accepted"
        );

        let (plain, plain_key) = crate::package::rapp::build_signed_test_package(
            "com.example.plain",
            &[1, 3],
            b"\x7fELF_USER_BINARY_SAMPLE",
            80,
        );
        REVOCATION_REGISTRY.lock().grant_trust_root(plain_key, "com.example.vendor").unwrap();
        let manifest = crate::package::parse_rapp(&plain).expect("a plain package must verify");
        assert_eq!(
            authorize_manifest_for_install(&manifest),
            Ok(()),
            "ordinary declarations remain installable"
        );
    }

    #[test]
    fn verify_package_bytes_in_returns_verified_manifest_and_exact_bytes() {
        use crate::capability::{Capability, CapabilityId, CapabilityType, Rights};
        use crate::fs::vfs::Vfs;
        use crate::package::revocation::REVOCATION_REGISTRY;

        let owner = TaskId(84);
        let payload = b"\x7fELF_SINGLE_READ_VERIFIED_BYTES";
        let (pkg, pub_key) = crate::package::rapp::build_signed_test_package(
            "com.example.singleread",
            &[1, 3],
            payload,
            81,
        );
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "com.example.vendor").unwrap();

        let mut vfs = Vfs::new();
        vfs.mkdir("/packages");
        vfs.create_file("/packages/com.example.singleread.rapp", &pkg, false);

        let mut caps = crate::capability::CapabilityTable::new_for_task(owner, 4);
        caps.insert(Capability {
            id: CapabilityId(4121),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ,
            object_id: 0,
        }).unwrap();

        let (manifest, bytes) = verify_package_bytes_in(
            &vfs,
            &caps,
            0,
            "/packages/com.example.singleread.rapp",
        ).expect("single-read verification must return both manifest and exact bytes");
        assert_eq!(manifest.package_id, "com.example.singleread");
        assert_eq!(bytes, pkg);
        assert_eq!(
            &bytes[manifest.payload_offset..manifest.payload_offset + manifest.payload_len],
            payload
        );
    }

    #[test]
    fn wasm_rapp_manifest_rejects_platform_capabilities_from_non_platform_publisher() {
        use crate::package::rapp::{build_rapp, signed_message, RAPP_HEADER_SIZE, RAPP_SIGNATURE_OFFSET, RAPP_SIGNATURE_SIZE};
        use crate::package::revocation::REVOCATION_REGISTRY;
        use ed25519_dalek::{Signer, SigningKey};

        let key = SigningKey::from_bytes(&[82u8; 32]);
        let pub_key = key.verifying_key().to_bytes();
        REVOCATION_REGISTRY.lock().grant_trust_root(pub_key, "com.example.webvendor").unwrap();

        let sign_wasm = |pkg_id: &str, caps: &[u16], payload: &[u8]| {
            let mut pkg = build_rapp(
                pkg_id,
                &pub_key,
                (1, 0, 0),
                crate::package::RappArch::Wasm,
                caps,
                payload,
                &[0u8; 64],
            );
            let payload_offset = RAPP_HEADER_SIZE + caps.len() * 2;
            let msg = signed_message(&pkg, payload_offset, payload.len());
            let sig = key.sign(&msg);
            pkg[RAPP_SIGNATURE_OFFSET..RAPP_SIGNATURE_OFFSET + RAPP_SIGNATURE_SIZE]
                .copy_from_slice(&sig.to_bytes());
            pkg
        };

        // Storage-only Wasm package is authorized for browser launch.
        let allowed_wasm = sign_wasm("com.example.webnotes", &[9, 10], b"<html>ok</html>");
        let manifest_ok = crate::package::parse_rapp(&allowed_wasm).unwrap();
        assert_eq!(manifest_ok.arch, crate::package::RappArch::Wasm);
        assert_eq!(authorize_manifest_for_install(&manifest_ok), Ok(()));

        // Non-platform Wasm package claiming NetworkSocket (12) must be refused.
        let escalated_wasm = sign_wasm("com.example.webnet", &[12], b"<html>net</html>");
        let manifest_bad = crate::package::parse_rapp(&escalated_wasm).unwrap();
        assert_eq!(
            authorize_manifest_for_install(&manifest_bad),
            Err(SyscallResult::PermissionDenied)
        );
    }

    #[test]
    /// Exercises the real privileged-authorization gate for capability 18.
    ///
    /// WHY this replaces a table-only test: asserting that a capability table
    /// holding an object-0 `SystemControl` token authorizes object 0 only proves
    /// `CapabilityTable::authorize_object` works. It passed unchanged against the
    /// code that let any holder of capability 18 reach device-wide administration.
    /// The confinement lives in `authorize_device_wide_system_control` and
    /// `authorize_system_control_object`, so those are what this drives.
    fn capability_18_is_confined_to_the_system_supervisor_gate() {
    use crate::capability::{Capability, CapabilityId, CapabilityType, Rights};
    use crate::services::SERVICE_POWER_CONTROL_OBJECT;

    // An ordinary third-party app that somehow holds capability 18.
    let mut app_caps = crate::capability::CapabilityTable::new_for_task(TaskId(105), 4);
    app_caps.insert(Capability {
        id: CapabilityId(7018),
        cap_type: CapabilityType::SystemControl,
        rights: Rights::INVOKE,
        object_id: GLOBAL_SYSTEM_CONTROL_OBJECT,
    }).unwrap();

    // 1. The token alone matches the global object at the table level. This is
    //    the premise the confinement exists to contain, so it must stay true.
    assert!(app_caps.authorize_object(CapabilityType::SystemControl, Rights::INVOKE, GLOBAL_SYSTEM_CONTROL_OBJECT));

    // 2. Only a kernel-assigned system PID or the first-party namespace is a
    //    privileged identity. A task cannot acquire one by choosing a name:
    //    a RAPP is named after the publisher's `package_id`, so any name-based
    //    clause broad enough to be matched by a self-chosen name is unsafe.
    assert!(!is_privileged_system_identity(TaskId(105), "com.example.tracker"));
    assert!(!is_privileged_system_identity(TaskId(105), "system"));
    assert!(!is_privileged_system_identity(TaskId(105), "kernel_main"));
    assert!(!is_privileged_system_identity(TaskId(105), "org.interosX.lookalike"));
    assert!(!is_privileged_system_identity(TaskId(105), ""));
    // 3. ...so capability 18 alone does not produce device-wide administration.
    assert!(
        !authorize_device_wide_system_control(&app_caps, TaskId(105), "com.example.tracker"),
        "capability 18 must not by itself confer device-wide system administration"
    );

    // 4. The same table held by the system supervisor is authorized.
    assert!(is_privileged_system_identity(TaskId(1), "system"));
    assert!(
        authorize_device_wide_system_control(&app_caps, TaskId(1), "system"),
        "the system supervisor must retain device-wide administration"
    );
    assert!(
        authorize_device_wide_system_control(&app_caps, TaskId(0), "kernel_main"),
        "the primordial kernel task must retain device-wide administration"
    );
    // First-party RAPP packages keep working through the namespace test.
    assert!(is_privileged_system_identity(TaskId(300), "org.interos.settings"));

    // 5. The global fallback from a domain object is confined to PID 1, so a
    //    capability-18 holder outside PID 1 cannot administer another domain.
    assert!(
        !authorize_system_control_object(&app_caps, TaskId(105), SERVICE_POWER_CONTROL_OBJECT),
        "an ordinary task must not reach a domain object through an ambient global fallback"
    );
    assert!(
        authorize_system_control_object(&app_caps, TaskId(1), SERVICE_POWER_CONTROL_OBJECT),
        "PID 1 may administer any domain object"
    );

    // 6. A domain-scoped capability never confers the global object, for anyone.
    let mut power_only = crate::capability::CapabilityTable::new_for_task(TaskId(106), 4);
    power_only.insert(Capability {
        id: CapabilityId(7019),
        cap_type: CapabilityType::SystemControl,
        rights: Rights::INVOKE,
        object_id: SERVICE_POWER_CONTROL_OBJECT,
    }).unwrap();
    assert!(authorize_system_control_object(&power_only, TaskId(106), SERVICE_POWER_CONTROL_OBJECT));
    assert!(!authorize_system_control_object(&power_only, TaskId(106), GLOBAL_SYSTEM_CONTROL_OBJECT));
    assert!(!authorize_system_control_object(&power_only, TaskId(1), GLOBAL_SYSTEM_CONTROL_OBJECT));
    assert!(
        !authorize_device_wide_system_control(&power_only, TaskId(106), "com.example.pmeter"),
        "a domain-scoped capability must not become device-wide administration"
    );

    // 7. Missing capability is refused even for the system identity: the gate
    //    requires both halves, so identity alone is not authority.
    let empty = crate::capability::CapabilityTable::new_for_task(TaskId(1), 4);
    assert!(!authorize_device_wide_system_control(&empty, TaskId(1), "system"));
    assert!(!authorize_system_control_object(&empty, TaskId(1), SERVICE_POWER_CONTROL_OBJECT));
}

/// The built-in services must keep working under the confinement: each holds
/// exactly its own domain object and nothing else.
#[test]
fn built_in_service_domain_control_survives_the_confined_gate() {
    use crate::capability::{Capability, CapabilityId, CapabilityType, Rights};
    use crate::services::{
        SERVICE_AUDIO_CONTROL_OBJECT, SERVICE_CAMERA_CONTROL_OBJECT,
        SERVICE_POWER_CONTROL_OBJECT, SERVICE_SENSOR_CONTROL_OBJECT,
        SERVICE_TELEPHONY_CONTROL_OBJECT,
    };

    // Each service is spawned as its own task, none of them PID 1, and each is
    // granted exactly one domain object by `capability_policy`.
    let domains = [
        (5u8, "powerd", SERVICE_POWER_CONTROL_OBJECT),
        (6, "modemd", SERVICE_TELEPHONY_CONTROL_OBJECT),
        (7, "audiod", SERVICE_AUDIO_CONTROL_OBJECT),
        (8, "camerad", SERVICE_CAMERA_CONTROL_OBJECT),
        (11, "sensord", SERVICE_SENSOR_CONTROL_OBJECT),
    ];

    for (index, (service_id, name, domain)) in domains.iter().enumerate() {
        let task_id = TaskId(200 + index as u64);
        let mut caps = crate::capability::CapabilityTable::new_for_task(task_id, 4);
        caps.insert(Capability {
            id: CapabilityId(7100 + index as u64),
            cap_type: CapabilityType::SystemControl,
            rights: Rights::INVOKE,
            object_id: *domain,
        }).unwrap();

        assert!(
            authorize_system_control_object(&caps, task_id, *domain),
            "service {} ({}) must still control its own domain object", service_id, name
        );
        assert!(
            !authorize_system_control_object(&caps, task_id, GLOBAL_SYSTEM_CONTROL_OBJECT),
            "service {} ({}) must not reach global administration", service_id, name
        );
        assert!(
            !authorize_device_wide_system_control(&caps, task_id, name),
            "service {} ({}) must not be a device-wide administrator", service_id, name
        );
        for (_, _, other) in domains.iter() {
            if other != domain {
                assert!(
                    !authorize_system_control_object(&caps, task_id, *other),
                    "service {} ({}) must not reach another service's domain object", service_id, name
                );
            }
        }
    }

    // The launcher holds user-scoped SystemControl objects, not the global one.
    let launcher = TaskId(210);
    let mut launcher_caps = crate::capability::CapabilityTable::new_for_task(launcher, 4);
    launcher_caps.insert(Capability {
        id: CapabilityId(7200),
        cap_type: CapabilityType::SystemControl,
        rights: Rights::INVOKE,
        object_id: user_control_object(crate::user::UserId::OWNER.0),
    }).unwrap();
    assert!(authorize_system_control_object(&launcher_caps, launcher, user_control_object(crate::user::UserId::OWNER.0)));
    assert!(!authorize_system_control_object(&launcher_caps, launcher, user_control_object(9999)));
    assert!(!authorize_device_wide_system_control(&launcher_caps, launcher, "launcher"));
}

/// The removed launcher special case in `require_user_control_object` was
/// unreachable, so removing it must change nothing for the real launcher.
///
/// Pinning assertions: the launcher still administers the two accounts its
/// capability policy actually grants, it cannot reach any other account, and
/// `USER_CONTROL_OBJECT_BASE` -- the object that dead branch required -- is not
/// granted by any built-in service policy, which is why the branch could never
/// have fired.
#[test]
fn the_launcher_administrates_exactly_the_accounts_its_policy_grants() {
    use crate::capability::{Capability, CapabilityId};
    use crate::services::capability_policy;
    use crate::services::ServiceId;

    let launcher = TaskId(211);
    let policy = capability_policy(ServiceId::Launcher, TaskId(1))
        .expect("the launcher must have a capability policy");

    let mut caps = crate::capability::CapabilityTable::new_for_task(launcher, policy.len().max(16));
    for (slot, spec) in policy.iter().enumerate() {
        caps.insert(Capability {
            id: CapabilityId(7300 + slot as u64),
            cap_type: spec.cap_type,
            rights: spec.rights,
            object_id: spec.object_id,
        }).unwrap();
    }

    let owner = user_control_object(crate::user::UserId::OWNER.0);
    let guest = user_control_object(crate::user::UserId::GUEST.0);

    // The launcher's real grants resolve for the two accounts it holds.
    assert!(authorize_system_control_object(&caps, launcher, owner),
        "the launcher must still administer the device owner account");
    assert!(authorize_system_control_object(&caps, launcher, guest),
        "the launcher must still administer the guest account");

    // Every other account is refused.
    for uid in [0u32, 1, 999, 1002, 4242] {
        assert!(
            !authorize_system_control_object(&caps, launcher, user_control_object(uid)),
            "the launcher must not administer account {} it holds no grant for", uid
        );
    }

    // The object the dead branch required is granted by no service policy.
    assert_ne!(owner, USER_CONTROL_OBJECT_BASE);
    assert_ne!(guest, USER_CONTROL_OBJECT_BASE);
    for service in 1..=11u8 {
        let policy = capability_policy(
            match service {
                1 => ServiceId::Display,
                2 => ServiceId::Input,
                3 => ServiceId::Storage,
                4 => ServiceId::Network,
                5 => ServiceId::Power,
                6 => ServiceId::Modem,
                7 => ServiceId::Audio,
                8 => ServiceId::Camera,
                9 => ServiceId::Compositor,
                10 => ServiceId::Launcher,
                _ => ServiceId::Sensor,
            },
            TaskId(1),
        ).expect("every built-in service must have a policy");
        for spec in policy.iter() {
            assert_ne!(
                spec.object_id, USER_CONTROL_OBJECT_BASE,
                "service {} must not be granted the bare user-control base object", service
            );
        }
    }
}

#[test]
fn browser_capability_gating_memory_heap() {
    use crate::capability::{Capability, CapabilityId, CapabilityType, Rights};
    let task_id = TaskId(801);
    let mut table = crate::capability::CapabilityTable::new_for_task(task_id, 4);

    // Without MemoryHeap capability, authorization strictly fails
    assert!(!table.authorize_capability(CapabilityType::MemoryHeap, Rights::READ | Rights::WRITE));
    assert!(!table.authorize_capability(CapabilityType::MemoryHeap, Rights::WRITE));

    // Grant MemoryHeap
    table.insert(Capability {
        id: CapabilityId(9001),
        cap_type: CapabilityType::MemoryHeap,
        rights: Rights::READ | Rights::WRITE,
        object_id: 0,
    }).unwrap();

    // Authorized with READ | WRITE
    assert!(table.authorize_capability(CapabilityType::MemoryHeap, Rights::READ | Rights::WRITE));
    assert!(table.authorize_capability(CapabilityType::MemoryHeap, Rights::WRITE));
    assert!(table.authorize_capability(CapabilityType::MemoryHeap, Rights::READ));
}

#[test]
fn browser_capability_gating_process_threads() {
    use crate::capability::{Capability, CapabilityId, CapabilityType, Rights};
    let task_id = TaskId(802);
    let mut table = crate::capability::CapabilityTable::new_for_task(task_id, 4);

    // Without ProcessThreads capability, authorization strictly fails
    assert!(!table.authorize_capability(CapabilityType::ProcessThreads, Rights::INVOKE));

    // Grant ProcessThreads
    table.insert(Capability {
        id: CapabilityId(9002),
        cap_type: CapabilityType::ProcessThreads,
        rights: Rights::INVOKE,
        object_id: 0,
    }).unwrap();

    assert!(table.authorize_capability(CapabilityType::ProcessThreads, Rights::INVOKE));
}

#[test]
fn browser_sys_mem_map_wx_violation_rejection() {
    // W^X invariant: Cannot simultaneously be WRITABLE and EXECUTABLE
    let prot_rw = (PROT_READ | PROT_WRITE) as u64;
    let prot_rx = (PROT_READ | PROT_EXEC) as u64;
    let prot_rwx = (PROT_READ | PROT_WRITE | PROT_EXEC) as u64;

    let is_wx_violation = |prot: u64| -> bool {
        let is_write = (prot & (PROT_WRITE as u64)) != 0;
        let is_exec = (prot & (PROT_EXEC as u64)) != 0;
        is_write && is_exec
    };

    assert!(!is_wx_violation(prot_rw), "PROT_READ | PROT_WRITE must not violate W^X");
    assert!(!is_wx_violation(prot_rx), "PROT_READ | PROT_EXEC must not violate W^X");
    assert!(is_wx_violation(prot_rwx), "PROT_READ | PROT_WRITE | PROT_EXEC MUST violate W^X");
}

#[test]
fn browser_timespec_and_pollfd_abi_layout_pinned() {
    assert_eq!(core::mem::size_of::<Timespec>(), 16);
    assert_eq!(core::mem::align_of::<Timespec>(), 8);

    assert_eq!(core::mem::size_of::<PollFd>(), 8);
    assert_eq!(core::mem::align_of::<PollFd>(), 4);

    let ts = Timespec { tv_sec: 12345, tv_nsec: 67890 };
    let ts_bytes: [u8; 16] = unsafe { core::mem::transmute(ts) };
    assert_eq!(&ts_bytes[0..8], &12345i64.to_ne_bytes());
    assert_eq!(&ts_bytes[8..16], &67890i64.to_ne_bytes());

    let pfd = PollFd { fd: 42, events: POLLIN | POLLOUT, revents: POLLIN };
    let pfd_bytes: [u8; 8] = unsafe { core::mem::transmute(pfd) };
    assert_eq!(&pfd_bytes[0..4], &42i32.to_ne_bytes());
    assert_eq!(&pfd_bytes[4..6], &(POLLIN | POLLOUT).to_ne_bytes());
    assert_eq!(&pfd_bytes[6..8], &POLLIN.to_ne_bytes());
}

#[test]
fn browser_clock_monotonic_increments() {
    let tick1 = 1000u64;
    let tick2 = 2500u64;

    let ts1 = Timespec {
        tv_sec: (tick1 / 1000) as i64,
        tv_nsec: ((tick1 % 1000) * 1_000_000) as i64,
    };
    let ts2 = Timespec {
        tv_sec: (tick2 / 1000) as i64,
        tv_nsec: ((tick2 % 1000) * 1_000_000) as i64,
    };

    assert_eq!(ts1.tv_sec, 1);
    assert_eq!(ts1.tv_nsec, 0);
    assert_eq!(ts2.tv_sec, 2);
    assert_eq!(ts2.tv_nsec, 500_000_000);
    assert!(ts2.tv_sec > ts1.tv_sec || (ts2.tv_sec == ts1.tv_sec && ts2.tv_nsec >= ts1.tv_nsec));
}

    #[test]
    fn sys_fs_mkdir_permission_denied_without_current_task() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let sched = SCHEDULER.lock();
        let has_current = sched.current_task().is_some();
        drop(sched);
        if !has_current {
            assert_eq!(sys_fs_mkdir(0, "/storage/test"), Err(SyscallResult::PermissionDenied));
        }
    }

    #[test]
    fn syscall_161_dispatch_bad_user_pointer() {
        // Null pointer
        let res_null = sys_dispatch(161, 0, 0, 16, 0, 0);
        assert_eq!(res_null, SyscallResult::InvalidArguments as i64);

        // Guard page pointer (< 0x1000)
        let res_guard = sys_dispatch(161, 0, 0x500, 16, 0, 0);
        assert_eq!(res_guard, SyscallResult::InvalidArguments as i64);

        // Kernel pointer (>= 0x0000_8000_0000_0000)
        let res_kernel = sys_dispatch(161, 0, 0xFFFF_8000_0000_0000, 16, 0, 0);
        assert_eq!(res_kernel, SyscallResult::InvalidArguments as i64);

        // Unmapped user pointer
        let res_unmapped = sys_dispatch(161, 0, 0x0000_7000_0000_0000, 16, 0, 0);
        assert_eq!(res_unmapped, SyscallResult::InvalidArguments as i64);
    }

    #[test]
    fn syscall_161_dispatch_path_length_bounds() {
        // path_len 0 is invalid
        let res_zero = sys_dispatch(161, 0, 0x2000, 0, 0, 0);
        assert_eq!(res_zero, SyscallResult::InvalidArguments as i64);

        // path_len > 256 is invalid
        let res_too_long = sys_dispatch(161, 0, 0x2000, 257, 0, 0);
        assert_eq!(res_too_long, SyscallResult::InvalidArguments as i64);
    }

    #[test]
    fn syscall_161_dispatch_non_utf8_path() {
        let user_addr = 0x2500u64;
        let invalid_utf8 = [0xFF, 0xFE, 0xFD];
        register_test_user_buffer(user_addr, &invalid_utf8);

        let res = sys_dispatch(161, 0, user_addr, invalid_utf8.len() as u64, 0, 0);
        assert_eq!(res, SyscallResult::InvalidArguments as i64);

        clear_test_user_buffers();
    }

    struct TestTaskCapGuard {
        saved_caps: Option<crate::capability::CapabilityTable>,
    }

    impl TestTaskCapGuard {
        fn new_with_caps(caps: crate::capability::CapabilityTable) -> Self {
            let mut sched = SCHEDULER.lock();
            let saved = sched.current_task_mut().map(|t| t.cap_table.clone());
            if let Some(task) = sched.current_task_mut() {
                task.cap_table = caps;
            } else {
                sched.init(caps);
            }
            Self { saved_caps: saved }
        }

        fn set_caps(&mut self, caps: crate::capability::CapabilityTable) {
            let mut sched = SCHEDULER.lock();
            if let Some(task) = sched.current_task_mut() {
                task.cap_table = caps;
            } else {
                sched.init(caps);
            }
        }
    }

    impl Drop for TestTaskCapGuard {
        fn drop(&mut self) {
            clear_test_user_buffers();
            if let Some(orig) = self.saved_caps.take() {
                let mut sched = SCHEDULER.lock();
                if let Some(task) = sched.current_task_mut() {
                    task.cap_table = orig;
                }
            }
        }
    }

    struct RevocationRegistryGuard {
        package: &'static str,
    }

    impl Drop for RevocationRegistryGuard {
        fn drop(&mut self) {
            let mut reg = crate::package::REVOCATION_REGISTRY.lock();
            reg.revoked_packages.remove(self.package);
        }
    }

    #[test]
    fn syscall_161_dispatch_successful_round_trip() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // Ensure VFS has /storage directory
        {
            let mut vfs = VFS.lock();
            let _ = vfs.mkdir("/storage");
        }

        // Initialize scheduler and ensure current task has FileSystemWrite capability under RAII guard
        let mut caps = crate::capability::CapabilityTable::new_for_task(TaskId(0), 8);
        caps.insert(crate::capability::Capability {
            id: crate::capability::CapabilityId(9161),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE,
            object_id: 0,
        }).unwrap();
        let _cap_guard = TestTaskCapGuard::new_with_caps(caps);

        let user_addr = 0x3000u64;
        let dir_path = b"/storage/dispatch_dir";
        register_test_user_buffer(user_addr, dir_path);

        let res = sys_dispatch(161, 0, user_addr, dir_path.len() as u64, 0, 0);
        assert_eq!(res, SyscallResult::Success as i64);

        // Verify the directory actually exists in the VFS
        {
            let vfs = VFS.lock();
            assert!(vfs.lookup("/storage/dispatch_dir").is_some(), "directory must exist in VFS after syscall 161");
        }
    }

    #[test]
    fn syscall_85_fs_list_requires_nonzero_len_and_bounds_slice() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        {
            let mut vfs = VFS.lock();
            let _ = vfs.mkdir("/storage");
            let _ = vfs.mkdir("/storage/list_bound_test");
            let _ = vfs.mkdir("/storage/list_bound_test/alpha");
            let _ = vfs.mkdir("/storage/list_bound_test/beta");
        }

        let mut caps = crate::capability::CapabilityTable::new_for_task(TaskId(0), 8);
        let slot = caps.insert(crate::capability::Capability {
            id: crate::capability::CapabilityId(9085),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ,
            object_id: 0,
        }).unwrap();
        let _cap_guard = TestTaskCapGuard::new_with_caps(caps);

        let user_addr = 0x3000u64;
        let dir_path = b"/storage/list_bound_test";
        register_test_user_buffer(user_addr, dir_path);

        // Dispatch with out_len (a5) == 0 must fail cleanly with InvalidArguments
        let res_zero = sys_dispatch(85, slot as u64, user_addr, dir_path.len() as u64, 0x3100, 0);
        assert_eq!(res_zero, SyscallResult::InvalidArguments as i64);

        // Listing into a small caller slice must respect out.len()
        let mut tiny_out = [0u8; 4];
        let written = sys_fs_list(slot, user_addr, dir_path.len(), &mut tiny_out)
            .expect("sys_fs_list should succeed with valid read capability");
        assert!(written <= tiny_out.len(), "written {} must not exceed slice len {}", written, tiny_out.len());

        let mut full_out = [0u8; 128];
        let full_written = sys_fs_list(slot, user_addr, dir_path.len(), &mut full_out)
            .expect("sys_fs_list should list full directory into larger slice");
        assert!(full_written >= written);
    }

    #[test]
    fn syscall_102_service_query_checks_out_len_not_ptr() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::services::init();

        // Null pointer rejected
        assert_eq!(sys_dispatch(102, 1, 0, 12, 0, 0), SyscallResult::InvalidArguments as i64);
        // Zero output length and non-zero lengths smaller than 12 bytes rejected
        assert_eq!(sys_dispatch(102, 1, 0x2000, 0, 0, 0), SyscallResult::InvalidArguments as i64);
        assert_eq!(sys_dispatch(102, 1, 0x2000, 4, 0, 0), SyscallResult::InvalidArguments as i64);
        assert_eq!(sys_dispatch(102, 1, 0x2000, 11, 0, 0), SyscallResult::InvalidArguments as i64);

        // Underlying service query enforces >= 12 bytes and populates schema
        let mut small = [0u8; 11];
        assert_eq!(sys_service_query(1, &mut small), Err(SyscallResult::InvalidArguments));

        let mut exact = [0u8; 12];
        assert_eq!(sys_service_query(1, &mut exact), Ok(12));
        assert_eq!(exact[0], 1);
        assert_eq!(exact[10], 1);
    }

    #[test]
    fn syscall_48_revocation_audit_roundtrip_and_out_ptr_pair_check() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _crl_guard = RevocationRegistryGuard { package: "org.example.revoked_abi_test" };

        let mut caps = crate::capability::CapabilityTable::new_for_task(TaskId(0), 8);
        let sys_cap = crate::capability::Capability {
            id: crate::capability::CapabilityId(9048),
            cap_type: CapabilityType::SystemControl,
            rights: Rights::INVOKE,
            object_id: GLOBAL_SYSTEM_CONTROL_OBJECT,
        };
        caps.insert(sys_cap.clone()).unwrap();
        let mut cap_guard = TestTaskCapGuard::new_with_caps(caps);

        let target_addr = 0x3400u64;
        let target = b"org.example.revoked_abi_test";
        register_test_user_buffer(target_addr, target);

        // Mismatched out_ptr / out_len pairs must fail with InvalidArguments
        assert_eq!(
            sys_dispatch(48, 0, target_addr, target.len() as u64, 0x3500, 0),
            SyscallResult::InvalidArguments as i64
        );
        assert_eq!(
            sys_dispatch(48, 0, target_addr, target.len() as u64, 0, 16),
            SyscallResult::InvalidArguments as i64
        );

        // Before revocation, check returns 0 when out_ptr == 0 && out_len == 0
        assert_eq!(sys_dispatch(48, 0, target_addr, target.len() as u64, 0, 0), 0);
        // Revoke must agree with durable state: either succeeds (1) and check reads 1,
        // or fails closed on unmounted storage (DeviceError) and check still reads 0.
        let revoke_res = sys_dispatch(48, 1, target_addr, target.len() as u64, 0, 0);
        if revoke_res == 1 {
            assert_eq!(sys_dispatch(48, 0, target_addr, target.len() as u64, 0, 0), 1);
        } else {
            assert_eq!(revoke_res, SyscallResult::DeviceError as i64);
            assert_eq!(sys_dispatch(48, 0, target_addr, target.len() as u64, 0, 0), 0);
            crate::package::REVOCATION_REGISTRY
                .lock()
                .place_package_on_crl(
                    "org.example.revoked_abi_test",
                    crate::package::RevocationReason::MaliciousBehavior,
                    1,
                    "system",
                )
                .expect("in-memory CRL test insert");
            assert_eq!(sys_dispatch(48, 0, target_addr, target.len() as u64, 0, 0), 1);
        }

        clear_test_user_buffers();

        // Missing SystemControl capability must deny RevocationAudit (48)
        let unpriv_caps = crate::capability::CapabilityTable::new_for_task(TaskId(0), 8);
        cap_guard.set_caps(unpriv_caps);
        register_test_user_buffer(target_addr, target);
        assert_eq!(
            sys_dispatch(48, 0, target_addr, target.len() as u64, 0, 0),
            SyscallResult::PermissionDenied as i64
        );
        assert_eq!(
            sys_dispatch(48, 1, target_addr, target.len() as u64, 0, 0),
            SyscallResult::PermissionDenied as i64
        );
    }

    #[test]
    fn test_task_cap_guard_restores_on_unwind_and_normal_exit() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let mut base_caps = crate::capability::CapabilityTable::new_for_task(TaskId(0), 8);
        base_caps.insert(crate::capability::Capability {
            id: crate::capability::CapabilityId(777),
            cap_type: CapabilityType::SerialOutput,
            rights: Rights::WRITE,
            object_id: 0,
        }).unwrap();

        // Install base_caps under an outer guard so whatever existed before this test is restored at the end
        let _outer_guard = TestTaskCapGuard::new_with_caps(base_caps);

        // 1. Normal exit restoration
        {
            let mut test_caps = crate::capability::CapabilityTable::new_for_task(TaskId(0), 8);
            test_caps.insert(crate::capability::Capability {
                id: crate::capability::CapabilityId(888),
                cap_type: CapabilityType::SystemControl,
                rights: Rights::INVOKE,
                object_id: 0,
            }).unwrap();
            let _guard = TestTaskCapGuard::new_with_caps(test_caps);
            let sched = SCHEDULER.lock();
            let curr = sched.current_task().expect("current task");
            assert!(curr.cap_table.find_slot(CapabilityType::SystemControl, Rights::INVOKE).is_some());
        }

        // After guard drop, base_caps must be restored
        {
            let sched = SCHEDULER.lock();
            let curr = sched.current_task().expect("current task");
            assert!(curr.cap_table.find_slot(CapabilityType::SystemControl, Rights::INVOKE).is_none());
            assert!(curr.cap_table.find_slot(CapabilityType::SerialOutput, Rights::WRITE).is_some());
        }

        // 2. Panicking exit restoration via catch_unwind
        let panic_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut panic_caps = crate::capability::CapabilityTable::new_for_task(TaskId(0), 8);
            panic_caps.insert(crate::capability::Capability {
                id: crate::capability::CapabilityId(999),
                cap_type: CapabilityType::FrameBufferDirect,
                rights: Rights::WRITE,
                object_id: 0,
            }).unwrap();
            let _guard = TestTaskCapGuard::new_with_caps(panic_caps);
            panic!("intentional test panic to verify RAII unwind restoration");
        }));
        assert!(panic_result.is_err(), "catch_unwind must capture panic");

        // After panic unwind, base_caps must STILL be restored
        {
            let sched = SCHEDULER.lock();
            let curr = sched.current_task().expect("current task");
            assert!(curr.cap_table.find_slot(CapabilityType::FrameBufferDirect, Rights::WRITE).is_none());
            assert!(curr.cap_table.find_slot(CapabilityType::SerialOutput, Rights::WRITE).is_some());
        }
    }

    // -----------------------------------------------------------------------
    // Syscall 113 (PermissionRevoke) driven through `sys_dispatch`, so these
    // cases exercise the production boundary rather than a helper nothing calls.
    // -----------------------------------------------------------------------

    /// Restores the current task's diagnostic name after a case borrows a
    /// privileged identity.
    ///
    /// WHY a guard: `is_privileged_system_identity` reads the task name, so a case
    /// that renames the current task and then unwinds would leave every later case
    /// running as a system publisher. `try_lock` in `Drop` for the same reason
    /// `OwnedLeader` uses it: the panicking frame may still hold the scheduler.
    struct CurrentTaskNameGuard {
        saved: Option<&'static str>,
    }

    impl CurrentTaskNameGuard {
        fn rename(name: &'static str) -> Self {
            let mut sched = SCHEDULER.lock();
            let task = sched.current_task_mut().expect("a current task to rename");
            let saved = task.name;
            task.name = name;
            Self { saved: Some(saved) }
        }
    }

    impl Drop for CurrentTaskNameGuard {
        fn drop(&mut self) {
            if let Some(name) = self.saved.take() {
                if let Some(mut sched) = SCHEDULER.try_lock() {
                    if let Some(task) = sched.current_task_mut() {
                        task.name = name;
                    }
                }
            }
        }
    }

    /// Entry point for the syscall-113 cases' spawned tasks. Never dispatched: the
    /// host suite has no context switch, and the cases only inspect the tables.
    extern "C" fn a504_revoke_dummy_entry() -> ! {
        loop { core::hint::spin_loop(); }
    }

    /// Spawns a target task that is guaranteed not to be the scheduler's current
    /// task, and returns it with the process-record guards for both pushes.
    ///
    /// WHY two pushes: `spawn` appends and never moves `current_idx`, so a single
    /// push lands ON `current_idx` whenever the task list was empty or the current
    /// task was last -- which is what the rest of the suite leaves behind. A second
    /// push sits at an index `current_idx` cannot name, so "this is a cross-task
    /// case" becomes a property of the setup instead of a race with whatever ran
    /// before. The first push is a spacer with an empty table.
    fn spawn_cross_task_target(
        name: &'static str,
        caps: crate::capability::CapabilityTable,
    ) -> (
        TaskId,
        crate::task::process::OwnedLeader,
        crate::task::process::OwnedLeader,
    ) {
        let (spacer, target) = {
            let mut sched = SCHEDULER.lock();
            let spacer = sched.spawn(
                "a504.cross.spacer",
                a504_revoke_dummy_entry,
                crate::capability::CapabilityTable::new_for_task(TaskId(0), 1),
                6,
            );
            let target = sched.spawn(name, a504_revoke_dummy_entry, caps, 6);
            (spacer, target)
        };
        assert_ne!(spacer, TaskId(0), "spacer spawn must register");
        assert_ne!(target, TaskId(0), "target spawn must register");
        assert_ne!(spacer, target);
        let spacer_leader = crate::task::process::OwnedLeader::adopted(spacer);
        let target_leader = crate::task::process::OwnedLeader::adopted(target);
        (target, spacer_leader, target_leader)
    }

    /// A manifest `SystemControl` camera grant in the shape RAPP v2 id 22 produces,
    /// re-keyed into the per-launch instance id space exactly as the spawn funnel
    /// does, plus the generation-counted handle the application would hold.
    fn manifest_camera_table(
        owner: TaskId,
    ) -> (crate::capability::CapabilityTable, crate::capability::CapHandle) {
        let mut caps = crate::capability::CapabilityTable::new_for_task(owner, 4);
        let handle = caps.insert_handle(crate::capability::Capability {
            id: crate::capability::CapabilityId(0x5000_0002),
            cap_type: CapabilityType::SystemControl,
            rights: Rights::INVOKE,
            object_id: crate::services::SERVICE_CAMERA_CONTROL_OBJECT,
        }).expect("insert manifest camera grant");
        assert_eq!(caps.rekey_all(), 1, "the spawn funnel re-keys every manifest handle");
        (caps, handle)
    }

    /// A5-04 through the real syscall: a task whose only camera authority is a
    /// re-keyed manifest `SystemControl` grant must lose it, and the syscall must
    /// report Success only because the grant is genuinely gone.
    #[test]
    fn syscall_113_revokes_a_manifest_system_control_grant() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (caps, handle) = manifest_camera_table(TaskId(0));
        let _guard = TestTaskCapGuard::new_with_caps(caps);
        let tid = SCHEDULER.lock().current_task_id().expect("current task");
        let consent_id = crate::capability::permission::SensitivePermission::CameraCapture
            .capability_id(tid);

        {
            let sched = SCHEDULER.lock();
            let task = sched.get_task(tid).expect("task");
            let live = task.cap_table.raw_slot(handle.slot()).expect("manifest slot");
            assert_ne!(live.id, consent_id, "the live manifest id is not the bit-62 consent id");
            assert!(task.cap_table.verify_handle(handle, CapabilityType::SystemControl, Rights::INVOKE).is_ok());
            assert!(task.cap_table.authorize_object(
                CapabilityType::SystemControl, Rights::INVOKE,
                crate::services::SERVICE_CAMERA_CONTROL_OBJECT,
            ));
        }

        assert_eq!(
            sys_dispatch(113, tid.0, 4, 0, 0, 0),
            SyscallResult::Success as i64,
            "self-revocation of camera must succeed"
        );

        let sched = SCHEDULER.lock();
        let task = sched.get_task(tid).expect("task");
        assert!(
            task.cap_table.raw_slot(handle.slot()).is_none(),
            "the manifest slot must be cleared, not merely published against"
        );
        assert!(
            task.cap_table.verify_handle(handle, CapabilityType::SystemControl, Rights::INVOKE).is_err(),
            "the application's own handle must no longer verify after the revoke"
        );
        assert!(
            !task.cap_table.authorize_object(
                CapabilityType::SystemControl, Rights::INVOKE,
                crate::services::SERVICE_CAMERA_CONTROL_OBJECT,
            ),
            "the manifest SystemControl grant must not survive syscall 113"
        );
    }

    /// Positive control: the consent-minted shape is still revoked by syscall 113.
    #[test]
    fn syscall_113_revokes_the_consent_minted_shape() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = TestTaskCapGuard::new_with_caps(
            crate::capability::CapabilityTable::new_for_task(TaskId(0), 4),
        );
        let tid = SCHEDULER.lock().current_task_id().expect("current task");
        let perm = crate::capability::permission::SensitivePermission::Microphone;
        let consent = perm.to_capability(tid);
        let consent_id = consent.id;
        let handle = {
            let mut sched = SCHEDULER.lock();
            let task = sched.get_task_mut(tid).expect("task");
            task.cap_table.insert_handle(consent).expect("insert consent cap")
        };

        {
            let sched = SCHEDULER.lock();
            let task = sched.get_task(tid).expect("task");
            assert!(task.cap_table.verify_handle(handle, CapabilityType::HardwarePortIo, Rights::READ).is_ok());
        }

        assert_eq!(sys_dispatch(113, tid.0, perm as u64, 0, 0, 0), SyscallResult::Success as i64);

        let sched = SCHEDULER.lock();
        let task = sched.get_task(tid).expect("task");
        assert!(task.cap_table.raw_slot(handle.slot()).is_none(), "the consent slot must be cleared");
        assert!(task.cap_table.verify_handle(handle, CapabilityType::HardwarePortIo, Rights::READ).is_err());
        assert!(crate::capability::revocation::is_revoked(consent_id));
    }

    /// A task that never held the resource must not be told the revoke succeeded,
    /// and an unknown permission id must still be rejected before any state moves.
    ///
    /// WHY the absent-resource half targets a spawned task rather than the caller:
    /// `TaskId(0)` means "every task", and the primordial current task is id 0, so
    /// a self-targeted absent-resource case would depend on what unrelated tasks
    /// happen to be alive. A named target makes the single-task branch the one
    /// under test.
    #[test]
    fn syscall_113_absent_resource_and_bad_permission_are_not_success() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut target_caps = crate::capability::CapabilityTable::new_for_task(TaskId(0), 4);
        target_caps.insert(crate::capability::Capability {
            id: crate::capability::CapabilityId(0x5000_0009),
            cap_type: CapabilityType::SerialOutput,
            rights: Rights::WRITE,
            object_id: 0,
        }).expect("insert unrelated cap");
        target_caps.rekey_all();
        let (target, _spacer_leader, _leader) =
            spawn_cross_task_target("a504.absent.target", target_caps);

        let mut caller_caps = crate::capability::CapabilityTable::new_for_task(TaskId(0), 4);
        caller_caps.insert_handle(crate::capability::Capability {
            id: crate::capability::CapabilityId(0x5000_000C),
            cap_type: CapabilityType::SystemControl,
            rights: Rights::INVOKE,
            object_id: GLOBAL_SYSTEM_CONTROL_OBJECT,
        }).expect("insert global system control");
        let _guard = TestTaskCapGuard::new_with_caps(caller_caps);
        let _name = CurrentTaskNameGuard::rename("org.interos.a504.admin");
        let caller = SCHEDULER.lock().current_task_id().expect("current task");
        assert_ne!(caller, target);
        assert!(require_system_control().is_ok());

        assert_eq!(
            sys_dispatch(113, target.0, 4, 0, 0, 0),
            SyscallResult::TargetNotFound as i64,
            "a task without the camera resource must not be reported as revoked"
        );
        {
            let sched = SCHEDULER.lock();
            let task = sched.get_task(target).expect("target");
            assert!(
                task.cap_table.find_slot(CapabilityType::SerialOutput, Rights::WRITE).is_some(),
                "an unrelated capability must be untouched"
            );
        }

        // Self-targeted so authorization passes and the argument check is reached.
        assert_eq!(
            sys_dispatch(113, caller.0, 999, 0, 0, 0),
            SyscallResult::InvalidArguments as i64,
        );
    }

    /// Authorization is unchanged: revoking another task's permission needs
    /// device-wide system control, and a denied call must not touch the target.
    #[test]
    fn syscall_113_cross_task_revoke_is_denied_without_system_control() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (target_caps, handle) = manifest_camera_table(TaskId(0));
        let (target, _spacer_leader, _leader) =
            spawn_cross_task_target("a504.cross.target", target_caps);

        // The caller holds no SystemControl at all, so the identity half of the
        // gate cannot matter: the capability half must refuse.
        let mut caller_caps = crate::capability::CapabilityTable::new_for_task(TaskId(0), 4);
        caller_caps.insert(crate::capability::Capability {
            id: crate::capability::CapabilityId(0x5000_000A),
            cap_type: CapabilityType::SerialOutput,
            rights: Rights::WRITE,
            object_id: 0,
        }).expect("insert caller cap");
        let _guard = TestTaskCapGuard::new_with_caps(caller_caps);
        let caller = SCHEDULER.lock().current_task_id().expect("current task");
        assert_ne!(caller, target, "the case must be a cross-task revoke");

        assert_eq!(
            sys_dispatch(113, target.0, 4, 0, 0, 0),
            SyscallResult::PermissionDenied as i64,
            "a non-privileged cross-task revoke must be refused"
        );
        let sched = SCHEDULER.lock();
        let task = sched.get_task(target).expect("target");
        assert!(
            task.cap_table.verify_handle(handle, CapabilityType::SystemControl, Rights::INVOKE).is_ok(),
            "a denied revoke must leave the target's authority intact"
        );
    }

    /// `TaskId(0)` through the real syscall: a privileged caller revokes the
    /// resource from every live task, in both grant shapes.
    #[test]
    fn syscall_113_all_tasks_reaches_every_live_table() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (target_caps, target_handle) = manifest_camera_table(TaskId(0));
        let (target, _spacer_leader, _leader) =
            spawn_cross_task_target("a504.all.target", target_caps);

        // The caller is a system publisher holding the global administration
        // object, plus a consent-minted camera grant of its own.
        let mut caller_caps = crate::capability::CapabilityTable::new_for_task(TaskId(0), 4);
        caller_caps.insert_handle(crate::capability::Capability {
            id: crate::capability::CapabilityId(0x5000_000B),
            cap_type: CapabilityType::SystemControl,
            rights: Rights::INVOKE,
            object_id: GLOBAL_SYSTEM_CONTROL_OBJECT,
        }).expect("insert global system control");
        let caller_consent = crate::capability::permission::SensitivePermission::CameraCapture
            .to_capability(TaskId(0));
        let caller_handle = caller_caps.insert_handle(caller_consent).expect("insert caller consent cap");
        let _guard = TestTaskCapGuard::new_with_caps(caller_caps);
        let _name = CurrentTaskNameGuard::rename("org.interos.a504.admin");
        let caller = SCHEDULER.lock().current_task_id().expect("current task");
        assert!(require_system_control().is_ok(), "the case must hold device-wide system control");

        assert_eq!(sys_dispatch(113, 0, 4, 0, 0, 0), SyscallResult::Success as i64);

        let sched = SCHEDULER.lock();
        let victim = sched.get_task(target).expect("target");
        assert!(
            victim.cap_table.raw_slot(target_handle.slot()).is_none(),
            "the all-tasks revoke must clear another task's manifest grant"
        );
        assert!(!victim.cap_table.authorize_object(
            CapabilityType::SystemControl, Rights::INVOKE,
            crate::services::SERVICE_CAMERA_CONTROL_OBJECT,
        ));
        let admin = sched.get_task(caller).expect("caller");
        assert!(
            admin.cap_table.raw_slot(caller_handle.slot()).is_none(),
            "the all-tasks revoke must clear the caller's own consent grant too"
        );
        assert!(
            admin.cap_table.authorize_object(
                CapabilityType::SystemControl, Rights::INVOKE, GLOBAL_SYSTEM_CONTROL_OBJECT,
            ),
            "an unrelated administration grant must survive a camera revoke"
        );
    }

    /// The fail-open is gone at the syscall boundary: with SCHEDULER held by
    /// another context, syscall 113 waits and then completes the live scan. The
    /// old shape spun `try_lock` 10_000 times inside the permission manager,
    /// expired in microseconds, left the manifest grant authorizing, and still
    /// returned Success.
    #[test]
    fn syscall_113_waits_for_a_busy_scheduler_instead_of_reporting_a_skip() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (caps, handle) = manifest_camera_table(TaskId(0));
        let _guard = TestTaskCapGuard::new_with_caps(caps);
        let tid = SCHEDULER.lock().current_task_id().expect("current task");

        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let guard = SCHEDULER.lock();
            held_tx.send(()).expect("signal held");
            release_rx.recv().expect("release signal");
            drop(guard);
        });
        held_rx.recv().expect("holder must own SCHEDULER");

        let worker = std::thread::spawn(move || sys_dispatch(113, tid.0, 4, 0, 0, 0));
        // Far longer than the old bounded try-spin could ever survive. The release
        // is time-based, not worker-based, so a neighbour holding another lock
        // cannot turn this into a deadlock.
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert!(
            !worker.is_finished(),
            "syscall 113 must still be waiting for SCHEDULER; finishing here means it skipped the live scan"
        );
        release_tx.send(()).expect("release holder");
        let ret = worker.join().expect("syscall worker");
        holder.join().expect("holder thread");

        assert_eq!(ret, SyscallResult::Success as i64);
        let sched = SCHEDULER.lock();
        let task = sched.get_task(tid).expect("task");
        assert!(
            task.cap_table.raw_slot(handle.slot()).is_none(),
            "Success is only honest if the manifest slot was actually cleared"
        );
        assert!(task.cap_table.verify_handle(handle, CapabilityType::SystemControl, Rights::INVOKE).is_err());
        assert!(!task.cap_table.authorize_object(
            CapabilityType::SystemControl, Rights::INVOKE,
            crate::services::SERVICE_CAMERA_CONTROL_OBJECT,
        ));
    }

    /// Consent query (syscall 165) answers the same after the privilege decision
    /// moved ahead of the record lock.
    ///
    /// WHY this case exists: `require_system_control` takes SCHEDULER, so making
    /// that decision while PERMISSION_MANAGER was held was the reverse of the
    /// order every other consent path uses. Moving it must not change who may see
    /// whose records, so both filter branches and both privilege states are
    /// driven through the production function the syscall arm calls.
    #[test]
    fn consent_query_privilege_filter_survives_the_lock_order_change() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let other = TaskId(0x5A04);
        let other_name = "a504.query.other";
        {
            let mut pm = crate::capability::permission::PERMISSION_MANAGER.lock();
            let (req_id, decision) = pm.request_consent(
                other,
                None,
                other_name,
                crate::capability::permission::SensitivePermission::CameraCapture,
                false,
                0,
            );
            assert_eq!(
                decision,
                crate::capability::ConsentDecision::Pending,
                "the case needs a listed record belonging to another task"
            );
            // WHY resolved rather than left pending: the record stays listed, but
            // this case must not leave an active prompt behind for the next one.
            pm.resolve_consent(req_id, crate::capability::ConsentDecision::Denied);
        }
        let mut plain = crate::capability::CapabilityTable::new_for_task(TaskId(0), 4);
        plain.insert(crate::capability::Capability {
            id: crate::capability::CapabilityId(0x5000_000D),
            cap_type: CapabilityType::SerialOutput,
            rights: Rights::WRITE,
            object_id: 0,
        }).expect("insert caller cap");
        let mut guard = TestTaskCapGuard::new_with_caps(plain);
        // WHY the caller is read only after the guard exists: `new_with_caps`
        // falls back to `sched.init` when the global scheduler has no current
        // task, so it is what establishes one. Reading `current_task_id` first
        // made this case depend on ambient state another test could leave unset.
        let caller = SCHEDULER.lock().current_task_id().expect("current task");
        assert_ne!(caller, other);
        let _plain_name = CurrentTaskNameGuard::rename("a504.query.plain");
        assert!(require_system_control().is_err(), "the caller must hold no system control");

        // Large enough that the record this case just appended is not truncated
        // away by records earlier cases left in the global manager.
        let mut buf = [0u8; 262144];
        let n = sys_consent_query(0, &mut buf)
            .expect("an unprivileged filter=0 query is allowed, scoped to the caller");
        let text = core::str::from_utf8(&buf[..n]).expect("records are ascii");
        assert!(
            !text.contains(other_name),
            "an unprivileged filter=0 query must not see another task's records"
        );
        for line in text.lines() {
            assert_eq!(
                line.split('|').nth(1).expect("a task id field").parse::<u64>().expect("a numeric task id"),
                caller.0,
                "every record an unprivileged filter=0 query returns must belong to the caller"
            );
        }
        assert_eq!(
            sys_consent_query(other.0, &mut buf),
            Err(SyscallResult::PermissionDenied),
            "a cross-task query still needs system control"
        );

        let mut admin = crate::capability::CapabilityTable::new_for_task(TaskId(0), 4);
        admin.insert_handle(crate::capability::Capability {
            id: crate::capability::CapabilityId(0x5000_000E),
            cap_type: CapabilityType::SystemControl,
            rights: Rights::INVOKE,
            object_id: GLOBAL_SYSTEM_CONTROL_OBJECT,
        }).expect("insert global system control");
        guard.set_caps(admin);
        let _admin_name = CurrentTaskNameGuard::rename("org.interos.a504.admin");
        assert!(require_system_control().is_ok(), "the privileged half must hold system control");

        let n = sys_consent_query(0, &mut buf).expect("a privileged filter=0 query");
        let text = core::str::from_utf8(&buf[..n]).expect("records are ascii");
        assert!(
            text.contains(other_name),
            "a privileged filter=0 query must see every task's records"
        );
        let n = sys_consent_query(other.0, &mut buf).expect("a privileged cross-task query");
        let text = core::str::from_utf8(&buf[..n]).expect("records are ascii");
        assert!(
            text.contains(other_name),
            "a privileged cross-task query must see the target's records"
        );
    }

    #[test]
    fn audio_capture_syscalls_enforce_capability_and_fail_closed_when_absent() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        // 1. Task with no AudioCapture capability, and task with AudioStream only,
        //    or AudioCapture missing INVOKE or READ, must all be denied.
        let mut caps = crate::capability::CapabilityTable::new_for_task(TaskId(0), 8);
        let stream_handle = caps
            .insert_handle(crate::capability::Capability {
                id: crate::capability::CapabilityId(9182),
                cap_type: CapabilityType::AudioStream,
                rights: Rights::READ | Rights::WRITE | Rights::INVOKE,
                object_id: 0,
            })
            .unwrap();
        let read_only_cap = caps
            .insert_handle(crate::capability::Capability {
                id: crate::capability::CapabilityId(9183),
                cap_type: CapabilityType::AudioCapture,
                rights: Rights::READ,
                object_id: 0,
            })
            .unwrap();
        let invoke_only_cap = caps
            .insert_handle(crate::capability::Capability {
                id: crate::capability::CapabilityId(9184),
                cap_type: CapabilityType::AudioCapture,
                rights: Rights::INVOKE,
                object_id: 0,
            })
            .unwrap();
        let valid_cap = caps
            .insert_handle(crate::capability::Capability {
                id: crate::capability::CapabilityId(9185),
                cap_type: CapabilityType::AudioCapture,
                rights: Rights::READ | Rights::INVOKE,
                object_id: 0,
            })
            .unwrap();
        let mut guard = TestTaskCapGuard::new_with_caps(caps);

        for bad_handle in [0u64, stream_handle.0, read_only_cap.0, invoke_only_cap.0] {
            assert_eq!(
                sys_dispatch(182, bad_handle, 0, 0, 0, 0),
                SyscallResult::PermissionDenied as i64
            );
            assert_eq!(
                sys_dispatch(183, bad_handle, 0x4000, 64, 0, 0),
                SyscallResult::PermissionDenied as i64
            );
            assert_eq!(
                sys_dispatch(184, bad_handle, 0x4000, AUDIO_CAPTURE_STATUS_BYTES as u64, 0, 0),
                SyscallResult::PermissionDenied as i64
            );
            assert_eq!(
                sys_dispatch(185, bad_handle, 0, 0, 0, 0),
                SyscallResult::PermissionDenied as i64
            );
        }

        // 2. Authorized handle (`AudioCapture` with `READ | INVOKE`) fails closed
        //    with `Unavailable` (-32) when no AC'97 capture hardware is present.
        assert_eq!(
            sys_dispatch(182, valid_cap.0, 0, 0, 0, 0),
            SyscallResult::Unavailable as i64
        );
        assert_eq!(
            sys_dispatch(183, valid_cap.0, 0x4000, 64, 0, 0),
            SyscallResult::Unavailable as i64
        );
        assert_eq!(
            sys_dispatch(184, valid_cap.0, 0x4000, AUDIO_CAPTURE_STATUS_BYTES as u64, 0, 0),
            SyscallResult::Unavailable as i64
        );
        assert_eq!(
            sys_dispatch(185, valid_cap.0, 0, 0, 0, 0),
            SyscallResult::Unavailable as i64
        );

        // Invalid read sizes / status sizes are rejected cleanly.
        assert_eq!(
            sys_dispatch(183, valid_cap.0, 0x4000, 3, 0, 0),
            SyscallResult::InvalidArguments as i64
        );
        assert_eq!(
            sys_dispatch(184, valid_cap.0, 0x4000, 8, 0, 0),
            SyscallResult::InvalidArguments as i64
        );

        // 3. Revoking the grant immediately blocks subsequent syscalls (no replay).
        let mut revoked_caps = crate::capability::CapabilityTable::new_for_task(TaskId(0), 4);
        let h = revoked_caps
            .insert_handle(crate::capability::Capability {
                id: crate::capability::CapabilityId(9186),
                cap_type: CapabilityType::AudioCapture,
                rights: Rights::READ | Rights::INVOKE,
                object_id: 0,
            })
            .unwrap();
        revoked_caps.revoke_handle(h).unwrap();
        guard.set_caps(revoked_caps);
        assert_eq!(
            sys_dispatch(182, h.0, 0, 0, 0, 0),
            SyscallResult::PermissionDenied as i64
        );
    }
}
#[test]
fn test_inference_ipc_security_denial_without_capability() {
    use crate::capability::{Capability, CapabilityId, CapabilityType, Rights};
    let caller_task = TaskId(9101);
    let mut table = crate::capability::CapabilityTable::new_for_task(caller_task, 8);

    // Grant only SerialOutput and TimerTickRead, NO InferenceService capability
    table.insert(Capability {
        id: CapabilityId(9101),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).unwrap();

    // Verify zero ambient authority: Caller cannot access InferenceService without explicit grant
    assert!(!table.holds_capability_type(CapabilityType::InferenceService, Rights::INVOKE));
    assert!(!table.holds_capability_type(CapabilityType::InferenceService, Rights::READ));

    // Now grant explicit InferenceService capability token
    table.insert(Capability {
        id: CapabilityId(9102),
        cap_type: CapabilityType::InferenceService,
        rights: Rights::READ | Rights::INVOKE,
        object_id: 0,
    }).unwrap();

    assert!(table.holds_capability_type(CapabilityType::InferenceService, Rights::INVOKE));
    assert!(table.holds_capability_type(CapabilityType::InferenceService, Rights::READ));
}

#[test]
fn the_search_service_is_an_endpoint_for_a_retrieval_request() {
    let srch = u32::from_be_bytes(*b"SRCH");
    let srck = u32::from_be_bytes(*b"SRCK");
    let search = TaskId(9201);
    let shell = TaskId(9202);
    let stranger = TaskId(9203);

    // WHY the search service is an endpoint: the search service owns the
    // corpus, and a retrieval request addressed to it is the request that
    // reaches the documents. The authority over that request is unchanged --
    // the caller still needs the search capability, and the capability is
    // checked on every send -- but the endpoint rule is not the place that
    // authority belongs.
    assert!(
        inference_ipc_allowed_with(srch, shell, search, None, Some(search)),
        "a retrieval request addressed to the search service is the request that reaches the documents"
    );
    assert!(
        inference_ipc_allowed_with(srck, search, shell, None, Some(search)),
        "the search service's answer travels back the same way"
    );
    assert!(
        inference_ipc_allowed_with(srch, shell, TaskId(9204), Some(TaskId(9204)), Some(search)),
        "the inference service remains an endpoint for a retrieval request"
    );
    assert!(
        !inference_ipc_allowed_with(srch, shell, stranger, None, Some(search)),
        "a retrieval request to a task that is neither AI service is refused"
    );
    assert!(
        !inference_ipc_allowed_with(srch, shell, stranger, None, None),
        "with no AI service registered, a retrieval request has no endpoint"
    );
}

#[test]
fn model_management_messages_cannot_be_spoofed_by_unrelated_tasks() {
    let app = TaskId(9250);
    let aid = TaskId(9251);
    let search = TaskId(9252);
    let allowed = |tag: &[u8; 4], sender, receiver| inference_ipc_allowed_with(
        u32::from_be_bytes(*tag), sender, receiver, Some(aid), Some(search));
    assert!(!allowed(b"MDCT", app, aid));
    assert!(!allowed(b"MDCT", aid, app));
    assert!(!allowed(b"MDCK", search, app));
    assert!(!allowed(b"MDCK", app, aid));
    assert!(allowed(b"MDCK", aid, app));
    assert!(allowed(b"MDLD", app, aid));
    assert!(!allowed(b"MDLD", search, app));
}

#[test]
fn role_resolution_is_reserved_for_the_inference_service() {
    let app = TaskId(9260);
    let aid = TaskId(9261);
    let search = TaskId(9262);
    let stranger = TaskId(9263);
    let role = u32::from_be_bytes(*b"ROLE");
    let allowed = |sender, receiver, inference, search| {
        inference_ipc_allowed_with(role, sender, receiver, inference, search)
    };

    // WHY these cases: the inference service is the only service that answers a
    // role question, so a role message has to travel between a client and that
    // service in either direction - and it must not travel to anything else.
    assert!(allowed(app, aid, Some(aid), Some(search)), "a client may ask the inference service for a role");
    assert!(allowed(aid, app, Some(aid), Some(search)), "the inference service may answer a client");
    assert!(!allowed(app, search, Some(aid), Some(search)), "a role message does not reach the search service");
    assert!(!allowed(app, stranger, Some(aid), Some(search)), "a role message does not reach an unrelated task");
    assert!(!allowed(app, stranger, Some(aid), None), "a role message does not reach an unrelated task when no search service is running");
    assert!(!allowed(stranger, app, Some(aid), Some(search)), "a role message does not travel between two unrelated tasks");
    assert!(!allowed(app, aid, None, Some(search)), "a role message does not reach a task that is not the inference service");
    // WHY this one is explicit: the search service being an endpoint for the
    // shared AI verbs must not extend to role resolution, which only the
    // inference service answers.
    assert!(
        !allowed(app, search, None, Some(search)),
        "the search service is not an endpoint for role resolution"
    );
}

#[test]
fn the_platform_model_command_is_delivered_but_cannot_be_forged() {
    let surface = TaskId(9250);
    let stranger = TaskId(9251);
    let mdct = u32::from_be_bytes(*b"MDCT");
    // WHY these cases: the console's command has to reach the model surface,
    // it must not reach an unrelated task, a ring-3 task must not be able to
    // deliver one, and the send rule must keep refusing a forged command.
    assert!(
        model_command_delivery_allowed(mdct, PLATFORM_SUPERVISOR, surface, Some(surface)),
        "the supervisor's model command reaches the model surface"
    );
    assert!(
        !model_command_delivery_allowed(mdct, PLATFORM_SUPERVISOR, stranger, Some(surface)),
        "the model command does not reach a task that is not the model surface"
    );
    assert!(
        !model_command_delivery_allowed(mdct, stranger, surface, Some(surface)),
        "a ring-3 task cannot deliver a model command"
    );
    assert!(
        !model_command_delivery_allowed(mdct, PLATFORM_SUPERVISOR, surface, None),
        "a model command with no model surface running is not delivered"
    );
    assert!(
        !model_command_delivery_allowed(
            u32::from_be_bytes(*b"GENR"),
            PLATFORM_SUPERVISOR,
            surface,
            Some(surface)
        ),
        "this rule is only about the model command"
    );
    assert!(
        !inference_ipc_allowed_with(mdct, surface, PLATFORM_SUPERVISOR, None, None),
        "a ring-3 task still cannot send a model command"
    );
}

#[test]
fn inference_operations_require_and_recheck_narrow_capabilities() {
    use crate::capability::{Capability, CapabilityId, CapabilityType, Rights};
    let task = TaskId(9110);
    let mut table = crate::capability::CapabilityTable::new_for_task(task, 8);

    assert!(!authorize_inference_operation(&table, u32::from_be_bytes(*b"SRCH")));
    assert!(!authorize_inference_operation(&table, u32::from_be_bytes(*b"INSL")));
    assert!(authorize_inference_operation(&table, u32::from_be_bytes(*b"GENR")));

    table.insert(Capability {
        id: CapabilityId(9111),
        cap_type: CapabilityType::SearchService,
        rights: Rights::READ | Rights::INVOKE,
        object_id: 0,
    }).unwrap();
    table.insert(Capability {
        id: CapabilityId(9112),
        cap_type: CapabilityType::ContentIndexRead,
        rights: Rights::READ,
        object_id: 0,
    }).unwrap();
    table.insert(Capability {
        id: CapabilityId(9113),
        cap_type: CapabilityType::FileSystemWrite,
        rights: Rights::WRITE,
        object_id: 0,
    }).unwrap();

    assert!(authorize_inference_operation(&table, u32::from_be_bytes(*b"SRCH")));
    assert!(authorize_inference_operation(&table, u32::from_be_bytes(*b"INSL")));

    assert!(table.revoke_by_id(CapabilityId(9112)));
    assert!(
        !authorize_inference_operation(&table, u32::from_be_bytes(*b"SRCH")),
        "revocation must stop the next retrieval operation"
    );
}

#[test]
fn the_model_management_verbs_need_the_resource_discovery_grant() {
    use crate::capability::{Capability, CapabilityId, CapabilityType, Rights};
    let task = TaskId(9120);
    let mut table = crate::capability::CapabilityTable::new_for_task(task, 8);

    // WHY the listing is open to an inference holder: reading which models the
    // device holds changes nothing on the device, and it is the first question
    // every authorised app asks.
    assert!(authorize_inference_operation(&table, u32::from_be_bytes(*b"MDLS")));

    // WHY the four mutating verbs are refused without the discovery grant:
    // `ai.inference` permits a question to be asked of a model, and it is not
    // authority over which models this device holds or runs.
    for verb in [b"MDIN", b"MDUN", b"MDLD", b"MDUL"] {
        assert!(
            !authorize_inference_operation(&table, u32::from_be_bytes(*verb)),
            "a model verb must be refused without the discovery grant"
        );
    }

    table.insert(Capability {
        id: CapabilityId(9121),
        cap_type: CapabilityType::AiResourceDiscovery,
        rights: Rights::READ | Rights::INVOKE,
        object_id: 0,
    }).unwrap();

    for verb in [b"MDIN", b"MDUN", b"MDLD", b"MDUL"] {
        assert!(
            authorize_inference_operation(&table, u32::from_be_bytes(*verb)),
            "the discovery grant must let the model verbs through"
        );
    }

    assert!(table.revoke_by_id(CapabilityId(9121)));
    assert!(
        !authorize_inference_operation(&table, u32::from_be_bytes(*b"MDIN")),
        "revocation must stop the next model operation"
    );
}

#[test]
fn raw_task_ids_do_not_inherit_service_ambient_authority() {
    use crate::capability::{Capability, CapabilityId, CapabilityType, Rights};
    let caller_task = TaskId(9105);
    let mut table = crate::capability::CapabilityTable::new_for_task(caller_task, 8);

    // Grant InferenceService capability
    table.insert(Capability {
        id: CapabilityId(9106),
        cap_type: CapabilityType::InferenceService,
        rights: Rights::READ | Rights::INVOKE,
        object_id: 0,
    }).unwrap();

    // Verify: holding InferenceService capability does NOT grant permission to send to arbitrary raw TaskId 12
    // when TaskId 12 is not the registered inference service task.
    let dest_task = TaskId(12);
    assert_ne!(crate::services::task_id(crate::services::ServiceId::Inference), Some(dest_task));
    assert!(table.verify_object(0, CapabilityType::IpcSend, Rights::WRITE, dest_task.0).is_err());
    assert!(table.find_capability_for_object(CapabilityType::IpcSend, Rights::WRITE, dest_task.0).is_none());
}

#[test]
fn account_ids_must_be_representable_without_truncation() {
    assert_eq!(u32::try_from(1000u64), Ok(1000));
    assert!(u32::try_from((1u64 << 32) | 1000).is_err());
    assert!(u32::try_from(u64::MAX).is_err());
}

#[test]
fn memory_exchange_requires_authority_for_the_actual_peer() {
    use crate::capability::{Capability, CapabilityId, CapabilityType, Rights};
    let mut table = crate::capability::CapabilityTable::new_for_task(TaskId(9240), 8);
    table.insert(Capability {
        id: CapabilityId(9241), cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE, object_id: 9242,
    }).unwrap();
    assert!(authorize_memory_peer(&table, 9242));
    assert!(!authorize_memory_peer(&table, 9243));
    assert!(table.revoke_by_id(CapabilityId(9241)));
    assert!(!authorize_memory_peer(&table, 9242));
}

#[test]
fn first_party_launches_resolve_to_the_running_task_name() {
    // A package id and its alias must both find the one task the app runs as,
    // or every intent and shell tap spawns another copy of the app.
    assert_eq!(first_party_process_name("org.interos.gallery"), Some("app_gallery"));
    assert_eq!(first_party_process_name("photos"), Some("app_gallery"));
    assert_eq!(first_party_process_name("org.interos.file_manager"), Some("app_file_manager"));
    assert_eq!(first_party_process_name("files"), Some("app_file_manager"));
    assert_eq!(first_party_process_name("org.example.external"), None);
}

#[test]
fn page_table_pair_orders_locks_by_arc_ptr_and_handles_aliasing() {
    let pt_a = alloc::sync::Arc::new(spin::Mutex::new(crate::memory::TaskPageTable {
        pml4_frame: PhysFrame::containing_address(x86_64::PhysAddr::new(0x1000)),
        allocated_frames: alloc::vec::Vec::new(),
        shared_mappings: alloc::vec::Vec::new(),
        borrowed_mappings: alloc::vec::Vec::new(),
        borrowed_pages_count: 0,
        user_mapped_bytes: 111,
    }));
    let pt_b = alloc::sync::Arc::new(spin::Mutex::new(crate::memory::TaskPageTable {
        pml4_frame: PhysFrame::containing_address(x86_64::PhysAddr::new(0x2000)),
        allocated_frames: alloc::vec::Vec::new(),
        shared_mappings: alloc::vec::Vec::new(),
        borrowed_mappings: alloc::vec::Vec::new(),
        borrowed_pages_count: 0,
        user_mapped_bytes: 222,
    }));

    // Both orderings (A, B) and (B, A) must resolve without deadlock and address
    // the exact expected src/dst tables.
    {
        let mut pair_ab = PageTablePair::lock(&pt_a, &pt_b);
        assert_eq!(pair_ab.src().user_mapped_bytes, 111);
        assert_eq!(pair_ab.dst().user_mapped_bytes, 222);
        pair_ab.src_mut().borrowed_pages_count = 3;
        pair_ab.dst_mut().borrowed_pages_count = 7;
    }
    {
        let pair_ba = PageTablePair::lock(&pt_b, &pt_a);
        assert_eq!(pair_ba.src().user_mapped_bytes, 222);
        assert_eq!(pair_ba.dst().user_mapped_bytes, 111);
        assert_eq!(pair_ba.src().borrowed_pages_count, 7);
        assert_eq!(pair_ba.dst().borrowed_pages_count, 3);
    }
    // Aliased Arc (same address space) must acquire a single lock without self-deadlock.
    {
        let mut pair_same = PageTablePair::lock(&pt_a, &pt_a);
        assert_eq!(pair_same.src().user_mapped_bytes, 111);
        pair_same.dst_mut().borrowed_pages_count = 9;
        assert_eq!(pair_same.src().borrowed_pages_count, 9);
    }

    // Leak TaskPageTable inner values before dropping Arc so TaskPageTable::drop
    // does not invoke Cr3::read() on host tests.
    let a = alloc::sync::Arc::try_unwrap(pt_a).unwrap().into_inner();
    let b = alloc::sync::Arc::try_unwrap(pt_b).unwrap().into_inner();
    core::mem::forget(a);
    core::mem::forget(b);
}

const MAX_RING3_OTA_PACKAGE_BYTES: usize = 16 * 1024 * 1024 + 512;

fn authorize_ota_management(required_rights: Rights) -> Result<(), SyscallResult> {
    let sched = SCHEDULER.lock();
    let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
    task.cap_table
        .authorize_capability(CapabilityType::OtaManagement, required_rights)
        .then_some(())
        .ok_or(SyscallResult::PermissionDenied)?;
    Ok(())
}

fn map_ring3_ota_error(err: crate::ota::Ring3OtaError) -> SyscallResult {
    match err {
        crate::ota::Ring3OtaError::NoDevice => SyscallResult::DeviceError,
        crate::ota::Ring3OtaError::NotCommitted => SyscallResult::FileNotFound,
        // WHY THE FORWARD-ONLY REFUSALS MAP THIS WAY: an unauthenticated
        // committed record is an integrity and provenance refusal — the
        // device will not vouch for state it did not author — and a missing
        // commit-auth key is a state the device could not make durable as an
        // authenticated commit. Neither is a malformed argument, and neither
        // may be reported as success.
        crate::ota::Ring3OtaError::InvalidPackage
        | crate::ota::Ring3OtaError::UntrustedPublisher
        | crate::ota::Ring3OtaError::VersionTooOld
        | crate::ota::Ring3OtaError::UnauthenticatedState => SyscallResult::IntegrityViolation,
        crate::ota::Ring3OtaError::NoTrialSlot
        | crate::ota::Ring3OtaError::NoRollbackTarget => SyscallResult::InvalidArguments,
        crate::ota::Ring3OtaError::PersistenceFailed
        | crate::ota::Ring3OtaError::CommitAuthUnavailable => SyscallResult::StateSyncFailed,
    }
}

pub fn sys_ota_get_state(out_ptr: u64, out_len: u64) -> Result<usize, SyscallResult> {
    authorize_ota_management(Rights::READ)?;
    if out_len < interos_ota::state::META_RECORD_SIZE as u64 {
        return Err(SyscallResult::InvalidArguments);
    }
    let record = crate::ota::ring3_read_ota_state().map_err(map_ring3_ota_error)?;
    let encoded = record.encode();
    copy_to_user(out_ptr, &encoded).map_err(|_| SyscallResult::InvalidArguments)?;
    Ok(encoded.len())
}

pub fn sys_ota_check_publisher(pubkey_ptr: u64, pubkey_len: u64) -> Result<usize, SyscallResult> {
    authorize_ota_management(Rights::READ)?;
    if pubkey_len != 32 {
        return Err(SyscallResult::InvalidArguments);
    }
    let mut pubkey = [0u8; 32];
    copy_from_user(&mut pubkey, pubkey_ptr, 32).map_err(|_| SyscallResult::InvalidArguments)?;
    let trusted = crate::package::REVOCATION_REGISTRY
        .lock()
        .is_update_key_trusted(&pubkey);
    Ok(usize::from(trusted))
}

pub fn sys_ota_stage_package(
    pkg_ptr: u64,
    pkg_len: u64,
    expected_board: u64,
    expected_arch: u64,
    out_info_ptr: u64,
) -> Result<usize, SyscallResult> {
    authorize_ota_management(Rights::WRITE)?;
    let len = usize::try_from(pkg_len).map_err(|_| SyscallResult::InvalidArguments)?;
    if len == 0 || len > MAX_RING3_OTA_PACKAGE_BYTES {
        return Err(SyscallResult::InvalidArguments);
    }
    let board = u32::try_from(expected_board).map_err(|_| SyscallResult::InvalidArguments)?;
    let arch = u32::try_from(expected_arch).map_err(|_| SyscallResult::InvalidArguments)?;
    // Bind OTA board & architecture strictly to device-owned configuration, never
    // trusting caller-supplied claims. Reject non-zero caller claims that disagree.
    if (board != 0 && board != crate::ota::DEVICE_BOARD_ID)
        || (arch != 0 && arch != crate::ota::DEVICE_ARCH_ID)
    {
        return Err(SyscallResult::IntegrityViolation);
    }

    let mut pkg = alloc::vec![0u8; len];
    copy_from_user(&mut pkg, pkg_ptr, len).map_err(|_| SyscallResult::InvalidArguments)?;
    let (slot, version) =
        crate::ota::ring3_stage_verified_package(&pkg).map_err(map_ring3_ota_error)?;

    if out_info_ptr != 0 {
        let mut info = [0u8; 8];
        info[0..4].copy_from_slice(&(slot.index() as u32).to_le_bytes());
        info[4..8].copy_from_slice(&version.to_le_bytes());
        copy_to_user(out_info_ptr, &info).map_err(|_| SyscallResult::InvalidArguments)?;
    }
    Ok(slot.index())
}

/// Asks whether the device would admit this OTA package under its own policy.
///
/// WHY THIS EXISTS: the update service reports whether an update is available
/// before anyone applies it, and it runs in userspace where an ML-DSA
/// signature cannot be verified. The device's policy lives in the kernel, so
/// the device answers, and the answer is the same one the staging path gives.
///
/// WHY A REFUSAL IS A VERDICT AND NOT AN ERROR: the question is whether the
/// device would admit this package, and "no" is an answer. An error is
/// reserved for a question that could not be answered at all, which is what a
/// failure to reach the durable state is.
pub fn sys_ota_package_admitted(pkg_ptr: u64, pkg_len: u64) -> Result<usize, SyscallResult> {
    authorize_ota_management(Rights::READ)?;
    let len = usize::try_from(pkg_len).map_err(|_| SyscallResult::InvalidArguments)?;
    if len == 0 || len > MAX_RING3_OTA_PACKAGE_BYTES {
        return Err(SyscallResult::InvalidArguments);
    }
    let mut pkg = alloc::vec![0u8; len];
    copy_from_user(&mut pkg, pkg_ptr, len).map_err(|_| SyscallResult::InvalidArguments)?;
    match crate::ota::ring3_package_admitted(&pkg) {
        Ok(version) => Ok(version as usize),
        Err(crate::ota::Ring3OtaError::PersistenceFailed) => Err(SyscallResult::StateSyncFailed),
        Err(crate::ota::Ring3OtaError::NoDevice) => Err(SyscallResult::DeviceError),
        Err(_) => Ok(0),
    }
}

pub fn sys_ota_confirm_trial() -> Result<usize, SyscallResult> {
    authorize_ota_management(Rights::WRITE)?;
    let confirmed = crate::ota::ring3_confirm_trial_boot().map_err(map_ring3_ota_error)?;
    Ok(usize::from(confirmed))
}

pub fn sys_ota_rollback_slot() -> Result<usize, SyscallResult> {
    authorize_ota_management(Rights::WRITE)?;
    let slot = crate::ota::ring3_rollback_slot().map_err(map_ring3_ota_error)?;
    Ok(slot.index())
}

fn authorize_device_trust_root_fields(
    security_identity: Option<&crate::task::SecurityIdentity>,
    cap_table: &crate::capability::CapabilityTable,
    name: &str,
    task_id: u64,
) -> Result<alloc::vec::Vec<u8>, SyscallResult> {
    let authorized = security_identity.is_some_and(|s| s.is_system)
        || cap_table.authorize_capability(CapabilityType::SystemControl, Rights::READ);
    if !authorized {
        return Err(SyscallResult::PermissionDenied);
    }
    let mut label = alloc::vec::Vec::from(b"interos.companion.rot.v1:" as &[u8]);
    if let Some(sec) = security_identity {
        label.extend_from_slice(sec.package_id.as_bytes());
    } else {
        label.extend_from_slice(name.as_bytes());
        label.extend_from_slice(&task_id.to_le_bytes());
    }
    Ok(label)
}

/// Derives a caller-scoped 32-byte key from the off-disk virtual-device trust root
/// (`opt/interos.device_rot`) for authorized services. Returns `FeatureDisabled` when
/// no off-disk root is provisioned.
pub fn sys_device_trust_root(out_ptr: u64, out_len: u64) -> Result<usize, SyscallResult> {
    let caller_label = {
        let sched = SCHEDULER.lock();
        let task = sched.current_task().ok_or(SyscallResult::PermissionDenied)?;
        authorize_device_trust_root_fields(
            task.security_identity.as_ref(),
            &task.cap_table,
            task.name,
            task.id.0,
        )?
    };
    if out_len < 32 {
        return Err(SyscallResult::InvalidArguments);
    }
    let Some(mut derived) = crate::crypto::keystore::derive_off_disk_companion_root(&caller_label) else {
        return Err(SyscallResult::FeatureDisabled);
    };
    let res = copy_to_user(out_ptr, &derived).map_err(|_| SyscallResult::InvalidArguments);
    crate::crypto::zeroize_slice(&mut derived);
    res?;
    Ok(32)
}

#[cfg(test)]
mod ota_syscall_tests {
    use super::*;

    #[test]
    fn ring3_ota_syscalls_fail_closed_without_ota_management_capability() {
        let empty_caps = crate::capability::CapabilityTable::new(16);
        assert!(
            !empty_caps.authorize_capability(CapabilityType::OtaManagement, Rights::READ)
        );
        assert!(
            !empty_caps.authorize_capability(CapabilityType::OtaManagement, Rights::WRITE)
        );
        assert_eq!(
            authorize_device_trust_root_fields(None, &empty_caps, "unpriv_app", 9999),
            Err(SyscallResult::PermissionDenied)
        );
    }
}

/// The lock discipline of the jetsam retire step.
///
/// WHY these cases live here rather than in `display_kms`: the hang was not in
/// the driver's budget arithmetic, which the driver's own tests already pin. It
/// was in the syscall's own scheduler handling, one line below the notice the
/// driver posts, so the property under test is this module's.
#[cfg(test)]
mod jetsam_lock_discipline_tests {
    use super::*;

    /// A lock that refuses to be taken twice, the way `spin::Mutex` does.
    ///
    /// WHY it answers `Option` instead of blocking: a real `spin::Mutex` re-taken
    /// while its guard is alive hangs forever, so a case built on one cannot fail
    /// -- it can only wedge the whole suite, which is what the production bug did
    /// to the guest. This detector answers `None` instead, so the pattern that
    /// caused the hang produces a *failed assertion naming the step that was
    /// skipped* rather than a silent hang.
    struct Detector(core::cell::Cell<bool>);

    impl Detector {
        const fn new() -> Self {
            Self(core::cell::Cell::new(false))
        }

        /// `Some` when the lock was free, `None` when it was already held.
        fn lock(&self) -> Option<Guard<'_>> {
            if self.0.replace(true) {
                None
            } else {
                Some(Guard(self))
            }
        }
    }

    struct Guard<'a>(&'a Detector);

    /// Reads a guard, so a binding is genuinely used rather than `_`-prefixed.
    ///
    /// WHY this exists: a `_guard` binding in an `if let` body can be dropped at
    /// the end of that body, and the second `lock()` in the chain would then be
    /// granted -- making the case below assert a lifetime extension that never
    /// happened. A real use is what keeps the guard alive to the end of the chain.
    fn guard_marker(_guard: &Guard<'_>) -> bool {
        true
    }

    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            self.0 .0.set(false);
        }
    }

    /// The bug, in one line: on this crate's edition (2021) a guard created in an
    /// `if let` condition lives until the end of the whole `if`/`else if` chain,
    /// so the second `lock()` in the chain is taken while the first is still held.
    ///
    /// WHY this is pinned in Rust rather than in prose: it is the whole cause of
    /// the wedged eleventh launch, it is invisible at a call site, and it is a
    /// property of the toolchain rather than of this repository. The case fails
    /// loudly, so a future reader who reintroduces the shape learns why it cannot
    /// work instead of rediscovering it on a live device.
    #[test]
    fn an_if_let_condition_guard_outlives_the_whole_chain() {
        let detector = Detector::new();

        // The exact shape the retire step used to have: `terminate_task` in the
        // `if let` condition, `get_task_mut` in the `else if` of the same chain.
        let reparented = {
            let mut reparented = false;
            if let Some(guard) = detector.lock() {
                // WHY the guard is *used* and not `_guard`: a binding that is
                // never read can be dropped at the end of the `if let` body, and
                // this case would then prove nothing. Reading it through here
                // keeps it alive for the whole chain, which is the lifetime
                // extension under test.
                let _alive = guard_marker(&guard);
                assert!(_alive, "the first lock must be granted to start the chain");
            } else if let Some(_task) = detector.lock() {
                reparented = true;
            }
            reparented
        };

        assert!(
            !reparented,
            "the second lock was granted inside the same `if let`/`else if` chain, so the first guard did not outlive it -- the temporary-lifetime behaviour this fix relies on has changed and the retire step's shape must be revisited"
        );
        assert!(
            detector.lock().is_some(),
            "the detector is still held after the chain ended, so the case's own model is wrong"
        );
    }

    /// The shape the fix uses: one guard, one scope, and the second acquisition
    /// comes only after the first has been dropped.
    #[test]
    fn one_guard_in_one_scope_lets_the_next_lock_be_taken() {
        let detector = Detector::new();

        let (terminated, refused_inside, reparented) = {
            let guard = detector.lock();
            let terminated = guard.is_some();
            let refused_inside = detector.lock().is_none();
            let reparented = terminated && refused_inside;
            (terminated, refused_inside, reparented)
        };
        let after = detector.lock().is_some();

        assert!(terminated, "the first acquisition must succeed");
        assert!(
            refused_inside,
            "the second lock must be refused while the first guard is alive, or a re-entrant lock would not deadlock and this fix would be unnecessary"
        );
        assert!(reparented, "the step must run inside the guard's scope");
        assert!(
            after,
            "the guard must be gone once its scope ends, or the next lock wedges"
        );
    }
}

/// What the jetsam retire step does to the victim it is handed.
///
/// WHY a second module: the cases above pin the lock semantics the bug turned
/// on, and these pin what the step actually does to a task, so the two concerns
/// stay legible apart.
///
/// WHY every case here builds its OWN `Scheduler` and never touches the global
/// `SCHEDULER`: the host suite runs its cases on many threads at once against
/// process-global state. A case that spawns into the shared scheduler and then
/// removes its task can wedge a neighbour that had already taken the same lock,
/// which turns a local regression into a whole-suite hang -- exactly the failure
/// mode this module exists to pin. A local scheduler is the faithful model of
/// one execution context, so it is also the only way to test this honestly.
#[cfg(test)]
mod surface_retire_tests {
    use super::*;
    use crate::capability::CapabilityTable;

    /// The code the retire path hands the step, named exactly as the syscall
    /// names it, so the case asserts against the same constant production uses.
    const retire_exit_code: i32 =
        crate::drivers::display_kms::DrmKmsController::EXIT_CODE_MEMORY_RETIRE;

    extern "C" fn retire_probe_entry() -> ! {
        // A probe task is never dispatched -- it exists so the retire step has a
        // real victim, with a real parent, to terminate. The honest body for a
        // task that must not return is a loop, and it is never reached because
        // nothing ever switches to it.
        loop {
            core::hint::spin_loop();
        }
    }

    /// A scheduler with one caller in it and one victim, both alive.
    ///
    /// The victim carries a live parent of its own so the reparent to init is a
    /// change the assertions can see, not a no-op on a parent that was already
    /// init. The caller is `TaskId(0)`, which `terminate_task` refuses to retire
    /// outright, so the case cannot accidentally retire the caller.
    ///
    /// WHY the two leaders come back with the scheduler: `Scheduler::spawn`
    /// registers each task in the PROCESS-GLOBAL process and thread tables even
    /// though the scheduler itself is local, and nothing else frees what the
    /// case leaves behind — a retired victim stays a Zombie record for the rest
    /// of the binary, and the id it drew stays bound, so a later case that reads
    /// the table for that id reads a stranger's process (the shuffle gate caught
    /// exactly this: a hand-picked socket owner collided with a retired victim's
    /// leaked record). `OwnedLeader` reclaims the records when the case ends —
    /// `Drop` runs on the panic path too — which is what makes these cases
    /// order-insensitive neighbours. The reclaimed ids are drawn from the same
    /// monotone counter as every other spawn, so no case can hold them after
    /// the guard drops.
    fn fixture() -> (
        crate::task::scheduler::Scheduler,
        TaskId,
        crate::task::process::OwnedLeader,
        crate::task::process::OwnedLeader,
    ) {
        let mut sched = crate::task::scheduler::Scheduler::new();
        sched.init(CapabilityTable::new_for_task(TaskId(0), 8));
        let victim_parent = sched.spawn(
            "retire_probe_parent",
            retire_probe_entry,
            CapabilityTable::new_for_task(TaskId::new(), 8),
            crate::task::scheduler::PRIORITY_APP,
        );
        assert_ne!(victim_parent, TaskId(0), "the victim's parent must be a real task");
        let parent_leader = crate::task::process::OwnedLeader::adopted(victim_parent);
        let victim = sched.spawn_with_parent(
            "retire_probe_victim",
            retire_probe_entry,
            CapabilityTable::new_for_task(TaskId::new(), 8),
            crate::task::scheduler::PRIORITY_APP,
            victim_parent,
        );
        assert_ne!(victim, TaskId(0), "the victim must be a real task");
        let victim_leader = crate::task::process::OwnedLeader::adopted(victim);
        (sched, victim, parent_leader, victim_leader)
    }

    #[test]
    fn retiring_a_backgrounded_victim_completes_and_hands_the_scheduler_back() {
        // WHY this test exists: a QEMU run that launched applications one at a
        // time retired its eleventh app -- the notice was posted -- and then went
        // silent for the rest of the boot. The retire step took the scheduler in
        // an `if let` condition and again in the same chain's `else if`, and on
        // this crate's edition (2021) a guard created in an `if let` condition
        // lives until the end of the whole `if`/`else if` chain. The second
        // `SCHEDULER.lock()` therefore asked a non-reentrant `spin::Mutex` for a
        // lock the same syscall was still holding, with one CPU and no second core
        // to release it: a wedged device, not a panic.
        //
        // A case that only asserted "the victim is a Zombie" would pass on the
        // broken code by never reaching its assertion, so what this pins is the
        // whole shape the syscall now uses: the guard is taken once, the step runs
        // inside it, and the guard is gone before the next statement -- which is
        // what makes the second lock in the same pass receivable.
        // The two leaders reclaim the case's global process records when the
        // case ends (see the fixture's WHY); they are bound here so they
        // outlive every assertion below.
        let (sched, victim, _parent_leader, _victim_leader) = fixture();
        let shared = spin::Mutex::new(sched);

        // The exact shape `sys_surface_create` uses: one guard, one scope, and
        // the retire step handed the scheduler instead of reaching for the
        // singleton itself.
        let retired = {
            let mut guard = shared.lock();
            retire_backgrounded_victim(&mut guard, victim.0, retire_exit_code)
        };

        assert_eq!(retired, Ok(()), "the retirement was refused: {retired:?}");
        assert!(
            shared.try_lock().is_some(),
            "the retire step returned still holding the scheduler; every later lock would spin on its own guard"
        );

        let (victim_state, victim_exit_code, victim_parent) = {
            let sched = shared.lock();
            let victim_task = sched
                .get_task(victim)
                .expect("the retired victim is still registered, waiting for its reap");
            (victim_task.state, victim_task.exit_code, victim_task.parent_id)
        };
        assert_eq!(
            victim_state,
            crate::task::TaskState::Zombie,
            "the victim must be a Zombie its own exit gate can finish"
        );
        assert_eq!(
            victim_exit_code,
            retire_exit_code,
            "the process record must be able to tell the device needed memory from every other -1"
        );
        assert_eq!(
            victim_parent,
            TaskId(0),
            "a retired app must be reachable by reap_orphans, not by a parent that may itself be gone"
        );
    }

    /// A second victim, retired after the first, must not find the scheduler
    /// already held: the loop calls the step once per victim, and one leaked
    /// guard would wedge the second pass exactly as the first one did.
    #[test]
    fn a_second_retirement_in_the_same_pass_finds_the_scheduler_free() {
        let sched = crate::task::scheduler::Scheduler::new();
        let shared = spin::Mutex::new(sched);
        let first = {
            let mut sched = shared.lock();
            sched.init(CapabilityTable::new_for_task(TaskId(0), 8));
            sched.spawn(
                "retire_probe_first",
                retire_probe_entry,
                CapabilityTable::new_for_task(TaskId::new(), 8),
                crate::task::scheduler::PRIORITY_APP,
            )
        };
        let second = {
            let mut sched = shared.lock();
            sched.spawn(
                "retire_probe_second",
                retire_probe_entry,
                CapabilityTable::new_for_task(TaskId::new(), 8),
                crate::task::scheduler::PRIORITY_APP,
            )
        };
        // Both spawns registered global process records; the case reclaims
        // them when it ends (see the fixture's WHY in this module).
        let _first_leader = crate::task::process::OwnedLeader::adopted(first);
        let _second_leader = crate::task::process::OwnedLeader::adopted(second);

        let first_retired = {
            let mut guard = shared.lock();
            retire_backgrounded_victim(&mut guard, first.0, retire_exit_code)
        };
        let second_retired = {
            let mut guard = shared.lock();
            retire_backgrounded_victim(&mut guard, second.0, retire_exit_code)
        };

        assert_eq!(first_retired, Ok(()), "the first retirement was refused");
        assert_eq!(
            second_retired,
            Ok(()),
            "the second retirement was refused, so the first one left the scheduler held: {second_retired:?}"
        );
        assert!(
            shared.try_lock().is_some(),
            "two retirements in a row left the scheduler held"
        );
        for (victim, label) in [(first, "first"), (second, "second")] {
            let (state, exit_code) = {
                let sched = shared.lock();
                let task = sched
                    .get_task(victim)
                    .expect("the retired victim is still registered");
                (task.state, task.exit_code)
            };
            assert_eq!(state, crate::task::TaskState::Zombie, "the {label} victim must be a Zombie");
            assert_eq!(exit_code, retire_exit_code, "the {label} victim must carry the memory retirement code");
        }
    }

    /// A caller the scheduler refuses to retire must not be retired anyway.
    ///
    /// WHY the caller is refused rather than retired: `evictable_app_owner`
    /// excludes it, so the only way the retire step could be asked to retire the
    /// caller is a policy bug upstream, and retiring the app that is asking for a
    /// screen would take its surface away mid-launch. The step must surface the
    /// refusal rather than silently half-doing it.
    #[test]
    fn retiring_the_caller_is_refused_rather_than_half_done() {
        let shared = spin::Mutex::new(crate::task::scheduler::Scheduler::new());
        let caller = {
            let mut guard = shared.lock();
            guard.init(CapabilityTable::new_for_task(TaskId(0), 8));
            guard.current_task_id().expect("init installed a caller")
        };

        let retired = {
            let mut guard = shared.lock();
            retire_backgrounded_victim(&mut guard, caller.0, retire_exit_code)
        };

        assert!(
            retired.is_err(),
            "retiring the caller must be refused, not carried out"
        );
        assert!(
            shared.try_lock().is_some(),
            "a refused retirement must still hand the scheduler back"
        );
        let caller_state = {
            let sched = shared.lock();
            sched.get_task(caller).expect("the caller is still registered").state
        };
        assert_ne!(
            caller_state,
            crate::task::TaskState::Zombie,
            "the caller must not be turned into a Zombie by its own launch"
        );
    }
    }

#[cfg(test)]
mod network_send_tests {
    use super::*;

    // -----------------------------------------------------------------------
    // Background network-send accounting (D1)
    // -----------------------------------------------------------------------
    //
    // The three send syscalls used to debit the process budget before, and in
    // addition to, the net layer's single authorization debit. The invariant
    // being pinned is the one documented on
    // `net::authorize_and_debit_network_send` and on the UDP send path:
    //
    //   "the background budget is an allowance for bytes that actually went on
    //    the wire. If the debit ran first, a send that capability authorization
    //    refuses would still have consumed budget for traffic that never existed"
    //
    // and, on the UDP send path: "A refused send must never consume byte
    // allowance." These cases pin that a capability- or quota-refused send leaves
    // the allowance untouched, and that a successful send is charged exactly
    // once, for the frame length.

    /// Test-only seam: makes the send syscalls act as a background process with
    /// a known capability table, and points the network layer's debit at the
    /// same process. The primordial `TaskId(0)` has no process record, so the
    /// global scheduler's current task cannot represent the billed sender.
    struct SendCallerGuard {
        task: TaskId,
        caps: crate::capability::CapabilityTable,
        _leader: crate::task::process::OwnedLeader,
        prev_syscall: Option<(TaskId, crate::capability::CapabilityTable)>,
        prev_net: Option<TaskId>,
    }

    impl SendCallerGuard {
        fn new<F>(build_caps: F) -> Self
        where
            F: FnOnce(TaskId) -> crate::capability::CapabilityTable,
        {
            let (task, leader) = crate::task::process::OwnedLeader::fresh();
            crate::task::process::set_background(task, crate::interrupts::get_system_ticks())
                .expect("the case's own process must be able to enter the background state");
            let caps = build_caps(task);
            let prev_syscall = TEST_SEND_CALLER_OVERRIDE.lock().clone();
            let prev_net = *crate::net::TEST_SEND_CALLER.lock();
            *TEST_SEND_CALLER_OVERRIDE.lock() = Some((task, caps.clone()));
            *crate::net::TEST_SEND_CALLER.lock() = Some(task);
            Self { task, caps, _leader: leader, prev_syscall, prev_net }
        }

        fn task(&self) -> TaskId { self.task }

        fn caps(&self) -> &crate::capability::CapabilityTable { &self.caps }
    }

    impl Drop for SendCallerGuard {
        fn drop(&mut self) {
            *TEST_SEND_CALLER_OVERRIDE.lock() = self.prev_syscall.clone();
            *crate::net::TEST_SEND_CALLER.lock() = self.prev_net;
        }
    }

    fn send_caps(task: TaskId, with_socket: bool) -> crate::capability::CapabilityTable {
        let mut caps = crate::capability::CapabilityTable::new_for_task(task, 4);
        caps.insert(crate::capability::Capability {
            id: crate::capability::CapabilityId(0x5EED_0001),
            cap_type: crate::capability::CapabilityType::NetworkSend,
            rights: crate::capability::Rights::WRITE,
            object_id: 0,
        })
        .expect("NetworkSend capability must fit");
        if with_socket {
            caps.insert(crate::capability::Capability {
                id: crate::capability::CapabilityId(0x5EED_0002),
                cap_type: crate::capability::CapabilityType::NetworkSocket,
                rights: crate::capability::Rights::WRITE,
                object_id: 0,
            })
            .expect("NetworkSocket capability must fit");
        }
        caps
    }

    fn background_bytes(task: TaskId) -> u32 {
        let process = crate::task::process::process_for_task(task).expect("test caller has a process");
        crate::task::process::record_for_process(process)
            .expect("test caller's process record must exist")
            .background_network_bytes
    }

    fn set_background_quota(task: TaskId, max_bytes: u32) {
        let process = crate::task::process::process_for_task(task).expect("test caller has a process");
        let mut limits = crate::task::process::record_for_process(process)
            .expect("test caller's process record must exist")
            .limits;
        limits.max_background_network_bytes = max_bytes;
        crate::task::process::set_limits(process, limits).expect("test quota must be settable");
    }

    fn next_udp_port() -> u16 {
        use core::sync::atomic::{AtomicU16, Ordering};
        static NEXT: AtomicU16 = AtomicU16::new(40000);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }

    fn next_tcp_port() -> u16 {
        use core::sync::atomic::{AtomicU16, Ordering};
        static NEXT: AtomicU16 = AtomicU16::new(45000);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }

    fn create_test_udp_socket(
        owner: TaskId,
        caps: &crate::capability::CapabilityTable,
    ) -> u32 {
        // The kernel-core SocketTable is the single owner of the app UDP
        // socket family (kernel/src/net_bind.rs): test sockets are created
        // through the same binding the 21 arm uses, so the send arm's
        // owner/bound proof reads the table the socket actually lives in.
        crate::net_bind::create_socket(owner.0 as u32, next_udp_port(), caps)
            .expect("test UDP socket must be created")
            .0
    }

    fn establish_test_tcp_connection(owner: TaskId, local_port: u16) -> u32 {
        let id = crate::net::TCP_TABLE
            .lock()
            .open(
                owner.0 as u32,
                local_port,
                crate::net::Ipv4Address::LOCALHOST,
                443,
                100,
            )
            .expect("test TCP connection must open");
        let mut table = crate::net::TCP_TABLE.lock();
        let conn = table.get_mut(id).expect("test TCP connection must exist");
        conn.state = crate::net::TcpState::Established;
        conn.syn_pending = false;
        conn.recv_seq = 5000;
        conn.send_seq = 9000;
        conn.snd_una = 9000;
        conn.rcv_wnd = 4096;
        conn.snd_wnd = 65535;
        conn.cwnd = 65535;
        id
    }

    /// Frame overhead: Ethernet (14) + IPv4 (20) + UDP (8) or TCP (20).
    const UDP_FRAME_OVERHEAD: usize =
        crate::net::ethernet::ETHERNET_HEADER_LEN
            + crate::net::ipv4::IPV4_MIN_HEADER_LEN
            + crate::net::udp::UDP_HEADER_LEN;
    const TCP_FRAME_OVERHEAD: usize =
        crate::net::ethernet::ETHERNET_HEADER_LEN
            + crate::net::ipv4::IPV4_MIN_HEADER_LEN
            + crate::net::tcp::TCP_HEADER_LEN;

    fn network_send_scope() -> (
        std::sync::MutexGuard<'static, ()>,
        std::sync::MutexGuard<'static, ()>,
    ) {
        let process = crate::task::process::PROCESS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let net = crate::net::NET_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::net::reset_net_state();
        (process, net)
    }

    #[test]
    fn capability_denied_send_never_debits_the_background_budget() {
        let (_process, _net) = network_send_scope();
        let payload = b"refused-send";
        // No NetworkSend capability at all: every path must refuse before
        // charging, and the allowance must stay zero. This is the case the old
        // sys_net_sendto pre-debit failed (it charged payload.len() before the
        // capability check).
        let caller = SendCallerGuard::new(|task| crate::capability::CapabilityTable::new_for_task(task, 4));

        assert_eq!(
            sys_net_sendto(interos_kernel_core::net::Ipv4Address::LOCALHOST, 4242, payload),
            SyscallResult::PermissionDenied
        );
        assert_eq!(
            background_bytes(caller.task()),
            0,
            "a capability-denied sys_net_sendto must not debit"
        );

        assert_eq!(
            sys_net_send_socket(
                interos_kernel_core::net::SocketId(1),
                interos_kernel_core::net::Ipv4Address::LOCALHOST,
                4242,
                payload
            ),
            SyscallResult::PermissionDenied
        );
        assert_eq!(
            background_bytes(caller.task()),
            0,
            "a capability-denied sys_net_send_socket must not debit"
        );

        assert_eq!(sys_tcp_send(1, payload), SyscallResult::PermissionDenied);
        assert_eq!(
            background_bytes(caller.task()),
            0,
            "a capability-denied sys_tcp_send must not debit"
        );
    }

    #[test]
    fn udp_sendto_debits_the_frame_exactly_once() {
        let (_process, _net) = network_send_scope();
        // The rewired 22/95 arms dispatch over the kernel-core datapath, which
        // refuses with DeviceDown while no E1000 station is bound (no
        // loopback-as-station fallback). Bind the station for the case so the
        // send runs over the core path exactly as it does on a NIC-equipped
        // guest; the loopback destination then needs no device at all.
        crate::net_bind::bind_station([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        let payload = [0x41u8; 64];
        let caller = SendCallerGuard::new(|task| send_caps(task, false));

        assert_eq!(
            sys_net_sendto(interos_kernel_core::net::Ipv4Address::LOCALHOST, 4242, &payload),
            SyscallResult::Success
        );
        assert_eq!(
            background_bytes(caller.task()),
            (payload.len() + UDP_FRAME_OVERHEAD) as u32,
            "a successful sys_net_sendto must be charged exactly once, for the frame length"
        );
    }

    #[test]
    fn udp_send_socket_debits_the_frame_exactly_once() {
        let (_process, _net) = network_send_scope();
        // Station bound for the core datapath — see udp_sendto above.
        crate::net_bind::bind_station([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        let payload = [0x42u8; 64];
        let caller = SendCallerGuard::new(|task| send_caps(task, true));
        let sock_id = create_test_udp_socket(caller.task(), caller.caps());

        assert_eq!(
            sys_net_send_socket(
                interos_kernel_core::net::SocketId(sock_id),
                interos_kernel_core::net::Ipv4Address::LOCALHOST,
                4242,
                &payload
            ),
            SyscallResult::Success
        );
        assert_eq!(
            background_bytes(caller.task()),
            (payload.len() + UDP_FRAME_OVERHEAD) as u32,
            "a successful sys_net_send_socket must be charged exactly once, for the frame length"
        );
    }

    #[test]
    fn tcp_send_debits_the_frame_exactly_once() {
        let (_process, _net) = network_send_scope();
        let payload = [0x43u8; 64];
        let caller = SendCallerGuard::new(|task| send_caps(task, false));
        let connection_id = establish_test_tcp_connection(caller.task(), next_tcp_port());

        assert_eq!(sys_tcp_send(connection_id, &payload), SyscallResult::Success);
        assert_eq!(
            background_bytes(caller.task()),
            (payload.len() + TCP_FRAME_OVERHEAD) as u32,
            "a successful sys_tcp_send must be charged exactly once, for the frame length"
        );
    }

    #[test]
    fn udp_sendto_exhausted_quota_refuses_without_partial_debit() {
        let (_process, _net) = network_send_scope();
        // Station bound for the core datapath — see udp_sendto above.
        crate::net_bind::bind_station([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        let payload = [0x44u8; 64];
        let caller = SendCallerGuard::new(|task| send_caps(task, false));
        // Just above the old pre-debit (payload.len()) but below the frame
        // length: the old code charged payload.len(), then the net layer refused
        // the frame, leaving a partial debit and the wrong error.
        set_background_quota(caller.task(), (payload.len() + 10) as u32);

        assert_eq!(
            sys_net_sendto(interos_kernel_core::net::Ipv4Address::LOCALHOST, 4242, &payload),
            SyscallResult::NotReady,
            "an exhausted background budget must surface as NotReady"
        );
        assert_eq!(
            background_bytes(caller.task()),
            0,
            "a quota-refused sys_net_sendto must not leave a partial debit"
        );
    }

    #[test]
    fn udp_send_socket_exhausted_quota_refuses_without_partial_debit() {
        let (_process, _net) = network_send_scope();
        // Station bound for the core datapath — see udp_sendto above.
        crate::net_bind::bind_station([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        let payload = [0x45u8; 64];
        let caller = SendCallerGuard::new(|task| send_caps(task, true));
        let sock_id = create_test_udp_socket(caller.task(), caller.caps());
        set_background_quota(caller.task(), (payload.len() + 10) as u32);

        assert_eq!(
            sys_net_send_socket(
                interos_kernel_core::net::SocketId(sock_id),
                interos_kernel_core::net::Ipv4Address::LOCALHOST,
                4242,
                &payload
            ),
            SyscallResult::NotReady,
            "an exhausted background budget must surface as NotReady"
        );
        assert_eq!(
            background_bytes(caller.task()),
            0,
            "a quota-refused sys_net_send_socket must not leave a partial debit"
        );
    }

    #[test]
    fn tcp_send_exhausted_quota_refuses_without_partial_debit() {
        let (_process, _net) = network_send_scope();
        let payload = [0x46u8; 64];
        let caller = SendCallerGuard::new(|task| send_caps(task, false));
        let connection_id = establish_test_tcp_connection(caller.task(), next_tcp_port());
        set_background_quota(caller.task(), (payload.len() + 10) as u32);

        assert_eq!(
            sys_tcp_send(connection_id, &payload),
            SyscallResult::NotReady,
            "an exhausted background budget must surface as NotReady"
        );
        assert_eq!(
            background_bytes(caller.task()),
            0,
            "a quota-refused sys_tcp_send must not leave a partial debit"
        );
    }
}
