// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

#![no_std]

//! Inter OS Userspace Standard Library (interos-std)
//!
//! Provides safe, ergonomic Rust bindings for Inter OS hardware fast system calls
//! (`syscall` instruction) executing in Ring 3 User Mode.

pub mod ai;
pub mod app;
pub mod appmcp;
pub mod audio;
pub mod companion;
pub mod calendar;
pub mod content;
pub mod design;
pub mod flac;
pub mod mp3;
pub mod resample;
pub mod font;
pub mod font_fhd;
pub mod heap;
pub mod image;
pub mod vp8;
pub mod settings;
pub mod wav;
pub mod engine;
pub mod webview;
pub mod crypto;
pub mod keystore;
pub mod tls;
pub mod android;

// WHY std under test only: the guest build of this crate is `#![no_std]` and must
// stay that way, but the unit tests want `Vec` and the other collections to
// build scratch surfaces. This is compiled only for `cargo test`, never for the
// bare-metal target, so it adds nothing to the image.
#[cfg(test)]
extern crate std;
pub mod service;
pub mod compositor {
    pub const MAGIC: [u8; 4] = *b"ICMP";
    pub const VERSION: u8 = 1;
    pub const MSG_TYPE: u32 = 0x434F_4D50;
    pub const HEADER_SIZE: usize = 40;

    #[repr(u8)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Op {
        CreateSurface = 1,
        WritePixels = 2,
        SetGeometry = 3,
        DestroySurface = 4,
        Commit = 5,
        Focus = 6,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Request {
        pub op: Op,
        pub surface_id: u32,
        pub width: u32,
        pub height: u32,
        pub x: i32,
        pub y: i32,
        pub z_order: u32,
        pub visible: bool,
        pub pixel_offset: u32,
    }

    impl Request {
        pub fn encode(&self, out: &mut [u8]) -> Result<usize, ()> {
            if out.len() < HEADER_SIZE {
                return Err(());
            }
            out[..HEADER_SIZE].fill(0);
            out[..4].copy_from_slice(&MAGIC);
            out[4] = VERSION;
            out[5] = self.op as u8;
            out[8..12].copy_from_slice(&self.surface_id.to_le_bytes());
            out[12..16].copy_from_slice(&self.width.to_le_bytes());
            out[16..20].copy_from_slice(&self.height.to_le_bytes());
            out[20..24].copy_from_slice(&self.pixel_offset.to_le_bytes());
            out[24..28].copy_from_slice(&self.x.to_le_bytes());
            out[28..32].copy_from_slice(&self.y.to_le_bytes());
            out[32..36].copy_from_slice(&self.z_order.to_le_bytes());
            out[36] = self.visible as u8;
            Ok(HEADER_SIZE)
        }
    }
}

/// The capability-slot argument reserved in the syscall ABI.
///
/// WHY it is reserved: a capability slot is a *position* in the task's
/// capability table, and the position depends on the order the kernel
/// inserted the capabilities in. The kernel therefore authorises by
/// capability *type* and ignores this argument, which is what
/// `PackageRegistry` already did. Making the caller name a slot made every
/// caller responsible for its own table layout: the launcher passed slot 0
/// while its `FileSystemRead` capability sat at slot 3, and the call was
/// refused with nothing on screen to say why.
pub const RESERVED_CAP_SLOT: u64 = 0;

/// Well-known system call identifiers matching the Inter OS microkernel.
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
    BlockRead = 13,
    VerifyPackage = 14,
    FsSync = 125,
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
    SettingsGet = 82,
    SettingsSet = 83,
    StorageQuery = 84,
    FsList = 85,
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
    NetCloseSocket = 96,
    TcpSend = 97,
    TcpRecv = 98,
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
    /// The shared document index and the system-wide intent registry.
    ContentIndexQuery = 140,
    ContentIndexRefresh = 141,
    IntentResolve = 142,
    IntentList = 143,
    IntentDispatch = 144,
    IntentPending = 145,
    /// Reads another client's display surface, scaled, into the caller's
    /// buffer.
    ///
    /// WHY it is its own number and not an extension of `SurfaceWrite`: reading
    /// a *running* app's pixels is a different authority from writing your
    /// own, and the platform's own kernel shell has no framebuffer-grab call
    /// at all -- the recents screen had to draw a picture it never received.
    /// The call is authorised by the `SurfaceCapture` capability, so "who may
    /// see another app's screen" is a capability decision rather than a
    /// property of the caller.
    SurfaceCapture = 134,
    MemoryTelemetry = 135,
    TaskEnumerate = 136,
    /// AC'97 PCM output. Authorised by `CapabilityType::AudioStream`; WRITE
    /// covers open/write/close and READ covers status.
    AudioStreamOpen = 146,
    AudioStreamWrite = 147,
    AudioStreamStatus = 148,
    AudioStreamClose = 149,
    /// Resolves a capability the caller already holds to its generation-counted
    /// handle. It grants nothing; it only names an existing slot and generation.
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
    /// How many TLS trust anchors the operator installed on this device.
    TlsTrustCount = 162,
    /// Reads one installed TLS trust anchor's DER into the caller's buffer.
    TlsTrustRead = 163,
    /// Reads bytes from a named position of an open file, leaving its cursor.
    FsReadAt = 164,
    /// Queries active and pending consent requests from the Permission Manager.
    ConsentQuery = 165,
    /// Asks the kernel whether the SENDER of an IPC message genuinely holds the
    /// capability a tool request claims, resolved by generation-counted handle
    /// in the sender's own capability table.
    ///
    /// WHY the receiver cannot answer this itself: `cap_handle != 0` is a claim
    /// any integer satisfies, and only the kernel can read another task's
    /// table. The receiver supplies the `sender` TaskId the IPC router stamped
    /// on the message, which the calling app cannot forge.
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
    /// Stores or appends candidate unverified artifact bytes into the kernel candidate artifact store.
    CandidateArtifactStore = 171,
    /// Reads candidate unverified artifact bytes for coordinator inspection and verification.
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
    /// path (`CapabilityType::TlsTrustProvision`, `Rights::WRITE`). WHY 190: the
    /// next free number above the whole declared table, so no existing ABI
    /// number moves. The console verbs that used to be the only provisioning
    /// door are compiled out of production images; these syscalls are the
    /// capability-gated door present in every build.
    TlsTrustProvisionInstall = 190,
    /// Withdraws a TLS trust anchor through the same capability gate.
    TlsTrustProvisionRevoke = 191,
}

// -----------------------------------------------------------------------------
// Low-Level Fast System Call Wrappers (Multi-Architecture: AMD64, AArch64 & RISC-V 64)
//
// WHY every wrapper also names the argument registers it does not use and puts
// zero in them: the kernel reads a1..a6 whenever it likes, and some of them pick
// their behaviour from a trailing argument -- NotificationQuery answers with a
// count when a3 and a4 are zero and writes a3 for a4 bytes otherwise. A `syscall2`
// that left rdx and r10 alone therefore hands the kernel whatever the calling code
// happened to leave in them, and a stale non-zero pair is an address and a length
// no caller agreed to pass. Zeroing the rest makes a wrapper's arity the whole of
// what the kernel can see.
// -----------------------------------------------------------------------------

#[inline(always)]
pub unsafe fn syscall0(num: SyscallNumber) -> i64 {
    let ret: i64;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "syscall",
        in("rax") num as u64,
        in("rdi") 0u64,
        in("rsi") 0u64,
        in("rdx") 0u64,
        in("r10") 0u64,
        in("r8") 0u64,
        in("r9") 0u64,
        lateout("rax") ret,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "svc #0",
        in("x8") num as u64,
        in("x0") 0u64,
        in("x1") 0u64,
        in("x2") 0u64,
        in("x3") 0u64,
        in("x4") 0u64,
        in("x5") 0u64,
        lateout("x0") ret,
        options(nostack)
    );
    #[cfg(target_arch = "riscv64")]
    core::arch::asm!(
        "ecall",
        in("a7") num as u64,
        in("a0") 0u64,
        in("a1") 0u64,
        in("a2") 0u64,
        in("a3") 0u64,
        in("a4") 0u64,
        in("a5") 0u64,
        lateout("a0") ret,
        options(nostack)
    );
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )))]
    {
        let _ = num;
        ret = 0;
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall1(num: SyscallNumber, a1: u64) -> i64 {
    let ret: i64;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "syscall",
        in("rax") num as u64,
        in("rdi") a1,
        in("rsi") 0u64,
        in("rdx") 0u64,
        in("r10") 0u64,
        in("r8") 0u64,
        in("r9") 0u64,
        lateout("rax") ret,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "svc #0",
        in("x8") num as u64,
        in("x0") a1,
        in("x1") 0u64,
        in("x2") 0u64,
        in("x3") 0u64,
        in("x4") 0u64,
        in("x5") 0u64,
        lateout("x0") ret,
        options(nostack)
    );
    #[cfg(target_arch = "riscv64")]
    core::arch::asm!(
        "ecall",
        in("a7") num as u64,
        in("a0") a1,
        in("a1") 0u64,
        in("a2") 0u64,
        in("a3") 0u64,
        in("a4") 0u64,
        in("a5") 0u64,
        lateout("a0") ret,
        options(nostack)
    );
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )))]
    {
        let _ = (num, a1);
        ret = 0;
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall2(num: SyscallNumber, a1: u64, a2: u64) -> i64 {
    let ret: i64;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "syscall",
        in("rax") num as u64,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") 0u64,
        in("r10") 0u64,
        in("r8") 0u64,
        in("r9") 0u64,
        lateout("rax") ret,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "svc #0",
        in("x8") num as u64,
        in("x0") a1,
        in("x1") a2,
        in("x2") 0u64,
        in("x3") 0u64,
        in("x4") 0u64,
        in("x5") 0u64,
        lateout("x0") ret,
        options(nostack)
    );
    #[cfg(target_arch = "riscv64")]
    core::arch::asm!(
        "ecall",
        in("a7") num as u64,
        in("a0") a1,
        in("a1") a2,
        in("a2") 0u64,
        in("a3") 0u64,
        in("a4") 0u64,
        in("a5") 0u64,
        lateout("a0") ret,
        options(nostack)
    );
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )))]
    {
        let _ = (num, a1, a2);
        ret = 0;
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall3(num: SyscallNumber, a1: u64, a2: u64, a3: u64) -> i64 {
    let ret: i64;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "syscall",
        in("rax") num as u64,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        in("r10") 0u64,
        in("r8") 0u64,
        in("r9") 0u64,
        lateout("rax") ret,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "svc #0",
        in("x8") num as u64,
        in("x0") a1,
        in("x1") a2,
        in("x2") a3,
        in("x3") 0u64,
        in("x4") 0u64,
        in("x5") 0u64,
        lateout("x0") ret,
        options(nostack)
    );
    #[cfg(target_arch = "riscv64")]
    core::arch::asm!(
        "ecall",
        in("a7") num as u64,
        in("a0") a1,
        in("a1") a2,
        in("a2") a3,
        in("a3") 0u64,
        in("a4") 0u64,
        in("a5") 0u64,
        lateout("a0") ret,
        options(nostack)
    );
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )))]
    {
        let _ = (num, a1, a2, a3);
        ret = 0;
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall4(num: SyscallNumber, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    let ret: i64;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "syscall",
        in("rax") num as u64,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        in("r10") a4,
        in("r8") 0u64,
        in("r9") 0u64,
        lateout("rax") ret,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "svc #0",
        in("x8") num as u64,
        in("x0") a1,
        in("x1") a2,
        in("x2") a3,
        in("x3") a4,
        in("x4") 0u64,
        in("x5") 0u64,
        lateout("x0") ret,
        options(nostack)
    );
    #[cfg(target_arch = "riscv64")]
    core::arch::asm!(
        "ecall",
        in("a7") num as u64,
        in("a0") a1,
        in("a1") a2,
        in("a2") a3,
        in("a3") a4,
        in("a4") 0u64,
        in("a5") 0u64,
        lateout("a0") ret,
        options(nostack)
    );
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )))]
    {
        let _ = (num, a1, a2, a3, a4);
        ret = 0;
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall5(num: SyscallNumber, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    let ret: i64;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "syscall",
        in("rax") num as u64,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        in("r10") a4,
        in("r8") a5,
        in("r9") 0u64,
        lateout("rax") ret,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "svc #0",
        in("x8") num as u64,
        in("x0") a1,
        in("x1") a2,
        in("x2") a3,
        in("x3") a4,
        in("x4") a5,
        in("x5") 0u64,
        lateout("x0") ret,
        options(nostack)
    );
    #[cfg(target_arch = "riscv64")]
    core::arch::asm!(
        "ecall",
        in("a7") num as u64,
        in("a0") a1,
        in("a1") a2,
        in("a2") a3,
        in("a3") a4,
        in("a4") a5,
        in("a5") 0u64,
        lateout("a0") ret,
        options(nostack)
    );
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )))]
    {
        let _ = (num, a1, a2, a3, a4, a5);
        ret = 0;
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall6(
    num: SyscallNumber,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    a6: u64,
) -> i64 {
    let ret: i64;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "syscall",
        in("rax") num as u64,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        in("r10") a4,
        in("r8") a5,
        in("r9") a6,
        lateout("rax") ret,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "svc #0",
        in("x8") num as u64,
        in("x0") a1,
        in("x1") a2,
        in("x2") a3,
        in("x3") a4,
        in("x4") a5,
        in("x5") a6,
        lateout("x0") ret,
        options(nostack)
    );
    #[cfg(target_arch = "riscv64")]
    core::arch::asm!(
        "ecall",
        in("a7") num as u64,
        in("a0") a1,
        in("a1") a2,
        in("a2") a3,
        in("a3") a4,
        in("a4") a5,
        in("a5") a6,
        lateout("a0") ret,
        options(nostack)
    );
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )))]
    {
        let _ = (num, a1, a2, a3, a4, a5, a6);
        ret = 0;
    }
    ret
}

// -----------------------------------------------------------------------------
// High-Level Safe Userspace APIs
// -----------------------------------------------------------------------------

/// Yields the remainder of the task's time slice to the scheduler.
#[inline(always)]
pub fn yield_now() {
    unsafe { syscall0(SyscallNumber::Yield) };
}

/// Terminates the current userspace task.
#[inline(always)]
pub fn exit() -> ! {
    exit_with_code(0);
}

/// Terminates the current userspace task with a specific exit status code.
#[inline(always)]
pub fn exit_with_code(code: i32) -> ! {
    unsafe { syscall1(SyscallNumber::ExitWithCode, code as u64) };
    loop {}
}

/// Waits for a child process to terminate and reaps its exit code.
/// Returns Ok(()) on successful reap, or Err(code) on failure or when child is still running.
#[inline(always)]
pub fn waitpid(child_id: u64) -> Result<(), i64> {
    let ret = unsafe { syscall1(SyscallNumber::WaitPid, child_id) };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Emits a diagnostic log string through the kernel serial console.
/// Requires the caller to hold a `SerialOutput` capability in `cap_slot`.
pub fn log(msg: &str) -> Result<(), i64> {
    let ret = unsafe {
        syscall3(
            SyscallNumber::Log,
            RESERVED_CAP_SLOT,
            msg.as_ptr() as u64,
            msg.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Queries the hardware timer ticks since boot.
/// Requires the caller to hold a `TimerTickRead` capability in `cap_slot`.
/// Launches a signed trusted system-service RAPP after kernel verification.
pub fn service_package_launch(path: &str) -> Result<u64, i64> {
    let ret = unsafe {
        syscall3(
            SyscallNumber::ServicePackageLaunch,
            RESERVED_CAP_SLOT,
            path.as_ptr() as u64,
            path.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as u64)
    } else {
        Err(ret)
    }
}

pub fn get_ticks() -> Result<u64, i64> {
    let ret = unsafe { syscall1(SyscallNumber::GetTicks, RESERVED_CAP_SLOT) };
    if ret >= 0 {
        Ok(ret as u64)
    } else {
        Err(ret)
    }
}

/// Queries the task identifier assigned by the kernel scheduler.
pub fn get_task_id() -> u64 {
    unsafe { syscall0(SyscallNumber::GetTaskId) as u64 }
}

/// Maximum payload bytes for high-speed microkernel scalar IPC.
pub const IPC_MAX_PAYLOAD: usize = 64;

/// Transmits a message through zero-trust IPC.
pub fn ipc_send(
    target_task_id: u64,
    msg_type: u32,
    payload: &[u8],
) -> Result<(), i64> {
    if payload.len() > IPC_MAX_PAYLOAD {
        return Err(-3);
    }
    let ret = unsafe {
        syscall5(
            SyscallNumber::IpcSend,
            RESERVED_CAP_SLOT,
            target_task_id,
            msg_type as u64,
            payload.as_ptr() as u64,
            payload.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Receives a message from the task IPC mailbox.
pub fn ipc_recv(out_buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall3(
            SyscallNumber::IpcRecv,
            RESERVED_CAP_SLOT,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Ergonomic logging helper module matching application templates.
pub mod log {
    pub fn init(_pkg: &str) {}
    pub fn info(msg: &str) {
        let _ = crate::log(msg);
    }
    pub fn warn(msg: &str) {
        let _ = crate::log(msg);
    }
    pub fn error(msg: &str) {
        let _ = crate::log(msg);
    }
}

/// Sovereign IPC Subsystem and High-Assurance Memory-Message Facilities.
pub mod ipc;

/// Creates and binds a UDP socket to a port.
pub fn net_socket(port: u16) -> Result<u32, i64> {
    let ret = unsafe { syscall1(SyscallNumber::NetSocket, port as u64) };
    if ret >= 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

/// Transmits a UDP packet over the network stack.
pub fn net_sendto(dst_ip: [u8; 4], dst_port: u16, payload: &[u8]) -> Result<(), i64> {
    let ip_u32 = u32::from_be_bytes(dst_ip) as u64;
    let ret = unsafe {
        syscall4(
            SyscallNumber::NetSendTo,
            ip_u32,
            dst_port as u64,
            payload.as_ptr() as u64,
            payload.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Receives a packet from a UDP socket.
/// Drives the userspace network service receive path.
pub fn net_send_socket(
    socket_id: u32,
    dst_ip: [u8; 4],
    dst_port: u16,
    payload: &[u8],
) -> Result<(), i64> {
    let ip = u32::from_be_bytes(dst_ip) as u64;
    let ret = unsafe {
        syscall5(
            SyscallNumber::NetSendSocket,
            socket_id as u64,
            ip,
            dst_port as u64,
            payload.as_ptr() as u64,
            payload.len() as u64,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Closes a UDP socket owned by the current task.
pub fn net_close_socket(socket_id: u32) -> Result<(), i64> {
    let ret = unsafe { syscall1(SyscallNumber::NetCloseSocket, socket_id as u64) };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

pub fn tcp_send(connection_id: u32, payload: &[u8]) -> Result<(), i64> {
    let r = unsafe {
        syscall3(
            SyscallNumber::TcpSend,
            connection_id as u64,
            payload.as_ptr() as u64,
            payload.len() as u64,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(r)
    }
}
pub fn tcp_recv(connection_id: u32, out: &mut [u8]) -> Result<usize, i64> {
    let r = unsafe {
        syscall3(
            SyscallNumber::TcpRecv,
            connection_id as u64,
            out.as_mut_ptr() as u64,
            out.len() as u64,
        )
    };
    if r >= 0 {
        Ok(r as usize)
    } else {
        Err(r)
    }
}
pub fn tcp_close(connection_id: u32) -> Result<(), i64> {
    let ret = unsafe { syscall1(SyscallNumber::TcpClose, connection_id as u64) };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

pub fn tcp_connect(dst_ip: [u8; 4], dst_port: u16, local_port: u16, seq: u32) -> Result<u32, i64> {
    let ip = u32::from_be_bytes(dst_ip) as u64;
    let ret = unsafe {
        syscall4(
            SyscallNumber::TcpConnect,
            ip,
            dst_port as u64,
            local_port as u64,
            seq as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

/// Resolves an IPv4 hostname through the capability-governed system DNS service.
pub fn dns_resolve(host: &str) -> Result<[u8; 4], i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::DnsResolve,
            host.as_ptr() as u64,
            host.len() as u64,
        )
    };
    if ret >= 0 {
        Ok((ret as u32).to_be_bytes())
    } else {
        Err(ret)
    }
}

pub fn network_poll() -> Result<usize, i64> {
    let ret = unsafe { syscall0(SyscallNumber::NetworkPoll) };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

pub fn net_recvfrom(sock_id: u32, out_buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall3(
            SyscallNumber::NetRecvFrom,
            sock_id as u64,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Queries hardware battery, thermals, and throttling status.
pub fn resource_query() -> (u8, u8, bool) {
    let mut battery = 0u8;
    let mut temp = 0u8;
    let mut throttling = false;
    unsafe {
        syscall3(
            SyscallNumber::ResourceQuery,
            &mut battery as *mut u8 as u64,
            &mut temp as *mut u8 as u64,
            &mut throttling as *mut bool as u64,
        );
    }
    (battery, temp, throttling)
}

/// Pre-flight package audit for a marketplace package.
/// Returns the pre-flight verdict: 1 = RequiresConsent (run the full verify
/// path), 2 = BlockedForbidden (revoked). 0 = Approved and 3 = SignatureInvalid
/// are results of the full verification path, not this call.
/// WHY this audit never returns 0 or 3: it receives only the package id, not
/// the bytes, so it cannot verify the signature or publisher trust. It returns
/// 1 (RequiresConsent) for a non-revoked id -- the caller must run the full
/// verify path before installing -- and 2 (BlockedForbidden) for a revoked id.
/// `Approved`/`SignatureInvalid` are results of the full verification path.
pub fn package_audit(pkg_id: &str) -> Result<u32, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::PackageAudit,
            pkg_id.as_ptr() as u64,
            pkg_id.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

/// Installs a verified marketplace package onto persistent storage.
/// Requires the caller to hold a `FileSystemWrite` capability in `cap_slot`.
pub fn package_install(pkg_id: &str, user_consent: bool) -> Result<(), i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::PackageInstall,
            RESERVED_CAP_SLOT,
            pkg_id.as_ptr() as u64,
            pkg_id.len() as u64,
            user_consent as u64,
        )
    };
    if ret >= 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Rolls back a first-party package registry activation transaction.
pub fn package_rollback(pkg_id: &str, user_consent: bool) -> Result<(), i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::PackageRollback,
            RESERVED_CAP_SLOT,
            pkg_id.as_ptr() as u64,
            pkg_id.len() as u64,
            user_consent as u64,
        )
    };
    if ret >= 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Reads the live compositor window registry.
pub fn window_list(out_buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::WindowList,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Reads the kernel package lifecycle registry. Requires FileSystemRead capability in cap_slot.
pub fn package_registry(out_buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall3(
            SyscallNumber::PackageRegistry,
            RESERVED_CAP_SLOT,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Verifies a signed `.rapp` package on disk and writes its manifest summary.
///
/// The summary is a newline-terminated, pipe-delimited line in the same shape
/// `package_registry` and `fs_list` produce, so one parser reads all three:
/// `package_id|major.minor.patch|payload_len`.
///
/// WHY a summary and not a verdict flag: verification either runs and the kernel
/// reports `IntegrityViolation`, or it does not and the caller sees a specific
/// error. An `Ok` here means the file's magic, digest, signature, publisher
/// trust and revocation state all passed, which is exactly what an installer
/// needs to decide whether to offer the install.
///
/// Requires the `FileSystemRead` capability in `cap_slot`.
pub fn verify_package(path: &str, out_buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall5(
            SyscallNumber::VerifyPackage,
            RESERVED_CAP_SLOT,
            path.as_ptr() as u64,
            path.len() as u64,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Submits WebAssembly bytecode to the kernel for execution.
///
/// WHY this always refuses instead of pretending: the kernel's `WasmExecute`
/// verb has no implementation behind it. There is no wasm binary decoder in
/// `kernel/src/wasm/` (its `WasmModule` is built in code, one function at a
/// time, not decoded from a `\0asm` module), no kernel-side VM instance store to
/// hold a submitted module between calls, and no `WasmExecute` capability in this
/// architecture's capability table to gate execution with. So the kernel answers
/// `FeatureDisabled`, and this wrapper returns it rather than manufacturing an
/// `Ok` that would have a live guest believe bytecode ran.
///
/// Calling it is honest reporting, not a supported path; a caller that wants to
/// run bytecode has to wait for the decoder, the instance store and the
/// capability described at the kernel arm.
pub fn wasm_execute(_module: &[u8], _export: &str) -> Result<(), i64> {
    Err(-19)
}

/// Queries active mobile SoC platform parameters into `out_buf` JSON string.
pub fn hal_query_platform(out_buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::HalQueryPlatform,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Queries the active mobile CPU DVFS power governor (0=Perf, 1=Powersave, 2=Interactive, 3=Schedutil).
pub fn power_get_governor() -> Result<u32, i64> {
    let ret = unsafe { syscall2(SyscallNumber::PowerGovernor, 0, 0) };
    if ret >= 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

/// Changes the active mobile CPU DVFS power governor.
pub fn power_set_governor(governor_id: u8) -> Result<(), i64> {
    let ret = unsafe { syscall2(SyscallNumber::PowerGovernor, 1, governor_id as u64) };
    if ret >= 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Queries the active cellular modem and SIM status into `out_buf` JSON string.
pub fn telephony_query(out_buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::TelephonyQuery,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Fills `out_buf` with cryptographically secure random bytes from the hardware TRNG.
///
/// WHY the result must not be ignored: the read needs the `crypto.entropy`
/// capability, which the kernel grants per app rather than through a manifest,
/// so an ungranted caller is refused. A refused read leaves the buffer at
/// whatever it was initialised to, and a record sealed with that is not sealed.
pub fn get_random(out_buf: &mut [u8]) -> Result<usize, i64> {
    #[cfg(any(test, not(target_os = "none")))]
    {
        static SEED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0x8543_2198_7654_3210);
        for byte in out_buf.iter_mut() {
            let mut x = SEED.fetch_add(0x9E37_79B9_7F4A_7C15, core::sync::atomic::Ordering::Relaxed);
            x ^= x >> 30;
            x = x.wrapping_mul(0xbf58476d1ce4e5b9);
            x ^= x >> 27;
            x = x.wrapping_mul(0x94d049bb133111eb);
            x ^= x >> 31;
            *byte = (x & 0xFF) as u8;
            if *byte == 0 {
                *byte = 0xA5;
            }
        }
        Ok(out_buf.len())
    }
    #[cfg(all(not(test), target_os = "none"))]
    {
        let ret = unsafe {
            syscall2(
                SyscallNumber::GetRandom,
                out_buf.as_mut_ptr() as u64,
                out_buf.len() as u64,
            )
        };
        if ret >= 0 {
            Ok(ret as usize)
        } else {
            Err(ret)
        }
    }
}

/// The largest anchor a client can read, which is the kernel's own anchor limit.
///
/// WHY repeated here rather than imported: kernel and userspace do not share a
/// crate, so the two numbers are pinned across the boundary by
/// `tests/test_tls_trust_contract.py` rather than by the compiler.
///
/// WHY 2048: a public root has to fit -- ISRG Root X1, which anchors every
/// Let's Encrypt chain, measures 1391 bytes. The client holds this table in
/// static storage, so the cost is `TLS_TRUST_MAX_ANCHORS` of these buffers, not a
/// heap the constrained apps do not have.
pub const TLS_TRUST_ANCHOR_BYTES: usize = 2048;

/// How many anchors the device can hand out, which is the kernel's store size.
pub const TLS_TRUST_MAX_ANCHORS: usize = 4;

/// Asks the kernel how many TLS trust anchors this device's operator installed.
///
/// WHY the count is worth a syscall: a client about to verify a chain has to tell
/// "this device holds no anchor" apart from "this device holds one and the peer's
/// key is not it". Those are different answers to give a person, and without the
/// count the first is invisible.
pub fn tls_trust_count() -> Result<usize, i64> {
    let ret = unsafe { syscall1(SyscallNumber::TlsTrustCount, 0) };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Reads the anchor at `position` into `out_buf`, returning its length.
///
/// WHY the buffer has to be able to hold a whole anchor: the kernel refuses to
/// hand back a truncated certificate instead of a shorter one, because half a DER
/// would fail to parse and the failure would be blamed on the peer.
///
/// WHY the result must not be ignored: reading an anchor needs the
/// `tls.trust.read` capability, which the kernel grants per built-in app rather
/// than through a manifest, so an ungranted caller is refused and its buffer is
/// left as it was.
pub fn tls_trust_read(position: usize, out_buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall3(
            SyscallNumber::TlsTrustRead,
            position as u64,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Triggers a mobile haptic touch feedback click via PC Speaker.
pub fn audio_haptic_click() -> Result<(), i64> {
    let ret = unsafe { syscall2(SyscallNumber::AudioControl, 0, 0) };
    if ret >= 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Plays a smartphone notification chime.
pub fn audio_notification_chime() -> Result<(), i64> {
    let ret = unsafe { syscall2(SyscallNumber::AudioControl, 1, 0) };
    if ret >= 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Plays a custom frequency audio tone in Hertz.
pub fn audio_play_tone(freq_hz: u32) -> Result<(), i64> {
    let ret = unsafe { syscall2(SyscallNumber::AudioControl, 2, freq_hz as u64) };
    if ret >= 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Stops any active audio tone.
pub fn audio_silence() -> Result<(), i64> {
    let ret = unsafe { syscall2(SyscallNumber::AudioControl, 3, 0) };
    if ret >= 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Derives an application-isolated 32-byte cryptographic key from hardware key slot.
pub fn keystore_derive(slot_index: u32, out_buf: &mut [u8; 32]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall3(
            SyscallNumber::KeystoreDerive,
            slot_index as u64,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Queries mobile hardware sensor telemetry (orientation, 3-axis accel, ambient lux, proximity).
pub fn sensor_read(out: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::SensorRead,
            out.as_mut_ptr() as u64,
            out.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Controls the authoritative virtual-smartphone power path.
/// 0=restart, 1=power off, 2=toggle display, 3=volume up, 4=volume down, 5=display state.
pub fn device_power(action: u32) -> Result<u32, i64> { let ret = unsafe { syscall1(SyscallNumber::DevicePower, action as u64) }; if ret >= 0 { Ok(ret as u32) } else { Err(ret) } }

/// Queries mobile battery fuel gauge telemetry (voltage, SoC %, capacity, charging status).
pub fn audio_query_volume() -> Result<u32, i64> {
    let ret = unsafe { syscall2(SyscallNumber::AudioControl, 8, 0) };
    if ret >= 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

/// Sets the guest audio manager's master volume and returns the applied value.
pub fn audio_set_volume(volume_percent: u32) -> Result<u32, i64> {
    let ret = unsafe { syscall2(SyscallNumber::AudioControl, 7, volume_percent.min(100) as u64) };
    if ret >= 0 { Ok(ret as u32) } else { Err(ret) }
}

/// Packed format word meaning "the controller's native format": 48 kHz,
/// stereo, 16-bit. This is the only format the kernel's AC'97 path accepts.
pub const AUDIO_STREAM_FORMAT_NATIVE: u64 = 0;

/// Size of the status record written by [`audio_stream_status`].
pub const AUDIO_STREAM_STATUS_BYTES: usize = 40;

/// Honest snapshot of the PCM output path.
///
/// The flags say whether a card answered and whether a batch is running. The
/// counters are what the kernel moved (`frames_written`, `frames_consumed`,
/// `queued_frames`) or observed (`underruns`), not an estimate of what the
/// speaker produced.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AudioStreamStatus {
    pub device_present: bool,
    pub device_running: bool,
    pub stream_open: bool,
    pub frames_written: u64,
    pub frames_consumed: u64,
    pub queued_frames: u64,
    pub underruns: u32,
    pub capacity_frames: u32,
    pub sample_rate: u32,
}

/// Opens the AC'97 PCM output stream and returns its id.
///
/// `cap_handle` is the generation-counted `AudioStream` handle from
/// [`capability_handle`]`(cap_type::AUDIO_STREAM, 0)`; the kernel refuses the
/// call without it. `format` is [`AUDIO_STREAM_FORMAT_NATIVE`] (0) or a word
/// packing the rate in bits 0..16, channel count in bits 16..24 and bit depth
/// in bits 24..32. Only 48 kHz stereo 16-bit is accepted by the current driver.
pub fn audio_stream_open(cap_handle: u64, format: u64) -> Result<u32, i64> {
    let ret = unsafe { syscall2(SyscallNumber::AudioStreamOpen, cap_handle, format) };
    if ret >= 0 { Ok(ret as u32) } else { Err(ret) }
}

/// Enqueues interleaved 16-bit stereo PCM frames through `cap_handle`.
///
/// The slice length must be a whole number of 4-byte frames. Returns the
/// number of bytes accepted, which is short when the bounded ring filled.
pub fn audio_stream_write(cap_handle: u64, pcm: &[u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall3(
            SyscallNumber::AudioStreamWrite,
            cap_handle,
            pcm.as_ptr() as u64,
            pcm.len() as u64,
        )
    };
    if ret >= 0 { Ok(ret as usize) } else { Err(ret) }
}

/// Polls the controller and returns the measured stream state.
pub fn audio_stream_status(cap_handle: u64) -> Result<AudioStreamStatus, i64> {
    let mut record = [0u8; AUDIO_STREAM_STATUS_BYTES];
    let ret = unsafe {
        syscall3(
            SyscallNumber::AudioStreamStatus,
            cap_handle,
            record.as_mut_ptr() as u64,
            record.len() as u64,
        )
    };
    if ret < 0 {
        return Err(ret);
    }
    if ret as usize != AUDIO_STREAM_STATUS_BYTES {
        return Err(-3); // InvalidArguments: a short record cannot be decoded.
    }
    let read_u32 = |at: usize| {
        let mut bytes = [0u8; 4];
        bytes.copy_from_slice(&record[at..at + 4]);
        u32::from_le_bytes(bytes)
    };
    let read_u64 = |at: usize| {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&record[at..at + 8]);
        u64::from_le_bytes(bytes)
    };
    let flags = read_u32(28);
    Ok(AudioStreamStatus {
        device_present: flags & (1 << 0) != 0,
        device_running: flags & (1 << 1) != 0,
        stream_open: flags & (1 << 2) != 0,
        frames_written: read_u64(0),
        frames_consumed: read_u64(8),
        queued_frames: read_u64(16),
        underruns: read_u32(24),
        capacity_frames: read_u32(32),
        sample_rate: read_u32(36),
    })
}

/// Stops the controller and drops the PCM stream.
pub fn audio_stream_close(cap_handle: u64) -> Result<(), i64> {
    let ret = unsafe { syscall1(SyscallNumber::AudioStreamClose, cap_handle) };
    if ret >= 0 { Ok(()) } else { Err(ret) }
}

/// Packed format word meaning "the capture controller's native format": 48 kHz,
/// stereo, 16-bit.
pub const AUDIO_CAPTURE_FORMAT_NATIVE: u64 = 0;

/// Size of the status record written by [`audio_capture_status`].
pub const AUDIO_CAPTURE_STATUS_BYTES: usize = 40;

/// Honest snapshot of the PCM capture (microphone input) path.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AudioCaptureStatus {
    pub device_present: bool,
    pub device_running: bool,
    pub stream_open: bool,
    pub frames_captured: u64,
    pub frames_read: u64,
    pub queued_frames: u64,
    pub overruns: u32,
    pub capacity_frames: u32,
    pub sample_rate: u32,
}

/// Decodes a 40-byte [`AudioCaptureStatus`] record returned by the kernel.
pub fn decode_audio_capture_status(record: &[u8]) -> Result<AudioCaptureStatus, i64> {
    if record.len() < AUDIO_CAPTURE_STATUS_BYTES {
        return Err(-3);
    }
    let read_u32 = |at: usize| {
        let mut bytes = [0u8; 4];
        bytes.copy_from_slice(&record[at..at + 4]);
        u32::from_le_bytes(bytes)
    };
    let read_u64 = |at: usize| {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&record[at..at + 8]);
        u64::from_le_bytes(bytes)
    };
    let flags = read_u32(28);
    Ok(AudioCaptureStatus {
        device_present: flags & (1 << 0) != 0,
        device_running: flags & (1 << 1) != 0,
        stream_open: flags & (1 << 2) != 0,
        frames_captured: read_u64(0),
        frames_read: read_u64(8),
        queued_frames: read_u64(16),
        overruns: read_u32(24),
        capacity_frames: read_u32(32),
        sample_rate: read_u32(36),
    })
}

/// Opens the AC'97 PCM capture stream and returns its id.
///
/// `cap_handle` must be an explicit generation-counted `AudioCapture` handle
/// with `Rights::READ | Rights::INVOKE` from
/// [`capability_handle`]`(cap_type::AUDIO_CAPTURE, 0)`. Fails closed with `-1`
/// (`PermissionDenied`) if `cap_handle == 0` or `-32` (`Unavailable`) if no
/// capture hardware is present.
pub fn audio_capture_open(cap_handle: u64, format: u64) -> Result<u32, i64> {
    if cap_handle == 0 {
        return Err(-1);
    }
    let ret = unsafe { syscall2(SyscallNumber::AudioCaptureOpen, cap_handle, format) };
    if ret >= 0 { Ok(ret as u32) } else { Err(ret) }
}

/// Reads captured 16-bit stereo PCM frames into `out_pcm`.
///
/// The slice length must be non-empty and a whole number of 4-byte frames.
/// Returns the number of real bytes read (which may be `0` when no new frames
/// have completed DMA yet). Fails closed when hardware is absent or capability
/// is denied.
pub fn audio_capture_read(cap_handle: u64, out_pcm: &mut [u8]) -> Result<usize, i64> {
    if cap_handle == 0 {
        return Err(-1);
    }
    if out_pcm.is_empty() || out_pcm.len() % 4 != 0 {
        return Err(-3);
    }
    let ret = unsafe {
        syscall3(
            SyscallNumber::AudioCaptureRead,
            cap_handle,
            out_pcm.as_mut_ptr() as u64,
            out_pcm.len() as u64,
        )
    };
    if ret >= 0 { Ok(ret as usize) } else { Err(ret) }
}

/// Polls the capture controller and returns the measured capture state.
pub fn audio_capture_status(cap_handle: u64) -> Result<AudioCaptureStatus, i64> {
    if cap_handle == 0 {
        return Err(-1);
    }
    let mut record = [0u8; AUDIO_CAPTURE_STATUS_BYTES];
    let ret = unsafe {
        syscall3(
            SyscallNumber::AudioCaptureStatus,
            cap_handle,
            record.as_mut_ptr() as u64,
            record.len() as u64,
        )
    };
    if ret < 0 {
        return Err(ret);
    }
    if ret as usize != AUDIO_CAPTURE_STATUS_BYTES {
        return Err(-3);
    }
    decode_audio_capture_status(&record)
}

/// Stops the capture controller and drops the PCM capture ring.
pub fn audio_capture_close(cap_handle: u64) -> Result<(), i64> {
    if cap_handle == 0 {
        return Err(-1);
    }
    let ret = unsafe { syscall1(SyscallNumber::AudioCaptureClose, cap_handle) };
    if ret >= 0 { Ok(()) } else { Err(ret) }
}

pub fn battery_query(out_buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::BatteryQuery,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Dispatches an Android cross-zone intent through the ACR mediator.
pub fn android_bridge_intent(
    action: &str,
    data_uri: &str,
    out_buf: &mut [u8],
) -> Result<usize, i64> {
    let ret = unsafe {
        syscall5(
            SyscallNumber::AndroidBridgeIntent,
            action.as_ptr() as u64,
            action.len() as u64,
            data_uri.as_ptr() as u64,
            data_uri.len() as u64,
            out_buf.as_mut_ptr() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// The longest RTC answer the kernel is willing to write, which is also the
/// buffer size every client reads it into.
///
/// WHY a named constant: the kernel truncates its JSON answer to the length the
/// caller offers and refuses anything longer, so a client that guessed smaller
/// silently lost whichever field fell past the cut -- and nothing in the return
/// value says a field was lost. `tests/test_status_band_truth_contract.py` pins
/// that this number and the kernel's own guard stay equal.
pub const RTC_PAYLOAD_BYTES: usize = 128;

/// Queries current real-time clock (RTC / CMOS) wall-clock time into `out_buf` JSON string.
pub fn rtc_get_time(out_buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::RtcGetTime,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// The wall clock, read and interpreted the same way by every client.
///
/// WHY this lives beside [`rtc_get_time`] instead of inside each app: the reply
/// is a JSON string the kernel truncates to the length it was offered, so a
/// client that wants a number has to scan for it. Four did, and they disagreed
/// -- two required the key to carry its colon and one tolerated whitespace, one
/// saturated an over-long value and two refused it, and only the launcher
/// checked that a "minute" was under 60. So a note, a calendar cell and the
/// lock screen could print three different times from one hardware reading.
/// The scan, the bounds and the 24-hour format now have one definition here,
/// and an app that displays a time cannot quietly invent its own rules.
pub mod rtc {
    /// One wall-clock reading, with only the fields the platform publishes.
    ///
    /// WHY both a civil date and an instant: a clock face prints the local hour
    /// and minute, while a client that must compare an absolute time -- whether
    /// a certificate's validity window has run out -- needs UTC seconds. Only
    /// the kernel knows the zone it applied, so an app that converted one into
    /// the other would be hard-coding a timezone the device may not be in.
    ///
    /// The civil `second` is not carried: no screen prints it, and `unix_epoch`
    /// already gives any client that needs seconds the same whole number.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Reading {
        pub year: u32,
        pub month: u32,
        pub day: u32,
        pub hour: u32,
        pub minute: u32,
        /// The kernel's own UTC instant, or `None` when the answer it sent did
        /// not carry a whole one.
        pub unix_epoch: Option<u64>,
    }

    impl Reading {
        /// Reads the hardware clock and returns what it answered.
        ///
        /// WHY the answer is an `Option` with no fallback: the read needs the
        /// `RealtimeClockRead` capability, so a client that does not hold it is
        /// refused outright, and a payload can arrive without the field a
        /// screen wanted. Either way the caller has no time, and the only
        /// honest render is a blank lane -- a placeholder such as `00:00` is
        /// read by a person as a measurement the device never took.
        pub fn now() -> Option<Reading> {
            // WHY 128 bytes and not the 64 this reader used to ask for: the
            // kernel writes one JSON answer and truncates it to the length it
            // was offered, and its own cap is the same number. At 64 the answer
            // stopped inside `"second"`, so no client could ever reach
            // `unix_epoch` -- which is the only field that can judge an
            // absolute deadline. The clock face was unaffected: it lives in the
            // first 60 bytes either way.
            let mut buf = [0u8; super::RTC_PAYLOAD_BYTES];
            let n = super::rtc_get_time(&mut buf).ok()?;
            parse(&buf[..n])
        }

        /// The reading as the UTC seconds an absolute deadline is judged in.
        ///
        /// WHY the caller gets an `Option` and not a guessed number: a client
        /// that could not reach the instant has no way to tell an expired
        /// credential from a live one, so the only honest answer it can give is
        /// "not verified". `epoch` bounds the run at ten digits, which always
        /// fits an `i64`.
        pub fn unix_utc(&self) -> Option<i64> {
            self.unix_epoch.map(|secs| secs as i64)
        }

        /// The reading as the 24-hour `HH:MM` a clock face prints.
        pub fn clock_text(&self) -> [u8; 5] {
            let (hour, minute) = (self.hour as u8, self.minute as u8);
            [
                b'0' + hour / 10,
                b'0' + hour % 10,
                b':',
                b'0' + minute / 10,
                b'0' + minute % 10,
            ]
        }
    }

    /// Reads a civil time out of the kernel's own payload bytes.
    ///
    /// WHY an app would call this instead of [`Reading::now`]: a client that
    /// shows the bytes the kernel sent -- the calendar logs the payload to the
    /// serial console -- has to hold them first, and taking a second reading to
    /// interpret the first could report a time the device never answered for
    /// those bytes. One read, one parse, the same bounds either way.
    pub fn from_payload(data: &[u8]) -> Option<Reading> {
        parse(data)
    }

    /// Reads the kernel's reported timezone offset in minutes from payload bytes.
    ///
    /// Parses `"tz_offset_min":<signed_int>` if present. Returns `None` if the field
    /// is missing or malformed.
    pub fn tz_offset_from_payload(data: &[u8]) -> Option<i32> {
        const KEY: &[u8] = b"\"tz_offset_min\"";
        let mut i = 0usize;
        while i + KEY.len() < data.len() {
            if &data[i..i + KEY.len()] == KEY {
                let mut j = i + KEY.len();
                while j < data.len() && data[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < data.len() && data[j] == b':' {
                    j += 1;
                }
                while j < data.len() && data[j].is_ascii_whitespace() {
                    j += 1;
                }
                let mut negative = false;
                if j < data.len() && data[j] == b'-' {
                    negative = true;
                    j += 1;
                } else if j < data.len() && data[j] == b'+' {
                    j += 1;
                }
                let start = j;
                let mut value: i32 = 0;
                while j < data.len() && data[j].is_ascii_digit() {
                    if j - start >= 6 {
                        return None;
                    }
                    value = value.checked_mul(10)?.checked_add((data[j] - b'0') as i32)?;
                    j += 1;
                }
                if j > start {
                    return Some(if negative { -value } else { value });
                }
            }
            i += 1;
        }
        None
    }

    /// Turns the kernel's payload into a reading, or refuses it.
    fn parse(data: &[u8]) -> Option<Reading> {
        let (year, month, day, hour, minute) = (
            field(data, b"\"year\"")?,
            field(data, b"\"month\"")?,
            field(data, b"\"day\"")?,
            field(data, b"\"hour\"")?,
            field(data, b"\"minute\"")?,
        );
        // WHY every field is bounded here: an out-of-range value is not a
        // reading, and printing one is worse than printing nothing. `41`
        // minutes would land in the ones column of a two-digit clock and
        // read as `4`.
        if !(1970..=9999).contains(&year)
            || !(1..=12).contains(&month)
            || !(1..=31).contains(&day)
            || hour > 23
            || minute > 59
        {
            return None;
        }
        Some(Reading {
            year,
            month,
            day,
            hour,
            minute,
            unix_epoch: epoch(data),
        })
    }

    /// Reads the unsigned integer that follows `key`'s colon.
    ///
    /// WHY this parses a variable-width run of digits rather than exactly two:
    /// a two-digit reader returns nothing for `"day":3`, which silently
    /// suppressed a whole date for every single-digit day of the month, and it
    /// truncated `"year":2026` to `20`, which computed the weekday from the
    /// wrong year. A fixed two-digit read is only correct for a field that is
    /// always zero-padded, and none of these are.
    fn field(data: &[u8], key: &[u8]) -> Option<u32> {
        let mut i = 0usize;
        while i + key.len() < data.len() {
            if &data[i..i + key.len()] == key {
                let mut j = i + key.len();
                while j < data.len() && data[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < data.len() && data[j] == b':' {
                    j += 1;
                }
                while j < data.len() && data[j].is_ascii_whitespace() {
                    j += 1;
                }
                let start = j;
                let mut value: u32 = 0;
                while j < data.len() && data[j].is_ascii_digit() {
                    // Bound the digits so a malformed value cannot overflow.
                    if j - start >= 9 {
                        return None;
                    }
                    value = value * 10 + (data[j] - b'0') as u32;
                    j += 1;
                }
                if j > start {
                    return Some(value);
                }
            }
            i += 1;
        }
        None
    }

    /// Reads the kernel's UTC instant, or reports that the answer did not carry
    /// a whole one.
    ///
    /// WHY this is not [`field`]: `field` stops a run at nine digits because no
    /// calendar field needs ten, and the current epoch needs ten. And WHY a run
    /// that reaches the end of the buffer is refused rather than believed: the
    /// kernel truncates to the length it was offered, so a cut answer leaves
    /// something like `176000000` behind, and reading that as an instant would
    /// compare a certificate against the year 1975.
    fn epoch(data: &[u8]) -> Option<u64> {
        const KEY: &[u8] = b"\"unix_epoch\":";
        let mut i = 0usize;
        while i + KEY.len() <= data.len() {
            if &data[i..i + KEY.len()] == KEY {
                let start = i + KEY.len();
                let mut j = start;
                let mut value: u64 = 0;
                while j < data.len() && data[j].is_ascii_digit() {
                    if j - start >= 10 {
                        return None;
                    }
                    value = value * 10 + (data[j] - b'0') as u64;
                    j += 1;
                }
                if j == start || j == data.len() {
                    return None;
                }
                return Some(value);
            }
            i += 1;
        }
        None
    }

    #[cfg(test)]
    mod tests {
        use super::{field, parse};

        /// The kernel's reply shape, copied from the `write!` in
        /// `sys_rtc_get_time`, so a payload test cannot drift from the handler.
        const TYPICAL: &[u8] = br#"{"year":2026,"month":10,"day":27,"hour":9,"minute":41,"second":30,"unix_epoch":1760000000,"tz_offset_min":330,"tz":"Asia/Kolkata"}"#;

        #[test]
        fn the_reading_is_what_the_kernel_reported() {
            let r = parse(TYPICAL).expect("the full payload reads");
            assert_eq!(
                (r.year, r.month, r.day, r.hour, r.minute),
                (2026, 10, 27, 9, 41)
            );
            assert_eq!(&r.clock_text(), b"09:41");
        }

        #[test]
        fn a_single_digit_field_is_not_missed_for_wanting_a_zero() {
            // The first reader required two consecutive digits, so every
            // single-digit day and hour was reported as no time at all.
            let data = br#"{"year":2026,"month":3,"day":4,"hour":7,"minute":5}"#;
            let r = parse(data).expect("unpadded digits still read");
            assert_eq!((r.month, r.day, r.hour, r.minute), (3, 4, 7, 5));
            assert_eq!(&r.clock_text(), b"07:05");
        }

        #[test]
        fn a_four_digit_year_is_not_read_as_two_digits() {
            // A two-digit reader truncated "year":2026 to 20, which is the year
            // the lock screen's weekday table would have been asked about.
            let data = br#"{"year":2026,"month":1,"day":2,"hour":3,"minute":4}"#;
            assert_eq!(parse(data).expect("reads").year, 2026);
        }

        #[test]
        fn a_payload_cut_before_a_field_is_not_a_reading() {
            // The kernel truncates to the length it was offered, so a short
            // buffer can stop mid-sentence. The clock must then be blank, not
            // carried over from the last frame that happened to read well.
            for cut in [0usize, 8, 32, 42, 50, 51] {
                assert_eq!(
                    parse(&TYPICAL[..cut]),
                    None,
                    "a payload truncated to {cut} bytes cannot report a time"
                );
            }
        }

        #[test]
        fn the_clock_fields_survive_the_kernels_sixty_four_byte_answer() {
            // The bound the reader has to work inside: at 64 bytes the fields
            // through "minute" are whole, and "second" is the one that is cut.
            let at_64 = &TYPICAL[..64];
            assert_eq!(parse(at_64).map(|r| r.clock_text()), Some(*b"09:41"));
            // WHY the reading carries no seconds: the cut leaves a single digit
            // of `"second":30`, and a reader that asked would report 09:41:03.
            assert_eq!(field(at_64, b"\"second\""), Some(3));
        }

        #[test]
        fn an_out_of_range_field_is_refused_rather_than_printed() {
            const CASES: &[&[u8]] = &[
                br#"{"year":2026,"month":10,"day":27,"hour":9,"minute":60}"#,
                br#"{"year":2026,"month":10,"day":27,"hour":24,"minute":0}"#,
                br#"{"year":2026,"month":13,"day":27,"hour":9,"minute":0}"#,
                br#"{"year":2026,"month":10,"day":32,"hour":9,"minute":0}"#,
                br#"{"year":2026,"month":0,"day":27,"hour":9,"minute":0}"#,
                br#"{"year":1969,"month":10,"day":27,"hour":9,"minute":0}"#,
            ];
            for &data in CASES {
                let shown = core::str::from_utf8(data).unwrap_or("<not utf-8>");
                assert!(parse(data).is_none(), "{shown} is not a civil time");
            }
        }

        #[test]
        fn a_run_of_digits_too_long_to_be_a_date_is_refused() {
            // Eleven digits would overflow the accumulator; the reader gives up
            // rather than saturating into a number that looks plausible.
            let data = br#"{"year":12345678901,"month":10,"day":27,"hour":9,"minute":41}"#;
            assert!(parse(data).is_none());
        }

        #[test]
        fn the_instant_the_kernel_sent_reaches_a_client_that_asks_for_it() {
            // A certificate's validity window is an absolute instant, so a
            // client that has to judge "has this expired?" needs the kernel's
            // UTC seconds, not a civil date it would have to convert itself.
            let r = parse(TYPICAL).expect("the full payload reads");
            assert_eq!(r.unix_epoch, Some(1_760_000_000));
        }

        #[test]
        fn a_truncated_instant_is_no_instant_even_though_the_clock_face_survives() {
            // The kernel truncates its answer to the length it was offered. At
            // 89 bytes the epoch run is cut mid-number, and a reader that took
            // the surviving `176000000` as a value would compare certificates
            // against 1975 -- so an unfinished run reports no instant at all.
            for cut in [64usize, 79, 85, 89] {
                let r = parse(&TYPICAL[..cut])
                    .unwrap_or_else(|| panic!("{cut} bytes still carry a clock face"));
                assert_eq!(r.unix_epoch, None, "a cut digit run is not an instant");
                assert_eq!(&r.clock_text(), b"09:41");
            }
            // One byte later the comma terminates the run, and it reads.
            assert_eq!(
                parse(&TYPICAL[..90]).and_then(|r| r.unix_epoch),
                Some(1_760_000_000)
            );
        }

        #[test]
        fn a_payload_without_the_instant_key_reports_only_the_clock_face() {
            // Every screen that prints HH:MM must keep working on a payload that
            // carries no absolute time, otherwise the band goes blank for a
            // reason the reader invented.
            let local_only = br#"{"year":2026,"month":10,"day":27,"hour":9,"minute":41}"#;
            let r = parse(local_only).expect("reads");
            assert_eq!(&r.clock_text(), b"09:41");
            assert_eq!(r.unix_epoch, None);
        }

        #[test]
        fn the_clock_text_is_the_24_hour_time_the_rtc_answered() {
            const CASES: &[(&[u8], &[u8; 5])] = &[
                (
                    br#"{"year":2026,"month":10,"day":27,"hour":0,"minute":0}"#,
                    b"00:00",
                ),
                (
                    br#"{"year":2026,"month":10,"day":27,"hour":13,"minute":5}"#,
                    b"13:05",
                ),
                (
                    br#"{"year":2026,"month":10,"day":27,"hour":23,"minute":59}"#,
                    b"23:59",
                ),
            ];
            for &(data, text) in CASES {
                assert_eq!(parse(data).expect("reads").clock_text(), *text);
            }
        }
    }
}

/// Queries multi-zone mobile thermal temperatures and cooling policy JSON string.
pub fn thermal_query(out_buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::ThermalQuery,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Canonical Capability Types for deterministic discovery via `cap_lookup`.
pub mod cap_type {
    pub const SERIAL_OUTPUT: u64 = 1;
    pub const FRAMEBUFFER_DIRECT: u64 = 2;
    pub const TIMER_TICK_READ: u64 = 3;
    pub const HARDWARE_PORT_IO: u64 = 4;
    pub const IPC_SEND: u64 = 5;
    pub const IPC_RECEIVE: u64 = 6;
    pub const PROCESS_SPAWN: u64 = 7;
    pub const PROCESS_KILL: u64 = 8;
    pub const FILE_SYSTEM_READ: u64 = 9;
    pub const FILE_SYSTEM_WRITE: u64 = 10;
    pub const STORAGE_RAW_BLOCK: u64 = 11;
    pub const NETWORK_SOCKET: u64 = 12;
    pub const NETWORK_SEND: u64 = 13;
    pub const NETWORK_RECEIVE: u64 = 14;
    pub const SHM_PRODUCER: u64 = 15;
    pub const SHM_CONSUMER: u64 = 16;
    pub const EVENT_POLL: u64 = 17;
    pub const SYSTEM_CONTROL: u64 = 18;
    pub const REALTIME_CLOCK_READ: u64 = 24;
    /// Permission to read the shared document index and the intent registry.
    ///
    /// WHY this is not `FILE_SYSTEM_READ`: the index *describes* documents --
    /// their paths, lengths, media types and identities -- and reading a
    /// description is not reading a file. An app that may browse the shared
    /// area's catalogue does not thereby gain the ability to open the
    /// documents in it.
    pub const CONTENT_INDEX: u64 = 25;
    /// Permission to dispatch an intent to the package that declared a
    /// handler for it.
    ///
    /// WHY this is not `PROCESS_SPAWN`: an intent names one relationship --
    /// "the package that declared this media type" -- and the kernel resolves
    /// it from the signed manifests. An app that may ask the device to open a
    /// document may not thereby spawn arbitrary programs.
    pub const CONTENT_INTENT: u64 = 26;
    /// Permission to read another client's display surface.
    ///
    /// WHY this is not `FRAMEBUFFER_DIRECT`: the framebuffer capability is the
    /// display service's own authority over the scanout, and it authorises
    /// writing the surfaces a task owns. Reading the pixels of a *running*
    /// task's surface is a separate question -- "may this task see another
    /// app's screen?" -- and it gets its own type so the answer is a
    /// capability decision rather than a side effect of holding display
    /// authority.
    pub const SURFACE_CAPTURE: u64 = 27;
    /// Permission to open, feed, observe and close the kernel's PCM output
    /// stream.
    ///
    /// WHY this is not `SYSTEM_CONTROL`: emitting samples is an output side
    /// effect, not power, telephony or device policy, so a media player can
    /// hold exactly this authority. The stream calls take the capability's
    /// generation-counted handle, which [`capability_handle`](crate::capability_handle)
    /// resolves from the caller's own table.
    pub const AUDIO_STREAM: u64 = 28;
    pub const MEMORY_HEAP: u64 = 29;
    pub const PROCESS_THREADS: u64 = 30;
    pub const INFERENCE_SERVICE: u64 = 31;
    pub const SEARCH_SERVICE: u64 = 32;
    pub const AGENT_TASK: u64 = 33;
    pub const VOICE_SERVICE: u64 = 34;
    pub const AUDIO_CAPTURE: u64 = 35;
    pub const WEBVIEW_BRIDGE: u64 = 36;
    pub const WEBVIEW_SERVICE: u64 = 37;
    pub const CRYPTO_ENTROPY_READ: u64 = 38;
    pub const TLS_TRUST_READ: u64 = 39;
    pub const AI_RESOURCE_DISCOVERY: u64 = 40;
    pub const PACKAGE_INSTALL: u64 = 41;
    pub const SURFACE_CREATE: u64 = 42;
    /// Permission to apply, confirm or roll back operating-system updates.
    ///
    /// WHY this is not `SYSTEM_CONTROL`: an update replaces the image every
    /// process on the device is running from, so its authority is distinct from
    /// power, clock, crypto and device policy. The Ring-3 update agent resolves
    /// this capability from the caller's own table with
    /// [`capability_handle`](crate::capability_handle)
    /// and refuses every mutating verb when it is absent.
    pub const OTA_MANAGEMENT: u64 = 43;
    /// Kernel-only authority to publish, replace, and revoke model artifacts.
    ///
    /// This authority is not declarable by a RAPP manifest. The storage service
    /// receives it from the kernel so it can drive the transactional lifecycle
    /// syscalls without granting applications a second route to model bytes.
    pub const MODEL_ARTIFACT_LIFECYCLE: u64 = 44;
}

/// Dynamically discovers the slot index of an active capability matching `cap_type`
/// and optional `object_id`. If `object_id == 0`, any capability of that type matches.
pub fn cap_lookup(cap_type: u64, object_id: u64) -> Result<usize, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::CapLookup,
            cap_type,
            object_id,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Resolves a capability the caller already holds to its generation-counted
/// handle, for syscalls that name an explicit `CapHandle` (the PCM stream).
///
/// This mints no authority: the kernel only answers with a handle for a
/// capability already present in the calling task's table, and the returned
/// handle becomes stale the moment that grant is revoked.
pub fn capability_handle(cap_type: u64, object_id: u64) -> Result<u64, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::CapHandleLookup,
            cap_type,
            object_id,
        )
    };
    if ret >= 0 {
        Ok(ret as u64)
    } else {
        Err(ret)
    }
}

/// Interprets the kernel's answer to an AppMcp authorization request.
///
/// WHY this is named separately from the call that produces it: the fail-closed
/// rule is the whole security property of the gate, and a rule buried in a
/// wrapper that ends in a `syscall` instruction cannot be exercised by a host
/// test. Split here, every answer the kernel can give is testable.
///
/// WHY success is `ret == 0` and not the `ret >= 0` the neighbouring wrappers
/// use: this call answers a yes/no question and has no count to return, so any
/// non-zero answer -- including a positive code this SDK version does not know
/// -- is a refusal. Treating an unknown code as a grant would fail open.
pub fn appmcp_verdict(ret: i64) -> Result<(), i64> {
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Asks the kernel whether `sender_task_id` genuinely holds the capability a
/// tool request claims (syscall 166).
///
/// `sender_task_id` must be the TaskId the IPC router stamped on the received
/// message, never a value read out of the payload: the payload is the caller's
/// to write, the router's stamp is not. `cap_handle` is the claim being tested
/// and is resolved by generation in the SENDER's own capability table, so a
/// forged slot, a stale generation, a revoked identity, a wrong type, missing
/// rights, a different object scope and a spent or foreign delegated lease are
/// all refused. `cap_type_raw` is a kernel [`cap_type`] value -- not a
/// `SensitivePermission` number and not a manifest id, which are different
/// numeric spaces. `object_id` 0 asks for an unscoped grant; any other value
/// must name exactly the object being acted upon.
///
/// Any non-zero answer is a refusal; see [`appmcp_verdict`].
pub fn appmcp_authorize(
    sender_task_id: u64,
    cap_handle: u64,
    cap_type_raw: u64,
    required_rights: u64,
    object_id: u64,
) -> Result<(), i64> {
    let ret = unsafe {
        syscall5(
            SyscallNumber::AppMcpAuthorize,
            sender_task_id,
            cap_handle,
            cap_type_raw,
            required_rights,
            object_id,
        )
    };
    appmcp_verdict(ret)
}

/// Establishes a cryptographic secure IPC channel with a peer task.
pub fn secure_ipc_session(peer_task: u64, out_session_id: &mut u64) -> Result<(), i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::SecureIpcSession,
            peer_task,
            out_session_id as *mut u64 as u64,
        )
    };
    if ret >= 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Encrypts a 512-byte sector using the sovereign encrypted storage vault.
pub fn vault_encrypt_sector(
    block_index: u64,
    buf: &mut [u8; 512],
    iv: &[u8; 16],
) -> Result<(), i64> {
    let ret = unsafe {
        syscall5(
            SyscallNumber::VaultCrypt,
            0,
            block_index,
            buf.as_mut_ptr() as u64,
            512,
            iv.as_ptr() as u64,
        )
    };
    if ret >= 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Decrypts a 512-byte sector using the sovereign encrypted storage vault.
pub fn vault_decrypt_sector(
    block_index: u64,
    buf: &mut [u8; 512],
    iv: &[u8; 16],
) -> Result<(), i64> {
    let ret = unsafe {
        syscall5(
            SyscallNumber::VaultCrypt,
            1,
            block_index,
            buf.as_mut_ptr() as u64,
            512,
            iv.as_ptr() as u64,
        )
    };
    if ret >= 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Queries mobile wireless HAL status (Wi-Fi and BLE beacon) into `out_buf` JSON string.
pub fn wireless_query(out_buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::WirelessQuery,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Reads bytes from a virtual character device node in `/dev/`.
pub fn devfs_read(path: &str, buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall5(
            SyscallNumber::DevFsIo,
            0,
            path.as_ptr() as u64,
            path.len() as u64,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Writes bytes to a virtual character device node in `/dev/`.
pub fn devfs_write(path: &str, buf: &[u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall5(
            SyscallNumber::DevFsIo,
            1,
            path.as_ptr() as u64,
            path.len() as u64,
            buf.as_ptr() as u64,
            buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Checks if a package is revoked on the sovereign Certificate Revocation List (CRL).
pub fn revocation_is_package_revoked(package_id: &str) -> Result<bool, i64> {
    let ret = unsafe {
        syscall5(
            SyscallNumber::RevocationAudit,
            0,
            package_id.as_ptr() as u64,
            package_id.len() as u64,
            0,
            0,
        )
    };
    if ret >= 0 {
        Ok(ret != 0)
    } else {
        Err(ret)
    }
}

/// Places a malicious or compromised package on the sovereign CRL.
pub fn revocation_revoke_package(package_id: &str) -> Result<(), i64> {
    let ret = unsafe {
        syscall5(
            SyscallNumber::RevocationAudit,
            1,
            package_id.as_ptr() as u64,
            package_id.len() as u64,
            0,
            0,
        )
    };
    if ret >= 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Delegates an attenuated capability token to a target task with usage quota and duration.
pub fn cap_delegate(
    cap_slot: usize,
    target_task: u64,
    requested_rights: u32,
    max_invocations: u32,
    duration_ticks: u64,
) -> Result<usize, i64> {
    let ret = unsafe {
        syscall5(
            SyscallNumber::CapDelegate,
            cap_slot as u64,
            target_task,
            requested_rights as u64,
            max_invocations as u64,
            duration_ticks,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Interacts with the microkernel fluid inertial physics scroller (0=down, 1=move, 2=up, 3=tick).
/// Creates a surface through the privileged Ring-3 display service boundary.
pub fn surface_create(
    width: u32,
    height: u32,
    z_order: u32,
) -> Result<u32, i64> {
    let ret = unsafe {
        syscall5(
            SyscallNumber::SurfaceCreate,
            RESERVED_CAP_SLOT,
            width as u64,
            height as u64,
            z_order as u64,
            0,
        )
    };
    // WHY zero is an error and not a surface id: surface ids start at one,
    // so a zero return means the create was refused upstream, and handing
    // the app a surface it cannot write to only moves the failure from the
    // create to the first pixel write.
    if ret > 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

/// Writes ARGB8888 pixels through the display service boundary.
pub fn surface_write(
    surface_id: u32,
    offset: usize,
    pixels: &[u32],
) -> Result<usize, i64> {
    let ret = unsafe {
        syscall5(
            SyscallNumber::SurfaceWrite,
            RESERVED_CAP_SLOT,
            surface_id as u64,
            offset as u64,
            pixels.as_ptr() as u64,
            pixels.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Reads a running client's display surface, scaled, into the caller's buffer.
///
/// The surface does not have to belong to the caller: that is the point of
/// the call, and the reason it is a separate capability. The kernel refuses
/// the read unless the caller holds the `SurfaceCapture` capability, so
/// "may this task see another app's screen" is answered by the capability
/// table and not by the identity of the caller.
///
/// `out` receives `dest_width * dest_height` ARGB8888 pixels, box-filtered
/// from the source surface. The kernel returns:
/// * the number of pixels written, on success;
/// * `PermissionDenied` (`-1`) when the caller holds no capture capability;
/// * `TargetNotFound` (`-6`) when no surface carries that id;
/// * `NotReady` (`-30`) when the surface has not drawn a frame yet.
pub fn surface_capture(
    surface_id: u32,
    dest_width: u32,
    dest_height: u32,
    out: &mut [u32],
) -> Result<usize, i64> {
    if dest_width == 0 || dest_height == 0 {
        return Err(-3);
    }
    let needed = (dest_width as usize).saturating_mul(dest_height as usize);
    if out.len() < needed {
        return Err(-3);
    }
    let ret = unsafe {
        syscall5(
            SyscallNumber::SurfaceCapture,
            surface_id as u64,
            dest_width as u64,
            dest_height as u64,
            out.as_mut_ptr() as u64,
            needed as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Destroys a surface owned by the display service.
pub fn surface_destroy(surface_id: u32) -> Result<(), i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::SurfaceDestroy,
            RESERVED_CAP_SLOT,
            surface_id as u64,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Composites and atomically flips the display scanout.
pub fn surface_flip() -> Result<u64, i64> {
    let ret = unsafe { syscall5(SyscallNumber::SurfaceFlip, RESERVED_CAP_SLOT, 0, 0, 0, 0) };
    if ret >= 0 {
        Ok(ret as u64)
    } else {
        Err(ret)
    }
}

/// Enables or disables pointer/touch hit-testing for an owned window.
pub fn window_set_input(window_id: u32, enabled: bool) -> Result<(), i64> {
    let ret = unsafe {
        syscall3(
            SyscallNumber::WindowSetInput,
            RESERVED_CAP_SLOT,
            window_id as u64,
            enabled as u64,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Reprograms the scanout resolution and refresh rate.
///
/// `display_cap_slot` is the slot holding the `FrameBufferDirect` capability,
/// exactly as `surface_create` and `surface_flip` take it: the mode is hardware
/// state, so it is addressable only by the display service, never by an app.
/// A width or height that does not fit the hardware's 16-bit geometry registers,
/// or a refresh the panel rejects, comes back as `InvalidArguments` and the
/// previous mode stays in effect.
pub fn display_set_mode(
    width: u32,
    height: u32,
    refresh_hz: u16,
) -> Result<(), i64> {
    let ret = unsafe {
        syscall5(
            SyscallNumber::DisplaySetMode,
            RESERVED_CAP_SLOT,
            width as u64,
            height as u64,
            refresh_hz as u64,
            0,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Rotates the composited scanout.
///
/// Why this takes a raw `u32` code instead of a Rust enum: this crate is
/// `#![no_std]` and is consumed by every arch, and the codes are the kernel's
/// `DisplayOrientation` declaration order. A caller that invents a code outside
/// 0..=3 gets `InvalidArguments` rather than a silent no-op.
///
/// 0 = Portrait, 1 = LandscapeRight, 2 = PortraitInverted, 3 = LandscapeLeft.
pub fn display_set_orientation(orientation: u32) -> Result<(), i64> {
    let ret = unsafe {
        syscall5(
            SyscallNumber::DisplaySetOrientation,
            RESERVED_CAP_SLOT,
            orientation as u64,
            0,
            0,
            0,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Normalized input event returned by the kernel input pipeline.
#[derive(Clone, Copy, Debug)]
pub struct InputEvent {
    pub kind: u8,
    pub x: u32,
    pub y: u32,
    pub dx: i32,
    pub dy: i32,
    pub scale_milli: u32,
}

/// Kind value used by the kernel's normalized input pipeline for keyboard events.
pub const INPUT_EVENT_KIND_KEY: u8 = 11;

/// Kind value used by the kernel's normalized input pipeline for a tap.
pub const INPUT_EVENT_KIND_TAP: u8 = 1;

/// Kind value used by the kernel's normalized input pipeline for a double tap.
pub const INPUT_EVENT_KIND_DOUBLE_TAP: u8 = 2;

/// Whether an input event kind is a press this app should answer as a tap.
///
/// WHY the double tap counts as a tap: the kernel's gesture router emits
/// exactly one event per physical release, and a second press within the
/// double-tap window at the same spot is classified `DoubleTap` (kind 2)
/// instead of a second `Tap` (kind 1). An app that answers only kind 1
/// therefore loses the second of two quick presses on the same control -- a
/// repeated letter in an on-screen keyboard, a repeated PIN digit, a repeated
/// button press. The first of the two presses was already delivered as kind
/// 1, so answering kind 2 as a tap is what makes two presses two presses.
///
/// WHY this is not a "double tap" action: no platform control in this
/// repository is drawn as a double-tap target, so a second press on the same
/// spot is the same press repeated, not a different gesture.
#[inline]
pub const fn input_event_is_tap(kind: u8) -> bool {
    kind == INPUT_EVENT_KIND_TAP || kind == INPUT_EVENT_KIND_DOUBLE_TAP
}

/// Resolves a capability slot by the capability's type.
///
/// WHY this exists: a slot number is a position in a table, and the
/// position depends on the order the task's capabilities were inserted
/// in. Two apps with the same capabilities can number them differently,
/// and a number that is right in one app is wrong in the next. The
/// consequences were not subtle -- an app reading a file through the
/// slot that held its write capability, and a keystore call addressed
/// to the slot that held the serial port.
///
/// Every capability-taking syscall wants one of these. None of them
/// wants a number.
pub mod cap {
    use super::cap_lookup;
    use super::cap_type;

    /// The slot holding a filesystem read capability.
    #[inline]
    pub fn fs_read_slot() -> Option<usize> {
        cap_lookup(cap_type::FILE_SYSTEM_READ, 0).ok()
    }

    /// The slot holding a filesystem write capability.
    #[inline]
    pub fn fs_write_slot() -> Option<usize> {
        cap_lookup(cap_type::FILE_SYSTEM_WRITE, 0).ok()
    }

    /// The slot holding a direct framebuffer capability.
    #[inline]
    pub fn framebuffer_slot() -> Option<usize> {
        cap_lookup(cap_type::FRAMEBUFFER_DIRECT, 0).ok()
    }

    /// The slot holding a timer tick read capability.
    #[inline]
    pub fn timer_slot() -> Option<usize> {
        cap_lookup(cap_type::TIMER_TICK_READ, 0).ok()
    }

    /// The slot holding an event poll capability.
    #[inline]
    pub fn event_poll_slot() -> Option<usize> {
        cap_lookup(cap_type::EVENT_POLL, 0).ok()
    }

    /// The slot holding a network socket capability.
    #[inline]
    pub fn network_socket_slot() -> Option<usize> {
        cap_lookup(cap_type::NETWORK_SOCKET, 0).ok()
    }

    /// The slot holding a network send capability.
    #[inline]
    pub fn network_send_slot() -> Option<usize> {
        cap_lookup(cap_type::NETWORK_SEND, 0).ok()
    }

    /// The slot holding a network receive capability.
    #[inline]
    pub fn network_receive_slot() -> Option<usize> {
        cap_lookup(cap_type::NETWORK_RECEIVE, 0).ok()
    }

    /// The slot holding a real-time clock read capability.
    #[inline]
    pub fn rtc_slot() -> Option<usize> {
        cap_lookup(cap_type::REALTIME_CLOCK_READ, 0).ok()
    }
}

/// Reserved key codes used by the normalized keyboard pipeline.
pub mod input_key_code {
    pub const ENTER: u32 = 0x10000;
    pub const ESCAPE: u32 = 0x10001;
    pub const BACKSPACE: u32 = 0x10002;
    pub const TAB: u32 = 0x10003;
    pub const ARROW_UP: u32 = 0x10004;
    pub const ARROW_DOWN: u32 = 0x10005;
    pub const ARROW_LEFT: u32 = 0x10006;
    pub const ARROW_RIGHT: u32 = 0x10007;
    pub const HOME: u32 = 0x10008;
    pub const END: u32 = 0x10009;
    pub const PAGE_UP: u32 = 0x1000A;
    pub const PAGE_DOWN: u32 = 0x1000B;
    pub const SCREENSHOT: u32 = 0x1000C;
    pub const VOLUME_UP: u32 = 0x1000D;
    pub const VOLUME_DOWN: u32 = 0x1000E;
    pub const POWER: u32 = 0x1000F;
}

/// Keyboard event decoded from the normalized 24-byte input record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputKeyEvent {
    pub code: u32,
    pub pressed: bool,
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub meta: bool,
}

impl InputEvent {
    /// Returns a keyboard event when this normalized input record is a key event.
    /// The x field carries the code point/key code, y carries key-down state,
    /// and scale_milli carries modifier bits for this event kind.
    pub fn key_event(&self) -> Option<InputKeyEvent> {
        if self.kind != INPUT_EVENT_KIND_KEY {
            return None;
        }
        let modifiers = self.scale_milli;
        Some(InputKeyEvent {
            code: self.x,
            pressed: self.y != 0,
            shift: modifiers & 1 != 0,
            ctrl: modifiers & 2 != 0,
            alt: modifiers & 4 != 0,
            meta: modifiers & 8 != 0,
        })
    }
}

/// Polls the normalized touch/input event pipeline.
pub fn input_event_poll(out: &mut InputEvent) -> Result<(), i64> {
    let mut buf = [0u8; 24];
    let ret = unsafe {
        syscall2(
            SyscallNumber::InputEventPoll,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
        )
    };
    if ret < 0 {
        return Err(ret);
    }
    if ret != 24 {
        return Err(-3);
    }
    out.kind = buf[0];
    out.x = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    out.y = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    out.dx = i32::from_le_bytes(buf[12..16].try_into().unwrap());
    out.dy = i32::from_le_bytes(buf[16..20].try_into().unwrap());
    out.scale_milli = u32::from_le_bytes(buf[20..24].try_into().unwrap());
    Ok(())
}

pub fn surface_physics(action: u32, y: i32, viewport_h: i32, content_h: i32) -> Result<i32, i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::SurfacePhysics,
            action as u64,
            y as u64,
            viewport_h as u64,
            content_h as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as i32)
    } else {
        Err(ret)
    }
}

pub const FS_READ: u32 = 1;
pub const FS_WRITE: u32 = 2;

/// Current version of the immutable model-artifact syscall records.
pub const ARTIFACT_RECORD_VERSION: u32 = 1;

/// ABI status values used by [`ArtifactIdentityRecord`].
pub const ARTIFACT_STATUS_PUBLISHED: u32 = 0;
pub const ARTIFACT_STATUS_RETIRED: u32 = 1;
pub const ARTIFACT_STATUS_REVOKED: u32 = 2;

/// Maximum UTF-8 target-path length carried by an artifact replacement.
pub const ARTIFACT_TARGET_PATH_CAPACITY: usize = 256;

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
/// The listed fields occupy 360 bytes. `repr(C, align(16))` supplies the eight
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

impl ArtifactReplaceRequest {
    /// Returns the address of the ABI record.
    pub const fn as_ptr(&self) -> *const Self {
        self
    }

    /// Builds a canonical version-1 replacement request without allocating.
    pub fn new(
        candidate_fd: u32,
        expected_old_generation: u64,
        expected_payload_size: u64,
        expected_old_payload_id: [u8; 32],
        expected_payload_id: [u8; 32],
        target_path: &str,
    ) -> Result<Self, i64> {
        let path = target_path.as_bytes();
        if path.is_empty()
            || path.len() > ARTIFACT_TARGET_PATH_CAPACITY
            || path.contains(&0)
        {
            return Err(-3);
        }
        let mut target_path_bytes = [0u8; ARTIFACT_TARGET_PATH_CAPACITY];
        target_path_bytes[..path.len()].copy_from_slice(path);

        Ok(Self {
            version: ARTIFACT_RECORD_VERSION,
            flags: 0,
            candidate_fd,
            reserved: 0,
            expected_old_generation,
            expected_payload_size,
            expected_old_payload_id,
            expected_payload_id,
            target_path_len: path.len() as u32,
            reserved2: 0,
            target_path: target_path_bytes,
        })
    }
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

impl ArtifactRemoveRequest {
    /// Returns the address of the ABI record.
    pub const fn as_ptr(&self) -> *const Self {
        self
    }

    /// Builds a canonical version-1 removal request without allocating.
    pub fn new(fd: u32, expected_generation: u64, expected_payload_id: [u8; 32]) -> Self {
        Self {
            version: ARTIFACT_RECORD_VERSION,
            flags: 0,
            fd,
            reserved: 0,
            expected_generation,
            expected_payload_id,
        }
    }
}

const _: [(); 64] = [(); core::mem::size_of::<ArtifactIdentityRecord>()];
const _: [(); 368] = [(); core::mem::size_of::<ArtifactReplaceRequest>()];
const _: [(); 56] = [(); core::mem::size_of::<ArtifactRemoveRequest>()];

fn decode_artifact_identity_record(bytes: &[u8; 64]) -> Result<ArtifactIdentityRecord, i64> {
    let version = u32::from_le_bytes(bytes[0..4].try_into().expect("fixed identity record"));
    let status = u32::from_le_bytes(bytes[4..8].try_into().expect("fixed identity record"));
    if version != ARTIFACT_RECORD_VERSION
        || !matches!(
            status,
            ARTIFACT_STATUS_PUBLISHED | ARTIFACT_STATUS_RETIRED | ARTIFACT_STATUS_REVOKED
        )
    {
        return Err(-3);
    }
    let mut payload_id = [0u8; 32];
    payload_id.copy_from_slice(&bytes[32..64]);

    Ok(ArtifactIdentityRecord {
        version,
        status,
        inode: u64::from_le_bytes(bytes[8..16].try_into().expect("fixed identity record")),
        generation: u64::from_le_bytes(bytes[16..24].try_into().expect("fixed identity record")),
        size: u64::from_le_bytes(bytes[24..32].try_into().expect("fixed identity record")),
        payload_id,
    })
}

/// Queries the immutable identity captured by an open artifact descriptor.
pub fn fs_artifact_identity(fd: u32) -> Result<ArtifactIdentityRecord, i64> {
    let mut bytes = [0u8; 64];
    let ret = unsafe {
        syscall3(
            SyscallNumber::FsArtifactIdentity,
            fd as u64,
            bytes.as_mut_ptr() as u64,
            bytes.len() as u64,
        )
    };
    if ret < 0 {
        return Err(ret);
    }
    if ret != 0 {
        return Err(-3);
    }
    decode_artifact_identity_record(&bytes)
}

/// Transactionally replaces a model artifact with a verified candidate.
pub fn fs_artifact_replace(request: &ArtifactReplaceRequest) -> Result<(), i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::FsArtifactReplace,
            request.as_ptr() as u64,
            core::mem::size_of::<ArtifactReplaceRequest>() as u64,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Explicitly revokes and removes a published model artifact.
pub fn fs_artifact_remove(request: &ArtifactRemoveRequest) -> Result<(), i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::FsArtifactRemove,
            request.as_ptr() as u64,
            core::mem::size_of::<ArtifactRemoveRequest>() as u64,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Opens a file in the Virtual Filesystem with requested rights.
pub fn fs_open(path: &str, rights: u32) -> Result<u32, i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::FsOpen,
            RESERVED_CAP_SLOT,
            path.as_ptr() as u64,
            path.len() as u64,
            rights as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

/// Moves the calling application to background execution.
pub fn app_focus(task_id: u64) -> Result<(), i64> {
    let ret = unsafe { syscall4(SyscallNumber::AppFocus, task_id, 0, 0, 0) };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

pub fn app_runtime_list(out: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::AppRuntimeList,
            out.as_mut_ptr() as u64,
            out.len() as u64,
            0,
            0,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

pub fn app_stop(task_id: u64) -> Result<(), i64> {
    let ret = unsafe { syscall4(SyscallNumber::AppStop, task_id, 0, 0, 0) };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

pub fn app_restart(package_id: &str) -> Result<u64, i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::AppRestart,
            package_id.as_ptr() as u64,
            package_id.len() as u64,
            0,
            0,
        )
    };
    if ret >= 0 {
        Ok(ret as u64)
    } else {
        Err(ret)
    }
}

pub fn package_uninstall(package_id: &str, user_consent: bool) -> Result<(), i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::PackageUninstall,
            RESERVED_CAP_SLOT,
            package_id.as_ptr() as u64,
            package_id.len() as u64,
            user_consent as u64,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

pub fn app_background() -> Result<(), i64> {
    app_background_task(0)
}

/// Moves the specified application task to the background, suspending its camera,
/// microphone, and network DMA tokens unless explicit background permission is active.
pub fn app_background_task(task_id: u64) -> Result<(), i64> {
    let ret = unsafe { syscall4(SyscallNumber::AppBackground, task_id, 0, 0, 0) };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Returns the calling application to foreground execution.
pub fn app_foreground() -> Result<(), i64> {
    let ret = unsafe { syscall4(SyscallNumber::AppForeground, 0, 0, 0, 0) };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Suspends the calling application until an explicit wake event.
pub fn app_suspend() -> Result<(), i64> {
    let ret = unsafe { syscall4(SyscallNumber::AppSuspend, 0, 0, 0, 0) };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Requests wake of the calling application.
pub fn app_wake() -> Result<(), i64> {
    let ret = unsafe { syscall4(SyscallNumber::AppWake, 0, 0, 0, 0) };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Opens a file inside the calling application's private storage namespace.
pub fn app_storage_open(relative_path: &str, rights: u32) -> Result<u32, i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::AppStorageOpen,
            RESERVED_CAP_SLOT,
            relative_path.as_ptr() as u64,
            relative_path.len() as u64,
            rights as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

/// Reads data from an open file descriptor.
pub fn fs_read(fd: u32, buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::FsRead,
            RESERVED_CAP_SLOT,
            fd as u64,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Reads from `offset` without moving the descriptor's own cursor, so a caller
/// that mixes `fs_read` and `fs_read_at` on the same fd must not expect the two
/// to agree on position.
pub fn fs_read_at(fd: u32, offset: u64, buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall5(
            SyscallNumber::FsReadAt,
            RESERVED_CAP_SLOT,
            fd as u64,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            offset,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Writes data to an open file descriptor.
pub fn fs_write(fd: u32, buf: &[u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::FsWrite,
            RESERVED_CAP_SLOT,
            fd as u64,
            buf.as_ptr() as u64,
            buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Closes an open file descriptor.
pub fn fs_close(fd: u32) -> Result<(), i64> {
    let ret = unsafe { syscall1(SyscallNumber::FsClose, fd as u64) };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Flushes an open file's data and metadata to persistent storage.
///
/// Writes already flush before they report success, so this is a barrier for
/// callers that need one before a rename, a shutdown or a power transition.
/// A flush failure is reported rather than ignored: silently discarding it would
/// claim a durability the device does not have.
pub fn fs_fsync(fd: u32) -> Result<(), i64> {
    let ret = unsafe { syscall1(SyscallNumber::FsSync, fd as u64) };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Unlinks (deletes) a file from the Virtual Filesystem.
pub fn fs_unlink(path: &str) -> Result<(), i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::FsUnlink,
            RESERVED_CAP_SLOT,
            path.as_ptr() as u64,
            path.len() as u64,
            0,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Creates a new directory in the Virtual Filesystem.
pub fn fs_mkdir(path: &str) -> Result<(), i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::FsMkdir,
            RESERVED_CAP_SLOT,
            path.as_ptr() as u64,
            path.len() as u64,
            0,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Size of the fixed-layout `FsStat` record the kernel writes back.
///
/// WHY these byte offsets rather than a `#[repr(C)]` mirror of the kernel struct:
/// the offsets have to stay checkable on both sides of the boundary, and the
/// parity contract pins `SyscallNumber` rather than kernel structs. Every field
/// below is little-endian.
///
/// `0..8 inode | 8..12 uid | 12..16 gid | 16..18 mode | 18..20 nlink |
/// 20..28 atime | 28..36 mtime | 36..44 ctime | 44..48 file type | 48..56 read
/// only | 56..88 sha256 | 88..96 size`
///
/// `file type` and `read only` are written as 4-byte and 8-byte fields because
/// the kernel's `FileStat` uses those types; the meaningful value is in the first
/// byte of each, so the accessors below read `buf[44]` and `buf[48]` and a tag
/// wider than one byte is still consumed correctly.
pub const FILE_STAT_BYTES: usize = 96;

/// A `FileStat` record as the kernel wrote it, decoded from `fs_stat`'s buffer.
///
/// WHY a struct and not `fs_stat` returning it directly: `fs_stat` is a syscall
/// bound to a 96-byte out buffer, and a caller has to know whether its buffer
/// held the whole record. `fs_stat` returns the byte count it wrote, so a short
/// read is visible; this type only decodes a complete one and refuses a short or
/// corrupt buffer rather than filling the missing fields with zeroes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileStatRecord {
    pub inode: u64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub nlink: u16,
    /// 0 = regular file, 1 = directory, 2 = read-only system, 3 = device node.
    pub file_type: u8,
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub read_only: bool,
    pub sha256: [u8; 32],
    pub size: u64,
}

impl FileStatRecord {
    /// Decodes the record, or returns `None` for a short or corrupt buffer.
    ///
    /// WHY every field is included: a caller that only wants a size can ignore
    /// the rest, but one that needs the digest to cross-check the bytes it read
    /// has to be able to get it, and a stat that hides its own digest is a stat
    /// the caller has to take on faith.
    pub fn parse(buf: &[u8]) -> Option<FileStatRecord> {
        use core::convert::TryInto;
        if buf.len() < FILE_STAT_BYTES {
            return None;
        }
        let file_type = u32::from_le_bytes(buf[44..48].try_into().ok()?);
        let read_only = u64::from_le_bytes(buf[48..56].try_into().ok()?);
        if file_type > 3 || read_only > 1 { return None; }
        Some(FileStatRecord {
            inode: u64::from_le_bytes(buf[0..8].try_into().ok()?),
            uid: u32::from_le_bytes(buf[8..12].try_into().ok()?),
            gid: u32::from_le_bytes(buf[12..16].try_into().ok()?),
            mode: u16::from_le_bytes(buf[16..18].try_into().ok()?),
            nlink: u16::from_le_bytes(buf[18..20].try_into().ok()?),
            atime: u64::from_le_bytes(buf[20..28].try_into().ok()?),
            mtime: u64::from_le_bytes(buf[28..36].try_into().ok()?),
            ctime: u64::from_le_bytes(buf[36..44].try_into().ok()?),
            file_type: file_type as u8,
            read_only: read_only == 1,
            sha256: {
                let mut digest = [0u8; 32];
                digest.copy_from_slice(&buf[56..88]);
                digest
            },
            size: u64::from_le_bytes(buf[88..96].try_into().ok()?),
        })
    }
}

/// Reads a path's metadata without opening a file descriptor.
///
/// `cap_slot` must hold the `FileSystemRead` capability the VFS checks, and
/// `out` must be at least `FILE_STAT_BYTES` bytes: a shorter buffer is refused
/// rather than partially decoded, because a truncated stat would report a short
/// size and a short digest that both look self-consistent.
pub fn fs_stat(path: &str, out: &mut [u8]) -> Result<usize, i64> {
    if out.len() < FILE_STAT_BYTES {
        return Err(-3);
    }
    let ret = unsafe {
        syscall5(
            SyscallNumber::FsStat,
            RESERVED_CAP_SLOT,
            path.as_ptr() as u64,
            path.len() as u64,
            out.as_mut_ptr() as u64,
            out.len().min(FILE_STAT_BYTES) as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Audits an Android APK package, decodes its binary manifest, and maps permissions to
/// Inter OS zero-trust capabilities.
pub fn apk_install_audit(apk_data: &[u8], out_buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::ApkInstallAudit,
            apk_data.as_ptr() as u64,
            apk_data.len() as u64,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Audits and verifies an Android Dalvik Executable (classes.dex) bytecode payload.
/// Rejects forbidden reflection, process spawning, or private host filesystem escapes.
pub fn dex_verify_exec(dex_data: &[u8]) -> Result<u32, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::DexVerifyExec,
            dex_data.as_ptr() as u64,
            dex_data.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

/// Captures a raw preview frame from the mobile camera sensor and runs the ISP & scene classifier.
/// Returns the number of pixel bytes written to `preview_buf`.
pub fn camera_capture(preview_buf: &mut [u8], meta_out: &mut [u32; 4]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::CameraCapture,
            0,
            preview_buf.as_mut_ptr() as u64,
            preview_buf.len() as u64,
            meta_out.as_mut_ptr() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Toggles the mobile camera LED flash torch state.
pub fn camera_autofocus_state() -> Result<bool, i64> {
    let mut dummy = [0u8; 1];
    let ret = unsafe {
        syscall4(
            SyscallNumber::CameraCapture,
            2,
            dummy.as_mut_ptr() as u64,
            dummy.len() as u64,
            0,
        )
    };
    if ret >= 0 {
        Ok(ret != 0)
    } else {
        Err(ret)
    }
}

pub fn camera_toggle_flash() -> Result<bool, i64> {
    let mut dummy = [0u8; 1];
    let ret = unsafe {
        syscall4(
            SyscallNumber::CameraCapture,
            3,
            dummy.as_mut_ptr() as u64,
            1,
            0,
        )
    };
    if ret >= 0 {
        Ok(ret == 1)
    } else {
        Err(ret)
    }
}

/// Invokes a verified Dalvik method on a parsed DEX binary inside the sandboxed ACR Virtual Machine.
/// Format: `method_spec` = "Lpackage/Class;->methodName"
pub fn dex_invoke_method(dex_data: &[u8], method_spec: &str) -> Result<u32, i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::DexInvokeMethod,
            dex_data.as_ptr() as u64,
            dex_data.len() as u64,
            method_spec.as_ptr() as u64,
            method_spec.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

/// Sensitive hardware and system resource categories requiring user capability consent.
///
/// WHY this list carries only the permissions the SDK's apps ask for: the
/// kernel's permission broker knows more categories than the SDK names, and
/// a category the SDK cannot name is a category no app can ask for. The
/// values are the kernel's own numbering, so a request that names one here
/// reaches the broker as the category the broker knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum SensitivePermission {
    TelephonyModem = 1,
    StorageSectorCrypt = 2,
    NetworkSend = 3,
    CameraCapture = 4,
    AudioSynthesis = 5,
    RtcClock = 6,
    /// Permission to run bounded agent tool executions.
    ///
    /// WHY this is here: a consent decision has to resolve to something the
    /// kernel checks, and the kernel mints the `agent.task` capability for
    /// the asking task when a person approves this request. An app that
    /// wants to run a tool asks the broker for this and then asks the
    /// kernel whether the capability is in its table; it cannot grant itself
    /// the authority to run one.
    AgentTask = 15,
    /// Permission to run the bounded Calculator agent tool.
    AgentToolCalculator = 16,
    /// Permission to run the bounded CalendarClock agent tool.
    AgentToolClock = 17,
    /// Permission to run the bounded StorageStats agent tool.
    AgentToolStorage = 18,
    /// Permission to run the bounded SettingsQuery agent tool.
    AgentToolSettings = 19,
    /// Permission to run the bounded CapabilityCheck agent tool.
    AgentToolCapCheck = 20,
}

/// Requests dynamic capability consent from the kernel Permission Manager and Mobile Shell.
/// Returns the assigned capability slot index on success.
pub fn cap_request_consent(
    perm: SensitivePermission,
    app_name: &str,
    auto_approve: bool,
) -> Result<u32, i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::CapRequestConsent,
            perm as u64,
            app_name.as_ptr() as u64,
            app_name.len() as u64,
            if auto_approve { 1 } else { 0 },
        )
    };
    if ret >= 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

/// Queries the kernel Permission Manager for active or pending consent records.
/// If task_id == 0, queries all records (requires SystemControl), or returns caller's records.
pub fn consent_query(task_id: u64, out: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall3(
            SyscallNumber::ConsentQuery,
            task_id,
            out.as_mut_ptr() as u64,
            out.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Resolves an interactive user consent request in the kernel.
/// Requires SystemControl or ProcessSpawn capability.
/// decision: 1 = Granted (session), 2 = Denied, 3 = Reserved for one-time
/// grants.
///
/// WHY decision 3 is currently refused: sensitive actions do not yet have a
/// common invocation boundary that could consume a one-time grant, so the
/// kernel answers `FeatureDisabled` for decision 3. The number stays
/// reserved for when that boundary exists.
pub fn consent_resolve(request_id: u64, decision: u32) -> Result<usize, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::ConsentResolve,
            request_id,
            decision as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Dynamically revokes a granted permission from a task.
/// A task can always revoke its own permissions (task_id == caller).
/// Revoking other tasks requires SystemControl.
pub fn revoke_permission(task_id: u64, perm: SensitivePermission) -> Result<(), i64> {
    permission_revoke(task_id, perm as u32)
}

/// Dispatches a share transaction to a recipient app or triggers the interactive share drawer.
pub fn share_sheet_dispatch(
    mime_type: &str,
    uri: &str,
    target_app: Option<&str>,
) -> Result<u64, i64> {
    let mut target_buf = [0u8; 64];
    let target_ptr = if let Some(target) = target_app {
        let len = target.len().min(63);
        target_buf[..len].copy_from_slice(&target.as_bytes()[..len]);
        target_buf[len] = 0;
        target_buf.as_ptr() as u64
    } else {
        0
    };

    let ret = unsafe {
        syscall5(
            SyscallNumber::ShareSheetDispatch,
            mime_type.as_ptr() as u64,
            mime_type.len() as u64,
            uri.as_ptr() as u64,
            uri.len() as u64,
            target_ptr,
        )
    };
    if ret >= 0 {
        Ok(ret as u64)
    } else {
        Err(ret)
    }
}

pub use design::display_list::PIPE_COMPOSITOR_DISPLAY_LIST;

/// Creates or configures a Zero-Copy Shared Memory DMA Pipe.
pub fn shm_pipe_create(pipe_id: u32, pages: u32, peer_task: u32) -> Result<u32, i64> {
    let ret = unsafe {
        syscall3(
            SyscallNumber::ShmPipeCreate,
            pipe_id as u64,
            pages as u64,
            peer_task as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

/// Streams high-throughput zero-copy data into a Shared Memory DMA Pipe.
pub fn shm_pipe_transfer(pipe_id: u32, data: &[u8], flags: u32) -> Result<u64, i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::ShmPipeTransfer,
            pipe_id as u64,
            data.as_ptr() as u64,
            data.len() as u64,
            flags as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as u64)
    } else {
        Err(ret)
    }
}

/// Receives high-throughput zero-copy data from a Shared Memory Pipe.
pub fn shm_pipe_receive(pipe_id: u32, out_buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall3(
            SyscallNumber::ShmPipeReceive,
            pipe_id as u64,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

// -----------------------------------------------------------------------------
// Sovereign Asynchronous Event Reactor Bitmasks & Syscall Wrapper
// -----------------------------------------------------------------------------

/// Inbound IPC mailbox message available.
pub const EVENT_IPC_MSG: u32 = 1 << 0; // 0x01
/// Zero-Copy DMA Shared Memory pipe has data available to consume.
pub const EVENT_SHM_READABLE: u32 = 1 << 1; // 0x02
/// Zero-Copy DMA Shared Memory pipe has free slots available to stream.
pub const EVENT_SHM_WRITABLE: u32 = 1 << 2; // 0x04
/// Hardware system timer interval tick or deadline elapsed.
pub const EVENT_TIMER_TICK: u32 = 1 << 3; // 0x08
/// Capacitive touch digitizer input event frame available.
pub const EVENT_TOUCH_INPUT: u32 = 1 << 4; // 0x10
/// Inbound network socket datagram or packet received.
pub const EVENT_NETWORK_PACKET: u32 = 1 << 5; // 0x20
/// Cellular baseband modem unsolicited result code (URC) arrived.
pub const EVENT_MODEM_URC: u32 = 1 << 6; // 0x40

/// Polls for asynchronous system events with cooperative wait-queue blocking.
pub fn event_poll(interest_mask: u32, timeout_ticks: u32) -> Result<u32, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::EventPoll,
            interest_mask as u64,
            timeout_ticks as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

/// Initiates an outgoing cellular call (`ATD<number>;`).
pub fn telephony_dial(number: &str) -> Result<(), i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::TelephonyDial,
            number.as_ptr() as u64,
            number.len() as u64,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Terminates an active cellular call (`ATH`).
pub fn telephony_hangup() -> Result<(), i64> {
    let ret = unsafe { syscall0(SyscallNumber::TelephonyHangup) };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Transmits an SMS message to a destination phone number (`AT+CMGS`).
pub fn telephony_send_sms(destination: &str, body: &str) -> Result<u32, i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::TelephonySendSms,
            destination.as_ptr() as u64,
            destination.len() as u64,
            body.as_ptr() as u64,
            body.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

/// Toggles cellular packet data connection (PDP context attach/detach).
pub fn telephony_set_data(enabled: bool) -> Result<bool, i64> {
    let ret = unsafe { syscall1(SyscallNumber::TelephonySetData, if enabled { 1 } else { 0 }) };
    if ret >= 0 {
        Ok(ret != 0)
    } else {
        Err(ret)
    }
}

/// Polls recognized gestures from the multi-touch digitizer engine.
pub fn touch_poll() -> Result<u32, i64> {
    let ret = unsafe { syscall0(SyscallNumber::TouchPoll) };
    if ret >= 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

/// Sets the operational DVFS power performance profile.
pub fn power_set_profile(profile_idx: u32) -> Result<u32, i64> {
    let ret = unsafe { syscall1(SyscallNumber::PowerSetProfile, profile_idx as u64) };
    if ret >= 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

pub fn package_list(out_buf: &mut [u8]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall3(
            SyscallNumber::PackageList,
            RESERVED_CAP_SLOT,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Moves an owned window in the compositor.
pub fn window_set_geometry(
    id: u32,
    x: i32,
    y: i32,
    z: u32,
    visible: bool,
) -> Result<(), i64> {
    let packed = (z as u64) | if visible { 1u64 << 63 } else { 0 };
    let r = unsafe {
        syscall5(
            SyscallNumber::WindowSetGeometry,
            RESERVED_CAP_SLOT,
            id as u64,
            x as i64 as u64,
            y as i64 as u64,
            packed,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(r)
    }
}
/// Focuses the topmost live surface through the display service.
pub fn window_focus(x: u32, y: u32) -> Result<(), i64> {
    let r = unsafe {
        syscall3(
            SyscallNumber::WindowFocus,
            RESERVED_CAP_SLOT,
            x as u64,
            y as u64,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(r)
    }
}

/// Verifies a signed Ring-3 system-service RAPP and returns its service ID.
/// Requires the PID1 service-manager authority and a FileSystemRead capability.
pub fn service_package_verify(path: &str) -> Result<u8, i64> {
    let r = unsafe {
        syscall3(
            SyscallNumber::ServicePackageVerify,
            RESERVED_CAP_SLOT,
            path.as_ptr() as u64,
            path.len() as u64,
        )
    };
    if r >= 0 {
        Ok(r as u8)
    } else {
        Err(r)
    }
}

/// Publishes a heartbeat for the current registered userspace service.
pub fn service_heartbeat(service_id: u8) -> Result<(), i64> {
    let r = unsafe { syscall1(SyscallNumber::ServiceHeartbeat, service_id as u64) };
    if r == 0 {
        Ok(())
    } else {
        Err(r)
    }
}

/// Reads service lifecycle state.
pub fn service_list(out: &mut [u8]) -> Result<usize, i64> {
    let r = unsafe {
        syscall2(
            SyscallNumber::ServiceList,
            out.as_mut_ptr() as u64,
            out.len() as u64,
        )
    };
    if r >= 0 {
        Ok(r as usize)
    } else {
        Err(r)
    }
}
/// Queries stable service metadata. The response is a 12-byte ABI record.
pub fn service_query(service_id: u8, out: &mut [u8; 12]) -> Result<usize, i64> {
    let r = unsafe {
        syscall3(
            SyscallNumber::ServiceQuery,
            service_id as u64,
            out.as_mut_ptr() as u64,
            out.len() as u64,
        )
    };
    if r >= 0 {
        Ok(r as usize)
    } else {
        Err(r)
    }
}

/// Matches a kernel-stamped IPC sender against the currently registered service.
pub fn service_peer_matches(service_id: u8, sender: u64) -> bool {
    if sender == 0 {
        return false;
    }
    let mut record = [0u8; 12];
    let result = unsafe {
        syscall5(
            SyscallNumber::ServiceQuery,
            service_id as u64,
            record.as_mut_ptr() as u64,
            record.len() as u64,
            sender,
            0,
        )
    };
    result == record.len() as i64 && record[0] == service_id && record[11] == 1
}

/// Starts a declared system service. Only PID1/service-manager capability domains may invoke this.
pub fn service_start(service_id: u8) -> Result<u64, i64> {
    let r = unsafe { syscall1(SyscallNumber::ServiceStart, service_id as u64) };
    if r >= 0 {
        Ok(r as u64)
    } else {
        Err(r)
    }
}
/// Stops a declared system service. Only PID1/service-manager capability domains may invoke this.
pub fn service_stop(service_id: u8) -> Result<(), i64> {
    let r = unsafe { syscall1(SyscallNumber::ServiceStop, service_id as u64) };
    if r == 0 {
        Ok(())
    } else {
        Err(r)
    }
}
/// Requests recovery of services currently marked failed.
pub fn service_recover_failed(service_id: u8) -> Result<u64, i64> {
    let r = unsafe { syscall1(SyscallNumber::ServiceRecoverFailed, service_id as u64) };
    if r >= 0 {
        Ok(r as u64)
    } else {
        Err(r)
    }
}

/// Reads a persistent setting.
pub fn settings_get(key: &str, out: &mut [u8]) -> Result<usize, i64> {
    let r = unsafe {
        syscall5(
            SyscallNumber::SettingsGet,
            RESERVED_CAP_SLOT,
            key.as_ptr() as u64,
            key.len() as u64,
            out.len() as u64,
            out.as_mut_ptr() as u64,
        )
    };
    if r >= 0 {
        Ok(r as usize)
    } else {
        Err(r)
    }
}
/// Updates a persistent setting.
pub fn settings_set(key: &str, value: &[u8]) -> Result<(), i64> {
    let r = unsafe {
        syscall5(
            SyscallNumber::SettingsSet,
            RESERVED_CAP_SLOT,
            key.as_ptr() as u64,
            key.len() as u64,
            value.as_ptr() as u64,
            value.len() as u64,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(r)
    }
}

/// Returns live block-device capacity in bytes.
pub fn storage_query() -> Result<u64, i64> {
    let r = unsafe { syscall0(SyscallNumber::StorageQuery) };
    if r >= 0 {
        Ok(r as u64)
    } else {
        Err(r)
    }
}

/// Lists immediate VFS directory children using a read capability.
pub fn fs_list(path: &str, out: &mut [u8]) -> Result<usize, i64> {
    let r = unsafe {
        syscall5(
            SyscallNumber::FsList,
            RESERVED_CAP_SLOT,
            path.as_ptr() as u64,
            path.len() as u64,
            out.as_mut_ptr() as u64,
            out.len() as u64,
        )
    };
    if r >= 0 {
        Ok(r as usize)
    } else {
        Err(r)
    }
}

/// Launches an application or verified package in Ring 3.
pub fn app_launch(app_id: &str) -> Result<u64, i64> {
    let r = unsafe {
        syscall2(
            SyscallNumber::AppLaunch,
            app_id.as_ptr() as u64,
            app_id.len() as u64,
        )
    };
    if r >= 0 {
        Ok(r as u64)
    } else {
        Err(r)
    }
}

/// Queries the active foreground user ID.
pub fn user_get_current() -> u32 {
    unsafe { syscall0(SyscallNumber::UserGetCurrent) as u32 }
}

/// 96-byte kernel-authenticated task security identity descriptor.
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

impl TaskIdentityInfo {
    pub fn package_name(&self) -> &str {
        core::str::from_utf8(&self.package_id[..self.pkg_len as usize]).unwrap_or("")
    }

    pub fn task_name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len as usize]).unwrap_or("")
    }
}

/// Queries the kernel-authenticated identity of a target task.
pub fn task_identity_query(task_id: u64) -> Result<TaskIdentityInfo, i64> {
    let mut info = TaskIdentityInfo {
        task_id: 0,
        user_id: 0,
        is_system: 0,
        is_application: 0,
        name_len: 0,
        pkg_len: 0,
        name: [0u8; 16],
        package_id: [0u8; 32],
        code_digest: [0u8; 32],
        principal_id: 0,
        parent_id: 0,
    };
    let r = unsafe {
        syscall3(
            SyscallNumber::TaskIdentityQuery,
            task_id,
            core::ptr::addr_of_mut!(info) as u64,
            core::mem::size_of::<TaskIdentityInfo>() as u64,
        )
    };
    if r >= 0 {
        Ok(info)
    } else {
        Err(r)
    }
}

/// Extended Android application package metadata for kernel verification.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AndroidPackageMetadata {
    pub version_code: u64,
    pub min_sdk: u32,
    pub target_sdk: u32,
    pub signer_identity: [u8; 32],
    pub candidate_handle: u32,
}

/// Registers a verified Android application package into the kernel package registry with complete security metadata.
pub fn package_register_apk_ext(
    package_id: &str,
    version: (u16, u16, u16),
    version_code: u64,
    min_sdk: u32,
    target_sdk: u32,
    code_digest: &[u8; 32],
    signer_identity: &[u8; 32],
    candidate_handle: u32,
) -> Result<u32, i64> {
    let meta = AndroidPackageMetadata {
        version_code,
        min_sdk,
        target_sdk,
        signer_identity: *signer_identity,
        candidate_handle,
    };
    let ver_packed = ((version.0 as u64) << 32) | ((version.1 as u64) << 16) | (version.2 as u64);
    let r = unsafe {
        syscall5(
            SyscallNumber::PackageRegisterApk,
            package_id.as_ptr() as u64,
            package_id.len() as u64,
            ver_packed,
            code_digest.as_ptr() as u64,
            core::ptr::addr_of!(meta) as u64,
        )
    };
    if r >= 0 {
        Ok(r as u32)
    } else {
        Err(r)
    }
}

/// Reads verified package artifact bytes for the calling task's authenticated package identity.
pub fn package_artifact_read(offset: u32, out_buf: &mut [u8]) -> Result<usize, i64> {
    let r = unsafe {
        syscall3(
            SyscallNumber::PackageArtifactRead,
            offset as u64,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if r >= 0 {
        Ok(r as usize)
    } else {
        Err(r)
    }
}

/// Stores or appends verified package artifact bytes into the kernel package repository.
pub fn package_artifact_store(
    package_name: &str,
    chunk: &[u8],
    append: bool,
) -> Result<(), i64> {
    let r = unsafe {
        syscall5(
            SyscallNumber::PackageArtifactStore,
            package_name.as_ptr() as u64,
            package_name.len() as u64,
            chunk.as_ptr() as u64,
            chunk.len() as u64,
            if append { 1 } else { 0 },
        )
    };
    if r >= 0 {
        Ok(())
    } else {
        Err(r)
    }
}

/// Stores or appends candidate unverified artifact chunk into candidate artifact store.
///
/// If handle is 0, allocates a new candidate artifact session and returns its non-zero handle.
/// If handle > 0, appends chunk to existing candidate artifact session.
pub fn candidate_artifact_store(
    handle: u32,
    chunk: &[u8],
    append: bool,
) -> Result<u32, i64> {
    let r = unsafe {
        syscall5(
            SyscallNumber::CandidateArtifactStore,
            handle as u64,
            chunk.as_ptr() as u64,
            chunk.len() as u64,
            if append { 1 } else { 0 },
            0,
        )
    };
    if r >= 0 {
        Ok(r as u32)
    } else {
        Err(r)
    }
}

/// Reads candidate artifact bytes for verification by the package coordinator.
pub fn candidate_artifact_read(
    handle: u32,
    offset: u32,
    out_buf: &mut [u8],
) -> Result<usize, i64> {
    let r = unsafe {
        syscall4(
            SyscallNumber::CandidateArtifactRead,
            handle as u64,
            offset as u64,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    };
    if r >= 0 {
        Ok(r as usize)
    } else {
        Err(r)
    }
}

/// Registers a verified Android application package into the kernel package registry.
///
/// On success, returns the allocated stable Android application UID in range 10000..19999.
pub fn package_register_apk(
    package_id: &str,
    version: (u16, u16, u16),
    code_digest: &[u8; 32],
) -> Result<u32, i64> {
    let ver_packed = ((version.0 as u64) << 32) | ((version.1 as u64) << 16) | (version.2 as u64);
    let r = unsafe {
        syscall5(
            SyscallNumber::PackageRegisterApk,
            package_id.as_ptr() as u64,
            package_id.len() as u64,
            ver_packed,
            code_digest.as_ptr() as u64,
            code_digest.len() as u64,
        )
    };
    if r >= 0 {
        Ok(r as u32)
    } else {
        Err(r)
    }
}

/// Requests switching the active foreground user.
pub fn user_switch(target_uid: u32) -> Result<(), i64> {
    let r = unsafe { syscall1(SyscallNumber::UserSwitch, target_uid as u64) };
    if r == 0 {
        Ok(())
    } else {
        Err(r)
    }
}

/// User lock/unlock status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserLockState {
    Unlocked = 0,
    Locked = 1,
    Uninitialized = 2,
    Lockout = 3,
}

/// Queries user lock state. Returns Unlocked, Locked, Uninitialized, or Lockout.
pub fn user_get_lock_state(uid: u32) -> Result<UserLockState, i64> {
    let r = unsafe { syscall1(SyscallNumber::UserLockState, uid as u64) };
    match r {
        0 => Ok(UserLockState::Unlocked),
        1 => Ok(UserLockState::Locked),
        2 => Ok(UserLockState::Uninitialized),
        3 => Ok(UserLockState::Lockout),
        err => Err(err),
    }
}

/// Establishes or updates credentials for a user account.
/// If an existing credential is set, `old_secret` must verify before updating.
/// For first-boot credential setup (no prior secret), `old_secret` may be None.
pub fn user_change_credential(uid: u32, secret: &[u8], old_secret: Option<&[u8]>) -> Result<(), i64> {
    let (old_ptr, old_len) = match old_secret {
        Some(s) => (s.as_ptr() as u64, s.len() as u64),
        None => (0, 0),
    };
    let r = unsafe {
        syscall5(
            SyscallNumber::UserSetCredential,
            uid as u64,
            secret.as_ptr() as u64,
            secret.len() as u64,
            old_ptr,
            old_len,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(r)
    }
}

/// Unlocks a user account with candidate credentials.
pub fn user_unlock(uid: u32, secret: &[u8]) -> Result<(), i64> {
    let r = unsafe {
        syscall3(
            SyscallNumber::UserUnlock,
            uid as u64,
            secret.as_ptr() as u64,
            secret.len() as u64,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(r)
    }
}


/// Establishes the first credential for a locked, credential-less account.
/// The kernel rejects this operation once a credential already exists.
pub fn user_set_credential(uid: u32, secret: &[u8]) -> Result<(), i64> {
    // WHY five arguments: the kernel's UserSetCredential takes a1=uid,
    // a2=secret_ptr, a3=secret_len, a4=old_secret_ptr, a5=old_secret_len. This
    // call establishes a credential on an account that has none, so the old
    // secret is `None` and must be passed as explicit zeros. Passing three
    // arguments left a4/a5 holding whatever the register file carried, and the
    // kernel read a nonzero garbage length as a request to copy an old secret
    // from a wild pointer, which it refuses - so every first-boot PIN setup
    // failed its write while the shell reported success.
    let r = unsafe {
        syscall5(
            SyscallNumber::UserSetCredential,
            uid as u64,
            secret.as_ptr() as u64,
            secret.len() as u64,
            0,
            0,
        )
    };
    if r == 0 { Ok(()) } else { Err(r) }
}

/// Whether the account holds a credential.
///
/// WHY this is not `user_get_lock_state`: `Unlocked` is what a credential-less
/// account reports once it has been swiped past, so the lock state cannot say
/// whether a PIN exists. `Err` means the account layer refused the query, which
/// is not the same answer as "no".
pub fn user_has_credential(uid: u32) -> Result<bool, i64> {
    let r = unsafe { syscall1(SyscallNumber::UserHasCredential, uid as u64) };
    match r {
        0 => Ok(false),
        1 => Ok(true),
        err => Err(err),
    }
}

/// Removes the screen lock from an account, leaving it credential-less again.
///
/// `secret` is the credential currently set: the kernel verifies it before it
/// clears anything, because this is the one credential operation that lowers
/// what the device demands. An account with no credential rejects the call.
pub fn user_clear_credential(uid: u32, secret: &[u8]) -> Result<(), i64> {
    let r = unsafe {
        syscall3(
            SyscallNumber::UserClearCredential,
            uid as u64,
            secret.as_ptr() as u64,
            secret.len() as u64,
        )
    };
    if r == 0 { Ok(()) } else { Err(r) }
}
/// Locks a user account.
pub fn user_lock(uid: u32) -> Result<(), i64> {
    let r = unsafe { syscall1(SyscallNumber::UserLock, uid as u64) };
    if r == 0 {
        Ok(())
    } else {
        Err(r)
    }
}

/// Posts a notification from the calling application.
pub fn notification_post(pkg: &str, channel: &str) -> Result<u64, i64> {
    let r = unsafe {
        syscall4(
            SyscallNumber::NotificationPost,
            pkg.as_ptr() as u64,
            pkg.len() as u64,
            channel.as_ptr() as u64,
            channel.len() as u64,
        )
    };
    if r >= 0 {
        Ok(r as u64)
    } else {
        Err(r)
    }
}

/// Cancels an active notification.
pub fn notification_cancel(pkg: &str, notif_id: u64) -> Result<(), i64> {
    let r = unsafe {
        syscall3(
            SyscallNumber::NotificationCancel,
            pkg.as_ptr() as u64,
            pkg.len() as u64,
            notif_id,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(r)
    }
}

/// Queries count of active notifications for a user.
pub fn notification_query(user_id: u32, is_locked: bool) -> Result<usize, i64> {
    let r = unsafe {
        syscall2(
            SyscallNumber::NotificationQuery,
            user_id as u64,
            if is_locked { 1 } else { 0 },
        )
    };
    if r >= 0 {
        Ok(r as usize)
    } else {
        Err(r)
    }
}

/// Queries active notification records for a user into a serialized buffer.
pub fn notification_query_records(user_id: u32, is_locked: bool, buf: &mut [u8]) -> Result<usize, i64> {
    let r = unsafe {
        syscall4(
            SyscallNumber::NotificationQuery,
            user_id as u64,
            if is_locked { 1 } else { 0 },
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
        )
    };
    if r >= 0 {
        Ok(r as usize)
    } else {
        Err(r)
    }
}

/// Revokes a granted sensitive permission from a task.
pub fn permission_revoke(task_id: u64, perm_id: u32) -> Result<(), i64> {
    let r = unsafe { syscall2(SyscallNumber::PermissionRevoke, task_id, perm_id as u64) };
    if r == 0 {
        Ok(())
    } else {
        Err(r)
    }
}

/// Queries hardware availability status for a setting/hardware category (0=available, 1=simulated, 2=unavailable).
pub fn settings_hardware_status(category: &str) -> Result<i64, i64> {
    let r = unsafe {
        syscall2(
            SyscallNumber::SettingsHardwareStatus,
            category.as_ptr() as u64,
            category.len() as u64,
        )
    };
    if r >= 0 {
        Ok(r)
    } else {
        Err(r)
    }
}

/// Physical RAM telemetry returned by `memory_telemetry()`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryTelemetry {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
}

/// Enumerable task record returned by `task_enumerate()`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskRecord {
    pub task_id: u64,
    pub name: [u8; 16],
    pub name_len: u8,
    pub state: u8, // 0=Ready, 1=Running, 2=Blocked
    pub _reserved: [u8; 6],
    pub cpu_ticks: u64,
    pub mem_bytes: u64,
}

impl TaskRecord {
    pub fn name_str(&self) -> &str {
        let len = (self.name_len as usize).min(16);
        core::str::from_utf8(&self.name[..len]).unwrap_or("unknown")
    }
}

/// Queries physical RAM telemetry from the kernel.
pub fn memory_telemetry() -> Result<MemoryTelemetry, i64> {
    let mut telem = MemoryTelemetry {
        total_bytes: 0,
        used_bytes: 0,
        free_bytes: 0,
    };
    let r = unsafe {
        syscall1(
            SyscallNumber::MemoryTelemetry,
            core::ptr::addr_of_mut!(telem) as u64,
        )
    };
    if r == 0 {
        Ok(telem)
    } else {
        Err(r)
    }
}

/// Enumerates active running tasks from the kernel scheduler.
pub fn task_enumerate(out: &mut [TaskRecord]) -> Result<usize, i64> {
    if out.is_empty() {
        return Ok(0);
    }
    let r = unsafe {
        syscall2(
            SyscallNumber::TaskEnumerate,
            out.as_mut_ptr() as u64,
            out.len() as u64,
        )
    };
    if r >= 0 {
        Ok(r as usize)
    } else {
        Err(r)
    }
}


// -----------------------------------------------------------------------------
// Phase C1: Browser Platform Prerequisites & POSIX Compatibility Syscalls
// -----------------------------------------------------------------------------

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

/// Maps an anonymous memory region into the calling process address space.
/// Enforces W^X and places guard pages. Requires CapType::MemoryHeap.
pub fn mem_map(addr: u64, len: u64, prot: u32, flags: u32) -> Result<*mut u8, i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::MemMap,
            addr,
            len,
            prot as u64,
            flags as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as *mut u8)
    } else {
        Err(ret)
    }
}

/// Unmaps a mapped user memory region. Requires CapType::MemoryHeap.
pub fn mem_unmap(addr: *mut u8, len: u64) -> Result<(), i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::MemUnmap,
            addr as u64,
            len,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Lends memory pages to a target task. Requires CapType::MemoryHeap.
pub fn mem_lend(receiver_task_id: u64, start_addr: u64, len: usize, rights: u32, out_borrower_vaddr: &mut u64) -> Result<u64, i64> {
    let ret = unsafe {
        syscall5(
            SyscallNumber::MemLend,
            receiver_task_id,
            start_addr,
            len as u64,
            rights as u64,
            out_borrower_vaddr as *mut u64 as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as u64)
    } else {
        Err(ret)
    }
}

/// Returns or revokes an active memory loan, restoring lender access.
pub fn mem_return(lend_handle: u64) -> Result<(), i64> {
    let ret = unsafe {
        syscall1(
            SyscallNumber::MemReturn,
            lend_handle,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Permanently transfers ownership of memory pages to a recipient task. Requires CapType::MemoryHeap.
pub fn mem_transfer(receiver_task_id: u64, start_addr: u64, len: usize, out_receiver_vaddr: &mut u64) -> Result<u64, i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::MemTransfer,
            receiver_task_id,
            start_addr,
            len as u64,
            out_receiver_vaddr as *mut u64 as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as u64)
    } else {
        Err(ret)
    }
}

/// Reads the encoded 512-byte durable OTA `MetadataRecord` from the kernel.
/// Requires `CapabilityType::OtaManagement` with READ rights.
pub fn ota_get_state(out_record: &mut [u8; 512]) -> Result<usize, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::OtaGetState,
            out_record.as_mut_ptr() as u64,
            out_record.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

/// Checks whether an Ed25519 update publisher public key is trusted and unrevoked.
/// Requires `CapabilityType::OtaManagement` with READ rights.
pub fn ota_check_publisher(pubkey: &[u8; 32]) -> Result<bool, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::OtaCheckPublisher,
            pubkey.as_ptr() as u64,
            pubkey.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret != 0)
    } else {
        Err(ret)
    }
}

/// Verifies and stages a signed OTA package into the inactive A/B slot.
/// Returns `(target_slot_index, version)` on success.
/// Requires `CapabilityType::OtaManagement` with WRITE rights.
pub fn ota_stage_package(
    package: &[u8],
    expected_board: u32,
    expected_arch: u32,
) -> Result<(u32, u32), i64> {
    let mut info = [0u8; 8];
    let ret = unsafe {
        syscall5(
            SyscallNumber::OtaStagePackage,
            package.as_ptr() as u64,
            package.len() as u64,
            expected_board as u64,
            expected_arch as u64,
            info.as_mut_ptr() as u64,
        )
    };
    if ret >= 0 {
        let slot_idx = u32::from_le_bytes([info[0], info[1], info[2], info[3]]);
        let version = u32::from_le_bytes([info[4], info[5], info[6], info[7]]);
        Ok((slot_idx, version))
    } else {
        Err(ret)
    }
}

/// Asks the device whether it would admit this OTA package under its own
/// signature policy.
///
/// Returns `Ok(false)` when the device refuses the package. The device's
/// post-quantum policy lives in the kernel, so a caller in userspace cannot
/// answer this for itself; asking is what keeps an update surface from
/// reporting a package as available that the device would then refuse.
///
/// Requires `CapabilityType::OtaManagement` with READ rights.
pub fn ota_package_admitted(package: &[u8]) -> Result<bool, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::OtaPackageAdmitted,
            package.as_ptr() as u64,
            package.len() as u64,
        )
    };
    if ret >= 0 {
        Ok(ret != 0)
    } else {
        Err(ret)
    }
}

/// Confirms an active `Testing` trial boot slot as `Valid`.
/// Requires `CapabilityType::OtaManagement` with WRITE rights.
pub fn ota_confirm_trial() -> Result<bool, i64> {
    let ret = unsafe { syscall0(SyscallNumber::OtaConfirmTrial) };
    if ret >= 0 {
        Ok(ret != 0)
    } else {
        Err(ret)
    }
}

/// Rolls back from the active slot to the alternate `Valid` slot, returning the new active slot index.
/// Requires `CapabilityType::OtaManagement` with WRITE rights.
pub fn ota_rollback_slot() -> Result<u32, i64> {
    let ret = unsafe { syscall0(SyscallNumber::OtaRollbackSlot) };
    if ret >= 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

/// Queries the caller-scoped 32-byte off-disk virtual-device trust root (`opt/interos.device_rot`)
/// from the kernel when provisioned. Requires `CapabilityType::KeystoreAccess` with READ rights.
pub fn device_trust_root() -> Result<[u8; 32], i64> {
    let mut out = [0u8; 32];
    let ret = unsafe {
        syscall2(
            SyscallNumber::DeviceTrustRoot,
            out.as_mut_ptr() as u64,
            out.len() as u64,
        )
    };
    if ret == 32 {
        Ok(out)
    } else {
        Err(ret)
    }
}

/// Spawns a new user thread within the current process address space.
/// Requires CapType::ProcessThreads.
pub fn thread_spawn(entry_point: u64, stack_ptr: u64, tls_base: u64, arg: u64) -> Result<u64, i64> {
    let ret = unsafe {
        syscall4(
            SyscallNumber::ThreadSpawn,
            entry_point,
            stack_ptr,
            tls_base,
            arg,
        )
    };
    if ret >= 0 {
        Ok(ret as u64)
    } else {
        Err(ret)
    }
}

/// Terminates the calling thread. Does not return.
pub fn thread_exit(exit_code: i32) -> ! {
    unsafe {
        syscall1(SyscallNumber::ThreadExit, exit_code as u64);
    }
    loop {
        core::hint::spin_loop();
    }
}

/// Waits on a futex address if *uaddr == expected_val.
pub fn futex_wait(uaddr: *const u32, expected_val: u32, timeout_ns: u64) -> Result<bool, i64> {
    let ret = unsafe {
        syscall3(
            SyscallNumber::FutexWait,
            uaddr as u64,
            expected_val as u64,
            timeout_ns,
        )
    };
    if ret >= 0 {
        Ok(ret != 0)
    } else {
        Err(ret)
    }
}

/// Wakes up to max_count threads waiting on a futex address.
pub fn futex_wake(uaddr: *const u32, max_count: u32) -> Result<u32, i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::FutexWake,
            uaddr as u64,
            max_count as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as u32)
    } else {
        Err(ret)
    }
}

/// Obtains current time for specified clock.
pub fn clock_gettime(clock_id: u32, ts: &mut Timespec) -> Result<(), i64> {
    let ret = unsafe {
        syscall2(
            SyscallNumber::ClockGettime,
            clock_id as u64,
            ts as *mut Timespec as u64,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Suspends execution for the specified duration.
pub fn nanosleep(req: &Timespec, rem: Option<&mut Timespec>) -> Result<(), i64> {
    let rem_ptr = match rem {
        Some(r) => r as *mut Timespec as u64,
        None => 0,
    };
    let ret = unsafe {
        syscall2(
            SyscallNumber::Nanosleep,
            req as *const Timespec as u64,
            rem_ptr,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Waits for events on file descriptors.
pub fn poll(fds: &mut [PollFd], timeout_ms: i32) -> Result<usize, i64> {
    let ret = unsafe {
        syscall3(
            SyscallNumber::Poll,
            fds.as_mut_ptr() as u64,
            fds.len() as u64,
            timeout_ms as u64,
        )
    };
    if ret >= 0 {
        Ok(ret as usize)
    } else {
        Err(ret)
    }
}

#[cfg(test)]
mod abi_tests {
    use super::*;

    #[test]
    fn artifact_record_sizes_and_field_offsets_are_pinned() {
        assert_eq!(core::mem::size_of::<ArtifactIdentityRecord>(), 64);
        assert_eq!(core::mem::offset_of!(ArtifactIdentityRecord, version), 0);
        assert_eq!(core::mem::offset_of!(ArtifactIdentityRecord, status), 4);
        assert_eq!(core::mem::offset_of!(ArtifactIdentityRecord, inode), 8);
        assert_eq!(core::mem::offset_of!(ArtifactIdentityRecord, generation), 16);
        assert_eq!(core::mem::offset_of!(ArtifactIdentityRecord, size), 24);
        assert_eq!(core::mem::offset_of!(ArtifactIdentityRecord, payload_id), 32);

        assert_eq!(core::mem::size_of::<ArtifactReplaceRequest>(), 368);
        assert_eq!(core::mem::align_of::<ArtifactReplaceRequest>(), 16);
        assert_eq!(core::mem::offset_of!(ArtifactReplaceRequest, version), 0);
        assert_eq!(core::mem::offset_of!(ArtifactReplaceRequest, flags), 4);
        assert_eq!(core::mem::offset_of!(ArtifactReplaceRequest, candidate_fd), 8);
        assert_eq!(core::mem::offset_of!(ArtifactReplaceRequest, reserved), 12);
        assert_eq!(
            core::mem::offset_of!(ArtifactReplaceRequest, expected_old_generation),
            16
        );
        assert_eq!(
            core::mem::offset_of!(ArtifactReplaceRequest, expected_payload_size),
            24
        );
        assert_eq!(
            core::mem::offset_of!(ArtifactReplaceRequest, expected_old_payload_id),
            32
        );
        assert_eq!(
            core::mem::offset_of!(ArtifactReplaceRequest, expected_payload_id),
            64
        );
        assert_eq!(
            core::mem::offset_of!(ArtifactReplaceRequest, target_path_len),
            96
        );
        assert_eq!(
            core::mem::offset_of!(ArtifactReplaceRequest, reserved2),
            100
        );
        assert_eq!(
            core::mem::offset_of!(ArtifactReplaceRequest, target_path),
            104
        );

        assert_eq!(core::mem::size_of::<ArtifactRemoveRequest>(), 56);
        assert_eq!(core::mem::offset_of!(ArtifactRemoveRequest, version), 0);
        assert_eq!(core::mem::offset_of!(ArtifactRemoveRequest, flags), 4);
        assert_eq!(core::mem::offset_of!(ArtifactRemoveRequest, fd), 8);
        assert_eq!(core::mem::offset_of!(ArtifactRemoveRequest, reserved), 12);
        assert_eq!(
            core::mem::offset_of!(ArtifactRemoveRequest, expected_generation),
            16
        );
        assert_eq!(
            core::mem::offset_of!(ArtifactRemoveRequest, expected_payload_id),
            24
        );
    }

    #[test]
    fn artifact_identity_decoder_rejects_unknown_versions_and_statuses() {
        let mut bytes = [0u8; 64];
        bytes[0..4].copy_from_slice(&ARTIFACT_RECORD_VERSION.to_le_bytes());
        bytes[4..8].copy_from_slice(&ARTIFACT_STATUS_PUBLISHED.to_le_bytes());
        bytes[8..16].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        bytes[16..24].copy_from_slice(&9u64.to_le_bytes());
        bytes[24..32].copy_from_slice(&4096u64.to_le_bytes());
        bytes[32..64].copy_from_slice(&[0xA5u8; 32]);

        let record = decode_artifact_identity_record(&bytes).expect("valid identity record");
        assert_eq!(record.inode, 0x0102_0304_0506_0708);
        assert_eq!(record.generation, 9);
        assert_eq!(record.size, 4096);
        assert_eq!(record.payload_id, [0xA5u8; 32]);

        bytes[0..4].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(decode_artifact_identity_record(&bytes), Err(-3));
        bytes[0..4].copy_from_slice(&ARTIFACT_RECORD_VERSION.to_le_bytes());
        bytes[4..8].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(decode_artifact_identity_record(&bytes), Err(-3));
    }

    #[test]
    fn artifact_request_constructors_produce_canonical_records() {
        let replace = ArtifactReplaceRequest::new(
            7,
            3,
            4096,
            [0x11; 32],
            [0x22; 32],
            "/data/models/example.gguf",
        )
        .expect("valid replacement request");
        assert_eq!(replace.version, ARTIFACT_RECORD_VERSION);
        assert_eq!(replace.flags, 0);
        assert_eq!(replace.reserved, 0);
        assert_eq!(replace.reserved2, 0);
        assert_eq!(replace.candidate_fd, 7);
        assert_eq!(replace.expected_old_generation, 3);
        assert_eq!(replace.expected_payload_size, 4096);
        assert_eq!(replace.target_path_len, 25);
        assert_eq!(&replace.target_path[..25], b"/data/models/example.gguf");

        assert!(ArtifactReplaceRequest::new(
            7,
            3,
            4096,
            [0x11; 32],
            [0x22; 32],
            "/data/models/bad\0.gguf",
        )
        .is_err());

        let remove = ArtifactRemoveRequest::new(9, 4, [0x33; 32]);
        assert_eq!(remove.version, ARTIFACT_RECORD_VERSION);
        assert_eq!(remove.flags, 0);
        assert_eq!(remove.reserved, 0);
        assert_eq!(remove.fd, 9);
        assert_eq!(remove.expected_generation, 4);
        assert_eq!(remove.expected_payload_id, [0x33u8; 32]);
    }

    /// Pins the `FsStat` record the kernel writes, byte for byte.
    ///
    /// WHY this test lives here and not only in the kernel: both sides describe
    /// the same 96 bytes independently, and a drift would not fail a compile --
    /// it would hand a caller a plausible-looking wrong stat. The kernel's own
    /// `fs_stat_record_layout_is_pinned` writes these offsets; this one decodes
    /// them.
    #[test]
    fn fs_stat_record_is_decoded_at_the_documented_offsets() {
        let mut buf = [0u8; FILE_STAT_BYTES];
        buf[0..8].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        buf[8..12].copy_from_slice(&0x1122_3344u32.to_le_bytes());
        buf[12..16].copy_from_slice(&0x5566_7788u32.to_le_bytes());
        buf[16..18].copy_from_slice(&0x99AAu16.to_le_bytes());
        buf[18..20].copy_from_slice(&0xBBCCu16.to_le_bytes());
        buf[20..28].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        buf[28..36].copy_from_slice(&0x8877_6655_4433_2211u64.to_le_bytes());
        buf[36..44].copy_from_slice(&0xAABB_CCDD_EEFF_0011u64.to_le_bytes());
        buf[44..48].copy_from_slice(&2u32.to_le_bytes());
        buf[48] = 1;
        buf[56..88].copy_from_slice(&[0xA5u8; 32]);
        buf[88..96].copy_from_slice(&0x1234_5678_9ABC_DEF0u64.to_le_bytes());

        let parsed = FileStatRecord::parse(&buf).expect("a full record decodes");
        assert_eq!(parsed.inode, 0x0102_0304_0506_0708);
        assert_eq!(parsed.uid, 0x1122_3344);
        assert_eq!(parsed.gid, 0x5566_7788);
        assert_eq!(parsed.mode, 0x99AA);
        assert_eq!(parsed.nlink, 0xBBCC);
        assert_eq!(parsed.atime, 0x1122_3344_5566_7788);
        assert_eq!(parsed.mtime, 0x8877_6655_4433_2211);
        assert_eq!(parsed.ctime, 0xAABB_CCDD_EEFF_0011);
        assert_eq!(parsed.file_type, 2, "ReadOnlySystem is declared second");
        assert!(parsed.read_only);
        assert_eq!(parsed.sha256, [0xA5u8; 32]);
        assert_eq!(parsed.size, 0x1234_5678_9ABC_DEF0);
    }

    /// A short buffer must be refused, not filled with zeroes: a truncated stat
    /// would otherwise report a wrong size that looks self-consistent.
    #[test]
    fn malformed_stat_tags_are_refused_without_truncation() {
        let mut buf = [0u8; FILE_STAT_BYTES];
        buf[45] = 1;
        assert!(FileStatRecord::parse(&buf).is_none());
        buf[45] = 0;
        buf[49] = 1;
        assert!(FileStatRecord::parse(&buf).is_none());
    }

    #[test]
    fn a_short_stat_record_is_refused() {
        assert!(FileStatRecord::parse(&[0u8; FILE_STAT_BYTES - 1]).is_none());
        assert!(FileStatRecord::parse(&[]).is_none());
    }

    #[test]
    fn cap_type_constants_match_kernel_encoding() {
        assert_eq!(cap_type::SERIAL_OUTPUT, 1);
        assert_eq!(cap_type::FRAMEBUFFER_DIRECT, 2);
        assert_eq!(cap_type::TIMER_TICK_READ, 3);
        assert_eq!(cap_type::HARDWARE_PORT_IO, 4);
        assert_eq!(cap_type::IPC_SEND, 5);
        assert_eq!(cap_type::IPC_RECEIVE, 6);
        assert_eq!(cap_type::PROCESS_SPAWN, 7);
        assert_eq!(cap_type::PROCESS_KILL, 8);
        assert_eq!(cap_type::FILE_SYSTEM_READ, 9);
        assert_eq!(cap_type::FILE_SYSTEM_WRITE, 10);
        assert_eq!(cap_type::STORAGE_RAW_BLOCK, 11);
        assert_eq!(cap_type::NETWORK_SOCKET, 12);
        assert_eq!(cap_type::NETWORK_SEND, 13);
        assert_eq!(cap_type::NETWORK_RECEIVE, 14);
        assert_eq!(cap_type::SHM_PRODUCER, 15);
        assert_eq!(cap_type::SHM_CONSUMER, 16);
        assert_eq!(cap_type::EVENT_POLL, 17);
        assert_eq!(cap_type::SYSTEM_CONTROL, 18);
        assert_eq!(cap_type::REALTIME_CLOCK_READ, 24);
        assert_eq!(cap_type::MEMORY_HEAP, 29);
        assert_eq!(cap_type::PROCESS_THREADS, 30);
        assert_eq!(cap_type::INFERENCE_SERVICE, 31);
        assert_eq!(cap_type::SEARCH_SERVICE, 32);
        assert_eq!(cap_type::AGENT_TASK, 33);
        assert_eq!(cap_type::VOICE_SERVICE, 34);
        assert_eq!(cap_type::AUDIO_CAPTURE, 35);
        assert_eq!(cap_type::OTA_MANAGEMENT, 43);
    }

    /// The receiver-side gate is only as real as the number it calls. A drift
    /// here would send the authorization question to a different syscall, and
    /// that syscall's answer would be read as a capability verdict.
    #[test]
    fn appmcp_authorize_is_syscall_166() {
        assert_eq!(SyscallNumber::AppMcpAuthorize as u64, 166);
        assert_eq!(SyscallNumber::ConsentQuery as u64, 165);
    }

    /// The bug this pins: the apps gated a tool request on `cap_handle != 0`,
    /// so any non-zero integer authorized it. The fix asks the kernel instead,
    /// and the kernel's answer must be read fail-closed.
    ///
    /// WHAT THIS EXERCISES: the interpreter every authorization answer passes
    /// through, over the codes the kernel declares and over answers it does not.
    /// WHAT IT CANNOT EXERCISE: the `syscall` instruction itself, which needs a
    /// running kernel. The kernel's own `sys_appmcp_authorize` decides which of
    /// these codes a given claim produces.
    #[test]
    fn only_a_zero_answer_is_a_grant() {
        assert_eq!(appmcp_verdict(0), Ok(()));

        // Every refusal the kernel declares for this call.
        assert_eq!(appmcp_verdict(-1), Err(-1)); // PermissionDenied
        assert_eq!(appmcp_verdict(-3), Err(-3)); // InvalidArguments

        // Every other negative code, including ones this call never returns.
        for code in -4096i64..0 {
            assert_eq!(appmcp_verdict(code), Err(code), "negative {code} was read as a grant");
        }

        // A positive answer is not a count here. An unknown positive code must
        // refuse, not succeed: `ret >= 0` would have granted it.
        for code in 1i64..=4096 {
            assert_eq!(appmcp_verdict(code), Err(code), "positive {code} was read as a grant");
        }
        assert_eq!(appmcp_verdict(i64::MAX), Err(i64::MAX));
        assert_eq!(appmcp_verdict(i64::MIN), Err(i64::MIN));
    }
}
