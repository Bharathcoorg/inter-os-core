// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! AArch64 Zero-Trust Capability Security Subsystem
//!
//! Enforces zero ambient authority: all privileged operations (UART logging,
//! framebuffer scanout, timer reading, storage blocks, IPC message channels)
//! require an explicit, unforgeable capability token.

extern crate alloc;
use alloc::vec::Vec;
use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CapabilityId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityType {
    SerialOutput,
    FrameBufferDirect,
    TimerTickRead,
    IpcSend,
    IpcReceive,
    StorageBlockRead,
    StorageBlockWrite,
    TelephonyModem,
    MeshNetworkTransmit,
    MeshNetworkReceive,
    AndroidContainerGuest,
    WasmExecute,
    SocialRecoveryEnclave,
    OtaUpdateManagement,
    AudioStreamDirect,
    CameraCaptureDirect,
    SmsDispatchDirect,
    NfcSecureElement,
    SensorTelemetryRead,
    BluetoothDirect,
    WifiNetworkDirect,
    GpsTelemetryRead,
    HapticsActuatorDirect,
    BiometricAuthEnclave,
    UsbPowerDeliveryDirect,
    NeuralProcessingUnitDirect,
    CpuSmpGovernorDirect,
    SimCardSecureElement,
    DisplayControllerDirect,
    StrongBoxSecureEnclave,
    RemoteKillSwitchDirect,
    InputDevice,
    DisplayServer,
    FileSystemRead,
    FileSystemWrite,
    EventPoll,
    CryptoEntropyRead,
    SystemResource,
    MemoryHeap,
    ProcessSpawn,
    ProcessKill,
    RealtimeClockRead,
    ContentIndex,
    ContentIntent,
    SurfaceCapture,
    SurfaceCreate,
    ProcessThreads,
    InferenceService,
    SearchService,
    /// The package-manager authority: install/uninstall device-wide packages
    /// through the capability-41-gated lifecycle syscalls (27/120). Mirrors the
    /// x86 `PackageInstall` (41); like x86, no application is minted this — the
    /// authority belongs to the package/update service alone, and on AArch64
    /// that service does not exist yet, so every caller is refused fail-closed.
    PackageInstall,
    /// Permission to create and bind UDP sockets (raw 12, x86 `NetworkSocket`).
    ///
    /// G-1 step 3 of the networking arch-parity increment: the wired socket-table
    /// surface (syscalls 21/23/96) consults these three types through the
    /// kernel-core `SocketCapabilityGate` seam. Like x86, the manifest ladder and
    /// `requires_platform_publisher` keep raws 12/13/14 out of every application
    /// reach — the supervisor mints them to the network service (netd, service id
    /// 4) alone, and the launch path's `manifest_cap_mapping` exclusion stands.
    NetworkSocket,
    /// Permission to transmit network datagrams (raw 13, x86 `NetworkSend`).
    /// Minted to netd alongside `NetworkSocket`; no wired syscall spends it yet
    /// (the transmit datapath — syscalls 22/95 — is a named -ENOSYS refusal
    /// until the kernel-core datapath port lands), so the authority exists at the
    /// canonical raw before the datapath does, matching the x86 grant shape.
    NetworkSend,
    /// Permission to receive network datagrams (raw 14, x86 `NetworkReceive`).
    /// Spent by syscall 23 (`NetRecvFrom`) and consulted by the receive seam.
    NetworkReceive,
}

impl CapabilityType {
    /// Resolve a canonical raw capability number to its type.
    ///
    /// The raw numbering is x86_64's canonical scheme
    /// (`kernel/src/capability/mod.rs`, `docs/APPMCP_SPECIFICATION.md`), so
    /// raw 33 is `AgentTask` there — the authority gating the APP-MCP agent
    /// tool-invocation flows. This enum carries NO `AgentTask` variant and
    /// the agent-plan machinery that carries it does not exist on this port,
    /// so raw 33 answers `None` and the lookup arms (CapLookup 132,
    /// CapHandleLookup 150) turn that into `-EINVAL`.
    ///
    /// WHY fail closed: raw 33 previously resolved to `DisplayServer` here,
    /// so a userspace `cap_type::AGENT_TASK` lookup (SDK
    /// `interos-std`, e.g. the agent manager's tool-capability handle
    /// requests) was answered from the DisplayServer authority — a
    /// fabricated authority, since x86's AgentTask carries no display rights.
    /// Fail-closed is the safe direction and mirrors the RISC-V fix
    /// (`kernel-riscv64/src/capability.rs`). Asymmetry note: this port has
    /// no `to_raw` for ANY type (x86 does, `AgentTask => 33`), so nothing
    /// depends on a reverse mapping; `DisplayServer` is minted by ENUM
    /// everywhere (the `services.rs` service ladder, the boot self-tests)
    /// and stays fully reachable — only the raw-to-type lookup direction
    /// changed.
    pub fn from_raw(val: u64) -> Option<Self> {
        match val {
            1 => Some(CapabilityType::SerialOutput),
            2 => Some(CapabilityType::FrameBufferDirect),
            3 => Some(CapabilityType::TimerTickRead),
            5 => Some(CapabilityType::IpcSend),
            6 => Some(CapabilityType::IpcReceive),
            7 => Some(CapabilityType::ProcessSpawn),
            8 => Some(CapabilityType::ProcessKill),
            9 => Some(CapabilityType::FileSystemRead),
            10 => Some(CapabilityType::FileSystemWrite),
            11 => Some(CapabilityType::StorageBlockRead),
            12 => Some(CapabilityType::NetworkSocket),
            13 => Some(CapabilityType::NetworkSend),
            14 => Some(CapabilityType::NetworkReceive),
            17 => Some(CapabilityType::EventPoll),
            18 => Some(CapabilityType::SystemResource),
            24 => Some(CapabilityType::RealtimeClockRead),
            25 => Some(CapabilityType::ContentIndex),
            26 => Some(CapabilityType::ContentIntent),
            27 => Some(CapabilityType::SurfaceCapture),
            28 => Some(CapabilityType::AudioStreamDirect),
            29 => Some(CapabilityType::MemoryHeap),
            30 => Some(CapabilityType::ProcessThreads),
            31 => Some(CapabilityType::InferenceService),
            32 => Some(CapabilityType::SearchService),
            38 => Some(CapabilityType::CryptoEntropyRead),
            41 => Some(CapabilityType::PackageInstall),
            42 => Some(CapabilityType::SurfaceCreate),
            // Fail closed: unknown raws AND canonical raws whose x86_64 type
            // this enum does not carry (e.g. 33 `AgentTask`) answer None, so
            // CapLookup/CapHandleLookup refuse instead of answering from an
            // unrelated type. Raw 33 is the regression case — it used to
            // resolve to DisplayServer here.
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rights(pub u32);

impl Rights {
    pub const NONE: Rights = Rights(0);
    pub const READ: Rights = Rights(1 << 0);
    pub const WRITE: Rights = Rights(1 << 1);
    pub const EXECUTE: Rights = Rights(1 << 2);
    pub const GRANT: Rights = Rights(1 << 3);
    pub const REVOKE: Rights = Rights(1 << 4);
    pub const INVOKE: Rights = Rights(1 << 5);
    pub const ADMIN: Rights = Rights(1 << 6);

    pub fn contains(self, required: Rights) -> bool {
        (self.0 & required.0) == required.0
    }

    pub fn union(self, other: Rights) -> Rights {
        Rights(self.0 | other.0)
    }
}

impl core::ops::BitOr for Rights {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Rights(self.0 | rhs.0)
    }
}

impl fmt::Debug for Rights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Rights({:#x})", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapError {
    CapabilityNotFound,
    PermissionDenied,
    TypeMismatch,
    TargetMismatch,
    TableFull,
}

/// Maximum number of capabilities a single [`CapabilityTable`] may hold.
///
/// WHY 32: the largest legitimate simultaneous holding of ANY table built by
/// this kernel is the service-start ladder's launcher grant set — 20 entries
/// (3 base + 5 compositor/launcher branch + 4 common + 2 filesystem + 6
/// launcher-only grants; see `services::service_start_caps`). The next
/// largest fixed sets are the PID 1 init set (16) and the embedded-app spawn
/// ladder (11 base + at most 5 conditional = 16; see
/// `syscall::embedded_app_caps`). Every other table (boot self-test probes,
/// driver self-tests, fabricated lifecycle-gate tables) holds at most 4.
/// 32 is the smallest power of two above the largest legitimate set (20),
/// leaving ~60% headroom for growth of the fixed ladders, and it matches the
/// RISC-V table's `MAX_CAPS` so both architectures bound a table identically.
/// The bound also caps per-table `Vec` growth: `MAX_TASKS` bounds the number
/// of tables, and this bounds each table's holdings.
pub const MAX_CAPS: usize = 32;

#[derive(Debug, Clone)]
pub struct Capability {
    pub id: CapabilityId,
    pub cap_type: CapabilityType,
    pub rights: Rights,
    pub target_id: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct CapabilityTable {
    pub entries: Vec<Capability>,
    pub next_id: u64,
}

impl CapabilityTable {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_id: 1,
        }
    }

    /// Mints a new capability, refusing fail-closed once the table holds
    /// [`MAX_CAPS`] entries.
    ///
    /// WHY a bound and a `Result`: the table is a plain `Vec`, so an
    /// unbounded `mint` made per-table holdings depend purely on call-site
    /// discipline (`MAX_TASKS` bounds the number of tables, never one
    /// table's entries). The capacity check runs BEFORE any mutation: a
    /// refused mint leaves `next_id` untouched and pushes nothing, so no id
    /// is consumed and no partial state escapes — the same fail-closed
    /// semantics as the RISC-V table's empty-slot scan. Callers handle the
    /// error per context: spawn/lifecycle ladders propagate a clean refusal
    /// (the syscall arm answers -ENOSPC; a service start marks the service
    /// Crashed), while boot-internal fixed sets whose sizes are proven
    /// `<= MAX_CAPS` use `expect` — an overflow there is a kernel bug and
    /// must be loud, never silently dropped.
    pub fn mint(
        &mut self,
        cap_type: CapabilityType,
        rights: Rights,
        target_id: Option<u32>,
    ) -> Result<CapabilityId, CapError> {
        if self.entries.len() >= MAX_CAPS {
            return Err(CapError::TableFull);
        }
        let id = CapabilityId(self.next_id);
        self.next_id += 1;
        self.entries.push(Capability {
            id,
            cap_type,
            rights,
            target_id,
        });
        Ok(id)
    }

    pub fn check(
        &self,
        cap_type: CapabilityType,
        required_rights: Rights,
    ) -> Result<&Capability, CapError> {
        let mut found = false;
        for cap in self.entries.iter() {
            if cap.cap_type == cap_type {
                found = true;
                if cap.rights.contains(required_rights) { return Ok(cap); }
            }
        }
        Err(if found { CapError::PermissionDenied } else { CapError::CapabilityNotFound })
    }

    pub fn check_targeted(
        &self,
        cap_type: CapabilityType,
        required_rights: Rights,
        target: u32,
    ) -> Result<&Capability, CapError> {
        let mut matching_target = false;
        for cap in self.entries.iter() {
            if cap.cap_type == cap_type && (cap.target_id == Some(target) || cap.target_id.is_none()) {
                matching_target = true;
                if cap.rights.contains(required_rights) {
                    return Ok(cap);
                }
            }
        }
        Err(if matching_target { CapError::PermissionDenied } else { CapError::TargetMismatch })
    }

    pub fn authorize_capability(
        &self,
        expected_type: CapabilityType,
        required_rights: Rights,
    ) -> bool {
        self.check(expected_type, required_rights).is_ok()
    }

    pub fn authorize_object(
        &self,
        expected_type: CapabilityType,
        required_rights: Rights,
        expected_object_id: u64,
    ) -> bool {
        self.check_targeted(expected_type, required_rights, match u32::try_from(expected_object_id) { Ok(id) => id, Err(_) => return false })
            .is_ok()
    }
}

#[cfg(test)]
mod object_identity_tests {
    use super::*;

    #[test]
    fn check_considers_later_grants_without_combining_rights() {
        let mut caps = CapabilityTable::new();
        // Fresh two-grant table: far below MAX_CAPS, so a refusal is a bug.
        caps.mint(CapabilityType::IpcSend, Rights::READ, None)
            .expect("fresh table cannot reach MAX_CAPS");
        caps.mint(CapabilityType::IpcSend, Rights::WRITE, None)
            .expect("fresh table cannot reach MAX_CAPS");
        assert!(caps.check(CapabilityType::IpcSend, Rights::WRITE).is_ok());
        assert!(caps.check(CapabilityType::IpcSend, Rights::READ | Rights::WRITE).is_err());
    }

    #[test]
    fn targeted_lookup_considers_all_matching_grants_without_widening_scope() {
        let mut caps = CapabilityTable::new();
        // Fresh two-grant table: far below MAX_CAPS, so a refusal is a bug.
        caps.mint(CapabilityType::IpcSend, Rights::READ, Some(7))
            .expect("fresh table cannot reach MAX_CAPS");
        caps.mint(CapabilityType::IpcSend, Rights::WRITE, Some(7))
            .expect("fresh table cannot reach MAX_CAPS");
        assert!(caps.authorize_object(CapabilityType::IpcSend, Rights::WRITE, 7));
        assert!(!caps.authorize_object(CapabilityType::IpcSend, Rights::WRITE, 8));
        assert!(!caps.authorize_object(CapabilityType::IpcSend, Rights::INVOKE, 7));
    }

    #[test]
    fn wide_object_ids_cannot_alias_an_authorized_target() {
        let mut caps = CapabilityTable::new();
        // Fresh one-grant table: far below MAX_CAPS, so a refusal is a bug.
        caps.mint(CapabilityType::IpcSend, Rights::INVOKE, Some(7))
            .expect("fresh table cannot reach MAX_CAPS");
        assert!(caps.authorize_object(CapabilityType::IpcSend, Rights::INVOKE, 7));
        assert!(!caps.authorize_object(CapabilityType::IpcSend, Rights::INVOKE, (1u64 << 32) | 7));
        assert!(!caps.authorize_object(CapabilityType::IpcSend, Rights::INVOKE, u64::MAX));
    }
}

#[cfg(test)]
mod raw_abi_alignment_tests {
    use super::*;

    #[test]
    fn agent_task_raw_fails_closed_instead_of_resolving_to_display_server() {
        // Regression (mirrors the RISC-V fix): canonical raw 33 is x86_64's
        // AgentTask (kernel/src/capability/mod.rs; docs/APPMCP_SPECIFICATION.md)
        // and this enum has no AgentTask variant — answering DisplayServer
        // here fabricated an authority for every userspace AgentTask lookup
        // (CapLookup 132 / CapHandleLookup 150 with the SDK's
        // cap_type::AGENT_TASK). Fail closed: both arms turn None into
        // -EINVAL. DisplayServer itself is unaffected — it is minted by ENUM
        // (service ladder, boot self-tests), never by raw.
        assert_eq!(CapabilityType::from_raw(33), None);
    }
}
