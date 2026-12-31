// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! RISC-V 64 Zero-Trust Capability Security Subsystem
//!
//! Enforces zero ambient authority: all privileged operations (UART logging,
//! framebuffer scanout, timer reading, storage blocks, IPC message channels)
//! require an explicit, unforgeable capability token.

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
    SystemResource,
    MemoryHeap,
    CryptoEntropyRead,
    /// The package-manager authority: install/uninstall device-wide packages
    /// through the capability-41-gated lifecycle syscalls (27/120). Mirrors the
    /// x86 `PackageInstall` (41); like x86, no application is minted this — the
    /// authority belongs to the package/update service alone, and on RISC-V
    /// that service does not exist yet, so every caller is refused fail-closed.
    PackageInstall,
    /// Permission to communicate with the on-device AI inference service (`aid`).
    ///
    /// Mirrors the x86_64 `InferenceService` at the canonical raw 31 (the RAPP
    /// manifest ladder id). The `SYS_IPC_SEND` inference gate requires it for
    /// every send classified as inference/AI — a plain `IpcSend` grant is not
    /// authority over the AI service (x86_64/AArch64 parity, audit finding F2).
    /// No application on this kernel is minted it by the launch path; the
    /// authority belongs to whoever is deliberately granted `ai.inference`.
    InferenceService,
    /// Permission to create and bind UDP sockets (raw 12, x86 `NetworkSocket`).
    ///
    /// G-1 step 3 of the networking arch-parity increment: the wired socket-table
    /// surface (syscalls 21/23/96) consults these three types through the
    /// kernel-core `SocketCapabilityGate` seam. Like x86, the manifest ladder and
    /// `requires_platform_publisher` keep raws 12/13/14 out of every application
    /// reach — the supervisor mints them to the network service (netd, service id
    /// 4) alone, and the launch path's manifest exclusion stands.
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
    /// Resolves the canonical raw capability number used by userspace (the
    /// `sdk/rust/interos-std` `cap_type` constants, x86_64 numbering) to the
    /// RISC-V capability type carrying the same authority.
    ///
    /// ALIGNMENT CONTRACT with the x86_64 canonical table
    /// (`kernel/src/capability/mod.rs`):
    /// - every raw below resolves to the RISC-V type that carries the same
    ///   authority as the x86_64 type at that raw. Four RISC-V types carry
    ///   arch-local names for the same slot: 11 (x86_64 `StorageRawBlock`),
    ///   18 (x86_64 `SystemControl`), 28 (x86_64 `AudioStream`),
    ///   43 (x86_64 `OtaManagement`);
    /// - raw 41 (x86_64 `PackageInstall`) resolves to the RISC-V
    ///   `PackageInstall` type carrying the same authority: the package
    ///   lifecycle's capability-41 gate (syscalls 27/120). Like x86, no
    ///   application is minted it, so every caller is refused fail-closed
    ///   until the package/update service exists.
    /// - raw 31 (x86_64 `InferenceService`) resolves to the RISC-V
    ///   `InferenceService` type carrying the same authority: the
    ///   `SYS_IPC_SEND` inference gate (x86_64/AArch64 parity, audit finding
    ///   F2). Like x86, no application is minted it by the launch path; the
    ///   `SYS_IPC_SEND` gate refuses every send classified as inference/AI
    ///   from a caller that does not hold it.
    /// - raws 12/13/14 (x86_64 `NetworkSocket`/`NetworkSend`/`NetworkReceive`)
    ///   resolve to the RISC-V types carrying the same authority: the wired
    ///   socket-table surface (syscalls 21/23/96, G-1 step 3). Like x86, no
    ///   application is minted them by the launch path; the supervisor mints
    ///   them to the network service (netd) alone.
    /// - every other raw — including the x86_64 types the RISC-V enum does
    ///   not have (e.g. 32 `SearchService`, 33 `AgentTask`,
    ///   34 `VoiceService`) — returns `None` so callers (CapLookup,
    ///   CapHandleLookup) fail closed instead of answering from an unrelated
    ///   type. Raw 33 previously resolved to `DisplayServer` here: a
    ///   userspace AgentTask lookup would have been answered from the
    ///   DisplayServer authority.
    pub fn from_raw(val: u64) -> Option<Self> {
        match val {
            1 => Some(CapabilityType::SerialOutput),
            2 => Some(CapabilityType::FrameBufferDirect),
            3 => Some(CapabilityType::TimerTickRead),
            5 => Some(CapabilityType::IpcSend),
            6 => Some(CapabilityType::IpcReceive),
            9 => Some(CapabilityType::FileSystemRead),
            10 => Some(CapabilityType::FileSystemWrite),
            11 => Some(CapabilityType::StorageBlockRead), // x86_64: StorageRawBlock
            12 => Some(CapabilityType::NetworkSocket),    // x86_64: NetworkSocket
            13 => Some(CapabilityType::NetworkSend),      // x86_64: NetworkSend
            14 => Some(CapabilityType::NetworkReceive),   // x86_64: NetworkReceive
            17 => Some(CapabilityType::EventPoll),
            18 => Some(CapabilityType::SystemResource),    // x86_64: SystemControl
            28 => Some(CapabilityType::AudioStreamDirect), // x86_64: AudioStream
            29 => Some(CapabilityType::MemoryHeap),
            31 => Some(CapabilityType::InferenceService), // x86_64: InferenceService
            38 => Some(CapabilityType::CryptoEntropyRead),
            41 => Some(CapabilityType::PackageInstall), // x86_64: PackageInstall
            43 => Some(CapabilityType::OtaUpdateManagement), // x86_64: OtaManagement
            _ => None, // fail closed: unknown or RISC-V-absent canonical raw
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

pub const MAX_CAPS: usize = 32;

#[derive(Debug, Clone, Copy)]
pub struct Capability {
    pub id: CapabilityId,
    pub cap_type: CapabilityType,
    pub rights: Rights,
    pub target_id: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
pub struct CapabilityTable {
    pub entries: [Option<Capability>; MAX_CAPS],
    pub next_id: u64,
}

impl CapabilityTable {
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_CAPS],
            next_id: 1,
        }
    }

    pub fn mint(&mut self, cap_type: CapabilityType, rights: Rights, target_id: Option<u32>) -> Result<CapabilityId, CapError> {
        for slot in self.entries.iter_mut() {
            if slot.is_none() {
                let id = CapabilityId(self.next_id);
                self.next_id += 1;
                *slot = Some(Capability {
                    id,
                    cap_type,
                    rights,
                    target_id,
                });
                return Ok(id);
            }
        }
        Err(CapError::TableFull)
    }

    pub fn check(&self, cap_type: CapabilityType, required_rights: Rights) -> Result<&Capability, CapError> {
        let mut found = false;
        for cap in self.entries.iter().flatten() {
            if cap.cap_type == cap_type {
                found = true;
                if cap.rights.contains(required_rights) { return Ok(cap); }
            }
        }
        Err(if found { CapError::PermissionDenied } else { CapError::CapabilityNotFound })
    }

    pub fn check_targeted(&self, cap_type: CapabilityType, required_rights: Rights, target: u32) -> Result<&Capability, CapError> {
        let mut matching_target = false;
        for cap in self.entries.iter().flatten() {
            if cap.cap_type == cap_type && (cap.target_id == Some(target) || cap.target_id.is_none()) {
                matching_target = true;
                if cap.rights.contains(required_rights) {
                    return Ok(cap);
                }
            }
        }
        Err(if matching_target { CapError::PermissionDenied } else { CapError::TargetMismatch })
    }

    pub fn authorize_capability(&self, expected_type: CapabilityType, required_rights: Rights) -> bool {
        self.check(expected_type, required_rights).is_ok()
    }

    pub fn authorize_object(&self, expected_type: CapabilityType, required_rights: Rights, expected_object_id: u64) -> bool {
        self.check_targeted(expected_type, required_rights, match u32::try_from(expected_object_id) { Ok(id) => id, Err(_) => return false }).is_ok()
    }
}

#[cfg(test)]
mod object_identity_tests {
    use super::*;

    #[test]
    fn check_considers_later_grants_without_combining_rights() {
        let mut caps = CapabilityTable::new();
        let _ = caps.mint(CapabilityType::IpcSend, Rights::READ, None);
        let _ = caps.mint(CapabilityType::IpcSend, Rights::WRITE, None);
        assert!(caps.check(CapabilityType::IpcSend, Rights::WRITE).is_ok());
        assert!(caps.check(CapabilityType::IpcSend, Rights::READ | Rights::WRITE).is_err());
    }

    #[test]
    fn targeted_lookup_considers_all_matching_grants_without_widening_scope() {
        let mut caps = CapabilityTable::new();
        let _ = caps.mint(CapabilityType::IpcSend, Rights::READ, Some(7));
        let _ = caps.mint(CapabilityType::IpcSend, Rights::WRITE, Some(7));
        assert!(caps.authorize_object(CapabilityType::IpcSend, Rights::WRITE, 7));
        assert!(!caps.authorize_object(CapabilityType::IpcSend, Rights::WRITE, 8));
        assert!(!caps.authorize_object(CapabilityType::IpcSend, Rights::INVOKE, 7));
    }

    #[test]
    fn wide_object_ids_cannot_alias_an_authorized_target() {
        let mut caps = CapabilityTable::new();
        let _ = caps.mint(CapabilityType::IpcSend, Rights::INVOKE, Some(7));
        assert!(caps.authorize_object(CapabilityType::IpcSend, Rights::INVOKE, 7));
        assert!(!caps.authorize_object(CapabilityType::IpcSend, Rights::INVOKE, (1u64 << 32) | 7));
        assert!(!caps.authorize_object(CapabilityType::IpcSend, Rights::INVOKE, u64::MAX));
    }
}

/// Boot-time self-test for the raw-ABI alignment contract (see `from_raw`).
/// Pure static-table verification; called from the kernel boot sequence so a
/// mis-aligned or mis-resolving table fails the boot loudly instead of
/// silently answering userspace capability lookups from the wrong type.
pub fn run_raw_abi_selftest() {
    // Canonical raws that map to a RISC-V type with the same authority.
    assert_eq!(CapabilityType::from_raw(1), Some(CapabilityType::SerialOutput));
    assert_eq!(CapabilityType::from_raw(2), Some(CapabilityType::FrameBufferDirect));
    assert_eq!(CapabilityType::from_raw(3), Some(CapabilityType::TimerTickRead));
    assert_eq!(CapabilityType::from_raw(5), Some(CapabilityType::IpcSend));
    assert_eq!(CapabilityType::from_raw(6), Some(CapabilityType::IpcReceive));
    assert_eq!(CapabilityType::from_raw(9), Some(CapabilityType::FileSystemRead));
    assert_eq!(CapabilityType::from_raw(10), Some(CapabilityType::FileSystemWrite));
    assert_eq!(CapabilityType::from_raw(11), Some(CapabilityType::StorageBlockRead));
    assert_eq!(CapabilityType::from_raw(17), Some(CapabilityType::EventPoll));
    assert_eq!(CapabilityType::from_raw(18), Some(CapabilityType::SystemResource));
    assert_eq!(CapabilityType::from_raw(28), Some(CapabilityType::AudioStreamDirect));
    assert_eq!(CapabilityType::from_raw(29), Some(CapabilityType::MemoryHeap));
    // Raw 31 left the fail-closed list below when the SYS_IPC_SEND inference
    // gate (x86_64/AArch64 parity, audit finding F2) gave the RISC-V enum its
    // own InferenceService type at the canonical raw — without this the boot
    // would panic on the stale pin.
    assert_eq!(CapabilityType::from_raw(31), Some(CapabilityType::InferenceService));
    // Raws 12/13/14 left the fail-closed list below the same way when the G-1
    // step 3 socket-table surface (syscalls 21/23/96, x86_64/AArch64 parity)
    // gave the RISC-V enum its own NetworkSocket/NetworkSend/NetworkReceive
    // types at the canonical raws — the netd service start mints them and the
    // wired syscalls spend them; without this the boot would panic on the
    // stale pin.
    assert_eq!(CapabilityType::from_raw(12), Some(CapabilityType::NetworkSocket));
    assert_eq!(CapabilityType::from_raw(13), Some(CapabilityType::NetworkSend));
    assert_eq!(CapabilityType::from_raw(14), Some(CapabilityType::NetworkReceive));
    assert_eq!(CapabilityType::from_raw(38), Some(CapabilityType::CryptoEntropyRead));
    assert_eq!(CapabilityType::from_raw(41), Some(CapabilityType::PackageInstall));
    assert_eq!(CapabilityType::from_raw(43), Some(CapabilityType::OtaUpdateManagement));

    // Canonical raws whose x86_64 type the RISC-V enum does not have must
    // fail closed — never resolve to an unrelated RISC-V type. Raw 33 is the
    // regression case: it used to resolve to DisplayServer here. Raw 41 left
    // this list when the package lifecycle (Step 4) gave the RISC-V enum its
    // own PackageInstall type at the canonical raw; raw 31 left it when the
    // inference gate gave the enum its own InferenceService type; raws
    // 12/13/14 left it when the G-1 step 3 socket-table surface gave the enum
    // its own NetworkSocket/NetworkSend/NetworkReceive types. Raw 33 stays
    // here: the x86 AgentTask planning machinery does not exist on this port,
    // so there is no authority for the type to carry yet.
    for raw in [
        4u64, 7, 8, 15, 16, 24, 25, 26, 27, 30, 32, 33, 34, 35, 36, 37, 39, 40, 42, 44,
    ] {
        assert_eq!(CapabilityType::from_raw(raw), None, "raw {} must fail closed", raw);
    }
    assert_eq!(CapabilityType::from_raw(0), None);
    assert_eq!(CapabilityType::from_raw(45), None);
    assert_eq!(CapabilityType::from_raw(u64::MAX), None);
}

#[cfg(test)]
mod raw_abi_alignment_tests {
    use super::*;

    #[test]
    fn canonical_raws_resolve_to_the_same_authority_as_x86() {
        run_raw_abi_selftest();
    }

    #[test]
    fn agent_task_raw_fails_closed_instead_of_resolving_to_display_server() {
        // Regression: raw 33 (x86_64 AgentTask) used to resolve to
        // DisplayServer on RISC-V, so a userspace AgentTask capability
        // lookup was answered from the DisplayServer authority.
        assert_eq!(CapabilityType::from_raw(33), None);
    }

    #[test]
    fn riscv_absent_canonical_raws_fail_closed() {
        // SearchService, VoiceService, AudioCapture and the remaining x86_64
        // types the RISC-V enum does not carry must never resolve;
        // CapLookup/CapHandleLookup turn None into EINVAL. Raw 31
        // (InferenceService) left this list when the SYS_IPC_SEND inference
        // gate gave the enum its own InferenceService type at the canonical
        // raw (audit finding F2); `run_raw_abi_selftest` pins its resolution.
        for raw in [32u64, 34, 35, 36, 37] {
            assert_eq!(CapabilityType::from_raw(raw), None, "raw {} must fail closed", raw);
        }
    }
}
