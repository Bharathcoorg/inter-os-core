// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! InterOS userspace-style system service registry and lifecycle bootstrap.
//!
//! The service registry establishes explicit service ownership and capability boundaries.
//! The kernel owns only the authoritative lifecycle registry and enforcement boundary;
//! PID 1 owns service startup/recovery policy and userspace service execution.

use alloc::vec::Vec;
use crate::capability::{CapabilityType, Rights};
use crate::task::{SCHEDULER, TaskId, ResourceLimits};
use core::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ServiceId {
    Init = 0,
    Display = 1,
    Input = 2,
    Storage = 3,
    Network = 4,
    Power = 5,
    Modem = 6,
    Audio = 7,
    Camera = 8,
    Compositor = 9,
    Launcher = 10,
    Sensor = 11,
    Inference = 12,
    Search = 13,
    Agent = 14,
    Voice = 15,
    Keystore = 16,
    Update = 17,
}

impl ServiceId {
    pub const fn from_u8(id: u8) -> Option<Self> {
        match id {
            0 => Some(ServiceId::Init),
            1 => Some(ServiceId::Display),
            2 => Some(ServiceId::Input),
            3 => Some(ServiceId::Storage),
            4 => Some(ServiceId::Network),
            5 => Some(ServiceId::Power),
            6 => Some(ServiceId::Modem),
            7 => Some(ServiceId::Audio),
            8 => Some(ServiceId::Camera),
            9 => Some(ServiceId::Compositor),
            10 => Some(ServiceId::Launcher),
            11 => Some(ServiceId::Sensor),
            12 => Some(ServiceId::Inference),
            13 => Some(ServiceId::Search),
            14 => Some(ServiceId::Agent),
            15 => Some(ServiceId::Voice),
            16 => Some(ServiceId::Keystore),
            17 => Some(ServiceId::Update),
            _ => None,
        }
    }
}

/// Which always-on service set the kernel declares at boot.
///
/// WHY a device-side profile and not a build flag: a tiered measurement is
/// only comparable if the bytes under it are the same bytes. Switching the
/// service set with a `cfg` would mean one kernel image per tier, and then a
/// difference between tiers could be a difference between builds. The token
/// lives on the data disk, so every tier boots the same kernel, apps and
/// agents images and only the profile file differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BootProfile {
    /// Hardware services and the interactive shell; no AI daemons.
    OsOnly = 0,
    /// `OsOnly` plus the always-on inference daemon.
    Agents = 1,
}

/// The profile a device with no readable profile file boots.
///
/// This is the set the platform has always started: an absent or unreadable
/// profile must not quietly cost a running device its assistant.
pub const DEFAULT_BOOT_PROFILE: BootProfile = BootProfile::Agents;

/// Services declared by every profile, in PID 1's startup order.
///
/// WHY THE UPDATE SERVICE IS HERE AND NOT IN THE AI TIER: the update
/// authority is a system authority, not an AI one, and it is the only surface
/// that can report whether an update is available or fail closed about it.
/// A profile that could not declare it would be a profile whose update
/// surface never comes up -- the Settings screen reads the same settings key
/// the service publishes, so a missing service is a surface that reads
/// nothing, not a surface that reports a policy.
const BASE_SERVICES: [ServiceId; 12] = [
    ServiceId::Display, ServiceId::Input, ServiceId::Storage, ServiceId::Network,
    ServiceId::Power, ServiceId::Modem, ServiceId::Audio, ServiceId::Camera, ServiceId::Sensor,
    ServiceId::Compositor, ServiceId::Launcher, ServiceId::Update,
];

/// The AI daemons, which are the whole difference between the profiles.
///
/// WHY the keystore is here and not in the base set: the semantic search
/// service and the companion service both derive their keys from the
/// keystore, so a profile that starts them without the key custody service
/// would start two daemons that can never open their own stores. The set is
/// therefore closed under the dependency edges the descriptors declare.
const AI_SERVICES: [ServiceId; 5] = [
    ServiceId::Inference,
    ServiceId::Keystore,
    ServiceId::Search,
    ServiceId::Agent,
    ServiceId::Voice,
];

/// The service set a profile registers, derived rather than restated so the
/// two profiles cannot drift apart by someone editing one list.
const ALL_SERVICES: [ServiceId; BASE_SERVICES.len() + AI_SERVICES.len()] = {
    let mut all = [ServiceId::Init; BASE_SERVICES.len() + AI_SERVICES.len()];
    let mut index = 0;
    while index < BASE_SERVICES.len() {
        all[index] = BASE_SERVICES[index];
        index += 1;
    }
    let mut extra = 0;
    while extra < AI_SERVICES.len() {
        all[BASE_SERVICES.len() + extra] = AI_SERVICES[extra];
        extra += 1;
    }
    all
};

static BOOT_PROFILE: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(DEFAULT_BOOT_PROFILE as u8);

impl BootProfile {
    pub const fn token(self) -> &'static str {
        match self {
            Self::OsOnly => "os",
            Self::Agents => "agents",
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::OsOnly),
            1 => Some(Self::Agents),
            _ => None,
        }
    }

    /// Reads a profile token, accepting nothing but the token itself.
    ///
    /// WHY an unrecognised token is `None` rather than a default: a typo in a
    /// provisioned profile would otherwise be reported as a measurement of the
    /// tier the author did not ask for. The caller says so on the console and
    /// keeps the default set.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let token = trim_profile(bytes);
        if equals_ignore_case(token, b"os") {
            Some(Self::OsOnly)
        } else if equals_ignore_case(token, b"agents") {
            Some(Self::Agents)
        } else {
            None
        }
    }
}

fn trim_profile(bytes: &[u8]) -> &[u8] {
    let is_pad = |b: u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0);
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && is_pad(bytes[start]) {
        start += 1;
    }
    while end > start && is_pad(bytes[end - 1]) {
        end -= 1;
    }
    &bytes[start..end]
}

fn equals_ignore_case(candidate: &[u8], expected: &[u8]) -> bool {
    candidate.len() == expected.len()
        && candidate
            .iter()
            .zip(expected)
            .all(|(found, want)| found.eq_ignore_ascii_case(want))
}

/// The service definitions one profile puts in the registry.
///
/// PID 1 starts what the kernel declared and nothing else, so this list is the
/// entire boot-time authority difference between the tiers.
pub fn declared_services(profile: BootProfile) -> &'static [ServiceId] {
    match profile {
        BootProfile::OsOnly => &BASE_SERVICES,
        BootProfile::Agents => &ALL_SERVICES,
    }
}

/// The profile `init()` will register.
pub fn boot_profile() -> BootProfile {
    BootProfile::from_code(BOOT_PROFILE.load(Ordering::Acquire)).unwrap_or(DEFAULT_BOOT_PROFILE)
}

/// Selects the service set. Only boot code calls this, and only before `init()`.
pub fn set_boot_profile(profile: BootProfile) {
    BOOT_PROFILE.store(profile as u8, Ordering::Release);
}

/// Where a provisioning tool leaves the boot profile token.
///
/// Same reasoning as `PROVISION_MANIFEST_PATH`: this is a block-filesystem
/// name, not a VFS path, because the VFS's record of what exists is sealed in
/// the keystore and a host tool cannot write one. `/provision/` is a namespace
/// the VFS never creates.
pub const BOOT_PROFILE_PATH: &str = "/provision/boot.profile";

/// The most profile bytes the kernel looks at. A token is a few characters;
/// the window only has to cover trailing padding a fixed buffer may carry.
const BOOT_PROFILE_WINDOW: usize = 64;

const _: () = assert!(
    BOOT_PROFILE_PATH.len() <= crate::storage::interfs::MAX_PATH,
    "the boot profile path must fit one InterFS inode record"
);

/// Applies the device-side boot profile, if the device carries one.
///
/// Call this before [`init`]. An absent profile file is the ordinary device:
/// it keeps [`DEFAULT_BOOT_PROFILE`] and the boot log says nothing. A file the
/// kernel can read but cannot name is reported, because a device booting a
/// different service set than its operator asked for is worth one console
/// line, and a silent fallback would make every measurement beside it wrong.
pub fn load_boot_profile_from_device() {
    let mut bytes = [0u8; BOOT_PROFILE_WINDOW];
    let Ok(read) = crate::storage::filesystem::load_data_file(BOOT_PROFILE_PATH, &mut bytes)
    else {
        return;
    };
    match BootProfile::parse(&bytes[..read]) {
        Some(profile) => {
            set_boot_profile(profile);
            crate::serial_println!(
                "[SERVICE] Boot profile '{}' read from {}.",
                profile.token(),
                BOOT_PROFILE_PATH
            );
        }
        None => crate::serial_println!(
            "[SERVICE] {} names no boot profile; registering the default '{}'.",
            BOOT_PROFILE_PATH,
            DEFAULT_BOOT_PROFILE.token()
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState { Declared, Starting, Running, Stopped, Failed }

pub const SERVICE_ABI_VERSION: u16 = 1;
pub const HEARTBEAT_TIMEOUT_TICKS: u64 = 500;
pub const SERVICE_START_TIMEOUT_TICKS: u64 = 500;
pub const SERVICE_POWER_CONTROL_OBJECT: u64 = 0x504F_5745_5200_01;
pub const SERVICE_TELEPHONY_CONTROL_OBJECT: u64 = 0x5445_4C45_0000_01;
pub const SERVICE_AUDIO_CONTROL_OBJECT: u64 = 0x4155_4449_0000_01;
pub const SERVICE_CAMERA_CONTROL_OBJECT: u64 = 0x4341_4D45_0000_01;
pub const SERVICE_SENSOR_CONTROL_OBJECT: u64 = 0x5345_4E53_0000_01;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartPolicy { Manual, OnFailure }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceDescriptor {
    pub id: ServiceId,
    pub abi_version: u16,
    pub restart: RestartPolicy,
    pub critical: bool,
    pub dependencies: &'static [ServiceId],
}

const NO_DEPS: &[ServiceId] = &[];
const POWER_DEP: &[ServiceId] = &[ServiceId::Power];
const UI_DEPS: &[ServiceId] = &[ServiceId::Display, ServiceId::Input];
const LAUNCHER_DEPS: &[ServiceId] = &[ServiceId::Compositor];
/// WHY the keystore comes first in the dependency lists: it holds the only
/// custody of the device secret root, so a search or companion daemon that
/// started before it could never derive a key and would silently run with an
/// empty index or an unreadable journal.
const KEYSTORE_DEP: &[ServiceId] = &[ServiceId::Keystore];

pub fn descriptor(id: ServiceId) -> ServiceDescriptor {
    match id {
        ServiceId::Init => ServiceDescriptor { id, abi_version: SERVICE_ABI_VERSION, restart: RestartPolicy::Manual, critical: true, dependencies: NO_DEPS },
        ServiceId::Display | ServiceId::Input | ServiceId::Storage => ServiceDescriptor { id, abi_version: SERVICE_ABI_VERSION, restart: RestartPolicy::OnFailure, critical: true, dependencies: NO_DEPS },
        ServiceId::Network | ServiceId::Modem => ServiceDescriptor { id, abi_version: SERVICE_ABI_VERSION, restart: RestartPolicy::OnFailure, critical: false, dependencies: NO_DEPS },
        ServiceId::Power => ServiceDescriptor { id, abi_version: SERVICE_ABI_VERSION, restart: RestartPolicy::OnFailure, critical: true, dependencies: NO_DEPS },
        ServiceId::Audio | ServiceId::Camera => ServiceDescriptor { id, abi_version: SERVICE_ABI_VERSION, restart: RestartPolicy::OnFailure, critical: false, dependencies: POWER_DEP },
        ServiceId::Compositor => ServiceDescriptor { id, abi_version: SERVICE_ABI_VERSION, restart: RestartPolicy::OnFailure, critical: true, dependencies: UI_DEPS },
        ServiceId::Launcher => ServiceDescriptor { id, abi_version: SERVICE_ABI_VERSION, restart: RestartPolicy::OnFailure, critical: true, dependencies: LAUNCHER_DEPS },
        ServiceId::Sensor => ServiceDescriptor { id, abi_version: SERVICE_ABI_VERSION, restart: RestartPolicy::OnFailure, critical: false, dependencies: &[ServiceId::Power] },
        ServiceId::Inference | ServiceId::Keystore | ServiceId::Voice | ServiceId::Update => {
            ServiceDescriptor { id, abi_version: SERVICE_ABI_VERSION, restart: RestartPolicy::OnFailure, critical: false, dependencies: NO_DEPS }
        }
        ServiceId::Search | ServiceId::Agent => {
            ServiceDescriptor { id, abi_version: SERVICE_ABI_VERSION, restart: RestartPolicy::OnFailure, critical: false, dependencies: KEYSTORE_DEP }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceCapabilitySpec {
    pub cap_type: CapabilityType,
    pub rights: Rights,
    pub object_id: u64,
}

// Service capability matrix isolation:
// forbidden:CapabilityType::ProcessKill
// forbidden:CapabilityType::ProcessSpawn
// NetworkSend/NetworkReceive are reserved for netd's explicit data-plane policy.
pub fn capability_policy(id: ServiceId, parent_id: TaskId) -> Result<Vec<ServiceCapabilitySpec>, &'static str> {
    let mut policy = Vec::with_capacity(20);
    policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::SerialOutput, rights: Rights::WRITE, object_id: 0 });
    match id {
        ServiceId::Compositor => {
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::IpcReceive, rights: Rights::READ, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::TimerTickRead, rights: Rights::READ, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::EventPoll, rights: Rights::READ | Rights::INVOKE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::FrameBufferDirect, rights: Rights::READ | Rights::WRITE, object_id: 1 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::FileSystemRead, rights: Rights::READ, object_id: 0 });
        }
        ServiceId::Launcher => {
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::TimerTickRead, rights: Rights::READ, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::IpcSend, rights: Rights::WRITE, object_id: parent_id.0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::IpcSend, rights: Rights::WRITE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::FileSystemRead, rights: Rights::READ, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::FileSystemWrite, rights: Rights::WRITE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::FrameBufferDirect, rights: Rights::READ | Rights::WRITE, object_id: 1 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::EventPoll, rights: Rights::READ | Rights::INVOKE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::IpcReceive, rights: Rights::READ, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::ProcessSpawn, rights: Rights::INVOKE, object_id: 0 });
            // WHY the launcher needs the clock: the lock screen is dominated by the
            // time and the date, and without this authority it could only render the
            // layout with both absent. Read-only, and scoped to the clock, so it
            // confers no power, crypto or telephony authority.
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::RealtimeClockRead, rights: Rights::READ, object_id: 0 });
            // WHY the shell may read another app's screen: the task switcher
            // shows a live preview of what each running app is showing, and
            // the app it previews is by definition running in another task.
            // This is the only grant of this authority in the system, so an
            // app that wants to see another app's screen has to ask for it
            // and the shell has to be granted it by name.
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::SurfaceCapture, rights: Rights::READ, object_id: 0 });
            // The launcher hosts the lock screen and credential setup views, requiring
            // authority to query lock state, authenticate credentials, and set PINs for the user.
            policy.push(ServiceCapabilitySpec {
                cap_type: CapabilityType::SystemControl,
                rights: Rights::INVOKE,
                object_id: crate::syscall::user_control_object(crate::user::UserId::OWNER.0),
            });
            policy.push(ServiceCapabilitySpec {
                cap_type: CapabilityType::SystemControl,
                rights: Rights::INVOKE,
                object_id: crate::syscall::user_control_object(crate::user::UserId::GUEST.0),
            });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::SystemControl, rights: Rights::INVOKE, object_id: SERVICE_POWER_CONTROL_OBJECT });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::SystemControl, rights: Rights::INVOKE, object_id: SERVICE_AUDIO_CONTROL_OBJECT });
            // WHY the shell owns the notification control object: the shade's
            // "Clear all" and per-card "Dismiss" post an empty package id, which is
            // a claim over every package's records and so is gated on this object.
            // Nothing was ever granted it, so both controls were refused, the
            // person tapped Clear and the notifications came back the next time the
            // shade was pulled -- and because dismissal never reached the kernel, the
            // record store could only ever grow. Scoped to the notification object,
            // so it confers no power, audio or device-wide administration.
            policy.push(ServiceCapabilitySpec {
                cap_type: CapabilityType::SystemControl,
                rights: Rights::INVOKE,
                object_id: crate::syscall::NOTIFICATION_CONTROL_OBJECT,
            });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::InferenceService, rights: Rights::READ | Rights::INVOKE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::SearchService, rights: Rights::READ | Rights::INVOKE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::ContentIndexRead, rights: Rights::READ, object_id: 0 });
            // WHY the shell may read a bulk channel: a retrieval frame is a
            // record per hit followed by the document's path and its snippet,
            // and the mailbox carries sixty-four bytes, so the service streams
            // the frame over a shared-memory channel and posts a notice naming
            // it. Without the consumer authority the shell receives the notice
            // and cannot read the bytes it names -- the answer lands where the
            // shell cannot reach it, and the shell reports the retrieval it
            // never received as empty. Consumer only: the kernel checks the
            // channel's named consumer against the reader, so this grant opens
            // no other task's channel and lets the shell put no bytes on any.
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::ShmConsumer, rights: Rights::READ, object_id: 0 });
        }
        ServiceId::Display => policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::FrameBufferDirect, rights: Rights::WRITE, object_id: 1 }),
        ServiceId::Storage => {
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::FileSystemRead, rights: Rights::READ, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::FileSystemWrite, rights: Rights::WRITE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::StorageRawBlock, rights: Rights::READ, object_id: 0 });
            // WHY only the storage service receives this authority: publication
            // decides which model bytes the device will execute. The storage
            // service performs the copy and the kernel-enforced transaction;
            // no application receives lifecycle authority merely for holding
            // ordinary filesystem write access.
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::ModelArtifactLifecycle, rights: Rights::WRITE, object_id: 0 });
        }
        ServiceId::Network => {
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::NetworkSocket, rights: Rights::READ | Rights::WRITE, object_id: ServiceId::Network as u64 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::NetworkSend, rights: Rights::WRITE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::NetworkReceive, rights: Rights::READ, object_id: 0 });
        }
        ServiceId::Power => policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::SystemControl, rights: Rights::INVOKE, object_id: SERVICE_POWER_CONTROL_OBJECT }),
        ServiceId::Modem => policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::SystemControl, rights: Rights::INVOKE, object_id: SERVICE_TELEPHONY_CONTROL_OBJECT }),
        // The audio service owns the feedback/mixer control object and is the
        // one service allowed to drive the AC'97 PCM ring. WHY a separate
        // `AudioStream` grant instead of widening SystemControl: emitting PCM
        // is an output side effect, not power or telephony policy, and a
        // service that only plays audio must not be able to reach those.
        ServiceId::Audio => {
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::SystemControl, rights: Rights::INVOKE, object_id: SERVICE_AUDIO_CONTROL_OBJECT });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::AudioStream, rights: Rights::READ | Rights::WRITE, object_id: 0 });
        }
        ServiceId::Camera => policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::SystemControl, rights: Rights::INVOKE, object_id: SERVICE_CAMERA_CONTROL_OBJECT }),
        ServiceId::Sensor => policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::SystemControl, rights: Rights::INVOKE, object_id: SERVICE_SENSOR_CONTROL_OBJECT }),
        ServiceId::Inference => {
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::FileSystemRead, rights: Rights::READ, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::IpcSend, rights: Rights::WRITE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::InferenceService, rights: Rights::READ | Rights::WRITE | Rights::INVOKE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::MemoryHeap, rights: Rights::READ | Rights::WRITE | Rights::INVOKE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::AiResourceDiscovery, rights: Rights::READ | Rights::INVOKE, object_id: 0 });
            // WHY the inference service may claim a bulk channel: a model answer is
            // not 64 bytes, and 64 bytes is everything an IPC mailbox message
            // carries, so an answer sent by IPC alone arrives cut off and the
            // person reads half a sentence. The service streams the bytes over the
            // shared-memory pipe the platform already provides and posts one short
            // notice naming the channel and its length. Producer only: reading a
            // pipe is the separate consumer capability, which this service does not
            // hold, so it cannot take back what it handed out.
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::ShmProducer, rights: Rights::WRITE, object_id: 0 });
            // WHY read-only `SystemControl` on the user objects: `searchd` must verify
            // that the bound user is active and unlocked (`UserLockState`) before
            // serving private RAG retrieval, without holding `Rights::INVOKE` to
            // lock, unlock, switch, or alter credentials.
            policy.push(ServiceCapabilitySpec {
                cap_type: CapabilityType::SystemControl,
                rights: Rights::READ,
                object_id: crate::syscall::user_control_object(crate::user::UserId::OWNER.0),
            });
            policy.push(ServiceCapabilitySpec {
                cap_type: CapabilityType::SystemControl,
                rights: Rights::READ,
                object_id: crate::syscall::user_control_object(crate::user::UserId::GUEST.0),
            });
        }
        ServiceId::Search => {
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::FileSystemRead, rights: Rights::READ, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::FileSystemWrite, rights: Rights::WRITE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::ContentIndexRead, rights: Rights::READ, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::IpcSend, rights: Rights::WRITE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::SearchService, rights: Rights::READ | Rights::WRITE | Rights::INVOKE, object_id: 0 });
            // WHY the search service holds the heap: it embeds the corpus with
            // the device's own engine, and that run allocates the model's tensor
            // table and its scratch exactly as the inference service's run does.
            // Without the grant the allocation is refused, and the corpus comes
            // back empty for a reason that has nothing to do with the documents
            // -- a service that cannot run the model cannot answer with it.
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::MemoryHeap, rights: Rights::READ | Rights::WRITE | Rights::INVOKE, object_id: 0 });
            // WHY the search service may claim a bulk channel: a retrieval reply
            // is a record per hit followed by the document's path and its
            // snippet, and the mailbox carries sixty-four bytes. A reply sent by
            // mailbox alone arrives cut, and the reader then walks the hits the
            // header counted and reads whatever lay past the bytes that had
            // arrived. Producer only, and only over a channel this service
            // claims for the caller that asked.
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::ShmProducer, rights: Rights::WRITE, object_id: 0 });
            // WHY read-only `SystemControl` on the user objects: `searchd` must verify
            // that the bound user is active and unlocked (`UserLockState`) before
            // serving private RAG retrieval, without holding `Rights::INVOKE` to
            // lock, unlock, switch, or alter credentials.
            policy.push(ServiceCapabilitySpec {
                cap_type: CapabilityType::SystemControl,
                rights: Rights::READ,
                object_id: crate::syscall::user_control_object(crate::user::UserId::OWNER.0),
            });
            policy.push(ServiceCapabilitySpec {
                cap_type: CapabilityType::SystemControl,
                rights: Rights::READ,
                object_id: crate::syscall::user_control_object(crate::user::UserId::GUEST.0),
            });
        }
        ServiceId::Agent => {
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::FileSystemRead, rights: Rights::READ, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::FileSystemWrite, rights: Rights::WRITE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::IpcSend, rights: Rights::WRITE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::AgentTask, rights: Rights::READ | Rights::WRITE | Rights::INVOKE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::CryptoEntropyRead, rights: Rights::READ, object_id: 0 });
        }
        ServiceId::Voice => {
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::AudioStream, rights: Rights::READ | Rights::WRITE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::AudioCapture, rights: Rights::READ | Rights::INVOKE, object_id: 0 });
            // WHY read-only FileSystemRead: voiced streams verified Kokoro/Whisper
            // GGUF weights from /data/models/ without holding FileSystemWrite or
            // MemoryHeap authority.
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::FileSystemRead, rights: Rights::READ, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::IpcSend, rights: Rights::WRITE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::VoiceService, rights: Rights::READ | Rights::WRITE | Rights::INVOKE, object_id: 0 });
        }
        // WHY the keystore holds storage and entropy authority: it is the one
        // service that owns the device secret root, so it must be able to read
        // the root it already wrote, write a fresh one the first time the
        // device boots, and draw the randomness that makes it unguessable. It
        // holds no network authority, and the keys it derives never leave it.
        ServiceId::Keystore => {
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::FileSystemRead, rights: Rights::READ, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::FileSystemWrite, rights: Rights::WRITE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::IpcSend, rights: Rights::WRITE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::CryptoEntropyRead, rights: Rights::READ, object_id: 0 });
        }
        // WHY the update service holds OtaManagement without StorageRawBlock or
        // FileSystemWrite: the kernel verifies the signed package and mediates
        // inactive-slot writes and trial confirmation behind OtaManagement, so
        // Ring-3 never needs raw block or general filesystem-write authority.
        ServiceId::Update => {
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::OtaManagement, rights: Rights::READ | Rights::WRITE | Rights::INVOKE, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::FileSystemRead, rights: Rights::READ, object_id: 0 });
            policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::IpcSend, rights: Rights::WRITE, object_id: 0 });
        }
        ServiceId::Input => {}
        ServiceId::Init => return Err("init does not use userspace service capability policy"),
    }
    if !matches!(id, ServiceId::Compositor | ServiceId::Launcher) {
        policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::TimerTickRead, rights: Rights::READ, object_id: 0 });
        policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::EventPoll, rights: Rights::READ | Rights::INVOKE, object_id: 0 });
        policy.push(ServiceCapabilitySpec { cap_type: CapabilityType::IpcReceive, rights: Rights::READ, object_id: 0 });
    }
    Ok(policy)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceInfo { pub id: ServiceId, pub abi_version: u16, pub state: ServiceState, pub restart: RestartPolicy, pub critical: bool, pub generation: u32 }

#[derive(Debug, Clone, Copy)]
pub struct ServiceRecord { pub id: ServiceId, pub task: TaskId, pub state: ServiceState, pub generation: u32 }

/// The number of service slots the registry holds.
///
/// WHY it is a named constant: the service ids are dense and small, and the
/// registry arrays below are indexed by id. Adding a service without growing
/// these arrays would make the new service's record land on another
/// service's slot, so the count lives in one place and every array reads it.
pub const SERVICE_SLOTS: usize = 18;

pub static SERVICE_RECORDS: crate::sync::Mutex<[Option<ServiceRecord>; SERVICE_SLOTS]> =
    crate::sync::Mutex::new([None; SERVICE_SLOTS]);

/// Locking convention for this registry (read before adding a blocking call).
///
/// WHY every acquisition below is `try_lock`: these paths are reached from
/// syscalls, the timer tick and supervision alike, and none of them may wait
/// for a holder it cannot preempt. Contended fast paths report
/// `"service registry busy"` / `"scheduler busy"` and periodic work
/// (supervision, exit accounting) skips the round; heartbeats and supervision
/// are idempotent across rounds, so a skipped beat is a delay, never a lie.
///
/// This convention is older than the syscall entry stub's `sti` (before it,
/// a blocking wait here with `RFLAGS.IF=0` wedged the whole guest). It stays
/// because a skipped round is still cheaper than a wait on this path.
///
/// `is_contention` lets syscall wrappers report these transient errors as
/// `NotReady` instead of misreporting them as permission or device failures.
pub fn is_contention(reason: &'static str) -> bool {
    matches!(
        reason,
        "service registry busy"
            | "service lifecycle busy"
            | "scheduler busy"
            | "ipc router busy"
    )
}
const SERVICE_RESTART_BACKOFF_TICKS: u64 = 1000;
static SERVICE_HEARTBEATS: [core::sync::atomic::AtomicU64; SERVICE_SLOTS] = [
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
];
static SERVICE_FAILURES: [core::sync::atomic::AtomicU64; SERVICE_SLOTS] = [
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
];
/// How many heartbeats the kernel refused, per service.
///
/// WHY the count is kept at all: a heartbeat that is refused is a liveness
/// report the platform threw away, and a registry that says "failed" without
/// saying how many reports were lost leaves the reader with a state and no
/// cause. The count is what turns "the platform says the service is failed"
/// into "the platform says the service is failed, and it dropped N of its
/// reports".
static SERVICE_HEARTBEAT_REFUSALS: [core::sync::atomic::AtomicU32; SERVICE_SLOTS] = [
    core::sync::atomic::AtomicU32::new(0), core::sync::atomic::AtomicU32::new(0), core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0), core::sync::atomic::AtomicU32::new(0), core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0), core::sync::atomic::AtomicU32::new(0), core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0), core::sync::atomic::AtomicU32::new(0), core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0), core::sync::atomic::AtomicU32::new(0), core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0), core::sync::atomic::AtomicU32::new(0), core::sync::atomic::AtomicU32::new(0),
];

/// The kinds of refusal already reported for a service, one bit each.
///
/// WHY each kind is announced once: the console is a scarce channel and a
/// heartbeat that is refused every round would otherwise print the same line
/// forever. The count carries the repetition; the line carries the kind.
static SERVICE_HEARTBEAT_REFUSAL_KINDS: [core::sync::atomic::AtomicU8; SERVICE_SLOTS] = [
    core::sync::atomic::AtomicU8::new(0), core::sync::atomic::AtomicU8::new(0), core::sync::atomic::AtomicU8::new(0),
    core::sync::atomic::AtomicU8::new(0), core::sync::atomic::AtomicU8::new(0), core::sync::atomic::AtomicU8::new(0),
    core::sync::atomic::AtomicU8::new(0), core::sync::atomic::AtomicU8::new(0), core::sync::atomic::AtomicU8::new(0),
    core::sync::atomic::AtomicU8::new(0), core::sync::atomic::AtomicU8::new(0), core::sync::atomic::AtomicU8::new(0),
    core::sync::atomic::AtomicU8::new(0), core::sync::atomic::AtomicU8::new(0), core::sync::atomic::AtomicU8::new(0),
    core::sync::atomic::AtomicU8::new(0), core::sync::atomic::AtomicU8::new(0), core::sync::atomic::AtomicU8::new(0),
];

/// The heartbeat came from a task the record does not name.
const REFUSAL_TASK_MISMATCH: u8 = 1 << 0;
/// The registry could not be read or written at the moment the report arrived.
const REFUSAL_REGISTRY_BUSY: u8 = 1 << 1;
/// The task the record names is no longer live, so its record cannot be revived.
const REFUSAL_TASK_GONE: u8 = 1 << 2;
/// The record the report names is not in a state a report can speak for.
const REFUSAL_NOT_RUNNING: u8 = 1 << 3;

/// Records a refused heartbeat and announces a kind the first time it happens.
fn note_heartbeat_refusal(id: ServiceId, kind: u8, reason: &'static str) {
    SERVICE_HEARTBEAT_REFUSALS[id as usize].fetch_add(1, Ordering::Relaxed);
    let seen = &SERVICE_HEARTBEAT_REFUSAL_KINDS[id as usize];
    if seen.load(Ordering::Relaxed) & kind == 0 {
        seen.fetch_or(kind, Ordering::Relaxed);
        crate::serial_println!(
            "[SERVICE] heartbeat for service {} was refused: {}.",
            id as u8,
            reason
        );
    }
}

/// How many heartbeats the kernel refused for a service.
pub fn heartbeat_refusals(id: ServiceId) -> u32 {
    SERVICE_HEARTBEAT_REFUSALS[id as usize].load(Ordering::Relaxed)
}

static SERVICES_INITIALIZED: AtomicBool = AtomicBool::new(false);
// Serializes lifecycle transitions so start/stop/recovery cannot observe and mutate
// the same service record concurrently. Scheduler locks remain scoped inside this
// boundary; callers never hold the lifecycle lock across context switches.
static SERVICE_LIFECYCLE_LOCK: crate::sync::Mutex<()> = crate::sync::Mutex::new(());
// Restart backoff prevents a failed service from consuming the scheduler in a crash loop.
static SERVICE_STARTED_AT: [core::sync::atomic::AtomicU64; SERVICE_SLOTS] = [
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
];
static SERVICE_RETRY_AFTER: [core::sync::atomic::AtomicU64; SERVICE_SLOTS] = [
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
];

/// Registers the system-service set. PID1 owns process creation and lifecycle.
pub fn init() {
    if SERVICES_INITIALIZED.swap(true, Ordering::AcqRel) { return; }
    let profile = boot_profile();
    {
        let Some(mut records) = SERVICE_RECORDS.try_lock() else { return; };
        records[ServiceId::Init as usize] = Some(ServiceRecord { id: ServiceId::Init, task: TaskId(0), state: ServiceState::Running, generation: 1 });
    }
    // Service definitions are registered but not started here. PID 1 owns
    // userspace service lifecycle through the ServiceStart syscall.
    for &id in declared_services(profile) {
        if let Some(mut records) = SERVICE_RECORDS.try_lock() {
            records[id as usize] = Some(ServiceRecord {
                id, task: TaskId(0), state: ServiceState::Declared, generation: 0
            });
        }
    }
    crate::serial_println!(
        "[SERVICE] Boot profile '{}' registered {} service definitions; PID 1 controls startup.",
        profile.token(),
        declared_services(profile).len()
    );
}

/// Updates the registered task ID for the primordial Init service (PID 1).
///
/// Rejects TaskId(0) as it is reserved for the kernel supervisor.
pub fn register_init_task(id: TaskId) -> Result<(), &'static str> {
    if id == TaskId(0) {
        return Err("TaskId(0) is reserved for kernel supervisor");
    }
    let mut records = SERVICE_RECORDS.lock();
    let rec = records[ServiceId::Init as usize]
        .as_mut()
        .ok_or("Init service record not found")?;
    rec.task = id;
    Ok(())
}

/// Resource budget assigned to each first-party system service. These limits are
/// process-scoped and intentionally conservative so a faulty service cannot consume
/// the same address-space, IPC, descriptor, or thread budget as an unrestricted app.
pub fn resource_limits(id: ServiceId) -> ResourceLimits {
    match id {
        ServiceId::Display | ServiceId::Compositor => ResourceLimits {
            max_threads: 8,
            max_open_files: 64,
            max_ipc_endpoints: 32,
            max_address_space_bytes: 64 * 1024 * 1024,
            ..ResourceLimits::default()
        },
        ServiceId::Storage => ResourceLimits {
            max_threads: 4,
            max_open_files: 128,
            max_ipc_endpoints: 32,
            max_address_space_bytes: 48 * 1024 * 1024,
            ..ResourceLimits::default()
        },
        ServiceId::Network => ResourceLimits {
            max_threads: 8,
            max_open_files: 64,
            max_ipc_endpoints: 32,
            max_address_space_bytes: 64 * 1024 * 1024,
            ..ResourceLimits::default()
        },
        ServiceId::Launcher => ResourceLimits {
            max_threads: 8,
            max_open_files: 64,
            max_ipc_endpoints: 48,
            max_address_space_bytes: 64 * 1024 * 1024,
            ..ResourceLimits::default()
        },
        ServiceId::Inference => ResourceLimits {
            max_threads: 4,
            max_open_files: 32,
            max_ipc_endpoints: 32,
            max_address_space_bytes: crate::task::user::user_address_space_limit() as u64,
            ..ResourceLimits::default()
        },
        // WHY the search service is budgeted like the inference service: it runs
        // the same file-backed engine, over the corpus and over the query, and
        // the platform charges that engine's key/value cache and scratch
        // against the service's own address space. A budget that cannot hold
        // the run makes the platform refuse the engine's own scratch and the
        // service answer "no model here" about a model the device holds -- a
        // refusal that names a missing file where the truth is a missing
        // budget. The limit is a ceiling on what the process may map, and the
        // kernel accounts what it actually maps.
        ServiceId::Search => ResourceLimits {
            max_threads: 4,
            max_open_files: 32,
            max_ipc_endpoints: 32,
            max_address_space_bytes: crate::task::user::user_address_space_limit() as u64,
            ..ResourceLimits::default()
        },
        _ => ResourceLimits {
            max_threads: 4,
            max_open_files: 32,
            max_ipc_endpoints: 16,
            max_address_space_bytes: 32 * 1024 * 1024,
            ..ResourceLimits::default()
        },
    }
}

/// Starts one declared service on behalf of userspace PID 1.
pub fn start(id: ServiceId, parent_id: TaskId) -> Result<TaskId, &'static str> {
    let _lifecycle = SERVICE_LIFECYCLE_LOCK.try_lock().ok_or("service lifecycle busy")?;
    start_locked(id, parent_id)
}

fn start_locked(id: ServiceId, parent_id: TaskId) -> Result<TaskId, &'static str> {
    if id == ServiceId::Init { return Ok(TaskId(0)); }
    // A service start that fails must say why on the service console. A silent
    // Err here leaves PID 1 unable to start anything and the device with no
    // display, input or launcher, with nothing to explain it.
    macro_rules! bail {
        ($reason:expr) => {{
            let reason: &'static str = $reason;
            crate::serial_println!("[SERVICE] start({:?}) rejected: {}", id, reason);
            return Err(reason);
        }};
    }
    let existing = SERVICE_RECORDS.try_lock().ok_or("service registry busy")?[id as usize];
    if let Some(record) = existing {
        if record.state == ServiceState::Running && record.task != TaskId(0) {
            // A lifecycle manager may only observe/reuse services owned by the
            // same PID1 parent. Never turn the idempotent start path into a
            // cross-parent task-disclosure or control primitive.
            let scheduler = SCHEDULER.try_lock().ok_or("scheduler busy")?;
            let task = match scheduler.get_task(record.task) {
                Some(task) => task,
                None => bail!("running service task not found"),
            };
            if task.parent_id != parent_id {
                bail!("running service is not owned by caller");
            }
            return Ok(record.task);
        }
        if record.state == ServiceState::Starting { bail!("service already starting"); }
        // A failed userspace service still owns a scheduler task until the explicit
        // recovery path tears it down and reaps it. Do not spawn another
        // process here or recovery could create duplicate service instances.
        if record.state == ServiceState::Failed && record.task != TaskId(0) {
            bail!("failed service requires recovery");
        }
        if !matches!(record.state, ServiceState::Declared | ServiceState::Stopped | ServiceState::Failed) {
            bail!("service is not startable");
        }
    } else if matches!(id, ServiceId::Search | ServiceId::Agent | ServiceId::Voice | ServiceId::Keystore | ServiceId::Update) {
        let generation = 0;
        SERVICE_RECORDS.try_lock().ok_or("service registry busy")?[id as usize] = Some(ServiceRecord {
            id,
            task: TaskId(0),
            state: ServiceState::Declared,
            generation,
        });
    } else { bail!("service not declared"); }
    let desc = descriptor(id);
    if desc.abi_version != SERVICE_ABI_VERSION { bail!("unsupported service ABI"); }
    for dependency in desc.dependencies {
        let dep = match SERVICE_RECORDS.try_lock().ok_or("service registry busy")?[*dependency as usize] {
            Some(dep) => dep,
            None => bail!("service dependency not declared"),
        };
        if dep.state != ServiceState::Running || dep.task == TaskId(0) {
            bail!("service dependency is not running");
        }
    }
    let generation = match SERVICE_RECORDS.try_lock().ok_or("service registry busy")?[id as usize] {
        Some(record) => record.generation.checked_add(1).ok_or("service generation exhausted")?,
        None => 1,
    };
    SERVICE_RECORDS.try_lock().ok_or("service registry busy")?[id as usize] = Some(ServiceRecord { id, task: TaskId(0), state: ServiceState::Starting, generation });
    SERVICE_STARTED_AT[id as usize].store(crate::interrupts::get_system_ticks(), Ordering::Release);
    let task = match crate::task::user::spawn_userspace_service(id as u8, parent_id) {
        Ok(task) if task != TaskId(0) => task,
        Ok(_) => {
            publish_failed_start(id, TaskId(0), generation);
            bail!("service spawn returned no task");
        }
        Err(reason) => {
            publish_failed_start(id, TaskId(0), generation);
            bail!(reason);
        }
    };
    // The scheduler registered the endpoint before publishing this task.
    // Track the real identity before any further fallible setup.
    SERVICE_RECORDS.lock()[id as usize] = Some(ServiceRecord { id, task, state: ServiceState::Starting, generation });
    let process = match crate::task::process::process_for_task(task) {
        Some(process) => process,
        None => {
            fail_spawned_service(id, parent_id, task, generation);
            bail!("service process identity missing");
        }
    };
    if crate::task::process::set_limits(process, resource_limits(id)).is_err() {
        fail_spawned_service(id, parent_id, task, generation);
        bail!("service resource limits rejected");
    }
    let now = crate::interrupts::get_system_ticks();
    SERVICE_HEARTBEATS[id as usize].store(now, Ordering::Release);
    SERVICE_STARTED_AT[id as usize].store(now, Ordering::Release);
    SERVICE_RECORDS.lock()[id as usize] = Some(ServiceRecord { id, task, state: ServiceState::Running, generation });
    Ok(task)
}

// Called with lifecycle authority held, never with the scheduler guard held.
fn publish_failed_start(id: ServiceId, task: TaskId, generation: u32) {
    SERVICE_RECORDS.lock()[id as usize] = Some(ServiceRecord { id, task, state: ServiceState::Failed, generation });
    SERVICE_FAILURES[id as usize].fetch_add(1, Ordering::Relaxed);
}

// Keep the real task identity if termination or reaping cannot complete.
fn fail_spawned_service(id: ServiceId, parent: TaskId, task: TaskId, generation: u32) {
    let reaped = if let Some(mut scheduler) = SCHEDULER.try_lock() {
        scheduler.terminate_task(task, -1).is_ok() && scheduler.reap_child(parent, task).is_ok()
    } else {
        false
    };
    publish_failed_start(id, if reaped { TaskId(0) } else { task }, generation);
}

/// Launches a previously verified signed service package through the authoritative
/// lifecycle registry. This prevents the package-launch syscall from bypassing
/// duplicate-instance, parent-ownership, and recovery state invariants.
pub fn launch_verified_package(
    id: ServiceId,
    parent_id: TaskId,
    manifest: &crate::package::RappManifest,
    payload: &[u8],
) -> Result<TaskId, &'static str> {
    let _lifecycle = SERVICE_LIFECYCLE_LOCK.try_lock().ok_or("service lifecycle busy")?;

    if id == ServiceId::Init {
        return Err("init is not a package-launched service");
    }

    let existing = SERVICE_RECORDS.try_lock().ok_or("service registry busy")?[id as usize];
    if let Some(record) = existing {
        if record.state == ServiceState::Running && record.task != TaskId(0) {
            let scheduler = SCHEDULER.try_lock().ok_or("scheduler busy")?;
            let task = scheduler.get_task(record.task).ok_or("running service task not found")?;
            if task.parent_id != parent_id {
                return Err("running service is not owned by caller");
            }
            return Ok(record.task);
        }
        if record.state == ServiceState::Starting {
            return Err("service already starting");
        }
        if record.state == ServiceState::Failed && record.task != TaskId(0) {
            return Err("failed service requires recovery");
        }
        if !matches!(record.state, ServiceState::Declared | ServiceState::Stopped | ServiceState::Failed) {
            return Err("service is not package-launchable");
        }
    } else {
        return Err("service not declared");
    }

    let generation = match existing {
        Some(record) => record.generation.checked_add(1).ok_or("service generation exhausted")?,
        None => 1,
    };
    SERVICE_RECORDS.try_lock().ok_or("service registry busy")?[id as usize] = Some(ServiceRecord { id, task: TaskId(0), state: ServiceState::Starting, generation });
    SERVICE_STARTED_AT[id as usize].store(crate::interrupts::get_system_ticks(), Ordering::Release);

    let task = match crate::task::user::spawn_verified_rapp_process(manifest, payload, parent_id) {
        Ok(task) if task != TaskId(0) => task,
        _ => {
            publish_failed_start(id, TaskId(0), generation);
            return Err("verified service package spawn failed");
        }
    };

    // The scheduler registered the endpoint before publishing this task.
    // Track the real identity before any further fallible setup.
    SERVICE_RECORDS.lock()[id as usize] = Some(ServiceRecord { id, task, state: ServiceState::Starting, generation });
    let process = match crate::task::process::process_for_task(task) {
        Some(process) => process,
        None => {
            fail_spawned_service(id, parent_id, task, generation);
            return Err("service process identity missing");
        }
    };
    if crate::task::process::set_limits(process, resource_limits(id)).is_err() {
        fail_spawned_service(id, parent_id, task, generation);
        return Err("service resource limits rejected");
    }
    SERVICE_HEARTBEATS[id as usize].store(crate::interrupts::get_system_ticks(), Ordering::Release);
    // Reuse the generation computed for the Starting transition; a successful
    // launch is one lifecycle transition, not a second generation bump.
    SERVICE_RECORDS.lock()[id as usize] = Some(ServiceRecord { id, task, state: ServiceState::Running, generation });
    Ok(task)
}

/// Stops a service task without allowing userspace to terminate arbitrary tasks.
pub fn stop(id: ServiceId, parent_id: TaskId) -> Result<(), &'static str> {
    let _lifecycle = SERVICE_LIFECYCLE_LOCK.try_lock().ok_or("service lifecycle busy")?;
    if id == ServiceId::Init { return Err("init cannot be stopped"); }
    let record = SERVICE_RECORDS.try_lock().ok_or("service registry busy")?[id as usize].ok_or("service not declared")?;
    if record.task == TaskId(0) { return Ok(()); }
    let records = *SERVICE_RECORDS.try_lock().ok_or("service registry busy")?;
    for dependent in 1..records.len() {
        let Some(other) = records[dependent] else { continue; };
        if other.state == ServiceState::Running && descriptor(other.id).dependencies.iter().any(|dep| *dep == id) {
            return Err("service has running dependents");
        }
    }
    // Services are children of the PID1 task that started them. Stopping a
    // service must remain parent-scoped even when the caller has the manager
    // capability; never allow the manager to terminate another owner's task.
    let service_task = record.task;
    {
        let scheduler = SCHEDULER.try_lock().ok_or("scheduler busy")?;
        let task = scheduler.get_task(service_task).ok_or("service task not found")?;
        if task.parent_id != parent_id {
            return Err("service is not owned by caller");
        }
    }
    let termination_result = {
        let mut scheduler = SCHEDULER.try_lock().ok_or("scheduler busy")?;
        scheduler.terminate_task(service_task, 0)
            .and_then(|_| scheduler.reap_child(parent_id, record.task).map(|_| ()))
    };
    if termination_result.is_err() {
        publish_failed_start(id, service_task, record.generation);
        return Err("service termination or reaping failed");
    }
    // A generation identifies an incarnation, and increments only on start.
    SERVICE_RECORDS.lock()[id as usize] = Some(ServiceRecord { id, task: TaskId(0), state: ServiceState::Stopped, generation: record.generation });
    Ok(())
}


/// Returns stable public metadata without exposing scheduler task identity.
pub fn info(id: ServiceId) -> Option<ServiceInfo> {
    let record = SERVICE_RECORDS.try_lock()?[id as usize]?;
    let desc = descriptor(id);
    Some(ServiceInfo { id, abi_version: desc.abi_version, state: record.state, restart: desc.restart, critical: desc.critical, generation: record.generation })
}

pub fn lookup(service_id: u8) -> Option<ServiceInfo> {
    let id = match service_id {
        0 => ServiceId::Init,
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
        11 => ServiceId::Sensor,
        12 => ServiceId::Inference,
        13 => ServiceId::Search,
        14 => ServiceId::Agent,
        15 => ServiceId::Voice,
        16 => ServiceId::Keystore,
        17 => ServiceId::Update,
        _ => return None,
    };
    info(id)
}

/// Returns a task ID for a named service when registered.
pub fn task_id(id: ServiceId) -> Option<TaskId> {
    SERVICE_RECORDS.try_lock()?[id as usize].map(|r| r.task)
}

/// Records a service heartbeat. Service workers call this before yielding so
/// the supervisor can distinguish a live worker from a dead/stopped task.
#[allow(dead_code)]
pub(crate) fn heartbeat(id: ServiceId) {
    SERVICE_HEARTBEATS[id as usize].store(crate::interrupts::get_system_ticks(), Ordering::Release);
}

/// Reports whether the task a record names is still a live worker.
///
/// WHY a contended read counts as alive: the task table is behind the
/// scheduler lock, and the kernel's main loop takes that lock on every pass
/// to supervise this registry. A read that could not be taken says the kernel
/// was busy, not that the worker stopped -- and reading it as "the worker is
/// gone" turned a busy kernel into a dead service, because the refusal
/// dropped the report and the record stayed Failed for as long as the
/// contention lasted. The report the worker made is the direct evidence of
/// life; the table only adds the one thing the report cannot say, which is
/// that the task is gone.
fn worker_is_live(task_id: TaskId) -> bool {
    let Some(scheduler) = SCHEDULER.try_lock() else { return true; };
    match scheduler.get_task(task_id) {
        Some(task) => !matches!(task.state, crate::task::TaskState::Terminated | crate::task::TaskState::Zombie),
        None => false,
    }
}

/// Records a liveness report from a service's own worker.
///
/// WHY the task table is consulted only for the one thing a report cannot
/// say: the report arrives from the very task the record names, and a task
/// that has exited cannot execute the call that reports it, so the arrival is
/// already the evidence of life.
///
/// WHY a mismatch is still refused: a report from a task the record does not
/// name is not this service's report, and accepting it would let one task
/// keep another service's record alive.
pub fn heartbeat_for_task(id: ServiceId, task_id: TaskId) -> Result<(), &'static str> {
    let record = {
        let Some(records) = SERVICE_RECORDS.try_lock() else {
            note_heartbeat_refusal(
                id,
                REFUSAL_REGISTRY_BUSY,
                "the service registry was busy when the report arrived",
            );
            return Err("service registry busy");
        };
        let Some(record) = records[id as usize] else {
            note_heartbeat_refusal(
                id,
                REFUSAL_TASK_MISMATCH,
                "the report named a service the registry does not hold",
            );
            return Err("service not declared");
        };
        record
    };
    if record.task != task_id || task_id == TaskId(0)
        || !matches!(record.state, ServiceState::Running | ServiceState::Failed)
    {
        note_heartbeat_refusal(
            id,
            REFUSAL_TASK_MISMATCH,
            "the report came from a task the record does not name",
        );
        return Err("service task mismatch");
    }
    // WHY a Failed record answers to its own worker's heartbeat: supervision turns
    // Running into Failed the moment a heartbeat ages out, and one busy stretch at
    // boot is enough to age every service out at least once. Refusing the heartbeat
    // from there made that reading permanent -- the worker kept serving, PID 1 could
    // not recover it either (recovery demands a terminal task, start demands no task
    // at all), and anything that gates on the registry stops asking the service at
    // all. A heartbeat from the very task the record names is the direct evidence
    // supervision is missing, so it revives that record. A task that actually died
    // cannot send one, so the real failure path and PID 1's recovery of it are
    // untouched.
    if record.state == ServiceState::Failed && !worker_is_live(task_id) {
        note_heartbeat_refusal(
            id,
            REFUSAL_TASK_GONE,
            "the task the record names is no longer live",
        );
        return Err("service task is not live");
    }
    let Some(mut records) = SERVICE_RECORDS.try_lock() else {
        note_heartbeat_refusal(id, REFUSAL_REGISTRY_BUSY, "registry busy during heartbeat publication");
        return Err("service registry busy");
    };
    let current = records[id as usize].ok_or("service not declared")?;
    if current.task != task_id || current.generation != record.generation
        || !matches!(current.state, ServiceState::Running | ServiceState::Failed)
    {
        return Err("service incarnation changed");
    }
    SERVICE_HEARTBEATS[id as usize].store(crate::interrupts::get_system_ticks(), Ordering::Release);
    if current.state == ServiceState::Failed {
        records[id as usize] = Some(ServiceRecord { state: ServiceState::Running, ..current });
    }
    Ok(())
}

/// Refreshes a service's liveness from the platform supervisor.
///
/// WHY this is separate from the worker's own report: the worker reports its
/// own life, and the kernel checks that the report came from the task the
/// record names. The supervisor is a different task, and it is the only other
/// caller the kernel gives authority over the registry to. Without this path
/// the service manager could stop and recover a service but could never speak
/// for one.
///
/// WHY the named worker must still be live: the supervisor's refresh would
/// keep the record fresh, and a record that stays fresh is a record
/// supervision never ages out. Speaking for a worker that has exited would
/// turn a real failure into a silent one, so the supervisor may refresh only
/// while the task the record names is still running.
///
/// WHY a failed record is refused rather than revived: a worker that reports
/// for itself is the evidence of life that revives its record. The supervisor
/// holds no such evidence, so it leaves the failure standing for the recovery
/// path to resolve.
pub fn heartbeat_as_supervisor(id: ServiceId) -> Result<(), &'static str> {
    let record = {
        let Some(records) = SERVICE_RECORDS.try_lock() else {
            note_heartbeat_refusal(
                id,
                REFUSAL_REGISTRY_BUSY,
                "the service registry was busy when the report arrived",
            );
            return Err("service registry busy");
        };
        let Some(record) = records[id as usize] else {
            note_heartbeat_refusal(
                id,
                REFUSAL_TASK_MISMATCH,
                "the report named a service the registry does not hold",
            );
            return Err("service not declared");
        };
        record
    };
    if record.state != ServiceState::Running || record.task == TaskId(0) {
        note_heartbeat_refusal(
            id,
            REFUSAL_NOT_RUNNING,
            "the report named a service the registry holds as failed",
        );
        return Err("service is failed");
    }
    if !worker_is_live(record.task) {
        note_heartbeat_refusal(
            id,
            REFUSAL_TASK_GONE,
            "the task the record names is no longer live",
        );
        return Err("service task is not live");
    }
    SERVICE_HEARTBEATS[id as usize].store(crate::interrupts::get_system_ticks(), Ordering::Release);
    Ok(())
}

/// The tick at which the supervisor last ran.
///
/// WHY it is kept: the supervisor's window is wall-clock, but the platform can
/// stop running the supervisor -- a kernel-mode storage transfer does exactly
/// that, because a task inside the kernel is not preempted on this one-CPU
/// kernel. The gap between two rounds is therefore the measure of the time the
/// platform was not giving any service the chance to report.
static LAST_SUPERVISION_TICKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The time the platform was not supervising, in ticks.
///
/// WHY it is counted: a registry that says a service is failed without saying
/// that the platform itself was not running leaves the reader to blame a
/// service for the platform's silence. The count is what separates the two.
static PLATFORM_STALL_TICKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// How many supervision rounds found such a gap.
static PLATFORM_STALL_ROUNDS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The ticks the platform owes the services for a round it did not run.
///
/// WHY a gap longer than the heartbeat window is a stall and not ordinary
/// time: the supervisor runs on every pass of the kernel's main loop, so two
/// rounds are normally a tick or two apart. A gap longer than the window means
/// the kernel was not in its loop -- the platform was busy inside a kernel-mode
/// operation -- and no service could report during it.
///
/// WHY the whole gap is credited and not the excess over the window: the
/// window is the time a service is given to report, and time the platform did
/// not spend running the supervisor cannot be charged to the services.
pub(crate) fn platform_stall_credit(previous_round: u64, now: u64) -> u64 {
    if previous_round == 0 {
        return 0;
    }
    let gap = now.saturating_sub(previous_round);
    if gap > HEARTBEAT_TIMEOUT_TICKS {
        gap
    } else {
        0
    }
}

/// Whether a service's silence is its own.
///
/// WHY the credit is subtracted: a service is failed when it had the chance to
/// report and did not. The chance it had is the window, less the time the
/// platform was not running.
pub(crate) fn silence_exceeds(
    last_report: u64,
    now: u64,
    platform_credit: u64,
    window: u64,
) -> bool {
    let age = now.saturating_sub(last_report);
    age.saturating_sub(platform_credit) > window
}

/// The time the platform was not supervising, in ticks, and the rounds that found it.
pub fn platform_stall_accounting() -> (u64, u64) {
    (
        PLATFORM_STALL_TICKS.load(Ordering::Relaxed),
        PLATFORM_STALL_ROUNDS.load(Ordering::Relaxed),
    )
}

/// Supervises all registered services and marks missing, terminated, or
/// heartbeat-stale workers as failed. Recovery remains an explicit PID 1 action.
/// Best-effort per round: every lock here is `try_lock`, so a contended round
/// is skipped instead of wedging the caller (see the registry convention).
pub fn supervise() {
    let _lifecycle = match SERVICE_LIFECYCLE_LOCK.try_lock() {
        Some(guard) => guard,
        None => return,
    };
    let now = crate::interrupts::get_system_ticks();
    // WHY the round is stamped before any other lock is taken: a round that is
    // skipped for contention still means the platform was running, so the time
    // it spent is not a stall and must not be credited to the services.
    let previous_round = LAST_SUPERVISION_TICKS.swap(now, Ordering::AcqRel);
    let stall_credit = platform_stall_credit(previous_round, now);
    if stall_credit > 0 {
        PLATFORM_STALL_TICKS.fetch_add(stall_credit, Ordering::Relaxed);
        PLATFORM_STALL_ROUNDS.fetch_add(1, Ordering::Relaxed);
    }
    let mut sched = match SCHEDULER.try_lock() {
        Some(guard) => guard,
        None => return,
    };
    sched.reap_orphans();
    let mut states = [None; SERVICE_SLOTS];
    let records = match SERVICE_RECORDS.try_lock() {
        Some(guard) => *guard,
        None => return,
    };
    for idx in 1..records.len() {
        let Some(record) = records[idx] else { continue; };
        if record.state == ServiceState::Starting {
            let started = SERVICE_STARTED_AT[idx].load(Ordering::Acquire);
            states[idx] = Some(if silence_exceeds(started, now, stall_credit, SERVICE_START_TIMEOUT_TICKS) {
                ServiceState::Failed
            } else {
                ServiceState::Starting
            });
            continue;
        }
        if !matches!(record.state, ServiceState::Running) {
            states[idx] = Some(record.state);
            continue;
        }
        let stale = silence_exceeds(
            SERVICE_HEARTBEATS[idx].load(Ordering::Acquire),
            now,
            stall_credit,
            HEARTBEAT_TIMEOUT_TICKS,
        );
        let failed = match sched.get_task(record.task) {
            Some(task) => matches!(task.state, crate::task::TaskState::Terminated | crate::task::TaskState::Zombie),
            None => true,
        };
        states[idx] = Some(if failed || stale { ServiceState::Failed } else { ServiceState::Running });
    }
    drop(sched);
    let mut registry = match SERVICE_RECORDS.try_lock() {
        Some(guard) => guard,
        None => return,
    };
    for idx in 1..registry.len() {
        if let (Some(record), Some(state)) = (records[idx], states[idx]) {
            if record.state == ServiceState::Running && state == ServiceState::Failed {
                SERVICE_FAILURES[idx].fetch_add(1, Ordering::Relaxed);
                CONFIRMATION_ATTEMPTED.store(false, Ordering::Release);
            }
            registry[idx] = Some(ServiceRecord { id: record.id, task: record.task, state, generation: record.generation });
        }
    }
    let all_critical_running = (1..registry.len()).all(|idx| match registry[idx] {
        Some(record) => !descriptor(record.id).critical || record.state == ServiceState::Running,
        None => false,
    });
    drop(registry);
    static CONFIRMATION_ATTEMPTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if all_critical_running && !CONFIRMATION_ATTEMPTED.load(Ordering::Acquire) {
        let mut recovery = match crate::recovery::BOOT_RECOVERY.try_lock() {
            Some(guard) => guard,
            None => return,
        };
        if recovery.record.outcome != crate::recovery::BootOutcome::Success {
            CONFIRMATION_ATTEMPTED.store(true, Ordering::Release);
            match recovery.confirm_boot() {
                Ok(()) => crate::serial_println!("[RECOVERY] boot health confirmed after all critical services reached Running."),
                Err(error) => crate::serial_println!("[RECOVERY] boot health confirmation deferred because durable state is unavailable ({:?}).", error),
            }
        }
    }
}
/// Serializes the authoritative service registry for diagnostics.
///
/// WHY the age column is the heartbeat age: the state a service is published
/// in is decided by how long ago its worker last reported, so the age is the
/// fact that explains the state. A reader that cannot see it has to guess.
///
/// WHY the service manager's age counts from boot: the manager is the task
/// that watches this registry, so it is not watched by heartbeat and never
/// reports one. Its age is therefore the time since boot, which is a fact,
/// where a heartbeat age for it would be a number about nothing.
pub fn snapshot(out: &mut [u8]) -> usize {
    use core::fmt::Write;
    struct W<'a> { b: &'a mut [u8], n: usize }
    impl<'a> Write for W<'a> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let k = s.len().min(self.b.len().saturating_sub(self.n));
            self.b[self.n..self.n + k].copy_from_slice(&s.as_bytes()[..k]);
            self.n += k;
            Ok(())
        }
    }
    let mut w = W { b: out, n: 0 };
    for id in 0u8..=(SERVICE_SLOTS as u8 - 1) {
        if let Some(info) = lookup(id) {
            let state = match info.state { ServiceState::Declared => "declared", ServiceState::Starting => "starting", ServiceState::Running => "running", ServiceState::Stopped => "stopped", ServiceState::Failed => "failed" };
            let age = crate::interrupts::get_system_ticks().saturating_sub(last_heartbeat(info.id));
            let _ = writeln!(w, "{}|{}|{}|{}|{}|{}|{}|{}", info.id as u8, info.abi_version, state, info.restart as u8, info.critical as u8, info.generation, age, SERVICE_FAILURES[id as usize].load(Ordering::Relaxed));
        }
    }
    w.n
}

/// Returns the most recent heartbeat tick for a service.
pub fn last_heartbeat(id: ServiceId) -> u64 {
    SERVICE_HEARTBEATS[id as usize].load(Ordering::Acquire)
}

/// Prints the service registry for a serial diagnostic request.
///
/// WHY this exists: the registry is published to userspace as one line per
/// service, and a reader that cannot see *why* a service holds the state it
/// holds has to infer it from a symptom. This listing carries the three facts
/// that decide the state -- the published state, how long ago the worker last
/// reported, and how many reports the kernel refused -- so a question about a
/// service can be answered from the console instead of guessed at.
///
/// WHY the refusals are printed beside the state: a service that the registry
/// calls failed while its worker is answering requests is a contradiction, and
/// the count of dropped reports is the fact that tells the two apart.
pub fn print_registry_diagnostic() {
    let mut printed = 0usize;
    for id in 0u8..=(SERVICE_SLOTS as u8 - 1) {
        let Some(info) = lookup(id) else { continue };
        let state = match info.state {
            ServiceState::Declared => "declared",
            ServiceState::Starting => "starting",
            ServiceState::Running => "running",
            ServiceState::Stopped => "stopped",
            ServiceState::Failed => "failed",
        };
        if info.id == ServiceId::Init {
            // WHY init carries no age: the service manager is the task that
            // watches this registry, so it is not watched by heartbeat, and an
            // age counted from a report it never makes would be a number
            // about nothing.
            crate::serial_println!(
                "[SVC] id={} state={} age=none failures={} refusals={}",
                info.id as u8,
                state,
                SERVICE_FAILURES[id as usize].load(Ordering::Relaxed),
                heartbeat_refusals(info.id),
            );
        } else {
            let age = crate::interrupts::get_system_ticks().saturating_sub(last_heartbeat(info.id));
            crate::serial_println!(
                "[SVC] id={} state={} age={} failures={} refusals={}",
                info.id as u8,
                state,
                age,
                SERVICE_FAILURES[id as usize].load(Ordering::Relaxed),
                heartbeat_refusals(info.id),
            );
        }
        printed += 1;
    }
    crate::serial_println!("[SVC_LIST] END services={}", printed);
    // WHY the stall is published beside the services: a service that the
    // registry calls failed while the platform was not running is a statement
    // about the platform, and a reader that cannot see the platform's silence
    // has to guess which of the two it is looking at.
    let (stall_ticks, stall_rounds) = platform_stall_accounting();
    crate::serial_println!("[SVC_STALL] rounds={} ticks={}", stall_rounds, stall_ticks);
}

/// Records a userspace service exit in the authoritative service registry.
/// Called from the scheduler exit path, so it must never block: a contended
/// round is skipped and the exit surfaces via heartbeat-stale supervision.
pub fn record_exit(task_id: TaskId, _exit_code: i32) {
    let _lifecycle = match SERVICE_LIFECYCLE_LOCK.try_lock() {
        Some(guard) => guard,
        None => return,
    };
    let mut records = match SERVICE_RECORDS.try_lock() {
        Some(guard) => guard,
        None => return,
    };
    for idx in 1..records.len() {
        if let Some(record) = records[idx] {
            if record.task == task_id {
                SERVICE_FAILURES[idx].fetch_add(1, Ordering::Relaxed);
                // Keep the failed task identity until PID 1 explicitly reaps it.
                // Recovery uses this identity to prove ownership and avoid spawning
                // a replacement while the old process is still live.
                records[idx] = Some(ServiceRecord { id: record.id, task: task_id, state: ServiceState::Failed, generation: record.generation });
                return;
            }
        }
    }
}

/// Recovers one failed service when explicitly requested by PID 1.
pub fn recover_failed(id: ServiceId, parent_id: TaskId) -> Result<(), &'static str> {
    let _lifecycle = SERVICE_LIFECYCLE_LOCK.try_lock().ok_or("service lifecycle busy")?;
    if id == ServiceId::Init { return Err("init cannot be recovered"); }
    let idx = id as usize;
    let record = SERVICE_RECORDS.try_lock().ok_or("service registry busy")?[idx].ok_or("service not declared")?;
    if record.state != ServiceState::Failed { return Err("service is not failed"); }
    let now = crate::interrupts::get_system_ticks();
    if now < SERVICE_RETRY_AFTER[idx].load(Ordering::Acquire) { return Err("service recovery backoff active"); }
    if record.task != TaskId(0) {
        let scheduler = SCHEDULER.try_lock().ok_or("scheduler busy")?;
        let task = scheduler.get_task(record.task).ok_or("failed service task not found")?;
        if task.parent_id != parent_id {
            return Err("failed service is owned by another parent");
        }
        if !matches!(task.state, crate::task::TaskState::Zombie | crate::task::TaskState::Terminated) {
            return Err("failed service task is not terminal");
        }
        drop(scheduler);
        let mut scheduler = SCHEDULER.try_lock().ok_or("scheduler busy")?;
        scheduler.reap_child(parent_id, record.task).map_err(|_| "failed service reaping failed")?;
    }
    // Consume one bounded recovery attempt only after ownership and terminal-state
    // checks succeed. A rejected cross-parent recovery must not penalize PID1's
    // retry budget.
    SERVICE_RETRY_AFTER[idx].store(now.saturating_add(SERVICE_RESTART_BACKOFF_TICKS), Ordering::Release);
    SERVICE_RECORDS.lock()[idx] = Some(ServiceRecord { id, task: TaskId(0), state: ServiceState::Declared, generation: record.generation });
    start_locked(id, parent_id).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::task::TaskId;

    /// Serialises the cases that touch the registry and its counters.
    ///
    /// WHY: the records, the refusal counter and the failure counter are
    /// process-wide, and cargo runs test threads concurrently. One case's hold
    /// of the registry lock would otherwise turn a neighbour's report into
    /// "the registry was busy", and two cases that both report for the same
    /// service would count each other's refusal. The lock makes each case's
    /// count its own, whatever order the runner picks.
    static SERVICE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Model-artifact lifecycle authority belongs to the storage service and
    /// to no other service.
    #[test]
    fn only_storage_holds_model_artifact_lifecycle_authority() {
        let storage = capability_policy(ServiceId::Storage, TaskId(1)).expect("storage policy");
        assert!(storage.iter().any(|cap| {
            cap.cap_type == CapabilityType::ModelArtifactLifecycle
                && cap.rights.contains(Rights::WRITE)
                && cap.object_id == 0
        }));

        for id in [
            ServiceId::Display,
            ServiceId::Input,
            ServiceId::Network,
            ServiceId::Power,
            ServiceId::Modem,
            ServiceId::Audio,
            ServiceId::Camera,
            ServiceId::Compositor,
            ServiceId::Sensor,
            ServiceId::Inference,
            ServiceId::Search,
            ServiceId::Agent,
            ServiceId::Voice,
            ServiceId::Launcher,
        ] {
            let policy = capability_policy(id, TaskId(1)).expect("service policy");
            assert!(
                !policy
                    .iter()
                    .any(|cap| cap.cap_type == CapabilityType::ModelArtifactLifecycle),
                "{:?} must not hold model-artifact lifecycle authority",
                id
            );
        }
    }

    /// The launcher must be able to read the clock, and only the clock.
    ///
    /// WHY this exists: `sys_rtc_get_time` used to require `SystemControl` through
    /// the object-blind `require_system_control()`. The only way to let the lock
    /// screen render a time was therefore to grant the launcher power, crypto and
    /// telephony authority over the entire device. Reading the clock authorises
    /// nothing, so it gets its own narrow read-only capability.
    ///
    /// The second assertion is the one that matters most: granting the clock must
    /// NOT have handed the launcher general system control, because that is the
    /// over-grant this change exists to avoid.
    #[test]
    fn launcher_can_read_the_clock_without_holding_system_control() {
        let policy = capability_policy(ServiceId::Launcher, TaskId(1)).expect("launcher policy");

        assert!(
            policy
                .iter()
                .any(|c| c.cap_type == CapabilityType::RealtimeClockRead && c.rights.contains(Rights::READ)),
            "the launcher needs read authority for the real-time clock or the lock screen cannot show a time"
        );

        assert!(
            policy.iter().any(|c| c.cap_type == CapabilityType::SystemControl && c.object_id == SERVICE_POWER_CONTROL_OBJECT && c.rights.contains(Rights::INVOKE)),
            "the launcher must hold the narrowly-scoped power control capability for real restart/shutdown/display actions"
        );
        assert!(
            policy.iter().any(|c| c.cap_type == CapabilityType::SystemControl && c.object_id == SERVICE_AUDIO_CONTROL_OBJECT && c.rights.contains(Rights::INVOKE)),
            "the launcher needs narrowly-scoped audio authority for real volume controls"
        );
        assert!(
            !policy.iter().any(|c| c.cap_type == CapabilityType::SystemControl && c.object_id == SERVICE_TELEPHONY_CONTROL_OBJECT),
            "the launcher must not hold telephony service authority"
        );

        assert!(
            !policy
                .iter()
                .any(|c| c.cap_type == CapabilityType::RealtimeClockRead && c.rights.contains(Rights::WRITE)),
            "the clock capability must be read-only"
        );
    }

    /// The shell must be able to clear the shade it draws.
    ///
    /// WHY this is its own test: the shade's Clear all and per-card Dismiss post an
    /// empty package id, which is a claim over every package's records, so the
    /// syscall gates it on the notification control object. Nothing held that object,
    /// so both controls were refused and a person could not dismiss a notification at
    /// all -- which is also how the record store became append-only in practice. The
    /// grant is to that one object, and the second assertion is what keeps it that way.
    #[test]
    fn launcher_holds_the_notification_control_object_and_nothing_else_does() {
        let launcher = capability_policy(ServiceId::Launcher, TaskId(1)).expect("launcher policy");
        assert!(
            launcher
                .iter()
                .any(|c| c.cap_type == CapabilityType::SystemControl
                    && c.object_id == crate::syscall::NOTIFICATION_CONTROL_OBJECT
                    && c.rights.contains(Rights::INVOKE)),
            "the shell cannot clear the notification shade without the notification control object"
        );
        assert!(
            !launcher
                .iter()
                .any(|c| c.cap_type == CapabilityType::SystemControl
                    && c.object_id == crate::syscall::GLOBAL_SYSTEM_CONTROL_OBJECT),
            "the notification grant must not arrive with device-wide system control attached"
        );

        for id in [
            ServiceId::Display,
            ServiceId::Input,
            ServiceId::Storage,
            ServiceId::Network,
            ServiceId::Power,
            ServiceId::Modem,
            ServiceId::Audio,
            ServiceId::Camera,
            ServiceId::Compositor,
            ServiceId::Sensor,
            ServiceId::Inference,
            ServiceId::Search,
            ServiceId::Agent,
            ServiceId::Voice,
        ] {
            let Ok(policy) = capability_policy(id, TaskId(1)) else {
                continue;
            };
            assert!(
                !policy.iter().any(|c| c.object_id == crate::syscall::NOTIFICATION_CONTROL_OBJECT),
                "{:?} must not hold the notification control object",
                id
            );
        }
    }

    /// The inference service must be able to hand a whole answer to the app that
    /// asked for it, and so must the search service hand a whole retrieval.
    ///
    /// WHY this is its own test: the grant exists only because the mailbox is small.
    /// Without producer authority the service can still answer, but everything past
    /// the first 64 bytes of the reply is dropped by the kernel while the response
    /// header goes on reporting the full length -- which is a device that tells the
    /// app it sent an answer it did not send. The third assertion keeps the grant
    /// to the two services that answer a caller with bytes the mailbox cannot
    /// carry, because a channel another service could claim is a channel whose
    /// bytes could be pointed at the wrong task.
    #[test]
    fn the_inference_and_search_services_can_stream_a_whole_answer() {
        let inference = capability_policy(ServiceId::Inference, TaskId(1)).expect("inference policy");
        assert!(
            inference
                .iter()
                .any(|c| c.cap_type == CapabilityType::ShmProducer && c.rights.contains(Rights::WRITE)),
            "the inference service cannot deliver an answer longer than a mailbox message"
        );
        assert!(
            !inference
                .iter()
                .any(|c| c.cap_type == CapabilityType::ShmConsumer),
            "answering a query does not need the authority to consume a pipe"
        );

        let search = capability_policy(ServiceId::Search, TaskId(1)).expect("search policy");
        assert!(
            search
                .iter()
                .any(|c| c.cap_type == CapabilityType::ShmProducer && c.rights.contains(Rights::WRITE)),
            "the search service cannot deliver a ranked retrieval longer than a mailbox message"
        );
        assert!(
            !search
                .iter()
                .any(|c| c.cap_type == CapabilityType::ShmConsumer),
            "answering a query does not need the authority to consume a pipe"
        );
        assert!(
            search
                .iter()
                .any(|c| c.cap_type == CapabilityType::MemoryHeap && c.rights.contains(Rights::WRITE)),
            "the search service cannot run the device's own embedding engine over the corpus, \
             so every retrieval it answers is empty"
        );

        for id in [
            ServiceId::Display,
            ServiceId::Input,
            ServiceId::Storage,
            ServiceId::Network,
            ServiceId::Power,
            ServiceId::Modem,
            ServiceId::Audio,
            ServiceId::Camera,
            ServiceId::Compositor,
            ServiceId::Launcher,
            ServiceId::Sensor,
            ServiceId::Agent,
            ServiceId::Voice,
        ] {
            let Ok(policy) = capability_policy(id, TaskId(1)) else {
                continue;
            };
            assert!(
                !policy.iter().any(|c| c.cap_type == CapabilityType::ShmProducer),
                "{:?} must not hold producer authority over a shared-memory channel",
                id
            );
        }
    }

    /// The shell must be able to read the answer the service streams to it.
    ///
    /// WHY this is pinned: a retrieval frame is longer than the sixty-four bytes
    /// a mailbox message carries, so the service streams it over a shared-memory
    /// channel and posts a notice naming that channel. The notice alone is not
    /// the answer -- the shell received it and still had no authority to read
    /// the bytes it named, so the shell reported the retrieval it never received
    /// as empty. The grant is consumer-only and read-only: the kernel checks
    /// the channel's named consumer against the reader, so the shell cannot read
    /// another task's channel, and it cannot put bytes on any channel at all.
    #[test]
    fn the_launcher_can_read_a_streamed_answer_and_cannot_produce_one() {
        let launcher = capability_policy(ServiceId::Launcher, TaskId(1)).expect("launcher policy");
        assert!(
            launcher
                .iter()
                .any(|c| c.cap_type == CapabilityType::ShmConsumer && c.rights.contains(Rights::READ)),
            "the shell cannot read the answer the service streams to it, so every retrieval \
             reaches it as an empty frame"
        );
        assert!(
            !launcher
                .iter()
                .any(|c| c.cap_type == CapabilityType::ShmProducer),
            "the shell must not be able to put bytes on a channel any service reads"
        );
    }

    /// The search service runs the same engine as the inference service, so the
    /// platform must budget it the same way.
    ///
    /// WHY this is pinned: the budget is what the kernel charges the engine's
    /// key/value cache and scratch against. A search service held to the
    /// default 32 MiB refuses the engine's own scratch before the run starts,
    /// and the service then reports the model as unavailable -- a refusal that
    /// names a missing file where the truth is a missing budget. The budget is
    /// a ceiling on what the process may map, and the kernel accounts what it
    /// actually maps, so the grant does not reserve anything.
    #[test]
    fn the_search_service_is_budgeted_for_the_engine_it_runs() {
        let search = resource_limits(ServiceId::Search);
        let inference = resource_limits(ServiceId::Inference);
        assert_eq!(
            search.max_address_space_bytes, inference.max_address_space_bytes,
            "the search service runs the same file-backed engine as the inference service, so \
             the platform must not refuse that engine's scratch for want of a budget"
        );
        assert_eq!(
            search.max_address_space_bytes,
            crate::task::user::user_address_space_limit() as u64,
            "the search service's budget is the platform's own user address-space limit"
        );
        assert!(
            search.max_address_space_bytes > 32 * 1024 * 1024,
            "the search service fell back to the default service budget, which cannot hold the \
             engine's key/value cache"
        );
        assert!(
            resource_limits(ServiceId::Storage).max_address_space_bytes
                < search.max_address_space_bytes,
            "the engine's budget must stay wider than a storage service's"
        );
    }

    #[test]
    fn search_service_can_read_user_lock_state_without_control_authority() {
        let search = capability_policy(ServiceId::Search, TaskId(1)).expect("search policy");
        let owner_obj = crate::syscall::user_control_object(crate::user::UserId::OWNER.0);
        let owner_cap = search
            .iter()
            .find(|c| c.cap_type == CapabilityType::SystemControl && c.object_id == owner_obj)
            .expect("search service must hold read-only lock-state authority for owner");
        assert!(owner_cap.rights.contains(Rights::READ));
        assert!(
            !owner_cap.rights.contains(Rights::INVOKE),
            "search service must not hold user-control INVOKE authority"
        );
    }

    /// No other service may acquire clock authority by accident.
    ///
    /// WHY: the clock is a distinct capability precisely so it can be granted
    /// narrowly. If every service picked it up through a shared tail, the split
    /// would be meaningless and the next service added would silently inherit it.
    #[test]
    fn clock_authority_is_not_granted_to_other_services() {
        for id in [
            ServiceId::Display,
            ServiceId::Input,
            ServiceId::Storage,
            ServiceId::Network,
            ServiceId::Power,
            ServiceId::Modem,
            ServiceId::Audio,
            ServiceId::Camera,
            ServiceId::Compositor,
            ServiceId::Sensor,
            ServiceId::Inference,
            ServiceId::Search,
            ServiceId::Agent,
            ServiceId::Voice,
        ] {
            let Ok(policy) = capability_policy(id, TaskId(1)) else {
                continue;
            };
            assert!(
                !policy.iter().any(|c| c.cap_type == CapabilityType::RealtimeClockRead),
                "{:?} must not hold RealtimeClockRead",
                id
            );
        }
    }

    /// A boot profile names the services that boot declares, and nothing else.
    ///
    /// WHY this is a declaration question and not a start question: PID 1 starts
    /// exactly the set the kernel registry declares, so a service that is not
    /// declared here is a process that never exists -- no task, no address-space
    /// budget, no page table. The alternative, declaring everything and starting
    /// a subset, would leave the unstarted service's image embedded and its
    /// registry record claiming an authority the device does not use.
    #[test]
    fn the_os_only_profile_declares_no_inference_service_and_the_agent_profile_does() {
        let base = declared_services(BootProfile::OsOnly);
        let agents = declared_services(BootProfile::Agents);

        assert!(
            !base.contains(&ServiceId::Inference),
            "the OS-only tier must not boot the inference service: that is the whole tier"
        );
        assert!(
            agents.contains(&ServiceId::Inference),
            "the agent tier is defined by the inference service being present"
        );

        for required in [
            ServiceId::Display,
            ServiceId::Input,
            ServiceId::Compositor,
            ServiceId::Launcher,
        ] {
            assert!(
                base.contains(&required),
                "a profile that did not declare {:?} would boot a black screen",
                required
            );
        }

        assert!(
            base.iter().all(|id| agents.contains(id)),
            "the agent tier must be the OS tier plus the AI services, never a different OS"
        );
        assert_eq!(
            agents.len(),
            base.len() + AI_SERVICES.len(),
            "the two profiles must differ by exactly the AI service set"
        );
        // WHY each AI service is named: a tier that declared the inference
        // daemon alone left the semantic search, companion and key-custody
        // daemons unbooted, so a search or a companion request had no peer to
        // answer it. The set is the platform's, and a service that is missing
        // from it is a service that never runs.
        for service in AI_SERVICES {
            assert!(
                agents.contains(&service),
                "the agent tier must declare {:?}",
                service
            );
            assert!(
                !base.contains(&service),
                "the OS-only tier must not declare {:?}",
                service
            );
        }
    }

    /// A profile token is only ever the two words this device boots.
    ///
    /// WHY the refusal matters more than the accept: the file sits on a disk a
    /// host tool writes, so a misspelling is the ordinary failure. Reading
    /// `agennts` as OS-only would take the AI service away quietly, and the
    /// next person would find a device that refuses to answer and a log that
    /// never said the profile was ignored. An unknown token is no profile at
    /// all, and the caller says so on the console.
    #[test]
    fn an_unknown_profile_token_is_not_a_profile() {
        assert_eq!(BootProfile::parse(b"os"), Some(BootProfile::OsOnly));
        assert_eq!(BootProfile::parse(b"OS\n"), Some(BootProfile::OsOnly));
        assert_eq!(BootProfile::parse(b"  agents\r\n"), Some(BootProfile::Agents));
        assert_eq!(BootProfile::parse(b"agennts"), None);
        assert_eq!(BootProfile::parse(b""), None);
        assert_eq!(BootProfile::parse(b"agents extra"), None);
    }
    /// A liveness report the kernel could not take is counted, not lost.
    ///
    /// WHY the count matters: a report the kernel threw away leaves the record
    /// looking as though the worker never spoke, and the registry then says
    /// "failed" about a service that is answering requests. The count is what
    /// makes that contradiction visible from the console instead of leaving a
    /// reader to guess why a working service is published as failed.
    #[test]
    fn a_heartbeat_the_registry_could_not_take_is_counted() {
        let _serialised = SERVICE_TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let before = heartbeat_refusals(ServiceId::Voice);
        {
            let _held = SERVICE_RECORDS.lock();
            let outcome = heartbeat_for_task(ServiceId::Voice, TaskId(1));
            assert_eq!(
                outcome,
                Err("service registry busy"),
                "a report that could not reach the registry must say the registry was busy"
            );
        }
        assert_eq!(
            heartbeat_refusals(ServiceId::Voice),
            before + 1,
            "a refused report must be counted, or the registry's silence is unexplained"
        );
    }

    /// The time the platform did not supervise is not charged to the services.
    ///
    /// WHY this exists: a kernel-mode storage transfer does not preempt on this
    /// one-CPU kernel, so a multi-second read stops the whole device from
    /// running -- no daemon could report while it was in progress. The
    /// supervisor's window is wall-clock, so when the platform came back every
    /// service looked stale and the registry published the entire device as
    /// failed. The silence was the platform's.
    #[test]
    fn a_platform_stall_is_not_charged_to_the_services() {
        // A round that follows the previous one closely is ordinary time.
        assert_eq!(
            platform_stall_credit(1_000, 1_200),
            0,
            "two rounds a tick apart are not a stall"
        );
        // The first round has no previous round to measure a gap against.
        assert_eq!(
            platform_stall_credit(0, 9_000),
            0,
            "the first supervision round cannot know that the platform was late"
        );
        // A gap longer than the window is the platform's own silence.
        let credit = platform_stall_credit(1_000, 6_000);
        assert_eq!(credit, 5_000, "the whole gap is time no service could report in");
        assert!(
            !silence_exceeds(1_000, 6_000, credit, HEARTBEAT_TIMEOUT_TICKS),
            "a service that was fresh at the last round must not be failed for the \\
             platform's stall"
        );
        assert!(
            silence_exceeds(1_000, 6_000, 0, HEARTBEAT_TIMEOUT_TICKS),
            "the same silence without a stall is the service's own"
        );
        // Silence that was already the service's own is still caught: the
        // credit covers the platform's gap, not the service's earlier silence.
        assert!(
            silence_exceeds(1_000, 6_000, 1_000, HEARTBEAT_TIMEOUT_TICKS),
            "a service that was already stale before the stall must still be failed"
        );
    }

    /// The supervisor credits the platform's stall before it judges a service.
    ///
    /// WHY the source is pinned: the credit is a value computed once per round
    /// and then used for every service, and a round that judged the services
    /// before it computed the credit would charge the platform's silence to
    /// them exactly as before.
    #[test]
    fn the_supervisor_measures_the_stall_before_it_judges_the_services() {
        let source = include_str!("services.rs");
        let start = source
            .find("pub fn supervise()")
            .expect("the supervisor must exist");
        let body = &source[start..];
        let credit = body
            .find("platform_stall_credit(")
            .expect("the round must measure the platform's stall");
        let judgement = body
            .find("silence_exceeds(")
            .expect("the round must judge the services' silence");
        assert!(
            credit < judgement,
            "the stall must be measured before the silence is judged"
        );
    }

    /// A report from a task the record does not name is refused, and counted.
    ///
    /// WHY: the revival path trusts the report because it comes from the
    /// record's own worker. A report from anywhere else is not that worker's
    /// report, and letting it through would let one task keep another
    /// service's record alive.
    #[test]
    fn a_report_from_another_task_is_refused_and_counted() {
        let _serialised = SERVICE_TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let before = heartbeat_refusals(ServiceId::Voice);
        {
            let mut records = SERVICE_RECORDS.lock();
            records[ServiceId::Voice as usize] = Some(ServiceRecord {
                id: ServiceId::Voice,
                task: TaskId(7),
                state: ServiceState::Running,
                generation: 1,
            });
        }
        let outcome = heartbeat_for_task(ServiceId::Voice, TaskId(8));
        assert_eq!(outcome, Err("service task mismatch"));
        assert_eq!(
            heartbeat_refusals(ServiceId::Voice),
            before + 1,
            "a report from the wrong task must be counted"
        );
        {
            let mut records = SERVICE_RECORDS.lock();
            records[ServiceId::Voice as usize] = None;
        }
    }

    #[test]
    fn register_init_task_validates_identity_and_updates_registry() {
        let _serialised = SERVICE_TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        // TaskId(0) is reserved for kernel supervisor and must be rejected
        assert!(register_init_task(TaskId(0)).is_err());

        // Ensure Init record is declared
        {
            let mut records = SERVICE_RECORDS.lock();
            records[ServiceId::Init as usize] = Some(ServiceRecord {
                id: ServiceId::Init,
                task: TaskId(0),
                state: ServiceState::Running,
                generation: 1,
            });
        }

        // Registering a valid PID 1 TaskId must succeed
        assert!(register_init_task(TaskId(1)).is_ok());
        assert_eq!(task_id(ServiceId::Init), Some(TaskId(1)));

        // Uninitialized record must return an error
        {
            let mut records = SERVICE_RECORDS.lock();
            records[ServiceId::Init as usize] = None;
        }
        assert!(register_init_task(TaskId(1)).is_err());
    }

    #[test]
    fn audio_service_holds_minimal_least_privilege_capabilities() {
        let policy = capability_policy(ServiceId::Audio, TaskId(1)).expect("audio policy");

        assert!(
            policy.iter().any(|c| c.cap_type == CapabilityType::SystemControl
                && c.object_id == SERVICE_AUDIO_CONTROL_OBJECT
                && c.rights == Rights::INVOKE),
            "audiod must hold scoped audio control object with INVOKE"
        );
        assert!(
            policy.iter().any(|c| c.cap_type == CapabilityType::AudioStream
                && c.rights == (Rights::READ | Rights::WRITE)
                && c.object_id == 0),
            "audiod must hold AudioStream READ|WRITE for PCM output"
        );
        assert!(
            policy.iter().any(|c| c.cap_type == CapabilityType::IpcReceive
                && c.rights.contains(Rights::READ)),
            "audiod must hold IpcReceive"
        );

        for denied in [
            CapabilityType::IpcSend,
            CapabilityType::FileSystemRead,
            CapabilityType::FileSystemWrite,
            CapabilityType::MemoryHeap,
            CapabilityType::VoiceService,
            CapabilityType::AudioCapture,
            CapabilityType::ProcessSpawn,
            CapabilityType::ProcessKill,
            CapabilityType::ShmProducer,
            CapabilityType::ShmConsumer,
            CapabilityType::StorageRawBlock,
            CapabilityType::CryptoEntropyRead,
            CapabilityType::OtaManagement,
            CapabilityType::InferenceService,
            CapabilityType::SearchService,
            CapabilityType::AgentTask,
        ] {
            assert!(
                !policy.iter().any(|c| c.cap_type == denied),
                "audiod must not be granted {:?}",
                denied
            );
        }
    }

    #[test]
    fn voice_service_holds_minimal_least_privilege_capabilities() {
        let policy = capability_policy(ServiceId::Voice, TaskId(1)).expect("voice policy");

        assert!(
            policy.iter().any(|c| c.cap_type == CapabilityType::AudioStream
                && c.rights == (Rights::READ | Rights::WRITE)
                && c.object_id == 0),
            "voiced must hold AudioStream READ|WRITE for Kokoro TTS playback"
        );
        assert!(
            policy.iter().any(|c| c.cap_type == CapabilityType::AudioCapture
                && c.rights == (Rights::READ | Rights::INVOKE)
                && c.object_id == 0),
            "voiced must hold AudioCapture READ|INVOKE for Whisper microphone capture"
        );
        assert!(
            policy.iter().any(|c| c.cap_type == CapabilityType::IpcSend
                && c.rights == Rights::WRITE),
            "voiced must hold IpcSend WRITE to reply to voice callers"
        );
        assert!(
            policy.iter().any(|c| c.cap_type == CapabilityType::VoiceService
                && c.rights == (Rights::READ | Rights::WRITE | Rights::INVOKE)
                && c.object_id == 0),
            "voiced must hold VoiceService authority"
        );
        assert!(
            policy.iter().any(|c| c.cap_type == CapabilityType::FileSystemRead
                && c.rights == Rights::READ
                && c.object_id == 0),
            "voiced must hold read-only FileSystemRead to stream GGUF speech weights"
        );
        assert!(
            policy.iter().any(|c| c.cap_type == CapabilityType::IpcReceive
                && c.rights.contains(Rights::READ)),
            "voiced must hold IpcReceive"
        );

        for denied in [
            CapabilityType::FileSystemWrite,
            CapabilityType::MemoryHeap,
            CapabilityType::SystemControl,
            CapabilityType::ProcessSpawn,
            CapabilityType::ProcessKill,
            CapabilityType::ShmProducer,
            CapabilityType::ShmConsumer,
            CapabilityType::StorageRawBlock,
            CapabilityType::CryptoEntropyRead,
            CapabilityType::OtaManagement,
            CapabilityType::InferenceService,
            CapabilityType::SearchService,
            CapabilityType::AgentTask,
        ] {
            assert!(
                !policy.iter().any(|c| c.cap_type == denied),
                "voiced must not be granted {:?}",
                denied
            );
        }
    }

    #[test]
    fn boot_profiles_include_audio_and_scope_voice_to_agents_profile() {
        let base = declared_services(BootProfile::OsOnly);
        let agents = declared_services(BootProfile::Agents);

        assert!(base.contains(&ServiceId::Audio));
        assert!(agents.contains(&ServiceId::Audio));
        assert!(!base.contains(&ServiceId::Voice));
        assert!(AI_SERVICES.contains(&ServiceId::Voice));
        assert!(agents.contains(&ServiceId::Voice));
    }

    #[test]
    fn voice_capture_and_service_capabilities_are_exclusive_to_voice_service() {
        let voice = capability_policy(ServiceId::Voice, TaskId(1)).expect("voice policy");
        let capture = voice
            .iter()
            .find(|c| c.cap_type == CapabilityType::AudioCapture)
            .expect("voiced must hold AudioCapture");
        assert_eq!(capture.rights, Rights::READ | Rights::INVOKE);
        assert_eq!(capture.object_id, 0);

        let stream = voice
            .iter()
            .find(|c| c.cap_type == CapabilityType::AudioStream)
            .expect("voiced must hold AudioStream");
        assert_eq!(stream.rights, Rights::READ | Rights::WRITE);
        assert_eq!(stream.object_id, 0);

        let svc = voice
            .iter()
            .find(|c| c.cap_type == CapabilityType::VoiceService)
            .expect("voiced must hold VoiceService");
        assert_eq!(svc.rights, Rights::READ | Rights::WRITE | Rights::INVOKE);
        assert_eq!(svc.object_id, 0);

        let ipc_send = voice
            .iter()
            .find(|c| c.cap_type == CapabilityType::IpcSend)
            .expect("voiced must hold IpcSend");
        assert_eq!(ipc_send.rights, Rights::WRITE);
        assert_eq!(ipc_send.object_id, 0);

        let ipc_recv = voice
            .iter()
            .find(|c| c.cap_type == CapabilityType::IpcReceive)
            .expect("voiced must hold IpcReceive");
        assert_eq!(ipc_recv.rights, Rights::READ);
        assert_eq!(ipc_recv.object_id, 0);

        for raw in 0..SERVICE_SLOTS as u8 {
            let Some(id) = ServiceId::from_u8(raw) else {
                continue;
            };
            if id == ServiceId::Voice {
                continue;
            }
            let Ok(policy) = capability_policy(id, TaskId(1)) else {
                continue;
            };
            assert!(
                !policy.iter().any(|c| c.cap_type == CapabilityType::AudioCapture),
                "{:?} must not hold ambient AudioCapture authority",
                id
            );
            assert!(
                !policy.iter().any(|c| c.cap_type == CapabilityType::VoiceService),
                "{:?} must not hold VoiceService authority",
                id
            );
        }

        let desc = descriptor(ServiceId::Voice);
        assert_eq!(desc.restart, RestartPolicy::OnFailure);
        assert!(!desc.critical);
        assert!(desc.dependencies.is_empty());
    }
}

