// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Inter OS Zero-Trust Capability Security Subsystem
//!
//! Enforces the fundamental security invariant: "No ambient authority; security
//! is enforced by the kernel below the AI and application layer."
//!
//! Every task must present a valid `Capability` token to perform privileged
//! operations (such as UART logging, direct framebuffer access, hardware timer
//! reading, IPC messaging, or spawning/terminating tasks).

use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

/// Unique capability identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CapabilityId(pub u64);

/// Categorization of resources and operations guarded by capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityType {
    /// Permission to write diagnostic log messages to UART serial COM1.
    SerialOutput,
    /// Permission to directly manipulate the 1280x720 video framebuffer.
    FrameBufferDirect,
    /// Permission to read system hardware timer metrics (PIT / TSC).
    TimerTickRead,
    /// Permission to read/write hardware I/O ports (driver tasks only).
    HardwarePortIo,
    /// Permission to send an IPC message to a designated target task.
    IpcSend,
    /// Permission to receive incoming IPC messages.
    IpcReceive,
    /// Permission to spawn new child tasks.
    ProcessSpawn,
    /// Permission to terminate a task.
    ProcessKill,
    /// Permission to read files within the virtual filesystem.
    FileSystemRead,
    /// Permission to create or write files within the virtual filesystem.
    FileSystemWrite,
    /// Permission to perform raw block I/O on storage devices.
    StorageRawBlock,
    /// Permission to create and bind network sockets.
    NetworkSocket,
    /// Permission to transmit network packets.
    NetworkSend,
    /// Permission to receive network packets.
    NetworkReceive,
    /// Permission to map and write to shared memory zero-copy DMA ring buffers.
    ShmProducer,
    /// Permission to map and read from shared memory zero-copy DMA ring buffers.
    ShmConsumer,
    /// Permission to register for and poll asynchronous kernel events (epoll/kqueue reactor).
    EventPoll,
    /// Permission for privileged global kernel controls (power, crypto, telephony, audio, device policy).
    SystemControl,
    /// Permission to read the hardware real-time clock (date and time).
    ///
    /// WHY this exists rather than reusing `SystemControl`: reading the clock is a
    /// passive observation that grants no authority over anything, whereas
    /// `SystemControl` is documented as power, crypto, telephony, audio and device
    /// policy. `sys_rtc_get_time` used to require `SystemControl`, and the only
    /// guard for it was the object-blind `require_system_control()`, so satisfying
    /// it would have handed the caller power, crypto and telephony authority over
    /// the whole device just to learn the time. This file already documents why
    /// the object-blind form is wrong: see the account-administration guard.
    ///
    /// The lock screen is the reason this matters in practice. It could not render
    /// a clock without this capability, so the one element that dominates the
    /// reference design was permanently absent rather than merely wrong.
    RealtimeClockRead,
    /// Permission to read the shared document index and the intent registry.
    ///
    /// WHY this is its own capability and not `FileSystemRead`: the index
    /// describes documents -- their paths, lengths, media types and
    /// identities -- and reading a description is not reading a file. An app
    /// that may browse the shared area's catalogue does not thereby gain the
    /// ability to open the documents in it, and an app that may open a
    /// document does not thereby gain the ability to enumerate the catalogue.
    ///
    /// WHY it also covers the intent registry: the registry is a table of
    /// which package handles which media type, scheme or action, and it
    /// describes the device's programs rather than the device's documents.
    /// Reading it is the same kind of act as reading the index, and it is the
    /// answer to "who handles this?" that the file manager's view menu needs.
    ContentIndexRead,
    /// Permission to dispatch an intent to the package that declared a
    /// handler for it.
    ///
    /// WHY this is not `ProcessSpawn`: spawning a process is authority over
    /// the device's task table, and dispatching an intent is authority over one
    /// named relationship -- "the package that declared this media type" --
    /// which the kernel resolves from the signed manifests. An app that may
    /// ask the device to open a document may not thereby spawn arbitrary
    /// programs.
    ContentIntentDispatch,
    /// Permission to read the pixels of another task's display surface.
    ///
    /// WHY this is its own type and not `FrameBufferDirect`: the framebuffer
    /// capability is the display service's authority over the scanout, and it
    /// already lets a task write the surfaces that task owns. Reading a
    /// *running* app's surface is a different question -- "may this task see
    /// another app's screen?" -- and answering it with display authority would
    /// make every client of the display service a screen reader. The task
    /// switcher needs exactly this authority and nothing else does, so it is
    /// named, granted deliberately, and revocable on its own.
    SurfaceCapture,
    /// Permission to open, feed, observe, and close a kernel PCM output stream.
    ///
    /// WHY this is its own capability and not `SystemControl`: `SystemControl`
    /// is documented as power, crypto, telephony and device policy, and the
    /// audio-control service that holds it exists to drive the PIT speaker and
    /// service policy. Emitting PCM is an output side effect on shared
    /// hardware; a media player should be able to hold exactly that authority
    /// without acquiring authority over power or telephony. `Rights::WRITE`
    /// authorises open/write/close; `Rights::READ` authorises status queries.
    AudioStream,
    /// Permission to map anonymous memory and manage userspace heap allocations ("memory.heap").
    MemoryHeap,
    /// Permission to spawn execution threads and manage thread-local storage ("process.threads").
    ProcessThreads,
    /// Permission to communicate with on-device AI inference service (`aid`).
    ///
    /// It is named in the RAPP manifest ladder as id 31, so a signed manifest
    /// may declare it, and the kernel mints it with the same rights the
    /// inference syscall checks.
    InferenceService,
    /// Permission to query the system semantic search service.
    ///
    /// It is named in the RAPP manifest ladder as id 32, so a signed manifest
    /// may declare it, and the kernel mints it with the same rights the search
    /// syscall checks.
    SearchService,
    /// Permission to execute and manage agentic autonomous tasks.
    ///
    /// WHY no manifest may declare it: the authority is consent-gated per tool
    /// at runtime by the consent broker, which mints the per-tool grant after
    /// a person says yes. A manifest that named id 33 would be a second route
    /// around a person's consent, so id 33 is absent from the manifest ladder
    /// and the kernel mints this authority itself.
    AgentTask,
    /// Permission to communicate with the voice assistant and speech service.
    ///
    /// WHY no manifest may declare it: id 34 is the microphone by proxy, and
    /// ids 4/7/8 cannot buy microphone authority either -- so neither can
    /// this. The kernel mints it for the audited built-in clients that drive
    /// the voice service.
    VoiceService,
    /// Permission to capture live microphone audio.
    ///
    /// WHY no manifest may declare it: this is the microphone itself, and
    /// ids 4/7/8 cannot buy microphone authority either -- so neither can
    /// this. The kernel mints it for the audited built-in clients that need
    /// it, and it stays consent-gated at runtime.
    AudioCapture,
    /// Permission to bind native callbacks and bidirectional message channels
    /// to untrusted JavaScript contexts within an embedded WebView.
    ///
    /// WHY no manifest may declare it: binding native callbacks into an
    /// untrusted script context is authority the kernel mints for the audited
    /// built-in webview host, not something a package may ask for. Id 36 is
    /// absent from the manifest ladder.
    WebViewBridge,
    /// Permission to communicate with the system webview rendering service.
    ///
    /// WHY no manifest may declare it: this authority has no enforcement site
    /// at all, so naming it in a manifest would grant something the kernel
    /// cannot check. Id 37 is absent from the manifest ladder, and the kernel
    /// mints it for the audited built-in clients.
    WebViewService,
    /// Permission to read bytes from the hardware TRNG.
    ///
    /// WHY this exists rather than reusing `SystemControl`: `sys_get_random`
    /// used to be guarded by the object-blind `require_system_control()`, so
    /// the only way to let an app obtain an initialisation vector was to hand
    /// it power, telephony and device-policy authority over the whole device.
    /// No app was willing to ask for that, and none was granted it, so the
    /// gate silently refused everybody: Messages, Calendar and Browser -- the
    /// three callers of `std::get_random` -- each seal records with a fresh IV
    /// or perform an X25519 key agreement, and all three were permanently
    /// unable to. Messages proved it on the serial line, refusing every
    /// composed message with "Refusing to seal message without cryptographic
    /// TRNG entropy", so a conversation could never be persisted at all.
    ///
    /// Reading entropy grants no authority over any object, which is the same
    /// argument that made `RealtimeClockRead` the right shape for the clock.
    ///
    /// WHY no manifest may declare it: the kernel mints this read for the
    /// audited built-in apps that call the TRNG, so id 38 is deliberately
    /// absent from the manifest ladder and a signed container that names it is
    /// refused as an unknown capability.
    CryptoEntropyRead,
    /// Permission to read the TLS trust anchors the operator installed on this
    /// device.
    ///
    /// WHY this is its own capability: reading an anchor is the act that turns a
    /// key the device holds into a chain a client is willing to accept, so it has
    /// to be grantable to exactly the programs that verify certificates and to
    /// nothing else. It is read-only and grants no authority over any object,
    /// which is the argument that made `RealtimeClockRead` and
    /// `CryptoEntropyRead` the right shape for the clock and the TRNG.
    ///
    /// WHY the write is a different capability: [`TlsTrustProvision`] (id 45) is
    /// the install/withdraw authority, and it is deliberately not folded into
    /// this read. A program that verifies chains does not need to decide what
    /// the whole device believes about a key; the two acts are granted to
    /// different holders on purpose, and this one stays read-only.
    ///
    /// WHY no manifest may declare it: the kernel mints this read for the
    /// audited built-in clients that verify chains, so id 39 is deliberately
    /// absent from the manifest ladder and a signed container that names it is
    /// refused as an unknown capability.
    TlsTrustRead,
    /// Permission to register or request AI model resource budgets.
    ///
    /// It is named in the RAPP manifest ladder as id 40, so a signed manifest
    /// may declare it, and the kernel mints it with the same rights the model
    /// resource syscalls check.
    AiResourceDiscovery,
    /// Permission to register and install packages into the system package registry.
    ///
    /// It is named in the RAPP manifest ladder as id 41, but only a platform
    /// publisher may ask for it: the registry is device-wide state.
    PackageInstall,
    /// Permission to create and present application-owned surfaces to the compositor.
    ///
    /// It is named in the RAPP manifest ladder as id 42, so a signed manifest
    /// may declare it, and the kernel mints it with the same scope the
    /// compositor checks.
    SurfaceCreate,
    /// Permission to manage operating-system updates.
    ///
    /// WHY this exists: applying an update rewrites the image the device runs,
    /// so it is authority over every program on the device, including the ones
    /// that are currently running. `SystemControl` would have covered it, but
    /// `SystemControl` is also the authority for power, crypto, telephony and
    /// device policy, so a holder of it could already read the clock, seal
    /// records and place calls. An update capability that could be borrowed
    /// from that bundle would give every one of those programs the power to
    /// replace the system, so the update authority is named on its own.
    ///
    /// WHY no manifest may declare it: the kernel mints this authority to the
    /// update service (`ServiceId::Update` in `kernel/src/services.rs`) and to
    /// nobody else. It is not in the manifest ladder, so an installed
    /// application cannot ask for the authority that replaces the running
    /// image, and `kernel/src/task/user.rs` names no grant that would mint it.
    ///
    /// WHY the update service may publish the `ota.` settings namespace: it
    /// holds no filesystem-write authority, because the kernel mediates every
    /// inactive-slot write behind this authority. The status namespace is part
    /// of the authority's surface, so `sys_settings_set` accepts a write to
    /// `ota.*` from a holder of this capability and refuses everything else.
    OtaManagement,
    /// Permission to publish, replace, and revoke immutable model artifacts.
    ///
    /// WHY no manifest may declare it: this authority changes which bytes the
    /// device will execute. Only the storage service receives it, and it uses
    /// the authority through the kernel's transactional lifecycle operations;
    /// an installed application cannot turn a file write capability into this
    /// authority by naming it in a manifest.
    ModelArtifactLifecycle,
    /// Permission to install and withdraw the TLS trust anchors on this device
    /// through the capability-gated provisioning syscalls.
    ///
    /// WHY this exists: the anchor store used to be mutable only from the
    /// serial console, which a production image compiles out entirely -- so a
    /// production device had no provisioning path at all. The owner approved a
    /// syscall path for production images, and this capability is its gate:
    /// `sys_tls_trust_provision_install` / `sys_tls_trust_provision_revoke`
    /// authorise on it and on nothing else. It is the write counterpart of
    /// `TlsTrustRead` (id 39), which stays read-only for verifiers.
    ///
    /// WHY it is device-wide authority and why that matters: an anchor decides
    /// what every program on the device may believe about a key. An application
    /// that could add one could mint its own root and every other application
    /// would inherit it -- the MITM path the read/write split exists to keep
    /// shut. The authority is therefore granted by name, by the kernel, to an
    /// audited holder, and never to a manifest.
    ///
    /// WHY no built-in task holds it today: no honest consumer exists yet. The
    /// browser verifies chains (it holds the read) and is not the owner's
    /// channel; netd is the network data plane; the update and keystore services
    /// own different trust domains. Granting this to any of them would be
    /// fabricating a consumer. The mechanism ships with the grant withheld, and
    /// `tests/test_tls_trust_contract.py` pins the absence so a future grant is
    /// a deliberate, reviewable change. `Rights::WRITE` covers both acts:
    /// installing an anchor and withdrawing one are the same authority over the
    /// same store.
    ///
    /// WHY no manifest may declare it: id 45 is above the whole manifest ladder
    /// (contiguous through 32, extensions 40..=42), so the RAPP parser refuses a
    /// container that names it before any publisher is consulted.
    TlsTrustProvision,
}

/// Convenience alias matching system architecture specifications.
pub type CapType = CapabilityType;

impl CapabilityType {
    pub const fn to_raw(self) -> u64 {
        match self {
            CapabilityType::SerialOutput => 1,
            CapabilityType::FrameBufferDirect => 2,
            CapabilityType::TimerTickRead => 3,
            CapabilityType::HardwarePortIo => 4,
            CapabilityType::IpcSend => 5,
            CapabilityType::IpcReceive => 6,
            CapabilityType::ProcessSpawn => 7,
            CapabilityType::ProcessKill => 8,
            CapabilityType::FileSystemRead => 9,
            CapabilityType::FileSystemWrite => 10,
            CapabilityType::StorageRawBlock => 11,
            CapabilityType::NetworkSocket => 12,
            CapabilityType::NetworkSend => 13,
            CapabilityType::NetworkReceive => 14,
            CapabilityType::ShmProducer => 15,
            CapabilityType::ShmConsumer => 16,
            CapabilityType::EventPoll => 17,
            CapabilityType::SystemControl => 18,
            CapabilityType::RealtimeClockRead => 24,
            CapabilityType::ContentIndexRead => 25,
            CapabilityType::ContentIntentDispatch => 26,
            CapabilityType::SurfaceCapture => 27,
            CapabilityType::AudioStream => 28,
            CapabilityType::MemoryHeap => 29,
            CapabilityType::ProcessThreads => 30,
            CapabilityType::InferenceService => 31,
            CapabilityType::SearchService => 32,
            CapabilityType::AgentTask => 33,
            CapabilityType::VoiceService => 34,
            CapabilityType::AudioCapture => 35,
            CapabilityType::WebViewBridge => 36,
            CapabilityType::WebViewService => 37,
            CapabilityType::CryptoEntropyRead => 38,
            CapabilityType::TlsTrustRead => 39,
            CapabilityType::AiResourceDiscovery => 40,
            CapabilityType::PackageInstall => 41,
            CapabilityType::SurfaceCreate => 42,
            CapabilityType::OtaManagement => 43,
            CapabilityType::ModelArtifactLifecycle => 44,
            CapabilityType::TlsTrustProvision => 45,
        }
    }

    pub const fn from_raw(val: u64) -> Option<Self> {
        match val {
            1 => Some(CapabilityType::SerialOutput),
            2 => Some(CapabilityType::FrameBufferDirect),
            3 => Some(CapabilityType::TimerTickRead),
            4 => Some(CapabilityType::HardwarePortIo),
            5 => Some(CapabilityType::IpcSend),
            6 => Some(CapabilityType::IpcReceive),
            7 => Some(CapabilityType::ProcessSpawn),
            8 => Some(CapabilityType::ProcessKill),
            9 => Some(CapabilityType::FileSystemRead),
            10 => Some(CapabilityType::FileSystemWrite),
            11 => Some(CapabilityType::StorageRawBlock),
            12 => Some(CapabilityType::NetworkSocket),
            13 => Some(CapabilityType::NetworkSend),
            14 => Some(CapabilityType::NetworkReceive),
            15 => Some(CapabilityType::ShmProducer),
            16 => Some(CapabilityType::ShmConsumer),
            17 => Some(CapabilityType::EventPoll),
            18 => Some(CapabilityType::SystemControl),
            24 => Some(CapabilityType::RealtimeClockRead),
            25 => Some(CapabilityType::ContentIndexRead),
            26 => Some(CapabilityType::ContentIntentDispatch),
            27 => Some(CapabilityType::SurfaceCapture),
            28 => Some(CapabilityType::AudioStream),
            29 => Some(CapabilityType::MemoryHeap),
            30 => Some(CapabilityType::ProcessThreads),
            31 => Some(CapabilityType::InferenceService),
            32 => Some(CapabilityType::SearchService),
            33 => Some(CapabilityType::AgentTask),
            34 => Some(CapabilityType::VoiceService),
            35 => Some(CapabilityType::AudioCapture),
            36 => Some(CapabilityType::WebViewBridge),
            37 => Some(CapabilityType::WebViewService),
            38 => Some(CapabilityType::CryptoEntropyRead),
            39 => Some(CapabilityType::TlsTrustRead),
            40 => Some(CapabilityType::AiResourceDiscovery),
            41 => Some(CapabilityType::PackageInstall),
            42 => Some(CapabilityType::SurfaceCreate),
            43 => Some(CapabilityType::OtaManagement),
            44 => Some(CapabilityType::ModelArtifactLifecycle),
            45 => Some(CapabilityType::TlsTrustProvision),
            _ => None,
        }
    }

    /// Canonical string representation of the capability type.
    pub const fn as_str(self) -> &'static str {
        match self {
            CapabilityType::SerialOutput => "serial.output",
            CapabilityType::FrameBufferDirect => "framebuffer.direct",
            CapabilityType::TimerTickRead => "timer.tick",
            CapabilityType::HardwarePortIo => "hardware.port_io",
            CapabilityType::IpcSend => "ipc.send",
            CapabilityType::IpcReceive => "ipc.receive",
            CapabilityType::ProcessSpawn => "process.spawn",
            CapabilityType::ProcessKill => "process.kill",
            CapabilityType::FileSystemRead => "fs.read",
            CapabilityType::FileSystemWrite => "fs.write",
            CapabilityType::StorageRawBlock => "storage.raw_block",
            CapabilityType::NetworkSocket => "network.socket",
            CapabilityType::NetworkSend => "network.send",
            CapabilityType::NetworkReceive => "network.receive",
            CapabilityType::ShmProducer => "shm.producer",
            CapabilityType::ShmConsumer => "shm.consumer",
            CapabilityType::EventPoll => "event.poll",
            CapabilityType::SystemControl => "system.control",
            CapabilityType::RealtimeClockRead => "rtc.read",
            CapabilityType::ContentIndexRead => "content.index_read",
            CapabilityType::ContentIntentDispatch => "content.intent_dispatch",
            CapabilityType::SurfaceCapture => "surface.capture",
            CapabilityType::AudioStream => "audio.stream",
            CapabilityType::MemoryHeap => "memory.heap",
            CapabilityType::ProcessThreads => "process.threads",
            CapabilityType::InferenceService => "ai.inference",
            CapabilityType::SearchService => "search.service",
            CapabilityType::AgentTask => "agent.task",
            CapabilityType::VoiceService => "voice.service",
            CapabilityType::AudioCapture => "audio.capture",
            CapabilityType::WebViewBridge => "webview.bridge",
            CapabilityType::WebViewService => "webview.service",
            CapabilityType::CryptoEntropyRead => "crypto.entropy",
            CapabilityType::TlsTrustRead => "tls.trust.read",
            CapabilityType::AiResourceDiscovery => "ai.resource_discovery",
            CapabilityType::PackageInstall => "package.install",
            CapabilityType::SurfaceCreate => "surface.create",
            CapabilityType::OtaManagement => "ota.management",
            CapabilityType::ModelArtifactLifecycle => "model.artifact_lifecycle",
            CapabilityType::TlsTrustProvision => "tls.trust.provision",
        }
    }

    /// Resolves canonical capability name string to CapabilityType.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "serial.output" => Some(CapabilityType::SerialOutput),
            "framebuffer.direct" => Some(CapabilityType::FrameBufferDirect),
            "timer.tick" => Some(CapabilityType::TimerTickRead),
            "hardware.port_io" => Some(CapabilityType::HardwarePortIo),
            "ipc.send" => Some(CapabilityType::IpcSend),
            "ipc.receive" => Some(CapabilityType::IpcReceive),
            "process.spawn" => Some(CapabilityType::ProcessSpawn),
            "process.kill" => Some(CapabilityType::ProcessKill),
            "fs.read" => Some(CapabilityType::FileSystemRead),
            "fs.write" => Some(CapabilityType::FileSystemWrite),
            "storage.raw_block" => Some(CapabilityType::StorageRawBlock),
            "network.socket" => Some(CapabilityType::NetworkSocket),
            "network.send" => Some(CapabilityType::NetworkSend),
            "network.receive" => Some(CapabilityType::NetworkReceive),
            "shm.producer" => Some(CapabilityType::ShmProducer),
            "shm.consumer" => Some(CapabilityType::ShmConsumer),
            "event.poll" => Some(CapabilityType::EventPoll),
            "system.control" => Some(CapabilityType::SystemControl),
            "rtc.read" => Some(CapabilityType::RealtimeClockRead),
            "content.index_read" => Some(CapabilityType::ContentIndexRead),
            "content.intent_dispatch" => Some(CapabilityType::ContentIntentDispatch),
            "surface.capture" => Some(CapabilityType::SurfaceCapture),
            "audio.stream" => Some(CapabilityType::AudioStream),
            "memory.heap" => Some(CapabilityType::MemoryHeap),
            "process.threads" => Some(CapabilityType::ProcessThreads),
            "ai.inference" => Some(CapabilityType::InferenceService),
            "search.service" => Some(CapabilityType::SearchService),
            "agent.task" => Some(CapabilityType::AgentTask),
            "voice.service" => Some(CapabilityType::VoiceService),
            "audio.capture" => Some(CapabilityType::AudioCapture),
            "webview.bridge" => Some(CapabilityType::WebViewBridge),
            "webview.service" => Some(CapabilityType::WebViewService),
            "crypto.entropy" => Some(CapabilityType::CryptoEntropyRead),
            "tls.trust.read" => Some(CapabilityType::TlsTrustRead),
            "ai.resource_discovery" => Some(CapabilityType::AiResourceDiscovery),
            "package.install" => Some(CapabilityType::PackageInstall),
            "surface.create" => Some(CapabilityType::SurfaceCreate),
            "ota.management" => Some(CapabilityType::OtaManagement),
            "model.artifact_lifecycle" => Some(CapabilityType::ModelArtifactLifecycle),
            "tls.trust.provision" => Some(CapabilityType::TlsTrustProvision),
            _ => None,
        }
    }
}

/// Bitmask representing granular rights held on a capability.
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

    /// Checks if all rights specified in `required` are contained within `self`.
    pub fn contains(self, required: Rights) -> bool {
        (self.0 & required.0) == required.0
    }

    /// Combines two sets of rights.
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
        let mut first = true;
        write!(f, "Rights(")?;
        if self.contains(Rights::READ) {
            write!(f, "READ")?;
            first = false;
        }
        if self.contains(Rights::WRITE) {
            if !first { write!(f, " | ")?; }
            write!(f, "WRITE")?;
            first = false;
        }
        if self.contains(Rights::EXECUTE) {
            if !first { write!(f, " | ")?; }
            write!(f, "EXECUTE")?;
            first = false;
        }
        if self.contains(Rights::GRANT) {
            if !first { write!(f, " | ")?; }
            write!(f, "GRANT")?;
            first = false;
        }
        if self.contains(Rights::REVOKE) {
            if !first { write!(f, " | ")?; }
            write!(f, "REVOKE")?;
            first = false;
        }
        if self.contains(Rights::INVOKE) {
            if !first { write!(f, " | ")?; }
            write!(f, "INVOKE")?;
            first = false;
        }
        if first {
            write!(f, "NONE")?;
        }
        write!(f, ")")
    }
}

/// A zero-trust, unforgeable capability token managed exclusively by the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    /// Unique capability index identifier.
    pub id: CapabilityId,
    /// The target resource category.
    pub cap_type: CapabilityType,
    /// The rights granted on this resource.
    pub rights: Rights,
    /// Object-specific target identifier (e.g. target TaskId, Port, or Address).
    pub object_id: u64,
}

/// An unforgeable, generation-counted opaque capability handle passed across the syscall boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CapHandle(pub u64);

impl CapHandle {
    pub const NONE: CapHandle = CapHandle(0);

    #[inline]
    pub fn new(slot: u32, generation: u32) -> Self {
        CapHandle(((generation as u64) << 32) | (slot as u64))
    }

    #[inline]
    pub fn slot(&self) -> usize {
        (self.0 & 0xFFFF_FFFF) as usize
    }

    #[inline]
    pub fn generation(&self) -> u32 {
        (self.0 >> 32) as u32
    }
}

/// An unforgeable, monotonic token representing a reserved slot in the capability table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservationToken {
    slot_idx: u32,
    reservation_id: u32,
}

impl ReservationToken {
    pub(crate) const fn new(slot_idx: u32, reservation_id: u32) -> Self {
        Self { slot_idx, reservation_id }
    }

    #[inline]
    pub fn slot(&self) -> usize {
        self.slot_idx as usize
    }

    #[inline]
    pub fn reservation_id(&self) -> u32 {
        self.reservation_id
    }
}

/// A guarded slot inside a process's capability table.
#[derive(Debug)]
pub struct CapSlot {
    pub cap: Option<Capability>,
    pub generation: u32,
    pub is_reserved: bool,
    pub reservation_id: u32,
    pub access_count: AtomicU64,
    pub last_access_ticks: AtomicU64,
}

impl Clone for CapSlot {
    fn clone(&self) -> Self {
        Self {
            cap: self.cap.clone(),
            generation: self.generation,
            is_reserved: self.is_reserved,
            reservation_id: self.reservation_id,
            access_count: AtomicU64::new(self.access_count.load(Ordering::Relaxed)),
            last_access_ticks: AtomicU64::new(self.last_access_ticks.load(Ordering::Relaxed)),
        }
    }
}

impl PartialEq for CapSlot {
    fn eq(&self, other: &Self) -> bool {
        self.cap == other.cap
            && self.generation == other.generation
            && self.is_reserved == other.is_reserved
            && self.reservation_id == other.reservation_id
            && self.access_count.load(Ordering::Relaxed)
                == other.access_count.load(Ordering::Relaxed)
            && self.last_access_ticks.load(Ordering::Relaxed)
                == other.last_access_ticks.load(Ordering::Relaxed)
    }
}

impl Eq for CapSlot {}

impl CapSlot {
    pub fn new() -> Self {
        Self {
            cap: None,
            generation: 1,
            is_reserved: false,
            reservation_id: 0,
            access_count: AtomicU64::new(0),
            last_access_ticks: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn record_access(&self) {
        self.access_count.fetch_add(1, Ordering::Relaxed);
        self.last_access_ticks.store(crate::interrupts::get_system_ticks(), Ordering::Relaxed);
    }
}

/// Errors returned by the capability enforcement engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapError {
    /// The requested slot index is empty or out of bounds.
    InvalidSlot,
    /// The capability handle is stale (slot generation changed after revocation).
    StaleHandle,
    /// The capability handle was forged or corrupt.
    ForgedHandle,
    /// The capability has been revoked.
    RevokedHandle,
    /// The capability type does not match the requested operation.
    TypeMismatch,
    /// The capability does not hold the required rights bits.
    InsufficientRights,
    /// The capability object target does not match the requested resource.
    TargetMismatch,
    /// The capability table is full.
    TableFull,
    /// The reservation token is invalid, stale, or already committed/released.
    StaleReservation,
    /// Generation counter has reached maximum value and cannot be advanced.
    GenerationExhausted,
}

/// Base tag for the per-launch-instance capability id space.
///
/// WHY bit 61 and a dedicated constant: three other id spaces must not be
/// reachable from here, or a re-keyed identity could be mistaken for one of them.
/// Permission-minted ids use bit 62 (`PERMISSION_ID_BASE`) and delegated leases use
/// bit 63 (`lease_capability_id`), because `verify_object` classifies a capability
/// as a lease by testing bit 63. App spawner constants and the boot self-test ids
/// (`0x00C0_FFEE_*`, `0x5A11_*`) live in the low 32 bits. Bit 61 is therefore free,
/// and the counter starts well above the constant range.
const INSTANCE_ID_BASE: u64 = 0x2000_0000_0000_0000;

/// Monotonic per-boot counter behind `next_instance_capability_id`.
///
/// WHY `Relaxed`: this only has to be unique, never ordered against other memory.
static NEXT_INSTANCE_CAPABILITY_ID: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0x0000_1000);

/// Returns a capability identity that has never been minted before in this boot.
pub fn next_instance_capability_id() -> u64 {
    use core::sync::atomic::Ordering;
    // Saturation rather than wrap: a wrapped counter could reissue a live identity,
    // which is precisely the failure this whole scheme exists to prevent. Practically
    // unreachable (2^52 launches), but the failure mode is silent authority reuse.
    let n = NEXT_INSTANCE_CAPABILITY_ID
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
            Some(v.checked_add(1).unwrap_or(v))
        })
        .unwrap_or(0x0000_1000);
    INSTANCE_ID_BASE | n
}

/// Guarded capability table assigned to each process/task.
///
/// CUMULATIVE BOUND (the quota this table enforces): a task's simultaneous
/// capability holdings are bounded by this table's fixed `max_slots`, sized at
/// spawn to the task's legitimate grant set -- 8..=24 slots for the built-in
/// spawners and PID 1, `ids.len()` for a verified RAPP manifest,
/// `policy.len()` for a service, 16 for the kernel thread (`task::user`,
/// `main.rs`). Every runtime path that installs into a live table fails closed
/// at the bound and leaves the table's state untouched: `insert` and
/// `insert_handle` return `CapError::TableFull` without consuming a slot; the
/// reservation pair refuses at the bound and `reserve_slots` rolls back
/// transactionally; `syscall::sys_cap_delegate` has its target-table insert
/// refused before any lease is registered, and rolls the insert back if
/// registration then fails; and the consent-mint insert
/// (`syscall::install_consent_capability`) dedupes by identity and then
/// refuses with `ResourceExhausted`. Delegated-lease holdings consume the same
/// slots, so holding leases cannot accumulate authority beyond the bound; the
/// device-wide delegation surface is separately bounded by
/// `delegation::MAX_GLOBAL_DELEGATIONS`. Nothing resizes a table after
/// construction and no path mints beyond `max_slots`, so the bound is
/// structural rather than advisory.
///
/// WHY the bound is on simultaneous holdings and not on lifetime mints: a
/// task may delegate, revoke, and re-delegate in a loop without ever holding
/// more than its capacity, and capping lifetime mints could strand a
/// long-lived daemon that legitimately cycles grants. Lifetime churn is
/// bounded where it actually accumulates -- revoked identities fold into
/// ranges in `revocation`, and dead leases are pruned from the delegation
/// registry -- not by refusing to mint.
#[derive(Debug, Clone)]
pub struct CapabilityTable {
    slots: Vec<CapSlot>,
    max_slots: usize,
    owner_task: Option<crate::task::TaskId>,
}

impl CapabilityTable {
    /// Creates a new capability table with a designated capacity.
    pub fn new(max_slots: usize) -> Self {
        let mut slots = Vec::with_capacity(max_slots);
        for _ in 0..max_slots {
            slots.push(CapSlot::new());
        }
        Self { slots, max_slots, owner_task: None }
    }

    /// Creates a new capability table explicitly bound to an owning task.
    pub fn new_for_task(owner: crate::task::TaskId, max_slots: usize) -> Self {
        let mut slots = Vec::with_capacity(max_slots);
        for _ in 0..max_slots {
            slots.push(CapSlot::new());
        }
        Self { slots, max_slots, owner_task: Some(owner) }
    }

    /// Associates an owning task with this capability table.
    pub fn set_owner_task(&mut self, owner: crate::task::TaskId) {
        self.owner_task = Some(owner);
    }

    /// Returns the owning task ID if explicitly bound.
    pub fn owner_task(&self) -> Option<crate::task::TaskId> {
        self.owner_task
    }

    /// Returns the maximum capacity of slots in this table.
    pub fn capacity(&self) -> usize {
        self.max_slots
    }

    /// Returns capability access telemetry (access_count, last_access_ticks) for a slot.
    pub fn access_stats(&self, slot_idx: usize) -> Option<(u64, u64)> {
        self.slots.get(slot_idx).map(|s| {
            (
                s.access_count.load(Ordering::Relaxed),
                s.last_access_ticks.load(Ordering::Relaxed),
            )
        })
    }

    /// Inserts a new capability into the first available slot, returning the generation-counted handle.
    pub fn insert(&mut self, cap: Capability) -> Result<usize, CapError> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.cap.is_none() && !slot.is_reserved {
                slot.cap = Some(cap);
                return Ok(idx);
            }
        }
        Err(CapError::TableFull)
    }

    /// Inserts a capability and returns an unforgeable, generation-counted `CapHandle`.
    pub fn insert_handle(&mut self, cap: Capability) -> Result<CapHandle, CapError> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.cap.is_none() && !slot.is_reserved {
                slot.cap = Some(cap);
                return Ok(CapHandle::new(idx as u32, slot.generation));
            }
        }
        Err(CapError::TableFull)
    }

    /// Reserves a slot in the capability table for an impending capability transfer or grant.
    ///
    /// The reserved slot cannot be occupied by normal insertions until committed or released.
    /// Returns an unforgeable `ReservationToken` with a monotonic reservation ID to prevent
    /// ABA-style stale reservation reuse.
    pub fn reserve_slot(&mut self) -> Result<ReservationToken, CapError> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.cap.is_none() && !slot.is_reserved {
                if slot.reservation_id == u32::MAX {
                    return Err(CapError::GenerationExhausted);
                }
                slot.is_reserved = true;
                slot.reservation_id = slot.reservation_id.checked_add(1)
                    .ok_or(CapError::GenerationExhausted)?;
                return Ok(ReservationToken::new(idx as u32, slot.reservation_id));
            }
        }
        Err(CapError::TableFull)
    }

    /// Transactionally reserves `count` slots. If the table cannot accommodate all `count` slots,
    /// all reservations created during this call are safely released before returning an error.
    pub fn reserve_slots(&mut self, count: usize) -> Result<alloc::vec::Vec<ReservationToken>, CapError> {
        let mut tokens = alloc::vec::Vec::new();
        tokens.try_reserve_exact(count).map_err(|_| CapError::TableFull)?;
        for _ in 0..count {
            match self.reserve_slot() {
                Ok(token) => tokens.push(token),
                Err(err) => {
                    for token in tokens {
                        let _ = self.release_reserved_slot(token);
                    }
                    return Err(err);
                }
            }
        }
        Ok(tokens)
    }

    /// Commits a capability into a previously reserved slot, validating the reservation token.
    pub fn commit_reserved_slot(&mut self, token: ReservationToken, cap: Capability) -> Result<CapHandle, CapError> {
        let slot = self.slots.get_mut(token.slot()).ok_or(CapError::InvalidSlot)?;
        if !slot.is_reserved || slot.reservation_id != token.reservation_id() || slot.cap.is_some() {
            return Err(CapError::StaleReservation);
        }
        slot.cap = Some(cap);
        slot.is_reserved = false;
        slot.reservation_id = slot.reservation_id.saturating_add(1);
        Ok(CapHandle::new(token.slot() as u32, slot.generation))
    }

    /// Releases a previously reserved slot, validating the reservation token.
    pub fn release_reserved_slot(&mut self, token: ReservationToken) -> Result<(), CapError> {
        let slot = self.slots.get_mut(token.slot()).ok_or(CapError::InvalidSlot)?;
        if !slot.is_reserved || slot.reservation_id != token.reservation_id() {
            return Err(CapError::StaleReservation);
        }
        slot.is_reserved = false;
        slot.reservation_id = slot.reservation_id.saturating_add(1);
        Ok(())
    }

    /// Returns whether the specified slot is currently reserved.
    pub fn is_slot_reserved(&self, slot_idx: usize) -> bool {
        self.slots.get(slot_idx).map_or(false, |s| s.is_reserved)
    }

    /// Returns the raw capability in `slot_idx` without access recording or revocation checks.
    pub fn raw_slot(&self, slot_idx: usize) -> Option<&Capability> {
        self.slots.get(slot_idx).and_then(|s| s.cap.as_ref())
    }

    /// Checks if the capability in `slot_idx` is currently suspended due to background state.
    pub fn is_ephemeral_suspended(&self, slot_idx: usize) -> bool {
        if let Some(cap) = self.raw_slot(slot_idx) {
            revocation::is_ephemeral_suspended(cap.id)
        } else {
            false
        }
    }

    /// Retrieves a reference to a capability by slot index.
    ///
    /// WHY the revocation check lives here: every `verify*` method resolves its
    /// capability through this function, so putting the authoritative check at
    /// the single point where a capability leaves the table is what keeps a new
    /// check shape from accidentally consulting only the caller's copy.
    pub fn get(&self, slot_idx: usize) -> Result<&Capability, CapError> {
        let slot = self
            .slots
            .get(slot_idx)
            .ok_or(CapError::InvalidSlot)?;
        let cap = slot.cap.as_ref().ok_or(CapError::InvalidSlot)?;
        if revocation::is_revoked(cap.id) {
            return Err(CapError::RevokedHandle);
        }
        slot.record_access();
        Ok(cap)
    }

    /// Retrieves a capability by its generation-counted `CapHandle`, rejecting stale or forged handles.
    pub fn get_by_handle(&self, handle: CapHandle) -> Result<&Capability, CapError> {
        let slot_idx = handle.slot();
        let slot = self.slots.get(slot_idx).ok_or(CapError::InvalidSlot)?;
        // WHY the generation is compared before the revocation state: a handle
        // minted before the revocation describes a slot that has since changed,
        // and reporting it as stale is the more specific and more useful answer.
        if slot.generation != handle.generation() {
            return Err(CapError::StaleHandle);
        }
        let cap = slot.cap.as_ref().ok_or(CapError::RevokedHandle)?;
        if revocation::is_revoked(cap.id) {
            return Err(CapError::RevokedHandle);
        }
        slot.record_access();
        Ok(cap)
    }

    /// Verifies that the capability at `slot_idx` satisfies the expected type and rights.
    pub fn verify(
        &self,
        slot_idx: usize,
        expected_type: CapabilityType,
        required_rights: Rights,
    ) -> Result<&Capability, CapError> {
        let cap = self.get(slot_idx)?;
        if cap.cap_type != expected_type {
            return Err(CapError::TypeMismatch);
        }
        if !cap.rights.contains(required_rights) {
            return Err(CapError::InsufficientRights);
        }
        if cap.id.0 & 0x8000_0000_0000_0000 != 0 {
            delegation::consume_invocation(
                cap.id.0 & 0x7FFF_FFFF_FFFF_FFFF,
                self.owner_task,
                crate::interrupts::get_system_ticks(),
                required_rights,
            )?;
        }
        Ok(cap)
    }

    /// Whether the table holds a capability of `expected_type` at all,
    /// whether or not a delegated lease's budget is spent.
    ///
    /// WHY this exists alongside `has_capability`: a caller whose lease
    /// budget is exhausted and a caller that never held the capability are
    /// different situations, and the platform reports them differently. The
    /// first has used its authority; the second never had it. `vfs` turns that
    /// difference into `InvalidSlot` versus `TypeMismatch`, so the quota is
    /// deliberately *not* consulted here.
    ///
    /// WHY revocation and lease validity ARE consulted: "held" must mean held
    /// now. A slot whose identity was published into the kernel-wide revocation
    /// set is not authority, wherever the copy lives -- `revoke_by_id` clears
    /// this table's slots and bumps their generation, but a copy installed in
    /// another task's table keeps its old identity and is caught only by the
    /// global check. The same applies to a lease that was revoked, expired, or
    /// minted for a different grantee: the slot still describes a token, and
    /// the token no longer authorises anything. Answering "yes" from the slot
    /// alone made this the one inspection in the table that a revocation could
    /// not reach, and the IPC service gate authorised sends from it.
    pub fn holds_capability_type(
        &self,
        expected_type: CapabilityType,
        required_rights: Rights,
    ) -> bool {
        let now = crate::interrupts::get_system_ticks();
        self.slots.iter().any(|slot| {
            slot.cap.as_ref().is_some_and(|cap| {
                if cap.cap_type != expected_type || !cap.rights.contains(required_rights) {
                    return false;
                }
                if revocation::is_revoked(cap.id) {
                    return false;
                }
                if cap.id.0 & 0x8000_0000_0000_0000 != 0 {
                    let lease_id = cap.id.0 & 0x7FFF_FFFF_FFFF_FFFF;
                    // Unrevoked and unexpired, but quota-blind: see above.
                    if !delegation::is_lease_unrevoked_and_unexpired(
                        lease_id,
                        self.owner_task,
                        now,
                        required_rights,
                    ) {
                        return false;
                    }
                }
                true
            })
        })
    }

    /// Finds a capability of `expected_type` carrying `required_rights`, anywhere
    /// in this table.
    ///
    /// WHY this exists: a capability slot is a *position* in the table, and the
    /// position depends on the order the kernel inserted the capabilities in.
    /// Verifying whatever slot the caller named makes every caller responsible
    /// for its own table layout. The launcher proved the point: it passed slot
    /// 0, its `FileSystemRead` capability sat at slot 3 behind `SerialOutput`,
    /// `TimerTickRead` and `IpcSend`, and the call was refused with nothing on
    /// screen to say why. Finding the capability by its type enforces exactly
    /// the same rule without the caller knowing the layout, and it cannot
    /// drift when the policy gains or loses a capability.
    ///
    /// WHY it returns the capability and not a bool: the caller usually needs
    /// the capability's `object_id` to apply a per-object check -- a file
    /// capability scoped to one inode, an IPC capability scoped to one peer.
    ///
    /// WHY an unscoped capability is preferred: a task may hold both a
    /// capability scoped to one object and an unscoped one. The unscoped one
    /// is the broader authority, so it is the one that should be found first,
    /// and the object check the caller applies afterwards then sees a scope
    /// it can reason about.
    ///
    /// WHY it consumes a delegated lease's invocation, like `verify` does: a
    /// delegated capability is a budget, and looking at one must spend from it.
    pub fn find_capability(
        &self,
        expected_type: CapabilityType,
        required_rights: Rights,
    ) -> Option<&Capability> {
        self.find_capability_inner(expected_type, required_rights, true)
    }

    /// Finds a capability of `expected_type` scoped to `object_id`, or unscoped.
    ///
    /// WHY the object filter is part of the search: a per-object capability
    /// that names a different object is not authority over this one, so
    /// returning it would make the caller's own object check the only thing
    /// standing between a scoped grant and an unrelated file.
    pub fn find_capability_for_object(
        &self,
        expected_type: CapabilityType,
        required_rights: Rights,
        object_id: u64,
    ) -> Option<&Capability> {
        for slot in &self.slots {
            let Some(cap) = slot.cap.as_ref() else { continue };
            if cap.cap_type != expected_type || !cap.rights.contains(required_rights) {
                continue;
            }
            if cap.object_id != 0 && cap.object_id != object_id {
                continue;
            }
            if revocation::is_revoked(cap.id) {
                continue;
            }
            if cap.id.0 & 0x8000_0000_0000_0000 != 0 {
                if delegation::consume_invocation(
                    cap.id.0 & 0x7FFF_FFFF_FFFF_FFFF,
                    self.owner_task,
                    crate::interrupts::get_system_ticks(),
                    required_rights,
                )
                .is_err()
                {
                    continue;
                }
            }
            slot.record_access();
            return Some(cap);
        }
        None
    }

    fn find_capability_inner(
        &self,
        expected_type: CapabilityType,
        required_rights: Rights,
        prefer_unscoped: bool,
    ) -> Option<&Capability> {
        for pass in 0..2 {
            if prefer_unscoped && pass == 1 {
                // The unscoped pass already failed; the second pass takes any
                // object scope.
            }
            for slot in &self.slots {
                let Some(cap) = slot.cap.as_ref() else { continue };
                if cap.cap_type != expected_type || !cap.rights.contains(required_rights) {
                    continue;
                }
                if prefer_unscoped && pass == 0 && cap.object_id != 0 {
                    continue;
                }
                if revocation::is_revoked(cap.id) {
                    continue;
                }
                if cap.id.0 & 0x8000_0000_0000_0000 != 0 {
                    if delegation::consume_invocation(
                        cap.id.0 & 0x7FFF_FFFF_FFFF_FFFF,
                        self.owner_task,
                        crate::interrupts::get_system_ticks(),
                        required_rights,
                    )
                    .is_err()
                    {
                        continue;
                    }
                }
                slot.record_access();
                return Some(cap);
            }
        }
        None
    }

    /// Inspects whether the capability at `slot_idx` satisfies the expected type and rights
    /// without consuming an invocation quota on delegated leases.
    pub fn inspect_slot(
        &self,
        slot_idx: usize,
        expected_type: CapabilityType,
        required_rights: Rights,
    ) -> Result<&Capability, CapError> {
        let cap = self.get(slot_idx)?;
        if revocation::is_revoked(cap.id) {
            return Err(CapError::RevokedHandle);
        }
        if cap.cap_type != expected_type {
            return Err(CapError::TypeMismatch);
        }
        if !cap.rights.contains(required_rights) {
            return Err(CapError::InsufficientRights);
        }
        if cap.id.0 & 0x8000_0000_0000_0000 != 0 {
            let lease_id = cap.id.0 & 0x7FFF_FFFF_FFFF_FFFF;
            if !delegation::is_lease_valid(
                lease_id,
                self.owner_task,
                crate::interrupts::get_system_ticks(),
                required_rights,
            ) {
                return Err(CapError::InvalidSlot);
            }
        }
        Ok(cap)
    }

    /// Verifies an opaque `CapHandle` against expected type and required rights.
    pub fn verify_handle(
        &self,
        handle: CapHandle,
        expected_type: CapabilityType,
        required_rights: Rights,
    ) -> Result<&Capability, CapError> {
        let cap = self.get_by_handle(handle)?;
        if cap.cap_type != expected_type {
            return Err(CapError::TypeMismatch);
        }
        if !cap.rights.contains(required_rights) {
            return Err(CapError::InsufficientRights);
        }
        if cap.id.0 & 0x8000_0000_0000_0000 != 0 {
            delegation::consume_invocation(
                cap.id.0 & 0x7FFF_FFFF_FFFF_FFFF,
                self.owner_task,
                crate::interrupts::get_system_ticks(),
                required_rights,
            )?;
        }
        Ok(cap)
    }

    /// Checks whether the table contains a matching capability without consuming
    /// delegated invocation quota. This is a pure inspection operation.
    ///
    /// It still refuses a revoked capability: an inspection result is used as an
    /// authorization decision by the network and shared-memory paths, so
    /// answering "yes, you hold it" for a capability whose authority has been
    /// taken back would be a stale-copy answer.
    pub fn has_capability(&self, expected_type: CapabilityType, required_rights: Rights) -> bool {
        let now = crate::interrupts::get_system_ticks();
        self.slots.iter().any(|slot| {
            slot.cap.as_ref().is_some_and(|cap| {
                if cap.cap_type != expected_type || !cap.rights.contains(required_rights) {
                    return false;
                }
                if revocation::is_revoked(cap.id) {
                    return false;
                }
                if cap.id.0 & 0x8000_0000_0000_0000 != 0 {
                    let lease_id = cap.id.0 & 0x7FFF_FFFF_FFFF_FFFF;
                    if !delegation::is_lease_valid(lease_id, self.owner_task, now, required_rights) {
                        return false;
                    }
                }
                true
            })
        })
    }

    /// Checks whether the table contains an unrevoked capability matching the requested
    /// type and rights, or an unrevoked/unexpired lease (even if remaining quota is 0,
    /// authorizing retransmission of an in-flight operation without burning quota).
    pub fn has_authorized_or_retransmit_capability(
        &self,
        expected_type: CapabilityType,
        required_rights: Rights,
    ) -> bool {
        let now = crate::interrupts::get_system_ticks();
        self.slots.iter().any(|slot| {
            slot.cap.as_ref().map_or(false, |cap| {
                if cap.cap_type != expected_type || !cap.rights.contains(required_rights) {
                    return false;
                }
                if revocation::is_revoked(cap.id) {
                    return false;
                }
                if cap.id.0 & 0x8000_0000_0000_0000 != 0 {
                    let lease_id = cap.id.0 & 0x7FFF_FFFF_FFFF_FFFF;
                    if !delegation::is_lease_unrevoked_and_unexpired(lease_id, self.owner_task, now, required_rights) {
                        return false;
                    }
                }
                true
            })
        })
    }

    /// Authorizes one operation against a matching capability. Delegated
    /// capabilities consume exactly one invocation here; ordinary capabilities
    /// are only inspected. Callers must use this method for security decisions
    /// that represent an actual privileged operation.
    pub fn authorize_capability(
        &self,
        expected_type: CapabilityType,
        required_rights: Rights,
    ) -> bool {
        for slot in &self.slots {
            let Some(cap) = slot.cap.as_ref() else { continue; };
            if cap.cap_type != expected_type || !cap.rights.contains(required_rights) {
                continue;
            }
            if revocation::is_revoked(cap.id) {
                continue;
            }
            if cap.id.0 & 0x8000_0000_0000_0000 != 0 {
                if delegation::consume_invocation(
                    cap.id.0 & 0x7FFF_FFFF_FFFF_FFFF,
                    self.owner_task,
                    crate::interrupts::get_system_ticks(),
                    required_rights,
                ).is_err() {
                    continue;
                }
            }
            slot.record_access();
            return true;
        }
        false
    }

    /// Checks whether an object-matching capability (exact object_id or global 0) is held
    /// without consuming invocation quota.
    pub fn has_capability_object(
        &self,
        expected_type: CapabilityType,
        required_rights: Rights,
        expected_object_id: u64,
    ) -> bool {
        let now = crate::interrupts::get_system_ticks();
        self.slots.iter().any(|slot| {
            slot.cap.as_ref().map_or(false, |cap| {
                if cap.cap_type != expected_type || !cap.rights.contains(required_rights) {
                    return false;
                }
                if cap.object_id != 0 && cap.object_id != expected_object_id {
                    return false;
                }
                if revocation::is_revoked(cap.id) {
                    return false;
                }
                if cap.id.0 & 0x8000_0000_0000_0000 != 0 {
                    let lease_id = cap.id.0 & 0x7FFF_FFFF_FFFF_FFFF;
                    if !delegation::is_lease_valid(lease_id, self.owner_task, now, required_rights) {
                        return false;
                    }
                }
                true
            })
        })
    }

    /// Authorizes one operation against an object-matching capability (exact object_id or global 0).
    /// Delegated capabilities consume exactly one invocation here.
    pub fn authorize_capability_object(
        &self,
        expected_type: CapabilityType,
        required_rights: Rights,
        expected_object_id: u64,
    ) -> bool {
        for slot in &self.slots {
            let Some(cap) = slot.cap.as_ref() else { continue; };
            if cap.cap_type != expected_type || !cap.rights.contains(required_rights) {
                continue;
            }
            if cap.object_id != 0 && cap.object_id != expected_object_id {
                continue;
            }
            if revocation::is_revoked(cap.id) {
                continue;
            }
            if cap.id.0 & 0x8000_0000_0000_0000 != 0 {
                if delegation::consume_invocation(
                    cap.id.0 & 0x7FFF_FFFF_FFFF_FFFF,
                    self.owner_task,
                    crate::interrupts::get_system_ticks(),
                    required_rights,
                ).is_err() {
                    continue;
                }
            }
            slot.record_access();
            return true;
        }
        false
    }

    /// Authorizes a capability against type, rights, and object target. Delegated
    /// capabilities consume one invocation only after every predicate matches.
    pub fn authorize_object(
        &self,
        expected_type: CapabilityType,
        required_rights: Rights,
        expected_object_id: u64,
    ) -> bool {
        for slot in &self.slots {
            let Some(cap) = slot.cap.as_ref() else { continue; };
            if cap.cap_type != expected_type
                || !cap.rights.contains(required_rights)
                || cap.object_id != expected_object_id
            {
                continue;
            }
            if revocation::is_revoked(cap.id) {
                continue;
            }
            if cap.id.0 & 0x8000_0000_0000_0000 != 0 {
                if delegation::consume_invocation(
                    cap.id.0 & 0x7FFF_FFFF_FFFF_FFFF,
                    self.owner_task,
                    crate::interrupts::get_system_ticks(),
                    required_rights,
                ).is_err() {
                    continue;
                }
            }
            slot.record_access();
            return true;
        }
        false
    }

    /// Verifies that the capability in `slot_idx` matches the expected type, rights, and specific object ID.
    pub fn verify_object(
        &self,
        slot_idx: usize,
        expected_type: CapabilityType,
        required_rights: Rights,
        expected_object_id: u64,
    ) -> Result<&Capability, CapError> {
        let cap = self.get(slot_idx)?;
        if cap.cap_type != expected_type {
            return Err(CapError::TypeMismatch);
        }
        if !cap.rights.contains(required_rights) {
            return Err(CapError::InsufficientRights);
        }
        if cap.object_id != expected_object_id {
            return Err(CapError::TargetMismatch);
        }
        if cap.id.0 & 0x8000_0000_0000_0000 != 0 {
            delegation::consume_invocation(
                cap.id.0 & 0x7FFF_FFFF_FFFF_FFFF,
                self.owner_task,
                crate::interrupts::get_system_ticks(),
                required_rights,
            )?;
        }
        Ok(cap)
    }

    /// Revokes and removes the capability at `slot_idx`, incrementing generation to invalidate stale handles.
    ///
    /// WHY clearing the slot is not the enforcement: the capability may exist in
    /// another table, in an IPC message in flight, or in a caller's own copy.
    /// `revocation::revoke` publishes the revocation by identity, so every check
    /// site denies it from then on regardless of how many copies exist. The slot
    /// clearing and generation bump only tidy this table and invalidate handles.
    pub fn revoke(&mut self, slot_idx: usize) -> Result<(), CapError> {
        if slot_idx >= self.slots.len() {
            return Err(CapError::InvalidSlot);
        }
        let slot = &mut self.slots[slot_idx];
        slot.is_reserved = false;
        slot.reservation_id = slot.reservation_id.saturating_add(1);
        let Some(cap) = slot.cap.take() else {
            return Err(CapError::InvalidSlot);
        };
        slot.generation = slot.generation.wrapping_add(1);
        revocation::revoke(cap.id);
        Ok(())
    }

    /// Revokes a capability via its `CapHandle`, ensuring use-after-close prevention.
    pub fn revoke_handle(&mut self, handle: CapHandle) -> Result<(), CapError> {
        let slot_idx = handle.slot();
        if slot_idx >= self.slots.len() {
            return Err(CapError::InvalidSlot);
        }
        if self.slots[slot_idx].generation != handle.generation() {
            return Err(CapError::StaleHandle);
        }
        self.revoke(slot_idx)
    }

    /// Revokes a capability by its unique 64-bit CapabilityId.
    ///
    /// Returns whether *this* table held a copy. The revocation is published
    /// either way: whether a particular table happens to hold the capability is
    /// not something the caller should have to get right for the authority to
    /// end.
    pub fn revoke_by_id(&mut self, cap_id: CapabilityId) -> bool {
        let mut held = false;
        // Every slot is cleared, not just the first match: the same capability
        // can legitimately be installed twice, and clearing one copy while
        // leaving the other would leave live authority in a table the caller
        // never inspected.
        for slot in self.slots.iter_mut() {
            if slot.cap.as_ref().map(|cap| cap.id) == Some(cap_id) {
                slot.cap = None;
                slot.is_reserved = false;
                slot.reservation_id = slot.reservation_id.saturating_add(1);
                slot.generation = slot.generation.wrapping_add(1);
                held = true;
            }
        }
        revocation::revoke(cap_id);
        held
    }

    /// Revokes every capability this table holds.
    ///
    /// Used on the task-exit path. Task identifiers are allocated monotonically
    /// and never reused, so a capability that belonged to an exited task can
    /// never be legitimately held by a later one, and revoking by identity here
    /// also kills any copy of it that escaped into another table.
    pub fn revoke_all(&mut self) -> usize {
        let mut revoked = 0usize;
        for slot in self.slots.iter_mut() {
            slot.is_reserved = false;
            slot.reservation_id = slot.reservation_id.saturating_add(1);
            if let Some(cap) = slot.cap.take() {
                slot.generation = slot.generation.wrapping_add(1);
                revocation::revoke(cap.id);
                revoked += 1;
            }
        }
        revoked
    }

    /// Re-issues a fresh, never-before-used identity for every occupied slot.
    ///
    /// WHY this exists: app spawners build their capability tables from *constants*
    /// (`CapabilityId(2601)`, `CapabilityId(1701)`, and so on — 101 of them across
    /// 12 spawn functions). `revoke_all` publishes each id into the kernel-wide
    /// revocation set on task exit and nothing ever evicts it, so the second launch
    /// of the same app created a table whose every slot was already revoked. The app
    /// was born with no authorizable capability: `surface_create` was refused,
    /// `surface` came back 0, and the app skipped rendering entirely — which surfaced
    /// as "Recents failed to present a canvas", though Recents was never the fault.
    ///
    /// Revocation-by-identity is only sound while an identity is minted at most once
    /// per boot. Re-keying at the point a table enters the scheduler restores that
    /// invariant for every spawner at once, instead of editing twelve call sites and
    /// hoping the next app added later remembers.
    ///
    /// Type, rights and object_id are preserved: the id is opaque identity, and those
    /// three fields are what actually authorise anything.
    pub fn rekey_all(&mut self) -> usize {
        let mut rekeyed = 0usize;
        for slot in self.slots.iter_mut() {
            if let Some(cap) = slot.cap.as_mut() {
                cap.id = CapabilityId(next_instance_capability_id());
                rekeyed += 1;
            }
        }
        rekeyed
    }

    /// Finds the first slot containing a capability with the requested type and rights.
    ///
    /// Revoked capabilities are skipped so this returns a slot that can actually
    /// authorize, rather than a revoked slot that would make a later `verify*`
    /// fail and mask a valid capability further along the table.
    pub fn find_slot(&self, expected_type: CapabilityType, required_rights: Rights) -> Option<usize> {
        let now = crate::interrupts::get_system_ticks();
        self.slots.iter().enumerate().find_map(|(idx, slot)| {
            slot.cap.as_ref().and_then(|cap| {
                if cap.cap_type != expected_type
                    || !cap.rights.contains(required_rights)
                    || revocation::is_revoked(cap.id)
                {
                    return None;
                }
                if cap.id.0 & 0x8000_0000_0000_0000 != 0 {
                    let lease_id = cap.id.0 & 0x7FFF_FFFF_FFFF_FFFF;
                    if !delegation::is_lease_valid(lease_id, self.owner_task, now, required_rights) {
                        return None;
                    }
                }
                Some(idx)
            })
        })
    }

    /// Finds the first slot containing an unrevoked capability matching type, rights, and optional object ID.
    /// If `expected_object_id == 0`, any matching capability satisfies the search.
    pub fn find_slot_object(
        &self,
        expected_type: CapabilityType,
        required_rights: Rights,
        expected_object_id: u64,
    ) -> Option<usize> {
        let now = crate::interrupts::get_system_ticks();
        self.slots.iter().enumerate().find_map(|(idx, slot)| {
            slot.cap.as_ref().and_then(|cap| {
                if cap.cap_type != expected_type
                    || !cap.rights.contains(required_rights)
                    || revocation::is_revoked(cap.id)
                {
                    return None;
                }
                let object_matches = if expected_object_id == 0 {
                    true
                } else if cap.cap_type == CapabilityType::AgentTask {
                    cap.object_id == 0 || (cap.object_id & expected_object_id) == expected_object_id
                } else {
                    cap.object_id == expected_object_id
                };
                if !object_matches {
                    return None;
                }
                if cap.id.0 & 0x8000_0000_0000_0000 != 0 {
                    let lease_id = cap.id.0 & 0x7FFF_FFFF_FFFF_FFFF;
                    if !delegation::is_lease_valid(lease_id, self.owner_task, now, required_rights) {
                        return None;
                    }
                }
                slot.record_access();
                Some(idx)
            })
        })
    }

    /// Returns the generation-counted handle of the first capability matching
    /// `expected_type`, `required_rights` and `expected_object_id`.
    ///
    /// WHY this exists next to [`Self::find_slot_object`]: a slot index is a
    /// table position, while the syscall ABI for some resources (the PCM
    /// stream) names an explicit, generation-counted `CapHandle` so a revoked
    /// and re-inserted capability cannot be replayed by position. The handle is
    /// minted from the caller's own table, so this confers no authority the
    /// caller did not already hold.
    pub fn find_handle_object(
        &self,
        expected_type: CapabilityType,
        required_rights: Rights,
        expected_object_id: u64,
    ) -> Option<CapHandle> {
        let slot_index = self.find_slot_object(expected_type, required_rights, expected_object_id)?;
        let slot = self.slots.get(slot_index)?;
        Some(CapHandle::new(slot_index as u32, slot.generation))
    }

    /// Returns the total number of capabilities in this table that can still
    /// authorize something.
    pub fn count(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| slot.cap.as_ref().is_some_and(|cap| !revocation::is_revoked(cap.id)))
            .count()
    }

    /// Validates internal slot invariants. Empty slots retain a generation counter;
    /// active slots must always carry a capability and a non-zero generation.
    pub fn validate_invariants(&self) -> bool {
        self.slots.iter().all(|slot| slot.generation != 0)
    }
}

pub mod delegation;
pub use delegation::DelegatedLease;

pub mod permission;
pub use permission::{ConsentDecision, PermissionManager, PermissionRecord, SensitivePermission, PERMISSION_MANAGER};

pub mod revocation;
pub use revocation::{is_revoked as capability_revoked, revoke as revoke_capability_id};

/// Releases every piece of authority a task is holding.
///
/// Called from the task exit paths, alongside the existing per-subsystem
/// `cleanup_task` calls.
///
/// WHY the registry side matters here: dropping the task's capability table
/// frees the table, but a delegated lease lives in the kernel-wide delegation
/// registry and names the task as its grantee. Without this, that lease stays
/// registered and stays exercisable after the task is gone.
pub fn cleanup_task(task: crate::task::TaskId) {
    let leases = revocation::revoke_grantee_delegations(task);
    let granted = revocation::revoke_grantor_delegations(task);
    delegation::prune(crate::interrupts::get_system_ticks());
    let consents = permission::cleanup_task(task);
    revocation::cleanup_task(task);
    if leases > 0 || granted > 0 || consents > 0 {
        crate::serial_println!(
            "[CAPABILITY] Task {} released {} held lease(s), {} granted lease(s), and {} permission grant(s) on exit.",
            task.0,
            leases,
            granted,
            consents,
        );
    }
}

/// Initializes the capability subsystem and runs delegation, permission, and adversarial self-tests.
pub fn init() {
    delegation::init();
    permission::init();
    run_adversarial_tests();
}

/// Executes adversarial verification tests against the capability subsystem.
pub fn run_adversarial_tests() {
    crate::serial_println!("[TEST] Initializing Zero-Trust Capability Security Invariant Suite...");

    let mut table = CapabilityTable::new(16);

    // 1. Insert genuine capability
    let cap = Capability {
        id: CapabilityId(1),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE | Rights::GRANT,
        object_id: 101,
    };
    let handle = table.insert_handle(cap).expect("Failed to insert capability");
    assert!(table.verify_handle(handle, CapabilityType::SerialOutput, Rights::WRITE).is_ok());

    // 2. Adversarial Test 1: Forged Handle Attack (out-of-bounds slot)
    let forged_oob = CapHandle::new(999, 1);
    assert_eq!(table.get_by_handle(forged_oob), Err(CapError::InvalidSlot));
    crate::serial_println!("[TEST] Capability Adversarial: Forged OOB Handle Rejected [PASSED]");

    // 3. Adversarial Test 2: Forged Generation Attack
    let forged_gen = CapHandle::new(handle.slot() as u32, handle.generation() + 10);
    assert_eq!(table.get_by_handle(forged_gen), Err(CapError::StaleHandle));
    crate::serial_println!("[TEST] Capability Adversarial: Forged Generation Token Rejected [PASSED]");

    // 4. Adversarial Test 3: Insufficient Rights Attack
    assert_eq!(
        table.verify_handle(handle, CapabilityType::SerialOutput, Rights::EXECUTE),
        Err(CapError::InsufficientRights)
    );
    crate::serial_println!("[TEST] Capability Adversarial: Rights Escalation Rejected [PASSED]");

    // 5. Adversarial Test 4: Type Mismatch Attack
    assert_eq!(
        table.verify_handle(handle, CapabilityType::HardwarePortIo, Rights::WRITE),
        Err(CapError::TypeMismatch)
    );
    crate::serial_println!("[TEST] Capability Adversarial: Type Confused Invocation Rejected [PASSED]");

    // 6. Adversarial Test 5: Revocation & Use-After-Close Attack
    table.revoke_handle(handle).expect("Failed to revoke capability");
    assert_eq!(table.get_by_handle(handle), Err(CapError::StaleHandle));
    assert_eq!(table.verify(handle.slot(), CapabilityType::SerialOutput, Rights::WRITE), Err(CapError::InvalidSlot));
    crate::serial_println!("[TEST] Capability Adversarial: Use-After-Close Post-Revocation Blocked [PASSED]");

    // Object-target confusion must never grant authority.
    let target_cap = Capability { id: CapabilityId(2), cap_type: CapabilityType::IpcSend, rights: Rights::WRITE, object_id: 42 };
    let target_slot = table.insert(target_cap).expect("Failed to insert target capability");
    assert_eq!(table.verify_object(target_slot, CapabilityType::IpcSend, Rights::WRITE, 99), Err(CapError::TargetMismatch));
    assert!(table.validate_invariants());
    crate::serial_println!("[TEST] Capability Adversarial: Object Target Confusion Rejected [PASSED]");

    // 7. Adversarial Test 6: Cross-Process Delegated Capability Use Attack
    let parent_cap = Capability {
        id: CapabilityId(10),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE | Rights::GRANT,
        object_id: 42,
    };
    let current_ticks = crate::interrupts::get_system_ticks();
    let lease = delegation::DelegatedLease::new(
        delegation::allocate_lease_id(),
        &parent_cap,
        crate::task::TaskId(1),
        crate::task::TaskId(10),
        Rights::WRITE,
        2,
        1000,
        current_ticks,
    ).expect("Delegated lease creation must succeed");
    delegation::register_lease(lease.clone());
    let derived_cap = lease.to_capability();

    let mut valid_grantee_table = CapabilityTable::new_for_task(crate::task::TaskId(10), 4);
    let valid_slot = valid_grantee_table.insert(derived_cap.clone()).expect("Insert into grantee table");
    assert!(valid_grantee_table.verify_object(valid_slot, CapabilityType::IpcSend, Rights::WRITE, 42).is_ok());

    let mut rogue_task_table = CapabilityTable::new_for_task(crate::task::TaskId(99), 4);
    let rogue_slot = rogue_task_table.insert(derived_cap).expect("Insert into rogue table");
    assert_eq!(
        rogue_task_table.verify_object(rogue_slot, CapabilityType::IpcSend, Rights::WRITE, 42),
        Err(CapError::TargetMismatch)
    );
    crate::serial_println!("[TEST] Capability Adversarial: Cross-Process Use Rejected [PASSED]");

    // 8. Adversarial Test 7: Capability Delegation Escalation Attack
    let read_only_parent = Capability {
        id: CapabilityId(20),
        cap_type: CapabilityType::FileSystemRead,
        rights: Rights::READ | Rights::GRANT,
        object_id: 0,
    };
    let escalation_attempt = delegation::DelegatedLease::new(
        delegation::allocate_lease_id(),
        &read_only_parent,
        crate::task::TaskId(1),
        crate::task::TaskId(2),
        Rights::READ | Rights::WRITE, // Illegally requesting unheld WRITE right
        1,
        100,
        current_ticks,
    );
    assert_eq!(escalation_attempt, Err(CapError::InsufficientRights));
    crate::serial_println!("[TEST] Capability Adversarial: Delegation Escalation Rejected [PASSED]");

    // 9. Adversarial Test 8: Delegated Quota Exhaustion Attack
    let single_use_lease = delegation::DelegatedLease::new(
        delegation::allocate_lease_id(),
        &parent_cap,
        crate::task::TaskId(1),
        crate::task::TaskId(10),
        Rights::WRITE,
        1, // exactly 1 invocation
        500,
        current_ticks,
    ).expect("Single use lease creation");
    delegation::register_lease(single_use_lease.clone());
    let single_cap = single_use_lease.to_capability();
    let mut quota_table = CapabilityTable::new_for_task(crate::task::TaskId(10), 2);
    let q_slot = quota_table.insert(single_cap).expect("Install single use cap");
    assert!(quota_table.verify_object(q_slot, CapabilityType::IpcSend, Rights::WRITE, 42).is_ok());
    assert_eq!(
        quota_table.verify_object(q_slot, CapabilityType::IpcSend, Rights::WRITE, 42),
        Err(CapError::InvalidSlot)
    );
    crate::serial_println!("[TEST] Capability Adversarial: Quota Exhaustion Enforced [PASSED]");

    // 10. Adversarial Test 9: Revocation Must Reach Every Copy Of The Capability
    //
    // Clearing a slot is not enforcement. The same capability installed in a
    // second table is a separate copy of the same authority, and a copy handed
    // out in-band is a third. If any of them still authorizes after the
    // revocation, the process retained authority it was never meant to keep.
    let revokable_id = CapabilityId(0x00C0_FFEE_0001);
    let revokable = Capability {
        id: revokable_id,
        cap_type: CapabilityType::NetworkSend,
        rights: Rights::WRITE,
        object_id: 42,
    };
    let mut primary_table = CapabilityTable::new_for_task(crate::task::TaskId(120), 4);
    let mut copied_table = CapabilityTable::new_for_task(crate::task::TaskId(121), 4);
    let primary_slot = primary_table
        .insert(revokable.clone())
        .expect("insert into primary table");
    let copied_slot = copied_table.insert(revokable).expect("insert into copied table");
    assert!(primary_slot < primary_table.capacity());
    assert!(copied_table.verify_object(copied_slot, CapabilityType::NetworkSend, Rights::WRITE, 42).is_ok());

    assert!(primary_table.revoke_by_id(revokable_id));
    assert_eq!(
        copied_table.verify_object(copied_slot, CapabilityType::NetworkSend, Rights::WRITE, 42),
        Err(CapError::RevokedHandle),
        "A retained copy of a revoked capability must not authorize"
    );
    assert!(!copied_table.authorize_object(CapabilityType::NetworkSend, Rights::WRITE, 42));
    assert!(!copied_table.has_capability(CapabilityType::NetworkSend, Rights::WRITE));
    assert_eq!(copied_table.find_slot(CapabilityType::NetworkSend, Rights::WRITE), None);
    crate::serial_println!("[TEST] Capability Adversarial: Stale Capability Copy Rejected Post-Revocation [PASSED]");

    // 11. Adversarial Test 10: Revoking A Source Must Kill Its Delegated Leases
    let source_id = CapabilityId(0x00C0_FFEE_0002);
    let source = Capability {
        id: source_id,
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE | Rights::GRANT,
        object_id: 42,
    };
    let mut grantor_table = CapabilityTable::new_for_task(crate::task::TaskId(122), 4);
    grantor_table.insert(source.clone()).expect("insert source capability");

    let derived_lease = DelegatedLease::new(
        delegation::allocate_lease_id(),
        &source,
        crate::task::TaskId(122),
        crate::task::TaskId(123),
        Rights::WRITE,
        4,
        5000,
        crate::interrupts::get_system_ticks(),
    ).expect("delegation must succeed");
    delegation::register_lease(derived_lease.clone());
    let derived_id = derived_lease.to_capability().id;
    let mut grantee_table = CapabilityTable::new_for_task(crate::task::TaskId(123), 4);
    let grantee_slot = grantee_table
        .insert(derived_lease.to_capability())
        .expect("insert derived capability");
    assert!(grantee_table
        .verify_object(grantee_slot, CapabilityType::IpcSend, Rights::WRITE, 42)
        .is_ok());

    assert!(grantor_table.revoke_by_id(source_id));
    assert!(
        revocation::is_revoked(derived_id),
        "a capability derived from a revoked source must itself be revoked"
    );
    assert_eq!(
        grantee_table.verify_object(grantee_slot, CapabilityType::IpcSend, Rights::WRITE, 42),
        Err(CapError::RevokedHandle),
        "A delegated capability must lose its authority when its source is revoked"
    );
    assert!(!delegation::is_lease_active(derived_lease.lease_id, crate::interrupts::get_system_ticks()));
    crate::serial_println!("[TEST] Capability Adversarial: Delegated Authority Dies With Its Source [PASSED]");

    // 12. Adversarial Test 11: A Permission Revocation Ends The Authority Even If
    // The Table Cleanup Never Runs. The consent record alone is not enforcement.
    {
        use crate::capability::permission::{SensitivePermission, PERMISSION_MANAGER};
        let victim = crate::task::TaskId(124);
        let permission = SensitivePermission::CameraCapture;
        let mut pm = PERMISSION_MANAGER.lock();
        let (req_id, _) = pm.request_consent(victim, None, "adversarial.app", permission, false, 0);
        assert_eq!(pm.resolve_consent(req_id, ConsentDecision::Granted).map(|r| r.decision), Some(ConsentDecision::Granted));

        let mut victim_table = CapabilityTable::new_for_task(victim, 4);
        let minted = victim_table
            .insert(permission.to_capability(victim))
            .expect("insert minted capability");
        let minted_id = permission.capability_id(victim);
        assert!(
            !revocation::is_revoked(minted_id),
            "a freshly granted permission must not already be revoked"
        );
        assert!(
            victim_table
                .verify_object(minted, CapabilityType::HardwarePortIo, Rights::READ, 0xCA00)
                .is_ok(),
            "a freshly minted, unrevoked permission must verify against its own type/object, \
             got {:?} for minted_id {:?}",
            victim_table.verify_object(minted, CapabilityType::HardwarePortIo, Rights::READ, 0xCA00).err(),
            minted_id
        );

        assert!(pm.revoke_permission(victim, permission));
        // Deliberately do not touch victim_table: this is the stale copy.
        assert_eq!(
            victim_table.verify_object(minted, CapabilityType::HardwarePortIo, Rights::READ, 0xCA00),
            Err(CapError::RevokedHandle),
            "A permission revocation must end the authority in the task's own table"
        );
        assert!(!pm.has_permission(victim, permission));
        drop(pm);
    }
    crate::serial_println!("[TEST] Capability Adversarial: Consent Revocation Ends Minted Authority [PASSED]");

    // 13. Adversarial Test 12: A One-Time Grant Ends At First Use
    {
        use crate::capability::permission::{SensitivePermission, PERMISSION_MANAGER};
        let victim = crate::task::TaskId(125);
        let permission = SensitivePermission::RtcClock;
        let mut pm = PERMISSION_MANAGER.lock();
        let (req_id, _) = pm.request_consent(victim, None, "onetime.app", permission, false, 0);
        pm.resolve_consent(req_id, ConsentDecision::GrantedOnce);
        let mut victim_table = CapabilityTable::new_for_task(victim, 4);
        let minted = victim_table
            .insert(permission.to_capability(victim))
            .expect("insert minted capability");
        let before = victim_table
            .verify_object(minted, CapabilityType::TimerTickRead, Rights::READ, 0x70)
            .is_ok();
        assert!(before);
        assert!(pm.consume_one_time_permission(victim, permission));
        assert_eq!(
            victim_table.verify_object(minted, CapabilityType::TimerTickRead, Rights::READ, 0x70),
            Err(CapError::RevokedHandle),
            "A consumed one-time grant must not leave its capability usable"
        );
        drop(pm);
    }
    crate::serial_println!("[TEST] Capability Adversarial: One-Time Grant Single-Use Enforced [PASSED]");

    // 14. Adversarial Test 13: Task Exit Leaves No Usable Authority Behind
    {
        let exiting = crate::task::TaskId(126);
        let exit_id = CapabilityId(0x00C0_FFEE_0003);
        let mut exiting_table = CapabilityTable::new_for_task(exiting, 4);
        let slot = exiting_table
            .insert(Capability {
                id: exit_id,
                cap_type: CapabilityType::StorageRawBlock,
                rights: Rights::READ | Rights::INVOKE,
                object_id: 0,
            })
            .expect("insert capability");
        assert!(exiting_table
            .verify_object(slot, CapabilityType::StorageRawBlock, Rights::INVOKE, 0)
            .is_ok());

        // The scheduler drops the table; the registry must be told.
        assert_eq!(exiting_table.revoke_all(), 1);
        cleanup_task(exiting);
        assert!(revocation::is_revoked(exit_id));
        assert_eq!(exiting_table.count(), 0);
        assert!(exiting_table.validate_invariants());
        assert!(!exiting_table.authorize_object(CapabilityType::StorageRawBlock, Rights::INVOKE, 0));
    }
    crate::serial_println!("[TEST] Capability Adversarial: Task Exit Releases All Authority [PASSED]");

    // 15. Adversarial Test 14: Per-Capability Access Accounting Telemetry
    {
        let audit_task = crate::task::TaskId(127);
        let mut audit_table = CapabilityTable::new_for_task(audit_task, 2);
        let slot = audit_table
            .insert(Capability {
                id: CapabilityId(0x00C0_FFEE_0004),
                cap_type: CapabilityType::RealtimeClockRead,
                rights: Rights::READ,
                object_id: 0,
            })
            .expect("insert capability");

        let stats0 = audit_table.access_stats(slot).expect("stats slot 0");
        assert_eq!(stats0.0, 0, "Initial access_count must be 0");

        let _ = audit_table.get(slot);
        let stats1 = audit_table.access_stats(slot).expect("stats slot 0");
        assert_eq!(stats1.0, 1, "access_count must increment after get()");

        let _ = audit_table.verify(slot, CapabilityType::RealtimeClockRead, Rights::READ);
        let stats2 = audit_table.access_stats(slot).expect("stats slot 0");
        assert_eq!(stats2.0, 2, "access_count must increment after verify()");
    }
    crate::serial_println!("[TEST] Capability Adversarial: Per-Capability Access Accounting Verified [PASSED]");

    // 16. Adversarial Test 15: Deterministic Capability Slot Discovery
    {
        let lookup_task = crate::task::TaskId(128);
        let mut table = CapabilityTable::new_for_task(lookup_task, 4);
        let slot_fs = table.insert(Capability {
            id: CapabilityId(0x00C0_FFEE_0010),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ,
            object_id: 0,
        }).expect("insert fs");
        let slot_ipc = table.insert(Capability {
            id: CapabilityId(0x00C0_FFEE_0011),
            cap_type: CapabilityType::IpcSend,
            rights: Rights::WRITE,
            object_id: 0x5555,
        }).expect("insert ipc");

        assert_eq!(table.find_slot_object(CapabilityType::FileSystemRead, Rights::NONE, 0), Some(slot_fs));
        assert_eq!(table.find_slot_object(CapabilityType::IpcSend, Rights::NONE, 0x5555), Some(slot_ipc));
        assert_eq!(table.find_slot_object(CapabilityType::IpcSend, Rights::NONE, 0x9999), None);
        assert_eq!(table.find_slot_object(CapabilityType::NetworkSocket, Rights::NONE, 0), None);
    }
    crate::serial_println!("[TEST] Capability Adversarial: Deterministic Slot Discovery Verified [PASSED]");

    crate::serial_println!("[TEST] Zero-Trust Capability Invariants: 100% Attested & Enforced.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_type_raw_encoding_roundtrips() {
        for val in [
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 24, 25, 26, 27, 28, 29, 30,
            31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44,
        ] {
            let cap_type = CapabilityType::from_raw(val).expect("valid capability type");
            assert_eq!(cap_type.to_raw(), val);
        }
        assert_eq!(CapabilityType::from_raw(0), None);
        for invalid in [19, 20, 21, 22, 23, 999] {
            assert_eq!(CapabilityType::from_raw(invalid), None);
        }
        assert_eq!(CapabilityType::MemoryHeap.as_str(), "memory.heap");
        assert_eq!(CapabilityType::ProcessThreads.as_str(), "process.threads");
        assert_eq!(CapabilityType::from_name("memory.heap"), Some(CapabilityType::MemoryHeap));
        assert_eq!(CapabilityType::from_name("process.threads"), Some(CapabilityType::ProcessThreads));
        // 38 is the entropy read: it is absent from the manifest ladder, so it
        // round-trips here and is still refused by package verification.
        assert_eq!(CapabilityType::CryptoEntropyRead.as_str(), "crypto.entropy");
        assert_eq!(CapabilityType::from_name("crypto.entropy"), Some(CapabilityType::CryptoEntropyRead));
        // 40 is the resource discovery: it is declarable as manifest id 40, so
        // it round-trips here and is minted from a manifest as well.
        assert_eq!(CapabilityType::AiResourceDiscovery.as_str(), "ai.resource_discovery");
        assert_eq!(CapabilityType::from_name("ai.resource_discovery"), Some(CapabilityType::AiResourceDiscovery));
        // 44 is the kernel-only model-artifact lifecycle authority. It has a
        // stable raw id and name, but the manifest ladder never reaches it.
        assert_eq!(CapabilityType::ModelArtifactLifecycle.as_str(), "model.artifact_lifecycle");
        assert_eq!(
            CapabilityType::from_name("model.artifact_lifecycle"),
            Some(CapabilityType::ModelArtifactLifecycle)
        );
    }

    #[test]
    fn find_slot_object_discovers_unrevoked_capabilities_and_records_telemetry() {
        let task_id = crate::task::TaskId(42);
        let mut table = CapabilityTable::new_for_task(task_id, 4);
        let s0 = table.insert(Capability {
            id: CapabilityId(0x1000),
            cap_type: CapabilityType::SerialOutput,
            rights: Rights::WRITE,
            object_id: 0,
        }).unwrap();
        let s1 = table.insert(Capability {
            id: CapabilityId(0x1001),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ,
            object_id: 0x1234,
        }).unwrap();

        assert_eq!(table.find_slot_object(CapabilityType::SerialOutput, Rights::NONE, 0), Some(s0));
        assert_eq!(table.find_slot_object(CapabilityType::FileSystemRead, Rights::NONE, 0x1234), Some(s1));
        assert_eq!(table.find_slot_object(CapabilityType::FileSystemRead, Rights::NONE, 0), Some(s1)); // 0 matches any object
        assert_eq!(table.find_slot_object(CapabilityType::FileSystemRead, Rights::NONE, 0x9999), None); // Mismatched object
        assert_eq!(table.find_slot_object(CapabilityType::NetworkSocket, Rights::NONE, 0), None);

        // Access telemetry incremented on discovery
        let (count, _) = table.access_stats(s0).unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn handle_lookup_names_the_grant_and_goes_stale_after_revocation() {
        // WHY: the PCM stream calls take an explicit handle rather than
        // authorising by type, so the handle must be the caller's own slot and
        // generation, and must stop verifying the moment the grant is revoked.
        let mut table = CapabilityTable::new_for_task(crate::task::TaskId(99), 2);
        let slot = table.insert(Capability {
            id: CapabilityId(0x3000),
            cap_type: CapabilityType::AudioStream,
            rights: Rights::READ | Rights::WRITE,
            object_id: 0,
        }).expect("insert AudioStream");

        let handle = table
            .find_handle_object(CapabilityType::AudioStream, Rights::WRITE, 0)
            .expect("handle for the held grant");
        assert_eq!(handle, CapHandle::new(slot as u32, 1));
        assert!(table
            .verify_handle(handle, CapabilityType::AudioStream, Rights::WRITE)
            .is_ok());
        // A different capability type must not satisfy the same handle.
        assert!(table
            .verify_handle(handle, CapabilityType::FileSystemRead, Rights::READ)
            .is_err());

        table.revoke_handle(handle).expect("revoke");
        assert_eq!(
            table.find_handle_object(CapabilityType::AudioStream, Rights::WRITE, 0),
            None
        );
        assert!(table
            .verify_handle(handle, CapabilityType::AudioStream, Rights::WRITE)
            .is_err());
    }

    #[test]
    fn surface_capture_is_its_own_authority() {
        // WHY this test exists: reading another task's surface answers the
        // question "may this task see another app's screen?", and the answer
        // has to be a capability decision. The display service's framebuffer
        // authority must not answer it, or every client of the display
        // service would be a screen reader.
        let task_id = crate::task::TaskId(7);
        let mut table = CapabilityTable::new_for_task(task_id, 2);
        table.insert(Capability {
            id: CapabilityId(0x2000),
            cap_type: CapabilityType::FrameBufferDirect,
            rights: Rights::READ | Rights::WRITE,
            object_id: 1,
        }).expect("insert framebuffer capability");
        assert!(
            !table.authorize_capability(CapabilityType::SurfaceCapture, Rights::READ),
            "display authority must not authorise reading another task's surface"
        );

        table.insert(Capability {
            id: CapabilityId(0x2001),
            cap_type: CapabilityType::SurfaceCapture,
            rights: Rights::READ,
            object_id: 0,
        }).expect("insert capture capability");
        assert!(
            table.authorize_capability(CapabilityType::SurfaceCapture, Rights::READ),
            "the capture capability has to authorise the capture"
        );
        assert_eq!(CapabilityType::SurfaceCapture.to_raw(), 27);
    }

    #[test]
    fn delegated_lease_has_capability_and_quota_enforcement() {
        let task_id = crate::task::TaskId(10);
        let parent_cap = Capability {
            id: CapabilityId(500),
            cap_type: CapabilityType::NetworkSend,
            rights: Rights::WRITE.union(Rights::GRANT),
            object_id: 0,
        };
        let current_ticks = crate::interrupts::get_system_ticks();

        // 1. Valid lease with 2 invocations for 100 ticks
        let lease = delegation::DelegatedLease::new(
            5001,
            &parent_cap,
            crate::task::TaskId(1),
            task_id,
            Rights::WRITE,
            2,
            100,
            current_ticks,
        ).expect("create lease");
        delegation::register_lease(lease.clone());

        let mut table = CapabilityTable::new_for_task(task_id, 2);
        table.insert(lease.to_capability()).expect("insert lease");

        // Inspecting capability returns true
        assert!(table.has_capability(CapabilityType::NetworkSend, Rights::WRITE));
        // Wrong rights or type returns false
        assert!(!table.has_capability(CapabilityType::NetworkSend, Rights::READ));
        assert!(!table.has_capability(CapabilityType::NetworkReceive, Rights::WRITE));

        // Unauthorized caller task returns false
        let mut rogue_table = CapabilityTable::new_for_task(crate::task::TaskId(99), 2);
        rogue_table.insert(lease.to_capability()).expect("insert rogue");
        assert!(!rogue_table.has_capability(CapabilityType::NetworkSend, Rights::WRITE));

        // Authorize invocation 1 consumes 1 quota
        assert!(table.authorize_capability(CapabilityType::NetworkSend, Rights::WRITE));
        // Inspection still succeeds while quota / lease is active
        assert!(table.has_capability(CapabilityType::NetworkSend, Rights::WRITE));

        // Authorize invocation 2 consumes remaining quota
        assert!(table.authorize_capability(CapabilityType::NetworkSend, Rights::WRITE));

        // Quota is exhausted (0 remaining), so further authorization must fail
        assert!(!table.authorize_capability(CapabilityType::NetworkSend, Rights::WRITE));

        // Revoking lease makes has_capability fail
        let lease2 = delegation::DelegatedLease::new(
            5002,
            &parent_cap,
            crate::task::TaskId(1),
            task_id,
            Rights::WRITE,
            5,
            100,
            current_ticks,
        ).expect("create lease 2");
        delegation::register_lease(lease2.clone());
        let mut table2 = CapabilityTable::new_for_task(task_id, 2);
        table2.insert(lease2.to_capability()).expect("insert lease 2");
        assert!(table2.has_capability(CapabilityType::NetworkSend, Rights::WRITE));
        delegation::revoke_lease(5002);
        assert!(!table2.has_capability(CapabilityType::NetworkSend, Rights::WRITE));
        assert!(!table2.authorize_capability(CapabilityType::NetworkSend, Rights::WRITE));
    }

    #[test]
    fn test_two_phase_capability_reservation() {
        let mut table = CapabilityTable::new(2);

        // 1. Reserve first slot
        let token0 = table.reserve_slot().expect("reserve slot 0");
        assert_eq!(token0.slot(), 0);
        assert!(table.is_slot_reserved(0));

        // 2. Insert into next slot should pick slot 1, not slot 0
        let cap1 = Capability {
            id: CapabilityId(9001),
            cap_type: CapabilityType::SerialOutput,
            rights: Rights::WRITE,
            object_id: 0,
        };
        let slot1 = table.insert(cap1).expect("insert into free slot");
        assert_eq!(slot1, 1);

        // 3. Table is now full (slot 0 reserved, slot 1 occupied)
        let cap_extra = Capability {
            id: CapabilityId(9002),
            cap_type: CapabilityType::TimerTickRead,
            rights: Rights::READ,
            object_id: 0,
        };
        assert_eq!(table.insert(cap_extra.clone()), Err(CapError::TableFull));
        assert_eq!(table.reserve_slot(), Err(CapError::TableFull));

        // 4. Release reservation on slot 0
        table.release_reserved_slot(token0).expect("release reserved slot");
        assert!(!table.is_slot_reserved(0));

        // 5. Reserve again and commit capability
        let re_reserved = table.reserve_slot().expect("re-reserve slot 0");
        assert_eq!(re_reserved.slot(), 0);
        assert_ne!(re_reserved.reservation_id(), token0.reservation_id());
        let handle = table.commit_reserved_slot(re_reserved, cap_extra).expect("commit capability");
        assert_eq!(handle.slot(), 0);
        assert!(!table.is_slot_reserved(0));

        // 6. Access committed capability
        let retrieved = table.get_by_handle(handle).expect("retrieve committed capability");
        assert_eq!(retrieved.id, CapabilityId(9002));
        assert_eq!(retrieved.cap_type, CapabilityType::TimerTickRead);
    }

    #[test]
    fn test_stale_reservation_commit_and_release_adversarial() {
        let mut table = CapabilityTable::new(2);

        // Caller A reserves slot 0
        let token_a = table.reserve_slot().expect("caller A reserves slot 0");
        assert_eq!(token_a.slot(), 0);

        // Caller A releases slot 0
        table.release_reserved_slot(token_a).expect("caller A releases slot 0");

        // Caller B reserves slot 0
        let token_b = table.reserve_slot().expect("caller B reserves slot 0");
        assert_eq!(token_b.slot(), 0);
        assert_ne!(token_a.reservation_id(), token_b.reservation_id());

        let rogue_cap = Capability {
            id: CapabilityId(9099),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE.union(Rights::ADMIN),
            object_id: 0,
        };

        // Adversarial scenario 1: Caller A attempts to commit using stale token_a
        let stale_commit = table.commit_reserved_slot(token_a, rogue_cap.clone());
        assert_eq!(stale_commit, Err(CapError::StaleReservation));

        // Caller B's reservation must remain intact and valid
        assert!(table.is_slot_reserved(0));

        // Adversarial scenario 2: Caller A attempts to release using stale token_a
        let stale_release = table.release_reserved_slot(token_a);
        assert_eq!(stale_release, Err(CapError::StaleReservation));
        assert!(table.is_slot_reserved(0));

        // Legitimate commit by Caller B succeeds
        let legitimate_cap = Capability {
            id: CapabilityId(9100),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ,
            object_id: 0,
        };
        let handle_b = table.commit_reserved_slot(token_b, legitimate_cap).expect("legitimate commit");
        assert_eq!(handle_b.slot(), 0);

        // Once committed, token_b cannot be committed again
        assert_eq!(table.commit_reserved_slot(token_b, rogue_cap), Err(CapError::StaleReservation));
    }

    #[test]
    fn test_double_commit_and_release_adversarial() {
        let mut table = CapabilityTable::new(2);
        let token = table.reserve_slot().expect("reserve");

        let cap1 = Capability {
            id: CapabilityId(9001),
            cap_type: CapabilityType::SerialOutput,
            rights: Rights::WRITE,
            object_id: 0,
        };
        let cap2 = Capability {
            id: CapabilityId(9002),
            cap_type: CapabilityType::SerialOutput,
            rights: Rights::WRITE,
            object_id: 0,
        };

        // First commit succeeds
        let _handle = table.commit_reserved_slot(token, cap1).expect("first commit succeeds");

        // Second commit must fail with StaleReservation
        let double_commit = table.commit_reserved_slot(token, cap2);
        assert_eq!(double_commit, Err(CapError::StaleReservation));

        // Attempting to release an already-committed reservation token must fail
        assert_eq!(table.release_reserved_slot(token), Err(CapError::StaleReservation));

        // Release twice test on slot 1
        let token2 = table.reserve_slot().expect("reserve slot 1");
        assert_eq!(table.release_reserved_slot(token2), Ok(()));
        assert_eq!(table.release_reserved_slot(token2), Err(CapError::StaleReservation));
    }

    #[test]
    fn test_multi_slot_reservation_transaction_rollback() {
        let mut table = CapabilityTable::new(3);

        // Occupy 1 slot with a capability
        let cap0 = Capability {
            id: CapabilityId(1111),
            cap_type: CapabilityType::SerialOutput,
            rights: Rights::WRITE,
            object_id: 0,
        };
        table.insert(cap0).expect("insert slot 0");

        // Attempting to reserve 3 slots when only 2 are free must fail and roll back all reservations
        let result = table.reserve_slots(3);
        assert_eq!(result, Err(CapError::TableFull));

        // Verify that neither slot 1 nor slot 2 was left in a reserved state
        assert!(!table.is_slot_reserved(1));
        assert!(!table.is_slot_reserved(2));

        // Transactional reservation of 2 slots succeeds
        let tokens = table.reserve_slots(2).expect("reserve 2 slots succeeds");
        assert_eq!(tokens.len(), 2);
        assert!(table.is_slot_reserved(1));
        assert!(table.is_slot_reserved(2));

        // Releasing both tokens succeeds
        for t in tokens {
            assert_eq!(table.release_reserved_slot(t), Ok(()));
        }
        assert!(!table.is_slot_reserved(1));
        assert!(!table.is_slot_reserved(2));
    }

    #[test]
    fn test_reservation_cleared_by_revocation() {
        let mut table = CapabilityTable::new(2);
        let token = table.reserve_slot().expect("reserve slot 0");
        assert!(table.is_slot_reserved(0));

        // revoke_all should vacate reserved slots and advance reservation_id
        let _ = table.revoke_all();
        assert!(!table.is_slot_reserved(0));

        // The old reservation token must now fail to commit or release
        let cap = Capability {
            id: CapabilityId(1234),
            cap_type: CapabilityType::IpcSend,
            rights: Rights::WRITE,
            object_id: 0,
        };
        assert_eq!(table.commit_reserved_slot(token, cap), Err(CapError::StaleReservation));
        assert_eq!(table.release_reserved_slot(token), Err(CapError::StaleReservation));
    }

    #[test]
    fn test_reservation_counter_exhaustion() {
        let mut table = CapabilityTable::new(1);
        table.slots[0].reservation_id = u32::MAX;

        // Counter exhaustion must return Err(CapError::GenerationExhausted) rather than wrapping silently
        let res = table.reserve_slot();
        assert_eq!(res, Err(CapError::GenerationExhausted));
        assert!(!table.is_slot_reserved(0));
    }

    /// WHY this test exists: the cumulative per-task bound on capability
    /// holdings is this table's fixed capacity, and every mint shape must fail
    /// closed at the bound without leaving partial state behind. The spawn
    /// ladder sizes tables against exactly this bound (`task::user`: 8..=24
    /// for the built-ins, `ids.len()` for a RAPP manifest, `policy.len()` for
    /// a service), so a refusal here that consumed a slot or displaced a held
    /// capability would brick a legitimate task.
    #[test]
    fn cumulative_mints_are_bounded_by_table_capacity() {
        const CAP: usize = 8;
        let mut table = CapabilityTable::new_for_task(crate::task::TaskId(700), CAP);

        // Mint up to the bound: every insert succeeds and takes its own slot.
        for i in 0..CAP {
            let slot = table
                .insert(Capability {
                    id: CapabilityId(0x6000 + i as u64),
                    cap_type: CapabilityType::TimerTickRead,
                    rights: Rights::READ,
                    object_id: 0,
                })
                .expect("an insert below the bound must succeed");
            assert_eq!(slot, i);
        }
        assert_eq!(table.count(), CAP);

        // At bound+1, every mint shape is refused with the table's own error.
        assert_eq!(
            table.insert(Capability {
                id: CapabilityId(0x6100),
                cap_type: CapabilityType::SerialOutput,
                rights: Rights::WRITE,
                object_id: 0,
            }),
            Err(CapError::TableFull)
        );
        assert_eq!(
            table.insert_handle(Capability {
                id: CapabilityId(0x6101),
                cap_type: CapabilityType::SerialOutput,
                rights: Rights::WRITE,
                object_id: 0,
            }),
            Err(CapError::TableFull)
        );
        assert_eq!(table.reserve_slot(), Err(CapError::TableFull));

        // The refusal left no partial state: the count is unchanged, no slot
        // became reserved, and every held capability still authorizes.
        assert_eq!(table.count(), CAP);
        for slot in 0..CAP {
            assert!(!table.is_slot_reserved(slot));
            assert!(table
                .verify(slot, CapabilityType::TimerTickRead, Rights::READ)
                .is_ok());
        }

        // The bound is on simultaneous holdings, not lifetime mints: a freed
        // slot admits exactly one more.
        table.revoke(0).expect("revoke a held capability");
        assert_eq!(table.count(), CAP - 1);
        assert_eq!(
            table.insert(Capability {
                id: CapabilityId(0x6102),
                cap_type: CapabilityType::SerialOutput,
                rights: Rights::WRITE,
                object_id: 0,
            }),
            Ok(0),
            "a revoked slot is free again"
        );
        assert_eq!(table.count(), CAP);
    }

    /// WHY this test exists: a delegated-lease holding occupies a table slot
    /// like any other capability, so the per-task bound cannot be accumulated
    /// around by holding leases. The fixture is the exact shape
    /// `sys_cap_delegate` installs -- a lease derived from a GRANT-bearing
    /// parent, registered, then inserted into the grantee's table -- so the
    /// proof covers the real transfer-accept path's holdings, not a
    /// look-alike. The over-bound lease is refused at the table insert and
    /// never reaches the registry: the refusal leaves no partial state on
    /// either side.
    #[test]
    fn delegated_lease_holdings_count_against_the_same_bound() {
        use crate::capability::delegation::{allocate_lease_id, register_lease, DELEGATION_REGISTRY};

        const CAP: usize = 4;
        let grantee = crate::task::TaskId(710);
        let mut table = CapabilityTable::new_for_task(grantee, CAP);
        let parent = Capability {
            id: CapabilityId(0x6200),
            cap_type: CapabilityType::IpcSend,
            rights: Rights::WRITE.union(Rights::GRANT),
            object_id: 42,
        };
        let now = crate::interrupts::get_system_ticks();

        let mut lease_ids: Vec<u64> = Vec::new();
        for i in 0..CAP {
            let lease = DelegatedLease::new(
                allocate_lease_id(),
                &parent,
                crate::task::TaskId(711),
                grantee,
                Rights::WRITE,
                2,
                10_000,
                now,
            )
            .expect("a lease derived from a GRANT-bearing parent");
            lease_ids.push(lease.lease_id);
            let derived = lease.to_capability();
            assert!(
                register_lease(lease),
                "the lease fixture must register; the global registry is only \
                 full if a concurrent case filled it (see net's single_use_send_lease)"
            );
            let slot = table
                .insert(derived)
                .expect("a lease holding below the bound must occupy a slot");
            assert_eq!(slot, i);
        }
        assert_eq!(table.count(), CAP, "every lease holding occupies a slot");

        // An installed lease is live authority, not an opaque slot.
        assert!(table
            .verify_object(0, CapabilityType::IpcSend, Rights::WRITE, 42)
            .is_ok());

        // At bound+1 both mint shapes are refused, and neither the table nor
        // the registry moves: the over-bound lease is never registered, and no
        // held lease is displaced.
        let over_lease = DelegatedLease::new(
            allocate_lease_id(),
            &parent,
            crate::task::TaskId(711),
            grantee,
            Rights::WRITE,
            1,
            10_000,
            now,
        )
        .expect("over-bound lease fixture");
        let over_id = over_lease.lease_id;
        assert_eq!(table.insert(over_lease.to_capability()), Err(CapError::TableFull));
        assert_eq!(
            table.insert(Capability {
                id: CapabilityId(0x6201),
                cap_type: CapabilityType::SerialOutput,
                rights: Rights::WRITE,
                object_id: 0,
            }),
            Err(CapError::TableFull)
        );
        assert!(
            !DELEGATION_REGISTRY.lock().iter().any(|l| l.lease_id == over_id),
            "a lease whose table insert was refused must not reach the registry"
        );
        assert_eq!(table.count(), CAP);
        for slot in 0..CAP {
            assert!(table.raw_slot(slot).is_some(), "a refused mint must not displace a held lease");
        }

        // Retire only this case's leases, never another case's authority.
        DELEGATION_REGISTRY.lock().retain(|l| !lease_ids.contains(&l.lease_id));
    }

    /// WHY this test exists: the cumulative bound must never brick a
    /// legitimate spawn. Every table the spawn funnels build is sized to its
    /// own legitimate grant set, and this pins that the largest legitimate
    /// shapes -- PID 1's built-in grants, the agent manager's exactly-sixteen
    /// grants, and the full declarable RAPP ladder -- install completely into
    /// the tables the funnel sizes for them. Each table is re-keyed exactly as
    /// `spawn_user_process_inner` re-keys every table before scheduling, so
    /// the assertions are independent of the revocation state other cases
    /// published into the kernel-wide set.
    #[test]
    fn spawn_ladder_sized_tables_fit_their_legitimate_grants() {
        // PID 1's shape: `spawn_user_init` builds a 24-slot table and inserts
        // its eleven grants.
        let mut pid1 = CapabilityTable::new(24);
        let pid1_grants = [
            (CapabilityType::SerialOutput, Rights::WRITE, 0u64),
            (CapabilityType::IpcSend, Rights::WRITE, 9),
            (CapabilityType::TimerTickRead, Rights::READ, 0),
            (
                CapabilityType::FileSystemWrite,
                Rights::READ.union(Rights::WRITE).union(Rights::GRANT),
                0,
            ),
            (CapabilityType::NetworkSocket, Rights::WRITE, 0),
            (CapabilityType::NetworkSend, Rights::WRITE, 0),
            (CapabilityType::ShmProducer, Rights::WRITE, 0),
            (CapabilityType::ShmConsumer, Rights::READ, 0),
            (
                CapabilityType::SystemControl,
                Rights::INVOKE,
                crate::syscall::SERVICE_MANAGER_OBJECT,
            ),
            (CapabilityType::EventPoll, Rights::READ.union(Rights::INVOKE), 0),
            (CapabilityType::IpcReceive, Rights::READ, 0),
        ];
        for (i, (cap_type, rights, object_id)) in pid1_grants.iter().enumerate() {
            pid1
                .insert(Capability {
                    id: CapabilityId(901 + i as u64),
                    cap_type: *cap_type,
                    rights: *rights,
                    object_id: *object_id,
                })
                .expect("a PID1-shaped insert must fit the 24-slot table");
        }
        assert_eq!(pid1.rekey_all(), pid1_grants.len());
        assert_eq!(pid1.count(), pid1_grants.len());
        assert!(pid1
            .find_slot(CapabilityType::SystemControl, Rights::INVOKE)
            .is_some());

        // The agent manager's shape: the spawn-site comment pins fifteen
        // unconditional grants plus the conditional AgentTask grant as
        // "exactly the sixteen slots" -- a sixteen-slot table holds sixteen.
        let mut agent_manager = CapabilityTable::new(16);
        for i in 0..16u64 {
            agent_manager
                .insert(Capability {
                    id: CapabilityId(0x6300 + i),
                    cap_type: CapabilityType::TimerTickRead,
                    rights: Rights::READ,
                    object_id: 0,
                })
                .expect("the sixteenth grant must fit the sixteen-slot table");
        }
        agent_manager.rekey_all();
        assert_eq!(agent_manager.count(), 16);

        // The full declarable RAPP ladder: every id a signed container may
        // name -- the platform-publisher-gated ids included, with the trust
        // the gate requires -- installs completely into the table the funnel
        // sizes for it (`ids.len().max(1)`), so the bound refuses nothing a
        // legitimate manifest declares.
        const FULL_LADDER: &[u16] = &[
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31, 32, 40, 41, 42,
        ];
        let mut ladder = crate::task::user::capabilities_from_rapp_with_trust(FULL_LADDER, 9, true)
            .expect("the full declarable ladder must install into its sized table");
        assert_eq!(ladder.capacity(), FULL_LADDER.len());
        assert_eq!(ladder.rekey_all(), FULL_LADDER.len());
        assert_eq!(ladder.count(), FULL_LADDER.len(), "every declared capability installed");
        assert!(ladder
            .find_slot(CapabilityType::SerialOutput, Rights::WRITE)
            .is_some());
        assert!(ladder
            .find_slot(CapabilityType::RealtimeClockRead, Rights::READ)
            .is_some());
        assert!(ladder
            .find_slot(CapabilityType::PackageInstall, Rights::WRITE)
            .is_some());
    }
}


