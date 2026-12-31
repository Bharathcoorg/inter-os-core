// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! AArch64 Authoritative Service Registry & Lifecycle Manager
//!
//! Provides the service discovery and supervision state for PID 1 (userspace init).
//! Tracks declared system services and coordinates lifecycle state transitions.

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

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
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ServiceState {
    Stopped = 0,
    Starting = 1,
    Running = 2,
    Degraded = 3,
    Crashed = 4,
    Restarting = 5,
}

impl ServiceState {
    pub const fn from_u8(val: u8) -> Self {
        match val {
            0 => ServiceState::Stopped,
            1 => ServiceState::Starting,
            2 => ServiceState::Running,
            3 => ServiceState::Degraded,
            4 => ServiceState::Crashed,
            5 => ServiceState::Restarting,
            _ => ServiceState::Crashed,
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            ServiceState::Stopped => "stopped",
            ServiceState::Starting => "starting",
            ServiceState::Running => "running",
            ServiceState::Degraded => "degraded",
            ServiceState::Crashed => "crashed",
            ServiceState::Restarting => "restarting",
        }
    }
}

pub const HEARTBEAT_TIMEOUT_TICKS: u64 = 2_000_000_000;
pub const MAX_RESTART_ATTEMPTS: u32 = 5;

/// How long after spawn an exit still counts as "rapid".
///
/// WHY a window and not "any exit": a service that runs healthily for a long
/// time and then crashes once must be recovered immediately, exactly as
/// before. Only an exit that lands within this short window of its own spawn
/// is evidence of a spawn-then-die loop. (The shape this window once guarded
/// against is history: the arch `netd` used to exit at once because no
/// NetSocket existed on arch by design and the socket ABI answered -ENOSYS —
/// G-1 step 3 of the networking parity increment wired the socket-table
/// syscalls 21/23/96 and minted netd its grants, so that condition no longer
/// occurs. The throttle stays: it is correct for real crash loops.)
/// Derived from the heartbeat timeout so both arches keep the same wall-clock
/// meaning (~2s) without restating their timer frequency here.
pub const RAPID_EXIT_WINDOW_TICKS: u64 = HEARTBEAT_TIMEOUT_TICKS / 16;

/// The restart throttle for the `consecutive`-th consecutive rapid
/// post-spawn exit: the same exponential formula the spawn-failure branch of
/// `recover_failed` already uses (`1 << n`, capped at 2^6, scaled by one
/// tenth of the heartbeat timeout), so a crash loop backs off on one curve
/// instead of two.
pub const fn rapid_exit_backoff_ticks(consecutive: u32) -> u64 {
    // WHY an if and not `min`: `Ord::min` is not const-callable on this
    // toolchain, and the cap must hold in const context for the gates below.
    let n = if consecutive > 6 { 6 } else { consecutive };
    (1u64 << n) * (HEARTBEAT_TIMEOUT_TICKS / 10)
}

struct ServiceEntry {
    id: ServiceId,
    name: &'static str,
    state: AtomicU8,
    restart: u8,
    critical: u8,
    generation: AtomicU32,
    last_heartbeat: AtomicU64,
    /// Hardware ticks at which the CURRENT incarnation was spawned. Unlike
    /// `last_heartbeat` this is never refreshed by liveness, so `recover_failed`
    /// can tell an exit that happened moments after spawn (a crash loop) from
    /// one that happened after a healthy run.
    last_start_ticks: AtomicU64,
    /// Consecutive exits observed within [`RAPID_EXIT_WINDOW_TICKS`] of their
    /// own spawn. Drives the restart throttle in `recover_failed`; cleared
    /// when the incarnation proves healthy (a heartbeat after the rapid
    /// window) or when a new manual start resets the accounting. Deliberately
    /// NOT reset by `start_internal`: a crash loop keeps spawning
    /// successfully, and resetting there would defeat the throttle.
    rapid_exits: AtomicU32,
    /// The incarnation generation whose death `recover_failed` has already
    /// classified. Every death is evaluated exactly once, at its true age:
    /// without this guard a death blocked by the backoff window would be
    /// re-observed after the window with an age inflated by the whole wait,
    /// misread as "died after a healthy run", and reset the loop count.
    rapid_counted_gen: AtomicU32,
    /// The backoff deadline whose "in backoff window" refusal was last
    /// printed. PID 1 polls recovery ten times a second, so an unthrottled
    /// log line per refusal would put ten lines a second on the console for
    /// the whole window; one line per deadline keeps the record readable.
    backoff_noticed: AtomicU64,
    failures: AtomicU32,
    pid: AtomicU32,
    restart_count: AtomicU32,
    backoff_ticks: AtomicU64,
}

// 12 core declared services matching userspace/init discovery expectations
static SERVICES: [ServiceEntry; 12] = [
    ServiceEntry {
        id: ServiceId::Display,
        name: "displayd",
        state: AtomicU8::new(0),
        restart: 1,
        critical: 1,
        generation: AtomicU32::new(0),
        last_heartbeat: AtomicU64::new(0),
        last_start_ticks: AtomicU64::new(0),
        rapid_exits: AtomicU32::new(0),
        rapid_counted_gen: AtomicU32::new(0),
        backoff_noticed: AtomicU64::new(0),
        failures: AtomicU32::new(0),
        pid: AtomicU32::new(0),
        restart_count: AtomicU32::new(0),
        backoff_ticks: AtomicU64::new(0),
    },
    ServiceEntry {
        id: ServiceId::Input,
        name: "inputd",
        state: AtomicU8::new(0),
        restart: 1,
        critical: 1,
        generation: AtomicU32::new(0),
        last_heartbeat: AtomicU64::new(0),
        last_start_ticks: AtomicU64::new(0),
        rapid_exits: AtomicU32::new(0),
        rapid_counted_gen: AtomicU32::new(0),
        backoff_noticed: AtomicU64::new(0),
        failures: AtomicU32::new(0),
        pid: AtomicU32::new(0),
        restart_count: AtomicU32::new(0),
        backoff_ticks: AtomicU64::new(0),
    },
    ServiceEntry {
        id: ServiceId::Storage,
        name: "storaged",
        state: AtomicU8::new(0),
        restart: 1,
        critical: 1,
        generation: AtomicU32::new(0),
        last_heartbeat: AtomicU64::new(0),
        last_start_ticks: AtomicU64::new(0),
        rapid_exits: AtomicU32::new(0),
        rapid_counted_gen: AtomicU32::new(0),
        backoff_noticed: AtomicU64::new(0),
        failures: AtomicU32::new(0),
        pid: AtomicU32::new(0),
        restart_count: AtomicU32::new(0),
        backoff_ticks: AtomicU64::new(0),
    },
    ServiceEntry {
        id: ServiceId::Network,
        name: "netd",
        state: AtomicU8::new(0),
        restart: 1,
        critical: 0,
        generation: AtomicU32::new(0),
        last_heartbeat: AtomicU64::new(0),
        last_start_ticks: AtomicU64::new(0),
        rapid_exits: AtomicU32::new(0),
        rapid_counted_gen: AtomicU32::new(0),
        backoff_noticed: AtomicU64::new(0),
        failures: AtomicU32::new(0),
        pid: AtomicU32::new(0),
        restart_count: AtomicU32::new(0),
        backoff_ticks: AtomicU64::new(0),
    },
    ServiceEntry {
        id: ServiceId::Power,
        name: "powerd",
        state: AtomicU8::new(0),
        restart: 1,
        critical: 1,
        generation: AtomicU32::new(0),
        last_heartbeat: AtomicU64::new(0),
        last_start_ticks: AtomicU64::new(0),
        rapid_exits: AtomicU32::new(0),
        rapid_counted_gen: AtomicU32::new(0),
        backoff_noticed: AtomicU64::new(0),
        failures: AtomicU32::new(0),
        pid: AtomicU32::new(0),
        restart_count: AtomicU32::new(0),
        backoff_ticks: AtomicU64::new(0),
    },
    ServiceEntry {
        id: ServiceId::Modem,
        name: "modemd",
        state: AtomicU8::new(0),
        restart: 1,
        critical: 0,
        generation: AtomicU32::new(0),
        last_heartbeat: AtomicU64::new(0),
        last_start_ticks: AtomicU64::new(0),
        rapid_exits: AtomicU32::new(0),
        rapid_counted_gen: AtomicU32::new(0),
        backoff_noticed: AtomicU64::new(0),
        failures: AtomicU32::new(0),
        pid: AtomicU32::new(0),
        restart_count: AtomicU32::new(0),
        backoff_ticks: AtomicU64::new(0),
    },
    ServiceEntry {
        id: ServiceId::Audio,
        name: "audiod",
        state: AtomicU8::new(0),
        restart: 1,
        critical: 0,
        generation: AtomicU32::new(0),
        last_heartbeat: AtomicU64::new(0),
        last_start_ticks: AtomicU64::new(0),
        rapid_exits: AtomicU32::new(0),
        rapid_counted_gen: AtomicU32::new(0),
        backoff_noticed: AtomicU64::new(0),
        failures: AtomicU32::new(0),
        pid: AtomicU32::new(0),
        restart_count: AtomicU32::new(0),
        backoff_ticks: AtomicU64::new(0),
    },
    ServiceEntry {
        id: ServiceId::Camera,
        name: "camerad",
        state: AtomicU8::new(0),
        restart: 1,
        critical: 0,
        generation: AtomicU32::new(0),
        last_heartbeat: AtomicU64::new(0),
        last_start_ticks: AtomicU64::new(0),
        rapid_exits: AtomicU32::new(0),
        rapid_counted_gen: AtomicU32::new(0),
        backoff_noticed: AtomicU64::new(0),
        failures: AtomicU32::new(0),
        pid: AtomicU32::new(0),
        restart_count: AtomicU32::new(0),
        backoff_ticks: AtomicU64::new(0),
    },
    ServiceEntry {
        id: ServiceId::Compositor,
        name: "compositor",
        state: AtomicU8::new(0),
        restart: 1,
        critical: 1,
        generation: AtomicU32::new(0),
        last_heartbeat: AtomicU64::new(0),
        last_start_ticks: AtomicU64::new(0),
        rapid_exits: AtomicU32::new(0),
        rapid_counted_gen: AtomicU32::new(0),
        backoff_noticed: AtomicU64::new(0),
        failures: AtomicU32::new(0),
        pid: AtomicU32::new(0),
        restart_count: AtomicU32::new(0),
        backoff_ticks: AtomicU64::new(0),
    },
    ServiceEntry {
        id: ServiceId::Launcher,
        name: "launcher",
        state: AtomicU8::new(0),
        restart: 1,
        critical: 1,
        generation: AtomicU32::new(0),
        last_heartbeat: AtomicU64::new(0),
        last_start_ticks: AtomicU64::new(0),
        rapid_exits: AtomicU32::new(0),
        rapid_counted_gen: AtomicU32::new(0),
        backoff_noticed: AtomicU64::new(0),
        failures: AtomicU32::new(0),
        pid: AtomicU32::new(0),
        restart_count: AtomicU32::new(0),
        backoff_ticks: AtomicU64::new(0),
    },
    ServiceEntry {
        id: ServiceId::Sensor,
        name: "sensord",
        state: AtomicU8::new(0),
        restart: 1,
        critical: 0,
        generation: AtomicU32::new(0),
        last_heartbeat: AtomicU64::new(0),
        last_start_ticks: AtomicU64::new(0),
        rapid_exits: AtomicU32::new(0),
        rapid_counted_gen: AtomicU32::new(0),
        backoff_noticed: AtomicU64::new(0),
        failures: AtomicU32::new(0),
        pid: AtomicU32::new(0),
        restart_count: AtomicU32::new(0),
        backoff_ticks: AtomicU64::new(0),
    },
    ServiceEntry {
        id: ServiceId::Inference,
        name: "aid",
        state: AtomicU8::new(0),
        restart: 1,
        critical: 0,
        generation: AtomicU32::new(0),
        last_heartbeat: AtomicU64::new(0),
        last_start_ticks: AtomicU64::new(0),
        rapid_exits: AtomicU32::new(0),
        rapid_counted_gen: AtomicU32::new(0),
        backoff_noticed: AtomicU64::new(0),
        failures: AtomicU32::new(0),
        pid: AtomicU32::new(0),
        restart_count: AtomicU32::new(0),
        backoff_ticks: AtomicU64::new(0),
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceLifecycleToken {
    service_id: u8,
    pid: u32,
    generation: u32,
}

impl ServiceLifecycleToken {
    /// Internal issuance constructor, only callable from within `services.rs`
    /// while holding `SERVICE_LIFECYCLE_LOCK`.
    fn issue(entry: &ServiceEntry) -> Option<Self> {
        let pid = entry.pid.load(Ordering::Acquire);
        let generation = entry.generation.load(Ordering::Acquire);
        if pid == 0 || crate::task::is_reserved_pid(pid) {
            return None;
        }
        Some(Self {
            service_id: entry.id as u8,
            pid,
            generation,
        })
    }

    pub(crate) fn service_id(&self) -> u8 {
        self.service_id
    }

    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn generation(&self) -> u32 {
        self.generation
    }

    /// Verifies that this token matches the live registered service entry under `SERVICES`.
    pub(crate) fn verify_live(&self) -> bool {
        if crate::task::is_reserved_pid(self.pid) {
            return false;
        }
        for svc in &SERVICES {
            if svc.id as u8 == self.service_id {
                let live_pid = svc.pid.load(Ordering::Acquire);
                let live_gen = svc.generation.load(Ordering::Acquire);
                return live_pid == self.pid && live_gen == self.generation;
            }
        }
        false
    }
}

/// Validate whether an ID corresponds to a registered service without leaking the array
pub fn is_valid_service_id(id: u8) -> bool {
    for svc in &SERVICES {
        if svc.id as u8 == id {
            return true;
        }
    }
    false
}

pub fn service_pid(id: u8) -> Option<u32> {
    for svc in &SERVICES {
        if svc.id as u8 == id {
            let p = svc.pid.load(Ordering::Acquire);
            return if p != 0 { Some(p) } else { None };
        }
    }
    None
}

pub fn service_generation(id: u8) -> Option<u32> {
    for svc in &SERVICES {
        if svc.id as u8 == id {
            return Some(svc.generation.load(Ordering::Acquire));
        }
    }
    None
}

pub fn service_state(id: u8) -> Option<ServiceState> {
    for svc in &SERVICES {
        if svc.id as u8 == id {
            return Some(ServiceState::from_u8(svc.state.load(Ordering::Acquire)));
        }
    }
    None
}

/// Writes the 12-byte discovery ABI record for `id` into `out` from live `SERVICES` state.
/// When `peer_pid` is non-zero and matches the registered task PID for `id`, `out[11]` is set to `1`.
pub fn query_record_for_peer(id: u8, peer_pid: u32, out: &mut [u8; 12]) -> bool {
    for svc in &SERVICES {
        if svc.id as u8 == id {
            out[0] = svc.id as u8;
            out[1] = svc.state.load(Ordering::Acquire);
            out[2] = svc.restart;
            out[3] = svc.critical;
            out[4..6].copy_from_slice(&1u16.to_le_bytes());
            out[6..10].copy_from_slice(&svc.generation.load(Ordering::Acquire).to_le_bytes());
            out[10] = 1;
            let live_pid = svc.pid.load(Ordering::Acquire);
            out[11] = if peer_pid != 0 && live_pid == peer_pid {
                1
            } else {
                0
            };
            return true;
        }
    }
    false
}

/// Writes the 12-byte discovery ABI record for `id` into `out` from live `SERVICES` state.
pub fn query_record(id: u8, out: &mut [u8; 12]) -> bool {
    query_record_for_peer(id, 0, out)
}

pub static SERVICE_LIFECYCLE_LOCK: spin::Mutex<()> = spin::Mutex::new(());

pub fn start(id: u8) -> Result<u32, ()> {
    let _lock = SERVICE_LIFECYCLE_LOCK.lock();
    let result = start_internal(id);
    // WHY a manual start resets the throttle state: an explicit start is a
    // fresh operator/supervisor intent, not another iteration of an automatic
    // recovery loop. Clearing `rapid_exits` and any pending backoff deadline
    // here means a manually restarted service is judged on its own record;
    // the automatic path (`recover_failed` -> `start_internal`) never passes
    // through this reset, so the crash-loop throttle keeps its count.
    if result.is_ok() {
        for svc in &SERVICES {
            if svc.id as u8 == id {
                svc.rapid_exits.store(0, Ordering::Relaxed);
                svc.backoff_ticks.store(0, Ordering::Release);
                break;
            }
        }
    }
    result
}

/// Builds the fixed capability table for a service start.
///
/// WHY this helper exists, and WHY it returns a `Result`: the grant set is
/// fixed per service id — 3 base grants, a compositor/launcher branch (id 9
/// or 10: 5 grants) or a display branch (3 grants), 4 common grants,
/// filesystem grants (id 3 or 10: 2; id 9 or 12: 1), and service-specific
/// grants (id 10: 6; id 7: 1; id 4: 3 — the netd socket-table surface). The
/// largest set is the launcher's, at 20 entries — far below
/// [`crate::capability::MAX_CAPS`]. Returning `Result`
/// means that if a future grant source ever makes a set data-dependent, an
/// exhausted table is a clean start refusal (the service is marked Crashed,
/// no task is created) instead of a panic or an unbounded table. Callers
/// must never silently drop the `TableFull` error.
fn service_start_caps(
    id: u8,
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
    if id == 9 || id == 10 {
        // compositor or launcher
        let rw_admin = crate::capability::Rights(
            crate::capability::Rights::READ.0
                | crate::capability::Rights::WRITE.0
                | crate::capability::Rights::ADMIN.0,
        );
        caps.mint(crate::capability::CapabilityType::DisplayServer, rw_admin, None)?;
        caps.mint(crate::capability::CapabilityType::FrameBufferDirect, rw_admin, None)?;
        caps.mint(crate::capability::CapabilityType::SurfaceCreate, rw_admin, None)?;
        caps.mint(
            crate::capability::CapabilityType::SurfaceCapture,
            crate::capability::Rights::READ,
            None,
        )?;
        caps.mint(crate::capability::CapabilityType::SystemResource, rw_admin, None)?;
    } else {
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
    }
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
    if id == 3 || id == 10 {
        // storaged and launcher need read/write filesystem and settings access
        caps.mint(
            crate::capability::CapabilityType::FileSystemWrite,
            crate::capability::Rights::WRITE,
            None,
        )?;
        caps.mint(
            crate::capability::CapabilityType::FileSystemRead,
            crate::capability::Rights::READ,
            None,
        )?;
    } else if id == 9 || id == 12 {
        // compositor & pkgd/inferenced read filesystem assets
        caps.mint(
            crate::capability::CapabilityType::FileSystemRead,
            crate::capability::Rights::READ,
            None,
        )?;
    }
    if id == 10 {
        // launcher manages foreground apps, user/audio controls, and wall-clock/recents
        caps.mint(
            crate::capability::CapabilityType::ProcessSpawn,
            crate::capability::Rights::INVOKE,
            None,
        )?;
        caps.mint(
            crate::capability::CapabilityType::ProcessKill,
            crate::capability::Rights::INVOKE,
            None,
        )?;
        caps.mint(
            crate::capability::CapabilityType::RealtimeClockRead,
            crate::capability::Rights::READ,
            None,
        )?;
        caps.mint(
            crate::capability::CapabilityType::AudioStreamDirect,
            crate::capability::Rights(
                crate::capability::Rights::READ.0 | crate::capability::Rights::WRITE.0,
            ),
            None,
        )?;
        caps.mint(
            crate::capability::CapabilityType::ContentIndex,
            crate::capability::Rights::READ,
            None,
        )?;
        caps.mint(
            crate::capability::CapabilityType::ContentIntent,
            crate::capability::Rights::INVOKE,
            None,
        )?;
    }
    if id == 7 {
        // audiod
        caps.mint(
            crate::capability::CapabilityType::AudioStreamDirect,
            crate::capability::Rights(
                crate::capability::Rights::READ.0 | crate::capability::Rights::WRITE.0,
            ),
            None,
        )?;
    }
    if id == 4 {
        // netd — the wired socket-table surface (G-1 step 3). x86 parity:
        // kernel/src/services.rs mints the Network service
        // NetworkSocket READ|WRITE, NetworkSend WRITE and NetworkReceive READ.
        // target_id stays None: this architecture's net checks are
        // type-level, not object-scoped (there is no network object identity
        // in the syscall arms). Netd's set is 10 base grants + these 3 = 13,
        // still far below MAX_CAPS (32); only the supervisor mints 12/13/14 —
        // the manifest ladder and `requires_platform_publisher` keep them out
        // of every application.
        caps.mint(
            crate::capability::CapabilityType::NetworkSocket,
            crate::capability::Rights(
                crate::capability::Rights::READ.0 | crate::capability::Rights::WRITE.0,
            ),
            None,
        )?;
        caps.mint(
            crate::capability::CapabilityType::NetworkSend,
            crate::capability::Rights::WRITE,
            None,
        )?;
        caps.mint(
            crate::capability::CapabilityType::NetworkReceive,
            crate::capability::Rights::READ,
            None,
        )?;
    }
    Ok(caps)
}

fn start_internal(id: u8) -> Result<u32, ()> {
    for svc in &SERVICES {
        if svc.id as u8 == id {
            // Atomic state transition: only Stopped, Crashed, or Restarting can transition to Starting
            let cur = svc.state.load(Ordering::Acquire);
            if cur == ServiceState::Starting as u8 || cur == ServiceState::Running as u8 {
                crate::kprintln!(
                    "[SERVICE] Rejecting duplicate start for active service '{}'",
                    svc.name
                );
                return Err(());
            }

            let next_gen = svc.generation.load(Ordering::Acquire).checked_add(1).ok_or(())?;
            let transitioned = svc.state.compare_exchange(
                cur,
                ServiceState::Starting as u8,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
            if transitioned.is_err() {
                crate::kprintln!(
                    "[SERVICE] Concurrent start race lost for service '{}'",
                    svc.name
                );
                return Err(());
            }

            let old_pid = svc.pid.load(Ordering::Acquire);
            if old_pid != 0 {
                let token = match ServiceLifecycleToken::issue(svc) {
                    Some(t) => t,
                    None => {
                        crate::kprintln!(
                            "[SERVICE] Failed to issue token for old PID {} for '{}'",
                            old_pid,
                            svc.name
                        );
                        svc.state
                            .store(ServiceState::Crashed as u8, Ordering::Release);
                        return Err(());
                    }
                };
                {
                    let mut sched = crate::task::SCHEDULER.lock();
                    if let Err(e) = crate::task::terminate_service_task(&mut sched, &token) {
                        crate::kprintln!(
                            "[SERVICE] Failed to terminate old PID {} for '{}': {}",
                            old_pid,
                            svc.name,
                            e
                        );
                        svc.state
                            .store(ServiceState::Crashed as u8, Ordering::Release);
                        return Err(());
                    }
                }
                match crate::task::reap_service_task(&token) {
                    Ok(_) => {
                        svc.pid.store(0, Ordering::Release);
                    }
                    Err(e) => {
                        crate::kprintln!(
                            "[SERVICE] Failed to reap old process PID {} for '{}': {}",
                            old_pid,
                            svc.name,
                            e
                        );
                        svc.state
                            .store(ServiceState::Crashed as u8, Ordering::Release);
                        return Err(());
                    }
                }
            }

            let img = match crate::images::service_image(id) {
                Some(i) => i,
                None => {
                    svc.state
                        .store(ServiceState::Crashed as u8, Ordering::Release);
                    svc.failures.fetch_add(1, Ordering::Relaxed);
                    return Err(());
                }
            };

            let loaded = match crate::elf::load_elf(img.elf) {
                Ok(l) => l,
                Err(e) => {
                    crate::kprintln!("[SERVICE ERROR] Failed to load '{}': {}", img.name, e);
                    svc.state
                        .store(ServiceState::Crashed as u8, Ordering::Release);
                    svc.failures.fetch_add(1, Ordering::Relaxed);
                    return Err(());
                }
            };

            let mut sched = crate::task::SCHEDULER.lock();
            // WHY a match and not an expect: the ladder is a fixed per-service
            // set — the largest, the launcher's, is 20 entries <= MAX_CAPS
            // (see `service_start_caps`) — so the bounded table cannot refuse
            // it today. Should a future data-dependent grant source make that
            // possible, the start is refused cleanly here: no task is created,
            // and the service is marked Crashed exactly like any other start
            // failure.
            let caps = match service_start_caps(id) {
                Ok(caps) => caps,
                Err(err) => {
                    crate::kprintln!(
                        "[SERVICE ERROR] capability table bound refused the grant set for '{}' ({:?}); service start rejected.",
                        svc.name,
                        err
                    );
                    drop(sched);
                    svc.state
                        .store(ServiceState::Crashed as u8, Ordering::Release);
                    svc.failures.fetch_add(1, Ordering::Relaxed);
                    return Err(());
                }
            };
            let tid = sched.spawn_service_process(
                svc.id as u8,
                next_gen,
                img.name,
                loaded.entry_point,
                loaded.stack_top,
                Some(loaded.address_space),
                caps,
            );
            if tid == 0 {
                drop(sched);
                svc.state
                    .store(ServiceState::Crashed as u8, Ordering::Release);
                svc.failures.fetch_add(1, Ordering::Relaxed);
                return Err(());
            }

            let verified = sched.tasks.iter().any(|t| {
                t.id == tid
                    && (t.state == crate::task::TaskState::Ready
                        || t.state == crate::task::TaskState::Running)
            });
            drop(sched);
            if !verified {
                svc.state
                    .store(ServiceState::Crashed as u8, Ordering::Release);
                svc.failures.fetch_add(1, Ordering::Relaxed);
                return Err(());
            }

            let ticks: u64;
            unsafe {
                core::arch::asm!("mrs {0}, cntpct_el0", out(reg) ticks);
            }
            svc.pid.store(tid, Ordering::Release);
            svc.generation.store(next_gen, Ordering::Release);
            svc.last_heartbeat.store(ticks, Ordering::Release);
            // WHY the spawn instant is recorded separately: `last_heartbeat`
            // moves with liveness, so it cannot answer "how long did this
            // incarnation live". `recover_failed` needs exactly that to tell
            // a crash loop from a healthy run that ended badly. `rapid_exits`
            // is NOT cleared here on purpose — a spawn-then-die loop keeps
            // passing through this line, and clearing it would reset the
            // throttle every iteration.
            svc.last_start_ticks.store(ticks, Ordering::Release);
            svc.state
                .store(ServiceState::Running as u8, Ordering::Release);
            svc.failures.store(0, Ordering::Relaxed);

            crate::kprintln!(
                "[SERVICE] AArch64 userspace service '{}' spawned (PID {})",
                img.name,
                tid
            );
            return Ok(tid);
        }
    }
    Err(())
}

pub fn stop(id: u8) -> Result<(), ()> {
    let _lock = SERVICE_LIFECYCLE_LOCK.lock();
    for svc in &SERVICES {
        if svc.id as u8 == id {
            let pid = svc.pid.load(Ordering::Acquire);
            if pid != 0 {
                let token = match ServiceLifecycleToken::issue(svc) {
                    Some(t) => t,
                    None => {
                        crate::kprintln!(
                            "[SERVICE] Failed to issue token for PID {} during stop of '{}'",
                            pid,
                            svc.name
                        );
                        return Err(());
                    }
                };
                {
                    let mut sched = crate::task::SCHEDULER.lock();
                    if let Err(e) = crate::task::terminate_service_task(&mut sched, &token) {
                        crate::kprintln!(
                            "[SERVICE] Failed to terminate PID {} during stop of '{}': {}",
                            pid,
                            svc.name,
                            e
                        );
                        return Err(());
                    }
                }
                match crate::task::reap_service_task(&token) {
                    Ok(_) => {
                        svc.pid.store(0, Ordering::Release);
                    }
                    Err(e) => {
                        crate::kprintln!(
                            "[SERVICE] Failed to reap PID {} during stop of '{}': {}",
                            pid,
                            svc.name,
                            e
                        );
                        return Err(());
                    }
                }
            }
            svc.state
                .store(ServiceState::Stopped as u8, Ordering::Release);
            return Ok(());
        }
    }
    Err(())
}

#[inline]
fn read_hardware_ticks() -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        let ticks: u64;
        unsafe {
            core::arch::asm!("mrs {0}, cntpct_el0", out(reg) ticks);
        }
        ticks
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        0
    }
}

fn record_heartbeat_on_entry(svc: &ServiceEntry, ticks: u64) -> Result<(), ()> {
    let cur_state = svc.state.load(Ordering::Acquire);
    if cur_state != ServiceState::Running as u8 && cur_state != ServiceState::Degraded as u8 {
        return Err(());
    }
    svc.last_heartbeat.store(ticks, Ordering::Release);
    // WHY the healthy-run reset lives here: a heartbeat arriving more than
    // RAPID_EXIT_WINDOW_TICKS after this incarnation's spawn is proof the
    // service is no longer in a spawn-then-die loop, so the consecutive
    // rapid-exit count is cleared and the next crash is judged on its own
    // record instead of inheriting an old loop's throttle. This is the
    // existing "healthy run" moment in the code — the only liveness signal
    // the supervisor receives.
    if svc.rapid_exits.load(Ordering::Relaxed) != 0
        && ticks.saturating_sub(svc.last_start_ticks.load(Ordering::Acquire))
            > RAPID_EXIT_WINDOW_TICKS
    {
        svc.rapid_exits.store(0, Ordering::Relaxed);
    }
    if cur_state == ServiceState::Degraded as u8 {
        svc.state
            .store(ServiceState::Running as u8, Ordering::Release);
    }
    Ok(())
}

/// Publishes a heartbeat for a registered service, validating both caller PID and incarnation generation.
/// Rejects unvalidated calls (generation == 0) or incarnation mismatches to prevent zombie heartbeats.
pub fn heartbeat(caller_pid: u32, generation: u32) -> Result<(), ()> {
    // Lifecycle operations publish PID, generation and state together under
    // this lock. A late heartbeat must never overwrite a replacement worker.
    let _lifecycle = SERVICE_LIFECYCLE_LOCK.try_lock().ok_or(())?;
    if caller_pid == 0 || caller_pid == crate::task::INVALID_PID || generation == 0 {
        return Err(());
    }
    let ticks = read_hardware_ticks();
    for svc in &SERVICES {
        if svc.pid.load(Ordering::Acquire) == caller_pid {
            let actual_gen = svc.generation.load(Ordering::Acquire);
            if actual_gen != generation {
                crate::kprintln!("[SERVICE] Heartbeat rejected: generation mismatch for PID {} (expected {}, service has {})", caller_pid, generation, actual_gen);
                return Err(());
            }
            return record_heartbeat_on_entry(svc, ticks);
        }
    }
    Err(())
}

/// Publishes a heartbeat for `service_id` from its currently bound worker task
/// or an authorized supervisor, matching the SDK `service_heartbeat(service_id)` ABI.
pub fn heartbeat_for_service(service_id: u8, caller_pid: u32, is_supervisor: bool) -> Result<(), ()> {
    let _lifecycle = SERVICE_LIFECYCLE_LOCK.try_lock().ok_or(())?;
    if caller_pid == 0 || caller_pid == crate::task::INVALID_PID {
        return Err(());
    }
    let ticks = read_hardware_ticks();
    for svc in &SERVICES {
        if svc.id as u8 == service_id {
            if !is_supervisor && svc.pid.load(Ordering::Acquire) != caller_pid {
                return Err(());
            }
            return record_heartbeat_on_entry(svc, ticks);
        }
    }
    Err(())
}

pub fn recover_failed(id: u8) -> Result<(), ()> {
    let _lock = SERVICE_LIFECYCLE_LOCK.lock();
    for svc in &SERVICES {
        if svc.id as u8 == id {
            let st = svc.state.load(Ordering::Acquire);
            if st != ServiceState::Crashed as u8 && st != ServiceState::Degraded as u8 {
                return Err(());
            }

            let ticks: u64;
            unsafe {
                core::arch::asm!("mrs {0}, cntpct_el0", out(reg) ticks);
            }

            // WHY this accounting exists and WHY it runs before the backoff
            // window check: the spawn-failure branch below only arms
            // `backoff_ticks` when `start_internal` itself fails. A service
            // that spawns fine and then exits at once re-entered recovery
            // with `backoff_ticks` still 0 and respawned as fast as PID 1
            // could poll — a spin, not a recovery. (That shape used to be
            // real: the arch `netd` exited immediately because no NetSocket
            // existed on arch by design — G-1 step 3 wired the socket-table
            // syscalls 21/23/96 and minted netd its grants, so the condition
            // is gone, but the accounting stays: any real crash loop still
            // spins without it.) Here an exit within RAPID_EXIT_WINDOW_TICKS
            // of its own spawn counts as one rapid exit; from the second
            // consecutive rapid exit onward the restart is throttled on the
            // same exponential curve the spawn-failure branch uses. The FIRST
            // rapid exit is never delayed (a one-off transient keeps today's
            // behaviour), and the throttle is a deadline, not a budget:
            // recovery always resumes when the window passes, so no service —
            // critical or not — is ever permanently stopped by it.
            //
            // WHY before the window check and guarded by the generation: a
            // death blocked by an active window must still be classified at
            // its true age, exactly once. Re-observing it after the window
            // would read an age inflated by the whole wait as "died after a
            // healthy run" and reset the loop count every cycle, pinning the
            // throttle at its first step instead of escalating.
            let gen = svc.generation.load(Ordering::Acquire);
            if svc.rapid_counted_gen.load(Ordering::Relaxed) != gen {
                svc.rapid_counted_gen.store(gen, Ordering::Relaxed);
                let started = svc.last_start_ticks.load(Ordering::Acquire);
                if started != 0 && ticks.saturating_sub(started) <= RAPID_EXIT_WINDOW_TICKS {
                    let rapid = svc.rapid_exits.fetch_add(1, Ordering::Relaxed) + 1;
                    if rapid >= 2 {
                        let mut interval = rapid_exit_backoff_ticks(rapid);
                        if svc.critical != 0 {
                            // WHY criticals are floored: the existing policy
                            // applies backoff to every service, but a
                            // critical service's recovery must not stretch
                            // onto the full exponential curve a non-critical
                            // loop earns — the device needs it back sooner.
                            // Flooring at the first step still stops the
                            // 30-100/s spin (a retry every 2 x
                            // HEARTBEAT_TIMEOUT_TICKS/10 ticks) while
                            // bounding the delay.
                            interval = interval.min(rapid_exit_backoff_ticks(1));
                        }
                        svc.backoff_ticks
                            .store(ticks.saturating_add(interval), Ordering::Release);
                        crate::kprintln!(
                            "[SERVICE] Service '{}' exited {} ticks after spawn; consecutive rapid exits: {}; restart throttled for {} ticks",
                            svc.name,
                            ticks.saturating_sub(started),
                            rapid,
                            interval
                        );
                    }
                } else if svc.rapid_exits.load(Ordering::Relaxed) != 0 {
                    // A death after a healthy run is legitimate crash
                    // recovery: clear the loop count so the restart below is
                    // immediate and the next unrelated crash starts counting
                    // from one again.
                    svc.rapid_exits.store(0, Ordering::Relaxed);
                }
            }

            let bo = svc.backoff_ticks.load(Ordering::Acquire);
            if ticks < bo {
                // WHY rate-limited: PID 1 retries recovery ten times a second,
                // so one line per refusal is ten lines a second for the whole
                // window. One line per distinct deadline states the throttle
                // without drowning the boot record.
                if svc.backoff_noticed.load(Ordering::Relaxed) != bo {
                    svc.backoff_noticed.store(bo, Ordering::Relaxed);
                    crate::kprintln!(
                        "[SERVICE] Service '{}' in backoff window until tick {}",
                        svc.name,
                        bo
                    );
                }
                return Err(());
            }

            let fails = svc.failures.load(Ordering::Relaxed);
            if fails >= MAX_RESTART_ATTEMPTS {
                crate::kprintln!(
                    "[SERVICE] Service '{}' exceeded maximum retry budget ({})",
                    svc.name,
                    fails
                );
                return Err(());
            }

            // Clean up any remaining process from previous instance
            let old_pid = svc.pid.load(Ordering::Acquire);
            if old_pid != 0 {
                let token = match ServiceLifecycleToken::issue(svc) {
                    Some(t) => t,
                    None => {
                        crate::kprintln!(
                            "[SERVICE] Failed to issue token for recovery of PID {} for '{}'",
                            old_pid,
                            svc.name
                        );
                        return Err(());
                    }
                };
                {
                    let mut sched = crate::task::SCHEDULER.lock();
                    let _ = crate::task::terminate_service_task(&mut sched, &token);
                }
                match crate::task::reap_service_task(&token) {
                    Ok(_) => {
                        svc.pid.store(0, Ordering::Release);
                    }
                    Err(e) => {
                        crate::kprintln!(
                            "[SERVICE] Recovery reap failed for PID {}: {}",
                            old_pid,
                            e
                        );
                        return Err(());
                    }
                }
            }

            svc.state
                .store(ServiceState::Restarting as u8, Ordering::Release);
            return match start_internal(id) {
                Ok(_) => {
                    svc.restart_count.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
                Err(()) => {
                    svc.state
                        .store(ServiceState::Crashed as u8, Ordering::Release);
                    svc.failures.fetch_add(1, Ordering::Relaxed);
                    let backoff_interval = (1u64 << fails.min(6)) * (HEARTBEAT_TIMEOUT_TICKS / 10);
                    svc.backoff_ticks
                        .store(ticks.saturating_add(backoff_interval), Ordering::Release);
                    Err(())
                }
            };
        }
    }
    Err(())
}

/// Takes a snapshot of all services in pipe-separated format:
/// `{id}|1|{state_str}|{restart}|{critical}|{generation}|{age}|{failures}\n`
pub fn snapshot(out: &mut [u8]) -> usize {
    use core::fmt::Write;

    let ticks: u64;
    unsafe {
        core::arch::asm!("mrs {0}, cntpct_el0", out(reg) ticks);
    }

    struct SliceWriter<'a> {
        buf: &'a mut [u8],
        pos: usize,
    }

    impl<'a> Write for SliceWriter<'a> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let avail = self.buf.len().saturating_sub(self.pos);
            let to_copy = bytes.len().min(avail);
            self.buf[self.pos..self.pos + to_copy].copy_from_slice(&bytes[..to_copy]);
            self.pos += to_copy;
            Ok(())
        }
    }

    let mut writer = SliceWriter { buf: out, pos: 0 };
    let sched = crate::task::SCHEDULER.lock();

    for svc in &SERVICES {
        let mut state_val = svc.state.load(Ordering::Acquire);
        let pid = svc.pid.load(Ordering::Acquire);

        // Audit active process status
        if state_val == ServiceState::Running as u8 {
            let task_active = pid != 0
                && sched.tasks.iter().any(|t| {
                    t.id == pid
                        && (t.state == crate::task::TaskState::Ready
                            || t.state == crate::task::TaskState::Running)
                });
            if !task_active {
                svc.state
                    .store(ServiceState::Crashed as u8, Ordering::Release);
                state_val = ServiceState::Crashed as u8;
            } else {
                let hb = svc.last_heartbeat.load(Ordering::Acquire);
                if hb > 0 && ticks.saturating_sub(hb) > HEARTBEAT_TIMEOUT_TICKS {
                    svc.state
                        .store(ServiceState::Degraded as u8, Ordering::Release);
                    state_val = ServiceState::Degraded as u8;
                }
            }
        }

        let state_str = ServiceState::from_u8(state_val).as_str();
        let gen = svc.generation.load(Ordering::Relaxed);
        let fails = svc.failures.load(Ordering::Relaxed);
        let hb = svc.last_heartbeat.load(Ordering::Acquire);
        let age = if hb > 0 {
            ticks.saturating_sub(hb) / 1000
        } else {
            0
        };
        let _ = writeln!(
            writer,
            "{}|1|{}|{}|{}|{}|{}|{}",
            svc.id as u8, state_str, svc.restart, svc.critical, gen, age, fails
        );
    }
    writer.pos
}

pub fn test_service_supervisor_lifecycle_hardening() {
    crate::kprintln!(
        "--- [Testing AArch64 Service Supervisor Lifecycle & Authorization Hardening] ---"
    );
    let test_svc_id = 3; // ServiceId::Storage ("storaged")

    // Clean initial state: stop if already running
    let _ = stop(test_svc_id);

    // Test 1: Start service (valid PID, registry updated, task exists with is_service: true, service_id: Some(id))
    let pid1 = start(test_svc_id).expect("Test 1: Service start must succeed");
    assert!(
        pid1 > 0 && !crate::task::is_reserved_pid(pid1),
        "Test 1: Service PID must be non-zero and non-reserved"
    );
    {
        let sched = crate::task::SCHEDULER.lock();
        let t = sched
            .tasks
            .iter()
            .find(|t| t.id == pid1)
            .expect("Test 1: Service task must exist in scheduler");
        assert!(
            t.is_service,
            "Test 1: Service task must have is_service == true"
        );
        assert_eq!(
            t.service_id,
            Some(test_svc_id),
            "Test 1: Service task must have service_id matching declared ID"
        );
        assert_eq!(
            t.parent_id,
            crate::task::SUPERVISOR_PID,
            "Test 1: Service task must have parent_id == SUPERVISOR_PID"
        );
    }
    assert_eq!(service_state(test_svc_id), Some(ServiceState::Running));
    assert_eq!(service_pid(test_svc_id), Some(pid1));
    crate::kprintln!("[TEST] Test 1 (Start Service & Identity Verification): PASSED");

    // Test 2: Stop service (task removed, registry PID cleared, state Stopped)
    assert_eq!(
        stop(test_svc_id),
        Ok(()),
        "Test 2: Service stop must succeed"
    );
    assert_eq!(service_state(test_svc_id), Some(ServiceState::Stopped));
    assert_eq!(service_pid(test_svc_id), None);
    {
        let sched = crate::task::SCHEDULER.lock();
        assert!(
            !sched.tasks.iter().any(|t| t.id == pid1),
            "Test 2: Stopped service task must be reaped from scheduler"
        );
    }
    crate::kprintln!("[TEST] Test 2 (Stop Service & Clean Reaping): PASSED");

    // Test 3: Restart service (old task reaped, new PID assigned, generation advances)
    let initial_gen = service_generation(test_svc_id).unwrap_or(0);
    let pid2 = start(test_svc_id).expect("Test 3: Service restart must succeed");
    assert!(
        pid2 > 0 && pid2 != pid1,
        "Test 3: Restarted service must receive a new distinct PID"
    );
    let restarted_gen = service_generation(test_svc_id).unwrap_or(0);
    assert!(
        restarted_gen > initial_gen,
        "Test 3: Generation must advance on service restart"
    );
    {
        let sched = crate::task::SCHEDULER.lock();
        let t = sched
            .tasks
            .iter()
            .find(|t| t.id == pid2)
            .expect("Test 3: Restarted task must exist in scheduler");
        assert!(t.is_service);
        assert_eq!(t.service_id, Some(test_svc_id));
    }
    crate::kprintln!("[TEST] Test 3 (Restart Service & Generation Advancement): PASSED");

    // Test 4: Failed service recovery (recover_failed() on Crashed service)
    for svc in &SERVICES {
        if svc.id as u8 == test_svc_id {
            svc.state
                .store(ServiceState::Crashed as u8, Ordering::Release);
        }
    }
    {
        let mut sched = crate::task::SCHEDULER.lock();
        let _ = sched.terminate_task(crate::task::SUPERVISOR_PID, true, pid2);
    }
    let mut snap_buf = [0u8; 1024];
    let _ = snapshot(&mut snap_buf);
    assert_eq!(
        recover_failed(test_svc_id),
        Ok(()),
        "Test 4: recover_failed must succeed"
    );
    let pid3 = service_pid(test_svc_id).expect("Test 4: Recovered service must have active PID");
    assert_eq!(service_state(test_svc_id), Some(ServiceState::Running));
    assert!(
        pid3 > 0 && pid3 != pid2,
        "Test 4: Recovered service must have new PID"
    );
    {
        let sched = crate::task::SCHEDULER.lock();
        assert!(
            !sched.tasks.iter().any(|t| t.id == pid2),
            "Test 4: Old crashed PID must be reaped"
        );
        let t = sched
            .tasks
            .iter()
            .find(|t| t.id == pid3)
            .expect("Test 4: New service task must be active");
        assert!(t.is_service);
    }
    crate::kprintln!("[TEST] Test 4 (Failed Service Recovery & Reaping): PASSED");

    // Test 5: Unauthorized undeclared service lifecycle rejection
    let invalid_svc_id = 255u8;
    assert_eq!(
        stop(invalid_svc_id),
        Err(()),
        "Test 5: stop on undeclared service must fail"
    );
    assert_eq!(
        recover_failed(invalid_svc_id),
        Err(()),
        "Test 5: recover_failed on undeclared service must fail"
    );
    assert_eq!(
        service_pid(invalid_svc_id),
        None,
        "Test 5: Undeclared service PID must be None"
    );
    assert_eq!(
        service_state(invalid_svc_id),
        None,
        "Test 5: Undeclared service state must be None"
    );
    assert_eq!(
        service_generation(invalid_svc_id),
        None,
        "Test 5: Undeclared service generation must be None"
    );
    assert_eq!(service_pid(test_svc_id), Some(pid3));
    assert_eq!(service_state(test_svc_id), Some(ServiceState::Running));
    crate::kprintln!("[TEST] Test 5 (Unauthorized Undeclared Service Rejection): PASSED");

    // Test 6: Ordinary task isolation & unprivileged access denial (-EACCES)
    let user_pid = {
        let mut sched = crate::task::SCHEDULER.lock();
        sched.spawn_user_process(
            1,
            "unauth_user",
            0x1000,
            0x2000,
            None,
            crate::capability::CapabilityTable::new(),
        )
    };
    assert!(user_pid > 0);
    {
        let mut sched = crate::task::SCHEDULER.lock();
        // 1. Unprivileged caller cannot terminate an active process (-EACCES -13)
        assert_eq!(
            sched.terminate_task(9999, false, user_pid),
            Err(-13),
            "Test 6: Unprivileged terminate_task must fail with -EACCES (-13)"
        );
        // 2. Supervisor termination transitions task to Terminated
        assert_eq!(
            sched.terminate_task(crate::task::SUPERVISOR_PID, true, user_pid),
            Ok(()),
            "Test 6: Supervisor termination must succeed"
        );
        // 3. Unprivileged caller cannot reap a terminated process (-EACCES -13)
        assert_eq!(
            sched.begin_reap(9999, false, user_pid),
            Err(-13),
            "Test 6: Unprivileged begin_reap must fail with -EACCES (-13)"
        );
        let pos = sched.tasks.iter().position(|t| t.id == user_pid).unwrap();
        sched.remove_task_at(pos);
    }
    crate::kprintln!(
        "[TEST] Test 6 (Ordinary Task Isolation & Non-Supervisor Access Denial): PASSED"
    );

    // Test 7: Redundant / spurious service stop safety
    // Stopping an already stopped service must be safe and idempotent
    assert_eq!(stop(test_svc_id), Ok(()), "Initial stop must succeed");
    assert_eq!(service_state(test_svc_id), Some(ServiceState::Stopped));
    assert_eq!(service_pid(test_svc_id), None);
    assert_eq!(
        stop(test_svc_id),
        Ok(()),
        "Redundant stop on stopped service must return Ok(()) cleanly"
    );
    assert_eq!(service_state(test_svc_id), Some(ServiceState::Stopped));
    assert_eq!(service_pid(test_svc_id), None);
    let pid4 = start(test_svc_id).expect("start service for test 9");
    assert!(pid4 > 0);
    crate::kprintln!("[TEST] Test 7 (Spurious & Redundant Service Stop Safety): PASSED");

    // Test 8: Reserved PID registration & spawn_service_process validation
    {
        let mut sched = crate::task::SCHEDULER.lock();
        assert!(
            !sched.add_task(0, 0x1000, 0x2000),
            "Test 8: Explicit registration of PID 0 must be rejected"
        );
        assert!(
            !sched.add_task(crate::task::SUPERVISOR_PID, 0x1000, 0x2000),
            "Test 8: Explicit registration of SUPERVISOR_PID must be rejected"
        );
        assert!(
            !sched.add_task(crate::task::INVALID_PID, 0x1000, 0x2000),
            "Test 8: Explicit registration of INVALID_PID must be rejected"
        );
        let reg_ok = sched.add_task(23456, 0x1000, 0x2000);
        assert!(
            reg_ok,
            "Test 8: Explicit registration of valid PID must succeed"
        );
        let reg_dup = sched.add_task(23456, 0x1000, 0x2000);
        assert!(
            !reg_dup,
            "Test 8: Duplicate PID registration must be rejected"
        );
        if let Some(pos) = sched.tasks.iter().position(|t| t.id == 23456) {
            sched.remove_task_at(pos);
        }

        // Validate spawn_service_process generation and ID validation
        assert_eq!(
            sched.spawn_service_process(
                test_svc_id,
                0,
                "gen0_svc",
                0x1000,
                0x2000,
                None,
                crate::capability::CapabilityTable::new()
            ),
            0,
            "Test 8: spawn_service_process with generation 0 must be rejected"
        );
        assert_eq!(
            sched.spawn_service_process(
                255,
                1,
                "inv_svc",
                0x1000,
                0x2000,
                None,
                crate::capability::CapabilityTable::new()
            ),
            0,
            "Test 8: spawn_service_process with invalid service ID must be rejected"
        );
        assert!(
            is_valid_service_id(test_svc_id),
            "Test 8: test_svc_id must be valid"
        );
        assert!(
            !is_valid_service_id(255),
            "Test 8: service_id 255 must be invalid"
        );
    }
    crate::kprintln!(
        "[TEST] Test 8 (Reserved PID Registration Rejection & Spawn Validation): PASSED"
    );

    // Test 9: Failure paths preserve service registry PID & state
    {
        assert_eq!(service_pid(test_svc_id), Some(pid4));
        assert_eq!(service_state(test_svc_id), Some(ServiceState::Running));

        // recover_failed on a healthy Running service must fail
        let invalid_recovery = recover_failed(test_svc_id);
        assert_eq!(
            invalid_recovery,
            Err(()),
            "Test 9: recover_failed on healthy Running service must fail"
        );

        // The running PID and state must NOT be cleared or corrupted by failed recovery
        assert_eq!(
            service_pid(test_svc_id),
            Some(pid4),
            "Test 9: Failed recover_failed must NOT clear service PID from registry"
        );
        assert_eq!(
            service_state(test_svc_id),
            Some(ServiceState::Running),
            "Test 9: Failed recover_failed must preserve Running state"
        );
    }
    crate::kprintln!("[TEST] Test 9 (Failure Paths Preserve Service PID): PASSED");

    // Test 10: Verify process absence and replacement integrity
    assert_eq!(stop(test_svc_id), Ok(()));
    {
        let sched = crate::task::SCHEDULER.lock();
        assert!(
            !sched.tasks.iter().any(|t| t.id == pid1),
            "Test 10: pid1 must be absent"
        );
        assert!(
            !sched.tasks.iter().any(|t| t.id == pid2),
            "Test 10: pid2 must be absent"
        );
        assert!(
            !sched.tasks.iter().any(|t| t.id == pid3),
            "Test 10: pid3 must be absent"
        );
        assert!(
            !sched.tasks.iter().any(|t| t.id == pid4),
            "Test 10: pid4 must be reaped after stop"
        );
    }
    assert_eq!(
        service_pid(test_svc_id),
        None,
        "Test 10: Stopped service PID must be None"
    );
    crate::kprintln!("[TEST] Test 10 (Process Absence & Replacement Integrity): PASSED");
    crate::kprintln!("[TEST] AArch64 Service Supervisor Lifecycle Hardening 10/10 Tests VERIFIED.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rapid_exit_backoff_matches_spawn_failure_formula_and_caps() {
        // The throttle must ride the SAME curve the spawn-failure branch of
        // `recover_failed` uses: (1 << n.min(6)) * (HEARTBEAT_TIMEOUT_TICKS / 10).
        assert_eq!(
            rapid_exit_backoff_ticks(1),
            2 * (HEARTBEAT_TIMEOUT_TICKS / 10)
        );
        assert_eq!(
            rapid_exit_backoff_ticks(2),
            4 * (HEARTBEAT_TIMEOUT_TICKS / 10)
        );
        assert_eq!(
            rapid_exit_backoff_ticks(6),
            64 * (HEARTBEAT_TIMEOUT_TICKS / 10)
        );
        // The cap holds far beyond the ladder so a long-lived loop can never
        // overflow the shift or outrun the deadline arithmetic.
        assert_eq!(rapid_exit_backoff_ticks(64), rapid_exit_backoff_ticks(6));
        assert_eq!(
            rapid_exit_backoff_ticks(u32::MAX),
            rapid_exit_backoff_ticks(6)
        );
    }

    #[test]
    fn rapid_exit_window_sits_below_one_backoff_step() {
        // WHY gated: if the rapid window ever grew to at least one backoff
        // step, an incarnation could survive the whole throttle and still be
        // counted "rapid" on its first death, conflating a healthy run's
        // crash with a spawn-then-die loop.
        assert!(RAPID_EXIT_WINDOW_TICKS > 0);
        assert!(RAPID_EXIT_WINDOW_TICKS < HEARTBEAT_TIMEOUT_TICKS / 10);
    }

    #[test]
    fn test_lifecycle_token_private_invariants() {
        // Genuinely test-only verification of token validation behavior
        let fake_token = ServiceLifecycleToken {
            service_id: 3,
            pid: 99999,
            generation: 1,
        };
        assert!(!fake_token.verify_live());

        let reserved_token = ServiceLifecycleToken {
            service_id: 3,
            pid: crate::task::SUPERVISOR_PID,
            generation: 1,
        };
        assert!(!reserved_token.verify_live());

        let zero_token = ServiceLifecycleToken {
            service_id: 3,
            pid: 0,
            generation: 1,
        };
        assert!(!zero_token.verify_live());
    }

    #[test]
    fn query_record_for_peer_marks_matching_pid_only() {
        let _lock = SERVICE_LIFECYCLE_LOCK.lock();
        let entry = &SERVICES[0]; // Display (id = 1)
        let prev_pid = entry.pid.swap(42, Ordering::AcqRel);
        let mut rec = [0u8; 12];
        assert!(query_record_for_peer(entry.id as u8, 42, &mut rec));
        assert_eq!(rec[0], entry.id as u8);
        assert_eq!(rec[11], 1);

        assert!(query_record_for_peer(entry.id as u8, 99, &mut rec));
        assert_eq!(rec[11], 0);

        assert!(query_record_for_peer(entry.id as u8, 0, &mut rec));
        assert_eq!(rec[11], 0);
        entry.pid.store(prev_pid, Ordering::Release);
    }

    #[test]
    fn heartbeat_for_service_rejects_unowned_worker_and_accepts_owner_or_supervisor() {
        let _lock = SERVICE_LIFECYCLE_LOCK.lock();
        let entry = &SERVICES[0];
        let prev_pid = entry.pid.swap(77, Ordering::AcqRel);
        let prev_state = entry.state.swap(ServiceState::Running as u8, Ordering::AcqRel);

        assert!(heartbeat_for_service(entry.id as u8, 88, false).is_err());
        assert!(heartbeat_for_service(entry.id as u8, 77, false).is_ok());
        assert!(heartbeat_for_service(entry.id as u8, 88, true).is_ok());

        entry.pid.store(prev_pid, Ordering::Release);
        entry.state.store(prev_state, Ordering::Release);
    }
}
