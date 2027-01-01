// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! RISC-V 64 System Call Dispatcher & Pointer Validation
//!
//! Provides zero-trust system call execution in S-mode on behalf of U-mode applications.
//! Implements strict pointer validation ensuring user pointers cannot access kernel
//! memory or MMIO ranges.

use crate::capability::{CapabilityTable, CapabilityType, Rights};
use crate::trap::TrapFrame;
use crate::println;
use crate::task::SCHEDULER;
extern crate alloc;

pub const SYS_YIELD: usize = 1;
pub const SYS_EXIT: usize = 2;
pub const SYS_LOG: usize = 3;
pub const SYS_GET_TICKS: usize = 4;
pub const SYS_IPC_SEND: usize = 5;
pub const SYS_IPC_RECV: usize = 6;
pub const SYS_GET_TASK_ID: usize = 7;
pub const SYS_FS_OPEN: usize = 8;
pub const SYS_FS_READ: usize = 9;
pub const SYS_FS_WRITE: usize = 10;
pub const SYS_FS_CLOSE: usize = 11;
pub const SYS_FS_STAT: usize = 12;
pub const SYS_BLOCK_READ: usize = 13;
pub const SYS_VERIFY_PACKAGE: usize = 14;
/// Socket-table syscalls of the wired networking subset (G-1 step 3 of the
/// networking arch-parity increment). These are the SAME numbers the x86_64
/// and AArch64 kernels dispatch and the architecture-neutral SDK binds
/// (`sdk/rust/interos-std/src/lib.rs`): `NetSocket = 21`, `NetSendTo = 22`,
/// `NetRecvFrom = 23`. All three are live since G-1 increment 1e: 21 and 23
/// operate on the kernel-core `SocketTable` (port policy, capability seam,
/// owner checks) bound in this file, and 22 transmits over the kernel-core
/// UDP datapath bound in `crate::net_bind` (the virtio-net station). The rest
/// of the net family (93-100) is declared beside `SYS_INPUT_EVENT_POLL`.
pub const SYS_NET_SOCKET: usize = 21;
pub const SYS_NET_SENDTO: usize = 22;
pub const SYS_NET_RECVFROM: usize = 23;
/// Package lifecycle syscall numbers. These are the SAME numbers the x86_64
/// and AArch64 kernels dispatch and the architecture-neutral SDK binds
/// (`sdk/rust/interos-std/src/lib.rs`): `PackageInstall = 27`,
/// `PackageUninstall = 120`. Both are gated on `CapabilityType::PackageInstall`
/// (41), which this kernel mints to no application: the authority that writes
/// the device-wide package registry belongs to the package/update service
/// alone, and on RISC-V that service does not exist yet, so every caller is
/// refused fail-closed. (120 sits out of numeric order here; it is declared
/// beside 27 because the two are one lifecycle.)
pub const SYS_PACKAGE_INSTALL: usize = 27;
pub const SYS_PACKAGE_UNINSTALL: usize = 120;
pub const SYS_HAL_QUERY_PLATFORM: usize = 28;
pub const SYS_POWER_GOVERNOR: usize = 29;
pub const SYS_TELEPHONY_QUERY: usize = 30;
pub const SYS_GET_RANDOM: usize = 31;
pub const SYS_BATTERY_QUERY: usize = 36;
pub const SYS_THERMAL_QUERY: usize = 40;
pub const SYS_DEVFS_IO: usize = 46;
pub const SYS_EVENT_POLL: usize = 62;
pub const SYS_WAIT_PID: usize = 63;
pub const SYS_EXIT_WITH_CODE: usize = 64;
pub const SYS_SURFACE_CREATE: usize = 69;
pub const SYS_SURFACE_FLIP: usize = 70;
pub const SYS_TOUCH_POLL: usize = 71;
pub const SYS_POWER_SET_PROFILE: usize = 72;
pub const SYS_SURFACE_WRITE: usize = 73;
pub const SYS_SURFACE_DESTROY: usize = 74;
pub const SYS_PACKAGE_LIST: usize = 75;
pub const SYS_PACKAGE_REGISTRY: usize = 76;
pub const SYS_SERVICE_LIST: usize = 81;
pub const SYS_SETTINGS_GET: usize = 82;
pub const SYS_SETTINGS_SET: usize = 83;
pub const SYS_STORAGE_QUERY: usize = 84;
pub const SYS_FS_LIST: usize = 85;
pub const SYS_SERVICE_START: usize = 86;
pub const SYS_SERVICE_STOP: usize = 87;
pub const SYS_SERVICE_RECOVER_FAILED: usize = 88;
pub const SYS_SERVICE_HEARTBEAT: usize = 90;
pub const SYS_INPUT_EVENT_POLL: usize = 92;
/// The remainder of the networking syscall family (SDK `SyscallNumber`):
/// `NetworkPoll = 93`, `TcpConnect = 94`, `NetSendSocket = 95`,
/// `NetCloseSocket = 96`, `TcpSend = 97`, `TcpRecv = 98`, `DnsResolve = 99`,
/// `TcpClose = 100`. Since G-1 increment 1e, 93 (`NetworkPoll`), 95
/// (`NetSendSocket`) and 96 (`NetCloseSocket`) are live: 93 polls the
/// kernel-core UDP datapath over the virtio-net station, 95 sends over the
/// same device with the socket's own bound port, and 96 closes a socket-table
/// entry. Only the TCP/DNS numbers (94/97/98/99/100) remain named -ENOSYS
/// refusals — see the refusal arm in `dispatch_syscall` for what is and is
/// not ported, and the `SYS_NET_SOCKET` declaration above for the wired
/// subset.
pub const SYS_NETWORK_POLL: usize = 93;
pub const SYS_TCP_CONNECT: usize = 94;
pub const SYS_NET_SEND_SOCKET: usize = 95;
pub const SYS_NET_CLOSE_SOCKET: usize = 96;
pub const SYS_TCP_SEND: usize = 97;
pub const SYS_TCP_RECV: usize = 98;
pub const SYS_DNS_RESOLVE: usize = 99;
pub const SYS_TCP_CLOSE: usize = 100;
pub const SYS_APP_LAUNCH: usize = 101;
pub const SYS_SERVICE_QUERY: usize = 102;
pub const SYS_IPC_RECV_META: usize = 103;
pub const SYS_USER_GET_CURRENT: usize = 105;
pub const SYS_APP_BACKGROUND: usize = 116;
pub const SYS_APP_FOREGROUND: usize = 117;
pub const SYS_APP_RESTART: usize = 122;
pub const SYS_FS_SYNC: usize = 125;
pub const SYS_FS_UNLINK: usize = 133;
pub const SYS_FS_MKDIR: usize = 161;
pub const SYS_FS_READ_AT: usize = 164;
/// Cross-architecture MMU memory lending/transfer syscall numbers. Sv39
/// page-table lending is implemented for RISC-V 64 in the SYS_MEM_LEND /
/// SYS_MEM_RETURN / SYS_MEM_TRANSFER arms below.
pub const SYS_MEM_LEND: usize = 173;
pub const SYS_MEM_RETURN: usize = 174;
pub const SYS_MEM_TRANSFER: usize = 175;
/// Anonymous user heap mapping syscalls backing the SDK global allocator
/// (`interos-std::mem_map` / `mem_unmap`). Without them every heap
/// allocation in userspace fails. Ported from the aarch64 template onto
/// the Sv39 MMU.
pub const SYS_MEM_MAP: usize = 151;
pub const SYS_MEM_UNMAP: usize = 152;
/// Task identity query (SDK `task_identity_query`): the authentication
/// gate used by keystore, search IPC and agent admin authorization.
pub const SYS_TASK_IDENTITY_QUERY: usize = 167;

pub const USER_SPACE_MIN: usize = 0x0000_1000;
pub const USER_SPACE_MAX: usize = 0x7FFF_FFFF; // Below 2GB Kernel DRAM
pub const KERNEL_DRAM_START: usize = 0x8000_0000;

/// Validates a userspace virtual range directly against the provided `satp` root
/// without acquiring `SCHEDULER.lock()`. Safe to call while `SCHEDULER` is held.
fn validate_user_range_with_satp(satp: usize, addr: usize, len: usize, write: bool) -> Result<(), i64> {
    let _ = addr.checked_add(len).ok_or(-14i64)?;
    crate::mmu::validate_sv39_user_range(satp, addr, len, write)
}

fn validate_user_range(addr: usize, len: usize, write: bool) -> Result<(), i64> {
    let _ = addr.checked_add(len).ok_or(-14i64)?;
    let satp_from_task = {
        let sched = SCHEDULER.lock();
        let curr_idx = sched.current_task_idx;
        if curr_idx < sched.tasks.len() {
            if let Some(ref aspace) = sched.tasks[curr_idx].address_space {
                if aspace.destroyed || aspace.is_closing() {
                    return Err(-14);
                }
                Some(aspace.satp)
            } else {
                None
            }
        } else {
            None
        }
    };
    let satp = match satp_from_task {
        Some(s) => s,
        None => {
            let s: usize;
            unsafe {
                core::arch::asm!("csrr {0}, satp", out(reg) s, options(nostack, nomem));
            }
            s
        }
    };
    validate_user_range_with_satp(satp, addr, len, write)
}

fn copy_from_user(dst: &mut [u8], addr: usize, len: usize) -> Result<(), i64> {
    if len > dst.len() {
        return Err(-22);
    }
    validate_user_range(addr, len, false)?;
    if len > 0 {
        unsafe {
            crate::mmu::with_user_memory(|| {
                core::ptr::copy_nonoverlapping(addr as *const u8, dst.as_mut_ptr(), len);
            });
        }
    }
    Ok(())
}

fn copy_to_user(addr: usize, src: &[u8]) -> Result<(), i64> {
    validate_user_range(addr, src.len(), true)?;
    if !src.is_empty() {
        unsafe {
            crate::mmu::with_user_memory(|| {
                core::ptr::copy_nonoverlapping(src.as_ptr(), addr as *mut u8, src.len());
            });
        }
    }
    Ok(())
}

fn read_user_string<'a>(addr: usize, len: usize, buf: &'a mut [u8]) -> Result<&'a str, i64> {
    if len > buf.len() {
        return Err(-22);
    }
    copy_from_user(&mut buf[..len], addr, len)?;
    core::str::from_utf8(&buf[..len]).map_err(|_| -22)
}

/// Maps a task name to its stable package id (aarch64 template parity).
/// Task names come from kernel-side image tables (see `images.rs`), so the
/// mapping is authoritative; unknown names fall through unchanged.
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

fn authorize_background_target(caps: &CapabilityTable, caller_pid: u32, raw_target: usize) -> Result<u32, i64> {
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

/// Renders the package catalogue or lifecycle registry into `kbuf` and copies
/// it to the caller. The listing is registry-backed (Step 4): it reports the
/// records the durable package registry actually holds, never a compiled-in
/// catalogue — a fresh device honestly reports an empty catalogue. WHY the
/// gate is `FileSystemRead`: like the x86/AArch64 PackageList /
/// PackageRegistry arms, the enumeration is a read-only query authorised by
/// capability type, not by the caller's slot index.
fn copy_package_listing(caps: &CapabilityTable, addr: usize, len: usize, registry: bool) -> i64 {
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
    let curr_task = SCHEDULER.lock().current_task_id().0 as u32;
    let sched = SCHEDULER.lock();
    let curr_idx = sched.current_task_idx;
    if curr_idx < sched.tasks.len() {
        let task = &sched.tasks[curr_idx];
        if task.id == crate::task::INVALID_PID || task.id == 0 || task.id != curr_task {
            Err(-13)
        } else {
            Ok((task.id, task.cap_table))
        }
    } else {
        Err(-13)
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
/// WHY `SRCH` is refused outright here: x86 narrows it to `SearchService` +
/// the content-index read authority, and this kernel's capability table
/// carries NEITHER class — there is nothing to grant and no search service
/// declared in this kernel's registry. A retrieval verb sent to the inference
/// service is therefore refused fail-closed rather than admitted by omission
/// on the base capability. When the search service is ported here, the
/// authority classes must arrive with it.
///
/// WHY the model-management verbs (`MDIN`/`MDUN`/`MDLD`/`MDUL`) are refused
/// outright here: x86 narrows them to `AiResourceDiscovery`, the platform's
/// own authority over the model namespace. This kernel has no such capability
/// type, so a model-namespace verb sent to the inference service is refused
/// fail-closed. When the model lifecycle is ported here, the authority class
/// must arrive with it.
fn authorize_inference_operation(caps: &CapabilityTable, msg_type: u32) -> Result<(), i64> {
    match &msg_type.to_be_bytes() {
        b"SRCH" => Err(-13),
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

// --------------------------------------------------------------------------------
// Networking socket-table surface (G-1 step 3 of the networking arch-parity
// increment) — the binding of the architecture-neutral net core
// (`interos_kernel_core::net`, shared with the AArch64 port at
// kernel-aarch64/kernel-core) on RISC-V 64.
//
// WHAT IS BOUND: the kernel-core `SocketTable` singleton, its seams, and —
// since G-1 increment 1e — the UDP datapath itself: the virtio-net station,
// the `UdpDatapath` instance, the loopback queue and the rdtime tick source
// (converted to the core's 1 kHz-millisecond unit through the FDT
// timebase-frequency) all live in `crate::net_bind`, and the datapath
// syscalls (22/93/95) call through it. WHAT IS NOT BOUND: TCP and DNS — the
// core has no TCP demultiplexer and no resolver (the datapath module's
// "deliberately NOT extracted" list cites the x86 lines that keep them) —
// and those syscalls answer the named -ENOSYS refusals in `dispatch_syscall`.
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
// - Entropy: RISC-V virt has NO hardware TRNG this kernel can reach — the
//   `SYS_GET_RANDOM` arm fails closed for exactly this reason — so the
//   resolver-port draw refuses `HardwareUnavailable`, fail-closed. This
//   cannot block the wired UDP subset: entropy is drawn only on the resolver
//   reserved-port band (kernel-core/src/net/socket.rs, `authorize_bind_port`),
//   and that band is reachable only through `create_resolver_socket`, whose
//   only caller is `sys_dns_resolve` — syscall 99, a named -ENOSYS refusal on
//   this architecture until the resolver is ported.
// - `ResolverState` answers `Ok(false)` truthfully: no DNS resolver exists on
//   this architecture (syscall 99 is a named refusal), so no query is ever in
//   flight and the resolver reserved-port band stays closed to everyone.
// - `TickSource` is bound in `crate::net_bind` to `rdtime` CONVERTED to the
//   core's 1 kHz-millisecond unit through the board's FDT timebase-frequency
//   (`now_ticks() = rdtime * 1000 / timebase_freq`) — the QEMU `virt` DTB
//   exposes 10 MHz, so raw rdtime ticks are NOT milliseconds and the
//   conversion is the fidelity property (the unit-match analysis lives in
//   that module's documentation); never a hardcoded tick source. The
//   wired-subset operations (21/23/96) take no `now: u64`; only the datapath
//   consumes the tick source.
// - Logging: `interos_kernel_core::net::net_log_line` (the core's console
//   seam) is the sanctioned channel for net log lines; no console is installed
//   on this kernel yet, so such lines are dropped rather than printed through
//   a hardcoded UART. The wired subset logs NOTHING per operation on purpose:
//   netd polls 23/93 on every loop iteration, so per-op logging would be a
//   serial-console flood.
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
/// 1e) through `crate::net_bind::send_datagram`.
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

/// The resolver source-port entropy source: REFUSED, fail-closed.
///
/// WHY fail closed rather than fall back to ticks: the draw exists to add port
/// entropy to the resolver band; a predictable fallback would restore the
/// hole the draw exists to remove, so the refusal is the honest answer — the
/// same one the x86 TRNG refusal produces. See the binding notes for why this
/// cannot block the wired UDP subset.
pub struct UnavailableNetEntropy;

impl interos_kernel_core::net::NetEntropySource for UnavailableNetEntropy {
    fn next_u64(&self) -> Result<u64, interos_kernel_core::net::NetEntropyError> {
        Err(interos_kernel_core::net::NetEntropyError::HardwareUnavailable)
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
        // increment 1e: `DeviceDown` is the datapath's honest refusal while no
        // virtio-net station is bound (no NIC answered the scan, it answered
        // at a legacy transport version, or it refused probe/activate), and
        // `TransmitFailed` is the station refusing a frame.
        NetError::DeviceDown | NetError::TransmitFailed => -19, // -ENODEV
    }
}

/// Dispatches an incoming system call from the given trap frame.
pub fn dispatch_syscall(tf: &mut TrapFrame) {
    let num = tf.regs[17]; // a7
    let a0 = tf.regs[10];  // a0
    let a1 = tf.regs[11];  // a1
    let a2 = tf.regs[12];  // a2
    let _a3 = tf.regs[13]; // a3
    let a3 = tf.regs[13];
    let a4 = tf.regs[14];
    let _a5 = tf.regs[15];

    let is_test = SCHEDULER.lock().tasks.is_empty();

    let res: i64 = match num {
        // 1: Yield
        SYS_YIELD => {
            crate::task::yield_now();
            0
        }

        // 2: Exit
        SYS_EXIT | SYS_EXIT_WITH_CODE => {
            println!("[SYSCALL:EXIT] Task exited with code {}", a0);
            let mut sched = SCHEDULER.lock();
            let curr = sched.current_task_idx;
            if curr < sched.tasks.len() {
                sched.tasks[curr].state = crate::task::TaskState::Terminated;
                sched.tasks[curr].exit_code = Some(a0 as i32);
                // Scrub the terminated task's saved context under this lock,
                // mirroring terminate_task (task.rs) and
                // terminate_and_park_user_task (trap.rs): this direct
                // Terminated transition bypasses both scrubs, and the
                // lifecycle-test flow reaches neither — it returns via
                // return_to_kernel_mode, which restores the global
                // KERNEL_SAVED_CTX, never this task's context. A Terminated
                // task is never scheduled in again (prepare_switch picks Ready
                // tasks only, and only Running tasks flip back to Ready), so
                // nothing reads the context before reap drops the TCB.
                // Known residual, identical to trap.rs's: a later production
                // switch-out re-saves live registers over the scrub.
                sched.tasks[curr].context.zeroize();
            }
            drop(sched);
            if unsafe { !crate::trap::IN_LIFECYCLE_TEST } {
                crate::task::yield_now();
            }
            0
        }

        // 3: Log (cap_slot, msg_ptr, msg_len) — gated on SerialOutput/WRITE
        SYS_LOG => {
            let (msg_ptr, msg_len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2)
            } else {
                (a0, a1)
            };

            // WHY the argument checks run before the capability gate: the
            // range/length validation below is a pure page-table and bounds
            // check — it reads no user byte — and the boot kernel-context
            // probe (main.rs's "Kernel DRAM pointer MUST return -EFAULT")
            // must keep answering -EFAULT exactly as it did before the gate
            // existed. The gate still stands in front of every COPY: no user
            // byte is read for a caller without the capability (the
            // deny-before-copy discipline the IPC arms follow).
            if validate_user_range(msg_ptr, msg_len, false).is_err() {
                -14 // -EFAULT
            } else if msg_len > 1024 {
                -22 // -EINVAL
            } else {
                // Zero ambient authority: a U-mode task may write the kernel
                // log only while it holds an explicit `SerialOutput`
                // capability with `Rights::WRITE` — the x86 `sys_log` gate
                // (kernel/src/syscall/mod.rs), authorised by TYPE and never
                // by the slot the caller names. Registry-launched packages
                // derive this grant from their verified manifest
                // (package::launch's allowlist, RAPP id 1); a task that
                // declared no id 1 is refused -EACCES. Kernel-internal
                // println paths are unaffected — this gate guards the U-mode
                // syscall only.
                match get_caller_identity_and_caps() {
                    Err(err) => err,
                    Ok((_, caps)) => {
                        if !caps.authorize_capability(CapabilityType::SerialOutput, Rights::WRITE) {
                            -13 // -EACCES: no serial.output write authority
                        } else {
                            let mut kbuf = [0u8; 1024];
                            if copy_from_user(&mut kbuf, msg_ptr, msg_len).is_err() {
                                -14
                            } else if let Ok(s) = core::str::from_utf8(&kbuf[..msg_len]) {
                                let trimmed = s.trim_end_matches('\n');
                                println!("{}", trimmed);
                                0
                            } else {
                                -22 // -EINVAL (Invalid UTF-8)
                            }
                        }
                    }
                }
            }
        }

        // --- Networking socket-table surface (G-1 step 3): wired subset -----
        // 21: NetSocket (SDK `net_socket`, syscall1: a0 = local port). x86
        // parity (`sys_net_socket`): the capability gate runs before the
        // socket table is touched, and the table's own seam re-checks the same
        // authority (`SocketCapabilityGate`) — a capability that exists is not
        // the same as one the caller may spend right now. The port policy
        // (privileged band, resolver reserved band, port-in-use) is enforced
        // inside the kernel-core `SocketTable::create_socket`. WHY the gate is
        // `NetworkSocket/WRITE`: that is the x86 check, verbatim.
        SYS_NET_SOCKET => {
            match get_caller_identity_and_caps() {
                Err(err) => err,
                Ok((caller_pid, caps)) => {
                    if caps
                        .check(CapabilityType::NetworkSocket, Rights::WRITE)
                        .is_err()
                    {
                        -13 // -EACCES: no net.socket creation authority
                    } else {
                        let port = a0 as u16;
                        let gate = NetCapabilityGate { caps: &caps };
                        let res = NET_SOCKET_TABLE.lock().create_socket(
                            caller_pid,
                            port,
                            &gate,
                            &interos_kernel_core::net::UnlimitedSocketQuota,
                            &UnavailableNetEntropy,
                            &NoNetworkResolver,
                        );
                        match res {
                            Ok(id) => id.0 as i64,
                            Err(err) => map_net_error(err),
                        }
                    }
                }
            }
        }
        // 23: NetRecvFrom (SDK `net_recvfrom`, syscall3: a0 = socket id,
        // a1 = output buffer, a2 = output length). x86 parity
        // (`sys_net_recvfrom` + the 23 dispatch arm): the receive authority is
        // checked before the table is touched and before a single user byte is
        // written (deny-before-copy), the socket's owner identity is enforced
        // inside the table (`recv_owned`), and the 2048-byte bound mirrors the
        // x86 arm's. An empty queue answers -EAGAIN — the honest "nothing
        // received yet", which is what every wired receive answers until the
        // datapath port can fill a queue.
        SYS_NET_RECVFROM => {
            match get_caller_identity_and_caps() {
                Err(err) => err,
                Ok((caller_pid, caps)) => {
                    if caps
                        .check(CapabilityType::NetworkReceive, Rights::READ)
                        .is_err()
                    {
                        -13 // -EACCES: no net.receive authority
                    } else {
                        let len = a2 as usize;
                        if len > NET_PAYLOAD_MAX {
                            -22 // -EINVAL
                        } else {
                            let sock_id = interos_kernel_core::net::SocketId(a0 as u32);
                            let gate = NetCapabilityGate { caps: &caps };
                            let mut kbuf = [0u8; NET_PAYLOAD_MAX];
                            let res = NET_SOCKET_TABLE.lock().recv_owned(
                                sock_id,
                                caller_pid,
                                &mut kbuf[..len],
                                &gate,
                            );
                            match res {
                                Ok((bytes, _, _)) => match copy_to_user(a1, &kbuf[..bytes]) {
                                    Err(err) => err,
                                    Ok(()) => bytes as i64,
                                },
                                Err(err) => map_net_error(err),
                            }
                        }
                    }
                }
            }
        }
        // 96: NetCloseSocket (SDK `net_close_socket`, syscall1: a0 = socket
        // id). x86 parity (`sys_net_close_socket`): NO capability is consulted
        // — ownership is the authority — and the table enforces the owner
        // identity (`close_owned`), returning the quota reservation on success.
        // A foreign id is -EACCES; an unknown id answers -EAGAIN (the table
        // reports "not there" as NoPacketAvailable, mapped in `map_net_error`).
        SYS_NET_CLOSE_SOCKET => {
            match get_caller_identity_and_caps() {
                Err(err) => err,
                Ok((caller_pid, _caps)) => {
                    let sock_id = interos_kernel_core::net::SocketId(a0 as u32);
                    match NET_SOCKET_TABLE.lock().close_owned(
                        sock_id,
                        caller_pid,
                        &interos_kernel_core::net::UnlimitedSocketQuota,
                    ) {
                        Ok(()) => 0,
                        Err(err) => map_net_error(err),
                    }
                }
            }
        }
        // --- Networking datapath surface (G-1 increment 1e): live arms ------
        // 22: NetSendTo (SDK `net_sendto`, syscall4: a0 = dst_ip — the four
        // address octets packed big-endian into a u32 by the SDK's
        // `u32::from_be_bytes` encoding — a1 = dst_port, a2 = payload
        // pointer, a3 = payload length). x86 parity
        // (kernel/src/syscall/mod.rs arm 22 + `sys_net_sendto`), with this
        // kernel's deny-before-copy discipline in front: caller identity and
        // the NetworkSend/WRITE gate run BEFORE anything else — stricter than
        // x86's dispatch order, which copies the payload first — so no user
        // byte is read for a caller without the authority (the 23 arm and
        // SYS_LOG follow the same rule). The 2048-byte bound and the fixed
        // source port 49152 are the x86 arm's ("fixed-port" semantics: the
        // send path never consults the socket table). The single debit happens
        // inside the net layer — the core's authorize-then-debit order, x86's
        // WHY: a refused send must never consume byte allowance — and this
        // kernel has no process budget to debit, so the budget seam is the
        // declared absence (`UnlimitedNetworkBudget`, passed inside the
        // `crate::net_bind` send engine).
        SYS_NET_SENDTO => {
            match get_caller_identity_and_caps() {
                Err(err) => err,
                Ok((caller_pid, caps)) => {
                    if caps
                        .check(CapabilityType::NetworkSend, Rights::WRITE)
                        .is_err()
                    {
                        -13 // -EACCES: no net.send authority
                    } else {
                        let len = a3 as usize;
                        if len > NET_PAYLOAD_MAX {
                            -22 // -EINVAL
                        } else {
                            let dst_ip =
                                interos_kernel_core::net::Ipv4Address((a0 as u32).to_be_bytes());
                            let dst_port = a1 as u16;
                            let mut payload = [0u8; NET_PAYLOAD_MAX];
                            let copied = if len > 0 {
                                copy_from_user(&mut payload[..len], a2, len)
                            } else {
                                Ok(())
                            };
                            match copied {
                                Err(err) => err, // -EFAULT (the copy's own errno)
                                Ok(()) => {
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
                            }
                        }
                    }
                }
            }
        }
        // 93: NetworkPoll (SDK `network_poll`, syscall0: no arguments). x86
        // parity (`sys_network_poll`): the receive authority is checked before
        // the device is touched. x86 spends one invocation of the delegated
        // NetworkReceive/READ lease here; this kernel has no lease machinery,
        // so the declared step-3 simplification collapses the spend to the
        // presence check (the binding notes above). The poll itself is the
        // core's `poll_network_interface` with its bounded frame budget
        // (MAX_POLL_BUDGET = 32): the loopback-first drain, the Ethernet L2
        // destination filter, the ARP state machine, the IPv4 accept rules and
        // the UDP checksum gate, delivering into NET_SOCKET_TABLE. With no
        // station device bound (no virtio-net answered the scan in
        // `crate::net_bind`), the honest answer is -ENODEV: this platform has
        // no device that can carry a frame, and the glue refuses instead of
        // fabricating one.
        SYS_NETWORK_POLL => {
            match get_caller_identity_and_caps() {
                Err(err) => err,
                Ok((_caller_pid, caps)) => {
                    if caps
                        .check(CapabilityType::NetworkReceive, Rights::READ)
                        .is_err()
                    {
                        -13 // -EACCES: no net.receive authority
                    } else {
                        match crate::net_bind::poll_datapath() {
                            Ok(frames) => frames as i64,
                            Err(err) => map_net_error(err),
                        }
                    }
                }
            }
        }
        // 95: NetSendSocket (SDK `net_send_socket`, syscall5: a0 = socket id,
        // a1 = dst_ip (big-endian-packed u32), a2 = dst_port, a3 = payload
        // pointer, a4 = payload length). x86 parity (`sys_net_send_socket`):
        // caller identity + the NetworkSend/WRITE gate before the socket table
        // or the budget is touched (a refused send must not debit the
        // background allowance — the single debit stays inside the net layer,
        // x86's WHY). Then the socket's owner identity and bound state are
        // proven BEFORE any user byte is read: the source port is the socket's
        // own bound port (x86's socket-owned-port semantics, the counterpart
        // to 22's fixed 49152). A wrong-owner or unbound socket is -EACCES; an
        // unknown id is -EINVAL (x86's InvalidArguments in this kernel's errno
        // dialect — map_net_error's declared mapping).
        SYS_NET_SEND_SOCKET => {
            match get_caller_identity_and_caps() {
                Err(err) => err,
                Ok((caller_pid, caps)) => {
                    if caps
                        .check(CapabilityType::NetworkSend, Rights::WRITE)
                        .is_err()
                    {
                        -13 // -EACCES: no net.send authority
                    } else {
                        let len = a4 as usize;
                        if len > NET_PAYLOAD_MAX {
                            -22 // -EINVAL
                        } else {
                            let sock_id = interos_kernel_core::net::SocketId(a0 as u32);
                            // The owner/bound proof in a SEPARATE, earlier
                            // acquisition: the table guard drops here, before
                            // the user copy and before `net_bind` takes the
                            // datapath locks — the lock order's no-cycle rule
                            // (net_bind.rs, module docs).
                            let src_port_proof = {
                                let table = NET_SOCKET_TABLE.lock();
                                match table.get(sock_id) {
                                    Some(sock)
                                        if sock.owner_task_id == caller_pid && sock.is_bound =>
                                    {
                                        Ok(sock.local_port)
                                    }
                                    Some(_) => Err(-13), // -EACCES: foreign or unbound socket
                                    None => Err(-22),    // -EINVAL: no socket by that id
                                }
                            };
                            let dst_ip =
                                interos_kernel_core::net::Ipv4Address((a1 as u32).to_be_bytes());
                            let dst_port = a2 as u16;
                            let mut payload = [0u8; NET_PAYLOAD_MAX];
                            // The owner/bound proof gates the copy: no user
                            // byte is read for a foreign or unbound socket
                            // (the 95 arm's deny-before-copy discipline, the
                            // x86 owner-check-before-marshal order).
                            match src_port_proof {
                                Err(err) => err, // -EACCES / -EINVAL
                                Ok(src_port) => {
                                    let copied = if len > 0 {
                                        copy_from_user(&mut payload[..len], a3, len)
                                    } else {
                                        Ok(())
                                    };
                                    match copied {
                                        Err(err) => err, // -EFAULT (the copy's own errno)
                                        Ok(()) => {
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
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // --- Networking named -ENOSYS refusals ------------------------------
        // The TCP/DNS surface (94/97/98/99/100) is NOT ported on this
        // architecture. The UDP datapath (22/93/95) IS bound since G-1
        // increment 1e — the virtio-net station, the kernel-core `UdpDatapath`
        // in `crate::net_bind`, and the live arms above — so what remains
        // refused is exactly the genuinely-unported numbers, and the refusal
        // set shrinking as the port lands is the honest direction. The source
        // of truth for what is and is not in the shared core is
        // `kernel-aarch64/kernel-core/src/net/socket.rs:11-16` (the UDP socket
        // table only — the TCP connection table and TCP constants are
        // deliberately not extracted; the same core serves this architecture)
        // and the datapath module's "What is deliberately NOT extracted" list
        // (`kernel-aarch64/kernel-core/src/net/datapath.rs`: TCP demux,
        // IPv6/ICMPv6, DNS, with the x86 citations). Until those land, these
        // numbers answer -ENOSYS BY NAME rather than through the catch-all, so
        // the partial surface is legible: syscalls
        // 21/22/23/93/95/96 are live; TCP/DNS pending. WHY no capability
        // check here: an authority that cannot be spent must not be implied —
        // probing these numbers with or without a grant must answer
        // identically (probe §D.4).
        SYS_TCP_CONNECT | SYS_TCP_SEND | SYS_TCP_RECV | SYS_DNS_RESOLVE | SYS_TCP_CLOSE => -38,

        // 4: GetTicks
        SYS_GET_TICKS => {
            let ticks: u64;
            unsafe {
                core::arch::asm!("rdtime {}", out(reg) ticks);
            }
            ticks as i64
        }

        // 5: IpcSend
        SYS_IPC_SEND => {
            let Ok(recipient) = u32::try_from(a0) else { return { tf.regs[10] = (-22i64) as usize; }; };
            let Ok(msg_type) = u32::try_from(a1) else { return { tf.regs[10] = (-22i64) as usize; }; };
            let addr = a2;
            let raw_len = _a3 as usize;
            if raw_len > crate::ipc::IPC_MAX_PAYLOAD {
                -22
            } else {
                let len = raw_len;

                match get_caller_identity_and_caps() {
                    Err(err) => err,
                    Ok((curr_id, caps)) => {
                        // Zero ambient authority: a send classified as
                        // inference/AI — a send whose destination is the
                        // declared inference service — requires the explicit
                        // `ai.inference` capability (x86_64 `sys_ipc_send`
                        // parity, audit finding F2). Every application on
                        // this kernel is minted an untargeted IpcSend/INVOKE
                        // at launch, so without this gate any app could
                        // address the aid slot with a plain IPC grant. The
                        // classification is by destination, never by message
                        // kind, and it runs before a single candidate byte is
                        // read (the same deny-before-copy discipline as the
                        // rule below).
                        let inference_refusal = if recipient_is_inference_service(recipient) {
                            if !caps.authorize_capability(
                                crate::capability::CapabilityType::InferenceService,
                                crate::capability::Rights::READ,
                            ) && !caps.authorize_capability(
                                crate::capability::CapabilityType::InferenceService,
                                crate::capability::Rights::INVOKE,
                            ) {
                                // No ai.inference, no inference service.
                                Some(-13)
                            } else {
                                // `ai.inference` permits a model to be asked
                                // a question. It is not authority over the
                                // shared content index, the model namespace or
                                // the device filesystem; those verbs travel to
                                // the same broker, so the message kind narrows
                                // the authority only after the destination has
                                // been proven to be aid.
                                authorize_inference_operation(&caps, msg_type).err()
                            }
                        } else {
                            None
                        };
                        if let Some(refusal) = inference_refusal {
                            refusal
                        } else if caps
                            // Fail closed BEFORE copying the user buffer when
                            // the caller lacks IpcSend/INVOKE on the recipient.
                            .check_targeted(
                                crate::capability::CapabilityType::IpcSend,
                                crate::capability::Rights::INVOKE,
                                recipient,
                            )
                            .is_err()
                        {
                            -13
                        } else {
                            let mut kbuf = [0u8; crate::ipc::IPC_MAX_PAYLOAD];
                            if len > 0 && copy_from_user(&mut kbuf, addr, len).is_err() {
                                -14
                            } else if len == 0 && addr >= KERNEL_DRAM_START {
                                -14
                            } else {
                                let mut router = crate::ipc::IPC_ROUTER.lock();
                                match router.send(&caps, curr_id, recipient, msg_type, &kbuf[..len]) {
                                    Ok(_) => len as i64,
                                    Err(crate::ipc::IpcError::CapabilityDenied(_)) => -13,
                                    Err(crate::ipc::IpcError::TargetNotFound) => -3,
                                    Err(crate::ipc::IpcError::MailboxFull) => -11, // -EAGAIN
                                    Err(crate::ipc::IpcError::MailboxEmpty) => -11,
                                    Err(crate::ipc::IpcError::MessageTooLarge) => -22,
                                }
                            }
                        }
                    }
                }
            }
        }

        // 6: IpcRecv
        SYS_IPC_RECV => {
            let (addr, max_len) = if a0 < 0x1000 && (a1 >= 0x1000 || a2 > 0 || a1 == 0) {
                (a1, (a2 as usize).min(crate::ipc::IPC_MAX_PAYLOAD))
            } else {
                (a0, (a1 as usize).min(crate::ipc::IPC_MAX_PAYLOAD))
            };

            match get_caller_identity_and_caps() {
                Err(err) => err,
                Ok((curr_id, caps)) => {
                    if let Err(err) = if max_len > 0 {
                        validate_user_range(addr, max_len, true)
                    } else {
                        Ok(())
                    } {
                        err
                    } else {
                        let recv_res = {
                            let mut router = crate::ipc::IPC_ROUTER.lock();
                            router.receive(&caps, curr_id)
                        };
                        match recv_res {
                            Ok(msg) => {
                                let to_copy = msg.len.min(max_len);
                                if to_copy > 0 {
                                    if let Err(err) = copy_to_user(addr, &msg.payload[..to_copy]) {
                                        err
                                    } else {
                                        to_copy as i64
                                    }
                                } else {
                                    0
                                }
                            }
                            Err(crate::ipc::IpcError::MailboxEmpty) => -11, // -EAGAIN
                            Err(crate::ipc::IpcError::CapabilityDenied(_)) => -13,
                            Err(_) => -1,
                        }
                    }
                }
            }
        }

        SYS_IPC_RECV_META => {
            let a4 = tf.regs[14];
            let (addr, max_len, sender_ptr, type_ptr) = if a0 < 0x1000 {
                (a1, (a2 as usize).min(crate::ipc::IPC_MAX_PAYLOAD), _a3, a4)
            } else {
                (a0, (a1 as usize).min(crate::ipc::IPC_MAX_PAYLOAD), a2, _a3)
            };

            match get_caller_identity_and_caps() {
                Err(err) => err,
                Ok((curr_id, caps)) => {
                    let precheck = (|| -> Result<(), i64> {
                        if max_len > 0 {
                            validate_user_range(addr, max_len, true)?;
                        }
                        if sender_ptr != 0 {
                            if (sender_ptr & 7) != 0 {
                                return Err(-22);
                            }
                            validate_user_range(sender_ptr, 8, true)?;
                        }
                        if type_ptr != 0 {
                            if (type_ptr & 3) != 0 {
                                return Err(-22);
                            }
                            validate_user_range(type_ptr, 4, true)?;
                        }
                        Ok(())
                    })();
                    if let Err(err) = precheck {
                        err
                    } else {
                        let recv_res = {
                            let mut router = crate::ipc::IPC_ROUTER.lock();
                            router.receive(&caps, curr_id)
                        };
                        match recv_res {
                            Ok(msg) => {
                                let to_copy = msg.len.min(max_len);
                                if to_copy > 0 {
                                    if let Err(err) = copy_to_user(addr, &msg.payload[..to_copy]) {
                                        return {
                                            tf.regs[10] = err as usize;
                                        };
                                    }
                                }
                                if sender_ptr != 0 {
                                    if let Err(err) = copy_to_user(sender_ptr, &(msg.sender as u64).to_le_bytes()) {
                                        return {
                                            tf.regs[10] = err as usize;
                                        };
                                    }
                                }
                                if type_ptr != 0 {
                                    if let Err(err) = copy_to_user(type_ptr, &msg.msg_type.to_le_bytes()) {
                                        return {
                                            tf.regs[10] = err as usize;
                                        };
                                    }
                                }
                                to_copy as i64
                            }
                            Err(crate::ipc::IpcError::MailboxEmpty) => -11,
                            Err(crate::ipc::IpcError::CapabilityDenied(_)) => -13,
                            Err(_) => -1,
                        }
                    }
                }
            }
        }

        // 7: GetTaskId
        SYS_GET_TASK_ID => {
            if is_test {
                1
            } else {
                let pid = SCHEDULER.lock().current_pid();
                if pid == crate::task::INVALID_PID || pid == 0 {
                    -13
                } else {
                    pid as i64
                }
            }
        }

        // 8: FsOpen
        SYS_FS_OPEN => {
            if is_test || a0 == 0 {
                -13
            } else {
                let (path_ptr, path_len, rights) = if a0 < 0x1000 && a2 > 0 {
                    (a1, a2 as usize, a3 as u32)
                } else {
                    (a0, a1 as usize, a2 as u32)
                };
                if path_len == 0 || path_len > 256 {
                    -22
                } else {
                    let mut pbuf = [0u8; 256];
                    let path = match read_user_string(path_ptr, path_len, &mut pbuf) {
                        Ok(s) => s,
                        Err(e) => return { tf.regs[10] = e as usize; },
                    };
                    let (caller_pid, caps) = match get_caller_identity_and_caps() {
                        Ok(p) => p,
                        Err(e) => return { tf.regs[10] = e as usize; },
                    };
                    match crate::vfs::GLOBAL_VFS.lock().open(caller_pid, path, rights, &caps) {
                        Ok(fd) => fd as i64,
                        Err(e) => e,
                    }
                }
            }
        }

        // 9: FsRead
        SYS_FS_READ => {
            if is_test || a0 == 0 {
                -13
            } else {
                let (fd, buf_ptr, buf_len) = if a0 < 0x1000 && a2 > 0 {
                    (a1 as u32, a2, a3 as usize)
                } else {
                    (a0 as u32, a1, a2 as usize)
                };
                if buf_len == 0 {
                    0
                } else if let Err(e) = validate_user_range(buf_ptr, buf_len, true) {
                    e
                } else {
                    let (caller_pid, caps) = match get_caller_identity_and_caps() {
                        Ok(p) => p,
                        Err(e) => return { tf.regs[10] = e as usize; },
                    };
                    let mut kbuf = alloc::vec![0u8; buf_len.min(65536)];
                    let n = match crate::vfs::GLOBAL_VFS.lock().read(caller_pid, fd, &mut kbuf, &caps) {
                        Ok(n) => n,
                        Err(e) => return { tf.regs[10] = e as usize; },
                    };
                    if n > 0 {
                        if let Err(e) = copy_to_user(buf_ptr, &kbuf[..n]) {
                            return { tf.regs[10] = e as usize; };
                        }
                    }
                    n as i64
                }
            }
        }

        SYS_FS_READ_AT => {
            if is_test || a0 == 0 {
                -13
            } else {
                let (fd, buf_ptr, buf_len, offset) = if a0 < 0x1000 && a2 > 0 {
                    (a1 as u32, a2, a3 as usize, a4 as usize)
                } else {
                    (a0 as u32, a1, a2 as usize, a3 as usize)
                };
                if buf_len == 0 {
                    0
                } else if let Err(e) = validate_user_range(buf_ptr, buf_len, true) {
                    e
                } else {
                    let (caller_pid, caps) = match get_caller_identity_and_caps() {
                        Ok(p) => p,
                        Err(e) => return { tf.regs[10] = e as usize; },
                    };
                    let mut kbuf = alloc::vec![0u8; buf_len.min(65536)];
                    let n = match crate::vfs::GLOBAL_VFS.lock().read_at(caller_pid, fd, offset, &mut kbuf, &caps) {
                        Ok(n) => n,
                        Err(e) => return { tf.regs[10] = e as usize; },
                    };
                    if n > 0 {
                        if let Err(e) = copy_to_user(buf_ptr, &kbuf[..n]) {
                            return { tf.regs[10] = e as usize; };
                        }
                    }
                    n as i64
                }
            }
        }

        // 10: FsWrite
        SYS_FS_WRITE => {
            if is_test || a0 == 0 {
                -13
            } else {
                let (fd, buf_ptr, buf_len) = if a0 < 0x1000 && a2 > 0 {
                    (a1 as u32, a2, a3 as usize)
                } else {
                    (a0 as u32, a1, a2 as usize)
                };
                if buf_len == 0 {
                    0
                } else if buf_len > 1024 * 1024 {
                    -22
                } else {
                    let (caller_pid, caps) = match get_caller_identity_and_caps() {
                        Ok(p) => p,
                        Err(e) => return { tf.regs[10] = e as usize; },
                    };
                    let mut kbuf = alloc::vec![0u8; buf_len];
                    if let Err(e) = copy_from_user(&mut kbuf, buf_ptr, buf_len) {
                        e
                    } else {
                        match crate::vfs::GLOBAL_VFS.lock().write(caller_pid, fd, &kbuf, &caps) {
                            Ok(n) => n as i64,
                            Err(e) => e,
                        }
                    }
                }
            }
        }

        // 11: FsClose
        SYS_FS_CLOSE => {
            if is_test || a0 == 0 {
                -13
            } else {
                let fd = if a0 < 0x1000 && a1 > 0 { a1 as u32 } else { a0 as u32 };
                let (caller_pid, _) = match get_caller_identity_and_caps() {
                    Ok(p) => p,
                    Err(e) => return { tf.regs[10] = e as usize; },
                };
                match crate::vfs::GLOBAL_VFS.lock().close(caller_pid, fd) {
                    Ok(()) => 0,
                    Err(e) => e,
                }
            }
        }

        SYS_FS_STAT => {
            let (path_ptr, path_len, out_ptr, out_len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2 as usize, a3, a4 as usize)
            } else {
                (a0, a1 as usize, a2, a3 as usize)
            };
            if path_len == 0 || path_len > 256 || out_len < 96 {
                -22
            } else {
                let mut pbuf = [0u8; 256];
                let path = match read_user_string(path_ptr, path_len, &mut pbuf) {
                    Ok(s) => s,
                    Err(e) => return { tf.regs[10] = e as usize; },
                };
                let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                    Ok(p) => p,
                    Err(e) => return { tf.regs[10] = e as usize; },
                };
                let mut stat_buf = [0u8; 96];
                match crate::vfs::GLOBAL_VFS.lock().stat(path, &mut stat_buf, &caps) {
                    Ok(n) => {
                        if let Err(e) = copy_to_user(out_ptr, &stat_buf[..n]) {
                            return { tf.regs[10] = e as usize; };
                        }
                        n as i64
                    }
                    Err(e) => e,
                }
            }
        }

        SYS_FS_LIST => {
            let (path_ptr, path_len, out_ptr, out_len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2 as usize, a3, a4 as usize)
            } else {
                (a0, a1 as usize, a2, a3 as usize)
            };
            if path_len == 0 || path_len > 256 || out_len == 0 {
                -22
            } else {
                let mut pbuf = [0u8; 256];
                let path = match read_user_string(path_ptr, path_len, &mut pbuf) {
                    Ok(s) => s,
                    Err(e) => return { tf.regs[10] = e as usize; },
                };
                let (_caller_pid, caps) = match get_caller_identity_and_caps() {
                    Ok(p) => p,
                    Err(e) => return { tf.regs[10] = e as usize; },
                };
                let mut list_buf = alloc::vec![0u8; out_len.min(4096)];
                match crate::vfs::GLOBAL_VFS.lock().list(path, &mut list_buf, &caps) {
                    Ok(n) => {
                        if n > 0 {
                            if let Err(e) = copy_to_user(out_ptr, &list_buf[..n]) {
                                return { tf.regs[10] = e as usize; };
                            }
                        }
                        n as i64
                    }
                    Err(e) => e,
                }
            }
        }

        SYS_FS_SYNC => {
            match crate::vfs::GLOBAL_VFS.lock().sync() {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        SYS_FS_UNLINK => {
            let (path_ptr, path_len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2)
            } else {
                (a0, a1)
            };
            if path_len == 0 || path_len > 256 {
                -22
            } else {
                let mut pbuf = [0u8; 256];
                match read_user_string(path_ptr, path_len, &mut pbuf) {
                    Ok(path) => match get_caller_identity_and_caps() {
                        Ok((_caller_pid, caps)) => match crate::vfs::GLOBAL_VFS.lock().unlink(path, &caps) {
                            Ok(()) => 0,
                            Err(e) => e,
                        },
                        Err(e) => e,
                    },
                    Err(e) => e,
                }
            }
        }

        SYS_FS_MKDIR => {
            let (path_ptr, path_len) = if a0 < 0x1000 && a2 > 0 {
                (a1, a2)
            } else {
                (a0, a1)
            };
            if path_len == 0 || path_len > 256 {
                -22
            } else {
                let mut pbuf = [0u8; 256];
                match read_user_string(path_ptr, path_len, &mut pbuf) {
                    Ok(path) => match get_caller_identity_and_caps() {
                        Ok((_caller_pid, caps)) => match crate::vfs::GLOBAL_VFS.lock().mkdir(path, &caps) {
                            Ok(_) => 0,
                            Err(e) => e,
                        },
                        Err(e) => e,
                    },
                    Err(e) => e,
                }
            }
        }

        // 28: Platform query
        SYS_HAL_QUERY_PLATFORM => {
            let (addr, len) = if a0 < 0x1000 && a2 > 0 { (a1, a2) } else { (a0, a1) };
            let s = b"riscv64-qemu-phone";
            let to_copy = s.len().min(len);
            match copy_to_user(addr, &s[..to_copy]) {
                Ok(()) => to_copy as i64,
                Err(err) => err,
            }
        }

        // 62: EventPoll
        SYS_EVENT_POLL => {
            let (caller_pid, has_cap) = match get_caller_identity_and_caps() {
                Ok((pid, caps)) => {
                    let ok = caps.check(crate::capability::CapabilityType::EventPoll, crate::capability::Rights::READ).is_ok();
                    (pid, ok)
                }
                Err(_) => (crate::task::INVALID_PID, false),
            };
            if !has_cap {
                -13
            } else {
                crate::task::yield_now();
                crate::input_queue::service_serial_commands();
                let has_input = crate::input_queue::INPUT_QUEUE.lock().has_events_for_task(caller_pid);
                let mut mask = 0x08; // EVENT_TIMER_TICK
                if has_input {
                    mask |= 0x10; // EVENT_TOUCH_INPUT
                }
                mask
            }
        }

        // 69: SurfaceCreate
        SYS_SURFACE_CREATE => {
            let (caller_pid, has_cap) = match get_caller_identity_and_caps() {
                Ok((pid, caps)) => {
                    let ok = caps.check(crate::capability::CapabilityType::DisplayServer, crate::capability::Rights::WRITE).is_ok();
                    (pid, ok)
                }
                Err(_) => (crate::task::INVALID_PID, false),
            };
            if !has_cap {
                -13
            } else {
                let (width, height, z_order) = if a0 < 0x1000 && a2 > 0 {
                    (a1 as u32, a2 as u32, _a3 as u32)
                } else {
                    (a0 as u32, a1 as u32, a2 as u32)
                };
                match crate::display::SURFACE_MANAGER.lock().create_surface(caller_pid, width, height, z_order) {
                    Ok(id) => id as i64,
                    Err(e) => e,
                }
            }
        }

        // 70: SurfaceFlip
        SYS_SURFACE_FLIP => {
            let has_cap = match get_caller_identity_and_caps() {
                Ok((_, caps)) => caps.check(crate::capability::CapabilityType::DisplayServer, crate::capability::Rights::WRITE).is_ok(),
                Err(_) => false,
            };
            if !has_cap {
                -13
            } else {
                let count = crate::display::SURFACE_MANAGER.lock().flip();
                count as i64
            }
        }

        // 71: TouchPoll
        SYS_TOUCH_POLL => {
            let (caller_pid, has_cap) = match get_caller_identity_and_caps() {
                Ok((pid, caps)) => {
                    let ok = caps.check(crate::capability::CapabilityType::InputDevice, crate::capability::Rights::READ).is_ok();
                    (pid, ok)
                }
                Err(_) => (crate::task::INVALID_PID, false),
            };
            if !has_cap {
                -13
            } else {
                crate::input_queue::service_serial_commands();
                if let Some(ev) = crate::input_queue::INPUT_QUEUE.lock().pop_for_task(caller_pid) {
                    (ev.x & 0xFFFF) as i64 | (((ev.y & 0xFFFF) as i64) << 16)
                } else {
                    0
                }
            }
        }

        // 73: SurfaceWrite
        SYS_SURFACE_WRITE => {
            let (caller_pid, has_cap) = match get_caller_identity_and_caps() {
                Ok((pid, caps)) => {
                    let ok = caps.check(crate::capability::CapabilityType::DisplayServer, crate::capability::Rights::WRITE).is_ok();
                    (pid, ok)
                }
                Err(_) => (crate::task::INVALID_PID, false),
            };
            if !has_cap {
                -13
            } else {
                let a4 = tf.regs[14];
                let (surface_id, offset, pixel_ptr, pixel_count) = if a0 == 0 {
                    (a1 as u32, a2 as usize, _a3, a4 as usize)
                } else if a0 < 0x1000 && _a3 >= 0x1000 && a2 < 0x1000 {
                    (a1 as u32, a2 as usize, _a3, a4 as usize)
                } else {
                    (a0 as u32, a1 as usize, a2, _a3 as usize)
                };

                if (pixel_ptr & 3) != 0 {
                    -22
                } else if let Some(byte_len) = pixel_count.checked_mul(4) {
                    if let Err(err) = validate_user_range(pixel_ptr, byte_len, false) {
                        err
                    } else if pixel_count == 0 {
                        0
                    } else {
                        let mut written = 0usize;
                        let mut kbuf = [0u8; 256 * 4];
                        let mut write_res: i64 = 0;
                        while written < pixel_count {
                            let chunk = (pixel_count - written).min(256);
                            let src_addr = match written.checked_mul(4).and_then(|b| pixel_ptr.checked_add(b)) {
                                Some(a) => a,
                                None => {
                                    write_res = -14;
                                    break;
                                }
                            };
                            if let Err(err) = copy_from_user(&mut kbuf[..chunk * 4], src_addr, chunk * 4) {
                                write_res = err;
                                break;
                            }
                            let mut sm = crate::display::SURFACE_MANAGER.lock();
                            if let Some(s) = sm.surfaces.iter_mut().find(|s| s.id == surface_id) {
                                if s.owner_task != caller_pid {
                                    write_res = -13;
                                    break;
                                }
                                let dst_off = match offset.checked_add(written) {
                                    Some(o) if o < s.pixels.len() => o,
                                    _ => {
                                        write_res = if written == 0 { -22 } else { written as i64 };
                                        break;
                                    }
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
                                // H-01 follow-up (truth at the write boundary):
                                // the owner has just drawn into this surface.
                                // Latch has_frame under the same SURFACE_MANAGER
                                // lock acquisition as the pixel copy, so the
                                // latch is truthful when written; flip()'s
                                // repair_frame_latches remains defence-in-depth
                                // for any other unlatched pixel-writing path.
                                // WHY inline instead of routing through
                                // SurfaceManager::write_surface: this handler
                                // streams user pixels in 256-pixel chunks
                                // through a fixed stack buffer (zero heap, as
                                // the no_std syscall path requires) with
                                // explicit NE-byte assembly, while
                                // write_surface takes a single kernel-resident
                                // &[u32] and its one-shot Err(-22) does not map
                                // onto this handler's partial-write semantics
                                // (a chunk starting past the surface end after
                                // pixels landed returns the count written so
                                // far). copy_len >= 1 always holds at this
                                // point (the loop runs only while written <
                                // pixel_count with pixel_count > 0, and dst_off
                                // is guarded < s.pixels.len()), so the latch is
                                // set exactly when at least one pixel landed --
                                // the same "any successful owner write is a
                                // drawn frame" contract write_surface carries;
                                // the blend loop's per-pixel alpha gate remains
                                // the backstop against transparent frames.
                                s.has_frame = true;
                                written += copy_len;
                                write_res = written as i64;
                                if copy_len < chunk {
                                    break;
                                }
                            } else {
                                write_res = -2;
                                break;
                            }
                        }
                        write_res
                    }
                } else {
                    -22
                }
            }
        }

        // 74: SurfaceDestroy
        SYS_SURFACE_DESTROY => {
            let (caller_pid, is_admin, has_cap) = match get_caller_identity_and_caps() {
                Ok((pid, caps)) => {
                    let admin = caps.check(crate::capability::CapabilityType::DisplayServer, crate::capability::Rights::ADMIN).is_ok()
                        || caps.check(crate::capability::CapabilityType::SystemResource, crate::capability::Rights::ADMIN).is_ok();
                    let ok = caps.check(crate::capability::CapabilityType::DisplayServer, crate::capability::Rights::WRITE).is_ok() || admin;
                    (pid, admin, ok)
                }
                Err(_) => (crate::task::INVALID_PID, false, false),
            };
            if !has_cap {
                -13
            } else {
                let surface_id = if a0 < 0x1000 && a1 > 0 { a1 as u32 } else { a0 as u32 };
                match crate::display::SURFACE_MANAGER.lock().destroy_surface(surface_id, caller_pid, is_admin) {
                    Ok(_) => 0,
                    Err(e) => e,
                }
            }
        }

        // 81: ServiceList
        SYS_SERVICE_LIST => {
            // Capability gate: the service snapshot is privileged metadata.
            // Launcher/compositor hold SystemResource rw_admin via the service
            // supervisor; settings/agent_manager get it rw via app launch
            // (see the app-launch SystemResource grant below). All other apps
            // are denied fail-closed. Gating on READ keeps the grant minimal
            // for this read-only query.
            let is_allowed = match get_caller_identity_and_caps() {
                Ok((_pid, caps)) => caps
                    .check(
                        crate::capability::CapabilityType::SystemResource,
                        crate::capability::Rights::READ,
                    )
                    .is_ok(),
                Err(_) => false,
            };
            if !is_allowed {
                -13 // -EACCES: service enumeration is privileged
            } else {
                let (addr, len) = if a0 < 0x1000 && a2 > 0 {
                    (a1, a2)
                } else {
                    (a0, a1)
                };
                if len == 0 {
                    -22
                } else {
                    let mut kbuf = [0u8; 512];
                    let n = crate::services::snapshot(&mut kbuf[..len.min(512)]);
                    if copy_to_user(addr, &kbuf[..n]).is_err() {
                        -14
                    } else {
                        n as i64
                    }
                }
            }
        }

        // 86: ServiceStart
        SYS_SERVICE_START => {
            let is_supervisor = match get_caller_identity_and_caps() {
                Ok((_, caps)) => {
                    caps.check(crate::capability::CapabilityType::SystemResource, crate::capability::Rights::ADMIN).is_ok()
                        || caps.check(crate::capability::CapabilityType::SystemResource, crate::capability::Rights::WRITE).is_ok()
                }
                Err(_) => false,
            };
            if !is_supervisor {
                -13
            } else {
                let svc_id = if a0 < 0x1000 && a1 > 0 { a1 as u8 } else { a0 as u8 };
                match crate::services::start(svc_id) {
                    Ok(pid) => pid as i64,
                    Err(_) => -22,
                }
            }
        }

        // 87: ServiceStop
        SYS_SERVICE_STOP => {
            let is_supervisor = match get_caller_identity_and_caps() {
                Ok((_, caps)) => {
                    caps.check(crate::capability::CapabilityType::SystemResource, crate::capability::Rights::ADMIN).is_ok()
                        || caps.check(crate::capability::CapabilityType::SystemResource, crate::capability::Rights::WRITE).is_ok()
                }
                Err(_) => false,
            };
            if !is_supervisor {
                -13
            } else {
                let svc_id = if a0 < 0x1000 && a1 > 0 { a1 as u8 } else { a0 as u8 };
                match crate::services::stop(svc_id) {
                    Ok(_) => 0,
                    Err(_) => -22,
                }
            }
        }

        // 88: ServiceRecoverFailed
        SYS_SERVICE_RECOVER_FAILED => {
            let is_supervisor = match get_caller_identity_and_caps() {
                Ok((_, caps)) => {
                    caps.check(crate::capability::CapabilityType::SystemResource, crate::capability::Rights::ADMIN).is_ok()
                        || caps.check(crate::capability::CapabilityType::SystemResource, crate::capability::Rights::WRITE).is_ok()
                }
                Err(_) => false,
            };
            if !is_supervisor {
                -13
            } else {
                let svc_id = if a0 < 0x1000 && a1 > 0 { a1 as u8 } else { a0 as u8 };
                match crate::services::recover_failed(svc_id) {
                    Ok(_) => 0,
                    Err(_) => -22,
                }
            }
        }

        // 92: InputEventPoll
        SYS_INPUT_EVENT_POLL => {
            let (caller_pid, has_cap) = match get_caller_identity_and_caps() {
                Ok((pid, caps)) => {
                    let ok = caps.check(crate::capability::CapabilityType::InputDevice, crate::capability::Rights::READ).is_ok()
                        || caps.check(crate::capability::CapabilityType::EventPoll, crate::capability::Rights::READ).is_ok();
                    (pid, ok)
                }
                Err(_) => (crate::task::INVALID_PID, false),
            };
            if !has_cap {
                -13
            } else {
                let (addr, len) = if a0 < 0x1000 && a2 > 0 { (a1, a2) } else { (a0, a1) };
                if len < 24 {
                    -22
                } else if let Err(err) = validate_user_range(addr, 24, true) {
                    err
                } else {
                    crate::input_queue::service_serial_commands();
                    if let Some(ev) = crate::input_queue::INPUT_QUEUE.lock().pop_for_task(caller_pid) {
                        let mut buf = [0u8; 24];
                        ev.encode(&mut buf);
                        match copy_to_user(addr, &buf) {
                            Ok(()) => 24,
                            Err(err) => err,
                        }
                    } else {
                        0
                    }
                }
            }
        }

        // 101: AppLaunch
        SYS_APP_LAUNCH => {
            match get_caller_identity_and_caps() {
                Err(err) => err,
                Ok((caller_pid, caller_caps)) => {
                    if caller_caps.check(crate::capability::CapabilityType::SystemResource, crate::capability::Rights::WRITE).is_err()
                        && caller_caps.check(crate::capability::CapabilityType::SystemResource, crate::capability::Rights::ADMIN).is_err()
                    {
                        -13
                    } else {
                let (name_ptr, name_len) = if a0 < 0x1000 && a2 > 0 { (a1, a2) } else { (a0, a1) };
                let mut name_buf = [0u8; 64];
                if name_len == 0 || name_len > 64 {
                    -22
                } else if let Err(err) = copy_from_user(&mut name_buf, name_ptr, name_len) {
                    err
                } else if let Ok(target_name) = core::str::from_utf8(&name_buf[..name_len]) {
                    // WHY registry-first (the x86 `launch_registered_package` order, mirrored
                    // from the AArch64 Step 5 port): a record the device's registry holds for
                    // this id IS the launch authority for it — an Active record launches
                    // through the verified package path (`package::launch`), and any other
                    // state refuses instead of falling through to a built-in of the same name
                    // (shadowing-proof). Only ids the registry holds no record for reach the
                    // embedded-image table below. The caller gate above is this architecture's
                    // adaptation of the x86 launcher/service-manager requirement; capability
                    // 41 is minted to no application, so no application reaches either branch
                    // without passing the gate.
                    let record_state = crate::package::registry::PACKAGE_REGISTRY
                        .lock()
                        .find(target_name)
                        .map(|entry| entry.state);
                    if let Some(state) = record_state {
                        if state != crate::package::registry::PackageState::Active {
                            -2 // -ENOENT: a non-Active record is not launchable (x86 FileNotFound)
                        } else {
                            match crate::package::launch::launch_registered_package(
                                target_name,
                                caller_pid,
                            ) {
                                Ok(tid) => tid as i64,
                                Err(err) => {
                                    println!(
                                        "[PACKAGE] launch of '{}' refused ({}).",
                                        target_name,
                                        err.reason_token()
                                    );
                                    err.errno()
                                }
                            }
                        }
                    } else {
                        let img = crate::images::app_image(target_name)
                            .or_else(|| match target_name {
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
                            let existing_id = {
                                let sched = SCHEDULER.lock();
                                sched.tasks.iter().find(|t| t.name == user_img.name && t.state == crate::task::TaskState::Ready).map(|t| t.id as i64)
                            };

                            if let Some(tid) = existing_id {
                                tid
                            } else {
                                match crate::elf::load_elf(user_img.elf) {
                                    Ok(loaded) => {
                                        let short_name = user_img.name.strip_prefix("app_").unwrap_or(user_img.name);
                                        let mut sched = SCHEDULER.lock();
                                        let mut caps = crate::capability::CapabilityTable::new();
                                        let _ = caps.mint(crate::capability::CapabilityType::IpcSend, crate::capability::Rights::INVOKE, None);
                                        let _ = caps.mint(crate::capability::CapabilityType::IpcReceive, crate::capability::Rights::READ, None);
                                        let _ = caps.mint(crate::capability::CapabilityType::SerialOutput, crate::capability::Rights::WRITE, None);
                                        let _ = caps.mint(crate::capability::CapabilityType::DisplayServer, crate::capability::Rights::WRITE, None);
                                        let _ = caps.mint(crate::capability::CapabilityType::EventPoll, crate::capability::Rights::READ, None);
                                        let _ = caps.mint(crate::capability::CapabilityType::InputDevice, crate::capability::Rights::READ, None);
                                        let _ = caps.mint(crate::capability::CapabilityType::TimerTickRead, crate::capability::Rights::READ, None);
                                        let _ = caps.mint(crate::capability::CapabilityType::FileSystemRead, crate::capability::Rights::READ, None);
                                        if matches!(
                                            short_name,
                                            "settings"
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
                                                | "launcher"
                                        ) {
                                            let _ = caps.mint(crate::capability::CapabilityType::FileSystemWrite, crate::capability::Rights::WRITE, None);
                                        }
                                        if matches!(
                                            short_name,
                                            "launcher"
                                                | "compositor"
                                                | "settings"
                                                | "agent_manager"
                                                | "agentmanager"
                                        ) {
                                            let _ = caps.mint(
                                                crate::capability::CapabilityType::SystemResource,
                                                crate::capability::Rights(
                                                    crate::capability::Rights::READ.0
                                                        | crate::capability::Rights::WRITE.0,
                                                ),
                                                None,
                                            );
                                        }
                                        if matches!(short_name, "browser" | "calendar" | "messages" | "vault") {
                                            let _ = caps.mint(crate::capability::CapabilityType::CryptoEntropyRead, crate::capability::Rights::READ, None);
                                        }
                                        let tid = sched.spawn_user_process(caller_pid, user_img.name, loaded.entry_point, loaded.stack_top, Some(loaded.address_space), caps);
                                        drop(sched);
                                        println!("[SPAWN] RISC-V Userspace process '{}' spawned (PID {})", user_img.name, tid);
                                        tid as i64
                                    }
                                    Err(e) => {
                                        println!("[SPAWN ERROR] Failed to load '{}': {}", user_img.name, e);
                                        -22
                                    }
                                }
                            }
                        } else {
                            -2 // -ENOENT
                        }
                    }
                } else {
                    -22
                }
            }
                }
            }
        }

        // 102: ServiceQuery
        SYS_SERVICE_QUERY => {
            let service_id = a0 as u8;
            let addr = a1;
            let len = a2;
            let peer_pid = _a3 as u32;
            if addr == 0 || len < 12 {
                -22
            } else {
                let mut buf = [0u8; 12];
                if !crate::services::query_record_for_peer(service_id, peer_pid, &mut buf) {
                    -22
                } else {
                    match copy_to_user(addr, &buf) {
                        Ok(()) => 12,
                        Err(err) => err,
                    }
                }
            }
        }

        SYS_SERVICE_HEARTBEAT => {
            match get_caller_identity_and_caps() {
                Err(_) => -13,
                Ok((caller_pid, caps)) => {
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
            }
        }
        SYS_PACKAGE_LIST => {
            // PackageList: a0 = reserved cap slot, a1 = out_ptr, a2 = out_len.
            // Registry-backed: the Active records the durable package registry
            // holds, one `package_id|process|path` line each.
            match get_caller_identity_and_caps() {
                Err(err) => err,
                Ok((_caller_pid, caps)) => {
                    let (addr, len) = if a0 < 0x1000 && a2 > 0 { (a1, a2) } else { (a0, a1) };
                    copy_package_listing(&caps, addr, len, false)
                }
            }
        }
        SYS_PACKAGE_REGISTRY => {
            // PackageRegistry: a0 = reserved cap slot, a1 = out_ptr, a2 =
            // out_len. Registry-backed: every registry record in the x86
            // registry's eight-field lifecycle shape.
            match get_caller_identity_and_caps() {
                Err(err) => err,
                Ok((_caller_pid, caps)) => {
                    let (addr, len) = if a0 < 0x1000 && a2 > 0 { (a1, a2) } else { (a0, a1) };
                    copy_package_listing(&caps, addr, len, true)
                }
            }
        }
        SYS_PACKAGE_INSTALL => {
            // PackageInstall: the SDK binds `syscall4(PackageInstall,
            // RESERVED_CAP_SLOT, id_ptr, id_len, consent)`, and this
            // architecture's dispatch reads the syscall number from a7 (x17)
            // and the first five arguments from a0..a4 (x10..x14) — so a0 =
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
                return { tf.regs[10] = (-13i64) as usize; }; // -EACCES: the install decision was not consented to
            }
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return { tf.regs[10] = err as usize; },
            };
            if caps
                .check(CapabilityType::PackageInstall, Rights::WRITE)
                .is_err()
            {
                return { tf.regs[10] = (-13i64) as usize; }; // -EACCES: zero ambient authority
            }
            let len = a2;
            if len == 0 || len > 128 {
                return { tf.regs[10] = (-22i64) as usize; }; // -EINVAL
            }
            let mut pkg_buf = [0u8; 128];
            let pkg_id = match read_user_string(a1, len, &mut pkg_buf) {
                Ok(s) => s,
                Err(err) => return { tf.regs[10] = err as usize; },
            };
            match crate::package::lifecycle::install_package_candidate(
                &caps, pkg_id, consent,
            ) {
                Ok(()) => 0,
                Err(err) => {
                    println!(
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
            // architecture's dispatch reads the syscall number from a7 (x17)
            // and the first five arguments from a0..a4 (x10..x14) — so a0 =
            // reserved cap slot, a1 = pkg_id_ptr, a2 = pkg_id_len,
            // a3 = user_consent. (The x86 dispatch shifts these by one
            // register; the SDK's binding is what both must serve.)
            let consent = a3 != 0;
            if !consent {
                return { tf.regs[10] = (-13i64) as usize; }; // -EACCES
            }
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return { tf.regs[10] = err as usize; },
            };
            if caps
                .check(CapabilityType::PackageInstall, Rights::WRITE)
                .is_err()
            {
                return { tf.regs[10] = (-13i64) as usize; }; // -EACCES: zero ambient authority
            }
            let len = a2;
            if len == 0 || len > 128 {
                return { tf.regs[10] = (-22i64) as usize; }; // -EINVAL
            }
            let mut pkg_buf = [0u8; 128];
            let pkg_id = match read_user_string(a1, len, &mut pkg_buf) {
                Ok(s) => s,
                Err(err) => return { tf.regs[10] = err as usize; },
            };
            match crate::package::lifecycle::uninstall_package(&caps, pkg_id, consent) {
                Ok(()) => 0,
                Err(err) => {
                    println!(
                        "[PACKAGE] uninstall of '{}' requested by task {} refused ({}).",
                        pkg_id,
                        caller_pid,
                        err.reason_token()
                    );
                    err.errno()
                }
            }
        }
        SYS_USER_GET_CURRENT => 1,
        107 => 0, // UserLockState: 0 = Unlocked
        108 => 0, // UserUnlock: 0 = Success
        109 => 0, // UserLock: 0 = Success
        129 => 0, // UserHasCredential: 0 = false (no PIN required by default)
        132 => { // CapLookup
            let (cap_type_raw, object_id) = if a0 < 0x1000 && a1 > 0 { (a1 as u64, a2 as u64) } else { (a0 as u64, a1 as u64) };
            if let Some(ct) = crate::capability::CapabilityType::from_raw(cap_type_raw) {
                let sched = SCHEDULER.lock();
                let curr_idx = sched.current_task_idx;
                if curr_idx < sched.tasks.len() {
                    let task = &sched.tasks[curr_idx];
                    let mut found_slot = None;
                    for (slot, cap_opt) in task.cap_table.entries.iter().enumerate() {
                        if let Some(cap) = cap_opt {
                            if cap.cap_type == ct {
                                if object_id == 0 || cap.target_id.map(|t| t as u64) == Some(object_id) {
                                    found_slot = Some(slot);
                                    break;
                                }
                            }
                        }
                    }
                    drop(sched);
                    if let Some(s) = found_slot {
                        s as i64
                    } else {
                        -2 // -ENOENT
                    }
                } else {
                    -2
                }
            } else {
                -22 // -EINVAL
            }
        }
        150 => { // CapHandleLookup
            let (cap_type_raw, object_id) = if a0 < 0x1000 && a1 > 0 { (a1 as u64, a2 as u64) } else { (a0 as u64, a1 as u64) };
            if let Some(ct) = crate::capability::CapabilityType::from_raw(cap_type_raw) {
                let sched = SCHEDULER.lock();
                let curr_idx = sched.current_task_idx;
                if curr_idx < sched.tasks.len() {
                    let task = &sched.tasks[curr_idx];
                    let mut found_handle = None;
                    for (slot, cap_opt) in task.cap_table.entries.iter().enumerate() {
                        if let Some(cap) = cap_opt {
                            if cap.cap_type == ct {
                                if object_id == 0 || cap.target_id.map(|t| t as u64) == Some(object_id) {
                                    let handle = (slot as u64) | ((cap.id.0 as u64) << 32);
                                    found_handle = Some(handle);
                                    break;
                                }
                            }
                        }
                    }
                    drop(sched);
                    if let Some(h) = found_handle {
                        h as i64
                    } else {
                        -2 // -ENOENT
                    }
                } else {
                    -2
                }
            } else {
                -22
            }
        }
        SYS_SETTINGS_GET => {
            match get_caller_identity_and_caps() {
                Err(err) => err,
                Ok((_caller_pid, caps)) => {
                    let (_cap_slot, key_ptr, key_len, out_len, out_ptr) = if a0 < 0x1000 {
                        (a0, a1, a2 as usize, a3 as usize, a4)
                    } else {
                        (0, a0, a1 as usize, a2 as usize, a3)
                    };
                    if key_len == 0 || key_len > 96 || out_len > 512 {
                        -22
                    } else {
                        let mut key_buf = [0u8; 96];
                        if copy_from_user(&mut key_buf[..key_len], key_ptr, key_len).is_err() {
                            -14
                        } else if let Ok(key) = core::str::from_utf8(&key_buf[..key_len]) {
                            if let Err(err) = authorize_settings_get(&caps, key) {
                                err
                            } else if out_len > 0 && validate_user_range(out_ptr, out_len, true).is_err() {
                                -14
                            } else {
                                let mut out = [0u8; 512];
                                let mut store = crate::settings::SETTINGS.lock();
                                store.init_defaults();
                                let n = store.get(key, &mut out[..out_len]);
                                if n > 0 && copy_to_user(out_ptr, &out[..n]).is_err() {
                                    -14
                                } else {
                                    n as i64
                                }
                            }
                        } else {
                            -22
                        }
                    }
                }
            }
        }
        SYS_SETTINGS_SET => {
            match get_caller_identity_and_caps() {
                Err(err) => err,
                Ok((_caller_pid, caps)) => {
                    let (_cap_slot, key_ptr, key_len, val_ptr, val_len) = if a0 < 0x1000 {
                        (a0, a1, a2 as usize, a3, a4 as usize)
                    } else {
                        (0, a0, a1 as usize, a2, a3 as usize)
                    };
                    if key_len == 0 || key_len > 96 || val_len > 512 {
                        -22
                    } else {
                        let mut key_buf = [0u8; 96];
                        let mut val_buf = [0u8; 512];
                        if copy_from_user(&mut key_buf[..key_len], key_ptr, key_len).is_err() {
                            -14
                        } else if copy_from_user(&mut val_buf[..val_len], val_ptr, val_len).is_err() {
                            -14
                        } else if let Ok(key) = core::str::from_utf8(&key_buf[..key_len]) {
                            if let Err(err) = authorize_settings_set(&caps, key) {
                                err
                            } else {
                                let mut store = crate::settings::SETTINGS.lock();
                                store.init_defaults();
                                if store.set(key, &val_buf[..val_len]).is_err() {
                                    -28
                                } else {
                                    0
                                }
                            }
                        } else {
                            -22
                        }
                    }
                }
            }
        }
        SYS_STORAGE_QUERY => {
            match get_caller_identity_and_caps() {
                Err(err) => err,
                Ok((_caller_pid, caps)) => {
                    resolve_storage_query_result(&caps, crate::storage::bound_device_capacity_bytes())
                }
            }
        }
        SYS_APP_BACKGROUND => {
            match get_caller_identity_and_caps() {
                Err(err) => err,
                Ok((caller_pid, caps)) => match authorize_background_target(&caps, caller_pid, a0) {
                    Ok(target) => {
                        let _ = crate::display::SURFACE_MANAGER
                            .lock()
                            .set_surfaces_visibility_for_task(target, false);
                        0
                    }
                    Err(err) => err,
                },
            }
        }
        SYS_APP_FOREGROUND => {
            match get_caller_identity_and_caps() {
                Err(err) => err,
                Ok((caller_pid, _caps)) => {
                    let _ = crate::display::SURFACE_MANAGER
                        .lock()
                        .raise_surfaces_for_task(caller_pid);
                    0
                }
            }
        }
        SYS_APP_RESTART | 121 => 0,
        SYS_POWER_GOVERNOR | SYS_POWER_SET_PROFILE => -38,
        SYS_BATTERY_QUERY | SYS_THERMAL_QUERY => -38,
        SYS_GET_RANDOM => {
            let (_, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return { tf.regs[10] = err as usize; },
            };
            if caps
                .check(crate::capability::CapabilityType::CryptoEntropyRead, crate::capability::Rights::READ)
                .is_err()
            {
                -13 // -EACCES: missing CryptoEntropyRead capability
            } else {
                let (addr, len) = if a0 < 0x1000 && a2 > 0 { (a1, a2) } else { (a0, a1) };
                if len == 0 {
                    0
                } else {
                    let to_fill = (len as usize).min(64);
                    if let Err(err) = validate_user_range(addr, to_fill, true) {
                        err
                    } else {
                        // Fail closed: no hardware CSPRNG/entropy source bound on RISC-V virt yet
                        -1
                    }
                }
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
                -22
            } else {
                let mut pbuf = [0u8; 256];
                let path = match read_user_string(path_ptr, path_len, &mut pbuf) {
                    Ok(s) => s,
                    Err(e) => return { tf.regs[10] = e as usize; },
                };
                let (_, caps) = match get_caller_identity_and_caps() {
                    Ok(p) => p,
                    Err(e) => return { tf.regs[10] = e as usize; },
                };
                if caps.check(crate::capability::CapabilityType::FileSystemRead, crate::capability::Rights::READ).is_err() {
                    -13 // -EACCES
                } else {
                    let pkg_bytes = match crate::vfs::GLOBAL_VFS.lock().get_file_content(path) {
                        Some(b) => b,
                        None => return { tf.regs[10] = (-2i64) as usize; },
                    };
                    let summary = if pkg_bytes.starts_with(b"RAPP") && pkg_bytes.len() >= 8 {
                        let rest = &pkg_bytes[8..];
                        let mut parts = rest.split(|&b| b == 0);
                        let pkg_id = parts.next().and_then(|s| core::str::from_utf8(s).ok()).unwrap_or("unknown");
                        let ver = parts.next().and_then(|s| core::str::from_utf8(s).ok()).unwrap_or("1.0.0");
                        alloc::format!("{}|{}|{}\n", pkg_id, ver, pkg_bytes.len())
                    } else {
                        alloc::format!("package|1.0.0|{}\n", pkg_bytes.len())
                    };
                    let bytes = summary.as_bytes();
                    let to_copy = bytes.len().min(out_len);
                    if let Err(e) = copy_to_user(out_ptr, &bytes[..to_copy]) {
                        return { tf.regs[10] = e as usize; };
                    }
                    to_copy as i64
                }
            }
        }
        SYS_DEVFS_IO => {
            let action = a0 as u32;
            let path_ptr = a1;
            let path_len = a2 as usize;
            let buf_ptr = a3;
            let buf_len = a4 as usize;
            if path_len == 0 || path_len > 256 {
                -22
            } else {
                let mut pbuf = [0u8; 256];
                let path = match read_user_string(path_ptr, path_len, &mut pbuf) {
                    Ok(s) => s,
                    Err(e) => return { tf.regs[10] = e as usize; },
                };
                let (caller_pid, caps) = match get_caller_identity_and_caps() {
                    Ok(p) => p,
                    Err(e) => return { tf.regs[10] = e as usize; },
                };
                if action == 0 {
                    if caps.check(crate::capability::CapabilityType::FileSystemRead, crate::capability::Rights::READ).is_err()
                        && caps.check(crate::capability::CapabilityType::FileSystemWrite, crate::capability::Rights::READ).is_err()
                    {
                        -13
                    } else {
                        match path {
                            "/dev/null" => 0,
                            "/dev/zero" => {
                                if buf_len > 0 {
                                    let zeros = [0u8; 512];
                                    let mut written = 0;
                                    while written < buf_len {
                                        let chunk = (buf_len - written).min(512);
                                        if let Err(e) = copy_to_user(buf_ptr + written, &zeros[..chunk]) {
                                            return { tf.regs[10] = e as usize; };
                                        }
                                        written += chunk;
                                    }
                                }
                                buf_len as i64
                            }
                            "/dev/urandom" => {
                                let mut ticks: u64 = 0;
                                #[cfg(target_arch = "riscv64")]
                                unsafe {
                                    core::arch::asm!("rdtime {}", out(reg) ticks);
                                }
                                let mut state = ticks.wrapping_add(0x9E3779B97F4A7C15);
                                let mut kbuf = alloc::vec![0u8; buf_len.min(4096)];
                                for chunk in kbuf.chunks_mut(8) {
                                    state ^= state << 13;
                                    state ^= state >> 7;
                                    state ^= state << 17;
                                    let bytes = state.to_le_bytes();
                                    let l = chunk.len().min(8);
                                    chunk[..l].copy_from_slice(&bytes[..l]);
                                }
                                if let Err(e) = copy_to_user(buf_ptr, &kbuf) {
                                    return { tf.regs[10] = e as usize; };
                                }
                                kbuf.len() as i64
                            }
                            "/dev/input/event0" => {
                                if let Some(ev) = crate::input_queue::INPUT_QUEUE.lock().pop_for_task(caller_pid) {
                                    let mut kbuf = [0u8; 24];
                                    ev.encode(&mut kbuf);
                                    let to_copy = 24.min(buf_len);
                                    if let Err(e) = copy_to_user(buf_ptr, &kbuf[..to_copy]) {
                                        return { tf.regs[10] = e as usize; };
                                    }
                                    to_copy as i64
                                } else {
                                    0
                                }
                            }
                            "/dev/ptmx" => 0,
                            _ => -2,
                        }
                    }
                } else {
                    if caps.check(crate::capability::CapabilityType::FileSystemWrite, crate::capability::Rights::WRITE).is_err() {
                        -13
                    } else {
                        match path {
                            "/dev/null" | "/dev/zero" => buf_len as i64,
                            "/dev/urandom" => buf_len as i64,
                            "/dev/input/event0" => -13,
                            "/dev/ptmx" => {
                                if buf_len > 0 && validate_user_range(buf_ptr, buf_len, false).is_err() {
                                    return { tf.regs[10] = (-14i64) as usize; };
                                }
                                let mut kbuf = [0u8; 256];
                                let mut read_pos = 0;
                                while read_pos < buf_len {
                                    let chunk = (buf_len - read_pos).min(256);
                                    if copy_from_user(&mut kbuf[..chunk], buf_ptr + read_pos, chunk).is_err() {
                                        return { tf.regs[10] = (-14i64) as usize; };
                                    }
                                    for &b in &kbuf[..chunk] {
                                        crate::print!("{}", b as char);
                                    }
                                    read_pos += chunk;
                                }
                                read_pos as i64
                            }
                            _ => -2,
                        }
                    }
                }
            }
        }
        SYS_TELEPHONY_QUERY => -38,
        // 151: MemMap — anonymous user heap mapping backing the SDK global
        // allocator. Same capability gate discipline as the aarch64 template:
        // a MemoryHeap capability (READ or WRITE) is required, else -EACCES.
        SYS_MEM_MAP => {
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return { tf.regs[10] = err as usize; },
            };
            if caps
                .check(CapabilityType::MemoryHeap, Rights::WRITE)
                .is_err()
                && caps
                    .check(CapabilityType::MemoryHeap, Rights::READ)
                    .is_err()
            {
                return { tf.regs[10] = (-13i64) as usize; };
            }
            let addr = a0;
            let len = a1 as usize;
            let prot = a2 as u32;
            let write = (prot & 0x2) != 0; // PROT_WRITE
            let exec = (prot & 0x4) != 0; // PROT_EXEC
            // Template parity (aarch64 SYS_MEM_MAP, x86_64 sys_mem_map): the
            // flags argument is not consulted. The backing primitive maps
            // anonymous private RAM only; a nonzero requested_addr is still
            // validated as a fixed placement inside the anonymous window with
            // an overlap check, so unsupported flag combinations can never
            // alias an existing mapping or escape the window.
            let _flags = a3;
            let mut sched = SCHEDULER.lock();
            let Some(current_pos) = sched.tasks.iter().position(|t| t.id == caller_pid) else {
                return { tf.regs[10] = (-13i64) as usize; };
            };
            let Some(aspace) = sched.tasks[current_pos].address_space.as_mut() else {
                return { tf.regs[10] = (-12i64) as usize; };
            };
            match aspace.map_anonymous_region(addr, len, write, exec) {
                Ok(va) => va as i64,
                Err(e) => e,
            }
        }
        // 152: MemUnmap — releases an anonymous region mapped via MemMap.
        SYS_MEM_UNMAP => {
            let (caller_pid, caps) = match get_caller_identity_and_caps() {
                Ok(pair) => pair,
                Err(err) => return { tf.regs[10] = err as usize; },
            };
            if caps
                .check(CapabilityType::MemoryHeap, Rights::WRITE)
                .is_err()
                && caps
                    .check(CapabilityType::MemoryHeap, Rights::READ)
                    .is_err()
            {
                return { tf.regs[10] = (-13i64) as usize; };
            }
            let mut sched = SCHEDULER.lock();
            let Some(current_pos) = sched.tasks.iter().position(|t| t.id == caller_pid) else {
                return { tf.regs[10] = (-13i64) as usize; };
            };
            let Some(aspace) = sched.tasks[current_pos].address_space.as_mut() else {
                return { tf.regs[10] = (-22i64) as usize; };
            };
            match aspace.unmap_region(a0, a1 as usize) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        // 167: TaskIdentityQuery — SDK `task_identity_query(task_id, out_ptr, out_len)`.
        // Writes the 112-byte `TaskIdentityInfo` record from
        // sdk/rust/interos-std/src/lib.rs:
        //   @0 task_id u64, @8 user_id u32, @12 is_system, @13 is_application,
        //   @14 name_len, @15 pkg_len, @16 name[16], @32 package_id[32],
        //   @64 code_digest[32], @96 principal_id u64, @104 parent_id u64.
        // target_id == 0 means "self". Cross-task queries are gated (x86_64
        // canonical semantics): a task may read itself or its spawning parent;
        // anything else requires a kernel service or SystemResource. The
        // x86_64 AgentTask clause is absent because the RISC-V enum has no
        // AgentTask type this batch. code_digest and principal_id are
        // reported as zero: the RISC-V task table tracks neither.
        SYS_TASK_IDENTITY_QUERY => {
            const TASK_IDENTITY_INFO_LEN: usize = 112;
            let target_arg = a0 as u32;
            let out_ptr = a1;
            let out_len = a2 as usize;
            if out_ptr == 0 || out_len < TASK_IDENTITY_INFO_LEN {
                return { tf.regs[10] = (-22i64) as usize; };
            }
            let (tid, name, parent) = {
                let sched = SCHEDULER.lock();
                let curr = sched.current_task_idx;
                if curr >= sched.tasks.len() {
                    return { tf.regs[10] = (-13i64) as usize; };
                }
                let caller = &sched.tasks[curr];
                let target_id = if target_arg == 0 { caller.id } else { target_arg };
                let authorized = target_id == caller.id
                    || target_id == caller.parent_id
                    || caller.is_service
                    || caller
                        .cap_table
                        .check(CapabilityType::SystemResource, Rights::READ)
                        .is_ok();
                if !authorized {
                    return { tf.regs[10] = (-13i64) as usize; };
                }
                let Some(target) = sched.tasks.iter().find(|t| t.id == target_id) else {
                    return { tf.regs[10] = (-3i64) as usize; };
                };
                if matches!(
                    target.state,
                    crate::task::TaskState::Terminated
                        | crate::task::TaskState::Exited
                        | crate::task::TaskState::Reaping
                        | crate::task::TaskState::ReapFailed
                ) {
                    return { tf.regs[10] = (-13i64) as usize; };
                }
                (target.id, target.name, target.parent_id)
            };
            let pkg = package_id_for_task_name(name);
            let is_app = name.starts_with("app_");
            let mut buf = [0u8; TASK_IDENTITY_INFO_LEN];
            buf[0..8].copy_from_slice(&(tid as u64).to_le_bytes());
            buf[8..12].copy_from_slice(&1u32.to_le_bytes()); // user_id: RISC-V has no user system
            buf[12] = if !is_app { 1 } else { 0 }; // is_system
            buf[13] = if is_app { 1 } else { 0 }; // is_application
            let nbytes = name.as_bytes();
            let nlen = nbytes.len().min(16);
            let pbytes = pkg.as_bytes();
            let plen = pbytes.len().min(32);
            buf[14] = nlen as u8;
            buf[15] = plen as u8;
            buf[16..16 + nlen].copy_from_slice(&nbytes[..nlen]);
            buf[32..32 + plen].copy_from_slice(&pbytes[..plen]);
            // code_digest @64..96 and principal_id @96..104 stay zero.
            buf[104..112].copy_from_slice(&(parent as u64).to_le_bytes());
            if let Err(err) = copy_to_user(out_ptr, &buf) {
                return { tf.regs[10] = err as usize; };
            }
            0
        }
        SYS_MEM_LEND => {
            let Ok(borrower_pid) = u32::try_from(a0) else { return { tf.regs[10] = (-22i64) as usize; }; };
            let lender_vaddr = a1;
            let len = a2;
            let rights_num = a3;
            let out_borrower_vaddr_ptr = a4;

            if len == 0 || len > 64 * 1024 * 1024 || (len % 4096) != 0 || (lender_vaddr % 4096) != 0 || lender_vaddr < 0x1000 {
                -22
            } else {
                let rights = match rights_num {
                    0 => crate::mmu::MemoryLoanRights::ReadOnly,
                    1 => crate::mmu::MemoryLoanRights::ReadWrite,
                    _ => return { tf.regs[10] = (-22i64) as usize; },
                };
                let page_count = len / 4096;

                let mut sched = SCHEDULER.lock();
                let curr_task_id = sched.current_task_id().0 as u32;
                let current_pos = match sched.tasks.iter().position(|t| t.id == curr_task_id) {
                    Some(p) => p,
                    None => return { tf.regs[10] = (-13i64) as usize; },
                };
                let caller_pid = sched.tasks[current_pos].id;
                if !sched.tasks[current_pos].cap_table.authorize_capability(crate::capability::CapabilityType::MemoryHeap, crate::capability::Rights::READ | crate::capability::Rights::WRITE)
                    && !sched.tasks[current_pos].cap_table.authorize_capability(crate::capability::CapabilityType::MemoryHeap, crate::capability::Rights::WRITE)
                {
                    -13
                } else {
                    let has_ipc = sched.tasks[current_pos].cap_table.authorize_object(crate::capability::CapabilityType::IpcSend, crate::capability::Rights::WRITE, borrower_pid as u64);
                    if !has_ipc {
                        -13
                    } else {
                        let borrower_pos = match sched.tasks.iter().position(|t| t.id == borrower_pid) {
                            Some(p) => p,
                            None => return { tf.regs[10] = (-22i64) as usize; },
                        };
                        if current_pos == borrower_pos {
                            -22
                        } else {
                            if out_borrower_vaddr_ptr != 0 {
                                let lender_satp = match sched.tasks[current_pos].address_space.as_ref() {
                                    Some(a) => {
                                        if a.destroyed || a.is_closing() {
                                            return { tf.regs[10] = (-22i64) as usize; };
                                        }
                                        a.satp
                                    }
                                    None => return { tf.regs[10] = (-13i64) as usize; },
                                };
                                if validate_user_range_with_satp(lender_satp, out_borrower_vaddr_ptr, 8, true).is_err() {
                                    return { tf.regs[10] = (-22i64) as usize; };
                                }
                            }

                            let (slot, gen) = match crate::mmu::MEMORY_LOANS.lock().reserve_slot() {
                                Ok(pair) => pair,
                                Err(_) => return { tf.regs[10] = (-12i64) as usize; },
                            };

                            let mut frames = alloc::vec::Vec::with_capacity(page_count);
                            let mut orig_writable = alloc::vec::Vec::with_capacity(page_count);
                            {
                                let lender_aspace = match sched.tasks[current_pos].address_space.as_ref() {
                                    Some(a) => a,
                                    None => {
                                        crate::mmu::MEMORY_LOANS.lock().release_slot(slot);
                                        return { tf.regs[10] = (-13i64) as usize; };
                                    }
                                };
                                for i in 0..page_count {
                                    let vaddr = lender_vaddr + (i * 4096);
                                    let (phys, is_write) = match lender_aspace.translate(vaddr) {
                                        Some(pair) => pair,
                                        None => {
                                            crate::mmu::MEMORY_LOANS.lock().release_slot(slot);
                                            return { tf.regs[10] = (-22i64) as usize; };
                                        }
                                    };
                                    if rights == crate::mmu::MemoryLoanRights::ReadWrite && !is_write {
                                        crate::mmu::MEMORY_LOANS.lock().release_slot(slot);
                                        return { tf.regs[10] = (-13i64) as usize; };
                                    }
                                    if crate::mmu::MEMORY_LOANS.lock().is_frame_lent(phys) {
                                        crate::mmu::MEMORY_LOANS.lock().release_slot(slot);
                                        return { tf.regs[10] = (-13i64) as usize; };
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
                                        return { tf.regs[10] = (-22i64) as usize; };
                                    }
                                };
                                let b_span = match borrower_aspace.find_free_user_span(page_count) {
                                    Ok(s) => s,
                                    Err(_) => {
                                        crate::mmu::MEMORY_LOANS.lock().release_slot(slot);
                                        return { tf.regs[10] = (-12i64) as usize; };
                                    }
                                };
                                let mut mapped = 0;
                                for i in 0..page_count {
                                    let vaddr = b_span + (i * 4096);
                                    if borrower_aspace.map_borrowed_frame(vaddr, frames[i], rights == crate::mmu::MemoryLoanRights::ReadWrite, false).is_err() {
                                        for r in 0..mapped {
                                            let _ = borrower_aspace.unmap_user_page(b_span + (r * 4096), false);
                                        }
                                        crate::mmu::MEMORY_LOANS.lock().release_slot(slot);
                                        return { tf.regs[10] = (-12i64) as usize; };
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
                                            let vaddr = lender_vaddr + (i * 4096);
                                            let _ = lender_aspace.update_leaf_flags(vaddr, false);
                                        }
                                    }
                                    crate::mmu::MemoryLoanRights::ReadWrite => {
                                        for i in 0..page_count {
                                            let vaddr = lender_vaddr + (i * 4096);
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
                                lender_vaddr as u64,
                                borrower_vaddr as u64,
                                page_count,
                                frames,
                                rights,
                                orig_writable,
                            ) {
                                Ok(h) => h,
                                Err(_) => return { tf.regs[10] = (-12i64) as usize; },
                            };

                            drop(sched);

                            if out_borrower_vaddr_ptr != 0 {
                                let _ = copy_to_user(out_borrower_vaddr_ptr, &(borrower_vaddr as u64).to_le_bytes());
                            }

                            handle.0 as i64
                        }
                    }
                }
            }
        }
        SYS_MEM_RETURN => {
            let lend_handle = a0 as u64;
            let (caller_pid, _) = match get_caller_identity_and_caps() {
                Ok(p) => p,
                Err(e) => return { tf.regs[10] = e as usize; },
            };
            let rec = match crate::mmu::MEMORY_LOANS.lock().claim_return_or_revoke(crate::mmu::LendHandle(lend_handle), caller_pid) {
                Ok(r) => r,
                Err(_) => return { tf.regs[10] = (-13i64) as usize; },
            };

            let mut sched = SCHEDULER.lock();
            if let Some(b_task) = sched.tasks.iter_mut().find(|t| t.id == rec.borrower_task) {
                if let Some(ref mut b_aspace) = b_task.address_space {
                    for i in 0..rec.page_count {
                        let vaddr = rec.borrower_vaddr as usize + (i * 4096);
                        let _ = b_aspace.unmap_user_page(vaddr, false);
                    }
                }
            }
            if let Some(l_task) = sched.tasks.iter_mut().find(|t| t.id == rec.lender_task) {
                if let Some(ref mut l_aspace) = l_task.address_space {
                    match rec.rights {
                        crate::mmu::MemoryLoanRights::ReadOnly => {
                            for i in 0..rec.page_count {
                                let vaddr = rec.lender_vaddr as usize + (i * 4096);
                                let _ = l_aspace.update_leaf_flags(vaddr, rec.original_lender_writable[i]);
                            }
                        }
                        crate::mmu::MemoryLoanRights::ReadWrite => {
                            for i in 0..rec.page_count {
                                let vaddr = rec.lender_vaddr as usize + (i * 4096);
                                let _ = l_aspace.restore_leaf_pte(vaddr, rec.frames[i], rec.original_lender_writable[i], false);
                            }
                        }
                    }
                }
            }
            drop(sched);

            for &f in &rec.frames {
                let _ = crate::mmu::set_frame_ownership(f, crate::mmu::FrameOwnership::PrivateOwned);
            }

            let handle = crate::mmu::LendHandle(lend_handle);
            crate::mmu::MEMORY_LOANS.lock().complete_return_or_revoke(handle.slot(), handle.generation());
            0
        }
        SYS_MEM_TRANSFER => {
            let Ok(receiver_pid) = u32::try_from(a0) else { return { tf.regs[10] = (-22i64) as usize; }; };
            let sender_vaddr = a1;
            let len = a2;
            let out_receiver_vaddr_ptr = a3;

            if len == 0 || len > 64 * 1024 * 1024 || (len % 4096) != 0 || (sender_vaddr % 4096) != 0 || sender_vaddr < 0x1000 {
                -22
            } else {
                let page_count = len / 4096;

                let mut sched = SCHEDULER.lock();
                let curr_task_id = sched.current_task_id().0 as u32;
                let current_pos = match sched.tasks.iter().position(|t| t.id == curr_task_id) {
                    Some(p) => p,
                    None => return { tf.regs[10] = (-13i64) as usize; },
                };
                let _caller_pid = sched.tasks[current_pos].id;
                if !sched.tasks[current_pos].cap_table.authorize_capability(crate::capability::CapabilityType::MemoryHeap, crate::capability::Rights::READ | crate::capability::Rights::WRITE)
                    && !sched.tasks[current_pos].cap_table.authorize_capability(crate::capability::CapabilityType::MemoryHeap, crate::capability::Rights::WRITE)
                {
                    -13
                } else {
                    let has_ipc = sched.tasks[current_pos].cap_table.authorize_object(crate::capability::CapabilityType::IpcSend, crate::capability::Rights::WRITE, receiver_pid as u64);
                    if !has_ipc {
                        -13
                    } else {
                        let receiver_pos = match sched.tasks.iter().position(|t| t.id == receiver_pid) {
                            Some(p) => p,
                            None => return { tf.regs[10] = (-22i64) as usize; },
                        };
                        if current_pos == receiver_pos {
                            -22
                        } else {
                            if out_receiver_vaddr_ptr != 0 {
                                let sender_satp = match sched.tasks[current_pos].address_space.as_ref() {
                                    Some(a) => {
                                        if a.destroyed || a.is_closing() {
                                            return { tf.regs[10] = (-22i64) as usize; };
                                        }
                                        a.satp
                                    }
                                    None => return { tf.regs[10] = (-13i64) as usize; },
                                };
                                if validate_user_range_with_satp(sender_satp, out_receiver_vaddr_ptr, 8, true).is_err() {
                                    return { tf.regs[10] = (-22i64) as usize; };
                                }
                            }

                            let mut frames = alloc::vec::Vec::with_capacity(page_count);
                            {
                                let sender_aspace = match sched.tasks[current_pos].address_space.as_ref() {
                                    Some(a) => a,
                                    None => return { tf.regs[10] = (-13i64) as usize; },
                                };
                                for i in 0..page_count {
                                    let vaddr = sender_vaddr + (i * 4096);
                                    let (phys, is_write) = match sender_aspace.translate(vaddr) {
                                        Some(p) => p,
                                        None => {
                                            tf.regs[10] = (-22i64) as usize;
                                            return;
                                        }
                                    };
                                    if !is_write { return { tf.regs[10] = (-13i64) as usize; }; }
                                    if crate::mmu::MEMORY_LOANS.lock().is_frame_lent(phys) { return { tf.regs[10] = (-13i64) as usize; }; }
                                    frames.push(phys);
                                }
                            }

                            let receiver_vaddr = {
                                let receiver_aspace = match sched.tasks[receiver_pos].address_space.as_mut() {
                                    Some(a) => a,
                                    None => {
                                        tf.regs[10] = (-22i64) as usize;
                                        return;
                                    }
                                };
                                let r_span = match receiver_aspace.find_free_user_span(page_count) {
                                    Ok(s) => s,
                                    Err(_) => {
                                        tf.regs[10] = (-12i64) as usize;
                                        return;
                                    }
                                };
                                let mut mapped = 0;
                                for i in 0..page_count {
                                    let vaddr = r_span + (i * 4096);
                                    if receiver_aspace.restore_leaf_pte(vaddr, frames[i], true, false).is_err() {
                                        for r in 0..mapped {
                                            let _ = receiver_aspace.clear_leaf_pte(r_span + (r * 4096));
                                        }
                                        return { tf.regs[10] = (-12i64) as usize; };
                                    }
                                    mapped += 1;
                                }
                                r_span
                            };

                            {
                                let sender_aspace = sched.tasks[current_pos].address_space.as_mut().unwrap();
                                for i in 0..page_count {
                                    let vaddr = sender_vaddr + (i * 4096);
                                    let _ = sender_aspace.clear_leaf_pte(vaddr);
                                }
                            }

                            drop(sched);

                            if out_receiver_vaddr_ptr != 0 {
                                let _ = copy_to_user(out_receiver_vaddr_ptr, &(receiver_vaddr as u64).to_le_bytes());
                            }

                            receiver_vaddr as i64
                        }
                    }
                }
            }
        }
        SYS_WAIT_PID => {
            let target_pid = if a0 < 0x1000 && a1 > 0 { a1 as u32 } else { a0 as u32 };
            let (caller_pid, is_supervisor) = match get_caller_identity_and_caps() {
                Ok((pid, caps)) => {
                    let supervisor = caps.check(crate::capability::CapabilityType::SystemResource, crate::capability::Rights::ADMIN).is_ok();
                    (pid, supervisor)
                }
                Err(_) => (crate::task::INVALID_PID, false),
            };
            if caller_pid == crate::task::INVALID_PID {
                -13
            } else {
                let code_res = crate::task::reap_task_locksafe(caller_pid, is_supervisor, target_pid);
                match code_res {
                    Ok(code) => {
                        println!("[WAITPID] Caller PID {} reaped child {} with exit code {}", caller_pid, target_pid, code);
                        code as i64
                    }
                    Err(err) => {
                        if err == -30 {
                            crate::task::yield_now();
                        }
                        err
                    }
                }
            }
        }

        _ => -38, // -ENOSYS
    };

    tf.regs[10] = res as usize;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mkdir_syscall_number_matches_sdk_abi() {
        assert_eq!(SYS_FS_MKDIR, 161);
    }

    #[test]
    fn mem_and_identity_syscall_numbers_match_sdk_abi() {
        // sdk/rust/interos-std/src/lib.rs: MemMap = 151, MemUnmap = 152,
        // TaskIdentityQuery = 167.
        assert_eq!(SYS_MEM_MAP, 151);
        assert_eq!(SYS_MEM_UNMAP, 152);
        assert_eq!(SYS_TASK_IDENTITY_QUERY, 167);
    }

    #[test]
    fn settings_gates_enforce_capabilities_and_sensitive_keys() {
        let empty = CapabilityTable::new();
        assert_eq!(authorize_settings_get(&empty, "system.theme"), Err(-13));
        assert_eq!(authorize_settings_set(&empty, "system.theme"), Err(-13));

        let mut reader = CapabilityTable::new();
        let _ = reader.mint(CapabilityType::FileSystemRead, Rights::READ, None);
        assert_eq!(authorize_settings_get(&reader, "system.theme"), Ok(()));
        assert_eq!(authorize_settings_get(&reader, "auth.pin.hash"), Err(-13));
        assert_eq!(authorize_settings_set(&reader, "system.theme"), Err(-13));

        let mut writer = CapabilityTable::new();
        let _ = writer.mint(CapabilityType::FileSystemWrite, Rights::WRITE, None);
        assert_eq!(authorize_settings_set(&writer, "system.theme"), Ok(()));
        assert_eq!(authorize_settings_set(&writer, "credential.token"), Err(-13));
        assert_eq!(authorize_settings_get(&writer, "system.theme"), Err(-13));

        let _ = writer.mint(CapabilityType::SystemResource, Rights::WRITE, None);
        assert_eq!(authorize_settings_set(&writer, "credential.token"), Ok(()));
    }

    #[test]
    fn storage_query_requires_capability_and_never_fabricates_volume() {
        let empty = CapabilityTable::new();
        assert_eq!(resolve_storage_query_result(&empty, Some(4096)), -13);

        let mut caps = CapabilityTable::new();
        let _ = caps.mint(CapabilityType::FileSystemRead, Rights::READ, None);
        assert_eq!(resolve_storage_query_result(&caps, None), -5);
        assert_eq!(resolve_storage_query_result(&caps, Some(0)), -5);
        assert_eq!(resolve_storage_query_result(&caps, Some(64 * 1024 * 1024)), 64 * 1024 * 1024);
    }

    #[test]
    fn background_cross_task_requires_supervisor_capability() {
        let mut plain = CapabilityTable::new();
        let _ = plain.mint(CapabilityType::DisplayServer, Rights::WRITE, None);
        assert_eq!(authorize_background_target(&plain, 10, 0), Ok(10));
        assert_eq!(authorize_background_target(&plain, 10, 10), Ok(10));
        assert_eq!(authorize_background_target(&plain, 10, 11), Err(-13));

        let _ = plain.mint(CapabilityType::SystemResource, Rights::WRITE, None);
        assert_eq!(authorize_background_target(&plain, 10, 11), Ok(11));
    }
}
