// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The x86_64 binding of the kernel-core UDP datapath — G-1 increment 1f.
//!
//! # Platform truth — read this first
//!
//! This module is where the architecture-neutral net core
//! (`interos_kernel_core::net`, extracted in G-1 step 1) becomes live on
//! x86_64 for the UDP family: the kernel-core [`SocketTable`] (syscalls 21
//! `NetSocket`, 23 `NetRecvFrom`, 96 `NetCloseSocket`), the kernel-core
//! [`UdpDatapath`] (syscalls 22 `NetSendTo`, 93 `NetworkPoll`, 95
//! `NetSendSocket`), and the [`E1000Station`] adapter that presents this
//! architecture's Intel E1000 device over the core's [`NetworkDevice`] seam.
//! The inbound UDP receive path is QEMU-proven end-to-end by
//! `tests/verify_x86_e1000_core_datapath.py` (a host-originated datagram
//! reached netd's socket 4242 and netd drained it). What this binding does
//! NOT make true:
//!
//! - TCP and DNS (94/97/98/99/100) are UNCHANGED and still dispatch over the
//!   native `kernel/src/net` stack (TCP demultiplexer, retransmission
//!   polling, the DNS resolver, the IPv6/NDP surface). They are not refusals
//!   on this architecture — x86 keeps them wired natively, unlike the
//!   sibling ports, and this module does not touch them.
//! - The send path (22/95) is live over the station, but no shipping app
//!   sends: outbound traffic is QEMU-exercised only insofar as the guest's
//!   own ARP replies and the boot self-test must leave a device for inbound
//!   delivery to complete. The acceptance journey proves INBOUND delivery —
//!   a host-originated datagram reaching netd's socket 4242 — and says so;
//!   it does not claim an outbound journey.
//! - The QEMU topology is unchanged: the station is the SAME Intel E1000 over
//!   PCI with SLIRP user networking every x86 journey already uses
//!   (`-device e1000,netdev=net0`). Nothing here switches the platform to
//!   virtio-net; the E1000 driver stays exactly where it was.
//!
//! # The ownership map (the design crux, resolved)
//!
//! The native `kernel/src/net` stack had ONE socket table serving the UDP
//! family and a separate connection table for TCP. After this binding the
//! ownership is split cleanly — no split state, no two owners for one family:
//!
//! - **Kernel-core [`SocketTable`] (`NET_SOCKET_TABLE`, below): the SINGLE
//!   owner of the application UDP socket family.** Syscall 21 creates in it
//!   and nothing else; 23 receives from it; 96 closes from it; the core
//!   datapath (93's core half) delivers inbound app datagrams into it. The
//!   native `SOCKET_TABLE` holds no application socket after this binding.
//! - **Native `SOCKET_TABLE` (`kernel/src/net/socket.rs`): the kernel DNS
//!   resolver's private socket store.** `sys_dns_resolve` (99, native) binds
//!   resolver sockets through `create_resolver_socket` in the resolver band
//!   (53000-53007) and reads its responses from it. The port policy in BOTH
//!   tables keeps this split consistent: an application can never bind the
//!   resolver band in the core table (the core's `authorize_bind_port`
//!   refuses it outside the resolver path), and the resolver exists only in
//!   the native table — so no port is ever bound in both tables, and no
//!   datagram has two candidate owners.
//! - **Native `TCP_TABLE`: the single owner of the TCP family** (94/97-100,
//!   untouched).
//! - **Receive side:** the native `poll_network_interface`
//!   (`kernel/src/net/mod.rs`) REMAINS THE SOLE DRAINER of the E1000 and the
//!   native loopback queue — its TCP demultiplexer, IPv6/NDP arms, ARP state
//!   machine and retransmission polling are unchanged. When — and only when
//!   — the station is bound, it additionally TAPS the frames the core owns
//!   into the bounded handoff ring below: non-loopback UDP frames whose
//!   destination port is outside the resolver band (the core does its own
//!   parse, checksum gate and delivery), and non-loopback ARP REPLIES (the
//!   core does its own validation and in-flight correlation). ARP requests
//!   are deliberately NOT tapped: the native stack answers them, and letting
//!   the core answer too would put duplicate replies on the wire. Loopback
//!   frames are never tapped either: the boot self-test's loopback UDP stays
//!   native, and the core's own loopback sends use [`NET_LOOPBACK`], a
//!   different queue.
//! - **Transmit side:** both stacks transmit through `NETWORK_DEVICE` (the
//!   manager that owns the one E1000); its mutex serialises them, exactly as
//!   it already serialises DNS against TCP. The core's send path refuses with
//!   [`NetError::DeviceDown`] while no station is bound — see "Fail-closed".
//!
//! # The station device: the E1000 adapter and why it is a view, not a move
//!
//! [`E1000Station`] implements the core's [`NetworkDevice`] trait over the
//! x86 device seam — `crate::net::NETWORK_DEVICE`, the manager that owns the
//! one [`E1000Device`](interos_kernel_core::net) instance after PCI attach —
//! plus the handoff ring:
//!
//! - `mac()` reads the manager's station address (the E1000's EEPROM MAC
//!   once attached);
//! - `transmit()` hands the frame to the manager, preserving its link-state
//!   and MTU policy;
//! - `receive()` pops the next frame the native poll tapped for the core;
//! - `has_packets()` reports whether the handoff ring holds one.
//!
//! WHY a view and not a second driver instance: there is exactly one E1000
//! on this platform and exactly one owner of its MMIO/DMA state — the
//! manager, which `attach_e1000` moved it into at PCI init
//! (`kernel/src/drivers/pci.rs`). A second `E1000Device` bound against the
//! same registers would fight the first for the descriptor rings. The
//! adapter therefore borrows the seam the native stack already uses, and the
//! core's datapath — which takes `&mut dyn NetworkDevice` per operation —
//! sees a station without the driver ever changing hands.
//!
//! The binding moment is [`bind_station`], called from the PCI attach path
//! once `attach_e1000` succeeds. It raises [`STATION_BOUND`] and logs the
//! station line; the datapath and the socket table are `const`-constructed
//! and exist from boot, before any syscall can reach them.
//!
//! # Tick source: no conversion, and why
//!
//! The core's ARP constants were calibrated against x86's tick clock:
//! `ARP_REQUEST_RETRY_TICKS` = 100, `ARP_REQUEST_TIMEOUT_TICKS` = 20 000,
//! `ARP_CACHE_TICKS` = 600 000 — and x86's `interrupts::get_system_ticks()`
//! returns **milliseconds since boot** at `SYSTEM_TICK_HZ` = 1 000
//! (`kernel/src/interrupts.rs`). The AArch64 sibling binds its 1 kHz CNTVCT
//! counter with NO conversion for exactly this unit match; x86 IS the clock
//! the constants were calibrated against, so [`X86TickSource`] likewise
//! converts nothing. A wrong conversion here (e.g. feeding raw PIT counts)
//! would shrink every ARP window; the unit match is the fidelity property,
//! stated so a future timer change is auditable. One honest difference from
//! the sibling: x86's tick counter advances only on delivered timer
//! interrupts (the same property the native stack already lives with —
//! `interrupts::monotonic_ms` exists for the interrupts-off paths, which
//! this datapath is not).
//!
//! # Configuration: the named x86 QEMU user-net parameters
//!
//! The datapath is configured with [`DatapathConfig::x86_qemu_slirp`] —
//! 10.0.2.15 (host) / 10.0.2.2 (gateway), the SLIRP defaults this platform
//! presents. That constructor exists precisely for this rewiring: the core
//! names no silent platform default, and x86's own
//! `DEFAULT_HOST_IP`/`GATEWAY_IP` (`kernel/src/net/mod.rs`) are exactly the
//! same two addresses, so the core datapath and the native stack (DNS/TCP)
//! answer ARP for, and source packets from, one identity.
//!
//! # Capability, quota, entropy and resolver seams: the real infrastructure
//!
//! Unlike the sibling ports (which bind declared absences — no process
//! table to charge), x86 HAS the machinery the core's seams name, so every
//! seam here is the real service, wired one-to-one per the core's fidelity
//! notes (`kernel-core/src/net/mod.rs`, "Fidelity"):
//!
//! - [`NetCapabilityGate`] / [`NetSendCapabilityGate`]: the real
//!   `CapabilityTable` checks — `has_capability` for presence,
//!   `authorize_capability` for the strict per-operation spend (delegated
//!   leases consume one invocation), and
//!   `has_authorized_or_retransmit_capability` for the retransmission
//!   relaxation. NO has/authorize collapse: x86's lease machinery runs.
//! - [`ProcessSocketQuota`]: `process_for_task` +
//!   `reserve_network_socket`/`release_network_socket` — the real per-process
//!   socket quota, with the x86 `if let Some(process)` skip for tasks that
//!   map to no process.
//! - [`ProcessNetworkBudget`]: `consume_background_network` — the real
//!   per-process byte budget, keyed to the scheduler's current task (what
//!   `crate::net::caller_task_id()` supplies; `None` outside a scheduled
//!   context skips the debit, x86's rule). The single authorize-then-debit
//!   happens inside the core (`send_udp_datagram`), as on x86: a refused
//!   send never consumes allowance.
//! - [`RdrandNetEntropy`]: `crate::net::net_entropy_u64` — the real RDRAND
//!   TRNG, fail-closed on every refusal (an entropy refusal refuses the
//!   bind; falling back to ticks would restore the predictability the draw
//!   exists to remove).
//! - [`DnsResolverActivity`]: `DNS_RESOLVER.try_lock().has_inflight()` — the
//!   REAL resolver state (99 is native and live on this architecture, unlike
//!   the siblings): a reserved-band bind is admitted exactly while a
//!   resolution is in flight, and a contended resolver lock is a refusal,
//!   never a wait.
//!
//! # Task-exit cleanup
//!
//! A departing task's sockets are released from BOTH tables at BOTH exit
//! paths, the way the native ones already are: `sys_exit_with_code` (the
//! immediate path) and the scheduler's deferred `reclaim_task` ->
//! `crate::net::cleanup_task` (the reclaimed path). The core half goes
//! through [`release_task_sockets`], which releases the owner's core sockets
//! and returns each one's per-process quota reservation
//! ([`SocketQuota::release_socket`]). The sibling ports have no task-exit
//! socket cleanup (no process table to charge); x86 does it natively, so the
//! faithful mirror is to release the core table exactly as the native one is
//! released.
//!
//! # Lock order (a total order; every path takes a subsequence)
//!
//! `NET_DATAPATH` -> `NET_LOOPBACK` -> `NET_SOCKET_TABLE`, with the handoff
//! ring a LEAF lock taken and released per `receive`/`handoff_frame` call
//! and `NETWORK_DEVICE` a leaf taken per adapter `mac`/`transmit` call
//! (neither is ever held while acquiring another lock in this module). The
//! native poll's own locks (its devices, ARP/TCP/socket tables) are never
//! held while acquiring anything here: the 93 arm runs the native poll to
//! completion (all native locks released) BEFORE the core poll begins, and
//! the tap pushes into the leaf ring from inside the native poll. The poll
//! holds the core locks for at most
//! [`MAX_POLL_BUDGET`](interos_kernel_core::net::MAX_POLL_BUDGET) frames —
//! bounded, so a concurrent socket-table operation spins, never deadlocks.
//!
//! # Fail-closed, and the refusal of a fabricated station
//!
//! With no station bound (no E1000 answered the PCI probe, its EEPROM MAC
//! read zero, `ENABLE_E1000_BINDING` is false, or the manager refused the
//! attach), every core entry point answers [`NetError::DeviceDown`]: this
//! platform has no device that can carry a frame, and the honest answer is a
//! refusal. There is deliberately NO loopback-as-station fallback — the
//! sibling binding refuses one for the same reason (the frame's source MAC
//! is read from the station device), and x86's native loopback backend is
//! not a station: it is the native stack's own fallback, and recreating it
//! under the core would put 127.0.0.1 frames on a path that claims to be the
//! NIC. `ENABLE_E1000_BINDING` stays the single regression switch: set to
//! false, `attach_e1000` refuses, [`bind_station`] never runs, the tap stays
//! inert, and the ENTIRE native stack behaves exactly as it did before this
//! binding (the 93 arm answers with the native count only; 22/95 answer
//! `DeviceDown`, which the arms map to `Unavailable` — the honest "no such
//! device" code on this architecture).
//!
//! # What the 93 arm answers
//!
//! `sys_network_poll` spends one invocation of the delegated
//! `NetworkReceive`/READ lease (x86's rule, verbatim), then runs the native
//! poll (the sole device drainer) and, when the station is bound, the core
//! poll over the handoff ring, returning the SUM of the frames each
//! processed. `DeviceDown` from the core half contributes zero — it means
//! "no station", not "poll failed", and the native half already served the
//! platform's actual devices.
// ---------------------------------------------------------------------------

use interos_kernel_core::net::{
    DatapathConfig, Ipv4Address, LoopbackDevice, MacAddress, NetError, NetworkDevice, SocketId as
    CoreSocketId, SocketTable as CoreSocketTable, TickSource, UdpDatapath,
};
use spin::Mutex;

use crate::capability::{CapabilityTable, CapabilityType, Rights};
use crate::task::TaskId;

/// The kernel-core UDP socket table: the single owner of the application UDP
/// socket family on this architecture (the ownership map in the module
/// documentation). Syscalls 21/23/96 and the core datapath's delivery all
/// operate on this one instance; the native `SOCKET_TABLE` is the DNS
/// resolver's private store and nothing else.
pub static NET_SOCKET_TABLE: Mutex<CoreSocketTable> = Mutex::new(CoreSocketTable::new());

/// The kernel loopback queue the core datapath drains first and transmits
/// loopback-destined frames into (`UdpDatapath::transmit_frame`'s split).
/// Deliberately a DIFFERENT queue from the native `LOOPBACK_DEVICE`: frames
/// the core sends to 127.0.0.1 are the core's to drain, and the native
/// loopback queue (the boot self-test, native loopback TCP) stays native.
static NET_LOOPBACK: Mutex<LoopbackDevice> = Mutex::new(LoopbackDevice::new());

/// The UDP datapath instance: the x86 `ARP_TABLE` / `ARP_REQUESTS` /
/// `DROP_STATS` / gateway-flag statics of the CORE stack moved into one owned
/// instance (the core's design), constructed with the named SLIRP addressing
/// the native stack uses the same addresses for. `UdpDatapath::new` is
/// `const`, so the instance exists from boot, before any syscall can reach it.
static NET_DATAPATH: Mutex<UdpDatapath> = Mutex::new(UdpDatapath::new(
    DatapathConfig::x86_qemu_slirp(),
));

/// Whether the E1000 station is bound (the PCI attach path raised it via
/// [`bind_station`]). An atomic flag, never a lock: the tap, the send gate
/// and the poll gate all read it per operation, and it only ever transitions
/// false -> true once, at boot, and never back (the manager has no detach).
static STATION_BOUND: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The largest frame the handoff ring carries — the core's own maximum
/// (`interos_kernel_core::net::MAX_PACKET_SIZE`), which is also what the
/// native poll drains at most.
const HANDOFF_FRAME_MAX: usize = interos_kernel_core::net::MAX_PACKET_SIZE;

/// Handoff ring depth. The E1000's RX ring holds 16 descriptors, so a full
/// ring's worth of tapped frames fits; a burst beyond that refuses with the
/// native backpressure drop counter rather than growing without bound.
pub const HANDOFF_RING_SLOTS: usize = 16;

/// The frame handoff ring: native poll (producer) -> core datapath
/// (consumer). Fixed-capacity, FIFO, zero-allocation — the loopback ring's
/// design applied to the core-facing tap.
struct HandoffRing {
    slots: [[u8; HANDOFF_FRAME_MAX]; HANDOFF_RING_SLOTS],
    lens: [usize; HANDOFF_RING_SLOTS],
    read_idx: usize,
    write_idx: usize,
    count: usize,
}

impl HandoffRing {
    const fn new() -> Self {
        Self {
            slots: [[0u8; HANDOFF_FRAME_MAX]; HANDOFF_RING_SLOTS],
            lens: [0usize; HANDOFF_RING_SLOTS],
            read_idx: 0,
            write_idx: 0,
            count: 0,
        }
    }
}

/// The handoff ring the native poll taps frames into and the core datapath
/// drains through [`E1000Station::receive`]. A leaf lock: taken and released
/// per call, never held while acquiring another lock.
static NET_RX_HANDOFF: Mutex<HandoffRing> = Mutex::new(HandoffRing::new());

/// The arch tick source: milliseconds since boot at `SYSTEM_TICK_HZ` = 1 000
/// — the same 1 kHz-millisecond unit the core's ARP constants were calibrated
/// against. NO conversion: x86 IS the clock the constants were calibrated
/// against (the module documentation, "Tick source").
pub struct X86TickSource;

impl TickSource for X86TickSource {
    fn now_ticks(&self) -> u64 {
        crate::interrupts::get_system_ticks()
    }
}

/// The installed tick source. A unit struct: `Send + Sync` by construction,
/// read-only state (the tick counter), never blocks.
pub static NET_TICKS: X86TickSource = X86TickSource;

/// Binds the E1000 as this architecture's station for the core datapath.
///
/// Called from the PCI attach path (`initialize_e1000_network` in
/// `kernel/src/drivers/pci.rs`) once `attach_e1000` has succeeded — the
/// driver itself already lives inside `NETWORK_DEVICE`; this raises
/// [`STATION_BOUND`] and logs the station line, which is the boot evidence
/// the acceptance journey keys on. First-come-first-served: a second bind is
/// refused and logged rather than silently re-announced (the manager has no
/// detach, so a second call means something is wrong).
///
/// `mac` is the station address the driver read from the EEPROM, as six raw
/// octets — the same octets the native attach line reports.
pub fn bind_station(mac: [u8; 6]) {
    use core::sync::atomic::Ordering;
    if STATION_BOUND
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        crate::serial_println!(
            "[NET] a kernel-core datapath station is already bound; refusing the second E1000 attach."
        );
        return;
    }
    crate::serial_println!(
        "[NET] kernel-core datapath: E1000 station bound, MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}; the UDP family (21/22/23/93/95/96) dispatches over interos-kernel-core net; TCP/DNS (94/97-100) and the IPv6/NDP surface stay native.",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    );
}

/// Whether the E1000 station is bound. The tap, the send gate and the poll
/// gate all read this; see the module documentation ("Fail-closed").
pub fn station_bound() -> bool {
    use core::sync::atomic::Ordering;
    STATION_BOUND.load(Ordering::SeqCst)
}

/// Taps one frame for the core datapath (the native poll's producer side).
///
/// Returns whether the frame was accepted. A full ring refuses with the
/// native backpressure drop counter — the frame is lost by design at that
/// point (the native stack no longer delivers app UDP itself; see the
/// ownership map), and the counter is the honest evidence. Frames longer
/// than [`HANDOFF_FRAME_MAX`] are refused outright (the native poll only
/// drains frames of at most that size, so this is belt-and-braces).
pub fn handoff_frame(frame: &[u8]) -> bool {
    if frame.is_empty() || frame.len() > HANDOFF_FRAME_MAX {
        return false;
    }
    let mut guard = NET_RX_HANDOFF.lock();
    // One reborrow through the guard, so the field accesses below split on a
    // plain `&mut HandoffRing` instead of colliding through repeated `DerefMut`.
    let ring: &mut HandoffRing = &mut *guard;
    if ring.count >= HANDOFF_RING_SLOTS {
        drop(guard);
        crate::net::record_net_drop(
            crate::net::NetDropKind::RxRingBackpressure,
            "core_handoff_ring_full",
        );
        return false;
    }
    let write_idx = ring.write_idx;
    let slot = &mut ring.slots[write_idx];
    slot[..frame.len()].copy_from_slice(frame);
    ring.lens[write_idx] = frame.len();
    ring.write_idx = (write_idx + 1) % HANDOFF_RING_SLOTS;
    ring.count += 1;
    true
}

/// The E1000 station seen through the core's device seam: a view over the
/// x86 device manager (which owns the one E1000) plus the handoff ring —
/// never a second driver instance (the module documentation, "The station
/// device").
pub struct E1000Station;

/// Native `NetError` -> the core's `NetError`, for the manager calls the
/// adapter forwards. The manager's refusals are the E1000's and the
/// policy's; anything unlisted (an E1000 transmit refusal the manager does
/// not re-map) is a transmit failure — the honest category for "the frame
/// did not leave".
fn map_native_net_error(err: crate::net::NetError) -> NetError {
    use crate::net::NetError as NativeNetError;
    match err {
        NativeNetError::DeviceDown => NetError::DeviceDown,
        NativeNetError::BufferTooSmall => NetError::BufferTooSmall,
        NativeNetError::QueueFull => NetError::QueueFull,
        NativeNetError::TransmitFailed => NetError::TransmitFailed,
        NativeNetError::NoPacketAvailable
        | NativeNetError::CapabilityDenied
        | NativeNetError::InvalidPort
        | NativeNetError::InvalidPacket
        | NativeNetError::PortInUse
        | NativeNetError::NotReady => NetError::TransmitFailed,
    }
}

impl NetworkDevice for E1000Station {
    fn mac(&self) -> MacAddress {
        // The manager's station address: the E1000's EEPROM MAC once
        // attached (the adapter is only ever used bound; an unbound use is
        // refused at the entry points before a frame is built).
        MacAddress(crate::net::NETWORK_DEVICE.lock().info().mac.0)
    }

    fn transmit(&mut self, frame: &[u8]) -> Result<(), NetError> {
        // The manager enforces the link-state and MTU policy and hands the
        // frame to the E1000 (or the loopback backend, when the station is
        // bound over it — unreachable: the entry points refuse first).
        let result = crate::net::NETWORK_DEVICE.lock().transmit(frame);
        result.map_err(map_native_net_error)
    }

    fn receive(&mut self, out: &mut [u8]) -> Result<usize, NetError> {
        // The handoff ring: frames the native poll tapped for the core. An
        // empty ring refuses WITHOUT fabricating a packet; an undersized
        // buffer refuses WITHOUT consuming the frame (the loopback ring's
        // rule — the packet survives for a later, larger read).
        let mut guard = NET_RX_HANDOFF.lock();
        // One reborrow through the guard (the producer-side pattern above):
        // the field accesses split on a plain `&mut HandoffRing`.
        let ring: &mut HandoffRing = &mut *guard;
        if ring.count == 0 {
            return Err(NetError::NoPacketAvailable);
        }
        let read_idx = ring.read_idx;
        let len = ring.lens[read_idx];
        if out.len() < len {
            return Err(NetError::BufferTooSmall);
        }
        out[..len].copy_from_slice(&ring.slots[read_idx][..len]);
        ring.lens[read_idx] = 0;
        ring.read_idx = (read_idx + 1) % HANDOFF_RING_SLOTS;
        ring.count -= 1;
        Ok(len)
    }

    fn has_packets(&self) -> bool {
        NET_RX_HANDOFF.lock().count > 0
    }
}

/// Syscall 93's core engine: one bounded poll of the datapath
/// ([`MAX_POLL_BUDGET`](interos_kernel_core::net::MAX_POLL_BUDGET) frames),
/// delivering into the shared core socket table over the tapped handoff ring
/// and the core loopback queue. Lock order per the module documentation.
/// With no station bound the honest answer is [`NetError::DeviceDown`] —
/// there is no device on this platform that can carry a frame, and no
/// fallback device is fabricated (module documentation, "Fail-closed"). The
/// 93 arm treats that refusal as "the native half served the platform".
pub fn poll_datapath() -> Result<usize, NetError> {
    if !station_bound() {
        return Err(NetError::DeviceDown);
    }
    let mut datapath = NET_DATAPATH.lock();
    let mut loopback = NET_LOOPBACK.lock();
    let mut sockets = NET_SOCKET_TABLE.lock();
    let mut station = E1000Station;
    Ok(datapath.poll_network_interface(
        &mut station,
        &mut loopback,
        &mut sockets,
        &NET_TICKS,
    ))
}

/// Syscalls 22/95's engine: one authorized UDP transmission over the station
/// device (loopback-destined frames go to the core loopback queue, per
/// [`UdpDatapath::transmit_frame`]). The source address follows the x86 rule
/// the syscall glue mirrors: a loopback destination is sourced from
/// `Ipv4Address::LOCALHOST`, everything else from the stack's own configured
/// host address (the datapath's `host_ip` — 10.0.2.15 on QEMU user-net, the
/// same address the native stack's `DEFAULT_HOST_IP` names). The source PORT
/// is the caller's (`49152` fixed for 22, the socket's own bound port for 95
/// — the x86 fixed-port/socket-port semantics live in the arms).
///
/// The capability gate and the SINGLE debit both happen inside the core
/// (`send_udp_datagram`'s authorize-then-debit, x86's WHY: a refused send
/// must never consume byte allowance); the caller proves identity and
/// authority in the arm before calling in. `caller_task` is the scheduler's
/// current task (what `crate::net::caller_task_id()` supplies; `None` outside
/// a scheduled context skips the debit, x86's rule). Unlike the sibling
/// bindings, the budget seam here is the REAL per-process byte budget
/// ([`ProcessNetworkBudget`]), not a declared absence.
///
/// Refuses with [`NetError::DeviceDown`] while no station is bound — even
/// for a loopback destination, because the core reads the frame's source MAC
/// from the station device (module documentation, "Fail-closed").
pub fn send_datagram(
    caller_task: Option<u64>,
    src_port: u16,
    dst_ip: Ipv4Address,
    dst_port: u16,
    payload: &[u8],
    caps: &dyn interos_kernel_core::net::SendCapabilityGate,
) -> Result<(), NetError> {
    if !station_bound() {
        return Err(NetError::DeviceDown);
    }
    let mut datapath = NET_DATAPATH.lock();
    // The source address is read from the datapath's own configuration before
    // the mutable send borrows begin.
    let host_ip = datapath.config().host_ip;
    let src_ip = if dst_ip.is_loopback() {
        Ipv4Address::LOCALHOST
    } else {
        host_ip
    };
    let mut loopback = NET_LOOPBACK.lock();
    let mut station = E1000Station;
    datapath.send_udp_datagram(
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        payload,
        &mut station,
        &mut loopback,
        &NET_TICKS,
        caps,
        &ProcessNetworkBudget,
        caller_task,
    )
}

/// Syscall 21's engine: one UDP socket creation in the core table with the
/// REAL x86 seams — the capability gate, the per-process socket quota, the
/// TRNG entropy draw and the live resolver state (the module documentation,
/// "Capability, quota, entropy and resolver seams"). The native arm's
/// pre-gate (`has_capability(NetworkSocket, WRITE)`) runs in the syscall
/// before this; the table's own seam re-checks the same authority.
pub fn create_socket(
    owner_task_id: u32,
    port: u16,
    caps: &CapabilityTable,
) -> Result<CoreSocketId, NetError> {
    let gate = NetCapabilityGate { caps };
    NET_SOCKET_TABLE.lock().create_socket(
        owner_task_id,
        port,
        &gate,
        &ProcessSocketQuota,
        &RdrandNetEntropy,
        &DnsResolverActivity,
    )
}

/// Releases every core socket owned by a departing task, returning the count
/// and releasing each one's per-process quota reservation. Called from BOTH
/// task-exit paths (`sys_exit_with_code` and the scheduler's deferred
/// `crate::net::cleanup_task`) — the module documentation, "Task-exit
/// cleanup".
pub fn release_task_sockets(task_id: TaskId) -> usize {
    NET_SOCKET_TABLE
        .lock()
        .release_owner(task_id.0 as u32, &ProcessSocketQuota)
}

// --------------------------------------------------------------------------------
// The seams, bound to x86's real infrastructure
// --------------------------------------------------------------------------------

/// The `SocketCapabilityGate` bound to the real x86 capability table.
///
/// Every method IS the x86 check the seam names — `has_capability` for
/// presence, `authorize_capability` for the strict spend (a delegated lease
/// consumes one invocation; an ordinary capability is inspected). Unlike the
/// sibling bindings there is NO has/authorize collapse here: x86's lease
/// machinery exists and runs (the core's seam contract,
/// `kernel-core/src/net/socket.rs`, names exactly these two methods).
pub struct NetCapabilityGate<'a> {
    pub caps: &'a CapabilityTable,
}

impl interos_kernel_core::net::SocketCapabilityGate for NetCapabilityGate<'_> {
    /// x86: `caps.has_capability(NetworkSocket, WRITE)`.
    fn has_network_socket(&self) -> bool {
        self.caps.has_capability(CapabilityType::NetworkSocket, Rights::WRITE)
    }
    /// x86: `caps.authorize_capability(NetworkSocket, WRITE)` — the strict
    /// per-operation spend, one invocation of a delegated lease.
    fn authorize_network_socket(&self) -> bool {
        self.caps.authorize_capability(CapabilityType::NetworkSocket, Rights::WRITE)
    }
    /// x86: `caps.has_capability(NetworkReceive, READ)`.
    fn has_network_receive(&self) -> bool {
        self.caps.has_capability(CapabilityType::NetworkReceive, Rights::READ)
    }
    /// x86: `caps.authorize_capability(NetworkReceive, READ)`.
    fn authorize_network_receive(&self) -> bool {
        self.caps.authorize_capability(CapabilityType::NetworkReceive, Rights::READ)
    }
}

/// The `SendCapabilityGate` bound to the real x86 capability table, spent by
/// the transmit datapath syscalls (22/95) through [`send_datagram`]. The
/// retransmission method is the real
/// `has_authorized_or_retransmit_capability` — a spent single-invocation
/// lease still authorizes the retry of an already-authorized logical
/// operation (the DNS retransmission rule, which x86's own native path
/// enforces; the core names the same three predicates).
pub struct NetSendCapabilityGate<'a> {
    pub caps: &'a CapabilityTable,
}

impl interos_kernel_core::net::SendCapabilityGate for NetSendCapabilityGate<'_> {
    /// x86: `caps.has_capability(NetworkSend, WRITE)`.
    fn has_network_send(&self) -> bool {
        self.caps.has_capability(CapabilityType::NetworkSend, Rights::WRITE)
    }
    /// x86: `caps.authorize_capability(NetworkSend, WRITE)` — the strict
    /// spend for a new transmission.
    fn authorize_network_send(&self) -> bool {
        self.caps.authorize_capability(CapabilityType::NetworkSend, Rights::WRITE)
    }
    /// x86: `caps.has_authorized_or_retransmit_capability(NetworkSend, WRITE)`
    /// — the retransmission relaxation, real and uncollapsed.
    fn has_authorized_or_retransmit_network_send(&self) -> bool {
        self.caps.has_authorized_or_retransmit_capability(
            CapabilityType::NetworkSend,
            Rights::WRITE,
        )
    }
}

/// The per-process socket quota, bound to the real process table: the x86
/// `SocketTable`'s own `process_for_task` + `reserve_network_socket` /
/// `release_network_socket` machinery (the core's seam contract names
/// exactly this mapping). A task that maps to NO process reserves nothing —
/// the x86 `if let Some(process)` skip, verbatim; a refused reservation is
/// never released, because it was never taken (the core never calls release
/// for a refused reserve).
pub struct ProcessSocketQuota;

impl interos_kernel_core::net::SocketQuota for ProcessSocketQuota {
    fn reserve_socket(&self, owner_task_id: u32) -> Result<(), ()> {
        if let Some(process) =
            crate::task::process::process_for_task(TaskId(owner_task_id as u64))
        {
            crate::task::process::reserve_network_socket(process).map_err(|_| ())
        } else {
            Ok(())
        }
    }
    fn release_socket(&self, owner_task_id: u32) {
        if let Some(process) =
            crate::task::process::process_for_task(TaskId(owner_task_id as u64))
        {
            crate::task::process::release_network_socket(process);
        }
    }
}

/// The per-task background-network byte budget, bound to the real process
/// table: `consume_background_network(task, bytes)`, keyed to the scheduler's
/// current task (what `caller_task` carries). `Err` maps to the core's
/// [`NetError::QueueFull`], exactly as the x86 `map_err` does.
pub struct ProcessNetworkBudget;

impl interos_kernel_core::net::BackgroundNetworkBudget for ProcessNetworkBudget {
    fn consume_network_bytes(&self, caller_task: u64, bytes: usize) -> Result<(), ()> {
        crate::task::process::consume_background_network(TaskId(caller_task), bytes)
            .map_err(|_| ())
    }
}

/// Resolver source-port entropy from the real kernel TRNG, fail-closed.
///
/// WHY fail closed: the draw exists to add port entropy to the resolver
/// band; a bind without it would restore the predictable-port hole, so a
/// refused TRNG draw refuses the bind — the x86 `net_entropy_u64` rule the
/// native socket table already follows (`crate::net::net_entropy_u64`
/// itself refuses when the CPU has no RDRAND and no firmware seed was
/// injected, and when the pool was never initialized).
pub struct RdrandNetEntropy;

impl interos_kernel_core::net::NetEntropySource for RdrandNetEntropy {
    fn next_u64(&self) -> Result<u64, interos_kernel_core::net::NetEntropyError> {
        crate::net::net_entropy_u64().map_err(|err| match err {
            crate::crypto::EntropyError::HardwareUnavailable => {
                interos_kernel_core::net::NetEntropyError::HardwareUnavailable
            }
            crate::crypto::EntropyError::InsufficientEntropy => {
                interos_kernel_core::net::NetEntropyError::InsufficientEntropy
            }
        })
    }
}

/// The resolver-activity seam, bound to the REAL DNS resolver state. x86
/// keeps a live native resolver (syscall 99 is wired here, unlike the
/// sibling ports), so the reserved-band rule is meaningful: a reserved-band
/// bind is admitted exactly while a resolution is in flight. The x86 original
/// reads this through `try_lock` and refuses on contention rather than
/// waiting (the native `authorize_bind_port` does exactly this, under the
/// socket table guard on a path the receive poll also reaches); the seam
/// surfaces that refusal as `Err`, never a wait.
pub struct DnsResolverActivity;

impl interos_kernel_core::net::ResolverState for DnsResolverActivity {
    fn has_inflight(&self) -> Result<bool, ()> {
        match crate::net::DNS_RESOLVER.try_lock() {
            Some(resolver) => Ok(resolver.has_inflight()),
            None => Err(()),
        }
    }
}

/// Restores the binding's globals between host test cases (called from
/// `crate::net::reset_net_state`, which every network case runs first): the
/// core table, the handoff ring, the core loopback, the datapath (a fresh
/// instance — its ARP cache and in-flight requests are per-binding state
/// like the native ones the reset also replaces) and the station flag (a
/// host test has no boot attach; cases that need a station call
/// [`bind_station`] explicitly).
#[cfg(test)]
pub(crate) fn reset_bind_state_for_tests() {
    *NET_SOCKET_TABLE.lock() = CoreSocketTable::new();
    *NET_RX_HANDOFF.lock() = HandoffRing::new();
    *NET_LOOPBACK.lock() = LoopbackDevice::new();
    *NET_DATAPATH.lock() = UdpDatapath::new(DatapathConfig::x86_qemu_slirp());
    use core::sync::atomic::Ordering;
    STATION_BOUND.store(false, Ordering::SeqCst);
}

// --------------------------------------------------------------------------------
// Host tests
// --------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{Capability, CapabilityId};
    use crate::net::reset_net_state;

    /// A capability table holding the three network authorities the wired
    /// family checks (the same construction the native boot self-test uses).
    fn net_caps() -> CapabilityTable {
        let mut caps = CapabilityTable::new(8);
        caps.insert(Capability {
            id: CapabilityId(1),
            cap_type: CapabilityType::NetworkSocket,
            rights: Rights::WRITE,
            object_id: 0,
        })
        .ok();
        caps.insert(Capability {
            id: CapabilityId(2),
            cap_type: CapabilityType::NetworkSend,
            rights: Rights::WRITE,
            object_id: 0,
        })
        .ok();
        caps.insert(Capability {
            id: CapabilityId(3),
            cap_type: CapabilityType::NetworkReceive,
            rights: Rights::READ,
            object_id: 0,
        })
        .ok();
        caps
    }

    /// Fail-closed with no station: every core entry point refuses
    /// DeviceDown — there is no device that can carry a frame, and no
    /// loopback-as-station fallback is fabricated.
    #[test]
    fn an_unbound_station_refuses_the_datapath_fail_closed() {
        let _guard = crate::net::NET_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_net_state();
        assert!(!station_bound(), "no boot attach in a host test: the station starts unbound");
        let caps = net_caps();
        let send_gate = NetSendCapabilityGate { caps: &caps };
        assert_eq!(
            send_datagram(
                None,
                49152,
                Ipv4Address::LOCALHOST,
                4242,
                b"HELLO",
                &send_gate,
            ),
            Err(NetError::DeviceDown),
            "a loopback destination must NOT be sendable without a station: the core reads the source MAC from the station device"
        );
        assert_eq!(poll_datapath(), Err(NetError::DeviceDown));
    }

    /// The bound station carries a loopback UDP round trip end to end through
    /// the core: create (real seams) -> send (authorize-then-debit inside
    /// the core) -> poll (deliver into the core table) -> recv (owner +
    /// capability checked inside the core). This is the host-side proof that
    /// the glue wires the core correctly; the QEMU journey proves the device
    /// side.
    #[test]
    fn the_bound_station_carries_a_loopback_udp_round_trip() {
        let _guard = crate::net::NET_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_net_state();
        bind_station([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        assert!(station_bound());

        let caps = net_caps();
        // Both owners are drawn ids for the same reason the task-exit case
        // draws them: the create bills whichever process the owner id maps
        // to, and a hand-picked id can already be bound by a neighbour. The
        // two draws are distinct by construction (the counter increments), so
        // the foreign-owner refusal below stays a real cross-owner check.
        let owner = TaskId::new();
        let foreign = TaskId::new();
        let id = create_socket(owner.0 as u32, 4242, &caps).expect("a credentialed create must succeed");

        // A send without a scheduled context: the debit is skipped, not
        // failed (x86's rule) — the frame still goes out.
        let send_gate = NetSendCapabilityGate { caps: &caps };
        send_datagram(
            None,
            5000,
            Ipv4Address::LOCALHOST,
            4242,
            b"HELLO_INTER_CORE",
            &send_gate,
        )
        .expect("a loopback send over the bound station must succeed");

        // The core poll delivers the loopback frame into the core table.
        let polled = poll_datapath().expect("the poll must run over a bound station");
        assert!(polled > 0, "the loopback frame must be polled");

        // Receive through the table's own owner/capability-checked path.
        let mut rx = [0u8; 64];
        let recv_gate = NetCapabilityGate { caps: &caps };
        let (bytes, from_ip, from_port) = NET_SOCKET_TABLE
            .lock()
            .recv_owned(id, owner.0 as u32, &mut rx, &recv_gate)
            .expect("the owner must receive its own datagram");
        assert_eq!(&rx[..bytes], b"HELLO_INTER_CORE");
        assert_eq!(from_ip, Ipv4Address::LOCALHOST);
        assert_eq!(from_port, 5000);

        // A foreign owner is refused by the table.
        assert_eq!(
            NET_SOCKET_TABLE.lock().recv_owned(id, foreign.0 as u32, &mut rx, &recv_gate),
            Err(NetError::CapabilityDenied),
            "a datagram for another task must be refused"
        );

        // The close arm's engine: owner-checked close returns the quota.
        NET_SOCKET_TABLE
            .lock()
            .close_owned(id, owner.0 as u32, &ProcessSocketQuota)
            .expect("the owner must close its own socket");
        assert!(NET_SOCKET_TABLE.lock().get(id).is_none());
    }

    /// The handoff ring is FIFO, fixed-capacity, and refuses honestly when
    /// full (the native backpressure counter — never an overwrite).
    #[test]
    fn the_handoff_ring_is_bounded_and_fifo() {
        let _guard = crate::net::NET_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_net_state();
        // net_drop_stats order: (non_ipv4, malformed, unknown_l4, port_mismatch,
        // rx_backpressure, ipv4_fragment) — the backpressure counter is the 5th.
        let (_, _, _, _, rx_backpressure, _) = crate::net::net_drop_stats();

        let mut station = E1000Station;
        for i in 0..HANDOFF_RING_SLOTS {
            let mut frame = [0u8; 64];
            frame[0] = i as u8;
            assert!(handoff_frame(&frame), "slot {i} must be accepted");
        }
        assert!(
            !handoff_frame(&[0xEE; 64]),
            "a {}th frame must be refused, never overwrite",
            HANDOFF_RING_SLOTS + 1
        );
        let (_, _, _, _, rx_after, _) = crate::net::net_drop_stats();
        assert_eq!(rx_after, rx_backpressure + 1, "the refusal must be counted");

        // FIFO order, none lost, none rewritten.
        let mut out = [0u8; 64];
        for i in 0..HANDOFF_RING_SLOTS {
            let len = station.receive(&mut out).expect("slot available");
            assert_eq!(len, 64);
            assert_eq!(out[0], i as u8);
        }
        assert!(!station.has_packets());
        assert_eq!(
            station.receive(&mut out),
            Err(NetError::NoPacketAvailable),
            "an empty ring must refuse, not fabricate a packet"
        );
        // An undersized buffer refuses WITHOUT consuming the frame.
        assert!(handoff_frame(&[0x7u8; 32]));
        assert_eq!(station.receive(&mut [0u8; 31]), Err(NetError::BufferTooSmall));
        assert!(station.has_packets());
        assert_eq!(station.receive(&mut out).unwrap(), 32);
    }

    /// Task-exit cleanup releases the dead task's core sockets — the same
    /// release the native tables get at both exit paths.
    ///
    /// WHY the owner ids are DRAWN and not hand-picked: `create_socket` runs
    /// the real quota seam, which bills the process the owner id maps to —
    /// and refuses outright when that process is not runnable. A hand-picked
    /// id can already be bound by a neighbour (its own spawn, or a record a
    /// neighbour leaked), so the case would read a stranger's process state:
    /// that is exactly the order dependence the shuffle gate caught when this
    /// case hand-picked TaskId(7)/TaskId(8) and a surface-retire fixture had
    /// left a retired victim behind on TaskId(8). `TaskId::new()` is the same
    /// monotone never-reissued counter every spawn and `OwnedLeader`
    /// registration draws from, so a drawn id maps to no process in every
    /// order, and the quota seam takes the x86 "task maps to no process" skip
    /// deterministically.
    #[test]
    fn task_exit_releases_core_sockets() {
        let _guard = crate::net::NET_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_net_state();
        let caps = net_caps();
        let owner_a = TaskId::new();
        let owner_b = TaskId::new();
        let a = create_socket(owner_a.0 as u32, 4300, &caps).expect("create for the first owner");
        let b = create_socket(owner_b.0 as u32, 4301, &caps).expect("create for the second owner");
        assert_eq!(release_task_sockets(owner_a), 1);
        assert!(NET_SOCKET_TABLE.lock().get(a).is_none());
        assert!(
            NET_SOCKET_TABLE.lock().get(b).is_some(),
            "only the departing task's sockets are released"
        );
        assert_eq!(release_task_sockets(owner_b), 1);
    }

    /// The ring's edge cases: empty and oversized frames are refused
    /// outright. (The station-bound gate itself lives in the native poll's
    /// tap condition — `kernel/src/net/mod.rs` — and is pinned there by the
    /// contracts; the ring accepts frames regardless, because the entry
    /// points refuse first when no station is bound.)
    #[test]
    fn the_ring_refuses_degenerate_frames() {
        let _guard = crate::net::NET_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_net_state();
        assert!(!station_bound());
        // The ring itself accepts frames regardless (the gate lives in the
        // native poll's tap condition); the entry points refuse first.
        assert!(handoff_frame(&[0x01; 8]));
        assert!(!handoff_frame(&[]), "an empty frame is not a frame");
        assert!(
            !handoff_frame(&[0u8; HANDOFF_FRAME_MAX + 1]),
            "an oversized frame must be refused"
        );
    }
}