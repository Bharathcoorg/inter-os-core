// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Zero-Trust Capability-Governed Network Sockets (UDP/datagram side)
//!
//! Sockets are protected kernel objects. Processes must possess explicit
//! `NetworkSocket`, `NetworkSend`, and `NetworkReceive` capabilities to interact with them.
//!
//! # Extraction status (G-1 step 1)
//!
//! Extracted from the x86 kernel's `kernel/src/net/socket.rs`: the UDP socket
//! (`UdpSocket`), the socket registry (`SocketTable`) with its port policy
//! (`MAX_SOCKETS`, the privileged-port limit, the DNS-resolver reserved band),
//! and the authorize-then-debit send accounting order. The TCP connection
//! table, the TCP constants, and everything the TCP/IPv6/DNS paths need are
//! deliberately NOT in this increment — they are follow-ups.
//!
//! The x86 original reaches its policy dependencies through arch crates:
//! `crate::capability::CapabilityTable`, `crate::task::process` (per-process
//! socket counts and the background byte budget), `crate::net::DNS_RESOLVER`
//! (in-flight query state), and `crate::net::net_entropy_u64` (the resolver
//! port draw). This core names none of them; each is a seam declared below and
//! passed by the caller on every operation, so a host test can supply doubles
//! and a kernel supplies its real services when it binds this module.
//!
//! **Bound on AArch64 and RISC-V since G-1 step 3** (commit `9ad79253`) and
//! on x86 since increment 1f: all three kernels dispatch syscalls 21
//! (`NetSocket`), 23 (`NetRecvFrom`), and 96 (`NetCloseSocket`) over this
//! `SocketTable`, with x86 check-order parity on every port (21 gates
//! `NetworkSocket`/WRITE before the table is touched, 23 gates
//! `NetworkReceive`/READ before the table and before any user byte, 96
//! consults no capability — ownership is the authority). On x86 the native
//! `kernel/src/net/socket.rs` remains as the DNS resolver's private socket
//! store (the resolver band, 53000-53007); the application UDP socket family
//! lives here, and the port policy in both tables keeps no port bound in
//! both. The datapath that feeds these sockets ([`super::datapath`]) is
//! bound on all three ports — AArch64 since increment 1d (`e4659c4c`),
//! RISC-V since 1e (`728cf5e8`), x86 since 1f: inbound UDP datagrams reach
//! a socket's mailbox on all three (QEMU-proven by
//! `tests/verify_aarch64_virtio_net.py`, `tests/verify_riscv_virtio_net.py`
//! and `tests/verify_x86_e1000_core_datapath.py`).

use super::device::NetError;
use super::ipv4::Ipv4Address;

pub const MAX_SOCKETS: usize = 8;
/// Local ports the kernel reserves for its own DNS resolver (M5).
///
/// WHY the range is named: `sys_dns_resolve` binds one of these for every
/// query, so a task able to bind all eight stops name resolution for the whole
/// system while holding nothing but a legitimate `NetworkSocket` capability.
pub const DNS_RESOLVER_PORT_MIN: u16 = 53000;
pub const DNS_RESOLVER_PORT_MAX: u16 = 53007;
/// Below this a port belongs to a system service, not to an application.
pub const PRIVILEGED_PORT_LIMIT: u16 = 1024;
pub const SOCKET_RX_SLOTS: usize = 4;
pub const SOCKET_RX_BUF_SIZE: usize = 512;

// --------------------------------------------------------------------------------
// Seams
// --------------------------------------------------------------------------------

/// Capability seam for socket creation and datagram receive.
///
/// The x86 original calls `CapabilityTable::has_capability` /
/// `authorize_capability` with `CapabilityType::NetworkSocket, Rights::WRITE`
/// and `CapabilityType::NetworkReceive, Rights::READ`. The arch glue that binds
/// this module implements these methods against its own capability table with
/// exactly those checks, preserving the check-then-authorize two-step the x86
/// code performs (a capability that exists is not the same as one the caller is
/// currently allowed to spend).
pub trait SocketCapabilityGate {
    /// `caps.has_capability(NetworkSocket, WRITE)` on x86.
    fn has_network_socket(&self) -> bool;
    /// `caps.authorize_capability(NetworkSocket, WRITE)` on x86.
    fn authorize_network_socket(&self) -> bool;
    /// `caps.has_capability(NetworkReceive, READ)` on x86.
    fn has_network_receive(&self) -> bool;
    /// `caps.authorize_capability(NetworkReceive, READ)` on x86.
    fn authorize_network_receive(&self) -> bool;
}

/// Capability seam for the transmit side.
///
/// The x86 send path gates on `CapabilityType::NetworkSend, Rights::WRITE`:
/// the strict per-operation `authorize` for a new transmission, and
/// `has_authorized_or_retransmit` when retransmitting an already-authorized
/// logical query (a spent single-invocation lease must still authorize the
/// retry — see the x86 `send_udp_datagram_authorized` notes).
pub trait SendCapabilityGate {
    /// `caps.has_capability(NetworkSend, WRITE)` on x86.
    fn has_network_send(&self) -> bool;
    /// `caps.authorize_capability(NetworkSend, WRITE)` on x86.
    fn authorize_network_send(&self) -> bool;
    /// `caps.has_authorized_or_retransmit_capability(NetworkSend, WRITE)` on x86.
    fn has_authorized_or_retransmit_network_send(&self) -> bool;
}

/// Per-process socket-count quota seam.
///
/// The x86 original resolves the owner task to its process
/// (`crate::task::process::process_for_task`) and then calls
/// `reserve_network_socket` / `release_network_socket`, which enforce the
/// process's `max_network_sockets` limit. The glue implementing this trait
/// performs that task→process mapping itself, with one contract that keeps the
/// behaviour identical:
///
/// - A task that maps to **no process** must answer `Ok(())` from
///   [`SocketQuota::reserve_socket`] and do nothing in
///   [`SocketQuota::release_socket`] — this is exactly the x86
///   `if let Some(process)` skip.
/// - `Err(())` from `reserve_socket` means the limit was hit or the process is
///   not runnable; the table reports [`NetError::QueueFull`] and never calls
///   release for a reservation that was refused (x86 does not release either).
pub trait SocketQuota {
    fn reserve_socket(&self, owner_task_id: u32) -> Result<(), ()>;
    fn release_socket(&self, owner_task_id: u32);
}

/// Per-task background-network byte budget seam.
///
/// The x86 original charges bytes that actually went on the wire through
/// `crate::task::process::consume_background_network(task, bytes)`, keyed to
/// the scheduler's current task (`Option<TaskId>` — `None` outside a scheduled
/// context, where no budget exists and the debit is skipped, not failed).
/// `Err(())` maps to [`NetError::QueueFull`] exactly as the x86 `map_err` does.
pub trait BackgroundNetworkBudget {
    fn consume_network_bytes(&self, caller_task: u64, bytes: usize) -> Result<(), ()>;
}

/// Explicit no-limit socket-count policy.
///
/// WHY this exists: a platform that has not declared per-process socket limits
/// yet (the current state of the AArch64 and RISC-V kernels, which have no
/// process table to charge) installs this and says so in its binding notes. It
/// is a declared absence of policy, never presented as accounting that ran.
pub struct UnlimitedSocketQuota;

impl SocketQuota for UnlimitedSocketQuota {
    fn reserve_socket(&self, _owner_task_id: u32) -> Result<(), ()> {
        Ok(())
    }
    fn release_socket(&self, _owner_task_id: u32) {}
}

/// Explicit no-limit byte-budget policy — same discipline as
/// [`UnlimitedSocketQuota`]: a declared absence, not fake accounting.
pub struct UnlimitedNetworkBudget;

impl BackgroundNetworkBudget for UnlimitedNetworkBudget {
    fn consume_network_bytes(&self, _caller_task: u64, _bytes: usize) -> Result<(), ()> {
        Ok(())
    }
}

/// Why an entropy draw was refused.
///
/// Mirrors the variants of the x86 `crate::crypto::EntropyError`; the core
/// names no specific RNG, only the refusal reasons the port-policy code
/// distinguishes (it does not: every refusal is [`NetError::NotReady`], the
/// x86 mapping).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NetEntropyError {
    HardwareUnavailable,
    InsufficientEntropy,
    DegradedPseudoOnly,
}

/// Entropy seam for the resolver source-port draw.
///
/// The x86 original draws from `crate::net::net_entropy_u64` (the kernel TRNG)
/// and refuses the bind when no hardware word is available — falling back to
/// ticks would restore the predictability the draw exists to remove. The glue
/// implements this against the arch TRNG with the same fail-closed rule.
pub trait NetEntropySource {
    fn next_u64(&self) -> Result<u64, NetEntropyError>;
}

/// DNS-resolver activity seam.
///
/// The x86 original reads `DNS_RESOLVER.try_lock()` and then `has_inflight()`;
/// a contended lock is a refusal (`NetError::NotReady`), never a wait, because
/// the receive poll can hold the resolver mutex on another path. `Ok(false)`
/// (no query in flight) is a capability refusal, `Err(())` carries the
/// contention/unavailability refusal.
pub trait ResolverState {
    fn has_inflight(&self) -> Result<bool, ()>;
}

// --------------------------------------------------------------------------------
// Socket objects
// --------------------------------------------------------------------------------

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SocketId(pub u32);

#[derive(Copy, Clone)]
struct RxDatagram {
    data: [u8; SOCKET_RX_BUF_SIZE],
    len: usize,
    src_ip: Ipv4Address,
    src_port: u16,
    valid: bool,
}

/// Capability-Guarded UDP Socket Handle
pub struct UdpSocket {
    pub id: SocketId,
    pub local_port: u16,
    pub owner_task_id: u32,
    rx_slots: [RxDatagram; SOCKET_RX_SLOTS],
    rx_read: usize,
    rx_write: usize,
    pub rx_count: usize,
    pub is_bound: bool,
}

impl UdpSocket {
    pub const fn new(id: SocketId, owner_task_id: u32) -> Self {
        Self {
            id,
            local_port: 0,
            owner_task_id,
            rx_slots: [RxDatagram {
                data: [0u8; SOCKET_RX_BUF_SIZE],
                len: 0,
                src_ip: Ipv4Address::UNSPECIFIED,
                src_port: 0,
                valid: false,
            }; SOCKET_RX_SLOTS],
            rx_read: 0,
            rx_write: 0,
            rx_count: 0,
            is_bound: false,
        }
    }

    /// Enqueues an incoming received datagram into the socket's internal mailbox.
    pub fn enqueue_rx(&mut self, src_ip: Ipv4Address, src_port: u16, payload: &[u8]) -> Result<(), NetError> {
        if self.rx_count >= SOCKET_RX_SLOTS {
            return Err(NetError::QueueFull);
        }
        if payload.len() > SOCKET_RX_BUF_SIZE { return Err(NetError::BufferTooSmall); }
        let copy_len = payload.len();

        let slot = &mut self.rx_slots[self.rx_write];
        slot.data.fill(0);
        slot.data[0..copy_len].copy_from_slice(&payload[0..copy_len]);
        slot.len = copy_len;
        slot.src_ip = src_ip;
        slot.src_port = src_port;
        slot.valid = true;

        self.rx_write = (self.rx_write + 1) % SOCKET_RX_SLOTS;
        self.rx_count += 1;
        Ok(())
    }

    /// Receives a datagram from the socket queue, verifying caller's capability.
    pub fn recv_from(
        &mut self,
        out: &mut [u8],
        caps: &dyn SocketCapabilityGate,
    ) -> Result<(usize, Ipv4Address, u16), NetError> {
        // Enforce Zero-Trust Capability Invariant
        if !caps.has_network_receive() {
            return Err(NetError::CapabilityDenied);
        }

        if self.rx_count == 0 {
            return Err(NetError::NoPacketAvailable);
        }

        let slot = &mut self.rx_slots[self.rx_read];
        if !slot.valid {
            return Err(NetError::NoPacketAvailable);
        }

        if out.len() < slot.len { return Err(NetError::BufferTooSmall); }
        if !caps.authorize_network_receive() {
            return Err(NetError::CapabilityDenied);
        }

        let copy_len = slot.len;
        out[0..copy_len].copy_from_slice(&slot.data[0..copy_len]);
        let src_ip = slot.src_ip;
        let src_port = slot.src_port;

        slot.data.fill(0);
        slot.len = 0;
        slot.valid = false;
        self.rx_read = (self.rx_read + 1) % SOCKET_RX_SLOTS;
        self.rx_count -= 1;

        Ok((copy_len, src_ip, src_port))
    }
}

/// Global In-Kernel Socket Registry
pub struct SocketTable {
    sockets: [Option<UdpSocket>; MAX_SOCKETS],
    next_id: u32,
}

impl SocketTable {
    pub const fn new() -> Self {
        Self {
            sockets: [None, None, None, None, None, None, None, None],
            next_id: 1,
        }
    }

    /// Creates and binds a new UDP socket to a local port with capability check.
    ///
    /// The seam parameters are the platform's capability table, per-process
    /// socket quota, entropy source, and resolver-activity state — see the
    /// module documentation for the x86 call each one replaces.
    pub fn create_socket(
        &mut self,
        owner_task_id: u32,
        port: u16,
        caps: &dyn SocketCapabilityGate,
        quota: &dyn SocketQuota,
        entropy: &dyn NetEntropySource,
        resolver: &dyn ResolverState,
    ) -> Result<SocketId, NetError> {
        self.create_socket_inner(owner_task_id, port, caps, quota, entropy, resolver, false)
    }

    /// Only the kernel resolver may enter the reserved-port allocation path.
    pub fn create_resolver_socket(
        &mut self,
        owner_task_id: u32,
        caps: &dyn SocketCapabilityGate,
        quota: &dyn SocketQuota,
        entropy: &dyn NetEntropySource,
        resolver: &dyn ResolverState,
    ) -> Result<SocketId, NetError> {
        self.create_socket_inner(owner_task_id, DNS_RESOLVER_PORT_MIN, caps, quota, entropy, resolver, true)
    }

    fn create_socket_inner(
        &mut self,
        owner_task_id: u32,
        port: u16,
        caps: &dyn SocketCapabilityGate,
        quota: &dyn SocketQuota,
        entropy: &dyn NetEntropySource,
        resolver: &dyn ResolverState,
        resolver_path: bool,
    ) -> Result<SocketId, NetError> {
        let next_id = self.next_id.checked_add(1).ok_or(NetError::QueueFull)?;
        // Enforce NetworkSocket creation capability
        if !caps.has_network_socket() {
            return Err(NetError::CapabilityDenied);
        }

        // Per-process socket reservation. The glue maps the owner task to its
        // process and skips tasks without one (the x86 `if let Some(process)`);
        // a refused reservation is never released, because it was never taken.
        if let Err(()) = quota.reserve_socket(owner_task_id) {
            return Err(NetError::QueueFull);
        }

        if port == 0 {
            quota.release_socket(owner_task_id);
            return Err(NetError::InvalidPort);
        }
        // WHY a port policy on top of the capability (M5): `NetworkSocket` is a
        // type-level capability with no object identity, so any holder could bind
        // any port -- including all eight the resolver needs, which is a
        // system-wide DNS outage caused by one application. The capability gate
        // and the per-process quota above stay exactly as they were; this adds
        // the object dimension they never had.
        let port = match self.authorize_bind_port(owner_task_id, port, resolver_path, entropy, resolver) {
            Ok(port) => port,
            Err(err) => {
                quota.release_socket(owner_task_id);
                return Err(err);
            }
        };
        if self.sockets.iter().flatten().any(|sock| sock.is_bound && sock.local_port == port) {
            quota.release_socket(owner_task_id);
            return Err(NetError::PortInUse);
        }
        for slot in self.sockets.iter_mut() {
            if slot.is_none() {
                if !caps.authorize_network_socket() {
                    quota.release_socket(owner_task_id);
                    return Err(NetError::CapabilityDenied);
                }
                let id = SocketId(self.next_id);
                self.next_id = next_id;
                let mut sock = UdpSocket::new(id, owner_task_id);
                sock.local_port = port;
                sock.is_bound = true;
                *slot = Some(sock);
                return Ok(id);
            }
        }

        quota.release_socket(owner_task_id);
        Err(NetError::QueueFull)
    }

    /// Which local port this owner may actually bind, or a refusal.
    ///
    /// Three rules, in order: a system service port is not an application's to
    /// claim; a port inside the resolver's reserved range is bindable only while
    /// a resolution is in flight, and one owner may hold at most one of them;
    /// inside that range the kernel picks the free port rather than the caller.
    ///
    /// WHY the kernel picks the port (M1): the resolver's source port was the
    /// first free of eight, which in practice was always 53000 -- about zero port
    /// entropy, so the 16-bit transaction id was the only thing an off-path
    /// poisoner had to guess. Drawing the port adds what the range can carry.
    ///
    /// The honest bound: eight ports is three bits. Widening it means widening
    /// the range `sys_dns_resolve` walks, which is a syscall change, not this one.
    fn authorize_bind_port(
        &self,
        owner_task_id: u32,
        port: u16,
        resolver: bool,
        entropy: &dyn NetEntropySource,
        activity: &dyn ResolverState,
    ) -> Result<u16, NetError> {
        if port < PRIVILEGED_PORT_LIMIT {
            return Err(NetError::CapabilityDenied);
        }
        let reserved = |p: u16| (DNS_RESOLVER_PORT_MIN..=DNS_RESOLVER_PORT_MAX).contains(&p);
        if !reserved(port) { return Ok(port); }
        if !resolver { return Err(NetError::CapabilityDenied); }
        if self.sockets.iter().flatten().any(|s| s.is_bound && s.owner_task_id == owner_task_id && reserved(s.local_port)) {
            return Err(NetError::PortInUse);
        }
        // The x86 original reads this through `try_lock` on the resolver mutex
        // and refuses on contention rather than waiting; the seam surfaces that
        // refusal as `Err`.
        match activity.has_inflight() {
            Err(()) => return Err(NetError::NotReady),
            Ok(false) => return Err(NetError::CapabilityDenied),
            Ok(true) => {}
        }
        let mut free = [0u16; (DNS_RESOLVER_PORT_MAX - DNS_RESOLVER_PORT_MIN + 1) as usize];
        let mut count = 0usize;
        for candidate in DNS_RESOLVER_PORT_MIN..=DNS_RESOLVER_PORT_MAX {
            if !self.sockets.iter().flatten().any(|s| s.is_bound && s.local_port == candidate) {
                free[count] = candidate;
                count += 1;
            }
        }
        if count == 0 {
            return Err(NetError::PortInUse);
        }
        let draw = entropy.next_u64().map_err(|_| NetError::NotReady)?;
        Ok(free[(draw % count as u64) as usize])
    }

    /// Delivers an incoming UDP datagram to any bound socket matching the destination port.
    pub fn deliver_udp(&mut self, dst_port: u16, src_ip: Ipv4Address, src_port: u16, payload: &[u8]) -> bool {
        let mut delivered = false;
        for sock_opt in self.sockets.iter_mut() {
            if let Some(ref mut sock) = sock_opt {
                if sock.is_bound && sock.local_port == dst_port {
                    if sock.enqueue_rx(src_ip, src_port, payload).is_ok() {
                        delivered = true;
                    }
                }
            }
        }
        delivered
    }

    /// Retrieves a mutable reference to a socket by ID.
    /// Releases every socket owned by a terminated task.
    pub fn release_owner(&mut self, owner_task_id: u32, quota: &dyn SocketQuota) -> usize {
        let mut released = 0;
        for slot in self.sockets.iter_mut() {
            if slot.as_ref().map(|sock| sock.owner_task_id == owner_task_id).unwrap_or(false) {
                *slot = None;
                released += 1;
            }
        }
        if released > 0 {
            // The glue skips tasks without a process, exactly as the x86
            // `if let Some(process)` does around its release loop.
            for _ in 0..released {
                quota.release_socket(owner_task_id);
            }
        }
        released
    }

    /// Closes a socket only when its owner matches the caller.
    pub fn close_owned(&mut self, id: SocketId, owner_task_id: u32, quota: &dyn SocketQuota) -> Result<(), NetError> {
        for slot in self.sockets.iter_mut() {
            if slot.as_ref().map(|sock| sock.id == id).unwrap_or(false) {
                if slot.as_ref().unwrap().owner_task_id != owner_task_id {
                    return Err(NetError::CapabilityDenied);
                }
                *slot = None;
                quota.release_socket(owner_task_id);
                return Ok(());
            }
        }
        Err(NetError::NoPacketAvailable)
    }

    /// Receives a datagram from an owned UDP socket, validating caller identity and capabilities.
    pub fn recv_owned(
        &mut self,
        id: SocketId,
        owner_task_id: u32,
        out: &mut [u8],
        caps: &dyn SocketCapabilityGate,
    ) -> Result<(usize, Ipv4Address, u16), NetError> {
        let sock = self.get_mut(id).ok_or(NetError::NoPacketAvailable)?;
        if sock.owner_task_id != owner_task_id {
            return Err(NetError::CapabilityDenied);
        }
        sock.recv_from(out, caps)
    }

    pub fn get(&self, id: SocketId) -> Option<&UdpSocket> {
        for sock_opt in self.sockets.iter() {
            if let Some(ref sock) = sock_opt {
                if sock.id == id {
                    return Some(sock);
                }
            }
        }
        None
    }

    pub fn get_mut(&mut self, id: SocketId) -> Option<&mut UdpSocket> {
        for sock_opt in self.sockets.iter_mut() {
            if let Some(ref mut sock) = sock_opt {
                if sock.id == id {
                    return Some(sock);
                }
            }
        }
        None
    }
}

/// Authorizes one transmission and then debits the caller's background network
/// budget, in exactly that order.
///
/// WHY this order is a security property rather than a style choice: the
/// background budget is an allowance for bytes that actually went on the wire.
/// If the debit ran first, a send that capability authorization refuses would
/// still have consumed budget for traffic that never existed, which lets a
/// quota-exhausted or unprivileged caller starve its own process allowance with
/// frames the kernel rejected.
///
/// `consume_quota` is `false` only for internal retransmissions of an
/// already-authorized logical query. Those must still prove the capability is
/// held and unrevoked, but must not spend a second invocation of a
/// single-invocation lease.
///
/// `caller_task` is the scheduler's current task on x86 (a `TaskId`, 64-bit);
/// it is `None` outside a scheduled context, where no process budget exists to
/// debit and the debit is skipped rather than failed.
pub fn authorize_and_debit_network_send(
    caps: &dyn SendCapabilityGate,
    budget: &dyn BackgroundNetworkBudget,
    caller_task: Option<u64>,
    frame_len: usize,
    consume_quota: bool,
) -> Result<(), NetError> {
    if consume_quota {
        if !caps.authorize_network_send() {
            return Err(NetError::CapabilityDenied);
        }
    } else if !caps.has_authorized_or_retransmit_network_send() {
        return Err(NetError::CapabilityDenied);
    }

    if let Some(task) = caller_task {
        budget.consume_network_bytes(task, frame_len)
            .map_err(|_| NetError::QueueFull)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    /// Capability double: every check the x86 `CapabilityTable` performs for
    /// the network types, individually switchable so each refusal path can be
    /// reached on its own.
    #[derive(Clone, Copy)]
    struct Gate {
        socket: bool,
        socket_authorize: bool,
        receive: bool,
        receive_authorize: bool,
        send: bool,
        send_authorize: bool,
        retransmit: bool,
    }

    impl Gate {
        fn allow_all() -> Self {
            Gate {
                socket: true,
                socket_authorize: true,
                receive: true,
                receive_authorize: true,
                send: true,
                send_authorize: true,
                retransmit: true,
            }
        }
        fn deny_all() -> Self {
            Gate {
                socket: false,
                socket_authorize: false,
                receive: false,
                receive_authorize: false,
                send: false,
                send_authorize: false,
                retransmit: false,
            }
        }
    }

    impl SocketCapabilityGate for Gate {
        fn has_network_socket(&self) -> bool { self.socket }
        fn authorize_network_socket(&self) -> bool { self.socket_authorize }
        fn has_network_receive(&self) -> bool { self.receive }
        fn authorize_network_receive(&self) -> bool { self.receive_authorize }
    }

    impl SendCapabilityGate for Gate {
        fn has_network_send(&self) -> bool { self.send }
        fn authorize_network_send(&self) -> bool { self.send_authorize }
        fn has_authorized_or_retransmit_network_send(&self) -> bool { self.retransmit }
    }

    /// Per-process socket-count double with the x86 glue contract: a task
    /// outside every registered slot is charged nothing (the `None` process
    /// case), a full allowance refuses, and refusals are observable.
    #[derive(Clone)]
    struct Quota {
        max_per_task: usize,
        owners: [Cell<i64>; 4],
        counts: [Cell<usize>; 4],
        refuse: Cell<bool>,
        release_calls: Cell<usize>,
    }

    impl Quota {
        fn new(max_per_task: usize) -> Self {
            Quota {
                max_per_task,
                owners: [Cell::new(-1), Cell::new(-1), Cell::new(-1), Cell::new(-1)],
                counts: [Cell::new(0), Cell::new(0), Cell::new(0), Cell::new(0)],
                refuse: Cell::new(false),
                release_calls: Cell::new(0),
            }
        }
        fn find(&self, owner: u32) -> Option<usize> {
            self.owners.iter().position(|o| o.get() == owner as i64)
        }
        fn held(&self, owner: u32) -> usize {
            self.find(owner).map(|i| self.counts[i].get()).unwrap_or(0)
        }
        fn claim(&self, owner: u32) -> usize {
            if let Some(i) = self.find(owner) {
                return i;
            }
            for i in 0..self.owners.len() {
                if self.owners[i].get() < 0 {
                    self.owners[i].set(owner as i64);
                    return i;
                }
            }
            panic!("test quota ran out of task slots");
        }
    }

    impl SocketQuota for Quota {
        fn reserve_socket(&self, owner_task_id: u32) -> Result<(), ()> {
            if self.refuse.get() {
                return Err(());
            }
            let slot = self.claim(owner_task_id);
            let count = self.counts[slot].get();
            if count >= self.max_per_task {
                return Err(());
            }
            self.counts[slot].set(count + 1);
            Ok(())
        }
        fn release_socket(&self, owner_task_id: u32) {
            self.release_calls.set(self.release_calls.get() + 1);
            if let Some(slot) = self.find(owner_task_id) {
                self.counts[slot].set(self.counts[slot].get().saturating_sub(1));
            }
        }
    }

    /// Background-byte-budget double: records what was charged and to whom.
    #[derive(Clone)]
    struct Budget {
        charged: Cell<usize>,
        last_task: Cell<u64>,
        calls: Cell<usize>,
        refuse: Cell<bool>,
    }

    impl Budget {
        fn new() -> Self {
            Budget {
                charged: Cell::new(0),
                last_task: Cell::new(u64::MAX),
                calls: Cell::new(0),
                refuse: Cell::new(false),
            }
        }
    }

    impl BackgroundNetworkBudget for Budget {
        fn consume_network_bytes(&self, caller_task: u64, bytes: usize) -> Result<(), ()> {
            if self.refuse.get() {
                return Err(());
            }
            self.charged.set(self.charged.get() + bytes);
            self.last_task.set(caller_task);
            self.calls.set(self.calls.get() + 1);
            Ok(())
        }
    }

    /// Deterministic entropy: draw `n` returns `n`. Port selection is then
    /// fully predictable (`draw % free_count`), which is what lets the
    /// resolver-port tests assert exact behaviour instead of probability.
    #[derive(Clone)]
    struct CountingEntropy(Cell<u64>);

    impl CountingEntropy {
        fn new() -> Self {
            CountingEntropy(Cell::new(0))
        }
    }

    impl NetEntropySource for CountingEntropy {
        fn next_u64(&self) -> Result<u64, NetEntropyError> {
            let n = self.0.get();
            self.0.set(n + 1);
            Ok(n)
        }
    }

    #[derive(Clone)]
    struct FailingEntropy;

    impl NetEntropySource for FailingEntropy {
        fn next_u64(&self) -> Result<u64, NetEntropyError> {
            Err(NetEntropyError::HardwareUnavailable)
        }
    }

    #[derive(Clone)]
    struct ResolverActivity {
        inflight: Cell<bool>,
        unavailable: Cell<bool>,
    }

    impl ResolverActivity {
        fn idle() -> Self {
            ResolverActivity { inflight: Cell::new(false), unavailable: Cell::new(false) }
        }
        fn busy() -> Self {
            ResolverActivity { inflight: Cell::new(true), unavailable: Cell::new(false) }
        }
        fn contended() -> Self {
            ResolverActivity { inflight: Cell::new(false), unavailable: Cell::new(true) }
        }
    }

    impl ResolverState for ResolverActivity {
        fn has_inflight(&self) -> Result<bool, ()> {
            if self.unavailable.get() {
                Err(())
            } else {
                Ok(self.inflight.get())
            }
        }
    }

    // The scenario helpers below bind fresh doubles per call, so cases are
    // independent — no shared global state, unlike the x86 statics this port
    // replaces (`SOCKET_TABLE`, `DNS_RESOLVER`, the process table).

    fn gate() -> Gate {
        Gate::allow_all()
    }

    // --------------------------------------------------------------------------------
    // Port policy — the x86 `socket_port_policy_tests` scenarios, replayed
    // against the seam doubles. Assertions and port numbers are the x86
    // original's.
    // --------------------------------------------------------------------------------

    /// M5: the capability is type-level, so before the policy one holder of a
    /// legitimate `NetworkSocket` WRITE could bind all eight ports the resolver
    /// needs and stop name resolution for the whole system. One owner may now
    /// hold one reserved port, and the rest stay available to everyone else.
    #[test]
    fn one_task_cannot_squat_the_resolver_port_range() {
        let caps = gate();
        let quota = Quota::new(8);
        let entropy = CountingEntropy::new();
        let resolver = ResolverActivity::busy();
        let mut table = SocketTable::new();

        for port in DNS_RESOLVER_PORT_MIN..=DNS_RESOLVER_PORT_MAX {
            assert_eq!(
                table.create_socket(1, port, &caps, &quota, &entropy, &resolver),
                Err(NetError::CapabilityDenied)
            );
        }
        assert_eq!(quota.held(1), 0, "every refusal returned its reservation");
        // Draw 0 of a full eight-port free set is the first port.
        let first = table
            .create_resolver_socket(1, &caps, &quota, &entropy, &resolver)
            .expect("a resolution is in flight, so the resolver may bind");
        assert_eq!(table.get(first).expect("socket exists").local_port, DNS_RESOLVER_PORT_MIN);
        // The same owner may not hold a second reserved port...
        assert_eq!(
            table.create_resolver_socket(1, &caps, &quota, &entropy, &resolver),
            Err(NetError::PortInUse)
        );
        // ...but a different owner draws from the remaining seven (draw 1 of 7
        // free ports), so the range is not closed to everyone else.
        let second = table
            .create_resolver_socket(2, &caps, &quota, &entropy, &resolver)
            .expect("another resolution is in flight");
        assert_ne!(
            table.get(first).unwrap().local_port,
            table.get(second).unwrap().local_port
        );
    }

    /// M5: a system service port is not an application's to claim, and an
    /// ordinary high port still binds exactly as it did before.
    #[test]
    fn an_application_cannot_bind_a_system_service_port() {
        let caps = gate();
        let quota = Quota::new(16);
        let entropy = CountingEntropy::new();
        let resolver = ResolverActivity::idle();
        let mut table = SocketTable::new();

        for port in [1u16, 53, 67, 68, 443, 1023] {
            assert_eq!(
                table.create_socket(1, port, &caps, &quota, &entropy, &resolver),
                Err(NetError::CapabilityDenied),
                "port {port} belongs to a system service"
            );
        }
        assert_eq!(quota.held(1), 0);

        // Positive controls: the ports the kernel and the applications actually
        // use are untouched by the policy.
        for port in [1024u16, 4242, 45000, 53008, 65535] {
            let id = table
                .create_socket(1, port, &caps, &quota, &entropy, &resolver)
                .unwrap_or_else(|e| panic!("legitimate port {port} must still bind: {e:?}"));
            assert_eq!(table.get(id).expect("socket exists").local_port, port);
        }
        assert_eq!(quota.held(1), 5);
    }

    /// M5: the reserved range is a resolver resource, not a general-purpose one.
    /// With no query outstanding nobody may bind inside it.
    #[test]
    fn the_reserved_range_needs_an_outstanding_resolution() {
        let caps = gate();
        let quota = Quota::new(8);
        let entropy = CountingEntropy::new();
        let mut table = SocketTable::new();

        let idle = ResolverActivity::idle();
        for port in DNS_RESOLVER_PORT_MIN..=DNS_RESOLVER_PORT_MAX {
            assert_eq!(
                table.create_socket(1, port, &caps, &quota, &entropy, &idle),
                Err(NetError::CapabilityDenied),
                "port {port} is reserved for a resolution that is not happening"
            );
        }
        // The resolver path with no query in flight is refused the same way...
        assert_eq!(
            table.create_resolver_socket(1, &caps, &quota, &entropy, &idle),
            Err(NetError::CapabilityDenied)
        );
        // ...and a resolver mutex the platform cannot hand out (x86 `try_lock`
        // contention) is a refusal, not a wait and not a bypass.
        let contended = ResolverActivity::contended();
        assert_eq!(
            table.create_resolver_socket(1, &caps, &quota, &entropy, &contended),
            Err(NetError::NotReady)
        );
        assert_eq!(quota.held(1), 0, "refusals returned every reservation");

        let busy = ResolverActivity::busy();
        let id = table
            .create_resolver_socket(1, &caps, &quota, &entropy, &busy)
            .expect("with a query in flight the resolver may bind");
        assert!(table.get(id).expect("socket exists").is_bound);
        assert_eq!(quota.held(1), 1);
    }

    /// M1: the resolver's source port was the first free of eight, which in
    /// practice was always 53000. It is drawn now, so it moves.
    #[test]
    fn the_resolver_source_port_is_not_always_the_first_free_port() {
        let caps = gate();
        let quota = Quota::new(8);
        let entropy = CountingEntropy::new();
        let resolver = ResolverActivity::busy();
        let mut table = SocketTable::new();

        let mut seen = [0u16; 24];
        for slot in seen.iter_mut() {
            // Always asking for the same port, exactly as `sys_dns_resolve` does
            // on the first iteration of its loop.
            let id = table
                .create_resolver_socket(1, &caps, &quota, &entropy, &resolver)
                .expect("resolver bind");
            *slot = table.get(id).expect("socket exists").local_port;
            assert!((DNS_RESOLVER_PORT_MIN..=DNS_RESOLVER_PORT_MAX).contains(slot));
            table.close_owned(id, 1, &quota).expect("close releases the port");
        }
        assert!(
            seen.iter().any(|&p| p != DNS_RESOLVER_PORT_MIN),
            "the source port never moved off the first free port: {seen:?}"
        );
    }

    /// M5: the port policy must not spend the per-process socket allowance on a
    /// bind it then refuses, or a handful of refusals would exhaust a legitimate
    /// application's quota.
    #[test]
    fn a_refused_bind_does_not_consume_the_process_socket_quota() {
        let caps = gate();
        // A tight allowance: 32 refusals against a limit of 4 would exhaust any
        // process that spent quota on refused binds.
        let quota = Quota::new(4);
        let entropy = CountingEntropy::new();
        let resolver = ResolverActivity::idle();
        let mut table = SocketTable::new();

        for _ in 0..32 {
            assert_eq!(
                table.create_socket(1, 53, &caps, &quota, &entropy, &resolver),
                Err(NetError::CapabilityDenied)
            );
        }
        let id = table
            .create_socket(1, 45000, &caps, &quota, &entropy, &resolver)
            .expect("the allowance must still be intact after 32 refusals");
        assert_eq!(table.get(id).expect("socket exists").local_port, 45000);
        assert_eq!(quota.held(1), 1);
    }

    // --------------------------------------------------------------------------------
    // Refusal paths and quota accounting the x86 tests reach through the real
    // process table; here each refusal is pinned on its own.
    // --------------------------------------------------------------------------------

    #[test]
    fn a_missing_creation_capability_refuses_before_any_quota_is_spent() {
        let mut caps = Gate::deny_all();
        caps.socket = true; // has, but never authorizes
        let quota = Quota::new(4);
        let entropy = CountingEntropy::new();
        let resolver = ResolverActivity::idle();
        let mut table = SocketTable::new();

        assert_eq!(
            table.create_socket(1, 45000, &caps, &quota, &entropy, &resolver),
            Err(NetError::CapabilityDenied)
        );
        assert_eq!(quota.held(1), 0);
        // The has-check failing refuses even earlier, with no reservation at all.
        let mut caps2 = Gate::deny_all();
        caps2.socket_authorize = true;
        assert_eq!(
            table.create_socket(1, 45000, &caps2, &quota, &entropy, &resolver),
            Err(NetError::CapabilityDenied)
        );
        assert_eq!(quota.held(1), 0);
    }

    #[test]
    fn the_authorize_step_after_slot_lookup_can_still_refuse_and_returns_quota() {
        let mut caps = Gate::allow_all();
        caps.socket_authorize = false; // has passes, the spend-step refuses
        let quota = Quota::new(4);
        let entropy = CountingEntropy::new();
        let resolver = ResolverActivity::idle();
        let mut table = SocketTable::new();

        assert_eq!(
            table.create_socket(1, 45000, &caps, &quota, &entropy, &resolver),
            Err(NetError::CapabilityDenied)
        );
        assert_eq!(quota.held(1), 0, "the reservation of a refused bind is returned");
        assert!(table.get(SocketId(1)).is_none(), "no half-created socket survives");
    }

    #[test]
    fn a_zero_port_and_a_foreign_owned_port_are_refused_and_return_quota() {
        let caps = gate();
        let quota = Quota::new(4);
        let entropy = CountingEntropy::new();
        let resolver = ResolverActivity::idle();
        let mut table = SocketTable::new();

        assert_eq!(
            table.create_socket(1, 0, &caps, &quota, &entropy, &resolver),
            Err(NetError::InvalidPort)
        );
        assert_eq!(quota.held(1), 0);

        let first = table
            .create_socket(1, 45000, &caps, &quota, &entropy, &resolver)
            .expect("first bind");
        assert_eq!(first, SocketId(1), "ids start at 1 and increase");
        assert_eq!(
            table.create_socket(1, 45000, &caps, &quota, &entropy, &resolver),
            Err(NetError::PortInUse)
        );
        assert_eq!(quota.held(1), 1, "the port-in-use refusal returned its reservation");
        let second = table
            .create_socket(2, 45001, &caps, &quota, &entropy, &resolver)
            .expect("second owner binds a different port");
        assert_eq!(second, SocketId(2));
    }

    #[test]
    fn table_saturation_refuses_with_queue_full_and_returns_quota() {
        let caps = gate();
        let quota = Quota::new(MAX_SOCKETS + 1);
        let entropy = CountingEntropy::new();
        let resolver = ResolverActivity::idle();
        let mut table = SocketTable::new();

        for i in 0..MAX_SOCKETS as u16 {
            table
                .create_socket(1, 41000 + i, &caps, &quota, &entropy, &resolver)
                .expect("slot available");
        }
        assert_eq!(quota.held(1), MAX_SOCKETS);
        assert_eq!(
            table.create_socket(1, 41000 + MAX_SOCKETS as u16, &caps, &quota, &entropy, &resolver),
            Err(NetError::QueueFull),
            "the fixed-capacity table refuses a ninth socket"
        );
        assert_eq!(quota.held(1), MAX_SOCKETS);
    }

    #[test]
    fn a_refused_reservation_maps_to_queue_full_without_a_release() {
        let caps = gate();
        let quota = Quota::new(1); // owner 1 may hold exactly one
        let entropy = CountingEntropy::new();
        let resolver = ResolverActivity::idle();
        let mut table = SocketTable::new();

        table
            .create_socket(1, 45000, &caps, &quota, &entropy, &resolver)
            .expect("first socket fits the allowance");
        assert_eq!(
            table.create_socket(1, 45001, &caps, &quota, &entropy, &resolver),
            Err(NetError::QueueFull),
            "the process limit refusal is reported as QueueFull, as on x86"
        );
        let before = quota.release_calls.get();
        // A globally refusing quota (the process-not-runnable case) also maps
        // to QueueFull and must not trigger a release of something never taken.
        let refusing = Quota::new(8);
        refusing.refuse.set(true);
        assert_eq!(
            table.create_socket(2, 45002, &caps, &refusing, &entropy, &resolver),
            Err(NetError::QueueFull)
        );
        assert_eq!(refusing.release_calls.get(), 0);
        assert_eq!(quota.release_calls.get(), before);
        assert_eq!(quota.held(1), 1, "the refused bind did not touch the live socket");
    }

    #[test]
    fn an_entropy_refusal_maps_to_not_ready_and_returns_quota() {
        let caps = gate();
        let quota = Quota::new(8);
        let resolver = ResolverActivity::busy();
        let mut table = SocketTable::new();

        // WHY fail closed: the resolver source port draw exists to add entropy;
        // a bind without it would restore the predictable-port hole, so the
        // refusal is the same one the x86 TRNG refusal produces.
        assert_eq!(
            table.create_resolver_socket(1, &caps, &quota, &FailingEntropy, &resolver),
            Err(NetError::NotReady)
        );
        assert_eq!(quota.held(1), 0);
        assert!(table.get(SocketId(1)).is_none());
    }

    #[test]
    fn release_owner_releases_every_socket_of_that_owner_and_charges_nothing_back() {
        let caps = gate();
        let quota = Quota::new(8);
        let entropy = CountingEntropy::new();
        let resolver = ResolverActivity::idle();
        let mut table = SocketTable::new();

        let a1 = table.create_socket(1, 41000, &caps, &quota, &entropy, &resolver).unwrap();
        let a2 = table.create_socket(1, 41001, &caps, &quota, &entropy, &resolver).unwrap();
        let b1 = table.create_socket(2, 41002, &caps, &quota, &entropy, &resolver).unwrap();
        assert_eq!(quota.held(1), 2);

        let released = table.release_owner(1, &quota);
        assert_eq!(released, 2);
        assert_eq!(quota.held(1), 0);
        assert_eq!(quota.release_calls.get(), 2);
        assert!(table.get(a1).is_none());
        assert!(table.get(a2).is_none());
        assert!(table.get(b1).is_some(), "another owner's sockets survive task teardown");

        // A task that owns nothing is a no-op, not an error and not a release.
        let calls_before = quota.release_calls.get();
        assert_eq!(table.release_owner(3, &quota), 0);
        assert_eq!(quota.release_calls.get(), calls_before);
    }

    #[test]
    fn close_owned_enforces_owner_identity() {
        let caps = gate();
        let quota = Quota::new(8);
        let entropy = CountingEntropy::new();
        let resolver = ResolverActivity::idle();
        let mut table = SocketTable::new();

        let id = table.create_socket(1, 41000, &caps, &quota, &entropy, &resolver).unwrap();
        // A foreign owner may not close it...
        assert_eq!(table.close_owned(id, 2, &quota), Err(NetError::CapabilityDenied));
        assert!(table.get(id).is_some());
        assert_eq!(quota.held(1), 1);
        // ...an unknown id is "not there", not "denied"...
        assert_eq!(table.close_owned(SocketId(99), 1, &quota), Err(NetError::NoPacketAvailable));
        // ...and the owner closes its own, returning the reservation.
        assert_eq!(table.close_owned(id, 1, &quota), Ok(()));
        assert!(table.get(id).is_none());
        assert_eq!(quota.held(1), 0);
        // The port is free again once closed.
        assert!(table.create_socket(1, 41000, &caps, &quota, &entropy, &resolver).is_ok());
    }

    #[test]
    fn recv_owned_enforces_owner_identity_and_the_receive_capability() {
        let caps = gate();
        let quota = Quota::new(8);
        let entropy = CountingEntropy::new();
        let resolver = ResolverActivity::idle();
        let mut table = SocketTable::new();

        let id = table.create_socket(1, 41000, &caps, &quota, &entropy, &resolver).unwrap();
        assert!(table.deliver_udp(41000, Ipv4Address([10, 0, 2, 2]), 5353, b"answer"));

        let mut out = [0u8; 64];
        // Foreign owner refused.
        assert_eq!(
            table.recv_owned(id, 2, &mut out, &caps),
            Err(NetError::CapabilityDenied)
        );
        // Missing receive capability refused.
        let mut no_recv = Gate::deny_all();
        no_recv.socket = true;
        assert_eq!(table.recv_owned(id, 1, &mut out, &no_recv), Err(NetError::CapabilityDenied));
        // The datagram survives both refusals.
        assert_eq!(table.get(id).unwrap().rx_count, 1);

        let (len, src_ip, src_port) = table.recv_owned(id, 1, &mut out, &caps).unwrap();
        assert_eq!(&out[..len], b"answer");
        assert_eq!(src_ip, Ipv4Address([10, 0, 2, 2]));
        assert_eq!(src_port, 5353);
        assert_eq!(table.get(id).unwrap().rx_count, 0);
        // Drained: nothing left to receive.
        assert_eq!(
            table.recv_owned(id, 1, &mut out, &caps),
            Err(NetError::NoPacketAvailable)
        );
    }

    #[test]
    fn the_authorize_step_of_receive_can_refuse_after_the_queue_check() {
        let caps = gate();
        let quota = Quota::new(8);
        let entropy = CountingEntropy::new();
        let resolver = ResolverActivity::idle();
        let mut table = SocketTable::new();

        let id = table.create_socket(1, 41000, &caps, &quota, &entropy, &resolver).unwrap();
        table.deliver_udp(41000, Ipv4Address::LOCALHOST, 53, b"query");

        // has passes, the spend-step refuses: the slot must survive.
        let mut gate2 = Gate::allow_all();
        gate2.receive_authorize = false;
        let mut out = [0u8; 64];
        assert_eq!(
            table.recv_owned(id, 1, &mut out, &gate2),
            Err(NetError::CapabilityDenied)
        );
        assert_eq!(table.get(id).unwrap().rx_count, 1);
        assert_eq!(table.recv_owned(id, 1, &mut out, &caps).unwrap().0, 5);
    }

    #[test]
    fn an_undersized_receive_buffer_refuses_without_consuming_the_slot() {
        let mut sock = UdpSocket::new(SocketId(1), 1);
        sock.enqueue_rx(Ipv4Address::LOCALHOST, 53, b"twelve-bytes!!").unwrap();
        let caps = gate();
        let mut out = [0u8; 4];
        assert_eq!(sock.recv_from(&mut out, &caps), Err(NetError::BufferTooSmall));
        assert_eq!(sock.rx_count, 1, "the datagram is still queued");
        assert_eq!(sock.recv_from(&mut [0u8; 32], &caps).unwrap().0, 14);
    }

    #[test]
    fn oversized_datagrams_are_never_queued_as_prefixes() {
        let mut s = UdpSocket::new(SocketId(1), 1);
        assert_eq!(s.enqueue_rx(Ipv4Address::LOCALHOST, 1234, &[0; SOCKET_RX_BUF_SIZE + 1]),
            Err(NetError::BufferTooSmall));
        assert_eq!(s.rx_count, 0);
    }

    #[test]
    fn deliver_udp_reaches_only_the_socket_bound_to_the_destination_port() {
        let caps = gate();
        let quota = Quota::new(8);
        let entropy = CountingEntropy::new();
        let resolver = ResolverActivity::idle();
        let mut table = SocketTable::new();

        let a = table.create_socket(1, 41000, &caps, &quota, &entropy, &resolver).unwrap();
        let b = table.create_socket(2, 41001, &caps, &quota, &entropy, &resolver).unwrap();
        let c = table.create_socket(1, 41002, &caps, &quota, &entropy, &resolver).unwrap();

        assert!(table.deliver_udp(41000, Ipv4Address([192, 168, 1, 10]), 53, b"hello"));
        assert_eq!(table.get(a).unwrap().rx_count, 1);
        assert_eq!(table.get(b).unwrap().rx_count, 0, "a different port gets nothing");
        assert_eq!(table.get(c).unwrap().rx_count, 0);

        // One port, one socket: the port-in-use policy has no owner dimension,
        // so a second bind of 41000 by anyone is refused — x86 parity, and the
        // reason `deliver_udp`'s match loop can only ever hit one socket in
        // practice.
        assert_eq!(
            table.create_socket(2, 41000, &caps, &quota, &entropy, &resolver),
            Err(NetError::PortInUse)
        );

        // No bound socket on the port: not delivered, and nothing is fabricated.
        assert!(!table.deliver_udp(49999, Ipv4Address([192, 168, 1, 10]), 53, b"hello"));

        // A full mailbox on a matching socket is a per-socket refusal: when no
        // matching socket accepts the datagram, the delivery is not reported.
        for _ in 0..SOCKET_RX_SLOTS {
            table.get_mut(c).unwrap().enqueue_rx(Ipv4Address::LOCALHOST, 1, b"x").unwrap();
        }
        assert_eq!(table.get(c).unwrap().rx_count, SOCKET_RX_SLOTS);
        assert!(!table.deliver_udp(41002, Ipv4Address::LOCALHOST, 1, b"y"));
        assert_eq!(table.get(c).unwrap().rx_count, SOCKET_RX_SLOTS, "the overflow was not queued");
    }

    // --------------------------------------------------------------------------------
    // Send accounting order (the x86 `authorize_and_debit_network_send` policy).
    // --------------------------------------------------------------------------------

    #[test]
    fn an_authorized_send_debits_the_budget_of_the_caller_task() {
        let caps = Gate::allow_all();
        let budget = Budget::new();
        authorize_and_debit_network_send(&caps, &budget, Some(42), 128, true).unwrap();
        assert_eq!(budget.charged.get(), 128);
        assert_eq!(budget.last_task.get(), 42);
        assert_eq!(budget.calls.get(), 1);
    }

    #[test]
    fn a_refused_send_never_debits_the_background_budget() {
        // WHY this order is the property under test: a refused transmission
        // must not spend byte allowance (x86 `authorize_and_debit_network_send`).
        let mut caps = Gate::allow_all();
        caps.send_authorize = false;
        let budget = Budget::new();
        assert_eq!(
            authorize_and_debit_network_send(&caps, &budget, Some(42), 128, true),
            Err(NetError::CapabilityDenied)
        );
        assert_eq!(budget.charged.get(), 0);
        assert_eq!(budget.calls.get(), 0);
    }

    #[test]
    fn a_retransmission_uses_the_relaxed_send_check_and_still_debits() {
        // A spent single-invocation lease: `has` is false but the retransmit
        // arm is true, so the retry is authorized without spending a second
        // invocation (the x86 `consume_quota = false` arm).
        let mut caps = Gate::allow_all();
        caps.send = false;
        caps.send_authorize = false;
        caps.retransmit = true;
        let budget = Budget::new();
        authorize_and_debit_network_send(&caps, &budget, Some(7), 64, false).unwrap();
        assert_eq!(budget.charged.get(), 64);

        // Neither arm held: refused, nothing debited.
        let mut none = Gate::allow_all();
        none.send = false;
        none.send_authorize = false;
        none.retransmit = false;
        let budget2 = Budget::new();
        assert_eq!(
            authorize_and_debit_network_send(&none, &budget2, Some(7), 64, false),
            Err(NetError::CapabilityDenied)
        );
        assert_eq!(budget2.charged.get(), 0);
    }

    #[test]
    fn outside_a_scheduled_context_the_debit_is_skipped_not_failed() {
        let caps = Gate::allow_all();
        let budget = Budget::new();
        authorize_and_debit_network_send(&caps, &budget, None, 256, true).unwrap();
        assert_eq!(budget.calls.get(), 0, "no task, no budget, no debit");
    }

    #[test]
    fn an_exhausted_budget_maps_to_queue_full() {
        let caps = Gate::allow_all();
        let budget = Budget::new();
        budget.refuse.set(true);
        assert_eq!(
            authorize_and_debit_network_send(&caps, &budget, Some(1), 32, true),
            Err(NetError::QueueFull),
            "the x86 path reports a refused budget debit as QueueFull"
        );
        assert_eq!(budget.charged.get(), 0);
    }

    #[test]
    fn the_unlimited_policies_are_inert_but_declared() {
        // The no-limit policies exist for platforms that have not declared
        // limits yet; they must never refuse and never account.
        let quota = UnlimitedSocketQuota;
        assert!(quota.reserve_socket(1).is_ok());
        quota.release_socket(1);
        let budget = UnlimitedNetworkBudget;
        assert!(budget.consume_network_bytes(1, usize::MAX).is_ok());
    }
}