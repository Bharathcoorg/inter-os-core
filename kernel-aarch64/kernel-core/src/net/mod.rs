// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Architecture-neutral network protocol core.
//!
//! # Platform truth — read this first
//!
//! **Nothing in this module is bound on any architecture yet.** It does not make
//! networking work on AArch64 or RISC-V, and it does not change the x86 kernel:
//! x86 still runs its own `kernel/src/net` stack untouched, and the AArch64 and
//! RISC-V kernels still have no network stack and no network syscalls. This
//! module is the first extraction step of the networking arch-parity increment
//! (G-1 step 1): a host-tested, platform-neutral protocol core that later steps
//! will bind. Until an architecture installs a device, a tick source, and the
//! socket seams and wires the syscalls, networking remains unavailable there.
//!
//! # What was extracted
//!
//! The Ethernet II + IPv4 + ARP + UDP + socket-table + loopback subset of the
//! x86 kernel's network stack (`kernel/src/net/`), ported with the logic
//! unchanged — constants, state machines, cache aging, port policy, and
//! checksum rules behave identically to the x86 originals:
//!
//! - [`ethernet`] — Ethernet II frame codec, `MacAddress`, `EtherType`.
//! - [`ipv4`] — IPv4 address/packet codec, RFC 791 checksum engine, `IpProtocol`.
//! - [`arp`] — RFC 826 packet codec and the in-kernel ARP cache with dynamic
//!   aging and permanent-entry protection.
//! - [`udp`] — RFC 768 datagram codec and pseudo-header checksum verification.
//! - [`socket`] — the UDP socket table with its port policy (`MAX_SOCKETS`,
//!   the privileged-port limit, the DNS-resolver reserved band), the
//!   capability/quota/entropy seams it is governed by, and the
//!   authorize-then-debit send accounting order.
//! - [`device`] — the `NetworkDevice` trait (the device seam) and the
//!   zero-allocation `LoopbackDevice` backend.
//!
//! # What is deliberately NOT in this increment
//!
//! TCP, IPv6, DNS, DHCP, TLS, wireless, the routing table, the E1000 driver,
//! virtio-net, and the whole receive/transmit datapath (`poll_network_interface`,
//! the ARP resolution state machine, the gateway logic) remain in
//! `kernel/src/net/` and are follow-up increments. Socket syscalls, capability
//! registration, and any QEMU harness are likewise not part of this module.
//!
//! # Seams
//!
//! The core names logic and refuses to name hardware or an arch crate, the same
//! discipline as [`crate::storage::persistent`] and [`crate::console`]:
//!
//! | seam | declared as | supplied by |
//! |------|-------------|-------------|
//! | network device | [`device::NetworkDevice`] trait | loopback here; the E1000 driver on x86, a virtio-net driver on AArch64/RISC-V when bound |
//! | system ticks | [`TickSource`] trait; subset APIs take `now: u64` parameters | the arch timer (x86 `interrupts::get_system_ticks()`, the AArch64/RISC-V counter) — never hardcoded here |
//! | logging | [`net_log_line`] forwarding to the [`console`](crate::console) seam | the arch serial console |
//! | socket capabilities | [`socket::SocketCapabilityGate`], [`socket::SendCapabilityGate`] (parameters) | the arch capability table |
//! | per-process socket quota | [`socket::SocketQuota`] (parameter) | the arch process table |
//! | background byte budget | [`socket::BackgroundNetworkBudget`] (parameter) | the arch process table |
//! | entropy | [`socket::NetEntropySource`] (parameter) | the arch TRNG; a refusal refuses the bind |
//! | resolver activity | [`socket::ResolverState`] (parameter) | the arch DNS resolver state |
//!
//! The seam-bearing parameters are passed by the caller on every operation
//! rather than hidden behind globals, so a host test can supply doubles and a
//! kernel supplies its real services at the binding step.
//!
//! # Fidelity
//!
//! Where the x86 original called `crate::capability`, `crate::task::process`,
//! `crate::net::DNS_RESOLVER`, `crate::net::net_entropy_u64`, or
//! `crate::interrupts::get_system_ticks`, this core calls the seam above. The
//! x86 glue that installs those services maps one-to-one: the capability
//! methods are the `CapabilityTable` checks the x86 code already performs, the
//! quota methods are `process_for_task` + `reserve_network_socket` /
//! `release_network_socket` / `consume_background_network`, the entropy method
//! is `net_entropy_u64`, and `ResolverState::has_inflight` is
//! `DNS_RESOLVER.try_lock().has_inflight()` with the `try_lock` refusal mapped
//! to `Err`. The equivalence tests in [`socket`] replay the x86 port-policy
//! test scenarios against those doubles.

pub mod arp;
pub mod device;
pub mod ethernet;
pub mod ipv4;
pub mod socket;
pub mod udp;

pub use arp::{ArpOpcode, ArpPacket, ArpTable, ARP_CACHE_TICKS, ARP_PACKET_LEN, MAX_ARP_ENTRIES};
pub use device::{
    LoopbackDevice, NetDeviceInfo, NetError, NetworkBackend, NetworkDevice, NetworkDeviceManager,
    LOOPBACK_RING_SLOTS, MAX_PACKET_SIZE,
};
pub use ethernet::{EtherType, EthernetFrame, MacAddress, ETHERNET_HEADER_LEN};
pub use ipv4::{
    calculate_ipv4_checksum, verify_ipv4_checksum, IpProtocol, Ipv4Address, Ipv4Packet,
    IPV4_MIN_HEADER_LEN,
};
pub use socket::{
    authorize_and_debit_network_send, BackgroundNetworkBudget, NetEntropyError, NetEntropySource,
    ResolverState, SendCapabilityGate, SocketCapabilityGate, SocketId, SocketQuota, SocketTable,
    UdpSocket, UnlimitedNetworkBudget, UnlimitedSocketQuota, DNS_RESOLVER_PORT_MAX,
    DNS_RESOLVER_PORT_MIN, MAX_SOCKETS, PRIVILEGED_PORT_LIMIT, SOCKET_RX_BUF_SIZE, SOCKET_RX_SLOTS,
};
pub use udp::{verify_udp_checksum, UdpDatagram, UDP_HEADER_LEN};

/// The architecture's system-tick source.
///
/// WHY this exists: the x86 datapath reads `crate::interrupts::get_system_ticks()`
/// for ARP cache aging, retransmission deadlines, and lease expiry. That is an
/// arch timer and this core must never name one. The subset extracted so far
/// takes the current tick as an explicit `now: u64` parameter wherever it needs
/// one (see [`ArpTable::insert_at`] and [`ArpTable::lookup_at`]), so the
/// caller — the datapath, once it is ported — is the tick source in practice.
///
/// This trait declares the seam the datapath follow-up will bind: an
/// architecture installs a tick source (or implements the trait for its timer
/// handle) and the ported datapath reads ticks through it instead of through
/// its own arch crate. No code in this module hardcodes a timer.
pub trait TickSource: Send + Sync {
    /// Current architecture tick count. Must not block.
    fn now_ticks(&self) -> u64;
}

/// One network log line, through the console seam the architecture installed.
///
/// WHY forward to [`crate::console::print_line`] instead of a second logging
/// mechanism: the x86 net code logs through `crate::serial_println!`, which
/// writes the 16550 console — exactly what the console seam already abstracts.
/// When the datapath follow-up ports the x86 `serial_println!` call sites
/// (drop counters, gateway-ARP notices), they come through here so a kernel
/// with no console installed drops net log lines instead of panicking, and one
/// console installation serves journal, package, and net alike.
pub fn net_log_line(line: &str) {
    crate::console::print_line(line);
}