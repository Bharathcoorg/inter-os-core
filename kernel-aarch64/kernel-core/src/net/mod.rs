// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Architecture-neutral network protocol core.
//!
//! # Platform truth — read this first
//!
//! **The socket-table surface is bound on AArch64 and RISC-V; the datapath
//! is bound on both** (G-1 increment 1d, commit `e4659c4c`, for AArch64;
//! increment 1e, commit `728cf5e8`, for RISC-V). Since G-1 step 3
//! (commit `9ad79253`) both arch kernels dispatch syscalls 21 (`NetSocket`),
//! 23 (`NetRecvFrom`), and 96 (`NetCloseSocket`) over this module's
//! [`socket::SocketTable`] — 21 and 23 gated on the `NetworkSocket`/
//! `NetworkReceive` capabilities both arches mint, 96 consulting no
//! capability (ownership is the authority, x86 parity). Since 1d/1e both
//! arch kernels construct a [`datapath::UdpDatapath`] over a
//! [`virtio_net::VirtioNetDevice`] station and an arch tick source (aarch64:
//! the 1 kHz CNTVCT counter; riscv: rdtime converted through the FDT
//! timebase-frequency), and dispatch syscalls 22 (`NetSendTo`), 93
//! (`NetworkPoll`), and 95 (`NetSendSocket`) as live arms
//! (`kernel-aarch64/src/net_bind.rs`, `kernel-riscv64/src/net_bind.rs`);
//! the inbound UDP receive path is QEMU-proven end-to-end on BOTH arches by
//! `tests/verify_aarch64_virtio_net.py` and
//! `tests/verify_riscv_virtio_net.py` (host-originated datagrams reached
//! guest socket 4242 and netd drained them), and on x86_64 by
//! `tests/verify_x86_e1000_core_datapath.py`. Since G-1 increment 1f x86
//! binds this module for its UDP subset too: `kernel/src/net_bind.rs`
//! dispatches syscalls 21, 22, 23, 93, 95 and 96 over this module's
//! [`socket::SocketTable`] + [`datapath::UdpDatapath`] on an E1000-backed
//! [`device::NetworkDevice`] adapter, with the native poll remaining the
//! sole drainer of the devices and tapping the core-owned frames into the
//! binding's handoff ring. This module is the extraction work of the
//! networking arch-parity increment (G-1 steps 1, 1b, 1c, 1d, 1e, 1f): a
//! host-tested, platform-neutral protocol core that arch kernels bind
//! incrementally. Networking via this path: on all three ports inbound UDP
//! datagrams are delivered to sockets (QEMU-proven), the send arms are live
//! with no shipping app sending; TCP/DNS (94/97/98/99/100) remain refused on
//! the two arch ports, while on x86 they stay wired over the native
//! `kernel/src/net` stack — together with the native DNS resolver and the
//! IPv6/NDP surface, which this module does not replace.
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
//! - [`datapath`] — the UDP-only transmit/receive datapath (G-1 step 1b):
//!   `send_udp_datagram`/`send_udp_datagram_authorized`, `transmit_frame`,
//!   next-hop/gateway logic, the ARP resolution state machine, and the ARP +
//!   IPv4/UDP subset of `poll_network_interface`. Extracted in step 1b;
//!   **bound on AArch64 and RISC-V** since increments 1d (`e4659c4c`) and
//!   1e (`728cf5e8`): see the module's own platform-truth section.
//!
//! # What is deliberately NOT in this increment
//!
//! TCP (demux, retransmit polling, transmit helpers), IPv6/ICMPv6, DNS, DHCP,
//! TLS, wireless, the routing table, and the E1000 driver remain in
//! `kernel/src/net/`; [`datapath`] cites the x86 lines that keep them. On the
//! arch ports they are follow-up increments; on x86 they are the native
//! TCP/DNS/IPv6 surface that stays wired (94/97-100 and the resolver path
//! dispatch over it — increment 1f bound the UDP subset, not these). The
//! **virtio-net device backend** is the exception:
//! [`virtio_net::VirtioNetDevice`] lives in this module as the device seam's
//! second backend behind loopback (G-1 step 1c), host-tested against an
//! in-memory fake device, and since increment 1d (`e4659c4c`) **bound on
//! AArch64**: the DTB probe arm and `kernel-aarch64/src/net_bind.rs`
//! construct and activate it, and the QEMU NIC journey
//! (`tests/verify_aarch64_virtio_net.py`) proves live inbound UDP delivery
//! through it — this driver HAS carried frames. It is bound on both arch
//! ports (RISC-V through increment 1e's scanned discovery —
//! `kernel-riscv64/src/net_bind.rs`) and not used on x86, whose E1000 driver
//! stays in `kernel/src/net` and is bound through the x86 adapter in
//! `kernel/src/net_bind.rs` (increment 1f). The socket-table syscall wiring
//! (21/23/96) and the network capabilities live in the kernels' own syscall
//! tables — bound on all three ports, see the platform-truth section — and
//! any QEMU harness is likewise outside this module.
//!
//! # Seams
//!
//! The core names logic and refuses to name hardware or an arch crate, the same
//! discipline as [`crate::storage::persistent`] and [`crate::console`]:
//!
//! | seam | declared as | supplied by |
//! |------|-------------|-------------|
//! | network device | [`device::NetworkDevice`] trait | loopback here; [`virtio_net::VirtioNetDevice`] (in this module; bound on AArch64 since 1d) as the second backend; the E1000 driver stays on x86 and is bound through the arch's own adapter since 1f (`kernel/src/net_bind.rs`) |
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
pub mod datapath;
pub mod device;
pub mod ethernet;
pub mod ipv4;
pub mod socket;
pub mod udp;
pub mod virtio_net;

pub use arp::{ArpOpcode, ArpPacket, ArpTable, ARP_CACHE_TICKS, ARP_PACKET_LEN, MAX_ARP_ENTRIES};
pub use datapath::{
    DatapathConfig, DatapathDropStats, NetDropKind, UdpDatapath, ARP_REQUEST_RETRY_TICKS,
    ARP_REQUEST_TIMEOUT_TICKS, LOOPBACK_MAC, MAX_ARP_REQUEST_SLOTS, MAX_POLL_BUDGET,
};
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
pub use virtio_net::{MmioAccess, VirtioMmioAccess, VirtioNetDevice, VIRTIO_DEV_NET};

/// The architecture's system-tick source.
///
/// WHY this exists: the x86 datapath reads `crate::interrupts::get_system_ticks()`
/// for ARP cache aging, retransmission deadlines, and lease expiry. That is an
/// arch timer and this core must never name one. The codec subset takes the
/// current tick as an explicit `now: u64` parameter wherever it needs one
/// (see [`ArpTable::insert_at`] and [`ArpTable::lookup_at`]), so the caller is
/// the tick source in practice.
///
/// This trait declares the seam the ported datapath reads through: an
/// architecture installs a tick source (or implements the trait for its timer
/// handle), and [`datapath::UdpDatapath`] reads ticks through it — at exactly
/// the points the x86 datapath reads its own timer — instead of through an
/// arch crate. No code in this module hardcodes a timer.
pub trait TickSource: Send + Sync {
    /// Current architecture tick count. Must not block.
    fn now_ticks(&self) -> u64;
}

/// One network log line, through the console seam the architecture installed.
///
/// WHY forward to [`crate::console::print_line`] instead of a second logging
/// mechanism: the x86 net code logs through `crate::serial_println!`, which
/// writes the 16550 console — exactly what the console seam already abstracts.
/// The ported datapath's `serial_println!` call sites (drop counters, the
/// gateway-ARP notice) come through here, so a kernel with no console installed
/// drops net log lines instead of panicking, and one console installation
/// serves journal, package, and net alike.
pub fn net_log_line(line: &str) {
    crate::console::print_line(line);
}