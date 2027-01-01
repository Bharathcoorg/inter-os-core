// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The UDP transmit/receive datapath — extracted, host-tested, bound on
//! AArch64 since increment 1d (`e4659c4c`).
//!
//! # Platform truth — read this first
//!
//! This module is the UDP-only slice of the x86 kernel's network datapath
//! (`kernel/src/net/mod.rs`: `send_udp_datagram`/`send_udp_datagram_authorized`,
//! `transmit_frame`, `resolve_destination_mac`, the ARP resolution state
//! machine, and the UDP subset of `poll_network_interface`). **It is bound
//! on all three ports** (G-1 increment 1d, commit `e4659c4c`, AArch64;
//! increment 1e, commit `728cf5e8`, RISC-V; increment 1f, x86_64).
//!
//! - The x86 kernel dispatches its UDP family (21/22/23/93/95/96) over this
//!   datapath through `kernel/src/net_bind.rs` (increment 1f), on an
//!   E1000-backed [`device::NetworkDevice`] adapter. The native
//!   `kernel/src/net` datapath remains for the TCP/DNS/IPv6 surface and
//!   stays the sole drainer of the devices: it taps the core-owned frames
//!   (app UDP outside the resolver band, ARP replies) into the binding's
//!   handoff ring, which this module's poll drains.
//! - The AArch64 kernel constructs a [`UdpDatapath`] over a
//!   [`super::virtio_net::VirtioNetDevice`] station and a 1 kHz tick source
//!   (`kernel-aarch64/src/net_bind.rs`) and dispatches syscalls 22/93/95 as
//!   live arms with the deny-before-copy check order. The inbound UDP receive
//!   path is QEMU-proven end-to-end by `tests/verify_aarch64_virtio_net.py`
//!   (a host-originated datagram reached guest socket 4242 and netd drained
//!   it); the send arms are live with no shipping app sending.
//! - The RISC-V kernel constructs a [`UdpDatapath`] over a scanned
//!   [`super::virtio_net::VirtioNetDevice`] station and an rdtime-derived
//!   tick source converted through the FDT timebase-frequency
//!   (`kernel-riscv64/src/net_bind.rs`, increment 1e, commit `728cf5e8`)
//!   and dispatches 22/93/95 as live arms with the same check orders. The
//!   inbound UDP receive path is QEMU-proven end-to-end by
//!   `tests/verify_riscv_virtio_net.py`.
//! - Networking via this path is therefore limited, on BOTH arch ports, to
//!   the proven inbound UDP receive path plus the live-but-unused send
//!   arms; TCP/DNS (94/97/98/99/100) remain refused on both, and x86 does
//!   not call into this module.
//!
//! # What was ported, verbatim where arch-neutral
//!
//! The state transitions, drop/queue rules, error conditions, constants,
//! buffer sizes, and the exact points where the x86 code reads the tick clock
//! are the x86 originals' (line numbers cite `kernel/src/net/mod.rs` at
//! master `1d38603a`):
//!
//! - `send_udp_datagram` / `send_udp_datagram_authorized` (x86 :401-535):
//!   capability gate → UDP serialize → IPv4 serialize (TTL 64) → MAC
//!   resolution → Ethernet serialize → authorize-then-debit → transmit.
//!   The send path never consults the socket table: `src_port` is whatever
//!   the caller supplies (the "fixed-port" semantics — `sys_net_sendto`'s
//!   fixed 49152 and `sys_net_send_socket`'s socket-owned port — live in the
//!   syscall glue, `kernel/src/syscall/mod.rs:5249,5276-5283`, not in the net
//!   layer; the arch glue supplies the same rules when it binds).
//! - `resolve_destination_mac` (x86 :317-342) and `transmit_arp_request`
//!   (:268-293): loopback short-circuit, live-cache lookup, stale-cache
//!   fallback with background refresh, in-flight request throttle
//!   ([`ARP_REQUEST_RETRY_TICKS`], boundary-inclusive pass at exactly the
//!   window), slot allocation (first free / same-IP refresh, else oldest),
//!   and the `NoPacketAvailable` refusal while unresolved. The x86 stack has
//!   no pending-send queue: an unresolvable next hop REFUSES the send.
//! - `is_on_local_link` / `next_hop_for` (x86 :295-305): the prefix rule
//!   (first three octets of the configured host address) and the
//!   gateway-for-off-link rule. WHY the router answers for off-link
//!   destinations (x86 :306-316): QEMU's user-mode network replies to ARP
//!   only for its gateway, so a `who-has` for a public address can never be
//!   answered; the IP header still names the real peer, only the Ethernet
//!   address is the router's.
//! - `transmit_frame` (x86 :344-355): loopback destinations go to the kernel
//!   loopback queue, never the station device.
//! - `poll_network_interface`'s UDP subset (x86 :654-1285 minus the TCP and
//!   IPv6 arms): loopback-first drain, the 32-frame poll budget, Ethernet L2
//!   destination filtering (broadcast/multicast pass; unicast must equal the
//!   local MAC), ARP request/reply handling with every x86 validation
//!   (cross-layer MAC check, self-IP spoofing, RFC 826 unicast-reply
//!   requirement, target MAC/IP validation, strict in-flight correlation),
//!   the IPv4 fragment/reserved/parse/destination checks, the UDP checksum
//!   gate, and `SocketTable::deliver_udp`.
//! - The ARP in-flight request state machine (x86 :153-191):
//!   [`MAX_ARP_REQUEST_SLOTS`] entries, [`ARP_REQUEST_TIMEOUT_TICKS`]
//!   correlation window, retry re-arm at [`ARP_REQUEST_RETRY_TICKS`].
//! - The drop accounting (x86 :48-135): [`NetDropKind`], [`DatapathDropStats`]
//!   with the same six counters and the same `log_net_drop` reason→kind
//!   mapping.
//!
//! # What is deliberately NOT extracted (follow-ups, with x86 citations)
//!
//! - **TCP demultiplexing** in `poll_network_interface` (x86 :813-956) and
//!   **TCP retransmission polling** (`poll_tcp_retransmissions`, x86
//!   :1287-1317, called at x86 :658) and the TCP transmit helpers
//!   (`transmit_tcp_segment*`, `transmit_tcp_payload*`, `transmit_tcp_syn*`,
//!   `send_tcp_*`, x86 :537-652). The core has no TCP at all; a TCP frame
//!   reaching this datapath is refused with the named reason
//!   `tcp_demux_not_ported_to_core` instead of being demultiplexed.
//! - **IPv6/ICMPv6 demultiplexing** (x86 :979-1275: NDP NS/NA/RA handling,
//!   DAD, hop-limit-255 NDP rule, echo). An IPv6 frame reaching this datapath
//!   is refused with the named reason `ipv6_demux_not_ported_to_core`.
//! - The E1000/virtio-net device backends and `attach_e1000` (x86
//!   `kernel/src/net/device.rs`, `kernel/src/drivers/pci.rs:373`); the arch
//!   binding installs its driver on the [`NetworkDevice`] seam.
//! - `emit_gateway_arp_request` (x86 :364-399), the boot-time gateway probe
//!   helper driven from `attach_e1000`; it belongs to the device-binding
//!   increment.
//! - DNS, DHCP, TLS, wireless, the routing table, IPv6, and everything the
//!   x86 `init()` self-test exercises beyond the UDP slice.
//! - The x86 rewiring landed with increment 1f: `kernel/src/net_bind.rs`
//!   constructs a [`UdpDatapath`] and the x86 syscall arms call in (the arch
//!   bindings landed earlier, with 1d `e4659c4c` / 1e `728cf5e8`).
//!
//! # Seams
//!
//! The same discipline as the rest of [`super`]: the datapath names logic and
//! refuses to name hardware or an arch crate. Every machine-dependent thing
//! is a parameter or a seam the binder supplies:
//!
//! | x86 original | this module |
//! |----------------|-------------|
//! | `crate::interrupts::get_system_ticks()` | [`TickSource`] parameter; read at exactly the points x86 reads its timer (resolve, post-transmit in-flight record, ARP reply correlation, cache insert, request refresh) |
//! | `crate::serial_println!` | [`net_log_line`] → the installed [`console`](crate::console) seam |
//! | `NETWORK_DEVICE` / `LOOPBACK_DEVICE` statics | `&mut dyn NetworkDevice` + `&mut LoopbackDevice` per-op parameters (the binder owns the driver instances) |
//! | `SOCKET_TABLE` static (shared with syscalls 21/23/96) | `&mut SocketTable` per-op parameter (the binder shares it with the socket syscalls) |
//! | `ARP_TABLE` / `ARP_REQUESTS` / `DROP_STATS` / `LIVE_GATEWAY_ARP_LOGGED` statics | instance state owned by [`UdpDatapath`] — on x86 these are touched only by the datapath itself, so they move into the instance instead of remaining globals |
//! | `DEFAULT_HOST_IP` / `GATEWAY_IP` constants | [`DatapathConfig`] — the x86 QEMU SLIRP addresses are offered as a documented named constructor, never as a silent default |
//! | `CapabilityTable` (NetworkSend, WRITE) | [`SendCapabilityGate`] parameter |
//! | `SCHEDULER.current_task_id()` + `process::consume_background_network` | `caller_task: Option<u64>` + [`BackgroundNetworkBudget`] parameters |
//!
//! # Fidelity notes
//!
//! - x86's `ARP_REQUESTS`/`DROP_STATS` are atomics because the x86 receive
//!   path can run in interrupt context against process statics. Here the
//!   datapath is `&mut`, so the counters are plain fields; the observable
//!   contract (the counters) is identical. The log lines format through
//!   `alloc::format` exactly as [`crate::boot_trust`]'s refusal notices do —
//!   the counters themselves never allocate, and drop paths are abnormal
//!   conditions, not the per-packet hot path.
//! - x86's ARP branch is `if let Ok(arp_pkt) = ArpPacket::parse(..)` with no
//!   `else`: a malformed ARP packet is dropped **silently** (no counter, no
//!   log). That silence is preserved verbatim.
//! - An ARP *reply* to an ARP *request* is always transmitted through the
//!   station device, even when the request arrived on the loopback queue
//!   (x86 :783 uses `NETWORK_DEVICE` unconditionally). Preserved verbatim.
//! - The gateway "real ARP reply" notice fires at most once per datapath
//!   instance (x86's `LIVE_GATEWAY_ARP_LOGGED.swap`, :752-762).
//! - x86 reads `get_system_ticks()` twice in the ARP-reply path (:727 and
//!   :749); this port reads [`TickSource::now_ticks`] at the same two points.
//!
//! # Ownership
//!
//! [`UdpDatapath::new`] is `const`; the binder constructs one instance (it
//! owns the ARP cache, the in-flight requests, the drop counters, and the
//! once-per-boot gateway flag — state that outlives a single operation) and
//! keeps it alive for the kernel's lifetime, typically behind its own lock.
//! Devices, the socket table, the tick source, and the send authority are
//! passed per operation, because the socket syscalls and the device drivers
//! share those objects with the datapath. The core declares no static and no
//! global.

use alloc::format;

use super::arp::{ArpOpcode, ArpPacket, ArpTable};
use super::device::{LoopbackDevice, NetError, NetworkDevice};
use super::ethernet::{EtherType, EthernetFrame, MacAddress};
use super::ipv4::{IpProtocol, Ipv4Address, Ipv4Packet};
use super::socket::{
    authorize_and_debit_network_send, BackgroundNetworkBudget, SendCapabilityGate, SocketTable,
};
use super::udp::{verify_udp_checksum, UdpDatagram};
use super::{net_log_line, TickSource};

/// Number of concurrent in-flight ARP requests tracked (x86 `ARP_REQUESTS`
/// array length, :164).
pub const MAX_ARP_REQUEST_SLOTS: usize = 8;

/// While an ARP request for a next hop is in flight and younger than this, a
/// repeated send does not put another request on the wire (x86 :151, used at
/// :333). The boundary is inclusive: at exactly this many ticks elapsed the
/// request is re-armed and retransmitted.
pub const ARP_REQUEST_RETRY_TICKS: u64 = 100;

/// An in-flight ARP request older than this no longer correlates a reply
/// (x86 :166, used at :181). A reply arriving after the window is treated as
/// unsolicited and dropped.
pub const ARP_REQUEST_TIMEOUT_TICKS: u64 = 20_000;

/// Frames processed per [`UdpDatapath::poll_network_interface`] call (x86
/// :656).
pub const MAX_POLL_BUDGET: usize = 32;

/// The Ethernet destination a loopback IPv4 frame is addressed to (x86 :139).
/// Equal to the [`LoopbackDevice`]'s built-in station address.
pub const LOOPBACK_MAC: MacAddress = MacAddress([0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);

// --------------------------------------------------------------------------------
// Drop accounting (x86 :48-135, ported; atomics → plain fields, see module docs)
// --------------------------------------------------------------------------------

/// Why a received frame was dropped. The discriminants are the x86 original's
/// (:49-56) and feed the once-per-kind log mask bit positions.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NetDropKind {
    NonIpv4Ethertype = 0,
    MalformedChecksumOrLength = 1,
    UnknownL4Protocol = 2,
    PortOrConnectionMismatch = 3,
    RxRingBackpressure = 4,
    Ipv4Fragment = 5,
}

/// The datapath's drop counters — the x86 `DROP_STATS` static (:109), moved
/// into the instance. Plain `u64` fields: the datapath is `&mut`, so no
/// atomics are needed; the counter semantics are identical.
#[derive(Copy, Clone)]
pub struct DatapathDropStats {
    pub non_ipv4_ethertype: u64,
    pub malformed_checksum_length: u64,
    pub unknown_l4_protocol: u64,
    pub port_conn_mismatch: u64,
    pub rx_backpressure: u64,
    pub ipv4_fragment: u64,
    logged_mask: u32,
}

impl DatapathDropStats {
    pub const fn new() -> Self {
        Self {
            non_ipv4_ethertype: 0,
            malformed_checksum_length: 0,
            unknown_l4_protocol: 0,
            port_conn_mismatch: 0,
            rx_backpressure: 0,
            ipv4_fragment: 0,
            logged_mask: 0,
        }
    }

    /// Counts one drop and logs the once-per-kind first-occurrence notice,
    /// exactly as the x86 `NetDropStats::record_drop` does (:92-106).
    fn record_drop(&mut self, kind: NetDropKind, detail: &str) {
        let counter = match kind {
            NetDropKind::NonIpv4Ethertype => &mut self.non_ipv4_ethertype,
            NetDropKind::MalformedChecksumOrLength => &mut self.malformed_checksum_length,
            NetDropKind::UnknownL4Protocol => &mut self.unknown_l4_protocol,
            NetDropKind::PortOrConnectionMismatch => &mut self.port_conn_mismatch,
            NetDropKind::RxRingBackpressure => &mut self.rx_backpressure,
            NetDropKind::Ipv4Fragment => &mut self.ipv4_fragment,
        };
        let prev = *counter;
        *counter += 1;
        let bit = 1u32 << (kind as u32);
        if prev == 0 && (self.logged_mask & bit) == 0 {
            self.logged_mask |= bit;
            net_log_line(&format!("[NET DROP FIRST] kind={kind:?} detail='{detail}'"));
        }
    }

    /// The six counters in the x86 `net_drop_stats()` order (:126-135):
    /// `(non_ipv4, malformed, unknown_l4, port_mismatch, backpressure, fragment)`.
    pub fn snapshot(&self) -> (u64, u64, u64, u64, u64, u64) {
        (
            self.non_ipv4_ethertype,
            self.malformed_checksum_length,
            self.unknown_l4_protocol,
            self.port_conn_mismatch,
            self.rx_backpressure,
            self.ipv4_fragment,
        )
    }
}

// --------------------------------------------------------------------------------
// Configuration
// --------------------------------------------------------------------------------

/// The addresses the datapath is configured with.
///
/// WHY a parameter and not the x86 constants: `DEFAULT_HOST_IP` (10.0.2.15)
/// and `GATEWAY_IP` (10.0.2.2) are the x86 QEMU user-mode (SLIRP) platform
/// addresses (`kernel/src/net/mod.rs:137-143`). The core names no platform
/// default silently; the x86 binding supplies those addresses through
/// [`DatapathConfig::x86_qemu_slirp`] (increment 1f,
/// `kernel/src/net_bind.rs`) — and they are the SLIRP defaults on every
/// architecture, so the aarch64/RISC-V bindings pass the same two addresses
/// as explicit parameters.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DatapathConfig {
    /// This host's IPv4 address. Source address of transmitted packets, the
    /// ARP identity the stack answers for, and the first three octets that
    /// define the local link ([`UdpDatapath::is_on_local_link`]).
    pub host_ip: Ipv4Address,
    /// The router every off-link destination is handed to
    /// ([`UdpDatapath::next_hop_for`]).
    pub gateway_ip: Ipv4Address,
}

impl DatapathConfig {
    pub const fn new(host_ip: Ipv4Address, gateway_ip: Ipv4Address) -> Self {
        Self { host_ip, gateway_ip }
    }

    /// The x86 QEMU user-mode (SLIRP) platform addresses: host 10.0.2.15,
    /// gateway 10.0.2.2 (`kernel/src/net/mod.rs` `DEFAULT_HOST_IP`/`GATEWAY_IP`).
    ///
    /// WHY this exists as a named constructor: the x86 kernel hardcodes these
    /// two addresses, and the rewiring that points x86 onto this datapath
    /// (increment 1f, `kernel/src/net_bind.rs`) supplies exactly them — the
    /// constructor names them so the binding site cannot drift. A real ARP
    /// request addressed to the gateway is answered by QEMU with a real
    /// reply, which is the end-to-end proof that a packet left the guest and
    /// a response came back (x86 :140-143).
    pub const fn x86_qemu_slirp() -> Self {
        Self {
            host_ip: Ipv4Address([10, 0, 2, 15]),
            gateway_ip: Ipv4Address([10, 0, 2, 2]),
        }
    }
}

// --------------------------------------------------------------------------------
// In-flight ARP requests (x86 :153-191)
// --------------------------------------------------------------------------------

#[derive(Copy, Clone)]
struct ArpRequestState {
    ip: Ipv4Address,
    requested_at: u64,
    valid: bool,
}

impl ArpRequestState {
    const EMPTY: Self = Self {
        ip: Ipv4Address::UNSPECIFIED,
        requested_at: 0,
        valid: false,
    };
}

// --------------------------------------------------------------------------------
// The datapath
// --------------------------------------------------------------------------------

/// The UDP transmit/receive datapath: frame assembly, next-hop/ARP
/// resolution, the receive demultiplexer (ARP + IPv4/UDP), and the drop
/// accounting, over borrowed devices, socket table, tick source, and send
/// authority.
///
/// Owned state is exactly the set of x86 statics the datapath itself is the
/// only toucher of: the ARP cache (`ARP_TABLE`), the in-flight ARP requests
/// (`ARP_REQUESTS`), the drop counters (`DROP_STATS`), and the once-per-boot
/// gateway-reply flag (`LIVE_GATEWAY_ARP_LOGGED`). Everything shared with the
/// syscall surface or a driver (devices, socket table, tick source, send
/// authority) is passed per operation — see the module documentation.
pub struct UdpDatapath {
    config: DatapathConfig,
    /// x86 `ARP_TABLE` (:150).
    arp: ArpTable,
    /// x86 `ARP_REQUESTS` (:164).
    arp_requests: [ArpRequestState; MAX_ARP_REQUEST_SLOTS],
    /// x86 `DROP_STATS` (:109).
    drop_stats: DatapathDropStats,
    /// x86 `LIVE_GATEWAY_ARP_LOGGED` (:147).
    gateway_arp_logged: bool,
}

impl UdpDatapath {
    pub const fn new(config: DatapathConfig) -> Self {
        Self {
            config,
            arp: ArpTable::new(),
            arp_requests: [ArpRequestState::EMPTY; MAX_ARP_REQUEST_SLOTS],
            drop_stats: DatapathDropStats::new(),
            gateway_arp_logged: false,
        }
    }

    /// The configuration this datapath was constructed with.
    pub const fn config(&self) -> &DatapathConfig {
        &self.config
    }

    /// The drop counters (x86 `net_drop_stats()` observability parity).
    pub fn drop_stats(&self) -> &DatapathDropStats {
        &self.drop_stats
    }

    // --------------------------------------------------------------------------------
    // Next-hop / prefix rules (x86 :295-305)
    // --------------------------------------------------------------------------------

    /// Whether one address is reachable without a router, on the prefix this
    /// host itself is configured on (first three octets of [`DatapathConfig::host_ip`]).
    pub fn is_on_local_link(&self, ip: Ipv4Address) -> bool {
        ip.0[..3] == self.config.host_ip.0[..3]
    }

    /// The address a packet is handed to on the wire: the peer itself on the
    /// local link, the configured router for everything else.
    pub fn next_hop_for(&self, dst_ip: Ipv4Address) -> Ipv4Address {
        if self.is_on_local_link(dst_ip) {
            dst_ip
        } else {
            self.config.gateway_ip
        }
    }

    // --------------------------------------------------------------------------------
    // Transmit side (x86 :268-355, :401-535)
    // --------------------------------------------------------------------------------

    /// Hands one serialized Ethernet frame to the backend that owns its
    /// destination (x86 :344-355).
    ///
    /// WHY this split exists: a loopback destination must never reach the
    /// station device — the NIC would put a 127.0.0.1 frame on the wire,
    /// where nothing delivers it back. Those frames go to the kernel loopback
    /// queue, which [`UdpDatapath::poll_network_interface`] drains.
    pub fn transmit_frame(
        &mut self,
        dst_ip: Ipv4Address,
        frame: &[u8],
        net: &mut dyn NetworkDevice,
        loopback: &mut LoopbackDevice,
    ) -> Result<(), NetError> {
        if dst_ip.is_loopback() {
            loopback.transmit(frame)
        } else {
            net.transmit(frame)
        }
    }

    /// Transmits one real ARP request for `target_ip` through the station
    /// device and records the in-flight request on success (x86 :268-293).
    fn transmit_arp_request(
        &mut self,
        net: &mut dyn NetworkDevice,
        ticks: &dyn TickSource,
        target_ip: Ipv4Address,
    ) -> Result<(), NetError> {
        let packet = ArpPacket {
            opcode: ArpOpcode::Request,
            sender_mac: net.mac(),
            sender_ip: self.config.host_ip,
            target_mac: MacAddress::ZERO,
            target_ip,
        };
        let mut arp_buf = [0u8; 28];
        let arp_len = packet.serialize(&mut arp_buf).map_err(|_| NetError::BufferTooSmall)?;
        let frame = EthernetFrame {
            dst_mac: MacAddress::BROADCAST,
            src_mac: net.mac(),
            ethertype: EtherType::Arp,
            payload: &arp_buf[..arp_len],
        };
        let mut frame_buf = [0u8; 1514];
        let len = frame.serialize(&mut frame_buf).map_err(|_| NetError::BufferTooSmall)?;
        let res = net.transmit(&frame_buf[..len]);
        if res.is_ok() {
            let now = ticks.now_ticks();
            self.record_in_flight_arp_request(target_ip, now);
        }
        res
    }

    /// Resolves the Ethernet address a packet is handed to, arming a
    /// background ARP request when that address is not yet known (x86
    /// :317-342).
    ///
    /// The order of operations is the x86 original's:
    /// 1. loopback destination → the loopback MAC, no ARP at all;
    /// 2. live cache entry at this tick → return it;
    /// 3. stale-but-present entry → return it AND trigger a background refresh
    ///    (the send proceeds on the old MAC while revalidation runs);
    /// 4. in-flight request younger than [`ARP_REQUEST_RETRY_TICKS`] →
    ///    [`NetError::NoPacketAvailable`] (throttled: no second request);
    /// 5. otherwise record the request, transmit it, and refuse with
    ///    [`NetError::NoPacketAvailable`] — the datagram is not queued, it is
    ///    refused (the x86 stack has no pending-send queue).
    fn resolve_destination_mac(
        &mut self,
        net: &mut dyn NetworkDevice,
        ticks: &dyn TickSource,
        dst_ip: Ipv4Address,
    ) -> Result<MacAddress, NetError> {
        if dst_ip.is_loopback() {
            return Ok(LOOPBACK_MAC);
        }
        let next_hop = self.next_hop_for(dst_ip);
        let now = ticks.now_ticks();
        if let Some(mac) = self.arp.lookup_at(next_hop, now) {
            return Ok(mac);
        }
        // Fall back to the existing cached mapping while triggering background refresh.
        if let Some(mac) = self.arp.lookup(next_hop) {
            let _ = self.transmit_arp_request(net, ticks, next_hop);
            return Ok(mac);
        }
        // WHY the throttle: without it every send to an unresolved next hop
        // would put another ARP request on the wire, and a send loop would
        // flood the link with who-has frames (x86 :331-336).
        if let Some(entry) = self
            .arp_requests
            .iter()
            .find(|entry| entry.valid && entry.ip == next_hop)
        {
            if now.saturating_sub(entry.requested_at) < ARP_REQUEST_RETRY_TICKS {
                return Err(NetError::NoPacketAvailable);
            }
        }
        let slot_index = self
            .arp_requests
            .iter()
            .position(|entry| !entry.valid || entry.ip == next_hop)
            .unwrap_or(0);
        self.arp_requests[slot_index] =
            ArpRequestState { ip: next_hop, requested_at: now, valid: true };
        self.transmit_arp_request(net, ticks, next_hop)?;
        Err(NetError::NoPacketAvailable)
    }

    /// Sends one UDP datagram over the network stack (x86 :401-411): the
    /// default entry point spends one invocation of the caller's send lease.
    #[allow(clippy::too_many_arguments)]
    pub fn send_udp_datagram(
        &mut self,
        src_ip: Ipv4Address,
        src_port: u16,
        dst_ip: Ipv4Address,
        dst_port: u16,
        payload: &[u8],
        net: &mut dyn NetworkDevice,
        loopback: &mut LoopbackDevice,
        ticks: &dyn TickSource,
        caps: &dyn SendCapabilityGate,
        budget: &dyn BackgroundNetworkBudget,
        caller_task: Option<u64>,
    ) -> Result<(), NetError> {
        self.send_udp_datagram_authorized(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            payload,
            net,
            loopback,
            ticks,
            caps,
            budget,
            caller_task,
            true,
        )
    }

    /// Authorizes one UDP transmission and then debits the caller's background
    /// network budget, in exactly that order (x86 :472-535).
    ///
    /// WHY this order is a security property rather than a style choice: the
    /// background budget is an allowance for bytes that actually went on the
    /// wire. If the debit ran first, a send that capability authorization
    /// refuses would still have consumed budget for traffic that never
    /// existed, which lets a quota-exhausted or unprivileged caller starve its
    /// own process allowance with frames the kernel rejected.
    ///
    /// `consume_quota` is `false` only for internal retransmissions of an
    /// already-authorized logical query (the x86 DNS retransmission path).
    /// Those must still prove the capability is held and unrevoked, but must
    /// not spend a second invocation of a single-invocation lease.
    ///
    /// `caller_task` is the scheduler's current task on x86
    /// (`caller_task_id()`, :464-470 — the scheduler's running task, not the
    /// capability table's owner); it is `None` outside a scheduled context,
    /// where no process budget exists to debit and the debit is skipped, not
    /// failed. The arch glue reads its scheduler and supplies the id; the core
    /// never names one.
    ///
    /// The seven-step order is the x86 original's, step for step: capability
    /// gate → UDP serialize → IPv4 serialize (TTL 64) → MAC resolution →
    /// Ethernet serialize → authorize-then-debit → transmit. Note that MAC
    /// resolution runs BEFORE the authorize/debit step, so a send to an
    /// unresolved next hop spends neither lease invocation nor byte allowance.
    #[allow(clippy::too_many_arguments)]
    pub fn send_udp_datagram_authorized(
        &mut self,
        src_ip: Ipv4Address,
        src_port: u16,
        dst_ip: Ipv4Address,
        dst_port: u16,
        payload: &[u8],
        net: &mut dyn NetworkDevice,
        loopback: &mut LoopbackDevice,
        ticks: &dyn TickSource,
        caps: &dyn SendCapabilityGate,
        budget: &dyn BackgroundNetworkBudget,
        caller_task: Option<u64>,
        consume_quota: bool,
    ) -> Result<(), NetError> {
        // 1. Enforce the Zero-Trust capability invariant before any work is done.
        //
        // WHY the retransmission arm is relaxation rather than bypass: this gate
        // and the one in `authorize_and_debit_network_send` MUST use the same
        // predicate. When this gate used the strict per-logical-operation check, a
        // lease whose single invocation was spent by the initial query was already
        // refused here, which made every DNS retransmission fail closed and left
        // the relaxed check downstream unreachable (x86 :488-503).
        let holds_authority = if consume_quota {
            caps.has_network_send()
        } else {
            caps.has_authorized_or_retransmit_network_send()
        };
        if !holds_authority {
            return Err(NetError::CapabilityDenied);
        }

        // 2. Serialize the UDP layer (x86 uses a 1024-byte stack buffer; a
        //    payload that does not fit is a BufferTooSmall refusal).
        let mut udp_buf = [0u8; 1024];
        let udp_len = UdpDatagram::serialize(src_port, dst_port, payload, &mut udp_buf)
            .map_err(|_| NetError::BufferTooSmall)?;

        // 3. Serialize the IPv4 layer (TTL 64, as on x86 :512).
        let mut ip_buf = [0u8; 1200];
        let ip_len = Ipv4Packet::serialize(src_ip, dst_ip, IpProtocol::Udp, 64, &udp_buf[0..udp_len], &mut ip_buf)
            .map_err(|_| NetError::BufferTooSmall)?;

        // 4. Resolve the MAC destination (ARP or loopback).
        let dst_mac = self.resolve_destination_mac(net, ticks, dst_ip)?;

        // 5. Serialize the Ethernet frame; the source MAC is the station
        //    device's own (x86 :522 reads `NETWORK_DEVICE.info().mac`).
        let mut eth_buf = [0u8; 1514];
        let frame = EthernetFrame {
            dst_mac,
            src_mac: net.mac(),
            ethertype: EtherType::Ipv4,
            payload: &ip_buf[0..ip_len],
        };
        let eth_len = frame.serialize(&mut eth_buf).map_err(|_| NetError::BufferTooSmall)?;

        // 6. Authorize the capability FIRST, then debit the process-scoped
        //    background network budget. A refused send must never consume byte
        //    allowance.
        authorize_and_debit_network_send(caps, budget, caller_task, eth_len, consume_quota)?;

        // 7. Transmit into the loopback queue or the station device.
        self.transmit_frame(dst_ip, &eth_buf[0..eth_len], net, loopback)
    }

    // --------------------------------------------------------------------------------
    // In-flight ARP request bookkeeping (x86 :168-191)
    // --------------------------------------------------------------------------------

    /// Records (or refreshes) the in-flight request for `ip` at `now`,
    /// reusing an invalid or same-IP slot, else the oldest (x86 :168-176).
    fn record_in_flight_arp_request(&mut self, ip: Ipv4Address, now: u64) {
        let slot_index = if let Some(idx) = self
            .arp_requests
            .iter()
            .position(|entry| !entry.valid || entry.ip == ip)
        {
            idx
        } else {
            self.arp_requests
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.requested_at)
                .map(|(i, _)| i)
                .unwrap_or(0)
        };
        self.arp_requests[slot_index] =
            ArpRequestState { ip, requested_at: now, valid: true };
    }

    /// Consumes the in-flight request for `ip` if one exists and is young
    /// enough to correlate the reply (x86 :178-191): an entry older than
    /// [`ARP_REQUEST_TIMEOUT_TICKS`] is cleared and reported stale.
    fn take_in_flight_arp_request(&mut self, ip: Ipv4Address, now: u64) -> bool {
        if let Some(entry) = self.arp_requests.iter_mut().find(|entry| entry.valid && entry.ip == ip) {
            let fresh = now.saturating_sub(entry.requested_at) <= ARP_REQUEST_TIMEOUT_TICKS;
            entry.valid = false;
            fresh
        } else {
            false
        }
    }

    // --------------------------------------------------------------------------------
    // Receive side (x86 :654-1285, UDP subset)
    // --------------------------------------------------------------------------------

    /// Polls the network devices and processes all inbound frames the UDP
    /// datapath knows how to process (x86 `poll_network_interface`, :654).
    ///
    /// The x86 original first calls `poll_tcp_retransmissions` (:658) and
    /// carries TCP and IPv6 arms in the demultiplexer; neither exists in this
    /// core (see the module documentation for the x86 citations). What is
    /// ported: the loopback-first drain, the [`MAX_POLL_BUDGET`] budget, the
    /// Ethernet L2 destination filter, the ARP state machine, the IPv4
    /// accept rules, the UDP checksum gate, and socket delivery.
    ///
    /// Returns the number of frames processed (the x86 return contract).
    pub fn poll_network_interface(
        &mut self,
        net: &mut dyn NetworkDevice,
        loopback: &mut LoopbackDevice,
        sockets: &mut SocketTable,
        ticks: &dyn TickSource,
    ) -> usize {
        let mut processed = 0;
        while processed < MAX_POLL_BUDGET {
            let mut rx_buf = [0u8; 1514];
            let (len, is_loopback) = {
                // Drain the kernel loopback queue first, then the station
                // device's receive path. Both feed the same demultiplexer
                // below, so 127.0.0.1 traffic is delivered without touching
                // the wire (x86 :661-682).
                match loopback.receive(&mut rx_buf) {
                    Ok(len) => (len, true),
                    Err(_) => match net.receive(&mut rx_buf) {
                        Ok(len) => (len, false),
                        Err(e) => {
                            if matches!(e, NetError::QueueFull | NetError::BufferTooSmall) {
                                self.record_net_drop(NetDropKind::RxRingBackpressure, "rx_ring_backpressure");
                            }
                            break;
                        }
                    },
                }
            };
            processed += 1;
            if let Ok(frame) = EthernetFrame::parse(&rx_buf[..len]) {
                let local_mac = if is_loopback {
                    LOOPBACK_MAC
                } else {
                    net.mac()
                };

                // Universal Ethernet L2 destination filtering: broadcast and
                // multicast pass; unicast must be the local station (x86 :691-695).
                if !frame.dst_mac.is_broadcast() && !frame.dst_mac.is_multicast() && frame.dst_mac != local_mac {
                    self.record_net_drop(NetDropKind::PortOrConnectionMismatch, "ethernet_dst_mac_mismatch");
                    continue;
                }

                match frame.ethertype {
                    EtherType::Arp => self.handle_arp(frame, net, local_mac, len, ticks),
                    EtherType::Ipv4 => self.handle_ipv4(frame, sockets),
                    EtherType::Ipv6 => {
                        // NOT EXTRACTED: the IPv6/ICMPv6 demultiplexer (NDP,
                        // DAD, echo) remains in x86 `kernel/src/net/mod.rs:979-1275`.
                        // The core refuses the frame with a named reason instead
                        // of silently treating it as an unknown ethertype.
                        self.record_net_drop(NetDropKind::NonIpv4Ethertype, "ipv6_demux_not_ported_to_core");
                    }
                    _ => {
                        self.record_net_drop(NetDropKind::NonIpv4Ethertype, "non_ipv4_or_arp_ethertype");
                    }
                }
            } else {
                self.record_net_drop(NetDropKind::MalformedChecksumOrLength, "ethernet_frame_parse_failed");
            }
        }
        processed
    }

    /// One received ARP frame (x86 :698-801). Every validation is the x86
    /// original's; a parse failure is silent there and here. `frame_len` is
    /// the received frame's length, which the once-per-boot gateway notice
    /// reports (x86 :760).
    fn handle_arp(
        &mut self,
        frame: EthernetFrame<'_>,
        net: &mut dyn NetworkDevice,
        local_mac: MacAddress,
        frame_len: usize,
        ticks: &dyn TickSource,
    ) {
        let arp_pkt = match ArpPacket::parse(frame.payload) {
            Ok(pkt) => pkt,
            // x86 has no `else` on this `if let Ok`: malformed ARP is dropped
            // without a counter or a log. Preserved verbatim.
            Err(_) => return,
        };

        // Cross-layer validation: sender MAC in the ARP payload MUST match the
        // Ethernet source MAC (x86 :700-704).
        if frame.src_mac != arp_pkt.sender_mac {
            self.record_net_drop(NetDropKind::MalformedChecksumOrLength, "arp_mac_inconsistency");
            return;
        }

        // Anti-spoofing: the sender IP must not claim this host's IP (x86 :706-710).
        if arp_pkt.sender_ip == self.config.host_ip {
            self.record_net_drop(NetDropKind::MalformedChecksumOrLength, "arp_self_ip_spoof");
            return;
        }

        match arp_pkt.opcode {
            ArpOpcode::Reply => {
                // RFC 826: ARP replies must be unicast to our local MAC (never
                // broadcast/multicast) (x86 :714-718).
                if frame.dst_mac.is_broadcast() || frame.dst_mac.is_multicast() {
                    self.record_net_drop(NetDropKind::MalformedChecksumOrLength, "arp_broadcast_reply_drop");
                    return;
                }

                // Validate the target MAC and IP in the ARP reply (x86 :720-724).
                if arp_pkt.target_mac != local_mac || arp_pkt.target_ip != self.config.host_ip {
                    self.record_net_drop(NetDropKind::MalformedChecksumOrLength, "arp_reply_target_mismatch");
                    return;
                }

                // Strictly require in-flight correlation; reject unsolicited replies
                // (x86 :726-732).
                let now = ticks.now_ticks();
                if !self.take_in_flight_arp_request(arp_pkt.sender_ip, now) {
                    self.record_net_drop(NetDropKind::PortOrConnectionMismatch, "arp_unsolicited_reply_dropped");
                    return;
                }

                // WHY the gateway is not pinned permanently (x86 :734-748, M2): the
                // mapping ages on the same bounded lifetime as every other
                // neighbour ([`ARP_CACHE_TICKS`](super::ARP_CACHE_TICKS)) and a
                // later correlated reply replaces it. The residual race, stated
                // plainly: in-flight correlation proves only that *we* asked, not
                // who answered — the bound is one cache lifetime instead of forever.
                let now = ticks.now_ticks();
                self.arp.insert_at(arp_pkt.sender_ip, arp_pkt.sender_mac, now);

                if arp_pkt.sender_ip == self.config.gateway_ip && !self.gateway_arp_logged {
                    self.gateway_arp_logged = true;
                    let gw = self.config.gateway_ip;
                    let mac = arp_pkt.sender_mac;
                    // The x86 notice (:755-761), same wording, same facts:
                    // the gateway octets, the responder MAC, the received
                    // frame length.
                    net_log_line(&format!(
                        "[NET LIVE] Real ARP reply received: gateway {g0}.{g1}.{g2}.{g3} is at {m0:02x}:{m1:02x}:{m2:02x}:{m3:02x}:{m4:02x}:{m5:02x}; a real packet left the guest and came back ({len} byte Ethernet frame).",
                        g0 = gw.0[0], g1 = gw.0[1], g2 = gw.0[2], g3 = gw.0[3],
                        m0 = mac.0[0], m1 = mac.0[1], m2 = mac.0[2],
                        m3 = mac.0[3], m4 = mac.0[4], m5 = mac.0[5],
                        len = frame_len,
                    ));
                }
            }
            ArpOpcode::Request => {
                if arp_pkt.target_ip == self.config.host_ip {
                    // Answer the request (x86 :765-785). The reply always goes
                    // out through the STATION device, even when the request
                    // arrived on the loopback queue (x86 :783).
                    let reply = ArpPacket {
                        opcode: ArpOpcode::Reply,
                        sender_mac: local_mac,
                        sender_ip: self.config.host_ip,
                        target_mac: arp_pkt.sender_mac,
                        target_ip: arp_pkt.sender_ip,
                    };
                    let mut arp_buf = [0u8; 28];
                    if let Ok(n) = reply.serialize(&mut arp_buf) {
                        let response = EthernetFrame {
                            dst_mac: arp_pkt.sender_mac,
                            src_mac: local_mac,
                            ethertype: EtherType::Arp,
                            payload: &arp_buf[..n],
                        };
                        let mut frame_buf = [0u8; 1514];
                        if let Ok(n) = response.serialize(&mut frame_buf) {
                            let _ = net.transmit(&frame_buf[..n]);
                        }
                    }

                    // Only refresh existing dynamic mappings; never allocate new
                    // slots or touch the gateway (x86 :787-794).
                    if arp_pkt.sender_ip != self.config.gateway_ip {
                        let now = ticks.now_ticks();
                        if self.arp.lookup(arp_pkt.sender_ip).is_some()
                            && !self.arp.is_permanent(arp_pkt.sender_ip)
                        {
                            self.arp.insert_at(arp_pkt.sender_ip, arp_pkt.sender_mac, now);
                        }
                    }
                }
            }
            ArpOpcode::Unknown(_) => {
                self.record_net_drop(NetDropKind::MalformedChecksumOrLength, "arp_unknown_opcode");
            }
        }
    }

    /// One received IPv4 frame (x86 :803-978), UDP subset. The fragment
    /// pre-check, the parse/destination rules, and the UDP checksum gate are
    /// the x86 original's.
    fn handle_ipv4(&mut self, frame: EthernetFrame<'_>, sockets: &mut SocketTable) {
        // Fragment pre-check with the x86's dedicated drop reason (x86
        // :804-807). The IPv4 parser rejects fragments too; this pre-check
        // exists because the x86 stack counts them under their own reason.
        if frame.payload.len() >= 8
            && (u16::from_be_bytes([frame.payload[6], frame.payload[7]]) & 0x3FFF != 0)
        {
            self.log_net_drop("ipv4_fragment_discarded_no_reassembly");
            return;
        }
        let ip_pkt = match Ipv4Packet::parse(frame.payload) {
            Ok(pkt) => pkt,
            Err(_) => {
                self.log_net_drop("ipv4_parse_failed");
                return;
            }
        };
        if ip_pkt.dst != self.config.host_ip
            && ip_pkt.dst != Ipv4Address::BROADCAST
            && !ip_pkt.dst.is_loopback()
        {
            self.log_net_drop("ipv4_destination_mismatch");
            return;
        }
        if ip_pkt.protocol == IpProtocol::Tcp {
            // NOT EXTRACTED: the TCP demultiplexer and the connection table
            // remain in x86 `kernel/src/net/mod.rs:813-956`. The core refuses
            // the frame with a named reason.
            self.record_net_drop(NetDropKind::UnknownL4Protocol, "tcp_demux_not_ported_to_core");
            return;
        }
        if ip_pkt.protocol == IpProtocol::Udp {
            match UdpDatagram::parse(ip_pkt.payload) {
                Ok(udp_dg) => {
                    if !verify_udp_checksum(ip_pkt.src.0, ip_pkt.dst.0, ip_pkt.payload) {
                        self.log_net_drop("udp_checksum_mismatch");
                        return;
                    }
                    // x86 :963-968 ignores the delivery result: a datagram for
                    // an unbound port or a full mailbox is dropped without a
                    // counter. Preserved verbatim.
                    sockets.deliver_udp(
                        udp_dg.dst_port,
                        ip_pkt.src,
                        udp_dg.src_port,
                        udp_dg.payload,
                    );
                }
                Err(_) => {
                    self.log_net_drop("udp_parse_failed");
                }
            }
            return;
        }
        self.record_net_drop(NetDropKind::UnknownL4Protocol, "unsupported_ip_protocol");
    }

    // --------------------------------------------------------------------------------
    // Drop logging (x86 :111-124)
    // --------------------------------------------------------------------------------

    /// Logs one drop and counts it (x86 `record_net_drop`, :111-114).
    pub fn record_net_drop(&mut self, kind: NetDropKind, detail: &str) {
        net_log_line(&format!("[NET DROP] {detail} ({kind:?})"));
        self.drop_stats.record_drop(kind, detail);
    }

    /// Maps an x86 drop reason string to its kind and records it (x86
    /// `log_net_drop`, :116-124). The TCP reasons are carried verbatim even
    /// though TCP is not extracted — they are the contract the TCP increment
    /// will plug into.
    ///
    /// Fidelity quirk, carried verbatim: the x86 Malformed list names
    /// `tcp_checksum_mismatch` but NOT `udp_checksum_mismatch`, so a UDP
    /// checksum failure lands under the `_` arm (UnknownL4Protocol) on x86 and
    /// here alike. Correcting it would be a deliberate observability change on
    /// both stacks, not an extraction detail.
    pub fn log_net_drop(&mut self, reason: &str) {
        let kind = match reason {
            "ipv4_fragment_discarded_no_reassembly" => NetDropKind::Ipv4Fragment,
            "tcp_checksum_mismatch" | "tcp_parse_failed" | "udp_parse_failed" | "ipv4_parse_failed" => {
                NetDropKind::MalformedChecksumOrLength
            }
            "tcp_no_matching_connection" | "tcp_reset_out_of_window" | "tcp_closing_segment_out_of_window" => {
                NetDropKind::PortOrConnectionMismatch
            }
            _ => NetDropKind::UnknownL4Protocol,
        };
        self.record_net_drop(kind, reason);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::arp::ARP_CACHE_TICKS;
    use super::super::device::MAX_PACKET_SIZE;
    use super::super::ipv4::calculate_ipv4_checksum;
    use super::super::socket::{
        NetEntropyError, NetEntropySource, ResolverState, SocketCapabilityGate, SocketId,
        UnlimitedSocketQuota,
    };
    use alloc::collections::vec_deque::VecDeque;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::cell::Cell;

    // --------------------------------------------------------------------------------
    // Fixtures — the x86 QEMU SLIRP addressing, as the config the tests build
    // datapaths with (the x86 constants live at kernel/src/net/mod.rs:137-143).
    // --------------------------------------------------------------------------------

    const HOST: Ipv4Address = Ipv4Address([10, 0, 2, 15]); // x86 DEFAULT_HOST_IP
    const GW: Ipv4Address = Ipv4Address([10, 0, 2, 2]); // x86 GATEWAY_IP
    const PEER: Ipv4Address = Ipv4Address([10, 0, 2, 3]); // same prefix as the host
    const OFFLINK: Ipv4Address = Ipv4Address([8, 8, 8, 8]);
    const FOREIGN: Ipv4Address = Ipv4Address([99, 99, 99, 99]);

    const STATION_MAC: MacAddress = MacAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]); // x86 DEFAULT_HOST_MAC
    const GW_MAC: MacAddress = MacAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x02]);
    const GW_MAC_NEW: MacAddress = MacAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x03]);
    const PEER_MAC: MacAddress = MacAddress([0x02, 0xaa, 0xbb, 0x00, 0x00, 0x09]);

    fn config() -> DatapathConfig {
        DatapathConfig::new(HOST, GW)
    }

    // --------------------------------------------------------------------------------
    // Seam doubles
    // --------------------------------------------------------------------------------

    /// Deterministic tick source: the test moves the clock, the datapath reads
    /// it exactly where x86 reads `get_system_ticks()`. An `AtomicU64` because
    /// [`TickSource`] is `Send + Sync` — a real arch timer handle is shared.
    struct FakeTicks {
        now: core::sync::atomic::AtomicU64,
    }

    impl FakeTicks {
        fn new(now: u64) -> Self {
            Self { now: core::sync::atomic::AtomicU64::new(now) }
        }
        fn set(&self, now: u64) {
            self.now.store(now, core::sync::atomic::Ordering::Relaxed);
        }
    }

    impl TickSource for FakeTicks {
        fn now_ticks(&self) -> u64 {
            self.now.load(core::sync::atomic::Ordering::Relaxed)
        }
    }

    /// Send-capability double: the three checks the x86 `CapabilityTable`
    /// performs for `NetworkSend, WRITE`, individually switchable.
    #[derive(Clone, Copy)]
    struct SendGate {
        send: bool,
        authorize: bool,
        retransmit: bool,
    }

    impl SendGate {
        fn allow_all() -> Self {
            SendGate { send: true, authorize: true, retransmit: true }
        }
    }

    impl SendCapabilityGate for SendGate {
        fn has_network_send(&self) -> bool {
            self.send
        }
        fn authorize_network_send(&self) -> bool {
            self.authorize
        }
        fn has_authorized_or_retransmit_network_send(&self) -> bool {
            self.retransmit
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

    /// Socket-creation capability double: everything allowed. The entropy and
    /// resolver doubles below PANIC if reached — a high, non-reserved port
    /// must never touch them (the port policy consults them only inside the
    /// resolver band).
    struct AllowAllSocketGate;

    impl SocketCapabilityGate for AllowAllSocketGate {
        fn has_network_socket(&self) -> bool {
            true
        }
        fn authorize_network_socket(&self) -> bool {
            true
        }
        fn has_network_receive(&self) -> bool {
            true
        }
        fn authorize_network_receive(&self) -> bool {
            true
        }
    }

    struct UnusedEntropy;

    impl NetEntropySource for UnusedEntropy {
        fn next_u64(&self) -> Result<u64, NetEntropyError> {
            panic!("a non-reserved bind must not draw resolver entropy");
        }
    }

    struct UnusedResolver;

    impl ResolverState for UnusedResolver {
        fn has_inflight(&self) -> Result<bool, ()> {
            panic!("a non-reserved bind must not consult resolver activity");
        }
    }

    fn bind_socket(sockets: &mut SocketTable, owner: u32, port: u16) -> SocketId {
        sockets
            .create_socket(
                owner,
                port,
                &AllowAllSocketGate,
                &UnlimitedSocketQuota,
                &UnusedEntropy,
                &UnusedResolver,
            )
            .expect("a legitimate high port binds")
    }

    /// Station-device double: a configurable MAC, captured transmit frames,
    /// and a receive queue the test feeds (or a fixed error it returns).
    struct FakeNic {
        mac: MacAddress,
        tx: Vec<Vec<u8>>,
        rx: VecDeque<Vec<u8>>,
        rx_error: Option<NetError>,
    }

    impl FakeNic {
        fn new(mac: MacAddress) -> Self {
            FakeNic { mac, tx: Vec::new(), rx: VecDeque::new(), rx_error: None }
        }
        fn serve(&mut self, frame: &[u8]) {
            self.rx.push_back(frame.to_vec());
        }
    }

    impl NetworkDevice for FakeNic {
        fn mac(&self) -> MacAddress {
            self.mac
        }
        fn transmit(&mut self, frame: &[u8]) -> Result<(), NetError> {
            if frame.len() > MAX_PACKET_SIZE {
                return Err(NetError::BufferTooSmall);
            }
            self.tx.push(frame.to_vec());
            Ok(())
        }
        fn receive(&mut self, out: &mut [u8]) -> Result<usize, NetError> {
            if let Some(e) = self.rx_error {
                return Err(e);
            }
            match self.rx.pop_front() {
                Some(frame) => {
                    let n = frame.len().min(out.len());
                    out[..n].copy_from_slice(&frame[..n]);
                    Ok(n)
                }
                None => Err(NetError::NoPacketAvailable),
            }
        }
        fn has_packets(&self) -> bool {
            !self.rx.is_empty()
        }
    }

    /// A station double that always has a frame ready: pins the poll budget.
    struct EndlessNic {
        frame: [u8; 14],
    }

    impl NetworkDevice for EndlessNic {
        fn mac(&self) -> MacAddress {
            STATION_MAC
        }
        fn transmit(&mut self, _: &[u8]) -> Result<(), NetError> {
            Ok(())
        }
        fn receive(&mut self, out: &mut [u8]) -> Result<usize, NetError> {
            out[..14].copy_from_slice(&self.frame);
            Ok(14)
        }
        fn has_packets(&self) -> bool {
            true
        }
    }

    fn endless_nic() -> EndlessNic {
        // A 14-byte Ethernet header addressed to broadcast with an unknown
        // ethertype: every frame passes the L2 filter and lands in the
        // non-IPv4/ARP drop arm, so the only observable is the budget itself.
        let mut frame = [0u8; 14];
        frame[0..6].copy_from_slice(&MacAddress::BROADCAST.0);
        frame[6..12].copy_from_slice(&STATION_MAC.0);
        frame[12] = 0x12;
        frame[13] = 0x34;
        EndlessNic { frame }
    }

    // --------------------------------------------------------------------------------
    // Frame builders and inspection helpers
    // --------------------------------------------------------------------------------

    /// Serializes Ethernet + IPv4 + UDP exactly as the send path does (TTL 64,
    /// no computed checksum unless `computed_checksum` — then the field holds
    /// the real RFC 768 sum).
    fn build_udp_frame(
        dst_mac: MacAddress,
        src_mac: MacAddress,
        src_ip: Ipv4Address,
        src_port: u16,
        dst_ip: Ipv4Address,
        dst_port: u16,
        payload: &[u8],
        computed_checksum: bool,
        out: &mut [u8],
    ) -> usize {
        let mut udp_buf = [0u8; 1024];
        let udp_len = UdpDatagram::serialize(src_port, dst_port, payload, &mut udp_buf).unwrap();
        if computed_checksum {
            with_checksum(src_ip.0, dst_ip.0, &mut udp_buf[..udp_len]);
        }
        let mut ip_buf = [0u8; 1200];
        let ip_len =
            Ipv4Packet::serialize(src_ip, dst_ip, IpProtocol::Udp, 64, &udp_buf[..udp_len], &mut ip_buf)
                .unwrap();
        let frame = EthernetFrame {
            dst_mac,
            src_mac,
            ethertype: EtherType::Ipv4,
            payload: &ip_buf[..ip_len],
        };
        frame.serialize(out).unwrap()
    }

    /// An intentionally different way of summing the pseudo-header plus
    /// datagram — the same independent reference the [`super::super::udp`]
    /// tests use, kept here so checksum scenarios build genuinely valid sums.
    fn reference_udp_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], udp_raw: &[u8]) -> u16 {
        let mut pseudo = [0u8; 12];
        pseudo[0..4].copy_from_slice(&src_ip);
        pseudo[4..8].copy_from_slice(&dst_ip);
        pseudo[8] = 0;
        pseudo[9] = 17;
        pseudo[10..12].copy_from_slice(&(udp_raw.len() as u16).to_be_bytes());
        let mut sum: u32 = 0;
        for chunk in pseudo.chunks(2) {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        let mut iter = udp_raw.iter();
        while let Some(&hi) = iter.next() {
            let lo = iter.next().copied().unwrap_or(0);
            sum += u16::from_be_bytes([hi, lo]) as u32;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn with_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], datagram: &mut [u8]) {
        let csum = reference_udp_checksum(src_ip, dst_ip, datagram);
        assert_ne!(csum, 0, "the test fixture must not produce the optional zero");
        datagram[6..8].copy_from_slice(&csum.to_be_bytes());
    }

    fn build_arp_frame(
        dst_mac: MacAddress,
        src_mac: MacAddress,
        pkt: &ArpPacket,
        out: &mut [u8],
    ) -> usize {
        let mut arp_buf = [0u8; 28];
        let n = pkt.serialize(&mut arp_buf).unwrap();
        let frame = EthernetFrame {
            dst_mac,
            src_mac,
            ethertype: EtherType::Arp,
            payload: &arp_buf[..n],
        };
        frame.serialize(out).unwrap()
    }

    fn arp_request(sender_mac: MacAddress, sender_ip: Ipv4Address, target_ip: Ipv4Address) -> ArpPacket {
        ArpPacket {
            opcode: ArpOpcode::Request,
            sender_mac,
            sender_ip,
            target_mac: MacAddress::ZERO,
            target_ip,
        }
    }

    fn arp_reply(sender_mac: MacAddress, sender_ip: Ipv4Address, target_mac: MacAddress, target_ip: Ipv4Address) -> ArpPacket {
        ArpPacket {
            opcode: ArpOpcode::Reply,
            sender_mac,
            sender_ip,
            target_mac,
            target_ip,
        }
    }

    /// Parses one captured station frame into its Ethernet view.
    fn parse_capture(bytes: &[u8]) -> EthernetFrame<'_> {
        EthernetFrame::parse(bytes).expect("captured frame parses")
    }

    fn parse_arp_capture(bytes: &[u8]) -> ArpPacket {
        let frame = parse_capture(bytes);
        assert_eq!(frame.ethertype, EtherType::Arp);
        ArpPacket::parse(frame.payload).expect("ARP payload parses")
    }

    /// The full x86 send-path frame length for a payload of `payload_len`:
    /// 14 Ethernet + 20 IPv4 + 8 UDP + payload.
    fn expected_frame_len(payload_len: usize) -> usize {
        14 + 20 + 8 + payload_len
    }

    // --------------------------------------------------------------------------------
    // Send → ARP-resolve → transmit sequences
    // --------------------------------------------------------------------------------

    /// The x86 `init()` self-test scenario (:1414-1447) replayed end to end:
    /// a loopback send resolves to the loopback MAC with no ARP at all, the
    /// frame queues on the kernel loopback device (never the station), the
    /// poll drains it, and the bound socket receives the datagram with the
    /// x86-expected source identity.
    #[test]
    fn a_loopback_send_never_touches_arp_and_the_poll_delivers_it_to_the_bound_socket() {
        let ticks = FakeTicks::new(1_000);
        let mut dp = UdpDatapath::new(config());
        let mut sockets = SocketTable::new();
        let id = bind_socket(&mut sockets, 1, 4242);
        let mut station = FakeNic::new(STATION_MAC);
        let mut loopback = LoopbackDevice::new();
        let caps = SendGate::allow_all();
        let budget = Budget::new();

        dp.send_udp_datagram(
            Ipv4Address::LOCALHOST,
            5000,
            Ipv4Address::LOCALHOST,
            4242,
            b"HELLO_INTER_NET",
            &mut station,
            &mut loopback,
            &ticks,
            &caps,
            &budget,
            Some(7),
        )
        .expect("the loopback send is authorized");

        // The frame went to the kernel loopback queue, not the station.
        assert!(station.tx.is_empty(), "a loopback frame must never reach the station device");
        assert_eq!(loopback.packets_transmitted, 1);
        assert_eq!(dp.arp_requests.iter().filter(|e| e.valid).count(), 0, "no ARP is armed for loopback");
        // The debit is exactly the assembled frame length, billed to the caller task.
        // (b"HELLO_INTER_NET" is 15 bytes.)
        assert_eq!(budget.charged.get(), expected_frame_len(15));
        assert_eq!(budget.last_task.get(), 7);

        // The poll is the sole drainer of the queue (the x86 init() self-test's
        // send → poll → recv sequence): it takes the frame off the loopback
        // device and delivers it to the socket bound to the destination port.
        let processed = dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
        assert_eq!(processed, 1);
        assert_eq!(sockets.get(id).unwrap().rx_count, 1);
        let mut out = [0u8; 64];
        let (n, src_ip, src_port) = sockets.recv_owned(id, 1, &mut out, &AllowAllSocketGate).unwrap();
        assert_eq!(&out[..n], b"HELLO_INTER_NET");
        assert_eq!(src_ip, Ipv4Address::LOCALHOST);
        assert_eq!(src_port, 5000);

        // The wire-level shape of the loopback send, captured from a second
        // send so the poll above stays the sole drainer of the first frame:
        // the destination is the loopback MAC, and the source MAC is the
        // STATION device's even on a loopback frame — x86 :522 stamps
        // `NETWORK_DEVICE.info().mac` on every transmitted frame, loopback
        // destinations included; only the destination routes.
        dp.send_udp_datagram(
            Ipv4Address::LOCALHOST,
            5000,
            Ipv4Address::LOCALHOST,
            4242,
            b"HELLO_INTER_NET",
            &mut station,
            &mut loopback,
            &ticks,
            &caps,
            &budget,
            Some(7),
        )
        .expect("the second loopback send is authorized");
        assert!(station.tx.is_empty(), "the second loopback frame also never reaches the station");
        let mut rx = [0u8; 1514];
        let len = loopback.receive(&mut rx).unwrap();
        let frame = parse_capture(&rx[..len]);
        assert_eq!(frame.dst_mac, LOOPBACK_MAC);
        assert_eq!(frame.src_mac, STATION_MAC);
        assert_eq!(frame.ethertype, EtherType::Ipv4);
        let ip = Ipv4Packet::parse(frame.payload).unwrap();
        assert_eq!(ip.src, Ipv4Address::LOCALHOST);
        assert_eq!(ip.dst, Ipv4Address::LOCALHOST);
        assert_eq!(ip.protocol, IpProtocol::Udp);
        assert_eq!(ip.ttl, 64);
    }

    /// The full off-link sequence: the first send arms a broadcast who-has for
    /// the GATEWAY (not the off-link peer), refuses with `NoPacketAvailable`
    /// without spending lease or budget; a correlated gateway reply caches the
    /// next hop; the second send then hands the frame to the router's MAC
    /// while the IP header still names the real peer. This is the x86
    /// `resolve_destination_mac` WHY (:306-316) and the
    /// `off_link_destination_is_handed_to_the_router` scenario (:1638-1654).
    #[test]
    fn an_off_link_send_arms_gateway_arp_then_hands_the_frame_to_the_router_mac() {
        let ticks = FakeTicks::new(500);
        let mut dp = UdpDatapath::new(config());
        let mut sockets = SocketTable::new();
        let mut station = FakeNic::new(STATION_MAC);
        let mut loopback = LoopbackDevice::new();
        let caps = SendGate::allow_all();
        let budget = Budget::new();

        // 1. First send: no cache, no in-flight → arm + transmit + refuse.
        assert_eq!(
            dp.send_udp_datagram(
                HOST, 49152, OFFLINK, 53, b"query",
                &mut station, &mut loopback, &ticks, &caps, &budget, Some(3),
            ),
            Err(NetError::NoPacketAvailable)
        );
        assert_eq!(budget.calls.get(), 0, "a refused-at-resolution send spends no budget");
        assert_eq!(station.tx.len(), 1, "exactly one ARP request went on the wire");
        let req = parse_arp_capture(&station.tx[0]);
        assert_eq!(req.opcode, ArpOpcode::Request);
        assert_eq!(req.sender_mac, STATION_MAC);
        assert_eq!(req.sender_ip, HOST, "the ARP identity is the configured host, not a hardcoded address");
        assert_eq!(req.target_ip, GW, "an off-link peer is asked about BY its next hop");
        let frame = parse_capture(&station.tx[0]);
        assert_eq!(frame.dst_mac, MacAddress::BROADCAST, "who-has is broadcast");
        assert!(dp.arp_requests.iter().any(|e| e.valid && e.ip == GW), "the in-flight request is armed");
        assert_eq!(dp.arp.lookup(GW), None, "nothing is cached before a reply");

        // 2. The gateway replies; the poll correlates and caches it.
        let mut reply_buf = [0u8; 1514];
        let reply_len = build_arp_frame(
            STATION_MAC,
            GW_MAC,
            &arp_reply(GW_MAC, GW, STATION_MAC, HOST),
            &mut reply_buf,
        );
        station.serve(&reply_buf[..reply_len]);
        let processed = dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
        assert_eq!(processed, 1);
        assert_eq!(dp.arp.lookup_at(GW, 500), Some(GW_MAC));
        assert!(dp.gateway_arp_logged, "the first correlated gateway reply arms the once-per-boot notice");
        assert!(!dp.arp_requests.iter().any(|e| e.valid && e.ip == GW), "the correlated request is consumed");

        // 3. Second send: live cache hit → the frame goes to the router MAC.
        dp.send_udp_datagram(
            HOST, 49152, OFFLINK, 53, b"query",
            &mut station, &mut loopback, &ticks, &caps, &budget, Some(3),
        )
        .expect("the resolved send succeeds");
        let data = parse_capture(&station.tx[1]);
        assert_eq!(data.dst_mac, GW_MAC, "the Ethernet destination is the router");
        assert_eq!(data.ethertype, EtherType::Ipv4);
        let ip = Ipv4Packet::parse(data.payload).unwrap();
        assert_eq!(ip.dst, OFFLINK, "the IP header still names the real peer");
        assert_eq!(ip.src, HOST);
        assert_eq!(budget.charged.get(), expected_frame_len(5));
    }

    /// The unresolvable-next-hop state machine: refuse without debit, throttle
    /// repeats inside the retry window, re-arm at exactly the boundary
    /// (inclusive, x86 :333 `< ARP_REQUEST_RETRY_TICKS`), and never queue the
    /// datagram — the x86 stack has no pending-send queue.
    #[test]
    fn an_unresolved_next_hop_refuses_free_throttles_and_re_arms_at_the_retry_boundary() {
        let ticks = FakeTicks::new(1_000);
        let mut dp = UdpDatapath::new(config());
        let mut station = FakeNic::new(STATION_MAC);
        let mut loopback = LoopbackDevice::new();
        let caps = SendGate::allow_all();
        let budget = Budget::new();

        let mut send = |dp: &mut UdpDatapath, station: &mut FakeNic| {
            dp.send_udp_datagram(
                HOST, 49152, OFFLINK, 53, b"x",
                station, &mut loopback, &ticks, &caps, &budget, None,
            )
        };

        // First send: armed + request #1 + refused.
        assert_eq!(send(&mut dp, &mut station), Err(NetError::NoPacketAvailable));
        assert_eq!(station.tx.len(), 1);
        assert_eq!(budget.calls.get(), 0);

        // Same tick: throttled — no second request on the wire.
        assert_eq!(send(&mut dp, &mut station), Err(NetError::NoPacketAvailable));
        assert_eq!(station.tx.len(), 1, "inside the retry window the request is NOT repeated");

        // One tick before the boundary: still throttled (99 < 100).
        ticks.set(1_000 + ARP_REQUEST_RETRY_TICKS - 1);
        assert_eq!(send(&mut dp, &mut station), Err(NetError::NoPacketAvailable));
        assert_eq!(station.tx.len(), 1);

        // Exactly the boundary: 100 ticks elapsed is NOT `< 100`, so the
        // request is re-armed and retransmitted (request #2).
        ticks.set(1_000 + ARP_REQUEST_RETRY_TICKS);
        assert_eq!(send(&mut dp, &mut station), Err(NetError::NoPacketAvailable));
        assert_eq!(station.tx.len(), 2, "at the boundary the request is retransmitted");
        let req = parse_arp_capture(&station.tx[1]);
        assert_eq!(req.target_ip, GW);
        assert!(dp.arp_requests.iter().any(|e| e.valid && e.ip == GW && e.requested_at == 1_100));

        // Immediately after: throttled again from the new requested_at.
        assert_eq!(send(&mut dp, &mut station), Err(NetError::NoPacketAvailable));
        assert_eq!(station.tx.len(), 2);
        assert_eq!(budget.calls.get(), 0, "no refused-at-resolution send ever debits");
    }

    // --------------------------------------------------------------------------------
    // ARP reply validation: unsolicited, stale, spoofed, malformed
    // --------------------------------------------------------------------------------

    /// Every x86 ARP-reply rejection, one at a time, with the drop counter the
    /// x86 original records for each (:698-732). The validation ORDER is
    /// pinned too: MAC consistency and self-spoofing run before the reply
    /// checks, and the broadcast-reply check runs before correlation.
    #[test]
    fn unsolicited_stale_and_spoofed_arp_replies_are_dropped_without_touching_the_cache() {
        // (a) Unsolicited: no in-flight request → dropped, cache untouched.
        {
            let ticks = FakeTicks::new(100);
            let mut dp = UdpDatapath::new(config());
            let mut station = FakeNic::new(STATION_MAC);
            let mut loopback = LoopbackDevice::new();
            let mut sockets = SocketTable::new();
            let mut buf = [0u8; 1514];
            let n = build_arp_frame(
                STATION_MAC,
                GW_MAC,
                &arp_reply(GW_MAC, GW, STATION_MAC, HOST),
                &mut buf,
            );
            station.serve(&buf[..n]);
            dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
            assert_eq!(dp.drop_stats().port_conn_mismatch, 1, "arp_unsolicited_reply_dropped");
            assert_eq!(dp.arp.lookup(GW), None, "an unsolicited reply never caches");
        }

        // (b) Stale: the in-flight request aged past the timeout window no
        //     longer correlates the reply, and the stale entry is cleared
        //     (x86 :181-187 clears on both arms).
        {
            let ticks = FakeTicks::new(1_000);
            let mut dp = UdpDatapath::new(config());
            let mut station = FakeNic::new(STATION_MAC);
            let mut loopback = LoopbackDevice::new();
            let mut sockets = SocketTable::new();
            let caps = SendGate::allow_all();
            let budget = Budget::new();
            dp.send_udp_datagram(
                HOST, 1, OFFLINK, 2, b"x",
                &mut station, &mut loopback, &ticks, &caps, &budget, None,
            )
            .expect_err("unresolved");
            ticks.set(1_000 + ARP_REQUEST_TIMEOUT_TICKS + 1);
            let mut buf = [0u8; 1514];
            let n = build_arp_frame(
                STATION_MAC,
                GW_MAC,
                &arp_reply(GW_MAC, GW, STATION_MAC, HOST),
                &mut buf,
            );
            station.serve(&buf[..n]);
            dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
            assert_eq!(dp.drop_stats().port_conn_mismatch, 1, "the stale reply is unsolicited");
            assert_eq!(dp.arp.lookup(GW), None);
            assert!(!dp.arp_requests.iter().any(|e| e.valid && e.ip == GW), "the stale entry is cleared");
        }

        // (c) Timeout boundary: a reply at exactly requested_at + TIMEOUT
        //     still correlates (`<=` is inclusive, x86 :181).
        {
            let ticks = FakeTicks::new(2_000);
            let mut dp = UdpDatapath::new(config());
            let mut station = FakeNic::new(STATION_MAC);
            let mut loopback = LoopbackDevice::new();
            let mut sockets = SocketTable::new();
            let caps = SendGate::allow_all();
            let budget = Budget::new();
            dp.send_udp_datagram(
                HOST, 1, OFFLINK, 2, b"x",
                &mut station, &mut loopback, &ticks, &caps, &budget, None,
            )
            .expect_err("unresolved");
            ticks.set(2_000 + ARP_REQUEST_TIMEOUT_TICKS);
            let mut buf = [0u8; 1514];
            let n = build_arp_frame(
                STATION_MAC,
                GW_MAC,
                &arp_reply(GW_MAC, GW, STATION_MAC, HOST),
                &mut buf,
            );
            station.serve(&buf[..n]);
            dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
            assert_eq!(dp.arp.lookup_at(GW, 22_000), Some(GW_MAC), "the boundary reply correlates");
            assert_eq!(dp.drop_stats().port_conn_mismatch, 0);
        }

        // (d) Self-IP spoofing: a reply claiming the host's own IP is refused
        //     BEFORE correlation, even with an in-flight request armed.
        {
            let ticks = FakeTicks::new(3_000);
            let mut dp = UdpDatapath::new(config());
            let mut station = FakeNic::new(STATION_MAC);
            let mut loopback = LoopbackDevice::new();
            let mut sockets = SocketTable::new();
            let caps = SendGate::allow_all();
            let budget = Budget::new();
            dp.send_udp_datagram(
                HOST, 1, PEER, 2, b"x",
                &mut station, &mut loopback, &ticks, &caps, &budget, None,
            )
            .expect_err("unresolved");
            assert!(dp.arp_requests.iter().any(|e| e.valid && e.ip == PEER));
            let mut buf = [0u8; 1514];
            let n = build_arp_frame(
                STATION_MAC,
                MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x77]),
                &arp_reply(MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x77]), HOST, STATION_MAC, HOST),
                &mut buf,
            );
            station.serve(&buf[..n]);
            dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
            assert_eq!(dp.drop_stats().malformed_checksum_length, 1, "arp_self_ip_spoof");
            assert_eq!(dp.arp.lookup(HOST), None);
        }

        // (e) Cross-layer MAC inconsistency: the Ethernet source must equal
        //     the ARP sender MAC.
        {
            let ticks = FakeTicks::new(4_000);
            let mut dp = UdpDatapath::new(config());
            let mut station = FakeNic::new(STATION_MAC);
            let mut loopback = LoopbackDevice::new();
            let mut sockets = SocketTable::new();
            let mut buf = [0u8; 1514];
            let n = build_arp_frame(
                STATION_MAC,
                MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x66]), // Ethernet source ...
                &arp_reply(GW_MAC, GW, STATION_MAC, HOST),        // ... but ARP sender differs
                &mut buf,
            );
            station.serve(&buf[..n]);
            dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
            assert_eq!(dp.drop_stats().malformed_checksum_length, 1, "arp_mac_inconsistency");
            assert_eq!(dp.arp.lookup(GW), None);
        }

        // (f) Broadcast reply: RFC 826 unicast-only, checked BEFORE target
        //     validation and correlation (x86 order :714-732).
        {
            let ticks = FakeTicks::new(5_000);
            let mut dp = UdpDatapath::new(config());
            let mut station = FakeNic::new(STATION_MAC);
            let mut loopback = LoopbackDevice::new();
            let mut sockets = SocketTable::new();
            let mut buf = [0u8; 1514];
            let n = build_arp_frame(
                MacAddress::BROADCAST, // no in-flight armed: if the order were wrong this would say "unsolicited"
                GW_MAC,
                &arp_reply(GW_MAC, GW, MacAddress::BROADCAST, HOST),
                &mut buf,
            );
            station.serve(&buf[..n]);
            dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
            assert_eq!(dp.drop_stats().malformed_checksum_length, 1, "arp_broadcast_reply_drop");
            assert_eq!(dp.drop_stats().port_conn_mismatch, 0);
        }

        // (g) Target mismatch: the reply is not addressed to this host.
        {
            let ticks = FakeTicks::new(6_000);
            let mut dp = UdpDatapath::new(config());
            let mut station = FakeNic::new(STATION_MAC);
            let mut loopback = LoopbackDevice::new();
            let mut sockets = SocketTable::new();
            let mut buf = [0u8; 1514];
            let n = build_arp_frame(
                STATION_MAC,
                GW_MAC,
                &arp_reply(GW_MAC, GW, STATION_MAC, FOREIGN), // wrong target IP
                &mut buf,
            );
            station.serve(&buf[..n]);
            dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
            assert_eq!(dp.drop_stats().malformed_checksum_length, 1, "arp_reply_target_mismatch");
            assert_eq!(dp.arp.lookup(GW), None);
        }

        // (h) A malformed ARP packet is dropped SILENTLY — the x86 `if let Ok`
        //     has no else (:699): no counter, no log, no cache change.
        {
            let ticks = FakeTicks::new(7_000);
            let mut dp = UdpDatapath::new(config());
            let mut station = FakeNic::new(STATION_MAC);
            let mut loopback = LoopbackDevice::new();
            let mut sockets = SocketTable::new();
            let mut buf = [0u8; 1514];
            // 14-byte Ethernet header + 27 bytes of garbage ARP (short).
            let frame = EthernetFrame {
                dst_mac: MacAddress::BROADCAST,
                src_mac: GW_MAC,
                ethertype: EtherType::Arp,
                payload: &[0u8; 27],
            };
            let n = frame.serialize(&mut buf).unwrap();
            station.serve(&buf[..n]);
            dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
            assert_eq!(dp.drop_stats().snapshot(), (0, 0, 0, 0, 0, 0), "the malformed ARP drop is silent");
        }
    }

    /// A duplicate reply: the first correlated reply consumes the in-flight
    /// request, so an identical second reply arrives with nothing left to
    /// correlate to and is dropped as unsolicited (the x86 strict-correlation
    /// rule, :726-732) — the cache keeps the first mapping untouched.
    #[test]
    fn a_duplicate_arp_reply_after_correlation_is_dropped_as_unsolicited() {
        let ticks = FakeTicks::new(90_000);
        let mut dp = UdpDatapath::new(config());
        let mut sockets = SocketTable::new();
        let mut station = FakeNic::new(STATION_MAC);
        let mut loopback = LoopbackDevice::new();
        let caps = SendGate::allow_all();
        let budget = Budget::new();

        // Arm a gateway request, then answer it twice with identical replies.
        dp.send_udp_datagram(
            HOST, 1, OFFLINK, 2, b"x",
            &mut station, &mut loopback, &ticks, &caps, &budget, None,
        )
        .expect_err("unresolved");
        let mut buf = [0u8; 1514];
        let n = build_arp_frame(
            STATION_MAC,
            GW_MAC,
            &arp_reply(GW_MAC, GW, STATION_MAC, HOST),
            &mut buf,
        );
        station.serve(&buf[..n]);
        station.serve(&buf[..n]); // the duplicate
        let processed = dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
        assert_eq!(processed, 2, "both replies are drained");
        assert_eq!(dp.arp.lookup_at(GW, 90_000), Some(GW_MAC), "the first reply correlated and cached");
        assert_eq!(dp.drop_stats().port_conn_mismatch, 1, "the duplicate is unsolicited");
    }

    // --------------------------------------------------------------------------------
    // Cache aging boundary and background refresh
    // --------------------------------------------------------------------------------

    /// A correlated gateway reply caches the mapping; at exactly
    /// `ARP_CACHE_TICKS` after the insert tick the entry is dead for
    /// `lookup_at`, and the next send proceeds on the STALE MAC while putting
    /// a background refresh on the wire (x86 :326-330). A later correlated
    /// reply then replaces the mapping — the M2 replaceability bound (x86
    /// :734-748).
    #[test]
    fn a_cached_entry_dies_at_the_cache_ticks_boundary_and_is_refreshed_in_the_background() {
        let ticks = FakeTicks::new(1_000);
        let mut dp = UdpDatapath::new(config());
        let mut sockets = SocketTable::new();
        let mut station = FakeNic::new(STATION_MAC);
        let mut loopback = LoopbackDevice::new();
        let caps = SendGate::allow_all();
        let budget = Budget::new();

        // Seed: arm + correlated reply at tick 1_000 → expires 1_000 + ARP_CACHE_TICKS.
        dp.send_udp_datagram(
            HOST, 1, OFFLINK, 2, b"x",
            &mut station, &mut loopback, &ticks, &caps, &budget, None,
        )
        .expect_err("unresolved");
        let mut buf = [0u8; 1514];
        let n = build_arp_frame(
            STATION_MAC,
            GW_MAC,
            &arp_reply(GW_MAC, GW, STATION_MAC, HOST),
            &mut buf,
        );
        station.serve(&buf[..n]);
        dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
        assert_eq!(dp.arp.lookup_at(GW, 1_000), Some(GW_MAC));
        station.tx.clear(); // drop the seeding ARP request capture

        // One tick before expiry: live hit — the data frame goes out and no
        // ARP refresh is armed.
        ticks.set(1_000 + ARP_CACHE_TICKS - 1);
        dp.send_udp_datagram(
            HOST, 1, OFFLINK, 2, b"live",
            &mut station, &mut loopback, &ticks, &caps, &budget, None,
        )
        .expect("the live entry serves the send");
        assert_eq!(station.tx.len(), 1, "a live cache hit transmits the data frame and nothing else");
        assert_eq!(parse_capture(&station.tx[0]).ethertype, EtherType::Ipv4, "no ARP refresh while the entry is live");
        station.tx.clear();

        // At exactly the expiry: the entry is dead for lookup_at, the send
        // falls back to the stale MAC AND re-arms the background refresh.
        ticks.set(1_000 + ARP_CACHE_TICKS);
        assert_eq!(dp.arp.lookup_at(GW, 1_000 + ARP_CACHE_TICKS), None);
        dp.send_udp_datagram(
            HOST, 1, OFFLINK, 2, b"refresh",
            &mut station, &mut loopback, &ticks, &caps, &budget, None,
        )
        .expect("the stale fallback still sends");
        assert_eq!(station.tx.len(), 2, "the background refresh request and the data frame both went out");
        let req = parse_arp_capture(&station.tx[0]);
        assert_eq!(req.target_ip, GW);
        let data = parse_capture(&station.tx[1]);
        assert_eq!(data.dst_mac, GW_MAC, "the send proceeds on the OLD mac while revalidation runs");
        assert!(
            dp.arp_requests.iter().any(|e| e.valid && e.ip == GW),
            "the refresh request is in flight"
        );

        // A correlated reply with a NEW mac replaces the mapping (M2).
        let n2 = build_arp_frame(
            STATION_MAC,
            GW_MAC_NEW,
            &arp_reply(GW_MAC_NEW, GW, STATION_MAC, HOST),
            &mut buf,
        );
        station.serve(&buf[..n2]);
        dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
        assert_eq!(
            dp.arp.lookup_at(GW, 1_000 + ARP_CACHE_TICKS),
            Some(GW_MAC_NEW),
            "a later correlated reply replaces the mapping"
        );
    }

    // --------------------------------------------------------------------------------
    // ARP request answering and the refresh-only rule
    // --------------------------------------------------------------------------------

    /// An ARP request for the configured host is answered through the STATION
    /// device (even for a loopback-arrived request — x86 :783), and the
    /// cache refresh rule is the x86 original's (:787-794): refresh existing
    /// dynamic mappings only, never allocate, never touch the gateway.
    #[test]
    fn arp_requests_for_the_host_are_answered_and_only_existing_dynamic_mappings_refresh() {
        let ticks = FakeTicks::new(10_000);
        let mut dp = UdpDatapath::new(config());
        let mut sockets = SocketTable::new();

        // Seed: a dynamic entry for the peer (old mac) and one for the gateway.
        dp.arp.insert_at(PEER, MacAddress([0x02, 0xaa, 0xbb, 0x00, 0x00, 0x01]), 9_000);
        dp.arp.insert_at(GW, GW_MAC, 9_000);

        let mut station = FakeNic::new(STATION_MAC);
        let mut loopback = LoopbackDevice::new();
        let mut buf = [0u8; 1514];

        // 1. A request for the host from the peer (new mac) → answered + refreshed.
        let n = build_arp_frame(
            MacAddress::BROADCAST,
            PEER_MAC,
            &arp_request(PEER_MAC, PEER, HOST),
            &mut buf,
        );
        station.serve(&buf[..n]);
        dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
        assert_eq!(station.tx.len(), 1, "exactly one ARP reply went out");
        let reply_frame = parse_capture(&station.tx[0]);
        assert_eq!(reply_frame.dst_mac, PEER_MAC, "the reply is unicast to the requester");
        assert_eq!(reply_frame.ethertype, EtherType::Arp);
        let reply = ArpPacket::parse(reply_frame.payload).unwrap();
        assert_eq!(reply.opcode, ArpOpcode::Reply);
        assert_eq!(reply.sender_mac, STATION_MAC);
        assert_eq!(reply.sender_ip, HOST);
        assert_eq!(reply.target_mac, PEER_MAC);
        assert_eq!(reply.target_ip, PEER);
        assert_eq!(
            dp.arp.lookup_at(PEER, 10_000),
            Some(PEER_MAC),
            "the existing dynamic mapping was refreshed to the new mac"
        );

        // 2. A request from an UNKNOWN peer → answered, but no slot allocated.
        station.tx.clear();
        let unknown = Ipv4Address([10, 0, 2, 77]);
        let unknown_mac = MacAddress([0x02, 0x00, 0x00, 0x00, 0x07, 0x77]);
        let n = build_arp_frame(
            MacAddress::BROADCAST,
            unknown_mac,
            &arp_request(unknown_mac, unknown, HOST),
            &mut buf,
        );
        station.serve(&buf[..n]);
        dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
        assert_eq!(station.tx.len(), 1, "the reply still goes out");
        assert_eq!(dp.arp.lookup(unknown), None, "a request never allocates a cache slot");

        // 3. A request whose sender IS the gateway → answered, cache untouched.
        station.tx.clear();
        let n = build_arp_frame(
            MacAddress::BROADCAST,
            GW_MAC_NEW, // a different mac than the cached gateway mapping
            &arp_request(GW_MAC_NEW, GW, HOST),
            &mut buf,
        );
        station.serve(&buf[..n]);
        dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
        assert_eq!(station.tx.len(), 1);
        assert_eq!(dp.arp.lookup(GW), Some(GW_MAC), "the gateway mapping is never refreshed by a request");

        // 4. A request for a FOREIGN target → no answer at all.
        station.tx.clear();
        let n = build_arp_frame(
            MacAddress::BROADCAST,
            PEER_MAC,
            &arp_request(PEER_MAC, PEER, FOREIGN),
            &mut buf,
        );
        station.serve(&buf[..n]);
        dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
        assert!(station.tx.is_empty(), "a who-has for another host is not answered");
    }

    // --------------------------------------------------------------------------------
    // UDP checksum gate and delivery
    // --------------------------------------------------------------------------------

    /// A computed checksum verifies and delivers; a one-bit-tampered checksum
    /// is dropped with the x86's `udp_checksum_mismatch` reason; the optional
    /// zero checksum (what the x86 serializer emits) delivers.
    #[test]
    fn udp_checksum_failures_are_dropped_and_valid_or_optional_checksums_are_delivered() {
        let ticks = FakeTicks::new(20_000);
        let mut dp = UdpDatapath::new(config());
        let mut sockets = SocketTable::new();
        let id = bind_socket(&mut sockets, 1, 43000);
        let mut station = FakeNic::new(STATION_MAC);
        let mut loopback = LoopbackDevice::new();
        let mut buf = [0u8; 1514];

        // (a) Valid computed checksum → delivered. The frame is served on the
        //     STATION device, so its Ethernet destination is the station MAC
        //     (a LOOPBACK_MAC destination there would be an L2 mismatch drop).
        let n = build_udp_frame(
            STATION_MAC, PEER_MAC, PEER, 5353, HOST, 43000, b"good", true, &mut buf,
        );
        station.serve(&buf[..n]);
        dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
        assert_eq!(sockets.get(id).unwrap().rx_count, 1);

        // (b) Tampered checksum → dropped, counted, not delivered.
        let n = build_udp_frame(
            STATION_MAC, PEER_MAC, PEER, 5353, HOST, 43000, b"bad", true, &mut buf,
        );
        // Flip one bit inside the UDP payload AFTER the checksum was computed:
        // 14 bytes Ethernet + 20 bytes IPv4 + 8 bytes UDP header precede it.
        buf[14 + 20 + 8] ^= 0x01;
        station.serve(&buf[..n]);
        dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
        assert_eq!(sockets.get(id).unwrap().rx_count, 1, "the tampered datagram was NOT queued");
        // WHY unknown_l4 and not malformed: the x86 `log_net_drop` reason→kind
        // mapping (:116-124, carried verbatim) lists `tcp_checksum_mismatch`
        // but NOT `udp_checksum_mismatch`, so the x86 original counts a UDP
        // checksum failure under the `_` arm — UnknownL4Protocol. The quirk is
        // x86's and this port preserves it; changing it is a deliberate
        // observability change on BOTH stacks, not an extraction detail.
        assert_eq!(dp.drop_stats().unknown_l4_protocol, 1, "udp_checksum_mismatch counts under the x86 verbatim mapping");
        assert_eq!(dp.drop_stats().malformed_checksum_length, 0);

        // (c) Optional zero checksum (the serializer's default) → delivered.
        let n = build_udp_frame(
            STATION_MAC, PEER_MAC, PEER, 5353, HOST, 43000, b"optional", false, &mut buf,
        );
        station.serve(&buf[..n]);
        dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
        assert_eq!(sockets.get(id).unwrap().rx_count, 2);
    }

    // --------------------------------------------------------------------------------
    // Send authorization and budget-debit ordering
    // --------------------------------------------------------------------------------

    /// The authorize-then-debit order and both refusal gates, on the
    /// loopback path where resolution is trivial so the capability ordering
    /// is isolated (x86 :488-535, :431-450).
    #[test]
    fn the_send_path_refuses_unauthorized_callers_and_never_debits_for_a_refusal() {
        let ticks = FakeTicks::new(30_000);
        let mut dp = UdpDatapath::new(config());
        let mut sockets = SocketTable::new();
        bind_socket(&mut sockets, 1, 44000);
        let mut loopback = LoopbackDevice::new();
        let payload = b"HELLO";

        // (a) Step-1 gate refuses: nothing happens at all.
        {
            let mut station = FakeNic::new(STATION_MAC);
            let budget = Budget::new();
            let deny = SendGate { send: false, authorize: true, retransmit: true };
            assert_eq!(
                dp.send_udp_datagram(
                    Ipv4Address::LOCALHOST, 49152, Ipv4Address::LOCALHOST, 44000, payload,
                    &mut station, &mut loopback, &ticks, &deny, &budget, Some(1),
                ),
                Err(NetError::CapabilityDenied)
            );
            assert!(station.tx.is_empty());
            assert_eq!(budget.calls.get(), 0);
        }

        // (b) Step-1 passes, the authorize step refuses: still no debit, no frame.
        {
            let mut station = FakeNic::new(STATION_MAC);
            let budget = Budget::new();
            let no_spend = SendGate { send: true, authorize: false, retransmit: true };
            assert_eq!(
                dp.send_udp_datagram(
                    Ipv4Address::LOCALHOST, 49152, Ipv4Address::LOCALHOST, 44000, payload,
                    &mut station, &mut loopback, &ticks, &no_spend, &budget, Some(1),
                ),
                Err(NetError::CapabilityDenied)
            );
            assert!(station.tx.is_empty());
            assert_eq!(budget.calls.get(), 0, "a refused send never consumes byte allowance");
        }

        // (c) Authorized, but the budget refuses: QueueFull, nothing transmitted.
        {
            let mut station = FakeNic::new(STATION_MAC);
            let budget = Budget::new();
            budget.refuse.set(true);
            assert_eq!(
                dp.send_udp_datagram(
                    Ipv4Address::LOCALHOST, 49152, Ipv4Address::LOCALHOST, 44000, payload,
                    &mut station, &mut loopback, &ticks, &SendGate::allow_all(), &budget, Some(1),
                ),
                Err(NetError::QueueFull),
                "the x86 path reports a refused budget debit as QueueFull"
            );
            assert!(station.tx.is_empty(), "a refused debit never transmits");
            assert_eq!(budget.charged.get(), 0);
        }

        // (d) Fully authorized: debits exactly the assembled frame length, and
        //     the loopback destination goes to the LOOPBACK queue, not the
        //     station device.
        {
            let mut station = FakeNic::new(STATION_MAC);
            let budget = Budget::new();
            dp.send_udp_datagram(
                Ipv4Address::LOCALHOST, 49152, Ipv4Address::LOCALHOST, 44000, payload,
                &mut station, &mut loopback, &ticks, &SendGate::allow_all(), &budget, Some(9),
            )
            .expect("the authorized send succeeds");
            assert_eq!(budget.charged.get(), expected_frame_len(5));
            assert_eq!(budget.last_task.get(), 9);
            assert!(station.tx.is_empty(), "the loopback frame never reached the station");
            assert_eq!(loopback.packets_transmitted, 1);
        }

        // (e) The retransmission arm: a spent lease still authorizes with
        //     consume_quota=false, and still debits; consume_quota=true with
        //     the same gate is refused (the strict arm).
        {
            let mut station = FakeNic::new(STATION_MAC);
            let budget = Budget::new();
            let spent_lease = SendGate { send: false, authorize: false, retransmit: true };
            dp.send_udp_datagram_authorized(
                Ipv4Address::LOCALHOST, 49152, Ipv4Address::LOCALHOST, 44000, payload,
                &mut station, &mut loopback, &ticks, &spent_lease, &budget, Some(2), false,
            )
            .expect("the retransmission of an in-flight query is authorized");
            assert_eq!(budget.charged.get(), expected_frame_len(5), "the retry still spends bytes");
            assert_eq!(
                dp.send_udp_datagram_authorized(
                    Ipv4Address::LOCALHOST, 49152, Ipv4Address::LOCALHOST, 44000, payload,
                    &mut station, &mut loopback, &ticks, &spent_lease, &budget, Some(2), true,
                ),
                Err(NetError::CapabilityDenied),
                "the retransmit path is not a general bypass of lease enforcement"
            );
        }

        // (f) Outside a scheduled context: no caller task, no debit, send ok.
        {
            let mut station = FakeNic::new(STATION_MAC);
            let budget = Budget::new();
            dp.send_udp_datagram(
                Ipv4Address::LOCALHOST, 49152, Ipv4Address::LOCALHOST, 44000, payload,
                &mut station, &mut loopback, &ticks, &SendGate::allow_all(), &budget, None,
            )
            .expect("the send succeeds");
            assert_eq!(budget.calls.get(), 0, "no task, no budget, no debit");
        }
    }

    /// The serializer bounds surface as `BufferTooSmall` BEFORE anything
    /// touches the wire: a payload that does not fit the 1024-byte UDP buffer,
    /// and a zero destination port (the UDP layer's own refusal).
    #[test]
    fn oversized_payloads_and_zero_destination_ports_are_refused_before_the_wire() {
        let ticks = FakeTicks::new(40_000);
        let mut dp = UdpDatapath::new(config());
        let mut sockets = SocketTable::new();
        bind_socket(&mut sockets, 1, 45000);
        let mut station = FakeNic::new(STATION_MAC);
        let mut loopback = LoopbackDevice::new();
        let caps = SendGate::allow_all();
        let budget = Budget::new();

        // 1024-byte UDP buffer minus the 8-byte header: 1016 fits, 1017 does not.
        let big = vec![0xABu8; 1016];
        dp.send_udp_datagram(
            Ipv4Address::LOCALHOST, 49152, Ipv4Address::LOCALHOST, 45000, &big,
            &mut station, &mut loopback, &ticks, &caps, &budget, None,
        )
        .expect("1016 bytes fit the UDP buffer");
        let over = vec![0xCDu8; 1017];
        assert_eq!(
            dp.send_udp_datagram(
                Ipv4Address::LOCALHOST, 49152, Ipv4Address::LOCALHOST, 45000, &over,
                &mut station, &mut loopback, &ticks, &caps, &budget, None,
            ),
            Err(NetError::BufferTooSmall)
        );
        // The zero destination port is the UDP layer's own refusal, mapped the
        // x86 way (serialize error → BufferTooSmall), before any debit.
        let charged_before = budget.charged.get();
        assert_eq!(
            dp.send_udp_datagram(
                Ipv4Address::LOCALHOST, 49152, Ipv4Address::LOCALHOST, 0, b"x",
                &mut station, &mut loopback, &ticks, &caps, &budget, None,
            ),
            Err(NetError::BufferTooSmall)
        );
        assert_eq!(budget.charged.get(), charged_before, "the refused sends spent nothing");
        assert_eq!(loopback.packets_transmitted, 1, "only the 1016-byte send reached a device");
    }

    // --------------------------------------------------------------------------------
    // Poll budget, drain order, and backpressure
    // --------------------------------------------------------------------------------

    /// The poll stops at [`MAX_POLL_BUDGET`] frames, the loopback queue drains
    /// before the station device, and a station-side frame addressed to the
    /// loopback MAC is dropped by the L2 filter (the station's local MAC is
    /// its own, not the loopback's).
    #[test]
    fn the_poll_budget_stops_at_max_poll_frames_and_the_loopback_drains_first() {
        let ticks = FakeTicks::new(50_000);
        let mut dp = UdpDatapath::new(config());
        let mut sockets = SocketTable::new();

        // (a) The budget: an endless station feeds forever; the poll returns
        //     exactly MAX_POLL_BUDGET.
        {
            let mut endless = endless_nic();
            let mut loopback = LoopbackDevice::new();
            let processed = dp.poll_network_interface(&mut endless, &mut loopback, &mut sockets, &ticks);
            assert_eq!(processed, MAX_POLL_BUDGET);
            assert_eq!(dp.drop_stats().non_ipv4_ethertype, MAX_POLL_BUDGET as u64);
        }

        // (b) Drain order + L2 filtering: a loopback frame and a station frame
        //     both process; a station frame aimed at the loopback MAC drops.
        {
            let id_a = bind_socket(&mut sockets, 1, 46000);
            let id_b = bind_socket(&mut sockets, 2, 46001);
            let mut station = FakeNic::new(STATION_MAC);
            let mut loopback = LoopbackDevice::new();
            let mut buf = [0u8; 1514];

            let n = build_udp_frame(
                LOOPBACK_MAC, PEER_MAC, PEER, 1, HOST, 46000, b"lb", false, &mut buf,
            );
            loopback.transmit(&buf[..n]).unwrap();
            let n = build_udp_frame(
                STATION_MAC, PEER_MAC, PEER, 2, HOST, 46001, b"nic", false, &mut buf,
            );
            station.serve(&buf[..n]);
            // A station frame addressed to the LOOPBACK mac: the station's L2
            // filter compares against the station MAC, so this drops.
            let n = build_udp_frame(
                LOOPBACK_MAC, PEER_MAC, PEER, 3, HOST, 46000, b"wrong-l2", false, &mut buf,
            );
            station.serve(&buf[..n]);

            let processed = dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
            assert_eq!(processed, 3, "loopback frame, station frame, and the L2-dropped frame all processed");
            assert_eq!(sockets.get(id_a).unwrap().rx_count, 1, "the loopback frame delivered");
            assert_eq!(sockets.get(id_b).unwrap().rx_count, 1, "the station frame delivered");
            assert_eq!(dp.drop_stats().port_conn_mismatch, 1, "ethernet_dst_mac_mismatch");
        }

        // (c) Backpressure: a station receive error of QueueFull is counted and
        //     ends the poll; a NoPacketAvailable station ends it silently.
        {
            let mut station = FakeNic::new(STATION_MAC);
            station.rx_error = Some(NetError::QueueFull);
            let mut loopback = LoopbackDevice::new();
            let mut sockets2 = SocketTable::new();
            let processed = dp.poll_network_interface(&mut station, &mut loopback, &mut sockets2, &ticks);
            assert_eq!(processed, 0);
            assert_eq!(dp.drop_stats().rx_backpressure, 1, "rx_ring_backpressure");

            station.rx_error = Some(NetError::NoPacketAvailable);
            let before = dp.drop_stats().rx_backpressure;
            let processed = dp.poll_network_interface(&mut station, &mut loopback, &mut sockets2, &ticks);
            assert_eq!(processed, 0);
            assert_eq!(dp.drop_stats().rx_backpressure, before, "an idle device is not backpressure");
        }
    }

    // --------------------------------------------------------------------------------
    // Named omissions: TCP and IPv6 frames are refused, not demultiplexed
    // --------------------------------------------------------------------------------

    /// A TCP segment and an IPv6 frame reach the core datapath and are refused
    /// with the named not-ported reasons — the core has no TCP and no IPv6,
    /// and it says so through the drop counters instead of silently treating
    /// them as unknown. The x86 originals these replace live at
    /// `kernel/src/net/mod.rs:813-956` (TCP) and :979-1275 (IPv6).
    #[test]
    fn tcp_and_ipv6_frames_are_refused_with_named_not_ported_reasons() {
        let ticks = FakeTicks::new(60_000);
        let mut dp = UdpDatapath::new(config());
        let mut sockets = SocketTable::new();
        let mut station = FakeNic::new(STATION_MAC);
        let mut loopback = LoopbackDevice::new();
        let mut buf = [0u8; 1514];

        // (a) An IPv4 packet carrying a TCP payload number.
        {
            let mut udp_buf = [0u8; 64]; // placeholder segment bytes
            udp_buf[..8].fill(0);
            let mut ip_buf = [0u8; 128];
            let ip_len = Ipv4Packet::serialize(PEER, HOST, IpProtocol::Tcp, 64, &udp_buf[..8], &mut ip_buf).unwrap();
            let frame = EthernetFrame {
                dst_mac: STATION_MAC,
                src_mac: PEER_MAC,
                ethertype: EtherType::Ipv4,
                payload: &ip_buf[..ip_len],
            };
            let n = frame.serialize(&mut buf).unwrap();
            station.serve(&buf[..n]);
            dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
            assert_eq!(dp.drop_stats().unknown_l4_protocol, 1, "tcp_demux_not_ported_to_core");
        }

        // (b) An IPv6/ICMPv6 frame.
        {
            let mut ip6_buf = [0u8; 128];
            // A minimal well-formed-looking IPv6 header: version 6, next header 58.
            ip6_buf[0] = 0x60;
            ip6_buf[6] = 58;
            let frame = EthernetFrame {
                dst_mac: STATION_MAC,
                src_mac: PEER_MAC,
                ethertype: EtherType::Ipv6,
                payload: &ip6_buf[..64],
            };
            let n = frame.serialize(&mut buf).unwrap();
            station.serve(&buf[..n]);
            dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
            assert_eq!(dp.drop_stats().non_ipv4_ethertype, 1, "ipv6_demux_not_ported_to_core");
        }
    }

    /// The remaining receive-side refusals, each with the x86 drop kind the
    /// original records: destination mismatch, unsupported IP protocol, IPv4
    /// fragment, malformed Ethernet frame — and the six-counter accounting the
    /// x86 `test_net_drop_stats_accounting` (:1996-2020) pins.
    #[test]
    fn receive_side_refusals_count_under_the_x86_drop_kinds() {
        let ticks = FakeTicks::new(70_000);
        let mut dp = UdpDatapath::new(config());
        let mut sockets = SocketTable::new();
        let mut loopback = LoopbackDevice::new();
        let mut buf = [0u8; 1514];

        // (a) Destination mismatch: the IP destination is none of host/broadcast/loopback.
        let n = build_udp_frame(LOOPBACK_MAC, PEER_MAC, PEER, 1, FOREIGN, 43000, b"x", false, &mut buf);
        loopback.transmit(&buf[..n]).unwrap();

        // (b) Unsupported IP protocol (GRE).
        {
            let mut ip_buf = [0u8; 128];
            let ip_len = Ipv4Packet::serialize(PEER, HOST, IpProtocol::Unknown(47), 64, b"gre", &mut ip_buf).unwrap();
            let frame = EthernetFrame {
                dst_mac: LOOPBACK_MAC,
                src_mac: PEER_MAC,
                ethertype: EtherType::Ipv4,
                payload: &ip_buf[..ip_len],
            };
            let n = frame.serialize(&mut buf).unwrap();
            loopback.transmit(&buf[..n]).unwrap();
        }

        // (c) IPv4 fragment: the MF bit, with the header checksum repaired so
        //     the x86 fragment PRE-CHECK (not the parser) is what fires.
        {
            let mut ip_buf = [0u8; 128];
            let ip_len = Ipv4Packet::serialize(PEER, HOST, IpProtocol::Udp, 64, b"frag", &mut ip_buf).unwrap();
            ip_buf[6] |= 0x20; // MF
            ip_buf[10..12].copy_from_slice(&[0, 0]);
            let csum = calculate_ipv4_checksum(&ip_buf[..20]);
            ip_buf[10..12].copy_from_slice(&csum.to_be_bytes());
            let frame = EthernetFrame {
                dst_mac: LOOPBACK_MAC,
                src_mac: PEER_MAC,
                ethertype: EtherType::Ipv4,
                payload: &ip_buf[..ip_len],
            };
            let n = frame.serialize(&mut buf).unwrap();
            loopback.transmit(&buf[..n]).unwrap();
        }

        // (d) Malformed Ethernet frame: too short to parse.
        loopback.transmit(&[0u8; 10]).unwrap();

        let mut station = FakeNic::new(STATION_MAC);
        let processed = dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
        assert_eq!(processed, 4);
        // (a) ipv4_destination_mismatch → UnknownL4Protocol via log_net_drop's
        //     fall-through; (b) unsupported_ip_protocol → UnknownL4Protocol;
        // (c) fragment → Ipv4Fragment; (d) malformed → MalformedChecksumOrLength.
        assert_eq!(
            dp.drop_stats().snapshot(),
            (0, 1, 2, 0, 0, 1),
            "each refusal lands under the x86 drop kind"
        );

        // (e) Backpressure on the station side completes the sixth counter.
        station.rx_error = Some(NetError::QueueFull);
        let processed = dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
        assert_eq!(processed, 0);
        assert_eq!(dp.drop_stats().snapshot(), (0, 1, 2, 0, 1, 1));
    }

    // --------------------------------------------------------------------------------
    // Prefix / gateway rules and the transmit seam
    // --------------------------------------------------------------------------------

    /// The x86 `off_link_destination_is_handed_to_the_router` scenario
    /// (:1638-1654) against a config, plus the proof that the prefix rule
    /// follows the CONFIGURED host, not a hardcoded x86 address — and that
    /// the named x86 SLIRP constructor carries the documented addresses.
    #[test]
    fn next_hop_and_local_link_follow_the_configured_prefix() {
        let dp = UdpDatapath::new(config());
        assert!(dp.is_on_local_link(GW));
        assert!(dp.is_on_local_link(HOST));
        assert!(!dp.is_on_local_link(Ipv4Address::new(172, 67, 162, 196)));
        assert_eq!(dp.next_hop_for(Ipv4Address::new(172, 67, 162, 196)), GW);
        // A peer on the same prefix is still asked about by name.
        assert_eq!(dp.next_hop_for(PEER), PEER);

        // A different platform's addressing: the rule follows the config.
        let other = UdpDatapath::new(DatapathConfig::new(
            Ipv4Address([192, 168, 4, 1]),
            Ipv4Address([192, 168, 4, 254]),
        ));
        assert!(other.is_on_local_link(Ipv4Address([192, 168, 4, 99])));
        assert!(!other.is_on_local_link(HOST));
        assert_eq!(other.next_hop_for(HOST), Ipv4Address([192, 168, 4, 254]));

        // The named x86 platform default carries exactly the x86 constants.
        let qemu = DatapathConfig::x86_qemu_slirp();
        assert_eq!(qemu.host_ip, Ipv4Address([10, 0, 2, 15]));
        assert_eq!(qemu.gateway_ip, Ipv4Address([10, 0, 2, 2]));
    }

    /// The configured host address is the ARP identity on the wire: with a
    /// non-x86 config, the who-has still names the CONFIGURED host as sender
    /// and the CONFIGURED gateway as target.
    #[test]
    fn the_configured_addresses_are_the_arp_identity_on_the_wire() {
        let ticks = FakeTicks::new(80_000);
        let host = Ipv4Address([192, 168, 7, 5]);
        let gateway = Ipv4Address([192, 168, 7, 254]);
        let mut dp = UdpDatapath::new(DatapathConfig::new(host, gateway));
        let mut sockets = SocketTable::new();
        let mut station = FakeNic::new(STATION_MAC);
        let mut loopback = LoopbackDevice::new();
        let caps = SendGate::allow_all();
        let budget = Budget::new();

        assert_eq!(
            dp.send_udp_datagram(
                host, 49152, Ipv4Address([1, 1, 1, 1]), 53, b"x",
                &mut station, &mut loopback, &ticks, &caps, &budget, None,
            ),
            Err(NetError::NoPacketAvailable)
        );
        let req = parse_arp_capture(&station.tx[0]);
        assert_eq!(req.sender_ip, host, "the ARP sender is the configured host");
        assert_eq!(req.target_ip, gateway, "the off-link peer is handed to the configured gateway");
        assert_eq!(req.sender_mac, STATION_MAC, "the ARP sender MAC is the station device's");

        // And the IP source of a transmitted frame is the configured host.
        // (Resolve the gateway first with a correlated reply.)
        let mut buf = [0u8; 1514];
        let n = build_arp_frame(
            STATION_MAC,
            MacAddress([0x02, 0x00, 0x00, 0x00, 0x07, 0xfe]),
            &arp_reply(MacAddress([0x02, 0x00, 0x00, 0x00, 0x07, 0xfe]), gateway, STATION_MAC, host),
            &mut buf,
        );
        station.serve(&buf[..n]);
        dp.poll_network_interface(&mut station, &mut loopback, &mut sockets, &ticks);
        dp.send_udp_datagram(
            host, 49152, Ipv4Address([1, 1, 1, 1]), 53, b"y",
            &mut station, &mut loopback, &ticks, &caps, &budget, None,
        )
        .expect("the resolved send succeeds");
        let data = parse_capture(&station.tx.last().unwrap());
        let ip = Ipv4Packet::parse(data.payload).unwrap();
        assert_eq!(ip.src, host);
        assert_eq!(ip.dst, Ipv4Address([1, 1, 1, 1]));
    }

    /// `transmit_frame` routes loopback destinations to the kernel loopback
    /// queue and everything else to the station device — including the
    /// ring-full refusal, which surfaces from the loopback queue and leaves
    /// the station untouched.
    #[test]
    fn transmit_frame_routes_loopback_away_from_the_station_device() {
        let mut dp = UdpDatapath::new(config());
        let mut station = FakeNic::new(STATION_MAC);
        let mut loopback = LoopbackDevice::new();
        let frame = [0x5Au8; 64];

        dp.transmit_frame(Ipv4Address::LOCALHOST, &frame, &mut station, &mut loopback).unwrap();
        assert_eq!(loopback.packets_transmitted, 1);
        assert!(station.tx.is_empty());

        dp.transmit_frame(PEER, &frame, &mut station, &mut loopback).unwrap();
        assert_eq!(station.tx.len(), 1);
        assert_eq!(loopback.packets_transmitted, 1, "the off-link frame did not touch the loopback queue");

        // Saturate the loopback ring: the ninth loopback frame is refused and
        // the station is never consulted for it.
        for _ in 0..super::super::device::LOOPBACK_RING_SLOTS - 1 {
            dp.transmit_frame(Ipv4Address::LOCALHOST, &frame, &mut station, &mut loopback).unwrap();
        }
        assert_eq!(
            dp.transmit_frame(Ipv4Address::LOCALHOST, &frame, &mut station, &mut loopback),
            Err(NetError::QueueFull)
        );
        assert_eq!(station.tx.len(), 1, "the refused loopback frame never reached the station");
    }
}
