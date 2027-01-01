#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Userspace network service contracts."""
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]

def must(text, needle, label):
    assert needle in text, f"missing {label}: {needle}"

def must_absent(text, needle, label):
    assert needle not in text, f"{label} (found {needle!r})"

def check_arch():
    # G-1 step 3 + increments 1d/1e/1f of the networking arch-parity
    # increment: the AArch64 and RISC-V kernels bind the shared kernel-core
    # net module (kernel-aarch64/kernel-core/src/net) for the socket-table
    # subset, and since increment 1d AArch64 additionally binds the UDP
    # datapath (the virtio-net station, the UdpDatapath, and live 22/93/95
    # arms); since increment 1e RISC-V binds the same datapath (the station
    # discovered by the storage.rs scan pattern, the rdtime tick source
    # converted through the FDT timebase-frequency, and the same live 22/93/95
    # arms); since increment 1f x86_64 binds the same module for its UDP
    # subset (21/22/23/93/95/96 over the E1000-backed station in
    # kernel/src/net_bind.rs — the native poll stays the sole device drainer
    # and taps the core-owned frames), while TCP/DNS (94/97-100) stay native
    # on x86. PLATFORM TRUTH: on ALL THREE ports inbound UDP delivery is
    # functional end-to-end (proven by tests/verify_aarch64_virtio_net.py,
    # tests/verify_riscv_virtio_net.py and
    # tests/verify_x86_e1000_core_datapath.py); the send path is live but no
    # app sends. BOTH arches still refuse TCP/DNS (94/97-100) by name — no
    # TCP, no DNS anywhere on the arch ports; x86 keeps them wired natively.
    # What must hold on every boot: the wired handlers exist over the shared
    # SocketTable, each arch's unported surface is a NAMED -38 refusal, netd
    # is minted its grants by the supervisor alone, and the old spawn-die
    # narrative is history. The full wiring is pinned by
    # tests/test_arch_network_parity_contract.py; these needles are the
    # service-level view (netd's own calls are the arch-independent needles
    # above).
    for rel in ("kernel-aarch64/src/syscall.rs", "kernel-riscv64/src/syscall.rs"):
        src = (ROOT / rel).read_text(encoding="utf-8")
        must(src, "pub const SYS_NET_SOCKET: ", "net socket syscall constant")
        must(src, "pub const SYS_NET_RECVFROM: ", "net recv syscall constant")
        must(src, "pub const SYS_NET_CLOSE_SOCKET: ", "net close syscall constant")
        must(src, "SYS_NET_SOCKET =>", "wired NetSocket arm")
        must(src, "SYS_NET_RECVFROM =>", "wired NetRecvFrom arm")
        must(src, "SYS_NET_CLOSE_SOCKET =>", "wired NetCloseSocket arm")
        must(src, "create_socket(", "socket-table create binding")
        must(src, "recv_owned(", "socket-table owner-checked receive binding")
        must(src, "close_owned(", "socket-table owner-checked close binding")
        must(src, "NET_SOCKET_TABLE", "kernel-core socket table singleton")
        must(src, "map_net_error", "arch-native errno mapping")
        # The unported surface is refused BY NAME, not left to the catch-all.
        must(src, "SYS_TCP_CLOSE => -38,", "named -38 refusal arm")
        must(src, "socket.rs:11-16", "refusal cites the core socket boundary")
    # Per-arch boundary statements inside the refusal comment. AArch64 since
    # increment 1d and RISC-V since increment 1e: the datapath numbers have
    # live arms, the refusal set is TCP/DNS only, and the datapath numbers
    # left the refusal arm.
    aarch = (ROOT / "kernel-aarch64/src/syscall.rs").read_text(encoding="utf-8")
    must(aarch, "SYS_NET_SENDTO =>", "AArch64 live NetSendTo arm")
    must(aarch, "SYS_NETWORK_POLL =>", "AArch64 live NetworkPoll arm")
    must(aarch, "SYS_NET_SEND_SOCKET =>", "AArch64 live NetSendSocket arm")
    must(aarch, "datapath.rs", "AArch64 refusal cites the core datapath boundary")
    must(aarch, "21/22/23/93/95/96 are live; TCP/DNS pending",
         "AArch64 refusal states the live set")
    riscv = (ROOT / "kernel-riscv64/src/syscall.rs").read_text(encoding="utf-8")
    must(riscv, "SYS_NET_SENDTO =>", "RISC-V live NetSendTo arm")
    must(riscv, "SYS_NETWORK_POLL =>", "RISC-V live NetworkPoll arm")
    must(riscv, "SYS_NET_SEND_SOCKET =>", "RISC-V live NetSendSocket arm")
    must(riscv, "datapath.rs", "RISC-V refusal cites the core datapath boundary")
    must(riscv, "21/22/23/93/95/96 are live; TCP/DNS pending",
         "RISC-V refusal states the live set")
    # netd grants (supervisor-only; raws 12/13/14 never reach an application).
    for rel in ("kernel-aarch64/src/services.rs", "kernel-riscv64/src/services.rs"):
        svc = (ROOT / rel).read_text(encoding="utf-8")
        must(svc, "if id == 4 {", "netd grant branch")
        must(svc, "CapabilityType::NetworkSocket", "netd NetworkSocket grant")
        must(svc, "CapabilityType::NetworkSend", "netd NetworkSend grant")
        must(svc, "CapabilityType::NetworkReceive", "netd NetworkReceive grant")
        # The rapid-exit narrative is past tense: the condition that once made
        # netd spawn-die (no NetSocket on arch by design) is gone; the
        # throttle itself stays — it is correct for real crash loops.
        must_absent(svc, "no NetSocket exists on arch by design",
                    "rapid-exit comment must be past tense")
        must(svc, "wired the socket-table", "rapid-exit comment records the history")
    # The raw resolution both arches answer CapLookup/CapHandleLookup through.
    for rel in ("kernel-aarch64/src/capability.rs", "kernel-riscv64/src/capability.rs"):
        src = (ROOT / rel).read_text(encoding="utf-8")
        must(src, "12 => Some(CapabilityType::NetworkSocket)", "raw 12 resolution")
        must(src, "13 => Some(CapabilityType::NetworkSend)", "raw 13 resolution")
        must(src, "14 => Some(CapabilityType::NetworkReceive)", "raw 14 resolution")

def main():
    svc = (ROOT / "userspace/system-service/src/lib.rs").read_text(encoding="utf-8")
    bin_ = (ROOT / "userspace/system-service/src/bin/netd.rs").read_text(encoding="utf-8")
    sdk = (ROOT / "sdk/rust/interos-std/src/lib.rs").read_text(encoding="utf-8")
    syscall = (ROOT / "kernel/src/syscall/mod.rs").read_text(encoding="utf-8")
    user = (ROOT / "kernel/src/task/user.rs").read_text(encoding="utf-8")

    for needle in (
        "pub fn run_network() -> !",
        "std::net_socket(4242)",
        "std::network_poll()",
        "std::net_recvfrom(socket",
        "std::EVENT_NETWORK_PACKET",
    ):
        must(svc, needle, needle)

    # A loopback self-send is not network traffic. netd previously transmitted
    # to its own bound socket, read the same datagram back out of the loopback
    # ring and logged it as an externally received packet. The kernel now binds
    # a real E1000 NIC (ENABLE_E1000_BINDING is enabled after the descriptor DMA
    # mapping was verified), but that changes only the physical backend, not the
    # netd honesty contract: the assertions below still require that no such
    # self-send exists and that netd never claims an external arrival it did not
    # actually receive from the device.
    must_absent(svc, "net_send_socket(socket, [127, 0, 0, 1], 4242",
                "netd must not transmit to its own loopback socket")
    must_absent(svc, "External UDP packet",
                "netd must not report loopback traffic as external")
    # The drain report states only what the receive path measures. The old
    # wording claimed "loopback datapath" and "no network device is attached"
    # - both unverifiable from a byte count, and both FALSE with the E1000
    # binding enabled (the journeys above deliver to port 4242 THROUGH the
    # attached device). netd holds no MemoryHeap, so the report renders into
    # a stack LogLine rather than format! (an allocating report line aborts
    # the daemon - the storaged trust reports prove it).
    must(svc, "the receive path carries no source attribution",
         "netd drain report states the measurement, not an attribution")
    must_absent(svc, "no network device is attached",
                "netd must not deny an attached device it cannot see through")
    must_absent(svc, "loopback datapath drained",
                "the loopback-era drain claim must not return")
    must(bin_, "interos_system_service::run_network()", "netd entrypoint")
    must(sdk, "NetworkPoll = 93", "network poll syscall ABI")
    must(sdk, "pub fn network_poll()", "network poll SDK")
    must(sdk, "DnsResolve = 99", "DNS resolver syscall ABI")
    must(sdk, "pub fn dns_resolve(", "DNS resolver SDK")
    must(sdk, "pub fn net_send_socket(", "socket-bound send SDK")
    must(sdk, "NetCloseSocket = 96", "socket close syscall ABI")
    must(sdk, "pub fn net_close_socket(", "socket close SDK")
    must(sdk, "TcpConnect = 94", "TCP connect syscall ABI")
    must(sdk, "pub fn tcp_connect(", "TCP connect SDK")
    must(sdk, "pub fn tcp_send(", "TCP send SDK")
    must(sdk, "pub fn tcp_recv(", "TCP receive SDK")
    must(sdk, "TcpClose = 100", "TCP close syscall ABI")
    must(sdk, "pub fn tcp_close(", "TCP close SDK")
    must(syscall, "pub fn sys_network_poll()", "kernel network poll")
    must(syscall, "sock.owner_task_id != current_id.0 as u32", "socket owner isolation")
    must(syscall, "pub fn sys_net_send_socket(", "socket-bound send kernel API")
    must(syscall, "pub fn sys_net_close_socket(", "socket close kernel API")
    must(syscall, "release_owner", "task socket cleanup")
    must(syscall, "TCP_TABLE.lock().release_owner(owner)", "task TCP connection cleanup")
    must(syscall, "copy_from_user(&mut payload[..len]", "network payload user validation")
    must(syscall, "Ipv4Address::LOCALHOST", "loopback source selection")
    must(syscall, "DEFAULT_HOST_IP", "non-loopback source selection")
    must(syscall, "pub fn sys_tcp_connect(", "TCP connect kernel API")
    must(syscall, "pub fn sys_tcp_send(", "TCP send kernel API")
    must(syscall, "pub fn sys_tcp_recv(", "TCP receive kernel API")
    must(syscall, "pub fn sys_tcp_close(", "TCP close kernel API")
    must(syscall, "conn.state != crate::net::TcpState::Established && conn.state != crate::net::TcpState::CloseWait", "TCP close accepts passive-close state")
    must(syscall, "rollback_fin(connection_id)", "TCP FIN rollback on transmit failure")
    must(syscall, "100 =>", "TCP close dispatcher")
    must(syscall, "crate::net::transmit_tcp_segment_with_window(", "TCP FIN transmission")
    assert "crate::net::crate::net::transmit_tcp_segment" not in syscall, "TCP close must use the canonical network transport path"
    must(syscall, "97 =>", "TCP send dispatcher")
    must(syscall, "98 =>", "TCP receive dispatcher")
    must(syscall, "94 => match sys_tcp_connect", "TCP connect dispatcher")
    must(syscall, "93 => { match sys_network_poll()", "network poll dispatcher")
    must(syscall, "99 =>", "DNS resolver dispatcher")
    must(syscall, "pub fn sys_dns_resolve(", "runtime DNS resolver")
    must(syscall, "crate::net::DNS_RESOLVER.lock()", "persistent DNS resolver state integration")
    must(syscall, "fn send_dns_datagram_with_arp_retry(", "DNS ARP-aware transmission helper")
    must(syscall, "NetError::NoPacketAvailable", "DNS ARP retry classification")
    must(syscall, "DNS_SERVER", "DNS server integration")
    must(syscall, "resolver.build_query(query_id, &mut packet)", "DNS retry query rebuild")
    must(syscall, "match resolver.retry_query(query_id, current_tick)", "DNS retry deadline and bounded retry gate")
    must(syscall, "if exhausted {", "DNS retry exhaustion gate")
    must(user, "CapabilityType::NetworkSend", "netd TX capability")
    must(user, "CapabilityType::NetworkReceive", "netd RX capability")
    # --- x86_64 UDP family over the kernel-core binding (G-1 increment 1f) ---
    #
    # The needles above that concern the UDP family keep their shape: the
    # handlers, the dispatcher arms, the owner-isolation check, the payload
    # marshalling and the source-address rules are the native ones verbatim —
    # only the tables and the datapath they operate on moved to the shared
    # kernel-core module. What is NEW since 1f, pinned here: the UDP handlers
    # route through the binding; the binding constructs the core SocketTable +
    # UdpDatapath on the E1000 station with the REAL x86 seams (quota, budget,
    # TRNG entropy, live resolver state — x86 has the machinery the sibling
    # ports declare absent); the native poll stays the sole device drainer and
    # taps the core-owned frames; and task exit releases the core table at
    # both exit paths. TCP/DNS/IPv6 needles below are untouched: that surface
    # stays native.
    net_bind = (ROOT / "kernel/src/net_bind.rs").read_text(encoding="utf-8")
    pci = (ROOT / "kernel/src/drivers/pci.rs").read_text(encoding="utf-8")
    net_x86 = (ROOT / "kernel/src/net/mod.rs").read_text(encoding="utf-8")
    must(syscall, "crate::net_bind::create_socket(", "21 routes through the core binding")
    must(syscall, "crate::net_bind::send_datagram(", "22/95 route through the core binding")
    must(syscall, "crate::net_bind::NET_SOCKET_TABLE", "23/95/96 operate the core socket table")
    must(syscall, "crate::net_bind::poll_datapath()", "93 runs the core datapath half")
    must(syscall, "crate::net_bind::release_task_sockets(id)", "task exit releases the core table")
    must(net_bind, "CoreSocketTable::new()", "the binding owns the kernel-core SocketTable")
    must(net_bind, "UdpDatapath::new(", "the binding constructs the core datapath")
    must(net_bind, "DatapathConfig::x86_qemu_slirp()", "the named x86 QEMU user-net configuration")
    must(net_bind, "get_system_ticks", "the tick source is the x86 system tick (1 kHz ms)")
    must(net_bind, "E1000Station", "the E1000 station adapter")
    must(net_bind, "NETWORK_DEVICE", "the adapter rides the x86 device seam (one E1000 owner)")
    must(net_bind, "reserve_network_socket(", "the real per-process socket quota")
    must(net_bind, "consume_background_network(", "the real per-process byte budget")
    must(net_bind, "net_entropy_u64", "the real TRNG entropy seam")
    must(net_bind, "DNS_RESOLVER", "the live resolver-state seam (99 is native on x86)")
    must(net_bind, "NetError::DeviceDown", "fail-closed with no station, never a fabricated one")
    assert "UnlimitedSocketQuota" not in net_bind, (
        "x86 presents real accounting — the siblings' declared absence must not appear here"
    )
    assert "UnlimitedNetworkBudget" not in net_bind, (
        "x86 presents real accounting — the siblings' declared absence must not appear here"
    )
    must(net_x86, "crate::net_bind::handoff_frame(&rx_buf[..len])", "the native poll taps the core-owned frames")
    must(net_x86, "crate::net_bind::station_bound()", "the tap gates on the station")
    must(net_x86, "crate::net_bind::release_task_sockets(task_id)", "the deferred task-exit path releases the core table")
    must(pci, "net_bind::bind_station(", "the station is bound from the PCI attach path")
    must(pci, "attach_e1000(nic)", "the E1000 attach stays the single driver hand-off")
    tcp = (ROOT / "kernel/src/net/tcp.rs").read_text(encoding="utf-8")
    dns = (ROOT / "kernel/src/net/dns.rs").read_text(encoding="utf-8")
    net = (ROOT / "kernel/src/net/mod.rs").read_text(encoding="utf-8")
    must(tcp, "serialize_with_checksum", "TCP checksum serialization")
    must(tcp, "pub fn seq_lt", "TCP wrapping sequence comparison")
    must(tcp, "pub fn seq_gt", "TCP wrapping ACK comparison")
    must(tcp, "seq_gt(segment.ack, snd_nxt)", "wrap-safe ACK validation")
    sock = (ROOT / "kernel/src/net/socket.rs").read_text(encoding="utf-8")
    must(sock, "pub fn accept_rx_segment", "in-order TCP receive validation")
    must(sock, "seq != conn.recv_seq", "TCP sequence enforcement")
    must(net, "valid_syn_ack(&segment, conn.send_seq.wrapping_add(1))", "SYN-ACK acknowledgement validation")
    must(tcp, "tcp_checksum", "TCP pseudo-header checksum")
    must(tcp, "SynReceived", "TCP state machine")
    must(tcp, "segment.flags == (SYN | ACK)", "TCP SYN-ACK integration")
    must(net, "poll_tcp_retransmissions", "TCP retransmission scheduler")
    must(net, "lookup_at(next_hop, now)", "bounded ARP cache lookup")
    must(net, "fn next_hop_for(dst_ip: Ipv4Address) -> Ipv4Address", "router is the next hop off the local link")
    must(net, "if is_on_local_link(dst_ip) { dst_ip } else { GATEWAY_IP }", "on-link peers are still resolved by their own address")
    must(net, "let now = crate::interrupts::get_system_ticks();", "ARP cache lookup timestamp")
    must(net, "ARP_REQUEST_RETRY_TICKS", "bounded ARP request retry interval")
    must(net, "ARP_REQUESTS.lock()", "ARP request state tracking")
    must(net, "requested_at", "ARP request timestamp tracking")
    must(net, "saturating_sub(entry.requested_at)", "ARP request retry deadline")
    must(net, "entry.valid = false", "ARP request state cleanup")

    must(net, "insert_at(arp_pkt.sender_ip, arp_pkt.sender_mac", "bounded ARP cache refresh")
    must((ROOT / "kernel/src/net/arp.rs").read_text(encoding="utf-8"), "ARP_CACHE_TICKS", "ARP cache aging")
    must(net, "acknowledge_tx", "TCP acknowledgement retirement")
    must(net, "transmit_tcp_payload(", "kernel-internal TCP retransmission path")
    must(net, "transmit_tcp_syn(", "kernel-internal TCP SYN retransmission path")
    must(net, "get_system_ticks()", "TCP retransmission timer source")
    must((ROOT / "kernel/src/interrupts.rs").read_text(encoding="utf-8"), "PIT_BASE_HZ", "PIT clock source")
    must((ROOT / "kernel/src/interrupts.rs").read_text(encoding="utf-8"), "SYSTEM_TICK_HZ: u32 = 1_000", "defined system tick frequency")
    must((ROOT / "kernel/src/interrupts.rs").read_text(encoding="utf-8"), "command.write(0x36u8)", "PIT channel 0 mode configuration")
    must((ROOT / "kernel/src/main.rs").read_text(encoding="utf-8"), "interrupts::init_pit()", "boot-time PIT initialization")
    must(net, "conn.syn_pending = false", "SYN acknowledgement retires retransmission state")
    must(net, "conn.syn_retries = 0", "SYN retry state resets after handshake")
    assert "TCP_TABLE.lock().acknowledge_syn" not in net, "SYN-ACK path must not re-lock TCP_TABLE while its guard is held"
    assert "TCP_TABLE.lock().acknowledge_tx" not in net, "ACK path must not re-lock TCP_TABLE while its guard is held"
    assert "TCP_TABLE.lock().acknowledge_fin" not in net, "FIN ACK path must not re-lock TCP_TABLE while its guard is held"
    must(net, "closing_ack = Some(segment.ack)", "FIN acknowledgement read in the closing states")
    must(net, "table.acknowledge_fin(id, ack)", "FIN acknowledgement retires the closing connection")
    must(net, "segment.flags & 0x04 != 0", "inbound TCP reset detection")
    must(net, "table.abort_by_peer(id)", "reset connection discarded under the table guard")
    must(sock, "pub fn abort_by_peer", "TCP peer reset lifecycle")
    must(sock, "TCP_MAX_RETRIES", "bounded TCP retry count")
    must(sock, "arm_retransmit", "TCP retransmission state")
    must(sock, "arm_fin", "TCP FIN lifecycle")
    must(sock, "due_fin_retransmit", "TCP FIN retransmission")
    must(sock, "due_syn_retransmit", "TCP SYN retransmission")
    must(sock, "conn.state = crate::net::TcpState::Closed", "TCP payload retry exhaustion closes connection")
    must(sock, "conn.tx_len = 0", "TCP payload retry exhaustion clears retransmit buffer")
    must(sock, "payload_retransmit_exhaustion_closes_connection", "TCP payload exhaustion regression test")
    must(dns, "pub fn abort(&mut self, id: u16)", "DNS inflight cancellation")
    must(dns, "DNS query id space exhausted", "DNS transaction ID exhaustion guard")
    must(dns, "query_ids_skip_active_ids_after_wrap", "DNS transaction ID collision regression test")
    must(syscall, "DNS_RESOLVER.lock().abort(query_id)", "DNS failed-query lifecycle cleanup")
    must(sock, "acknowledge_syn", "TCP SYN acknowledgement retirement")
    must(sock, "if local_port == 0 || remote_port == 0", "TCP port validation")
    must(sock, "conn.local_port == local_port", "TCP tuple collision protection")
    must(sock, "conn.remote_ip == remote_ip", "TCP remote tuple matching")
    must(sock, "conn.state != crate::net::TcpState::Closed", "TCP closed-entry reuse")
    must(net, "else { return reaped; }", "TCP reaping accounting preservation")
    must(sock, "pub fn release_owner(&mut self, owner_task_id: u32)", "TCP owner cleanup")
    must(sock, "reserve_network_socket(process)", "TCP per-process socket quota reservation")
    must(sock, "release_network_socket(process)", "TCP per-process socket quota release")
    must(sock, "pub fn reap_closed(&mut self)", "TCP closed-entry reaping")
    must(net, "reap_closed()", "TCP closed-entry network-poll reaping")
    must(net, "transmit_tcp_segment(", "kernel TCP ACK transmission")
    must(dns, "encode_query", "DNS query encoder")
    must(dns, "parse_a_answer", "DNS A-record parser")
    must(dns, "pub struct DnsResolver", "DNS runtime resolver state")
    must(dns, "DNS_RETRY_TICKS", "DNS retry deadline")
    must(dns, "pub fn accept_response", "DNS response integration")
    must(dns, "pub fn poll_timeouts", "DNS timeout handling")
    must(dns, "DnsCacheEntry", "DNS TTL cache")
    check_arch()
    print("userspace network service contract: PASS")

def test_network_service_contract():
    # pytest collection wrapper: this file is also a bare-script contract
    # (run_all_contracts.py executes it directly); the wrapper makes the same
    # assertions collectible under pytest without changing either path.
    main()

if __name__ == "__main__":
    main()
