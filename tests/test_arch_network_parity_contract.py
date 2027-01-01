#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Cross-architecture networking surface (G-1 step 3 + increments 1d, 1e, 1f).

The x86_64 kernel dispatches the full net family (syscalls 21/22/23 and
93-100). Since G-1 increment 1f the x86 UDP subset — 21 (NetSocket), 22
(NetSendTo), 23 (NetRecvFrom), 93 (NetworkPoll), 95 (NetSendSocket) and 96
(NetCloseSocket) — dispatches over the architecture-neutral kernel-core net
module through `kernel/src/net_bind.rs`, on an E1000-backed station bound from
the PCI attach path; the native `kernel/src/net` stack keeps TCP/DNS
(94/97-100), the DNS resolver and the IPv6/NDP surface, and remains the sole
drainer of the devices (tapping the core-owned frames into the binding's
handoff ring). The AArch64 and RISC-V kernels bind the same kernel-core net
module (`kernel-aarch64/kernel-core/src/net`, extracted in G-1 step 1) for the
socket-table subset: 21 (NetSocket), 23 (NetRecvFrom) and 96 (NetCloseSocket)
are live on both, gated on the canonical raws 12/13/14
(`NetworkSocket`/`NetworkSend`/`NetworkReceive`) and minted to the network
service (netd, service id 4) alone.

Since G-1 increment 1d, AArch64 additionally binds the UDP DATAPATH: a
DTB-probed virtio-net station, the kernel-core `UdpDatapath`, and live arms
for 22 (NetSendTo), 93 (NetworkPoll) and 95 (NetSendSocket) — so its named
-38 refusal set shrank to the genuinely-unported TCP/DNS numbers
(94/97/98/99/100). Since G-1 increment 1e, RISC-V binds the same datapath
the same way — a scanned virtio-net station (FDT `virtio,mmio` nodes first,
the documented fixed 8-slot window otherwise, the storage.rs discovery
pattern), the kernel-core `UdpDatapath`, and live 22/93/95 arms — so its
refusal set shrank to the same five TCP/DNS numbers. Both arches now differ
from each other only in the tick source's unit story (aarch64: CNTVCT is
already 1 kHz milliseconds; riscv: rdtime is timebase-frequency and MUST be
converted) and the discovery geometry — never in the surface.

This file pins the wiring so the surface cannot silently regress:

  1. the capability variants and their raw-12/13/14 resolution on both arches
     (riscv64's boot self-test migration included — the fail-closed list is
     the pin, so re-opening a raw is deliberate);
  2. the named syscall constants and the wired arms' capability-gate ordering
     (gate before the socket table; gate before the user copy; the close arm
     consults NO capability — ownership is the authority, x86 parity; since
     1d/1e, the live datapath arms gate before the bound/copy/send, and the
     owner/bound proof precedes the user copy);
  3. the explicit named -38 refusal sets — per arch: TCP/DNS only, on BOTH
     arches since 1e — named refusals so silent catch-all coverage can never
     be mistaken for parity;
  4. the netd grants in both grant builders, the MAX_CAPS headroom
     arithmetic, and the negative pins that the launch path still refuses
     raws 12/13/14 to every application (`manifest_cap_mapping` exclusion +
     `requires_platform_publisher`);
  5. the seam bindings with their declared simplifications (has/authorize
     collapse, Unlimited quotas as declared absences, the entropy sources,
     the truthful resolver state, the 1 kHz-millisecond tick source — on
     riscv the conversion through the FDT timebase-frequency is part of the
     pin) and the arch-native errno mapping;
  6. the boot self-tests that prove deny/allow/foreign-close behaviourally
     (confirmed live in QEMU by tests/verify_aarch64_boot.py /
      tests/verify_riscv_boot.py);
  7. the increment-1d/1e bindings: the aarch64 DTB walk's virtio-net arm and
     the riscv scan's discovery, and both net_bind glues' construction of
     the device, the datapath, the arch tick source, and the explicit QEMU
     user-net configuration;
  8. the increment-1f x86_64 binding: the UDP family (21/22/23/93/95/96) over
     the kernel-core SocketTable + UdpDatapath on an E1000-backed station
     (the adapter over the x86 device seam — never a second driver instance),
     the native poll as sole device drainer with the core-owned-frame tap,
     the REAL capability/quota/entropy/resolver seams (x86 has the machinery
     the siblings declare absent), the task-exit cleanup alignment, and the
     fail-closed DeviceDown with no loopback-as-station fallback.

PLATFORM TRUTH: after increments 1d, 1e and 1f, ALL THREE ports have a live
UDP path — device -> datapath -> socket table -> netd — with inbound delivery
proven end-to-end by tests/verify_aarch64_virtio_net.py,
tests/verify_riscv_virtio_net.py and tests/verify_x86_e1000_core_datapath.py
(host-originated datagram -> SLIRP hostfwd -> NIC RX -> datapath -> netd's
drain log). The send path (22/95) is live over the same device on all three
but no app sends: outbound is QEMU-exercised only via the guest's own ARP
replies. TCP and DNS remain named refusals on the two arch ports; on x86_64
they are NOT refusals — 94/97-100 stay wired over the native stack, alongside
the native DNS resolver and IPv6/NDP surface. Nothing here may be read as
claiming more.
"""

from __future__ import annotations

import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8", errors="replace")


AARCH64_SYSCALL = "kernel-aarch64/src/syscall.rs"
RISCV64_SYSCALL = "kernel-riscv64/src/syscall.rs"
AARCH64_CAPABILITY = "kernel-aarch64/src/capability.rs"
RISCV64_CAPABILITY = "kernel-riscv64/src/capability.rs"
AARCH64_SERVICES = "kernel-aarch64/src/services.rs"
RISCV64_SERVICES = "kernel-riscv64/src/services.rs"
AARCH64_MAIN = "kernel-aarch64/src/main.rs"
RISCV64_MAIN = "kernel-riscv64/src/main.rs"
AARCH64_LAUNCH = "kernel-aarch64/src/package/launch.rs"
AARCH64_RAPP = "kernel-aarch64/src/package/rapp.rs"
RISCV64_RAPP = "kernel-riscv64/src/package/rapp.rs"
AARCH64_NET_BIND = "kernel-aarch64/src/net_bind.rs"
RISCV64_NET_BIND = "kernel-riscv64/src/net_bind.rs"
# The x86_64 binding (G-1 increment 1f): the syscall surface, the binding
# glue, the native stack it shares the devices with, and the PCI attach path
# that binds the station.
X86_SYSCALL = "kernel/src/syscall/mod.rs"
X86_NET_BIND = "kernel/src/net_bind.rs"
X86_NET = "kernel/src/net/mod.rs"
X86_PCI = "kernel/src/drivers/pci.rs"

ARCH_SYSCALLS = (AARCH64_SYSCALL, RISCV64_SYSCALL)
ARCH_CAPABILITIES = (AARCH64_CAPABILITY, RISCV64_CAPABILITY)

# The full net family as the SDK names it (sdk/rust/interos-std/src/lib.rs,
# `SyscallNumber`): name -> number. The wired/refused split is per arch
# (below): since increments 1d (AArch64) and 1e (RISC-V) BOTH arches wire
# 21/22/23/93/95/96 and refuse only the genuinely-unported TCP/DNS numbers.
NET_SYSCALLS = {
    "SYS_NET_SOCKET": 21,
    "SYS_NET_SENDTO": 22,
    "SYS_NET_RECVFROM": 23,
    "SYS_NETWORK_POLL": 93,
    "SYS_TCP_CONNECT": 94,
    "SYS_NET_SEND_SOCKET": 95,
    "SYS_NET_CLOSE_SOCKET": 96,
    "SYS_TCP_SEND": 97,
    "SYS_TCP_RECV": 98,
    "SYS_DNS_RESOLVE": 99,
    "SYS_TCP_CLOSE": 100,
}
# The net family's split, per arch: AArch64 bound the UDP datapath in
# increment 1d (virtio-net station + kernel-core UdpDatapath via the DTB
# walk); RISC-V bound the same datapath in increment 1e (the same device and
# datapath, discovered by the storage.rs scan pattern instead of a DTB
# device walk, with the rdtime tick source converted through the FDT
# timebase-frequency). BOTH arches therefore wire 21/22/23/93/95/96 and
# refuse exactly the genuinely-unported TCP/DNS numbers 94/97/98/99/100.
AARCH64_WIRED_NET_NUMBERS = (21, 22, 23, 93, 95, 96)
AARCH64_REFUSED_NET_NAMES = (
    "SYS_TCP_CONNECT",
    "SYS_TCP_SEND",
    "SYS_TCP_RECV",
    "SYS_DNS_RESOLVE",
    "SYS_TCP_CLOSE",
)
RISCV64_WIRED_NET_NUMBERS = (21, 22, 23, 93, 95, 96)
RISCV64_REFUSED_NET_NAMES = (
    "SYS_TCP_CONNECT",
    "SYS_TCP_SEND",
    "SYS_TCP_RECV",
    "SYS_DNS_RESOLVE",
    "SYS_TCP_CLOSE",
)
NET_CAP_RAWS = ((12, "NetworkSocket"), (13, "NetworkSend"), (14, "NetworkReceive"))


def _region(src: str, start: str, end: str) -> str:
    """Return src[start .. end] (start inclusive, end exclusive), asserting both exist."""
    i = src.find(start)
    assert i != -1, f"start marker not found: {start!r}"
    j = src.find(end, i + len(start))
    assert j != -1, f"end marker not found after: {start!r}"
    return src[i:j]


def _fn_body(src: str, fname: str) -> str:
    """Extract a top-level fn body: from its signature to the first column-0 closing brace."""
    m = re.search(rf"fn {re.escape(fname)}\b[^{{]*\{{(?P<body>.*?)^\}}", src, re.S | re.M)
    assert m, f"function {fname} not found"
    return m.group(0)


# --- 1. capabilities: variants, raw resolution, self-test migration -----------


@pytest.mark.parametrize("path", ARCH_CAPABILITIES)
def test_both_arches_carry_the_net_capability_variants(path):
    """Raw 12/13/14 resolve to the canonical NetworkSocket/NetworkSend/
    NetworkReceive authority on every arch port, so a signed manifest ladder
    or a userspace CapLookup names the same authority everywhere."""
    src = _read(path)
    for _raw, variant in NET_CAP_RAWS:
        assert re.search(rf"^\s*{variant}\s*,\s*$", src, re.M), (
            f"{path}: the capability enum must carry the {variant} variant"
        )
        assert re.search(rf"{_raw}\s*=>\s*Some\(CapabilityType::{variant}\)", src), (
            f"{path}: raw {_raw} must resolve to {variant} (x86_64 canonical numbering)"
        )


def test_riscv64_raw_abi_selftest_pins_net_raw_resolution():
    """The boot self-test is a real-kernel assert: raws 12/13/14 moved from
    the fail-closed list to the resolution list exactly as raws 31 and 41
    did before, so a stale pin cannot survive and neither can a silent
    re-absence."""
    src = _read(RISCV64_CAPABILITY)
    selftest = _fn_body(src, "run_raw_abi_selftest")
    for raw, variant in NET_CAP_RAWS:
        assert (
            f"assert_eq!(CapabilityType::from_raw({raw}), Some(CapabilityType::{variant}));"
            in selftest
        ), f"run_raw_abi_selftest must pin raw {raw} -> {variant}"
    failclosed = re.search(r"for raw in \[(?P<raws>[^\]]*)\]", selftest)
    assert failclosed, "run_raw_abi_selftest must keep an explicit fail-closed raw list"
    raws = [int(tok) for tok in re.findall(r"\d+", failclosed.group("raws"))]
    for raw, _variant in NET_CAP_RAWS:
        assert raw not in raws, f"raw {raw} must have left the fail-closed list"
    # The deferred authorities stay fail-closed, pinned so re-opening is
    # deliberate: raw 33 (x86_64 AgentTask) has no authority to carry on this
    # port (the AI-gate contract pins the same).
    assert 33 in raws, "raw 33 (x86_64 AgentTask) must stay fail-closed on RISC-V"


def test_aarch64_agenttask_raw_stays_fail_closed():
    """Raw 33 is x86_64's canonical AgentTask (docs/APPMCP_SPECIFICATION.md);
    the AArch64 enum carries no such variant, so it fails closed here exactly
    as it does on RISC-V (pinned above): answering `DisplayServer` fabricated
    an authority for every userspace AgentTask CapLookup/CapHandleLookup. The
    AI-gate contract pins the same decision across all three arches."""
    src = _read(AARCH64_CAPABILITY)
    assert not re.search(r"^\s*33\s*=>\s*Some\(", src, re.M), (
        "raw 33 (x86_64 AgentTask) must not resolve to any AArch64 type"
    )
    assert "assert_eq!(CapabilityType::from_raw(33), None);" in src, (
        "the AArch64 host test must pin raw 33 fail-closed"
    )


# --- 2. named constants + wired arms ------------------------------------------


@pytest.mark.parametrize("path", ARCH_SYSCALLS)
def test_both_arches_name_every_net_syscall_number(path):
    """Every one of the 11 SDK net numbers is a NAMED constant on the arch —
    an unnamed gap falling to the -ENOSYS catch-all is what this increment
    removes; a name is what makes the surface auditable."""
    src = _read(path)
    for name, num in NET_SYSCALLS.items():
        assert re.search(rf"pub const {name}: (u64|usize) = {num};", src), (
            f"{path}: {name} = {num} must be a named constant"
        )


def test_aarch64_net_socket_arm_gates_before_the_table():
    src = _read(AARCH64_SYSCALL)
    handler = _region(src, "SYS_NET_SOCKET => {", "SYS_NET_RECVFROM => {")
    # x86 parity (sys_net_socket): NetworkSocket/WRITE first, then the table.
    assert "CapabilityType::NetworkSocket" in handler
    assert "Rights::WRITE" in handler
    assert "-13" in handler
    gate = handler.find("CapabilityType::NetworkSocket")
    table = handler.find("NET_SOCKET_TABLE")
    assert 0 <= gate < table, "the capability gate must run before the socket table"


def test_aarch64_net_recvfrom_arm_gates_before_the_copy():
    src = _read(AARCH64_SYSCALL)
    handler = _region(src, "SYS_NET_RECVFROM => {", "SYS_NET_CLOSE_SOCKET => {")
    assert "CapabilityType::NetworkReceive" in handler
    assert "Rights::READ" in handler
    assert "-13" in handler
    # The 2048-byte marshal bound (x86 parity: the 22/23 dispatch arms).
    assert "NET_PAYLOAD_MAX" in handler
    assert "pub const NET_PAYLOAD_MAX: usize = 2048;" in src
    # Deny-before-copy: the gate precedes the user-buffer write.
    gate = handler.find("CapabilityType::NetworkReceive")
    copy = handler.find("copy_to_user")
    assert 0 <= gate < copy, "the capability gate must run before the user-buffer copy"


@pytest.mark.parametrize("path", ARCH_SYSCALLS)
def test_both_arches_close_arm_enforces_ownership_without_a_capability_gate(path):
    """x86 parity (sys_net_close_socket): the close arm consults NO capability
    — ownership is the authority — and the table enforces the owner identity
    (`close_owned`), returning the quota reservation on success. WHY the
    region ends at the first arm after the close arm: since increments 1d
    (AArch64) and 1e (RISC-V) the live datapath arms (22/93/95) sit between
    the close arm and the rest of the dispatcher, and they DO consult
    capabilities — the region is exactly the close arm, which is the stronger
    and more accurate pin on BOTH arches."""
    src = _read(path)
    handler = _region(src, "SYS_NET_CLOSE_SOCKET => {", "SYS_NET_SENDTO => {")
    assert "close_owned" in handler
    assert "CapabilityType::" not in handler, (
        "the close arm must not imply an authority it cannot spend (probe D.4)"
    )


# --- 3. the explicit named -38 refusal sets ------------------------------------

# RISC-V since increment 1e: the datapath numbers LEFT the refusal set when
# they went live; only the genuinely-unported TCP/DNS numbers remain refused
# (the same five-number shape as AArch64 since 1d).
RISCV64_REFUSAL_ARM_RE = re.compile(
    r"SYS_TCP_CONNECT\s*\|\s*SYS_TCP_SEND\s*\|\s*SYS_TCP_RECV\s*\|\s*"
    r"SYS_DNS_RESOLVE\s*\|\s*SYS_TCP_CLOSE\s*=>\s*-38,"
)
# AArch64 since increment 1d: the datapath numbers LEFT the refusal set when
# they went live; only the genuinely-unported TCP/DNS numbers remain refused.
AARCH64_REFUSAL_ARM_RE = re.compile(
    r"SYS_TCP_CONNECT\s*\|\s*SYS_TCP_SEND\s*\|\s*SYS_TCP_RECV\s*\|\s*"
    r"SYS_DNS_RESOLVE\s*\|\s*SYS_TCP_CLOSE\s*=>\s*-38,"
)


def _assert_refusal_arm_is_bare(arm: str):
    """WHY no capability check in a refusal arm: an authority that cannot be
    spent must not be implied — probing these numbers with or without a
    grant must answer identically (probe D.4)."""
    assert "check(" not in arm and "authorize" not in arm and "CapabilityType" not in arm


def test_aarch64_refuses_only_the_unported_tcp_dns_surface_by_name():
    """Since increment 1d the AArch64 named -38 or-pattern answers exactly
    the five genuinely-unported TCP/DNS numbers (94/97/98/99/100): the
    datapath numbers (22/93/95) left the refusal set when they went live, so
    the pin fires if either direction regresses — a datapath number sneaking
    back into the refusal arm, or a TCP/DNS number silently dropping out of
    it. Named refusals mean silent catch-all coverage can never be mistaken
    for parity."""
    src = _read(AARCH64_SYSCALL)
    m = AARCH64_REFUSAL_ARM_RE.search(src)
    assert m, "kernel-aarch64/src/syscall.rs: the named -38 refusal arm is missing or reshaped"
    arm = m.group(0)
    _assert_refusal_arm_is_bare(arm)
    for name in ("SYS_NET_SENDTO", "SYS_NETWORK_POLL", "SYS_NET_SEND_SOCKET"):
        assert name not in arm, (
            f"{name} went live in increment 1d and must not return to the "
            "refusal or-pattern"
        )
    # And each datapath number has a live arm now.
    for live_arm in ("SYS_NET_SENDTO => {", "SYS_NETWORK_POLL => {", "SYS_NET_SEND_SOCKET => {"):
        assert live_arm in src, f"{live_arm} must be a live dispatch arm"


def test_riscv64_refuses_only_the_unported_tcp_dns_surface_by_name():
    """Since increment 1e the RISC-V named -38 or-pattern answers exactly
    the five genuinely-unported TCP/DNS numbers (94/97/98/99/100): the
    datapath numbers (22/93/95) left the refusal set when they went live, so
    the pin fires if either direction regresses — a datapath number sneaking
    back into the refusal arm, or a TCP/DNS number silently dropping out of
    it. Named refusals mean silent catch-all coverage can never be mistaken
    for parity."""
    src = _read(RISCV64_SYSCALL)
    m = RISCV64_REFUSAL_ARM_RE.search(src)
    assert m, f"{RISCV64_SYSCALL}: the named -38 refusal arm is missing or reshaped"
    arm = m.group(0)
    _assert_refusal_arm_is_bare(arm)
    for name in ("SYS_NET_SENDTO", "SYS_NETWORK_POLL", "SYS_NET_SEND_SOCKET"):
        assert name not in arm, (
            f"{name} went live in increment 1e and must not return to the "
            "refusal or-pattern"
        )
    # And each datapath number has a live arm now.
    for live_arm in ("SYS_NET_SENDTO => {", "SYS_NETWORK_POLL => {", "SYS_NET_SEND_SOCKET => {"):
        assert live_arm in src, f"{live_arm} must be a live dispatch arm"


def test_aarch64_refusal_arm_states_the_live_set_and_its_source_of_truth():
    """The refusal comment must legibly state what IS live since increment 1d
    (syscalls 21/22/23/93/95/96 — socket table AND datapath) and cite the
    kernel-core modules as the source of truth for what remains unported
    (the socket module's TCP boundary and the datapath module's
    deliberately-NOT-extracted list) — the reader of the arm learns the
    boundary without opening the core."""
    src = _read(AARCH64_SYSCALL)
    region = _region(src, "Networking named -ENOSYS refusals", "=> -38,")
    assert "socket.rs:11-16" in region, "the arm must cite the core socket module boundary"
    assert "datapath.rs" in region, (
        "the arm must cite the core datapath module's NOT-extracted boundary"
    )
    assert "21/22/23/93/95/96 are live; TCP/DNS pending" in region, (
        "the arm must state the live set legibly"
    )


def test_riscv64_refusal_arm_states_the_live_set_and_its_source_of_truth():
    """The refusal comment must legibly state what IS live since increment 1e
    (syscalls 21/22/23/93/95/96 — socket table AND datapath) and cite the
    kernel-core modules as the source of truth for what remains unported
    (the socket module's TCP boundary and the datapath module's
    deliberately-NOT-extracted list) — the reader of the arm learns the
    boundary without opening the core."""
    src = _read(RISCV64_SYSCALL)
    region = _region(src, "Networking named -ENOSYS refusals", "=> -38,")
    assert "socket.rs:11-16" in region, "the arm must cite the core socket module boundary"
    assert "datapath.rs" in region, (
        "the arm must cite the core datapath module's NOT-extracted boundary"
    )
    assert "21/22/23/93/95/96 are live; TCP/DNS pending" in region, (
        "the arm must state the live set legibly"
    )


# --- 3b. the increment-1d live datapath arms (gate-before-work ordering) ------


def test_aarch64_net_sendto_arm_gates_before_anything():
    """22 NetSendTo (live since increment 1d): caller identity + the
    NetworkSend/WRITE gate run BEFORE the bound check, the user copy and the
    send — this kernel's deny-before-copy discipline in front of x86's
    dispatch order, which copies first — and the single debit stays inside
    the net layer (x86's WHY: a refused send must never consume byte
    allowance), so the arm never authorizes or debits itself."""
    src = _read(AARCH64_SYSCALL)
    handler = _region(src, "SYS_NET_SENDTO => {", "SYS_NETWORK_POLL => {")
    assert "CapabilityType::NetworkSend" in handler
    assert "Rights::WRITE" in handler
    assert "-13" in handler
    gate = handler.find("CapabilityType::NetworkSend")
    bound = handler.find("NET_PAYLOAD_MAX")
    copy = handler.find("copy_from_user")
    send = handler.find("send_datagram")
    assert 0 <= gate < bound < copy < send, (
        "the gate must run before the bound, the bound before the copy, and "
        "the copy before the send"
    )
    assert "authorize_and_debit" not in handler, (
        "the single debit belongs to the net layer, not the arm"
    )
    assert "49152" in handler, "the fixed source port is the x86 arm's"


def test_aarch64_network_poll_arm_gates_before_the_device():
    """93 NetworkPoll (live since increment 1d): the NetworkReceive/READ
    authority is checked before the datapath is polled — x86 spends one
    invocation of the delegated lease here; this kernel collapses the spend
    to the presence check (the declared step-3 simplification) — and the
    poll itself is the core's bounded-budget `poll_network_interface`."""
    src = _read(AARCH64_SYSCALL)
    handler = _region(src, "SYS_NETWORK_POLL => {", "SYS_NET_SEND_SOCKET => {")
    assert "CapabilityType::NetworkReceive" in handler
    assert "Rights::READ" in handler
    assert "-13" in handler
    gate = handler.find("CapabilityType::NetworkReceive")
    poll = handler.find("poll_datapath")
    assert 0 <= gate < poll, "the gate must run before the device is polled"


def test_aarch64_net_send_socket_arm_gates_proves_owner_then_sends():
    """95 NetSendSocket (live since increment 1d): the NetworkSend/WRITE
    gate, then the socket's owner identity and bound state (the source port
    is the socket's own bound port — x86's socket-owned-port semantics),
    then the copy, then the send with the single debit inside the net layer.
    The owner/bound proof precedes the user copy: no user byte is read for a
    foreign or unbound socket."""
    src = _read(AARCH64_SYSCALL)
    handler = _region(src, "SYS_NET_SEND_SOCKET => {", "SYS_TCP_CONNECT")
    assert "CapabilityType::NetworkSend" in handler
    assert "Rights::WRITE" in handler
    assert "-13" in handler
    gate = handler.find("CapabilityType::NetworkSend")
    owner = handler.find("owner_task_id")
    bound = handler.find("is_bound")
    copy = handler.find("copy_from_user")
    send = handler.find("send_datagram")
    assert 0 <= gate < owner < bound < copy < send, (
        "the gate must run before the owner/bound proof, the proof before "
        "the copy, and the copy before the send"
    )
    assert "authorize_and_debit" not in handler, (
        "the single debit belongs to the net layer, not the arm"
    )


def test_aarch64_dtb_walk_binds_the_virtio_net_station_and_glue():
    """The DTB walk carries the device_id==1 arm (the virtio-net transport
    is probed and activated through the net_bind glue — the probe/activate
    split with the >50 KiB struct moved to its final static address), and
    the glue constructs the real binding: the 1c device driver, the core
    datapath with EXPLICIT-parameter QEMU user-net configuration (the core
    names no silent platform default), the arch timer as the tick source in
    1 kHz-millisecond unit, and the declared-absence byte budget."""
    main_src = _read(AARCH64_MAIN)
    assert "VIRTIO_DEV_NET" in main_src, "the DTB walk must name the net device id"
    assert "net_bind::bind_station" in main_src, (
        "the DTB walk must bind the station through the net_bind glue"
    )
    glue = _read(AARCH64_NET_BIND)
    assert "VirtioNetDevice" in glue, "the glue must bind the 1c device driver"
    assert "UdpDatapath" in glue, "the glue must construct the core datapath"
    assert "poll_network_interface" in glue, "the poll entry must reach the core"
    assert "send_udp_datagram" in glue, "the send entry must reach the core"
    assert "system_ticks_ms" in glue, "the tick source must be the arch timer"
    assert "DatapathConfig::new" in glue, (
        "the configuration must be explicit-parameter construction — the "
        "core deliberately offers no silent platform default"
    )
    assert "UnlimitedNetworkBudget" in glue, (
        "the byte-budget seam must stay the declared absence, never "
        "presented as accounting that ran"
    )


# --- 3c. the increment-1e live datapath arms on RISC-V (same check orders) --


def test_riscv64_net_sendto_arm_gates_before_anything():
    """22 NetSendTo (live since increment 1e): caller identity + the
    NetworkSend/WRITE gate run BEFORE the bound check, the user copy and the
    send — this kernel's deny-before-copy discipline in front of x86's
    dispatch order, which copies first — and the single debit stays inside
    the net layer (x86's WHY: a refused send must never consume byte
    allowance), so the arm never authorizes or debits itself."""
    src = _read(RISCV64_SYSCALL)
    handler = _region(src, "SYS_NET_SENDTO => {", "SYS_NETWORK_POLL => {")
    assert "CapabilityType::NetworkSend" in handler
    assert "Rights::WRITE" in handler
    assert "-13" in handler
    gate = handler.find("CapabilityType::NetworkSend")
    bound = handler.find("NET_PAYLOAD_MAX")
    copy = handler.find("copy_from_user")
    send = handler.find("send_datagram")
    assert 0 <= gate < bound < copy < send, (
        "the gate must run before the bound, the bound before the copy, and "
        "the copy before the send"
    )
    assert "authorize_and_debit" not in handler, (
        "the single debit belongs to the net layer, not the arm"
    )
    assert "49152" in handler, "the fixed source port is the x86 arm's"


def test_riscv64_network_poll_arm_gates_before_the_device():
    """93 NetworkPoll (live since increment 1e): the NetworkReceive/READ
    authority is checked before the datapath is polled — x86 spends one
    invocation of the delegated lease here; this kernel collapses the spend
    to the presence check (the declared step-3 simplification) — and the
    poll itself is the core's bounded-budget `poll_network_interface`."""
    src = _read(RISCV64_SYSCALL)
    handler = _region(src, "SYS_NETWORK_POLL => {", "SYS_NET_SEND_SOCKET => {")
    assert "CapabilityType::NetworkReceive" in handler
    assert "Rights::READ" in handler
    assert "-13" in handler
    gate = handler.find("CapabilityType::NetworkReceive")
    poll = handler.find("poll_datapath")
    assert 0 <= gate < poll, "the gate must run before the device is polled"


def test_riscv64_net_send_socket_arm_gates_proves_owner_then_sends():
    """95 NetSendSocket (live since increment 1e): the NetworkSend/WRITE
    gate, then the socket's owner identity and bound state (the source port
    is the socket's own bound port — x86's socket-owned-port semantics),
    then the copy, then the send with the single debit inside the net layer.
    The owner/bound proof precedes the user copy: no user byte is read for a
    foreign or unbound socket."""
    src = _read(RISCV64_SYSCALL)
    handler = _region(src, "SYS_NET_SEND_SOCKET => {", "SYS_TCP_CONNECT")
    assert "CapabilityType::NetworkSend" in handler
    assert "Rights::WRITE" in handler
    assert "-13" in handler
    gate = handler.find("CapabilityType::NetworkSend")
    owner = handler.find("owner_task_id")
    bound = handler.find("is_bound")
    copy = handler.find("copy_from_user")
    send = handler.find("send_datagram")
    assert 0 <= gate < owner < bound < copy < send, (
        "the gate must run before the owner/bound proof, the proof before "
        "the copy, and the copy before the send"
    )
    assert "authorize_and_debit" not in handler, (
        "the single debit belongs to the net layer, not the arm"
    )


def test_riscv64_boot_scan_binds_the_virtio_net_station_and_glue():
    """The boot path calls the net_bind scan (the storage.rs discovery
    pattern — FDT `virtio,mmio` nodes first, the documented fixed 8-slot
    window otherwise — with register-level identification before any touch),
    and the glue constructs the real binding: the 1c device driver, the core
    datapath with EXPLICIT-parameter QEMU user-net configuration (the core
    names no silent platform default), the rdtime tick source CONVERTED to
    the core's 1 kHz-millisecond unit through the FDT timebase-frequency
    (the conversion is the fidelity property: QEMU virt's rdtime counts at
    10 MHz, not 1 kHz — raw ticks would shrink every ARP window four orders
    of magnitude), and the declared-absence byte budget."""
    main_src = _read(RISCV64_MAIN)
    assert "net_bind::bind_station_scan" in main_src, (
        "the boot path must bind the station through the net_bind scan"
    )
    glue = _read(RISCV64_NET_BIND)
    assert "VirtioNetDevice" in glue, "the glue must bind the 1c device driver"
    assert "VIRTIO_DEV_NET" in glue, (
        "the scan must identify candidates by the net device id before touching them"
    )
    assert "UdpDatapath" in glue, "the glue must construct the core datapath"
    assert "poll_network_interface" in glue, "the poll entry must reach the core"
    assert "send_udp_datagram" in glue, "the send entry must reach the core"
    assert "read_time" in glue, "the tick source must be the rdtime counter"
    assert "timebase_freq" in glue, (
        "the tick conversion must read the board's FDT timebase-frequency — "
        "never a hardcoded rate"
    )
    assert "DatapathConfig::new" in glue, (
        "the configuration must be explicit-parameter construction — the "
        "core deliberately offers no silent platform default"
    )
    assert "UnlimitedNetworkBudget" in glue, (
        "the byte-budget seam must stay the declared absence, never "
        "presented as accounting that ran"
    )
    # The fail-closed station: no fabricated device. The scan refuses
    # honestly (legacy version refused BY VERSION; no station -> DeviceDown).
    assert "DeviceDown" in glue, (
        "with no station bound the datapath must refuse DeviceDown, never "
        "fabricate a device"
    )


# --- 4. netd grants, headroom, and the application-exclusion negative pins ----


def test_aarch64_service_start_mints_the_netd_net_grants():
    """x86 parity (kernel/src/services.rs ServiceId::Network): netd (id 4)
    is minted NetworkSocket READ|WRITE, NetworkSend WRITE and NetworkReceive
    READ, untargeted (the arch net checks are type-level, not object-scoped).
    Only the supervisor mints raws 12/13/14."""
    fn = _fn_body(_read(AARCH64_SERVICES), "service_start_caps")
    branch = _region(fn, "if id == 4 {", "Ok(caps)")
    assert "CapabilityType::NetworkSocket" in branch
    assert "CapabilityType::NetworkSend" in branch
    assert "CapabilityType::NetworkReceive" in branch
    # NetworkSocket carries READ|WRITE; the other two carry one right each.
    assert re.search(
        r"CapabilityType::NetworkSocket,\s*"
        r"crate::capability::Rights\(\s*"
        r"crate::capability::Rights::READ\.0\s*\|\s*crate::capability::Rights::WRITE\.0\s*,?\s*\)",
        branch,
    ), "netd's NetworkSocket grant must be READ|WRITE (x86 parity)"
    assert branch.count("caps.mint(") == 3, "the id == 4 branch mints exactly three grants"


def test_riscv64_start_internal_mints_the_netd_net_grants():
    src = _read(RISCV64_SERVICES)
    fn = _fn_body(src, "start_internal")
    branch = _region(fn, "if id == 4 {", "let tid = sched.spawn_service_process")
    assert "CapabilityType::NetworkSocket" in branch
    assert "CapabilityType::NetworkSend" in branch
    assert "CapabilityType::NetworkReceive" in branch
    assert re.search(
        r"CapabilityType::NetworkSocket,\s*"
        r"crate::capability::Rights\(\s*crate::capability::Rights::READ\.0\s*\|\s*"
        r"crate::capability::Rights::WRITE\.0\s*,?\s*\)",
        branch,
    ), "netd's NetworkSocket grant must be READ|WRITE (x86 parity)"
    assert branch.count("caps.mint(") == 3, "the id == 4 branch mints exactly three grants"


def test_netd_grant_set_stays_within_max_caps():
    """Headroom arithmetic: MAX_CAPS is 32 on both arches, and netd's set
    (10 base grants + 3 net grants = 13 on aarch64) stays far below it — the
    grant builder's own doc carries the arithmetic, and a refusal there would
    be a kernel bug, so the bound must not drift."""
    for path in (AARCH64_CAPABILITY, RISCV64_CAPABILITY):
        m = re.search(r"pub const MAX_CAPS: usize = (\d+);", _read(path))
        assert m, f"{path}: MAX_CAPS must stay stated"
        assert int(m.group(1)) == 32, f"{path}: MAX_CAPS drifted from 32"
    aarch = _read(AARCH64_SERVICES)
    assert "10 base grants + these 3 = 13" in aarch, (
        "service_start_caps must keep the netd headroom arithmetic in its doc"
    )
    assert 10 + 3 <= 32


def test_launch_manifest_mapping_still_excludes_the_net_raws():
    """Negative pin: the app-launch path must NOT gain raws 12/13/14. The
    manifest derivation still drops them for every application — only the
    supervisor mints them, to netd only."""
    fn = _fn_body(_read(AARCH64_LAUNCH), "manifest_cap_mapping")
    for raw, _variant in NET_CAP_RAWS:
        assert not re.search(rf"^\s*{raw}\s*=>", fn, re.M), (
            f"manifest id {raw} must stay excluded from the launch mapping"
        )


@pytest.mark.parametrize("path", (AARCH64_RAPP, RISCV64_RAPP))
def test_platform_publisher_gate_still_lists_the_net_raws(path):
    """Negative pin (extractor style: tests/test_capability_namespace_contract.py):
    raws 12/13/14 remain platform-publisher-gated manifest authorities — a
    signed manifest may not hand them to an ordinary publisher."""
    text = _read(path)
    start = text.index("fn requires_platform_publisher")
    end = text.index("\n}", start)
    match = re.search(r"matches!\(id,\s*([^)]*)\)", text[start:end])
    assert match is not None, f"{path}: the platform-publisher gate must stay one list"
    ids = {int(token) for token in re.findall(r"\d+", match.group(1))}
    assert {11, 12, 13, 14, 18, 22, 27, 41} <= ids, (
        f"{path}: requires_platform_publisher lost the net raws (12/13/14) "
        "or one of the existing gated ids"
    )


# --- 5. seam bindings and the declared simplifications ------------------------


@pytest.mark.parametrize("path", ARCH_SYSCALLS)
def test_both_arches_bind_the_capability_gate_to_check_is_ok(path):
    """The SocketCapabilityGate wraps `CapabilityTable::check(...).is_ok()`
    — the arch `authorize_capability` IS that check — and the has/authorize
    collapse (no invocation leases here; x86 semantics differ) is DOCUMENTED
    where the seam is bound, citing the core's seam contract."""
    src = _read(path)
    gate = _region(
        src,
        "impl interos_kernel_core::net::SocketCapabilityGate",
        "pub struct NetSendCapabilityGate",
    )
    assert gate.count("check(") >= 4, "all four gate methods must check the capability table"
    assert ".is_ok()" in gate
    assert "socket.rs:69-75" in src, "the retransmit-collapse citation must be present"
    assert "DECLARED" in src, "the collapse must be declared a simplification, not hidden"


@pytest.mark.parametrize("path", ARCH_SYSCALLS)
def test_both_arches_bind_the_declared_absence_quotas(path):
    """SocketQuota binds UnlimitedSocketQuota and the byte budget binds
    UnlimitedNetworkBudget: declared absences of per-process policy (no
    process table to charge), NEVER presented as accounting that ran."""
    src = _read(path)
    assert "UnlimitedSocketQuota" in src, "the wired arms must pass the unlimited quota"
    assert "no-process contract" in src, "the binding notes must state the no-process contract"
    assert "UnlimitedNetworkBudget" in src, "the binding notes must declare the budget absence"
    assert "NEVER presented as accounting" in src


@pytest.mark.parametrize("path", ARCH_SYSCALLS)
def test_both_arches_answer_resolver_state_truthfully(path):
    """No DNS resolver exists on either arch (syscall 99 is a named refusal),
    so ResolverState answers Ok(false): the resolver reserved-port band stays
    closed to everyone — the honest state, not a stub claiming activity."""
    src = _read(path)
    i = src.index("impl interos_kernel_core::net::ResolverState")
    assert "Ok(false)" in src[i : i + 300], "ResolverState must answer Ok(false) truthfully"


def test_aarch64_entropy_uses_the_trng_fail_closed():
    """AArch64 has a real TRNG: the resolver-port draw fills 8 bytes from
    `crypto::try_get_random_bytes` and refuses HardwareUnavailable on error —
    the x86 fail-closed rule."""
    src = _read(AARCH64_SYSCALL)
    i = src.index("impl interos_kernel_core::net::NetEntropySource")
    impl = src[i : i + 600]
    assert "crate::crypto::try_get_random_bytes" in impl
    assert "HardwareUnavailable" in impl


def test_riscv64_entropy_refuses_fail_closed():
    """RISC-V virt has no TRNG this kernel can reach (SYS_GET_RANDOM fails
    closed for the same reason): the entropy source refuses
    HardwareUnavailable. This cannot block the wired UDP subset — entropy is
    drawn only on the resolver reserved band, reachable only through
    create_resolver_socket, whose only caller is sys_dns_resolve (99, a named
    refusal) — and the binding notes say exactly that."""
    src = _read(RISCV64_SYSCALL)
    i = src.index("pub struct UnavailableNetEntropy")
    impl = src[i : i + 800]
    assert "HardwareUnavailable" in impl
    assert "cannot block the wired UDP subset" in src


@pytest.mark.parametrize("path", ARCH_SYSCALLS)
def test_both_arches_map_net_errors_to_arch_native_errno(path):
    """The pinned mapping: CapabilityDenied -> -13 (EACCES); InvalidPort /
    BufferTooSmall / InvalidPacket -> -22 (EINVAL); PortInUse / QueueFull /
    NoPacketAvailable / NotReady -> -11 (EAGAIN); DeviceDown / TransmitFailed
    -> -19 (ENODEV). A deliberate divergence from x86's internal codes
    (-1/-3/-20/-30 are not errno); the SDK is sign-agnostic, so userspace
    behaviour is unchanged."""
    src = _read(path)
    fn = _fn_body(src, "map_net_error")
    assert re.search(r"NetError::CapabilityDenied\s*=>\s*-13", fn, re.S)
    assert re.search(
        r"NetError::InvalidPort\s*\|\s*NetError::BufferTooSmall\s*\|\s*"
        r"NetError::InvalidPacket\s*=>\s*-22",
        fn,
        re.S,
    )
    assert re.search(
        r"NetError::PortInUse\s*\|\s*NetError::QueueFull\s*\|\s*"
        r"NetError::NoPacketAvailable\s*\|\s*NetError::NotReady\s*=>\s*-11",
        fn,
        re.S,
    )
    assert re.search(r"NetError::DeviceDown\s*\|\s*NetError::TransmitFailed\s*=>\s*-19", fn, re.S)
    # The divergence from x86's internal codes is documented (the doc comment
    # above the function): -1/-3/-20/-30 are not errno.
    assert "not errno" in src, "the mapping must document the divergence from x86 codes"


def test_aarch64_quiet_list_covers_the_polled_net_numbers():
    """The aarch64 dispatcher logs every non-quiet syscall and netd polls 23
    and 93 on every loop iteration — the wired and named net numbers must sit
    on the quiet list, or normal operation floods the serial console."""
    src = _read(AARCH64_SYSCALL)
    quiet = _region(src, "if !matches!(\n        syscall_nr,", "\n    ) {")
    for name in NET_SYSCALLS:
        if name in ("SYS_TCP_CONNECT", "SYS_TCP_SEND", "SYS_TCP_RECV", "SYS_DNS_RESOLVE", "SYS_TCP_CLOSE"):
            # The TCP/DNS numbers are never polled by netd; only the netd-owned
            # family needs the quiet list.
            continue
        assert name in quiet, f"{name} must be on the aarch64 quiet syscall list"


# --- 6. boot self-tests (behavioural proof, live in QEMU) ---------------------


def test_aarch64_boot_selftest_proves_deny_allow_and_foreign_close():
    src = _read(AARCH64_MAIN)
    probe = _region(src, "26e. Network socket-table surface", "// Verify SYS_EXIT_WITH_CODE")
    # Deny: uncredentialed NetSocket is -EACCES.
    assert "deny_res, -13" in probe
    # Allow: a minted NetworkSocket/WRITE mints a socket id.
    assert "socket_res >= 1" in probe
    # The receive gate passes with NetworkReceive/READ and answers EAGAIN on
    # the (never-fillable) empty queue.
    assert "recv_res, -11" in probe
    # Foreign close refused; owner close admitted.
    assert "foreign_close, -13" in probe
    assert "close_res, 0" in probe
    # The probe leaves nothing behind: grants withdrawn, every socket closed.
    assert "retain(|c| c.id != socket_cap_id && c.id != receive_cap_id);" in probe
    assert "close_owned(" in probe
    assert "[TEST] AArch64 network socket-table surface" in probe


def test_riscv64_boot_selftest_proves_deny_allow_and_foreign_close():
    src = _read(RISCV64_MAIN)
    probe = _region(src, "4b-4. Network socket-table surface", "// 4c. Test Task Scheduler Lifecycle")
    assert "deny_res, -13" in probe
    assert "socket_res >= 1" in probe
    assert "recv_res, -11" in probe
    assert "foreign_close, -13" in probe
    assert "close_res, 0" in probe
    # The probe restores the scheduler exactly and leaves no task behind.
    assert "sched.current_task_idx = pre_idx;" in probe
    assert "sched.next_pid = pre_next_pid;" in probe
    assert "unregister_task(caller_pid);" in probe
    assert "[TEST] RISC-V network socket-table surface" in probe


# --- 8. the increment-1f x86_64 binding (UDP family over kernel-core) --------


def test_x86_wires_the_udp_family_over_the_kernel_core():
    """Since increment 1f the x86 UDP subset (21/22/23/93/95/96) dispatches
    over interos_kernel_core::net through the kernel/src/net_bind.rs binding,
    and the native TCP/DNS surface (94/97-100) stays wired — x86 keeps the
    full family, it does not adopt the arches' refusal set. The UDP arms route
    through the binding; the TCP/DNS handlers stay native."""
    src = _read(X86_SYSCALL)
    # The UDP family routes through the binding (socket table, datapath,
    # cleanup). Each of the six must name it — a number falling back to the
    # native stack silently would regress the ownership split.
    for needle in (
        "crate::net_bind::create_socket(",
        "crate::net_bind::send_datagram(",
        "crate::net_bind::NET_SOCKET_TABLE",
        "crate::net_bind::poll_datapath()",
        "crate::net_bind::release_task_sockets(",
    ):
        assert needle in src, f"x86 syscall surface must route through the binding: {needle}"
    # The dispatch arms for all six numbers are live (unchanged arm shapes).
    for arm in ("21 =>", "22 =>", "23 =>", "93 =>", "95 =>", "96 =>"):
        assert arm in src, f"x86 must keep the live dispatch arm {arm}"
    # TCP/DNS stay native and wired: 94/97-100 dispatch to the native
    # handlers, and the native handlers exist.
    for arm in ("94 =>", "97 =>", "98 =>", "99 =>", "100 =>"):
        assert arm in src, f"x86 keeps TCP/DNS wired (native): {arm}"
    for handler in (
        "pub fn sys_tcp_connect(",
        "pub fn sys_tcp_send(",
        "pub fn sys_tcp_recv(",
        "pub fn sys_tcp_close(",
        "pub fn sys_dns_resolve(",
    ):
        assert handler in src, f"x86 keeps the native TCP/DNS handler {handler}"
    # The core types are what the UDP arms construct (the native SocketId /
    # Ipv4Address no longer address the UDP family).
    assert "interos_kernel_core::net::SocketId(" in src
    assert "interos_kernel_core::net::Ipv4Address(" in src


def test_x86_net_bind_constructs_the_core_binding():
    """The x86 binding glue constructs the real binding: the core SocketTable
    (the single owner of the app UDP socket family), the core UdpDatapath with
    the NAMED x86 QEMU user-net configuration (DatapathConfig::x86_qemu_slirp
    exists for exactly this rewiring), the arch tick source
    (interrupts::get_system_ticks — 1 kHz milliseconds, the unit the core's
    ARP constants were calibrated against, NO conversion), the E1000 station
    adapter over the x86 device seam, and the handoff ring the native poll
    taps into."""
    glue = _read(X86_NET_BIND)
    assert "CoreSocketTable::new()" in glue or "SocketTable::new()" in glue, (
        "the binding must own the kernel-core SocketTable"
    )
    assert "UdpDatapath::new(" in glue, "the binding must construct the core datapath"
    assert "DatapathConfig::x86_qemu_slirp()" in glue, (
        "the configuration must be the named x86 QEMU user-net constructor — "
        "the core names no silent platform default"
    )
    assert "get_system_ticks" in glue, "the tick source must be the x86 system tick"
    assert "E1000Station" in glue, "the station adapter must be present"
    assert "handoff_frame" in glue, "the frame handoff ring must be present"
    assert "bind_station" in glue, "the station bind entry must be present"
    # The adapter is a VIEW over the device seam, never a second driver
    # instance: it forwards to NETWORK_DEVICE and constructs no E1000.
    assert "NETWORK_DEVICE" in glue, (
        "the station adapter must ride the x86 device seam (NETWORK_DEVICE)"
    )
    assert "E1000Device::" not in glue, (
        "the binding must not construct a second E1000 driver — the one "
        "attached at PCI init stays the single owner of the MMIO/DMA state"
    )
    # Fail-closed with no station, and no loopback-as-station fallback: the
    # datapath entry points refuse DeviceDown, and the refusal covers loopback
    # destinations too (the core reads the source MAC from the station).
    assert "NetError::DeviceDown" in glue, (
        "with no station bound the datapath must refuse DeviceDown, never "
        "fabricate a device"
    )


def test_x86_binds_the_real_seams_not_declared_absences():
    """Unlike the sibling ports (no process table to charge), x86 HAS the
    machinery the core's seams name, so every seam is the real service: the
    strict authorize_capability spend (no has/authorize collapse), the
    per-process socket quota (reserve/release_network_socket), the
    per-process byte budget (consume_background_network), the RDRAND TRNG
    entropy (net_entropy_u64, fail-closed), and the LIVE resolver state
    (DNS_RESOLVER.try_lock + has_inflight — 99 is native and wired here). The
    siblings' declared-absence types must NOT appear in the x86 binding."""
    glue = _read(X86_NET_BIND)
    # The strict lease spend is real (the core's seam names has AND authorize
    # AND the retransmission relaxation — all three are x86 CapabilityTable
    # methods).
    assert "authorize_capability(" in glue, "the x86 gates must run the real authorize spend"
    assert "has_authorized_or_retransmit_capability(" in glue, (
        "the retransmission relaxation must be real, not collapsed"
    )
    # The real quota, budget, entropy and resolver services.
    assert "reserve_network_socket(" in glue and "release_network_socket(" in glue, (
        "the socket quota seam must be the real per-process quota"
    )
    assert "consume_background_network(" in glue, (
        "the byte-budget seam must be the real per-process budget"
    )
    assert "net_entropy_u64" in glue, "the entropy seam must be the real TRNG draw"
    assert "DNS_RESOLVER" in glue and "has_inflight" in glue, (
        "the resolver seam must be the live resolver state (99 is native here)"
    )
    # The declared-absence types belong to the siblings' binding notes, not
    # here: x86 presents real accounting, never an absence dressed as one.
    assert "UnlimitedSocketQuota" not in glue
    assert "UnlimitedNetworkBudget" not in glue


def test_x86_station_binds_from_the_pci_attach_path():
    """The station is claimed from the existing PCI attach path: after
    attach_e1000 succeeds, pci.rs calls net_bind::bind_station (the boot
    evidence line the acceptance journey keys on). The ENABLE_E1000_BINDING
    gate must still precede the controller's enable — and therefore the bind
    — so the regression switch keeps the core binding inert exactly as
    intended (no attach, no station, native behaviour unchanged)."""
    pci = _read(X86_PCI)
    assert "net_bind::bind_station(" in pci, (
        "the PCI attach path must bind the kernel-core station"
    )
    attach_at = pci.index("attach_e1000(nic)")
    bind_at = pci.index("net_bind::bind_station(")
    assert attach_at < bind_at, "the station bind must follow a successful attach"
    gate_at = pci.index("if !crate::net::ENABLE_E1000_BINDING")
    assert gate_at < bind_at, (
        "the ENABLE_E1000_BINDING gate must precede the station bind — the "
        "regression switch keeps the core binding inert"
    )


def test_x86_task_exit_releases_the_core_socket_table():
    """A departing task's core sockets are released at BOTH exit paths, the
    way the native tables already are: sys_exit_with_code (the immediate
    path) and the scheduler's deferred reclaim_task -> crate::net::cleanup_task
    (the reclaimed path). Each release returns the per-process quota
    reservation."""
    syscall = _read(X86_SYSCALL)
    assert "crate::net_bind::release_task_sockets(id)" in syscall, (
        "sys_exit_with_code must release the departing task's core sockets"
    )
    net = _read(X86_NET)
    assert "crate::net_bind::release_task_sockets(task_id)" in net, (
        "crate::net::cleanup_task (the deferred path) must release the core "
        "table too"
    )
    # The native releases stay (the native SOCKET_TABLE is the resolver's
    # private store; TCP_TABLE is untouched).
    assert "SOCKET_TABLE.lock().release_owner(owner)" in syscall
    assert "TCP_TABLE.lock().release_owner(owner)" in syscall


def test_x86_native_poll_remains_the_sole_drainer_and_taps_for_the_core():
    """The native poll_network_interface remains the sole drainer of the
    devices (the TCP demux, IPv6/NDP arms, ARP state machine and
    retransmission polling are the native surface's lifeline). While the
    station is bound it taps the frames the core owns into the handoff ring:
    app UDP outside the resolver band (the core does its own parse/checksum/
    delivery — one accounting per frame) and ARP replies (the core does its
    own validation/correlation). ARP requests are NOT tapped (the native
    stack answers them; a core answer too would duplicate replies), and
    loopback frames are never tapped (the boot self-test's loopback UDP stays
    native)."""
    net = _read(X86_NET)
    # The UDP tap: gated on station + non-loopback + outside the resolver
    # band, and it hands off INSTEAD of native delivery (skip via continue).
    tap = _region(net, "} else if ip_pkt.protocol == IpProtocol::Udp {", "log_net_drop(\"udp_parse_failed\")")
    assert "crate::net_bind::station_bound()" in tap, "the tap must gate on the station"
    assert "!is_loopback" in tap, "loopback frames must never be tapped"
    assert "DNS_RESOLVER_PORT_MIN" in tap and "DNS_RESOLVER_PORT_MAX" in tap, (
        "the resolver band must stay native (the resolver's sockets live in "
        "the native table)"
    )
    assert "crate::net_bind::handoff_frame(&rx_buf[..len])" in tap, (
        "the tap must hand the frame to the binding's handoff ring"
    )
    # The ARP-reply tap: gated on station + non-loopback, before the native
    # validation (the core applies its own checks), and ARP requests are not
    # tapped.
    arp = _region(net, "ArpOpcode::Reply => {", "ArpOpcode::Request => {")
    assert "crate::net_bind::station_bound()" in arp and "!is_loopback" in arp, (
        "the ARP-reply tap must gate on the station and skip loopback"
    )
    assert "crate::net_bind::handoff_frame(&rx_buf[..len])" in arp, (
        "the ARP-reply tap must hand the reply to the binding"
    )
    # The native drain stays: the poll still reads the devices itself.
    assert "NETWORK_DEVICE.lock()" in net, "the native poll must remain the device drainer"
    # The 93 arm runs native first, then the core half; DeviceDown from the
    # core half contributes zero (no station, not a poll failure) and any
    # other core error is surfaced, never swallowed.
    syscall = _read(X86_SYSCALL)
    poll = _region(syscall, "pub fn sys_network_poll()", "pub fn sys_net_recvfrom")
    assert "crate::net::poll_network_interface()" in poll, (
        "the 93 arm must run the native poll (the sole device drainer)"
    )
    assert "crate::net_bind::poll_datapath()" in poll, (
        "the 93 arm must then run the core half"
    )
    assert "NetError::DeviceDown) => 0" in poll, (
        "DeviceDown from the core half means 'no station', contributing zero"
    )


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))