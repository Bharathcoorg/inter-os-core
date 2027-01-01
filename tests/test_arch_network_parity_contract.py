#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Cross-architecture networking socket-table surface (G-1 step 3).

The x86_64 kernel dispatches the full net family (syscalls 21/22/23 and
93-100) over its own network stack. The AArch64 and RISC-V kernels bind the
architecture-neutral kernel-core net module (`kernel-aarch64/kernel-core/src/
net`, extracted in G-1 step 1) for the SOCKET-TABLE subset only: 21
(NetSocket), 23 (NetRecvFrom) and 96 (NetCloseSocket) are live, gated on the
canonical raws 12/13/14 (`NetworkSocket`/`NetworkSend`/`NetworkReceive`) and
minted to the network service (netd, service id 4) alone. The transmit/
receive datapath (22/93/95) and the TCP/DNS surface (94/97/98/99/100) are
NOT ported and answer -ENOSYS BY NAME.

This file pins the wiring so the partial surface cannot silently regress:

  1. the capability variants and their raw-12/13/14 resolution on both arches
     (riscv64's boot self-test migration included — the fail-closed list is
     the pin, so re-opening a raw is deliberate);
  2. the named syscall constants and the wired arms' capability-gate ordering
     (gate before the socket table; gate before the user copy; the close arm
     consults NO capability — ownership is the authority, x86 parity);
  3. the explicit named -38 refusal set — named refusals so silent
     catch-all coverage can never be mistaken for parity;
  4. the netd grants in both grant builders, the MAX_CAPS headroom
     arithmetic, and the negative pins that the launch path still refuses
     raws 12/13/14 to every application (`manifest_cap_mapping` exclusion +
     `requires_platform_publisher`);
  5. the seam bindings with their declared simplifications (has/authorize
     collapse, Unlimited quotas as declared absences, the entropy sources,
     the truthful resolver state) and the arch-native errno mapping;
  6. the boot self-tests that prove deny/allow/foreign-close behaviourally
     (confirmed live in QEMU by tests/verify_aarch64_boot.py /
     tests/verify_riscv_boot.py).

PLATFORM TRUTH: after this increment networking is still NOT functional
end-to-end on either arch — no datapath, no virtio-net device, no TCP, no
DNS. What is live is the socket-table surface, the named honest refusal set,
and netd surviving boot. Nothing here may be read as claiming more.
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

ARCH_SYSCALLS = (AARCH64_SYSCALL, RISCV64_SYSCALL)
ARCH_CAPABILITIES = (AARCH64_CAPABILITY, RISCV64_CAPABILITY)

# The full net family as the SDK names it (sdk/rust/interos-std/src/lib.rs,
# `SyscallNumber`): name -> number. 21/23/96 are the wired subset; the rest
# are the named -38 refusal set.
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
WIRED_NET_NUMBERS = (21, 23, 96)
REFUSED_NET_NAMES = (
    "SYS_NET_SENDTO",
    "SYS_NETWORK_POLL",
    "SYS_TCP_CONNECT",
    "SYS_NET_SEND_SOCKET",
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
    (`close_owned`), returning the quota reservation on success."""
    src = _read(path)
    handler = _region(src, "SYS_NET_CLOSE_SOCKET => {", "SYS_GET_TICKS" if path == AARCH64_SYSCALL else "// 4: GetTicks")
    assert "close_owned" in handler
    assert "CapabilityType::" not in handler, (
        "the close arm must not imply an authority it cannot spend (probe D.4)"
    )


# --- 3. the explicit named -38 refusal set ------------------------------------

REFUSAL_ARM_RE = re.compile(
    r"SYS_NET_SENDTO\s*\|\s*SYS_NETWORK_POLL\s*\|\s*SYS_TCP_CONNECT\s*\|\s*"
    r"SYS_NET_SEND_SOCKET\s*\|\s*SYS_TCP_SEND\s*\|\s*SYS_TCP_RECV\s*\|\s*"
    r"SYS_DNS_RESOLVE\s*\|\s*SYS_TCP_CLOSE\s*=>\s*-38,"
)


@pytest.mark.parametrize("path", ARCH_SYSCALLS)
def test_both_arches_refuse_the_unported_net_surface_by_name(path):
    """The datapath (22/93/95) and TCP/DNS (94/97/98/99/100) are deferred,
    not absent-by-accident: one named or-pattern arm answers -38 for exactly
    those eight numbers. Named refusals mean silent catch-all coverage can
    never be mistaken for parity, and the deferral stays pinned so re-opening
    it is a deliberate edit to this arm."""
    src = _read(path)
    m = REFUSAL_ARM_RE.search(src)
    assert m, f"{path}: the named -38 refusal arm is missing or reshaped"
    arm = m.group(0)
    # WHY no capability check in a refusal arm: an authority that cannot be
    # spent must not be implied — probing these numbers with or without a
    # grant must answer identically (probe D.4).
    assert "check(" not in arm and "authorize" not in arm and "CapabilityType" not in arm


@pytest.mark.parametrize("path", ARCH_SYSCALLS)
def test_refusal_arm_states_the_partial_surface_and_its_source_of_truth(path):
    """The refusal comment must legibly state what IS live (socket-table
    syscalls 21/23/96) and cite the kernel-core module as the source of truth
    for what is and is not ported — the reader of the arm learns the boundary
    without opening the core."""
    src = _read(path)
    region = _region(src, "Networking named -ENOSYS refusals", "=> -38,")
    assert "socket.rs:11-16" in region, "the arm must cite the core socket module boundary"
    assert "net/mod.rs:36-42" in region, "the arm must cite the core module boundary"
    assert "21/23/96 are live; datapath pending" in region, (
        "the arm must state the partial surface legibly"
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


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))