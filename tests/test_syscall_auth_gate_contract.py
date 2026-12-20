#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""B1/B-2 syscall authorization gates: sys_service_list + sys_package_registry.

Pins that the service-list snapshot is capability-gated on every architecture,
that the intended callers (launcher / compositor / settings / agent_manager)
hold the granted capability, and that a package-registry query is gated too.
The behavioural proof lives in the aarch64/riscv64 boot self-tests
([TEST] ... SYS_SERVICE_LIST gate ... VERIFIED, confirmed live in QEMU); this
file pins the wiring so the gate and grants cannot silently regress.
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
AARCH64_MAIN = "kernel-aarch64/src/main.rs"
RISCV64_MAIN = "kernel-riscv64/src/main.rs"
X86_64_SYSCALL = "kernel/src/syscall/mod.rs"


def _region(src: str, start: str, end: str) -> str:
    """Return src[start .. end] (start inclusive, end exclusive), asserting both exist."""
    i = src.find(start)
    assert i != -1, f"start marker not found: {start!r}"
    j = src.find(end, i + len(start))
    assert j != -1, f"end marker not found after: {start!r}"
    return src[i : j]


def _grant_systemresource_in_region(src: str, region_start: str, region_end: str) -> str:
    """Return the rights expression of the SystemResource mint in the region."""
    region = _region(src, region_start, region_end)
    # Find a SystemResource mint and capture the Rights(...) that follows it.
    m = re.search(
        r"CapabilityType::SystemResource\s*,\s*(?:crate::capability::)?Rights\(\s*([^)]*)\)",
        region,
        re.S,
    )
    assert m, "no SystemResource mint with Rights(...) found in region"
    return m.group(1)


# --- aarch64: SYS_SERVICE_LIST is gated on SystemResource READ ---------------

def test_aarch64_service_list_enforces_systemresource_read():
    src = _read(AARCH64_SYSCALL)
    handler = _region(src, "SYS_SERVICE_LIST => {", "SYS_SERVICE_QUERY => {")
    assert "get_caller_identity_and_caps" in handler
    assert "CapabilityType::SystemResource" in handler
    assert "Rights::READ" in handler
    assert "-13" in handler


def test_aarch64_service_list_gate_runs_before_the_snapshot_copy():
    src = _read(AARCH64_SYSCALL)
    handler = _region(src, "SYS_SERVICE_LIST => {", "SYS_SERVICE_QUERY => {")
    gate = handler.find("CapabilityType::SystemResource")
    copy = handler.find("copy_to_user")
    assert 0 <= gate < copy, "capability gate must run before the snapshot copy"


# --- riscv64: SYS_SERVICE_LIST is gated on SystemResource READ ---------------

def test_riscv64_service_list_enforces_systemresource_read():
    src = _read(RISCV64_SYSCALL)
    handler = _region(src, "SYS_SERVICE_LIST => {", "SYS_SERVICE_START => {")
    assert "get_caller_identity_and_caps" in handler
    assert "CapabilityType::SystemResource" in handler
    assert "Rights::READ" in handler
    assert "-13" in handler


def test_riscv64_service_list_gate_runs_before_the_snapshot_copy():
    src = _read(RISCV64_SYSCALL)
    handler = _region(src, "SYS_SERVICE_LIST => {", "SYS_SERVICE_START => {")
    gate = handler.find("CapabilityType::SystemResource")
    copy = handler.find("copy_to_user")
    assert 0 <= gate < copy, "capability gate must run before the snapshot copy"


# --- capability mints: intended callers hold SystemResource (with READ) ------

def _systemresource_rw_grant_windows(src: str) -> list[str]:
    """Return ~500-char windows preceding each SystemResource READ|WRITE mint."""
    windows = []
    for m in re.finditer(
        r"CapabilityType::SystemResource\s*,\s*(?:crate::capability::)?Rights\(\s*([^)]*)\)",
        src,
        re.S,
    ):
        rights = m.group(1)
        if "READ" in rights and "WRITE" in rights:
            windows.append(src[max(0, m.start() - 500) : m.start()])
    return windows


def _names_in_window(window: str, names: list[str]) -> list[str]:
    return [n for n in names if f'"{n}"' in window]


def test_aarch64_app_launch_grants_systemresource_rw_to_launcher_and_agent_manager():
    src = _read(AARCH64_SYSCALL)
    required = ["launcher", "compositor", "settings", "agent_manager", "agentmanager"]
    # At least one SystemResource READ|WRITE grant must list every intended caller.
    assert any(
        all(n in _names_in_window(w, required) for n in required) for w in _systemresource_rw_grant_windows(src)
    ), "aarch64 has no SystemResource rw grant covering launcher/compositor/settings/agent_manager"


def test_riscv64_app_launch_grants_systemresource_rw_to_launcher_and_agent_manager():
    src = _read(RISCV64_SYSCALL)
    # K2: the app_ prefix is stripped to short_name before grants, so the grant
    # window is keyed on bare names + short_name (not the "app_agent_manager"
    # literal). The intended callers are still all covered.
    required = ["launcher", "compositor", "settings", "agent_manager", "agentmanager"]
    assert any(
        all(n in _names_in_window(w, required) for n in required) and "short_name" in w
        for w in _systemresource_rw_grant_windows(src)
    ), "riscv64 has no SystemResource rw grant (via short_name) covering launcher/compositor/settings/agent_manager"


def test_aarch64_service_supervisor_gives_launcher_compositor_systemresource_admin():
    src = _read("kernel-aarch64/src/services.rs")
    assert re.search(r"id == 9 \|\| id == 10", src)
    assert src.count("CapabilityType::SystemResource") >= 1


def test_riscv64_service_supervisor_gives_launcher_compositor_systemresource_admin():
    src = _read("kernel-riscv64/src/services.rs")
    assert re.search(r"id == 9 \|\| id == 10", src)
    assert src.count("CapabilityType::SystemResource") >= 1


# --- package registry stays gated (B1/B-2 partner) ---------------------------

def test_package_registry_is_gated_on_all_arches():
    for path in (AARCH64_SYSCALL, RISCV64_SYSCALL):
        src = _read(path)
        assert "authorize_package_query" in src, f"{path}: package registry gate missing"
        assert "FileSystemRead" in src
    x86 = _read(X86_64_SYSCALL)
    assert "FileSystemRead" in x86 and "Rights::READ" in x86


# --- boot self-tests exercise the gate behaviorally ---------------------------

def test_aarch64_boot_selftest_proves_deny_and_allow():
    src = _read(AARCH64_MAIN)
    assert "SYS_SERVICE_LIST gate (B1/B-2)" in src
    assert "svc_list_deny_probe" in src
    assert "deny_res, -13" in src
    assert "SystemResource, capability::Rights::READ" in src


# NOTE: riscv64 has no boot self-test for the gate (the boot context's
# current_task_idx is not safely mutable in place there and riscv64 exposes no
# closure spawn for a clean empty-caps child probe). The riscv64 gate is fully
# pinned statically by the enforce/order/grant/supervisor tests above and is
# textually symmetric to the QEMU-verified aarch64 behavioural gate.


# --- x86_64 service_list remains gated (unchanged, sanity) -------------------

def test_x86_64_service_list_stays_gated():
    src = _read(X86_64_SYSCALL)
    assert "require_service_manager" in src or "SystemControl" in src
    assert "SERVICE_MANAGER_OBJECT" in src


# --- post-audit fixes (kernel security + cross-arch audits) ----------------

def _fn_body(src: str, fname: str) -> str:
    """Extract the body of a simple single-expression fn `fname(...) -> T { body }`."""
    m = re.search(rf"fn {re.escape(fname)}\([^)]*\)[^{{]*\{{(?P<body>.*?)\n\s*\}}", src, re.S)
    assert m, f"function {fname} not found"
    return m.group("body")


def _ipc_precheck_pinned(src: str) -> bool:
    """IPC send must call check_targeted(IpcSend, INVOKE, recipient) exactly once,
    and that call must precede the copy_from_user (deny-before-copy). Pins the
    exact capability type/rights/recipient so an argument swap fails the test."""
    if src.count("check_targeted") != 1:
        return False
    i = src.find("check_targeted")
    call = src[i : i + 2000]
    if not re.search(
        r"check_targeted\(\s*crate::capability::CapabilityType::IpcSend,\s*"
        r"crate::capability::Rights::INVOKE,\s*recipient\s*,?\s*\)",
        call,
    ):
        return False
    return "copy_from_user" in src[i : i + 2000]


def test_x86_64_service_list_is_now_capability_gated_before_copy():
    # K1: x86 SYS_SERVICE_LIST was ungated; now it authorizes via the
    # service-manager object or mirrors syscall 76's FileSystemRead/READ grant,
    # fail-closed before the snapshot copy. Targets the ACTUAL guard (`if !allowed`
    # / `let allowed`), not comment text or the None-arm, so deleting the guard
    # fails the test.
    src = _read(X86_64_SYSCALL)
    marker = "// Capability gate (B1/B-2 symmetry with 76"
    i = src.find(marker)
    assert i != -1, "x86 81 service-list gate marker not found"
    window = src[i : i + 2500]
    assert "if !allowed" in window, "x86 81 must have an explicit `if !allowed` guard"
    assert "authorize_object(CapabilityType::SystemControl" in window, "x86 81 must use the service-manager object authority"
    assert "authorize_capability(CapabilityType::FileSystemRead, Rights::READ)" in window, "x86 81 must mirror 76's exact FSRead/READ grant"
    allowed_idx = window.find("let allowed")
    assert allowed_idx != -1, "x86 81 gate must compute `allowed`"
    gate = window.find("PermissionDenied", allowed_idx)  # the `if !allowed` return, after `let allowed`
    copy = window.find("copy_to_user")
    assert 0 <= gate < copy, "x86 81 gate (after `let allowed`) must run before the snapshot copy"


def test_riscv64_app_launch_strips_app_prefix_before_grants():
    # K2: riscv64 image names carry the "app_" prefix but grants matched bare
    # names. Normalize with short_name before ALL grant matches (no grant may
    # match the raw app_ name).
    src = _read(RISCV64_SYSCALL)
    assert 'strip_prefix("app_")' in src, "riscv64 app launch must normalize the app_ prefix"
    assert len(re.findall(r"matches!\(\s*short_name", src)) >= 3, (
        "riscv64 must have >=3 grant matches keyed on short_name"
    )
    assert "matches!(user_img.name" not in src, "no riscv64 grant may match the raw app_ name"


def test_aarch64_ipc_send_checks_capability_before_copy():
    # K3a: deny-before-copy discipline for IPC send on aarch64; pins the exact
    # capability type/rights/recipient (not just any check_targeted).
    src = _read(AARCH64_SYSCALL)
    assert _ipc_precheck_pinned(src), (
        "aarch64 IPC send must check_targeted(IpcSend, INVOKE, recipient) before copy_from_user"
    )


def test_riscv64_ipc_send_checks_capability_before_copy():
    # K3b: same deny-before-copy discipline on riscv64; pins exact args.
    src = _read(RISCV64_SYSCALL)
    assert _ipc_precheck_pinned(src), (
        "riscv64 IPC send must check_targeted(IpcSend, INVOKE, recipient) before copy_from_user"
    )


def test_riscv64_plic_uses_sifive_claim_complete_and_threshold_layout():
    # C1: riscv64 PLIC claim/complete is a single register at 0x200004 +
    # ctx*0x1000 (complete == claim); threshold at 0x200000 + ctx*0x1000.
    # Asserts each fn body individually so reverting complete_ptr to +ctx*4 fails.
    src = _read("kernel-riscv64/src/plic.rs")
    assert "0x20_0004" in src and "0x20_0000" in src and "CONTEXT_STRIDE" in src and "0x1000" in src
    claim = _fn_body(src, "claim_ptr")
    complete = _fn_body(src, "complete_ptr")
    threshold = _fn_body(src, "threshold_ptr")
    assert "CONTEXT_CLAIM_OFFSET + context * CONTEXT_STRIDE" in claim
    assert "CONTEXT_CLAIM_OFFSET + context * CONTEXT_STRIDE" in complete  # complete == claim register
    assert "CONTEXT_THRESHOLD_OFFSET + context * CONTEXT_STRIDE" in threshold
    assert "* 4" not in claim and "* 4" not in complete and "* 4" not in threshold


def test_riscv64_ota_is_explicitly_not_implemented():
    # O5: the riscv64 kernel ships no OTA management syscalls/module. Assert the
    # absence so it cannot silently regress into claiming OTA support.
    import os
    riscv_dir = ROOT / "kernel-riscv64" / "src"
    assert not (riscv_dir / "ota.rs").exists(), "riscv64 should not ship an OTA module"
    riscv_syscall = (ROOT / "kernel-riscv64/src/syscall.rs").read_text(encoding="utf-8", errors="replace")
    for name in ("OtaGetState", "OtaStagePackage", "OtaConfirmTrial", "OtaRollbackSlot"):
        assert name not in riscv_syscall, f"riscv64 unexpectedly exposes OTA syscall {name}"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
