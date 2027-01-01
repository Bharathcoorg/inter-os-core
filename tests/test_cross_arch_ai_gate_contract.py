#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Cross-architecture inference-service IPC gate (audit finding F2).

The x86_64 kernel refuses any `sys_ipc_send` whose destination is the
inference service unless the caller holds the `InferenceService`
(`ai.inference`) capability, and narrows per-verb authority (search,
install, model management) through `authorize_inference_operation`. The
AArch64 and RISC-V kernels declare the aid image slot (service id 12) but
historically gated `SYS_IPC_SEND` on the recipient `IpcSend` grant alone —
and every application is minted an untargeted `IpcSend/INVOKE` at launch —
so any app could address the inference service without `ai.inference`.

This file pins the refusal structure on ALL THREE kernel trees: the
destination-based classification, the `InferenceService` refusal, the
deny-before-copy ordering, the per-verb narrowing table with its fail-closed
arms, and (RISC-V) the canonical raw-31 resolution plus the boot self-test
that pins it. The behavioural proof lives in the aarch64/riscv64 boot
self-tests (`[TEST] ... inference-service IPC gate ... VERIFIED`, confirmed
live in QEMU); this file pins the wiring so the gate cannot silently regress
to admission-by-omission.
"""

from __future__ import annotations

import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8", errors="replace")


X86_64_SYSCALL = "kernel/src/syscall/mod.rs"
AARCH64_SYSCALL = "kernel-aarch64/src/syscall.rs"
RISCV64_SYSCALL = "kernel-riscv64/src/syscall.rs"
AARCH64_MAIN = "kernel-aarch64/src/main.rs"
RISCV64_MAIN = "kernel-riscv64/src/main.rs"
AARCH64_IMAGES = "kernel-aarch64/src/images.rs"
RISCV64_IMAGES = "kernel-riscv64/src/images.rs"
AARCH64_SERVICES = "kernel-aarch64/src/services.rs"
RISCV64_SERVICES = "kernel-riscv64/src/services.rs"
RISCV64_CAPABILITY = "kernel-riscv64/src/capability.rs"
AARCH64_CAPABILITY = "kernel-aarch64/src/capability.rs"
X86_64_CAPABILITY = "kernel/src/capability/mod.rs"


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


# --- premise: the aid slot is declared on both ports (the finding's context) --


def test_aid_slot_declared_on_both_ports():
    """The gate protects a slot that really exists: service id 12 ("aid") is
    declared in the image registry and the service registry on both ports."""
    for images, services in ((AARCH64_IMAGES, AARCH64_SERVICES), (RISCV64_IMAGES, RISCV64_SERVICES)):
        img = _read(images)
        assert re.search(r"12\s*=>\s*UserImage\s*\{\s*name:\s*\"aid\"", img), (
            f"{images}: the aid image slot (service id 12) must stay declared"
        )
        svc = _read(services)
        assert re.search(r"Inference\s*=\s*12", svc), (
            f"{services}: ServiceId::Inference must stay 12 (the x86_64 canonical id)"
        )
        assert 'name: "aid"' in svc, f"{services}: the Inference registry entry must stay named aid"


# --- x86_64 reference: the gate this file spreads to the ports ----------------


def test_x86_64_ipc_send_refuses_inference_without_capability():
    src = _read(X86_64_SYSCALL)
    handler = _fn_body(src, "sys_ipc_send")
    # Classification is by destination: the well-known alias OR the task the
    # supervisor actually registered for the inference service.
    assert "INFERENCE_SERVICE_ALIAS" in handler
    assert "registered_service_task(crate::services::ServiceId::Inference)" in handler
    # The refusal: no InferenceService (READ or INVOKE) -> PermissionDenied.
    assert "holds_capability_type(CapabilityType::InferenceService, Rights::READ)" in handler
    assert "holds_capability_type(CapabilityType::InferenceService, Rights::INVOKE)" in handler
    assert "PermissionDenied" in handler


def test_x86_64_verb_narrowing_table():
    src = _read(X86_64_SYSCALL)
    helper = _fn_body(src, "authorize_inference_operation")
    assert 'b"SRCH"' in helper and "SearchService" in helper and "ContentIndexRead" in helper
    assert 'b"INSL"' in helper and "FileSystemWrite" in helper
    for verb in ("MDIN", "MDUN", "MDLD", "MDUL"):
        assert f'b"{verb}"' in helper, f"x86 verb-narrowing table lost {verb}"
    assert "AiResourceDiscovery" in helper


# --- aarch64: classification, refusal, ordering, narrowing ---------------------


def test_aarch64_ipc_send_classifies_inference_by_destination():
    src = _read(AARCH64_SYSCALL)
    handler = _region(src, "SYS_IPC_SEND => {", "SYS_IPC_RECV => {")
    # The gate consults the DESTINATION, never the message kind.
    assert "recipient_is_inference_service(recipient)" in handler
    classifier = _fn_body(src, "recipient_is_inference_service")
    # Two disjuncts, either of which classifies the recipient as the AI slot:
    # the service registry (authoritative while the service runs) and the task
    # table (authoritative while the service is only declared or restarting).
    assert "crate::services::service_pid(INFERENCE_SERVICE_ID) == Some(recipient)" in classifier
    assert "t.is_service && t.service_id == Some(INFERENCE_SERVICE_ID)" in classifier
    # The id is bound to the declared service enum, not a bare literal.
    assert "const INFERENCE_SERVICE_ID: u8 = crate::services::ServiceId::Inference as u8;" in src


def test_aarch64_ipc_send_refuses_inference_without_capability():
    src = _read(AARCH64_SYSCALL)
    handler = _region(src, "SYS_IPC_SEND => {", "SYS_IPC_RECV => {")
    assert "CapabilityType::InferenceService" in handler
    assert "Rights::READ" in handler and "Rights::INVOKE" in handler
    assert "-13" in handler
    # Ordering: the inference gate runs before the ordinary IpcSend rule and
    # before a single candidate byte is read (deny-before-copy).
    gate = handler.find("recipient_is_inference_service(recipient)")
    ipc = handler.find("check_targeted")
    copy = handler.find("copy_from_user")
    assert 0 <= gate < ipc < copy, (
        "the inference gate must precede the IpcSend rule and the user-buffer copy"
    )
    # The ordinary recipient rule must not have regressed away.
    assert re.search(
        r"check_targeted\(\s*crate::capability::CapabilityType::IpcSend,\s*"
        r"crate::capability::Rights::INVOKE,\s*recipient\s*,?\s*\)",
        handler,
    ), "aarch64 IPC send must still check IpcSend/INVOKE on the recipient"


def test_aarch64_verb_narrowing_fails_closed_for_absent_authority_classes():
    src = _read(AARCH64_SYSCALL)
    helper = _fn_body(src, "authorize_inference_operation")
    # Search verbs: SearchService (READ|INVOKE) + the content-index read slot.
    assert 'b"SRCH"' in helper
    assert "CapabilityType::SearchService" in helper and "Rights::READ | Rights::INVOKE" in helper
    assert "CapabilityType::ContentIndex" in helper and "Rights::READ" in helper
    # Install verb: FileSystemWrite, exactly as x86 narrows it.
    assert 'b"INSL"' in helper and "CapabilityType::FileSystemWrite" in helper
    assert "Rights::WRITE" in helper
    # Model-management verbs: x86 narrows them to AiResourceDiscovery, a
    # capability type this kernel does not carry — so they must be refused
    # fail-closed, never admitted by omission on the base capability.
    assert 'b"MDIN" | b"MDUN" | b"MDLD" | b"MDUL" => Err(-13)' in helper
    assert "AiResourceDiscovery" not in _read("kernel-aarch64/src/capability.rs"), (
        "if this kernel grows an AiResourceDiscovery class, the fail-closed MD* arm "
        "must be re-decided against x86's narrowing, not left as a blanket refusal"
    )


def test_aarch64_boot_selftest_proves_deny_and_allow():
    src = _read(AARCH64_MAIN)
    probe = _region(src, "26d. Inference-service IPC gate", "// Verify SYS_EXIT_WITH_CODE")
    # The synthetic target is re-labelled as the DECLARED inference service.
    assert "t.service_id = Some(crate::services::ServiceId::Inference as u8);" in probe
    assert "t.is_service = true;" in probe
    # Deny is asserted from a caller holding only the plain IpcSend grant.
    assert "deny_res, -13" in probe
    # Allow is asserted once ai.inference (InferenceService READ) is added.
    assert "CapabilityType::InferenceService" in probe and "Rights::READ" in probe
    assert "allow_res, 0" in probe
    # The probe leaves no grant and no task behind.
    assert "retain(|c| c.id != ipc_id && c.id != ai_id);" in probe
    assert "unregister_task(probe_pid);" in probe


# --- riscv64: classification, refusal, raw 31, narrowing -----------------------


def test_riscv64_ipc_send_classifies_inference_by_destination():
    src = _read(RISCV64_SYSCALL)
    handler = _region(src, "SYS_IPC_SEND => {", "SYS_IPC_RECV => {")
    assert "recipient_is_inference_service(recipient)" in handler
    classifier = _fn_body(src, "recipient_is_inference_service")
    assert "crate::services::service_pid(INFERENCE_SERVICE_ID) == Some(recipient)" in classifier
    assert "t.is_service && t.service_id == Some(INFERENCE_SERVICE_ID)" in classifier
    assert "const INFERENCE_SERVICE_ID: u8 = crate::services::ServiceId::Inference as u8;" in src


def test_riscv64_ipc_send_refuses_inference_without_capability():
    src = _read(RISCV64_SYSCALL)
    handler = _region(src, "SYS_IPC_SEND => {", "SYS_IPC_RECV => {")
    assert "CapabilityType::InferenceService" in handler
    assert "Rights::READ" in handler and "Rights::INVOKE" in handler
    assert "Some(-13)" in handler
    # Ordering: the inference gate runs before the ordinary IpcSend rule and
    # before a single candidate byte is read (deny-before-copy).
    gate = handler.find("recipient_is_inference_service(recipient)")
    ipc = handler.find("check_targeted")
    copy = handler.find("copy_from_user")
    assert 0 <= gate < ipc < copy, (
        "the inference gate must precede the IpcSend rule and the user-buffer copy"
    )
    assert re.search(
        r"check_targeted\(\s*crate::capability::CapabilityType::IpcSend,\s*"
        r"crate::capability::Rights::INVOKE,\s*recipient\s*,?\s*\)",
        handler,
    ), "riscv64 IPC send must still check IpcSend/INVOKE on the recipient"


def test_riscv64_inference_service_at_canonical_raw_31():
    """The gate's authority type lives at the x86_64 canonical raw 31, so a
    signed manifest ladder or a userspace CapLookup names the same authority
    on every architecture."""
    src = _read(RISCV64_CAPABILITY)
    assert re.search(r"^\s*InferenceService,\s*$", src, re.M), (
        "the RISC-V capability enum must carry the InferenceService variant"
    )
    assert re.search(r"31\s*=>\s*Some\(CapabilityType::InferenceService\)", src), (
        "raw 31 must resolve to InferenceService (x86_64 canonical numbering)"
    )


def test_riscv64_raw_abi_selftest_pins_raw_31_resolution():
    """The boot self-test is a real-kernel assert: raw 31 moved from the
    fail-closed list to the resolution list exactly as raw 41 did, so a stale
    pin cannot survive and neither can a silent re-absence."""
    src = _read(RISCV64_CAPABILITY)
    selftest = _fn_body(src, "run_raw_abi_selftest")
    assert "assert_eq!(CapabilityType::from_raw(31), Some(CapabilityType::InferenceService));" in selftest
    # 31 must NOT sit in the fail-closed list any more...
    failclosed = re.search(r"for raw in \[(?P<raws>[^\]]*)\]", selftest)
    assert failclosed, "run_raw_abi_selftest must keep an explicit fail-closed raw list"
    raws = [int(tok) for tok in re.findall(r"\d+", failclosed.group("raws"))]
    assert 31 not in raws, "raw 31 must have left the fail-closed list"
    # ...and the host-side absent-raws test must agree.
    absent = re.search(
        r"fn riscv_absent_canonical_raws_fail_closed\(\).*?for raw in \[(?P<raws>[^\]]*)\]",
        src,
        re.S,
    )
    assert absent, "the host-side absent-raws test must stay present"
    absent_raws = [int(tok) for tok in re.findall(r"\d+", absent.group("raws"))]
    assert 31 not in absent_raws, "raw 31 must not be pinned fail-closed by the host-side test"


def test_riscv64_verb_narrowing_fails_closed_for_absent_authority_classes():
    src = _read(RISCV64_SYSCALL)
    helper = _fn_body(src, "authorize_inference_operation")
    # Search verbs: x86 narrows them to SearchService + the content-index read
    # authority. This kernel's table carries NEITHER class and its service
    # registry declares no search service — so SRCH must be refused
    # fail-closed, never admitted by omission on the base capability.
    assert 'b"SRCH" => Err(-13)' in helper
    cap = _read(RISCV64_CAPABILITY)
    for absent in ("SearchService", "ContentIndex", "AiResourceDiscovery"):
        assert not re.search(rf"^\s*{absent}\s*,\s*$", cap, re.M), (
            f"if this kernel grows {absent}, the fail-closed SRCH/MD* arms must be "
            "re-decided against x86's narrowing, not left as blanket refusals"
        )
    # Install verb: FileSystemWrite, exactly as x86 narrows it (the class
    # exists here, so the narrowing is enforceable and must be).
    assert 'b"INSL"' in helper and "CapabilityType::FileSystemWrite" in helper
    assert "Rights::WRITE" in helper
    # Model-management verbs: refused fail-closed (no AiResourceDiscovery here).
    assert 'b"MDIN" | b"MDUN" | b"MDLD" | b"MDUL" => Err(-13)' in helper


def test_riscv64_boot_selftest_proves_deny_and_allow():
    src = _read(RISCV64_MAIN)
    probe = _region(src, "4b-3. Inference-service IPC gate", "// 4c. Test Task Scheduler Lifecycle")
    # The synthetic target is re-labelled as the DECLARED inference service.
    assert "t.service_id = Some(crate::services::ServiceId::Inference as u8);" in probe
    assert "t.is_service = true;" in probe
    # The caller holds ONLY the plain untargeted IpcSend grant an ordinary app
    # is minted — the ambient authority the gate closes.
    assert re.search(r"CapabilityType::IpcSend,\s*capability::Rights::INVOKE,\s*None,", probe)
    # Deny is asserted through the synthetic TrapFrame dispatch.
    assert "deny_res, -13" in probe
    # Allow is asserted once ai.inference (InferenceService READ) is added.
    assert "CapabilityType::InferenceService" in probe and "Rights::READ" in probe
    assert "allow_res, 0" in probe
    # The probe restores the scheduler exactly and leaves no task behind.
    assert "sched.current_task_idx = pre_idx;" in probe
    assert "sched.next_pid = pre_next_pid;" in probe
    assert "unregister_task(aid_pid);" in probe and "unregister_task(caller_pid);" in probe


# --- AgentTask (raw 33) deferral is pinned, not silent -------------------------


def test_riscv64_agenttask_raw_stays_fail_closed():
    """x86's AgentTask gates agent-plan approval flows (consent broker,
    per-tool grants) that do not exist on the ports. The raw stays fail-closed
    so no lookup is ever answered from an unrelated type; the deferral is a
    decision, pinned here so re-opening it is deliberate."""
    src = _read(RISCV64_CAPABILITY)
    selftest = _fn_body(src, "run_raw_abi_selftest")
    failclosed = re.search(r"for raw in \[(?P<raws>[^\]]*)\]", selftest)
    assert failclosed
    raws = [int(tok) for tok in re.findall(r"\d+", failclosed.group("raws"))]
    assert 33 in raws, "raw 33 (x86_64 AgentTask) must stay fail-closed on RISC-V"
    assert "assert_eq!(CapabilityType::from_raw(33), None);" in src


def test_raw_33_is_canonical_agenttask_on_x86_and_fail_closed_on_the_ports():
    """Raw 33 is x86_64's canonical `AgentTask` (kernel/src/capability/mod.rs;
    docs/APPMCP_SPECIFICATION.md — the APP-MCP tool-invocation authority the
    SDK names `cap_type::AGENT_TASK`). Neither port carries an AgentTask
    variant, so 33 must fail closed there: AArch64 used to answer it with
    `DisplayServer`, fabricating an authority for every userspace
    CapLookup/CapHandleLookup; that regression is now pinned fail-closed on
    AArch64 (host test included) alongside the RISC-V pin above. x86_64 —
    the arch the numbering is canonical on — keeps resolving it to its own
    AgentTask variant."""
    x86 = _read(X86_64_CAPABILITY)
    assert re.search(r"33\s*=>\s*Some\(CapabilityType::AgentTask\)", x86), (
        "x86_64 must keep resolving raw 33 to its canonical AgentTask"
    )
    for port in (AARCH64_CAPABILITY, RISCV64_CAPABILITY):
        src = _read(port)
        assert not re.search(r"^\s*33\s*=>\s*Some\(", src, re.M), (
            f"{port}: raw 33 (x86_64 AgentTask) must not resolve to any local type"
        )
        assert "assert_eq!(CapabilityType::from_raw(33), None);" in src, (
            f"{port}: the host test must pin raw 33 fail-closed"
        )
    aarch = _read(AARCH64_CAPABILITY)
    assert not re.search(r"^\s*AgentTask\s*,\s*$", aarch, re.M), (
        "if this kernel grows an AgentTask variant, the raw-33 fail-closed "
        "decision must be re-decided against x86's canonical numbering"
    )


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))