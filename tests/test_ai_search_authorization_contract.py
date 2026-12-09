#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Contract tests for semantic search IPC authorization."""

from pathlib import Path
import re

REPO_ROOT = Path(__file__).resolve().parent.parent
SYSTEM_SERVICE_LIB = REPO_ROOT / "userspace" / "system-service" / "src" / "lib.rs"
KERNEL_SYSCALL_MOD = REPO_ROOT / "kernel" / "src" / "syscall" / "mod.rs"


def _extract_fn_body(source: str, fn_name: str) -> str:
    match = re.search(rf"fn\s+{re.escape(fn_name)}\b", source)
    assert match is not None, f"missing function {fn_name}"
    brace_start = source.find("{", match.end())
    assert brace_start != -1, f"missing opening brace for {fn_name}"
    depth = 0
    for idx in range(brace_start, len(source)):
        ch = source[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[brace_start : idx + 1]
    raise AssertionError(f"unclosed function {fn_name}")


def _strip_line_comments(code: str) -> str:
    return "\n".join(line.split("//", 1)[0] for line in code.splitlines())


def _validate_search_handler_source(source: str) -> list[str]:
    """Validates searchd IPC handler invariants; returns list of violations."""
    violations: list[str] = []
    body = _strip_line_comments(_extract_fn_body(source, "handle_search_ipc"))

    # WHY reject msg_type == 0: the kernel's search_operation_message only gates
    # SRCH/SRCK on SearchService, so accepting msg_type == 0 lets any wildcard
    # IpcSend holder bypass the capability gate.
    if "msg_type != 0" in body or "msg_type == 0" in body:
        violations.append("handle_search_ipc still accepts or special-cases msg_type == 0")
    if "msg_type != MSG_TYPE_SEARCH" not in body:
        violations.append("handle_search_ipc does not require MSG_TYPE_SEARCH")
    if "task_identity_query" not in body:
        violations.append("handle_search_ipc does not authenticate sender via task_identity_query")
    if "authorize_search_request" not in body:
        violations.append("handle_search_ipc does not call authorize_search_request")
    if "send_search_refusal" not in body:
        violations.append("handle_search_ipc does not emit a named refusal frame on denial")
    return violations


def test_searchd_rejects_legacy_zero_msg_type_and_enforces_identity() -> None:
    """WHY: searchd must only answer kernel-gated MSG_TYPE_SEARCH from authorized clients."""
    source = SYSTEM_SERVICE_LIB.read_text(encoding="utf-8")
    violations = _validate_search_handler_source(source)
    assert not violations, f"searchd authorization violations: {violations}"


def test_kernel_search_gate_covers_srch_and_srck() -> None:
    """WHY: kernel sys_ipc_send must gate search operations with SearchService."""
    source = KERNEL_SYSCALL_MOD.read_text(encoding="utf-8")
    body = _extract_fn_body(source, "search_operation_message")
    assert 'b"SRCH"' in body and 'b"SRCK"' in body


def test_search_authorization_contract_can_fail_on_vulnerable_handler() -> None:
    """WHY: a contract that cannot fail is a comment; prove legacy msg_type==0 is caught."""
    vulnerable = """
    fn handle_search_ipc(sender_task_id: u64, msg_type: u32) {
        if sender_task_id == 0 { return; }
        if msg_type != MSG_TYPE_SEARCH && msg_type != 0 { return; }
    }
    """
    violations = _validate_search_handler_source(vulnerable)
    assert violations, "validator must fail when msg_type == 0 or identity check is missing"
