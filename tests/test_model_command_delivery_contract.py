# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Contract for the delivery of the platform's model command.

The platform console asks the Agent Manager to perform a model verb by sending
one `MDCT` message from the supervisor. A ring-3 task must never be able to
forge one, and the message the supervisor sent must still reach the model
surface: a receive path that applies the send rule to delivery discards the
command and the console waits forever for an answer.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SYSCALL = ROOT / "kernel" / "src" / "syscall" / "mod.rs"
SERIAL = ROOT / "kernel" / "src" / "serial.rs"
AGENT_MAIN = ROOT / "apps" / "agent_manager" / "src" / "main.rs"


def read(path: Path) -> str:
    assert path.is_file(), f"{path} is missing"
    return path.read_text(encoding="utf-8")


def function_body(source: str, signature: str) -> str:
    start = source.index(signature)
    brace = source.index("{", start)
    depth = 0
    for index in range(brace, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[brace:index]
    raise AssertionError(f"unbalanced braces after {signature!r}")


def test_a_userspace_task_cannot_send_a_model_command():
    syscall = read(SYSCALL)
    endpoint = function_body(syscall, "fn inference_ipc_allowed_with(")
    assert 'b"MDCT" => false' in endpoint, "a ring-3 task must not be able to forge a model command"


def test_the_supervisors_model_command_reaches_the_model_surface():
    syscall = read(SYSCALL)
    delivery = function_body(syscall, "fn model_command_delivery_allowed(")
    assert 'b"MDCT"' in delivery
    assert "sender == PLATFORM_SUPERVISOR" in delivery
    assert "model_surface == Some(receiver)" in delivery


def test_the_receive_path_uses_the_delivery_rule():
    syscall = read(SYSCALL)
    receive = function_body(syscall, "pub fn sys_ipc_recv(")
    assert "model_command_delivery_allowed(" in receive
    assert "inference_ipc_allowed(msg.msg_type, msg.sender, receiver_id)" in receive
    assert "find_live_task_named(MODEL_SURFACE_TASK)" in receive


def test_the_console_sends_the_command_from_the_supervisor():
    serial = read(SERIAL)
    handler = function_body(serial, "fn handle_model_command(")
    assert "send_direct(" in handler
    assert "crate::task::TaskId(0)," in handler, "the platform's own command comes from the supervisor"
    assert "MODEL_COMMAND_TYPE" in handler


def test_the_agent_manager_asks_for_the_command_before_it_reads_answers():
    main = read(AGENT_MAIN)
    step = function_body(main, "pub fn step_model_command(&mut self) -> bool")
    assert "std::ipc::receive_any(&mut rx)" in step
    assert "std::ai::MSG_TYPE_MODEL_COMMAND" in step
    assert "self.pending_model_command = Some((verb, command));" in step


def test_a_command_read_for_another_reason_is_kept_for_the_model_surface():
    agent_lib = read(ROOT / "apps" / "agent_manager" / "src" / "lib.rs")
    assert "pub fn stash_model_command(" in agent_lib
    assert "pub fn take_stashed_model_command()" in agent_lib
    probe = function_body(agent_lib, "pub fn call_appmcp_tool(")
    assert "stash_model_command(msg_type, &rx_buf[..len])" in probe
    main = read(AGENT_MAIN)
    capture = function_body(main, "fn capture_model_command(")
    assert "agent_manager::stash_model_command(msg_type, payload)" in capture
    adopt = function_body(main, "fn adopt_stashed_model_command(")
    assert "agent_manager::take_stashed_model_command()" in adopt
