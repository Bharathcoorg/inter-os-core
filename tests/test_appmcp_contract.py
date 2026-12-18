# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""The Sovereign AppMCP Protocol & Headless Dual-Mode Truth Contract.

WHAT THIS FILE IS FOR: AppMCP is the zero-allocation model context protocol
allowing local AI models (Gemma 4 Mobile Lite, EmbeddingGemma 2, Whisper, Kokoro)
and the Agent Manager to invoke application functions autonomously.

ZERO AMBIENT AUTHORITY: Every tool request must carry an explicit CapHandle.
The capability the receiver checks is the kernel's `CapabilityType::AgentTask`
(raw type 33, exercised with `Rights::INVOKE`), NOT the permission-space
number 15 -- in the kernel's capability space 15 is `ShmProducer`, so
passing the permission number would verify the wrong authority entirely.
A tool request lacking a capability token is strictly rejected with
APPMCP_STATUS_PERMISSION_DENIED.

BOUNDED INVARIANT: Request and Response layouts must be exactly 64 bytes (`repr(C)`),
matching the microkernel's IPC_MAX_PAYLOAD = 64 mailbox capacity.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def _read_appmcp_rs() -> str:
    path = ROOT / "sdk" / "rust" / "interos-std" / "src" / "appmcp.rs"
    assert path.is_file(), f"missing {path}"
    return path.read_text(encoding="utf-8")

def _read_notes_main_rs() -> str:
    path = ROOT / "apps" / "notes" / "src" / "main.rs"
    assert path.is_file(), f"missing {path}"
    return path.read_text(encoding="utf-8")

def _read_messages_main_rs() -> str:
    path = ROOT / "apps" / "messages" / "src" / "main.rs"
    assert path.is_file(), f"missing {path}"
    return path.read_text(encoding="utf-8")

def _read_calendar_main_rs() -> str:
    path = ROOT / "apps" / "calendar" / "src" / "main.rs"
    assert path.is_file(), f"missing {path}"
    return path.read_text(encoding="utf-8")

def _read_settings_main_rs() -> str:
    path = ROOT / "apps" / "settings" / "src" / "main.rs"
    assert path.is_file(), f"missing {path}"
    return path.read_text(encoding="utf-8")

def _read_file_manager_main_rs() -> str:
    path = ROOT / "apps" / "file_manager" / "src" / "main.rs"
    assert path.is_file(), f"missing {path}"
    return path.read_text(encoding="utf-8")

def _read_calculator_main_rs() -> str:
    path = ROOT / "apps" / "calculator" / "src" / "main.rs"
    assert path.is_file(), f"missing {path}"
    return path.read_text(encoding="utf-8")

def _read_dialer_main_rs() -> str:
    path = ROOT / "apps" / "dialer" / "src" / "main.rs"
    assert path.is_file(), f"missing {path}"
    return path.read_text(encoding="utf-8")

def _read_music_main_rs() -> str:
    path = ROOT / "apps" / "music" / "src" / "main.rs"
    assert path.is_file(), f"missing {path}"
    return path.read_text(encoding="utf-8")


def test_appmcp_struct_sizes_are_compile_time_asserted_to_64_bytes():
    src = _read_appmcp_rs()
    assert "assert!(core::mem::size_of::<AppMcpRequest>() == 64)" in src, (
        "AppMcpRequest must be compile-time asserted to exactly 64 bytes"
    )
    assert "assert!(core::mem::size_of::<AppMcpResponse>() == 64)" in src, (
        "AppMcpResponse must be compile-time asserted to exactly 64 bytes"
    )

def test_appmcp_magic_and_message_types_are_canonical():
    src = _read_appmcp_rs()
    assert "APPMCP_MAGIC_REQUEST: u32 = 0x4D43_5051" in src # b"MCPQ"
    assert "APPMCP_MAGIC_RESPONSE: u32 = 0x4D43_5052" in src # b"MCPR"
    assert "APPMCP_MSG_INVOKE: u32 = 0x4D43_5049" in src # b"MCPI"
    assert "APPMCP_MSG_RESPONSE: u32 = 0x4D43_5052" in src # b"MCPR"
    assert "APPMCP_MSG_DISCOVER: u32 = 0x4D43_5044" in src # b"MCPD"
    assert "APPMCP_MSG_MANIFEST: u32 = 0x4D43_504D" in src # b"MCPM"

def test_appmcp_status_codes_and_tool_ids_are_defined():
    src = _read_appmcp_rs()
    assert "APPMCP_STATUS_SUCCESS: u32            = 0;" in src
    assert "APPMCP_STATUS_PERMISSION_DENIED: u32  = 1;" in src
    assert "TOOL_ID_NOTES_CREATE: u32             = 0x4E54_4352;" in src # b"NTCR"
    assert "TOOL_ID_NOTES_LIST: u32               = 0x4E54_4C53;" in src # b"NTLS"
    assert "TOOL_ID_NOTES_READ: u32               = 0x4E54_5244;" in src # b"NTRD"
    assert "TOOL_ID_NOTES_DELETE: u32             = 0x4E54_444C;" in src # b"NTDL"
    assert "TOOL_ID_MESSAGES_SEND_SMS: u32        = 0x4D53_534E;" in src # b"MSSN"
    assert "TOOL_ID_MESSAGES_READ: u32            = 0x4D53_5244;" in src # b"MSRD"
    assert "TOOL_ID_CALENDAR_SCHEDULE: u32        = 0x4341_5343;" in src # b"CASC"
    assert "TOOL_ID_SETTINGS_GET: u32             = 0x5354_4754;" in src # b"STGT"
    assert "TOOL_ID_SETTINGS_SET: u32             = 0x5354_5354;" in src # b"STST"
    assert "TOOL_ID_FILES_STAT: u32               = 0x464D_5354;" in src # b"FMST"
    assert "TOOL_ID_CALCULATOR_EVAL: u32          = 0x434C_4556;" in src # b"CLEV"
    assert "TOOL_ID_DIALER_CALL: u32              = 0x444C_434C;" in src # b"DLCL"
    assert "TOOL_ID_MUSIC_PLAY: u32               = 0x4D43_504C;" in src # b"MCPL"

def test_notes_dual_mode_reactor_handles_headless_appmcp():
    notes_src = _read_notes_main_rs()
    assert "fn handle_appmcp_request" in notes_src, "Notes app must implement handle_appmcp_request"
    assert "std::appmcp::APPMCP_STATUS_PERMISSION_DENIED" in notes_src, (
        "Notes AppMCP must enforce capability check and return PERMISSION_DENIED on zero cap_handle"
    )
    assert "std::appmcp::TOOL_ID_NOTES_CREATE" in notes_src
    assert "std::appmcp::TOOL_ID_NOTES_LIST" in notes_src
    assert "std::appmcp::TOOL_ID_NOTES_READ" in notes_src
    assert "std::appmcp::TOOL_ID_NOTES_DELETE" in notes_src
    assert "Headless AppMCP tool executed successfully." in notes_src
    assert "std::EVENT_IPC_MSG" in notes_src, "Notes event poll must listen for EVENT_IPC_MSG"

def test_messages_dual_mode_reactor_handles_headless_appmcp():
    msg_src = _read_messages_main_rs()
    assert "fn handle_appmcp_request" in msg_src, "Messages app must implement handle_appmcp_request"
    assert "std::appmcp::APPMCP_STATUS_PERMISSION_DENIED" in msg_src
    assert "std::appmcp::TOOL_ID_MESSAGES_SEND_SMS" in msg_src
    assert "std::appmcp::TOOL_ID_MESSAGES_LIST" in msg_src
    assert "std::appmcp::TOOL_ID_MESSAGES_READ" in msg_src
    assert "std::appmcp::TOOL_ID_MESSAGES_DELETE" in msg_src
    assert "Headless AppMCP tool invocation handled successfully." in msg_src
    assert "std::EVENT_IPC_MSG" in msg_src

def test_calendar_dual_mode_reactor_handles_headless_appmcp():
    cal_src = _read_calendar_main_rs()
    assert "fn handle_appmcp_request" in cal_src, "Calendar app must implement handle_appmcp_request"
    assert "std::appmcp::APPMCP_STATUS_PERMISSION_DENIED" in cal_src
    assert "std::appmcp::TOOL_ID_CALENDAR_SCHEDULE" in cal_src
    assert "std::appmcp::TOOL_ID_CALENDAR_GET_DATE" in cal_src
    assert "std::appmcp::TOOL_ID_CALENDAR_LIST" in cal_src
    assert "Headless AppMCP tool invocation handled successfully." in cal_src
    assert "std::EVENT_IPC_MSG" in cal_src

def test_settings_dual_mode_reactor_handles_headless_appmcp():
    set_src = _read_settings_main_rs()
    assert "fn handle_appmcp_request" in set_src, "Settings app must implement handle_appmcp_request"
    assert "std::appmcp::APPMCP_STATUS_PERMISSION_DENIED" in set_src
    assert "std::appmcp::TOOL_ID_SETTINGS_GET" in set_src
    assert "std::appmcp::TOOL_ID_SETTINGS_SET" in set_src
    assert "Headless AppMCP tool invocation handled successfully." in set_src
    assert "std::EVENT_IPC_MSG" in set_src

def test_file_manager_dual_mode_appmcp_reactor():
    fm_src = _read_file_manager_main_rs()
    assert "fn handle_appmcp_request" in fm_src, "File Manager must implement handle_appmcp_request"
    assert "std::appmcp::APPMCP_STATUS_PERMISSION_DENIED" in fm_src
    assert "std::appmcp::TOOL_ID_FILES_LIST" in fm_src
    assert "std::appmcp::TOOL_ID_FILES_READ" in fm_src
    assert "std::appmcp::TOOL_ID_FILES_WRITE" in fm_src
    assert "std::appmcp::TOOL_ID_FILES_STAT" in fm_src
    assert "Headless AppMCP tool invocation handled successfully." in fm_src
    assert "std::EVENT_IPC_MSG" in fm_src


def test_calculator_dual_mode_appmcp_reactor():
    calc_src = _read_calculator_main_rs()
    assert "fn handle_appmcp_request" in calc_src, "Calculator must implement handle_appmcp_request"
    assert "std::appmcp::APPMCP_STATUS_PERMISSION_DENIED" in calc_src
    assert "std::appmcp::TOOL_ID_CALCULATOR_EVAL" in calc_src
    assert "Headless AppMCP tool executed successfully." in calc_src
    assert "std::EVENT_IPC_MSG" in calc_src

def test_dialer_dual_mode_appmcp_reactor():
    dialer_src = _read_dialer_main_rs()
    assert "fn handle_appmcp_request" in dialer_src, "Dialer must implement handle_appmcp_request"
    assert "std::appmcp::APPMCP_STATUS_PERMISSION_DENIED" in dialer_src
    assert "std::appmcp::TOOL_ID_DIALER_CALL" in dialer_src
    assert "std::appmcp::TOOL_ID_DIALER_HANGUP" in dialer_src
    assert "std::appmcp::TOOL_ID_DIALER_LOGS" in dialer_src
    assert "Headless AppMCP tool executed successfully." in dialer_src
    assert "std::EVENT_IPC_MSG" in dialer_src

def test_music_dual_mode_appmcp_reactor():
    music_src = _read_music_main_rs()
    assert "fn handle_appmcp_request" in music_src, "Music must implement handle_appmcp_request"
    assert "std::appmcp::APPMCP_STATUS_PERMISSION_DENIED" in music_src
    assert "std::appmcp::TOOL_ID_MUSIC_PLAY" in music_src
    assert "std::appmcp::TOOL_ID_MUSIC_PAUSE" in music_src
    assert "std::appmcp::TOOL_ID_MUSIC_STATUS" in music_src
    assert "std::appmcp::TOOL_ID_MUSIC_LIST" in music_src
    assert "Headless AppMCP tool executed successfully." in music_src
    assert "std::EVENT_IPC_MSG" in music_src


def _registered_tools() -> dict[str, str]:
    """The tools the platform actually registers, from the SDK's own list.

    WHY the SDK and not a hand-written list here: the specification's catalog
    and the registry are two descriptions of one thing, and the registry is the
    thing that answers a request. A hand-written copy of the catalog in the
    test would drift from both and would prove nothing.
    """
    import re

    src = _read_appmcp_rs()
    body = src.split("pub fn populate_canonical", 1)
    assert len(body) == 2, "the SDK no longer has populate_canonical"
    entries = re.findall(
        r"\(\s*(TOOL_ID_[A-Z0-9_]+),\s*b\"([a-z]+\.[a-z_]+)\",",
        body[1],
    )
    assert entries, "the canonical tool list is empty or has changed shape"
    return {constant: name for constant, name in entries}


def test_the_specification_catalog_is_the_registry() -> None:
    """The documented catalog and the registered tools are the same set.

    WHY this case exists: the specification's table had drifted from the
    registry -- it omitted eight registered tools (notes.read, messages.read,
    calendar.date, files.stat, calculator.eval, dialer.call, dialer.logs,
    music.play, music.pause and music.status) and listed a tool no
    application registers. A contributor reading the table would have been
    told about a tool that does not exist and not told about ten that do.
    """
    import re

    spec = (ROOT / "docs" / "APPMCP_SPECIFICATION.md").read_text(encoding="utf-8")
    table = spec.split("## 2. Tool Action Catalog", 1)
    assert len(table) == 2, "the specification no longer has the tool catalog"
    documented = {
        constant: name
        for constant, name in re.findall(
            r"\|\s*`[a-z_]+`\s*\|\s*`([a-z]+\.[a-z_]+)`\s*\|\s*`(TOOL_ID_[A-Z0-9_]+)`",
            table[1],
        )
    }
    # The regex above captures (tool, constant); flip it to constant -> tool.
    documented = {constant: tool for tool, constant in documented.items()}
    registered = _registered_tools()

    missing = sorted(set(registered) - set(documented))
    assert not missing, (
        "the specification's catalog omits registered tools: "
        + ", ".join(f"{name} ({constant})" for constant, name in registered.items() if constant in missing)
    )
    extra = sorted(set(documented) - set(registered))
    assert not extra, (
        "the specification's catalog lists tools no application registers: "
        + ", ".join(f"{name} ({constant})" for constant, name in documented.items() if constant in extra)
    )
    for constant, name in registered.items():
        assert documented[constant] == name, (
            f"the specification names {documented[constant]} for {constant}, "
            f"but the registry names {name}"
        )


def test_the_specification_marks_the_unused_parts_as_unused() -> None:
    """The specification must not present an unimplemented protocol as live.

    WHY: `APPMCP_MSG_DISCOVER` and `APPMCP_MSG_MANIFEST` are defined and
    pinned by tests, but nothing sends or answers them, and the third-party
    tool-registration path has no production caller. A specification that
    lists them beside the working verbs reads as a description of the
    platform's behaviour.
    """
    spec = (ROOT / "docs" / "APPMCP_SPECIFICATION.md").read_text(encoding="utf-8")
    assert "reserved and unused" in spec, (
        "the specification must say that the discovery and manifest verbs are unused"
    )
    assert "register_manifest_tool" in spec, (
        "the specification must name the third-party registration path that is not wired"
    )
    for provider in ("Android intents", "browser DOM", "remote MCP"):
        assert provider in spec, (
            f"the specification must say that {provider} is not a provider today"
        )
