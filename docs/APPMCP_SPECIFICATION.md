# Sovereign AppMCP Specification (Model Context Protocol for InterOS Apps)

The **Sovereign AppMCP (Application Model Context Protocol)** is a `#![no_std]`, zero-heap-allocation IPC protocol designed for InterOS Core. It enables local on-device AI inference service (`aid`, Service 12) and the system Agent Manager (`agent_manager`) to discover, inspect, and invoke tool actions across native applications in both headless and interactive graphical modes.

---

## 1. Wire Protocol Specification (`IPC_MAX_PAYLOAD = 64`)

All AppMCP messages conform strictly to the 64-byte microkernel mailbox capacity defined in `kernel/src/ipc/mod.rs`:

```rust
pub const APPMCP_MAGIC_REQUEST: u32  = 0x4D43_5051; // b"MCPQ"
pub const APPMCP_MAGIC_RESPONSE: u32 = 0x4D43_5052; // b"MCPR"

pub const APPMCP_MSG_INVOKE: u32     = 0x4D43_5049; // b"MCPI"
pub const APPMCP_MSG_RESPONSE: u32   = 0x4D43_5052; // b"MCPR"
pub const APPMCP_MSG_DISCOVER: u32   = 0x4D43_5044; // b"MCPD"
pub const APPMCP_MSG_MANIFEST: u32   = 0x4D43_504D; // b"MCPM"
```

### 1.1 `AppMcpRequest` (64 bytes, 8-byte natural alignment)

```rust
#[repr(C)]
pub struct AppMcpRequest {
    pub cap_handle: u64,           // Bytes 0..8: Generation-counted capability handle
    pub magic: u32,                // Bytes 8..12: 0x4D43_5051
    pub tool_id: u32,              // Bytes 12..16: 32-bit unique Tool ID
    pub token: u32,                // Bytes 16..20: Correlation sequence token
    pub pipe_id: u32,              // Bytes 20..24: SHM pipe ID (u32::MAX if inline)
    pub payload_len: u32,          // Bytes 24..28: Payload byte count
    pub inline_payload: [u8; 36],  // Bytes 28..64: Inline parameters
}
const _: () = assert!(core::mem::size_of::<AppMcpRequest>() == 64);
```

### 1.2 `AppMcpResponse` (64 bytes, 4-byte natural alignment)

```rust
#[repr(C)]
pub struct AppMcpResponse {
    pub magic: u32,               // Bytes 0..4: 0x4D43_5052
    pub status: u32,              // Bytes 4..8: Status code (0 = SUCCESS)
    pub tool_id: u32,             // Bytes 8..12: Tool ID that was executed
    pub token: u32,               // Bytes 12..16: Correlation sequence token
    pub pipe_id: u32,             // Bytes 16..20: SHM pipe ID (u32::MAX if inline)
    pub output_len: u32,          // Bytes 20..24: Output byte count
    pub inline_output: [u8; 40],  // Bytes 24..64: Inline result buffer
}
const _: () = assert!(core::mem::size_of::<AppMcpResponse>() == 64);
```

### 1.3 Status Codes

```rust
pub const APPMCP_STATUS_SUCCESS: u32            = 0;
pub const APPMCP_STATUS_PERMISSION_DENIED: u32  = 1;
pub const APPMCP_STATUS_INVALID_HANDLE: u32     = 2;
pub const APPMCP_STATUS_TOOL_NOT_FOUND: u32     = 3;
pub const APPMCP_STATUS_INVALID_ARGUMENTS: u32  = 4;
pub const APPMCP_STATUS_STORAGE_FULL: u32       = 5;
pub const APPMCP_STATUS_UNAVAILABLE: u32        = 6;
pub const APPMCP_STATUS_INTERNAL_ERROR: u32     = 7;
pub const APPMCP_STATUS_NOT_FOUND: u32          = 8;
```

---

## 2. Tool Action Catalog

This table is the tools the platform **registers today** — the list in
`DynamicToolRegistry::populate_canonical`
(`sdk/rust/interos-std/src/appmcp.rs`). Every one of them is served by a
native application that answers `APPMCP_MSG_INVOKE` in its own event loop.

The required authority is the same for all of them: the kernel's
`CapabilityType::AgentTask` (raw type 33, NOT the permission-space number
15, which is `ShmProducer`), exercised with `Rights::INVOKE` and scoped to
the bounded tool domain `0x1F`. The receiver-side check is syscall 166
(`sys_appmcp_authorize`), which resolves the handle in the **sender's** own
capability table by generation; the sender's request cannot name the
authority, because the sender is the router's stamp and not the request's
word.

What differs per tool is the **risk class** (what the tool does) and the
**consent class** (whether the person is asked first). Platform policy
clamps the consent class: a security-sensitive tool can never be
`AlwaysAllow` or `AllowSession`, a tool with an external consequence can
never be `AlwaysAllow`, and a registering application can never grant
itself `AllowOnce`.

| Application | Tool | Constant | Risk class | Consent class | Mutation & output |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `notes` | `notes.create` | `TOOL_ID_NOTES_CREATE` | PersonalMutation | AlwaysAsk | Appends text to user notes. |
| `notes` | `notes.list` | `TOOL_ID_NOTES_LIST` | Observe | AlwaysAllow | Lists existing note summaries. |
| `notes` | `notes.read` | `TOOL_ID_NOTES_READ` | Observe | AlwaysAllow | Reads the full text of a note by id. |
| `notes` | `notes.delete` | `TOOL_ID_NOTES_DELETE` | PersonalMutation | AlwaysAsk | Removes a note permanently. |
| `messages` | `messages.send` | `TOOL_ID_MESSAGES_SEND_SMS` | ExternalConsequence | AlwaysAsk | Sends a text message to a contact. |
| `messages` | `messages.list` | `TOOL_ID_MESSAGES_LIST` | Observe | AlwaysAllow | Lists conversation threads. |
| `messages` | `messages.read` | `TOOL_ID_MESSAGES_READ` | Observe | AlwaysAllow | Reads the messages in a thread. |
| `calendar` | `calendar.schedule` | `TOOL_ID_CALENDAR_SCHEDULE` | PersonalMutation | AlwaysAsk | Creates a calendar appointment. |
| `calendar` | `calendar.list` | `TOOL_ID_CALENDAR_LIST` | Observe | AlwaysAllow | Lists scheduled calendar events. |
| `calendar` | `calendar.date` | `TOOL_ID_CALENDAR_GET_DATE` | Observe | AlwaysAllow | Reads the current system date and time. |
| `file_manager` | `files.list` | `TOOL_ID_FILES_LIST` | Observe | AlwaysAllow | Lists files in an authorized directory. |
| `file_manager` | `files.read` | `TOOL_ID_FILES_READ` | Observe | AlwaysAllow | Reads file contents. |
| `file_manager` | `files.write` | `TOOL_ID_FILES_WRITE` | PersonalMutation | AlwaysAsk | Writes data to a file. |
| `file_manager` | `files.stat` | `TOOL_ID_FILES_STAT` | Observe | AlwaysAllow | Queries file attributes and size. |
| `settings` | `settings.get` | `TOOL_ID_SETTINGS_GET` | Observe | AlwaysAllow | Reads a system configuration value. |
| `settings` | `settings.set` | `TOOL_ID_SETTINGS_SET` | Reversible | AlwaysAsk | Modifies a system setting. |
| `calculator` | `calculator.eval` | `TOOL_ID_CALCULATOR_EVAL` | Observe | AlwaysAllow | Evaluates an arithmetic expression. |
| `dialer` | `dialer.call` | `TOOL_ID_DIALER_CALL` | ExternalConsequence | AlwaysAsk | Initiates a telephony voice call. |
| `dialer` | `dialer.logs` | `TOOL_ID_DIALER_LOGS` | Observe | AlwaysAllow | Reads recent call history. |
| `music` | `music.play` | `TOOL_ID_MUSIC_PLAY` | Reversible | AlwaysAllow | Starts audio playback. |
| `music` | `music.pause` | `TOOL_ID_MUSIC_PAUSE` | Reversible | AlwaysAllow | Pauses active playback. |
| `music` | `music.status` | `TOOL_ID_MUSIC_STATUS` | Observe | AlwaysAllow | Queries track and playing state. |

### 2.1 What is NOT a tool today

This list is the boundary of the platform, and a contributor reading the
specification should not have to guess where it ends.

- **Two of the constants are aliases.** `TOOL_ID_MESSAGES_LIST` is
  `TOOL_ID_MESSAGES_LIST_THREADS`, and `TOOL_ID_CALENDAR_LIST` is
  `TOOL_ID_CALENDAR_LIST_EVENTS`. They are the same wire value; the table
  names the one the registry itself uses.

- **Tool ids that exist but are not registered.** `TOOL_ID_MESSAGES_DELETE`,
  `TOOL_ID_DIALER_HANGUP` and `TOOL_ID_MUSIC_LIST` are defined in the SDK
  because the ids are a wire namespace, but no application registers them
  and no receiver answers them. A caller that sends one gets the
  not-found answer; it is not a tool that silently does nothing.
- **`APPMCP_MSG_DISCOVER` (`MCPD`) and `APPMCP_MSG_MANIFEST` (`MCPM`) are
  reserved and unused.** They are defined, pinned by tests and specified,
  but nothing sends or answers them. Discovery today is in-process: the
  registry is populated by the service and consulted directly. A protocol
  that carries discovery over the wire does not exist yet.
- **No third-party tool registration is wired to production.** The SDK's
  `register_manifest_tool` / `revoke_package_tools` exist, and a package
  may carry a manifest payload, but no production caller registers a
  package's tools, and the kernel's install path parses no tool manifest.
  The lifecycle is SDK-and-test only.
- **Only native applications are providers.** Android intents, Android
  content providers, browser DOM interaction, remote MCP servers and the
  platform's own service APIs (inference, search, voice) are **not**
  AppMCP providers today. The services are reachable only through their own
  message types. "AppMCP as the primary structured execution interface" is
  the direction of travel, not the current state.

### 2.2 How a dynamic tool is named

A tool that no canonical constant names gets its id from
`compute_dynamic_tool_id(package_id, tool_name)`: the 32-bit FNV-1a of the
package id, then `/`, then the tool name. The value is the hash and nothing
more — no bit is reserved for "dynamic", so a caller must not read one out
of it. The canonical ids are four ASCII bytes whose top byte is a letter,
and a dynamic id that collides with a registered one is **refused** at
registration rather than overwriting it.

---

## 3. Dual-Mode Reactor Architecture

Native InterOS applications execute in one of two modes:
1. **Interactive Graphical Mode**: When launched by Launcher, a KMS client surface (`z=200`) is allocated. The event loop polls both `EVENT_TOUCH_INPUT` and `EVENT_IPC_MSG`. Tool requests received while running update the internal store and trigger a clean UI redraw and `surface_flip()`.
2. **Headless Agent Mode**: When launched without an allocated display surface, the application inspects the IPC mailbox. If an `APPMCP_MSG_INVOKE` message is pending, it executes the tool action, replies with `APPMCP_MSG_RESPONSE`, and exits cleanly with status 0. If no tool intent is pending, it exits with status 1.

---

## 4. Zero Ambient Authority Guarantees

- **No Root or Arbitrary Shell**: AI models and agent processes possess zero ambient authority. They cannot execute arbitrary shell commands, raw memory mutations, or unbrokered VFS accesses.
- **Explicit Broker Grants**: Tool requests with `cap_handle == 0` or carrying revoked capabilities are rejected with `APPMCP_STATUS_PERMISSION_DENIED`.
- **Model Output Untrusted**: Model proposals are treated as unvalidated input and must pass through strict bounds checking, argument delimiters (`\|`), and type parsers before state mutation.
