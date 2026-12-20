# Capability Matrix

The authority each native application holds, derived from the kernel rather than
asserted by the applications.

## How this was derived

An application's authority is what the kernel refuses to do for it. The kernel
decides that at the syscall boundary, so every row below is derived by walking
one chain:

```
app source line  ->  SDK entry point  ->  syscall  ->  kernel capability check
```

The kernel's checks live in `kernel/src/syscall/mod.rs`; the SDK entry points
live in `sdk/rust/interos-std/src/`; the application calls live under
`apps/<name>/src/`. The declared side comes from `apps/<name>/manifest.json`,
whose `permissions` array is what the RAPP container carries and what the
device reads when it mints the application's capability table.

Three kinds of finding appear below and they are not the same:

- **Declared but unused** -- the manifest asks for authority the application
  never exercises. It is not a vulnerability, but it is authority in the
  container that no code needs.
- **Used but undeclared** -- the application exercises a capability its
  manifest does not ask for, and a manifest could have asked for it. This is
  the ambient-authority gap: the application runs with authority the
  container never claimed, which means the container cannot be reasoned about
  from its own declaration.
- **Used but not declarable** -- the application exercises a capability that
  no signed manifest may name. The kernel mints that authority to the
  application directly, per audited built-in client, and the manifest cannot
  be a second route to it. This is a smaller problem than the gap above and
  it is recorded per application so that it stays visible.

Where the kernel offers alternatives (`has_capability(A) ||
has_capability(B)`), the row names the alternatives rather than claiming
both are required.

## Structural findings

These are properties of the enforcement path itself rather than of one
application. Each was checked against the source named beside it.

1. **The kernel authorises by capability type, not by the slot the caller
   passes.** The SDK's syscall wrappers pass `RESERVED_CAP_SLOT`, which is
   `0` (`sdk/rust/interos-std/src/lib.rs:105`). The kernel's filesystem
   checks ask the task's capability table for the capability *type* and
   ignore the slot argument (`kernel/src/fs/vfs.rs`, `Vfs::open`, where the
   slot parameter is named `_cap_slot` and the checks are
   `has_capability(CapabilityType::FileSystemRead, ...)`). A slot argument
   therefore proves nothing about which authority was exercised.

2. **The SDK's `cap::*_slot()` helpers are a convenience surface the
   wrappers do not use.** They resolve a capability slot by type
   (`sdk/rust/interos-std/src/lib.rs:2748`-`2805`), but no syscall wrapper
   calls them, because the kernel authorises by type anyway. An application
   that calls `cap_lookup` is doing a pre-check, not the enforcement.

3. **`service_heartbeat` had no capability check, and now has two paths.**
   `kernel/src/syscall/mod.rs` `sys_service_heartbeat` used to resolve a
   `ServiceId` and report liveness with no capability test at all. It now
   asks the caller's table for `SystemControl|INVOKE` bound to
   `SERVICE_MANAGER_OBJECT` -- the same authority `sys_service_recover_failed`
   and `sys_service_stop` demand -- and a caller that holds it refreshes the
   record through `crate::services::heartbeat_as_supervisor`, which refuses a
   record whose named worker has exited so a supervisor refresh cannot keep
   a dead service alive. Every other caller keeps the worker path, where the
   record itself refuses a report from a task it does not name.

4. **The manifest ladder and the kernel agree about the scoped
   `system.control` domains.** The ladder names
   `CAP_SYSTEM_CONTROL_CAMERA` (22) and `CAP_SYSTEM_CONTROL_AUDIO` (21)
   (`tools/interos.py`, `RAPP_CAPABILITY_IDS`), and the kernel enforces
   camera and audio as scoped `SystemControl` objects
   (`kernel/src/syscall/mod.rs`, `sys_camera_capture`). The manifest
   projection binds each id to the matching object
   (`kernel/src/task/user.rs`, `capabilities_from_rapp_with_trust`), and the
   consent surface names each one (`kernel/src/package/dependency.rs`): the
   scoped power id (19) used to project to no permission at all, and now
   projects to the power permission.

5. **The manifest ladder names every capability except the ones that must
   not be declarable.** `ai.inference` (31), `search.service` (32),
   `surface.create` (42), `ai.resource_discovery` (40) and `package.install`
   (41) used to sit outside the manifest ladder, which stopped at 30, so an
   application that exercised one held authority no container could have
   asked for. The ladder now carries ids 1..=32 plus the extension ids 40,
   41 and 42 (`tools/interos.py`, `RAPP_CAPABILITY_IDS`; the kernel's parser
   reads the same set in `kernel/src/package/rapp.rs` as
   `RAPP_CONTIGUOUS_CAPABILITY_ID_MAX` and `RAPP_EXTENSION_CAPABILITY_IDS`),
   the kernel's projection mints each id as the capability type the
   enforcing syscall checks, and the host tool, the Go SDK, the TypeScript
   SDK and the web importer all carry the same table. `package.install` is
   refused for a publisher that is not a platform publisher, so naming it in
   a manifest is not a second way to obtain it.

   The ids the ladder deliberately leaves out are the ones a signed
   container must not be able to ask for. `agent.task` (33) is
   consent-gated per tool at runtime, so a manifest must not route around a
   person's consent; `voice.service` (34) and `audio.capture` (35) are the
   microphone by proxy and the microphone itself; `webview.bridge` (36)
   binds native callbacks into an untrusted script context and
   `webview.service` (37) has no enforcement site at all;
   `crypto.entropy` (38) and `tls.trust.read` (39) are minted by the kernel
   for the audited built-in clients that need them
   (`tests/test_entropy_capability_contract.py`,
   `tests/test_tls_trust_contract.py`); and `ota.management` (43) is the
   operating-system update authority, which the kernel mints to the update
   *service* and to no application, so nothing an application ships may hold it
   (`tests/test_package_signer_binding.py`). The ladder therefore has holes
   in it, and every surface that can build a manifest agrees on the same
   set rather than on a range.

## Summary

| App | Manifest | Declared | Capabilities exercised | Used but undeclared | Used but not declarable |
| --- | --- | --- | --- | --- | --- |
| `agent_manager` | yes | 17 | 18 | 0 | `voice.service` |
| `agent_store` | yes | 5 | 4 | 0 | none |
| `browser` | yes | 15 | 15 | 0 | `crypto.entropy` |
| `calculator` | yes | 10 | 9 | 0 | none |
| `calendar` | yes | 11 | 12 | 0 | `crypto.entropy` |
| `camera` | yes | 9 | 8 | 0 | none |
| `compositor` | yes | 6 | 6 | 0 | none |
| `dialer` | yes | 15 | 13 | 0 | none |
| `file_manager` | yes | 14 | 13 | 0 | none |
| `gallery` | yes | 10 | 9 | 0 | none |
| `launcher` | yes | 19 | 16 | 0 | user/notification objects (no ladder id) |
| `messages` | yes | 13 | 13 | 0 | `crypto.entropy` |
| `music` | yes | 13 | 12 | 0 | none |
| `notes` | yes | 11 | 10 | 0 | none |
| `settings` | yes | 17 | 15 | 0 | active-account user object (no ladder id) |
| `vault` | yes | 8 | 7 | 0 | none |
| `video_player` | yes | 9 | 9 | 0 | none |
| `webview_demo` | yes | 5 | 4 | 0 | none |

Every capability an application exercises that a manifest can name AND the
kernel grants is declared in that application's own `manifest.json`, and the
"Used but undeclared" column is zero for every application; the declaration
contract fails if an application exercises a declarable capability its manifest
does not declare. This matrix records exercised capabilities from its own
evidence tables, so it is not a substitute for a source scan: where the built-in
spawn table does not fund a capability the code calls (a grant gap, not a
declaration gap), the app still fails closed and the divergence is tracked as
an owner decision rather than silently declared here. The last column names the
capabilities an application exercises that no signed manifest may name: the
kernel mints those to the audited built-in clients that need them, and the same
contract fails if the kernel does not mint them to that application.

## `agent_manager`

**Declared** (`apps/agent_manager/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_CONTENT_INDEX`, `CAP_SHM_CONSUMER`, `CAP_FILESYSTEM_WRITE`, `CAP_IPC_SEND`, `CAP_IPC_RECEIVE`, `CAP_REALTIME_CLOCK`, `CAP_STORAGE_RAW`, `CAP_SURFACE_CREATE`, `CAP_SYSTEM_CONTROL`, `CAP_TIMER`, `CAP_AI_INFERENCE`, `CAP_AI_RESOURCE_DISCOVERY`, `CAP_SEARCH_SERVICE`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `service_list` | `system.control` | `apps/agent_manager/src/lib.rs:2262` |
| `ipc_send` | `ai.inference`, `ai.resource_discovery`, `ipc.send`, `search.service` | `apps/agent_manager/src/lib.rs:3403` |
| `receive_any` | `ipc.receive` | `apps/agent_manager/src/main.rs:2112` |
| `settings_get` | `fs.read`, `fs.write` | `apps/agent_manager/src/lib.rs:3466` |
| `rtc_get_time` | `rtc.read` | `apps/agent_manager/src/lib.rs:3539` |
| `storage_query` | `fs.read`, `storage.raw_block` | `apps/agent_manager/src/lib.rs:3551` |
| `shm_pipe_receive` | `shm.consumer` | `apps/agent_manager/src/main.rs:926` |
| `log` | `serial.output` | `apps/agent_manager/src/main.rs:1546` |
| `package_install` | `fs.read`, `fs.write` | `apps/agent_manager/src/main.rs:1728` |
| `get_ticks` | `timer.tick` | `apps/agent_manager/src/main.rs:1806` |
| `event_poll` | `event.poll` | `apps/agent_manager/src/main.rs:1836` |
| `package_uninstall` | `fs.write` | `apps/agent_manager/src/main.rs:2850` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/agent_manager/src/main.rs:7264` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/agent_manager/src/main.rs:7277` |
| `input_event_poll` | `event.poll` | `apps/agent_manager/src/main.rs:7317` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/agent_manager/src/main.rs:7366` |
| `content_index_list` | `content.index_read` | `apps/agent_manager/src/lib.rs:4014` |
| `intent_list` | `content.index_read` | `apps/agent_manager/src/lib.rs:4042` |
| `voice_service_handle` | `voice.service` | `apps/agent_manager/src/main.rs:2579` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: `voice.service` -- the kernel mints the voice-service invocation grant to this application (`kernel/src/task/user.rs`, `spawn_app_agent_manager`) and no signed manifest may name it (`tests/test_app_capability_declaration_contract.py`, `tests/test_qemu_voice_refusal_acceptance.py`)

**`no_std` / `no_main`**: yes (`apps/agent_manager/src/lib.rs`, `apps/agent_manager/src/main.rs`)

## `agent_store`

**Declared** (`apps/agent_store/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_SURFACE_CREATE`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `surface_write` | `framebuffer.direct`, `surface.create` | `apps/agent_store/src/main.rs:77` |
| `log` | `serial.output` | `apps/agent_store/src/main.rs:84` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/agent_store/src/main.rs:97` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/agent_store/src/main.rs:110` |
| `event_poll` | `event.poll` | `apps/agent_store/src/main.rs:114` |
| `input_event_poll` | `event.poll` | `apps/agent_store/src/main.rs:125` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/agent_store/src/main.rs:147` |

The app's one other read -- the package registry (`package_registry`,
`apps/agent_store/src/lib.rs:721`) -- checks no capability in the kernel
today (`sys_package_registry` takes no cap slot and authorises nothing), so
it is not an exercised row here, as it is not for the other callers of that
syscall. `CAP_FILESYSTEM_READ` is declared because the SDK documents the
registry read as requiring it and the kernel mints it to the app; the
declaration is visible below rather than implied.

**Declared but not exercised**: `CAP_FILESYSTEM_READ`

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/agent_store/src/lib.rs`, `apps/agent_store/src/main.rs`)

## `browser`

**Declared** (`apps/browser/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_NETWORK_SOCKET`, `CAP_NETWORK_SEND`, `CAP_NETWORK_RECEIVE`, `CAP_CONTENT_INDEX`, `CAP_CONTENT_INTENT`, `CAP_PROCESS_SPAWN`, `CAP_SURFACE_CREATE`, `CAP_SYSTEM_CONTROL`, `CAP_TIMER`, `CAP_REALTIME_CLOCK`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `get_ticks` | `timer.tick` | `apps/browser/src/http.rs:144` |
| `tcp_recv` | `network.receive` | `apps/browser/src/http.rs:147` |
| `tcp_send` | `network.send` | `apps/browser/src/http.rs:171` |
| `get_random` | `crypto.entropy` | `apps/browser/src/main.rs:845` |
| `net_socket` | `network.socket` | `apps/browser/src/main.rs:2916` |
| `settings_get` | `fs.read`, `fs.write` | `apps/browser/src/main.rs:3070` |
| `settings_set` | `fs.write` | `apps/browser/src/main.rs:3127` |
| `log` | `serial.output` | `apps/browser/src/main.rs:4169` |
| `dns_resolve` | `network.receive`, `network.send`, `network.socket` | `apps/browser/src/main.rs:4353` |
| `app_launch` | `process.spawn`, `system.control` | `apps/browser/src/main.rs:13797` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/browser/src/main.rs:14417` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/browser/src/main.rs:14427` |
| `event_poll` | `event.poll` | `apps/browser/src/main.rs:14462` |
| `input_event_poll` | `event.poll` | `apps/browser/src/main.rs:14474` |
| `net_recvfrom` | `network.receive` | `apps/browser/src/main.rs:14586` |
| `content_index_refresh` | `content.index_read` | `apps/browser/src/main.rs:6546` |
| `content_index_find_path` | `content.index_read` | `apps/browser/src/main.rs:6549` |
| `content_index_list` | `content.index_read` | `apps/browser/src/main.rs:6577` |
| `intent_dispatch` | `content.intent_dispatch` | `apps/browser/src/main.rs:6688` |
| `intent_pending` | `content.index_read` | `apps/browser/src/main.rs:7190` |
| `Reading::now` | `rtc.read` | `apps/browser/src/main.rs:166` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: `crypto.entropy` -- the kernel mints the entropy read to this application (`kernel/src/task/user.rs`, `spawn_app_browser`) and no signed manifest may name it (`tests/test_entropy_capability_contract.py`)

**`no_std` / `no_main`**: yes (`apps/browser/src/js.rs`, `apps/browser/src/main.rs`)

**Transport ceiling**: HTTP/1.1 over TCP, optionally under TLS 1.3. Nothing in
this application can issue, negotiate or parse HTTP/2 or HTTP/3, and the
TLS client offers no ALPN extension at all
(`sdk/rust/interos-std/src/tls/handshake.rs` emits five ClientHello extensions
and none names an application protocol). An origin that answers only over h2 is
not a server this browser can talk to, and the page says so rather than blaming
the answer for being unparseable.

## `calculator`

**Declared** (`apps/calculator/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_IPC_SEND`, `CAP_AI_INFERENCE`, `CAP_SEARCH_SERVICE`, `CAP_SURFACE_CREATE`, `CAP_REALTIME_CLOCK`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `settings_get` | `fs.read`, `fs.write` | `apps/calculator/src/main.rs:114` |
| `log` | `serial.output` | `apps/calculator/src/main.rs:1766` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/calculator/src/main.rs:2121` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/calculator/src/main.rs:2185` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/calculator/src/main.rs:2229` |
| `event_poll` | `event.poll` | `apps/calculator/src/main.rs:2236` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/calculator/src/main.rs:2302` |
| `input_event_poll` | `event.poll` | `apps/calculator/src/main.rs:2317` |
| `Reading::now` | `rtc.read` | `apps/calculator/src/main.rs:78` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/calculator/src/lib.rs`, `apps/calculator/src/main.rs`)

## `calendar`

**Declared** (`apps/calendar/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_IPC_SEND`, `CAP_STORAGE_RAW`, `CAP_REALTIME_CLOCK`, `CAP_AI_INFERENCE`, `CAP_SEARCH_SERVICE`, `CAP_SURFACE_CREATE`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `settings_set` | `fs.write` | `apps/calendar/src/main.rs:92` |
| `settings_get` | `fs.read`, `fs.write` | `apps/calendar/src/main.rs:179` |
| `rtc_get_time` | `rtc.read` | `apps/calendar/src/main.rs:563` |
| `log` | `serial.output` | `apps/calendar/src/main.rs:594` |
| `get_random` | `crypto.entropy` | `apps/calendar/src/main.rs:668` |
| `vault_encrypt_sector` | `storage.raw_block` | `apps/calendar/src/main.rs:674` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/calendar/src/main.rs:3488` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/calendar/src/main.rs:3499` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/calendar/src/main.rs:4111` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/calendar/src/main.rs:4243` |
| `event_poll` | `event.poll` | `apps/calendar/src/main.rs:4316` |
| `input_event_poll` | `event.poll` | `apps/calendar/src/main.rs:4328` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: `crypto.entropy` -- the kernel mints the entropy read to this application (`kernel/src/task/user.rs`, `spawn_app_calendar`) and no signed manifest may name it (`tests/test_entropy_capability_contract.py`)

**`no_std` / `no_main`**: yes (`apps/calendar/src/lib.rs`, `apps/calendar/src/main.rs`)

## `camera`

**Declared** (`apps/camera/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_HARDWARE_IO`, `CAP_SYSTEM_CONTROL`, `CAP_SURFACE_CREATE`, `CAP_REALTIME_CLOCK`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `camera_toggle_flash` | `hardware.port_io`, `system.control` | `apps/camera/src/lib.rs:1637` |
| `camera_autofocus_state` | `hardware.port_io`, `system.control` | `apps/camera/src/lib.rs:1679` |
| `camera_capture` | `hardware.port_io`, `system.control` | `apps/camera/src/lib.rs:1920` |
| `service_package_launch` | `fs.read`, `system.control` | `apps/camera/src/lib.rs:2031` |
| `settings_get` | `fs.read`, `fs.write` | `apps/camera/src/main.rs:318` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/camera/src/main.rs:1929` |
| `log` | `serial.output` | `apps/camera/src/main.rs:1947` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/camera/src/main.rs:2368` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/camera/src/main.rs:2385` |
| `event_poll` | `event.poll` | `apps/camera/src/main.rs:2389` |
| `input_event_poll` | `event.poll` | `apps/camera/src/main.rs:2445` |
| `Reading::now` | `rtc.read` | `apps/camera/src/main.rs:35` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/camera/src/lib.rs`, `apps/camera/src/main.rs`)

## `compositor`

**Declared** (`apps/compositor/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_TIMER`, `CAP_SYSTEM_CONTROL`, `CAP_SURFACE_CREATE`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `log` | `serial.output` | `apps/compositor/src/main.rs:204` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/compositor/src/main.rs:221` |
| `get_ticks` | `timer.tick` | `apps/compositor/src/main.rs:226` |
| `event_poll` | `event.poll` | `apps/compositor/src/main.rs:250` |
| `service_heartbeat` | `system.control` | `apps/compositor/src/main.rs:232` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/compositor/src/lib.rs`, `apps/compositor/src/main.rs`)

## `dialer`

**Declared** (`apps/dialer/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_IPC_SEND`, `CAP_PROCESS_SPAWN`, `CAP_SYSTEM_CONTROL`, `CAP_AUDIO_STREAM`, `CAP_AI_INFERENCE`, `CAP_SEARCH_SERVICE`, `CAP_SURFACE_CREATE`, `CAP_CONTENT_INDEX`, `CAP_SYSTEM_CONTROL_AUDIO`, `CAP_REALTIME_CLOCK`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `settings_get` | `fs.read`, `fs.write` | `apps/dialer/src/lib.rs:798` |
| `settings_set` | `fs.write` | `apps/dialer/src/lib.rs:806` |
| `log` | `serial.output` | `apps/dialer/src/main.rs:295` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/dialer/src/main.rs:351` |
| `app_launch` | `process.spawn`, `system.control` | `apps/dialer/src/main.rs:377` |
| `audio_stream_open` | `audio.stream` | `apps/dialer/src/main.rs:1253` |
| `audio_stream_write` | `audio.stream` | `apps/dialer/src/main.rs:1263` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/dialer/src/main.rs:6524` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/dialer/src/main.rs:6627` |
| `event_poll` | `event.poll` | `apps/dialer/src/main.rs:6554` |
| `input_event_poll` | `event.poll` | `apps/dialer/src/main.rs:6648` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/dialer/src/main.rs:6689` |
| `content_index_find_path` | `content.index_read` | `apps/dialer/src/main.rs:1203` |
| `content_index_search_mime` | `content.index_read` | `apps/dialer/src/main.rs:1380` |
| `audio_play_tone` | `system.control` | `apps/dialer/src/main.rs:1242` |
| `Reading::now` | `rtc.read` | `apps/dialer/src/main.rs:3457` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/dialer/src/lib.rs`, `apps/dialer/src/main.rs`)

## `file_manager`

**Declared** (`apps/file_manager/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_TIMER`, `CAP_IPC_SEND`, `CAP_STORAGE_RAW`, `CAP_AI_INFERENCE`, `CAP_SEARCH_SERVICE`, `CAP_SURFACE_CREATE`, `CAP_CONTENT_INDEX`, `CAP_CONTENT_INTENT`, `CAP_REALTIME_CLOCK`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `settings_get` | `fs.read`, `fs.write` | `apps/file_manager/src/main.rs:293` |
| `log` | `serial.output` | `apps/file_manager/src/main.rs:318` |
| `get_ticks` | `timer.tick` | `apps/file_manager/src/main.rs:3920` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/file_manager/src/main.rs:4212` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/file_manager/src/main.rs:4381` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/file_manager/src/main.rs:4974` |
| `storage_query` | `fs.read`, `storage.raw_block` | `apps/file_manager/src/main.rs:5230` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/file_manager/src/main.rs:5242` |
| `event_poll` | `event.poll` | `apps/file_manager/src/main.rs:5285` |
| `input_event_poll` | `event.poll` | `apps/file_manager/src/main.rs:5311` |
| `content_index_list` | `content.index_read` | `apps/file_manager/src/main.rs:648` |
| `content_index_search_name` | `content.index_read` | `apps/file_manager/src/main.rs:1031` |
| `intent_list` | `content.index_read` | `apps/file_manager/src/lib.rs:677` |
| `intent_dispatch` | `content.intent_dispatch` | `apps/file_manager/src/main.rs:1758` |
| `Reading::now` | `rtc.read` | `apps/file_manager/src/main.rs:3038` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/file_manager/src/lib.rs`, `apps/file_manager/src/main.rs`)

## `gallery`

**Declared** (`apps/gallery/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_CONTENT_INDEX`, `CAP_CONTENT_INTENT`, `CAP_SURFACE_CREATE`, `CAP_TIMER`, `CAP_REALTIME_CLOCK`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `get_ticks` | `timer.tick` | `apps/gallery/src/main.rs:142` |
| `settings_get` | `fs.read`, `fs.write` | `apps/gallery/src/main.rs:873` |
| `log` | `serial.output` | `apps/gallery/src/main.rs:978` |
| `settings_set` | `fs.write` | `apps/gallery/src/main.rs:2094` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/gallery/src/main.rs:6131` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/gallery/src/main.rs:6152` |
| `event_poll` | `event.poll` | `apps/gallery/src/main.rs:6159` |
| `input_event_poll` | `event.poll` | `apps/gallery/src/main.rs:6273` |
| `content_index_find_path` | `content.index_read` | `apps/gallery/src/main.rs:1484` |
| `intent_resolve` | `content.index_read` | `apps/gallery/src/main.rs:1489` |
| `intent_dispatch` | `content.intent_dispatch` | `apps/gallery/src/main.rs:1463` |
| `intent_pending` | `content.index_read` | `apps/gallery/src/main.rs:1613` |
| `content_index_refresh` | `content.index_read` | `apps/gallery/src/main.rs:1646` |
| `content_index_list` | `content.index_read` | `apps/gallery/src/main.rs:1769` |
| `intent_list` | `content.index_read` | `apps/gallery/src/main.rs:5252` |
| `Reading::now` | `rtc.read` | `apps/gallery/src/main.rs:4979` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/gallery/src/lib.rs`, `apps/gallery/src/main.rs`)

## `launcher`

**Declared** (`apps/launcher/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_TIMER`, `CAP_IPC_SEND`, `CAP_PROCESS_SPAWN`, `CAP_STORAGE_RAW`, `CAP_SHM_CONSUMER`, `CAP_SYSTEM_CONTROL`, `CAP_AI_INFERENCE`, `CAP_SEARCH_SERVICE`, `CAP_SURFACE_CREATE`, `CAP_IPC_RECEIVE`, `CAP_SURFACE_CAPTURE`, `CAP_REALTIME_CLOCK`, `CAP_SYSTEM_CONTROL_AUDIO`, `CAP_SYSTEM_CONTROL_POWER`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `get_ticks` | `timer.tick` | `apps/launcher/src/main.rs:399` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/launcher/src/main.rs:425` |
| `settings_get` | `fs.read`, `fs.write` | `apps/launcher/src/main.rs:1084` |
| `log` | `serial.output` | `apps/launcher/src/main.rs:1219` |
| `storage_query` | `fs.read`, `storage.raw_block` | `apps/launcher/src/main.rs:1569` |
| `service_list` | `system.control` | `apps/launcher/src/main.rs:1895` |
| `app_launch` | `process.spawn`, `system.control` | `apps/launcher/src/main.rs:2915` |
| `settings_set` | `fs.write` | `apps/launcher/src/main.rs:2929` |
| `window_list` | `framebuffer.direct` | `apps/launcher/src/main.rs:2996` |
| `window_set_geometry` | `framebuffer.direct`, `surface.create` | `apps/launcher/src/main.rs:3795` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/launcher/src/main.rs:4265` |
| `event_poll` | `event.poll` | `apps/launcher/src/main.rs:4351` |
| `input_event_poll` | `event.poll` | `apps/launcher/src/main.rs:4436` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/launcher/src/search.rs:904` |
| `shm_pipe_receive` | `shm.consumer` | `apps/launcher/src/search.rs:962` |
| `receive_any` | `ipc.receive` | `apps/launcher/src/search.rs:710` |
| `surface_capture` | `surface.capture` | `apps/launcher/src/screens/activity.rs:100` |
| `Reading::now` | `rtc.read` | `apps/launcher/src/main.rs:1422` |
| `audio_query_volume` | `system.control` | `apps/launcher/src/main.rs:3771` |
| `audio_set_volume` | `system.control` | `apps/launcher/src/main.rs:3787` |
| `audio_haptic_click` | `system.control` | `apps/launcher/src/main.rs:5619` |
| `device_power` | `system.control` | `apps/launcher/src/main.rs:4283` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none in the manifest ladder, but the launcher also exercises object-scoped system.control on the user-control (OWNER/GUEST) and notification-control objects. Those object scopes carry no ladder id and the kernel mints them directly (`kernel/src/services.rs:360-383`); no signed manifest may name them, and the generic CAP_SYSTEM_CONTROL the manifest declares binds object 0, which authorizes none of these object-scoped checks.

**`no_std` / `no_main`**: yes (`apps/launcher/src/icons.rs`, `apps/launcher/src/layout.rs`)

## `messages`

**Declared** (`apps/messages/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_IPC_SEND`, `CAP_PROCESS_SPAWN`, `CAP_STORAGE_RAW`, `CAP_SYSTEM_CONTROL`, `CAP_AI_INFERENCE`, `CAP_SEARCH_SERVICE`, `CAP_SURFACE_CREATE`, `CAP_REALTIME_CLOCK`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `settings_get` | `fs.read`, `fs.write` | `apps/messages/src/contacts.rs:141` |
| `settings_set` | `fs.write` | `apps/messages/src/contacts.rs:195` |
| `app_launch` | `process.spawn`, `system.control` | `apps/messages/src/contacts.rs:198` |
| `log` | `serial.output` | `apps/messages/src/main.rs:112` |
| `get_random` | `crypto.entropy` | `apps/messages/src/main.rs:398` |
| `vault_encrypt_sector` | `storage.raw_block` | `apps/messages/src/main.rs:410` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/messages/src/main.rs:5127` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/messages/src/main.rs:5353` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/messages/src/main.rs:5411` |
| `event_poll` | `event.poll` | `apps/messages/src/main.rs:5444` |
| `input_event_poll` | `event.poll` | `apps/messages/src/main.rs:5473` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/messages/src/main.rs:5539` |
| `Reading::now` | `rtc.read` | `apps/messages/src/main.rs:2665` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: `crypto.entropy` -- the kernel mints the entropy read to this application (`kernel/src/task/user.rs`, `spawn_app_messages`) and no signed manifest may name it (`tests/test_entropy_capability_contract.py`)

**`no_std` / `no_main`**: yes (`apps/messages/src/gsm.rs`, `apps/messages/src/main.rs`)

## `music`

**Declared** (`apps/music/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_AUDIO_STREAM`, `CAP_CONTENT_INDEX`, `CAP_AI_INFERENCE`, `CAP_IPC_SEND`, `CAP_SEARCH_SERVICE`, `CAP_SURFACE_CREATE`, `CAP_TIMER`, `CAP_REALTIME_CLOCK`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `settings_set` | `fs.write` | `apps/music/src/lib.rs:546` |
| `settings_get` | `fs.read`, `fs.write` | `apps/music/src/lib.rs:1439` |
| `log` | `serial.output` | `apps/music/src/main.rs:276` |
| `get_ticks` | `timer.tick` | `apps/music/src/main.rs:2907` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/music/src/main.rs:3631` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/music/src/main.rs:3801` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/music/src/main.rs:3832` |
| `event_poll` | `event.poll` | `apps/music/src/main.rs:3853` |
| `input_event_poll` | `event.poll` | `apps/music/src/main.rs:3865` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/music/src/main.rs:3881` |
| `audio_stream_open` | `audio.stream` | `apps/music/src/playback.rs:384` |
| `audio_stream_status` | `audio.stream` | `apps/music/src/playback.rs:711` |
| `audio_stream_write` | `audio.stream` | `apps/music/src/playback.rs:773` |
| `content_index_refresh` | `content.index_read` | `apps/music/src/library.rs:282` |
| `intent_pending` | `content.index_read` | `apps/music/src/main.rs:283` |
| `Reading::now` | `rtc.read` | `apps/music/src/main.rs:1930` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/music/src/art.rs`, `apps/music/src/main.rs`)

## `notes`

**Declared** (`apps/notes/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_REALTIME_CLOCK`, `CAP_CONTENT_INDEX`, `CAP_AI_INFERENCE`, `CAP_IPC_SEND`, `CAP_SEARCH_SERVICE`, `CAP_SURFACE_CREATE`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `log` | `serial.output` | `apps/notes/src/main.rs:319` |
| `settings_get` | `fs.read`, `fs.write` | `apps/notes/src/main.rs:500` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/notes/src/main.rs:3014` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/notes/src/main.rs:3189` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/notes/src/main.rs:3286` |
| `event_poll` | `event.poll` | `apps/notes/src/main.rs:3315` |
| `input_event_poll` | `event.poll` | `apps/notes/src/main.rs:3327` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/notes/src/main.rs:3342` |
| `content_index_refresh` | `content.index_read` | `apps/notes/src/library.rs:171` |
| `Reading::now` | `rtc.read` | `apps/notes/src/main.rs:630` |
| `Reading::now` | `rtc.read` | `apps/notes/src/main.rs:930` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/notes/src/lib.rs`, `apps/notes/src/main.rs`)

## `settings`

**Declared** (`apps/settings/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_CONTENT_INDEX`, `CAP_AI_INFERENCE`, `CAP_IPC_SEND`, `CAP_PROCESS_SPAWN`, `CAP_REALTIME_CLOCK`, `CAP_SEARCH_SERVICE`, `CAP_STORAGE_RAW`, `CAP_SURFACE_CREATE`, `CAP_SYSTEM_CONTROL`, `CAP_TIMER`, `CAP_SYSTEM_CONTROL_POWER`, `CAP_SYSTEM_CONTROL_SENSOR`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `settings_get` | `fs.read`, `fs.write` | `apps/settings/src/main.rs:203` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/settings/src/main.rs:700` |
| `log` | `serial.output` | `apps/settings/src/main.rs:746` |
| `storage_query` | `fs.read`, `storage.raw_block` | `apps/settings/src/main.rs:1154` |
| `settings_set` | `fs.write` | `apps/settings/src/main.rs:1223` |
| `rtc_get_time` | `rtc.read` | `apps/settings/src/main.rs:1305` |
| `get_ticks` | `timer.tick` | `apps/settings/src/main.rs:1374` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/settings/src/main.rs:8361` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/settings/src/main.rs:8401` |
| `app_launch` | `process.spawn`, `system.control` | `apps/settings/src/main.rs:8457` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/settings/src/main.rs:8804` |
| `event_poll` | `event.poll` | `apps/settings/src/main.rs:8907` |
| `input_event_poll` | `event.poll` | `apps/settings/src/main.rs:8992` |
| `intent_pending` | `content.index_read` | `apps/settings/src/main.rs:1861` |
| `content_index_find_path` | `content.index_read` | `apps/settings/src/main.rs:1959` |
| `intent_list` | `content.index_read` | `apps/settings/src/main.rs:4035` |
| `intent_resolve` | `content.index_read` | `apps/settings/src/main.rs:4077` |
| `battery_query` | `system.control` | `apps/settings/src/main.rs:899` |
| `sensor_read` | `system.control` | `apps/settings/src/main.rs:1033` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none in the manifest ladder, but settings also exercises object-scoped system.control on the user-control object of the active account (user_unlock and user_get_lock_state at `apps/settings/src/main.rs:1693`, `:1638`, `:1680`, `:1698`), which the kernel mints to the active uid only (`kernel/src/task/user.rs:1455-1462`); no ladder id exists for that object and no signed manifest may name it.

**`no_std` / `no_main`**: yes (`apps/settings/src/lib.rs`, `apps/settings/src/main.rs`)

## `vault`

**Declared** (`apps/vault/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_STORAGE_RAW`, `CAP_SURFACE_CREATE`, `CAP_REALTIME_CLOCK`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `log` | `serial.output` | `apps/vault/src/main.rs:206` |
| `devfs_read` | `fs.read`, `fs.write` | `apps/vault/src/main.rs:241` |
| `vault_encrypt_sector` | `storage.raw_block` | `apps/vault/src/main.rs:310` |
| `vault_decrypt_sector` | `storage.raw_block` | `apps/vault/src/main.rs:314` |
| `settings_set` | `fs.write` | `apps/vault/src/main.rs:408` |
| `settings_get` | `fs.read`, `fs.write` | `apps/vault/src/main.rs:416` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/vault/src/main.rs:2598` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/vault/src/main.rs:2644` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/vault/src/main.rs:2666` |
| `event_poll` | `event.poll` | `apps/vault/src/main.rs:2697` |
| `input_event_poll` | `event.poll` | `apps/vault/src/main.rs:2717` |
| `Reading::now` | `rtc.read` | `apps/vault/src/main.rs:1788` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/vault/src/lib.rs`, `apps/vault/src/main.rs`)

## `video_player`

**Declared** (`apps/video_player/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_AUDIO_STREAM`, `CAP_SURFACE_CREATE`, `CAP_TIMER`, `CAP_CONTENT_INDEX`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `settings_get` | `fs.read`, `fs.write` | `apps/video_player/src/main.rs:206` |
| `log` | `serial.output` | `apps/video_player/src/main.rs:2362` |
| `audio_stream_open` | `audio.stream` | `apps/video_player/src/main.rs:2408` |
| `get_ticks` | `timer.tick` | `apps/video_player/src/main.rs:2414` |
| `audio_stream_write` | `audio.stream` | `apps/video_player/src/main.rs:2555` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/video_player/src/main.rs:4931` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/video_player/src/main.rs:4941` |
| `event_poll` | `event.poll` | `apps/video_player/src/main.rs:4955` |
| `input_event_poll` | `event.poll` | `apps/video_player/src/main.rs:4968` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/video_player/src/main.rs:4976` |
| `intent_pending` | `content.index_read` | `apps/video_player/src/main.rs:2810` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/video_player/src/lib.rs`, `apps/video_player/src/main.rs`)

## `webview_demo`

**Declared** (`apps/webview_demo/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_SURFACE_CREATE`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `log` | `serial.output` | `apps/webview_demo/src/main.rs:48` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/webview_demo/src/main.rs:64` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/webview_demo/src/main.rs:76` |
| `event_poll` | `event.poll` | `apps/webview_demo/src/main.rs:103` |
| `input_event_poll` | `event.poll` | `apps/webview_demo/src/main.rs:110` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/webview_demo/src/main.rs:49` |

**Declared but not exercised**: `CAP_FILESYSTEM_READ`

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/webview_demo/src/lib.rs`, `apps/webview_demo/src/main.rs`)

## Service Authority

The applications above are the ring of clients the kernel serves. The
services are the other ring, and their authority is not declared in a
`manifest.json` at all: the kernel mints it when it starts the service.
`kernel/src/services.rs:324` `capability_policy` is the kernel's
per-service grant table, and the service-side counterpart of this
document -- the per-service budgets beside it live in `resource_limits`
(`kernel/src/services.rs:725`). The facts that carry weight:

- Only `ServiceId::Storage` holds `ModelArtifactLifecycle`
  (`kernel/src/services.rs:409`). Publication of model bytes is a storage
  decision, so no application receives it merely for holding ordinary
  filesystem write access.
- `Inference` (`kernel/src/services.rs:433`) and `Search`
  (`kernel/src/services.rs:471`) hold `MemoryHeap`. Each of them runs the
  device's own engine -- the inference run and the corpus embedding -- and
  without the grant the allocation is refused and the service answers
  "no model here" about a model the device holds.
- `ServiceId::Update` holds `OtaManagement` without filesystem write
  (`kernel/src/services.rs:527`-`531`): the kernel verifies the signed
  package and mediates inactive-slot writes behind that one authority,
  so Ring 3 needs no raw block or general filesystem write.
- The `Launcher` is the only `ShmConsumer` (`kernel/src/services.rs:397`),
  `SurfaceCapture` (`kernel/src/services.rs:356`) and `ProcessSpawn`
  (`kernel/src/services.rs:344`) holder. Seeing another app's screen and
  launching one are shell powers, so the system names them at the one
  service that may hold them.
- `ServiceId::Voice` holds no `MemoryHeap`
  (`kernel/src/services.rs:502`-`511`), so the Whisper/Kokoro full-graph
  gates cannot lift without a capability grant (see
  `docs/SPEECH_RECOGNITION.md`).

## Gaps

### Used but not declared (ambient authority)

None. Every capability each application exercises at runtime that a manifest
can name is declared in that application's own `manifest.json`, and
`tests/test_app_capability_declaration_contract.py` fails loudly if that
stops being true.

### Used but not declarable (kernel-minted grants)

These are the capabilities an application exercises that no signed manifest
may name, because the kernel mints that authority itself to the audited
built-in clients that need it. They are not ambient authority -- the kernel
hands each of them to the application that needs it, in
`kernel/src/task/user.rs`, and the manifest is not a way around that -- but
they are listed because the manifest cannot describe them and a reader of
the container alone would not see them.

- **`browser`** exercises `crypto.entropy`, which the kernel mints to it and
  which a signed manifest may not name
  (`tests/test_entropy_capability_contract.py`).
- **`calendar`** exercises `crypto.entropy`, which the kernel mints to it and
  which a signed manifest may not name
  (`tests/test_entropy_capability_contract.py`).
- **`messages`** exercises `crypto.entropy`, which the kernel mints to it and
  which a signed manifest may not name
  (`tests/test_entropy_capability_contract.py`).
- **`agent_manager`** exercises `voice.service`, which the kernel mints to it
  and which a signed manifest may not name (`kernel/src/task/user.rs`,
  `spawn_app_agent_manager`); the QEMU journey
  `tests/test_qemu_voice_refusal_acceptance.py` proves the refusal path the
  grant makes reachable. The grant is the voice service's invocation
  authority and nothing wider: microphone capture stays behind the separate
  `audio.capture` gate that no application can hold.

- **`launcher`** exercises object-scoped system.control on the user-control (OWNER/GUEST) and notification-control objects, which carry no ladder id and are minted by the kernel directly (`kernel/src/services.rs:360-383`); no signed manifest may name those object scopes.
- **`settings`** exercises object-scoped system.control on the active account's user-control object (`kernel/src/task/user.rs:1455-1462`), which carries no ladder id and is minted directly; no signed manifest may name it.

### Declared but not exercised

These are declarations of authority the current code paths do not reach.
They are not ambient authority -- the container claims more than it uses,
not less -- and they are listed so that the claim is visible rather than
implied.

- **`agent_store`** declares `CAP_FILESYSTEM_READ` and never exercises it: the package-registry syscall checks no capability in the kernel, and the declaration holds the authority the SDK documents for that read.
- **`webview_demo`** declares `CAP_FILESYSTEM_READ` and never exercises it.

Both are deliberately KEPT rather than removed. Removing them silently would leave the SDK asserting a container contract that nobody carries (`sys_package_registry` documents a FileSystemRead requirement the kernel does not enforce, `sdk/rust/interos-std/src/lib.rs:1148`) while the kernel still mints the capability to the built-in host (`kernel/src/task/user.rs`, the agent_store and webview_demo spawn tables). agent_store's copy becomes used through `fs_list` in the concurrent Agent Store batch; webview_demo's stays unused. Removal is a separate decision to take together with the B-2 `sys_package_registry` gate, not a silent manifest edit.

The webview bridge (`webview.bridge`, id 36) is the other authority a
manifest cannot describe: the kernel mints it to the built-in webview host
(`kernel/src/task/user.rs`, `spawn_app_webview_demo`) because it binds native
callbacks into an untrusted script context, and the demonstrator does not
call it yet.

### Applications with no manifest

None. All 18 applications declare a `manifest.json`, and
`tests/test_app_capability_declaration_contract.py` fails if one of them
loses it.

