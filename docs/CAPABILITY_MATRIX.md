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
   `0` (`sdk/rust/interos-std/src/lib.rs:104`). The kernel's filesystem
   checks ask the task's capability table for the capability *type* and
   ignore the slot argument (`kernel/src/fs/vfs.rs`, `Vfs::open`, where the
   slot parameter is named `_cap_slot` and the checks are
   `has_capability(CapabilityType::FileSystemRead, ...)`). A slot argument
   therefore proves nothing about which authority was exercised.

2. **The SDK's `cap::*_slot()` helpers are a convenience surface the
   wrappers do not use.** They resolve a capability slot by type
   (`sdk/rust/interos-std/src/lib.rs:2594`-`2651`), but no syscall wrapper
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
   `tests/test_tls_trust_contract.py`); and `ota.management` (43) has no
   guest consumer, so nothing may hold it
   (`tests/test_package_signer_binding.py`). The ladder therefore has holes
   in it, and every surface that can build a manifest agrees on the same
   set rather than on a range.

## Summary

| App | Manifest | Declared | Capabilities exercised | Used but undeclared | Used but not declarable |
| --- | --- | --- | --- | --- | --- |
| `agent_manager` | yes | 15 | 14 | 0 | none |
| `browser` | yes | 14 | 13 | 0 | `crypto.entropy` |
| `calculator` | yes | 9 | 9 | 0 | none |
| `calendar` | yes | 11 | 12 | 0 | `crypto.entropy` |
| `camera` | yes | 8 | 8 | 0 | none |
| `compositor` | yes | 6 | 6 | 0 | none |
| `dialer` | yes | 12 | 12 | 0 | none |
| `file_manager` | yes | 11 | 11 | 0 | none |
| `gallery` | yes | 9 | 7 | 0 | none |
| `launcher` | yes | 14 | 14 | 0 | none |
| `messages` | yes | 12 | 13 | 0 | `crypto.entropy` |
| `music` | yes | 12 | 11 | 0 | none |
| `notes` | yes | 11 | 9 | 0 | none |
| `settings` | yes | 15 | 14 | 0 | none |
| `vault` | yes | 7 | 7 | 0 | none |
| `video_player` | yes | 8 | 8 | 0 | none |
| `webview_demo` | yes | 5 | 4 | 0 | none |

Every application declares every capability it exercises that a manifest can
name. The "Used but undeclared" column is zero for every application, and
`tests/test_app_capability_declaration_contract.py` fails if an application
exercises a declarable capability that its own `manifest.json` does not
declare. The last column names the capabilities an application exercises
that no signed manifest may name: the kernel mints those to the audited
built-in clients that need them, and the same contract fails if the kernel
does not mint them to that application.

## `agent_manager`

**Declared** (`apps/agent_manager/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_CONTENT_INDEX`, `CAP_SHM_CONSUMER`, `CAP_FILESYSTEM_WRITE`, `CAP_IPC_SEND`, `CAP_REALTIME_CLOCK`, `CAP_STORAGE_RAW`, `CAP_SURFACE_CREATE`, `CAP_SYSTEM_CONTROL`, `CAP_TIMER`, `CAP_AI_INFERENCE`, `CAP_SEARCH_SERVICE`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `service_list` | `system.control` | `apps/agent_manager/src/lib.rs:2170` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/agent_manager/src/lib.rs:2796` |
| `settings_get` | `fs.read`, `fs.write` | `apps/agent_manager/src/lib.rs:2853` |
| `rtc_get_time` | `rtc.read` | `apps/agent_manager/src/lib.rs:2926` |
| `storage_query` | `fs.read`, `storage.raw_block` | `apps/agent_manager/src/lib.rs:2938` |
| `shm_pipe_receive` | `shm.consumer` | `apps/agent_manager/src/main.rs:904` |
| `log` | `serial.output` | `apps/agent_manager/src/main.rs:1468` |
| `package_install` | `fs.read`, `fs.write` | `apps/agent_manager/src/main.rs:1653` |
| `get_ticks` | `timer.tick` | `apps/agent_manager/src/main.rs:1731` |
| `event_poll` | `event.poll` | `apps/agent_manager/src/main.rs:1761` |
| `package_uninstall` | `fs.write` | `apps/agent_manager/src/main.rs:2164` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/agent_manager/src/main.rs:6074` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/agent_manager/src/main.rs:6087` |
| `input_event_poll` | `event.poll` | `apps/agent_manager/src/main.rs:6118` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/agent_manager/src/main.rs:6166` |

**Declared but not exercised**: `CAP_CONTENT_INDEX`

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/agent_manager/src/lib.rs`, `apps/agent_manager/src/main.rs`)

## `browser`

**Declared** (`apps/browser/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_NETWORK_SOCKET`, `CAP_NETWORK_SEND`, `CAP_NETWORK_RECEIVE`, `CAP_CONTENT_INDEX`, `CAP_CONTENT_INTENT`, `CAP_PROCESS_SPAWN`, `CAP_SURFACE_CREATE`, `CAP_SYSTEM_CONTROL`, `CAP_TIMER`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `get_ticks` | `timer.tick` | `apps/browser/src/http.rs:133` |
| `tcp_recv` | `network.receive` | `apps/browser/src/http.rs:136` |
| `tcp_send` | `network.send` | `apps/browser/src/http.rs:160` |
| `get_random` | `crypto.entropy` | `apps/browser/src/main.rs:674` |
| `net_socket` | `network.socket` | `apps/browser/src/main.rs:2645` |
| `settings_get` | `fs.read`, `fs.write` | `apps/browser/src/main.rs:2799` |
| `settings_set` | `fs.write` | `apps/browser/src/main.rs:2856` |
| `log` | `serial.output` | `apps/browser/src/main.rs:3890` |
| `dns_resolve` | `network.receive`, `network.send`, `network.socket` | `apps/browser/src/main.rs:4101` |
| `app_launch` | `process.spawn`, `system.control` | `apps/browser/src/main.rs:13171` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/browser/src/main.rs:13803` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/browser/src/main.rs:13813` |
| `event_poll` | `event.poll` | `apps/browser/src/main.rs:13848` |
| `input_event_poll` | `event.poll` | `apps/browser/src/main.rs:13860` |
| `net_recvfrom` | `network.receive` | `apps/browser/src/main.rs:13972` |

**Declared but not exercised**: `CAP_CONTENT_INDEX`, `CAP_CONTENT_INTENT`

**Exercised but not declared**: none

**Exercised but not declarable**: `crypto.entropy` -- the kernel mints the entropy read to this application (`kernel/src/task/user.rs`, `spawn_app_browser`) and no signed manifest may name it (`tests/test_entropy_capability_contract.py`)

**`no_std` / `no_main`**: yes (`apps/browser/src/js.rs`, `apps/browser/src/main.rs`)

## `calculator`

**Declared** (`apps/calculator/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_IPC_SEND`, `CAP_AI_INFERENCE`, `CAP_SEARCH_SERVICE`, `CAP_SURFACE_CREATE`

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
| `settings_get` | `fs.read`, `fs.write` | `apps/calendar/src/main.rs:122` |
| `rtc_get_time` | `rtc.read` | `apps/calendar/src/main.rs:424` |
| `log` | `serial.output` | `apps/calendar/src/main.rs:455` |
| `get_random` | `crypto.entropy` | `apps/calendar/src/main.rs:529` |
| `vault_encrypt_sector` | `storage.raw_block` | `apps/calendar/src/main.rs:535` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/calendar/src/main.rs:3183` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/calendar/src/main.rs:3194` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/calendar/src/main.rs:3732` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/calendar/src/main.rs:3864` |
| `event_poll` | `event.poll` | `apps/calendar/src/main.rs:3937` |
| `input_event_poll` | `event.poll` | `apps/calendar/src/main.rs:3949` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: `crypto.entropy` -- the kernel mints the entropy read to this application (`kernel/src/task/user.rs`, `spawn_app_calendar`) and no signed manifest may name it (`tests/test_entropy_capability_contract.py`)

**`no_std` / `no_main`**: yes (`apps/calendar/src/lib.rs`, `apps/calendar/src/main.rs`)

## `camera`

**Declared** (`apps/camera/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_HARDWARE_IO`, `CAP_SYSTEM_CONTROL`, `CAP_SURFACE_CREATE`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `camera_toggle_flash` | `hardware.port_io`, `system.control` | `apps/camera/src/lib.rs:1588` |
| `camera_autofocus_state` | `hardware.port_io`, `system.control` | `apps/camera/src/lib.rs:1630` |
| `camera_capture` | `hardware.port_io`, `system.control` | `apps/camera/src/lib.rs:1871` |
| `service_package_launch` | `fs.read`, `system.control` | `apps/camera/src/lib.rs:1982` |
| `settings_get` | `fs.read`, `fs.write` | `apps/camera/src/main.rs:318` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/camera/src/main.rs:1929` |
| `log` | `serial.output` | `apps/camera/src/main.rs:1947` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/camera/src/main.rs:2284` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/camera/src/main.rs:2301` |
| `event_poll` | `event.poll` | `apps/camera/src/main.rs:2305` |
| `input_event_poll` | `event.poll` | `apps/camera/src/main.rs:2362` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/camera/src/lib.rs`, `apps/camera/src/main.rs`)

## `compositor`

**Declared** (`apps/compositor/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_TIMER`, `CAP_SYSTEM_CONTROL`, `CAP_SURFACE_CREATE`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `log` | `serial.output` | `apps/compositor/src/main.rs:107` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/compositor/src/main.rs:124` |
| `get_ticks` | `timer.tick` | `apps/compositor/src/main.rs:135` |
| `window_list` | `framebuffer.direct` | `apps/compositor/src/main.rs:141` |
| `service_list` | `system.control` | `apps/compositor/src/main.rs:144` |
| `event_poll` | `event.poll` | `apps/compositor/src/main.rs:162` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/compositor/src/lib.rs`, `apps/compositor/src/main.rs`)

## `dialer`

**Declared** (`apps/dialer/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_IPC_SEND`, `CAP_PROCESS_SPAWN`, `CAP_SYSTEM_CONTROL`, `CAP_AUDIO_STREAM`, `CAP_AI_INFERENCE`, `CAP_SEARCH_SERVICE`, `CAP_SURFACE_CREATE`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `settings_get` | `fs.read`, `fs.write` | `apps/dialer/src/lib.rs:620` |
| `settings_set` | `fs.write` | `apps/dialer/src/lib.rs:628` |
| `log` | `serial.output` | `apps/dialer/src/main.rs:267` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/dialer/src/main.rs:323` |
| `app_launch` | `process.spawn`, `system.control` | `apps/dialer/src/main.rs:349` |
| `audio_stream_open` | `audio.stream` | `apps/dialer/src/main.rs:1452` |
| `audio_stream_write` | `audio.stream` | `apps/dialer/src/main.rs:1459` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/dialer/src/main.rs:6596` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/dialer/src/main.rs:6617` |
| `event_poll` | `event.poll` | `apps/dialer/src/main.rs:6626` |
| `input_event_poll` | `event.poll` | `apps/dialer/src/main.rs:6698` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/dialer/src/main.rs:6706` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/dialer/src/lib.rs`, `apps/dialer/src/main.rs`)

## `file_manager`

**Declared** (`apps/file_manager/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_TIMER`, `CAP_IPC_SEND`, `CAP_STORAGE_RAW`, `CAP_AI_INFERENCE`, `CAP_SEARCH_SERVICE`, `CAP_SURFACE_CREATE`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `settings_get` | `fs.read`, `fs.write` | `apps/file_manager/src/main.rs:293` |
| `log` | `serial.output` | `apps/file_manager/src/main.rs:318` |
| `get_ticks` | `timer.tick` | `apps/file_manager/src/main.rs:3897` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/file_manager/src/main.rs:4184` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/file_manager/src/main.rs:4353` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/file_manager/src/main.rs:4863` |
| `storage_query` | `fs.read`, `storage.raw_block` | `apps/file_manager/src/main.rs:5101` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/file_manager/src/main.rs:5113` |
| `event_poll` | `event.poll` | `apps/file_manager/src/main.rs:5156` |
| `input_event_poll` | `event.poll` | `apps/file_manager/src/main.rs:5182` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/file_manager/src/lib.rs`, `apps/file_manager/src/main.rs`)

## `gallery`

**Declared** (`apps/gallery/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_CONTENT_INDEX`, `CAP_CONTENT_INTENT`, `CAP_SURFACE_CREATE`, `CAP_TIMER`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `get_ticks` | `timer.tick` | `apps/gallery/src/main.rs:140` |
| `settings_get` | `fs.read`, `fs.write` | `apps/gallery/src/main.rs:871` |
| `log` | `serial.output` | `apps/gallery/src/main.rs:976` |
| `settings_set` | `fs.write` | `apps/gallery/src/main.rs:2094` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/gallery/src/main.rs:5955` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/gallery/src/main.rs:5965` |
| `event_poll` | `event.poll` | `apps/gallery/src/main.rs:5972` |
| `input_event_poll` | `event.poll` | `apps/gallery/src/main.rs:6086` |

**Declared but not exercised**: `CAP_CONTENT_INDEX`, `CAP_CONTENT_INTENT`

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/gallery/src/lib.rs`, `apps/gallery/src/main.rs`)

## `launcher`

**Declared** (`apps/launcher/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_TIMER`, `CAP_IPC_SEND`, `CAP_PROCESS_SPAWN`, `CAP_STORAGE_RAW`, `CAP_SHM_CONSUMER`, `CAP_SYSTEM_CONTROL`, `CAP_AI_INFERENCE`, `CAP_SEARCH_SERVICE`, `CAP_SURFACE_CREATE`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `get_ticks` | `timer.tick` | `apps/launcher/src/main.rs:169` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/launcher/src/main.rs:197` |
| `settings_get` | `fs.read`, `fs.write` | `apps/launcher/src/main.rs:779` |
| `log` | `serial.output` | `apps/launcher/src/main.rs:914` |
| `storage_query` | `fs.read`, `storage.raw_block` | `apps/launcher/src/main.rs:1264` |
| `service_list` | `system.control` | `apps/launcher/src/main.rs:1590` |
| `app_launch` | `process.spawn`, `system.control` | `apps/launcher/src/main.rs:2241` |
| `settings_set` | `fs.write` | `apps/launcher/src/main.rs:2255` |
| `window_list` | `framebuffer.direct` | `apps/launcher/src/main.rs:2322` |
| `window_set_geometry` | `framebuffer.direct`, `surface.create` | `apps/launcher/src/main.rs:3062` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/launcher/src/main.rs:3523` |
| `event_poll` | `event.poll` | `apps/launcher/src/main.rs:3600` |
| `input_event_poll` | `event.poll` | `apps/launcher/src/main.rs:3682` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/launcher/src/search.rs:693` |
| `shm_pipe_receive` | `shm.consumer` | `apps/launcher/src/search.rs:723` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/launcher/src/icons.rs`, `apps/launcher/src/layout.rs`)

## `messages`

**Declared** (`apps/messages/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_IPC_SEND`, `CAP_PROCESS_SPAWN`, `CAP_STORAGE_RAW`, `CAP_SYSTEM_CONTROL`, `CAP_AI_INFERENCE`, `CAP_SEARCH_SERVICE`, `CAP_SURFACE_CREATE`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `settings_get` | `fs.read`, `fs.write` | `apps/messages/src/contacts.rs:141` |
| `settings_set` | `fs.write` | `apps/messages/src/contacts.rs:195` |
| `app_launch` | `process.spawn`, `system.control` | `apps/messages/src/contacts.rs:198` |
| `log` | `serial.output` | `apps/messages/src/main.rs:109` |
| `get_random` | `crypto.entropy` | `apps/messages/src/main.rs:384` |
| `vault_encrypt_sector` | `storage.raw_block` | `apps/messages/src/main.rs:396` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/messages/src/main.rs:5004` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/messages/src/main.rs:5178` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/messages/src/main.rs:5236` |
| `event_poll` | `event.poll` | `apps/messages/src/main.rs:5269` |
| `input_event_poll` | `event.poll` | `apps/messages/src/main.rs:5298` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/messages/src/main.rs:5364` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: `crypto.entropy` -- the kernel mints the entropy read to this application (`kernel/src/task/user.rs`, `spawn_app_messages`) and no signed manifest may name it (`tests/test_entropy_capability_contract.py`)

**`no_std` / `no_main`**: yes (`apps/messages/src/gsm.rs`, `apps/messages/src/main.rs`)

## `music`

**Declared** (`apps/music/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_AUDIO_STREAM`, `CAP_CONTENT_INDEX`, `CAP_AI_INFERENCE`, `CAP_IPC_SEND`, `CAP_SEARCH_SERVICE`, `CAP_SURFACE_CREATE`, `CAP_TIMER`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `settings_set` | `fs.write` | `apps/music/src/lib.rs:546` |
| `settings_get` | `fs.read`, `fs.write` | `apps/music/src/lib.rs:1371` |
| `log` | `serial.output` | `apps/music/src/main.rs:276` |
| `get_ticks` | `timer.tick` | `apps/music/src/main.rs:2901` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/music/src/main.rs:3598` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/music/src/main.rs:3753` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/music/src/main.rs:3784` |
| `event_poll` | `event.poll` | `apps/music/src/main.rs:3805` |
| `input_event_poll` | `event.poll` | `apps/music/src/main.rs:3817` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/music/src/main.rs:3833` |
| `audio_stream_open` | `audio.stream` | `apps/music/src/playback.rs:389` |
| `audio_stream_status` | `audio.stream` | `apps/music/src/playback.rs:576` |
| `audio_stream_write` | `audio.stream` | `apps/music/src/playback.rs:638` |

**Declared but not exercised**: `CAP_CONTENT_INDEX`

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/music/src/art.rs`, `apps/music/src/main.rs`)

## `notes`

**Declared** (`apps/notes/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_REALTIME_CLOCK`, `CAP_CONTENT_INDEX`, `CAP_AI_INFERENCE`, `CAP_IPC_SEND`, `CAP_SEARCH_SERVICE`, `CAP_SURFACE_CREATE`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `log` | `serial.output` | `apps/notes/src/main.rs:315` |
| `settings_get` | `fs.read`, `fs.write` | `apps/notes/src/main.rs:476` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/notes/src/main.rs:2900` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/notes/src/main.rs:3075` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/notes/src/main.rs:3170` |
| `event_poll` | `event.poll` | `apps/notes/src/main.rs:3199` |
| `input_event_poll` | `event.poll` | `apps/notes/src/main.rs:3211` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/notes/src/main.rs:3226` |

**Declared but not exercised**: `CAP_REALTIME_CLOCK`, `CAP_CONTENT_INDEX`

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/notes/src/lib.rs`, `apps/notes/src/main.rs`)

## `settings`

**Declared** (`apps/settings/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_CONTENT_INDEX`, `CAP_AI_INFERENCE`, `CAP_IPC_SEND`, `CAP_PROCESS_SPAWN`, `CAP_REALTIME_CLOCK`, `CAP_SEARCH_SERVICE`, `CAP_STORAGE_RAW`, `CAP_SURFACE_CREATE`, `CAP_SYSTEM_CONTROL`, `CAP_TIMER`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `settings_get` | `fs.read`, `fs.write` | `apps/settings/src/main.rs:262` |
| `ipc_send` | `ai.inference`, `ipc.send`, `search.service` | `apps/settings/src/main.rs:736` |
| `log` | `serial.output` | `apps/settings/src/main.rs:758` |
| `storage_query` | `fs.read`, `storage.raw_block` | `apps/settings/src/main.rs:1205` |
| `settings_set` | `fs.write` | `apps/settings/src/main.rs:1274` |
| `rtc_get_time` | `rtc.read` | `apps/settings/src/main.rs:1356` |
| `get_ticks` | `timer.tick` | `apps/settings/src/main.rs:1425` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/settings/src/main.rs:8265` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/settings/src/main.rs:8298` |
| `app_launch` | `process.spawn`, `system.control` | `apps/settings/src/main.rs:8364` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/settings/src/main.rs:8681` |
| `event_poll` | `event.poll` | `apps/settings/src/main.rs:8782` |
| `input_event_poll` | `event.poll` | `apps/settings/src/main.rs:8860` |

**Declared but not exercised**: `CAP_CONTENT_INDEX`

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/settings/src/lib.rs`, `apps/settings/src/main.rs`)

## `vault`

**Declared** (`apps/vault/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_STORAGE_RAW`, `CAP_SURFACE_CREATE`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `log` | `serial.output` | `apps/vault/src/main.rs:204` |
| `devfs_read` | `fs.read`, `fs.write` | `apps/vault/src/main.rs:237` |
| `vault_encrypt_sector` | `storage.raw_block` | `apps/vault/src/main.rs:306` |
| `vault_decrypt_sector` | `storage.raw_block` | `apps/vault/src/main.rs:310` |
| `settings_set` | `fs.write` | `apps/vault/src/main.rs:404` |
| `settings_get` | `fs.read`, `fs.write` | `apps/vault/src/main.rs:412` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/vault/src/main.rs:2574` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/vault/src/main.rs:2620` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/vault/src/main.rs:2642` |
| `event_poll` | `event.poll` | `apps/vault/src/main.rs:2673` |
| `input_event_poll` | `event.poll` | `apps/vault/src/main.rs:2689` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/vault/src/lib.rs`, `apps/vault/src/main.rs`)

## `video_player`

**Declared** (`apps/video_player/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_FILESYSTEM_WRITE`, `CAP_AUDIO_STREAM`, `CAP_SURFACE_CREATE`, `CAP_TIMER`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `settings_get` | `fs.read`, `fs.write` | `apps/video_player/src/main.rs:206` |
| `log` | `serial.output` | `apps/video_player/src/main.rs:2310` |
| `audio_stream_open` | `audio.stream` | `apps/video_player/src/main.rs:2353` |
| `get_ticks` | `timer.tick` | `apps/video_player/src/main.rs:2359` |
| `audio_stream_write` | `audio.stream` | `apps/video_player/src/main.rs:2492` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/video_player/src/main.rs:4868` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/video_player/src/main.rs:4878` |
| `event_poll` | `event.poll` | `apps/video_player/src/main.rs:4892` |
| `input_event_poll` | `event.poll` | `apps/video_player/src/main.rs:4905` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/video_player/src/main.rs:4913` |

**Declared but not exercised**: none

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/video_player/src/lib.rs`, `apps/video_player/src/main.rs`)

## `webview_demo`

**Declared** (`apps/webview_demo/manifest.json`): `CAP_LOGGING`, `CAP_FRAMEBUFFER`, `CAP_EVENT_POLL`, `CAP_FILESYSTEM_READ`, `CAP_SURFACE_CREATE`

**Exercised at runtime**:

| SDK entry point | Capability checked by the kernel | Evidence |
| --- | --- | --- |
| `log` | `serial.output` | `apps/webview_demo/src/main.rs:49` |
| `surface_create` | `framebuffer.direct`, `surface.create` | `apps/webview_demo/src/main.rs:51` |
| `surface_flip` | `framebuffer.direct`, `surface.create` | `apps/webview_demo/src/main.rs:63` |
| `event_poll` | `event.poll` | `apps/webview_demo/src/main.rs:85` |
| `input_event_poll` | `event.poll` | `apps/webview_demo/src/main.rs:91` |
| `surface_destroy` | `framebuffer.direct`, `surface.create` | `apps/webview_demo/src/main.rs:98` |

**Declared but not exercised**: `CAP_FILESYSTEM_READ`

**Exercised but not declared**: none

**Exercised but not declarable**: none

**`no_std` / `no_main`**: yes (`apps/webview_demo/src/lib.rs`, `apps/webview_demo/src/main.rs`)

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

### Declared but not exercised

These are declarations of authority the current code paths do not reach.
They are not ambient authority -- the container claims more than it uses,
not less -- and they are listed so that the claim is visible rather than
implied.

- **`agent_manager`** declares `CAP_CONTENT_INDEX` and never exercises it.
- **`browser`** declares `CAP_CONTENT_INDEX`, `CAP_CONTENT_INTENT` and never exercises it.
- **`gallery`** declares `CAP_CONTENT_INDEX`, `CAP_CONTENT_INTENT` and never exercises it.
- **`music`** declares `CAP_CONTENT_INDEX` and never exercises it.
- **`notes`** declares `CAP_REALTIME_CLOCK`, `CAP_CONTENT_INDEX` and never exercises it.
- **`settings`** declares `CAP_CONTENT_INDEX` and never exercises it.
- **`webview_demo`** declares `CAP_FILESYSTEM_READ` and never exercises it.

The webview bridge (`webview.bridge`, id 36) is the other authority a
manifest cannot describe: the kernel mints it to the built-in webview host
(`kernel/src/task/user.rs`, `spawn_app_webview_demo`) because it binds native
callbacks into an untrusted script context, and the demonstrator does not
call it yet.

### Applications with no manifest

None. All 17 applications declare a `manifest.json`, and
`tests/test_app_capability_declaration_contract.py` fails if one of them
loses it.

