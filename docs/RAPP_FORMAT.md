# InterOS RAPP Binary Package Specification

InterOS Core is an open-source research prototype of a smartphone operating system, running in QEMU only. It is not a commercial product. External contributions are not accepted at this stage and will open after the first stable release.

The **RAPP** (Rust Application Package) binary format is the native, deterministic execution package format for InterOS Core (`kernel/src/package/rapp.rs`).

---

## 1. Binary Layout & Header Structure

A `.rapp` file is a contiguous, non-archive binary structure consisting of a fixed header, a capability ID table, and an embedded native ELF executable payload:

```text
+-------------------------------------------------------------+
| RAPP Header (180 bytes / 0xB4)                              |
| - Magic: b"RAPP" (4 bytes)                                  |
| - Format Version: 2 (2 bytes, LE u16)                       |
| - Architecture: 0=x86_64, 1=aarch64, 2=riscv64 (2B, LE u16) |
| - Package ID: UTF-8, null-padded (32 bytes)                 |
| - Publisher Ed25519 Public Key (32 bytes)                   |
| - Semantic Version: (major, minor, patch) (6 bytes, 3x u16) |
| - Capability Count: N (2 bytes, LE u16)                     |
| - Payload SHA-256 Digest (32 bytes)                         |
| - Ed25519 Signature (64 bytes)                              |
| - Payload Length (4 bytes, LE u32)                          |
+-------------------------------------------------------------+
| Capability IDs: N x LE u16 (2 * N bytes)                    |
+-------------------------------------------------------------+
| Executable ELF Payload (Payload Length bytes)               |
+-------------------------------------------------------------+
```

### Exact Field Offsets (RAPP v2, v3 & v4)

| Byte Range | Length | Type | Field Description |
| :--- | :--- | :--- | :--- |
| `0x00 - 0x03` | 4 bytes | `[u8; 4]` | Magic identifier: ASCII `b"RAPP"` (`0x52, 0x41, 0x50, 0x50`) |
| `0x04 - 0x05` | 2 bytes | `u16` (LE) | Format version: `2` (standard), `3` (dependency extension) or `4` (dependency and intent extension) |
| `0x06 - 0x07` | 2 bytes | `u16` (LE) | Target CPU architecture (`0` = x86_64, `1` = AArch64, `2` = RISC-V 64) |
| `0x08 - 0x27` | 32 bytes | `[u8; 32]` | Package identifier (UTF-8, null-padded, max 32 chars) |
| `0x28 - 0x47` | 32 bytes | `[u8; 32]` | Publisher Ed25519 public key |
| `0x48 - 0x4D` | 6 bytes | `[u16; 3]` | Semantic version tuple: `(major, minor, patch)` |
| `0x4E - 0x4F` | 2 bytes | `u16` (LE) | Declared capability count `N` (maximum 1024) |
| `0x50 - 0x6F` | 32 bytes | `[u8; 32]` | SHA-256 cryptographic digest of the embedded ELF payload |
| `0x70 - 0xAF` | 64 bytes | `[u8; 64]` | Ed25519 digital signature over canonical signing message |
| `0xB0 - 0xB3` | 4 bytes | `u32` (LE) | Embedded ELF payload length in bytes |
| `0xB4 - 0xB7` | 4 bytes | `u32` (LE) | *(RAPP v3)* Dependency table length; *(RAPP v4)* Signed section length |

### Payload & Table Offsets

- **RAPP v2 Header**: 180 bytes (`0xB4`).
  - Capabilities table: `0xB4 .. 0xB4 + 2*N` (Array of declared capability IDs, `u16` LE).
  - ELF executable binary payload: `0xB4 + 2*N .. 0xB4 + 2*N + payload_len`.
  - Exact total length: `0xB4 + 2*N + payload_len`.
- **RAPP v3 Header**: 184 bytes (`0xB8`).
  - Capabilities table: `0xB8 .. 0xB8 + 2*N`.
  - Dependency table: `0xB8 + 2*N .. 0xB8 + 2*N + dependency_len`.
    - `dep_count`: 2 bytes (`u16` LE, max 64).
    - Each dependency entry: `id_len` (1B u8) + `package_id` (`id_len` bytes UTF-8) + `kind` (1B: 0=Exact, 1=Minimum, 2=Major) + `major` (2B) + `minor` (2B) + `patch` (2B).
  - ELF executable binary payload: follows immediately after dependency table for `payload_len` bytes.
  - Exact total length: `0xB8 + 2*N + dependency_len + payload_len`.
- **RAPP v4 Header**: 184 bytes (`0xB8`) — the same header as v3.
  - Capabilities table: `0xB8 .. 0xB8 + 2*N`.
  - Signed section: `0xB8 + 2*N .. 0xB8 + 2*N + section_len`.
    - `dep_len`: 4 bytes (`u32` LE) — the length of the dependency table that follows.
    - `intent_len`: 4 bytes (`u32` LE) — the length of the intent table that follows the dependency table.
    - Dependency table: `dep_len` bytes, encoded exactly as in v3.
    - Intent table: `intent_len` bytes.
      - `intent_count`: 2 bytes (`u16` LE, max 64).
      - Each intent entry: `kind` (1B: 0=mime, 1=scheme, 2=action) + `value_len` (1B u8, 1..=96) + `value` (`value_len` bytes UTF-8).
  - ELF executable binary payload: follows immediately after the signed section for `payload_len` bytes.
  - Exact total length: `0xB8 + 2*N + section_len + payload_len`.

### The manifest extension: declared handlers (RAPP v4)

A package declares what it can handle in its `manifest.json`:

```json
{
  "id": "org.interos.gallery",
  "name": "Gallery",
  "version": "1.0.0",
  "permissions": ["CAP_LOGGING", "CAP_CONTENT_INDEX", "CAP_CONTENT_INTENT"],
  "intents": {
    "mime":   ["image/png", "video/mp4"],
    "scheme": ["http", "https"],
    "action": ["org.interos.action.set_wallpaper"]
  }
}
```

`interos package <name>` writes a **RAPP v4** package when the manifest carries an
`intents` block, and a RAPP v2 package otherwise. The three keys are the three
kinds of thing a package can declare a handler for:

| Key | Wire `kind` | Example | What it means |
| :--- | :--- | :--- | :--- |
| `mime` | `0` | `image/png` | The package opens documents of that media type |
| `scheme` | `1` | `https` | The package opens URIs of that scheme |
| `action` | `2` | `org.interos.action.set_wallpaper` | The package performs that named action |

The declarations are inside the **signed** section of the package, so a claim a
package makes about what it handles cannot be edited after signing. The
kernel's intent registry is built from these tables: a package is registered
when it is installed and withdrawn when it is uninstalled, and the registry
answers "who handles this?" only from what is installed.

A media type that no installed package declares has **no handler**. The
platform refuses such an intent and names nothing, rather than offering a
substitute.

---

## 2. Cryptographic Attestation & Verification Pipeline

When `parse_rapp(data: &[u8])` executes in the microkernel:

1. **Magic & Format Check**: Asserts `data[0..4] == b"RAPP"` and format version equals `2` (or `3`, or `4`, or `5`).
2. **Architecture Match**: Rejects binaries if the target architecture does not match the active kernel architecture.
3. **Exact Buffer Bounds**: Total slice length must strictly equal `0xB4 + 2*N + payload_len` (for v2), `0xB8 + 2*N + dependency_len + payload_len` (for v3), or `0xB8 + 2*N + section_len + payload_len` (for v4). Packages with trailing garbage, truncated payloads, or length mismatches are rejected with `RappError::BufferTooShort`, `RappError::PayloadOverflow`, or `RappError::InvalidPayload`.
4. **Payload Digest Verification**: Computes the SHA-256 digest over the ELF payload bytes and asserts exact equality with the header `payload_digest`.
5. **Trust Root Evaluation**: Checks the publisher's public key against the kernel's active trust store (`REVOCATION_REGISTRY`). Untrusted or revoked keys return `RappError::PublisherUntrusted` or `RappError::PublisherRevoked`.
6. **Canonical Signature Verification**:
   - The signing message is reconstructed by copying the header with the 64-byte signature field (`0x70..0xB0`) set to zero, followed by the capability array, followed by the signed section (the dependency table for v3, the dependency and intent tables for v4), followed by the ELF payload bytes.
   - The signature is verified using `ed25519_dalek::Verifier`. Packages with zeroed, corrupt, or invalid signatures are rejected with `RappError::SignatureInvalid`.

### RAPP v5: the hybrid-signed container

RAPP v5 is a separate format with a separate parser
(`parse_rapp_v5` in `kernel/src/package/rapp.rs`), not an extension of the
layouts above. Its header is `0xDC` bytes and it ends with the versioned
hybrid signature envelope.

**Architecture scope: x86_64 kernel only.** The AArch64 and RISC-V kernels do
not link the post-quantum verifier and refuse a v5 container explicitly at
version dispatch (`RappError::HybridEnvelopeUnsupported`), because the ML-DSA
verifier is stated to exceed their 16 KiB kernel task stacks; see
[Platform Porting Contract](PLATFORM_PORTING_CONTRACT.md).

| Offset | Size | Field |
| :--- | :--- | :--- |
| `0x00` | 4 | magic `RAPP` |
| `0x04` | 2 | format version (5) |
| `0x06` | 2 | architecture |
| `0x08` | 32 | package id |
| `0x28` | 32 | publisher key (Ed25519) |
| `0x48` | 6 | version (major, minor, patch) |
| `0x4E` | 2 | capability count |
| `0x50` | 32 | payload digest (SHA-256 of the payload) |
| `0x70` | 64 | reserved, zero (the signatures live in the envelope) |
| `0xB0` | 4 | payload length |
| `0xB4` | 4 | signed-section length (dependency table, intent table) |
| `0xB8` | 4 | envelope length |
| `0xBC` | 32 | covered-package digest |
| `0xDC` | .. | capability table, signed section, payload, envelope |

The container length must be exactly `0xDC + 2*N + section_len + payload_len +
envelope_len`. The verifier recomputes the covered-package digest over every
byte before the envelope with the digest field itself skipped, and refuses the
container when the recomputed digest differs
(`RappError::PackageDigestMismatch`). The envelope must then carry an Ed25519
signature over that digest **and** an ML-DSA-65 signature over it, both
verified independently under the device's own policy; a weaker signature is
never accepted in place of the one that is missing, and an envelope that names
an algorithm outside the device's permitted set is refused rather than
ignored. The cryptographic architecture and the exact semantics are in
[Cryptography Architecture](CRYPTOGRAPHY_ARCHITECTURE.md), Section 3.5.

---

## 3. Standard Capability Identifiers

Declared capability IDs map into per-process capability token table rights and object scoping:

| Capability ID | Capability Type | Default Rights | Object Scope / Target | Description |
| :--- | :--- | :--- | :--- | :--- |
| `1` | `SerialOutput` | `WRITE` | `0` (Global) | Serial logging and COM port character output |
| `2` | `FrameBufferDirect` | `WRITE` | `0` (Global) | Direct framebuffer pixel drawing and display hardware presentation |
| `3` | `TimerTickRead` | `READ` | `0` (Global) | High-precision system timer tick polling |
| `4` | `HardwarePortIo` | `READ \| WRITE` | `0` (Global) | Direct port I/O hardware bus access |
| `5` | `IpcSend` | `WRITE` | IPC Target Endpoint | Send messages through dedicated IPC channel |
| `6` | `IpcReceive` | `READ` | IPC Target Endpoint | Receive messages through dedicated IPC channel |
| `7` | `ProcessSpawn` | `INVOKE` | `0` (Global) | Spawn child user processes and containers |
| `8` | `ProcessKill` | `INVOKE` | `0` (Global) | Terminate owned child processes |
| `9` | `FileSystemRead` | `READ` | `0` (Sandboxed) | Read files within sandboxed VFS mount |
| `10` | `FileSystemWrite` | `WRITE` | `0` (Sandboxed) | Write/persist files within sandboxed VFS mount |
| `11` | `StorageRawBlock` | `READ \| WRITE` | `0` (Global) | Direct block-level ATA/NVMe storage operations |
| `12` | `NetworkSocket` | `WRITE` | `0` (Global) | Create UDP/TCP transport sockets |
| `13` | `NetworkSend` | `WRITE` | `0` (Global) | Transmit network packets |
| `14` | `NetworkReceive` | `READ` | `0` (Global) | Receive network packets |
| `15` | `ShmProducer` | `WRITE` | `0` (Global) | Shared memory ring-buffer producer |
| `16` | `ShmConsumer` | `READ` | `0` (Global) | Shared memory ring-buffer consumer |
| `17` | `EventPoll` | `READ \| INVOKE` | `0` (Global) | Poll input and event queues |
| `18` | `SystemControl` | `INVOKE` | `0` (Global) | Global system administration and power management |
| `19` | `SystemControl` | `INVOKE` | `SERVICE_POWER_CONTROL_OBJECT` | Scoped power governor and battery telemetry |
| `20` | `SystemControl` | `INVOKE` | `SERVICE_TELEPHONY_CONTROL_OBJECT` | Scoped cellular modem, SMS, and dialer control |
| `21` | `SystemControl` | `INVOKE` | `SERVICE_AUDIO_CONTROL_OBJECT` | Scoped hardware audio synthesis and playback control |
| `22` | `SystemControl` | `INVOKE` | `SERVICE_CAMERA_CONTROL_OBJECT` | Scoped camera sensor frame capture |
| `23` | `SystemControl` | `INVOKE` | `SERVICE_SENSOR_CONTROL_OBJECT` | Scoped IMU, accelerometer, and sensor reading |
| `24` | `RealtimeClockRead` | `READ` | `0` (Global) | Read wall-clock hardware real-time clock (RTC) |
| `25` | `ContentIndexRead` | `READ` | `0` (Global) | Read the shared document index and the intent registry |
| `26` | `ContentIntentDispatch` | `INVOKE` | `0` (Global) | Dispatch an intent to the package that declared a handler for it |
| `27` | `SurfaceCapture` | `READ` | `0` (Global) | Read the pixels of another task's display surface (the task switcher's thumbnails) |
| `28` | `AudioStream` | `READ \| WRITE` | `0` (Global) | Open, feed, observe and close the kernel's AC'97 PCM output stream |
| `29` | `MemoryHeap` | `READ \| WRITE` | `0` (Global) | Map anonymous memory and manage userspace heap allocations (`memory.heap`) |
| `30` | `ProcessThreads` | `INVOKE` | `0` (Global) | Spawn execution threads and manage thread-local storage (`process.threads`) |
| `31` | `InferenceService` | `READ \| INVOKE` | `0` (Global) | Communicate with the on-device AI inference service (`ai.inference`) |
| `32` | `SearchService` | `READ \| INVOKE` | `0` (Global) | Query the system semantic search service (`search.service`) |
| `40` | `AiResourceDiscovery` | `READ \| INVOKE` | `0` (Global) | Look up AI model resources and ask the device to load or unload one (`ai.resource_discovery`) |
| `41` | `PackageInstall` | `READ \| WRITE` | `0` (Global) | Register and install packages into the system package registry (`package.install`) |
| `42` | `SurfaceCreate` | `WRITE` | `0` (Global) | Create and present application-owned surfaces to the compositor (`surface.create`) |

Package verification accepts ids `1..=32` plus the extension ids `40`, `41` and `42`, and rejects every other value (`0`, `33..=39`, `43+`) with `RappError::UnknownCapability`; the userspace minter refuses the same set with `"Unknown RAPP v2 capability"`. The kernel states the bound in two places — the literal range `1..=32` and `RAPP_EXTENSION_CAPABILITY_IDS = [40, 41, 42]` in `kernel/src/package/rapp.rs` — so the parser, the manifest-to-capability projection and the host tooling cannot drift apart. The host and SDK surfaces carry the same set: `tools/interos.py`, `tools/port_web.py`, `sdk/go/rapp` and `sdk/typescript` all refuse an id outside it.

**Why the declarable ladder has holes.** The kernel knows further capability ids, and a signed manifest may not declare any of them:

- `33` (`agent.task`) and `34` (`voice.service`) are consent-gated per tool at runtime: the authority is the person's decision at the moment of use, so a manifest must not be a second route to it.
- `35` (`audio.capture`) is the microphone itself, and `34` is the microphone by proxy.
- `36` (`webview.bridge`) binds native callbacks into an untrusted script context; `37` (`webview.service`) is the system webview rendering service and has no enforcement site at all.
- `38` (`crypto.entropy`) and `39` (`tls.trust.read`) are minted by the kernel per audited built-in app, never declared by a package.
- `43` (`ota.management`) is the operating-system update authority. The kernel mints it to the update *service* and to no application, so the update authority must not be obtainable from a package at all.

**Why ids 31, 32, 40, 41 and 42 exist.** They are the extension that names the kernel's *own* capability types. The kernel already enforced every one of these authorities (`CapabilityType::from_raw` accepts them), but a signed manifest had no way to name one, so the only way for a package to hold one was for the kernel to mint it at spawn time. The extension gives the container the name and leaves the enforcement where it already was: these are the same types, the same rights and the same object scopes that the enforcing syscalls check, not a second and weaker authority.

**What the extension does not do.** It does not open a new route around a consent gate. Ids `4`, `7` and `8` remain the camera, microphone and location declarations, and they remain refused to a manifest that is not a platform publisher: no camera, microphone or location without system platform trust, and the runtime consent broker still decides per request. Id `41` (the package registry) is platform-publisher-gated for the same reason — an ordinary manifest must not be a second way to obtain device-wide authority.

**Why the content layer has its own two identifiers.** `ContentIndexRead` is
not `FileSystemRead`: the index *describes* documents — their paths, lengths,
media types and identities — and reading a description is not reading a file.
An app that may browse the shared area's catalogue does not thereby gain the
ability to open the documents in it. `ContentIntentDispatch` is not
`ProcessSpawn`: spawning a process is authority over the system's task table,
while dispatching an intent is authority over one named relationship — "the
package that declared this media type" — which the kernel resolves from the
signed manifests.

### Capabilities that RAPP v2 does not define

These are called out explicitly so a publisher does not assume an ABI entry is
merely undocumented:

- **No hardware keystore, enclave, or secure-element capability exists.** Secret
  material for a package is persisted in that package's sandboxed VFS mount,
  which the kernel's storage vault encrypts at rest. That is ordinary
  `FileSystemWrite` (id `10`) to the package, not a separate authority, so a
  manifest cannot request enclave access and must not claim to have it.
- **No system-wide administration is grantable to a package.** Id `18` is
  reserved for the system supervisor: the kernel mints it only for a publisher
  key the trust store records as a system publisher, and the runtime gate
  additionally requires a kernel-assigned privileged process identity. Until a
  trusted provisioning path can install such a publisher key, no package can
  obtain id `18`, and any manifest that declares it is refused at install and at
  launch. The same holds for the other device-wide authority the ladder names:
  id `41` (the package registry). It requires a platform publisher, and it
  cannot be obtained on a guest with no provisioned platform publisher root.
  The update manager (id `43`) is not in the ladder at all: no manifest may
  name it, because no guest consumes it and the update authority must not be
  obtainable.

An alias or template in the tooling that resolves a name to one of these
capabilities must resolve it to the identifier that actually delivers what the
name promises. `tools/interos.py` enforces this with
`ALIAS_FORBIDDEN_CAPABILITY_IDS`, and `tests/test_rapp_capability_abi.py` pins
it against this table.

---

## 4. Package Lifecycle in Userspace

1. **Scaffolding & Packaging**: Developers scaffold projects via `interos new` and bundle binaries via `interos package <name>`.
2. **Signing**: Packages are signed with the publisher's Ed25519 private key via `interos sign <package> --key <key_file>`.
3. **Trust Provisioning**: The OS carries no publisher trust root of its own. A publisher becomes trusted only when the owner of the virtual machine installs its Ed25519 public key into the trust store, and that record is journalled so it survives a reboot. On a QEMU developer guest the owner provisions a root over the COM1 console with `RAPP_TRUST <public key hex> <publisher>`, which the `interos trust <package.rapp>` command issues.

   Platform-authority publisher identities are an explicit allowlist: the exact
   strings `system` and `platform`, plus the delimited namespace `org.interos.`.
   The trailing dot is part of the namespace, so `org.interos-evil` and
   `org.interosX` are not platform publishers.

   On x86_64, manifest capabilities 11 (raw block access), 12/13/14 (network data plane), 18 (global system control), 22 (camera service control), 27 (cross-task surface capture) and 41 (package registry) require a platform publisher at installation and process launch. COM1 can install an ordinary publisher root. Installing a platform publisher root requires authenticated provisioning, which is unavailable on the current guest.
4. **Installation & Storage**: `interos install <package>` transfers the signed bytes to the guest over QEMU COM1, verifies integrity and signatures inside the microkernel against the active trust store, and commits the package blob into persistent storage.
5. **Execution**: The launcher or PID 1 spawns an isolated unprivileged child process (x86_64 Ring 3 / AArch64 EL0 / RISC-V U-Mode) with dedicated page tables (`W^X` enforced) and passes minted capability tokens.

---

## 5. Truthful Media & Codec Support Matrix

In accordance with the **Platform Truth Contract**, first-party packages and runtime manifests must advertise only codecs and containers that are genuinely decoded by native software or verified hardware on the platform. Unsupported codecs must fail closed, return typed errors, or report unavailable rather than synthesizing frames or faking telemetry.

Evidence levels used below:

- **Source-only** — the code path exists but no test or QEMU run has exercised it.
- **Unit-tested** — exercised by `cargo test` or a contract test in `tests/`.
- **QEMU-verified** — exercised in the reference QEMU x86_64 build through the real app-launch path, with serial log and/or scanout screenshot evidence.

| Category | Media Type / Container | Status | Handler Package | Evidence | Notes & Constraints |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Audio** | `audio/wav` | **Supported** | `org.interos.music` | Unit-tested | RIFF/WAVE PCM (8, 16, 24, 32-bit; mono/stereo). Resampled to AC'97 48 kHz stereo. The index emits `audio/wav`; `audio/x-wav` is not emitted by the platform, so it is not advertised. |
| **Audio** | `audio/flac` | **Supported** | `org.interos.music` | Unit-tested | FLAC 16/24-bit lossless streaming. Duration read from STREAMINFO block. |
| **Audio** | `audio/mpeg` | **Supported** | `org.interos.music` | Unit-tested | MPEG-1 Audio Layer III (MP3), 32/44.1/48 kHz. Stream duration honestly reported as unknown (`--:--`). |
| **Audio** | `audio/ogg`, `audio/aac`, `audio/mp4` | **Refused** | *None* | Source-only | No Ogg Vorbis, AAC, or MP4 audio decoder in tree. Pruned from manifest intents. The importer still lists `.ogg`, `.m4a`, `.aac`, and `.opus` files, but playback refuses them rather than faking output. |
| **Video** | `video/avi`, `video/x-msvideo` | **Supported** | `org.interos.video_player` | QEMU-verified, unit-tested | RIFF AVI carrying an MJPEG (`MJPG`/`JPEG`) video stream. Verified in the reference QEMU build by uploading `apps/video_player/tests/fixtures/mjpeg_5fps_audio.avi` (6394 bytes, 64x48, 10 frames, 2 s) to `/storage/videos/audio_tone.avi` and playing it; the serial log records the open, the audio-stream notice, and end of stream. That notice is from the build the run was made on: the current build decodes that fixture's PCM audio instead (see the Video Audio rows below). Other codecs are refused with `UnsupportedCodec`. |
| **Video** | `video/x-motion-jpeg` | **Supported** | `org.interos.video_player` | Unit-tested | Motion JPEG single-frame/stream parsing and baseline JPEG decode. The AVI path above also decodes MJPEG payloads through the same decoder. |
| **Video** | `video/x-ppm` | **Supported** | `org.interos.video_player` | Unit-tested | Uncompressed PPM P6 frames in `/storage/videos`. The content index itself classifies P6 as `image/x-portable-pixmap`; File Manager maps `/storage/videos/*.ppm` to `video/x-ppm` while retaining the index provenance. Frame decoding is covered by `test_ppm_p6_frame_decode`; no QEMU run has opened a PPM through the player. |
| **Video** | `video/x-raw` | **Supported** | `org.interos.video_player` | Source-only | Raw RGB24/RGBA frames with a header, opened by suffix from `/storage/videos`. No fixture or test covers this path yet. |
| **Video** | `video/mp4`, `video/webm`, `video/quicktime` | **Refused** | *None* | Unit-tested | No H.264/AVC, VP8/VP9 or AV1 decoder is implemented. The H.264/AVC refusal has the exact contract string `"No hardware H.264 decoder bound. Software decode unavailable."` (`NO_HW_H264_MSG`, `apps/video_player/src/lib.rs`), emitted only on the `VideoCodec::H264` branch (`apps/video_player/src/main.rs`, and `decode_h264_or_mp4_frame`) — that is `.mp4` / `.h264` names and `ftyp`/NAL-shaped payloads. `video/webm` and `video/quicktime` reach no decoder branch at all: neither suffix is in the player's `VIDEO_SUFFIXES`, so `detect_codec_from_name` classifies them `Unknown`, and the H.264 wording is not attached to a VP8/VP9 or QuickTime container. Inside an AVI, a video fourcc that is not MJPEG is refused with `AviError::UnsupportedCodec(fourcc)`. The gallery does not advertise these types: it has no video decoder and its handoff refuses when the gallery itself is the first registered handler. |
| **Video Audio** | Embedded AVI PCM audio (`strf` format tag 1) | **Supported** | `org.interos.video_player` | Unit-tested | An uncompressed PCM stream inside an AVI is demuxed by the player, converted to the platform's native format by the SDK's `PcmConverter`, and written to the audio stream capability while the video runs. The committed fixture `apps/video_player/tests/fixtures/mjpeg_5fps_audio.avi` carries one mono, 8-bit, 2000 Hz PCM stream (six chunks, 200 bytes) beside its ten MJPEG frames, and the demux is pinned by `pcm_audio_chunks_are_demuxed_and_decoded`. The player logs `"[VIDEO PLAYER] AVI has PCM audio stream; software audio decode active."`. This is a host unit test: the PCM playback path has not been exercised in a QEMU guest. |
| **Video Audio** | Embedded AVI audio, non-PCM | **Unavailable** | `org.interos.video_player` | Unit-tested | An audio stream whose format tag is not 1 is detected and refused rather than misplayed: the player logs `"[VIDEO PLAYER] AVI has an audio stream; audio playback is unavailable and is not claimed."` and shows `"Audio stream: unavailable"` while the stream is open. No compressed audio decoder is in tree. |
| **Images** | `image/png`, `image/jpeg`, `image/gif` | **Supported** | `org.interos.gallery` | Unit-tested | Decoded via native zero-heap image decoders. |
| **Images** | `image/webp` | **Supported** | `org.interos.gallery` | Unit-tested | Lossless (VP8L) fully supported. Lossy (VP8) decodes RFC 6386 intra keyframes and agrees byte for byte with the committed `.rgba` reference dumps in `sdk/rust/interos-std/tests/fixtures/vp8/` (`vp8_fixtures.rs`, 5 fixtures in tree). Those dumps were produced by `dwebp` at libwebp v1.3.2 on the machine that generated them; this host installs no libwebp, so the comparison is against the committed bytes, not a live re-decode. Parity is verified under parallel execution: the static decode scratch (`VP8_SCRATCH`) is synchronized via an atomic spinlock guard, ensuring deterministic decode across concurrent threads. Delta/inter frames and VP8X alpha/animation are explicitly refused to maintain zero-heap static bounds. |
| **Images** | `image/svg+xml` | **Supported** | `org.interos.gallery`, `org.interos.browser` | Unit-tested | Decoded via native zero-heap bounded SVG subset renderer. |
| **Images** | `image/bmp`, `image/qoi`, `image/x-portable-pixmap` | **Supported** | `org.interos.gallery` | Unit-tested | Fully supported native raster formats. |

AVI playback is a sequential, forward-only stream. The player cannot seek an AVI: the scrubber and seek target log `"[VIDEO PLAYER] A sequential AVI cannot seek; position unchanged."` and leave the position alone. Pacing comes from the `avih`/`strh` timing; when decoding falls behind, frames are dropped rather than played in slow motion. End of stream closes the file and logs `"[VIDEO PLAYER] AVI end of stream; the file was closed."`. Sub-second durations display as `--:--` because the player reports whole seconds.

