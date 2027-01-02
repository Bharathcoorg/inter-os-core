# InterOS QEMU Phone Platform Contract

This document defines the canonical x86_64 developer virtual smartphone platform for InterOS Core.

---

## 1. Purpose & Scope

The QEMU Phone profile is a reproducible virtual development target. It provides a full-featured microkernel and userspace environment for application and system development. It is **not** a claim of physical smartphone hardware equivalence.

---

## 2. Canonical Virtual Machine Specification

| Parameter | Specification | Purpose / Notes |
| :--- | :--- | :--- |
| **Architecture** | x86_64 | Canonical developer CPU target |
| **Rust Target** | `x86_64-unknown-none` | `#![no_std]` bare-metal compilation |
| **QEMU Machine** | `pc-q35` | Modern PC chipset with PCI Express |
| **CPU Model** | `qemu64` | Standard x86_64 CPU features |
| **RAM** | 1024 MiB | System memory allocation |
| **Boot Mode** | BIOS disk image | MBR partition table with embedded kernel |
| **Disk Image** | `target/inter-os-bios.img` | Canonical output of `interos build demo` |
| **Serial TCP (COM1)** | `127.0.0.1:4301` | Microkernel serial UART stream |
| **HMP Monitor** | `127.0.0.1:44445` | QEMU monitor for register/state inspection |
| **VNC Endpoint** | `127.0.0.1:5901` (`:1`, default) | RFB framebuffer and input channel; the display is configurable with `INTEROS_VNC_DISPLAY`, and a launch whose display is already taken moves to a free one and reports the display it used |
| **WebSocket Bridge** | `127.0.0.1:6081` | noVNC WebSocket bridge for browser access |
| **Device Studio** | `http://127.0.0.1:4300` | Developer control console |
| **Scanout Contract** | `720 × 1440` ARGB8888, 32 bpp portrait (`1440 × 720` landscape), 60 Hz | Guest scanout plane; identical to the authoring space |
| **UI Logical Space** | `720 × 1440` (1:2 aspect) | Mobile portrait layout space; composed 1:1 into the scanout |
| **Display Device** | `VGA` / stdvga with EDID `720 × 1440`, `vgamem_mb=32` | The guest KMS modesets the scanout; the EDID advertises the native mode |

> [!NOTE]
> The QEMU guest scanout is `720 × 1440` ARGB8888 (32 bpp) portrait — `1440 × 720` in
> landscape — at 60 Hz, with the EDID mode and `vgamem_mb=32` set to match the device
> profile (`platform/x86_64/qemu-phone.json`). The logical authoring space is the same
> `720 × 1440`, so composition is **1:1**: every authored pixel maps to exactly one
> scanout pixel and no resampling occurs. The compositor can still scale a surface
> authored at a different size, but the platform's own applications paint at `720 × 1440`
> and take the identity copy path (`kernel/src/drivers/display_kms.rs`).
> This is a linear software framebuffer on a virtual display; it is not a
> hardware-accelerated or physically verified display pipeline.
>
> Device Studio presents the same `720 × 1440` canvas in the browser: the canvas backing
> store is exactly `720 × 1440` and the exact mode is 1:1. Non-integer CSS scales are
> drawn by the browser's smooth filtering, which is host-side presentation only and is
> not part of guest composition. Display parameters are pinned in
> `platform/x86_64/qemu-phone.json` and verified by machine-checked contract tests
> (`tests/test_qemu_phone_profile_contract.py`).

---

## 3. Canonical Developer Workflow

1. `python tools/interos.py doctor`
2. `python tools/interos.py build demo`
3. `python tools/interos.py run qemu`
4. Access Device Studio at `http://localhost:4300`.
5. Follow serial UART logs: `python tools/interos.py logs -f`.

> [!NOTE]
> `interos build demo` is the authoritative clean-checkout build command. It resolves and compiles all userspace application ELFs specified in `platform/x86_64/userspace-manifest.json` before assembling the bootable disk image.

---

## 4. Input & Display Coordinates

The canonical QEMU input and display coordinate mapping is defined as:

- **Display Scanout**: `720×1440` pixels (`1440×720` landscape), ARGB8888 32 bpp, 60 Hz, origin `(0, 0)` at top-left.
- **Logical Space**: `720×1440`, identical to the scanout, so guest composition is 1:1 and touch maps directly to scanout pixels.
- **Physical Touch Coordinates**: Logical display pixels (`X: 0..=719`, `Y: 0..=1439`).
- **Touch Transport**:
  ```text
  INPUT_TOUCH <DOWN|MOVE|UP|CANCEL> <x> <y> <slot>
  ```
- **Keyboard Transport**:
  ```text
  INPUT_KEY <Unicode scalar>
  ```
- All input events outside the virtual display boundaries are rejected. The kernel input subsystem normalizes touch events into multi-contact gesture queues (`kernel/src/drivers/touch_gestures.rs`).

---

## 5. Guest Package Lifecycle

The QEMU developer transport supports live application deployment over the COM1 serial interface:

1. **Trust Provisioning**: The guest OS ships no publisher trust root of its own. Publisher roots are installed by the owner of the device and journalled in the persistent keystore; on the developer transport the owner provisions one over COM1 with `RAPP_TRUST <public key hex> <publisher>`, which the `interos trust <package.rapp>` and `interos install <package.rapp>` commands issue. A platform-authority publisher identity cannot be installed that way, because the console is not an authenticated provisioning channel.
2. **Installation**: `interos install <package.rapp>` validates the package on the host, streams the signed bytes over COM1, verifies the SHA-256 digest and Ed25519 signature inside the microkernel (Ring 0 / EL1 / S-Mode) against the trust store, and stores the verified blob in persistent storage (up to 60 KiB per package).
3. **Execution**: `interos run <package_id>` instructs the guest launcher to spawn an unprivileged userspace process (Ring 3 on x86_64, EL0 on AArch64, U-Mode on RISC-V) with dedicated page tables.
4. **Uninstallation**: `interos uninstall <package_id>` removes the package blob and deactivates its registry entry.

---

## 6. Durable A/B OTA & System Update Surface

The QEMU Phone profile includes a guest-owned durable A/B OTA layout and update pipeline (see [Recovery and Secure Updates](RECOVERY_AND_UPDATES.md)):

- **OTA Storage Geometry (`crates/interos-ota`)**: `Layout::x86_phone_ota_region()` places two alternating metadata copies (`LBA 2048`, `LBA 2049`) and two 24 MiB slots (`X86_PHONE_OTA_BASE_LBA = 2048`, `X86_PHONE_OTA_SLOT_SECTORS = 48 * 1024`) on `ATA_STAGING` (`ide.1, unit=0`). `Layout::contains_lba` isolates OTA writes from user data (`data_disk` on `ide.0, unit=1`).
- **Host Reference & Media Writer (`tools/ota_qemu.py`)**: The host acts strictly as a read-only reference (`read_reference_state` via `ota-qemu-tool status`) and media writer (`stage_image` via `ota-qemu-tool stage`); it never selects which slot boots.
- **Guest Boot-Time Selection & Attestation (`kernel/src/boot/mod.rs`, `kernel/src/ota.rs`)**: `kernel::ota::report_durable_ota_state()` runs `select_and_account_boot` on `ATA_STAGING`, verifies signed packages (`BOARD_X86_QEMU_PHONE`, `ARCH_X86_64`, SHA-256, Ed25519, trusted publisher, `version_floor`), decrements trial attempts or triggers automatic rollback, and confirms the trial boot once `ServiceId::Launcher` reaches `ServiceState::Running` (`confirm_trial_boot_on_milestone()` in `kernel/src/main.rs`).
- **COM1 `[OTA]` Telemetry**: The guest emits `[OTA] selected_slot=...`, `[OTA] rollback ...`, `[OTA] confirmed_slot=...`, `[OTA] running_image_matches=...`, and `[OTA] bios_mbr_stage=bootloader_0_11_single_elf guest_boot_stage=active (...)`.
- **Guest Update Service & Settings UI**: `userspace/update-agent` (registered via `run_update_agent` in `userspace/system-service/src/lib.rs`, which delegates to `update_agent::run_service`) exposes `ota.*` settings keys and capability-gated IPC (`OTA_MSG_REQUEST = 0x4F54_4101`, `OTA_MSG_RESPONSE = 0x4F54_4102`), consumed by the 720×1440 portrait `System Update` screen in `apps/settings` (`Section::System`). The service is declared in the always-on boot set and started by PID 1 like any other service. Missing Ring-3 block/OTA syscalls are reported honestly as `unavailable` / `NOT IMPLEMENTED`.
- **Hybrid Signature Verification**: A package's trailing `IOSQ` envelope carries an Ed25519 and an ML-DSA-65 signature over `SHA-256(manifest.signed_bytes())`. When the device holds an update post-quantum trust root — or the package carries the envelope — both signatures must verify or the package is refused; a classical-only package is never accepted as a fallback *on such a device*. On a device holding no post-quantum update root, a package with no envelope still takes the classical-only admission path: the hybrid requirement is a staged fleet policy keyed to root presence, not a global constant (see [Cryptography Architecture](CRYPTOGRAPHY_ARCHITECTURE.md), Section 7). The update service asks the device (`ota_package_admitted`, syscall `189`) *before* reporting a package as available. `ota-qemu-tool package` builds such a package on the host — and requires an explicit publisher anchor: `--publisher-key <hex>` (the publisher the package is attributed to, cross-checked against the signing seed) or the explicit `--developer-anchor` opt-in for a developer/test-signed package; no anchor, no package. The anchor is an attribution, not a trust grant — the device decides trust. `tests/verify_hybrid_ota_qemu.py` verifies admission, refusal, staging, slot boot and unconfirmed-trial rollback in a live guest.
- **Honest Bootloader Boundary**: `bootloader` 0.11 BIOS/MBR loads the single packaged kernel ELF (`bios_mbr_stage=bootloader_0_11_single_elf`); pre-kernel BIOS slot chainloading is not implemented. Nothing signs that image or the ELF it loads, so this is **not** verified boot: the OTA signatures above authenticate the update artifact and attest the update decision, never the executed boot chain, and "slot boot" in the journeys above means the guest's OTA stage selecting, verifying and attesting the staged slot on the next boot. The formal record is [Cryptography Architecture](CRYPTOGRAPHY_ARCHITECTURE.md) §11.4 (the Gate A re-scope: verified boot of the executed payload is NOT IMPLEMENTED on every architecture).
- **Architecture Boundary**: this update path is implemented per architecture, and each one states what it carries (details in [Recovery and Secure Updates](RECOVERY_AND_UPDATES.md), section 6). On x86_64 it is the full path: boot-stage slot selection, hybrid Ed25519 + ML-DSA-65 verification, a journal-backed trust registry, and the `updated` daemon — and, as of increment O2, the device's own metadata and slot-header commits are sealed under a commit-auth key derived from the device seed, with the forward-only clamp (unkeyed records are never trusted as authenticated: the boot stage reads them back without committing; admission, staging, confirmation and rollback refuse them). The full keyed-metadata migration is a later work order, recorded in [Cryptography Architecture](CRYPTOGRAPHY_ARCHITECTURE.md) §5.5. On AArch64 the ring-3 OTA syscalls now exist too (parity increment #1b) — `OtaGetState = 176` through `OtaRollbackSlot = 180` and `OtaPackageAdmitted = 189`, the same numbers the SDK binds — built on the same `interos-ota` crate over the `qemu_virt_ota_region` (base LBA 40960, 16 MiB slots) of the virtio-blk data disk, gated on `CapabilityType::OtaUpdateManagement` which no application holds. The AArch64 admission decision is shared by the query and the staging path, the query never writes the media, and a classical-only package on a device holding a post-quantum update root is refused fail-closed (`tests/verify_aarch64_ota_qemu.py` observes admission, staging, confirmation, rollback and the refusal on a live guest). What AArch64 does not carry yet: hybrid package acceptance (post-quantum claims are refused, not verified — the ML-DSA verifier's stack needs exceed a 16 KiB task stack), sealed metadata commits and an owner provisioning channel (its trust registry is journal-persisted with restore-time re-validation as of increment O2 — an altered, missing or unverifiable record is refused fail-closed, never inherited — but its commits are still unsealed version-1 records, no authenticated owner channel exists yet, and the journal's record tag on AArch64 is computed under the zero key until a keystore publishes the journal auth key on this architecture), guest boot-stage slot selection, the update-service daemon, and the `ota.` settings-namespace gate. The RISC-V64 kernel still has no OTA management syscalls. The SDK binds the admission query for every architecture because the SDK is architecture-neutral; on a kernel without it (RISC-V64), the call is refused by that kernel's dispatcher.

---

## 7. Device State Reporting

Device Studio reports the state of the device it can prove, and nothing else.

| Field | Meaning |
| :--- | :--- |
| `device_state: running` | The QEMU process this Studio launched is alive **and** its monitor answers. |
| `device_state: not_running` | No such process exists. A port that answers is reported as somebody else's listener, never as the device. |
| `device_state: unknown` | Something answers on the host (a monitor, a port) that the Studio cannot identify as the device it launched. |

The Studio tracks the QEMU process it launched by PID **and** the operating system's process creation time, so a recycled PID can never be mistaken for the guest. The VNC port is probed as a secondary signal only: it can never make the Studio report a running device.

The VNC display is a setting rather than a constant:

- `INTEROS_VNC_DISPLAY` selects the display index (`N` listens on `127.0.0.1:(5900+N)`); the default is `1`, i.e. `127.0.0.1:5901`.
- `VNC_PORT` is still honoured when it names a display range; the display index is derived from it so QEMU and the Studio's own client cannot disagree about the port.
- When the selected display is already served by another process, the Studio picks a free display, reports it in the launch response (`vnc_display`, `vnc_port`), and writes it to the console log.

`POST /api/qemu/launch` starts a device after a stale state, and `POST /api/qemu/stop` clears one: stopping a device that is not running succeeds and reports `QEMU is not running` instead of an error about a guest that never existed.

---

## 8. Console Cursor Contract

`GET /api/serial` serves the guest's COM1 output. The cursor it publishes is an **absolute** index into the guest's console history, not a position inside the Studio's ring buffer, because the ring drops its oldest lines when it grows and a buffer-relative cursor then names a different line after every rotation.

| Field | Meaning |
| :--- | :--- |
| `lines` | The console lines from the requested cursor onwards, in the order the guest printed them. |
| `cursor` | The absolute index of the next line the guest has not printed yet — the end of the console. |
| `next_index` | The absolute index of the next line **after the lines in this response**. |
| `boot_cursor` | The absolute index where the boot that is running now began. |
| `truncated` | The lines the reader asked for exist neither in the ring nor in the session log: the reader missed them and is told so. |
| `source` | `LIVE_GUEST_UART`, `LAST_SESSION_UART` or `UNAVAILABLE` — where these lines came from. |

The request is `?after=N` (the index of the first line to serve) and, optionally, `?limit=N` (how many lines to serve at most). A reader that passes `next_index` back gets exactly the lines it has not read: no line twice, and none missed. `?limit=0` asks for the cursor alone, which is how a reader asks "where has the console got to" without paying for the lines behind it.

A reader that fell behind the ring is served the lines it missed from the session log the Studio wrote for that boot, in order. When those lines exist nowhere -- the ring dropped them and the session log was rewritten for a later boot -- the response says `truncated: true` rather than leaving the reader to believe it saw everything.

The contract is pinned by `tests/test_studio_serial_cursor_contract.py`.

---

## 9. Verification Terminology

In accordance with the [Platform Reality Contract](PLATFORM_REALITY_CONTRACT.md):
- **Built**: Artifact was produced successfully by the build graph.
- **QEMU-Verified**: Subsystem was booted and confirmed working inside the guest virtual machine.
- **Hardware-Verified**: Reserved exclusively for physical hardware with verified peripheral drivers. Physical touchscreen or cellular operation is **not** implied by QEMU verification.

---

## 10. Browser Network Paths & TLS Trust Anchors

The native browser (`apps/browser`) reaches the network by exactly two paths, and the scheme alone decides which one a hop takes (`apps/browser/src/main.rs`, the navigation hop):

- **`https://` dials the origin directly.** The hop's host is resolved by the system DNS service — an IPv4 literal is dialled as written, and a name that resolves to nothing is refused and never dialled at the gateway — and the connection is wrapped in the guest's real TLS 1.3 client (`interos_std::tls`, RFC 8446; `apps/browser/src/http.rs`). Certificates are judged against the device's own trust store, a failed handshake fails closed, and no plaintext is sent.
- **`http://` goes plaintext through the Device Studio gateway.** The hop is dialled at the QEMU slirp gateway `10.0.2.2:4300` — the host-side Studio server (`emulator/server.py`) — with the origin named inside a proxy-form request. This path carries no TLS and makes no trust claim.

### The trust-anchor reality

The TLS trust store (`kernel/src/crypto/tls_trust.rs`) **boots empty on a device whose operator has never installed an anchor**, and that is a design decision, not a gap:

- The OS ships no trust anchor, and no application can add one. Provisioning is the device owner's act, and it has two doors, both gated: the serial console — the operator's channel — and the capability-gated provisioning syscalls (`TlsTrustProvisionInstall` / `TlsTrustProvisionRevoke`, syscalls 190/191), gated on `CapabilityType::TlsTrustProvision`, a kernel-minted authority no manifest may declare. **No built-in task or service holds that capability today** (no honest consumer exists yet: the browser verifies chains and is not the owner's channel; netd is the data plane), so a demo image carries no console verbs — `interos build demo` never enables `debug-control-plane` (`tools/interos.py`, opt-in via `INTEROS_DEBUG_CONTROL_PLANE=1`) — and no granted consumer of the syscalls either, so it still has **no way to install an anchor at all** until an owner-channel consumer is deliberately granted the authority. The read-only `TLS_TRUST_LIST` diagnostic is unaffected and answers in every build.
- The console install verbs (`TLS_TRUST_BEGIN` / `TLS_TRUST_CHUNK` / `TLS_TRUST_COMMIT` / `TLS_TRUST_REVOKE`, and the single-line `TLS_TRUST`) are compiled in only with the kernel's `debug-control-plane` feature (`kernel/src/serial.rs`). The capability-gated syscalls are present in every build; the two doors never overlap.
- Installed anchors are **durable where the journal accepts commits**: the whole set rides journal kind 14 as one keyed record, and a boot restore re-validates every entry through the same door a fresh install walks, refusing the whole set on any malformed record (`[TLS_TRUST] RESTORED ...` / `[TLS_TRUST] REFUSED ...` on the console at boot — `kernel/src/main.rs` calling `tls_trust::report_at_boot()`). On a **single-disk boot** the boot guard refuses the journal commit (the journal tail lands inside the bootable region), and the store takes the graceful path: installs and revocations still take effect, and the console names the refusal and the RAM-only consequence at the moment it happens (`durable=NO reason=the boot guard refused the commit...`). A reboot then withdraws them — the state the device boots in anyway.
- With the store empty, every `https://` chain fails closed: the browser reports **No trust anchor** — a property of the device, not of the site opened — and sends no plaintext. The browser holds the read-only `tls.trust.read` grant (minted per built-in app in `kernel/src/task/user.rs`); an empty store is a real answer from the kernel, distinct from a refused read, which the browser reports as its own failure. The start page's quiet line carries the device's whole trust answer while the store answers: the anchor count, the clock-validity state, and the CRL state — the clock clause says the device's reading is not independently verifiable on this platform, and the CRL clause says this path checks no revocation list. No screen ever claims a verified validity window from a clock the platform cannot attest to.

Consequently, on a demo image the start page's quick links (`https://interos.tech`, `https://github.com`) cannot verify, and the honest screen for them is the device's trust state rather than a certificate fault at the site.
