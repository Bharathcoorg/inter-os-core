# InterOS Core

<div align="center">

[![Website: interos.tech](https://img.shields.io/badge/Website-interos.tech-0f172a.svg?style=flat&logo=firefoxbrowser&logoColor=white)](https://interos.tech)
[![Live Demo: demo.interos.tech](https://img.shields.io/badge/Live%20Demo-demo.interos.tech-2563eb.svg?style=flat)](https://demo.interos.tech)
[![Sponsor: GitHub Sponsors](https://img.shields.io/badge/Sponsor-GitHub%20Sponsors-ea4aaa.svg?style=flat&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/Bharathcoorg)
[![Sponsor: Direct](https://img.shields.io/badge/Sponsor-interos.tech%2Fsponsors-7c3aed.svg?style=flat)](https://interos.tech/sponsors)

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPLv3-blue.svg)](LICENSE)
![Language: Pure Rust](https://img.shields.io/badge/Language-Pure%20Rust%20%23!%5Bno__std%5D-orange.svg)
![Architectures: x86_64 / AArch64 / RISC-V 64](https://img.shields.io/badge/Architectures-x86__64%20%7C%20AArch64%20%7C%20RISC--V%2064-success.svg)
![Build: Reproducible](https://img.shields.io/badge/Build-Reproducible-blue.svg)
![Verification: QEMU Verified](https://img.shields.io/badge/Verification-QEMU%20Verified-success.svg)

### **InterOS — Research prototype of a mobile operating system written in bare-metal Rust (#![no_std]), running in QEMU only, featuring a capability-gated local AI runtime, native UI, and an isolated Android compatibility boundary.**

**[🌐 Official Website](https://interos.tech)** • **[🚀 Live Demo](https://demo.interos.tech)** • **[💖 Sponsor InterOS](https://interos.tech/sponsors)**

[Quickstart](#-quickstart) • [Architecture](#-system-architecture) • [Reality Contract](#-platform-reality-contract) • [Security & Isolation](#-security-invariants--isolation-model) • [UI & Compositor](#-ui-rendering--compositor) • [Device Studio](#-universal-device-studio) • [Developer CLI](#-developer-cli-interos) • [Experimental Bring-Up](#-hardware-bring-up--experimental-status) • [Sponsors](#-sponsoring-interos)

</div>

---

> **Status Notice: Research Prototype & Verification Status**  
> InterOS Core is an open-source research prototype of a smartphone operating system, not a commercial product. It runs in QEMU only; there is no physical device, silicon, or hardware telemetry. The platform enforces per-process virtual address spaces (CR3 / TTBR0_EL1 / SATP), capability-based access control, and safe syscall memory copies (`UserPtr`). Native `.rapp` packages have an Ed25519 attestation path; this does not mean Android APK signatures are verified.  
> The repository includes automated source-contract and subsystem tests for the canonical x86_64 QEMU virtual smartphone target and QEMU virt bring-up targets for AArch64 and RISC-V 64. Subsystem lifecycle, DRM/KMS scanout, and input pathways are QEMU-verified. Physical smartphone hardware is unverified; physical flashing is not supported. External contributions are not accepted at this stage and will open after the first stable release.

---

## 🏛 Platform Reality Contract

InterOS strictly distinguishes implementation from verification evidence:

- **Implementation States**:
  - `Unavailable`: No backend attached; telemetry and drivers report absence rather than fabricating values.
  - `Emulated`: Virtual platform (QEMU) provides the backend implementation.
  - `Present`: Genuine physical hardware backend is attached and verified.
- **Verification States**:
  - `Source-only`: Code, types, and build graph compile.
  - `Unit-tested`: Function-level logic covered by automated unit tests.
  - `QEMU-verified`: Subsystem exercised and verified inside guest virtual machine.
  - `Hardware-verified`: Verified on physical silicon target with empirical evidence.

> [!IMPORTANT]
> **QEMU verification does not equal physical hardware verification.**  
> The canonical developer platform is a virtual smartphone target in QEMU only. InterOS Core does not run on physical hardware, and physical smartphone flashing is not supported.

See [Platform Reality Contract](docs/PLATFORM_REALITY_CONTRACT.md) and run `python tools/interos.py reality` for live state inspection.

---

## 📊 Subsystem Status & Verification Matrix

| Subsystem / Feature | Implementation State | Verification State | Verification Evidence / Mechanism |
| :--- | :--- | :--- | :--- |
| **x86_64 Virtual Address Isolation** | Present | **QEMU-verified** | `tests/verify_x86_boot.py`; PML4 CR3 per-process paging, W^X, Ring 3 isolation |
| **AArch64 Virtual Address Isolation** | Present | **Unit-tested / QEMU virt** | `kernel-aarch64`; TTBR0_EL1 split tables, EL1/EL0 exception levels, PSCI |
| **RISC-V 64 MMU & U-Mode** | Present | **Unit-tested / QEMU virt** | `kernel-riscv64`; Sv39 3-level page tables, SATP Mode 8, U-mode trap ABI |
| **Syscall Pointer Validation** | Present | **Unit-tested** | `kernel/src/syscall/user_ptr.rs`; `UserPtr<T>`, null (<0x1000) exclusion, range checks |
| **Capability Security Model** | Present | **Unit-tested / QEMU-verified** | Per-process capability token table, rights bitmask (`READ`, `WRITE`, `EXECUTE`, `GRANT`) |
| **Shared-Memory IPC** | Present | **Unit-tested / QEMU-verified** | Bounded ring buffers, atomic futex-like synchronization, capability endpoints |
| **Cryptographic `.rapp` Packages** | Present | **Unit-tested / QEMU-verified** | `kernel/src/package/rapp.rs`; Ed25519 signatures, SHA-256 digests, RAPP v2/v3 parser |
| **Process Lifecycle & Multitasking** | Present | **Unit-tested / QEMU-verified** | Preemptive userspace scheduler (x86_64 Ring 3 / AArch64 EL0 / RISC-V U-Mode), PID tracking, `WaitPid` & `ExitWithCode` syscalls |
| **DRM/KMS Multi-Surface Compositor** | Present | **QEMU-verified** | 720×1440 portrait scanout (ARGB8888, 32 bpp, `refresh_hz = 60` as a programmed target — no physical panel is bound) with 1:1 composition from the 720×1440 authoring space and no resampling, double-buffered scanout with dirty row band present (`present_dst_row_band`), and grayscale coverage anti-aliasing (8-bit coverage on the outline face, a 16-level ramp on the bitmap fallback; no subpixel rendering) |
| **Native Typography & UI Primitives** | Present | **Unit-tested / QEMU-verified** | Proportional 16×24 anti-aliased font (`test_text_aa`), tabular digits, squircle cards |
| **Native Smartphone Applications** | Present | **Unit-tested / QEMU-verified** | 18 application crates in `apps/` (`launcher`, `settings`, `messages`, `dialer`, `camera`, `gallery`, `file_manager`, `calculator`, `vault`, `calendar`, `browser`, `music`, `notes`, `video_player`, `agent_manager`, `agent_store`, `compositor`, `webview_demo`), all `#![no_std]` and `#![no_main]` with zero runtime heap allocations in render loops. All 18 carry a first-party package descriptor in `FIRST_PARTY_PACKAGES` (`kernel/src/package/mod.rs`) — `webview_demo` included, with `apps/webview_demo/manifest.json` — and the package registry seeds every one of them active (`kernel/src/package/registry.rs`). The launchable set counted from those sources is 16 applications: the app drawer skips `launcher` and `compositor`, which are the shell and the display service rather than user applications (`apps/launcher/src/main.rs`). |
| **Android Compatibility Boundary (ACR)** | Experimental / Sandboxed | **Source-only / Unit-tested** | Fail-closed APK signature boundary, APK structure/manifest parsing, bounded DEX opcode subset, sandbox VFS and framework bridge; full Android app launch is not supported yet |
| **Universal Device Studio** | Present | **QEMU-verified** | `emulator/server.py`; Web-based emulator control console (`http://localhost:4300`) with persistent binary frame streaming (`/api/screen/binary_stream`), zero-overhead `ImageData` caching, live telemetry deck, and 1:1 touch/gesture pipeline |
| **Unified Developer CLI (`interos`)** | Present | **Unit-tested** | `tools/interos.py`; `doctor`, `build`, `test`, `package`, `sign`, `verify`, `install`, `run` |
| **A/B System Updates & Rollback** | Present | **Unit-tested** | `kernel/src/update.rs`, `kernel/src/recovery.rs`; monotonic versions, boot health counter |
| **Physical Hardware Deployment** | Unavailable | **Source-only** | `docs/PHYSICAL_HARDWARE_FLASHING.md`; Unverified on physical silicon; the build produces a QEMU disk image |

---

## 📈 Measured Footprint

Every figure below is produced by a command in this repository, against the canonical x86_64 QEMU guest. There is no comparison column. `python tools/bench_interos.py` declines to print one and says why in its own report: *"No comparable measurement of any other mobile operating system was made on this rig, so none is printed beside the numbers above. A QEMU guest and a published phone figure share no method, and neither number can support a comparison between them."* Android, iOS and Ubuntu Touch figures are therefore not quoted here.

| Metric | Measured here | Produced by |
| :--- | :--- | :--- |
| **Full OS boot disk** (18 apps + daemons, without model weights) | **17.47 MiB** — `target/inter-os-bios.img`, 18,318,336 bytes, after `python tools/interos.py build demo`. The size is the build profile's, not the OS's: `dev.ps1 build` writes its own image to the same path and the image is then 57.47 MiB (60,261,376 bytes), both figures measured on this tree. `python tests/run_all_contracts.py` ends on that debug image, because `test_repeated_builds_succeed_consecutively` runs `dev.ps1 build`, so the tool reports whichever profile last wrote the file | `python tools/interos.py build demo`, then `python tools/bench_interos.py` |
| **Native applications** | **18** `#![no_std]` / `#![no_main]` crates, 8,264.7 KiB of their own source | `python tools/bench_interos.py`: a crate is counted when its `apps/*/Cargo.toml` exists, and the byte total is the sum of that crate's `apps/*/src/**/*.rs` only |
| **Kernel heap** | **64 MiB** static pool (`kernel/src/allocator.rs`, `HEAP_SIZE`). Occupancy is read from the guest's own `[DIAG_STATE]` serial telemetry, and the tool prints `UNAVAILABLE` rather than a remembered figure when no log is passed | `python tools/bench_interos.py --log <serial log>` |
| **Cold boot latency** | Timed from QEMU process start to first scanout under TCG software emulation. It moves with host load, so it is measured per run rather than quoted here | `python tools/bench_boot.py` |
| **Interactive render allocations** | **0 bytes** in the event loops — the apps are `#![no_std]` with no allocator, so per-frame paths hold stack and static buffers only. `python tools/bench_heap.py` separately reads the *kernel* allocator's own used/free bookkeeping from a live guest at boot checkpoints | app source contracts (`tests/test_*_truth_contract.py`), `python tools/bench_heap.py` |
| **AI inference** | **On-device in the guest.** `aid` and the Agent Manager are inside the disk image above; the multi-megabyte GGUF weights are not — they are staged into `/data/models` on the device, and the guest's generative route runs the model's own graph over that file with no host bridge on the route. Exercised in QEMU, in a recorded run whose numbers are kept in the published model catalogue (`models/registry.json`): the phone's own Agent Manager asked for the prompt "Hi" and the service produced six tokens whose answer commits to the host reference answer for that prompt (sha256 `2d6f0231…f16f5f9`), the first token after 41 061 ms and the six after 215 138 ms, reading 4 957 358 060 bytes across 12 762 tensors. The run's own transcript is a local artifact (`target/verify/e2b_guest/final_run.log`) that is not part of this repository, so the run has not been reproduced in this window. That run was enabled by the install request's own trust decision, not by the streamed-execution admission probe, and the catalogue entry stays `artifact-only` because that probe was not part of it — one recorded run is not a general guarantee: no other prompt was exercised, and no physical phone has run these bytes. The development-host measurements of the same graph are host-backed and are labelled as such where they appear | [docs/SYSTEM_SERVICES.md](docs/SYSTEM_SERVICES.md) |
| **Authority model** | **Zero ambient authority**: hardware, VFS, IPC and keystore access each require an explicit `CapHandle` | `kernel/src/capability/` |
| **Text anti-aliasing** | **Grayscale coverage AA.** The outline face samples 8-bit coverage and maps it through `perceptual_alpha`; the bitmap fallback draws from a 16-level (4-bit) ramp. The platform has no subpixel rendering | `sdk/rust/interos-std/src/design/outline_text.rs`, `sdk/rust/interos-std/src/font.rs` |
| **Physical hardware** | **Unverified.** No InterOS build has booted on silicon, and the keystore reports `is_hardware_backed() == false` | [docs/PHYSICAL_HARDWARE_FLASHING.md](docs/PHYSICAL_HARDWARE_FLASHING.md) |

---

## ⚡ Quickstart

### Prerequisites
- **Rust Toolchain**: Rust Nightly (with `rust-src` component):
  ```bash
  rustup toolchain install nightly
  rustup default nightly
  rustup component add rust-src
  ```
- **Cross-Compilation Targets**:
  ```bash
  rustup target add x86_64-unknown-none
  rustup target add aarch64-unknown-none
  rustup target add riscv64gc-unknown-none-elf
  ```
- **Emulators**: `qemu-system-x86_64`, `qemu-system-aarch64`, `qemu-system-riscv64`
- **Python**: Python 3.8+ with `cryptography` package (`pip install cryptography`)

### 1. Run Environment Diagnostics
Verify toolchains, targets, and manifest dependencies:
```bash
python tools/interos.py doctor
```

### 2. Build the Canonical QEMU Phone Demo
Build the complete clean-checkout image (compiles userspace ELFs before embedding the x86_64 BIOS disk image):
```bash
python tools/interos.py build demo
```

### 3. Launch in QEMU & Device Studio
Launch the canonical QEMU smartphone backend and inspect serial UART:
```bash
python tools/interos.py run qemu
python tools/interos.py logs -f
```
Device Studio web console is accessible at `http://localhost:4300`.
- **Focus Mode (Default)**: Clean, immersive mobile testing with responsive, direct 1:1 touch mapping.
- **Lock Screen Interaction**: The QEMU guest boots to an authentic mobile lock screen. **Swipe up** (drag upward $\ge 28\text{px}$) to unlock the guest and access the home screen app grid. Single taps display an informational hint.
- **Developer Telemetry Deck**: Press **`D`** or click **`Deck`** in the header to inspect real QEMU CPU registers, block I/O, IPC pipelines, and packages. Press **`F`** or **`Esc`** to return to Focus Mode.
- See [DEVELOPERS.md](DEVELOPERS.md) for full developer instructions.

### 4. Execute Test Suites
```bash
python tools/interos.py test --target unit          # Run workspace unit tests
python tools/interos.py contracts                  # Run static system contract tests
python tools/interos.py test --target security      # Run adversarial security suite
```

---

## 🏛 System Architecture

InterOS Core implements a strict **Capability-Based Microkernel** architecture where device policy, drivers, window management, and applications execute in userspace:

```text
                    INTEROS CORE
                         │
                         ▼
             MICROKERNEL (Ring 0 / EL1 / S-Mode)
       ┌─────────────────┼─────────────────┐
     Memory             IPC           Capabilities
       │                 │                 │
    Scheduler        Endpoints          Objects
    Interrupts       Ring Buffers       Rights
    PML4 / Sv39      Atomic Futex       Revocation
       │
       ▼
           USERSPACE SERVICES (x86_64 Ring 3 / AArch64 EL0 / RISC-V U-Mode)
       ┌────────┬────────┬────────┬────────┬────────┐
     init    displayd  inputd   storaged  netd   modemd
       │        │        │        │        │        │
       └────────┴────────┴────────┴────────┴────────┘
                         │
                     compositor
                         │
                   Launcher Shell
       ┌─────────────────┼─────────────────┐
    Lock Screen     Home Surface      App Drawer
    Quick Controls  Activity Space    15 First-Party Apps (18 Native Crates)
                         │
                 Applications (.rapp)
```

---

## 🛡 Security Invariants & Isolation Model

1. **Hardware MMU Isolation**:
   - **x86_64**: Per-process PML4 page tables. Context switches reload `CR3`. Kernel space (`U/S = 0`) is inaccessible from user code. User text pages enforce `W^X` (No-Execute `NX = 1` on data/heap/stack).
   - **AArch64**: Split translation tables (`TTBR0_EL1` for user virtual space, `TTBR1_EL1` for kernel). User pages enforce `AP = 0b01` (EL0 Read/Write) and `PXN = 1` (Privileged Execute-Never).
   - **RISC-V 64**: Sv39 3-level paging via `satp` Mode 8. User pages require `PTE_U`. Supervisor mode hardware prevents execution of user mappings.
2. **Safe Syscall Memory Access (`UserPtr<T>`)**:
   - Kernel code eliminates raw pointer dereferencing (`&*ptr`).
   - Copy-in/copy-out semantics via `copy_from_user` and `copy_to_user`.
   - Pointers enforce null guard page exclusion (`< 0x1000`), canonical user address bounds, and integer overflow prevention.
3. **Capability Token Model**:
   - Tasks start with zero ambient authority.
   - Capabilities are kernel-managed table indices guarded by rights bitmasks (`READ`, `WRITE`, `EXECUTE`, `GRANT`) and generation tags.
   - Stale or forged handles return `-EPERM`.
4. **Mandatory Ed25519 Package Attestation**:
   - Applications distributed as `.rapp` bundles require valid Ed25519 signatures and SHA-256 payload digests.
   - Kernel verifies publisher keys against the trust store before allocating address spaces.

---

## 🎨 UI Rendering & Compositor

InterOS Core features a native smartphone UI pipeline engineered for `#![no_std]` environments:

- **Logical vs. Physical Coordinate Space**:
  - **Logical Coordinate Space**: `720 × 1440` (1:2 aspect ratio) with defined safe area insets (Status bar: 48px, Nav pill: 64px).
  - **Native Portrait Scanout**: `720 × 1440` scanout plane (ARGB8888, 32 bpp, 60 Hz) identical to the authoring space, so composition is 1:1 with no resampling. The display compositor performs double-buffered scanout with full-bleed gamma-correct alpha blending and dirty sub-band scanout (`present_dst_row_band`) that blits only modified row bands across the host scanout plane. Surfaces authored at another size are still scaled by the compositor; the platform's own applications paint at `720 × 1440` and take the identity copy path.
  - **Zero Runtime Allocations**: All rasterization walks, shape drawing, and font coverage passes execute with strictly zero heap allocations (`alloc::vec::Vec`, `alloc::string::String`, `alloc::boxed::Box`), utilizing static/stack buffers (`LineBuf`, `[u32; N]`, fixed ring buffers).
- **Typography Engine (`interos-std::design::font`)**:
  - Proportional 16×24 condensed typeface (`FONT`, `FONT_BOLD`).
  - Tabular digits (11px fixed advance) ensuring clock text never jitters horizontally.
  - Grayscale coverage anti-aliasing: `test_text_aa` samples the outline face's 8-bit coverage through `perceptual_alpha`, falling back to the bitmap face's 16-level (4-bit) ramp. No subpixel rendering.
  - Text measurement (`measure`), optical centering (`center_x`), wrapping, and ellipsization (`ellipsize`).
- **Reusable Primitives (`interos-std::design::primitives`)**:
  - Squircle cards (`draw_rounded_rect`), capsules/pills (`draw_pill`), circles (`draw_circle`), and dividers (`draw_divider`).
- **Vector Icons**: Procedural 24×24 rounded vector icon system in `launcher::icons`.
- **Touch & Gesture Pipeline**:
  - Direct 1:1 coordinate mapping to logical portrait coordinates (`x: 0..720`, `y: 0..1440`).
  - Lock screen security policy: Upward swipe gesture ($\ge 28\text{px}$ fling threshold) to unlock to the Home app grid; single taps display an informational unlock hint without bypassing the locked state.
  - Persistent chunked binary streaming (`/api/screen/binary_stream` with `'IOSF'` packet protocol) directly presented onto an HTML5 `<canvas>` with zero-offset `ImageData` caching.

The native UI architecture and layout tokens are implemented in `sdk/rust/interos-std/src/design.rs` and `apps/launcher`.

---

## 🤖 Android Compatibility Boundary

InterOS Core maintains an isolated, bounded subsystem for Android compatibility:

- **Isolated Shared Library**: `#![no_std]` `interos-android-shared` crate.
- **Sandbox Filesystem Bounds**: Paths normalized and restricted strictly to `/data/data/<pkg>` and `/sdcard/Android/data/<pkg>`; path traversals rejected.
- **Signature Verification Boundary**: The kernel admits an APK only on a cryptographically verified APK Signature Scheme v2/v3 signature (`kernel/src/compat/android/signing.rs`: a 1 MiB-chunked Merkle content digest over SHA-256, with RSASSA-PSS, RSASSA-PKCS#1 v1.5, or ECDSA P-256 with SHA-256 checked against the certificate's SPKI). Registration (`sys_package_register_apk`) additionally binds the declared signer to the signer the artifact's own signing block carries byte for byte, requires a publisher the device owner installed and has not revoked, and consults the package revocation list. Signature metadata alone is not proof of authenticity: unsigned, dummy, or tampered packages; signature algorithms the platform does not implement; v1/JAR-only packages, for which no verification path exists; and post-quantum APK schemes, none of which is implemented, all fail closed.
- **Bounded DEX Runtime**: A small opcode subset is interpreted with register, instruction-step, and call-depth limits. This is not ART and does not yet run arbitrary Android applications; unsupported opcodes/framework APIs fail closed.
- **Boundary Reality**: The Android compatibility subsystem is an isolated compatibility layer, **not** a claim of full Android application ecosystem parity. Native `.rapp` applications remain the primary platform target.

---

## 📱 Universal Device Studio

Device Studio (`http://localhost:4300`) provides a local development twin and emulator control plane:

- **Real QEMU Process Management**: Launch, pause, reset, or stop QEMU backends (`x86_64`, `aarch64`, `riscv64`).
- **Honest QEMU Virtual Machine Telemetry**: Live registers (`CR0`, `CR3`, `RIP`, `EAX`) queried directly from the QEMU monitor. When QEMU is offline, registers reset to dashes (`—`) and RIP reports `Offline`.
- **Microkernel Serial UART**: Streaming logs directly from Ring 0 / EL1 / S-Mode.
- **Package Sideloading**: Direct deployer for signed `.rapp` packages with cryptographic validation.

---

## 🛠 Developer CLI (`interos`)

The developer CLI (`tools/interos.py`, with root wrappers `interos.ps1` and `interos.cmd`) exposes complete workflow automation:

```bash
# Environment & Diagnostic Verification
python tools/interos.py doctor
python tools/interos.py reality

# Build Targets
python tools/interos.py build demo              # Canonical QEMU demo
python tools/interos.py build --target x86_64   # Build x86_64 microkernel
python tools/interos.py build --target aarch64  # Build AArch64 microkernel
python tools/interos.py build --target riscv64  # Build RISC-V 64 microkernel

# Testing & Contracts
python tools/interos.py test --target unit
python tools/interos.py contracts
python tools/interos.py test --target security

# Package Management (.rapp)
python tools/interos.py new my_app --template basic
python tools/interos.py package my_app
python tools/interos.py sign dist/my_app.rapp --key dev.key
python tools/interos.py verify dist/my_app.rapp
python tools/interos.py inspect dist/my_app.rapp

# Runtime & QEMU Operations
python tools/interos.py run qemu
python tools/interos.py logs -f
python tools/interos.py trust dist/my_app.rapp
python tools/interos.py install dist/my_app.rapp
python tools/interos.py list
python tools/interos.py run my_app
python tools/interos.py stop
```

---

## 🎯 Hardware Bring-Up & Experimental Status

| Architecture | Microkernel Crate | Target Triple | Target Platform | Status |
| :--- | :--- | :--- | :--- | :--- |
| **x86_64** | `kernel` | `x86_64-unknown-none` | QEMU PC (`q35`), BIOS | Primary emulation contract; boot- and app-runtime verified in QEMU/Device Studio |
| **AArch64** | `kernel-aarch64` | `aarch64-unknown-none` | QEMU `virt` (Cortex-A53) | Boot-verified in QEMU `virt` from the flat arm64 Image (device tree, RAM, interrupt controller); physical hardware source-only |
| **RISC-V 64** | `kernel-riscv64` | `riscv64gc-unknown-none-elf` | QEMU `virt` (RV64) | Boot-verified in QEMU `virt` (U-mode syscall round trip); physical hardware source-only |

For experimental bring-up and image documentation, see [docs/PHYSICAL_HARDWARE_FLASHING.md](docs/PHYSICAL_HARDWARE_FLASHING.md).

### Reliability & Platform Specifications
- [Platform Reality Contract](docs/PLATFORM_REALITY_CONTRACT.md) — canonical implementation vs. verification terminology.
- [Platform Porting Contract](docs/PLATFORM_PORTING_CONTRACT.md) — what a new architecture port must satisfy.
- [Cryptography Architecture](docs/CRYPTOGRAPHY_ARCHITECTURE.md) — post-quantum readiness, hybrid signature envelope, and key exchange architecture.
- [System Architecture](docs/ARCHITECTURE.md) — deep-dive into microkernel isolation, IPC, and security.
- [Graphics & Interaction Architecture](docs/GRAPHICS_AND_INTERACTION_ARCHITECTURE.md) — compositor, surfaces, and input handling.
- [QEMU Phone Platform](docs/QEMU_PHONE_PLATFORM.md) — virtual hardware and transport specification.
- [RAPP Package Format](docs/RAPP_FORMAT.md) — deterministic binary package specification.
- [AppMCP Specification](docs/APPMCP_SPECIFICATION.md) — the wire protocol, tool-action catalogue, and authority model apps use to reach the platform.
- [Android Compatibility](docs/ANDROID_COMPATIBILITY.md) — what the Android compatibility boundary implements today, and what it refuses.
- [Capability Matrix](docs/CAPABILITY_MATRIX.md) — the authority each native application holds, derived from the kernel's own checks.
- [Application Acceptance Matrix](docs/APP_ACCEPTANCE_MATRIX.md) — per-application acceptance evidence and the gaps that remain.
- [On-device Speech Recognition](docs/SPEECH_RECOGNITION.md) — the speech path stage by stage, and the gate that keeps it fail-closed.
- [Syscall Pointer Safety](docs/SYSCALL_POINTER_SAFETY.md) — memory trust boundary invariants.
- [System Services](docs/SYSTEM_SERVICES.md) — Isolated userspace service lifecycle and contracts (Ring 3 / EL0 / U-Mode).
- [Recovery and Secure Updates](docs/RECOVERY_AND_UPDATES.md) — authenticated A/B transactions and rollback.
- [Diagnostics and Performance](docs/DIAGNOSTICS_AND_PERFORMANCE.md) — bounded diagnostics and telemetry.
- [Developer Guide](docs/DEVELOPER_GUIDE.md) — comprehensive CLI and workflow manual.

### Physical Bring-Up (source-only; nothing here has run on silicon)
- [Physical Bring-Up Blockers](docs/hardware/PHYSICAL_BRINGUP_BLOCKERS.md) — the engineering blockers between the QEMU baseline and a device.
- [SM8250 First Boot Plan](docs/hardware/SM8250_FIRST_BOOT_PLAN.md) — the non-destructive tethered bring-up procedure for OnePlus 8 Pro.

---

## 💖 Sponsoring InterOS

InterOS is an independent, open-source research prototype of a mobile operating system engineered from bare-metal Rust, running in QEMU only. If you find InterOS valuable or wish to support development, consider becoming a sponsor!

- **GitHub Sponsors**: [github.com/sponsors/Bharathcoorg](https://github.com/sponsors/Bharathcoorg)
- **Direct Sponsorship & Tiers**: [interos.tech/sponsors](https://interos.tech/sponsors)
- **Official Website**: [interos.tech](https://interos.tech)
- **Live Interactive Web Demo**: [demo.interos.tech](https://demo.interos.tech)

---

## 📄 License

InterOS Core is free and open-source software licensed under the **GNU Affero General Public License v3.0 (AGPLv3)**. See [LICENSE](LICENSE) for the full license text.
