# InterOS Core — Physical Hardware Bring-Up Blockers & Architecture Review

**Document Version:** 1.1.0  
**Target Hardware:** Qualcomm Snapdragon 865 (SM8250) / OnePlus 8 Pro (`instantnoodlep`)  
**Scope:** Exhaustive Engineering Blocker Inventory & Hardware Abstraction Review  
**Baseline:** QEMU Virtual Smartphone Baseline (`x86_64`, `aarch64`, `riscv64`)

> **Truthfulness & Evidence Notice:** **Nothing in this document is hardware-verified.** Zero execution has occurred on physical Qualcomm SM8250 / OnePlus 8 Pro silicon. Every status below uses one of five explicit evidence classes:
> - `plan defined` — documented design or procedure; no target-silicon code implemented or executed.
> - `source-only` — source code exists in the repository (e.g., `kernel-aarch64/src/`), not exercised on target silicon.
> - `QEMU-verified` — exercised under QEMU virtual hardware, not physical silicon.
> - `not implemented` — no driver or implementation exists in the repository.
> - `deferred` — intentionally out of scope for Phase 1 bring-up.

---

## 1. Executive Summary

While InterOS Core has achieved a QEMU prototype baseline (including AArch64 QEMU `virt` boot, `kernel-aarch64/src/` subsystems, crash-resilient storage/VFS contracts, and an interactive smartphone UI), physical smartphone silicon introduces hardware coupling and proprietary firmware dependencies not present in virtualized environments.

This document classifies every engineering blocker separating the current QEMU prototype from physical hardware execution, defines mitigation strategies, and reviews the architectural boundaries of the core system.

---

## 2. Exhaustive Hardware Blocker Inventory

| Blocker ID | Subsystem | Physical Silicon Dependency | Technical Defect / Challenge | Severity | Mitigation Strategy | Evidence Class |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **BLK-01** | **Boot & Security** | Qualcomm Secure Boot (PBL/XBL/QSEE) | Cryptographic signature enforcement on retail handsets prevents execution of unsigned boot images unless unlocked via OEM fastboot. | **CRITICAL** | Handset must be unlocked via `fastboot flashing unlock`; execute non-destructive tethered boot (`fastboot boot boot.img`). | `plan defined` |
| **BLK-02** | **GENI UART Serial** | Qualcomm QUPv3 GENI Serial Engine (`0x00A9_0000`) | Retail OnePlus 8 Pro handsets do not expose external UART pins, and `kernel-aarch64/src/uart.rs` implements PL011 (`DEFAULT_PL011_BASE = 0x09000000`) and Allwinner 16550A only—no GENI UART driver exists. | **HIGH** | Rely on SimpleFB on-screen telemetry for Phase 1; implement a Qualcomm GENI UART driver only if engineering serial test points are used. | `not implemented` |
| **BLK-03** | **Debug Telemetry (`ramoops` / `pstore`)** | Persistent DDR RAM Console | No `ramoops` or `pstore` persistent RAM console driver exists in `kernel-aarch64/src/`. | **HIGH** | Implement a persistent DDR ring-buffer console (`ramoops` / `pstore`) for post-panic inspection via recovery/fastboot. | `not implemented` |
| **BLK-04** | **Memory Map** | Qualcomm XPU Firmware Carveouts | Fixed TrustZone memory carveouts (`0x8000_0000 - 0x97FF_FFFF`) trigger hard asynchronous external aborts if read/written by non-secure EL1 kernel. | **CRITICAL** | Parse ABL Device Tree (`kernel-aarch64/src/fdt.rs`) memory nodes dynamically; clamp physical frame allocator strictly above carveout ceiling (`0x9800_0000`). | `plan defined` |
| **BLK-05** | **Storage (UFS 3.0)** | Qualcomm UFS 3.0 Controller | `kernel-aarch64/src/storage.rs` implements eMMC/SDHCI only; no UFS 3.0 / UFSHCI driver exists in InterOS Core. | **CRITICAL** | Initial bring-up executes 100% in RAM via Android ramdisk. UFS driver development is deferred to Phase 2. | `not implemented` (`deferred`) |
| **BLK-06** | **Display (SimpleFB & DPU 6.0.0)** | Qualcomm DPU 6.0.0 & DSI Host | Samsung 3168×1440 AMOLED panel requires MIPI DSI signaling, panel DCS sequences, and DPU plane composition (no DPU/DSI driver exists). | **HIGH** | Bootloader state inheritance: rely on ABL continuous splash framebuffer via SimpleFB (`kernel-aarch64/src/display.rs`). Avoid reprogramming DPU clocks in Phase 1. | `source-only` (SimpleFB); `not implemented` (DPU/DSI) |
| **BLK-07** | **Power / PMIC** | Qualcomm SPMI & PMIC (PM8150/PMK8002) | Peripherals require SPMI bus transactions to Qualcomm PMICs. `kernel-aarch64/src/power.rs` is a thermal/DVFS policy boundary, not a PMIC driver. | **HIGH** | In Phase 1, inherit ABL power states. Develop standalone Qualcomm SPMI bus master and PMIC drivers for Phase 2. | `not implemented` |
| **BLK-08** | **Clock / Reset** | Qualcomm GCC & RPMh Clocks | Peripheral bring-up requires Qualcomm Global Clock Controller (GCC) and RPMh clock/reset voting. No SM8250 clock/reset driver exists. | **HIGH** | In Phase 1, rely on clocks enabled by ABL for CPU, timer, and continuous splash. Implement GCC/RPMh drivers in Phase 2. | `not implemented` |
| **BLK-09** | **I2C Bus** | Qualcomm GENI I2C Master | Touch digitizer and sensors sit behind Qualcomm QUPv3 GENI I2C controllers. No GENI I2C bus driver exists. | **MEDIUM** | Implement Qualcomm GENI I2C master driver in Phase 3 before physical touch bring-up. | `not implemented` |
| **BLK-10** | **Touch Digitizer** | Goodix GT9886 / GT911 Protocol | `kernel-aarch64/src/touch.rs` contains Goodix GT911/GT917D I2C protocol definitions (targeting PinePhone A64 TWI0), not SM8250 GT9886 over GENI I2C. | **MEDIUM** | Pair Goodix protocol handling with a Qualcomm GENI I2C driver, TLMM GPIO interrupt routing, and VDD regulator enablement. | `source-only` (GT911 protocol); `not implemented` (SM8250 I2C) |
| **BLK-11** | **Audio Subsystem** | Qualcomm WCD9380 Codec & aDSP | Audio DAC/ADC routing requires Qualcomm SoundWire bus and Hexagon audio DSP firmware (`adsp.mbn`). | **LOW** | Deferred; non-critical for OS boot and UI interaction. | `deferred` |
| **BLK-12** | **Cellular / Modem** | Snapdragon X55 5G Modem Subsystem | Baseband radio requires proprietary Hexagon modem firmware (`modem.mbn`), shared memory IPC (SMD/QMI), and RPMh clocks. | **LOW** | Deferred; isolated behind System Service abstraction. | `deferred` |
| **BLK-13** | **GPU Acceleration** | Adreno 650 (A6xx) | Hardware 3D acceleration requires Adreno GPU initialization and proprietary secure zap shader (`a650_zap.mbn`). | **LOW** | Deferred; InterOS uses software composition for initial bring-up. | `deferred` |

---

## 3. Architecture Quality & Evolution Review

To determine whether InterOS Core can evolve toward physical smartphone platforms without unnecessary rewrites, the fundamental OS architectural boundaries were reviewed:

### 3.1 Hardware Abstraction Layer (HAL) Boundaries
- **Assessment:** Clean separation exists between architecture-independent kernel subsystems (`kernel/src/syscall/`, `kernel/src/task/`, `kernel/src/capability/`, `kernel/src/memory.rs`) and the AArch64 kernel (`kernel-aarch64/src/`).
- **Verdict: SOUND (`source-only` for SM8250).** Porting to SM8250 requires adding SM8250-specific platform drivers and MMIO mappings in `kernel-aarch64/src/`.

### 3.2 Interrupt Handling & GICv3 Abstraction
- **Assessment:** `kernel-aarch64/src/gic.rs` implements GICv2 (`DEFAULT_GICD_BASE = 0x08000000`, `DEFAULT_GICC_BASE = 0x08010000`) and FDT detection via `IntcDescription::Gicv3`. Physical SM8250 uses GIC-600 (GICv3 at `0x17A0_0000` / `0x17A6_0000`), which requires GICv3 redistributor and ICC system-register initialization beyond the current GICv2 driver.
- **Verdict: PARTIAL (`QEMU-verified` for GICv2; `not implemented` for physical GICv3/GIC-600).**

### 3.3 Memory Ownership & Syscall Pointer Validation
- **Assessment:** Syscall user pointer validation (`kernel/src/syscall/user_ptr.rs`) isolates kernel space from user tasks. Physical frame allocation (`kernel-aarch64/src/allocator.rs`) must be clamped above SM8250 XPU carveouts using FDT memory nodes (`kernel-aarch64/src/fdt.rs`).
- **Verdict: SOUND (`QEMU-verified` baseline; SM8250 carveout clamping `plan defined`).**

### 3.4 Process Isolation & Capability Enforcement
- **Assessment:** System calls enter EL1 via `svc #0` from EL0. Access to hardware devices, VFS files, and IPC channels requires an explicit `CapHandle`. Dynamic capability revocation ensures revoked leases cannot be exploited after task teardown.
- **Verdict: SOUND.** Verified across 139 framework suites + 29 script contracts = 168 suites, 1748 cases in the contract test runner (`tests/run_all_contracts.py`).

### 3.5 Display & Compositor Abstraction
- **Assessment:** `kernel-aarch64/src/display.rs` provides SimpleFB linear framebuffer support, while `kernel/src/compositor.rs` and `kernel/src/display_hal.rs` define the shared compositor and display HAL abstractions.
- **Verdict: SOUND (`source-only` for SM8250 SimpleFB).** SimpleFB inheritance avoids needing a DPU/DSI driver on day 1 of physical bring-up, though it has not been hardware-verified on SM8250.

---

## 4. Hardware Bring-Up Milestone Roadmap

```mermaid
flowchart TD
    M0["Milestone 0: QEMU Prototype Baseline<br/>(QEMU-verified; NOT hardware-verified)"] --> M1["Milestone 1: Tethered Physical First Boot<br/>(OnePlus 8 Pro: EL1 Entry, SimpleFB Console, GICv3, Timer)"]
    M1 --> M2["Milestone 2: InterOS UI on Physical Screen<br/>(Native Display Scanout, Bitmap Fonts, Launcher Grid)"]
    M2 --> M3["Milestone 3: Physical Input Bring-Up<br/>(Qualcomm GENI I2C Master + Goodix GT9886 Touch)"]
    M3 --> M4["Milestone 4: Persistent Storage<br/>(Qualcomm UFS 3.0 Host Controller + InterFS On-Disk)"]
```

### Milestone 1 Definition (Minimal Meaningful Physical Milestone — `plan defined`)
- **Kernel Entry:** ABL transfers control to `kernel-aarch64/src/entry.rs` (`_start`) at EL1 or EL2 Non-Secure, passing the DTB physical address in `x0`.
- **Memory Initialization:** Minimal page tables set up above `0x9800_0000` without touching firmware carveouts.
- **Console Output:** Immediate visual banner on the smartphone display via SimpleFB linear framebuffer handoff (`kernel-aarch64/src/display.rs`).
- **Interrupts & Timer:** GIC-600 (GICv3) distributor/redistributor initialized; ARM generic timer (`kernel-aarch64/src/timer.rs`, which defaults to `62_500_000` Hz and reads `CNTFRQ_EL0` at runtime—expected to report 19.2 MHz on SM8250 silicon).
- **Orderly Idle:** Microkernel enters safe WFI idle loop or executes graceful reboot.
- **Truth Criterion:** This milestone is `plan defined` only; nothing in this document is hardware-verified, and physical silicon execution will not be claimed until tethered boot telemetry is directly observed.
