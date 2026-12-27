# Architecture Decision Record: Native Graphics, High-Refresh Rendering, Performance & Smartphone Interaction

**Document ID:** ADR-0024  
**Title:** Native Graphics, High-Refresh Rendering, Performance & Smartphone Interaction Architecture  
**Status:** Accepted / Canonical  
**Target Repository:** InterOS Core (`master`)  
**Architectures:** `x86_64`, `AArch64`, `RISC-V 64`  
**Authors:** InterOS Engineering & Specialist Subagent Panel (Agents A–H)  
**Date:** November 2026  

---

## 1. Context and Problem Statement

InterOS Core has established a working multi-architecture microkernel and a bootable smartphone vertical slice on x86_64 QEMU (`-machine q35`), with verified U-mode/EL0 user execution across AArch64 and RISC-V 64. However, transforming this baseline into a production-grade, highly responsive smartphone operating system requires resolving several key architectural challenges:

1. **Display Hardware Diversity:** x86_64 uses Bochs DISPI over legacy Port I/O (`0x01CE`/`0x01CF`); AArch64 and RISC-V 64 use Bochs Display over PCIe MMIO (`BAR2 + 0x500`) or SimpleFB; VirtIO-GPU provides virtualized 2D acceleration. The HAL trait exists (`hal::traits::DisplayHal`); it is not architecture-neutral in the sense §3.1 sketches.
2. **Compositor Placement & Privilege Trade-Off:** The current DRM/KMS compositor runs inside Ring 0 (`kernel/src/drivers/display_kms.rs`). While this initially solved tearing during early boot, it expands the kernel Trusted Computing Base (TCB) by over 3,800 lines of rasterization and alpha-blending code, holds kernel spinlocks across multi-megabyte memory copies, and requires granting `CapabilityType::FrameBufferDirect` to all client applications.
3. **High-Refresh Presentation (60/90/120+ FPS):** 60 FPS is the minimum sustained interactive target ($16.67\text{ ms}$ budget), with modern panels requiring 90 Hz ($11.11\text{ ms}$) and 120+ Hz ($8.33\text{ ms}$). Full-screen repaints at 720×1440 32bpp copy 4.15 MB per pass; with kernel and driver staging, internal memory traffic reaches 20–30 MB per frame (2.5–3.5 GB/s at 120 FPS). Without strict row-granular damage tracking and tile occlusion culling, software rendering under emulation collapses.
4. **Typography & Antialiasing Truth:** High-DPI mobile rendering requires crisp vector typography. The system uses an in-tree scalable outline rasterizer that allocates no pixel buffer at all — the caller supplies the coverage surface — so the type engine's only remembered state is a 32-slot glyph-advance metrics cache, not a text-run pixel cache. Furthermore, the Platform Truth Contract mandates that the system never claim "subpixel RGB stripe antialiasing" when the algorithm is 4-bit (16-subscanline) grayscale area coverage antialiasing.
5. **Input Routing, Pointer Interaction & Latency:** Input arrives via three distinct tiers: Tier A (UART serial injection for test automation), Tier B (emulated i8042 PS/2 pointer for interactive QEMU sessions), and Tier C (I2C Goodix GT911 protocol decoder, exercised in QEMU; physical mobile silicon is unverified — no handset boot exists). Latency jitter from deferred event draining and spinlock contention must be eliminated.
6. **Security & Privilege Boundaries:** The independent security audit revealed vulnerabilities including ambient capability leakage, unvalidated z-orders permitting touch hijacking (clickjacking), and denial-of-service task termination via surface memory exhaustion.

---

## 2. Decision Summary

```
+-------------------------------------------------------------------------------------------------------+
|                                    ARCHITECTURE DECISION SUMMARY                                      |
+--------------------------+----------------------------------------------------------------------------+
| Architectural Domain     | Canonical Decision & Architectural Invariant                               |
+--------------------------+----------------------------------------------------------------------------+
| 1. Scanout Geometry      | 720x1440 portrait (9:18, 320 DPI) canonical reference resolution.        |
|                          | Matches UI authoring space 1:1, eliminates 1.5x fractional blur, fits     |
|                          | strictly within the 48 MiB kernel surface memory budget.                   |
+--------------------------+----------------------------------------------------------------------------+
| 2. Display HAL           | `hal::traits::DisplayHal` (`kernel/src/hal/traits.rs:96`), implemented by |
|                          | `VirtualDisplayHal` (`kernel/src/hal/display.rs:15`) and `SimpleFbDisplayHal` |
|                          | (`kernel/src/hal/display.rs:99`), over `drivers::display::DisplayDriver`  |
|                          | (`kernel/src/drivers/display.rs:13`) and `KmsDisplayDriver` (`:26`).      |
+--------------------------+----------------------------------------------------------------------------+
| 3. Compositor Strategy   | Phased Hybrid Model: Harden and retain the in-kernel DRM/KMS compositor    |
|                          | for the immediate vertical slice (zero heap, row-damage blits, 64x64 tile  |
|                          | occlusion); transition to a zero-copy userspace shared-memory compositor   |
|                          | via the standardized `ICMP` swapchain protocol.                            |
+--------------------------+----------------------------------------------------------------------------+
| 4. High-Refresh Pacing   | Synthetic millisecond tick deadline scheduling (60/90/120 Hz budgets).    |
|                          | Mandatory row-granular dirty banding. The launcher's own `PresentGate`    |
|                          | decides when a beat may present; the kernel authorises the flip by       |
|                          | framebuffer/surface capability only, with no write credits.               |
+--------------------------+----------------------------------------------------------------------------+
| 5. Typography Engine     | 4-bit grayscale coverage area antialiasing (never claimed as subpixel AA).|
|                          | The scalable rasteriser allocates nothing: the caller supplies the         |
|                          | coverage surface. `ADV_SLOTS = 32` caches glyph advances only (advance-    |
|                          | metrics cache, no pixels) — there is no glyph tile cache and no 640x144   |
|                          | text-run slot.                                                            |
+--------------------------+----------------------------------------------------------------------------+
| 6. Three-Tier Input      | Strict separation: Tier A (Serial UART), Tier B (PS/2 IRQ 12), Tier C     |
|                          | (Goodix GT911 I2C). Mandatory telemetry tagging: `serial_injection`,      |
|                          | `hardware_touch: false`. PS/2 queue drained in idle/poll loops.            |
+--------------------------+----------------------------------------------------------------------------+
| 7. Security Hardening    | Enforced z bands: desktop `0..=199`, client applications `200..=899`,    |
|                          | system overlays `>= 1000` — only trusted system owners (`is_trusted_`    |
|                          | `system_owner`, `display_kms.rs:1198`) may sit above the app band        |
|                          | (prevents touch hijacking). Surface-memory pressure still retires the    |
|                          | longest-backgrounded app task (jetsam), it is not disabled.               |
+--------------------------+----------------------------------------------------------------------------+
```

---

## 3. Display Controller Hardware Abstraction Layer (HAL)

### 3.1 Architectural Principles
The display subsystem is decoupled from platform-specific bus and memory mechanisms. All display hardware implementations conform to `#![no_std]` interfaces. The display boundary actually in the tree is `hal::traits::DisplayHal` (`kernel/src/hal/traits.rs:96`), implemented by `VirtualDisplayHal` (`kernel/src/hal/display.rs:15`) and `SimpleFbDisplayHal` (`kernel/src/hal/display.rs:99`), sitting over `drivers::display::DisplayDriver` (`kernel/src/drivers/display.rs:13`) and `KmsDisplayDriver` (`kernel/src/drivers/display.rs:26`):

```rust
// kernel/src/hal/traits.rs
/// Display and scanout controller HAL.
pub trait DisplayHal: Send + Sync {
    fn driver_kind(&self) -> DriverKind;
    fn resolution(&self) -> (u32, u32);
    fn flush_scanout(&mut self) -> Result<(), &'static str>;
}
```

The two HAL implementations differ only in where their pixels and their provenance come from: `VirtualDisplayHal` wraps a live `DrmKmsController` and reports `DriverKind` truthfully, while `SimpleFbDisplayHal` is a linear-framebuffer backing with no KMS controller behind it. Below the trait, `DisplayDriver` (`kernel/src/drivers/display.rs:13`) is the stable boundary the display service ABI compiles against — `create_surface`, `write_surface_pixels`, `commit_surface`, `destroy_surface`, `composite_and_flip`, `snapshot`, `dimensions` — implemented by `KmsDisplayDriver` (`kernel/src/drivers/display.rs:26`). There is no `core-display-hal` crate and no mode-catalogue/scanout-commit trait shape: `DisplayHal` is the trait the tree has, and it is not the architecture-neutral `DisplayController` design this section originally sketched.

### 3.2 Backend Driver Implementations
1. **x86_64 (Bochs DISPI over port I/O):**
   - The x86_64 kernel programs scanout through `kernel/src/framebuffer.rs` (dynamic tail mapping, no fixed 1013/2025-page budget) and composites into front/back buffers.
   - Linear framebuffer mapped at bootloader-provided physical address and grown on demand; `FB_MAPPED_BYTES`/`FB_COVERED_BYTES` (`kernel/src/framebuffer.rs:1541`, `:1545`) bound what `set_physical_mode` will reprogram, and the tail is computed from the required frame rather than a constant page count.
   - Double buffering is the compositor's front/back buffers (`kernel/src/drivers/display_kms.rs`), not a fixed second frame reserved at boot.
2. **AArch64 & RISC-V 64 (Bochs Display over PCIe MMIO):**
   - Probe PCI configuration space for vendor `0x1234`, device `0x1111`.
   - Access DISPI registers via 16-bit MMIO at `BAR2 + 0x500` — `kernel-aarch64/src/display.rs:921` and `kernel-riscv64/src/display.rs:287`; this register block is programmed only by those two trees.
   - Map the BAR0 framebuffer via the architecture MMU:
     - AArch64: `DESC_ATTR_DEVICE` (MAIR Attr 1 = `Device-nGnRE`).
     - RISC-V 64: Sv39 2 MiB megapages governed by hardware Physical Memory Attributes (PMA).
3. **VirtIO-GPU (virtual hardware 2D acceleration):**
   - Implemented in `kernel/src/drivers/virtio_gpu.rs` as a VirtIO 1.0 PCI/MMIO GPU device (`VIRTIO_GPU` singleton) with 2D resource creation, backing-store attachment, `RESOURCE_FLUSH` and `TRANSFER_TO_HOST_2D` commands.
   - `KmsDisplayDriver::is_hardware_accelerated` (`kernel/src/drivers/display.rs:35`) and `refresh_rate` (`:43`) query it, but scanout presentation itself still goes through the KMS compositor.
4. **SimpleFB (lightweight linear framebuffer path):**
   - Represented in-kernel by `SimpleFbDisplayHal` (`kernel/src/hal/display.rs:99`), a framebuffer with no KMS controller behind it.
   - Static scanout geometry with a software flush; it reports `DriverKind` truthfully rather than claiming acceleration it does not have.

---

## 4. Compositor & Surface Architecture

### 4.1 Evaluation & Strategy: In-Kernel vs. Userspace System Service
The specialist audits evaluated two distinct models:
- **Model A (In-Kernel DRM/KMS Compositor):** Existing implementation. Fastest initial path, zero IPC overhead, but expands kernel TCB by ~3,800 lines and holds spinlocks during rendering.
- **Model B (Userspace Compositor Daemon):** Microkernel standard. Enforces least privilege, isolates faults to Ring 3, but introduces IPC synchronization requirements.

**Strategic Decision: Phased Hybrid Transition.**
1. **Phase 1 (Immediate Hardened Vertical Slice):** Retain the in-kernel DRM/KMS compositor in `kernel/src/drivers/display_kms.rs`. Harden all arithmetic against integer overflow, eliminate blocking spinlock copies, clamp client z-orders, and enforce strict capability checks.
2. **Phase 2 (Userspace Shared-Memory Migration):** Implement zero-copy userspace composition using the standardized `ICMP` protocol (`COMPOSITOR_MAGIC = *b"ICMP"`). Kernel transitions to a minimal DRM sync and page-flip broker, while `displayd` / `compositor` executes in Ring 3.

### 4.2 Surface Management & Memory Ceilings
- **Maximum Active Surfaces:** `MAX_CLIENT_SURFACES = 32`.
- **Surface Memory Ceiling:** `MAX_SURFACE_BYTES = 48 MiB` (out of 64 MiB total kernel heap).
- **Canonical Buffer Size:** $720 \times 1440 \times 4 = 4,147,200\text{ bytes}$ (~3.95 MiB).
- **Memory Safety & OOM Handling:**
  - If a surface allocation exceeds `MAX_SURFACE_BYTES`, the kernel **must fail closed** and return an error rather than allocate past the ceiling.
  - Under surface-memory pressure `sys_surface_create` still retires the longest-backgrounded app task (`kernel/src/syscall/mod.rs:5919-6006`, exit code `EXIT_CODE_MEMORY_RETIRE`); this is jetsam and it is not deprecated.

### 4.3 Occlusion Culling & Damage Blitting
1. **64×64 Tile Occlusion Grid:**
   - Scanout is partitioned into a $12 \times 23$ grid of 64×64 pixel tiles (`MAX_TILES = 2048`).
   - Prior to rasterization, visible surfaces are traversed front-to-back (reverse z-order).
   - Fully opaque surfaces commit their covered tiles to `TileOcclusionMap`.
   - Subordinate surfaces fully occluded by committed tiles are flagged as `occluded = true` and skipped completely during composition.
2. **Row-Granular Damage Blitting:**
   - Surfaces track invalidated regions as half-open row intervals $[r_0, r_1)$.
   - `write_surface_pixels` computes exact modified rows: $r_0 = \frac{\text{offset}}{\text{width}}, r_1 = \frac{\text{offset} + \text{count} - 1}{\text{width}} + 1$.
   - Partial repaints (e.g. clock update: 64 rows, ~184 KB) reduce memory bus traffic by **90% to 97%** compared to full-frame repaints (1440 rows, 4.15 MB).
   - `diff_present_rows` executes vectorized 64-bit comparisons between front and back buffers to ensure only genuinely modified rows are committed to physical scanout.

---

## 5. High-Refresh (60/90/120+ FPS) Frame Scheduling & Latency Optimization

### 5.1 Refresh Budgets & Deadlines
Frame pacing is enforced against strict mathematical deadlines:

$$T_{\text{budget}} = \frac{1000}{f_{\text{target}}} \text{ ms}$$

- **60 Hz:** $16.667\text{ ms}$ budget (composition target $< 12.0\text{ ms}$).
- **90 Hz:** $11.111\text{ ms}$ budget (composition target $< 8.0\text{ ms}$).
- **120 Hz:** $8.333\text{ ms}$ budget (composition target $< 5.5\text{ ms}$).

### 5.2 Eliminating "Fake FPS" and Phantom Spinloops
To uphold the Platform Truth Contract, frame credits are strictly governed:
1. **`PresentGate` Authorization:** `PresentGate` is the launcher's own present gate (`apps/launcher/src/present.rs:56`) — a shell-side state machine that counts the surface writes a beat actually performed (`note_write`, `:77`) and decides whether that beat may present (`take_permission`, `:95`). It is not a kernel gate: the kernel does not test write credits, and `sys_surface_flip` (`kernel/src/syscall/mod.rs:6184`) authorises only by framebuffer/surface capability.
2. **Capability-Only Flip Authorisation:** `sys_surface_flip` admits a caller through `require_display_service` (`kernel/src/syscall/mod.rs:5893-5902`) — `FrameBufferDirect` with `Rights::WRITE`, or `SurfaceCreate` with `Rights::WRITE` — and never consults frame credits, so the phantom-FPS defence lives in the launcher that refuses to present, not in a kernel rejection.
3. **Monotonic Flip Accounting:** `LAST_FLIP_NUMBER` in `kernel/src/performance.rs` increments **only** when `composite_and_flip()` successfully commits pixels to the display scanout — the QEMU virtual framebuffer on every currently verified platform; no physical panel has been driven.
4. **Decoupling Guest Cycles from Host Browser Rates:** Telemetry explicitly reports guest execution cycles separately from host transport frame rates and browser canvas presentation FPS.

### 5.3 Input-to-Scanout Latency Minimization
1. **Event Draining:** pointer contacts are pushed into the mutex-guarded `INPUT_PIPELINE` and dispatched to the focused window in the same context (`kernel/src/input/mod.rs:165-173`); there is no lock-free ring, no CAS prioritisation, and no scheduler-quantum handoff. Mutex acquisition is by bounded `try_lock()` with spinning rather than blocking, so an interrupt-time contact never parks the caller.
2. **Directed Scheduler Handoff:** no scheduler-quantum remainder is transferred to the target task on input; delivery is the queue push plus `dispatch_to_focused_window` and `broadcast_event(EVENT_TOUCH_INPUT)` above, and the target runs on its next ordinary scheduling opportunity.

---

## 6. Typography, Scalable Vector Outlines & DPI Scaling

### 6.1 Antialiasing Reality & Platform Truth
- **Algorithm:** 16-subscanline geometric area coverage antialiasing with linear-light sRGB gamma blending.
- **Platform Truth Mandate:** The typography engine operates as **4-bit grayscale coverage antialiasing**. It must **never** be claimed or documented as "subpixel antialiasing". Standard QEMU virtual displays have no fixed physical subpixel geometry, making RGB subpixel filtering inappropriate.

### 6.2 Typography Memory Architecture
The scalable rasteriser allocates nothing and the caller supplies the coverage surface (`sdk/rust/interos-std/src/design/typeface.rs:19-22`): the guest paints per pixel and cannot allocate, so an app keeps one scratch buffer sized for its largest text, rasterises a glyph into it once, and answers per-pixel lookups while that glyph is drawn.
- **Rasteriser Storage:** none. Coverage is written into the caller's buffer; the rasteriser owns no glyph pixels.
- **`ADV_SLOTS`** (`:213`) caches glyph advances only — `static mut ADVANCES` (`:231`) remembering `Advanced` entries keyed by size and string — not pixels.
- **No glyph tile cache and no 640×144 run slot:** the only $64 \times 64$ byte arrays in the file are in its own tests (`:1079` and the rest of the test module).
- **Architectural Consequences:**
  1. Static BSS is bounded by the advance-metrics table (32 slots), not by any pixel surface, so there is no multi-megabyte text-run cache to fund.
  2. String length is bounded by the advance cache key (`ADV_KEY_MAX`, `:221`), not by a 640-pixel text run; a longer line is simply not memoised, never refused.
  3. Allocating nothing is what keeps the design usable from a zero-heap `#![no_std]` guest: an app that cannot allocate can still rasterise text.

---

## 7. Security Model & Privilege Invariants

### 7.1 Strict Z-Order Partitioning (Clickjacking Prevention)
To prevent untrusted applications from stealing touch input or spoofing system dialogs, the window manager enforces strict z-order partitioning. The enforced bands are:
- **`0..=199`:** System Desktop & Wallpaper.
- **`200..=899`:** Client Application Surfaces. Application requests for arbitrary z-indices are automatically clamped into this band (`kernel/src/drivers/display_kms.rs:1302`).
- **`>= 1000`:** System Overlays (Volume HUD, Dynamic Island, Notification Shade), Security Dialogs, Lockscreen & System Alerts.

Only trusted system owners (`DrmKmsController::is_trusted_system_owner`, `display_kms.rs:1198` — task 0, the Display, Compositor, Launcher and Init services) may sit above the app band; the overlay boundary is `>= 1000` (`display_kms.rs:1301`). This is the same boundary §9.4 records as actor-based privilege verification.

### 7.2 Capability De-Escalation
1. **Revoke Ambient `FrameBufferDirect`:** Client applications authoring surfaces are granted scoped `SurfaceHandle` tokens. Only attested display services (`displayd`, `compositor`) may hold `CapabilityType::FrameBufferDirect`.
2. **Gated Mode Setting:** Syscalls `sys_display_set_mode` and `sys_display_set_orientation` verify `CapabilityType::FrameBufferDirect` with `Rights::WRITE` and reject unprivileged client callers.
3. **Safe Memory Arithmetic:** All coordinate and offset calculations in `display_kms.rs` and `framebuffer.rs` use checked or saturating arithmetic. Negative coordinate offsets are strictly guarded against signed underflow before casting to `usize`.

---

## 8. Multi-Architecture Parity & Verification Standards

| Architectural Standard | x86_64 (`kernel/`) | AArch64 (`kernel-aarch64/`) | RISC-V 64 (`kernel-riscv64/`) |
| :--- | :--- | :--- | :--- |
| **Reference Resolution** | 720x1440 32bpp Portrait | 720x1440 32bpp Portrait | 720x1440 32bpp Portrait |
| **Hardware Driver** | Bochs DISPI Port I/O + VGA | Bochs Display PCIe MMIO | Bochs Display PCIe MMIO |
| **Compositor Engine** | DRM/KMS Multi-surface | Unified HAL SurfaceManager | Unified HAL SurfaceManager |
| **Hardware Page Flipping** | Compositor front/back buffers (no fixed page budget) | Single-buffer / SHM blit | Single-buffer / SHM blit |
| **Interactive Test Source** | Tier A (UART) + Tier B (PS/2) | Tier A (UART Serial) | Tier A (UART Serial) |
| **Verification Gate** | Behavioural QEMU Integration | Behavioural QEMU Boot/EL0 | Behavioural QEMU Boot/U-Mode |

All performance benchmarks, contracts, and acceptance tests must execute against real virtual hardware in QEMU. String-scraping tests are deprecated in favor of verified behavioral integration suites.

---

## 9. Contradictions Resolution & Platform Truth Implementation

During the Native Graphics Implementation phase, four core architectural contradictions were systematically addressed and resolved:

1. **Surface Geometry Bounds (`MAX_SURFACE_PIXELS`):**  
   - *Previous state:* `MAX_SURFACE_PIXELS = 1280 * 720` (921,600 px), which was smaller than a full-screen 720×1440 portrait surface (1,036,800 px).  
   - *Resolution:* Expanded `MAX_SURFACE_PIXELS` to `1080 * 2400` (2,592,000 px) with symmetric aspect bounds (`width <= 2400 && height <= 2400`). Safely supports 720×1440, 1080×2160, and 1080×2400 mobile displays without integer truncation or allocation failures.
2. **Memory Ceiling & Jetsam Coexistence:**  
   - *Previous state:* 48 MiB aggregate surface allocation limit (`MAX_SURFACE_BYTES`) lacked explicit multi-arch parity.  
   - *Resolution:* Enforced the 48 MiB aggregate ceiling across all three architecture trees (x86_64, AArch64, RISC-V 64). Under memory pressure, the kernel activates jetsam eviction based on background dwell time, preventing kernel heap exhaustion.
3. **Userspace vs. Kernel Heap Truth Invariants:**  
   - *Previous state:* Ambiguity between zero-heap userspace guarantees and kernel surface buffer allocations.  
   - *Resolution:* Platform invariants explicitly codified: userspace interactive rendering and event loops in all 17 `#![no_std]` applications remain strictly zero-heap; the kernel KMS compositor manages bounded kernel heap surfaces protected by the 48 MiB ceiling and proactive memory reclamation.
4. **Caller Privilege Z-Order Authorization:**  
   - *Previous state:* In `set_surface_geometry_owned`, privilege clamping checked the surface's *current* `z_order` rather than the caller's authenticated identity (`owner`).  
   - *Resolution:* Implemented actor-based privilege verification (`DrmKmsController::is_trusted_system_owner(owner)`). Unprivileged applications are strictly constrained to the application band (`200..=899`), preventing clickjacking overlays and privilege escalation. System overlays (`>= 1000`) and desktop surfaces (`0..=199`) require authenticated system services.
