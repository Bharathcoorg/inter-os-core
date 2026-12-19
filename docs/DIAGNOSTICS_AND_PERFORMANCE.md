# Diagnostics and Performance

InterOS Core is an open-source research prototype of a smartphone operating system, running in QEMU only. It is not a commercial product. External contributions are not accepted at this stage and will open after the first stable release.

InterOS Core provides bounded, allocation-free diagnostics and performance measurement primitives suitable for `#![no_std]` bare-metal microkernel execution in QEMU.

---

## 1. Structured Diagnostics

The microkernel maintains an allocation-free circular diagnostic event ring (`kernel/src/diagnostics.rs`):

- **Bounded Capacity**: Fixed 64-entry circular buffer (`CAPACITY = 64`).
- **Event Structure**:
  - `sequence`: Monotonically increasing 64-bit event counter.
  - `timestamp_ticks`: System timer tick count at event generation.
  - `level`: Explicit severity (`Info`, `Warning`, `Error`, `Critical`).
  - `code`: Structured 16-bit diagnostic domain code.
  - `argument`: 64-bit contextual payload (e.g. fault address, error status).
- **Snapshot ABI**: The diagnostic buffer supports atomic snapshots into caller-provided slices without heap allocation or blocking scheduler execution.
- **Crash Dumps**: Fatal CPU exceptions record machine fault state (`CR2`, registers, stack pointer) into the persistent crash-dump subsystem (`kernel/src/storage/crashdump.rs`).

---

## 2. Low-Overhead Performance Measurement

Performance monitoring is implemented as lightweight, deterministic measurement primitives rather than fabricated benchmark scores (`kernel/src/performance.rs`):

- **Measured Domains**:
  - **Scheduler**: Task context-switch duration and dispatch overhead.
  - **IPC**: Shared-memory ring buffer transfer and futex wake latency.
  - **Frame**: Display compositor frame rendering and scanout present duration.
- **Counter Invariants**:
  - `samples`: Total count of observed execution cycles.
  - `total_ticks`: Cumulative ticks spent across all samples.
  - `worst_ticks`: Maximum observed single-event latency (worst-case tracking).
  - `average_ticks()`: Integer arithmetic average (`total_ticks / samples`).

---

## 3. Truthful Telemetry & Reality Boundary

In accordance with the [Platform Reality Contract](PLATFORM_REALITY_CONTRACT.md):

- **Measurement Primitives vs. Benchmarks**: Counters record actual tick measurements. InterOS does not manufacture synthetic benchmark figures or publish estimated hardware scores.
- **Hardware vs. Emulated Telemetry**:
  - When running in QEMU, telemetry represents virtual CPU cycles on the host emulator.
  - Physical hardware telemetry requires verified physical sensor/PMIC drivers. When a hardware backend is absent, developer tooling reports `Unavailable` rather than synthetic demonstration values.

---

## 4. Empirical Benchmark Suite & Harnesses

InterOS provides empirical, automated benchmark verification tools under `tools/` with companion test contracts under `tests/`:

- **System & Storage Benchmark (`tools/bench_interos.py`)**:
  - Measures the canonical boot image as it stands on disk (`target/inter-os-bios.img` — 17.47 MiB, 18,318,336 bytes after `python tools/interos.py build demo`; the tool reads the file every run rather than comparing it to a remembered figure, so it reports whichever build profile last wrote that path. `dev.ps1 build` writes its own image there instead and the image is then 57.47 MiB, 60,261,376 bytes — both figures measured on the current tree, and the debug image is what the path holds at the end of `python tests/run_all_contracts.py`, since `test_repeated_builds_succeed_consecutively` runs `dev.ps1 build`), counts the userspace application crates under `apps/`, reads live kernel heap occupancy from the guest's own `[DIAG_STATE]` serial telemetry, and writes structured results to `target/benchmark_report.json`. Any field it cannot observe is printed as `UNAVAILABLE`; nothing is substituted from a previous run.
- **Boot Latency Measurement (`tools/bench_boot.py`)**:
  - Measures elapsed monotonic cycles from QEMU process startup to initial scanout present (`Step 5: Initial presentation complete`).
- **Touch-to-Scanout Latency (`tools/bench_tap_latency.py`)**:
  - Correlates virtual touch injection events with display compositor buffer flips, verified by `tests/test_tap_latency_bench.py`.
- **Heap Allocation Invariant Enforcement (`tools/bench_heap.py`)**:
  - Validates that interactive rendering loops, font rasterization, touch event routing, and compositing passes execute with strictly zero heap allocations (`tests/test_heap_bench.py`).

---

## 5. Paint Performance & Touch-to-Paint Measurement

- **Paint Latency & Present Banding**:
  - Display latency is captured by the kernel's `record_paint_after_touch` hook when an interactive client task writes pixels to its owned surface in `kernel/src/syscall/mod.rs`.
  - The measurement captures the exact duration from touch event ingress to the compositor's dirty band present. Unowned surface writes and timer repaints from background tasks do not reset the tap-to-paint timestamp.
  - Zero heap allocation is strictly preserved across the entire display path: applications write directly to preallocated DRM/KMS surface memories.

- **Suites That Require a Live Guest Backend**:
  - Some runtime suites can only be answered by a running Device Studio / QEMU guest. When that backend is not bound, the contract runner reports the suite as skipped or failed-closed rather than launching a synthetic server instance, restarting a VM, or substituting a remembered result.
  - Socket-level probing of the emulator's RPC and VNC endpoints is **not an accepted verification method in this project**, and no such probe is recorded here as evidence. A touch-to-paint or presentation claim comes from the guest's own serial telemetry and scanout, or it is reported as untested.
  - The Platform Truth Contract strictly forbids faking socket connectivity or inventing telemetry when the emulator bridge is unbound.

- **Emulator Probe Failure Mode & Input Line Monotonicity (#262)**:
  - When Device Studio or external test probes observe touch delivery via the emulator's serial interface or `[DIAG_STATE]` telemetry, a naive probe that matches existing lines without verifying progress will re-match an old, stale `[DIAG_STATE]` emission and report false success for a touch event that was dropped or preempted.
  - To prevent stale match drift, probes must track the guest's serial `input_lines` / cursor position and require that line counts or sequence numbers strictly increase after each touch injection before asserting that the guest acknowledged delivery.
  - In `emulator/server.py`, touch verification cannot rely on un-fenced serial socket reads. An unconfirmed touch injection must report unverified or fail closed rather than assuming delivery.

