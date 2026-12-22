# InterOS Platform Porting Contract

InterOS separates kernel policy from board-specific hardware through explicit platform contracts.

---

## 1. Porting Layers

1. **Architecture**: CPU execution, interrupt entry, architectural timers, MMU/address space switching, and context save/restore.
2. **Board Descriptor**: CPU topology, memory discovery, interrupt routing, and peripheral discovery.
3. **Drivers**: Display scanout, block storage, USB, touch digitizer, audio, camera, cellular modem, wireless, and hardware sensors.
4. **Services**: Userspace policy and service supervision; services must consume normalized HAL abstractions rather than assuming board-specific hardware.
5. **Applications**: Native applications consume standard package, IPC, permission, and UI contracts.

---

## 2. Storage Abstraction

Filesystems consume the platform-neutral `BlockDevice` contract rather than driving controllers directly. A board port supplies the appropriate controller driver and maps controller faults to the bounded storage error ABI.

---

## 3. System Updates

The microkernel verifies update manifests, payload digests, signatures, and monotonic versions. Platform update backends are responsible for writing the inactive A/B slot and marking it pending. A board is not considered hardware-backed merely because a driver struct exists.

---

## 4. SMP & Interrupt Controller Boundaries

- **Generic AArch64 SMP Core:** Generic core bring-up uses PSCI `CPU_ON`, full `MPIDR_EL1` (`Aff3..Aff0`) logical-PE registration, bounds-checked GICv3 distributor/redistributor MMIO windows, per-PE redistributors, and affinity-based SGI routing.
- **QEMU Verification Scope:** Dual-core (`-smp 2`) and quad-core (`-smp 4`) bring-up are verified only on emulated `qemu-system-aarch64 -M virt,gic-version=3` with homogeneous cores and contiguous GICR windows.
- **Board-Port Responsibilities:** Physical SoCs must supply verified DTB/ACPI CPU and GICR stride descriptors, clock/power/interconnect initialization, and heterogeneous-core scheduling parameters.
- **Unsupported Lifecycle Paths:** Runtime CPU hotplug (`PSCI CPU_OFF` / online core teardown) is not supported in the generic kernel and fails closed when hardware bindings are absent.

---

## 5. Reality Contract

In accordance with the [Platform Reality Contract](PLATFORM_REALITY_CONTRACT.md), hardware availability and verification levels must remain truthful:
- QEMU virtual devices are explicitly classified as `Emulated`.
- Unsupported hardware peripherals remain `Unavailable` until a verified physical driver backend is attached.
- Public platform documentation must describe only reproducible, public-source technical architectures.

---

## 6. Package Lifecycle Porting

The verified package lifecycle — signature-verified install, monotonic update, downgrade refusal, and uninstall of signed `.rapp` / APK packages (the Agent Store flow) — is architecture-neutral policy owned by the shared core (`interos-kernel-core`), not by any single kernel tree. Porting it to a new architecture follows the same seam discipline as storage and console:

- **The core owns the engine.** The package blob store (PKG1/PKG2 records, rollback/reclaim, quotas), package-id validation, and the journal record kinds are core-owned. An architecture supplies a block device and binds the journal; it never reimplements the store. AArch64 installs the core store backend onto the seam at boot (journal kind 5) and fails its content-addressed filesystem operations closed until an InterFS mount exists.
- **Signature verification stays architecture-side.** The constrained core embeds no third-party signature crate. Classical Ed25519 — and later the device-owned post-quantum policy — is provided by each architecture's own crypto and reached by the core through a declared seam, so a new architecture adopts verification without a core dependency-approval cycle.
- **Fail closed, never fake.** An architecture that has not installed the store backend or a verification provider refuses package operations and reports them unavailable; it does not silently accept, fabricate, or commit a digest that points nowhere.
- **Parity is per-architecture and evidenced.** x86_64 carries the accepted lifecycle end-to-end (QEMU-verified). AArch64 and RISC-V reach it incrementally — core store backend, then parser/verifier, then capability-gated syscalls, then a supply path and a lifecycle journey — each step proven by an architecture build and boot before the next. Until an architecture has the full chain it does not claim the Agent Store lifecycle, and the RAPP v5 hybrid envelope is refused (not mis-parsed) wherever the post-quantum verifier does not yet fit the task stack.
