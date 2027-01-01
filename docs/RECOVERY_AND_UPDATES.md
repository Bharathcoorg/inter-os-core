# Recovery and Secure Updates

InterOS Core is an open-source research prototype of a smartphone operating system, running in QEMU only. It is not a commercial product. External contributions are not accepted at this stage and will open after the first stable release.

InterOS Core treats operating system updates as atomic, authenticated, crash-consistent A/B transactions rather than raw flash overwrites.

---

## 1. Architecture Overview

The OTA subsystem is split into four layers with clear ownership boundaries:

1. **Pure `no_std` OTA Engine (`crates/interos-ota`)**:
   - `state.rs`: Durable `OtaState`, `Slot` (`SlotA`, `SlotB`), `SlotStatus`, `SlotMetadata`, `TrialAttestation` (`slot`, `version`, `digest`), `version_floor`, and `MetadataRecord` (`META_BODY_LEN = 156`, protected by SHA-256).
   - `policy.rs`: Pure state-transition rules (`accepts_version`, `is_bootable_against_floor`, `select_boot_slot`, `select_boot_slot_enforced`, `stage_candidate`, `consume_trial_boot_attempt`, `account_boot_failure`, `promote_to_valid`, `raise_version_floor`, `mark_corrupted`, `mark_unverified`).
   - `package.rs`: Signed package format (`PackageManifest`, `verify_package`, `verify_signed_package`) enforcing `BOARD_X86_QEMU_PHONE`, `ARCH_X86_64`, SHA-256 payload digest, non-zero Ed25519 signature, and trusted-publisher membership.
   - `store.rs`: Crash-consistent `BlockDeviceOtaStore` and `Layout::x86_phone_ota_region()`.
   - `engine.rs`: `OtaEngine` coordinating signed package staging (`OtaEngine::stage_package`), slot verification, trial confirmation (`commit_successful_boot`), rollback (`OtaEngine::rollback`), and interrupted-write recovery (`reconcile()`).
2. **Kernel Boot-Time OTA & Recovery (`kernel/src/boot/mod.rs`, `kernel/src/ota.rs`, `kernel/src/update.rs`, `kernel/src/recovery.rs`)**:
   - Reads durable A/B metadata on `ATA_STAGING` (`ide.1, unit=0`), runs guest-side slot selection, verification, attempt accounting, automatic rollback, and attestation (`kernel::ota::boot::{select_and_account_boot, confirm_trial_boot, check_boot_version_floor}`), and emits `[OTA]` serial logs via `kernel::ota::report_durable_ota_state()`.
   - Confirms trial boots on the launcher milestone (`kernel::ota::confirm_trial_boot_on_milestone()` called from `kernel/src/main.rs` when `ServiceId::Launcher` reaches `ServiceState::Running`).
3. **Ring-3 Guest Update Service (`userspace/update-agent`)**:
   - `#![no_std]` library crate registered via `run_update_agent` in `userspace/system-service/src/lib.rs`, with zero third-party crates, zero heap allocation in the service/IPC loop, and explicit `CapHandle` (`UpdateCapabilities`) enforcement. The crate builds no binary of its own: the embedded `updated` ELF is the one daemon, it is built from `userspace/system-service`, and its allocator is that crate's.
   - **The daemon in the image runs this crate.** The `updated` binary enters through `interos_system_service::run_update_agent`, which delegates to `update_agent::run_service`. The crate is a root workspace member, so the code that answers OTA requests on a device and the code the crate's own cases exercise are the same code. An earlier arrangement -- a second implementation inside `userspace/system-service` -- meant the daemon that actually ran never asked the device whether it admitted a package; `tests/test_update_service_admission_contract.py` now pins the delegation and the single implementation.
   - **The service is declared and started at boot for both profiles.** `ServiceId::Update` is in the always-on service set in `kernel/src/services.rs` (alongside the hardware services, not the AI tiers), PID 1 starts it like any other declared service, and `tests/test_boot_profile_contract.py` pins it there. Until it was, the embedded `updated` binary was never started: the update surface could not publish `ota.status` at all, and the Settings screen read a key nothing wrote.
   - **What the daemon stages is the whole package, not only its image.** The kernel writes the manifest, the image and any hybrid envelope into the inactive slot, because the boot stage re-reads those exact bytes and decodes the package from them (`kernel/src/ota.rs::stage_verified_package_on_device`). The host tool writes the same bytes for the journeys that stage from outside the guest, so both sides of the media agree.
---

## 2. Durable A/B Disk Layout & Crash Consistency

`Layout::x86_phone_ota_region()` defines the canonical x86 QEMU phone OTA region on `ATA_STAGING` (`ide.1, unit=0`), starting at `X86_PHONE_OTA_BASE_LBA = 2048`, where `X86_PHONE_OTA_SLOT_SECTORS` is `48 * 1024` (24 MiB per slot, `crates/interos-ota/src/store.rs:65`), so slot A's image runs LBA 2051..51202 and slot B's header is LBA 51203:

```text
  LBA 2048     metadata copy A   (1 sector: state + generation + version_floor + attestation + SHA-256)
  LBA 2049     metadata copy B   (1 sector: state + generation + version_floor + attestation + SHA-256)
  LBA 2050     slot A header     (1 sector: SLOT_HEADER_MAGIC + image length + image SHA-256)
  LBA 2051..   slot A image      (up to 49152 sectors = 24 MiB)
  LBA 51203    slot B header     (1 sector: SLOT_HEADER_MAGIC + image length + image SHA-256)
  LBA 51204..  slot B image      (up to 49152 sectors = 24 MiB)
```

### Crash-Consistent Write Ordering & Recovery

- **Payload-then-header**: `BlockDeviceOtaStore::write_slot` validates device capacity, writes all payload sectors first, issues a device flush, writes the slot header sector last, flushes again, and performs a header read-back verification. An interrupted payload or header write leaves the slot detectable via `SlotHeaderCorrupt` / digest mismatch while keeping the active slot untouched.
- **Alternating A/B metadata**: Metadata commits always write to the older/non-active metadata copy (LBA 2048 vs LBA 2049) with a monotonically increasing generation counter, flush, and read-back verification. A power cut mid-metadata-write leaves the previous valid generation intact.
- **Reconciliation**: `OtaEngine::reconcile()` detects `SlotHeaderCorrupt` and `SlotContentTooLarge` and recovers cleanly without bricking the active slot.
- **User-data preservation**: `Layout::contains_lba` and `write_sector` boundary enforcement prevent any OTA slot write or metadata commit from escaping the OTA region. User data (such as `data_disk` on `ide.0, unit=1`) is never touched by updates, rollbacks, or interrupted-write recovery.

---

## 3. Signed Package Verification & Anti-Rollback Floor

1. **Signed Package Checks (`crates/interos-ota/src/package.rs`)**:
   - `verify_package` and `verify_signed_package` require a non-zero publisher public key and non-zero Ed25519 signature (signed images only — no digest-only shortcuts).
   - Verifies board (`BOARD_X86_QEMU_PHONE`), architecture (`ARCH_X86_64`), constant-time SHA-256 payload digest (`constant_time_eq_32`), Ed25519 signature, and trusted-publisher membership.
2. **Anti-Rollback Version Floor (`crates/interos-ota/src/policy.rs`)**:
   - `OtaState::version_floor` is persisted inside `MetadataRecord` and covered by its SHA-256 digest.
   - `accepts_version` rejects any candidate below `version_floor` or below/equal to the active version.
   - `is_bootable_against_floor` and `select_boot_slot_enforced` refuse to boot any slot whose version is below `version_floor`.
   - `promote_to_valid` advances `version_floor` via `raise_version_floor` upon trial confirmation. Rollback targets remain valid only if their version is `>= version_floor`.

---

## 4. Boot-Time Selection, Trial Confirmation & Automatic Rollback

On boot, `kernel::ota::report_durable_ota_state()` invokes `kernel::ota::boot::select_and_account_boot` against `ATA_STAGING`:

- **Slot Selection & Verification**: Selects the boot slot via `select_boot_slot_enforced`, streams and verifies the slot payload/package/Ed25519/trusted-publisher invariants, and records boot attempt accounting.
- **Trial Attempts & Automatic Rollback**: A newly staged slot boots in `SlotStatus::Testing` with a bounded attempt budget. Each unconfirmed trial boot decrements attempts (`consume_trial_boot_attempt`). When attempts reach `0`, or when slot verification/anti-rollback fails, `account_boot_failure` automatically rolls back to the alternate valid slot (`>= version_floor`).
- **Trial Confirmation Milestone**: In `kernel/src/main.rs`, once `ServiceId::Launcher` reaches `ServiceState::Running`, the kernel calls `kernel::ota::confirm_trial_boot_on_milestone()` -> `confirm_trial_boot`, which invokes `promote_to_valid`, durably records `TrialAttestation` (`slot`, `version`, `digest`), and raises `version_floor`.
- **Serial Telemetry**: The kernel emits greppable `[OTA]` lines on COM1:
  - `[OTA] selected_slot=<A|B|none> version=<u32> digest=<64hex|none> status=<valid|testing|rollback_valid|no_committed_state|no_bootable_slot|no_device> [tries_left=<u8>]`
  - `[OTA] rollback from_slot=<A|B> to_slot=<B|A> reason=<attempts_exhausted|verification_failed>` (plus `[OTA] refused_slot=<A|B> refusal=<reason>` on verification failure)
  - `[OTA] confirmed_slot=<A|B> version=<u32> digest=<64hex> status=valid`
  - `[OTA] running_image_matches=<true|false|unreadable>`
  - `[OTA] bios_mbr_stage=bootloader_0_11_single_elf guest_boot_stage=active (...)`

**Boundary — this stage is a decision and an attestation, not verified boot.** Slot verification gates the update *artifact* and the update *decision*; the bytes that actually execute come from the BIOS/MBR image, which carries no signature, and `running_image_matches` is a logged read-back, not an enforcement. The formal record is [Cryptography Architecture](CRYPTOGRAPHY_ARCHITECTURE.md) §11.4 (the Gate A re-scope: verified boot of the executed payload is NOT IMPLEMENTED on every architecture).

---

## 5. Guest Update Service & Settings Updater Surface

- **Settings Keys (`ota.*`)**: `update-agent` publishes and consumes `ota.status` (`idle`, `checking`, `available`, `applying`, `succeeded`, `failed`, `rolled_back`, `unavailable`), `ota.current_version`, `ota.active_slot` (`A`/`B`), `ota.target_slot`, `ota.available_version`, `ota.installed_version`, `ota.progress` (`0`..`100`), `ota.failure_reason`, `ota.rollback_state` (`none`, `testing:<attempts>`, `confirmed`, `rolled_back`), and `ota.command` (`check`, `apply`, `confirm_trial`, `rollback`).
- **IPC Protocol**: Fixed-width 16-byte `OtaIpcRequest` (`OTA_MSG_REQUEST = 0x4F54_4101`) and 128-byte `OtaIpcResponse` (`OTA_MSG_RESPONSE = 0x4F54_4102`, magic `*b"IOTA"`) carrying state, slots, progress percentage, rollback state, attempts left, versions, and a 64-byte UTF-8 reason.
- **Update Authority (`ota.management`)**: Every mutating verb -- apply/install, trial confirmation and rollback -- requires the dedicated `CapabilityType::OtaManagement` (`43`, wire name `ota.management`) on top of the supporting authorities it needs. `update-agent` resolves it from the calling task's own capability table through `interos_std::capability_handle` and refuses the verb with `UpdateError::CapabilityDenied("ota_management")` (reason `capability denied: OTA_MANAGEMENT`) before it touches any state, so a refusal leaves the device exactly as it was. Inspecting a staged package (`ota.command = check`) is not a mutation and does not require it.
- **Availability Is The Device's Answer**: `ota.command = check` verifies the staged package's classical signature in userspace, but the device's post-quantum policy lives in the kernel, where the ML-DSA-65 signature is verified. The service therefore asks the device whether it would admit the package (`ota_package_admitted`, syscall `189`, `CapabilityType::OtaManagement` with READ rights) before it reports the package as `available`. The kernel answers from the same decision the staging path uses (`kernel/src/ota.rs`: `admit_package`), so the answer is the answer staging would give. A package the device refuses is reported as `UpdateError::DevicePolicyRefused` (reason `the device's signature policy refuses this package`), `ota.available_version` stays `0`, and `ota.status` is `failed`; it is never reported as an available update.
- **Settings UI (`apps/settings`)**: `System Update` in `Section::System` renders a monochrome 720×1440 portrait surface showing current version & active slot, `Check for Update` / `Install Update` / `Confirm Trial Boot` actions, a real progress bar (`progress_pct`), installed version on success, actual failure reason, and rollback state. When `ota.status` is absent or `"unavailable"`, Settings reports `Unavailable` honestly.
- **Publishing The Status Namespace**: The update service holds no filesystem-write authority, because the kernel mediates every inactive-slot write behind the OTA management authority and the daemon needs no general filesystem write to do its job. It still has to publish what it found, so the kernel lets a task that holds `ota.management` write the `ota.` settings namespace and nothing else (`sys_settings_set` -> `settings_namespace_owned_by_ota`). A namespace rather than a flag: the authority that may replace the running image may publish the image's update state, and may not write another component's state. The service consumes each `ota.command` once -- it is cleared when the command is run, so an `apply` does not write the media over and over, and a `check` does not re-ask the device about a package the device has already answered about.

---

## 6. Platform & Emulation Reality Boundary

- **QEMU vs. Physical Hardware**: There is no physical smartphone hardware, eMMC/UFS silicon, or over-the-air network delivery. All OTA storage, verification, and recovery flows are verified in unit tests and QEMU developer targets (`tools/ota_qemu.py`, `tests/test_ota_update_journey.py`, `tests/verify_ota_qemu.py`).
- **Hybrid OTA Verification**: `tests/verify_hybrid_ota_qemu.py` drives the production daemon end to end in a live guest: the device's own signature policy admits or refuses a staged package, the kernel stages the admitted package into the inactive slot, and the guest boots the new slot. It also proves the negative path (a classical-only package on a device that holds a post-quantum root is refused, nothing is staged) and the control path (the same package is admitted when the device has no post-quantum root), so a refusal is never ambiguous. It needs a debug-control-plane image (`INTEROS_DEBUG_CONTROL_PLANE=1 python tools/interos.py build x86_64`) because provisioning a trust root needs the console verbs that production images do not carry. `ota-qemu-tool package` builds the hybrid package on the host: the classical signature signs the manifest, the hybrid envelope signs `SHA-256(manifest.signed_bytes())` over both algorithms, and the envelope is appended after the image bytes where the kernel looks for it.
- **Host Role**: In `tools/ota_qemu.py`, the host acts strictly as a read-only reference (`read_reference_state` via `ota-qemu-tool status`) and media writer (`stage_image` via `ota-qemu-tool stage`). The host never decides which slot boots.
- **Pre-Kernel Bootloader Boundary**: The x86_64 BIOS/MBR stage uses `bootloader` 0.11 (`bios_mbr_stage=bootloader_0_11_single_elf`), which loads the single packaged kernel ELF from the boot image; pre-kernel BIOS multi-slot chainloading is **not** implemented. Guest-owned slot selection, verification, attempt accounting, rollback, and attestation run inside `kernel::ota::boot` (`guest_boot_stage=active`). No asymmetric signature covers that BIOS/MBR image or the kernel ELF it loads: the signed OTA path authenticates the update *artifact* and attests the update *decision*, and must never be presented or consumed as verified boot — see [Cryptography Architecture](CRYPTOGRAPHY_ARCHITECTURE.md) §11.4 (the Gate A re-scope).
- **Userspace Syscall Boundary**: Where Ring-3 raw block-write or kernel OTA confirm/rollback syscalls are not yet exposed to userspace, `userspace/update-agent` (`SyscallPlatform`) reports `NOT IMPLEMENTED` / `unavailable` rather than simulating success.
- **No Application Is Minted The Update Authority**: `ota.management` is kernel-minted to the update *service* (`ServiceId::Update` in `kernel/src/services.rs`) and to no application. `kernel/src/task/user.rs` names no `OtaManagement` grant, so an installed application can never ask for the authority that replaces the running image. The gate is enforced in the update agent, and its denial path, admitted path and absence of partial state are exercised by the crate's own host-side cases (`cargo test -p update-agent`).
- **Architecture Boundary**: The OTA subsystem is implemented per architecture, and each one states what it carries. The x86_64 kernel (`kernel/`) owns the full path: the durable A/B layout on a dedicated device, the ring-3 staging path, the admission query, the boot-stage slot selection (`kernel::ota::boot`), the hybrid Ed25519 + ML-DSA-65 verification, the journal-backed trust registry, and the `updated` daemon. The AArch64 kernel (`kernel-aarch64/`) now carries the ring-3 OTA syscalls too (parity increment #1b), built on the same architecture-neutral `interos-ota` crate over the `qemu_virt_ota_region` of the virtio-blk data disk the kernel-core journal is bound to: `OtaGetState = 176`, `OtaCheckPublisher = 177`, `OtaStagePackage = 178`, `OtaConfirmTrial = 179`, `OtaRollbackSlot = 180`, `OtaPackageAdmitted = 189` -- the same numbers the SDK binds. Every one is gated on `CapabilityType::OtaUpdateManagement`, which no application holds and which no AArch64 service holds yet either (the update-service daemon embedding is follow-up work); the admission decision is made once (`admit_package` in `kernel-aarch64/src/ota.rs`) and shared by the query and the staging path, and the query never writes to the media. The AArch64 kernel's pre-existing `INTR_OTA` `OtaManager` engine (behind the same capability, pinned by the boot self-test's anti-rollback and watchdog cases) is untouched by this and its retirement is a deliberate later change. What AArch64 does **not** carry, stated precisely: (1) hybrid package *acceptance* -- a package presenting a post-quantum claim is refused fail-closed (`PqEnvelopeUnsupported`) rather than verified, because the ML-DSA verifier's stack needs exceed a kernel task's 16 KiB stack; the negative-path guarantee -- a classical-only package on a device holding a PQ root is refused, never accepted on its classical signature alone -- holds today and is observed by `tests/verify_aarch64_ota_qemu.py`; (2) a durable trust registry -- the AArch64 registry is RAM-only and withdrawn at reboot, so durable provisioning is follow-up; (3) guest boot-stage slot selection -- a staged AArch64 slot is not booted by anything yet; (4) the `ota.` settings-namespace write gate, which lives on the daemon side. The RISC-V64 kernel (`kernel-riscv64/`) still carries no OTA management syscalls at all. The SDK binds the admission query for every architecture because the SDK is architecture-neutral; a call on a kernel that does not implement it (RISC-V64) is refused by that kernel's dispatcher. This is reported rather than papered over: `tests/test_update_service_admission_contract.py` pins each architecture's boundary, so a kernel that gains the OTA path must update the contract to describe it.
