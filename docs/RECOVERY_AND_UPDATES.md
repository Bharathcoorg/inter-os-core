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
   - Standalone `#![no_std]` / `#![no_main]` crate registered via `run_update_agent` in `userspace/system-service/src/lib.rs`, with zero third-party crates, zero heap allocation in the service/IPC loop, and explicit `CapHandle` (`UpdateCapabilities`) enforcement.
   - Exposes `ota.*` settings keys and fixed-width capability-gated IPC (`OTA_MSG_REQUEST = 0x4F54_4101`, `OTA_MSG_RESPONSE = 0x4F54_4102`, magic `*b"IOTA"`).
   - Honestly reports `unavailable` / `NOT IMPLEMENTED` where Ring-3 raw block-write, Ed25519, or kernel OTA confirm/rollback syscalls are absent, without faking progress or success.
4. **Settings Updater Surface (`apps/settings`)**:
   - Phone-facing `System Update` screen under `Section::System` (`apps/settings/src/lib.rs`, `apps/settings/src/main.rs`) using `SystemUpdateState` wired to `ota.*` settings keys.

---

## 2. Durable A/B Disk Layout & Crash Consistency

`Layout::x86_phone_ota_region()` defines the canonical x86 QEMU phone OTA region on `ATA_STAGING` (`ide.1, unit=0`), starting at `X86_PHONE_OTA_BASE_LBA = 2048` with `X86_PHONE_OTA_SLOT_SECTORS = 32768` (16 MiB per slot):

```text
  LBA 2048     metadata copy A   (1 sector: state + generation + version_floor + attestation + SHA-256)
  LBA 2049     metadata copy B   (1 sector: state + generation + version_floor + attestation + SHA-256)
  LBA 2050     slot A header     (1 sector: SLOT_HEADER_MAGIC + image length + image SHA-256)
  LBA 2051..   slot A image      (up to 32768 sectors = 16 MiB)
  LBA 34819    slot B header     (1 sector: SLOT_HEADER_MAGIC + image length + image SHA-256)
  LBA 34820..  slot B image      (up to 32768 sectors = 16 MiB)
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

---

## 5. Guest Update Service & Settings Updater Surface

- **Settings Keys (`ota.*`)**: `update-agent` publishes and consumes `ota.status` (`idle`, `checking`, `available`, `applying`, `succeeded`, `failed`, `rolled_back`, `unavailable`), `ota.current_version`, `ota.active_slot` (`A`/`B`), `ota.target_slot`, `ota.available_version`, `ota.installed_version`, `ota.progress` (`0`..`100`), `ota.failure_reason`, `ota.rollback_state` (`none`, `testing:<attempts>`, `confirmed`, `rolled_back`), and `ota.command` (`check`, `apply`, `confirm_trial`, `rollback`).
- **IPC Protocol**: Fixed-width 16-byte `OtaIpcRequest` (`OTA_MSG_REQUEST = 0x4F54_4101`) and 128-byte `OtaIpcResponse` (`OTA_MSG_RESPONSE = 0x4F54_4102`, magic `*b"IOTA"`) carrying state, slots, progress percentage, rollback state, attempts left, versions, and a 64-byte UTF-8 reason.
- **Update Authority (`ota.management`)**: Every mutating verb -- apply/install, trial confirmation and rollback -- requires the dedicated `CapabilityType::OtaManagement` (`43`, wire name `ota.management`) on top of the supporting authorities it needs. `update-agent` resolves it from the calling task's own capability table through `interos_std::capability_handle` and refuses the verb with `UpdateError::CapabilityDenied("ota_management")` (reason `capability denied: OTA_MANAGEMENT`) before it touches any state, so a refusal leaves the device exactly as it was. Inspecting a staged package (`ota.command = check`) is not a mutation and does not require it.
- **Availability Is The Device's Answer**: `ota.command = check` verifies the staged package's classical signature in userspace, but the device's post-quantum policy lives in the kernel, where the ML-DSA-65 signature is verified. The service therefore asks the device whether it would admit the package (`ota_package_admitted`, syscall `189`, `CapabilityType::OtaManagement` with READ rights) before it reports the package as `available`. The kernel answers from the same decision the staging path uses (`kernel/src/ota.rs`: `admit_package`), so the answer is the answer staging would give. A package the device refuses is reported as `UpdateError::DevicePolicyRefused` (reason `the device's signature policy refuses this package`), `ota.available_version` stays `0`, and `ota.status` is `failed`; it is never reported as an available update.
- **Settings UI (`apps/settings`)**: `System Update` in `Section::System` renders a monochrome 720×1440 portrait surface showing current version & active slot, `Check for Update` / `Install Update` / `Confirm Trial Boot` actions, a real progress bar (`progress_pct`), installed version on success, actual failure reason, and rollback state. When `ota.status` is absent or `"unavailable"`, Settings reports `Unavailable` honestly.

---

## 6. Platform & Emulation Reality Boundary

- **QEMU vs. Physical Hardware**: There is no physical smartphone hardware, eMMC/UFS silicon, or over-the-air network delivery. All OTA storage, verification, and recovery flows are verified in unit tests and QEMU developer targets (`tools/ota_qemu.py`, `tests/test_ota_update_journey.py`, `tests/verify_ota_qemu.py`).
- **Host Role**: In `tools/ota_qemu.py`, the host acts strictly as a read-only reference (`read_reference_state` via `ota-qemu-tool status`) and media writer (`stage_image` via `ota-qemu-tool stage`). The host never decides which slot boots.
- **Pre-Kernel Bootloader Boundary**: The x86_64 BIOS/MBR stage uses `bootloader` 0.11 (`bios_mbr_stage=bootloader_0_11_single_elf`), which loads the single packaged kernel ELF from the boot image; pre-kernel BIOS multi-slot chainloading is **not** implemented. Guest-owned slot selection, verification, attempt accounting, rollback, and attestation run inside `kernel::ota::boot` (`guest_boot_stage=active`).
- **Userspace Syscall Boundary**: Where Ring-3 raw block-write or kernel OTA confirm/rollback syscalls are not yet exposed to userspace, `userspace/update-agent` (`SyscallPlatform`) reports `NOT IMPLEMENTED` / `unavailable` rather than simulating success.
- **No Grant Path For The Update Authority**: No syscall grants `ota.management` and no application is minted it, so on a device today the mutating update verbs are always refused. The gate itself is enforced in the update agent, and its denial path, admitted path and absence of partial state are exercised by the crate's own host-side cases (`cargo test --manifest-path userspace/update-agent/Cargo.toml`); the in-guest admitted path is not reachable yet.
