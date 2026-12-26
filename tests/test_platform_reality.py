#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Static platform-reality contracts for the InterOS Core repository."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _user_address_space_defects(user: str, services: str, inference: str = None) -> list[str]:
    """Detects discrepancies in userspace address-space derivation, wiring, telemetry derivation, and refusal pins."""
    defects = []

    # 1. Signatures
    if "pub fn compute_dynamic_user_address_space_limit(detected_ram_bytes: u64) -> usize" not in user:
        defects.append("missing compute_dynamic_user_address_space_limit signature")
    if "pub fn user_address_space_limit() -> usize" not in user:
        defects.append("missing user_address_space_limit signature")
    if 'classified as "not reported"' not in user:
        defects.append("missing classified as 'not reported'")

    # 2. Kernel fallback constant definition (256 MiB)
    if "pub const USER_ADDRESS_SPACE_LIMIT: usize = 256 * 1024 * 1024;" not in user:
        defects.append("USER_ADDRESS_SPACE_LIMIT is not defined as 256 * 1024 * 1024 (256 MiB fallback)")

    # 3. Body-scoped limit derivation
    limit_sig = "pub fn compute_dynamic_user_address_space_limit(detected_ram_bytes: u64) -> usize {"
    if limit_sig in user:
        start = user.index(limit_sig)
        end = user.index("\n}\n", start)
        limit_body = user[start:end]
        if "USER_ADDRESS_SPACE_LIMIT" not in limit_body:
            defects.append("compute_dynamic_user_address_space_limit body does not reference USER_ADDRESS_SPACE_LIMIT")
        if "let reserve = (detected / 4).max(64 * 1024 * 1024);" not in limit_body:
            defects.append("missing reserve formula (detected / 4).max(64 * 1024 * 1024)")
        if "detected.saturating_sub(reserve)" not in limit_body:
            defects.append("missing saturating_sub(reserve)")
    else:
        defects.append("missing compute_dynamic_user_address_space_limit body")

    # 4. Telemetry wiring in user_address_space_limit()
    limit_fn_sig = "pub fn user_address_space_limit() -> usize {"
    if limit_fn_sig in user:
        start_fn = user.index(limit_fn_sig)
        end_fn = user.index("\n}\n", start_fn)
        fn_body = user[start_fn:end_fn]
        if "compute_dynamic_user_address_space_limit(crate::memory::total_physical_ram_bytes())" not in fn_body:
            defects.append("user_address_space_limit() body does not wire crate::memory::total_physical_ram_bytes()")
    else:
        defects.append("missing user_address_space_limit() body")

    # 5. Body-scoped ELF load segment limit refusal (following the budget funnel)
    elf_sig = "pub fn load_user_elf_into_page_table("
    elf_funnel_sig = "fn load_user_elf_with_budget("
    if elf_sig in user and elf_funnel_sig in user:
        start_elf = user.index(elf_sig)
        end_elf = user.index("\n}\n", start_elf)
        elf_body = user[start_elf:end_elf]
        start_elf_funnel = user.index(elf_funnel_sig)
        end_elf_funnel = user.index("\n}\n", start_elf_funnel)
        elf_funnel_body = user[start_elf_funnel:end_elf_funnel]
        if "load_user_elf_with_budget(" not in elf_body:
            defects.append("load_user_elf_into_page_table does not delegate to load_user_elf_with_budget")
        if 'return Err("userspace address-space limit exceeded");' not in elf_funnel_body:
            defects.append("load_user_elf_into_page_table missing live return Err('userspace address-space limit exceeded')")
    else:
        defects.append("missing load_user_elf_into_page_table body")

    # 6. Process instantiation budget refusal, following the single spawn funnel.
    #
    # WHY the funnel and not the wrapper's own body: every spawner now delegates
    # to `spawn_user_process_inner`, which is where the budget is compared against
    # the page table's actually-mapped bytes. Pinning only the wrapper body would
    # keep passing while the refusal was deleted from the code every caller reaches.
    spawn_sig = "pub fn spawn_user_process_with_limits("
    funnel_sig = "fn spawn_user_process_inner("
    if spawn_sig in user and funnel_sig in user:
        start_spawn = user.index(spawn_sig)
        end_spawn = user.index("\n}\n", start_spawn)
        spawn_body = user[start_spawn:end_spawn]
        start_funnel = user.index(funnel_sig)
        end_funnel = user.index("\n}\n", start_funnel)
        funnel_body = user[start_funnel:end_funnel]
        if "spawn_user_process_inner(" not in spawn_body:
            defects.append("spawn_user_process_with_limits does not delegate to the spawn funnel")
        if 'return Err("userspace address-space budget exceeded");' not in funnel_body:
            defects.append("spawn_user_process_with_limits missing live return Err('userspace address-space budget exceeded')")
    else:
        defects.append("missing spawn_user_process_with_limits body")

    # 7. Services wiring
    if "max_address_space_bytes: crate::task::user::user_address_space_limit() as u64," not in services:
        defects.append("services.rs does not wire max_address_space_bytes to user_address_space_limit()")

    # 8. Kernel <-> system-service fallback budget harmonization
    if inference is not None:
        if "pub const FALLBACK_USER_ADDRESS_SPACE_LIMIT: usize = 256 * 1024 * 1024;" not in inference:
            defects.append("FALLBACK_USER_ADDRESS_SPACE_LIMIT is not defined as 256 * 1024 * 1024 (256 MiB fallback) in inference.rs")
        if "compute_dynamic_address_space_budget(0)" not in inference:
            defects.append("dynamic_user_address_space_budget does not fall back to compute_dynamic_address_space_budget(0)")

    return defects


class PlatformRealityTests(unittest.TestCase):
    def read(self, path):
        return (ROOT / path).read_text(encoding="utf-8")

    def test_platform_contract_is_bootstrapped(self):
        # Module declarations live in the library; the binary owns only the panic
        # handler and the boot sequence.
        lib = self.read("kernel/src/lib.rs")
        boot = self.read("kernel/src/main.rs")
        platform = self.read("kernel/src/platform.rs")
        self.assertIn("pub mod platform;", lib)
        self.assertIn("kernel::platform::init();", boot)
        self.assertIn("HardwareAvailability::Emulated", platform)
        self.assertIn("VerificationLevel::QemuVerified", platform)

    def test_kernel_does_not_mark_qemu_as_physical_hardware(self):
        platform = self.read("kernel/src/platform.rs")
        self.assertIn("pub const fn is_hardware_backed", platform)
        self.assertIn("HardwareAvailability::Present", platform)
        self.assertNotIn("hardware: HardwareAvailability::Present", platform)

    def test_launcher_does_not_present_fixed_hardware_telemetry_as_truth(self):
        launcher = self.read("apps/launcher/src/main.rs")
        forbidden = [
            'b"09:20"',
            'b"Mon, 12 Jan"',
            'b"Bangalore"',
            "78% fill",
        ]
        for value in forbidden:
            self.assertNotIn(value, launcher)

    def test_existing_truthful_hardware_defaults_remain_in_place(self):
        wireless = self.read("kernel/src/net/wireless.rs")
        battery = self.read("kernel/src/resource/battery.rs")
        pmic = self.read("kernel/src/drivers/pmic.rs")
        camera = self.read("kernel/src/hal/camera.rs")
        self.assertIn("hardware_present: false", wireless)
        self.assertIn("telemetry_valid: false", battery)
        self.assertIn("hardware_present: false", pmic)
        self.assertIn("sensor_model: \"unavailable\"", camera)

    def test_pmic_self_test_exercises_hardware_backed_path(self):
        pmic = self.read("kernel/src/drivers/pmic.rs")
        self.assertIn("pmic.set_telemetry(", pmic)
        self.assertIn("assert!(pmic.is_hardware_present());", pmic)
        self.assertIn("assert_eq!(pmic.coulomb_counter_mah, 3150.0);", pmic)
        self.assertIn("assert_eq!(pmic.telemetry.soc_percent, 78);", pmic)

    def test_service_start_revalidates_parent_ownership(self):
        services = self.read("kernel/src/services.rs")
        self.assertIn("if task.parent_id != parent_id {", services)
        self.assertIn('return Err("running service is not owned by caller");', services)

    def test_pid1_parses_public_service_snapshot_contract(self):
        init = self.read("userspace/init/src/main.rs")
        self.assertIn("let Some(abi_bytes) = fields.next() else", init)
        self.assertIn('if abi_bytes != b"1" || state != b"running"', init)
        self.assertNotIn('task_bytes == b"0"', init)

    def test_pid1_bootstrap_retries_dependency_blocked_services(self):
        init = self.read("userspace/init/src/main.rs")
        self.assertIn("start_declared_services(&service_buf[..len])", init)
        self.assertIn("registry_has_all_running_services", init)
        self.assertIn("if !progress", init)

    def test_pid1_lifecycle_smoke_uses_dependency_leaf(self):
        init = self.read("userspace/init/src/main.rs")
        self.assertIn("std::service_stop(11)", init)
        self.assertNotIn("std::service_stop(1)", init)

    def test_battery_syscall_reports_backend_availability(self):
        syscall = self.read("kernel/src/syscall/mod.rs")
        self.assertIn('"telemetry_valid"', syscall)
        self.assertIn("pmic.is_hardware_present()", syscall)
        self.assertNotIn('r#"{{"present":true,"voltage_mv"', syscall)

    def test_modem_defaults_to_hardware_absent(self):
        modem = self.read("kernel/src/telephony/modem.rs")
        syscall = self.read("kernel/src/syscall/mod.rs")
        self.assertIn("hardware_present: bool", modem)
        self.assertIn("hardware_present: false", modem)
        self.assertIn("let is_present = modem.hardware_present;", syscall)
        self.assertNotIn("modem.state != crate::telephony::ModemRadioState::PowerDown", syscall)

    def test_raw_keystore_keys_never_cross_userspace_boundary(self):
        syscall = self.read("kernel/src/syscall/mod.rs")
        self.assertIn("Raw keystore-derived key material must never cross", syscall)
        self.assertIn("Err(SyscallResult::PermissionDenied)", syscall)

    def test_aarch64_storage_does_not_fabricate_command_completion(self):
        storage = self.read("kernel-aarch64/src/storage.rs")
        self.assertIn("hardware_present: bool", storage)
        self.assertIn("hardware unavailable", storage.lower())

        # The status register is hardware-owned and write-1-to-clear. Setting a
        # completion bit would manufacture command completion; acknowledging one
        # by clearing it via W1C semantics (writing exact bits) is the only legitimate write.
        self.assertIn("fn clear_interrupts(&self, bits: u32)", storage)
        self.assertIn("mmio_write32(self.base_vaddr, SDHCI_INT_STATUS, bits);", storage)
        # The inverted read-modify-write patterns must not be present
        self.assertNotIn("cur & !INT_CMD_COMPLETE", storage)
        self.assertNotIn("cur & !INT_TRANSFER_COMPLETE", storage)
        self.assertNotIn("(cur & !INT_ERROR) | INT_CMD_COMPLETE", storage)

    def test_aarch64_power_requires_real_telemetry(self):
        power = self.read("kernel-aarch64/src/power.rs")
        self.assertIn("hardware_present: bool", power)
        self.assertIn("if !self.hardware_present || !battery.hardware_present", power)
        # The applied clock is only meaningful once a controller has reported its
        # operating points; before that the governor must record "no clock applied"
        # rather than a plausible default frequency.
        self.assertIn("NO_FREQ_MHZ", power)
        self.assertIn("current_freq_mhz: u32", power)

    def test_aarch64_runtime_selftests_do_not_fabricate_sd_hardware(self):
        main = self.read("kernel-aarch64/src/main.rs")
        self.assertIn("let sdhci = SdhciController::new(0);", main)
        self.assertIn("SDHCI hardware unavailable", main)
        self.assertNotIn("mmio_sdhci_space", main)
        self.assertNotIn("INT_CMD_COMPLETE", main)

    def test_aarch64_runtime_selftests_do_not_fabricate_power_or_audio(self):
        main = self.read("kernel-aarch64/src/main.rs")
        self.assertIn("assert!(!battery.hardware_present)", main)
        self.assertIn("assert!(!governor.hardware_present)", main)
        self.assertIn("assert!(!audio_driver.hardware_present)", main)
        self.assertNotIn("Simulated DMA Hardware Pump", main)

    def test_riscv_does_not_enable_sum_globally_on_trap_init(self):
        trap = self.read("kernel-riscv64/src/trap.rs")
        init = trap[trap.index("pub unsafe fn init_traps()"):trap.index("#[unsafe(naked)]")]
        self.assertNotIn("1usize << 18", init)
        # Trap init must actively clear SUM, not merely avoid setting it: firmware
        # leaves supervisor user-memory access enabled.
        self.assertIn("csrrc zero, sstatus, {2}", init)
        # The enable/disable pair is scoped to one audited helper rather than being
        # duplicated inline wherever user memory is copied.
        mmu = self.read("kernel-riscv64/src/mmu.rs")
        syscall = self.read("kernel-riscv64/src/syscall.rs")
        self.assertIn("csrrs zero, sstatus", mmu)
        self.assertIn("csrrc zero, sstatus", mmu)
        self.assertIn("pub unsafe fn with_user_memory", mmu)
        self.assertNotIn("csrrs zero, sstatus", syscall)

    def test_aarch64_camera_never_returns_synthetic_frames(self):
        camera = self.read("kernel-aarch64/src/camera.rs")
        self.assertIn("hardware_present: bool", camera)
        self.assertIn("if !self.hardware_present || !self.enabled", camera)
        self.assertNotIn("Generate representative test pattern", camera)

    def test_riscv_unsupported_ipc_does_not_report_success(self):
        syscall = self.read("kernel-riscv64/src/syscall.rs")
        self.assertIn("SYS_IPC_SEND =>", syscall)
        self.assertIn("SYS_IPC_RECV =>", syscall)
        self.assertIn("crate::ipc::IPC_ROUTER.lock()", syscall)
        self.assertIn("IpcError::CapabilityDenied", syscall)
        self.assertIn("SCHEDULER.lock()", syscall)

    def test_riscv_trap_epilogue_preserves_kernel_stack(self):
        trap = self.read("kernel-riscv64/src/trap.rs")
        self.assertIn("bnez sp, 1f", trap)
        self.assertIn("csrw sscratch, t0", trap)
        self.assertIn("csrw sscratch, zero", trap)
        self.assertIn("ld sp,  8*2(sp)", trap)
        self.assertNotIn('csrrw sp, sscratch, sp",\n        "sret"', trap)

    def test_riscv_faults_and_exit_update_scheduler_state(self):
        task = self.read("kernel-riscv64/src/task.rs")
        trap = self.read("kernel-riscv64/src/trap.rs")
        main = self.read("kernel-riscv64/src/main.rs")
        self.assertIn("pub fn exit_current(&mut self) -> bool", task)
        self.assertIn("task.state = TaskState::Exited", task)
        # terminate_and_park_user_task takes the scheduler lock once and drives
        # exit_current/exit_current_with_code through that binding, then scrubs
        # the exited task's saved context under the same lock (F3-1b).
        self.assertIn("fn terminate_and_park_user_task", trap)
        self.assertIn("sched.exit_current()", trap)
        self.assertIn("sched.exit_current_with_code(exit_code)", trap)
        self.assertIn(".context.zeroize()", trap)
        self.assertIn("SCHEDULER.lock().add_task", main)

    def test_aarch64_smp_requires_real_psci_gic_backend(self):
        smp = self.read("kernel-aarch64/src/smp.rs")
        main = self.read("kernel-aarch64/src/main.rs")
        self.assertIn("hardware_present: bool", smp)
        self.assertIn("if !self.hardware_present", smp)
        self.assertIn("SmpError::HardwareDisabled", smp)
        self.assertIn("assert!(!smp.hardware_present)", main)
        self.assertNotIn("smp.boot_secondary_core(1, 0x4008_0000, 0, &smp_caps).expect", main)
        self.assertNotIn("smp.dispatch_ipi(0b0000_0010, smp::IpiKind::Reschedule, &smp_caps).expect", main)

    def test_aarch64_mobile_hal_backends_default_to_absent(self):
        modules = {
            "kernel-aarch64/src/gps.rs": "hardware_present: bool",
            "kernel-aarch64/src/bluetooth.rs": "hardware_present: bool",
            "kernel-aarch64/src/sensors.rs": "hardware_present: bool",
            "kernel-aarch64/src/nfc.rs": "hardware_present: bool",
            "kernel-aarch64/src/audio.rs": "hardware_present: bool",
            "kernel-aarch64/src/usb.rs": "hardware_present: bool",
            "kernel-aarch64/src/haptics.rs": "hardware_present: bool",
            "kernel-aarch64/src/biometrics.rs": "hardware_present: bool",
            "kernel-aarch64/src/strongbox.rs": "hardware_present: bool",
            "kernel-aarch64/src/killswitch.rs": "hardware_present: bool",
            "kernel-aarch64/src/sim.rs": "hardware_present: bool",
            "kernel-aarch64/src/display_hal.rs": "hardware_present: bool",
        }
        for path, field in modules.items():
            source = self.read(path)
            self.assertIn(field, source)
            self.assertIn("hardware_present: false", source)

    def test_aarch64_killswitch_uses_real_ed25519_verification(self):
        killswitch = self.read("kernel-aarch64/src/killswitch.rs")
        self.assertIn("verify_ed25519_signature", killswitch)
        self.assertNotIn("expected_tag[i] ^ self.owner_pubkey[i]", killswitch)

    def test_aarch64_wifi_does_not_claim_sae_without_hardware_backend(self):
        wifi = self.read("kernel-aarch64/src/wifi.rs")
        self.assertIn("hardware_present: bool", wifi)
        self.assertIn("HardwareUnavailable", wifi)
        self.assertIn("Err(WifiError::HardwareUnavailable)", wifi)
        self.assertNotIn("let ephemeral_rand = [0x55u8; 32]", wifi)

    def test_aarch64_ota_uses_asymmetric_publisher_signatures(self):
        ota = self.read("kernel-aarch64/src/ota.rs")
        crypto = self.read("kernel-aarch64/src/crypto.rs")
        cargo = self.read("kernel-aarch64/Cargo.toml")
        self.assertIn("pub signature: [u8; 64]", ota)
        self.assertIn("verify_ed25519_signature", ota)
        self.assertIn("ed25519_dalek", crypto)
        self.assertIn("ed25519-dalek", cargo)
        self.assertNotIn("HmacSha256::mac(&self.publisher_pubkey", ota)

    def test_keystore_does_not_claim_hardware_backing_without_backend(self):
        keystore = self.read("kernel/src/crypto/keystore.rs")
        self.assertIn("hardware_backed: bool", keystore)
        self.assertIn("hardware_backed: false", keystore)
        self.assertIn("is_hardware_backed", keystore)
        self.assertIn("software-backed keystore", keystore)

    def test_aarch64_pci_is_discovered_from_the_device_tree(self):
        bus = self.read("kernel-aarch64/src/pci_bus.rs")
        ecam = self.read("kernel-aarch64/src/pcie.rs")
        mmu = self.read("kernel-aarch64/src/mmu.rs")
        main = self.read("kernel-aarch64/src/main.rs")
        # The bus must come from the device tree, never from a fixed address.
        self.assertIn("find_node_by_compatible(\"pci-host-ecam-generic\")", bus)
        self.assertIn('get_node_property(&node, "reg")', bus)
        self.assertIn("pub const fn unavailable() -> Self", bus)
        # ECAM config space addressing is 1 MiB per bus, 32 KiB per device slot and
        # 4 KiB per function. The legacy 0xCF8 windows are 256 bytes and read
        # the wrong register everywhere.
        self.assertIn("ECAM_BUS_STRIDE: usize = 0x10_0000", ecam)
        self.assertIn("ECAM_FUNCTION_STRIDE: usize = 0x1000", ecam)
        self.assertIn("(((device as usize) * 8) + (function as usize)) * ECAM_FUNCTION_STRIDE", ecam)
        # QEMU places the ECAM window at 256 GiB + 256 MiB, which is 2 MiB but
        # not 1 GiB aligned, so it needs its own level 2 table.
        self.assertIn("pub fn map_device_region_high", mmu)
        self.assertIn("L2_HIGH_TABLE", mmu)
        # A level 1 table pointer means each leaf descriptor must carry the full
        # physical address. Writing the offset within the gigabyte instead points
        # every leaf at physical zero, so the window reads back as empty.
        self.assertIn("start_paddr + step * L2_BLOCK", mmu)
        self.assertNotIn("let base = start_paddr - l1_index * L1_BLOCK;", mmu)
        # Enumeration must report rather than assume.
        self.assertIn("enumerate_bus0", ecam)
        self.assertIn("PcieBus::init_from_fdt", main)

    def test_aarch64_boot_asserts_fail_closed_not_fabricated_hardware(self):
        main = self.read("kernel-aarch64/src/main.rs")
        # No panel is bound and no fuel gauge is attached, so these must not
        # assert a real refresh rate or an enabled controller.
        self.assertIn("governor.display_target_fps, power::NO_REFRESH_TARGET_HZ", main)
        self.assertIn("governor.current_freq_mhz, power::NO_FREQ_MHZ", main)
        self.assertIn("assert!(!display_hal.enabled);", main)
        self.assertIn("assert!(!display_hal.hardware_present);", main)
        self.assertNotIn("assert_eq!(governor.display_target_fps, 30);", main)
        self.assertNotIn("assert!(display_hal.enabled);", main)

    def test_writes_are_durable_before_they_report_success(self):
        syscall = self.read("kernel/src/syscall/mod.rs")
        vfs = self.read("kernel/src/fs/vfs.rs")
        sdk = self.read("sdk/rust/interos-std/src/lib.rs")

        # A write lands in an in-memory snapshot; only sync() copies it out and
        # issues the ATA CACHE FLUSH. Nothing else on the write path called it,
        # so a successful write existed only in RAM and was lost on reboot.
        write = syscall[syscall.index("pub fn sys_fs_write("):]
        write = write[: write.index("\npub fn ") if "\npub fn " in write else len(write)]
        self.assertIn("vfs.sync()", write)
        self.assertIn("written > 0", write)
        # A failed flush must not be reported as a successful write.
        self.assertIn("SyscallResult::DeviceError", write)

        # The durability barrier must be reachable from userspace and must verify
        # descriptor ownership before flushing on a task's behalf.
        self.assertIn("pub fn fsync_for_task", vfs)
        self.assertIn("pub fn sys_fs_fsync", syscall)
        self.assertIn("pub fn fs_fsync", sdk)
        self.assertIn("FsSync", sdk)
        # The flush must actually reach the controller.
        self.assertIn("drive.flush()", vfs)

    def test_no_hardware_backed_strings_are_painted_or_reported(self):
        framebuffer = self.read("kernel/src/framebuffer.rs")
        modem = self.read("kernel/src/telephony/modem.rs")
        # No radio is attached on this platform, so the system must not paint a
        # carrier, a link standard or a signal level it never measured.
        for fabricated in ("INTER_SOVEREIGN_5G", "RSSI: 31/31", "WPA3-Enterprise",
                           "Beaconing Active", "Sub-6GHz + mmWave"):
            self.assertNotIn(fabricated, framebuffer)
        for reported in ("no wireless hardware discovered", "no controller discovered",
                         "no modem discovered", "Signal: unavailable"):
            self.assertIn(reported, framebuffer)
        # A modem with no hardware must not report a strong signal or a live data
        # context with an address.
        self.assertIn("rssi: 99", modem)
        self.assertIn("pdp_context_active: false", modem)
        self.assertIn("ip_address: [0; 4]", modem)

    def test_persistent_journal_records_are_authenticated(self):
        journal = self.read("kernel/src/storage/persistent.rs")
        keystore = self.read("kernel/src/crypto/keystore.rs")
        # An unkeyed digest only proves the payload is unchanged, so anything able
        # to write the data disk could replace the trust root, revocation list or
        # storage seed and still validate. Records are tagged with a keyed MAC.
        self.assertIn("fn record_tag", journal)
        self.assertIn("HmacSha256::compute(&journal_auth_key()", journal)
        self.assertNotIn("Sha256::digest(payload)", journal)
        self.assertNotIn("Sha256::digest(&payload[..len])", journal)
        # The key is published by the keystore rather than read from it inside
        # the commit path, which would re-enter that lock and deadlock the boot.
        self.assertIn("static JOURNAL_AUTH_KEY", journal)
        self.assertIn("pub fn set_journal_auth_key", journal)
        self.assertIn("persistent::set_journal_auth_key(&ks.master_seed)", keystore)

    def test_vault_decryption_uses_persistent_authenticated_envelopes(self):
        vault = self.read("kernel/src/storage/vault.rs")
        syscall = self.read("kernel/src/syscall/mod.rs")
        # Vault authentication must be derived from the persisted envelope and
        # keystore-derived key. An in-memory list of previously issued tags would
        # make valid persisted data impossible to reopen after reboot.
        self.assertIn("block.verify(&self.vault_key)", vault)
        self.assertNotIn("fn record_sealed", vault)
        self.assertNotIn("fn matches_sealed", vault)
        self.assertNotIn("issued", vault)
        self.assertIn("fresh vault instance", vault)
        self.assertNotIn("block_with_tag.hmac_tag = block_with_tag.compute_hmac", syscall)
        self.assertNotIn("hmac_tag: [0u8; 32], // Computed on envelope", syscall)

    def test_refresh_policy_does_not_claim_an_unbound_panel(self):
        power = self.read("kernel/src/resource/power.rs")
        self.assertIn("display_min_refresh_hz", power)
        self.assertIn("display_max_refresh_hz", power)
        self.assertIn("set_display_refresh_range", power)
        self.assertIn("if self.display_max_refresh_hz == 0", power)
        # Policy targets must be negotiated against the advertised panel range,
        # not presented as universal 30/60/90/120 Hz hardware facts.
        self.assertIn("select_refresh_rate(120)", power)
        self.assertIn("select_refresh_rate(90)", power)
        self.assertIn("select_refresh_rate(60)", power)
        self.assertIn("select_refresh_rate(30)", power)

    def test_studio_does_not_invent_scanout_dimensions_or_apk_trust(self):
        server = self.read("emulator/server.py")
        app = self.read("emulator/app.js")
        self.assertIn('"framebuffer": {"width": None, "height": None', server)
        self.assertIn("not cryptographically verified", server)
        self.assertIn("function getGuestPointerRect()", app)
        self.assertNotIn("coords: 'landscape'", app)

    def test_guest_is_never_handed_the_boot_image_as_storage(self):
        # The kernel uses the Primary Master as the boot image and the Primary
        # Slave as persistent storage. With a single disk it falls back to
        # formatting the boot image, which overwrites the bootloader stages the
        # kernel is embedded in, so every boot after the first loads a corrupted
        # kernel. Every launcher must therefore attach a second disk.
        ata = self.read("kernel/src/drivers/ata.rs")
        self.assertIn("ATA_BOOT", ata)
        self.assertIn("ATA_PRIMARY", ata)
        self.assertIn("new_primary_slave", ata)

        server = self.read("emulator/server.py")
        self.assertIn("def ensure_data_disk(", server)
        # q35 boots on an AHCI controller, which the guest's legacy PIO driver
        # does not probe. The two images must be named explicitly on a PIIX IDE
        # controller, not handed over as bare `index=0/1` drives that land on
        # AHCI and leave the guest with no persistent disk at all.
        self.assertIn('"piix3-ide,id=ide"', server)
        self.assertIn(
            '"ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1"', server)
        self.assertIn('"ide-hd,bus=ide.0,unit=1,drive=datad"', server)
        self.assertIn("interos-data-{arch}.img", server)

        for script in ("qemu/run.ps1",):
            text = self.read(script)
            self.assertIn("inter-os-data", text)
            self.assertIn("piix3-ide", text)
            self.assertIn("ide.0,unit=0", text)
            self.assertIn("ide.0,unit=1", text)

        interaction = self.read("tests/qemu/interaction_x86.py")
        self.assertIn("def ensure_data_disk(", interaction)
        self.assertIn("index=0", interaction)
        self.assertIn("index=1", interaction)

    def test_no_internal_gate_labels_enter_public_source(self):
        for path in ["README.md", "kernel/src/platform.rs", "tests/test_platform_reality.py"]:
            text = self.read(path).lower()
            self.assertNotRegex(text, r"\bgate\s+[abcd]\b")

    def test_userspace_build_script_cannot_report_a_false_success(self):
        script = self.read("tools/build_userspace.ps1")
        # Native tools write progress to stderr, so a blanket ErrorActionPreference
        # of Stop aborts every build; a blanket Continue lets a failed step fall
        # through to a success message. Failures must be judged by exit code.
        self.assertIn('$ErrorActionPreference = "Stop"', script)
        self.assertIn("$LASTEXITCODE", script)
        self.assertIn("throw", script)
        # A build step that reports success must have produced its artifact.
        self.assertIn("was not produced", script)
        # The success banner must not be reachable without the checks above.
        success = script.index("All Ring-3 userspace binaries built")
        self.assertLess(script.index("Assert-ExecutableElf -Path $targetPath"), success)
        self.assertLess(script.index("was not produced"), success)

    def test_userspace_build_produces_fixed_address_executables(self):
        script = self.read("tools/build_userspace.ps1")
        # The kernel ELF loader rejects ET_DYN, and the x86_64-unknown-none target
        # defaults to position-independent executables. Without this the build
        # produces images the guest cannot load and the device boots headless.
        self.assertIn("-no-pie", script)
        self.assertIn("ET_EXEC", script)
        self.assertIn("Assert-ExecutableElf", script)

    def test_userspace_build_covers_every_embedded_image(self):
        script = self.read("tools/build_userspace.ps1")
        # kernel/src/task/images.rs embeds these; a name that is embedded but never
        # built ships as a stale artifact with no compiler error.
        images = self.read("kernel/src/task/images.rs")
        for name in ("init", "displayd", "inputd", "storaged", "netd", "powerd",
                     "modemd", "audiod", "camerad", "sensord", "compositor", "launcher"):
            self.assertIn(name, images)
            self.assertIn(name, script, f"{name} is embedded by the kernel but not built")
        self.assertIn("kernel-embedded user images", script)

    def test_kernel_declares_its_embedded_user_images_as_build_inputs(self):
        build_rs = self.read("kernel/build.rs")
        # include_bytes! is invisible to Cargo's fingerprint, so a rebuilt app
        # could otherwise ship inside the kernel image as a stale copy.
        self.assertIn("rerun-if-changed", build_rs)
        for name in ("launcher", "compositor", "init"):
            self.assertIn(name, build_rs)

    def test_guest_touch_uses_the_logical_portrait_surface(self):
        serial = self.read("kernel/src/serial.rs")
        main = self.read("emulator/server.py")
        # INPUT_TOUCH must accept the space the compositor and apps use. The old
        # letterbox remap rejected every gesture above the landscape midpoint.
        self.assertIn("LOGICAL_WIDTH", serial)
        self.assertIn("LOGICAL_HEIGHT", serial)
        self.assertNotIn("x >= 460 && x <= 820", serial)
        self.assertNotIn("460 + (x * 360 // 720)", main)
        # Legacy verbs had no bounds check at all.
        self.assertIn("touch_point", serial)
        self.assertIn("portrait_from_framebuffer", main)

    def test_aarch64_boot_path_has_no_orphan_code_after_panic_handler(self):
        main = self.read("kernel-aarch64/src/main.rs")
        self.assertEqual(main.count("#[panic_handler]"), 1)
        handler = main.index("#[panic_handler]")
        for marker in ("// 40.", "// 41.", "// 42.", "// 43.", "// 44.", "let mut smp =", "let mut sim ="):
            self.assertNotIn(
                marker,
                main[handler:],
                f"{marker!r} appears after the panic handler as orphan module-scope code",
            )
        # The boot self-test sections must live inside aarch64_kernel_main.
        self.assertLess(main.index("// 40."), main.index("#[panic_handler]"))

    def test_aarch64_sources_contain_no_escaped_newline_artifacts(self):
        # A literal "\n" written into source collapses a block onto one line and
        # silently unbalances delimiters, so the crate stops compiling.
        for path in ("kernel-aarch64/src/nfc.rs", "kernel-aarch64/src/main.rs"):
            source = self.read(path)
            self.assertNotRegex(
                source,
                r"[^\\]\\n\s{4,}\S",
                f"{path} contains a literal escaped newline mid-statement",
            )

    def test_aarch64_ndef_record_header_is_bounds_checked(self):
        nfc = self.read("kernel-aarch64/src/nfc.rs")
        parser = nfc[nfc.index("pub fn parse_ndef"):]
        # The three-octet record header must be validated before it is indexed.
        header_index = parser.index("payload[offset + 1]")
        self.assertIn("offset + 3 > payload.len()", parser[:header_index])
        # Record payload extents must be derived from the remaining length.
        self.assertIn("type_len + payload_len > payload.len() - offset", parser)

    def test_aarch64_ota_selftest_signs_with_ed25519(self):
        main = self.read("kernel-aarch64/src/main.rs")
        self.assertIn("crypto::sign_ed25519_signature(&publisher_seed", main)
        self.assertIn("crypto::ed25519_public_key(&publisher_seed)", main)
        # An HMAC tag is a symmetric 32-byte value and must never stand in for
        # the asymmetric publisher signature the OTA engine requires.
        self.assertNotIn("HmacSha256::mac(&publisher", main)
        self.assertNotIn("signature: [0u8; 32]", main)
        self.assertIn("signature: [0u8; 64]", main)

    def test_aarch64_touch_fails_closed_without_a_digitizer(self):
        touch = self.read("kernel-aarch64/src/touch.rs")
        self.assertIn("pub hardware_present: bool", touch)
        self.assertIn("hardware_present: false", touch)
        self.assertIn("if !self.hardware_present", touch)
        self.assertIn('return Err("GT911: digitizer hardware unavailable")', touch)
        self.assertIn("pub fn set_hardware_present", touch)

    def test_aarch64_telephony_fails_closed_without_a_modem(self):
        telephony = self.read("kernel-aarch64/src/telephony.rs")
        self.assertIn("pub hardware_present: bool", telephony)
        self.assertIn("hardware_present: false", telephony)
        # Neither modem byte-stream ingestion nor signal quality may succeed
        # while no baseband is bound.
        self.assertIn("pub fn ingest_modem_rx", telephony)
        self.assertIn("pub fn read_signal_quality", telephony)
        self.assertIn('return Err("SerialRIL: modem hardware unavailable")', telephony)

    def test_aarch64_interrupt_controller_comes_from_the_device_tree(self):
        gic = self.read("kernel-aarch64/src/gic.rs")
        main = self.read("kernel-aarch64/src/main.rs")
        # The distributor and CPU interface must come from the platform, not a
        # constant, and an unrecognised model must not be programmed as GICv2.
        self.assertIn("pub fn describe_interrupt_controller", gic)
        self.assertIn("find_node_by_property(\"interrupt-controller\")", gic)
        self.assertIn("IntcDescription::Unsupported", gic)
        self.assertIn("arm,gic-v2m", gic)
        self.assertIn("describe_interrupt_controller(parser)", main)
        self.assertNotIn("Gicv2::new(DEFAULT_GICD_BASE, DEFAULT_GICC_BASE)", main)
        # GICv2m and GICv3 are not register-compatible and must not be claimed.
        self.assertNotIn("\"[OK] GICv2: Distributor @", main)

    def test_aarch64_framebuffer_geometry_comes_from_the_device_tree(self):
        display = self.read("kernel-aarch64/src/display.rs")
        main = self.read("kernel-aarch64/src/main.rs")
        self.assertIn("pub fn from_fdt", display)
        self.assertIn("SimpleFramebuffer::from_fdt(p, \"framebuffer\", 0)", main)
        # A hardcoded scanout base would claim a panel that was never discovered.
        self.assertNotIn("0x5000_0000, // Physical scanout base", main)

    def test_aarch64_arm_image_header_precedes_the_entry_code(self):
        linker = self.read("kernel-aarch64/linker.ld")
        # The arm64 boot protocol puts the first instruction at offset 0x40 and
        # the header's `code0` branches there. A separate .head output section is
        # pushed to the next segment boundary by PT_LOAD alignment, which lands
        # that branch in padding, so the header must be part of .text.
        self.assertNotIn(".head :", linker)
        self.assertIn(".text : {", linker)
        header_at = linker.index("LONG(0x644d5241)")
        text_at = linker.index(".text : {")
        self.assertLess(text_at, header_at)

    def test_fdt_validates_header_regions_before_walking(self):
        fdt = self.read("kernel-aarch64/src/fdt.rs")
        shared_fdt = self.read("crates/interos-fdt/src/lib.rs")
        new_body = fdt[fdt.index("pub fn new("):fdt.index("pub unsafe fn from_raw_ptr")]
        self.assertIn("interos_fdt::FdtHeader::parse(data)", new_body)
        # Every region the walk relies on must be proven to fit inside the blob.
        self.assertIn("struct_end > total", shared_fdt)
        self.assertIn("str_end > total", shared_fdt)
        self.assertIn("total > data.len()", shared_fdt)
        self.assertIn("FDT_FIRST_SUPPORTED_VERSION", new_body)
        self.assertIn("FDT_LAST_SUPPORTED_VERSION", new_body)

    def test_fdt_bounds_property_values_against_the_structure_block(self):
        fdt = self.read("kernel-aarch64/src/fdt.rs")
        read_property = fdt[fdt.index("fn read_property("):]
        read_property = read_property[: read_property.index("\n    }\n")]
        # A property length is untrusted input and must be checked before slicing.
        self.assertIn("len > limit - value_start", read_property)
        self.assertIn("next > limit", read_property)
        self.assertIn("self.get_string(name_off).is_none()", read_property)
        self.assertNotIn("&self.data[value_start..value_end];\n        let", fdt)

    def test_fdt_node_matching_requires_an_exact_or_unit_address_name(self):
        fdt = self.read("kernel-aarch64/src/fdt.rs")
        matcher = fdt[fdt.index("fn node_name_matches("):]
        matcher = matcher[: matcher.index("\n    }\n")]
        # A bare prefix test can bind MMIO to the wrong node (`intc` vs `intcmux`).
        self.assertIn("rest.starts_with('@')", matcher)
        self.assertNotIn("name.starts_with(target_name)", fdt)

    def test_riscv_supervisor_user_memory_access_is_disabled(self):
        trap = self.read("kernel-riscv64/src/trap.rs")
        main = self.read("kernel-riscv64/src/main.rs")
        # SUM lets S-mode bypass page permissions; firmware leaves it set.
        self.assertIn("csrrc zero, sstatus, {2}", trap)
        self.assertIn("SSTATUS_SUM", trap)
        self.assertIn("~((1 << 8) | (1 << 18))", trap)
        self.assertIn("trap::read_sstatus() & mmu::SSTATUS_SUM", main)

    def test_riscv_ecall_advance_handles_compressed_instructions(self):
        trap = self.read("kernel-riscv64/src/trap.rs")
        ecall_arm = trap[trap.index("// Environment call from U-mode (User Syscall)"):]
        ecall_arm = ecall_arm[: ecall_arm.index("crate::syscall::dispatch_syscall(tf);")]
        # ECALL is always a 32-bit instruction even with the C extension enabled;
        # advancing sepc by 4 avoids rereading user memory on every syscall entry.
        self.assertIn("tf.sepc += 4;", ecall_arm)
        self.assertNotIn("crate::mmu::instruction_len", trap)

    def test_aarch64_boot_log_claims_no_unmeasured_telemetry(self):
        main = self.read("kernel-aarch64/src/main.rs")
        # Signal strength, battery charge and radio state have no sensor or
        # modem backend attached at boot, so none may appear as measured data.
        for literal in ("dBm", "100% BAT", "5G NSA", "100% 5G"):
            self.assertNotIn(literal, main, f"{literal!r} is unmeasured telemetry")
        self.assertIn("no modem is bound", main)
        self.assertIn("no digitizer is attached", main)
        self.assertIn("no secure element is bound", main)

    def extract_policy_literals(self, vfs: str):
        """Returns every policy.json literal the VFS seeds.

        WHY the extraction is not a single slice any more: the seeded file is
        now one literal per boot profile, so both branches have to be checked
        -- a reader of the guest file must not find a profile that the boot
        path cannot produce.
        """
        start = vfs.find("let policy_content =")
        self.assertNotEqual(start, -1, "the seeded policy.json must still exist")
        end = vfs.find('create_file("/system/etc/policy.json"', start)
        self.assertNotEqual(end, -1, "the seeded policy.json must still be created")
        region = vfs[start:end]
        literals = []
        cursor = 0
        while True:
            open_at = region.find('br#"{', cursor)
            if open_at == -1:
                break
            close_at = region.find('}"#', open_at)
            self.assertNotEqual(close_at, -1, "a policy literal is not terminated")
            literals.append(region[open_at + len('br#"{'): close_at + 1])
            cursor = close_at + len('}"#')
        return literals

    def test_x86_integrity_claims_match_what_is_actually_attested(self):
        # WHY this exists: /system/etc/policy.json is a real file in the guest
        # VFS that any authorized app can read, and it used to declare
        # "integrity_protection": "dm-verity Merkle Tree" while the boot report
        # said verified boot was NOT IMPLEMENTED. Only a Merkle block-verify
        # primitive exists, self-tested on a synthetic block; no partition is
        # walked and no root digest is provisioned. A policy file that claims
        # an unimplemented protection is fabricated telemetry, not documentation.
        main = self.read("kernel/src/main.rs")
        self.assertIn("Verified boot: NOT IMPLEMENTED", main)
        self.assertIn("no fixed Merkle root is provisioned", main)
        # The self-test must stay labelled synthetic, or a reader takes a
        # primitive check for a partition attestation.
        self.assertIn("SYNTHETIC block", main)
        self.assertIn("synthetic_block", main)

        vfs = self.read("kernel/src/fs/vfs.rs")
        policies = self.extract_policy_literals(vfs)
        self.assertEqual(
            len(policies), 2, "the seeded policy.json must exist once per boot profile"
        )
        profiles = set()
        for policy in policies:
            self.assertIn('"integrity_protection"', policy)
            # WHY the wording moved on from "NOT IMPLEMENTED": the guest now does
            # attest the read-only system objects -- every protected read is
            # checked against a kernel-anchored manifest -- and saying "NOT
            # IMPLEMENTED" about the whole file would understate what is
            # enforced. What the file must not do is claim hardware secure boot
            # or a measured partition, because no secure element, no ROM and no
            # measured-boot register is bound to this device.
            self.assertIn("SOFTWARE-TRUSTED", policy)
            self.assertIn("NOT hardware secure boot", policy)
            self.assertNotIn("dm-verity Merkle Tree", policy)
            self.assertNotIn("hardware secure boot: VERIFIED", policy)
            # The file must name the profile it belongs to, because an
            # authorized app reads it and the boot report names the profile
            # the device actually runs under.
            self.assertIn('"boot_integrity_profile"', policy)
            for candidate in ("Verified", "UnverifiedDevelopment"):
                if f'"boot_integrity_profile": "{candidate}"' in policy:
                    profiles.add(candidate)
        self.assertEqual(
            profiles,
            {"Verified", "UnverifiedDevelopment"},
            "each profile must seed its own policy file",
        )

        # An unreferenced static artifact is still a claim a reader can find.
        info = self.read("emulator/data/vfs/sys/kernel_info.txt")
        self.assertNotIn("dm-verity Merkle Tree: VERIFIED", info)
        self.assertIn("NOT IMPLEMENTED", info)
        # WHY the static file must not name a profile: it is the same bytes in
        # both boots, so claiming one would be a claim about a boot it cannot
        # know. It must instead say that the profile is reported by the boot.
        self.assertIn("NOT hardware secure boot", info)
        self.assertNotIn("Boot integrity profile: Verified", info)
        self.assertNotIn("Boot integrity profile: UnverifiedDevelopment", info)

    def test_the_boot_integrity_profile_is_a_code_path_not_a_label(self):
        # WHY this exists: a profile that is only a string in a report is a
        # label. A profile has to change what the boot does -- refuse and stop
        # under one profile, come up and report under the other -- and the
        # difference has to be in code the boot actually runs.
        verified = self.read("kernel/src/storage/verified.rs")
        self.assertIn("pub enum BootPolicy", verified)
        self.assertIn("Verified", verified)
        self.assertIn("UnverifiedDevelopment", verified)
        self.assertIn("refuses_activation_on_failure", verified)
        for refusal in (
            "MissingTrustData",
            "MalformedManifest",
            "TamperedProtectedContent",
            "UnreadableProtectedObject",
        ):
            self.assertIn(refusal, verified, f"the refusal {refusal} must exist")

        main = self.read("kernel/src/main.rs")
        # The profile is resolved before the VFS seeds the policy file, so the
        # file cannot claim a profile the boot did not select.
        resolve_at = main.index("kernel::storage::verified::resolve_boot_policy()")
        seed_at = main.index("kernel::fs::init();")
        self.assertLess(
            resolve_at,
            seed_at,
            "the boot profile must be resolved before the VFS seeds policy.json",
        )
        # The protected objects are authenticated before userspace starts.
        self.assertIn("authenticate_protected_system_objects()", main)
        # A refusal under the verified profile stops the boot. The development
        # profile reports the same refusal and keeps the device up.
        self.assertIn("this device is NOT verified.", main)
        self.assertIn("This boot is NOT verified and is not a hardware secure boot.", main)
        # The build script chooses the default profile, and the kernel reads
        # the token it wrote.
        build = self.read("kernel/build.rs")
        self.assertIn("INTEROS_BOOT_POLICY", build)
        self.assertIn("unverified-development", build)
        self.assertIn("BUILD_BOOT_POLICY", build)
        self.assertIn('env!("INTEROS_BOOT_POLICY")', verified)

    def test_a_verified_build_cannot_be_downgraded_by_a_device_request(self):
        # WHY this exists: the profile may also be requested from the device.
        # A request file is data on the disk, and data must not be able to
        # talk a verified build out of the profile it shipped with.
        verified = self.read("kernel/src/storage/verified.rs")
        self.assertIn('BOOT_POLICY_REQUEST_PATH: &str = "/provision/boot.policy"', verified)
        self.assertIn("load_data_file", verified)
        self.assertIn("refused_downgrade", verified)
        # The refusal has to be a real branch in the selection code.
        select_start = verified.index("pub fn select_boot_policy(")
        select_body = verified[select_start:verified.index("\n}\n", select_start)]
        self.assertIn("refused_downgrade", select_body)

        main = self.read("kernel/src/main.rs")
        self.assertIn("resolve_boot_policy()", main)
        # The refusal must reach the boot report, not only the selection value.
        self.assertIn("policy_selection.policy.token()", main)

    def test_the_build_time_manifest_digest_and_the_runtime_inventory_digest_are_not_one_value(self):
        # WHY this exists: the kernel carried a build-time embedded-image
        # manifest digest and a runtime system-inventory digest under
        # confusingly similar names, over different data and different
        # encodings. A reader could take them for the same value, and a
        # comparison between them would be meaningless.
        build = self.read("kernel/build.rs")
        self.assertIn("EMBEDDED_IMAGE_MANIFEST_SHA256", build)
        self.assertIn("embedded_image_manifest_sha256", build)
        # WHY the scope travels with the value: a digest without its scope is
        # the thing this workstream is removing.
        self.assertIn("digest_scope", build)

        main = self.read("kernel/src/main.rs")
        self.assertIn("embedded_image_manifest_sha256={}", main)
        self.assertNotIn("embedded_manifest_sha256={}", main)
        # The report says outright that the value is not the runtime digest.
        self.assertIn("it is NOT the runtime system-inventory digest", main)

        verified = self.read("kernel/src/storage/verified.rs")
        self.assertIn("fn system_inventory_manifest_digest(", verified)
        # The runtime digest must not be compared with the build-time one
        # anywhere in the boot path: the boot path never reads the runtime
        # inventory digest at all.
        self.assertNotIn("system_inventory_manifest_digest", main)
        self.assertNotIn("EMBEDDED_MANIFEST_SHA256", main)

    def test_futex_wait_reads_the_user_word_only_under_a_pin(self):
        # WHY: sys_futex_wait reads the caller's word twice -- once to compare,
        # and once inside add_waiter_recheck after the waiter is published, to
        # close the lost-wakeup window. Both reads used to be raw
        # `read_volatile` after the page-table pin had been released. A sibling
        # `mem_unmap` racing either read faults in ring 0, which the fault
        # handler classifies as FatalKernelFault and halts the whole device:
        # one process could kill the OS by unmapping memory another waits on.
        # The race itself cannot be exercised in a host unit test, so this pins
        # the property that makes it unreachable.
        syscall = self.read("kernel/src/syscall/mod.rs")
        start = syscall.find("pub fn sys_futex_wait(")
        self.assertNotEqual(start, -1, "sys_futex_wait must exist")
        body = syscall[start:syscall.find("\n}\n", start)]
        self.assertNotIn("read_volatile(uaddr", body)
        self.assertNotIn("validate_user_range", body)
        self.assertEqual(
            body.count("read_user_value::<u32>(uaddr)"), 2,
            "both the compare read and the published-waiter re-read must go "
            "through the pinned helper",
        )
        # The re-read must stay inside the manager lock, or the lost-wakeup
        # window H7 closed reopens.
        recheck = body[body.find("add_waiter_recheck("):]
        self.assertIn("read_user_value::<u32>(uaddr)", recheck)

    def test_lost_input_is_reported_on_the_pass_that_notices_it(self):
        # WHY: PENDING_SCANCODE_OVERRUN and DEFERRED_INPUT_OVERRUN were both
        # written and read nowhere outside their own modules' tests, so a lost
        # keypress or a dropped tap was silent in production. A counter nobody
        # reads is not a report. The reporter itself is covered by host unit
        # tests that drive the real producers; the kernel-loop call site is
        # guest-only, so a host test compiles it out and cannot pin it. This does.
        interrupts = self.read("kernel/src/interrupts.rs")
        start = interrupts.find("pub fn report_input_loss()")
        self.assertNotEqual(start, -1, "the input-loss reporter must exist")
        reporter = interrupts[start:interrupts.find("\n}\n", start)]
        self.assertIn("PENDING_SCANCODE_OVERRUN.swap(0", reporter)
        self.assertIn("DEFERRED_INPUT_OVERRUN.swap(0", reporter)
        self.assertIn("scancode byte(s) lost", reporter)
        self.assertIn("deferred input event(s) lost", reporter)

        loop_start = interrupts.find("pub fn service_deferred_diagnostics() {")
        self.assertNotEqual(loop_start, -1)
        loop_body = interrupts[loop_start:interrupts.find("\n}\n", loop_start)]
        call = loop_body.find("report_input_loss()")
        self.assertNotEqual(call, -1, "the kernel loop must report lost input")
        bail = loop_body.find("PROCESS_TABLE_SAMPLE_TICKS")
        self.assertNotEqual(bail, -1)
        self.assertLess(
            call, bail,
            "the report must run before the sample-interval early return, or a "
            "lost keypress waits for the next one-second boundary to be stated",
        )

    def test_x86_page_fault_report_path_is_allocation_free_and_bounded(self):
        interrupts = self.read("kernel/src/interrupts.rs")
        handler = interrupts[interrupts.index('extern "x86-interrupt" fn page_fault_handler'):interrupts.index('extern "x86-interrupt" fn general_protection_fault_handler')]
        # The fault reporter must not recurse through formatting, locks, panic
        # formatting, or the bootloader serial path after paging has failed.
        self.assertIn("fault_report_bytes", handler)
        self.assertIn("fault_report_line", handler)
        # CR2 must be captured with a raw register read. The typed accessor
        # returns a Result that would have to be unwrapped, and a fault handler
        # must not panic. Assert the absence of any panic path rather than a
        # literal, so an explanatory comment cannot satisfy or break it.
        self.assertIn('core::arch::asm!("mov {}, cr2"', handler)
        self.assertIn("out(reg) accessed_address", handler)
        for panic_path in (".unwrap()", ".expect(", "panic!("):
            self.assertNotIn(panic_path, handler)
        self.assertIn("stack_frame.instruction_pointer.as_u64()", handler)
        self.assertIn("stack_frame.stack_pointer.as_u64()", handler)
        self.assertIn("error_code.bits()", handler)
        self.assertNotIn("serial_println!", handler)
        self.assertNotIn("panic!(", handler)
        self.assertNotIn("{:#?}", handler)
        self.assertIn("recover_and_terminate_current()", handler)
        self.assertIn("halt_after_fault_report_failure()", handler)
        # Termination moved into a helper that first releases what the dying
        # context abandoned -- a raised preempt gate, a still-held mutex, a
        # pinned page table -- because `terminate_current` switches away
        # permanently and no guard on that stack ever runs its Drop. Follow the
        # call chain: the guarantee pinned here is that a user fault STILL
        # terminates its task, and now also that it cannot strand a lock.
        recover = interrupts[
            interrupts.index("fn recover_and_terminate_current()"):
            interrupts.index('extern "x86-interrupt" fn page_fault_handler')
        ]
        self.assertIn("crate::task::terminate_current()", recover)
        self.assertIn("recover_abandoned_user_access()", recover)
        self.assertIn("crate::sync::abandon_current_context()", recover)
        self.assertIn("halt_after_fault_report_failure()", recover)

        # The bounds live in the shared reporting helpers every fatal handler
        # calls, so they are asserted at module scope rather than inside a single
        # handler body. A length must be clamped and a UART wait must be bounded,
        # or a corrupted frame can spin or overrun the reporting buffer.
        self.assertIn("fn fault_report_byte(", interrupts)
        self.assertIn("fn fault_report_bytes(", interrupts)
        self.assertIn("fn fault_report_line(", interrupts)
        self.assertIn("const MAX_BYTES: usize = 256", interrupts)
        self.assertIn("core::cmp::min(bytes.len(), MAX_BYTES)", interrupts)
        self.assertIn("for _ in 0..10_000", interrupts)
        self.assertIn("fn halt_after_fault_report_failure(", interrupts)

    def test_x86_fatal_exception_handlers_avoid_recursive_reporting(self):
        interrupts = self.read("kernel/src/interrupts.rs")
        for name in (
            'double_fault_handler',
            'general_protection_fault_handler',
        ):
            start = interrupts.index('extern "x86-interrupt" fn ' + name)
            end = interrupts.find('extern "x86-interrupt" fn ', start + 20)
            handler = interrupts[start:] if end == -1 else interrupts[start:end]
            self.assertIn("fault_report_bytes", handler)
            self.assertIn("fault_report_line", handler)
            self.assertIn("halt_after_fault_report_failure()", handler)
            self.assertNotIn("serial_println!", handler)
            self.assertNotIn("panic!(", handler)
            self.assertNotIn("{:#?}", handler)

    def test_mmio_mapping_is_overflow_checked_and_transactional(self):
        memory = self.read("kernel/src/memory.rs")
        start = memory.index("pub fn map_mmio_region(")
        end = memory.index("\n/// Allocates a single 4 KiB", start)
        body = memory[start:end]
        for literal in ("size.checked_add(4095)", "pages.checked_mul(4096)", "checked_add(span as u64)", "mapped_pages", "PageAlreadyMapped", "mapper.unmap(mapped)"):
            self.assertIn(literal, body)
        self.assertNotIn("size.saturating_add(4095)", body)

    def test_an_undetected_ram_total_is_refused_not_reported_as_zero(self):
        memory = self.read("kernel/src/memory.rs")

        # The total starts unrecorded, and only a detection that found real RAM
        # writes it. Nothing authors a platform the memory map did not report.
        self.assertIn(
            "static TOTAL_PHYSICAL_RAM_BYTES: core::sync::atomic::AtomicU64 = "
            "core::sync::atomic::AtomicU64::new(0);", memory)
        self.assertIn("if detected_ram >= 128 * 1024 * 1024 {", memory)
        self.assertNotIn("detected.max(", memory)

        # A record with no total is the absence of a reading, not a 0 MB one.
        self.assertIn(
            "pub fn is_reading(&self) -> bool {\n        self.total_bytes != 0", memory)

        # The syscall refuses it. Handing the zeroed struct back as a success is
        # what let the memory card print 0 MB under a REPORTED badge.
        syscall = self.read("kernel/src/syscall/mod.rs")
        start = syscall.index("        135 => {")
        end = syscall.index("        136 => {", start)
        body = syscall[start:end]
        self.assertIn("let stats = crate::memory::memory_telemetry();", body)
        self.assertIn("if !stats.is_reading() {", body)
        self.assertIn("return SyscallResult::Unavailable as i64;", body)

        # Host tests author the total only through the guard that serializes
        # them. A bare setter let parallel cases measure each other's platform,
        # and each of them "restored" an authored 2 GiB afterwards.
        self.assertIn("static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());", memory)
        self.assertIn("pub fn hold_detected_ram_for_test() -> DetectedRamGuard {", memory)
        self.assertNotIn("set_total_physical_ram_bytes_for_test", memory)
        user = self.read("kernel/src/task/user.rs")
        self.assertNotIn("set_total_physical_ram_bytes_for_test", user)
        self.assertIn("crate::memory::hold_detected_ram_for_test()", user)

    def test_user_address_space_limit_is_derived_and_refused_by_name(self):
        user = self.read("kernel/src/task/user.rs")
        services = self.read("kernel/src/services.rs")
        inference = self.read("userspace/system-service/src/inference.rs")
        defects = _user_address_space_defects(user, services, inference)
        self.assertEqual(defects, [], f"Gate found defects: {defects}")

    def test_user_address_space_limit_gate_can_fail(self):
        user = self.read("kernel/src/task/user.rs")
        services = self.read("kernel/src/services.rs")
        inference = self.read("userspace/system-service/src/inference.rs")

        # Baseline: real files produce zero defects
        self.assertEqual(_user_address_space_defects(user, services, inference), [])

        # Mutation 1: break the dynamic reserve formula inside the function body
        m1_user = user.replace(
            "let reserve = (detected / 4).max(64 * 1024 * 1024);",
            "let reserve = 0usize;"
        )
        self.assertIn("missing reserve formula (detected / 4).max(64 * 1024 * 1024)", _user_address_space_defects(m1_user, services, inference))

        # Mutation 2: disconnect services.rs wiring
        m2_services = services.replace(
            "crate::task::user::user_address_space_limit()",
            "256 * 1024 * 1024"
        )
        self.assertIn("services.rs does not wire max_address_space_bytes to user_address_space_limit()", _user_address_space_defects(user, m2_services, inference))

        # Mutation 3: hardcode fallback in body instead of referencing USER_ADDRESS_SPACE_LIMIT
        m3_user = user.replace(
            "if detected_ram_bytes == 0 {\n        USER_ADDRESS_SPACE_LIMIT",
            "if detected_ram_bytes == 0 {\n        256 * 1024 * 1024"
        )
        self.assertIn("compute_dynamic_user_address_space_limit body does not reference USER_ADDRESS_SPACE_LIMIT", _user_address_space_defects(m3_user, services, inference))

        # Mutation 4: delete live return Err("userspace address-space limit exceeded") in load_user_elf_into_page_table
        m4_user = user.replace(
            'return Err("userspace address-space limit exceeded");',
            'return Err("segment error");'
        )
        self.assertIn("load_user_elf_into_page_table missing live return Err('userspace address-space limit exceeded')", _user_address_space_defects(m4_user, services, inference))

        # Mutation 5: delete live return Err("userspace address-space budget exceeded") in spawn_user_process_with_limits
        m5_user = user.replace(
            'return Err("userspace address-space budget exceeded");',
            'return Err("budget error");'
        )
        self.assertIn("spawn_user_process_with_limits missing live return Err('userspace address-space budget exceeded')", _user_address_space_defects(m5_user, services, inference))

        # Mutation 6: user_address_space_limit() ignores RAM telemetry (#291 Hole A)
        m6_user = user.replace(
            "compute_dynamic_user_address_space_limit(crate::memory::total_physical_ram_bytes())",
            "USER_ADDRESS_SPACE_LIMIT"
        )
        self.assertIn("user_address_space_limit() body does not wire crate::memory::total_physical_ram_bytes()", _user_address_space_defects(m6_user, services, inference))

        # Mutation 7: re-author kernel 256 MiB fallback constant (#291 Hole B)
        m7_user = user.replace(
            "pub const USER_ADDRESS_SPACE_LIMIT: usize = 256 * 1024 * 1024;",
            "pub const USER_ADDRESS_SPACE_LIMIT: usize = 1024 * 1024 * 1024;"
        )
        self.assertIn("USER_ADDRESS_SPACE_LIMIT is not defined as 256 * 1024 * 1024 (256 MiB fallback)", _user_address_space_defects(m7_user, services, inference))

        # Mutation 8: re-author system service fallback constant (breaks kernel <-> service harmonisation)
        m8_inference = inference.replace(
            "pub const FALLBACK_USER_ADDRESS_SPACE_LIMIT: usize = 256 * 1024 * 1024;",
            "pub const FALLBACK_USER_ADDRESS_SPACE_LIMIT: usize = 512 * 1024 * 1024;"
        )
        self.assertIn("FALLBACK_USER_ADDRESS_SPACE_LIMIT is not defined as 256 * 1024 * 1024 (256 MiB fallback) in inference.rs", _user_address_space_defects(user, services, m8_inference))

    def test_process_table_reports_real_cr3_values(self):
        """The process table's cr3 column is read from a frame, never authored.

        WHY the gate no longer names `crate::memory::kernel_pml4`: which accessor
        supplies the kernel's own table is the kernel's business, and the
        fallible one is the right answer here -- a diagnostic that panics the
        guest it is reporting on is a very expensive diagnostic. What must not
        drift is the claim itself: every value in the column comes from a real
        frame, and the one case with no frame says so as `0` instead of inventing
        an address.
        """
        scheduler = self.read("kernel/src/task/scheduler.rs")
        start = scheduler.index("pub fn dump_process_table")
        end = scheduler.index("\n    }", start)
        body = scheduler[start:end]
        self.assertIn("frame().start_address().as_u64()", body)
        self.assertIn("crate::memory::", body)
        # The kernel's own table is reached without a panicking path: an absent
        # frame resolves to `0`, and nothing in the dump unwraps or expects.
        self.assertIn(".unwrap_or(0)", body)
        for panicking in (".unwrap()", ".expect("):
            self.assertNotIn(panicking, body)
        self.assertNotIn("0x0000000000400000", body)
        self.assertNotIn("0x0000000000100000", body)

    def test_relocation_pointer_arithmetic_is_checked(self):
        relocate = self.read("kernel/src/arch/relocate.rs")
        for literal in ("base.checked_add", "dyn_vaddr.checked_add(dyn_memsz)", "r_offset.checked_add", "checked_add(base)"):
            self.assertIn(literal, relocate)

    def test_simplefb_rejects_missing_or_invalid_hardware_geometry(self):
        fb = self.read("kernel-aarch64/src/display.rs")
        start = fb.index("pub fn from_fdt")
        end = fb.index("pub const fn buffer_size", start)
        body = fb[start:end]
        # A display surface needs a real physical base; falling back to the
        # virtual address would present heap or identity-mapped memory as a
        # scanout.
        self.assertIn("Missing framebuffer reg property", body)
        # Geometry arrives from a bootloader-supplied device tree and must be
        # validated before it becomes an allocation or a pixel offset.
        self.assertIn("Framebuffer geometry is zero", body)
        self.assertIn("Framebuffer row size overflow", body)
        self.assertIn("Framebuffer stride is smaller than one scanline", body)
        self.assertIn("Framebuffer size overflow", body)
        self.assertIn("Framebuffer reg property has no base address", body)

    def test_fdt_parser_bounds_strings_and_memory_ranges(self):
        fdt = self.read("kernel-aarch64/src/fdt.rs")
        shared_fdt = self.read("crates/interos-fdt/src/lib.rs")
        # Header regions are validated against totalsize before any token is read,
        # and the walk limits are proven to lie inside the blob.
        self.assertIn("interos_fdt::FdtHeader::parse(data)", fdt)
        self.assertIn(".checked_add(str_sz)", shared_fdt)
        self.assertIn("if str_end > total", shared_fdt)
        self.assertIn(".checked_add(struct_sz)", shared_fdt)
        self.assertIn("if struct_end > total", shared_fdt)
        self.assertIn("fn struct_limit(&self) -> usize", fdt)
        self.assertIn("fn strings_limit(&self) -> usize", fdt)
        # A property length is untrusted input and is checked before slicing.
        self.assertIn("if len > limit - value_start", fdt)
        # Totals must not be wrappable by a hostile tree.
        self.assertIn("total.saturating_add(region_size)", fdt)
        # Unit-address matching must be deliberate. A bare prefix test would let
        # "intc" match "intcmux" and bind MMIO to the wrong node.
        self.assertIn("fn node_name_matches(name: &str, target: &str) -> bool", fdt)
        self.assertIn("rest.starts_with('@')", fdt)

    def test_service_lifecycle_token_forgery_eliminated(self):
        """Verifies that arbitrary ServiceLifecycleToken construction is eliminated from production code."""
        for arch in ("kernel-aarch64", "kernel-riscv64"):
            services_src = self.read(f"{arch}/src/services.rs")
            task_src = self.read(f"{arch}/src/task.rs")

            # 1. No forge_for_test symbol exists in the file
            self.assertNotIn("forge_for_test", services_src, f"{arch} must not contain forge_for_test")

            # 2. No make_test_token closure or helper exists in the file
            self.assertNotIn("make_test_token", services_src, f"{arch} must not contain make_test_token")

            # 3. ServiceLifecycleToken has private fields
            self.assertIn("pub struct ServiceLifecycleToken {", services_src)
            self.assertNotIn("pub service_id:", services_src)
            self.assertNotIn("pub pid:", services_src)
            self.assertNotIn("pub generation:", services_src)

            # 4. Only issue() constructor, and it is module-private
            self.assertIn("fn issue(entry: &ServiceEntry) -> Option<Self>", services_src)
            self.assertNotIn("pub fn issue(", services_src)
            self.assertNotIn("pub(crate) fn issue(", services_src)
            self.assertNotIn("pub fn new(", services_src)
            self.assertNotIn("pub const fn new(", services_src)
            self.assertNotIn("pub fn for_service(", services_src)

            # 5. spawn_service_process is pub(crate) and validates generation and service_id
            self.assertIn("pub(crate) fn spawn_service_process(", task_src)
            self.assertIn("generation == 0 || !crate::services::is_valid_service_id(service_id)", task_src)

            # 6. test_service_supervisor_lifecycle_hardening does NOT construct tokens
            start_test = services_src.index("pub fn test_service_supervisor_lifecycle_hardening()")
            end_test = services_src.index("\n}\n", start_test)
            test_body = services_src[start_test:end_test]
            self.assertNotIn("ServiceLifecycleToken {", test_body, f"{arch} boot test must not manufacture tokens")
            self.assertNotIn("ServiceLifecycleToken::", test_body, f"{arch} boot test must not call token constructors")

if __name__ == "__main__":
    unittest.main(verbosity=2)
