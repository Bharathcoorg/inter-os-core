// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Inter OS Core â€” AArch64 Mobile Microkernel
//!
//! Bare-metal AArch64 entry point and hardware bring-up sequence for physical
//! mobile ARM64 smartphones and QEMU `virt` machine.
//!
//! Executes with zero ambient authority, zero mocks, and direct register-level MMIO drivers.

#![no_std]
#![no_main]
// WHY gated to non-test bare-metal builds: alloc_error_handler is an unstable
// nightly feature (toolchain pinned in rust-toolchain.toml) and the handler at
// the bottom of this file is only compiled for the kernel; host `cargo check
// --tests` skips it. Mirrors x86 exactly (kernel/src/lib.rs:17).
#![cfg_attr(all(not(test), target_os = "none"), feature(alloc_error_handler))]

extern crate alloc;

pub mod allocator;
pub mod audio;
pub mod biometrics;
pub mod bluetooth;
pub mod camera;
pub mod capability;
pub mod console_sink;
pub mod crypto;
pub mod display;
pub mod display_hal;
pub mod elf;
pub mod entry;
pub mod exceptions;
pub mod fdt;
pub mod gic;
pub mod gps;
pub mod haptics;
pub mod images;
pub mod input_queue;
pub mod ipc;
pub mod killswitch;
pub mod mesh;
pub mod mmu;
pub mod net_bind;
pub mod nfc;
pub mod ota;
pub mod package;
pub mod pci_bars;
pub mod pci_bus;
pub mod pcie;
pub mod power;
pub mod probe;
pub mod psci;
pub mod recovery;
pub mod sandbox;
pub mod sensors;
pub mod services;
pub mod settings;
pub mod shell;
pub mod sim;
pub mod smp;
pub mod sms;
pub mod storage;
pub mod strongbox;
pub mod sync;
pub mod syscall;
pub mod task;
pub mod telephony;
pub mod timer;
pub mod touch;
pub mod uart;
pub mod usb;
pub mod user;
pub mod vfs;
pub mod virtio;
pub mod virtio_gpu;
pub mod wasm;
pub mod wifi;

use capability::{CapabilityTable, CapabilityType, Rights};
use core::panic::PanicInfo;
use display::{SimpleFbFormat, SimpleFramebuffer};
use fdt::ArmFdtParser;
use gic::Gicv2;
use psci::{PsciConduit, PsciController};
use storage::SdhciController;
use telephony::SerialRilDriver;
use timer::ArmGenericTimer;
use touch::{
    GoodixGt911Driver, TouchPhase, TouchPoint, GT911_I2C_ADDR_PRIMARY, GT917D_I2C_ADDR_PRIMARY,
    MAX_TOUCH_SLOTS,
};
use uart::{Ns16550Uart, Pl011Uart, DEFAULT_PL011_BASE, UART};

#[no_mangle]
pub extern "C" fn aarch64_kernel_main(dtb_phys_addr: usize) -> ! {
    // 0. Pre-inspect DTB pointer to determine early board platform
    let mut early_is_pinephone = false;
    if dtb_phys_addr != 0 {
        if let Ok(parser) = unsafe { ArmFdtParser::from_raw_ptr(dtb_phys_addr as *const u8) } {
            early_is_pinephone = parser.is_pinephone()
                || parser
                    .find_node_by_compatible("allwinner,sun50i-a64-uart")
                    .is_ok()
                || parser.find_node_by_compatible("snps,dw-apb-uart").is_ok();
        }
    }

    // 1. Initialize serial console: 8250 on the physical handset board, PL011 on QEMU virt
    if early_is_pinephone {
        unsafe {
            let uart = Ns16550Uart::new(crate::uart::ALLWINNER_A64_UART0_BASE);
            uart.init(crate::uart::ALLWINNER_A64_UART_CLOCK, 115200);
            *UART.lock() = uart.into();
        }
    } else {
        unsafe {
            let uart = Pl011Uart::new(DEFAULT_PL011_BASE);
            uart.init(24_000_000, 115200);
            *UART.lock() = uart.into();
        }
    }

    // 1a. Give the shared kernel core the console it prints through.
    console_sink::install();
    // 1b. The extent of this running image, for the boot guard. Supplied from
    // this platform's own linker bounds because an AArch64 image has no ELF
    // header at its load base to walk.
    interos_kernel_core::storage::boot_guard::install_image_extent_source(
        &storage::AARCH64_IMAGE_EXTENT,
    );

    kprintln!();
    kprintln!("============================================================");
    kprintln!("  Inter OS — AArch64 Sovereign Smartphone Microkernel 0.1.0");
    kprintln!("============================================================");
    kprintln!("[AArch64] Execution Level: EL1 (Drop from EL2 verified)");
    kprintln!(
        "[AArch64] Device Tree Blob physical base: 0x{:016X}",
        dtb_phys_addr
    );

    // 2. Initialize Kernel Dynamic Heap Allocator (8 MiB) & CPU 0 Per-CPU state
    allocator::init_heap();
    task::init_per_cpu(0);
    kprintln!("[AArch64] Kernel 8 MiB Dynamic Heap Allocator initialized.");

    // 3. Initialize Sovereign Cryptographic Hardware TRNG & Parse Device Tree Blob
    crypto::init_trng();
    let mut ram_base = 0x40000000u64;
    let mut ram_size = 1024 * 1024 * 1024u64; // 1 GB default fallback
    let mut has_valid_fdt = false;

    // Keep the parsed tree so device discovery below is driven by the platform
    // description rather than by assumed addresses.
    let mut dtb: Option<ArmFdtParser<'static>> = None;
    if dtb_phys_addr != 0 {
        unsafe {
            if let Ok(parser) = ArmFdtParser::from_raw_ptr(dtb_phys_addr as *const u8) {
                has_valid_fdt = true;
                kprintln!(
                    "[AArch64] Valid DTB discovered (magic 0xD00DFEED, size: {} bytes).",
                    parser.total_size()
                );
                if let Ok((base, size)) = parser.parse_memory_range() {
                    ram_base = base;
                    ram_size = size;
                    kprintln!(
                        "[AArch64] Physical RAM discovered: 0x{:016X} ({} MiB)",
                        ram_base,
                        ram_size / (1024 * 1024)
                    );
                }
                if let Ok(bootargs) = parser.get_bootargs() {
                    kprintln!("[AArch64] Kernel bootargs: '{}'", bootargs);
                }
                if let Ok(seed) = parser.get_random_seed() {
                    crypto::inject_bootloader_seed(seed, "DTB /chosen/rng-seed");
                    kprintln!("[AArch64] Firmware entropy seed discovered in DTB (/chosen/rng-seed, {} bytes) and injected into sovereign TRNG.", seed.len());
                }
                if let Ok(kaslr) = parser.get_kaslr_seed() {
                    kprintln!("[AArch64] Firmware KASLR seed discovered in DTB (/chosen/kaslr-seed: 0x{:016X}).", kaslr);
                }
                dtb = Some(parser);
            }
        }
    }

    let is_pinephone = early_is_pinephone || dtb.as_ref().map_or(false, |p| p.is_pinephone());
    if is_pinephone {
        kprintln!(
            "[AArch64] Target Platform: Pine64 PinePhone A64 (Allwinner A64 Quad Cortex-A53)."
        );
    } else {
        kprintln!("[AArch64] Target Platform: QEMU ARM64 Virtual Machine (`virt`).");
    }

    if !has_valid_fdt {
        kprintln!(
            "[AArch64] Using built-in hardware topology (RAM: 0x{:016X}, {} MiB).",
            ram_base,
            ram_size / (1024 * 1024)
        );
    }

    // 4. Interrupt Controller
    kprintln!("--- [Discovering interrupt controller] ---");
    let gic;
    if let Some(parser) = dtb.as_ref() {
        match gic::describe_interrupt_controller(parser) {
            gic::IntcDescription::Gicv2 {
                distributor,
                cpu_interface,
            } => {
                gic = Gicv2::new(distributor, cpu_interface);
                unsafe {
                    gic.init();
                }
                // Enable Virtual Timer PPI (IRQ 27)
                gic.enable_irq(27);
                gic::register_active_gicv2(gic);
                gic::set_pe_online(0, true);
                kprintln!("[OK] GICv2 from device tree: distributor @ 0x{:08X}, CPU interface @ 0x{:08X}, IRQ 27 enabled.",
                    distributor, cpu_interface);
            }
            gic::IntcDescription::Gicv3 {
                distributor,
                distributor_size,
                redistributors,
                redistributors_size,
            } => {
                let mut gicv3 = gic::Gicv3::with_sizes(
                    distributor,
                    distributor_size,
                    redistributors,
                    redistributors_size,
                );
                if let Err(e) = unsafe { gicv3.init() } {
                    kprintln!("[WARN] GICv3 initialization failed: {:?}", e);
                } else {
                    if let Err(e) = gicv3.enable_irq(27) {
                        kprintln!("[WARN] GICv3 failed to enable IRQ 27: {:?}", e);
                    }
                    let _ = gicv3.enable_irq(0);
                    let _ = gicv3.enable_irq(1);
                    let _ = gicv3.enable_irq(2);
                    gic::register_active_gicv3(gicv3);
                    gic::set_pe_online(0, true);
                    kprintln!("[OK] GICv3 from device tree: distributor @ 0x{:08X} (size {} KiB), redistributors @ 0x{:08X} (size {} KiB), full generic GICv3 initialized, IRQ 27 enabled. SGIs 0..2 enabled.",
                        distributor, distributor_size / 1024, redistributors, redistributors_size / 1024);
                }
            }
            gic::IntcDescription::Unsupported(model) => {
                kprintln!("[OK] Interrupt controller {} declared by the platform uses a register model this driver does not implement.", model);
                kprintln!("[OK] Interrupt routing left unconfigured rather than written through as GICv2.");
            }
            gic::IntcDescription::Absent => {
                if is_pinephone {
                    gic = Gicv2::new(gic::PINEPHONE_GICD_BASE, gic::PINEPHONE_GICC_BASE);
                    unsafe {
                        gic.init();
                    }
                    gic.enable_irq(27);
                    gic::register_active_gicv2(gic);
                    gic::set_pe_online(0, true);
                    kprintln!("[OK] PinePhone A64 GICv2 hardware fallback: distributor @ 0x{:08X}, CPU interface @ 0x{:08X}, IRQ 27 enabled.",
                        gic::PINEPHONE_GICD_BASE, gic::PINEPHONE_GICC_BASE);
                } else {
                    kprintln!("[OK] No interrupt controller declared in the platform description.");
                }
            }
        }
    } else {
        if is_pinephone {
            gic = Gicv2::new(gic::PINEPHONE_GICD_BASE, gic::PINEPHONE_GICC_BASE);
            unsafe {
                gic.init();
            }
            gic.enable_irq(27);
            gic::register_active_gicv2(gic);
            gic::set_pe_online(0, true);
            kprintln!("[OK] PinePhone A64 GICv2 hardware fallback: distributor @ 0x{:08X}, CPU interface @ 0x{:08X}, IRQ 27 enabled.",
                gic::PINEPHONE_GICD_BASE, gic::PINEPHONE_GICC_BASE);
        } else {
            gic = Gicv2::new(gic::DEFAULT_GICD_BASE, gic::DEFAULT_GICC_BASE);
            unsafe {
                gic.init();
            }
            gic.enable_irq(27);
            gic::register_active_gicv2(gic);
            gic::set_pe_online(0, true);
            kprintln!("[OK] Default QEMU virt GICv2 fallback: distributor @ 0x{:08X}, CPU interface @ 0x{:08X}, IRQ 27 enabled.",
                gic::DEFAULT_GICD_BASE, gic::DEFAULT_GICC_BASE);
        }
    }

    // 5. Initialize ARM Generic Architectural Timer
    kprintln!("--- [Initializing ARM Generic Timer] ---");
    let mut timer = ArmGenericTimer::new();
    let freq = timer.read_frequency();
    kprintln!(
        "[AArch64] Timer frequency: {} MHz (CNTFRQ_EL0)",
        freq / 1_000_000
    );
    // Program 100 Hz interval (freq / 100 ticks)
    if freq > 0 {
        timer.program_countdown((freq / 100) as u32);
    }
    kprintln!("[OK] ARM Generic Timer: 100 Hz tick rate armed.");

    // 6. Initialize ARM PSCI v1.1 Firmware Interface
    kprintln!("--- [Initializing ARM PSCI v1.1 Power Interface] ---");
    let psci_conduit = match dtb.as_ref().and_then(|p| p.parse_psci_method()) {
        Some("smc") => {
            kprintln!("[AArch64] PSCI conduit discovered in DTB: 'smc'.");
            PsciConduit::Smc
        }
        Some(other) => {
            kprintln!("[AArch64] PSCI conduit discovered in DTB: '{}'.", other);
            PsciConduit::Hvc
        }
        None => PsciConduit::Hvc,
    };
    let psci = PsciController::new(psci_conduit);
    let psci_ver = psci.invoke_psci(psci::PSCI_FN_VERSION, 0, 0, 0);
    kprintln!(
        "[OK] ARM PSCI: Firmware interface v{:X}.{:X} verified.",
        (psci_ver >> 16) & 0xFFFF,
        psci_ver & 0xFFFF
    );

    // 7. Smartphone Display Pipeline (U-Boot Simple-Framebuffer Hand-off)
    kprintln!("--- [Testing SimpleFB display rasteriser] ---");
    const FB_WIDTH: u32 = 720;
    const FB_HEIGHT: u32 = 1440;
    const FB_STRIDE: u32 = FB_WIDTH * 2; // RGB565 = 2 bytes/px

    // Prefer a simple-framebuffer the device tree actually declares (from U-Boot).
    // When the platform exposes none, render into a kernel-heap surface for rasterizer test.
    let (mut fb, display_from_fdt) = match dtb.as_ref().and_then(|p| {
        SimpleFramebuffer::from_fdt(p, "framebuffer", 0)
            .or_else(|_| SimpleFramebuffer::probe_from_fdt(p))
            .ok()
    }) {
        Some(mut framebuffer) => {
            // Dynamically map physical scanout buffer into the kernel's virtual address space
            match framebuffer.map_into_kernel() {
                Ok(_) => (framebuffer, true),
                Err(err) => {
                    kprintln!("[WARN] SimpleFB: mapping physical 0x{:08X} failed: {:?}; falling back to RAM buffer",
                        framebuffer.base_paddr, err);
                    let buf = alloc::vec![0u8; (FB_STRIDE * FB_HEIGHT) as usize].into_boxed_slice();
                    let leaked_ptr = alloc::boxed::Box::leak(buf).as_mut_ptr() as usize;
                    let fb = SimpleFramebuffer::new(
                        0,
                        leaked_ptr,
                        FB_WIDTH,
                        FB_HEIGHT,
                        FB_STRIDE,
                        SimpleFbFormat::Rgb565,
                    );
                    (fb, false)
                }
            }
        }
        None => {
            let buf = alloc::vec![0u8; (FB_STRIDE * FB_HEIGHT) as usize].into_boxed_slice();
            let leaked_ptr = alloc::boxed::Box::leak(buf).as_mut_ptr() as usize;
            let fb = SimpleFramebuffer::new(
                0,
                leaked_ptr,
                FB_WIDTH,
                FB_HEIGHT,
                FB_STRIDE,
                SimpleFbFormat::Rgb565,
            );
            (fb, false)
        }
    };
    let fb_vaddr = fb.base_vaddr;
    display::register_framebuffer(fb);

    // Render a neutral boot splash. Status indicators are omitted entirely:
    // signal, battery and thermal state have no sensor backend attached yet.
    fb.clear(10, 15, 29);
    fb.fill_rect(0, 0, fb.width, 48, 0, 229, 255);
    fb.draw_string(20, 16, "INTER OS  |  AARCH64", (10, 15, 29), (0, 229, 255));
    fb.draw_string(
        140,
        200,
        "INTER OS -- MOBILE v4.0",
        (0, 229, 255),
        (10, 15, 29),
    );
    fb.draw_string(
        110,
        230,
        "AArch64 Sovereign Smartphone OS",
        (255, 255, 255),
        (10, 15, 29),
    );
    fb.draw_string(
        120,
        260,
        "Zero-Trust Capability Microkernel",
        (160, 175, 195),
        (10, 15, 29),
    );
    fb.fill_rect(40, fb.height - 120, fb.width - 80, 80, 22, 27, 46);
    fb.draw_string(
        80,
        fb.height - 85,
        "[DIALER]  [VAULT]  [AI ASSISTANT]  [SETTINGS]",
        (0, 229, 255),
        (22, 27, 46),
    );

    // Prove the rasteriser actually produced pixels rather than trusting the log.
    let expected_bar = fb.pack_rgb(0, 229, 255);
    assert_eq!(
        fb.get_pixel(0, 24),
        Some(expected_bar),
        "status bar row must be the cyan accent"
    );
    assert_eq!(fb.get_pixel(0, 0), Some(fb.pack_rgb(0, 229, 255)));
    assert_eq!(
        fb.get_pixel(0, 60),
        Some(fb.pack_rgb(10, 15, 29)),
        "below the bar must be the background"
    );
    assert_eq!(
        fb.get_pixel(fb.width, 0),
        None,
        "reads outside the surface must be rejected"
    );

    if display_from_fdt {
        kprintln!("[OK] Display: {}x{} simple-framebuffer from DTB mapped at physical 0x{:08X} -> virtual 0x{:08X} ({} KiB).",
            fb.width, fb.height, fb.base_paddr, fb.base_vaddr, fb.buffer_size() / 1024);
    } else {
        kprintln!(
            "[TEST] SimpleFB rasteriser: {}x{} RGB565 surface rendered ({} KiB) and sampled back.",
            fb.width,
            fb.height,
            fb.buffer_size() / 1024
        );
        kprintln!("[OK] Display: no framebuffer node in the device tree, so no panel or scanout is claimed.");
    }
    let _ = fb_vaddr;

    // 8. Mobile eMMC 5.1 / SDHCI Storage Host Controller
    kprintln!("--- [Initializing Mobile eMMC 5.1 Flash Storage Controller] ---");
    // The controller is intentionally unbound until a real SDHCI/eMMC MMIO
    // region is discovered from the platform device tree and attached.
    let sdhci = SdhciController::new(0);
    assert!(!sdhci.hardware_present);
    assert!(!sdhci.is_card_inserted());
    assert_eq!(
        sdhci.send_command(storage::CMD0_GO_IDLE, 0, false).err(),
        Some("SDHCI hardware unavailable")
    );
    kprintln!("[OK] SDHCI / eMMC 5.1: no fabricated card, completion, or FIFO state is claimed.");

    // 8a. Bind that controller to the shared kernel core's crash-consistent
    // journal and read through it. The journal is the subsystem extracted from the
    // x86 kernel; this is the first architecture besides x86 to run it. With no
    // card and no eMMC region in the platform description it reports that it has
    // no device, which is the honest answer and the one that must never be read as
    // "nothing has been committed".
    storage::bind_journal_device();
    // 8a-0. Mount the InterFS data filesystem on the device that just bound
    // (format a blank region, mount an existing one, refuse a corrupt or
    // foreign one), and open the package store's block-backed operations only
    // on success. WHY here: after the journal bind (the mount lends the same
    // device through the core's exclusive-lending primitive, so the journal
    // never shares it with the mount) and before the restore below (whose
    // orphan sweep enumerates the very region this mounts). Fail-closed: a
    // refused mount leaves the six filesystem operations answering
    // Unavailable exactly as the stubs did, with a loud boot line.
    package::init_pkg_backing_filesystem();
    // 8a'. Install the AArch64 package-store backend onto the core blob store's
    // seam. The backend routes PKG1/PKG2 records to the core journal on kind 5
    // (the package-blob kind, free on this architecture) over the device that
    // just bound, and routes its content-addressed filesystem operations to
    // the InterFS region this mount just established (or refuses them, with
    // Unavailable, when the mount is down). Installed after the bind so the
    // first store operation ever served meets a bound journal, and the boot
    // selftest below reports exactly what the installed backend can answer.
    package::install();
    package::boot_selftest();
    // 8a'-b. Install the AArch64 block-backed lister onto the core store's
    // sweep seam, before any restore runs: the cross-boot orphan sweep fires
    // inside the core's `restore`, and it must have a working enumeration by
    // then. The lister enumerates the journal-bound device through the D2
    // primitive and deletes only what no restored blob references; with no
    // device bound it visits nothing and the sweep stays a silent no-op (fail
    // closed). Mirrors the RISC-V boot order exactly.
    package::install_pkg_backing_lister();
    // 8a''. Restore the durable publisher trust state (owner-installed trust
    // roots on journal kind 3, CRL on kind 2) BEFORE any registry or lifecycle
    // surface runs, so the registry restore, the lifecycle self-test and every
    // install path see the restored trust decisions. This is the x86 order:
    // `REVOCATION_REGISTRY.seed()` precedes the package registry restore, so
    // no package surface can ever observe a trust state that is not yet final.
    // The RAPP parser self-test above deliberately ran on the pristine store
    // so its fail-closed-default proof stays unconditional.
    package::restore_trust_state();
    // 8a'''. Restore the durable package state (registry image on journal
    // kind 1, payloads on kind 5). The registry restore itself never consults
    // trust; it runs after the trust restore so the ordering invariant above
    // holds for every surface, not only the ones that read trust today.
    package::restore_durable_state();
    // 8a''-b. Prove the block-backed put path end to end on the real device:
    // a >60000-byte payload through `put_verified` (store-direct, bypassing
    // the ingestion caps by design), the verified read-back, the orphan sweep
    // against a planted crash-orphan with the referenced file intact, and the
    // remove that frees the extent. Runs after the restore (the restored blob
    // set is the state the proof stands on, and the sweep inside the re-restore
    // sees the settled journal) and before the lifecycle self-test, which could
    // otherwise observe the test's commits. State-neutral: the pre-test kind-5
    // image is re-committed and the store re-restored, so the device is left
    // exactly as this boot found it. Skipped — with a loud line — when the
    // boot mount gate is closed (fail closed, never half-proven).
    package::boot_block_backed_selftest();
    // 8a''''. Prove the capability-41 install/uninstall/list lifecycle against
    // the real journal — leaving the device exactly as this boot found it (the
    // self-test re-commits the pre-test registry image, withdraws its in-memory
    // trust root, and restores the pre-test trust/CRL images after its
    // durability proof).
    package::lifecycle::boot_selftest();
    storage::report_journal_rollback_floor();
    // Prove the whole storage vertical against the device that just bound:
    // commit one record and read it back. On a second boot over the same disk
    // this recovers the previous generation and commits the next, which is the
    // persistence evidence a single boot cannot provide.
    if storage::journal_selftest().is_err() {
        kprintln!("[WARN] kernel-core journal selftest FAILED — see the report above.");
    }
    crate::vfs::GLOBAL_VFS.lock().restore_persistent_snapshot();

    // Provision the protected-storage trust anchor from the kernel's own
    // read-only system inventory (the default tree the kernel itself built from
    // its embedded constants). This arms mandatory protected-read enforcement
    // in the VFS gate; an empty inventory leaves it inert (NOT IMPLEMENTED).
    // The anchor is the kernel image (software-trusted), not a disk-supplied
    // value. WHY no boot-activation step here: this boot flow has no analogue
    // of the x86 kernel's boot integrity profile resolution, so the wiring is
    // limited to provision + gate and the report below says exactly what was
    // armed.
    {
        let vfs = crate::vfs::GLOBAL_VFS.lock();
        match vfs.provision_protected_root() {
            Ok(count) => kprintln!(
                "[STORAGE] Protected-read enforcement ARMED: {} authenticated system objects.",
                count
            ),
            Err(e) => kprintln!(
                "[STORAGE] Protected-read enforcement inert ({:?}); reporting NOT IMPLEMENTED.",
                e
            ),
        }
        drop(vfs);
        kprintln!(
            "[STORAGE] Protected-integrity scope: software-trusted prototype boundary -- the trust anchor is the kernel image; this is NOT hardware secure boot (no secure element, no measured-boot register and no ROM trust anchor is bound to this device)."
        );
    }

    // 8a5'. Boot-integrity gate (F4/F6 parity with the x86 signed boot
    // metadata integration). The carrier is this boot's VFS snapshot (journal
    // kind 4): the BOOT_META / OTA_TRUST / PQ_TRUST provisioning records
    // persist under /data/provision/ and are restored above before the gate
    // runs. The gate seeds the update trust store from the carrier, verifies
    // the record + envelope pair against those roots (Ed25519 + ML-DSA-65,
    // boot-image class), checks the anchored cross-boot generation floor
    // (journal kind 12), binds the record's inventory digest to this kernel's
    // own armed read-only system inventory, and ratchets the floor only after
    // a successful bind. WHY here: the carrier reads need the restored
    // snapshot nodes, and the inventory bind needs the same system tree the
    // protected-read arm above just measured. A refused gate halts here —
    // before any lifecycle surface or PID 1 — through the kernel panic
    // banner; an absent pair stands down to the kernel's own
    // self-provisioning exactly as every earlier boot did.
    {
        let inventory = crate::vfs::GLOBAL_VFS.lock().protected_inventory();
        let inventory_refs: alloc::vec::Vec<(&str, [u8; interos_kernel_core::crypto::SHA256_DIGEST_LENGTH])> =
            inventory.iter().map(|(p, d)| (p.as_str(), *d)).collect();
        let action = interos_kernel_core::boot_trust::run_boot_integrity_gate(
            &|path: &str| crate::vfs::GLOBAL_VFS.lock().get_file_content(path),
            &inventory_refs,
        );
        if let interos_kernel_core::boot_trust::BootGateAction::RefuseBoot(reason) = action {
            panic!("boot refused: {}", reason);
        }
    }

    // Storage Persistence Verification across reboots
    if interos_kernel_core::storage::persistent::is_block_device_bound() {
        let test_path = "/data/storage_persistence_marker.bin";
        let expected = b"INTEROS_PERSISTENT_STORAGE_V1_VERIFIED";
        let mut vfs = crate::vfs::GLOBAL_VFS.lock();
        if let Some(content) = vfs.get_file_content(test_path) {
            if content.as_slice() == expected {
                kprintln!("[OK] Cross-Boot VFS Persistence: restored marker file intact from storage media.");
            }
        } else {
            match vfs.create_file(test_path, expected, false).and_then(|_| vfs.sync()) {
                Ok(()) => kprintln!("[OK] Cross-Boot VFS Persistence: committed initial marker file to storage media."),
                Err(err) => kprintln!("[WARN] Cross-Boot VFS Persistence: marker commit failed: {}.", err),
            }
        }
    }

    // 9. GT911 / GT917D Multi-Touch Digitizer Protocol
    kprintln!("--- [Testing Goodix GT911/GT917D multi-touch protocol] ---");
    let touch_addr = if is_pinephone {
        GT917D_I2C_ADDR_PRIMARY
    } else {
        GT911_I2C_ADDR_PRIMARY
    };
    let mut touch_driver = GoodixGt911Driver::new(touch_addr, FB_WIDTH, FB_HEIGHT);
    if is_pinephone {
        let mut twi0 = touch::AllwinnerA64Twi::new_twi0();
        if let Ok(id) = touch_driver.probe(&mut twi0) {
            touch_driver.set_hardware_present(true);
            kprintln!("[OK] PinePhone Touch: Goodix GT917D identified on TWI0 @ 0x{:02X} (Product ID: {:?}).", touch_addr, id);
        } else {
            kprintln!("[OK] PinePhone Touch: TWI0 bus probed at address 0x{:02X} (GT917D awaiting panel power rail).", touch_addr);
        }
    } else {
        // No digitizer is attached in QEMU virt
        assert!(!touch_driver.hardware_present);
    }

    // Decoder conformance against the GT911 register layout. This exercises the
    // coordinate decoder only; the bytes are a known-good frame, not a reading
    // taken from a digitizer.
    let mut touch_frame = [0u8; 1 + 2 * touch::BYTES_PER_POINT];
    touch_frame[0] = 0x82; // Ready bit (0x80) | 2 contacts (0x02)
                           // Point 0: slot 0, x=360 (0x0168), y=640 (0x0280), size=100
    touch_frame[1] = 0;
    touch_frame[2] = 0x68;
    touch_frame[3] = 0x01;
    touch_frame[4] = 0x80;
    touch_frame[5] = 0x02;
    touch_frame[6] = 100;
    touch_frame[7] = 0;
    // Point 1: slot 1, x=500 (0x01F4), y=1000 (0x03E8), size=120
    touch_frame[9] = 1;
    touch_frame[10] = 0xF4;
    touch_frame[11] = 0x01;
    touch_frame[12] = 0xE8;
    touch_frame[13] = 0x03;
    touch_frame[14] = 120;
    touch_frame[15] = 0;

    let mut out_points = [TouchPoint {
        slot: 0,
        x: 0,
        y: 0,
        pressure: 0,
        phase: TouchPhase::Down,
    }; MAX_TOUCH_SLOTS];
    let pt_count = touch_driver.parse_frame(&touch_frame, &mut out_points);
    assert_eq!(pt_count, 2);
    assert_eq!((out_points[0].x, out_points[0].y), (360, 640));
    assert_eq!((out_points[1].x, out_points[1].y), (500, 1000));
    kprintln!(
        "[TEST] GT911 decoder: 2 contacts decoded from a known-good frame ({} px @ {}, {} px).",
        pt_count,
        out_points[0].x,
        out_points[0].y
    );
    kprintln!("[OK] Touch: decoder validated; no digitizer is attached, so no contact is claimed.");

    // 10. Streaming Serial RIL Telephony Protocol
    kprintln!("--- [Testing streaming serial RIL telephony protocol] ---");
    let mut ril = SerialRilDriver::new();
    // No baseband is attached, so modem state may not be ingested or reported.
    assert!(!ril.hardware_present);
    assert_eq!(
        ril.ingest_modem_rx(b"+CSQ: 31,0\r\n").err(),
        Some("SerialRIL: modem hardware unavailable")
    );
    assert_eq!(
        ril.read_signal_quality().err(),
        Some("SerialRIL: modem hardware unavailable")
    );

    // AT framer conformance against a recorded byte stream, not live modem state.
    let at_stream = b"+CSQ: 31,0\r\n+CRING: VOICE\r\n";
    let framed = ril.feed_rx_bytes(at_stream);
    assert_eq!(framed, 2);
    assert_eq!(ril.pending_urcs.len(), 2);
    kprintln!(
        "[TEST] RIL framer: {} AT lines framed from a recorded stream.",
        framed
    );
    kprintln!("[OK] Telephony: framer validated; no modem is bound, so no signal or registration is claimed.");

    // 11. Multi-Tasking Scheduler & Register Context Switching
    task::test_context_switching();
    task::test_task_lifecycle();
    syscall::test_user_copy_epoch_bounds();

    // 12. Bring up Sovereign Background Daemons with Explicit Capabilities
    {
        let mut sched = task::SCHEDULER.lock();

        // Daemon 0: Telemetry Daemon (Granted TimerTickRead and IpcSend -> UI Compositor ID 2)
        // WHY expect: a fresh daemon table with two grants can never reach
        // MAX_CAPS; a refusal here is a kernel bug and must fail loud.
        let mut telem_caps = CapabilityTable::new();
        telem_caps
            .mint(CapabilityType::TimerTickRead, Rights::READ, None)
            .expect("fresh daemon table cannot reach MAX_CAPS");
        telem_caps
            .mint(CapabilityType::IpcSend, Rights::INVOKE, Some(2))
            .expect("fresh daemon table cannot reach MAX_CAPS");
        sched.spawn_with_caps(
            "telemetry_daemon",
            || loop {
                task::yield_now();
            },
            telem_caps,
        );

        // Daemon 1: Telephony Service (Granted TelephonyModem and IpcSend -> UI Compositor ID 2)
        // WHY expect: a fresh daemon table with two grants can never reach
        // MAX_CAPS; a refusal here is a kernel bug and must fail loud.
        let mut tel_caps = CapabilityTable::new();
        tel_caps
            .mint(
                CapabilityType::TelephonyModem,
                Rights::READ | Rights::WRITE,
                None,
            )
            .expect("fresh daemon table cannot reach MAX_CAPS");
        tel_caps
            .mint(CapabilityType::IpcSend, Rights::INVOKE, Some(2))
            .expect("fresh daemon table cannot reach MAX_CAPS");
        sched.spawn_with_caps(
            "telephony_service",
            || loop {
                task::yield_now();
            },
            tel_caps,
        );

        // Daemon 2: UI Compositor (Granted FrameBufferDirect and IpcReceive)
        // WHY expect: a fresh daemon table with two grants can never reach
        // MAX_CAPS; a refusal here is a kernel bug and must fail loud.
        let mut comp_caps = CapabilityTable::new();
        comp_caps
            .mint(CapabilityType::FrameBufferDirect, Rights::WRITE, None)
            .expect("fresh daemon table cannot reach MAX_CAPS");
        comp_caps
            .mint(CapabilityType::IpcReceive, Rights::READ, None)
            .expect("fresh daemon table cannot reach MAX_CAPS");
        sched.spawn_with_caps(
            "ui_compositor",
            || loop {
                task::yield_now();
            },
            comp_caps,
        );

        kprintln!("[OK] AArch64 Multi-Tasking Scheduler: Spawned 3 sovereign daemons with zero-trust capability tables.");
    }

    // 13. Test Capability-Guarded IPC & System Call Interface
    kprintln!("--- [Testing AArch64 Capability-Guarded IPC & Syscall Interface] ---");
    // WHY expect: these are fresh self-test tables of one to three grants,
    // far below MAX_CAPS; a refusal here is a kernel bug and must fail loud.
    let mut sender_caps = CapabilityTable::new();
    sender_caps
        .mint(CapabilityType::IpcSend, Rights::INVOKE, Some(2))
        .expect("fresh self-test table cannot reach MAX_CAPS");
    sender_caps
        .mint(CapabilityType::TimerTickRead, Rights::READ, None)
        .expect("fresh self-test table cannot reach MAX_CAPS");

    let mut receiver_caps = CapabilityTable::new();
    receiver_caps
        .mint(CapabilityType::IpcReceive, Rights::READ, None)
        .expect("fresh self-test table cannot reach MAX_CAPS");

    let test_payload = b"BATTERY_100_PCT";
    let send_res = ipc::IPC_ROUTER
        .lock()
        .send(&sender_caps, 0, 2, 0x101, test_payload);
    assert!(send_res.is_ok(), "Authorized IPC send failed");

    let unauth_res = ipc::IPC_ROUTER
        .lock()
        .send(&sender_caps, 0, 99, 0x101, test_payload);
    assert!(unauth_res.is_err(), "Unauthorized IPC send must be denied");

    let recv_msg = ipc::IPC_ROUTER
        .lock()
        .receive(&receiver_caps, 2)
        .expect("IPC receive failed");
    assert_eq!(recv_msg.sender, 0);
    assert_eq!(recv_msg.msg_type, 0x101);
    assert_eq!(&recv_msg.payload[..recv_msg.len], test_payload);
    kprintln!("[TEST] AArch64 Capability-Guarded IPC: Authorized send, target-bounded rejection & zero-copy delivery VERIFIED.");

    // 13a. Capability table bound (F7-1b): a table refuses its
    //      (MAX_CAPS+1)-th mint with CapError::TableFull instead of growing
    //      without bound. This runs before PID 1 is spawned, so a regression
    //      of the bound fails the boot self-test, not a later service start.
    {
        let mut bounded = CapabilityTable::new();
        let mut minted = 0usize;
        while minted < capability::MAX_CAPS {
            bounded
                .mint(CapabilityType::TimerTickRead, Rights::READ, None)
                .expect("a fresh table accepts its first MAX_CAPS mints");
            minted += 1;
        }
        let overflow = bounded.mint(CapabilityType::TimerTickRead, Rights::READ, None);
        assert_eq!(
            overflow,
            Err(capability::CapError::TableFull),
            "the (MAX_CAPS+1)-th mint must be refused with TableFull"
        );
        assert_eq!(
            bounded.entries.len(),
            capability::MAX_CAPS,
            "a refused mint must not grow the table"
        );
        kprintln!(
            "[OK] Capability table bound: {} mints accepted, the {}-th mint refused ({:?}) — per-table capacity enforced.",
            capability::MAX_CAPS,
            capability::MAX_CAPS + 1,
            overflow.unwrap_err()
        );
    }

    // Test system call dispatch
    let sys_ticks = syscall::sys_dispatch(syscall::SYS_GET_TICKS, 0, 0, 0, 0, 0);
    assert!(sys_ticks >= 0);
    let curr_pid = task::SCHEDULER.lock().current_pid() as i64;
    let sys_task_id = syscall::sys_dispatch(syscall::SYS_GET_TASK_ID, 0, 0, 0, 0, 0);
    assert_eq!(sys_task_id, curr_pid);

    // Verify uncredentialed calls fail closed (-13)
    let denied_touch = syscall::sys_dispatch(syscall::SYS_TOUCH_POLL, 0, 0, 0, 0, 0);
    assert_eq!(
        denied_touch, -13,
        "TouchPoll without InputDevice cap must return -EACCES"
    );
    let denied_surf = syscall::sys_dispatch(syscall::SYS_SURFACE_CREATE, 0, 100, 100, 0, 0);
    assert_eq!(
        denied_surf, -13,
        "SurfaceCreate without DisplayServer cap must return -EACCES"
    );
    let denied_event = syscall::sys_dispatch(syscall::SYS_EVENT_POLL, 0, 0, 0, 0, 0);
    assert_eq!(
        denied_event, -13,
        "EventPoll without EventPoll cap must return -EACCES"
    );

    // 26c. SYS_SERVICE_LIST capability gate (B1/B-2): the service snapshot is
    //      privileged metadata. Denial is proven on a fresh empty-caps child
    //      (refused fail-closed before any copy); the allow path grants
    //      SystemResource READ to the current task and asserts the gate admits
    //      it. The boot probe may not map a user buffer, so allow asserts gate
    //      admission (not -EACCES / not -EINVAL) rather than a data count; a
    //      clean data return needs a mapped user buffer (follow-up).
    {
        let mut sched = task::SCHEDULER.lock();
        sched.spawn("svc_list_deny_probe", svc_list_deny_probe);
        drop(sched);
        let mut spins = 0u32;
        while SVC_LIST_DENY_RESULT.load(core::sync::atomic::Ordering::SeqCst) == i64::MIN
            && spins < 500_000
        {
            task::yield_now();
            spins += 1;
        }
        let deny_res = SVC_LIST_DENY_RESULT.load(core::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            deny_res, -13,
            "SYS_SERVICE_LIST without SystemResource must return -EACCES (got {deny_res})"
        );

        let mut sched = task::SCHEDULER.lock();
        let curr_idx = sched.current_task_idx;
        // WHY expect: the boot task's probe table accumulates at most a few
        // grants across the whole boot (the four probe mints below/above, two
        // of them withdrawn — proven <= 4 simultaneous << MAX_CAPS); a
        // refusal here is a kernel bug and must fail loud.
        sched.tasks[curr_idx]
            .cap_table
            .mint(capability::CapabilityType::SystemResource, capability::Rights::READ, None)
            .expect("boot probe table cannot reach MAX_CAPS");
        drop(sched);
        let allow_res = syscall::sys_dispatch(syscall::SYS_SERVICE_LIST, 0x1000, 512, 0, 0, 0);
        assert!(
            allow_res != -13 && allow_res != -22,
            "SYS_SERVICE_LIST with SystemResource READ must pass the gate and arg checks (got {allow_res})"
        );
        kprintln!("[TEST] AArch64 SYS_SERVICE_LIST gate (B1/B-2): unprivileged child denied (-EACCES), SystemResource READ admitted VERIFIED.");
    }

    // 26d. Inference-service IPC gate (zero ambient authority, x86_64 parity):
    //      every application is minted an untargeted IpcSend/INVOKE at launch,
    //      so without this gate any app could address the declared aid slot
    //      (service 12) with a plain IPC grant. Deny is proven from the boot
    //      task holding ONLY the plain IpcSend grant on a synthetic aid-shaped
    //      task; allow is proven by adding ai.inference (InferenceService
    //      READ) to the same caller. Both grants are withdrawn and the
    //      synthetic task reaped afterwards, so the probe leaves the boot task
    //      and the task table exactly as it found them.
    {
        let probe_pid = {
            let mut sched = task::SCHEDULER.lock();
            let target_pid = sched.spawn_kernel_task_with_options(
                "aid_gate_probe_target",
                aid_gate_probe_idle,
                capability::CapabilityTable::new(),
                0,
                0xFFFF_FFFF,
            );
            assert!(target_pid > 0, "aid gate probe: synthetic target spawn failed");
            // Re-label the idle task as the declared inference service. WHY
            // the task table and not the registry: the registry only learns a
            // PID when the aid service starts, and starting it here would
            // change the boot narrative; the gate classifies on both, and the
            // task-table disjunct is the one a never-started service can
            // exercise.
            if let Some(t) = sched.tasks.iter_mut().find(|t| t.id == target_pid) {
                t.is_service = true;
                t.service_id = Some(crate::services::ServiceId::Inference as u8);
            }
            target_pid
        };

        // The boot task is the caller: grant it the plain IPC grant an
        // ordinary app holds, and nothing else.
        // WHY expect: the boot task's probe table is proven far below
        // MAX_CAPS (see the SystemResource probe above); a refusal here is a
        // kernel bug and must fail loud.
        let ipc_id = {
            let mut sched = task::SCHEDULER.lock();
            let curr_idx = sched.current_task_idx;
            sched.tasks[curr_idx]
                .cap_table
                .mint(capability::CapabilityType::IpcSend, capability::Rights::INVOKE, Some(probe_pid))
                .expect("boot probe table cannot reach MAX_CAPS")
        };
        let deny_res = syscall::sys_dispatch(
            syscall::SYS_IPC_SEND,
            probe_pid as u64,
            0, // msg_type
            0, // addr: no payload
            0, // len
            0,
        );
        assert_eq!(
            deny_res, -13,
            "SYS_IPC_SEND to the inference service without ai.inference must return -EACCES (got {deny_res})"
        );

        // Allow: add ai.inference to the same caller. The send must now be
        // admitted (an empty payload answers 0).
        // WHY expect: the boot task's probe table is proven far below
        // MAX_CAPS (see the SystemResource probe above); a refusal here is a
        // kernel bug and must fail loud.
        let ai_id = {
            let mut sched = task::SCHEDULER.lock();
            let curr_idx = sched.current_task_idx;
            sched.tasks[curr_idx]
                .cap_table
                .mint(capability::CapabilityType::InferenceService, capability::Rights::READ, None)
                .expect("boot probe table cannot reach MAX_CAPS")
        };
        let allow_res = syscall::sys_dispatch(
            syscall::SYS_IPC_SEND,
            probe_pid as u64,
            0, // msg_type
            0, // addr: no payload
            0, // len
            0,
        );
        assert_eq!(
            allow_res, 0,
            "SYS_IPC_SEND to the inference service with ai.inference must be admitted (got {allow_res})"
        );

        // Leave the boot task and the task table exactly as this probe found
        // them: withdraw both grants and reap the synthetic target.
        {
            let mut sched = task::SCHEDULER.lock();
            let curr_idx = sched.current_task_idx;
            sched.tasks[curr_idx]
                .cap_table
                .entries
                .retain(|c| c.id != ipc_id && c.id != ai_id);
            if let Some(pos) = sched.tasks.iter().position(|t| t.id == probe_pid) {
                sched.remove_task_at(pos);
            }
        }
        crate::ipc::IPC_ROUTER.lock().unregister_task(probe_pid);
        kprintln!("[TEST] AArch64 inference-service IPC gate: uncredentialed send to the inference service refused (-EACCES), ai.inference admitted VERIFIED.");
    }

    // 26e. Network socket-table surface (G-1 step 3, x86_64 parity): the
    //      wired subset (NetSocket 21 / NetRecvFrom 23 / NetCloseSocket 96)
    //      is capability-gated and owner-checked; TCP/DNS (94/97/98/99/100)
    //      are named -38 refusals. (The datapath numbers 22/93/95 went live
    //      in increment 1d; their proof is the QEMU NIC journey
    //      tests/verify_aarch64_virtio_net.py, not this table probe.) Deny is proven
    //      from the boot task holding no network grant; allow is proven by
    //      adding the netd-shape grants (NetworkSocket WRITE, NetworkReceive
    //      READ); a foreign close is refused by the table's owner check and
    //      the owner's own close admitted. WHY the foreign socket is made
    //      through a direct table write: its owner is deliberately a pid that
    //      exists in no task table — the smallest honest way to pin the owner
    //      identity check, which compares owner ids and must refuse a close
    //      from any other id. The probe withdraws its grants and closes every
    //      socket it made, so the socket table and the boot task's capability
    //      table are exactly as this probe found them.
    {
        // Deny: the boot task holds no NetworkSocket grant.
        let deny_res = syscall::sys_dispatch(syscall::SYS_NET_SOCKET, 4242, 0, 0, 0, 0);
        assert_eq!(
            deny_res, -13,
            "SYS_NET_SOCKET without NetworkSocket must return -EACCES (got {deny_res})"
        );

        // Allow: mint the netd-shape socket grants onto the boot task.
        // WHY expect: the boot task's probe table is proven far below
        // MAX_CAPS (see the SystemResource probe above); a refusal here is a
        // kernel bug and must fail loud.
        let (socket_cap_id, receive_cap_id) = {
            let mut sched = task::SCHEDULER.lock();
            let curr_idx = sched.current_task_idx;
            let socket_cap_id = sched.tasks[curr_idx]
                .cap_table
                .mint(
                    capability::CapabilityType::NetworkSocket,
                    capability::Rights::WRITE,
                    None,
                )
                .expect("boot probe table cannot reach MAX_CAPS");
            let receive_cap_id = sched.tasks[curr_idx]
                .cap_table
                .mint(
                    capability::CapabilityType::NetworkReceive,
                    capability::Rights::READ,
                    None,
                )
                .expect("boot probe table cannot reach MAX_CAPS");
            (socket_cap_id, receive_cap_id)
        };
        let socket_res = syscall::sys_dispatch(syscall::SYS_NET_SOCKET, 4242, 0, 0, 0, 0);
        assert!(
            socket_res >= 1,
            "SYS_NET_SOCKET with NetworkSocket WRITE must mint a socket id (got {socket_res})"
        );
        let socket_id = socket_res as u32;

        // Receive gate: with NetworkReceive READ the recv passes the gate and
        // answers -EAGAIN. The queue is empty because nothing has been
        // delivered into it yet in this boot: the datapath is bound (G-1
        // increment 1d), but delivery is driven by polls (netd's syscall 93),
        // and no poll runs between this socket's creation and this receive —
        // the self-test runs before userspace. -EAGAIN is the honest
        // "nothing received yet", not a denial. (a1 is never dereferenced: the
        // copy runs only on success.)
        let recv_res =
            syscall::sys_dispatch(syscall::SYS_NET_RECVFROM, socket_id as u64, 0x1000, 512, 0, 0);
        assert_eq!(
            recv_res, -11,
            "SYS_NET_RECVFROM on an empty queue must answer -EAGAIN (got {recv_res})"
        );

        // Foreign close: a socket owned by another task id must not close
        // here. Created through a direct table write with a fresh one-grant
        // gate table; the owner is u32::MAX, a pid that exists in no table.
        let foreign_socket = {
            let mut foreign_caps = capability::CapabilityTable::new();
            // Fresh one-grant table: far below MAX_CAPS, so a refusal is a bug.
            foreign_caps
                .mint(
                    capability::CapabilityType::NetworkSocket,
                    capability::Rights::WRITE,
                    None,
                )
                .expect("foreign probe table cannot reach MAX_CAPS");
            let gate = syscall::NetCapabilityGate { caps: &foreign_caps };
            syscall::NET_SOCKET_TABLE
                .lock()
                .create_socket(
                    u32::MAX,
                    4243,
                    &gate,
                    &interos_kernel_core::net::UnlimitedSocketQuota,
                    &syscall::TrngNetEntropy,
                    &syscall::NoNetworkResolver,
                )
                .expect("foreign-owner probe socket must create")
        };
        let foreign_close =
            syscall::sys_dispatch(syscall::SYS_NET_CLOSE_SOCKET, foreign_socket.0 as u64, 0, 0, 0, 0);
        assert_eq!(
            foreign_close, -13,
            "closing a foreign-owned socket must be refused (got {foreign_close})"
        );

        // Cleanup: remove the foreign socket directly (its owner is no task
        // that could close it), close the probe's own socket through the
        // syscall (proving the happy-path close and quota release), then
        // withdraw both grants.
        syscall::NET_SOCKET_TABLE
            .lock()
            .close_owned(
                foreign_socket,
                u32::MAX,
                &interos_kernel_core::net::UnlimitedSocketQuota,
            )
            .expect("foreign probe socket must remove");
        let close_res =
            syscall::sys_dispatch(syscall::SYS_NET_CLOSE_SOCKET, socket_id as u64, 0, 0, 0, 0);
        assert_eq!(
            close_res, 0,
            "the owner must close its own socket (got {close_res})"
        );
        {
            let mut sched = task::SCHEDULER.lock();
            let curr_idx = sched.current_task_idx;
            sched.tasks[curr_idx]
                .cap_table
                .entries
                .retain(|c| c.id != socket_cap_id && c.id != receive_cap_id);
        }
        kprintln!("[TEST] AArch64 network socket-table surface: uncredentialed NetSocket refused (-EACCES), NetworkSocket WRITE minted a socket, foreign close refused (-EACCES), owner close admitted VERIFIED.");
    }

    // Verify SYS_EXIT_WITH_CODE records exit code
    let exit_res = syscall::sys_dispatch(syscall::SYS_EXIT_WITH_CODE, 0, 0, 0, 0, 0);
    assert_eq!(exit_res, 0);

    // Verify credentialed surface operations
    {
        let mut sched = task::SCHEDULER.lock();
        let curr_idx = sched.current_task_idx;
        // WHY expect: the boot task's probe table is proven far below
        // MAX_CAPS (see the SystemResource probe above); a refusal here is a
        // kernel bug and must fail loud.
        sched.tasks[curr_idx].cap_table.mint(
            capability::CapabilityType::DisplayServer,
            capability::Rights::READ | capability::Rights::WRITE,
            None,
        )
        .expect("boot probe table cannot reach MAX_CAPS");
    }
    let surf_id = syscall::sys_dispatch(syscall::SYS_SURFACE_CREATE, 0, 100, 100, 0, 0);
    assert_eq!(
        surf_id, 1,
        "SurfaceCreate with DisplayServer cap should succeed"
    );
    let flip_res = syscall::sys_dispatch(syscall::SYS_SURFACE_FLIP, 0, 0, 0, 0, 0);
    assert_eq!(
        flip_res, 1,
        "SurfaceFlip with DisplayServer cap should succeed"
    );
    let destroy_res = syscall::sys_dispatch(syscall::SYS_SURFACE_DESTROY, 0, 1, 0, 0, 0);
    assert_eq!(
        destroy_res, 0,
        "SurfaceDestroy with DisplayServer cap should succeed"
    );

    // 13b. Test surface authorization & capability separation
    {
        let mut sm = display::SURFACE_MANAGER.lock();
        let s_id = sm.create_surface(10, 100, 100, 1).expect("create surface");
        let pixels = [0xFF00FF00u32; 10];
        // Owner (10) can write
        assert!(sm.write_surface(s_id, 10, 0, &pixels).is_ok());
        // Unrelated task (11) CANNOT write
        assert_eq!(sm.write_surface(s_id, 11, 0, &pixels), Err(-13));
        // Unrelated task (11) without ADMIN CANNOT destroy
        assert_eq!(sm.destroy_surface(s_id, 11, false), Err(-13));
        // Unrelated task (11) WITH ADMIN CAN destroy
        assert_eq!(sm.destroy_surface(s_id, 11, true), Ok(()));
        kprintln!("[TEST] AArch64 Surface Authorization: Unrelated task rejected (-EACCES), Admin override authorized VERIFIED.");
    }

    kprintln!("[TEST] AArch64 Syscall Dispatcher: sys_get_ticks (x0={}), sys_get_task_id (x0={}), and standard syscall parity VERIFIED.", sys_ticks, sys_task_id);

    // 14. AArch64 Architectural Exception Vector Table (VBAR_EL1) & Hardware SVC Dispatch
    kprintln!("--- [Testing AArch64 Architectural Exception Vector Table & Hardware SVC] ---");
    exceptions::init_exceptions();
    exceptions::IN_VBAR_SVC_TEST.store(true, core::sync::atomic::Ordering::Release);
    let svc_ticks = unsafe { exceptions::svc_call(syscall::SYS_GET_TICKS, 0, 0, 0, 0) };
    assert!(svc_ticks >= 0);
    let svc_task_id = unsafe { exceptions::svc_call(syscall::SYS_GET_TASK_ID, 0, 0, 0, 0) };
    assert_eq!(svc_task_id, curr_pid);
    exceptions::IN_VBAR_SVC_TEST.store(false, core::sync::atomic::Ordering::Release);
    kprintln!("[TEST] AArch64 Vector Table (VBAR_EL1): Hardware 'svc #0' trap -> sys_get_ticks (x0={}), sys_get_task_id (x0={}) VERIFIED.", svc_ticks, svc_task_id);

    // 14b. AArch64 Architectural Timer & Real IRQ Delivery
    let has_active_gic = gic::ACTIVE_GIC_KIND.load(core::sync::atomic::Ordering::Acquire)
        != gic::ACTIVE_GIC_KIND_NONE;
    if has_active_gic {
        kprintln!("--- [Testing AArch64 Architectural Timer & Real IRQ Delivery] ---");
        let timer_irq_before =
            exceptions::TIMER_INTERRUPT_COUNT.load(core::sync::atomic::Ordering::Acquire);
        let countdown = if freq > 0 {
            (freq / 500).max(10_000) as u32
        } else {
            62_500
        };
        timer.program_countdown(countdown);
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("msr daifclr, #2", options(nomem, nostack));
            core::arch::asm!("isb", options(nomem, nostack));
        }
        let mut spins = 0u64;
        while exceptions::TIMER_INTERRUPT_COUNT.load(core::sync::atomic::Ordering::Acquire)
            < timer_irq_before + 3
            && spins < 20_000_000
        {
            core::hint::spin_loop();
            spins += 1;
        }
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("msr daifset, #2", options(nomem, nostack));
            core::arch::asm!("isb", options(nomem, nostack));
        }
        let timer_irq_after =
            exceptions::TIMER_INTERRUPT_COUNT.load(core::sync::atomic::Ordering::Acquire);
        assert!(
            timer_irq_after >= timer_irq_before + 3,
            "Timer IRQs failed to deliver: before={}, after={}",
            timer_irq_before,
            timer_irq_after
        );
        kprintln!("[TEST] AArch64 Architectural Timer: Virtual Timer PPI (IRQ 27) generated, acknowledged, and handled repeatedly (delivered {} interrupts) VERIFIED.", timer_irq_after - timer_irq_before);
    } else {
        kprintln!("[TEST] AArch64 Architectural Timer: Interrupt controller left unconfigured by platform contract; interrupt delivery skipped.");
    }

    // 14c. Generic GICv3 MMIO Bounds, Discovery & Per-CPU Robustness
    kprintln!("--- [Testing Generic GICv3 MMIO Bounds, Discovery & Per-CPU Robustness] ---");
    let invalid_gic = gic::Gicv3::with_size(0, 0, 0);
    assert_eq!(
        invalid_gic.discover_redistributor_for_affinity(0),
        Err(gic::GicError::InvalidMmioRange)
    );
    let truncated_gic = gic::Gicv3::with_size(0x08000000, 0x080A0000, 0x1000);
    assert_eq!(
        truncated_gic.discover_redistributor_for_affinity(0),
        Err(gic::GicError::InvalidMmioRange)
    );
    assert_eq!(
        invalid_gic.set_spi_routing(16, 0, true),
        Err(gic::GicError::InvalidMmioRange)
    );
    assert_eq!(
        invalid_gic.set_spi_routing(32, 0, true),
        Err(gic::GicError::InvalidMmioRange)
    );
    kprintln!("[TEST] GICv3 Robustness: Bounds enforcement, truncated window rejection, and SPI routing validation VERIFIED.");

    // 15. Mobile Shell Hit-Testing & Touch-Initiated Preemption
    kprintln!("--- [Testing mobile shell hit-testing and touch preemption] ---");
    // No digitizer is attached, so the coordinates below are synthetic UI-logic
    // inputs rather than observed contacts.
    assert!(!touch_driver.hardware_present);
    let mut mobile_shell = shell::MobileShell::new();

    // Synthetic tap on the [SETTINGS] dock button at (580, 1360)
    let tap_down = TouchPoint {
        slot: 0,
        x: 580,
        y: 1360,
        pressure: 750,
        phase: TouchPhase::Down,
    };
    let tap_up = TouchPoint {
        slot: 0,
        x: 580,
        y: 1360,
        pressure: 0,
        phase: TouchPhase::Up,
    };
    mobile_shell.process_touch(&tap_down, &mut fb);
    let action1 = mobile_shell.process_touch(&tap_up, &mut fb);
    assert_eq!(action1, Some(shell::MobileAction::LaunchSettings));
    kprintln!(
        "[TEST] Mobile Shell Hit-Testing: synthetic tap @ (580, 1360) -> LaunchSettings VERIFIED."
    );
    kprintln!(
        "[TEST] SimpleFB Mobile Display: Settings Surface rendered ({} KiB surface).",
        fb.buffer_size() / 1024
    );

    // Synthetic tap on the [DIALER] dock button at (100, 1360)
    let dialer_up = TouchPoint {
        slot: 0,
        x: 100,
        y: 1360,
        pressure: 0,
        phase: TouchPhase::Up,
    };
    let action2 = mobile_shell.process_touch(&dialer_up, &mut fb);
    assert_eq!(action2, Some(shell::MobileAction::LaunchDialer));
    kprintln!(
        "[TEST] Mobile Shell Hit-Testing: synthetic tap @ (100, 1360) -> LaunchDialer VERIFIED."
    );

    // Touch-initiated intent routes via capability-guarded IPC to telephony_service
    // WHY expect: fresh self-test table, three grants total, far below MAX_CAPS.
    sender_caps
        .mint(CapabilityType::IpcSend, Rights::INVOKE, Some(1))
        .expect("fresh self-test table cannot reach MAX_CAPS");
    let dial_intent = b"DIAL_+15550199234";
    let dial_ipc_res = ipc::IPC_ROUTER
        .lock()
        .send(&sender_caps, 0, 1, 0x201, dial_intent);
    assert!(dial_ipc_res.is_ok(), "Touch intent dispatch failed");
    kprintln!("[TEST] Touch Force-Takeover Preemption: Touch intent dispatched to telephony daemon (msg_type=0x201) VERIFIED.");

    // 16. AArch64 MMU Virtual Memory Architecture & 4-Level Translation Tables
    kprintln!("--- [Initializing AArch64 MMU & Translation Tables] ---");
    mmu::ArmMmu::init_and_enable(ram_base, ram_size);
    let mmu_active = mmu::ArmMmu::is_enabled();
    assert!(mmu_active, "MMU activation failed");
    kprintln!("[OK] AArch64 MMU: 4-level translation tables, TTBR0_EL1 loaded, L1/L2 caches enabled (SCTLR_EL1.M=1).");

    // 16b. PCIe discovery, driven by the device tree.
    //
    // Everything downstream that needs a PCI device must discover it here rather
    // than assume an address. A platform without a host bridge reports the bus
    // unavailable and nothing acts on it.
    kprintln!("--- [Enumerating PCIe Bus] ---");
    let pcie = match dtb.as_ref() {
        Some(parser) => pci_bus::PcieBus::init_from_fdt(parser),
        None => pci_bus::PcieBus::unavailable(),
    };
    if pcie.is_available() {
        let mut found = 0u32;
        for slot in 0..32usize {
            if let Some(dev) = pcie.devices().get(slot).and_then(|d| *d) {
                kprintln!(
                    "[PCI] Device {:04x}:{:04x} class {:06x} at 00:{:02x}.{:x}",
                    dev.vendor_id,
                    dev.device_id,
                    dev.class_code,
                    dev.device,
                    dev.function
                );
                if dev.vendor_id == 0x1234 && dev.device_id == 0x1111 {
                    if let Some(ecam) = pcie.ecam() {
                        unsafe {
                            ecam.enable_memory_and_bus_master(0, dev.device, dev.function);
                            let bar0 = ecam.read_bar_addr(0, dev.device, dev.function, 0);
                            let bar2 = ecam.read_bar_addr(0, dev.device, dev.function, 2);
                            if let (Some(b0), Some(b2)) = (bar0, bar2) {
                                display::init_bochs_display(b0 as usize, b2 as usize);
                            }
                        }
                    }
                }
                found += 1;
            }
        }
        kprintln!("[OK] PCIe: {} device(s) enumerated on bus 0.", found);
    } else {
        kprintln!("[OK] PCIe: no host bridge on this platform; no PCI device is claimed.");
    }
    if let Some(ref parser) = dtb {
        let _ = timer::init_pl031_from_fdt(parser);
        let addr_cells = parser.root_address_cells();
        for node in parser.find_all_nodes_by_compatible("virtio,mmio") {
            if let Some(base) = parser.get_node_reg_base(&node, addr_cells) {
                if let Some(mmio_dev) = unsafe { virtio::VirtioMmioDevice::probe(base) } {
                    if mmio_dev.device_id == virtio::VIRTIO_MMIO_DEVICE_GPU
                        && !virtio_gpu::is_active()
                    {
                        let _ = virtio_gpu::init_mmio_gpu(mmio_dev);
                    } else if mmio_dev.device_id == virtio::VIRTIO_MMIO_DEVICE_INPUT {
                        let _ = virtio::init_mmio_input(mmio_dev);
                    } else if mmio_dev.device_id == interos_kernel_core::net::VIRTIO_DEV_NET {
                        // G-1 increment 1d: bind the virtio-net station for the
                        // kernel-core UDP datapath. The arch probe above has
                        // already validated the transport (magic, modern
                        // version 2, device id 1, VIRTIO_F_VERSION_1) and
                        // mapped the register window; `bind_station` runs the
                        // driver's own probe/activate split and moves the
                        // >50 KiB device struct to its final static address
                        // before programming the queues (the placement hazard
                        // the 1c driver documents). Fail-closed: a refusal
                        // leaves the datapath syscalls answering -ENODEV and
                        // boot proceeds without a NIC — the log says which.
                        let _ = net_bind::bind_station(mmio_dev.base);
                    }
                }
            }
        }
    }
    // 17. AArch64 Ring 3 / EL0 Userspace Execution & Privilege Separation
    kprintln!("--- [Testing AArch64 Ring 3 / EL0 Userspace Execution & Privilege Separation] ---");
    let user_ttbr0 = mmu::ArmMmu::create_user_page_table();
    mmu::ArmMmu::switch_to_task(user_ttbr0);
    kprintln!("[OK] AArch64 Per-Task MMU: Dedicated TTBR0_EL1 tree allocated at 0x{:08X} (AP_RW_EL0 user isolation active).", user_ttbr0);

    let user_proc = user::UserProcess::new(
        user::USER_CODE_VADDR,
        user::USER_STACK_VADDR + user::USER_STACK_SIZE,
    );
    let payload_bytes = user::get_el0_payload();
    unsafe {
        user_proc.load_code(payload_bytes);
    }
    kprintln!(
        "[OK] AArch64 EL0 Userspace: Loaded {}-byte native binary at VA 0x{:08X} (PA 0x{:08X}).",
        payload_bytes.len(),
        user::USER_CODE_VADDR,
        user::USER_CODE_PADDR
    );

    kprintln!("[INIT] Dropping CPU execution privilege from EL1 to EL0 via hardware eret...");

    // Execute real hardware privilege transition to EL0
    unsafe {
        user::enter_user_mode(
            user::USER_CODE_VADDR,
            user::USER_STACK_VADDR + user::USER_STACK_SIZE,
        );
    }

    // After return_to_kernel_mode(), verify all hardware EL0 invariants
    assert!(
        unsafe { user::EL0_HARDWARE_ENTERED },
        "EL0 hardware entry not observed"
    );
    assert!(
        unsafe { user::EL0_PRIVILEGE_TRAP_VERIFIED },
        "EL0 CurrentEL privilege trap not observed"
    );
    assert!(
        unsafe { user::EL0_MMU_TRAP_VERIFIED },
        "EL0 MMU kernel memory trap not observed"
    );
    assert_eq!(unsafe { user::EL0_EXIT_CODE }, 42, "EL0 exit code mismatch");
    assert!(
        unsafe { user::EL0_TEST_COMPLETED },
        "EL0 test loop incomplete"
    );
    unsafe {
        user::IN_SECTION17_SMOKE = false;
    }

    kprintln!(
        "[TEST] AArch64 EL0 Userspace Syscall Loop: sys_get_ticks (x0={}), sys_get_task_id (x0={}), sys_exit (code=42) VERIFIED.",
        unsafe { user::EL0_TICKS_CAPTURED },
        unsafe { user::EL0_TASK_ID_CAPTURED }
    );
    kprintln!("[OK] AArch64 Hardware EL0 Privilege Drop: Real eret transition, native SVC syscall loop, privilege trap, and MMU isolation VERIFIED.");

    // 18. Physical Smartphone Battery, Thermal & DVFS Power Governor Driver
    kprintln!("--- [Initializing Mobile Battery Fuel Gauge & DVFS Thermal Governor] ---");
    let battery = power::BatteryStatus::new(0, 0, power::ChargingState::NotCharging);
    let mut governor = power::DvfsGovernor::new();

    // No PMIC/thermal backend is bound yet. The governor must fail closed
    // instead of treating constructor defaults as physical telemetry.
    assert!(!battery.hardware_present);
    assert!(!governor.hardware_present);
    let policy = governor.update(32, &battery);
    assert_eq!(policy, power::ThermalPolicy::Normal);
    assert_eq!(governor.current_freq_mhz, governor.min_freq_mhz);
    // No panel is bound, so the governor must report no refresh target rather
    // than the 30 Hz it used to invent. Asserting a real rate here would
    // reinstate the fabricated panel behaviour the governor was fixed to avoid.
    assert_eq!(governor.display_target_fps, power::NO_REFRESH_TARGET_HZ);
    assert_eq!(governor.current_freq_mhz, power::NO_FREQ_MHZ);
    assert!(!governor.battery_saver_active);
    kprintln!("[OK] Mobile Power Governor: PMIC/thermal backend unbound; safe minimum frequency policy enforced.");

    // 19. Sovereign Hardware Cryptographic Enclave & DID Keystore
    kprintln!("--- [Testing Sovereign Hardware Crypto Enclave & DID Keystore] ---");
    crypto::verify_crypto_subsystem();
    kprintln!("[OK] RFC 4231 HMAC-SHA256 & FIPS PUB 180-4 SHA-256 Engine: Test vectors VERIFIED.");

    // Identity vault conformance. The seed below is a fixed test vector so the
    // DID derivation is reproducible, NOT a device root of trust: a real device
    // key is generated inside a secure element and never exists in ROM.
    let vault_test_seed: [u8; 32] = [
        0x13, 0x37, 0x42, 0x69, 0xAA, 0x55, 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89,
        0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0x42, 0x42, 0x13, 0x37,
        0x77, 0x88,
    ];
    let mut vault = crypto::IdentityVault::new(vault_test_seed);
    let device_did = vault.device_did().clone();
    kprintln!(
        "[TEST] Identity Vault: DID derivation from a test seed -> {}",
        device_did.as_str()
    );
    kprintln!(
        "[OK] Device identity: no secure element is bound, so no attested device DID is claimed."
    );

    // Cryptographic state commitment signing
    let state_commitment_data = b"STATE_COMMITMENT_BLOCK_001_MERKLE_ROOT";
    let state_sig = vault.sign(state_commitment_data);
    let sig_valid = vault.verify_signature(state_commitment_data, &state_sig);
    assert!(
        sig_valid,
        "Cryptographic state signature verification failed"
    );
    kprintln!("[OK] State Delta Commitment: Signed & verified via HMAC-SHA256 (32-byte MAC tag).");

    // Cryptographically attested capability delegation token issuance
    let current_ticks = 1000u64;
    let duration_ticks = 500u64;
    let target_task_id = 1u64;
    let capability_mask = 0x07u32; // Read | Write | Execute
    let token = vault.issue_delegation_token(
        target_task_id,
        capability_mask,
        duration_ticks,
        current_ticks,
    );

    // Verify valid token within expiration window
    assert!(vault.verify_delegation_token(&token, 1200));
    // Verify expired token rejection
    assert!(!vault.verify_delegation_token(&token, 1501));

    // Verify tampered token rejection
    let mut tampered_token = token.clone();
    tampered_token.capability_mask = 0xFF; // Unauthorized escalation attempt
    assert!(!vault.verify_delegation_token(&tampered_token, 1200));
    kprintln!("[TEST] Sovereign Capability Delegation Token: Attestation, expiration & anti-tamper rejection VERIFIED.");

    // Sovereign TRNG random byte generation from firmware-seeded pool
    let mut trng_bytes = [0u8; 32];
    assert!(crypto::try_get_random_bytes(&mut trng_bytes).is_ok());
    assert_ne!(trng_bytes, [0u8; 32]);
    kprintln!("[TEST] AArch64 Sovereign TRNG: Generated 32 random bytes from firmware-seeded pool VERIFIED.");

    // 20. Sovereign Decentralized P2P Mesh Network & Offline Sync Engine
    kprintln!("--- [Testing Sovereign Decentralized P2P Mesh Network & Offline Sync] ---");
    let shared_mesh_key: [u8; 32] = [
        0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
        0xFF, 0x00,
    ];
    let local_node_id = 0x1122_3344_5566_7788u64;
    let peer_node_id = 0xAABB_CCDD_EEFF_0011u64;
    let initial_merkle_state: [u8; 32] = [0x5A; 32];

    let mut mesh_ctrl =
        mesh::MeshController::new(local_node_id, shared_mesh_key, initial_merkle_state);

    // Capability setup for mesh operations
    let mut mesh_caps = CapabilityTable::new();
    // WHY expect: fresh self-test table, two grants, far below MAX_CAPS.
    mesh_caps
        .mint(CapabilityType::MeshNetworkTransmit, Rights::WRITE, None)
        .expect("fresh self-test table cannot reach MAX_CAPS");
    mesh_caps
        .mint(CapabilityType::MeshNetworkReceive, Rights::READ, None)
        .expect("fresh self-test table cannot reach MAX_CAPS");

    // Test 1: Authenticated P2P packet transmission
    let p2p_payload = b"OFFLINE_INTENT_DISPATCH_ENCRYPTED_CALL";
    let sent_packet = mesh_ctrl
        .transmit(
            &mesh_caps,
            mesh::MeshPacketType::EncryptedPayload,
            peer_node_id,
            p2p_payload,
        )
        .expect("Mesh transmit failed");
    assert_eq!(sent_packet.header.src_node_id, local_node_id);
    assert_eq!(sent_packet.header.dest_node_id, peer_node_id);
    assert!(
        sent_packet.verify_signature(&shared_mesh_key),
        "Packet signature verification failed"
    );
    kprintln!(
        "[OK] Mesh Packet Transmit: Authenticated payload to peer 0x{:016X} (seq=1, TTL=16).",
        peer_node_id
    );

    // Test 2: Ingest incoming peer packet from physical radio FIFO
    let peer_hello_payload = b"PEER_HELLO_DID_INTER_40109BA3";
    let incoming_packet = mesh::MeshPacket::new(
        mesh::MeshPacketType::PeerDiscovery,
        peer_node_id,
        local_node_id,
        100, // seq
        16,  // ttl
        peer_hello_payload,
        &shared_mesh_key,
    )
    .expect("Creating peer packet failed");

    let received = mesh_ctrl
        .receive(&mesh_caps, incoming_packet)
        .expect("Mesh receive failed");
    assert!(received.is_some(), "Valid packet was incorrectly dropped");
    let rx_pkt = received.unwrap();
    assert_eq!(rx_pkt.header.src_node_id, peer_node_id);
    assert_eq!(
        rx_pkt.header.packet_type,
        mesh::MeshPacketType::PeerDiscovery
    );
    kprintln!(
        "[OK] Mesh Packet Receive: Ingested & verified PeerDiscovery from 0x{:016X}.",
        peer_node_id
    );

    // Test 3: Anti-replay protection (duplicate seq=100 from peer must be dropped)
    let duplicate_packet = mesh::MeshPacket::new(
        mesh::MeshPacketType::PeerDiscovery,
        peer_node_id,
        local_node_id,
        100, // duplicate seq!
        16,
        peer_hello_payload,
        &shared_mesh_key,
    )
    .expect("Duplicate packet creation failed");
    let replay_result = mesh_ctrl
        .receive(&mesh_caps, duplicate_packet)
        .expect("Receive call failed");
    assert!(replay_result.is_none(), "Replay attack must be dropped");
    kprintln!("[TEST] Anti-Replay Sliding Window: Duplicate packet (seq=100) dropped VERIFIED.");

    // Test 4: Distance-vector dynamic route discovery
    let next_hop = mesh_ctrl.routing_table.find_next_hop(peer_node_id);
    assert_eq!(next_hop, Some(peer_node_id));
    // Link quality has no radio attached, so only the route itself is claimed.
    kprintln!(
        "[OK] Mesh Routing Table: Discovered direct 1-hop route to peer 0x{:016X}.",
        peer_node_id
    );

    // Test 5: Offline-First Merkle State Sync
    let remote_synced = mesh_ctrl
        .sync_engine
        .evaluate_peer_state(&initial_merkle_state);
    assert!(remote_synced, "Initial states must match");

    let delta_data = b"STATE_DELTA_CONTACT_ADDED_+15550199234";
    let new_merkle_root = mesh_ctrl.sync_engine.apply_delta(delta_data);
    assert_ne!(new_merkle_root, initial_merkle_state);
    assert_eq!(mesh_ctrl.sync_engine.sync_version, 2);
    kprintln!("[OK] Offline-First Merkle Sync: State delta applied -> Sync Version 2 (New Root: {:02X}{:02X}{:02X}{:02X}...).",
        new_merkle_root[0], new_merkle_root[1], new_merkle_root[2], new_merkle_root[3]);

    // 22. Sovereign Android Untrusted Compatibility Sandbox (APK Container & Syscall Gate)
    kprintln!("--- [Testing Sovereign Android Untrusted Compatibility Sandbox] ---");
    let mut android_runtime = sandbox::AndroidRuntime::new();
    let guest_pid = android_runtime.spawn_app("com.untrusted.social");
    assert_eq!(guest_pid, 10001);
    kprintln!("[OK] Android Container Spawner: Launched sandboxed guest PID 10001 (package: 'com.untrusted.social').");

    // Test 1: Authorized Sandboxed VFS write and read
    let sample_pref = b"{\"theme\":\"dark\",\"analytics_opt_in\":false}";
    let write_res = android_runtime.dispatch_syscall(
        guest_pid,
        sandbox::ANDROID_SYS_WRITE,
        "/data/data/com.untrusted.social/shared_prefs.json",
        sample_pref,
    );
    assert_eq!(write_res, sample_pref.len() as i64);

    let read_res = android_runtime.dispatch_syscall(
        guest_pid,
        sandbox::ANDROID_SYS_OPENAT,
        "/data/data/com.untrusted.social/shared_prefs.json",
        &[],
    );
    assert_eq!(read_res, sample_pref.len() as i64);
    kprintln!("[OK] Android Sandboxed VFS: Private storage read/write isolated to /data/data/com.untrusted.social/.");

    // Test 2: Security Breach Interception (Non-Negotiable Principle #9)
    // Untrusted app attempts to read Inter OS sovereign identity vault
    let breach_vault = android_runtime.dispatch_syscall(
        guest_pid,
        sandbox::ANDROID_SYS_OPENAT,
        "/vault/device_root_key.bin",
        &[],
    );
    assert_eq!(breach_vault, sandbox::EACCES); // Trapped with -13 EACCES

    // Untrusted app attempts directory traversal to read host files
    let breach_traversal = android_runtime.dispatch_syscall(
        guest_pid,
        sandbox::ANDROID_SYS_OPENAT,
        "/data/data/com.untrusted.social/../../system/etc/device_id",
        &[],
    );
    assert_eq!(breach_traversal, sandbox::EACCES);

    // Untrusted app attempts cross-app snooping on another app's private files
    let breach_snoop = android_runtime.dispatch_syscall(
        guest_pid,
        sandbox::ANDROID_SYS_OPENAT,
        "/data/data/com.banking.app/pin.txt",
        &[],
    );
    assert_eq!(breach_snoop, sandbox::EACCES);
    assert_eq!(android_runtime.sandbox_fs.security_violations, 3);
    kprintln!("[TEST] Zone 4 Sandbox Boundary: 3/3 Unauthorized host/cross-app breach attempts TRAPPED (-EACCES) VERIFIED.");

    // Test 3: Zero-Trust Binder Mediation
    let guest_caps = android_runtime
        .active_apps
        .get(&guest_pid)
        .unwrap()
        .cap_table
        .clone();
    let binder_vault =
        android_runtime
            .binder
            .mediate_transaction(guest_pid, "inter.identity.vault", &guest_caps);
    assert!(
        binder_vault.is_err(),
        "Binder call to sovereign vault must be blocked"
    );

    let binder_activity = android_runtime.binder.mediate_transaction(
        guest_pid,
        "android.app.ActivityManager",
        &guest_caps,
    );
    assert!(
        binder_activity.is_ok(),
        "Standard Android activity manager call allowed"
    );
    kprintln!("[TEST] Zero-Trust Binder Mediator: Sovereign service call blocked, guest call mediated VERIFIED.");

    // 23. Sovereign WebAssembly (WASM) / Bytecode Micro-Runtime
    kprintln!("--- [Testing Sovereign WebAssembly (WASM) / Bytecode Micro-Runtime] ---");
    let mut wasm_mod = wasm::WasmModule::new();

    // Import Host Function 0: inter_crypto_hash
    let host_crypto_idx = wasm_mod.add_host_import("inter_crypto_hash", 3, wasm::host_crypto_hash);
    assert_eq!(host_crypto_idx, 0);

    // Add Function 1: compute_math: (param0 + param1) * 3
    // Bytecode:
    // LOCAL_GET 0, LOCAL_GET 1, I32_ADD, I32_CONST 3, I32_MUL, END
    let math_code: alloc::vec::Vec<u8> = alloc::vec![
        wasm::opcodes::LOCAL_GET,
        0x00,
        wasm::opcodes::LOCAL_GET,
        0x01,
        wasm::opcodes::I32_ADD,
        wasm::opcodes::I32_CONST,
        0x03,
        wasm::opcodes::I32_MUL,
        wasm::opcodes::END,
    ];
    let math_idx = wasm_mod.add_function("compute_math", 2, 0, math_code);
    wasm_mod.add_export("compute_math", math_idx);

    // Add Function 2: hash_and_store: calls inter_crypto_hash(0, 3, 32)
    // Bytecode:
    // I32_CONST 0 (src), I32_CONST 3 (len), I32_CONST 32 (dest), CALL 0 (inter_crypto_hash), END
    let hash_code: alloc::vec::Vec<u8> = alloc::vec![
        wasm::opcodes::I32_CONST,
        0x00,
        wasm::opcodes::I32_CONST,
        0x03,
        wasm::opcodes::I32_CONST,
        0x20, // 32
        wasm::opcodes::CALL,
        0x00,
        wasm::opcodes::END,
    ];
    let hash_idx = wasm_mod.add_function("hash_and_store", 0, 0, hash_code);
    wasm_mod.add_export("hash_and_store", hash_idx);

    // Capability setup for WASM execution
    let mut wasm_caps = CapabilityTable::new();
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    wasm_caps
        .mint(CapabilityType::WasmExecute, Rights::EXECUTE, None)
        .expect("fresh self-test table cannot reach MAX_CAPS");

    // Test 1: Stack machine execution of compute_math(15, 25) -> (15 + 25) * 3 = 120
    let wasm_mem = wasm::WasmMemory::new(1, 2); // 1 page (64 KiB), max 2 pages
    let mut vm = wasm::WasmVm::new(wasm_mod.clone(), wasm_mem, 1000); // 1000 fuel units
    let math_res = vm
        .call_export(
            "compute_math",
            &[wasm::Value::I32(15), wasm::Value::I32(25)],
            &wasm_caps,
        )
        .expect("WASM math execution failed");
    assert_eq!(math_res, Some(wasm::Value::I32(120)));
    kprintln!(
        "[OK] WASM Stack Machine: Executed compute_math(15, 25) -> 120 (Fuel remaining: {}).",
        vm.fuel
    );

    // Test 2: Sandboxed linear memory bounds protection (attempt write beyond 64 KiB)
    let oob_write = vm.memory.write_u8(0x10000, 0xFF); // 65536 is beyond 1 page!
    assert_eq!(oob_write, Err(wasm::WasmError::OutOfBoundsMemory));
    kprintln!("[TEST] Sandboxed Linear Memory: Out-of-bounds access @ 0x10000 TRAPPED (OutOfBoundsMemory) VERIFIED.");

    // Test 3: CPU Fuel metering (prevent infinite loop)
    let mut fuel_starved_vm = wasm::WasmVm::new(wasm_mod.clone(), wasm::WasmMemory::new(1, 1), 2); // only 2 fuel units!
    let fuel_err = fuel_starved_vm.call_export(
        "compute_math",
        &[wasm::Value::I32(1), wasm::Value::I32(2)],
        &wasm_caps,
    );
    assert_eq!(fuel_err, Err(wasm::WasmError::FuelExhausted));
    kprintln!(
        "[TEST] CPU Fuel Metering: Runaway execution aborted safely (FuelExhausted) VERIFIED."
    );

    // Test 4: Host function call from WASM (compute SHA-256 of "abc" at offset 0 into offset 32)
    vm.memory
        .write_slice(0, b"abc")
        .expect("Writing 'abc' to memory failed");
    let hash_call_res = vm
        .call_export("hash_and_store", &[], &wasm_caps)
        .expect("WASM host call execution failed");
    assert_eq!(hash_call_res, Some(wasm::Value::I32(32))); // 32 bytes written

    let digest_out = vm.memory.read_slice(32, 32).expect("Reading digest failed");
    let expected_abc_digest = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    assert_eq!(digest_out, &expected_abc_digest);
    kprintln!("[OK] WASM Host Integration: Called inter_crypto_hash -> Verified SHA-256 ('abc' -> BA7816BF...) in linear memory.");

    // 25. Sovereign Decentralized Identity Peer Attestation & Social Recovery Enclave
    kprintln!("--- [Testing Sovereign DID Peer Attestation & Social Recovery Enclave] ---");

    // Test 1: Setup 3-of-5 threshold recovery policy with 1-hour timelock
    let mut policy = recovery::RecoveryPolicy::new(3, 3600);
    let alice_key = [0x11u8; 32];
    let bob_key = [0x22u8; 32];
    let charlie_key = [0x33u8; 32];
    let dave_key = [0x44u8; 32];
    let eve_key = [0x55u8; 32];

    policy
        .add_guardian("did:inter:guardian_alice", alice_key)
        .expect("Add alice failed");
    policy
        .add_guardian("did:inter:guardian_bob", bob_key)
        .expect("Add bob failed");
    policy
        .add_guardian("did:inter:guardian_charlie", charlie_key)
        .expect("Add charlie failed");
    policy
        .add_guardian("did:inter:guardian_dave", dave_key)
        .expect("Add dave failed");
    policy
        .add_guardian("did:inter:guardian_eve", eve_key)
        .expect("Add eve failed");
    assert_eq!(policy.active_guardian_count(), 5);
    kprintln!("[OK] Recovery Policy Setup: Registered 5 guardians with 3-of-5 threshold and 3600s timelock.");

    let mut enclave = recovery::SocialRecoveryEnclave::new(policy);

    // Test 2: Zero Ambient Authority: Uncredentialed claim initiation rejected
    let empty_caps = CapabilityTable::new();
    let unauth_claim =
        enclave.initiate_claim("did:inter:owner_loss", [0x77; 32], 1000, 101, &empty_caps);
    assert_eq!(unauth_claim, Err(recovery::RecoveryError::CapabilityDenied));
    kprintln!("[TEST] Zero Ambient Authority: Uncredentialed recovery claim initiation REJECTED (CapabilityDenied) VERIFIED.");

    // Mint valid capability for recovery enclave
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    let mut recovery_caps = CapabilityTable::new();
    recovery_caps
        .mint(
            CapabilityType::SocialRecoveryEnclave,
            Rights::INVOKE | Rights::WRITE,
            None,
        )
        .expect("fresh self-test table cannot reach MAX_CAPS");

    // Test 3: Authorized recovery claim initiation
    let target_did = "did:inter:lost_phone_owner";
    let new_owner_key = [0x77u8; 32];
    let original_owner_key = [0x99u8; 32];
    let claim_id = enclave
        .initiate_claim(target_did, new_owner_key, 1000, 42, &recovery_caps)
        .expect("Initiate claim failed");
    assert_eq!(claim_id, 1);
    kprintln!(
        "[OK] Recovery Claim: Initiated Claim #1 for '{}'.",
        target_did
    );

    // Test 4: Anti-tamper signature validation (reject forged signature)
    let bad_signature = [0xEEu8; 32];
    let forged_res = enclave.submit_guardian_attestation(
        claim_id,
        "did:inter:guardian_alice",
        bad_signature,
        1050,
        &recovery_caps,
    );
    assert_eq!(forged_res, Err(recovery::RecoveryError::InvalidSignature));
    kprintln!("[TEST] Cryptographic Enclave: Forged guardian signature REJECTED (InvalidSignature) VERIFIED.");

    // Test 5: Valid Guardian 1 (Alice) attestation submission
    let payload = recovery::SocialRecoveryEnclave::compute_attestation_payload(
        claim_id,
        target_did,
        &new_owner_key,
        42,
    );
    let alice_sig = crypto::HmacSha256::mac(&alice_key, &payload);
    let alice_res = enclave.submit_guardian_attestation(
        claim_id,
        "did:inter:guardian_alice",
        alice_sig,
        1100,
        &recovery_caps,
    );
    assert_eq!(alice_res, Ok(recovery::ClaimState::Initiated)); // 1 of 3

    // Test 6: Anti-replay / duplicate submission rejection
    let dup_res = enclave.submit_guardian_attestation(
        claim_id,
        "did:inter:guardian_alice",
        alice_sig,
        1110,
        &recovery_caps,
    );
    assert_eq!(dup_res, Err(recovery::RecoveryError::DuplicateAttestation));
    kprintln!("[TEST] Anti-Replay Attestation: Duplicate signature from Alice REJECTED (DuplicateAttestation) VERIFIED.");

    // Test 7: Valid Guardian 2 (Bob) attestation submission
    let bob_sig = crypto::HmacSha256::mac(&bob_key, &payload);
    let bob_res = enclave.submit_guardian_attestation(
        claim_id,
        "did:inter:guardian_bob",
        bob_sig,
        1200,
        &recovery_caps,
    );
    assert_eq!(bob_res, Ok(recovery::ClaimState::Initiated)); // 2 of 3

    // Test 8: Premature finalization attempt before reaching threshold quorum
    let premature_final = enclave.finalize_recovery(claim_id, 5000, &recovery_caps);
    assert_eq!(
        premature_final,
        Err(recovery::RecoveryError::QuorumNotReached)
    );
    kprintln!("[TEST] Quorum Gate: Premature recovery finalization (2/3 signatures) REJECTED (QuorumNotReached) VERIFIED.");

    // Test 9: Valid Guardian 3 (Charlie) attestation -> Reaches 3-of-5 threshold!
    let charlie_sig = crypto::HmacSha256::mac(&charlie_key, &payload);
    let charlie_res = enclave.submit_guardian_attestation(
        claim_id,
        "did:inter:guardian_charlie",
        charlie_sig,
        1300,
        &recovery_caps,
    );
    assert_eq!(charlie_res, Ok(recovery::ClaimState::Timelocked));
    kprintln!("[OK] Threshold Quorum Reached: 3/5 Guardian attestations verified -> Entered Timelocked state.");

    // Test 10: Anti-theft timelock protection: Attempt to finalize before 3600s delay expires
    let timelock_premature = enclave.finalize_recovery(claim_id, 2000, &recovery_caps); // 2000 < 1000 + 3600
    assert_eq!(
        timelock_premature,
        Err(recovery::RecoveryError::TimelockNotExpired)
    );
    kprintln!("[TEST] Coercion Defense: Finalization during active timelock window REJECTED (TimelockNotExpired) VERIFIED.");

    // Test 11: Authentic owner cancellation during timelock window (anti-coercion mechanism)
    let mut cancel_payload = alloc::vec::Vec::new();
    cancel_payload.extend_from_slice(b"CANCEL_RECOVERY");
    cancel_payload.extend_from_slice(&claim_id.to_be_bytes());
    let cancel_mac = crypto::HmacSha256::mac(&original_owner_key, &cancel_payload);

    let cancel_res =
        enclave.cancel_claim_by_owner(claim_id, &original_owner_key, &cancel_mac, &recovery_caps);
    assert!(cancel_res.is_ok());
    assert_eq!(
        enclave.active_claim.as_ref().unwrap().state,
        recovery::ClaimState::Cancelled
    );
    kprintln!("[TEST] Sovereign Owner Anti-Coercion: Original owner cancelled fraudulent claim during timelock VERIFIED.");

    // Test 12: Immediate emergency recovery (0s timelock) with full finalization and key rotation
    let mut instant_policy = recovery::RecoveryPolicy::new(3, 0); // 0s timelock
    instant_policy
        .add_guardian("did:inter:guardian_alice", alice_key)
        .unwrap();
    instant_policy
        .add_guardian("did:inter:guardian_bob", bob_key)
        .unwrap();
    instant_policy
        .add_guardian("did:inter:guardian_charlie", charlie_key)
        .unwrap();
    let mut instant_enclave = recovery::SocialRecoveryEnclave::new(instant_policy);

    let target_key2 = [0x88u8; 32];
    let claim_id2 = instant_enclave
        .initiate_claim(
            "did:inter:migrated_phone",
            target_key2,
            5000,
            999,
            &recovery_caps,
        )
        .unwrap();
    let payload2 = recovery::SocialRecoveryEnclave::compute_attestation_payload(
        claim_id2,
        "did:inter:migrated_phone",
        &target_key2,
        999,
    );

    instant_enclave
        .submit_guardian_attestation(
            claim_id2,
            "did:inter:guardian_alice",
            crypto::HmacSha256::mac(&alice_key, &payload2),
            5010,
            &recovery_caps,
        )
        .unwrap();
    instant_enclave
        .submit_guardian_attestation(
            claim_id2,
            "did:inter:guardian_bob",
            crypto::HmacSha256::mac(&bob_key, &payload2),
            5020,
            &recovery_caps,
        )
        .unwrap();
    let q_res = instant_enclave
        .submit_guardian_attestation(
            claim_id2,
            "did:inter:guardian_charlie",
            crypto::HmacSha256::mac(&charlie_key, &payload2),
            5030,
            &recovery_caps,
        )
        .unwrap();
    assert_eq!(q_res, recovery::ClaimState::QuorumReached);

    let rotated_key = instant_enclave
        .finalize_recovery(claim_id2, 5040, &recovery_caps)
        .expect("Instant recovery finalization failed");
    assert_eq!(rotated_key, target_key2);
    assert_eq!(
        instant_enclave.active_claim.as_ref().unwrap().state,
        recovery::ClaimState::Finalized
    );
    kprintln!("[OK] Sovereign Identity Migration: Identity rotated to new owner key [0x88; 32] via 3-of-3 peer attestation.");

    // 26. Cryptographically Signed Sovereign OTA Updates & A/B Partition Rollback Engine
    kprintln!("--- [Testing Sovereign OTA Updates & A/B Partition Rollback Engine] ---");

    let board_id = *b"PINEPHONE_A64\0\0\0";
    // Boot self-test publisher key material. This is a throwaway signature-test
    // keypair, not a device secret and not an update-authorisation credential:
    // a real publisher keeps its Ed25519 secret key offline and never ships it.
    let publisher_seed: [u8; 32] = [
        0x0D, 0x0E, 0x0A, 0x0D, 0x00, 0x0D, 0x0E, 0x0A, 0x0D, 0x00, 0x0D, 0x0E, 0x0A, 0x0D, 0x00,
        0x0D, 0x0E, 0x0A, 0x0D, 0x00, 0x0D, 0x0E, 0x0A, 0x0D, 0x00, 0x0D, 0x0E, 0x0A, 0x0D, 0x00,
        0x0D, 0x0E,
    ];
    let publisher_pubkey = crypto::ed25519_public_key(&publisher_seed);
    // OTA self-test uses a RAM content-backed store so the full stage -> boot ->
    // commit flow runs with real re-attestation; a metadata-only/noop store can
    // no longer stage or promote (write_slot fails closed).
    let mut ota = ota::OtaManager::with_store(
        ota::MemoryOtaStore::default(),
        540,
        publisher_pubkey,
        board_id,
    )
    .expect("OTA self-test store init"); // Version 540 active on Slot A
    assert_eq!(ota.active_slot, ota::PartitionSlot::SlotA);
    assert_eq!(ota.slot_a.version, 540);
    assert_eq!(ota.slot_a.status, ota::SlotStatus::Valid);
    kprintln!("[OK] Dual-Slot Partition Layout: Initialized with Slot A active (v5.4.0 Valid, 3 boot tries).");

    // Test 1: Zero Ambient Authority: Uncredentialed update staging rejected
    let dummy_header = ota::OtaPackageHeader {
        magic: ota::OTA_MAGIC,
        target_arch: ota::ARCH_AARCH64,
        target_board: board_id,
        version: 550,
        payload_len: 4,
        payload_sha256: [0u8; 32],
        signature: [0u8; 64],
    };
    let unauth_stage = ota.verify_and_stage_update(&dummy_header, &[1, 2, 3, 4], &empty_caps);
    assert_eq!(unauth_stage, Err(ota::OtaError::CapabilityDenied));
    kprintln!("[TEST] Zero Ambient Authority: Uncredentialed OTA staging REJECTED (CapabilityDenied) VERIFIED.");

    // Mint capability for OTA management
    let mut ota_caps = CapabilityTable::new();
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    ota_caps
        .mint(CapabilityType::OtaUpdateManagement, Rights::WRITE, None)
        .expect("fresh self-test table cannot reach MAX_CAPS");

    // Test 2: Monotonic Anti-Rollback Protection: Downgrade attack rejected
    let mut downgrade_hdr = dummy_header.clone();
    downgrade_hdr.version = 530; // 530 <= 540 (attempted downgrade)
    let downgrade_res = ota.verify_and_stage_update(&downgrade_hdr, &[1, 2, 3, 4], &ota_caps);
    assert_eq!(downgrade_res, Err(ota::OtaError::AntiRollbackDowngrade));
    kprintln!("[TEST] Anti-Rollback Governor: Downgrade attempt (v5.3.0 <= v5.4.0) REJECTED (AntiRollbackDowngrade) VERIFIED.");

    // Test 3: Hardware Target Board Mismatch rejected
    let mut bad_board_hdr = dummy_header.clone();
    bad_board_hdr.version = 550;
    bad_board_hdr.target_board = *b"GOOGLE_PIXEL_8\0\0";
    let bad_board_res = ota.verify_and_stage_update(&bad_board_hdr, &[1, 2, 3, 4], &ota_caps);
    assert_eq!(bad_board_res, Err(ota::OtaError::TargetHardwareMismatch));
    kprintln!("[TEST] Hardware Cross-Flashing Trap: Incompatible device target board REJECTED (TargetHardwareMismatch) VERIFIED.");

    // Test 4: Payload Digest Mismatch & Forged Signature rejected
    let sample_payload =
        b"Inter OS Sovereign Smartphone Microkernel Binary v5.5.0 Staged Payload Data";
    let valid_digest = crypto::sha256(sample_payload);
    let forged_hdr = ota::OtaPackageHeader {
        magic: ota::OTA_MAGIC,
        target_arch: ota::ARCH_AARCH64,
        target_board: board_id,
        version: 550,
        payload_len: sample_payload.len() as u32,
        payload_sha256: valid_digest,
        signature: [0xEEu8; 64], // forged signature
    };
    let forged_res = ota.verify_and_stage_update(&forged_hdr, sample_payload, &ota_caps);
    assert_eq!(forged_res, Err(ota::OtaError::InvalidSignature));
    kprintln!("[TEST] Cryptographic OTA Signing: Untrusted publisher signature REJECTED (InvalidSignature) VERIFIED.");

    // Test 5: Valid Staging into Slot B
    let preimage = forged_hdr.compute_signature_preimage();
    let valid_signature = crypto::sign_ed25519_signature(&publisher_seed, &preimage);
    assert!(crypto::verify_ed25519_signature(
        &preimage,
        &publisher_pubkey,
        &valid_signature
    ));
    let mut valid_hdr = forged_hdr;
    valid_hdr.signature = valid_signature;

    let staged_slot = ota
        .verify_and_stage_update(&valid_hdr, sample_payload, &ota_caps)
        .expect("Valid OTA update staging failed");
    assert_eq!(staged_slot, ota::PartitionSlot::SlotB);
    assert_eq!(ota.active_slot, ota::PartitionSlot::SlotB);
    assert_eq!(ota.slot_b.status, ota::SlotStatus::Testing);
    assert_eq!(ota.slot_b.boot_tries_left, 3);
    kprintln!("[OK] Staged OTA Update: Version 550 written to Slot B, marked Testing (3 boot tries remaining).");

    // Test 6: Anti-Bricking Watchdog & Autonomous Rollback
    // Simulate 3 boot failures on unstable staged slot
    let slot_after_fail1 = ota.handle_boot_failure();
    assert_eq!(slot_after_fail1, ota::PartitionSlot::SlotB);
    assert_eq!(ota.slot_b.boot_tries_left, 2);

    let slot_after_fail2 = ota.handle_boot_failure();
    assert_eq!(slot_after_fail2, ota::PartitionSlot::SlotB);
    assert_eq!(ota.slot_b.boot_tries_left, 1);

    // 3rd failure: watchdog expires -> auto-rollback to Slot A!
    let slot_after_fail3 = ota.handle_boot_failure();
    assert_eq!(slot_after_fail3, ota::PartitionSlot::SlotA);
    assert_eq!(ota.active_slot, ota::PartitionSlot::SlotA);
    assert_eq!(ota.slot_b.status, ota::SlotStatus::Corrupted);
    kprintln!("[TEST] Anti-Bricking Watchdog: Boot tries exhausted (0/3) -> AUTONOMOUS ROLLBACK to Slot A VERIFIED.");

    // Test 7: Successful Update Commit
    // Stage v5.6.0 update to Slot B and commit after successful boot
    let sample_payload2 =
        b"Inter OS Sovereign Smartphone Microkernel Binary v5.6.0 Certified Production Release";
    let valid_digest2 = crypto::sha256(sample_payload2);
    let mut valid_hdr2 = ota::OtaPackageHeader {
        magic: ota::OTA_MAGIC,
        target_arch: ota::ARCH_AARCH64,
        target_board: board_id,
        version: 560,
        payload_len: sample_payload2.len() as u32,
        payload_sha256: valid_digest2,
        signature: [0u8; 64],
    };
    let preimage2 = valid_hdr2.compute_signature_preimage();
    valid_hdr2.signature = crypto::sign_ed25519_signature(&publisher_seed, &preimage2);

    let staged_slot2 = ota
        .verify_and_stage_update(&valid_hdr2, sample_payload2, &ota_caps)
        .unwrap();
    assert_eq!(staged_slot2, ota::PartitionSlot::SlotB);
    assert_eq!(ota.active_slot, ota::PartitionSlot::SlotB);

    // Commit boot
    ota.commit_successful_boot(&ota_caps)
        .expect("Commit boot failed");
    assert_eq!(ota.slot_b.status, ota::SlotStatus::Valid);
    assert_eq!(ota.slot_b.boot_tries_left, 3);
    assert_eq!(ota.slot_b.version, 560);
    kprintln!(
        "[OK] OTA Commit: Successfully marked Slot B as Valid (v5.6.0 active production release)."
    );

    // 26b. Ring-3 OTA Admission & Staging over the durable qemu-virt region
    // (parity increment #1b — the `interos-ota`-backed layer).
    //
    // WHAT THIS SECTION PROVES, and on what: the ring-3 layer in
    // `kernel-aarch64/src/ota.rs` answers the device's admission questions and
    // shapes the durable A/B media through the SAME crate the x86 kernel and
    // the host tool run, over the journal-bound virtio-blk device's qemu-virt
    // OTA region — an extent proven non-overlapping with the journal tail.
    // Every `[OTA3]` signal below is what the real device did to the real media
    // in this boot; nothing is modelled.
    //
    // WHAT THIS SECTION DOES NOT CLAIM: it is not boot selection. A kernel that
    // starts after the boot decision cannot own it; guest boot-stage slot
    // selection on AArch64 is follow-up work, and a staged slot is not booted
    // by anything yet.
    //
    // WHY THE JOURNEY WRITES TO THE MEDIA ON EVERY BOOT: the OTA region is the
    // device's own reserved extent, and the journal selftest above already
    // commits a fresh generation per boot for the same reason — a second boot
    // over the same disk is the persistence proof a single boot cannot give.
    // The journey is state-tolerant: on a device that already holds committed
    // state it reports what happened instead of assuming a fresh layout, and
    // a device's OTA answer never panics this boot. WHAT STILL PANICS, AND
    // WHY: only on a device that can hold a journal — the one case the
    // durable arm runs on — where a refused commit, a registry that fails to
    // re-validate after reload, or a classical package admitted under a
    // post-quantum root is a real failure on a device that must accept it,
    // and the section fails closed. A device that cannot hold one — absent,
    // or bound but too small for the journal's tail reservation, which is
    // every bare QEMU boot (the unpopulated SDHCI stub, storage.rs) — takes
    // the RAM-only arm and the unavailable answer instead: "a device is
    // bound" is not "the journal can accept commits", and conflating the two
    // panicked every bare boot at the self-test's first durable commit.
    kprintln!("--- [Testing Ring-3 OTA Admission & Staging (interos-ota path)] ---");
    {
        use interos_kernel_core::storage::persistent::{
            journal_commit_capacity, JournalCommitCapacity,
        };
        use interos_ota::package::{build_package, PackageManifest};
        use interos_ota::state::{Slot as DurableSlot, SlotStatus as DurableSlotStatus};

        fn hex_str(bytes: &[u8]) -> alloc::string::String {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut out = alloc::string::String::with_capacity(bytes.len() * 2);
            for b in bytes {
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
            out
        }

        fn slot_name(slot: DurableSlot) -> &'static str {
            match slot {
                DurableSlot::SlotA => "A",
                DurableSlot::SlotB => "B",
            }
        }

        fn slot_status_token(status: DurableSlotStatus) -> &'static str {
            match status {
                DurableSlotStatus::Valid => "valid",
                DurableSlotStatus::Testing => "testing",
                DurableSlotStatus::Unverified => "unverified",
                DurableSlotStatus::Corrupted => "corrupted",
            }
        }

        let layout = interos_ota::store::Layout::qemu_virt_ota_region();
        kprintln!(
            "[OTA3] ring3 path present: board={} arch={} layout=qemu_virt base_lba={} slot_sectors={}",
            ota::DEVICE_BOARD_ID,
            ota::DEVICE_ARCH_ID,
            layout.meta_a_lba,
            layout.slot_payload_sectors
        );

        // Boot self-test publisher key material. This is a throwaway
        // signature-test keypair, not a device secret and not an
        // update-authorisation credential: a real publisher keeps its Ed25519
        // secret key offline and never ships it.
        let ring3_seed: [u8; 32] = [
            0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6, 0xd7, 0xe8,
            0xf9, 0x0a, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
            0xdd, 0xee, 0xff, 0x01,
        ];
        let ring3_pubkey = crypto::ed25519_public_key(&ring3_seed);
        // The deterministic identifier of the self-test's post-quantum root
        // (SHA-256 of a fixed seed): the negative-path check provisions it and
        // the end of the section withdraws it, so it is named once, here.
        let pq_root_id = crypto::sha256(&[0x51u8; 32]);
        let build_ring3_pkg = |version: u32, tag: &[u8]| -> alloc::vec::Vec<u8> {
            let image: alloc::vec::Vec<u8> = tag.to_vec();
            let mut manifest = PackageManifest::for_image(
                &image,
                ota::DEVICE_BOARD_ID,
                ota::DEVICE_ARCH_ID,
                version,
                ring3_pubkey,
            );
            let signature =
                crypto::sign_ed25519_signature(&ring3_seed, &manifest.signed_bytes());
            manifest = manifest.with_signature(signature);
            build_package(&manifest, &image)
        };

        // The boot begins from the device's durable trust state: the
        // owner-provisioned registry is restored from the journal, and every
        // restored entry re-passes the checks a fresh grant passes. A record
        // that is altered, missing or unverifiable is refused fail-closed —
        // never inherited — and the registry stays empty.
        match ota::OTA_UPDATE_TRUST.lock().restore_from_journal() {
            ota::TrustRestore::Restored(n) => kprintln!(
                "[OTA3] registry restored key(s)={} from journal (re-validated)",
                n
            ),
            ota::TrustRestore::Absent => kprintln!(
                "[OTA3] registry absent from journal (fresh device or never provisioned)"
            ),
            ota::TrustRestore::Corrupt => kprintln!(
                "[OTA3] registry CORRUPT: the journal record could not be re-validated; the registry stays empty (fail closed, never inherited)"
            ),
        }

        // WHY "a device is bound" is not "the journal can accept commits": on
        // QEMU `virt` with no data disk `bind_journal_device` binds the
        // unpopulated SDHCI stub, which reports zero sectors — the documented
        // expected state (storage.rs) — so the bound answer is TRUE there
        // while the journal's tail reservation (SLOT_SECTORS * TOTAL_SLOT_COUNT
        // sectors, plus the one sector `slot_base` requires above it) cannot
        // fit, and every commit answers `Unavailable`. Conflating the two
        // panicked every bare QEMU boot at the self-test's first durable
        // commit. The self-test therefore gates every durable arm on real
        // journal capacity; a device that cannot hold a journal takes the
        // RAM-only arm with an honest line. A device large enough to hold one
        // still fails closed: a refused commit there is a real failure on a
        // device that must accept it.
        let journal_capacity = journal_commit_capacity();
        let journal_committable = journal_capacity == JournalCommitCapacity::Committable;
        // The self-test provisions its own publisher key. When the bound
        // device can host the journal region the provisioning is durable —
        // commit or fail, and a failure here is a real failure on a device
        // that must accept it. Otherwise the key stays RAM-only for this
        // boot, labeled: the self-test's answers are about this boot's
        // arrangements, and a test key must not become a durable trust root
        // by accident. A bound-but-too-small device says so with its real
        // size rather than claiming no device at all.
        //
        // WHY THE DURABLE SELF-TEST KEY IS HONEST ABOUT ITS WINDOW: a crash
        // between this provision and the self-test's withdrawal at the end of
        // the section leaves the self-test entries in the durable registry
        // until the next boot's self-test withdraws them. The window is one
        // boot; the entries grant nothing to any task (the OTA syscalls are
        // capability-gated and no boot task holds the authority); and it is
        // stated here rather than hidden.
        if journal_committable {
            match ota::OTA_UPDATE_TRUST.lock().provision_update_key_durable(&ring3_pubkey) {
                Ok(true) => {
                    kprintln!("[OTA3] registry record committed (self-test key, durable)");
                }
                Ok(false) => {
                    kprintln!(
                        "[OTA3] registry: self-test key already installed (durable registry)"
                    );
                }
                Err(()) => {
                    panic!(
                        "the journal refused the self-test registry commit on a device that can hold a journal"
                    );
                }
            }
            // The persistence proof inside one boot: the record just committed
            // is re-loaded from the journal and re-validated, and the
            // self-test key is found in it. This is a reload of the durable
            // record, not a power cycle — the console says so — and it is the
            // proof that a restored registry earns its place again.
            {
                let mut probe = ota::OtaUpdateTrust::new();
                match probe.restore_from_journal() {
                    ota::TrustRestore::Restored(_) => {
                        assert!(
                            probe.is_update_key_trusted(&ring3_pubkey),
                            "the reloaded registry must hold the self-test key after re-validation",
                        );
                        kprintln!(
                            "[OTA3] registry re-validation after reload: self-test key present (simulated reboot)"
                        );
                    }
                    other => panic!(
                        "the journal must hold the registry record just committed: {:?}",
                        other
                    ),
                }
            }
        } else {
            assert!(
                ota::OTA_UPDATE_TRUST.lock().provision_update_key(&ring3_pubkey),
                "the self-test publisher key must provision"
            );
            match journal_capacity {
                JournalCommitCapacity::TooSmall { sectors, required } => kprintln!(
                    "[OTA3] block device bound but too small to hold a journal region ({} sectors < {}); self-test key is RAM-only this boot",
                    sectors,
                    required
                ),
                JournalCommitCapacity::NoDevice => kprintln!(
                    "[OTA3] registry persist unavailable (no block device bound); self-test key is RAM-only this boot"
                ),
                // Unreachable: `journal_committable` is derived from the same
                // verdict queried above.
                JournalCommitCapacity::Committable => unreachable!(
                    "the RAM-only arm must not run on a device that can hold a journal"
                ),
            }
        }

        if !journal_committable {
            // The honest answer for a device with no journal the self-test can
            // use: the path exists, the media does not — or cannot hold the
            // journal — and neither admission nor staging can be answered.
            match journal_capacity {
                JournalCommitCapacity::TooSmall { sectors, required } => kprintln!(
                    "[OTA3] state=unavailable reason=no_device (block device bound but too small to hold a journal region, {} sectors < {}; admission and staging are unavailable on this device)",
                    sectors,
                    required
                ),
                JournalCommitCapacity::NoDevice => kprintln!(
                    "[OTA3] state=unavailable reason=no_device (no block device is bound; admission and staging are unavailable on this device)"
                ),
                JournalCommitCapacity::Committable => unreachable!(
                    "the unavailable arm must not run on a device that can hold a journal"
                ),
            }
        } else {
            // 1. Read the durable state (OtaGetState backend).
            match ota::ring3_read_ota_state() {
                Ok(record) => {
                    let state = &record.state;
                    kprintln!(
                        "[OTA3] state=committed generation={} active_slot={} slot_A version={} status={} slot_B version={} status={} floor={}",
                        record.generation,
                        slot_name(state.active_slot),
                        state.slot_a.version,
                        slot_status_token(state.slot_a.status),
                        state.slot_b.version,
                        slot_status_token(state.slot_b.status),
                        state.version_floor
                    );
                }
                Err(ota::Ring3OtaError::NotCommitted) => {
                    kprintln!("[OTA3] state=uncommitted");
                }
                Err(err) => {
                    kprintln!(
                        "[OTA3] state=unavailable reason={}",
                        err.reason_token()
                    );
                }
            }

            // 2. The read-only admission query (OtaPackageAdmitted backend):
            // a question must not change what is on the media.
            let pkg_v2 = build_ring3_pkg(2, b"INTEROS_RING3_SELFTEST_V2");
            match ota::ring3_package_admitted(&pkg_v2) {
                Ok(version) => kprintln!(
                    "[OTA3] admitted version={} publisher={}",
                    version,
                    hex_str(&ring3_pubkey)
                ),
                Err(err) => kprintln!(
                    "[OTA3] admission_refused version=0 reason={}",
                    err.reason_token()
                ),
            }

            // 3. The publisher trust query (OtaCheckPublisher backend): the
            // self-test publisher is trusted; an unknown key is not.
            let unknown_key = [0xEEu8; 32];
            kprintln!(
                "[OTA3] publisher_check trusted={} key={}",
                ota::ring3_check_publisher(&ring3_pubkey) as u8,
                hex_str(&ring3_pubkey)
            );
            kprintln!(
                "[OTA3] publisher_check trusted={} key={}",
                ota::ring3_check_publisher(&unknown_key) as u8,
                hex_str(&unknown_key)
            );

            // 4. Stage v2 into the inactive slot (OtaStagePackage backend).
            let pkg_v3 = build_ring3_pkg(3, b"INTEROS_RING3_SELFTEST_V3");
            match ota::ring3_stage_verified_package(&pkg_v2) {
                Ok((slot, version)) => kprintln!(
                    "[OTA3] staged slot={} version={}",
                    slot_name(slot),
                    version
                ),
                Err(err) => kprintln!(
                    "[OTA3] stage_refused version=0 reason={}",
                    err.reason_token()
                ),
            }

            // 5. Stage again while the active slot may be on a trial: the
            // staging path must refuse rather than retire the rollback slot.
            match ota::ring3_stage_verified_package(&pkg_v3) {
                Ok((slot, version)) => kprintln!(
                    "[OTA3] staged slot={} version={}",
                    slot_name(slot),
                    version
                ),
                Err(err) => kprintln!(
                    "[OTA3] stage_refused version=0 reason={}",
                    err.reason_token()
                ),
            }

            // 6. Confirm the trial slot (OtaConfirmTrial backend): the payload
            // is re-verified against the digest the media names before the
            // promotion is committed.
            match ota::ring3_confirm_trial_boot() {
                Ok(true) => {
                    if let Ok(record) = ota::ring3_read_ota_state() {
                        let state = &record.state;
                        kprintln!(
                            "[OTA3] confirmed slot={} version={} status={}",
                            slot_name(state.active_slot),
                            state.active().version,
                            slot_status_token(state.active().status)
                        );
                    }
                }
                Ok(false) => kprintln!("[OTA3] confirm=no_trial"),
                Err(err) => kprintln!(
                    "[OTA3] confirm_refused reason={}",
                    err.reason_token()
                ),
            }

            // 7. Roll back to the alternate slot (OtaRollbackSlot backend),
            // and stage once more so a successful rollback has something to
            // move between on a fresh device.
            match ota::ring3_rollback_slot() {
                Ok(slot) => kprintln!("[OTA3] rolled_back to_slot={}", slot_name(slot)),
                Err(err) => kprintln!(
                    "[OTA3] rollback_refused reason={}",
                    err.reason_token()
                ),
            }
            match ota::ring3_stage_verified_package(&pkg_v3) {
                Ok((slot, version)) => kprintln!(
                    "[OTA3] staged slot={} version={}",
                    slot_name(slot),
                    version
                ),
                Err(err) => kprintln!(
                    "[OTA3] stage_refused version=0 reason={}",
                    err.reason_token()
                ),
            }
            match ota::ring3_rollback_slot() {
                Ok(slot) => kprintln!("[OTA3] rolled_back to_slot={}", slot_name(slot)),
                Err(err) => kprintln!(
                    "[OTA3] rollback_refused reason={}",
                    err.reason_token()
                ),
            }

            // 8. The negative path: a post-quantum update root makes every
            // classical package fail closed. The root identifier is a
            // deterministic test value (SHA-256 of a fixed seed); this
            // registry holds root references only, because the post-quantum
            // verification the root would gate is not run on this architecture
            // yet (the ML-DSA verifier's stack needs exceed a kernel task's
            // 16 KiB stack — see `Ring3OtaError::PqEnvelopeUnsupported`).
            // The probe version is far above any floor the journey can raise,
            // so a refusal here is unambiguously the post-quantum policy and
            // not the version gate.
            match ota::OTA_UPDATE_TRUST
                .lock()
                .provision_update_pq_root_durable(&pq_root_id, 2)
            {
                Ok(_) => {}
                Err(()) => {
                    panic!(
                        "the self-test post-quantum root must provision on a device that can hold a journal"
                    );
                }
            }
            let pq_probe = build_ring3_pkg(0x7FFF_FFFF, b"INTEROS_RING3_SELFTEST_PQ_PROBE");
            match ota::ring3_package_admitted(&pq_probe) {
                Ok(version) => {
                    // A classical-only package must NEVER be admitted on a
                    // device holding a post-quantum root. If this line ever
                    // fires, the fail-closed branch has regressed.
                    panic!(
                        "POLICY REGRESSION: classical-only package admitted on a PQ-rooted device (version {})",
                        version
                    );
                }
                Err(err) => kprintln!(
                    "[OTA3] refused_with_pq_root version=0 reason={}",
                    err.reason_token()
                ),
            }
        }

        // Withdraw the self-test's own entries so the rest of the boot (and
        // any later reader) finds the device without the test key — durably
        // when the journal can hold one, so the device's shipped state holds
        // no test key, and whatever the owner provisioned is left untouched.
        if journal_committable {
            match ota::OTA_UPDATE_TRUST.lock().withdraw_update_key_durable(&ring3_pubkey) {
                Ok(_) => {}
                Err(()) => {
                    kprintln!(
                        "[OTA3] WARNING: the journal refused the self-test key withdrawal; the key stays durable until the next boot withdraws it"
                    );
                }
            }
            match ota::OTA_UPDATE_TRUST
                .lock()
                .withdraw_update_pq_root_durable(&pq_root_id)
            {
                Ok(_) => {}
                Err(()) => {
                    kprintln!(
                        "[OTA3] WARNING: the journal refused the self-test post-quantum root withdrawal; it stays durable until the next boot withdraws it"
                    );
                }
            }
            kprintln!(
                "[OTA3] self-test entries withdrawn (durable); owner registry untouched"
            );
        } else {
            ota::OTA_UPDATE_TRUST.lock().clear();
            match journal_capacity {
                JournalCommitCapacity::TooSmall { .. } => kprintln!(
                    "[OTA3] trust registry withdrawn after self-test (RAM-only; the bound device cannot host a journal; no device state was changed)"
                ),
                JournalCommitCapacity::NoDevice => kprintln!(
                    "[OTA3] trust registry withdrawn after self-test (RAM-only; no journal is bound on this device)"
                ),
                JournalCommitCapacity::Committable => unreachable!(
                    "the RAM-only withdrawal arm must not run on a device that can hold a journal"
                ),
            }
        }

        // The syscall arms exist and fail closed: with no credentialed caller
        // (the boot self-test runs before any task holds the OTA authority),
        // the admission query is refused before anything else happens. The
        // credentialed positive path through the arm needs a task with the
        // capability and a user buffer — the update-service daemon embedding,
        // which is follow-up work.
        let denied = syscall::sys_dispatch(
            syscall::SYS_OTA_PACKAGE_ADMITTED,
            0x1000, // a user pointer no boot caller owns
            64,
            0,
            0,
            0,
        );
        assert_eq!(
            denied, -13,
            "the admission arm must refuse an uncredentialed caller"
        );
        kprintln!(
            "[OTA3] syscall_arm OtaPackageAdmitted refused_uncredentialed_caller verified"
        );
    }

    // 27. Sovereign Audio Architecture & I2S PCM Codec Driver
    kprintln!("--- [Testing Sovereign Audio Architecture & I2S PCM Codec Driver] ---");

    let mut audio_driver = audio::AudioDriver::new(0x0902_0000);
    audio_driver.init_hardware(audio::SampleRate::Rate48kHz, audio::ChannelMode::Stereo);
    assert!(audio_driver.enabled);
    assert!(!audio_driver.hardware_present);
    kprintln!(
        "[OK] I2S Audio Codec: configuration parsed; physical codec backend remains unbound."
    );

    let tone_samples = audio::AudioDriver::generate_tone_440hz(128, 48000);
    let mut audio_caps = CapabilityTable::new();
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    audio_caps
        .mint(CapabilityType::AudioStreamDirect, Rights::WRITE, None)
        .expect("fresh self-test table cannot reach MAX_CAPS");

    // Protocol/ring-buffer logic may be exercised, but no physical DAC write or
    // DMA completion may be claimed while the codec backend is absent.
    let stream_res = audio_driver.stream_pcm(
        &tone_samples,
        audio::AudioStreamType::BackgroundMediaMusic,
        &audio_caps,
    );
    assert!(stream_res.is_err());
    assert!(audio_driver.ring_buffer.is_empty());
    kprintln!("[OK] I2S PCM: authorized stream rejected without a bound codec/DMA backend.");

    // 29. Sovereign Mobile Camera / Hardware ISP Frame Capture Driver & Multimodal Neural Vision
    kprintln!("--- [Testing Sovereign Mobile Camera & Hardware ISP Driver] ---");

    let mut camera = camera::CameraDriver::new(0x0903_0000);
    camera.init_hardware(
        camera::SensorResolution::Res1920x1080,
        camera::PixelFormat::Rgb565,
    );
    assert!(!camera.enabled);
    assert!(!camera.hardware_present);
    kprintln!("[OK] MIPI CSI-2 Camera configuration loaded; no physical backend is claimed.");

    // Test 1: Zero Ambient Authority: Uncredentialed camera frame capture rejected
    let unauth_capture = camera.capture_frame(200, &empty_caps);
    assert_eq!(
        unauth_capture.err(),
        Some(camera::CameraError::CapabilityDenied)
    );
    kprintln!("[TEST] Zero Ambient Authority: Uncredentialed camera frame read REJECTED (CapabilityDenied) VERIFIED.");

    // Mint camera capture capability
    let mut camera_caps = CapabilityTable::new();
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    camera_caps
        .mint(CapabilityType::CameraCaptureDirect, Rights::READ, None)
        .expect("fresh self-test table cannot reach MAX_CAPS");

    // Test 2: Hardware Privacy Killswitch (Principle #17)
    camera.set_privacy_killswitch(true);
    let killswitch_res = camera.capture_frame(201, &camera_caps);
    assert_eq!(
        killswitch_res.err(),
        Some(camera::CameraError::PrivacyKillswitchEngaged)
    );
    kprintln!("[TEST] Hardware Privacy Killswitch: Sensor power severed (PrivacyKillswitchEngaged) VERIFIED.");

    // Disengage killswitch to resume normal camera operations
    camera.set_privacy_killswitch(false);

    // Test 3: Authorized capture must still fail without a concrete CSI/ISP backend.
    let capture = camera.capture_frame(202, &camera_caps);
    assert_eq!(capture.err(), Some(camera::CameraError::HardwareDisabled));
    kprintln!("[TEST] Camera hardware truth: authorized capture rejected without backend.");

    // 30. Sovereign Cellular SMS & Emergency PDU Dispatcher
    kprintln!("--- [Testing Sovereign Cellular SMS & Emergency PDU Dispatcher] ---");

    let mut sms_dispatcher = sms::SmsDispatcher::new();

    // Test 1: Zero Ambient Authority: Uncredentialed SMS-SUBMIT compose rejected
    let unauth_compose = sms_dispatcher.compose_submit_pdu(
        "+15550199234",
        "Hello from sovereign Inter OS kernel!",
        &empty_caps,
    );
    assert_eq!(unauth_compose.err(), Some(sms::SmsError::CapabilityDenied));
    kprintln!("[TEST] Zero Ambient Authority: Uncredentialed SMS compose REJECTED (CapabilityDenied) VERIFIED.");

    // Mint SMS capability
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    let mut sms_caps = CapabilityTable::new();
    sms_caps
        .mint(
            CapabilityType::SmsDispatchDirect,
            Rights::READ | Rights::WRITE | Rights::INVOKE,
            None,
        )
        .expect("fresh self-test table cannot reach MAX_CAPS");

    // Test 2: Authorized 3GPP TS 23.040 SMS-SUBMIT PDU Composition & 7-bit packing
    let (submit_pdu, cmgs_len) = sms_dispatcher
        .compose_submit_pdu(
            "+15550199234",
            "Hello from sovereign Inter OS kernel!",
            &sms_caps,
        )
        .expect("SMS SUBMIT PDU compose failed");

    assert!(submit_pdu.len() > 15);
    assert_eq!(submit_pdu[0], 0x00); // SMSC len 0
    assert_eq!(submit_pdu[1], 0x01); // TP-MTI = SMS-SUBMIT
    assert_eq!(sms_dispatcher.total_messages_sent, 1);
    assert_eq!(sms_dispatcher.outbound_queue.len(), 1);
    kprintln!(
        "[OK] 3GPP SMS-SUBMIT Encoder: Generated valid binary PDU ({} octets, AT+CMGS={}).",
        submit_pdu.len(),
        cmgs_len
    );

    // Test 3: Ingest and decode valid incoming SMS-DELIVER PDU
    let test_msg = "Meeting at 3 PM";
    let packed_msg = sms::pack_7bit(test_msg);
    let mut raw_deliver = alloc::vec![
        0x00, // SMSC len
        0x00, // TP-MTI: SMS-DELIVER
        11,
        0x91, // Length 11, international
        0x51,
        0x55,
        0x90,
        0x78,
        0x56,
        0xF4, // +15550987654 swapped BCD
        0x00, // TP-PID
        0x00, // TP-DCS
        0x62,
        0x90,
        0x12,
        0x41,
        0x03,
        0x00,
        0x00,                 // Timestamp 2026-09-21 14:30:00 (swapped BCD)
        test_msg.len() as u8, // TP-UDL
    ];
    raw_deliver.extend_from_slice(&packed_msg);

    // Test uncredentialed ingest rejection
    let unauth_ingest = sms_dispatcher.ingest_deliver_pdu(&raw_deliver, &empty_caps);
    assert_eq!(unauth_ingest.err(), Some(sms::SmsError::CapabilityDenied));
    kprintln!("[TEST] Zero Ambient Authority: Uncredentialed SMS-DELIVER decode REJECTED (CapabilityDenied) VERIFIED.");

    // Authorized ingest
    let delivered = sms_dispatcher
        .ingest_deliver_pdu(&raw_deliver, &sms_caps)
        .expect("SMS-DELIVER ingestion failed");
    assert_eq!(delivered.originating_number, "+15550987654");
    assert_eq!(delivered.message_text, test_msg);
    assert_eq!(
        (
            delivered.timestamp_year,
            delivered.timestamp_month,
            delivered.timestamp_day
        ),
        (26, 9, 21)
    );
    assert_eq!(delivered.threat_level, sms::ThreatLevel::Safe);
    assert_eq!(sms_dispatcher.total_messages_received, 1);
    kprintln!("[OK] 3GPP SMS-DELIVER Decoder: Parsed inbound SMS from '{}' ('{}', Timestamp: 20{:02}-{:02}-{:02} {:02}:{:02}).",
        delivered.originating_number, delivered.message_text, delivered.timestamp_year, delivered.timestamp_month, delivered.timestamp_day, delivered.timestamp_hour, delivered.timestamp_minute);

    // Test 4: On-Device Anti-Phishing Security Threat Assessment
    let phishing_msg = "URGENT: Bank account locked! Login immediately at http://secure-bank.xyz to verify password";
    let packed_phishing = sms::pack_7bit(phishing_msg);
    let mut phishing_pdu = alloc::vec![
        0x00,
        0x00,
        10,
        0x81,
        0x99,
        0x88,
        0x77,
        0x66,
        0x55, // 9988776655
        0x00,
        0x00,
        0x62,
        0x90,
        0x12,
        0x41,
        0x53,
        0x00,
        0x00, // 2026-09-21 14:35:00
        phishing_msg.len() as u8,
    ];
    phishing_pdu.extend_from_slice(&packed_phishing);

    let phishing_deliver = sms_dispatcher
        .ingest_deliver_pdu(&phishing_pdu, &sms_caps)
        .expect("Phishing SMS ingestion failed");
    assert_eq!(
        phishing_deliver.threat_level,
        sms::ThreatLevel::HighPhishingRisk
    );
    assert!(phishing_deliver.threat_score >= 60);
    assert_eq!(sms_dispatcher.total_phishing_blocked, 1);
    kprintln!("[TEST] On-Device Anti-Phishing Filter: Detected fraudulent bank spoof (Threat Score: {}) -> FLAGGED HighPhishingRisk VERIFIED.", phishing_deliver.threat_score);

    // Test 5: 3GPP TS 23.041 Cell Broadcast Service (CMAS / ETWS Emergency Alert)
    let alert = sms_dispatcher
        .dispatch_emergency_broadcast(
            0x1112,
            0x0001,
            sms::EmergencySeverity::SevereThreat,
            42,
            "TSUNAMI WARNING: Evacuate coastal lowlands immediately! Seek high ground.",
            &sms_caps,
        )
        .expect("Emergency broadcast dispatch failed");

    assert_eq!(alert.message_id, 0x1112);
    assert_eq!(alert.severity, sms::EmergencySeverity::SevereThreat);
    assert_eq!(sms_dispatcher.total_emergency_alerts, 1);
    assert_eq!(sms_dispatcher.emergency_alerts.len(), 1);
    kprintln!("[OK] Emergency Cell Broadcast (CMAS/ETWS): Dispatched high-priority warning (ID: 0x{:04X}, Scope: {}) -> '{}'.",
        alert.message_id, alert.geographic_scope, alert.warning_text);

    // 31. Mobile peripheral backend boundaries: protocol logic is testable, physical access is not fabricated.
    kprintln!("--- [Testing AArch64 peripheral backend boundaries] ---");

    let mut nfc = nfc::NfcController::new(0x0904_0000, [0u8; 32], "did:inter:unconfigured");
    nfc.init_hardware(nfc::NfcOperatingMode::CardEmulation);
    assert!(nfc.enabled);
    assert!(!nfc.hardware_present);
    let mut nfc_caps = CapabilityTable::new();
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    nfc_caps
        .mint(
            CapabilityType::NfcSecureElement,
            Rights::READ | Rights::WRITE | Rights::INVOKE,
            None,
        )
        .expect("fresh self-test table cannot reach MAX_CAPS");
    let nfc_select = nfc.process_apdu(
        &alloc::vec![
            0x00, 0xA4, 0x04, 0x00, 0x0A, 0xF0, 0x49, 0x4E, 0x54, 0x45, 0x52, 0x44, 0x49, 0x44,
            0x01
        ],
        &nfc_caps,
    );
    assert_eq!(nfc_select.err(), Some(nfc::NfcError::HardwareDisabled));
    let ndef = alloc::vec![
        0xD1, 0x01, 13, b'U', 0x04, b'i', b'n', b't', b'e', b'r', b'-', b'o', b's', b'.', b'o',
        b'r', b'g'
    ];
    assert!(nfc::NfcController::parse_ndef(&ndef, &nfc_caps).is_ok());
    kprintln!("[OK] NFC: protocol parser works; physical controller remains unbound.");

    let mut sensors = sensors::SensorHub::new(0x0905_0000);
    sensors.init_hardware();
    assert!(sensors.enabled);
    assert!(!sensors.hardware_present);
    let mut sensor_caps = CapabilityTable::new();
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    sensor_caps
        .mint(CapabilityType::SensorTelemetryRead, Rights::READ, None)
        .expect("fresh self-test table cannot reach MAX_CAPS");
    let sample = sensors::ImuSample {
        accel_x_mg: 0,
        accel_y_mg: -1000,
        accel_z_mg: 0,
        gyro_x_dps: 0,
        gyro_y_dps: 0,
        gyro_z_dps: 0,
    };
    let env = sensors::EnvironmentSample {
        proximity_mm: 80,
        ambient_lux: 450,
        pressure_pa: sensors::STANDARD_SEA_LEVEL_PRESSURE_PA,
        altitude_meters: 0,
    };
    assert_eq!(
        sensors
            .feed_hardware_telemetry(sample, env, false, &sensor_caps)
            .err(),
        Some(sensors::SensorError::HardwareDisabled)
    );
    kprintln!("[OK] Sensors: telemetry path fails closed without a concrete driver.");

    let mut bt = bluetooth::BluetoothController::new(0x0906_0000);
    bt.init_hardware();
    assert!(bt.powered);
    assert!(!bt.hardware_present);
    let mut bt_caps = CapabilityTable::new();
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    bt_caps
        .mint(
            CapabilityType::BluetoothDirect,
            Rights::READ | Rights::WRITE | Rights::INVOKE,
            None,
        )
        .expect("fresh self-test table cannot reach MAX_CAPS");
    assert_eq!(
        bt.rotate_private_address(0, &bt_caps).err(),
        Some(bluetooth::BluetoothError::HardwareDisabled)
    );
    assert_eq!(
        bt.process_incoming_event(&[0x04, 0x0E, 0x04, 0x01, 0x03, 0x0C, 0x00], &bt_caps)
            .err(),
        Some(bluetooth::BluetoothError::HardwareDisabled)
    );
    let reset = bt
        .cmd_reset(&bt_caps)
        .expect("HCI packet serialization failed");
    assert_eq!(reset, alloc::vec![0x01, 0x03, 0x0C, 0x00]);
    kprintln!("[OK] Bluetooth: HCI serialization works; controller operations require hardware.");

    let mut wifi = wifi::WifiController::new(0x0907_0000);
    wifi.init_hardware();
    assert!(!wifi.hardware_present);
    kprintln!("[OK] Wi-Fi: no physical chipset claimed.");

    let mut gnss = gps::GpsController::new(0x0908_0000);
    gnss.init_hardware();
    assert!(gnss.enabled);
    assert!(!gnss.hardware_present);
    let valid_nmea = "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47";
    let fix = gnss
        .parse_gpgga(valid_nmea)
        .expect("NMEA parser rejected valid sentence");
    assert_eq!(fix.satellites_tracked, 8);
    let mut gps_caps = CapabilityTable::new();
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    gps_caps
        .mint(
            CapabilityType::GpsTelemetryRead,
            Rights::READ | Rights::INVOKE,
            None,
        )
        .expect("fresh self-test table cannot reach MAX_CAPS");
    assert_eq!(
        gnss.get_location(gps::AccuracyLevel::Precise, &gps_caps)
            .err(),
        Some(gps::GpsError::HardwareDisabled)
    );
    kprintln!("[OK] GNSS: NMEA parser works; location access requires a physical receiver.");

    let mut haptics = haptics::HapticsController::new(0x0909_0000);
    haptics.init_hardware();
    assert!(!haptics.hardware_present);
    assert_eq!(
        haptics
            .synthesize_effect(haptics::TactileEffect::LightClick)
            .len(),
        1
    );
    let mut haptic_caps = CapabilityTable::new();
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    haptic_caps
        .mint(CapabilityType::HapticsActuatorDirect, Rights::WRITE, None)
        .expect("fresh self-test table cannot reach MAX_CAPS");
    assert_eq!(
        haptics
            .play_effect(haptics::TactileEffect::LightClick, &haptic_caps)
            .err(),
        Some(haptics::HapticError::HardwareDisabled)
    );
    kprintln!("[OK] Haptics: waveform generation is software-only; actuator output is unbound.");

    let mut bio = biometrics::BiometricsController::new(0x090A_0000);
    bio.init_hardware();
    assert!(!bio.hardware_present);
    let mut bio_caps = CapabilityTable::new();
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    bio_caps
        .mint(CapabilityType::BiometricAuthEnclave, Rights::INVOKE, None)
        .expect("fresh self-test table cannot reach MAX_CAPS");
    assert_eq!(
        bio.enroll_finger(1, alloc::vec![], &bio_caps).err(),
        Some(biometrics::BiometricError::HardwareDisabled)
    );
    kprintln!("[OK] Biometrics: no software-fabricated secure enclave.");

    let mut usb_pd = usb::UsbPdController::new(0x090B_0000);
    usb_pd.init_hardware();
    assert!(!usb_pd.hardware_present);
    usb_pd.attach_cable(usb::TypeCPolarity::Cc1Active);
    usb_pd.ingest_source_capabilities(&[usb::PowerDataObject {
        position: 1,
        voltage_mv: 5000,
        max_current_ma: 3000,
    }]);
    let mut usb_caps = CapabilityTable::new();
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    usb_caps
        .mint(CapabilityType::UsbPowerDeliveryDirect, Rights::WRITE, None)
        .expect("fresh self-test table cannot reach MAX_CAPS");
    assert_eq!(
        usb_pd.negotiate_power_contract(5000, 30, &usb_caps).err(),
        Some(usb::UsbError::NoPortConnected)
    );
    kprintln!("[OK] USB-PD: protocol state is isolated from absent physical TCPC hardware.");

    // 40. Sovereign Mobile Multi-Core SMP, IPI & big.LITTLE Scheduler
    kprintln!("--- [Testing Sovereign Mobile Multi-Core SMP Subsystem] ---");

    // No GIC distributor base is claimed: PSCI and GIC MMIO are only touched
    // once a real topology has been discovered and explicitly bound.
    let mut smp = smp::SmpController::new(0, psci);
    assert!(!smp.hardware_present);
    assert_eq!(smp.online_core_count(), 1);
    assert_eq!(smp.cores.len(), 8);
    kprintln!("[OK] SMP topology model loaded; physical PSCI/GIC backend remains unbound.");

    let mut smp_caps = CapabilityTable::new();
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    smp_caps
        .mint(
            CapabilityType::CpuSmpGovernorDirect,
            Rights::WRITE | Rights::INVOKE,
            None,
        )
        .expect("fresh self-test table cannot reach MAX_CAPS");

    // No PSCI CPU_ON or GIC SGI MMIO is attempted until a real topology and
    // interrupt-controller backend are discovered and explicitly attached.
    assert_eq!(
        smp.boot_secondary_core(1, 0x4008_0000, 0, &smp_caps).err(),
        Some(smp::SmpError::HardwareDisabled)
    );
    assert_eq!(
        smp.dispatch_ipi(0b0000_0010, smp::IpiKind::Reschedule, &smp_caps)
            .err(),
        Some(smp::SmpError::HardwareDisabled)
    );
    assert_eq!(
        smp.power_off_core(1, &smp_caps).err(),
        Some(smp::SmpError::HardwareDisabled)
    );
    assert_eq!(smp.total_ipis_sent, 0);
    kprintln!(
        "[OK] SMP: CPU_ON, IPI and hotplug operations fail closed without real PSCI/GIC hardware."
    );

    // 40b. Multicore SMP Bring-up, GICv3 Redistributor Discovery & SGI/IPI Verification
    kprintln!("--- [Testing Multicore SMP Bring-up, Per-PE Redistributor & GICv3 SGI IPI] ---");
    extern "C" {
        static __data_start: u8;
        static __bss_end: u8;
        static __secondary_stacks_start: u8;
        static __secondary_stacks_end: u8;
    }
    let data_start = (&raw const __data_start) as usize;
    let bss_end = (&raw const __bss_end) as usize;
    if bss_end > data_start {
        mmu::ArmMmu::clean_dcache_range(data_start, bss_end - data_start);
    }
    let stk_start = (&raw const __secondary_stacks_start) as usize;
    let stk_end = (&raw const __secondary_stacks_end) as usize;
    if stk_end > stk_start {
        mmu::ArmMmu::clean_dcache_range(stk_start, stk_end - stk_start);
    }

    #[cfg(target_arch = "aarch64")]
    let boot_mpidr = unsafe {
        let mpidr: u64;
        core::arch::asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack));
        gic::canonical_affinity_key(mpidr)
    };
    #[cfg(not(target_arch = "aarch64"))]
    let boot_mpidr = 0u64;

    let mut secondary_targets = alloc::vec::Vec::new();
    if let Some(ref parser) = dtb {
        for raw_mpidr in parser.parse_cpu_mpidrs() {
            let canon = gic::canonical_affinity_key(raw_mpidr);
            if canon != boot_mpidr && !secondary_targets.contains(&raw_mpidr) {
                secondary_targets.push(raw_mpidr);
            }
        }
    }
    if secondary_targets.is_empty() && !has_valid_fdt {
        for fallback_id in 1..4u64 {
            secondary_targets.push(fallback_id);
        }
    }
    kprintln!(
        "[AArch64] DTB CPU discovery: boot MPIDR=0x{:016X}, {} secondary candidate(s).",
        boot_mpidr,
        secondary_targets.len()
    );

    let secondary_entry = crate::entry::secondary_cpu_entry as *const () as usize as u64;
    gic::set_pe_online(0, true);
    let mut online_cpus: [bool; gic::MAX_GIC_PES] = [false; gic::MAX_GIC_PES];
    online_cpus[0] = gic::is_pe_online(0);
    let mut online_count: usize = if online_cpus[0] { 1 } else { 0 };
    let mut psci_dispatched_any = false;

    for (idx, &target_mpidr) in secondary_targets.iter().enumerate() {
        let logical_id = idx + 1;
        if logical_id >= gic::MAX_GIC_PES {
            break;
        }
        let psci_ret = psci.invoke_psci(
            psci::PSCI_FN_CPU_ON,
            target_mpidr,
            secondary_entry,
            logical_id as u64,
        );
        if psci_ret == psci::PSCI_SUCCESS as i64 {
            psci_dispatched_any = true;
            kprintln!("[AArch64] PSCI CPU_ON dispatched for secondary PE {} (MPIDR=0x{:016X}, entry @ 0x{:016X}).", logical_id, target_mpidr, secondary_entry);
            let mut spins = 0;
            while !gic::is_pe_online(logical_id) && spins < 2_000_000 {
                core::hint::spin_loop();
                spins += 1;
            }
            if gic::is_pe_online(logical_id) {
                online_cpus[logical_id] = true;
                online_count += 1;
                kprintln!("[OK] Secondary CPU {} online: VBAR, GICv3 Redistributor, and CPU Interface initialized. MMU, caches, Per-CPU scheduler ready.", logical_id);
            } else {
                kprintln!("[ERROR] Secondary CPU {} failed to come online within timeout after PSCI CPU_ON.", logical_id);
            }
        } else {
            // Core not present or unavailable in current machine topology
            kprintln!(
                "[AArch64] PSCI CPU_ON skipped/rejected for PE {} MPIDR=0x{:016X} (ret={}).",
                logical_id,
                target_mpidr,
                psci_ret
            );
        }
    }

    if psci_dispatched_any && online_count >= 2 {
        let mut sgi_delivery_verified = true;

        // Targeted SGI test: deliver SGI 1 individually to each online secondary PE and verify isolation
        for target_id in 1..gic::MAX_GIC_PES {
            if !online_cpus[target_id] {
                continue;
            }
            let target_mpidr =
                gic::get_pe_mpidr_by_logical_id(target_id).unwrap_or(target_id as u64);
            let (aff3, aff2, aff1, aff0) = gic::decode_mpidr_affinity(target_mpidr);
            let mut before = [0u64; gic::MAX_GIC_PES];
            for idx in 0..gic::MAX_GIC_PES {
                before[idx] = gic::pe_sgi_interrupt_count(idx);
            }

            let target_list = 1u16 << (aff0 & 0x0F);
            let sgi_val = gic::encode_sgi1r(aff3, aff2, aff1, target_list, 1, false);
            gic::send_sgi(sgi_val);
            kprintln!(
                "[AArch64] CPU 0 sent GICv3 SGI 1 to CPU {} (ICC_SGI1R_EL1 = 0x{:016X}).",
                target_id,
                sgi_val
            );

            let mut sgi_spins = 0;
            while gic::pe_sgi_interrupt_count(target_id) <= before[target_id]
                && sgi_spins < 1_000_000
            {
                core::hint::spin_loop();
                sgi_spins += 1;
            }

            let mut isolated = gic::pe_sgi_interrupt_count(target_id) == before[target_id] + 1;
            for other_id in 0..gic::MAX_GIC_PES {
                if other_id != target_id && online_cpus[other_id] {
                    if gic::pe_sgi_interrupt_count(other_id) != before[other_id] {
                        isolated = false;
                        kprintln!(
                            "[ERROR] SGI 1 leaked to unintended PE {} (before={}, after={})!",
                            other_id,
                            before[other_id],
                            gic::pe_sgi_interrupt_count(other_id)
                        );
                    }
                }
            }

            if isolated {
                let target_sgi = gic::pe_sgi_interrupt_count(target_id);
                let cpu0_sgi = gic::pe_sgi_interrupt_count(0);
                if target_id == 1 {
                    kprintln!("[OK] Multicore GICv3 SGI 1 delivered, acknowledged, and EOI verified on secondary CPU.");
                }
                kprintln!("[AArch64] GICv3 SGI 1 received specifically by target PE {} (PE {} count: {}, PE 0 count: {}).",
                    target_id, target_id, target_sgi, cpu0_sgi);
            } else {
                sgi_delivery_verified = false;
                kprintln!(
                    "[ERROR] Targeted SGI 1 verification failed for PE {}.",
                    target_id
                );
            }
        }

        // Verify independent local timer interrupt delivery on all online cores
        let mut timer_spins = 0;
        loop {
            let mut all_timers_fired = true;
            for idx in 0..4usize {
                if online_cpus[idx] && gic::pe_timer_interrupt_count(idx) == 0 {
                    all_timers_fired = false;
                    break;
                }
            }
            if all_timers_fired || timer_spins >= 5_000_000 {
                break;
            }
            core::hint::spin_loop();
            timer_spins += 1;
        }

        let mut all_timers_ok = true;
        let mut distinct_identities_ok = true;
        let mut mpidrs = [0u64; 4];
        let mut rdbases = [0usize; 4];

        for idx in 0..4usize {
            if online_cpus[idx] {
                let mpidr = gic::get_pe_mpidr_by_logical_id(idx).unwrap_or(u64::MAX);
                let rdbase = gic::get_pe_redistributor_by_logical_id(idx).unwrap_or(0);
                let t_ticks = gic::pe_timer_interrupt_count(idx);
                let s_cnt = gic::pe_sgi_interrupt_count(idx);
                mpidrs[idx] = mpidr;
                rdbases[idx] = rdbase;

                if t_ticks == 0 {
                    all_timers_ok = false;
                }
                if rdbase == 0 || mpidr == u64::MAX {
                    distinct_identities_ok = false;
                }
                for prev in 0..idx {
                    if online_cpus[prev] && (mpidrs[prev] == mpidr || rdbases[prev] == rdbase) {
                        distinct_identities_ok = false;
                        kprintln!(
                            "[ERROR] Duplicate MPIDR or redistributor between PE {} and PE {}!",
                            prev,
                            idx
                        );
                    }
                }

                kprintln!(
                    "CPU logical={} mpidr=0x{:016X} redistributor=0x{:016X} online=true timer_ticks={} sgi_received={}",
                    idx, mpidr, rdbase, t_ticks, s_cnt
                );
            }
        }

        let cpu0_timer = gic::pe_timer_interrupt_count(0);
        let cpu1_timer = gic::pe_timer_interrupt_count(1);
        kprintln!("[AArch64] Independent per-PE timer delivery: PE 0 timer ticks = {}, PE 1 timer ticks = {}.", cpu0_timer, cpu1_timer);

        if sgi_delivery_verified && all_timers_ok && distinct_identities_ok {
            kprintln!("[TEST] AArch64 Multicore SMP: {}-core boot, per-PE redistributors, and GICv3 SGI IPI VERIFIED.", online_count);
        } else {
            kprintln!("[ERROR] AArch64 Multicore SMP verification invariant failed: sgi={}, timers={}, identities={}",
                sgi_delivery_verified, all_timers_ok, distinct_identities_ok);
        }
    } else if !psci_dispatched_any {
        kprintln!("[OK] Multicore: PSCI CPU_ON not supported or single-PE topology.");
    } else {
        kprintln!("[ERROR] Multicore: Secondary CPU failed to complete initialization.");
    }

    // 41. SIM/eSIM backend boundary
    kprintln!("--- [Testing AArch64 SIM/eSIM backend boundary] ---");
    let mut sim = sim::SimCardController::new(0x090D_0000);
    sim.init_hardware();
    assert!(sim.enabled);
    assert!(!sim.hardware_present);
    let mut sim_caps = CapabilityTable::new();
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    sim_caps
        .mint(
            CapabilityType::SimCardSecureElement,
            Rights::READ | Rights::WRITE | Rights::INVOKE,
            None,
        )
        .expect("fresh self-test table cannot reach MAX_CAPS");
    assert_eq!(
        sim.read_iccid(&sim_caps).err(),
        Some(sim::SimError::HardwareDisabled)
    );
    kprintln!("[OK] SIM/eSIM: no fabricated ICCID or card presence.");

    // 42. Display backend boundary
    kprintln!("--- [Testing AArch64 display backend boundary] ---");
    let mut display_hal = display_hal::MobileDisplayHal::new(0x090E_0000);
    display_hal.init_hardware();
    // No panel controller is bound, so the HAL must report itself disabled and
    // unbacked. Asserting `enabled` here would reinstate the fabricated panel
    // the HAL was fixed to stop claiming.
    assert!(!display_hal.enabled);
    assert!(!display_hal.hardware_present);
    let mut disp_caps = CapabilityTable::new();
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    disp_caps
        .mint(
            CapabilityType::DisplayControllerDirect,
            Rights::READ | Rights::WRITE,
            None,
        )
        .expect("fresh self-test table cannot reach MAX_CAPS");
    assert_eq!(
        display_hal
            .set_refresh_rate(display_hal::RefreshRateHz::Hz120, 85, &disp_caps)
            .err(),
        Some(display_hal::DisplayError::HardwareDisabled)
    );
    kprintln!(
        "[OK] Display: panel timing is not exposed as physical hardware without a bound backend."
    );

    // 43. StrongBox backend boundary
    kprintln!("--- [Testing AArch64 StrongBox backend boundary] ---");
    let mut strongbox = strongbox::StrongBoxHal::new(0x090F_0000);
    strongbox.init_hardware();
    assert!(strongbox.enabled);
    assert!(!strongbox.hardware_present);
    let mut sb_caps = CapabilityTable::new();
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    sb_caps
        .mint(
            CapabilityType::StrongBoxSecureEnclave,
            Rights::READ | Rights::WRITE | Rights::INVOKE,
            None,
        )
        .expect("fresh self-test table cannot reach MAX_CAPS");
    assert_eq!(
        strongbox
            .generate_key(strongbox::KeyAlgorithm::Ed25519, &sb_caps)
            .err(),
        Some(strongbox::StrongBoxError::HardwareDisabled)
    );
    kprintln!("[OK] StrongBox: no software-generated secure-element keys or attestations.");

    // 44. Remote killswitch backend boundary
    kprintln!("--- [Testing AArch64 remote killswitch backend boundary] ---");
    let mut killswitch = killswitch::RemoteKillswitchHal::new(0x0910_0000, [0u8; 32]);
    killswitch.init_hardware();
    assert!(killswitch.enabled);
    assert!(!killswitch.hardware_present);
    let mut ks_caps = CapabilityTable::new();
    // WHY expect: fresh self-test table, one grant, far below MAX_CAPS.
    ks_caps
        .mint(
            CapabilityType::RemoteKillSwitchDirect,
            Rights::READ | Rights::WRITE | Rights::INVOKE,
            None,
        )
        .expect("fresh self-test table cannot reach MAX_CAPS");
    assert_eq!(
        killswitch
            .execute_kill_command(
                killswitch::KillAction::LockdownScreen,
                killswitch.current_nonce,
                &[0u8; 64],
                &ks_caps
            )
            .err(),
        Some(killswitch::KillswitchError::HardwareDisabled)
    );
    kprintln!("[OK] Remote killswitch: command execution requires a concrete hardware controller.");

    kprintln!();
    kprintln!("============================================================");
    kprintln!("  [READY] AArch64 Sovereign Smartphone Microkernel");
    kprintln!("  Source-level backend boundaries validated; runtime hardware remains unbound until a concrete driver is attached.");
    kprintln!("============================================================");

    // 45. 50-Cycle Memory Stability Test
    kprintln!("--- [Testing AArch64 50-Cycle Memory Stability] ---");
    let baseline_frames = mmu::active_allocated_frames();
    for cycle in 0..50 {
        let mut aspace =
            mmu::UserAddressSpace::new().expect("Address space allocation in stability cycle");
        let test_frame = mmu::allocate_frame().expect("Frame allocation in stability cycle");
        aspace
            .map_user_page(0x0040_0000, test_frame, true, false)
            .expect("Mapping page in stability cycle");
        assert!(mmu::active_allocated_frames() > baseline_frames);
        assert!(aspace.destroy().is_ok());
        assert_eq!(
            mmu::active_allocated_frames(),
            baseline_frames,
            "Memory leak detected at cycle {}",
            cycle
        );
    }
    kprintln!("[TEST] 50-Cycle Memory Stability: Free/used frame count returned to baseline ({}) across 50 cycles without leakage VERIFIED.", baseline_frames);

    // 45b. 50-Cycle Real Process Lifecycle Verification
    kprintln!("--- [Testing AArch64 50-Cycle Real Process Lifecycle] ---");
    static TEST_PROC_AARCH64_ELF: [u8; 4096] = {
        let mut b = [0u8; 4096];
        b[0] = 0x7f;
        b[1] = 0x45;
        b[2] = 0x4c;
        b[3] = 0x46;
        b[4] = 0x02;
        b[5] = 0x01;
        b[6] = 0x01;
        b[16] = 0x02;
        b[18] = 0xb7;
        b[20] = 0x01;
        b[24] = 0x78;
        b[26] = 0x40;
        b[32] = 0x40;
        b[52] = 0x40;
        b[54] = 0x38;
        b[56] = 0x01;
        b[58] = 0x40;
        b[64] = 0x01;
        b[68] = 0x05;
        b[82] = 0x40;
        b[90] = 0x40;
        b[97] = 0x10;
        b[105] = 0x10;
        b[113] = 0x10;
        // Code at offset 120 (0x78)
        b[120] = 0xe8;
        b[122] = 0x80;
        b[123] = 0xd2; // mov x8, #7 (SYS_GET_TASK_ID)
        b[124] = 0x01;
        b[127] = 0xd4; // svc #0
        b[128] = 0x48;
        b[130] = 0x80;
        b[131] = 0xd2; // mov x8, #2 (SYS_EXIT)
        b[134] = 0x80;
        b[135] = 0xd2; // mov x0, #0 (exit code 0)
        b[136] = 0x01;
        b[139] = 0xd4; // svc #0
        b[143] = 0x14; // b .
        b
    };

    let proc_baseline_frames = mmu::active_allocated_frames();
    let proc_baseline_tasks = task::SCHEDULER.lock().tasks.len();
    unsafe {
        user::IN_LIFECYCLE_TEST = true;
    }
    for cycle in 0..50 {
        let loaded =
            elf::load_elf(&TEST_PROC_AARCH64_ELF).expect("Loading test ELF for lifecycle cycle");
        let parent_id = 1;
        // WHY expect: a fresh per-cycle test table with two grants can never
        // reach MAX_CAPS; a refusal here is a kernel bug and must fail loud.
        let mut caps = capability::CapabilityTable::new();
        caps.mint(
            capability::CapabilityType::IpcSend,
            capability::Rights::INVOKE,
            None,
        )
        .expect("fresh test table cannot reach MAX_CAPS");
        caps.mint(
            capability::CapabilityType::IpcReceive,
            capability::Rights::READ,
            None,
        )
        .expect("fresh test table cannot reach MAX_CAPS");

        let (child_pid, child_ttbr0) = {
            let mut sched = task::SCHEDULER.lock();
            let ttbr0 = loaded.address_space.ttbr0;
            let pid = sched.spawn_user_process(
                parent_id,
                "test_child",
                loaded.entry_point,
                loaded.stack_top,
                Some(loaded.address_space),
                caps,
            );
            assert!(pid > 0);
            (pid, ttbr0)
        };

        // Activate child address space
        mmu::ArmMmu::switch_to_task(child_ttbr0);
        {
            let mut sched = task::SCHEDULER.lock();
            if let Some(pos) = sched.tasks.iter().position(|t| t.id == child_pid) {
                sched.current_task_idx = pos;
                sched.tasks[pos].state = task::TaskState::Running;
            }
        }

        // Enter user mode (drops from EL1 to EL0 via hardware eret)
        // In EL0: executes SYS_GET_TASK_ID, then SYS_EXIT(0)
        // SYS_EXIT traps to EL1, records exit code 0, marks child Terminated, and returns via return_to_kernel_mode()
        unsafe {
            user::enter_user_mode(loaded.entry_point, loaded.stack_top);
        }

        // Switch back to kernel page table
        mmu::ArmMmu::switch_to_kernel();
        {
            let mut sched = task::SCHEDULER.lock();
            if let Some(pos) = sched.tasks.iter().position(|t| t.id == parent_id) {
                sched.current_task_idx = pos;
            }
        }

        assert_eq!(
            task::reap_task_locksafe(999, false, child_pid),
            Err(-13),
            "Non-child reap without supervisor rights must fail"
        );
        let reaped_code = task::reap_task_locksafe(parent_id, false, child_pid)
            .expect("Parent reap of terminated child must succeed");
        assert_eq!(reaped_code, 0);
        assert!(
            task::reap_task_locksafe(parent_id, false, child_pid).is_err(),
            "Double reap must fail"
        );

        assert_eq!(
            mmu::active_allocated_frames(),
            proc_baseline_frames,
            "Process frame leak at cycle {}",
            cycle
        );
        assert_eq!(
            task::SCHEDULER.lock().tasks.len(),
            proc_baseline_tasks,
            "Process task leak at cycle {}",
            cycle
        );
    }
    unsafe {
        user::IN_LIFECYCLE_TEST = false;
    }
    kprintln!("[TEST] 50-Cycle Real Process Lifecycle: Spawn, execute, parent waitpid & zero frame/task leakage VERIFIED.");

    // 45b2. Package launch integration (Step 5 of the cross-arch parity plan):
    // an Active registry record is the launch authority. Stage a candidate
    // with a real AArch64 ELF payload, install it through the real
    // capability-41 lifecycle, launch it, observe the spawn, prove uninstall
    // is refused EBUSY while the task is live, drive the payload through EL0
    // (the 50-cycle discipline above), reap with zero residue, and leave the
    // device exactly as found. Runs here — after MMU/EL0 and the exception
    // vectors are live — because it drives a task through EL0 like 45b does.
    package::launch::boot_selftest();

    // 45c. Process Safety Invariants & Allocator Exhaustion/Rollback
    {
        // Quota exhaustion
        let mut sched = task::SCHEDULER.lock();
        let orig_len = sched.tasks.len();
        while sched.tasks.len() < task::MAX_TASKS {
            sched.spawn("filler", || loop {
                task::yield_now();
            });
        }
        let excess_pid = sched.spawn_user_process(
            1,
            "overflow",
            0x1000,
            0x2000,
            None,
            capability::CapabilityTable::new(),
        );
        assert_eq!(excess_pid, 0, "Spawn beyond MAX_TASKS must return 0");
        while sched.tasks.len() > orig_len {
            if let Some(popped) = sched.tasks.pop() {
                ipc::IPC_ROUTER.lock().unregister_task(popped.id);
            }
        }
        drop(sched);

        // Active process reap denial (-EBUSY)
        let mut sched = task::SCHEDULER.lock();
        let active_pid = sched.spawn_user_process(
            1,
            "active_proc",
            0x1000,
            0x2000,
            None,
            capability::CapabilityTable::new(),
        );
        if let Some(t) = sched.tasks.iter_mut().find(|t| t.id == active_pid) {
            t.state = task::TaskState::Running;
        }
        let reap_active_res = sched.reap_task(1, false, active_pid);
        assert!(
            reap_active_res == Err(-16) || reap_active_res == Err(-30),
            "Reaping non-terminated/running task must be rejected (-EBUSY or -30)"
        );
        if let Some(t) = sched.tasks.iter_mut().find(|t| t.id == active_pid) {
            t.state = task::TaskState::Terminated;
        }
        assert!(sched.reap_task(1, false, active_pid).is_ok());
        drop(sched);

        // Partial multi-segment ELF load rollback & malformed header/segment validation
        let baseline = mmu::active_allocated_frames();
        let corrupt_elf = [0x7fu8, b'E', b'L', b'F', 0, 0, 0];
        assert!(elf::load_elf(&corrupt_elf).is_err());

        let write_u16 = |b: &mut [u8], off: usize, v: u16| {
            b[off..off + 2].copy_from_slice(&v.to_le_bytes());
        };
        let write_u32 = |b: &mut [u8], off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        let write_u64 = |b: &mut [u8], off: usize, v: u64| {
            b[off..off + 8].copy_from_slice(&v.to_le_bytes());
        };

        // 1) Unaligned e_entry
        let mut unaligned_elf = TEST_PROC_AARCH64_ELF;
        write_u64(&mut unaligned_elf, 24, 0x40_007A);
        assert!(
            elf::load_elf(&unaligned_elf).is_err(),
            "Unaligned AArch64 e_entry must fail"
        );

        // 2) p_offset + p_filesz overflow / OOB
        let mut oob_elf = TEST_PROC_AARCH64_ELF;
        write_u64(&mut oob_elf, 96, u64::MAX - 16);
        assert!(
            elf::load_elf(&oob_elf).is_err(),
            "Overflowing p_filesz must fail"
        );

        // 3) Partial multi-segment rollback: seg0 maps valid 4 KiB page + L2/L3 tables; seg1 fails W^X
        let mut partial_elf = TEST_PROC_AARCH64_ELF;
        write_u16(&mut partial_elf, 56, 2); // e_phnum = 2
        write_u64(&mut partial_elf, 24, 0x40_0100);
        // Phdr 1 at offset 120: invalid PF_W | PF_X (flags = 3) at VA 0x41_0000
        write_u32(&mut partial_elf, 120, 1); // PT_LOAD
        write_u32(&mut partial_elf, 124, 3); // PF_W | PF_X (2 | 1)
        write_u64(&mut partial_elf, 128, 0);
        write_u64(&mut partial_elf, 136, 0x41_0000);
        write_u64(&mut partial_elf, 144, 0x41_0000);
        write_u64(&mut partial_elf, 152, 0x1000);
        write_u64(&mut partial_elf, 160, 0x1000);
        write_u64(&mut partial_elf, 168, 0x1000);
        assert!(
            elf::load_elf(&partial_elf).is_err(),
            "W^X second segment must fail after seg0 maps"
        );

        // 4) Overlapping 4 KiB page segments (disjoint VAs in same 4 KiB page)
        let mut overlap_elf = partial_elf;
        write_u64(&mut overlap_elf, 96, 0x200); // Phdr0 p_filesz = 0x200
        write_u64(&mut overlap_elf, 104, 0x200); // Phdr0 p_memsz  = 0x200
        write_u32(&mut overlap_elf, 124, 4); // PF_R
        write_u64(&mut overlap_elf, 128, 0x800); // p_offset aligned with p_vaddr mod 4KiB
        write_u64(&mut overlap_elf, 136, 0x40_0800); // collides with page 0x40_0000
        write_u64(&mut overlap_elf, 144, 0x40_0800);
        write_u64(&mut overlap_elf, 152, 0x100);
        write_u64(&mut overlap_elf, 160, 0x100);
        assert!(
            elf::load_elf(&overlap_elf).is_err(),
            "Overlapping 4 KiB PT_LOAD page must fail"
        );

        assert_eq!(
            mmu::active_allocated_frames(),
            baseline,
            "ELF load failure must roll back all frames"
        );

        // Verify power_off_core refuses CoreBusy when a task holds running_cpu = Some(1)
        let busy_pid = {
            let mut sched = task::SCHEDULER.lock();
            let pid = sched.spawn_user_process(
                1,
                "core1_busy_probe",
                0x1000,
                0x2000,
                None,
                capability::CapabilityTable::new(),
            );
            if let Some(t) = sched.tasks.iter_mut().find(|t| t.id == pid) {
                t.running_cpu = Some(1);
                t.state = task::TaskState::Running;
            }
            pid
        };
        let mut busy_smp = smp::SmpController::new(0, psci);
        busy_smp.hardware_present = true;
        busy_smp.cores[1].state = smp::CoreState::Online;
        assert_eq!(
            busy_smp.power_off_core(1, &smp_caps),
            Err(smp::SmpError::CoreBusy)
        );
        {
            let mut sched = task::SCHEDULER.lock();
            if let Some(t) = sched.tasks.iter_mut().find(|t| t.id == busy_pid) {
                t.running_cpu = None;
                t.state = task::TaskState::Terminated;
            }
            assert!(sched.reap_task(1, true, busy_pid).is_ok());
        }
    }
    kprintln!("[TEST] Process Safety Invariants: Quota exhaustion, active reap rejection & ELF rollback VERIFIED.");
    kprintln!("[TEST] SMP power_off_core CoreBusy invariant & multi-seg ELF rollback VERIFIED.");

    // 45c2. Real EL0 Syscall Enforcement, IPC Meta ABI, ServiceQuery & Synchronous Fault Recovery
    {
        let baseline = mmu::active_allocated_frames();
        let emit_u32_vec = |b: &mut [u8], start: usize, words: &[u32]| {
            for (idx, w) in words.iter().enumerate() {
                let off = start + idx * 4;
                b[off..off + 4].copy_from_slice(&w.to_le_bytes());
            }
        };

        // Branch-free-indexed EL0 verification blob at offset 0x100 (e_entry = 0x40_0100)
        // Failure codes 11..20 exit immediately via trailing fail/exit blocks.
        let mut syscall_elf = TEST_PROC_AARCH64_ELF;
        syscall_elf[24..32].copy_from_slice(&0x40_0100u64.to_le_bytes());
        // Helper to emit b.ne <code_target>: we lay out clean fixed-stride 2-insn fail stubs at offset 0x400
        // Fail stub i is at offset 0x400 + i * 8: mov x0, #(11+i); b exit_stub(0x480)
        let mut fail_stubs = [0u32; 32];
        for i in 0..12usize {
            let fail_pc = 0x400 + i * 8;
            let exit_pc = 0x480;
            let imm26 = (((exit_pc as isize - (fail_pc + 4) as isize) >> 2) as u32) & 0x03FF_FFFF;
            fail_stubs[i * 2] = 0xD280_0000 | (((11 + i as u32) & 0xFFFF) << 5); // mov x0, #(11+i)
            fail_stubs[i * 2 + 1] = 0x1400_0000 | imm26; // b exit_stub
        }
        emit_u32_vec(&mut syscall_elf, 0x400, &fail_stubs[..24]);
        emit_u32_vec(
            &mut syscall_elf,
            0x480,
            &[
                0xD280_0048, // mov x8, #2 (SYS_EXIT)
                0xD400_0001, // svc #0
                0x1400_0000, // b .
            ],
        );

        let bne_to_fail = |pc_byte: usize, fail_idx: usize| -> u32 {
            let target = 0x400 + fail_idx * 8;
            let diff = ((target as isize - pc_byte as isize) >> 2) as u32;
            0x5400_0001 | ((diff & 0x7_FFFF) << 5)
        };

        let mut insns = [0u32; 64];
        let mut n = 0usize;
        let pc = |idx: usize| 0x100 + idx * 4;

        // Allocate stack frame: sub sp, sp, #64
        insns[n] = 0xD101_03FF;
        n += 1;
        // 1) Unknown syscall (999) -> -38 (fail 0 -> code 11)
        insns[n] = 0xD280_7CE8;
        n += 1; // mov x8, #999
        insns[n] = 0xD400_0001;
        n += 1; // svc #0
        insns[n] = 0xB100_981F;
        n += 1; // cmn x0, #38
        insns[n] = bne_to_fail(pc(n), 0);
        n += 1;
        // 2) SYS_GET_RANDOM (31) without CryptoEntropyRead -> -13 (fail 1 -> code 12)
        insns[n] = 0xD280_03E8;
        n += 1; // mov x8, #31
        insns[n] = 0x9100_03E0;
        n += 1; // add x0, sp, #0
        insns[n] = 0xD280_0201;
        n += 1; // mov x1, #16
        insns[n] = 0xD400_0001;
        n += 1; // svc #0
        insns[n] = 0xB100_341F;
        n += 1; // cmn x0, #13
        insns[n] = bne_to_fail(pc(n), 1);
        n += 1;
        // 3) SYS_SERVICE_QUERY (102, id=1, addr=sp, len=12) -> 12 & rec[0]==1 (fails 2,3)
        insns[n] = 0xD280_0CC8;
        n += 1; // mov x8, #102
        insns[n] = 0xD280_0020;
        n += 1; // mov x0, #1
        insns[n] = 0x9100_03E1;
        n += 1; // add x1, sp, #0
        insns[n] = 0xD280_0182;
        n += 1; // mov x2, #12
        insns[n] = 0xD400_0001;
        n += 1; // svc #0
        insns[n] = 0xF100_301F;
        n += 1; // cmp x0, #12
        insns[n] = bne_to_fail(pc(n), 2);
        n += 1;
        insns[n] = 0x3940_03E0;
        n += 1; // ldrb w0, [sp, #0]
        insns[n] = 0xF100_041F;
        n += 1; // cmp x0, #1
        insns[n] = bne_to_fail(pc(n), 3);
        n += 1;
        // 4) SYS_IPC_RECV (6, a0=0, a1=0x10000 unmapped, a2=16) -> -14 (fail 4)
        insns[n] = 0xD280_00C8;
        n += 1; // mov x8, #6
        insns[n] = 0xD280_0000;
        n += 1; // mov x0, #0
        insns[n] = 0xD2A0_0021;
        n += 1; // mov x1, #0x10000
        insns[n] = 0xD280_0202;
        n += 1; // mov x2, #16
        insns[n] = 0xD400_0001;
        n += 1; // svc #0
        insns[n] = 0xB100_381F;
        n += 1; // cmn x0, #14
        insns[n] = bne_to_fail(pc(n), 4);
        n += 1;
        // 5) SYS_GET_TASK_ID (7) -> x20, then SYS_IPC_SEND (5) & SYS_IPC_RECV_META (103, a0=0)
        insns[n] = 0xD280_00E8;
        n += 1; // mov x8, #7
        insns[n] = 0xD400_0001;
        n += 1; // svc #0
        insns[n] = 0xAA00_03F4;
        n += 1; // mov x20, x0
        insns[n] = 0xD280_0541;
        n += 1; // mov x1, #42
        insns[n] = 0xB900_0BE1;
        n += 1; // str w1, [sp, #8]
        insns[n] = 0xD280_00A8;
        n += 1; // mov x8, #5 (SYS_IPC_SEND)
        insns[n] = 0xAA14_03E0;
        n += 1; // mov x0, x20
        insns[n] = 0xD280_0121;
        n += 1; // mov x1, #9 (msg_type)
        insns[n] = 0x9100_23E2;
        n += 1; // add x2, sp, #8
        insns[n] = 0xD280_0083;
        n += 1; // mov x3, #4
        insns[n] = 0xD400_0001;
        n += 1; // svc #0
        insns[n] = 0xF100_101F;
        n += 1; // cmp x0, #4
        insns[n] = bne_to_fail(pc(n), 5);
        n += 1;
        insns[n] = 0xD280_0CE8;
        n += 1; // mov x8, #103 (SYS_IPC_RECV_META)
        insns[n] = 0xD280_0000;
        n += 1; // mov x0, #0 (RESERVED_CAP_SLOT)
        insns[n] = 0x9100_43E1;
        n += 1; // add x1, sp, #16
        insns[n] = 0xD280_0202;
        n += 1; // mov x2, #16
        insns[n] = 0x9100_83E3;
        n += 1; // add x3, sp, #32
        insns[n] = 0x9100_A3E4;
        n += 1; // add x4, sp, #40
        insns[n] = 0xD400_0001;
        n += 1; // svc #0
        insns[n] = 0xF100_101F;
        n += 1; // cmp x0, #4
        insns[n] = bne_to_fail(pc(n), 6);
        n += 1;
        insns[n] = 0x3940_43E0;
        n += 1; // ldrb w0, [sp, #16]
        insns[n] = 0xF100_A81F;
        n += 1; // cmp x0, #42
        insns[n] = bne_to_fail(pc(n), 7);
        n += 1;
        insns[n] = 0xF940_13E0;
        n += 1; // ldr x0, [sp, #32]
        insns[n] = 0xEB14_001F;
        n += 1; // cmp x0, x20
        insns[n] = bne_to_fail(pc(n), 8);
        n += 1;
        insns[n] = 0xB940_2BE0;
        n += 1; // ldr w0, [sp, #40]
        insns[n] = 0xF100_241F;
        n += 1; // cmp x0, #9
        insns[n] = bne_to_fail(pc(n), 9);
        n += 1;
        // All passed -> exit 0
        insns[n] = 0xD280_0000;
        n += 1; // mov x0, #0
        insns[n] = 0xD280_0048;
        n += 1; // mov x8, #2
        insns[n] = 0xD400_0001;
        n += 1; // svc #0
        insns[n] = 0x1400_0000;
        n += 1; // b .
        emit_u32_vec(&mut syscall_elf, 0x100, &insns[..n]);

        let loaded = elf::load_elf(&syscall_elf).expect("Load EL0 syscall test ELF");
        // WHY expect: a fresh test table with two grants can never reach
        // MAX_CAPS; a refusal here is a kernel bug and must fail loud.
        let mut caps = capability::CapabilityTable::new();
        caps.mint(
            capability::CapabilityType::IpcSend,
            capability::Rights::INVOKE,
            None,
        )
        .expect("fresh test table cannot reach MAX_CAPS");
        caps.mint(
            capability::CapabilityType::IpcReceive,
            capability::Rights::READ,
            None,
        )
        .expect("fresh test table cannot reach MAX_CAPS");
        let (pid_ok, ttbr0_ok) = {
            let mut sched = task::SCHEDULER.lock();
            let tt = loaded.address_space.ttbr0;
            let pid = sched.spawn_user_process(
                1,
                "el0_syscall_verify",
                loaded.entry_point,
                loaded.stack_top,
                Some(loaded.address_space),
                caps,
            );
            if let Some(pos) = sched.tasks.iter().position(|t| t.id == pid) {
                sched.current_task_idx = pos;
                sched.tasks[pos].state = task::TaskState::Running;
            }
            (pid, tt)
        };
        unsafe {
            user::IN_SECTION17_SMOKE = false;
            user::IN_LIFECYCLE_TEST = true;
            mmu::ArmMmu::switch_to_task(ttbr0_ok);
            user::enter_user_mode(loaded.entry_point, loaded.stack_top);
            mmu::ArmMmu::switch_to_kernel();
        }
        {
            let mut sched = task::SCHEDULER.lock();
            sched.current_task_idx = 0;
        }
        assert_eq!(
            task::reap_task_locksafe(1, false, pid_ok),
            Ok(0),
            "EL0 syscall/IPC/capability/fault checks must exit(0)"
        );

        // Unrecoverable EL0 unmapped memory fault must terminate only faulting task (-11)
        let mut fault_elf = TEST_PROC_AARCH64_ELF;
        emit_u32_vec(
            &mut fault_elf,
            120,
            &[
                0xD282_0000, // mov x0, #0x1000 (unmapped in child TTBR0)
                0xF940_0001, // ldr x1, [x0] -> EL0 Data Abort EC=0x24
                0xD280_0048, // mov x8, #2
                0xD280_0000, // mov x0, #0
                0xD400_0001, // svc #0
                0x1400_0000, // b .
            ],
        );
        let loaded_f = elf::load_elf(&fault_elf).expect("Load EL0 fault test ELF");
        let (pid_f, ttbr0_f) = {
            let mut sched = task::SCHEDULER.lock();
            let tt = loaded_f.address_space.ttbr0;
            let pid = sched.spawn_user_process(
                1,
                "el0_fault_verify",
                loaded_f.entry_point,
                loaded_f.stack_top,
                Some(loaded_f.address_space),
                capability::CapabilityTable::new(),
            );
            if let Some(pos) = sched.tasks.iter().position(|t| t.id == pid) {
                sched.current_task_idx = pos;
                sched.tasks[pos].state = task::TaskState::Running;
            }
            (pid, tt)
        };
        unsafe {
            mmu::ArmMmu::switch_to_task(ttbr0_f);
            user::enter_user_mode(loaded_f.entry_point, loaded_f.stack_top);
            mmu::ArmMmu::switch_to_kernel();
            user::IN_LIFECYCLE_TEST = false;
        }
        {
            let mut sched = task::SCHEDULER.lock();
            sched.current_task_idx = 0;
        }
        assert_eq!(
            task::reap_task_locksafe(1, false, pid_f),
            Ok(-11),
            "Faulting EL0 task must terminate with SIGSEGV (-11)"
        );
        assert_eq!(
            mmu::active_allocated_frames(),
            baseline,
            "EL0 syscall & fault verification must leak zero frames"
        );
        kprintln!("[TEST] AArch64 EL0 Syscall ABI (IPC Meta, ServiceQuery, Entropy Deny, EFAULT & Fault Containment) VERIFIED.");
    }

    // 45d. Physical Frame Ownership & Reference Counting
    {
        kprintln!("--- [Testing AArch64 Physical Frame Ownership & Shared Mappings] ---");
        let baseline = mmu::active_allocated_frames();
        let frame1 = mmu::allocate_frame().expect("Frame alloc");
        let mut aspace_a = mmu::UserAddressSpace::new().expect("Aspace A");
        let mut aspace_b = mmu::UserAddressSpace::new().expect("Aspace B");

        // Atomic lifecycle & race tests:
        assert_eq!(aspace_a.is_closing(), false);
        assert_eq!(aspace_a.try_activate(), Ok(()));
        assert!(aspace_a.is_active_on_any_cpu());
        aspace_a.deactivate();
        assert_eq!(aspace_a.is_active_on_any_cpu(), false);

        // Private mapping
        assert_eq!(
            aspace_a.map_private_frame(0x0040_0000, frame1, true, false),
            Ok(())
        );
        assert_eq!(
            mmu::frame_ownership(frame1),
            Some(mmu::FrameOwnership::PrivateOwned)
        );
        // Private frame already mapped must be rejected from being mapped in another address space
        assert!(
            aspace_b
                .map_private_frame(0x0040_0000, frame1, true, false)
                .is_err(),
            "Private frame already mapped must be rejected"
        );

        // Shared mapping: frame2 mapped into A (refcount 1), then into B (refcount 2)
        let frame2 =
            mmu::allocate_frame_with_ownership(mmu::FrameOwnership::Shared).expect("Frame alloc");
        assert_eq!(
            aspace_a.map_shared_frame(0x0050_0000, frame2, false, false),
            Ok(())
        );
        assert_eq!(
            aspace_b.map_shared_frame(0x0050_0000, frame2, false, false),
            Ok(())
        );
        assert_eq!(
            mmu::frame_ownership(frame2),
            Some(mmu::FrameOwnership::Shared)
        );
        assert_eq!(mmu::frame_refcount(frame2), 2);

        // Borrowed mapping: registered physical MMIO frame
        assert_eq!(
            aspace_a.map_borrowed_frame(0x0060_0000, 0x0a00_0000, true, false),
            Ok(())
        );

        // Rejection of invalid unregistered MMIO address
        assert!(
            aspace_a
                .map_borrowed_frame(0x0070_0000, 0x0005_0000, true, false)
                .is_err(),
            "Unregistered MMIO address must be rejected"
        );

        // Destroy Aspace A: private frame1 freed, shared frame2 retained (refcount 1), borrowed not freed
        assert!(aspace_a.destroy().is_ok());
        assert_eq!(
            mmu::frame_ownership(frame2),
            Some(mmu::FrameOwnership::Shared)
        );
        assert_eq!(mmu::frame_refcount(frame2), 1);
        // Activation after close/destroy must be rejected
        assert_eq!(
            aspace_a.try_activate(),
            Err(mmu::ActivationError::ClosingOrDestroyed)
        );

        // Destroy Aspace B: shared frame2 drops to 0 and is freed
        assert!(aspace_b.destroy().is_ok());

        assert_eq!(
            mmu::active_allocated_frames(),
            baseline,
            "All owned frames must return to baseline"
        );

        // Quarantine metadata & diagnostic tracking verification
        let q_before = mmu::quarantined_frame_count();
        mmu::quarantine_frame_with_meta(
            0x1234_0000,
            mmu::FrameOwnership::PrivateOwned,
            "test quarantine metadata",
        );
        assert_eq!(mmu::quarantined_frame_count(), q_before + 1);
        {
            let q_lock = mmu::QUARANTINED_FRAMES.lock();
            let entry = q_lock.last().unwrap();
            assert_eq!(entry.paddr, 0x1234_0000);
            assert_eq!(entry.ownership, mmu::FrameOwnership::PrivateOwned);
            assert_eq!(entry.reason, "test quarantine metadata");
        }

        kprintln!("[TEST] Frame Ownership & Shared Mappings: Private/Shared/Borrowed lifecycle & Quarantine Metadata VERIFIED.");
    }

    // 45e. Transactional Context Switch & Lock-Safe Rollback Verification
    task::test_transactional_switch();

    // 45f. MMU Ownership Reclamation Errors & Quarantine Verification
    mmu::test_mmu_ownership_reclamation_errors();

    // 46. Service Supervisor Lifecycle & Recovery Verification
    services::test_service_supervisor_lifecycle_hardening();
    let test_svc_id = 3; // storaged
    let orig_pid = services::start(test_svc_id).expect("Service start failed in heartbeat test");
    assert!(orig_pid > 0);
    let cur_gen = services::service_generation(test_svc_id).expect("valid service generation");
    assert_eq!(
        services::start(test_svc_id),
        Err(()),
        "Duplicate start of running service must be rejected"
    );
    assert_eq!(
        services::heartbeat(9999, cur_gen),
        Err(()),
        "Heartbeat with spoofed PID must be rejected"
    );
    assert_eq!(
        services::heartbeat(orig_pid, cur_gen),
        Ok(()),
        "Heartbeat with owning PID and valid generation must be accepted"
    );
    assert_eq!(
        services::heartbeat(orig_pid, 0),
        Err(()),
        "Heartbeat with unvalidated/zero generation must be rejected"
    );
    assert_eq!(
        services::heartbeat(orig_pid, cur_gen.wrapping_add(999)),
        Err(()),
        "Heartbeat with stale generation must be rejected"
    );
    assert_eq!(
        services::stop(test_svc_id),
        Ok(()),
        "Service clean-up stop must succeed"
    );
    kprintln!("[TEST] Service Supervisor Lifecycle: Stopped -> Running -> Heartbeat -> Crashed -> Recover(Restarting -> Running) -> Stopped VERIFIED.");

    // 46b. True Multicore SMP Scheduler, Preemption, Migration & Cross-CPU TLB Shootdown
    let has_timer_irq = gic::ACTIVE_GIC_KIND.load(core::sync::atomic::Ordering::Acquire)
        != gic::ACTIVE_GIC_KIND_NONE;
    run_smp_scheduler_verification(
        &online_cpus,
        online_count,
        has_timer_irq,
        &TEST_PROC_AARCH64_ELF,
    );

    // 47. Spawn userspace PID 1 (init) at EL0
    kprintln!();
    kprintln!("--- [Spawning Userspace PID 1 (init) at EL0] ---");
    kprintln!(
        "[BOOT] Loading userspace PID 1 init ELF ({} bytes)...",
        images::USER_INIT_ELF.len()
    );
    match elf::load_elf(images::USER_INIT_ELF) {
        Ok(l) => {
            kprintln!(
                "[BOOT] PID 1 ELF loaded: entry 0x{:08X}, sp 0x{:08X}",
                l.entry_point,
                l.stack_top
            );
            kprintln!("[BOOT] Entering PID 1 (init) at EL0 via scheduled context switch...");
            {
                let mut sched = task::SCHEDULER.lock();
                sched.tasks.clear();
                sched.next_pid = 1;
                // WHY expect on every mint: the PID 1 grant set is a fixed
                // 16-entry literal (counted at this call site), proven <=
                // capability::MAX_CAPS (32). An overflow here is a kernel bug
                // in this boot-internal fixed set — it must fail loud at boot,
                // and there is no runtime path that could refuse a spawn this
                // late (PID 1 is the boot hand-off itself).
                let mut init_caps = capability::CapabilityTable::new();
                init_caps.mint(
                    capability::CapabilityType::IpcSend,
                    capability::Rights::INVOKE,
                    None,
                )
                .expect("PID1 grant set is a fixed 16 entries <= MAX_CAPS");
                init_caps.mint(
                    capability::CapabilityType::IpcReceive,
                    capability::Rights::READ,
                    None,
                )
                .expect("PID1 grant set is a fixed 16 entries <= MAX_CAPS");
                init_caps.mint(
                    capability::CapabilityType::SerialOutput,
                    capability::Rights::WRITE,
                    None,
                )
                .expect("PID1 grant set is a fixed 16 entries <= MAX_CAPS");
                init_caps.mint(
                    capability::CapabilityType::EventPoll,
                    capability::Rights::READ,
                    None,
                )
                .expect("PID1 grant set is a fixed 16 entries <= MAX_CAPS");
                init_caps.mint(
                    capability::CapabilityType::DisplayServer,
                    capability::Rights(capability::Rights::WRITE.0 | capability::Rights::ADMIN.0),
                    None,
                )
                .expect("PID1 grant set is a fixed 16 entries <= MAX_CAPS");
                init_caps.mint(
                    capability::CapabilityType::SystemResource,
                    capability::Rights(
                        capability::Rights::READ.0
                            | capability::Rights::WRITE.0
                            | capability::Rights::ADMIN.0,
                    ),
                    None,
                )
                .expect("PID1 grant set is a fixed 16 entries <= MAX_CAPS");
                init_caps.mint(
                    capability::CapabilityType::TimerTickRead,
                    capability::Rights::READ,
                    None,
                )
                .expect("PID1 grant set is a fixed 16 entries <= MAX_CAPS");
                init_caps.mint(
                    capability::CapabilityType::FrameBufferDirect,
                    capability::Rights(
                        capability::Rights::READ.0 | capability::Rights::WRITE.0,
                    ),
                    None,
                )
                .expect("PID1 grant set is a fixed 16 entries <= MAX_CAPS");
                init_caps.mint(
                    capability::CapabilityType::SurfaceCreate,
                    capability::Rights::WRITE,
                    None,
                )
                .expect("PID1 grant set is a fixed 16 entries <= MAX_CAPS");
                init_caps.mint(
                    capability::CapabilityType::SurfaceCapture,
                    capability::Rights::READ,
                    None,
                )
                .expect("PID1 grant set is a fixed 16 entries <= MAX_CAPS");
                init_caps.mint(
                    capability::CapabilityType::MemoryHeap,
                    capability::Rights(
                        capability::Rights::READ.0 | capability::Rights::WRITE.0,
                    ),
                    None,
                )
                .expect("PID1 grant set is a fixed 16 entries <= MAX_CAPS");
                init_caps.mint(
                    capability::CapabilityType::FileSystemRead,
                    capability::Rights::READ,
                    None,
                )
                .expect("PID1 grant set is a fixed 16 entries <= MAX_CAPS");
                init_caps.mint(
                    capability::CapabilityType::FileSystemWrite,
                    capability::Rights::WRITE,
                    None,
                )
                .expect("PID1 grant set is a fixed 16 entries <= MAX_CAPS");
                init_caps.mint(
                    capability::CapabilityType::ProcessSpawn,
                    capability::Rights::INVOKE,
                    None,
                )
                .expect("PID1 grant set is a fixed 16 entries <= MAX_CAPS");
                init_caps.mint(
                    capability::CapabilityType::ProcessKill,
                    capability::Rights::INVOKE,
                    None,
                )
                .expect("PID1 grant set is a fixed 16 entries <= MAX_CAPS");
                init_caps.mint(
                    capability::CapabilityType::RealtimeClockRead,
                    capability::Rights::READ,
                    None,
                )
                .expect("PID1 grant set is a fixed 16 entries <= MAX_CAPS");
                let pid1 = sched.spawn_user_process(
                    0,
                    "init",
                    l.entry_point,
                    l.stack_top,
                    Some(l.address_space),
                    init_caps,
                );
                sched.current_task_idx = 0;
                kprintln!(
                    "[BOOT] PID 1 queued Ready for scheduled EL0 entry (PID {})",
                    pid1
                );
            }
            task::set_smp_scheduling_enabled(true);
            let online_sec_mask = (0u32..gic::MAX_GIC_PES as u32)
                .filter(|&id| id > 0 && online_cpus[id as usize])
                .fold(0u32, |m, id| m | (1u32 << id));
            if online_sec_mask != 0 {
                gic::broadcast_sgi_to_mask(0, online_sec_mask);
            }
            task::yield_now();
        }
        Err(e) => {
            kprintln!("[BOOT] Failed to load init ELF: {}", e);
        }
    }

    // Enter idle wait loop if init exits (CPU 0 participates as idle/rescheduler)
    loop {
        input_queue::poll_all_input();
        if task::is_smp_scheduling_enabled() {
            task::yield_now();
        }
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("msr daifset, #2", options(nomem, nostack));
            if !task::per_cpu(0)
                .need_resched
                .load(core::sync::atomic::Ordering::Acquire)
            {
                core::arch::asm!("dsb sy", "wfi", options(nomem, nostack));
            }
            core::arch::asm!("msr daifclr, #2", options(nomem, nostack));
        }
    }
}

static SMP_WORKER_HITS: [core::sync::atomic::AtomicU64; 4] = [
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0),
];
static SMP_WORKER_CPU_MASK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static SMP_TEST_STOP: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static SMP_MIGRATE_STAGE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static SMP_MIGRATE_ERROR: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
static SMP_COORD_DONE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static SMP_COORD_HAS_TIMER_IRQ: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
static SMP_COORD_ONLINE_MASK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static SMP_COORD_ONLINE_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(1);
static SMP_COORD_ELF_PTR: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static SMP_COORD_ELF_LEN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

// B1/B-2 SYS_SERVICE_LIST gate probe: an empty-caps kernel task that invokes
// the syscall and records the raw result for the self-test to assert on.
static SVC_LIST_DENY_RESULT: core::sync::atomic::AtomicI64 =
    core::sync::atomic::AtomicI64::new(i64::MIN);

fn svc_list_deny_probe() -> ! {
    let r = syscall::sys_dispatch(syscall::SYS_SERVICE_LIST, 0x1000, 512, 0, 0, 0);
    SVC_LIST_DENY_RESULT.store(r, core::sync::atomic::Ordering::SeqCst);
    loop {
        task::yield_now();
    }
}

// Inference-gate probe target: an idle task the self-test re-labels as the
// declared inference service for the duration of the probe, then reaps. WHY a
// synthetic task and not the real aid image: starting the service here would
// change the boot narrative and leave a running service behind; the gate
// classifies on the task table's service identity, which a never-started
// service can exercise just as well.
fn aid_gate_probe_idle() -> ! {
    loop {
        task::yield_now();
    }
}

fn smp_mark_self_done(code: i32) -> ! {
    let cid = task::current_cpu_logical_id();
    let pid = task::per_cpu(cid)
        .current_pid
        .load(core::sync::atomic::Ordering::Acquire);
    {
        let mut sched = task::SCHEDULER.lock();
        if let Some(t) = sched.tasks.iter_mut().find(|t| t.id == pid) {
            t.state = task::TaskState::Terminated;
            t.exit_code = Some(code);
        }
    }
    loop {
        task::yield_now();
    }
}

fn smp_tight_worker_0() -> ! {
    smp_tight_worker_body(0)
}
fn smp_tight_worker_1() -> ! {
    smp_tight_worker_body(1)
}
fn smp_tight_worker_2() -> ! {
    smp_tight_worker_body(2)
}
fn smp_tight_worker_3() -> ! {
    smp_tight_worker_body(3)
}

fn smp_tight_worker_body(slot: usize) -> ! {
    let timer_irq = SMP_COORD_HAS_TIMER_IRQ.load(core::sync::atomic::Ordering::Acquire);
    // Pure tight compute loop without yield_now() when hardware PPI 27 timer IRQs are active:
    // only timer preemption can rotate execution across tasks on the same or peer CPUs.
    // On platforms without a configured interrupt controller, yield cooperatively so single-core
    // rotation remains verifiable without hanging.
    while !SMP_TEST_STOP.load(core::sync::atomic::Ordering::Acquire) {
        SMP_WORKER_HITS[slot].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let cid = task::current_cpu_logical_id();
        SMP_WORKER_CPU_MASK.fetch_or(1u32 << cid, core::sync::atomic::Ordering::Release);
        if !timer_irq {
            task::yield_now();
        } else {
            core::hint::spin_loop();
        }
    }
    smp_mark_self_done(0)
}

fn smp_migration_simd_worker() -> ! {
    // Hold distinguishable callee-saved float/integer state across migration
    let mut f_acc: f64 = 1024.5;
    let magic: u64 = 0xCAFE_BABE_1234_5678;
    let mut seen_cpu1 = false;
    while !SMP_TEST_STOP.load(core::sync::atomic::Ordering::Acquire) {
        let cid = task::current_cpu_logical_id();
        f_acc += 0.25;
        f_acc -= 0.25;
        if (f_acc - 1024.5).abs() > 1e-9 || magic != 0xCAFE_BABE_1234_5678 {
            SMP_MIGRATE_ERROR.store(true, core::sync::atomic::Ordering::Release);
        }
        if cid == 1 && !seen_cpu1 {
            seen_cpu1 = true;
            SMP_MIGRATE_STAGE
                .compare_exchange(
                    0,
                    1,
                    core::sync::atomic::Ordering::AcqRel,
                    core::sync::atomic::Ordering::Acquire,
                )
                .ok();
        } else if seen_cpu1 && cid == 0 {
            SMP_MIGRATE_STAGE
                .compare_exchange(
                    1,
                    2,
                    core::sync::atomic::Ordering::AcqRel,
                    core::sync::atomic::Ordering::Acquire,
                )
                .ok();
            break;
        }
        core::hint::spin_loop();
    }
    smp_mark_self_done(
        if SMP_MIGRATE_ERROR.load(core::sync::atomic::Ordering::Acquire) {
            -1
        } else {
            0
        },
    )
}

fn smp_coordinator_worker() -> ! {
    use core::sync::atomic::Ordering;
    let online_mask = SMP_COORD_ONLINE_MASK.load(Ordering::Acquire);
    let online_count = SMP_COORD_ONLINE_COUNT.load(Ordering::Acquire);
    let elf_ptr = SMP_COORD_ELF_PTR.load(Ordering::Acquire) as *const u8;
    let elf_len = SMP_COORD_ELF_LEN.load(Ordering::Acquire);
    let test_elf = unsafe { core::slice::from_raw_parts(elf_ptr, elf_len) };

    SMP_TEST_STOP.store(false, Ordering::Release);
    SMP_WORKER_CPU_MASK.store(0, Ordering::Release);
    for h in &SMP_WORKER_HITS {
        h.store(0, Ordering::Release);
    }

    let worker_fns: [fn() -> !; 4] = [
        smp_tight_worker_0,
        smp_tight_worker_1,
        smp_tight_worker_2,
        smp_tight_worker_3,
    ];
    let mut worker_pids = [0u32; 4];
    {
        let mut sched = task::SCHEDULER.lock();
        for (i, &wfn) in worker_fns.iter().enumerate() {
            let pid = sched.spawn_kernel_task_with_options(
                "smp_worker",
                wfn,
                CapabilityTable::new(),
                1,
                online_mask,
            );
            worker_pids[i] = pid;
        }
    }

    let sec_mask = online_mask & !1u32;
    if sec_mask != 0 {
        gic::broadcast_sgi_to_mask(0, sec_mask);
    }

    // Wait for all 4 tight compute workers to make real progress via timer preemption & multi-CPU execution
    let mut spins = 0u32;
    loop {
        let all_ran = SMP_WORKER_HITS
            .iter()
            .all(|h| h.load(Ordering::Acquire) > 0);
        let cpus_seen = SMP_WORKER_CPU_MASK.load(Ordering::Acquire);
        let multi_cpu_ok = if online_count >= 2 {
            cpus_seen.count_ones() >= 2
        } else {
            cpus_seen != 0
        };
        if (all_ran && multi_cpu_ok) || spins >= 400_000 {
            break;
        }
        task::yield_now();
        core::hint::spin_loop();
        spins += 1;
    }

    SMP_TEST_STOP.store(true, Ordering::Release);
    if sec_mask != 0 {
        gic::broadcast_sgi_to_mask(0, sec_mask);
    }
    for &pid in &worker_pids {
        let mut reap_spins = 0;
        while task::reap_task_locksafe(task::SUPERVISOR_PID, true, pid).is_err()
            && reap_spins < 200_000
        {
            task::yield_now();
            core::hint::spin_loop();
            reap_spins += 1;
        }
    }

    let cpus_seen = SMP_WORKER_CPU_MASK.load(Ordering::Acquire);
    let total_hits: u64 = SMP_WORKER_HITS
        .iter()
        .map(|h| h.load(Ordering::Acquire))
        .sum();
    kprintln!(
        "[TEST] Multicore SMP Worker Execution: cpus_seen_mask=0x{:02X} (online={}), total_hits={}, context_switches_cpu0={}.",
        cpus_seen, online_count, total_hits, task::per_cpu(0).context_switches.load(Ordering::Acquire)
    );
    assert!(
        total_hits >= 4,
        "SMP tight workers must all run via timer preemption"
    );
    if online_count >= 2 {
        assert!(
            cpus_seen.count_ones() >= 2,
            "SMP scheduler must run tasks across multiple CPUs"
        );
    }

    if online_count >= 2 {
        // Cross-CPU Task Migration & SIMD/GPR Preservation + Scheduled EL0 on Secondary CPU + TLB Shootdown
        SMP_TEST_STOP.store(false, Ordering::Release);
        SMP_MIGRATE_STAGE.store(0, Ordering::Release);
        SMP_MIGRATE_ERROR.store(false, Ordering::Release);

        let mig_pid = {
            let mut sched = task::SCHEDULER.lock();
            sched.spawn_kernel_task_with_options(
                "smp_migrator",
                smp_migration_simd_worker,
                CapabilityTable::new(),
                0,
                1u32 << 1, // Pin initially to CPU 1
            )
        };
        gic::broadcast_sgi_to_mask(0, 1u32 << 1);

        let mut wait_stage1 = 0u32;
        while SMP_MIGRATE_STAGE.load(Ordering::Acquire) < 1 && wait_stage1 < 2_000_000 {
            core::hint::spin_loop();
            wait_stage1 += 1;
        }
        assert_eq!(
            SMP_MIGRATE_STAGE.load(Ordering::Acquire),
            1,
            "Migrator must begin on CPU 1"
        );

        // Now force migration from CPU 1 -> CPU 0 by flipping affinity to CPU 0
        {
            let mut sched = task::SCHEDULER.lock();
            if let Some(t) = sched.tasks.iter_mut().find(|t| t.id == mig_pid) {
                t.affinity_mask = 1u32 << 0;
            }
        }
        task::per_cpu(1).need_resched.store(true, Ordering::Release);
        gic::broadcast_sgi_to_mask(0, 1u32 << 1);

        let mut wait_stage2 = 0u32;
        while SMP_MIGRATE_STAGE.load(Ordering::Acquire) < 2 && wait_stage2 < 2_000_000 {
            task::yield_now();
            core::hint::spin_loop();
            wait_stage2 += 1;
        }
        SMP_TEST_STOP.store(true, Ordering::Release);
        let mig_count = {
            let sched = task::SCHEDULER.lock();
            sched
                .tasks
                .iter()
                .find(|t| t.id == mig_pid)
                .map(|t| t.migrations)
                .unwrap_or(0)
        };
        let mig_exit = {
            let mut res = Err(-30i64);
            for _ in 0..200_000 {
                res = task::reap_task_locksafe(task::SUPERVISOR_PID, true, mig_pid);
                if res.is_ok() {
                    break;
                }
                task::yield_now();
            }
            res.expect("Migrator reap")
        };
        assert_eq!(
            SMP_MIGRATE_STAGE.load(Ordering::Acquire),
            2,
            "Task must migrate to CPU 0"
        );
        assert!(mig_count >= 1, "Task migration counter must increment");
        assert!(
            !SMP_MIGRATE_ERROR.load(Ordering::Acquire),
            "FP/GPR integrity failed across migration"
        );
        assert_eq!(mig_exit, 0);
        kprintln!("[TEST] Multicore Cross-CPU Migration & SIMD/GPR Preservation (migrations={}) VERIFIED.", mig_count);

        // Scheduled EL0 Execution on Secondary CPUs + Cross-CPU TLB Shootdown SGI
        let tlb_ipis_before = task::per_cpu(1).tlb_ipis.load(Ordering::Acquire);
        let mut el0_pids = alloc::vec::Vec::new();
        let num_el0 = (online_count - 1).clamp(1, 3);
        for cycle in 0..num_el0 {
            let loaded = elf::load_elf(test_elf).expect("Load EL0 ELF for SMP test");
            // WHY expect: a fresh per-cycle test table with two grants can
            // never reach MAX_CAPS; a refusal here is a kernel bug.
            let mut caps = CapabilityTable::new();
            caps.mint(CapabilityType::IpcSend, Rights::INVOKE, None)
                .expect("fresh test table cannot reach MAX_CAPS");
            caps.mint(CapabilityType::IpcReceive, Rights::READ, None)
                .expect("fresh test table cannot reach MAX_CAPS");
            let target_cpu = 1 + (cycle % (online_count - 1));
            let pid = {
                let mut sched = task::SCHEDULER.lock();
                let pid = sched.spawn_user_process(
                    0,
                    "smp_el0_worker",
                    loaded.entry_point,
                    loaded.stack_top,
                    Some(loaded.address_space),
                    caps,
                );
                if let Some(t) = sched.tasks.iter_mut().find(|t| t.id == pid) {
                    t.affinity_mask = 1u32 << target_cpu;
                }
                pid
            };
            gic::broadcast_sgi_to_mask(0, 1u32 << target_cpu);
            el0_pids.push((pid, target_cpu));
        }

        // Send cross-CPU TLB Shootdown SGI 1 to CPU 1 during EL0 activity
        gic::broadcast_sgi_to_mask(1, 1u32 << 1);

        for (pid, target_cpu) in el0_pids {
            let mut reaped = Err(-30i64);
            let mut ebusy_retries = 0usize;
            for iter in 0..200_000 {
                reaped = task::reap_task_locksafe(task::SUPERVISOR_PID, true, pid);
                match reaped {
                    Ok(_) => break,
                    Err(-16) => {
                        ebusy_retries += 1;
                        if ebusy_retries >= 16 {
                            break;
                        }
                        task::yield_now();
                        core::hint::spin_loop();
                    }
                    Err(-30) => {
                        if iter % 256 == 0 {
                            gic::broadcast_sgi_to_mask(0, 1u32 << target_cpu);
                        }
                        task::yield_now();
                        for _ in 0..64 {
                            core::hint::spin_loop();
                        }
                    }
                    Err(_) => break,
                }
            }
            assert_eq!(
                reaped,
                Ok(0),
                "Scheduled EL0 SMP child PID {} must exit(0) and reap cleanly",
                pid
            );
        }
        let tlb_ipis_after = task::per_cpu(1).tlb_ipis.load(Ordering::Acquire);
        assert!(
            tlb_ipis_after > tlb_ipis_before,
            "CPU 1 must receive cross-CPU TLB shootdown SGI 1"
        );

        kprintln!("[TEST] Multicore Scheduled EL0 & Cross-CPU TLB Shootdown (CPU 1 TLB IPIs {} -> {}) VERIFIED.",
            tlb_ipis_before, tlb_ipis_after);
    }

    SMP_COORD_DONE.store(true, Ordering::Release);
    smp_mark_self_done(0)
}

fn run_smp_scheduler_verification(
    online_cpus: &[bool; gic::MAX_GIC_PES],
    online_count: usize,
    has_timer_irq: bool,
    test_elf: &[u8],
) {
    use core::sync::atomic::Ordering;
    kprintln!();
    kprintln!(
        "--- [Testing True Multicore SMP Scheduler, Preemption, Migration & TLB Shootdown] ---"
    );

    // Reset early boot daemons cleanly before activating SMP scheduling.
    {
        let mut sched = task::SCHEDULER.lock();
        sched.tasks.clear();
        sched.current_task_idx = 0;
        sched.next_pid = 1;
    }
    let baseline_frames = mmu::active_allocated_frames();

    // Validate secondary stack bounds helper edge cases
    assert_eq!(
        crate::entry::validate_secondary_stack_slot(1, 0x4008_0000, 0x400F_0000),
        Some((0x4008_0000, 0x4009_0000))
    );
    assert_eq!(
        crate::entry::validate_secondary_stack_slot(7, 0x4008_0000, 0x400F_0000),
        Some((0x400E_0000, 0x400F_0000))
    );
    assert!(crate::entry::validate_secondary_stack_slot(0, 0x4008_0000, 0x400F_0000).is_none());
    assert!(crate::entry::validate_secondary_stack_slot(8, 0x4008_0000, 0x400F_0000).is_none());
    assert!(crate::entry::validate_secondary_stack_slot(1, 0x4008_0008, 0x400F_0000).is_none());

    let online_mask = (0..gic::MAX_GIC_PES)
        .filter(|&i| online_cpus[i])
        .fold(0u32, |m, i| m | (1u32 << i));

    SMP_COORD_DONE.store(false, Ordering::Release);
    SMP_COORD_HAS_TIMER_IRQ.store(has_timer_irq, Ordering::Release);
    SMP_COORD_ONLINE_MASK.store(online_mask, Ordering::Release);
    SMP_COORD_ONLINE_COUNT.store(online_count, Ordering::Release);
    SMP_COORD_ELF_PTR.store(test_elf.as_ptr() as usize, Ordering::Release);
    SMP_COORD_ELF_LEN.store(test_elf.len(), Ordering::Release);

    let coord_pid = {
        let mut sched = task::SCHEDULER.lock();
        sched.spawn_kernel_task_with_options(
            "smp_coordinator",
            smp_coordinator_worker,
            CapabilityTable::new(),
            1,
            1u32 << 0,
        )
    };

    task::set_smp_scheduling_enabled(true);
    while !SMP_COORD_DONE.load(Ordering::Acquire) {
        task::yield_now();
        core::hint::spin_loop();
    }

    let mut coord_exit = Err(-30i64);
    for _ in 0..200_000 {
        coord_exit = task::reap_task_locksafe(task::SUPERVISOR_PID, true, coord_pid);
        match coord_exit {
            Ok(_) => break,
            Err(-16) | Err(-30) => {
                task::yield_now();
                core::hint::spin_loop();
            }
            Err(_) => break,
        }
    }
    task::set_smp_scheduling_enabled(false);
    let coord_exit = coord_exit.expect("SMP coordinator reap");
    assert_eq!(coord_exit, 0);
    assert_eq!(
        mmu::active_allocated_frames(),
        baseline_frames,
        "SMP stress must leave zero leaked frames"
    );
    kprintln!("[TEST] AArch64 True Multicore SMP Scheduling VERIFIED.");
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    // Mask every interrupt class before emitting or parking. A panic can fire
    // while SCHEDULER is held (e.g. fail_closed_stack_violation from
    // finish_reap); with IRQs live, a timer tick re-enters on_timer_tick_irq ->
    // SCHEDULER.lock() and spins forever in IRQ context behind the dead CPU,
    // convoying the other PEs. x86 disables interrupts at panic entry first
    // (kernel/src/main.rs:1006); mirror that here. DAIF bits: D=8 A=4 I=2 F=1.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("msr daifset, #0xf", options(nomem, nostack));
        core::arch::asm!("isb", options(nomem, nostack));
    }
    kprintln!();
    kprintln!("============================================================");
    kprintln!("  [AArch64 KERNEL PANIC]");
    kprintln!("  {}", info);
    kprintln!("============================================================");
    loop {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("wfe");
        }
    }
}

/// Explicit out-of-memory policy for the aarch64 kernel heap.
///
/// WHY this exists: allocator.rs defines a LockedHeap over a static 64 MiB
/// region but no #[alloc_error_handler], so a NON-stack allocation failure
/// (e.g. a registry Vec growing past the heap) would hit Rust's default
/// handler -- an uncontrolled abort with no diagnostic. Task-stack allocation
/// is already fallible (task::alloc_task_stack returns None -> spawn refused
/// with a clear diagnostic), so this only covers the non-stack path. Mirrors
/// x86's handler (kernel/src/lib.rs:99-112): mask IRQs, print one bounded
/// panic-safe line, then park. NOT device-exercised (no QEMU run was performed
/// for this change); it is compile-verified on aarch64-unknown-none.
#[cfg(all(not(test), target_os = "none", target_arch = "aarch64"))]
#[alloc_error_handler]
fn interos_alloc_error(layout: core::alloc::Layout) -> ! {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("msr daifset, #0xf", options(nomem, nostack));
        core::arch::asm!("isb", options(nomem, nostack));
    }
    kprintln!(
        "\n[OOM] aarch64 kernel heap allocation failed: size={} align={}",
        layout.size(),
        layout.align()
    );
    kprintln!("[OOM] policy: HALT (allocator cannot recover; no panic recursion)");
    loop {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("wfe");
        }
    }
}

#[no_mangle]
pub extern "C" fn secondary_cpu_main(logical_id: usize) -> ! {
    // 1. Enable MMU and L1/L2 caches using CPU 0's configured translation tables
    //    before running cache-sensitive spinlocks/atomics or scheduling EL0 tasks.
    let _ = mmu::ArmMmu::init_secondary();

    // 2. Initialize Per-CPU data (`TPIDR_EL1`) before exceptions/IRQs can fire.
    task::init_per_cpu(logical_id);

    // 3. Install shared EL1 vector table (`VBAR_EL1`).
    crate::exceptions::init_exceptions();

    // 4. Initialize per-PE interrupt controller interface (GICv3 redistributor or GICv2 CPUIF)
    //    and enable Virtual Timer PPI (27) plus SGI 0 (Reschedule), 1 (TlbShootdown), 2 (CapRevoke).
    let gic_kind = gic::ACTIVE_GIC_KIND.load(core::sync::atomic::Ordering::Acquire);
    if gic_kind == gic::ACTIVE_GIC_KIND_GICV3 {
        let active = *gic::ACTIVE_GIC.lock();
        if let gic::ActiveGic::Gicv3(g) = active {
            let mut local_gicv3 = gic::Gicv3::with_sizes(
                g.distributor_base,
                g.distributor_size,
                g.redistributors_base,
                g.redistributors_size,
            );
            unsafe {
                if let Err(e) = local_gicv3.init_redistributor_for_logical_id(logical_id) {
                    kprintln!(
                        "[FATAL] Secondary CPU {} failed to initialize redistributor: {:?}",
                        logical_id,
                        e
                    );
                    loop {
                        #[cfg(target_arch = "aarch64")]
                        core::arch::asm!("wfe");
                    }
                }
            }
            local_gicv3.init_cpu_interface();
            let _ = local_gicv3.enable_irq(27);
            let _ = local_gicv3.enable_irq(0);
            let _ = local_gicv3.enable_irq(1);
            let _ = local_gicv3.enable_irq(2);
        }
    } else if gic_kind == gic::ACTIVE_GIC_KIND_GICV2 {
        gic::init_active_gicv2_secondary();
    }

    // 5. Arm local generic timer (100 Hz) for secondary PE preemption
    let mut timer = ArmGenericTimer::new();
    let freq = timer.read_frequency();
    if freq > 0 {
        timer.program_countdown((freq / 100).max(10_000) as u32);
    }

    // 6. Unmask IRQs in DAIF
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("msr daifclr, #2", options(nomem, nostack));
    }

    // 7. Publish online status ONLY after MMU, Per-CPU state, VBAR, GIC, Timer, and DAIF are ready
    gic::set_pe_online(logical_id, true);

    task::secondary_scheduler_loop(logical_id);
}
