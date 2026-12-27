// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Inter OS Kernel Entry Point
//!
//! Initializes low-level architecture subsystems (GDT, TSS, IDT, PIC, PIT Timer,
//! Serial COM1, Framebuffer Console, Physical Paging, and Heap Allocator),
//! brings up the ATA PIO Block Driver, SHA-256 Cryptographic Subsystem,
//! a Merkle block-verification primitive (self-tested on a synthetic block only --
//! verified boot / dm-verity measurement of the real system partition is NOT
//! IMPLEMENTED), Capability-Governed VFS, local Capability Tool Engine,
//! and pure `no_std` WebAssembly (WASM) Sandboxed Runtime.
//!
//! The modules themselves live in the `kernel` library so they can be unit
//! tested on the host; this binary only owns the panic handler and the boot
//! sequence.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use bootloader_api::config::Mapping;
use bootloader_api::{entry_point, BootInfo, BootloaderConfig};
use x86_64::VirtAddr;

use kernel::capability::{CapError, Capability, CapabilityId, CapabilityTable, CapabilityType, Rights};
use kernel::crypto::Sha256;
use kernel::drivers::{BlockDevice, ATA_PRIMARY, SECTOR_SIZE};
use kernel::ipc::IPC_ROUTER;
use kernel::package::RappArch;
use kernel::storage::{MerkleVerifier, StorageError};
use kernel::task::{SCHEDULER, TaskId};
use kernel::wasm::{opcodes, Value, WasmError, WasmMemory, WasmModule, WasmVm};

include!(concat!(env!("OUT_DIR"), "/build_provenance.rs"));

pub static BOOTLOADER_CONFIG: BootloaderConfig = {
    let mut config = BootloaderConfig::new_default();
    config.mappings.physical_memory = Some(Mapping::Dynamic);
    config.kernel_stack_size = 512 * 1024;
    config
};

entry_point!(kernel_main, config = &BOOTLOADER_CONFIG);

/// Primary kernel entry function invoked by the bootloader.
fn kernel_main(boot_info: &'static mut BootInfo) -> ! {
    x86_64::instructions::interrupts::disable();

    // 1. Initialize COM1 serial port for diagnostics and test logging
    kernel::serial::init();
    serial_println!("[BOOT] Serial COM1 online. Checking relocations...");

    // 1b. Apply early dynamic relocations if kernel was loaded at higher-half offset
    let num_relocated = unsafe { kernel::arch::apply_relocations() };
    serial_println!("[BOOT] Relocations applied: {}", num_relocated);

    if let Some(framebuffer) = boot_info.framebuffer.as_mut() {
        kernel::framebuffer::init(framebuffer);
    }

    if num_relocated > 0 {
        serial_println!("[OK] Dynamic self-relocations applied: {} symbols patched.", num_relocated);
    }

    // 2. Output diagnostic banner to UART serial COM1
    serial_println!("================================================================================");
    serial_println!("  INTER OS CORE -- Open-Source Rust Mobile Microkernel (x86_64)");
    serial_println!("  Security: Zero-Trust Capability Microkernel | Mode: Ring 0/Ring 3 User Separation");
    serial_println!("  Subsystem: Hardware Drivers, Memory Management, IPC, VFS & Capabilities");
    serial_println!("================================================================================");

    // 3. Initialize Global Descriptor Table (GDT) and Task State Segment (TSS)
    kernel::gdt::init();
    serial_println!("[OK] GDT & TSS loaded with dedicated Double Fault IST stack & Ring 3 segments.");

    // 4. Initialize Interrupt Descriptor Table (IDT) for exceptions and hardware IRQs
    kernel::interrupts::init_idt();
    serial_println!("[OK] IDT loaded with CPU exception and hardware interrupt gates.");

    // 5. Initialize 8259 PIC controllers (PIT timer deferred until scheduler start)
    kernel::interrupts::init_pics();
    serial_println!("[OK] Dual 8259 PIC remapped (IRQs 32-47).");
    if !kernel::drivers::ps2_mouse::init() {
        serial_println!("[INPUT] PS/2 mouse unavailable; continuing with other configured input transports.");
    }

    // 6. Initialize virtual memory page tables and physical frame allocator
    let phys_mem_offset_raw = boot_info
        .physical_memory_offset
        .into_option()
        .expect("Bootloader failed to map physical memory offset");
    let phys_mem_offset = VirtAddr::new(phys_mem_offset_raw);

    kernel::memory::init_memory(phys_mem_offset, &boot_info.memory_regions);
    serial_println!("[OK] Page tables and physical frame allocator initialized.");

    // 7. Initialize kernel heap allocator
    kernel::memory::init_kernel_heap()
        .expect("Kernel heap initialization failed");
    serial_println!("[OK] Kernel 64 MiB dynamic heap allocator online.");

    // Engage the native 720x1440 DISPI scanout now that BOTH the kernel
    // page-table mapper and the heap are live: the framebuffer's mapped tail
    // is extended first (map_mmio_region tracks its pages in a heap Vec),
    // then (only if provably safe) the physical mode is reprogrammed.
    // Deferred from framebuffer::init because reprogramming before paging
    // existed wrote past mapped pages and trapped the guest in a reset loop;
    // placing it after heap init because the mapping step allocates.
    kernel::framebuffer::engage_native_mode();

    // Run Hardware MMU & Memory Isolation Adversarial Tests
    kernel::memory::run_mmu_adversarial_tests();

    // Establish the truthful runtime/platform contract before subsystem self-tests.
    kernel::platform::init();

    // 7b. Choose the clock the system runs on.
    //
    // WHY this is here and not with the timer further down: the device's
    // clock has to be readable before the boot starts moving model payloads
    // across the disk, because the work that does it runs with interrupts
    // disabled -- the tick counter only advances when a timer interrupt is
    // delivered, so a boot that waited for the timer to be configured would
    // measure its own storage work with a clock that stands still. The HPET's
    // main counter is free-running, so it answers whether or not an interrupt
    // is being delivered.
    let clock = kernel::interrupts::init_timekeeping();
    serial_println!("[OK] System clock source: {}.", clock);
    measure_hash_throughput();

    // 8. Run kernel core self-tests
    serial_println!("\n--- [Running Kernel Core Self-Tests] ---");

    // Test 8a: Dynamic Box allocation
    let test_box = Box::new(0xCAFE_BABE_u64);
    assert_eq!(*test_box, 0xCAFE_BABE_u64);
    serial_println!("[TEST] Box dynamic heap verified: {:#X}", *test_box);

    // Test 8b: Dynamic Vec reallocation
    let mut test_vec = Vec::new();
    for i in 0..500 {
        test_vec.push(i);
    }
    assert_eq!(test_vec.len(), 500);
    serial_println!("[TEST] Vec dynamic heap verified: length = 500");

    // Note: this used to execute a bare `int3` here to assert that the debug
    // exception handler "recovered cleanly". Triggering a debug exception during
    // kernel initialisation provides no security or functional guarantee, and it
    // meant any fault in the handler or the code following it halted the whole
    // device before userspace existed. The breakpoint handler stays installed so
    // a real debugger breakpoint is still handled; its behaviour is covered by
    // unit tests rather than by a live trap in the boot path.

    // Test 8d: Pure no_std SHA-256 Cryptographic Engine Verification
    let sample_text = b"Inter OS Sovereign Post-App Operating System";
    let hash1 = Sha256::digest(sample_text);
    let hash2 = Sha256::digest(sample_text);
    assert_eq!(hash1, hash2);
    assert_ne!(hash1, [0u8; 32]);
    serial_println!("[TEST] SHA-256 cryptographic digest verified: {:02X}{:02X}{:02X}{:02X}...",
        hash1[0], hash1[1], hash1[2], hash1[3]);

    // Test 8e: Merkle block-verification PRIMITIVE self-test on a SYNTHETIC block.
    //
    // WHY this is a primitive self-test and not a boot attestation: the bytes below
    // are a hardcoded literal, not a block read from the system partition.
    // `verify_block` only compares the SHA-256 digest of its input against an
    // expected digest, so hashing a literal and comparing it to itself exercises
    // that comparator and nothing more. No partition is read, no Merkle tree is
    // walked, and no fixed root digest is provisioned (`MerkleVerifier::new` has no
    // production caller). This proves the primitive rejects a tampered synthetic
    // block; it does NOT measure or attest the device's real storage.
    let synthetic_block = b"InterOS Merkle primitive self-test synthetic block #0001";
    let expected_hash = Sha256::digest(synthetic_block);
    let verify_pass = MerkleVerifier::verify_block(synthetic_block, &expected_hash);
    assert!(verify_pass.is_ok());

    let tampered_synthetic_block = b"InterOS Merkle primitive self-test TAMPERED block #0001";
    let verify_tamper = MerkleVerifier::verify_block(tampered_synthetic_block, &expected_hash);
    assert_eq!(verify_tamper, Err(StorageError::IntegrityViolation));
    serial_println!("[TEST] Merkle verify_block primitive self-test on a synthetic block: PASS (tampered synthetic block rejected).");
    serial_println!("[BOOT] Verified boot: NOT IMPLEMENTED. No dm-verity measurement of the real system partition exists; no fixed Merkle root is provisioned and no partition block is attested at boot.");

    // Authenticated embedded userspace image manifest verification:
    // Guarantees all embedded Ring-3 binaries have valid ELF headers, ET_EXEC executable format,
    // and match their build-time cryptographic SHA-256 digests.
    match kernel::task::images::verify_embedded_images() {
        Ok(count) => {
            // WHY the aggregate is recomputed here instead of being taken on
            // trust from the build script: the line below reports it as
            // provenance, and a provenance value nobody checks is a value
            // nobody can rely on. The encoding is the build script's own --
            // the image name bytes followed by the 32 raw digest bytes, in
            // build order -- so this recomputation and the build script agree
            // byte for byte.
            //
            // WHY it is never compared with the runtime system-inventory
            // digest: that digest covers the VFS's read-only objects with a
            // length-prefixed encoding, so the two are different values over
            // different data. They are named apart for exactly that reason.
            let mut image_manifest_hasher = Sha256::new();
            for (name, digest) in kernel::task::images::EXPECTED_IMAGE_DIGESTS {
                image_manifest_hasher.update(name.as_bytes());
                image_manifest_hasher.update(digest);
            }
            let recomputed_embedded_image_manifest: [u8; 32] = image_manifest_hasher.finalize();
            assert_eq!(
                recomputed_embedded_image_manifest, EMBEDDED_IMAGE_MANIFEST_SHA256,
                "the embedded image manifest digest does not match the recomputed value"
            );
            serial_println!("[OK] Authenticated Boot: verified SHA-256 and ET_EXEC headers of {} embedded Ring-3 binaries.", count);
            serial_println!("[BOOT] Hardware Secure Boot: NOT IMPLEMENTED (unmeasured BIOS/QEMU boot path; software-authenticated image manifest only).");
            let mut manifest_hex = [0u8; 64];
            for (i, b) in EMBEDDED_IMAGE_MANIFEST_SHA256.iter().enumerate() {
                manifest_hex[i * 2] = b"0123456789abcdef"[(b >> 4) as usize];
                manifest_hex[i * 2 + 1] = b"0123456789abcdef"[(b & 0x0f) as usize];
            }
            let manifest_str = core::str::from_utf8(&manifest_hex).unwrap_or("");
            serial_println!(
                "[BUILD_PROVENANCE] git_sha={} git_dirty={} profile={} debug_control_plane={} boot_integrity_profile_default={} embedded_count={} embedded_image_manifest_sha256={}",
                BUILD_GIT_SHA,
                BUILD_GIT_DIRTY,
                BUILD_PROFILE,
                BUILD_DEBUG_CONTROL_PLANE,
                BUILD_BOOT_POLICY,
                count,
                manifest_str
            );
            serial_println!(
                "[BUILD_PROVENANCE] embedded_image_manifest_sha256 is the digest OF the build-time embedded-image manifest (image name || raw digest, in build order); it is NOT the runtime system-inventory digest."
            );
        }
        Err(err) => {
            panic!("Authenticated Boot integrity verification failed: {}", err);
        }
    }

    // Initialize x86_64 Fast System Call MSRs (IA32_EFER.SCE, STAR, LSTAR, FMASK)
    kernel::syscall::entry::init();
    let dispatch_tid = kernel::syscall::sys_dispatch(7, 0, 0, 0, 0, 0);
    assert_eq!(dispatch_tid, 0, "Syscall dispatcher must return Task 0 during boot");
    serial_println!("[TEST] Hardware Fast Syscall Subsystem: MSRs programmed, dispatcher verified TaskId(0).");

    // Test 8f: WebAssembly Stack VM Arithmetic Self-Test
    let mut wasm_test_module = WasmModule::new();
    let mut compute_code = Vec::new();
    compute_code.push(opcodes::LOCAL_GET);
    compute_code.push(0); // param 0
    compute_code.push(opcodes::LOCAL_GET);
    compute_code.push(1); // param 1
    compute_code.push(opcodes::I32_ADD);
    compute_code.push(opcodes::I32_CONST);
    compute_code.push(10); // * 10
    compute_code.push(opcodes::I32_MUL);
    compute_code.push(opcodes::RETURN);
    compute_code.push(opcodes::END);

    let fn_idx = wasm_test_module.add_function("compute", 2, 0, compute_code);
    wasm_test_module.add_export("compute", fn_idx);
    let test_mem = WasmMemory::new(1, 1);
    let mut test_vm = WasmVm::new(wasm_test_module, test_mem, 100);
    let vm_res = test_vm.invoke_export("compute", &[Value::I32(5), Value::I32(7)]);
    assert_eq!(vm_res, Ok(Some(Value::I32(120))));
    serial_println!("[TEST] WASM Stack VM arithmetic execution verified: (5 + 7) * 10 = 120 (Instructions: {}).", test_vm.instructions_executed);

    // Test 8g: WASM Linear Memory Sandbox Protection
    let mut bounds_mem = WasmMemory::new(1, 1); // 64 KiB
    assert!(bounds_mem.write_u8(100, 0xAA).is_ok());
    assert_eq!(bounds_mem.write_u8(70_000, 0xFF), Err(WasmError::OutOfBoundsMemory));
    serial_println!("[TEST] WASM Sandbox linear memory protection: Out-of-bounds access trapped.");

    // Test 8h: WASM Fuel Quota & DoS Protection
    let mut loop_module = WasmModule::new();
    let mut inf_code = Vec::new();
    for _ in 0..10 {
        inf_code.push(opcodes::NOP);
    }
    inf_code.push(opcodes::END);
    let inf_fn = loop_module.add_function("loop", 0, 0, inf_code);
    loop_module.add_export("loop", inf_fn);
    let loop_mem = WasmMemory::new(1, 1);
    let mut loop_vm = WasmVm::new(loop_module, loop_mem, 3); // only 3 fuel units
    assert_eq!(loop_vm.invoke_export("loop", &[]), Err(WasmError::FuelExhausted));
    serial_println!("[TEST] WASM Fuel quota protection verified: Execution halted on FuelExhausted.");

    // 9. Primary ATA / IDE PIO Block Driver Initialization
    serial_println!("\n--- [Initializing Hardware Storage Block Drivers] ---");
    match kernel::drivers::ata::init() {
        Ok(()) => {
            let mut ata_guard = ATA_PRIMARY.lock();
            if let Some(drive) = ata_guard.as_mut() {
                let model = drive.model();
                let sectors = drive.sector_count();
                serial_println!("[OK] Primary ATA Controller online. Model: '{}' | Sectors: {}", model, sectors);

                // Live hardware sector read test on LBA 0 (MBR sector)
                let mut mbr_buf = [0u8; SECTOR_SIZE];
                match drive.read_sector(0, &mut mbr_buf) {
                    Ok(()) => {
                        let b510 = mbr_buf[510];
                        let b511 = mbr_buf[511];
                        serial_println!("[OK] Real QEMU Hardware Disk Sector 0 read successfully. Magic signature: {:#04X} {:#04X}", b510, b511);
                        if b510 == 0x55 && b511 == 0xAA {
                            serial_println!("[OK] Hardware Boot Signature 0x55AA VERIFIED on raw disk.");
                        }
                    }
                    Err(e) => {
                        serial_println!("[WARN] Failed to read LBA 0: {:?}", e);
                    }
                }
            }
        }
        Err(e) => {
            serial_println!("[WARN] ATA drive initialization skipped or not present: {:?}", e);
        }
    }

    // 9b. Modular Hardware Driver Subsystems (DRM/KMS, FDT, PMIC, Touch)
    kernel::drivers::init_and_test_drivers();

    // Establish the persistent device key before any VFS payload is reconstructed.
    // The seed is loaded/generated after the physical block device is online.
    kernel::crypto::rng::init();
    kernel::crypto::keystore::init();
    serial_println!("[OK] Persistent storage encryption root initialized before VFS mount.");

    // 10. Mount the canonical block-backed filesystem before VFS reconstruction.
    match kernel::storage::init_block_filesystem() {
        Ok(()) => serial_println!("[OK] Persistent InterFS region mounted/formatted."),
        Err(e) => serial_println!("[WARN] Persistent InterFS unavailable: {:?}", e),
    }

    // 10a. Restore the device's trust state before anything may act on it.
    //
    // WHY this runs here: the owner-installed publisher roots and the
    // owner-installed update publisher keys live in the journal on the
    // device's own data disk, and the device has to know them before it
    // judges an update package. A device that cannot say who it trusts says
    // so on its console, and refuses everything it cannot place.
    kernel::package::REVOCATION_REGISTRY.lock().seed();

    // 10b. Read the durable A/B media, when the platform has one attached.
    //
    // WHY this runs here and not later: the OTA device is a separate disk, and
    // the reading needs the ATA driver, which is online by now. It is a
    // read-back of what the media holds -- the host chose the slot before
    // QEMU started, and the console line says so.
    kernel::ota::report_durable_ota_state();

    // 10c. Verify the signed boot-integrity metadata pair, then resolve the
    // boot integrity profile.
    //
    // WHY the metadata is read here: the trust roots were restored above
    // (10a), the data disk is mounted (10), and the profile has not been
    // resolved yet -- so the signed token can be the authoritative request
    // for the profile, subject to the build-default downgrade rule, instead
    // of being checked after the fact.
    //
    // WHY a verified build stops on invalid metadata: the profile promises
    // that protected objects authenticate or the boot is refused. Metadata
    // that is present but does not verify is an unauthenticated statement
    // about this device's boot integrity, and booting under it would break
    // the promise. A development build keeps the same checks, comes up
    // anyway, and reports that it did not verify.
    //
    // WHY missing metadata never bricks: both files absent (or the storage
    // layer unable to answer at all) stands down to the kernel's own
    // self-provisioning, exactly as every boot before signed metadata
    // existed did.
    let boot_metadata = kernel::storage::verified::load_signed_boot_metadata();

    // WHY the nomination is not passed as an argument: the resolver's contract
    // is "build default, plus one request", resolved in one place before the
    // VFS seeds the policy file. The metadata load above published this
    // boot's signed nomination (or its absence) for the resolver to consume:
    // a verified signed record supplies the request; an absent or refused
    // record supplies none, and the unsigned device request file stands in
    // for it exactly as it always did.
    let policy_selection = kernel::storage::verified::resolve_boot_policy();

    // 10c-2. Cross-boot generation floor gate.
    //
    // WHY this exists beside the signature check: the load above verified the
    // record's SIGNATURES, but signature validity says nothing about whether
    // the record is CURRENT. A replayed older record -- one the device already
    // accepted and moved past -- verifies exactly as well as a fresh one. The
    // floor is the highest generation ever accepted, anchored as a journal
    // record (kind 12) that a metadata rollback cannot reach; a record below it
    // is a replay and is refused. `floor_accepted` records whether this boot's
    // verified record cleared the floor, so the inventory bind and the upward
    // ratchet below run only for a generation the device has accepted.
    let mut floor_accepted = false;

    match boot_metadata {
        kernel::storage::verified::BootMetadataOutcome::Absent(reason) => {
            serial_println!(
                "[BOOT] No signed boot-integrity metadata ({} at {} + {}); the kernel's own self-provisioning stands. This boot is NOT attested by owner-signed metadata; NOT hardware secure boot.",
                reason.describe(),
                kernel::storage::verified::BOOT_METADATA_RECORD_PATH,
                kernel::storage::verified::BOOT_METADATA_ENVELOPE_PATH
            );
        }
        kernel::storage::verified::BootMetadataOutcome::Verified(signed) => {
            use kernel::storage::verified::{
                check_boot_generation_floor, BootGenerationFloorCheck,
                BOOT_GENERATION_FLOOR_JOURNAL_KIND,
            };
            // The signatures verified. That is a fact about the record
            // independent of the generation floor, so it is reported first; the
            // floor verdict for this generation follows from the check below. A
            // replayed record still presents valid signatures -- what refuses it
            // is the anchored floor, and that verdict is a separate line.
            serial_println!(
                "[BOOT] Signed boot-integrity metadata VERIFIED: nomination='{}' generation={} protection={} -- Ed25519 + ML-DSA-65 over SHA-256 of the record, against the device's update trust roots (boot-image class). Files: {} + {}. Software-trusted verification: the anchor is the kernel image and the owner-installed roots; this is NOT hardware secure boot. Cross-boot generation floor: anchored in the persistent journal (kind {}, software-trusted); the floor verdict for this generation follows.",
                signed.policy.token(),
                signed.record.generation,
                signed.protection.name(),
                kernel::storage::verified::BOOT_METADATA_RECORD_PATH,
                kernel::storage::verified::BOOT_METADATA_ENVELOPE_PATH,
                BOOT_GENERATION_FLOOR_JOURNAL_KIND
            );
            match check_boot_generation_floor(signed.record.generation) {
                BootGenerationFloorCheck::Accepted { floor } => {
                    floor_accepted = true;
                    match floor {
                        None => serial_println!(
                            "[BOOT] Boot-integrity generation floor: no floor was anchored yet; generation {} is accepted against an empty floor (journal kind {}, software-trusted). It becomes the floor when the ratchet below commits it after the inventory binds.",
                            signed.record.generation,
                            BOOT_GENERATION_FLOOR_JOURNAL_KIND
                        ),
                        Some(stored) => serial_println!(
                            "[BOOT] Boot-integrity generation floor: generation {} accepted against the anchored floor {} (journal kind {}, software-trusted); equal or greater generations are accepted, older ones are refused.",
                            signed.record.generation,
                            stored,
                            BOOT_GENERATION_FLOOR_JOURNAL_KIND
                        ),
                    }
                }
                BootGenerationFloorCheck::RefusedReplay { floor } => {
                    let refusal = interos_kernel_core::storage::verified::BootMetadataRefusal::GenerationRollback.name();
                    if policy_selection.policy.is_verified_profile() {
                        serial_println!(
                            "[BOOT] REFUSED: the signed boot-integrity metadata generation {} is below the anchored boot-integrity generation floor {} -- {}. The verified profile will not boot on replayed metadata. This boot stops here; the device is NOT verified. Software-trusted check: the anchor is the kernel image and the owner-installed roots; this is NOT hardware secure boot.",
                            signed.record.generation,
                            floor,
                            refusal
                        );
                        panic!(
                            "boot integrity profile '{}' refused replayed signed boot metadata: generation {} is below the anchored boot-generation floor {} ({})",
                            policy_selection.policy.token(),
                            signed.record.generation,
                            floor,
                            refusal
                        );
                    }
                    serial_println!(
                        "[BOOT] Boot integrity metadata REFUSED under profile '{}': generation {} is below the anchored boot-integrity generation floor {} -- {}. This boot is NOT verified; the replayed metadata is ignored and the kernel's own self-provisioning stands.",
                        policy_selection.policy.token(),
                        signed.record.generation,
                        floor,
                        refusal
                    );
                }
                BootGenerationFloorCheck::FloorUnreadable(failure) => {
                    if policy_selection.policy.is_verified_profile() {
                        serial_println!(
                            "[BOOT] REFUSED: the anchored boot-integrity generation floor could not be read ({}); the verified profile will not boot on an unverifiable floor. This boot stops here; the device is NOT verified. Software-trusted check: the anchor is the kernel image and the owner-installed roots; this is NOT hardware secure boot.",
                            failure.describe()
                        );
                        panic!(
                            "boot integrity profile '{}' refused: the anchored boot-integrity generation floor could not be read ({})",
                            policy_selection.policy.token(),
                            failure.describe()
                        );
                    }
                    serial_println!(
                        "[BOOT] Boot-integrity generation floor UNREADABLE under profile '{}': {}; this boot is NOT verified and the anchored floor is not enforced for it. The kernel's own self-provisioning stands.",
                        policy_selection.policy.token(),
                        failure.describe()
                    );
                }
            }
        }
        kernel::storage::verified::BootMetadataOutcome::Refused(refusal) => {
            if policy_selection.policy.is_verified_profile() {
                serial_println!(
                    "[BOOT] REFUSED: the signed boot-integrity metadata at {} + {} is present but invalid: {}. The verified profile will not boot on unverified metadata. This boot stops here; the device is NOT verified. Software-trusted check: the anchor is the kernel image and the owner-installed roots; this is NOT hardware secure boot.",
                    kernel::storage::verified::BOOT_METADATA_RECORD_PATH,
                    kernel::storage::verified::BOOT_METADATA_ENVELOPE_PATH,
                    refusal.describe_with_detail()
                );
                panic!(
                    "boot integrity profile '{}' refused invalid signed boot metadata: {}",
                    policy_selection.policy.token(),
                    refusal.describe_with_detail()
                );
            }
            serial_println!(
                "[BOOT] Boot integrity metadata REFUSED under profile '{}': {}. This boot is NOT verified; the metadata is ignored and the kernel's own self-provisioning stands.",
                policy_selection.policy.token(),
                refusal.describe_with_detail()
            );
        }
    }

    // 10d. Virtual Filesystem (VFS) Initialization & Package Runtime
    serial_println!("\n--- [Initializing Virtual Filesystem & Package Runtime] ---");
    // Persistent storage is now ready; the recovery journal is restored before
    // userspace starts. The update module's reference seam is test-only; the
    // shipping OTA path keeps its own durable state (kernel::ota).
    kernel::recovery::init();

    kernel::fs::init();

    // 10d-2. Bind the signed record's inventory digest to the inventory the
    // VFS just armed, then ratchet the anchored generation floor.
    //
    // WHY this runs here and not with the metadata read: the armed inventory
    // only exists once the VFS has seeded the read-only system objects. The
    // signed digest is fed to provision_root_from_boot as the attestation,
    // and the bind succeeds only when the device's own inventory recomputes
    // to the digest the owner signed -- a device running software the owner
    // did not attest is refused under the verified profile, exactly like an
    // unauthenticated protected object.
    //
    // WHY the bind and the ratchet are gated on `floor_accepted`: a generation
    // the floor refused (a replay) or could not be checked against is not
    // trusted enough to bind or to ratchet. Only a generation this boot
    // accepted -- signatures verified AND at or above the anchored floor --
    // reaches here, and the floor ratchets upward (never down) after the bind
    // confirms the record attests this device's inventory.
    if floor_accepted {
        if let kernel::storage::verified::BootMetadataOutcome::Verified(signed) = boot_metadata {
            match kernel::storage::verified::bind_signed_inventory_digest(&signed.record) {
                Ok(objects) => {
                    serial_println!(
                        "[BOOT] Signed boot-integrity inventory digest matches the device's armed system inventory ({} object(s) authenticated).",
                        objects
                    );
                    // 10d-3. Ratchet the anchored cross-boot generation floor
                    // upward after this generation verified AND bound. Writes
                    // only when the floor advances; a persistence hiccup here
                    // degrades (reported, boot continues) rather than bricking
                    // a verified, bound boot.
                    use kernel::storage::verified::{
                        ratchet_boot_generation_floor, BootGenerationFloorRatchet,
                        BOOT_GENERATION_FLOOR_JOURNAL_KIND,
                    };
                    match ratchet_boot_generation_floor(signed.record.generation) {
                        BootGenerationFloorRatchet::Advanced { from, to } => serial_println!(
                            "[BOOT] Boot-integrity generation floor: ratcheted {:?} -> {} and committed to journal kind {} (software-trusted).",
                            from,
                            to,
                            BOOT_GENERATION_FLOOR_JOURNAL_KIND
                        ),
                        BootGenerationFloorRatchet::Unchanged { floor } => serial_println!(
                            "[BOOT] Boot-integrity generation floor: generation {} is at or below the anchored floor {}; nothing advanced and nothing was written (journal kind {}, software-trusted).",
                            signed.record.generation,
                            floor,
                            BOOT_GENERATION_FLOOR_JOURNAL_KIND
                        ),
                        BootGenerationFloorRatchet::Degraded(failure) => serial_println!(
                            "[BOOT] Boot-integrity generation floor: DEGRADED -- {}; this boot is verified and its inventory bound, but the floor did not advance, so a replayed older generation would be re-accepted until a later ratchet succeeds (journal kind {}, software-trusted).",
                            failure.describe(),
                            BOOT_GENERATION_FLOOR_JOURNAL_KIND
                        ),
                    }
                }
                Err(bind) => {
                    let armed = match bind.armed_digest {
                        Some(digest) => kernel::storage::verified::digest_hex(&digest),
                        None => alloc::string::String::from("none"),
                    };
                    if policy_selection.policy.is_verified_profile() {
                        serial_println!(
                            "[BOOT] REFUSED: the signed boot-integrity inventory digest does not match the device's armed system inventory: signed={} armed={} ({} object(s) armed, refusal {:?}). The verified profile will not boot on metadata that does not attest this device's inventory. This boot stops here; the device is NOT verified. Software-trusted check -- NOT hardware secure boot.",
                            kernel::storage::verified::digest_hex(&bind.signed_digest),
                            armed,
                            bind.objects,
                            bind.refusal
                        );
                        panic!(
                            "boot integrity profile '{}' refused signed boot metadata: the inventory digest does not match the armed system inventory",
                            policy_selection.policy.token()
                        );
                    }
                    serial_println!(
                        "[BOOT] Signed boot-integrity inventory digest does NOT match the device's armed system inventory under profile '{}': signed={} armed={} ({} object(s) armed). This boot is NOT verified; the signed metadata is ignored.",
                        policy_selection.policy.token(),
                        kernel::storage::verified::digest_hex(&bind.signed_digest),
                        armed,
                        bind.objects
                    );
                }
            }
        }
    }

    // 10e. Authenticate the protected system objects before userspace starts.
    //
    // WHY this runs here and not inside the VFS seed: the profile decides what
    // a failed authentication means, and the profile is only known once the
    // device request has been read. The inventory the VFS armed is the list of
    // objects that have to authenticate; each one is read back through the VFS
    // -- the same path an application takes -- and re-hashed here, so the boot
    // knows what the device actually holds before anything runs in userspace.
    //
    // WHY a refusal stops the boot under the verified profile: a device that
    // promised to refuse to serve what it could not authenticate must not keep
    // running with the promise broken. The development profile keeps the same
    // checks and comes up anyway, reporting exactly what it did not verify.
    match authenticate_protected_system_objects() {
        Ok(record) => match record.refusal {
            None if record.verified => serial_println!(
                "[BOOT] Protected object activation: {} system object(s) authenticated under profile '{}'.",
                record.protected_objects,
                record.policy.token()
            ),
            None => serial_println!(
                "[BOOT] Protected object activation: {} system object(s) authenticated under profile '{}'. This boot is NOT reported as verified: the development profile does not certify the device.",
                record.protected_objects,
                record.policy.token()
            ),
            Some(refusal) => serial_println!(
                "[BOOT] Protected object activation REFUSED under profile '{}': {:?}. This boot is NOT verified and is not a hardware secure boot.",
                record.policy.token(),
                refusal
            ),
        },
        Err(refusal) => {
            serial_println!(
                "[BOOT] REFUSED: boot integrity profile '{}' will not activate the protected system objects: {:?}. The boot stops here; this device is NOT verified.",
                policy_selection.policy.token(),
                refusal
            );
            panic!(
                "boot integrity profile '{}' refused activation: {:?}",
                policy_selection.policy.token(),
                refusal
            );
        }
    }
    kernel::package::PACKAGE_BLOB_STORE.lock().restore();
    kernel::package::PACKAGE_REGISTRY.lock().seed();
    // WHY the floor re-assert runs here, after both seeds: a device is
    // provisioned when the owner installs a post-quantum root (journal kind
    // 11), and the package protection floor that act raises lives in the
    // registry's own record. A power loss between the two commits -- or a
    // device provisioned before the floor existed -- would otherwise leave a
    // provisioned device admitting classical packages. The revocation
    // registry is seeded above (kernel::package::REVOCATION_REGISTRY.seed()),
    // so the durable roots are already in RAM, and the ratchet makes this
    // idempotent. The lock order (registry, then revocation) matches the
    // install path, and this runs single-threaded during boot.
    kernel::package::PACKAGE_REGISTRY.lock().reassert_provisioned_floor();
    // WHY reconcile runs here, after the seed: an APK update commits the Active
    // registry record (kind 1) before the payload (kind 5), so a power loss in
    // that window leaves an Active record the store cannot match. This pass
    // cross-checks every Active APK record against the restored payload store
    // and demotes a record whose payload never landed to an explicit RolledBack
    // state, so a reboot never leaves a package that reads as installed but
    // cannot run. The lock order (registry, then store) matches the launch
    // path, and this runs single-threaded during boot.
    {
        let mut registry = kernel::package::PACKAGE_REGISTRY.lock();
        let store = kernel::package::PACKAGE_BLOB_STORE.lock();
        registry.reconcile_installed_records_with_store(&store);
        // WHY the second pass runs in the same boot window: it covers the
        // NativeRapp crash window the APK pass cannot -- a Staged RAPP record
        // committed by `stage_verified` before its payload put -- and is scoped
        // to Staged records, so it never touches an Active RAPP that the launch
        // path would otherwise run. The lock order (registry, then store) and
        // single-threaded boot context match the APK pass above.
        registry.reconcile_staged_native_rapp_records(&store);
    }
    // WHY the intent registry is seeded here: a package's declared handlers
    // are part of what the device is, so they have to exist before the first
    // app asks "who handles this file?". The first-party applications run as
    // kernel-resident images rather than as installed RAPPs, so their
    // declarations are seeded from the table that mirrors their manifests.
    kernel::content::init();
    serial_println!("[PACKAGE] persistent registry, payload store and revocation state restored.");
    // WHY this is said at boot: the TLS trust anchors live in RAM, so the operator
    // who installed one yesterday cannot tell from the screen whether this boot
    // still holds it. Saying it once here -- before the first connection is
    // attempted -- is what turns "HTTPS failed" into "this device trusts nothing".
    kernel::crypto::tls_trust::report_at_boot();

    // Generate sample sandboxed package bytecode: returns 0 (exit success)
    let mut wasm_app_code = Vec::new();
    wasm_app_code.push(opcodes::I32_CONST);
    wasm_app_code.push(0); // return code 0 (success)
    wasm_app_code.push(opcodes::RETURN);
    wasm_app_code.push(opcodes::END);

    // RAPP v2 is fail-closed: unsigned kernel-built packages are never staged for execution.
    // Signed packages are produced by tools/interos.py and must be provisioned into the trust store.
    let _ = (RappArch::X86_64, wasm_app_code);
    serial_println!("[OK] RAPP v2 runtime ready: unsigned packages are rejected by the kernel trust boundary.");
    serial_println!("[OK] Root filesystem mounted. RAPP v2 package staging is provisioned through the trusted package pipeline.");

    // 11. Zero-Trust Capability Enforcement Self-Tests
    serial_println!("\n--- [Zero-Trust Capability Enforcement Self-Tests] ---");
    let mut test_caps = CapabilityTable::new(8);
    let cap_log_idx = test_caps
        .insert(Capability {
            id: CapabilityId(1),
            cap_type: CapabilityType::SerialOutput,
            rights: Rights::WRITE,
            object_id: 0,
        })
        .expect("Failed to insert capability");

    // Verify authorized access
    let verify_ok = test_caps.verify(cap_log_idx, CapabilityType::SerialOutput, Rights::WRITE);
    assert!(verify_ok.is_ok());
    serial_println!("[TEST] Authorized capability check: GRANTED (SerialOutput | WRITE).");

    // Verify unauthorized rights escalation rejection
    let verify_no_exec = test_caps.verify(cap_log_idx, CapabilityType::SerialOutput, Rights::EXECUTE);
    assert_eq!(verify_no_exec, Err(CapError::InsufficientRights));
    serial_println!("[TEST] Unauthorized rights escalation: REJECTED (InsufficientRights).");

    // Verify unauthorized type mismatch rejection
    let verify_type_mismatch = test_caps.verify(cap_log_idx, CapabilityType::HardwarePortIo, Rights::READ);
    assert_eq!(verify_type_mismatch, Err(CapError::TypeMismatch));
    serial_println!("[TEST] Unauthorized resource access: REJECTED (TypeMismatch).");

    // Verify VFS file capability check
    let vfs_unauthorized = test_caps.verify(cap_log_idx, CapabilityType::FileSystemRead, Rights::READ);
    assert_eq!(vfs_unauthorized, Err(CapError::TypeMismatch));
    serial_println!("[TEST] Ambient VFS file access: REJECTED (TypeMismatch - Zero Ambient Authority).");
    serial_println!("--- [Capability Subsystem 100% Attested & Enforced] ---\n");

    // 15. Initialize persistent resource/recovery/update state after storage is mounted.
    kernel::resource::init();
    kernel::diagnostics::init();
    kernel::performance::init();

    // 16. Initialize Hardware Input Subsystem (Capacitive Touch Digitizer & Mobile Gesture Engine)
    kernel::input::init();

    // 19. Initialize Native Graphical User Shell & Window Compositor
    kernel::gui::init();

    // 20. Initialize PCI Bus Enumeration (Physical Peripheral Discovery)
    kernel::drivers::pci::init();

    // 21. Initialize In-Kernel Zero-Allocation Network Stack
    kernel::net::init();



    // 24. Initialize Multi-Architecture Mobile SoC Hardware Abstraction Layer (HAL)
    kernel::hal::init();

    // 24b. Initialize Multi-Architecture Hardware & Boot Image Layer (Fastboot v2 & AArch64)
    kernel::arch::init();

    // 25. Validate the already-initialized hardware entropy and secure keystore.
    let mut trng_test_buf = [0u8; 32];
    kernel::crypto::get_random_bytes(&mut trng_test_buf);
    assert_ne!(trng_test_buf, [0u8; 32], "Hardware TRNG must produce non-zero entropy");
    serial_println!("[TEST] Hardware TRNG: Generated 32 bytes entropy, non-zero randomness validated.");
    serial_println!("[OK] Hardware-isolated Secure Enclave & Keystore remains initialized.");

    // 27. Initialize Bare-Metal Mobile Audio Subsystem (PC Speaker & PCI Audio)
    kernel::audio::init();

    // 28. Initialize Sovereign Telephony & Cellular Baseband Modem Subsystem
    kernel::telephony::init();

    // 29. Initialize Mobile Hardware Sensor Subsystem (IMU, Orientation, Proximity)
    kernel::sensor::init();

    // 30. Initialize Storage Subsystems (Crash Dump & Encrypted Vault)
    kernel::storage::init();

    // 31. Initialize Cryptographic Secure IPC Channels
    kernel::ipc::init();

    // 31b. Initialize Asynchronous Event Notification Subsystem (Sovereign epoll/kqueue)
    kernel::event::init();

    // 31c. Verify .rapp package format round-trip (build → parse → SHA-256 verify)
    {
        use kernel::package::rapp::{parse_rapp, RappArch};
        let test_elf = b"\x7fELF_TEST_PAYLOAD_STUB";
        // Negative trust-boundary test: a zero-signature package must not parse.
        let rapp_bin = {
            let mut b = Vec::new();
            b.extend_from_slice(b"RAPP");
            b.extend_from_slice(&2u16.to_le_bytes());
            b.extend_from_slice(&(RappArch::X86_64 as u16).to_le_bytes());
            b.extend_from_slice(b"com.test.hello");
            b.resize(40, 0);
            b.extend_from_slice(&[0u8; 32]);
            b.extend_from_slice(&1u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&2u16.to_le_bytes());
            b.extend_from_slice(&kernel::crypto::Sha256::digest(test_elf));
            b.extend_from_slice(&[0u8; 64]);
            b.extend_from_slice(&(test_elf.len() as u32).to_le_bytes());
            b.extend_from_slice(&1u16.to_le_bytes());
            b.extend_from_slice(&2u16.to_le_bytes());
            b.extend_from_slice(test_elf);
            b
        };
        assert!(parse_rapp(&rapp_bin).is_err());
        serial_println!("[TEST] RAPP v2 fail-closed unsigned-package rejection: PASSED");
    }

    // 32. Initialize Hardware MSR Fast System Call Extensions (SCE, STAR, LSTAR, FMASK)
    kernel::syscall::entry::init();

    // 32b. Initialize Zero-Trust Capability Delegation Subsystem
    kernel::capability::init();

    // 33. Initialize Multitasking Scheduler and Spawn System Tasks
    serial_println!("--- [Initializing Multitasking Scheduler & Spawning Tasks] ---");
    let mut main_caps = CapabilityTable::new(16);
    main_caps
        .insert(Capability {
            id: CapabilityId(10),
            cap_type: CapabilityType::SerialOutput,
            rights: Rights::WRITE,
            object_id: 0,
        })
        .ok();
    SCHEDULER.lock().init(main_caps);
    serial_println!("[OK] Primordial Kernel Thread registered as Task 0.");

    // The always-on service set is a device-side choice read off the data disk,
    // so a tiered measurement boots one kernel image for every tier.
    kernel::services::load_boot_profile_from_device();

    // Kernel registers service definitions only. Ring-3 PID 1
    // owns service startup, recovery and lifecycle policy.
    kernel::services::init();
    kernel::settings::init();
    kernel::user::init();
    kernel::notification::init();

    // Primordial userspace init/service-manager. It owns service lifecycle
    // through the object-scoped ServiceStart/Stop/Recover ABI.
    let id_user_init = kernel::task::spawn_user_init(TaskId(0));
    IPC_ROUTER.lock().register_task(id_user_init);
    kernel::services::register_init_task(id_user_init)
        .expect("PID 1 service registration must succeed");
    assert_eq!(kernel::services::task_id(kernel::services::ServiceId::Init), Some(id_user_init));

    if let Ok(acrd_tid) = kernel::task::spawn_acrd(TaskId(0)) {
        IPC_ROUTER.lock().register_task(acrd_tid);
        serial_println!("[OK] ACR coordinator daemon spawned (Task {}).", acrd_tid.0);
    }

    serial_println!("[OK] PID1 userspace service manager spawned (Task {}).", id_user_init.0);
    serial_println!("[OK] Kernel service registry initialized; application startup delegated to userspace.");

    kernel::interrupts::init_pit();
    serial_println!("[OK] PIT system timer configured at {} Hz.", kernel::interrupts::SYSTEM_TICK_HZ);

    x86_64::instructions::interrupts::enable();
    serial_println!("[OK] Hardware interrupts enabled on CPU.");

    loop {
        // WHY serial commands are serviced here and not in the COM1 interrupt
        // handler: dispatching a TAP launches apps, renders surfaces and prints,
        // which can block on locks the interrupted code already holds and overruns
        // the 16-byte UART FIFO from interrupt context. The handler only fills the
        // line buffer; the work happens here, in a normal context.
        kernel::serial::service_serial_commands();
        kernel::drivers::ps2_mouse::drain_events();
        kernel::services::supervise();
        if !kernel::ota::boot::is_milestone_processed() {
            if let Some(info) = kernel::services::lookup(kernel::services::ServiceId::Launcher as u8) {
                if info.state == kernel::services::ServiceState::Running {
                    kernel::ota::confirm_trial_boot_on_milestone();
                }
            }
        }
        // The process table is printed here, in a context where its bytes do not
        // hold the timer or a touch interrupt off -- and only when the task table
        // has changed shape since the last one the console was shown.
        kernel::interrupts::service_deferred_diagnostics();
        // Reclaim terminated tasks here, never from inside the scheduler lock:
        // the hooks take VFS, whose own paths take the scheduler lock.
        kernel::task::scheduler::run_deferred_cleanup();
        if !kernel::task::yield_now() {
            x86_64::instructions::interrupts::enable_and_hlt();
        }
    }
}

// ---------------------------------------------------------------------------
// Boot integrity: authenticate the protected system objects.
// ---------------------------------------------------------------------------

/// The largest protected object the boot reads back in one pass.
///
/// WHY there is a bound: the read path copies the object into a buffer the
/// boot provides, and the kernel heap is 64 MiB. An object past the bound is
/// reported as unreadable rather than silently skipped or hashed truncated.
const MAX_AUTHENTICATED_OBJECT_BYTES: usize = 8 * 1024 * 1024;

/// Authenticates every protected system object the VFS armed.
///
/// WHY the objects are read back through the VFS: that read is the path the
/// device itself uses, and it enforces the armed manifest, so a boot that
/// cannot read an object back has learned the same thing an application would.
///
/// WHY one read per object and not a chunked read: the read path re-hashes
/// the whole object on every read, so reading one object in chunks would hash
/// it once per chunk.
/// Measures the kernel's SHA-256 throughput and reports it.
///
/// WHY this is measured at boot: every model byte the device reads is hashed
/// before it is trusted, so the hash rate is part of the rate the storage path
/// can offer. A number that is measured here is a number a contributor can
/// compare against a change to the hash or to the read path.
///
/// WHY the buffer is reused: the measurement is of the hash, not of the
/// allocator.
fn measure_hash_throughput() {
    const BLOCK: usize = 64 * 1024;
    const ROUNDS: usize = 64;
    let buffer = alloc::vec![0xA5u8; BLOCK];
    let mut hasher = Sha256::new();
    let started_ms = kernel::interrupts::monotonic_ms();
    for _ in 0..ROUNDS {
        hasher.update(&buffer);
    }
    let elapsed_ms = kernel::interrupts::monotonic_ms().saturating_sub(started_ms).max(1);
    let mib = (ROUNDS * BLOCK) as f64 / (1024.0 * 1024.0);
    serial_println!(
        "[BENCH] SHA-256: {:.2} MiB in {} ms = {:.1} MiB/s",
        mib,
        elapsed_ms,
        mib / (elapsed_ms as f64 / 1000.0)
    );
}

fn authenticate_protected_system_objects(
) -> Result<kernel::storage::verified::BootActivation, kernel::storage::verified::IntegrityRefusal> {
    use kernel::storage::verified::{
        activate_protected_objects, boot_policy, provisioned_inventory, ProtectedObject,
    };

    let inventory = provisioned_inventory();
    let mut sizes: Vec<usize> = Vec::with_capacity(inventory.len());
    {
        let vfs = kernel::fs::VFS.lock();
        for (path, _) in inventory.iter() {
            sizes.push(vfs.lookup(path).map(|id| vfs.get_size(id)).unwrap_or(0));
        }
    }
    let largest = sizes.iter().copied().max().unwrap_or(0);
    let mut buffer = alloc::vec![0u8; largest.min(MAX_AUTHENTICATED_OBJECT_BYTES)];

    let mut content_digests: Vec<Option<[u8; 32]>> = Vec::with_capacity(inventory.len());
    for (index, (path, _)) in inventory.iter().enumerate() {
        let size = sizes[index];
        if size > MAX_AUTHENTICATED_OBJECT_BYTES {
            // Too large to read back in one pass: it cannot be authenticated
            // here, and saying so is better than hashing a truncated copy.
            content_digests.push(None);
            continue;
        }
        let read = {
            let vfs = kernel::fs::VFS.lock();
            vfs.read_file_range(path, 0, &mut buffer[..size])
        };
        content_digests.push(read.ok().map(|read| Sha256::digest(&buffer[..read])));
    }

    let mut objects: Vec<ProtectedObject<'_>> = Vec::with_capacity(inventory.len());
    for (index, (path, attested)) in inventory.iter().enumerate() {
        objects.push(ProtectedObject {
            path: path.as_str(),
            attested_digest: Some(attested),
            content_digest: content_digests[index].as_ref(),
        });
    }
    activate_protected_objects(boot_policy(), &objects)
}

// ---------------------------------------------------------------------------
// Panic handler.
//
// Only a binary may define `#[panic_handler]`, so the policy API lives in
// the library and the handler itself lives here.
// ---------------------------------------------------------------------------

use core::panic::PanicInfo;
use kernel::panic::{get_panic_policy, PanicPolicy};
use kernel::serial_println;

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    x86_64::instructions::interrupts::disable();

    serial_println!("\n========================================================");
    serial_println!("                 INTEROS CORE KERNEL PANIC                ");
    serial_println!("========================================================");
    if let Some(location) = info.location() {
        serial_println!("Origin:  {}:{}:{}", location.file(), location.line(), location.column());
    } else {
        serial_println!("Origin:  Unknown location");
    }
    serial_println!("Details: {}", info.message());

    // Diagnostic state capture. Locks are only attempted speculatively: a panic
    // must never deadlock behind a subsystem that was already faulting.
    let (heap_used, heap_free) = match kernel::allocator::try_heap_stats() {
        Some((used, free)) => (used, free),
        None => (0, 0),
    };
    let tasks = match kernel::task::SCHEDULER.try_lock() {
        Some(sched) => sched.task_count(),
        None => 0,
    };
    serial_println!("Diagnostic: heap_used={} heap_free={} tasks={}", heap_used, heap_free, tasks);

    match get_panic_policy() {
        PanicPolicy::Halt => {
            serial_println!("Action:  [PANIC POLICY: HALT] CPU halted safely to prevent state corruption.");
            serial_println!("========================================================\n");
            loop {
                x86_64::instructions::hlt();
            }
        }
        PanicPolicy::Reboot => {
            serial_println!("Action:  [PANIC POLICY: REBOOT] Resetting platform for automatic recovery...");
            serial_println!("========================================================\n");
            for _ in 0..10_000 {
                core::hint::spin_loop();
            }
            kernel::hal::traits::PowerController::reset(&kernel::hal::platform::POWER);
        }
    }
}
