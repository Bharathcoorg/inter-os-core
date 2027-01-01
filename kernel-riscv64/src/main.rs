// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Inter OS — RISC-V 64 Sovereign Microkernel
//!
//! Targeting 64-bit RISC-V virt machine (QEMU virt / SiFive / StarFive / T-Head)
//! with active Sv39 MMU isolation, trap handling, and zero-trust system calls.

#![no_std]
#![no_main]
// WHY gated to non-test bare-metal builds: alloc_error_handler is an unstable
// nightly feature (toolchain pinned in rust-toolchain.toml) and the handler
// below is only compiled for the kernel; host test builds skip it. Mirrors x86
// exactly (kernel/src/lib.rs:17).
#![cfg_attr(all(not(test), target_os = "none"), feature(alloc_error_handler))]

pub mod capability;
pub mod crypto;
pub mod ipc;
pub mod entry;
pub mod sbi;
pub mod fdt;
pub mod plic;
pub mod mmu;
pub mod net_bind;
pub mod trap;
pub mod syscall;
pub mod task;
pub mod elf;
pub mod images;
pub mod input_queue;
pub mod services;
pub mod allocator;
pub mod storage;
pub mod display;
pub mod package;
pub mod pcie;
pub mod settings;
pub mod vfs;

use core::panic::PanicInfo;

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {{
        let mut console = $crate::sbi::SbiConsole;
        let _ = core::fmt::write(&mut console, format_args!($($arg)*));
    }};
}

#[macro_export]
macro_rules! println {
    () => ($crate::print!("\n"));
    ($($arg:tt)*) => ($crate::print!("{}\n", format_args!($($arg)*)));
}

#[no_mangle]
pub extern "C" fn kmain(hart_id: usize, dtb_addr: usize) -> ! {
    mmu::init_hart(hart_id);
    println!("");
    println!("============================================================");
    println!("  Inter OS — RISC-V 64 Sovereign Microkernel 0.1.0");
    println!("  Target: RISC-V 64 GC (QEMU Virt / Hardware Digital Twin)");
    println!("  Security: Pure Rust Microkernel with Capability Broker");
    println!("============================================================");
    println!("[BOOT] Booting on Hart ID: {}", hart_id);
    println!("[BOOT] Device Tree Blob (DTB) loaded at: 0x{:016x}", dtb_addr);
    // Platform-truth contract: this kernel links the shared boot-trust core
    // but never calls its gate, has no provisioning verbs and no inventory
    // digests, so any signed boot-metadata pair on the data disk is ignored
    // at boot. That is a gap, not a feature: say so once, explicitly, instead
    // of booting silently. See docs/CRYPTOGRAPHY_ARCHITECTURE.md (Boot
    // Integrity section) for the full per-architecture status and the
    // evidenced blockers on this architecture.
    println!("[BOOT] boot-integrity verification NOT IMPLEMENTED on RISC-V: signed boot metadata on the data disk is ignored; this boot is NOT attested. See docs/CRYPTOGRAPHY_ARCHITECTURE.md.");

    // 1. Initialize Sv39 Virtual Memory Management
    unsafe {
        mmu::init_sv39();
    }
    println!("[BOOT] MMU: Sv39 3-level page tables active (SATP mode 8, W^X enforced).");

    // 2. Initialize S-mode Trap Vector Table & Stacks
    unsafe {
        trap::init_traps();
    }
    println!("[BOOT] Traps: stvec vector table online (direct mode, per-task sscratch).");

    // 2b. Initialize Dynamic Heap & Bochs Display Scanout
    allocator::init_heap();
    // Print from the allocator constant so this line cannot drift from the
    // real heap size (allocator.rs HEAP_SIZE).
    println!(
        "[BOOT] RISC-V {} MiB Dynamic Heap Allocator initialized.",
        allocator::HEAP_SIZE / (1024 * 1024)
    );

    // 2b-1. Parse the bootloader-provided Flattened Device Tree (DTB) so board
    // topology (memory / UART / PLIC / CLINT / timebase) comes from the DTB
    // instead of a hardcoded QEMU `virt` map. The DTB pointer arrives in a1.
    // If the DTB is absent or malformed we keep the documented QEMU `virt`
    // defaults and report `from_fdt == false` (never fabricate discovery).
    match unsafe { fdt::FdtParser::from_raw(dtb_addr, 0x20_0000) } {
        Ok(parser) => {
            let info = fdt::init_from_fdt(&parser);
            println!(
                "[BOOT] FDT: memory=0x{:08x}+0x{:x} uart=0x{:08x} plic=0x{:08x} clint=0x{:08x} timebase={} Hz",
                info.memory_base, info.memory_size, info.uart_base,
                info.plic_base, info.clint_base, info.timebase_freq
            );
        }
        Err(e) => {
            let info = fdt::board_info();
            println!(
                "[BOOT] FDT parse unavailable ({:?}); using QEMU virt defaults: uart=0x{:08x} plic=0x{:08x} clint=0x{:08x}.",
                e, info.uart_base, info.plic_base, info.clint_base
            );
        }
    }

    // 2b-2. Bind the PLIC driver to the discovered (or default) base and arm
    // the SBI supervisor timer. Interrupts stay masked during the boot
    // self-tests (sie is cleared in `_start`), so this does not perturb the
    // cooperative path; `trap::enable_timer_interrupts()` opts into preemption.
    plic::init(fdt::board_info().plic_base as usize);
    trap::arm_timer_from_now();
    println!(
        "[BOOT] PLIC bound at 0x{:08x}; SBI supervisor timer armed (interrupts masked, cooperative path).",
        plic::base()
    );

    // 2b-3. Arm the first registered PLIC handler: the UART0 line-status
    // source (DTB-named, documented QEMU virt source 10 as fallback). WHY
    // here: the PLIC is bound above and the DTB is parsed; the source is
    // armed but masked -- `sie` stays clear through the boot self-tests and
    // `trap::enable_external_interrupts()` unmasks it after they finish, the
    // same two-phase posture as the boot-armed supervisor timer. The polled
    // console path is the data path regardless; this handler is the
    // overrun/error observability hook.
    let uart_irq_info = fdt::board_info();
    match unsafe { input_queue::init_uart_irq() } {
        Ok(()) => {
            let source_label = if uart_irq_info.from_fdt {
                "from DTB"
            } else {
                "QEMU virt documented default"
            };
            let (events, signaled, last_lsr) = input_queue::uart_irq_observations();
            println!(
                "[BOOT] PLIC handler registry: UART0 line-status armed (source {} {}, aperture 0x{:08x}, arm LSR=0x{:02x}, events={}, signaled={}; delivery gated on sie.SEIE until the post-self-test opt-in).",
                uart_irq_info.uart_irq,
                source_label,
                uart_irq_info.uart_base,
                last_lsr,
                events,
                signaled
            );
        }
        Err(e) => println!(
            "[BOOT] PLIC handler registry: UART0 line-status NOT armed ({:?}); the polled console path is unaffected.",
            e
        ),
    }

    // 2c. Persistent storage: the image extent for the boot guard (linker
    // bounds, because a -kernel-loaded image has no ELF header in RAM to
    // walk), then the virtio-blk binding for the shared core's journal, then
    // the rollback-floor report and a commit/read-back selftest against the
    // real device.
    storage::install_boot_guard_extent();
    storage::bind_journal_device();
    storage::diagnose_bound_device();
    // 2c-0. Mount the InterFS data filesystem on the device that just bound
    // (format a blank region, mount an existing one, refuse a corrupt or
    // foreign one), and open the package store's block-backed operations only
    // on success. WHY here: after the journal bind (the mount lends the same
    // device through the core's exclusive-lending primitive, so the journal
    // never shares it with the mount) and before the restore below (whose
    // orphan sweep enumerates the very region this mounts). Mirrors the
    // AArch64 boot order exactly. Fail-closed: a refused mount leaves the six
    // filesystem operations answering Unavailable exactly as the stubs did,
    // with a loud boot line.
    package::init_pkg_backing_filesystem();
    // 2c-1. Package subsystem (Agent Store cross-architecture parity): install
    // the package blob-store backend onto the core store's seam over the
    // journal device that just bound (kind 5, the package-blob kind, free on
    // this architecture), run the read-only backend + RAPP verifier selftest,
    // restore the durable state (registry image on journal kind 1, payloads on
    // kind 5), prove the capability-41 install/uninstall/list lifecycle
    // against the real journal — leaving the device exactly as this boot found
    // it (the self-test re-commits the pre-test registry image and withdraws
    // its trust root) — then prove the write path with a state-neutral
    // put/read-back/remove round-trip on top of the restored state. Installed
    // after the bind so the first store operation ever served meets a bound
    // journal; the round-trip runs after the restore so a removal's whole-image
    // persist can never clobber a restored blob.
    package::install();
    package::boot_selftest();
    // 2c-1b. Install the RISC-V block-backed lister onto the core store's sweep
    // seam, before any restore runs: the cross-boot orphan sweep fires inside
    // the core's `restore`, and it must have a working enumeration by then.
    // The lister enumerates the journal-bound device through the D2 primitive
    // and deletes only what no restored blob references; with no device bound
    // it visits nothing and the sweep stays a silent no-op (fail closed). The
    // put path it makes meaningful is the six wired `fs_*` operations (gated by
    // the 2c-0 mount), so with put live a crash-orphaned backing file is
    // reclaimable at the next boot's restore.
    package::install_pkg_backing_lister();
    // 2c-2. Durable publisher trust (Step 5a): restore the owner-installed
    // trust roots (journal kind 3, TRS1) and the revocation list (kind 2,
    // RVK1) BEFORE the registry/lifecycle pass below, so no registry,
    // lifecycle or launch surface observes a trust state that is not yet
    // final — the x86/AArch64 boot order invariant. A restored Active record
    // whose root the owner installed is launchable again after a reboot; a
    // vanished root makes packages untrusted, never trusted. Runs after the
    // parser self-test on purpose: that self-test's first case proves the
    // fail-closed default against a pristine (empty) store.
    package::restore_trust_state();
    package::restore_durable_state();
    // 2c-2b. Prove the block-backed put path end to end on the real device:
    // a >60000-byte payload through `put_verified` (store-direct, bypassing
    // the ingestion caps by design), the verified read-back, the orphan sweep
    // against a planted crash-orphan with the referenced file intact, and the
    // remove that frees the extent. Runs after the restore (the restored blob
    // set is the state the proof stands on) and before the lifecycle
    // self-test, which could otherwise observe the test's commits.
    // State-neutral: the pre-test kind-5 image is re-committed and the store
    // re-restored, so the device is left exactly as this boot found it.
    // Skipped — with a loud line — when the boot mount gate is closed (fail
    // closed, never half-proven). Mirrors the AArch64 boot order exactly.
    package::boot_block_backed_selftest();
    package::lifecycle::boot_selftest();
    package::boot_store_roundtrip_selftest();
    storage::report_journal_rollback_floor();
    if let Err(err) = storage::journal_selftest() {
        println!("[BOOT] persistent storage selftest FAILED: {:?}.", err);
    }
    crate::vfs::GLOBAL_VFS.lock().restore_persistent_snapshot();

    // Storage Persistence Verification across reboots
    if interos_kernel_core::storage::persistent::is_block_device_bound() {
        let test_path = "/data/storage_persistence_marker.bin";
        let expected = b"INTEROS_PERSISTENT_STORAGE_V1_VERIFIED";
        let mut vfs = crate::vfs::GLOBAL_VFS.lock();
        if let Some(content) = vfs.get_file_content(test_path) {
            if content.as_slice() == expected {
                println!("[OK] Cross-Boot VFS Persistence: restored marker file intact from storage media.");
            }
        } else {
            match vfs.create_file(test_path, expected, false).and_then(|_| vfs.sync()) {
                Ok(()) => println!("[OK] Cross-Boot VFS Persistence: committed initial marker file to storage media."),
                Err(err) => println!("[WARN] Cross-Boot VFS Persistence: marker commit failed: {}.", err),
            }
        }
    }
    pcie::probe_and_init_display();

    // 2d. Networking (G-1 increment 1e): bind the kernel-core UDP datapath —
    //      the virtio-net station discovered over the same QEMU `virt`
    //      geometry the journal's virtio-blk binding uses (FDT `virtio,mmio`
    //      nodes first, the documented fixed 8-slot window when the DTB
    //      enumerates none), the `UdpDatapath`, and the rdtime tick source
    //      converted to the core's 1 kHz-millisecond unit through the FDT
    //      timebase-frequency (kernel-riscv64/src/net_bind.rs, module docs).
    //      Fail-closed: no NIC (or a refused probe/activate, or a legacy
    //      transport version) logs honestly and boot proceeds NIC-less — the
    //      datapath syscalls (22/93/95) then answer -ENODEV, which is the
    //      truth of a platform with no station. Runs here, after the FDT is
    //      parsed (2b-1) and the storage device bound (2c), and before the
    //      boot self-tests and userspace: netd's first poll of 93 must meet a
    //      bound-or-honestly-refused station, never a half-boot. The probe
    //      frame (~60 KiB) runs on the primordial boot stack, whose
    //      enlargement WHY (64 KiB -> 256 KiB) lives in linker.ld.
    net_bind::bind_station_scan();

    // Supervisor user-memory access must be off: firmware leaves SUM set, and
    // leaving it on would let S-mode reach user pages regardless of the
    // permissions encoded in the page tables.
    assert_eq!(
        trap::read_sstatus() & mmu::SSTATUS_SUM,
        0,
        "sstatus.SUM must be clear so user-page permissions are enforced"
    );
    println!("[TEST] Supervisor isolation: sstatus.SUM cleared after trap init (W^X enforced by hardware).");

    // 3. Test Security Boundary: Syscall pointer validation
    let mut tf = trap::TrapFrame::default();
    tf.regs[17] = 3; // Syscall 3 (Log)
    tf.regs[10] = 0; // cap_slot = 0
    tf.regs[11] = 0x80200000; // Pointer into KERNEL DRAM (forbidden!)
    tf.regs[12] = 32; // len = 32
    syscall::dispatch_syscall(&mut tf);
    assert_eq!(tf.regs[10] as isize, -14, "Kernel DRAM pointer MUST return -EFAULT!");
    println!("[TEST] RISC-V Security Invariant: Kernel address pointer rejected (-EFAULT).");

    // 4. Test Valid Syscall Execution
    let mut user_tf = trap::TrapFrame::default();
    user_tf.regs[17] = 7; // Syscall 7 (GetTaskId)
    syscall::dispatch_syscall(&mut user_tf);
    assert_eq!(user_tf.regs[10], 1, "GetTaskId should return task ID 1");
    println!("[TEST] RISC-V Userspace Syscall: SYS_GET_TASK_ID returned valid Task ID 1 (VERIFIED).");

    // 4b. Test Stub/Fail-Closed Capability Security for Standard Syscalls
    let mut cap_tf = trap::TrapFrame::default();
    for &sc in &[8, 9, 10, 11, 62, 71] {
        cap_tf.regs[17] = sc;
        syscall::dispatch_syscall(&mut cap_tf);
        assert_eq!(cap_tf.regs[10] as isize, -13, "Uncredentialed syscall must fail closed with -EACCES");
    }
    println!("[TEST] RISC-V Zero Ambient Authority: Syscalls 8, 9, 10, 11, 62, 71 fail closed (-EACCES) (VERIFIED).");

    // 4b-2. Capability raw-ABI alignment self-test (canonical x86_64 numbering)
    capability::run_raw_abi_selftest();
    println!("[TEST] RISC-V Capability Raw-ABI Alignment: canonical raws resolve to the same authority, RISC-V-absent types fail closed (VERIFIED).");

    // 4b-3. Inference-service IPC gate (zero ambient authority, x86_64/AArch64
    //       parity): a send classified as inference/AI requires ai.inference
    //       (InferenceService). Every application is minted an untargeted
    //       IpcSend/INVOKE at launch, so without this gate any app could
    //       address the declared aid slot (service 12) with a plain IPC grant.
    //       The boot context holds no task, so the probe builds the smallest
    //       honest caller context: a synthetic aid-shaped target (re-labelled
    //       service 12) and a synthetic caller holding only the plain IpcSend
    //       grant. WHY synthetic tasks and not the real aid image: starting
    //       the service here would change the boot narrative and leave a
    //       running service behind; the gate classifies on the task table's
    //       service identity, which a never-started service can exercise just
    //       as well. WHY a synthetic TrapFrame: this architecture's dispatch
    //       entry is `dispatch_syscall(&mut TrapFrame)` (a7 carries the number,
    //       a0..a4 the args, the answer comes back in a0/x10) — the same
    //       probe shape the package lifecycle self-test runs. The probe
    //       restores the task table, the current index and the pid allocator
    //       exactly, so every later section sees the state it would have seen
    //       without this probe.
    {
        // Snapshot the scheduler state the probe must restore exactly.
        let (pre_len, pre_idx, pre_next_pid) = {
            let sched = task::SCHEDULER.lock();
            (sched.tasks.len(), sched.current_task_idx, sched.next_pid)
        };

        // The synthetic aid-shaped target: an idle task re-labelled as the
        // declared inference service (id 12).
        let aid_pid = {
            let mut sched = task::SCHEDULER.lock();
            let aid_pid = sched.spawn_user_process(
                99,
                "aid_gate_probe_target",
                0,
                0,
                None,
                capability::CapabilityTable::new(),
            );
            assert!(aid_pid > 0, "aid gate probe: synthetic target spawn failed");
            if let Some(t) = sched.tasks.iter_mut().find(|t| t.id == aid_pid) {
                t.is_service = true;
                t.service_id = Some(crate::services::ServiceId::Inference as u8);
            }
            aid_pid
        };

        // The synthetic caller: only the plain untargeted IpcSend/INVOKE grant
        // an ordinary application is minted at launch (untargeted matches any
        // recipient — that is the ambient authority this gate closes).
        let caller_pid = {
            let mut sched = task::SCHEDULER.lock();
            let mut caps = capability::CapabilityTable::new();
            let _ = caps.mint(
                capability::CapabilityType::IpcSend,
                capability::Rights::INVOKE,
                None,
            );
            let caller_pid =
                sched.spawn_user_process(99, "aid_gate_probe_caller", 0, 0, None, caps);
            assert!(caller_pid > 0, "aid gate probe: synthetic caller spawn failed");
            caller_pid
        };

        // Make the caller the dispatch context (the trap path would arrive
        // here with this task running).
        {
            let mut sched = task::SCHEDULER.lock();
            let pos = sched
                .tasks
                .iter()
                .position(|t| t.id == caller_pid)
                .expect("caller task present");
            sched.current_task_idx = pos;
        }

        // Deny: a send to the inference service without ai.inference. The
        // caller holds the plain IpcSend grant, so the refusal can only come
        // from the inference gate.
        let mut probe = crate::trap::TrapFrame::default();
        probe.regs[17] = crate::syscall::SYS_IPC_SEND; // a7: syscall number
        probe.regs[10] = aid_pid as usize; // a0: recipient
        probe.regs[11] = 0; // a1: msg_type
        probe.regs[12] = 0; // a2: addr (no payload)
        probe.regs[13] = 0; // a3: len
        crate::syscall::dispatch_syscall(&mut probe);
        let deny_res = probe.regs[10] as isize;
        assert_eq!(
            deny_res, -13,
            "SYS_IPC_SEND to the inference service without ai.inference must return -EACCES (got {deny_res})"
        );

        // Allow: add ai.inference to the same caller. The send must now be
        // admitted (an empty payload answers 0).
        {
            let mut sched = task::SCHEDULER.lock();
            if let Some(pos) = sched.tasks.iter().position(|t| t.id == caller_pid) {
                let _ = sched.tasks[pos].cap_table.mint(
                    capability::CapabilityType::InferenceService,
                    capability::Rights::READ,
                    None,
                );
            }
        }
        let mut allow_probe = crate::trap::TrapFrame::default();
        allow_probe.regs[17] = crate::syscall::SYS_IPC_SEND;
        allow_probe.regs[10] = aid_pid as usize;
        allow_probe.regs[11] = 0;
        allow_probe.regs[12] = 0;
        allow_probe.regs[13] = 0;
        crate::syscall::dispatch_syscall(&mut allow_probe);
        let allow_res = allow_probe.regs[10] as isize;
        assert_eq!(
            allow_res, 0,
            "SYS_IPC_SEND to the inference service with ai.inference must be admitted (got {allow_res})"
        );

        // Restore the scheduler exactly: reap both synthetic tasks, release
        // their mailboxes, and put the task table, current index and pid
        // allocator back as this probe found them.
        {
            let mut sched = task::SCHEDULER.lock();
            for pid in [aid_pid, caller_pid] {
                if let Some(pos) = sched.tasks.iter().position(|t| t.id == pid) {
                    sched.remove_task_at(pos);
                }
            }
            sched.current_task_idx = pre_idx;
            sched.next_pid = pre_next_pid;
            assert_eq!(
                sched.tasks.len(),
                pre_len,
                "aid gate probe must leave no task behind"
            );
        }
        crate::ipc::IPC_ROUTER.lock().unregister_task(aid_pid);
        crate::ipc::IPC_ROUTER.lock().unregister_task(caller_pid);
        println!("[TEST] RISC-V inference-service IPC gate: uncredentialed send to the inference service refused (-EACCES), ai.inference admitted VERIFIED.");
    }

    // 4b-4. Network socket-table surface (G-1 step 3, x86_64/AArch64 parity):
    //       the wired subset (NetSocket 21 / NetRecvFrom 23 / NetCloseSocket
    //       96) is capability-gated and owner-checked; TCP/DNS
    //       (94/97/98/99/100) are named -38 refusals. (The datapath numbers
    //       22/93/95 went live in increment 1e; their proof is the QEMU NIC
    //       journey tests/verify_riscv_virtio_net.py, not this table probe.) The boot
    //       context holds no task, so — exactly as the inference gate above —
    //       the probe builds a synthetic caller, drives the dispatch through a
    //       synthetic TrapFrame, and restores the task table, the current
    //       index and the pid allocator exactly. WHY the foreign socket is
    //       made through a direct table write: its owner is deliberately a pid
    //       that exists in no task table — the smallest honest way to pin the
    //       owner identity check, which compares owner ids and must refuse a
    //       close from any other id.
    {
        // Snapshot the scheduler state the probe must restore exactly.
        let (pre_len, pre_idx, pre_next_pid) = {
            let sched = task::SCHEDULER.lock();
            (sched.tasks.len(), sched.current_task_idx, sched.next_pid)
        };

        // The synthetic caller starts with an EMPTY capability table: the
        // deny case is the zero-ambient-authority case.
        let caller_pid = {
            let mut sched = task::SCHEDULER.lock();
            let caller_pid = sched.spawn_user_process(
                99,
                "net_socket_probe_caller",
                0,
                0,
                None,
                capability::CapabilityTable::new(),
            );
            assert!(caller_pid > 0, "net socket probe: synthetic caller spawn failed");
            caller_pid
        };
        // Make the caller the dispatch context (the trap path would arrive
        // here with this task running).
        {
            let mut sched = task::SCHEDULER.lock();
            let pos = sched
                .tasks
                .iter()
                .position(|t| t.id == caller_pid)
                .expect("caller task present");
            sched.current_task_idx = pos;
        }

        // Deny: SYS_NET_SOCKET with no NetworkSocket grant.
        let mut probe = crate::trap::TrapFrame::default();
        probe.regs[17] = crate::syscall::SYS_NET_SOCKET;
        probe.regs[10] = 4242; // a0: local port
        crate::syscall::dispatch_syscall(&mut probe);
        let deny_res = probe.regs[10] as isize;
        assert_eq!(
            deny_res, -13,
            "SYS_NET_SOCKET without NetworkSocket must return -EACCES (got {deny_res})"
        );

        // Allow: mint the netd-shape socket grants onto the same caller.
        {
            let mut sched = task::SCHEDULER.lock();
            if let Some(pos) = sched.tasks.iter().position(|t| t.id == caller_pid) {
                let _ = sched.tasks[pos].cap_table.mint(
                    capability::CapabilityType::NetworkSocket,
                    capability::Rights::WRITE,
                    None,
                );
                let _ = sched.tasks[pos].cap_table.mint(
                    capability::CapabilityType::NetworkReceive,
                    capability::Rights::READ,
                    None,
                );
            }
        }
        let mut allow_probe = crate::trap::TrapFrame::default();
        allow_probe.regs[17] = crate::syscall::SYS_NET_SOCKET;
        allow_probe.regs[10] = 4242;
        crate::syscall::dispatch_syscall(&mut allow_probe);
        let socket_res = allow_probe.regs[10] as isize;
        assert!(
            socket_res >= 1,
            "SYS_NET_SOCKET with NetworkSocket WRITE must mint a socket id (got {socket_res})"
        );
        let socket_id = socket_res as u32;

        // Receive gate: with NetworkReceive READ the recv passes the gate and
        // answers -EAGAIN. The queue is empty because nothing has been
        // delivered into it yet in this boot: the datapath is bound (G-1
        // increment 1e), but delivery is driven by polls (netd's syscall 93),
        // and no poll runs between this socket's creation and this receive —
        // the self-test runs before userspace. -EAGAIN is the honest
        // "nothing received yet", not a denial. (a1 is never dereferenced: the
        // copy runs only on success.)
        let mut recv_probe = crate::trap::TrapFrame::default();
        recv_probe.regs[17] = crate::syscall::SYS_NET_RECVFROM;
        recv_probe.regs[10] = socket_id as usize; // a0: socket id
        recv_probe.regs[11] = 0x1000; // a1: output buffer (unused on refusal)
        recv_probe.regs[12] = 512; // a2: output length
        crate::syscall::dispatch_syscall(&mut recv_probe);
        let recv_res = recv_probe.regs[10] as isize;
        assert_eq!(
            recv_res, -11,
            "SYS_NET_RECVFROM on an empty queue must answer -EAGAIN (got {recv_res})"
        );

        // Foreign close: a socket owned by another task id must not close
        // here. Created through a direct table write with a fresh one-grant
        // gate table; the owner is u32::MAX, a pid that exists in no table.
        let foreign_socket = {
            let mut foreign_caps = capability::CapabilityTable::new();
            let _ = foreign_caps.mint(
                capability::CapabilityType::NetworkSocket,
                capability::Rights::WRITE,
                None,
            );
            let gate = crate::syscall::NetCapabilityGate { caps: &foreign_caps };
            crate::syscall::NET_SOCKET_TABLE
                .lock()
                .create_socket(
                    u32::MAX,
                    4243,
                    &gate,
                    &interos_kernel_core::net::UnlimitedSocketQuota,
                    &crate::syscall::UnavailableNetEntropy,
                    &crate::syscall::NoNetworkResolver,
                )
                .expect("foreign-owner probe socket must create")
        };
        let mut foreign_probe = crate::trap::TrapFrame::default();
        foreign_probe.regs[17] = crate::syscall::SYS_NET_CLOSE_SOCKET;
        foreign_probe.regs[10] = foreign_socket.0 as usize;
        crate::syscall::dispatch_syscall(&mut foreign_probe);
        let foreign_close = foreign_probe.regs[10] as isize;
        assert_eq!(
            foreign_close, -13,
            "closing a foreign-owned socket must be refused (got {foreign_close})"
        );

        // Cleanup: remove the foreign socket directly (its owner is no task
        // that could close it), close the probe's own socket through the
        // syscall (proving the happy-path close and quota release), then
        // restore the scheduler exactly.
        crate::syscall::NET_SOCKET_TABLE
            .lock()
            .close_owned(
                foreign_socket,
                u32::MAX,
                &interos_kernel_core::net::UnlimitedSocketQuota,
            )
            .expect("foreign probe socket must remove");
        let mut close_probe = crate::trap::TrapFrame::default();
        close_probe.regs[17] = crate::syscall::SYS_NET_CLOSE_SOCKET;
        close_probe.regs[10] = socket_id as usize;
        crate::syscall::dispatch_syscall(&mut close_probe);
        let close_res = close_probe.regs[10] as isize;
        assert_eq!(
            close_res, 0,
            "the owner must close its own socket (got {close_res})"
        );
        {
            let mut sched = task::SCHEDULER.lock();
            if let Some(pos) = sched.tasks.iter().position(|t| t.id == caller_pid) {
                sched.remove_task_at(pos);
            }
            sched.current_task_idx = pre_idx;
            sched.next_pid = pre_next_pid;
            assert_eq!(
                sched.tasks.len(),
                pre_len,
                "net socket probe must leave no task behind"
            );
        }
        crate::ipc::IPC_ROUTER.lock().unregister_task(caller_pid);
        println!("[TEST] RISC-V network socket-table surface: uncredentialed NetSocket refused (-EACCES), NetworkSocket WRITE minted a socket, foreign close refused (-EACCES), owner close admitted VERIFIED.");
    }

    // 4c. Test Task Scheduler Lifecycle & Removal Consistency
    task::test_task_lifecycle();

    // 4c-2. Test Floating Point & Callee-Saved Register Context Switch
    task::init_fp();
    task::test_context_switching();

    // 4d. Test Surface Authorization & Capability Separation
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
        println!("[TEST] RISC-V Surface Authorization: Unrelated task rejected (-EACCES), Admin override authorized VERIFIED.");
    }

    // 50-Cycle Memory Stability Test
    println!("--- [Testing RISC-V 50-Cycle Memory Stability] ---");
    let baseline_frames = mmu::active_allocated_frames();
    for cycle in 0..50 {
        let mut aspace = mmu::UserAddressSpace::new().expect("Address space allocation in stability cycle");
        let test_frame = mmu::allocate_frame().expect("Frame allocation in stability cycle");
        aspace.map_user_page(0x0040_0000, test_frame, true, false).expect("Mapping page in stability cycle");
        assert!(mmu::active_allocated_frames() > baseline_frames);
        assert!(aspace.destroy().is_ok());
        assert_eq!(mmu::active_allocated_frames(), baseline_frames, "Memory leak detected at cycle {}", cycle);
    }
    println!("[TEST] 50-Cycle Memory Stability: Free/used frame count returned to baseline ({}) across 50 cycles without leakage VERIFIED.", baseline_frames);

    // 50-Cycle Real Process Lifecycle Verification
    println!("--- [Testing RISC-V 50-Cycle Real Process Lifecycle] ---");
    static TEST_PROC_RISCV_ELF: [u8; 4096] = {
        let mut b = [0u8; 4096];
        b[0] = 0x7f; b[1] = 0x45; b[2] = 0x4c; b[3] = 0x46;
        b[4] = 0x02; b[5] = 0x01; b[6] = 0x01;
        b[16] = 0x02; b[18] = 0xf3; b[20] = 0x01;
        b[24] = 0x78; b[26] = 0x40; b[32] = 0x40;
        b[52] = 0x40; b[54] = 0x38; b[56] = 0x01; b[58] = 0x40;
        b[64] = 0x01; b[68] = 0x05; b[82] = 0x40; b[90] = 0x40;
        b[97] = 0x10; b[105] = 0x10; b[113] = 0x10;
        // Code at offset 120 (0x78)
        b[120] = 0x93; b[121] = 0x08; b[122] = 0x70; // li a7, 7 (SYS_GET_TASK_ID)
        b[124] = 0x73;                               // ecall
        b[128] = 0x93; b[129] = 0x08; b[130] = 0x20; // li a7, 2 (SYS_EXIT)
        b[132] = 0x13; b[133] = 0x05;               // li a0, 0 (exit code 0)
        b[136] = 0x73;                               // ecall
        b[140] = 0x6f;                               // j .
        b
    };

    let proc_baseline_frames = mmu::active_allocated_frames();
    let proc_baseline_tasks = task::SCHEDULER.lock().tasks.len();
    let kernel_satp = unsafe {
        let val: usize;
        core::arch::asm!("csrr {0}, satp", out(reg) val);
        val
    };
    unsafe { trap::IN_LIFECYCLE_TEST = true; }
    for cycle in 0..50 {
        let loaded = elf::load_elf(&TEST_PROC_RISCV_ELF).expect("Loading test ELF for lifecycle cycle");
        let parent_id = 99;
        let mut caps = capability::CapabilityTable::new();
        let _ = caps.mint(capability::CapabilityType::IpcSend, capability::Rights::INVOKE, None);
        let _ = caps.mint(capability::CapabilityType::IpcReceive, capability::Rights::READ, None);

        let (child_pid, child_satp) = {
            let mut sched = task::SCHEDULER.lock();
            let satp = loaded.address_space.satp;
            let pid = sched.spawn_user_process(parent_id, "test_child", loaded.entry_point, loaded.stack_top, Some(loaded.address_space), caps);
            assert!(pid > 0);
            (pid, satp)
        };

        // Activate child address space
        unsafe {
            mmu::switch_satp(child_satp);
        }
        {
            let mut sched = task::SCHEDULER.lock();
            if let Some(pos) = sched.tasks.iter().position(|t| t.id == child_pid) {
                sched.current_task_idx = pos;
                sched.tasks[pos].state = task::TaskState::Running;
            }
        }

        // Enter user mode (drops from S-mode to U-mode via sret)
        // In U-mode: executes SYS_GET_TASK_ID, then SYS_EXIT(0)
        // SYS_EXIT traps to S-mode, records exit code 0, marks child Terminated, and returns via return_to_kernel_mode()
        unsafe {
            trap::enter_user_mode_with_return(loaded.entry_point, loaded.stack_top, trap::kernel_stack_top());
        }

        // Switch back to kernel page table and restore kernel scheduler index before reaping child
        unsafe {
            mmu::switch_satp(kernel_satp);
        }
        {
            let mut sched = task::SCHEDULER.lock();
            sched.current_task_idx = sched.tasks.len();
        }

        assert_eq!(task::reap_task_locksafe(888, false, child_pid), Err(-13), "Non-child reap without supervisor rights must fail");
        let reaped_code = task::reap_task_locksafe(parent_id, false, child_pid).expect("Parent reap of terminated child must succeed");
        assert_eq!(reaped_code, 0);
        assert!(task::reap_task_locksafe(parent_id, false, child_pid).is_err(), "Double reap must fail");

        assert_eq!(mmu::active_allocated_frames(), proc_baseline_frames, "Process frame leak at cycle {}", cycle);
        assert_eq!(task::SCHEDULER.lock().tasks.len(), proc_baseline_tasks, "Process task leak at cycle {}", cycle);
    }
    unsafe { trap::IN_LIFECYCLE_TEST = false; }
    println!("[TEST] 50-Cycle Real Process Lifecycle: Spawn, execute, parent waitpid & zero frame/task leakage VERIFIED.");

    // Package launch integration (Step 5 of the cross-arch parity plan): an
    // Active registry record is the launch authority. Stage a candidate with a
    // real RISC-V ELF payload, install it through the real capability-41
    // lifecycle, launch it, observe the spawn, prove uninstall is refused
    // EBUSY while the task is live, drive the payload through U-mode (the
    // 50-cycle discipline above), reap with zero residue, and leave the device
    // exactly as found. Runs here — after MMU/U-mode and the trap vectors are
    // live — because it drives a task through U-mode like the 50-cycle test
    // above does (the AArch64 port places its launch self-test at the same
    // point in the boot sequence).
    package::launch::boot_selftest();

    // Process Safety Invariants & Allocator Exhaustion/Rollback
    {
        // Quota exhaustion
        let mut sched = task::SCHEDULER.lock();
        let orig_len = sched.tasks.len();
        while sched.tasks.len() < task::MAX_TASKS {
            let pid = sched.allocate_pid().expect("allocate_pid");
            let _ = sched.add_task(task::TaskId(pid as usize), 0, 0x1000, 0x2000, 0x3000);
        }
        let excess_pid = sched.spawn_user_process(1, "overflow", 0x1000, 0x2000, None, capability::CapabilityTable::new());
        assert_eq!(excess_pid, 0, "Spawn beyond MAX_TASKS must return 0");
        while sched.tasks.len() > orig_len {
            if let Some(popped) = sched.tasks.pop() {
                ipc::IPC_ROUTER.lock().unregister_task(popped.id);
            }
        }
        drop(sched);

        // Active process reap denial (-EBUSY)
        let mut sched = task::SCHEDULER.lock();
        let active_pid = sched.spawn_user_process(99, "active_proc", 0x1000, 0x2000, None, capability::CapabilityTable::new());
        if let Some(t) = sched.tasks.iter_mut().find(|t| t.id == active_pid) {
            t.state = task::TaskState::Running;
        }
        let reap_active_res = sched.reap_task(99, false, active_pid);
        assert!(reap_active_res == Err(-16) || reap_active_res == Err(-30), "Reaping non-terminated/running task must be rejected (-EBUSY or -30)");
        if let Some(t) = sched.tasks.iter_mut().find(|t| t.id == active_pid) {
            t.state = task::TaskState::Terminated;
        }
        sched.current_task_idx = sched.tasks.len();
        assert!(sched.reap_task(99, false, active_pid).is_ok());
        drop(sched);

        // Partial multi-segment ELF load rollback & malformed ELF validation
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
        let mut unaligned_elf = TEST_PROC_RISCV_ELF;
        write_u64(&mut unaligned_elf, 24, 0x40_0079);
        assert!(elf::load_elf(&unaligned_elf).is_err(), "Odd RISC-V e_entry must fail");

        // 2) Overflowing p_filesz
        let mut oob_elf = TEST_PROC_RISCV_ELF;
        write_u64(&mut oob_elf, 96, u64::MAX - 16);
        assert!(elf::load_elf(&oob_elf).is_err(), "Overflowing p_filesz must fail");

        // 3) Multi-segment rollback: seg0 maps 0x40_0000 + page tables; seg1 violates W^X
        let mut partial_elf = TEST_PROC_RISCV_ELF;
        write_u16(&mut partial_elf, 56, 2); // e_phnum = 2
        write_u64(&mut partial_elf, 24, 0x40_0100);
        write_u32(&mut partial_elf, 120, 1); // PT_LOAD
        write_u32(&mut partial_elf, 124, 3); // PF_W | PF_X (2 | 1)
        write_u64(&mut partial_elf, 128, 0);
        write_u64(&mut partial_elf, 136, 0x41_0000);
        write_u64(&mut partial_elf, 144, 0x41_0000);
        write_u64(&mut partial_elf, 152, 0x1000);
        write_u64(&mut partial_elf, 160, 0x1000);
        write_u64(&mut partial_elf, 168, 0x1000);
        assert!(elf::load_elf(&partial_elf).is_err(), "W^X second segment must fail");

        // 4) Overlapping 4 KiB page segments (disjoint VAs in same 4 KiB page)
        let mut overlap_elf = partial_elf;
        write_u64(&mut overlap_elf, 96, 0x200);       // Phdr0 p_filesz = 0x200
        write_u64(&mut overlap_elf, 104, 0x200);      // Phdr0 p_memsz  = 0x200
        write_u32(&mut overlap_elf, 124, 4);          // PF_R
        write_u64(&mut overlap_elf, 128, 0x800);      // p_offset aligned with p_vaddr mod 4KiB
        write_u64(&mut overlap_elf, 136, 0x40_0800);
        write_u64(&mut overlap_elf, 144, 0x40_0800);
        write_u64(&mut overlap_elf, 152, 0x100);
        write_u64(&mut overlap_elf, 160, 0x100);
        assert!(elf::load_elf(&overlap_elf).is_err(), "Overlapping 4 KiB page segments must fail");

        assert_eq!(mmu::active_allocated_frames(), baseline, "ELF load failure must roll back all frames");
    }
    println!("[TEST] Process Safety Invariants: Quota exhaustion, active reap rejection & ELF rollback VERIFIED.");
    println!("[TEST] Multi-segment ELF rollback & 4 KiB overlap rejection VERIFIED.");

    // Real U-Mode Syscall ABI, Capability Denial, IPC Meta, ServiceQuery & Page Fault Recovery
    {
        let baseline = mmu::active_allocated_frames();
        let rv_li = |rd: u32, imm: i32| -> u32 {
            (((imm as u32) & 0xFFF) << 20) | (rd << 7) | 0x13
        };
        let rv_bne = |rs1: u32, rs2: u32, off: isize| -> u32 {
            let u = off as u32;
            (((u >> 12) & 1) << 31)
                | (((u >> 5) & 0x3F) << 25)
                | (rs2 << 20)
                | (rs1 << 15)
                | (1 << 12)
                | (((u >> 1) & 0xF) << 8)
                | (((u >> 11) & 1) << 7)
                | 0x63
        };
        let rv_j = |off: isize| -> u32 {
            let u = off as u32;
            (((u >> 20) & 1) << 31)
                | (((u >> 1) & 0x3FF) << 21)
                | (((u >> 11) & 1) << 20)
                | (((u >> 12) & 0xFF) << 12)
                | 0x6F
        };
        let emit_u32_vec = |b: &mut [u8], start: usize, words: &[u32]| {
            for (idx, w) in words.iter().enumerate() {
                let off = start + idx * 4;
                b[off..off + 4].copy_from_slice(&w.to_le_bytes());
            }
        };

        let mut syscall_elf = TEST_PROC_RISCV_ELF;
        syscall_elf[24..32].copy_from_slice(&0x40_0100u64.to_le_bytes());

        // Fixed fail stubs at offset 0x400: 8 bytes each: li a0, (11+i); j 0x480
        let mut fail_stubs = [0u32; 24];
        for i in 0..12usize {
            let pc = 0x400 + i * 8;
            fail_stubs[i * 2] = rv_li(10, 11 + i as i32);
            fail_stubs[i * 2 + 1] = rv_j(0x480 - (pc as isize + 4));
        }
        emit_u32_vec(&mut syscall_elf, 0x400, &fail_stubs);
        emit_u32_vec(&mut syscall_elf, 0x480, &[
            rv_li(17, 2), // SYS_EXIT
            0x0000_0073,  // ecall
            rv_j(0),      // j .
        ]);

        let bne_fail = |pc_byte: usize, rs1: u32, rs2: u32, fail_idx: usize| -> u32 {
            let target = 0x400 + fail_idx * 8;
            rv_bne(rs1, rs2, target as isize - pc_byte as isize)
        };

        let mut insns = [0u32; 72];
        let mut n = 0usize;
        let pc = |idx: usize| 0x100 + idx * 4;

        // addi sp, sp, -64
        insns[n] = 0xFC01_0113; n += 1;
        // 1) Unknown syscall (999) == -38 (fail 0)
        insns[n] = rv_li(17, 999); n += 1;
        insns[n] = 0x0000_0073; n += 1;
        insns[n] = rv_li(5, -38); n += 1;
        insns[n] = bne_fail(pc(n), 10, 5, 0); n += 1;
        // 2) SYS_SURFACE_CREATE (69) without DisplayServer cap == -13 (fail 1)
        insns[n] = rv_li(17, 69); n += 1;
        insns[n] = rv_li(10, 100); n += 1;
        insns[n] = rv_li(11, 100); n += 1;
        insns[n] = 0x0000_0073; n += 1;
        insns[n] = rv_li(5, -13); n += 1;
        insns[n] = bne_fail(pc(n), 10, 5, 1); n += 1;
        // 3) SYS_SERVICE_QUERY (102, id=1, a1=sp, a2=12) == 12 & rec[0]==1 (fails 2,3)
        insns[n] = rv_li(17, 102); n += 1;
        insns[n] = rv_li(10, 1); n += 1;
        insns[n] = 0x0001_0593; n += 1; // addi a1, sp, 0
        insns[n] = rv_li(12, 12); n += 1;
        insns[n] = 0x0000_0073; n += 1;
        insns[n] = rv_li(5, 12); n += 1;
        insns[n] = bne_fail(pc(n), 10, 5, 2); n += 1;
        insns[n] = 0x0001_4503; n += 1; // lbu a0, 0(sp)
        insns[n] = rv_li(5, 1); n += 1;
        insns[n] = bne_fail(pc(n), 10, 5, 3); n += 1;
        // 4) SYS_IPC_RECV (6, a0=0, a1=0x10000 unmapped, a2=16) == -14 (fail 4)
        insns[n] = rv_li(17, 6); n += 1;
        insns[n] = rv_li(10, 0); n += 1;
        insns[n] = 0x0001_05B7; n += 1; // lui a1, 0x10 (0x10000)
        insns[n] = rv_li(12, 16); n += 1;
        insns[n] = 0x0000_0073; n += 1;
        insns[n] = rv_li(5, -14); n += 1;
        insns[n] = bne_fail(pc(n), 10, 5, 4); n += 1;
        // 5) SYS_GET_TASK_ID -> s1 (x9), SYS_IPC_SEND -> SYS_IPC_RECV_META (a0=0)
        insns[n] = rv_li(17, 7); n += 1;
        insns[n] = 0x0000_0073; n += 1;
        insns[n] = 0x0005_0493; n += 1; // mv s1, a0
        insns[n] = rv_li(11, 42); n += 1;
        insns[n] = 0x00B1_2423; n += 1; // sw a1, 8(sp)
        insns[n] = rv_li(17, 5); n += 1;  // SYS_IPC_SEND
        insns[n] = 0x0004_8513; n += 1; // mv a0, s1
        insns[n] = rv_li(11, 9); n += 1;  // msg_type=9
        insns[n] = 0x0081_0613; n += 1; // addi a2, sp, 8
        insns[n] = rv_li(13, 4); n += 1;  // a3=4
        insns[n] = 0x0000_0073; n += 1;
        insns[n] = rv_li(5, 4); n += 1;
        insns[n] = bne_fail(pc(n), 10, 5, 5); n += 1;
        insns[n] = rv_li(17, 103); n += 1; // SYS_IPC_RECV_META
        insns[n] = rv_li(10, 0); n += 1;   // RESERVED_CAP_SLOT
        insns[n] = 0x0101_0593; n += 1;    // addi a1, sp, 16
        insns[n] = rv_li(12, 16); n += 1;
        insns[n] = 0x0201_0693; n += 1;    // addi a3, sp, 32 (sender u64)
        insns[n] = 0x0281_0713; n += 1;    // addi a4, sp, 40 (type u32)
        insns[n] = 0x0000_0073; n += 1;
        insns[n] = rv_li(5, 4); n += 1;
        insns[n] = bne_fail(pc(n), 10, 5, 6); n += 1;
        insns[n] = 0x0101_4503; n += 1;    // lbu a0, 16(sp)
        insns[n] = rv_li(5, 42); n += 1;
        insns[n] = bne_fail(pc(n), 10, 5, 7); n += 1;
        insns[n] = 0x0201_3503; n += 1;    // ld a0, 32(sp)
        insns[n] = bne_fail(pc(n), 10, 9, 8); n += 1;
        insns[n] = 0x0281_2503; n += 1;    // lw a0, 40(sp)
        insns[n] = rv_li(5, 9); n += 1;
        insns[n] = bne_fail(pc(n), 10, 5, 9); n += 1;
        // All passed -> SYS_EXIT(0)
        insns[n] = rv_li(10, 0); n += 1;
        insns[n] = rv_li(17, 2); n += 1;
        insns[n] = 0x0000_0073; n += 1;
        insns[n] = rv_j(0); n += 1;
        emit_u32_vec(&mut syscall_elf, 0x100, &insns[..n]);

        let loaded = elf::load_elf(&syscall_elf).expect("Load RISC-V U-mode syscall ELF");
        let mut caps = capability::CapabilityTable::new();
        let _ = caps.mint(capability::CapabilityType::IpcSend, capability::Rights::INVOKE, None);
        let _ = caps.mint(capability::CapabilityType::IpcReceive, capability::Rights::READ, None);
        let (pid_ok, satp_ok) = {
            let mut sched = task::SCHEDULER.lock();
            let s = loaded.address_space.satp;
            let pid = sched.spawn_user_process(99, "rv_umode_verify", loaded.entry_point, loaded.stack_top, Some(loaded.address_space), caps);
            if let Some(pos) = sched.tasks.iter().position(|t| t.id == pid) {
                sched.current_task_idx = pos;
                sched.tasks[pos].state = task::TaskState::Running;
            }
            (pid, s)
        };
        unsafe {
            trap::IN_LIFECYCLE_TEST = true;
            mmu::switch_satp(satp_ok);
            trap::enter_user_mode_with_return(loaded.entry_point, loaded.stack_top, trap::kernel_stack_top());
            mmu::switch_satp(kernel_satp);
        }
        {
            let mut sched = task::SCHEDULER.lock();
            sched.current_task_idx = sched.tasks.len();
        }
        assert_eq!(task::reap_task_locksafe(99, false, pid_ok), Ok(0), "RISC-V U-mode syscall/IPC/capability checks must exit(0)");

        // U-mode unmapped load page fault containment
        let mut fault_elf = TEST_PROC_RISCV_ELF;
        emit_u32_vec(&mut fault_elf, 120, &[
            0x0001_0537, // lui a0, 0x10 (unmapped VA 0x10000)
            0x0005_3583, // ld a1, 0(a0) -> Load Page Fault (13)
            rv_li(17, 2),
            rv_li(10, 0),
            0x0000_0073,
            rv_j(0),
        ]);
        let loaded_f = elf::load_elf(&fault_elf).expect("Load RISC-V U-mode fault ELF");
        let (pid_f, satp_f) = {
            let mut sched = task::SCHEDULER.lock();
            let s = loaded_f.address_space.satp;
            let pid = sched.spawn_user_process(99, "rv_umode_fault", loaded_f.entry_point, loaded_f.stack_top, Some(loaded_f.address_space), capability::CapabilityTable::new());
            if let Some(pos) = sched.tasks.iter().position(|t| t.id == pid) {
                sched.current_task_idx = pos;
                sched.tasks[pos].state = task::TaskState::Running;
            }
            (pid, s)
        };
        trap::LAST_USER_FAULT_CODE.store(0, core::sync::atomic::Ordering::Release);
        unsafe {
            mmu::switch_satp(satp_f);
            trap::enter_user_mode_with_return(loaded_f.entry_point, loaded_f.stack_top, trap::kernel_stack_top());
            mmu::switch_satp(kernel_satp);
            trap::IN_LIFECYCLE_TEST = false;
        }
        {
            let mut sched = task::SCHEDULER.lock();
            sched.current_task_idx = sched.tasks.len();
        }
        assert_eq!(trap::LAST_USER_FAULT_CODE.load(core::sync::atomic::Ordering::Acquire), -11);
        assert!(task::reap_task_locksafe(99, false, pid_f).is_ok());
        assert_eq!(mmu::active_allocated_frames(), baseline, "RISC-V U-mode syscall & fault verification must leak zero frames");
        println!("[TEST] RISC-V U-Mode Syscall ABI (IPC Meta, ServiceQuery, EACCES, EFAULT & Page Fault Containment) VERIFIED.");
    }

    // Physical Frame Ownership & Reference Counting
    {
        println!("--- [Testing RISC-V Physical Frame Ownership & Shared Mappings] ---");
        let baseline = mmu::active_allocated_frames();
        let frame1 = mmu::allocate_frame().expect("Frame alloc");
        let mut aspace_a = mmu::UserAddressSpace::new().expect("Aspace A");
        let mut aspace_b = mmu::UserAddressSpace::new().expect("Aspace B");

        // Atomic lifecycle & race tests:
        assert_eq!(aspace_a.is_closing(), false);
        assert_eq!(aspace_a.try_activate(), Ok(()));
        assert!(aspace_a.is_active_on_any_hart());
        aspace_a.deactivate();
        assert_eq!(aspace_a.is_active_on_any_hart(), false);

        // Private mapping
        assert_eq!(aspace_a.map_private_frame(0x0040_0000, frame1, true, false), Ok(()));
        assert_eq!(mmu::frame_ownership(frame1), Some(mmu::FrameOwnership::PrivateOwned));
        // Private frame already mapped must be rejected if remapped
        assert!(aspace_b.map_private_frame(0x0040_0000, frame1, true, false).is_err(), "Private frame already mapped must be rejected");

        // Shared mapping: frame2 mapped into A (refcount 1), then into B (refcount 2)
        let frame2 = mmu::allocate_frame_with_ownership(mmu::FrameOwnership::Shared).expect("Frame alloc");
        assert_eq!(aspace_a.map_shared_frame(0x0050_0000, frame2, false, false), Ok(()));
        assert_eq!(aspace_b.map_shared_frame(0x0050_0000, frame2, false, false), Ok(()));
        assert_eq!(mmu::frame_ownership(frame2), Some(mmu::FrameOwnership::Shared));
        assert_eq!(mmu::frame_refcount(frame2), 2);

        // Borrowed mapping: registered physical buffer in PCIe aperture
        assert_eq!(aspace_a.map_borrowed_frame(0x0060_0000, 0x6000_0000, true, false), Ok(()));

        // Rejection of invalid unregistered MMIO address
        assert!(aspace_a.map_borrowed_frame(0x0070_0000, 0x0005_0000, true, false).is_err(), "Unregistered MMIO address must be rejected");

        // Destroy Aspace A: private frame1 freed, shared frame2 retained (refcount 1), borrowed not freed
        assert!(aspace_a.destroy().is_ok());
        assert_eq!(mmu::frame_ownership(frame2), Some(mmu::FrameOwnership::Shared));
        assert_eq!(mmu::frame_refcount(frame2), 1);
        // Activation after close/destroy must be rejected
        assert_eq!(aspace_a.try_activate(), Err(mmu::ActivationError::ClosingOrDestroyed));

        // Destroy Aspace B: shared frame2 drops to 0 and is freed
        assert!(aspace_b.destroy().is_ok());

        assert_eq!(mmu::active_allocated_frames(), baseline, "All owned frames must return to baseline");

        // Quarantine metadata & diagnostic tracking verification
        let q_before = mmu::quarantined_frame_count();
        mmu::quarantine_frame_with_meta(0x1234_0000, mmu::FrameOwnership::PrivateOwned, "test quarantine metadata");
        assert_eq!(mmu::quarantined_frame_count(), q_before + 1);
        {
            let q_lock = mmu::QUARANTINED_FRAMES.lock();
            let entry = q_lock.last().unwrap();
            assert_eq!(entry.paddr, 0x1234_0000);
            assert_eq!(entry.ownership, mmu::FrameOwnership::PrivateOwned);
            assert_eq!(entry.reason, "test quarantine metadata");
        }

        println!("[TEST] Frame Ownership & Shared Mappings: Private/Shared/Borrowed lifecycle & Quarantine Metadata VERIFIED.");
    }

    // MMU Ownership Reclamation Errors & Quarantine Verification
    mmu::test_mmu_ownership_reclamation_errors();

    // Anonymous Heap Region (mem_map backing) Verification
    mmu::test_anonymous_heap_region();

    // Service Supervisor Lifecycle & Recovery Verification
    services::test_service_supervisor_lifecycle_hardening();
    let test_svc_id = 3; // storaged
    let orig_pid = services::start(test_svc_id).expect("Service start failed in heartbeat test");
    assert!(orig_pid > 0);
    let cur_gen = services::service_generation(test_svc_id).expect("valid service generation");
    assert_eq!(services::start(test_svc_id), Err(()), "Duplicate start of running service must be rejected");
    assert_eq!(services::heartbeat(9999, cur_gen), Err(()), "Heartbeat with spoofed PID must be rejected");
    assert_eq!(services::heartbeat(orig_pid, cur_gen), Ok(()), "Heartbeat with owning PID and valid generation must be accepted");
    assert_eq!(services::heartbeat(orig_pid, 0), Err(()), "Heartbeat with unvalidated/zero generation must be rejected");
    assert_eq!(services::heartbeat(orig_pid, cur_gen.wrapping_add(999)), Err(()), "Heartbeat with stale generation must be rejected");
    assert_eq!(services::stop(test_svc_id), Ok(()), "Service clean-up stop must succeed");
    {
        let mut sched = task::SCHEDULER.lock();
        sched.tasks.clear();
        sched.next_pid = 1;
    }
    println!("[TEST] Service Supervisor Lifecycle: Stopped -> Running -> Heartbeat -> Crashed -> Recover(Restarting -> Running) -> Stopped VERIFIED.");

    println!("[BOOT] InterOS RISC-V SBI console/trap interface initialized.");
    println!("[BOOT] Microkernel S-mode initialized.");
    println!("[BOOT] RISC-V userspace smoke image is the current architecture validation target.");
    println!("[BOOT] System state: U-mode isolation smoke path ready; runtime validation remains required.");
    println!("------------------------------------------------------------");

    // 5. Deploy and Launch Real RISC-V U-Mode Userspace Process
    println!("--- [Launching RISC-V U-Mode Primordial Init Process] ---");

    // Assemble native RISC-V U-mode machine code payload:
    // 1. SYS_GET_TASK_ID (li a7, 7; ecall)
    // 2. SYS_LOG (li a7, 3; li a0, 0; lui a1, 0x40000; addi a1, a1, 0x30; li a2, 38; ecall)
    // 3. SYS_EXIT (li a7, 2; li a0, 0; ecall)
    // 4. loop
    let mut payload = [0u8; 128];
    let msg = b"Hello from InterOS RISC-V Userspace!\n";
    let code_words: [u32; 12] = [
        0x00700893, // li a7, 7 (SYS_GET_TASK_ID)
        0x00000073, // ecall
        0x00300893, // li a7, 3 (SYS_LOG)
        0x00000513, // li a0, 0 (cap_slot 0)
        0x400005b7, // lui a1, 0x40000 (base 0x4000_0000)
        0x03058593, // addi a1, a1, 0x30 (ptr 0x4000_0030)
        (msg.len() as u32) << 20 | (0 << 15) | (0 << 12) | (12 << 7) | 0x13, // li a2, msg_len
        0x00000073, // ecall
        0x00200893, // li a7, 2 (SYS_EXIT)
        0x00000513, // li a0, 0 (exit_code 0)
        0x00000073, // ecall
        0x0000006f, // j .
    ];

    for (i, word) in code_words.iter().enumerate() {
        let bytes = word.to_le_bytes();
        payload[i * 4..(i + 1) * 4].copy_from_slice(&bytes);
    }

    payload[48..48 + msg.len()].copy_from_slice(msg);

    unsafe {
        mmu::load_user_code(&payload);
    }

    let satp = unsafe {
        let value: usize;
        core::arch::asm!("csrr {0}, satp", out(reg) value);
        value
    };
    let registered = task::SCHEDULER.lock().add_task(
        task::TaskId(1),
        satp,
        mmu::USER_CODE_VADDR,
        mmu::USER_STACK_TOP,
        trap::kernel_stack_top(),
    );
    if registered {
        task::SCHEDULER.lock().current_task_idx = 0;
    }
    assert!(registered, "RISC-V primordial userspace task must register with scheduler");

    println!("[INIT] Loaded native U-mode payload at VA 0x{:08x} (W^X RX code segment).", mmu::USER_CODE_VADDR);
    println!("[INIT] Initialized U-mode stack at VA 0x{:08x} (W^X RW stack segment).", mmu::USER_STACK_TOP);

    // Unmask the supervisor external interrupt class only now that every boot
    // self-test has run with `sie` clear (the documented boot posture). WHY
    // this is safe to unmask: the only external source armed is the UART0
    // line-status source registered in 2b-3, its PLIC base is bound (so the
    // dispatch path never falls back to the DTB mutex in trap context), and
    // its handler takes no locks, allocates nothing, and prints nothing.
    // WHY delivery is not instantaneous: a trap is taken only while
    // `sstatus.SIE` is set -- the parked-task `wfi` loop and trap-return
    // windows -- the same granularity the supervisor timer already has.
    unsafe {
        trap::enable_external_interrupts();
    }
    println!("[BOOT] sie.SEIE unmasked: UART0 line-status interrupt deliverable at the next SIE window (self-tests ran fully masked).");

    println!("[INIT] Dropping CPU execution privilege from S-mode to U-mode via sret...");

    unsafe {
        trap::enter_user_mode(mmu::USER_CODE_VADDR, mmu::USER_STACK_TOP, trap::kernel_stack_top());
    }
}

static PANICKING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    if !PANICKING.swap(true, core::sync::atomic::Ordering::SeqCst) {
        println!("\n[KERNEL PANIC] RISC-V 64 Kernel halted: {}", info);
    }
    sbi::shutdown();
}

/// Explicit out-of-memory policy for the RISC-V kernel heap.
///
/// WHY: allocator.rs defines a LockedHeap over a static 64 MiB region with no
/// #[alloc_error_handler], so a NON-stack allocation failure would hit Rust's
/// default handler instead of this platform's clean SBI shutdown. Task-stack
/// allocation is already fallible (task::alloc_task_stack -> None -> spawn
/// refused). Mirrors x86 (kernel/src/lib.rs:99-112) and the aarch64 handler:
/// one bounded panic-safe line (println! via SbiConsole does not allocate),
/// then shutdown. NOT device-exercised; compile-verified on
/// riscv64gc-unknown-none-elf.
#[cfg(all(not(test), target_os = "none", target_arch = "riscv64"))]
#[alloc_error_handler]
fn interos_alloc_error(layout: core::alloc::Layout) -> ! {
    println!(
        "\n[OOM] RISC-V kernel heap allocation failed: size={} align={}",
        layout.size(),
        layout.align()
    );
    sbi::shutdown();
}
