// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! RISC-V 64 Trap & Exception Management
//!
//! Handles synchronous exceptions (ecall, page faults, illegal instructions)
//! and asynchronous hardware interrupts with per-task kernel stacks.

use core::arch::{asm, naked_asm};
use crate::println;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct TrapFrame {
    pub regs: [usize; 32], // x0..x31: ra(x1), sp(x2), gp(x3), tp(x4), t0-t2(x5-x7), s0-s1(x8-x9), a0-a7(x10-x17), s2-s11(x18-x27), t3-t6(x28-x31)
    pub sstatus: usize,
    pub sepc: usize,
    pub scause: usize,
    pub stval: usize,
}

/// Size of the shared trap kernel stack. Named so [`kernel_stack_top`] and
/// the array cannot drift apart.
///
/// WHY 64 KiB and not the original 16 KiB: boot-spawned tasks (PID1 and the
/// boot-time services) trap onto this one stack -- entry into U-mode arms
/// `sscratch` with this top -- and the console's package-install verbs run the
/// full install transaction in whatever polling task's syscall context picks
/// the line up: parse, classical Ed25519 verify, registry stage, journal
/// commit, blob put. That chain does not fit a 16 KiB budget: with the old
/// size, a console install on a first boot deterministically killed the guest
/// seconds later (an S-mode instruction page fault at a garbage address,
/// scause 12 with sepc == stval == the garbage, then the kernel panic and the
/// SBI shutdown that exits QEMU), and raising this stack to 64 KiB removed
/// that death. The objects directly below this stack's base in .bss are
/// `KERNEL_SAVED_CTX` (a saved `ra`/`sp`) and the PLIC `IRQ_HANDLERS` table,
/// so an overflow here lands on saved control data; the same overflow on a
/// spawned task's per-task stack lands on adjacent heap instead and was
/// caught red-handed corrupting a live `RiscvContext` slot (see
/// `task::STACK_SIZE`, which carries the same budget for the same reason).
/// The boot self-test runs the SAME transaction chain on the 64 KiB boot
/// stack every boot without incident, so this stack now carries the same
/// budget as the proven boot stack. The .bss growth is 48 KiB out of 1 GiB.
const TRAP_KERNEL_STACK_SIZE: usize = 65536;

// Global kernel stack for trap handling if task stack is unavailable.
// Must be word-aligned: fat pointers formed on this stack (e.g. the `&[fmt::rt::Argument]`
// slice a `println!` builds in a trap handler) must never be odd, or `core::fmt`'s
// tagged-pointer encoding reads the pointer as a literal length and floods the console.
#[repr(C, align(16))]
struct TrapKernelStack([u8; TRAP_KERNEL_STACK_SIZE]);
static mut TRAP_KERNEL_STACK: TrapKernelStack = TrapKernelStack([0; TRAP_KERNEL_STACK_SIZE]);

/// The (base, top) address range of the shared trap kernel stack. Boot-spawned
/// tasks (PID1 and the boot-time services) execute their U-mode traps on this
/// one stack; `task::task_stack_bounds` attributes trap-entry guard checks to
/// it for those tasks.
pub fn trap_stack_bounds() -> (usize, usize) {
    let base = (&raw const TRAP_KERNEL_STACK) as usize;
    (base, base + TRAP_KERNEL_STACK_SIZE)
}

/// Initializes RISC-V trap vectors by setting `stvec` and clearing `sscratch`.
/// `sscratch == 0` indicates S-mode execution; non-zero holds the active U-mode task kernel stack.
pub unsafe fn init_traps() {
    // Canary at the overflow end of the shared trap stack: SP grows down
    // toward this word, so a trap-chain overflow writes through it before
    // (or exactly when) it runs past the stack base into the .bss objects
    // below (`KERNEL_SAVED_CTX`, the PLIC `IRQ_HANDLERS` table). Every
    // trap-entry guard check (`task::stack_guard_on_trap_entry`) reads it.
    let trap_base = (&raw const TRAP_KERNEL_STACK) as usize;
    (trap_base as *mut u64).write_unaligned(crate::task::STACK_CANARY);

    let trap_handler_addr = trap_entry as *const () as usize;
    let initial_sscratch: usize = 0;
    asm!(
        "csrw stvec, {0}",
        "csrw sscratch, {1}",
        // Clear SUM. Firmware leaves supervisor user-memory access enabled, which
        // would let S-mode reach user pages regardless of the permissions encoded
        // in the page tables. It is re-enabled only around an explicit copy.
        "csrrc zero, sstatus, {2}",
        in(reg) trap_handler_addr,
        in(reg) initial_sscratch,
        in(reg) crate::mmu::SSTATUS_SUM,
        options(nostack)
    );
}

/// Reads `sstatus` so the caller can verify the supervisor isolation posture.
pub fn read_sstatus() -> usize {
    let value: usize;
    unsafe {
        asm!("csrr {0}, sstatus", out(reg) value);
    }
    value
}

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Number of supervisor timer ticks delivered since boot.
static TIMER_TICKS: AtomicU64 = AtomicU64::new(0);
/// When true the supervisor-timer handler yields to the scheduler (preemptive
/// mode). Off by default so the cooperative boot/scheduler path is preserved.
static PREEMPTIVE: AtomicBool = AtomicBool::new(false);
/// `rdtime` counts between supervisor timer interrupts.
pub const TIMER_INTERVAL: u64 = 100_000;

/// Reads the `time` CSR (`rdtime`). Requires `mcounteren.TM`, which firmware
/// (OpenSBI) sets for S-mode.
pub fn read_time() -> u64 {
    let t: u64;
    unsafe {
        asm!("rdtime {0}", out(reg) t, options(nomem, nostack, preserves_flags));
    }
    t
}

/// Arms the supervisor timer to fire at the absolute `time` deadline.
pub fn arm_timer_abs(deadline: u64) {
    let _ = crate::sbi::set_timer(deadline);
}

/// Arms the supervisor timer to fire `TIMER_INTERVAL` rdtime counts from now.
pub fn arm_timer_from_now() {
    arm_timer_abs(read_time().saturating_add(TIMER_INTERVAL));
}

/// Enables the supervisor timer interrupt source (`sie.STIE`).
///
/// Not invoked during the boot self-tests, so the cooperative path and the
/// deterministic trap sequence are preserved; preemptive scheduling is opt-in.
///
/// # Safety
/// Caller must have a live PLIC/timer and a scheduler ready for reentrancy.
pub unsafe fn enable_timer_interrupts() {
    asm!("csrs sie, {0}", in(reg) (1usize << 5), options(nomem, nostack, preserves_flags));
}

/// Disables the supervisor timer interrupt source (`sie.STIE`).
///
/// # Safety
/// Safe on any hart; masks further supervisor timer traps.
pub unsafe fn disable_timer_interrupts() {
    asm!("csrc sie, {0}", in(reg) (1usize << 5), options(nomem, nostack, preserves_flags));
}

/// Enables the supervisor external interrupt source (`sie.SEIE`).
///
/// WHY this is a separate opt-in from [`enable_timer_interrupts`]: the boot
/// self-tests run with `sie` clear (the documented boot posture in `main`),
/// and unmasking the external class is a separate decision -- it exposes
/// exactly the sources drivers have armed in the PLIC registry and nothing
/// else. The one source armed at boot is the UART0 line-status interrupt,
/// whose handler is trap-safe by construction (one volatile register read
/// plus atomic stores; no locks, no allocation, no console output).
///
/// A trap is still taken only while `sstatus.SIE` is set -- the parked-task
/// `wfi` loop and the trap-return windows -- so delivery granularity matches
/// the timer path and nothing here perturbs the cooperative path.
///
/// # Safety
/// Caller must have registered every external handler it expects to run; a
/// source with no handler is claimed, counted, and completed unserviced.
pub unsafe fn enable_external_interrupts() {
    asm!("csrs sie, {0}", in(reg) (1usize << 9), options(nomem, nostack, preserves_flags));
}

/// Enables or disables preemptive scheduling from the timer handler.
pub fn set_preemptive_scheduling(enabled: bool) {
    PREEMPTIVE.store(enabled, Ordering::SeqCst);
}

/// Supervisor timer interrupt body: count the tick, re-arm the timer, and (only
/// when preemption is enabled) yield to the scheduler. Keeping the yield gated
/// preserves the cooperative scheduling path.
fn timer_tick() {
    TIMER_TICKS.fetch_add(1, Ordering::SeqCst);
    arm_timer_from_now();
    if PREEMPTIVE.load(Ordering::SeqCst) {
        crate::task::try_yield_from_irq();
    }
}

/// Total supervisor timer ticks delivered since boot.
pub fn timer_ticks() -> u64 {
    TIMER_TICKS.load(Ordering::SeqCst)
}

#[unsafe(naked)]
#[no_mangle]
pub unsafe extern "C" fn trap_entry() -> ! {
    naked_asm!(
        // 1. Distinguish U-mode (sscratch == kstack_top != 0) from S-mode (sscratch == 0)
        "csrrw sp, sscratch, sp",
        "bnez sp, 1f",
        // Trap originated in S-mode: sscratch holds interrupted kernel sp, sp is 0.
        "csrrw sp, sscratch, zero",
        "addi sp, sp, -288",
        "sd x1,  8*1(sp)",
        "sd t0,  8*5(sp)",
        "addi t0, sp, 288",
        "sd t0,  8*2(sp)",
        "j 2f",
        // Trap originated in U-mode: sp holds kstack_top, sscratch holds user sp.
        // Zero sscratch immediately so any nested S-mode trap detects S-mode.
        "1:",
        "addi sp, sp, -288",
        "sd x1,  8*1(sp)",
        "sd t0,  8*5(sp)",
        "csrrw t0, sscratch, zero",
        "sd t0,  8*2(sp)",
        "2:",
        "sd x3,  8*3(sp)",
        "sd x4,  8*4(sp)",
        "sd x6,  8*6(sp)",
        "sd x7,  8*7(sp)",
        "sd x8,  8*8(sp)",
        "sd x9,  8*9(sp)",
        "sd x10, 8*10(sp)",
        "sd x11, 8*11(sp)",
        "sd x12, 8*12(sp)",
        "sd x13, 8*13(sp)",
        "sd x14, 8*14(sp)",
        "sd x15, 8*15(sp)",
        "sd x16, 8*16(sp)",
        "sd x17, 8*17(sp)",
        "sd x18, 8*18(sp)",
        "sd x19, 8*19(sp)",
        "sd x20, 8*20(sp)",
        "sd x21, 8*21(sp)",
        "sd x22, 8*22(sp)",
        "sd x23, 8*23(sp)",
        "sd x24, 8*24(sp)",
        "sd x25, 8*25(sp)",
        "sd x26, 8*26(sp)",
        "sd x27, 8*27(sp)",
        "sd x28, 8*28(sp)",
        "sd x29, 8*29(sp)",
        "sd x30, 8*30(sp)",
        "sd x31, 8*31(sp)",

        // 4. Save CSRs
        "csrr t1, sstatus",
        "csrr t2, sepc",
        "csrr t3, scause",
        "csrr t4, stval",
        "sd t1, 8*32(sp)",
        "sd t2, 8*33(sp)",
        "sd t3, 8*34(sp)",
        "sd t4, 8*35(sp)",

        // 5. Call Rust trap handler: a0 = &mut TrapFrame
        "mv a0, sp",
        "call trap_handler",

        // 6. Restore CSRs (sepc and sstatus may have been updated)
        "ld t1, 8*32(sp)",
        "ld t2, 8*33(sp)",
        "csrw sstatus, t1",
        "csrw sepc, t2",

        // Check whether returning to U-mode (SPP==0 -> arm sscratch=kstack_top) or S-mode (SPP!=0 -> sscratch=0)
        "andi t0, t1, (1 << 8)",
        "bnez t0, 3f",
        "addi t0, sp, 288",
        "csrw sscratch, t0",
        "j 4f",
        "3:",
        "csrw sscratch, zero",
        "4:",

        // 7. Restore general registers
        "ld x1,  8*1(sp)",
        "ld x3,  8*3(sp)",
        "ld x4,  8*4(sp)",
        "ld x5,  8*5(sp)",
        "ld x6,  8*6(sp)",
        "ld x7,  8*7(sp)",
        "ld x8,  8*8(sp)",
        "ld x9,  8*9(sp)",
        "ld x10, 8*10(sp)",
        "ld x11, 8*11(sp)",
        "ld x12, 8*12(sp)",
        "ld x13, 8*13(sp)",
        "ld x14, 8*14(sp)",
        "ld x15, 8*15(sp)",
        "ld x16, 8*16(sp)",
        "ld x17, 8*17(sp)",
        "ld x18, 8*18(sp)",
        "ld x19, 8*19(sp)",
        "ld x20, 8*20(sp)",
        "ld x21, 8*21(sp)",
        "ld x22, 8*22(sp)",
        "ld x23, 8*23(sp)",
        "ld x24, 8*24(sp)",
        "ld x25, 8*25(sp)",
        "ld x26, 8*26(sp)",
        "ld x27, 8*27(sp)",
        "ld x28, 8*28(sp)",
        "ld x29, 8*29(sp)",
        "ld x30, 8*30(sp)",
        "ld x31, 8*31(sp)",

        // Restore original SP (user sp or interrupted kernel sp) last
        "ld sp,  8*2(sp)",
        "sret",
    );
}

/// Marks the active userspace task exited, evacuates its Sv39 address space on
/// this hart, and either returns to the lifecycle test harness or yields/parks
/// until reaped.
fn terminate_and_park_user_task(exit_code: i32, fault_code: Option<i32>, log_prefix: &str) -> ! {
    let exited = {
        let mut sched = crate::task::SCHEDULER.lock();
        let exited = if exit_code == 0 {
            sched.exit_current()
        } else {
            sched.exit_current_with_code(exit_code)
        };
        // exit_current* transitions the task to Exited without going through
        // terminate_task, so scrub its saved context here under the same lock:
        // the task's live registers are in this trap frame, the TCB context is
        // only a stale cooperative-switch save area, and an Exited task is
        // never scheduled back in (prepare_switch picks Ready tasks only), so
        // nothing reads the context before reap drops the TCB. Without this,
        // the f0-f31/GPR residue survived in the TCB. Known residual: the
        // final switch-out re-saves live registers over the scrub (closing
        // that needs a discard-style switch; out of scope here).
        if exited {
            let idx = sched.current_task_idx;
            if idx < sched.tasks.len() {
                sched.tasks[idx].context.zeroize();
            }
        }
        exited
    };
    {
        let sched = crate::task::SCHEDULER.lock();
        let curr = sched.current_task_idx;
        if curr < sched.tasks.len() {
            if let Some(ref aspace) = sched.tasks[curr].address_space {
                aspace.deactivate();
            } else {
                unsafe {
                    crate::mmu::switch_to_kernel_satp();
                }
            }
        } else {
            unsafe {
                crate::mmu::switch_to_kernel_satp();
            }
        }
    }
    println!("{}{}", log_prefix, exited);
    if unsafe { IN_LIFECYCLE_TEST } {
        if let Some(code) = fault_code {
            LAST_USER_FAULT_CODE.store(code, core::sync::atomic::Ordering::Release);
        }
        unsafe {
            return_to_kernel_mode();
        }
    }
    loop {
        crate::task::yield_now();
        unsafe {
            core::arch::asm!(
                "csrsi sstatus, 2",
                "wfi",
                "csrci sstatus, 2",
                options(nomem, nostack)
            );
        }
    }
}

#[no_mangle]
pub extern "C" fn trap_handler(tf: &mut TrapFrame) {
    // Stack guard at trap entry: `tf`'s address IS the kernel SP right after
    // the 288-byte trap-frame push -- the deepest point this checkpoint sees.
    // Verifies the canary of the region the trap landed on (the current
    // task's kernel stack or the shared trap stack) and enforces the
    // exhaustion margin ONLY for U-mode ecall syscalls (scause == 8), the
    // path the deep install chain runs under. Interrupts and faults get the
    // canary check only, so a nested trap mid-chain is never refused.
    // Unattributed regions (boot stack, foreign memory) skip by design.
    let tf_sp = tf as *const TrapFrame as usize as u64;
    crate::task::stack_guard_on_trap_entry(tf_sp, tf.scause as u64);

    let scause = tf.scause;
    let is_interrupt = (scause >> 63) != 0;
    let code = scause & 0x7FFF_FFFF_FFFF_FFFF;

    if is_interrupt {
        // Supervisor Software Interrupt (1), Supervisor Timer (5), External (9)
        match code {
            5 => {
                // Supervisor timer: count the tick, re-arm via SBI_SET_TIMER,
                // and (only when preemption is enabled) yield to the scheduler.
                timer_tick();
            }
            9 => {
                // External interrupt: claim/complete the top source via the PLIC.
                unsafe {
                    crate::plic::dispatch_external(crate::mmu::current_hart_id());
                }
            }
            _ => {
                println!("[TRAP:IRQ] Unhandled interrupt code: {}", code);
            }
        }
    } else {
        match code {
            // Environment call from U-mode (User Syscall)
            8 => {
                let syscall_num = tf.regs[17];
                // ECALL is a 32-bit instruction even when the C extension is
                // enabled. The trap cause identifies it without reading user code.
                tf.sepc += 4;
                crate::syscall::dispatch_syscall(tf);
                // Mirror the AArch64 exception path's capture: record the
                // answer to a U-mode SYS_GET_TASK_ID so a boot self-test can
                // prove which task's payload actually executed (see
                // `EL0_TASK_ID_CAPTURED`). Unconditional, like the AArch64
                // capture: it records an already-answered return and gates
                // nothing.
                if syscall_num == crate::syscall::SYS_GET_TASK_ID {
                    unsafe {
                        EL0_TASK_ID_CAPTURED = tf.regs[10] as u64;
                    }
                }
                if syscall_num == 2 || syscall_num == 64 {
                    if unsafe { IN_LIFECYCLE_TEST } {
                        unsafe {
                            return_to_kernel_mode();
                        }
                    }
                    static mut INIT_LAUNCHED: bool = false;
                    if unsafe { !INIT_LAUNCHED } {
                        unsafe { INIT_LAUNCHED = true; }
                        println!("--- [Spawning Userspace PID 1 (init) in U-Mode] ---");
                        match crate::elf::load_elf(crate::images::USER_INIT_ELF) {
                            Ok(loaded) => {
                                println!("[BOOT] RISC-V PID 1 ELF loaded: entry 0x{:08x}, sp 0x{:08x}", loaded.entry_point, loaded.stack_top);
                                {
                                    let mut sched = crate::task::SCHEDULER.lock();
                                    if !sched.tasks.is_empty() {
                                        sched.tasks[0].name = "init";
                                        sched.tasks[0].state = crate::task::TaskState::Running;
                                        sched.tasks[0].exit_code = None;
                                        sched.tasks[0].page_table = Some(loaded.address_space.satp);
                                        sched.tasks[0].user_entry = loaded.entry_point;
                                        sched.tasks[0].user_stack_top = loaded.stack_top;
                                        let _ = sched.tasks[0].cap_table.mint(crate::capability::CapabilityType::IpcSend, crate::capability::Rights::INVOKE, None);
                                        let _ = sched.tasks[0].cap_table.mint(crate::capability::CapabilityType::IpcReceive, crate::capability::Rights::READ, None);
                                        let _ = sched.tasks[0].cap_table.mint(crate::capability::CapabilityType::DisplayServer, crate::capability::Rights::WRITE, None);
                                        let _ = sched.tasks[0].cap_table.mint(crate::capability::CapabilityType::EventPoll, crate::capability::Rights::READ, None);
                                        let _ = sched.tasks[0].cap_table.mint(crate::capability::CapabilityType::TimerTickRead, crate::capability::Rights::READ, None);
                                        let _ = sched.tasks[0].cap_table.mint(crate::capability::CapabilityType::SerialOutput, crate::capability::Rights::WRITE, None);
                                        let _ = sched.tasks[0].cap_table.mint(
                                            crate::capability::CapabilityType::SystemResource,
                                            crate::capability::Rights(
                                                crate::capability::Rights::READ.0
                                                    | crate::capability::Rights::WRITE.0
                                                    | crate::capability::Rights::ADMIN.0,
                                            ),
                                            None,
                                        );
                                        loaded.address_space.try_activate().expect("Failed to activate init address space");
                                        sched.tasks[0].address_space = Some(loaded.address_space);
                                    }
                                }
                                tf.sepc = loaded.entry_point;
                                tf.regs[2] = loaded.stack_top; // sp
                                tf.regs[10] = 0; // a0
                                tf.regs[11] = 0; // a1
                                tf.regs[12] = 0; // a2
                                tf.regs[17] = 0; // a7
                                return;
                            }
                            Err(e) => {
                                println!("[BOOT] Failed to load RISC-V init ELF: {}", e);
                            }
                        }
                    }
                    terminate_and_park_user_task(0, None, "[INIT] Userspace exit recorded by scheduler: ");
                }
            }
            // Environment call from S-mode is never a valid syscall path
            9 => {
                panic!("Environment call from S-mode at sepc=0x{:016x}", tf.sepc);
            }
            // Instruction Page Fault (12), Load Page Fault (13), Store Page Fault (15)
            12 | 13 | 15 => {
                let from_user = (tf.sstatus & (1 << 8)) == 0;
                println!(
                    "[TRAP:PAGE_FAULT] mode={} addr=0x{:016x} sepc=0x{:016x} cause={}",
                    if from_user { "U" } else { "S" },
                    tf.stval,
                    tf.sepc,
                    code
                );
                if !from_user {
                    panic!("Supervisor page fault at sepc=0x{:016x} stval=0x{:016x} cause={}", tf.sepc, tf.stval, code);
                }
                tf.regs[10] = (-14isize) as usize; // -EFAULT
                terminate_and_park_user_task(-11, Some(-11), "[TRAP] Faulted userspace task marked exited: ");
            }
            // Illegal instruction
            2 => {
                let from_user = (tf.sstatus & (1 << 8)) == 0;
                println!(
                    "[TRAP:ILLEGAL_INSN] mode={} sepc=0x{:016x} val=0x{:016x}",
                    if from_user { "U" } else { "S" },
                    tf.sepc,
                    tf.stval
                );
                if !from_user {
                    panic!("Supervisor illegal instruction at sepc=0x{:016x}", tf.sepc);
                }
                terminate_and_park_user_task(-4, Some(-4), "[TRAP] Illegal-instruction task marked exited: ");
            }
            _ => {
                let from_user = (tf.sstatus & (1 << 8)) == 0;
                println!(
                    "[TRAP:EXCEPTION] mode={} scause={} sepc=0x{:016x} stval=0x{:016x}",
                    if from_user { "U" } else { "S" },
                    code,
                    tf.sepc,
                    tf.stval
                );
                if !from_user {
                    panic!("Unhandled supervisor exception scause={} at sepc=0x{:016x}", code, tf.sepc);
                }
                terminate_and_park_user_task(-1, Some(-1), "[TRAP] Unhandled exception task marked exited: ");
            }
        }
    }
}

/// Returns the top address of the primordial kernel trap stack.
pub fn kernel_stack_top() -> usize {
    (&raw const TRAP_KERNEL_STACK) as usize + TRAP_KERNEL_STACK_SIZE
}

/// Drops CPU privilege from S-mode to U-mode with user arguments in a0 and a1.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_user_mode_with_args(
    entry_point: usize,
    user_sp: usize,
    kstack_top: usize,
    arg0: usize,
    arg1: usize,
) -> ! {
    naked_asm!(
        // a0 = entry_point, a1 = user_sp, a2 = kstack_top, a3 = arg0, a4 = arg1
        // 1. Clear SIE, SPP (bit 8), SUM (bit 18), and VS (bits [10:9]), set SPIE (bit 5) and
        // FS = Initial (0b01, bit 13) BEFORE arming sscratch so an S-mode interrupt cannot land
        // between csrw sscratch and sret, U-mode cannot fault on FP or inherit VS, and
        // subsequent S-mode context switches never trap on fsd/fld with FS=Off.
        "csrr t0, sstatus",
        "li t1, ~((1 << 8) | (1 << 18))",
        "and t0, t0, t1",
        "li t1, ~((1 << 1) | (3 << 9) | (3 << 13))",
        "and t0, t0, t1",
        "li t1, (1 << 5) | (1 << 13)",
        "or t0, t0, t1",
        "csrw sstatus, t0",
        // Sanitize all FP registers and fcsr so U-mode never observes kernel/prior FP state,
        // then reset FS back to Initial (0b01).
        "fscsr zero",
        "fmv.d.x f0, zero", "fmv.d.x f1, zero", "fmv.d.x f2, zero", "fmv.d.x f3, zero",
        "fmv.d.x f4, zero", "fmv.d.x f5, zero", "fmv.d.x f6, zero", "fmv.d.x f7, zero",
        "fmv.d.x f8, zero", "fmv.d.x f9, zero", "fmv.d.x f10, zero", "fmv.d.x f11, zero",
        "fmv.d.x f12, zero", "fmv.d.x f13, zero", "fmv.d.x f14, zero", "fmv.d.x f15, zero",
        "fmv.d.x f16, zero", "fmv.d.x f17, zero", "fmv.d.x f18, zero", "fmv.d.x f19, zero",
        "fmv.d.x f20, zero", "fmv.d.x f21, zero", "fmv.d.x f22, zero", "fmv.d.x f23, zero",
        "fmv.d.x f24, zero", "fmv.d.x f25, zero", "fmv.d.x f26, zero", "fmv.d.x f27, zero",
        "fmv.d.x f28, zero", "fmv.d.x f29, zero", "fmv.d.x f30, zero", "fmv.d.x f31, zero",
        "csrw sstatus, t0",
        // 2. Initialize sscratch with kernel stack for handling traps from U-mode (16-byte aligned)
        "andi a2, a2, -16",
        "csrw sscratch, a2",
        // 3. Set sepc = entry_point (a0)
        "csrw sepc, a0",
        // 4. Set user SP = a1 (enforcing standard 16-byte ABI alignment)
        "andi a1, a1, -16",
        "mv sp, a1",
        // 5. Transfer user arguments and sanitize remaining registers for process boundary isolation
        "mv a0, a3",
        "mv a1, a4",
        "mv a2, zero",
        "mv a3, zero",
        "mv a4, zero",
        "mv a5, zero",
        "mv a6, zero",
        "mv a7, zero",
        "mv t0, zero",
        "mv t1, zero",
        "mv t2, zero",
        "mv t3, zero",
        "mv t4, zero",
        "mv t5, zero",
        "mv t6, zero",
        "mv gp, zero",
        "mv tp, zero",
        // 6. Hardware privilege drop into U-mode at sepc
        "sret",
    );
}

/// Drops CPU execution privilege from S-mode to U-mode via `sret`.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_user_mode(entry_point: usize, user_sp: usize, kstack_top: usize) -> ! {
    naked_asm!(
        "li a3, 0",
        "li a4, 0",
        "j {with_args}",
        with_args = sym enter_user_mode_with_args,
    );
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelSavedContext {
    pub ra: usize,
    pub sp: usize,
    pub s0: usize,
    pub s1: usize,
    pub s2: usize,
    pub s3: usize,
    pub s4: usize,
    pub s5: usize,
    pub s6: usize,
    pub s7: usize,
    pub s8: usize,
    pub s9: usize,
    pub s10: usize,
    pub s11: usize,
}

pub static mut KERNEL_SAVED_CTX: KernelSavedContext = KernelSavedContext {
    ra: 0,
    sp: 0,
    s0: 0, s1: 0, s2: 0, s3: 0, s4: 0, s5: 0, s6: 0, s7: 0, s8: 0, s9: 0, s10: 0, s11: 0,
};

pub static mut IN_LIFECYCLE_TEST: bool = false;
pub static LAST_USER_FAULT_CODE: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);

/// The return value of the most recent U-mode `SYS_GET_TASK_ID` syscall, as
/// the dispatch answered it. WHY this exists: the AArch64 exception path
/// records the same capture (`kernel-aarch64/src/exceptions.rs`,
/// `EL0_TASK_ID_CAPTURED`), and the boot self-tests need it as evidence that a
/// task's payload's OWN instructions executed in U-mode — the captured id must
/// equal the id of the task that was driven, which no other observable proves
/// (a task merely existing says nothing about whose code ran). The capture is
/// a plain record of an already-answered syscall return: it gates no control
/// flow and authorizes nothing.
pub static mut EL0_TASK_ID_CAPTURED: u64 = 0;

/// Drops CPU execution privilege from S-mode to U-mode via `sret`, saving kernel context
/// so `return_to_kernel_mode` can return back to kernel execution.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_user_mode_with_return(entry_point: usize, user_sp: usize, kstack_top: usize) {
    naked_asm!(
        // Save callee-saved registers to KERNEL_SAVED_CTX
        "la t0, {ctx}",
        "sd ra, 0(t0)",
        "sd sp, 8(t0)",
        "sd s0, 16(t0)",
        "sd s1, 24(t0)",
        "sd s2, 32(t0)",
        "sd s3, 40(t0)",
        "sd s4, 48(t0)",
        "sd s5, 56(t0)",
        "sd s6, 64(t0)",
        "sd s7, 72(t0)",
        "sd s8, 80(t0)",
        "sd s9, 88(t0)",
        "sd s10, 96(t0)",
        "sd s11, 104(t0)",

        // 1. Clear SIE, SPP (bit 8), SUM (bit 18), and VS (bits [10:9]), set SPIE (bit 5) and
        // FS = Initial (0b01, bit 13) BEFORE arming sscratch so an S-mode interrupt cannot land
        // between csrw sscratch and sret, U-mode cannot fault on FP or inherit VS, and
        // subsequent S-mode context switches never trap on fsd/fld with FS=Off.
        "csrr t0, sstatus",
        "li t1, ~((1 << 8) | (1 << 18))",
        "and t0, t0, t1",
        "li t1, ~((1 << 1) | (3 << 9) | (3 << 13))",
        "and t0, t0, t1",
        "li t1, (1 << 5) | (1 << 13)",
        "or t0, t0, t1",
        "csrw sstatus, t0",
        // Sanitize all FP registers and fcsr so U-mode never observes kernel/prior FP state,
        // then reset FS back to Initial (0b01).
        "fscsr zero",
        "fmv.d.x f0, zero", "fmv.d.x f1, zero", "fmv.d.x f2, zero", "fmv.d.x f3, zero",
        "fmv.d.x f4, zero", "fmv.d.x f5, zero", "fmv.d.x f6, zero", "fmv.d.x f7, zero",
        "fmv.d.x f8, zero", "fmv.d.x f9, zero", "fmv.d.x f10, zero", "fmv.d.x f11, zero",
        "fmv.d.x f12, zero", "fmv.d.x f13, zero", "fmv.d.x f14, zero", "fmv.d.x f15, zero",
        "fmv.d.x f16, zero", "fmv.d.x f17, zero", "fmv.d.x f18, zero", "fmv.d.x f19, zero",
        "fmv.d.x f20, zero", "fmv.d.x f21, zero", "fmv.d.x f22, zero", "fmv.d.x f23, zero",
        "fmv.d.x f24, zero", "fmv.d.x f25, zero", "fmv.d.x f26, zero", "fmv.d.x f27, zero",
        "fmv.d.x f28, zero", "fmv.d.x f29, zero", "fmv.d.x f30, zero", "fmv.d.x f31, zero",
        "csrw sstatus, t0",
        // 2. Initialize sscratch with kernel stack for handling traps from U-mode (16-byte aligned)
        "andi a2, a2, -16",
        "csrw sscratch, a2",
        // 3. Set sepc = entry_point (a0)
        "csrw sepc, a0",
        // 4. Set user SP = a1 (enforcing standard 16-byte ABI alignment)
        "andi a1, a1, -16",
        "mv sp, a1",
        // 5. Zero registers for process boundary isolation
        "mv a0, zero",
        "mv a1, zero",
        "mv a2, zero",
        "mv a3, zero",
        "mv a4, zero",
        "mv a5, zero",
        "mv a6, zero",
        "mv a7, zero",
        "mv t0, zero",
        "mv t1, zero",
        "mv t2, zero",
        "mv t3, zero",
        "mv t4, zero",
        "mv t5, zero",
        "mv t6, zero",
        "mv gp, zero",
        "mv tp, zero",
        // 6. Hardware privilege drop into U-mode at sepc
        "sret",
        ctx = sym KERNEL_SAVED_CTX,
    );
}

/// Restores kernel callee-saved registers and returns to caller of `enter_user_mode_with_return`.
#[unsafe(naked)]
pub unsafe extern "C" fn return_to_kernel_mode() -> ! {
    naked_asm!(
        "csrw sscratch, zero",
        "la t0, {ctx}",
        "ld ra, 0(t0)",
        "ld sp, 8(t0)",
        "ld s0, 16(t0)",
        "ld s1, 24(t0)",
        "ld s2, 32(t0)",
        "ld s3, 40(t0)",
        "ld s4, 48(t0)",
        "ld s5, 56(t0)",
        "ld s6, 64(t0)",
        "ld s7, 72(t0)",
        "ld s8, 80(t0)",
        "ld s9, 88(t0)",
        "ld s10, 96(t0)",
        "ld s11, 104(t0)",
        "ret",
        ctx = sym KERNEL_SAVED_CTX,
    );
}

