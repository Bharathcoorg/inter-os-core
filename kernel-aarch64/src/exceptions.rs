// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! AArch64 Architectural Exception Vector Table & Hardware Trap Handling
//!
//! Installs the standard 2048-byte aligned vector table into `VBAR_EL1`.
//! Provides real hardware trap decoding:
//! - Synchronous `svc #0` system call dispatch into `sys_dispatch`
//! - GICv2 IRQ interrupt acknowledgment and EOI
//! - High-precision fault reporting (FAR_EL1, ESR_EL1, ELR_EL1)

use core::arch::global_asm;

#[repr(C, align(16))]
pub struct ExceptionFrame {
    pub regs: [u64; 31],
    pub elr: u64,
    pub spsr: u64,
    pub esr: u64,
    pub sp_el0: u64,
    pub fpcr: u32,
    pub fpsr: u32,
    pub simd: [u128; 32],
}

const _: () = {
    assert!(core::mem::size_of::<ExceptionFrame>() == 800);
    assert!(core::mem::align_of::<ExceptionFrame>() == 16);
    assert!(core::mem::offset_of!(ExceptionFrame, regs) == 0);
    assert!(core::mem::offset_of!(ExceptionFrame, elr) == 248);
    assert!(core::mem::offset_of!(ExceptionFrame, spsr) == 256);
    assert!(core::mem::offset_of!(ExceptionFrame, esr) == 264);
    assert!(core::mem::offset_of!(ExceptionFrame, sp_el0) == 272);
    assert!(core::mem::offset_of!(ExceptionFrame, fpcr) == 280);
    assert!(core::mem::offset_of!(ExceptionFrame, fpsr) == 284);
    assert!(core::mem::offset_of!(ExceptionFrame, simd) == 288);
};

global_asm!(
    r#"
    .macro save_all_regs
        sub sp, sp, #800
        stp x0, x1, [sp, #0]
        stp x2, x3, [sp, #16]
        stp x4, x5, [sp, #32]
        stp x6, x7, [sp, #48]
        stp x8, x9, [sp, #64]
        stp x10, x11, [sp, #80]
        stp x12, x13, [sp, #96]
        stp x14, x15, [sp, #112]
        stp x16, x17, [sp, #128]
        stp x18, x19, [sp, #144]
        stp x20, x21, [sp, #160]
        stp x22, x23, [sp, #176]
        stp x24, x25, [sp, #192]
        stp x26, x27, [sp, #208]
        stp x28, x29, [sp, #224]
        str x30, [sp, #240]

        mrs x21, elr_el1
        mrs x22, spsr_el1
        mrs x23, esr_el1
        mrs x24, sp_el0
        stp x21, x22, [sp, #248]
        stp x23, x24, [sp, #264]

        mrs x21, fpcr
        mrs x22, fpsr
        orr x21, x21, x22, lsl #32
        str x21, [sp, #280]

        stp q0, q1, [sp, #288]
        stp q2, q3, [sp, #320]
        stp q4, q5, [sp, #352]
        stp q6, q7, [sp, #384]
        stp q8, q9, [sp, #416]
        stp q10, q11, [sp, #448]
        stp q12, q13, [sp, #480]
        stp q14, q15, [sp, #512]
        stp q16, q17, [sp, #544]
        stp q18, q19, [sp, #576]
        stp q20, q21, [sp, #608]
        stp q22, q23, [sp, #640]
        stp q24, q25, [sp, #672]
        stp q26, q27, [sp, #704]
        stp q28, q29, [sp, #736]
        stp q30, q31, [sp, #768]
    .endm

    .macro restore_all_regs
        ldp q0, q1, [sp, #288]
        ldp q2, q3, [sp, #320]
        ldp q4, q5, [sp, #352]
        ldp q6, q7, [sp, #384]
        ldp q8, q9, [sp, #416]
        ldp q10, q11, [sp, #448]
        ldp q12, q13, [sp, #480]
        ldp q14, q15, [sp, #512]
        ldp q16, q17, [sp, #544]
        ldp q18, q19, [sp, #576]
        ldp q20, q21, [sp, #608]
        ldp q22, q23, [sp, #640]
        ldp q24, q25, [sp, #672]
        ldp q26, q27, [sp, #704]
        ldp q28, q29, [sp, #736]
        ldp q30, q31, [sp, #768]

        ldp x21, x22, [sp, #248]
        ldp x23, x24, [sp, #264]
        ldr w25, [sp, #280]
        msr fpcr, x25
        ldr w26, [sp, #284]
        msr fpsr, x26
        msr elr_el1, x21
        msr spsr_el1, x22
        msr sp_el0, x24

        ldp x0, x1, [sp, #0]
        ldp x2, x3, [sp, #16]
        ldp x4, x5, [sp, #32]
        ldp x6, x7, [sp, #48]
        ldp x8, x9, [sp, #64]
        ldp x10, x11, [sp, #80]
        ldp x12, x13, [sp, #96]
        ldp x14, x15, [sp, #112]
        ldp x16, x17, [sp, #128]
        ldp x18, x19, [sp, #144]
        ldp x20, x21, [sp, #160]
        ldp x22, x23, [sp, #176]
        ldp x24, x25, [sp, #192]
        ldp x26, x27, [sp, #208]
        ldp x28, x29, [sp, #224]
        ldr x30, [sp, #240]
        add sp, sp, #800
    .endm

    .section .text.vectors, "ax"
    .balign 2048
    .global exception_vector_table
    exception_vector_table:
        // 1. Current EL with SP0
        b vector_el1t_sync
        .balign 128
        b vector_el1t_irq
        .balign 128
        b vector_el1t_fiq
        .balign 128
        b vector_el1t_serror
        .balign 128

        // 2. Current EL with SPx
        b vector_el1h_sync
        .balign 128
        b vector_el1h_irq
        .balign 128
        b vector_el1h_fiq
        .balign 128
        b vector_el1h_serror
        .balign 128

        // 3. Lower EL using AArch64
        b vector_lower64_sync
        .balign 128
        b vector_lower64_irq
        .balign 128
        b vector_lower64_fiq
        .balign 128
        b vector_lower64_serror
        .balign 128

        // 4. Lower EL using AArch32
        b vector_lower32_sync
        .balign 128
        b vector_lower32_irq
        .balign 128
        b vector_lower32_fiq
        .balign 128
        b vector_lower32_serror
        .balign 128

    vector_el1t_sync:
        save_all_regs
        mov x0, sp
        bl handle_sync_el1t
        restore_all_regs
        eret

    vector_el1t_irq:
        save_all_regs
        mov x0, sp
        bl handle_irq_el1t
        restore_all_regs
        eret

    vector_el1t_fiq:
        save_all_regs
        mov x0, sp
        bl handle_fiq
        restore_all_regs
        eret

    vector_el1t_serror:
        save_all_regs
        mov x0, sp
        bl handle_serror
        restore_all_regs
        eret

    vector_el1h_sync:
        save_all_regs
        mov x0, sp
        bl handle_sync_el1h
        restore_all_regs
        eret

    vector_el1h_irq:
        save_all_regs
        mov x0, sp
        bl handle_irq_el1h
        restore_all_regs
        eret

    vector_el1h_fiq:
        save_all_regs
        mov x0, sp
        bl handle_fiq
        restore_all_regs
        eret

    vector_el1h_serror:
        save_all_regs
        mov x0, sp
        bl handle_serror
        restore_all_regs
        eret

    vector_lower64_sync:
        save_all_regs
        mov x0, sp
        bl handle_sync_lower64
        restore_all_regs
        eret

    vector_lower64_irq:
        save_all_regs
        mov x0, sp
        bl handle_irq_lower64
        restore_all_regs
        eret

    vector_lower64_fiq:
        save_all_regs
        mov x0, sp
        bl handle_fiq
        restore_all_regs
        eret

    vector_lower64_serror:
        save_all_regs
        mov x0, sp
        bl handle_serror
        restore_all_regs
        eret

    vector_lower32_irq:
        save_all_regs
        mov x0, sp
        bl handle_irq_lower32
        restore_all_regs
        eret

    vector_lower32_sync:
    vector_lower32_fiq:
    vector_lower32_serror:
        save_all_regs
        mov x0, sp
        bl handle_sync_lower32
        restore_all_regs
        eret
    "#
);

#[no_mangle]
pub extern "C" fn handle_sync_el1t(frame: &mut ExceptionFrame) {
    handle_sync(frame, "EL1t");
}

#[no_mangle]
pub extern "C" fn handle_sync_el1h(frame: &mut ExceptionFrame) {
    handle_sync(frame, "EL1h");
}

#[no_mangle]
pub extern "C" fn handle_sync_lower64(frame: &mut ExceptionFrame) {
    let spsr_mode = frame.spsr & 0x0F;
    if spsr_mode != 0b0000 {
        crate::kprintln!(
            "[FATAL] handle_sync_lower64 called but SPSR indicates non-EL0 mode: 0x{:X}",
            frame.spsr
        );
        loop {
            #[cfg(target_arch = "aarch64")]
            unsafe {
                core::arch::asm!("wfe");
            }
        }
    }
    unsafe {
        crate::user::EL0_HARDWARE_ENTERED = true;
    }

    let ec = (frame.esr >> 26) & 0x3F;
    if ec == 0x15 {
        // EC 0x15: SVC instruction execution in AArch64 state
        // Stack guard on the syscall deep path: the frame pointer IS the SP
        // right after the 800-byte `save_all_regs` push -- the deepest point
        // this checkpoint sees. Verifies the task canary and enforces the
        // exhaustion margin BEFORE `sys_dispatch` runs any chain on this
        // stack. SPs not attributable to the current task's own stack region
        // (boot stack, foreign stack) skip the margin check by design.
        crate::task::stack_guard_on_syscall_entry(frame as *const ExceptionFrame as u64);

        let syscall_nr = frame.regs[8];
        let a0 = frame.regs[0];
        let a1 = frame.regs[1];
        let a2 = frame.regs[2];
        let a3 = frame.regs[3];
        let a4 = frame.regs[4];

        if syscall_nr == crate::syscall::SYS_EXIT
            || syscall_nr == crate::syscall::SYS_EXIT_WITH_CODE
        {
            let code = a0 as i32;
            crate::kprintln!("[SYSCALL] Task exited with code: {}", code);
            crate::user::record_el0_exit(code);
            {
                let mut sched = crate::task::SCHEDULER.lock();
                if let Some(curr) = sched.current_task_pos() {
                    sched.tasks[curr].state = crate::task::TaskState::Terminated;
                    sched.tasks[curr].exit_code = Some(code);
                    // This direct transition bypasses terminate_task, so scrub
                    // the exiting task's saved context here: its live registers
                    // are in the ExceptionFrame and CPU, not in the TCB context,
                    // and a Terminated task is never scheduled back in
                    // (is_runnable_on requires Ready), so nothing reads the
                    // context before reap drops the TCB. Without this, the
                    // q0-q31/GPR residue survived in the TCB. Known residual:
                    // the final cooperative switch-out re-saves live registers
                    // over the scrub (closing that needs a discard-style
                    // switch; out of scope here).
                    sched.tasks[curr].context.zeroize();
                }
            }
            if unsafe { crate::user::IN_SECTION17_SMOKE || crate::user::IN_LIFECYCLE_TEST } {
                unsafe {
                    crate::user::return_to_kernel_mode();
                }
            } else {
                #[cfg(target_arch = "aarch64")]
                unsafe {
                    core::arch::asm!("msr daifclr, #2", options(nostack));
                }
                loop {
                    crate::task::yield_now();
                }
            }
        }

        let unmask_irq = (frame.spsr & (1 << 7)) == 0;
        #[cfg(target_arch = "aarch64")]
        if unmask_irq {
            unsafe {
                core::arch::asm!("msr daifclr, #2", options(nomem, nostack));
            }
        }
        let ret = crate::syscall::sys_dispatch(syscall_nr, a0, a1, a2, a3, a4);
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("msr daifset, #2", options(nomem, nostack));
        }
        frame.regs[0] = ret as u64;

        // Exception-exit checkpoint: a chain that overflowed mid-dispatch
        // corrupted the canary at the stack base; catch it here, before
        // `restore_all_regs` + `eret` hand the (possibly corrupted) context
        // back to hardware or to the next task.
        crate::task::stack_guard_on_exception_exit();

        if syscall_nr == crate::syscall::SYS_GET_TICKS {
            unsafe {
                crate::user::EL0_TICKS_CAPTURED = ret as u64;
            }
        } else if syscall_nr == crate::syscall::SYS_GET_TASK_ID {
            unsafe {
                crate::user::EL0_TASK_ID_CAPTURED = ret as u64;
            }
        }
    } else if ec == 0x00 && unsafe { crate::user::IN_SECTION17_SMOKE } {
        // EC 0x00 (Section 17 smoke test only): Trapped 'mrs CurrentEL' from EL0
        crate::kprintln!("[TEST] AArch64 EL0 Privilege Isolation: Attempted 'mrs CurrentEL' from EL0 trapped (EC=0x00) VERIFIED.");
        unsafe {
            crate::user::EL0_PRIVILEGE_TRAP_VERIFIED = true;
        }
        frame.elr += 4;
    } else if ec == 0x24 && unsafe { crate::user::IN_SECTION17_SMOKE } {
        // EC 0x24 (Section 17 smoke test only): Data Abort from EL0 reading Kernel DRAM
        let far: u64;
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("mrs {}, far_el1", out(reg) far);
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            far = 0;
        }
        crate::kprintln!("[TEST] AArch64 EL0 MMU Memory Isolation: Unauthorized read of kernel DRAM @ 0x{:08X} trapped (EC=0x24) VERIFIED.", far);
        unsafe {
            crate::user::EL0_MMU_TRAP_VERIFIED = true;
        }
        frame.elr += 4;
    } else {
        // Unapproved synchronous fault from EL0 (data abort, instruction abort, illegal instruction, etc.):
        // fail closed by terminating only the offending task and switching cleanly away.
        let far: u64;
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("mrs {}, far_el1", out(reg) far);
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            far = 0;
        }
        let faulty_pid = crate::task::current_cpu_pid();
        crate::kprintln!(
            "[FAULT] EL0 task PID {} terminated on synchronous fault EC=0x{:02X} ESR=0x{:016X} ELR=0x{:016X} FAR=0x{:016X}",
            faulty_pid, ec, frame.esr, frame.elr, far
        );
        {
            let mut sched = crate::task::SCHEDULER.lock();
            if let Some(curr) = sched.current_task_pos() {
                sched.tasks[curr].state = crate::task::TaskState::Terminated;
                sched.tasks[curr].exit_code = Some(-11); // SIGSEGV
                // Fail-closed terminal transition for the offending task only;
                // it bypasses terminate_task, so scrub its saved context here
                // (the task's live state is in the ExceptionFrame, and a
                // Terminated task is never restored -- is_runnable_on requires
                // Ready). Same known residual as the SYS_EXIT path: the final
                // switch-out re-saves live registers over the scrub.
                sched.tasks[curr].context.zeroize();
            }
        }
        if unsafe { crate::user::IN_SECTION17_SMOKE || crate::user::IN_LIFECYCLE_TEST } {
            unsafe {
                crate::user::return_to_kernel_mode();
            }
        }
        #[cfg(target_arch = "aarch64")]
        unsafe {
            // Unmask IRQs before entering the cooperative yield loop so timer preemption can progress
            core::arch::asm!("msr daifclr, #2", options(nostack));
        }
        loop {
            crate::task::yield_now();
        }
    }
}

#[no_mangle]
pub extern "C" fn handle_sync_lower32(frame: &mut ExceptionFrame) {
    handle_sync(frame, "Lower32");
}

pub static IN_VBAR_SVC_TEST: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

const ZERO_ATOMIC_U64: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static USER_COPY_FIXUP_PC: [core::sync::atomic::AtomicU64; crate::task::MAX_CPUS] =
    [ZERO_ATOMIC_U64; crate::task::MAX_CPUS];

/// Returns the per-CPU fixup PC slot used by guarded EL1 user-memory copy
/// routines. Must be read with local IRQs masked (`IrqMaskGuard`).
pub(crate) fn user_copy_fixup_slot() -> *mut u64 {
    let cid = crate::task::current_cpu_logical_id().min(crate::task::MAX_CPUS - 1);
    USER_COPY_FIXUP_PC[cid].as_ptr()
}

fn handle_sync(frame: &mut ExceptionFrame, context_name: &str) {
    let ec = (frame.esr >> 26) & 0x3F;

    if ec == 0x25 {
        // EC 0x25: Data Abort at EL1. If an active guarded user copy armed a
        // fixup PC on this CPU and the fault targets user VA space, redirect
        // ELR to the recovery stub so copy_from_user/copy_to_user returns -EFAULT
        // cleanly instead of panicking the kernel.
        let cid = crate::task::current_cpu_logical_id().min(crate::task::MAX_CPUS - 1);
        let fixup_pc = USER_COPY_FIXUP_PC[cid].swap(0, core::sync::atomic::Ordering::AcqRel);
        if fixup_pc != 0 {
            let far: u64;
            #[cfg(target_arch = "aarch64")]
            unsafe {
                core::arch::asm!("mrs {}, far_el1", out(reg) far, options(nomem, nostack));
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                far = 0;
            }
            // User/kernel fault discrimination derives from the platform's real
            // RAM base, not a hardcoded QEMU-virt literal: a board whose RAM
            // starts below 1 GiB would otherwise misclassify a kernel fault
            // below 0x4000_0000 as a fixable user fault (swallowed as -EFAULT
            // instead of panicking). ACTIVE_RAM_BASE defaults to 0x4000_0000 and
            // is set to the real base at MMU init, so QEMU virt is unchanged.
            let ram_base =
                crate::mmu::ACTIVE_RAM_BASE.load(core::sync::atomic::Ordering::Relaxed);
            if far < ram_base {
                frame.elr = fixup_pc;
                return;
            }
        }
    }

    if ec == 0x15 && IN_VBAR_SVC_TEST.load(core::sync::atomic::Ordering::Acquire) {
        // EC 0x15: SVC instruction permitted only during the guarded boot self-test in EL1h
        // Same stack guard as the EL0 syscall path: canary + exhaustion margin
        // at the frame SP before dispatch.
        crate::task::stack_guard_on_syscall_entry(frame as *const ExceptionFrame as u64);
        let syscall_nr = frame.regs[8];
        let a0 = frame.regs[0];
        let a1 = frame.regs[1];
        let a2 = frame.regs[2];
        let a3 = frame.regs[3];
        let a4 = frame.regs[4];

        let unmask_irq = (frame.spsr & (1 << 7)) == 0;
        #[cfg(target_arch = "aarch64")]
        if unmask_irq {
            unsafe {
                core::arch::asm!("msr daifclr, #2", options(nomem, nostack));
            }
        }
        let ret = crate::syscall::sys_dispatch(syscall_nr, a0, a1, a2, a3, a4);
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("msr daifset, #2", options(nomem, nostack));
        }
        frame.regs[0] = ret as u64;
    } else {
        let far: u64;
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("mrs {}, far_el1", out(reg) far);
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            far = 0;
        }
        crate::kprintln!();
        crate::kprintln!("============================================================");
        crate::kprintln!("  [AArch64 SYNCHRONOUS EXCEPTION] ({})", context_name);
        crate::kprintln!("  ESR_EL1: 0x{:016X} (EC: 0x{:02X})", frame.esr, ec);
        crate::kprintln!("  ELR_EL1: 0x{:016X}", frame.elr);
        crate::kprintln!("  FAR_EL1: 0x{:016X}", far);
        crate::kprintln!("  SPSR_EL1: 0x{:016X}", frame.spsr);
        crate::kprintln!("============================================================");
        // Fail closed, loudly: an EL1 fault is a kernel bug. Halt the CPU in
        // the panic path rather than a silent wfe loop, which is invisible
        // to watchdogs and QEMU test timeouts alike.
        panic!(
            "fatal synchronous exception at EL1 ({}): ESR=0x{:016X} ELR=0x{:016X} FAR=0x{:016X}",
            context_name, frame.esr, frame.elr, far
        );
    }
}

pub static TIMER_INTERRUPT_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

#[no_mangle]
pub extern "C" fn handle_irq_el1t(_frame: &mut ExceptionFrame) {
    dispatch_irq();
}

#[no_mangle]
pub extern "C" fn handle_irq_el1h(_frame: &mut ExceptionFrame) {
    dispatch_irq();
}

#[no_mangle]
pub extern "C" fn handle_irq_lower64(_frame: &mut ExceptionFrame) {
    dispatch_irq();
}

#[no_mangle]
pub extern "C" fn handle_irq_lower32(_frame: &mut ExceptionFrame) {
    dispatch_irq();
}

fn dispatch_irq() {
    // IRQ-entry checkpoint: canary only (no margin guard -- an IRQ nested
    // into a deep but healthy chain must never be refused; the margin guard
    // belongs to the syscall-entry path). Catches a task that arrives at an
    // interrupt already overflowed, before the interrupt work runs on its
    // stack. Unattributed contexts (boot, idle) skip.
    crate::task::stack_guard_on_irq_entry();

    let irq = crate::gic::acknowledge_irq();
    if irq >= 1020 {
        return;
    }

    // Resolve executing PE's full MPIDR affinity (Aff3..Aff0) to its registered logical CPU ID.
    let logical_id = crate::gic::Gicv3::current_logical_id();
    let pe_slot = match logical_id {
        Ok(pe_idx) => Some(pe_idx),
        Err(_) => {
            if crate::gic::ACTIVE_GIC_KIND.load(core::sync::atomic::Ordering::Acquire)
                == crate::gic::ACTIVE_GIC_KIND_GICV2
            {
                Some(crate::task::current_cpu_logical_id())
            } else {
                None
            }
        }
    };

    if irq == 27 {
        // PPI 27: ARM Generic Timer Virtual Timer
        TIMER_INTERRUPT_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        if let Some(pe_idx) = pe_slot {
            crate::gic::record_pe_timer_tick(pe_idx);
        }
        let mut timer = crate::timer::ArmGenericTimer::new();
        let freq = timer.read_frequency();
        let countdown = if freq > 0 {
            (freq / 100) as u32
        } else {
            625_000
        };
        timer.program_countdown(countdown);
        crate::task::on_timer_tick_irq();
        crate::gic::end_of_interrupt(irq);
        crate::task::preempt_from_irq();
    } else if irq < 16 {
        // SGIs (0..15) Software Generated Interrupts
        if let Some(pe_idx) = pe_slot {
            crate::gic::record_pe_sgi(pe_idx, irq);
        }
        match irq {
            0 => crate::task::on_reschedule_ipi(),
            1 => crate::task::on_tlb_shootdown_ipi(),
            _ => {}
        }
        crate::gic::end_of_interrupt(irq);
        if irq == 0 || irq == 1 {
            crate::task::preempt_from_irq();
        }
    } else {
        crate::gic::end_of_interrupt(irq);
    }
}

#[no_mangle]
pub extern "C" fn handle_fiq(_frame: &mut ExceptionFrame) {}

#[no_mangle]
pub extern "C" fn handle_serror(frame: &mut ExceptionFrame) {
    crate::kprintln!(
        "[AArch64 SERROR] ESR_EL1: 0x{:016X}, ELR_EL1: 0x{:016X}",
        frame.esr,
        frame.elr
    );
    loop {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("wfe");
        }
    }
}

pub fn init_exceptions() {
    extern "C" {
        static exception_vector_table: u8;
    }
    unsafe {
        let vbar = &exception_vector_table as *const u8 as u64;
        core::arch::asm!("msr vbar_el1, {}", in(reg) vbar);
        core::arch::asm!("isb");
    }
}

#[inline(always)]
pub unsafe fn svc_call(syscall_nr: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let ret: i64;
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "svc #0",
        inout("x0") a0 => ret,
        in("x1") a1,
        in("x2") a2,
        in("x3") a3,
        in("x8") syscall_nr,
    );
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (syscall_nr, a0, a1, a2, a3);
        ret = 0;
    }
    ret
}
