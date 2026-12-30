// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! RISC-V 64 Task Scheduler & Callee-Saved Register Context Switching
//!
//! Implements cooperative and preemptive multitasking across RISC-V 64 CPU cores.
//! Context switches between task execution stacks using standard RISC-V ABI conventions:
//! - Callee-saved general-purpose registers: s0-s11 (x8-x9, x18-x27)
//! - Return address (ra / x1)
//! - Stack pointer (sp / x2)
//! - Per-task Sv39 address space (SATP)

extern crate alloc;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::mem::ManuallyDrop;
use spin::Mutex;

/// Per-task kernel stack size, in bytes.
///
/// WHY 64 KiB and not the original 16 KiB: a spawned task's traps AND its
/// syscall work run on this one heap-allocated block (its `RiscvContext` sp is
/// the block top). The package-install transaction driven from a console poll
/// (SYS_EVENT_POLL / SYS_TOUCH_POLL -> `service_serial_commands` ->
/// `install_package_candidate`: trap frame, syscall dispatch, container parse,
/// Ed25519 verify, registry stage, journal commit, println formatting) does not
/// fit a 16 KiB budget. The overflow ran past the block into the adjacent heap
/// -- whose neighbours include live `TaskControlBlock` slots -- and the next
/// cooperative switch restored a corrupted `RiscvContext` (garbage `ra`/`sp`/
/// s-registers) and returned into it: an S-mode instruction page fault at a
/// garbage address, the kernel panic, and the SBI shutdown that takes QEMU
/// down with it. 64 KiB is the budget the 64 KiB boot stack already proves for
/// the same chain (the boot self-tests run it there every boot); the shared
/// trap stack in `trap.rs` (`TRAP_KERNEL_STACK_SIZE`) carries the same budget
/// for the boot-task path. Worst case 256 tasks x 64 KiB = 16 MiB of the
/// 64 MiB heap, and the spawn/reap churn reuses the blocks.
pub const STACK_SIZE: usize = 65536; // 64 KiB per kernel task stack

// ---------------------------------------------------------------------------
// Stack canary, exhaustion margin, and heap-bounded stack allocation
// ---------------------------------------------------------------------------
//
// WHY this exists: the 64 KiB stack budget (commit 00abf2c2) fixed the observed
// install-chain overflow EMPIRICALLY but was never formally proven, and
// nothing detected a chain that exceeds the budget again -- the overflow
// silently corrupted adjacent heap (live TCB slots and neighbouring task
// stacks) and only surfaced at the next cooperative switch, which restored a
// garbage `RiscvContext`. This module adds the missing evidence-based
// detection and hardening WITHOUT raising the budget:
//
// 1. CANARY: an 8-byte magic word at offset 0 of every task stack block --
//    the allocation base, i.e. the overflow end, because SP grows DOWN toward
//    it. The shared trap stack (`trap::TRAP_KERNEL_STACK`, which carries the
//    boot-spawned tasks' U-mode traps) gets the same canary at its base.
// 2. EXHAUSTION MARGIN: a pure predicate that fires when the live SP is
//    provably inside the current task's kernel-stack region with less than
//    `STACK_EXHAUSTION_MARGIN` bytes left. Checked on the deep paths (U-mode
//    ecall syscall entry, switch resume) so a chain about to exhaust fails
//    closed with a diagnostic BEFORE it corrupts adjacent memory. SPs that
//    cannot be attributed (boot stack, foreign region) skip the margin check,
//    so a nested trap mid-chain can never false-positive the guard.
// 3. HIGH-WATER: per-task minimum-SP tracking, compiled ONLY with the
//    `debug-control-plane` feature so development instrumentation can never
//    ship in a production image. Exposed via `dump_stack_high_water()` and
//    the boot self-test.
// 4. HEAP-BOUNDED ALLOCATION: `alloc_task_stack` is fallible (headroom
//    pre-check + `alloc::alloc::alloc` returning null on OOM). A spawn whose
//    stack allocation fails returns 0/false WITHOUT consuming pid-allocator
//    state, registering an IPC mailbox, or pushing a half-built TCB -- the
//    previous `Box::new` hit Rust's default OOM path (abort) before the IPC
//    check.

/// Canary word written at the overflow end (offset 0) of every task stack and
/// of the shared trap stack. Same value as the x86 kernel's `task::STACK_CANARY`
/// for cross-arch grep-ability.
pub const STACK_CANARY: u64 = 0xDEAD_BEEF_C0DE_CAFE;

/// Headroom (bytes) below which a deep path (U-mode syscall entry, switch
/// resume) fails closed instead of continuing toward exhaustion.
///
/// WHY 4 KiB: the fail-closed diagnostic (one short `println!` plus the panic
/// handler's banner) needs roughly 1-2 KiB of stack, and the trap frame push
/// is 288 B. 4 KiB leaves the diagnostic room to run while being far below any
/// legitimate syscall-entry headroom, so the guard cannot false-positive on a
/// healthy path.
pub const STACK_EXHAUSTION_MARGIN: usize = 4096;

/// Per-spawn heap reserve (bytes) on top of `STACK_SIZE` used by the advisory
/// headroom pre-check: the TCB, the IPC mailbox and neighbouring per-task
/// allocations must also fit after the stack is handed out.
pub const STACK_ALLOC_RESERVE: usize = 8 * 1024;

// Aggregate stack accounting: MAX_TASKS (256) x STACK_SIZE (64 KiB) = 16 MiB
// must fit in at most one quarter of the 64 MiB heap, leaving 48 MiB for every
// other kernel allocation. The shared trap stack lives in .bss, not the heap,
// and is accounted separately. The per-spawn STACK_ALLOC_RESERVE is advisory
// headroom for ONE spawn, not an aggregate term. A future budget change that
// breaks this accounting fails the build instead of exhausting the heap.
const _: () = {
    assert!(
        MAX_TASKS * STACK_SIZE <= crate::allocator::HEAP_SIZE / 4,
        "aggregate task-stack budget (MAX_TASKS * STACK_SIZE) must fit in HEAP_SIZE/4"
    );
    // Evidence floor: 16 KiB failed empirically (the install chain overflowed,
    // commit 00abf2c2); 64 KiB is the proven budget. Do not let the budget be
    // reduced below 32 KiB without new evidence -- the build refuses.
    assert!(STACK_SIZE >= 32 * 1024, "task stack budget floor: 16 KiB is proven inadequate");
};

/// Outcome of the exhaustion-margin predicate for one (stack region, SP) pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackHeadroom {
    /// SP cannot be attributed to this stack region (boot stack, a foreign
    /// region, or an address outside it). The canary checkpoints cover true
    /// overflow; the margin guard must not guess.
    Unattributed,
    /// SP is inside the region with at least `margin` bytes of headroom.
    Ok { free: usize },
    /// SP is inside the region with less than `margin` bytes of headroom:
    /// impending exhaustion -- the caller must fail closed.
    Exhausted { free: usize },
}

/// Pure exhaustion-margin predicate. `base` is the region base (overflow end),
/// `top` the region top, `sp` the live stack pointer. Allocation-free and
/// lock-free so it is testable from the boot self-test.
pub fn stack_headroom(base: u64, top: u64, sp: u64, margin: usize) -> StackHeadroom {
    if sp < base || sp >= top {
        return StackHeadroom::Unattributed;
    }
    let free = (sp - base) as usize;
    if free < margin {
        StackHeadroom::Exhausted { free }
    } else {
        StackHeadroom::Ok { free }
    }
}

/// Reads the canary word at the overflow end of a stack block.
/// `read_unaligned`: the block layout is align-1 by type; the unaligned read
/// is defined for any address and keeps the check total.
pub fn canary_at(stack_base: u64) -> Result<(), u64> {
    let found = unsafe { core::ptr::read_unaligned(stack_base as *const u64) };
    if found == STACK_CANARY {
        Ok(())
    } else {
        Err(found)
    }
}

/// Reads the live stack pointer.
#[inline]
pub fn current_sp() -> u64 {
    #[cfg(target_arch = "riscv64")]
    unsafe {
        let sp: u64;
        core::arch::asm!("mv {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags));
        sp
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        0
    }
}

/// Fallible per-task stack allocation (see module header, item 4). Returns
/// `None` on heap exhaustion so callers refuse the spawn consistently.
pub(crate) fn alloc_task_stack() -> Option<Box<[u8; STACK_SIZE]>> {
    if let Some(free) = crate::allocator::try_heap_free_bytes() {
        let required = STACK_SIZE + STACK_ALLOC_RESERVE;
        if free < required {
            crate::println!(
                "[STACK] task stack alloc refused: heap free {} B < required {} B (stack {} + reserve {}); spawn fails closed",
                free,
                required,
                STACK_SIZE,
                STACK_ALLOC_RESERVE
            );
            return None;
        }
    }
    let layout = match core::alloc::Layout::array::<u8>(STACK_SIZE) {
        Ok(l) => l,
        Err(_) => return None,
    };
    // `alloc::alloc::alloc` forwards to the global allocator and returns NULL
    // on exhaustion -- it does NOT route through `handle_alloc_error`/abort
    // (verified against library/alloc/src/alloc.rs in the pinned toolchain).
    let ptr = unsafe { alloc::alloc::alloc(layout) };
    if ptr.is_null() {
        crate::println!(
            "[STACK] task stack alloc returned null (heap exhausted); spawn fails closed"
        );
        return None;
    }
    unsafe {
        core::ptr::write(ptr as *mut [u8; STACK_SIZE], [0u8; STACK_SIZE]);
        let mut stack: Box<[u8; STACK_SIZE]> = Box::from_raw(ptr as *mut [u8; STACK_SIZE]);
        // Canary at the overflow end (offset 0): SP grows down toward it.
        (stack.as_mut_ptr() as *mut u64).write_unaligned(STACK_CANARY);
        Some(stack)
    }
}

// ---------------------------------------------------------------------------
// Stack guards: canary checkpoints, exhaustion margin, high-water recording
// ---------------------------------------------------------------------------

/// Dev-only one-shot markers proving the guard is armed on a real guarded
/// region (compiled out of production images; the journey boot log carries
/// them). Two flags so the self-test's switch-resume arming cannot consume
/// the evidence that the TRAP-ENTRY guard attributes to the shared trap
/// stack -- the region the boot-spawned tasks' U-mode syscalls (including
/// the console install transaction) actually run on.
#[cfg(feature = "debug-control-plane")]
static STACK_GUARD_ARMED_LOGGED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "debug-control-plane")]
static STACK_GUARD_ARMED_TRAP_LOGGED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Fail-closed diagnostic for a detected stack violation. Prints ONE short
/// line (the margin exists so this fits in the remaining headroom) and then
/// panics: a kernel whose task stack overflowed has already corrupted
/// adjacent heap, so continuing is not an option.
fn fail_closed_stack_violation(reason: &str, pid: u32, name: &str, sp: u64, base: u64, free: usize, extra: u64) -> ! {
    crate::println!(
        "[STACK] FATAL {}: pid={} name={} sp=0x{:X} base=0x{:X} free={}B margin={}B extra=0x{:X}",
        reason, pid, name, sp, base, free, STACK_EXHAUSTION_MARGIN, extra
    );
    panic!("kernel stack guard fired: {} (pid {} '{}')", reason, pid, name);
}

/// The kernel-stack region a task actually executes on: its heap-allocated
/// block, or -- for boot-spawned tasks whose `kstack_top` is the shared trap
/// stack top -- the shared trap stack itself.
pub fn task_stack_bounds(t: &TaskControlBlock) -> (usize, usize) {
    if t.kstack_top != 0 && t.kstack_top == crate::trap::kernel_stack_top() {
        return crate::trap::trap_stack_bounds();
    }
    let base = t.stack.as_ptr() as usize;
    (base, (base + STACK_SIZE) & !0xF)
}

/// Verifies the canary at the overflow end of the region a task executes on.
/// Pure read; no locks.
pub fn task_canary_status(t: &TaskControlBlock) -> Result<(), u64> {
    let (base, _) = task_stack_bounds(t);
    canary_at(base as u64)
}

/// Volatile-zeroes a task's entire kernel stack block before the block is
/// freed back to the allocator. WHY a full-block sweep: a task abandoned
/// mid-trap leaves its `TrapFrame` (the 288 B `trap_entry` push) plus handler
/// frames and the deepest cooperative-switch SP residue on this stack, and
/// the descended region is unbounded below the trap-entry frame (deep
/// syscall/dispatch chains run tens of KiB down), so a full sweep is the
/// only bound that needs no handler-depth estimate. Cost is one 64 KiB
/// volatile sweep per reap -- the same order the allocator already pays
/// zeroing the block in `alloc_task_stack`. Byte-wise volatile writes plus a
/// compiler fence mirror the context `zeroize` idiom: the sweep must not be
/// eliminated as a dead store to soon-freed memory, and the block is align-1
/// by type, so a byte sweep stays total regardless of allocator alignment.
///
/// NOTE: this scrubs the task's OWN heap stack block. Boot-registered tasks
/// whose `kstack_top` is the shared `.bss` trap stack (`task_stack_bounds`
/// attributes them there) keep their trap residue on that statically
/// allocated, never-freed, multi-task-shared region -- a per-task free-time
/// scrub cannot and must not touch it.
///
/// SAFETY (caller): must run only while NO hart can execute on `stack`. At
/// the `finish_reap` call site that is proven by the single-hart execution
/// model of the shipped image plus the reaping state machine -- see the
/// comment at the call site for the full ordering argument.
fn scrub_task_stack_for_reap(stack: &mut [u8; STACK_SIZE]) {
    for byte in stack.iter_mut() {
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    core::hint::black_box(stack.as_ptr());
}

/// Records `sp` as the new minimum for task `t` (dev builds only). Only SPs
/// that lie INSIDE the task's actual kernel-stack region (box stack or the
/// shared trap stack) are recorded: a resumed execution carrying the boot
/// context in a task TCB runs on the boot stack, and recording that SP would
/// poison the task's high-water with a foreign address.
#[cfg(feature = "debug-control-plane")]
#[inline]
fn record_min_sp_locked(t: &TaskControlBlock, sp: u64) {
    if sp == 0 {
        return;
    }
    let (base, top) = task_stack_bounds(t);
    if sp < base as u64 || sp >= top as u64 {
        return;
    }
    let _ = t.stack_min_sp.try_update(core::sync::atomic::Ordering::Relaxed, core::sync::atomic::Ordering::Relaxed, |cur| {
        if cur == 0 || sp < cur {
            Some(sp)
        } else {
            None
        }
    });
}

/// Best-effort high-water recording for the current task (dev builds only).
/// Uses `try_lock`: instrumentation must never add a blocking point to a trap
/// path, so a contended scheduler simply skips this sample.
#[cfg(feature = "debug-control-plane")]
pub fn record_stack_high_water(sp: u64) {
    if sp == 0 {
        return;
    }
    if let Some(sched) = SCHEDULER.try_lock() {
        if let Some(t) = sched.tasks.get(sched.current_task_idx) {
            record_min_sp_locked(t, sp);
        }
    }
}

/// Checks one task's stack at a checkpoint: canary always, exhaustion margin
/// when `check_margin` is set and the SP is attributable to the task's own
/// region. Fails closed (panic) on violation.
fn guard_task_stack(t: &TaskControlBlock, sp: u64, check_margin: bool) {
    let (base_usize, top_usize) = task_stack_bounds(t);
    let base = base_usize as u64;
    let top = top_usize as u64;
    if let Err(found) = canary_at(base) {
        fail_closed_stack_violation(
            "canary corrupted (stack overflow already happened)",
            t.id,
            t.name,
            sp,
            base,
            0,
            found,
        );
    }
    if check_margin {
        if let StackHeadroom::Exhausted { free } = stack_headroom(base, top, sp, STACK_EXHAUSTION_MARGIN) {
            fail_closed_stack_violation("impending stack exhaustion", t.id, t.name, sp, base, free, 0);
        }
    }
    #[cfg(feature = "debug-control-plane")]
    {
        if !STACK_GUARD_ARMED_LOGGED.swap(true, core::sync::atomic::Ordering::AcqRel) {
            crate::println!(
                "[STACK] guard armed: pid={} name={} base=0x{:X} top=0x{:X} margin={}B sp=0x{:X}",
                t.id,
                t.name,
                base,
                top,
                STACK_EXHAUSTION_MARGIN,
                sp
            );
        }
    }
}

/// Trap-entry guard. `tf_sp` is the address of the `TrapFrame`, i.e. the
/// kernel SP right after the 288-byte trap-frame push -- the deepest point
/// this checkpoint sees. Resolves the region the trap actually landed on
/// (the current task's kernel-stack region, with the shared trap stack as
/// fallback -- the lifecycle harness arms `sscratch` with the trap-stack top
/// for tasks whose TCB box stack is unused), verifies that region's canary,
/// and enforces the exhaustion margin ONLY for U-mode ecall syscalls
/// (`scause == 8`), the path the deep install chain runs under. Interrupts
/// and faults get the canary check only, so a nested trap mid-chain can never
/// be refused. Regions the SP cannot be attributed to (boot stack, foreign
/// memory) skip by design.
///
/// WHY `try_lock`: a synchronous exception can re-enter `trap_handler` while
/// this hart already holds `SCHEDULER` (e.g. a user-copy fault inside a
/// locked section); the guard must never add a self-deadlock point. A
/// contended lock means another hart is mid-switch -- skipping this sample is
/// the safe best-effort behavior; the next trap checks again.
pub fn stack_guard_on_trap_entry(tf_sp: u64, scause: u64) {
    #[cfg(feature = "debug-control-plane")]
    record_stack_high_water(tf_sp);
    let sched = match SCHEDULER.try_lock() {
        Some(s) => s,
        None => return,
    };
    let (pid, name) = match sched.tasks.get(sched.current_task_idx) {
        Some(t) => (t.id, t.name),
        None => (0u32, "<boot>"),
    };
    // Resolve the guarded region the trap landed on.
    let region: (u64, u64) = if let Some(t) = sched.tasks.get(sched.current_task_idx) {
        let (b, tp) = task_stack_bounds(t);
        if tf_sp >= b as u64 && tf_sp < tp as u64 {
            (b as u64, tp as u64)
        } else {
            let (tb, tt) = crate::trap::trap_stack_bounds();
            if tf_sp >= tb as u64 && tf_sp < tt as u64 {
                (tb as u64, tt as u64)
            } else {
                return; // unattributed
            }
        }
    } else {
        let (tb, tt) = crate::trap::trap_stack_bounds();
        if tf_sp >= tb as u64 && tf_sp < tt as u64 {
            (tb as u64, tt as u64)
        } else {
            return; // unattributed
        }
    };
    let (base, top) = region;
    if let Err(found) = canary_at(base) {
        fail_closed_stack_violation("canary corrupted (trap entry)", pid, name, tf_sp, base, 0, found);
    }
    if scause == 8 {
        // Environment call from U-mode: the syscall deep path.
        if let StackHeadroom::Exhausted { free } = stack_headroom(base, top, tf_sp, STACK_EXHAUSTION_MARGIN) {
            fail_closed_stack_violation("impending stack exhaustion", pid, name, tf_sp, base, free, 0);
        }
    }
    #[cfg(feature = "debug-control-plane")]
    {
        // Region-specific one-shot armed evidence: a trap that landed on the
        // shared trap stack (the boot-spawned tasks' U-mode syscall region)
        // arms its own marker so the boot log positively shows the trap-entry
        // guard attributing to the real syscall path.
        let on_trap_stack = base == crate::trap::trap_stack_bounds().0 as u64;
        let flag = if on_trap_stack {
            &STACK_GUARD_ARMED_TRAP_LOGGED
        } else {
            &STACK_GUARD_ARMED_LOGGED
        };
        if !flag.swap(true, core::sync::atomic::Ordering::AcqRel) {
            crate::println!(
                "[STACK] guard armed{}: pid={} name={} base=0x{:X} top=0x{:X} margin={}B trap_sp=0x{:X}",
                if on_trap_stack { " (trap stack)" } else { "" },
                pid,
                name,
                base,
                top,
                STACK_EXHAUSTION_MARGIN,
                tf_sp
            );
        }
    }
}

/// Switch-resume guard: runs on the resumed task's stack right after
/// `switch_context` returned -- the exact checkpoint the observed failure
/// needed (a corrupted neighbour `RiscvContext` restored by `switch_context`).
/// Checks the canary and the exhaustion margin against the LIVE SP.
pub fn stack_guard_on_switch_resume() {
    let sched = SCHEDULER.lock();
    let t = match sched.tasks.get(sched.current_task_idx) {
        Some(t) => t,
        None => return,
    };
    let sp = current_sp();
    #[cfg(feature = "debug-control-plane")]
    record_min_sp_locked(t, sp);
    guard_task_stack(t, sp, true);
}

/// Dev-only diagnostic: per-task kernel-stack high-water table (minimum SP
/// reached, bytes used, headroom to the overflow end). Compiled ONLY with the
/// `debug-control-plane` feature -- production images carry no high-water
/// instrumentation at all.
#[cfg(feature = "debug-control-plane")]
pub fn dump_stack_high_water() {
    let sched = match SCHEDULER.try_lock() {
        Some(s) => s,
        None => {
            crate::println!("[STACK-HW] high-water dump skipped: scheduler contended");
            return;
        }
    };
    crate::println!(
        "[STACK-HW] per-task kernel-stack high-water (dev instrumentation; min SP reached):"
    );
    for t in sched.tasks.iter() {
        let (base, top) = task_stack_bounds(t);
        let base = base as u64;
        let top = top as u64;
        let min_sp = t.stack_min_sp.load(core::sync::atomic::Ordering::Relaxed);
        if min_sp == 0 {
            crate::println!("[STACK-HW] pid={} name={} min_sp=<never-ran>", t.id, t.name);
        } else {
            let used = top.saturating_sub(min_sp);
            let headroom = min_sp.saturating_sub(base);
            let verdict = if headroom < STACK_EXHAUSTION_MARGIN as u64 {
                "WITHIN-MARGIN"
            } else {
                "ok"
            };
            crate::println!(
                "[STACK-HW] pid={} name={} min_sp=0x{:X} base=0x{:X} top=0x{:X} used={}B headroom={}B margin={}B {}",
                t.id,
                t.name,
                min_sp,
                base,
                top,
                used,
                headroom,
                STACK_EXHAUSTION_MARGIN,
                verdict
            );
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskId(pub usize);

#[derive(Debug, Clone, Copy, Default)]
#[repr(C, align(8))]
pub struct RiscvContext {
    /// Return address (x1 / ra): 8 bytes (offset 0)
    pub ra: u64,
    /// Stack pointer (x2 / sp): 8 bytes (offset 8)
    pub sp: u64,
    /// Frame pointer / callee-saved (x8 / s0): 8 bytes (offset 16)
    pub s0: u64,
    /// Callee-saved register (x9 / s1): 8 bytes (offset 24)
    pub s1: u64,
    /// Callee-saved registers (x18-x27 / s2-s11): 10 * 8 = 80 bytes (offset 32..112)
    pub s2_s11: [u64; 10],
    /// Full floating-point register file f0-f31 in standard RV64D/RV64F ABI: 32 * 8 = 256 bytes (offset 112..368)
    pub f: [u64; 32],
    /// Floating-point Control and Status Register FCSR: 8 bytes (offset 368..376)
    pub fcsr: u64,
}

// Compile-time verification of cooperative task switch layout, total size (376 bytes),
// 8-byte alignment, and exact field offsets.
//
// NOTE: Asynchronous trap and exception handling (interrupts, ecall syscall dispatch, page faults)
// uses `TrapFrame` in `trap.rs` with `sret`, `sepc`, `sstatus`, `scause`, and `stval`.
// `RiscvContext` represents strictly the synchronous, cooperative standard RISC-V ABI task context
// saved and restored across `switch_context` calls via standard `ret` (`jalr zero, 0(ra)`).
const _: () = {
    assert!(core::mem::size_of::<RiscvContext>() == 376);
    assert!(core::mem::align_of::<RiscvContext>() == 8);
    assert!(core::mem::offset_of!(RiscvContext, ra) == 0);
    assert!(core::mem::offset_of!(RiscvContext, sp) == 8);
    assert!(core::mem::offset_of!(RiscvContext, s0) == 16);
    assert!(core::mem::offset_of!(RiscvContext, s1) == 24);
    assert!(core::mem::offset_of!(RiscvContext, s2_s11) == 32);
    assert!(core::mem::offset_of!(RiscvContext, f) == 112);
    assert!(core::mem::offset_of!(RiscvContext, fcsr) == 368);
};

impl RiscvContext {
    pub const fn empty() -> Self {
        Self {
            ra: 0,
            sp: 0,
            s0: 0,
            s1: 0,
            s2_s11: [0u64; 10],
            f: [0u64; 32],
            fcsr: 0,
        }
    }

    /// Volatile-zeroizes the entire saved context (ra, sp, s0, s1, s2-s11, the
    /// full f0-f31 floating-point register file and fcsr) with volatile writes
    /// and a compiler fence, so LLVM dead-store elimination cannot elide the
    /// scrub of a terminated task's FP/GPR residue. Mirrors the AArch64 and x86
    /// kernels' terminate-time context scrub.
    ///
    /// WHY every byte of the struct: `RiscvContext` is `repr(C)` with no
    /// implicit padding (its 376 bytes are exactly its fields), so a
    /// whole-struct volatile sweep covers the layout `switch_context` saves and
    /// restores without touching the compile-time layout assertions.
    pub fn zeroize(&mut self) {
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(
                self as *mut Self as *mut u8,
                core::mem::size_of::<Self>(),
            )
        };
        for byte in bytes.iter_mut() {
            unsafe { core::ptr::write_volatile(byte, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        core::hint::black_box(bytes.as_ptr());
    }

    #[inline]
    pub fn ra(&self) -> u64 {
        self.ra
    }

    #[inline]
    pub fn set_ra(&mut self, val: u64) {
        self.ra = val;
    }

    #[inline]
    pub fn sp(&self) -> u64 {
        self.sp
    }

    #[inline]
    pub fn set_sp(&mut self, val: u64) {
        self.sp = val;
    }
}

/// Enables floating-point execution by setting `sstatus.FS` to Initial (0b01)
/// while ensuring Vector extension (`sstatus.VS` bits [10:9]) remains Off (0b00)
/// to strictly prevent silent vector state corruption.
pub fn init_fp() {
    #[cfg(target_arch = "riscv64")]
    unsafe {
        let mut sstatus: u64;
        core::arch::asm!("csrr {}, sstatus", out(reg) sstatus, options(nomem, nostack, preserves_flags));
        // Set FS bits [14:13] to Initial (0b01)
        sstatus &= !(3u64 << 13);
        sstatus |= 1u64 << 13;
        // Clear VS bits [10:9] to Off (0b00)
        sstatus &= !(3u64 << 9);
        core::arch::asm!("csrw sstatus, {}", in(reg) sstatus, options(nomem, nostack, preserves_flags));
    }
}

#[unsafe(naked)]
#[no_mangle]
pub unsafe extern "C" fn switch_context(old_ctx: *mut RiscvContext, new_ctx: *const RiscvContext) {
    core::arch::naked_asm!(
        // Ensure sstatus.FS is non-zero before executing FP save/restore instructions so
        // context switching from a trap path never raises an S-mode illegal instruction.
        "csrr t0, sstatus",
        "srli t1, t0, 13",
        "andi t1, t1, 3",
        "bnez t1, 1f",
        "li t1, (1 << 13)",
        "or t0, t0, t1",
        "csrw sstatus, t0",
        "1:",
        // a0 = old_ctx (*mut RiscvContext), a1 = new_ctx (*const RiscvContext)
        // 1. Save callee-saved GPRs to old_ctx (offset 0..112)
        "sd ra, 0(a0)",
        "sd sp, 8(a0)",
        "sd s0, 16(a0)",
        "sd s1, 24(a0)",
        "sd s2, 32(a0)",
        "sd s3, 40(a0)",
        "sd s4, 48(a0)",
        "sd s5, 56(a0)",
        "sd s6, 64(a0)",
        "sd s7, 72(a0)",
        "sd s8, 80(a0)",
        "sd s9, 88(a0)",
        "sd s10, 96(a0)",
        "sd s11, 104(a0)",

        // 2. Save full floating point register file f0-f31 (offset 112..368)
        "fsd f0, 112(a0)",
        "fsd f1, 120(a0)",
        "fsd f2, 128(a0)",
        "fsd f3, 136(a0)",
        "fsd f4, 144(a0)",
        "fsd f5, 152(a0)",
        "fsd f6, 160(a0)",
        "fsd f7, 168(a0)",
        "fsd f8, 176(a0)",
        "fsd f9, 184(a0)",
        "fsd f10, 192(a0)",
        "fsd f11, 200(a0)",
        "fsd f12, 208(a0)",
        "fsd f13, 216(a0)",
        "fsd f14, 224(a0)",
        "fsd f15, 232(a0)",
        "fsd f16, 240(a0)",
        "fsd f17, 248(a0)",
        "fsd f18, 256(a0)",
        "fsd f19, 264(a0)",
        "fsd f20, 272(a0)",
        "fsd f21, 280(a0)",
        "fsd f22, 288(a0)",
        "fsd f23, 296(a0)",
        "fsd f24, 304(a0)",
        "fsd f25, 312(a0)",
        "fsd f26, 320(a0)",
        "fsd f27, 328(a0)",
        "fsd f28, 336(a0)",
        "fsd f29, 344(a0)",
        "fsd f30, 352(a0)",
        "fsd f31, 360(a0)",

        // 3. Save FCSR floating-point status/control (offset 368)
        "frcsr t0",
        "sd t0, 368(a0)",

        // RESTORE from new_ctx (a1)
        // 1. Restore callee-saved GPRs (offset 0..112)
        "ld ra, 0(a1)",
        "ld sp, 8(a1)",
        "ld s0, 16(a1)",
        "ld s1, 24(a1)",
        "ld s2, 32(a1)",
        "ld s3, 40(a1)",
        "ld s4, 48(a1)",
        "ld s5, 56(a1)",
        "ld s6, 64(a1)",
        "ld s7, 72(a1)",
        "ld s8, 80(a1)",
        "ld s9, 88(a1)",
        "ld s10, 96(a1)",
        "ld s11, 104(a1)",

        // 2. Restore full floating point register file f0-f31 (offset 112..368)
        "fld f0, 112(a1)",
        "fld f1, 120(a1)",
        "fld f2, 128(a1)",
        "fld f3, 136(a1)",
        "fld f4, 144(a1)",
        "fld f5, 152(a1)",
        "fld f6, 160(a1)",
        "fld f7, 168(a1)",
        "fld f8, 176(a1)",
        "fld f9, 184(a1)",
        "fld f10, 192(a1)",
        "fld f11, 200(a1)",
        "fld f12, 208(a1)",
        "fld f13, 216(a1)",
        "fld f14, 224(a1)",
        "fld f15, 232(a1)",
        "fld f16, 240(a1)",
        "fld f17, 248(a1)",
        "fld f18, 256(a1)",
        "fld f19, 264(a1)",
        "fld f20, 272(a1)",
        "fld f21, 280(a1)",
        "fld f22, 288(a1)",
        "fld f23, 296(a1)",
        "fld f24, 304(a1)",
        "fld f25, 312(a1)",
        "fld f26, 320(a1)",
        "fld f27, 328(a1)",
        "fld f28, 336(a1)",
        "fld f29, 344(a1)",
        "fld f30, 352(a1)",
        "fld f31, 360(a1)",

        // 3. Restore FCSR (offset 368)
        "ld t0, 368(a1)",
        "fscsr t0",

        // 4. Return to restored return address (ra)
        "ret",
    );
}

/// Switches from a TERMINAL outgoing task to `new_ctx` WITHOUT saving the
/// departing task's CPU or floating-point state.
///
/// WHY this exists instead of calling `switch_context(old, new)` for a
/// terminating task: every terminal transition (`Scheduler::terminate_task`,
/// `exit_current*` via `terminate_and_park_user_task` in `trap.rs`, the
/// `SYS_EXIT` arm in `syscall.rs`) volatile-zeroizes the task's
/// `RiscvContext` under the scheduler lock before releasing it. A terminating
/// task that is the CURRENT task still performs one final cooperative
/// switch-out (`yield_now` / `try_yield_from_irq`); calling `switch_context`
/// there would execute the `sd ra..s11 / fsd f0-f31 / frcsr` save block and
/// write the dying task's live registers right back into its scrubbed TCB --
/// the switch-out re-save residue. This variant skips the save entirely and
/// restores only the incoming task, leaving the outgoing TCB's scrubbed
/// context untouched until reap drops the TCB.
///
/// Mirrors the x86 kernel's `switch_context_discard_prev` contract
/// (kernel/src/task/context.rs): (1) never write to the previous task's
/// context -- the x86 version likewise omits every `push`/`fxsave64 [prev]`
/// store; (2) never zeroize the outgoing context HERE -- the scrub belongs
/// to the terminal transition that holds the scheduler lock, exactly as x86
/// `prepare_terminate()` zeroizes the fxsave area before
/// `switch_context_discard_prev` runs; (3) restore the incoming task's full
/// context (ra, sp, s0-s11, f0-f31, fcsr) from `new_ctx`; (4) sanitize
/// caller-saved scratch registers (x86 zeroes all nine caller-saved GPRs
/// before `ret`; here a0-a7 and t0-t6, which include the context pointer in
/// a0) so the resumed task cannot read kernel context addresses out of
/// volatile registers; (5) `ret` into the restored ra. The incoming task
/// resumes exactly where its own previous `switch_context` left off (its
/// `ra` was saved by a NORMAL switch at its switch-out), so the resume point
/// is unchanged from the normal path.
///
/// SAFETY: `new_ctx` must point to a fully initialized incoming
/// `RiscvContext` whose `ra` is the resume address and whose `sp` is a valid
/// stack. The caller MUST have established under `SCHEDULER.lock()` -- the
/// same lock discipline as `prepare_switch` -- that the outgoing task is in
/// a terminal-or-reaping state (`Terminated`/`Exited`/`Reaping`/
/// `ReapFailed`) and will never be resumed.
///
/// WHY the reaping states qualify (the dead-context invariant): every
/// transition INTO `Terminated`/`Exited` volatile-scrubs the context
/// (`Scheduler::terminate_task`, `exit_current*` via
/// `terminate_and_park_user_task` in `trap.rs`), and `begin_reap` only
/// targets tasks already in `Terminated`/`Exited`/`ReapFailed`. From
/// `Reaping` the only exits are `finish_reap` (TCB removed) or
/// `abort_reap` -> `ReapFailed` (retryable reap); from `ReapFailed` the only
/// exit is a `begin_reap` retry. No path transitions `Reaping`/`ReapFailed`
/// back to `Ready`/`Running`: incoming selection requires `Ready`, the only
/// `-> Ready` transition is `Running -> Ready` in the switch commit, and the
/// only READ of any task `context` in the kernel is the incoming restore
/// inside `switch_context`. A reaping task can therefore only ever be the
/// OUTGOING side of a switch -- on a multi-hart future, the remote-kill
/// window where `begin_reap` moves a just-terminated task before its own
/// hart switches away -- and the outgoing side never resumes. Discarding its
/// switch-out save cannot corrupt anything and keeps the terminal scrub
/// intact.
///
/// The outgoing task's stack frame, registers and context are abandoned
/// here; discarding a `Ready`/`Running` outgoing task would corrupt it,
/// which is why the decision is taken from the committed scheduler state at
/// switch time, never from a stale flag.
#[unsafe(naked)]
pub unsafe extern "C" fn switch_context_discard_prev(new_ctx: *const RiscvContext) -> ! {
    core::arch::naked_asm!(
        // a0 = new_ctx. NO save block: the outgoing task's state is
        // deliberately not written anywhere -- its scrubbed RiscvContext
        // must stay scrubbed until reap drops the TCB.
        // Ensure sstatus.FS is non-zero before executing FP restore
        // instructions so context switching from a trap path never raises an
        // S-mode illegal instruction (identical preamble to switch_context).
        "csrr t0, sstatus",
        "srli t1, t0, 13",
        "andi t1, t1, 3",
        "bnez t1, 1f",
        "li t1, (1 << 13)",
        "or t0, t0, t1",
        "csrw sstatus, t0",
        "1:",
        // 1. Restore callee-saved GPRs (offset 0..112)
        "ld ra, 0(a0)",
        "ld sp, 8(a0)",
        "ld s0, 16(a0)",
        "ld s1, 24(a0)",
        "ld s2, 32(a0)",
        "ld s3, 40(a0)",
        "ld s4, 48(a0)",
        "ld s5, 56(a0)",
        "ld s6, 64(a0)",
        "ld s7, 72(a0)",
        "ld s8, 80(a0)",
        "ld s9, 88(a0)",
        "ld s10, 96(a0)",
        "ld s11, 104(a0)",

        // 2. Restore full floating point register file f0-f31 (offset 112..368)
        "fld f0, 112(a0)",
        "fld f1, 120(a0)",
        "fld f2, 128(a0)",
        "fld f3, 136(a0)",
        "fld f4, 144(a0)",
        "fld f5, 152(a0)",
        "fld f6, 160(a0)",
        "fld f7, 168(a0)",
        "fld f8, 176(a0)",
        "fld f9, 184(a0)",
        "fld f10, 192(a0)",
        "fld f11, 200(a0)",
        "fld f12, 208(a0)",
        "fld f13, 216(a0)",
        "fld f14, 224(a0)",
        "fld f15, 232(a0)",
        "fld f16, 240(a0)",
        "fld f17, 248(a0)",
        "fld f18, 256(a0)",
        "fld f19, 264(a0)",
        "fld f20, 272(a0)",
        "fld f21, 280(a0)",
        "fld f22, 288(a0)",
        "fld f23, 296(a0)",
        "fld f24, 304(a0)",
        "fld f25, 312(a0)",
        "fld f26, 320(a0)",
        "fld f27, 328(a0)",
        "fld f28, 336(a0)",
        "fld f29, 344(a0)",
        "fld f30, 352(a0)",
        "fld f31, 360(a0)",

        // 3. Restore FCSR (offset 368)
        "ld t0, 368(a0)",
        "fscsr t0",

        // 4. Sanitize caller-saved scratch registers (x86 zeroes all
        // caller-saved GPRs before ret): a0 holds the context pointer,
        // a0-a7/t0-t6 are volatile across the switch by the RISC-V ABI. The
        // resumed task continues at its own saved ra -- a call boundary --
        // so every one of these is dead by definition; only ra/sp/s0-s11/
        // f0-f31/fcsr carry meaning across a cooperative switch and all were
        // restored above.
        "li a0, 0",
        "li a1, 0",
        "li a2, 0",
        "li a3, 0",
        "li a4, 0",
        "li a5, 0",
        "li a6, 0",
        "li a7, 0",
        "li t0, 0",
        "li t1, 0",
        "li t2, 0",
        "li t3, 0",
        "li t4, 0",
        "li t5, 0",
        "li t6, 0",

        // 5. Return to restored return address (ra)
        "ret",
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    Ready,
    Running,
    Blocked,
    Terminated,
    Exited,
    Reaping,
    ReapFailed,
}

use crate::capability::CapabilityTable;

pub struct TaskControlBlock {
    pub id: u32,
    pub parent_id: u32,
    pub name: &'static str,
    pub state: TaskState,
    pub context: RiscvContext,
    pub stack: Box<[u8; STACK_SIZE]>,
    pub cap_table: CapabilityTable,
    pub cpu_ticks: u64,
    pub priority: u8,
    pub address_space: Option<crate::mmu::UserAddressSpace>,
    pub page_table: Option<usize>, // SATP
    pub user_entry: usize,
    pub user_stack_top: usize,
    pub kstack_top: usize,
    pub exit_code: Option<i32>,
    pub generation: u32,
    pub is_service: bool,
    pub service_id: Option<u8>,
    pub service_generation: Option<u32>,
    /// Dev-only kernel-stack high-water mark (minimum SP reached). Compiled
    /// ONLY with the `debug-control-plane` feature; production TCBs carry no
    /// instrumentation. 0 = never recorded.
    #[cfg(feature = "debug-control-plane")]
    pub stack_min_sp: core::sync::atomic::AtomicU64,
}

impl TaskControlBlock {
    pub fn capabilities(&self) -> &CapabilityTable {
        &self.cap_table
    }

    pub fn capabilities_mut(&mut self) -> &mut CapabilityTable {
        &mut self.cap_table
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReapHandle {
    pub pid: u32,
    pub generation: u32,
    pub exit_code: i32,
}

pub struct Scheduler {
    pub tasks: Vec<TaskControlBlock>,
    pub current_task_idx: usize,
    pub next_pid: u32,
}

pub const MAX_TASKS: usize = 256;
pub const INVALID_PID: u32 = u32::MAX;
pub const SUPERVISOR_PID: u32 = 0xFFFF_FFFE;
pub const REAP_EVACUATION_MAX_SPINS: usize = 1000;

pub fn is_reserved_pid(pid: u32) -> bool {
    pid == 0 || pid == SUPERVISOR_PID || pid == INVALID_PID
}

fn aspace_is_evacuated(aspace: &crate::mmu::UserAddressSpace) -> bool {
    let active = aspace.active_harts();
    let executed = aspace.executed_harts.load(core::sync::atomic::Ordering::Acquire);
    let acknowledged = aspace.acknowledged_harts.load(core::sync::atomic::Ordering::Acquire);
    let unacknowledged = executed & !acknowledged;
    active == 0 && unacknowledged == 0
}

impl Scheduler {
    pub const fn new() -> Self {
        Self {
            tasks: Vec::new(),
            current_task_idx: 0,
            next_pid: 1,
        }
    }

    pub fn current_pid(&self) -> u32 {
        if self.current_task_idx < self.tasks.len() {
            self.tasks[self.current_task_idx].id
        } else {
            INVALID_PID
        }
    }

    pub fn current_task_id(&self) -> TaskId {
        TaskId(self.current_pid() as usize)
    }

    pub fn allocate_pid(&mut self) -> Option<u32> {
        let start = if is_reserved_pid(self.next_pid) { 1 } else { self.next_pid };
        let mut candidate = start;
        loop {
            if !is_reserved_pid(candidate) && !self.tasks.iter().any(|t| t.id == candidate) {
                let mut next = candidate.wrapping_add(1);
                if is_reserved_pid(next) {
                    next = 1;
                }
                self.next_pid = next;
                return Some(candidate);
            }
            candidate = candidate.wrapping_add(1);
            if is_reserved_pid(candidate) {
                candidate = 1;
            }
            if candidate == start {
                return None;
            }
        }
    }

    pub fn remove_task_at(&mut self, pos: usize) -> TaskControlBlock {
        let removed = self.tasks.remove(pos);
        if pos < self.current_task_idx {
            self.current_task_idx = self.current_task_idx.saturating_sub(1);
        } else if self.current_task_idx >= self.tasks.len() && !self.tasks.is_empty() {
            self.current_task_idx = self.tasks.len() - 1;
        }
        removed
    }

    pub fn exit_current(&mut self) -> bool {
        self.exit_current_with_code(0)
    }

    pub fn exit_current_with_code(&mut self, code: i32) -> bool {
        if self.current_task_idx < self.tasks.len() {
            let task = &mut self.tasks[self.current_task_idx];
            task.state = TaskState::Exited;
            task.generation = task.generation.wrapping_add(1);
            if task.exit_code.is_none() {
                task.exit_code = Some(code);
            }
            true
        } else {
            false
        }
    }

    pub fn terminate_task(&mut self, caller_pid: u32, is_supervisor: bool, target_pid: u32) -> Result<(), i64> {
        if target_pid == 0 {
            return Err(-22); // -EINVAL
        }
        let pos = self.tasks.iter().position(|t| t.id == target_pid).ok_or(-3)?; // -ESRCH
        let task = &mut self.tasks[pos];
        if !is_supervisor && task.parent_id != caller_pid && task.id != caller_pid {
            return Err(-13); // -EACCES
        }
        if task.state == TaskState::Terminated || task.state == TaskState::Exited || task.state == TaskState::Reaping {
            return Ok(());
        }
        task.state = TaskState::Terminated;
        task.generation = task.generation.wrapping_add(1);
        task.exit_code = Some(-15); // SIGTERM
        // Scrub the terminated task's saved context before the TCB can be
        // released: the context carries this task's return/stack/frame
        // pointers, callee-saved GPRs and the full f0-f31 FP register file,
        // and a terminated task is never scheduled in again, so nothing reads
        // it before reap drops the TCB. Volatile writes keep the scrub from
        // being eliminated as a dead store. Mirrors the AArch64 kernel's
        // terminate-time context scrub; the state flip alone left the residue
        // in the reusable TCB memory.
        task.context.zeroize();
        Ok(())
    }

    pub fn begin_reap(&mut self, caller_pid: u32, is_supervisor: bool, target_pid: u32) -> Result<ReapHandle, i64> {
        let curr_pid = self.current_pid();
        if target_pid != 0 && target_pid == caller_pid {
            return Err(-16); // -EBUSY: caller cannot reap itself
        }
        if target_pid != 0 && target_pid == curr_pid {
            return Err(-16); // -EBUSY: cannot reap active process currently on stack
        }

        let pos = self.tasks.iter().position(|t| {
            (target_pid == 0 || t.id == target_pid)
                && (target_pid != 0 || t.id != caller_pid)
                && (target_pid != 0 || t.id != 0)
                && (target_pid != 0 || is_supervisor || t.parent_id == caller_pid)
                && (t.state == TaskState::Terminated || t.state == TaskState::Exited || t.state == TaskState::ReapFailed)
        }).ok_or(-30i64)?;

        let task = &mut self.tasks[pos];
        if !is_supervisor && task.parent_id != caller_pid {
            return Err(-13); // -EACCES: caller does not own this child and lacks supervisor capability
        }

        task.state = TaskState::Reaping;
        task.generation = task.generation.wrapping_add(1);
        if let Some(ref aspace) = task.address_space {
            aspace
                .lifecycle
                .fetch_or(crate::mmu::LIFECYCLE_CLOSING_BIT, core::sync::atomic::Ordering::Release);
        }
        let handle = ReapHandle {
            pid: task.id,
            generation: task.generation,
            exit_code: task.exit_code.unwrap_or(0),
        };
        // Keep task.address_space attached so remote prepare_switch() can observe and deactivate it.
        Ok(handle)
    }

    pub fn detach_reaping_aspace(&mut self, handle: ReapHandle) -> Result<Option<crate::mmu::UserAddressSpace>, i64> {
        let pos = self.tasks.iter().position(|t| {
            t.id == handle.pid && t.generation == handle.generation && t.state == TaskState::Reaping
        }).ok_or(-3i64)?;

        if let Some(ref aspace) = self.tasks[pos].address_space {
            if !aspace_is_evacuated(aspace) {
                self.tasks[pos].state = TaskState::ReapFailed;
                self.tasks[pos].generation = self.tasks[pos].generation.wrapping_add(1);
                return Err(-16); // -EBUSY: hart still active or unacknowledged
            }
        }

        Ok(self.tasks[pos].address_space.take())
    }

    pub fn finish_reap(&mut self, handle: ReapHandle) -> Result<i32, i64> {
        let pos = self.tasks.iter().position(|t| {
            t.id == handle.pid && t.generation == handle.generation && t.state == TaskState::Reaping
        }).ok_or(-3i64)?;

        let mut removed = self.remove_task_at(pos);
        // Reap checkpoint: verify the canary BEFORE the stack region is freed
        // and potentially reused. A corrupted canary means this task's stack
        // overflowed at some point and adjacent heap may already be damaged;
        // fail closed loudly instead of recycling corrupted memory silently.
        if let Err(found) = task_canary_status(&removed) {
            fail_closed_stack_violation(
                "canary corrupted (task reap)",
                removed.id,
                removed.name,
                0,
                task_stack_bounds(&removed).0 as u64,
                0,
                found,
            );
        }
        // Residue scrub: the canary above only DETECTS overflow; it never
        // removes the live-register copies (TrapFrame + handler frames +
        // deepest switch SP) a task abandoned mid-trap left on this stack.
        // Zero the full block BEFORE the TCB is dropped at scope end and the
        // memory is recycled. SAFETY -- no hart can be on this stack here:
        // (1) state == Reaping was just re-validated by the position search
        // above; `begin_reap` refuses the current task and a Reaping task is
        // never schedulable (prepare_switch selects `Ready` only, and no path
        // returns a reaping state to `Ready`), so the task was never current
        // since `begin_reap` and its stack is touched only while current;
        // (2) the shipped image executes tasks on a SINGLE hart (no secondary
        // hart bring-up exists; the boot harness runs `-smp 1`), and this
        // runs under `SCHEDULER` (`IrqSpinLock`, SIE masked), so no trap or
        // switch can interleave with the sweep -- the reaper is the current
        // task on its own stack; (3) timer traps attribute to the CURRENT
        // task's `kstack_top` via `sscratch`, never to a non-current task's
        // block. FUTURE SMP PRECONDITION: a multi-hart bring-up must add
        // per-task departure tracking (an aarch64-style `switching_out`/
        // `running_cpu` pair gated here) BEFORE this scrub is safe again --
        // the aspace evacuation ack is set inside `prepare_switch` under the
        // lock, i.e. BEFORE the departing hart has physically left the
        // outgoing task's stack, so aspace evacuation alone does not prove
        // the stack idle on a second hart.
        scrub_task_stack_for_reap(&mut removed.stack);
        crate::println!("[REAP] Reclaimed user address space and frames for PID {}", removed.id);
        crate::ipc::IPC_ROUTER.lock().unregister_task(removed.id);
        crate::vfs::GLOBAL_VFS.lock().cleanup_task(removed.id);
        crate::display::SURFACE_MANAGER.lock().destroy_surfaces_owned_by(removed.id);
        crate::input_queue::INPUT_QUEUE.lock().clear_for_task(removed.id);
        Ok(handle.exit_code)
    }

    pub fn abort_reap(&mut self, handle: ReapHandle, aspace: Option<crate::mmu::UserAddressSpace>) {
        if let Some(pos) = self.tasks.iter().position(|t| {
            t.id == handle.pid && t.generation == handle.generation && t.state == TaskState::Reaping
        }) {
            if let Some(a) = aspace {
                self.tasks[pos].address_space = Some(a);
            }
            self.tasks[pos].state = TaskState::ReapFailed;
            self.tasks[pos].generation = self.tasks[pos].generation.wrapping_add(1);
        }
    }

    pub fn reap_task(&mut self, caller_pid: u32, is_supervisor: bool, target_pid: u32) -> Result<i32, i64> {
        let handle = self.begin_reap(caller_pid, is_supervisor, target_pid)?;
        let mut aspace_opt = self.detach_reaping_aspace(handle)?;
        if let Some(ref mut aspace) = aspace_opt {
            if let Err(e) = aspace.destroy_fallible() {
                crate::println!("[REAP ERROR] Failed to destroy user address space for PID {}: {:?}", handle.pid, e);
                self.abort_reap(handle, aspace_opt);
                return Err(-16); // -EBUSY: teardown failed; preserve task and do not emit success log
            }
        }
        self.finish_reap(handle)
    }

    pub fn add_task(
        &mut self,
        _id: TaskId,
        satp: usize,
        entry_point: usize,
        user_sp: usize,
        kstack_top: usize,
    ) -> bool {
        if self.tasks.len() >= MAX_TASKS {
            return false;
        }
        if is_reserved_pid(_id.0 as u32) {
            return false;
        }
        let task_id = _id.0 as u32;
        if self.tasks.iter().any(|t| t.id == task_id) {
            return false; // Prevent duplicate task registration
        }
        // Heap-bounded fallible stack allocation: heap exhaustion refuses the
        // registration cleanly instead of aborting through the default OOM
        // path. Done before any pid-allocator state moves so a refused spawn
        // leaves the scheduler exactly as it found it.
        let Some(stack) = alloc_task_stack() else {
            return false;
        };
        if self.next_pid <= task_id {
            self.next_pid = task_id.wrapping_add(1);
            if is_reserved_pid(self.next_pid) {
                self.next_pid = 1;
            }
        }
        let mut context = RiscvContext::default();
        context.set_sp(kstack_top as u64);
        context.set_ra(user_process_entry as *const () as usize as u64);

        let mut cap_table = CapabilityTable::new();
        let _ = cap_table.mint(crate::capability::CapabilityType::SerialOutput, crate::capability::Rights::WRITE, None);
        let _ = cap_table.mint(crate::capability::CapabilityType::EventPoll, crate::capability::Rights::READ, None);
        let _ = cap_table.mint(crate::capability::CapabilityType::DisplayServer, crate::capability::Rights::WRITE | crate::capability::Rights::ADMIN, None);
        let _ = cap_table.mint(crate::capability::CapabilityType::SystemResource, crate::capability::Rights::READ | crate::capability::Rights::WRITE | crate::capability::Rights::ADMIN, None);

        self.tasks.push(TaskControlBlock {
            id: task_id,
            parent_id: 0,
            name: "primordial_init",
            state: TaskState::Running,
            context,
            stack,
            cap_table,
            cpu_ticks: 0,
            priority: 1,
            address_space: None,
            page_table: Some(satp),
            user_entry: entry_point,
            user_stack_top: user_sp,
            kstack_top,
            exit_code: None,
            generation: 1,
            is_service: false,
            service_id: None,
            service_generation: None,
            #[cfg(feature = "debug-control-plane")]
            stack_min_sp: core::sync::atomic::AtomicU64::new(0),
        });
        true
    }

    pub fn spawn_user_process(
        &mut self,
        parent_id: u32,
        name: &'static str,
        entry_point: usize,
        user_sp: usize,
        address_space: Option<crate::mmu::UserAddressSpace>,
        cap_table: CapabilityTable,
    ) -> u32 {
        if self.tasks.len() >= MAX_TASKS {
            return 0;
        }
        // Heap-bounded fallible stack allocation first: consistent failure,
        // no pid consumed and no half-created task on heap exhaustion.
        let Some(stack) = alloc_task_stack() else {
            return 0;
        };
        let task_id = match self.allocate_pid() {
            Some(id) => id,
            None => return 0,
        };

        let kernel_sp = ((stack.as_ptr() as usize) + STACK_SIZE) & !0x0F;

        let mut context = RiscvContext::default();
        context.set_sp(kernel_sp as u64);
        context.set_ra(user_process_entry as *const () as usize as u64);

        if !crate::ipc::IPC_ROUTER.lock().register_task(task_id) {
            return 0;
        }

        let satp = address_space.as_ref().map(|a| a.satp);

        if self.tasks.is_empty() && self.current_task_idx == 0 {
            self.current_task_idx = usize::MAX;
        }
        self.tasks.push(TaskControlBlock {
            id: task_id,
            parent_id,
            name,
            state: TaskState::Ready,
            context,
            stack,
            cap_table,
            cpu_ticks: 0,
            priority: 1,
            address_space,
            page_table: satp,
            user_entry: entry_point,
            user_stack_top: user_sp,
            kstack_top: kernel_sp,
            exit_code: None,
            generation: 1,
            is_service: false,
            service_id: None,
            service_generation: None,
            #[cfg(feature = "debug-control-plane")]
            stack_min_sp: core::sync::atomic::AtomicU64::new(0),
        });
        task_id
    }

    pub(crate) fn spawn_service_process(
        &mut self,
        service_id: u8,
        generation: u32,
        name: &'static str,
        entry_point: usize,
        user_sp: usize,
        address_space: Option<crate::mmu::UserAddressSpace>,
        cap_table: CapabilityTable,
    ) -> u32 {
        if generation == 0 || !crate::services::is_valid_service_id(service_id) {
            return 0;
        }
        if self.tasks.len() >= MAX_TASKS {
            return 0;
        }
        // Heap-bounded fallible stack allocation first: consistent failure,
        // no pid consumed and no half-created task on heap exhaustion.
        let Some(stack) = alloc_task_stack() else {
            return 0;
        };
        let task_id = match self.allocate_pid() {
            Some(id) => id,
            None => return 0,
        };

        let kernel_sp = ((stack.as_ptr() as usize) + STACK_SIZE) & !0x0F;

        let mut context = RiscvContext::default();
        context.set_sp(kernel_sp as u64);
        context.set_ra(user_process_entry as *const () as usize as u64);

        if !crate::ipc::IPC_ROUTER.lock().register_task(task_id) {
            return 0;
        }

        let satp = address_space.as_ref().map(|a| a.satp);

        if self.tasks.is_empty() && self.current_task_idx == 0 {
            self.current_task_idx = usize::MAX;
        }
        self.tasks.push(TaskControlBlock {
            id: task_id,
            parent_id: SUPERVISOR_PID,
            name,
            state: TaskState::Ready,
            context,
            stack,
            cap_table,
            cpu_ticks: 0,
            priority: 1,
            address_space,
            page_table: satp,
            user_entry: entry_point,
            user_stack_top: user_sp,
            kstack_top: kernel_sp,
            exit_code: None,
            generation: 1,
            is_service: true,
            service_id: Some(service_id),
            service_generation: Some(generation),
            #[cfg(feature = "debug-control-plane")]
            stack_min_sp: core::sync::atomic::AtomicU64::new(0),
        });
        task_id
    }

    /// Returns `(Some(old_ctx), Some(new_ctx), discard_prev)` for the
    /// committed cooperative switch, or `(None, None, false)` when no switch
    /// is due. `discard_prev` is true when the OUTGOING task is terminal or
    /// reaping (`Terminated`/`Exited`/`Reaping`/`ReapFailed`): it will never
    /// be resumed (scheduling only selects `Ready` tasks and no path returns
    /// a terminal or reaping state to `Ready` -- see the dead-context
    /// invariant on `switch_context_discard_prev`), its `RiscvContext` was
    /// scrubbed at the terminal transition, and the caller must therefore
    /// use `switch_context_discard_prev` so the switch-out cannot re-save
    /// live registers over the scrub. `Reaping`/`ReapFailed` close the
    /// multi-hart window where `begin_reap` moves a just-terminated task
    /// before its own hart switches away from it. The flag is read from the
    /// committed scheduler state under this same lock -- never from a stale
    /// caller-side flag. Mirrors the x86 `prepare_terminate` +
    /// `switch_context_discard_prev` split.
    pub fn prepare_switch(
        &mut self,
    ) -> (Option<*mut RiscvContext>, Option<*const RiscvContext>, bool) {
        if self.tasks.len() <= 1 {
            return (None, None, false);
        }

        let curr_idx = self.current_task_idx;
        let mut next_idx = (curr_idx + 1) % self.tasks.len();
        let mut count = 0;
        while self.tasks[next_idx].state != TaskState::Ready && count < self.tasks.len() {
            next_idx = (next_idx + 1) % self.tasks.len();
            count += 1;
        }

        if curr_idx == next_idx || self.tasks[next_idx].state != TaskState::Ready {
            return (None, None, false);
        }

        // Transactional: Validate and activate incoming address space BEFORE committing any state transitions!
        if curr_idx != next_idx {
            if let Some(ref aspace) = self.tasks[next_idx].address_space {
                if let Err(e) = aspace.try_activate() {
                    crate::println!("[SCHED] Activation failed for PID {}: {:?}. Aborting switch transaction without state changes.", self.tasks[next_idx].id, e);
                    return (None, None, false);
                }
                // Incoming address space is now active in SATP; deactivate outgoing tracking without overwriting SATP:
                if let Some(ref out_aspace) = self.tasks[curr_idx].address_space {
                    out_aspace.deactivate_after_switch();
                }
            } else {
                // Incoming task runs without user address space: deactivate outgoing (which switches SATP to kernel)
                if let Some(ref out_aspace) = self.tasks[curr_idx].address_space {
                    out_aspace.deactivate();
                } else {
                    unsafe {
                        crate::mmu::switch_to_kernel_satp();
                    }
                }
            }
        }

        // Commit transaction
        if self.tasks[curr_idx].state == TaskState::Running {
            self.tasks[curr_idx].state = TaskState::Ready;
        }
        self.tasks[next_idx].state = TaskState::Running;
        self.tasks[next_idx].cpu_ticks += 1;
        self.current_task_idx = next_idx;

        // Terminal-or-reaping outgoing task: it stays terminal/reaping across
        // the commit above (only Running flips to Ready), it will never be
        // resumed (dead-context invariant on `switch_context_discard_prev`),
        // and its context was scrubbed at the terminal transition -- the
        // switch must DISCARD the outgoing context, not save over it.
        let discard_prev = matches!(
            self.tasks[curr_idx].state,
            TaskState::Terminated | TaskState::Exited | TaskState::Reaping | TaskState::ReapFailed
        );

        let old_ctx = &mut self.tasks[curr_idx].context as *mut RiscvContext;
        let new_ctx = &self.tasks[next_idx].context as *const RiscvContext;

        (Some(old_ctx), Some(new_ctx), discard_prev)
    }
}

pub fn reap_task_locksafe(caller_pid: u32, is_supervisor: bool, target_pid: u32) -> Result<i32, i64> {
    // Stage 1: Mark target Reaping under lock while keeping address_space attached.
    let handle = {
        let mut sched = SCHEDULER.lock();
        sched.begin_reap(caller_pid, is_supervisor, target_pid)?
    };

    // Stage 2: Bounded lock-free evacuation polling so remote harts can run prepare_switch() + deactivate().
    let mut evacuated = false;
    for _ in 0..REAP_EVACUATION_MAX_SPINS {
        let check = {
            let sched = SCHEDULER.lock();
            match sched.tasks.iter().find(|t| {
                t.id == handle.pid && t.generation == handle.generation && t.state == TaskState::Reaping
            }) {
                Some(task) => match task.address_space {
                    Some(ref aspace) => Ok(aspace_is_evacuated(aspace)),
                    None => Ok(true),
                },
                None => Err(-3i64),
            }
        };
        match check {
            Ok(true) => {
                evacuated = true;
                break;
            }
            Ok(false) => core::hint::spin_loop(),
            Err(e) => return Err(e),
        }
    }

    if !evacuated {
        let mut sched = SCHEDULER.lock();
        sched.abort_reap(handle, None);
        return Err(-16); // -EBUSY: remote hart failed to evacuate/acknowledge in time
    }

    // Stage 3: Reacquire lock, revalidate handle and evacuation, and detach address_space.
    let mut aspace_opt = {
        let mut sched = SCHEDULER.lock();
        sched.detach_reaping_aspace(handle)?
    };

    // Stage 4: Destroy detached address space outside SCHEDULER.lock().
    let teardown_res = if let Some(ref mut aspace) = aspace_opt {
        aspace.destroy_fallible()
    } else {
        Ok(())
    };

    // Stage 5: Finalize under lock.
    match teardown_res {
        Ok(()) => {
            let mut sched = SCHEDULER.lock();
            sched.finish_reap(handle)
        }
        Err(e) => {
            crate::println!("[REAP ERROR] Failed to destroy user address space for PID {}: {:?}", handle.pid, e);
            let mut sched = SCHEDULER.lock();
            sched.abort_reap(handle, aspace_opt);
            Err(-16) // -EBUSY
        }
    }
}

/// Reaps a supervisor-managed service task.
/// Validates caller's `ServiceLifecycleToken` against the live service registry and scheduler TCB.
/// Rejects non-service tasks, stale tokens, and wrong service IDs with -EPERM (-1).
pub(crate) fn reap_service_task(token: &crate::services::ServiceLifecycleToken) -> Result<i32, i64> {
    if !token.verify_live() {
        return Err(-1); // -EPERM
    }
    let target_pid = token.pid();
    if is_reserved_pid(target_pid) {
        return Err(-22); // -EINVAL
    }
    {
        let sched = SCHEDULER.lock();
        let t = match sched.tasks.iter().find(|t| t.id == target_pid) {
            Some(t) => t,
            None => return Err(-30), // -ESRCH
        };
        if !t.is_service || t.service_id != Some(token.service_id()) || t.service_generation != Some(token.generation()) || t.parent_id != SUPERVISOR_PID {
            return Err(-1); // -EPERM
        }
    }
    reap_task_locksafe(SUPERVISOR_PID, true, target_pid)
}

/// Terminates a supervisor-managed service task.
/// Validates caller's `ServiceLifecycleToken` against the live service registry and scheduler TCB.
/// Rejects non-service tasks, stale tokens, and wrong service IDs with -EPERM (-1).
pub(crate) fn terminate_service_task(
    sched: &mut Scheduler,
    token: &crate::services::ServiceLifecycleToken,
) -> Result<(), i64> {
    if !token.verify_live() {
        return Err(-1); // -EPERM
    }
    let target_pid = token.pid();
    if is_reserved_pid(target_pid) {
        return Err(-22); // -EINVAL
    }
    let t = match sched.tasks.iter().find(|t| t.id == target_pid) {
        Some(t) => t,
        None => return Err(-3), // -ESRCH
    };
    if !t.is_service || t.service_id != Some(token.service_id()) || t.service_generation != Some(token.generation()) || t.parent_id != SUPERVISOR_PID {
        return Err(-1); // -EPERM
    }
    sched.terminate_task(SUPERVISOR_PID, true, target_pid)
}

pub extern "C" fn user_process_entry() -> ! {
    let (entry, sp, kstack) = {
        let sched = SCHEDULER.lock();
        let curr = sched.current_task_idx;
        (
            sched.tasks[curr].user_entry,
            sched.tasks[curr].user_stack_top,
            sched.tasks[curr].kstack_top,
        )
    };
    unsafe {
        crate::trap::enter_user_mode(entry, sp, kstack);
    }
}

#[inline(always)]
fn save_and_disable_irq() -> usize {
    #[cfg(target_arch = "riscv64")]
    unsafe {
        let sstatus: usize;
        core::arch::asm!(
            "csrrci {0}, sstatus, 2",
            out(reg) sstatus,
            options(nomem, nostack)
        );
        sstatus
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        0
    }
}

#[inline(always)]
fn restore_irq(saved_sstatus: usize) {
    #[cfg(target_arch = "riscv64")]
    unsafe {
        if (saved_sstatus & (1usize << 1)) != 0 {
            core::arch::asm!("csrsi sstatus, 2", options(nomem, nostack));
        }
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = saved_sstatus;
    }
}

/// Mutual exclusion spinlock that masks `sstatus.SIE` while held and restores
/// the caller's interrupt enable state on drop, preventing timer/S-mode trap
/// reentrancy deadlocks on `SCHEDULER`.
pub struct IrqSpinLock<T> {
    inner: Mutex<T>,
}

impl<T> IrqSpinLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            inner: Mutex::new(value),
        }
    }

    pub fn lock(&self) -> IrqSpinGuard<'_, T> {
        let saved_sstatus = save_and_disable_irq();
        let guard = self.inner.lock();
        IrqSpinGuard {
            guard: ManuallyDrop::new(guard),
            saved_sstatus,
        }
    }

    pub fn try_lock(&self) -> Option<IrqSpinGuard<'_, T>> {
        let saved_sstatus = save_and_disable_irq();
        match self.inner.try_lock() {
            Some(guard) => Some(IrqSpinGuard {
                guard: ManuallyDrop::new(guard),
                saved_sstatus,
            }),
            None => {
                restore_irq(saved_sstatus);
                None
            }
        }
    }
}

pub struct IrqSpinGuard<'a, T> {
    // `ManuallyDrop` so `Drop::drop` can release the inner lock *before*
    // restoring the caller's SIE state (see the drop impl). The implicit
    // field drop of a `ManuallyDrop` is a no-op, so the explicit release in
    // `drop` is the one and only release -- no double-unlock.
    guard: ManuallyDrop<spin::MutexGuard<'a, T>>,
    saved_sstatus: usize,
}

impl<T> core::ops::Deref for IrqSpinGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> core::ops::DerefMut for IrqSpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

impl<T> Drop for IrqSpinGuard<'_, T> {
    fn drop(&mut self) {
        // Release the inner spinlock BEFORE re-enabling interrupts.
        //
        // Rust runs this `drop` body to completion before dropping the
        // struct's fields. If the `MutexGuard` were left to the implicit
        // field drop, the release sequence would be: (1) `restore_irq`
        // sets SIE, (2) the lock word is still held, (3) only then does the
        // field drop clear it. An asynchronous trap landing in window (2) on
        // this hart that re-enters `IrqSpinLock::lock` for the lock this hart
        // has not yet released would spin forever -- the release stranded
        // beneath the nested trap. Today's asynchronous tick path is
        // reentrancy-safe by construction (`try_yield_from_irq` uses
        // `try_lock`, and the spinning `lock()` callers are synchronous ECALL
        // paths that cannot fire in kernel mode), so this window is latent
        // rather than active -- but the guard's own contract is to prevent
        // reentrancy deadlocks, and releasing first, while SIE is still
        // masked, is what actually delivers that guarantee. Mirrors the
        // AArch64 `IrqSpinGuard` fix.
        unsafe { ManuallyDrop::drop(&mut self.guard) };
        restore_irq(self.saved_sstatus);
    }
}

pub static SCHEDULER: IrqSpinLock<Scheduler> = IrqSpinLock::new(Scheduler::new());

pub fn yield_now() {
    let saved_sstatus = save_and_disable_irq();
    let (old_opt, new_opt, discard_prev) = {
        let mut sched = SCHEDULER.lock();
        sched.prepare_switch()
    };
    if let (Some(old_ctx), Some(new_ctx)) = (old_opt, new_opt) {
        unsafe {
            if discard_prev {
                // Outgoing task is terminal or reaping (Terminated/Exited/
                // Reaping/ReapFailed) -- e.g. the SYS_EXIT arm in syscall.rs
                // or the terminate_and_park loop in trap.rs, a task killed
                // via terminate_task, or a task already moved to Reaping by
                // its parent -- and will never be resumed: do NOT save its
                // live registers over the context scrubbed at its terminal
                // transition (switch-out re-save residue). Mirrors x86
                // terminate_current's discard contract.
                switch_context_discard_prev(new_ctx);
            } else {
                switch_context(old_ctx, new_ctx);
            }
        }
        // Switch-resume checkpoint: this code now runs ON the resumed task's
        // kernel stack; verify its canary and margin against the live SP.
        stack_guard_on_switch_resume();
    }
    restore_irq(saved_sstatus);
}

/// Non-blocking preemption hook for supervisor timer trap context.
/// Skips this tick cleanly if `SCHEDULER` is contended on another hart.
pub fn try_yield_from_irq() {
    let saved_sstatus = save_and_disable_irq();
    let (old_opt, new_opt, discard_prev) = {
        match SCHEDULER.try_lock() {
            Some(mut sched) => sched.prepare_switch(),
            None => (None, None, false),
        }
    };
    if let (Some(old_ctx), Some(new_ctx)) = (old_opt, new_opt) {
        unsafe {
            if discard_prev {
                // Outgoing task is terminal or reaping (Terminated/Exited/
                // Reaping/ReapFailed -- e.g. killed via terminate_task, or
                // killed AND moved to Reaping by its parent, while it was
                // the current task) and will never be resumed: do NOT save
                // its live registers over the context scrubbed at its
                // terminal transition. The state was read from the committed
                // scheduler state under this same try_lock, never from a
                // stale flag. Mirrors x86 terminate_current's discard
                // contract.
                switch_context_discard_prev(new_ctx);
            } else {
                switch_context(old_ctx, new_ctx);
            }
        }
        // Switch-resume checkpoint on the preempted-into task's stack.
        stack_guard_on_switch_resume();
    }
    restore_irq(saved_sstatus);
}

#[no_mangle]
static mut TEST_SWITCH_FLAG: u32 = 0;
#[no_mangle]
static mut MAIN_CTX: RiscvContext = RiscvContext::empty();
#[no_mangle]
static mut WORKER_CTX: RiscvContext = RiscvContext::empty();
#[repr(align(16))]
#[allow(dead_code)]
struct WorkerStack([u8; 8192]);
static mut WORKER_STACK: WorkerStack = WorkerStack([0u8; 8192]);

core::arch::global_asm!(
    r#"
    .section .rodata
    .balign 8
poison_f_const:
    .quad 0xDEADBEEFCAFEBABE
poison_s_const:
    .quad 0xBAD0BAD0BAD0BAD0
poison_f_const2:
    .quad 0xBAADF00DCAFEBABE
poison_s_const2:
    .quad 0x55AA55AA55AA55AA

    .section .text
    .global asm_riscv_context_test_runner
    .type asm_riscv_context_test_runner, @function
asm_riscv_context_test_runner:
    // a0: main_ctx (*mut RiscvContext)
    // a1: worker_ctx (*const RiscvContext)
    // a2: patterns_f (*const u64)
    // a3: patterns_s (*const u64)
    // a4: test_fcsr (u64)
    // a5: captured_f (*mut u64)
    // a6: captured_s (*mut u64)
    // a7: captured_fcsr (*mut u64)

    // 1. Allocate 128-byte stack frame (16-byte aligned)
    addi sp, sp, -128
    sd ra, 0(sp)
    sd a5, 8(sp)
    sd a6, 16(sp)
    sd a7, 24(sp)

    // Save caller's callee-saved s0-s11
    sd s0, 32(sp)
    sd s1, 40(sp)
    sd s2, 48(sp)
    sd s3, 56(sp)
    sd s4, 64(sp)
    sd s5, 72(sp)
    sd s6, 80(sp)
    sd s7, 88(sp)
    sd s8, 96(sp)
    sd s9, 104(sp)
    sd s10, 112(sp)
    sd s11, 120(sp)

    // Set initial test FCSR from a4
    fscsr a4

    // 2. Load distinguishable test patterns into s0-s11 from a3
    ld s0, 0(a3)
    ld s1, 8(a3)
    ld s2, 16(a3)
    ld s3, 24(a3)
    ld s4, 32(a3)
    ld s5, 40(a3)
    ld s6, 48(a3)
    ld s7, 56(a3)
    ld s8, 64(a3)
    ld s9, 72(a3)
    ld s10, 80(a3)
    ld s11, 88(a3)

    // 3. Load distinguishable test patterns into f0-f31 from a2
    fld f0, 0(a2)
    fld f1, 8(a2)
    fld f2, 16(a2)
    fld f3, 24(a2)
    fld f4, 32(a2)
    fld f5, 40(a2)
    fld f6, 48(a2)
    fld f7, 56(a2)
    fld f8, 64(a2)
    fld f9, 72(a2)
    fld f10, 80(a2)
    fld f11, 88(a2)
    fld f12, 96(a2)
    fld f13, 104(a2)
    fld f14, 112(a2)
    fld f15, 120(a2)
    fld f16, 128(a2)
    fld f17, 136(a2)
    fld f18, 144(a2)
    fld f19, 152(a2)
    fld f20, 160(a2)
    fld f21, 168(a2)
    fld f22, 176(a2)
    fld f23, 184(a2)
    fld f24, 192(a2)
    fld f25, 200(a2)
    fld f26, 208(a2)
    fld f27, 216(a2)
    fld f28, 224(a2)
    fld f29, 232(a2)
    fld f30, 240(a2)
    fld f31, 248(a2)

    // 4. Trigger cooperative context switch: a0=main_ctx, a1=worker_ctx
    call switch_context

    .global asm_riscv_test_return_site
    .type asm_riscv_test_return_site, @function
asm_riscv_test_return_site:
    // =====================================================================
    // RESUMED IN TASK A (Original Task)
    // Immediately capture all 32 floating-point registers f0-f31 into captured_f.
    // Zero compiler instructions or register clobbers intervene before this capture.
    // =====================================================================
    ld t1, 8(sp)
    fsd f0, 0(t1)
    fsd f1, 8(t1)
    fsd f2, 16(t1)
    fsd f3, 24(t1)
    fsd f4, 32(t1)
    fsd f5, 40(t1)
    fsd f6, 48(t1)
    fsd f7, 56(t1)
    fsd f8, 64(t1)
    fsd f9, 72(t1)
    fsd f10, 80(t1)
    fsd f11, 88(t1)
    fsd f12, 96(t1)
    fsd f13, 104(t1)
    fsd f14, 112(t1)
    fsd f15, 120(t1)
    fsd f16, 128(t1)
    fsd f17, 136(t1)
    fsd f18, 144(t1)
    fsd f19, 152(t1)
    fsd f20, 160(t1)
    fsd f21, 168(t1)
    fsd f22, 176(t1)
    fsd f23, 184(t1)
    fsd f24, 192(t1)
    fsd f25, 200(t1)
    fsd f26, 208(t1)
    fsd f27, 216(t1)
    fsd f28, 224(t1)
    fsd f29, 232(t1)
    fsd f30, 240(t1)
    fsd f31, 248(t1)

    // Capture callee-saved GPRs s0-s11 into captured_s
    ld t1, 16(sp)
    sd s0, 0(t1)
    sd s1, 8(t1)
    sd s2, 16(t1)
    sd s3, 24(t1)
    sd s4, 32(t1)
    sd s5, 40(t1)
    sd s6, 48(t1)
    sd s7, 56(t1)
    sd s8, 64(t1)
    sd s9, 72(t1)
    sd s10, 80(t1)
    sd s11, 88(t1)

    // Capture restored FCSR
    frcsr t0
    ld t1, 24(sp)
    sd t0, 0(t1)

    // Restore caller's callee-saved s0-s11 and return
    ld s0, 32(sp)
    ld s1, 40(sp)
    ld s2, 48(sp)
    ld s3, 56(sp)
    ld s4, 64(sp)
    ld s5, 72(sp)
    ld s6, 80(sp)
    ld s7, 88(sp)
    ld s8, 96(sp)
    ld s9, 104(sp)
    ld s10, 112(sp)
    ld s11, 120(sp)
    ld ra, 0(sp)
    addi sp, sp, 128
    ret

    .global asm_riscv_test_worker_entry
    .type asm_riscv_test_worker_entry, @function
asm_riscv_test_worker_entry:
    // Executing on WORKER_STACK in Worker task context.
    // Deliberately poison all f0-f31 with distinctive poison pattern
    la t1, poison_f_const
    ld t0, 0(t1)
    fmv.d.x f0, t0
    fmv.d.x f1, t0
    fmv.d.x f2, t0
    fmv.d.x f3, t0
    fmv.d.x f4, t0
    fmv.d.x f5, t0
    fmv.d.x f6, t0
    fmv.d.x f7, t0
    fmv.d.x f8, t0
    fmv.d.x f9, t0
    fmv.d.x f10, t0
    fmv.d.x f11, t0
    fmv.d.x f12, t0
    fmv.d.x f13, t0
    fmv.d.x f14, t0
    fmv.d.x f15, t0
    fmv.d.x f16, t0
    fmv.d.x f17, t0
    fmv.d.x f18, t0
    fmv.d.x f19, t0
    fmv.d.x f20, t0
    fmv.d.x f21, t0
    fmv.d.x f22, t0
    fmv.d.x f23, t0
    fmv.d.x f24, t0
    fmv.d.x f25, t0
    fmv.d.x f26, t0
    fmv.d.x f27, t0
    fmv.d.x f28, t0
    fmv.d.x f29, t0
    fmv.d.x f30, t0
    fmv.d.x f31, t0

    // Deliberately poison s0-s11
    la t1, poison_s_const
    ld t2, 0(t1)
    mv s0, t2
    mv s1, t2
    mv s2, t2
    mv s3, t2
    mv s4, t2
    mv s5, t2
    mv s6, t2
    mv s7, t2
    mv s8, t2
    mv s9, t2
    mv s10, t2
    mv s11, t2

    // Deliberately poison FCSR with 0x2A (RTZ mode + DZ, UF flags)
    li t0, 0x2A
    fscsr t0

    // Set TEST_SWITCH_FLAG = 0xCAFEBABE
    la t4, TEST_SWITCH_FLAG
    li t5, 0xCAFEBABE
    sw t5, 0(t4)

    // Switch back to Task A:
    // switch_context(old_ctx=&raw mut WORKER_CTX, new_ctx=&raw const MAIN_CTX)
    la a0, WORKER_CTX
    la a1, MAIN_CTX
    tail switch_context

    .global asm_riscv_test_worker_entry_round2
    .type asm_riscv_test_worker_entry_round2, @function
asm_riscv_test_worker_entry_round2:
    // Executing on WORKER_STACK in Worker task context (Round 2).
    // Deliberately poison all f0-f31 with distinct round 2 poison pattern
    la t1, poison_f_const2
    ld t0, 0(t1)
    fmv.d.x f0, t0
    fmv.d.x f1, t0
    fmv.d.x f2, t0
    fmv.d.x f3, t0
    fmv.d.x f4, t0
    fmv.d.x f5, t0
    fmv.d.x f6, t0
    fmv.d.x f7, t0
    fmv.d.x f8, t0
    fmv.d.x f9, t0
    fmv.d.x f10, t0
    fmv.d.x f11, t0
    fmv.d.x f12, t0
    fmv.d.x f13, t0
    fmv.d.x f14, t0
    fmv.d.x f15, t0
    fmv.d.x f16, t0
    fmv.d.x f17, t0
    fmv.d.x f18, t0
    fmv.d.x f19, t0
    fmv.d.x f20, t0
    fmv.d.x f21, t0
    fmv.d.x f22, t0
    fmv.d.x f23, t0
    fmv.d.x f24, t0
    fmv.d.x f25, t0
    fmv.d.x f26, t0
    fmv.d.x f27, t0
    fmv.d.x f28, t0
    fmv.d.x f29, t0
    fmv.d.x f30, t0
    fmv.d.x f31, t0

    // Deliberately poison s0-s11 with distinct round 2 pattern
    la t1, poison_s_const2
    ld t2, 0(t1)
    mv s0, t2
    mv s1, t2
    mv s2, t2
    mv s3, t2
    mv s4, t2
    mv s5, t2
    mv s6, t2
    mv s7, t2
    mv s8, t2
    mv s9, t2
    mv s10, t2
    mv s11, t2

    // Deliberately poison FCSR with 0x15 (RDN mode + NV, OF, NX)
    li t0, 0x15
    fscsr t0

    // Set TEST_SWITCH_FLAG = 0xBEEFCAFE
    la t4, TEST_SWITCH_FLAG
    li t5, 0xBEEFCAFE
    sw t5, 0(t4)

    // Switch back to Task A
    la a0, WORKER_CTX
    la a1, MAIN_CTX
    tail switch_context
    "#
);

extern "C" {
    fn asm_riscv_context_test_runner(
        main_ctx: *mut RiscvContext,
        worker_ctx: *const RiscvContext,
        patterns_f: *const u64,
        patterns_s: *const u64,
        test_fcsr: u64,
        captured_f: *mut u64,
        captured_s: *mut u64,
        captured_fcsr: *mut u64,
    );
    fn asm_riscv_test_return_site();
    fn asm_riscv_test_worker_entry();
    fn asm_riscv_test_worker_entry_round2();
}

pub fn test_context_switching() {
    crate::println!("--- [Testing RISC-V Callee-Saved Register Context Switcher] ---");

    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(TEST_SWITCH_FLAG), 0);
        let stack_top = (core::ptr::addr_of!(WORKER_STACK) as u64) + 8192;
        assert_eq!(stack_top & 0x0F, 0, "Worker stack must be 16-byte aligned");

        let mut wctx = core::ptr::read_volatile(core::ptr::addr_of!(WORKER_CTX));
        wctx.sp = stack_top;
        wctx.set_ra(asm_riscv_test_worker_entry as *const () as usize as u64);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(WORKER_CTX), wctx);

        let mut patterns_f = [0u64; 32];
        for i in 0..32 {
            patterns_f[i] = 0x1122_3344_5566_7700_u64 | (i as u64);
        }

        let mut patterns_s = [0u64; 12];
        for i in 0..12 {
            patterns_s[i] = 0xAA55_BB66_CC77_0000_u64 | ((i + 1) as u64);
        }

        let mut captured_f = [0u64; 32];
        let mut captured_s = [0u64; 12];
        let mut captured_fcsr = [0u64; 1];

        // test_fcsr: bits 7:5 dynamic rounding mode RDN (0b010 = 2, so (2<<5)=0x40),
        // bits 4:0 accrued exception flags: NV (bit 4 = 0x10), OF (bit 2 = 0x04), NX (bit 0 = 0x01)
        // 0x40 | 0x10 | 0x04 | 0x01 = 0x55
        let test_fcsr: u64 = 0x55;

        asm_riscv_context_test_runner(
            core::ptr::addr_of_mut!(MAIN_CTX),
            core::ptr::addr_of!(WORKER_CTX),
            patterns_f.as_ptr(),
            patterns_s.as_ptr(),
            test_fcsr,
            captured_f.as_mut_ptr(),
            captured_s.as_mut_ptr(),
            captured_fcsr.as_mut_ptr(),
        );

        let flag_val = core::ptr::read_volatile(core::ptr::addr_of!(TEST_SWITCH_FLAG));
        assert_eq!(flag_val, 0xCAFE_BABE, "RISC-V Context switch failed to execute worker task");

        // A. Verify that all 32 floating-point registers (f0-f31) were restored bit-exact
        for i in 0..32 {
            assert_eq!(
                captured_f[i],
                patterns_f[i],
                "RISC-V floating-point context switch restoration mismatch on f{} register",
                i
            );
        }

        // B. Verify that all 12 callee-saved GPRs (s0-s11) were restored bit-exact
        for i in 0..12 {
            assert_eq!(
                captured_s[i],
                patterns_s[i],
                "RISC-V callee-saved GPR context switch restoration mismatch on s{} register",
                i
            );
        }

        // C. Verify FCSR architectural preservation
        assert_eq!(
            captured_fcsr[0] & 0xFF,
            test_fcsr & 0xFF,
            "RISC-V FCSR register mismatch across context switch: expected 0x{:x}, got 0x{:x}",
            test_fcsr & 0xFF,
            captured_fcsr[0] & 0xFF
        );

        // Verify that WORKER_CTX preserved the worker task's independent FP state bit-exact
        for i in 0..32 {
            assert_eq!(
                core::ptr::read_volatile(core::ptr::addr_of!(WORKER_CTX.f[i])),
                0xDEAD_BEEF_CAFE_BABE_u64,
                "WORKER_CTX must preserve worker task's distinct f{} register pattern",
                i
            );
        }
        assert_eq!(
            core::ptr::read_volatile(core::ptr::addr_of!(WORKER_CTX.fcsr)) & 0xFF,
            0x2A,
            "WORKER_CTX must preserve worker task's distinct FCSR rounding/flag bits"
        );

        // Round 2: Multi-turn switch with independent, distinct FP patterns and FCSR modes
        core::ptr::write_volatile(core::ptr::addr_of_mut!(TEST_SWITCH_FLAG), 0);
        let mut wctx2 = core::ptr::read_volatile(core::ptr::addr_of!(WORKER_CTX));
        wctx2.sp = stack_top;
        wctx2.set_ra(asm_riscv_test_worker_entry_round2 as *const () as usize as u64);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(WORKER_CTX), wctx2);

        let mut patterns_f2 = [0u64; 32];
        for i in 0..32 {
            patterns_f2[i] = 0x3344_5566_7788_9900_u64 | (i as u64);
        }
        let mut patterns_s2 = [0u64; 12];
        for i in 0..12 {
            patterns_s2[i] = 0x6677_8899_AABB_0000_u64 | ((i + 1) as u64);
        }
        captured_f = [0u64; 32];
        captured_s = [0u64; 12];
        captured_fcsr = [0u64; 1];
        // test_fcsr2: RUP (0b011 = 3, so (3<<5) = 0x60), flags: DZ (0x04) | NX (0x01) = 0x65
        let test_fcsr2: u64 = 0x65;

        asm_riscv_context_test_runner(
            core::ptr::addr_of_mut!(MAIN_CTX),
            core::ptr::addr_of!(WORKER_CTX),
            patterns_f2.as_ptr(),
            patterns_s2.as_ptr(),
            test_fcsr2,
            captured_f.as_mut_ptr(),
            captured_s.as_mut_ptr(),
            captured_fcsr.as_mut_ptr(),
        );

        let flag_val2 = core::ptr::read_volatile(core::ptr::addr_of!(TEST_SWITCH_FLAG));
        assert_eq!(flag_val2, 0xBEEF_CAFE, "Round 2 context switch failed to execute worker task");

        for i in 0..32 {
            assert_eq!(
                captured_f[i],
                patterns_f2[i],
                "Round 2: restoration mismatch on f{} register",
                i
            );
            assert_eq!(
                core::ptr::read_volatile(core::ptr::addr_of!(WORKER_CTX.f[i])),
                0xBAAD_F00D_CAFE_BABE_u64,
                "Round 2: WORKER_CTX must preserve worker task's distinct f{} pattern",
                i
            );
        }
        for i in 0..12 {
            assert_eq!(
                captured_s[i],
                patterns_s2[i],
                "Round 2: restoration mismatch on s{} register",
                i
            );
        }
        assert_eq!(
            captured_fcsr[0] & 0xFF,
            test_fcsr2 & 0xFF,
            "Round 2: FCSR mismatch across context switch"
        );
        assert_eq!(
            core::ptr::read_volatile(core::ptr::addr_of!(WORKER_CTX.fcsr)) & 0xFF,
            0x15,
            "Round 2: WORKER_CTX must preserve worker task's distinct FCSR"
        );

        // D. Verify return address (ra) and stack pointer (sp) invariants
        let main_ra = core::ptr::read_volatile(core::ptr::addr_of!(MAIN_CTX.ra));
        let main_sp = core::ptr::read_volatile(core::ptr::addr_of!(MAIN_CTX.sp));
        let worker_sp = core::ptr::read_volatile(core::ptr::addr_of!(WORKER_CTX.sp));
        let expected_ra = asm_riscv_test_return_site as *const () as usize as u64;

        assert_eq!(
            main_ra, expected_ra,
            "MAIN_CTX.ra must match the exact return instruction site address"
        );
        assert_eq!(main_sp & 0x0F, 0, "Main task stack pointer must remain 16-byte aligned");
        assert_eq!(worker_sp & 0x0F, 0, "Worker task stack pointer must remain 16-byte aligned");
        assert_ne!(main_sp, 0, "Saved main SP must be non-zero");
        assert_ne!(worker_sp, 0, "Saved worker SP must be non-zero");

        // E. Verify sstatus.FS and VS architectural state separation
        let sstatus: u64;
        core::arch::asm!("csrr {}, sstatus", out(reg) sstatus, options(nomem, nostack));
        let fs = (sstatus >> 13) & 0x3;
        let vs = (sstatus >> 9) & 0x3;
        assert!(fs != 0, "sstatus.FS must be enabled for floating point context switching");
        assert_eq!(vs, 0, "sstatus.VS must be Off (0b00) to isolate SIMD/vector state");
    }

    crate::println!("[TEST] RISC-V Context Switch: ra, sp, s0-s11 (GPRs), f0-f31 (FPU), FCSR, and sstatus.FS/VS verified bit-exact.");
}

pub fn test_task_lifecycle() {
    crate::println!("--- [Testing RISC-V Task Scheduler & Removal Consistency] ---");
    let mut sched = Scheduler::new();
    sched.next_pid = 1;
    sched.add_task(TaskId(1), 0, 0, 0, 0);
    let caps = CapabilityTable::new();
    sched.spawn_user_process(1, "task2", 0, 0, None, caps.clone());
    sched.spawn_user_process(1, "task3", 0, 0, None, caps.clone());
    assert_eq!(sched.tasks.len(), 3);
    assert_eq!(sched.tasks[0].id, 1);
    assert_eq!(sched.tasks[1].id, 2);
    assert_eq!(sched.tasks[2].id, 3);

    // Test 1: removing middle task when current_task_idx is 2 (task3)
    sched.current_task_idx = 2;
    let removed_mid = sched.remove_task_at(1);
    assert_eq!(removed_mid.id, 2);
    assert_eq!(sched.current_task_idx, 1);
    assert_eq!(sched.tasks[sched.current_task_idx].id, 3);

    // Test 2: removing first task when current_task_idx is 1 (task3)
    let removed_first = sched.remove_task_at(0);
    assert_eq!(removed_first.id, 1);
    assert_eq!(sched.current_task_idx, 0);
    assert_eq!(sched.tasks[sched.current_task_idx].id, 3);

    // Test 3: removing final task
    let removed_final = sched.remove_task_at(0);
    assert_eq!(removed_final.id, 3);
    assert_eq!(sched.tasks.len(), 0);
    assert_eq!(sched.current_task_idx, 0);

    // Test 4: Reaping authority and active process protection
    let mut sched2 = Scheduler::new();
    sched2.next_pid = 1;
    let caps = CapabilityTable::new();
    let p1 = sched2.spawn_user_process(0, "parent", 0, 0, None, caps.clone());
    let c1 = sched2.spawn_user_process(p1, "child", 0, 0, None, caps.clone());
    sched2.current_task_idx = 0; // Current running is parent (p1)

    // Active task cannot be reaped
    assert_eq!(sched2.reap_task(p1, true, p1), Err(-16));

    // Child is still Ready, not Terminated/Exited
    assert_eq!(sched2.reap_task(p1, false, c1), Err(-30));

    // Mark child terminated
    sched2.tasks[1].state = TaskState::Terminated;

    // Non-parent without supervisor authority is denied
    assert_eq!(sched2.reap_task(999, false, c1), Err(-13));

    // Parent can reap child
    assert_eq!(sched2.reap_task(p1, false, c1), Ok(0));

    // Idempotent rejection on second reap
    assert_eq!(sched2.reap_task(p1, false, c1), Err(-30));

    // Test 5: PID monotonicity, collision avoidance, and reserved PID skip
    sched.next_pid = SUPERVISOR_PID - 1;
    let pid_a = sched.allocate_pid().expect("allocate before supervisor pid");
    assert_eq!(pid_a, SUPERVISOR_PID - 1);
    let pid_b = sched.allocate_pid().expect("allocate wraps to 1");
    assert_eq!(pid_b, 1); // Skips SUPERVISOR_PID (u32::MAX - 1), INVALID_PID (u32::MAX), and 0
    assert!(is_reserved_pid(0));
    assert!(is_reserved_pid(SUPERVISOR_PID));
    assert!(is_reserved_pid(INVALID_PID));
    assert!(!is_reserved_pid(1));
    assert!(!is_reserved_pid(SUPERVISOR_PID - 1));

    // Test 6: 5-Stage Lock-Safe Reaping & Generation Tracking
    let c2 = sched2.spawn_user_process(p1, "child2", 0, 0, None, caps.clone());
    sched2.tasks[1].state = TaskState::Terminated;
    let handle = sched2.begin_reap(p1, false, c2).expect("begin_reap on terminated child");
    assert_eq!(sched2.tasks[1].state, TaskState::Reaping);
    // Concurrent second reap while Reaping must be rejected
    match sched2.begin_reap(p1, false, c2) {
        Err(e) => assert_eq!(e, -30),
        Ok(_) => panic!("Concurrent begin_reap must fail with -30"),
    }
    // Stale generation handle detach/finish_reap must be rejected
    let mut stale_handle = handle;
    stale_handle.generation = stale_handle.generation.wrapping_add(99);
    assert!(matches!(sched2.detach_reaping_aspace(stale_handle), Err(-3)));
    assert_eq!(sched2.finish_reap(stale_handle), Err(-3));
    // Abort reap preserves task in ReapFailed state with incremented generation
    let detached = sched2.detach_reaping_aspace(handle).expect("detach on evacuated child");
    sched2.abort_reap(handle, detached);
    assert_eq!(sched2.tasks[1].state, TaskState::ReapFailed);
    // Retry reap on ReapFailed task must succeed
    let retry_handle = sched2.begin_reap(p1, false, c2).expect("begin_reap on ReapFailed child");
    assert!(sched2.detach_reaping_aspace(retry_handle).is_ok());
    assert_eq!(sched2.finish_reap(retry_handle), Ok(0));

    // Test 7: Transactional Switch Rollback on Activation Failure
    let aspace_closing = crate::mmu::UserAddressSpace::new().expect("Address space alloc");
    aspace_closing.lifecycle.fetch_or(crate::mmu::LIFECYCLE_CLOSING_BIT, core::sync::atomic::Ordering::SeqCst);
    let c3 = sched2.spawn_user_process(p1, "closing_candidate", 0, 0, Some(aspace_closing), caps.clone());
    sched2.current_task_idx = 0;
    sched2.tasks[0].state = TaskState::Running;
    let (old_opt, new_opt, _discard) = sched2.prepare_switch();
    // Activation should fail and switch must be transactionally aborted without state mutation
    assert!(old_opt.is_none() && new_opt.is_none());
    assert_eq!(sched2.current_task_idx, 0, "current_task_idx must remain unchanged on activation failure");
    assert_eq!(sched2.tasks[0].state, TaskState::Running, "Running task state must remain Running");
    let c3_pos = sched2.tasks.iter().position(|t| t.id == c3).unwrap();
    assert_eq!(sched2.tasks[c3_pos].state, TaskState::Ready, "Candidate task must remain Ready, not falsely Terminated");
    assert_eq!(sched2.tasks[c3_pos].cpu_ticks, 0, "Candidate task cpu_ticks must not be incremented on abort");

    // Test 8: Remote Address-Space Evacuation Race & 5-Stage Reaping Invariants
    let saved_satp: usize;
    let saved_sscratch: usize;
    unsafe {
        core::arch::asm!("csrr {0}, satp", out(reg) saved_satp);
        core::arch::asm!("csrr {0}, sscratch", out(reg) saved_sscratch);
    }

    let mut sched3 = Scheduler::new();
    sched3.next_pid = 1;
    let p_idle = sched3.spawn_user_process(0, "idle_parent", 0, 0, None, caps.clone());
    let aspace_evac = crate::mmu::UserAddressSpace::new().expect("Address space alloc for evacuation test");
    let c_evac = sched3.spawn_user_process(p_idle, "evac_child", 0, 0, Some(aspace_evac), caps.clone());

    // Simulate active execution of c_evac before it exits and a peer/parent initiates reap
    sched3.tasks[1].address_space.as_ref().unwrap().try_activate().expect("activate evac_child");
    sched3.tasks[1].state = TaskState::Exited;
    sched3.current_task_idx = 1;

    // Verify: when current_task_idx == 1 (c_evac), begin_reap on c_evac is rejected with -EBUSY even if state is Exited!
    assert_eq!(sched3.begin_reap(p_idle, false, c_evac), Err(-16), "Active process stack cannot be reaped by itself even when Exited");

    // Now switch current_task_idx to 0 (p_idle, the parent core context initiating reap)
    sched3.current_task_idx = 0;

    // 8a/8b: begin_reap marks task Reaping and keeps address_space attached
    let h1 = sched3.begin_reap(p_idle, false, c_evac).expect("begin_reap on exited child");
    assert_eq!(sched3.tasks[1].state, TaskState::Reaping);
    assert!(sched3.tasks[1].address_space.is_some(), "address_space must remain attached in Reaping");

    // 8a: Reaping task is unschedulable (prepare_switch will not select it)
    sched3.tasks[0].state = TaskState::Running;
    sched3.current_task_idx = 0;
    let (unsel_old, unsel_new, _discard) = sched3.prepare_switch();
    assert!(unsel_old.is_none() && unsel_new.is_none(), "Reaping task must not be scheduled");
    sched3.tasks[0].state = TaskState::Ready;
    sched3.current_task_idx = 1;

    // 8d: detach_reaping_aspace rejects detachment while active_harts != 0 and preserves aspace & hart bits
    assert!(sched3.tasks[1].address_space.as_ref().unwrap().active_harts() != 0);
    assert!(matches!(sched3.detach_reaping_aspace(h1), Err(-16)));
    assert_eq!(sched3.tasks[1].state, TaskState::ReapFailed);
    assert_eq!(sched3.tasks[1].generation, h1.generation.wrapping_add(1));
    assert!(sched3.tasks[1].address_space.is_some(), "address_space must not be detached on EBUSY");
    assert!(sched3.tasks[1].address_space.as_ref().unwrap().active_harts() != 0, "hart bits must not be cleared on EBUSY");
    assert!(matches!(sched3.detach_reaping_aspace(h1), Err(-3)));
    assert_eq!(sched3.finish_reap(h1), Err(-3));

    // 8c: Outgoing prepare_switch from a Reaping task accesses curr.address_space and deactivates it
    sched3.current_task_idx = 0;
    let h2 = sched3.begin_reap(p_idle, false, c_evac).expect("retry begin_reap on ReapFailed");
    assert_eq!(h2.generation, h1.generation.wrapping_add(2));
    sched3.current_task_idx = 1;
    let (evac_old, evac_new, _discard) = sched3.prepare_switch();
    let current_sscratch: usize;
    unsafe {
        core::arch::asm!("csrr {0}, sscratch", out(reg) current_sscratch);
        core::arch::asm!("csrw satp, {0}", "sfence.vma zero, zero", in(reg) saved_satp, options(nostack));
    }
    assert_eq!(current_sscratch, saved_sscratch, "prepare_switch must not mutate sscratch during S-mode execution");
    assert!(evac_old.is_some() && evac_new.is_some(), "outgoing switch from Reaping task must succeed");
    assert_eq!(sched3.current_task_idx, 0);
    assert_eq!(sched3.tasks[1].state, TaskState::Reaping, "Reaping state must be preserved across outgoing switch");
    {
        let aspace_ref = sched3.tasks[1].address_space.as_ref().unwrap();
        assert_eq!(aspace_ref.active_harts(), 0, "prepare_switch must deactivate outgoing Reaping address space");
        assert!(aspace_is_evacuated(aspace_ref), "outgoing address space must be fully evacuated");
    }

    // 8e: detach_reaping_aspace succeeds after evacuation
    let detached_aspace = sched3.detach_reaping_aspace(h2).expect("detach after evacuation");
    assert!(detached_aspace.is_some());
    assert!(sched3.tasks[1].address_space.is_none());

    // 8f: Failed teardown restores address_space into ReapFailed and stale ReapHandle cannot reap newer generation
    sched3.abort_reap(h2, detached_aspace);
    assert_eq!(sched3.tasks[1].state, TaskState::ReapFailed);
    assert_eq!(sched3.tasks[1].generation, h2.generation.wrapping_add(1));
    assert!(sched3.tasks[1].address_space.is_some(), "abort_reap must restore address_space");
    assert!(matches!(sched3.detach_reaping_aspace(h2), Err(-3)));
    assert_eq!(sched3.finish_reap(h2), Err(-3));

    // Complete final reap on c_evac cleanly
    let h3 = sched3.begin_reap(p_idle, false, c_evac).expect("final begin_reap after abort");
    let mut final_aspace = sched3.detach_reaping_aspace(h3).expect("final detach").expect("restored aspace");
    final_aspace.destroy_fallible().expect("destroy_fallible after evacuation");
    assert_eq!(sched3.finish_reap(h3), Ok(0));

    // 8e (direct deactivate path): verify detach_reaping_aspace succeeds after direct deactivate()
    let aspace_deact = crate::mmu::UserAddressSpace::new().expect("Address space alloc for deactivate test");
    let c_deact = sched3.spawn_user_process(p_idle, "deact_child", 0, 0, Some(aspace_deact), caps.clone());
    let c_deact_pos = sched3.tasks.iter().position(|t| t.id == c_deact).unwrap();
    sched3.tasks[c_deact_pos].address_space.as_ref().unwrap().try_activate().expect("activate deact_child");
    sched3.tasks[c_deact_pos].state = TaskState::Terminated;
    let hd1 = sched3.begin_reap(p_idle, false, c_deact).expect("begin_reap on deact_child");
    assert!(matches!(sched3.detach_reaping_aspace(hd1), Err(-16)));
    sched3.tasks[c_deact_pos].address_space.as_ref().unwrap().deactivate();
    unsafe {
        core::arch::asm!("csrw satp, {0}", "sfence.vma zero, zero", in(reg) saved_satp, options(nostack));
    }
    assert_eq!(sched3.reap_task(p_idle, false, c_deact), Ok(0));

    // End-to-end reap_task_locksafe() on global SCHEDULER: rejects while active -> preserves address_space -> succeeds after deactivate()
    let (orig_len, orig_next_pid, spawned_dummy, ls_pid) = {
        let mut g_sched = SCHEDULER.lock();
        let len = g_sched.tasks.len();
        let next_p = g_sched.next_pid;
        let dummy = if len == 0 {
            g_sched.add_task(TaskId(1), 0, 0, 0, 0)
        } else {
            false
        };
        g_sched.current_task_idx = 0;
        let aspace_ls = crate::mmu::UserAddressSpace::new().expect("Address space alloc for locksafe e2e");
        aspace_ls.try_activate().expect("activate locksafe test aspace");
        let pid = g_sched.spawn_user_process(1, "locksafe_e2e", 0, 0, Some(aspace_ls), CapabilityTable::new());
        if let Some(t) = g_sched.tasks.iter_mut().find(|t| t.id == pid) {
            t.state = TaskState::Terminated;
        }
        (len, next_p, dummy, pid)
    };
    assert_eq!(reap_task_locksafe(ls_pid.wrapping_add(100), true, ls_pid), Err(-16));
    {
        let g_sched = SCHEDULER.lock();
        let t = g_sched.tasks.iter().find(|t| t.id == ls_pid).expect("task must remain after EBUSY");
        assert_eq!(t.state, TaskState::ReapFailed);
        let aspace_ref = t.address_space.as_ref().expect("aspace must remain attached on EBUSY");
        assert_ne!(aspace_ref.active_harts(), 0);
        aspace_ref.deactivate();
    }
    unsafe {
        core::arch::asm!("csrw satp, {0}", "sfence.vma zero, zero", in(reg) saved_satp, options(nostack));
    }
    assert_eq!(reap_task_locksafe(ls_pid.wrapping_add(100), true, ls_pid), Ok(0));
    {
        let mut g_sched = SCHEDULER.lock();
        if spawned_dummy {
            let _ = g_sched.remove_task_at(0);
        }
        assert_eq!(g_sched.tasks.len(), orig_len);
        g_sched.next_pid = orig_next_pid;
    }

    // Test 9: Wildcard Reaping Target Selection Safety (target_pid == 0)
    let p_a = sched2.spawn_user_process(0, "parent_a", 0, 0, None, caps.clone());
    let p_b = sched2.spawn_user_process(0, "parent_b", 0, 0, None, caps.clone());
    let c_a = sched2.spawn_user_process(p_a, "child_a", 0, 0, None, caps.clone());
    let c_b = sched2.spawn_user_process(p_b, "child_b", 0, 0, None, caps.clone());
    let c_a_pos = sched2.tasks.iter().position(|t| t.id == c_a).unwrap();
    sched2.tasks[c_a_pos].state = TaskState::Terminated;
    let c_b_pos = sched2.tasks.iter().position(|t| t.id == c_b).unwrap();
    sched2.tasks[c_b_pos].state = TaskState::Terminated;

    // Caller p_b calls wildcard begin_reap(p_b, false, 0).
    // It MUST skip foreign child_a and select p_b's child c_b!
    let h_b = sched2.begin_reap(p_b, false, 0).expect("Wildcard reap for parent_b must select child_b");
    assert_eq!(h_b.pid, c_b, "Wildcard reap must find caller's own child, not foreign child");
    assert_eq!(sched2.finish_reap(h_b), Ok(0));

    // Now caller p_a calls wildcard begin_reap(p_a, false, 0) -> selects child_a
    let h_a = sched2.begin_reap(p_a, false, 0).expect("Wildcard reap for parent_a must select child_a");
    assert_eq!(h_a.pid, c_a, "Wildcard reap must select child_a");
    assert_eq!(sched2.finish_reap(h_a), Ok(0));

    // Second wildcard reap with no terminated children must return -30
    assert_eq!(sched2.begin_reap(p_a, false, 0), Err(-30));

    // Test 10: Service Supervisor Identity Reaping API
    let svc_child = sched2.spawn_service_process(3, 1, "svc_child", 0, 0, None, caps.clone());
    let svc_pos = sched2.tasks.iter().position(|t| t.id == svc_child).unwrap();
    sched2.tasks[svc_pos].state = TaskState::Terminated;
    // Supervisor reap of svc_child succeeds using internal SUPERVISOR_PID
    let h_svc = sched2.begin_reap(SUPERVISOR_PID, true, svc_child).expect("Supervisor begin_reap on service task");
    assert_eq!(h_svc.pid, svc_child);
    assert_eq!(sched2.finish_reap(h_svc), Ok(0));

    // Test 11: Task Termination & Task Slot Reuse Zero FP Leakage Invariant
    let p_fp = sched2.spawn_user_process(0, "fp_task", 0, 0, None, caps.clone());
    let fp_pos = sched2.tasks.iter().position(|t| t.id == p_fp).unwrap();
    for i in 0..32 {
        sched2.tasks[fp_pos].context.f[i] = 0x55AA_55AA_55AA_5500_u64 | (i as u64);
    }
    sched2.tasks[fp_pos].context.fcsr = 0x7F;
    sched2.tasks[fp_pos].state = TaskState::Terminated;

    let h_fp = sched2.begin_reap(0, true, p_fp).expect("begin_reap on fp_task");
    assert_eq!(sched2.finish_reap(h_fp), Ok(0));

    // Reclaim/reuse slot with a newly spawned task
    let p_new = sched2.spawn_user_process(0, "fresh_task", 0, 0, None, caps.clone());
    let new_pos = sched2.tasks.iter().position(|t| t.id == p_new).unwrap();
    for i in 0..32 {
        assert_eq!(
            sched2.tasks[new_pos].context.f[i],
            0,
            "FP register f{} must be strictly zeroed in newly spawned/reused task slot",
            i
        );
    }
    assert_eq!(
        sched2.tasks[new_pos].context.fcsr,
        0,
        "FCSR must be strictly zeroed in newly spawned/reused task slot"
    );
    assert_eq!(sched2.tasks[new_pos].context.s0, 0);
    assert_eq!(sched2.tasks[new_pos].context.s1, 0);
    assert_eq!(sched2.tasks[new_pos].context.s2_s11, [0u64; 10]);

    // Verify sstatus.FS and VS state transitions via init_fp()
    init_fp();
    let sstatus_val: u64;
    unsafe {
        core::arch::asm!("csrr {}, sstatus", out(reg) sstatus_val, options(nomem, nostack));
    }
    let fs_val = (sstatus_val >> 13) & 0x3;
    let vs_val = (sstatus_val >> 9) & 0x3;
    assert_eq!(fs_val, 1, "sstatus.FS must be Initial (0b01) after init_fp");
    assert_eq!(vs_val, 0, "sstatus.VS must be Off (0b00) after init_fp");

    // Clean up p_new
    sched2.tasks[new_pos].state = TaskState::Terminated;
    let h_new = sched2.begin_reap(0, true, p_new).expect("begin_reap on fresh_task");
    assert_eq!(sched2.finish_reap(h_new), Ok(0));

    crate::println!("[TEST] RISC-V Task Removal Consistency, 5-Stage Reap & Transactional Switch VERIFIED.");
    test_stack_hardening();
}

// ---------------------------------------------------------------------------
// Stack hardening boot self-test (canary, exhaustion margin, bounded spawn,
// deep-path headroom, spawn/reap stress). Chained from `test_task_lifecycle`,
// which main.rs already invokes during the boot self-test sequence.
// ---------------------------------------------------------------------------

static STACK_PROBE_DONE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Depth of the deep-path probe recursion. Each `deep_consume` frame carries a
/// 512-byte buffer that is volatile-written at entry and volatile-read AFTER
/// the recursive call, so the optimizer cannot elide or sink the frame. The
/// conservative per-frame bound is 704 B: 65 frames <= 44.1 KiB, which fits
/// the 64 KiB budget with > 4 KiB guard margin plus 8 KiB slack.
const STACK_PROBE_DEPTH: u32 = 64;

#[inline(never)]
fn deep_consume(depth: u32, sink: &mut u64) {
    let mut buf = [0xA5u8; 512];
    unsafe {
        // Volatile-fill the ENTIRE buffer: touching every byte forces the
        // frame's full 512 bytes to materialize. (Touching only byte 0 lets
        // SROA collapse the untouched bytes -- the aarch64 sibling's first
        // version measured 2960 B of "deep" usage instead of ~40 KiB; the
        // high-water evidence caught it.)
        for (i, b) in buf.iter_mut().enumerate() {
            core::ptr::write_volatile(b, ((i as u8).wrapping_mul(31)) ^ 0x5A);
        }
    }
    *sink = sink.wrapping_mul(31).wrapping_add(u64::from(depth) + 1);
    if depth == 0 {
        // Deepest point of the chain: record the high-water (dev builds).
        // If the depth estimate were wrong and the chain entered within the
        // margin, the next guard checkpoint (switch resume / trap entry)
        // fails closed -- this self-test would panic loudly instead of
        // silently overflowing.
        #[cfg(feature = "debug-control-plane")]
        record_stack_high_water(current_sp());
    } else {
        deep_consume(depth - 1, sink);
    }
    unsafe {
        // Read scattered bytes after the recursion so the buffer stays live
        // across the whole chain.
        let mut acc = 0u8;
        for &off in [0usize, 127, 255, 383, 511].iter() {
            acc ^= core::ptr::read_volatile(buf.as_ptr().add(off));
        }
        core::hint::black_box(acc);
    }
}

extern "C" fn stack_deep_probe_entry() -> ! {
    let mut sink = 0u64;
    deep_consume(STACK_PROBE_DEPTH, &mut sink);
    core::hint::black_box(sink);
    STACK_PROBE_DONE.store(true, core::sync::atomic::Ordering::Release);
    loop {
        yield_now();
    }
}

pub fn test_stack_hardening() {
    crate::println!("--- [Testing RISC-V Stack Canary, Exhaustion Guards & Bounded Stack Allocation] ---");

    // The boot self-test runs on the BOOT stack, which is not a task. The
    // scheduler's current-task index therefore has no meaning here: capture
    // it (and the pid allocator) at entry and restore both at exit, and park
    // the index at usize::MAX ("no current task") around the cleanup reaps so
    // `begin_reap`'s self-check ("cannot reap the process currently on stack")
    // -- which attributes "current" via the index -- cannot refuse a reap of
    // a task that merely sits at the stale index.
    let (pre_next_pid, pre_task_idx) = {
        let sched = SCHEDULER.lock();
        (sched.next_pid, sched.current_task_idx)
    };

    // 1. Aggregate accounting: the compile-time assert above pins
    //    MAX_TASKS * STACK_SIZE <= HEAP_SIZE / 4; report the boot-time state.
    let heap_free = crate::allocator::try_heap_free_bytes().unwrap_or(0);
    crate::println!(
        "[STACK] aggregate budget: MAX_TASKS({}) x STACK_SIZE({}) = {} B <= HEAP_SIZE({})/4 = {} B; heap free at self-test: {} B",
        MAX_TASKS,
        STACK_SIZE,
        MAX_TASKS * STACK_SIZE,
        crate::allocator::HEAP_SIZE,
        crate::allocator::HEAP_SIZE / 4,
        heap_free
    );

    // 2. Exhaustion-margin predicate (pure): fires strictly INSIDE the region,
    //    never outside it, so boot/foreign stacks can never false-positive.
    let fbase = 0x1000_0000u64;
    let ftop = fbase + STACK_SIZE as u64;
    assert_eq!(
        stack_headroom(fbase, ftop, fbase + 16, STACK_EXHAUSTION_MARGIN),
        StackHeadroom::Exhausted { free: 16 }
    );
    assert_eq!(
        stack_headroom(fbase, ftop, fbase + (STACK_EXHAUSTION_MARGIN as u64 - 1), STACK_EXHAUSTION_MARGIN),
        StackHeadroom::Exhausted { free: STACK_EXHAUSTION_MARGIN - 1 }
    );
    assert_eq!(
        stack_headroom(fbase, ftop, fbase + STACK_EXHAUSTION_MARGIN as u64, STACK_EXHAUSTION_MARGIN),
        StackHeadroom::Ok { free: STACK_EXHAUSTION_MARGIN }
    );
    assert_eq!(
        stack_headroom(fbase, ftop, fbase - 8, STACK_EXHAUSTION_MARGIN),
        StackHeadroom::Unattributed,
        "SP below the base must NOT fire the margin guard (canary checkpoints own that case)"
    );
    assert_eq!(
        stack_headroom(fbase, ftop, ftop, STACK_EXHAUSTION_MARGIN),
        StackHeadroom::Unattributed
    );
    assert_eq!(
        stack_headroom(fbase, ftop, fbase + 32 * 1024, STACK_EXHAUSTION_MARGIN),
        StackHeadroom::Ok { free: 32 * 1024 }
    );

    // 3. Fallible allocation writes the canary at the overflow end and zeroes
    //    the block.
    let probe_stack = alloc_task_stack().expect("stack allocation on a healthy heap");
    let pbase = probe_stack.as_ptr() as u64;
    assert_eq!(canary_at(pbase), Ok(()), "canary must sit at the allocation base (overflow end)");
    assert!(
        probe_stack[8..64].iter().all(|&b| b == 0),
        "stack block must be zeroed above the canary"
    );
    drop(probe_stack);

    // 4. Detection demo: a deliberately overflowed stack MUST be detected.
    // (a) Write a frame pattern through the canary slot of a real allocated
    //     block -- exactly what a linear overflow does in its last instants
    //     (writes stay INSIDE the block: no adjacent heap metadata is touched).
    let victim = alloc_task_stack().expect("victim stack allocation");
    let vbase = victim.as_ptr();
    unsafe {
        for i in 0..8u64 {
            core::ptr::write_volatile(
                vbase.offset((i * 8) as isize) as *mut u64,
                0x5441_C0DE_0000_0000u64 | i,
            );
        }
    }
    assert!(
        canary_at(vbase as u64).is_err(),
        "canary check must DETECT a deliberately corrupted stack base"
    );
    unsafe {
        (vbase as *mut u64).write_unaligned(STACK_CANARY);
    }
    drop(victim);

    // (b) Live-task canary corruption: spawn a task, poison its canary, prove
    //     the checkpoint predicate detects it, restore, and reap cleanly.
    let demo_pid = {
        let mut sched = SCHEDULER.lock();
        let pid = sched.spawn_user_process(0, "stack_canary_demo", 0, 0, None, CapabilityTable::new());
        assert!(pid > 0, "demo task spawn must succeed on a healthy heap");
        pid
    };
    {
        let sched = SCHEDULER.lock();
        let t = sched.tasks.iter().find(|t| t.id == demo_pid).expect("demo task");
        assert!(task_canary_status(t).is_ok(), "fresh task canary must be intact");
    }
    {
        let sched = SCHEDULER.lock();
        let t = sched.tasks.iter().find(|t| t.id == demo_pid).expect("demo task");
        // The task never ran; the poison simulates the AFTERMATH of an
        // overflow (the detection the 64 KiB fix lacked), not live corruption.
        unsafe {
            (t.stack.as_ptr() as *mut u64).write_unaligned(0xBAD1_BAD1_BAD1_BAD1);
        }
    }
    {
        let mut sched = SCHEDULER.lock();
        let t = sched.tasks.iter_mut().find(|t| t.id == demo_pid).expect("demo task");
        assert!(
            task_canary_status(t).is_err(),
            "canary checkpoint must DETECT deliberate corruption of a live task stack"
        );
        unsafe {
            (t.stack.as_ptr() as *mut u64).write_unaligned(STACK_CANARY);
        }
        t.state = TaskState::Terminated;
        // Park the index at "no current task" for the cleanup reap (see the
        // capture note at the top of this test).
        sched.current_task_idx = usize::MAX;
        assert!(sched.reap_task(SUPERVISOR_PID, true, demo_pid).is_ok(), "demo task must reap cleanly after restore");
    }

    // 5. Deep-path probe: a deep recursion chain must fit the budget with
    //    margin, execute for real on its own heap-allocated task stack, and
    //    leave the canary intact. The partner task occupies the LOWER index
    //    on purpose: the first cooperative switch hands the boot context to
    //    tasks[current_task_idx], so the probe must not be index 0 or its
    //    initial context (stack top + probe ra) would be clobbered before it
    //    ever runs.
    STACK_PROBE_DONE.store(false, core::sync::atomic::Ordering::Release);
    let (probe_partner, probe_pid) = {
        let mut sched = SCHEDULER.lock();
        // The partner exists only to occupy the lower task index: the first
        // cooperative switch hands the boot context to tasks[0], so the
        // partner's own entry never runs (its context becomes the carrier).
        let partner = sched.spawn_user_process(0, "stack_probe_partner", 0, 0, None, CapabilityTable::new());
        assert!(partner > 0, "probe partner spawn must succeed");
        let probe = sched.spawn_user_process(0, "stack_deep_probe", 0, 0, None, CapabilityTable::new());
        assert!(probe > 0, "deep probe spawn must succeed");
        assert!(partner < probe, "partner must occupy the lower task index");
        // Route the probe's first schedule at the probe entry instead of
        // `user_process_entry` (this is a kernel-side probe; S-mode ecall is
        // not a valid syscall path on this architecture).
        if let Some(t) = sched.tasks.iter_mut().find(|t| t.id == probe) {
            t.context.set_ra(stack_deep_probe_entry as *const () as usize as u64);
        }
        // The first spawn into an empty table armed the usize::MAX sentinel;
        // point the scheduler at the partner so prepare_switch is well-defined.
        sched.current_task_idx = 0;
        (partner, probe)
    };

    // Bounded spin: each yield round-robins the partner (carrying the boot
    // context) and the probe until the probe finishes its deep chain.
    let mut spins = 0u32;
    while !STACK_PROBE_DONE.load(core::sync::atomic::Ordering::Acquire) && spins < 1_000_000 {
        yield_now();
        spins += 1;
    }
    assert!(
        STACK_PROBE_DONE.load(core::sync::atomic::Ordering::Acquire),
        "deep-path probe must complete within the bounded spin"
    );

    {
        let sched = SCHEDULER.lock();
        let t = sched.tasks.iter().find(|t| t.id == probe_pid).expect("probe task");
        assert!(
            task_canary_status(t).is_ok(),
            "deep-path probe must not corrupt its canary"
        );
        #[cfg(feature = "debug-control-plane")]
        {
            let (base, top) = task_stack_bounds(t);
            let base = base as u64;
            let top = top as u64;
            let min_sp = t.stack_min_sp.load(core::sync::atomic::Ordering::Relaxed);
            assert!(min_sp != 0, "dev build must have recorded the probe's high-water");
            let headroom = min_sp.saturating_sub(base);
            assert!(
                headroom > (STACK_EXHAUSTION_MARGIN + 8 * 1024) as u64,
                "deep-path probe headroom {} B must exceed margin {} B + 8 KiB slack",
                headroom,
                STACK_EXHAUSTION_MARGIN
            );
            crate::println!(
                "[STACK] deep-path probe: depth={} frames, min_sp=0x{:X} base=0x{:X} top=0x{:X} used={}B headroom={}B margin={}B -> FITS with slack",
                STACK_PROBE_DEPTH,
                min_sp,
                base,
                top,
                top - min_sp,
                headroom,
                STACK_EXHAUSTION_MARGIN
            );
        }
        #[cfg(not(feature = "debug-control-plane"))]
        {
            // Production build: no high-water instrumentation exists. The
            // evidence is the completed deep chain plus the intact canary
            // (the guard checkpoints fail closed otherwise).
            crate::println!(
                "[STACK] deep-path probe: depth={} frames completed on its own task stack; canary intact (production build: high-water instrumentation compiled out)",
                STACK_PROBE_DEPTH
            );
        }
    }

    // Dev-only high-water table dump: called OUTSIDE the scheduler lock (the
    // dump takes the lock itself via `try_lock`; calling it from inside a
    // held-lock block would always skip).
    #[cfg(feature = "debug-control-plane")]
    dump_stack_high_water();

    {
        let mut sched = SCHEDULER.lock();
        // Park the index at "no current task" for the cleanup reaps: the
        // partner sits at index 0, which the self-check would otherwise
        // attribute as "currently on stack" and refuse.
        sched.current_task_idx = usize::MAX;
        for pid in [probe_pid, probe_partner] {
            if let Some(t) = sched.tasks.iter_mut().find(|t| t.id == pid) {
                t.state = TaskState::Terminated;
            }
            assert!(sched.reap_task(SUPERVISOR_PID, true, pid).is_ok(), "probe tasks must reap cleanly");
        }
        assert!(sched.tasks.is_empty(), "stack-hardening self-test must leave the task table empty");
    }

    // 6. Repeated task spawn/reap stress: stack allocation/reclaim churn must
    //    leave no task behind, no corruption (every reap runs the canary
    //    checkpoint), and no heap leak.
    let baseline_len = {
        let sched = SCHEDULER.lock();
        sched.tasks.len()
    };
    let baseline_free = crate::allocator::try_heap_free_bytes().unwrap_or(0);
    const STRESS_ROUNDS: usize = 8;
    const STRESS_BATCH: usize = 4;
    for round in 0..STRESS_ROUNDS {
        let mut pids = [0u32; STRESS_BATCH];
        {
            let mut sched = SCHEDULER.lock();
            for (i, p) in pids.iter_mut().enumerate() {
                *p = sched.spawn_user_process(0, "stack_stress", 0, 0, None, CapabilityTable::new());
                assert!(*p > 0, "stress spawn round {} task {} must succeed on a healthy heap", round, i);
            }
        }
        {
            let mut sched = SCHEDULER.lock();
            for &pid in pids.iter() {
                if let Some(t) = sched.tasks.iter_mut().find(|t| t.id == pid) {
                    t.state = TaskState::Terminated;
                }
            }
        }
        {
            let mut sched = SCHEDULER.lock();
            for &pid in pids.iter() {
                assert!(
                    sched.reap_task(SUPERVISOR_PID, true, pid).is_ok(),
                    "stress reap round {} pid {} must succeed",
                    round,
                    pid
                );
            }
            assert_eq!(
                sched.tasks.len(),
                baseline_len,
                "stress round {} must leave no task behind",
                round
            );
        }
    }
    let free_after = crate::allocator::try_heap_free_bytes().unwrap_or(0);
    // The linked-list allocator coalesces freed blocks, so free space must
    // return to baseline within a bounded tolerance (TCB/IPC vector residue).
    assert!(
        free_after >= baseline_free.saturating_sub(64 * 1024),
        "stack spawn/reap stress leaked heap: baseline {} B, after {} B",
        baseline_free,
        free_after
    );
    crate::println!(
        "[STACK] spawn/reap stress: {} rounds x {} tasks = {} spawn/reap cycles; task table back to baseline ({}), heap free {} B (baseline {} B, tolerance 64 KiB)",
        STRESS_ROUNDS,
        STRESS_BATCH,
        STRESS_ROUNDS * STRESS_BATCH,
        baseline_len,
        free_after,
        baseline_free
    );

    // Restore the pid allocator and current-task index exactly as this test
    // found them, so the boot flow that follows (PID1, the services, the
    // journey's console verbs) observes the pristine scheduler state.
    {
        let mut sched = SCHEDULER.lock();
        assert!(sched.tasks.is_empty(), "stack-hardening self-test must leave the task table empty");
        sched.next_pid = pre_next_pid;
        sched.current_task_idx = pre_task_idx;
    }

    crate::println!("[TEST] RISC-V Stack Hardening: canary detection, exhaustion margin, bounded spawn, deep-path headroom, and spawn/reap stress VERIFIED.");
}
