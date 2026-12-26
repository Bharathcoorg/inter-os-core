// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Inter OS Multitasking & Process Foundation
//!
//! Provides the core primitives for threads and processes: `TaskId`,
//! `TaskState`, `TaskControlBlock` (TCB), stack management, and scheduling.

pub mod context;
pub mod futex;
pub mod images;
pub mod process;
pub mod scheduler;
pub mod user;

use alloc::boxed::Box;
use alloc::sync::Arc;
use spin::Mutex;
use core::sync::atomic::{AtomicU64, Ordering};

pub use context::{switch_context, switch_context_discard_prev, FpuState, TaskContext};
pub use process::{ProcessId, ProcessRecord, ProcessState, ResourceLimits};
pub use scheduler::{on_timer_tick, terminate_current, yield_now, Scheduler, SCHEDULER};
pub use images::{
    USER_INIT_ELF, APP_SETTINGS_ELF, COMPOSITOR_ELF, LAUNCHER_ELF,
    APP_DIALER_ELF, APP_VAULT_ELF, APP_CAMERA_ELF, APP_CALCULATOR_ELF, APP_BROWSER_ELF,
    APP_MESSAGES_ELF, APP_CALENDAR_ELF, APP_MUSIC_ELF, APP_FILE_MANAGER_ELF, APP_GALLERY_ELF,
};
pub use user::{
    spawn_user_init,
    spawn_acrd,
    spawn_android_app_process,
    spawn_app_settings,
    spawn_app_dialer,
    spawn_app_vault,
    spawn_app_camera,
    spawn_app_calculator,
    spawn_app_browser,
    spawn_app_messages,
    spawn_app_calendar,
    spawn_app_music,
    spawn_packaged_process,
};
use crate::capability::CapabilityTable;

/// Size of the dedicated kernel stack allocated per task (128 KiB).
pub const TASK_STACK_SIZE: usize = 128 * 1024;

/// Stack guard canary word placed at the bottom of the stack to detect overflows.
pub const STACK_CANARY: u64 = 0xDEAD_BEEF_C0DE_CAFE;

/// Per-spawn heap reserve (bytes) on top of `TASK_STACK_SIZE` used by the
/// advisory headroom pre-check: the TCB, the IPC mailbox and neighbouring
/// per-task allocations must also fit after the stack is handed out.
pub const STACK_ALLOC_RESERVE: usize = 8 * 1024;

// Aggregate stack accounting. The process table bounds task creation at
// MAX_PROCESSES (128) slots, so the process-bounded stack budget is
// 128 x 128 KiB = 16 MiB, which must fit in at most one quarter of the
// 64 MiB heap (leaving 48 MiB for every other kernel allocation).
//
// WHY the thread table is NOT in this assertion: MAX_THREADS (1024) counts
// thread RECORDS, and 1024 x 128 KiB = 128 MiB does not fit the heap. Thread
// stacks beyond the heap-backed budget are therefore refused at RUNTIME by
// the fallible allocation (`KernelStack::allocate` -> `None` -> spawn fails
// closed with the caller's existing error paths), which is the guarantee that
// matters; this compile-time assertion pins the process-table budget only.
const _: () = {
    assert!(
        process::MAX_PROCESSES * TASK_STACK_SIZE <= crate::allocator::HEAP_SIZE / 4,
        "aggregate process-bounded task-stack budget must fit in HEAP_SIZE/4"
    );
    // Evidence floor: the 128 KiB budget is proven by the running kernel; do
    // not let it be reduced below 64 KiB without new evidence -- the build
    // refuses.
    assert!(TASK_STACK_SIZE >= 64 * 1024, "task stack budget floor");
};

/// Pure heap-affordability predicate for one task-stack allocation. Returns
/// false when the heap's free bytes cannot back a `TASK_STACK_SIZE` stack plus
/// the per-spawn reserve. Kept pure so the boot self-test and host unit tests
/// can exercise the refusal logic without exhausting a real heap.
pub fn stack_alloc_affordable(heap_free_bytes: usize) -> bool {
    heap_free_bytes >= TASK_STACK_SIZE.saturating_add(STACK_ALLOC_RESERVE)
}

/// Maximum number of detached kernel stacks to hold in the recycling pool.
/// Bounded to avoid unbounded cache expansion while eliminating stack-driven
/// allocator fragmentation across repeated process spawn and exit cycles.
const STACK_POOL_CAPACITY: usize = 4;

/// Fixed-capacity, allocation-free recycling cache for detached kernel stacks.
/// Storing detached buffers in a static array guarantees that neither `push` nor `pop`
/// will ever allocate on the heap or trigger allocator re-entrancy.
static STACK_POOL: Mutex<[Option<Box<[u8]>>; STACK_POOL_CAPACITY]> = Mutex::new([None, None, None, None]);

/// Dedicated kernel stack memory for a task.
/// Automatically recycled into `STACK_POOL` on drop when capacity permits,
/// avoiding repeated 128 KiB heap allocations and allocator churn during lifecycle stress.
pub struct KernelStack {
    inner: Option<Box<[u8]>>,
}

impl core::fmt::Debug for KernelStack {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KernelStack({:p}, len={})", self.as_ptr(), self.len())
    }
}

impl KernelStack {
    /// Creates an empty kernel stack descriptor (used for primordial bootstrap thread).
    pub const fn empty() -> Self {
        Self { inner: None }
    }

    /// Allocates a dedicated kernel stack, popping from `STACK_POOL` if available.
    ///
    /// WHY fallible: the fresh-allocation path used to go through
    /// `Box::new_uninit_slice`, which aborts the kernel through the `oom` lang
    /// item when the 64 MiB heap is exhausted, BEFORE the spawn's IPC
    /// registration and cleanup-slot bookkeeping ran. This returns `None` on
    /// exhaustion (advisory headroom pre-check plus a raw global-allocator
    /// allocation that yields null on OOM -- `alloc::alloc::alloc` does NOT
    /// route through `handle_alloc_error`, verified against
    /// library/alloc/src/alloc.rs in the pinned toolchain), so callers refuse
    /// the spawn consistently through their existing error paths.
    pub fn allocate() -> Option<Self> {
        let recycled = {
            if let Some(mut pool) = STACK_POOL.try_lock() {
                let mut found = None;
                for slot in pool.iter_mut() {
                    if slot.is_some() {
                        found = slot.take();
                        break;
                    }
                }
                found
            } else {
                None
            }
        };

        let stack = if let Some(mut s) = recycled {
            if s.len() == TASK_STACK_SIZE {
                // Volatile sanitization ensures LLVM DSE cannot eliminate the zeroing
                crate::crypto::zeroize_slice(&mut s);
                s
            } else {
                Self::create_fresh_stack()?
            }
        } else {
            Self::create_fresh_stack()?
        };

        Some(Self { inner: Some(stack) })
    }

    fn create_fresh_stack() -> Option<Box<[u8]>> {
        // Heap-bounded advisory pre-check: the stack plus the per-spawn
        // reserve must fit. `None` from `try_heap_stats` (host test builds,
        // contended lock) means "unknown" -- proceed to the fallible
        // allocation, which is the actual guarantee.
        if let Some((_, free)) = crate::allocator::try_heap_stats() {
            if !stack_alloc_affordable(free) {
                crate::serial_println!(
                    "[STACK] task stack alloc refused: heap free {} B < required {} B (stack {} + reserve {}); spawn fails closed",
                    free,
                    TASK_STACK_SIZE + STACK_ALLOC_RESERVE,
                    TASK_STACK_SIZE,
                    STACK_ALLOC_RESERVE
                );
                return None;
            }
        }
        let layout = core::alloc::Layout::array::<u8>(TASK_STACK_SIZE).ok()?;
        let ptr = unsafe { alloc::alloc::alloc(layout) };
        if ptr.is_null() {
            crate::serial_println!(
                "[STACK] task stack alloc returned null (heap exhausted); spawn fails closed"
            );
            return None;
        }
        unsafe {
            core::ptr::write_bytes(ptr, 0, TASK_STACK_SIZE);
            Some(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
                ptr,
                TASK_STACK_SIZE,
            )))
        }
    }
}

impl core::ops::Deref for KernelStack {
    type Target = [u8];
    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        match &self.inner {
            Some(s) => s.as_ref(),
            None => &[],
        }
    }
}

impl core::ops::DerefMut for KernelStack {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        match &mut self.inner {
            Some(s) => s.as_mut(),
            None => &mut [],
        }
    }
}

impl Drop for KernelStack {
    fn drop(&mut self) {
        if let Some(mut s) = self.inner.take() {
            if s.len() == TASK_STACK_SIZE {
                // Scrub stack with volatile writes before caching or releasing to allocator
                crate::crypto::zeroize_slice(&mut s);
                if let Some(mut pool) = STACK_POOL.try_lock() {
                    let mut stored = false;
                    for slot in pool.iter_mut() {
                        if slot.is_none() {
                            *slot = Some(s);
                            stored = true;
                            break;
                        }
                    }
                    if !stored {
                        // Pool capacity full: s is dropped and returned to LockedHeap
                    }
                }
            }
        }
    }
}

/// Strongly typed task identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(pub u64);

impl TaskId {
    /// Generates a globally unique TaskId.
    pub fn new() -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        TaskId(NEXT_ID.fetch_add(1, Ordering::Relaxed))
    }
}

/// Scheduling class determining CPU execution guarantees and priority behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulingClass {
    /// Normal priority-based time-sliced round-robin scheduling.
    Normal,
    /// Earliest-Deadline-First Real-Time class for ultra-low-latency UI/VSync pipelines.
    RealTime,
}

/// Execution state of a task in the operating system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    /// Ready to run, waiting for CPU time slice in run queue.
    Ready,
    /// Currently executing on CPU.
    Running,
    /// Blocked awaiting an external event, IPC message, or timer tick.
    Blocked,
    /// Blocked waiting for a child process to exit (waitpid).
    WaitPid(u64),
    /// Terminated but awaiting parent to reap exit status (zombie).
    Zombie,
    /// Terminated and fully reaped, awaiting resource reclamation.
    Terminated,
}

impl TaskState {
    pub const fn code(&self) -> u8 {
        match self {
            TaskState::Ready => 0,
            TaskState::Running => 1,
            TaskState::Blocked => 2,
            TaskState::WaitPid(_) => 3,
            TaskState::Zombie => 4,
            TaskState::Terminated => 5,
        }
    }
}

/// Enumerable task record for user-space system queries.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskRecord {
    pub task_id: u64,
    pub name: [u8; 16],
    pub name_len: u8,
    pub state: u8, // 0=Ready, 1=Running, 2=Blocked
    pub _reserved: [u8; 6],
    pub cpu_ticks: u64,
    pub mem_bytes: u64,
}

/// Enumerates up to `out.len()` active tasks from the scheduler.
pub fn enumerate_tasks(out: &mut [TaskRecord]) -> usize {
    let mut count = 0;
    if let Some(scheduler) = SCHEDULER.try_lock() {
        for tcb in scheduler.tasks_iter() {
            if count >= out.len() {
                break;
            }
            let mut name_buf = [0u8; 16];
            let name_bytes = tcb.name.as_bytes();
            let nlen = name_bytes.len().min(16);
            name_buf[..nlen].copy_from_slice(&name_bytes[..nlen]);

            let state_code = match tcb.state {
                TaskState::Ready => 0,
                TaskState::Running => 1,
                _ => 2,
            };

            let mem_bytes = if let Some(ref pt_arc) = tcb.page_table {
                if let Some(pt) = pt_arc.try_lock() {
                    if pt.user_mapped_bytes > 0 {
                        pt.user_mapped_bytes as u64
                    } else {
                        (pt.allocated_frames.len() as u64).saturating_mul(4096)
                    }
                } else {
                    0
                }
            } else {
                0
            } + (if !tcb.stack.is_empty() { TASK_STACK_SIZE as u64 } else { 0 });

            out[count] = TaskRecord {
                task_id: tcb.id.0,
                name: name_buf,
                name_len: nlen as u8,
                state: state_code,
                _reserved: [0; 6],
                cpu_ticks: tcb.cpu_ticks,
                mem_bytes,
            };
            count += 1;
        }
    }
    count
}

/// Task Control Block (TCB) maintaining complete execution state and security capabilities.
pub type SharedAddressSpace = Arc<Mutex<crate::memory::TaskPageTable>>;

/// Kernel-verified security identity for a task/process.
///
/// Established at spawn time from the verified package descriptor and the
/// SHA-256 cryptographic digest of the loaded ELF binary. This guarantees that
/// application permissions and consent grants cannot be spoofed or inherited by
/// rogue Ring-3 processes supplying arbitrary strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityIdentity {
    /// Canonical package identifier (e.g. "org.interos.agentmanager").
    pub package_id: &'static str,
    /// Cryptographic SHA-256 digest of the loaded executable binary payload.
    pub code_digest: [u8; 32],
    /// Whether this task runs with first-party system privilege.
    pub is_system: bool,
}

impl SecurityIdentity {
    pub const fn empty() -> Self {
        Self {
            package_id: "",
            code_digest: [0u8; 32],
            is_system: false,
        }
    }

    pub const fn kernel() -> Self {
        Self {
            package_id: "org.interos.kernel",
            code_digest: [0u8; 32],
            is_system: true,
        }
    }
}

pub struct TaskControlBlock {
    /// Unique task ID.
    pub id: TaskId,
    /// Human-readable diagnostic name for the task.
    pub name: &'static str,
    /// Verified application security identity bound at spawn time.
    pub security_identity: Option<SecurityIdentity>,
    /// Current scheduling state.
    pub state: TaskState,
    /// Preserved hardware register context (stack pointer).
    pub context: TaskContext,
    /// Dedicated kernel stack memory.
    pub stack: KernelStack,
    /// Capability table holding guarded access tokens.
    pub cap_table: CapabilityTable,
    /// Total CPU timer ticks consumed by this task.
    pub cpu_ticks: u64,
    /// Priority level (higher numbers run with precedence).
    pub priority: u8,
    /// Base priority before any priority inheritance elevation.
    pub base_priority: u8,
    /// Active priority inheritance boosts count.
    pub priority_boosts: u8,
    /// Scheduling class (Normal or RealTime EDF).
    pub sched_class: SchedulingClass,
    /// Absolute deadline in timer ticks for EDF dispatch. 0 means unspecified.
    pub deadline_ticks: u64,
    /// Remaining frame budget in nanoseconds (<8.3ms for 120Hz, <16.6ms for 60Hz).
    pub frame_budget_ns: u64,
    /// Dedicated hardware virtual memory address space (CR3 Page Table).
    pub page_table: Option<SharedAddressSpace>,
    /// Cached physical frame for CR3 switch, accessible without spinlock contention.
    pub cr3_frame: Option<x86_64::structures::paging::PhysFrame<x86_64::structures::paging::Size4KiB>>,
    /// Virtual address of userspace entry point (Ring 3 RIP).
    pub user_entry: usize,
    /// Virtual address of userspace stack top (Ring 3 RSP).
    pub user_stack_top: usize,
    /// Thread-Local Storage (TLS) base address loaded into IA32_FS_BASE MSR on dispatch.
    pub tls_base: u64,
    /// User argument passed in RDI to thread entry point.
    pub user_arg: u64,
    /// Stable process identity owning this task. A process may later own multiple threads.
    pub process_id: Option<ProcessId>,
    /// Parent task ID (0 = init / no parent).
    pub parent_id: TaskId,
    /// Exit code set on termination (only valid in Zombie/Terminated state).
    pub exit_code: i32,
    /// Whether termination has been requested cooperatively on syscall exit.
    pub pending_kill: bool,
    /// Dev-only kernel-stack high-water mark (minimum RSP sampled at
    /// scheduling time). Compiled ONLY with the `debug-control-plane`
    /// feature; production TCBs carry no instrumentation. 0 = never recorded.
    #[cfg(feature = "debug-control-plane")]
    pub stack_min_rsp: AtomicU64,
}

impl TaskControlBlock {
    /// Creates a new Task Control Block with an allocated stack and initial context.
    ///
    /// WHY fallible: the per-task kernel stack allocation is heap-bounded
    /// (see [`KernelStack::allocate`]). On heap exhaustion this returns
    /// `None` and the caller refuses the spawn through its existing error
    /// path -- no half-created task, no abort-on-OOM.
    pub fn new(
        name: &'static str,
        entry_point: extern "C" fn() -> !,
        cap_table: CapabilityTable,
        priority: u8,
    ) -> Option<Self> {
        let mut stack = KernelStack::allocate()?;

        // Write canary at the bottom of the stack
        unsafe {
            let canary_ptr = stack.as_mut_ptr() as *mut u64;
            *canary_ptr = STACK_CANARY;
        }

        // Initialize stack frame for context switching
        let context = unsafe { TaskContext::create_initial(&mut stack, entry_point) };

        let id = TaskId::new();
        let mut cap_table = cap_table;
        cap_table.set_owner_task(id);

        Some(Self {
            id,
            name,
            security_identity: None,
            state: TaskState::Ready,
            context,
            stack,
            cap_table,
            cpu_ticks: 0,
            base_priority: priority,
            priority,
            priority_boosts: 0,
            sched_class: SchedulingClass::Normal,
            deadline_ticks: 0,
            frame_budget_ns: 16_666_666,
            page_table: None,
            cr3_frame: None,
            user_entry: 0,
            user_stack_top: 0,
            tls_base: 0,
            user_arg: 0,
            process_id: None,
            parent_id: TaskId(0),
            exit_code: 0,
            pending_kill: false,
            #[cfg(feature = "debug-control-plane")]
            stack_min_rsp: AtomicU64::new(0),
        })
    }

    /// Attaches an isolated hardware page table to this task.
    pub fn with_page_table(mut self, pt: crate::memory::TaskPageTable) -> Self {
        self.cr3_frame = Some(pt.frame());
        self.page_table = Some(Arc::new(Mutex::new(pt)));
        self
    }

    /// Creates an existing/current task representation (for the bootstrap main thread).
    pub fn from_current(name: &'static str, cap_table: CapabilityTable) -> Self {
        let mut cap_table = cap_table;
        cap_table.set_owner_task(TaskId(0));

        Self {
            id: TaskId(0), // Task 0 is the primordial kernel main thread
            name,
            security_identity: Some(SecurityIdentity::kernel()),
            state: TaskState::Running,
            context: TaskContext::empty(),
            stack: KernelStack::empty(),
            cap_table,
            cpu_ticks: 0,
            base_priority: 0,
            priority: 0,
            priority_boosts: 0,
            sched_class: SchedulingClass::Normal,
            deadline_ticks: 0,
            frame_budget_ns: 16_666_666,
            page_table: None,
            cr3_frame: None,
            user_entry: 0,
            user_stack_top: 0,
            tls_base: 0,
            user_arg: 0,
            process_id: None,
            parent_id: TaskId(0),
            exit_code: 0,
            pending_kill: false,
            #[cfg(feature = "debug-control-plane")]
            stack_min_rsp: AtomicU64::new(0),
        }
    }

    /// Verifies that the stack canary word at the bottom of the stack has not been overwritten.
    pub fn check_stack_integrity(&self) -> bool {
        if self.stack.is_empty() {
            return true; // Main task stack is managed by bootloader
        }
        unsafe {
            let canary_ptr = self.stack.as_ptr() as *const u64;
            *canary_ptr == STACK_CANARY
        }
    }

    /// Returns the virtual top address of this task's dedicated kernel stack.
    pub fn kernel_stack_top(&self) -> u64 {
        if self.stack.is_empty() {
            0
        } else {
            (self.stack.as_ptr() as u64) + (TASK_STACK_SIZE as u64) - 16
        }
    }
}

impl Drop for TaskControlBlock {
    fn drop(&mut self) {
        // Volatile-zeroize saved FPU/SSE/XMM0..XMM15 state before TCB memory
        // is released or reused in the scheduler task vector.
        self.context.zeroize_fpu();
        // Reap checkpoint: REPORT (the fail-closed panic lives in
        // `prepare_switch`, which checks the departing task's canary before
        // any switch) if the stack canary was corrupted. By drop time the
        // system has already decided to reclaim this TCB, so this is the
        // detection report at reap time: the stack memory is about to be
        // freed and possibly reused while the corruption it witnessed may
        // have damaged adjacent heap.
        if !self.check_stack_integrity() {
            crate::serial_println!(
                "[STACK] WARNING: task {:?} ('{}') breached its stack canary; stack memory released to the allocator",
                self.id,
                self.name
            );
        }
    }
}

/// Dev-only diagnostic: per-task kernel-stack high-water table (minimum RSP
/// sampled at scheduling time, bytes used, headroom to the overflow end).
/// Compiled ONLY with the `debug-control-plane` feature -- production images
/// carry no high-water instrumentation at all.
///
/// LIMITATION (documented per the per-arch stack models): this architecture's
/// sampling point is the scheduling boundary (`prepare_switch`), not the
/// deepest point inside a timeslice -- deep-path sampling lives in the
/// syscall/interrupt stubs outside the task module. The canary plus the
/// `prepare_switch` integrity check remain the overflow detection; this
/// sample is headroom evidence only.
#[cfg(feature = "debug-control-plane")]
pub fn dump_stack_high_water() {
    if let Some(sched) = SCHEDULER.try_lock() {
        crate::serial_println!(
            "[STACK-HW] per-task kernel-stack high-water (dev instrumentation; switch-time min RSP):"
        );
        for tcb in sched.tasks_iter() {
            let top = tcb.kernel_stack_top();
            let min_rsp = tcb.stack_min_rsp.load(Ordering::Relaxed);
            if min_rsp == 0 || top == 0 {
                crate::serial_println!("[STACK-HW] task {:?} ('{}') min_rsp=<never-ran-or-no-stack>", tcb.id, tcb.name);
            } else {
                let base = (top + 16).saturating_sub(TASK_STACK_SIZE as u64);
                let used = top.saturating_sub(min_rsp);
                let headroom = min_rsp.saturating_sub(base);
                crate::serial_println!(
                    "[STACK-HW] task {:?} ('{}') min_rsp=0x{:X} base=0x{:X} top=0x{:X} used={}B headroom={}B",
                    tcb.id,
                    tcb.name,
                    min_rsp,
                    base,
                    top,
                    used,
                    headroom
                );
            }
        }
    }
}

#[cfg(test)]
mod stack_guard_tests {
    //! Host unit tests for the x86 stack-hardening mechanisms: canary
    //! placement and DETECTION on a deliberately corrupted stack, the
    //! heap-affordability predicate, and the aggregate stack accounting.
    //! These run under `cargo test --manifest-path kernel/Cargo.toml`
    //! (host test builds delegate allocation to the host allocator, so the
    //! fallible paths are exercised without a kernel heap).

    use super::*;
    use crate::capability::CapabilityTable;

    extern "C" fn dummy_entry() -> ! {
        loop {
            core::hint::spin_loop();
        }
    }

    fn test_tcb(name: &'static str) -> TaskControlBlock {
        TaskControlBlock::new(
            name,
            dummy_entry,
            CapabilityTable::new_for_task(TaskId::new(), 16),
            1,
        )
        .expect("stack allocation must succeed on the host test heap")
    }

    #[test]
    fn canary_is_written_at_the_stack_base_on_spawn() {
        let tcb = test_tcb("canary_spawn");
        assert!(tcb.check_stack_integrity(), "fresh TCB canary must verify");
        let base = tcb.stack.as_ptr() as u64;
        let found = unsafe { core::ptr::read_unaligned(base as *const u64) };
        assert_eq!(found, STACK_CANARY, "canary word must sit at the allocation base (overflow end)");
        // The initial context frame lives at the TOP of the stack, far from
        // the canary: spawning must not touch the canary slot.
        let top = tcb.kernel_stack_top();
        assert_eq!(top, base + TASK_STACK_SIZE as u64 - 16);
    }

    #[test]
    fn canary_check_detects_a_deliberately_corrupted_stack() {
        // The detection proof: poison the canary slot exactly as a stack
        // overflow would, then verify the checkpoint predicate FIRES.
        let mut tcb = test_tcb("canary_detect");
        assert!(tcb.check_stack_integrity());
        unsafe {
            (tcb.stack.as_mut_ptr() as *mut u64).write_unaligned(0xBAD1_BAD1_BAD1_BAD1);
        }
        assert!(
            !tcb.check_stack_integrity(),
            "canary check MUST detect deliberate corruption (detection, not just compilation)"
        );
        // Drop runs the reap-checkpoint report path (captured, not serial,
        // under cfg(test)); the zeroizing pool drop keeps this hermetic.
        drop(tcb);
    }

    #[test]
    fn kernel_stack_allocation_is_zeroed_and_sized() {
        let stack = KernelStack::allocate().expect("allocation on host test heap");
        assert_eq!(stack.len(), TASK_STACK_SIZE);
        assert!(stack.iter().all(|&b| b == 0), "fresh/pooled stack must be zeroed before use");
    }

    #[test]
    fn heap_affordability_predicate_refuses_insufficient_headroom() {
        // Pure predicate: the exact refusal boundary the spawn pre-check uses.
        assert!(!stack_alloc_affordable(0));
        assert!(!stack_alloc_affordable(TASK_STACK_SIZE));
        assert!(!stack_alloc_affordable(TASK_STACK_SIZE + STACK_ALLOC_RESERVE - 1));
        assert!(stack_alloc_affordable(TASK_STACK_SIZE + STACK_ALLOC_RESERVE));
        assert!(stack_alloc_affordable(TASK_STACK_SIZE * 2));
    }

    #[test]
    fn aggregate_stack_budget_fits_heap_with_headroom() {
        // Runtime mirror of the compile-time assertion: the process-bounded
        // stack budget (MAX_PROCESSES x TASK_STACK_SIZE) must fit in at most
        // one quarter of the heap. Thread overcommit beyond the heap-backed
        // budget is refused at runtime by the fallible allocation, which is
        // documented on the const assert.
        let budget = process::MAX_PROCESSES * TASK_STACK_SIZE;
        assert!(
            budget <= crate::allocator::HEAP_SIZE / 4,
            "process-bounded stack budget {} B must fit HEAP_SIZE/4 = {} B",
            budget,
            crate::allocator::HEAP_SIZE / 4
        );
        // Sanity: the budget is a real quarter-of-heap figure, not a typo.
        assert_eq!(budget, 16 * 1024 * 1024);
    }

    #[test]
    fn tcb_new_is_fallible_in_signature_and_consistent_on_success() {
        // A successful TCB::new must leave a verifiable canary and a Ready
        // state -- the consistent-failure contract's success half. The
        // failure half (None on exhaustion) is covered by the affordability
        // predicate test above: the pre-check and the raw null check share
        // that boundary, and the spawn call sites map None onto their
        // existing error paths (cleanup-slot release, Err/TaskId(0)).
        let tcb = test_tcb("fallible_ok");
        assert_eq!(tcb.state, TaskState::Ready);
        assert!(tcb.check_stack_integrity());
    }
}
