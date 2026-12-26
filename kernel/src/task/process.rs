// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Process lifecycle and resource accounting for the InterOS runtime.
//!
//! The scheduler owns execution; this module owns the process-level contract.
//! A process currently has one scheduler thread (the process leader). The data
//! model deliberately separates process identity from TaskId so true multi-thread
//! processes can be added without changing the userspace ABI.

use core::sync::atomic::{AtomicU64, Ordering};
use crate::sync::Mutex;
use crate::task::TaskId;

pub const MAX_PROCESSES: usize = 128;
pub const MAX_THREADS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProcessState { Running = 0, Background = 1, Suspended = 2, Killed = 3, Restarting = 4, Zombie = 5, Reaped = 6 }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    pub max_threads: u16,
    pub max_open_files: u16,
    pub max_network_sockets: u16,
    pub max_ipc_endpoints: u16,
    pub max_address_space_bytes: u64,
    pub max_background_cpu_ticks: u64,
    pub max_background_ipc: u16,
    pub max_background_network_bytes: u32,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_threads: 64,
            max_open_files: 256,
            max_network_sockets: 16,
            max_ipc_endpoints: 64,
            max_address_space_bytes: crate::task::user::user_address_space_limit() as u64,
            max_background_cpu_ticks: 500,
            max_background_ipc: 64,
            max_background_network_bytes: 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadRecord {
    pub task: TaskId,
    pub process: ProcessId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessRecord {
    pub id: ProcessId,
    pub leader_task: TaskId,
    pub parent_task: TaskId,
    pub state: ProcessState,
    pub exit_code: i32,
    pub thread_count: u16,
    pub open_file_count: u16,
    pub network_socket_count: u16,
    pub ipc_endpoint_count: u16,
    pub address_space_bytes: u64,
    pub limits: ResourceLimits,
    pub user_id: u32,
    /// Whether this process is an installed application subject to the per-app
    /// VFS sandbox.
    ///
    /// WHY an explicit flag and not only the process name: the sandbox root is
    /// derived from a reverse-DNS package name, but `parse_rapp` accepts any
    /// non-empty package id, so a verified package can carry a name the dotted
    /// heuristic does not recognise. Marking every installed package here lets
    /// the filesystem fail closed for a sandbox subject whose root cannot be
    /// established, instead of falling open to the whole VFS. Kernel tasks and
    /// system services are never marked: they hold no package identity and are
    /// deliberately exempt from the application sandbox.
    pub is_application: bool,
    pub background_started_ticks: u64,
    pub background_cpu_ticks: u64,
    pub background_ipc: u16,
    pub background_network_bytes: u32,
}

static NEXT_PROCESS_ID: AtomicU64 = AtomicU64::new(1);
pub static PROCESS_TABLE: Mutex<[Option<ProcessRecord>; MAX_PROCESSES]> = Mutex::new([None; MAX_PROCESSES]);
pub static THREAD_TABLE: Mutex<[Option<ThreadRecord>; MAX_THREADS]> = Mutex::new([None; MAX_THREADS]);

/// Serialises the tests that reason about the process table.
///
/// WHY it is here and not in one test module: the process table is a
/// process-global, and the tests that register a task live in several
/// modules. A lock in one of them does not lock the others, so two tests
/// in different modules still interleave. That shows up as a failure that
/// appears on one run and not the next, which is the definition of
/// untrustworthy. `std` is available under `cfg(test)`, so the lock costs
/// nothing in the guest.
#[cfg(test)]
pub static PROCESS_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn register_leader(task: TaskId, parent_task: TaskId) -> Option<ProcessId> {
    if task == TaskId(0) { return None; }
    let id = ProcessId(NEXT_PROCESS_ID.fetch_update(Ordering::Relaxed, Ordering::Relaxed,
        |next| next.checked_add(1)).ok()?);
    let record = ProcessRecord { id, leader_task: task, parent_task, state: ProcessState::Running, exit_code: 0, thread_count: 1, open_file_count: 0, network_socket_count: 0, ipc_endpoint_count: 0, address_space_bytes: 0, limits: ResourceLimits::default(), user_id: 0, is_application: false, background_started_ticks: 0, background_cpu_ticks: 0, background_ipc: 0, background_network_bytes: 0 };
    let mut table = PROCESS_TABLE.lock();
    let Some(slot) = table.iter_mut().find(|slot| slot.is_none()) else { return None; };
    let mut threads = THREAD_TABLE.lock();
    if threads.iter().flatten().any(|entry| entry.task == task) { return None; }
    let Some(thread_slot) = threads.iter_mut().find(|slot| slot.is_none()) else { return None; };
    *slot = Some(record);
    *thread_slot = Some(ThreadRecord { task, process: id });
    Some(id)
}

/// The attempts a process-table read spends before it reports that the table
/// could not be read.
///
/// WHY a budget and not a blocking lock: the filesystem enforcement path reads
/// the table while other subsystems' locks may be held, so a blocking wait
/// here is a deadlock risk. The budget is what turns "the table stayed busy"
/// into an answer the caller can fail closed on, and it is what keeps a
/// momentarily busy table from being read as "no answer at all".
///
/// WHY the budget is not shrunk to make a host case cheap: a single attempt
/// turns every momentary contention into a refusal, which is the opposite of
/// what the spin is for.
pub const TABLE_READ_SPINS: usize = 500_000;

/// Looks up the process owning `task`, distinguishing "no such thread" from
/// "the table could not be read".
///
/// `Ok(None)` is an answer: the table was read and nothing owns this task.
/// `Err(())` is not an answer, and a caller that turns it into `Ok(None)` is
/// deciding that an unreadable table means an unowned task.
fn try_process_for_task(task: TaskId) -> Result<Option<ProcessId>, ()> {
    try_process_for_task_within(task, TABLE_READ_SPINS)
}

/// The same read, with the attempt budget chosen by the caller.
///
/// WHY the budget is a parameter: a host case that has to observe an unreadable
/// table would otherwise have to hold a process-global table for the length of
/// the production budget, and every other host case that consults the table in
/// that window is told the table cannot be read. The question is the same; only
/// the patience is different.
fn try_process_for_task_within(task: TaskId, spins: usize) -> Result<Option<ProcessId>, ()> {
    for _ in 0..spins {
        if let Some(threads) = THREAD_TABLE.try_lock() {
            return Ok(threads.iter().flatten().find(|r| r.task == task).map(|r| r.process));
        }
        #[cfg(test)]
        std::thread::yield_now();
        #[cfg(not(test))]
        core::hint::spin_loop();
    }
    Err(())
}

pub fn process_for_task(task: TaskId) -> Option<ProcessId> {
    try_process_for_task(task).ok().flatten()
}

pub fn bind_user_for_task(task: TaskId, user_id: u32) -> Result<(), &'static str> {
    let process = process_for_task(task).ok_or("process not found")?;
    let mut table = PROCESS_TABLE.lock();
    let record = table.iter_mut().flatten().find(|r| r.id == process).ok_or("process not found")?;
    record.user_id = user_id;
    Ok(())
}

pub fn user_for_task(task: TaskId) -> Option<u32> {
    let process = process_for_task(task)?;
    PROCESS_TABLE.lock().iter().flatten().find(|r| r.id == process).map(|r| r.user_id).filter(|uid| *uid != 0)
}

/// Marks the process owning `task` as an installed application subject to the
/// per-app VFS sandbox. Idempotent.
///
/// WHY this is separate from `bind_user_for_task`: the sandbox flag records that
/// a task is an application even when its user identity cannot be bound, so the
/// filesystem can refuse it (fail closed) rather than grant it the whole VFS.
pub fn mark_application_for_task(task: TaskId) -> Result<(), &'static str> {
    let process = process_for_task(task).ok_or("process not found")?;
    let mut table = PROCESS_TABLE.lock();
    let record = table.iter_mut().flatten().find(|r| r.id == process).ok_or("process not found")?;
    record.is_application = true;
    Ok(())
}

/// Whether the process owning `task` is marked as an installed application.
///
/// `Some(false)` is an answer: the tables were read and this task is a kernel
/// task or system service, which carry no application mark. `None` means the
/// answer could not be established -- a table stayed busy for the whole bounded
/// spin, or a thread record names a process that is no longer in the table.
///
/// WHY the caller must not read `None` as `false`: the only production caller is
/// the VFS sandbox boundary, where "not an application" means "exempt from the
/// sandbox and entitled to the whole filesystem". Answering that from a failed
/// `try_lock` hands an application ambient VFS authority for as long as the table
/// is contended, which is the opposite of zero ambient authority. An unknown
/// subject is sandboxed; see `Vfs::task_is_sandbox_subject`.
///
/// Uses `try_lock` with a bounded spin so it is safe to call from the filesystem
/// enforcement path without risking a blocking lock under another subsystem's
/// lock.
pub fn task_is_application(task: TaskId) -> Option<bool> {
    task_is_application_within(task, TABLE_READ_SPINS)
}

/// The same predicate, with the attempt budget chosen by the caller.
///
/// WHY the budget is a parameter: the answer has to be pinnable for a table
/// that cannot be read, and a host case that holds a process-global table for
/// the length of the production budget is a case every other host case that
/// consults the table can collide with. The answer is the same question asked
/// with less patience.
fn task_is_application_within(task: TaskId, spins: usize) -> Option<bool> {
    let process = match try_process_for_task_within(task, spins) {
        Ok(Some(process)) => process,
        Ok(None) => return Some(false),
        Err(()) => return None,
    };
    for _ in 0..spins {
        if let Some(table) = PROCESS_TABLE.try_lock() {
            return table.iter().flatten().find(|r| r.id == process).map(|r| r.is_application);
        }
        #[cfg(test)]
        std::thread::yield_now();
        #[cfg(not(test))]
        core::hint::spin_loop();
    }
    None
}

/// Test-only: the same predicate with a caller-chosen attempt budget.
///
/// WHY this exists: pinning the unreadable-table rule needs a table that cannot
/// be read, and holding the real table for the length of the production budget
/// refuses every other host case that consults the table in that window. The
/// answer this returns is the answer the production predicate returns for a
/// table it could not read.
#[cfg(test)]
pub(crate) fn task_is_application_with_budget(task: TaskId, spins: usize) -> Option<bool> {
    task_is_application_within(task, spins)
}

pub fn record_for_process(process: ProcessId) -> Option<ProcessRecord> {
    for _ in 0..500_000 {
        if let Some(table) = PROCESS_TABLE.try_lock() {
            return table.iter().flatten().find(|r| r.id == process).copied();
        }
        #[cfg(test)]
        std::thread::yield_now();
        #[cfg(not(test))]
        core::hint::spin_loop();
    }
    None
}

/// Returns the number of live threads currently bound to `process`.
///
/// WHY this waits instead of returning 0 on a busy table: the sole caller uses
/// the answer to decide whether to purge a whole process's futex waiters, and a
/// 0 produced by a failed `try_lock` is indistinguishable from "the last thread
/// just left". That purged the wait state of siblings that were still running
/// and woke them on a condition that had not changed.
///
/// CONTEXT: reached from `reclaim_task`, which the kernel loop and the syscall
/// exit path call in task context, and also the tick's kill gate via
/// `terminate_current`. Waiting is safe on all three because each guarantees
/// the caller holds no kernel lock: the tick gate fires only on a Ring-3
/// frame, and the guest is single-CPU behind an interrupt gate, so nothing
/// else can hold THREAD_TABLE. A caller holding a kernel lock must not use this.
pub fn live_threads_for_process(process: ProcessId) -> usize {
    let threads = THREAD_TABLE.lock();
    threads.iter().flatten().filter(|r| r.process == process).count()
}

pub fn set_background(task: TaskId, now: u64) -> Result<(), &'static str> {
    let process = process_for_task(task).ok_or("process not found")?;
    let mut table = PROCESS_TABLE.lock();
    let r = table.iter_mut().flatten().find(|r| r.id == process).ok_or("process not found")?;
    if r.state == ProcessState::Running {
        r.state = ProcessState::Background;
        r.background_started_ticks = now;
        r.background_cpu_ticks = 0;
        r.background_ipc = 0;
        r.background_network_bytes = 0;
        drop(table);
        crate::capability::revocation::suspend_ephemeral_for_task(task);
        Ok(())
    } else {
        Err("process is not foreground")
    }
}

pub fn set_foreground(task: TaskId) -> Result<(), &'static str> {
    let process = process_for_task(task).ok_or("process not found")?;
    let mut table = PROCESS_TABLE.lock();
    let r = table.iter_mut().flatten().find(|r| r.id == process).ok_or("process not found")?;
    if r.state == ProcessState::Running {
        return Ok(());
    }
    if matches!(r.state, ProcessState::Background | ProcessState::Suspended) {
        r.state = ProcessState::Running;
        r.background_started_ticks = 0;
        r.background_cpu_ticks = 0;
        r.background_ipc = 0;
        r.background_network_bytes = 0;
        drop(table);
        crate::capability::revocation::reinstate_ephemeral_for_task(task);
        Ok(())
    } else { Err("process is not backgrounded") }
}

pub fn suspend(task: TaskId, now: u64) -> Result<(), &'static str> {
    let process = process_for_task(task).ok_or("process not found")?;
    let mut table = PROCESS_TABLE.lock();
    let r = table.iter_mut().flatten().find(|r| r.id == process).ok_or("process not found")?;
    if matches!(r.state, ProcessState::Running | ProcessState::Background) {
        r.state = ProcessState::Suspended;
        r.background_started_ticks = now;
        r.background_cpu_ticks = 0;
        drop(table);
        if let Some(mut sched) = crate::task::SCHEDULER.try_lock() {
            sched.block_task(task);
        }
        Ok(())
    } else { Err("process cannot be suspended") }
}

pub fn wake(task: TaskId) -> Result<(), &'static str> {
    let process = process_for_task(task).ok_or("process not found")?;
    let mut table = PROCESS_TABLE.lock();
    let r = table.iter_mut().flatten().find(|r| r.id == process).ok_or("process not found")?;
    if r.state == ProcessState::Suspended {
        r.state = ProcessState::Background;
        r.background_started_ticks = crate::interrupts::get_system_ticks();
        r.background_cpu_ticks = 0;
        drop(table);
        if let Some(mut sched) = crate::task::SCHEDULER.try_lock() {
            sched.unblock_task(task);
        }
        Ok(())
    } else { Err("process is not suspended") }
}

pub fn wake_package(package_id: &str, user_id: u32) -> usize {
    let mut candidates = [TaskId(0); MAX_PROCESSES];
    let mut candidate_count = 0usize;
    {
        let table = PROCESS_TABLE.lock();
        let threads = THREAD_TABLE.lock();
        for r in table.iter().flatten() {
            if r.user_id != user_id || !matches!(r.state, ProcessState::Suspended | ProcessState::Background) { continue; }
            if let Some(thread) = threads.iter().flatten().find(|t| t.process == r.id) {
                if candidate_count < candidates.len() {
                    candidates[candidate_count] = thread.task;
                    candidate_count += 1;
                }
            }
        }
    }

    let mut count = 0usize;
    for task in candidates[..candidate_count].iter().copied() {
        let is_target = crate::task::SCHEDULER.lock()
            .get_task(task)
            .map(|t| t.name == package_id)
            .unwrap_or(false);
        if !is_target { continue; }

        let process = match process_for_task(task) { Some(p) => p, None => continue };
        let woke = {
            let mut table = PROCESS_TABLE.lock();
            if let Some(r) = table.iter_mut().flatten().find(|r| r.id == process) {
                if r.user_id == user_id && r.state == ProcessState::Suspended {
                    r.state = ProcessState::Background;
                    r.background_started_ticks = crate::interrupts::get_system_ticks();
                    true
                } else { false }
            } else { false }
        };
        if woke {
            crate::task::SCHEDULER.lock().unblock_task(task);
            count += 1;
        }
    }
    count
}

pub fn consume_background_ipc(task: TaskId) -> Result<(), &'static str> {
    let process = process_for_task(task).ok_or("process not found")?;
    let mut table = PROCESS_TABLE.lock();
    let r = table.iter_mut().flatten().find(|r| r.id == process).ok_or("process not found")?;
    if r.state != ProcessState::Background { return Ok(()); }
    if r.background_ipc >= r.limits.max_background_ipc { return Err("background IPC quota exceeded"); }
    r.background_ipc += 1;
    Ok(())
}

pub fn consume_background_network(task: TaskId, bytes: usize) -> Result<(), &'static str> {
    let process = process_for_task(task).ok_or("process not found")?;
    let mut table = PROCESS_TABLE.lock();
    let r = table.iter_mut().flatten().find(|r| r.id == process).ok_or("process not found")?;
    if r.state != ProcessState::Background { return Ok(()); }
    let charge = u32::try_from(bytes).map_err(|_| "background network quota exceeded")?;
    let next = r.background_network_bytes.checked_add(charge)
        .ok_or("background network quota exceeded")?;
    if next > r.limits.max_background_network_bytes { return Err("background network quota exceeded"); }
    r.background_network_bytes = next;
    Ok(())
}

pub fn account_background_cpu_tick(task: TaskId) {
    // Called from the timer interrupt: never spin here. A contended lock means
    // the interrupted task is mid-critical-section, so one tick of accounting
    // is dropped rather than burning the tick budget retrying.
    let Some(threads) = THREAD_TABLE.try_lock() else { return; };
    let Some(process) = threads.iter().flatten().find(|r| r.task == task).map(|r| r.process) else { return; };
    drop(threads);
    let Some(mut table) = PROCESS_TABLE.try_lock() else { return; };
    if let Some(r) = table.iter_mut().flatten().find(|r| r.id == process) {
        if r.state == ProcessState::Background {
            r.background_cpu_ticks = r.background_cpu_ticks.saturating_add(1);
        }
    }
}

pub fn enforce_background_budget() -> usize {
    if let Some(mut table) = PROCESS_TABLE.try_lock() {
        let mut suspended = 0;
        for r in table.iter_mut().flatten() {
            if r.state == ProcessState::Background
                && r.background_cpu_ticks >= r.limits.max_background_cpu_ticks
            {
                r.state = ProcessState::Suspended;
                suspended += 1;
            }
        }
        suspended
    } else {
        0
    }
}

pub fn can_reserve_ipc_endpoint(process: ProcessId) -> Result<(), &'static str> {
    let table = PROCESS_TABLE.lock();
    let record = table.iter().flatten().find(|r| r.id == process).ok_or("process not found")?;
    if !matches!(record.state, ProcessState::Running | ProcessState::Background) { return Err("process is not runnable"); }
    if record.ipc_endpoint_count >= record.limits.max_ipc_endpoints { return Err("IPC endpoint limit exceeded"); }
    Ok(())
}

pub fn reserve_ipc_endpoint(process: ProcessId) -> Result<(), &'static str> {
    let mut table = PROCESS_TABLE.lock();
    let record = table.iter_mut().flatten().find(|r| r.id == process).ok_or("process not found")?;
    if !matches!(record.state, ProcessState::Running | ProcessState::Background) { return Err("process is not runnable"); }
    if record.ipc_endpoint_count >= record.limits.max_ipc_endpoints { return Err("IPC endpoint limit exceeded"); }
    record.ipc_endpoint_count += 1;
    Ok(())
}

pub fn release_ipc_endpoint(process: ProcessId) {
    let mut table = PROCESS_TABLE.lock();
    if let Some(record) = table.iter_mut().flatten().find(|r| r.id == process) {
        record.ipc_endpoint_count = record.ipc_endpoint_count.saturating_sub(1);
    }
}

pub fn reserve_network_socket(process: ProcessId) -> Result<(), &'static str> {
    let mut table = PROCESS_TABLE.lock();
    let record = table.iter_mut().flatten().find(|r| r.id == process).ok_or("process not found")?;
    if !matches!(record.state, ProcessState::Running | ProcessState::Background) { return Err("process is not runnable"); }
    if record.network_socket_count >= record.limits.max_network_sockets { return Err("network socket limit exceeded"); }
    record.network_socket_count += 1;
    Ok(())
}

pub fn release_network_socket(process: ProcessId) {
    let mut table = PROCESS_TABLE.lock();
    if let Some(record) = table.iter_mut().flatten().find(|r| r.id == process) {
        record.network_socket_count = record.network_socket_count.saturating_sub(1);
    }
}

pub fn can_open_file(process: ProcessId) -> Result<(), &'static str> {
    let table = PROCESS_TABLE.lock();
    let record = table.iter().flatten().find(|r| r.id == process).ok_or("process not found")?;
    if !matches!(record.state, ProcessState::Running | ProcessState::Background) { return Err("process is not runnable"); }
    if record.open_file_count >= record.limits.max_open_files { return Err("open file limit exceeded"); }
    Ok(())
}

pub fn reserve_open_file(process: ProcessId) -> Result<(), &'static str> {
    let mut table = PROCESS_TABLE.lock();
    let record = table.iter_mut().flatten().find(|r| r.id == process).ok_or("process not found")?;
    if !matches!(record.state, ProcessState::Running | ProcessState::Background) { return Err("process is not runnable"); }
    if record.open_file_count >= record.limits.max_open_files { return Err("open file limit exceeded"); }
    record.open_file_count += 1;
    Ok(())
}

pub fn release_open_file(process: ProcessId) {
    let mut table = PROCESS_TABLE.lock();
    if let Some(record) = table.iter_mut().flatten().find(|r| r.id == process) {
        record.open_file_count = record.open_file_count.saturating_sub(1);
    }
}

pub fn set_address_space_usage(process: ProcessId, bytes: usize) -> Result<(), &'static str> {
    let mut table = PROCESS_TABLE.lock();
    let record = table.iter_mut().flatten().find(|r| r.id == process).ok_or("process not found")?;
    if bytes as u64 > record.limits.max_address_space_bytes {
        return Err("address-space limit exceeded");
    }
    record.address_space_bytes = bytes as u64;
    Ok(())
}

pub fn reserve_address_space(process: ProcessId, bytes: usize) -> Result<(), &'static str> {
    let mut table = PROCESS_TABLE.lock();
    let record = table.iter_mut().flatten().find(|r| r.id == process).ok_or("process not found")?;
    if record.state != ProcessState::Running { return Err("process is not running"); }
    let next = record.address_space_bytes.checked_add(bytes as u64).ok_or("address-space counter overflow")?;
    if next > record.limits.max_address_space_bytes { return Err("address-space limit exceeded"); }
    record.address_space_bytes = next;
    Ok(())
}

pub fn release_address_space(process: ProcessId, bytes: usize) {
    let mut table = PROCESS_TABLE.lock();
    if let Some(record) = table.iter_mut().flatten().find(|r| r.id == process) {
        record.address_space_bytes = record.address_space_bytes.saturating_sub(bytes as u64);
    }
}

pub fn can_create_thread(process: ProcessId) -> Result<(), &'static str> {
    let table = PROCESS_TABLE.lock();
    let record = table.iter().flatten().find(|r| r.id == process).ok_or("process not found")?;
    if record.state != ProcessState::Running { return Err("process is not running"); }
    if record.thread_count >= record.limits.max_threads { return Err("thread limit exceeded"); }
    Ok(())
}

pub fn reserve_thread(process: ProcessId) -> Result<(), &'static str> {
    account_thread(process)
}

pub fn cancel_thread_reservation(process: ProcessId) {
    release_thread(process)
}

pub fn bind_reserved_thread(process: ProcessId, task: TaskId) -> Result<(), &'static str> {
    if task == TaskId(0) { return Err("invalid thread task"); }
    let table = PROCESS_TABLE.lock();
    let record = table.iter().flatten().find(|record| record.id == process)
        .ok_or("process not found")?;
    if record.state != ProcessState::Running { return Err("process is not running"); }
    let mut threads = THREAD_TABLE.lock();
    if threads.iter().flatten().any(|entry| entry.task == task) {
        return Err("thread task already registered");
    }
    let bound = threads.iter().flatten().filter(|entry| entry.process == process).count();
    if bound >= record.thread_count as usize {
        return Err("thread reservation missing");
    }
    if let Some(slot) = threads.iter_mut().find(|slot| slot.is_none()) {
        *slot = Some(ThreadRecord { task, process });
        Ok(())
    } else {
        // Reservation ownership stays with the caller on failure. The scheduler
        // decides whether to cancel it after all task-local rollback is complete.
        Err("thread table full")
    }
}

pub fn register_thread(process: ProcessId, task: TaskId) -> Result<(), &'static str> {
    reserve_thread(process)?;
    if let Err(error) = bind_reserved_thread(process, task) {
        // The reservation is owned by this transactional helper. Do not leave
        // thread accounting elevated when the identity binding cannot commit.
        cancel_thread_reservation(process);
        return Err(error);
    }
    Ok(())
}

pub fn thread_started(process: ProcessId) -> Result<(), &'static str> { account_thread(process) }

pub fn mark_zombie(task: TaskId, exit_code: i32) {
    let mut table = PROCESS_TABLE.lock();
    if let Some(record) = table.iter_mut().flatten().find(|r| r.leader_task == task) {
        record.state = ProcessState::Zombie;
        record.exit_code = exit_code;
    }
}

/// Why a reap attempt did not complete.
///
/// WHY an enum rather than `&'static str`: the scheduler has to decide whether a
/// terminated task may be dropped from the task table, and that decision turns
/// on the difference between "a table was momentarily held, try again next tick"
/// and "this task has no binding left to release". Comparing free-form strings
/// left an unhandled `Err(_)` arm in the scheduler, and that arm would have
/// removed the task control block without releasing its process and thread
/// table entries -- the exact silent leak this path exists to prevent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReapError {
    /// A required table was held elsewhere. The attempt made no progress and
    /// must be retried; the task table entry must be kept.
    TablesBusy,
    /// The task has no thread-table binding left, so its entry is already gone
    /// and the task table entry is stale.
    ThreadNotRegistered,
    /// The owning process record has already been released, so the task table
    /// entry is stale.
    ProcessRecordMissing,
}

/// Removes a terminated task's thread and process records without ever taking a
/// blocking lock, so it is safe to call from interrupt and scheduler context.
///
/// Lock order is always `PROCESS_TABLE` then `THREAD_TABLE`.
pub fn try_reap(task: TaskId) -> Result<(), ReapError> {
    // Preserve global lock order: PROCESS_TABLE then THREAD_TABLE
    let mut table = PROCESS_TABLE.try_lock().ok_or(ReapError::TablesBusy)?;
    let mut threads = THREAD_TABLE.try_lock().ok_or(ReapError::TablesBusy)?;

    let thread_idx = threads
        .iter()
        .position(|slot| slot.as_ref().map(|r| r.task == task).unwrap_or(false))
        .ok_or(ReapError::ThreadNotRegistered)?;
    let process = threads[thread_idx].as_ref().unwrap().process;

    let Some(slot) = table.iter_mut().find(|slot| slot.as_ref().map(|r| r.id == process).unwrap_or(false)) else {
        // The stale binding cannot remain allocated after its owner is gone.
        threads[thread_idx] = None;
        return Err(ReapError::ProcessRecordMissing);
    };

    let is_leader = slot.as_ref().map(|r| r.leader_task == task).unwrap_or(false);

    threads[thread_idx] = None;
    let remaining = threads.iter().flatten().filter(|r| r.process == process).count();
    drop(threads);

    if is_leader {
        if remaining == 0 {
            *slot = None;
        } else if let Some(record) = slot.as_mut() {
            // A process leader may be reaped before sibling threads finish.
            // Preserve the zombie record for lifecycle accounting while clearing
            // the stale task identity that no longer has a thread-table binding.
            record.leader_task = TaskId(0);
            record.thread_count = record.thread_count.saturating_sub(1).max(1);
            record.state = ProcessState::Zombie;
        }
        return Ok(());
    }

    if let Some(record) = slot.as_mut() {
        record.thread_count = record.thread_count.saturating_sub(1).max(1);
        if remaining == 0 && record.state == ProcessState::Zombie {
            *slot = None;
        }
    }
    Ok(())
}

/// Bounded spin wrapper over [`try_reap`] for callers in thread context.
///
/// The bound is finite on purpose: a caller in interrupt context must use
/// [`try_reap`] directly so it never spins at all.
pub fn reap(task: TaskId) -> Result<(), ReapError> {
    for _ in 0..10_000 {
        match try_reap(task) {
            Ok(()) => return Ok(()),
            Err(ReapError::TablesBusy) => {
                core::hint::spin_loop();
            }
            Err(e) => return Err(e),
        }
    }
    Err(ReapError::TablesBusy)
}

pub fn is_leader(task: TaskId) -> bool {
    process_for_task(task).and_then(record_for_process).map(|r| r.leader_task == task).unwrap_or(false)
}

/// A process record a single test case owns, reclaimed when the guard goes away.
///
/// WHY this exists instead of a bare `register_leader` call: both tables are
/// process-global and nothing else ever frees what a case leaves behind. A leaked
/// record costs one of `MAX_PROCESSES` slots for the rest of the process, and it
/// leaks the *identity* too -- `TaskId::new()` is one monotone counter, so a case
/// that hand-picks `TaskId(51)` and never reaps it is still binding that id when a
/// later case's `spawn` is handed 51. The later case then sees a process record it
/// did not create, and a lifecycle case that asserts its own task is gone after the
/// reaper runs fails depending on which order the suite happened to run in.
///
/// WHY the guard refuses an id that is already bound: reaping it would delete the
/// other case's process out from under it, which is the same defect wearing a
/// different name.
#[cfg(test)]
pub(crate) struct OwnedLeader {
    task: TaskId,
}

#[cfg(test)]
impl OwnedLeader {
    /// Registers `task` as the leader of its own process, child of the init task.
    pub(crate) fn new(task: TaskId) -> Self {
        assert!(
            process_for_task(task).is_none(),
            "TaskId {:?} is already bound to a process, so another case owns that id",
            task
        );
        assert!(
            register_leader(task, TaskId(1)).is_some(),
            "the case's own process must get a slot in the process table, {} of {} are held",
            PROCESS_TABLE.lock().iter().flatten().count(),
            MAX_PROCESSES,
        );
        Self { task }
    }

    /// Registers a leader whose id is drawn from the same monotone counter
    /// `Scheduler::spawn` uses, so no other case can already hold it.
    pub(crate) fn fresh() -> (TaskId, Self) {
        let task = TaskId::new();
        (task, Self::new(task))
    }

    /// Takes responsibility for a record the case did not create, such as the one
    /// `Scheduler::spawn` registers for the task it launches.
    ///
    /// WHY this needs to exist: a case that spawns and then calls `register_leader`
    /// again gives the same task two records, and only one of them is ever freed.
    pub(crate) fn adopted(task: TaskId) -> Self {
        assert!(
            process_for_task(task).is_some(),
            "TaskId {:?} has no process record to adopt",
            task
        );
        Self { task }
    }
}

#[cfg(test)]
impl Drop for OwnedLeader {
    fn drop(&mut self) {
        // `reap` rather than `try_reap`: a case must not abandon the record because
        // a table happened to be busy, and `Drop` runs on the panic path too, so an
        // asserting case still cleans up after itself.
        let _ = reap(self.task);
        // WHY the scheduler as well: `reap` frees the process and thread records
        // but never the TCB, and `reap_terminated` skips the current task -- which
        // is where a case's own spawn lands when it spawned into an empty
        // scheduler. Without this the next case inherits that application task as
        // "current" and is sandbox-denied on paths it is entitled to.
        //
        // WHY `try_lock`: this runs during unwind, and the panicking frame may
        // still hold the scheduler guard. Blocking here would deadlock the whole
        // test process instead of failing one case.
        if let Some(mut sched) = crate::task::SCHEDULER.try_lock() {
            sched.drop_test_task(self.task);
        }
    }
}

pub fn set_limits(process: ProcessId, limits: ResourceLimits) -> Result<(), &'static str> {
    let mut table = PROCESS_TABLE.lock();
    let record = table.iter_mut().flatten().find(|r| r.id == process).ok_or("process not found")?;
    if limits.max_threads == 0 || limits.max_open_files == 0 || limits.max_network_sockets == 0 || limits.max_ipc_endpoints == 0 || limits.max_address_space_bytes < 4096 { return Err("invalid resource limits"); }
    if record.thread_count > limits.max_threads { return Err("limits below current usage"); }
    if record.open_file_count > limits.max_open_files { return Err("limits below current open-file usage"); }
    if record.network_socket_count > limits.max_network_sockets { return Err("limits below current network socket usage"); }
    if record.ipc_endpoint_count > limits.max_ipc_endpoints { return Err("limits below current IPC endpoint usage"); }
    if record.address_space_bytes > limits.max_address_space_bytes { return Err("limits below current address-space usage"); }
    record.limits = limits;
    Ok(())
}

pub fn account_thread(process: ProcessId) -> Result<(), &'static str> {
    let mut table = PROCESS_TABLE.lock();
    let record = table.iter_mut().flatten().find(|r| r.id == process).ok_or("process not found")?;
    if record.state != ProcessState::Running { return Err("process is not running"); }
    if record.thread_count >= record.limits.max_threads { return Err("thread limit exceeded"); }
    record.thread_count += 1;
    Ok(())
}

pub fn release_thread(process: ProcessId) {
    let mut table = PROCESS_TABLE.lock();
    if let Some(record) = table.iter_mut().flatten().find(|r| r.id == process) { record.thread_count = record.thread_count.saturating_sub(1).max(1); }
}

pub fn validate() -> bool {
    let table = PROCESS_TABLE.lock();
    let threads = THREAD_TABLE.lock();
    let mut seen = [TaskId(0); MAX_PROCESSES];
    let mut count = 0;
    for record in table.iter().flatten() {
        if record.thread_count == 0 || record.thread_count > record.limits.max_threads { return false; }
        if record.open_file_count > record.limits.max_open_files { return false; }
        if record.network_socket_count > record.limits.max_network_sockets { return false; }
        if record.ipc_endpoint_count > record.limits.max_ipc_endpoints { return false; }
        if record.address_space_bytes > record.limits.max_address_space_bytes { return false; }
        let actual_threads = threads.iter().flatten().filter(|t| t.process == record.id).count();
        if actual_threads != record.thread_count as usize { return false; }
        if record.leader_task != TaskId(0) {
            let leader_binding = threads.iter().flatten()
                .any(|t| t.task == record.leader_task && t.process == record.id);
            if !leader_binding { return false; }
            if seen[..count].contains(&record.leader_task) { return false; }
            seen[count] = record.leader_task;
            count += 1;
        } else if record.state != ProcessState::Zombie {
            return false;
        }
    }

    for thread in threads.iter().flatten() {
        if !table.iter().flatten().any(|record| record.id == thread.process) {
            return false;
        }
    }
    true
}

pub fn snapshot(out: &mut [u8]) -> usize {
    use core::fmt::Write;
    struct W<'a> { b: &'a mut [u8], n: usize }
    impl<'a> Write for W<'a> { fn write_str(&mut self, s: &str) -> core::fmt::Result { let k=s.len().min(self.b.len().saturating_sub(self.n)); self.b[self.n..self.n+k].copy_from_slice(&s.as_bytes()[..k]); self.n+=k; Ok(()) } }
    let table=PROCESS_TABLE.lock(); let mut w=W{b:out,n:0};
    for r in table.iter().flatten() { let _=writeln!(w,"{}|{}|{}|{}|{}|{}|{}|{}\n",r.id.0,r.leader_task.0,r.parent_task.0,r.state as u8,r.thread_count,r.open_file_count,r.ipc_endpoint_count,r.address_space_bytes); }
    w.n
}

#[cfg(test)]
mod lifecycle_regressions {
    use super::*;

    #[test]
    fn duplicate_bindings_and_leader_reap_preserve_accounting() {
        let _guard = PROCESS_TEST_LOCK.lock().unwrap();
        let leader = TaskId(0x7fff_1001);
        let child = TaskId(0x7fff_1002);
        let process = register_leader(leader, TaskId(0)).unwrap();
        assert!(register_leader(leader, TaskId(0)).is_none());
        assert!(bind_reserved_thread(process, child).is_err());
        register_thread(process, child).unwrap();
        assert!(register_thread(process, child).is_err());
        assert_eq!(record_for_process(process).unwrap().thread_count, 2);
        mark_zombie(leader, 0);
        reap(leader).unwrap();
        assert_eq!(record_for_process(process).unwrap().thread_count, 1);
        reap(child).unwrap();
        assert!(record_for_process(process).is_none());
    }

    #[test]
    fn socket_limits_cannot_be_reduced_below_current_usage() {
        let _guard = PROCESS_TEST_LOCK.lock().unwrap();
        let leader = TaskId(0x7fff_1003);
        let process = register_leader(leader, TaskId(0)).unwrap();
        reserve_network_socket(process).unwrap();
        reserve_network_socket(process).unwrap();
        let mut limits = record_for_process(process).unwrap().limits;
        limits.max_network_sockets = 1;
        assert!(set_limits(process, limits).is_err());
        release_network_socket(process);
        release_network_socket(process);
        mark_zombie(leader, 0);
        reap(leader).unwrap();
    }

    /// WHY this test: `sys_thread_spawn` used to pre-check a hardcoded bound
    /// of 16 threads while the process record declares `max_threads` (64 by
    /// default, 4-8 for built-in services) and the reservation path
    /// (`reserve_thread` -> `account_thread`) enforces that declared bound.
    /// The syscall now reads the same declared field, and this pins the bound
    /// itself at the accounting layer both paths share: the predicate and the
    /// reservation stop exactly at `limits.max_threads`, and the refused
    /// reservation leaves no debt behind (the counter does not move).
    #[test]
    fn thread_reservation_stops_at_the_declared_limit() {
        let _guard = PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (leader, _owned) = OwnedLeader::fresh();
        let process = process_for_task(leader).expect("the owned leader has a process record");

        // The leader occupies one thread slot. Declare the bound as three so
        // the case exercises the boundary instead of the default 64.
        let mut limits = record_for_process(process).unwrap().limits;
        limits.max_threads = 3;
        set_limits(process, limits).unwrap();

        assert!(can_create_thread(process).is_ok());
        account_thread(process).unwrap(); // slot 2
        assert!(can_create_thread(process).is_ok());
        account_thread(process).unwrap(); // slot 3 == the declared bound

        // At the bound both the pre-check predicate and the reservation fail
        // closed, and the refused reservation did not move the counter.
        assert_eq!(can_create_thread(process), Err("thread limit exceeded"));
        assert_eq!(account_thread(process), Err("thread limit exceeded"));
        let record = record_for_process(process).unwrap();
        assert_eq!(record.thread_count, 3);
        assert_eq!(record.limits.max_threads, 3);
    }
}
