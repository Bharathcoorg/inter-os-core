// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! RISC-V 64 Kernel Heap Allocator
//!
//! Provides bare-metal dynamic allocation (`Box`, `Vec`, `String`)
//! using a thread-safe `LockedHeap` linked-list allocator.

use linked_list_allocator::LockedHeap;

pub const HEAP_SIZE: usize = 64 * 1024 * 1024; // 64 MiB Kernel Heap

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();

#[repr(C, align(16))]
struct HeapMemory([u8; HEAP_SIZE]);

static mut HEAP_SPACE: HeapMemory = HeapMemory([0u8; HEAP_SIZE]);

pub fn init_heap() {
    unsafe {
        let heap_ptr = core::ptr::addr_of_mut!(HEAP_SPACE.0) as *mut u8;
        ALLOCATOR.lock().init(heap_ptr, HEAP_SIZE);
    }
}

/// Best-effort free byte count of the kernel heap.
///
/// Returns `None` when the allocator lock is contended. This is an ADVISORY
/// pre-check for heap-bounded task-stack allocation only: the fallible
/// allocation itself (`task::alloc_task_stack`, which returns `None` instead
/// of aborting) is the actual heap-bound guarantee. Callers must treat `None`
/// as "unknown" and proceed to the fallible allocation rather than refusing.
pub fn try_heap_free_bytes() -> Option<usize> {
    ALLOCATOR.try_lock().map(|heap| heap.free())
}
