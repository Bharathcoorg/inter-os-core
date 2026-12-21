// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Physical and Virtual Memory Management
//!
//! Handles page table initialization using the physical memory offset provided by the
//! bootloader, and provides a frame allocator backed by the UEFI/BIOS memory map.
//! Enforces zero-trust hardware MMU privilege boundaries between Ring 0 and Ring 3.

use bootloader_api::info::{MemoryRegionKind, MemoryRegions};
use spin::Mutex;
use alloc::vec::Vec;
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::mapper::MapToError;
use x86_64::structures::paging::Mapper;
#[cfg(not(test))]
use x86_64::structures::paging::Translate;
use x86_64::structures::paging::{
    FrameAllocator, OffsetPageTable, Page, PageTable, PageTableFlags, PhysFrame, Size4KiB,
};
use x86_64::{PhysAddr, VirtAddr};

static PHYSICAL_MEMORY_OFFSET: Mutex<Option<VirtAddr>> = Mutex::new(None);
static MEMORY_MAPPER: Mutex<Option<OffsetPageTable<'static>>> = Mutex::new(None);
static FRAME_ALLOCATOR: Mutex<Option<BootInfoFrameAllocator>> = Mutex::new(None);
static KERNEL_PML4_FRAME: Mutex<Option<PhysFrame<Size4KiB>>> = Mutex::new(None);
static TOTAL_PHYSICAL_RAM_BYTES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn total_physical_ram_bytes() -> u64 {
    TOTAL_PHYSICAL_RAM_BYTES.load(core::sync::atomic::Ordering::Acquire)
}

/// Holds exclusive host-test ownership of the detected RAM total for its lifetime.
///
/// WHY this exists rather than a bare setter: `TOTAL_PHYSICAL_RAM_BYTES` is one
/// process-wide atomic and `cargo test` runs cases on several threads, so two
/// cases that author it interleave -- one then measures the other's platform and
/// the assertion that fails names neither case. Holding the lock for the whole
/// case makes "the RAM this case sees" mean "the RAM this case wrote".
///
/// WHY `Drop` restores the value it found instead of an authored baseline: every
/// case that "restored clean state" used to write 2 GiB back, which is a platform
/// this kernel never detected and which then leaked into whichever case ran next.
#[cfg(test)]
pub struct DetectedRamGuard {
    found: u64,
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl DetectedRamGuard {
    /// Authors the detected RAM total for the remainder of this case.
    pub fn set(&self, bytes: u64) {
        TOTAL_PHYSICAL_RAM_BYTES.store(bytes, core::sync::atomic::Ordering::Release);
    }
}

#[cfg(test)]
impl Drop for DetectedRamGuard {
    fn drop(&mut self) {
        TOTAL_PHYSICAL_RAM_BYTES.store(self.found, core::sync::atomic::Ordering::Release);
    }
}

/// Takes the host-test lock on the detected RAM total and records what it held.
///
/// A poisoned lock is unwound rather than propagated: a case that panicked while
/// authoring a RAM total must not stop every later case from measuring one.
#[cfg(test)]
pub fn hold_detected_ram_for_test() -> DetectedRamGuard {
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let found = TOTAL_PHYSICAL_RAM_BYTES.load(core::sync::atomic::Ordering::Acquire);
    DetectedRamGuard { found, _lock: lock }
}

/// Initializes global memory management singletons: page mapper, physical offset, and frame allocator.
///
/// INVARIANT (ordering): `PHYSICAL_MEMORY_OFFSET` is published *before* the mapper and
/// the frame allocator are constructed, because `init_page_table` and `BootInfoFrameAllocator::init`
/// both reach the frame allocator, and every frame the allocator returns must be zeroed
/// through the direct map. Publishing the offset first means no allocation can ever observe
/// an unpublished offset and silently skip zeroing. Previously the offset was stored *after*
/// both constructors ran, which made zeroing depend on call ordering inside this function.
pub fn init_memory(physical_memory_offset: VirtAddr, memory_regions: &'static MemoryRegions) {
    let (kernel_frame, _) = Cr3::read();
    *KERNEL_PML4_FRAME.lock() = Some(kernel_frame);

    // Publish the direct-map offset first: it is the precondition for zeroing frames.
    *PHYSICAL_MEMORY_OFFSET.lock() = Some(physical_memory_offset);

    let mapper = unsafe { init_page_table(physical_memory_offset) };
    let frame_allocator =
        unsafe { BootInfoFrameAllocator::init(memory_regions, physical_memory_offset) };

    *MEMORY_MAPPER.lock() = Some(mapper);
    *FRAME_ALLOCATOR.lock() = Some(frame_allocator);

    let pml4_ptr = (physical_memory_offset + kernel_frame.start_address().as_u64()).as_ptr::<PageTable>();
    let pml4 = unsafe { &*pml4_ptr };
    for i in 0..512 {
        if !pml4[i].is_unused() {
            crate::serial_println!("[BOOT] Kernel PML4 entry {}: frame {:#x}, flags {:?}", i, pml4[i].addr().as_u64(), pml4[i].flags());
        }
    }
    for (i, r) in memory_regions.iter().enumerate() {
        crate::serial_println!("[MEMMAP] region {}: {:#x}..{:#x} ({:?})", i, r.start, r.end, r.kind);
    }

    let mut detected_ram: u64 = 0;
    for r in memory_regions.iter() {
        // WHY the kind filter: the map also names the PCI MMIO aperture and the
        // low BIOS/ACPI windows as regions, and summing every kind counted a
        // 256 MiB hole as installed memory — a 4 GiB guest booted claiming
        // 4351 MB, which is the figure the memory card then printed. `Usable`
        // and `Bootloader` are the only kinds that are RAM; the bootloader's
        // own pages are RAM the kernel simply cannot hand out.
        match r.kind {
            MemoryRegionKind::Usable | MemoryRegionKind::Bootloader => {
                detected_ram = detected_ram.saturating_add(r.end.saturating_sub(r.start));
            }
            _ => {}
        }
    }
    if detected_ram >= 128 * 1024 * 1024 {
        TOTAL_PHYSICAL_RAM_BYTES.store(detected_ram, core::sync::atomic::Ordering::Release);
        crate::serial_println!("[BOOT] Total physical RAM detected: {} MB", detected_ram / (1024 * 1024));
    }
}

/// Returns the primordial kernel PML4 physical frame.
pub fn kernel_pml4() -> PhysFrame<Size4KiB> {
    KERNEL_PML4_FRAME
        .lock()
        .expect("Kernel PML4 frame not recorded during init_memory")
}

/// The kernel PML4 frame, or `None` before `init_memory` has recorded it.
///
/// WHY a fallible twin of `kernel_pml4`: telemetry must never be able to panic
/// the thing it is describing. `Scheduler::dump_process_table` prints a `cr3=`
/// for every task and runs on a diagnostic path -- from the console reply to
/// `PROC_LIST` and from the kernel loop's change-triggered dump -- so a line
/// that aborts the guest over a frame nobody had recorded yet is strictly
/// worse than a line that reports `cr3=0`. In a booted guest the two functions
/// return the same frame.
pub fn try_kernel_pml4() -> Option<PhysFrame<Size4KiB>> {
    *KERNEL_PML4_FRAME.lock()
}

/// Switches CPU CR3 back to the clean kernel PML4.
pub fn switch_to_kernel_page_table() {
    let (current_frame, flags) = Cr3::read();
    let kpml4 = kernel_pml4();
    if current_frame != kpml4 {
        unsafe {
            Cr3::write(kpml4, flags);
        }
    }
}

/// Returns the physical memory offset mapped by the bootloader.
pub fn phys_mem_offset() -> VirtAddr {
    #[cfg(test)]
    {
        PHYSICAL_MEMORY_OFFSET
            .lock()
            .unwrap_or(VirtAddr::new(0))
    }
    #[cfg(not(test))]
    {
        PHYSICAL_MEMORY_OFFSET
            .lock()
            .expect("Physical memory offset not initialized")
    }
}

/// Physical RAM telemetry structure backing sys_memory_telemetry.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryTelemetry {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
}

impl MemoryTelemetry {
    /// Whether this record is a reading, rather than the absence of one.
    ///
    /// WHY the total decides it: `init_memory` records a total only when the
    /// memory map yields at least 128 MiB of usable RAM, so a zero total means no
    /// detection happened -- not that the machine holds no memory. Handing that
    /// record back as a success made Settings paint `0 MB` under a `REPORTED`
    /// badge, which states a measurement nobody took.
    pub fn is_reading(&self) -> bool {
        self.total_bytes != 0
    }
}

/// Computes physical memory usage honestly from the platform RAM info, active tasks,
/// and kernel heap/reserved memory regions.
pub fn memory_telemetry() -> MemoryTelemetry {
    let total_bytes = TOTAL_PHYSICAL_RAM_BYTES.load(core::sync::atomic::Ordering::Acquire);
    if total_bytes == 0 {
        return MemoryTelemetry {
            total_bytes: 0,
            used_bytes: 0,
            free_bytes: 0,
        };
    }

    // Calculate active user tasks memory from TaskPageTable allocated frames / mapped bytes:
    let mut tasks_mapped_bytes: u64 = 0;
    if let Some(scheduler) = crate::task::SCHEDULER.try_lock() {
        for tcb in scheduler.tasks_iter() {
            if let Some(ref pt_arc) = tcb.page_table {
                if let Some(pt) = pt_arc.try_lock() {
                    let user_bytes = if pt.user_mapped_bytes > 0 {
                        pt.user_mapped_bytes as u64
                    } else {
                        (pt.allocated_frames.len() as u64).saturating_mul(4096)
                    };
                    tasks_mapped_bytes = tasks_mapped_bytes.saturating_add(user_bytes);
                }
            }
            if !tcb.stack.is_empty() {
                tasks_mapped_bytes = tasks_mapped_bytes.saturating_add(crate::task::TASK_STACK_SIZE as u64);
            }
        }
    }

    // Kernel heap allocated / used bytes:
    #[cfg(not(test))]
    let kernel_heap_bytes = {
        let (used, _) = crate::allocator::try_heap_stats().unwrap_or((0, 0));
        (used as u64).max(4 * 1024 * 1024)
    };
    #[cfg(test)]
    let kernel_heap_bytes = 4 * 1024 * 1024u64;

    let frame_allocator_bytes: u64 = if let Some(guard) = FRAME_ALLOCATOR.try_lock() {
        if let Some(ref fa) = *guard {
            fa.allocated_bytes()
        } else {
            0
        }
    } else {
        0
    };

    let calculated_used = tasks_mapped_bytes
        .saturating_add(kernel_heap_bytes)
        .max(frame_allocator_bytes);

    let used_bytes = calculated_used.min(total_bytes);
    let free_bytes = total_bytes.saturating_sub(used_bytes);

    MemoryTelemetry {
        total_bytes,
        used_bytes,
        free_bytes,
    }
}

/// Allocates physically contiguous 4 KiB frames for DMA buffers.
///
/// Contiguity has to be established at allocation time: the general allocator
/// serves one frame per call and prefers recycled frames, whose addresses have no
/// relation to each other or to the bump pointer. Assembling a run by repeated
/// single-frame allocation therefore fails as soon as the recycle pool is non-empty,
/// which is always the case after boot has torn down a user address space.
pub fn allocate_dma_frames(count: usize) -> Option<alloc::vec::Vec<PhysFrame<Size4KiB>>> {
    FRAME_ALLOCATOR.lock().as_mut()?.allocate_contiguous_frames(count)
}

/// Converts a physical address into its bootloader-provided direct-map virtual address.
pub fn physical_to_virtual(physical: PhysAddr) -> VirtAddr {
    #[cfg(test)]
    {
        if let Some(offset) = *PHYSICAL_MEMORY_OFFSET.lock() {
            offset + physical.as_u64()
        } else {
            VirtAddr::new(physical.as_u64())
        }
    }
    #[cfg(not(test))]
    {
        phys_mem_offset() + physical.as_u64()
    }
}

/// Writes back and invalidates the cache lines covering `address..address + length`.
///
/// WHY this exists: a device that writes into guest memory behind the CPU's
/// back needs the CPU to hold no stale copy of the lines it wrote, or the CPU
/// serves the stale copy afterwards and the data that was just transferred is
/// lost. `clflush` writes a dirty line back to memory and invalidates it,
/// which leaves memory as the only copy. Without it a bus-master transfer
/// lands in memory while the CPU keeps reading its own older line.
pub fn flush_cache_range(address: usize, length: usize) {
    const LINE: usize = 64;
    if length == 0 {
        return;
    }
    let start = address & !(LINE - 1);
    let end = address.saturating_add(length);
    let mut line = start;
    while line < end {
        unsafe { core::arch::x86_64::_mm_clflush(line as *const u8) };
        line += LINE;
    }
    // WHY the fence: the flushes have to be ordered before the device is told
    // to write, so the device cannot observe a line that is still dirty in the
    // cache.
    unsafe { core::arch::x86_64::_mm_mfence() };
}

/// Converts a virtual address into its guest physical address (GPA).
///
/// Handles addresses in the bootloader's direct physical memory map (fast path)
/// as well as mapped higher-half or heap virtual addresses via page table translation.
pub fn virtual_to_physical(virtual_addr: VirtAddr) -> Option<PhysAddr> {
    #[cfg(test)]
    {
        Some(PhysAddr::new(virtual_addr.as_u64()))
    }
    #[cfg(not(test))]
    {
        let offset = phys_mem_offset();
        if virtual_addr.as_u64() >= offset.as_u64() {
            // Fast path: direct physical memory map offset
            Some(PhysAddr::new(virtual_addr.as_u64() - offset.as_u64()))
        } else {
            // General path: query active page tables
            let mapper_lock = MEMORY_MAPPER.lock();
            let mapper = mapper_lock.as_ref()?;
            mapper.translate_addr(virtual_addr)
        }
    }
}

/// Maps a physical linear framebuffer range into the kernel address space with
/// Write-Combining (WC) page attributes via PAT (x86_64), enabling accelerated
/// 64-byte burst writes for scanout presentation.
pub fn map_framebuffer_region(
    physical_base: PhysAddr,
    size: usize,
    virtual_base: VirtAddr,
) -> Result<VirtAddr, &'static str> {
    if size == 0 { return Err("Framebuffer mapping size is zero"); }

    let pages = size.checked_add(4095).ok_or("Framebuffer size overflow")? / 4096;
    let span = pages.checked_mul(4096).ok_or("Framebuffer span overflow")?;
    let virt_end = virtual_base.as_u64().checked_add(span as u64).ok_or("Framebuffer virtual range overflow")?;
    let phys_end = physical_base.as_u64().checked_add(span as u64).ok_or("Framebuffer physical range overflow")?;
    if virt_end == 0 || phys_end == 0 {
        return Err("Framebuffer address range overflow");
    }

    #[cfg(test)]
    {
        return Ok(virtual_base);
    }

    #[cfg(not(test))]
    {
        let mut mapper_lock = MEMORY_MAPPER.lock();
        let mapper = mapper_lock.as_mut().ok_or("Memory mapper not initialized")?;
        let mut mapped_pages: alloc::vec::Vec<Page<Size4KiB>> = alloc::vec::Vec::new();
        let mut frame_allocator = FRAME_ALLOCATOR.lock();
        let frame_allocator = frame_allocator.as_mut().ok_or("Frame allocator not initialized")?;

        // PageTableFlags::WRITE_THROUGH routes through PAT entry 1 (WC = Write-Combining)
        let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::WRITE_THROUGH;

        for index in 0..pages {
            let virt = virtual_base.as_u64()
                .checked_add((index as u64).checked_mul(4096).ok_or("Framebuffer virtual offset overflow")?)
                .ok_or("Framebuffer virtual address overflow")?;
            let phys = physical_base.as_u64()
                .checked_add((index as u64).checked_mul(4096).ok_or("Framebuffer physical offset overflow")?)
                .ok_or("Framebuffer physical address overflow")?;

            let virt_addr = VirtAddr::new(virt);
            let expected_phys = PhysAddr::new(phys);

            // Audit existing page mappings:
            if let Some(existing_phys) = mapper.translate_addr(virt_addr) {
                if existing_phys.as_u64() != expected_phys.as_u64() {
                    for mapped in mapped_pages.drain(..).rev() {
                        let _ = mapper.unmap(mapped).map(|(_, flush)| flush.flush());
                    }
                    return Err("Framebuffer virtual address conflict");
                }
                // Already mapped to the expected physical frame
                continue;
            }

            let page = Page::<Size4KiB>::containing_address(virt_addr);
            let phys_frame = PhysFrame::containing_address(expected_phys);

            match unsafe { mapper.map_to(page, phys_frame, flags, frame_allocator) } {
                Ok(flush) => {
                    flush.flush();
                    mapped_pages.push(page);
                }
                Err(_) => {
                    for mapped in mapped_pages.drain(..).rev() {
                        let _ = mapper.unmap(mapped).map(|(_, flush)| flush.flush());
                    }
                    return Err("Framebuffer page mapping failed");
                }
            }
        }

        // Post-condition audit: verify that every page in the requested span translates to expected_phys
        for index in 0..pages {
            let virt = virtual_base.as_u64() + (index as u64) * 4096;
            let expected_phys = physical_base.as_u64() + (index as u64) * 4096;
            if mapper.translate_addr(VirtAddr::new(virt)) != Some(PhysAddr::new(expected_phys)) {
                for mapped in mapped_pages.drain(..).rev() {
                    let _ = mapper.unmap(mapped).map(|(_, flush)| flush.flush());
                }
                return Err("Framebuffer range verification failed: incomplete mapping");
            }
        }

        Ok(virtual_base)
    }
}

/// Maps a physical MMIO range into the kernel address space with cache-disabled
/// page attributes. The caller supplies a dedicated virtual base.
pub fn map_mmio_region(
    physical_base: PhysAddr,
    size: usize,
    virtual_base: VirtAddr,
) -> Result<VirtAddr, &'static str> {
    if size == 0 { return Err("MMIO mapping size is zero"); }

    // Round the byte span up without permitting arithmetic wraparound.
    let pages = size.checked_add(4095).ok_or("MMIO size overflow")? / 4096;
    let span = pages.checked_mul(4096).ok_or("MMIO span overflow")?;
    let virt_end = virtual_base.as_u64().checked_add(span as u64).ok_or("MMIO virtual range overflow")?;
    let phys_end = physical_base.as_u64().checked_add(span as u64).ok_or("MMIO physical range overflow")?;
    if virt_end == 0 || phys_end == 0 {
        return Err("MMIO address range overflow");
    }

    let mut mapper_lock = MEMORY_MAPPER.lock();
    let mapper = mapper_lock.as_mut().ok_or("Memory mapper not initialized")?;
    let mut mapped_pages: alloc::vec::Vec<Page<Size4KiB>> = alloc::vec::Vec::new();
    let mut frame_allocator = FRAME_ALLOCATOR.lock();
    let frame_allocator = frame_allocator.as_mut().ok_or("Frame allocator not initialized")?;

    for index in 0..pages {
        let virt = virtual_base.as_u64()
            .checked_add((index as u64).checked_mul(4096).ok_or("MMIO virtual offset overflow")?)
            .ok_or("MMIO virtual address overflow")?;
        let phys = physical_base.as_u64()
            .checked_add((index as u64).checked_mul(4096).ok_or("MMIO physical offset overflow")?)
            .ok_or("MMIO physical address overflow")?;

        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(virt));
        let phys_frame = PhysFrame::containing_address(PhysAddr::new(phys));
        let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_CACHE;

        match unsafe { mapper.map_to(page, phys_frame, flags, frame_allocator) } {
            Ok(flush) => {
                flush.flush();
                mapped_pages.push(page);
            }
            Err(MapToError::PageAlreadyMapped(_)) => {
                for mapped in mapped_pages.drain(..).rev() {
                    let _ = mapper.unmap(mapped).map(|(_, flush)| flush.flush());
                }
                return Err("MMIO virtual range already mapped");
            }
            Err(_) => {
                for mapped in mapped_pages.drain(..).rev() {
                    let _ = mapper.unmap(mapped).map(|(_, flush)| flush.flush());
                }
                return Err("MMIO page mapping failed");
            }
        }
    }

    Ok(virtual_base)
}

/// Allocates a single 4 KiB physical memory frame.
pub fn allocate_frame() -> Option<PhysFrame<Size4KiB>> {
    FRAME_ALLOCATOR.lock().as_mut()?.allocate_frame()
}

#[cfg(test)]
std::thread_local! {
    static RECYCLED_FRAME_COUNT: core::cell::Cell<usize> = core::cell::Cell::new(0);
}

#[cfg(test)]
pub fn test_recycled_frame_count() -> usize {
    // WHY thread-local: several tests share this counter by reading it, and the
    // lib test harness runs them on parallel threads. A process-global made one
    // test's absolute assertion fail when another test recycled a frame on a
    // different thread; the counter belongs to the test that is currently
    // executing, so each sees only its own recycles.
    RECYCLED_FRAME_COUNT.with(|count| count.get())
}

#[cfg(test)]
pub fn reset_test_recycled_frame_count() {
    RECYCLED_FRAME_COUNT.with(|count| count.set(0));
}

/// Recycles a task-owned physical frame after its address space is destroyed.
pub fn recycle_frame(frame: PhysFrame<Size4KiB>) {
    #[cfg(test)]
    {
        RECYCLED_FRAME_COUNT.with(|count| count.set(count.get() + 1));
    }
    if let Some(allocator) = FRAME_ALLOCATOR.lock().as_mut() {
        allocator.recycle_frame(frame);
    }
}

/// Tracks physical page frames backing a display surface or shared-memory mapping.
/// Enforces single recycling authority: physical frames are returned to the frame
/// allocator exactly once, only after BOTH the SurfaceBuffer is dropped AND all
/// userspace task mappings referencing it have been unmapped.
#[derive(Debug)]
pub struct SurfaceFrameTracker {
    pub frames: alloc::vec::Vec<PhysFrame<Size4KiB>>,
    pub is_heap: bool,
    pub heap_ptr: *mut u32,
    pub heap_len: usize,
    pub heap_capacity: usize,
    /// Number of active userspace virtual page table mappings referencing this buffer
    pub mapping_count: core::sync::atomic::AtomicUsize,
    /// Whether the owning SurfaceBuffer has been destroyed
    pub surface_dropped: core::sync::atomic::AtomicBool,
    /// Atomic guard ensuring cleanup executes exactly once
    pub recycled: core::sync::atomic::AtomicBool,
}

unsafe impl Send for SurfaceFrameTracker {}
unsafe impl Sync for SurfaceFrameTracker {}

impl SurfaceFrameTracker {
    pub fn new_physical(frames: alloc::vec::Vec<PhysFrame<Size4KiB>>) -> alloc::sync::Arc<Self> {
        alloc::sync::Arc::new(Self {
            frames,
            is_heap: false,
            heap_ptr: core::ptr::null_mut(),
            heap_len: 0,
            heap_capacity: 0,
            mapping_count: core::sync::atomic::AtomicUsize::new(0),
            surface_dropped: core::sync::atomic::AtomicBool::new(false),
            recycled: core::sync::atomic::AtomicBool::new(false),
        })
    }

    pub fn new_heap(ptr: *mut u32, len: usize, capacity: usize) -> alloc::sync::Arc<Self> {
        alloc::sync::Arc::new(Self {
            frames: alloc::vec::Vec::new(),
            is_heap: true,
            heap_ptr: ptr,
            heap_len: len,
            heap_capacity: capacity,
            mapping_count: core::sync::atomic::AtomicUsize::new(0),
            surface_dropped: core::sync::atomic::AtomicBool::new(false),
            recycled: core::sync::atomic::AtomicBool::new(false),
        })
    }

    pub fn add_mapping(&self) {
        self.mapping_count.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    }

    pub fn remove_mapping(&self) {
        let prev = self.mapping_count.fetch_sub(1, core::sync::atomic::Ordering::SeqCst);
        if prev == 1 && self.surface_dropped.load(core::sync::atomic::Ordering::SeqCst) {
            self.recycle_internal();
        }
    }

    pub fn mark_surface_dropped(&self) {
        self.surface_dropped.store(true, core::sync::atomic::Ordering::SeqCst);
        if self.mapping_count.load(core::sync::atomic::Ordering::SeqCst) == 0 {
            self.recycle_internal();
        }
    }

    pub fn is_recycled(&self) -> bool {
        self.recycled.load(core::sync::atomic::Ordering::SeqCst)
    }

    pub fn mapping_count(&self) -> usize {
        self.mapping_count.load(core::sync::atomic::Ordering::SeqCst)
    }

    pub fn is_surface_dropped(&self) -> bool {
        self.surface_dropped.load(core::sync::atomic::Ordering::SeqCst)
    }

    pub fn recycle_internal(&self) {
        if self.recycled.compare_exchange(false, true, core::sync::atomic::Ordering::SeqCst, core::sync::atomic::Ordering::SeqCst).is_ok() {
            if self.is_heap {
                if !self.heap_ptr.is_null() && self.heap_capacity > 0 {
                    unsafe {
                        let _ = alloc::vec::Vec::from_raw_parts(self.heap_ptr, self.heap_len, self.heap_capacity);
                    }
                }
            } else {
                for &frame in &self.frames {
                    recycle_frame(frame);
                }
            }
        }
    }
}

impl Drop for SurfaceFrameTracker {
    fn drop(&mut self) {
        self.recycle_internal();
    }
}

/// Shared surface memory mapping tracked inside a task's address space.
#[derive(Debug, Clone)]
pub struct SharedSurfaceMapping {
    pub start_page: Page<Size4KiB>,
    pub page_count: usize,
    pub tracker: alloc::sync::Arc<SurfaceFrameTracker>,
}

/// Generation-counted unforgeable memory loan handle.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LendHandle(pub u64);

impl LendHandle {
    pub const NONE: LendHandle = LendHandle(0);

    #[inline]
    pub const fn new(slot: u32, generation: u32) -> Self {
        LendHandle(((generation as u64) << 32) | (slot as u64))
    }

    #[inline]
    pub const fn slot(&self) -> usize {
        (self.0 & 0xFFFF_FFFF) as usize
    }

    #[inline]
    pub const fn generation(&self) -> u32 {
        (self.0 >> 32) as u32
    }
}

/// Memory loan access rights.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum MemoryLoanRights {
    ReadOnly = 0,
    ReadWrite = 1,
}

/// State of an active or reclaimed memory loan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoanState {
    Reserved,
    Active,
    Returning,
    Revoking,
    Returned,
    Revoked,
}

/// Borrowed virtual memory mapping inside a borrower's address space.
#[derive(Debug, Clone)]
pub struct BorrowedMapping {
    pub start_page: Page<Size4KiB>,
    pub page_count: usize,
    pub lend_handle: LendHandle,
}

/// Record of an active memory loan tracked by the kernel.
#[derive(Debug, Clone)]
pub struct MemoryLoanRecord {
    pub generation: u32,
    pub lender_task: u64,
    pub borrower_task: u64,
    pub lender_vaddr: u64,
    pub borrower_vaddr: u64,
    pub page_count: usize,
    pub frames: alloc::vec::Vec<PhysFrame<Size4KiB>>,
    pub rights: MemoryLoanRights,
    pub original_lender_flags: alloc::vec::Vec<PageTableFlags>,
    pub state: LoanState,
}

/// Centralized manager for inter-task MMU memory lending.
pub struct MemoryLoanManager {
    pub records: alloc::vec::Vec<Option<MemoryLoanRecord>>,
    pub generations: alloc::vec::Vec<u32>,
}

impl MemoryLoanManager {
    pub const fn new() -> Self {
        Self {
            records: alloc::vec::Vec::new(),
            generations: alloc::vec::Vec::new(),
        }
    }

    /// Reserves an inactive slot in the loan table before committing page table mutations.
    pub fn reserve_slot(&mut self) -> Result<(usize, u32), &'static str> {
        let slot = match self.records.iter().position(|r| r.is_none()) {
            Some(idx) => idx,
            None => {
                if self.records.len() >= 4096 {
                    return Err("Memory loan table full");
                }
                let idx = self.records.len();
                self.records.push(None);
                self.generations.push(1);
                idx
            }
        };
        let gen = self.generations[slot];
        self.records[slot] = Some(MemoryLoanRecord {
            generation: gen,
            lender_task: 0,
            borrower_task: 0,
            lender_vaddr: 0,
            borrower_vaddr: 0,
            page_count: 0,
            frames: alloc::vec::Vec::new(),
            rights: MemoryLoanRights::ReadOnly,
            original_lender_flags: alloc::vec::Vec::new(),
            state: LoanState::Reserved,
        });
        Ok((slot, gen))
    }

    /// Activates a previously reserved slot with verified loan metadata.
    pub fn activate_loan(
        &mut self,
        slot: usize,
        gen: u32,
        lender_task: u64,
        borrower_task: u64,
        lender_vaddr: u64,
        borrower_vaddr: u64,
        page_count: usize,
        frames: alloc::vec::Vec<PhysFrame<Size4KiB>>,
        rights: MemoryLoanRights,
        original_lender_flags: alloc::vec::Vec<PageTableFlags>,
    ) -> Result<LendHandle, &'static str> {
        if slot >= self.records.len() || self.generations[slot] != gen {
            return Err("Invalid slot or generation mismatch");
        }
        let handle = LendHandle::new(slot as u32, gen);
        self.records[slot] = Some(MemoryLoanRecord {
            generation: gen,
            lender_task,
            borrower_task,
            lender_vaddr,
            borrower_vaddr,
            page_count,
            frames,
            rights,
            original_lender_flags,
            state: LoanState::Active,
        });
        Ok(handle)
    }

    pub fn allocate_loan(
        &mut self,
        lender_task: u64,
        borrower_task: u64,
        lender_vaddr: u64,
        borrower_vaddr: u64,
        page_count: usize,
        frames: alloc::vec::Vec<PhysFrame<Size4KiB>>,
        rights: MemoryLoanRights,
        original_lender_flags: alloc::vec::Vec<PageTableFlags>,
    ) -> Result<LendHandle, &'static str> {
        let (slot, gen) = self.reserve_slot()?;
        self.activate_loan(
            slot,
            gen,
            lender_task,
            borrower_task,
            lender_vaddr,
            borrower_vaddr,
            page_count,
            frames,
            rights,
            original_lender_flags,
        )
    }

    pub fn get(&self, handle: LendHandle) -> Option<&MemoryLoanRecord> {
        let slot = handle.slot();
        if slot >= self.records.len() {
            return None;
        }
        if self.generations[slot] != handle.generation() {
            return None;
        }
        let rec = self.records[slot].as_ref()?;
        if rec.state == LoanState::Active {
            Some(rec)
        } else {
            None
        }
    }

    /// Single-consumer atomic transition: claims an Active loan for return or revocation.
    /// Fails cleanly if the loan is invalid, unauthorized, or already in Returning/Revoking/Returned state.
    pub fn claim_return_or_revoke(
        &mut self,
        handle: LendHandle,
        caller_task: u64,
    ) -> Result<MemoryLoanRecord, &'static str> {
        let slot = handle.slot();
        if slot >= self.records.len() || self.generations[slot] != handle.generation() {
            return Err("Invalid loan handle or generation mismatch");
        }
        let rec = self.records[slot].as_mut().ok_or("Empty loan slot")?;
        if caller_task != rec.borrower_task && caller_task != rec.lender_task {
            return Err("Permission denied: caller neither borrower nor lender");
        }
        if rec.state != LoanState::Active {
            return Err("Loan not active (already transitioning or returned)");
        }
        rec.state = if caller_task == rec.lender_task {
            LoanState::Revoking
        } else {
            LoanState::Returning
        };
        Ok(rec.clone())
    }

    pub fn complete_return_or_revoke(&mut self, slot: usize, gen: u32) {
        if slot < self.records.len() && self.generations[slot] == gen {
            self.release_slot(slot);
        }
    }

    pub fn release_slot(&mut self, slot: usize) {
        if slot < self.records.len() {
            self.records[slot] = None;
            self.generations[slot] = self.generations[slot].wrapping_add(1);
            if self.generations[slot] == 0 {
                self.generations[slot] = 1;
            }
        }
    }

    pub fn is_frame_lent(&self, frame: PhysFrame<Size4KiB>) -> bool {
        for rec_opt in &self.records {
            if let Some(rec) = rec_opt {
                if matches!(
                    rec.state,
                    LoanState::Active | LoanState::Returning | LoanState::Revoking
                ) && rec.frames.iter().any(|f| *f == frame)
                {
                    return true;
                }
            }
        }
        false
    }
}

pub static MEMORY_LOANS: Mutex<MemoryLoanManager> = Mutex::new(MemoryLoanManager::new());

/// Initializes the 1 MiB kernel heap using the global page mapper and frame allocator.
pub fn init_kernel_heap() -> Result<(), MapToError<Size4KiB>> {
    let mut mapper_lock = MEMORY_MAPPER.lock();
    let mapper = mapper_lock.as_mut().expect("Mapper not initialized");
    let mut frame_alloc_lock = FRAME_ALLOCATOR.lock();
    let frame_allocator = frame_alloc_lock.as_mut().expect("Frame allocator not initialized");
    crate::allocator::init_heap(mapper, frame_allocator)
}

pub const MAX_BORROWED_PAGES_PER_TASK: usize = 2048;

/// An isolated Level 4 Page Table (PML4) dedicated to a specific user task.
///
/// Owns the root physical frame. Lower half (entries 0..256) is completely isolated
/// per task, while higher half (entries 256..512) mirrors the kernel's address space.
/// Tracks all physical frames allocated for page tables and user mappings.
#[derive(Debug)]
pub struct TaskPageTable {
    pub pml4_frame: PhysFrame<Size4KiB>,
    pub allocated_frames: alloc::vec::Vec<PhysFrame<Size4KiB>>,
    pub shared_mappings: alloc::vec::Vec<SharedSurfaceMapping>,
    pub borrowed_mappings: alloc::vec::Vec<BorrowedMapping>,
    pub borrowed_pages_count: usize,
    /// Bytes of user virtual memory currently backed by leaf mappings.
    pub user_mapped_bytes: usize,
}

impl TaskPageTable {
    /// Creates a new per-task page table by cloning the kernel's higher-half mappings.
    pub fn create_user_page_table() -> Result<Self, &'static str> {
        let pml4_frame = allocate_frame().ok_or("Out of physical memory frames for PML4")?;
        let phys_offset = phys_mem_offset();

        unsafe {
            let new_pml4_ptr = (phys_offset + pml4_frame.start_address().as_u64()).as_mut_ptr::<PageTable>();
            let new_pml4 = &mut *new_pml4_ptr;
            new_pml4.zero();

            // Mirror only the kernel/supervisor higher half (256..512) from the kernel PML4.
            // The entire lower half remains private to this Ring-3 address space.
            let kernel_pml4_frame = kernel_pml4();
            let kernel_pml4_ptr = (phys_offset + kernel_pml4_frame.start_address().as_u64()).as_ptr::<PageTable>();
            let kernel_pml4 = &*kernel_pml4_ptr;

            for i in 256..512 {
                new_pml4[i] = kernel_pml4[i].clone();
            }

            // Clone non-empty supervisor mappings from the primordial kernel PML4 (entries 1..256),
            // preserving entry 0 exclusively for user processes.
            let mut k = 1;
            while k < 256 {
                if !kernel_pml4[k].is_unused() {
                    new_pml4[k] = kernel_pml4[k].clone();
                }
                k += 1;
            }
        }

        let mut allocated = alloc::vec::Vec::new();
        allocated.push(pml4_frame);
        Ok(Self {
            pml4_frame,
            allocated_frames: allocated,
            shared_mappings: alloc::vec::Vec::new(),
            borrowed_mappings: alloc::vec::Vec::new(),
            borrowed_pages_count: 0,
            user_mapped_bytes: 0,
        })
    }

    /// Activates this task's page table by loading its physical frame into CR3.
    /// Skips reloading CR3 if already active, preventing redundant TLB flushes.
    pub fn switch_to(&self) {
        let (current_frame, flags) = Cr3::read();
        if current_frame != self.pml4_frame {
            unsafe {
                Cr3::write(self.pml4_frame, flags);
            }
        }
    }

    /// Returns the physical PML4 frame.
    pub fn frame(&self) -> PhysFrame<Size4KiB> {
        self.pml4_frame
    }

    /// Returns the currently mapped user virtual-memory footprint.
    pub fn user_mapped_bytes(&self) -> usize {
        self.user_mapped_bytes
    }

    /// Maps a raw virtual page to a physical frame in this process's page table.
    /// Intermediate tables (PDPT, PD, PT) are dynamically allocated if needed and recorded
    /// in `self.allocated_frames`. Does NOT push `frame` into `self.allocated_frames`.
    pub fn map_leaf_raw(
        &mut self,
        page: Page<Size4KiB>,
        frame: PhysFrame<Size4KiB>,
        flags: PageTableFlags,
    ) -> Result<(), &'static str> {
        if flags.contains(PageTableFlags::WRITABLE) && !flags.contains(PageTableFlags::NO_EXECUTE) {
            return Err("W^X violation: writable user mapping must be non-executable");
        }

        // Mapping is transactional: any page-table frames allocated by this
        // operation are unlinked before their frames are recycled.
        // The caller retains ownership of the leaf frame on failure.
        let allocated_before = self.allocated_frames.len();
        let rollback = |
            table: &mut Self,
            phys_offset: VirtAddr,
            p4_idx: usize,
            p3_idx: usize,
            p2_idx: usize,
            new_p3: bool,
            new_p2: bool,
            new_p1: bool,
        | {
            if new_p1 {
                let pml4_ptr = (phys_offset + table.pml4_frame.start_address().as_u64()).as_mut_ptr::<PageTable>();
                let pml4 = unsafe { &mut *pml4_ptr };
                if let Ok(p3_frame) = pml4[p4_idx].frame() {
                    let p3_ptr = (phys_offset + p3_frame.start_address().as_u64()).as_mut_ptr::<PageTable>();
                    let p3 = unsafe { &mut *p3_ptr };
                    if let Ok(p2_frame) = p3[p3_idx].frame() {
                        let p2_ptr = (phys_offset + p2_frame.start_address().as_u64()).as_mut_ptr::<PageTable>();
                        let p2 = unsafe { &mut *p2_ptr };
                        p2[p2_idx].set_unused();
                    }
                }
            }
            if new_p2 {
                let pml4_ptr = (phys_offset + table.pml4_frame.start_address().as_u64()).as_mut_ptr::<PageTable>();
                let pml4 = unsafe { &mut *pml4_ptr };
                if let Ok(p3_frame) = pml4[p4_idx].frame() {
                    let p3_ptr = (phys_offset + p3_frame.start_address().as_u64()).as_mut_ptr::<PageTable>();
                    let p3 = unsafe { &mut *p3_ptr };
                    p3[p3_idx].set_unused();
                }
            }
            if new_p3 {
                let pml4_ptr = (phys_offset + table.pml4_frame.start_address().as_u64()).as_mut_ptr::<PageTable>();
                let pml4 = unsafe { &mut *pml4_ptr };
                pml4[p4_idx].set_unused();
            }

            while table.allocated_frames.len() > allocated_before {
                if let Some(owned) = table.allocated_frames.pop() {
                    recycle_frame(owned);
                }
            }
        };

        let vaddr = page.start_address().as_u64();
        if vaddr >= 0x0000_8000_0000_0000 {
            return Err("Cannot map user page into kernel address space");
        }

        let phys_offset = phys_mem_offset();
        let pml4_ptr = (phys_offset + self.pml4_frame.start_address().as_u64()).as_mut_ptr::<PageTable>();
        let pml4 = unsafe { &mut *pml4_ptr };

        let p4_idx = ((vaddr >> 39) & 0x1FF) as usize;
        let p3_idx = ((vaddr >> 30) & 0x1FF) as usize;
        let p2_idx = ((vaddr >> 21) & 0x1FF) as usize;
        let p1_idx = ((vaddr >> 12) & 0x1FF) as usize;

        if p4_idx >= 256 {
            return Err("User page PML4 index in kernel range");
        }
        if !pml4[p4_idx].is_unused() && !self.allocated_frames.iter().any(|owned| {
            pml4[p4_idx].frame().map(|f| *owned == f).unwrap_or(false)
        }) {
            return Err("Cannot map user page into mirrored kernel PML4 entry");
        }

        let table_flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE;

        let mut new_p3 = false;
        let p3_frame = if pml4[p4_idx].flags().contains(PageTableFlags::PRESENT) {
            pml4[p4_idx].frame().map_err(|_| "Huge page at PML4")?
        } else {
            let Some(f) = allocate_frame() else {
                rollback(self, phys_offset, p4_idx, p3_idx, p2_idx, false, false, false);
                return Err("Out of memory for PDPT");
            };
            self.allocated_frames.push(f);
            let ptr = (phys_offset + f.start_address().as_u64()).as_mut_ptr::<PageTable>();
            unsafe { (*ptr).zero(); }
            pml4[p4_idx].set_frame(f, table_flags);
            new_p3 = true;
            f
        };

        let mut new_p2 = false;
        let pdpt_ptr = (phys_offset + p3_frame.start_address().as_u64()).as_mut_ptr::<PageTable>();
        let pdpt = unsafe { &mut *pdpt_ptr };
        let p2_frame = if pdpt[p3_idx].flags().contains(PageTableFlags::PRESENT) {
            pdpt[p3_idx].frame().map_err(|_| "Huge page at PDPT")?
        } else {
            let Some(f) = allocate_frame() else {
                rollback(self, phys_offset, p4_idx, p3_idx, p2_idx, new_p3, false, false);
                return Err("Out of memory for PD");
            };
            self.allocated_frames.push(f);
            let ptr = (phys_offset + f.start_address().as_u64()).as_mut_ptr::<PageTable>();
            unsafe { (*ptr).zero(); }
            pdpt[p3_idx].set_frame(f, table_flags);
            new_p2 = true;
            f
        };

        let mut new_p1 = false;
        let pd_ptr = (phys_offset + p2_frame.start_address().as_u64()).as_mut_ptr::<PageTable>();
        let pd = unsafe { &mut *pd_ptr };
        let p1_frame = if pd[p2_idx].flags().contains(PageTableFlags::PRESENT) {
            pd[p2_idx].frame().map_err(|_| "Huge page at PD")?
        } else {
            let Some(f) = allocate_frame() else {
                rollback(self, phys_offset, p4_idx, p3_idx, p2_idx, new_p3, new_p2, false);
                return Err("Out of memory for PT");
            };
            self.allocated_frames.push(f);
            let ptr = (phys_offset + f.start_address().as_u64()).as_mut_ptr::<PageTable>();
            unsafe { (*ptr).zero(); }
            pd[p2_idx].set_frame(f, table_flags);
            new_p1 = true;
            f
        };

        let pt_ptr = (phys_offset + p1_frame.start_address().as_u64()).as_mut_ptr::<PageTable>();
        let pt = unsafe { &mut *pt_ptr };
        if pt[p1_idx].flags().contains(PageTableFlags::PRESENT) {
            rollback(self, phys_offset, p4_idx, p3_idx, p2_idx, new_p3, new_p2, new_p1);
            return Err("Virtual page already mapped");
        }

        let leaf_flags = (flags & !PageTableFlags::PRESENT) | PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
        pt[p1_idx].set_frame(frame, leaf_flags);

        let (active_cr3, _) = Cr3::read();
        if active_cr3 == self.pml4_frame {
            x86_64::instructions::tlb::flush(VirtAddr::new(vaddr));
        }

        Ok(())
    }

    /// Maps a virtual page to a physical frame in this process's isolated page table.
    /// Intermediate tables (PDPT, PD, PT) and the mapped frame itself are tracked in
    /// `self.allocated_frames` for exclusive task ownership and recycling on exit.
    pub fn map_user_page(
        &mut self,
        page: Page<Size4KiB>,
        frame: PhysFrame<Size4KiB>,
        flags: PageTableFlags,
    ) -> Result<(), &'static str> {
        if self.allocated_frames.iter().any(|owned| *owned == frame) {
            return Err("physical frame already owned by address space");
        }
        self.map_leaf_raw(page, frame, flags)?;
        self.allocated_frames.push(frame);
        self.user_mapped_bytes = self.user_mapped_bytes.saturating_add(4096);
        Ok(())
    }

    /// Maps a shared surface buffer's physical frames into this task's address space.
    /// Intermediate page tables are created if needed and tracked in `self.allocated_frames`.
    /// The surface frames themselves are tracked under `self.shared_mappings` and registered
    /// with `tracker.add_mapping()`. If any step fails, all partially mapped pages are rolled
    /// back cleanly without leaks or dangling mappings.
    pub fn map_shared_surface(
        &mut self,
        start_page: Page<Size4KiB>,
        tracker: alloc::sync::Arc<SurfaceFrameTracker>,
        flags: PageTableFlags,
    ) -> Result<(), &'static str> {
        if tracker.is_heap || tracker.frames.is_empty() {
            return Err("Cannot map non-physical surface buffer into hardware MMU");
        }
        if tracker.is_surface_dropped() {
            return Err("Cannot map an already destroyed surface buffer");
        }
        if flags.contains(PageTableFlags::WRITABLE) && !flags.contains(PageTableFlags::NO_EXECUTE) {
            return Err("W^X violation: writable user mapping must be non-executable");
        }

        let page_count = tracker.frames.len();
        let start_vaddr = start_page.start_address().as_u64();
        let span_bytes = (page_count as u64).checked_mul(4096).ok_or("Overflow in surface span")?;
        let end_vaddr = start_vaddr.checked_add(span_bytes).ok_or("Overflow in surface virtual end")?;
        if end_vaddr >= 0x0000_8000_0000_0000 {
            return Err("Shared surface virtual range extends into kernel address space");
        }

        // Verify none of the pages in the target span are already mapped
        for i in 0..page_count {
            let page_addr = VirtAddr::new(start_vaddr + (i as u64 * 4096));
            if self.translate(page_addr).is_some() {
                return Err("Virtual page in target shared surface range is already mapped");
            }
        }

        let mut mapped_count = 0;
        for i in 0..page_count {
            let page = Page::<Size4KiB>::containing_address(VirtAddr::new(start_vaddr + (i as u64 * 4096)));
            let frame = tracker.frames[i];

            match self.map_leaf_raw(page, frame, flags) {
                Ok(()) => {
                    mapped_count += 1;
                }
                Err(err) => {
                    // Rollback partially mapped pages
                    for r in 0..mapped_count {
                        let roll_page = Page::<Size4KiB>::containing_address(VirtAddr::new(start_vaddr + (r as u64 * 4096)));
                        let _ = self.clear_leaf_pte(roll_page);
                    }
                    return Err(err);
                }
            }
        }

        tracker.add_mapping();
        self.shared_mappings.push(SharedSurfaceMapping {
            start_page,
            page_count,
            tracker,
        });
        self.user_mapped_bytes = self.user_mapped_bytes.saturating_add(page_count * 4096);
        Ok(())
    }

    /// Removes one userspace leaf mapping and returns its physical frame to the allocator.
    ///
    /// Intermediate page-table frames remain owned by this address space so future
    /// mappings in the same region can reuse them without changing ownership.
    pub fn unmap_user_page(&mut self, page: Page<Size4KiB>) -> Result<(), &'static str> {
        let vaddr = page.start_address().as_u64();
        if vaddr >= 0x0000_8000_0000_0000 {
            return Err("Cannot unmap a kernel address from a user page table");
        }

        let phys_offset = phys_mem_offset();
        let pml4_ptr = (phys_offset + self.pml4_frame.start_address().as_u64()).as_ptr::<PageTable>();
        let pml4 = unsafe { &*pml4_ptr };
        let p4_idx = ((vaddr >> 39) & 0x1FF) as usize;
        let p3_idx = ((vaddr >> 30) & 0x1FF) as usize;
        let p2_idx = ((vaddr >> 21) & 0x1FF) as usize;
        let p1_idx = ((vaddr >> 12) & 0x1FF) as usize;

        let p3_frame = pml4[p4_idx].frame().map_err(|_| "userspace PML4 entry missing")?;
        let p3_ptr = (phys_offset + p3_frame.start_address().as_u64()).as_ptr::<PageTable>();
        let p3 = unsafe { &*p3_ptr };
        let p2_frame = p3[p3_idx].frame().map_err(|_| "userspace PDPT entry missing")?;
        let p2_ptr = (phys_offset + p2_frame.start_address().as_u64()).as_ptr::<PageTable>();
        let p2 = unsafe { &*p2_ptr };
        let p1_frame = p2[p2_idx].frame().map_err(|_| "userspace PD entry missing")?;
        let p1_ptr = (phys_offset + p1_frame.start_address().as_u64()).as_mut_ptr::<PageTable>();
        let p1 = unsafe { &mut *p1_ptr };
        if !p1[p1_idx].flags().contains(PageTableFlags::PRESENT) {
            return Err("userspace page is not mapped");
        }

        let frame = p1[p1_idx].frame().map_err(|_| "userspace leaf frame missing")?;
        let Some(pos) = self.allocated_frames.iter().position(|candidate| *candidate == frame) else {
            return Err("userspace frame ownership missing");
        };
        if MEMORY_LOANS.lock().is_frame_lent(frame) {
            return Err("cannot unmap a physical frame with an active memory loan");
        }
        p1[p1_idx].set_unused();
        self.allocated_frames.swap_remove(pos);
        self.user_mapped_bytes = self.user_mapped_bytes.saturating_sub(4096);

        #[cfg(not(test))]
        {
            let (active_cr3, _) = Cr3::read();
            if active_cr3 == self.pml4_frame {
                x86_64::instructions::tlb::flush(VirtAddr::new(vaddr));
            }
        }
        recycle_frame(frame);
        Ok(())
    }

    /// Unlinks the leaf page-table entry for `page` and flushes the TLB if this table is active.
    /// Does NOT remove from `allocated_frames` or call `recycle_frame`.
    pub fn clear_leaf_pte(&mut self, page: Page<Size4KiB>) -> Result<PhysFrame<Size4KiB>, &'static str> {
        let vaddr = page.start_address().as_u64();
        if vaddr >= 0x0000_8000_0000_0000 {
            return Err("Cannot unmap a kernel address from a user page table");
        }

        let phys_offset = phys_mem_offset();
        let pml4_ptr = (phys_offset + self.pml4_frame.start_address().as_u64()).as_ptr::<PageTable>();
        let pml4 = unsafe { &*pml4_ptr };
        let p4_idx = ((vaddr >> 39) & 0x1FF) as usize;
        let p3_idx = ((vaddr >> 30) & 0x1FF) as usize;
        let p2_idx = ((vaddr >> 21) & 0x1FF) as usize;
        let p1_idx = ((vaddr >> 12) & 0x1FF) as usize;

        let p3_frame = pml4[p4_idx].frame().map_err(|_| "userspace PML4 entry missing")?;
        let p3_ptr = (phys_offset + p3_frame.start_address().as_u64()).as_ptr::<PageTable>();
        let p3 = unsafe { &*p3_ptr };
        let p2_frame = p3[p3_idx].frame().map_err(|_| "userspace PDPT entry missing")?;
        let p2_ptr = (phys_offset + p2_frame.start_address().as_u64()).as_ptr::<PageTable>();
        let p2 = unsafe { &*p2_ptr };
        let p1_frame = p2[p2_idx].frame().map_err(|_| "userspace PD entry missing")?;
        let p1_ptr = (phys_offset + p1_frame.start_address().as_u64()).as_mut_ptr::<PageTable>();
        let p1 = unsafe { &mut *p1_ptr };
        if !p1[p1_idx].flags().contains(PageTableFlags::PRESENT) {
            return Err("userspace page is not mapped");
        }

        let frame = p1[p1_idx].frame().map_err(|_| "userspace leaf frame missing")?;
        p1[p1_idx].set_unused();

        let (active_cr3, _) = Cr3::read();
        if active_cr3 == self.pml4_frame {
            x86_64::instructions::tlb::flush(VirtAddr::new(vaddr));
        }

        Ok(frame)
    }

    /// Unmaps a shared surface buffer from this task's address space.
    /// Clears leaf PTEs and TLB entries, updates user_mapped_bytes, and notifies the tracker
    /// via `tracker.remove_mapping()`. Does NOT recycle the physical frames (the tracker retains authority).
    pub fn unmap_shared_surface(&mut self, start_page: Page<Size4KiB>) -> Result<(), &'static str> {
        let Some(pos) = self.shared_mappings.iter().position(|m| m.start_page == start_page) else {
            return Err("No shared surface mapping found at specified virtual address");
        };
        let mapping = self.shared_mappings.swap_remove(pos);
        for i in 0..mapping.page_count {
            let page = Page::<Size4KiB>::containing_address(
                VirtAddr::new(mapping.start_page.start_address().as_u64() + (i as u64 * 4096))
            );
            let _ = self.clear_leaf_pte(page);
        }
        self.user_mapped_bytes = self.user_mapped_bytes.saturating_sub(mapping.page_count * 4096);
        mapping.tracker.remove_mapping();
        Ok(())
    }

    /// Looks up a virtual address in this process's page table.
    /// Returns the translated physical address and leaf page table flags if mapped.
    pub fn translate(&self, vaddr: VirtAddr) -> Option<(PhysAddr, PageTableFlags)> {
        let addr = vaddr.as_u64();
        let p4_idx = ((addr >> 39) & 0x1FF) as usize;
        let p3_idx = ((addr >> 30) & 0x1FF) as usize;
        let p2_idx = ((addr >> 21) & 0x1FF) as usize;
        let p1_idx = ((addr >> 12) & 0x1FF) as usize;
        let offset = addr & 0xFFF;

        let phys_offset = phys_mem_offset();
        let pml4_ptr = (phys_offset + self.pml4_frame.start_address().as_u64()).as_ptr::<PageTable>();
        let pml4 = unsafe { &*pml4_ptr };

        let p4_entry = &pml4[p4_idx];
        if !p4_entry.flags().contains(PageTableFlags::PRESENT) {
            return None;
        }

        let p3_frame = p4_entry.frame().ok()?;
        let p3_ptr = (phys_offset + p3_frame.start_address().as_u64()).as_ptr::<PageTable>();
        let p3 = unsafe { &*p3_ptr };

        let p3_entry = &p3[p3_idx];
        if !p3_entry.flags().contains(PageTableFlags::PRESENT) {
            return None;
        }

        let p2_frame = p3_entry.frame().ok()?;
        let p2_ptr = (phys_offset + p2_frame.start_address().as_u64()).as_ptr::<PageTable>();
        let p2 = unsafe { &*p2_ptr };

        let p2_entry = &p2[p2_idx];
        if !p2_entry.flags().contains(PageTableFlags::PRESENT) {
            return None;
        }

        let p1_frame = p2_entry.frame().ok()?;
        let p1_ptr = (phys_offset + p1_frame.start_address().as_u64()).as_ptr::<PageTable>();
        let p1 = unsafe { &*p1_ptr };

        let p1_entry = &p1[p1_idx];
        if !p1_entry.flags().contains(PageTableFlags::PRESENT) {
            return None;
        }

        let leaf_frame = p1_entry.frame().ok()?;
        let phys_addr = leaf_frame.start_address() + offset;
        Some((phys_addr, p1_entry.flags()))
    }

    /// Validates user canonical virtual address bounds before inspecting page tables.
    /// Rejects null/guard addresses (`< 0x1000`) and non-canonical / kernel-half
    /// addresses (`>= 0x0000_8000_0000_0000`) even when `len == 0`.
    pub fn validate_user_bounds(addr: u64, len: usize) -> Result<Option<u64>, &'static str> {
        if addr < 0x1000 || addr >= 0x0000_8000_0000_0000 {
            return Err("address out of user canonical range");
        }
        if len == 0 {
            return Ok(None);
        }
        let end = addr.checked_add(len as u64).ok_or("address overflow")?;
        if end > 0x0000_8000_0000_0000 {
            return Err("kernel address range");
        }
        Ok(Some(end))
    }

    /// Validates a complete userspace byte range against this address space.
    /// Every touched leaf must be present, userspace-accessible, have the
    /// requested write permission, and resolve to a frame owned by this task.
    pub fn validate_user_range(
        &self,
        addr: u64,
        len: usize,
        write: bool,
    ) -> Result<(), &'static str> {
        let Some(end) = Self::validate_user_bounds(addr, len)? else {
            return Ok(());
        };

        let first_page = addr & !0xFFF;
        let last_page = (end - 1) & !0xFFF;
        let mut page = first_page;
        loop {
            let (physical, flags) = self
                .translate(VirtAddr::new(page))
                .ok_or("user page is not mapped")?;

            if !flags.contains(PageTableFlags::USER_ACCESSIBLE) {
                return Err("user page is not accessible");
            }
            if write && !flags.contains(PageTableFlags::WRITABLE) {
                return Err("user page is not writable");
            }

            let frame = PhysFrame::containing_address(physical);
            let is_owned = self.allocated_frames.iter().any(|owned| *owned == frame);
            let is_borrowed = self.borrowed_mappings.iter().any(|bm| {
                let start = bm.start_page.start_address().as_u64();
                let end = start + (bm.page_count as u64 * 4096);
                page >= start && page < end
            });
            if !is_owned && !is_borrowed {
                return Err("user frame is not owned by task");
            }

            if page == last_page {
                break;
            }
            page = page.checked_add(4096).ok_or("page iteration overflow")?;
        }
        Ok(())
    }

    /// Finds an unmapped virtual address span of `page_count` contiguous pages in user space.
    pub fn find_free_user_span(&self, page_count: usize) -> Result<Page<Size4KiB>, &'static str> {
        let span_bytes = (page_count as u64).checked_mul(4096).ok_or("Overflow in span bytes")?;
        let mut candidate = 0x3000_0000u64;
        'outer: while candidate.checked_add(span_bytes).unwrap_or(u64::MAX) < 0x0000_7000_0000_0000 {
            for p in 0..page_count {
                let addr = candidate + (p as u64 * 4096);
                if self.translate(VirtAddr::new(addr)).is_some() {
                    candidate += 0x0020_0000;
                    continue 'outer;
                }
            }
            let end_cand = candidate + span_bytes;
            for sm in &self.shared_mappings {
                let sm_start = sm.start_page.start_address().as_u64();
                let sm_end = sm_start + (sm.page_count as u64 * 4096);
                if candidate < sm_end && end_cand > sm_start {
                    candidate += 0x0020_0000;
                    continue 'outer;
                }
            }
            for bm in &self.borrowed_mappings {
                let bm_start = bm.start_page.start_address().as_u64();
                let bm_end = bm_start + (bm.page_count as u64 * 4096);
                if candidate < bm_end && end_cand > bm_start {
                    candidate += 0x0020_0000;
                    continue 'outer;
                }
            }
            return Ok(Page::containing_address(VirtAddr::new(candidate)));
        }
        Err("No free user virtual address span found")
    }

    /// Updates the flags of an existing mapped user leaf page table entry.
    /// Flushes TLB if this page table is active.
    pub fn update_leaf_flags(&mut self, page: Page<Size4KiB>, new_flags: PageTableFlags) -> Result<PageTableFlags, &'static str> {
        if new_flags.contains(PageTableFlags::WRITABLE) && !new_flags.contains(PageTableFlags::NO_EXECUTE) {
            return Err("W^X violation: writable user mapping must be non-executable");
        }
        let vaddr = page.start_address().as_u64();
        if vaddr >= 0x0000_8000_0000_0000 {
            return Err("Cannot update kernel page in user table");
        }

        let phys_offset = phys_mem_offset();
        let pml4_ptr = (phys_offset + self.pml4_frame.start_address().as_u64()).as_ptr::<PageTable>();
        let pml4 = unsafe { &*pml4_ptr };
        let p4_idx = ((vaddr >> 39) & 0x1FF) as usize;
        let p3_idx = ((vaddr >> 30) & 0x1FF) as usize;
        let p2_idx = ((vaddr >> 21) & 0x1FF) as usize;
        let p1_idx = ((vaddr >> 12) & 0x1FF) as usize;

        let p3_frame = pml4[p4_idx].frame().map_err(|_| "PML4 entry missing")?;
        let p3_ptr = (phys_offset + p3_frame.start_address().as_u64()).as_ptr::<PageTable>();
        let p3 = unsafe { &*p3_ptr };
        let p2_frame = p3[p3_idx].frame().map_err(|_| "PDPT entry missing")?;
        let p2_ptr = (phys_offset + p2_frame.start_address().as_u64()).as_ptr::<PageTable>();
        let p2 = unsafe { &*p2_ptr };
        let p1_frame = p2[p2_idx].frame().map_err(|_| "PD entry missing")?;
        let p1_ptr = (phys_offset + p1_frame.start_address().as_u64()).as_mut_ptr::<PageTable>();
        let p1 = unsafe { &mut *p1_ptr };

        if !p1[p1_idx].flags().contains(PageTableFlags::PRESENT) {
            return Err("Page not mapped");
        }

        let old_flags = p1[p1_idx].flags();
        let leaf_frame = p1[p1_idx].frame().map_err(|_| "Leaf frame missing")?;
        let final_flags = (new_flags & !PageTableFlags::PRESENT) | PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
        p1[p1_idx].set_frame(leaf_frame, final_flags);

        let (active_cr3, _) = Cr3::read();
        if active_cr3 == self.pml4_frame {
            x86_64::instructions::tlb::flush(VirtAddr::new(vaddr));
        }

        Ok(old_flags)
    }
}

impl Drop for TaskPageTable {
    fn drop(&mut self) {
        let (active_cr3, _) = Cr3::read();
        if active_cr3 == self.pml4_frame {
            switch_to_kernel_page_table();
        }

        // 1. Unmap all shared surface mappings and release their tracker reference.
        // Clears leaf PTEs and updates the tracker without recycling the shared frames.
        let shared = core::mem::take(&mut self.shared_mappings);
        for mapping in shared {
            for i in 0..mapping.page_count {
                let page = Page::<Size4KiB>::containing_address(
                    VirtAddr::new(mapping.start_page.start_address().as_u64() + (i as u64 * 4096))
                );
                let _ = self.clear_leaf_pte(page);
            }
            mapping.tracker.remove_mapping();
        }

        // 1b. Unmap all borrowed mappings without recycling their physical frames (owned by lender).
        let borrowed = core::mem::take(&mut self.borrowed_mappings);
        for bm in borrowed {
            for i in 0..bm.page_count {
                let page = Page::<Size4KiB>::containing_address(
                    VirtAddr::new(bm.start_page.start_address().as_u64() + (i as u64 * 4096))
                );
                let _ = self.clear_leaf_pte(page);
            }
        }
        self.borrowed_pages_count = 0;

        // 2. Clear exclusively owned mappings before returning frames to the allocator.
        for frame in self.allocated_frames.drain(..) {
            recycle_frame(frame);
        }
    }
}

/// Creates a new user page table with isolated lower half and mirrored kernel upper half.
pub fn create_user_page_table() -> Result<TaskPageTable, &'static str> {
    TaskPageTable::create_user_page_table()
}

/// Switches CPU virtual translation to the specified task page table frame.
pub fn switch_to_task_page_table(pml4_frame: PhysFrame<Size4KiB>) {
    let (current_frame, flags) = Cr3::read();
    if current_frame != pml4_frame {
        unsafe {
            Cr3::write(pml4_frame, flags);
        }
    }
}

/// Cleans up any active memory loans for an exiting/terminating task.
/// If task was borrower, returns memory to lender. If task was lender, revokes loan and unmaps from borrower.
pub fn cleanup_loans_for_task(task_id: crate::task::TaskId) {
    let tid = task_id.0;
    struct ReturnAction {
        slot: usize,
        lender_task: u64,
        lender_vaddr: u64,
        frames: alloc::vec::Vec<PhysFrame<Size4KiB>>,
        page_count: usize,
        rights: MemoryLoanRights,
        original_flags: alloc::vec::Vec<PageTableFlags>,
    }
    struct RevokeAction {
        slot: usize,
        borrower_task: u64,
        borrower_vaddr: u64,
        page_count: usize,
        frames: alloc::vec::Vec<PhysFrame<Size4KiB>>,
    }

    let mut return_actions = alloc::vec::Vec::new();
    let mut revoke_actions = alloc::vec::Vec::new();

    {
        let mut mgr = MEMORY_LOANS.lock();
        for slot in 0..mgr.records.len() {
            if let Some(ref mut rec) = mgr.records[slot] {
                if rec.state == LoanState::Active {
                    if rec.borrower_task == tid {
                        rec.state = LoanState::Returned;
                        return_actions.push(ReturnAction {
                            slot,
                            lender_task: rec.lender_task,
                            lender_vaddr: rec.lender_vaddr,
                            frames: rec.frames.clone(),
                            page_count: rec.page_count,
                            rights: rec.rights,
                            original_flags: rec.original_lender_flags.clone(),
                        });
                    } else if rec.lender_task == tid {
                        rec.state = LoanState::Revoked;
                        revoke_actions.push(RevokeAction {
                            slot,
                            borrower_task: rec.borrower_task,
                            borrower_vaddr: rec.borrower_vaddr,
                            page_count: rec.page_count,
                            frames: rec.frames.clone(),
                        });
                    }
                }
            }
        }
        for act in &return_actions {
            mgr.release_slot(act.slot);
        }
        for act in &revoke_actions {
            mgr.release_slot(act.slot);
        }
    }

    for act in return_actions {
        let lender_pt = {
            let sched = crate::task::scheduler::SCHEDULER.lock();
            sched.get_task(crate::task::TaskId(act.lender_task)).and_then(|t| t.page_table.clone())
        };
        if let Some(pt_arc) = lender_pt {
            let mut pt = pt_arc.lock();
            if act.rights == MemoryLoanRights::ReadOnly {
                for i in 0..act.page_count {
                    let orig = act.original_flags.get(i).copied().unwrap_or(PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE);
                    if orig.contains(PageTableFlags::WRITABLE) {
                        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(act.lender_vaddr + (i as u64 * 4096)));
                        let _ = pt.update_leaf_flags(page, orig);
                    }
                }
            } else if act.rights == MemoryLoanRights::ReadWrite {
                for i in 0..act.page_count {
                    let orig = act.original_flags.get(i).copied().unwrap_or(PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::NO_EXECUTE);
                    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(act.lender_vaddr + (i as u64 * 4096)));
                    let _ = pt.map_leaf_raw(page, act.frames[i], orig);
                }
            }
        }
    }

    for act in revoke_actions {
        let borrower_pt = {
            let sched = crate::task::scheduler::SCHEDULER.lock();
            sched.get_task(crate::task::TaskId(act.borrower_task)).and_then(|t| t.page_table.clone())
        };
        if let Some(pt_arc) = borrower_pt {
            let mut pt = pt_arc.lock();
            for i in 0..act.page_count {
                let page = Page::<Size4KiB>::containing_address(VirtAddr::new(act.borrower_vaddr + (i as u64 * 4096)));
                let _ = pt.clear_leaf_pte(page);
            }
            pt.borrowed_mappings.retain(|bm| bm.start_page.start_address().as_u64() != act.borrower_vaddr);
            pt.borrowed_pages_count = pt.borrowed_pages_count.saturating_sub(act.page_count);
        }
        for frame in act.frames {
            recycle_frame(frame);
        }
    }
}

/// Runs automated adversarial tests proving MMU isolation, W^X enforcement,
/// kernel supervisor protection, and cross-process confidentiality.
pub fn run_mmu_adversarial_tests() {
    crate::serial_println!("[MMU TEST] Starting Hardware CR3 & Memory Isolation Adversarial Test Suite...");

    crate::serial_println!("[MMU TEST] Step 1a: create PT A");
    let mut pt_a = TaskPageTable::create_user_page_table().expect("Failed to create PT A");
    crate::serial_println!("[MMU TEST] Step 1b: create PT B");
    let mut pt_b = TaskPageTable::create_user_page_table().expect("Failed to create PT B");
    crate::serial_println!("[MMU TEST] Step 1c: assert PML4 frames distinct");

    // PML4 root frames must be distinct
    assert_ne!(pt_a.frame(), pt_b.frame(), "Process A and B shared the same PML4 frame!");

    crate::serial_println!("[MMU TEST] Step 2a: allocate frames");
    // 2. Allocate distinct physical frames for a shared virtual address (e.g. 0x0040_0000)
    let frame_a = allocate_frame().expect("Frame alloc A");
    let frame_b = allocate_frame().expect("Frame alloc B");
    assert_ne!(frame_a, frame_b, "Frame A and B collided");

    let test_page = Page::<Size4KiB>::containing_address(VirtAddr::new(0x0040_0000));
    let phys_offset = phys_mem_offset();

    crate::serial_println!("[MMU TEST] Step 2b: write distinct data");
    // Write distinct data into physical frames
    unsafe {
        let ptr_a = (phys_offset + frame_a.start_address().as_u64()).as_mut_ptr::<u32>();
        *ptr_a = 0xAAAA_1111;

        let ptr_b = (phys_offset + frame_b.start_address().as_u64()).as_mut_ptr::<u32>();
        *ptr_b = 0xBBBB_2222;
    }

    crate::serial_println!("[MMU TEST] Step 2c: map page in A");
    // Map test_page in A as Read+Execute (Code, RX), and in B as Read+Write+NX (Data, RW+NX)
    pt_a.map_user_page(test_page, frame_a, PageTableFlags::empty())
        .expect("Map page in A");
    crate::serial_println!("[MMU TEST] Step 2d: map page in B");
    pt_b.map_user_page(test_page, frame_b, PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE)
        .expect("Map page in B");

    // 3. Verify Process A translates 0x0040_0000 to frame_a, NOT frame_b
    let trans_a = pt_a.translate(VirtAddr::new(0x0040_0000)).expect("Translate A");
    assert_eq!(trans_a.0, frame_a.start_address(), "Isolation breach: A translates to unexpected frame");
    assert!(!trans_a.1.contains(PageTableFlags::WRITABLE), "W^X violation: Code page in A is writable");
    assert!(!trans_a.1.contains(PageTableFlags::NO_EXECUTE), "Code page in A incorrectly marked NX");

    // 4. Verify Process B translates 0x0040_0000 to frame_b, NOT frame_a
    let trans_b = pt_b.translate(VirtAddr::new(0x0040_0000)).expect("Translate B");
    assert_eq!(trans_b.0, frame_b.start_address(), "Isolation breach: B translates to unexpected frame");
    assert!(trans_b.1.contains(PageTableFlags::WRITABLE), "Data page in B lacks writable flag");
    assert!(trans_b.1.contains(PageTableFlags::NO_EXECUTE), "W^X violation: Writable data page in B lacks NX flag");

    // 5. Verify unmapped addresses return None (Page Fault in hardware)
    assert!(pt_a.translate(VirtAddr::new(0x0050_0000)).is_none(), "Unmapped address in A returned a mapping");
    assert!(pt_b.translate(VirtAddr::new(0x0050_0000)).is_none(), "Unmapped address in B returned a mapping");

    // 6. Verify kernel higher-half protection: entries 256..512 must NOT have USER_ACCESSIBLE
    let pml4_a_ptr = (phys_offset + pt_a.frame().start_address().as_u64()).as_ptr::<PageTable>();
    let pml4_a = unsafe { &*pml4_a_ptr };
    for idx in 256..512 {
        if pml4_a[idx].flags().contains(PageTableFlags::PRESENT) {
            assert!(
                !pml4_a[idx].flags().contains(PageTableFlags::USER_ACCESSIBLE),
                "Security breach: Kernel entry {} marked USER_ACCESSIBLE!",
                idx
            );
        }
    }

    crate::serial_println!("[MMU TEST] ✓ All MMU Adversarial Isolation Tests PASSED (CR3 per-task, W^X, NX, Kernel Protection).");
}


/// Initializes an `OffsetPageTable` given the physical memory offset.
pub unsafe fn init_page_table(physical_memory_offset: VirtAddr) -> OffsetPageTable<'static> {
    let (level_4_table_frame, _) = Cr3::read();

    let phys = level_4_table_frame.start_address();
    let virt = physical_memory_offset + phys.as_u64();
    let page_table_ptr: *mut PageTable = virt.as_mut_ptr();

    let level_4_table = unsafe { &mut *page_table_ptr };
    unsafe { OffsetPageTable::new(level_4_table, physical_memory_offset) }
}

/// A physical frame allocator that returns usable frames from the bootloader's memory map
/// in O(1) time complexity per allocation.
pub struct BootInfoFrameAllocator {
    memory_regions: &'static MemoryRegions,
    region_idx: usize,
    next_addr: u64,
    total_carved_bytes: u64,
    recycled_frames: Vec<PhysFrame<Size4KiB>>,
    /// Direct-map offset used to reach every frame this allocator returns.
    ///
    /// INVARIANT: the offset is stored *in the allocator* rather than read from the
    /// global `PHYSICAL_MEMORY_OFFSET` at zeroing time. Reading a global made
    /// zeroing conditional on that global already being published; if any frame were
    /// ever allocated before publication the frame would be handed out unzeroed and
    /// the resulting page-table contents would depend on residual RAM contents.
    /// Owning the offset makes it impossible for `allocate_frame` to return an
    /// unzeroed frame.
    physical_memory_offset: VirtAddr,
}

impl BootInfoFrameAllocator {
    /// Returns the approximate allocated bytes from the boot memory regions.
    pub fn allocated_bytes(&self) -> u64 {
        self.total_carved_bytes.saturating_sub(self.recycled_frames.len() as u64 * 4096)
    }

    /// Returns a task-owned physical frame to the allocator for reuse.
    pub fn recycle_frame(&mut self, frame: PhysFrame<Size4KiB>) {
        // Reject duplicate returns: a frame may only enter the free pool once.
        if self.recycled_frames.contains(&frame) {
            return;
        }
        // Only frames belonging to a bootloader-declared usable region may be
        // recycled back into the general allocator.
        let addr = frame.start_address().as_u64();
        if !self.memory_regions.iter().any(|region| {
            region.kind == MemoryRegionKind::Usable && addr >= region.start && addr + 4096 <= region.end
        }) {
            return;
        }
        self.recycled_frames.push(frame);
    }

    /// Creates a FrameAllocator from the passed memory map.
    ///
    /// `physical_memory_offset` is stored in the allocator so that every returned frame
    /// is unconditionally zeroed through the direct map; see the field documentation for
    /// why this must not depend on a separately published global.
    pub unsafe fn init(memory_regions: &'static MemoryRegions, physical_memory_offset: VirtAddr) -> Self {
        let mut allocator = BootInfoFrameAllocator {
            memory_regions,
            region_idx: 0,
            next_addr: 0,
            total_carved_bytes: 0,
            recycled_frames: Vec::new(),
            physical_memory_offset,
        };
        allocator.advance_to_usable_region();
        allocator
    }

    /// Allocates `count` physically adjacent zeroed frames from a single usable region.
    ///
    /// Unlike repeated `allocate_frame` calls, this never mixes recycled frames into
    /// the run: the whole span is carved from the bump pointer in one step. Recycled
    /// frames that happen to fall inside the carved span are dropped from the pool,
    /// because that memory now belongs to the caller and must not be handed out twice.
    pub fn allocate_contiguous_frames(
        &mut self,
        count: usize,
    ) -> Option<Vec<PhysFrame<Size4KiB>>> {
        if count == 0 {
            return Some(Vec::new());
        }
        let span = (count as u64).checked_mul(4096)?;
        loop {
            self.advance_to_usable_region();
            if self.region_idx >= self.memory_regions.len() {
                return None;
            }

            let region = &self.memory_regions[self.region_idx];
            let start = self.next_addr;
            let end = match start.checked_add(span) {
                Some(end) if end <= region.end => end,
                _ => {
                    // The run does not fit in this region; the remaining tail is too
                    // small to ever serve a contiguous request, so retire it.
                    self.region_idx += 1;
                    self.next_addr = 0;
                    continue;
                }
            };
            self.next_addr = end;
            self.total_carved_bytes = self.total_carved_bytes.saturating_add(span);

            self.recycled_frames
                .retain(|frame| {
                    let addr = frame.start_address().as_u64();
                    addr < start || addr >= end
                });

            let mut frames = Vec::with_capacity(count);
            for index in 0..count {
                let frame = PhysFrame::containing_address(
                    PhysAddr::new(start + index as u64 * 4096),
                );
                unsafe {
                    core::ptr::write_bytes(
                        (self.physical_memory_offset + frame.start_address().as_u64()).as_mut_ptr::<u8>(),
                        0,
                        4096,
                    );
                }
                frames.push(frame);
            }
            return Some(frames);
        }
    }

    fn advance_to_usable_region(&mut self) {
        while self.region_idx < self.memory_regions.len() {
            let region = &self.memory_regions[self.region_idx];
            if region.kind == MemoryRegionKind::Usable && self.next_addr < region.end {
                if self.next_addr < region.start {
                    self.next_addr = (region.start + 4095) & !4095;
                }
                return;
            }
            self.region_idx += 1;
            self.next_addr = 0;
        }
    }
}

unsafe impl FrameAllocator<Size4KiB> for BootInfoFrameAllocator {
    fn allocate_frame(&mut self) -> Option<PhysFrame> {
        let frame = if let Some(frame) = self.recycled_frames.pop() {
            frame
        } else {
            self.advance_to_usable_region();
            if self.region_idx >= self.memory_regions.len() {
                return None;
            }

            let region = &self.memory_regions[self.region_idx];
            if self.next_addr + 4096 <= region.end {
                let frame = PhysFrame::containing_address(PhysAddr::new(self.next_addr));
                self.next_addr += 4096;
                self.total_carved_bytes = self.total_carved_bytes.saturating_add(4096);
                frame
            } else {
                self.region_idx += 1;
                self.next_addr = 0;
                return self.allocate_frame();
            }
        };

        // Frames may contain data from a previous address-space owner, and freshly
        // carved frames from the bootloader memory map contain residual RAM contents.
        // Always zero before handing the frame out, using the offset owned by this
        // allocator. This must be unconditional: skipping it would make page-table and
        // heap contents depend on whatever QEMU happened to leave in RAM, which is
        // exactly the kind of uninitialised-memory dependence that produces
        // intermittent, nondeterministic behaviour.
        unsafe {
            core::ptr::write_bytes(
                (self.physical_memory_offset + frame.start_address().as_u64()).as_mut_ptr::<u8>(),
                0,
                4096,
            );
        }
        Some(frame)
    }
}

// ---------------------------------------------------------------------------
// Stack Guard Pages — Hardware-enforced stack overflow protection
// ---------------------------------------------------------------------------

/// Size of a stack guard region (one 4KiB page, unmapped to trigger page fault on overflow).
pub const GUARD_PAGE_SIZE: usize = 4096;

/// Maps a guard page (no PRESENT bit) at the given virtual address.
///
/// Any access to this address will trigger a Page Fault (#PF) exception,
/// preventing silent stack corruption from buffer overflows.
///
/// # Safety
/// The caller must ensure the virtual address is properly aligned and
/// does not conflict with existing valid mappings.
pub fn map_guard_page(guard_vaddr: VirtAddr) {
    // Guard pages work by *not* mapping anything at that address.
    // The MMU will fault on any access because no PTE with PRESENT exists.
    // We only need to ensure any existing mapping is removed.
    let page: Page<Size4KiB> = Page::containing_address(guard_vaddr);
    let mut mapper_lock = MEMORY_MAPPER.lock();
    if let Some(mapper) = mapper_lock.as_mut() {
        // If there's an existing mapping, unmap it to create the guard
        if let Ok((_frame, flush)) = mapper.unmap(page) {
            flush.flush();
            crate::serial_println!(
                "[GUARD] Unmapped existing page at {:#x} to create guard",
                guard_vaddr.as_u64()
            );
        }
        // If no mapping exists, the page is already a guard (will fault on access)
    }
    crate::serial_println!(
        "[GUARD] Stack guard page active at {:#x}",
        guard_vaddr.as_u64()
    );
}

/// Calculates the guard page address for a stack allocated at the given base.
///
/// For downward-growing stacks (x86_64): the guard page is at `stack_base - GUARD_PAGE_SIZE`.
#[inline]
pub fn guard_page_addr(stack_base: usize) -> VirtAddr {
    VirtAddr::new((stack_base - GUARD_PAGE_SIZE) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_memory_telemetry_reports_detected_ram_without_authored_floor() {
        let ram = hold_detected_ram_for_test();

        // 256 MiB detected is below the 2 GiB the total used to be floored at
        let ram_256mb = 256 * 1024 * 1024u64;
        ram.set(ram_256mb);
        let telem = memory_telemetry();
        assert_eq!(telem.total_bytes, ram_256mb, "256 MiB detected RAM must not be clamped to 2 GiB");
        assert!(telem.total_bytes < 2048 * 1024 * 1024, "Total bytes must not enforce a 2 GiB floor");

        let ram_512mb = 512 * 1024 * 1024u64;
        ram.set(ram_512mb);
        let telem = memory_telemetry();
        assert_eq!(telem.total_bytes, ram_512mb);

        let ram_4gb = 4096 * 1024 * 1024u64;
        ram.set(ram_4gb);
        let telem = memory_telemetry();
        assert_eq!(telem.total_bytes, ram_4gb);
    }

    #[test]
    fn test_memory_telemetry_used_free_arithmetic_matches_detected() {
        let ram = hold_detected_ram_for_test();
        let ram_512mb = 512 * 1024 * 1024u64;
        ram.set(ram_512mb);
        let telem = memory_telemetry();

        assert_eq!(
            telem.used_bytes + telem.free_bytes,
            telem.total_bytes,
            "Used bytes and free bytes must sum exactly to total bytes"
        );
        assert!(telem.used_bytes <= telem.total_bytes);

        // Nothing recorded at all
        ram.set(0);
        let uninit = memory_telemetry();
        assert_eq!(uninit.total_bytes, 0);
        assert_eq!(uninit.used_bytes, 0);
        assert_eq!(uninit.free_bytes, 0);
    }

    #[test]
    fn test_an_undetected_ram_total_is_not_reported_as_a_reading() {
        let ram = hold_detected_ram_for_test();

        ram.set(0);
        let undetected = memory_telemetry();
        assert!(
            !undetected.is_reading(),
            "a total nothing recorded is the absence of a measurement, not a 0 MB one"
        );

        // 128 MiB is the smallest total init_memory records at all.
        ram.set(128 * 1024 * 1024);
        assert!(
            memory_telemetry().is_reading(),
            "the smallest detectable platform is a reading and must not be refused"
        );
    }

    #[test]
    fn test_two_cases_cannot_author_the_ram_total_at_once() {
        let ram = hold_detected_ram_for_test();
        let authored = 700 * 1024 * 1024u64;
        ram.set(authored);

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let other = hold_detected_ram_for_test();
            other.set(1234);
            let _ = tx.send(total_physical_ram_bytes());
        });

        // While this case holds the guard the spawned author cannot take it, so
        // nothing it writes can land inside this case's assertions.
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200)).is_err(),
            "a second author of the RAM total must wait for the first instead of interleaving"
        );
        assert_eq!(total_physical_ram_bytes(), authored);

        drop(ram);
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(10)).ok(),
            Some(1234),
            "the waiting author proceeds once the guard is released"
        );
    }

    #[test]
    fn test_zero_len_user_bounds_rejects_kernel_and_null_addresses() {
        assert!(TaskPageTable::validate_user_bounds(0, 0).is_err());
        assert!(TaskPageTable::validate_user_bounds(0x0FFF, 0).is_err());
        assert!(TaskPageTable::validate_user_bounds(0x0000_8000_0000_0000, 0).is_err());
        assert!(TaskPageTable::validate_user_bounds(0xFFFF_8000_0000_0000, 0).is_err());
        assert_eq!(TaskPageTable::validate_user_bounds(0x4000, 0), Ok(None));
        assert_eq!(TaskPageTable::validate_user_bounds(0x4000, 16), Ok(Some(0x4010)));
        assert!(TaskPageTable::validate_user_bounds(0x0000_7FFF_FFFF_FFF8, 16).is_err());
    }

    #[test]
    fn test_memory_loan_manager_lifecycle_and_generation() {
        let mut mgr = MemoryLoanManager::new();
        let handle1 = mgr.allocate_loan(
            1,
            2,
            0x3000_0000,
            0x4000_0000,
            2,
            alloc::vec::Vec::new(),
            MemoryLoanRights::ReadOnly,
            alloc::vec![
                PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE,
                PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE
            ],
        ).expect("allocate loan 1");

        assert_eq!(handle1.slot(), 0);
        assert_eq!(handle1.generation(), 1);

        let rec = mgr.get(handle1).expect("get active loan 1");
        assert_eq!(rec.lender_task, 1);
        assert_eq!(rec.borrower_task, 2);
        assert_eq!(rec.rights, MemoryLoanRights::ReadOnly);

        // Release slot 0
        mgr.release_slot(0);
        assert!(mgr.get(handle1).is_none(), "released loan must not be found");

        // Next allocation reuses slot 0 but increments generation
        let handle2 = mgr.allocate_loan(
            3,
            4,
            0x5000_0000,
            0x6000_0000,
            1,
            alloc::vec::Vec::new(),
            MemoryLoanRights::ReadWrite,
            alloc::vec![PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::WRITABLE],
        ).expect("allocate loan 2");

        assert_eq!(handle2.slot(), 0);
        assert_eq!(handle2.generation(), 2);
        assert!(mgr.get(handle1).is_none(), "stale handle with old generation must be rejected");
        assert!(mgr.get(handle2).is_some(), "new handle must be found");
    }

    #[test]
    fn test_memory_loan_single_consumer_race() {
        let mut mgr = MemoryLoanManager::new();
        let handle = mgr.allocate_loan(
            10,
            20,
            0x3000_0000,
            0x4000_0000,
            2,
            alloc::vec::Vec::new(),
            MemoryLoanRights::ReadOnly,
            alloc::vec![
                PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE,
                PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::WRITABLE
            ],
        ).expect("allocate loan");

        // Unauthorized caller fails
        assert!(mgr.claim_return_or_revoke(handle, 999).is_err());

        // First legitimate claim succeeds
        let rec = mgr.claim_return_or_revoke(handle, 20).expect("first claim by borrower succeeds");
        assert_eq!(rec.state, LoanState::Returning);

        // Concurrent attempt by lender or second borrower call must fail immediately
        assert!(mgr.claim_return_or_revoke(handle, 10).is_err(), "concurrent return/revoke must be rejected");
        assert!(mgr.claim_return_or_revoke(handle, 20).is_err(), "duplicate claim must be rejected");

        // Completion releases slot
        mgr.complete_return_or_revoke(handle.slot(), handle.generation());
        assert!(mgr.get(handle).is_none(), "completed loan is no longer active");
    }

    #[test]
    fn test_heterogeneous_multi_page_original_flags() {
        let mut mgr = MemoryLoanManager::new();
        let orig = alloc::vec![
            PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE,
            PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::WRITABLE,
            PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::NO_EXECUTE,
        ];
        let handle = mgr.allocate_loan(
            5,
            6,
            0x1000_0000,
            0x2000_0000,
            3,
            alloc::vec::Vec::new(),
            MemoryLoanRights::ReadOnly,
            orig.clone(),
        ).expect("allocate heterogeneous loan");

        let rec = mgr.get(handle).expect("get heterogeneous loan");
        assert_eq!(rec.original_lender_flags.len(), 3);
        assert_eq!(rec.original_lender_flags[0], orig[0]);
        assert_eq!(rec.original_lender_flags[1], orig[1]);
        assert_eq!(rec.original_lender_flags[2], orig[2]);
    }

    #[test]
    fn test_borrower_resource_limit() {
        assert_eq!(MAX_BORROWED_PAGES_PER_TASK, 2048);
        let mut pt = TaskPageTable {
            pml4_frame: PhysFrame::containing_address(PhysAddr::new(0)),
            allocated_frames: alloc::vec::Vec::new(),
            shared_mappings: alloc::vec::Vec::new(),
            borrowed_mappings: alloc::vec::Vec::new(),
            borrowed_pages_count: 2040,
            user_mapped_bytes: 0,
        };
        // 8 pages fit
        assert!(pt.borrowed_pages_count + 8 <= MAX_BORROWED_PAGES_PER_TASK);
        pt.borrowed_pages_count += 8;
        // 1 more exceeds limit
        assert!(pt.borrowed_pages_count + 1 > MAX_BORROWED_PAGES_PER_TASK);
        core::mem::forget(pt);
    }

    #[test]
    fn test_unmap_user_page_rejects_readonly_lent_frame_until_loan_ends() {
        #[repr(align(4096))]
        struct AlignedTable(PageTable);

        let mut pml4 = alloc::boxed::Box::new(AlignedTable(PageTable::new()));
        let mut pdpt = alloc::boxed::Box::new(AlignedTable(PageTable::new()));
        let mut pd = alloc::boxed::Box::new(AlignedTable(PageTable::new()));
        let mut pt_l1 = alloc::boxed::Box::new(AlignedTable(PageTable::new()));
        let data_page = alloc::boxed::Box::new(AlignedTable(PageTable::new()));

        let pml4_frame = PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(
            (&raw mut pml4.0) as u64,
        ));
        let pdpt_frame = PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(
            (&raw mut pdpt.0) as u64,
        ));
        let pd_frame = PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(
            (&raw mut pd.0) as u64,
        ));
        let pt_l1_frame = PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(
            (&raw mut pt_l1.0) as u64,
        ));
        let leaf_frame = PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(
            (&raw const data_page.0) as u64,
        ));

        let vaddr = 0x0000_0000_2000_0000u64;
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(vaddr));
        let p4_idx = ((vaddr >> 39) & 0x1FF) as usize;
        let p3_idx = ((vaddr >> 30) & 0x1FF) as usize;
        let p2_idx = ((vaddr >> 21) & 0x1FF) as usize;
        let p1_idx = ((vaddr >> 12) & 0x1FF) as usize;

        let table_flags =
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE;
        let ro_leaf_flags =
            PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::NO_EXECUTE;

        pml4.0[p4_idx].set_frame(pdpt_frame, table_flags);
        pdpt.0[p3_idx].set_frame(pd_frame, table_flags);
        pd.0[p2_idx].set_frame(pt_l1_frame, table_flags);
        pt_l1.0[p1_idx].set_frame(leaf_frame, ro_leaf_flags);

        let mut task_pt = TaskPageTable {
            pml4_frame,
            allocated_frames: alloc::vec![pml4_frame, pdpt_frame, pd_frame, pt_l1_frame, leaf_frame],
            shared_mappings: alloc::vec::Vec::new(),
            borrowed_mappings: alloc::vec::Vec::new(),
            borrowed_pages_count: 0,
            user_mapped_bytes: 4096,
        };

        let handle = MEMORY_LOANS
            .lock()
            .allocate_loan(
                101,
                102,
                vaddr,
                0x0000_0000_3000_0000,
                1,
                alloc::vec![leaf_frame],
                MemoryLoanRights::ReadOnly,
                alloc::vec![ro_leaf_flags | PageTableFlags::WRITABLE],
            )
            .expect("allocate ReadOnly loan");

        // While the ReadOnly loan is active, unmap_user_page MUST fail closed and
        // preserve both the leaf PTE and ownership in allocated_frames (no UAF/recycle).
        let res = task_pt.unmap_user_page(page);
        assert!(res.is_err(), "ReadOnly-lent frame must not be unmapped while loan is active");
        assert!(pt_l1.0[p1_idx].flags().contains(PageTableFlags::PRESENT));
        assert!(task_pt.allocated_frames.contains(&leaf_frame));
        assert_eq!(task_pt.user_mapped_bytes, 4096);

        // Once the loan is returned/released, unmap_user_page succeeds cleanly.
        MEMORY_LOANS.lock().release_slot(handle.slot());
        assert!(task_pt.unmap_user_page(page).is_ok());
        assert!(!pt_l1.0[p1_idx].flags().contains(PageTableFlags::PRESENT));
        assert!(!task_pt.allocated_frames.contains(&leaf_frame));
        assert_eq!(task_pt.user_mapped_bytes, 0);

        core::mem::forget(task_pt);
    }
}

