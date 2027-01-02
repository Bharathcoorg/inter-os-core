// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Ring 3 Userspace Task Execution & Hardware Privilege Switching
//!
//! Provides the mechanism to drop CPU privileges from Ring 0 to Ring 3 (User Mode)
//! using `iretq`, and handles hardware fast system calls (`syscall` / `sysretq`).
//!
//! Non-Negotiable Principle #2: Security is enforced by the kernel below user workloads.

use x86_64::structures::paging::{Page, PageTableFlags, Size4KiB};
use x86_64::VirtAddr;
use crate::capability::{Capability, CapabilityId, CapabilityTable, CapabilityType, Rights};
use crate::task::{SCHEDULER, TaskId};
use crate::serial_println;
use super::images::*;

pub const USER_STACK_SIZE: usize = 256 * 1024;
/// Where every user stack ends.
///
/// WHY 64 MiB and not the old 16 MiB: a user image's writable segment sits
/// immediately above its text, so the shell's fixed buffers grow upward from
/// 4 MiB. With the vector-text coverage cache sized for the hero type rung,
/// the launcher's segment now ends at 0x806b60 and video_player's at
/// 0x80d650. In addition, applications such as Gallery allocate static frame
/// buffers and thumbnail caches whose writable/BSS segments extend up to ~16 MiB
/// (0xfc694c), encroaching upon the 16 MiB stack guard. Raising the stack top
/// to 64 MiB (0x0400_0000) provides ample headroom for user images while staying
/// well within the userspace address limit.
pub const USER_STACK_TOP: usize = 0x0400_0000;
/// The fallback per-process address-space ceiling when RAM telemetry has not been reported.
///
/// WHY this is a fallback rather than a hard ceiling: 256 MiB was the authored limit before
/// dynamic scaling from physical RAM was implemented. When memory detection has completed,
/// `user_address_space_limit()` derives the actual limit from detected physical RAM via
/// `compute_dynamic_user_address_space_limit`.
pub const USER_ADDRESS_SPACE_LIMIT: usize = 256 * 1024 * 1024;

/// Computes the dynamic userspace address-space limit given detected physical RAM bytes.
///
/// # Arithmetic and Direction
/// - When `detected_ram_bytes == 0`: classified as "not reported" (detection has not run or
///   yielded no valid reading), never as "no memory". Falls back to `USER_ADDRESS_SPACE_LIMIT`
///   (256 MiB), because clamping to zero would refuse every process on a functioning guest.
/// - When `detected_ram_bytes > 0`: reserves 25% of RAM (at least 64 MiB) for the kernel,
///   page tables, frame allocator, and peer services, granting the remaining 75%
///   (`detected - reserve`) to userspace processes.
///   - On a 256 MiB guest: reserves 64 MiB, granting 192 MiB.
///   - On a 512 MiB guest: reserves 128 MiB, granting 384 MiB.
///   - On a 2 GiB guest: reserves 512 MiB, granting 1536 MiB.
///   - On a 4 GiB guest: reserves 1024 MiB, granting 3072 MiB.
///
/// A process requesting address space beyond this limit is refused by name with
/// `"userspace address-space limit exceeded"` in `load_user_elf_into_page_table` and
/// `"userspace address-space budget exceeded"` during process instantiation.
pub fn compute_dynamic_user_address_space_limit(detected_ram_bytes: u64) -> usize {
    if detected_ram_bytes == 0 {
        USER_ADDRESS_SPACE_LIMIT
    } else {
        let detected = detected_ram_bytes as usize;
        let reserve = (detected / 4).max(64 * 1024 * 1024);
        detected.saturating_sub(reserve)
    }
}

/// The address-space limit for a user process under the guest's detected physical RAM.
#[inline]
pub fn user_address_space_limit() -> usize {
    compute_dynamic_user_address_space_limit(crate::memory::total_physical_ram_bytes())
}

/// User Code Segment Selector with RPL = 3 (GDT Index 4: 0x20 | 3 = 0x23)
pub const USER_CS_SELECTOR: u64 = 0x23;

/// User Data Segment Selector with RPL = 3 (GDT Index 3: 0x18 | 3 = 0x1B)
pub const USER_SS_SELECTOR: u64 = 0x1B;

/// Drops CPU execution privilege from Ring 0 to Ring 3 via an `iretq` stack frame.
///
/// Hardware sets:
/// - CS <- 0x23 (User 64-bit Code, CPL = 3)
/// - SS <- 0x1B (User Data, CPL = 3)
/// - RSP <- user_stack_top
/// - RIP <- user_entry
/// - RFLAGS <- 0x202 (IF = 1, interrupts enabled in userspace)
#[inline(never)]
pub unsafe fn jump_to_ring3(user_entry: usize, user_stack_top: usize) -> ! {
    core::arch::asm!(
        // 1. Load User Data Segment into data segment registers
        "mov ds, ax",
        "mov es, ax",
        "mov fs, ax",
        "mov gs, ax",

        // 2. Build 64-bit iretq stack frame (pushed in reverse order):
        // [RSP + 32] = SS      (0x1B)
        // [RSP + 24] = RSP     (user_stack_top)
        // [RSP + 16] = RFLAGS  (0x202)
        // [RSP + 8]  = CS      (0x23)
        // [RSP + 0]  = RIP     (user_entry)
        "push {ss:r}",
        "push {rsp}",
        "push 0x202",
        "push {cs:r}",
        "push {rip}",

        // 3. Clear general purpose and SSE registers for security isolation (Principle #2)
        "xor rax, rax",
        "xor rbx, rbx",
        "xor rcx, rcx",
        "xor rdx, rdx",
        "xor rsi, rsi",
        "xor rdi, rdi",
        "xor rbp, rbp",
        "xor r8, r8",
        "xor r9, r9",
        "xor r10, r10",
        "xor r11, r11",
        "xor r12, r12",
        "xor r13, r13",
        "xor r14, r14",
        "xor r15, r15",
        "pxor xmm0, xmm0",
        "pxor xmm1, xmm1",
        "pxor xmm2, xmm2",
        "pxor xmm3, xmm3",
        "pxor xmm4, xmm4",
        "pxor xmm5, xmm5",
        "pxor xmm6, xmm6",
        "pxor xmm7, xmm7",
        "pxor xmm8, xmm8",
        "pxor xmm9, xmm9",
        "pxor xmm10, xmm10",
        "pxor xmm11, xmm11",
        "pxor xmm12, xmm12",
        "pxor xmm13, xmm13",
        "pxor xmm14, xmm14",
        "pxor xmm15, xmm15",
        "fninit",
        "ldmxcsr [rip + {mxcsr}]",

        // 4. Return from interrupt -> transitions CPU to Ring 3 (CPL = 3)
        "iretq",

        ss = in(reg) USER_SS_SELECTOR,
        rsp = in(reg) user_stack_top as u64,
        cs = in(reg) USER_CS_SELECTOR,
        rip = in(reg) user_entry as u64,
        mxcsr = sym crate::task::context::DEFAULT_MXCSR_WORD,
        in("ax") (USER_SS_SELECTOR as u16),
        options(noreturn)
    );
}

/// Loads and validates a 64-bit ELF binary directly into a dedicated TaskPageTable.
/// Enforces W^X (no segments both writable and executable), NX on non-code segments,
/// unmapped stack guard pages, and populates physical frames via kernel higher-half mapping
/// without polluting the global page table or touching current CR3.
pub fn load_user_elf_into_page_table(
    elf_data: &[u8],
    page_table: &mut crate::memory::TaskPageTable,
    stack_top_addr: usize,
) -> Result<(usize, usize), &'static str> {
    load_user_elf_with_budget(elf_data, page_table, stack_top_addr, user_address_space_limit() as u64)
}

/// Apply the caller's resource policy before populating the process page table.
/// The dynamic machine limit remains an upper bound on any supplied policy.
fn load_user_elf_with_budget(
    elf_data: &[u8],
    page_table: &mut crate::memory::TaskPageTable,
    stack_top_addr: usize,
    budget: u64,
) -> Result<(usize, usize), &'static str> {
    let budget = budget.min(user_address_space_limit() as u64);
    if elf_data.len() < 64 {
        return Err("ELF header too small");
    }

    // 1. Verify ELF magic: \x7f E L F
    if &elf_data[0..4] != b"\x7fELF" {
        return Err("Invalid ELF magic");
    }
    if elf_data[4] != 2 {
        return Err("Not a 64-bit ELF");
    }
    if elf_data[5] != 1 {
        return Err("Not little-endian");
    }
    if elf_data[6] != 1
        || u32::from_le_bytes(elf_data[20..24].try_into().unwrap()) != 1
        || u16::from_le_bytes(elf_data[52..54].try_into().unwrap()) != 64
    {
        return Err("Unsupported ELF version or header size");
    }

    // Verify machine architecture (0x3E = x86_64)
    let e_machine = u16::from_le_bytes(elf_data[18..20].try_into().unwrap());
    if e_machine != 0x3E {
        return Err("ELF machine is not x86_64");
    }

    // This loader intentionally implements a fixed-address static ELF ABI.
    // ET_DYN requires load-bias/relocation processing, which is not part of this
    // loader contract; accepting it would execute relocation-bearing images with
    // unrelocated addresses.
    let e_type = u16::from_le_bytes(elf_data[16..18].try_into().unwrap());
    if e_type != 2 {
        return Err("ELF must be ET_EXEC; dynamic/shared objects are unsupported");
    }

    // 2. Extract entry point and program header table offset
    let e_entry = u64::from_le_bytes(elf_data[24..32].try_into().unwrap()) as usize;
    let e_phoff = u64::from_le_bytes(elf_data[32..40].try_into().unwrap()) as usize;
    let e_phentsize = u16::from_le_bytes(elf_data[54..56].try_into().unwrap()) as usize;
    let e_phnum = u16::from_le_bytes(elf_data[56..58].try_into().unwrap()) as usize;

    // ELF64 program headers are exactly 56 bytes in this static loader ABI.
    if e_phentsize != 56 || e_phnum == 0 {
        return Err("Invalid program header table size or count");
    }

    let ph_table_end = e_phoff
        .checked_add((e_phnum as usize).checked_mul(e_phentsize).ok_or("PH table size overflow")?)
        .ok_or("PH table offset overflow")?;
    if ph_table_end > elf_data.len() {
        return Err("Program header table extends past binary length");
    }

    let phys_offset = crate::memory::phys_mem_offset();
    let mut entry_in_executable_segment = false;
    if e_entry < 0x1000 || e_entry >= 0x0000_8000_0000_0000 {
        return Err("ELF entry point is outside the canonical user range");
    }
    let mut mapped_address_space = 0usize;
    let mut load_ranges: alloc::vec::Vec<(usize, usize, bool, bool)> = alloc::vec::Vec::new();

    // The user stack has a fixed address in the current ABI. Reject ELF load
    // segments that overlap the stack or its unmapped guard page, and reject
    // overlapping PT_LOAD ranges so one segment cannot silently replace another
    // segment's permissions/frame mapping.
    if stack_top_addr > 0x0000_8000_0000_0000
        || stack_top_addr < USER_STACK_SIZE + 4096
        || stack_top_addr & 4095 != 0
    {
        return Err("Invalid user stack address");
    }
    let stack_bottom_addr = stack_top_addr.checked_sub(USER_STACK_SIZE).ok_or("Stack address underflow")?;
    let stack_guard_start = stack_bottom_addr.checked_sub(4096).ok_or("Stack guard address underflow")?;
    let stack_guard_end = stack_top_addr;
    preflight_load_segments(elf_data, e_phoff, e_phnum, e_entry as u64,
        0x0000_8000_0000_0000, stack_guard_start as u64, stack_guard_end as u64,
        USER_STACK_SIZE as u64, budget)?;

    // 3. Process each program header
    for i in 0..e_phnum {
        let ph_start = e_phoff + i * e_phentsize;
        let p_type = u32::from_le_bytes(elf_data[ph_start..ph_start + 4].try_into().unwrap());

        // Reject dynamic interpreters (static microkernel binaries only)
        if p_type == 3 {
            return Err("PT_INTERP dynamic linkers rejected in static microkernel architecture");
        }

        if p_type != 1 {
            // Only PT_LOAD segments are mapped into memory
            continue;
        }

        let p_flags = u32::from_le_bytes(elf_data[ph_start + 4..ph_start + 8].try_into().unwrap());
        let p_offset = u64::from_le_bytes(elf_data[ph_start + 8..ph_start + 16].try_into().unwrap()) as usize;
        let p_vaddr = u64::from_le_bytes(elf_data[ph_start + 16..ph_start + 24].try_into().unwrap()) as usize;
        let p_filesz = u64::from_le_bytes(elf_data[ph_start + 32..ph_start + 40].try_into().unwrap()) as usize;
        let p_memsz = u64::from_le_bytes(elf_data[ph_start + 40..ph_start + 48].try_into().unwrap()) as usize;
        let p_align = u64::from_le_bytes(elf_data[ph_start + 48..ph_start + 56].try_into().unwrap());

        if p_memsz == 0 {
            continue;
        }

        // Bounds checks
        if p_offset.checked_add(p_filesz).ok_or("Segment file size overflow")? > elf_data.len() {
            return Err("Segment file size exceeds ELF binary length");
        }
        if p_filesz > p_memsz {
            return Err("Segment file size exceeds memory size");
        }
        if p_vaddr < 0x1000 {
            return Err("ELF segment overlaps the reserved null page");
        }
        if p_align != 0 && (p_align & (p_align - 1)) != 0 {
            return Err("ELF segment alignment is not a power of two");
        }
        if p_align > 1 && (p_vaddr as u64) % p_align != (p_offset as u64) % p_align {
            return Err("ELF segment virtual/file alignment mismatch");
        }
        let seg_end_vaddr = p_vaddr.checked_add(p_memsz).ok_or("Segment memory range overflow")?;
        if p_vaddr >= seg_end_vaddr || seg_end_vaddr > 0x0000_8000_0000_0000 {
            return Err("Invalid or non-canonical user segment range");
        }
        if p_vaddr < stack_guard_end && seg_end_vaddr > stack_guard_start {
            return Err("ELF segment overlaps user stack or stack guard region");
        }
        let is_exec = (p_flags & 0x1) != 0;
        let is_write = (p_flags & 0x2) != 0;
        if load_ranges.iter().any(|(start, end, old_exec, old_write)| {
            p_vaddr < *end && seg_end_vaddr > *start
                && (*old_exec != is_exec || *old_write != is_write)
        }) {
            return Err("Overlapping ELF load segments request conflicting permissions");
        }
        if load_ranges.iter().any(|(start, end, _, _)| p_vaddr < *end && seg_end_vaddr > *start) {
            return Err("Overlapping ELF load segments are not supported");
        }
        load_ranges.push((p_vaddr, seg_end_vaddr, is_exec, is_write));
        mapped_address_space = mapped_address_space
            .checked_add(((seg_end_vaddr + 4095) & !4095) - (p_vaddr & !4095))
            .ok_or("userspace address-space size overflow")?;
        let addr_space_limit = budget;
        if mapped_address_space.checked_add(USER_STACK_SIZE).ok_or("userspace address-space size overflow")? as u64 > addr_space_limit {
            crate::serial_println!(
                "[ELF] userspace address-space limit exceeded: requested {} bytes > limit {} bytes",
                mapped_address_space.saturating_add(USER_STACK_SIZE),
                addr_space_limit
            );
            return Err("userspace address-space limit exceeded");
        }

        // W^X Enforcement: Segment cannot be both executable and writable!
        if is_exec && is_write {
            return Err("W^X security violation: ELF segment requests both write and execute permissions");
        }

        if is_exec && e_entry >= p_vaddr && e_entry < seg_end_vaddr {
            entry_in_executable_segment = true;
        }

        // Configure page table flags based on ELF permissions
        let mut page_flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
        if is_write {
            page_flags |= PageTableFlags::WRITABLE;
        }
        if !is_exec {
            page_flags |= PageTableFlags::NO_EXECUTE;
        }

        // Map pages into this process's page table and populate physical frames
        let start_page = Page::<Size4KiB>::containing_address(VirtAddr::new(p_vaddr as u64));
        let end_page = Page::<Size4KiB>::containing_address(VirtAddr::new((seg_end_vaddr - 1) as u64));

        for page in Page::range_inclusive(start_page, end_page) {
            let frame = crate::memory::allocate_frame().ok_or("Out of physical memory frames for user segment")?;
            if let Err(error) = page_table.map_user_page(page, frame, page_flags) {
                // map_user_page does not consume the leaf frame on failure.
                crate::memory::recycle_frame(frame);
                return Err(error);
            }

            // Zero entire physical frame via kernel physical memory offset
            let virt_frame = phys_offset + frame.start_address().as_u64();
            unsafe {
                core::ptr::write_bytes(virt_frame.as_mut_ptr::<u8>(), 0, 4096);
            }

            // Copy file data if this page intersects [p_vaddr, p_vaddr + p_filesz)
            let page_start_vaddr = page.start_address().as_u64() as usize;
            let page_end_vaddr = page_start_vaddr + 4096;

            let file_data_end_vaddr = p_vaddr + p_filesz;
            let overlap_start = core::cmp::max(page_start_vaddr, p_vaddr);
            let overlap_end = core::cmp::min(page_end_vaddr, file_data_end_vaddr);

            if overlap_start < overlap_end {
                let in_page_offset = overlap_start - page_start_vaddr;
                let in_file_offset = p_offset + (overlap_start - p_vaddr);
                let copy_len = overlap_end - overlap_start;

                let src = &elf_data[in_file_offset..in_file_offset + copy_len];
                let dest = (virt_frame.as_u64() + in_page_offset as u64) as *mut u8;
                unsafe {
                    core::ptr::copy_nonoverlapping(src.as_ptr(), dest, copy_len);
                }
            }
        }
    }

    if !entry_in_executable_segment {
        return Err("ELF entry point is not located within an executable segment");
    }

    // 4. Allocate 16 KiB dedicated user stack with NX, and leave guard page unmapped
    let stack_bottom = VirtAddr::new((stack_top_addr - USER_STACK_SIZE) as u64);
    let stack_top_vaddr = VirtAddr::new(stack_top_addr as u64);

    let start_stack_page = Page::<Size4KiB>::containing_address(stack_bottom);
    let end_stack_page = Page::<Size4KiB>::containing_address(stack_top_vaddr - 1u64);

    // Stack is strictly Writable + User + NX (W^X strictly enforced)
    let stack_flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::NO_EXECUTE;

    for page in Page::range_inclusive(start_stack_page, end_stack_page) {
        let frame = crate::memory::allocate_frame().ok_or("Out of memory for user stack")?;
        if let Err(error) = page_table.map_user_page(page, frame, stack_flags) {
            crate::memory::recycle_frame(frame);
            return Err(error);
        }

        let virt_frame = phys_offset + frame.start_address().as_u64();
        unsafe {
            core::ptr::write_bytes(virt_frame.as_mut_ptr::<u8>(), 0, 4096);
        }
    }

    // Stack guard page: [stack_bottom - 4096, stack_bottom) remains UNMAPPED!
    // Any stack underflow immediately raises a hardware Page Fault.

    // AMD64 System V ABI alignment (RSP % 16 == 8 on function entry)
    let user_stack_top = stack_top_addr - 8;
    Ok((e_entry, user_stack_top))
}

/// Maps a distinct guarded stack for a thread in an existing userspace address space.
pub fn map_user_thread_stack(
    page_table: &mut crate::memory::TaskPageTable,
    task_id: TaskId,
) -> Result<usize, &'static str> {
    let stride = 1024 * 1024usize;
    let base = 0x0000_7000_0000_0000usize;
    let offset = (task_id.0 as usize).checked_mul(stride).ok_or("thread stack address overflow")?;
    let top = base.checked_sub(offset).ok_or("thread stack address underflow")?;
    if top <= USER_STACK_SIZE + 4096 || top >= 0x0000_8000_0000_0000 {
        return Err("thread stack outside user range");
    }

    let bottom = top - USER_STACK_SIZE;
    let guard = VirtAddr::new((bottom - 4096) as u64);
    if page_table.translate(guard).is_some() {
        return Err("thread stack guard page already mapped");
    }
    let start = Page::<Size4KiB>::containing_address(VirtAddr::new(bottom as u64));
    let end = Page::<Size4KiB>::containing_address(VirtAddr::new((top - 1) as u64));
    // Check the entire range before allocating frames.
    if Page::range_inclusive(start, end).any(|page| page_table.translate(page.start_address()).is_some()) {
        return Err("thread stack virtual range already mapped");
    }
    let flags = PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::NO_EXECUTE;
    let mut mapped = alloc::vec::Vec::new();

    for page in Page::range_inclusive(start, end) {
        if page_table.translate(page.start_address()).is_some() {
            for mapped_page in mapped.drain(..) {
                let _ = page_table.unmap_user_page(mapped_page);
            }
            return Err("thread stack virtual range already mapped");
        }

        let frame = match crate::memory::allocate_frame() {
            Some(frame) => frame,
            None => {
                for mapped_page in mapped.drain(..) {
                    let _ = page_table.unmap_user_page(mapped_page);
                }
                return Err("out of memory for thread stack");
            }
        };

        if let Err(error) = page_table.map_user_page(page, frame, flags) {
            crate::memory::recycle_frame(frame);
            for mapped_page in mapped.drain(..) {
                let _ = page_table.unmap_user_page(mapped_page);
            }
            return Err(error);
        }

        let virt = crate::memory::phys_mem_offset() + frame.start_address().as_u64();
        unsafe { core::ptr::write_bytes(virt.as_mut_ptr::<u8>(), 0, 4096); }
        mapped.push(page);
    }

    Ok(top - 8)
}

/// Unmaps every page owned by a userspace thread stack.
///
/// Rollback attempts the complete deterministic stack range even if one mapping
/// is already missing or corrupted. The first unexpected error is returned
/// after all pages have been attempted.
pub fn unmap_user_thread_stack(
    page_table: &mut crate::memory::TaskPageTable,
    task_id: TaskId,
) -> Result<(), &'static str> {
    let stride = 1024 * 1024usize;
    let base = 0x0000_7000_0000_0000usize;
    let offset = (task_id.0 as usize).checked_mul(stride).ok_or("thread stack address overflow")?;
    let top = base.checked_sub(offset).ok_or("thread stack address underflow")?;
    if top <= USER_STACK_SIZE + 4096 || top >= 0x0000_8000_0000_0000 {
        return Err("thread stack outside user range");
    }

    let bottom = top - USER_STACK_SIZE;
    let start = Page::<Size4KiB>::containing_address(VirtAddr::new(bottom as u64));
    let end = Page::<Size4KiB>::containing_address(VirtAddr::new((top - 1) as u64));
    let mut first_error = None;

    for page in Page::range_inclusive(start, end) {
        match page_table.unmap_user_page(page) {
            Ok(()) | Err("userspace page is not mapped") => {}
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }

    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Universal entry point for userspace processes launched in Ring 3.
pub extern "C" fn user_process_entry() -> ! {
    let (user_entry, user_stack_top) = {
        let sched = SCHEDULER.lock();
        let task = sched.current_task().expect("No current task in user_process_entry");
        (task.user_entry, task.user_stack_top)
    };

    serial_println!("[PROCESS ENTRY] Dropping CPU privilege level to Ring 3 (User Mode)...");
    serial_println!("                Entry RIP: {:#010X}", user_entry);
    serial_println!("                User RSP:  {:#010X}", user_stack_top);

    unsafe {
        jump_to_ring3(user_entry, user_stack_top);
    }
}

/// Drops CPU execution privilege from Ring 0 to Ring 3 for a newly spawned thread,
/// setting the thread entry point, user stack top, TLS base (via MSR FS_BASE), and entry argument in RDI.
#[inline(never)]
pub unsafe fn jump_to_ring3_thread(
    user_entry: usize,
    user_stack_top: usize,
    tls_base: u64,
    user_arg: u64,
) -> ! {
    if tls_base != 0 {
        crate::syscall::entry::wrmsr(crate::syscall::entry::msr::IA32_FS_BASE, tls_base);
    }

    core::arch::asm!(
        "mov ds, ax",
        "mov es, ax",
        "mov fs, ax",
        "mov gs, ax",

        "push {ss:r}",
        "push {rsp}",
        "push 0x202",
        "push {cs:r}",
        "push {rip}",

        "xor rax, rax",
        "xor rbx, rbx",
        "xor rcx, rcx",
        "xor rdx, rdx",
        "xor rsi, rsi",
        "mov rdi, {arg}",
        "xor rbp, rbp",
        "xor r8, r8",
        "xor r9, r9",
        "xor r10, r10",
        "xor r11, r11",
        "xor r12, r12",
        "xor r13, r13",
        "xor r14, r14",
        "xor r15, r15",
        "pxor xmm0, xmm0",
        "pxor xmm1, xmm1",
        "pxor xmm2, xmm2",
        "pxor xmm3, xmm3",
        "pxor xmm4, xmm4",
        "pxor xmm5, xmm5",
        "pxor xmm6, xmm6",
        "pxor xmm7, xmm7",
        "pxor xmm8, xmm8",
        "pxor xmm9, xmm9",
        "pxor xmm10, xmm10",
        "pxor xmm11, xmm11",
        "pxor xmm12, xmm12",
        "pxor xmm13, xmm13",
        "pxor xmm14, xmm14",
        "pxor xmm15, xmm15",
        "fninit",
        "ldmxcsr [rip + {mxcsr}]",

        "iretq",

        ss = in(reg) USER_SS_SELECTOR,
        rsp = in(reg) user_stack_top as u64,
        cs = in(reg) USER_CS_SELECTOR,
        rip = in(reg) user_entry as u64,
        arg = in(reg) user_arg,
        mxcsr = sym crate::task::context::DEFAULT_MXCSR_WORD,
        in("ax") (USER_SS_SELECTOR as u16),
        options(noreturn)
    );
}

/// Universal entry point for userspace threads launched in Ring 3.
pub extern "C" fn user_thread_entry() -> ! {
    let (user_entry, user_stack_top, tls_base, user_arg) = {
        let sched = SCHEDULER.lock();
        let task = sched.current_task().expect("No current task in user_thread_entry");
        (task.user_entry, task.user_stack_top, task.tls_base, task.user_arg)
    };

    serial_println!("[THREAD ENTRY] Dropping CPU privilege level to Ring 3 (User Mode)...");
    serial_println!("               Entry RIP: {:#010X}", user_entry);
    serial_println!("               User RSP:  {:#010X}", user_stack_top);
    serial_println!("               TLS Base:  {:#010X}", tls_base);

    unsafe {
        jump_to_ring3_thread(user_entry, user_stack_top, tls_base, user_arg);
    }
}

/// Creates a new isolated userspace process with its own PML4 address space,
/// loads its ELF binary, configures its capabilities, and registers it in the scheduler.
pub fn spawn_user_process(
    name: &'static str,
    elf_data: &[u8],
    caps: CapabilityTable,
    priority: u8,
) -> Result<TaskId, &'static str> {
    let parent_id = SCHEDULER.lock().current_task_id().unwrap_or(TaskId(0));
    spawn_user_process_with_parent(name, elf_data, caps, priority, parent_id)
}

/// Creates an isolated userspace process with an explicit parent identity.
///
/// Keeping parent assignment inside task creation makes the process table and
/// scheduler agree on ownership; callers no longer need to mutate a TCB after
/// it has already been registered as a process.
pub fn spawn_user_process_with_parent(
    name: &'static str,
    elf_data: &[u8],
    caps: CapabilityTable,
    priority: u8,
    parent_id: TaskId,
) -> Result<TaskId, &'static str> {
    spawn_user_process_with_limits(
        name,
        elf_data,
        caps,
        priority,
        parent_id,
        crate::task::process::ResourceLimits::default(),
    )
}

/// Creates a userspace process with an explicit resource budget. The budget is
/// enforced before scheduler registration so oversized images cannot transiently
/// enter the process table under a looser default policy.
pub fn spawn_user_process_with_limits(
    name: &'static str,
    elf_data: &[u8],
    caps: CapabilityTable,
    priority: u8,
    parent_id: TaskId,
    limits: crate::task::process::ResourceLimits,
) -> Result<TaskId, &'static str> {
    // An installed application is sandboxed and must own a user identity. This
    // covers every first-party built-in (matched by process name), every
    // `org.interos.*` package, and any reverse-DNS package name a verified
    // third-party `.rapp` carries -- not only the first-party subset. Kernel
    // system services have non-dotted names and are deliberately not applications.
    let application = crate::package::first_party_package_by_process_name(name).is_some()
        || name.starts_with("org.interos.")
        || is_package_like_name(name);
    spawn_user_process_inner(name, elf_data, caps, priority, parent_id, limits, application)
}

/// Whether `name` is a reverse-DNS shaped package identifier that is safe to use
/// as a single path component. Mirrors the filesystem's package-identity
/// heuristic so the spawn boundary and the VFS agree on what an application is.
fn is_package_like_name(name: &str) -> bool {
    name.contains('.') && !name.contains('/') && !name.contains('\\') && !name.contains("..")
}

/// Single spawn funnel. `application` marks the process as a per-app VFS sandbox
/// subject and binds the active user identity; verified packages pass `true`
/// regardless of package-id shape so a forged or non-dotted id can never fall
/// open to the whole filesystem.
fn spawn_user_process_inner(
    name: &'static str,
    elf_data: &[u8],
    caps: CapabilityTable,
    priority: u8,
    parent_id: TaskId,
    limits: crate::task::process::ResourceLimits,
    application: bool,
) -> Result<TaskId, &'static str> {
    // WHY re-key here, at the single funnel every spawner passes through: app
    // capability tables are built from hardcoded constants (CapabilityId(2601),
    // CapabilityId(1701), ... -- 101 of them across 12 spawn functions), and
    // `revoke_all` publishes those exact ids into the kernel-wide revocation set on
    // task exit without ever evicting them. A relaunch therefore created a table
    // whose every slot was already revoked: the app was born with no authorizable
    // capability, `surface_create` was refused, and it rendered nothing. Re-keying
    // once here restores the invariant that an identity is minted at most once per
    // boot, and covers every present and future spawner at the same time.
    let mut caps = caps;
    caps.rekey_all();

    let mut pt = crate::memory::TaskPageTable::create_user_page_table()?;
    let stack_top = USER_STACK_TOP;
    let (user_entry, user_stack_top) = load_user_elf_with_budget(
        elf_data, &mut pt, stack_top, limits.max_address_space_bytes,
    )?;
    let address_space_bytes = pt.user_mapped_bytes();
    if address_space_bytes as u64 > limits.max_address_space_bytes {
        return Err("userspace address-space budget exceeded");
    }

    // Heap-bounded fallible TCB creation: stack exhaustion refuses the spawn
    // through the existing error path (the page table drops with this frame)
    // instead of aborting through the OOM path.
    let mut tcb = crate::task::TaskControlBlock::new(name, user_process_entry, caps, priority)
        .ok_or("kernel stack allocation failed")?;
    tcb.cr3_frame = Some(pt.frame());
    tcb.page_table = Some(alloc::sync::Arc::new(spin::Mutex::new(pt)));
    tcb.user_entry = user_entry;
    tcb.user_stack_top = user_stack_top;
    tcb.parent_id = parent_id;

    let code_digest = crate::crypto::Sha256::digest(elf_data);
    let (package_id, is_system) = if let Some(pkg) = crate::package::first_party_package_by_process_name(name) {
        (pkg.package_id, pkg.is_system)
    } else if let Some(pkg) = crate::package::first_party_package(name) {
        (pkg.package_id, pkg.is_system)
    } else {
        (name, false)
    };
    tcb.security_identity = Some(crate::task::SecurityIdentity {
        package_id,
        code_digest,
        is_system,
    });

    let _id = tcb.id;
    let spawned = SCHEDULER.lock().spawn_task(tcb);
    if spawned == TaskId(0) {
        return Err("process registration failed");
    }
    let process = match crate::task::process::process_for_task(spawned) {
        Some(process) => process,
        None => {
            let mut scheduler = SCHEDULER.lock();
            let _ = scheduler.terminate_task(spawned, -1);
            let _ = scheduler.reap_child(parent_id, spawned);
            return Err("process identity missing after spawn");
        }
    };
    if let Err(error) = crate::task::process::set_address_space_usage(process, address_space_bytes) {
        let mut scheduler = SCHEDULER.lock();
        let _ = scheduler.terminate_task(spawned, -1);
        let _ = scheduler.reap_child(parent_id, spawned);
        return Err(error);
    }

    if application {
        // Mark the process as a sandbox subject before binding its identity, so
        // a task whose user identity cannot be established is refused by the
        // filesystem (fail closed) rather than granted the whole VFS.
        let _ = crate::task::process::mark_application_for_task(spawned);
        let user_id = crate::user::USER_MANAGER.lock().active_user().0;
        if user_id == crate::user::UserId::SYSTEM.0
            || crate::task::process::bind_user_for_task(spawned, user_id).is_err()
        {
            let mut scheduler = SCHEDULER.lock();
            let _ = scheduler.terminate_task(spawned, -1);
            let _ = scheduler.reap_child(parent_id, spawned);
            return Err("application user identity unavailable");
        }
    }

    Ok(spawned)
}

/// Loads a 64-bit ELF binary into a new page table with the default stack top.
pub fn load_user_elf(elf_data: &[u8]) -> Result<(usize, usize), &'static str> {
    let mut pt = crate::memory::TaskPageTable::create_user_page_table()?;
    load_user_elf_into_page_table(elf_data, &mut pt, USER_STACK_TOP)
}

/// Maps canonical RAPP v2 capability identifiers into kernel capabilities.
pub(crate) fn capabilities_from_rapp(ids: &[u16], ipc_target: u64) -> Result<CapabilityTable, &'static str> {
    capabilities_from_rapp_with_trust(ids, ipc_target, false)
}

/// Checked conversion of a manifest capability id that names a sensitive
/// resource into the consent-space capability shape for that resource.
///
/// WHY the shape is read from `SensitivePermission` and not hand-copied: the
/// grant boundary and the consent broker must name the exact same scoped
/// resource, or a manifest could mint authority the consent system would never
/// grant. Camera/microphone/location shapes do not depend on the task, so
/// `TaskId(0)` is used only to read the shape; the identity is the manifest slot
/// handle assigned by the caller (and re-keyed at spawn).
fn sensitive_manifest_shape(id: u16) -> (CapabilityType, Rights, u64) {
    use crate::capability::permission::SensitivePermission;
    let permission = match id {
        4 => SensitivePermission::CameraCapture,
        7 => SensitivePermission::Microphone,
        8 => SensitivePermission::Location,
        _ => unreachable!("sensitive_manifest_shape is only called for ids 4/7/8"),
    };
    let shape = permission.to_capability(TaskId(0));
    (shape.cap_type, shape.rights, shape.object_id)
}

pub(crate) fn capabilities_from_rapp_with_trust(
    ids: &[u16],
    ipc_target: u64,
    is_system_authority: bool,
) -> Result<CapabilityTable, &'static str> {
    let mut caps = CapabilityTable::new(ids.len().max(1));
    for (slot, id) in ids.iter().copied().enumerate() {
        if crate::package::rapp::requires_platform_publisher(id) && !is_system_authority {
            return Err("RAPP capability requires system platform trust authority");
        }
        let (cap_type, rights, object_id) = match id {
            1 => (CapabilityType::SerialOutput, Rights::WRITE, 0),
            2 => (CapabilityType::FrameBufferDirect, Rights::WRITE, 0),
            3 => (CapabilityType::TimerTickRead, Rights::READ, 0),
            // RAPP v2 ids 4/7/8 are the camera/microphone/location declarations
            // the SDKs emit. In the kernel raw type space those same numbers are
            // unscoped HardwarePortIo, ProcessSpawn and ProcessKill, so mapping
            // them straight through handed a manifest whole-bus port I/O and
            // process spawn/kill authority. Convert them through the consent
            // permission space instead: a manifest can only ever name the scoped
            // consent shape for the resource -- never unscoped port I/O, never
            // process spawn or kill. Without system platform trust they are
            // refused outright: camera, microphone and location are consent gated
            // at runtime, never granted ambiently from a manifest.
            4 | 7 | 8 => {
                if !is_system_authority {
                    return Err("RAPP camera/microphone/location (4/7/8) are consent-gated; a manifest cannot grant them without system platform trust");
                }
                sensitive_manifest_shape(id)
            }
            5 => (CapabilityType::IpcSend, Rights::WRITE, ipc_target),
            6 => (CapabilityType::IpcReceive, Rights::READ, ipc_target),
            9 => (CapabilityType::FileSystemRead, Rights::READ, 0),
            10 => (CapabilityType::FileSystemWrite, Rights::WRITE, 0),
            // Raw-block access is read-only for every manifest. The kernel's
            // artifact lifecycle protects published model bytes by refusing
            // ordinary filesystem mutation; a manifest-held raw write right
            // would be a second route around that boundary.
            11 => (CapabilityType::StorageRawBlock, Rights::READ, 0),
            12 => (CapabilityType::NetworkSocket, Rights::WRITE, 0),
            13 => (CapabilityType::NetworkSend, Rights::WRITE, 0),
            14 => (CapabilityType::NetworkReceive, Rights::READ, 0),
            15 => (CapabilityType::ShmProducer, Rights::WRITE, 0),
            16 => (CapabilityType::ShmConsumer, Rights::READ, 0),
            17 => (CapabilityType::EventPoll, Rights::READ | Rights::INVOKE, 0),
            18 => (CapabilityType::SystemControl, Rights::INVOKE, 0),
            19 => (CapabilityType::SystemControl, Rights::INVOKE, crate::services::SERVICE_POWER_CONTROL_OBJECT),
            20 => (CapabilityType::SystemControl, Rights::INVOKE, crate::services::SERVICE_TELEPHONY_CONTROL_OBJECT),
            21 => (CapabilityType::SystemControl, Rights::INVOKE, crate::services::SERVICE_AUDIO_CONTROL_OBJECT),
            22 => (CapabilityType::SystemControl, Rights::INVOKE, crate::services::SERVICE_CAMERA_CONTROL_OBJECT),
            23 => (CapabilityType::SystemControl, Rights::INVOKE, crate::services::SERVICE_SENSOR_CONTROL_OBJECT),
            24 => (CapabilityType::RealtimeClockRead, Rights::READ, 0),
            25 => (CapabilityType::ContentIndexRead, Rights::READ, 0),
            26 => (CapabilityType::ContentIntentDispatch, Rights::INVOKE, 0),
            27 => (CapabilityType::SurfaceCapture, Rights::READ, 0),
            // 28 is the explicit PCM-output grant: it authorises open, write
            // and close of the kernel's single AC'97 stream and a read-only
            // status query. It is deliberately separate from 21 (the
            // SystemControl grant bound to the audio-control object), so a
            // media player can emit PCM without acquiring power or telephony
            // authority.
            28 => (CapabilityType::AudioStream, Rights::READ | Rights::WRITE, 0),
            // 29 is the anonymous memory mapping and userspace heap capability ("memory.heap").
            29 => (CapabilityType::MemoryHeap, Rights::READ | Rights::WRITE, 0),
            // 30 is the thread spawning and thread-local storage capability ("process.threads").
            30 => (CapabilityType::ProcessThreads, Rights::INVOKE, 0),
            // 31..=32 and 40..=42 are the extension that names the kernel's
            // own capability types. WHY an extension at all: the kernel
            // already enforces every one of these authorities
            // (`CapabilityType::from_raw` accepts them), but a signed manifest
            // had no way to name them, so the only way for a package to hold
            // one was for the kernel to mint it at spawn time. The extension
            // gives the container the name and keeps the enforcement where it
            // already was: these are the same types, the same rights and the
            // same object scopes the enforcing syscall checks, not a second
            // and weaker authority.
            //
            // WHY the ladder has holes here: ids 33..=39 and 43 are minted by
            // the kernel for audited built-in clients or are consent-gated at
            // runtime, so a manifest may not declare them at all and there is
            // no arm for them here. A manifest is never a second route around
            // a person's consent.
            //
            // 31 is the on-device inference service ("ai.inference"); the
            // inference syscall authorises INVOKE and READ against it.
            31 => (CapabilityType::InferenceService, Rights::READ | Rights::INVOKE, 0),
            // 32 is the system semantic search service ("search.service");
            // the search syscall authorises READ and INVOKE against it.
            32 => (CapabilityType::SearchService, Rights::READ | Rights::INVOKE, 0),
            // 40 is the AI model resource namespace ("ai.resource_discovery"):
            // the right to look a model up and to ask the device to load or
            // unload one.
            40 => (CapabilityType::AiResourceDiscovery, Rights::READ | Rights::INVOKE, 0),
            // 41 is the package registry ("package.install"): the right to
            // register and install packages. Platform-publisher-gated, because
            // the registry is device-wide state.
            41 => (CapabilityType::PackageInstall, Rights::READ | Rights::WRITE, 0),
            // 42 is the compositor surface factory ("surface.create"): the
            // right to create and present an application-owned surface. It is
            // scoped to surfaces the caller owns, which is why it is not
            // device-wide and is not gated.
            42 => (CapabilityType::SurfaceCreate, Rights::WRITE, 0),
            _ => return Err("Unknown RAPP v2 capability"),
        };
        caps.insert(Capability {
            id: CapabilityId(0x5000_0000u64 + slot as u64),
            cap_type,
            rights,
            object_id,
        }).map_err(|_| "RAPP capability table is full")?;
    }
    Ok(caps)
}

/// Maximum number of unique package names interned into static storage.
/// Bounded to prevent heap exhaustion / denial-of-service from rapid process spawns.
pub const MAX_INTERNED_PACKAGES: usize = 128;
/// Maximum length of an interned package name (bytes).
pub const MAX_PACKAGE_NAME_LEN: usize = 64;
/// Fallback label when intern table capacity is reached.
pub const FALLBACK_PACKAGE_NAME: &'static str = "rapp.overflow";

static INTERNED_PACKAGE_NAMES: crate::sync::Mutex<alloc::vec::Vec<&'static str>> =
    crate::sync::Mutex::new(alloc::vec::Vec::new());

/// Interns dynamic package IDs into persistent string slices with strict bounds.
///
/// Bounded to `MAX_INTERNED_PACKAGES` entries and `MAX_PACKAGE_NAME_LEN` length to prevent
/// denial-of-service / kernel heap exhaustion from untrusted processes requesting rapid spawns.
///
/// The length clamp floors to a UTF-8 character boundary: package ids are
/// validated for shape (`/`, `\`, `..`, NUL) but multi-byte UTF-8 is legal,
/// and a fixed byte offset can land mid-character. Slicing there would panic
/// in Ring-0, so the cut walks back to the last boundary at or before
/// `MAX_PACKAGE_NAME_LEN` (at most three steps back — one UTF-8 character is
/// at most four bytes). Bounded-interning and overflow-fallback semantics are
/// unchanged.
pub fn intern_package_name(package_id: &str) -> &'static str {
    let sanitized_id = if package_id.len() > MAX_PACKAGE_NAME_LEN {
        let mut cut = MAX_PACKAGE_NAME_LEN;
        while cut > 0 && !package_id.is_char_boundary(cut) {
            cut -= 1;
        }
        &package_id[..cut]
    } else {
        package_id
    };

    let mut registry = INTERNED_PACKAGE_NAMES.lock();
    if let Some(&existing) = registry.iter().find(|&&name| name == sanitized_id) {
        return existing;
    }
    if registry.len() >= MAX_INTERNED_PACKAGES {
        return FALLBACK_PACKAGE_NAME;
    }
    let leaked: &'static str = alloc::boxed::Box::leak(alloc::string::String::from(sanitized_id).into_boxed_str());
    registry.push(leaked);
    leaked
}

/// Launches a verified RAPP v2 payload as a Ring-3 child process.
///
/// The caller must have already called parse_rapp; that verification step
/// enforces signature, publisher trust, revocation, digest, and capability
/// validity. Capabilities are derived exclusively from the verified manifest;
/// no implicit filesystem/network/hardware privileges are added.
pub fn spawn_verified_rapp_process(
    manifest: &crate::package::RappManifest,
    elf_payload: &[u8],
    parent_id: TaskId,
) -> Result<TaskId, &'static str> {
    let expected_arch = match manifest.arch {
        crate::package::RappArch::X86_64 => true,
        crate::package::RappArch::Aarch64 | crate::package::RappArch::Riscv64 | crate::package::RappArch::Wasm => false,
    };
    if !expected_arch {
        return Err("RAPP architecture does not match x86_64 kernel");
    }
    if manifest.payload_len != elf_payload.len() {
        return Err("RAPP payload length mismatch");
    }
    let is_system = crate::package::REVOCATION_REGISTRY.lock().is_system_publisher(&manifest.publisher_key);
    let caps = capabilities_from_rapp_with_trust(&manifest.capabilities, parent_id.0, is_system)?;
    let process_name: &'static str = intern_package_name(&manifest.package_id);
    // Every installed package is an application: mark it as a VFS sandbox subject
    // and bind the active user identity regardless of the package-id shape, so a
    // third-party or forged id can never fall open to the whole filesystem.
    spawn_user_process_inner(
        process_name,
        elf_payload,
        caps,
        6,
        parent_id,
        crate::task::process::ResourceLimits::default(),
        true,
    )
}

/// Spawns a first-party system service as an isolated Ring-3 process owned by PID1.
pub fn spawn_userspace_service(service_id: u8, parent_id: TaskId) -> Result<TaskId, &'static str> {
    let service = match service_id {
        1 => crate::services::ServiceId::Display,
        2 => crate::services::ServiceId::Input,
        3 => crate::services::ServiceId::Storage,
        4 => crate::services::ServiceId::Network,
        5 => crate::services::ServiceId::Power,
        6 => crate::services::ServiceId::Modem,
        7 => crate::services::ServiceId::Audio,
        8 => crate::services::ServiceId::Camera,
        9 => crate::services::ServiceId::Compositor,
        10 => crate::services::ServiceId::Launcher,
        11 => crate::services::ServiceId::Sensor,
        12 => crate::services::ServiceId::Inference,
        13 => crate::services::ServiceId::Search,
        14 => crate::services::ServiceId::Agent,
        15 => crate::services::ServiceId::Voice,
        16 => crate::services::ServiceId::Keystore,
        17 => crate::services::ServiceId::Update,
        _ => return Err("unknown userspace service"),
    };
    let image = service_image(service_id).ok_or("unknown userspace service image")?;
    let policy = crate::services::capability_policy(service, parent_id)?;
    let mut caps = CapabilityTable::new(policy.len().max(8));
    for (slot, spec) in policy.iter().enumerate() {
        caps.insert(Capability {
            id: CapabilityId(0x7000 + slot as u64),
            cap_type: spec.cap_type,
            rights: spec.rights,
            object_id: spec.object_id,
        }).map_err(|_| "service capability table full")?;
    }
    let tid = spawn_user_process_with_limits(
        image.name,
        image.elf,
        caps,
        5,
        parent_id,
        crate::services::resource_limits(service),
    )?;

    // WHY the identity is stamped here and not left to the package registry:
    // a platform service is not an application, so the registry knows no
    // package for it and the task would carry the identity of an ordinary
    // program. A service that cannot be recognised as a service cannot
    // authenticate another service -- the key custodian refused every
    // request from the search and companion daemons because it could not
    // tell who was asking, and both of them ran without a key.
    if let Some(package_id) = crate::service_abi::service_package_id(service_id) {
        let code_digest = crate::crypto::Sha256::digest(image.elf);
        if let Some(tcb) = crate::task::SCHEDULER.lock().get_task_mut(tid) {
            tcb.security_identity = Some(crate::task::SecurityIdentity {
                package_id,
                code_digest,
                is_system: true,
            });
        }
    }
    Ok(tid)
}

/// Legacy packaged-process launcher retained for source compatibility. It no
/// longer grants implicit storage/filesystem privileges; new package execution
/// must use spawn_verified_rapp_process.
pub fn spawn_packaged_process(
    process_name: &'static str,
    elf_payload: &[u8],
    parent_id: TaskId,
) -> Result<TaskId, &'static str> {
    let caps = capabilities_from_rapp(&[1, 3, 9], parent_id.0)?;
    spawn_user_process_with_parent(process_name, elf_payload, caps, 6, parent_id)
}

/// Compatibility wrapper for loading an ELF with specified stack top.
pub fn load_user_elf_with_stack(elf_data: &[u8], stack_top_addr: usize) -> Result<(usize, usize), &'static str> {
    let mut pt = crate::memory::TaskPageTable::create_user_page_table()?;
    load_user_elf_into_page_table(elf_data, &mut pt, stack_top_addr)
}

/// Spawns an isolated Android application task as an independent Ring-3 process.
///
/// Allocates a dedicated page table (CR3 frame), isolated capability table (strictly zero
/// ambient graphics or physical authority), assigns unique kernel TaskId, loads the unprivileged
/// generic Android runtime binary `acr-app-runtime`, binds the persistent registered Android application UID,
/// sets cryptographic code digest, and marks the process as an application subject
/// to sandbox namespace `/data/data/<package_name>`.
/// Spawns the userspace Android Compatibility Runtime coordinator daemon (`acrd`).
/// Runs in Ring-3 with explicit capabilities: PackageInstall, ProcessSpawn, IPC, Timer, EventPoll.
pub fn spawn_acrd(parent_id: TaskId) -> Result<TaskId, &'static str> {
    let mut caps = CapabilityTable::new(16);
    caps.insert(Capability {
        id: CapabilityId(0x7F00),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).map_err(|_| "failed to insert serial cap")?;
    caps.insert(Capability {
        id: CapabilityId(0x7F01),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE,
        object_id: 0,
    }).map_err(|_| "failed to insert ipc send cap")?;
    caps.insert(Capability {
        id: CapabilityId(0x7F02),
        cap_type: CapabilityType::IpcReceive,
        rights: Rights::READ,
        object_id: 0,
    }).map_err(|_| "failed to insert ipc recv cap")?;
    caps.insert(Capability {
        id: CapabilityId(0x7F03),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ | Rights::INVOKE,
        object_id: 0,
    }).map_err(|_| "failed to insert event poll cap")?;
    caps.insert(Capability {
        id: CapabilityId(0x7F04),
        cap_type: CapabilityType::TimerTickRead,
        rights: Rights::READ,
        object_id: 0,
    }).map_err(|_| "failed to insert timer cap")?;
    caps.insert(Capability {
        id: CapabilityId(0x7F05),
        cap_type: CapabilityType::PackageInstall,
        rights: Rights::READ | Rights::WRITE,
        object_id: 0,
    }).map_err(|_| "failed to insert package install cap")?;
    caps.insert(Capability {
        id: CapabilityId(0x7F06),
        cap_type: CapabilityType::ProcessSpawn,
        rights: Rights::INVOKE,
        object_id: 0,
    }).map_err(|_| "failed to insert process spawn cap")?;
    caps.insert(Capability {
        id: CapabilityId(0x7F07),
        cap_type: CapabilityType::MemoryHeap,
        rights: Rights::READ | Rights::WRITE,
        object_id: 0,
    }).map_err(|_| "failed to insert memory heap cap")?;

    let tid = spawn_user_process_with_parent(
        "acrd",
        crate::task::images::ACRD_ELF,
        caps,
        5,
        parent_id,
    )?;

    if let Some(tcb) = crate::task::SCHEDULER.lock().get_task_mut(tid) {
        tcb.security_identity = Some(crate::task::SecurityIdentity {
            package_id: "org.interos.acrd",
            code_digest: crate::crypto::Sha256::digest(crate::task::images::ACRD_ELF),
            is_system: true,
        });
    }

    Ok(tid)
}

pub fn spawn_android_app_process(
    package_name: &str,
    parent_id: TaskId,
    memory_quota: usize,
    app_uid: u32,
    code_digest: [u8; 32],
) -> Result<TaskId, &'static str> {
    let mut caps = CapabilityTable::new(16);
    // Scoped capabilities for isolated Android application:
    // SerialOutput for diagnostics, EventPoll, IpcSend/Receive to acrd coordinator.
    // Direct raw framebuffer access is STRICTLY REMOVED to prevent ambient graphics authority.
    caps.insert(Capability {
        id: CapabilityId(0x8100),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).map_err(|_| "failed to insert serial cap")?;
    caps.insert(Capability {
        id: CapabilityId(0x8101),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE,
        object_id: parent_id.0,
    }).map_err(|_| "failed to insert ipc send cap")?;
    caps.insert(Capability {
        id: CapabilityId(0x8102),
        cap_type: CapabilityType::IpcReceive,
        rights: Rights::READ,
        object_id: 0,
    }).map_err(|_| "failed to insert ipc recv cap")?;
    caps.insert(Capability {
        id: CapabilityId(0x8103),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ | Rights::INVOKE,
        object_id: 0,
    }).map_err(|_| "failed to insert event poll cap")?;
    caps.insert(Capability {
        id: CapabilityId(0x8104),
        cap_type: CapabilityType::TimerTickRead,
        rights: Rights::READ,
        object_id: 0,
    }).map_err(|_| "failed to insert timer tick cap")?;
    caps.insert(Capability {
        id: CapabilityId(0x8105),
        cap_type: CapabilityType::SurfaceCreate,
        rights: Rights::WRITE,
        object_id: 0,
    }).map_err(|_| "failed to insert surface create cap")?;
    caps.insert(Capability {
        id: CapabilityId(0x8106),
        cap_type: CapabilityType::MemoryHeap,
        rights: Rights::READ | Rights::WRITE,
        object_id: 0,
    }).map_err(|_| "failed to insert memory heap cap")?;

    let mut caps = caps;
    caps.rekey_all();

    let mut limits = crate::task::process::ResourceLimits::default();
    limits.max_address_space_bytes = memory_quota as u64;

    let process_name: &'static str = intern_package_name(package_name);

    let mut pt = crate::memory::TaskPageTable::create_user_page_table()?;
    let stack_top = USER_STACK_TOP;
    let (user_entry, user_stack_top) = load_user_elf_with_budget(
        crate::task::images::ACR_APP_RUNTIME_ELF,
        &mut pt,
        stack_top,
        limits.max_address_space_bytes,
    )?;
    let address_space_bytes = pt.user_mapped_bytes();
    if address_space_bytes as u64 > limits.max_address_space_bytes {
        return Err("userspace address-space budget exceeded");
    }

    let cr3_val = pt.frame().start_address().as_u64();
    // Heap-bounded fallible TCB creation: stack exhaustion refuses the spawn
    // through the existing error path instead of aborting through the OOM path.
    let mut tcb = crate::task::TaskControlBlock::new(process_name, user_process_entry, caps, 6)
        .ok_or("kernel stack allocation failed")?;
    tcb.cr3_frame = Some(pt.frame());
    tcb.page_table = Some(alloc::sync::Arc::new(spin::Mutex::new(pt)));
    tcb.user_entry = user_entry;
    tcb.user_stack_top = user_stack_top;
    tcb.parent_id = parent_id;

    tcb.security_identity = Some(crate::task::SecurityIdentity {
        package_id: process_name,
        code_digest,
        is_system: false,
    });

    let spawned = SCHEDULER.lock().spawn_task(tcb);
    if spawned == TaskId(0) {
        return Err("process registration failed");
    }

    if let Some(process) = crate::task::process::process_for_task(spawned) {
        let _ = crate::task::process::set_limits(process, limits);
        let _ = crate::task::process::set_address_space_usage(process, address_space_bytes);
        let _ = crate::task::process::mark_application_for_task(spawned);
        let _ = crate::task::process::bind_user_for_task(spawned, app_uid);
    }

    crate::serial_println!(
        "[ACR] Spawned Android process: pkg='{}' task_id={} cr3=0x{:x} uid={}",
        package_name,
        spawned.0,
        cr3_val,
        app_uid
    );

    Ok(spawned)
}

/// Trampoline function running in Ring 0 that loads the userspace init ELF and drops into Ring 3.
pub extern "C" fn user_task_trampoline() -> ! {
    user_process_entry()
}

/// The primordial userspace task's name (Task 9, PID 1).
///
/// WHY a constant: the package install guard
/// (`crate::package::registry::is_first_party_conflict`) refuses third-party
/// package ids that collide with kernel-resident task names, because the
/// uninstall path refuses removal of a package whose id names a live task and
/// PID 1 is always live — a package squatted under this name would be
/// permanently un-uninstallable. The name is not in
/// `crate::task::images::ALL_USER_IMAGES` (PID 1 is spawned here directly,
/// not from an image entry), so the guard references this constant instead of
/// a second copy of the string: the spawn site below and the guard cannot
/// drift apart.
pub const USER_INIT_TASK_NAME: &str = "user_init";

/// Spawns the primordial userspace task (Task 9: `user_init`) into the scheduler.
pub fn spawn_user_init(id_security: TaskId) -> TaskId {
    let mut user_caps = CapabilityTable::new(24);
    // Slot 0: Serial logging capability
    user_caps.insert(Capability {
        id: CapabilityId(901),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();

    // Slot 1: IPC Send capability targeting Security Sentinel
    user_caps.insert(Capability {
        id: CapabilityId(902),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE,
        object_id: id_security.0,
    }).ok();

    // Slot 2: Timer tick read capability
    user_caps.insert(Capability {
        id: CapabilityId(903),
        cap_type: CapabilityType::TimerTickRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();

    // Slot 3: Filesystem capability (with GRANT right for subcontracted task delegation)
    user_caps.insert(Capability {
        id: CapabilityId(904),
        cap_type: CapabilityType::FileSystemWrite,
        rights: Rights::READ.union(Rights::WRITE).union(Rights::GRANT),
        object_id: 0,
    }).ok();

    // Slot 4: Network Socket capability
    user_caps.insert(Capability {
        id: CapabilityId(905),
        cap_type: CapabilityType::NetworkSocket,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();

    // Slot 5: Network Send capability
    user_caps.insert(Capability {
        id: CapabilityId(906),
        cap_type: CapabilityType::NetworkSend,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();

    // Slot 6: ShmProducer capability (Zero-Copy DMA ring buffer writes)
    user_caps.insert(Capability {
        id: CapabilityId(907),
        cap_type: CapabilityType::ShmProducer,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();

    // Slot 7: ShmConsumer capability (Zero-Copy DMA ring buffer reads)
    user_caps.insert(Capability {
        id: CapabilityId(908),
        cap_type: CapabilityType::ShmConsumer,
        rights: Rights::READ,
        object_id: 0,
    }).ok();

    // Slot 8: EventPoll capability (Sovereign Async Event Reactor & epoll/kqueue)
    user_caps.insert(Capability {
        id: CapabilityId(910),
        cap_type: CapabilityType::SystemControl,
        rights: Rights::INVOKE,
        object_id: crate::syscall::SERVICE_MANAGER_OBJECT,
    }).expect("PID1 SystemControl capability");
    user_caps.insert(Capability {
        id: CapabilityId(909),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    user_caps.insert(Capability {
        id: CapabilityId(911),
        cap_type: CapabilityType::IpcReceive,
        rights: Rights::READ,
        object_id: 0,
    }).ok();

    let id = spawn_user_process_with_parent(
        USER_INIT_TASK_NAME,
        USER_INIT_ELF,
        user_caps,
        // WHY the service priority and not a lower one: PID 1 is the service
        // manager -- the same kind of task as the daemons it starts -- and it
        // must not be below them, or the tasks it is bootstrapping would take
        // the CPU from it while it is still bringing them up. It must not be
        // real-time either: the real-time class outranks the display pipeline
        // on every tick, and a service manager that is merely Ready would then
        // starve the launcher and the compositor.
        crate::task::scheduler::PRIORITY_SERVICE,
        TaskId(0),
    ).expect("Failed to spawn userspace init process");

    serial_println!("[OK] Spawned Task 9: user_init (Ring 3 User Mode, Isolated CR3, ID: {:?})", id);
    id
}

/// Trampoline for Sovereign Settings App (Ring 3)
pub extern "C" fn app_settings_trampoline() -> ! {
    user_process_entry()
}

/// Spawns the native Sovereign Settings App in Ring 3.
pub fn spawn_app_settings(id_security: TaskId) -> TaskId {
    let mut caps = CapabilityTable::new(20);
    caps.insert(Capability {
        id: CapabilityId(1701),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(1715),
        cap_type: CapabilityType::SystemControl,
        rights: Rights::INVOKE,
        object_id: crate::syscall::GLOBAL_SYSTEM_CONTROL_OBJECT,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(1702),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE,
        object_id: id_security.0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(1703),
        cap_type: CapabilityType::TimerTickRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    // WHY a separate read capability: the manifest already declares
    // CAP_FILESYSTEM_READ, and the registry and storage-capacity gates match
    // the capability *type*, so the READ right on FileSystemWrite does not
    // satisfy them. Without this grant the package count and the root volume
    // size are refused rather than reported.
    caps.insert(Capability {
        id: CapabilityId(1713),
        cap_type: CapabilityType::FileSystemRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(1704),
        cap_type: CapabilityType::FileSystemWrite,
        rights: Rights::READ.union(Rights::WRITE),
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(1705),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(1706),
        cap_type: CapabilityType::IpcReceive,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(1707),
        cap_type: CapabilityType::FrameBufferDirect,
        rights: Rights::WRITE,
        object_id: 1,
    }).ok();
    // Credential authority, attenuated to the ACTIVE account only.
    let active_uid = crate::user::USER_MANAGER.lock().active_user().0;
    caps.insert(Capability {
        id: CapabilityId(1708),
        cap_type: CapabilityType::SystemControl,
        rights: Rights::INVOKE,
        object_id: crate::syscall::user_control_object(active_uid),
    }).ok();
    // Settings is the sovereign System Space component: grant sensor and power diagnostics authority
    caps.insert(Capability {
        id: CapabilityId(1709),
        cap_type: CapabilityType::SystemControl,
        rights: Rights::INVOKE,
        object_id: crate::services::SERVICE_SENSOR_CONTROL_OBJECT,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(1710),
        cap_type: CapabilityType::SystemControl,
        rights: Rights::INVOKE,
        object_id: crate::services::SERVICE_POWER_CONTROL_OBJECT,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(1711),
        cap_type: CapabilityType::ProcessSpawn,
        rights: Rights::INVOKE,
        object_id: 0,
    }).ok();

    // WHY the content index: this app owns the wallpaper and the ringtone
    // slots, so it has to know whether the document it was handed is one the
    // platform actually holds before it writes the slot.
    caps.insert(Capability {
        id: CapabilityId(1712),
        cap_type: CapabilityType::ContentIndexRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    // WHY the clock: the app paints the platform's status band, and the band's
    // clock lane is the RTC's answer -- the band across the top of every screen shows the platform's time, and settings draws it. Read-only, and without it the
    // lane is refused and stays blank rather than showing an invented time.
    caps.insert(Capability {
        id: CapabilityId(1714),
        cap_type: CapabilityType::RealtimeClockRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    let id = spawn_user_process_with_parent(
        "app_settings",
        APP_SETTINGS_ELF,
        caps,
        6,
        id_security,
    ).expect("Failed to spawn Settings app");
    serial_println!("[OK] Spawned Task 17: app_settings (Ring 3 User Mode, Isolated CR3, ID: {:?})", id);
    id
}



/// Trampoline for Sovereign Dialer App (Ring 3)
pub extern "C" fn app_dialer_trampoline() -> ! {
    user_process_entry()
}

/// Spawns the native Sovereign Dialer App in Ring 3.
pub fn spawn_app_dialer(id_security: TaskId) -> TaskId {
    let mut caps = CapabilityTable::new(12);
    caps.insert(Capability {
        id: CapabilityId(1901),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(1902),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE,
        object_id: id_security.0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(1903),
        cap_type: CapabilityType::TimerTickRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(1904),
        cap_type: CapabilityType::FileSystemRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(1905),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(1906),
        cap_type: CapabilityType::IpcReceive,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(1907),
        cap_type: CapabilityType::FrameBufferDirect,
        rights: Rights::WRITE,
        object_id: 1,
    }).ok();
    // WHY the dialer is granted FileSystemWrite: it holds a real persisted
    // contact store -- 36-byte records, eight of them, 290 bytes of blob -- and
    // the platform's settings store is where a flat array of equal records
    // belongs, the same choice messages, calendar and music already make. The
    // grant the app actually held was FileSystemRead with `Rights::READ`, so
    // `sys_settings_set` answered PermissionDenied and every contact the user
    // typed was reported honestly as unsaved while the store was otherwise
    // complete. A read-only grant to an app whose job is to remember who you
    // call is not a capability boundary, it is a missing one.
    //
    // WHY this is safe: the VFS confines a ring-3 task to its own app storage
    // (`enforce_app_path`), so the grant cannot reach another app's data or the
    // system partition. The other four first-party apps with persisted stores
    // hold the identical grant.
    caps.insert(Capability {
        id: CapabilityId(1908),
        cap_type: CapabilityType::FileSystemWrite,
        rights: Rights::READ | Rights::WRITE | Rights::GRANT,
        object_id: 0,
    }).ok();

    // WHY the content index: the dialer shows the ringtone the user chose, and
    // the ringtone is a document the platform holds, so the dialer reads the
    // document's own record rather than the name alone.
    caps.insert(Capability {
        id: CapabilityId(1909),
        cap_type: CapabilityType::ContentIndexRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(1910),
        cap_type: CapabilityType::AudioStream,
        rights: Rights::READ | Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(1911),
        cap_type: CapabilityType::SystemControl,
        rights: Rights::INVOKE,
        object_id: crate::services::SERVICE_AUDIO_CONTROL_OBJECT,
    }).ok();
    // WHY the clock: the app paints the platform's status band, and the band's
    // clock lane is the RTC's answer -- the band across the top of every screen shows the platform's time, and the dialer draws it. Read-only, and without it the
    // lane is refused and stays blank rather than showing an invented time.
    caps.insert(Capability {
        id: CapabilityId(1912),
        cap_type: CapabilityType::RealtimeClockRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    let id = spawn_user_process_with_parent(
        "app_dialer",
        APP_DIALER_ELF,
        caps,
        6,
        id_security,
    ).expect("Failed to spawn Dialer app");
    serial_println!("[OK] Spawned Task 19: app_dialer (Ring 3 User Mode, Isolated CR3, ID: {:?})", id);
    id
}

/// Trampoline for Sovereign Vault App (Ring 3)
pub extern "C" fn app_vault_trampoline() -> ! {
    user_process_entry()
}

/// Spawns the native Sovereign Vault & Storage App in Ring 3.
pub fn spawn_app_vault(id_security: TaskId) -> TaskId {
    let mut caps = CapabilityTable::new(16);
    caps.insert(Capability {
        id: CapabilityId(2001),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2002),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE,
        object_id: id_security.0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2003),
        cap_type: CapabilityType::TimerTickRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2004),
        cap_type: CapabilityType::FileSystemWrite,
        rights: Rights::READ | Rights::WRITE | Rights::GRANT,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2008),
        cap_type: CapabilityType::FileSystemRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2005),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2006),
        cap_type: CapabilityType::IpcReceive,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2007),
        cap_type: CapabilityType::FrameBufferDirect,
        rights: Rights::WRITE,
        object_id: 1,
    }).ok();
    let active_uid = crate::user::USER_MANAGER.lock().active_user().0;
    caps.insert(Capability {
        id: CapabilityId(2009),
        cap_type: CapabilityType::StorageRawBlock,
        rights: Rights::INVOKE,
        object_id: crate::syscall::vault_object_for_user(active_uid),
    }).ok();

    // WHY the clock: the app paints the platform's status band, and the band's
    // clock lane is the RTC's answer -- the band across the top of every screen shows the platform's time, and the vault draws it. Read-only, and without it the
    // lane is refused and stays blank rather than showing an invented time.
    caps.insert(Capability {
        id: CapabilityId(2010),
        cap_type: CapabilityType::RealtimeClockRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    let id = spawn_user_process_with_parent(
        "app_vault",
        APP_VAULT_ELF,
        caps,
        6,
        id_security,
    ).expect("Failed to spawn Vault app");
    serial_println!("[OK] Spawned Task 20: app_vault (Ring 3 User Mode, Isolated CR3, ID: {:?})", id);
    id
}

/// Trampoline for Sovereign Camera App (Ring 3)
pub extern "C" fn app_camera_trampoline() -> ! {
    user_process_entry()
}

/// Spawns the native Sovereign Camera & Neural Vision App in Ring 3.
pub fn spawn_app_camera(id_security: TaskId) -> TaskId {
    let mut caps = CapabilityTable::new(12);
    caps.insert(Capability {
        id: CapabilityId(2101),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2102),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE,
        object_id: id_security.0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2103),
        cap_type: CapabilityType::TimerTickRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2104),
        cap_type: CapabilityType::FileSystemRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2105),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2106),
        cap_type: CapabilityType::IpcReceive,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2107),
        cap_type: CapabilityType::FrameBufferDirect,
        rights: Rights::WRITE,
        object_id: 1,
    }).ok();
    let active_uid = crate::user::USER_MANAGER.lock().active_user().0;
    caps.insert(Capability {
        id: CapabilityId(2108),
        cap_type: CapabilityType::StorageRawBlock,
        rights: Rights::INVOKE,
        object_id: crate::syscall::vault_object_for_user(active_uid),
    }).ok();

    // WHY the clock: the app paints the platform's status band, and the band's
    // clock lane is the RTC's answer -- the band across the top of every screen shows the platform's time, and the camera draws it. Read-only, and without it the
    // lane is refused and stays blank rather than showing an invented time.
    caps.insert(Capability {
        id: CapabilityId(2109),
        cap_type: CapabilityType::RealtimeClockRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    let id = spawn_user_process_with_parent(
        "app_camera",
        APP_CAMERA_ELF,
        caps,
        6,
        id_security,
    ).expect("Failed to spawn Camera app");
    serial_println!("[OK] Spawned Task 21: app_camera (Ring 3 User Mode, Isolated CR3, ID: {:?})", id);
    id
}

/// Trampoline for Open-Source Touch Calculator App (Ring 3)
pub extern "C" fn app_calculator_trampoline() -> ! {
    user_process_entry()
}

/// Spawns the native Open-Source Touch Calculator App in Ring 3.
pub fn spawn_app_calculator(id_security: TaskId) -> TaskId {
    let mut caps = CapabilityTable::new(8);
    caps.insert(Capability {
        id: CapabilityId(2201),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2202),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE,
        object_id: id_security.0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2203),
        cap_type: CapabilityType::TimerTickRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2204),
        cap_type: CapabilityType::FileSystemRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2205),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2206),
        cap_type: CapabilityType::IpcReceive,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2207),
        cap_type: CapabilityType::FrameBufferDirect,
        rights: Rights::WRITE,
        object_id: 1,
    }).ok();

    // WHY the clock: the app paints the platform's status band, and the band's
    // clock lane is the RTC's answer -- the band across the top of every screen shows the platform's time, and the calculator draws it. Read-only, and without it the
    // lane is refused and stays blank rather than showing an invented time.
    caps.insert(Capability {
        id: CapabilityId(2208),
        cap_type: CapabilityType::RealtimeClockRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    let id = spawn_user_process_with_parent(
        "app_calculator",
        APP_CALCULATOR_ELF,
        caps,
        6,
        id_security,
    ).expect("Failed to spawn Calculator app");
    serial_println!("[OK] Spawned Task 22: app_calculator (Ring 3 User Mode, Isolated CR3, ID: {:?})", id);
    id
}

/// Trampoline for Sovereign Browser App (Ring 3)
pub extern "C" fn app_browser_trampoline() -> ! {
    user_process_entry()
}

/// Spawns the native Sovereign Browser & Decentralized Web Client in Ring 3.
pub fn spawn_app_browser(id_security: TaskId) -> TaskId {
    let mut caps = CapabilityTable::new(16);
    caps.insert(Capability {
        id: CapabilityId(2301),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2302),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE,
        object_id: id_security.0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2303),
        cap_type: CapabilityType::TimerTickRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2304),
        cap_type: CapabilityType::NetworkSocket,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2305),
        cap_type: CapabilityType::NetworkSend,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2306),
        cap_type: CapabilityType::NetworkReceive,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2307),
        cap_type: CapabilityType::FrameBufferDirect,
        rights: Rights::WRITE,
        object_id: 1,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2308),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    // WHY the browser is granted both filesystem capabilities: it holds a real
    // persisted bookmark store and a real history, and its `parse_uri` now
    // genuinely produces `file://` and `interlayer://` — both of which need a
    // file handle. The grant it actually held was none at all, so even
    // `sys_settings_get` was refused and the two finished stores reported
    // themselves unsaved rather than looking real.
    //
    // Read and write are granted together because they are one capability here:
    // a bookmark store you cannot write is not a store, and a local document you
    // cannot open is not a browser. The VFS confines a ring-3 task to its own
    // app storage (`enforce_app_path`), so neither reaches another app's data.
    caps.insert(Capability {
        id: CapabilityId(2309),
        cap_type: CapabilityType::FileSystemRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    // A download has to land somewhere the rest of the device can see, and the
    // shared storage area is the one place every app may look. The browser
    // saves into it and the file manager lists what the browser saved, through
    // the platform's document index.
    caps.insert(Capability {
        id: CapabilityId(2310),
        cap_type: CapabilityType::FileSystemWrite,
        rights: Rights::READ | Rights::WRITE | Rights::GRANT,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2311),
        cap_type: CapabilityType::ContentIndexRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    // WHY the intent dispatch: the Downloads screen offers Open, and opening a
    // downloaded document means handing it to the package that declared a
    // handler for its MIME type. Without this grant the platform refuses the
    // dispatch at runtime, so the button cannot keep the promise it makes.
    caps.insert(Capability {
        id: CapabilityId(2312),
        cap_type: CapabilityType::ContentIntentDispatch,
        rights: Rights::INVOKE,
        object_id: 0,
    }).ok();
    // WHY the clock: the band across the top of the screen belongs to the
    // platform, but on this kernel the app that owns the screen is the one that
    // paints it, so a browser drawing the band has to read the clock to fill
    // its lane. Read-only, and the same narrow authority the launcher, Notes
    // and Calendar already hold; with it the lane shows the time the platform
    // reported, and without it the band is drawn with the lane left blank.
    caps.insert(Capability {
        id: CapabilityId(2313),
        cap_type: CapabilityType::RealtimeClockRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    // WHY the entropy: a TLS handshake cannot be started without randomness.
    // The browser draws its X25519 ephemeral private key and each record's
    // padding salt from the hardware TRNG, and the syscall that serves them was
    // guarded by device-wide SystemControl, which this table does not hold --
    // so every https attempt was refused before it could build a ClientHello,
    // not by the network and not by the peer but by its own key generation.
    // Read-only, and it is the least authority that makes a handshake possible.
    caps.insert(Capability {
        id: CapabilityId(2314),
        cap_type: CapabilityType::CryptoEntropyRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    // WHY the trust anchors: a chain verifies only against an anchor the operator
    // installed on this device, and the browser is the only client that walks a
    // chain. Read-only -- and deliberately so: the write counterpart,
    // `CapabilityType::TlsTrustProvision` (id 45), is NOT granted to the browser
    // or to any other built-in task. The browser verifies chains; it is not the
    // owner's channel, and a browser that could add an anchor could mint its own
    // root for every other application to inherit. No honest built-in consumer of
    // the provisioning authority exists yet (netd is the data plane; the update
    // and keystore services own different trust domains), so the mechanism ships
    // with the grant withheld and `tests/test_tls_trust_contract.py` pins the
    // absence. Granting it is a deliberate, reviewable change for the day an
    // owner-channel consumer exists.
    caps.insert(Capability {
        id: CapabilityId(2315),
        cap_type: CapabilityType::TlsTrustRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    let id = spawn_user_process_with_parent(
        "app_browser",
        APP_BROWSER_ELF,
        caps,
        6,
        id_security,
    ).expect("Failed to spawn Browser app");
    serial_println!("[OK] Spawned Task 23: app_browser (Ring 3 User Mode, Isolated CR3, ID: {:?})", id);
    id
}

/// Trampoline for Sovereign Messages App (Ring 3)
pub extern "C" fn app_messages_trampoline() -> ! {
    user_process_entry()
}

/// Spawns the native Sovereign Messages & E2E Encrypted Wire Client in Ring 3.
pub fn spawn_app_messages(id_security: TaskId) -> TaskId {
    let mut caps = CapabilityTable::new(12);
    caps.insert(Capability {
        id: CapabilityId(2401),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2402),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE,
        object_id: id_security.0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2403),
        cap_type: CapabilityType::TimerTickRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2404),
        cap_type: CapabilityType::HardwarePortIo,
        rights: Rights::READ | Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2405),
        cap_type: CapabilityType::FileSystemRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2406),
        cap_type: CapabilityType::FileSystemWrite,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2407),
        cap_type: CapabilityType::FrameBufferDirect,
        rights: Rights::WRITE,
        object_id: 1,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2408),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    let active_uid = crate::user::USER_MANAGER.lock().active_user().0;
    caps.insert(Capability {
        id: CapabilityId(2409),
        cap_type: CapabilityType::StorageRawBlock,
        rights: Rights::INVOKE,
        object_id: crate::syscall::vault_object_for_user(active_uid),
    }).ok();

    // WHY the clock: the app paints the platform's status band, and the band's
    // clock lane is the RTC's answer -- the band across the top of every screen shows the platform's time, and messages draws it. Read-only, and without it the
    // lane is refused and stays blank rather than showing an invented time.
    caps.insert(Capability {
        id: CapabilityId(2410),
        cap_type: CapabilityType::RealtimeClockRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    // WHY the entropy: this app seals every conversation it stores, and a seal
    // needs a fresh initialisation vector from the hardware TRNG. The syscall
    // that hands entropy out used to be guarded by device-wide SystemControl,
    // which this table does not hold and must not acquire, so the refusal was
    // silent and total: every composed message was dropped with "Refusing to
    // seal message without cryptographic TRNG entropy" and no thread could ever
    // be persisted. Read-only, and it grants authority over nothing.
    caps.insert(Capability {
        id: CapabilityId(2411),
        cap_type: CapabilityType::CryptoEntropyRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    let id = spawn_user_process_with_parent(
        "app_messages",
        APP_MESSAGES_ELF,
        caps,
        6,
        id_security,
    ).expect("Failed to spawn Messages app");
    serial_println!("[OK] Spawned Task 24: app_messages (Ring 3 User Mode, Isolated CR3, ID: {:?})", id);
    id
}

/// Trampoline for Sovereign Calendar App (Ring 3)
pub extern "C" fn app_calendar_trampoline() -> ! {
    user_process_entry()
}

/// Spawns the native Sovereign Calendar & Chrono-Planner in Ring 3.
pub fn spawn_app_calendar(id_security: TaskId) -> TaskId {
    let mut caps = CapabilityTable::new(12);
    caps.insert(Capability {
        id: CapabilityId(2501),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2502),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE,
        object_id: id_security.0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2503),
        cap_type: CapabilityType::TimerTickRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2504),
        cap_type: CapabilityType::HardwarePortIo,
        rights: Rights::READ | Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2505),
        cap_type: CapabilityType::FileSystemRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2506),
        cap_type: CapabilityType::FileSystemWrite,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2507),
        cap_type: CapabilityType::FrameBufferDirect,
        rights: Rights::WRITE,
        object_id: 1,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2508),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2509),
        cap_type: CapabilityType::RealtimeClockRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    let active_uid = crate::user::USER_MANAGER.lock().active_user().0;
    caps.insert(Capability {
        id: CapabilityId(2510),
        cap_type: CapabilityType::StorageRawBlock,
        rights: Rights::INVOKE,
        object_id: crate::syscall::vault_object_for_user(active_uid),
    }).ok();
    // WHY the entropy: the calendar seals the journal it persists, and a seal
    // needs a fresh initialisation vector. Its app asked the TRNG for one and
    // was refused by a gate that demanded device-wide administration for what
    // is a read of noise, so the journal stayed unsealed.
    caps.insert(Capability {
        id: CapabilityId(2511),
        cap_type: CapabilityType::CryptoEntropyRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();

    let id = spawn_user_process_with_parent(
        "app_calendar",
        APP_CALENDAR_ELF,
        caps,
        6,
        id_security,
    ).expect("Failed to spawn Calendar app");
    serial_println!("[OK] Spawned Task 25: app_calendar (Ring 3 User Mode, Isolated CR3, ID: {:?})", id);
    id
}

/// Trampoline for Sovereign Music App (Ring 3)
pub extern "C" fn app_music_trampoline() -> ! {
    user_process_entry()
}

/// Spawns the native Sovereign Music & Hi-Fi Audio Synthesizer in Ring 3.
pub fn spawn_app_music(id_security: TaskId) -> TaskId {
    let mut caps = CapabilityTable::new(12);
    caps.insert(Capability {
        id: CapabilityId(2601),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2602),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE,
        object_id: id_security.0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2603),
        cap_type: CapabilityType::TimerTickRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2604),
        cap_type: CapabilityType::HardwarePortIo,
        rights: Rights::READ | Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2605),
        cap_type: CapabilityType::FileSystemRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2606),
        cap_type: CapabilityType::FileSystemWrite,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2607),
        cap_type: CapabilityType::FrameBufferDirect,
        rights: Rights::WRITE,
        object_id: 1,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2608),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    // WHY the content index: a downloaded file is handed to this player
    // through the platform's pending-intent slot, and reading that slot is a
    // content-index read. Without the grant the platform refuses the read and
    // the dispatched audio never reaches the library.
    caps.insert(Capability {
        id: CapabilityId(2609),
        cap_type: CapabilityType::ContentIndexRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    // WHY the music app gets explicit PCM authority: it is the system player,
    // and the only way it may emit samples is to open the AC'97 stream with
    // this capability. The grant does not include SystemControl, so it still
    // cannot change power, telephony or device policy.
    caps.insert(Capability {
        id: CapabilityId(2610),
        cap_type: CapabilityType::AudioStream,
        rights: Rights::READ | Rights::WRITE,
        object_id: 0,
    }).ok();

    // WHY the clock: the app paints the platform's status band, and the band's
    // clock lane is the RTC's answer -- the band across the top of every screen shows the platform's time, and music draws it. Read-only, and without it the
    // lane is refused and stays blank rather than showing an invented time.
    caps.insert(Capability {
        id: CapabilityId(2611),
        cap_type: CapabilityType::RealtimeClockRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    let id = spawn_user_process_with_parent(
        "app_music",
        APP_MUSIC_ELF,
        caps,
        6,
        id_security,
    ).expect("Failed to spawn Music app");
    serial_println!("[OK] Spawned Task 26: app_music (Ring 3 User Mode, Isolated CR3, ID: {:?})", id);
    id
}

/// Trampoline for Sovereign File Manager App (Ring 3)
pub extern "C" fn app_file_manager_trampoline() -> ! {
    user_process_entry()
}

/// Spawns the native Sovereign File Manager & VFS Explorer in Ring 3.
pub fn spawn_app_file_manager(id_security: TaskId) -> TaskId {
    let mut caps = CapabilityTable::new(14);
    caps.insert(Capability {
        id: CapabilityId(2701),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2702),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE,
        object_id: id_security.0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2703),
        cap_type: CapabilityType::TimerTickRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2704),
        cap_type: CapabilityType::StorageRawBlock,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2704),
        cap_type: CapabilityType::HardwarePortIo,
        rights: Rights::READ | Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2705),
        cap_type: CapabilityType::FileSystemRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2706),
        cap_type: CapabilityType::FileSystemWrite,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2707),
        cap_type: CapabilityType::FrameBufferDirect,
        rights: Rights::WRITE,
        object_id: 1,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2708),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2709),
        cap_type: CapabilityType::ProcessSpawn,
        rights: Rights::INVOKE,
        object_id: 0,
    }).ok();

    // WHY the content capabilities: the file manager lists the documents the
    // platform's index holds, so the downloads the browser saved and the
    // photographs the camera wrote are the same documents the gallery shows.
    caps.insert(Capability {
        id: CapabilityId(2709),
        cap_type: CapabilityType::ContentIndexRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2710),
        cap_type: CapabilityType::ContentIntentDispatch,
        rights: Rights::INVOKE,
        object_id: 0,
    }).ok();
    // WHY the clock: the app paints the platform's status band, and the band's
    // clock lane is the RTC's answer -- the band across the top of every screen shows the platform's time, and the file manager draws it. Read-only, and without it the
    // lane is refused and stays blank rather than showing an invented time.
    caps.insert(Capability {
        id: CapabilityId(2711),
        cap_type: CapabilityType::RealtimeClockRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    let id = spawn_user_process_with_parent(
        "app_file_manager",
        APP_FILE_MANAGER_ELF,
        caps,
        6,
        id_security,
    ).expect("Failed to spawn File Manager app");
    serial_println!("[OK] Spawned Task 27: app_file_manager (Ring 3 User Mode, Isolated CR3, ID: {:?})", id);
    id
}

/// Trampoline for Sovereign Gallery App (Ring 3)
pub extern "C" fn app_gallery_trampoline() -> ! {
    user_process_entry()
}

/// Spawns the native Sovereign Gallery & Photo Studio in Ring 3.
pub fn spawn_app_gallery(id_security: TaskId) -> TaskId {
    let mut caps = CapabilityTable::new(12);
    caps.insert(Capability {
        id: CapabilityId(2801),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2802),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE,
        object_id: id_security.0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2803),
        cap_type: CapabilityType::TimerTickRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2804),
        cap_type: CapabilityType::HardwarePortIo,
        rights: Rights::READ | Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2805),
        cap_type: CapabilityType::FileSystemRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2806),
        cap_type: CapabilityType::FileSystemWrite,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2807),
        cap_type: CapabilityType::FrameBufferDirect,
        rights: Rights::WRITE,
        object_id: 1,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2808),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();

    // WHY the content capabilities: the gallery reads the platform's document
    // index so that it and the file manager describe the same documents, and
    // it dispatches intents so that a document it shows can be handed to the
    // program that declared a handler for it.
    caps.insert(Capability {
        id: CapabilityId(2809),
        cap_type: CapabilityType::ContentIndexRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2810),
        cap_type: CapabilityType::ContentIntentDispatch,
        rights: Rights::INVOKE,
        object_id: 0,
    }).ok();
    // WHY the clock: the app paints the platform's status band, and the band's
    // clock lane is the RTC's answer -- the band across the top of every screen shows the platform's time, and the gallery draws it. Read-only, and without it the
    // lane is refused and stays blank rather than showing an invented time.
    caps.insert(Capability {
        id: CapabilityId(2811),
        cap_type: CapabilityType::RealtimeClockRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    let id = spawn_user_process_with_parent(
        "app_gallery",
        APP_GALLERY_ELF,
        caps,
        6,
        id_security,
    ).expect("Failed to spawn Gallery app");
    serial_println!("[OK] Spawned Task 28: app_gallery (Ring 3 User Mode, Isolated CR3, ID: {:?})", id);
    id
}

/// Spawns the Sovereign Notes application (Ring 3).
pub fn spawn_app_notes(id_security: TaskId) -> TaskId {
    let mut caps = CapabilityTable::new(10);
    caps.insert(Capability {
        id: CapabilityId(2901),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2902),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE,
        object_id: id_security.0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2903),
        cap_type: CapabilityType::TimerTickRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2904),
        cap_type: CapabilityType::FileSystemRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2905),
        cap_type: CapabilityType::FileSystemWrite,
        rights: Rights::READ.union(Rights::WRITE),
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2906),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2907),
        cap_type: CapabilityType::IpcReceive,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2908),
        cap_type: CapabilityType::FrameBufferDirect,
        rights: Rights::WRITE,
        object_id: 1,
    }).ok();
    // WHY the clock: a note records when it was edited, and the only honest
    // source for that is the device's real-time clock. The calendar is
    // already granted RealtimeClockRead for the same reason. Without this
    // the notes app can only say "No timestamp" for every note it holds.
    caps.insert(Capability {
        id: CapabilityId(2909),
        cap_type: CapabilityType::RealtimeClockRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();

    let id = spawn_user_process_with_parent(
        "app_notes",
        APP_NOTES_ELF,
        caps,
        6,
        id_security,
    ).expect("Failed to spawn Notes app");
    serial_println!("[OK] Spawned app_notes (Ring 3 User Mode, Isolated CR3, ID: {:?})", id);
    id
}

/// Spawns the agent manager.
///
/// WHY these capabilities and no others: the app's whole job is to report
/// what the device holds, so it reads the model directory, the settings
/// store, the document index and the service registry, and it draws. It
/// writes nothing, it does not drive hardware, and it holds no authority
/// over the device beyond reading. A supervisor that could change what it
/// supervises would not be a supervisor.
///
/// WHY the content index: the search surface reports the platform's
/// document layer, and reading the index is reading a description of
/// documents rather than the documents themselves.
pub fn spawn_app_agent_manager(id_security: TaskId) -> TaskId {
    let mut caps = CapabilityTable::new(16);
    caps.insert(Capability {
        id: CapabilityId(2910),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2911),
        cap_type: CapabilityType::FrameBufferDirect,
        rights: Rights::WRITE,
        object_id: 1,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2912),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2913),
        cap_type: CapabilityType::FileSystemRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2914),
        cap_type: CapabilityType::ContentIndexRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2915),
        cap_type: CapabilityType::TimerTickRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2916),
        cap_type: CapabilityType::FileSystemWrite,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2917),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2918),
        cap_type: CapabilityType::IpcReceive,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2919),
        cap_type: CapabilityType::InferenceService,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    // WHY the app may manage the model namespace: this app is the platform's
    // model surface, and the verbs it sends -- install, remove, make resident,
    // release -- are the platform's operations on the models this device
    // holds. The grant is the resource-discovery authority, not the inference
    // authority: it says this app may decide which model the device runs, and
    // it says nothing about answering a model's question.
    caps.insert(Capability {
        id: CapabilityId(2941),
        cap_type: CapabilityType::AiResourceDiscovery,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2923),
        cap_type: CapabilityType::SearchService,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    // WHY the clock: the app draws the platform's status band, and the band's
    // clock lane is the device's wall clock or nothing. Without this grant the
    // syscall refuses the read and the lane stays blank on a device whose RTC
    // is answering for every other app on the screen.
    caps.insert(Capability {
        id: CapabilityId(2939),
        cap_type: CapabilityType::RealtimeClockRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    // WHY the app may consume a shared-memory pipe: the app is the only surface
    // that shows a model's answer, and an answer is longer than the 64 bytes an
    // IPC mailbox message carries. The service streams the bytes here and the app
    // reads them; the notice that says so is the only part that travels by IPC.
    // Consumer only, so the app can read the answer addressed to it and cannot
    // put bytes onto anyone's channel.
    caps.insert(Capability {
        id: CapabilityId(2940),
        cap_type: CapabilityType::ShmConsumer,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    // WHY the voice grant: this app is the platform's model and speech
    // surface, and its Runtime tab probes the speech endpoints to report
    // what the device actually holds. A probe reaches voiced only from a
    // task that holds the service's invocation grant, and no signed
    // manifest can name id 34 -- the minter refuses it for every
    // publisher -- so the kernel mints it here, to this audited built-in
    // client, and to no other application. The grant is exactly the
    // authority `authorize_voice_service_sender` asks the kernel for:
    // INVOKE on object 0, nothing wider.
    //
    // WHY this cannot open the microphone: capture through voiced is a
    // separate gate. A capture-flagged ASR request additionally requires
    // the sender's own AudioCapture grant (id 35), which no manifest may
    // name, no spawn site hands out, and no consent path mints (the
    // microphone consent mints HardwarePortIo 0xCA01, a different type);
    // without the flag voiced has no input source at all. The speech
    // runtimes stay fail-closed (STATUS_UNAVAILABLE) until a compliant
    // artifact and its reference verification land, so the probe can
    // report the refusal and nothing else.
    //
    // WHY the table still fits: fifteen unconditional grants plus the
    // conditional AgentTask grant below are exactly the sixteen slots
    // `CapabilityTable::new(16)` holds. A seventeenth unconditional grant
    // must resize the table, or the AgentTask insert -- last, and
    // swallowed by `.ok()` -- would fail silently.
    caps.insert(Capability {
        id: CapabilityId(2942),
        cap_type: CapabilityType::VoiceService,
        rights: Rights::INVOKE,
        object_id: 0,
    }).ok();

    let identity = crate::task::SecurityIdentity {
        package_id: "org.interos.agentmanager",
        code_digest: crate::crypto::Sha256::digest(APP_AGENT_MANAGER_ELF),
        is_system: false,
    };
    if crate::capability::permission::PERMISSION_MANAGER.lock().has_identity_permission(
        &identity, crate::capability::permission::SensitivePermission::AgentTask,
    ) {
        caps.insert(Capability {
            id: CapabilityId(2925),
            cap_type: CapabilityType::AgentTask,
            rights: Rights::INVOKE,
            object_id: 0x1F,
        }).ok();
    }

    let id = spawn_user_process_with_parent(
        "app_agent_manager",
        APP_AGENT_MANAGER_ELF,
        caps,
        6,
        id_security,
    ).expect("Failed to spawn the agent manager");
    serial_println!(
        "[OK] Spawned app_agent_manager (Ring 3 User Mode, Isolated CR3, ID: {:?})",
        id
    );
    id
}

/// Trampoline for the Agent Store app (Ring 3)
pub extern "C" fn app_agent_store_trampoline() -> ! {
    user_process_entry()
}

/// Spawns the Agent Store: the device's own package-decision app.
///
/// WHY these five capabilities and no others: the app's job is to list
/// what the platform holds (the registry, `FileSystemRead`), to list what
/// the owner's host has staged into the kernel-owned package namespace
/// (`fs_list`, `FileSystemRead`), to verify a staged artifact before the
/// person is asked about it (`verify_package`, `FileSystemRead`), to draw
/// a surface (`FrameBufferDirect`), to answer touch and navigation
/// (`EventPoll`), and to log (`SerialOutput`). Its one write is the
/// install decision itself: the `FileSystemWrite` grant is what the
/// platform's install transaction checks, and the consent for that write
/// is the person's own tap on the confirmation card the app drew -- a
/// caller-declared consent event, the same precedent the kernel's other
/// install path already runs on (Agent Manager's `install_selected` passes
/// the person's tap as `user_consent`). Kernel-brokered consent -- a
/// permission-manager gate that mints the write only after a platform
/// consent event -- is a separate, larger increment and is not claimed
/// here.
///
/// WHY the write is this wide and not narrower: the install syscall
/// (27) checks `FileSystemWrite` by type; it does not check
/// `PackageInstall` (41), which gates the APK candidate path and which a
/// `.rapp` manifest may not name -- a manifest declaring it would be
/// refused by the platform-publisher gate on the store's own container
/// build. Hardening the install syscall to require a narrower
/// install-only authority is a kernel behaviour change with its own pins,
/// tracked as a follow-up decision, not folded in silently. What the
/// grant does NOT buy: a way to write into `/packages` (the app path
/// sandbox refuses writes to that namespace), a way to stage bytes
/// (only the host's own console path can), or a way to install without
/// the kernel re-verifying the bytes it was handed.
pub fn spawn_app_agent_store(id_security: TaskId) -> TaskId {
    let mut caps = CapabilityTable::new(8);
    caps.insert(Capability {
        id: CapabilityId(2950),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2951),
        cap_type: CapabilityType::FrameBufferDirect,
        rights: Rights::WRITE,
        object_id: 1,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2952),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2953),
        cap_type: CapabilityType::FileSystemRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2955),
        cap_type: CapabilityType::PackageInstall,
        rights: Rights::READ.union(Rights::WRITE),
        object_id: 0,
    })
    .expect("failed to insert package install cap");
    caps.insert(Capability {
        id: CapabilityId(2954),
        cap_type: CapabilityType::FileSystemWrite,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();

    let id = spawn_user_process_with_parent(
        "app_agent_store",
        APP_AGENT_STORE_ELF,
        caps,
        6,
        id_security,
    ).expect("Failed to spawn the agent store");
    serial_println!(
        "[OK] Spawned app_agent_store (Ring 3 User Mode, Isolated CR3, ID: {:?})",
        id
    );
    id
}

/// Trampoline for Sovereign Video Player App (Ring 3)
pub extern "C" fn app_video_player_trampoline() -> ! {
    user_process_entry()
}

/// Spawns the native Sovereign Video Player & Media Center in Ring 3.
pub fn spawn_app_video_player(id_security: TaskId) -> TaskId {
    let mut caps = CapabilityTable::new(12);
    caps.insert(Capability {
        id: CapabilityId(2920),
        cap_type: CapabilityType::SerialOutput,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2921),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE,
        object_id: id_security.0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2922),
        cap_type: CapabilityType::TimerTickRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2923),
        cap_type: CapabilityType::HardwarePortIo,
        rights: Rights::READ | Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2924),
        cap_type: CapabilityType::FileSystemRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2925),
        cap_type: CapabilityType::FileSystemWrite,
        rights: Rights::WRITE,
        object_id: 0,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2926),
        cap_type: CapabilityType::FrameBufferDirect,
        rights: Rights::WRITE,
        object_id: 1,
    }).ok();
    caps.insert(Capability {
        id: CapabilityId(2927),
        cap_type: CapabilityType::EventPoll,
        rights: Rights::READ.union(Rights::INVOKE),
        object_id: 0,
    }).ok();
    // WHY the content index: a downloaded file is handed to this player
    // through the platform's pending-intent slot, and reading that slot is a
    // content-index read. Without the grant the platform refuses the read and
    // the dispatched video never reaches the playlist.
    caps.insert(Capability {
        id: CapabilityId(2928),
        cap_type: CapabilityType::ContentIndexRead,
        rights: Rights::READ,
        object_id: 0,
    }).ok();

    let id = spawn_user_process_with_parent(
        "app_video_player",
        APP_VIDEO_PLAYER_ELF,
        caps,
        6,
        id_security,
    ).expect("Failed to spawn Video Player app");
    serial_println!(
        "[OK] Spawned app_video_player (Ring 3 User Mode, Isolated CR3, ID: {:?})",
        id
    );
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_sensitive_ids_never_grant_unscoped_port_io_or_process_control() {
        use crate::capability::permission::SensitivePermission;

        // C2: without system platform trust, camera/microphone/location manifest
        // declarations are consent-gated and must be refused outright -- a
        // manifest can never grant them ambiently.
        for id in [4u16, 7, 8] {
            assert!(
                capabilities_from_rapp(&[id], 0x1234).is_err(),
                "manifest id {id} must not be granted without system trust"
            );
        }

        // With system platform trust they convert through the consent permission
        // space: the scoped HardwarePortIo shape for the named resource, never
        // the kernel raw type that shares the manifest number (4=HardwarePortIo
        // object 0, 7=ProcessSpawn, 8=ProcessKill).
        let table = capabilities_from_rapp_with_trust(&[4, 7, 8], 0x1234, true)
            .expect("trusted manifest sensitive ids must convert");
        for (slot, perm) in [
            (0usize, SensitivePermission::CameraCapture),
            (1usize, SensitivePermission::Microphone),
            (2usize, SensitivePermission::Location),
        ] {
            let cap = table.raw_slot(slot).expect("manifest slot present");
            let shape = perm.to_capability(TaskId(0));
            assert_eq!(cap.cap_type, shape.cap_type, "slot {slot} cap type");
            assert_eq!(cap.object_id, shape.object_id, "slot {slot} object");
            assert_eq!(cap.cap_type, CapabilityType::HardwarePortIo);
            assert_ne!(cap.object_id, 0, "sensitive grant must be scoped, not whole-bus");
        }

        // Sweep the whole declarable manifest id space under trust: no slot may
        // ever carry ProcessSpawn or ProcessKill, and any HardwarePortIo must
        // be scoped to a non-zero object (never the unscoped whole-bus object
        // 0). A camera request must therefore never yield whole-bus port I/O.
        //
        // WHY the bound is read from the ABI rather than written here: the
        // declarable id space is the contiguous ladder plus the extension
        // list, and a sweep that stopped at the old bound would quietly leave
        // the extension ids untested.
        let all: alloc::vec::Vec<u16> = (1..=crate::package::rapp::RAPP_CONTIGUOUS_CAPABILITY_ID_MAX)
            .chain(crate::package::rapp::RAPP_EXTENSION_CAPABILITY_IDS.iter().copied())
            .collect();
        let full = capabilities_from_rapp_with_trust(&all, 0x1234, true)
            .expect("full trusted manifest must convert");
        for slot in 0..full.capacity() {
            if let Some(cap) = full.raw_slot(slot) {
                assert_ne!(cap.cap_type, CapabilityType::ProcessSpawn, "slot {slot}");
                assert_ne!(cap.cap_type, CapabilityType::ProcessKill, "slot {slot}");
                if cap.cap_type == CapabilityType::HardwarePortIo {
                    assert_ne!(cap.object_id, 0, "port I/O at slot {slot} must be scoped");
                }
            }
        }
    }

    #[test]
    fn the_extension_ids_mint_the_capability_the_kernel_enforces() {
        // WHY this test: ids 31, 32, 40, 41 and 42 name the kernel's own
        // capability types, so the manifest grant must carry the same type,
        // the same rights and the same object scope the enforcing syscall
        // checks. A grant that named the right type with the wrong rights
        // would be authority the kernel then refuses, and a grant with the
        // wrong object scope would be authority over the wrong thing.
        use crate::capability::{CapabilityType, Rights};
        let cases: &[(u16, CapabilityType, Rights, u64)] = &[
            (31, CapabilityType::InferenceService, Rights::READ | Rights::INVOKE, 0),
            (32, CapabilityType::SearchService, Rights::READ | Rights::INVOKE, 0),
            (40, CapabilityType::AiResourceDiscovery, Rights::READ | Rights::INVOKE, 0),
            (41, CapabilityType::PackageInstall, Rights::READ | Rights::WRITE, 0),
            (42, CapabilityType::SurfaceCreate, Rights::WRITE, 0),
        ];
        for &(id, cap_type, rights, object_id) in cases {
            let table = capabilities_from_rapp_with_trust(&[id], 0x1234, true)
                .expect("a trusted manifest must mint the extension capability");
            let cap = table.get(0).expect("slot 0 for the requested id");
            assert_eq!(cap.cap_type, cap_type, "id {} must mint the named type", id);
            assert_eq!(cap.rights, rights, "id {} must carry the enforced rights", id);
            assert_eq!(cap.object_id, object_id, "id {} must carry the enforced scope", id);
        }
    }

    #[test]
    fn manifest_raw_block_access_is_read_only() {
        use crate::capability::{CapabilityType, Rights};
        let table = capabilities_from_rapp_with_trust(&[11], 0x1234, true)
            .expect("raw-block read authority remains declarable");
        let cap = table.get(0).expect("raw-block slot");
        assert_eq!(cap.cap_type, CapabilityType::StorageRawBlock);
        assert_eq!(cap.rights, Rights::READ);
        assert!(
            !cap.rights.contains(Rights::WRITE),
            "a manifest must not receive raw-block write authority"
        );
    }

    #[test]
    fn the_minter_refuses_every_id_the_manifest_may_not_declare() {
        // WHY these ids: 33..=39, 43 and 44 are audited per-app grants,
        // consent-gated authority, platform-only authority or authority with
        // no manifest consumer. The kernel mints the first two kinds itself
        // for the clients it audited, and a manifest must not be a second route
        // to them -- so the minter has no arm for any of them and refuses them
        // for every publisher.
        for id in [33u16, 34, 35, 36, 37, 38, 39, 43, 44] {
            assert!(
                capabilities_from_rapp(&[id], 0x1234).is_err(),
                "id {} must be refused for an ordinary publisher",
                id
            );
            assert!(
                capabilities_from_rapp_with_trust(&[id], 0x1234, true).is_err(),
                "id {} must be refused even for a platform publisher",
                id
            );
        }
    }

    #[test]
    fn the_agent_manager_spawn_mints_voice_service_and_the_ladder_still_refuses_it() {
        // WHY this test reads the spawn body instead of a live table: the
        // Agent Manager's capability table is built inside its spawn
        // function and handed to the scheduler with the process, and a host
        // test cannot spawn a real task. The spawn body is therefore the
        // evidence -- the same evidence
        // tests/test_app_capability_declaration_contract.py reads when it
        // requires the kernel to mint every capability an app exercises
        // that no manifest may name -- and the grant's rights and object
        // scope are pinned here because that contract checks only the
        // type's presence.
        let source = include_str!("user.rs");
        let start = source
            .find("pub fn spawn_app_agent_manager(")
            .expect("the Agent Manager spawn function must exist");
        let end = source[start..]
            .find("\n}\n")
            .map(|offset| start + offset)
            .expect("the Agent Manager spawn function must close");
        let body = &source[start..end];

        // The mint: the spawn path must hold VoiceService with exactly the
        // rights and object scope `authorize_voice_service_sender` asks
        // the kernel for, or voiced's check refuses the probe and the
        // refusal the QEMU journey asserts never becomes reachable.
        let voice = body
            .find("cap_type: CapabilityType::VoiceService,")
            .expect(
                "the Agent Manager spawn path must mint VoiceService: without \
                 it the app's ASR probe fails closed on a missing handle and \
                 voiced's honest refusal is never reached",
            );
        let grant = &body[voice..(voice + 220).min(body.len())];
        assert!(
            grant.contains("rights: Rights::INVOKE,"),
            "the VoiceService mint must carry exactly INVOKE, the right \
             authorize_voice_service_sender authorizes with"
        );
        assert!(
            grant.contains("object_id: 0,"),
            "the VoiceService mint must carry object 0, the scope \
             authorize_voice_service_sender checks"
        );

        // The ladder is unchanged by the mint: id 34 is kernel-mint-only,
        // so the minter must still refuse it for every publisher. A
        // manifest must never become a second route to the voice grant.
        assert!(
            capabilities_from_rapp(&[34], 0x1234).is_err(),
            "id 34 must be refused for an ordinary publisher"
        );
        assert!(
            capabilities_from_rapp_with_trust(&[34], 0x1234, true).is_err(),
            "id 34 must be refused even for a platform publisher"
        );
    }

    #[test]
    fn test_user_address_space_limit_scales_with_detected_physical_ram() {
        let ram = crate::memory::hold_detected_ram_for_test();

        // Zero detected RAM: classified as not reported, falls back to USER_ADDRESS_SPACE_LIMIT
        ram.set(0);
        assert_eq!(user_address_space_limit(), USER_ADDRESS_SPACE_LIMIT);
        assert_eq!(compute_dynamic_user_address_space_limit(0), USER_ADDRESS_SPACE_LIMIT);

        // On a 256 MiB platform: 25% reserve is 64 MiB, limit is 192 MiB
        ram.set(256 * 1024 * 1024);
        assert_eq!(user_address_space_limit(), 192 * 1024 * 1024);
        assert_eq!(compute_dynamic_user_address_space_limit(256 * 1024 * 1024), 192 * 1024 * 1024);

        // On a 512 MiB platform: 25% reserve is 128 MiB, limit is 384 MiB
        ram.set(512 * 1024 * 1024);
        assert_eq!(user_address_space_limit(), 384 * 1024 * 1024);
        assert_eq!(compute_dynamic_user_address_space_limit(512 * 1024 * 1024), 384 * 1024 * 1024);

        // On a 2 GiB platform: 25% reserve is 512 MiB, limit is 1.5 GiB (> 256 MiB)
        ram.set(2048 * 1024 * 1024);
        let limit_2gb = user_address_space_limit();
        assert_eq!(limit_2gb, 1536 * 1024 * 1024);
        assert!(limit_2gb > 256 * 1024 * 1024, "2 GiB host must lift limit beyond 256 MiB");

        // On a 4 GiB platform: 25% reserve is 1 GiB, limit is 3 GiB
        ram.set(4096 * 1024 * 1024);
        let limit_4gb = user_address_space_limit();
        assert_eq!(limit_4gb, 3072 * 1024 * 1024);
        assert!(limit_4gb > 256 * 1024 * 1024);

        // On a 128 MiB low-memory QEMU platform: 25% is 32 MiB, clamped to min 64 MiB reserve, limit is 64 MiB
        ram.set(128 * 1024 * 1024);
        assert_eq!(user_address_space_limit(), 64 * 1024 * 1024);
        assert_eq!(compute_dynamic_user_address_space_limit(128 * 1024 * 1024), 64 * 1024 * 1024);

        // On a 16 GiB platform: 25% reserve is 4 GiB, limit is 12 GiB
        ram.set(16 * 1024 * 1024 * 1024);
        let limit_16gb = user_address_space_limit();
        assert_eq!(limit_16gb, 12 * 1024 * 1024 * 1024);
        assert_eq!(compute_dynamic_user_address_space_limit(16 * 1024 * 1024 * 1024), 12 * 1024 * 1024 * 1024);
    }

    #[test]
    fn test_resource_limits_default_address_space_matches_dynamic_limit() {
        let ram = crate::memory::hold_detected_ram_for_test();
        ram.set(2048 * 1024 * 1024);
        let default_limits = crate::task::process::ResourceLimits::default();
        assert_eq!(default_limits.max_address_space_bytes, user_address_space_limit() as u64);
        assert_eq!(default_limits.max_address_space_bytes, 1536 * 1024 * 1024);
        assert!(default_limits.max_address_space_bytes > 256 * 1024 * 1024);
    }

    #[test]
    fn test_intern_package_name_bounds() {
        // Interning the same name returns the identical pointer
        let name1 = intern_package_name("org.interos.test_pkg");
        let name2 = intern_package_name("org.interos.test_pkg");
        assert_eq!(name1, "org.interos.test_pkg");
        assert_eq!(name1.as_ptr(), name2.as_ptr());

        // Oversized name is clamped to MAX_PACKAGE_NAME_LEN
        let long_name = "b".repeat(MAX_PACKAGE_NAME_LEN + 20);
        let clamped = intern_package_name(&long_name);
        assert_eq!(clamped.len(), MAX_PACKAGE_NAME_LEN);

        // ACR-14: the clamp must floor to a UTF-8 character boundary. Each
        // multi-byte case below places byte MAX_PACKAGE_NAME_LEN inside a
        // character, where the old fixed-offset slice would panic in Ring-0.
        // These cases run before the capacity stress loop below, so the
        // intern table still has room and the exact clamped prefixes are
        // observable.
        // 3-byte characters (U+65E5): 21 chars fill bytes 0..63 and the 22nd
        // spans 63..66, so the cut at 64 is mid-character and floors to 63.
        let cjk = "\u{65E5}".repeat(22);
        assert_eq!(cjk.len(), 66);
        let cjk_trunc = intern_package_name(&cjk);
        assert_eq!(cjk_trunc.len(), 63);
        assert_eq!(cjk_trunc, "\u{65E5}".repeat(21).as_str());
        // Mixed 2-byte + ASCII: 21 two-byte chars (42 B) + 21 ASCII (21 B)
        // = 63 B, then a 2-byte char spanning 63..65 puts the cut at 64
        // mid-character; it floors to 63.
        let mixed = alloc::format!(
            "{}{}{}",
            "\u{e9}".repeat(21),
            "a".repeat(21),
            "\u{e9}\u{e9}"
        );
        assert_eq!(mixed.len(), 67);
        let mixed_trunc = intern_package_name(&mixed);
        assert_eq!(mixed_trunc.len(), 63);
        assert_eq!(
            mixed_trunc,
            alloc::format!("{}{}", "\u{e9}".repeat(21), "a".repeat(21)).as_str()
        );
        // 4-byte character (U+1F600): 62 ASCII bytes, then the character
        // spans 62..66, so the cut at 64 floors to 62.
        let four_byte = alloc::format!("{}{}", "a".repeat(62), "\u{1F600}".repeat(2));
        assert_eq!(four_byte.len(), 70);
        let four_trunc = intern_package_name(&four_byte);
        assert_eq!(four_trunc.len(), 62);
        assert_eq!(four_trunc, "a".repeat(62).as_str());
        // ASCII exactly at the boundary: byte 64 is already a character
        // boundary, so the truncation is byte-for-byte the pre-fix behavior.
        let ascii_boundary = alloc::format!("{}extra", "b".repeat(MAX_PACKAGE_NAME_LEN));
        assert_eq!(
            intern_package_name(&ascii_boundary),
            "b".repeat(MAX_PACKAGE_NAME_LEN).as_str()
        );

        // Bounded capacity: when reaching MAX_INTERNED_PACKAGES, falls back safely to FALLBACK_PACKAGE_NAME
        for i in 0..MAX_INTERNED_PACKAGES + 10 {
            let pkg = alloc::format!("org.interos.stress_pkg_{}", i);
            let res = intern_package_name(&pkg);
            assert!(!res.is_empty());
        }
        let overflow = intern_package_name("org.interos.overflow_pkg_test");
        assert_eq!(overflow, FALLBACK_PACKAGE_NAME);
    }
}


// Validate all segment metadata before allocating or mapping any user frames.
// The fixed table also bounds the work needed for page-overlap checks.
fn preflight_load_segments(
    data: &[u8],
    phoff: usize,
    phnum: usize,
    entry: u64,
    user_limit: u64,
    guard_start: u64,
    guard_end: u64,
    stack_bytes: u64,
    budget: u64,
) -> Result<(), &'static str> {
    if phnum == 0 || phnum > 128 || phoff < 64 {
        return Err("Invalid program header count or offset");
    }
    let end = phoff.checked_add(phnum.checked_mul(56).ok_or("Program header size overflow")?)
        .ok_or("Program header offset overflow")?;
    if end > data.len() {
        return Err("Program header table exceeds ELF file bounds");
    }
    let mut ranges = [(0u64, 0u64); 32];
    let mut count = 0usize;
    let mut bytes = stack_bytes;
    let mut executable_entry = false;
    for ph in data[phoff..end].chunks_exact(56) {
        let kind = u32::from_le_bytes(ph[0..4].try_into().unwrap());
        let flags = u32::from_le_bytes(ph[4..8].try_into().unwrap());
        if kind == 3 || kind == 0x6474_e551 && flags & 1 != 0 {
            return Err("Unsupported interpreter or executable stack");
        }
        if kind != 1 {
            continue;
        }
        let offset = u64::from_le_bytes(ph[8..16].try_into().unwrap());
        let start = u64::from_le_bytes(ph[16..24].try_into().unwrap());
        let filesz = u64::from_le_bytes(ph[32..40].try_into().unwrap());
        let memsz = u64::from_le_bytes(ph[40..48].try_into().unwrap());
        let align = u64::from_le_bytes(ph[48..56].try_into().unwrap());
        if filesz > memsz {
            return Err("Segment file size exceeds memory size");
        }
        if memsz == 0 {
            continue;
        }
        if offset.checked_add(filesz).map_or(true, |n| n > data.len() as u64) {
            return Err("Segment file size exceeds ELF binary length");
        }
        if align > 1 && (!align.is_power_of_two() || start % align != offset % align) {
            return Err("Invalid ELF segment alignment");
        }
        let finish = start.checked_add(memsz).ok_or("Segment memory range overflow")?;
        if start < 4096 || finish > user_limit || flags & 3 == 3 {
            return Err("Invalid segment range or W^X violation");
        }
        let page_start = start & !4095;
        let page_end = finish.checked_add(4095).ok_or("Segment page alignment overflow")? & !4095;
        if page_start < guard_end && page_end > guard_start {
            return Err("ELF segment overlaps user stack or guard page");
        }
        if count == ranges.len() || ranges[..count].iter().any(|&(a, b)|
            page_start < b && page_end > a)
        {
            return Err("Too many or overlapping ELF load segments");
        }
        ranges[count] = (page_start, page_end);
        count += 1;
        bytes = bytes.checked_add(page_end - page_start).ok_or("ELF memory budget overflow")?;
        if bytes > budget {
            return Err("userspace address-space limit exceeded");
        }
        if flags & 1 != 0 && entry >= start && entry < finish {
            executable_entry = true;
        }
    }
    if !executable_entry {
        return Err("ELF entry point is not inside an executable segment");
    }
    Ok(())
}

#[cfg(test)]
mod elf_preflight_tests {
    use super::preflight_load_segments;

    fn segment(data: &mut [u8], index: usize, start: u64, memsz: u64, flags: u32) {
        let p = 64 + index * 56;
        data[p..p+4].copy_from_slice(&1u32.to_le_bytes());
        data[p+4..p+8].copy_from_slice(&flags.to_le_bytes());
        data[p+16..p+24].copy_from_slice(&start.to_le_bytes());
        data[p+40..p+48].copy_from_slice(&memsz.to_le_bytes());
    }

    fn validate(data: &[u8], count: usize, budget: u64) -> Result<(), &'static str> {
        preflight_load_segments(data, 64, count, 0x1000, 0x100000,
            0x80000, 0x90000, 4096, budget)
    }

    #[test]
    fn validates_page_rounded_budget_and_permissions_before_loading() {
        let mut data = [0u8; 176];
        segment(&mut data, 0, 0x1000, 4096, 5);
        assert_eq!(validate(&data, 1, 8192), Ok(()));
        assert!(validate(&data, 1, 8191).is_err());
        segment(&mut data, 1, 0x3001, 4096, 6);
        assert!(validate(&data, 2, 16383).is_err());
        assert_eq!(validate(&data, 2, 16384), Ok(()));
        segment(&mut data, 1, 0x3001, 4096, 7);
        assert!(validate(&data, 2, 65536).is_err());
    }

    #[test]
    fn rejects_overlapping_pages_guard_and_malformed_empty_segment() {
        let mut data = [0u8; 176];
        segment(&mut data, 0, 0x1000, 1, 5);
        segment(&mut data, 1, 0x1001, 1, 4);
        assert!(validate(&data, 2, 65536).is_err());
        segment(&mut data, 1, 0x80000, 4096, 6);
        assert!(validate(&data, 2, 65536).is_err());
        segment(&mut data, 1, 0x3000, 0, 4);
        data[64+56+32..64+56+40].copy_from_slice(&1u64.to_le_bytes());
        assert!(validate(&data, 2, 65536).is_err());
        assert!(validate(&data, 129, u64::MAX).is_err());
    }
}
