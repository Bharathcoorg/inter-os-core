// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! x86_64 Long Mode Task Context & Context Switching
//!
//! Provides the low-level hardware register state saving and restoring
//! mechanism for cooperative and preemptive multitasking.

/// 512-byte FPU/SSE legacy/streaming hardware state buffer guaranteed to have 16-byte alignment.
///
/// Hardware layout saved and restored by `FXSAVE64` and `FXRSTOR64`:
/// - Bytes 0..31: x87 FPU environment (FCW, FSW, FTW, FOP, FIP, FDP).
/// - Bytes 32..159: x87 / MMX registers ST0/MM0 .. ST7/MM7 (8 x 16-byte slots, 10 bytes used each).
/// - Bytes 160..287: SSE XMM0 .. XMM7 registers (8 x 16 bytes).
/// - Bytes 288..415: SSE XMM8 .. XMM15 registers (8 x 16 bytes in 64-bit mode).
/// - Bytes 416..511: Reserved / implementation specific.
///
/// Note on AVX / AVX-512: AVX upper halves (YMM0..YMM15 upper 128 bits) and AVX-512 (ZMM registers)
/// require `XSAVE`/`XRSTOR` and OS management via `XCR0` and `CR4.OSXSAVE`. InterOS currently operates
/// with `CR4.OSXSAVE` disabled, strictly supporting 128-bit SSE/SSE2/SSE3/SSSE3/SSE4. AVX/AVX-512 are
/// disabled at the CPU level (#UD on attempt).
///
/// Intel SDM Vol 2A: `FXSAVE` and `FXRSTOR` require memory operands to be aligned
/// on a 16-byte boundary; otherwise a General Protection exception (`#GP(0)`) is raised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(16))]
pub struct FpuState(pub [u8; 512]);

impl FpuState {
    /// Standard x87 FPU Control Word: all x87 exceptions masked, 64-bit precision, round to nearest.
    pub const DEFAULT_FCW: u16 = 0x037F;
    /// Standard SSE MXCSR: all SIMD exceptions masked, round to nearest, no reserved bits set.
    pub const DEFAULT_MXCSR: u32 = 0x1F80;
    /// Byte offset of x87/MMX ST0..ST7 register save area within the 512-byte FXSAVE64 buffer.
    pub const X87_OFFSET: usize = 32;
    /// Byte length of x87/MMX ST0..ST7 save area (8 x 16-byte slots).
    pub const X87_LEN: usize = 128;
    /// Byte offset of SSE XMM0..XMM15 register save area within the 512-byte FXSAVE64 buffer.
    pub const XMM_OFFSET: usize = 160;
    /// Byte length of SSE XMM0..XMM15 save area (16 x 16-byte registers).
    pub const XMM_LEN: usize = 256;

    /// Creates an FPU state initialized with standard masked exception control words.
    ///
    /// - FCW (bytes 0..2) = 0x037F: all x87 exceptions masked, 64-bit precision, round to nearest.
    /// - MXCSR (bytes 24..28) = 0x1F80: all SSE exceptions masked, round to nearest.
    pub const fn empty() -> Self {
        let mut data = [0u8; 512];
        let fcw = Self::DEFAULT_FCW.to_le_bytes();
        let mxcsr = Self::DEFAULT_MXCSR.to_le_bytes();
        data[0] = fcw[0];
        data[1] = fcw[1];
        data[24] = mxcsr[0];
        data[25] = mxcsr[1];
        data[26] = mxcsr[2];
        data[27] = mxcsr[3];
        Self(data)
    }

    /// Reads the x87 FPU Control Word (FCW) from bytes 0..2.
    pub const fn fcw(&self) -> u16 {
        u16::from_le_bytes([self.0[0], self.0[1]])
    }

    /// Reads the SSE MXCSR register from bytes 24..28.
    pub const fn mxcsr(&self) -> u32 {
        u32::from_le_bytes([self.0[24], self.0[25], self.0[26], self.0[27]])
    }

    /// Returns a read-only view of the XMM0..XMM15 save area (bytes 160..416).
    pub fn xmm_bytes(&self) -> &[u8] {
        &self.0[Self::XMM_OFFSET..Self::XMM_OFFSET + Self::XMM_LEN]
    }

    /// Returns a mutable view of the XMM0..XMM15 save area (bytes 160..416).
    pub fn xmm_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.0[Self::XMM_OFFSET..Self::XMM_OFFSET + Self::XMM_LEN]
    }

    /// Returns true if all 256 bytes of XMM0..XMM15 are zero.
    pub fn is_xmm_zeroed(&self) -> bool {
        self.xmm_bytes().iter().all(|&b| b == 0)
    }

    /// Volatile-zeroizes all 512 bytes of the FXSAVE64 buffer so LLVM DSE cannot
    /// elide scrubbing of dead task XMM0..XMM15 / x87 register secrets.
    pub fn zeroize(&mut self) {
        crate::crypto::zeroize_slice(&mut self.0);
    }

    /// Volatile-zeroizes all 512 bytes and restores clean initial FCW (0x037F) and MXCSR (0x1F80).
    pub fn reset_clean(&mut self) {
        self.zeroize();
        let fcw = Self::DEFAULT_FCW.to_le_bytes();
        let mxcsr = Self::DEFAULT_MXCSR.to_le_bytes();
        self.0[0] = fcw[0];
        self.0[1] = fcw[1];
        self.0[24] = mxcsr[0];
        self.0[25] = mxcsr[1];
        self.0[26] = mxcsr[2];
        self.0[27] = mxcsr[3];
    }
}

/// Static default MXCSR word (0x1F80) for RIP-relative `ldmxcsr` on Ring-3 entry.
#[no_mangle]
pub static DEFAULT_MXCSR_WORD: u32 = FpuState::DEFAULT_MXCSR;

/// CPU execution context holding the kernel stack pointer and FPU/SIMD state.
///
/// Callee-saved registers (`rbx`, `rbp`, `r12`, `r13`, `r14`, `r15`, `rflags`)
/// and the instruction pointer (`rip`) are saved directly on the task's stack.
/// Floating-point, MMX, and SSE (`xmm0..xmm15`) registers are saved to `fxsave_area`.
#[derive(Debug, Clone, Copy)]
#[repr(C, align(16))]
pub struct TaskContext {
    /// Saved kernel stack pointer pointing to the top of the preserved register frame.
    pub rsp: u64,
    /// 16-byte alignment padding.
    pub _pad: u64,
    /// 512-byte FXSAVE/FXRSTOR hardware state buffer (offset 16, 16-byte aligned).
    pub fxsave_area: FpuState,
}

// Compile-time verification of struct layout requirements for FXSAVE64/FXRSTOR64
const _: () = {
    assert!(core::mem::align_of::<TaskContext>() == 16);
    assert!(core::mem::align_of::<FpuState>() == 16);
    assert!(core::mem::offset_of!(TaskContext, fxsave_area) == 16);
    assert!(core::mem::size_of::<TaskContext>() % 16 == 0);
    // The saved callee-saved GPR frame is 7 pushed slots (rflags + r15..rbx),
    // exactly the pushes `switch_context` performs before storing RSP into the
    // context; keep the byte length tied to the slot count.
    assert!(TaskContext::SAVED_GPR_FRAME_LEN == TaskContext::SAVED_GPR_FRAME_SLOTS * 8);
};

impl TaskContext {
    /// Creates an empty context with null stack pointer and sanitized initial FPU state.
    pub const fn empty() -> Self {
        Self {
            rsp: 0,
            _pad: 0,
            fxsave_area: FpuState::empty(),
        }
    }

    /// Volatile-zeroizes the saved FPU/SSE/XMM register state.
    pub fn zeroize_fpu(&mut self) {
        self.fxsave_area.zeroize();
    }

    /// Number of 8-byte slots in the callee-saved register frame `switch_context`
    /// pushes onto the task's kernel stack: rflags, r15, r14, r13, r12, rbp, rbx —
    /// laid out low-to-high at `rsp` (rflags lowest), exactly the slots
    /// `create_initial` preloads for a fresh task. The return-address slot above
    /// them is switch machinery, not a register save, and stays outside the
    /// bounded scrub.
    pub const SAVED_GPR_FRAME_SLOTS: usize = 7;

    /// Byte length of the saved callee-saved GPR frame (7 x 8 = 56 bytes).
    pub const SAVED_GPR_FRAME_LEN: usize = 56;

    /// Volatile-zeroizes the full saved general-purpose context of a task being
    /// retired to a terminal state: the 56-byte callee-saved frame (rflags,
    /// r15..rbx) that `switch_context` leaves on the task's kernel stack at
    /// `rsp`, plus the saved `rsp`/`_pad` fields in this context. This is the
    /// x86 counterpart of the aarch64/riscv64 whole-context sweeps
    /// (`ArmContext::zeroize` / `RiscvContext::zeroize`), which zero the GPR
    /// banks and `sp` together with the vector bank at every terminal
    /// transition. On x86 the GPR half of the context lives on the stack, so
    /// `zeroize_fpu` alone would leave a Zombie TCB holding kernel/user pointer
    /// values in its saved frame until the slot and stack are reused — the same
    /// remanence window the FPU scrub closes.
    ///
    /// WHY each guard fails closed (no fault, no wild write — the terminate
    /// path runs under the scheduler lock and must stay panic-safe):
    /// - `stack_base`/`stack_len` describe the task's OWN kernel stack. The
    ///   frame is zeroized only when it lies entirely inside that range; a null
    ///   `rsp` (task 0 / never-initialized context) or an out-of-range `rsp` is
    ///   skipped, never dereferenced.
    /// - `live_stack_start` is the lowest address of live stack frames at the
    ///   moment of the call: the caller's RSP for the currently-running task,
    ///   or `usize::MAX` for a quiescent task that is not executing. A task
    ///   exiting itself runs its termination chain on that very kernel stack,
    ///   so a saved frame the chain has descended into is live data — zeroizing
    ///   it would corrupt the running termination path. When the frame is not
    ///   entirely below the boundary, the chain has already overwritten the
    ///   residue, so there is nothing left to scrub. For a quiescent target the
    ///   boundary admits any in-bounds frame.
    ///
    /// The `rsp`/`_pad` fields are dead TCB data at any terminal transition (no
    /// path reads a Zombie's saved RSP: `switch_context_discard_prev` restores
    /// only the incoming context and reap drops the TCB), so they are always
    /// zeroized. Returns true only when the stack frame was zeroized.
    pub fn zeroize_saved_gprs(
        &mut self,
        stack_base: usize,
        stack_len: usize,
        live_stack_start: usize,
    ) -> bool {
        let saved_rsp = self.rsp as usize;

        // 1. Saved rsp/_pad fields: dead at terminal transitions, scrubbed with
        //    the same volatile-write mechanism as the FPU area.
        crate::crypto::zeroize_slice(unsafe {
            core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(self.rsp).cast::<u8>(), 8)
        });
        crate::crypto::zeroize_slice(unsafe {
            core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(self._pad).cast::<u8>(), 8)
        });

        // 2. Stack-resident callee-saved frame: bounds- and liveness-checked.
        if saved_rsp == 0 || stack_len == 0 {
            return false;
        }
        let frame_len = Self::SAVED_GPR_FRAME_LEN;
        let Some(frame_off) = saved_rsp.checked_sub(stack_base) else {
            return false;
        };
        let Some(frame_end_off) = frame_off.checked_add(frame_len) else {
            return false;
        };
        if frame_end_off > stack_len {
            return false;
        }
        if saved_rsp
            .checked_add(frame_len)
            .map_or(true, |end| end > live_stack_start)
        {
            return false;
        }
        let frame = unsafe { core::slice::from_raw_parts_mut(saved_rsp as *mut u8, frame_len) };
        crate::crypto::zeroize_slice(frame);
        true
    }

    /// Terminal-transition scrub for the CURRENTLY RUNNING task (the
    /// `prepare_terminate` path): captures the live RSP — the deepest live-frame
    /// boundary on this very kernel stack — and delegates to
    /// [`TaskContext::zeroize_saved_gprs`]. The `asm!` RSP read follows the same
    /// pattern as the scheduler's stack high-water sampler.
    pub fn zeroize_saved_gprs_running(&mut self, stack: &[u8]) -> bool {
        let live_rsp: usize;
        unsafe {
            core::arch::asm!(
                "mov {}, rsp",
                out(reg) live_rsp,
                options(nomem, nostack, preserves_flags)
            );
        }
        self.zeroize_saved_gprs(stack.as_ptr() as usize, stack.len(), live_rsp)
    }

    /// Returns true if `fxsave_area` meets the 16-byte alignment required by `FXSAVE64`/`FXRSTOR64`.
    pub fn is_fxsave_aligned(&self) -> bool {
        (&self.fxsave_area as *const FpuState as usize) % 16 == 0
    }

    /// Initializes a task's stack frame so that a context switch to this context
    /// pops all registers and executes `entry_point`.
    ///
    /// The stack memory buffer must remain valid for the duration of the task.
    pub unsafe fn create_initial(stack_slice: &mut [u8], entry_point: extern "C" fn() -> !) -> Self {
        let stack_top = stack_slice.as_ptr() as usize + stack_slice.len();

        // 16-byte align the top of stack
        let aligned_top = (stack_top & !0xF) as *mut u64;

        // AMD64 System V ABI requirement:
        // When control transfers to a function entry point, (rsp + 8) % 16 == 0
        // (because a normal `call` instruction pushes the 8-byte return address).
        // If we jump/ret directly with rsp % 16 == 0, compiler prologues expecting
        // (rsp + 8) % 16 == 0 will result in misaligned stack offsets for SSE / local variables.
        //
        // Frame layout below aligned_top:
        // [aligned_top - 1] = 0 (dummy return address; after `ret`, RSP will point here, so rsp % 16 == 8)
        // [aligned_top - 2] = entry_point (popped by `switch_context`'s `ret`)
        // [aligned_top - 3] = rbx (0)
        // [aligned_top - 4] = rbp (0)
        // [aligned_top - 5] = r12 (0)
        // [aligned_top - 6] = r13 (0)
        // [aligned_top - 7] = r14 (0)
        // [aligned_top - 8] = r15 (0)
        // [aligned_top - 9] = rflags (0x0202: Interrupts Enabled)

        let frame = aligned_top.sub(9);
        *aligned_top.sub(1) = 0;                      // Dummy return slot
        *frame.add(7) = entry_point as usize as u64; // Return address for `ret`
        *frame.add(6) = 0;                          // rbx
        *frame.add(5) = 0;                          // rbp
        *frame.add(4) = 0;                          // r12
        *frame.add(3) = 0;                          // r13
        *frame.add(2) = 0;                          // r14
        *frame.add(1) = 0;                          // r15
        *frame.add(0) = 0x0202;                     // rflags (IF = 1)

        Self {
            rsp: frame as usize as u64,
            _pad: 0,
            fxsave_area: FpuState::empty(),
        }
    }
}

/// Detailed CPU SIMD / FPU hardware capability matrix detected via CPUID.
///
/// Intel/AMD Architecture Clarification:
/// Setting `CR4.OSFXSR` enables the execution of `FXSAVE`/`FXRSTOR` instructions and
/// establishes the 128-bit SSE execution environment (enabling access to XMM0..XMM15).
/// Setting `CR4.OSXMMEXCPT` configures unmasked SIMD floating-point exceptions to route
/// to the `#XM` exception vector (19) rather than `#UD`.
///
/// Crucially, neither `CR4.OSFXSR` nor `CR4.OSXMMEXCPT` independently enables instruction
/// set extensions SSE3, SSSE3, SSE4.1, or SSE4.2. Availability of these instruction set
/// extensions is governed strictly by silicon hardware capability reported via `CPUID.1.ECX`.
///
/// Furthermore, AVX (256-bit YMM) and AVX-512 (512-bit ZMM) require `XSAVE`/`XRSTOR`, `XCR0`,
/// and `CR4.OSXSAVE`. Because `FXSAVE64` only preserves 128-bit XMM registers, InterOS
/// intentionally keeps `CR4.OSXSAVE` (bit 18) CLEARED (0). This ensures that any attempt
/// by user or kernel code to execute VEX/EVEX instructions traps immediately to `#UD`,
/// preventing silent register corruption across context switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuSimdCapabilities {
    /// FXSAVE and FXRSTOR instructions supported (CPUID.1.EDX[24])
    pub fxsr: bool,
    /// Streaming SIMD Extensions (SSE) (CPUID.1.EDX[25])
    pub sse: bool,
    /// Streaming SIMD Extensions 2 (SSE2) (CPUID.1.EDX[26])
    pub sse2: bool,
    /// Streaming SIMD Extensions 3 (SSE3 / Prescott) (CPUID.1.ECX[0])
    pub sse3: bool,
    /// Supplemental Streaming SIMD Extensions 3 (SSSE3) (CPUID.1.ECX[9])
    pub ssse3: bool,
    /// Streaming SIMD Extensions 4.1 (SSE4.1) (CPUID.1.ECX[19])
    pub sse4_1: bool,
    /// Streaming SIMD Extensions 4.2 (SSE4.2) (CPUID.1.ECX[20])
    pub sse4_2: bool,
    /// XSAVE / XRSTOR hardware support (CPUID.1.ECX[26])
    pub xsave_hardware: bool,
    /// OSXSAVE enabled in CR4 (CPUID.1.ECX[27])
    pub osxsave: bool,
    /// Advanced Vector Extensions (AVX) silicon capability (CPUID.1.ECX[28])
    pub avx_hardware: bool,
    /// Advanced Vector Extensions 2 (AVX2) silicon capability (CPUID.7.0.EBX[5])
    pub avx2_hardware: bool,
    /// AVX-512 Foundation (AVX512F) silicon capability (CPUID.7.0.EBX[16])
    pub avx512f_hardware: bool,
    /// Whether AVX is enabled by InterOS kernel policy (strictly false: CR4.OSXSAVE is 0)
    pub avx_os_enabled: bool,
    /// Whether AVX-512 is enabled by InterOS kernel policy (strictly false: CR4.OSXSAVE is 0)
    pub avx512_os_enabled: bool,
}

impl CpuSimdCapabilities {
    /// Decodes raw CPUID register outputs into the structured capability matrix.
    pub const fn decode(edx1: u32, ecx1: u32, ebx7: u32) -> Self {
        let fxsr = (edx1 & (1 << 24)) != 0;
        let sse = (edx1 & (1 << 25)) != 0;
        let sse2 = (edx1 & (1 << 26)) != 0;
        let sse3 = (ecx1 & (1 << 0)) != 0;
        let ssse3 = (ecx1 & (1 << 9)) != 0;
        let sse4_1 = (ecx1 & (1 << 19)) != 0;
        let sse4_2 = (ecx1 & (1 << 20)) != 0;
        let xsave_hardware = (ecx1 & (1 << 26)) != 0;
        let osxsave = (ecx1 & (1 << 27)) != 0;
        let avx_hardware = (ecx1 & (1 << 28)) != 0;
        let avx2_hardware = (ebx7 & (1 << 5)) != 0;
        let avx512f_hardware = (ebx7 & (1 << 16)) != 0;

        // Platform truth contract: AVX and AVX-512 require XSAVE/XRSTOR and XCR0 management.
        // InterOS keeps CR4.OSXSAVE cleared, meaning AVX/AVX-512 instructions trigger #UD.
        Self {
            fxsr,
            sse,
            sse2,
            sse3,
            ssse3,
            sse4_1,
            sse4_2,
            xsave_hardware,
            osxsave,
            avx_hardware,
            avx2_hardware,
            avx512f_hardware,
            avx_os_enabled: false,
            avx512_os_enabled: false,
        }
    }
}

/// Queries CPUID leaf 1 (EDX, ECX) and leaf 7.0 (EBX) to detect the exact hardware SIMD matrix.
pub fn detect_cpu_simd() -> CpuSimdCapabilities {
    #[cfg(all(target_arch = "x86_64", not(test)))]
    unsafe {
        let (edx1, ecx1): (u32, u32);
        core::arch::asm!(
            "mov {tmp}, rbx",
            "mov eax, 1",
            "cpuid",
            "mov rbx, {tmp}",
            lateout("edx") edx1,
            lateout("ecx") ecx1,
            out("eax") _,
            tmp = out(reg) _,
            options(nomem, nostack)
        );

        let ebx7: u32;
        core::arch::asm!(
            "mov {tmp}, rbx",
            "mov eax, 7",
            "xor ecx, ecx",
            "cpuid",
            "mov {0:e}, ebx",
            "mov rbx, {tmp}",
            out(reg) ebx7,
            out("eax") _,
            out("ecx") _,
            out("edx") _,
            tmp = out(reg) _,
            options(nomem, nostack)
        );

        CpuSimdCapabilities::decode(edx1, ecx1, ebx7)
    }
    #[cfg(any(not(target_arch = "x86_64"), test))]
    {
        CpuSimdCapabilities::decode(
            (1 << 24) | (1 << 25) | (1 << 26),
            (1 << 0) | (1 << 9) | (1 << 19) | (1 << 20) | (1 << 26) | (1 << 28),
            (1 << 5) | (1 << 16),
        )
    }
}

/// Returns whether the CPU reports support for FXSAVE/FXRSTOR via CPUID.1.EDX[bit 24].
pub fn cpu_supports_fxsave() -> bool {
    detect_cpu_simd().fxsr
}

/// Validates that the CPU meets InterOS's mandatory FXSAVE64/SSE2/AVX-disabled contract.
///
/// Fails closed if FXSR, SSE, or SSE2 is missing (without which `FXSAVE64`/`FXRSTOR64`
/// or 128-bit XMM sanitization instructions would fault with `#UD`), or if OS-level AVX
/// state were ever reported enabled while the kernel only saves 128-bit FXSAVE state.
pub fn validate_fxsr_requirements(caps: &CpuSimdCapabilities) -> Result<(), &'static str> {
    if !caps.fxsr {
        return Err("CPU does not support FXSAVE/FXRSTOR (CPUID.1.EDX[24] = 0)");
    }
    if !caps.sse {
        return Err("CPU does not support SSE (CPUID.1.EDX[25] = 0)");
    }
    if !caps.sse2 {
        return Err("CPU does not support SSE2 (CPUID.1.EDX[26] = 0)");
    }
    if caps.avx_os_enabled || caps.avx512_os_enabled {
        return Err("OS AVX/AVX-512 policy must remain disabled while context switch uses FXSAVE64");
    }
    Ok(())
}

/// Ensures CPU CR4 and CR0 control registers have FXSAVE/FXRSTOR and SSE enabled.
///
/// Invariants:
/// - CPUID reports FXSR, SSE, and SSE2 support (fails closed via panic otherwise).
/// - CR0.EM (bit 2) is cleared (FPU emulation off; native FPU/SSE execution allowed).
/// - CR0.TS (bit 3) is cleared (task switch flag off).
/// - CR0.MP (bit 1) is set (monitor coprocessor).
/// - CR0.NE (bit 5) is set (native numeric exceptions via #MF rather than legacy IRQ13).
/// - CR4.OSFXSR (bit 9) is set (enables FXSAVE/FXRSTOR instructions and 128-bit XMM).
/// - CR4.OSXMMEXCPT (bit 10) is set (unmasked SIMD exceptions trigger #XM exception).
/// - CR4.OSXSAVE (bit 18) strictly remains cleared (AVX/XSAVE disabled, trapping VEX to #UD).
/// - Hardware x87/SSE state is immediately loaded from `FpuState::empty()` (FCW=0x037F,
///   MXCSR=0x1F80, XMM0..XMM15=0) so firmware/bootloader state cannot leak into Task 0.
pub fn init_fpu() {
    let caps = detect_cpu_simd();
    crate::serial_println!(
        "[FPU] CPU SIMD Matrix: FXSR={} SSE={} SSE2={} SSE3={} SSSE3={} SSE4.1={} SSE4.2={} XSAVE_HW={} AVX_HW={} AVX2_HW={} AVX512F_HW={}",
        caps.fxsr, caps.sse, caps.sse2, caps.sse3, caps.ssse3, caps.sse4_1, caps.sse4_2,
        caps.xsave_hardware, caps.avx_hardware, caps.avx2_hardware, caps.avx512f_hardware
    );
    crate::serial_println!(
        "[FPU] AVX Policy: AVX_OS_ENABLED={} AVX512_OS_ENABLED={} (CR4.OSXSAVE=0 enforced)",
        caps.avx_os_enabled, caps.avx512_os_enabled
    );

    #[cfg(all(target_arch = "x86_64", not(test)))]
    unsafe {
        if let Err(reason) = validate_fxsr_requirements(&caps) {
            crate::serial_println!("[FPU] FATAL: {}", reason);
            panic!("[FPU] FATAL: {}", reason);
        }

        let mut cr0: u64;
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        // Clear EM (bit 2) and TS (bit 3), set MP (bit 1) and NE (bit 5)
        cr0 &= !((1u64 << 2) | (1u64 << 3));
        cr0 |= (1u64 << 1) | (1u64 << 5);
        core::arch::asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack, preserves_flags));

        let mut cr4: u64;
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        // Set OSFXSR (bit 9) and OSXMMEXCPT (bit 10), ensure OSXSAVE (bit 18) is cleared
        cr4 |= (1u64 << 9) | (1u64 << 10);
        cr4 &= !(1u64 << 18);
        core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack, preserves_flags));

        // Load clean initial x87/SSE/XMM hardware state (FCW=0x037F, MXCSR=0x1F80, XMM0..15=0)
        // so any residual firmware/bootloader SIMD state is scrubbed before Task 0 runs.
        let clean = FpuState::empty();
        core::arch::asm!(
            "fxrstor64 [{}]",
            in(reg) &clean,
            options(nostack, preserves_flags)
        );
    }
}

/// Performs a low-level hardware context switch between two tasks.
///
/// Saves callee-saved registers, RFLAGS, and FPU/SSE state of the current task,
/// stores the current RSP into `*prev`, then loads RSP and restores FPU/SSE and
/// registers from `*next`, sanitizes scratch registers to prevent information leakage,
/// and returns (`ret`) into the new task.
#[unsafe(naked)]
pub unsafe extern "C" fn switch_context(prev: *mut TaskContext, next: *const TaskContext) {
    core::arch::naked_asm!(
        // Save current task's callee-saved registers and flags to current stack
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "pushfq",

        // Store current stack pointer to prev.rsp
        "mov [rdi], rsp",

        // Save current task's FPU / SSE / XMM state to prev.fxsave_area (offset 16)
        "fxsave64 [rdi + 16]",

        // Load new stack pointer from next.rsp
        "mov rsp, [rsi]",

        // Restore new task's FPU / SSE / XMM state from next.fxsave_area (offset 16)
        "fxrstor64 [rsi + 16]",

        // Restore new task's flags and callee-saved registers from new stack
        "popfq",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",

        // Sanitize scratch / caller-saved registers to prevent kernel pointer leakage
        // (prev and next in rdi/rsi) and cross-task data remanence
        "xor eax, eax",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor esi, esi",
        "xor edi, edi",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",

        // Return into next task (pops instruction pointer from stack)
        "ret"
    );
}

/// Switches from a terminating task to `next` WITHOUT saving the departing task's
/// CPU or FPU/SSE state.
///
/// WHY this exists instead of calling `switch_context(prev, next)` on termination:
/// `prepare_terminate()` volatile-zeroizes the exiting task's saved context —
/// the `fxsave_area` and the stack-resident callee-saved GPR frame — before
/// releasing the scheduler lock. Calling `switch_context` afterwards would execute
/// `fxsave64 [prev + 16]` and write the dying task's live XMM0..XMM15 registers
/// right back into its Zombie TCB. Discarding `prev` and immediately executing
/// `fxrstor64 [rdi + 16]` replaces all live hardware SIMD/FPU registers with
/// `next`'s state while leaving the Zombie TCB's saved context scrubbed.
#[unsafe(naked)]
pub unsafe extern "C" fn switch_context_discard_prev(next: *const TaskContext) -> ! {
    core::arch::naked_asm!(
        // Load incoming task's kernel stack pointer from next.rsp
        "mov rsp, [rdi]",

        // Immediately overwrite live CPU FPU / SSE / XMM0..XMM15 state from next.fxsave_area (offset 16)
        "fxrstor64 [rdi + 16]",

        // Restore incoming task's flags and callee-saved registers from its stack
        "popfq",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",

        // Sanitize all scratch / caller-saved registers (including next pointer in rdi)
        "xor eax, eax",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor esi, esi",
        "xor edi, edi",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",

        // Return into next task
        "ret"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_task_context_and_fpu_state_alignment() {
        assert_eq!(core::mem::align_of::<TaskContext>(), 16);
        assert_eq!(core::mem::align_of::<FpuState>(), 16);
        assert_eq!(core::mem::offset_of!(TaskContext, fxsave_area), 16);
        assert_eq!(core::mem::size_of::<TaskContext>() % 16, 0);

        let ctx = TaskContext::empty();
        assert_eq!(ctx.fxsave_area.0[0], 0x7F);
        assert_eq!(ctx.fxsave_area.0[1], 0x03);
        assert_eq!(ctx.fxsave_area.0[24], 0x80);
        assert_eq!(ctx.fxsave_area.0[25], 0x1F);
    }

    #[test]
    fn test_cpu_simd_capabilities_decoding_and_avx_policy() {
        // Case 1: Baseline x86_64 CPU with only FXSR, SSE, SSE2
        let caps_base = CpuSimdCapabilities::decode(
            (1 << 24) | (1 << 25) | (1 << 26),
            0,
            0,
        );
        assert!(caps_base.fxsr);
        assert!(caps_base.sse);
        assert!(caps_base.sse2);
        assert!(!caps_base.sse3);
        assert!(!caps_base.ssse3);
        assert!(!caps_base.sse4_1);
        assert!(!caps_base.sse4_2);
        assert!(!caps_base.avx_hardware);
        assert!(!caps_base.avx_os_enabled);
        assert!(!caps_base.avx512_os_enabled);

        // Case 2: Advanced modern CPU with SSE4.2, AVX, AVX2, AVX512F silicon
        let caps_adv = CpuSimdCapabilities::decode(
            (1 << 24) | (1 << 25) | (1 << 26),
            (1 << 0) | (1 << 9) | (1 << 19) | (1 << 20) | (1 << 26) | (1 << 28),
            (1 << 5) | (1 << 16),
        );
        assert!(caps_adv.fxsr);
        assert!(caps_adv.sse3);
        assert!(caps_adv.ssse3);
        assert!(caps_adv.sse4_1);
        assert!(caps_adv.sse4_2);
        assert!(caps_adv.xsave_hardware);
        assert!(caps_adv.avx_hardware);
        assert!(caps_adv.avx2_hardware);
        assert!(caps_adv.avx512f_hardware);

        // Platform truth contract: Even on modern AVX-512 silicon, OS policy
        // keeps AVX and AVX-512 disabled because FXSAVE only saves 128-bit XMM.
        assert!(!caps_adv.avx_os_enabled);
        assert!(!caps_adv.avx512_os_enabled);
    }

    #[test]
    fn test_fpu_state_initial_fcw_mxcsr_and_zeroed_xmm_x87() {
        let mut stack = alloc::vec![0u8; 4096];
        extern "C" fn dummy_entry() -> ! {
            loop {
                core::hint::spin_loop();
            }
        }

        let ctx = unsafe { TaskContext::create_initial(&mut stack, dummy_entry) };
        assert!(ctx.is_fxsave_aligned(), "fxsave_area must be 16-byte aligned for FXSAVE64/FXRSTOR64");
        assert_eq!((&ctx as *const TaskContext as usize) % 16, 0);
        assert_eq!(ctx.fxsave_area.fcw(), FpuState::DEFAULT_FCW);
        assert_eq!(ctx.fxsave_area.mxcsr(), FpuState::DEFAULT_MXCSR);
        // No reserved high MXCSR bits (bits 16..31) may be set (would #GP on FXRSTOR64)
        assert_eq!(ctx.fxsave_area.mxcsr() & 0xFFFF_0000, 0);
        // All XMM0..XMM15 (256 bytes) and x87 ST0..ST7 (128 bytes) must be zeroed
        assert!(ctx.fxsave_area.is_xmm_zeroed());
        assert!(
            ctx.fxsave_area.0[FpuState::X87_OFFSET..FpuState::X87_OFFSET + FpuState::X87_LEN]
                .iter()
                .all(|&b| b == 0)
        );
    }

    #[test]
    fn test_fpu_state_zeroize_and_reset_scrubs_all_xmm_secrets() {
        let mut ctx = TaskContext::empty();
        // Adversarially poison all 512 bytes (FCW, MXCSR, ST0..ST7, XMM0..XMM15, reserved)
        for (i, byte) in ctx.fxsave_area.0.iter_mut().enumerate() {
            *byte = ((i as u8).wrapping_mul(0x37)) ^ 0xA5;
        }
        assert!(!ctx.fxsave_area.is_xmm_zeroed());

        // zeroize_fpu must scrub every single byte via volatile writes
        ctx.zeroize_fpu();
        assert!(
            ctx.fxsave_area.0.iter().all(|&b| b == 0),
            "zeroize_fpu must scrub all 512 bytes of fxsave_area"
        );

        // Poison again and verify reset_clean scrubs secrets and restores FCW/MXCSR
        ctx.fxsave_area.xmm_bytes_mut().fill(0xFE);
        ctx.fxsave_area.reset_clean();
        assert!(ctx.fxsave_area.is_xmm_zeroed());
        assert_eq!(ctx.fxsave_area.fcw(), FpuState::DEFAULT_FCW);
        assert_eq!(ctx.fxsave_area.mxcsr(), FpuState::DEFAULT_MXCSR);
    }

    #[test]
    fn test_zeroize_saved_gprs_scrubs_frame_and_respects_bounds_and_liveness() {
        // A heap buffer standing in for the task's kernel stack (the existing
        // test pattern above allocates stacks the same way), with the saved
        // frame placed at a known offset inside it.
        let mut stack = alloc::vec![0x5Au8; 256];
        let base = stack.as_mut_ptr() as usize;
        let frame_addr = base + 128;
        // Poison the 7-slot callee-saved frame AND the return-address slot above
        // it (the return slot is switch machinery, outside the bounded scrub).
        unsafe {
            core::slice::from_raw_parts_mut(frame_addr as *mut u8, 64).fill(0xEF);
        }
        let mut ctx = TaskContext {
            rsp: frame_addr as u64,
            _pad: 0,
            fxsave_area: FpuState::empty(),
        };

        // Quiescent target (live_stack_start = usize::MAX): the in-bounds frame
        // and the dead rsp/_pad fields are zeroized; the return-address slot is not.
        assert!(ctx.zeroize_saved_gprs(base, stack.len(), usize::MAX));
        assert!(
            unsafe {
                core::slice::from_raw_parts(frame_addr as *const u8, TaskContext::SAVED_GPR_FRAME_LEN)
            }
            .iter()
            .all(|&b| b == 0),
            "the saved callee-saved GPR frame must be zeroized for a quiescent task"
        );
        assert_eq!(ctx.rsp, 0, "the saved RSP field must be zeroized at terminal transition");
        assert_eq!(ctx._pad, 0);
        assert_eq!(
            unsafe {
                ((frame_addr + TaskContext::SAVED_GPR_FRAME_LEN) as *const u64).read_unaligned()
            },
            0xEFEFEFEFEFEFEFEF,
            "the return-address slot above the GPR frame is outside the bounded scrub"
        );

        // Null rsp (task 0 / never-initialized context): fail closed, no fault.
        let mut ctx_null = TaskContext::empty();
        assert!(!ctx_null.zeroize_saved_gprs(base, stack.len(), usize::MAX));

        // rsp outside the stack bounds: fail closed.
        let mut ctx_outside = TaskContext {
            rsp: (base + stack.len() + 64) as u64,
            _pad: 0,
            fxsave_area: FpuState::empty(),
        };
        assert!(!ctx_outside.zeroize_saved_gprs(base, stack.len(), usize::MAX));

        // Frame NOT entirely below the live-stack boundary (the exit chain has
        // descended into it): skipped — the bytes are live termination-path
        // data, and the register residue beneath them is already overwritten.
        stack.fill(0x5A);
        unsafe {
            core::slice::from_raw_parts_mut(frame_addr as *mut u8, TaskContext::SAVED_GPR_FRAME_LEN)
                .fill(0xC3);
        }
        let mut ctx_live = TaskContext {
            rsp: frame_addr as u64,
            _pad: 0,
            fxsave_area: FpuState::empty(),
        };
        assert!(!ctx_live.zeroize_saved_gprs(base, stack.len(), frame_addr));
        assert!(
            unsafe {
                core::slice::from_raw_parts(frame_addr as *const u8, TaskContext::SAVED_GPR_FRAME_LEN)
            }
            .iter()
            .all(|&b| b == 0xC3),
            "a frame entangled with the live stack must be left untouched"
        );

        // Frame entirely below the boundary (boundary == frame end): zeroized.
        let mut ctx_below = TaskContext {
            rsp: frame_addr as u64,
            _pad: 0,
            fxsave_area: FpuState::empty(),
        };
        assert!(ctx_below.zeroize_saved_gprs(
            base,
            stack.len(),
            frame_addr + TaskContext::SAVED_GPR_FRAME_LEN
        ));
        assert!(
            unsafe {
                core::slice::from_raw_parts(frame_addr as *const u8, TaskContext::SAVED_GPR_FRAME_LEN)
            }
            .iter()
            .all(|&b| b == 0)
        );
    }

    #[test]
    fn test_fxsr_requirements_enforced_rejects_missing_features_or_avx_os() {
        // Baseline valid CPU: FXSR + SSE + SSE2, AVX OS disabled
        let valid_base = CpuSimdCapabilities::decode((1 << 24) | (1 << 25) | (1 << 26), 0, 0);
        assert!(validate_fxsr_requirements(&valid_base).is_ok());

        // Missing FXSR (EDX[24] = 0) -> must fail closed
        let no_fxsr = CpuSimdCapabilities::decode((1 << 25) | (1 << 26), 0, 0);
        assert!(validate_fxsr_requirements(&no_fxsr).is_err());

        // Missing SSE (EDX[25] = 0) -> must fail closed
        let no_sse = CpuSimdCapabilities::decode((1 << 24) | (1 << 26), 0, 0);
        assert!(validate_fxsr_requirements(&no_sse).is_err());

        // Missing SSE2 (EDX[26] = 0) -> must fail closed
        let no_sse2 = CpuSimdCapabilities::decode((1 << 24) | (1 << 25), 0, 0);
        assert!(validate_fxsr_requirements(&no_sse2).is_err());

        // Forged/invalid OS AVX enabled while using FXSAVE64 -> must fail closed
        let mut bad_avx_os = valid_base;
        bad_avx_os.avx_os_enabled = true;
        assert!(validate_fxsr_requirements(&bad_avx_os).is_err());

        let mut bad_avx512_os = valid_base;
        bad_avx512_os.avx512_os_enabled = true;
        assert!(validate_fxsr_requirements(&bad_avx512_os).is_err());
    }
}
