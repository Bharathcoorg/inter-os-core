// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! RISC-V Platform-Level Interrupt Controller (PLIC) Driver
//!
//! Targets the SiFive `sifive,plic-1.0` / `riscv,plic0` controller found on the
//! QEMU `virt` board (and SiFive/StarFive/T-Head SoCs). Implements the full
//! register surface required to route external interrupts to S-mode:
//! source priority, per-context enable bits, per-context threshold, and the
//! claim/complete handshake.
//!
//! The controller base address is taken from the parsed DTB (`fdt::board_info`)
//! and only falls back to the documented QEMU `virt` base when no DTB was
//! available. External interrupts (`scause` code 9) are claimed here, handed
//! to the handler registered for the source, and completed: the handshake is
//! claim -> handler -> complete, so a level-triggered device condition is
//! cleared before the controller is told the interrupt is done.
//!
//! [`register_handler`] stores the handler in a fixed table indexed by source
//! id, then sets its priority and enables it for the supervisor context of
//! the registering hart. A source with no registered handler keeps the
//! historical record-and-complete behavior: the claim is counted
//! ([`claim_count`]) and stays visible in [`last_claimed_irq`], then is
//! completed unserviced. The first registered handler is the UART0
//! line-status source; see `input_queue::init_uart_irq`.

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// QEMU `virt` PLIC aperture (fallback when no DTB is present).
pub const DEFAULT_BASE: usize = 0x0c00_0000;

/// Per-source priority register stride (1024 sources x 4 bytes).
const PRIORITY_STRIDE: usize = 0x4;
/// Enable-bit block offset from base.
const ENABLE_BASE_OFFSET: usize = 0x2000;
/// Enable-bit block per context (32 words x 4 bytes = 0x80).
const ENABLE_STRIDE: usize = 0x80;
/// Claim/complete block offset from base. On the SiFive/QEMU-virt PLIC the
/// claim/complete register is a single memory-mapped slot per context at
/// 0x200004 + ctx*0x1000: reading it claims the top pending source, writing
/// the returned id completes it. The previous +ctx*4 stride wrongly landed on
/// neighbouring hart registers and left complete writing an unused word.
const CONTEXT_CLAIM_OFFSET: usize = 0x20_0004;
/// Threshold block offset from base: 0x200000 + ctx*0x1000.
const CONTEXT_THRESHOLD_OFFSET: usize = 0x20_0000;
/// Per-context stride for claim/complete and threshold (0x1000).
const CONTEXT_STRIDE: usize = 0x1000;

/// A PLIC controller bound to a physical base address.
#[derive(Copy, Clone, Debug)]
pub struct Plic {
    base: usize,
}

impl Plic {
    /// Documented QEMU `virt` base.
    pub const DEFAULT_BASE: usize = DEFAULT_BASE;

    pub const fn new(base: usize) -> Self {
        Self { base }
    }

    fn priority_ptr(&self, irq: u32) -> *mut u32 {
        (self.base + irq as usize * PRIORITY_STRIDE) as *mut u32
    }

    fn enable_ptr(&self, context: usize, irq: u32) -> *mut u32 {
        (self.base + ENABLE_BASE_OFFSET + context * ENABLE_STRIDE + (irq as usize / 32) * 4)
            as *mut u32
    }

    fn claim_ptr(&self, context: usize) -> *mut u32 {
        (self.base + CONTEXT_CLAIM_OFFSET + context * CONTEXT_STRIDE) as *mut u32
    }

    fn complete_ptr(&self, context: usize) -> *mut u32 {
        // Same register as claim: writing the claimed id completes it.
        (self.base + CONTEXT_CLAIM_OFFSET + context * CONTEXT_STRIDE) as *mut u32
    }

    fn threshold_ptr(&self, context: usize) -> *mut u32 {
        (self.base + CONTEXT_THRESHOLD_OFFSET + context * CONTEXT_STRIDE) as *mut u32
    }

    /// Sets the priority (0 = never interrupt, 1..7 = increasing urgency).
    ///
    /// # Safety
    /// `base` must map a live PLIC.
    pub unsafe fn set_priority(&self, irq: u32, priority: u32) {
        write_volatile(self.priority_ptr(irq), priority & 0x7);
    }

    /// Enables `irq` for `context`.
    ///
    /// # Safety
    /// `base` must map a live PLIC.
    pub unsafe fn enable(&self, context: usize, irq: u32) {
        let p = self.enable_ptr(context, irq);
        let v = read_volatile(p) | (1u32 << (irq % 32));
        write_volatile(p, v);
    }

    /// Disables `irq` for `context`.
    ///
    /// # Safety
    /// `base` must map a live PLIC.
    pub unsafe fn disable(&self, context: usize, irq: u32) {
        let p = self.enable_ptr(context, irq);
        let v = read_volatile(p) & !(1u32 << (irq % 32));
        write_volatile(p, v);
    }

    /// Sets the priority threshold for `context`; interrupts at or below the
    /// threshold are masked.
    ///
    /// # Safety
    /// `base` must map a live PLIC.
    pub unsafe fn set_threshold(&self, context: usize, threshold: u32) {
        write_volatile(self.threshold_ptr(context), threshold & 0x7);
    }

    /// Claims the highest-priority pending interrupt for `context`.
    /// Returns the source id, or 0 when nothing is pending (spurious).
    ///
    /// # Safety
    /// `base` must map a live PLIC.
    pub unsafe fn claim(&self, context: usize) -> u32 {
        read_volatile(self.claim_ptr(context))
    }

    /// Signals completion of `irq` for `context`, re-enabling lower-priority
    /// sources.
    ///
    /// # Safety
    /// `base` must map a live PLIC.
    pub unsafe fn complete(&self, context: usize, irq: u32) {
        write_volatile(self.complete_ptr(context), irq);
    }

    /// S-mode context id for a hart. QEMU `virt` assigns each hart an M-mode
    /// context (`2*hart`) followed by an S-mode context (`2*hart + 1`).
    pub fn supervisor_context(hart: usize) -> usize {
        hart * 2 + 1
    }
}

#[cfg(test)]
mod plic_layout_tests {
    use super::*;

    // Pins the SiFive/QEMU-virt PLIC register layout: claim/complete is a
    // single per-context register at 0x200004 + ctx*0x1000 (read claims,
    // write completes), and threshold is at 0x200000 + ctx*0x1000. The
    // previous +ctx*4 stride addressed neighbouring hart registers.
    #[test]
    fn plic_uses_sifive_claim_complete_and_threshold_layout() {
        let p = Plic::new(0x0c00_0000);
        assert_eq!(p.claim_ptr(0) as usize, 0x0c00_0000 + 0x20_0004);
        assert_eq!(p.complete_ptr(0) as usize, 0x0c00_0000 + 0x20_0004);
        assert_eq!(p.claim_ptr(1) as usize, 0x0c00_0000 + 0x20_0004 + 0x1000);
        assert_eq!(p.complete_ptr(1) as usize, 0x0c00_0000 + 0x20_0004 + 0x1000);
        assert_eq!(p.threshold_ptr(0) as usize, 0x0c00_0000 + 0x20_0000);
        assert_eq!(p.threshold_ptr(1) as usize, 0x0c00_0000 + 0x20_0000 + 0x1000);
        // claim and complete MUST target the same register (PLIC handshake).
        assert_eq!(p.claim_ptr(2) as usize, p.complete_ptr(2) as usize);
    }
}

static PLIC_BASE: AtomicUsize = AtomicUsize::new(0);
static LAST_CLAIMED_IRQ: AtomicU32 = AtomicU32::new(0);
static CLAIM_COUNT: AtomicU64 = AtomicU64::new(0);

/// Number of handler-table slots, indexed directly by PLIC source id.
///
/// WHY 32: source 0 does not exist, and the sources QEMU `virt` wires are
/// few -- UART0 is source 10 and the virtio-mmio slots are not PLIC-wired on
/// that machine -- so 31 usable slots cover every source this kernel is
/// documented to arm, with headroom. A claimed source at or above the table
/// size is not refused at claim time: it has no slot and keeps the
/// record-and-complete behavior. `register_handler` refuses such a source up
/// front instead of dropping the registration silently.
pub const MAX_IRQ_HANDLERS: usize = 32;

/// A PLIC source handler. Handlers run in trap context from
/// `dispatch_external`: they must be lock-free (the interrupted context may
/// hold any mutex), allocation-free, and free of console output (an SBI ecall
/// from trap context would re-trap). The UART0 line-status handler in
/// `input_queue` is the worked example.
pub type IrqHandler = unsafe extern "C" fn();

/// Handler table indexed by PLIC source id; a slot holds the handler address
/// as a `usize` (0 = none). WHY atomics: a slot is written once during boot
/// registration and read from trap context on every claim -- the same
/// boot-write/trap-read pattern as `PLIC_BASE` above. The `[const { .. }; N]`
/// initializer matches the page-table arrays in `mmu.rs`.
static IRQ_HANDLERS: [AtomicUsize; MAX_IRQ_HANDLERS] =
    [const { AtomicUsize::new(0) }; MAX_IRQ_HANDLERS];

/// Binds the driver to the discovered (or default) PLIC base.
pub fn init(base: usize) {
    PLIC_BASE.store(base, Ordering::SeqCst);
}

/// Returns the active PLIC base (FDT-derived, else QEMU `virt` default).
pub fn base() -> usize {
    let b = PLIC_BASE.load(Ordering::SeqCst);
    if b == 0 {
        crate::fdt::board_info().plic_base as usize
    } else {
        b
    }
}

/// Services an external interrupt for `hart`: claims the top source, runs the
/// handler registered for it, and completes it.
///
/// WHY complete comes after the handler: the PLIC handshake is
/// claim -> service the device -> complete. A level-triggered source only
/// de-asserts once its device condition is cleared (the UART0 handler reads
/// LSR, which clears the line-status bits); completing before the handler ran
/// would let the controller re-present the same unserviced condition.
///
/// A source with no registered handler keeps the record-and-complete behavior
/// unchanged: the claim is recorded and counted, then completed unserviced.
///
/// # Safety
/// Must be called from the external-interrupt trap path with a live PLIC.
pub unsafe fn dispatch_external(hart: usize) {
    let plic = Plic::new(base());
    let context = Plic::supervisor_context(hart);
    let irq = plic.claim(context);
    LAST_CLAIMED_IRQ.store(irq, Ordering::SeqCst);
    if irq != 0 {
        CLAIM_COUNT.fetch_add(1, Ordering::SeqCst);
        if let Some(handler) = handler_for(irq) {
            handler();
        }
        plic.complete(context, irq);
    }
}

/// Last claimed external IRQ source id (0 if none/spurious).
pub fn last_claimed_irq() -> u32 {
    LAST_CLAIMED_IRQ.load(Ordering::SeqCst)
}

/// Total number of non-spurious external IRQs claimed since boot.
pub fn claim_count() -> u64 {
    CLAIM_COUNT.load(Ordering::SeqCst)
}

/// Registers `handler` for PLIC source `irq` and routes that source to the
/// supervisor context of the registering hart.
///
/// The slot is stored before the source is enabled, so the first interrupt
/// for the source can only arrive once the slot already holds the handler.
/// The device-side arm (e.g. the 16550 IER write in
/// `input_queue::init_uart_irq`) is the caller's responsibility and happens
/// after this returns `Ok`, so a source cannot assert before its handler is
/// registered.
///
/// # Safety
/// `handler` must satisfy the trap-context contract of [`IrqHandler`] and be
/// `'static` code. The caller must guarantee the device behind `irq` can
/// signal this hart's PLIC context.
pub unsafe fn register_handler(irq: u32, handler: IrqHandler) -> Result<(), &'static str> {
    if irq == 0 || irq as usize >= MAX_IRQ_HANDLERS {
        return Err("PLIC: source 0 does not exist and the handler table covers sources 1..31");
    }
    let hart = crate::mmu::current_hart_id();
    let context = Plic::supervisor_context(hart);
    let plic = Plic::new(base());
    // SeqCst so the slot store is ordered before the enable write below: an
    // interrupt can only arrive after the source is enabled, and the trap
    // context must see the slot, not a stale zero.
    IRQ_HANDLERS[irq as usize].store(handler as usize, Ordering::SeqCst);
    plic.set_priority(irq, 1);
    plic.enable(context, irq);
    Ok(())
}

/// The handler registered for `irq`, if any. Trap-context safe: one bounds
/// check and one atomic load, no locks.
fn handler_for(irq: u32) -> Option<IrqHandler> {
    if irq as usize >= MAX_IRQ_HANDLERS {
        return None;
    }
    let raw = IRQ_HANDLERS[irq as usize].load(Ordering::SeqCst);
    if raw == 0 {
        return None;
    }
    // SAFETY: a slot only ever holds a value stored by `register_handler`
    // from an `IrqHandler` itself, and the zero case was rejected above.
    // `usize` and a fn pointer are both pointer-sized on rv64, so the round
    // trip through the integer representation is exact.
    Some(unsafe { core::mem::transmute::<usize, IrqHandler>(raw) })
}