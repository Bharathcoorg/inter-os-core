// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! RISC-V 64 Input Event Queue and Serial Touch Parser
//!
//! Decodes serial touch inputs (INPUT_TOUCH, TAP, SWIPE, NAV) and enqueues 24-byte
//! InputEvent structures for user event loops with task-targeted routing.
//!
//! Also arms the UART0 line-status interrupt -- the kernel's first registered
//! PLIC handler (`init_uart_irq`) -- as an overrun/error observability and
//! wakeup hook. The polled console path remains the only consumer of UART
//! bytes; the handler consumes nothing.

use spin::Mutex;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

#[derive(Clone, Copy)]
pub struct RawInputEvent {
    pub kind: u8,
    pub x: u32,
    pub y: u32,
    pub dx: i32,
    pub dy: i32,
    pub scale_milli: u32,
}

impl RawInputEvent {
    pub fn encode(&self, out: &mut [u8]) {
        if out.len() >= 24 {
            out[..24].fill(0);
            out[0] = self.kind;
            out[4..8].copy_from_slice(&self.x.to_le_bytes());
            out[8..12].copy_from_slice(&self.y.to_le_bytes());
            out[12..16].copy_from_slice(&self.dx.to_le_bytes());
            out[16..20].copy_from_slice(&self.dy.to_le_bytes());
            out[20..24].copy_from_slice(&self.scale_milli.to_le_bytes());
        }
    }
}

#[derive(Clone, Copy)]
pub struct QueuedInputEvent {
    pub target_task: u32,
    pub event: RawInputEvent,
}

pub struct InputQueue {
    events: [Option<QueuedInputEvent>; 32],
    len: usize,
}

impl InputQueue {
    pub const fn new() -> Self {
        Self {
            events: [None; 32],
            len: 0,
        }
    }

    pub fn push(&mut self, target_task: u32, ev: RawInputEvent) {
        if self.len < 32 {
            self.events[self.len] = Some(QueuedInputEvent {
                target_task,
                event: ev,
            });
            self.len += 1;
        }
    }

    pub fn pop_for_task(&mut self, task_pid: u32) -> Option<RawInputEvent> {
        for i in 0..self.len {
            if let Some(qe) = &self.events[i] {
                if qe.target_task == task_pid || qe.target_task == u32::MAX {
                    let ev = qe.event;
                    for j in i..(self.len - 1) {
                        self.events[j] = self.events[j + 1].take();
                    }
                    self.events[self.len - 1] = None;
                    self.len -= 1;
                    return Some(ev);
                }
            }
        }
        None
    }

    pub fn has_events_for_task(&self, task_pid: u32) -> bool {
        for i in 0..self.len {
            if let Some(qe) = &self.events[i] {
                if qe.target_task == task_pid || qe.target_task == u32::MAX {
                    return true;
                }
            }
        }
        false
    }

    pub fn clear_for_task(&mut self, task_pid: u32) -> usize {
        let mut cleared = 0;
        let mut i = 0;
        while i < self.len {
            if let Some(qe) = &self.events[i] {
                if qe.target_task == task_pid {
                    for j in i..(self.len - 1) {
                        self.events[j] = self.events[j + 1].take();
                    }
                    self.events[self.len - 1] = None;
                    self.len -= 1;
                    cleared += 1;
                    continue;
                }
            }
            i += 1;
        }
        cleared
    }
}

pub static INPUT_QUEUE: Mutex<InputQueue> = Mutex::new(InputQueue::new());

pub fn post_touch(x: u32, y: u32) {
    let target = crate::display::focused_task_pid();
    INPUT_QUEUE.lock().push(target, RawInputEvent {
        kind: 1,
        x,
        y,
        dx: 0,
        dy: 0,
        scale_milli: 1000,
    });
}

static SERIAL_LINE_BUF: Mutex<([u8; 128], usize)> = Mutex::new(([0u8; 128], 0));

pub fn service_serial_commands() {
    let mut guard = SERIAL_LINE_BUF.lock();
    let (buf, len) = &mut *guard;

    loop {
        let byte_opt = crate::sbi::console_getchar();
        let Some(byte) = byte_opt else { break; };
        if byte == b'\n' || byte == b'\r' {
            if *len > 0 {
                process_line(&buf[..*len]);
                *len = 0;
            }
        } else if *len < buf.len() {
            buf[*len] = byte;
            *len += 1;
        }
    }
}

fn process_line(line: &[u8]) {
    let s = match core::str::from_utf8(line) {
        Ok(v) => v.trim(),
        Err(_) => return,
    };
    if s.is_empty() {
        return;
    }

    let mut parts = s.split_whitespace();
    let verb = match parts.next() {
        Some(v) => v,
        None => return,
    };

    if verb.eq_ignore_ascii_case("INPUT_TOUCH") {
        let phase = parts.next().unwrap_or("");
        let px = parts.next().and_then(|v| parse_u32(v)).unwrap_or(0);
        let py = parts.next().and_then(|v| parse_u32(v)).unwrap_or(0);
        if px < 720 && py < 1440 {
            if phase.eq_ignore_ascii_case("DOWN") || phase.eq_ignore_ascii_case("MOVE") {
                post_touch(px, py);
            }
        }
    } else if verb.eq_ignore_ascii_case("TAP") || verb.eq_ignore_ascii_case("TOUCH") {
        if let (Some(x_str), Some(y_str)) = (parts.next(), parts.next()) {
            if let (Some(x), Some(y)) = (parse_u32(x_str), parse_u32(y_str)) {
                if x < 720 && y < 1440 {
                    crate::println!("[UART INPUT] Hardware touch tap received at ({}, {}).", x, y);
                    post_touch(x, y);
                }
            }
        }
    } else if verb.eq_ignore_ascii_case("SWIPE") {
        if let (Some(x1_str), Some(y1_str), Some(x2_str), Some(y2_str)) = (parts.next(), parts.next(), parts.next(), parts.next()) {
            if let (Some(x1), Some(y1), Some(x2), Some(y2)) = (parse_u32(x1_str), parse_u32(y1_str), parse_u32(x2_str), parse_u32(y2_str)) {
                let dy = (y2 as i32) - (y1 as i32);
                let dx = (x2 as i32) - (x1 as i32);
                crate::println!("[UART INPUT] Hardware swipe received from ({},{}) to ({},{}) dy={}.", x1, y1, x2, y2, dy);
                let kind = if dy <= -40 && y1 >= 1000 {
                    7 // Home / Unlock gesture
                } else {
                    4 // Pan / Drag
                };
                let target = crate::display::focused_task_idx();
                INPUT_QUEUE.lock().push(target, RawInputEvent {
                    kind,
                    x: x2,
                    y: y2,
                    dx,
                    dy,
                    scale_milli: 1000,
                });
            }
        }
    } else if verb.eq_ignore_ascii_case("NAV") {
        if let Some(target_nav) = parts.next() {
            let target = crate::display::focused_task_idx();
            if target_nav.eq_ignore_ascii_case("HOME") {
                crate::println!("[UART INPUT] Hardware NAV HOME event received.");
                INPUT_QUEUE.lock().push(target, RawInputEvent {
                    kind: 7,
                    x: 360,
                    y: 1416,
                    dx: 0,
                    dy: 0,
                    scale_milli: 1000,
                });
            } else if target_nav.eq_ignore_ascii_case("BACK") {
                crate::println!("[UART INPUT] Hardware NAV BACK event received.");
                INPUT_QUEUE.lock().push(target, RawInputEvent {
                    kind: 6,
                    x: 120,
                    y: 1416,
                    dx: 0,
                    dy: 0,
                    scale_milli: 1000,
                });
            } else if target_nav.eq_ignore_ascii_case("RECENTS") {
                crate::println!("[UART INPUT] Hardware NAV RECENTS event received.");
                INPUT_QUEUE.lock().push(target, RawInputEvent {
                    kind: 8,
                    x: 600,
                    y: 1416,
                    dx: 0,
                    dy: 0,
                    scale_milli: 1000,
                });
            }
        }
    }
}

fn parse_u32(s: &str) -> Option<u32> {
    let mut val = 0u32;
    for b in s.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(val)
}

// ---------------------------------------------------------------------------
// UART0 line-status interrupt -- the first registered PLIC handler
// ---------------------------------------------------------------------------
//
// WHY line-status (OE/PE/FE/BI) and not received-data-available (RDI): the
// 16550 holds RDI asserted until RBR is drained, and draining in trap context
// would steal bytes from the polled data path (`sbi::console_getchar` /
// `service_serial_commands`) or race with its check-then-read of LSR/RBR. An
// undrained RDI on the level-triggered QEMU PLIC would re-present forever --
// an interrupt storm starving the very poller that could clear it. The
// line-status condition, by contrast, is cleared by the handler's own LSR
// read, so the source de-asserts before `dispatch_external` completes it.
// The polled path therefore remains the only consumer of UART bytes; this
// handler is the overrun/error observability and wakeup hook.

/// 16550 register offsets within the UART aperture (DLAB stays 0: nothing on
/// this path programs the baud divisor).
const UART_REG_IER: usize = 1;
const UART_REG_LSR: usize = 5;
/// 16550 IER bit 2: receiver line-status interrupt enable (OE/PE/FE/BI).
const UART_IER_LINE_STATUS: u8 = 0x04;
/// 16550 LSR error bits: overrun (OE), parity (PE), framing (FE), break (BI).
const UART_LSR_ERROR_BITS: u8 = 0x1E;

/// The UART aperture captured at arm time. WHY a static instead of reading
/// `fdt::board_info()` in the handler: the handler runs in trap context and
/// `board_info()` takes a mutex the interrupted code may hold.
static UART_IRQ_BASE: AtomicUsize = AtomicUsize::new(0);
/// Sticky flag: set the first time the handler observes a line-status event.
/// The wakeup hook a future event-driven consumer would wait on; nothing
/// consumes it yet, so the event counter below is the ground truth.
static UART_IRQ_SIGNALED: AtomicBool = AtomicBool::new(false);
/// Line-status events serviced since boot (counted only when an error bit
/// was actually set; a spurious service updates the LSR snapshot only).
static UART_LINE_STATUS_EVENTS: AtomicU64 = AtomicU64::new(0);
/// Most recent LSR value observed: the arm-time snapshot, then each service.
static UART_LAST_LSR: AtomicU32 = AtomicU32::new(0);

/// The UART0 line-status handler. WHY lock-free and tiny: this runs in trap
/// context from `plic::dispatch_external` -- no mutex (the interrupted
/// context may hold one), no allocation, no console output (an SBI ecall from
/// trap context would re-trap). It reads LSR, which clears the OE/PE/FE/BI
/// bits and is the de-assert a level-triggered PLIC source needs, and records
/// the event in atomics.
unsafe extern "C" fn uart0_line_status_handler() {
    let base = UART_IRQ_BASE.load(Ordering::SeqCst);
    if base == 0 {
        return;
    }
    let lsr = core::ptr::read_volatile((base + UART_REG_LSR) as *const u8);
    UART_LAST_LSR.store(lsr as u32, Ordering::SeqCst);
    if lsr & UART_LSR_ERROR_BITS != 0 {
        UART_LINE_STATUS_EVENTS.fetch_add(1, Ordering::SeqCst);
        UART_IRQ_SIGNALED.store(true, Ordering::SeqCst);
    }
}

/// Arms the UART0 line-status interrupt: captures the (DTB-discovered) UART
/// aperture for the trap-context handler, registers it in the PLIC registry
/// for the source the DTB names (the documented QEMU `virt` source 10 when
/// the DTB does not), and enables the 16550 receiver line-status interrupt.
///
/// WHY register before arming the device: the handler slot must hold the
/// handler before the PLIC source is enabled, and the UART cannot assert
/// until its IER is written -- so no interrupt can arrive between the two
/// steps. Delivery of the source additionally requires `sie.SEIE`, which the
/// boot path unmasks after the self-tests (`trap::enable_external_interrupts`);
/// until then the source is armed but masked, the same two-phase posture as
/// the boot-armed supervisor timer.
///
/// # Safety
/// Writes the UART aperture's IER register. The aperture must lie inside the
/// identity-mapped MMIO window the kernel page tables guarantee (checked
/// here); the handler registered for it must remain trap-safe.
pub unsafe fn init_uart_irq() -> Result<(), &'static str> {
    let info = crate::fdt::board_info();
    // WHY the window check: the handler reads the aperture from trap context,
    // where a fault cannot be recovered like a task fault. The kernel page
    // tables identity-map gigapage 0 as MMIO except the two blocks reserved
    // for user ELF code/stack (see `mmu::init_sv39`); a DTB UART anywhere
    // else is refused honestly instead of risking a trap-context fault.
    let block = info.uart_base >> 21;
    if info.uart_base >= 0x4000_0000 || block == 2 || block == 4 {
        return Err("UART aperture outside the identity-mapped kernel MMIO window");
    }
    UART_IRQ_BASE.store(info.uart_base as usize, Ordering::SeqCst);
    crate::plic::register_handler(info.uart_irq, uart0_line_status_handler)?;
    // Arm-time LSR snapshot: an overrun that arrived during the boot
    // self-tests (before any poller ran) shows up here, and the first
    // interrupt clears it.
    UART_LAST_LSR.store(
        core::ptr::read_volatile((info.uart_base as usize + UART_REG_LSR) as *const u8) as u32,
        Ordering::SeqCst,
    );
    // Read-modify-write: preserve any IER bits firmware or another driver
    // set; add only the line-status enable.
    let ier_ptr = (info.uart_base as usize + UART_REG_IER) as *mut u8;
    let ier = core::ptr::read_volatile(ier_ptr);
    core::ptr::write_volatile(ier_ptr, ier | UART_IER_LINE_STATUS);
    Ok(())
}

/// Observability for the UART0 line-status interrupt: `(events serviced,
/// sticky signal flag, most recent LSR value)`. Called from the boot log when
/// the source is armed; safe from any context (atomics only).
pub fn uart_irq_observations() -> (u64, bool, u32) {
    (
        UART_LINE_STATUS_EVENTS.load(Ordering::SeqCst),
        UART_IRQ_SIGNALED.load(Ordering::SeqCst),
        UART_LAST_LSR.load(Ordering::SeqCst),
    )
}
