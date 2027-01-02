// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! 16550 UART Serial Port Driver (COM1)
//!
//! Provides synchronized serial console output for early boot logging,
//! kernel debugging, and headless QEMU integration testing.

/// The file the hex-write console verb is accumulating into.
///
/// WHY IT IS A SINGLE SLOT: the console is a debug surface with one writer at
/// a time, and a second file being written while the first is half-written
/// would leave two half-written files with no way to tell which was meant to
/// be complete.
#[cfg(feature = "debug-control-plane")]
struct HexFileWrite {
    /// The path being written.
    path: String,
    /// Everything received for that path so far.
    bytes: Vec<u8>,
}

/// The accumulator the hex-write console verb keeps between console lines.
#[cfg(feature = "debug-control-plane")]
static HEX_FILE_WRITE: Mutex<Option<HexFileWrite>> = Mutex::new(None);

/// How many bytes the hex-write console verb will accumulate for one file.
///
/// WHY A BOUND: the accumulator lives in the kernel's heap, and the console
/// is unauthenticated. The bound is far above the size of a signed update
/// package with a hybrid signature envelope, and far below the heap.
#[cfg(feature = "debug-control-plane")]
const MAX_HEX_FILE_BYTES: usize = 256 * 1024;

/// Decodes a hex string into bytes, or refuses it.
///
/// WHY IT REFUSES RATHER THAN SKIPS: a chunk with a bad digit is not a chunk
/// with a missing digit. Skipping the bad one would put bytes in the file
/// that the sender never sent, and the file would then be refused by whatever
/// checks its digest -- with a reason about the wrong thing.
#[cfg(feature = "debug-control-plane")]
fn decode_hex_bytes(text: &str, out: &mut Vec<u8>) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return false;
    }
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16);
        let lo = (pair[1] as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => out.push(((h << 4) | l) as u8),
            _ => return false,
        }
    }
    true
}

use core::fmt;
use spin::Mutex;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use uart_16550::backend::PioBackend;
use uart_16550::spec::registers::{FifoTriggerLevel, IER};
use uart_16550::{Config, Uart16550};
use crate::drivers::display::DisplayDriver;
use crate::storage::block::BlockDevice;

/// Serial port wrapper implementing `core::fmt::Write` with terminal newline normalization.
pub struct SerialPort(Uart16550<PioBackend>);

/// How many transmit-capacity polls a single byte may cost before it is
/// dropped.
///
/// WHY bounded: `Uart16550::send_bytes_exact` is documented as spinning
/// indefinitely. If the host stops draining COM1 -- QEMU's TCP chardev applies
/// backpressure when its peer pauses, and the Studio's collector briefly stops
/// reading while it persists each line -- the kernel used to wedge permanently
/// inside a `serial_println!`. Diagnostics are droppable; the CPU is not. Once a
/// byte times out the rest of that line is dropped too, so a dead console costs
/// one bounded wait per print rather than one per character.
const TX_POLL_BUDGET: usize = 10_000;

impl SerialPort {
    /// Writes one byte, or reports that the UART never became ready.
    fn write_byte(&mut self, byte: u8) -> bool {
        let mut pending: &[u8] = &[byte];
        let mut polls = 0usize;
        while !pending.is_empty() {
            let written = self.0.send_bytes(pending);
            if written > 0 {
                pending = &pending[written..];
                polls = 0;
            } else if polls >= TX_POLL_BUDGET {
                return false;
            } else {
                polls += 1;
                core::hint::spin_loop();
            }
        }
        true
    }
}

impl fmt::Write for SerialPort {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &byte in s.as_bytes() {
            let sent = if byte == b'\n' {
                self.write_byte(b'\r') && self.write_byte(byte)
            } else {
                self.write_byte(byte)
            };
            if !sent {
                break;
            }
        }
        Ok(())
    }
}

/// Global spinlock-protected COM1 serial port interface.
pub static SERIAL1: Mutex<Option<SerialPort>> = Mutex::new(None);

struct RappTransfer {
    package_id: String,
    expected_len: usize,
    bytes: Vec<u8>,
    received: Vec<bool>,
}

static RAPP_TRANSFER: Mutex<Option<RappTransfer>> = Mutex::new(None);

/// A package arriving for the store's stage path: verified, written into the
/// kernel-owned `/packages` namespace, and left for the device's own install
/// decision.
///
/// WHY a second transfer rather than a flag on `RAPP_TRANSFER`: the install
/// path and the stage path commit into different places (registry plus
/// blob store, versus the VFS package namespace alone), and a flag would make
/// two different transactions share one in-memory state machine. The transfer
/// shape is the same `RappTransfer`, so nothing about the console protocol is
/// duplicated.
#[cfg(feature = "debug-control-plane")]
static RAPP_STAGE_TRANSFER: Mutex<Option<RappTransfer>> = Mutex::new(None);

/// A trust anchor arriving over more console lines than one line can hold.
///
/// WHY a bitmap rather than a running offset: the console is a queue, so the same
/// chunk can arrive twice -- a person re-sending a line whose acknowledgement
/// scrolled past. Rewriting the same bytes at the same position is harmless,
/// while an offset that trusted line order would slide the anchor and store a
/// certificate that is neither the original nor anything recognisable.
#[cfg(feature = "debug-control-plane")]
struct AnchorTransfer {
    expected_len: usize,
    der: [u8; crate::crypto::tls_trust::MAX_ANCHOR_DER_BYTES],
    received: [bool; crate::crypto::tls_trust::MAX_ANCHOR_DER_BYTES],
}

#[cfg(feature = "debug-control-plane")]
static ANCHOR_TRANSFER: Mutex<Option<AnchorTransfer>> = Mutex::new(None);

/// A post-quantum trust root arriving over more console lines than one line
/// can hold.
///
/// WHY a transfer at all: an ML-DSA-65 public key is 1952 bytes and an
/// ML-DSA-87 public key is 2592, so the hex of one is 3904 or 5184
/// characters, and the console line buffer holds 512. The key therefore
/// arrives in chunks, exactly as a package payload does.
///
/// WHY a bitmap rather than a running offset: the console is a queue, so the
/// same chunk can arrive twice. Rewriting the same bytes at the same position
/// is harmless, while an offset that trusted line order would store a key that
/// is neither the original nor anything recognisable.
#[cfg(feature = "debug-control-plane")]
struct PqTrustTransfer {
    update_domain: bool,
    algorithm: interos_pqc::SignatureAlgorithm,
    publisher: String,
    bytes: Vec<u8>,
    received: Vec<bool>,
}

#[cfg(feature = "debug-control-plane")]
static PQ_TRUST_TRANSFER: Mutex<Option<PqTrustTransfer>> = Mutex::new(None);

/// Which boot-integrity provisioning file a transfer carries.
///
/// WHY a fixed set of slots and not a path from the console line: the boot
/// path reads these files from fixed `/provision/` names, and a console-
/// chosen path would let a transfer write any data file on the device. A
/// slot lets it write exactly the files the boot reads, nowhere else. The
/// `policy` slot exists because the unsigned boot-policy request is part of
/// the same boot-integrity fact pattern: a provisioning journey has to be
/// able to place both the signed metadata AND an unsigned request that the
/// signed metadata must outrank, or the precedence rule cannot be observed
/// on a real device.
#[cfg(feature = "debug-control-plane")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum BootMetaSlot {
    /// The canonical record: `/provision/boot.metadata`.
    Record,
    /// The signature envelope: `/provision/boot.metadata.env`.
    Envelope,
    /// The unsigned boot-policy request: `/provision/boot.policy`.
    Policy,
}

#[cfg(feature = "debug-control-plane")]
impl BootMetaSlot {
    /// The slot's name on the console.
    const fn name(self) -> &'static str {
        match self {
            BootMetaSlot::Record => "record",
            BootMetaSlot::Envelope => "envelope",
            BootMetaSlot::Policy => "policy",
        }
    }

    /// The device-side path the slot commits to.
    const fn path(self) -> &'static str {
        match self {
            BootMetaSlot::Record => crate::storage::verified::BOOT_METADATA_RECORD_PATH,
            BootMetaSlot::Envelope => crate::storage::verified::BOOT_METADATA_ENVELOPE_PATH,
            BootMetaSlot::Policy => crate::storage::verified::BOOT_POLICY_REQUEST_PATH,
        }
    }
}

/// A boot-integrity metadata file arriving over more console lines than one
/// line can hold.
///
/// WHY a transfer at all: the hybrid envelope that covers the record is
/// thousands of bytes and the console line buffer holds 512, so the file
/// arrives in chunks exactly as a post-quantum trust root does.
///
/// WHY a bitmap rather than a running offset: the console is a queue, so the
/// same chunk can arrive twice. Rewriting the same bytes at the same position
/// is harmless, while an offset that trusted line order would store a file
/// that is neither the original nor anything recognisable.
#[cfg(feature = "debug-control-plane")]
struct BootMetaTransfer {
    slot: BootMetaSlot,
    bytes: Vec<u8>,
    received: Vec<bool>,
}

#[cfg(feature = "debug-control-plane")]
static BOOT_META_TRANSFER: Mutex<Option<BootMetaTransfer>> = Mutex::new(None);

/// The most hex one `TLS_TRUST_CHUNK` line may carry.
///
/// WHY 240 hex characters, or 120 bytes: a console line accumulates up to 511
/// characters and one past that discards the whole line, so a chunk leaves room
/// for the verb and a four-digit offset. It is also well under a sixth of the
/// largest anchor, so even a full 2 KiB certificate arrives in eighteen lines.
#[cfg(feature = "debug-control-plane")]
const ANCHOR_CHUNK_HEX_CHARS: usize = 240;

/// Initializes the primary COM1 serial port (I/O port 0x3F8).
///
/// Avoids `test_loopback()` which panics if external TCP or terminal clients
/// transmit bytes into COM1 during machine startup or reset.
///
/// WHY the data-ready interrupt is raised rather than left at the default:
/// `Config::DEFAULT` writes `IER = 0`, so COM1 never asserts IRQ4 and an
/// arriving touch byte wakes nothing of its own. A CPU parked in
/// `enable_and_hlt` then resumes only on the next timer tick, which put a whole
/// tick between a person's tap and the kernel ever looking at it.
///
/// WHY the one-byte FIFO trigger: at the default fourteen the chip holds a
/// short command -- `TAP 100 650` is eleven bytes -- back until its character
/// timeout, so arrival would still be reported late with IRQ4 open. The trigger
/// costs one interrupt per byte instead of one per line, and the handler drains
/// the FIFO in the same pass, so a burst cannot overrun it into silence.
pub fn init() {
    let mut port = match unsafe { Uart16550::new_port(0x3F8) } {
        Ok(p) => p,
        Err(_) => return,
    };
    let config = Config {
        interrupts: IER::DATA_READY,
        fifo_trigger_level: Some(FifoTriggerLevel::One),
        ..Config::DEFAULT
    };
    let _ = port.init(config);
    *SERIAL1.lock() = Some(SerialPort(port));
}

#[cfg(test)]
std::thread_local! {
    // The host has no UART. Keep its captured console output isolated so
    // parallel tests cannot clear or inject lines into each other's replies.
    static CAPTURED: core::cell::RefCell<Vec<String>> = const { core::cell::RefCell::new(Vec::new()) };
}

/// Lines retained by `CAPTURED`, oldest dropped first, so a whole test run
/// cannot grow the buffer without bound.
#[cfg(test)]
const CAPTURE_MAX: usize = 4096;

/// Drops everything captured so far. Call immediately before the command whose
/// reply is under test.
#[cfg(test)]
pub fn capture_clear() {
    CAPTURED.with(|sink| sink.borrow_mut().clear());
}

/// The lines the console has "emitted" since the last `capture_clear`, in order.
#[cfg(test)]
pub fn capture_lines() -> Vec<String> {
    CAPTURED.with(|sink| sink.borrow().clone())
}

#[doc(hidden)]
pub fn _print(args: fmt::Arguments) {
    let _ = _print_internal(args);
}

/// Internal helper for printing formatted text to COM1.
///
/// Uses bounded `try_lock` attempts so panic handlers and interrupt paths
/// never deadlock if `SERIAL1` was held when a fault occurred.
/// Inside the locked region, `write_fmt` errors are safely discarded instead
/// of panicking via `.expect(...)`.
///
/// WHY interrupts stay on: this used to run inside `with_interrupts_disabled`,
/// whose stated purpose was to stop an interrupt handler deadlocking against the
/// same spinlock. The COM1 handler does not take this lock at all --
/// `poll_serial_rx` reads the raw receiver port and takes `RX_BUF` -- so the
/// mask never protected anything, and it made every console line an
/// interrupt-off window: a single `DIAG_STATE` reply held the timer and a
/// arriving tap out for as long as its ~230 bytes took to leave the port. The
/// bounded `try_lock` is what actually prevents the deadlock, and a handler that
/// cannot get the lock drops its line instead of spinning.
pub fn _print_internal(args: fmt::Arguments) -> bool {
    #[cfg(test)]
    CAPTURED.with(|sink| {
        let line = alloc::format!("{}", args);
        let mut sink = sink.borrow_mut();
        if sink.len() >= CAPTURE_MAX {
            sink.remove(0);
        }
        sink.push(line);
    });

    // Non-blocking by design (panic-safe): try_lock + a bounded spin; if the lock
    // is held we drop the line rather than deadlock, so a panic while another
    // context holds SERIAL1 cannot hang. (Resolves the audit's panic-sink
    // uncertainty: the panic path never blocks on a serial lock.)
    use core::fmt::Write;
    for _ in 0..10_000 {
        if let Some(mut guard) = SERIAL1.try_lock() {
            if let Some(ref mut serial) = *guard {
                let _ = serial.write_fmt(args);
            }
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Prints formatted text to the COM1 serial interface.
#[macro_export]
macro_rules! serial_print {
    ($($arg:tt)*) => {
        $crate::serial::_print(format_args!($($arg)*))
    };
}

/// Prints formatted text with a newline to the COM1 serial interface.
#[macro_export]
macro_rules! serial_println {
    () => ($crate::serial_print!("\n"));
    ($fmt:expr) => ($crate::serial_print!(concat!($fmt, "\n")));
    ($fmt:expr, $($arg:tt)*) => ($crate::serial_print!(concat!($fmt, "\n"), $($arg)*));
}

#[cfg(not(test))]
use x86_64::instructions::port::Port;

/// Physical hardware killswitch states for sensors, comms, and peripherals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareKillswitches {
    pub camera_cut: bool,
    pub mic_cut: bool,
    pub cellular_cut: bool,
    pub gps_cut: bool,
}

impl HardwareKillswitches {
    pub const fn new() -> Self {
        Self {
            camera_cut: false,
            mic_cut: false,
            cellular_cut: false,
            gps_cut: false,
        }
    }
}

pub static HARDWARE_KILLSWITCHES: Mutex<HardwareKillswitches> = Mutex::new(HardwareKillswitches::new());

static RX_BUF: Mutex<RxState> = Mutex::new(RxState::new());

/// Number of completed command lines that can be queued between the COM1
/// interrupt and the main loop's dispatch pass.
///
/// WHY a queue rather than a single buffer: the interrupt handler must not
/// dispatch, so completed lines have to be held somewhere. With a single buffer
/// a second line arriving before the main loop runs would be appended to the
/// first and the two would execute as one garbled command. Four slots is ample
/// for a human or a test harness, and the overflow is reported rather than
/// silently dropping the oldest.
const RX_QUEUE_SLOTS: usize = 32;

#[cfg_attr(test, allow(dead_code))]
struct RxState {
    /// Line currently being accumulated.
    buf: [u8; 512],
    len: usize,
    /// Set when the current line exceeded the buffer.
    overflowed: bool,
    /// Completed lines awaiting dispatch.
    queue: [[u8; 512]; RX_QUEUE_SLOTS],
    qlens: [usize; RX_QUEUE_SLOTS],
    qhead: usize,
    qtail: usize,
    qcount: usize,
    /// Completed lines dropped because the queue was full.
    dropped: u32,
    /// The tick each queued line became complete, indexed alongside `queue`.
    qpush_ticks: [u64; RX_QUEUE_SLOTS],
    /// How long the line most recently handed to `handle_serial_command` had
    /// already waited, the worst such wait since boot, and how many lines have
    /// been dispatched. All three are in `SYSTEM_TICKS` units, which are
    /// milliseconds.
    ///
    /// WHY measured at all: a byte reaching this queue is not the event a person
    /// is waiting on -- dispatch only happens where `service_serial_commands`
    /// is called, so the queue can hold a finished command while nothing looks.
    /// Without the wait in the open, that stall is indistinguishable from a slow
    /// handler or a slow app.
    last_wait_ticks: u64,
    max_wait_ticks: u64,
    dispatched: u64,
}

#[cfg_attr(test, allow(dead_code))]
impl RxState {
    const fn new() -> Self {
        Self {
            buf: [0u8; 512],
            len: 0,
            overflowed: false,
            queue: [[0u8; 512]; RX_QUEUE_SLOTS],
            qlens: [0; RX_QUEUE_SLOTS],
            qhead: 0,
            qtail: 0,
            qcount: 0,
            dropped: 0,
            qpush_ticks: [0; RX_QUEUE_SLOTS],
            last_wait_ticks: 0,
            max_wait_ticks: 0,
            dispatched: 0,
        }
    }

    /// Pushes the accumulated line onto the queue. Returns false if it was dropped.
    fn push_current_line(&mut self) -> bool {
        if self.qcount >= RX_QUEUE_SLOTS {
            self.dropped += 1;
            return false;
        }
        let len = self.len;
        self.queue[self.qtail][..len].copy_from_slice(&self.buf[..len]);
        self.qlens[self.qtail] = len;
        self.qpush_ticks[self.qtail] = crate::interrupts::SYSTEM_TICKS
            .load(core::sync::atomic::Ordering::Relaxed);
        self.qtail = (self.qtail + 1) % RX_QUEUE_SLOTS;
        self.qcount += 1;
        true
    }

    /// Pops the oldest completed line into `out`, returning its length.
    fn pop_line(&mut self, out: &mut [u8; 512]) -> usize {
        if self.qcount == 0 {
            return 0;
        }
        let len = self.qlens[self.qhead];
        let now = crate::interrupts::SYSTEM_TICKS.load(core::sync::atomic::Ordering::Relaxed);
        let waited = now.saturating_sub(self.qpush_ticks[self.qhead]);
        self.last_wait_ticks = waited;
        if waited > self.max_wait_ticks {
            self.max_wait_ticks = waited;
        }
        self.dispatched += 1;
        out[..len].copy_from_slice(&self.queue[self.qhead][..len]);
        self.qhead = (self.qhead + 1) % RX_QUEUE_SLOTS;
        self.qcount -= 1;
        len
    }

    /// The queue-wait readings the diagnostics line publishes.
    fn wait_stats(&self) -> (u64, u64, u64) {
        (self.last_wait_ticks, self.max_wait_ticks, self.dispatched)
    }
}

/// Polls the 16550 COM1 UART receiver and dispatches input commands.
/// Drains the UART receive FIFO into the line buffer.
///
/// WHY this no longer dispatches commands: this runs in the COM1 interrupt
/// handler (`irq4_com1_handler`), and `handle_serial_command` launches apps,
/// renders surfaces and prints. Doing that in interrupt context is wrong twice
/// over. It can block on a lock the interrupted code already holds — the
/// scheduler, `DRM_KMS`, `SCHEDULER` — which is a deadlock, not a slow path. And
/// every `serial_println!` it performs writes into a 16-byte hardware FIFO from
/// inside the handler, so a response long enough to fill it loses bytes.
///
/// The handler now only accumulates bytes atomically under `without_interrupts`.
/// Dispatch happens in `service_serial_commands`, called from the main loop.
pub fn poll_serial_rx() {
    #[cfg(not(test))]
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut lsr = Port::<u8>::new(0x3FD);
        let mut rbr = Port::<u8>::new(0x3F8);

        let status = unsafe { lsr.read() };
        if (status & 1) == 0 {
            return;
        }

        let mut state = RX_BUF.lock();
        let mut cur_status = status;
        let mut count = 0;
        while count < 128 {
            if (cur_status & 1) == 0 {
                break;
            }
            let byte = unsafe { rbr.read() };
            count += 1;

            if byte != 0 {
                if byte == b'\n' || byte == b'\r' {
                    if state.overflowed {
                        state.len = 0;
                        state.overflowed = false;
                    } else if state.len > 0 {
                        state.push_current_line();
                        state.len = 0;
                    }
                } else if state.len < 511 {
                    let idx = state.len;
                    state.buf[idx] = byte;
                    state.len += 1;
                } else {
                    state.overflowed = true;
                }
            }
            cur_status = unsafe { lsr.read() };
        }
    });
}

/// Returns true if there is unread data in the serial RX queue or line buffer.
pub fn has_rx_data() -> bool {
    if let Some(state) = RX_BUF.try_lock() {
        state.qcount > 0 || state.len > 0
    } else {
        false
    }
}

/// Dispatches any complete serial command lines. Must be called from a normal
/// (non-interrupt) context.
pub fn service_serial_commands() {
    poll_serial_rx();
    loop {
        // Copy the line out and release the lock before dispatching:
        // handle_serial_command prints, and printing while holding RX_BUF would
        // block the interrupt handler that fills it.
        let mut local = [0u8; 512];
        let (len, dropped) = {
            #[cfg(not(test))]
            let res = x86_64::instructions::interrupts::without_interrupts(|| {
                let mut state = RX_BUF.lock();
                let dropped = state.dropped;
                state.dropped = 0;
                (state.pop_line(&mut local), dropped)
            });
            #[cfg(test)]
            let res = {
                let mut state = RX_BUF.lock();
                let dropped = state.dropped;
                state.dropped = 0;
                (state.pop_line(&mut local), dropped)
            };
            res
        };
        if dropped > 0 {
            serial_println!(
                "[SERIAL] {} command line(s) dropped: the {}-slot receive queue was full.",
                dropped,
                RX_QUEUE_SLOTS
            );
        }
        if len == 0 {
            return;
        }

        let mut start = 0usize;
        let mut end = len;
        while start < end && ((local[start] as char).is_ascii_whitespace() || local[start] == 0) {
            start += 1;
        }
        while end > start && ((local[end - 1] as char).is_ascii_whitespace() || local[end - 1] == 0) {
            end -= 1;
        }
        if start == end {
            continue;
        }
        handle_serial_command(&local[start..end]);
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// A file the host is writing into the guest.
///
/// WHY the state is here and not in the caller: the console carries one
/// write at a time, and the chunks of a file arrive as separate
/// commands with nothing tying them together but the path that named
/// them.
#[cfg(feature = "debug-control-plane")]
struct GuestWrite {
    path: String,
    expected_len: usize,
    bytes: Vec<u8>,
}

#[cfg(feature = "debug-control-plane")]
static GUEST_WRITE: Mutex<Option<GuestWrite>> = Mutex::new(None);

/// Whether a path may be reached from the console.
///
/// WHY the guest decides and not the host: the host's check is a
/// convenience, and a convenience is not an authority. The console is
/// outside the capability model, so the path is checked here, against
/// the same shape the host uses, before anything is read or written.
///
/// WHY reads share the write whitelist: this channel moves the user's own
/// Storage write confinement: writes are strictly restricted to /data/ and user media.
/// Reading allows /data/, user media, listing /storage, and reading specific user notes.
#[cfg(feature = "debug-control-plane")]
fn guest_path_is_safe(path: &str, writable: bool) -> bool {
    if path.is_empty() || path.len() > 192 {
        return false;
    }
    if !path.starts_with('/') || path.contains("//") || path.contains("..") {
        return false;
    }
    if path
        .bytes()
        .any(|b| b < 0x20 || matches!(b, b'|' | b';' | b'&' | b'$' | b'\'' | b'"' | b'\\'))
    {
        return false;
    }
    // WHY these roots: a Studio screenshot or a host-delivered download belongs
    // where the Gallery and File Manager list documents. /data is the platform's
    // own scratch area; media storage is the user's. /storage/models is where
    // an offline model import lands: it is a user-visible tree like the media
    // directories, and it holds files the platform does not write itself.
    // Anything else -- /user, /system, the keystore -- is refused for reads and
    // writes alike, so the console can neither place a file among the
    // platform's packages nor read back the account secrets it guards.
    if writable {
        if !path.starts_with("/data/")
            && !path.starts_with("/storage/photos/")
            && !path.starts_with("/storage/pictures/")
            && !path.starts_with("/storage/videos/")
            && !path.starts_with("/storage/models/")
        {
            return false;
        }
    } else {
        if !path.starts_with("/data/")
            && path != "/storage"
            && path != "/storage/models"
            && !path.starts_with("/storage/photos/")
            && !path.starts_with("/storage/pictures/")
            && !path.starts_with("/storage/videos/")
            && !path.starts_with("/storage/models/")
            && !(path.starts_with("/storage/note-") && path.ends_with(".note"))
        {
            return false;
        }
    }
    true
}

/// The message type the platform sends an app to ask it to perform one model
/// verb: `0x4D44_4354` (ASCII `b"MDCT"`).
///
/// WHY the kernel names the type here and not through the SDK: the kernel does
/// not depend on the SDK, and a type that drifted between the two would leave
/// the command unroutable. The SDK's `ai::MSG_TYPE_MODEL_COMMAND` is the same
/// number, and the SDK's own test pins the bytes.
#[cfg(feature = "debug-control-plane")]
const MODEL_COMMAND_TYPE: u32 = 0x4D44_4354;

/// The code the platform's command carries for a listing.
#[cfg(feature = "debug-control-plane")]
const MODEL_VERB_LIST: u8 = 1;
/// The code the platform's command carries for an install.
#[cfg(feature = "debug-control-plane")]
const MODEL_VERB_INSTALL: u8 = 2;
/// The code the platform's command carries for a removal.
#[cfg(feature = "debug-control-plane")]
const MODEL_VERB_UNINSTALL: u8 = 3;
/// The code the platform's command carries for making a model resident.
#[cfg(feature = "debug-control-plane")]
const MODEL_VERB_LOAD: u8 = 4;
/// The code the platform's command carries for releasing a resident model.
#[cfg(feature = "debug-control-plane")]
const MODEL_VERB_UNLOAD: u8 = 5;

/// The longest model identifier one command may carry.
///
/// WHY the same window the SDK's request uses: the identifier has to fit
/// inside a mailbox message, and an identifier that does not fit names a model
/// the catalogue does not have.
#[cfg(feature = "debug-control-plane")]
const MODEL_COMMAND_ID_MAX: usize = 56;

/// The guest's side of the platform's model-management console channel.
///
/// WHY the console asks the app and not the inference service: the app holds
/// the capability the service checks, and it is the reader of the answer
/// channel. A console that asked the service itself would need a second reader
/// of that channel, and two readers of one channel is a channel that loses
/// answers.
///
/// WHY the reply says only that the command was delivered: the answer to a
/// model verb is the inference service's measurement of the device, and it
/// arrives on the app's own line. A console line that claimed the outcome
/// would be the kernel claiming a measurement it never made.
#[cfg(feature = "debug-control-plane")]
fn handle_model_command(parts: &mut core::str::SplitAsciiWhitespace<'_>) -> bool {
    let Some(verb) = parts.next() else { return false };
    if !verb.eq_ignore_ascii_case("MODEL") {
        return false;
    }
    let Some(action) = parts.next() else {
        serial_println!("[MODELS] ERROR reason=missing_verb");
        return true;
    };
    let code = if action.eq_ignore_ascii_case("LIST") {
        MODEL_VERB_LIST
    } else if action.eq_ignore_ascii_case("INSTALL") {
        MODEL_VERB_INSTALL
    } else if action.eq_ignore_ascii_case("UNINSTALL") {
        MODEL_VERB_UNINSTALL
    } else if action.eq_ignore_ascii_case("LOAD") {
        MODEL_VERB_LOAD
    } else if action.eq_ignore_ascii_case("UNLOAD") {
        MODEL_VERB_UNLOAD
    } else {
        serial_println!("[MODELS] ERROR reason=unknown_verb");
        return true;
    };
    let id = parts.next().unwrap_or("");
    if code == MODEL_VERB_LIST && !id.is_empty() {
        serial_println!("[MODELS] ERROR reason=unexpected_model");
        return true;
    }
    if code != MODEL_VERB_LIST && id.is_empty() {
        serial_println!("[MODELS] ERROR reason=missing_model");
        return true;
    }
    if id.len() > MODEL_COMMAND_ID_MAX {
        serial_println!("[MODELS] ERROR reason=identifier_too_long");
        return true;
    }
    // The app is asked to do this, so it has to be running.
    let running = {
        let sched = crate::task::SCHEDULER.lock();
        sched.find_live_task_named("app_agent_manager")
    };
    let task = match running {
        Some(task) => task,
        // WHY the console launches the app rather than refusing: the model
        // surface is the app, and a host that asked the device to manage a
        // model should not have to know that the surface was closed first.
        None => match crate::syscall::dev_launch_app("agentmanager") {
            Ok(task) => task,
            Err(_) => {
                serial_println!("[MODELS] REFUSED reason=agent_manager_not_running");
                return true;
            }
        },
    };
    let mut payload = [0u8; 2 + MODEL_COMMAND_ID_MAX];
    payload[0] = code;
    payload[1] = id.len() as u8;
    payload[2..2 + id.len()].copy_from_slice(id.as_bytes());
    let len = 2 + id.len();
    let delivered = crate::ipc::IPC_ROUTER.lock().send_direct(
        crate::task::TaskId(0),
        task,
        MODEL_COMMAND_TYPE,
        &payload[..len],
    );
    match delivered {
        Ok(()) => serial_println!(
            "[MODELS] REQUESTED verb={} id={}",
            action.to_ascii_lowercase(),
            id
        ),
        Err(_) => serial_println!("[MODELS] REFUSED reason=command_not_delivered"),
    }
    true
}

/// The guest's side of the Studio's filesystem channel.
///
/// WHY this exists: the Studio could install packages and read the
/// device's own catalogue, but the guest's files were unreachable in
/// both directions. A model could never be put on the device, and a file
/// the guest wrote could never be read from the host. The console is the
/// only channel between the two, so the console carries the files.
#[cfg(feature = "debug-control-plane")]
fn handle_guest_fs_command(parts: &mut core::str::SplitAsciiWhitespace<'_>) -> bool {
    let Some(verb) = parts.next() else { return false };

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("STUDIO_FS_LIST") {
        let Some(path) = parts.next() else {
            serial_println!("[STUDIO_FS] ERROR missing path");
            return true;
        };
        if !guest_path_is_safe(path, false) {
            serial_println!("[STUDIO_FS] ERROR unsafe path");
            return true;
        }
        let mut buf = [0u8; 4096];
        let listed = {
            let vfs = crate::fs::VFS.lock();
            vfs.list_dir_by_path(path, &mut buf)
        };
        match listed {
            Ok(n) => {
                serial_println!("LIST_OK path={}", path);
                for line in buf[..n].split(|b| *b == b'\n') {
                    if line.is_empty() {
                        continue;
                    }
                    let Ok(text) = core::str::from_utf8(line) else { continue };
                    let mut fields = text.split('|');
                    let (Some(name), Some(kind), Some(size)) =
                        (fields.next(), fields.next(), fields.next())
                    else {
                        continue;
                    };
                    serial_println!("[STUDIO_FS_ENTRY] path={}|{}|{}", name, kind, size);
                }
            }
            Err(_) => {
                serial_println!("[STUDIO_FS] ERROR list failed path={}", path);
            }
        }
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("STUDIO_FS_READ") {
        let Some(path) = parts.next() else {
            serial_println!("[STUDIO_FS] ERROR missing path");
            return true;
        };
        let offset = parts.next().and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
        let length = parts.next().and_then(|v| v.parse::<usize>().ok()).unwrap_or(192);
        if !guest_path_is_safe(path, false) {
            serial_println!("[STUDIO_FS] ERROR unsafe path");
            return true;
        }
        // WHY the read is bounded: the reply is a line on the console, and
        // a line that is longer than the console's buffer is a line the
        // host never sees whole.
        let length = length.clamp(1, 192);
        let mut buf = [0u8; 192];
        let read = {
            let vfs = crate::fs::VFS.lock();
            vfs.read_file_range(path, offset, &mut buf[..length])
        };
        match read {
            Ok(n) => {
                let mut hex = [0u8; 384];
                let mut hex_len = 0usize;
                for byte in &buf[..n] {
                    hex[hex_len] = b"0123456789abcdef"[(byte >> 4) as usize];
                    hex[hex_len + 1] = b"0123456789abcdef"[(byte & 0x0f) as usize];
                    hex_len += 2;
                }
                serial_println!(
                    "[STUDIO_FS_READ] hex={} len={}",
                    core::str::from_utf8(&hex[..hex_len]).unwrap_or(""),
                    n
                );
            }
            Err(_) => {
                serial_println!("[STUDIO_FS] ERROR read failed path={}", path);
            }
        }
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("STUDIO_FS_BEGIN") {
        let Some(path) = parts.next() else {
            serial_println!("[STUDIO_FS] ERROR missing path");
            return true;
        };
        let len = parts.next().and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
        if !guest_path_is_safe(path, true) {
            serial_println!("[STUDIO_FS] ERROR unsafe path");
            return true;
        }
        if len == 0 || len > crate::fs::vfs::MAX_FILE_SIZE {
            serial_println!("[STUDIO_FS] ERROR invalid length {}", len);
            return true;
        }
        *GUEST_WRITE.lock() = Some(GuestWrite {
            path: String::from(path),
            expected_len: len,
            bytes: alloc::vec![0u8; len],
        });
        serial_println!("WRITE_READY path={}", path);
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("STUDIO_FS_CHUNK") {
        let Some(offset) = parts.next().and_then(|v| v.parse::<usize>().ok()) else {
            serial_println!("[STUDIO_FS] ERROR missing offset");
            return true;
        };
        let Some(hex) = parts.next() else {
            serial_println!("[STUDIO_FS] ERROR missing chunk");
            return true;
        };
        if hex.len() == 0 || hex.len() > 512 || hex.len() % 2 != 0 {
            serial_println!("[STUDIO_FS] ERROR invalid chunk");
            return true;
        }
        let chunk_len = hex.len() / 2;
        {
            let mut write = GUEST_WRITE.lock();
            let Some(ref mut state) = *write else {
                serial_println!("[STUDIO_FS] ERROR no write in progress");
                return true;
            };
            if offset.checked_add(chunk_len).map(|end| end <= state.expected_len) != Some(true) {
                serial_println!("[STUDIO_FS] ERROR chunk out of bounds");
                return true;
            }
            let raw = hex.as_bytes();
            for i in 0..chunk_len {
                let Some(hi) = hex_nibble(raw[i * 2]) else {
                    serial_println!("[STUDIO_FS] ERROR bad hex");
                    return true;
                };
                let Some(lo) = hex_nibble(raw[i * 2 + 1]) else {
                    serial_println!("[STUDIO_FS] ERROR bad hex");
                    return true;
                };
                state.bytes[offset + i] = (hi << 4) | lo;
            }
        }
        // WHY the guard is released first: this acknowledgement is the only
        // serial output the host waits for per chunk, and holding the write
        // lock across it would trade a console stall for a filesystem stall.
        serial_println!("CHUNK_OK offset={}", offset);
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("STUDIO_FS_COMMIT") {
        let mut write = GUEST_WRITE.lock();
        let Some(state) = write.take() else {
            serial_println!("[STUDIO_FS] ERROR no write in progress");
            return true;
        };
        let path = state.path.clone();
        let bytes = state.bytes;
        let written = {
            let mut vfs = crate::fs::VFS.lock();
            // WHY the parents are made first: a file written into a
            // directory the guest has never seen would be a file nobody
            // can list, and the host would believe it had been written.
            let mut parent = String::new();
            let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
            for part in &parts[..parts.len().saturating_sub(1)] {
                if !parent.is_empty() {
                    parent.push('/');
                }
                parent.push_str(part);
                let _ = vfs.mkdir(&parent);
            }
            vfs.create_file(&path, &bytes, false);
            vfs.sync()
        };
        match written {
            Ok(()) => serial_println!("WRITE_OK path={}", path),
            Err(_) => serial_println!("[STUDIO_FS] ERROR commit failed path={}", path),
        }
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("STUDIO_FS_DELETE_FILE") {
        let Some(path) = parts.next() else {
            serial_println!("[STUDIO_FS] ERROR missing path");
            return true;
        };
        if !guest_path_is_safe(path, true) {
            serial_println!("[STUDIO_FS] ERROR unsafe path");
            return true;
        }
        let removed = {
            let mut vfs = crate::fs::VFS.lock();
            vfs.unlink(path)
        };
        match removed {
            Ok(()) => serial_println!("DELETE_OK path={}", path),
            Err(_) => serial_println!("[STUDIO_FS] ERROR delete failed path={}", path),
        }
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("STUDIO_FS_MKDIR") {
        let Some(path) = parts.next() else {
            serial_println!("[STUDIO_FS] ERROR missing path");
            return true;
        };
        if !guest_path_is_safe(path, true) {
            serial_println!("[STUDIO_FS] ERROR unsafe path");
            return true;
        }
        {
            let mut vfs = crate::fs::VFS.lock();
            vfs.mkdir(path);
        }
        serial_println!("MKDIR_OK path={}", path);
        return true;
    }

    false
}

fn handle_rapp_command(s: &str) -> bool {
    let mut parts = s.split_ascii_whitespace();
    let Some(verb) = parts.next() else { return false; };

    if verb.eq_ignore_ascii_case("RAPP_BEGIN") {
        let Some(id) = parts.next() else { return true; };
        let Some(len) = parts.next().and_then(|v| v.parse::<usize>().ok()) else { return true; };
        if id.is_empty() || id.len() > 128 || len == 0 || len > crate::package::store::MAX_BLOB_SIZE {
            serial_println!("[RAPP_HOST] REJECT invalid package dimensions");
            return true;
        }
        *RAPP_TRANSFER.lock() = Some(RappTransfer {
            package_id: String::from(id),
            expected_len: len,
            bytes: alloc::vec![0u8; len],
            received: alloc::vec![false; len],
        });
        serial_println!("[RAPP_HOST] READY package={} bytes={}", id, len);
        return true;
    }

    if verb.eq_ignore_ascii_case("RAPP_CHUNK") {
        let Some(offset) = parts.next().and_then(|v| v.parse::<usize>().ok()) else { return true; };
        let Some(hex) = parts.next() else { return true; };
        if hex.len() == 0 || hex.len() > 48 || hex.len() % 2 != 0 { serial_println!("[RAPP_HOST] REJECT chunk"); return true; }
        let mut transfer = RAPP_TRANSFER.lock();
        let Some(ref mut state) = *transfer else { serial_println!("[RAPP_HOST] REJECT no transfer"); return true; };
        let chunk_len = hex.len() / 2;
        if offset.checked_add(chunk_len).map(|end| end <= state.expected_len) != Some(true) {
            serial_println!("[RAPP_HOST] REJECT chunk bounds");
            return true;
        }
        let raw = hex.as_bytes();
        for i in 0..chunk_len {
            let hi = hex_nibble(raw[i * 2]);
            let lo = hex_nibble(raw[i * 2 + 1]);
            let Some(hi) = hi else { serial_println!("[RAPP_HOST] REJECT hex"); return true; };
            let Some(lo) = lo else { serial_println!("[RAPP_HOST] REJECT hex"); return true; };
            state.bytes[offset + i] = (hi << 4) | lo;
            state.received[offset + i] = true;
        }
        serial_println!("[RAPP_HOST] CHUNK offset={} len={}", offset, chunk_len);
        return true;
    }

    // Stage-on-host, decide-on-device: the supply half of the Agent Store.
    //
    // WHY the verbs exist at all: syscall 27 `PackageInstall` reads
    // `/packages/{id}.rapp`, and nothing on the guest ever puts a `.rapp`
    // there -- `/packages` is write-denied to every application, and the
    // VFS's own writer for the namespace was built for exactly this caller
    // and had none. This path is the missing supply: the owner's host hands
    // a signed `.rapp` over the same console that provisions trust roots,
    // the kernel verifies it against the owner's own trust store and writes
    // it into the kernel-owned namespace, and the device -- the store
    // app, with the person in front of it -- makes the install decision
    // through the existing, already-trust-gated install syscall.
    //
    // WHY the artifact is inert after staging: `RAPP_STAGE_COMMIT` writes
    // bytes into `/packages` and touches nothing else. No registry entry,
    // no blob-store put, no intent registration. A staged file is a file a
    // person may look at; it becomes a package only when syscall 27
    // re-verifies the same bytes from the VFS and the registry activates
    // them. Staging therefore cannot install a package, activate an
    // override, or downgrade a protection: the only door from "file on
    // disk" to "running package" is still the transaction the kernel
    // already pins.
    //
    // WHY the bound is the install bound and not the verification bound:
    // the verification path (`verify_package`) reads up to 16 MiB while the
    // install path refuses anything over `MAX_BLOB_SIZE`. If staging
    // admitted the wider bound, the store could show a row that verifies
    // fine and then fails the install -- a screen that promises what the
    // platform will refuse. The install bound removes the mismatch from
    // the device's view.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("RAPP_STAGE") {
        let Some(id) = parts.next() else { return true; };
        let Some(len) = parts.next().and_then(|v| v.parse::<usize>().ok()) else { return true; };
        if id.is_empty() || id.len() > crate::package::rapp::RAPP_MAX_PACKAGE_ID_LEN
            || id.contains('/') || id.contains('\\') || id.contains("..")
            || len == 0 || len > crate::package::store::MAX_BLOB_SIZE
        {
            serial_println!("[RAPP_STAGE] REJECT invalid package dimensions");
            return true;
        }
        *RAPP_STAGE_TRANSFER.lock() = Some(RappTransfer {
            package_id: String::from(id),
            expected_len: len,
            bytes: alloc::vec![0u8; len],
            received: alloc::vec![false; len],
        });
        serial_println!("[RAPP_STAGE] READY package={} bytes={}", id, len);
        return true;
    }

    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("RAPP_STAGE") {
        serial_println!("[RAPP_STAGE] REJECT production staging requires the debug-control-plane feature");
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("RAPP_STAGE_CHUNK") {
        let Some(offset) = parts.next().and_then(|v| v.parse::<usize>().ok()) else { return true; };
        let Some(hex) = parts.next() else { return true; };
        if hex.len() == 0 || hex.len() > 48 || hex.len() % 2 != 0 {
            serial_println!("[RAPP_STAGE] REJECT chunk");
            return true;
        }
        let mut transfer = RAPP_STAGE_TRANSFER.lock();
        let Some(ref mut state) = *transfer else {
            serial_println!("[RAPP_STAGE] REJECT no transfer");
            return true;
        };
        let chunk_len = hex.len() / 2;
        if offset.checked_add(chunk_len).map(|end| end <= state.expected_len) != Some(true) {
            serial_println!("[RAPP_STAGE] REJECT chunk bounds");
            return true;
        }
        let raw = hex.as_bytes();
        for i in 0..chunk_len {
            let hi = hex_nibble(raw[i * 2]);
            let lo = hex_nibble(raw[i * 2 + 1]);
            let Some(hi) = hi else { serial_println!("[RAPP_STAGE] REJECT hex"); return true; };
            let Some(lo) = lo else { serial_println!("[RAPP_STAGE] REJECT hex"); return true; };
            state.bytes[offset + i] = (hi << 4) | lo;
            state.received[offset + i] = true;
        }
        serial_println!("[RAPP_STAGE] CHUNK offset={} len={}", offset, chunk_len);
        return true;
    }

    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("RAPP_STAGE_CHUNK") {
        serial_println!("[RAPP_STAGE] REJECT production chunk upload requires the debug-control-plane feature");
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("RAPP_STAGE_COMMIT") {
        let mut transfer = RAPP_STAGE_TRANSFER.lock();
        let Some(state) = transfer.take() else {
            serial_println!("[RAPP_STAGE] REJECT no transfer");
            return true;
        };
        if state.received.iter().any(|v| !*v) {
            serial_println!("[RAPP_STAGE] REJECT incomplete transfer");
            return true;
        }
        // The same chain the install path runs, in the install path's order,
        // so the byte a person is asked to install is a byte the kernel has
        // already decided to be installable: signature, digest, publisher
        // trust, revocation, the identifier the host named, and the
        // platform-publisher gate for the capabilities the manifest
        // declares. A package that names a capability 11/12/13/14/18/22/27/41
        // refuses here as "requires a platform publisher", distinctly, the
        // same way syscall 27 refuses it later.
        let verified = match crate::package::parse_rapp(&state.bytes) {
            Ok(manifest) if manifest.package_id == state.package_id => manifest,
            Ok(_) => { serial_println!("[RAPP_STAGE] REJECT package id mismatch"); return true; }
            Err(err) => { serial_println!("[RAPP_STAGE] REJECT verification failed: {:?}", err); return true; }
        };
        if crate::syscall::authorize_manifest_for_install(&verified).is_err() {
            serial_println!("[RAPP_STAGE] REJECT manifest requires a platform publisher");
            return true;
        }
        if !crate::package::rapp::arch_matches_device(verified.arch) {
            serial_println!("[RAPP_STAGE] REJECT architecture does not match this kernel");
            return true;
        }
        // WHY the empty-payload check lives here too: staging must not accept an
        // artifact the install path refuses. A zero-length payload is not a
        // launchable package; accepting it at staging would leave an inert blob
        // that staging reports as fine while the install gate would still
        // refuse, so staging refuses it by the same rule the legacy commit and
        // the syscall use.
        if verified.payload_len == 0 {
            serial_println!("[RAPP_STAGE] REJECT empty payload");
            return true;
        }
        let staged = {
            let mut vfs = crate::fs::VFS.lock();
            vfs.install_package_blob(&verified.package_id, &state.bytes)
        };
        match staged {
            Ok(_) => serial_println!(
                "[RAPP_STAGE] STAGED id={} version={}.{}.{} bytes={}",
                verified.package_id, verified.version.0, verified.version.1, verified.version.2,
                state.bytes.len()
            ),
            Err(_) => {
                // The write failed and the artifact is not on the device:
                // the namespace either refused it or the persistence
                // transaction restored the previous bytes. Nothing partial
                // is left, and nothing below ran, so there is nothing to
                // roll back -- the failure is the state.
                serial_println!("[RAPP_STAGE] REJECT package namespace write failed");
            }
        }
        return true;
    }

    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("RAPP_STAGE_COMMIT") {
        serial_println!("[RAPP_STAGE] REJECT production stage commit requires the debug-control-plane feature");
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("RAPP_COMMIT") {
        let mut transfer = RAPP_TRANSFER.lock();
        let Some(state) = transfer.take() else { serial_println!("[RAPP_HOST] REJECT no transfer"); return true; };
        if state.received.iter().any(|v| !*v) {
            serial_println!("[RAPP_HOST] REJECT incomplete transfer");
            return true;
        }
        let verified = match crate::package::parse_rapp(&state.bytes) {
            Ok(manifest) if manifest.package_id == state.package_id => manifest,
            Ok(_) => { serial_println!("[RAPP_HOST] REJECT package id mismatch"); return true; }
            Err(err) => { serial_println!("[RAPP_HOST] REJECT verification failed: {:?}", err); return true; }
        };
        if crate::syscall::authorize_manifest_for_install(&verified).is_err() {
            serial_println!("[RAPP_HOST] REJECT manifest requires a platform publisher");
            return true;
        }
        if !crate::package::rapp::arch_matches_device(verified.arch) {
            serial_println!("[RAPP_HOST] REJECT architecture does not match this kernel");
            return true;
        }
        // WHY the empty payload and dependency checks here: this is the legacy
        // console commit, and it must not admit a package the install syscall
        // would refuse. A zero-length payload is not a launchable artifact, and
        // an unsatisfied dependency would leave the package Active but broken;
        // the syscall path refuses both, so this path does too.
        if verified.payload_len == 0 {
            serial_println!("[RAPP_HOST] REJECT empty payload");
            return true;
        }
        let previous_entry = {
            let registry = crate::package::PACKAGE_REGISTRY.lock();
            registry.entries().iter().find(|e| e.package_id == verified.package_id).cloned()
        };
        let previous_blob = {
            let store = crate::package::PACKAGE_BLOB_STORE.lock();
            store.get(&verified.package_id).cloned()
        };
        if crate::package::PACKAGE_BLOB_STORE.lock().put(&verified.package_id, verified.version, &state.bytes).is_err() {
            serial_println!("[RAPP_HOST] REJECT package store persistence failed");
            return true;
        }
        let registry_ok = {
            let mut registry = crate::package::PACKAGE_REGISTRY.lock();
            registry.stage_verified(&verified).is_ok()
                && registry
                    .activate_version_with_policy(&verified.package_id, verified.version, &verified.policy)
                    .is_ok()
        };
        if registry_ok {
            if !verified.intents.is_empty() {
                crate::content::INTENT_REGISTRY.lock().register(&verified.package_id, &verified.intents);
            }
            serial_println!("[RAPP_HOST] INSTALLED id={} version={}.{}.{} protection={}",
                verified.package_id, verified.version.0, verified.version.1, verified.version.2,
                verified.protection.name());
        } else {
            if let Some(previous) = previous_blob {
                if let Ok(prev_bytes) = previous.read_all_verified() {
                    let _ = crate::package::PACKAGE_BLOB_STORE.lock().put(&previous.package_id, previous.version, &prev_bytes);
                }
            } else {
                let _ = crate::package::PACKAGE_BLOB_STORE.lock().remove(&verified.package_id);
            }
            if let Some(previous) = previous_entry {
                let _ = crate::package::PACKAGE_REGISTRY.lock().restore_entry(previous);
            } else {
                let _ = crate::package::PACKAGE_REGISTRY.lock().rollback_install(&verified.package_id, None);
            }
            serial_println!("[RAPP_HOST] REJECT registry activation failed");
        }
        return true;
    }

    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("RAPP_COMMIT") {
        serial_println!("[RAPP_HOST] REJECT legacy commit: production install control requires the debug-control-plane feature");
        return true;
    }

    if verb.eq_ignore_ascii_case("RAPP_LAUNCH") {
        let Some(id) = parts.next() else { return true; };
        match crate::syscall::dev_launch_verified_rapp(id) {
            Ok(tid) => serial_println!("[RAPP_HOST] LAUNCHED id={} task={}", id, tid.0),
            Err(err) => serial_println!("[RAPP_HOST] LAUNCH_FAILED id={} error={:?}", id, err),
        }
        return true;
    }

    if verb.eq_ignore_ascii_case("APP_LAUNCH") {
        let Some(id) = parts.next() else { return true; };
        match crate::syscall::dev_launch_app(id) {
            Ok(tid) => serial_println!("[RAPP_HOST] LAUNCHED id={} task={}", id, tid.0),
            Err(err) => serial_println!("[RAPP_HOST] LAUNCH_FAILED id={} error={:?}", id, err),
        }
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("RAPP_UNINSTALL") {
        let Some(id) = parts.next() else { return true; };
        match crate::syscall::dev_uninstall_verified_rapp(id) {
            Ok(()) => serial_println!("[RAPP_HOST] UNINSTALLED id={}", id),
            Err(err) => serial_println!("[RAPP_HOST] UNINSTALL_FAILED id={} error={:?}", id, err),
        }
        return true;
    }

    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("RAPP_UNINSTALL") {
        serial_println!("[RAPP_HOST] REJECT uninstall: production uninstall control requires the debug-control-plane feature");
        return true;
    }

    // WHY these two verbs exist, and WHY they are gated exactly like
    // RAPP_STAGE*: they are the fault-injection half of the install
    // transaction's test surface. `RAPP_FAULT_SEAM` arms the debug-only halt
    // point that `commit_verified_rapp_install` (the syscall-27 transaction)
    // checks between its stage commit and its payload put, and
    // `RAPP_FAULT_INSTALL` drives that same transaction over a console
    // transfer, so tests/verify_staged_rapp_crash_window.py can land a
    // simulated power loss in the documented crash window deterministically
    // instead of racing a real install against a kill. The seam flag is RAM
    // only, the halt is not a panic (no panic marker, no panic policy), and
    // production images refuse both verbs by name -- the fault module itself
    // is compiled out there.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("RAPP_FAULT_SEAM") {
        let Some(mode) = parts.next() else {
            serial_println!("[RAPP_FAULT] REJECT missing mode (arm|disarm|status)");
            return true;
        };
        if mode.eq_ignore_ascii_case("arm") {
            crate::package::fault::set_install_stage_fault_seam(true);
            serial_println!("[RAPP_FAULT] SEAM ARMED: the next stage-first install halts after its stage commit, before the payload put");
        } else if mode.eq_ignore_ascii_case("disarm") {
            crate::package::fault::set_install_stage_fault_seam(false);
            serial_println!("[RAPP_FAULT] SEAM DISARMED");
        } else if mode.eq_ignore_ascii_case("status") {
            serial_println!(
                "[RAPP_FAULT] SEAM {}",
                if crate::package::fault::install_stage_fault_seam_armed() { "ARMED" } else { "DISARMED" }
            );
        } else {
            serial_println!("[RAPP_FAULT] REJECT unknown mode '{}'", mode);
        }
        return true;
    }

    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("RAPP_FAULT_SEAM") {
        serial_println!("[RAPP_FAULT] REJECT production fault seam requires the debug-control-plane feature");
        return true;
    }

    // The rollback half of the same test surface: `RAPP_FAULT_ROLLBACK` arms
    // the debug-only halt point inside `rollback_install` (in-RAM restore
    // applied, registry journal commit not yet done -- the interrupted-
    // rollback window), gated and refused exactly like `RAPP_FAULT_SEAM`.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("RAPP_FAULT_ROLLBACK") {
        let Some(mode) = parts.next() else {
            serial_println!("[RAPP_FAULT] REJECT missing mode (arm|disarm|status)");
            return true;
        };
        if mode.eq_ignore_ascii_case("arm") {
            crate::package::fault::set_install_rollback_fault_seam(true);
            serial_println!("[RAPP_FAULT] ROLLBACK SEAM ARMED: the next install rollback halts after the in-RAM restore, before the registry journal commit");
        } else if mode.eq_ignore_ascii_case("disarm") {
            crate::package::fault::set_install_rollback_fault_seam(false);
            serial_println!("[RAPP_FAULT] ROLLBACK SEAM DISARMED");
        } else if mode.eq_ignore_ascii_case("status") {
            serial_println!(
                "[RAPP_FAULT] ROLLBACK SEAM {}",
                if crate::package::fault::install_rollback_fault_seam_armed() { "ARMED" } else { "DISARMED" }
            );
        } else {
            serial_println!("[RAPP_FAULT] REJECT unknown mode '{}'", mode);
        }
        return true;
    }

    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("RAPP_FAULT_ROLLBACK") {
        serial_println!("[RAPP_FAULT] REJECT production rollback fault seam requires the debug-control-plane feature");
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("RAPP_FAULT_INSTALL") {
        let mut transfer = RAPP_TRANSFER.lock();
        let Some(state) = transfer.take() else {
            serial_println!("[RAPP_FAULT] REJECT no transfer");
            return true;
        };
        if state.received.iter().any(|v| !*v) {
            serial_println!("[RAPP_FAULT] REJECT incomplete transfer");
            return true;
        }
        // WHY the same chain as the install path, in the install path's order:
        // a fault-injection install must not admit a package the syscall-27
        // path would refuse, or the journey would pin a window the real path
        // never has. Signature, digest, publisher trust, revocation, the
        // identifier the host named, the platform-publisher gate, the device
        // architecture, and the empty-payload rule are the RAPP_COMMIT chain
        // verbatim, with [RAPP_FAULT] reply markers.
        let verified = match crate::package::parse_rapp(&state.bytes) {
            Ok(manifest) if manifest.package_id == state.package_id => manifest,
            Ok(_) => { serial_println!("[RAPP_FAULT] REJECT package id mismatch"); return true; }
            Err(err) => { serial_println!("[RAPP_FAULT] REJECT verification failed: {:?}", err); return true; }
        };
        if crate::syscall::authorize_manifest_for_install(&verified).is_err() {
            serial_println!("[RAPP_FAULT] REJECT manifest requires a platform publisher");
            return true;
        }
        if !crate::package::rapp::arch_matches_device(verified.arch) {
            serial_println!("[RAPP_FAULT] REJECT architecture does not match this kernel");
            return true;
        }
        if verified.payload_len == 0 {
            serial_println!("[RAPP_FAULT] REJECT empty payload");
            return true;
        }
        let pkg_id = state.package_id.clone();
        let version = verified.version;
        drop(transfer);
        // The transaction is the syscall-27 transaction: stage first, then
        // payload put, then activate, with the same rollback on a failed step.
        // With the seam armed this call does not return -- the guest halts
        // between the stage commit and the put.
        match crate::syscall::commit_verified_rapp_install(&verified, &state.bytes) {
            Ok(()) => serial_println!(
                "[RAPP_FAULT] INSTALL COMMITTED id={} version={}.{}.{}",
                pkg_id, version.0, version.1, version.2
            ),
            Err(err) => serial_println!("[RAPP_FAULT] INSTALL FAILED id={} error={:?}", pkg_id, err),
        }
        return true;
    }

    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("RAPP_FAULT_INSTALL") {
        serial_println!("[RAPP_FAULT] REJECT production fault install requires the debug-control-plane feature");
        return true;
    }

    // WHY these verbs are gated like RAPP_STAGE*: the candidate staging
    // pipeline is an unauthenticated COM1 supply path. An APK_STAGE_BEGIN
    // allocates one of eight candidate sessions, and an unclaimed session
    // cannot be discarded by any process, so a peer that allocates all eight
    // and never commits them sticks the slots until reboot. Production
    // refuses the whole family by name, exactly as it refuses RAPP_STAGE*.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("APK_STAGE_BEGIN") {
        let Some(id) = parts.next() else { return true; };
        let Some(len) = parts.next().and_then(|v| v.parse::<usize>().ok()) else { return true; };
        if id.is_empty() || id.len() > 128 || len == 0 || len > crate::package::store::MAX_RUNTIME_ARTIFACT_SIZE {
            serial_println!("[APK_HOST] REJECT invalid package dimensions");
            return true;
        }
        let handle = match crate::package::store::CANDIDATE_ARTIFACT_STORE.lock().allocate_session(id, len) {
            Ok(h) => h,
            Err(_) => {
                serial_println!("[APK_HOST] REJECT candidate session allocation failed");
                return true;
            }
        };
        serial_println!("[APK_HOST] READY package={} bytes={} handle={}", id, len, handle);
        return true;
    }

    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("APK_STAGE_BEGIN") {
        serial_println!("[APK_HOST] REJECT production package staging requires the debug-control-plane feature");
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("APK_STAGE_VFS") {
        let Some(id) = parts.next() else { return true; };
        let Some(vfs_path) = parts.next() else { return true; };
        if id.is_empty() || id.len() > 128 || !vfs_path.starts_with('/') {
            serial_println!("[APK_HOST] REJECT invalid package dimensions");
            return true;
        }
        let mut len_opt: Option<usize> = None;
        for _ in 0..100_000 {
            if let Some(vfs) = crate::fs::vfs::VFS.try_lock() {
                len_opt = vfs.file_size_by_path(vfs_path).ok();
                break;
            }
            core::hint::spin_loop();
        }
        let Some(len) = len_opt.filter(|&sz| sz > 0 && sz <= crate::package::store::MAX_RUNTIME_ARTIFACT_SIZE) else {
            serial_println!("[APK_HOST] REJECT vfs read failed for {}", vfs_path);
            return true;
        };
        let handle = {
            let mut store = crate::package::store::CANDIDATE_ARTIFACT_STORE.lock();
            let Ok(h) = store.allocate_session(id, len) else {
                serial_println!("[APK_HOST] REJECT candidate session allocation failed");
                return true;
            };
            if store.reserve_session_exact(h, len).is_err() {
                let _ = store.discard(h, crate::package::store::CandidateOwner::System);
                serial_println!("[APK_HOST] REJECT candidate session reserve failed");
                return true;
            }
            h
        };
        let mut offset = 0usize;
        let mut chunk_buf = alloc::vec![0u8; 65536];
        while offset < len {
            let want = core::cmp::min(chunk_buf.len(), len - offset);
            let mut read_res: Option<Result<usize, ()>> = None;
            for _ in 0..100_000 {
                if let Some(vfs) = crate::fs::vfs::VFS.try_lock() {
                    read_res = Some(vfs.read_file_range(vfs_path, offset, &mut chunk_buf[..want]).map_err(|_| ()));
                    break;
                }
                core::hint::spin_loop();
            }
            let Ok(n) = read_res.unwrap_or(Err(())) else {
                let _ = crate::package::store::CANDIDATE_ARTIFACT_STORE
                    .lock()
                    .discard(handle, crate::package::store::CandidateOwner::System);
                serial_println!("[APK_HOST] REJECT vfs read failed for {}", vfs_path);
                return true;
            };
            if n == 0 {
                break;
            }
            if crate::package::store::CANDIDATE_ARTIFACT_STORE
                .lock()
                .append_chunk(handle, &chunk_buf[..n])
                .is_err()
            {
                let _ = crate::package::store::CANDIDATE_ARTIFACT_STORE
                    .lock()
                    .discard(handle, crate::package::store::CandidateOwner::System);
                serial_println!("[APK_HOST] REJECT chunk append failed");
                return true;
            }
            offset += n;
        }
        if offset != len {
            let _ = crate::package::store::CANDIDATE_ARTIFACT_STORE
                .lock()
                .discard(handle, crate::package::store::CandidateOwner::System);
            serial_println!("[APK_HOST] REJECT incomplete vfs read for {}", vfs_path);
            return true;
        }
        serial_println!("[APK_HOST] READY package={} bytes={} handle={}", id, len, handle);
        return true;
    }

    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("APK_STAGE_VFS") {
        serial_println!("[APK_HOST] REJECT production vfs staging requires the debug-control-plane feature");
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("APK_STAGE_CHUNK") {
        let Some(handle) = parts.next().and_then(|v| v.parse::<u32>().ok()) else { return true; };
        let Some(offset) = parts.next().and_then(|v| v.parse::<usize>().ok()) else { return true; };
        let Some(hex) = parts.next() else { return true; };
        if hex.is_empty() || hex.len() > 256 || hex.len() % 2 != 0 {
            serial_println!("[APK_HOST] REJECT chunk format");
            return true;
        }
        let chunk_len = hex.len() / 2;
        let mut chunk = alloc::vec![0u8; chunk_len];
        let raw = hex.as_bytes();
        for i in 0..chunk_len {
            let hi = hex_nibble(raw[i * 2]);
            let lo = hex_nibble(raw[i * 2 + 1]);
            let (Some(hi), Some(lo)) = (hi, lo) else {
                serial_println!("[APK_HOST] REJECT hex");
                return true;
            };
            chunk[i] = (hi << 4) | lo;
        }
        match crate::package::store::CANDIDATE_ARTIFACT_STORE.lock().append_chunk(handle, &chunk) {
            Ok(()) => serial_println!("[APK_HOST] CHUNK handle={} offset={} len={}", handle, offset, chunk_len),
            Err(_) => serial_println!("[APK_HOST] REJECT chunk append failed"),
        }
        return true;
    }

    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("APK_STAGE_CHUNK") {
        serial_println!("[APK_HOST] REJECT production chunk upload requires the debug-control-plane feature");
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("APK_STAGE_COMMIT") {
        let Some(handle) = parts.next().and_then(|v| v.parse::<u32>().ok()) else { return true; };
        let candidate_info = {
            let store = crate::package::store::CANDIDATE_ARTIFACT_STORE.lock();
            let Some(cand) = store.get_candidate(handle) else {
                serial_println!("[APK_HOST] REJECT handle not found");
                return true;
            };
            if cand.bytes.len() < cand.expected_len {
                serial_println!("[APK_HOST] REJECT incomplete transfer");
                return true;
            }
            let digest = cand.compute_digest();
            (cand.package_name.clone(), digest)
        };
        // Find acrd coordinator task
        let acrd_tid = match crate::task::SCHEDULER.lock().find_live_task_named("acrd") {
            Some(tid) => tid,
            None => {
                serial_println!("[APK_HOST] REJECT acrd coordinator not running");
                return true;
            }
        };
        if crate::package::store::CANDIDATE_ARTIFACT_STORE
            .lock()
            .claim_candidate(handle, acrd_tid.0)
            .is_err()
        {
            serial_println!("[APK_HOST] REJECT candidate ownership claim failed");
            return true;
        }
        // Construct 48-byte INST descriptor to acrd
        let mut inst_msg = [0u8; 48];
        inst_msg[0..4].copy_from_slice(b"INST");
        inst_msg[4..8].copy_from_slice(&handle.to_le_bytes());
        inst_msg[8..12].copy_from_slice(&0u32.to_le_bytes());
        inst_msg[12..16].copy_from_slice(&0u32.to_le_bytes());
        inst_msg[16..48].copy_from_slice(&candidate_info.1);

        match crate::ipc::IPC_ROUTER.lock().send_direct(crate::task::TaskId(0), acrd_tid, 0x5453_4E49, &inst_msg) {
            Ok(()) => serial_println!("[APK_HOST] COMMITTED handle={} package={}", handle, candidate_info.0),
            Err(_) => serial_println!("[APK_HOST] REJECT ipc to acrd failed"),
        }
        return true;
    }

    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("APK_STAGE_COMMIT") {
        serial_println!("[APK_HOST] REJECT production stage commit requires the debug-control-plane feature");
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("APK_FAULT") {
        let Some(pkg) = parts.next() else { return true; };
        let fault_type = parts.next().unwrap_or("pf");
        let target = {
            let sched = crate::task::SCHEDULER.lock();
            let cid = sched.find_live_task_named(pkg);
            let pid = cid.and_then(|id| sched.get_task(id)).map(|t| t.parent_id);
            match (cid, pid) {
                (Some(c), Some(p)) => Some((c, p)),
                _ => None,
            }
        };
        let Some((child_id, parent_id)) = target else {
            serial_println!("[APK_HOST] REJECT package '{}' task not found", pkg);
            return true;
        };
        let mut crsh_msg = [0u8; 8];
        crsh_msg[0..4].copy_from_slice(b"CRSH");
        let mode_bytes: &[u8; 4] = match fault_type.to_ascii_lowercase().as_str() {
            "ud" | "#ud" | "ud2" => b"#UD ",
            "de" | "#de" | "div0" => b"#DE ",
            "panic" | "pan" => b"PANI",
            _ => b"PAGE",
        };
        crsh_msg[4..8].copy_from_slice(mode_bytes);
        match crate::ipc::IPC_ROUTER.lock().send_direct(parent_id, child_id, 0x4853_5243, &crsh_msg) {
            Ok(()) => serial_println!("[APK_HOST] FAULT_INJECTED pkg={} mode={} child={} parent={}", pkg, fault_type, child_id.0, parent_id.0),
            Err(_) => serial_println!("[APK_HOST] REJECT crsh ipc failed"),
        }
        return true;
    }

    if verb.eq_ignore_ascii_case("INTENT_RESOLVE") {
        let Some(kind_str) = parts.next() else {
            serial_println!("[INTENT] REJECT missing kind");
            return true;
        };
        let Some(value) = parts.next() else {
            serial_println!("[INTENT] REJECT missing value");
            return true;
        };
        let kind = match kind_str.to_ascii_lowercase().as_str() {
            "mime" => crate::content::intent::IntentKind::Mime,
            "scheme" => crate::content::intent::IntentKind::Scheme,
            "action" => crate::content::intent::IntentKind::Action,
            _ => {
                serial_println!("[INTENT] REJECT unknown kind '{}'", kind_str);
                return true;
            }
        };
        let registry = crate::content::INTENT_REGISTRY.lock();
        match registry.resolve(kind, value) {
            Some(pkg) => serial_println!("[INTENT] RESOLVE {} '{}' -> '{}'", kind_str, value, pkg),
            None => serial_println!("[INTENT] REFUSE {} '{}' -> NONE", kind_str, value),
        }
        return true;
    }

    if verb.eq_ignore_ascii_case("INPUT_TOUCH") {
        let phase = match parts.next().map(|v| v.to_ascii_uppercase()).as_deref() {
            Some("DOWN") => crate::input::TouchPhase::Down,
            Some("MOVE") => crate::input::TouchPhase::Move,
            Some("UP") => crate::input::TouchPhase::Up,
            Some("CANCEL") => crate::input::TouchPhase::Cancel,
            _ => { serial_println!("[COM1 INPUT] REJECT invalid touch phase"); return true; }
        };
        let Some(px) = parts.next().and_then(|v| v.parse::<u32>().ok()) else { return true; };
        let Some(py) = parts.next().and_then(|v| v.parse::<u32>().ok()) else { return true; };
        let Some(slot) = parts.next().and_then(|v| v.parse::<u8>().ok()) else { return true; };
        // INPUT_TOUCH carries logical portrait coordinates (px, py), the same
        // CoordinateSpace the compositor, window manager and apps use. Mapping
        // the guest's letterboxed scanout back into UI space here would duplicate
        // the presentation geometry in a second place with different constants,
        // which previously rejected every gesture above the landscape midpoint.
        const LOGICAL_WIDTH: u32 = 720;
        const LOGICAL_HEIGHT: u32 = 1440;
        if px >= LOGICAL_WIDTH || py >= LOGICAL_HEIGHT || slot >= crate::input::MAX_TOUCH_SLOTS as u8 {
            serial_println!(
                "[COM1 INPUT] REJECT touch bounds x={} y={} (logical {}x{})",
                px, py, LOGICAL_WIDTH, LOGICAL_HEIGHT
            );
            return true;
        }
        crate::input::post_touch_event(slot, px, py, if phase == crate::input::TouchPhase::Up { 0 } else { 512 }, phase);
        // WHY an accepted touch is not printed: a drag is twenty to forty of these
        // lines, each one a byte-poked transmit that used to hold interrupts off
        // for its whole length, all to say nothing a host could not act on. The
        // rejections above stay, because those are the answers that change what the
        // sender does next. The tap path keeps its own marker
        // (`Hardware touch tap received`) for the latency bench to correlate on.
        return true;
    }

    if verb.eq_ignore_ascii_case("INPUT_KEY") {
        let Some(code) = parts.next().and_then(|v| v.parse::<u32>().ok()) else { return true; };
        if code > 0x10FFFF { serial_println!("[COM1 INPUT] REJECT key code"); return true; }
        if let Some(c) = core::char::from_u32(code) {
            crate::input::post_char_event(c);
            // Never echo typed characters: they may contain credentials.
        }
        return true;
    }

    // WHY this is the only key-name table: handle_serial_command asks this handler
    // before its own chain and returns whenever it answers, so a second INPUT_KEYCODE
    // branch written further down that chain is never reached. The one that used to
    // live there named Enter and Backspace the wrong way round.
    if verb.eq_ignore_ascii_case("INPUT_KEYCODE") {
        let Some(name) = parts.next() else { return true; };
        let code = match name.to_ascii_uppercase().as_str() {
            "ENTER" => crate::input::KeyCode::Enter,
            "ESCAPE" | "ESC" => crate::input::KeyCode::Escape,
            "BACKSPACE" => crate::input::KeyCode::Backspace,
            "TAB" => crate::input::KeyCode::Tab,
            "ARROWUP" | "UP" => crate::input::KeyCode::ArrowUp,
            "ARROWDOWN" | "DOWN" => crate::input::KeyCode::ArrowDown,
            "ARROWLEFT" | "LEFT" => crate::input::KeyCode::ArrowLeft,
            "ARROWRIGHT" | "RIGHT" => crate::input::KeyCode::ArrowRight,
            "HOME" => crate::input::KeyCode::Home,
            "END" => crate::input::KeyCode::End,
            "PAGEUP" => crate::input::KeyCode::PageUp,
            "PAGEDOWN" => crate::input::KeyCode::PageDown,
            _ => { serial_println!("[COM1 INPUT] REJECT key code"); return true; }
        };
        crate::input::post_key_event(crate::input::KeyEvent {
            source: crate::input::InputSource::DeviceStudio,
            action: crate::input::KeyAction::Down,
            code,
            shift: false,
            ctrl: false,
            alt: false,
            meta: false,
        });
        serial_println!("[COM1 INPUT] KEYCODE {:?}", code);
        return true;
    }

    if verb.eq_ignore_ascii_case("NAV") {
        let action = parts.next().map(|v| v.to_ascii_uppercase());
        let kind = match action.as_deref() {
            Some("HOME") => Some(crate::input::GestureKind::Home),
            Some("BACK") => Some(crate::input::GestureKind::Back),
            Some("RECENTS") | Some("OVERVIEW") => Some(crate::input::GestureKind::Recents),
            _ => None,
        };
        if let Some(kind) = kind {
            let ev = crate::drivers::input::InputEvent::from_canonical(crate::input::GestureEvent {
                kind,
                position: crate::input::Point { x: 360, y: 1400 },
                delta_x: 0,
                delta_y: 0,
                pointer_id: 0,
                scale_milli: 1000,
            });
            crate::drivers::input::dispatch_to_focused_window(ev);
            crate::event::broadcast_event(crate::event::EVENT_TOUCH_INPUT);
            serial_println!("[COM1 INPUT] NAV {:?}", kind);
        } else {
            serial_println!("[COM1 INPUT] REJECT unknown NAV action");
        }
        return true;
    }

    if verb.eq_ignore_ascii_case("ORIENTATION") {
        let opt = parts.next().map(|v| v.to_ascii_uppercase());
        let set_kms_orientation = |orient: crate::drivers::display_kms::DisplayOrientation,
                                    phys_w: u16,
                                    phys_h: u16| {
            let mut applied = false;
            for _ in 0..100 {
                if let Some(mut kms) = crate::drivers::display_kms::DRM_KMS.try_lock() {
                    kms.set_orientation(orient);
                    drop(kms);
                    applied = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !applied {
                return false;
            }
            // Keep the physical scanout in lockstep with the KMS logical
            // scanout: present_argb8888 then blits 1:1 in both orientations
            // (720x1440 portrait, 1440x720 landscape) with no resample.
            // Called after the KMS guard is dropped so the two locks are
            // never held together.
            if !crate::framebuffer::set_physical_mode(phys_w, phys_h) {
                serial_println!(
                    "[DISPLAY_HAL] WARN: physical scanout {}x{} rejected; staying on previous mode",
                    phys_w,
                    phys_h
                );
            }
            true
        };
        match opt.as_deref() {
            Some("LANDSCAPE") | Some("LANDSCAPE_RIGHT") | Some("LANDSCAPERIGHT") => {
                if !set_kms_orientation(crate::drivers::display_kms::DisplayOrientation::LandscapeRight, 1440, 720) {
                    serial_println!("[DISPLAY_HAL] REJECT orientation controller busy");
                    return true;
                }
                if let Some(mut sm) = crate::sensor::SENSOR_MANAGER.try_lock() {
                    sm.imu.accel = crate::sensor::Vector3D { x: 980, y: 0, z: 0 };
                }
                serial_println!("[DISPLAY_HAL] Orientation changed to LandscapeRight. KMS scanout updated to 1440x720 landscape.");
            }
            Some("LANDSCAPE_LEFT") | Some("LANDSCAPELEFT") => {
                if !set_kms_orientation(crate::drivers::display_kms::DisplayOrientation::LandscapeLeft, 1440, 720) {
                    serial_println!("[DISPLAY_HAL] REJECT orientation controller busy");
                    return true;
                }
                if let Some(mut sm) = crate::sensor::SENSOR_MANAGER.try_lock() {
                    sm.imu.accel = crate::sensor::Vector3D { x: -980, y: 0, z: 0 };
                }
                serial_println!("[DISPLAY_HAL] Orientation changed to LandscapeLeft. KMS scanout updated to 1440x720 landscape.");
            }
            Some("PORTRAIT") => {
                if !set_kms_orientation(crate::drivers::display_kms::DisplayOrientation::Portrait, 720, 1440) {
                    serial_println!("[DISPLAY_HAL] REJECT orientation controller busy");
                    return true;
                }
                if let Some(mut sm) = crate::sensor::SENSOR_MANAGER.try_lock() {
                    sm.imu.accel = crate::sensor::Vector3D { x: 0, y: 980, z: 0 };
                }
                serial_println!("[DISPLAY_HAL] Orientation changed to Portrait. KMS scanout updated to 720x1440 native scanout.");
            }
            _ => {
                serial_println!("[DISPLAY_HAL] REJECT invalid orientation option");
            }
        }
        return true;
    }

    // DEBUG-ONLY: installs a publisher trust root from the unauthenticated console.
    // A trust root decides which signed .rapp packages the whole device accepts, so
    // an attacker with the serial socket could get their own publisher trusted.
    // Compiled out of production images behind `debug-control-plane`; the owner
    // provisions a root once on a provisioning build and the journalled record is
    // restored at boot (REVOCATION_REGISTRY.seed), so a production image keeps the
    // roots it was provisioned with but cannot mint new ones over COM1.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("RAPP_TRUST") {
        let Some(key_hex) = parts.next() else {
            serial_println!("[RAPP_HOST] REJECT trust key missing");
            return true;
        };
        let Some(publisher) = parts.next() else {
            serial_println!("[RAPP_HOST] REJECT trust publisher missing");
            return true;
        };
        if key_hex.len() != 64 || publisher.is_empty() || publisher.len() > 32 {
            serial_println!("[RAPP_HOST] REJECT trust key dimensions");
            return true;
        }
        let raw = key_hex.as_bytes();
        let mut key = [0u8; 32];
        let mut valid_hex = true;
        for i in 0..32 {
            let hi = hex_nibble(raw[i * 2]);
            let lo = hex_nibble(raw[i * 2 + 1]);
            match (hi, lo) {
                (Some(h), Some(l)) => key[i] = (h << 4) | l,
                _ => {
                    valid_hex = false;
                    break;
                }
            }
        }
        if !valid_hex {
            serial_println!("[RAPP_HOST] REJECT trust hex");
            return true;
        }
        if crate::package::revocation::is_system_publisher_identity(publisher) {
            serial_println!("[RAPP_HOST] REJECT system publisher cannot be provisioned via serial");
            return true;
        }
        let mut reg = crate::package::REVOCATION_REGISTRY.lock();
        let res = reg.trust_key(key, publisher).or_else(|_| {
            reg.grant_trust_root(key, publisher)
        });
        match res {
            Ok(()) => serial_println!("[RAPP_HOST] TRUSTED publisher={}", publisher),
            Err(err) => serial_println!("[RAPP_HOST] TRUST_FAILED {}", err),
        }
        return true;
    }

    // DEBUG-ONLY: installs an update publisher key from the unauthenticated
    // console.
    //
    // WHY this verb exists: an update package names the publisher that signed
    // it, and the device has to decide whether that publisher may replace the
    // running image. The device decides that against a trust root the owner
    // installed -- the same shape as `RAPP_TRUST`, and the same channel: the
    // console the owner holds.
    //
    // WHY it is a SEPARATE verb from `RAPP_TRUST`: an update publisher may
    // replace the operating system image, and an application publisher may
    // not. Installing one must never install the other, so the owner makes
    // two decisions in two words.
    //
    // WHY it is compiled out of production images behind
    // `debug-control-plane`: the console carries no CapHandle and no caller
    // identity, so a production image keeps the keys it was provisioned with
    // but cannot mint new ones over COM1.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("OTA_TRUST") {
        let Some(key_hex) = parts.next() else {
            serial_println!("[OTA_HOST] REJECT trust key missing");
            return true;
        };
        if key_hex.len() != 64 {
            serial_println!("[OTA_HOST] REJECT trust key dimensions");
            return true;
        }
        let raw = key_hex.as_bytes();
        let mut key = [0u8; 32];
        let mut valid_hex = true;
        for i in 0..32 {
            let hi = hex_nibble(raw[i * 2]);
            let lo = hex_nibble(raw[i * 2 + 1]);
            match (hi, lo) {
                (Some(h), Some(l)) => key[i] = (h << 4) | l,
                _ => {
                    valid_hex = false;
                    break;
                }
            }
        }
        if !valid_hex {
            serial_println!("[OTA_HOST] REJECT trust hex");
            return true;
        }
        // The publisher identity is derived from the key itself, so the console
        // line cannot claim a publisher the key does not belong to.
        let publisher = format!("update-publisher-{}", crate::package::revocation::publisher_fingerprint(&key));
        let mut reg = crate::package::REVOCATION_REGISTRY.lock();
        match reg.trust_update_key(key, &publisher) {
            Ok(()) => serial_println!("[OTA_HOST] TRUSTED update publisher={}", publisher),
            Err(err) => serial_println!("[OTA_HOST] TRUST_FAILED {}", err),
        }
        return true;
    }

    // DEBUG-ONLY: installs a post-quantum publisher trust root from the
    // unauthenticated console.
    //
    // WHY this verb exists: the device's policy asks for a classical and a
    // post-quantum signature, so a publisher that signs packages has to be
    // trusted with an ML-DSA root as well as an Ed25519 one. The root is
    // installed by the owner, on the same channel as the classical roots.
    //
    // WHY it is a chunked transfer: an ML-DSA public key is thousands of
    // bytes, and the console line buffer holds 512.
    //
    // WHY it is compiled out of production images behind
    // `debug-control-plane`: the console carries no CapHandle and no caller
    // identity, so a production image keeps the roots it was provisioned with
    // but cannot mint new ones over COM1.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("PQ_TRUST_BEGIN") {
        let Some(domain) = parts.next() else {
            serial_println!("[PQ_HOST] REJECT trust domain missing");
            return true;
        };
        let Some(algorithm) = parts.next() else {
            serial_println!("[PQ_HOST] REJECT trust algorithm missing");
            return true;
        };
        let Some(publisher) = parts.next() else {
            serial_println!("[PQ_HOST] REJECT trust publisher missing");
            return true;
        };
        let update_domain = if domain.eq_ignore_ascii_case("UPDATE") {
            true
        } else if domain.eq_ignore_ascii_case("PACKAGE") {
            false
        } else {
            serial_println!("[PQ_HOST] REJECT trust domain");
            return true;
        };
        let (algorithm, expected_len) = if algorithm.eq_ignore_ascii_case("MLDSA65") {
            (
                interos_pqc::SignatureAlgorithm::MlDsa65,
                interos_pqc::ML_DSA_65_PUBLIC_KEY_LEN,
            )
        } else if algorithm.eq_ignore_ascii_case("MLDSA87") {
            (
                interos_pqc::SignatureAlgorithm::MlDsa87,
                interos_pqc::ML_DSA_87_PUBLIC_KEY_LEN,
            )
        } else {
            serial_println!("[PQ_HOST] REJECT trust algorithm");
            return true;
        };
        if publisher.is_empty() || publisher.len() > 32 {
            serial_println!("[PQ_HOST] REJECT trust publisher dimensions");
            return true;
        }
        if crate::package::revocation::is_system_publisher_identity(publisher) {
            serial_println!("[PQ_HOST] REJECT system publisher cannot be provisioned via serial");
            return true;
        }
        *PQ_TRUST_TRANSFER.lock() = Some(PqTrustTransfer {
            update_domain,
            algorithm,
            publisher: String::from(publisher),
            bytes: alloc::vec![0u8; expected_len],
            received: alloc::vec![false; expected_len],
        });
        serial_println!("[PQ_HOST] READY algorithm={} bytes={}", algorithm.name(), expected_len);
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("PQ_TRUST_CHUNK") {
        let Some(offset) = parts.next().and_then(|v| v.parse::<usize>().ok()) else {
            serial_println!("[PQ_HOST] REJECT chunk offset");
            return true;
        };
        let Some(hex) = parts.next() else {
            serial_println!("[PQ_HOST] REJECT chunk");
            return true;
        };
        if hex.len() == 0 || hex.len() > 48 || hex.len() % 2 != 0 {
            serial_println!("[PQ_HOST] REJECT chunk");
            return true;
        }
        let mut transfer = PQ_TRUST_TRANSFER.lock();
        let Some(ref mut state) = *transfer else {
            serial_println!("[PQ_HOST] REJECT no transfer");
            return true;
        };
        let chunk_len = hex.len() / 2;
        if offset.checked_add(chunk_len).map(|end| end <= state.bytes.len()) != Some(true) {
            serial_println!("[PQ_HOST] REJECT chunk bounds");
            return true;
        }
        let raw = hex.as_bytes();
        for i in 0..chunk_len {
            let hi = hex_nibble(raw[i * 2]);
            let lo = hex_nibble(raw[i * 2 + 1]);
            let Some(hi) = hi else {
                serial_println!("[PQ_HOST] REJECT hex");
                return true;
            };
            let Some(lo) = lo else {
                serial_println!("[PQ_HOST] REJECT hex");
                return true;
            };
            state.bytes[offset + i] = (hi << 4) | lo;
            state.received[offset + i] = true;
        }
        serial_println!("[PQ_HOST] CHUNK offset={} len={}", offset, chunk_len);
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("PQ_TRUST_COMMIT") {
        // WHY the transfer lock is scoped to the take: the floor raise below
        // acquires other kernel locks, and a provisioning act should hold no
        // lock it does not need across them.
        let state = {
            let mut transfer = PQ_TRUST_TRANSFER.lock();
            transfer.take()
        };
        let Some(state) = state else {
            serial_println!("[PQ_HOST] REJECT no transfer");
            return true;
        };
        if state.received.iter().any(|v| !*v) {
            serial_println!("[PQ_HOST] REJECT incomplete transfer");
            return true;
        }
        let key_id = crate::package::revocation::pq_key_id(&state.bytes);
        // WHY the revocation registry lock is scoped to the trust install:
        // the floor raise below takes the package registry lock, and every
        // other path takes the revocation registry *under* the package
        // registry lock. Holding both here would invert that order and could
        // deadlock against a concurrent install.
        let result = {
            let mut registry = crate::package::REVOCATION_REGISTRY.lock();
            if state.update_domain {
                registry.trust_update_pq_key(state.algorithm, &state.bytes, &state.publisher)
            } else {
                registry.trust_pq_key(state.algorithm, &state.bytes, &state.publisher)
            }
        };
        match result {
            Ok(()) => {
                let mut hex = [0u8; 64];
                const HEX: &[u8; 16] = b"0123456789abcdef";
                for (i, byte) in key_id.iter().enumerate() {
                    hex[i * 2] = HEX[(byte >> 4) as usize];
                    hex[i * 2 + 1] = HEX[(byte & 0x0f) as usize];
                }
                serial_println!(
                    "[PQ_HOST] TRUSTED algorithm={} publisher={} key_id={}",
                    state.algorithm.name(),
                    state.publisher,
                    core::str::from_utf8(&hex).unwrap_or("invalid")
                );
                // WHY provisioning raises the floors: the owner's act of
                // installing a post-quantum root is the device's signal that
                // admission moves to hybrid. The OTA/boot admission floor
                // ratcheted inside the trust install and committed with the
                // roots in the same journal record; the package floor
                // (registry) ratchets and persists here. Both refuse to
                // lower: a failed registry persist keeps the RAM ratchet and
                // is re-asserted from the provisioned root at the next boot.
                let registry_raised = crate::package::PACKAGE_REGISTRY
                    .lock()
                    .raise_minimum_protection(interos_pqc::ProtectionLevel::Hybrid);
                let admission = crate::package::REVOCATION_REGISTRY
                    .lock()
                    .pq_admission_floor_token();
                serial_println!(
                    "[PQ_HOST] POLICY_FLOOR admission={} registry_raised={}",
                    admission,
                    registry_raised
                );
            }
            Err(err) => serial_println!("[PQ_HOST] TRUST_FAILED {}", err),
        }
        return true;
    }

    // DEBUG-ONLY: adopts the publisher of a staged APK artifact into the device
    // trust store.
    //
    // WHY this verb exists: the kernel binds a package registration to the
    // signer of the artifact and refuses a publisher the owner of the device
    // never installed, so installing an APK from a new publisher requires an
    // owner decision. The console is the channel the owner holds, exactly as
    // it is for `RAPP_TRUST`.
    //
    // WHY the identity comes from the artifact and not from the console line:
    // the owner names the publisher, and the device reads which certificate
    // the staged bytes claim. A console line that named a key could trust a
    // publisher the artifact does not carry, which is the same forgery the
    // registration path refuses.
    //
    // WHY it is compiled out of production: the console carries no CapHandle
    // and no caller identity, so a production image keeps the roots it was
    // provisioned with and cannot mint new ones over COM1.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("APK_TRUST") {
        let Some(handle) = parts.next().and_then(|v| v.parse::<u32>().ok()) else {
            serial_println!("[APK_HOST] REJECT trust handle missing");
            return true;
        };
        let Some(publisher) = parts.next() else {
            serial_println!("[APK_HOST] REJECT trust publisher missing");
            return true;
        };
        if publisher.is_empty() || publisher.len() > 32 {
            serial_println!("[APK_HOST] REJECT trust publisher dimensions");
            return true;
        }
        if crate::package::revocation::is_system_publisher_identity(publisher) {
            serial_println!("[APK_HOST] REJECT system publisher cannot be provisioned via serial");
            return true;
        }
        let signer = {
            let store = crate::package::store::CANDIDATE_ARTIFACT_STORE.lock();
            let Some(candidate) = store.get_candidate(handle) else {
                serial_println!("[APK_HOST] REJECT trust handle not found");
                return true;
            };
            match crate::compat::android::signing::apk_signer_identity_checked(&candidate.bytes) {
                Ok(signer) => signer,
                // WHY the algorithm is named separately: the platform did not
                // check this signature because it cannot check this algorithm,
                // and calling that a missing signing block would report the
                // artifact as unsigned when it is signed with something this
                // build does not implement.
                Err(crate::compat::android::signing::ApkAdmissionError::UnsupportedSignatureAlgorithm) => {
                    serial_println!("[APK_HOST] REJECT the staged artifact's signature algorithm is not one this platform implements; the signature was not checked");
                    return true;
                }
                Err(_) => {
                    serial_println!("[APK_HOST] REJECT staged artifact carries no verifiable signing block");
                    return true;
                }
            }
        };
        let mut reg = crate::package::REVOCATION_REGISTRY.lock();
        let res = reg.trust_key(signer, publisher).or_else(|_| {
            reg.grant_trust_root(signer, publisher)
        });
        match res {
            Ok(()) => {
                let mut hex = [0u8; 64];
                const HEX: &[u8; 16] = b"0123456789abcdef";
                for (i, byte) in signer.iter().enumerate() {
                    hex[i * 2] = HEX[(byte >> 4) as usize];
                    hex[i * 2 + 1] = HEX[(byte & 0x0f) as usize];
                }
                serial_println!(
                    "[APK_HOST] TRUSTED publisher={} signer={}",
                    publisher,
                    core::str::from_utf8(&hex).unwrap_or("invalid")
                );
            }
            Err(err) => serial_println!("[APK_HOST] TRUST_FAILED {}", err),
        }
        return true;
    }

    // DEBUG-ONLY: places a publisher key on the device's revocation list.
    //
    // WHY this verb exists: the owner of a device must be able to withdraw a
    // publisher it installed, and the revocation has to take effect on the
    // next launch of that publisher's packages. The console is the channel
    // the owner holds, exactly as it is for `RAPP_TRUST`.
    //
    // WHY the key arrives as hex: the owner learns a publisher identity from
    // the reply to `APK_TRUST`, which prints the identity the artifact
    // carried, so the value is known rather than typed from memory.
    //
    // WHY it is compiled out of production: the console carries no CapHandle
    // and no caller identity, so a production image keeps the trust state it
    // was provisioned with.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("PUBLISHER_REVOKE") {
        let Some(key_hex) = parts.next() else {
            serial_println!("[PUBLISHER] REJECT revoke key missing");
            return true;
        };
        if key_hex.len() != 64 {
            serial_println!("[PUBLISHER] REJECT revoke key dimensions");
            return true;
        }
        let raw = key_hex.as_bytes();
        let mut key = [0u8; 32];
        let mut valid_hex = true;
        for i in 0..32 {
            let hi = hex_nibble(raw[i * 2]);
            let lo = hex_nibble(raw[i * 2 + 1]);
            match (hi, lo) {
                (Some(h), Some(l)) => key[i] = (h << 4) | l,
                _ => {
                    valid_hex = false;
                    break;
                }
            }
        }
        if !valid_hex {
            serial_println!("[PUBLISHER] REJECT revoke hex");
            return true;
        }
        let mut reg = crate::package::REVOCATION_REGISTRY.lock();
        // WHY a platform publisher is refused here: revoking a platform root
        // from an unauthenticated console would let anyone who reaches the
        // serial socket take the device's own administration away.
        if reg
            .trusted_publisher(&key)
            .map(crate::package::revocation::is_system_publisher_identity)
            .unwrap_or(false)
        {
            serial_println!("[PUBLISHER] REJECT platform publisher cannot be revoked via serial");
            return true;
        }
        let res = reg
            .revoke_key(
                &key,
                crate::package::revocation::RevocationReason::MaliciousBehavior,
                0,
                "console",
            )
            .or_else(|_| {
                reg.place_key_on_crl(
                    &key,
                    crate::package::revocation::RevocationReason::MaliciousBehavior,
                    0,
                    "console",
                )
            });
        match res {
            Ok(()) => serial_println!("[PUBLISHER] REVOKED signer={}", key_hex),
            Err(err) => serial_println!("[PUBLISHER] REVOKE_FAILED {}", err),
        }
        return true;
    }

    false
}

/// Uploads the boot-integrity provisioning files over the debug console.
///
/// WHY these verbs exist: the boot path verifies `/provision/boot.metadata` +
/// `/provision/boot.metadata.env` against the device's update trust roots,
/// and on a provisioning build the owner's host has to be able to put that
/// pair -- and an unsigned boot-policy request to exercise the precedence
/// rule -- on the device. This is the same channel family as `PQ_TRUST_*` and
/// `RAPP_STAGE*`: the owner's host hands the bytes over the console the owner
/// holds, in bounded chunks, and nothing is written until commit.
///
/// WHY the production owner provisioning channel does not exist yet: this is
/// the debug-control-plane path. A production image carries these handlers
/// out entirely (each verb is refused by name, naming the feature it needs),
/// and the authenticated provisioning channel for boot metadata is documented
/// future work -- it is NOT claimed to exist here.
///
/// WHY the write goes through the block filesystem's data-file API and not
/// the VFS: the boot path reads the pair with `load_data_file` -- the block
/// filesystem's data-file layer -- and `/provision/` is the namespace the VFS
/// never creates. Writing through the same layer the boot reads is what makes
/// an upload the same fact the next boot will see.
fn handle_boot_meta_command(s: &str) -> bool {
    let mut parts = s.split_ascii_whitespace();
    let Some(verb) = parts.next() else { return false; };

    // DEBUG-ONLY: begins a boot-integrity metadata upload.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("BOOT_META_BEGIN") {
        let Some(slot) = parts.next() else {
            serial_println!("[BOOT_META] REJECT slot missing");
            return true;
        };
        let Some(len) = parts.next().and_then(|v| v.parse::<usize>().ok()) else {
            serial_println!("[BOOT_META] REJECT length missing");
            return true;
        };
        let (slot, max) = if slot.eq_ignore_ascii_case("record") {
            (BootMetaSlot::Record, crate::storage::verified::BOOT_METADATA_RECORD_WINDOW)
        } else if slot.eq_ignore_ascii_case("envelope") {
            (BootMetaSlot::Envelope, crate::storage::verified::BOOT_METADATA_ENVELOPE_WINDOW)
        } else if slot.eq_ignore_ascii_case("policy") {
            (BootMetaSlot::Policy, crate::storage::verified::BOOT_POLICY_REQUEST_WINDOW)
        } else {
            serial_println!("[BOOT_META] REJECT slot");
            return true;
        };
        // WHY the bound is the boot's read window: a file larger than the
        // window is refused by the boot's read path, so accepting the
        // upload would promise a fact the next boot cannot read.
        if len == 0 || len > max {
            serial_println!("[BOOT_META] REJECT length dimensions");
            return true;
        }
        *BOOT_META_TRANSFER.lock() = Some(BootMetaTransfer {
            slot,
            bytes: alloc::vec![0u8; len],
            received: alloc::vec![false; len],
        });
        serial_println!("[BOOT_META] READY slot={} bytes={} path={}", slot.name(), len, slot.path());
        return true;
    }

    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("BOOT_META_BEGIN") {
        serial_println!("[BOOT_META] REJECT production boot metadata upload requires the debug-control-plane feature");
        return true;
    }

    // DEBUG-ONLY: one chunk of the upload.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("BOOT_META_CHUNK") {
        let Some(offset) = parts.next().and_then(|v| v.parse::<usize>().ok()) else {
            serial_println!("[BOOT_META] REJECT chunk offset");
            return true;
        };
        let Some(hex) = parts.next() else {
            serial_println!("[BOOT_META] REJECT chunk");
            return true;
        };
        // The same 48-hex-character bound the sibling chunk verbs use: the
        // console line buffer holds 512 characters and the verb, the offset
        // and the space take a share of them.
        if hex.is_empty() || hex.len() > 48 || hex.len() % 2 != 0 {
            serial_println!("[BOOT_META] REJECT chunk");
            return true;
        }
        let mut transfer = BOOT_META_TRANSFER.lock();
        let Some(ref mut state) = *transfer else {
            serial_println!("[BOOT_META] REJECT no transfer");
            return true;
        };
        let chunk_len = hex.len() / 2;
        if offset.checked_add(chunk_len).map(|end| end <= state.bytes.len()) != Some(true) {
            serial_println!("[BOOT_META] REJECT chunk bounds");
            return true;
        }
        let raw = hex.as_bytes();
        for i in 0..chunk_len {
            let Some(hi) = hex_nibble(raw[i * 2]) else {
                serial_println!("[BOOT_META] REJECT hex");
                return true;
            };
            let Some(lo) = hex_nibble(raw[i * 2 + 1]) else {
                serial_println!("[BOOT_META] REJECT hex");
                return true;
            };
            state.bytes[offset + i] = (hi << 4) | lo;
            state.received[offset + i] = true;
        }
        serial_println!("[BOOT_META] CHUNK offset={} len={}", offset, chunk_len);
        return true;
    }

    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("BOOT_META_CHUNK") {
        serial_println!("[BOOT_META] REJECT production chunk upload requires the debug-control-plane feature");
        return true;
    }

    // DEBUG-ONLY: writes the completed transfer to the device-side path.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("BOOT_META_COMMIT") {
        // WHY the transfer lock is scoped to the take: the write below takes
        // the block-device lock, and a commit should hold no lock it does
        // not need across it.
        let state = {
            let mut transfer = BOOT_META_TRANSFER.lock();
            transfer.take()
        };
        let Some(state) = state else {
            serial_println!("[BOOT_META] REJECT no transfer");
            return true;
        };
        if state.received.iter().any(|v| !*v) {
            serial_println!("[BOOT_META] REJECT incomplete transfer");
            return true;
        }
        let path = state.slot.path();
        let digest = crate::crypto::Sha256::digest(&state.bytes);
        match crate::storage::filesystem::store_data_file(path, &state.bytes) {
            Ok(()) => serial_println!(
                "[BOOT_META] WRITTEN path={} bytes={} sha256={}",
                path,
                state.bytes.len(),
                crate::storage::verified::digest_hex(&digest)
            ),
            Err(err) => serial_println!("[BOOT_META] WRITE_FAILED path={} error={:?}", path, err),
        }
        return true;
    }

    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("BOOT_META_COMMIT") {
        serial_println!("[BOOT_META] REJECT production boot metadata commit requires the debug-control-plane feature");
        return true;
    }

    false
}

/// Installs, lists and withdraws the device's TLS trust anchors.
///
/// WHY this is a console verb: the console is the channel the operator of the
/// device holds, which is the same reason `RAPP_TRUST` has no syscall wrapper.
///
/// WHY the mutating verbs are compiled out of production: the console carries no
/// CapHandle and no caller identity, so an attacker who reaches the serial socket
/// could install their own CA and MITM every TLS connection the device makes, or
/// revoke the legitimate anchors. `TLS_TRUST_BEGIN` / `CHUNK` / `COMMIT` / `REVOKE`
/// and the single-line `TLS_TRUST` therefore exist only behind the
/// `debug-control-plane` feature, which a provisioning/test build opts into
/// explicitly. The sound boundary for the unauthenticated console is to keep the
/// mutation out of the production binary entirely. The production provisioning
/// path is not this console: it is the capability-gated syscall pair
/// (`TlsTrustProvisionInstall` / `TlsTrustProvisionRevoke`, gated on
/// `CapabilityType::TlsTrustProvision`), which carries an explicit caller grant
/// and is present in every build. `TLS_TRUST_LIST` is a read-only diagnostic and
/// stays in every build: it observes the store, it cannot change it.
///
/// WHY the install/withdraw lines carry a durability clause: the store commits
/// to journal kind 14, and whether that commit landed is a fact the operator
/// needs at the moment it happens -- a single-disk boot has its commits refused
/// by the boot guard and the anchor is RAM-only for that boot. The clause says
/// which of the two happened; the kernel's boot report and the restore line say
/// what the device holds after a reboot.
///
/// WHY the anchor can arrive two ways: one line is the friendly path, and it
/// carries at most 250 anchor bytes -- a console line holds 511 characters, the
/// verb and a space take 10 of them, and hex doubles what is left. A real root is
/// far bigger than that; a trimmed self-signed Ed25519 CA measures 274 bytes and
/// ISRG Root X1 measures 1391. So `TLS_TRUST_BEGIN` / `TLS_TRUST_CHUNK` /
/// `TLS_TRUST_COMMIT` carries the rest in the shape `RAPP_*` already uses for
/// packages: staging is bounded by `MAX_ANCHOR_DER_BYTES`, a chunk that runs past
/// the declared size is refused, and nothing is judged until commit, when the
/// whole anchor is in hand. A half-filled transfer installs nothing.
/// Commits the store to the journal and reports what the commit did, in the
/// install line's own words.
///
/// WHY the store is passed in: the caller holds the store's guard across the
/// install, and the commit must describe exactly the set the caller just made
/// true -- re-locking here would deadlock the caller.
#[cfg(feature = "debug-control-plane")]
fn report_anchor_install(
    position: usize,
    der_len: usize,
    label: &str,
    store: &crate::crypto::tls_trust::TlsTrustStore,
) {
    match crate::crypto::tls_trust::persist_store(store) {
        crate::crypto::tls_trust::PersistOutcome::Durable(generation) => serial_println!(
            "[TLS_TRUST] ANCHOR position={} bytes={} label={} total={} durable=journal-kind-{}-generation-{}",
            position,
            der_len,
            label,
            store.len(),
            crate::crypto::tls_trust::TLS_ANCHOR_JOURNAL_KIND,
            generation
        ),
        crate::crypto::tls_trust::PersistOutcome::Degraded(reason) => serial_println!(
            "[TLS_TRUST] ANCHOR position={} bytes={} label={} total={} durable=NO reason={} -- the anchor is RAM-only for this boot and a reboot withdraws it.",
            position,
            der_len,
            label,
            store.len(),
            reason
        ),
    }
}

/// Commits the withdrawal to the journal and reports what the commit did.
///
/// WHY the degraded clause names the re-install hazard: the withdrawal took
/// effect in RAM now, but if the journal still holds the record the next boot's
/// restore would put the withdrawn anchor back. The operator hears that at the
/// moment it happens, not at the next reboot.
#[cfg(feature = "debug-control-plane")]
fn report_anchor_revoke(
    position: usize,
    store: &crate::crypto::tls_trust::TlsTrustStore,
) {
    match crate::crypto::tls_trust::persist_store(store) {
        crate::crypto::tls_trust::PersistOutcome::Durable(_) => serial_println!(
            "[TLS_TRUST] REVOKED position={} remaining={} durable=journal-kind-{}",
            position,
            store.len(),
            crate::crypto::tls_trust::TLS_ANCHOR_JOURNAL_KIND
        ),
        crate::crypto::tls_trust::PersistOutcome::Degraded(reason) => serial_println!(
            "[TLS_TRUST] REVOKED position={} remaining={} durable=NO reason={} -- the journal still holds the record; the next boot would restore it.",
            position,
            store.len(),
            reason
        ),
    }
}

fn handle_tls_trust_command(s: &str) -> bool {
    let mut parts = s.split_ascii_whitespace();
    let Some(verb) = parts.next() else { return false; };

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("TLS_TRUST_BEGIN") {
        let Some(len) = parts.next().and_then(|v| v.parse::<usize>().ok()) else {
            serial_println!("[TLS_TRUST] REJECT anchor size missing");
            return true;
        };
        if len == 0 || len > crate::crypto::tls_trust::MAX_ANCHOR_DER_BYTES {
            serial_println!("[TLS_TRUST] REJECT anchor dimensions");
            return true;
        }
        *ANCHOR_TRANSFER.lock() = Some(AnchorTransfer {
            expected_len: len,
            der: [0u8; crate::crypto::tls_trust::MAX_ANCHOR_DER_BYTES],
            received: [false; crate::crypto::tls_trust::MAX_ANCHOR_DER_BYTES],
        });
        serial_println!("[TLS_TRUST] READY bytes={}", len);
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("TLS_TRUST_CHUNK") {
        let Some(offset) = parts.next().and_then(|v| v.parse::<usize>().ok()) else {
            serial_println!("[TLS_TRUST] REJECT chunk offset missing");
            return true;
        };
        let Some(hex) = parts.next() else {
            serial_println!("[TLS_TRUST] REJECT chunk data missing");
            return true;
        };
        if hex.is_empty() || hex.len() % 2 != 0 || hex.len() > ANCHOR_CHUNK_HEX_CHARS {
            serial_println!("[TLS_TRUST] REJECT chunk size");
            return true;
        }
        let mut transfer = ANCHOR_TRANSFER.lock();
        let Some(state) = transfer.as_mut() else {
            serial_println!("[TLS_TRUST] REJECT no anchor in progress");
            return true;
        };
        let chunk_len = hex.len() / 2;
        if offset.checked_add(chunk_len).map(|end| end <= state.expected_len) != Some(true) {
            serial_println!("[TLS_TRUST] REJECT chunk bounds");
            return true;
        }
        let raw = hex.as_bytes();
        for i in 0..chunk_len {
            let (Some(hi), Some(lo)) = (hex_nibble(raw[i * 2]), hex_nibble(raw[i * 2 + 1])) else {
                serial_println!("[TLS_TRUST] REJECT chunk hex");
                return true;
            };
            state.der[offset + i] = (hi << 4) | lo;
            state.received[offset + i] = true;
        }
        let received = state.received[..state.expected_len].iter().filter(|b| **b).count();
        serial_println!(
            "[TLS_TRUST] CHUNK offset={} len={} received={}/{}",
            offset,
            chunk_len,
            received,
            state.expected_len
        );
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("TLS_TRUST_COMMIT") {
        let label = parts.next().unwrap_or("");
        let mut transfer = ANCHOR_TRANSFER.lock();
        let Some(state) = transfer.take() else {
            serial_println!("[TLS_TRUST] REJECT no anchor in progress");
            return true;
        };
        if state.received[..state.expected_len].iter().any(|v| !*v) {
            serial_println!("[TLS_TRUST] REJECT incomplete anchor");
            return true;
        }
        let der = &state.der[..state.expected_len];
        let mut store = crate::crypto::tls_trust::TLS_TRUST_STORE.lock();
        return match store.install(der, label) {
            Ok(position) => {
                report_anchor_install(position, der.len(), label, &store);
                true
            }
            Err(err) => {
                serial_println!("[TLS_TRUST] REJECT {}", err.message());
                true
            }
        };
    }

    if verb.eq_ignore_ascii_case("TLS_TRUST_LIST") {
        let store = crate::crypto::tls_trust::TLS_TRUST_STORE.lock();
        serial_println!("[TLS_TRUST] anchors={}", store.len());
        for position in 0..store.len() {
            let der = store.anchor_der(position).unwrap_or(&[]);
            let label = store.anchor_label(position).unwrap_or("");
            serial_println!("[TLS_TRUST] {} bytes={} label={}", position, der.len(), label);
        }
        return true;
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("TLS_TRUST_REVOKE") {
        let Some(position) = parts.next().and_then(|v| v.parse::<usize>().ok()) else {
            serial_println!("[TLS_TRUST] REJECT revoke position missing");
            return true;
        };
        let mut store = crate::crypto::tls_trust::TLS_TRUST_STORE.lock();
        return match store.revoke(position) {
            Ok(()) => {
                report_anchor_revoke(position, &store);
                true
            }
            Err(err) => {
                serial_println!("[TLS_TRUST] REVOKE_FAILED {}", err.message());
                true
            }
        };
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("TLS_TRUST") {
        let Some(hex) = parts.next() else {
            serial_println!("[TLS_TRUST] REJECT anchor missing");
            return true;
        };
        let label = parts.next().unwrap_or("");
        // The store's own bound, which one console line can never carry this far;
        // see the handler header for why the chunk verbs exist.
        if hex.is_empty() || hex.len() % 2 != 0 || hex.len() / 2 > crate::crypto::tls_trust::MAX_ANCHOR_DER_BYTES {
            serial_println!("[TLS_TRUST] REJECT anchor dimensions");
            return true;
        }
        let raw = hex.as_bytes();
        let mut der = [0u8; crate::crypto::tls_trust::MAX_ANCHOR_DER_BYTES];
        let mut i = 0usize;
        while i < raw.len() {
            let (Some(hi), Some(lo)) = (hex_nibble(raw[i]), hex_nibble(raw[i + 1])) else {
                serial_println!("[TLS_TRUST] REJECT anchor hex");
                return true;
            };
            der[i / 2] = (hi << 4) | lo;
            i += 2;
        }
        let der = &der[..raw.len() / 2];
        let mut store = crate::crypto::tls_trust::TLS_TRUST_STORE.lock();
        return match store.install(der, label) {
            Ok(position) => {
                report_anchor_install(position, der.len(), label, &store);
                true
            }
            Err(err) => {
                serial_println!("[TLS_TRUST] REJECT {}", err.message());
                true
            }
        };
    }

    false
}

/// What the live task table says about one package's process.
///
/// WHY this is derived and not stored: `emulator/server.py` publishes the
/// `state=` field of a `[STUDIO_PKG]` line as `/api/apps/list`'s `status`, and
/// the kernel-embedded half of the catalogue hardcoded `active` for all
/// seventeen first-party packages. An installed app and a running one were
/// therefore indistinguishable to anyone reading the panel -- the same
/// distinction `PROC_LIST` already prints per pid, but here for every package
/// whether or not it has a pid. The scheduler's task table is the only honest
/// authority for it, so the catalogue now reads that table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageRunState {
    /// No task in the table carries the package's process name.
    NotRunning,
    /// A live task carries it and owns the surface the screen is showing.
    Active,
    /// A live task carries it, and its surfaces are hidden or it never had any.
    Backgrounded,
    /// The process exited and is waiting to be reaped.
    Exited,
}

impl PackageRunState {
    /// The `state=` token Studio renders for this state.
    ///
    /// WHY `active` is kept for the foreground case: it is the value the Studio
    /// panel and any saved console log already speak, and a focused application
    /// genuinely is active. The added values only replace a claim that was
    /// never earned, and the field names and order of the line do not change,
    /// because the untouchable parser splits on whitespace and `=`.
    pub const fn field_value(self) -> &'static str {
        match self {
            PackageRunState::Active => "active",
            PackageRunState::Backgrounded => "backgrounded",
            PackageRunState::Exited => "exited",
            PackageRunState::NotRunning => "not-running",
        }
    }

    /// Ordering for the case where one process name is carried by several
    /// tasks: the most alive instance is the honest answer about the package.
    const fn rank(self) -> u8 {
        match self {
            PackageRunState::Active => 3,
            PackageRunState::Backgrounded => 2,
            PackageRunState::Exited => 1,
            PackageRunState::NotRunning => 0,
        }
    }
}

/// The task whose window the screen is showing, or `None` when that cannot be
/// told right now.
///
/// WHY the surface stack answers this and not `Scheduler::active_foreground_task`:
/// that field is the realtime scheduler's hint, and no production path writes
/// it, so treating it as the definition of "running" would leave
/// `/api/apps/list` unable to call anything active -- a new untruth rather than
/// a fix. What the window manager does maintain is visibility: every launch
/// calls `hide_background_surfaces` and then raises the new task's surfaces, so
/// the topmost visible surface's owner is the kernel's own answer to "which
/// application is on screen".
///
/// WHY `try_lock` with a silent `None` on failure: the KMS lock is held across
/// composites, and an app that is on screen but momentarily unmeasurable is
/// reported as `backgrounded`. Under-claiming one running app is honest; the
/// blanket value this replaces over-claimed every installed one.
fn foreground_surface_owner() -> Option<u64> {
    let kms = crate::drivers::display_kms::DRM_KMS.try_lock()?;
    kms.surfaces
        .iter()
        .filter(|surface| surface.visible && surface.owner_task != 0)
        .map(|surface| (surface.z_order, surface.owner_task))
        .max()
        .map(|(_, owner_task)| owner_task)
}

/// Resolves one package's process state by reading `sched` and `foreground_owner`.
///
/// `process_name` is the task name the kernel spawns the package under: the
/// descriptor's `process_name` for a kernel-embedded package, and the package
/// id for a verified `.rapp` (see `spawn_verified_rapp_process`). Both are the
/// value the catalogue already prints in its `process=` field, so the state and
/// the process name a reviewer sees are always describing the same task.
///
/// `foreground_owner` is taken as a parameter rather than read here so the
/// reply is composed without holding the KMS lock while the scheduler lock is
/// held: the two are taken in the other order elsewhere in the kernel.
pub fn package_run_state(
    sched: &crate::task::scheduler::Scheduler,
    process_name: &str,
    foreground_owner: Option<u64>,
) -> PackageRunState {
    use crate::task::TaskState;

    let mut best = PackageRunState::NotRunning;
    for task in sched.tasks_iter() {
        if task.name != process_name {
            continue;
        }
        let state = match task.state {
            // Reaped-while-exiting tasks still occupy the table; reporting them
            // as running is what `state=exited` exists to avoid.
            TaskState::Zombie | TaskState::Terminated => PackageRunState::Exited,
            _ if Some(task.id.0) == foreground_owner => PackageRunState::Active,
            _ => PackageRunState::Backgrounded,
        };
        if state.rank() > best.rank() {
            best = state;
        }
    }
    best
}

/// The `state=` value for an installed `.rapp` entry.
///
/// WHY the install transaction answers first while a package is uncommitted:
/// `staged` and `rolledback` are facts about the transaction that no process
/// could express, and neither is a claim that anything is running. Once the
/// package *is* committed, only the task table can say whether it is running.
pub fn rapp_state_field(
    sched: &crate::task::scheduler::Scheduler,
    process_name: &str,
    install: crate::package::PackageState,
    foreground_owner: Option<u64>,
) -> &'static str {
    use crate::package::PackageState;

    match install {
        PackageState::Staged => "staged",
        PackageState::RolledBack => "rolledback",
        PackageState::Active => {
            package_run_state(sched, process_name, foreground_owner).field_value()
        }
    }
}

fn handle_serial_command(cmd: &[u8]) {
    let s = if let Ok(s) = core::str::from_utf8(cmd) {
        s.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\0')
    } else {
        return;
    };
    if s.is_empty() {
        return;
    }
    // WHY bulk transfer lines are not echoed: a `STUDIO_FS_CHUNK` carries up
    // to 512 hex characters and a file upload sends dozens of them. Echoing
    // the payload multiplied console traffic roughly twentyfold and was the
    // pressure that exposed the unbounded UART wait. The `CHUNK_OK`
    // acknowledgement still proves the chunk was received.
    let first_verb = s.split_ascii_whitespace().next();
    #[allow(unused_mut)]
    let mut bulk = first_verb.is_some_and(|verb| {
        verb.eq_ignore_ascii_case("STUDIO_FS_CHUNK")
            || verb.eq_ignore_ascii_case("RAPP_CHUNK")
            || verb.eq_ignore_ascii_case("APK_STAGE_CHUNK")
    });
    // The anchor-chunk verb only exists in a debug-control-plane build, so its
    // echo-suppression clause is compiled out with it; a production binary carries
    // neither the handler nor this string.
    #[cfg(feature = "debug-control-plane")]
    {
        bulk |= first_verb.is_some_and(|verb| verb.eq_ignore_ascii_case("TLS_TRUST_CHUNK"));
        bulk |= first_verb.is_some_and(|verb| verb.eq_ignore_ascii_case("BOOT_META_CHUNK"));
    }
    if !bulk {
        crate::serial_println!("[CMD] {}", s);
    }
    if handle_rapp_command(s) {
        return;
    }
    if handle_boot_meta_command(s) {
        return;
    }
    if handle_tls_trust_command(s) {
        return;
    }

    // The guest's filesystem channel, and the console's other guest-facing
    // commands. Confined to development control plane builds.
    #[cfg(feature = "debug-control-plane")]
    {
        let mut guest_parts = s.split_ascii_whitespace();
        if handle_guest_fs_command(&mut guest_parts) {
            return;
        }
        let mut model_parts = s.split_ascii_whitespace();
        if handle_model_command(&mut model_parts) {
            return;
        }
    }

    let mut parts = s.split_ascii_whitespace();
    let verb = match parts.next() {
        Some(v) => v,
        None => return,
    };

    // WHY the refusal names the feature: the console carries no CapHandle and
    // no caller identity, so a production image keeps the models it was given
    // and cannot install or remove one over COM1.
    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("MODEL") {
        serial_println!("[MODELS] err=REFUSED current=production model control requires the debug-control-plane feature");
        return;
    }

    if verb.eq_ignore_ascii_case("SURFACES") {
        // WHY this verb exists: a screen that shows the wrong thing is
        // diagnosed by what the compositor holds, and the only other way to
        // see it is to add a print to the compositor's own loop.
        if let Some(kms) = crate::drivers::display_kms::DRM_KMS.try_lock() {
            for surface in kms.surfaces.iter() {
                serial_println!(
                    "[SURFACES] id={} owner={} z={} x={} y={} {}x{} visible={} ready={} has_frame={} complete={} input={}",
                    surface.id,
                    surface.owner_task,
                    surface.z_order,
                    surface.x,
                    surface.y,
                    surface.width,
                    surface.height,
                    surface.visible,
                    surface.frame_ready,
                    surface.has_frame,
                    surface.frame_complete,
                    surface.input_enabled,
                );
            }
        } else {
            serial_println!("[SURFACES] the display lock is held");
        }
        return;
    }

    if verb.eq_ignore_ascii_case("DIAG_STATE") || verb.eq_ignore_ascii_case("STATS") {
        let (tasks_tot, tasks_act) = {
            if let Some(s) = crate::task::SCHEDULER.try_lock() {
                (s.task_count(), s.active_task_count())
            } else {
                (0, 0)
            }
        };
        let surfaces = {
            if let Some(kms) = crate::drivers::display_kms::DRM_KMS.try_lock() {
                kms.surfaces.len()
            } else {
                0
            }
        };
        let (heap_used, heap_free) = crate::allocator::heap_stats();
        // Published on every flip by the compositor, unlike the sampled
        // `[KMS PERF]` line. Reporting it here is what lets a latency run tell
        // an expensive frame apart from a host that simply stopped scheduling.
        let (comp_cyc, pres_cyc, last_flip) = crate::performance::last_frame();
        // The present cost the display controller measured for its own
        // dirty-band copies, and the dispatch-to-answer stage of the last
        // touch.
        //
        // WHY both are read from the published copies instead of from their
        // owners: the display lock is held for the whole of a frame, and the
        // touch state is process-global. A reader that found the display lock
        // held would have to publish a zero for a present that really
        // happened, and the answer stage is already free of locks.
        let (present_samples, present_total_cycles, present_worst_cycles) =
            crate::performance::present_cost_snapshot();
        let (input_answered_last_ms, input_answered_max_ms, input_answered_samples) =
            crate::performance::input_latency_stats();
        let (mailboxes, endpoints, shm_pipes) = {
            let (mb, ep) = if let Some(r) = crate::ipc::IPC_ROUTER.try_lock() {
                (r.mailbox_count(), r.endpoint_count())
            } else {
                (0, 0)
            };
            let shm = if let Some(p) = crate::ipc::shm_pipe::SHM_PIPE_MANAGER.try_lock() {
                p.pipes.iter().filter(|x| x.is_some()).count()
            } else {
                0
            };
            (mb, ep, shm)
        };
        let (q_wait_last, q_wait_max, q_lines) = {
            // The wait a finished command line spent here is the part of a tap's
            // journey that no app or flip counter can show: the bytes arrived,
            // but dispatch only runs where a context chose to call
            // `service_serial_commands`.
            if let Some(state) = RX_BUF.try_lock() {
                state.wait_stats()
            } else {
                (0, 0, 0)
            }
        };
        // The timer-preemption counters, so a frozen device can say from the
        // guest's own accounting whether the timer stopped preempting
        // (`tick_switches` stuck while `tick_deliveries` grows) or the task it
        // should have preempted never yielded. `tick_gate_depth` is the depth
        // the last delivery observed.
        let (tick_deliveries, tick_switches, tick_deferrals, tick_no_scheduler, tick_kernel_mode, tick_gate_depth) =
            crate::task::scheduler::preemption_telemetry();
        crate::serial_println!(
            "[DIAG_STATE] tasks_total={} tasks_active={} surfaces={} mailboxes={} endpoints={} shm_pipes={} heap_used={} heap_free={} last_flip={} last_flip_compose_cycles={} last_flip_present_cycles={} input_queue_wait_last_ms={} input_queue_wait_max_ms={} input_lines={} present_samples={} present_total_cycles={} present_worst_cycles={} input_answered_last_ms={} input_answered_max_ms={} input_answered_samples={} tick_deliveries={} tick_switches={} tick_deferrals={} tick_no_scheduler={} tick_kernel_mode={} tick_gate_depth={}",
            tasks_tot, tasks_act, surfaces, mailboxes, endpoints, shm_pipes, heap_used, heap_free,
            last_flip, comp_cyc, pres_cyc, q_wait_last, q_wait_max, q_lines,
            present_samples, present_total_cycles, present_worst_cycles,
            input_answered_last_ms, input_answered_max_ms, input_answered_samples,
            tick_deliveries, tick_switches, tick_deferrals, tick_no_scheduler, tick_kernel_mode, tick_gate_depth
        );
        return;
    }

    if verb.eq_ignore_ascii_case("STUDIO_PKG_LIST") {
        // WHY the reply is composed before a byte of it is printed: the `state=`
        // field now comes from the task table, and the console is written one
        // byte at a time. Printing inside the scheduler lock would hold every
        // task off the CPU for the length of seventeen lines; the registry lock
        // is released first for the same reason, and because `seed` reaches VFS,
        // which takes the scheduler in the other order.
        let entries = {
            let mut registry = crate::package::PACKAGE_REGISTRY.lock();
            registry.seed();
            registry.entries().to_vec()
        };
        // WHY the surface stack is read first and released: the KMS lock is
        // taken under the scheduler lock elsewhere in the kernel, so holding
        // both here would invert that order. One `Option<u64>` is all that has
        // to survive the trip.
        let foreground_owner = foreground_surface_owner();
        let catalog: Vec<String> = {
            let sched = crate::task::SCHEDULER.lock();
            let mut lines = Vec::with_capacity(
                crate::package::FIRST_PARTY_PACKAGES.len() + entries.len(),
            );
            for pkg in crate::package::FIRST_PARTY_PACKAGES {
                lines.push(format!(
                    "[STUDIO_PKG] id={} name={} version=1.0.0 state={} process={} icon={}",
                    pkg.package_id,
                    pkg.display_name,
                    package_run_state(&sched, pkg.process_name, foreground_owner).field_value(),
                    pkg.process_name,
                    pkg.icon
                ));
            }
            for entry in entries.iter() {
                if crate::package::first_party_package(&entry.package_id).is_some() {
                    continue;
                }
                lines.push(format!(
                    "[STUDIO_PKG] id={} name={} version={}.{}.{} state={} process={} icon=RAPP",
                    entry.package_id,
                    entry.package_id,
                    entry.version.0,
                    entry.version.1,
                    entry.version.2,
                    rapp_state_field(&sched, &entry.package_id, entry.state, foreground_owner),
                    entry.package_id
                ));
            }
            lines
        };
        for line in catalog.iter() {
            crate::serial_println!("{}", line);
        }
        crate::serial_println!("[STUDIO_PKG] END");
        return;
    }

    if verb.eq_ignore_ascii_case("PROC_LIST") {
        // The process table, on request. WHY the verb exists: the table used to
        // be put on the console every two seconds whether anyone was reading or
        // not, which is most of what an idle device printed. Studio's process
        // panel and the runtime suites read `[PROC]` lines straight off the
        // console buffer, so the same table in the same shape has to stay
        // reachable -- by asking, or when it actually changes.
        match crate::interrupts::process_table_dump_now() {
            Some(tasks) => crate::serial_println!("[PROC_LIST] END tasks={}", tasks),
            None => crate::serial_println!("[PROC_LIST] UNAVAILABLE scheduler_busy"),
        }
        return;
    }

    if verb.eq_ignore_ascii_case("SVC_LIST") {
        // The service registry, on request. WHY the verb exists: the registry is
        // published to userspace as one line per service, and the state a service
        // holds there is decided by facts the listing does not carry -- how long
        // ago the worker last reported, and how many of its reports the kernel
        // refused. A question about a service that the console cannot answer is
        // a question about a service nobody can repair.
        crate::services::print_registry_diagnostic();
        return;
    }

    // DEBUG-ONLY: arbitrary-path write from the unauthenticated console. Compiled
    // out of production images; see the `debug-control-plane` feature in
    // kernel/Cargo.toml. The path-confined Studio channel (STUDIO_FS_BEGIN/CHUNK/
    // COMMIT) remains available for legitimate host file delivery.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("WRITE_FILE") {
        let Some(path) = parts.next() else {
            crate::serial_println!("[FILE_WRITE] status=ERR_SYNTAX");
            return;
        };
        let content = if let Some(idx) = s.find(path) {
            s[idx + path.len()..].trim_start()
        } else {
            ""
        };
        if content.is_empty() {
            crate::serial_println!("[FILE_WRITE] path={} status=ERR_EMPTY_CONTENT", path);
            return;
        }

        if !path.starts_with("/data/") || path.contains("..") || path.contains("//") {
            crate::serial_println!("[FILE_WRITE] path={} status=ERR_REJECTED", path);
            return;
        }

        let mut synced = false;
        for _ in 0..100_000 {
            if let Some(mut vfs) = crate::fs::vfs::VFS.try_lock() {
                vfs.create_file(path, content.as_bytes(), false);
                match vfs.sync() {
                    Ok(_) => crate::serial_println!("[FILE_WRITE] path={} status=OK bytes={}", path, content.len()),
                    Err(_) => crate::serial_println!("[FILE_WRITE] path={} status=ERR_SYNC", path),
                }
                synced = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !synced {
            crate::serial_println!("[FILE_WRITE] path={} status=ERR_LOCKED", path);
        }
        return;
    }

    // DEBUG-ONLY: arbitrary-path read from the unauthenticated console. This verb
    // had no root whitelist at all and could dump /user/.accounts. Compiled out of
    // production images; the confined STUDIO_FS_READ channel remains for reading
    // back the user's own documents.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("READ_FILE") {
        if let Some(path) = parts.next() {
            if path.contains("..") || path.contains("//") {
                crate::serial_println!("[FILE_READ] path={} status=ERR_REJECTED", path);
            } else {
                let mut read_done = false;
                for _ in 0..100_000 {
                    if let Some(vfs) = crate::fs::vfs::VFS.try_lock() {
                        let mut out = [0u8; 1024];
                        match vfs.read_file_by_path(path, &mut out) {
                            Ok(n) => {
                                let content = core::str::from_utf8(&out[..n]).unwrap_or("<binary>");
                                crate::serial_println!("[FILE_READ] path={} status=OK content={}", path, content);
                            }
                            Err(_) => {
                                crate::serial_println!("[FILE_READ] path={} status=NOT_FOUND", path);
                            }
                        }
                        read_done = true;
                        break;
                    }
                    core::hint::spin_loop();
                }
                if !read_done {
                    crate::serial_println!("[FILE_READ] path={} status=ERR_LOCKED", path);
                }
            }
        }
        return;
    }

    // DEBUG-ONLY: reads and writes the persistent settings store from the
    // unauthenticated console.
    //
    // WHY THIS EXISTS: the services that publish their state do it through
    // the settings store, and a test that wants to see what a service found
    // has to be able to read the store the service wrote and to write the
    // command the service is waiting for. Without these verbs, the only way
    // to drive the update service was to drive the Settings app's touch
    // screen, which tests the button rather than the service.
    //
    // WHY THE SENSITIVE KEYS ARE STILL REFUSED: the console carries no
    // caller identity, so a verb that could write a credential would be a
    // verb that could take the device's own lock screen away from its owner.
    // The guard is the same one the settings syscall applies.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("SETTINGS_GET") || verb.eq_ignore_ascii_case("SETTINGS_SET") {
        let is_set = verb.eq_ignore_ascii_case("SETTINGS_SET");
        let Some(key) = parts.next() else {
            crate::serial_println!("[SETTINGS] status=ERR_SYNTAX");
            return;
        };
        if key.is_empty() || key.len() > 96 || crate::syscall::settings_key_is_sensitive(key) {
            crate::serial_println!("[SETTINGS] key={} status=ERR_REJECTED", key);
            return;
        }
        if is_set {
            let value = if let Some(idx) = s.find(key) {
                s[idx + key.len()..].trim_start()
            } else {
                ""
            };
            if value.len() > 512 {
                crate::serial_println!("[SETTINGS] key={} status=ERR_TOO_LONG", key);
                return;
            }
            match crate::settings::SETTINGS.lock().set(key, value.as_bytes()) {
                Ok(()) => crate::serial_println!(
                    "[SETTINGS] key={} status=OK bytes={}",
                    key,
                    value.len()
                ),
                Err(()) => crate::serial_println!("[SETTINGS] key={} status=ERR", key),
            }
        } else {
            let mut out = [0u8; 512];
            let read = {
                let mut buf = [0u8; 512];
                let n = crate::settings::SETTINGS.lock().get(key, &mut buf);
                (n, buf)
            };
            let (n, buf) = read;
            if n == 0 {
                crate::serial_println!("[SETTINGS] key={} status=ABSENT", key);
            } else {
                let content = core::str::from_utf8(&buf[..n]).unwrap_or("<binary>");
                crate::serial_println!("[SETTINGS] key={} status=OK value={}", key, content);
            }
        }
        return;
    }

    // DEBUG-ONLY: writes a file's bytes from hex, in chunks.
    //
    // WHY THIS EXISTS: the update daemon reads a staged package from the
    // filesystem, and a signed update package is binary. The console's text
    // write verb can only carry text, so a test that wants to hand the daemon
    // a real signed package had no way to put one on the device at all. The
    // verb is chunked because the console's line buffer is 512 bytes and a
    // package with a hybrid signature envelope is larger than that.
    //
    // WHY IT ACCUMULATES: each chunk rewrites the file with everything
    // received so far. The console keeps no descriptor between commands, and a
    // file that held only its last chunk would be a truncated package, which
    // the daemon would refuse for the wrong reason.
    //
    // WHY IT IS STILL PATH-CONFINED: the same `/data/` guard the text verb
    // uses applies here. The verb writes bytes, not paths.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("FILE_WRITE_HEX") {
        let Some(path) = parts.next() else {
            crate::serial_println!("[FILE_HEX] status=ERR_SYNTAX");
            return;
        };
        let Some(hex) = parts.next() else {
            crate::serial_println!("[FILE_HEX] path={} status=ERR_SYNTAX", path);
            return;
        };
        if !path.starts_with("/data/") || path.contains("..") || path.contains("//") {
            crate::serial_println!("[FILE_HEX] path={} status=ERR_REJECTED", path);
            return;
        }

        let mut chunk = Vec::new();
        if !decode_hex_bytes(hex, &mut chunk) {
            crate::serial_println!("[FILE_HEX] path={} status=ERR_NOT_HEX", path);
            return;
        }

        let mut slot = HEX_FILE_WRITE.lock();
        let state = slot.get_or_insert_with(|| HexFileWrite {
            path: String::from(path),
            bytes: Vec::new(),
        });
        if state.path != path {
            state.path = String::from(path);
            state.bytes.clear();
        }
        if state.bytes.len() + chunk.len() > MAX_HEX_FILE_BYTES {
            crate::serial_println!("[FILE_HEX] path={} status=ERR_TOO_LARGE", path);
            return;
        }
        state.bytes.extend_from_slice(&chunk);
        let total = state.bytes.len();

        let mut synced = false;
        for _ in 0..100_000 {
            if let Some(mut vfs) = crate::fs::vfs::VFS.try_lock() {
                vfs.create_file(path, &state.bytes, false);
                match vfs.sync() {
                    Ok(_) => crate::serial_println!(
                        "[FILE_HEX] path={} status=OK bytes={}",
                        path,
                        total
                    ),
                    Err(_) => crate::serial_println!("[FILE_HEX] path={} status=ERR_SYNC", path),
                }
                synced = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !synced {
            crate::serial_println!("[FILE_HEX] path={} status=ERR_LOCKED", path);
        }
        return;
    }

    if verb.eq_ignore_ascii_case("SYNC") || verb.eq_ignore_ascii_case("FLUSH") {
        let mut synced = false;
        for _ in 0..100_000 {
            if let Some(vfs) = crate::fs::vfs::VFS.try_lock() {
                match vfs.sync() {
                    Ok(_) => crate::serial_println!("[SYNC] status=OK"),
                    Err(_) => crate::serial_println!("[SYNC] status=ERR"),
                }
                synced = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !synced {
            crate::serial_println!("[SYNC] status=ERR_LOCKED");
        }
        return;
    }

    if verb.eq_ignore_ascii_case("FSCK") || verb.eq_ignore_ascii_case("FS_CHECK") {
        let mut executed = false;
        for _ in 0..100_000 {
            if let Some(mut ata) = crate::drivers::ATA_PRIMARY.try_lock() {
                if let Some(drive) = ata.as_mut() {
                    let total = drive.sector_count();
                    let layout = crate::storage::filesystem::FilesystemLayout::canonical();
                    let tail_end = total.saturating_sub(layout.tail_reserved_sectors);
                    // WHY the vault bound: the facade's region rule ends the
                    // InterFS region at the vault when one exists. FSCK must use
                    // the same end, or on a vaulted disk it would mount a region
                    // overlapping the vault's first sectors.
                    let end = match crate::storage::vault::vault_base_lba(total) {
                        Some(vault_base) => vault_base,
                        None => tail_end,
                    };
                    let region = end.saturating_sub(layout.base_lba);
                    if region >= crate::storage::filesystem::MIN_INTERFS_REGION_SECTORS {
                        match crate::storage::interfs::InterFs::mount_region(drive, layout.base_lba, region) {
                            Ok(mut fs) => match fs.check_integrity() {
                                Ok(report) => {
                                    crate::serial_println!(
                                        "[FSCK] status=CLEAN used_inodes={} alloc_sectors={} ref_sectors={}",
                                        report.used_inodes, report.allocated_sectors, report.referenced_sectors
                                    );
                                }
                                Err(e) => {
                                    crate::serial_println!("[FSCK] status=CORRUPT error={:?}", e);
                                }
                            },
                            Err(e) => {
                                crate::serial_println!("[FSCK] status=MOUNT_ERR error={:?}", e);
                            }
                        }
                    } else {
                        crate::serial_println!("[FSCK] status=REGION_TOO_SMALL sectors={}", region);
                    }
                } else {
                    crate::serial_println!("[FSCK] status=NO_DRIVE");
                }
                executed = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !executed {
            crate::serial_println!("[FSCK] status=DRIVE_LOCKED");
        }
        return;
    }

    if verb.eq_ignore_ascii_case("SET_MODE") || verb.eq_ignore_ascii_case("MODE") {
        let w = parts.next().and_then(|v| v.parse::<u32>().ok());
        let h = parts.next().and_then(|v| v.parse::<u32>().ok());
        if let (Some(w), Some(h)) = (w, h) {
            let mut kms_ok = false;
            if let Some(mut kms) = crate::drivers::display_kms::DRM_KMS.try_lock() {
                if kms.set_display_mode(w, h, 60).is_ok() {
                    kms_ok = true;
                }
            }
            let fb_ok = crate::framebuffer::set_physical_mode(w as u16, h as u16);
            crate::serial_println!("[DISPLAY_HAL] SET_MODE {}x{} kms={} physical={}", w, h, kms_ok, fb_ok);
        } else {
            crate::serial_println!("[DISPLAY_HAL] SET_MODE syntax error");
        }
        return;
    }

    // DEBUG-ONLY: power control from the unauthenticated console.
    //
    // WHY this is compiled out of production images: COM1 carries no CapHandle
    // and no identity, so every line that reaches it is the kernel's
    // administrator. A reset is an uncontrolled restart -- nothing is flushed,
    // the filesystem has to recover from its journal, and a line that keeps
    // arriving is a reboot loop. A shutdown is the same denial of service
    // with the device off. Both are therefore development verbs, behind the
    // same `debug-control-plane` feature as the other unauthenticated
    // mutations, and a production image refuses them by name instead of
    // pretending the verb does not exist.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("SHUTDOWN") || verb.eq_ignore_ascii_case("POWEROFF") {
        crate::serial_println!("[SYSTEM] Clean shutdown requested via COM1 serial.");
        crate::hal::traits::PowerController::shutdown(&crate::hal::platform::POWER);
    }
    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("SHUTDOWN") || verb.eq_ignore_ascii_case("POWEROFF") {
        crate::serial_println!("[SYSTEM] err=REFUSED current=production power control requires the debug-control-plane feature");
    }

    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("REBOOT") || verb.eq_ignore_ascii_case("RESET") {
        crate::serial_println!("[SYSTEM] System reboot requested via COM1 serial.");
        crate::hal::traits::PowerController::reset(&crate::hal::platform::POWER);
    }
    #[cfg(not(feature = "debug-control-plane"))]
    if verb.eq_ignore_ascii_case("REBOOT") || verb.eq_ignore_ascii_case("RESET") {
        crate::serial_println!("[SYSTEM] err=REFUSED current=production reboot control requires the debug-control-plane feature");
    }

    if verb.eq_ignore_ascii_case("PANIC_POLICY") {
        match parts.next() {
            Some("GET") | None => {
                let p = crate::panic::get_panic_policy();
                crate::serial_println!("[PANIC_POLICY] current={}", p.as_str());
            }
            #[cfg(feature = "debug-control-plane")]
            Some("SET") => {
                if let Some(val) = parts.next() {
                    if val.eq_ignore_ascii_case("REBOOT") {
                        crate::panic::set_panic_policy(crate::panic::PanicPolicy::Reboot);
                        crate::serial_println!("[PANIC_POLICY] updated=REBOOT");
                    } else if val.eq_ignore_ascii_case("HALT") {
                        crate::panic::set_panic_policy(crate::panic::PanicPolicy::Halt);
                        crate::serial_println!("[PANIC_POLICY] updated=HALT");
                    } else {
                        crate::serial_println!("[PANIC_POLICY] err=UNKNOWN_POLICY");
                    }
                }
            }
            // Production: the policy is fixed at the safe HALT default and no
            // unauthenticated line may change it. The refusal names the state it
            // measured against rather than claiming the verb is unsupported.
            #[cfg(not(feature = "debug-control-plane"))]
            Some("SET") => {
                crate::serial_println!(
                    "[PANIC_POLICY] err=REFUSED current={} production build: panic policy is fixed at HALT; SET requires the debug-control-plane feature",
                    crate::panic::get_panic_policy().as_str()
                );
            }
            _ => {
                crate::serial_println!("[PANIC_POLICY] err=SYNTAX");
            }
        }
        return;
    }

    // DEBUG-ONLY: forces a kernel panic from the unauthenticated console -- a
    // trivial remote denial of service. Compiled out of production images; the
    // crash-watchdog recovery suite opts in via `debug-control-plane`.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("TRIGGER_KERNEL_PANIC") {
        let reason = parts.next().unwrap_or("Manual_Diagnostic_Panic_Test");
        panic!("Controlled diagnostic fault: {}", reason);
    }

    if verb.eq_ignore_ascii_case("POWER_KEY") || verb.eq_ignore_ascii_case("LOCK_KEY") {
        let mut kms = crate::drivers::display_kms::DRM_KMS.lock();
        let on = kms.toggle_powered();
        let mut display = crate::drivers::KmsDisplayDriver::new(&mut kms);
        let _ = display.composite_and_flip();
        crate::input::post_key_event(crate::input::KeyEvent {
            source: crate::input::InputSource::DeviceStudio,
            action: crate::input::KeyAction::Down,
            code: crate::input::KeyCode::Unknown(0x1000F),
            shift: false,
            ctrl: false,
            alt: false,
            meta: false,
        });
        crate::input::post_key_event(crate::input::KeyEvent {
            source: crate::input::InputSource::DeviceStudio,
            action: crate::input::KeyAction::Up,
            code: crate::input::KeyCode::Unknown(0x1000F),
            shift: false,
            ctrl: false,
            alt: false,
            meta: false,
        });
        crate::serial_println!("[POWER] display_on={} source=device_studio", on);
        return;
    }

    if verb.eq_ignore_ascii_case("VOLUME") {
        let action = parts.next().unwrap_or("GET");
        let mut audio = crate::audio::AUDIO_MANAGER.lock();
        // WHY: `AudioManager::volume_percent` is an `Option<u8>` that boots as
        // `None`. It used to be a `u8` seeded with a hardcoded `100`, so a bare
        // `VOLUME GET` reported 100% on a machine that had never measured a
        // level. `Option<u8>` has no `Display`, and substituting a placeholder
        // number would put the fabrication straight back into this log line, so
        // each branch emits the real state instead.
        //
        // WHY `UNBOUND` as the token: `emulator/server.py` scrapes this line with
        // `re.search(r'volume_percent=(\d+)', line)`. A non-digit token simply
        // does not match, so the host correctly falls into its existing
        // "no reading" branch (`status: 'UNCONFIRMED'`) rather than being handed
        // an invented percentage.
        fn report_volume(audio: &crate::audio::AudioManager) {
            let applied = if audio.ac97.is_some() { "yes" } else { "no" };
            match audio.volume_percent {
                Some(requested) => crate::serial_println!(
                    "[AUDIO] volume_percent={} state=requested applied_to_hardware={} source=serial_console",
                    requested,
                    applied
                ),
                None => crate::serial_println!(
                    "[AUDIO] volume_percent=UNBOUND state=unbound applied_to_hardware=no source=serial_console"
                ),
            }
        }
        if action.eq_ignore_ascii_case("UP") {
            // WHY: stepping needs a known level to step *from*. With `None`
            // stored there is nothing to move, and the old code silently derived
            // a base from the seeded 100 instead of saying so.
            audio.step_volume(5);
            report_volume(&audio);
        } else if action.eq_ignore_ascii_case("DOWN") {
            audio.step_volume(-5);
            report_volume(&audio);
        } else if action.eq_ignore_ascii_case("MUTE") {
            audio.set_volume(0);
            report_volume(&audio);
        } else if let Ok(pct) = action.parse::<u8>() {
            audio.set_volume(pct.min(100));
            report_volume(&audio);
        } else {
            report_volume(&audio);
        }
        return;
    }

    if verb.eq_ignore_ascii_case("SENSOR_INJECT") {
        let x = parts.next().and_then(|v| v.parse::<i32>().ok()).unwrap_or(0);
        let y = parts.next().and_then(|v| v.parse::<i32>().ok()).unwrap_or(980);
        let z = parts.next().and_then(|v| v.parse::<i32>().ok()).unwrap_or(0);
        let mut sm = crate::sensor::SENSOR_MANAGER.lock();
        sm.imu.update_accel(crate::sensor::Vector3D::new(x, y, z));
        if let (Some(gx), Some(gy), Some(gz)) = (
            parts.next().and_then(|v| v.parse::<i32>().ok()),
            parts.next().and_then(|v| v.parse::<i32>().ok()),
            parts.next().and_then(|v| v.parse::<i32>().ok()),
        ) {
            sm.imu.update_gyro(crate::sensor::Vector3D::new(gx, gy, gz));
        }
        let orient = sm.imu.determine_orientation();
        // Platform truth: no physical IMU is present on this board, so these are
        // synthetic values driving orientation/shake logic only. sys_sensor_read
        // still reports NOT_IMPLEMENTED to apps; label the console reply so it is
        // never mistaken for a measured hardware reading.
        crate::serial_println!(
            "[SENSOR_INJECT] synthetic=true hardware_present={} accel=({}, {}, {}) orientation={:?}",
            sm.is_hardware_present(),
            x, y, z, orient
        );
        return;
    }

    // DEBUG-ONLY: injects synthetic battery telemetry (soc, voltage, capacity,
    // temperature) that the resource layer would otherwise report as measured.
    // Compiled out of production images so no console line can fabricate a
    // hardware reading. See the `debug-control-plane` feature.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("BATTERY_SET") {
        let pct = parts.next().and_then(|v| v.parse::<u8>().ok()).unwrap_or(80).min(100);
        let charging_str = parts.next().unwrap_or("DISCHARGING");
        let charging_status = match charging_str.to_ascii_uppercase().as_str() {
            "AC" | "CHARGING" | "1" | "TRUE" | "CHARGINGAC" | "USB" => crate::resource::battery::ChargingStatus::ChargingAC,
            "WIRELESS" | "CHARGINGWIRELESS" => crate::resource::battery::ChargingStatus::ChargingWireless,
            "FULL" => crate::resource::battery::ChargingStatus::Full,
            _ => crate::resource::battery::ChargingStatus::Discharging,
        };
        let design_capacity = 5000u32;
        let capacity_mah = ((design_capacity as u64 * pct as u64) / 100) as u32;
        let voltage_mv = 3500 + ((700 * pct as u32) / 100);
        let temperature_c = 28i8;
        let mut gauge = crate::resource::BATTERY_GAUGE.lock();
        gauge.set_telemetry(voltage_mv, capacity_mah, temperature_c, charging_status);
        crate::serial_println!(
            "[BATTERY_SET] soc_percent={} charging_status={:?} voltage_mv={} capacity_mah={}",
            pct, charging_status, voltage_mv, capacity_mah
        );
        return;
    }

    // DEBUG-ONLY: unlocks the owner account WITHOUT consulting any biometric
    // matcher. This is a simulated injection for development, never a verified
    // biometric authentication, and it is compiled out of production images so
    // no unauthenticated console line can unlock the device. See the
    // `debug-control-plane` feature in kernel/Cargo.toml.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("FINGERPRINT_INJECT") {
        let result_str = parts.next().unwrap_or("PASS");
        if result_str.eq_ignore_ascii_case("PASS") {
            let mut um = crate::user::USER_MANAGER.lock();
            let _ = um.unlock_biometric(crate::user::UserId::OWNER);
            drop(um);
            crate::input::post_key_event(crate::input::KeyEvent {
                source: crate::input::InputSource::DeviceStudio,
                action: crate::input::KeyAction::Down,
                code: crate::input::KeyCode::Unknown(0x1000F),
                shift: false,
                ctrl: false,
                alt: false,
                meta: false,
            });
            crate::input::post_key_event(crate::input::KeyEvent {
                source: crate::input::InputSource::DeviceStudio,
                action: crate::input::KeyAction::Up,
                code: crate::input::KeyCode::Unknown(0x1000F),
                shift: false,
                ctrl: false,
                alt: false,
                meta: false,
            });
            crate::serial_println!("[FINGERPRINT_INJECT] SIMULATED PASS: debug injection unlocked UID=1000 (no biometric matcher consulted; NOT a verified match)");
        } else {
            crate::serial_println!("[FINGERPRINT_INJECT] SIMULATED FAIL: debug injection rejected (no biometric matcher consulted)");
        }
        return;
    }

    // DEBUG-ONLY: mutates the hardware kill-switch state (camera/mic/cellular/gps
    // cut) from the unauthenticated console. Compiled out of production images.
    // The read-only KILLSWITCH_STATUS / KILLSWITCH_GET diagnostics below stay
    // available because they observe state rather than change it.
    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("KILLSWITCH_TOGGLE") {
        let subsystem = parts.next().unwrap_or("ALL");
        let state_str = parts.next().unwrap_or("ON");
        let engaged = state_str.eq_ignore_ascii_case("ON") || state_str.eq_ignore_ascii_case("1") || state_str.eq_ignore_ascii_case("TRUE") || state_str.eq_ignore_ascii_case("CUT");
        let mut ks = HARDWARE_KILLSWITCHES.lock();
        match subsystem.to_ascii_uppercase().as_str() {
            "CAMERA" | "CAM" => ks.camera_cut = engaged,
            "MIC" | "MICROPHONE" | "AUDIO" => ks.mic_cut = engaged,
            "CELLULAR" | "CELL" | "MODEM" | "RADIO" => ks.cellular_cut = engaged,
            "GPS" | "LOCATION" => ks.gps_cut = engaged,
            "ALL" => {
                ks.camera_cut = engaged;
                ks.mic_cut = engaged;
                ks.cellular_cut = engaged;
                ks.gps_cut = engaged;
            }
            _ => {
                crate::serial_println!("[KILLSWITCH] REJECT unknown subsystem: {}", subsystem);
                return;
            }
        }
        crate::serial_println!(
            "[KILLSWITCH] subsystem={} engaged={} (camera_cut={} mic_cut={} cellular_cut={} gps_cut={})",
            subsystem, engaged, ks.camera_cut, ks.mic_cut, ks.cellular_cut, ks.gps_cut
        );
        return;
    }

    if verb.eq_ignore_ascii_case("KILLSWITCH_STATUS") || verb.eq_ignore_ascii_case("KILLSWITCH_GET") {
        let ks = HARDWARE_KILLSWITCHES.lock();
        crate::serial_println!(
            "[KILLSWITCH_STATUS] camera_cut={} mic_cut={} cellular_cut={} gps_cut={}",
            ks.camera_cut, ks.mic_cut, ks.cellular_cut, ks.gps_cut
        );
        return;
    }

    // Legacy convenience touch verbs. These accept the same logical portrait
    // coordinates as INPUT_TOUCH and are bounds checked identically: an
    // unchecked point here would be injected straight into the gesture router.
    const TOUCH_MAX_X: u32 = 720;
    const TOUCH_MAX_Y: u32 = 1440;
    fn touch_point(x: u32, y: u32) -> Result<(u32, u32), ()> {
        if x < TOUCH_MAX_X && y < TOUCH_MAX_Y { Ok((x, y)) } else { Err(()) }
    }

    if verb.eq_ignore_ascii_case("TAP") || verb.eq_ignore_ascii_case("TOUCH") {
        if let (Some(x_str), Some(y_str)) = (parts.next(), parts.next()) {
            if let (Ok(x), Ok(y)) = (x_str.parse::<u32>(), y_str.parse::<u32>()) {
                match touch_point(x, y) {
                    Ok((x, y)) => {
                        crate::serial_println!("[COM1 INPUT] Hardware touch tap received at ({}, {}).", x, y);
                        crate::input::post_touch_event(0, x, y, 1000, crate::input::TouchPhase::Down);
                        crate::input::post_touch_event(0, x, y, 0, crate::input::TouchPhase::Up);
                    }
                    Err(()) => crate::serial_println!("[COM1 INPUT] REJECT tap out of bounds ({}, {})", x, y),
                }
            }
        }
    } else if verb.eq_ignore_ascii_case("DOWN") {
        if let (Some(x_str), Some(y_str)) = (parts.next(), parts.next()) {
            if let (Ok(x), Ok(y)) = (x_str.parse::<u32>(), y_str.parse::<u32>()) {
                match touch_point(x, y) {
                    Ok((x, y)) => { crate::input::post_touch_event(0, x, y, 1000, crate::input::TouchPhase::Down); }
                    Err(()) => crate::serial_println!("[COM1 INPUT] REJECT down out of bounds ({}, {})", x, y),
                }
            }
        }
    } else if verb.eq_ignore_ascii_case("MOVE") {
        if let (Some(x_str), Some(y_str)) = (parts.next(), parts.next()) {
            if let (Ok(x), Ok(y)) = (x_str.parse::<u32>(), y_str.parse::<u32>()) {
                match touch_point(x, y) {
                    Ok((x, y)) => { crate::input::post_touch_event(0, x, y, 1000, crate::input::TouchPhase::Move); }
                    Err(()) => crate::serial_println!("[COM1 INPUT] REJECT move out of bounds ({}, {})", x, y),
                }
            }
        }
    } else if verb.eq_ignore_ascii_case("UP") {
        let (x, y) = match (parts.next(), parts.next()) {
            (Some(xs), Some(ys)) => (xs.parse::<u32>().unwrap_or(u32::MAX), ys.parse::<u32>().unwrap_or(u32::MAX)),
            _ => (u32::MAX, u32::MAX),
        };
        match touch_point(x, y) {
            Ok((x, y)) => { crate::input::post_touch_event(0, x, y, 0, crate::input::TouchPhase::Up); }
            Err(()) => crate::serial_println!("[COM1 INPUT] REJECT up out of bounds ({}, {})", x, y),
        }
    } else if verb.eq_ignore_ascii_case("SWIPE") || verb.eq_ignore_ascii_case("DRAG") {
        if let (Some(x1_s), Some(y1_s), Some(x2_s), Some(y2_s)) = (parts.next(), parts.next(), parts.next(), parts.next()) {
            if let (Ok(x1), Ok(y1), Ok(x2), Ok(y2)) = (x1_s.parse::<u32>(), y1_s.parse::<u32>(), x2_s.parse::<u32>(), y2_s.parse::<u32>()) {
                // Reject the whole gesture if either endpoint is outside the
                // logical surface, rather than clamping into a bogus path.
                if let Err(()) = touch_point(x1, y1).and_then(|_| touch_point(x2, y2)) {
                    crate::serial_println!(
                        "[COM1 INPUT] REJECT swipe out of bounds ({}, {}) -> ({}, {})",
                        x1, y1, x2, y2
                    );
                    return;
                }
                let steps = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(5).clamp(2, 20);
                crate::serial_println!("[COM1 INPUT] Hardware touch swipe received from ({}, {}) to ({}, {}) in {} steps.", x1, y1, x2, y2, steps);
                crate::input::post_touch_event(0, x1, y1, 1000, crate::input::TouchPhase::Down);
                for i in 1..steps {
                    let cur_x = x1 as i32 + ((x2 as i32 - x1 as i32) * (i as i32)) / (steps as i32);
                    let cur_y = y1 as i32 + ((y2 as i32 - y1 as i32) * (i as i32)) / (steps as i32);
                    crate::input::post_touch_event(0, cur_x.max(0) as u32, cur_y.max(0) as u32, 1000, crate::input::TouchPhase::Move);
                }
                crate::input::post_touch_event(0, x2, y2, 0, crate::input::TouchPhase::Up);
            }
        }
    } else if verb.eq_ignore_ascii_case("PIN") || verb.eq_ignore_ascii_case("UNLOCK") {
        if let Some(pin_str) = parts.next() {
            crate::serial_println!("[COM1 INPUT] Hardware PIN entry received: {} digits.", pin_str.len());
            for c in pin_str.chars() {
                // WHY these coordinates: they are the centres of the lock screen's
                // own key cells (`hit_test_pin_pad` in apps/launcher/src/main.rs:
                // left 130, top 520, cell 140x104, x-step 164, y-step 128; the '0'
                // row sits at 904..1008 and the CLR/backspace band at 1036..1126).
                // The previous table was one pad revision behind, so every digit
                // landed on a different key and this helper scrambled entries
                // instead of driving them.
                let coords = match c {
                    '1' => Some((200, 572)),
                    '2' => Some((364, 572)),
                    '3' => Some((528, 572)),
                    '4' => Some((200, 700)),
                    '5' => Some((364, 700)),
                    '6' => Some((528, 700)),
                    '7' => Some((200, 828)),
                    '8' => Some((364, 828)),
                    '9' => Some((528, 828)),
                    '0' => Some((364, 956)),
                    'c' | 'C' => Some((280, 1081)),
                    'x' | 'X' => Some((540, 1081)),
                    _ => None,
                };
                if let Some((x, y)) = coords {
                    crate::input::post_touch_event(0, x, y, 1000, crate::input::TouchPhase::Down);
                    crate::input::post_touch_event(0, x, y, 0, crate::input::TouchPhase::Up);
                }
            }
        }
    } else if s.len() == 1 {
        let c = s.chars().next().unwrap();
        crate::input::post_char_event(c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_serial_print_try_lock_does_not_deadlock_when_locked() {
        let guard = SERIAL1.lock();
        // With SERIAL1 held, _print_internal must attempt try_lock, exhaust budget,
        // and return false without deadlocking or panicking.
        let acquired = _print_internal(format_args!("panic path test: {}\n", "deadlock avoided"));
        assert!(!acquired, "Expected _print_internal to return false when SERIAL1 is held");

        // Calling _print directly while locked must also return safely without hanging
        _print(format_args!("direct _print call under lock: {}\n", 1));

        drop(guard);

        // When unlocked, _print_internal acquires the lock and succeeds without panic
        let acquired_unlocked = _print_internal(format_args!("normal print test: {}\n", 42));
        assert!(acquired_unlocked, "Expected _print_internal to succeed when SERIAL1 is unlocked");

        // Macro invocation in unlocked state must succeed without panic
        serial_println!("Macro invocation test {}", 100);
    }

    #[test]
    fn test_serial_commands_extended_controls() {
        // SENSOR_INJECT is a production sensor/input-injection verb and stays
        // available in default builds. The authentication, battery-telemetry and
        // kill-switch injections that used to share this test are now covered by
        // the feature-gated `debug_control_plane_injections_work_when_enabled`
        // (dev build) and `production_build_refuses_debug_control_plane` (default
        // build) below, so no coverage was dropped to make the default build green.
        capture_clear();
        handle_serial_command(b"SENSOR_INJECT 123 456 789");
        let lines = capture_lines();
        // Platform truth: no physical IMU exists on this board, so the reply must
        // label the values synthetic and report hardware_present=false. The
        // downstream syscall (sys_sensor_read) independently reports
        // NOT_IMPLEMENTED, so these values never reach an app as a measurement.
        assert!(
            lines.iter().any(|l| l.contains("[SENSOR_INJECT] synthetic=true hardware_present=false")),
            "SENSOR_INJECT reply did not label its values synthetic: {:?}",
            lines
        );
        let sm = crate::sensor::SENSOR_MANAGER.lock();
        assert_eq!(sm.imu.accel.x, 123);
        assert_eq!(sm.imu.accel.y, 456);
        assert_eq!(sm.imu.accel.z, 789);
        drop(sm);
    }

    /// Dev-only positive coverage for finding C5 / A5-01 / A5-05.
    ///
    /// With `debug-control-plane` enabled the injection verbs work, but the
    /// fingerprint reply must label itself a SIMULATED injection and must never
    /// claim a verified biometric match -- no matcher is consulted. These
    /// assertions moved here from `test_serial_commands_extended_controls` so the
    /// default build compiles the verbs out entirely.
    #[cfg(feature = "debug-control-plane")]
    #[test]
    fn debug_control_plane_injections_work_when_enabled() {
        // BATTERY_SET injects synthetic telemetry (dev only).
        handle_serial_command(b"BATTERY_SET 60 AC");
        let bg = crate::resource::BATTERY_GAUGE.lock();
        assert_eq!(bg.soc_percent, 60);
        assert_eq!(bg.charging_status, crate::resource::battery::ChargingStatus::ChargingAC);
        drop(bg);

        // FINGERPRINT_INJECT unlocks the owner when provisioned, but the reply is
        // an injection label, not a fabricated verification claim. The global
        // manager may be unprovisioned in a host test, so the state check stays
        // soft exactly as the original coverage was; the wording check is
        // unconditional because the handler prints its label regardless of the
        // unlock result.
        capture_clear();
        handle_serial_command(b"FINGERPRINT_INJECT PASS");
        let lines = capture_lines();
        let um = crate::user::USER_MANAGER.lock();
        if let Ok(state) = um.get_lock_state(crate::user::UserId::OWNER) {
            assert_eq!(state, crate::user::UserLockState::Unlocked);
        }
        drop(um);
        assert!(
            lines.iter().any(|l| l.contains("[FINGERPRINT_INJECT] SIMULATED PASS")),
            "fingerprint injection did not label itself simulated: {:?}",
            lines
        );
        assert!(
            !lines.iter().any(|l| l.contains("biometric match verified")),
            "fingerprint injection still claims a verified biometric match: {:?}",
            lines
        );

        // KILLSWITCH_TOGGLE mutates kill-switch state (dev only).
        handle_serial_command(b"KILLSWITCH_TOGGLE CAMERA ON");
        assert!(HARDWARE_KILLSWITCHES.lock().camera_cut);
        handle_serial_command(b"KILLSWITCH_TOGGLE CAMERA OFF");
        assert!(!HARDWARE_KILLSWITCHES.lock().camera_cut);
    }

    /// Production exclusion for finding C5 / A5-01 / A5-05 (default build).
    ///
    /// With `debug-control-plane` OFF the dangerous verb handlers are not in the
    /// binary, so an unauthenticated serial line can neither unlock the owner
    /// account, fabricate battery telemetry, cut the radios, nor read/write
    /// arbitrary guest paths. Each check holds the relevant state lock across the
    /// dispatch: because the verb is compiled out the handler never re-acquires
    /// that lock (no deadlock), and no sibling test can mutate the state mid-check.
    #[cfg(not(feature = "debug-control-plane"))]
    #[test]
    fn production_build_refuses_debug_control_plane() {
        use crate::user::{UserId, UserLockState, USER_MANAGER};

        // --- FINGERPRINT_INJECT must NOT call unlock_biometric ---
        // The global manager starts empty in a host test (boot provisions the
        // owner via provision_owner). `lock` forces a known Locked state when the
        // account exists and touches no VFS, so it is safe under the held guard.
        let mut um = USER_MANAGER.lock();
        let _ = um.lock(UserId::OWNER);
        let before = um.get_lock_state(UserId::OWNER).ok();
        capture_clear();
        handle_serial_command(b"FINGERPRINT_INJECT PASS");
        handle_serial_command(b"FINGERPRINT_INJECT");
        let after = um.get_lock_state(UserId::OWNER).ok();
        assert_eq!(
            after, before,
            "FINGERPRINT_INJECT changed the owner lock state in a production build"
        );
        if before.is_some() {
            assert_eq!(
                after,
                Some(UserLockState::Locked),
                "FINGERPRINT_INJECT unlocked a locked owner account in a production build"
            );
        }
        let lines = capture_lines();
        assert!(
            !lines.iter().any(|l| l.contains("[FINGERPRINT_INJECT]")
                || l.contains("unlocked via biometric")),
            "FINGERPRINT_INJECT produced a handler reply in a production build: {:?}",
            lines
        );
        drop(um);

        // --- BATTERY_SET must NOT inject synthetic telemetry ---
        let bg = crate::resource::BATTERY_GAUGE.lock();
        let soc_before = bg.soc_percent;
        capture_clear();
        handle_serial_command(b"BATTERY_SET 17 AC");
        assert_eq!(
            bg.soc_percent, soc_before,
            "BATTERY_SET changed the battery gauge in a production build"
        );
        let lines = capture_lines();
        assert!(
            !lines.iter().any(|l| l.contains("[BATTERY_SET]")),
            "BATTERY_SET produced a handler reply in a production build: {:?}",
            lines
        );
        drop(bg);

        // --- KILLSWITCH_TOGGLE must NOT cut the radios ---
        let mut ks = HARDWARE_KILLSWITCHES.lock();
        ks.camera_cut = false;
        ks.mic_cut = false;
        ks.cellular_cut = false;
        ks.gps_cut = false;
        capture_clear();
        handle_serial_command(b"KILLSWITCH_TOGGLE CAMERA ON");
        handle_serial_command(b"KILLSWITCH_TOGGLE ALL ON");
        assert!(
            !ks.camera_cut && !ks.mic_cut && !ks.cellular_cut && !ks.gps_cut,
            "KILLSWITCH_TOGGLE engaged a kill-switch in a production build"
        );
        let lines = capture_lines();
        assert!(
            !lines.iter().any(|l| l.contains("[KILLSWITCH]")),
            "KILLSWITCH_TOGGLE produced a handler reply in a production build: {:?}",
            lines
        );
        drop(ks);

        // --- WRITE_FILE must NOT create an arbitrary-path file ---
        capture_clear();
        handle_serial_command(b"WRITE_FILE /data/serial_production_probe.txt injected_payload");
        let lines = capture_lines();
        assert!(
            !lines.iter().any(|l| l.contains("[FILE_WRITE]")),
            "WRITE_FILE produced a handler reply in a production build: {:?}",
            lines
        );
        if let Some(vfs) = crate::fs::vfs::VFS.try_lock() {
            let mut out = [0u8; 64];
            assert!(
                vfs.read_file_by_path("/data/serial_production_probe.txt", &mut out).is_err(),
                "WRITE_FILE created a file in a production build"
            );
        }

        // --- READ_FILE must NOT dump an arbitrary path ---
        capture_clear();
        handle_serial_command(b"READ_FILE /user/.accounts");
        let lines = capture_lines();
        assert!(
            !lines.iter().any(|l| l.contains("[FILE_READ]")),
            "READ_FILE produced a handler reply in a production build: {:?}",
            lines
        );
    }

    /// Production exclusion for the legacy COM1 package commit/uninstall path.
    ///
    /// WHY this is its own case: `RAPP_COMMIT` used to install straight from
    /// the console, bypassing the staging namespace and the person's install
    /// decision, and `RAPP_UNINSTALL` was an unauthenticated destructive
    /// verb. Both are compiled out of default builds. The test starts a real
    /// transfer first so the assertion is not satisfied by the unrelated
    /// "no transfer" refusal.
    #[cfg(not(feature = "debug-control-plane"))]
    #[test]
    fn production_build_refuses_legacy_commit_and_uninstall() {
        capture_clear();
        handle_serial_command(b"RAPP_BEGIN com.example.production 8");
        handle_serial_command(b"RAPP_CHUNK 0 0011223344556677");
        handle_serial_command(b"RAPP_COMMIT");
        let lines = capture_lines();
        assert!(
            lines.iter().any(|l| l.contains("REJECT legacy commit")
                && l.contains("debug-control-plane feature")),
            "RAPP_COMMIT was not refused by name in a production build: {:?}",
            lines
        );

        capture_clear();
        handle_serial_command(b"RAPP_UNINSTALL com.example.production");
        let lines = capture_lines();
        assert!(
            lines.iter().any(|l| l.contains("REJECT uninstall")
                && l.contains("debug-control-plane feature")),
            "RAPP_UNINSTALL was not refused by name in a production build: {:?}",
            lines
        );
    }

    /// Production exclusion for the APK candidate-staging pipeline (default
    /// build).
    ///
    /// WHY this is its own case: APK_STAGE_BEGIN/CHUNK/VFS/COMMIT drive the
    /// candidate artifact store from the unauthenticated COM1 line. A peer
    /// could allocate all eight candidate sessions and never commit them --
    /// unclaimed sessions cannot be discarded by any process, so the slots
    /// would stay stuck until reboot (a persistent staging-pipeline DoS).
    /// The whole family is compiled out of default builds and refused by
    /// name, exactly like RAPP_STAGE*. The store lock is held across the
    /// dispatch: because the handlers are compiled out the dispatch never
    /// re-acquires it (no deadlock), and the session count proves that no
    /// session was allocated rather than merely that an error string appeared.
    #[cfg(not(feature = "debug-control-plane"))]
    #[test]
    fn production_build_refuses_apk_stage_verbs() {
        let store = crate::package::store::CANDIDATE_ARTIFACT_STORE.lock();
        let before = store.active_session_count();
        capture_clear();
        handle_serial_command(b"APK_STAGE_BEGIN com.example.production 64");
        handle_serial_command(b"APK_STAGE_VFS com.example.production /data/x.apk");
        handle_serial_command(b"APK_STAGE_CHUNK 1 0 0011223344556677");
        handle_serial_command(b"APK_STAGE_COMMIT 1");
        let lines = capture_lines();
        for marker in [
            "[APK_HOST] REJECT production package staging requires the debug-control-plane feature",
            "[APK_HOST] REJECT production vfs staging requires the debug-control-plane feature",
            "[APK_HOST] REJECT production chunk upload requires the debug-control-plane feature",
            "[APK_HOST] REJECT production stage commit requires the debug-control-plane feature",
        ] {
            assert!(
                lines.iter().any(|l| l.contains(marker)),
                "{} was not refused by name in a production build: {:?}",
                marker,
                lines
            );
        }
        assert_eq!(
            store.active_session_count(),
            before,
            "a production build allocated a candidate staging session"
        );
    }

    /// Production exclusion for the console's power control (default build).
    ///
    /// WHY this is its own case: REBOOT/RESET and SHUTDOWN/POWEROFF are the
    /// two things an unauthenticated serial line can do that end the device's
    /// session -- an uncontrolled restart, or an outright power-off. Both are
    /// development verbs behind `debug-control-plane`. The check below is
    /// behavioural: the verb is dispatched for real, so if the gate were
    /// missing the host test would execute a platform reset (an `out`
    /// instruction in user mode) and the test process would die instead of
    /// quietly passing.
    #[cfg(not(feature = "debug-control-plane"))]
    #[test]
    fn production_build_refuses_console_power_control() {
        capture_clear();
        handle_serial_command(b"REBOOT");
        handle_serial_command(b"RESET");
        handle_serial_command(b"SHUTDOWN");
        handle_serial_command(b"POWEROFF");
        let lines = capture_lines();
        assert!(
            lines.iter().any(|l| l.contains("[SYSTEM] err=REFUSED")
                && l.contains("reboot control requires the debug-control-plane feature")),
            "REBOOT/RESET were not refused by name in a production build: {:?}",
            lines
        );
        assert!(
            lines.iter().any(|l| l.contains("[SYSTEM] err=REFUSED")
                && l.contains("power control requires the debug-control-plane feature")),
            "SHUTDOWN/POWEROFF were not refused by name in a production build: {:?}",
            lines
        );
        assert!(
            !lines
                .iter()
                .any(|l| l.contains("System reboot requested via COM1 serial")),
            "a production build acknowledged a console reboot request: {:?}",
            lines
        );
        assert!(
            !lines
                .iter()
                .any(|l| l.contains("Clean shutdown requested via COM1 serial")),
            "a production build acknowledged a console shutdown request: {:?}",
            lines
        );
    }

    /// Production exclusion for the residual trust/panic attack surface (default
    /// build). The console carries no CapHandle and no caller identity, so an
    /// attacker who reaches COM1 must not be able to install or revoke a TLS trust
    /// anchor (MITM every TLS connection), mint a RAPP publisher trust root (trust
    /// their own signed .rapp), change the panic policy, or force a kernel panic
    /// (remote DoS). Each mutating handler is compiled out behind
    /// `debug-control-plane`; these checks assert the underlying STATE is
    /// unchanged -- anchor count, trusted-key set, panic policy -- not merely that
    /// an error string appeared. The read-only diagnostics (TLS_TRUST_LIST,
    /// PANIC_POLICY GET) must still answer.
    #[cfg(not(feature = "debug-control-plane"))]
    #[test]
    fn production_build_refuses_trust_and_panic_mutations() {
        use alloc::format;

        // --- TLS trust store must stay empty ---
        // BEGIN/CHUNK/COMMIT/REVOKE and the single-line TLS_TRUST are all compiled
        // out. Hold the store lock across the dispatch: because every mutating verb
        // is compiled out the handler never re-acquires it (no deadlock), and no
        // sibling can mutate mid-check. TLS_TRUST_LIST is deliberately NOT
        // dispatched under this lock -- it is read-only and ungated, so it would
        // re-acquire the lock; it is checked separately below.
        crate::crypto::tls_trust::TLS_TRUST_STORE.lock().clear();
        let mut der: Vec<u8> = Vec::new();
        der.extend_from_slice(&[0x30, 38, 0x06, 0x03, 0x2b, 0x65, 0x70]);
        der.resize(40, 0x41);
        let hex: String = der.iter().map(|b| format!("{:02x}", b)).collect();
        {
            let store = crate::crypto::tls_trust::TLS_TRUST_STORE.lock();
            let before = store.len();
            capture_clear();
            handle_serial_command(b"TLS_TRUST_BEGIN 40");
            handle_serial_command(format!("TLS_TRUST_CHUNK 0 {}", &hex[..40]).as_bytes());
            handle_serial_command(format!("TLS_TRUST_CHUNK 20 {}", &hex[40..]).as_bytes());
            handle_serial_command(b"TLS_TRUST_COMMIT probe-ca");
            handle_serial_command(format!("TLS_TRUST {} probe-ca", hex).as_bytes());
            handle_serial_command(b"TLS_TRUST_REVOKE 0");
            assert_eq!(
                store.len(),
                before,
                "a TLS trust mutation changed the anchor store in a production build"
            );
            let lines = capture_lines();
            assert!(
                !lines.iter().any(|l| l.contains("[TLS_TRUST] ANCHOR position=")
                    || l.contains("[TLS_TRUST] REVOKED position=")
                    || l.contains("[TLS_TRUST] READY bytes=")
                    || l.contains("[TLS_TRUST] CHUNK offset=")),
                "a TLS trust mutation produced a handler reply in a production build: {:?}",
                lines
            );
        }

        // The read-only listing still answers in a production build.
        capture_clear();
        handle_serial_command(b"TLS_TRUST_LIST");
        let lines = capture_lines();
        assert!(
            lines.iter().any(|l| l.contains("[TLS_TRUST] anchors=")),
            "TLS_TRUST_LIST (read-only diagnostic) stopped answering in a production build: {:?}",
            lines
        );

        // --- RAPP_TRUST must NOT mint a publisher trust root ---
        let probe_key = [0xABu8; 32];
        let key_hex: String = probe_key.iter().map(|b| format!("{:02x}", b)).collect();
        {
            let reg = crate::package::REVOCATION_REGISTRY.lock();
            assert!(
                !reg.is_key_trusted(&probe_key),
                "probe key was already trusted before the production check"
            );
            capture_clear();
            handle_serial_command(format!("RAPP_TRUST {} probe-publisher", key_hex).as_bytes());
            assert!(
                !reg.is_key_trusted(&probe_key),
                "RAPP_TRUST minted a publisher trust root in a production build"
            );
            let lines = capture_lines();
            assert!(
                !lines.iter().any(|l| l.contains("[RAPP_HOST] TRUSTED")),
                "RAPP_TRUST produced a TRUSTED reply in a production build: {:?}",
                lines
            );
        }

        // --- PANIC_POLICY SET must NOT change the policy; GET still answers ---
        let before = crate::panic::get_panic_policy();
        capture_clear();
        handle_serial_command(b"PANIC_POLICY SET REBOOT");
        assert_eq!(
            crate::panic::get_panic_policy(),
            before,
            "PANIC_POLICY SET changed the panic policy in a production build"
        );
        let lines = capture_lines();
        assert!(
            lines.iter().any(|l| l.contains("[PANIC_POLICY] err=REFUSED")),
            "PANIC_POLICY SET did not refuse with a named-state message in a production build: {:?}",
            lines
        );
        assert!(
            !lines.iter().any(|l| l.contains("[PANIC_POLICY] updated=")),
            "PANIC_POLICY SET reported an update in a production build: {:?}",
            lines
        );
        capture_clear();
        handle_serial_command(b"PANIC_POLICY GET");
        let lines = capture_lines();
        assert!(
            lines.iter().any(|l| l.contains("[PANIC_POLICY] current=")),
            "PANIC_POLICY GET (read-only diagnostic) stopped answering in a production build: {:?}",
            lines
        );

        // --- TRIGGER_KERNEL_PANIC must NOT panic (remote DoS) ---
        // Reaching the assertion below proves the dispatch returned normally: the
        // handler is compiled out, so no panic! is reachable from this line.
        capture_clear();
        handle_serial_command(b"TRIGGER_KERNEL_PANIC production_probe");
        let lines = capture_lines();
        assert!(
            !lines.iter().any(|l| l.contains("Controlled diagnostic fault")),
            "TRIGGER_KERNEL_PANIC produced a diagnostic-fault reply in a production build: {:?}",
            lines
        );
    }

    /// Dev-only positive coverage for the trust/panic verbs: with
    /// `debug-control-plane` enabled the provisioning mutations work, so the gate
    /// is a production exclusion and not a removal of legitimate provisioning.
    /// The TLS chunked-transfer positive path is covered by
    /// `a_trust_anchor_arrives_over_several_console_lines`; this case covers the
    /// RAPP publisher root and the panic-policy SET that the production test
    /// refuses.
    #[cfg(feature = "debug-control-plane")]
    #[test]
    fn debug_control_plane_trust_and_panic_mutations_work() {
        use alloc::format;

        // RAPP_TRUST installs a publisher root. On a host with no block device the
        // journalled commit fails and the serial handler falls back to the
        // in-memory grant, so the key is trusted for the life of the record.
        let probe_key = [0xCDu8; 32];
        let key_hex: String = probe_key.iter().map(|b| format!("{:02x}", b)).collect();
        capture_clear();
        handle_serial_command(format!("RAPP_TRUST {} probe-publisher", key_hex).as_bytes());
        let lines = capture_lines();
        assert!(
            lines.iter().any(|l| l.contains("[RAPP_HOST] TRUSTED publisher=probe-publisher")),
            "RAPP_TRUST did not install the publisher root in a debug build: {:?}",
            lines
        );
        assert!(
            crate::package::REVOCATION_REGISTRY.lock().is_key_trusted(&probe_key),
            "RAPP_TRUST reply said TRUSTED but the key is not trusted in a debug build"
        );
        // Clean up our own insertion so no sibling test inherits the probe root.
        crate::package::REVOCATION_REGISTRY.lock().trusted_keys.remove(&probe_key);

        // PANIC_POLICY SET changes the policy, then restore the safe HALT default
        // so no sibling test inherits a reboot policy.
        capture_clear();
        handle_serial_command(b"PANIC_POLICY SET REBOOT");
        let lines = capture_lines();
        assert!(
            lines.iter().any(|l| l.contains("[PANIC_POLICY] updated=REBOOT")),
            "PANIC_POLICY SET REBOOT did not take effect in a debug build: {:?}",
            lines
        );
        assert_eq!(crate::panic::get_panic_policy(), crate::panic::PanicPolicy::Reboot);
        handle_serial_command(b"PANIC_POLICY SET HALT");
        assert_eq!(crate::panic::get_panic_policy(), crate::panic::PanicPolicy::Halt);
    }

    /// In debug control plane builds, `STUDIO_FS_READ` / `STUDIO_FS_LIST` refuse
    /// private paths outside the whitelist.
    #[cfg(feature = "debug-control-plane")]
    #[test]
    fn studio_fs_channel_refuses_private_paths() {
        capture_clear();
        handle_serial_command(b"STUDIO_FS_READ /user/.accounts 0 192");
        let lines = capture_lines();
        assert!(
            lines.iter().any(|l| l.contains("[STUDIO_FS] ERROR unsafe path")),
            "STUDIO_FS_READ of /user/.accounts was not refused: {:?}",
            lines
        );
        assert!(
            !lines.iter().any(|l| l.contains("[STUDIO_FS_READ] hex=")),
            "STUDIO_FS_READ leaked private file contents: {:?}",
            lines
        );

        capture_clear();
        handle_serial_command(b"STUDIO_FS_LIST /user");
        let lines = capture_lines();
        assert!(
            lines.iter().any(|l| l.contains("[STUDIO_FS] ERROR unsafe path")),
            "STUDIO_FS_LIST of /user was not refused: {:?}",
            lines
        );

        // A legitimate user-document path is not refused as unsafe (the read may
        // still report a missing file, which is a different, honest answer).
        capture_clear();
        handle_serial_command(b"STUDIO_FS_READ /data/serial_probe_document.txt 0 192");
        let lines = capture_lines();
        assert!(
            !lines.iter().any(|l| l.contains("ERROR unsafe path")),
            "STUDIO_FS_READ wrongly refused a legitimate /data document path: {:?}",
            lines
        );
    }

    /// The model console channel refuses a verb it does not hold, and a verb
    /// that needs a model when no model was named.
    ///
    /// WHY these are checked before anything is sent: a command that named a
    /// verb the platform does not have would be answered about a model nobody
    /// asked about.
    #[cfg(feature = "debug-control-plane")]
    #[test]
    fn the_model_console_verb_refuses_what_it_cannot_name() {
        capture_clear();
        handle_serial_command(b"MODEL FROBNICATE");
        let lines = capture_lines();
        assert!(
            lines.iter().any(|l| l.contains("[MODELS] ERROR reason=unknown_verb")),
            "MODEL FROBNICATE was not refused: {:?}",
            lines
        );

        capture_clear();
        handle_serial_command(b"MODEL INSTALL");
        let lines = capture_lines();
        assert!(
            lines.iter().any(|l| l.contains("[MODELS] ERROR reason=missing_model")),
            "MODEL INSTALL without a model was not refused: {:?}",
            lines
        );

        capture_clear();
        handle_serial_command(b"MODEL LOAD");
        let lines = capture_lines();
        assert!(
            lines.iter().any(|l| l.contains("[MODELS] ERROR reason=missing_model")),
            "MODEL LOAD without a model was not refused: {:?}",
            lines
        );
    }

    /// In production builds without `debug-control-plane`, the model console
    /// channel refuses the verb by name.
    ///
    /// WHY the refusal is by name and not silence: a host that asked the
    /// device to manage a model has to be told that the device will not, and
    /// a console that said nothing would leave the host waiting for an answer
    /// that was never coming.
    #[cfg(not(feature = "debug-control-plane"))]
    #[test]
    fn production_build_refuses_model_control() {
        capture_clear();
        handle_serial_command(b"MODEL INSTALL embeddinggemma-300m-q8");
        let lines = capture_lines();
        assert!(
            lines.iter().any(|l| l.contains("[MODELS] err=REFUSED")
                && l.contains("debug-control-plane")),
            "MODEL was not refused by name in a production build: {:?}",
            lines
        );
        assert!(
            !lines.iter().any(|l| l.contains("[MODELS] REQUESTED")),
            "a production build accepted a model command: {:?}",
            lines
        );
    }

    /// In production builds without `debug-control-plane`, all STUDIO_FS commands
    /// are completely disabled and cannot be executed over COM1.
    #[cfg(not(feature = "debug-control-plane"))]
    #[test]
    fn production_build_refuses_studio_fs() {
        capture_clear();
        handle_serial_command(b"STUDIO_FS_READ /storage/note-untitled.note 0 192");
        let lines = capture_lines();
        assert!(
            !lines.iter().any(|l| l.contains("[STUDIO_FS_READ] hex=")),
            "Production build must not execute STUDIO_FS_READ: {:?}",
            lines
        );
        capture_clear();
        handle_serial_command(b"STUDIO_FS_LIST /storage");
        let lines = capture_lines();
        assert!(
            !lines.iter().any(|l| l.contains("[STUDIO_FS_ENTRY]")),
            "Production build must not execute STUDIO_FS_LIST: {:?}",
            lines
        );
    }

    /// The `field=value` pairs of one `[STUDIO_PKG]` catalogue line, exactly as
    /// `emulator/server.py::guest_package_catalog` splits them.
    fn pkg_fields(line: &str) -> Option<Vec<(String, String)>> {
        use alloc::string::ToString;

        let payload = line.strip_prefix("[STUDIO_PKG] id=")?;
        Some(
            core::iter::once(("id".to_string(), payload.split_whitespace().next().unwrap_or("").to_string()))
                .chain(payload.split_whitespace().skip(1).filter_map(|part| {
                    part.split_once('=').map(|(k, v)| (k.to_string(), v.to_string()))
                }))
                .collect(),
        )
    }

    /// The one value Studio shows for one package, and the process name it was
    /// derived from.
    fn pkg_field(fields: &[(String, String)], key: &str) -> String {
        fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    /// Defect A: `/api/apps/list` showed every app as running.
    ///
    /// The kernel-embedded half of the catalogue hardcoded `state=active` for all
    /// seventeen first-party packages, including the ones nobody had launched, so
    /// a reviewer could not tell a running app from an installed one. The
    /// catalogue is now derived from the live task table, which is the only
    /// honest authority for "running": a package may claim an active process
    /// exactly when a task carrying its process name is in the table.
    #[test]
    fn a_never_launched_package_is_not_reported_active() {
        use crate::task::SCHEDULER;

        capture_clear();
        handle_serial_command(b"STUDIO_PKG_LIST");
        let lines = capture_lines();

        let mut catalog = Vec::new();
        for raw in &lines {
            if let Some(fields) = pkg_fields(raw.trim_end()) {
                catalog.push(fields);
            }
        }
        assert!(
            !catalog.is_empty(),
            "STUDIO_PKG_LIST returned no `[STUDIO_PKG] id=` lines to audit"
        );

        let mut never_launched = 0usize;
        for fields in &catalog {
            let process = pkg_field(fields, "process");
            let reported = pkg_field(fields, "state");
            let live = SCHEDULER.lock().find_live_task_named(&process);
            if live.is_none() {
                never_launched += 1;
                assert_ne!(
                    reported, "active",
                    "`/api/apps/list` would show {} as a running app: process {:?} has no \
                     live task in the process table",
                    pkg_field(fields, "id"),
                    process
                );
            }
            assert!(
                matches!(
                    reported.as_str(),
                    "active" | "backgrounded" | "not-running" | "exited" | "staged" | "rolledback"
                ),
                "{} reported the undocumented process state {:?}",
                pkg_field(fields, "id"),
                reported
            );
        }
        assert!(
            never_launched > 0,
            "every package in the catalogue had a live task: the task table under test \
             cannot demonstrate the installed-vs-running distinction"
        );
    }

    /// Defect B, part one: the process table must stay reachable on demand.
    ///
    /// The table used to be printed on a two-second timer that nobody asked for,
    /// which is what an idle device spent most of its serial budget on. Dropping
    /// the timer is only acceptable if the same data is still obtainable by
    /// asking, because `emulator/server.py::extract_real_processes` and the
    /// runtime suites read `[PROC]` lines off the console. `PROC_LIST` is that
    /// request, and it answers in the shape Studio already parses.
    /// The four process states a package can be reported in, decided by the
    /// task table alone.
    ///
    /// WHY a locally built scheduler: the distinction under test is between a
    /// table that contains the process and one that does not, and the global
    /// scheduler belongs to whichever test runs next.
    #[test]
    fn the_catalogue_reports_the_live_process_state() {
        use crate::capability::CapabilityTable;
        use crate::package;
        use crate::task::process::PROCESS_TEST_LOCK;
        use crate::task::scheduler::Scheduler;
        use crate::task::{TaskId, TaskState};

        extern "C" fn idle_entry() -> ! {
            loop {
                core::hint::spin_loop();
            }
        }

        let _serialized = PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let mut sched = Scheduler::new();
        sched.init(CapabilityTable::new_for_task(TaskId(0), 16));

        let notes = package::first_party_package("org.interos.notes").expect("notes is first-party");
        let shell = package::first_party_package("org.interos.launcher").expect("launcher is first-party");
        assert_eq!(notes.process_name, "app_notes");

        // Nothing launched: installed only.
        assert_eq!(
            package_run_state(&sched, notes.process_name, None),
            PackageRunState::NotRunning
        );
        assert_eq!(
            package_run_state(&sched, notes.process_name, None).field_value(),
            "not-running"
        );

        // Launched, but its surfaces are hidden behind the shell's, so the
        // surface stack does not name it: running, not on screen.
        let notes_task = sched.spawn(
            notes.process_name,
            idle_entry,
            CapabilityTable::new_for_task(TaskId::new(), 16),
            1,
        );
        let shell_task = sched.spawn(
            shell.process_name,
            idle_entry,
            CapabilityTable::new_for_task(TaskId::new(), 16),
            1,
        );
        assert_eq!(
            package_run_state(&sched, notes.process_name, None),
            PackageRunState::Backgrounded
        );
        assert_eq!(
            package_run_state(&sched, notes.process_name, Some(shell_task.0)).field_value(),
            "backgrounded",
            "a task whose surfaces belong to someone else was called active"
        );

        // Launched and on screen: the surface stack names it as the topmost
        // visible owner, which is what `active` has always been meant to say.
        assert_eq!(
            package_run_state(&sched, notes.process_name, Some(notes_task.0)),
            PackageRunState::Active
        );
        assert_eq!(
            package_run_state(&sched, notes.process_name, Some(notes_task.0)).field_value(),
            "active"
        );
        assert_eq!(
            package_run_state(&sched, shell.process_name, Some(notes_task.0)),
            PackageRunState::Backgrounded,
            "the shell kept a claim on the screen after an application took it"
        );

        // On screen, exited, and waiting to be reaped: not running, whatever
        // the task table's row still says about its name.
        assert!(sched.terminate_child(TaskId(0), notes_task, 0).is_ok());
        assert_eq!(sched.get_task(notes_task).map(|t| t.state), Some(TaskState::Zombie));
        assert_eq!(
            package_run_state(&sched, notes.process_name, Some(notes_task.0)),
            PackageRunState::Exited
        );

        // A staged or rolled-back install is a fact about the transaction, and
        // is still reported as such rather than as a process state.
        assert_eq!(
            rapp_state_field(&sched, "org.example.staged", package::PackageState::Staged, None),
            "staged"
        );
        assert_eq!(
            rapp_state_field(&sched, "org.example.staged", package::PackageState::RolledBack, None),
            "rolledback"
        );
        // Committed but never launched is not "active".
        assert_eq!(
            rapp_state_field(&sched, "org.example.staged", package::PackageState::Active, None),
            "not-running"
        );
    }

    #[test]
    fn proc_list_answers_with_the_process_table_on_demand() {
        let mut header = None;
        let mut completion = None;
        let mut lines = alloc::vec::Vec::new();
        for _ in 0..10 {
            capture_clear();
            handle_serial_command(b"PROC_LIST");
            lines = capture_lines();

            header = lines
                .iter()
                .position(|l| l.starts_with("[OK] Emitting Kernel Process Table ("));
            completion = lines.iter().position(|l| l.starts_with("[PROC_LIST] END"));
            if header.is_some() && completion.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(
            header.is_some() && completion.is_some(),
            "PROC_LIST did not answer with a process table; captured {} line(s): {:?}",
            lines.len(),
            lines
        );
        // The request is answered as one complete table: the marker arrives after
        // the header, so a reader can tell a finished reply from a dropped one.
        assert!(
            header.unwrap() < completion.unwrap(),
            "PROC_LIST answered out of order: {:?}",
            lines
        );
    }

    /// Dev-only: exercises the chunked TLS anchor transfer (BEGIN/CHUNK/COMMIT),
    /// which is compiled out of production images behind `debug-control-plane`.
    /// The production exclusion of those verbs is covered by
    /// `production_build_refuses_trust_and_panic_mutations` below.
    #[cfg(feature = "debug-control-plane")]
    #[test]
    fn a_trust_anchor_arrives_over_several_console_lines() {
        use alloc::format;

        crate::crypto::tls_trust::TLS_TRUST_STORE.lock().clear();

        // One complete X.509 Ed25519 CA anchor (basicConstraints CA:TRUE) sent
        // as two chunks so the chunked framing and commit path are exercised
        // against the real store validation rules.
        let der: Vec<u8> = crate::crypto::tls_trust::tests::ca_anchor(1);
        let der_len = der.len();
        let split = der_len / 2;
        let hex: String = der.iter().map(|b| format!("{:02x}", b)).collect();

        handle_serial_command(format!("TLS_TRUST_BEGIN {}", der_len).as_bytes());
        handle_serial_command(format!("TLS_TRUST_CHUNK 0 {}", &hex[..split * 2]).as_bytes());
        handle_serial_command(format!("TLS_TRUST_CHUNK {} {}", split, &hex[split * 2..]).as_bytes());
        handle_serial_command(b"TLS_TRUST_COMMIT probe-ca");

        let store = crate::crypto::tls_trust::TLS_TRUST_STORE.lock();
        assert_eq!(store.len(), 1, "a chunked anchor must occupy exactly one slot");
        assert_eq!(store.anchor_der(0), Some(der.as_slice()));
        assert_eq!(store.anchor_label(0), Some("probe-ca"));
        drop(store);

        // A chunk that runs past the declared size is refused, and the anchor it
        // belonged to never reaches the store.
        crate::crypto::tls_trust::TLS_TRUST_STORE.lock().clear();
        handle_serial_command(b"TLS_TRUST_BEGIN 8");
        handle_serial_command(b"TLS_TRUST_CHUNK 0 ffffffffffffffffffffffffffff");
        handle_serial_command(b"TLS_TRUST_COMMIT overshoot");
        assert!(
            crate::crypto::tls_trust::TLS_TRUST_STORE.lock().is_empty(),
            "a chunk outside the declared anchor was accepted"
        );

        // A byte that never arrived is caught at commit rather than left as the
        // zero the staging buffer was filled with.
        handle_serial_command(format!("TLS_TRUST_BEGIN {}", der_len).as_bytes());
        handle_serial_command(format!("TLS_TRUST_CHUNK 0 {}", &hex[..20]).as_bytes());
        handle_serial_command(b"TLS_TRUST_COMMIT half");
        assert!(
            crate::crypto::tls_trust::TLS_TRUST_STORE.lock().is_empty(),
            "an incomplete anchor was installed"
        );

        // Committing with nothing staged answers for itself.
        handle_serial_command(b"TLS_TRUST_COMMIT nothing");
        assert!(crate::crypto::tls_trust::TLS_TRUST_STORE.lock().is_empty());
    }

    #[cfg(feature = "debug-control-plane")]
    #[test]
    fn apk_stage_vfs_rejects_missing_file_without_leaking_session() {
        let before = crate::package::store::CANDIDATE_ARTIFACT_STORE.lock().active_session_count();
        handle_serial_command(b"APK_STAGE_VFS com.example.missing /does/not/exist.apk");
        handle_serial_command(b"APK_STAGE_VFS com.example.badpath relative.apk");
        let after = crate::package::store::CANDIDATE_ARTIFACT_STORE.lock().active_session_count();
        assert_eq!(
            before, after,
            "failed APK_STAGE_VFS must not leak candidate artifact sessions"
        );
    }
}

