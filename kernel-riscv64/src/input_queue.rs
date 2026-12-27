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

extern crate alloc;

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
    } else if verb.eq_ignore_ascii_case("RAPP_TRUST") {
        handle_rapp_trust(parts);
    } else if verb.eq_ignore_ascii_case("PUBLISHER_REVOKE") {
        handle_publisher_revoke(parts);
    } else if verb.eq_ignore_ascii_case("RAPP_BEGIN") {
        handle_rapp_begin(parts);
    } else if verb.eq_ignore_ascii_case("RAPP_CHUNK") {
        handle_rapp_chunk(parts);
    } else if verb.eq_ignore_ascii_case("RAPP_COMMIT") {
        handle_rapp_commit(parts);
    } else if verb.eq_ignore_ascii_case("RAPP_FAULT_SEAM") {
        handle_rapp_fault_seam(parts);
    } else if verb.eq_ignore_ascii_case("RAPP_FAULT_ROLLBACK") {
        handle_rapp_fault_rollback_seam(parts);
    } else if verb.eq_ignore_ascii_case("RAPP_FAULT_INSTALL") {
        handle_rapp_fault_install();
    } else if verb.eq_ignore_ascii_case("RAPP_LAUNCH") {
        handle_rapp_launch(parts);
    } else if verb.eq_ignore_ascii_case("STUDIO_PKG_LIST") {
        handle_studio_pkg_list();
    }
}

// ---------------------------------------------------------------------------
// Package transfer, fault-injection and listing verbs (debug-control-plane)
//
// WHY these live in the console: the stage-first install transaction's
// deterministic halt point (package/fault.rs) is only reachable from a real
// install, and the install reads its candidate from the in-RAM VFS at
// /packages/<id>.rapp -- a path no application may write. The console is the
// owner's channel onto this device, exactly as it is for the trust verbs
// above; the verbs here exist so the debug-control-plane image can run the
// staged crash-window journey against the real transaction. In a production
// image every one of these verbs refuses by name (STUDIO_PKG_LIST aside,
// which is read-only).
//
// The transfer half (RAPP_BEGIN / RAPP_CHUNK / RAPP_COMMIT) is the x86 shape:
// the console is a queue, so a chunk can arrive twice, and the per-byte bitmap
// (not a running offset) is what makes a re-sent chunk harmless and what lets
// RAPP_FAULT_INSTALL and RAPP_COMMIT prove every byte landed before either
// starts the install. All three verbs are debug-gated: an ungated injection
// verb has no business in a production image.
// ---------------------------------------------------------------------------

/// A package arriving over more console lines than one line can hold.
///
/// WHY the x86 shape is ported verbatim: the console is a queue, so the same
/// chunk can arrive twice -- a person re-sending a line whose acknowledgement
/// scrolled past. Rewriting the same bytes at the same position is harmless,
/// while an offset that trusted line order would slide the artifact and store
/// a container that is neither the original nor anything recognisable.
#[cfg(feature = "debug-control-plane")]
struct RappTransfer {
    package_id: alloc::string::String,
    expected_len: usize,
    bytes: alloc::vec::Vec<u8>,
    received: alloc::vec::Vec<bool>,
}

#[cfg(feature = "debug-control-plane")]
static RAPP_TRANSFER: Mutex<Option<RappTransfer>> = Mutex::new(None);

/// Decodes a hex run into `out`, returning the number of bytes written.
#[cfg(feature = "debug-control-plane")]
fn decode_hex(hex: &str, out: &mut [u8]) -> Option<usize> {
    let raw = hex.as_bytes();
    if raw.len() % 2 != 0 || raw.len() / 2 > out.len() {
        return None;
    }
    for i in 0..raw.len() / 2 {
        let hi = hex_nibble(raw[i * 2])?;
        let lo = hex_nibble(raw[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(raw.len() / 2)
}

/// Opens a console package transfer: `RAPP_BEGIN <id> <len>`. x86 spelling:
/// the id is 1..=128 bytes of UTF-8, the length is bounded by the install
/// path's own blob bound, and the ACK names the allocation so a host can tell
/// it is talking to the transfer state machine it expects. Debug-control-plane
/// only: a production image refuses the verb by name.
#[cfg_attr(not(feature = "debug-control-plane"), allow(unused_mut))]
fn handle_rapp_begin<'a>(mut parts: impl Iterator<Item = &'a str>) {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        let _ = parts;
        crate::println!(
            "[RAPP_HOST] REJECT production package upload requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let Some(id) = parts.next() else {
            crate::println!("[RAPP_HOST] REJECT package id missing");
            return;
        };
        let Some(len) = parts.next().and_then(|v| v.parse::<usize>().ok()) else {
            crate::println!("[RAPP_HOST] REJECT package length missing");
            return;
        };
        if id.is_empty()
            || id.len() > 128
            || len == 0
            || len > interos_kernel_core::package::store::MAX_BLOB_SIZE
        {
            crate::println!("[RAPP_HOST] REJECT invalid package dimensions");
            return;
        }
        *RAPP_TRANSFER.lock() = Some(RappTransfer {
            package_id: alloc::string::String::from(id),
            expected_len: len,
            bytes: alloc::vec![0u8; len],
            received: alloc::vec![false; len],
        });
        crate::println!("[RAPP_HOST] READY package={} bytes={}", id, len);
    }
}

/// Writes one hex chunk into the in-flight transfer at `offset`.
///
/// WHY the bitmap and not a running offset: the console is a queue, so the
/// same chunk can arrive twice (a re-sent line whose ack scrolled past).
/// Rewriting the same bytes at the same position is harmless, while an offset
/// that trusted line order would slide the artifact.
#[cfg_attr(not(feature = "debug-control-plane"), allow(unused_mut))]
fn handle_rapp_chunk<'a>(mut parts: impl Iterator<Item = &'a str>) {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        let _ = parts;
        crate::println!(
            "[RAPP_HOST] REJECT production chunk upload requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let Some(offset) = parts.next().and_then(|v| v.parse::<usize>().ok()) else {
            crate::println!("[RAPP_HOST] REJECT chunk offset missing");
            return;
        };
        let Some(hex) = parts.next() else {
            crate::println!("[RAPP_HOST] REJECT chunk hex missing");
            return;
        };
        if hex.is_empty() || hex.len() > 48 || hex.len() % 2 != 0 {
            crate::println!("[RAPP_HOST] REJECT chunk");
            return;
        }
        let mut transfer = RAPP_TRANSFER.lock();
        let Some(state) = transfer.as_mut() else {
            crate::println!("[RAPP_HOST] REJECT no transfer");
            return;
        };
        let chunk_len = hex.len() / 2;
        if offset.checked_add(chunk_len).map(|end| end <= state.expected_len) != Some(true) {
            crate::println!("[RAPP_HOST] REJECT chunk bounds");
            return;
        }
        if decode_hex(hex, &mut state.bytes[offset..offset + chunk_len]).is_none() {
            crate::println!("[RAPP_HOST] REJECT hex");
            return;
        }
        for i in offset..(offset + chunk_len) {
            state.received[i] = true;
        }
        crate::println!("[RAPP_HOST] CHUNK offset={} len={}", offset, chunk_len);
    }
}

/// Commits the in-flight transfer through the install transaction.
///
/// WHY it exists: the journey's legacy-install path and the convergence
/// installs all use the console commit, and it must produce the same
/// INSTALLED marker the x86 commit does. This is the install path's own
/// transaction (`install_package_candidate`) over the VFS candidate, so the
/// commit cannot accept a package the install would refuse -- including the
/// generic activation refusal the journey's below-version replay asserts on.
/// Debug-control-plane only: a production image refuses the verb by name.
fn handle_rapp_commit<'a>(parts: impl Iterator<Item = &'a str>) {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        let _ = parts;
        crate::println!(
            "[RAPP_HOST] REJECT legacy commit: production install control requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let _ = parts;
        // Same "no transfer / incomplete transfer" refusals as the x86 commit
        // and as RAPP_FAULT_INSTALL.
        let state = {
            let mut transfer = RAPP_TRANSFER.lock();
            transfer.take()
        };
        let Some(state) = state else {
            crate::println!("[RAPP_HOST] REJECT no transfer");
            return;
        };
        if state.received.iter().any(|v| !*v) {
            crate::println!("[RAPP_HOST] REJECT incomplete transfer");
            return;
        }
        let pkg_id = state.package_id.clone();
        // The version the journey asserts on the INSTALLED marker, read from
        // the exact bytes just transferred (the install re-verifies them, so
        // this is the version the registry will record).
        let version = crate::package::rapp::parse_rapp(&state.bytes)
            .ok()
            .map(|manifest| manifest.version);
        let path = alloc::format!("/packages/{}.rapp", pkg_id);
        if crate::vfs::GLOBAL_VFS
            .lock()
            .create_file(&path, &state.bytes, false)
            .is_err()
        {
            crate::println!("[RAPP_HOST] REJECT package namespace write failed");
            return;
        }
        // The same fabricated PackageInstall capability the fault verb mints
        // (the boot self-test pattern in lifecycle.rs).
        let mut manager = crate::capability::CapabilityTable::new();
        let _ = manager.mint(
            crate::capability::CapabilityType::PackageInstall,
            crate::capability::Rights::WRITE,
            None,
        );
        match crate::package::lifecycle::install_package_candidate(&manager, &pkg_id, true) {
            Ok(()) => {
                let (maj, min, pat) = version.unwrap_or((0, 0, 0));
                crate::println!(
                    "[RAPP_HOST] INSTALLED id={} version={}.{}.{}",
                    pkg_id,
                    maj,
                    min,
                    pat
                );
            }
            Err(_) => crate::println!("[RAPP_HOST] REJECT registry activation failed"),
        }
    }
}

/// The debug-control-plane fault-seam verb: arm, disarm or report the
/// stage-commit halt point.
///
/// WHY it exists: the same seam the x86 port has, so the riscv64 journey can
/// land a simulated power loss in the documented stage -> put window
/// deterministically instead of racing a real install against a kill. The flag
/// is RAM-only; production images refuse the verb by name and do not carry the
/// module at all.
#[cfg_attr(not(feature = "debug-control-plane"), allow(unused_mut))]
fn handle_rapp_fault_seam<'a>(mut parts: impl Iterator<Item = &'a str>) {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        let _ = parts;
        crate::println!(
            "[RAPP_FAULT] REJECT production fault seam requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let Some(mode) = parts.next() else {
            crate::println!("[RAPP_FAULT] REJECT missing mode (arm|disarm|status)");
            return;
        };
        if mode.eq_ignore_ascii_case("arm") {
            crate::package::fault::set_install_stage_fault_seam(true);
            crate::println!(
                "[RAPP_FAULT] SEAM ARMED: the next stage-first install halts after its stage commit, before the payload put"
            );
        } else if mode.eq_ignore_ascii_case("disarm") {
            crate::package::fault::set_install_stage_fault_seam(false);
            crate::println!("[RAPP_FAULT] SEAM DISARMED");
        } else if mode.eq_ignore_ascii_case("status") {
            crate::println!(
                "[RAPP_FAULT] SEAM {}",
                if crate::package::fault::install_stage_fault_seam_armed() {
                    "ARMED"
                } else {
                    "DISARMED"
                }
            );
        } else {
            crate::println!("[RAPP_FAULT] REJECT unknown mode '{}'", mode);
        }
    }
}

/// The debug-control-plane rollback fault-seam verb: arm, disarm or report
/// the rollback halt point.
///
/// WHY it exists: the second seam of the install transaction's test surface.
/// `RAPP_FAULT_SEAM` pins the stage -> put window; this pins the OTHER
/// documented failure window -- the interrupted rollback (`rollback_install`
/// with the in-RAM restore applied and the registry journal commit not yet
/// done, storage-attack Vector 6) -- so the journey can land a simulated
/// power loss there deterministically. It mirrors `RAPP_FAULT_SEAM` exactly:
/// a second RAM-only flag, independent of the stage flag, and production
/// images refuse the verb by name and do not carry the seam at all.
#[cfg_attr(not(feature = "debug-control-plane"), allow(unused_mut))]
fn handle_rapp_fault_rollback_seam<'a>(mut parts: impl Iterator<Item = &'a str>) {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        let _ = parts;
        crate::println!(
            "[RAPP_FAULT] REJECT production rollback fault seam requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let Some(mode) = parts.next() else {
            crate::println!("[RAPP_FAULT] REJECT missing mode (arm|disarm|status)");
            return;
        };
        if mode.eq_ignore_ascii_case("arm") {
            crate::package::fault::set_install_rollback_fault_seam(true);
            crate::println!(
                "[RAPP_FAULT] ROLLBACK SEAM ARMED: the next install rollback halts after the in-RAM restore, before the registry journal commit"
            );
        } else if mode.eq_ignore_ascii_case("disarm") {
            crate::package::fault::set_install_rollback_fault_seam(false);
            crate::println!("[RAPP_FAULT] ROLLBACK SEAM DISARMED");
        } else if mode.eq_ignore_ascii_case("status") {
            crate::println!(
                "[RAPP_FAULT] ROLLBACK SEAM {}",
                if crate::package::fault::install_rollback_fault_seam_armed() {
                    "ARMED"
                } else {
                    "DISARMED"
                }
            );
        } else {
            crate::println!("[RAPP_FAULT] REJECT unknown mode '{}'", mode);
        }
    }
}

/// The fault-injection install: the syscall-27 transaction over the console
/// transfer.
///
/// WHY it exists: it drives the SAME transaction the syscall-27 arm drives on
/// this architecture -- `install_package_candidate` in the lifecycle module --
/// through the console transfer, so the pinned window is the real one and not
/// a replica. The candidate bytes land in the in-RAM VFS at
/// `/packages/<id>.rapp` (the same path the install reads), and a fabricated
/// PackageInstall capability table (the boot self-test pattern in
/// lifecycle.rs) stands in for the owner's consent. The seam inside the
/// transaction does the halting; with the seam disarmed this call installs.
/// A halted guest never reaches the COMMITTED line -- that absence is the
/// journey's crash-window proof.
fn handle_rapp_fault_install() {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        crate::println!(
            "[RAPP_FAULT] REJECT production fault install requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        // The same "no transfer / incomplete transfer" refusals as the x86
        // verb and as a bare RAPP_COMMIT without a transfer.
        {
            let transfer = RAPP_TRANSFER.lock();
            if transfer.is_none() {
                crate::println!("[RAPP_FAULT] REJECT no transfer");
                return;
            }
            if let Some(state) = transfer.as_ref() {
                if state.received.iter().any(|v| !*v) {
                    crate::println!("[RAPP_FAULT] REJECT incomplete transfer");
                    return;
                }
            }
        }
        // Take the buffer out so the install path owns it; the transaction
        // re-verifies it, so this is only an ownership move.
        let state = {
            let mut transfer = RAPP_TRANSFER.lock();
            transfer.take()
        };
        let Some(state) = state else {
            crate::println!("[RAPP_FAULT] REJECT no transfer");
            return;
        };
        let pkg_id = state.package_id.clone();

        // Write the candidate into the in-RAM VFS at the path the install
        // reads. /packages is not a persistent namespace, so the write never
        // reaches the DTA1 journal; 60000 bytes is inside the VFS snapshot
        // bound and the store's blob bound. The install re-verifies these
        // exact bytes, so a transport that mangled a byte is refused as a
        // digest mismatch rather than silently accepted.
        let path = alloc::format!("/packages/{}.rapp", pkg_id);
        if crate::vfs::GLOBAL_VFS
            .lock()
            .create_file(&path, &state.bytes, false)
            .is_err()
        {
            crate::println!(
                "[RAPP_FAULT] INSTALL FAILED id={} error=vfs_write_refused",
                pkg_id
            );
            return;
        }

        // Fabricated PackageInstall capability: the boot self-test pattern in
        // lifecycle.rs. The authority under test is the gate itself, and the
        // console carries no CapHandle, so the fault verb grants the one
        // capability the install requires, exactly as the self-test does.
        let mut manager = crate::capability::CapabilityTable::new();
        let _ = manager.mint(
            crate::capability::CapabilityType::PackageInstall,
            crate::capability::Rights::WRITE,
            None,
        );

        match crate::package::lifecycle::install_package_candidate(&manager, &pkg_id, true) {
            Ok(()) => crate::println!("[RAPP_FAULT] INSTALL COMMITTED id={}", pkg_id),
            Err(err) => crate::println!(
                "[RAPP_FAULT] INSTALL FAILED id={} error={}",
                pkg_id,
                err.reason_token()
            ),
        }
    }
}

/// The debug-control-plane launch verb.
///
/// WHY it exists: the journey's fail-closed assertion needs a launch attempt
/// that goes through the real launch gate, so the console must reach
/// `launch_registered_package` the same way the app path does. Gated like the
/// other fault verbs: the console carries no CapHandle, and production
/// refuses it by name.
#[cfg_attr(not(feature = "debug-control-plane"), allow(unused_mut))]
fn handle_rapp_launch<'a>(mut parts: impl Iterator<Item = &'a str>) {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        let _ = parts;
        crate::println!(
            "[RAPP_HOST] REJECT production launch verb requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let Some(id) = parts.next() else {
            crate::println!("[RAPP_HOST] REJECT launch id missing");
            return;
        };
        match crate::package::launch::launch_registered_package(id, 0) {
            Ok(tid) => crate::println!("[RAPP_HOST] LAUNCHED id={} task={}", id, tid),
            Err(err) => crate::println!(
                "[RAPP_HOST] LAUNCH_FAILED id={} error={:?}",
                id,
                err
            ),
        }
    }
}

/// The read-only studio listing: every registry entry as
/// `[STUDIO_PKG] id=<id> version=<Maj.Min.Pat> state=<state>`, terminated by
/// `[STUDIO_PKG] END`.
///
/// WHY ungated like x86: it is read-only and exposes no authority. WHY the
/// tokens are x86-compatible: the journey (and its x86/aarch64 siblings)
/// parse `state=rolledback` with no hyphen, so this arch normalizes the
/// registry's `rolled-back` spelling rather than changing the shared parser.
/// WHY it compiles warning-free in production: it needs no debug-only state
/// and no capability, so it is plain code with no unused bindings. The
/// registry guard is dropped before the lines print so the console never
/// writes under it.
fn handle_studio_pkg_list() {
    let lines = {
        let registry = crate::package::registry::PACKAGE_REGISTRY.lock();
        let mut lines = alloc::vec::Vec::new();
        for entry in registry.entries() {
            let state = match entry.state {
                crate::package::registry::PackageState::RolledBack => "rolledback",
                other => other.as_str(),
            };
            lines.push(alloc::format!(
                "[STUDIO_PKG] id={} version={}.{}.{} state={}",
                entry.package_id,
                entry.version.0,
                entry.version.1,
                entry.version.2,
                state
            ));
        }
        lines
    };
    for line in &lines {
        crate::println!("{}", line);
    }
    crate::println!("[STUDIO_PKG] END");
}

// ---------------------------------------------------------------------------
// Owner-facing publisher trust verbs (Step 5a)
//
// WHY these are console verbs and not syscalls: a publisher trust root decides
// which signed .rapp packages the whole device accepts, and an application that
// could install one would choose which publishers every other application on
// the device trusts. The console is the channel the owner of the device holds —
// the same reasoning the x86 `RAPP_TRUST` / `PUBLISHER_REVOKE` verbs follow,
// and neither has a userspace syscall wrapper on any architecture.
//
// WHY they are compiled out of production behind `debug-control-plane`: the
// console carries no CapHandle and no caller identity, so an attacker who
// reaches the serial socket could install their own publisher root or revoke
// the device's legitimate ones. A production image keeps the trust state it
// was provisioned with and refuses the mutating verbs by name instead of
// pretending the verb does not exist (the x86 `RAPP_STAGE*` / `SHUTDOWN`
// pattern).
//
// WHY there is no in-memory fallback (the one deliberate deviation from the
// x86 verb, which falls back to `grant_trust_root` when the journal refuses
// the commit): this architecture's trust store latches fail-closed on a
// corrupt image, so a boot-only grant reported as `TRUSTED` would contradict
// the store's own read state ("empty trust, nobody trusted") and would tell
// the owner a root is installed when a reboot will lose it. The RISC-V image
// also has no host test harness that needs the fallback — the boot self-tests
// run in the real kernel with the journal bound. `TRUST_FAILED` with the
// persistence error is the honest answer on a device with no media.
// ---------------------------------------------------------------------------

/// Installs a publisher trust root from the owner's console, exactly as the
/// x86 `RAPP_TRUST` verb does: a 64-hex-digit Ed25519 key and a publisher
/// identity, journalled on kind 3 through `PublisherTrustStore::trust_key`,
/// which refuses platform identities and rolls the record back when the journal
/// refuses the commit.
#[cfg_attr(not(feature = "debug-control-plane"), allow(unused_mut))]
fn handle_rapp_trust<'a>(mut parts: impl Iterator<Item = &'a str>) {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        let _ = parts;
        crate::println!(
            "[RAPP_HOST] REJECT production trust provisioning requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let Some(key_hex) = parts.next() else {
            crate::println!("[RAPP_HOST] REJECT trust key missing");
            return;
        };
        let Some(publisher) = parts.next() else {
            crate::println!("[RAPP_HOST] REJECT trust publisher missing");
            return;
        };
        if key_hex.len() != 64 || publisher.is_empty() || publisher.len() > 32 {
            crate::println!("[RAPP_HOST] REJECT trust key dimensions");
            return;
        }
        let Some(key) = parse_key_hex(key_hex) else {
            crate::println!("[RAPP_HOST] REJECT trust hex");
            return;
        };
        if crate::package::rapp::is_system_publisher_identity(publisher) {
            crate::println!(
                "[RAPP_HOST] REJECT system publisher cannot be provisioned via serial"
            );
            return;
        }
        let res = crate::package::rapp::PACKAGE_TRUST
            .lock()
            .trust_key(key, publisher);
        match res {
            Ok(()) => crate::println!("[RAPP_HOST] TRUSTED publisher={}", publisher),
            Err(err) => crate::println!("[RAPP_HOST] TRUST_FAILED {}", err),
        }
    }
}

/// Places a publisher key on the device's revocation list from the owner's
/// console, exactly as the x86 `PUBLISHER_REVOKE` verb does: a 64-hex-digit
/// key, journalled on kind 2 through `PublisherTrustStore::revoke_key`.
///
/// WHY a platform publisher is refused here: revoking a platform root from an
/// unauthenticated console would let anyone who reaches the serial socket take
/// the device's own administration away.
#[cfg_attr(not(feature = "debug-control-plane"), allow(unused_mut))]
fn handle_publisher_revoke<'a>(mut parts: impl Iterator<Item = &'a str>) {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        let _ = parts;
        crate::println!(
            "[PUBLISHER] REJECT production revocation requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let Some(key_hex) = parts.next() else {
            crate::println!("[PUBLISHER] REJECT revoke key missing");
            return;
        };
        if key_hex.len() != 64 {
            crate::println!("[PUBLISHER] REJECT revoke key dimensions");
            return;
        }
        let Some(key) = parse_key_hex(key_hex) else {
            crate::println!("[PUBLISHER] REJECT revoke hex");
            return;
        };
        let platform = {
            let trust = crate::package::rapp::PACKAGE_TRUST.lock();
            trust
                .trusted_publisher(&key)
                .map(crate::package::rapp::is_system_publisher_identity)
                .unwrap_or(false)
        };
        if platform {
            crate::println!(
                "[PUBLISHER] REJECT platform publisher cannot be revoked via serial"
            );
            return;
        }
        let res = crate::package::rapp::PACKAGE_TRUST.lock().revoke_key(
            &key,
            crate::package::rapp::RevocationReason::MaliciousBehavior,
            0,
            "console",
        );
        match res {
            Ok(()) => crate::println!("[PUBLISHER] REVOKED signer={}", key_hex),
            Err(err) => crate::println!("[PUBLISHER] REVOKE_FAILED {}", err),
        }
    }
}

/// Decodes one hex nibble (the x86 console helper, same shape). Only the
/// debug-control-plane trust verbs decode keys; production builds compile the
/// helpers out with them.
#[cfg(feature = "debug-control-plane")]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes a 64-hex-digit publisher key into its 32 bytes (debug-control-plane
/// only, with [`hex_nibble`]).
#[cfg(feature = "debug-control-plane")]
fn parse_key_hex(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let raw = hex.as_bytes();
    let mut key = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(raw[i * 2])?;
        let lo = hex_nibble(raw[i * 2 + 1])?;
        key[i] = (hi << 4) | lo;
    }
    Some(key)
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
