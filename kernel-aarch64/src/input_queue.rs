// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! AArch64 Input Event Queue and Serial Touch Parser
//!
//! Decodes serial touch inputs (INPUT_TOUCH, TAP, SWIPE) and enqueues 24-byte
//! InputEvent structures for user event loops.

use spin::Mutex;

#[derive(Clone, Copy)]
pub struct RawInputEvent {
    pub kind: u8, // 1 = Touch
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

pub fn launcher_task_pid() -> u32 {
    let sched = crate::task::SCHEDULER.lock();
    for t in &sched.tasks {
        if t.name == "launcher" {
            return t.id;
        }
    }
    drop(sched);
    crate::display::focused_task_pid()
}

pub fn post_touch(x: u32, y: u32) {
    // WHY always the focused task: the bottom band (y >= 1380) is where the
    // launcher's shell nav lives, but it is also where every foreground
    // app's own navigation bar and home pill live. Routing the band to the
    // launcher unconditionally starved those apps of their bottom taps
    // entirely (the Agent Store's tab bar never answered on aarch64 while
    // riscv64, which routes to the focused task, worked). The launcher is
    // the focused task on home/lock/drawer, so shell nav still receives
    // its taps there; a focused app owns its bottom edge everywhere else.
    let target = crate::display::focused_task_pid();
    INPUT_QUEUE.lock().push(
        target,
        RawInputEvent {
            kind: 1,
            x,
            y,
            dx: 0,
            dy: 0,
            scale_milli: 1000,
        },
    );
}

pub fn post_key(code: u32, pressed: bool, modifiers: u32) {
    let target = crate::display::focused_task_pid();
    INPUT_QUEUE.lock().push(
        target,
        RawInputEvent {
            kind: 11,
            x: code,
            y: if pressed { 1 } else { 0 },
            dx: 0,
            dy: 0,
            scale_milli: modifiers,
        },
    );
}

pub fn poll_all_input() {
    service_serial_commands();
    crate::virtio::poll_virtio_input();
}

static SERIAL_LINE_BUF: Mutex<([u8; 128], usize)> = Mutex::new(([0u8; 128], 0));

pub fn service_serial_commands() {
    let mut guard = SERIAL_LINE_BUF.lock();
    let (buf, len) = &mut *guard;

    loop {
        let byte_opt = { crate::uart::UART.lock().read_byte() };
        let Some(byte) = byte_opt else {
            break;
        };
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
                    crate::kprintln!(
                        "[UART INPUT] Hardware touch tap received at ({}, {}).",
                        x,
                        y
                    );
                    post_touch(x, y);
                }
            }
        }
    } else if verb.eq_ignore_ascii_case("SWIPE") {
        if let (Some(x1_str), Some(y1_str), Some(x2_str), Some(y2_str)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            if let (Some(x1), Some(y1), Some(x2), Some(y2)) = (
                parse_u32(x1_str),
                parse_u32(y1_str),
                parse_u32(x2_str),
                parse_u32(y2_str),
            ) {
                let dy = (y2 as i32) - (y1 as i32);
                let dx = (x2 as i32) - (x1 as i32);
                crate::kprintln!(
                    "[UART INPUT] Hardware swipe received from ({},{}) to ({},{}) dy={}.",
                    x1,
                    y1,
                    x2,
                    y2,
                    dy
                );
                let kind = if dy <= -40 && y1 >= 1000 {
                    7 // Home / Unlock gesture
                } else {
                    4 // Pan / Drag
                };
                let target = if kind == 7 {
                    launcher_task_pid()
                } else {
                    crate::display::focused_task_idx()
                };
                INPUT_QUEUE.lock().push(
                    target,
                    RawInputEvent {
                        kind,
                        x: x2,
                        y: y2,
                        dx,
                        dy,
                        scale_milli: 1000,
                    },
                );
            }
        }
    } else if verb.eq_ignore_ascii_case("INPUT_KEY") || verb.eq_ignore_ascii_case("KEY") {
        if let Some(arg) = parts.next() {
            let code = if let Some(n) = parse_u32(arg) {
                Some(n)
            } else if arg.eq_ignore_ascii_case("ENTER") {
                Some(b'\n' as u32)
            } else if arg.eq_ignore_ascii_case("BACKSPACE") || arg.eq_ignore_ascii_case("BS") {
                Some(0x08)
            } else if arg.eq_ignore_ascii_case("ESC") {
                Some(0x1B)
            } else if arg.eq_ignore_ascii_case("SPACE") {
                Some(b' ' as u32)
            } else if arg.eq_ignore_ascii_case("HOME") {
                Some(0x10004)
            } else if arg.len() == 1 {
                Some(arg.as_bytes()[0] as u32)
            } else {
                None
            };
            if let Some(c) = code {
                let mods = parts.next().and_then(parse_u32).unwrap_or(0);
                post_key(c, true, mods);
            }
        }
    } else if verb.eq_ignore_ascii_case("NAV") {
        if let Some(target_nav) = parts.next() {
            let shell_target = launcher_task_pid();
            let focus_target = crate::display::focused_task_idx();
            if target_nav.eq_ignore_ascii_case("HOME") {
                crate::kprintln!("[UART INPUT] Hardware NAV HOME event received.");
                INPUT_QUEUE.lock().push(
                    shell_target,
                    RawInputEvent {
                        kind: 7,
                        x: 360,
                        y: 1416,
                        dx: 0,
                        dy: 0,
                        scale_milli: 1000,
                    },
                );
            } else if target_nav.eq_ignore_ascii_case("BACK") {
                crate::kprintln!("[UART INPUT] Hardware NAV BACK event received.");
                INPUT_QUEUE.lock().push(
                    focus_target,
                    RawInputEvent {
                        kind: 6,
                        x: 120,
                        y: 1416,
                        dx: 0,
                        dy: 0,
                        scale_milli: 1000,
                    },
                );
            } else if target_nav.eq_ignore_ascii_case("RECENTS") {
                crate::kprintln!("[UART INPUT] Hardware NAV RECENTS event received.");
                INPUT_QUEUE.lock().push(
                    shell_target,
                    RawInputEvent {
                        kind: 8,
                        x: 600,
                        y: 1416,
                        dx: 0,
                        dy: 0,
                        scale_milli: 1000,
                    },
                );
            }
        }
    } else if verb.eq_ignore_ascii_case("RAPP_TRUST") {
        handle_rapp_trust(parts);
    } else if verb.eq_ignore_ascii_case("PUBLISHER_REVOKE") {
        handle_publisher_revoke(parts);
    }
}

// ---------------------------------------------------------------------------
// Owner-facing publisher trust verbs (Step 5a)
//
// WHY these are console verbs and not syscalls: a publisher trust root decides
// which signed .rapp packages the whole device accepts, and an application that
// could install one would choose which publishers every other application on
// the device trusts. The console is the channel the owner of the device holds —
// the same reasoning the x86 `RAPP_TRUST` / `PUBLISHER_REVOKE` verbs follow,
// and neither has a userspace syscall wrapper on either architecture.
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
// the owner a root is installed when a reboot will lose it. The AArch64 image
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
        crate::kprintln!(
            "[RAPP_HOST] REJECT production trust provisioning requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let Some(key_hex) = parts.next() else {
            crate::kprintln!("[RAPP_HOST] REJECT trust key missing");
            return;
        };
        let Some(publisher) = parts.next() else {
            crate::kprintln!("[RAPP_HOST] REJECT trust publisher missing");
            return;
        };
        if key_hex.len() != 64 || publisher.is_empty() || publisher.len() > 32 {
            crate::kprintln!("[RAPP_HOST] REJECT trust key dimensions");
            return;
        }
        let Some(key) = parse_key_hex(key_hex) else {
            crate::kprintln!("[RAPP_HOST] REJECT trust hex");
            return;
        };
        if crate::package::rapp::is_system_publisher_identity(publisher) {
            crate::kprintln!(
                "[RAPP_HOST] REJECT system publisher cannot be provisioned via serial"
            );
            return;
        }
        let res = crate::package::rapp::PACKAGE_TRUST
            .lock()
            .trust_key(key, publisher);
        match res {
            Ok(()) => crate::kprintln!("[RAPP_HOST] TRUSTED publisher={}", publisher),
            Err(err) => crate::kprintln!("[RAPP_HOST] TRUST_FAILED {}", err),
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
        crate::kprintln!(
            "[PUBLISHER] REJECT production revocation requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let Some(key_hex) = parts.next() else {
            crate::kprintln!("[PUBLISHER] REJECT revoke key missing");
            return;
        };
        if key_hex.len() != 64 {
            crate::kprintln!("[PUBLISHER] REJECT revoke key dimensions");
            return;
        }
        let Some(key) = parse_key_hex(key_hex) else {
            crate::kprintln!("[PUBLISHER] REJECT revoke hex");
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
            crate::kprintln!(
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
            Ok(()) => crate::kprintln!("[PUBLISHER] REVOKED signer={}", key_hex),
            Err(err) => crate::kprintln!("[PUBLISHER] REVOKE_FAILED {}", err),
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
