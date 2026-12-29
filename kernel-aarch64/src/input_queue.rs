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
    } else if verb.eq_ignore_ascii_case("OTA_TRUST") {
        handle_ota_trust(parts);
    } else if verb.eq_ignore_ascii_case("PQ_TRUST_BEGIN") {
        handle_pq_trust_begin(parts);
    } else if verb.eq_ignore_ascii_case("PQ_TRUST_CHUNK") {
        handle_pq_trust_chunk(parts);
    } else if verb.eq_ignore_ascii_case("PQ_TRUST_COMMIT") {
        handle_pq_trust_commit();
    } else if verb.eq_ignore_ascii_case("BOOT_META_BEGIN") {
        handle_boot_meta_begin(parts);
    } else if verb.eq_ignore_ascii_case("BOOT_META_CHUNK") {
        handle_boot_meta_chunk(parts);
    } else if verb.eq_ignore_ascii_case("BOOT_META_COMMIT") {
        handle_boot_meta_commit();
    } else if verb.eq_ignore_ascii_case("RAPP_BEGIN") {
        #[cfg(not(feature = "debug-control-plane"))]
        crate::kprintln!(
            "[RAPP_HOST] REJECT production package upload requires the debug-control-plane feature"
        );
        #[cfg(feature = "debug-control-plane")]
        handle_rapp_begin(parts);
    } else if verb.eq_ignore_ascii_case("RAPP_CHUNK") {
        #[cfg(not(feature = "debug-control-plane"))]
        crate::kprintln!(
            "[RAPP_HOST] REJECT production chunk upload requires the debug-control-plane feature"
        );
        #[cfg(feature = "debug-control-plane")]
        handle_rapp_chunk(parts);
    } else if verb.eq_ignore_ascii_case("RAPP_COMMIT") {
        #[cfg(not(feature = "debug-control-plane"))]
        crate::kprintln!(
            "[RAPP_HOST] REJECT legacy commit: production install control requires the debug-control-plane feature"
        );
        #[cfg(feature = "debug-control-plane")]
        handle_rapp_commit(parts);
    } else if verb.eq_ignore_ascii_case("RAPP_FAULT_SEAM") {
        handle_rapp_fault_seam(parts);
    } else if verb.eq_ignore_ascii_case("RAPP_FAULT_ROLLBACK") {
        handle_rapp_fault_rollback_seam(parts);
    } else if verb.eq_ignore_ascii_case("RAPP_FAULT_INSTALL") {
        handle_rapp_fault_install(parts);
    } else if verb.eq_ignore_ascii_case("RAPP_LAUNCH") {
        handle_rapp_launch(parts);
    } else if verb.eq_ignore_ascii_case("STUDIO_PKG_LIST") {
        handle_studio_pkg_list();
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

// ---------------------------------------------------------------------------
// Boot-integrity provisioning verbs (F6): update trust roots and the signed
// boot-metadata pair.
//
// WHY these exist on this architecture: the boot gate
// (interos_kernel_core::boot_trust::run_boot_integrity_gate) verifies the
// signed boot-integrity metadata pair against the device's update trust
// roots, and on a provisioning build the owner's host has to be able to put
// the roots -- and the pair -- on the device. This is the same channel
// family as RAPP_TRUST: the owner's host hands the bytes over the console
// the owner holds, in bounded chunks, and nothing is durable until commit.
//
// WHY the records persist through the VFS snapshot and not journal kinds
// 9/11: kind 9 is NOT free on this architecture -- the journal selftest
// (storage.rs) commits an 8-byte generation counter to it on EVERY boot, so
// a UTK1 record written there is shadowed before any consumer reads it. The
// record BYTES are byte-identical to x86's (the core's decoders pass the
// x86 fixtures); only the carrier moves: the images persist as VFS snapshot
// nodes (journal kind 4, DTA1) under /data/provision/, written through the
// same create_file path every other durable VFS node uses.
//
// WHY they are compiled out of production behind debug-control-plane: the
// console carries no CapHandle and no caller identity, so a production image
// keeps the trust state and metadata it was provisioned with and refuses the
// mutating verbs by name (the RAPP_TRUST pattern).
// ---------------------------------------------------------------------------

/// The in-flight post-quantum trust-root transfer (the PQ_TRUST pattern:
/// an ML-DSA public key is thousands of bytes and the console line buffer
/// holds 128, so the key arrives in bounded hex chunks). WHY gated: the
/// transfer state exists only where the mutating verbs are compiled in, so a
/// production image carries no transfer machinery at all.
#[cfg(feature = "debug-control-plane")]
struct PqTrustTransfer {
    update_domain: bool,
    algorithm: interos_kernel_core::boot_trust::SignatureAlgorithm,
    publisher: alloc::string::String,
    bytes: alloc::vec::Vec<u8>,
    received: alloc::vec::Vec<bool>,
}

#[cfg(feature = "debug-control-plane")]
static PQ_TRUST_TRANSFER: Mutex<Option<PqTrustTransfer>> = Mutex::new(None);

/// The boot-integrity metadata slot an upload targets.
#[cfg(feature = "debug-control-plane")]
#[derive(Clone, Copy)]
enum BootMetaSlot {
    Record,
    Envelope,
}

#[cfg(feature = "debug-control-plane")]
impl BootMetaSlot {
    fn path(self) -> &'static str {
        match self {
            BootMetaSlot::Record => {
                interos_kernel_core::boot_trust::BOOT_METADATA_RECORD_PATH
            }
            BootMetaSlot::Envelope => {
                interos_kernel_core::boot_trust::BOOT_METADATA_ENVELOPE_PATH
            }
        }
    }

    fn name(self) -> &'static str {
        match self {
            BootMetaSlot::Record => "record",
            BootMetaSlot::Envelope => "envelope",
        }
    }
}

#[cfg(feature = "debug-control-plane")]
struct BootMetaTransfer {
    slot: BootMetaSlot,
    bytes: alloc::vec::Vec<u8>,
    received: alloc::vec::Vec<bool>,
}

#[cfg(feature = "debug-control-plane")]
static BOOT_META_TRANSFER: Mutex<Option<BootMetaTransfer>> = Mutex::new(None);

/// Persists one provisioning image through the VFS: the write lands as a
/// /data/provision/ node and the persistent-path rule syncs it to the
/// journal kind-4 snapshot immediately, so the next boot's gate reads
/// exactly these bytes.
#[cfg(feature = "debug-control-plane")]
fn persist_provision_image(path: &str, bytes: &[u8]) -> Result<(), ()> {
    crate::vfs::GLOBAL_VFS.lock().create_file(path, bytes, false).map(|_| ()).map_err(|_| ())
}

/// Installs an update publisher key from the owner's console, exactly as the
/// x86 OTA_TRUST verb does: a 64-hex-digit Ed25519 key, with the publisher
/// identity derived from the key itself so the console line cannot claim a
/// publisher the key does not belong to.
#[cfg_attr(not(feature = "debug-control-plane"), allow(unused_mut))]
fn handle_ota_trust<'a>(mut parts: impl Iterator<Item = &'a str>) {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        let _ = parts;
        crate::kprintln!(
            "[OTA_HOST] REJECT production trust provisioning requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let Some(key_hex) = parts.next() else {
            crate::kprintln!("[OTA_HOST] REJECT trust key missing");
            return;
        };
        if key_hex.len() != 64 {
            crate::kprintln!("[OTA_HOST] REJECT trust key dimensions");
            return;
        }
        let Some(key) = parse_key_hex(key_hex) else {
            crate::kprintln!("[OTA_HOST] REJECT trust hex");
            return;
        };
        // WHY the publisher is derived from the key: the console line names
        // the key, and the identity recorded beside it has to be that key's
        // own (the x86 OTA_TRUST rule).
        let publisher = alloc::format!(
            "update-publisher-{}",
            interos_kernel_core::boot_trust::publisher_fingerprint(&key)
        );
        if crate::package::rapp::is_system_publisher_identity(&publisher) {
            crate::kprintln!(
                "[OTA_HOST] REJECT system publisher cannot be provisioned via serial"
            );
            return;
        }
        let res = interos_kernel_core::boot_trust::update_trust()
            .lock()
            .trust_update_key_with(key, &publisher, |image| {
                persist_provision_image(
                    interos_kernel_core::boot_trust::UPDATE_TRUST_PATH,
                    image,
                )
            });
        match res {
            Ok(()) => crate::kprintln!("[OTA_HOST] TRUSTED update publisher={}", publisher),
            Err(err) => crate::kprintln!("[OTA_HOST] TRUST_FAILED {}", err),
        }
    }
}

/// Begins a post-quantum trust-root transfer (the x86 PQ_TRUST_BEGIN shape:
/// domain, algorithm, publisher).
#[cfg_attr(not(feature = "debug-control-plane"), allow(unused_mut))]
fn handle_pq_trust_begin<'a>(mut parts: impl Iterator<Item = &'a str>) {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        let _ = parts;
        crate::kprintln!(
            "[PQ_HOST] REJECT production trust provisioning requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        use interos_kernel_core::boot_trust::{SignatureAlgorithm, ML_DSA_65_PUBLIC_KEY_LEN};
        let Some(domain) = parts.next() else {
            crate::kprintln!("[PQ_HOST] REJECT trust domain missing");
            return;
        };
        let Some(algorithm) = parts.next() else {
            crate::kprintln!("[PQ_HOST] REJECT trust algorithm missing");
            return;
        };
        let Some(publisher) = parts.next() else {
            crate::kprintln!("[PQ_HOST] REJECT trust publisher missing");
            return;
        };
        let update_domain = if domain.eq_ignore_ascii_case("UPDATE") {
            true
        } else if domain.eq_ignore_ascii_case("PACKAGE") {
            false
        } else {
            crate::kprintln!("[PQ_HOST] REJECT trust domain");
            return;
        };
        let (algorithm, expected_len) = if algorithm.eq_ignore_ascii_case("MLDSA65") {
            (SignatureAlgorithm::MlDsa65, ML_DSA_65_PUBLIC_KEY_LEN)
        } else if algorithm.eq_ignore_ascii_case("MLDSA87") {
            (SignatureAlgorithm::MlDsa87, 2592)
        } else {
            crate::kprintln!("[PQ_HOST] REJECT trust algorithm");
            return;
        };
        if publisher.is_empty() || publisher.len() > 32 {
            crate::kprintln!("[PQ_HOST] REJECT trust publisher dimensions");
            return;
        }
        if crate::package::rapp::is_system_publisher_identity(publisher) {
            crate::kprintln!(
                "[PQ_HOST] REJECT system publisher cannot be provisioned via serial"
            );
            return;
        }
        *PQ_TRUST_TRANSFER.lock() = Some(PqTrustTransfer {
            update_domain,
            algorithm,
            publisher: alloc::string::String::from(publisher),
            bytes: alloc::vec![0u8; expected_len],
            received: alloc::vec![false; expected_len],
        });
        crate::kprintln!(
            "[PQ_HOST] READY algorithm={} bytes={}",
            algorithm.name(),
            expected_len
        );
    }
}

/// One chunk of a post-quantum trust-root transfer (48 hex characters, the
/// sibling verbs' bound).
#[cfg_attr(not(feature = "debug-control-plane"), allow(unused_mut))]
fn handle_pq_trust_chunk<'a>(mut parts: impl Iterator<Item = &'a str>) {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        let _ = parts;
        crate::kprintln!(
            "[PQ_HOST] REJECT production chunk upload requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let Some(offset) = parts.next().and_then(|v| v.parse::<usize>().ok()) else {
            crate::kprintln!("[PQ_HOST] REJECT chunk offset");
            return;
        };
        let Some(hex) = parts.next() else {
            crate::kprintln!("[PQ_HOST] REJECT chunk");
            return;
        };
        if hex.is_empty() || hex.len() > 48 || hex.len() % 2 != 0 {
            crate::kprintln!("[PQ_HOST] REJECT chunk");
            return;
        }
        let mut transfer = PQ_TRUST_TRANSFER.lock();
        let Some(ref mut state) = *transfer else {
            crate::kprintln!("[PQ_HOST] REJECT no transfer");
            return;
        };
        let chunk_len = hex.len() / 2;
        if offset.checked_add(chunk_len).map(|end| end <= state.bytes.len()) != Some(true) {
            crate::kprintln!("[PQ_HOST] REJECT chunk bounds");
            return;
        }
        let raw = hex.as_bytes();
        for i in 0..chunk_len {
            let Some(hi) = hex_nibble(raw[i * 2]) else {
                crate::kprintln!("[PQ_HOST] REJECT hex");
                return;
            };
            let Some(lo) = hex_nibble(raw[i * 2 + 1]) else {
                crate::kprintln!("[PQ_HOST] REJECT hex");
                return;
            };
            state.bytes[offset + i] = (hi << 4) | lo;
            state.received[offset + i] = true;
        }
        crate::kprintln!("[PQ_HOST] CHUNK offset={} len={}", offset, chunk_len);
    }
}

/// Commits a post-quantum trust-root transfer: installs the root, ratchets
/// the admission floor and persists the PQT2 image through the VFS carrier.
fn handle_pq_trust_commit() {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        crate::kprintln!(
            "[PQ_HOST] REJECT production trust commit requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        // WHY the transfer lock is scoped to the take: the install below
        // takes the VFS lock for the carrier write, and a provisioning act
        // should hold no lock it does not need across it.
        let state = {
            let mut transfer = PQ_TRUST_TRANSFER.lock();
            transfer.take()
        };
        let Some(state) = state else {
            crate::kprintln!("[PQ_HOST] REJECT no transfer");
            return;
        };
        if state.received.iter().any(|v| !*v) {
            crate::kprintln!("[PQ_HOST] REJECT incomplete transfer");
            return;
        }
        let key_id = interos_kernel_core::boot_trust::pq_key_id(&state.bytes);
        let algorithm = state.algorithm;
        let result = interos_kernel_core::boot_trust::update_trust()
            .lock()
            .trust_pq_key_with(
                state.update_domain,
                algorithm,
                &state.bytes,
                &state.publisher,
                |image| persist_provision_image(interos_kernel_core::boot_trust::PQ_ROOTS_PATH, image),
            );
        match result {
            Ok(()) => {
                let mut hex = [0u8; 64];
                const HEX: &[u8; 16] = b"0123456789abcdef";
                for (i, byte) in key_id.iter().enumerate() {
                    hex[i * 2] = HEX[(byte >> 4) as usize];
                    hex[i * 2 + 1] = HEX[(byte & 0x0f) as usize];
                }
                crate::kprintln!(
                    "[PQ_HOST] TRUSTED algorithm={} publisher={} key_id={}",
                    algorithm.name(),
                    state.publisher,
                    core::str::from_utf8(&hex).unwrap_or("invalid")
                );
                // WHY the floor line carries no registry half: the x86 verb
                // also ratchets the package registry's minimum protection;
                // this architecture has no such registry floor, and saying
                // only what is true here is the honest report.
                let admission = interos_kernel_core::boot_trust::update_trust()
                    .lock()
                    .pq_admission_floor
                    .token();
                crate::kprintln!("[PQ_HOST] POLICY_FLOOR admission={}", admission);
            }
            Err(err) => crate::kprintln!("[PQ_HOST] TRUST_FAILED {}", err),
        }
    }
}

/// Begins a boot-integrity metadata upload (the x86 BOOT_META_BEGIN shape,
/// minus the boot-policy slot: this architecture has no boot-policy request
/// file, and a slot that named one would promise a fact the boot never
/// reads).
#[cfg_attr(not(feature = "debug-control-plane"), allow(unused_mut))]
fn handle_boot_meta_begin<'a>(mut parts: impl Iterator<Item = &'a str>) {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        let _ = parts;
        crate::kprintln!(
            "[BOOT_META] REJECT production boot metadata upload requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        use interos_kernel_core::boot_trust::{
            BOOT_METADATA_ENVELOPE_WINDOW, BOOT_METADATA_RECORD_WINDOW,
        };
        let Some(slot) = parts.next() else {
            crate::kprintln!("[BOOT_META] REJECT slot missing");
            return;
        };
        let Some(len) = parts.next().and_then(|v| v.parse::<usize>().ok()) else {
            crate::kprintln!("[BOOT_META] REJECT length missing");
            return;
        };
        let (slot, max) = if slot.eq_ignore_ascii_case("record") {
            (BootMetaSlot::Record, BOOT_METADATA_RECORD_WINDOW)
        } else if slot.eq_ignore_ascii_case("envelope") {
            (BootMetaSlot::Envelope, BOOT_METADATA_ENVELOPE_WINDOW)
        } else {
            crate::kprintln!("[BOOT_META] REJECT slot");
            return;
        };
        // WHY the bound is the boot's read window: a file larger than the
        // window is refused by the boot's read path, so accepting the upload
        // would promise a fact the next boot cannot read.
        if len == 0 || len > max {
            crate::kprintln!("[BOOT_META] REJECT length dimensions");
            return;
        }
        *BOOT_META_TRANSFER.lock() = Some(BootMetaTransfer {
            slot,
            bytes: alloc::vec![0u8; len],
            received: alloc::vec![false; len],
        });
        crate::kprintln!(
            "[BOOT_META] READY slot={} bytes={} path={}",
            slot.name(),
            len,
            slot.path()
        );
    }
}

/// One chunk of a boot-integrity metadata upload (48 hex characters, the
/// sibling verbs' bound).
#[cfg_attr(not(feature = "debug-control-plane"), allow(unused_mut))]
fn handle_boot_meta_chunk<'a>(mut parts: impl Iterator<Item = &'a str>) {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        let _ = parts;
        crate::kprintln!(
            "[BOOT_META] REJECT production chunk upload requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let Some(offset) = parts.next().and_then(|v| v.parse::<usize>().ok()) else {
            crate::kprintln!("[BOOT_META] REJECT chunk offset");
            return;
        };
        let Some(hex) = parts.next() else {
            crate::kprintln!("[BOOT_META] REJECT chunk");
            return;
        };
        if hex.is_empty() || hex.len() > 48 || hex.len() % 2 != 0 {
            crate::kprintln!("[BOOT_META] REJECT chunk");
            return;
        }
        let mut transfer = BOOT_META_TRANSFER.lock();
        let Some(ref mut state) = *transfer else {
            crate::kprintln!("[BOOT_META] REJECT no transfer");
            return;
        };
        let chunk_len = hex.len() / 2;
        if offset.checked_add(chunk_len).map(|end| end <= state.bytes.len()) != Some(true) {
            crate::kprintln!("[BOOT_META] REJECT chunk bounds");
            return;
        }
        let raw = hex.as_bytes();
        for i in 0..chunk_len {
            let Some(hi) = hex_nibble(raw[i * 2]) else {
                crate::kprintln!("[BOOT_META] REJECT hex");
                return;
            };
            let Some(lo) = hex_nibble(raw[i * 2 + 1]) else {
                crate::kprintln!("[BOOT_META] REJECT hex");
                return;
            };
            state.bytes[offset + i] = (hi << 4) | lo;
            state.received[offset + i] = true;
        }
        crate::kprintln!("[BOOT_META] CHUNK offset={} len={}", offset, chunk_len);
    }
}

/// Writes the completed boot-integrity metadata transfer to its carrier path
/// and reports the digest the device stored, so the journey can prove the
/// write was faithful end to end.
fn handle_boot_meta_commit() {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        crate::kprintln!(
            "[BOOT_META] REJECT production boot metadata commit requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let state = {
            let mut transfer = BOOT_META_TRANSFER.lock();
            transfer.take()
        };
        let Some(state) = state else {
            crate::kprintln!("[BOOT_META] REJECT no transfer");
            return;
        };
        if state.received.iter().any(|v| !*v) {
            crate::kprintln!("[BOOT_META] REJECT incomplete transfer");
            return;
        }
        let path = state.slot.path();
        let digest = interos_kernel_core::crypto::Sha256::digest(&state.bytes);
        match persist_provision_image(path, &state.bytes) {
            Ok(()) => crate::kprintln!(
                "[BOOT_META] WRITTEN path={} bytes={} sha256={}",
                path,
                state.bytes.len(),
                interos_kernel_core::boot_trust::digest_hex(&digest)
            ),
            Err(()) => crate::kprintln!("[BOOT_META] WRITE_FAILED path={} error=vfs_write_refused", path),
        }
    }
}

/// The debug-control-plane fault-seam verb: arm, disarm or report the
/// stage-commit halt point.
///
/// WHY it exists: the same seam the x86 port has, so the aarch64 journey can
/// land a simulated power loss in the documented stage -> put window
/// deterministically instead of racing a real install against a kill. The flag
/// is RAM-only; production images refuse the verb by name and do not carry the
/// module at all.
#[cfg_attr(not(feature = "debug-control-plane"), allow(unused_mut))]
fn handle_rapp_fault_seam<'a>(mut parts: impl Iterator<Item = &'a str>) {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        let _ = parts;
        crate::kprintln!(
            "[RAPP_FAULT] REJECT production fault seam requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let Some(mode) = parts.next() else {
            crate::kprintln!("[RAPP_FAULT] REJECT missing mode (arm|disarm|status)");
            return;
        };
        if mode.eq_ignore_ascii_case("arm") {
            crate::package::fault::set_install_stage_fault_seam(true);
            crate::kprintln!(
                "[RAPP_FAULT] SEAM ARMED: the next stage-first install halts after its stage commit, before the payload put"
            );
        } else if mode.eq_ignore_ascii_case("disarm") {
            crate::package::fault::set_install_stage_fault_seam(false);
            crate::kprintln!("[RAPP_FAULT] SEAM DISARMED");
        } else if mode.eq_ignore_ascii_case("status") {
            crate::kprintln!(
                "[RAPP_FAULT] SEAM {}",
                if crate::package::fault::install_stage_fault_seam_armed() {
                    "ARMED"
                } else {
                    "DISARMED"
                }
            );
        } else {
            crate::kprintln!("[RAPP_FAULT] REJECT unknown mode '{}'", mode);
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
        crate::kprintln!(
            "[RAPP_FAULT] REJECT production rollback fault seam requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let Some(mode) = parts.next() else {
            crate::kprintln!("[RAPP_FAULT] REJECT missing mode (arm|disarm|status)");
            return;
        };
        if mode.eq_ignore_ascii_case("arm") {
            crate::package::fault::set_install_rollback_fault_seam(true);
            crate::kprintln!(
                "[RAPP_FAULT] ROLLBACK SEAM ARMED: the next install rollback halts after the in-RAM restore, before the registry journal commit"
            );
        } else if mode.eq_ignore_ascii_case("disarm") {
            crate::package::fault::set_install_rollback_fault_seam(false);
            crate::kprintln!("[RAPP_FAULT] ROLLBACK SEAM DISARMED");
        } else if mode.eq_ignore_ascii_case("status") {
            crate::kprintln!(
                "[RAPP_FAULT] ROLLBACK SEAM {}",
                if crate::package::fault::install_rollback_fault_seam_armed() {
                    "ARMED"
                } else {
                    "DISARMED"
                }
            );
        } else {
            crate::kprintln!("[RAPP_FAULT] REJECT unknown mode '{}'", mode);
        }
    }
}

/// The debug-control-plane fault-injection install.
///
/// WHY it exists: it drives the SAME transaction the syscall-27 arm uses on
/// this architecture -- `install_package_candidate` -- through the console
/// transfer, so the pinned window is the real one and not a replica. A
/// fault-injection install must not admit a package the install path would
/// refuse, or the journey would pin a window the real path never has: this
/// verb runs the install's own verification (parser, trust store, arch gate)
/// inside `install_package_candidate` and refuses with the same markers.
///
/// The candidate is first written into the in-RAM VFS at `/packages/<id>.rapp`
/// (the same path the syscall reads), then the install runs against the real
/// VFS bytes with a fabricated PackageInstall capability, the boot-self-test
/// pattern. The seam inside the transaction does the halting.
fn handle_rapp_fault_install<'a>(parts: impl Iterator<Item = &'a str>) {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        let _ = parts;
        crate::kprintln!(
            "[RAPP_FAULT] REJECT production fault install requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let _ = parts;
        // The same "no transfer / incomplete transfer" refusals as the x86
        // verb and as a bare RAPP_COMMIT without a transfer.
        {
            let transfer = RAPP_TRANSFER.lock();
            if transfer.is_none() {
                crate::kprintln!("[RAPP_FAULT] REJECT no transfer");
                return;
            }
            if let Some(state) = transfer.as_ref() {
                if state.received.iter().any(|v| !*v) {
                    drop(transfer);
                    crate::kprintln!("[RAPP_FAULT] REJECT incomplete transfer");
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
            crate::kprintln!("[RAPP_FAULT] REJECT no transfer");
            return;
        };
        let pkg_id = state.package_id.clone();

        // Write the candidate to the in-RAM VFS at the path the install reads.
        // /packages is non-persistent, so the VFS never treats it as durable
        // and never rejects it on persistence grounds; 60000 is inside the
        // 64 KiB snapshot bound. The install re-verifies these exact bytes, so
        // a transport that mangled a byte would be refused as a digest mismatch
        // rather than silently accepted.
        let path = alloc::format!("/packages/{}.rapp", pkg_id);
        if crate::vfs::GLOBAL_VFS
            .lock()
            .create_file(&path, &state.bytes, false)
            .is_err()
        {
            crate::kprintln!(
                "[RAPP_FAULT] INSTALL FAILED id={} error=vfs_write_refused",
                pkg_id
            );
            return;
        }

        // Fabricated PackageInstall capability: the boot self-test pattern in
        // lifecycle.rs (~:736). The authority under test is the gate itself,
        // and the console carries no CapHandle, so the fault verb grants the
        // one capability the install requires, exactly as the self-test does.
        // WHY expect: a fabricated table with this single grant can never
        // reach MAX_CAPS; a refusal here is a kernel bug and must fail loud.
        let mut manager = crate::capability::CapabilityTable::new();
        manager
            .mint(
                crate::capability::CapabilityType::PackageInstall,
                crate::capability::Rights::WRITE,
                None,
            )
            .expect("fabricated gate table cannot reach MAX_CAPS");

        let version = crate::package::rapp::parse_rapp(&state.bytes)
            .ok()
            .map(|manifest| manifest.version);
        match crate::package::lifecycle::install_package_candidate(&manager, &pkg_id, true) {
            Ok(()) => {
                let (maj, min, pat) = version.unwrap_or((0, 0, 0));
                crate::kprintln!(
                    "[RAPP_FAULT] INSTALL COMMITTED id={} version={}.{}.{}",
                    pkg_id,
                    maj,
                    min,
                    pat
                )
            }
            Err(err) => crate::kprintln!(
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
/// `launch_registered_package` the same way the app path does. It is gated like
/// the other fault verbs: the console carries no CapHandle, and production
/// refuses it by name.
#[cfg_attr(not(feature = "debug-control-plane"), allow(unused_mut))]
fn handle_rapp_launch<'a>(mut parts: impl Iterator<Item = &'a str>) {
    #[cfg(not(feature = "debug-control-plane"))]
    {
        let _ = parts;
        crate::kprintln!(
            "[RAPP_HOST] REJECT production launch verb requires the debug-control-plane feature"
        );
    }
    #[cfg(feature = "debug-control-plane")]
    {
        let Some(id) = parts.next() else {
            crate::kprintln!("[RAPP_HOST] REJECT launch id missing");
            return;
        };
        match crate::package::launch::launch_registered_package(id, 0) {
            Ok(tid) => crate::kprintln!("[RAPP_HOST] LAUNCHED id={} task={}", id, tid),
            Err(err) => crate::kprintln!(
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
/// tokens are x86-compatible: the journey (and its x86 sibling) parse
/// `state=rolledback` with no hyphen, so this arch normalizes the registry's
/// `rolled-back` spelling to `rolledback` rather than changing the shared
/// parser. WHY it compiles warning-free in production: it needs no debug-only
/// state and no capability, so it is plain code with no unused bindings.
fn handle_studio_pkg_list() {
    let registry = crate::package::registry::PACKAGE_REGISTRY.lock();
    for entry in registry.entries().iter() {
        let state = match entry.state {
            crate::package::registry::PackageState::RolledBack => "rolledback",
            other => other.as_str(),
        };
        crate::kprintln!(
            "[STUDIO_PKG] id={} version={}.{}.{} state={}",
            entry.package_id,
            entry.version.0,
            entry.version.1,
            entry.version.2,
            state
        );
    }
    drop(registry);
    crate::kprintln!("[STUDIO_PKG] END");
}

/// A package arriving over more console lines than one line can hold.
///
/// WHY the x86 shape is ported verbatim: the console is a queue, so the same
/// chunk can arrive twice. Rewriting the same bytes at the same position is
/// harmless, while an offset that trusted line order would slide the artifact
/// and store a container that is neither the original nor anything
/// recognisable. The bitmap (rather than a running offset) is what makes a
/// retried chunk safe, and it is what `RAPP_FAULT_INSTALL` consumes to prove
/// every byte arrived before it starts the install transaction.
#[cfg(feature = "debug-control-plane")]
struct RappTransfer {
    package_id: alloc::string::String,
    expected_len: usize,
    bytes: alloc::vec::Vec<u8>,
    received: alloc::vec::Vec<bool>,
}

#[cfg(feature = "debug-control-plane")]
static RAPP_TRANSFER: Mutex<Option<RappTransfer>> = Mutex::new(None);

/// Decodes one hex nibble (the x86 console helper, same shape). Needed by the
/// RAPP chunk verbs and the trust verbs; production compiles the chunk verbs
/// out with it, but the decoder itself is shared and stays.
#[cfg(feature = "debug-control-plane")]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes a hex run into `out`, returning the number of bytes written.
#[cfg(feature = "debug-control-plane")]
fn decode_hex(hex: &str, out: &mut [u8]) -> Option<usize> {
    let raw = hex.as_bytes();
    if raw.len() % 2 != 0 || raw.len() / 2 > out.len() {
        return None;
    }
    let mut written = 0usize;
    for i in 0..raw.len() / 2 {
        let hi = hex_nibble(raw[i * 2])?;
        let lo = hex_nibble(raw[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
        written += 1;
    }
    Some(written)
}

/// Starts a RAPP transfer: allocates the buffer and the receive bitmap.
///
/// WHY the same validation as x86: the id grammar, the 128-id ceiling and the
/// `MAX_BLOB_SIZE` bound are the install path's own limits, so a transfer that
/// admits more than the install would refuse would make the console promise
/// something the device cannot act on.
#[cfg(feature = "debug-control-plane")]
fn handle_rapp_begin<'a>(mut parts: impl Iterator<Item = &'a str>) {
    let Some(id) = parts.next() else {
        crate::kprintln!("[RAPP_HOST] REJECT package id missing");
        return;
    };
    let Some(len) = parts.next().and_then(|v| v.parse::<usize>().ok()) else {
        crate::kprintln!("[RAPP_HOST] REJECT length missing");
        return;
    };
    if id.is_empty()
        || id.len() > 128
        || len == 0
        || len > interos_kernel_core::package::store::MAX_BLOB_SIZE
    {
        crate::kprintln!("[RAPP_HOST] REJECT invalid package dimensions");
        return;
    }
    *RAPP_TRANSFER.lock() = Some(RappTransfer {
        package_id: alloc::string::String::from(id),
        expected_len: len,
        bytes: alloc::vec![0u8; len],
        received: alloc::vec![false; len],
    });
    crate::kprintln!("[RAPP_HOST] READY package={} bytes={}", id, len);
}

/// Writes one hex chunk into the in-flight transfer at `offset`.
///
/// WHY the bitmap and not a running offset: the console is a queue, so the same
/// chunk can arrive twice (a re-sent line whose ack scrolled past). Rewriting
/// the same bytes at the same position is harmless, while an offset that
/// trusted line order would slide the artifact.
#[cfg(feature = "debug-control-plane")]
fn handle_rapp_chunk<'a>(mut parts: impl Iterator<Item = &'a str>) {
    let Some(offset) = parts.next().and_then(|v| v.parse::<usize>().ok()) else {
        crate::kprintln!("[RAPP_HOST] REJECT chunk offset missing");
        return;
    };
    let Some(hex) = parts.next() else {
        crate::kprintln!("[RAPP_HOST] REJECT chunk hex missing");
        return;
    };
    if hex.is_empty() || hex.len() > 48 || hex.len() % 2 != 0 {
        crate::kprintln!("[RAPP_HOST] REJECT chunk");
        return;
    }
    let mut transfer = RAPP_TRANSFER.lock();
    let Some(state) = transfer.as_mut() else {
        crate::kprintln!("[RAPP_HOST] REJECT no transfer");
        return;
    };
    let chunk_len = hex.len() / 2;
    if offset.checked_add(chunk_len).map(|end| end <= state.expected_len) != Some(true) {
        crate::kprintln!("[RAPP_HOST] REJECT chunk bounds");
        return;
    }
    let Some(written) = decode_hex(hex, &mut state.bytes[offset..offset + chunk_len]) else {
        crate::kprintln!("[RAPP_HOST] REJECT hex");
        return;
    };
    if written != chunk_len {
        crate::kprintln!("[RAPP_HOST] REJECT hex");
        return;
    }
    for i in offset..(offset + chunk_len) {
        state.received[i] = true;
    }
    crate::kprintln!("[RAPP_HOST] CHUNK offset={} len={}", offset, chunk_len);
}

/// Commits the in-flight transfer through the install transaction.
///
/// WHY it exists: the journey's legacy_install path and the boot-2/3/4
/// convergence installs all use the console commit, and it must produce the
/// same INSTALLED marker the x86 commit does. This is the install path's own
/// transaction (`install_package_candidate`) over the VFS candidate, so the
/// commit cannot accept a package the install would refuse.
#[cfg(feature = "debug-control-plane")]
fn handle_rapp_commit<'a>(parts: impl Iterator<Item = &'a str>) {
    {
        let _ = parts;
        let state = {
            let mut transfer = RAPP_TRANSFER.lock();
            transfer.take()
        };
        let Some(state) = state else {
            crate::kprintln!("[RAPP_HOST] REJECT no transfer");
            return;
        };
        if state.received.iter().any(|v| !*v) {
            crate::kprintln!("[RAPP_HOST] REJECT incomplete transfer");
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
            crate::kprintln!("[RAPP_HOST] REJECT package namespace write failed");
            return;
        }
        // WHY expect: a fabricated table with this single grant can never
        // reach MAX_CAPS; a refusal here is a kernel bug and must fail loud.
        let mut manager = crate::capability::CapabilityTable::new();
        manager
            .mint(
                crate::capability::CapabilityType::PackageInstall,
                crate::capability::Rights::WRITE,
                None,
            )
            .expect("fabricated gate table cannot reach MAX_CAPS");
        match crate::package::lifecycle::install_package_candidate(&manager, &pkg_id, true) {
            Ok(()) => {
                let (maj, min, pat) = version.unwrap_or((0, 0, 0));
                crate::kprintln!(
                    "[RAPP_HOST] INSTALLED id={} version={}.{}.{}",
                    pkg_id,
                    maj,
                    min,
                    pat
                )
            }
            Err(_) => crate::kprintln!("[RAPP_HOST] REJECT registry activation failed"),
        }
    }
}

/// Decodes a 64-hex-digit publisher key into its 32 bytes.
///
/// WHY it stays debug-only: it is the trust verb's parser, and the trust verbs
/// are compiled out of production; an ungated decoder would be an unused
/// helper in the production build, so the whole trust-verb family is gated
/// together.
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
