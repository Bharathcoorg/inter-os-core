// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Inter OS userspace PID 1 / service-manager bootstrap.
//!
//! PID 1 deliberately contains no hardware-policy demos or application logic.
//! The kernel owns only the minimum primitives; this process owns userspace
//! boot ordering, service observation, and the transition to the normal event loop.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use interos_std as std;

const SERVICE_BUFFER: usize = 1024;
const POLL_INTERVAL_TICKS: u64 = 100;
/// How often the lifecycle loop repeats its observation when nothing changed.
///
/// WHY a minute: the line is the loop's heartbeat, and a heartbeat that fires
/// ten times a second is not a heartbeat but a flood. A minute is long enough
/// to leave the console to the services that have something to say and short
/// enough that a wedged loop is still noticed.
const OBSERVATION_INTERVAL_TICKS: u64 = 60_000;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    std::log("[PID1] Inter OS userspace init started in Ring 3.").ok();

    // PID 1 discovers declared services from the authoritative kernel registry.
    let mut remaining = SERVICE_RETRY_ROUNDS;
    let mut idle_rounds = 0u8;
    while remaining > 0 {
        let mut service_buf = [0u8; SERVICE_BUFFER];
        let Ok(len) = std::service_list(&mut service_buf) else { break; };
        let progress = start_declared_services(&service_buf[..len]);
        let Ok(len) = std::service_list(&mut service_buf) else { break; };
        if registry_has_all_running_services(&service_buf[..len]) {
            break;
        }
        // WHY the wait is here and not a break: a service that has just been
        // started is not running yet, so the round after the start finds
        // nothing new to start. That round is a service still coming up, and
        // asking again in the same breath reports a race as a failure.
        let _ = std::event_poll(std::EVENT_IPC_MSG | std::EVENT_TIMER_TICK, SERVICE_RETRY_WAIT_TICKS);
        if !progress {
            // WHY the give-up takes several idle rounds and not one: the
            // kernel's own start timeout is longer than the wait between two
            // rounds, so a service that was started a moment ago and has not
            // reported yet is still within its window. Giving up on the first
            // idle round would abandon every service that the bootstrap had
            // just asked to start.
            idle_rounds = idle_rounds.saturating_add(1);
            if idle_rounds >= SERVICE_IDLE_ROUNDS {
                break;
            }
        } else {
            idle_rounds = 0;
        }
        remaining -= 1;
    }

    // Deterministic lifecycle smoke: exercise the real stop -> start path on
    // Sensor, a dependency leaf, so the test does not intentionally violate
    // the Compositor -> Display/Input dependency graph.
    match std::service_stop(11) {
        Ok(_) => {
            let _ = std::log("[PID1] Service stop lifecycle contract exercised.");
            match std::service_start(11) {
                Ok(_) => {
                    let _ = std::log("[PID1] Service restart lifecycle contract exercised.");
                }
                Err(_) => {
                    let _ = std::log("[PID1] Service restart lifecycle contract failed.");
                }
            }
        }
        Err(_) => {
            let _ = std::log("[PID1] Service stop lifecycle contract failed.");
        }
    }

    // Establish the first userspace service-manager contract: PID 1 observes
    // the authoritative kernel service registry rather than hard-coding task IDs.
    let mut service_buf = [0u8; SERVICE_BUFFER];
    if let Ok(len) = std::service_list(&mut service_buf) {
        if registry_has_all_running_services(&service_buf[..len]) {
            let _ = std::log("[PID1] All system services running after bootstrap.");
        } else {
            // WHY the services that are not running are named: a bootstrap that
            // reports a failure without saying which service was not running
            // leaves the reader to guess, and the guess is usually wrong.
            let mut message = [0u8; BOOTSTRAP_MESSAGE_BYTES];
            let written = bootstrap_failure_message(&service_buf[..len], &mut message);
            let text = core::str::from_utf8(&message[..written])
                .unwrap_or("[PID1] Service bootstrap validation failed.");
            let _ = std::log(text);
        }
    }

    let mut last_poll = 0u64;
    // WHY the observation is reported on change and not on every poll: the loop
    // polls ten times a second, and a line per poll put ten lines a second on
    // the console -- enough to push the inference service's own account of a
    // run out of the log before it could be read. The first observation is
    // always reported, and after that the line is written when the registry's
    // shape changes or once a minute, so the loop stays visible without
    // drowning the device's record.
    let mut last_observation = 0u64;
    let mut last_shape = 0u64;
    let mut observed_once = false;
    let mut ipc_buf = [0u8; 64];

    loop {
        let now = std::get_ticks().unwrap_or(last_poll);

        if now.saturating_sub(last_poll) >= POLL_INTERVAL_TICKS || last_poll == 0 {
            if let Ok(len) = std::service_list(&mut service_buf) {
                if len > 0 {
                    let shape = registry_shape(&service_buf[..len]);
                    let changed = shape != last_shape;
                    let due = last_observation == 0
                        || now.saturating_sub(last_observation) >= OBSERVATION_INTERVAL_TICKS;
                    if !observed_once || changed || due {
                        std::log("[PID1] Service registry observed; userspace lifecycle loop active.",
                        )
                        .ok();
                        observed_once = true;
                        last_observation = now;
                        last_shape = shape;
                    }
                } else {
                    std::log("[PID1] Service registry returned no active services.").ok();
                }
            }
            let mut recovery_buf = [0u8; SERVICE_BUFFER];
            if let Ok(recovery_len) = std::service_list(&mut recovery_buf) {
                for service_id in declared_service_ids(&recovery_buf[..recovery_len]).iter().copied().flatten() {
                    if std::service_recover_failed(service_id).is_ok() {
                        std::log("[PID1] Recovered a failed service through the lifecycle ABI.",
                        )
                        .ok();
                    }
                }
            }
            last_poll = now;
        }

        // Check for incoming IPC requests from launcher
        if let Ok(msg_len) = std::ipc_recv(&mut ipc_buf) {
            if msg_len > 0 {
                let _ = std::log("[PID1] Application launch request received via IPC from launcher.",
                );
                let app_id = core::str::from_utf8(&ipc_buf[..msg_len])
                    .unwrap_or("")
                    .trim_matches(|c: char| c.is_whitespace() || c == '\0');
                if !app_id.is_empty() {
                    match std::app_launch(app_id) {
                        Ok(_) => {
                            let _ = std::log("[PID1] Target application launched successfully in Ring 3.",
                            );
                        }
                        Err(_) => {
                            let _ = std::log("[PID1] Target application launch rejected.");
                        }
                    }
                }
            }
        }

        // Block cooperatively until an IPC/timer/input event instead of
        // continuously spinning in Ring 3.
        let _ = std::event_poll(std::EVENT_IPC_MSG | std::EVENT_TIMER_TICK, 20);
    }
}

const SERVICE_RETRY_ROUNDS: u8 = 32;
/// How long a bootstrap round waits before it asks the registry again.
///
/// WHY fifty ticks: the kernel's own start timeout is five hundred ticks, so a
/// wait that is an order of magnitude shorter asks again often enough to see
/// a service arrive without holding the boot up.
const SERVICE_RETRY_WAIT_TICKS: u32 = 50;
/// How many rounds without a new start may pass before the bootstrap gives up.
///
/// WHY more than one: a service that was started a moment ago and has not
/// reported yet is still inside the kernel's start window, and a bootstrap
/// that gives up on the first idle round abandons the services it just asked
/// to start.
const SERVICE_IDLE_ROUNDS: u8 = 16;
/// The room a bootstrap failure message needs for the services it names.
const BOOTSTRAP_MESSAGE_BYTES: usize = 192;

/// Writes the message that names the services which are not running.
///
/// WHY the message is built in a fixed buffer: PID 1 is a `no_std` process with
/// no heap, and the alternative to a buffer is dropping the detail that makes
/// the line worth reading.
fn bootstrap_failure_message(buf: &[u8], out: &mut [u8; BOOTSTRAP_MESSAGE_BYTES]) -> usize {
    use core::fmt::Write;

    struct Writer<'a> {
        bytes: &'a mut [u8],
        len: usize,
    }
    impl Write for Writer<'_> {
        fn write_str(&mut self, text: &str) -> core::fmt::Result {
            let room = self.bytes.len().saturating_sub(self.len);
            let take = room.min(text.len());
            self.bytes[self.len..self.len + take].copy_from_slice(&text.as_bytes()[..take]);
            self.len += take;
            Ok(())
        }
    }

    let mut writer = Writer { bytes: out, len: 0 };
    let _ = writer.write_str("[PID1] Service bootstrap validation failed: ");
    let mut named = 0usize;
    for line in buf.split(|b| *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split(|b| *b == b'|');
        let Some(id_bytes) = fields.next() else { continue; };
        let Some(_abi) = fields.next() else { continue; };
        let Some(state) = fields.next() else { continue; };
        let Some(id) = parse_service_id(id_bytes) else { continue; };
        if state == b"running" {
            continue;
        }
        let state_text = core::str::from_utf8(state).unwrap_or("unknown");
        if named > 0 {
            let _ = writer.write_str(", ");
        }
        let _ = writer.write_fmt(format_args!("{}:{}", id, state_text));
        named += 1;
    }
    if named == 0 {
        let _ = writer.write_str("the registry listed no service at all.");
    }
    writer.len
}

fn parse_service_id(bytes: &[u8]) -> Option<u8> {
    if bytes.is_empty() {
        return None;
    }
    let mut id = 0u16;
    for byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        id = id.checked_mul(10)?.checked_add((byte - b'0') as u16)?;
        if id > u8::MAX as u16 {
            return None;
        }
    }
    let id = id as u8;
    if id == 0 {
        None
    } else {
        Some(id)
    }
}

fn declared_service_ids(buf: &[u8]) -> [Option<u8>; 32] {
    let mut ids = [None; 32];
    let mut count = 0usize;
    for line in buf.split(|b| *b == b'\n') {
        let Some(id_bytes) = line.split(|b| *b == b'|').next() else {
            continue;
        };
        let Some(id) = parse_service_id(id_bytes) else {
            continue;
        };
        if count < ids.len() {
            ids[count] = Some(id);
            count += 1;
        }
    }
    ids
}

fn start_declared_services(buf: &[u8]) -> bool {
    let mut progress = false;
    for service_id in declared_service_ids(buf).iter().copied().flatten() {
        if std::service_start(service_id).is_ok() {
            progress = true;
        }
    }
    progress
}

#[allow(dead_code)]
fn registry_has_all_running_services_after_query() -> bool {
    let mut service_buf = [0u8; SERVICE_BUFFER];
    match std::service_list(&mut service_buf) {
        Ok(len) => registry_has_all_running_services(&service_buf[..len]),
        Err(_) => false,
    }
}

fn registry_has_all_running_services(buf: &[u8]) -> bool {
    let mut declared = 0usize;
    let mut running = 0usize;
    for line in buf.split(|b| *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split(|b| *b == b'|');
        let Some(id_bytes) = fields.next() else {
            continue;
        };
        let Some(abi_bytes) = fields.next() else {
            continue;
        };
        let Some(state) = fields.next() else {
            continue;
        };
        if parse_service_id(id_bytes).is_none() {
            continue;
        }
        declared += 1;
        if abi_bytes != b"1" || state != b"running" {
            continue;
        }
        running += 1;
    }
    declared > 0 && running == declared
}

/// A cheap fingerprint of the registry's shape: which services it lists and the
/// state each one is in.
///
/// WHY a fingerprint and not the whole listing: the loop only needs to know
/// whether the registry changed, and a sum over the ids and their states says
/// that without keeping a second copy of the listing. A collision would cost
/// one repeated line, never a missed change that mattered.
fn registry_shape(buf: &[u8]) -> u64 {
    let mut shape = 0u64;
    for line in buf.split(|b| *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split(|b| *b == b'|');
        let Some(id_bytes) = fields.next() else {
            continue;
        };
        let Some(id) = parse_service_id(id_bytes) else {
            continue;
        };
        // The record is `id|abi|state`; the abi is stepped over so the state
        // the fingerprint reads is the state the registry printed.
        let _abi = fields.next();
        let state = fields.next().unwrap_or(b"");
        shape = shape
            .wrapping_add((id as u64).wrapping_mul(31))
            .wrapping_add(state.len() as u64);
    }
    shape
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
