// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

#![no_std]
#![no_main]
#![deny(unsafe_code)]
#[cfg(not(test))]
use core::panic::PanicInfo;
use interos_std as std;

const W: u32 = 720;
const H: u32 = 96;
const CHUNK: usize = 1024;

// -----------------------------------------------------------------------------
// Visual Design Tokens
//
// WHY this app carries none: it paints no pixels of its own. The surface it
// keeps current is the system line, and the line the user sees is drawn by
// the kernel's compositor (`kernel/src/drivers/display_kms.rs`), which owns
// the system line's own ink. This app's only job is to keep that surface
// empty and current, so there is no palette, no radius scale, no type scale
// and no touch target here to migrate -- the platform's roles apply to the
// kernel's drawing, not to this task.
//
// WHY the geometry below is still the platform's: the surface this app
// maintains is 720x96 because that is the surface the platform hands out for
// the system line, and a second number here would be a second idea of how
// big the platform's surfaces are.
// -----------------------------------------------------------------------------

/// Sweep period of the progress bar, in ticks. The bar's pixels are a function of
/// `ticks % BAR_PERIOD`, so this is also the granularity at which the line's
/// content can change when active; currently the system line surface is kept clear.
#[allow(dead_code)]
const BAR_PERIOD: u64 = 600;

/// Idle poll quantum in kernel ticks (1 ms/tick) for the ring-3 system-line service.
/// Must remain safely below `HEARTBEAT_TIMEOUT_TICKS` (500 ticks) so the service
/// watchdog never observes a stale heartbeat while reducing idle wake frequency.
const IDLE_POLL_TICKS: u32 = 200;

/// Minimum tick interval between redundant heartbeat syscalls when timer is active.
const HEARTBEAT_INTERVAL_TICKS: u64 = 150;

/// Compile-time invariants for system-line chunking and power-efficient pacing.
const _: () = {
    assert!(W > 0 && H > 0);
    assert!(CHUNK > 0);
    assert!(IDLE_POLL_TICKS > 0 && IDLE_POLL_TICKS < 500);
    assert!(HEARTBEAT_INTERVAL_TICKS < 500);
};

// -----------------------------------------------------------------------------
// Why this task must not publish
// -----------------------------------------------------------------------------
//
// WHY this used to tear. `surface_flip` takes no surface id: it composites
// *every* surface in the kernel and swaps the scanout buffer. It is not "present
// my window", it is "publish the whole display", and any task may call it at any
// moment about a frame it did not draw.
//
// The old loop called it once per pass, on a timer, whether or not anything had
// changed. The launcher needs 253 `surface_write` calls for one frame -- the
// kernel caps each at 4096 pixels and the surface is 720x1440 -- so a flip landing
// anywhere inside that sequence published the first N rows of the new screen over
// the previous screen's pixels in every row not yet written. That is the reported
// artifact: the old screen surviving underneath the new one.
//
// WHY the fix is to stop publishing. With a global flip there is no way for this
// task to tell whether another client is halfway through its own write sequence.
// There is no "is this surface being written" query, and the kernel's `dirty` flag
// is not exposed to userspace -- `DrmKmsController::composite` clears it and never
// consults it, so even the kernel has no notion of an incomplete frame. That code
// is in `kernel/src/drivers/display_kms.rs` and is out of scope for this file.
//
// So the only rule available from userspace is the one that removes the
// unsynchronised publisher entirely:
//
//     a frame is published by the task that finished writing it, and by nobody
//     else, at any other time.
//
// Every client in this tree already flips exactly once, after a complete write --
// the launcher, and each app -- so publication is already frame-aligned and this
// loop was the sole exception. With it gone, no `surface_flip` can occur between
// two `surface_write` calls of the same surface. That is what "a partially written
// surface is never published" requires, and it holds across the whole system
// rather than only when this task happens not to be running.
//
// WHY the system line still appears: `composite()` composites every surface on
// every flip, so the line is published by whoever next publishes -- the launcher
// after each frame. This task's job is to keep that surface's contents current;
// it is no longer a publisher.
//
// WHY the residual is stated plainly: this is a convention every client follows,
// not a kernel guarantee. If a client ever grows a multi-frame write and flips
// inside it, tearing returns, and the real fix belongs in the kernel -- either
// have `composite()` skip surfaces whose frame is incomplete, or give flip a
// surface id. Neither is reachable from this file.

/// Tracks surface damage and heartbeat/poll pacing for the system-line surface.
///
/// The surface holds constant transparent zeros (`0u32`), so once every chunk
/// has been written cleanly, subsequent idle wakes must not rewrite 69,120 zero
/// pixels or dirty the kernel scanout band.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SystemLinePacer {
    surface_clean: bool,
    dirty_rows: Option<(usize, usize)>,
    last_heartbeat_tick: Option<u64>,
}

impl SystemLinePacer {
    const fn new() -> Self {
        Self {
            surface_clean: false,
            dirty_rows: Some((0, H as usize)),
            last_heartbeat_tick: None,
        }
    }

    #[inline]
    const fn needs_surface_write(&self) -> bool {
        !self.surface_clean && self.dirty_rows.is_some()
    }

    fn mark_write_result(&mut self, all_ok: bool) {
        if all_ok {
            self.surface_clean = true;
            self.dirty_rows = None;
        } else {
            self.surface_clean = false;
            self.dirty_rows = Some((0, H as usize));
        }
    }

    #[allow(dead_code)]
    fn invalidate_all(&mut self) {
        self.surface_clean = false;
        self.dirty_rows = Some((0, H as usize));
    }

    fn should_emit_heartbeat(&self, now_ticks: Option<u64>) -> bool {
        match (self.last_heartbeat_tick, now_ticks) {
            (None, _) | (_, None) => true,
            (Some(prev), Some(now)) => now.saturating_sub(prev) >= HEARTBEAT_INTERVAL_TICKS,
        }
    }

    fn note_heartbeat(&mut self, now_ticks: Option<u64>) {
        if let Some(now) = now_ticks {
            self.last_heartbeat_tick = Some(now);
        }
    }

    fn next_poll_timeout_ticks(&self, now_ticks: Option<u64>) -> u32 {
        if self.needs_surface_write() {
            return 16;
        }
        match (self.last_heartbeat_tick, now_ticks) {
            (Some(prev), Some(now)) => {
                let elapsed = now.saturating_sub(prev);
                let remaining = HEARTBEAT_INTERVAL_TICKS.saturating_sub(elapsed);
                (remaining.clamp(1, IDLE_POLL_TICKS as u64)) as u32
            }
            _ => IDLE_POLL_TICKS,
        }
    }
}

/// One chunk of the system line. Returns `true` if the kernel accepted the write.
fn chunk(surface: u32, offset: usize, count: usize, zero_pixels: &[u32; CHUNK]) -> bool {
    std::surface_write(surface, offset, &zero_pixels[..count]).is_ok()
}

/// Rewrites the dirty system-line rows into the surface.
///
/// WHY this is still worth doing even though nothing presents it: `composite()`
/// reads the surface on every flip, so its contents have to be right by the time
/// the next client publishes, and a client publishes on its own schedule.
fn draw_system_line(surface: u32, start_row: usize, end_row: usize) -> bool {
    let start_row = start_row.min(H as usize);
    let end_row = end_row.min(H as usize);
    if start_row >= end_row {
        return true;
    }
    let zero_pixels = [0u32; CHUNK];
    let mut offset = start_row * (W as usize);
    let end_offset = end_row * (W as usize);
    let mut all_ok = true;
    while offset < end_offset {
        let count = (end_offset - offset).min(CHUNK);
        if !chunk(surface, offset, count, &zero_pixels) {
            all_ok = false;
        }
        offset += count;
    }
    all_ok
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    std::log("[COMPOSITOR USERSPACE] Ring-3 system-line compositor online.",
    )
    .ok();
    // WHY there is no slot to resolve: the kernel authorises the surface by
    // the capability's *type*, so the app names the authority it wants and
    // the kernel finds it.
    if std::cap::framebuffer_slot().is_none() {
        std::log("[COMPOSITOR USERSPACE] Surface allocation unavailable; service remains alive.",
        )
        .ok();
        loop {
            std::yield_now();
        }
    }
    let has_timer = std::cap::timer_slot().is_some();
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();

    match std::surface_create(W, H, 100) {
        Ok(surface) => {
            let mut pacer = SystemLinePacer::new();
            loop {
                let now_ticks = if has_timer {
                    std::get_ticks().ok()
                } else {
                    None
                };

                if pacer.should_emit_heartbeat(now_ticks) {
                    let _ = std::service_heartbeat(9);
                    pacer.note_heartbeat(now_ticks);
                }

                // WHY write only while dirty: the system-line surface holds
                // constant transparent zeros and the kernel compositor draws
                // the bar directly. Previously `ticks % BAR_PERIOD` changed on
                // every wake, rewriting 69,120 zero pixels via 68 syscalls and
                // dirtying scanout rows 0..96 on every pass.
                if let Some((r0, r1)) = pacer.dirty_rows {
                    if pacer.needs_surface_write() {
                        let ok = draw_system_line(surface, r0, r1);
                        pacer.mark_write_result(ok);
                    }
                }

                if has_epoll {
                    let timeout = pacer.next_poll_timeout_ticks(now_ticks);
                    if std::event_poll(std::EVENT_TIMER_TICK | std::EVENT_IPC_MSG, timeout).is_err() {
                        std::yield_now();
                    }
                } else {
                    std::yield_now();
                }
            }
        }
        Err(_) => {
            std::log("[COMPOSITOR USERSPACE] Surface allocation unavailable; service remains alive.",
            )
            .ok();
            loop {
                std::yield_now();
            }
        }
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    std::exit();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_line_pacer_writes_once_and_stays_clean_when_idle() {
        let mut pacer = SystemLinePacer::new();
        assert!(pacer.needs_surface_write());
        assert_eq!(pacer.dirty_rows, Some((0, H as usize)));
        assert_eq!(pacer.next_poll_timeout_ticks(Some(100)), 16);

        // Transient write failure keeps surface dirty for retry.
        pacer.mark_write_result(false);
        assert!(pacer.needs_surface_write());
        assert_eq!(pacer.dirty_rows, Some((0, H as usize)));

        // Successful write clears damage and eliminates redundant full-surface copies.
        pacer.mark_write_result(true);
        assert!(!pacer.needs_surface_write());
        assert_eq!(pacer.dirty_rows, None);

        // Invalidation restores full dirty extent.
        pacer.invalidate_all();
        assert!(pacer.needs_surface_write());
        assert_eq!(pacer.dirty_rows, Some((0, H as usize)));
    }

    #[test]
    fn system_line_pacer_respects_heartbeat_and_idle_timeout_bounds() {
        let mut pacer = SystemLinePacer::new();
        pacer.mark_write_result(true);

        assert!(pacer.should_emit_heartbeat(Some(1_000)));
        pacer.note_heartbeat(Some(1_000));
        assert!(!pacer.should_emit_heartbeat(Some(1_050)));
        assert_eq!(pacer.next_poll_timeout_ticks(Some(1_050)), 100);
        assert!(pacer.should_emit_heartbeat(Some(1_150)));
        assert_eq!(pacer.next_poll_timeout_ticks(Some(1_200)), 1);
    }
}